# High-Availability Architecture Design

This document describes why Gantry runs as a single server today, what you can do now to achieve a tested recovery-time target, and the engineering design required to support multi-node high availability (HA) in a future release.

## Current Architecture (v0.1.x): Single Server

Gantry is currently a single-server stateful appliance. You cannot point two Gantry processes at the same data directory or run active-active replicas behind a load balancer.

Four design choices in v0.1.x keep the deployment simple and self-contained, and each one is a hard blocker for active-active clustering:

| Component | Current Implementation | Code Location | Why It Is Single-Node |
| :--- | :--- | :--- | :--- |
| Primary datastore | Embedded SQLite (`gantry.db` in WAL mode) | `crates/gantry-store/src/datastore.rs` | Single-writer file lock on local disk; unsafe over NFS or SMB. |
| Content-addressed blob store | Local filesystem (`LocalFileStore`) | `crates/gantry-store/src/filestore.rs` | `BlobStore` trait exists, but `LocalFileStore` is the only implementation. |
| Live event bus | In-process Tokio broadcast channel (`EventHub`) | `crates/gantry-store/src/events.rs` | WebSocket subscribers and SIEM workers only see events produced by their own process. |
| Rate limits, login throttle, and scan queue | In-memory maps and bounded channels | `crates/gantry-server/src/enterprise_auth.rs`, `crates/gantry-server/src/lib.rs`, `crates/gantry-core/src/dispatcher.rs` | Per-process memory state is not shared across nodes. |

Additional single-node assumptions:

- **Audit log hash chain (`audit_log`)**: Each row hashes the previous row's `entry_hash`. Concurrent writers across nodes need serialised sequence assignment (for example, a transactional table lock or serialised writer queue in PostgreSQL) so the hash chain stays strictly linear.
- **Data diode sequence counters (`diode_channels`)**: Sender and receiver sequence numbers must advance atomically without gaps or duplicate sequence reuse.
- **Backup scheduler and retention expiry**: Background jobs (`backup_schedule.rs`, expiry housekeeping, connector polling) assume one active coordinator.
- **Kubernetes StatefulSet**: The Helm chart enforces `replicas: 1` with `ReadWriteOnce` storage. If a Kubernetes node dies, an operator must confirm the failed node is fenced before rescheduling so two pods never touch the same volume.

## What Is Supported Today: Warm Standby and Tested RTO

Until multi-node HA ships, agencies needing predictable recovery should run:

1. **Automated local backups (`GANTRY_BACKUP_DIR`)** paired with encrypted offsite replication (hourly or every 15 minutes depending on RPO) and separate key escrow (`gantry.master.key` and `agency_signing_key.pem`).
2. **A warm-standby host or standby Kubernetes cluster** kept on the same Gantry version, with network firewall rules, TLS certificates, antivirus connectivity, and escrowed key access pre-staged.
3. **Regular measured restore drills** using [`scripts/backup-restore-drill.sh`](../scripts/backup-restore-drill.sh) and the procedures in [Backup, Restore & Disaster Recovery](BACKUP_AND_DR.md).

Note that mail servers queue and retry automatically when Gantry is briefly unavailable, and ICAP proxies can be configured to fail closed while the standby is promoted.

## Target Multi-Node HA Design

When Gantry adds multi-node HA, the architecture will move shared state out of local process memory while keeping the single-binary SQLite mode available for small, standalone, and air-gapped deployments.

```mermaid
flowchart TD
  LB[TLS Load Balancer / Active-Active Ingress] --> N1[Gantry Node 1]
  LB --> N2[Gantry Node 2]
  N1 --> PG[(PostgreSQL Primary + Synchronous Standby)]
  N2 --> PG
  N1 --> S3[(S3-Compatible Object Store / Encrypted Blobs)]
  N2 --> S3
  N1 --> Q[(Shared Queue / PG SKIP LOCKED or NATS)]
  N2 --> Q
  N1 --> AV[Antivirus Pool: ClamAV / ICAP]
  N2 --> AV
```

### Phase 1: Storage Trait Abstraction and PostgreSQL Backend

- Introduce a `MetadataStore` trait covering the methods currently exposed directly on `Datastore` (`crates/gantry-store/src/datastore.rs`).
- Retain `SqliteStore` as the default for single-node and air-gapped installations.
- Implement `PostgresStore` (via `sqlx` or `tokio-postgres`) with:
  - Identical schema migrations and `access_lvl` classification filtering.
  - Serialised `audit_log` hash-chain appends using `SELECT ... FOR UPDATE` on a single-row `audit_chain_head` table inside the same transaction.
  - Transactional `diode_channels` sequence increments and atomic TOTP replay-step updates (`user_mfa`).
  - Shared `oidc_states`, `sessions`, `idempotency_keys`, and `siem_dlq` tables (already persisted in SQL, so they become multi-node automatically).

### Phase 2: Shared `BlobStore` Implementation

- Implement `S3BlobStore` behind the existing `BlobStore` trait (`crates/gantry-store/src/filestore.rs`), preserving the 4-level SHA-256 content-addressed layout and application-level AES-256-GCM (`GNTE1`) encryption before bytes leave the Gantry node.
- Support both cloud S3 (AWS Sydney/Melbourne, Azure Blob via S3 gateway) and on-premises S3-compatible stores (MinIO, Ceph RGW, NetApp StorageGRID) for sovereign or air-gapped networks.
- Keep `LocalFileStore` for single-server deployments.

### Phase 3: Distributed Queue, Leader Election, and Event Fan-Out

- **Scan and transfer job claiming**: Replace the in-memory dispatcher queue with PostgreSQL `FOR UPDATE SKIP LOCKED` job rows and lease heartbeats. If a node crashes mid-scan, its lease expires and another node claims the submission cleanly, preserving the fail-closed release invariant.
- **Background leader election**: Use PostgreSQL advisory locks (`pg_try_advisory_lock`) so only one node runs scheduled MFT connector pulls, expiry housekeeping, advisory sync, and SIEM dead-letter retries at a time.
- **Live UI events**: Bridge `EventHub` across nodes using PostgreSQL `LISTEN`/`NOTIFY` (publishing event IDs and clearance levels, with full payloads fetched only for authorised subscribers).
- **Rate limits and login throttling**: Move login/MFA failure counters into PostgreSQL (atomic upsert with window expiry) so brute-force limits cannot be bypassed by round-robin requests across nodes. Keep per-node short-window API burst limits as a local safety cap backed by shared counters where required.

### Phase 4: Verification and Failover Testing

Before HA is marked supported:

- Multi-node integration test suite verifying concurrent `audit_log` writes produce an unbroken hash chain (`--verify-audit-log` passes).
- Chaos test killing a Gantry node mid-scan and mid-transfer to confirm zero double-release, zero lost files, and zero duplicate diode sequence numbers.
- Helm chart support for `replicas >= 2`, `PodDisruptionBudget`, anti-affinity rules, and rolling zero-downtime upgrades.

## Sizing and Effort Estimate

Implementing Phases 1 through 4 cleanly is a multi-PR engineering milestone (primarily refactoring `Datastore`'s ~100 SQLite queries behind a backend abstraction, adding PostgreSQL migrations and `S3BlobStore`, and proving crash-recovery invariants in CI). Until that milestone lands and passes CI, Gantry should be deployed and procured honestly as a single-server gateway with warm-standby recovery.
