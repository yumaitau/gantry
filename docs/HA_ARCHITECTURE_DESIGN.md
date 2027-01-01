# High-Availability Architecture Design

This document describes why Gantry runs as a single server today, what you can do now to achieve a tested recovery-time target, and the engineering design required to support multi-node high availability (HA) in a future release.

## First decision for the operator

**Keep one active server and an isolated standby.** Agree on the longest tolerable outage and the oldest acceptable restored data before funding changes. Test recovery on a second, clean host first. A successful local restore does not demonstrate failover.

1. Assign a recovery lead and a separate person who can retrieve the escrowed keys. Schedule verified backups to a separate failure domain. Record the capture time of the last usable backup and the last accepted transfer. Keep the standby isolated from inbound traffic, scheduled jobs and outbound delivery.
2. In a rehearsal start the outage clock, isolate the old server from traffic, storage and outbound systems, and confirm it cannot resume writes. If fencing cannot be confirmed, stop. Follow the [warm standby procedure](BACKUP_AND_DR.md#promote-a-warm-standby) to check the recovery point, integrity and missing files before restoring the same version on the clean host. Restore the corresponding keys through the approved process.
3. With external delivery still isolated, verify readiness, audit continuity, signing identity, sign-in, a restored transfer and its bytes. Reconcile pending approvals, queued work, external deliveries and diode sequence numbers against the receiving systems. Hold ambiguous work for review. Never replay a delivery solely because its acknowledgement is missing.
4. Switch a test client to the restored server, exercise a new approved transfer and a hold, then record elapsed time and the gap between the last accepted and last restored records. Record backup age separately. The [local drill](../scripts/backup-restore-drill.sh) times restore and boot. Its total excludes isolation, routing and the final user checks. The [two-VM rehearsal](BACKUP_AND_DR.md#local-two-vm-drill) measured recovery through client checks on one physical machine. Record site timings separately.
5. If verification fails, keep traffic stopped. Return to the old host only after isolating the standby and reconciling any writes. After accepting writes on the replacement, take a fresh backup there and restore the former host as a new standby. Never start both on the same data.

## First engineering proposal for review

The local drill lost a transfer and an account change made after the backup. A persistent job queue on the lost host would not recover those writes. Test the offsite copy schedule against the service owner’s loss limit first. Defer queue changes until a rehearsal shows a job recovery problem.

Introduce a transactional metadata interface with the existing SQLite implementation first. Exercise a second implementation in an isolated test environment only after design approval. The first milestone is a repeatable store contract and recovery test with one serving node. It does not enable multiple replicas.

| State | Required change before a second writer |
| --- | --- |
| Metadata, audit and diode counters | Commit decisions, unique sequence allocation, audit head and delivery intent together. Reject conflicting updates and preserve classification checks. |
| Files | Store immutable content by hash. Make a verified blob available before marking a job ready. Protect referenced content from concurrent expiry. |
| Queue and periodic jobs | Persist work IDs, leases and attempt numbers. Require a current lease to complete a job. Deduplicate deliveries, record uncertain outcomes and elect one scheduler. |
| Events | Commit event IDs with the change. Let each subscriber resume from a cursor and recheck access before reading data. |
| Sign-in and limits | Share session revocations, one-use login state, replay protection and throttling in atomic records. Reject operations if their state cannot be checked. |

Require tests for a crash during a scan, simultaneous approvals, an expired lease, a missed event, loss of storage and an interrupted migration. The checks must show no double release, an intact audit chain, no repeated sequence number and no access after revocation. Test return to the previous store from a verified backup before changing the deployment model.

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
  - Gantry already stores pending Entra SAML requests in the SQL table `oidc_states` (a historical name). Move it, `sessions`, `idempotency_keys` and `siem_dlq` to the shared database and test atomic consumption across nodes.
  - [Passkey challenges](../crates/gantry-server/src/passkeys.rs) live in a process-local map. Before routing sign-in requests across nodes, share that state with its expiry and client binding. Verify that a second node can consume a challenge exactly once and that replay fails on either node.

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
