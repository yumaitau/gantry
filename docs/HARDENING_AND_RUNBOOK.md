# Hardening Guide and Operator Runbook

This runbook brings together the production hardening settings, upgrade procedure, backup and restore operations, cryptographic key rotation, and Microsoft Sentinel SIEM integration for Gantry.

For day-to-day triage, incident handling, and Prometheus alert thresholds, see [Operating Procedures](admin/operating-procedures.md) and the [Deployment Guide](admin/deployment-guide.md).

---

## 1. Production Hardening Checklist

Apply every control below before connecting Gantry to real agency traffic.

### Host and Container Isolation

| Control | Recommended Setting | Verification |
| :--- | :--- | :--- |
| Dedicated Linux host | Single-purpose Linux VM (Debian 12, Ubuntu 24.04, or RHEL 10) with full-disk encryption and local SSD storage (never NFS/SMB for SQLite) | `df -T /var/lib/gantry` |
| Unprivileged process | Non-root user (`gantry` on systemd, `uid 65532` in container), `cap_drop: ALL`, `no-new-privileges:true`, read-only root filesystem where supported | `docker inspect` / `systemctl cat gantry` |
| Kernel parser sandbox | `GANTRY_CDR_SANDBOX=true` (default in Docker and systemd) | `gantry --sandbox-selftest` returns `"seccomp_supported":true`; probes `open`, `socket`, `exec`, `signal` exit `159` |
| Strict egress firewall | Default-deny outbound firewall; allow only configured antivirus, SIEM endpoint, DNS/NTP, and explicit mail/MFT targets | `tcpdump` check in [Acceptance Test](ACCEPTANCE_TEST.md#7-watch-the-network) |
| Split public ingress | If partner upload links are used, reverse-proxy only `/share` and static assets externally; restrict `/admin`, `/api`, and console routes to internal management networks | External port scan and curl check |

### Transport, Cryptography, and Authentication

```bash
# Core hardening environment variables (/etc/gantry/gantry.env or Kubernetes Secret)
GANTRY_CLASSIFICATION_PRESET=au-pspf-ism
GANTRY_ENCRYPT_AT_REST=true
GANTRY_MASTER_KEY_FILE=/etc/gantry/master.key
GANTRY_SIGNING_KEY_FILE=/etc/gantry/signing.pem

# TLS 1.3 only for console/API (and ICAP/SMTP where enabled)
GANTRY_TLS_CERT=/etc/gantry/tls.crt
GANTRY_TLS_KEY=/etc/gantry/tls.key
GANTRY_TLS_MIN_VERSION=1.3
GANTRY_COOKIE_SECURE=true
GANTRY_PUBLIC_URL=https://gantry.agency.gov.au

# Mandatory MFA, passkeys, dual-administrator approval, and access hygiene
GANTRY_REQUIRE_MFA=true
GANTRY_REQUIRE_PASSKEY=true
GANTRY_TWO_ADMINISTRATORS=true
GANTRY_DISABLE_UNUSED_DAYS=90
GANTRY_CONFIRM_ROLES_DAYS=180

# Mandatory fail-closed antivirus and bounded retention
GANTRY_CLAMD_ADDR=127.0.0.1:3310
GANTRY_CLAMAV_FAIL_CLOSED=true
GANTRY_TRANSFER_DAYS=90
GANTRY_REJECTED_DAYS=30

# Automated local backups and audit forwarding
GANTRY_BACKUP_DIR=/var/backups/gantry
GANTRY_BACKUP_EVERY_HOURS=24
GANTRY_BACKUP_KEEP=30
GANTRY_SIEM_AUDIT_EVENTS=true
```

The two key files belong to root, with the group `gantry` and the mode `0640`. [Deployment Guide](admin/deployment-guide.md#variant-1-one-server-in-a-dmz), steps 3 to 6, shows how to install them and how to verify that Gantry uses them. On Kubernetes, the chart sets both paths itself.

Additional policy hardening:

- **Remove urgent override in high-assurance policies**: Clone `strict` into an agency policy and leave urgent override disabled so unscanned files cannot be bypassed casually.
- **Require at least two administrators**: Enrol passkeys and store TOTP recovery codes in separate physical safes for at least two named administrator accounts before enabling `GANTRY_REQUIRE_MFA=true`, `GANTRY_REQUIRE_PASSKEY=true`, and `GANTRY_TWO_ADMINISTRATORS=true`.
- **Keep `/metrics` private**: Leave `GANTRY_METRICS_PUBLIC=false` (default) and scrape `/metrics` with a dedicated admin monitoring API key (`E` ACL) over TLS.
- **Do not leave `--no-auth` enabled**: Never set `GANTRY_NO_AUTH=true` outside isolated local development.

---

## 2. Upgrades and Rollback

Follow this sequence for every minor or patch release. Install security fixes within your agency's patch window (48 hours for critical or actively exploited flaws under the Australian ISM).

### Pre-Upgrade Steps

1. Read `CHANGELOG.md` (especially **Upgrade notes** and **Security**) and any release-specific note under `docs/admin/`.
2. Download the release artefacts and verify the Sigstore signature and SHA-256 digests before moving them onto the production host:
   ```bash
   VERSION=0.1.5
   SIGNER="https://github.com/yumaitau/gantry/.github/workflows/release.yml@refs/tags/v$VERSION"
   ISSUER="https://token.actions.githubusercontent.com"

   cosign verify --certificate-identity "$SIGNER" --certificate-oidc-issuer "$ISSUER" \
     "ghcr.io/yumaitau/gantry:$VERSION"
   cosign verify-blob --bundle SHA256SUMS.sigstore.json \
     --certificate-identity "$SIGNER" --certificate-oidc-issuer "$ISSUER" SHA256SUMS
   grep -F "  gantry-$VERSION-linux-amd64.tar.gz" SHA256SUMS | sha256sum --check -
   ```
   Use the name of the file that you downloaded in the last line. It must print that name with `OK`. No output means that the file was not checked.
3. Run the upgrade first on a non-production test server and execute `scripts/acceptance-test.py`.
4. Take and verify a fresh production backup immediately before cutover:
   ```bash
   sudo -u gantry /usr/local/bin/gantry --data-dir /var/lib/gantry --backup /var/backups/gantry
   sudo -u gantry /usr/local/bin/gantry --verify-backup /var/backups/gantry/<backup-name>
   ```
   Copy that verified backup to offsite storage before touching the running binary or container.

### Cutover

- **systemd**: Extract the verified archive and run `sudo ./install.sh` (see [Linux Service and Offline Installation](LINUX_AND_OFFLINE.md#as-a-service-on-linux)). The installer waits until Gantry is ready. If the update fails halfway, it starts Gantry again and asks you to run it once more. It does not revert to the earlier version.
- **Docker Compose**: Pin the exact image digest or verified tag in `docker-compose.yml`, then run `docker compose pull && docker compose up -d`.
- **Kubernetes (Helm)**: Run `helm upgrade gantry ./gantry -n gantry -f gantry-values.yaml --wait --timeout 3m`.

### Post-Upgrade Verification

1. Confirm `curl -fsS https://gantry.agency.gov.au/readyz` returns `"status":"ready"`.
2. Run `gantry --sandbox-selftest` (confirm `"seccomp_supported":true`).
3. Confirm `gantry --data-dir /var/lib/gantry --verify-audit-log` exits `0`.
4. Check **System -> Status** for antivirus, gateways, SIEM sink delivery, and disk space.
5. Re-run `scripts/acceptance-test.py` (or send one benign file and one macro/script test file) to confirm policies behave identically.

### Rollback

Database schema migrations are forward-only. If you must revert to an older version:

1. Stop the new Gantry version, and keep it stopped until step 3 is finished. An older `install.sh` starts Gantry again if it finds it running, and the older program would then open the newer database.
2. Reinstall the previous Gantry binary/image without starting it. [Deployment Guide](admin/deployment-guide.md#update-and-go-back) has the commands for systemd, Docker Compose, and Kubernetes.
3. Restore the pre-upgrade backup into a fresh empty data directory with `gantry --restore`, reinstall the escrowed keys, verify `--verify-audit-log`, and start the previous version.
4. Notify users that transfers submitted during the aborted window must be re-submitted.

---

## 3. Backup Operations and Restore Drills

Detailed backup commands and post-restore account hygiene live in [Backup, Restore & Disaster Recovery](BACKUP_AND_DR.md). Operatively:

1. **Automated daily local backups**: Enable `GANTRY_BACKUP_DIR=/var/backups/gantry` on a separate disk or mount from `/var/lib/gantry`. Gantry takes a consistent SQLite snapshot and hard-linked blob copy, verifies it automatically, records `backup.make` (including the `sums_sha256` digest) in the audit log, and exports `gantry_backup_last_success_timestamp_seconds` and `gantry_backup_failed`.
2. **Offsite immutable replication**: Ship each completed backup directory off the server encrypted with an offline key (for example `tar | zstd | age`) to object storage with Object Lock / immutability enabled.
3. **Separate key escrow**: Never store the master key or the signing key alongside backups. Keep them in an HSM, KMS, secrets vault, or dual-custody safe.
4. **Scheduled restore drills**: Run [`scripts/backup-restore-drill.sh`](../scripts/backup-restore-drill.sh) on a staging host every quarter (and after major upgrades) to measure your actual RTO against your agency's target. Document the date, version, backup size, and measured restore duration.

---

## 4. Cryptographic Key and Certificate Rotation

Rotate credentials on a fixed annual cadence and immediately after any suspected compromise or staff departure with key access.

### TLS Certificates (Console, ICAP, SMTP)

Gantry watches certificate files and reloads them without a restart within one minute.

1. Verify the new certificate and private key match before placing them on disk:
   ```bash
   openssl x509 -noout -modulus -in new.crt | openssl sha256
   openssl pkey -pubout -in new.key | openssl sha256
   ```
2. Install the files atomically with `0640` permissions (`root:gantry` or `65532:65532`).
3. Watch **System -> Status** and `gantry_certificate_not_after_seconds` to confirm Gantry picked up the new expiry date. If **Status** reports a reload error, fix the files before restarting Gantry.

### AES-256-GCM Master Key (`/etc/gantry/master.key`)

Rotating the master key re-encrypts every encrypted database secret and filestore blob in place. Gantry must be stopped while rotating.

1. Take and verify a full backup first, and confirm the **old** master key remains escrowed for as long as backups encrypted under it are retained (`backup.json` records the key identifier needed for each backup).
2. Generate the new 32-byte hex key. For the re-encryption command, the file must belong to `gantry`, and nobody else may read it:
   ```bash
   umask 077
   openssl rand -hex 32 > /etc/gantry/master.key.new
   chown gantry:gantry /etc/gantry/master.key.new
   ```
3. Stop Gantry and run the built-in re-encryption command. It does not read `gantry.env`, so name the present key:
   ```bash
   systemctl stop gantry
   sudo -u gantry env GANTRY_MASTER_KEY_FILE=/etc/gantry/master.key \
     /usr/local/bin/gantry --data-dir /var/lib/gantry --change-master-key /etc/gantry/master.key.new
   ```
4. When it has finished, replace the key file:
   ```bash
   install -m 0640 -o root -g gantry /etc/gantry/master.key.new /etc/gantry/master.key
   rm /etc/gantry/master.key.new
   ```
5. Escrow the new key separately, start Gantry, verify `/readyz` and `--verify-audit-log`, and immediately take a fresh backup under the new key.

### Ed25519 Agency Signing Key (`/etc/gantry/signing.pem`)

The signing key signs release receipts, data-diode manifests, and audit exports.

1. Archive the old public key (from `/api/v4/system/audit/verify`) so auditors can continue verifying historical receipts and log-check reports.
2. Generate a new Ed25519 private key:
   ```bash
   umask 077
   openssl genpkey -algorithm ed25519 -out /etc/gantry/signing.pem.new
   chown root:gantry /etc/gantry/signing.pem.new
   chmod 0640 /etc/gantry/signing.pem.new
   ```
3. **If using a data diode**: Carry the new public key to the receiving Gantry instance and pin it as a trusted sender key **before** switching the sender key.
4. Swap the file, restart Gantry, confirm the new public key appears at `/api/v4/system/audit/verify`, and escrow the new private key.

### API Keys and Integration Secrets

- **User and automation API keys**: Mint a replacement key under **Account** (`POST /api/v4/auth/apikey`), update the calling service, confirm traffic succeeds, and delete the old key (`DELETE /api/v4/auth/apikey/{name}`).
- **Named environment secrets (`GANTRY_MFT_*`, `GANTRY_MDE_*`, `GANTRY_SERVICE_API_KEY`, `GANTRY_CALLBACK_SECRET`)**: Rotate the secret in the upstream system (Entra ID, SFTP/S3, Defender, external workers), update the environment file or Kubernetes Secret, restart Gantry, and confirm green status under **System -> Status -> Connections**.

---

## 5. SIEM Setup with Microsoft Sentinel

Gantry ships a complete Microsoft Sentinel package under [`integrations/sentinel/`](../integrations/sentinel/README.md) using the Azure Monitor Logs Ingestion API (Data Collection Endpoint + Data Collection Rule -> custom table `GantryEvents_CL`).

### Step 1: Deploy the Custom Table, DCE, and DCR

```bash
az deployment group create \
  --resource-group <sentinel-rg> \
  --template-file integrations/sentinel/DataConnectors/GantryCCF_DCR.json \
  --parameters workspaceName=<log-analytics-workspace> location=australiaeast
```

Record the outputs from the deployment:

- **DCE Ingestion Endpoint** (for example `https://gantry-dce-xxxx.australiaeast-1.ingest.monitor.azure.com`)
- **DCR Immutable ID** (for example `dcr-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx`)
- **Stream Name**: `Custom-GantryEvents_CL`

### Step 2: Create an Entra ID App Registration for Ingestion

1. In Microsoft Entra ID, register an application named `Gantry-Sentinel-Ingest` (single tenant).
2. Create a client secret (or certificate) and store it securely; export it to Gantry's environment (for example via your secrets manager).
3. In Azure Portal, open the deployed Data Collection Rule -> **Access control (IAM)** -> **Add role assignment**:
   - **Role**: `Monitoring Metrics Publisher`
   - **Assign access to**: `Gantry-Sentinel-Ingest` (or the VM/AKS Managed Identity if running in Azure).

### Step 3: Configure the Sentinel Sink in Gantry

1. Enable audit log forwarding in Gantry's environment:
   ```bash
   GANTRY_SIEM_AUDIT_EVENTS=true
   ```
   (Restart Gantry if you just added this variable.)
2. Open **System -> SIEM Sinks** (or call `PUT /api/v4/system/sinks/{id}`) and add a **Microsoft Sentinel** sink:
   - **DCR Ingestion URI**: `https://<dce-endpoint>/dataCollectionRules/<dcr-immutable-id>/streams/Custom-GantryEvents_CL?api-version=2023-01-01`
   - **Tenant ID**, **Client ID**, and **Client Secret** (from Step 2)
   - **Event types**: Include malware alerts, CDR verdicts, cross-domain transfer decisions, diode sequence events, and audit log events.
3. Save the sink. If `GANTRY_TWO_ADMINISTRATORS=true`, have a second administrator approve the change under **Changes**.

### Step 4: Install the Parser, Workbook, and Analytics Rules

1. **KQL Parser**: In Log Analytics, save [`integrations/sentinel/Parsers/GantryEvents.yaml`](../integrations/sentinel/Parsers/GantryEvents.yaml) as a workspace function named `GantryEvents`.
2. **Workbook**: In Microsoft Sentinel -> **Workbooks** -> **Add workbook** -> **Advanced Editor**, paste [`integrations/sentinel/Workbooks/GantryCrossDomainOverview.json`](../integrations/sentinel/Workbooks/GantryCrossDomainOverview.json) and save.
3. **Analytics Rules**: Import the five scheduled rules from [`integrations/sentinel/AnalyticRules/GantrySecurityRules.yaml`](../integrations/sentinel/AnalyticRules/GantrySecurityRules.yaml) (covering protective-marking mismatch/downgrade, separation-of-duties attempts, disallowed CDR/malware detections, diode sequence gaps/replays, and audit-chain integrity alerts).

### Step 5: Verify End-to-End Delivery

1. Trigger a deliberate failed sign-in in Gantry (wrong password) and submit one benign test file.
2. Check **System -> Status -> Connections** in Gantry: the Sentinel sink must show delivered events and `0` dropped events (`gantry_siem_sink_events_total{status="dropped"} == 0`).
3. Wait 2 to 5 minutes for Azure Monitor ingestion latency, then run in Log Analytics:
   ```kql
   GantryEvents
   | where TimeGenerated > ago(15m)
   | project TimeGenerated, EventType, Actor, Action, Outcome, AuditSeq, EntryHash
   | order by TimeGenerated desc
   ```
4. Confirm the `AuditSeq` and `EntryHash` values match **System -> Status -> Audit log** in Gantry. Having `AuditSeq` and `EntryHash` in Sentinel also detects truncation of the tail of Gantry's local `audit_log` table.
