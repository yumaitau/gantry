# Gantry Backup, Restore & Disaster Recovery Guide

Gantry is a single-binary stateful appliance whose entire runtime state lives inside one `--data-dir` (default `./data`, or `/data` in Docker) plus your deployment configuration and cryptographic keys.

---

## 1. What Needs to Be Backed Up

| Asset | Default Path / Source | Criticality | Storage Rule |
| :--- | :--- | :--- | :--- |
| **SQLite Database** | `{data_dir}/gantry.db` (+ `-wal`, `-shm`) | **Critical** | Policies, users/RBAC/MFA, submissions, alerts, transfers, SIEM/TIP configs, and SHA-256 hash-chained `audit_log`. **Never copy with plain `cp`/`tar` while live.** |
| **Content-Addressed Filestore** | `{data_dir}/filestore/` | **High** | Immutable 4-level SHA-256 sharded blobs (`{a}/{b}/{c}/{d}/{sha256}`), optionally AES-256-GCM encrypted (`GNTE1`). |
| **Watched-Folder State** *(if used)* | `{data_dir}/transfers/` | **Medium** | Active/quarantined transfer staging files (only if local watched folders are configured). |
| **AES-256-GCM Master Key** | `{data_dir}/gantry.master.key` or `GANTRY_MASTER_KEY` / `GANTRY_MASTER_KEY_FILE` | **Critical** | Required when `GANTRY_ENCRYPT_AT_REST=true`. **Store separately from data backups.** Losing this key makes encrypted DB secrets (`user_mfa`, `siem_sinks`, `sso_providers`, `tip_connectors`) and `filestore/` blobs permanently unrecoverable. |
| **Ed25519 Signing Key** | `{data_dir}/agency_signing_key.pem` or `GANTRY_SIGNING_KEY_PEM` / `GANTRY_SIGNING_KEY_FILE` | **Critical** | Signs release receipts, data-diode manifests, and audit exports. **Store separately from data backups.** |
| **Runtime Config & TLS Certs** | `systemd` unit / `docker-compose.yml` / env file, `GANTRY_TLS_*`, `GANTRY_ICAP_TLS_*`, `GANTRY_SERVICE_API_KEY`, `GANTRY_CALLBACK_SECRET` | **High** | Required to rebuild an identical node rapidly. |

> **Separation of Keys and Data (3-2-1-1-0):** Never store `gantry.master.key` or `agency_signing_key.pem` in the same unencrypted backup archive or object bucket as `gantry.db` and `filestore/`. Escrow keys separately in your HSM, KMS, secrets vault, or offline break-glass safe.

---

## 2. Make a Backup

The installer does not make the folder for backups. Make it once, as root, and better on another disk than the data. Then make the backup:

```bash
install -d -m 0700 -o gantry -g gantry /var/backups/gantry
sudo -u gantry /usr/local/bin/gantry --data-dir /var/lib/gantry --backup /var/backups/gantry
```

Gantry can keep running. The command makes a new directory, for example `/var/backups/gantry/gantry-20261225T030000Z`, and prints what is in it as JSON. It exits with `0` when the backup is complete. A backup that fails is removed and never gets its final name.

| In the backup | Content |
| :--- | :--- |
| `gantry.db` | A consistent copy of the database |
| `filestore/`, `transfers/` | The stored files as they are on disk. They stay encrypted if encryption at rest is on. |
| `SHA256SUMS` | The digest of every file, in the format of `sha256sum`. You can check it without Gantry: `sha256sum -c SHA256SUMS` |
| `backup.json` | Time, version, number of files, the head of the audit log, and the identifier of the master key that is needed |

- **The keys are not in the backup.** Keep `gantry.master.key` and `agency_signing_key.pem` somewhere else. These are their names in the data folder. If your settings name other files, such as `/etc/gantry/master.key` and `/etc/gantry/signing.pem`, keep those.
- **Later backups are small and quick.** Stored files never change, so files that are already in the newest backup in the same directory are not copied again. They share their disk space (hard links), and you can still delete any backup without damage to the others. This needs a file system with hard links; otherwise everything is copied.
- **Run it as the user that Gantry runs as**, so that it can read the files. Only that user can read the backup.
- **`missing_files`** in `backup.json` lists files that the database names but that were no longer stored. A few can be there if submissions were deleted during the backup.
- If the machine stops in the middle of a backup, a directory `.gantry-….partial` stays behind. You can delete it.

### Let Gantry make them

Gantry makes backups by itself if you give it a folder. In containers that is the simplest way.

```bash
# On another disk than the data
GANTRY_BACKUP_DIR=/backups
# This is the default
GANTRY_BACKUP_EVERY_HOURS=24
# Older ones are deleted; 0 keeps all
GANTRY_BACKUP_KEEP=30
```

- The first backup is made at the start if the newest one in the folder is older than that, so a restart makes none too many.
- **Once a day, Gantry reads a new backup again** and compares every file with its digest, as `--verify-backup` does. A backup that fails is deleted, because it could not be restored. The next one copies every file again, in case a file was damaged that the backups share.
- **Old backups are deleted only after a new one was made.** That includes backups that you made in the same folder with `--backup`. Anything else in the folder stays.
- **Status** shows administrators when the last backup was made, and says why if one failed. Gantry tries again after an hour, and [mails](reference/CONFIGURATION.md#gantry_notify_smtp_addr-and-gantry_notify_smtp_from) the administrators once. The audit log has `backup.make`, and [metrics](reference/API_REFERENCE.md) have `gantry_backup_last_success_timestamp_seconds` and `gantry_backup_failed`. Let your monitoring tell you if the first is too long ago: that also works if Gantry does not run at all.
- The entry in the audit log has `sums_sha256`, the digest of `SHA256SUMS`. If the log goes to a SIEM, you can see there whether somebody changed a backup and its digests: `sha256sum SHA256SUMS` must give the same.
- The folder is still on the same machine, or connected to it. [Take the backups off the machine](#take-it-off-the-machine) too, to a place where nobody can change them.

### Every 45 minutes with systemd

The first backup is due five minutes after boot. Each subsequent backup is due 45 minutes after the previous start. This timer only creates local backups. Arrange [offsite copying](#take-it-off-the-machine) and verification separately. For a one-hour RPO, allow at most 15 minutes for scheduling delays, capture, copying and verification combined.

`Persistent=true` applies only to `OnCalendar` timers. After downtime, check the age of the latest verified offsite copy before accepting new work.

```ini
# /etc/systemd/system/gantry-backup.service
[Unit]
Description=Back up Gantry

[Service]
Type=oneshot
User=gantry
ExecStart=/usr/local/bin/gantry --data-dir /var/lib/gantry --backup /var/backups/gantry
```

```ini
# /etc/systemd/system/gantry-backup.timer
[Unit]
Description=Back up Gantry every 45 minutes

[Timer]
OnBootSec=5min
OnUnitActiveSec=45min

[Install]
WantedBy=timers.target
```

```bash
install -d -m 0700 -o gantry -g gantry /var/backups/gantry
systemctl enable --now gantry-backup.timer
```

### Docker Compose

The image contains the command. Mount a place for backups next to `/data` in `docker-compose.yml`. User `65532` has to be able to write to it:

```yaml
services:
  gantry:
    volumes:
      - gantry_data:/data
      - /srv/gantry-backups:/backups
```

```bash
install -d -m 0700 -o 65532 -g 65532 /srv/gantry-backups
docker compose up -d
docker compose exec gantry gantry --data-dir /data --backup /backups
```

Set `GANTRY_BACKUP_DIR: "/backups"` under `environment` to have them made every day.

### Take it off the machine

A backup on the same machine does not help when the machine is lost. Copy the finished directory to another place, encrypted, for example:

```bash
cd /var/backups/gantry
tar -cf - gantry-20261225T030000Z | zstd -T0 | age -r "<BACKUP_PUBLIC_KEY>" > /mnt/offsite/gantry-20261225T030000Z.tar.zst.age
```

### Delete old backups

Gantry deletes only the backups in `GANTRY_BACKUP_DIR`. This removes backups that are older than 30 days:

```bash
find /var/backups/gantry -mindepth 1 -maxdepth 1 -name 'gantry-*' -mtime +30 -exec rm -rf {} +
```

After a data spill, remove every backup that was made since the file arrived. See [Removing a File That Should Not Be Here](ADMIN_GUIDE.md#3-removing-a-file-that-should-not-be-here-data-spill).

### Without the command

If you use your own backup tool, stop Gantry, or copy in this order while it runs:

1. **The database first**, with `sqlite3 /var/lib/gantry/gantry.db ".backup '/path/gantry.db'"`. Never copy a live database with `cp` or `tar`.
2. **Then `filestore/` and `transfers/`.**

Files that arrive in between are then copied without being needed. In the opposite order, the database can name files that are not in the backup. *Versions of this guide before 25 December 2026 gave the opposite order. Backups made with those scripts can lack files that arrived while the backup ran; make a new backup.*

---

## 3. Recommended Backup Cadence & RPO / RTO Targets

| Deployment Tier | Backup | Copy off the machine | Keys & Config | Target RPO | Target RTO |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Standard Single-Node** | `--backup` every 45 min | After each backup | On creation & rotation (separate vault) | 1 hour | < 15 min |
| **Enterprise / Regulated** | `--backup` every 10 min | After each backup | HSM / KMS / offline break-glass escrow | 15 min | < 10 min |
| **Air-Gapped / High-Assurance** | `--backup` before every transfer cycle | Write-once or removable media | Dual-custody offline escrow | Per transfer cycle | < 30 min |

These are targets to plan with, not guarantees. How long a restore takes depends on how many files are stored and your disk speed: measure it on your own hardware when you test a restore.

For loss of the whole machine, count the time between captures **plus** the time to copy and verify the backup elsewhere. Schedule captures often enough to leave room for both steps. Alert when the newest verified offsite copy approaches the agreed recovery point objective (RPO). The built-in daily backup alone cannot meet an hourly target.

### Repeatable Restore-Time Drill (`scripts/backup-restore-drill.sh`)

Run [`scripts/backup-restore-drill.sh`](../scripts/backup-restore-drill.sh) to execute an automated, offline restore drill in an isolated temporary directory. It creates escrowed `gantry.master.key` and `agency_signing_key.pem` files, starts Gantry with `--encrypt-at-rest`, seeds a transfer, runs `--backup`, verifies `--verify-backup` and `SHA256SUMS`, restores into a fresh empty directory (`--restore`), confirms startup fails closed without `gantry.master.key`, restores the keys, verifies `--verify-audit-log`, restarts Gantry, and confirms sign-in, signing key identity, and the seeded transfer are intact.

Baseline measurement on 1 January 2027 (Apple Silicon Mac Studio, local SSD, debug build, baseline encrypted store with 1 seeded transfer):

| Step | Measured Time |
| :--- | ---: |
| Live online backup (`--backup`) | 67 ms |
| Backup verification (`--verify-backup` + `SHA256SUMS`) | 51 ms |
| Data restore into empty directory (`--restore`) | 55 ms |
| Key install, `--verify-audit-log`, and server ready (`/readyz`) | 580 ms |
| **Restore through readiness only** | **635 ms** |

For a larger 550 MB store (21,700 transfers, 157 MB SQLite database), backup took 0.7 s and verification took 1.2 s (see [Deployment Guide](admin/deployment-guide.md#how-big-the-server-has-to-be)). Always re-run the drill on your own target disk with representative archive sizes before committing to a production RTO.

### Promote a warm standby

Gantry runs on **one active server**. Keep a second host ready with the same build, configuration and scanner data, its own empty data directory and Gantry stopped. Keep Helm at one replica. Promotion is manual.

1. **Prepare.** Agree with the service owner on maximum outage (RTO) and data loss (RPO). Schedule encrypted copies outside the primary failure domain. Record capture times, backup manifest digests, signing identity, accepted transfer IDs and times, revocations and receiver acknowledgements independently of the primary. Assign a recovery lead and a separate key custodian.
2. **Start the clock at loss of service.** Block traffic, storage access, jobs, deliveries and automatic restart on the old server. Confirm independently that it cannot write or send and record when isolation was confirmed. A timeout alone proves nothing. If isolation is uncertain, leave the standby stopped.
3. **Choose a recovery point.** The primary may have accepted writes after clients lost contact. Measure the interval from capture to the later of confirmed isolation and the last independently recorded accepted write. If the write record is incomplete, use confirmed isolation. Evidence of writes after isolation means you must stop and recheck isolation.

   Compare the manifest with the independent record and run `--verify-backup` on the standby. Inspect `missing_files` in the printed manifest even if verification passes. Match each entry to a documented deletion. If any entry is unexplained or no verified copy meets the agreed RPO, stop and escalate to the service owner before restoring.

   [Restore](#4-check-and-restore) the newest suitable copy and install the corresponding keys. Keep clients, scheduled work and external destinations isolated throughout validation.
4. **Reconcile before routing.** Check the audit chain, signer, restored bytes and receipts. Reapply access changes since capture and prove revoked access fails. Check held files stay unavailable. Compare missing IDs, incomplete scans, approvals, deliveries and channel sequences with independent records. Hold uncertain work for review. A missing acknowledgement alone is insufficient reason to resend.
5. **Test the route.** Switch a test client, sign in, retrieve a newly approved file, verify its receipt and confirm a new held file cannot be downloaded. Stop the clock. Record elapsed time, backup age, missing IDs and the interval between the last recovered and last accepted transfer. Obtain sign-off on any loss before reopening normal traffic and delivery.
6. **If checks fail, keep traffic stopped.** Isolate the replacement before considering a return to the old server. Once the replacement has accepted writes, treat it as authoritative. Reconcile outstanding work and rebuild the old host as a standby from a fresh verified backup. Never combine two diverged databases.

### Local two-VM drill

On 2 January 2027, two disposable Linux arm64 VMs on **one physical machine** ran the same Gantry build (`491b368`) on separate virtual disks. Each service had loopback access only. The standby had the binary, backup copies and separately staged test keys before the outage. The encrypted store contained synthetic text files. The selected backup was 1,135,752 bytes.

To repeat the exercise, release one file and take a backup. Wait 16 seconds, submit one file for review, release another and take a second backup. Copy both to the standby. Then release a fourth file and disable a test account. Record the changes outside the server. Pause the primary process to simulate a timeout. Confirm the standby stays offline until the primary is fenced. In this run the operator script removed the primary container and verified it was gone. Apply the procedure above using a **15-second test limit** for backup age.

| Milestone | Elapsed from simulated outage |
| --- | ---: |
| Primary timed out, promotion refused | 1.240 s |
| Primary confirmed isolated | 1.304 s |
| Restore and isolated checks complete | 1.701 s |
| Fresh client sign-in, release and hold checks complete | **1.977 s** |

Both backups passed integrity checks in 13 ms combined. At outage onset the copies were 16.882 s and 0.832 s old. Adding the 1.304 s to confirmed isolation gives approximately 18.186 s and 2.136 s respectively. The older copy exceeded the 15-second limit at both points. The drill used the newer copy. Restore took 8 ms and startup to readiness took 72 ms. These durations are included in the elapsed times above.

**Three of four accepted transfers returned.** Both restored releases matched their original bytes and signed receipts. The held download returned HTTP 403. The fourth transfer returned HTTP 404. Its acceptance came **0.492 seconds** after the last recovered acceptance. The restored account was active again. The drill reapplied the revocation and confirmed sign-in failed before the client test.

This single local run measures a scripted recovery with pre-staged data. It gives no production recovery guarantee. Before agreeing to client targets, repeat on independent hosts with representative volumes, real key retrieval, operator response, routing, Entra sign-in and MFA, scanners and an isolated receiving system. Check delivery exactly once against the receiver's records. The local client used the API directly. The drill used local accounts with antivirus and the sandbox disabled. It did not test external delivery.

> **Retention Tip:** Gantry's built-in expiry housekeeping automatically purges expired submissions and orphaned filestore blobs according to your retention window. Align backup retention with your agency's legal/audit retention policy (for example, 30 daily + 12 monthly encrypted backups).

---

## 4. Check and Restore

### Check a backup

```bash
sudo -u gantry /usr/local/bin/gantry --verify-backup /var/backups/gantry/gantry-20261225T030000Z
```

This reads every file and compares it with its digest, checks the database, and checks the hash chain of the audit log. It needs no key and changes nothing. It exits with `0` if the backup can be restored and with `1` if not, and says what is wrong. Run it on the copy that you would restore from.

A successful check can still report files already missing at capture. Inspect `missing_files` in the printed manifest and confirm each deletion against independent records. Stop and escalate any unexplained gap before restoring.

The digests find damage. They do not prove who made the backup: somebody who can write to it can also write new digests. Keep backups where the administrators of Gantry cannot change them, or sign them.

### Restore

```bash
# 1. Stop Gantry, and keep what is there until the restored system works
systemctl stop gantry
mv /var/lib/gantry /var/lib/gantry.old
install -d -m 0700 -o gantry -g gantry /var/lib/gantry

# 2. Check and restore. The data directory must be empty; nothing is overwritten.
sudo -u gantry /usr/local/bin/gantry --data-dir /var/lib/gantry --restore /var/backups/gantry/gantry-20261225T030000Z

# 3. Put the keys back from where you keep them, if they were in the data folder. Otherwise see below.
install -m 0600 -o gantry -g gantry /escrow/gantry.master.key /var/lib/gantry/gantry.master.key
install -m 0600 -o gantry -g gantry /escrow/agency_signing_key.pem /var/lib/gantry/agency_signing_key.pem

# 4. Check, and start
sudo -u gantry /usr/local/bin/gantry --data-dir /var/lib/gantry --verify-audit-log
systemctl start gantry

# 5. After a few seconds: this ends without an error when Gantry is ready
sudo -u gantry /usr/local/bin/gantry --data-dir /var/lib/gantry --healthcheck
```

**If `/etc/gantry/gantry.env` has `GANTRY_MASTER_KEY_FILE` and `GANTRY_SIGNING_KEY_FILE`,** Gantry takes the keys from there and not from the data folder. Leave out step 3 if they are still in place. On a new machine, put them there instead, under the names in your settings:

```bash
install -m 0640 -o root -g gantry /escrow/master.key /escrow/signing.pem /etc/gantry/
```

If the backup is encrypted, the command names the master key that is needed. The key files can also be in the data directory before you restore.

With Docker Compose, restore into a new, empty volume:

```bash
docker compose stop gantry
docker compose run --rm -v gantry_restored:/data gantry --data-dir /data --restore /backups/gantry-20261225T030000Z
```

Then put the keys into the new volume. The image has no shell, so another one does it, and gives them to the user of Gantry (`65532`). With the wrong owner, Gantry cannot start:

```bash
docker run --rm -v gantry_restored:/data -v /escrow:/escrow:ro alpine sh -c \
  'cd /escrow && for key in gantry.master.key agency_signing_key.pem; do [ ! -f $key ] || install -m 0600 -o 65532 -g 65532 $key /data/; done; ls -l /data'
```

**Look whether the list has your keys.** If Docker runs in a virtual machine, it may not see the folder `/escrow`, and then nothing is copied. Without the right master key, Gantry does not start, and its log names the one that is missing. **Without the signing key, it starts, and makes a new one:** compare the public key under `/api/v4/system/audit/verify` with the one that you know, or nobody can check your old receipts and reports with it.

Compose puts the name of the project in front of the names of its volumes. `docker volume ls` shows the right one. Use it for `/data` in `docker-compose.yml`, as `external: true`, and start Gantry.

**Test a restore every quarter** on another machine or into another directory. A backup that was never restored is a hope, not a backup. Give the test a network without your mail server and your connectors, so that nothing real happens.

**Approved mails are not sent again by themselves.** A backup can have mails in it that were approved and still waited for the mail server. By now, they have mostly arrived. So at the first start after `--restore`, they go back under **Transfers → Quarantine**, with a note, and the administrators get a mail if [notifications](reference/CONFIGURATION.md#gantry_notify_smtp_addr-and-gantry_notify_smtp_from) are set up. In any case, **Overview** says to every reviewer how many come from a backup. Ask the recipients, approve those that are missing, and reject the others. If you restored without the command, by copying the files, Gantry cannot know that, and sends them.

**What was decided after the backup is open again:** held files and mails that somebody approved or rejected since wait once more. Mails among them have a note that they may have arrived. Compare with your SIEM or the mailboxes before you approve one a second time.

**What was ended after the backup can work again.** Before letting people and partners in, compare the restored records with the events your SIEM received after the backup. Reapply revocations and account changes. If audit forwarding was off, use a separate audit export or your change records.

- Check revoked links and [stopped partners](reference/console/transfers.md#stopped-partners) against `share.revoke`, `transfer.links_ended` and `partner.stop`.
- Check disabled, deleted and inactive accounts against `user.update`, `user.delete` and `user.unused`.
- A previous password or authentication method may work again. Check `user.password_change`, `user.mfa.reset`, `auth.passkey.remove`, `auth.apikey.create` and `auth.apikey.delete`. Disable affected accounts until credentials and access have been checked.
- Look for successful `auth.mfa_enabled` and `auth.passkey.add` events. Enabling authenticator codes or adding a first passkey (`is_first` is `true`) revokes the user’s API keys. A restore can bring those keys back and remove the new sign-in method. Delete any restored keys that enrolment revoked. Check for used recovery codes below before asking users to set up missing sign-in methods again.

**Reset restored accounts before reopening access.** A restore can make a used recovery code valid again. Keep normal access closed during recovery.

1. Check successful `auth.login` events with `second_factor` set to `recovery_code`, as well as `auth.passkey.add`, `auth.passkey.remove` and `auth.mfa_disabled`. These events help identify affected users. Even a complete audit log cannot prove that a code went unused. Starting passkey registration can consume a code without recording a successful `auth.passkey.add` if the user never finishes.
2. **Reset every restored account unless independent records rule out recovery-code use for that account since the backup.** Verify the user’s identity. Have another administrator open [Users → Edit an account](reference/console/users.md#edit-an-account) and click **Reset** beside **Two-factor authentication**. Reset removes all authenticator and recovery codes, passkeys, sessions and API keys. Follow the [administrator recovery procedure](PASSKEYS.md#if-somebody-loses-their-passkey) if two approvals are required or no other administrator can reset the account.
3. Verify each user’s identity before granting controlled access to [set up their required sign-in methods again](reference/console/account.md#two-factor-authentication). Have them discard the old recovery codes, store the new set securely and confirm a fresh sign-in before reopening normal access.

**Reimport [vulnerability data](reference/console/gatekeeper.md#vulnerability-data).** The backup excludes the `advisories/` directory. Under **Gatekeeper → Vulnerability data**, import the OSV ZIP files for each ecosystem you use and check **Data from** before resuming package checks.

**Give a restored [diode sender](DIODE_INTEGRATION.md) a new channel name.** Its saved counter can reuse numbers already received since the backup. Agree on a fresh `channel_id` with the receiving administrator, verify the trusted sender key and check that the first new bundle arrives. Keep the old channel history for reconciliation.

### Post-Restore Verification Checklist
1. `gantry --data-dir "$DATA_DIR" --verify-audit-log` exits `0` (the hash chain of the audit log is unbroken).
2. `gantry --data-dir "$DATA_DIR" --healthcheck` exits `0`, run as the user that Gantry runs as (Gantry answers, and its database and filestore are there).
3. `gantry --sandbox-selftest` exits `0` (the worker sandbox works, on Linux).
4. Log in as an administrator, open **Clean & transfer → Policies** and **System → Status**, and run a test file through **Clean file**.
5. Compare the restored audit log with your SIEM or separate records. Confirm that affected users have replaced their recovery codes and re-enrolled required sign-in methods. Check that revoked API keys are gone.
6. Open **Transfers → Quarantine**, and decide about the mails with the notes `This mail was approved before, …` and `This mail comes from a restored backup. …`.

---

## 5. Common Pitfalls to Avoid

- **Copying a live `gantry.db` with `cp` or `tar`:** the copy can be damaged or lack the last changes. Use `--backup`, or stop Gantry first.
- **Copying the files before the database:** the backup can lack files that the database names. Use `--backup`, or copy the database first.
- **Mixing an old database with a leftover `gantry.db-wal`:** restore into an empty directory. `--restore` insists on it.
- **Forgetting `gantry.master.key`:** with `GANTRY_ENCRYPT_AT_REST=true`, stored files and secrets (`user_mfa`, `siem_sinks`, `sso_providers`, `tip_connectors`) cannot be read without the exact original key. Gantry refuses to start in that case and names the key it needs, rather than making a new one.
- **Changing the master key and forgetting the old one:** a backup needs the key of its time. `backup.json` names it. See [Changing the master key](reference/CONFIGURATION.md#changing-the-master-key).
- **Keys and data in one place:** keep `gantry.master.key` and `agency_signing_key.pem` away from the backups.
- **Restoring deleted files:** a backup still has what was deleted after it was made. After a restore, delete it again. Rejected files are in every backup from the days that they were kept (`GANTRY_REJECTED_DAYS`), and go only when that backup does.
