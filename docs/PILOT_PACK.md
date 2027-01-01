# 30-Day Pilot Pack

A self-contained guide for evaluating Gantry over 30 days on a single server, proving that every security control behaves as documented, and producing a written go/no-go decision at the end of the pilot.

## What You Need

- One dedicated Linux host or VM (4 CPU cores, 8 GiB RAM, 100 GiB local disk; Debian 12, Ubuntu 24.04, or RHEL 10, or Docker 24+ on Linux). Do not place SQLite on NFS or SMB.
- A Gantry release archive or container image verified with `cosign verify` (see [Releases](RELEASES.md#check-what-you-downloaded)).
- An antivirus engine: ClamAV (`clamd`) or an ICAP antivirus scanner. (The automated install script can run an isolated pre-flight check without antivirus, but connect a real engine before putting agency files through the pilot.)
- A test [Microsoft Entra ID SAML application](ENTRA_SAML.md) or local test accounts with passkeys/TOTP.
- Optional for Weeks 2 to 4: a non-production Microsoft Sentinel workspace (or syslog server) and a test mail relay or Squid proxy.

## Part 1: Scripted Clean Install and Baseline Verification

Before starting, agree on the [gateway checks](GATEWAY_CHECKS.md) and use the [pilot procurement checklist](PILOT_CHECKLIST.md) to record build, assurance and recovery evidence.

Choose a worked route for an [upload portal](PORTAL_PILOT.md) or [separate client installations](PROVIDER_OPERATIONS.md).

Every step below uses only the checked-in scripts and documentation.

### Option A: Automated Local Pilot Install (`scripts/pilot-install.sh`)

If you have downloaded and extracted the Linux release archive (or built `gantry` from source):

```bash
# With ClamAV running at 127.0.0.1:3310 (recommended):
./scripts/pilot-install.sh \
  --dir /srv/gantry-pilot \
  --bin /usr/local/bin/gantry \
  --port 8443 \
  --clamd 127.0.0.1:3310

# Or for an isolated pre-flight check without ClamAV (stops when done):
./scripts/pilot-install.sh \
  --bin /usr/local/bin/gantry \
  --stop-after-test
```

The script automatically:

1. Generates escrowed `gantry.master.key`, `agency_signing_key.pem`, and a random admin password under `<pilot-dir>/escrow/` (mode `0600`).
2. Runs `gantry --sandbox-selftest` and all four Linux seccomp-bpf breakout probes (`open`, `socket`, `exec`, `signal`, verifying exit code `159` on Linux).
3. Starts Gantry with `--encrypt-at-rest` and the `au-pspf-ism` classification preset.
4. Verifies `/readyz` and `gantry --healthcheck`.
5. Mints a scoped `R`+`W` API key, runs all 15 automated checks in [`scripts/acceptance-test.py`](../scripts/acceptance-test.py) (saving JSON evidence under `<pilot-dir>/reports/`), and revokes the temporary key.
6. Verifies the hash-chained audit log (`--verify-audit-log`) and creates and verifies an initial backup (`--backup` and `--verify-backup`).

### Option B: Docker Compose Pilot Install

For a containerised pilot with ClamAV included:

```bash
# 1. Verify the signed image first
VERSION=0.1.5
SIGNER="https://github.com/yumaitau/gantry/.github/workflows/release.yml@refs/tags/v$VERSION"
cosign verify \
  --certificate-identity "$SIGNER" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  "ghcr.io/yumaitau/gantry:$VERSION"

# 2. Prepare keys in a separate escrow directory
mkdir -p /srv/gantry-escrow /srv/gantry-backups
chmod 700 /srv/gantry-escrow /srv/gantry-backups
openssl rand -hex 32 > /srv/gantry-escrow/gantry.master.key
openssl genpkey -algorithm ed25519 -out /srv/gantry-escrow/agency_signing_key.pem
chmod 600 /srv/gantry-escrow/gantry.master.key /srv/gantry-escrow/agency_signing_key.pem

# 3. Start Gantry using docker-compose.yml (adjust env vars for TLS, ClamAV, and backups)
docker compose up -d

# 4. Run the sandbox self-test inside the container
docker compose exec gantry /usr/local/bin/gantry --sandbox-selftest
for probe in open socket exec signal; do
  docker compose exec gantry /usr/local/bin/gantry --sandbox-selftest --sandbox-selftest-probe "$probe"
  echo "$probe: exit $?"
done
```

Then run [`scripts/acceptance-test.py`](../scripts/acceptance-test.py) as documented in [Acceptance Test](ACCEPTANCE_TEST.md#3-send-samples-through-it).

### Negative and Fail-Closed Verification

Before moving to Week 1 user testing, prove the acceptance test actually catches misconfigurations:

1. **Marking policy negative check**: Re-run `scripts/acceptance-test.py` with `--protected-marking OFFICIAL`. It must report two failures (proving marked files are blocked only when policy forbids them).
2. **Scanner-down fail-closed check**: Stop ClamAV (or block port 3310) and re-run `scripts/acceptance-test.py --scanner-is-down`. Every file, including harmless text and PDFs, must be held rather than released. Restart ClamAV and confirm normal checks pass again.
3. **Restore-time drill**: Run `./scripts/backup-restore-drill.sh /usr/local/bin/gantry` and record the measured backup, verification, and restore times.

## Part 2: 30-Day Pilot Schedule

**Week 2 sign-in prerequisite.** The 0.1.5 verification example above predates [Entra ID SAML](ENTRA_SAML.md). For the SAML exercise choose a build containing this change and record the verified version and commit. On 0.1.5 use local accounts and mark the SAML exercise as untested.

| Week | Focus | Concrete Activities | Evidence Produced |
| :--- | :--- | :--- | :--- |
| **Week 1** | Isolated verification and document fidelity | Complete Part 1 clean install; run `scripts/cdr-gauntlet.py` on 50 to 200 real sanitised agency documents (PDF, Word, Excel, PowerPoint, images, ZIPs); have business owners open cleaned copies and flag formatting issues; tune custom CDR policy if needed. | Signed release verification log, `acceptance-*.json`, `cdr-gauntlet` JSON report, document usability notes. |
| **Week 2** | Identity, governance, and SIEM | Connect Microsoft Entra ID SAML; enrol MFA/passkeys; turn on `GANTRY_REQUIRE_MFA=true` and `GANTRY_TWO_ADMINISTRATORS=true`; configure Microsoft Sentinel or syslog sink (`GANTRY_SIEM_AUDIT_EVENTS=true`); onboard 10 to 25 pilot users across `submitter`, `approver`, and `auditor` roles. | SAML sign-in audit entries, Sentinel `GantryEvents_CL` query screenshot, role mapping table. |
| **Week 3** | Channel integration and failure drills | Route a pilot mail domain (SMTP) or test proxy (ICAP) or test partner upload link through Gantry; run the antivirus-outage drill, the audit-tamper test on a copied database, the network egress `tcpdump` check, and a full restore drill onto a clean host/directory. | Fail-closed drill log, `tcpdump` egress capture, measured RTO from `backup-restore-drill.sh`. |
| **Week 4** | Audit review and go/no-go | Have an independent pilot auditor run the [monthly log check](guides/12-monthly-log-check-and-audit.md) and export the signed report; review latency, hold rates, and reviewer turnaround; compile gaps against [Enterprise and Government Readiness](ENTERPRISE_READINESS_AUDIT.md). | Signed log-check report, pilot scorecard (table below), production readiness recommendation. |

## Part 3: Measurable Pilot Success Criteria

Record Pass or Fail against each criterion at Day 30. Any failure in rows 1 to 6 blocks production go-live until resolved.

| # | Criterion | Target Measure | How to Verify |
| :--- | :--- | :--- | :--- |
| 1 | Release provenance | 100% of binaries/images pass `cosign verify` and `SHA256SUMS` check | [Releases](RELEASES.md#check-what-you-downloaded) |
| 2 | Linux sandbox enforcement | `seccomp_supported: true`; all 4 breakout probes exit `159`; `open-for-pictures` prints `refused` | `gantry --sandbox-selftest` |
| 3 | Automated acceptance suite | 15/15 checks pass with real antivirus connected; 2 expected failures on negative marking check; 100% held on `--scanner-is-down` | `scripts/acceptance-test.py` |
| 4 | Separation of duties and two-admin control | Submitter cannot self-approve transfers; single admin cannot change CDR/SIEM/SSO policy when `GANTRY_TWO_ADMINISTRATORS=true` | Acceptance check + manual two-admin change in **Changes** |
| 5 | Tamper-evident audit and SIEM delivery | `--verify-audit-log` exits `0`; modified copy exits `1`; 0 dropped SIEM events (`gantry_siem_sink_events_total{status="dropped"} == 0`) | `gantry --verify-audit-log` + SIEM query |
| 6 | Measured backup and restore RTO | Full restore onto an empty directory completes within your agency's RTO target (typically under 15 minutes); restored signing key and audit chain match | `scripts/backup-restore-drill.sh` and clean-host restore |
| 7 | Document usability after CDR | >= 95% of routine agency PDF and Office documents remain readable and fit for business use after `default` or custom policy cleaning | `scripts/cdr-gauntlet.py` + pilot user review |
| 8 | Processing latency | Median < 1 s for Office/PDF, p95 < 10 s for mixed traffic including scans under pilot load | Gantry metrics and `docs/admin/deployment-guide.md` baseline |
| 9 | Outbound network confinement | Zero unexpected outbound connections observed during `tcpdump` capture | [Acceptance Test step 7](ACCEPTANCE_TEST.md#7-watch-the-network) |
| 10 | Operator readiness | At least two administrators and two approvers have completed a full backup restore, MFA reset, and quarantine review without vendor assistance | Pilot sign-off log |

## Clean-Install Verification Record

Following only the commands in Part 1 (`scripts/pilot-install.sh --stop-after-test`), the clean-install workflow is verified end-to-end against each release candidate (escrowed key generation, encrypted startup, `/readyz`, `--healthcheck`, API key creation, all 15 `scripts/acceptance-test.py` checks, audit log chain verification, and verified backup creation). See the release notes in `CHANGELOG.md` and `docs/BACKUP_AND_DR.md` for measured timings.
