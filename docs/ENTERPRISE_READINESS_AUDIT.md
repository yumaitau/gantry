# Enterprise and government readiness

What a security or procurement team would find missing in Gantry today, and what they would find in place. Every line was checked against the code on 24 December 2026. Passkeys, backups, two administrators, the reviews of roles and logs, and the packages for Kubernetes, systemd, and offline installation were added on 28 December.

This is the project's own assessment. It is not an accreditation, and nobody outside the project has reviewed it.

## Summary

Gantry can be evaluated and piloted now, on a single server. These three things stand between it and a production purchase by a government agency or a large enterprise:

1. **No independent assurance.** There has been no outside penetration test and no IRAP assessment.
2. **No high availability.** It runs as one server, with SQLite and local disk.
3. **No SAML, and no direct Active Directory connection.** Sign-in uses OpenID Connect.

## Gaps

### Must be closed for most production purchases

| Gap | Detail |
| :--- | :--- |
| Penetration test and IRAP assessment | Both need accredited assessors. The [ISM controls matrix](ISM_CONTROLS_MATRIX.md), the [penetration test preparation pack](PENTEST_PREP.md), and `scripts/generate-assurance-bundle.sh` give them a starting point. |
| High availability | One SQLite writer and one local file store (`LocalFileStore` is the only `BlobStore`). Live events, rate limits, and sign-in throttling are held in memory. Several servers would need a shared database, shared storage, and a shared queue; see the [high-availability architecture design](HA_ARCHITECTURE_DESIGN.md) for the planned migration path. |
| Recovery is manual | Gantry can make a [backup](BACKUP_AND_DR.md) every day by itself, and check it (`GANTRY_BACKUP_DIR`). Offsite copies, restore (`--restore`), and failover to a warm-standby server are operator procedures. [`scripts/backup-restore-drill.sh`](../scripts/backup-restore-drill.sh) provides a repeatable restore-time drill. |

### Likely to be raised

| Gap | Detail |
| :--- | :--- |
| SAML and LDAP | Not built in natively. An identity provider that speaks OpenID Connect can stand in front of either; see [SAML 2.0 and Active Directory via an OIDC broker](SSO_SAML_AD_BROKER.md) for Entra ID, Keycloak, and AD FS guides. |
| Phishing-resistant MFA | Local accounts can use [passkeys](PASSKEYS.md) since 28 December 2026, but nobody has tried them with a physical security key or a phone yet. There are no smart cards. Single sign-on can require them at the identity provider. |
| MFA and single sign-on | `GANTRY_REQUIRE_MFA` relies on the identity provider for people who use single sign-on. If the provider's tokens do not say that a second factor was used, an administrator has to vouch for it. |
| Bootstrap password | A generated one has to be changed at the first sign-in. One given as `GANTRY_ADMIN_PASSWORD` does not, because scripts may sign in with it. |
| Sandbox | File parsers run with system call filtering (seccomp) and resource limits, but without Landlock or a separate network namespace. Some simple reading [still happens in the main process](ADMIN_GUIDE.md#2-kernel-enforced-parser--cdr-sandboxing-seccomp-bpf--setrlimit-on-by-default), in Rust and with limits. |
| Kubernetes and offline installation | There is a [Helm chart](KUBERNETES.md), and a [service for systemd and an archive for networks without internet](LINUX_AND_OFFLINE.md) since 28 December 2026. They were tried on throwaway machines, not yet in an agency's cluster. There are no `.deb` or `.rpm` packages and no operator. OpenShift has not been tried. |
| Vulnerability data | For networks without internet, administrators [import the files of OSV](reference/console/gatekeeper.md#vulnerability-data). OSV does not sign them, so nobody can check who made them. |

### Limits of the content checks

[The assurance matrix](ASSURANCE_MATRIX.md) lists these. The main ones:

- Text recognition reads printed English. It misses some words and does not read handwriting.
- Malware detection is only as good as the engines and rules you connect.
- ICAP checks what files say only on uploads, and only if you name an upload policy.

## In place

| Area | What exists | Turned on by default |
| :--- | :--- | :--- |
| Sign-in | OpenID Connect with PKCE for Entra ID, Okta, Keycloak, and others; passkeys; TOTP with recovery codes; sessions that end after 15 minutes without activity | Yes |
| Encryption in transit | TLS 1.2 and 1.3, or only 1.3, for the console, API, and ICAP; client certificates; syslog over TLS | When you supply certificates |
| Encryption at rest | AES-256-GCM for stored files and secrets; optional FIPS 140-3 build | No: `--encrypt-at-rest` |
| Audit log | Hash-chained, protected from changes by database triggers, verifiable offline, and exported with a signature | Yes |
| Recovery from crashes | Interrupted scans resume at start-up; SIEM events are retried and kept if they cannot be delivered | Yes |
| Failing safely | Files are held if an antivirus engine, rule, or content check cannot finish | Yes |
| Separation of duties | Nobody can approve their own transfer; up to 10 approvers can be required | Yes |
| Changes to the rules | A second administrator [approves](reference/console/changes.md) changes to policies, accounts, sign-in, scanners, and where the logs go | No: `GANTRY_TWO_ADMINISTRATORS` |
| Review of access | Accounts that nobody uses are turned off, and roles end unless another administrator confirms them | No: `GANTRY_DISABLE_UNUSED_DAYS`, `GANTRY_CONFIRM_ROLES_DAYS` |
| Review of transfers | [A monthly check](LOG_CHECKS.md) compares each transfer with the audit log and the rules, and ends in a signed report | Yes, but somebody has to do it |
| Backups | One each day, checked, with a mail to the administrators if one fails | No: `GANTRY_BACKUP_DIR` |
| Australian content | PSPF and ISM markings and caveats; ABN, ACN, BSB, TFN, Medicare, and passport numbers | Markings: `--classification-preset au-pspf-ism` |
| Supply chain | Image scanning, component list, and build provenance in CI; pinned actions; licence and advisory checks | Yes |
| Evidence | Formal proofs of the core rules, fuzzing of the file parsers, and tests of every release path | Always on |
| Pilot and operations | [30-day pilot pack](PILOT_PACK.md) with scripted clean install, [hardening guide and operator runbook](HARDENING_AND_RUNBOOK.md) (including Microsoft Sentinel SIEM setup), and [vulnerability disclosure policy](../SECURITY.md) | Docs and scripts included |
