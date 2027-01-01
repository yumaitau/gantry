# Security Policy

Gantry processes actively hostile, untrusted files (malware samples, exploit documents, polyglots, archive bombs) alongside sensitive threat intelligence marked up to `TLP:RED` and Australian `PROTECTED`. We take security vulnerabilities in Gantry seriously and appreciate responsible, coordinated disclosure.

---

## Supported Versions

Gantry is currently in pre-1.0 development (`0.1.x`). Security fixes are applied to the `main` branch and included in the latest signed release.

| Version | Supported |
| :--- | :---: |
| `main` / latest `0.1.x` | Yes |
| Older commits / snapshots | No |

---

## Reporting a Vulnerability

**Please do NOT report security vulnerabilities through public GitHub issues, pull requests, or discussions.**

### How to Report

Email the maintainer directly:

- **Email:** `justin@yumait.com.au`
- **Subject prefix:** `[SECURITY][Gantry]`

If you require encrypted transmission for a sensitive proof of concept, send an initial email with the subject `[SECURITY][Gantry] Encrypted report request` (no exploit details in plain text) to arrange a PGP key or encrypted transfer channel.

### What to Include in Your Report

To help us reproduce and remediate the issue quickly, please include:

1. **Affected component:** Crate, endpoint, CDR rebuilder (PDF / OOXML / ODF / Image / HTML / SVG / Markdown / CSV / RTF / Email / Media / CAD / AI models / ZIP), ICAP handler, SMTP gateway, MFT connector, MCP tool, YARA engine, or frontend view.
2. **Version / commit:** Output of `gantry --version` or the exact Git commit SHA.
3. **Impact assessment:** What an attacker can achieve (for example CDR active-content bypass, `TLP:RED` or `PROTECTED` clearance leakage, RBAC/MFA/Entra ID SAML/API-key bypass, sandbox escape, parser DoS, SSRF, XSS, or RCE).
4. **Reproduction steps / minimal PoC:** Commands, HTTP/ICAP/SMTP/MCP requests, or synthetic proof-of-concept file.
5. **Configuration context:** Relevant flags or environment variables (for example `--cdr-sandbox`, `--classification-preset`, custom CDR policy, reverse proxy headers).

### Safe Handling of Proof-of-Concept Malware or Exploit Samples

- **Do not attach live, unencrypted malware** to public issues or unencrypted emails.
- Prefer minimal, benign synthetic PoCs (for example a harmless PDF with `/JavaScript` or an OOXML file with a benign macro stream) that demonstrate the bypass or parser bug without weaponised payloads.
- If a malicious sample is necessary to reproduce a CDR or parser vulnerability, package it in a **ZipCrypto-encrypted ZIP using the standard password `infected`** or CSE **CaRT v1** format and ask by email how to transmit it safely.

---

## Response and Coordinated Disclosure Timeline

We aim to meet the following response targets:

| Milestone | Target |
| :--- | :--- |
| Initial acknowledgement | Within **48 hours** |
| Triage and severity assessment | Within **5 business days** |
| Status updates during remediation | At least every **7 days** |
| Coordinated disclosure window | **90 days** from report (or earlier once a fix is released and agreed upon) |

For Critical vulnerabilities (such as remote code execution, sandbox escape, CDR fail-open bypass, authentication/RBAC bypass, or `TLP:RED` / `PROTECTED` data exfiltration), we prioritise an expedited patch and signed release.

### Safe Harbour

We will not pursue legal action against researchers who conduct good-faith security research against their own local Gantry instances, follow this disclosure policy, avoid accessing or modifying third-party data, and give us a reasonable window to remediate before public disclosure.

With your permission, we will credit you in `CHANGELOG.md` and the release notes.

---

## Security Scope

### In Scope

Vulnerabilities in Gantry's codebase or default container/Helm/systemd packaging, including:

- **CDR sanitisation bypasses:** Active content, scripts, macros, embedded objects, XXE, external links, or polyglot payloads surviving CDR and returned as clean under `Disallow` or `Sanitise` policy rules.
- **Classification and clearance bypasses:** Any path allowing a lower-clearance user (for example `TLP:CLEAR` or `OFFICIAL`) to read, infer, search, stream via WebSocket/MCP, or trigger workflows on higher-clearance data (`TLP:AMBER+STRICT`, `TLP:RED`, `PROTECTED`), or outbound leakage of restricted samples/hashes to external connectors.
- **Authentication, session, MFA, Entra ID SAML, and RBAC flaws:** Bypassing Argon2id login, TOTP/passkey MFA, Entra ID SAML validation, session cookies, API key ACLs (`R`/`W`/`E`), `WorkerAuth` (`/api/v1/service/*`), Separation of Duties, two-administrator approval, or admin-only routes (`/api/v4/system/*`, `/metrics`).
- **Web and protocol security:** CSRF, stored/reflected XSS, CSP violations, unsafe inline rendering of untrusted samples, RFC 3507 ICAP smuggling, or SMTP gateway bypasses.
- **Host, sandbox, and network isolation:** Sandbox escape from `--cdr-worker` / `--parser-worker` / `--check-worker`, arbitrary file read/write, Zip Slip / symlink traversal, or SSRF to cloud metadata or internal services via SIEM sinks or external connectors.
- **Denial of Service bypassing documented limits:** Memory/CPU exhaustion escaping `--cdr-sandbox` / `SysPolicyLimits`, unbounded Lucene/YARA backtracking, or slow-sink stalls affecting the main pipeline.

### Out of Scope / Operator Responsibilities

The following are deployment misconfigurations rather than vulnerabilities in Gantry itself:

- Exposing `--no-auth` / `GANTRY_NO_AUTH=true` to untrusted networks.
- Running in production with a weak or well-known `GANTRY_ADMIN_PASSWORD` (for example `gantry-admin`, which Gantry refuses on non-loopback binds), or leaving a generated `bootstrap-admin-password.txt` unrotated in the data directory.
- Running without TLS termination on untrusted networks (or without `GANTRY_COOKIE_SECURE=true` / `X-Forwarded-Proto: https`).
- Disabling `--cdr-sandbox` when processing untrusted files, or relaxing `SysPolicyLimits` to unsafe values.
- Exposing `/metrics` via `--metrics-public` on public networks.
- Compromised administrator credentials or intentionally configured malicious external workers / SIEM endpoints (except where Gantry's documented path-confinement or SSRF controls should block them).

---

## Security Architecture and Hardening Resources

- [**Living Threat Model**](THREAT_MODEL.md): Assets, actors, trust boundaries, threats and controls, and STRIDE posture.
- [**Full STRIDE Audit and Remediation Ledger**](docs/THREAT_MODEL.md): Detailed threat register, residual main-process parsing risks, and historical security remediations.
- [**Hardening Guide and Operator Runbook**](docs/HARDENING_AND_RUNBOOK.md): Production hardening settings, upgrades, backups, key rotation, and Microsoft Sentinel setup.
- [**Penetration Test Preparation Pack**](docs/PENTEST_PREP.md): Attack surface inventory, test account matrix, and engagement scoping checklist for external assessors.
- [**Hardened Container Deployment**](docker-compose.yml): Non-root user (`uid 65532`), `cap_drop: ALL`, `no-new-privileges:true`, and `GANTRY_CDR_SANDBOX=true` enabled by default.
- **Automated Supply-Chain Checks:** On every change, CI runs `cargo audit --deny warnings` (see [the reasons for the two advisory exceptions](docs/SECURITY_ASSURANCE.md#how-it-is-made)), `npm audit --audit-level=high`, air-gap font verification, Verus formal proofs, and live container security-header smoke tests (see [.github/workflows/ci.yml](.github/workflows/ci.yml)).
