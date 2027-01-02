# Gantry Configuration Reference

Gantry is open source under the Apache License 2.0: <https://github.com/yumaitau/gantry>.

This document lists every way to configure a Gantry deployment: command-line flags, environment variables, files in the data directory, container settings, and settings stored in the database. The source code is the reference. Where this document and other guides disagree, check the code paths cited here. Where the code does not define a behaviour, this document says "Behaviour not specified in code".

All paths in "Source" notes are relative to the repository root.

---

## Contents

1. [How configuration is read](#1-how-configuration-is-read)
2. [Core server options](#2-core-server-options)
3. [First boot and the `admin` account](#3-first-boot-and-the-admin-account)
4. [Native HTTPS and mutual TLS](#4-native-https-and-mutual-tls)
5. [Authentication, sessions and HTTP security](#5-authentication-sessions-and-http-security)
6. [Encryption at rest and signing keys](#6-encryption-at-rest-and-signing-keys)
7. [Parser and CDR sandbox](#7-parser-and-cdr-sandbox)
8. [One-shot command-line modes](#8-one-shot-command-line-modes)
9. [Built-in ICAP CDR server](#9-built-in-icap-cdr-server)
10. [Built-in SMTP email gateway](#10-built-in-smtp-email-gateway)
11. [Transfer callbacks and notifications](#11-transfer-callbacks-and-notifications)
12. [Local and on-premises antivirus engines](#12-local-and-on-premises-antivirus-engines)
13. [Cloud and external intelligence services](#13-cloud-and-external-intelligence-services)
14. [SBOM and vulnerability extras](#14-sbom-and-vulnerability-extras)
15. [SIEM and telemetry output sinks](#15-siem-and-telemetry-output-sinks)
16. [Secrets referenced by name (`*_env` fields)](#16-secrets-referenced-by-name-_env-fields)
17. [Standard and third-party environment variables](#17-standard-and-third-party-environment-variables)
18. [Files in the data directory](#18-files-in-the-data-directory)
19. [Container image and Docker Compose](#19-container-image-and-docker-compose)
20. [Settings stored in the database](#20-settings-stored-in-the-database)
21. [Fixed values that are not configurable](#21-fixed-values-that-are-not-configurable)
22. [Developer and test tooling variables](#22-developer-and-test-tooling-variables)
23. [Example: minimal production configuration](#23-example-minimal-production-configuration)
24. [Example: air-gapped configuration](#24-example-air-gapped-configuration)
25. [Option index](#25-option-index)

---

## 1. How configuration is read

Gantry has five configuration layers:

| Layer | Where | When read | How to change |
| :--- | :--- | :--- | :--- |
| Server flags | `crates/gantry-server/src/config.rs` (clap `ServerConfig`) | Once, at process start | Command-line flag or the matching `GANTRY_*` environment variable; restart required |
| Integration environment variables | `std::env::var` calls across `crates/` | Varies: some at start-up, most each time the integration runs | Set in the process environment; restart the process to change them (environment variables cannot be changed in a running process from outside) |
| Files in the data directory | `--data-dir` | At start-up | Replace the file and restart |
| Database settings | `gantry.db` | Live | Console or REST API; no restart |
| Container settings | `Dockerfile`, `docker-compose.yml` | Container start | Compose file, `.env`, or override file |

### Precedence for server flags

For every option in `config.rs` the order is:

1. Command-line flag, if given.
2. Environment variable, if set and not empty.
3. The default in `config.rs`.

### Switches

Write switches such as `--require-mfa` as `--require-mfa` or `--require-mfa=true` to turn them on, and as `--cdr-sandbox=false` to turn them off. The `=` is needed. Environment variables take `true` or `false`; `1`, `yes`, `on`, `0`, `no`, and `off` work too, in any case. Anything else stops Gantry at start-up, so that a typing mistake does not leave a protection off.

### Empty values

An empty `GANTRY_*` variable counts as not set, because Compose files and orchestrators pass on unset variables that way.

### Switches of integrations

Settings such as `GANTRY_CLAMAV_FAIL_CLOSED` take the same values, and Gantry does not start if one of them says anything else.

---

## 2. Core server options

Source: `crates/gantry-server/src/config.rs`, `crates/gantry-server/src/main.rs`.

| Flag | Environment variable | Type / accepted values | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--bind` | `GANTRY_BIND` | Socket address `host:port` | `127.0.0.1:8080` | HTTP/WebSocket listen address (HTTPS when §4 is configured). |
| `--http-peer-policy` | `GANTRY_HTTP_PEER_POLICY` | `open`, `policy_disabled`, `unrestricted_rule`, `network_policy`, or `network_policy:<N>` (`N >= 1`) | Unset | External ingress peer policy reported for the HTTP listener (set by Helm or an orchestrator; informational only). |
| `--data-dir` | `GANTRY_DATA_DIR` | Directory path | `./data` | Root for `gantry.db`, `filestore/`, keys and transfer folders (see §18). |
| `--admin-password` | `GANTRY_ADMIN_PASSWORD` | String | Unset | Password for the `admin` account when it is created (see §3). |
| `--no-auth` | `GANTRY_NO_AUTH` | Flag / `true`, `false` | `false` | Disables authentication. Every request is treated as `admin`. |
| `--no-auth-on-network` | `GANTRY_NO_AUTH_ON_NETWORK` | Flag / `true`, `false` | `false` | Lets `--no-auth` work on an address that is not a loopback address. |
| `--static-dir` | `GANTRY_STATIC_DIR` | Directory path | Unset (embedded bundle) | Serve the React console from disk instead of the copy embedded in the binary. |
| `--alert-threshold` | `GANTRY_ALERT_THRESHOLD` | Signed 32-bit integer | `500` | Minimum submission `max_score` that automatically creates an alert. The points that a fail-closed engine gives because it could not scan do not count for this. |
| `--log-level` | `GANTRY_LOG_LEVEL` | `tracing` filter directive | `info` | Log filter used only when `RUST_LOG` is unset or invalid. |
| `--log-format` | `GANTRY_LOG_FORMAT` | `pretty` or `json` | `pretty` | Log output format. |
| `--extra-ca-file` | `GANTRY_EXTRA_CA_FILE` | Path to PEM | Unset (public authorities only) | PEM file with certificate authorities to trust as well as the public ones, wherever Gantry connects to with TLS. |
| `--outbound-proxy` | `GANTRY_OUTBOUND_PROXY` | `http://[user:password@]host:port` | Unset (direct) | Web proxy for connections to the outside. |
| `--outbound-proxy-except` | `GANTRY_OUTBOUND_PROXY_EXCEPT` | Hosts, domains, and networks, comma-separated | Unset | What to connect to without the proxy, for example `.agency.gov.au,203.0.113.0/24`. |
| `--classification-preset` | `GANTRY_CLASSIFICATION_PRESET` | `tlp`, `tlp2`, `default`, `au_pspf_ism`, `au-pspf-ism`, `pspf`, `ism`, `au` (case-insensitive) | `tlp` | Classification marking scheme. |

### `--bind` / `GANTRY_BIND`

- Gantry checks whether the address is loopback: it parses as a socket address with a loopback IP, or the text starts with `localhost:`, `127.` or `[::1]:`. `0.0.0.0` and `[::]` are **not** loopback.
- Non-loopback binds change first-boot rules (see §3) and trigger a startup warning when combined with `--no-auth`.
- The container image sets `GANTRY_BIND=0.0.0.0:8080`.
- Security: on a single host behind a reverse proxy, keep the default loopback address so traffic cannot bypass the proxy.
- Example: `GANTRY_BIND=0.0.0.0:8443`

### Peer visibility settings (`--http-peer-policy`, `--icap-peer-policy`, `--smtp-peer-policy`)

Source: `crates/gantry-server/src/network_access.rs`, `crates/gantry-server/src/config.rs`, `crates/gantry-server/src/main.rs`.

| Flag | Environment variable | Default | Applies to |
| :--- | :--- | :--- | :--- |
| `--http-peer-policy` | `GANTRY_HTTP_PEER_POLICY` | Unset | HTTP / HTTPS listener (`--bind`) |
| `--icap-peer-policy` | `GANTRY_ICAP_PEER_POLICY` | Unset | ICAP / ICAPS listener (`--icap-bind`, §9) |
| `--smtp-peer-policy` | `GANTRY_SMTP_PEER_POLICY` | Unset | SMTP gateway listener (`--smtp-bind`, §10) |

- **Who sets them:** intended to be set automatically by the Gantry Helm chart (or another orchestrator that manages external ingress rules). Standalone installations normally leave them unset, in which case Gantry derives visibility from whether each listener binds to a loopback address (`loopback`) or a non-loopback address (`network_open`).
- **Allowed values (trimmed, case-insensitive):**
  - `open` — external policy layer is enabled, but no peer allowlist rules are configured (open to all reachable clients).
  - `policy_disabled` — external policy layer is disabled (for example `networkPolicy.enabled=false`).
  - `unrestricted_rule` — external policy layer includes a wildcard peer rule matching all clients (such as `0.0.0.0/0`, `::/0`, or an empty `namespaceSelector: {}`).
  - `network_policy` or `network_policy:<N>` — external Kubernetes `NetworkPolicy` configured with non-empty peer rules (optional positive count `N >= 1`; the Helm chart emits `network_policy` without a count so that changing one peer for another does not restart the pod).
- **Fail-closed validation:** any other value — including `network_policy:0`, negative numbers, non-numeric text, or whitespace-only values — stops start-up with a clear error message, even if the corresponding listener (`--icap-bind` or `--smtp-bind`) is disabled. When a value is valid and its listener is disabled, `GET /api/v4/system/status` still reports `enabled: false, policy: "disabled"`.
- **Limits (not enforced in-process):** these settings do **not** filter or block connections inside Gantry. Only a loopback socket bind is enforced and verified by Gantry (`enforced_by_gantry: true`, `enforcement_verified: true`). For `network_policy` / `network_policy:<N>`, Gantry always reports `enforced_by_gantry: false` and `enforcement_verified: false` because enforcement depends on the cluster's CNI network plugin.
- **Start-up logs and status API:** enabled listeners that accept connections from all reachable clients (`network_open`, `open`, `policy_disabled`, `unrestricted_rule`) emit a start-up `WARN` log (never `ERROR`) naming the listener, resolved bind address, policy, and setting hint. Listeners reporting `network_policy` / `network_policy:<N>` emit an `INFO` log noting that Gantry checks neither how wide the rules are nor whether they are enforced. Effective administrators can inspect all three listeners via `network_access` in `GET /api/v4/system/status` (omitted for non-administrators).
- **Upgrade behaviour:** adding or changing these settings never changes incoming HTTP, ICAP, or SMTP connection acceptance. Existing upgrades stay compatible while surfacing open listeners in logs and the administrator status view.

### `--data-dir` / `GANTRY_DATA_DIR`

- Created if missing, with mode `0700` on Unix.
- Also used by `--verify-audit-log`, `--backup`, and `--restore`.
- The container image sets `GANTRY_DATA_DIR=/data`.
- Example: `--data-dir /var/lib/gantry`

### `--admin-password` / `GANTRY_ADMIN_PASSWORD`

See §3 for the full first-boot rules. Summary:

- Used only when no user called `admin` exists at start-up. Changing it later does not change an existing account's password.
- Refused at start-up if it is an example from these guides or does not follow the [rules for passwords](#passwords), and the bind address is not loopback.
- The value is trimmed. An empty value counts as unset.
- Security: passing the password on the command line exposes it in the process list. Prefer the environment variable or a secrets mechanism.
- Example: `GANTRY_ADMIN_PASSWORD="$(openssl rand -hex 16)"`

### `--no-auth` / `GANTRY_NO_AUTH`

- Every request is authenticated as `admin`, including `/metrics` and the external worker API (`/api/v1/service/*`).
- With `--require-mfa`, the MFA check on transfer reviews is skipped.
- On a non-loopback address Gantry does not start, unless `GANTRY_NO_AUTH_ON_NETWORK` is `true` as well. That is for containers, where the server cannot see that the port is only open on this computer. It logs a warning then.
- With `--no-auth` on a non-loopback address and no `GANTRY_ADMIN_PASSWORD`, Gantry generates a random admin password instead of refusing to start (see §3).
- Security: never use on a network-reachable address.
- Example: `gantry --no-auth --data-dir ./data`

### `--static-dir` / `GANTRY_STATIC_DIR`

- Files are served from this directory. Paths containing `..` or absolute components are rejected, and resolved paths must stay inside the directory.
- Unknown paths that do not start with `assets/` fall back to `index.html` (single-page app routing). Missing `assets/...` files return 404.
- If `index.html` is missing, requests return `Gantry frontend index.html not found in --static-dir`.
- Example: `--static-dir ./frontend/dist`

### `--alert-threshold` / `GANTRY_ALERT_THRESHOLD`

- Passed to the engine (`EngineConfig.alert_threshold`) and to API state.
- Submissions can also request an alert explicitly with `params.generate_alert = true`.
- Example: `GANTRY_ALERT_THRESHOLD=750`

### `--log-level` / `GANTRY_LOG_LEVEL` and `RUST_LOG`

- At start-up Gantry first tries `RUST_LOG`. If `RUST_LOG` is set and valid, `GANTRY_LOG_LEVEL` is ignored.
- If `RUST_LOG` is unset or contains an invalid directive, Gantry uses `GANTRY_LOG_LEVEL`. An invalid `GANTRY_LOG_LEVEL` stops start-up.
- **The container image sets `RUST_LOG=info,gantry=info`, and `docker-compose.yml` sets `RUST_LOG` too, so `GANTRY_LOG_LEVEL` has no effect in the container unless you change `RUST_LOG`.**
- Accepts any `tracing-subscriber` `EnvFilter` directive, for example `debug` or `gantry_server=debug,info`.
- Example: `RUST_LOG=info,gantry_server=debug`

### `--log-format` / `GANTRY_LOG_FORMAT`

- `pretty` or `json` (JSON lines). Any other value stops start-up.
- Example: `GANTRY_LOG_FORMAT=json`

### `--extra-ca-file` / `GANTRY_EXTRA_CA_FILE`

- **Set this if servers in your organisation have certificates from your own authority.** Without it, Gantry connects only to servers with a certificate from a public authority.
- It counts for SIEM sinks, threat intelligence platforms, MetaDefender Core, CAPE, S3 and other storage connectors, webhooks, and the mail servers of the gateway and of notifications (unless they have their own `..._CA` setting). TLS syslog has its own setting, `ca_cert_pem`.
- The file can have several certificates. Gantry does not start if one of them cannot be used.
- Certificates still have to be valid for the name of the server. There is no setting that turns the check off.
- Example: `GANTRY_EXTRA_CA_FILE=/etc/gantry/tls/agency-ca.pem`

### `--outbound-proxy` / `GANTRY_OUTBOUND_PROXY`

- **Set this if servers in your network cannot reach the internet directly.** It counts for VirusTotal, MetaDefender Cloud, Microsoft Defender, online vulnerability lookups, SIEM sinks, threat intelligence platforms, storage connectors, and webhooks.
- **List your own servers in `GANTRY_OUTBOUND_PROXY_EXCEPT`** if you connect to them by name. A name counts as outside unless it is listed, and is not looked up, because the internal name servers may not know it. Private and loopback addresses that are given as numbers are always connected to directly.
- An entry such as `agency.gov.au` covers that host and everything below it. A network counts for addresses given as numbers, not for names.
- What is reached through the proxy counts as outside, so files with restricted markings are not sent there, even if the server is yours.
- Percent-encode special characters in the password (`@` is `%40`). Prefer the environment variable: other users of the machine can see the command line.
- SFTP, SMB, mail, syslog, ClamAV, and ICAP connections do not use it.
- Example: `GANTRY_OUTBOUND_PROXY=http://proxy.agency.gov.au:8080`, `GANTRY_OUTBOUND_PROXY_EXCEPT=.agency.gov.au`

### `--classification-preset` / `GANTRY_CLASSIFICATION_PRESET`

| Value | Scheme |
| :--- | :--- |
| `tlp`, `tlp2`, `default` | FIRST TLP 2.0 (`TLP:CLEAR` to `TLP:RED`) |
| `au_pspf_ism`, `au-pspf-ism`, `pspf`, `ism`, `au` | Australian Government PSPF/ISM (`OFFICIAL` to `TOP SECRET`, with markers and dissemination groups) |

- An unknown value stops start-up with `unknown GANTRY_CLASSIFICATION_PRESET '<value>'; expected one of: tlp, au_pspf_ism`.
- **The value is stored in the database on first start** (`system_meta.classification_preset`). All spellings of a scheme count as the same.
- On later starts, if the supplied value differs from the stored value and any classified rows exist, Gantry refuses to start: `classification preset mismatch: datastore was initialized under '<stored>' and contains classified rows; refusing to open under '<new>'`. If no classified rows exist, the stored value is updated.
- Example: `GANTRY_CLASSIFICATION_PRESET=au_pspf_ism`

---

## 3. First boot and the `admin` account

Source: `crates/gantry-server/src/main.rs` (lines 165 to 235), `crates/gantry-store/src/datastore.rs` (`seed_default_admin`).

On every start, after opening the database, Gantry checks whether a user named `admin` exists. If it does, nothing happens and `GANTRY_ADMIN_PASSWORD` is ignored. If it does not, Gantry creates it:

| `GANTRY_ADMIN_PASSWORD` | Bind address | `--no-auth` | Result |
| :--- | :--- | :--- | :--- |
| Set | Loopback, or with `--no-auth` | Any | `admin` created with that password. Log: `seeded administrator account from GANTRY_ADMIN_PASSWORD`. |
| Set, and it follows the [rules for passwords](#passwords) | Non-loopback | `false` | The same. |
| An example from these guides, such as `gantry-admin` or `replace-with-…`, or a password that is easy to guess | Non-loopback | `false` | **Start-up refused**, and the message says why. |
| `gantry-admin` | Loopback | Any | `admin` created with `gantry-admin`. Warning logged: change it immediately. |
| Unset or empty | Loopback | Any | Random password generated (24 bytes from the OS RNG, URL-safe base64, 32 characters), written to `<data-dir>/bootstrap-admin-password.txt` with mode `0600`. Warning logged with the file path. |
| Unset or empty | Non-loopback | `false` | **Start-up refused**: `GANTRY_ADMIN_PASSWORD must be set when initializing a new datastore on non-loopback bind address '<bind>'`. |
| Unset or empty | Non-loopback | `true` | Random password generated and written to the file, as above. |

Notes:

- The account is created with the `administration` role and a full set of view/manage roles, `is_admin = true`, group `ADMINS`, email `admin@gantry.local`, and clearance set to the highest marking of the active classification preset.
- The check is "no `admin` user exists", not "the database is empty". If the `admin` user is later deleted by another administrator, the next start creates it again with the current `GANTRY_ADMIN_PASSWORD` (or a generated one). Behaviour of the deleted-username tombstone table in this case is not specified in code.
- **A generated password has to be changed at the first sign-in,** and so does `gantry-admin`. One that you chose with `GANTRY_ADMIN_PASSWORD` does not, because scripts may sign in with it. Until it is changed, the account can do nothing else.
- `bootstrap-admin-password.txt` is deleted when the password of `admin` is changed.
- Built-in CDR policies (`default`, `strict`, `permissive`), Gatekeeper profiles (`default`, `zero-trust`, `email-gateway`, `kiosk`) and directional transfer policies (`one-way-low-to-high`, `bidirectional-controlled`, `external-exchange`) are inserted on every start if missing. Existing rows with the same name are not overwritten.
- The classification preset is recorded on first start (see §2).
- The agency signing key and (if enabled) the master key are generated on first start if not supplied (see §6).

---

## 4. Native HTTPS and mutual TLS

Source: `crates/gantry-server/src/tls.rs`, `crates/gantry-server/src/main.rs` (lines 425 to 435).

| Flag | Environment variable | Type | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--tls-cert` | `GANTRY_TLS_CERT` | Path to PEM file | Unset | Server certificate chain. Enables HTTPS on `--bind`. A [new file](#renewing-certificates) is used without a restart. |
| `--tls-key` | `GANTRY_TLS_KEY` | Path to PEM file | Unset | Private key for `--tls-cert`. |
| `--tls-client-ca` | `GANTRY_TLS_CLIENT_CA` | Path to PEM file | Unset | CA bundle. When set (with cert and key), every client must present a certificate signed by one of these CAs. |

Behaviour:

- `--tls-cert` and `--tls-key` must both be set or both unset. Setting only one stops start-up: `Both --tls-cert and --tls-key must be provided together`.
- When both are set, the main listener serves HTTPS only. There is no plain-HTTP listener alongside it.
- TLS uses rustls with the `aws-lc-rs` provider and rustls' safe default protocol versions (TLS 1.3 and TLS 1.2). The flag help text says "TLS 1.3"; the code does not restrict to TLS 1.3 only.
- ALPN advertises `http/1.1` only.
- TLS handshakes time out after 10 seconds. Failed or timed-out handshakes are logged and the connection is dropped.
- Native TLS turns on `Secure` session cookies and the `Strict-Transport-Security: max-age=31536000; includeSubDomains` header, as if `--cookie-secure` were set.
- The start-up log line shows `url=https://...` and `tls=true`.

`--tls-client-ca`:

- Needs `--tls-cert` and `--tls-key`. Gantry does not start without them.
- Client certificates are mandatory once enabled: connections without a valid certificate fail the handshake.
- Client certificate identity is not used for Gantry authorisation anywhere in the code. Users and API clients still authenticate with a session, API key or bearer token.
- The file must contain at least one PEM certificate, otherwise start-up fails with `No PEM CA certificates found in '<path>'`.

Interactions:

- `gantry --healthcheck` and the health check of the container work with TLS and with client certificates (§8).

Example:

```bash
GANTRY_BIND=0.0.0.0:8443 \
GANTRY_TLS_CERT=/etc/gantry/tls/fullchain.pem \
GANTRY_TLS_KEY=/etc/gantry/tls/privkey.pem \
GANTRY_TLS_CLIENT_CA=/etc/gantry/tls/client-ca.pem \
gantry
```

---

## 5. Authentication, sessions and HTTP security

Source: `crates/gantry-server/src/lib.rs`, `crates/gantry-server/src/auth.rs`, `crates/gantry-server/src/state.rs`, `crates/gantry-server/src/enterprise_auth.rs`.

| Flag | Environment variable | Type | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--cors-origins` | `GANTRY_CORS_ORIGINS` | Comma-separated origins | Unset (same-origin only) | Extra origins allowed for CORS, CSRF checks and WebSocket origin checks. |
| `--service-api-key` | `GANTRY_SERVICE_API_KEY` | String | Unset | Shared secret for external workers on `/api/v1/service/*`. |
| `--cookie-secure` | `GANTRY_COOKIE_SECURE` | Flag / `true`, `false` | `false` | Always mark the `gantry_session` cookie `Secure` and send HSTS. |
| `--metrics-public` | `GANTRY_METRICS_PUBLIC` | Flag / `true`, `false` | `false` | Allow unauthenticated `GET /metrics`. |
| `--api-rate-limit-rpm` | `GANTRY_API_RATE_LIMIT_RPM` | Unsigned 32-bit integer | `600` | Requests per minute per client IP. `0` disables rate limiting. |
| `--require-mfa` | `GANTRY_REQUIRE_MFA` | Flag / `true`, `false` | `false` | Require a second factor for reviewing transfers and for changes by administrators. |
| `--public-url` | `GANTRY_PUBLIC_URL` | URL | Unset | Address of the console in the browser, such as `https://gantry.agency.gov.au`. Passkeys need it. |
| `--require-passkey` | `GANTRY_REQUIRE_PASSKEY` | Flag / `true`, `false` | `false` | Require a passkey for reviewing transfers and for changes by administrators. |
| `--trusted-proxies` | `GANTRY_TRUSTED_PROXIES` | Addresses and CIDR ranges, comma-separated | Unset | Load balancers and reverse proxies whose `X-Forwarded-For` header is believed. |
| `--session-idle-minutes` | `GANTRY_SESSION_IDLE_MINUTES` | Minutes | `15` | Sign people out after this long without activity. `0` sets no limit. |
| `--max-file-mib` | `GANTRY_MAX_FILE_MIB` | MiB, 1 to 2048 | `100` | Largest file that is taken. |
| `--look-back-days` | `GANTRY_LOOK_BACK_DAYS` | Days | `365` | Remember this long which files went out, to tell people if one turns out to be malicious. `0` remembers nothing. Links for partners stay on record as long, at least 30 days after they ended. |
| `--many-files` | `GANTRY_MANY_FILES` | Files, whole number | `200` | Tell reviewers when one person sends out this many files in the time below. `0` never does. |
| `--many-files-hours` | `GANTRY_MANY_FILES_HOURS` | Hours, 1 to 720 | `24` | The time in which those files are counted. |
| `--many-files-hold` | `GANTRY_MANY_FILES_HOLD` | Flag / `true`, `false` | `false` | Hold further files of that person until somebody else has looked into it. |
| `--many-files-except` | `GANTRY_MANY_FILES_EXCEPT` | Usernames, comma-separated | Unset | Accounts of programs that send many files every day. They are not counted. |
| `--backup-dir` | `GANTRY_BACKUP_DIR` | Folder | Unset | Make backups into this folder while Gantry runs. |
| `--backup-every-hours` | `GANTRY_BACKUP_EVERY_HOURS` | Hours, 1 to 720 | `24` | Time between two backups. |
| `--backup-keep` | `GANTRY_BACKUP_KEEP` | Number | `30` | How many backups to keep. `0` keeps all. |
| `--ocr-models` | `GANTRY_OCR_MODELS` | Folder | Unset (`/usr/share/gantry/ocr` in the container) | Read the text in pictures and scanned pages, using the models in this folder. |
| `--ocr-seconds` | `GANTRY_OCR_SECONDS` | Seconds | `30` | Time allowed for the pictures in one file while somebody waits for it. |
| `--check-seconds` | `GANTRY_CHECK_SECONDS` | Seconds | `120` | Time that a process may look for markings, sensitive data, and packages in one file, or show it to a reviewer. There is one second more for each MiB, and `--ocr-seconds` for pictures. A file that takes longer is held. |
| `--session-hours` | `GANTRY_SESSION_HOURS` | Hours, 1 to 24 | `12` | People sign in again after this long, whatever they did meanwhile. |
| `--password-min-chars` | `GANTRY_PASSWORD_MIN_CHARS` | 8 to 64 | `8` | Fewest characters of a new password. |
| `--password-blocklist` | `GANTRY_PASSWORD_BLOCKLIST` | File | Unset | More passwords that nobody may choose. The 10,000 most common ones are refused anyway. |
| `--ism-password-policy` | `GANTRY_ISM_PASSWORD_POLICY` | Flag / `true`, `false` | `false` | Ask for at least 15 characters, as ISM-0421 does up to PROTECTED. |
| `--definitions-days` | `GANTRY_DEFINITIONS_DAYS` | Days | `7` | Tell the administrators when the malware definitions of ClamAV are this old. `0` never does. |
| `--transfer-days` | `GANTRY_TRANSFER_DAYS` | Days | `0` (for good) | Delete the files of a transfer after this long, if nobody said how long when it was sent. |
| `--rejected-days` | `GANTRY_REJECTED_DAYS` | Days | `7` | Keep the file of a rejected transfer this long, so that a reviewer can put it back for review. `0` deletes it at once. |
| `--notify-reviewers-minutes` | `GANTRY_NOTIFY_REVIEWERS_MINUTES` | Minutes | `15` | Mail reviewers about what waits for them, at most once in this time. `0` never does. |
| `--disable-unused-days` | `GANTRY_DISABLE_UNUSED_DAYS` | Days | `0` (never) | Turn off accounts that nobody used for this long. The ISM asks for `45`. |
| `--confirm-roles-days` | `GANTRY_CONFIRM_ROLES_DAYS` | Days | `0` (never) | Take the roles of administrators, approvers, and auditors after this long, unless another administrator confirms them. The ISM asks for `365`. |
| `--two-administrators` | `GANTRY_TWO_ADMINISTRATORS` | Flag / `true`, `false` | `false` | A second administrator has to approve each change to policies, accounts, single sign-on, and other rules. |
| `--sign-in-notice` | `GANTRY_SIGN_IN_NOTICE` | Text, up to 2,000 characters | Unset | What people read before they sign in. |
| `--tls-min-version` | `GANTRY_TLS_MIN_VERSION` | `1.2`, `1.3` | `1.2` | Oldest version of TLS that clients may use. ISM-1139 asks for `1.3`. |

### Renewing certificates

Put the new certificate and its key in the place of the old files, for the web page, the mail gateway, and ICAP alike. Gantry looks at the files once a minute, and uses the new ones for new connections. No restart is needed, and connections that are open stay.

- **Check them before you copy them.** Both commands have to print the same line, and the second one must not ask for a password:

  ```bash
  openssl x509 -in new.crt -noout -pubkey | openssl sha256
  openssl pkey -in new.key -pubout | openssl sha256
  ```

- Gantry has to be able to read both files. As a service, they belong to the group `gantry` (mode `0640`). In a container, they have to be readable for user `65532`: `chown 65532 tls.key && chmod 0400 tls.key`.
- Both files have to fit together. As long as only one of them is new, Gantry keeps the old certificate, and tries again after a minute.
- If the new files cannot be used after two minutes, **the old certificate stays**. **Status** says why, with the name of the file, and the administrators get one mail. The log says `the new TLS certificate cannot be used`.
- **Do not restart Gantry with files that it refuses.** It does not start without a certificate that works, and then nobody gets to the console. If that has happened, put the right files, or the old ones, in their place: a container starts again by itself, and a service with `systemctl restart gantry`.
- **It worked if** the warning is gone from **Status** after a minute, and your browser shows the new date.
- In a container, mount the folder with the certificates and not the single files. Docker keeps the old content of a file that was mounted by itself and then replaced.
- `GANTRY_TLS_CLIENT_CA`, `GANTRY_EXTRA_CA_FILE`, and certificates that Gantry only trusts still need a restart.
- **Status** and the administrators' mail say when a certificate runs out in less than 30 days. The metric is `gantry_certificate_not_after_seconds`.

### `--cors-origins` / `GANTRY_CORS_ORIGINS`

- Each entry is trimmed and a trailing `/` removed. Empty entries are ignored.
- If the list is empty, no CORS headers are sent (same-origin only).
- If not empty, Gantry allows those origins with credentials, methods `GET POST PUT DELETE PATCH OPTIONS`, and headers `Content-Type`, `Authorization`, `X-User`, `X-Apikey`, `X-Service-Key`, `X-XSRF-Token`, `X-Filename`, `X-File-Name`, `X-Gantry-Policy-Json`, `Idempotency-Key`, `X-Share-Passphrase`, `X-Upload-Number`.
- The same list is used by the CSRF check on state-changing requests that use a session cookie (or `--no-auth`), and by the WebSocket origin check. An origin is also accepted if it equals `http://<Host>` or `https://<Host>` of the request.
- Use this when a reverse proxy rewrites the `Host` header and CSRF checks fail.
- Example: `GANTRY_CORS_ORIGINS=https://gantry.example.gov.au,https://soc.example.gov.au`

### `--service-api-key` / `GANTRY_SERVICE_API_KEY`

- Workers send it as `X-Service-Key: <key>` or `Authorization: Bearer <key>`. Comparison is constant-time.
- A wrong `X-Service-Key` is rejected (`Invalid X-Service-Key credential`); it does not fall back to admin authentication.
- A bearer token that does not match falls through to admin API key authentication (admin user with the `E` ACL).
- When unset (or empty), only admin API keys with the `E` ACL can use `/api/v1/service/*`.
- Security: this key grants access to file contents handed to workers. Treat it like an admin credential.
- Example: `GANTRY_SERVICE_API_KEY=$(openssl rand -hex 32)`

### `--cookie-secure` / `GANTRY_COOKIE_SECURE`

- When on (or when native TLS is on), the session cookie always has `Secure`, and every response gets `Strict-Transport-Security: max-age=31536000; includeSubDomains`.
- When off, the login handler still sets `Secure` for a request whose first `X-Forwarded-Proto` value is `https`. HSTS is not sent in that case.
- If on while browsing over plain HTTP, the browser will not return the cookie and login appears to loop.
- Example: `GANTRY_COOKIE_SECURE=true`

### `--metrics-public` / `GANTRY_METRICS_PUBLIC`

- When off, `GET /metrics` requires an administrator (unless `--no-auth`).
- Security: metrics expose counts, storage size and queue depth. Enable only on an internal scrape network.
- Example: `GANTRY_METRICS_PUBLIC=true`

### `--api-rate-limit-rpm` / `GANTRY_API_RATE_LIMIT_RPM`

- Applies to `/api/*` (except `/api/v4/ws/*`), `/metrics` and `/readyz`.
- Requests are counted for each client address, whoever is signed in. Behind a reverse proxy that is the proxy's address, so every client shares one budget, also the 300 single sign-ons that one address may begin in a minute, unless [`GANTRY_TRUSTED_PROXIES`](#--trusted-proxies--gantry_trusted_proxies) names the proxy.
- Fixed 60-second window. Over-limit requests get HTTP 429 with `X-RateLimit-Limit`, `X-RateLimit-Remaining: 0`, `X-RateLimit-Reset` and `Retry-After`. Allowed requests also carry the rate-limit headers.
- `/healthz` is not rate limited. `/readyz` is, which matters if a load balancer probes it often.
- Example: `GANTRY_API_RATE_LIMIT_RPM=0` (disable, for example behind a proxy that already rate limits)

### `--trusted-proxies` / `GANTRY_TRUSTED_PROXIES`

**Set this if anything sits between your users and Gantry,** such as a load balancer, an ingress controller, or a reverse proxy. Limits on failed sign-ins (60 every 5 minutes) and requests (`--api-rate-limit-rpm`) are counted for each address. Behind a proxy, every request comes from the proxy, so without this setting everybody shares one count, and one person guessing passwords locks out the rest.

- Give the addresses that the proxy connects to Gantry from, for example `10.20.0.0/16`. In Kubernetes that is usually the pod network of the ingress controller. To find out, sign in with this unset and look at `client_ip` in the audit log: that is the proxy's address.
- The header is ignored from every other address, because anyone can send it. For the same reason, a range that covers every address is refused.
- The proxy must add to `X-Forwarded-For` or replace it. Most do by default.
- IPv6 addresses are counted by /64 network, since one connection can have a whole /64 to itself.
- The address is `client_ip` in the audit log, in each entry about something that a person or a program asked for. Without this setting, it is the address of the proxy.

### `--session-idle-minutes` / `GANTRY_SESSION_IDLE_MINUTES`

- Applies to console sessions, not to API keys. Sessions also end after `--session-hours`, whatever this is.
- Keyboard and pointer input counts as activity. Requests that an open page makes by itself do not: the console marks them with `X-Gantry-Background`.
- Live updates (WebSocket) stop within 5 seconds of the session ending.
- A script that uses a session cookie keeps its session alive with every request it sends.

### `--max-file-mib` / `GANTRY_MAX_FILE_MIB`

- Covers uploads, transfers, shares, drives, connectors, storage scans, and the ICAP gateway. The mail gateway takes messages of up to 25 MiB, and a bundle for a data diode has at most 32 MiB.
- CDR policies in which nobody changed **Largest file** (100 MB) follow it. In the others, that size still counts.
- Files are held in memory while they are checked. A video needs about twelve times its size for that, so 12 GB for one of 1 GB, and two at the same time need twice as much. It takes about 45 seconds for each GB on a fast computer.
- Requests may take longer the larger this is: 120 seconds, and one more for every 4 MiB. A proxy in front of Gantry needs the same limits for the size and the time.
- Some checks stop at 32 MiB of text in a document. If something is left unread, the file is held for review. Plain text, tables, and recordings of any size are read in full.
- SharePoint takes files of up to 250 MB from Gantry.

### `--look-back-days` / `GANTRY_LOOK_BACK_DAYS`

- Covers transfers, mail, files that the ICAP gateway lets through, and downloads from shares. See [Look back](console/look-back.md).
- The record has names of files, senders, and receivers, and hashes. It has no contents.
- With a shorter time, older entries are removed within a minute. Findings stay.

### `--many-files` / `GANTRY_MANY_FILES`

- Counts different files that went out from one person: released transfers, downloads by partners, and mails from the address of the account. The same file counts once, however often it goes. An archive counts as the files in it, and an Office file as one.
- Not counted: what comes in, web traffic, connectors, and files that wait or were refused.
- Gantry looks every minute. Approvers, auditors, and administrators other than that person get one mail (`GANTRY_NOTIFY_SMTP_ADDR`), the webhook gets `transfer.many_files`, and the audit log has the same. There is no second mail about the same person until somebody has [looked into it](console/look-back.md#many-files-from-one-person). After that, counting begins again.
- **How to choose the number:** 200 files in a day is more than people normally send by hand. Take about three times as many as your busiest person sends on a busy day. A lower number that says something every day is soon ignored.
- With `GANTRY_MANY_FILES_HOLD=true`, further files of that person that go out wait for a reviewer, and they cannot make links for downloads, until somebody has looked into it, however long that takes. Mails go on: Gantry only says how many there were.
- Needs `GANTRY_LOOK_BACK_DAYS` above `0`, because it counts what Look back remembers.
- Somebody who sends a little every day stays under any limit. This is no protection against patient people.

### `--ocr-models` / `GANTRY_OCR_MODELS`

The operator who starts Gantry sets this folder. The image uses `/usr/share/gantry/ocr` and the Linux installer uses `/usr/local/share/gantry/ocr`. The program on its own leaves text recognition off. An empty value (`GANTRY_OCR_MODELS=`) turns it off, so marking and data loss checks can miss words in pictures.

1. When building the image, keep your usual checkout permissions, even with `umask 077`. The build gives the root-owned models and licences mode `0644` inside the image. Rebuild and recreate the container to update an older build. This leaves the host files, stored settings and data alone.
2. Use the bundled models or point `GANTRY_OCR_MODELS` at a folder containing [the two models](../../models/ocr/README.md), `text-detection.onnx` and `text-recognition.onnx`. For a custom mount, give the service user (UID 65532 in the image) search permission on each directory in the path and read permission on both files. A mount hides the files underneath it.
3. Start Gantry and check for `reading the text in pictures and scanned pages` in the startup log at info level. If it says `--ocr-models is set, but pictures cannot be read`, startup failed before any scan. Check the path named in the error, permissions and model checksums, then restart.

If a sandbox worker loses access after startup, a transfer that needs it stays held for review. The reason says `Gantry could not look into the file`. This means the check failed. The transfer does not say which model failed, so look for `could not load` in the server log. Restore access, restart Gantry and submit the file again for a full check. Without a restart, Gantry can remember a stopped check for ten minutes.

- Covers JPEG, PNG, GIF, BMP, WebP, TIFF, ICO, PNM, and QOI files, and those inside archives, email, RTF, and Office files, old and new. In PDF files it covers JPEG, JPEG 2000, fax (CCITT), JBIG2, and uncompressed or Flate pictures.
- It reads English letters. Handwriting, very small or faint text, and PICT drawings are not covered.
- Drawings in EMF and WMF format, which charts and diagrams pasted from other programs often are, have their text read whether or not this is on, and the pictures in them if it is. Text that a drawing writes by the number of each glyph is not covered, because the font is not in the file.
- A page takes about a second or two of processor time. `--ocr-seconds` limits each file, and a file with pictures left unread is held for review.
- Files that nobody waits for with an open connection get 40 times as long, which is 20 minutes unless you change `--ocr-seconds`. These are the files that people send in the console, those that programs send with the header `Prefer: respond-async`, and those of scheduled connectors. That is enough for a scan of several hundred pages. Between two pages, other files go first.
- ICAP uploads get at most 10 seconds, whatever `--ocr-seconds` is, because the proxy is waiting. If pictures are left unread, the upload is blocked, since ICAP has no review queue.
- Every frame of an animation is read, so a long one can run out of time.
- The `ProactiveDlp` analysis service does not read pictures when the parser sandbox is on, and its report does not say so. The checks on transfers, email, and ICAP uploads do.

#### Override the OCR folder in Docker Compose

The supplied `docker-compose.yml` does not pass `GANTRY_OCR_MODELS` from `.env` to the container. To use your own models, put both files in `./ocr` beside `docker-compose.yml`. Add the following settings to `docker-compose.override.yml` in the same directory, keeping any other service settings you already have.

```yaml
services:
  gantry:
    volumes:
      - ./ocr:/opt/ocr:ro
    environment:
      GANTRY_OCR_MODELS: /opt/ocr
```

To turn text recognition off, omit the OCR mount and set `GANTRY_OCR_MODELS: ""` under `environment`. Removing both entries restores the bundled models. After each change, run `docker compose up -d` to recreate the service and check the startup log.

With `docker run`, use `-v "$PWD/ocr:/opt/ocr:ro" -e GANTRY_OCR_MODELS=/opt/ocr` for the custom folder or `-e GANTRY_OCR_MODELS=` to turn recognition off.

### `--require-mfa` / `GANTRY_REQUIRE_MFA`

- Applies to reviewing transfers, every change that only administrators may make, sharing files for download, and creating API keys for administrators and approvers. Without a second factor these give HTTP 403, and an audit event `transfer.mfa_required_blocked` or `auth.mfa_required_blocked` is written. For an API key, it counts what its owner had signed in with when they made it.
- An administrator without a second factor can delete their own submissions only, and files that raised an alert stay.
- Reading, setting up a second factor, and changing one's own password need none.
- With single sign-on, the second factor counts if the signed SAML assertion includes the `multipleauthn` method, or if the provider's `enforces_mfa` setting is on.
- Not enforced when `--no-auth` is on.
- Users enrol MFA from the console (see §20).
- Example: `GANTRY_REQUIRE_MFA=true`

### `--public-url` / `GANTRY_PUBLIC_URL`

- Passkeys and security keys work only at this address. It needs a name and `https://`; only `http://localhost` works without. Nothing may follow the name or the port.
- If the name changes, existing passkeys stop working. See [Passkeys](../PASSKEYS.md#if-the-address-changes).
- Without it, nobody can add a passkey, and accounts that have one can only sign in with a recovery code.

### `--require-passkey` / `GANTRY_REQUIRE_PASSKEY`

- Like `--require-mfa`, but codes from an app do not count (ISM-1682). Single sign-on with a second factor does.
- Whoever did not sign in with a passkey needs a code from an administrator to add one, or from `--passkey-code`.
- Needs `--public-url`. Gantry does not start without it.

### `--session-hours` / `GANTRY_SESSION_HOURS`

- Applies to console sessions. ISM-0428 allows 12 hours at most.
- The computer of a [station for visitors](../DRIVES.md#a-station-for-visitors) stays signed in, because nobody signs in there. It forgets each visitor.

### Passwords

`--password-min-chars`, `--password-blocklist`, and `--ism-password-policy` count whenever somebody gets or chooses a password, and not for passwords that people have already.

- A password needs a number of characters, and nothing else. Nobody is asked for digits, signs, or capital letters, because that makes passwords harder to remember and not harder to guess. The ISM forbids such rules since December 2025 (ISM-2080).
- Refused are the 10,000 most common passwords, also with digits and signs before or after them (`Dragon2026!`), a few letters again and again, letters in a row, and passwords with little more than the name of the account.
- `--ism-password-policy` asks for 15 characters, for systems up to PROTECTED. Set `--password-min-chars` to `17` for SECRET and to `20` for TOP SECRET (ISM-1557 and ISM-0422). The higher number counts.
- The file for `--password-blocklist` has one password in each line, as it is or as its SHA-1. Lists of stolen passwords such as Pwned Passwords have hashes with a count behind a colon, which can stay. The file is read into memory at the start, so take a part of such a list.
- `GANTRY_ADMIN_PASSWORD` is checked when Gantry makes the account and other computers can connect to it.
- ISM-1595 asks for passwords to be changed on first use. The console asks for that when you create a user, and API requests can with `must_change_password: true`. Change the one in `GANTRY_ADMIN_PASSWORD` yourself after the first sign-in; Gantry does not force that.
- Example: `GANTRY_ISM_PASSWORD_POLICY=true`

### `--transfer-days` / `GANTRY_TRANSFER_DAYS`

- For how many days the files of a transfer stay if nobody said how long. When the time is over, nobody can download them any more, links to them end, and they are deleted within minutes. The record stays: name, checksums, markings, decisions, and who got the file.
- From 0 to 3650. `0`, the default, keeps such files for good. **Then the disk fills up**, because nobody can enter an end under **Send a file**. We suggest a number, such as `90`.
- It counts for transfers that come after you set it. Those from before keep what they had.
- `retention_days` in the API, **Days to keep files** of a link, and the days of a watched folder come before it. Held mails have [their own time](../client/02-security-design.md#what-is-stored-and-for-how-long).
- A file that still waits for a decision when the time is over expires as well. Do not choose fewer days than your reviewers need.
- Files in older backups stay until those backups are deleted.
- Example: `GANTRY_TRANSFER_DAYS=90`

### `--rejected-days` / `GANTRY_REJECTED_DAYS`

- For how many days the file of a transfer stays after somebody rejected it, marked it remediated, called it off, or took it back. Until then, a reviewer can [put it back for review](../guides/05-review-held-files.md#a-rejection-was-a-mistake).
- From 0 to 365. `0` deletes the file with the next clean-up, within the hour, as before version 0.1.2.
- What Gantry itself refused is not kept for this.
- If your rules say that rejected files must not be kept, set `0`. A week more of them also needs room on the disk.
- Example: `GANTRY_REJECTED_DAYS=14`

### `--notify-reviewers-minutes` / `GANTRY_NOTIFY_REVIEWERS_MINUTES`

- Reviewers with an email address get a mail when files or mails wait for their decision, or when an approved mail was given up. New ones are collected, so that nobody gets more than one mail in this time. If no reviewer who may decide about a transfer got a mail, because the mail server did not take it, Gantry tries again after this time.
- From 0 to 1440. `0` never sends any. Nothing is sent without `GANTRY_NOTIFY_SMTP_ADDR` or `GANTRY_NOTIFY_WEBHOOK_URL`.
- The mail has only numbers: no names, no subjects, and nothing about what the person is not cleared for. The webhook gets `transfer.waiting` with `new` and `total`.
- Nobody is told about their own files, or about what they have approved already.
- Example: `GANTRY_NOTIFY_REVIEWERS_MINUTES=60`

### Working without an antivirus

By default, automatic release requires a completed scan by ClamAV, Microsoft Defender, MetaDefender Core or an ICAP antivirus. Empty files and files cleared by the safelist are exempt from this requirement. Other checks still apply. An administrator can accept under **System → Status** that files go without one, with a reason that stays visible. **That stays until an administrator ends it,** also after an antivirus is set up. So end it then, or files go again without a scan if the antivirus is taken away later. If acceptance ends during processing, Gantry withholds any result that depended on it. Send the file again after configuring an antivirus. Programs use [`PUT /api/v4/system/without-antivirus`](API_REFERENCE.md#put-apiv4systemwithout-antivirus).

A scan also counts as not finished if no signature is turned on (**Detection → Signatures**), if the service `YaraScanner` is turned off, or if `Extract` is turned off, which looks for other files in nearly every kind of file.

### `--definitions-days` / `GANTRY_DEFINITIONS_DAYS`

- Once an hour, Gantry asks ClamAV how old its definitions are, and once a minute while they are too old, so the warning goes soon after an update. If they are this many days old, **Status** says so, the log has a warning, and the administrators get one mail, if [notifications](#gantry_notify_smtp_addr-and-gantry_notify_smtp_from) are set up.
- Files are still scanned and released. If that must not be, stop ClamAV: with `GANTRY_CLAMAV_FAIL_CLOSED=true`, everything is held then.
- For a network without internet, use the number of days between two deliveries of definitions, and one more.
- It is about ClamAV only. **Status → Engines** shows what other engines say about their definitions.

### `--disable-unused-days` / `GANTRY_DISABLE_UNUSED_DAYS`

The last active local administrator keeps access even when directory administrators also exist.

- Gantry looks every hour. Signing in counts as use, also with single sign-on, and so does every request with one of the person's API keys.
- An account that is turned off loses its API keys, share links, and workflows, as if an administrator had done it. The audit log has `user.unused`.
- The last administrator who can sign in keeps the account, or nobody could turn the others on again.
- An administrator turns an account on again under **Users**. It then has the same number of days again.
- Before you set this on a server that has been in use, look at the last sign-ins under **Users**: accounts that are over the limit are turned off within an hour.

### `--backup-dir` / `GANTRY_BACKUP_DIR`

- With `--backup-every-hours` / `GANTRY_BACKUP_EVERY_HOURS` and `--backup-keep` / `GANTRY_BACKUP_KEEP`. See [Let Gantry make them](../BACKUP_AND_DR.md#let-gantry-make-them).
- The folder must not be inside `--data-dir`, or Gantry does not start.
- Example: `GANTRY_BACKUP_DIR=/backups`

### `--confirm-roles-days` / `GANTRY_CONFIRM_ROLES_DAYS`

The last active local administrator keeps access even when directory administrators also exist.

- Under **Users**, each administrator, approver, and auditor has a date, and **Confirm** next to it gives them the full time again from today. Nobody can confirm their own roles.
- The time starts when you turn the setting on, and for others when they get a role. Turning the setting off and on again starts it again for everybody.
- After the date, Gantry takes the roles within an hour. The person can still sign in as an analyst. Their API keys, sessions, share links, and workflows end, as if an administrator had taken the roles. The audit log has `user.roles_ended`, and `user.confirm_roles` for each confirmation.
- The last administrator keeps the role, or nobody could give it to anybody again. With only one administrator, nobody can confirm theirs.
- People whose roles come from single sign-on have no date, because their identity provider sets the roles at each sign-in. That is so if the provider has group mappings. Confirm them there.
- Gantry mails the administrators 30 and 7 days before somebody loses their roles, if it [can send mail](#gantry_notify_smtp_addr-and-gantry_notify_smtp_from). The page names those who lose them within 30 days.
- Example: `GANTRY_CONFIRM_ROLES_DAYS=365`

### `--two-administrators` / `GANTRY_TWO_ADMINISTRATORS`

Nobody changes the rules alone, and somebody who gets into the account of one administrator cannot either. A change is checked as always, and then waits under [Changes](console/changes.md) until another administrator approves it.

| Needs two | One is enough |
| :--- | :--- |
| Cleaning policies, Gatekeeper profiles, DLP policies, transfer policies | Signatures, workflows, the badlist, and stations |
| Watched folders and other connectors | Starting a run of one, and scans of storage |
| Accounts: new ones, roles, clearance, groups, passwords, resetting two-factor authentication, codes for passkeys, deleting | Names, email addresses of people who are no administrators, and **turning off an account** that is not an administrator's |
| Single sign-on | |
| Services, such as turning off an antivirus engine | |
| Adding to the safelist, also with the MCP tool, and turning on an entry | Turning off or deleting an entry of the safelist |
| Destinations for results and the audit log, and threat platforms | Testing them |

- **Have three administrators.** With two, nobody can approve what one of them asks for while the other is away, and an administrator whose account somebody has got into cannot be turned off without that account. With three, that person can neither refuse it nor stop it.
- **Whoever sets the first password of an administrator can sign in as that person** until they change it, and then approve their own changes. The page says so, also if the account gets the role later. Approve such an account only if you know that the person is there to sign in, or use single sign-on for administrators.
- **Whoever last chose the password of an account for somebody else cannot approve more for it:** other roles or clearance, a reset of two-factor authentication, a code for a passkey, or being turned on again. That also goes after it was changed, because they can have signed in and changed it themselves. They can ask for it, and the other one approves it. If an administrator gets to know the password while such a change waits, because they set a new one, the change is not made.
- Gantry takes no roles by itself and turns no accounts off if fewer than two administrators would be left.
- With only one active administrator, changes are made at once, or there could never be a second one. The audit log then has `change.alone`.
- Changes wait in memory and not on the disk, because they can have secrets in them. They are lost if Gantry restarts, and dropped after 7 days. Up to 20 of each administrator can wait.
- Changes are made one at a time. Each is checked again first.
- What somebody asked for is dropped when they get a new password or lose access, because it can have been somebody else in their account. The audit log has `change.drop`.
- External services need `GANTRY_SERVICE_API_KEY`. The key of an administrator is not enough for them, because an engine can clear every file.
- A person has to approve. API keys can ask for changes, and get `202` with the identifier in `waits_for_approval`. They cannot approve any.
- If something was changed in the meantime, a change that waits is not made, because it would undo that. The same goes if whoever asked for it, or whoever approved it, is no administrator any more.
- The audit log has `change.ask`, `change.approve`, `change.refuse`, `change.withdraw`, `change.drop`, and `change.expire`. Entries about a change that somebody approved have `approved_by`.
- Settings of the server, such as this one, are not covered. Whoever can change them, or the files of Gantry, needs nobody else. Keep that away from the people who administer Gantry in the console.
- Together with `GANTRY_REQUIRE_MFA`, both need a second factor.
- If others sign in with Entra ID, keep two administrators who do not. [What to do if only one can sign in](../ENTRA_SAML.md#recovery-and-staff-departures).
- It does not work with `--no-auth`, and Gantry does not start then.
- Example: `GANTRY_TWO_ADMINISTRATORS=true`

### `--sign-in-notice` / `GANTRY_SIGN_IN_NOTICE`

- Shown on the sign-in page, before anybody types a name or goes on to single sign-on. Anybody who reaches the page can read it.
- Line breaks stay. Links and formatting are not possible.

### `--tls-min-version` / `GANTRY_TLS_MIN_VERSION`

- Counts for HTTPS, ICAPS, and STARTTLS in the mail gateway, if Gantry has a certificate for them. A proxy in front of Gantry has its own setting.
- Where Gantry connects to others, it uses the latest version that both know, and nothing below 1.2.
- With `1.3`, older mail servers and proxies cannot connect. Try them first.

### Headers always sent

Regardless of options, responses get `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, a `Permissions-Policy`, and a `Content-Security-Policy`. With a certificate of its own, or `GANTRY_COOKIE_SECURE=true`, Gantry also sends `Strict-Transport-Security`, so that browsers never connect without encryption for a year, also to names below this one. These are not configurable.

---

## 6. Encryption at rest and signing keys

Source: `crates/gantry-store/src/crypto.rs`, `crates/gantry-store/src/datastore.rs`, `crates/gantry-store/src/filestore.rs`, `crates/gantry-core/src/signing.rs`, `crates/gantry-server/src/state.rs`.

| Flag | Environment variable | Type | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--encrypt-at-rest` | `GANTRY_ENCRYPT_AT_REST` | Flag / `true`, `false` | `false` | Create a master key if none is found, enabling AES-256-GCM encryption of selected database secrets and filestore blobs. |
| (none) | `GANTRY_MASTER_KEY` | 64 hex characters, or standard base64 of 32 bytes | Unset | Master key value. |
| (none) | `GANTRY_MASTER_KEY_FILE` | Path to a file containing the key in either format | Unset | Master key file. |
| `--retire-oidc-sign-in` | `GANTRY_RETIRE_OIDC_SIGN_IN` | Flag / `true`, `false` | `false` | Take the single sign-on of 0.1.5 and older, which used OpenID Connect, out of use. Without it, Gantry refuses to start while such a connection is in use, and changes nothing. With it, the sessions and API keys of the people who used the connection end. It still refuses if no local administrator would be left, or fewer than two with `--two-administrators`. Only whoever can change the settings of the server can set it. No effect afterwards. See [Before upgrading](../ENTRA_SAML.md#before-upgrading). |
| `--accept-new-master-key` | `GANTRY_ACCEPT_NEW_MASTER_KEY` | Flag / `true`, `false` | `false` | Start although the data is encrypted with another master key, or with one that is missing. Only for when that key is lost for good. |
| (none) | `GANTRY_SIGNING_KEY_PEM` | Ed25519 private key, PKCS#8 PEM text | Unset | Agency signing key value. |
| (none) | `GANTRY_SIGNING_KEY_FILE` | Path to a PKCS#8 PEM file | Unset | Agency signing key file. |

### Master key resolution

At start-up Gantry looks for a master key in this order and uses the first one found:

1. `GANTRY_MASTER_KEY` (if non-empty after trimming).
2. `GANTRY_MASTER_KEY_FILE` (if non-empty). Read errors stop start-up, and so does a file that others can read: it needs the mode `0600` or `0400`. If it belongs to root, `0640` or `0440` is fine too, so that Gantry's group can read it.
3. `<data-dir>/gantry.master.key`, if the file exists.
4. If none of the above, and `--encrypt-at-rest` (or `GANTRY_ENCRYPT_AT_REST=true`) is on, a new random 256-bit key is written to `<data-dir>/gantry.master.key` as hex, mode `0600`, via a temporary file `.gantry.master.key.<uuid>.tmp`. If the data in the directory is already encrypted with a key, start-up stops instead.
5. Otherwise, encryption is off.

Important consequences:

- **Encryption is on whenever a key is found**, even with `GANTRY_ENCRYPT_AT_REST=false`. Removing the flag does not turn encryption off if `gantry.master.key` is still in the data directory.
- An invalid key (wrong length or format) stops start-up with `failed initializing AES-256-GCM at-rest encryption key`.
- When enabled, the start-up log shows `key_id=<16 hex chars>`, a non-secret fingerprint of the key.

### What is encrypted

When a key is active, new writes of these values are encrypted:

| Data | Storage |
| :--- | :--- |
| TOTP MFA secrets | `user_mfa` table |
| SAML provider records | `sso_providers` table |
| SIEM sink configurations | `siem_sinks` table |
| Threat intelligence platform connectors | `tip_connectors` table |
| API keys, tokens, and other secrets of services | In `services`; the other settings are not encrypted |
| Passwords for locked files in transfer policies | In `directional_policies` |
| File content | `filestore/` blobs (`GNTE1` envelope bound to the file's SHA-256) |

- What was stored before encryption was turned on stays readable. Secrets of services and transfer policies are encrypted at the next start. `--change-master-key` encrypts everything else.

### Changing the master key

```bash
systemctl stop gantry
sudo -u gantry /usr/local/bin/gantry --data-dir /var/lib/gantry --change-master-key /secure/new-master.key
systemctl start gantry
```

- **The file has the new key** (64 hexadecimal characters, or Base64 of 32 bytes; mode `0600`). If there is no such file, Gantry makes a new key and writes it there.
- **Everything in the table above is encrypted again.** What was not encrypted before is encrypted as well. To encrypt older data with the key that you have, name that key: `--change-master-key /var/lib/gantry/gantry.master.key`.
- **Gantry has to be stopped,** and the command checks that. Every stored file is read and written once, so the time depends on the disk.
- **An interruption does no harm.** Run the same command again, and it goes on where it stopped. Until it has finished, Gantry does not start.
- If the key is in the data directory, Gantry uses the new one from then on. The previous one is kept next to it as `gantry.master.key.<id>`. If you give the key with `GANTRY_MASTER_KEY` or `GANTRY_MASTER_KEY_FILE`, change that before you start Gantry. The command needs the setting with the previous key as well, and does not read `gantry.env`: for the service, put `env GANTRY_MASTER_KEY_FILE=/etc/gantry/master.key` between `sudo -u gantry` and `/usr/local/bin/gantry`.
- **Keep the previous key as long as you keep backups from its time,** but not on this machine.
- Files that cannot be read with the previous key either are listed and left as they are.
- The audit log records the change (`storage.master_key.change`).

This protects what is stored from now on. Somebody who already has a copy of the old data and the old key can still read that copy.

### Losing or changing the master key

- **Gantry does not start with another key, or without one.** It remembers the fingerprint of the key that the data is encrypted with, and stops with `this data is encrypted with master key '<id>'`. Restore that key.
- **If the key is lost for good,** start once with `--accept-new-master-key`. The audit log and transfer records can still be read. What was encrypted cannot: people have to set up their second factor again, and single sign-on, SIEM sinks, and threat intelligence connectors have to be added again.
- **Not recoverable.** Encrypted values and blobs cannot be read without the original key. Reads fail with `encrypted secret column (...) cannot be read without master key`, `encrypted GNTE1 blob cannot be read without master key`, or `at-rest key_id mismatch (stored '<id>', active '<id>')`.
- Keep the key separate from database and filestore backups (see `docs/BACKUP_AND_DR.md`).

Example:

```bash
GANTRY_ENCRYPT_AT_REST=true
GANTRY_MASTER_KEY_FILE=/run/secrets/gantry_master_key
```

### Agency signing key

Used for signed release receipts and transfer bundles, and other Ed25519 signatures. Resolution order, at start-up:

1. `GANTRY_SIGNING_KEY_PEM` (if non-empty).
2. `GANTRY_SIGNING_KEY_FILE` (if non-empty). Read errors stop start-up.
3. `<data-dir>/agency_signing_key.pem`, if it exists. On Unix, Gantry **refuses to load it if group or other permission bits are set** (`expected 0600`). This permission check is not applied to `GANTRY_SIGNING_KEY_FILE`.
4. Otherwise a new Ed25519 key is generated and written to `<data-dir>/agency_signing_key.pem` with mode `0600`.

Any failure here stops start-up with a message that names the three sources.

Losing the key: Gantry generates a new one on the next start. Existing signatures remain verifiable only with the old public key. Anyone who verifies Gantry signatures must be given the new public key.

Example: `GANTRY_SIGNING_KEY_FILE=/run/secrets/gantry_signing_key.pem`

---

## 7. Parser and CDR sandbox

Source: `crates/gantry-server/src/cdr_sandbox.rs`, `crates/gantry-server/src/seccomp.rs`, `crates/gantry-server/src/main.rs`.

| Flag | Environment variable | Type | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--cdr-sandbox` | `GANTRY_CDR_SANDBOX` | Flag / `true`, `false` | `true` | Run CDR and untrusted parsers in short-lived child processes. |
| `--cdr-worker` (hidden) | (none) | Flag | `false` | Internal: run one CDR job over stdin/stdout and exit. |
| `--parser-worker` (hidden) | (none) | Flag | `false` | Internal: run one parser job over stdin/stdout and exit. |
| `--sandbox-selftest` (hidden) | (none) | Flag | `false` | Check the sandbox and exit. See §8. |
| `--sandbox-selftest-probe` (hidden) | (none) | `open`, `open-for-pictures`, `socket`, `exec` or `signal` | Unset | Forbidden action to attempt during the self-test. |

### `--cdr-sandbox` / `GANTRY_CDR_SANDBOX`

- On (default): CDR (`gantry --cdr-worker`) and the `Extract`, `BinaryInspector`, `ScriptDocAnalyzer`, `QrCodeReader`, `HiddenTextAnalyzer`, `ModelInspector`, `ProactiveDlp` and `VulnSbom` services (`gantry --parser-worker`) run in child processes of the same binary. On Linux x86_64 and aarch64 the children apply `setrlimit` limits and a seccomp-bpf filter; on other platforms only the resource limits apply. The start-up log field `sandbox_mode` reports which.
- Off: parsing runs inside the server process. The start-up log shows `sandbox_mode="disabled (in-process)"`.
- To turn it off: `--cdr-sandbox=false` or `GANTRY_CDR_SANDBOX=false`.
- The setting also applies to CDR in the ICAP server, the SMTP gateway, Gatekeeper evaluation, the `/api/v4/file/disarm` routes and MCP tools.
- Up to 8 CDR workers run at once. If none frees up within `min(timeout, 10)` seconds, the file fails closed with item `SYS-SANDBOX-BUSY`.
- Security: leave this on in production.

Environment of child processes:

| Worker | Variables passed from the server | Everything else |
| :--- | :--- | :--- |
| CDR worker | `PATH`, `TMPDIR`, `TEMP`, `TMP`, `RUST_LOG` | Cleared |
| Parser worker | `PATH`, `RUST_LOG` | Cleared |

Example: `GANTRY_CDR_SANDBOX=false` (development only)

---

## 8. One-shot command-line modes

These flags run a task and exit instead of starting the server. They have no environment variables. Gantry checks them in this order: `--cdr-worker`, `--parser-worker`, `--sandbox-selftest`, `--verify-audit-log`, `--backup`, `--remove-second-factor`, `--passkey-code`, `--import-advisories`, `--check-model`, `--check-drive`, `--convert-model`, `--verify-backup`, `--restore`, `--change-master-key`, `--healthcheck`.

| Flag | Value | Exit codes | Description |
| :--- | :--- | :--- | :--- |
| `--healthcheck [URL]` | Optional URL | `0` ready; `1` otherwise | Without a URL, asks the Gantry that uses the same `--data-dir`, through the socket `health.sock` in it. That works with any address, certificate, or client certificates. If there is no socket, it asks `http://127.0.0.1:<port of --bind>/readyz`. With a URL, HTTP GET with a 5-second timeout and no redirects. Used by the container `HEALTHCHECK`; needs no `curl`. |
| `--verify-audit-log` | (none) | `0` chain valid; `1` tampered; `2` could not open or query | Opens `<data-dir>/gantry.db` read-only, verifies the SHA-256 hash chain over `audit_log`, prints a JSON report. Does not migrate or modify the database. |
| `--backup <DIRECTORY>` | Directory for backups | `0` complete; `1` failed | Backs up `--data-dir` into a new directory under this one while Gantry runs, and prints what is in it as JSON. The keys are not included. See `docs/BACKUP_AND_DR.md`. |
| `--verify-backup <BACKUP>` | One backup | `0` can be restored; `1` cannot | Compares every file of the backup with its digest, and checks its database and audit log. Changes nothing. |
| `--restore <BACKUP>` | One backup | `0` restored; `1` failed | Checks the backup and restores it into `--data-dir`, which must be empty except for the two key files. |
| `--passkey-code <USERNAME>` | An account | `0` made; `1` failed | Prints a code with which the account can add a passkey within a day. Gantry can keep running. See [Passkeys](../PASSKEYS.md#make-them-a-must). |
| `--remove-second-factor <USERNAME>` | An account | `0` removed; `1` failed | Takes the codes and all passkeys from an account, and ends its sessions and API keys. Gantry can keep running. Changes that the account asked for still wait under **Changes**. |
| `--check-model <PATH>` | An AI model, or a folder | `0` nothing found; `2` something found, or a file could not be checked | Says what each AI model is and what it can do, without running it. There is no limit on the size. See [AI models](../AI_MODELS.md). |
| `--check-drive <FOLDER> --public-key <FILE>` | A drive, and the public key as PEM | `0` everything is as Gantry released it; `2` something was changed, added, or taken away, or there is no valid list; `1` the drive or key cannot be read | Compares a drive with the signed lists that Gantry put on it. Needs no server. See [Files from USB drives](../DRIVES.md). |
| `--public-key <FILE>` | A PEM file | | Only for `--check-drive`: the public key of the Gantry that released the files, from `GET /api/v4/drive/public-key`. |
| `--import-advisories <FILE>...` | ZIP files of OSV | `0` imported; `1` failed | Imports [vulnerability data](console/gatekeeper.md#vulnerability-data), as the console does. Gantry can keep running. Run it as the user that Gantry runs as. Stops at the first file that cannot be used. |
| `--convert-model <FILE>` | A PyTorch model | `0` converted; `1` failed | Writes the weights next to the model as `.safetensors`, which cannot hold code. Does not replace a file. |
| `--change-master-key <FILE>` | File with the new key | `0` done; `1` failed | Encrypts everything in `--data-dir` with another master key. Gantry must be stopped. See [Changing the master key](#changing-the-master-key). |
| `--sandbox-selftest` | (none) | `0` on success; non-zero on failure | Applies the worker sandbox and runs a small CDR job. With `--sandbox-selftest-probe=<open|socket|exec>`, then attempts that forbidden action; on Linux with seccomp the process is expected to be killed. Fails with an error if the probe was not killed. |
| `--help`, `-h` | (none) | `0` | Built-in clap help. Hidden flags are not listed. |
| `--version`, `-V` | (none) | `0` | Built-in clap version. |

Examples:

```bash
gantry --data-dir /data --healthcheck
gantry --healthcheck https://gantry.example.gov.au:8443/readyz
gantry --data-dir /data --verify-audit-log
gantry --data-dir /data --backup /backups
gantry --sandbox-selftest --sandbox-selftest-probe=socket
```

`/readyz` returns 200 when the database answers `SELECT 1` and the filestore directory exists, otherwise 503. `/healthz` is a liveness check.

---

## 9. Built-in ICAP CDR server

Source: `crates/gantry-server/src/icap.rs`, `crates/gantry-server/src/main.rs` (lines 281 to 365). Protocol details: `docs/ICAP_MFT_INTEROP.md`.

| Flag | Environment variable | Type | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--icap-bind` | `GANTRY_ICAP_BIND` | Socket address | Unset (ICAP off) | Address for the RFC 3507 ICAP server. |
| `--icap-peer-policy` | `GANTRY_ICAP_PEER_POLICY` | `open`, `policy_disabled`, `unrestricted_rule`, `network_policy`, or `network_policy:<N>` (`N >= 1`) | Unset | External ingress peer policy reported for the ICAP listener (set by Helm or an orchestrator; informational only — see §2). |
| `--icap-policy` | `GANTRY_ICAP_POLICY` | CDR policy name | `default` | Policy for requests without `?policy=<name>`. |
| `--icap-upload-policy` | `GANTRY_ICAP_UPLOAD_POLICY` | Transfer policy name | Unset (uploads are not checked) | Policy whose markings, caveats, dirty words, and DLP rules apply to files that leave through ICAP. Without it, uploads are only scanned for malware and rebuilt. |
| `--icap-upload-classification` | `GANTRY_ICAP_UPLOAD_CLASSIFICATION` | Classification | Lowest level | Classification of where uploads go. Files that are marked higher are blocked. Without an address and an upload policy it has no effect, and is not checked. |
| `--icap-tls-cert` | `GANTRY_ICAP_TLS_CERT` | Path to PEM | Unset | Certificate chain for ICAPS (ICAP over TLS). |
| `--icap-tls-key` | `GANTRY_ICAP_TLS_KEY` | Path to PEM | Unset | Private key for ICAPS. |

Behaviour:

- ICAP starts only if `--icap-bind` is non-empty after trimming.
- At start-up, `--icap-policy` must name a CDR policy that exists in the database. Otherwise start-up stops: `configured --icap-policy '<name>' does not exist in datastore; refusing to start ICAP server with fallback policy`. Built-in names are `default`, `strict` and `permissive`; others are created under **Policies** (`/manage/policies`).
- At request time, an unknown explicit `?policy=` returns ICAP `404 Service Not Found`. A database error returns `500`.
- `--icap-tls-cert` and `--icap-tls-key` must be set together (`Both --icap-tls-cert and --icap-tls-key must be provided together`). When set, the ICAP port speaks TLS only. They are ignored if `--icap-bind` is unset.
- ICAPS uses rustls safe default protocol versions. Client certificates are not requested.
- The ICAP listener does not authenticate clients. Restrict it with network controls. Setting `--icap-peer-policy` reports external ingress rules in start-up logs and `GET /api/v4/system/status` (see §2), without enforcing IP filtering inside Gantry. Its syntax is validated at start-up even when `--icap-bind` is unset; while ICAP is disabled, status still reports `enabled: false, policy: "disabled"`.
- At most 100 concurrent connections. Over the limit, plain ICAP clients get `503 Service Unavailable`; TLS clients are dropped.
- **To stop marked or sensitive files leaving,** set `--icap-upload-policy`. It has to name an existing transfer policy, or Gantry does not start. Without it, Gantry logs a warning. See [Checking outbound files](../ICAP_MFT_INTEROP.md#checking-outbound-files).
- CDR runs under `--cdr-sandbox`.
- Status: `GET /api/v4/system/icap`.

Example:

```bash
GANTRY_ICAP_BIND=0.0.0.0:11344
GANTRY_ICAP_POLICY=strict
GANTRY_ICAP_TLS_CERT=/etc/gantry/tls/icaps-fullchain.pem
GANTRY_ICAP_TLS_KEY=/etc/gantry/tls/icaps-privkey.pem
```

---

## 10. Built-in SMTP email gateway

Source: `crates/gantry-server/src/smtp_gateway.rs`, `crates/gantry-server/src/main.rs` (lines 367 to 413).

| Flag | Environment variable | Type | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--smtp-bind` | `GANTRY_SMTP_BIND` | Socket address | Unset (gateway off) | Address for the SMTP relay listener. |
| `--smtp-peer-policy` | `GANTRY_SMTP_PEER_POLICY` | `open`, `policy_disabled`, `unrestricted_rule`, `network_policy`, or `network_policy:<N>` (`N >= 1`) | Unset | External ingress peer policy reported for the SMTP listener (set by Helm or an orchestrator; informational only — see §2). |
| `--smtp-upstream` | `GANTRY_SMTP_UPSTREAM` | `host:port` | Unset | Smart host to which clean or rebuilt messages are forwarded. |
| `--smtp-policy` | `GANTRY_SMTP_POLICY` | Directional transfer policy name | `external-exchange` | Directional policy applied to each message. |
| `--smtp-allowed-domains` | `GANTRY_SMTP_ALLOWED_DOMAINS` | Comma-separated domains, or `*` | Unset | Recipient domains the gateway accepts. Needed if other computers can reach the gateway. |
| `--smtp-connections-each` | `GANTRY_SMTP_CONNECTIONS_EACH` | Number | `20` | Connections that one address may have at once, of 64 in all. An IPv6 network of `/64` counts as one address. Set it to `0` (any number) if a load balancer or a mail server in front of Gantry makes everybody appear with the same address, and limit connections there. |
| `--smtp-classification` | `GANTRY_SMTP_CLASSIFICATION` | Classification | Lowest level | Highest classification of mail that the mail server may get. Mail and attachments that are marked higher are held. |
| `--smtp-upstream-tls` | `GANTRY_SMTP_UPSTREAM_TLS` | Boolean | `false` | Pass mail on only encrypted (STARTTLS), and only if the mail server shows a certificate for its host name from a trusted authority. |
| `--smtp-upstream-ca` | `GANTRY_SMTP_UPSTREAM_CA` | Path to PEM | Public authorities | Authorities to trust for `--smtp-upstream-tls`, instead of the public ones. |
| `--smtp-tls-cert` | `GANTRY_SMTP_TLS_CERT` | Path to PEM | Unset (no encryption offered) | Certificate chain with which the gateway offers STARTTLS to senders. |
| `--smtp-tls-key` | `GANTRY_SMTP_TLS_KEY` | Path to PEM | Unset | Private key for `--smtp-tls-cert`. |
| `--smtp-require-tls` | `GANTRY_SMTP_REQUIRE_TLS` | Boolean | `false` | Refuse mail on connections that are not encrypted (`530 5.7.0`). Needs `--smtp-tls-cert`. |

Behaviour:

- The gateway starts only if `--smtp-bind` is non-empty after trimming. Each message and attachment goes through decryption, marking detection, Deep CDR, and the Gatekeeper DLP pipeline. Messages that fail policy are quarantined in the transfer queue, audited, and rejected with `550 5.7.1`.
- **`--smtp-upstream` is required** with `--smtp-bind`. Gantry refuses to start without it, because accepted mail could not be delivered.
- Every MIME part is inspected at any nesting depth, and file parts also get a malware scan. Messages that cannot be parsed are quarantined. A bare line feed in message data ends the session with `550 5.5.2`. A piece of a split message (`message/partial`) cannot be checked and is held, as is text with a file written out as uuencode, yEnc, or BinHex.
- **`--smtp-allowed-domains` (`GANTRY_SMTP_ALLOWED_DOMAINS`)** is a comma-separated list of recipient domains. Other recipients get `550 5.7.1`. On an address that other computers can reach, Gantry does not start without it, because it would pass on mail to anybody. `*` says that this is wanted, for a gateway for mail that leaves; then limit who can connect in the firewall.
- Set `--smtp-classification` to what your mail system is approved for, for example `PROTECTED`. Without it, everything that is marked higher than the lowest level is held, which includes `OFFICIAL: Sensitive`. Caveats that the transfer policy blocks are held in any case.
- **Encryption.** With a certificate, senders can use STARTTLS; with `--smtp-require-tls` they have to. With `--smtp-upstream-tls`, mail is only passed on encrypted. If the mail server does not offer STARTTLS or its certificate is not right, senders get `451` and try again later: mail is never sent unencrypted instead. There is no SMTPS (port 465) and no SMTP AUTH. Certificates are read at start-up.
- Each message gets a `Received` header with the name and address of the sender's server. A message that has passed through more than 50 mail servers is refused with `554 5.4.6`, because it is going in circles.
- **`--smtp-policy` must name an existing policy.** If it does not, Gantry logs a warning at start-up and defers all mail with `451` until the policy exists. Built-in names: `one-way-low-to-high`, `bidirectional-controlled`, `external-exchange`.
- The Gatekeeper profile is fixed to `email-gateway` and is not configurable. If it is missing from the database the built-in profile is used. Its CDR and DLP policies are the ones that the profile names. If one of them does not exist, mail is refused with a temporary error (`451`), so that the sending server tries again.
- Limits (fixed in code): 64 concurrent connections, 25 MiB per message, 100 recipients, 60-second I/O timeout, 10 minutes for one message to arrive, and 300 commands without a message.
- CDR runs under `--cdr-sandbox`.
- The container image exposes port `2525` for it.
- Setting `--smtp-peer-policy` reports external ingress rules in start-up logs and `GET /api/v4/system/status` (see §2), without enforcing IP filtering inside Gantry. Its syntax is validated at start-up even when `--smtp-bind` is unset; while the mail gateway is disabled, status still reports `enabled: false, policy: "disabled"`.

Example:

```bash
GANTRY_SMTP_BIND=0.0.0.0:2525
GANTRY_SMTP_UPSTREAM=exchange-relay.corp.internal:25
GANTRY_SMTP_UPSTREAM_TLS=true
GANTRY_SMTP_UPSTREAM_CA=/etc/gantry/tls/agency-ca.pem
GANTRY_SMTP_TLS_CERT=/etc/gantry/tls/mail-fullchain.pem
GANTRY_SMTP_TLS_KEY=/etc/gantry/tls/mail-privkey.pem
GANTRY_SMTP_ALLOWED_DOMAINS=agency.gov.au
GANTRY_SMTP_CLASSIFICATION=PROTECTED
```

---

## 11. Transfer callbacks and notifications

Source: `crates/gantry-core/src/directional.rs` (`validate_callback_url`, `deliver_status_callback`), `crates/gantry-core/src/notifications.rs`, `crates/gantry-server/src/routes/transfers.rs`.

| Flag | Environment variable | Type | Default | Description |
| :--- | :--- | :--- | :--- | :--- |
| `--callback-secret` | `GANTRY_CALLBACK_SECRET` | String | Unset (callbacks unsigned) | HMAC-SHA256 key for signing transfer status webhooks. |
| (none) | `GANTRY_CALLBACK_ALLOWED_HOSTS` | Comma-separated host names | Unset (all callbacks rejected) | Host allowlist for transfer callbacks and notification webhooks. |
| (none) | `GANTRY_NOTIFY_WEBHOOK_URL` | HTTPS URL | Unset | Extra webhook that receives every transfer notification. |
| (none) | `GANTRY_NOTIFY_SMTP_ADDR` | `host:port` | Unset | SMTP server for transfer notification emails. |
| (none) | `GANTRY_NOTIFY_SMTP_FROM` | Email address | `gantry-notifications@localhost` | Sender address for notification emails. |
| (none) | `GANTRY_NOTIFY_SMTP_TLS` | Boolean | `false` | Send notification emails only encrypted (STARTTLS), and only if the server shows a certificate for its host name from a trusted authority. |
| (none) | `GANTRY_NOTIFY_SMTP_CA` | Path to PEM | Public authorities | Authorities to trust for `GANTRY_NOTIFY_SMTP_TLS`, instead of the public ones. |

### `--callback-secret` / `GANTRY_CALLBACK_SECRET`

- When set (non-empty), each webhook carries `X-Gantry-Timestamp` and `X-Gantry-Signature-256`, an HMAC-SHA256 over `<timestamp>.<body>`.
- Applies to per-transfer `callback_url` values and to `GANTRY_NOTIFY_WEBHOOK_URL`.
- Example: `GANTRY_CALLBACK_SECRET=$(openssl rand -hex 32)`

### `GANTRY_CALLBACK_ALLOWED_HOSTS`

- Read each time a callback URL is validated. Entries are trimmed, lower-cased and stripped of a trailing dot; the URL host must match one exactly (no wildcards).
- **If unset or empty, every callback fails**: `transfer callbacks require GANTRY_CALLBACK_ALLOWED_HOSTS to be configured by an administrator`.
- Other checks always apply: the URL must be `https://`, must not contain credentials or a trailing-dot host, and must not lead to this machine or to a cloud metadata service. Hosts on private networks are fine, because an administrator has to list each one. Delivery pins the resolved addresses, ignores proxy environment variables, and does not follow redirects.
- Example: `GANTRY_CALLBACK_ALLOWED_HOSTS=soar.agency.gov.au,workflow.agency.gov.au`

### `GANTRY_NOTIFY_WEBHOOK_URL`

- Read each time a transfer notification is sent (on submission and on quarantine review).
- Validated with the same rules as callbacks, so its host must be in `GANTRY_CALLBACK_ALLOWED_HOSTS`. Invalid URLs are dropped silently (a delivery failure is logged as a warning).
- Example: `GANTRY_NOTIFY_WEBHOOK_URL=https://soar.agency.gov.au/hooks/gantry`

### `GANTRY_NOTIFY_SMTP_ADDR` and `GANTRY_NOTIFY_SMTP_FROM`

- Email is sent only if `GANTRY_NOTIFY_SMTP_ADDR` is set and the recipient has an email address. On submission the recipient is the submitting user; on review it is the original submitter.
- Approvers and administrators get one when something [waits for their decision](#--notify-reviewers-minutes--gantry_notify_reviewers_minutes).
- **The first administrator starts with the address `admin@gantry.local`, which gets no mail.** Enter a real one under **Users**. **Status** warns if no administrator has one.
- Whoever made a link for a partner gets one when a file came through it, and when it ended after 10 wrong passphrases.
- Administrators get one when the disk fills up, a backup fails, a certificate runs out in 30, 14, 7, or 1 days or has run out, the malware definitions are old, a record of a transfer was changed without Gantry, or approved mails wait after a restore. These mails do not go through the mail gateway of Gantry. If they go to the same mail server that is away, nobody gets them: watch the [metrics](../ADMIN_GUIDE.md) too.
- Administrators with an email address are told if a [backup](../BACKUP_AND_DR.md#let-gantry-make-them) failed, and when they work again, and whose [roles](#--confirm-roles-days--gantry_confirm_roles_days) end within 30 and within 7 days. With [`GANTRY_TWO_ADMINISTRATORS`](#--two-administrators--gantry_two_administrators), they are also told that a change waits for them, at most every ten minutes for each person who asks. `GANTRY_NOTIFY_WEBHOOK_URL` gets these as `backup.failed`, `backup.works`, `roles.end_soon`, and `change.waits`.
- The email names the file and its marking. Set `GANTRY_NOTIFY_SMTP_TLS=true` unless the network to the mail server is protected; then nothing is sent if encryption with a trusted certificate is not possible. There is no SMTP AUTH.
- With the Australian markings, each message has an `X-Protective-Marking` header and a subject marking, written as the Email Protective Marking Standard has them (for example `SEC=OFFICIAL:Sensitive`). `ORIGIN` is the address in `GANTRY_NOTIFY_SMTP_FROM`, so use one that belongs to your agency. With TLP markings, the subject has the marking and there is no header.
- Example: `GANTRY_NOTIFY_SMTP_ADDR=mailrelay.corp.internal:25`, `GANTRY_NOTIFY_SMTP_FROM=gantry@agency.gov.au`

---

## 12. Local and on-premises antivirus engines

Each engine is a Gantry service. Service-level settings (enabled, timeout, `fail_closed` and other parameters) can also be set under **Services** (`/manage/services`) or `PUT /api/v4/service/{name}`. Unless noted, environment variables are read each time a file is scanned. `GET /api/v4/av/health` reports ClamAV, MetaDefender Core and ICAP multi-AV as they are set up, from the environment or the page; `GET /api/v4/system/mde` reports Microsoft Defender.

The fail-closed settings below decide how an outage is scored. They do not decide whether a file is released: transfers, shares, connectors, the email gateway, diode ingest and ICAP hold or block a file whenever a configured engine gives no verdict.

Restricted classifications: when a file's classification is restricted for egress (TLP: `TLP:AMBER+STRICT` and above or any caveat; PSPF: `PROTECTED` and above or any caveat or group; empty or unparseable markings count as restricted), these engines skip scanning on non-local endpoints, as noted per engine.

### ClamAV (`ClamAV`)

Source: `crates/gantry-services/src/clamav.rs`.

| Environment variable | Type / values | Default | Description |
| :--- | :--- | :--- | :--- |
| `GANTRY_CLAMD_ADDR` | `host:port`, optionally prefixed `tcp://` or `clamd://` | Unset (service does nothing) | `clamd` TCP address. |
| `CLAMD_ADDR` | Same | Unset | Alias, used only if `GANTRY_CLAMD_ADDR` is unset or empty. |
| `GANTRY_CLAMAV_FAIL_CLOSED` | `true` or `false` | Unset | Treat an unreachable `clamd` as a blocking detection (`CLAMAV-2`). It needs `GANTRY_CLAMD_ADDR`: without an address, Gantry cannot ask ClamAV. Other engines and the default antivirus requirement still apply. **Overview** and **Status** then have a warning, and so has the log. The same goes for the switches of the other engines. |

- Fail-closed is on if the environment variable or the service parameter `fail_closed` says so.
- While a fail-closed engine cannot scan, its submissions get 1,000 points (500 for Defender), and files on their way out are held. Alerts, storage scans, indicators for Defender, and exports to other platforms leave these points out, because nobody has found anything.
- Cloud metadata hosts and link-local IPs are refused.
- Restricted files are not sent to a non-loopback `clamd`.
- Example: `GANTRY_CLAMD_ADDR=127.0.0.1:3310`, `GANTRY_CLAMAV_FAIL_CLOSED=true`

### OPSWAT MetaDefender Core, on-premises (`MetaDefenderCore`)

Source: `crates/gantry-services/src/metadefender_core.rs`.

| Environment variable | Type / values | Default | Description |
| :--- | :--- | :--- | :--- |
| `GANTRY_METADEFENDER_CORE_URL` | `http://` or `https://` base URL | Unset (service does nothing) | MetaDefender Core v4 REST API. |
| `GANTRY_METADEFENDER_CORE_API_KEY` | String | Unset | API key. |
| `GANTRY_METADEFENDER_CORE_RULE` | Workflow rule name | Unset | Workflow rule sent with scans. |
| `GANTRY_METADEFENDER_CORE_MIN_CONSENSUS` | Unsigned integer, minimum 1 | `1` | Number of engines that must detect for a blocking result (`MDCORE-1`). |
| `GANTRY_METADEFENDER_CORE_FAIL_CLOSED` | `true` or `false` | Unset | Treat an unreachable appliance as blocking (`MDCORE-3`). |

- Precedence: environment variable first, then the service parameter (`rule`, `min_consensus`, `fail_closed`). Unlike ClamAV, `GANTRY_METADEFENDER_CORE_FAIL_CLOSED=false` overrides a service parameter of `true`.
- An unparseable `MIN_CONSENSUS` falls through to the service parameter.
- SSRF: cloud metadata hosts and link-local IPs are refused (the scan errors).
- Restricted files are not sent if any resolved address is outside RFC 1918 or loopback.
- Fixed limits: 20-second HTTP timeout, 30 polls at 250 ms, 8 MiB response cap.
- Example: `GANTRY_METADEFENDER_CORE_URL=http://10.20.0.15:8008`, `GANTRY_METADEFENDER_CORE_MIN_CONSENSUS=2`

### Commercial ICAP antivirus appliances (`IcapMultiAv`)

Source: `crates/gantry-services/src/icap_av.rs`.

| Environment variable | Type / values | Default | Description |
| :--- | :--- | :--- | :--- |
| `GANTRY_ICAP_AV_ENDPOINTS` | Comma-separated endpoints (see below) | Unset (service does nothing) | ICAP AV servers scanned in parallel. |
| `GANTRY_ICAP_AV_FAIL_CLOSED` | `true` or `false` | Unset | Any unreachable engine, or invalid configuration, produces a blocking result (`ICAPAV-3`). |
| `GANTRY_ICAP_AV_MIN_CONSENSUS` | Unsigned integer, minimum 1 | `1` | Engines that must detect for a blocking result (`ICAPAV-1`). |

Endpoint formats: `name=icap://host:port/path`, `icap://host:port/path`, or `host:port/path`. The port defaults to `1344` and the path to `/avscan`. Unnamed entries are called `icap-av-1`, `icap-av-2`, and so on. IPv6 uses `[addr]:port`. Entries containing `@` or `\` are rejected.

- **Precedence is the reverse of the other engines:** the service parameters (`endpoints`, `fail_closed`, `min_consensus` under `/manage/services`) are used first, and the environment variables only fill gaps.
- Restricted files are not sent to endpoints that resolve outside RFC 1918 or loopback.
- Example: `GANTRY_ICAP_AV_ENDPOINTS=sophos=icap://10.0.0.10:1344/avscan,eset=icap://10.0.0.11:1344/scan`

### Microsoft Defender for Endpoint, local (`MicrosoftDefender`)

Source: `crates/gantry-services/src/mde.rs`.

| Environment variable | Type / values | Default | Description |
| :--- | :--- | :--- | :--- |
| `GANTRY_MDE_LOCAL_CMD` | Path to `mdatp`, or to `MpCmdRun.exe` | Unset (service does nothing) | Local Defender command line. |
| `GANTRY_MDE_LOCAL_FAIL_CLOSED` | `true` or `false` | Unset (`false`) | Treat a failed scan as blocking. |
| `GANTRY_MDE_LOCAL_TIMEOUT_SECS` | Unsigned integer, clamped to 5 to 300 | `30` | Scan timeout. |

- Configured only from these environment variables, never from per-submission parameters.
- Health (`mdatp health --output json`, 5-second timeout) is cached for 30 seconds. For `MpCmdRun`, health only checks that the file exists.
- Example: `GANTRY_MDE_LOCAL_CMD=/usr/bin/mdatp`, `GANTRY_MDE_LOCAL_FAIL_CLOSED=true`

---

## 13. Cloud and external intelligence services

These services send data (hashes, or for CAPE possibly files) to external endpoints. Cloud intelligence services skip restricted classifications. CAPE can receive restricted hashes and, with `submit_on_miss`, files under the address rules below. Variables are read each time the service runs.

### Microsoft Defender for Endpoint cloud reputation (`MicrosoftDefenderCloud`)

Source: `crates/gantry-services/src/mde.rs`.

| Environment variable | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `GANTRY_MDE_TENANT_ID` | Entra ID tenant ID | Unset | Required. |
| `GANTRY_MDE_CLIENT_ID` | App registration client ID | Unset | Required. |
| `GANTRY_MDE_CLIENT_SECRET` | Client secret | Unset | Required. |
| `GANTRY_MDE_API_URL` | HTTPS URL | `https://au.api.security.microsoft.com` | Defender API base. |
| `GANTRY_MDE_TOKEN_URL` | HTTPS URL | `https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token` | OAuth2 token endpoint. |

- The service is active only when tenant, client ID and secret are all set.
- Endpoints must be `https://` and resolve to public IPs.
- The same tenant, client and URL variables are used by the MDE indicator sink (§15).
- Example: `GANTRY_MDE_TENANT_ID=...`, `GANTRY_MDE_CLIENT_ID=...`, `GANTRY_MDE_CLIENT_SECRET=...`

### OPSWAT MetaDefender Cloud (`MetaDefender`)

Source: `crates/gantry-services/src/external_intel.rs`, `crates/gantry-server/src/routes/gatekeeper.rs`.

| Environment variable | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `GANTRY_METADEFENDER_API_KEY` | String | Unset (service does nothing) | API key. |
| `GANTRY_METADEFENDER_APIKEY` | String | Unset | Alias, used if the first is unset. |
| `GANTRY_METADEFENDER_URL` | URL | `https://api.metadefender.com` | API base. |

- Also used by `POST /api/v4/intel/ioc` (IOC lookups, rate limited per user) and `GET /api/v4/intel/metadefender/status`.
- Precedence: environment variable, then the service parameter `api_key`. The service parameter `base_url` is used only when no key is configured in the environment.
- Example: `GANTRY_METADEFENDER_API_KEY=...`

### VirusTotal (`VirusTotal`)

| Environment variable | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `GANTRY_VT_API_KEY` | String | Unset (service does nothing) | API key. |
| `GANTRY_VT_APIKEY` | String | Unset | Alias. |
| `GANTRY_VT_URL` | URL | `https://www.virustotal.com` | API base. |

Same precedence rules as MetaDefender Cloud (`api_key`, `base_url` service parameters).

### CAPEv2 sandbox (`CapeSandbox`)

| Environment variable | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `GANTRY_CAPE_URL` | URL | Unset (service does nothing unless the `url` service parameter is set) | CAPE REST API base. |
| `GANTRY_CAPE_TOKEN` | String | Unset | API token. |

- Precedence: environment variable, then service parameter (`url`, `token`). The `url` parameter is used only when no token is configured in the environment.
- `submit_on_miss` is a service parameter only (default `false`).
- For restricted markings such as `TLP:RED`, CAPE lookups and optional uploads require a direct connection without the outbound proxy. Every resolved address must be private or loopback. Restrict access to approved destinations because address type alone cannot establish ownership. A lookup sends the SHA-256. A file upload after a lookup miss requires `submit_on_miss=true`.
- A file that CAPE is still running is shown as such. Submit it again later to see the report.
- Example: `GANTRY_CAPE_URL=http://127.0.0.1:8000`, `GANTRY_CAPE_TOKEN=...`

URL rules: `http` or `https` only. Cloud metadata and link-local addresses are always refused. MetaDefender Cloud and VirusTotal have to be on public or loopback addresses.

If one of these services cannot be asked, does not accept the key, or has reached its limit, the submission shows an error for it. "Nothing found" means that it was asked and does not know the file.

---

## 14. SBOM and vulnerability extras

Source: `crates/gantry-services/src/sbom_vuln.rs`, `crates/gantry-services/src/cdr/mod.rs`, `crates/gantry-server/src/cdr_sandbox.rs`.

| Environment variable | Type / values | Default | Description |
| :--- | :--- | :--- | :--- |
| `GANTRY_OSV_BUNDLE_PATH` | Path to an OSV JSON file (object or array) | Unset | Advisories of your own, for example about software that you make. |
| `GANTRY_OSV_ONLINE` | `true` or `false` | Unset (`false`) | Allow online lookups at `https://api.osv.dev` (`/v1/querybatch` and `/v1/vulns/<id>`). |

**For the advisories of OSV itself, no setting is needed:** [import its ZIP files](console/gatekeeper.md#vulnerability-data).

### `GANTRY_OSV_BUNDLE_PATH`

- Files over 32 MiB, or with more than 100,000 advisories, are not used. The parsed bundle is cached by path, modification time and size.
- If it cannot be read, results say so, and Gatekeeper profiles that do not allow vulnerabilities hold files with packages in them.
- Used by the Gatekeeper SBOM stage, Gatekeeper API routes, and the MCP server, all in the server process.
- Also used by the `VulnSbom` service. With the sandbox on, the worker lists the components and the server looks them up, so the worker needs no access to the file.
- Example: `GANTRY_OSV_BUNDLE_PATH=/data/osv-bundle.json`

### `GANTRY_OSV_ONLINE`

- Up to 100 components per lookup, and up to 200 advisories. Everything but Windows programs is asked about. Skipped for restricted classifications. Runs in the server process, outside the sandbox.
- Do not set in air-gapped deployments.

---

## 15. SIEM and telemetry output sinks

Source: `crates/gantry-core/src/sinks.rs` (`SinkManager::from_env`), created when the engine starts (`crates/gantry-core/src/ingester.rs`).

Sinks can be created two ways:

- **Environment variables (this section).** Read once at start-up. Each creates an in-memory sink with a fixed ID. If a sink with that ID is already stored in the database, the environment version is not registered.
- **Console or API.** **Status** → **Connections** (`/status?tab=connections`) → **Add destination**, or `POST /api/v4/system/sinks`. Stored in the `siem_sinks` table (encrypted when a master key is active).

Environment sink IDs: `env-cef-syslog`, `env-splunk-hec`, `env-sentinel-webhook`, `env-elastic-ecs`, `env-generic-webhook`, `env-mde-indicators`.

### Shared settings

| Environment variable | Type / values | Default | Description |
| :--- | :--- | :--- | :--- |
| `GANTRY_SIEM_MIN_SCORE` | Signed integer | `0` | Minimum score for events from environment sinks. |
| `GANTRY_SIEM_AUDIT_EVENTS` | `true` or `false` | Unset (`false`) | Also send audit log entries to environment sinks, except Defender. See below. |
| `GANTRY_SIEM_ALLOW_RESTRICTED` | `true` or `false` | Unset (`false`) | Allow export of restricted classifications. Read for every event. |
| `GANTRY_SINK_HOSTNAME` | String | Falls back to `HOSTNAME`, then `gantry` | Source host name in events. Non-printable characters removed, maximum 255 characters. |

`GANTRY_SIEM_ALLOW_RESTRICTED`: by default events are dropped if their classification is empty, unparseable, or restricted under the active preset (TLP: `TLP:AMBER+STRICT` and above; PSPF: `PROTECTED` and above, or any caveat or dissemination group). Enabling it permits restricted events and their file hashes, subject to the filters and format of each sink.

`GANTRY_SIEM_AUDIT_EVENTS`: sinks added in the console or API have their own setting, **Also send the audit log** (`audit_events`, default `false`). Defender indicator sinks do not support it. Enabled sinks receive audit entries regardless of minimum score, with its time, actor, action, outcome, number, and hash. The target is sent if it is an account, a setting, a share, or a transfer ID, and sign-ins include the address and the reason for a refusal. File names and other details are not sent, because they can be classified. The number and hash let the SIEM show whether Gantry's own log was altered or cut short: compare them with `GET /api/v4/system/audit/export`.

In containers `HOSTNAME` is usually the container ID; set `GANTRY_SINK_HOSTNAME` for a stable name.

### CEF syslog

| Environment variable | Type / values | Default | Description |
| :--- | :--- | :--- | :--- |
| `GANTRY_SYSLOG_ADDR` | `udp://host:port`, `tcp://host:port`, `tls://host:port`, or `host:port` (UDP) | Unset | Enables the sink. The port is required. Invalid values log a warning and are skipped. |
| `GANTRY_SYSLOG_CA_PEM` | **PEM text** (not a file path) | Unset | CA certificates for `tls://`. **Required for `tls://`**; without it every send fails. |
| `GANTRY_SYSLOG_TLS_SERVER_NAME` | Host name | The host from `GANTRY_SYSLOG_ADDR` | TLS server name (SNI and verification). |

Example: `GANTRY_SYSLOG_ADDR=tls://siem.corp.internal:6514` with `GANTRY_SYSLOG_CA_PEM="$(cat /etc/gantry/siem-ca.pem)"`

### Splunk HTTP Event Collector

| Environment variable | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `GANTRY_SPLUNK_HEC_URL` | URL | Unset | Enables the sink. |
| `GANTRY_SPLUNK_HEC_TOKEN` | String | Unset | HEC token. |
| `GANTRY_SPLUNK_HEC_INDEX` | String | Unset | Target index. |
| `GANTRY_SPLUNK_HEC_SOURCETYPE` | String | `gantry:security` | Sourcetype. The `source` field is fixed to `gantry`. |

### Microsoft Sentinel / Azure Monitor

| Environment variable | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `GANTRY_SENTINEL_WEBHOOK_URL` | HTTPS URL | Unset | Enables the sink (Data Collection Endpoint/Rule URL). |
| `GANTRY_SENTINEL_TOKEN` | String | Unset | Bearer token. |

### Elastic Common Schema

| Environment variable | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `GANTRY_ELASTIC_URL` | URL | Unset | Elasticsearch/OpenSearch base. Events go to `<url>/_bulk`. |
| `GANTRY_ELASTIC_NDJSON_PATH` | File path | Unset | Append ECS documents as NDJSON. |
| `GANTRY_ELASTIC_INDEX` | String | `logs-gantry.triage-default` | Index name. |
| `GANTRY_ELASTIC_API_KEY` | String | Unset | API key. |

- The sink is created if either URL or NDJSON path is set; both can be used together.
- NDJSON paths given through the API are confined to the data directory (bare file names go under `<data-dir>/sinks/`). **Paths given through `GANTRY_ELASTIC_NDJSON_PATH` are not confined.** Make sure the path is not inside `gantry.db` or `filestore/`.

### Generic webhook

| Environment variable | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `GANTRY_WEBHOOK_URL` | URL | Unset | Enables the sink. JSON `POST`. |
| `GANTRY_WEBHOOK_SECRET` | `Header-Name: value`, or a plain value | Unset | If it contains `:`, sent as that header; otherwise sent as `X-Gantry-Secret: <value>`. |

### Microsoft Defender for Endpoint indicators

Pushes SHA-256 indicators to Defender for files that meet the minimum score. Only files that analysis found malicious are pushed. A transfer that a reviewer rejects, or a file that a rebuild policy does not allow, is not, and neither is a file on the safelist or one whose alert was marked as not malicious.

| Environment variable | Type / values | Default | Description |
| :--- | :--- | :--- | :--- |
| `GANTRY_MDE_INDICATOR_PUSH` | `true` or `false` | Unset (`false`) | Enables the sink. |
| `GANTRY_MDE_TENANT_ID`, `GANTRY_MDE_CLIENT_ID` | See §13 | Unset | Required. If missing, a warning is logged and the sink is not created. |
| `GANTRY_MDE_CLIENT_SECRET` | See §13 | Unset | Read when sending, not at start-up. |
| `GANTRY_MDE_API_URL`, `GANTRY_MDE_TOKEN_URL` | See §13 | See §13 | API and token endpoints. |
| `GANTRY_MDE_INDICATOR_ACTION` | `Audit`, `Warn`, `Block`, `BlockAndRemediate` (case, `_`, `-` and spaces ignored) | `Block` | Indicator action. Invalid values log a warning and use `Block`. |
| `GANTRY_MDE_INDICATOR_EXPIRATION_DAYS` | Unsigned integer | `90` | Indicator lifetime. |
| `GANTRY_MDE_INDICATOR_MIN_SCORE` | Signed integer | `GANTRY_SIEM_MIN_SCORE` if set, else `500` | Minimum score to push. |

Delivery limits for all sinks (fixed): 256-event queue per sink, 2 retries, 15-second HTTP timeout. Events that could not be delivered are kept, also across a restart, and sent again every 30 seconds, less often (up to every 15 minutes) to a receiver that stays down. Each sink keeps its newest 5,000. **Status** → **Connections** shows how many are waiting, and `GET /api/v4/system/sinks/{id}/dlq` lists them.

---

## 16. Secrets referenced by name (`*_env` fields)

Some settings stored in the database do not hold a secret. They hold the **name** of an environment variable that holds it. The variable must be set in the Gantry process environment. The name must follow the pattern below, otherwise the setting is rejected when saved.

| Setting | Field | Allowed variable names | Where configured | Read when |
| :--- | :--- | :--- | :--- | :--- |
| MFT connector secret (SFTP, SMB, S3, SharePoint) | `mft_config.secret_env` | `GANTRY_MFT_` followed by at least one of `A-Z 0-9 _`; at most 128 characters | `PUT /api/v4/transfer/connectors/{id}` | Each connector run. Missing: run fails with `Required MFT secret environment variable '<name>' is not set`. |
| MDE indicator sink (API-created) | `client_secret_env` | `GANTRY_MDE_` followed by at least one of `A-Z 0-9 _`; at most 64 characters. Default `GANTRY_MDE_CLIENT_SECRET` | **Status** → **Connections** → **Add destination**, or `POST /api/v4/system/sinks` | Each push. When a sink reads its secret from the environment, its `token_url` must be `https://`. |

The prefixes stop a stored setting from reading unrelated secrets such as `GANTRY_ADMIN_PASSWORD`.

Examples: `GANTRY_MFT_S3_SECRET=...`, `GANTRY_MDE_PROD_SECRET=...`

---

## 17. Standard and third-party environment variables

| Variable | Read by | Effect |
| :--- | :--- | :--- |
| `RUST_LOG` | Server log set-up; passed to sandbox workers | Overrides `GANTRY_LOG_LEVEL` when valid (see §2). |
| `HOSTNAME` | SIEM sinks | Fallback for `GANTRY_SINK_HOSTNAME`. |
| `PATH` | Tools for Defender; passed to sandbox workers | Normal search path. |
| `TMPDIR`, `TEMP`, `TMP` | Standard library temporary directory; passed to CDR workers | Location of temporary files (for example files for a local Defender and CDR work directories). |

`HTTP_PROXY`, `HTTPS_PROXY`, and `NO_PROXY` are not dependable: some connections use them and others ignore them on purpose. Set `GANTRY_OUTBOUND_PROXY` (§2) instead; then all of them are ignored.

---

## 18. Files in the data directory

`<data-dir>` is `--data-dir` (`./data` by default, `/data` in the container).

| Path | Created by | Purpose | Permissions | If lost |
| :--- | :--- | :--- | :--- | :--- |
| `<data-dir>/` | Server start | Root | `0700` (Unix) | Recreated empty. |
| `gantry.db` | Server start (SQLite, WAL mode) | All records: users, submissions, results, alerts, policies, settings, audit log | `0600` | **All state is lost.** Restore from backup. |
| `gantry.db-wal`, `gantry.db-shm` | SQLite | Write-ahead log and shared memory | `0600` | Do not delete while running. Remove only with the server stopped and when restoring a backup (see `docs/BACKUP_AND_DR.md`). |
| `filestore/` | Server start | Content-addressed file blobs, sharded as `filestore/a/b/c/d/<sha256>` | Inherits | Files cannot be downloaded, re-analysed or released. Metadata in `gantry.db` remains. |
| `transfers/` | Admin, when creating watched folder connectors | Connector watch, output and quarantine subfolders. All connector paths are confined under this folder. | Inherits | Pending files in those folders are lost. |
| `advisories/` | Import of vulnerability data | One database for each ecosystem | `0700` | Import the ZIP files again. They are not in backups. |
| `sinks/` | API, when an NDJSON sink is given a bare file name | Elastic NDJSON output | Inherits | Log output only. |
| `health.sock` | Server start | Socket for `gantry --healthcheck` | `0600` | Made again at the next start. |
| `gantry.lock` | Server start | Shows that a Gantry is running, so that the master key is not changed at the same time | `0600` | Made again at the next start. |
| `gantry.master.key` | Server, with `--encrypt-at-rest` and no other key source | AES-256-GCM master key (hex) | `0600` | **Not recoverable.** Encrypted secrets and blobs are unreadable (see §6). |
| `.gantry.master.key.<uuid>.tmp` | Server, transient | Atomic key creation | `0600` | Safe to delete when the server is stopped. |
| `agency_signing_key.pem` | Server, if no other signing key source | Ed25519 signing key (PKCS#8 PEM) | `0600` (enforced on load) | A new key is generated on next start; distribute the new public key (see §6). |
| `bootstrap-admin-password.txt` | Server, first boot without `GANTRY_ADMIN_PASSWORD` | Generated admin password | `0600` | Deleted when the password is changed. |

Back up with `gantry --backup`, which copies `gantry.db`, `filestore/` and `transfers/` together. Store `gantry.master.key` and `agency_signing_key.pem` separately. Full procedure: `docs/BACKUP_AND_DR.md`.

---

## 19. Container image and Docker Compose

We tested `docker compose up --build` from a checkout made under `umask 077` on Linux ARM64 with Docker Engine 29.5.2, BuildKit 0.30.0 and Docker Compose 5.8.0. With BuildKit 0.16.0 we tested only the `runtime-files` stage. User 65532 could read the models and licences. We have not established a minimum Docker version or tested Podman for this build.

### `Dockerfile`

| Setting | Value |
| :--- | :--- |
| Runtime image | Distroless (`gcr.io/distroless/base-nossl-debian13:nonroot`, and `libgcc`): no shell, no package manager, no `curl`, no OpenSSL. All base images are named by their digest |
| User | `65532:65532` |
| Working directory | `/data` |
| Volume | `/data` |
| Exposed ports | `8080` (HTTP), `1344` (ICAP), `2525` (mail gateway) |
| Environment | `GANTRY_BIND=0.0.0.0:8080`, `GANTRY_DATA_DIR=/data`, `GANTRY_CDR_SANDBOX=true`, `GANTRY_OCR_MODELS=/usr/share/gantry/ocr`, `RUST_LOG=info,gantry=info` |
| Health check | `gantry --healthcheck`, every 30 s, timeout 5 s, start period 10 s, 3 retries |
| Entrypoint | `/usr/local/bin/gantry` (arguments after the image name become flags) |

Because `GANTRY_BIND` is `0.0.0.0:8080`, the first-boot rules for non-loopback binds apply (§3): `GANTRY_ADMIN_PASSWORD` must be set to something other than `gantry-admin`, unless `GANTRY_NO_AUTH=true` (in which case a password file is generated).

For Kubernetes there is a [Helm chart](../KUBERNETES.md).

### `docker-compose.yml`

| Setting | Value |
| :--- | :--- |
| `restart` | `unless-stopped` |
| `init` | `true` |
| `security_opt` | `no-new-privileges:true` |
| `cap_drop` | `ALL` |
| `read_only`, `tmpfs` | Only `/data` and `/tmp` can be written to. `/tmp` is in memory |
| `mem_limit`, `pids_limit` | `${GANTRY_MEMORY:-4g}`, 1024 |
| `logging` | 10 files of 50 MB |
| `ports` | `${GANTRY_BIND_HOST:-127.0.0.1}:${GANTRY_PORT:-8080}:8080` |
| `volumes` | Named volume `gantry_data` mounted at `/data` |
| `environment` | `GANTRY_BIND=0.0.0.0:8080`, `GANTRY_DATA_DIR=/data`, `GANTRY_ADMIN_PASSWORD=${GANTRY_ADMIN_PASSWORD:?set a strong admin password in GANTRY_ADMIN_PASSWORD}` (required), `GANTRY_NO_AUTH=${GANTRY_NO_AUTH:-false}`, `GANTRY_SERVICE_API_KEY=${GANTRY_SERVICE_API_KEY:-}`, `GANTRY_CORS_ORIGINS=${GANTRY_CORS_ORIGINS:-}`, `GANTRY_CDR_SANDBOX=${GANTRY_CDR_SANDBOX:-true}`, `GANTRY_LOG_FORMAT=${GANTRY_LOG_FORMAT:-pretty}`, `GANTRY_METRICS_PUBLIC=${GANTRY_METRICS_PUBLIC:-false}`, `RUST_LOG=${RUST_LOG:-info,gantry=info}` |
| `healthcheck` | `["CMD", "/usr/local/bin/gantry", "--healthcheck"]`, the same check as the image |

Compose-only interpolation variables (read by Docker Compose, not by Gantry):

| Variable | Default | Effect |
| :--- | :--- | :--- |
| `GANTRY_BIND_HOST` | `127.0.0.1` | Host interface for the published port. |
| `GANTRY_PORT` | `8080` | Host port. |
| `GANTRY_IMAGE` | `gantry:latest`, built from source | The image, such as `ghcr.io/yumaitau/gantry:0.1.5`. Use `docker compose up --no-build` with it. |
| `GANTRY_MEMORY` | `4g` | The most memory that the container gets. `/tmp` counts. Give a gateway 8 to 16 GiB. |
| `GANTRY_TMP_SIZE` | `1g` | The most that `/tmp` can hold. |

Notes on the shipped compose file:

1. **`GANTRY_ADMIN_PASSWORD` is required.** Without it, `docker compose` stops before starting the container with `set a strong admin password in GANTRY_ADMIN_PASSWORD`. This also applies with `GANTRY_NO_AUTH=true`. Set it in `.env`, for example with `echo "GANTRY_ADMIN_PASSWORD=$(openssl rand -hex 16)" > .env`. Gantry refuses examples from these guides, and passwords that are easy to guess (§3).
2. `RUST_LOG` is always set, so `GANTRY_LOG_LEVEL` is ignored (§2).
3. Use a [Compose override for OCR](#override-the-ocr-folder-in-docker-compose) to change the model folder or turn text recognition off.

The commented `worker-example` service uses its own variables (`SERVICE_API_HOST`, `SERVICE_API_KEY`, `SERVICE_NAME`, `CONTAINER_MODE`). These belong to the example worker image, not to Gantry.

---

## 20. Settings stored in the database

These are changed at run time from the console or API, take effect without a restart, and are covered in detail by the console references in `docs/reference/console/`. Most changes are written to the audit log.

| Area | Console location | API | Notes |
| :--- | :--- | :--- | :--- |
| CDR policies | **Policies** (`/manage/policies`) | `/api/v4/cdr/policy`, `/api/v4/cdr/policy/{name}`, `.../reset` | Built-ins `default`, `strict`, `permissive`. Used by ICAP (`--icap-policy`), Gatekeeper profiles and transfers. |
| Gatekeeper profiles | **Gatekeeper** (`/gatekeeper`) → **Profiles** | `/api/v4/gatekeeper/profile/{name}` | Built-ins `default`, `zero-trust`, `email-gateway`, `kiosk`. |
| DLP policies | **Gatekeeper** → **Sensitive data** | `/api/v4/dlp/policy/{name}` | |
| SBOM and CVE gating | **Gatekeeper** → **Vulnerabilities** | | Offline bundle from `GANTRY_OSV_BUNDLE_PATH` (§14). |
| Threat feeds | **Gatekeeper** → **Threat feeds** | `POST /api/v4/feeds/import` | |
| Transfer policies | **Transfers** (`/transfers`) → **Policies** | `/api/v4/transfer/policy/{name}` | Used by `--smtp-policy`. |
| Quarantine review | **Transfers** → **Quarantine** | `/api/v4/transfer/quarantine/...` | `--require-mfa` applies here. |
| External shares | **Transfers** → **External shares** | `/api/v4/shares` | |
| Connectors (watched folders, SFTP, SMB, S3, Azure Blob, SharePoint) | **Transfers** → **Watched folders** (new ones on servers and in the cloud only through the API) | `/api/v4/transfer/connectors/{id}` | Paths confined under `<data-dir>/transfers/`; secrets via `GANTRY_MFT_*` (§16). |
| Entra ID SAML | **Users** → **Single sign-on** | `/api/v4/auth/sso/providers/{id}` | [Tenant ID and public signing certificate](../ENTRA_SAML.md) |
| TOTP MFA (own account) | **Account** (`/account`) | `/api/v4/auth/mfa/enroll`, `/verify`, `/disable` | Admin reset: `DELETE /api/v4/user/{username}/mfa`. |
| Services | **Services** (`/manage/services`) | `PUT /api/v4/service/{name}` | Fields: `enabled`, `timeout`, `accepts`, `rejects`, `disable_cache`, `default_result_classification`, `description`, `category`, `stage`, `config`, `submission_params`. Submitters may override only `SafelistBadlist.drop_safelisted` and `Extract.max_extracted`. |
| Signatures, heuristics, workflows | **Signatures**, **Heuristics**, **Workflows** | `/api/v4/signature`, `/api/v4/heuristic`, `/api/v4/workflow` | |
| Badlist and safelist | **Badlist**, **Safelist** | `/api/v4/badlist`, `/api/v4/safelist` | |
| Users and roles | **Users** (`/admin/users`, admin only) | `/api/v4/user/{username}` | `--ism-password-policy` applies. |
| User settings and API keys | **Account** (`/account`) | `/api/v4/user/settings/{username}`, `/api/v4/auth/apikey` | |
| SIEM sinks | **Status** → **Connections** (`/status?tab=connections`) | `/api/v4/system/sinks` | Encrypted at rest when enabled (§15). |
| Threat intelligence platforms (OpenCTI, MISP, TAXII 2.1) | **Gatekeeper** → **Threat feeds** | `/api/v4/intel/tip`, `/api/v4/intel/tip/{id}` | Encrypted at rest when enabled. |
| Data diode channels | | `GET /api/v4/diode/channels` | |

Read-only views of the effective configuration: `GET /api/v4/help/configuration`, `GET /api/v4/system/status`, `GET /api/v4/system/icap`, `GET /api/v4/system/mde`, `GET /api/v4/system/classification`, `GET /api/v4/av/health`.

---

## 21. Fixed values that are not configurable

Listed so that operators do not look for options that do not exist.

| Value | Setting | Source |
| :--- | :--- | :--- |
| Alert retention | 90 days | `crates/gantry-core/src/config.rs` |
| Default submission retention | 30 days | same |
| Room that stays free on the disk. With less, new files are refused | 50 MiB | `crates/gantry-store/src/disk.rs` |
| Warning about the disk | Less than a tenth is free, but at least 100 MiB and at most 10 GiB | same |
| Time to decide about a held mail | 30 days | `crates/gantry-server/src/smtp_gateway.rs` |
| Concurrent submissions | 16 | same |
| Concurrent services per file | 8 | same |
| Housekeeping interval | 60 s | same |
| Heartbeat interval | 5 s | same |
| Default extraction depth / files | 5 / 100 | same |
| Session lifetime | 86,400 s (24 h) | `crates/gantry-server/src/state.rs` |
| Concurrent Argon2 jobs / WebSocket connections / packing jobs | 8 / 128 / 4 | same |
| API request body limit, except for files | 1 MiB | `crates/gantry-server/src/lib.rs` |
| Concurrent CDR workers | 8 | `crates/gantry-server/src/cdr_sandbox.rs` |
| Memory of a sandbox worker (Linux) | 512 MiB, or 256 MiB and four times the file if that is more | same |
| ICAP connections | 100 | `crates/gantry-server/src/icap.rs` |
| SMTP gateway Gatekeeper profile | `email-gateway` | `crates/gantry-server/src/main.rs` |
| Rate-limit window | 60 s | `crates/gantry-server/src/enterprise_auth.rs` |

---

## 22. Developer and test tooling variables

Not read by the Gantry server.

| Variable | Used by | Default | Purpose |
| :--- | :--- | :--- | :--- |
| `GANTRY_USER` | `scripts/cdr-gauntlet.py` | `admin` | Username when `--user` is not given. |
| `GANTRY_PASSWORD` | `scripts/cdr-gauntlet.py` | Empty | Password when `--password` is not given. |
| `GANTRY_API_KEY` | `scripts/cdr-gauntlet.py`; examples in `README.md` | Unset | Bearer API key (`--api-key` default). |
| `GANTRY_BENCH_PYPDF_MEM_MB` | `scripts/benchmark-suite.py` | `1024` | Memory guard for the pypdf comparison. |
| `GANTRY_BENCH_PYPDF_TIMEOUT_S` | `scripts/benchmark-suite.py` | `120` | Timeout for the pypdf comparison. |
| `GANTRY_E2E_BASE_URL` | `frontend/playwright.config.ts` | `http://127.0.0.1:18095` | Base URL for browser tests. For those about passkeys, start Gantry with `GANTRY_PUBLIC_URL=http://localhost:<port>`, with the same port. |
| `PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH` | `frontend/playwright.config.ts` | Unset | Chromium binary for tests. |
| `CI` | `frontend/playwright.config.ts` | Unset | When set, one retry per test. |

The Vite development server (`frontend/vite.config.ts`) listens on port `5173` and proxies `/api` (including WebSockets) to `http://127.0.0.1:8080`. These values are fixed in the file.

---

## 23. Example: minimal production configuration

Single host, TLS terminated by a reverse proxy on the same host, Docker Compose. Every variable below is a real option described above.

`.env` (keep out of version control, mode `0600`):

```dotenv
# Published port stays on loopback; the reverse proxy connects to it.
GANTRY_BIND_HOST=127.0.0.1
GANTRY_PORT=8080

# First boot: required because the container binds 0.0.0.0 (section 3).
GANTRY_ADMIN_PASSWORD=replace-with-a-long-random-passphrase
GANTRY_NO_AUTH=false

GANTRY_CDR_SANDBOX=true
GANTRY_LOG_FORMAT=json
GANTRY_METRICS_PUBLIC=false
GANTRY_SERVICE_API_KEY=replace-with-random-hex
# Only needed if the proxy rewrites the Host header.
GANTRY_CORS_ORIGINS=https://gantry.example.gov.au
```

`docker-compose.override.yml`:

```yaml
services:
  gantry:
    environment:
      GANTRY_CLASSIFICATION_PRESET: "tlp"
      GANTRY_COOKIE_SECURE: "true"
      GANTRY_ISM_PASSWORD_POLICY: "true"
      GANTRY_REQUIRE_MFA: "true"
      GANTRY_ENCRYPT_AT_REST: "true"
      GANTRY_MASTER_KEY_FILE: "/run/secrets/gantry_master_key"
      GANTRY_SIGNING_KEY_FILE: "/run/secrets/gantry_signing_key"
      # Every client shares the proxy's IP (section 5); rate limit at the proxy instead.
      GANTRY_API_RATE_LIMIT_RPM: "0"
    secrets:
      - gantry_master_key
      - gantry_signing_key

secrets:
  gantry_master_key:
    file: /etc/gantry/secrets/master.key       # 64 hex characters
  gantry_signing_key:
    file: /etc/gantry/secrets/signing_key.pem  # Ed25519 PKCS#8 PEM
```

Notes:

- Make the two secrets with `openssl rand -hex 16` and `openssl rand -hex 32`. Gantry does not start with the words that stand there.
- The reverse proxy must send `X-Forwarded-Proto: https` and keep the original `Host` header.
- If you prefer native TLS instead of a proxy, set `GANTRY_TLS_CERT` and `GANTRY_TLS_KEY` and change the health check to an `https://` URL that matches the certificate (§4).
- Choose `GANTRY_CLASSIFICATION_PRESET` before first boot; it cannot be changed once classified data exists.
- To make both keys, as root. They have to belong to the account in the container (`65532`), and nobody else may read them, or Gantry does not start:

  ```bash
  umask 077
  mkdir -p /etc/gantry/secrets && cd /etc/gantry/secrets
  openssl rand -hex 32 > master.key
  openssl genpkey -algorithm ed25519 -out signing_key.pem
  chown 65532:65532 master.key signing_key.pem
  ```

  Keep a copy of both in a safe place, away from this machine.

---

## 24. Example: air-gapped configuration

No outbound internet. Australian PSPF/ISM markings. Local ClamAV, on-premises MetaDefender Core, local Defender, internal SIEM over TLS, offline OSV bundle. Single native binary under a service manager. Every variable is a real option.

```dotenv
# Core
GANTRY_BIND=0.0.0.0:8443
GANTRY_DATA_DIR=/var/lib/gantry
GANTRY_ADMIN_PASSWORD=replace-with-a-long-random-passphrase
GANTRY_CLASSIFICATION_PRESET=au_pspf_ism
GANTRY_LOG_FORMAT=json
GANTRY_LOG_LEVEL=info

# Native HTTPS with client certificates
GANTRY_TLS_CERT=/etc/gantry/tls/fullchain.pem
GANTRY_TLS_KEY=/etc/gantry/tls/privkey.pem
GANTRY_TLS_CLIENT_CA=/etc/gantry/tls/client-ca.pem

# Authentication and passwords
GANTRY_REQUIRE_MFA=true
GANTRY_ISM_PASSWORD_POLICY=true
GANTRY_SERVICE_API_KEY=replace-with-random-hex

# Keys held outside the data directory
GANTRY_ENCRYPT_AT_REST=true
GANTRY_MASTER_KEY_FILE=/etc/gantry/master.key
GANTRY_SIGNING_KEY_FILE=/etc/gantry/signing.pem

# Sandbox (default, stated explicitly)
GANTRY_CDR_SANDBOX=true

# ICAP CDR for the web proxy, over TLS
GANTRY_ICAP_BIND=0.0.0.0:11344
GANTRY_ICAP_POLICY=strict
GANTRY_ICAP_TLS_CERT=/etc/gantry/tls/icaps-fullchain.pem
GANTRY_ICAP_TLS_KEY=/etc/gantry/tls/icaps-privkey.pem

# Local and on-premises antivirus, failing closed
GANTRY_CLAMD_ADDR=127.0.0.1:3310
GANTRY_CLAMAV_FAIL_CLOSED=true
GANTRY_METADEFENDER_CORE_URL=http://10.20.0.15:8008
GANTRY_METADEFENDER_CORE_API_KEY=replace-me
GANTRY_METADEFENDER_CORE_MIN_CONSENSUS=2
GANTRY_METADEFENDER_CORE_FAIL_CLOSED=true
GANTRY_MDE_LOCAL_CMD=/usr/bin/mdatp
GANTRY_MDE_LOCAL_FAIL_CLOSED=true

# Advisories of your own, if you have any. Import those of OSV as ZIP files instead (section 14).
GANTRY_OSV_BUNDLE_PATH=/var/lib/gantry/osv-bundle.json

# Internal SIEM over TLS syslog
GANTRY_SYSLOG_ADDR=tls://siem.agency.internal:6514
GANTRY_SYSLOG_CA_PEM="-----BEGIN CERTIFICATE-----
...
-----END CERTIFICATE-----"
GANTRY_SINK_HOSTNAME=gantry-01
```

Deliberately not set, because they reach the internet: `GANTRY_OSV_ONLINE`, `GANTRY_METADEFENDER_API_KEY`, `GANTRY_VT_API_KEY`, `GANTRY_MDE_TENANT_ID` / `GANTRY_MDE_CLIENT_ID` / `GANTRY_MDE_CLIENT_SECRET`, `GANTRY_MDE_INDICATOR_PUSH`. `GANTRY_CAPE_URL` may be set if CAPE runs inside the enclave.

Notes:

- `GANTRY_SIEM_ALLOW_RESTRICTED` is left unset; under `au_pspf_ism`, `PROTECTED` and above are not exported. Set it only if the SIEM is accredited for that data.
- A multi-line PEM value needs a service manager or `.env` loader that supports multi-line values. Behaviour of specific loaders is outside Gantry.

---

## 25. Option index

Counts: 35 server flags (30 with environment variables; 4 hidden internal flags), 61 further environment variables read by the server, 4 named-secret patterns, 4 standard environment variables, 2 compose interpolation variables, 8 tooling variables.

| Option | Section |
| :--- | :--- |
| `--admin-password` / `GANTRY_ADMIN_PASSWORD` | 2, 3 |
| `--alert-threshold` / `GANTRY_ALERT_THRESHOLD` | 2 |
| `--api-rate-limit-rpm` / `GANTRY_API_RATE_LIMIT_RPM` | 5 |
| `--bind` / `GANTRY_BIND` | 2 |
| `--callback-secret` / `GANTRY_CALLBACK_SECRET` | 11 |
| `--cdr-sandbox` / `GANTRY_CDR_SANDBOX` | 7 |
| `--change-master-key` | 6, 8 |
| `--cdr-worker` | 7 |
| `--classification-preset` / `GANTRY_CLASSIFICATION_PRESET` | 2 |
| `--cookie-secure` / `GANTRY_COOKIE_SECURE` | 5 |
| `--cors-origins` / `GANTRY_CORS_ORIGINS` | 5 |
| `--data-dir` / `GANTRY_DATA_DIR` | 2, 18 |
| `--encrypt-at-rest` / `GANTRY_ENCRYPT_AT_REST` | 6 |
| `--extra-ca-file` / `GANTRY_EXTRA_CA_FILE` | 2 |
| `--outbound-proxy` / `GANTRY_OUTBOUND_PROXY` | 2 |
| `--outbound-proxy-except` / `GANTRY_OUTBOUND_PROXY_EXCEPT` | 2 |
| `--healthcheck` | 8 |
| `--help`, `--version` | 8 |
| `--http-peer-policy` / `GANTRY_HTTP_PEER_POLICY` | 2 |
| `--icap-bind` / `GANTRY_ICAP_BIND` | 9 |
| `--icap-peer-policy` / `GANTRY_ICAP_PEER_POLICY` | 2, 9 |
| `--icap-policy` / `GANTRY_ICAP_POLICY` | 9 |
| `--icap-tls-cert` / `GANTRY_ICAP_TLS_CERT` | 9 |
| `--icap-tls-key` / `GANTRY_ICAP_TLS_KEY` | 9 |
| `--icap-upload-classification` / `GANTRY_ICAP_UPLOAD_CLASSIFICATION` | 9 |
| `--icap-upload-policy` / `GANTRY_ICAP_UPLOAD_POLICY` | 9 |
| `--ism-password-policy` / `GANTRY_ISM_PASSWORD_POLICY` | 5 |
| `--password-min-chars` / `GANTRY_PASSWORD_MIN_CHARS` | 5 |
| `--password-blocklist` / `GANTRY_PASSWORD_BLOCKLIST` | 5 |
| `--definitions-days` / `GANTRY_DEFINITIONS_DAYS` | 5 |
| `--transfer-days` / `GANTRY_TRANSFER_DAYS` | 5 |
| `--rejected-days` / `GANTRY_REJECTED_DAYS` | 5 |
| `--notify-reviewers-minutes` / `GANTRY_NOTIFY_REVIEWERS_MINUTES` | 5 |
| `--disable-unused-days` / `GANTRY_DISABLE_UNUSED_DAYS` | 5 |
| `--backup-dir` / `GANTRY_BACKUP_DIR` | 5 |
| `--backup-every-hours` / `GANTRY_BACKUP_EVERY_HOURS` | 5 |
| `--backup-keep` / `GANTRY_BACKUP_KEEP` | 5 |
| `--confirm-roles-days` / `GANTRY_CONFIRM_ROLES_DAYS` | 5 |
| `--two-administrators` / `GANTRY_TWO_ADMINISTRATORS` | 5 |
| `--session-hours` / `GANTRY_SESSION_HOURS` | 5 |
| `--sign-in-notice` / `GANTRY_SIGN_IN_NOTICE` | 5 |
| `--tls-min-version` / `GANTRY_TLS_MIN_VERSION` | 5 |
| `--log-format` / `GANTRY_LOG_FORMAT` | 2 |
| `--log-level` / `GANTRY_LOG_LEVEL` | 2 |
| `--metrics-public` / `GANTRY_METRICS_PUBLIC` | 5 |
| `--no-auth` / `GANTRY_NO_AUTH` | 2 |
| `--parser-worker` | 7 |
| `--passkey-code` | 8 |
| `--public-url` / `GANTRY_PUBLIC_URL` | 5 |
| `--remove-second-factor` | 8 |
| `--require-mfa` / `GANTRY_REQUIRE_MFA` | 5 |
| `--require-passkey` / `GANTRY_REQUIRE_PASSKEY` | 5 |
| `--sandbox-selftest`, `--sandbox-selftest-probe` | 7, 8 |
| `--service-api-key` / `GANTRY_SERVICE_API_KEY` | 5 |
| `--smtp-bind` / `GANTRY_SMTP_BIND` | 10 |
| `--smtp-peer-policy` / `GANTRY_SMTP_PEER_POLICY` | 2, 10 |
| `--smtp-classification` / `GANTRY_SMTP_CLASSIFICATION` | 10 |
| `--smtp-policy` / `GANTRY_SMTP_POLICY` | 10 |
| `--smtp-require-tls` / `GANTRY_SMTP_REQUIRE_TLS` | 10 |
| `--smtp-tls-cert` / `GANTRY_SMTP_TLS_CERT` | 10 |
| `--smtp-tls-key` / `GANTRY_SMTP_TLS_KEY` | 10 |
| `--smtp-upstream` / `GANTRY_SMTP_UPSTREAM` | 10 |
| `--smtp-upstream-ca` / `GANTRY_SMTP_UPSTREAM_CA` | 10 |
| `--smtp-upstream-tls` / `GANTRY_SMTP_UPSTREAM_TLS` | 10 |
| `--static-dir` / `GANTRY_STATIC_DIR` | 2 |
| `--tls-cert` / `GANTRY_TLS_CERT` | 4 |
| `--tls-client-ca` / `GANTRY_TLS_CLIENT_CA` | 4 |
| `--tls-key` / `GANTRY_TLS_KEY` | 4 |
| `--verify-audit-log` | 8 |
| `--verify-backup` | 8 |
| `GANTRY_CALLBACK_ALLOWED_HOSTS` | 11 |
| `GANTRY_CAPE_URL`, `GANTRY_CAPE_TOKEN` | 13 |
| `GANTRY_CLAMD_ADDR`, `CLAMD_ADDR`, `GANTRY_CLAMAV_FAIL_CLOSED` | 12 |
| `GANTRY_ELASTIC_URL`, `GANTRY_ELASTIC_NDJSON_PATH`, `GANTRY_ELASTIC_INDEX`, `GANTRY_ELASTIC_API_KEY` | 15 |
| `GANTRY_ICAP_AV_ENDPOINTS`, `GANTRY_ICAP_AV_FAIL_CLOSED`, `GANTRY_ICAP_AV_MIN_CONSENSUS` | 12 |
| `GANTRY_MASTER_KEY`, `GANTRY_MASTER_KEY_FILE`, `GANTRY_ACCEPT_NEW_MASTER_KEY` | 6 |
| `GANTRY_RETIRE_OIDC_SIGN_IN` | 6 |
| `GANTRY_MDE_LOCAL_CMD`, `GANTRY_MDE_LOCAL_FAIL_CLOSED`, `GANTRY_MDE_LOCAL_TIMEOUT_SECS` | 12 |
| `GANTRY_MDE_TENANT_ID`, `GANTRY_MDE_CLIENT_ID`, `GANTRY_MDE_CLIENT_SECRET`, `GANTRY_MDE_API_URL`, `GANTRY_MDE_TOKEN_URL` | 13, 15 |
| `GANTRY_MDE_INDICATOR_PUSH`, `GANTRY_MDE_INDICATOR_ACTION`, `GANTRY_MDE_INDICATOR_EXPIRATION_DAYS`, `GANTRY_MDE_INDICATOR_MIN_SCORE` | 15 |
| `GANTRY_METADEFENDER_API_KEY`, `GANTRY_METADEFENDER_APIKEY`, `GANTRY_METADEFENDER_URL` | 13 |
| `GANTRY_METADEFENDER_CORE_URL`, `_API_KEY`, `_RULE`, `_MIN_CONSENSUS`, `_FAIL_CLOSED` | 12 |
| `GANTRY_NOTIFY_WEBHOOK_URL`, `GANTRY_NOTIFY_SMTP_ADDR`, `GANTRY_NOTIFY_SMTP_FROM`, `GANTRY_NOTIFY_SMTP_TLS`, `GANTRY_NOTIFY_SMTP_CA` | 11 |
| `GANTRY_OSV_BUNDLE_PATH`, `GANTRY_OSV_ONLINE` | 14 |
| `GANTRY_SENTINEL_WEBHOOK_URL`, `GANTRY_SENTINEL_TOKEN` | 15 |
| `GANTRY_SIEM_MIN_SCORE`, `GANTRY_SIEM_AUDIT_EVENTS`, `GANTRY_SIEM_ALLOW_RESTRICTED`, `GANTRY_SINK_HOSTNAME` | 15 |
| `GANTRY_SIGNING_KEY_PEM`, `GANTRY_SIGNING_KEY_FILE` | 6 |
| `GANTRY_SPLUNK_HEC_URL`, `_TOKEN`, `_INDEX`, `_SOURCETYPE` | 15 |
| `GANTRY_SYSLOG_ADDR`, `GANTRY_SYSLOG_CA_PEM`, `GANTRY_SYSLOG_TLS_SERVER_NAME` | 15 |
| `GANTRY_VT_API_KEY`, `GANTRY_VT_APIKEY`, `GANTRY_VT_URL` | 13 |
| `GANTRY_WEBHOOK_URL`, `GANTRY_WEBHOOK_SECRET` | 15 |
| `GANTRY_MFT_*`, `GANTRY_MDE_*` (named secrets) | 16 |
| `RUST_LOG`, `HOSTNAME`, `PATH`, `TMPDIR`/`TEMP`/`TMP` | 17 |
| `GANTRY_BIND_HOST`, `GANTRY_PORT` | 19 |
| Tooling variables | 22 |
