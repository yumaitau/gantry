import type { DocPage } from '../types';

export const PAGES: DocPage[] = [
  {
    slug: 'admin-deployment',
    group: 'Administration & integrations',
    title: 'Admin & deployment runbook',
    summary:
      'Production security checklist, first boot, Docker and single-binary deployment, users and roles, CDR policies, monitoring, backups and recovery.',
    primaryAction: { label: 'Open System status', to: '/status' },
    sections: [
      {
        id: 'prod-checklist',
        heading: 'Production security checklist',
        bullets: [
          'Set a strong `GANTRY_ADMIN_PASSWORD` before first boot. On a non-loopback bind Gantry refuses to start without one, and it rejects examples from the guides, such as `gantry-admin`, and passwords that are easy to guess. Never enable `GANTRY_NO_AUTH=true` outside a local lab.',
          'Leave the parser sandbox on (`GANTRY_CDR_SANDBOX=true`, the default). It cannot be switched off from the command line; only `GANTRY_CDR_SANDBOX=false` does that.',
          'Terminate HTTPS at a reverse proxy (which must send `X-Forwarded-Proto: https` and keep the original `Host`) or use native TLS (`GANTRY_TLS_CERT`, `GANTRY_TLS_KEY`). Set `GANTRY_COOKIE_SECURE=true` to always mark the session cookie `Secure` and send HSTS.',
          'Choose the classification scheme before first boot with the environment variable `GANTRY_CLASSIFICATION_PRESET` (`tlp` or `au_pspf_ism`). It cannot be changed once classified data exists.',
          'Consider `GANTRY_REQUIRE_MFA=true`, `GANTRY_ISM_PASSWORD_POLICY=true` and `GANTRY_ENCRYPT_AT_REST=true`, and keep the master key and signing key outside the data volume.',
          'Set `GANTRY_LOG_FORMAT=json` and send results to a SIEM: System → Status → Connections → Add destination.',
          'Check **System → Status → Connections → Who may connect** to see what Gantry knows about who can reach HTTP, ICAP, and SMTP. Then try each port from a computer that should not reach it, because Gantry sees only its own listener and what Helm passes on. It does not see firewalls or proxies. ICAP and SMTP accept connections without a login password, so bind them to loopback or restrict clients with a firewall or Kubernetes `NetworkPolicy` (`networkPolicy.from`, `networkPolicy.icapFrom`, `networkPolicy.smtpFrom` with `networkPolicy.enabled: true`). Gantry cannot verify whether the cluster network plugin enforces `NetworkPolicy`.',
        ],
        callout: {
          tone: 'info',
          title: 'Every option with its default',
          body: 'The Configuration reference lists every flag and environment variable, grouped by subsystem, with defaults and constraints.',
        },
      },
      {
        id: 'first-boot',
        heading: 'First boot and the admin account',
        paragraphs: [
          'On every start Gantry checks whether a user named `admin` exists. If not, it creates one:',
        ],
        table: {
          headers: ['`GANTRY_ADMIN_PASSWORD`', 'Bind address', 'Result'],
          rows: [
            { cells: ['Set', 'Loopback', '`admin` is created with that password.'] },
            { cells: ['Set, and not easy to guess', 'Non-loopback', '`admin` is created with that password.'] },
            { cells: ['`gantry-admin`', 'Loopback', '`admin` is created with `gantry-admin` and a warning is logged. Change it immediately.'] },
            { cells: ['An example from the guides, or easy to guess', 'Non-loopback', 'Start-up refused, and the message says why.'] },
            {
              cells: [
                'Unset or empty',
                'Loopback',
                'A random 32-character password is written to `<data-dir>/bootstrap-admin-password.txt` (mode `0600`) and the path is logged.',
              ],
            },
            {
              cells: [
                'Unset or empty',
                'Non-loopback',
                'Start-up refused, unless `--no-auth` is on, in which case the random password file is generated as above.',
              ],
            },
          ],
        },
        callout: {
          tone: 'tip',
          title: 'After first sign-in',
          body: 'Gantry asks for a new password at the first sign-in, and then deletes `bootstrap-admin-password.txt`. If `admin` already exists, `GANTRY_ADMIN_PASSWORD` is ignored.',
        },
      },
      {
        id: 'deploy-docker',
        heading: 'Deploy with Docker Compose',
        paragraphs: [
          'The shipped `docker-compose.yml` publishes the port on `127.0.0.1:8080` by default (`GANTRY_BIND_HOST`, `GANTRY_PORT`) and binds Gantry to `0.0.0.0:8080` inside the container, so the non-loopback first-boot rules apply. `GANTRY_ADMIN_PASSWORD` is required: without it `docker compose` refuses to start with `set a strong admin password in GANTRY_ADMIN_PASSWORD`. The health check uses the built-in `gantry --healthcheck` probe. Put the settings in a `.env` file (mode `0600`) and, for extra settings, an override file.',
        ],
        code: {
          label: 'Minimal production .env and override (from the Configuration reference)',
          language: 'bash',
          content: `# .env
GANTRY_BIND_HOST=127.0.0.1
GANTRY_PORT=8080
GANTRY_ADMIN_PASSWORD=replace-with-a-long-random-passphrase
GANTRY_NO_AUTH=false
GANTRY_CDR_SANDBOX=true
GANTRY_LOG_FORMAT=json

# docker-compose.override.yml
services:
  gantry:
    environment:
      GANTRY_CLASSIFICATION_PRESET: "tlp"   # or au_pspf_ism
      GANTRY_COOKIE_SECURE: "true"

# then
docker compose up -d --build
docker exec gantry /usr/local/bin/gantry --healthcheck`,
        },
        callout: {
          tone: 'warn',
          title: 'Log level in the container',
          body: '`RUST_LOG` is always set by the compose file, so `GANTRY_LOG_LEVEL` has no effect in the container. Set `RUST_LOG` instead.',
        },
      },
      {
        id: 'deploy-kubernetes-linux',
        heading: 'Deploy on Kubernetes, or as a service on Linux',
        paragraphs: [
          'The Helm chart in `packaging/helm/gantry` runs Gantry as one pod without any rights. Passwords come from a Secret that you make. **The pod can connect only to name servers** until you list your identity provider, SIEM, antivirus, and mail server in `networkPolicy.egress`. Keep `networkPolicy.enabled: true`, list allowed inbound clients in `networkPolicy.from` (and `networkPolicy.icapFrom` / `networkPolicy.smtpFrom` when ICAP or SMTP is enabled, without wildcard rules), and check **System → Status → Connections → Who may connect** after installing (Gantry cannot check whether the cluster network plugin enforces `NetworkPolicy`). The volume has to be a disk: the database can be damaged on NFS and SMB.',
          'On a Linux machine with systemd, `install.sh` from the release archive sets Gantry up under an account of its own. The same script updates it, and leaves settings and data as they are.',
          'Each release also has an archive with everything for a network without internet. `docs/KUBERNETES.md` and `docs/LINUX_AND_OFFLINE.md` have the steps.',
        ],
        code: {
          label: 'Kubernetes',
          language: 'bash',
          content: `kubectl create namespace gantry
kubectl -n gantry create secret generic gantry --from-file=GANTRY_ADMIN_PASSWORD=admin-password
helm install gantry packaging/helm/gantry -n gantry --set existingSecret=gantry --wait`,
        },
      },
      {
        id: 'users-rbac',
        heading: 'Manage users, roles and CDR policies',
        steps: [
          {
            title: 'Create operator accounts (System → Users)',
            body: 'Set the username, name, email, clearance, and first password, and tick the roles they need: `Approver` and `Auditor` for transfers, `Administrator` only for administrators. Keep submitters and approvers separate. The pencil on a row changes an account later.',
            actionLabel: 'Open Users',
            actionTo: '/admin/users',
          },
          {
            title: 'Usernames must be new',
            body: 'Create user never overwrites an existing account. If the username is taken, the page shows `User \'{username}\' already exists` (HTTP 409) and nothing changes.',
          },
          {
            title: 'Tune CDR policies (Clean & transfer → Policies)',
            body: 'Administrators set `Allow`, `Sanitise` or `Disallow` for each kind of content in PDFs, Office files, web pages, pictures, text, AI models, recordings, and archives, and set limits for size and time. `All codes` lists the codes in the reports.',
            actionLabel: 'Open Policies',
            actionTo: '/manage/policies',
          },
          {
            title: 'Monitor health and the audit log (System → Status)',
            body: '`/healthz` is liveness. `/readyz` returns 200 when the database answers and the filestore exists, otherwise 503 (it is rate limited). `/metrics` is Prometheus exposition and needs authentication unless `GANTRY_METRICS_PUBLIC=true`. Status has a tab for whether the antivirus engines answer (Health), one for who may connect, the gateways, and where results go (Connections), and one for the audit log.',
            actionLabel: 'Open System status',
            actionTo: '/status',
          },
        ],
      },
      {
        id: 'disk-and-settings',
        heading: 'A full disk, and settings that do nothing',
        paragraphs: [
          'Gantry warns the administrators when less than a tenth of the disk is free, or less than 10 GiB on a large one: on **Status**, in the log, in `/readyz` and `/metrics`, and by mail. With less than 50 MiB it takes no more files, and mail that has to be held waits with its sender. People can still sign in. Make the disk larger, or delete old submissions and backups; Gantry goes on by itself. Never delete anything in the data folder by hand.',
          '**Certificates and malware definitions:** **Status**, a mail, and `/metrics` say when a TLS certificate has less than 30 days left, and when the definitions of ClamAV are 7 days old (`GANTRY_DEFINITIONS_DAYS`). Put a new certificate and its key in the place of the old files: Gantry uses them within a minute, without a restart.',
          '**After a restore,** mails that were approved and still waited in the backup go back under **Quarantine**, because they may have arrived since. Ask the recipients before you approve them again. **Overview** says how many there are.',
          '**Notices:** the first administrator starts with the address `admin@gantry.local`, which gets no mail. Enter a real one under **Users**. **Status** warns if no administrator has one. Reviewers get a mail about what waits for them, at most one in 15 minutes (`GANTRY_NOTIFY_REVIEWERS_MINUTES`).',
          'If a setting does nothing, look at the first lines of the log. Gantry names variables that are one or two letters from a real one, such as `GANTRY_SMTP_ALLOWED_DOMAIN`.',
        ],
      },
      {
        id: 'backups',
        heading: 'Backups and recovery',
        paragraphs: [
          'All persistent state lives under `--data-dir` (`./data` by default, `/data` in the container): `gantry.db` (SQLite in WAL mode) and `filestore/`. `gantry --backup` copies them together while Gantry runs, and `gantry --verify-backup` checks the copy. The keys are not in a backup: keep `gantry.master.key` and `agency_signing_key.pem` somewhere else. Schedules and Docker Compose are covered by `docs/BACKUP_AND_DR.md` in the repository.',
        ],
        code: {
          label: 'Back up, check, and restore',
          language: 'bash',
          content: `gantry --data-dir /data --backup /backups          # makes /backups/gantry-<time>
gantry --verify-backup /backups/gantry-<time>      # exits 0 if it can be restored

# Restore into an empty data directory, with Gantry stopped. Then put the keys back.
gantry --data-dir /data --restore /backups/gantry-<time>

# Verify the audit log hash chain (read-only)
gantry --data-dir /data --verify-audit-log`,
        },
        callout: {
          tone: 'warn',
          title: 'Encryption keys cannot be recovered',
          body: 'With encryption at rest on, losing `gantry.master.key` makes encrypted secrets and filestore blobs unreadable. Back the key up separately and securely.',
        },
      },
    ],
  },
  {
    slug: 'mde-and-integrations',
    group: 'Administration & integrations',
    title: 'Microsoft Defender (MDE), ICAP, API & MCP',
    summary:
      'Connect Gantry to Microsoft Defender for Endpoint (three layers), RFC 3507 ICAP proxies, SIEM sinks, the Strelka-style fast-path ingest API, and MCP agents.',
    primaryAction: { label: 'Open Services', to: '/manage/services' },
    sections: [
      {
        id: 'mde-3-layers',
        heading: 'Microsoft Defender for Endpoint: three layers',
        paragraphs: [
          'Gantry can use your organisation’s existing Microsoft Defender for Endpoint licence. MDE is a separately licensed Microsoft product; Gantry only connects to it. Administrators can see the status of all three layers on System → Status or with `GET /api/v4/system/mde` (non-administrators always see MDE as not configured).',
        ],
        table: {
          headers: ['Layer', 'Component', 'How to enable', 'Classification safety'],
          rows: [
            {
              cells: [
                '1 · Local AV engine',
                '`MicrosoftDefender` (CORE stage)',
                'Set `GANTRY_MDE_LOCAL_CMD=/usr/bin/mdatp` (or the path to `MpCmdRun.exe`). Optional: `GANTRY_MDE_LOCAL_FAIL_CLOSED=true`, `GANTRY_MDE_LOCAL_TIMEOUT_SECS` (default `30`, clamped 5 to 300).',
                'Runs locally; nothing leaves the host.',
              ],
            },
            {
              cells: [
                '2 · Cloud reputation',
                '`MicrosoftDefenderCloud` (SECONDARY stage)',
                'Set `GANTRY_MDE_TENANT_ID`, `GANTRY_MDE_CLIENT_ID` and `GANTRY_MDE_CLIENT_SECRET`. `GANTRY_MDE_API_URL` defaults to `https://au.api.security.microsoft.com`.',
                'Hash lookups only; skipped for restricted classifications.',
              ],
            },
            {
              cells: [
                '3 · Closed-loop indicators',
                'Hashes of malicious files, sent to Defender',
                'Status → Connections → Add destination, kind `Microsoft Defender: block malicious files`, or set `GANTRY_MDE_INDICATOR_PUSH=true` with the tenant variables. `GANTRY_MDE_INDICATOR_ACTION` defaults to `Block`; minimum score defaults to `500`; indicators expire after `90` days.',
                'Pushes SHA-256 indicators to `POST /api/indicators`; restricted events are not exported unless `GANTRY_SIEM_ALLOW_RESTRICTED` is set.',
              ],
              actionLabel: 'Connections',
              actionTo: '/status?tab=connections',
            },
          ],
        },
        callout: {
          tone: 'info',
          title: 'Local mdatp exclusion tip',
          body: 'When running layer 1, add Gantry’s working and temporary directories to MDE real-time exclusions so Defender does not quarantine a sample mid-scan before Gantry finishes analysis.',
        },
      },
      {
        id: 'icap-gateway',
        heading: 'RFC 3507 ICAP gateway (proxies and mail relays)',
        paragraphs: [
          'The ICAP server is off unless `--icap-bind` / `GANTRY_ICAP_BIND` is set; there is no default port. `--icap-policy` / `GANTRY_ICAP_POLICY` (default `default`) sets the CDR policy for requests without `?policy=`, and must name an existing policy or start-up stops. The service path is ignored: the method (REQMOD or RESPMOD) and the `policy` query parameter decide what happens.',
          'ICAP accepts connections without a login password. Bind it to loopback or restrict clients with a firewall or `networkPolicy.icapFrom`, and look at **System → Status → Connections → Who may connect**.',
        ],
        code: {
          label: 'Example ICAP configuration and URIs',
          language: 'text',
          content: `GANTRY_ICAP_BIND=0.0.0.0:1344
GANTRY_ICAP_POLICY=default

icap://<gantry-host>:1344/respmod?policy=strict
icap://<gantry-host>:1344/reqmod?policy=default`,
        },
      },
      {
        id: 'fast-path-ingress',
        heading: 'Fast-path ingest and SIEM sinks',
        paragraphs: [
          'For mail filters or network taps, `POST /api/v4/ingest` scans one file within a timeout (default 30 seconds, clamped 1 to 300) and returns a flat Strelka-style JSON event. `persist` defaults to `malicious_only` (also `always` or `never`); `cdr=true` runs CDR as well; `profile` applies a Gatekeeper profile.',
          'Administrators send results to CEF Syslog, Splunk, Microsoft Sentinel, Elasticsearch, a webhook, or Microsoft Defender under System → Status → Connections → Add destination, or with environment variables.',
        ],
        code: {
          label: 'Synchronous fast-path scan with inline CDR',
          language: 'bash',
          content: `curl -sS -X POST "https://<gantry-host>/api/v4/ingest?source=mail-gw&persist=malicious_only&cdr=true" \\
  -H "Authorization: Bearer $GANTRY_API_KEY" \\
  -F "bin=@./attachment.pdf"`,
        },
      },
      {
        id: 'mcp-server',
        heading: 'Built-in 24-tool MCP server',
        paragraphs: [
          'Connect MCP-compatible agents to `POST /api/v4/mcp` with a session or an `Authorization: Bearer` API key. Each tool checks the caller’s API key permissions and classification clearance. See the API overview for the tool list.',
        ],
        code: {
          label: 'List available MCP tools',
          language: 'bash',
          content: `curl -sS -X POST "https://<gantry-host>/api/v4/mcp" \\
  -H "Content-Type: application/json" \\
  -H "Authorization: Bearer $GANTRY_API_KEY" \\
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'`,
        },
        table: {
          headers: ['Reference', 'Covers'],
          rows: [
            { cells: ['API overview', 'Authentication, conventions, endpoint groups, MCP tools, WebSockets, ICAP and SMTP.'], actionLabel: 'Open', actionTo: '/docs/api' },
            {
              cells: ['Configuration: integrations & sinks', 'Every ICAP, SMTP, AV engine, cloud intelligence and SIEM sink option.'],
              actionLabel: 'Open',
              actionTo: '/docs/configuration-integrations',
            },
          ],
        },
      },
    ],
  },
];
