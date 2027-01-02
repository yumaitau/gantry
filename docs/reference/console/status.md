# System status

> Route: `/status` (tabs: `?tab=connections`, `?tab=audit`) · Source: `frontend/src/pages/StatusPage.tsx`, `frontend/src/components/AuditLog.tsx` · Access: any signed-in user; **Who may connect**, destinations for results and tests are for administrators, the audit log for administrators and auditors

![System status](../../assets/screenshots/06-siem-status.png)

## Purpose and access

See whether Gantry and its scanners work, what other systems it is connected to, and who did what. It is under **System → Status**. **Not updating** at the bottom of the side list also leads here.

| Tab | What it has | Who |
| --- | --- | --- |
| **Health** | The server, antivirus engines, and threat intelligence | Everybody. Administrators also see storage, waiting files, the sandbox, and details of the engines, and can test them. |
| **Connections** | Who may connect, the web and mail gateways, where results go, and addresses for programs | Everybody. **Who may connect** and **Results go to** are for administrators. |
| **Audit log** | Who did what | Administrators, and auditors with the highest clearance |

**Health** and **Connections** reload every 10 seconds.

If entries are missing from the audit log, an alert at the top says how many. The server log says what is missing. "The audit log cannot be written to, so no files are released." most often means that the disk of the server is full.

If an enabled service is open to any client that can reach it — because `networkPolicy.enabled` is `false`, a Helm peer list (`networkPolicy.from`, `networkPolicy.icapFrom`, `networkPolicy.smtpFrom`) is empty, a wildcard rule allows all clients, or the web (ICAP) or mail (SMTP) gateway listens on a non-loopback address without a peer list — an alert at the top of **Overview** and **Status** names the affected services and settings and links to **Connections**. An HTTP listener bound to a non-loopback address without Kubernetes `NetworkPolicy` metadata (such as inside Docker Compose behind a host loopback port bind) is shown under **Who may connect** without triggering an alert banner on **Overview**.

## Health

| Field | Meaning |
| --- | --- |
| **Version**, **Running for** | Server version and uptime |
| **Storage used**, **Free disk space** | Administrators see the size of the stored files and the space left on the data disk. Either can be **Unknown**. |
| **Last good backup** | Only for administrators, if [Gantry makes backups](../../BACKUP_AND_DR.md#let-gantry-make-them). If the last one failed, an alert at the top says why. |
| **Files waiting** | Only there when files wait to be scanned |
| **Sandbox** | **On**, or in red **Off: files are opened in the server itself** |

If Gantry sends mails and no administrator has an email address for them, an alert at the top says so. `admin@gantry.local`, which the first administrator starts with, does not count.

**Antivirus and threat intelligence** has a row for each engine that is set up, with its version and the age of its definitions if they are known.

- **Does not answer** means that Gantry cannot reach it. **Does not answer, so files are held** means that nothing is let through until it does.
- **Test** tries it, and says how long it took and what it answered.

**Not set up** opens a list of the others, for administrators with the environment variables that they need:

| Engine | Settings |
| --- | --- |
| ClamAV | `GANTRY_CLAMD_ADDR` (and `GANTRY_CLAMAV_FAIL_CLOSED=true` to hold files when it does not answer) |
| Microsoft Defender on this server | `GANTRY_MDE_LOCAL_CMD` (and `GANTRY_MDE_LOCAL_FAIL_CLOSED=true`) |
| Microsoft Defender in the cloud | `GANTRY_MDE_TENANT_ID`, `GANTRY_MDE_CLIENT_ID`, `GANTRY_MDE_CLIENT_SECRET` |
| OPSWAT MetaDefender Core | `GANTRY_METADEFENDER_CORE_URL` (and `GANTRY_METADEFENDER_CORE_API_KEY`) |
| Antivirus products that speak ICAP | `GANTRY_ICAP_AV_ENDPOINTS`, for example `eset=icap://host:1344/avscan` |
| OPSWAT MetaDefender Cloud | `GANTRY_METADEFENDER_API_KEY` |
| VirusTotal | `GANTRY_VT_API_KEY` |

The YARA scanner is built in and always on. [Services](services.md) says how often each service ran and failed.

### When a measurement is unknown

![System status with storage used and free disk space unknown](../../assets/screenshots/24-storage-unknown.png)

**0 B** means a measured zero. **Unknown** means Gantry could not get that reading. Check that the data volume is mounted, that the service can read its directories, and that the host reports free space. Check the actual free space on the host before taking more files. Choose **Refresh** after repairs. Gantry caches a successful storage total for up to 30 seconds and retries a failed measurement on the next request.

On upgrade, allow `null` for `storage_bytes` and `disk` in the administrator response. An unavailable Prometheus gauge is absent. Alert on missing samples separately from low space. The readiness probe can report `disk: "unknown"` even when the database and filestore are reachable. See [Health and metrics](../API_REFERENCE.md#12-system-audit-log-siem-sinks-health-and-metrics).

A missing or unreadable filestore root causes `/readyz` to return HTTP 503. The supplied Helm chart runs the same check for readiness and liveness. Kubernetes stops sending traffic to the unready pod and restarts the container after ten consecutive liveness failures, about five minutes at 30-second intervals. Check the volume mount and service permissions before restarting it manually. Unknown disk capacity alone does not trigger a restart.

## Connections

### Who may connect

![Who may connect on System status](../../assets/screenshots/30-who-may-connect.png)

For administrators. Lists **Web and API (HTTP)**, **Web gateway (ICAP)**, and **Mail gateway (SMTP)** with their bind address, who may connect, and what to check.

| Policy (`network_access.*.policy`) | What **Who may connect** shows | Alert banner on **Overview** and **Status** | What to check |
| --- | --- | --- | --- |
| `disabled` | **Off** | No | — |
| `loopback` | **Only this machine (loopback)** | No | If a reverse proxy is in front, check who may reach the proxy. |
| `network_open` | **Every client that can reach this address** | Yes for ICAP and SMTP (they accept connections without a login password), and for non-loopback HTTP when `--no-auth` or `GANTRY_METRICS_PUBLIC=true` is set; no for authenticated HTTP alone | Gantry does not filter client IP addresses. Restrict access with a firewall, reverse proxy, or Kubernetes `NetworkPolicy`. |
| `open` | **Every client that can reach the service (empty peer list)** | Yes | Add allowed clients to `networkPolicy.from`, `networkPolicy.icapFrom`, or `networkPolicy.smtpFrom`. |
| `policy_disabled` | **Every client that can reach the service (NetworkPolicy is off)** | Yes | Set `networkPolicy.enabled` to `true` and add allowed clients to the peer list for each enabled service. |
| `unrestricted_rule` | **Every client that can reach the service (wildcard peer rule)** | Yes | Replace wildcard rules (such as `0.0.0.0/0` or an empty `namespaceSelector`) in the peer list. |
| `network_policy` | **Configured in NetworkPolicy (cluster enforcement not checked)** (or with rule count when supplied) | Only for HTTP with `--no-auth` or `GANTRY_METRICS_PUBLIC=true` | Gantry cannot check how wide the rules are, whether another `NetworkPolicy` allows more, or whether the cluster network plugin enforces them. |
| missing, `null`, or not known to the console | **Unknown** | Yes | Reload the page, and check that the console and the server have the same version. |

If the status cannot be read at all, **Overview** and **Status** say so and offer **Try again**. No alert about a problem then means nothing.

**Cluster enforcement is not checked.** When a service shows **Configured in NetworkPolicy**, Gantry only reports the peer rules configured for it and cannot verify whether the cluster's network plugin (CNI) enforces `NetworkPolicy` objects. Confirm enforcement directly in the cluster (for example with Calico or Cilium).

On upgrade, `GET /api/v4/system/status` adds the optional administrator-only `network_access` object (`http`, `icap`, `smtp`). Clients that read `/api/v4/system/status` as non-administrators should treat `network_access` as optional. After upgrading a Helm deployment, check **Status → Connections** and set `networkPolicy.enabled: true` together with explicit peer rules in `networkPolicy.from`, `networkPolicy.icapFrom`, and `networkPolicy.smtpFrom` rather than empty lists or wildcard rules.

### Web gateway (ICAP)

Only there if the gateway runs (`GANTRY_ICAP_BIND`). It is set up with environment variables, not here.

The first line says whether uploads are checked for markings, words, and sensitive data. If it is red, marked files can leave over the web. Set `--icap-upload-policy` to check them.

Below are the address, the CDR policy, and how many requests came in, were cleaned, and were blocked. **Not scanned** and **Errors** are only there if there are any. Files count as not scanned when an antivirus engine did not answer.

### Mail gateway

Only there if the gateway runs (`--smtp-bind`). It says where mail goes, whether it arrives and leaves encrypted, and how many messages were delivered unchanged, delivered with something removed, held, and turned away since the last start. **Last problem** says why the newest mail did not arrive, if it was not held. Only administrators see that.

If a forwarded message has `outcome=incomplete`, open the `smtp.gateway.forward` audit entry and read `checks` for each affected part. Repair the policy or file and run the check again before relying on the message. Check `sanitised` separately to see whether the gateway changed it. A required hold still stops delivery.

### Results go to

On upgrade, include `submission_failed` in event filters for failed analyses. These events carry verdict `error`, CEF message ID `SUBMISSION_FAILED` and Elastic `event.outcome` of `failure`. The score is not a verdict. Marking and score filters still apply, so a destination with a positive minimum score can miss a failure with score zero. Completed analyses continue to use `submission_completed`, including those with service errors. Check the saved submission for the service count. Existing deliveries are not rewritten.

Send verdicts, alerts, and the audit log to a SIEM such as Sentinel, Splunk, or Elastic. For administrators.

| Column | Content |
| --- | --- |
| **Name** | And the kind, **Paused** if it is off, and the last error |
| **Address** | Secrets are left out |
| **What is sent** | From which score on, and whether the audit log is sent too |
| **Sent** | How many events. Below it, those that failed, those that are **waiting** to be sent again, and those that were **kept back for their marking**. |

**Add a destination**

1. Click **Add destination** and choose the **Kind**.
2. Enter a **Name**.
3. Choose which results are sent. **Results from a score of** 500, the value at first, sends malicious files only, and 0 sends everything.
4. Tick **Also send the audit log** if you want that. It sends every entry, whatever the score, with account names and the addresses of the computers that people use, but without file names.
5. Fill in the fields of the kind:

   | Kind | What it needs |
   | --- | --- |
   | **CEF Syslog** | **Protocol**, **Syslog Host / IP**, and **Port** (6514 for TLS, otherwise 514). TLS also needs the **CA Certificate (PEM)** of the authority that issued the certificate of your syslog server. TCP and UDP are not encrypted, and UDP does not say whether an event arrived. |
   | **Splunk** | **Splunk URL**, such as `https://splunk.internal:8088`, and the **HEC Token**. Without an **Index (optional)**, the default index of the token is used. |
   | **Microsoft Sentinel** | **Target Webhook URL**: the address of the data collection rule in Azure Monitor. **Bearer Token (optional)**. |
   | **Elasticsearch** | The URL of the cluster, or a file name that ends with `.ndjson`, `.jsonl`, or `.log`, which Gantry writes in its data folder. **Index / Data Stream Name** is `gantry-events` at first. **Elastic API Key (optional)**. |
   | **Webhook (JSON)** | **Target Webhook URL**. The **Secret Header Value (optional)** is sent as `X-Gantry-Secret`, so that the receiver can check who is calling. |
   | **Microsoft Defender: block malicious files** | See below |

6. Click **Add destination**, and then **Test** in its row.

A destination cannot be changed. Delete it and add it again. **Delete** asks first. Events that still wait for it are lost, and its secret cannot be shown again. One that comes from an environment variable is back when Gantry restarts.

**Block malicious files in Microsoft Defender.** This tells Defender for Endpoint the hashes of files that Gantry found malicious.

| Field | What to enter |
| --- | --- |
| **MDE Geo Endpoint** | The region of your tenant. Australia at first. |
| **Entra ID Tenant ID**, **App Registration Client ID** | The app registration needs the permission `Ti.ReadWrite.All` |
| **Client Secret Env Var (recommended)** | The variable of the server with the secret. Its name has to start with `GANTRY_MDE_`. |
| **Inline Client Secret (optional)** | The secret itself, if you do not use a variable |
| **Indicator Action** | Block, block and quarantine, warn, or only log |
| **Expiration (days)** | How long Defender keeps each hash. 90 at first. |

Only files that analysis found malicious are sent. A transfer that a reviewer rejects, a file that a cleaning policy does not allow, a file on the safelist, and one whose alert was marked as not malicious are not.

**What is kept back.** Whatever the kind, events with a high marking are not sent: `TLP:AMBER+STRICT` and `TLP:RED`, or `PROTECTED` and above. `GANTRY_SIEM_ALLOW_RESTRICTED=true` changes that.

**If a destination does not answer,** Gantry keeps its newest 5,000 events, also across a restart, and sends them again, every 30 seconds at first and every 15 minutes at most. `GET /api/v4/system/sinks/{id}/dlq` lists them, and `POST …/dlq/replay` sends them at once. If you change a sink, what still waits goes out with the new settings; entries of the audit log do not if you turned them off. Events that are lost all the same, for example because more than 5,000 wait, are in `dropped_count` of the API and in `gantry_siem_sink_events_total` with `status="dropped"`.

### Addresses for programs

Each with a button to copy it:

| Text | Address | Sign-in |
| --- | --- | --- |
| **Scan a file and wait for the verdict** | `/api/v4/ingest/` | API key |
| **Tools for an AI assistant (MCP)** | `/api/v4/mcp` | API key |
| **Description of the API (OpenAPI)** | `/api/v4/openapi.json` | None |
| **Metrics (Prometheus)** | `/metrics` | Administrator, unless `GANTRY_METRICS_PUBLIC=true` |
| **Whether the server is ready** | `/readyz` | None |

## Audit log

Newest first. An auditor needs the highest clearance too, because entries can name files of any classification.

- **Show entries with** finds a text anywhere in an entry: a person, a partner, a file, the ID of a transfer, or an action, such as `auth` for everything about signing in.
- Check **CSV and table** for the search in use. Select the × beside it to clear the search. **Download CSV** saves the entries that you searched for, or all, as a table, for whoever has to show what happened. The download is in the log too. `GET /api/v4/system/audit/export?format=csv&sign=true` gives a signed one.
- Click a row for its details: the exact time with the time zone, the number of the entry, and what else was recorded. For a changed setting, it has each field with its value before and after. That a secret changed is shown, but not what it was.
- What was refused or went wrong is red.
- **Load older entries** goes further back. Entries that are written in the meantime wait behind **Show … new entries**, so that rows stay in place while you read.

To check that nobody altered the log, or to export it, use `GET /api/v4/system/audit/verify` and `GET /api/v4/system/audit/export?format=json`.

## API

- `GET /api/v4/system/status`, `/api/v4/system/icap`, `/api/v4/system/smtp`, `/api/v4/av/health`: for everybody, with less for those who are not administrators (`network_access` is included in `/api/v4/system/status` for administrators only)
- `POST /api/v4/av/test`: test an engine
- `GET`, `POST /api/v4/system/sinks`, `DELETE /api/v4/system/sinks/{id}`, `POST /api/v4/system/sinks/{id}/test`: destinations. The API also takes `sourcetype` and `source` for Splunk, and `token_url` for Defender.
- `GET /api/v4/system/audit?limit=&offset=&action=&text=`: the audit log
