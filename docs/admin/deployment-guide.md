# Deployment guide

How to plan, install, check, and update Gantry. For each way to install it, there is a drawing and the steps. The details of each step are in the linked pages.

- [Choose](#choose)
- [Before you start](#before-you-start)
- [Variant 1: one server in a DMZ](#variant-1-one-server-in-a-dmz)
- [Variant 2: container](#variant-2-container)
- [Variant 3: Kubernetes](#variant-3-kubernetes)
- [Variant 4: two networks with a diode](#variant-4-two-networks-with-a-diode)
- [Variant 5: in the way of mail](#variant-5-in-the-way-of-mail)
- [Variant 6: behind a web proxy](#variant-6-behind-a-web-proxy)
- [Without internet](#without-internet)
- [Settings for sensitive networks](#settings-for-sensitive-networks)
- [Check it](#check-it)
- [Update, and go back](#update-and-go-back)
- [If something goes wrong](#if-something-goes-wrong)

## Choose

```mermaid
flowchart TD
  A{Two networks with<br/>different classifications?} -->|Yes| B[Variant 4<br/>one Gantry on each side]
  A -->|No| C{Do you run<br/>Kubernetes already?}
  C -->|Yes, and it fits| D[Variant 3]
  C -->|No| E{Containers<br/>usual for you?}
  E -->|Yes| F[Variant 2]
  E -->|No| G[Variant 1<br/>Linux service]
  B --> H[Each side is variant 1, 2, or 3]
```

Mail (variant 5) and the web (variant 6) are switched on in any of them. **For a DMZ and for classified networks, we suggest variant 1:** one machine with nothing else on it is the easiest to lock down and to assess.

Gantry is always one server. Two of them cannot share their data.

## Before you start

| You need | Notes |
| :--- | :--- |
| A Linux machine, x86-64 or ARM | glibc 2.36 or later for the service, such as Debian 12, Ubuntu 24.04, or RHEL 10. The container runs on older systems too. |
| 2 cores, 4 GiB of memory, 50 GB of disk to try it | For a gateway, see [how big the server has to be](#how-big-the-server-has-to-be) |
| A local disk | Not NFS or SMB: the database can be damaged there |
| A name and a certificate | For the console, and for mail if you use it |
| An antivirus engine | ClamAV, or one that speaks ICAP. Better two. **Required by default.** Empty files and files cleared by the safelist are exempt. Other files need an antivirus or [explicit acceptance](../guides/02-administrator-setup.md#connect-the-antivirus). Other checks still apply. |
| Microsoft Entra ID SAML | Or local accounts with passkeys or authenticator codes |
| A place for keys | A safe or a vault that does not depend on this machine |
| A place for logs and for backups | Not on this machine |
| Decisions | The marking scheme (it cannot be changed later), the highest marking, who approves, and which kinds of files are allowed |

**Make the keys first,** on a computer that you trust:

```bash
umask 077
openssl rand -hex 32 > master.key
openssl genpkey -algorithm ed25519 -out signing.pem
```

The OpenSSL that comes with macOS (LibreSSL) cannot make the second key. Use a Linux machine, or OpenSSL from Homebrew.

Put a copy of both into the safe. Without the master key, nobody can read the stored files again.

## How big the server has to be

**In short:** for 300 people, start with 4 cores, 8 GiB of memory, and a disk for what you keep. If many scans and photos go through, more cores help most. Then measure with your own files.

On 1 January 2027 we measured the 0.1.4 build with made-up files. The container had **4 cores and 8 GiB of memory** on a Mac with an external SSD. Other jobs ran on the same machine. We explicitly accepted operation without an antivirus for this test. Include your antivirus and your own files when sizing a server.

**One file at a time.** We sent three different files of each kind through `external-exchange` and checked that each was released. These are the middle times from submission to the response.

| File | Time |
| :--- | ---: |
| Text | 0.06 s |
| PDF | 0.11 s |
| Word | 0.13 s |
| Excel | 0.20 s |
| A photo of 1 MB | 3.24 s |
| A scanned page (A4) | 4.13 s |

Gantry reads text in pictures and checks changed copies again. In a separate run with four submissions at a time, all 60 mixed files were released in 15.63 seconds. The median was about 0.35 seconds and the 95th percentile was about 5.45 seconds. A batch of scans can take much longer.

**Earlier load tests.** The 300-person, queue and retention tests below ran on 31 December 2026 with earlier builds, the same CPU and memory limits and no antivirus. They predate the extra checks on copies. Repeat them with your workload before using the figures for 0.1.4.

**300 people on a Monday morning.** The busiest hour was taken to have 600 files sent, 120 decisions, 150 downloads and 60 uploads by partners, and 200 mails, with 60 pages open all the time. One file in seven was a photo or a scan.

| How busy | Half of the files were ready after | 19 of 20 | The longest |
| :--- | :--- | :--- | :--- |
| As assumed | 0.1 s | 2.7 s | 2.7 s |
| 5 times as busy | 0.2 s | 3.9 s | 4.4 s |
| 10 times as busy | 0.4 s | 4.5 s | 6.8 s |
| 20 times as busy | 28 s | 38 s | 39 s |

Nothing was refused, and lists and decisions stayed below a quarter of a second in all of them. At 20 times, files came faster than they could be checked, and people waited in the queue. At 40 times, 0.1.3 said `Too many files are being looked at. Try again in a minute` to some. All 300 people signed in within a few seconds, and the longest waited 1.2 seconds.

**One person with many scans slows everybody down.** While somebody's program sent 32 scans, 8 at a time, a small file of others took 8 seconds instead of 0.1, and 18 at most. The page **Send a file** sends one at a time, so this comes from programs only. Let them send two at a time.

**Half a year.** 26 weeks with 800 files each were sent with a clock that was moved on by a week each time: 21,700 transfers, 5,000 links, and 28,000 entries in the audit log.

| What | How long it took at the end |
| :--- | :--- |
| Start Gantry | 0.5 s |
| Open the list of transfers | 0.01 s |
| Search all transfers | 0.2 s |
| Search the audit log | 0.02 s |
| Report about one partner, all days | 0.3 s |
| Report about everybody | 0.7 s |
| Check the chain of the audit log | 0.1 s |
| Make a backup of 550 MB, and check it | 0.7 s and 1.2 s |

The database had 157 MB then, which is about 7 KB for each transfer. It does not get smaller, because the record stays.

**How much disk:**

- **Files:** what goes through in a day, times two if cleaning makes a copy, times the days that you keep them ([`GANTRY_TRANSFER_DAYS`](../reference/CONFIGURATION.md#--transfer-days--gantry_transfer_days)). Without that setting, the disk never stops filling.
- **Database:** 7 KB for each transfer, for good.
- **Backups** on another disk: the files once, because backups share what did not change, and the database for each backup that you keep.
- **Room to spare:** Gantry warns below a tenth, or below 10 GiB on a large disk.

An example: 300 people send 2,000 files of 2 MB on a day, and you keep them for 90 days. That is 2,000 × 2 MB × 2 × 65 working days = 520 GB, and 3.6 GB of database for each year.

## Variant 1: one server in a DMZ

![One server in a DMZ](../client/images/04-deployment-dmz.png)

1. Set up the machine with nothing else on it, an encrypted disk, automatic updates, and a way for administrators that does not cross the DMZ.
2. [Check the release](../RELEASES.md#check-what-you-downloaded), and [install the service](../LINUX_AND_OFFLINE.md#as-a-service-on-linux).
3. Copy the two keys that you [made first](#before-you-start) to `/etc/gantry`, and delete the copies that you brought them with. They have to belong to root, and the group `gantry` may read them. If the master key belongs to another account, Gantry refuses the mode `0640` and does not start.

   ```bash
   sudo install -m 0640 -o root -g gantry master.key signing.pem /etc/gantry/
   ```

4. Write the settings into `/etc/gantry/gantry.env`. Start with [these](#settings-for-sensitive-networks). Three of them make Gantry use your keys:

   ```bash
   GANTRY_ENCRYPT_AT_REST=true
   GANTRY_MASTER_KEY_FILE=/etc/gantry/master.key
   GANTRY_SIGNING_KEY_FILE=/etc/gantry/signing.pem
   ```

   **Without the two paths, Gantry does not use the keys in `/etc/gantry`, and does not say so.** It makes a signing key of its own in `/var/lib/gantry`. It makes a master key there too if encryption is on, and otherwise encrypts nothing. So set all three before the first start.
5. Start it: `sudo systemctl enable --now gantry`.
6. Check that it uses your keys:

   ```bash
   sudo journalctl -u gantry | grep 'encryption at rest enabled'
   sudo ls -A /var/lib/gantry
   ```

   The first has to show a line with a `key_id`. Write that down next to the copy in the safe: Gantry names a missing master key by it. The second must show neither `gantry.master.key` nor `agency_signing_key.pem`, because Gantry makes those only without your paths. To compare the signing key itself, sign in, click **Public key** under **Transfers → Report**, and look whether the file has the same key as `sudo openssl pkey -in /etc/gantry/signing.pem -pubout` shows.
7. Put a reverse proxy in front, or give Gantry its own certificate. If partners use upload links, let only `/share` and what that page needs through from outside, and everything else only from inside. Try it from outside.
8. Open the firewall for the lines in the drawing, and close it for everything else, also outwards.
9. Go on with [Check it](#check-it).

## Variant 2: container

The same drawing and the same rules as variant 1. Use the image of a release, by its digest:

```bash
docker pull ghcr.io/yumaitau/gantry:0.1.5
```

[`docker-compose.yml`](../../docker-compose.yml) has the safe defaults: no root, no capabilities, no new rights, and a port that only the machine itself can reach. Add your settings as environment variables, the keys as files, and a volume for backups on another disk. In the container, the keys have other paths and belong to the account `65532`: [an example](../reference/CONFIGURATION.md#23-example-minimal-production-configuration). The [administrator guide](../ADMIN_GUIDE.md#option-a-docker-compose-recommended) has each step.

## Variant 3: Kubernetes

![On Kubernetes](../client/images/06-deployment-kubernetes.png)

1. Check that the cluster has disks (not NFS), and a network plugin that enforces network policies.
2. Put the image into your registry, and the first password and the keys into Secrets.
3. Write `gantry-values.yaml`: keep `networkPolicy.enabled: true`, list who may connect under `networkPolicy.from` (and `networkPolicy.icapFrom` and `networkPolicy.smtpFrom` if ICAP or SMTP is enabled, without wildcard rules such as `0.0.0.0/0` or an empty `namespaceSelector`), and list under `networkPolicy.egress` what Gantry may connect to.
4. Install the chart, wait until the pod is ready, and check **System → Status → Connections → Who may connect**. Gantry cannot check whether the cluster network plugin enforces `NetworkPolicy`, so confirm enforcement directly in the cluster.

The [Kubernetes guide](../KUBERNETES.md) has the commands. **If the node fails, Gantry does not move by itself.** Somebody has to make sure that the old node is off. Practise that.

## Variant 4: two networks with a diode

![Two networks with a diode](../client/images/05-deployment-two-networks.png)

1. Install one Gantry on each side, by variant 1. They share nothing: no accounts, keys, or logs.
2. On the lower side, get the public key of the installation. Carry it to the higher side by hand, and compare its fingerprint by phone.
3. Connect the diode's sender to a folder on the lower side, and its receiver to one on the higher side. Write the small scripts that fetch a bundle from the lower Gantry and give it to the higher one, as in the [diode guide](../DIODE_INTEGRATION.md).
4. Give the higher side stricter rules, and its own antivirus, better from another maker.
5. Send a file, a changed bundle, and the same bundle twice. The second and third have to be refused.
6. Decide who looks for missing numbers each day (`GET /api/v4/diode/channels`).

## Variant 5: in the way of mail

![In the way of mail](../client/images/07-deployment-mail.png)

Set up one of the variants above first, and see that it works. Then follow the [email guide](../EMAIL.md). Start with a domain or a group of people for tests, and look at what is held each day before you turn it on for everybody. Mail servers connect to SMTP without a Gantry login password, so check **System → Status → Connections → Who may connect** and restrict access with a firewall, loopback, or `networkPolicy.smtpFrom`.

## Variant 6: behind a web proxy

Gantry checks what a proxy such as Squid gives it over ICAP: downloads, and uploads if you set a policy for them.

```bash
GANTRY_ICAP_BIND=0.0.0.0:1344
# Without it, uploads are not checked for markings or data
GANTRY_ICAP_UPLOAD_POLICY=<your policy>
```

The [ICAP guide](../ICAP_MFT_INTEROP.md) has the configuration of proxies. Let only the proxy reach the port (restrict with a firewall, loopback, or `networkPolicy.icapFrom`, and try it from another computer). Tell the proxy to block, and not to let through, when Gantry does not answer.

## Without internet

Each release has one archive with everything: image, chart, program, and guides. Check it outside, carry it in, and check it again inside. [The steps](../LINUX_AND_OFFLINE.md#without-a-network).

Decide who brings in, and how often: new versions of Gantry, antivirus signatures (daily, if you can), rules, and data on known vulnerabilities.

## Settings for sensitive networks

The list with explanations is in [Security assurance](../SECURITY_ASSURANCE.md#in-a-dmz). In short: a master key from outside of the data folder, TLS 1.3, a second factor, two administrators, the audit log in your SIEM, backups on another disk, an antivirus that has to answer, and a policy of your own without **Urgent override**.

## Check it

Do not let files through before all of this is done.

| Check | How |
| :--- | :--- |
| The server is well | `curl https://gantry.example.org/readyz` says `ready` |
| The sandbox works | [Try to break out](../ACCEPTANCE_TEST.md#2-try-to-break-out-of-the-sandbox) |
| The rules work | [Send the samples](../ACCEPTANCE_TEST.md#3-send-samples-through-it) |
| Your files survive | [Use your own](../ACCEPTANCE_TEST.md#4-use-your-own-files) |
| Outages hold files | [Take the antivirus away](../ACCEPTANCE_TEST.md#5-take-the-antivirus-away) |
| Nothing else is open | Scan the machine from the internet, the DMZ, and inside |
| Who may connect | Open **System → Status → Connections → Who may connect**. It shows the addresses and what Helm passed on, but no firewall or proxy. So also try each port from a computer that should not reach it: the connection has to fail |
| Logs arrive | Sign in with a wrong password, and find it in the SIEM |
| It can be restored | [Lose the server](../ACCEPTANCE_TEST.md#8-lose-the-server) |
| People know what to do | Approvers have held, approved, and rejected a file |

Then write down the version, the settings, and the results, and who accepted them.

## Update, and go back

**To the version after 0.1.5,** read [who is affected by the new sign-in](../ENTRA_SAML.md#before-upgrading) **before** the update. If people sign in through OpenID Connect, with any provider, the new version does not start until you decide, and changes nothing until then. Check first that a local administrator can sign in, with the second factor too.

If a Gatekeeper profile requires a package check, that version can also hold files that passed before: JAR and WAR files with libraries in them, and ZIP files with a compressed log or a web file such as `app.js.gz`. Send some of yours through the test installation first. [What changes, and what to do](../reference/console/gatekeeper.md#upgrading-inspection-policies).

**To 0.1.5**, check [inspection policies](../reference/console/gatekeeper.md#upgrading-inspection-policies), enable the default sensitive data policy if ICAP requires it, and check that the service can read the filestore. Test a representative archive and mail before resuming deliveries. If upgrading from before 0.1.4, also follow the earlier steps below.

**To 0.1.4,** read [this page](upgrade-to-0.1.4.md) **before** the update: an antivirus is required by default.

**If you are upgrading from 0.1.2 or older,** read [this page](upgrade-to-0.1.3.md) too: there is something to look at afterwards.

1. Read the [changelog](../../CHANGELOG.md), above all **Upgrade notes** and **Security**.
2. Try it on the test installation.
3. Make a backup, and wait until it is complete.
4. Install the new version. Gantry is away for the time of a restart. Mail servers wait and try again.
5. Look at `/readyz` and **Status** (including **Connections → Who may connect**), and repeat three of the checks above: the sandbox, the samples, and the antivirus outage.

**To go back,** you need the older version, the backup from before, and the keys. What happened since the backup is lost then: tell people, and send files again. An older version may not start with a database that a newer one has changed, so keep Gantry stopped until the backup is restored:

1. **Stop Gantry.**
   - Service: `sudo systemctl stop gantry`. Then `systemctl is-active gantry` has to say `inactive` or `failed`.
   - Docker Compose: `docker compose stop gantry`.
   - Kubernetes: run `helm upgrade` with the chart and the values that you use now, and `--set stopped=true`.
2. **Put the older version in place, and do not start it yet.**
   - Service: run `install.sh` from the older archive. It does not start a Gantry that is stopped. **If Gantry still runs, or keeps trying to start, `install.sh` starts the older version at once, with the newer database.**
   - Docker Compose: name the older image in `GANTRY_IMAGE`, and run `docker compose pull gantry`. Without internet, load the image instead. Do not run `docker compose up` yet.
   - Kubernetes: get the older chart, and write the older image into `kubernetes-restore.yaml`, with a new name for the volume. Do not use `helm rollback`: it starts the older version with the newer database.
3. **Restore the backup** into an empty data folder or a new volume, and put the keys in place: [the steps](../BACKUP_AND_DR.md#restore), and [those for Kubernetes](../KUBERNETES.md#back-up-and-restore), there only steps 2 and 3, because step 4 would start the newer version again.
4. **Start the older version** with the restored data. On Kubernetes, run `helm upgrade` with the older chart, the new name of the volume as `persistence.existingClaim` in your values, and without `stopped`. If the older chart refuses a value because it does not know it, take that out.
5. Import the [vulnerability data](../reference/console/gatekeeper.md#vulnerability-data) again if you use it, because it is not in a backup. Then check Gantry as after an update.

**You need no restore** if the newer version only refused to start because of OpenID Connect, and you have not set `GANTRY_RETIRE_OIDC_SIGN_IN`. Nothing was changed then. Install the older version again, and it starts with the same data.

**From `0.1.0-rc.1` or `0.1.0-rc.2`:** these versions cannot make a backup. Stop Gantry, copy the whole data folder, and only then install the new version:

```bash
# As a container
docker stop gantry
docker volume create gantry-before
docker run --rm --volumes-from gantry:ro -v gantry-before:/to alpine cp -a /data/. /to/
docker run --rm -v gantry-before:/to alpine ls -l /to/gantry.db      # there has to be one
docker inspect gantry --format '{{range .Mounts}}{{.Name}}{{end}}'   # the name of the volume with your data
docker rename gantry gantry-old

# As a service
systemctl stop gantry && cp -a /var/lib/gantry /var/lib/gantry.before
```

**If the volume is not called `gantry_gantry_data`,** tell the new `docker-compose.yml` its name, or Gantry starts empty: replace `driver: local` at its end with `external: true` and `name: <the name>`.

To go back, start the older version with that copy. Then read the **Upgrade notes** in the changelog: several rules are stricter now. Mail that the older version holds cannot be sent on. Download the part, or ask for the mail again.

## If something goes wrong

| What you see | Likely reason | What to do |
| :--- | :--- | :--- |
| It does not start, and names a setting | A setting is wrong or missing. Gantry does not guess | Read the last lines of the log (`journalctl -u gantry`), and correct it |
| It refuses to start without a password | It listens on the network, and has no accounts yet | Set `GANTRY_ADMIN_PASSWORD` for the first start |
| Files that normally pass are held | No antivirus is set up, or it does not answer | **Status** says which. Then the setting, the engine, and the firewall |
| Sign-in works, but ends at once | No HTTPS, or the proxy does not pass on the host name | Check `X-Forwarded-Proto` and `Host` in the proxy |
| Files are refused with "no room" | The disk is full | [Make room](operating-procedures.md#6-the-disk-is-full) |
| Large files fail with 413 | The proxy in front limits their size | Raise its limit to more than `GANTRY_MAX_FILE_MIB` |
| Scans are held: "too much time or memory" | Too little memory for reading text in pictures | Give it 8 GiB, or more time with `GANTRY_CHECK_SECONDS` |
| Mail marked OFFICIAL: Sensitive is refused | The gateway takes only the lowest marking | Set `GANTRY_SMTP_CLASSIFICATION` |
| Files are there, but cannot be opened after a restore | The master key is missing or another one | Put the right key back from the safe |

More is in the [administrator guide](../ADMIN_GUIDE.md).
