# Document control

| Item | Value |
|---|---|
| Document | Gantry security design |
| Client | {{CLIENT_NAME}} |
| Installation | {{ENVIRONMENT_NAME}} |
| Location | {{LOCATION}} |
| Classification | {{CLASSIFICATION}} |
| Highest marking of files | {{HIGHEST_MARKING}} |
| Document owner | {{DOCUMENT_OWNER}} |
| Version | {{VERSION}} |
| Date | {{DATE}} |

# Introduction

## Purpose

This document says how Gantry protects {{CLIENT_NAME}} from the files that it takes in, how it protects itself and what it stores, and what {{CLIENT_NAME}} has to do for that. It is written by the makers of Gantry. Nobody outside has assessed it.

## Principles

| Principle | What it means here |
|---|---|
| Every file is hostile | Nothing about a file is believed: not its name, its type, its headers, or its own description |
| No rights where files are read | The code most likely to be attacked can reach nothing worth attacking |
| Not checked is not released | An outage, a time limit, or a crash holds the file |
| Small rules decide | What decides is separate from what reads files, and short enough to be proved |
| Nobody alone | Approval by somebody else, and a second administrator for changes if turned on |
| Everything leaves a trace | A log that shows changes, and signed receipts |

## Controls at a glance

| Area | Control | On by default |
|---|---|---|
| Sandbox | Processes without files, network, or keys, enforced by the Linux kernel | Yes, on Linux |
| Malware | YARA rules and known files. Antivirus engines when connected | Rules yes, engines when connected |
| Failing safely | Files are held if an engine or a check does not answer | Yes |
| Sign-in | OpenID Connect, passkeys, codes from an app | Local accounts yes, a second factor when required |
| Separation of duties | Nobody approves what they sent | Yes, cannot be turned off |
| Second administrator | Changes to rules wait for somebody else | No: `GANTRY_TWO_ADMINISTRATORS` |
| Encryption on the way | TLS 1.2 and 1.3 | When a certificate is given |
| Encryption of what is stored | AES-256-GCM | No: a master key has to be given |
| Audit log | Each entry has the hash of the one before | Yes |
| Copy of the log elsewhere | Syslog, Sentinel, Elastic | When connected |

# Protection from hostile files

## Processes without rights

Programs that read complicated formats have mistakes, and hostile files use them. Gantry is written in Rust, which rules out the most common kind. It does not rely on that. Files are opened, cleaned, unpacked, and checked in short-lived processes that

- can open no file, no network connection, and no other program,
- get no key, password, or setting of the server. The one that opens a locked file gets the passwords for it,
- have a limit for memory, time, and size,
- are ended by the kernel (seccomp) the moment they try anything else.

What they say about a file is treated as untrusted too: the server checks that an answer has the right form, and decides itself.

Some simple reading is still done by the server: the kind of a file, its hashes, YARA rules, the parts of a mail, and the frames of the protocols. It has limits on size and work.

## Cleaning

Cleaning does not look for something bad. It writes a new file from the parts that it knows, and leaves everything else out: scripts, macros, embedded programs, links in documents, forms that send data away, hidden data, and whatever does not belong to the format. [What happens to each kind of file](../FILE_KINDS.md) has the list. A file that cannot be written again is held. What exactly is taken out is set in a cleaning policy, and listed in the receipt.

## Malware engines

Connect at least one engine, better two of different makers: ClamAV, Microsoft Defender, MetaDefender Core, or any that speaks ICAP. **Automatic release normally requires a completed antivirus scan.** Empty files and files cleared by the safelist are exempt from this requirement. Other checks still apply. That also goes for the copy that cleaning makes, because that is what somebody opens. A file is held if an engine does not answer, breaks off, or is not set up, if no signatures are turned on, or if the service that unpacks files is off.

The signatures and lists that come with Gantry are no antivirus. If you have to work without one, an administrator accepts that under **System → Status**, with a reason. Acceptance stays visible there and is recorded in the audit log. With outgoing mail configured, Gantry emails active administrators who have an address.

**Nobody can release known malware:** not with an approval, not with an urgent override, and not as a cleaned copy. Known means that an antivirus or the badlist names it, in the scan or at any time before it is handed over. Analysts with the clearance can download samples to examine them, and each download is in the audit log.

# Identity and access

![Figure 1. Who may do what.](images/08-identity-and-duties.png)

## Sign-in

- **Single sign-on** with OpenID Connect and PKCE. Groups of the identity provider can give roles and clearances.
- **Local accounts** with Argon2id, a passkey or codes from an app, and recovery codes that work once. Keep one or two for emergencies.
- Sessions end after 15 minutes without activity. Repeated wrong passwords are slowed down.
- With `GANTRY_REQUIRE_MFA`, reviewers and administrators need a second factor.
- **API keys** have only the rights that they are given, and can expire.

## Roles

| Role | Can | Cannot |
|---|---|---|
| Everybody | Send files, see their own transfers and what is within their clearance | See held files of others |
| Approver | Decide about held files of others, up to their clearance | Decide about files that they sent |
| Auditor | Read records and the audit log, do the monthly check | Approve or change anything |
| Administrator | Policies, accounts, connections, urgent override if the policy allows it | Get around a one-way policy or the separation of duties |

## Markings

Files, results, and people have markings. Nobody sees a file, a search result, or an alert that is marked higher than their clearance. Gantry knows the Australian markings and caveats and the Traffic Light Protocol, and can read the labels of Microsoft Purview and STANAG 4774. The scheme is chosen before the first file and cannot be changed later.

# Network

![Figure 2. One server in a DMZ.](images/04-deployment-dmz.png)

| From | To | Port | For |
|---|---|---|---|
| Reverse proxy, or people | Gantry | 8080, or 443 with its own certificate | Console, API, links for partners |
| Mail filter | Gantry | 2525 | Mail |
| Web proxy | Gantry | 1344 | ICAP |
| Gantry | Antivirus | 3310, or ICAP 1344 | Scan |
| Gantry | Mail system | 25 | Cleaned mail |
| Gantry | Identity provider | 443 | Sign-in |
| Gantry | SIEM | 6514 | Events, audit log |

Everything else is blocked in both directions. The gateways for mail and ICAP have no passwords, so the firewall says who may connect. Administrators reach the host over a separate way.

# Protection of data

## Encryption

| What | How |
|---|---|
| Connections | TLS 1.2 and 1.3, or 1.3 only. Client certificates are possible |
| Files, and secrets in the database | AES-256-GCM, with a master key |
| Passwords | Argon2id |
| Receipts, reports, and diode bundles | Ed25519 signatures |

Names, results, and the text of the log in the database are not encrypted by Gantry. Encrypt the disk as well.

A build with the FIPS module of AWS-LC exists for encryption of stored files. It is not in the releases, and does not make Gantry as a whole validated.

## What is stored, and for how long

Everything is in one folder on this server. Gantry sends nothing of it to its makers.

| What | How long | Where to change it |
|---|---|---|
| Files sent for analysis, with results and extracted text | 30 days | **Days to keep it**, when somebody submits a file |
| Alerts | 90 days | Fixed |
| Transfers: the file as it came, and the cleaned copy | **Until somebody ends it,** if the sender gives no time and you set none. Files of rejected transfers are deleted soon after. The record stays | `GANTRY_TRANSFER_DAYS` for all, or `retention_days` of the transfer |
| Mail that is delivered | Not kept. Names, hashes, sender, and recipients are | |
| Mail that is held | 30 days to decide. After it is delivered or rejected, the message is deleted. The part that was held stays until the transfer expires, 30 days after it came or a few days after the approval | Fixed |
| Files checked for a web proxy | Not kept | |
| Which files went out, with names, hashes, senders, and receivers | A year | `GANTRY_LOOK_BACK_DAYS` |
| Audit log | For ever. Entries cannot be deleted | |
| Accounts | Until they are deleted. Their names stay reserved | |
| Backups | The newest 30 | `GANTRY_BACKUP_KEEP` |

The audit log has names of people and files, and addresses of computers. Take it into your privacy assessment. If somebody asks for their data to be deleted, or a file is here that should not be, follow the [administrator guide](../ADMIN_GUIDE.md#3-removing-a-file-that-should-not-be-here-data-spill), and remember the backups.

## Keys

| Key | For | If it is lost | If it is stolen |
|---|---|---|---|
| Master key | Stored files and secrets | Nobody can read them again | Make a new one with `gantry --change-master-key`, and find out who has the data |
| Signing key | Receipts, reports, bundles | Old receipts can still be checked with the public key | Make a new one, and tell everybody who trusts the old one |

Keep both outside of the data folder and of its backups, and a copy in a place that does not depend on this server.

## Leaving the organisation

- No file, hash, or name goes to the makers of Gantry.
- Lookups at services on the internet are off until somebody gives a key. Files with a high marking are never sent there.
- Files that leave through transfers, mail, web uploads, or shares are checked for markings and sensitive data. For the web, an upload policy has to be set.

# Audit and monitoring

Each entry in the audit log has the hash of the one before it. The database refuses changes, and `gantry --verify-audit-log` finds an entry that was changed. **It cannot find that the last entries are missing.** The copy in the SIEM shows that. Turn on `GANTRY_SIEM_AUDIT_EVENTS`.

Every month, Gantry leads an auditor through what went out: it compares each transfer with the log and the rules, shows exceptions and a sample, and signs a report.

What to raise an alarm about:

| Event | Why |
|---|---|
| An antivirus engine does not answer | Files are held, and mail waits |
| A process that reads files was stopped | A damaged file, or an attack |
| Urgent override | Somebody released a file against the checks |
| Changes to policies, roles, or connections | The rules are different now |
| Refused approval of an own transfer | A mistake, or an attempt |
| No backup for two days | The metric `gantry_backup_last_success_timestamp_seconds` |
| Little room on the disk | Gantry takes no new files when it is full |

# Supply chain

![Figure 3. From the source to your server.](images/09-build-and-release.png)

The source is public. Releases are signed by the workflow that builds them, with a list of all components. {{CLIENT_NAME}} checks the signature before installing, also in a network without internet. The self-attestation says how Gantry is developed, and what is missing there.

# What {{CLIENT_NAME}} has to do

1. Choose the marking scheme, the policies, and who approves.
2. Connect antivirus, sign-in, and a SIEM.
3. Give Gantry a master key, certificates, and an encrypted disk.
4. Keep the host up to date, and limit who may administer it.
5. Block every way around Gantry.
6. Look at held files, alerts, and the monthly check.
7. Do the acceptance test before going live and after each update.
8. Have an independent test done before Gantry protects something that matters.
