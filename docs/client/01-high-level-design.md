# Document control

| Item | Value |
|---|---|
| Document | Gantry high-level design |
| Client | {{CLIENT_NAME}} |
| Installation | {{ENVIRONMENT_NAME}} |
| Location | {{LOCATION}} |
| Classification | {{CLASSIFICATION}} |
| Document owner | {{DOCUMENT_OWNER}} |
| Version | {{VERSION}} |
| Date | {{DATE}} |

This document is one of three. The security design says how Gantry is protected and protects, and the threat model lists what can go wrong and what remains.

# Introduction

## Purpose

This document describes the design of Gantry as {{CLIENT_NAME}} uses it: what it does, what it consists of, how files pass through it, what it connects to, and how it is installed and run.

## Scope

In scope:

- The Gantry server with its console, programming interface, and gateways for mail and the web.
- Its database, stored files, keys, and logs.
- The connections to sign-in, antivirus, mail, monitoring, and other networks.

Out of scope:

- The network, firewalls, and operating system around it, except for what Gantry asks of them.
- A data diode. Gantry works on both sides of one, but does not contain one.
- An independent assessment. This document is written by the makers of Gantry, and can be an input to one.

## Audience

| Reader | Most relevant sections |
|---|---|
| Architects | Context, logical architecture, integration |
| Platform and network teams | Hosting, network, operations |
| Security advisers and assessors | This document with the security design and the threat model |
| System owners | Context, constraints |

# Context

## What Gantry does

People and systems have to exchange files with others whom they do not trust in the same way: a supplier, a citizen, another agency, or a network with another classification. Gantry stands in between. It finds out what a file is, looks for malware, writes the file again without anything active, checks what it says, and lets it pass only if the rules allow it. People decide about the rest.

| Capability | Summary |
|---|---|
| Cleaning | Takes a file apart and writes a new one from the parts that it knows. PDF, Office, pictures, mail, web pages, archives, video and sound, maps, drawings, and AI models. |
| Malware scan | YARA rules, lists of known files, and the antivirus engines that {{CLIENT_NAME}} connects. |
| Content check | Protective markings, caveats, words of {{CLIENT_NAME}}'s own, and sensitive data. Also printed English in pictures, if text recognition is on, as it is in the container and the Linux package. |
| Transfers | Policies for each direction, one to ten approvers, signed receipts, and a monthly check of the log. |
| Ways in and out | Console, links for partners, programming interface, mail (SMTP), web proxies (ICAP), folders, SFTP, Windows shares, USB drives, and bundles for a diode. |
| Investigation | Results of each check, search, alerts, and who got a file that turned out to be malicious later. |

## Design principles

- **It runs on its own.** One program and one folder of data. No cloud service, licence server, or internet connection is needed.
- **An incomplete required check stops automatic release.** Gantry holds or refuses the file, or asks the sender to retry. The transfer policy determines whether an administrator can override a hold.
- **Linux can isolate file processing.** With the sandbox enabled, the kernel restricts cleaning, unpacking and content checks in worker processes. The server still identifies file types, runs YARA rules and parses mail and web requests.
- **Nobody decides alone about their own file.**
- **It can be checked.** The source is public, and each claim comes with a way to test it.

# Logical architecture

![Figure 1. Gantry logical architecture.](images/01-logical-architecture.png)

## Components

| Component | What it does | Technology |
|---|---|---|
| Server | Takes requests, enforces sign-in and rules, stores, and logs | One Rust program, `gantry` |
| Console | What people see in the browser. Comes with the server, and loads nothing from elsewhere | React |
| Processes that read files | Clean, unpack, and check. Each lives for one file | The same program with other rights |
| Database | Accounts, policies, results, transfers, audit log | SQLite, a file on the disk |
| File store | Files under their SHA-256, encrypted if turned on | Folder on the disk |
| Gateways | Mail on port 2525, ICAP on port 1344. Off until turned on | Part of the server |

There is no separate database server, message queue, or cache. That makes Gantry simple to run and to assess. It also means that one installation is one server: see constraints.

# How a file passes through

![Figure 2. The life of a file.](images/02-life-of-a-file.png)

1. **Take in.** Size, number of files, and rate are limited before anything is read in full.
2. **What is it?** The content decides, not the name. A program or a web page under another name is held. Other names that do not fit are held by all built-in profiles but `default`, which notes them.
3. **Open.** Locked files are opened with a password that the sender or the policy gives. Archives are unpacked, also inside each other.
4. **Scan.** Gantry checks the file and the contents it can extract, subject to the configured limits. If cleaning changes the file, Gantry checks the copy too. A required scan that cannot finish stops automatic release.
5. **Clean.** The policy determines which formats Gantry rebuilds and which content it removes. If required cleaning cannot finish, the file cannot pass automatically.
6. **Read.** Gantry checks extracted text for markings, policy words and sensitive data. Text recognition must be on to read text in pictures.
7. **Decide.** The policy of the transfer says whether the file may go, needs approval, or is refused.

For each released transfer, there is a receipt on request, signed by the installation: hashes before and after, what was taken out, and who approved.

# Hosting

Gantry runs in {{LOCATION}}, in {{CLIENT_NAME}}'s own environment. It sends nothing to its makers.

| Way to install | Suits |
|---|---|
| Linux service (systemd) | One server, a DMZ, networks without internet |
| Container (Docker or Podman) | The same, where containers are usual |
| Kubernetes (Helm chart) | Organisations that run a cluster already |

The deployment guide has a drawing and the steps for each.

## Size

| Use | Processor | Memory | Disk |
|---|---|---|---|
| Trial, small team | 2 cores | 4 GiB | 50 GB |
| Mail or web gateway for some hundred people | 4 to 8 cores | 8 to 16 GiB | 200 GB or more |

These are starting points and not measured limits. How much is needed depends on the files: reading text in scans takes the most. Measure with {{CLIENT_NAME}}'s own files before going live.

## Where data is stored

| Data | Where | How long |
|---|---|---|
| Files and results | Data folder of the server | As set for each transfer or submission |
| Audit log | Database, and a copy in the SIEM if connected | Until somebody removes the database |
| Keys | A file or secret outside of the data folder (recommended) | As long as the data |
| Backups | Another disk or machine | 30 by default |

# Integration

| System | How | Needed |
|---|---|---|
| Identity provider | OpenID Connect (Entra ID, Okta, Keycloak, and others). No SAML, no direct LDAP | Recommended |
| Antivirus | ClamAV, ICAP antivirus, Microsoft Defender, MetaDefender Core | Required by default for automatic release. Empty files and files cleared by the safelist are exempt. An administrator can accept working without antivirus. |
| Mail system | SMTP, before Exchange, Microsoft 365, or others | For mail |
| Web proxy | ICAP, for example with Squid | For web traffic |
| Monitoring | Syslog (CEF), Microsoft Sentinel, Elastic, webhooks, Prometheus | Recommended |
| Files elsewhere | Watched folders, SFTP, SMB, S3, and Azure storage | If used |
| Other programs | REST API with OpenAPI description, MCP for assistants | If used |
| Data diode | Signed, numbered bundles in a folder | For two networks |

# Deployment

## Environments

Use at least a test installation next to {{ENVIRONMENT_NAME}}. Try updates, policies, and new kinds of files there. Never use real classified files for tests.

## Updates

New versions are published as signed releases, including an archive for networks without internet access. Plan for a restart and check the retry settings on the sending mail server. Make a backup before upgrading. Follow the release-specific rollback instructions to determine whether you need to restore it.

# Operations

| Task | How often | Who |
|---|---|---|
| Look at held files | Several times a day | Approvers |
| Look at **Status**: engines, gateways, backups | Daily, or by monitoring | Administrators |
| Update antivirus signatures and rules | Daily, by the engine | Administrators |
| Check of the transfer log | Monthly | Auditor |
| Restore a backup on another machine | Every six months | Administrators |
| Review accounts, roles, and policies | Yearly, or as {{CLIENT_NAME}} requires | Administrators, system owner |
| Repeat the acceptance test | After each update | Administrators |

The operating procedures describe each.

# Assumptions and constraints

- **One server.** There is no cluster of several Gantry servers. If the server is down, files wait. Plan for the time that a restore takes.
- **Not certified.** There has been no outside penetration test, no IRAP assessment, and no evaluation under Common Criteria or by ASD.
- **Detection has limits.** Cleaning does not need to know a threat, but files that cannot be cleaned are only as safe as the engines and people who judge them.
- **The full sandbox needs Linux** on x86-64 or ARM.
- {{CLIENT_NAME}} provides the network, firewalls, host, antivirus, certificates, and the people who approve.
