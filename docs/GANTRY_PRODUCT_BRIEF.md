# Gantry by Yuma IT

**Sovereign File Security, Deep CDR & Cross-Domain Guard — Built in Australia**

*Customer Product Brief & Executive Overview*  
*Prepared by Yuma IT · Canberra, ACT · [yumait.com.au](https://yumait.com.au)*

> **Gantry is open-source software.** The complete source code is published at [github.com/yumaitau/gantry](https://github.com/yumaitau/gantry) under the [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0). You can download, inspect, build, run, modify and redistribute Gantry at no cost, in production, with no licence keys, node limits, feature locks or usage fees. Yuma IT sells optional support, onboarding and assurance services around the open-source software; you never need to buy them to use Gantry.

---

## Executive Summary

Moving files across trust boundaries, from citizens and contractors, between networks, or into cloud and AI workflows, is one of the riskier things that an organisation does every day.

It often takes several products: one that cleans files (Content Disarm & Reconstruction, CDR), antivirus, a search for sensitive data (DLP), a proxy filter, a portal for file exchange, and mails or spreadsheets for approvals.

**Gantry** brings these steps together in **one open-source (Apache-2.0) program, written in Rust** and built in Canberra by **Yuma IT** (an Australian, majority Indigenous-owned, Supply Nation Certified Supplier). It inspects and cleans files, looks for sensitive data and vulnerable software, enforces Australian PSPF/ISM protective markings, governs release approvals, and works with your antivirus, SIEM, and threat intelligence. It runs without a connection to the internet.

**Automatic release normally requires antivirus.** Connect ClamAV, Microsoft Defender, MetaDefender Core or an ICAP antivirus service. Built-in signatures alone do not meet that requirement. Empty files and files cleared by the safelist are exempt. Administrators can [accept working without antivirus](reference/CONFIGURATION.md#working-without-an-antivirus).

---

## Why Organisations Choose Gantry

### 1. One Program for the Whole Way of a File

Everything below is in the free release:
- **Structural CDR** for PDF, Microsoft Office (also the old binary formats), Outlook messages, OpenDocument, RTF, EPUB, HTML and SVG, pictures, video and audio, calendars and contacts, maps, text and data formats, and archives. [What happens to each kind of file](FILE_KINDS.md) has the list.
- **Static analysis** with 21 built-in services: YARA signatures, a look into programs, scripts and documents, fuzzy hashes, and a list of components with known vulnerabilities (CycloneDX 1.5).
- **Ways in and out:** web console, REST API, ICAP for web proxies, a mail gateway, connectors for folders, SFTP, SMB, S3, Azure and SharePoint, links for partners, and tools for AI agents (MCP).
- **Data diodes:** signed bundles that you move across with the software of your diode. A library for sending them over UDP exists, but the server does not use it yet. [How it fits together](DIODE_INTEGRATION.md).
- **Markings and sensitive data:** PSPF/ISM and TLP 2.0, detection of markings in the text, and Australian tax file, business, Medicare, bank and passport numbers, payment cards, and secrets.
- **Approvals:** rules for each direction, one to ten approvers who did not send the file themselves, signed release receipts on request, and an audit log in which changes are found. A second factor or a passkey can be made a must for approvals and changes; that is a setting, and off by default.
- **SIEM and threat intelligence.** Gantry supports Splunk, Microsoft Sentinel, Elastic, syslog over TLS, STIX/TAXII, OpenCTI and MISP. Each SIEM sink keeps its newest 5,000 undelivered events for retry. Older events beyond that limit are discarded.

### 2. Built to Take Hostile Files

- **Memory-safe Rust** reads the files. The database (SQLite), cryptography, and Zstandard are libraries in C.
- **Processes without rights** clean, unpack, and check files. On Linux, the kernel refuses them files, network, and other programs. Some simple reading of files, such as finding out what kind a file is, still happens in the server itself. The full sandbox needs Linux.
- **Incomplete required checks stop automatic release.** [A table made by a test](ASSURANCE_MATRIX.md) shows what gets out by each way, and what does not.

### 3. Files Stay Usable

Gantry does not turn documents into pictures. It writes them again without scripts, macros, embedded programs, tracking links and hidden data, so a Word document stays a Word document that people can edit.

How well that works depends on your files. [`scripts/cdr-gauntlet.py`](../scripts/cdr-gauntlet.py) cleans files of your own, and checks the results with independent programs such as LibreOffice and Poppler. We publish no comparison with other products, because nobody independent has made one.

A PDF that only needs a password for changes is opened and cleaned. Files that need a password to be read are held, unless the sender gives it.

### 4. Bring Your Own Antivirus

Gantry works with the engines that you have:

- **Microsoft Defender for Endpoint:** local scanning with `mdatp`, lookups by hash in the cloud, and indicators sent to your tenant.
- **ClamAV:** works without the internet. Gantry watches how old its signatures are, and holds files if it does not answer.
- **Any antivirus that speaks ICAP** (RFC 3507), also several at the same time.
- **OPSWAT MetaDefender Core and Cloud.** Files marked `TLP:RED` or `PROTECTED` and higher are not sent to services on the internet.

We have not tried each product of each maker. Test yours with the button under **System → Status** and with [the acceptance test](ACCEPTANCE_TEST.md).

### 5. Open Source: Inspect Everything, No Lock-In
Because Gantry is open source under Apache-2.0, your security and procurement teams can check what this brief says against the code:
- **Full source transparency** — every parser, CDR rule, YARA signature, DLP pattern and scoring heuristic is public at [github.com/yumaitau/gantry](https://github.com/yumaitau/gantry), so you can audit it, have it independently reviewed, and build your own binaries from source.
- **No vendor lock-in** — the software stays free and usable whether or not you hold a Yuma IT support subscription; you keep the right to run, fork and modify it indefinitely.
- **Patent grant & clear terms** — Apache-2.0 is approved by the OSI, and includes an express patent licence from contributors.
- **Community contributions welcome** — issues, fixes and improvements are accepted through the public repository (see `CONTRIBUTING.md`).

### 6. Australian Sovereign & Indigenous Procurement Ready
Gantry is designed, engineered, and supported in **Canberra, ACT** by **Yuma IT**:
- **100% Australian sovereign, open-source codebase** — no cloud service is needed, nothing is reported to the makers, and it runs without the internet.
- **Native AU PSPF & ISM alignment** — protective markings (`OFFICIAL` through `TOP SECRET`), Australian PII/tax/banking DLP, ISM password rules, AES-256-GCM encryption at rest if you turn it on, and TLS 1.2 or 1.3 with client certificates if you want them.
- **Supply Nation Certified Supplier** — majority Indigenous-owned and operated, supporting Commonwealth **Indigenous Procurement Policy (IPP)** targets directly through support subscriptions and professional services.

---

## The Software Is Free. Support Is Optional.

**Gantry costs nothing to use.** Every feature, file format, and integration described in this brief is in the free Apache-2.0 release. There are no licence fees, node limits or paid feature tiers, and you may run Gantry in production without contacting Yuma IT.

Organisations that want an accountable Australian partner can add an optional **Yuma IT support subscription**. A subscription pays for people and assurance work, not for the right to use the software:

| Support Subscription | Best For | Annual Subscription (AUD, ex GST) | What's Included |
| :--- | :--- | :---: | :--- |
| **Team / Department** | Agencies, legal/finance teams, secure portals & AI pipelines | **A$15,000 / yr** | Support for 1 production node · Business-hours Canberra support with response targets · Upgrade and configuration assistance · Security advisory notifications |
| **Enterprise / Gov Node** | Regulated enterprises, state & federal departments (`OFFICIAL: Sensitive`+) | **A$35,000 / yr** | Support for 1 production node + 1 non-prod/staging node · Everything in Team · Priority SLA · Guided onboarding · Help configuring AU PSPF/ISM markings, DLP, N-of-M approvals, ICAP Multi-AV, MDE and MetaDefender Core integrations |
| **Defence / Site** | Enclaves, cross-domain gateways & data diode deployments | **A$85,000 / yr** | Support for all production and test servers of one site · Dedicated Canberra engineering contact · Custom YARA/DLP policy packs · Accreditation documentation pack · Help with cross-domain and data diode deployments |

All tiers support the same open-source software, and you can stop a subscription at any time and keep running Gantry.

### Cost

There is no licence cost. What you pay for is the machine it runs on, an antivirus if you do not have one, the people who run it, and support if you want it. We make no promise about what you save, because that depends on what you replace.

---

## Deployment Options

- **Container:** a signed image that runs without root rights.
- **Kubernetes:** a Helm chart, as one pod.
- **Linux without containers:** an installer for a systemd service.
- **Networks without internet:** all of these work [without a network](LINUX_AND_OFFLINE.md#without-a-network), with vulnerability data, signatures and indicators imported from files.
- **Your own cloud account,** for example in an Australian region, with TLS and Prometheus metrics.

**One server at a time.** There is no cluster and no automatic takeover by a second one. If the server fails, start another from the backup: [backup and recovery](BACKUP_AND_DR.md).

---

## Get Started

**Try it yourself, free:** clone or download Gantry from [github.com/yumaitau/gantry](https://github.com/yumaitau/gantry) and follow the Quick Start in the README. No sign-up, licence key or contact with Yuma IT is needed.

### Or Start a 30-Day Guided Pilot with Yuma IT

Put Gantry side-by-side against your real-world file traffic in your own environment, with Yuma IT engineers alongside:

1. **Week 1 — Deploy & Connect:** Stand up Gantry on-prem or in your Australian cloud VPC; wire in your SIEM, IdP (Microsoft Entra ID SAML), and existing AV engine(s).
2. **Week 2 — Shadow Mode & Tuning:** Send copies of real files through Gantry's cleaning, data, and marking rules, so that nobody has to wait for it, and adjust the rules.
3. **Weeks 3–4 — Assurance Review:** Look at the cleaned files, the audit log, the release receipts, and what is still missing, with Yuma IT's Canberra engineers.

**Contact Yuma IT**  
Website: [yumait.com.au](https://yumait.com.au)  
Email: [hello@yumait.com.au](mailto:hello@yumait.com.au)  
Source code: [github.com/yumaitau/gantry](https://github.com/yumaitau/gantry)  
Location: Canberra, Australian Capital Territory

---

*Licence Notice: Gantry is Copyright 2026 Justin Middler and the Gantry contributors, licensed under the Apache License, Version 2.0. The software is provided "as is", without warranties or conditions of any kind, except as agreed in a separate Yuma IT support agreement. See the `LICENSE` and `NOTICE` files in the repository.*

*Trademark Notice: Microsoft Defender for Endpoint, Microsoft Sentinel, Microsoft Entra ID, OPSWAT MetaDefender, Splunk, Elastic, Sophos, ESET, Broadcom/Symantec, Trellix, and Trend Micro are trademarks of their respective owners. Gantry is an independent sovereign product developed by Yuma IT and is not affiliated with, sponsored by, or endorsed by these vendors. Third-party integrations connect to customer-licensed instances via standard APIs and protocols.*
