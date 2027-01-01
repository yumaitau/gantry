# Gantry — Product Positioning, Integration Architecture & Buyer Assurance Guide

> **Audience:** Founders, Product Marketing, Sales Engineers, and Enterprise / Government CISOs.  
> **Purpose:** Make it unmistakably clear **what Gantry solves natively**, **where Gantry stands on the shoulders of third-party giants** (MetaDefender, Microsoft Defender, ClamAV, CAPEv2, SIEMs, IdPs), and **what concrete assurance buyers get when Gantry handles potentially malicious files**.

> **Open source:** Gantry is published under the Apache License 2.0 at [github.com/yumaitau/gantry](https://github.com/yumaitau/gantry). Buyers can audit the full source, build their own binaries and run every feature for free; Yuma IT sells optional support only. Lead with this in every buyer conversation. See [Open Source & Licensing](OPEN_SOURCE.md).

---

## 1. The One-Sentence Pitch

**Gantry is an open-source (Apache-2.0), sovereign, air-gap-ready File Security & Cross-Domain Control Plane — a single Rust program that inspects, disarms (Deep CDR), checks for sensitive data (DLP) and software vulnerabilities (SBOM/CVE), enforces security classifications (TLP 2.0 / AU PSPF), governs human-approved cross-domain file transfers, and orchestrates third-party security engines like Microsoft Defender, ClamAV, OPSWAT MetaDefender, and CAPEv2.**

### Why does Gantry exist?
Most organizations end up stitching together **5–7 disconnected tools** to safely move files across trust boundaries:
1. A web upload portal or managed file transfer (MFT) dropbox
2. A Content Disarm & Reconstruction (CDR) appliance
3. An AV / multi-AV scanner (Microsoft Defender, ClamAV, MetaDefender)
4. A DLP / secret scanner
5. A manual email/ticket approval workflow for cross-domain releases
6. A separate ICAP proxy filter
7. Scripts pushing alerts into Microsoft Sentinel / Splunk / Elastic

**Gantry unifies the control plane, policy engine, Deep CDR, DLP, SBOM gating, classification lattice, and human Separation-of-Duties approval workflow in one deployable binary — while cleanly plugging into the best specialized third-party engines where buyers already have licenses or mandate multi-vendor coverage.**

---

## 2. "Standing on the Shoulders of Giants" — Built-In vs. Pluggable

Use this table whenever explaining what Gantry **owns natively** vs. where Gantry **orchestrates third-party products**.

```mermaid
flowchart TB
  Ingress["Ingress: Web Console · REST API · RFC 3507 ICAP (:1344) · MCP · Watched Folders · External Dropboxes"]

  subgraph Core["Gantry (built in, runs without the internet)"]
    Classify["Classification Lattice (TLP 2.0 & AU PSPF/ISM) + File-Type & Polyglot Guard"]
    Sandbox["Kernel-Sandboxed Parsers (Linux seccomp-bpf + setrlimit + cleared env)\nDeep CDR · Proactive DLP · Offline SBOM/CVE · Archive Extract · Binary/Script Inspection"]
    Yara["Pure-Rust YARA Engine (Aho-Corasick) + Safelist / Badlist"]
    Guard["Gatekeeper Policy Engine + Directional Cross-Domain Rules + Separation-of-Duties Approval"]
  end

  subgraph Giants["Optional Pluggable 'Giants' (Bring Your Own Licenses / Existing Stack)"]
    AV["Local & Multi-AV:\nMicrosoft Defender (mdatp / MDE Cloud)\nClamAV (clamd)\nOPSWAT MetaDefender Core (20+ commercial AV)"]
    Detonate["Dynamic Detonation:\nCAPEv2 Sandbox\n(Behavioral detonation)"]
    Intel["Cloud Threat Intel (TLP:RED Blocked):\nVirusTotal · MetaDefender Cloud\nMalwareBazaar · ThreatFox · OSV"]
    Ent["Enterprise Ecosystem:\nEntra ID / Okta / Keycloak (OIDC/PKCE)\nSentinel · Elastic · Splunk · Syslog CEF\nMDE Threat Indicators Push"]
  end

  Ingress --> Classify --> Sandbox --> Yara --> Guard
  Sandbox -. "Optional Enrichment / Multi-AV" .-> AV
  Yara -. "Optional Behavioral Detonation" .-> Detonate
  Yara -. "TLP:CLEAR/AMBER Only" .-> Intel
  Guard --> Ent
```

### Clear Capability Boundary Matrix

| Layer | Built Into Gantry Natively (Zero External Dependencies) | Where We Rely on Third-Party Giants (Optional / Pluggable) |
| :--- | :--- | :--- |
| **Ingress & Delivery** | Web UI, REST API v4, RFC 3507 ICAP (`:1344`), Strelka-compatible `/api/v4/ingest`, MCP Server (24 tools), mail gateway (SMTP), connectors for folders, SFTP, SMB, S3, Azure and SharePoint, links with which partners send and get files | A web proxy that speaks ICAP, such as Squid. Others that speak ICAP should work, but we have not tried them |
| **Deep CDR (Sanitization)** | Cleaning in Rust that holds what it cannot write again: PDF, OOXML (`.docx`/`.xlsx`/`.pptx`/macro variants), the old `.doc`/`.xls`/`.ppt`, Outlook `.msg`, ODF, RTF, EML, CSV, HTML, SVG, JPEG/PNG/GIF/BMP/WebP (full pixel re-encode), MP4/MOV/MP3/WAV/HEIC/AVIF (written again without notes and hidden data), maps, drawings, AI models, and archives. [All kinds](FILE_KINDS.md). It runs in processes without rights on Linux | **OPSWAT MetaDefender Core** if a customer needs formats that are not in that list, or video that is compressed again |
| **Malware Detection (Static & AV)** | Pure-Rust YARA engine, PE/ELF/Mach-O structural inspector (`goblin`), script/macro/PDF/HTML deobfuscation, entropy & `ssdeep` fuzzy hashing, SHA-256 badlist/safelist. Automatic release normally requires a completed antivirus scan. Empty files and files cleared by the safelist are exempt. Other checks still apply. An administrator can [accept working without antivirus](reference/CONFIGURATION.md#working-without-an-antivirus). | **Microsoft Defender (`mdatp` local + MDE Cloud)**, **ClamAV (`clamd`)**, **OPSWAT MetaDefender Core** (when several commercial engines are asked for), or any antivirus that speaks ICAP. Workers at `/api/v1/service/*` can add to the analysis, but do not count as an antivirus for a file that leaves |
| **Dynamic Behavioral Analysis** | *(Intentionally not embedded — Gantry never executes untrusted code)* | **CAPEv2** sandbox integration for detonating suspicious executables/macros in isolated VMs |
| **DLP & Sensitive Data** | Built-in Proactive DLP + redaction (Australian TFN, ABN, Medicare, credit cards, API keys, private keys, custom regex policies) | Existing enterprise DLP tools (Microsoft Purview) via SIEM/webhook integration if desired |
| **SBOM & Vulnerability Gating** | Built-in CycloneDX 1.5 SBOM extraction + offline vulnerability DB matching (`package.json`, `Cargo.lock`, `requirements.txt`, JAR/APK, etc.) | Optional online **OSV.dev** lookup (strictly opt-in; blocked for `TLP:RED` / `PROTECTED+`) |
| **Cross-Domain & Governance** | TLP 2.0 & AU PSPF/ISM document-to-document classification lattice, directional policies (one-way low-to-high diode / controlled high-to-low), Separation-of-Duties quarantine review, audit log in which changes are found | External IdP (**Entra ID / Okta / Keycloak** via OIDC + PKCE) for enterprise SSO, and **Microsoft Sentinel / Elastic / Splunk / Syslog CEF** for SOC alerting & retention |

---

## 3. Three Clear Ways to Sell & Deploy Gantry

To avoid confusion in sales conversations, position Gantry in one of **three concrete buyer profiles**:

### Profile 1: Standalone Sovereign File Gateway *(Civilian Government, Regulated Enterprise, SMB/Mid-Market)*
- **Problem:** "External parties send us PDFs, Office docs, spreadsheets, images, and ZIPs. We need to disarm active content, block PII/secret leaks, enforce security markings, and require a second human approver before releasing files between zones — without sending classified files to a SaaS cloud."
- **What runs:** Gantry with an antivirus, such as ClamAV or local Microsoft Defender `mdatp`.
- **Third-party reliance:** An antivirus. An administrator can accept to work without one, and that stays visible. Runs without the internet on a single VM or container.
- **Replaces:** Point CDR appliances, ad-hoc secure file sharing portals, manual quarantine/approval spreadsheets.

### Profile 2: High-Assurance Multi-Engine Guard *(Defence, Intelligence, Critical Infrastructure)*
- **Problem:** "Our tender / accreditation mandates multi-vendor commercial AV scanning (e.g., 10–20+ offline engines via MetaDefender Core) AND behavioral detonation (CAPEv2), PLUS sovereign Australian PSPF/ISM classification governance, Separation-of-Duties release control, and a second CDR layer from another maker."
- **What runs:** **Gantry as the Sovereign Control Plane & CDR/DLP/Classification Guard**, standing on the shoulders of **OPSWAT MetaDefender Core** (for multi-AV), **Microsoft Defender**, and/or **CAPEv2** (for detonation).
- **Why buyers love this:** You never ask Defence to rip out an accredited multi-AV engine — Gantry orchestrates it, wraps it with strict PSPF/TLP classification guardrails, adds cleaning, DLP, and SBOM checks, can ask for one to ten approvers, and sends events to Sentinel or another SIEM.

### Profile 3: Inline Proxy & AI/App Guard *(DevSecOps, Web Portals, AI Agent Pipelines)*
- **Problem:** "We want every file uploaded to our web apps, downloaded through our proxy, or ingested by internal AI agents to be scanned and disarmed automatically."
- **What runs:** Gantry RFC 3507 ICAP (`:1344`) behind Squid/NGINX/F5/Palo Alto, Strelka-compatible `/api/v4/ingest`, and Gantry’s built-in **MCP Server** for AI workflows.

---

## 4. Buyer & CISO Assurance Brief: "How Do I Know Gantry Can Safely Handle Malicious Files?"

When a buyer asks *"If we feed hostile nation-state or ransomware files into Gantry, how do you assure us Gantry itself won't be compromised or let malware through?"*, here are the controls that they can check. Nobody can assure that nothing ever gets through, so do not say it. Share these — clearly distinguishing what is **enforced in code today** from **external accreditation milestones**.

### What Buyers Can Check Today

1. **Memory-Safe Language Foundation (Pure Rust):**
   - Gantry’s HTTP/ICAP servers, file identifier, YARA engine, binary/archive/document parsers, and all of its cleaning are written in Rust, which rules out most buffer overflows and use-after-free faults. The database (SQLite), cryptography, and the unpacking of Zstandard are libraries in C.
2. **Untrusted Files Are Never Executed:**
   - Gantry performs static analysis and structural reconstruction only. Uploaded files are stored content-addressed under their SHA-256 digest (`0600` file permissions, `0700` shard directories, zero execute bits, zero attacker-controlled filesystem paths).
3. **Files are read in processes without rights (`--cdr-sandbox`, on by default, Linux):**
   - Cleaning, eight analysis services, and the checks that decide whether a file may go run in short-lived processes with no files of the server, no network, none of its keys, and little memory. The Linux kernel refuses it if one tries to open a file or a connection, start a program, or send a signal, and in nearly all cases ends it.
   - Buyers can [try to break out](ACCEPTANCE_TEST.md#2-try-to-break-out-of-the-sandbox) on their own server.
   - Say what is left: [some simple reading](ADMIN_GUIDE.md#2-kernel-enforced-parser--cdr-sandboxing-seccomp-bpf--setrlimit-on-by-default) still happens in the server.
4. **Fail-Closed CDR & Anti-Polyglot Architecture:**
   - Corrupt, encrypted, deeply nested, or unparseable documents and unsupported ICAP/Gatekeeper formats are **blocked (`Disallowed`)**, never passed through as "clean."
   - All 5 image formats undergo full pixel decode + re-encode (baking EXIF orientation upright before stripping polyglots, EXIF/GPS/XMP/ICC payloads, and trailing blobs so portrait smartphone photos never rotate sideways).
   - ZIP/OOXML containers enforce single-EOCD, bounded ZIP64, header-consistency, duplicate-entry rejection, and strict Zip-Slip blocking.
   - Verified by Pass-1 → Pass-2 strict idempotency tests ([cdr_idempotency.rs](../crates/gantry-services/tests/cdr_idempotency.rs)) and adversarial parser-differential regression tests ([security_hardening.rs](../crates/gantry-services/tests/security_hardening.rs)).
5. **Safe Handling by Analysts:**
   - Non-image downloads force `application/octet-stream`, `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, and `Content-Security-Policy: default-src 'none'; sandbox`.
   - A sample can be downloaded as a ZIP with the password `infected`, or as CaRT, so that nobody opens it by mistake. The default is the file as it is. Each download is in the audit log.
6. **Marked Files Stay Inside:**
   - MetaDefender Cloud and VirusTotal skip restricted lookups, including `TLP:RED` and `PROTECTED` or higher. CAPE can receive restricted hashes and optional file uploads only when every resolved address is private or loopback and the connection does not use the outbound proxy. By default, Gantry withholds restricted events from SIEM sinks. With `GANTRY_SIEM_ALLOW_RESTRICTED=true`, eligible sinks can receive them, including file hashes. Microsoft Sentinel records can contain SHA-256, SHA-1 and MD5.
   - Zero external CDN/font dependencies; container runs non-root (`uid 65532`).
7. **Evidence That Buyers Can Repeat:**
   - [Security assurance](SECURITY_ASSURANCE.md) has each claim with its evidence and its limits, and the [acceptance test](ACCEPTANCE_TEST.md) checks them on the buyer's own server.
   - More than 1,100 tests of the server and more than 100 in a browser, 28 fuzzers, some small rules that are [proved](ASSURANCE.md), and a [table of what happens to prohibited content](ASSURANCE_MATRIX.md) for each way in.
   - [Cleaning evidence and laboratory brief](CLEANING_EVIDENCE.md) explains the case counts, limits and how to collect a fresh scorecard.
   - [scripts/cdr-gauntlet.py](../scripts/cdr-gauntlet.py) cleans the buyer's own files (`--corpus-dir`), and checks the results with independent tools (`soffice`, `pdfinfo`, `pdftoppm`, `openpyxl`, `Pillow`, `unzip`).

### What Is Missing (Be Transparent With Buyers)
Signed releases, the list of components, and the [ISM matrix](ISM_CONTROLS_MATRIX.md) exist. These do not, and most need somebody from outside:
1. **An independent penetration test** by an accredited tester, with a report that customers may see.
2. **An IRAP assessment** of a system with Gantry in it, for PROTECTED.
3. **A test of the cleaning** by a laboratory.
4. **Fuzzing all the time.** The fuzzers are run by hand now.

Never say that Gantry is certified, accredited, or "FIPS validated".
