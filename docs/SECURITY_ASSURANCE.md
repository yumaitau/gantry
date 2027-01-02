# Security assurance

For security architects, assessors, and buyers who have to decide whether Gantry may take files from the internet into a network that matters. This page says what Gantry claims, what the evidence is, how to check it yourself, and where the claim ends.

**Where things stand:** Gantry has not been tested by an outside laboratory or penetration tester. It has no IRAP assessment, no Common Criteria certificate, and no entry in a list of evaluated products. Everything below is the project's own evidence. It is all in this repository, so that you can repeat it instead of believing it. This page is about version 0.1.4. Earlier versions lack parts of what is described here. For SECRET and above, the [ISM](https://www.cyber.gov.au/ism) asks for products that ASD has evaluated; Gantry is not one of them.

## The claims

| Claim | Evidence | Check it yourself | Where it ends |
| :--- | :--- | :--- | :--- |
| **Tests measure which samples are stopped on each route.** | A [table](ASSURANCE_MATRIX.md) of ten kinds of prohibited content for ten ways through Gantry. A test makes it, and fails if a cell gets worse. | [`acceptance-test.py`](ACCEPTANCE_TEST.md#3-send-samples-through-it) against your own server | Web downloads (ICAP) and the ingest and evaluate APIs do not look for markings, words, and sensitive data; web uploads only with an upload policy. The table is about these kinds of files. How much real malware is found depends on the antivirus engines that you connect. |
| **Cleaning rebuilds supported formats when the policy calls for it.** | Cleaning takes a file apart and writes a new one from the parts that it knows. Tests clean the sample files twice, and open 150 awkward pages in a real browser to see whether a script runs. | [`cdr-gauntlet.py`](ACCEPTANCE_TEST.md#4-use-your-own-files) with your own files, checked with tools that are not ours | Plain text, and formats that a policy lets through uncleaned, are only searched. Somebody who hides something on purpose finds a way, such as the choice of words. [Look back](reference/console/look-back.md) can flag a high volume of transfers. A hold requires `GANTRY_MANY_FILES_HOLD`. |
| **Linux can restrict the worker that reads a file.** | With the full sandbox enabled, cleaning, unpacking, decryption and selected checks run in processes that can open no file and no connection, start no program, and get no key of the server. The Linux kernel stops one that tries. The server treats their answers as untrusted. | `gantry --sandbox-selftest`, and [four attempts to break out](ACCEPTANCE_TEST.md#2-try-to-break-out-of-the-sandbox) | Linux only. [Some reading](ADMIN_GUIDE.md#2-kernel-enforced-parser--cdr-sandboxing-seccomp-bpf--setrlimit-on-by-default) is still done in the server. The process that opens a locked file gets the passwords of the sender and of the policy. A process that was taken over can hide what is in that one file, or give back a bad copy of it. A copy that is a program, when the file was none, is refused. |
| **An incomplete required check stops automatic release.** | Tests take away the antivirus, cut files off, lock them, and stop the process that reads them. | [Stop your antivirus](ACCEPTANCE_TEST.md#5-take-the-antivirus-away) and send the samples again | Lookups on the internet (VirusTotal, MetaDefender Cloud, Defender in the cloud, CAPE) do not hold a file if they fail. Text in pictures is only read if [text recognition](reference/CONFIGURATION.md) is on, as in the container. Administrators can weaken policies. [Two of them](reference/console/changes.md) can be required for that. |
| **Nobody releases what they sent.** | A mathematical [proof](ASSURANCE.md) of the rule in the code that ships, and tests of every way to approve | The acceptance test tries it | Two people who work together, or one with two accounts, get around it. **For mail, Gantry knows the sender only by the address,** so it depends on your mail server that nobody sends with a false one ([limits](EMAIL.md#limits)). |
| **Some of the rules that decide are proved for every input.** | [Small functions in eight groups](ASSURANCE.md) are proved with Verus, among them who may read what, which way files may go, and which names of files are safe. CI proves them again for each change. | `node .github/pdd-kit/trust-gate.mjs verus --crate crates/gantry-core` | The proofs are about these functions, not about all of Gantry, and not about the formats of files. |
| **What happened can be shown later.** | An audit log in which each entry has the hash of the one before, signed receipts, and [a monthly review](LOG_CHECKS.md) | [Change a copy of the log](ACCEPTANCE_TEST.md#6-tamper-with-the-audit-log) and see it found | If somebody with control over the server deletes the *last* entries, or writes the whole log again, only a copy elsewhere shows it. Send the log to another server. |
| **A change in the database gets no file out.** | Each time that a file of a transfer is handed out, the record of the transfer is [compared with the audit log](LOG_CHECKS.md#the-same-comparison-at-each-hand-out). Stored files are compared with their SHA-256 | In a copy of the database, change `clean_sha256` or an approval of a released transfer, and download it | A file that was shared without a transfer, because it has the lowest marking, has no such record. Somebody who can write to the database can also forge the log, or make an administrator of themselves. Let nobody but Gantry write to its data folder |
| **You run what was published.** | Releases are signed by the workflow that builds them, with a list of components and a record of the commit | [Check the signature](RELEASES.md#check-what-you-downloaded), also [without a network](LINUX_AND_OFFLINE.md#without-a-network) | Two builds of one commit are not the same byte for byte, so you cannot compare your own build with ours. |

## A hostile file, step by step

No single one of these has to be perfect. An attacker has to get past all that apply.

1. **Limits.** Size, depth, number of files, time, and memory are limited before anything is read in full.
2. **File type.** Gantry compares the detected type with the name. A disguised program or web page is held. The profile decides whether to hold other mismatches.
3. **Known threats.** Scanners check the file and extracted contents within configured limits. [Antivirus is required by default](reference/CONFIGURATION.md#working-without-an-antivirus) for automatic release.
4. **Isolation.** The Linux sandbox restricts worker access to files, the network and other programs. The server still handles file identification, YARA and protocol parsing.
5. **Rebuilding.** The cleaning policy determines what to remove or refuse. Gantry checks a changed copy before automatic release.
6. **Read for its content.** Markings, caveats, words of yours, and sensitive data, also in pictures if text recognition is on.
7. **The rules decide.** Direction, highest marking, kinds of files, signatures, and how many people have to approve.
8. **Review.** For held transfers, reviewers can inspect a preview where supported and decide whether to approve or reject the transfer.
9. **It is remembered.** If the file turns out to be malicious later, [Look back](reference/console/look-back.md) says who got it.

The [threat model](../THREAT_MODEL.md) has the attackers, the boundaries, and the abuse cases behind this.

## Against the principles for cross domain solutions

The British NCSC published [six design principles](https://www.ncsc.gov.uk/collection/cross-domain/cross-domain-design-principles) in April 2026. This is our own reading of how Gantry fits them. NCSC has not reviewed it.

| Principle | What Gantry does | What is missing, or up to you |
| :--- | :--- | :--- |
| Understand and minimise data transfer | A policy for each flow. It can let [only some kinds of files](reference/console/transfers.md#kinds-of-files) through. Cleaning leaves out what nobody needs, such as metadata. | Know your flows, and allow only what each needs. Gantry speaks HTTP, which is not a simple protocol. |
| Gain trust across the entire stack | Checks what a file is, what is in it, and who signed it, and does not trust names or headers. | Gantry is software on one server. The network, the hardware, and the operating system below it are yours. |
| Only export understood and expected data | Markings, caveats, words, sensitive data, and up to ten approvers. Two markings that cannot be compared count as going down. | Text that was disguised on purpose is not all recognised. No filter finds everything that a person hides in a picture. |
| Minimise wider impact of compromised components | The processes that read files have no way to other files, the keys of the server, or the network. Those that open locked files know the passwords for them. | They run as the same user as the server. If the server itself is taken over, so is the gateway. Do not let it be the only barrier. |
| Make key security controls simple | The eight rules that decide are small, separate, and proved. | Gantry is one program with many functions. A component with a single function, such as a hardware diode, is simpler. |
| Design for observability and manageability | Audit log, receipts, events for a SIEM, metrics, health checks, and signed updates. | Watch them, and keep a copy elsewhere. |

[85 controls of the ISM](ISM_CONTROLS_MATRIX.md) are listed with what Gantry does for each: 27 are met, 23 with a setting, 27 partly, and 8 not.

## In a DMZ

![One server in a DMZ](client/images/04-deployment-dmz.png)

The [deployment guide](admin/deployment-guide.md) has the steps, and drawings of the other ways to install it.

What we suggest for files from the internet. Try the settings together before you rely on them.

```bash
# The default. Needs Linux.
GANTRY_CDR_SANDBOX=true
GANTRY_CLASSIFICATION_PRESET=au-pspf-ism
# Better two engines of different makers
GANTRY_CLAMD_ADDR=clamav.internal:3310
GANTRY_CLAMAV_FAIL_CLOSED=true
# The first key encrypts what is stored, the second signs receipts and bundles. Not in the data folder.
GANTRY_ENCRYPT_AT_REST=true
GANTRY_MASTER_KEY_FILE=/etc/gantry/master.key
GANTRY_SIGNING_KEY_FILE=/etc/gantry/signing.pem
# Or a proxy in front, named in GANTRY_TRUSTED_PROXIES
GANTRY_TLS_CERT=/etc/gantry/tls/fullchain.pem
GANTRY_TLS_KEY=/etc/gantry/tls/key.pem
GANTRY_TLS_MIN_VERSION=1.3
GANTRY_COOKIE_SECURE=true
GANTRY_REQUIRE_MFA=true
GANTRY_TWO_ADMINISTRATORS=true
GANTRY_ISM_PASSWORD_POLICY=true
GANTRY_DISABLE_UNUSED_DAYS=45
GANTRY_CONFIRM_ROLES_DAYS=365
# The copy of the log elsewhere, with the certificate of its authority, and the audit log in it
GANTRY_SYSLOG_ADDR=tls://logs.internal:6514
GANTRY_SYSLOG_CA_PEM="..."
GANTRY_SIEM_AUDIT_EVENTS=true
# In a container, a folder that you mount
GANTRY_BACKUP_DIR=/var/backups/gantry

# Only with the web gateway:
GANTRY_ICAP_BIND=0.0.0.0:1344
GANTRY_ICAP_UPLOAD_POLICY=<your policy>
# Only with the mail gateway:
GANTRY_SMTP_BIND=0.0.0.0:2525
GANTRY_SMTP_UPSTREAM=mail.internal:25
# Gantry does not start without this one.
GANTRY_SMTP_ALLOWED_DOMAINS=agency.gov.au
GANTRY_SMTP_POLICY=<your policy>
```

- **Keep comments on lines of their own.** In `/etc/gantry/gantry.env`, systemd takes what stands behind a value as part of it.
- **Install both keys before the first start,** and check that Gantry uses them: [steps 3 to 6](admin/deployment-guide.md#variant-1-one-server-in-a-dmz). If your vault can put the master key into memory at each start, such as `/run/keys`, name that path instead, and no disk of the server has it. Without the file, Gantry does not start. In a container, the files have [other paths and another owner](reference/CONFIGURATION.md#23-example-minimal-production-configuration).
- **Use a policy of your own.** Allow only the kinds of files that people need, ask for approval, and turn **Urgent override** off. It is on in `external-exchange` and `bidirectional-controlled`.
- **Let Gantry connect only to what you listed.** Block everything else in the firewall: it needs no internet.
- **Put it on a machine of its own,** with nothing on it that the internet should not reach.
- **For the most sensitive networks, let it not be alone.** Put a hardware diode behind it ([how](DIODE_INTEGRATION.md)), or a filter by another maker that is built differently, so that one mistake does not open both.
- **Never** set `GANTRY_NO_AUTH` or turn the sandbox off.

## How it is made

| What | How |
| :--- | :--- |
| **Language** | The code of Gantry, with everything that takes PDF, Office, picture, mail, video, and most archive formats apart, is written in Rust, which rules out most memory errors. It has a few `unsafe` lines, for the sandbox and other calls to the operating system. Libraries in C remain for the database (SQLite), cryptography, and Zstandard archives. The last reads content from outside, and does so in the server itself when somebody [hunts](reference/console/hunt.md) through stored files. |
| **Tests** | More than 1,100 tests of the server and more than 100 in a browser. CI runs those of the server on Linux for pushes to `main` and pull requests, tries to break out of the sandbox of the finished image, and installs Gantry with Helm and systemd. The browser tests are run by hand. |
| **Fuzzing** | [28 targets](../fuzz/fuzz_targets) for the formats, mail, ICAP, markings, and signatures. They are run by hand after changes, not all the time. A smaller one with 1,600 fixed cases is part of the tests. |
| **Libraries** | CI fails, and there is no release, if `cargo audit` or `cargo deny` finds a known vulnerability in Rust, `npm audit` one from high, and a scan of the image one from high for which there is a fix. Two exceptions are written down: `chrono` and `unsafe-libyaml` are not maintained any more ([RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543), [RUSTSEC-2024-0449](https://rustsec.org/advisories/RUSTSEC-2024-0449)). Neither is a known vulnerability. |
| **Releases** | Built by GitHub from a commit on `main` for which CI passed, signed with Sigstore, with a list of components in CycloneDX. GitHub says that its attestations [reach SLSA build level 2](https://docs.github.com/en/actions/concepts/security/artifact-attestations). We do not claim level 3. |
| **Vulnerabilities** | [How to report one, and how fast we answer](../SECURITY.md). Fixes are in the [changelog](../CHANGELOG.md). |

### Cryptography

| For | What |
| :--- | :--- |
| Connections | TLS 1.2 and 1.3 (rustls) |
| Files and secrets at rest | AES-256-GCM (AWS-LC) |
| Passwords | Argon2id |
| Receipts, lists, and reports | Ed25519 |
| Audit log and names of files | SHA-256 |

A build with `--features fips` uses the FIPS module of AWS-LC, version 4, for encryption at rest. AWS [lists certificates](https://github.com/aws/aws-lc/blob/main/crypto/fipsmodule/FIPS.md) for that branch; compare the version and the platform with the certificate. **That does not make Gantry validated:** passwords, signatures, and hashes use other libraries. CI does not make this build, and releases do not have it.

## What is missing

In the order in which we think it matters:

1. **An outside penetration test,** and a test of the cleaning by a laboratory.
2. **An IRAP assessment** of a system with Gantry in it.
3. **Tighter walls:** another user, Landlock, and a network namespace for the processes that read files, and moving the [last reading](ADMIN_GUIDE.md#2-kernel-enforced-parser--cdr-sandboxing-seccomp-bpf--setrlimit-on-by-default) out of the server.
4. **High availability.** Gantry runs as one server. A flood of files that are slow to read makes others wait or be held.
5. **Fuzzing all the time,** and builds that anybody can repeat byte for byte.
6. **Experience in the field.** Real Windows domains, OpenShift, and physical security keys have not been tried yet.

[Enterprise and government readiness](ENTERPRISE_READINESS_AUDIT.md) has the gaps that are not about security.

## For your assessor

| Question | Where |
| :--- | :--- |
| What can go wrong, and what was done about it? | [Threat model](../THREAT_MODEL.md), and the [findings so far](THREAT_MODEL.md) |
| Which controls does it meet? | [ISM matrix](ISM_CONTROLS_MATRIX.md). A script compares it with the data of ASD. |
| What is proved, tested, and trusted? | [Formal assurance](ASSURANCE.md) |
| What happens to each kind of file? | [Assurance matrix](ASSURANCE_MATRIX.md) |
| How is it developed? | [Self-attestation](attestation/README.md) against NIST SP 800-218 and the ISM |
| How is it built, and where are the boundaries? | [Client pack](client/README.md): design, security design, and threat model, with drawings |
| What was tested for this version, and what was not? | [Evidence for 0.1.0 to 0.1.4](RELEASE_EVIDENCE.md) |
| Does it work here? | [Acceptance test](ACCEPTANCE_TEST.md) |
| Can I have all of it in one folder? | `./scripts/generate-assurance-bundle.sh --out-dir ./evidence` runs the proofs and tests, and puts the results next to these pages, with hashes. |
