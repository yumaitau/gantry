# Gantry and the ISM

This self-assessment covers selected controls from the [Information Security Manual](https://www.cyber.gov.au/ism) (ISM), release **2026.12.18**. That release applies to every row. The evidence column describes behaviour to verify on the deployed build. Record the configured policy and actual results with the [pilot checklist](PILOT_CHECKLIST.md).

- **Supports** means Gantry provides the described capability within the stated scope. Some checks require configuration or a connected service.
- **Partly supports** means a material part remains outside that capability or an exception can change the outcome.
- **Agency's task** means the agency or a separate system supplies the control.
- **Not applicable** means the control falls outside the assessed use case. The agency decides applicability for its system.

Nobody has assessed Gantry under IRAP. This page is by its makers, and does not replace an assessment. Most controls of the ISM are about your organisation, network, and servers, and are not listed here.

The words of the controls are those of ASD ([licence](https://creativecommons.org/licenses/by/4.0/)). `scripts/check-ism-matrix.py` compares them with the data that ASD publishes, and says what has changed since.

## Content filtering

What an ISM assessor asks of a file gateway, and what Gantry is for.

| Control | The ISM says | Gantry | Evidence to check | Limits and agency action |
| --- | --- | --- | --- | --- |
| ISM-0659 | Files imported or exported via gateways or CDSs undergo content filtering checks. | Partly supports | Transfers, shares, connectors, mail, diode bundles and ICAP use content filtering. Marking and DLP checks apply to web uploads with `--icap-upload-policy`, not ordinary web downloads. See [antivirus requirements and exceptions](reference/CONFIGURATION.md#working-without-an-antivirus). | Let no other way lead around Gantry. |
| ISM-0651 | Files identified by content filtering checks as malicious, or that cannot be inspected, are blocked. | Partly supports | Required package checks hold incomplete inventories. See the [release tests](../crates/gantry-server/tests/advisories.rs) and [inspection policies](reference/console/gatekeeper.md#upgrading-inspection-policies). | An administrator can release an original under **Urgent override**. A CVE threshold of **None** does not require a complete package check. Disable the override, select a required threshold and test refusal. |
| ISM-0652 | Files identified by content filtering checks as suspicious are quarantined until reviewed and subsequently approved or not approved for release. | Partly supports | Held under **Transfers** until enough people approve. Nobody can approve what they sent. | Name reviewers, and say how fast they answer. |
| ISM-1524 | Content filters used by CDSs undergo rigorous security testing to ensure they perform as expected and cannot be bypassed. | Partly supports | [More than 20 fuzzers](../fuzz/fuzz_targets), a [table of prohibited content for each way in](ASSURANCE_MATRIX.md) that a test makes, and [proofs](ASSURANCE.md). No accredited laboratory has tested Gantry. | Have your own test done before you rely on it. |
| ISM-1293 | Encrypted files imported or exported via gateways or CDSs are decrypted to undergo content filtering checks. | Partly supports | With the password that the sender gives, or passwords in the transfer policy. Without one, the file is held. | Agree with senders how passwords come to you. |
| ISM-1289 | Archive files imported or exported via gateways or CDSs are unpacked to undergo content filtering checks. | Partly supports | ZIP, 7z, TAR, GZIP, BZIP2, XZ, Zstandard, disk images, and archives in archives. Each file in them is checked by itself. RAR archives cannot be opened, and are held. | The package inventory does not open nested archives. Check the [inspection limits](reference/console/gatekeeper.md#upgrading-inspection-policies). |
| ISM-1290 | Archive files are unpacked in a controlled manner to ensure content filter performance or availability is not adversely affected. | Partly supports | With limits for size, depth, and number of files. On Linux, this happens in a process that can open neither files nor connections, nor start programs. The exception is a [hunt](guides/10-look-back-and-hunt.md) through files that are stored already, which unpacks them in the server. | Check extraction limits and isolate the host used for retrospective searches. |
| ISM-1288 | Files imported or exported via gateways or CDSs undergo antivirus scanning using multiple different scanning engines. | Partly supports | ClamAV, other antivirus servers over ICAP, and MetaDefender Core. Gantry comes with none of them running. | Connect at least two engines. |
| ISM-1389 | Executable files imported via gateways or CDSs are automatically executed in a sandbox to detect any suspicious behaviour. | Agency's task | Gantry does not run programs to see what they do. It says what a program could do, and finds known ones. | Use a sandbox, or let no programs in. They are held anyway, because they cannot be cleaned. |
| ISM-0649 | Files imported or exported via gateways or CDSs are filtered for allowed file types. | Supports | [Kinds of files](reference/console/transfers.md#kinds-of-files) in a transfer policy. The content says what kind a file is, and every file in an archive or a mail counts. | Allow only what your people need. |
| ISM-1284 | Files imported or exported via gateways or CDSs undergo content validation. | Partly supports | Parsers check supported formats during cleaning. Test malformed input against the [format list](reference/console/policies.md). | Require cleaning on the route and test unsupported formats. |
| ISM-1965 | Files imported or exported via gateways or CDSs undergo content checking. | Partly supports | Protective markings, caveats, words of your own, and sensitive data in transfers, shares, connectors, diode bundles, and mail. In web uploads with `--icap-upload-policy`, and not in web downloads. In pictures and scans, printed English is read if `GANTRY_OCR_MODELS` is set, as it is in the container and the Linux package. | Write the list of words and the DLP rules. |
| ISM-1286 | Files imported or exported via gateways or CDSs undergo content conversion. | Partly supports | Some kinds become another one: documents with macros, AI models, and `winmail.dat`. Most are written again as the same kind. | Convert others before, if you have to. |
| ISM-1287 | Files imported or exported via gateways or CDSs undergo content sanitisation. | Partly supports | Content disarm and reconstruction (CDR) of [these formats](reference/console/policies.md). | Require cleaning and inspect the released copy. Coverage depends on format and policy. |
| ISM-0677 | Files imported or exported via gateways or CDSs that have a digital signature or cryptographic checksum are validated. | Partly supports | [Signatures](SIGNED_FILES.md) of PDF files and S/MIME mails are checked before cleaning, also in archives. A file that does not match its signature is held, and a policy can ask for signatures that it trusts. Lists of checksums (SHA-256 and SHA-512) are compared with the files that they came with. Diode bundles and lists on drives are checked too. Signatures in Office files and programs are not. | Say in the transfer policy whose signatures count. |

## Data transfers

| Control | The ISM says | Gantry | Evidence to check | Limits and agency action |
| --- | --- | --- | --- | --- |
| ISM-0663 | Data transfer processes, and supporting data transfer procedures, are developed, implemented and maintained. | Partly supports | Transfer policies carry out what you decided. The guides say how each way works. | Write the processes. |
| ISM-1535 | Processes, and supporting procedures, are developed, implemented and maintained to prevent AUSTEO, AGAO and REL data in textual and non-textual formats from being exported to unsuitable foreign systems. | Partly supports | A transfer policy holds files with the caveats in its list, found in text, pictures, and security labels. Two of the built-in policies have `AUSTEO`, `AGAO`, and `REL TO`. | Put the caveats in each policy that leads to foreign systems. |
| ISM-0661 | Human users transferring data to and from systems are held accountable for data transfers they perform. | Partly supports | Each transfer has the account and the approvals, with the reason of whoever approved. Whoever sends gives no reason, unless they ask for an urgent look. For [stations](DRIVES.md#a-station-for-visitors), it is the name that a visitor typed, and a reason. | Assign individual accounts and reconcile transfers made through shared links or automation. |
| ISM-0657 | When manually importing data to systems, the data is scanned for malicious and active content. | Supports | [Drives](DRIVES.md) checks every file of a USB drive, card, or disc. | Have a computer for it that is used for nothing else. |
| ISM-1778 | When manually importing data to systems, all data that fails security checks is quarantined until reviewed and subsequently approved or not approved for release. | Partly supports | Inspect the quarantine item and review history for a failed manual import. | Test each import route. Some failures are refused outright. Disable urgent overrides. |
| ISM-0664 | Data exported from SECRET and TOP SECRET systems is reviewed and authorised by a trustworthy source beforehand. | Partly supports | Transfer policies can ask for up to 10 people. The built-in ones ask for approval when a file goes to a lower marking, not when it stays level. Nobody can approve who sent the file, set up the share, or ran the connector. | Use a policy that asks for approval for everything that leaves such a system. |
| ISM-0675 | Data authorised for export from SECRET and TOP SECRET systems is digitally signed by a trustworthy source. | Partly supports | For each released transfer, there is a receipt with an Ed25519 signature on request. Mail that was not held, and web traffic, have none. Drives have a signed list of their files, which can be [checked without Gantry](DRIVES.md#check-a-drive-on-another-computer). | Keep the signing key in a safe place, and get the receipts. |
| ISM-0665 | Trustworthy sources for SECRET and TOP SECRET systems are limited to people and systems that have been verified and authorised as such by the chief information security officer. | Partly supports | Only accounts with the role **Approver** and administrators can release files. | The chief information security officer decides who that is. |
| ISM-1187 | When manually exporting data from systems, the data is checked for unsuitable protective markings. | Partly supports | Markings in text, headers, properties, names, and security labels. In pictures and scans too, if `GANTRY_OCR_MODELS` is set, as it is in the container and the Linux package. | Select the applicable marking rules and test both readable and unsupported content. |
| ISM-0669 | When manually exporting data from SECRET and TOP SECRET systems, digital signatures are validated and keyword checks are performed within all textual data. | Partly supports | Words are searched in all text. For signatures, see ISM-0677. | Write the list of words, and say whose signatures count. |
| ISM-1779 | When manually exporting data from systems, all data that fails security checks is quarantined until reviewed and subsequently approved or not approved for release. | Partly supports | Inspect the quarantine item and review history for a failed manual export. | Test each export route. Some failures are refused outright. Disable urgent overrides. |
| ISM-1586 | Data transfer logs are used to record all data imports and exports from systems. | Partly supports | Transfer records identify the parties, file and time. Forwarded mail has a `smtp.gateway.forward` audit entry with the sender and recipients. [Look back](reference/console/look-back.md) records mail attachments and eligible web files. The web gateway audits refused uploads. | Set retention to meet your requirements and keep proxy logs. |
| ISM-1294 | Data transfer logs for systems are partially verified at least monthly. | Partly supports | [Log checks](LOG_CHECKS.md) compare every transfer with the audit log, pick those to look at, say when the next one is due, and sign the result. People still have to look. | Have an auditor do it each month. |
| ISM-0660 | Data transfer logs for SECRET and TOP SECRET systems are fully verified at least monthly. | Partly supports | As above. A check can be about all transfers. | Choose all of them, each month. |

## Cross domain solutions and gateways

Gantry is software that filters files. **It is not an evaluated cross domain solution,** and does not make a connection between networks into one.

| Control | The ISM says | Gantry | Evidence to check | Limits and agency action |
| --- | --- | --- | --- | --- |
| ISM-0597 | When planning, designing, implementing or introducing additional connectivity to CDSs, ASD is consulted and any directions provided by ASD are complied with. | Agency's task | Retain the consultation record and directions with the network design. | Ask ASD before you connect SECRET or TOP SECRET networks to others. |
| ISM-0635 | CDSs implement isolated upward and downward network paths. | Partly supports | A diode bundle carries files one way, without an answer. | Use one server for each direction, and hardware that lets data through one way. |
| ISM-1522 | CDSs implement independent security-enforcing functions for upward and downward network paths. | Partly supports | Review the [deployment boundaries](HA_ARCHITECTURE_DESIGN.md) and the network diagram. | Use separate servers with their own keys, policies, and administrators. |
| ISM-1521 | CDSs implement protocol breaks at each network layer. | Partly supports | Files are received, taken apart, written again, and sent on over a new connection. That is a break at the level of files. | Break the protocols below it with the network. |
| ISM-1157 | Evaluated diodes are used for controlling the data flow of unidirectional gateways between networks. | Agency's task | Gantry sends to a diode and receives from one. It is none itself. | Buy an evaluated diode. |
| ISM-0670 | Security-relevant events for CDSs are centrally logged. | Supports | See ISM-1405. | Send the log to a central place. |
| ISM-1523 | A sample of security-relevant events relating to data transfer policies is taken at least every three months and assessed against security policies for CDSs to identify any operational failures. | Partly supports | [Log checks](LOG_CHECKS.md) find transfers that went against the rules, and list exceptions and changes to transfer, cleaning, and DLP policies and Gatekeeper profiles. Changes to signatures, lists, and services are only in the audit log. | Do one at least every three months, by somebody who approves no files. |
| ISM-0634 | Security-relevant events for gateways are centrally logged, including: - data packets and data flows permitted through gateways - data packets and data flows attempting to leave gateways - real-time alerts for attempted intrusions. | Partly supports | Files that went through, were held, or were refused, with alerts. Network traffic is not in it. | Log the network as well. |
| ISM-0616 | Separation of duties is implemented in performing administrative activities for gateways. | Partly supports | People who approve transfers cannot approve their own. With `GANTRY_TWO_ADMINISTRATORS`, a [second administrator](reference/console/changes.md) has to approve changes to policies, sign-in, connectors, and what gives an account more. Signatures and the badlist need only one. | Set it, have three administrators, and give the server itself to others. |
| ISM-0611 | System administrators for gateways are assigned the minimum privileges required to perform their duties. | Partly supports | There are separate roles to approve, audit, and administer. Every account can send. | Give each person only what they need. |

## Email

The mail gateway checks and cleans mail between your mail servers. It is not the server that faces the internet.

| Control | The ISM says | Gantry | Evidence to check | Limits and agency action |
| --- | --- | --- | --- | --- |
| ISM-1234 | Email content filtering is implemented to filter potentially harmful content in email bodies and attachments. | Partly supports | Bodies, attachments, mails in mails, and `winmail.dat`. | Route mail through the gateway and test encrypted and unsupported attachments. |
| ISM-0572 | Opportunistic TLS encryption is enabled on email servers that make incoming or outgoing email connections over public network infrastructure. | Supports | STARTTLS in both directions, which can be made a must. | Set `GANTRY_SMTP_TLS_CERT` and `GANTRY_SMTP_UPSTREAM_TLS`. |
| ISM-1151 | SPF is used to verify the authenticity of incoming emails. | Agency's task | Gantry checks neither SPF, DKIM, nor DMARC. | Let the server in front of it do that. |
| ISM-1799 | Incoming emails are rejected if they do not pass DMARC checks. | Agency's task | Gantry does not enforce inbound DMARC. | Keep the receiving mail server’s policy and rejection evidence. |

## Access

| Control | The ISM says | Gantry | Evidence to check | Limits and agency action |
| --- | --- | --- | --- | --- |
| ISM-0408 | Systems have a logon banner that reminds personnel of their security responsibilities when accessing the system and its resources. | Supports | `GANTRY_SIGN_IN_NOTICE` is shown before people sign in. | Write the text. |
| ISM-0428 | Services are configured with a session lock that: - activates after a maximum of 15 minutes of human user inactivity, a maximum of 12 hours of overall session time or when manually activated - blocks access to all session content - requires re-authentication by human users using all authentication factors to unlock the session - denies human users the ability to disable the session locking mechanism. | Partly supports | For people, 15 minutes without activity (`GANTRY_SESSION_IDLE_MINUTES`), and 12 hours at most (`GANTRY_SESSION_HOURS`). Everything is needed again to sign in. The computer of a [station](DRIVES.md#a-station-for-visitors) stays signed in, and can only do what a station does. | Do not raise them. |
| ISM-0974 | Multi-factor authentication is used to authenticate unprivileged human users of systems. | Partly supports | Local sign-in checks enrolled factors. `GANTRY_REQUIRE_MFA` protects selected actions such as sharing and approvals. A local account without an enrolled factor can still sign in with a password. | Enforce MFA for sign-in through Microsoft Entra ID and separately control local access. Verify enrolment and test each permitted sign-in route. |
| ISM-1173 | Multi-factor authentication is used to authenticate privileged human users of systems. | Partly supports | The MFA and passkey settings protect selected administrative changes. They do not require a second factor at sign-in for an unenrolled local administrator. | Require MFA for administrators in Entra ID. Enrol and test local recovery administrators separately, and restrict their sign-in paths. |
| ISM-1682 | Multi-factor authentication used for authenticating human users of systems is phishing-resistant. | Partly supports | [Passkeys and security keys](PASSKEYS.md) are available. `GANTRY_REQUIRE_PASSKEY` protects selected actions, including approvals, sharing and administrative changes. It does not make every sign-in phishing-resistant. | Require phishing-resistant authentication in Entra ID. Check local enrolment and recovery paths separately. |
| ISM-1683 | Successful and unsuccessful multi-factor authentication events are centrally logged. | Partly supports | The audit log covers successful and unsuccessful code and passkey checks at sign-in. | Enable audit forwarding for your [SIEM sinks](#audit-forwarding). |
| ISM-1895 | Successful and unsuccessful single-factor authentication events are centrally logged. | Partly supports | The audit log covers successful and unsuccessful local password sign-ins. | Enable audit forwarding for your [SIEM sinks](#audit-forwarding). Include identity provider and API gateway logs too. |
| ISM-0421 | Passwords used for single-factor authentication on non-classified, OFFICIAL: Sensitive and PROTECTED systems are a minimum of 15 characters. | Supports | `GANTRY_ISM_PASSWORD_POLICY` | Turn it on. |
| ISM-1557 | Passwords used for single-factor authentication on SECRET systems are a minimum of 17 characters. | Supports | `GANTRY_PASSWORD_MIN_CHARS=17` | Set it for SECRET systems. |
| ISM-0422 | Passwords used for single-factor authentication on TOP SECRET systems are a minimum of 20 characters. | Supports | `GANTRY_PASSWORD_MIN_CHARS=20` | Set it for TOP SECRET systems. |
| ISM-2078 | Passwords appearing in lists of commonly used passwords or lists of compromised passwords are not used. | Partly supports | The 10,000 most common ones are refused. `GANTRY_PASSWORD_BLOCKLIST` adds more. | Add a list of stolen passwords. |
| ISM-2079 | Maximum length limits for passwords are not less than 64 characters. | Supports | Up to 1,024 bytes. | Verify the limit on each sign-in service. External sign-in follows the provider’s policy. |
| ISM-2080 | Password complexity requirements are not imposed for passwords. | Partly supports | Test a long local passphrase without mixed character classes. | Verify the active password policy and provider requirements. |
| ISM-2081 | All ASCII printable characters are supported for passwords. | Supports | Exercise printable ASCII in the local password form and sign in again. | Check clients and external providers separately. |
| ISM-1595 | Credentials provided to human users are changed on first use. | Partly supports | When an administrator sets a password, the console asks for a new one at the first sign-in, unless they clear the tick. Over the API, it only does if told to. | Leave the tick, and change the first administrator's password yourself. |
| ISM-1402 | Credentials stored on systems are protected by a password manager; a hardware security module; or by salting, hashing and stretching them before storage within a database. | Partly supports | Passwords with Argon2id and a salt. Of API keys and sessions, which are long random values, only a hash without stretching is stored. Secrets that Gantry has to read again, such as those of authenticator apps, are only encrypted with `GANTRY_ENCRYPT_AT_REST`. | Turn on `GANTRY_ENCRYPT_AT_REST`. |
| ISM-1597 | Credentials are obscured as they are entered into systems. | Supports | Inspect password fields on the [sign-in page](reference/console/login.md). | Check separate identity provider pages and other clients. |
| ISM-2148 | Active sessions, refresh tokens and other authentication artefacts are revoked when credentials are reset or re-enrolled, when credentials are compromised or suspected of being compromised, when a device no longer meets compliance requirements, or when high-risk sign-in activity is detected. | Partly supports | A new password, a first passkey, a new authenticator, fewer rights, and turning an account off end its other sessions and API keys at once. A further passkey does not. | Tell Gantry's administrator if your identity provider locks somebody out. |
| ISM-1404 | Unprivileged access to systems and their resources is disabled after 45 days of inactivity. | Supports | `GANTRY_DISABLE_UNUSED_DAYS=45` | Set it. |
| ISM-1648 | Privileged access to systems and their resources is disabled after 45 days of inactivity. | Partly supports | Check the inactivity report with `GANTRY_DISABLE_UNUSED_DAYS=45`. | The last local administrator retains recovery access. Review this account separately. |
| ISM-1647 | Privileged access to systems and their resources is disabled after 12 months unless revalidated. | Partly supports | `GANTRY_CONFIRM_ROLES_DAYS=365` takes the roles of administrators, approvers, and auditors unless another administrator confirms them. The last administrator who is left stays. | Set it, and have two administrators. |
| ISM-2147 | Authentication tokens, session cookies and refresh tokens are cryptographically bound to the device on which they were issued. | Agency's task | The cookie works on another computer if somebody copies it. Programs in the page cannot read it. | Ask for client certificates (`GANTRY_TLS_CLIENT_CA`), which the other computer does not have. |
| ISM-2133 | Each AI agent is assigned a unique identity that is distinct from the user accounts of personnel and the identities of other AI agents. | Partly supports | Each API key belongs to one account, and has rights of its own. | Give each AI agent an account. |

## Event logs

| Control | The ISM says | Gantry | Evidence to check | Limits and agency action |
| --- | --- | --- | --- | --- |
| ISM-1405 | A centralised event logging facility is implemented. | Supports | Events go to syslog (CEF), Microsoft Sentinel, Splunk, Elastic, and webhooks. | Connect one. |
| ISM-1984 | Event logs sent to a centralised event logging facility are encrypted in transit using Australian Signals Directorate (ASD)-approved cryptography. | Supports | Syslog over TLS, and HTTPS for the others. | Do not use UDP or TCP without TLS. |
| ISM-1650 | Privileged user account and security group management events are centrally logged. | Partly supports | Gantry logs account, role and second-factor changes. Single sign-on provisioning is recorded as a sign-in. | Enable audit forwarding for your [SIEM sinks](#audit-forwarding). |
| ISM-0585 | For each event logged, the date and time of the event, the relevant user or process, the relevant filename, the event description, and the information technology equipment involved are captured. | Partly supports | Time, account, action, object, result, and the address of the computer. Entries about the arrival, decision, and download of a transfer have the name of the file. Those about refused approvals have only the number of the transfer, and copies for a SIEM leave out names of files. | Behind a load balancer, set `GANTRY_TRUSTED_PROXIES`. |
| ISM-1959 | To the extent possible, event logs are captured and stored in a consistent and structured format. | Supports | JSON, with the same fields for every event. | Verify field preservation at the receiving log service. |
| ISM-1815 | Event logs are protected from unauthorised modification and deletion. | Partly supports | Each entry has the hash of the one before, so `gantry --verify-audit-log` finds what was changed or removed. It cannot stop somebody who has the server. | Protect the server, and send the log to another one. |
| ISM-1988 | Event logs are retained in a searchable manner for at least 12 months. | Supports | Gantry never deletes entries. | Keep enough space. |
| ISM-0988 | Accurate, consistent and synchronised time sources are used for event logging. | Agency's task | Gantry uses the clock of the server. | Set the clock from a trusted source. |

### Audit forwarding

Audit forwarding defaults to off. Set `GANTRY_SIEM_AUDIT_EVENTS=true` for sinks configured through the environment. For sinks added in the console or API, enable **Also send the audit log** (`audit_events`) on each sink. Defender indicator sinks do not take audit events.

## Encryption

| Control | The ISM says | Gantry | Evidence to check | Limits and agency action |
| --- | --- | --- | --- | --- |
| ISM-1080 | An AACA or high assurance cryptographic algorithm is used when encrypting data at rest. | Supports | `GANTRY_ENCRYPT_AT_REST` encrypts stored files and secrets with AES-256-GCM. The database around them, with names and markings of files, is not encrypted. | Turn it on, keep the key elsewhere, and encrypt the disk. |
| ISM-1139 | Only the latest version of TLS is used for TLS connections. | Partly supports | With `GANTRY_TLS_MIN_VERSION=1.3` for all that connects to Gantry. Without it, TLS 1.2 works too. Connections from Gantry to others use 1.3 if the other side has it, and 1.2 if not. | Set it, also in a proxy in front of Gantry. |
| ISM-1369 | AES-GCM is used for encryption of TLS connections. | Partly supports | Gantry offers and takes nothing else, in both directions. | Set it in a proxy in front of Gantry too. |
| ISM-1453 | Perfect Forward Secrecy (PFS) is used for TLS connections. | Partly supports | Record a negotiated ephemeral key exchange on each TLS endpoint. | Check proxies, relays and other TLS endpoints independently. |

## Backups

| Control | The ISM says | Gantry | Evidence to check | Limits and agency action |
| --- | --- | --- | --- | --- |
| ISM-1511 | Backups of data, applications and settings are performed and retained in accordance with business criticality and business continuity requirements. | Partly supports | `GANTRY_BACKUP_DIR` makes one of the database and all files every day, checks it, and keeps as many as you say. The two keys are not in it. `gantry --backup` makes one at any time. Gantry can go on working. | Set it, and copy the backups to another place. [Keep the keys](BACKUP_AND_DR.md) somewhere else. |
| ISM-1515 | Restoration of data, applications and settings from backups to a common point in time is tested as part of disaster recovery exercises. | Partly supports | `gantry --verify-backup` and `--restore` | Try it as a part of your exercises. |
| ISM-2151 | Backups are stored using a technically enforced immutability mechanism that prevents their modification or deletion for the duration of their retention period. | Agency's task | Request retention settings and the result of a test deletion against a disposable backup. | Store backups where nobody can change them. |

## Artificial intelligence

If AI agents work with Gantry, or models go through it.

| Control | The ISM says | Gantry | Evidence to check | Limits and agency action |
| --- | --- | --- | --- | --- |
| ISM-2072 | AI models are stored in a non-executable file format that does not allow arbitrary code execution. | Partly supports | Models that can run code are found, and [converted to safetensors](AI_MODELS.md). | Check supported model formats and require the converted output for storage. |
| ISM-2156 | Agentic AI applications are restricted to the minimum set of tools, functions and permissions required for their intended purpose. | Partly supports | Agents see only the tools that their API key allows. | Give keys only the rights that they need. |
| ISM-2158 | External content retrieved by agentic AI applications is treated as untrusted data throughout processing, is clearly delimited from system instructions, is subject to validation and sanitisation measures applied to other untrusted input, remains untrusted following such processing, and is prevented from modifying or overriding system instructions, security policies, access controls, tool permissions or human approval requirements. | Partly supports | [Text for an AI](AI_TEXT.md) leaves out hidden text, points out orders to an AI, and is marked as data. | Treat it as data in your agent as well. |
| ISM-2159 | All tool invocations, external requests and outputs generated by agentic AI applications are centrally logged with sufficient detail to support cyber security incident investigations. | Partly supports | Each use of a tool is in the audit log (`mcp.tool`), with what it was asked for. | Collect agent activity outside Gantry separately and confirm central forwarding. |

## Evidence for an assessment

- [What happens to each kind of prohibited content](ASSURANCE_MATRIX.md), for each way into Gantry. A test makes this table, and fails if it is out of date.
- [What is proved, and how](ASSURANCE.md)
- [What Gantry protects against, and what not](THREAT_MODEL.md)
- `./scripts/generate-assurance-bundle.sh --out-dir ./evidence` collects the results of proofs and tests, with hashes.
