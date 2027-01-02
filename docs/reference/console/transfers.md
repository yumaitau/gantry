# Transfers

> Route: `/transfers` (optional `?tab=<tab>` and `?id=<transfer ID>`) · Source: `frontend/src/pages/TransfersPage.tsx`, `frontend/src/components/{TransferPolicyDialog,ReviewContent,WatchedFolders,LogChecks}.tsx`, `crates/gantry-server/src/routes/{transfers,log_checks}.rs` · Access: any signed-in user; what they can do depends on their role

![Transfers page](../../assets/screenshots/09-transfers.png)

## Purpose and access

Send files from one system to another under a transfer policy, decide about files that are held, let people outside send or download files, and let Gantry watch folders. It is in the group **Clean & transfer**.

| Tab | Address | What it is for |
| --- | --- | --- |
| **Quarantine** | `/transfers` | Transfers, and decisions about those that are held. The number is how many wait for a decision. |
| **Send a file** | `?tab=send` | Send one file |
| **Policies** | `?tab=policies` | Which way files may go, and what is asked of them first |
| **External shares** | `?tab=shares` | Links for people without an account |
| **Watched folders** | `?tab=folders` | Folders and stores that Gantry takes files from by itself. Only administrators see it. |
| **Log checks** | `?tab=log` | The monthly look at what went through. Only auditors and administrators see it. **(due)** says that the last one is more than 31 days ago, and **(not finished)** that one goes on. |

`/transfers?id=<transfer ID>` opens the **Quarantine** tab with that transfer selected, however old it is. Two-factor authentication is on [Account](account.md#two-factor-authentication), and single sign-on is on [Users](users.md#single-sign-on).

| What | Who |
| --- | --- |
| Send a file | Everybody, if the marking of the file is within their clearance |
| See transfers | Approvers, auditors, and administrators see all within their clearance. Others see their own. |
| Approve, reject, or mark as remediated | Approvers and administrators, but never for a file that they submitted or sponsored |
| **Urgent override** | Administrators, if the policy allows it |
| Download a released file | Whoever submitted it, approvers, auditors, and administrators |
| Change transfer policies | Administrators. Others do not see the words, caveats, and passwords of a policy. |
| Create a share for sending files | Everybody. Those who are not administrators can have 50 active shares. |
| Create a share for downloading | Approvers and administrators |
| See and revoke shares | Administrators see and revoke all. Auditors see all. Others see and revoke their own. |
| Watched folders | Administrators |
| Log checks | Auditors and administrators, but nobody judges a transfer that they sent, sponsored, or decided about |

With an API key, administration also needs the `E` permission, and a share for downloading needs `R`.

## Quarantine

Transfers waiting for a decision come first, then the newest. Choose **All** or **Pending review** beside the search field. **Mail not delivered** appears when there is any. Open **Filter** for **Released**, **Rejected**, **Remediated** or **Expired**. Close **Filter** and the chosen status stays above the list. Use the × beside it to return to **All**. The initial view loads up to 500 pending transfers and 500 undelivered mails; if more exist, the count shows `500+` with a notice so older queues are never mistaken for complete. **Load older transfers** gets more. Search (1 or more characters) runs on the server within the active status filter across name, subject, submitter, sponsor, domain, ID, and hold reason codes or details, offers **Load more matches** if more than 500 matches exist, (if transfers left the list in the meantime, it starts again, so that none is left out), and reports that the search is incomplete with **Try again** (never `No transfer matches.`) if the server search fails.

Each entry says from where to where the file goes, its marking, who sent it, and, while it waits, why it is held and when it expires. Released ones have **Download**. A transfer whose release was taken back says **Taken back**, and one that its sender called off **Called off**. An approved mail says whether it was **Delivered**. The list loads again every 20 seconds.

Reviewers see transfers up to their clearance. If there are higher ones, the page does not say so. Administrators read on **Overview** if nobody is cleared for one.

A click shows the transfer on the right, or below on a narrow screen: the submitter, direction, domains, marking, policy, profile, ID, SHA-256, purpose, how long it is kept, who signed the file before it came ([Signed files](../../SIGNED_FILES.md)), and **Why it is held**.

| Why it is held | Code in the API |
| --- | --- |
| Goes to a lower marking | `high_to_low_release` |
| May be malicious | `threat_score_exceeded` |
| Has sensitive data | `dlp_violation` |
| Could not be cleaned | `cdr_disallowed` |
| Locked with a password | `encrypted_archive` |
| Unknown kind of file | `unsupported_file_type` |
| Not what its name says | `type_mismatch` |
| Has a known vulnerability | `cve_gate_blocked` |
| Not allowed by the policy | `directional_blocked` |
| Needs approval | `manual_hold` |
| The marking does not fit | `marking_mismatch` |
| The Purview label does not fit | `mip_label_mismatch` |
| Protected by rights management | `rms_protected` |
| Has a word on the list | `dirty_word_match` |
| Has a caveat that is not allowed | `caveat_blocked` |
| A kind of file that is not allowed | `kind_not_allowed` |
| The signature does not match the file | `signature_broken` |
| No signature that the policy trusts | `signature_missing` |
| Does not match its checksum | `checksum_mismatch` |
| Could not be looked into, because that took too much time or memory | `not_checked` |
| Data does not fit its schema | `structured_data_invalid` |

Only administrators see which word of the policy a file matched.

### Decide about a transfer

1. Select a transfer that is **Pending review**. If you sent it, it says "You sent this file, so somebody else has to approve it.", and there are no buttons. If you are not a reviewer, it says "Only an approver or an administrator can decide."
2. Read what leaves if you approve. It is the cleaned copy, with its new name if that changes, or the file as it was sent.
3. Click **Look at the content** and read to the end. Some policies ask for this before you approve. Next to the button it then says "You read it to the end."
4. Read who can release it: a reviewer, only an administrator, or nobody. You can still reject it. The sender reads the same, with what they can do.
5. Enter a **Reason for your decision**. It is required.
6. Make your decision:
   - **Approve and release**. If the policy needs more people, this records your approval, and the file is released when all have approved. The panel says who has.
   - **Mark remediated**, if it was solved in another way. The file is not released.
   - **Reject**. The file is not released.

**After a rejection,** the copy that is held stays for 7 days (`GANTRY_REJECTED_DAYS`), and is deleted then. Until then, a reviewer who did not send the file has **Put back for review**, with a reason. The transfer waits again and needs all approvals again. **Decided before** has the old decisions, and whoever had decided gets a mail. What Gantry itself refused cannot be put back.

**Call it off** is for whoever sent a file that still waits.

**Take back the release** is on a released transfer, for reviewers, administrators, and whoever sent it. It asks why. Nobody can get the file through this transfer after that, and its links end. Other transfers of the same file that were released stay released. Links that somebody made with the SHA-256 of the file after it was sent end too. The page lists where it had gone before: people, links, drives, connectors, and diodes. Reviewers and auditors see that list later too. Whoever only sent it reads in how many ways it had gone out. Copies that are out already stay where they are. Links that others had made for the same file before stay too, and the page says how many. The transfer is **Taken back** then, and keeps the approval and its reason. It is not there for a mail that the mail server has taken already.

Gantry asks before it records a decision. If it refuses one, the reason stays above the buttons. A decided transfer shows who decided, when, why, and whether they had read the content to the end.

**Look at the content** shows the text of the file as it would leave, with its pictures. Markings, sensitive data, and words that the policy names are highlighted, and a click on one in the list goes to the next place. It also lists security labels, hidden text, text that tells an AI what to do, and what could not be shown. Each look is in the audit log.

If nobody can approve a transfer, the approval button is disabled and there is no override. Reject it and ask the sender for a fresh submission after checking the reasons.

![Example with test data showing approval disabled and Reject available](../../assets/screenshots/09-transfers-resubmit.png)

**Urgent override** is for administrators. It releases the file even if checks failed, if the policy allows that. It never lets a file go down under a policy that forbids it, and never releases a file that rights management protects. The audit log is flagged for a security officer.

### When an approval is refused

| Message | Why |
| --- | --- |
| `Separation of duties violation: …` | You submitted or sponsored it. Administrators are no exception. |
| `Directional policy '<name>' no longer exists; transfer cannot be approved` | The policy was deleted |
| `Policy '<name>' prohibits high-to-low release; …` | The policy does not let files go down. No override helps. |
| `… this mail was sent from your own address` | Somebody else has to decide about it |
| `RMS-encrypted files cannot be inspected by the gateway …` | Remove the protection and send the file again |
| `The policy does not allow this to go. …`, `Something was found that cleaning does not take away. …` | Only an administrator can release it, with **Urgent override** |
| `Reviewer '<name>' has already approved transfer '<id>'; …` | Somebody else has to approve too |
| `Reviewing transfers needs multi-factor authentication (GANTRY_REQUIRE_MFA)…` | Sign in with a second factor. See [Account](account.md#two-factor-authentication). |
| `This transfer has expired. …` | Send the file again |
| `<name> has released this transfer already. …` | A colleague was faster |

A download can be refused later for similar reasons: the transfer expired, its release was taken back, or its policy was deleted or no longer allows it.

**The record is compared with the audit log each time that a file is handed out,** by a download, a link, a connector, a drive, or a mail. If the record says something that the audit log does not, such as another file or another approval, nothing leaves, and the administrators get a mail. See [Log checks](../../LOG_CHECKS.md).

## Held mail

For approvers and administrators, if the [mail gateway](../../EMAIL.md) runs. A held mail is a transfer like others, with a few differences.

- **In the list,** its subject stands below the name. The name is that of the part that was the problem: an attachment, `body.txt` or `body.html` for the text, or `message.eml` for the whole mail. The search field also finds the subject, and the addresses of the sender and the recipients.
- **Part of a mail** says who sent it, to whom it goes, and the subject. If the mail itself names another sender than the one that it came from, both are shown. That is common for newsletters, and also a sign of a false mail.
- **If you approve it,** Gantry checks the whole mail again and sends it to all recipients. The approval covers only the problems that are listed.
- **You cannot decide about a mail that came from your own address.** Gantry compares it with the email address of your account, so give every approver one. Approvers cannot change it themselves; an administrator does that under [Users](users.md).
- **You have 30 days.** Then it expires, and has to be sent again.

**Delivered** means the mail server accepted the message. Check **Sensitive data** and **Package check** for inspection gaps, including attachments first checked after approval. The partner report carries the same notes. Ask for resolved package versions or a fresh copy if a check could not finish.

| What it says after the approval | Meaning | What to do |
| --- | --- | --- |
| **The mail is being sent.** | It takes a few seconds | Wait |
| **The mail was delivered** | Your mail server took it. If it refused some of the recipients, their addresses are named. | Tell the sender, who has heard that it was refused |
| **The mail was not delivered yet. Another part of it has to be decided too** | Something else was found | Click the link, and decide about that |
| **The mail was not delivered yet.** …**Gantry tries again after 2, 4, 8 minutes and so on** | Your mail server or the antivirus does not answer | Tell an administrator. When it works again, click **Send now**, or wait |
| **The mail was not delivered, and Gantry does not try again.** | The mail server refused it, or the rules do not allow it any more | Correct what the mail server says and click **Send now**, or ask the sender for another way, such as a [share](#external-shares) |

[Guide 13](../../guides/13-email-and-web-gateways.md#deal-with-a-held-mail) goes through it step by step.

## Send a file

1. Choose **Upload file** or **Paste text**.
2. Choose the **Transfer policy**. `external-exchange` is chosen at first. **From** and **To** come from it, and can be changed. They are names for the record. With `external-exchange`, **To** is empty: enter who gets the file. What decides the direction is the markings.
3. Choose the **Gatekeeper profile** that checks the file.
4. Set **Marking of the file**, which nobody else knows and is empty at first, and **Marking where it goes**.
5. Say **Why the file is needed**. It is required.
6. Tick **Urgent** if somebody should look at it soon. The file is then always held for a reviewer.
7. Click **Send file**. Large files take a while. You can leave the page meanwhile: files that are still being checked are next to the form when you come back, and under **Quarantine** once they are done.

**More options** has:

| Field | What it does |
| --- | --- |
| **Password of the file** | Opens a locked ZIP, 7z, or PDF file. At most 256 bytes. Gantry also tries the passwords of the policy, at most 8 in all. |
| **SHA-256 checksum from the sender** | Gantry refuses the file if it has another one, so that nobody sends a damaged or changed file. See [Checksums](../../SIGNED_FILES.md#checksums). |
| **Idempotency key** | For programs that may send the same file twice. The same key with the same file gives the first decision again for 24 hours. **UUID** makes one. The same key with something else is refused with `409`. |
| **Callback URL** | Gets a message when the status changes. It has to be `https://`, and its host has to be in `GANTRY_CALLBACK_ALLOWED_HOSTS`. For a file that goes down, the message comes after the final decision. |

The outcome is next to the form.

| Outcome | Meaning |
| --- | --- |
| **Released** | It passed, and nobody has got it yet. **Download cleaned file** has the result if the file was changed. For a partner, a reviewer makes a link with **Share with a partner**. |
| **Held for review** | Somebody has to decide. **Open transfer** shows it in **Quarantine**. If it is urgent, give a reviewer the ID that is shown. |
| **Blocked** | It was refused, and is stored as rejected |

If Gantry knows the same file with a higher marking, it keeps that one and says so. If a password was taken off, it says that the copy opens without one. If the page is closed while the file is sent, the browser asks first.

Below it are the threat score, how much sensitive data was found, whether the file was cleaned, and what each of the **Checks** said.

A file is held if the policy does not allow the direction or asks for approval, if a check of the Gatekeeper fails, if not all of it could be scanned or opened, if its markings, labels, words, or caveats do not fit, or if it is urgent.

Transfers that are sent here have no expiry date. The API can set one with `retention_days`.

## Policies

| Column | Content |
| --- | --- |
| **Name** | Hover for the description |
| **Domains** | From where to where |
| **May go to** | A higher, the same, or a lower classification, and the highest that is allowed |
| **Before release** | What is asked of a file. **Weak** says what the policy leaves out. |

Three policies come with Gantry:

| Policy | What it is for |
| --- | --- |
| `one-way-low-to-high` | Files go up from PROTECTED to SECRET once they are cleaned, and nothing comes back down. It cannot be opened for the other direction. |
| `bidirectional-controlled` | Files go both ways once they are cleaned and checked for sensitive data. Somebody has to approve what goes down. |
| `external-exchange` | Files to and from partners are cleaned and checked for sensitive data. Somebody has to approve what goes to a lower marking. |

Administrators have **New policy**, **Edit**, and **Reset** (policies that came with Gantry) or **Delete** (others). Both ask first. If a policy is deleted, transfers under it that wait can no longer be approved, and released ones can no longer be downloaded.

A new policy starts as a copy of another one (**Start with the settings of**). Its name cannot be changed later.

| Part of the form | Settings, with the field of the API |
| --- | --- |
| **From**, **To** | Suggested when somebody sends a file (`source_domain`, `target_domain`). They limit nothing. |
| **Which way files may go** | Higher, lower, or the same classification (`allow_low_to_high`, `allow_high_to_low`, `allow_lateral`), and the **Highest classification of the destination** (`max_target_classification`) |
| **Approval** | Whether files that go down or up need it, how many people have to approve (`required_approvals`, 1 to 10), whether they have to look at the content first (`require_look_before_approval`), and whether administrators may release files against the policy (`allow_urgent_override`) |
| **What has to be true of a file** | It was cleaned (`require_cdr_before_release`), it has no sensitive data (`require_dlp_clean`), and it is not marked too high (`enforce_content_marking_match`) |
| **Kinds of files** | **Only some kinds may go through** (`allowed_kinds`). See [Kinds of files](#kinds-of-files). |
| **Signatures** | **Certificates that this policy trusts** (`trusted_signers`), and **Only files with a trusted signature may go through** (`require_signature`). See [Signed files](../../SIGNED_FILES.md). |
| **What holds a file for review** | **Words and phrases** (`dirty_words`), **Caveats** (`blocked_caveats`), and what happens with **Files that Purview encrypted** (`rms_encrypted_policy`) |
| **Security labels** | Which marking a label of Microsoft Purview or STANAG 4774 stands for (`mip_label_map`). See [Security labels](../../SECURITY_LABELS.md). |
| **Locked files** | Passwords to try (`decryption_passwords`), at most 32 |

#### Kinds of files

Without a choice, every kind that Gantry can clean goes through. With one, a file has to be of an allowed kind, and so does every file in it: in an archive, in an archive in that one, as an attachment of a mail or a PDF, or embedded in an Office document.

| Kind | Name in the API | What it has |
| --- | --- | --- |
| PDF | `pdf` | |
| Documents | `documents` | Word, RTF, OpenDocument, EPUB |
| Spreadsheets | `spreadsheets` | Excel, OpenDocument, CSV |
| Presentations | `presentations` | PowerPoint, OpenDocument |
| Plain text | `text` | Also Markdown |
| Pictures | `pictures` | |
| Video and sound | `recordings` | |
| Mail, calendars, and contacts | `email` | |
| Web pages | `web_pages` | The text of a mail is none. |
| Data | `data` | XML, JSON, databases |
| Maps | `maps` | Shapefiles, GeoPackage, KML, GPX, GeoJSON |
| Drawings and CAD models | `drawings` | DXF, IFC, STEP, Visio |
| AI models | `ai_models` | |
| Archives | `archives` | Needed for every ZIP, 7z, or TAR file. What is in it has to be allowed as well. |
| Programs and scripts | `programs` | |
| Everything else | `other` | Files that Gantry does not know |

- The content says what kind a file is. A script that is called `notes.txt` is a script.
- A file of another kind is held, also if cleaning would take it out of an archive. Only an administrator can release it, as an exception, and only if the policy allows that.
- If Gantry cannot list everything in a file, such as in a RAR archive, the file is held.
- Transfers, shares, drives, connectors, diode bundles, the mail gateway, and ICAP uploads with a policy all follow the list.

Directions, the highest classification, and more approvals also count for transfers that are waiting. Words, caveats, labels, and passwords count only for new ones. If a change makes the policy weaker, Gantry lists what is lost and asks first.

## External shares

### Let somebody send or download files

1. Say **Who it is for**, and give the share a **Title (optional)** that they see.
2. Under **They can**, choose `send files`, `download a file`, or `do both`. Under **Marking of the file**, choose how the file is marked, or how highly marked the files may be that they send. People see the marking behind the link: the one that the file was released under, if it was released as something else. The list has both. For a download, enter the **SHA-256 of the file**, which has to be in Gantry. **Name that they see (optional)** is the name of the file for them. It cannot change what kind of file it is, and Gantry checks it for markings, words that the policy blocks, and sensitive data.
3. Choose the **Gatekeeper profile** that checks what they send.
4. Set **Hours until it expires** (24 at first, at most 8,760) and **How many files they can send**, or for a download **How often it can be used** (1 at first). If a download breaks off, the same browser can try again up to three times without a new use.
5. A **Passphrase (optional)** is a good idea. Send it another way than the link. After 10 wrong ones, the link ends, and whoever made it gets a mail.
6. Set **Days to keep files** and **Why they are kept**.
7. Click **Create share**, and then **Copy link**. Gantry does not keep the link, and cannot show it again.

What people send is a transfer under the `external-exchange` policy, with whoever created the share as its sponsor. So they cannot approve it themselves. They get a mail when a file has come, if [notifications](../CONFIGURATION.md#gantry_notify_smtp_addr-and-gantry_notify_smtp_from) are set up.

**A file goes through the same checks as a transfer before it can be shared:** malware, cleaning, sensitive data, and markings in its text. People get the cleaned copy if there is one. If something is found, Gantry refuses to share the file and says why. Then send it as a transfer with the policy `external-exchange`. Once a reviewer has released it, somebody other than the sender and the sponsor can share it. Approvals of moves inside of the organisation do not count. Links from before 29 December 2026 follow the same rules when somebody uses them for the first time, and end if the file must not go out; the audit log has `share.check` then. If that check cannot be completed, partners are asked to try again in a few minutes, and the audit log says what the problem is. If the file, the original of a cleaned copy, or a file inside of it becomes known as malicious later, by the badlist or by a scan, nobody can download it any more, and [Look back](look-back.md) says who got it.

**A file with a higher marking** than the lowest one can only be shared after a transfer to a lower marking or to outside, which somebody else than its sender approved:

1. Send it under **Send a file**, with its marking, and the marking of the partner as the target.
2. A reviewer approves it.
3. A reviewer or an administrator who did not send it opens the transfer under **Quarantine**, and clicks **Share with a partner**. The form is filled in with the file, its name, and its marking.
4. Say who it is for, and click **Create share**.

The share ends with the release at the latest, and at once if the release is taken back. Each download looks at the policy and at the release again. If Gantry refuses to make the share, the reason stays in the form and says what is missing:

| Message | What to do |
| --- | --- |
| `The file is marked '…', and the share only '…'. …` | Choose the marking of the file, or a higher one |
| `… Send it under Send a file, …` | There is no transfer yet. Do the steps above. |
| `… The transfer still waits for a reviewer. …` | Wait for the decision |
| `… The release has ended. …` | Send the file again |
| `… It was released by the policy, and no person has approved it. …` | Use a policy that asks for an approval, such as `external-exchange` |
| `… It was released to a marking that must not leave the organisation` | Such a file cannot be shared |
| `A reviewer has released it, but whoever sent the transfer or sponsored it cannot share the file. …` | Ask another approver |

**The name of the file.** If you give none, people see the name that a reviewer released. Without a release, it is the name from the newest transfer or submission of this file that has the lowest marking. If there is none, it is the SHA-256 with the ending `.bin`. The list shows the name.

[External share recipient page](public-share.md) describes what the other side sees.

### The list

**All**, **Active**, and **Ended** narrow it. An entry says if the share has ended, with when and why, or is expired, used up, or [stopped with the partner](#stopped-partners), what people can do with it, how often it was used and when last, when it expires, who made it, which marking the partner sees, and which files they sent. **Revoke** stops the link at once and for good. It is there for whoever made the link, and for administrators. Links stay in the list for as long as Gantry remembers what went out (`GANTRY_LOOK_BACK_DAYS`, a year), and at least 30 days.

### Files they sent

Each file that came through the link is a transfer, even if the policy released it immediately. A click on its name opens it. Whoever made the link can see and download it, and cannot approve it.

### Stopped partners

For approvers and administrators; auditors see the list. **Stop a partner** stops everything to and from one partner at once, and deletes nothing.

| Field | What it means |
| --- | --- |
| **Partner** | What people call them, up to 128 letters. Colleagues whose transfer is refused read it. |
| **Words in their name** | With commas between them, 2 to 128 letters each. Capital letters do not matter. A word of two letters, such as `BP`, has to stand alone. Until you change this field, it is the whole name of the partner. A link is stopped if **Who it is for** or its title has one of them, a transfer if **From** or **To** has, a watched folder if its name, its ID, or **From** or **To** of its transfer policy has, and a visitor at a station if their organisation has. Text with an `@` is never compared with the words. |
| **Their mail domains** | With commas between them. They count for the sender and the recipients of a mail, for the address that people see as its sender, and for domains under them. At most 20 words and domains together. |
| **Why** | Up to 2,000 letters. Reviewers and the audit log have it. The partner does not. |

Before you save, the form says what is stopped now, how many transfers of the last 30 days had one of the names, and for which other names there are links that go on. Links that are marked above your clearance are only counted. Administrators read the names of the folders too.

**Let them back in** is for administrators, asks why, and offers to end the links from before for good. With [two administrators](changes.md), another one has to approve that. A stop itself never waits for a second person, and needs no second factor, so that nobody loses time. If another stop still counts for the same partner, the page and the mail say so.

The audit log has `partner.stop`, `partner.stop.end`, and `partner.turned_away` for what was refused. Somebody who tries a link that does not work, for whatever reason, is there as `share.refused`. Both are noted at most once in ten minutes for the same thing. [Guide 06](../../guides/06-partners-and-shares.md#a-partners-mailbox-was-taken-over) goes through it step by step.

A backup that is older than a stop does not have it. After a restore, look whether a partner was stopped in the meantime, and stop them again.

## Watched folders

For administrators. Gantry takes files from these folders by itself, checks them like any other transfer, and delivers what may leave. The table shows how many files each has handled and held, when it last ran, and what went wrong.

### Add a folder

1. Click **Add folder** and give it a **Name**. The ID is made from the name, and stays when the name changes.
2. Set **Folder to watch**, **Released files go to**, and **Held files go to**. They are below `<data-dir>/transfers/`, and none may be inside another or have `..` in it.
3. Choose the **Transfer policy**, the **Gatekeeper profile**, the **Marking of the files**, and the **Marking where they go**.
4. Set **Seconds between checks** (30 at first, at least 5; folders are looked at every 10 seconds at most).
5. If something else empties the folder, untick **Delete files from the folder once Gantry has them**.
6. Click **Save**.

**Run now** takes up to 32 files at once, and says what became of each. The pencil opens the settings. Untick **Watch this folder** to pause it. The bin asks first (**Stop watching**): the settings are deleted, and files that are already in Gantry stay.

Held files are in **Quarantine** too, with the submitter `connector:<id>`. Whoever last saved the folder, or ran it by hand, cannot approve them.

SFTP and SMB servers, S3, Azure Blob, and SharePoint are set up through the [API](../API_REFERENCE.md). They are in the same table, and keep their connection settings when you edit them here.

## API

| Method | Path | Used by |
| --- | --- | --- |
| GET | `/api/v4/transfer/quarantine`, `/{id}` | The list, and a transfer from a link |
| GET | `/api/v4/transfer/quarantine/{id}/content` | **Look at the content** |
| POST | `/api/v4/transfer/quarantine/{id}/review` | The decisions, **Take back**, **Put back for review**, **Call it off**, and **Send now** |
| GET | `/api/v4/transfer/waiting` | The number in the menu, and **Overview** |
| GET | `/api/v4/transfer/report` | **Report** |
| GET | `/api/v4/transfer/quarantine/{id}/download` | **Download** |
| POST | `/api/v4/transfer/submit` | **Send file** |
| GET | `/api/v4/transfer/checks`, `/{id}` | Files that are still being checked |
| GET, PUT, DELETE | `/api/v4/transfer/policy`, `/{name}` | Policies |
| GET, POST, DELETE | `/api/v4/shares`, `/{id}` | External shares |
| GET, POST | `/api/v4/partners/stops`, `/preview`, `/{id}/end` | **Stopped partners** |
| GET, PUT, DELETE | `/api/v4/transfer/connectors`, `/{id}` | Watched folders |
| POST | `/api/v4/transfer/connectors/{id}/run` | **Run now** |

## Report

The file details and the partner report keep [inspection limits](gatekeeper.md#read-the-checks-before-relying-on-a-result) even when the policy allowed the transfer. In the signed JSON and CSV, read `sensitive_data` and `package_check` for exceptions. The CSV adds `package_check` at the end. **Not recorded** means the share has no linked transfer and no check results in the report. A blank field can mean a pass or an older record with no details. Check the transfer before relying on the result.

For auditors and administrators. **Partner** and the two dates give all files that went out to somebody in that time: when, by whom, the markings, who decided and why, the links, and when the partner downloaded them. **Partner** takes several names with semicolons between them. Names that files also went to in these days, and that are not in the report, stand above the table: click one to look for it as well. **Spreadsheet (CSV)** and **Signed report** save it, and **Public key** saves the key to check the signature with. [Guide 12](../../guides/12-monthly-log-check-and-audit.md#show-what-went-to-a-partner) goes through it.

Not in the console: receipts, the status of one transfer, and the monthly report (`/api/v4/transfer/quarantine/{id}/receipt`, `/api/v4/transfer/status/{id}`, `/api/v4/transfer/report/monthly`). The [API reference](../API_REFERENCE.md) has all fields and messages.

## Log checks

**Start the check** compares every transfer since the last check with the audit log, and then shows the transfers that somebody has to look at: **Stand out** has those where something does not fit, an administrator made an exception, or a rejected file was put back for review, and **Picked by chance** has one in ten of the others, at least 10 and at most 100. Before the start, somebody can choose to look at all of them.

Each transfer has **As it should be** and **Not right**. The second one asks what is not right, and so does the first one if something does not fit. **Change** takes a judgement back. **Finish the check** shows up when all are looked at.

**Earlier checks** has those that are finished, with what was wrong, and **Signed report** for each. See [Checking the log of transfers](../../LOG_CHECKS.md).
