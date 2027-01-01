# What was tested for versions 0.1.0 to 0.1.5

## Console layout under review

On 1 January 2027 we used a local Gantry server and Chromium to compare the console at 1440, 1024 and 390 px, check reflow at 360 and 720 px (equivalent to 200% zoom on a 1440 px window), and check light and dark contrast. [Browser tests](../frontend/e2e/finding_things.spec.ts) cover filter layout, keyboard focus, selection, export scope, failed requests and the visibility of denied and failed audit outcomes at 390 and 1024 px. The pictures use synthetic data, with simulated responses for refusal, unfinished checks, a scanner outage, undelivered mail and an unscanned file. These are display checks. They do not establish how well a scanner detects threats.

## 0.1.5

On 1 January 2027 we checked [commit `2eb3299`](https://github.com/yumaitau/gantry/commit/2eb32994f87dca66a9f0dec426a34c27ddad3246) and the [published 0.1.5 files](https://github.com/yumaitau/gantry/releases/tag/v0.1.5). The installation tests used synthetic accounts and files in an isolated ARM64 Linux environment.

| What we checked | What we saw |
| :--- | :--- |
| [Main CI](https://github.com/yumaitau/gantry/actions/runs/53112443180) and local checks | All six jobs passed in both runs. Locally, 1,386 Rust tests passed and two were ignored. All 130 Chromium tests passed in a separate run. |
| [Release workflow](https://github.com/yumaitau/gantry/actions/runs/53116993287) | The AMD64 and ARM64 builds passed the startup, sandbox and image scan checks. |
| [Published files](RELEASES.md#check-what-you-downloaded) | Cosign verified the image and checksum signatures. The signed image digest matched the release notes. All five downloads listed in the checksum file matched, and GitHub attested that the release workflow built them from the tagged commit. The component list included Rust packages. |
| Offline bundles | All 107 checksums in each bundle matched. Both program archives matched the separate downloads. Both Helm charts passed lint. The bundled image configurations matched the registry for each architecture. We loaded the ARM64 image and compared its layers with the registry image. They matched. |
| [Linux service](../packaging/test/systemd.sh) | We installed the ARM64 archive on AlmaLinux 10 with networking disabled. The service recovered from an interrupted update. When a replacement failed to start, the installer reported the failure and kept the previous working program as `gantry.previous`. |

### Upgrade and rollback

All 103 [end-to-end checks](../packaging/test/end-to-end.py) passed using the published images. We populated 0.1.4, stopped it and copied its data. We ran 0.1.5 on the original data, then ran 0.1.4 on the saved copy.

After both the upgrade and the rollback, all four users could sign in, the released PDF matched byte for byte and the held file still awaited review. The analysis record was present and the audit log verified. We started 0.1.5 again and approved the held file. The remaining checks covered permissions, mail delivery, mail and antivirus outages, process interruption, backup and restore, and a full disk.

The rollback used a backup taken before the upgrade. We did not test running 0.1.4 on data written by 0.1.5, repeat the published installation tests locally on AMD64 or use production services.

## 0.1.4

On 31 December 2026 and 1 January 2027 the project tested the changes for 0.1.4. The checks below used synthetic files, accounts and local services. Separate AI reviewers checked the changes. These are the project's own tests.

| What we checked | What we saw |
| :--- | :--- |
| [Release decisions](../crates/gantry-server/tests/assurance_matrix.rs) | A test covers 11 routes and 14 outcomes, including incomplete checks, a separate cleaned copy and rules changing while a file waits. It checks the result where the rule applies. [A second test](../crates/gantry-server/tests/ways_out.rs) checks the list of calls in the server source. It cannot tell whether a caller uses the answer correctly. |
| [Held files](../crates/gantry-server/tests/real_users.rs) and [older records](../crates/gantry-server/tests/older_records.rs) | The approved file contained the names and omitted the test numbers. Review refused records with a missing copy or a decrypted original in its place. Download also refused a released file with no separate copy. |
| Review of the release checks | Reviewers found cases involving mail policy, incomplete scans, the safelist, antivirus exceptions and rules that changed during a scan. The corrections include tests for the original and the copy. |
| Review of the guides and the held-file changes | Reviewers compared the deployment and assurance claims with the code, checked decisions on older records and checked the restore advice. The guides now specify which checks need settings and which access to review after restoring a backup. |
| Console on `62ff660` | All 111 browser tests passed. The storage test used a local fixture. No cloud account was used. |
| Installation on `62ff660` | The local CI run passed, including an upgrade from the published 0.1.3 image with ClamAV and a mail server, rollback and another upgrade. |

### Following the upgrade guide

We started the published 0.1.3 image without an antivirus and made four synthetic transfers. Two were waiting. One had been released by a person and one by the policy. We started the 0.1.4 build with the same data and followed the [record checks](admin/upgrade-to-0.1.4.md#check-past-releases) through the API.

- The CSV contained four transfers. The paged quarantine list and the individual records identified the same one released file marked as blacked out without a separate copy. Download returned `403`. Taking back the release succeeded. The other released file still downloaded and matched the original.
- The ordinary approver could not release a waiting file without an antivirus. A new file waited too. After an administrator accepted working without one, the approver could release the second waiting file and a new submission went through. We restarted 0.1.3 on the same data and sent another file successfully.
- A separate [timing run](admin/deployment-guide.md#how-big-the-server-has-to-be) measured six file types and a batch of 60 mixed files. It did not measure antivirus latency.

## 0.1.3

From 29 to 31 December 2026, by the makers of Gantry. This table is for 0.1.3, with the commit of the release. The release workflow only makes a release if CI passed for that commit, which is what has a star. The rest are steps that we did by hand. Rows that say so were tested with older commits. Nobody outside has tested it.

The proofs and the tests of the console ran on a Mac, and everything else in a virtual machine with Docker (Ubuntu 24.04, ARM) that was made for this. Later tests used the same machine. GitHub repeats the rows with a star on Intel/AMD for pushes to `main` (a newer push ends the run of an older one), and for the commit of the release.

| What | How | Result |
| :--- | :--- | :--- |
| Code * | Lint, and all tests of the server | Passed |
| Proofs * | The [verified parts](ASSURANCE.md), and the account of what they rely on | Passed |
| Console | 103 tests in a browser | 102 passed. One is skipped, because it needs a store in the cloud |
| Sandbox * | Five attempts to break out, in the kernel of Linux. GitHub repeats four of them, not the one that reads pictures | Each was stopped or refused |
| Install with Docker Compose * | [`compose.sh`](../packaging/test/compose.sh), by the [administrator guide](ADMIN_GUIDE.md#option-a-docker-compose-recommended), and the [example with keys as files](reference/CONFIGURATION.md#23-example-minimal-production-configuration) by hand | Passed. The example was wrong, and is corrected |
| Install as a Linux service * | [`systemd.sh`](../packaging/test/systemd.sh) on AlmaLinux 10, Debian 12, and Ubuntu 24.04, without a network. With updates that fail half-way | Passed: AlmaLinux with 0.1.3, all three with `9dcc95f`. GitHub tries AlmaLinux only |
| Install on Kubernetes * | [`kubernetes.sh`](../packaging/test/kubernetes.sh) in a cluster made with kind, with the strictest standard for pods: a wrong setting, a rollback, TLS, ingress, backup, and restore | Passed |
| Without internet * | The [archive](LINUX_AND_OFFLINE.md#without-a-network) made, unpacked, compared with its checksums, and its image loaded | Passed |
| Everything together * | [`end-to-end.py`](../packaging/test/end-to-end.py), with ClamAV and a mail server | 103 of 103 checks passed |

`end-to-end.py` does this:

- **Upgrade from the version before with data,** back to it, and again. For 0.1.3 that was `0.1.2`, for 0.1.2 it was `0.1.1`, for 0.1.1 it was `0.1.0`, and for 0.1.0 it was `0.1.0-rc.2`. Accounts, files, held transfers, results, and the audit log are there each time.
- **Samples:** all of the [acceptance test](ACCEPTANCE_TEST.md), as transfers and as mails. It also makes sure that the test notices a rule that is too weak.
- **Roles:** who may see, approve, and change what. Nobody approves their own file.
- **Mail:** held, approved, and delivered once. Rejected mail goes to nobody.
- **Outages:** with the mail server away, senders are told to try again, and approved mail is delivered later by itself. With the antivirus away, no file gets out.
- **The program is killed** while files arrive: every file that it had confirmed is there.
- **Backup and restore,** and that it does not start with another master key.
- **A full disk:** no new files are taken, people can still sign in, the audit log goes on, and everything works again when there is room.
- **Logs and metrics:** no passwords, sessions, or keys in the log, and no errors.

By hand, with `9dcc95f`: **the power was cut** by ending the virtual machine while files arrived. All 274 files that Gantry had confirmed were there afterwards, and the audit log was whole.

## Scans

| Scan | Result |
| :--- | :--- |
| `cargo audit`, `cargo deny`, `npm audit` | No known vulnerability. Two Rust libraries are not maintained any more, which is [explained](SECURITY_ASSURANCE.md#how-it-is-made) |
| Trivy, for the image | Nothing for which there is a fix. Debian lists 25 weaknesses in the C library and the library of the compiler that it has not corrected yet. One counts as high (CVE-2026-146838, conversion of character sets), and Gantry does not use that part. Look at them again when you install, because this changes |
| Gitleaks, for the whole history | Nothing. Seven values in tests that look like secrets are listed in [`.gitleaksignore`](../.gitleaksignore) |

## What these tests, and the reviews before them, found

All of it is corrected in 0.1.0:

- Gantry said that it was ready with a full disk, and lost files that were sent for analysis then.
- The last confirmed files and entries of the audit log could be missing after a power cut.
- A held mail that was approved shortly before it expired could get lost, and an approval could cover more than the reviewer had seen.
- Passwords from the guides worked. One guide had steps with which Gantry did not start, and another the wrong order for a backup.

## Used like its users, and against them

On the evening of 29 December, version `0.1.0-rc.3` ran with ClamAV and a mail server, with made-up data and harmless samples. The attempts against it, and the guide for partners, were then repeated with a corrected version, `ba13deb`.

**As its users:** a mail administrator with one setting wrong in eight ways, a reviewer with 50 held files and mails, a sender whose urgent file is held, a security officer who has to show what happened, and somebody who follows the [guide for partners](guides/06-partners-and-shares.md) step by step.

| What went wrong for them | Now |
| :--- | :--- |
| A mail that was turned away left no trace | Counted, with the last problem on **Status**, and each one in the log |
| A setting with a letter missing was ignored, and one of them made Gantry a relay for everybody | A warning names the setting that was meant. A gateway that other computers can reach does not start without its domains |
| Held mails were all called `body.txt` | They show their subject, and can be searched by it |
| An approver found out by an error that only an administrator can release a file | Said before |
| The audit log could only be exported over the API | A button |
| A download link to a text file could not be made, and other files reached the partner with a number as their name | They get the name that the file was sent under, or one that you choose |

**Against them:**

| Tried | Held | Corrected |
| :--- | :--- | :--- |
| Mail that programs understand differently: doubled and broken headers, boundaries, encodings, hidden text before and after the parts, files that are two types at once | 20 of 22 | Pieces of a split mail. Files written out as text (uuencode, yEnc, BinHex) |
| Sensitive data next to the text | Markings in subjects and names | Numbers in subjects, names, and headers, in mails and in files |
| Archives: 400 MB in a small ZIP, 60 deep, two lists of names that differ, 3,000 parts, 120 levels of a mail | All | |
| An insider: approve their own file, also by a name in other letters, swap a file after approval, approve twice, see files of others | All | A held mail from their own address |
| Keys that may only read: approve, make accounts and keys, change rules, upload | All | |
| Names and texts against the browser, the spreadsheet, and the log | Nothing ran, and each entry is one row | Names that read backwards |

Five reviews of these corrections found 63 more gaps and mistakes in them and around them, in the code, the documents, and the scripts. Examples: a number behind the 200th letter of a subject was not found, a mail with the line `begin 2027 with a new roster` was held as a file, and digits of other scripts could end the search for sensitive data. They are corrected too.

## The second round, after 0.1.0

On 30 December, version `0.1.0` ran again with a mail server and a stand-in for ClamAV, with made-up data. What went wrong is corrected in `0.1.1`, and was tried again with that, with commit `57bcb92`.

**As its users:** an administrator in the fourth month, a partner with a link, and two reviewers with their team lead.

| What went wrong for them | Now |
| :--- | :--- |
| After a restore, approved mails that still waited in the backup were sent again, also in a test restore | They wait for a new decision |
| Definitions from six weeks ago and a certificate with two days left were nowhere mentioned | On **Status**, by mail, in the log, and in the metrics |
| A renewed certificate was not used before a restart | Used within a minute |
| A release that was a mistake could not be taken back | It can, and the page says who got the file |
| A download that broke off used up the link of a partner | Three of them do not count |
| A file that was only sent as a transfer could not be shared, although Gantry asked for just that | It can |
| Files under a policy that somebody deleted were stuck | Such a policy cannot be deleted |
| A partner with a passphrase saw neither who the link is from nor the name and marking of the file, and could not enter a passphrase with a curly quote | They see all of it before they download, and Gantry refuses such a passphrase when the link is made |

What held: with the mail server away for a night, an upgrade from `0.1.0` in between, and a crash during the delivery, no mail was lost, sent twice, or let through unchecked. Going from `0.1.0` to `0.1.1`, back, and forward again with the same data kept every release and every decision. Four people at the same time got one use out of a link for one. When two reviewers decided at the same moment, one decision counted. Rules that changed while files waited counted at once.

**Against it:**

| Tried | Held | Corrected |
| :--- | :--- | :--- |
| A partner with a valid link: other links, accounts, transfers, internal names | All | The answer told malware from other reasons |
| 240 mails at once, a quarter each with malware samples and sensitive data, and an antivirus that takes 1.5 seconds for each | All, in 53 seconds | |
| The server killed 18 times between check, approval, and delivery | All 88 approved mails arrived, and nothing without an approval. One arrived twice, because the server was killed just after the mail server had taken it. [No program can rule that out](EMAIL.md) | A decision and its entry in the log are one step now |
| Somebody who can write to the storage swaps a file | Not handed out | |
| Somebody who can write to the database points a release to a held file, adds an approval, or sets a rejected file to released | Found by the [log check](LOG_CHECKS.md) only, which is monthly | Not handed out, and the administrators are told |
| A process that reads files was taken over | It has no way to files, keys, or the network. It can lie about its own file | A program in place of a document is refused |

A review of these corrections by a separate AI reviewer found eight more points, among them ways past the comparison with the audit log, and files from a diode that it refused. They are corrected too. The review of the pull request found nineteen, and all are corrected. The weightiest of them: a download that was under way got the file although the release was just taken back, only a part of a very long record was compared, and a restore could also hold what people had approved after it. The first and the last have new tests, the second has none. A last look found eleven more in what was new, corrected too: a connector could still deliver a file whose release was just taken back, and a file with two markings that do not fit together could be shared with only one of them. Both have tests that fail without the correction. Six small ones came after that, and are corrected as well. The trials above were not done again.

## The third round, after 0.1.1

On 30 December, version `0.1.1` ran again with made-up people, companies, and files. What went wrong is corrected in `0.1.2`. The attempts against it were repeated with that.

**As its users:** an administrator who puts Gantry between two mail servers and takes it out again with nothing but the guides, an employee with a deadline and three awkward files, and an auditor who has to show an inspector what one partner got in three months.

| What went wrong for them | Now |
| :--- | :--- |
| Eleven mails were held, and no reviewer was told | They get a mail, and see the number in the menu and on **Overview** |
| A reviewer with a low clearance saw an empty list, and no reason | The page says what it does not show, and administrators read if nobody is cleared |
| An approved mail that had not arrived was called **Released** | It says where it is, and **Send now** tries again |
| No guide said how to take Gantry out of the way of the mail | [The steps](EMAIL.md#exchange-server-or-postfix), and **Overview** says when nothing is left |
| The settings of the mail gateway did nothing in `.env`, and keys in a restored volume had the wrong owner | The guides have the file and the command |
| "Released" was the end for the employee, and nobody could say whether the partner had the file | The page says what comes next, and when the file was downloaded |
| A rejection by mistake could not be undone | For 7 days, it can |
| The auditor had to put the answer for one partner together from hundreds of entries, and links from before 30 days were gone | A report, and links stay on record for a year |
| Taking a release back said that nobody had got the file, although a partner had | It knows all links to the same file |

What held: of 17 mails that Gantry had accepted, all 17 arrived, also with the mail server away, a wrong certificate, a full disk, and either server killed during the delivery. Mail went around Gantry within a second of the change. The chain of the audit log, the signatures, and all approvals fitted together in the three months of the auditor.

**Against it:**

| Tried | Held | Corrected |
| :--- | :--- | :--- |
| Files with two meanings: a PDF or a picture that is also an archive, an archive that says it is a document, two entries with one name, data behind the end | All | |
| Markings in letters of other alphabets, spread out, on two lines, hidden, in properties, comments, and names | All | |
| Text in parts of an Office file that no program shows | Numbers in them | Markings in them were not found, and the parts stayed in the cleaned copy without the reviewer knowing |
| Names that read backwards, have line breaks, or another ending than the content | All | |
| Card numbers and tax file numbers in another way of writing | With spaces and dashes | With dots |
| Mails with line ends that two servers read differently, doubled headers, unclear boundaries, parts after the end, nesting, and addresses with a way around | All | Sensitive data before the first and after the last part. Two different senders or subjects |
| A reviewer who approves what they sent, with their account or a key | All files, and mails from their address | |
| Many small files to one partner in a second | Each is checked and on record | |

A review of these corrections by a separate AI reviewer found fifteen more points, and all are corrected. The weightiest of them: the message of a mail that Gantry had given up was deleted a minute later, so nobody could send it any more; links were still deleted after 30 days; text in the variables of a Word document stayed; and the report about a partner missed files that were sent before the period and shared in it. A second AI reviewer read those corrections before the release and found six more, which are corrected too: among them, a partner could still see the name that a file has at a place with a higher marking, and a webhook that worked hid that no reviewer had got a mail. The review of the pull request found four small ones in those, also corrected.

**Still possible, and in the guides:** a reviewer can send a mail with a false address, and approve it, if the mail server in front lets them. Many files from one person raised no alarm in 0.1.2; [the fourth round](#the-fourth-round-after-012) added one. Whoever hides something on purpose, in the choice of words or in technical lines of a mail, is not found.

In the first round, this page said that hidden text before and after the parts of a mail had held. That was so for markings, and not for sensitive data.

## The fourth round, after 0.1.2

On 31 December, version `0.1.2` ran again with made-up people, companies, and files. What went wrong is corrected in `0.1.3`.

**As its users:** an administrator who brings in the first of 300 people at two sites, three reviewers with about 60 files (one with the keyboard alone, one with what a screen reader gets from the page, one with a small laptop), and a security officer on a Friday evening whose partner's mailbox was taken over. They were played by programs that use the console as a person does. No blind person and no real screen reader were part of it.

| What went wrong for them | Now |
| :--- | :--- |
| A file from a partner that passed the checks could not be opened by anybody, and its content stayed on the disk without an end | It is a transfer, and whoever made the link can open it. Those from before are recovered by the update |
| Rejecting one file ended the link for all others | The link goes on |
| To stop one partner, the officer needed about 105 clicks, and two uploads, two mails, and one delivery of a folder still went through | One form stops all of it, and nothing is deleted |
| An old form undid what a colleague had saved since, and turned an account on again that was just turned off | It is refused, with the name of the colleague |
| When a new file arrived, it took the place of the one that a reviewer was writing about | The file and the text stay |
| With the keyboard, the focus was lost after each decision, and the way to the details went through the whole list | The arrow keys, and **Next one that waits** |
| On a small laptop, the decision was thousands of pixels away from the list | They are next to each other, and the decision stays in view |
| The first change to a rule for sensitive data that comes with Gantry was logged as a new rule, and nobody was asked before it got weaker | Both are corrected |
| A crew list with passport numbers was "not allowed by the policy", and the advice was to look at the markings | It says that it has sensitive data |

**Four questions, asked and tried:**

| Question | Answer |
| :--- | :--- |
| Does anybody notice 400 files from one person? | Not before. Now one mail to each reviewer, and an entry until somebody has looked into it. 400 files in 26 seconds made exactly one mail |
| Who gets at a rejected file in the 7 days that it is kept? | Nobody can download it. Reviewers who may decide can still read its text. It is deleted after that, and stays in the backups from those days |
| Do hundreds of held files make hundreds of mails? | No. They are collected, and have numbers only, so no name of a file or subject can say something in them. The mail to the sender has the name, without line breaks and without letters that turn the direction of the text |
| Does a partner with another program or a careful company lose their download? | A company that opens links in mails to check them uses nothing up. A download manager uses one use for each request, which the guide says now |

What held in all of that: nobody approved their own file, a decision that was asked about went to the file that was shown in the question, two people who decided at the same time got a clear answer, and nothing left without a decision.

A review of these corrections by a separate AI reviewer found nine more points and some small ones, and all are corrected. The weightiest of them: a folder whose name does not say whose it is went on delivering to a stopped partner, an approved mail that waited was given up when its partner was stopped, a form that stayed open could still turn an account on again, and the hold after many files ended by itself after a day. All four have tests now.

The review of the pull request found nine more, and all are corrected, with a test for each part on the server. The weightiest of them: more than 200 mails that waited for a stopped partner kept all others from being sent, such mails expired if the stop lasted long, a stop did not count for a mail that was just arriving or a visitor who was already at a station, and a colleague's change was lost if it came while somebody saved a new password for the same account. A look at those corrections led to one that is older: at a station, a file whose check ended after the next visitor had begun counted as theirs, and they could have got it. Now each file keeps the visit that it came with. Files from before the update go by the list that the station had made for the visit, and by the time if they are not on it. That can pick the wrong visit, if the next one had begun before the check ended.

A second look by the same AI reviewer found four small points in that, also corrected: a link keeps the names of its last 200 uploads only, so older ones could miss a stop that goes by the title of the link, and a very large Office file could count as thousands of files.

**The update from 0.1.2,** by [its page](admin/upgrade-to-0.1.3.md), with the published 0.1.2, encryption, mail, and made-up data of some first days: 217 files from partners, files and a mail that waited, open links, a new rule, and an account that an old form had turned on again.

| What | Result |
| :--- | :--- |
| The 216 files that nobody could open | All recovered in 14 seconds. 215 were opened with the right content. One waits, because a rule that was new since then holds it |
| Waiting files, the held mail, links, accounts, and the audit log | All there, and the chain of the log is whole |
| The account that was turned on again | The search that the page gives finds it, and only that one |
| Back to 0.1.2 from the backup | It runs, with everything as it was before the update |

A review of the recovery found twelve points before the release, and all are corrected. The weightiest: a file could have been checked with a looser profile, if the one of its link was deleted. Now such a file waits for a reviewer. The review of the pull request found nine small ones, also corrected: among them, content that two uploads share could have been deleted while one of them still waited for the antivirus.

**Not done in this round:** the planned second part, attempts by an insider, by an administrator who weakens a rule for ten minutes, with an old backup, and with a flood of large files. What is known about these without having tried them again:

- **An insider who hides something on purpose** in the choice of words, in a picture without text, or in small pieces over weeks is not found. The limit for many files does not help against patient people.
- **An administrator who weakens a rule and sets it back** leaves both changes in the audit log with the values, and the files that left meanwhile are in the report. Nothing raises an alarm. With [two administrators](reference/console/changes.md), nobody can do it alone.
- **A backup from before** a link was ended, an account turned off, or a partner stopped brings those back. Gantry cannot know. [What to do again after a restore](BACKUP_AND_DR.md#restore).

## The fifth round, after 0.1.3

On 31 December, version `0.1.3` ran with made-up people and files again. This time it was about ordinary days, and a long time. The corrections are in 0.1.4.

**As its users:** the employee of a partner who sends three large files with a phone over a poor connection, one of them the wrong one; a deputy with only the guides, on a day when the certificate runs out, the disk is 90 % full, the antivirus is old, and the director wants a held file; and a records officer who has to tell a lawyer everything that went to one partner in a year. They were played by programs that use the pages as a person does.

| What went wrong for them | Now |
| :--- | :--- |
| The connection broke after the last byte. The page said `Failed to fetch`, the file had arrived, and the link was used up | The page looks whether the file is there, and the same file is never taken twice |
| A wrong file could not be taken back, and it had used up the link | Whoever sent it can take it back for a day, and send the right one |
| The page forgot what had been sent | It lists the files of this browser, and what became of each |
| The mail about a file from a partner named neither the partner nor the file, and nobody heard when it was rejected | It names both, and there is a mail about the rejection |
| The report found 133 of 185 files, because the partner was written in three ways, and did not say so | It names everybody else that files went to |
| A click on an old file in the report opened another one | It opens the right one |
| The report had `peter`, and nobody knew any more who that was | It has the full names, also of people who left |
| A backup that was deleted was still "the last good one" | Status looks at what is there |
| A new certificate with the wrong key was refused, and only the server log said so | Status and a mail say why |
| When the antivirus address was missing, files could go out without the intended scan and there was no warning | Overview, Status, and the log say it |
| The first page said "No active alerts" on a day with four problems | It has them at the top |

**300 people at the same time, and half a year in half an hour:** the [figures, and the computer that they are from](admin/deployment-guide.md#how-big-the-server-has-to-be). Two faults showed only there:

| What went wrong | Now |
| :--- | :--- |
| Of 300 people who signed in within seconds, half were turned away: eight passwords are checked at a time, and nobody waited | They wait for their turn. All 300 got in, and the longest took 1.2 seconds |
| With thousands of transfers, repeated searches during clean-up blocked writes. Some submissions failed and audit entries were lost | Clean-up now makes one pass. The same 26 weeks went through without a refusal, and files whose time was over were gone |

What held: the lists stayed quick, no decision and no download was lost, the 185 files in the report were the right ones with the right people, a corrected file reached the partner within minutes, and nobody could approve their own.

A review of these corrections by a separate AI reviewer found twelve points, and all are corrected. It compared the old and the new rule for what may be deleted on 6,000 made-up databases: both chose the same 16,538 files.

**Not explained:** in the fourth round, the test in Kubernetes failed once, because the tunnel of `kubectl port-forward` ran and never opened its port. The test threw away what the tunnel said. It keeps that now, and has not failed since.

## What is not tested

- **Microsoft 365 and Exchange.** The [steps](EMAIL.md#microsoft-365) follow Microsoft's documentation, and nobody has tried them with a real tenant.
- **Identity providers other than Microsoft Entra ID.** Somebody signed in with it on `0.1.0-rc.3`, and sign-in has not changed since. The tests use a provider of their own.
- **Passkeys** with a physical security key or a phone. The tests use the virtual ones of the browser.
- **Kubernetes of a cloud, and OpenShift.** Nobody tried whether the network policies of the chart stop what they should. That also depends on the network plugin of the cluster.
- **Windows domains** with SMB folders, and Microsoft Defender as the engine under systemd.
- **Many users at once with a real antivirus, and real weeks without a break.** The [figures](admin/deployment-guide.md#how-big-the-server-has-to-be) are without an antivirus, from a fast computer, and half a year went by in half an hour.
- **Real malware.** The samples are harmless. How much is recognised depends on your antivirus.
- **A penetration test, a laboratory test of the cleaning, or an IRAP assessment.**

Do the [acceptance test](ACCEPTANCE_TEST.md) on your own server before you let Gantry guard anything.
