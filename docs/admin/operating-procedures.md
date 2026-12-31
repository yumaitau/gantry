# Operating procedures

What has to be done to run Gantry, step by step, for administrators. Each procedure says when it is needed, how to do it, and how you know that it worked.

| Procedure | How often |
| :--- | :--- |
| [1. Daily look](#1-daily-look) | Every working day |
| [2. New person, new role, somebody leaves](#2-new-person-new-role-somebody-leaves) | When needed |
| [3. Somebody lost their second factor](#3-somebody-lost-their-second-factor) | When needed |
| [4. Change a rule](#4-change-a-rule) | When needed |
| [5. Antivirus does not answer, or its definitions are old](#5-antivirus-does-not-answer-or-its-definitions-are-old) | When it happens |
| [6. The disk is full](#6-the-disk-is-full) | When it happens |
| [7. A released file was malicious](#7-a-released-file-was-malicious) | When it happens |
| [8. A file is here that should not be](#8-a-file-is-here-that-should-not-be) | When it happens |
| [9. Gantry itself may be attacked](#9-gantry-itself-may-be-attacked) | When it happens |
| [10. Back up and restore](#10-back-up-and-restore) | Daily, and practise every six months |
| [11. Change keys and certificates](#11-change-keys-and-certificates) | Yearly, or after an incident |
| [12. Update](#12-update) | With each release |
| [13. Monthly and yearly reviews](#13-monthly-and-yearly-reviews) | Monthly, yearly |

**For all of them:** use your own account and never a shared one, work with a second person when you change rules or keys, and write down what you did in your ticket. Gantry writes most of it into the audit log.

## 1. Daily look

1. Open **Triage → Overview**. What an administrator has to see to is at the top, in red: the disk, certificates, the antivirus, backups, and the audit log. Then open **System → Status**: engines, gateways, connections, and the last backup have to be well.
2. Open **Transfers → Quarantine**. Nothing should wait longer than you agreed.
3. Open **Alerts**, and **Look back** if it shows a number.
4. Look at **Changes** if you work with two administrators.

**It worked if** nothing is red, or somebody has a ticket for it.

### Let your monitoring look

It sees a problem at night, and also if Gantry itself does not run any more. `/readyz` needs no sign-in. [`/metrics`](../reference/API_REFERENCE.md#get-metrics) needs an API key of an administrator, or `GANTRY_METRICS_PUBLIC=true` if only your monitoring can reach the port.

| Raise an alarm if | Because | Then |
| :--- | :--- | :--- |
| `/readyz` does not answer with `200` for 2 minutes | Gantry, its database, or its folder is away | The log, then [restart or restore](#10-back-up-and-restore) |
| `gantry_disk_free_bytes / gantry_disk_size_bytes < 0.15` | Gantry stops taking files when the disk is full | [Make room](#6-the-disk-is-full) |
| `gantry_certificate_not_after_seconds - time() < 14 * 86400` | Browsers and mail servers refuse Gantry after that | [Renew the certificate](../reference/CONFIGURATION.md#renewing-certificates) |
| `gantry_malware_definitions_age_seconds > 7 * 86400` | Newer malware is not recognised | [Update them](#its-definitions-are-old) |
| `increase(gantry_audit_write_failures_total[10m]) > 0` | Entries are missing from the audit log, and files are not released | The disk, and the log of Gantry |
| `time() - gantry_backup_last_success_timestamp_seconds > 172800` | No good backup for two days | **Status** says why |
| `gantry_transfers_waiting{for="decision"} > 0` for longer than you agreed | Files or mails wait for a reviewer | Who reviews today? |
| `gantry_transfers_waiting{for="mail_given_up"} > 0` | An approved mail did not arrive | **Transfers → Mail not delivered** says why. **Send now** tries again |
| `increase(gantry_smtp_messages_total{result="error"}[15m]) > 5` | The antivirus or the mail server does not answer | [The antivirus](#5-antivirus-does-not-answer-or-its-definitions-are-old), and the mail server |
| `increase(gantry_smtp_messages_total{result="refused"}[15m]) > 20` | Many mails are turned away unread: a setting is wrong, or somebody tries to use Gantry as a relay | **Last problem** under **Status → Connections** |
| `gantry_smtp_messages_total` does not grow for an hour of a working day | No mail arrives here any more | The way from your filter to Gantry |
| `increase(gantry_siem_sink_events_total{status="dropped"}[1h]) > 0` | The SIEM lacks events | **Status → Connections** |
| Many processes that read files are stopped (`9006`, in the SIEM) | A damaged file sent again and again, or an attack | [Gantry may be attacked](#9-gantry-itself-may-be-attacked) |
| The certificate runs out in less than 21 days | Browsers and mail servers stop connecting | [Change it](#11-change-keys-and-certificates) |

## 2. New person, new role, somebody leaves

- **With single sign-on,** put them into the right group of the identity provider. They get their role and clearance at the next sign-in.
- **With local accounts,** open **System → Users**, create the account, and tick only the roles they need. Set the clearance that was confirmed for them.
- **When somebody leaves,** turn off the account in the identity provider and in Gantry, on the same day. That ends their sessions. Look at their API keys and shares.

**Do not** give one person both the role to send for others and to approve, if there is another way. **It worked if** they can sign in and see what they should, and nothing else.

## 3. Somebody lost their second factor

1. Make sure who it is, in person or by a number that you know. This is what attackers ask for.
2. If they have a recovery code, they use that and set up a new factor.
3. Otherwise, an administrator opens **System → Users**, clicks the pencil in their row, and resets the second factor or removes the passkey. They set up a new one at the next sign-in. Tell them that you did: Gantry does not send them a message.
4. If the only administrator lost everything, use `gantry --remove-second-factor <name>` on the server.

**It worked if** the audit log shows the removal, and the new factor.

## 4. Change a rule

Policies, profiles, and cleaning decide what passes. A small change can open a large hole.

1. Say in the ticket what should pass afterwards that does not now, or the other way round.
2. Try it on the test installation, with a file that should pass and one that should not.
3. Make the change. With two administrators, the other one reads every setting that is different before they agree.
4. Send the same two files on the real installation.

**It worked if** both files do what you said. If not, change it back at once.

## 5. Antivirus does not answer, or its definitions are old

### It does not answer

Files are held and mail waits with the sender. That is right, and nothing is lost for some days.

1. Look at the engine: does it run, does it have memory, are its signatures loaded?
2. Look at the network between them.
3. When it answers again, files that were held stay held. **Have them sent again:** then they are scanned. Nobody knows what is in a file that was not scanned, so only an administrator can release one as it is, with an urgent override, if the policy allows that.

**Never** turn off the check to get rid of the queue. If it takes longer than a day, tell people, and think of a second engine.

### Its definitions are old

A mail and **Status** say from when they are. Files are still scanned and still go, but malware that is newer is not recognised.

1. **Look why the updates stopped.** On the server of ClamAV: `systemctl status clamav-freshclam`, or `docker logs <container>`. Usually, the way to `database.clamav.net` is closed, or its disk is full.
2. **Update by hand:** `freshclam`. Without internet, download `main.cvd`, `daily.cvd`, and `bytecode.cvd` on another computer, copy them into the folder of the definitions (`/var/lib/clamav`), and restart ClamAV.
3. **Decide whether files may go meanwhile.** A few days are normal in closed networks. If nothing may go without new definitions, stop ClamAV: with `GANTRY_CLAMAV_FAIL_CLOSED=true`, everything is held until it answers again.
4. **Afterwards,** submit files from these days again if they came from outside. [Look back](../guides/10-look-back-and-hunt.md) says which went out.

**It worked if** the warning goes away within a few minutes, and the row of ClamAV under **Status** shows the new date.

### The page says that no address is set

`Files are to wait if ClamAV cannot scan them, but no address is set for it`: somebody wants files to be held without the antivirus, and Gantry does not know where it is. Look for a mistyped name in the settings: it is `GANTRY_CLAMD_ADDR`. **Until you set the address, ClamAV scans no files.**

## 6. The disk is full

Gantry warns the administrators when less than a tenth of the disk is free, or less than 10 GiB on a large one. With less than 50 MiB, it takes no more files: uploads are refused, and mail that has to be held waits with its sender. Ordinary mail still gets through, because nothing of it is stored. Nothing is lost, and nothing gets out unchecked.

1. Look at **System → Status**: it says how much is stored and how much is free. If Gantry stores little, something else fills the disk. Often that is one of these:
   - a copy of the data folder from before an update, such as `data.before-0.1.2` or `/var/lib/gantry.before`. Delete it when the new version has run well for some weeks and you have newer backups.
   - old backups in the same place, or logs.
2. Make the disk larger. That is the safest way, and Gantry can keep running.
3. If you cannot, delete submissions that nobody needs, as an administrator under **Submissions**, and backups that you have in another place. **Keep the newest backup.** Backups share files that did not change, and have those that you deleted: that room comes back only when all backups with them are gone. So make a new backup first, and then delete the older ones. **Never delete anything in the data folder by hand.** The files there belong to entries in the database.
4. **So that it does not happen again,** set [`GANTRY_TRANSFER_DAYS`](../reference/CONFIGURATION.md#--transfer-days--gantry_transfer_days). Without it, files of released transfers stay for ever if senders give no time: [what is kept, and for how long](../client/02-security-design.md#what-is-stored-and-for-how-long).

**It worked if** the warning is gone, and `/readyz` says `"disk":"ok"`. Files and mail get through again without a restart.

## 7. A released file was malicious

```mermaid
flowchart LR
  A[Hash or file known] --> B[Look back:<br/>who got it?]
  B --> C{Cleaned copy<br/>or original?}
  C -->|Original| D[Tell them now,<br/>isolate their computers]
  C -->|Cleaned copy| E[Tell them,<br/>examine the copy]
  D --> F[Badlist, hunt<br/>for others]
  E --> F
  F --> G[Which rule let it pass?<br/>Change it]
```

1. Add the SHA-256 to the badlist. From then on, it is refused everywhere.
2. **Look back** shows who got it, when, by which way, and whether it was the original or the cleaned copy.
3. Hand over to your incident process. An original that was opened is an incident.
4. Hunt with a YARA rule for others like it.
5. Find out why it passed, and change the rule by [procedure 4](#4-change-a-rule).

## 8. A file is here that should not be

Somebody sent a file with a higher marking than this installation may have.

1. Do not send it again to look for it, and do not mail its name around.
2. Tell your security adviser. They decide about the disk and the backups too.
3. Follow [Removing a file](../ADMIN_GUIDE.md#3-removing-a-file-that-should-not-be-here-data-spill).
4. Remember copies: backups, the SIEM, the antivirus, and whoever got it.

## 9. Gantry itself may be attacked

Signs: many processes that were stopped, connections that you did not set up, changes to rules that nobody made, a break in the audit log.

1. **Disconnect it** from the networks, but do not switch it off. What is in memory can matter.
2. Stop the ways around it that open by themselves, such as a second mail route.
3. Save the audit log, the log of the system, and the copy in the SIEM. Run `gantry --verify-audit-log` on a copy, and compare the last number with the SIEM.
4. Take a copy of the disk for the investigation.
5. Set up a new machine from a release that you checked, with new keys and passwords. Restore the data from before the first sign.
6. Ask everybody who got files in that time to treat them as unchecked.
7. If it was a weakness of Gantry, [tell its makers in private](../../SECURITY.md).

## 10. Back up and restore

Gantry makes and checks a backup every day if you give it a folder. Copy it to another machine where nobody can change it. The keys are not in it.

**Practise twice a year:** take a new machine, the backup, and the keys from the safe, follow the [guide](../BACKUP_AND_DR.md), and note the time. **It worked if** `--verify-audit-log` ends with `0`, you can sign in, and an old file opens.

## 11. Change keys and certificates

| What | How | What else |
| :--- | :--- | :--- |
| Certificate of the console, mail, or ICAP | [Check that both fit](../reference/CONFIGURATION.md#renewing-certificates), and replace the two files. Gantry uses them within a minute. If **Status** says that it cannot, do not restart it | Before it runs out. **Status**, a mail, and `gantry_certificate_not_after_seconds` tell you 30 days before |
| Master key | [Changing the master key](../reference/CONFIGURATION.md#changing-the-master-key). Gantry is stopped meanwhile | Keep the old one as long as you keep backups from its time |
| Signing key | Replace the file and restart | Keep the old public key to check old receipts. On a diode, carry the new one over first |
| API keys | Make a new one, change the program, then delete the old one | Give them an end |
| Secrets of connections | In the connection, one at a time | Look at **Status** after each |

## 12. Update

See [Update, and go back](deployment-guide.md#update-and-go-back), [what to check before and after upgrading to 0.1.4](upgrade-to-0.1.4.md), and [what to look at after the update to 0.1.3](upgrade-to-0.1.3.md). Install security updates within the time that your rules ask for. The ISM asks for 48 hours if a weakness is critical or is already used by attackers.

## 13. Monthly and yearly reviews

**When somebody else takes over for a while,** write down what is not in the audit log: new certificates, files and backups that you deleted on the server, and changes of settings.

- **Monthly:** the auditor goes through [the log check](../guides/12-monthly-log-check-and-audit.md). An administrator helps with questions, but does not do it.
- **Yearly:** confirm roles, look at all policies and connections, remove what nobody uses, repeat the [acceptance test](../ACCEPTANCE_TEST.md), and go through the [threat model](../client/03-threat-model.md) again.
