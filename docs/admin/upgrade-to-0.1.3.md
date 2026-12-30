# Update from 0.1.2 to 0.1.3

For administrators. This page says who is affected by the faults in 0.1.2, how to update, what to look at afterwards, and what cannot be repaired. It also counts for 0.1.0 and 0.1.1: they have the same faults.

## Are you affected?

| You are, if | What happened in 0.1.2 |
| :--- | :--- |
| Partners send you files through links (**They can** `send files` or `do both`) | A file that passed the checks was said to be released, and nobody could open it. Its name was in the list of the link, and that was all. Its content stayed on the disk without an end, also after the days for which you wanted to keep it. Files that were held for a reviewer are not affected |
| The same | If a reviewer rejected one file, the whole link ended, and the partner could not send any more |
| Two or more administrators work at the same time | If one had a form open while the other changed the same account or rule, saving the form undid the change without a word. That could turn an account on again that was just turned off |
| Reviewers decide about files while others arrive | If a reviewer began to write without clicking on a file first, a new file could take its place. What they had written was gone, and what they wrote after that counted for the new file. The question before each decision named the file that it was about |

None of these faults released a file by itself. A reviewer could have decided about the wrong one, and an account that was active again could do what it could before.

## Before you update

1. **Tell people.** Gantry is away for the time of a restart. Mail servers wait and try again.
2. **Make a backup and wait until it is complete.** [How to](../BACKUP_AND_DR.md). The files that nobody could open are in it too. Keep the keys at hand: they are not in the backup.
3. **Look at the disk.** The files from partners are checked again after the update, and Gantry writes a cleaned copy of each. Have at least as much room free as these files need.
4. **Be able to read the audit log.** That needs the highest clearance, also for administrators.
5. **Check your settings** for the [new ones below](#new-settings). All have defaults, so you need not set any.

## Update

Set the new version where you set the old one, and install it as always:

| You run it with | Do this |
| :--- | :--- |
| Docker Compose | In `.env`, set `GANTRY_IMAGE=ghcr.io/yumaitau/gantry:0.1.3`. Then `docker compose pull` and `docker compose up -d` |
| Kubernetes | `helm upgrade` with the new chart and the same values. [More](../KUBERNETES.md#update) |
| A Linux service | Run `install.sh` from the new archive. [More](../LINUX_AND_OFFLINE.md) |

The database is changed at the first start, without anything to do for you.

**Files from partners are recovered by themselves.** In the background, Gantry checks each of them again with the rules that you have now, and makes a transfer of it. Those who made the links get one mail, and so do the administrators, if [mails are set up](../reference/CONFIGURATION.md#gantry_notify_smtp_addr-and-gantry_notify_smtp_from). If Gantry is stopped meanwhile, it goes on at the next start. If the antivirus does not answer yet, or the disk is full, Gantry tries again by itself, first after half a minute, and later once an hour.

## After the update

### 1. Files from partners

- **What was recovered:** open **Status → Audit log**, and enter `share.upload_recovered`. There is one entry for each file:

| Outcome | Meaning |
| :--- | :--- |
| `approved_released` | It passed again, and can be opened |
| `pending_review` | It waits for a reviewer, because a rule of today holds it, or because the link or its Gatekeeper profile is deleted, so that nobody knows how strict the check had to be |
| `rejected` | A rule of today refuses it. Its content goes with the next clean-up, and is then only in the backup from before |
| `gone`, `damaged` | The content is not on the disk any more, or was changed there. Ask the partner for the file |

- **How to open them:** under **Transfers → External shares**, click the name of a file below its link. That opens its transfer. **Download** is in its line of the list. Whoever made the link can download it, and so can approvers and administrators. A link lists its last 200 files. Older ones, and those of deleted links, are under **Quarantine** only. The transfer says when the file came.
- **How long they stay:** as long as the link says (**Days to keep files**, 30 if nobody changed it), counted **from the update**, because nobody could get them before. Without a number of days, they stay until somebody takes the release back. **If the link is deleted, it is 30 days,** whatever it had said. Those files wait for a reviewer, and are gone after that time if nobody decides. If you must not keep them that long, take the release back, and the content is deleted after `GANTRY_REJECTED_DAYS`.
- **If files are missing from the audit log,** look for `a file from a partner still cannot be opened` in the log of the program. The line says why, such as an antivirus that does not answer. Correct that. Gantry tries again by itself, and at each start.

### 2. Accounts that may be active again

1. Open **Status → Audit log**, and enter `"is_active":{"from":false,"to":true}`, with all signs. You get the times when an account was turned on, except in the rare case under 4.
2. For each, ask whoever is named there whether they meant to. If they had only changed something else, such as a clearance or an address, it was this fault.
3. Turn the account off again under **Users**. Its old API keys and links had ended when it was first turned off, and did not come back.
4. **Compare the list under Users with who should have access,** also if the search finds nothing. In 0.1.2, the log can miss that an account was turned on again, if one administrator saved a new password for it in the same moment as the other turned it off. Look at every account that is on.
5. If an account was active that should not have been, enter its name in the same field, and read what it did.

The same can have happened to rules. Enter `directional_policy.save`, `dlp_policy.save`, `gatekeeper_profile.save`, `cdr.policy.save`, `connector.save`, and `sso.save`, and look for two administrators who changed the same thing shortly after one another. The same goes for `service.`, `signature.`, and `workflow.` The first change to a DLP policy that came with Gantry is in the old log as a new policy, without what was changed: compare it with what you want.

### 3. Decisions about the wrong file

An auditor or administrator goes through them:

1. Open **Transfers → Report**, leave **Partner** empty, choose the days since you have used Gantry, and click **Show**.
2. Read the reasons under **Who decided, and why**. Look for a reason that breaks off, begins in the middle, or is about something else than the file.
3. If a file was released by mistake, [take it back](../guides/05-review-held-files.md#take-back-a-release). If one was rejected by mistake under 0.1.2, a reviewer can put it back for 7 days, or as many as your `GANTRY_REJECTED_DAYS` says (`0` is not at all). What was rejected under 0.1.0 or 0.1.1 is deleted, so ask for the file again.

### 4. Links that ended

A link that ended because one file was rejected does not come back. Partners who should still send files need a new one. The old log does not say why a link ended. From now on, the list does.

### 5. That it runs

Do the [first three checks](deployment-guide.md#update-and-go-back), and look at **Status**.

## What cannot be repaired

- **Which reason was meant for which file.** Gantry had only what was in the form. The audit log cannot be changed afterwards, also not by you.
- **What an account did** while it was active again. The audit log has it.
- **What was in a file whose content is gone.** The log has its name, its size, and its checksum.
- **Links that ended.** Only their owner can make new ones, because Gantry never keeps a link itself.
- **What went out while a rule was too loose** stays out. [What to do](../ADMIN_GUIDE.md#a-rule-was-too-loose-for-a-while).

## New settings

| Setting | Default | What it does |
| :--- | :--- | :--- |
| `GANTRY_MANY_FILES` | `200` | Reviewers hear when one person sends out this many files. `0` turns it off |
| `GANTRY_MANY_FILES_HOURS` | `24` | The time in which they are counted, 1 to 720 hours |
| `GANTRY_MANY_FILES_HOLD` | `false` | Further files of that person wait until somebody else has looked into it |
| `GANTRY_MANY_FILES_EXCEPT` | none | Accounts of programs that are not counted, with commas between them |

Whoever starts Gantry sets these. Approvers, auditors, and administrators close an entry, but not one about themselves. [Details, and how to choose the number](../reference/CONFIGURATION.md#--many-files--gantry_many_files).

**[Stopping a partner](../guides/06-partners-and-shares.md#a-partners-mailbox-was-taken-over) has no setting.** Approvers and administrators can do it, and only administrators let a partner back in. It knows a partner only by the words and mail domains that you give.

## Go back to 0.1.2

Do this only if 0.1.3 does not work for you: all faults above come back.

1. Stop Gantry.
2. **Restore the backup from before the update** into an empty data folder or a new volume, [with 0.1.2](../BACKUP_AND_DR.md#restore), and put the keys in place.
3. Start 0.1.2 with it.

What happened since the backup is lost then, so tell people. Links that somebody ended since then work again, and accounts that were turned off are on again: do that once more before you let people in. Mails that were approved and waited go back to **Quarantine**.

When you update again later, the files from partners are recovered then.
