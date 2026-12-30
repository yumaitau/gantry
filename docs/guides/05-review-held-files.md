# Guide 05: Review held files

At the end of this guide, you have decided about a file that somebody else sent. You read what would leave, you gave a reason, and Gantry recorded your decision. You also know when only an administrator can release a file, and when nobody can.

## Who this is for

People with the role **Approver**, and administrators. Others can see their own held files, but cannot decide.

## Before you start

- Sign in with your second factor. Your server may refuse decisions without it.
- Your clearance must cover the marking of the file and of the place where it goes.
- Know the rules of your organisation for files that go to a lower marking.
- Take the time to read. You can [take a release back](#take-back-a-release), but not the copies that somebody has got by then.

## Who decides what

```mermaid
flowchart TD
  A[A file is held] --> B{Did you send it?}
  B -->|Yes| C[Somebody else decides]
  B -->|No| D{Is there a problem left in it?}
  D -->|No, it needs approval| E[An approver decides]
  D -->|Yes| F{Does the policy allow exceptions?}
  F -->|Yes| G[Administrator with Urgent override]
  F -->|No| H[Reject it]
```

This is called separation of duties. It also applies to administrators. If a file came through a share or a watched folder, the person who set that up cannot approve it either.

## Steps

1. **Open the list.** Click **Clean & transfer → Transfers**. The tab **Quarantine** opens. The number next to it says how many files wait.
2. **Show only those that wait.** Click **Pending review**. Files with **Urgent** need you first.
3. **Click a file.** Its details appear at the right, or below the list on a small screen.
4. **Read who, where, and why.** Look at **Submitter**, **Direction**, **Marking**, and **Purpose**. Ask yourself: does this person normally send such files to this place?
5. **Read Why it is held.** The table below says what you can do for each reason.
6. **Read what leaves.** The page says one of these:
   - `If you approve it, the cleaned copy leaves.`
   - `It was not cleaned. If you approve it, the file leaves as it was sent.` Be more careful with these.
7. **Click Look at the content.** A window shows the text and the pictures as they would leave. Scroll until it says `You reached the end.`
8. **Go through the notes next to the text.** **Markings**, **Sensitive data**, and **Words that the policy names** are highlighted. Click one to go to it. Also read **Hidden text, still in the file**, **Text that tells an AI what to do**, and **Not shown here**.
9. **Close the window.** Next to the button it now says `You read it to the end.` Some policies need this before you can approve.
10. **Fill in Reason for your decision.** It is required. Write what you checked, such as `Read all 4 pages, no marking above OFFICIAL, project lead confirmed`.
11. **Decide.** Click one button, and confirm:

| Button | What happens |
| --- | --- |
| **Approve and release** | The file is released. The sender can download it. |
| **Mark remediated** | The problem was solved in another way. The file is not released, and the held copy is deleted. |
| **Reject** | The file is not released, and the held copy is deleted. |

![A held file under Quarantine, with the reasons, the button Look at the content, and the buttons to decide](../assets/screenshots/09-transfers.png)

### If the policy needs several approvals

The page says, for example, `Needs 2 approvals from different people.` and who has approved so far. Your approval is recorded, and the file still waits. It is released when enough people have approved. One **Reject** is enough to stop it.

### Who can release a file

The page says `Only an administrator can release this one` if you cannot. If a file has several reasons, the strictest one counts. "Only an administrator" means with **Urgent override**, and only if the policy allows it.

| Reason | Who can release it |
| --- | --- |
| **Goes to a lower marking**, **Needs approval** | An approver, if there is no other reason |
| **May be malicious**, **Not what its name says**, **Has a known vulnerability** | An approver, if there is a cleaned copy. Otherwise only an administrator. |
| **Could not be cleaned**, **Locked with a password** | Only an administrator, because there is no cleaned copy |
| **Unknown kind of file** | Only an administrator, if the policy asks for cleaned files. The three policies that come with Gantry do. |
| **Has sensitive data** | Only an administrator, if the policy asks for files without it |
| **Not allowed by the policy**, **The marking does not fit**, **The Purview label does not fit**, **Has a word on the list**, **Has a caveat that is not allowed**, **A kind of file that is not allowed** | Only an administrator |
| **The signature does not match the file**, **No signature that the policy trusts**, **Does not match its checksum**, **Data does not fit its schema**, **Could not be looked into** | Only an administrator |
| **Protected by rights management** | Nobody. The sender has to remove the protection. |
| The policy does not let files go down | Nobody |

Often the better way is to reject the file, and to ask the sender for a corrected one.

### Urgent override, for administrators

Use it only in an emergency, and only if your organisation's rules allow it. It releases a file although checks failed.

1. Do all the steps above, and also read the content.
2. Tick **Urgent override**.
3. Write in the reason who asked for it, and why it cannot wait.
4. Click **Approve and release**, and confirm.

The record then says **Released with an urgent override**. The audit log is flagged for a security officer, and the [monthly check](12-monthly-log-check-and-audit.md) always shows such a file. The policy must allow exceptions. If it needs several approvals, it still needs them.

### Take back a release

For reviewers, administrators, and whoever sent the file, when a release was a mistake.

1. Open the transfer under **Quarantine**. **Released** in the row of filters helps to find it.
2. Click **Take back the release**, write why, and click **Take back**.
3. Read where the file has gone before: to people, links, drives, the folder or server of a connector, or a diode. Ask them to delete it, and delete it there: Gantry cannot do that. If you only sent the file, the page says in how many ways it has gone out, and a reviewer can tell you to whom.

![A released file, with the buttons Share with a partner and Take back the release](../assets/screenshots/12-released.png)

From then on, nobody can get the file through this transfer, and its links end at once. If the same file was released in another transfer too, that release stays, so take it back there as well. Whoever opens the transfer later sees where the file had gone too, if they review or audit. The transfer counts as rejected, and the audit log has who took it back, and who had it. To release the file after all, it has to be sent again.

A mail that has gone to the mail server cannot be taken back. One that still waits for the mail server can.

A rejection cannot be undone, because the held copy is deleted. Ask the sender to send the file again.

## What good looks like

- The file is no longer under **Pending review**, or it shows your approval and waits for others.
- The transfer says who decided, when, why, and that you `read the content to the end`.
- Somebody who reads your reason next month understands your decision.

## If something goes wrong

| What you see | What to do |
| --- | --- |
| `You sent this file, so somebody else has to approve it.` | Ask another approver. |
| `… this mail was sent from your own address` | The mail came from your address. Ask another approver. |
| `Only an approver or an administrator can decide.` | Your account has no such role. Ask an administrator. |
| `The policy asks reviewers to look at the content of the file before they approve it` | Click **Look at the content**, and scroll to the end. |
| `Something was found that cleaning does not take away. …` | An approver cannot release this file. Reject it, or ask an administrator. |
| `The policy does not allow this to go. …` | The same. Somebody may have changed the policy since the file was sent. |
| `Policy '<name>' prohibits high-to-low release; …` | This policy never lets files go down. Reject the file. |
| `This file is known as malicious, and its scan did not say so. …` | Reject it. Tell your SOC. |
| `A connector is just delivering this file. …` | Click **Take back** again in a minute. The page then says where the file went, so that you can delete it there. |
| `<name> has released this transfer already. …` or `… rejected …` | A colleague was faster. Only their decision counts. |
| `The record of this transfer does not fit the audit log, …` | Somebody changed the database without Gantry. Tell an administrator at once, and release nothing. |
| `Reviewer '<name>' has already approved transfer …` | You approved it before. Another person has to approve now. |
| `Some of the file could not be shown.` | Read **Not shown here**. If you cannot judge the file, do not approve it. |
| Your approval needs a second factor | Set it up under **Account**, then sign out and sign in again. |

**A held mail is different.** Its subject is in the list. If you approve it, Gantry sends the whole mail on to its recipients. The page says to whom, and later whether it arrived. See [Guide 13](13-email-and-web-gateways.md).

## Next

- [Guide 04: Send a file](04-send-a-file.md), for what the sender sees
- [Guide 08: Policies and profiles](08-policies-and-profiles.md), for why files are held
- [Guide 12: Monthly log check and audit](12-monthly-log-check-and-audit.md), for how your decisions are checked
- All details: [Transfers](../reference/console/transfers.md)
