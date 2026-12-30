# Guide 04: Send a file

At the end of this guide, you have sent a file through Gantry to another system. You know whether it was released, held, or blocked, and what to do in each case.

## Who this is for

Everybody with an account. The marking of the file must be within your clearance.

## Before you start

- Know the marking of the file, and the marking of the system that it goes to.
- Know why the file is needed. Gantry asks for it, and keeps it in the record.
- Ask your administrator which transfer policy and which profile to use.
- If the file is locked, have its password.
- If the sender gave you a SHA-256 checksum, have it ready. A checksum is a long number that changes when the file changes.

## Steps

### Send it

1. **Open the form.** Click **Clean & transfer → Transfers**, and then the tab **Send a file**.
2. **Choose the file.** Click **Upload file**, and then **Choose file**. For a short text, you can click **Paste text** instead.
3. **Choose the Transfer policy.** It says which way files may go and who has to approve. `external-exchange` is chosen at first, for partners. **From** and **To** are names for the record. If **To** is empty, write who gets the file.
4. **Choose the Gatekeeper profile.** It says how the file is checked. Keep `default` if nobody told you another one.
5. **Set the two markings.** **Marking of the file** is what the file has now. You have to choose it, because nobody else knows. **Marking where it goes** is what the other system may hold. These two decide whether the file goes up or down.
6. **Fill in Why the file is needed.** Write a sentence that a reviewer can understand.
7. **Tick Urgent only if somebody has to look at it soon.** An urgent file always waits for a reviewer, also if it would pass without one.
8. **Open More options if you need them:**
   - **Password of the file** opens a locked ZIP, 7z, or PDF file. Locked Office files cannot be opened. Take off the password before you send them. **What leaves has no password any more,** and the page says so. If the partner needs one, protect the way instead: a link with a passphrase.
   - **SHA-256 checksum from the sender** makes Gantry compare. If the file is damaged or was changed, Gantry refuses it.
9. **Click Send file.** Large files take a while. You can leave the page. Files that are still being checked are next to the form when you come back.

### Read the outcome

10. **Look at the result next to the form:**

| Outcome | What it means | What to do |
| --- | --- | --- |
| **Released** | The file passed. **Nobody has got it yet.** | For a partner: a reviewer opens the transfer and clicks **Share with a partner**. The page says so, and has the button if you are one. For yourself: click **Download cleaned file** or **Download**. |
| **Held for review** | A person has to decide. | Click **Open transfer** to see why. Then wait, or tell a reviewer. |
| **Blocked** | Gantry refused the file, and nobody has to decide about it. | Read what is wrong and what you can do about it. Then send the file again. |

11. **Get a file that was held.** Open **Transfers → Quarantine**. When the file says **Released**, click **Download**. Pass on that file, and not your original. On this page, Gantry does not carry the file to the other system by itself.

12. **See whether your partner has it.** Open the transfer. **Links for partners** says who made a link for whom, and when the file was downloaded.

```mermaid
flowchart TD
  A[You send a file] --> B[Gantry checks it]
  B -->|Passes| C[Released]
  B -->|A person has to decide| D[Pending review]
  B -->|Refused| E[Rejected]
  D -->|Approved| C
  D -->|Rejected| E
  D -->|Solved in another way| F[Remediated]
  C --> G[You download the clean copy]
```

### Call it off

You sent the wrong file, and it still waits. Open it under **Quarantine**, click **Call it off**, write why, and click **Call off**. Nobody has to decide about it any more. If it was released already, there is **Take back the release** instead: see [Guide 05](05-review-held-files.md#take-back-a-release).

## What "held" means

Held does not mean that you did something wrong. The page shows the ID of the transfer: give it to a reviewer if it is urgent. It means that a rule asks for a person. The file stays in Gantry, and nobody at the other side gets it. **You cannot approve it yourself**, also if you are an administrator.

**Why it is held** gives the reason. These are common ones:

| Reason | What you can do |
| --- | --- |
| **Goes to a lower marking** | Wait. A reviewer has to look at every file that goes down. |
| **Needs approval** | Wait for a reviewer. |
| **Locked with a password** | Send it again, with the password under **More options**. |
| **Has sensitive data** | Take the data out, and send the file again. |
| **The marking does not fit** | The text has a higher marking than you chose, or than the other system may hold. Check both. |
| **Could not be cleaned** | Save the file in another format, such as PDF, and send that. |
| **Does not match its checksum** | Get the file from the sender again. |
| **A kind of file that is not allowed** | Ask your administrator which kinds the policy allows. |

A status of **Remediated** means that the reviewer did not release the file, because the problem was solved in another way. **Rejected** means no. Read the reviewer's reason in the transfer before you send a new file. If it was a mistake, tell the reviewer: they can [put it back](05-review-held-files.md#a-rejection-was-a-mistake) for 7 days, and you need not send it again.

## What good looks like

- The outcome is **Released**, and you have the file from Gantry on your computer.
- Or the outcome is **Held for review**, you know the reason, and a reviewer knows about the file.
- Under **Transfers → Quarantine**, your file is in the list with the right markings. You see only your own files there, unless you are a reviewer, an auditor, or an administrator.

## If something goes wrong

| What you see | What to do |
| --- | --- |
| `No transfer policy yet. A file can only go where a policy allows it.` (tab **Policies**) | Ask your administrator to make a policy. |
| `Insufficient classification clearance` | One of the markings is above your clearance. Somebody with that clearance has to send the file. |
| The file is held each time | Open it, and read all points under **Why it is held**. Correct each one. |
| It has been held for a long time | Give the **Transfer ID** to a reviewer. It starts with `tx-`. |
| `Only an administrator can let it go like this, as an exception. …` | It is quicker to correct the file. The page says how. |
| `Nobody can let it go like this: …` | Correct the file, or ask your administrator for another policy. Waiting does not help. |
| The file is marked higher than you chose | Gantry knows the same file from before, with a higher marking, and keeps that one. The page says so. If the old marking was wrong, ask your administrator. |
| A released file cannot be downloaded any more | Its policy was changed or deleted, or the file became known as malicious. The message says which. Ask an administrator. |
| The file from Gantry looks different | It is the cleaned copy. See [Guide 03](03-clean-a-file.md) for what is taken out. |

## Next

- [Guide 05: Review held files](05-review-held-files.md), to see what the reviewer does
- [Guide 06: Partners and shares](06-partners-and-shares.md), for people without an account
- [Guide 07: USB drives and visitor stations](07-usb-drives-and-visitor-stations.md), for many files on a drive
- All details: [Transfers](../reference/console/transfers.md), [Signed files and checksums](../SIGNED_FILES.md)
