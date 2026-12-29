# Guide 06: Partners and shares

At the end of this guide, somebody outside your organisation can send you a file, or download one from you, without an account. They use a link that you made, called a share. The link ends by itself, and every file goes through Gantry's checks.

## Who this is for

- **Everybody with an account** can make a link for partners who send files.
- **Approvers and administrators** can also make a link for partners who download a file.

## Before you start

- Know the name of the partner, and why they need the link.
- Have a second way to reach them, such as the phone. You need it for the passphrase.
- To share a file out, know its marking. In the console, this works only for files that were submitted with the lowest marking, `TLP:CLEAR` or `OFFICIAL`. See step 9.

## Steps

### Let a partner send you files

1. **Open the page.** Click **Clean & transfer → Transfers**, and then the tab **External shares**.
2. **Name the partner.** Fill in **Who it is for**. In **Title (optional)**, enter something that the partner recognises, such as `Drawings for March`. The partner can see both.
3. **Set They can to** `send files`.
4. **Choose the Gatekeeper profile** that checks the files. `zero-trust` is stricter than `default`: it blocks files with macros and scripts, and blacks out sensitive data.
5. **Set the limits:**
   - **Hours until it expires** starts at 24. The most is 8,760, which is one year.
   - **How often it can be used** starts at 1. Each file counts as one use, so enter 5 for five files.
   - **Days to keep files** starts at 30.
   - **Why they are kept** is for the record.
6. **Set a passphrase.** Fill in **Passphrase (optional)**. It protects you if somebody else gets the link.
7. **Click Create share, and then Copy link.** Copy it now. Gantry does not keep the link, and cannot show it again.
8. **Send the link** by email, and tell the partner the passphrase by phone. Do not send both the same way.

### Share a file with a partner

9. **Put the file into Gantry.** Open **Triage → Submit**, and submit it with the lowest marking, if that is its right marking. When the result is there, click the copy button next to **SHA-256**. [Guide 09](09-investigate-a-file.md) shows this page.
10. **Make the link.** Go to **Transfers → External shares**. Set **They can** to `download a file`, and paste the number into **SHA-256 of the file**. In **Name that they see (optional)**, you can give the file another name for the partner. Without one, they see the name that a reviewer released, or else the one that it was submitted under. Fill in the other fields as above.
11. **Click Create share.** Gantry checks the file first. If the check finds nothing that has to be held, you get the link. The partner gets the cleaned copy.
12. **If Gantry refuses,** read the message. It normally asks you to send the file as a transfer:
    - Send it under **Send a file** with the policy `external-exchange`.
    - A reviewer decides about it.
    - After the release, **another person** makes the share. Whoever sent the file cannot do it.
13. **Check the name of the file in the list.** This is what the partner sees. If it says too much, revoke the share and make a new one with another name.

### What your partner does

Send them these lines:

> 1. Open the link in your browser. You need no account.
> 2. If you see **Passphrase**, enter the one that we told you.
> 3. To send a file, click **Choose file**, and then **Upload file**.
> 4. To get a file, click **Download**.
> 5. If you see a **Receipt** number, send it to us.

After an upload, they read one of these:

| Message | Meaning |
| --- | --- |
| **Received and cleared** | The file passed the checks. |
| **Received — held for review** | One of your reviewers has to look at it, or Gantry refused it. The partner sees the same words for both. |

### Find what they sent

14. **Open Transfers → External shares.** Each share lists **Files they sent**.
15. **Get the file.** The files are transfers too. An approver, an auditor, or an administrator finds them under **Quarantine** and can download those that are released. If you have none of these roles, ask one of them.
16. **Do not try to approve it yourself.** You made the link, so somebody else has to decide.

### End a share

17. **Click Revoke** next to the share, and confirm. The link stops at once, and for good. Do this when the work is done, also if the link has not expired.

## What good looks like

- The share is in the list with the right partner, end date, and number of uses.
- The list says **With a passphrase**.
- The partner has the link and the passphrase from two different ways.
- When the work is over, the share is **Revoked**, **Expired**, or **Used up**.

## If something goes wrong

| What you see | What to do |
| --- | --- |
| The partner sees **Share link unavailable** | The link was revoked, has expired, or was used up. The page says which. Make a new one. |
| `Invalid share passphrase` | Tell them the passphrase again. After 10 wrong ones, Gantry revokes the link. |
| `Share link is no longer active` | The account of the person who made it was turned off. Somebody else has to make a new one. |
| `Approver or administrator role required to create read-capable external shares` | You cannot share files out. Ask an approver. |
| `File '<number>' not found` | Gantry has no submission with this file. Submit it first (step 9). |
| `Share classification … cannot be lower than file classification …` | The file has a higher marking. The console has no field for the marking of a share, so it cannot share this file. Ask an administrator about the [API](../reference/API_REFERENCE.md). |
| `This file is held or was rejected in transfer review and cannot be shared` | A reviewer has to release it first, or said no. |
| `The name cannot go out` | The name that you gave the file has a marking, a word that the policy blocks, or sensitive data. Leave the field empty, or choose another name. |
| You lost the link | Revoke the share, and make a new one. |
| You changed your password, and the links stopped | This is meant to happen. Make new ones. |
| The passphrase page has no partner name on it | That is right. Gantry shows no names before the passphrase is correct. |

## Next

- [Guide 05: Review held files](05-review-held-files.md), for files from partners that wait
- [Guide 10: Look back and hunt](10-look-back-and-hunt.md), if a file that you shared turns out to be malicious
- [Guide 04: Send a file](04-send-a-file.md)
- All details: [Transfers](../reference/console/transfers.md#external-shares), [What the partner sees](../reference/console/public-share.md)
