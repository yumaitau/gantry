# Guide 06: Partners and shares

At the end of this guide, somebody outside your organisation can send you a file, or download one from you, without an account. They use a link that you made, called a share. The link ends by itself, and every file goes through Gantry's checks.

## Who this is for

- **Everybody with an account** can make a link for partners who send files.
- **Approvers and administrators** can also make a link for partners who download a file.

## Before you start

- Know the name of the partner, and why they need the link.
- Have a second way to reach them, such as the phone. You need it for the passphrase.
- To share a file out, know its marking. A file with the lowest marking, `TLP:CLEAR` or `OFFICIAL`, can be shared at once. One with a higher marking needs a release first. See [Share a marked file](#share-a-marked-file).

## Steps

### Let a partner send you files

1. **Open the page.** Click **Clean & transfer → Transfers**, and then the tab **External shares**.
2. **Name the partner.** Fill in **Who it is for**. In **Title (optional)**, enter something that the partner recognises, such as `Drawings for March`. The partner can see both.
3. **Set They can to** `send files`.
4. **Choose the Gatekeeper profile** that checks the files. `zero-trust` is stricter than `default`: it blocks files with macros and scripts, and blacks out sensitive data.
5. **Choose Marking of what they send.** Your partner sees it as `For files up to`. Leave the lowest one unless you agreed on more.
6. **Set the limits:**
   - **Hours until it expires** starts at 24. The most is 8,760, which is one year.
   - **How often it can be used** starts at 1. Each file counts as one use, so enter 5 for five files, or 2 if two people share the link. If a download breaks off, the same browser can try again without a new use, three times at most. A file that they send counts as soon as Gantry has all of it, even if the connection breaks off after that.
   - **Days to keep files** starts at 30.
   - **Why they are kept** is for the record.
7. **Set a passphrase.** Fill in **Passphrase (optional)**. It protects you if somebody else gets the link. Use letters from A to Z, digits, spaces, and plain signs. Gantry refuses accents and curly quotes, because the partner could not enter them.
8. **Click Create share, and then Copy link.** Copy it now. Gantry does not keep the link, and cannot show it again.
9. **Send the link** by email, and tell the partner the passphrase by phone. Do not send both the same way.

### Share a file with a partner

10. **Put the file into Gantry.** Open **Triage → Submit**, and submit it with the lowest marking, if that is its right marking. When the result is there, click the copy button next to **SHA-256**. [Guide 09](09-investigate-a-file.md) shows this page.
11. **Make the link.** Go to **Transfers → External shares**. Set **They can** to `download a file`, and paste the number into **SHA-256 of the file**. In **Name that they see (optional)**, you can give the file another name for the partner. Without one, they see the name that a reviewer released, or else the one that it was submitted under. Fill in the other fields as above.
12. **Click Create share.** Gantry checks the file first. If the check finds nothing that has to be held, you get the link. The partner gets the cleaned copy. **A file that the policy has released without a person** is shared the same way: open the transfer, and click **Share with a partner**.
13. **If Gantry refuses,** read the message. It normally asks you to send the file as a transfer:
    - Send it under **Send a file** with the policy `external-exchange`.
    - A reviewer decides about it.
    - After the release, **another person** makes the share. Whoever sent the file cannot do it.
14. **Check the name of the file in the list.** This is what the partner sees. If it says too much, revoke the share and make a new one with another name.

### Share a marked file

For a file above the lowest marking. Somebody else than the sender has to release it, and somebody else than the sender shares it.

- **The sender** sends it under **Send a file**: policy `external-exchange`, **Marking of the file** as it is, **Marking where it goes** as agreed with the partner.
- **A reviewer** reads and approves it ([Guide 05](05-review-held-files.md)).
- **The reviewer, or another approver,** clicks **Share with a partner** on the released transfer. The form has the file and its marking already. Fill in **Who it is for**, a passphrase, and the limits, and click **Create share**.

![The form for a share, filled in with a released file and its marking](../assets/screenshots/13-share-with-a-partner.png)

**The partner sees the marking that the file was released under,** not the one that it had before. Sent as `TLP:AMBER` and released as `TLP:CLEAR`, it says `TLP:CLEAR` on their page. What it was before, who changed that, and why stay in Gantry: in the transfer, the audit log, and the [report about the partner](12-monthly-log-check-and-audit.md#show-what-went-to-a-partner). Nobody can lower a marking alone: a reviewer who did not send the file has to approve it, and the policy has to allow files to go down.

Tell the partner how they have to treat the file. If the release was a mistake, [take it back](05-review-held-files.md#take-back-a-release): the link ends at once.

### What your partner does

Send them these lines:

> 1. Open the link in your browser. You need no account.
> 2. If you see **Passphrase needed**, enter the one that we told you, and click **Continue**. You then see who it is from and how it is marked.
> 3. To send a file, click **Choose file**, and then **Upload file**.
> 4. To get a file, click **Download**. When it is there, the page says so. If the download breaks off, stay in the same browser, and click **Download** again.
> 5. If you see a **Receipt** number, send it to us.

![The page of a partner: who it is from, the marking, how long and how often it works, and the file](../assets/screenshots/15-partner-page.png)

After an upload, they read one of these:

| Message | Meaning |
| --- | --- |
| **Received and cleared** | The file passed the checks. |
| **Received — held for review** | One of your reviewers has to look at it, or Gantry refused it. The partner sees the same words for both. |

### Has the partner got it?

Open the transfer. **Links for partners** says who made the link, when it ends, and when the file was downloaded to the end or broke off. Whoever sent the file sees that too. The tab **External shares** has the same for all links.

### Who can see the name of a file

Before the right passphrase, the page says only that a passphrase is needed, when the link ends, and how often it still works. **Without a passphrase, everybody who has the link reads the name of the partner, the name of the file, and its marking.** If the name alone says too much, set a passphrase, or give the file another name under **Name that they see (optional)**.

### Find what they sent

15. **Open Transfers → External shares.** Each share lists **Files they sent**.
16. **Get the file.** The files are transfers too. An approver, an auditor, or an administrator finds them under **Quarantine** and can download those that are released. If you have none of these roles, ask one of them.
17. **Do not try to approve it yourself.** You made the link, so somebody else has to decide.

### End a share

18. **Click Revoke** next to the share, and confirm. The link stops at once, and for good. Do this when the work is done, also if the link has not expired.

## What good looks like

- The share is in the list with the right partner, end date, and number of uses.
- The list says **With a passphrase**.
- The partner has the link and the passphrase from two different ways.
- When the work is over, the share is **Revoked**, **Expired**, or **Used up**.

## If something goes wrong

| What you see | What to do |
| --- | --- |
| The partner sees **Share link unavailable** | The link was revoked, has expired, or was used up. The page says which. Make a new one. |
| `Invalid share passphrase` | Tell them the passphrase again. After 10 wrong ones, Gantry ends the link, and you get a mail. The list then says **Ended after 10 wrong passphrases**. Make a new link. |
| The download broke off | The partner clicks **Download** again. This works three times without counting as a use, **only in the same browser**. In another browser or on another computer, it is a new use. If the link is used up, make a new one. |
| `Share link is no longer active` | The account of the person who made it was turned off. Somebody else has to make a new one. |
| `Approver or administrator role required to create read-capable external shares` | You cannot share files out. Ask an approver. |
| `File '<number>' not found` | Gantry has no submission with this file. Submit it first (step 10), or send it as a transfer. |
| `The file is marked '…', and the share only '…'. …` | Choose the marking of the file under **Marking of the file**. |
| `A file marked '…' can only be shared after a transfer …` | The end of the message says what is missing. See [Share a marked file](#share-a-marked-file). |
| `The transfers of this file have markings that do not fit together, …` | The file was sent more than once, for example as `SECRET//AUSTEO` and as `PROTECTED//REL FVEY`. Ask the people who sent it which marking is right. Gantry shares no file whose marking is not clear, so send it another way. |
| `This file is held or was rejected in transfer review and cannot be shared` | A reviewer has to release it first, or said no. |
| `… Gantry knows no name of it that may go out, …` | The file was sent only to a place with a higher marking, and its name there is not for the partner. Enter a name under **Name that they see (optional)**. |
| `The name cannot go out` | The name that you gave the file has a marking, a word that the policy blocks, or sensitive data. Leave the field empty, or choose another name. |
| You lost the link | Revoke the share, and make a new one. |
| You changed your password, and the links stopped | This is meant to happen. Make new ones. |
| The passphrase page has no partner name on it | That is right. Gantry shows no names before the passphrase is correct. |

## Next

- [Guide 05: Review held files](05-review-held-files.md), for files from partners that wait
- [Guide 10: Look back and hunt](10-look-back-and-hunt.md), if a file that you shared turns out to be malicious
- [Guide 04: Send a file](04-send-a-file.md)
- All details: [Transfers](../reference/console/transfers.md#external-shares), [What the partner sees](../reference/console/public-share.md)
