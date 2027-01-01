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
4. **Choose the Gatekeeper profile** that checks the files. `zero-trust` is stricter than `default`: it holds files with macros and scripts, and blacks out sensitive data in the copy that leaves. A file with a tax file number is held all the same, and [a reviewer releases the copy without it](05-review-held-files.md#sensitive-data-was-blacked-out).
5. **Choose Marking of what they send.** Your partner sees it as `For files up to`. Leave the lowest one unless you agreed on more.
6. **Set the limits:**
   - **Hours until it expires** starts at 24. The most is 8,760, which is one year.
   - **How many files they can send** starts at 1. Enter 3 for three files. A file that they [take back](#the-partner-sent-the-wrong-file) does not count. For a link to download, this field is **How often it can be used**: enter 2 if two people share the link. If a download breaks off, the same browser can try again without a new use, three times at most.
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
> 3. To send files, click **Choose files**. You can choose several, up to 100 MB each. Then click **Upload**, and leave the page open until all are there.
> 4. If the connection breaks off, stay on the page. It looks whether the file has arrived, and says whether you have to send it again.
> 5. If it was the wrong file, click **Wrong file? Take it back** on the same day, and send the right one.
> 6. To get a file, click **Download**. When it is there, the page says so. If the download breaks off, stay in the same browser, and click **Download** again.
> 7. If somebody has to look at a file first, the page has a number for it. Send us that if you ask about it.

![The page of a partner: who it is from, the marking, how long and how often it works, and the file](../assets/screenshots/15-partner-page.png)

**What you sent from this browser** on that page lists their files. It is still there when they open the link again, also when the link is used up. Each file says one of these:

| Message | Meaning |
| --- | --- |
| **Arrived, and is being checked** | Gantry has all of it. They can close the page. |
| **Received and cleared** | The recipient can receive the file under their policy. Optional checks may be incomplete. |
| **Received. Somebody has to look at it first** | One of your reviewers has to look at it, or Gantry refused it. The partner sees the same words for both. |
| **Not accepted** | A reviewer rejected it. The partner does not read why: you get a mail with the reason, and tell them. |
| **Taken back** | They took it back, or one of you did. |
| **Its time is over** | Nobody decided about it in time, or its record is gone. It was deleted. |

Only the browser that sent a file lists it. Somebody else with the link sees nothing of it, and in another browser or a private window the list is empty.

![The page of a partner who sent two files: one is cleared, and one has to be looked at](../assets/screenshots/18-partner-sent-files.png)

### The partner sent the wrong file

**They can take it back themselves** for 24 hours, in the browser that they sent it from: **Wrong file? Take it back**. Nobody can download it from Gantry any more, you get a mail, and everybody who has downloaded it is asked by mail to delete their copy. They can then send the right one, also if the link was used up. A link for three files gives three uses back at most.

**Later, or if they cannot,** you do it: open the transfer, and click [Take back the release](05-review-held-files.md#take-back-a-release). That gives no use back, so make a new link if the old one is used up.

The record stays in both cases: which file it was, who sent it, when, and who had it.

### Has the partner got it?

Open the transfer. **Links for partners** says who made the link, when it ends, and when the file was downloaded to the end or broke off. Whoever sent the file sees that too. The tab **External shares** has the same for all links.

### Who can see the name of a file

Before the right passphrase, the page says only that a passphrase is needed, when the link ends, and how often it still works. **Without a passphrase, everybody who has the link reads the name of the partner, the name of the file, and its marking.** If the name alone says too much, set a passphrase, or give the file another name under **Name that they see (optional)**.

### Find what they sent

You get a mail for each file. It names the partner, the title of the link, and the file, so you see at once if it is not the one that you expected. If a reviewer rejects one, you get another mail with the reason.

15. **Open Transfers → External shares.** Each share lists **Files they sent**, and what became of each: released, waits for a reviewer, rejected, or taken back.
16. **Get the file.** Click its name in the list. If it is released, click **Download**. You can do that for files that came through your own links, and so can approvers and administrators. All files that partners send are under **Quarantine** too, including files released automatically.
17. **Do not try to approve it yourself.** You made the link, so somebody else has to decide.

### End a share

18. **Click Revoke** next to the share, and confirm. The link stops at once, and for good. Do this when the work is done, also if the link has not expired.

The list then says when it ended, and who or what ended it: a person, the release that it rested on, the account of whoever made it, or too many wrong passphrases. A link for sending files goes on when a reviewer rejects one of the files.

### A partner's mailbox was taken over

It is Friday evening, and a partner calls: somebody else reads their mail. Whoever that is has your links, and can send you files in their name. Approvers and administrators can stop everything to and from that partner in one place.

1. **Call back on a number that you know.** The call itself could be the trick.
2. **Open Transfers → External shares, and click Stop a partner.**
3. **Fill in Partner.** **Words in their name** follows it. Gantry stops whatever has one of these words in its name, so a short word such as `Fairlight` finds more than `Fairlight Pilots Pty Ltd`. Names on links are typed by people, so leave out what could be written in another way.
4. **Fill in Their mail domains,** such as `pilots.example`. Mail from and to all addresses there is refused, also from domains under it.
5. **Read what it stops.** The form counts the links, watched folders, and waiting transfers, and names whom the links are for. Open **Links that go on**, and look whether the partner is among them under another name. If the number of transfers in the last 30 days is far too high, a word is too common.
6. **Say why, and click Stop everything now.** It counts at once. Reviewers, and everybody with a link for that partner, get a mail.
7. **See what they got.** Auditors and administrators click **What they got**, and choose the last 30 days. The report has each file, its marking, and when it was downloaded. Ask the partner which of these the stranger could have seen.
8. **Look at what they sent.** Under **Quarantine**, filter for the name of the partner. Files that came in since the mailbox was taken over may not be from them. Take back releases that you do not trust.

![The form for stopping a partner, with what it stops now](../assets/screenshots/17-stop-a-partner.png)

While a partner is stopped:

| What | What happens |
| --- | --- |
| Their links | Do not work. The page says `This link does not work at the moment`, and not why. |
| A new link or a transfer for them | Is refused, with the name of whoever stopped them |
| Transfers and held mails that wait | Can be rejected, and not approved |
| Mails that were approved and have not gone yet | Wait, and go by themselves when the partner is let back in |
| A visitor from them at a station | Reads that the station cannot take their drive now |
| Files that were released to them or from them | Cannot be downloaded, copied to a drive, or delivered |
| Mail from or to their domains | Is refused by the [mail gateway](13-email-and-web-gateways.md). The sender's own server tells them. |
| Watched folders with one of the words in their name, or in **From** or **To** of their transfer policy | Are left alone. Files stay where they are. |

**On Monday, an administrator clicks Let them back in,** and says why. Leave **End their links from before** ticked: whoever had the mailbox has the links in it too. Without it, the links work again until they expire. Everything else works as before, because nothing was deleted. Then make new links, and agree on new passphrases by phone.

**What the stop does not do:** it does not know a partner by a name or a domain that you did not give. It does not stop web traffic, or files that somebody sends without Gantry. Mail that your organisation sends does not go through Gantry unless you have set it up so. Block the domain on your own mail server too. Copies that are out already stay out.

## What good looks like

- The share is in the list with the right partner, end date, and number of uses.
- The list says **With a passphrase**.
- The partner has the link and the passphrase from two different ways.
- When the work is over, the share is **Ended**, **Expired**, or **Used up**.

## If something goes wrong

| What you see | What to do |
| --- | --- |
| The partner reads `This link does not work at the moment` | Somebody [stopped the partner](#a-partners-mailbox-was-taken-over). The list under **External shares** says so. Do not send the file in another way: ask whoever stopped them. |
| The partner sees **Share link unavailable** | The link was revoked, has expired, or was used up. The page says which. Make a new one. |
| `The passphrase is wrong. After 10 wrong ones in all, the link ends` | Tell them the passphrase again. After 10 wrong ones, Gantry ends the link, and you get a mail. The list then says **Ended after 10 wrong passphrases**. Make a new link. |
| The connection breaks off while they send | They stay on the page. It asks Gantry for up to a minute whether the file has arrived. If it has not, they click **Upload** again, and it starts from the beginning. A file that is there already is not taken twice. Before you ask for a file again, look into the list of the link: it may be there. |
| `This link takes no more files` | All uses are used up. That is no error if all files are in their list. Make a new link for more. |
| The download broke off | The partner clicks **Download** again. This works three times without counting as a use, **only in the same browser**. In another browser, in a private window that was closed meanwhile, or on another computer, it is a new use. If the link is used up, make a new one. |
| The partner uses a download manager | Each of its requests is a use of its own, and it cannot go on where it stopped. Ask them to use the browser, or allow a few more uses. |
| The company of the partner opens links in mails to check them | Opening the page is no use. Only **Download** and **Upload file** are. |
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
