# Guide 13: Email and web gateways

At the end of this guide, you can tell whether the mail gateway and the web gateway work. You know what happened to a mail that did not arrive, and how to get its content to the right person.

## Who this is for

Administrators who look after the gateways each day. Approvers can do the part about held mail, except where it says that only an administrator can.

## Before you start

- The gateways are already set up. That is done with server settings, and not in the console. See [Email](../EMAIL.md) for mail, and the [ICAP guide](../ICAP_MFT_INTEROP.md) for the web.
- Know who looks after your mail server and your web proxy.
- Know what the mail gateway is not. It is no spam filter, and it does not look for phishing in the text. Keep your spam filter in front of it.

## What happens to a mail

```mermaid
flowchart TD
  A[Mail arrives] --> B[Gantry checks it]
  B -->|Nothing to change| C[Delivered unchanged]
  B -->|Active content| D[Delivered with cleaned attachments]
  B -->|Not allowed| E[Held, and the sender is told]
  B -->|Antivirus or mail server is down| F[The sender's server tries again later]
```

## Steps

### Look at the gateways each day

1. **Open System → Status, and then the tab Connections.**
2. **Read Mail gateway.** It says where mail goes, and whether it is encrypted. The numbers count from the last start of Gantry:

| Number | What it means |
| --- | --- |
| **Delivered unchanged** | The mail went on as it came. |
| **Delivered, something removed** | The mail went on with cleaned attachments. |
| **Held** | The mail was refused, and a reviewer decides. The recipient did not get it. |
| **Errors** | Something went wrong. If the antivirus or the mail server did not answer, the sender tries again. If your mail server refused the mail for good, the sender gets an error. **Last problem** says which it was. |
| **Turned away** | The mail was refused before anybody looked at it, for example because the domain is not yours. Nothing of it is kept. |

   Below the numbers, **Last problem** says what the newest one was, such as a name of a mail server that nobody knows. Only administrators see it.

![The mail gateway on the tab Connections, with its numbers and the last problem](../assets/screenshots/10-mail-gateway.png)

3. **Read Web gateway (ICAP).** The first line should say that uploads must satisfy a transfer policy. If it is red, **marked files can leave over the web**. Ask for the setting `--icap-upload-policy`.
4. **Look at its numbers.** **Cleaned** and **Blocked** are normal. **Not scanned** means that an antivirus engine did not answer, and that Gantry blocked those files.
5. **Open the tab Health.** Each engine under **Antivirus and threat intelligence** must answer. Click **Test** if you are not sure.

![The tab Connections, with the address and the numbers of the web gateway](../assets/screenshots/06-siem-status.png)

The picture shows the web gateway. The part **Mail gateway** is below it when that gateway runs.

### Deal with a held mail

When somebody says "my mail did not arrive", start here.

6. **Ask for the number.** The sender normally got a notice from their own mail server. It has an ID that starts with `tx-`, and a short reason.
7. **Open Clean & transfer → Transfers.** On the tab **Quarantine**, choose **Pending review** or **Mail not delivered** if helpful, and type the ID, the subject, or the address of the sender into the field above the list. Search runs on the server across all matching transfers you are cleared to see (even for a single character), and offers **Load more matches** when more than 500 match.
8. **Read Why it is held.** Gantry keeps the part that was the problem, such as one attachment. If the whole mail was the problem, the name is `message.eml`.
9. **Look at the content.** Click **Look at the content**, as in [Guide 05](05-review-held-files.md).
10. **Decide what is right:**

| Situation | What to do |
| --- | --- |
| The mail is malicious or not wanted | Click **Reject**. |
| The file has a mistake that the sender can correct, such as a password or a wrong marking | Click **Mark remediated**, and ask the sender to send a new mail. |
| The mail is fine, and the recipient needs it | Go on with the next step. |

![A held mail, with the reason, the sender, the recipient, and the subject](../assets/screenshots/11-held-mail.png)

11. **Read Part of a mail.** It says who sent the mail, to whom it goes, and the subject. If it says that the mail itself names another sender, be careful: ask that person by phone. If you approve, Gantry checks the whole mail again and sends it on. Your approval covers only the problems that are listed. If anything else is found, the mail is held again. You have 30 days to decide.
12. **Approve it.** If the problem is still in the file, such as a tax file number, only an administrator can do that, with **Urgent override**. Be sure that it is safe: if the reason is that the file cannot be cleaned, it goes as it came. A few seconds later, the page says one of these:

| What it says | What it means |
| --- | --- |
| **The mail was delivered** | Your mail server has it. |
| **Another part of it has to be decided too** | Click the link, and decide about that part. |
| **The mail was not delivered yet** | The mail server does not answer. Gantry tries again for up to five days. When the mail server works again, **Send now** does it at once. |
| **Gantry does not try again** | The mail server refused it. Correct what it says and click **Send now**, or ask the sender to send it another way, such as a [share](06-partners-and-shares.md). |

The sender has already heard that the mail was refused. Tell them that it arrived, or they may send it twice.

13. **If the status is already Rejected,** look whether a colleague did that by mistake. For 7 days, a reviewer can [put it back](05-review-held-files.md#a-rejection-was-a-mistake). What Gantry itself refused, nobody can release: ask the sender to send it another way.

### Deal with a blocked download or upload

14. **Tell people that nothing waits.** The web gateway blocks a file at once. There is no list of held files for it.
15. **Find the reason for an upload.** Open **System → Status → Audit log**, and type `icap.upload`.
16. **Offer another way.** Somebody can clean the file with [Guide 03](03-clean-a-file.md), or send it as a transfer with [Guide 04](04-send-a-file.md).

### Reduce wrong holds

17. **Look at what is held most often.** If the reason is **Has sensitive data**, check what the profile does. It refuses mails with card numbers, tax file and Medicare numbers, and keys.
18. **Change the profile, if your people are supposed to get such data.** Open **Clean & transfer → Gatekeeper**. In the row `email-gateway`, click **Edit**. Set **Sensitive data** to **Report only, even what the policy blocks**, and click **Save profile**. The transfer policy has to allow it too: open **Transfers → Policies**, edit the policy of the mail gateway (`external-exchange`, or what `GANTRY_SMTP_POLICY` says), and take the tick away at **It has no sensitive data**. Better make a policy of its own for mail, because this one also counts for files.
19. **Think about the transfer policy too.** It counts for mail as it does for files: in which direction it may go, whether somebody has to approve it, and whether attachments have to be clean. A mail with a higher marking than your mail system may have is held. The limit is the server setting `GANTRY_SMTP_CLASSIFICATION`. Without it, even `OFFICIAL: Sensitive` is held.

## What good looks like

- Both gateways are on the page, and all engines answer.
- **Delivered unchanged** and **Delivered, something removed** grow during the day.
- **Held** grows slowly, and somebody looks at the new ones each day.
- The first line of the web gateway is not red.

## If something goes wrong

| What you see | What to do |
| --- | --- |
| **Mail gateway** is not on the page | It is not running. Check the server setting `GANTRY_SMTP_BIND`, and the log of the server. |
| A mail did not arrive, and is not under **Transfers** | [Follow these steps](../EMAIL.md#a-mail-did-not-arrive). |
| Mail is late, but not held | The antivirus or your mail server did not answer. The sender's server tries again by itself. Repair the engine or the server. |
| Nearly every mail with a marking is held | `GANTRY_SMTP_CLASSIFICATION` is missing or too low. |
| **Not scanned** grows on the web gateway | The antivirus does not answer. Look at **Health**. |
| Web pages look broken | The gateway takes scripts out of pages, or blocks them with the policy `strict`. See the [ICAP guide](../ICAP_MFT_INTEROP.md#4-squid-web-proxy-integration). |
| An encrypted mail (S/MIME or PGP) is held | Gantry cannot look into it. Ask the sender for another way. |
| `The audit log cannot be written to, so no files are released.` | The disk of the server is probably full. Mail waits until this is repaired. |

After a restart of Gantry, the numbers start again at 0. The held mails stay under **Transfers**.

## Next

- [Guide 05: Review held files](05-review-held-files.md)
- [Guide 08: Policies and profiles](08-policies-and-profiles.md)
- [Guide 10: Look back and hunt](10-look-back-and-hunt.md), for mail that was delivered and turned out to be malicious
- All details: [Email](../EMAIL.md), [ICAP](../ICAP_MFT_INTEROP.md), [System status](../reference/console/status.md)
