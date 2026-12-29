# Email

Gantry can stand in front of your mail system. Every message goes through it: attachments are scanned and written again without anything active, the text is checked for markings and sensitive data, and the message goes on to your mail server. What must not arrive is refused and kept for a reviewer.

![In the way of mail](client/images/07-deployment-mail.png)

**Gantry is not a spam filter.** It does not check SPF, DKIM, or DMARC, knows no blocklists, and does not look for phishing in the text. Keep the filter that you have, and put Gantry behind it. In front of Microsoft 365, its own filter can go on working, see [below](#microsoft-365).

## What you need

- A server with [Gantry](ADMIN_GUIDE.md) on Linux, with 4 GiB of memory or more.
- An antivirus engine, such as [ClamAV](reference/CONFIGURATION.md). Without one, Gantry finds only what its own rules know.
- The address and port of the mail server behind it.
- A certificate for the name under which others reach Gantry, for encryption.

## Set it up

```bash
GANTRY_SMTP_BIND=0.0.0.0:2525                 # senders connect here; lead port 25 to it
GANTRY_SMTP_UPSTREAM=mail.agency.gov.au:25    # where mail goes afterwards
GANTRY_SMTP_ALLOWED_DOMAINS=agency.gov.au     # yours; Gantry does not start without it
GANTRY_SMTP_CLASSIFICATION="OFFICIAL: Sensitive"  # the highest marking that your mail system may have

GANTRY_SMTP_UPSTREAM_TLS=true                 # pass mail on only encrypted
GANTRY_SMTP_TLS_CERT=/etc/gantry/tls/mail.pem # offer encryption to senders
GANTRY_SMTP_TLS_KEY=/etc/gantry/tls/mail.key

GANTRY_CLASSIFICATION_PRESET=au-pspf-ism      # before the first start
GANTRY_CLAMD_ADDR=clamav.internal:3310
GANTRY_CLAMAV_FAIL_CLOSED=true
```

- **`GANTRY_SMTP_ALLOWED_DOMAINS` is needed.** Use `*` only if Gantry has to pass on mail to every domain, for mail that leaves, and then let only your mail server connect.
- **Check the names of the settings.** Gantry warns in its log about a name that is one or two letters from a real one.
- **Do not forget `GANTRY_SMTP_CLASSIFICATION`.** Without it, everything marked higher than the lowest level is held, which includes `OFFICIAL: Sensitive`.
- **Let only your spam filter or mail server connect** to the port, in the firewall. The gateway has no passwords.
- If all mail comes from one address, such as that of your spam filter, set `GANTRY_SMTP_CONNECTIONS_EACH=0`. Otherwise it may have only 20 connections at once.

All settings are in the [reference](reference/CONFIGURATION.md#10-built-in-smtp-email-gateway). **Status** shows whether the gateway runs, and what became of the messages.

### Exchange Server or Postfix

Let the server or filter that gets your mail from the internet send it to Gantry instead of to the mailbox server, and name the mailbox server in `GANTRY_SMTP_UPSTREAM`. In Exchange, make a receive connector that accepts mail from Gantry's address, and nothing else from outside. In Postfix, `relayhost = [gantry.agency.gov.au]:2525` on the server in front does it.

### Microsoft 365

Nobody has tried this with a real tenant yet: test it with a domain of its own first. It follows [Microsoft's instructions](https://learn.microsoft.com/en-us/exchange/mail-flow-best-practices/manage-mail-flow-using-third-party-cloud) for a service in front of Microsoft 365.

1. **Send mail to Microsoft 365.** `GANTRY_SMTP_UPSTREAM` is the name that the admin centre shows as the MX of your domain, such as `agency-gov-au.mail.protection.outlook.com:25`. Leave `GANTRY_SMTP_UPSTREAM_CA` out.
2. **Let Microsoft 365 take mail only from Gantry.** Otherwise anybody can go around it. Gantry shows no certificate to the server that it sends to, so use its public address:

   ```powershell
   New-InboundConnector -Name "Only through Gantry" -ConnectorType Partner -SenderDomains * `
     -RestrictDomainsToIPAddresses $true -SenderIpAddresses <public address of Gantry>
   ```

3. **Show Microsoft's filter who really sent it.** Otherwise it takes Gantry for the sender of everything, and good mail ends up as spam:

   ```powershell
   Set-InboundConnector -Identity "Only through Gantry" -EFSkipLastIP $true
   ```

   If a spam filter stands in front of Gantry, name the addresses of both with `-EFSkipIPs` instead. Try it with a few people first (`-EFUsers`).
4. **Point the MX record** at Gantry, or at the spam filter in front of it.

When Gantry removes something from a message, its DKIM signature does not match any more. Step 3 is what helps Microsoft 365 with that. A message in which nothing has to change arrives as it was, with its signature.

**Do not send mail from Microsoft 365 to Gantry and back.** [Microsoft advises against it](https://learn.microsoft.com/en-us/defender-office-365/mdo-integrate-security-service#integration-via-in-and-out-mail-routing): what comes back counts as new mail from an unknown sender.

## What happens to a message

| Message | What the sender's server hears | Where it is |
| :--- | :--- | :--- |
| Nothing to change | `250` | Delivered as it came |
| Active content that can be taken out, such as a script in a web page, a link, or a form | `250` | Delivered, with cleaned attachments |
| Malware, macros, a marking that is too high, sensitive data, a locked or damaged file, or one that cannot be cleaned | `550`, with a number and the kind of reason | **Held.** The recipient does not get it, and most senders get a notice from their own server |
| The antivirus or your mail server does not answer | `451` | With the sender, whose server tries again for some days. Nothing is lost, and nothing gets in unchecked |

**When a message is held,** reviewers see it under **Transfers**, with the reasons. What they see is the attachment that was the problem, or the text.

**If they approve it, Gantry sends the mail on** to everybody it was for. The whole mail is checked again first. An approval covers only the problems that were listed, for exactly that part. If anything else is found, in that part or in another one, the mail is held again, and the transfer has a link to what has to be decided next. Text that is there twice, as plain text and as a page, is approved once if both have the same numbers and words in them. If your mail server does not answer, Gantry tries again for up to five days. The transfer and the audit log (`smtp.gateway.release`) say what became of it.

- A part with a problem that is still in it, such as a tax file number or a marking that is too high, can only be approved by an administrator, with **Urgent override**, if the policy allows that.
- **A part is cleaned if that is possible.** If it is not, the mail is held for that too, and goes as it came only if somebody approves that as well.
- **There are 30 days to decide.** After that the mail expires, and has to be sent again.
- If your mail server refuses one of several recipients for good, the others still get the mail, and the transfer names who did not.
- **The sender has already heard that the mail was refused.** They may send it again another way, so that it arrives twice.
- Mails that were held before version 0.1.0 cannot be sent on. Download the part, or ask for the mail again.

### Sensitive data

The profile `email-gateway` refuses messages with card numbers, tax file and Medicare numbers, and keys. ABNs, ACNs, and BSBs are fine: they are on every invoice.

That is meant for mail that leaves. If Gantry stands in front of people who are supposed to get such numbers, such as payroll or a health service, have them reported instead: under **Gatekeeper**, edit the profile `email-gateway`, and set **Sensitive data** to **Report only, even what the policy blocks**.

## A mail did not arrive

1. **Ask the sender for the error message.** It says whether Gantry held the mail (with an ID), refused it, or asked to try again.
2. **Held:** find the ID, or the subject, under **Transfers**. A reviewer decides.
3. **Refused, or try again:** open **System → Status → Connections**. Under **Mail gateway**, **Turned away** and **Last problem** say what the newest one was, such as a domain that is not yours, or a mail server or antivirus that does not answer. The log has every one (`mail refused`, or `SMTP gateway processing error`).
4. **Nothing at all:** the mail never reached Gantry. Look at the server in front of it.

Gantry keeps nothing of a mail that it refused.

## Try it

[`scripts/acceptance-test.py`](../scripts/acceptance-test.py) sends its harmless samples as mails:

```bash
python3 scripts/acceptance-test.py --smtp gantry.agency.gov.au:2525 \
  --mail-from tester@example.org --mail-to test@agency.gov.au
```

It needs no account in Gantry. Look into the mailbox afterwards: the script says how many messages have to be there, and the web page in one of them must not have its script any more. Then

1. send some real messages with the files that you usually get, and open them,
2. stop the antivirus and send one: the sender has to get `451`,
3. stop the mail server behind Gantry and send one: `451` too.

Let a few people use it for a week or two before you turn it on for everybody, and look at what was held each day.

## Limits

- Messages of up to 25 MiB, which is about 18 MB of attachments, because attachments grow by a third inside a mail. 100 recipients, and 64 connections at once.
- One Gantry is one server. While it is down, senders keep their mail and try again.
- Mail that is encrypted from end to end (S/MIME, PGP) cannot be checked, and is held.
- No SMTPS on port 465, and no sign-in for senders.
