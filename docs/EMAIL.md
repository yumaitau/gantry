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
- **With Docker Compose,** the settings go under `environment` of the service in `docker-compose.override.yml`, and the port has to be opened there. In the file `.env`, they have no effect, and Gantry starts without a mail gateway:

  ```yaml
  services:
    gantry:
      environment:
        GANTRY_SMTP_BIND: "0.0.0.0:2525"
        GANTRY_SMTP_UPSTREAM: "mail.agency.gov.au:25"
        GANTRY_SMTP_ALLOWED_DOMAINS: "agency.gov.au"
      ports:
        - "25:2525"
  ```

  Look whether **Status → Connections** has the **Mail gateway** before you lead mail to it.
- **Check `GANTRY_SMTP_ALLOWED_DOMAINS` twice.** With a typing mistake there, senders get `550`, which is final, and all mail comes back to them. A wrong `GANTRY_SMTP_UPSTREAM` only delays mail (`451`).
- **Check the names of the settings.** Gantry warns in its log about a name that is one or two letters from a real one.
- **Do not forget `GANTRY_SMTP_CLASSIFICATION`.** Without it, everything marked higher than the lowest level is held, which includes `OFFICIAL: Sensitive`.
- **Let only your spam filter or mail server connect** to the port, in the firewall. The gateway has no passwords.
- **Give every approver an email address and enough clearance.** Gantry then mails them when mail is held, if [notifications](reference/CONFIGURATION.md#gantry_notify_smtp_addr-and-gantry_notify_smtp_from) are set up. With the clearance `TLP:CLEAR` and `GANTRY_SMTP_CLASSIFICATION=TLP:AMBER`, they see no held mail at all.
- If all mail comes from one address, such as that of your spam filter, set `GANTRY_SMTP_CONNECTIONS_EACH=0`. Otherwise it may have only 20 connections at once.

All settings are in the [reference](reference/CONFIGURATION.md#10-built-in-smtp-email-gateway). **Status** shows whether the gateway runs, and what became of the messages.

### Exchange Server or Postfix

Let the server or filter that gets your mail from the internet send it to Gantry instead of to the mailbox server, and name the mailbox server in `GANTRY_SMTP_UPSTREAM`. In Exchange, make a receive connector that accepts mail from Gantry's address, and nothing else from outside. In Postfix, `relayhost = [gantry.agency.gov.au]:2525` on the server in front does it.

**To go back** to how it was before, without losing a mail:

1. **Turn the route around first.** Let the server in front send to the mailbox server again. Leave Gantry running.
2. **Decide about the held mails.** **Overview** says how many wait for a decision. After Gantry is gone, nobody can send them on.
3. **Wait until nothing is left for the mail server.** **Overview** then no longer says that approved mails wait. If your mail server was away and works again, click **Send now** in the mail, or restart Gantry, which tries all of them at once. The metric is `gantry_transfers_waiting{for="mail_server"}`.
4. **Then stop Gantry.** Keep its data for as long as your rules ask, for the record.

### Microsoft 365

**Nobody has tried this with a real tenant yet.** It follows Microsoft's instructions for [a service in front of Microsoft 365](https://learn.microsoft.com/en-us/exchange/mail-flow-best-practices/manage-mail-flow-using-third-party-cloud) and for [enhanced filtering](https://learn.microsoft.com/en-us/exchange/mail-flow-best-practices/use-connectors-to-configure-mail-flow/enhanced-filtering-for-connectors), as they were in December 2026. Try it with a domain of its own first.

```mermaid
flowchart LR
  A[Senders on the internet] -->|MX record| B[Gantry]
  B -->|encrypted, port 25| C[Microsoft 365<br/>filters as usual]
  C --> D[Mailboxes]
  A -. refused by the connector .-> C
```

**You need** the role Exchange Administrator, [Exchange Online PowerShell](https://learn.microsoft.com/en-us/powershell/exchange/connect-to-exchange-online-powershell), a fixed public address for Gantry, and port 25 open in both directions. Many cloud providers block port 25 to the outside until you ask.

1. **Write down how it is now:** the MX record of the domain, and `Get-InboundConnector | Format-List`. You need both to go back. Set the time to live of the MX record to 5 minutes, a day before.
2. **Let Gantry send to Microsoft 365.** The name is the one that the admin centre shows as the MX of your domain:

   ```bash
   GANTRY_SMTP_UPSTREAM=agency-gov-au.mail.protection.outlook.com:25
   GANTRY_SMTP_UPSTREAM_TLS=true          # Microsoft's certificate is from a public authority: no GANTRY_SMTP_UPSTREAM_CA
   GANTRY_SMTP_ALLOWED_DOMAINS=agency.gov.au
   ```

3. **Try it before anything changes.** Send the [samples](#try-it) to Gantry. The harmless ones have to be in the mailbox, or in its junk folder.
4. **Show Microsoft's filter who really sent a mail.** Otherwise it takes Gantry for the sender of everything, and good mail ends up as spam. Begin with a few people. This counts only for mails of which all recipients are in the list:

   ```powershell
   New-InboundConnector -Name "Only through Gantry" -ConnectorType Partner -SenderDomains * `
     -SenderIpAddresses <public address of Gantry> -RequireTls $true
   Set-InboundConnector -Identity "Only through Gantry" -EFSkipLastIP $true -EFUsers "lee@agency.gov.au","kim@agency.gov.au"
   ```

   If a spam filter stands in front of Gantry, name the public addresses of both instead: `-EFSkipLastIP $false -EFSkipIPs <address>,<address>`.
5. **Take away old exceptions.** A mail flow rule that lets mail pass the spam filter (SCL -1) would turn Microsoft's filter off for everything that comes through Gantry.
6. **Point the MX record** at Gantry, or at the spam filter in front of it. The SPF record stays as it is, as long as your own mail still leaves through Microsoft 365.
7. **Check it.** Send a mail from outside. Its headers have `X-Gantry-Gateway`, and `X-MS-Exchange-ExternalOriginalInternetSender` with the address of the real sender. If the second is missing, step 4 does not work.
8. **Close the way around Gantry,** when all mail comes through it. Until then, anybody can still send to Microsoft 365 directly:

   ```powershell
   Set-InboundConnector -Identity "Only through Gantry" -RestrictDomainsToIPAddresses $true
   Set-InboundConnector -Identity "Only through Gantry" -EFUsers $null      # for everybody
   ```

   Then try the way around, from a computer that is not Gantry. It has to be refused.

**To go back,** first run `Set-InboundConnector -Identity "Only through Gantry" -Enabled $false`, and then set the MX record to its old value. In the other order, Microsoft 365 refuses mail in between.

| What you see | Likely reason |
| :--- | :--- |
| Good mail is in the junk folder | Step 4 or 5. Look for the header of step 7. |
| Mail from one sender is still quarantined after Gantry cleaned it | Its DKIM signature does not match any more, and Gantry does not add an ARC seal. Allow the sender in the [spoof report](https://learn.microsoft.com/en-us/defender-office-365/tenant-allow-block-list-email-spoof-configure) of Microsoft 365. |
| Gantry says `Could not ask the mail server` | Port 25 to the outside is blocked, or the name in step 2 is wrong |
| Senders get `550 5.7.51` from Microsoft | They still use the old MX record. That ends when its time to live is over. |

Check DKIM at the receiving server. MIME rebuilding can change the signed body even if no attachment needs cleaning.

**Do not send mail from Microsoft 365 to Gantry and back.** [Microsoft advises against it](https://learn.microsoft.com/en-us/defender-office-365/mdo-integrate-security-service#integration-via-in-and-out-mail-routing): what comes back counts as new mail from an unknown sender.

### Mail that leaves

Gantry can also check what your people send, for example for tax file numbers. Use a second Gantry for that, or one that gets only outgoing mail: the settings count for all mail of a gateway. Let your mail server send to it as its smart host, set `GANTRY_SMTP_UPSTREAM` to the server that sends to the internet, `GANTRY_SMTP_ALLOWED_DOMAINS=*`, and `GANTRY_SMTP_CLASSIFICATION` to the highest marking that may leave. **Let nobody but your mail server connect,** or it is an open relay.

## What happens to a message

| Message | What the sender's server hears | Where it is |
| :--- | :--- | :--- |
| No attachment needs cleaning | `250` | The next server accepted the message. Gantry adds gateway headers and may still rebuild the MIME body. |
| Active content that can be taken out, such as a script in a web page, a picture that tells the sender who opened the mail, or a form that sends a password to somebody. Links in the text of a mail stay, those in attached PDF and Office files go: [what happens to each kind of file](FILE_KINDS.md) | `250` | Delivered, with cleaned attachments |
| Malware, macros, a marking that is too high, sensitive data, a locked or damaged file, or one that cannot be cleaned | `550`, with a number and the kind of reason | **Held.** The recipient does not get it, and most senders get a notice from their own server |
| Temporary processing failure, such as a retryable scan error | `451` | The sending server decides when to retry and when to give up. Check its queue and retry period. |

**When a message is held,** reviewers see the reason and the affected attachment or text under **Transfers**. The menu and **Overview** show the waiting count even if outgoing mail is off. With outgoing mail configured, reviewers with an email address get a notice at most once every 15 minutes.

Gantry can rebuild a multipart message even when its parts are unchanged. It removes text outside the parts unless it recognises a standard MIME preamble. It can also convert text to UTF-8.

### What happens to held mail

```mermaid
stateDiagram-v2
  [*] --> Held: Gantry refuses the mail, and the sender is told
  Held --> Rejected: a reviewer rejects it
  Held --> Expired: nobody decides for 30 days
  Held --> Waiting: approved, and checked again
  Waiting --> Delivered: your mail server took it
  Waiting --> Held: something else was found
  Waiting --> Failed: refused, or no answer for 5 days
```

**After final approval, Gantry checks the whole message again before attempting delivery.** An approval covers only the problems that were listed, for exactly that part. If anything else is found, in that part or in another one, the mail is held again, and the transfer has a link to what has to be decided next. Text that is there twice, as plain text and as a page, is approved once if both have the same numbers and words in them. If your mail server does not answer, Gantry tries again after 2, 4, 8, 16, 32, and 64 minutes, and then about each hour, for up to five days. After a restart, it tries at once. **Send now** in the transfer does that too, also for a mail that Gantry has given up. The transfer and the audit log (`smtp.gateway.release`) say what became of it.

- **Most held mails need an administrator.** A part with a problem that is still in it can only be approved by an administrator, with **Urgent override**, one by one, if the policy allows that. That is so for sensitive data, macros, locked archives, a marking that is too high, and unknown kinds of files. Approvers can decide about the rest, and can reject everything. Plan who does it on a normal day.
- **A part is cleaned if that is possible.** If cleaning fails, the message is held. Sending that part without cleaning requires approval where the policy permits it.
- **There are 30 days to decide.** After that the mail expires, and has to be sent again.
- **A mail that says twice who wrote it, or what it is about, and not the same,** is held and cannot be approved. The reviewer would see one, and the mail program of the recipient could show the other.
- **Text before the first and after the last part of a mail is taken out.** No mail program shows it, and a program could read it.
- If your mail server refuses one of several recipients for good, the others still get the mail, and the transfer names who did not.
- **The sender has already heard that the mail was refused.** They may send it again another way, so that it arrives twice.
- **If Gantry is killed at the very moment** when your mail server has taken the mail, and Gantry has not noted that yet, it sends the mail once more after the start. Better twice than never. Both have the same `Message-ID`, and many mail servers show only one.
- **It can be taken back** as long as it waits for your mail server: open the transfer, and click **Take back the release**.
- Mails that were held before version 0.1.0 cannot be sent on. Download the part, or ask for the mail again.

### Sensitive data

The profile `email-gateway` refuses messages with card numbers, tax file and Medicare numbers, and keys. ABNs, ACNs, and BSBs are fine: they are on every invoice.

That is meant for mail that leaves. If Gantry stands in front of people who are supposed to get such numbers, such as payroll or a health service, have them reported instead: under **Gatekeeper**, edit the profile `email-gateway`, and set **Sensitive data** to **Report only, even what the policy blocks**.

## A mail did not arrive

1. **Ask the sender for the error message.** It says whether Gantry held the mail (with an ID), refused it, or asked to try again.
2. **Held:** find the ID, or the subject, under **Transfers**. A reviewer decides.
3. **Refused, or try again:** open **System → Status → Connections**. Under **Mail gateway**, **Turned away** and **Last problem** say what the newest one was, such as a domain that is not yours, or a mail server or antivirus that does not answer. The log has every one (`mail refused`, or `SMTP gateway processing error`).
4. **`everything to and from … is stopped`** under **Status → Connections**: somebody [stopped the partner](guides/06-partners-and-shares.md#a-partners-mailbox-was-taken-over). The sender got `550 5.7.1 Mail between these addresses is stopped for now`. An administrator lets them back in.
5. **Nothing at all:** the mail probably never reached Gantry. Look at the log of the server in front of it. Two things leave no trace in Gantry, and the other server has them in its log: a connection that broke off in the middle of a mail, and `421 Too many concurrent connections`. After that, the server tries again by itself. If it happens often because one server opens many connections, set [`GANTRY_SMTP_CONNECTIONS_EACH`](reference/CONFIGURATION.md) higher. Gantry takes 64 connections in all, which cannot be changed: let the server in front of it open fewer at once.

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
- **Gantry knows a sender only by the address in the mail.** Nobody can approve a mail from the address in their account, but somebody can send one with a false address and then approve it, if your mail server lets them. Let your mail server refuse addresses that are not the sender's own, and for high markings use a policy with two approvals.
- Sensitive data is looked for in the subject, the text, the names of files, and the files. It is not looked for in the technical header lines that programs write.
