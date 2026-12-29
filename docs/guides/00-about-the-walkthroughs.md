# About the walkthroughs

These guides take you through one task at a time. Each one tells you what to click and what you will see. You do not need to know Gantry before you start.

Gantry checks files before they move from one place to another. It looks for malware, takes active content out of files, looks for protective markings and sensitive data, and asks a person to decide when a rule says so.

## Which guide do I need?

| Your role | What you do | Read these first | Read these when you need them |
| --- | --- | --- | --- |
| **Staff member** | You need a safe copy of a file, or you send files | [01](01-getting-started.md), [03](03-clean-a-file.md), [04](04-send-a-file.md) | [06](06-partners-and-shares.md), [07](07-usb-drives-and-visitor-stations.md) |
| **Reviewer** (role **Approver**) | You decide about files that are held | [01](01-getting-started.md), [04](04-send-a-file.md), [05](05-review-held-files.md) | [06](06-partners-and-shares.md), [10](10-look-back-and-hunt.md), [13](13-email-and-web-gateways.md) |
| **Administrator** | You set up Gantry, its accounts, and its rules | [01](01-getting-started.md), [02](02-administrator-setup.md), [08](08-policies-and-profiles.md) | [07](07-usb-drives-and-visitor-stations.md), [11](11-scan-cloud-storage.md), [13](13-email-and-web-gateways.md) |
| **Auditor** | You check that the rules were followed | [01](01-getting-started.md), [12](12-monthly-log-check-and-audit.md) | [05](05-review-held-files.md), [10](10-look-back-and-hunt.md) |
| **SOC analyst** | You find out whether a file is malicious | [01](01-getting-started.md), [09](09-investigate-a-file.md) | [10](10-look-back-and-hunt.md), [11](11-scan-cloud-storage.md) |

One person can have more than one role. Nobody can approve a file that they sent, whatever roles they have.

## What you need

- The address of your Gantry. Ask your administrator.
- A username and a password, or an account with your organisation's single sign-on.
- A current web browser. For USB drives you need Chrome or Edge.
- For most accounts, a second factor: a passkey, a security key, or an authenticator app on your phone.

## How to read a guide

- Each step starts with a short instruction in **bold**. In the rest of the step, words in **bold** are the words on the screen. Look for exactly these words.
- **Transfers → Quarantine** means: open the page **Transfers**, and then the tab **Quarantine**.
- Words in `this type` are something to enter, a name, or a message.
- If you do not see a button that a guide names, your account may not have the role for it. Each guide says who it is for.
- The pictures show an example. The names and markings on your screen will be different.

## Markings in these guides

A marking says who may see a file. Your organisation uses one of two sets, from lowest to highest:

| Set | Markings |
| --- | --- |
| Traffic Light Protocol (TLP) | `TLP:CLEAR`, `TLP:GREEN`, `TLP:AMBER`, `TLP:AMBER+STRICT`, `TLP:RED` |
| Australian Government | `OFFICIAL`, `OFFICIAL: Sensitive`, `PROTECTED`, `SECRET`, `TOP SECRET` |

Your **clearance** is the highest marking that you may see in Gantry. Files above it are not shown to you.

## All guides

| Guide | What you will do |
| --- | --- |
| [01 Getting started](01-getting-started.md) | Sign in, set up a second factor, and find your way |
| [02 Administrator setup](02-administrator-setup.md) | Prepare a new Gantry for real work |
| [03 Clean a file](03-clean-a-file.md) | Get a safe copy of one file |
| [04 Send a file](04-send-a-file.md) | Send a file to another system |
| [05 Review held files](05-review-held-files.md) | Approve or reject what others sent |
| [06 Partners and shares](06-partners-and-shares.md) | Exchange files with people who have no account |
| [07 USB drives and visitor stations](07-usb-drives-and-visitor-stations.md) | Check a drive, and copy clean files to another one |
| [08 Policies and profiles](08-policies-and-profiles.md) | Set the rules for files |
| [09 Investigate a file](09-investigate-a-file.md) | Find out whether a file is malicious |
| [10 Look back and hunt](10-look-back-and-hunt.md) | Find files that went out, or that match a new rule |
| [11 Scan cloud storage](11-scan-cloud-storage.md) | Scan buckets and containers |
| [12 Monthly log check and audit](12-monthly-log-check-and-audit.md) | Check the record of transfers |
| [13 Email and web gateways](13-email-and-web-gateways.md) | Watch the gateways, and deal with held mail |

## More detail

These guides cover the usual way. The [reference](../reference/README.md) has every page, setting, and message.
