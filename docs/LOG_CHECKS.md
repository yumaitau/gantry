# Checking the log of transfers

Somebody has to look at what went through a gateway, and not only when something has happened. The Information Security Manual asks for that every month: for a part of the log, and on SECRET and TOP SECRET systems for all of it (ISM-1294 and ISM-0660). Every three months, a sample has to be compared with the rules (ISM-1523).

Under **Transfers**, **Log checks**, Gantry does the part that a computer can do, and leads people through the rest.

## A check

1. An auditor or administrator clicks **Start the check**. It is about all transfers since the last check, so that no day is left out.
2. Gantry compares each of them with the audit log.
3. People look at those that stand out, and at some that chance picks: one in ten, at least 10, and at most 100. They can also choose to look at all of them.
4. For each transfer, somebody says whether it went **As it should be** or is **Not right**. Whoever sent it, set up its share or connector, or decided about it cannot say so. Somebody else has to. If something does not fit, they have to write down why it is right all the same. Whoever judged a transfer can change that until the check is finished, and nobody else can.
5. When all are looked at, one of them finishes the check. They write down what happens about what was wrong, and whether the changes to the rules were right. Nothing in the check can be changed after that.

The tab says **due** if there are transfers that nobody checked for 31 days.

## What Gantry compares

| Gantry looks for | Because |
| --- | --- |
| An audit log that was changed, or entries that could not be written | Nothing else in the check counts then. Each entry has the hash of the one before. |
| A transfer in the audit log whose record is gone | Somebody deleted it. |
| A released file that the audit log does not know | Somebody could have put it into the database. |
| Another file, another cleaned file, or another marking of the file or its destination than in the audit log | The record was changed afterwards. |
| Decisions that the audit log does not have | An approval was added to the record. |
| A held file that left with too few approvals | The rules were not followed. |
| Somebody who approved their own transfer | The same |
| A file that is marked higher than where it went | The same, unless an administrator made an exception |
| Another date than in the audit log, by more than an hour | Somebody moved the transfer to another month |

A transfer that was rejected and then **put back for review** also always has to be looked at.

An exception by an administrator (**Urgent override**) is allowed, but always has to be looked at. The check also lists every change to transfer, cleaning, and DLP policies and to Gatekeeper profiles in that time: who made it, and what each setting was before and after. The audit log leaves out words and patterns that a policy looks for, so the check says only that they changed.

The check keeps what Gantry knew about a transfer when it started. If the record is changed later, the check still says what people judged.

## The same comparison at each hand-out

Gantry does not wait for the monthly check with this. Each time that a file is about to leave, by a download, a link for a partner, a connector, a drive, or an approved mail, it compares the record of that transfer with the audit log: the file, the cleaned copy, the markings that were declared for it and its destination, who decided what, and whether it was released at last. If the record says something that the log does not:

- Nothing leaves. People read `The record of this transfer does not fit the audit log, so Gantry does not hand the file out.` Partners only read that the file is not available any more.
- The administrators get a mail, once for each transfer until the next restart. The audit log has `transfer.record_changed` with what is different, and the log of the server an error.

This cannot come from working with Gantry. Somebody has written to the database in another way. Stop Gantry, keep a copy of the data folder, find out who can write to it, and look at all transfers with a check of **All of them**. If the file was fine, have it sent again.

Files that came through a diode under version `0.1.0` have a shorter entry: only the channel, the name, and the file. Gantry compares these, and cannot tell whether somebody has changed the markings in the record. If that matters to you, have such files sent again.

## The report

Under **Earlier checks**, open one and click **Signed report**. That gives two files: the check as JSON, with every transfer that was looked at, by whom, and what they said, and its Ed25519 signature with the public key. Keep both for an assessment. Somebody who is not cleared for every transfer in the report cannot have it. To check the signature later, you need OpenSSL 3. The `openssl` that comes with macOS is LibreSSL and cannot do it: `brew install openssl@3`, and use `$(brew --prefix openssl@3)/bin/openssl`.

```bash
jq -r .public_key_pem lc-0123456789ab.signature.json > gantry.pem
jq -r .signature_b64 lc-0123456789ab.signature.json | base64 -d > check.sig
openssl pkeyutl -verify -pubin -inkey gantry.pem -rawin -in lc-0123456789ab.json -sigfile check.sig
```

It says `Signature Verified Successfully`. If a single letter was changed, it says `Signature Verification Failure`. Put the names of your own files in the place of those in the example.

Compare the public key with one that you got from your Gantry in another way: the button **Public key** under **Transfers → Report** saves it. If you give the report to somebody outside, give them the key too, and compare its fingerprint by phone, all of it: the beginning of such keys is always the same. Both of you get it with `openssl pkey -pubin -in gantry.pem -outform DER | openssl dgst -sha256`, with the same OpenSSL as above. They need no account.

The [report about a partner](guides/12-monthly-log-check-and-audit.md#show-what-went-to-a-partner) is signed in the same way. Its signatures end in `.signature.json`: one for the `.json`, and one for the `.signed.csv`. Do not open and save the spreadsheet in Excel before you check it, because that changes the file. If you get it from the API, save `payload` without a new line at the end, with `jq -j` and not `jq -r`, or the signature does not fit.

**What somebody from outside needs to believe it:** the report, its signature, the public key from another source than the report, and a copy of the audit log for that time from a system that the administrators of Gantry cannot change. Keep exports there each month. What was never kept elsewhere can only be checked with Gantry's own word.

## What it does not do

- It finds changes to the record by comparing it with the audit log, also at each hand-out. Somebody who can write to both, and who works out the hashes of all later entries again, is not found. Nor is somebody who makes an administrator of themselves in the database, and then releases a file in the usual way: that is in the log as any other release. Send the audit log to another system (**System → Status → Connections**), which that person cannot change.
- A record that somebody deletes after its check is not found by the next one. The audit log still has the transfer, and so has the report if somebody looked at it.
- Up to version 0.1.0-rc.2, files that a connector or a share brought in and that were held had no entry of their own in the audit log. If the record of one from that time was deleted, no check finds that.
- It does not know whether a transfer made sense. That is what people look for: does this person send such files, to there, at that time?
- Mail that went through the mail gateway without being held, and files that the ICAP gateway let through, are no transfers. They are under **Look back**. Mails are in the audit log too, and of web traffic, only refused uploads.
- It is no replacement for reading the audit log when something has happened.
