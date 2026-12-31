# Guide 12: Monthly log check and audit

At the end of this guide, you have checked the transfers since the last check, written down what you found, and saved a signed report. You can also find an entry in the audit log, and show an inspector what went to a partner.

## Who this is for

Auditors and administrators. An auditor is the better choice, because nobody can judge a transfer that they sent, sponsored, or decided about.

## Before you start

- You need the role **Auditor** or **Administrator**.
- You need a clearance for everything that goes through Gantry. Transfers above your clearance have to be judged by somebody else, and you cannot save the report without it.
- To read the audit log as an auditor, you need the highest clearance.
- Know what is normal: who sends files, to where, and when. Gantry cannot know that.
- For SECRET and TOP SECRET systems, the Australian Information Security Manual asks for a look at **all** transfers every month.

## Steps

### Start the check

1. **Open Clean & transfer → Transfers, and then the tab Log checks.** If it says **(due)**, more than 31 days have passed. If it says **(not finished)**, a check is already open, and you go on with that one.
2. **Choose the Transfers to look at:**
   - **Those that stand out, and one in ten of the others.** Gantry picks at least 10 and at most 100 by chance.
   - **All of them.**
3. **Click Start the check.** The check covers every transfer since the last one, so no day is left out. You cannot choose a month. If you need one, use [the report](#show-what-went-to-a-partner), or the monthly report of the [API](../reference/API_REFERENCE.md), whose months are in UTC.

### Read what Gantry found

4. **Read the first two lines.** They must say `The entries of the audit log fit together.` and `All transfers fit the audit log.` If one says something else, tell your security officer before you go on. Somebody may have changed the record.
5. **Read Changes to the rules in this time.** For each change, you see who made it and what is different. Ask: did somebody approve this change, and is it still right?

### Judge each transfer

6. **Start with Stand out.** Here, something does not fit, an administrator used an urgent override, or somebody put a rejected file back for review. Then go through **Picked by chance**.
7. **Read each entry.** It says who sent the file, when, from where to where, with which markings, why it was held, and who approved it with what reason. Click the name to open the transfer in a new tab.
8. **Ask yourself these questions:**
   - Does this person normally send such files to this place, at this time?
   - Do the markings fit the names and the purpose?
   - Does the reviewer's reason say what they checked?
   - Was an override a real emergency?
9. **Click As it should be or Not right.** For **Not right**, Gantry asks what you found. It also asks for an explanation if something does not fit and you say that it is right.
10. **Correct a mistake** with **Change** next to your judgement. That works until the check is finished, and only for your own judgements.
11. **Leave the others.** Some entries say that somebody else has to look at them. Ask another auditor or an administrator to open the same page.

### Finish it

12. **Fill in What you found, and what you do about it.** Also say whether the changes to the rules were right.
13. **Click Finish the check.** After that, nobody can change it.
14. **Save the report.** Under **Earlier checks**, click the check, and then **Signed report**. You get two files: the check, and its signature. Keep both together, outside of Gantry.

### Show what went to a partner

An inspector asks: what did you give Harbour Supplies from October to December, who approved it, and can you show that nobody changed the record?

1. **Open Clean & transfer → Transfers, and then the tab Report.**
2. **Fill in Partner.** A part of the name is enough, and you can enter several with semicolons between them, such as `Fairlight; FSY`. Leave it empty for everybody. Set **Sent from** and **to**, and click **Show**. You get every file that was sent, decided about, shared, or downloaded in these days: a file from January is in the report for February if the partner took it then.
3. **Look at the other names.** People write the same partner in different ways: `Fairlight Shipyard`, `Fair Light Shipyard`, or just `FSY`. Above the table, Gantry lists **everybody else that files went to in these days**, with the number of files. These are **not in the report**. If one of them is the same partner, click it, and then **Show** again. Whoever gets the report has to know which names you looked for: the signed one says so, and lists the others too.
4. **Look since when there are records.** If the period begins before this Gantry was set up, the page says from which day it knows anything. An empty report about the time before is no proof that nothing was sent.
5. **Read the lines.** Each has when it was sent and by whom, the file, its marking and the one that it was released under, who decided and why, and whether the partner took it. **Released** alone does not say that they have it: look under **Links**. A mail says whether it was **Delivered**. `The policy let it go. No person decided.` is also an answer. People stand there with their full name and their account, also those who have left. For accounts that were deleted under version 0.1.3 or older, only the name of the account is known. A line in red does not fit the audit log: tell your security officer.
6. **Save it.** Check the partner and dates in the fields before downloading. If you changed them, click **Show** again to check the matching rows. The download buttons are below the fields. **Spreadsheet (CSV)** is for working with. **Signed report** gives four files: the report as a spreadsheet (`….signed.csv`) and as data (`….json`), each with its signature. Both have the same files, and say below or above them which names and days you looked for, and which names are left out. A court or an auditor can read the spreadsheet. **Public key** gives the key to check them with. [How to check the signature](../LOG_CHECKS.md#the-report).

![The report about a partner: what went out, under which marking, who decided, and when it was downloaded](../assets/screenshots/16-partner-report.png)

If sensitive data was found in a file, the report says so, also if the rules let the file go. In the spreadsheet, that is the column `sensitive_data`.

Some columns and words of the spreadsheet need an explanation:

| Column or word | Meaning |
| --- | --- |
| `…_utc` | Times are in UTC. The page shows the time zone of your computer, so a file from 6 January, 00:12 in Sydney is from 5 January there. |
| `left_as` | The name of the file when it left, if cleaning made another kind of file of it |
| `sha256`, `sha256_of_copy` | The checksum of the file as it was sent, and of the cleaned copy that left. Compare what the partner has with the second one, if there is one. |
| `misfits` | What does not fit the audit log. It should be empty. |
| **Release has ended** | It was released, and its time is over. Nobody can download it any more. |
| Several rows with the same `transfer_id` | One file with several links. Each link has its own row, so count the numbers in `transfer_id` and not the rows. |

**Is this the file that we sent?** Take the SHA-256 of the file that somebody shows you (`shasum -a 256 <file>`, on Windows `certutil -hashfile <file> SHA256`), and look for it in the report, or type it under [Look back](10-look-back-and-hunt.md). That works for files that Gantry has deleted long ago, because the record stays.

The report leaves out transfers above your clearance, and says how many. Mail and web traffic that nobody held is not in it. It is under [Look back](10-look-back-and-hunt.md).

**What the signature proves,** and what not: the report comes from this Gantry, and nobody changed it since. It does not prove that nobody changed the records before. For that, compare it with the copy of the audit log in your SIEM, which the administrators of Gantry cannot change.

### Look something up in the audit log

15. **Open System → Status, and then the tab Audit log.**
16. **Type a word** in the search field, and press Enter: a person, a partner, the name of a file, the ID of a transfer, or the start of an action:

| Type this | To see |
| --- | --- |
| `auth` | Signing in, second factors, and API keys |
| `transfer.review` | Decisions about held files |
| `transfer.reopen` | Rejected files that somebody put back for review |
| `transfer.links_ended` | Which links ended when somebody took a release back, and which of them had been used |
| `user` | Changes to accounts and roles |
| `share` | Links for partners |
| `change.` | Changes that two administrators made |
| `lookback` | Files that turned out to be malicious after they went out |

17. **Click a row for its details.** For a changed setting, you see the value before and after. Entries in red were refused or failed.
18. **Load older entries** goes further back. Check **CSV and table** for the search in use. Select the × beside it to clear the search. **Download CSV** saves the entries that you searched for, or all, as a table. The row `transfer.review` has the name of the file, who decided, and why.

### Check that nobody changed the log

19. **Ask the person who runs the server** to run this command there. `/data` is the data directory:

    ```bash
    gantry --data-dir /data --verify-audit-log
    ```

    It ends with exit code `0` if the entries fit together, and with `1` if somebody changed them.
20. **Compare with your SIEM.** Look up the newest entries in both. The command cannot see if somebody deleted the last entries, or wrote the whole log again. The copy in the SIEM shows that.

## What good looks like

- The tab says **Log checks** without **(due)**.
- **Earlier checks** shows your check as **All right**, or with the number of problems that you wrote down.
- Each problem has somebody who deals with it.
- The two files of the report are in your records.

## If something goes wrong

| What you see | What to do |
| --- | --- |
| There is no tab **Log checks** | You need the role **Auditor** or **Administrator**. |
| `The audit log cannot be relied on: …` | Treat it as an incident. Do not finish the check before your security officer knows. |
| `… not fit the audit log or the rules.` | Read **Does not fit** at each transfer. Ask the people who are named. |
| `A transfer above your clearance` | Somebody with that clearance has to judge it. |
| `Another auditor or an administrator has to look at …` | You are done with your part. Ask them. |
| `There was no transfer since the last check.` | There is nothing to do. |
| `Reading the audit log needs the highest clearance as well as the auditor role …` | Ask an administrator to look, or to change your clearance. |
| `… entries are missing from the audit log.` on **System status** | The server could not write them. Tell your administrator. The log of the server says what is missing. |

What the check does not cover: mail that went through without being held, and files that the web gateway let through. They are under [Look back](10-look-back-and-hunt.md) and in the audit log.

## Next

- [Guide 05: Review held files](05-review-held-files.md), for how decisions are made
- [Guide 10: Look back and hunt](10-look-back-and-hunt.md)
- [Guide 02: Administrator setup](02-administrator-setup.md), for sending the audit log to a SIEM
- All details: [Checking the log of transfers](../LOG_CHECKS.md), also for how to check the signature of a report, and [System status](../reference/console/status.md#audit-log)
