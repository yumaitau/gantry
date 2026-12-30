# Guide 10: Look back and hunt

At the end of this guide, you can answer two questions. Did a malicious file go out through Gantry, and who got it? And which files that Gantry still has match a new rule?

## Who this is for

- **Look back:** approvers, auditors, and administrators. Others do not see it in the menu.
- **Hunt:** everybody with an account. You find only files that you may see. Without a special role, you see only your own transfers.

## Before you start

- For **Look back**, have the text of an advisory with hashes, if there is one. A hash is a long number that stands for one exact file.
- For **Hunt**, have a YARA rule. YARA is a language that describes what malware looks like. Your SOC or your threat intelligence provider has such rules.
- Know the limits. Look back knows what went out since Gantry keeps track, normally for one year. Hunt searches only files that are still stored.

| | Look back | Hunt |
| --- | --- | --- |
| You have | A hash | A rule |
| You learn | Who got the file | Which stored files match |
| It looks at | The record of what went out: transfers, mail, web, and shares | The contents of submissions and transfers |

## Steps

### Deal with a finding in Look back

Gantry compares what went out with the badlist and with later scans. If a file turns out to be malicious, it makes a finding. A number next to **Look back** in the menu says how many wait.

1. **Open Triage → Look back.** Read the list **To deal with**.
2. **Read who got it.** The first line says one of these:

| It says | What it means |
| --- | --- |
| `2 receivers got the malicious file: …` | They have it. Act now. |
| `It is not known what 1 receiver got: …` | They got a changed copy. Treat it as malicious until you know more. |
| `Only cleaned copies went out, to …` | The malicious file is in none of them. |

3. **Open the list of deliveries** under the finding. It shows **To**, **What they got**, **When**, **How**, and **From**.
4. **Tell the receivers.** Click **Copy details**, and paste the text into your message. Ask them to delete the file, and to say whether somebody opened it. Gantry does not tell receivers by itself.
5. **Write down what was done.** Click **Mark as dealt with**. Under **What was done?**, say who was told and what they answered. Click **Mark as dealt with** again.

Gantry has already stopped the file. Nobody else can download it, also not through a share.

### Look into many files from one person

If somebody sends out 200 files or more within a day, reviewers get a mail, and **Look back** has an entry under **Many files from one person**. That can be the end of a project, or somebody's last week.

1. **Open the entry.** It lists who got the files, and their names, markings, and times.
2. **Ask the person or their manager.** Do not ask only the person if you doubt them.
3. **If it is right,** write what it was, and click **I have looked into it**. Counting begins again.
4. **If it is not right,** ask an administrator to turn off the account under **Users**. That ends its links too. Then take back the releases, see [Guide 05](05-review-held-files.md#take-back-a-release).

You cannot close an entry about yourself. Your administrator can [change the number, and let further files wait](../reference/CONFIGURATION.md#--many-files--gantry_many_files).

### Check an advisory

6. **Go to Did these files go out?** It is on the same page. **Check hashes** at the top takes you there.
7. **Paste the whole advisory** into **Text with hashes**. Gantry picks out up to 1,000 SHA-256, SHA-1, and MD5 hashes by itself.
8. **Click Check hashes, and read the answer.** It says how many of the files went out, and since when Gantry has a record. It also names hashes that look cut off. Those were not checked.

### Hunt with a rule

9. **Open Detection → Hunt.**
10. **Paste the rule** into **YARA rules**. To see how a rule is written, click **Insert an example**.
11. **Choose the Files:** **Last 7 days**, **Last 30 days**, **Last 90 days**, **Last year**, or **All that are stored**.
12. **Click Start hunt.** One hunt runs at a time. **Stop** ends it and keeps what it found. A hunt blocks nothing.
13. **Read the first lines.** They say how many files match. If some files could not be searched, they say that too. Such a file can still match.
14. **Go through the matches.** Each has its name, the text that the rule matched, and where it came from. Click the name to open it.
15. **See whether a match went out.** Reviewers and auditors can see `It went out once.` Click **See who got it** to go to **Look back**.

### Use what you learned

16. **If the matches are malicious,** click **Copy hashes**. An administrator can add them under **Detection → Badlist**, with **Add entry**. Gantry then also checks what went out before.
17. **If the rule is good,** an administrator can click **Save as signature**. From then on, it checks every new file. If the rule found many harmless files, make it narrower first. Use **Edit and hunt again**.

## What good looks like

- Under **To deal with**, you see `None of the files on record is known to be malicious.`, or all findings have a note about what was done.
- For an advisory, you can say: none of these files went out since this date. Or: these receivers got it, and they know.
- A hunt ended with a clear number, and you read what it could not search.

## If something goes wrong

| What you see | What to do |
| --- | --- |
| There is no **Look back** in the menu | You need the role **Approver**, **Auditor**, or **Administrator**. |
| `Gantry is set to remember nothing …` | The server setting `GANTRY_LOOK_BACK_DAYS` is 0. Ask your administrator. |
| `… somebody with a higher clearance than yours.` | There are findings that you may not see. Tell somebody with that clearance. |
| `There is no SHA-256, SHA-1, or MD5 hash in this text.` | Copy the hashes again. A hash has 64, 40, or 32 digits. |
| A finding is wrong, because the file is harmless | An administrator puts the SHA-256 of that file on the safelist. People can then get it again. |
| The rule is refused | It has a mistake, and the message says where. Gantry does not have all YARA modules. |
| `There are more files. Only the latest were searched.` | Choose a shorter time. |
| `… could not be searched, because Gantry does not have the contents any more.` | The files were deleted after their time. Nobody can search them now. |

What these pages do not do: Look back cannot get a file back from somebody who has it. Hunt does not search cloud storage, and Gantry forgets a hunt after 30 days.

## Next

- [Guide 09: Investigate a file](09-investigate-a-file.md)
- [Guide 11: Scan cloud storage](11-scan-cloud-storage.md)
- [Guide 12: Monthly log check and audit](12-monthly-log-check-and-audit.md)
- All details: [Look back](../reference/console/look-back.md), [Hunt](../reference/console/hunt.md), [Signatures](../reference/console/signatures.md), [Badlist and safelist](../reference/console/lists.md)
