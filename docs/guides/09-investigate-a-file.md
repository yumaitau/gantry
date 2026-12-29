# Guide 09: Investigate a file

At the end of this guide, you know whether a file is malicious, why Gantry thinks so, and what is inside it. You have written your decision into the alert, so that others can see it.

## Who this is for

SOC analysts, and everybody who has a suspicious file. You need no special role. Only administrators can change the badlist and the safelist.

## Before you start

- **Do not open the file** on your own computer.
- Know its marking. Choose it when you submit the file. With a high marking, such as `TLP:RED` or `PROTECTED`, Gantry asks no outside service about it.
- If a file must not be in this Gantry at all because its marking is too high for the system, stop, and follow your incident process.
- Have the case number, if there is one.

## Steps

### Submit the file

1. **Open Triage → Submit.** On the tab **File**, drop the file, or click **Choose files**. You can add up to 64 files.
2. **Or paste something else.** The tab **URL, hash, or text** takes an address, a SHA-256, or a piece of script. Gantry does not open an address. It looks only at its text. A SHA-256 works only if Gantry already has that file.
3. **Fill in the fields.** Enter the case number in **Description (optional)**. Enter the **File password (optional)** if the file is locked. Choose the **Classification** and **Days to keep it**.
4. **Open More options if you need it.** Tick **Scan again, even if the result is known** if the rules have changed since the last scan. Tick **Raise an alert even if nothing is found** if a person should look at it in any case.
5. **Click Start analysis.** The result opens, and fills in while the scanners work.

### Read the result

![The result of a submission, with the score, the detection summary, the list of files, and the results of the scanners](../assets/screenshots/02-submission-detail.png)

6. **Look at the number at the top.** It is the highest score of a file in the submission:

| Verdict | Score | What it means |
| --- | --- | --- |
| **Safe** | Below 0 | The file is on your safelist. |
| **Info** | 0 to 99 | Nothing malicious was found. |
| **Suspicious** | 100 to 499 | Something is unusual. Read on. |
| **Malicious** | 500 to 999 | Strong signs of malware |
| **Critical** | 1,000 or more | Known malware, or several strong signs |

**Info does not prove that a file is harmless.** It means that these scanners found nothing.

7. **Check that the analysis is complete.** If the page says **Analysing**, wait. If it says that a service failed, the result can be incomplete. The tab **Errors** of the file says why.
8. **Read Detection summary.** **Heuristics** shows what gave points, and how many. **MITRE ATT&CK** names the techniques. **Indicators** has addresses, names, and commands. Click one to highlight the files that it comes from.
9. **Go through Files.** The list has the file that you sent, and what Gantry found inside it. Click the one with the highest score.
10. **Read the tabs at the right:**
    - **Results** has a part for each scanner that found something.
    - **Text** shows what a person would see, with sensitive data blacked out.
    - **Hex** and **Strings** are for a closer look.
11. **Take what you need.** **Export** saves all results, or a STIX file for a threat intelligence platform. **Download** gives you the file itself. Choose **ZIP with the password “infected”**, and open it only on a computer that is made for malware.

### Work on the alert

A submission raises an alert if its score is 500 or more, or if somebody asked for one. Your administrator can choose another number.

![An open alert, with status, priority, your verdict, labels, and indicators](../assets/screenshots/04-alerts-triage.png)

12. **Open Triage → Alerts, and click the alert.**
13. **Click Claim ownership.** Others then see that you work on it.
14. **Give Your verdict.** Click **Malicious** or **Not malicious**. This is your opinion. It does not change the score or the status.
15. **Set the Status and the Priority.** The status is **To assess**, **Triaged**, **Malicious**, or **Not malicious**. Each change is saved at once.
16. **Add Labels**, such as `PHISHING`, and click **Add**.

To change several alerts at once, tick them, and use the bar above the list.

### Search for related files

17. **Press `/`, type, and press Enter.** Then choose a tab, such as **Submissions** or **Files**. These examples work:

| Query | What it finds |
| --- | --- |
| `invoice` | Everything with this word |
| `max_score:>=500` | Malicious and critical submissions |
| `sha256:e3b0c442*` | Hashes that start like this |
| `type:executable/*` | Programs |
| `labels:PHISHING` | Alerts with this label |
| `created:>now-7d` | Submissions and results of the last seven days |

The page shows up to 40 results. Make the query narrower to see others. The address of the page has your query, so you can send it to a colleague.

### Act on what you found

18. **If the file is malicious,** an administrator can click **Add to badlist** and enter a **Reason**. From then on, every file with this hash is malicious.
19. **Find out who else got it.** See [Guide 10](10-look-back-and-hunt.md).

## What good looks like

- The analysis is finished, and no service failed.
- You can say in one sentence why the file has its score.
- The alert has an owner, a status, and a label.
- If the file was malicious, its hash is on the badlist, and you checked whether it went out.

## If something goes wrong

| What you see | What to do |
| --- | --- |
| `Insufficient classification clearance` | Choose a marking within your clearance. |
| `file '<number>' not found` | Gantry does not have this file. Submit the file itself. |
| The score is 0, but you do not trust the file | Look at **Text** and **Strings**. Check on **Detection → Services** whether an antivirus is set up. Ask a colleague. |
| A harmless file has a high score | Read what gave the points. Set the alert to **Not malicious**. An administrator can put the hash on the safelist, but that turns off the scanners for this file. |
| `Submission '<number>' not found`, but a colleague can see it | It is marked above your clearance. Gantry does not tell you more. |
| There is no **Delete** | Only administrators and the person who submitted the file can delete it. |
| `unexpected token at position …` | The query has a mistake at that place. Click the question mark in the search field for examples. |

## Next

- [Guide 10: Look back and hunt](10-look-back-and-hunt.md)
- [Guide 03: Clean a file](03-clean-a-file.md), if you need the content of the file
- All details: [Submit](../reference/console/submit.md), [Results](../reference/console/submission-detail.md), [Alerts](../reference/console/alerts.md), [Search](../reference/console/search.md), [How scores add up](../reference/DETECTION_REFERENCE.md)
