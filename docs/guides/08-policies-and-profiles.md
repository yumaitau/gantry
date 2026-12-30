# Guide 08: Policies and profiles

At the end of this guide, you understand the four kinds of rules in Gantry, and you have made one of each for a real case. You have tried them with a file before anybody depends on them.

## Who this is for

Administrators. Others can look at most of these rules, but cannot change them.

## Before you start

- Write down in one sentence what files you want to let through, from where, and to where.
- Have two test files: one that should pass, and one that should be stopped.
- If your server needs two administrators, tell the other one. Each change waits for their approval under **System → Changes**.

## How the rules fit together

| Rule | It answers | Where it is |
| --- | --- | --- |
| **Transfer policy** | Which way may files go, and who has to approve? | **Transfers → Policies** |
| **Gatekeeper profile** | Which checks does a file go through, and what happens if one fails? | **Gatekeeper → Profiles** |
| **Cleaning policy** | What is taken out of a file? | **Clean & transfer → Policies** |
| **DLP policy** | What counts as sensitive data? | **Gatekeeper → Sensitive data** |

```mermaid
flowchart TD
  A[Somebody sends a file] --> P[Transfer policy]
  A --> G[Gatekeeper profile]
  G --> C[Cleaning policy]
  G --> D[DLP policy]
  P --> R{Result}
  C --> R
  D --> R
  R --> S[Released, held, or blocked]
```

- The sender chooses a transfer policy **and** a profile. They are separate choices.
- The profile names one cleaning policy and one DLP policy.
- All of them count. A file is released only if the transfer policy and the profile both let it through.

**Two pages have "Policies" in their name.** The page in the list at the left has the cleaning policies. The tab on the page **Transfers** has the transfer policies.

## Steps

The example: a partner sends weather reports to your office. They are PDF files and spreadsheets, marked `OFFICIAL`. Your system may hold `OFFICIAL: Sensitive`. Files with macros must not come in, and nothing about "Project Wattle" may be in them. With other markings, choose those that you have.

### 1. Make the cleaning policy

1. **Open Clean & transfer → Policies, and click New policy.** Enter the **Name** `reports-in`. Under **Start with the settings of**, choose `default`. Click **Create policy**.
2. **Block macros.** Under **Microsoft Office**, set **Macros** to **Disallow**. **Allow** leaves something in, **Sanitise** takes it out, and **Disallow** blocks the whole file.
3. **Click Save policy.** Until you do, the page says **Not saved yet**.
4. **Click Try it,** and clean one of your test files with the new policy.

![The page CDR policies, with the choices Allow, Sanitise, and Disallow for each rule](../assets/screenshots/07-cdr-policies.png)

### 2. Make the DLP policy

5. **Open Clean & transfer → Gatekeeper → Sensitive data, and click New policy.** Enter the name `reports-in`, and start with the settings of `default`.
6. **Add your own words.** Under **Own rules**, click **Add rule**. In **What it finds**, enter `Project name`. In **Pattern**, enter `(?i)\bproject wattle\b`. Under **What happens**, choose **Block: refuse the file**.
7. **Click Create policy.** Then test it under **Look for sensitive data**: choose the policy, paste a sentence with the words, and click **Scan**.

### 3. Make the profile

8. **Open the tab Profiles, and click New profile.** Enter the **Profile name** `reports-in`.
9. **Fill in the checks:**
   - **Threat score from:** `500`, and **What happens then:** **Hold**. With **Hold**, a reviewer can release a cleaned copy. With **Block**, only an administrator can release the file.
   - **Sensitive data:** **As the DLP policy says**, and **Policy for sensitive data:** `reports-in`.
   - **Cleaned with:** `reports-in`.
   - **Locked archives:** **Hold**.
   - Tick **Verify true file type**, **Block type mismatch**, and **Enable CDR**.
10. **Click Save profile.**

### 4. Try it

11. **Under Try a file, choose the Profile** `reports-in`. Click **Upload file**, then **Choose file**, and then **Check file**. Nothing is stored or sent.
12. **Read the answer.** It is **Allowed**, **Cleaned**, **Held**, or **Blocked**. The table below it shows each check. Do this with the good file and with the bad one.

![The part Try a file, with the result Cleaned and one line for each check](../assets/screenshots/08-gatekeeper.png)

### 5. Make the transfer policy

13. **Open Transfers → Policies, and click New policy.** Enter the **Name** `reports-in`. Under **Start with the settings of**, choose `external-exchange`.
14. **Set the direction.** Under **Which way files may go**, tick **To a system with a higher classification** and **To a system with the same classification**. Clear **To a system with a lower classification**. Set **Highest classification of the destination** to `OFFICIAL: Sensitive`.
15. **Decide about people.** Under **Approval**, tick **Files that go to a higher classification need approval** if a person should look at each report. Set **People who have to approve**. Tick **Reviewers have to look at the content first**.
16. **Keep the three ticks** under **What has to be true of a file**: **It was cleaned**, **It has no sensitive data**, and **It is not marked higher than declared, or than the destination allows**.
17. **Limit the kinds.** Tick **Only some kinds may go through**, and choose **PDF** and **Spreadsheets**. Gantry looks at the content, and not at the name.
18. **Click Create policy.** In the table, read the column **Before release**. If it says **Weak**, it names what your policy leaves out.

### 6. Test the whole way

19. **Send both files** under **Send a file**, with the new policy and the new profile. See [Guide 04](04-send-a-file.md). The good file must do what you planned. The bad one must be held or blocked, for the reason that you expect.
20. **Tell the senders** which policy and which profile to choose.

## What good looks like

- **Try a file** gives the right answer for both files.
- The new transfer policy has no **Weak** that you did not intend.
- When you edit the DLP policy, the form names your profile. A DLP policy that no profile uses has no effect.

## When you change a rule later

- **If the change makes a rule weaker,** Gantry lists what is lost, and asks first. That is so for transfer policies, DLP policies, and profiles. A change of a pattern is listed too, because Gantry cannot tell whether it finds less.
- **It counts at once.** What leaves until you set it back stays out. If a rule was too loose for a while, see [A rule was too loose for a while](../ADMIN_GUIDE.md#a-rule-was-too-loose-for-a-while).
- **Files that wait keep the result** of the check from when they were sent. After you correct a rule, the sender sends the file again.
- **If a colleague changed the same thing** while your form was open, Gantry does not save yours over it. It says who it was. Load the page again, look at their change, and make yours.
- **The audit log** has what was changed, with the values before and after, also for the rules that come with Gantry.

## If something goes wrong

| What you see | What to do |
| --- | --- |
| Many files are held for sensitive data | **It has no sensitive data** holds a file for anything that is found, also if the DLP policy only reports it. Set kinds that you do not mind to **Allow: do not look for it**. |
| Files are held, and reviewers cannot release them | Look at the reason in [Guide 05](05-review-held-files.md#who-can-release-a-file). A file that a cleaning policy blocks has no clean copy, so only an administrator can release it. |
| `Make this policy weaker?` | Gantry lists what your change removes. Read each line. Click **Cancel** if you did not mean it. |
| A cleaning policy cannot be deleted | A profile still uses it. The message names the profile. |
| `Gatekeeper profile '<name>' not found` | Somebody deleted a profile that is still in use. Files are refused until you choose another one or make it again. |
| A pattern is refused | It has a mistake. The message says what is wrong. |
| Your change did not happen | It may wait under **System → Changes** for the other administrator. |

**Before you delete a transfer policy:** files that wait under it can no longer be approved, and files that were released under it can no longer be downloaded. **Reset** gives a policy that came with Gantry its first settings again.

## Next

- [Guide 04: Send a file](04-send-a-file.md)
- [Guide 05: Review held files](05-review-held-files.md)
- All details: [Transfer policies](../reference/console/transfers.md#policies), [Gatekeeper](../reference/console/gatekeeper.md), [Cleaning policies](../reference/console/policies.md), [Security labels](../SECURITY_LABELS.md)
