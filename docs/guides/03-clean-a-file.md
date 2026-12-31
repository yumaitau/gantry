# Guide 03: Clean a file

At the end of this guide, you have a cleaned copy of one file. Gantry takes the file apart, leaves out macros, scripts, and selected metadata, and builds a new file from the rest. You can open the copy and read a list of what was taken out.

## Who this is for

Everybody with an account. You need no special role.

## Before you start

- Have the file on your computer. Do not open it.
- If the file is locked with a password, have the password.
- Know what cleaning is not. **It does not tell you whether the file is malicious.** For that question, use [Guide 09](09-investigate-a-file.md).
- Gantry cleans PDFs, Office and OpenDocument files, web pages, pictures, video and sound, emails, archives, AI models, and more. It cannot clean programs.

## Steps

1. **Open the page.** Click **Clean & transfer → Clean file**.
2. **Add the file.** Drop it where the page says `Drop a file here, or click to choose one`. You see its name and size.
3. **Choose the policy.** The list **Policy** says how strict Gantry is:

| Policy | What it does | When to use it |
| --- | --- | --- |
| `default` | Takes out active content and selected metadata. Keeps the text and the pictures. | For most files |
| `strict` | Blocks a file that has macros, scripts, or other active content | When such a file should not be used at all |
| `permissive` | Takes out macros and scripts. Keeps links, pictures, and document details. | When you need the links or the author |

   Your administrator may have added others. The button **Policies** at the top shows what each one does.

4. **Enter the password, if the file is locked.** Use the field **File password (optional)**. This works for locked PDF, ZIP, and 7z files. Gantry does not store the password.
5. **Start.** Click **Clean file**. The button says **Cleaning…** while Gantry works.
6. **Read the result.** It appears below the form:

| Result | What it means | What to do |
| --- | --- | --- |
| **Cleaned** | Something was taken out | Go on with the next step |
| **Nothing to take out** | The file had nothing that the policy removes | Go on with the next step |
| **Blocked by the policy** | The file has something that is not allowed, or it is locked | Read **Why it is blocked** below |
| **Gantry cannot clean this kind of file** | It is a program, for example | Do not open it. Use [Guide 09](09-investigate-a-file.md). |

7. **Save the copy.** Click **Download clean file**. The copy can have another name. For example, `plan.docm` becomes `plan.docx`, because the macros are gone.
8. **See what changed.** Open the tab **What changed**. The table **Taken out** lists each thing that is not in the copy, with its place and its risk.
9. **Use the copy, and not the original.** Delete the original if you do not need it.

![The Clean file page after cleaning, with the result Cleaned, the button Download clean file, and the table Taken out](../assets/screenshots/03-cdr-disarm.png)

### If the file is an archive

Gantry cleans each file in the archive and makes a new ZIP file. **Files in the archive** shows the result for each one. If a file was left out, there can be a text file in its place that says why.

## What good looks like

- The result is **Cleaned** or **Nothing to take out**.
- The copy opens, and the text and pictures that you need are there.
- **Taken out** has nothing that you need for your work.

The value **SHA-256 after** is normally different from **SHA-256 before**. That is right. Gantry builds the file anew, so it is another file, also if nothing was taken out.

## If something goes wrong

| What you see | What to do |
| --- | --- |
| `The file is locked. Enter its password and try again.` | Enter the password in **File password (optional)**, and click **Clean file** again. |
| **Blocked by the policy**, although the password is right | Read **Why it is blocked**. If you used `strict`, ask yourself whether you need this file. If you do, try `default`. |
| The code `SYS-TOOLARGE` | The file is larger than the policy allows. Ask the sender for a smaller one, or ask your administrator. |
| The copy has lost something, such as a form, a comment, or a link | The policy takes it out. Try `permissive`, or ask your administrator for a policy that keeps it. |
| A digital signature is gone | A cleaned file is a new file, so its signature cannot be kept. Keep the original if you have to prove who signed it. |
| `CDR policy '<name>' not found` | Somebody deleted the policy. Reload the page, and choose another one. |

**Clear** takes the file away from the form, so that you can start with another one. Save the clean copy before you leave the page. Gantry does not keep it for you there.

## Next

- [Guide 04: Send a file](04-send-a-file.md), to send a file to another system
- [Guide 09: Investigate a file](09-investigate-a-file.md), if you think that the file is malicious
- [Guide 08: Policies and profiles](08-policies-and-profiles.md), for administrators who want to change a policy
- All details: [Clean file](../reference/console/clean-file.md), [Policies](../reference/console/policies.md)
