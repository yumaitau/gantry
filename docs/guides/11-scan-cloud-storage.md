# Guide 11: Scan cloud storage

At the end of this guide, Gantry scans the files in an S3 bucket or an Azure container where they are. You see which files are malicious, and which have a marking that is too high for that place. Each file has a tag with its verdict.

## Who this is for

- **Administrators** add stores and start scans.
- **Everybody with an account** can read the results, within their clearance.

You also need somebody who can set permissions in your cloud account.

## Before you start

- Know the name of the bucket and its region, or the name of the container and the address of the storage account.
- Know the highest marking that this store may hold.
- Think about cost. The cloud charges for requests, and for traffic that leaves a region. Run Gantry in the same region if you can.
- **Start with reporting only.** Let Gantry move or delete files later, when you trust the results.

## Steps

### Give Gantry access

1. **Give the server a role in the cloud.**
   - **Amazon S3:** a role that may list the bucket, read files, and read and write tags. To move or delete files, it also needs to write and delete. The complete policy to copy is in [Set up Amazon S3](../STORAGE_SCANNING.md#set-up-amazon-s3).
   - **Azure:** the role **Storage Blob Data Owner** on the container, for the managed identity of the server. No smaller built-in role can write tags. To report without tags, **Storage Blob Data Reader** is enough.
2. **Without a role, use a key.** Put the secret into a server setting whose name starts with `GANTRY_MFT_`, and restart Gantry. Never type the secret into the console.

### Add the store

3. **Open Triage → Storage, and click Add store.**
4. **Say where it is.** Choose the **Kind**, and enter a **Name** that people recognise. For S3, enter the **Bucket** and the **Region**. For Azure, enter the **Container** and the **Address**. To scan only a part, fill in **Folder, or start of the names**.
5. **Say how to sign in.** Under **Signing in**, keep the role or managed identity of the server. If you use a key, choose it here. Then enter the name of the setting in **Environment variable with the secret**.
6. **Set Highest marking allowed.** A file that is marked higher counts as a data spill. Check this field twice. It starts at the lowest marking.
7. **Say when to scan.** **Scan new and changed files** starts at **Every hour**. **Scan unchanged files again** starts at **After 30 days**, because more malware is known by then.
8. **Leave the actions on reporting.** Under **What to do**, keep **Leave it, and report it** for both questions. Keep **Write the verdict on each file** ticked.
9. **Click Test connection.** It must say `Gantry can use it.` If not, the message has the reason from the cloud.
10. **Click Add store, and then Scan now.** With an interval, the first scan also starts by itself within a minute.

### Read the results

11. **Look at the numbers next to the store:** **Malicious**, **Data spill**, and **Not scanned**. A dash means that no scan has succeeded yet. Click a number to see the files. **All** and **Not scanned** are beside the search field. Open **Filter** for the other verdicts. Use the × beside a search or verdict to clear it.
12. **Read the list below.** You can choose one of these:

| Choice | What it means |
| --- | --- |
| **Malicious** | Malware was found. Click **Open** for the full report. |
| **Data spill** | The file has a marking above what the store may hold. Gantry keeps no copy of it. |
| **Suspicious** | Something is unusual. |
| **Not scanned** | Gantry cannot say anything about this file. It is too large or locked, or a scanner did not answer. The entry says why. |
| **Clean** | Nothing was found. |
| **Dealt with** | The file was moved or deleted. |

13. **Act on what you find.** For malware, go on with [Guide 09](09-investigate-a-file.md). For a data spill, report it, and follow your incident process before you move anything.

### Let Gantry act, when you are ready

14. **Click Edit in the row of the store.** Set **If a file is malicious** to **Move it to quarantine** or **Delete it**. Set **If a file is marked too high** to **Move it to quarantine**. Click **Save**, and confirm.
15. **Close the quarantine.** It is a folder in the same store, called `gantry-quarantine` unless you change it. In your cloud account, keep everybody else out of it.
16. **Let people read only clean files.** The tag `gantry-verdict` says `clean`, `suspicious`, `malicious`, `spill`, or `not-scanned`. A rule in the cloud can block every file that is not `clean`. Copy it from [The tags, and what to do with them](../STORAGE_SCANNING.md#the-tags-and-what-to-do-with-them), and try it on a test bucket first.

Without such a rule, people can open a new file before Gantry has scanned it.

## What good looks like

- The store says when it was last scanned, and shows no error.
- **Not scanned** is 0, or you know the reason for each file.
- In the cloud, a clean file has the tag `gantry-verdict` with the value `clean`.
- Nobody but Gantry can write this tag. Otherwise somebody could call malware clean.

## If something goes wrong

| What you see | What to do |
| --- | --- |
| `The last scan failed: …` with `AccessDenied` | The role lacks a permission. Compare it with the policy in [Set up Amazon S3](../STORAGE_SCANNING.md#set-up-amazon-s3). |
| A container on EC2 finds no role | The instance needs a metadata response hop limit of 2. |
| The entry says that the tag could not be written | Azure accounts with a hierarchical namespace have no such tags. Clear **Write the verdict on each file**. A file can also have ten tags already, which is the most. |
| `Paused after …` | Somebody clicked **Stop**. Click **Resume**. Until then, nothing is scanned, also not on schedule. |
| Ordinary files count as data spills | **Highest marking allowed** is too low. Click **Edit**, and correct it. Gantry then looks at all files again. |
| `… more files are marked higher than your clearance.` | Ask somebody with that clearance to look. |
| You want to scan everything now | Click **Rescan everything**. It can take long, and the cloud may charge for it. |
| `No store that you may see is scanned.` | There is none within your clearance, or no administrator has added one. |

**Delete** in the row of a store makes Gantry forget the store. The files and their tags stay. Gantry finds new files when the interval is over, and not at the moment of the upload.

## Next

- [Guide 09: Investigate a file](09-investigate-a-file.md)
- [Guide 10: Look back and hunt](10-look-back-and-hunt.md)
- All details: [Scanning files where they are stored](../STORAGE_SCANNING.md), [Storage](../reference/console/storage.md), [Removing a file that should not be here](../ADMIN_GUIDE.md#3-removing-a-file-that-should-not-be-here-data-spill)
