# Guide 07: USB drives and visitor stations

At the end of this guide, the files from a USB drive are checked, and clean copies are on another drive with a signed list. Administrators will also have a station: a computer where visitors check their own drives without an account.

## Who this is for

- **Everybody with an account:** the part "Check a drive".
- **Administrators:** the part "Set up a station".
- **Staff at a gate or reception:** the part "Help a visitor".

## Before you start

- Use Chrome or Edge, and a Gantry address that starts with `https`. Firefox and Safari cannot do this.
- Use a computer that is kept for this work. A device that looks like a USB drive can attack the computer itself, and Gantry cannot stop that.
- Have an empty drive of your own organisation for the clean copies.
- Know the marking of the files, and which transfer policy to use.

## Steps

```mermaid
flowchart LR
  A[Drive from outside] --> B[Gantry checks each file]
  B -->|Released| C[Your empty drive]
  B -->|Held| D[A reviewer decides]
  D -->|Approved| C
  B -->|Rejected| E[Stays outside]
```

### Check a drive

1. **Put in the drive** that you got. Do not open files on it.
2. **Open the page.** Click **Clean & transfer → Drives**.
3. **Fill in the form.** Enter **What is written on it, or where it is from** and **Why the files are needed**. Choose the **Transfer policy**, the **Marking of the files**, and the **Marking where they go**.
4. **Click Choose the drive.** Select the drive in the window that opens, and allow the browser to read it. Gantry writes nothing to it. The page says how many files it found.
5. **Click Check.** The button also shows the number of files. Leave the drive in, and leave Gantry open. Move the mouse now and then, or Gantry signs you out after some time without activity.
6. **Read the result of each file:**

| Result | What it means |
| --- | --- |
| **Released** | You can copy it to the other drive. |
| **Waits for a reviewer** | Somebody else has to decide. Come back later. |
| **Rejected** | It may not go in. |
| **Left out** | It is empty, or it is a file that Windows or macOS makes for itself. |
| **Not checked** | It could not be read or sent, it is too large, or somebody stopped the check. |

### Copy the clean files

7. **Take out the first drive, and put in the empty one.**
8. **Click the button Copy … to another drive.** It shows the number of files. Select the empty drive, and allow the browser to save files on it.
9. **Wait for the message.** It must say how many files were copied `and compared`, and `The signed list is in` a folder that starts with `_gantry`. Now eject the drive.
10. **Copy files that were held.** After a reviewer has released them, open **Drives** again. Click your drive under **Earlier imports**, and use the copy button again.

Use only the drive with the clean copies. The drive from outside goes no further.

### Set up a station

11. **Make a transfer policy for stations.** See [Guide 08](08-policies-and-profiles.md). A policy for stations alone can be stricter than the one for your own people.
12. **Open Drives → Stations, and click Set up a station.** Fill in **Name, which visitors see**, such as `Main gate`, and **Where to get a clean drive (optional)**. Choose the policy, the Gatekeeper profile, and **Highest marking that visitors may bring**. Click **Set it up**.
13. **Copy the link.** Gantry shows it once. It works once, and for 24 hours.
14. **Open the link on the computer of the station**, in Chrome or Edge, and click **Open the station**. From now on, this computer shows only the station.
15. **Lock the computer down.** Gantry cannot do that. Use an account without administrator rights, and allow only the address of Gantry in the browser. Do not use the kiosk mode of Edge, because it forgets the station. [Files from USB drives](../DRIVES.md#prepare-the-computer) has the list.
16. **Try it with two drives** before the first visitor comes.

### Help a visitor

The visitor follows the screen: **Start**, their name and organisation, **Choose the drive**, and then **Choose the clean drive**. Your part:

17. **Check who they are.** Gantry takes the name that they type, and cannot check it.
18. **Give them an empty drive** of your organisation. The station refuses a drive that has files on it.
19. **Look at the end of the visit.** The screen says **Done. Use only the clean drive**. Let them click **Print the receipt**, or take a photo of it. Then click **Finish and clear the screen**.
20. **If files are held back,** a reviewer looks at them under **Transfers**. The visitor cannot fetch them at the station later. A reviewer opens the transfer, downloads the released file, and passes it on.
21. **Find a visit again.** In **Drives**, under **Earlier imports**, type the receipt number (starting with `di-`), visitor name, organisation, host, or station name. Search checks all imports you may see on the server and shows how many were searched; pressing Enter on a full `di-` receipt number opens it directly.

## What good looks like

- Each file has a result, and none says **Not checked** without a reason that you understand.
- The clean drive has the files and a folder `_gantry` with the signed list.
- The station says **Connected** under **Drives → Stations**.

## If something goes wrong

| What you see | What to do |
| --- | --- |
| `This browser cannot read drives` | Open the page in Chrome or Edge, with an address that starts with `https`. |
| The drive came out, or you were signed out | Put the same drive in. Open it under **Earlier imports**, and click **Go on with this drive**. |
| `Without a signed list, nobody can check the files on this drive.` | Do not pass on this drive. Empty it, and copy the files again. |
| Gantry refuses the drive for the copies | It is the one that the files came from. Use an empty one. |
| `A file on … is not allowed in any more.` | The file became known as malicious. Take that drive away, and do not use it. |
| **This station is closed** | Somebody removed the station, or opened it on another computer. Under **Drives → Stations**, click **New link**. |
| `This link is not complete.` | Copy the whole link again. |

What Gantry does not do here: it does not see hidden partitions or deleted files, it does not wipe drives, and it does not protect the computer. None of the hidden parts is copied to the clean drive.

## Next

- [Guide 05: Review held files](05-review-held-files.md)
- [Guide 08: Policies and profiles](08-policies-and-profiles.md)
- All details: [Files from USB drives](../DRIVES.md), also for checking a drive on another computer, and [Drives](../reference/console/drives.md)
