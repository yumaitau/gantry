# Drives

> Route: `/drives` (optional `?id=<import_id>` or `?tab=stations`) · Source: `frontend/src/pages/DrivesPage.tsx`, `frontend/src/components/Stations.tsx`, `frontend/src/pages/StationPage.tsx`, `frontend/src/context/DriveWorkContext.tsx`, `frontend/src/lib/drives.ts`

## Purpose and access

Check every file on a USB drive, memory card, or disc, and copy what was released to another drive. [Files from USB drives](../../DRIVES.md) explains the whole way, the signed list, and what a browser cannot see.

For everybody who can sign in. Everybody sees their own imports. Approvers, auditors, and administrators see all, within their clearance. Only whoever brought the drive can go on with its import and copy the files.

The page needs the File System Access API of Chrome and Edge, and a secure address. In other browsers it shows the imports, and says why it cannot do more.

## Check a drive

| Field | What it does |
| --- | --- |
| **What is written on it, or where it is from** | The label of the import. It is also on the signed list. |
| **Why the files are needed** | For the record. It is not on the list. |
| **Transfer policy** | Fills in **From** and **To**, which can be changed |
| **Marking of the files**, **Marking where they go** | Have to be chosen |
| **Choose the drive** | Asks the browser for a folder, and counts the files in it |

**Check** notes all files first, and then sends three at a time as transfers. If the server asks to slow down, the page waits. A line on all other pages shows how far it is.

## An import

**Released**, **Waits for a reviewer**, **Rejected**, **Left out**, **Not checked**, and **Deleted since** filter the list, and each result leads to its transfer. The page loads the import again when somebody comes back to the window.

| Button | When it is there |
| --- | --- |
| **Go on with this drive** | Some files were not checked. Files that were checked are not sent again, unless their size is another one. |
| **Copy … to another drive** | Released files have not been copied yet |
| **Copy all … to a new drive** | Files were copied before |
| **Stop** | While files are checked or copied. What is done stays, and copied files get their list. |

The page refuses the drive that the files came from, also if the computer gives the other drive the same letter. If the other drive has files that are on no list, it asks first.

The search field next to **Earlier imports** searches on the server across every import that the signed-in person may see, ordered newest first, and pages results 50 at a time (**Load older imports**). It matches words (case-insensitive) across the receipt ID, label, reason, username, domains, and visitor fields (name, organisation, station, and host). The header always shows how many matching imports are displayed and how many visible imports were searched (for example, `Showing 50 of 250 imports you may see` or `1 match across 250 imports you may see`). If new imports arrive between pages, loading the final page reloads from the start so the total and shown rows stay consistent, and returning to the window keeps lists of more than 200 rows intact. Imports belonging to other users (for non-reviewers) or marked above the caller's clearance on either source or target marking are excluded before counting and paging, so hidden records never change the totals. If a stored record is damaged, Gantry logs its import ID on the server, still shows the readable rows, and displays an explicit warning that results and totals may be incomplete (with the number only for approvers, auditors and administrators who are cleared for each of those records). If even the marking of a record cannot be read, nobody is told the number, and its receipt number is not found. Look for `Unreadable drive_imports row` in the server log, which names it (`(missing)` if the record has lost its number), and [restore a backup](../../BACKUP_AND_DR.md) if you need the record. If the search request fails, the page shows an error alert with **Try again** instead of reporting zero matches.

A whole receipt number (starting with `di-` followed by 16 hex digits), such as the one on a visitor's receipt, opens its import immediately when you press Enter, however old it is. A barcode or QR scanner that types what it reads and presses Enter works the same way.

![Earlier imports server search with totals and paging](../../assets/screenshots/29-drives-search.png)

## Stations

Administrators have a second tab, **Stations**, for the computers at which visitors check their drives without an account. [A station for visitors](../../DRIVES.md#a-station-for-visitors) explains how to set one up and how to prepare its computer.

| Field | What it does |
| --- | --- |
| **Name, which visitors see** | Also on the receipt. No two stations can have the same. |
| **Text on the first page** | For example, whom to ask for help |
| **Where to get a clean drive** | Shown at the start, and when the drives are swapped |
| **Transfer policy**, **Gatekeeper profile**, **From**, **To** | What happens to the files |
| **Highest marking that visitors may bring** | The files are sent with it, and visitors are told |
| **Marking where the files go** | As for other imports |

Each station is **Connected**, **Link not opened yet**, or **Not connected**. Changes apply from the next visitor on. To stop somebody who is there now, change the policy or the profile itself, which counts for the next file, or remove the station. **New link** is for another computer, and **Remove** signs the computer out at once. Imports from a station show the visitor, their organisation, and whom they visited.

`/station#<code>` is where the link leads. On the computer of a station, every address shows the station. If the station was removed or opened elsewhere, the computer says that it is closed, and has a link to the ordinary sign-in.
