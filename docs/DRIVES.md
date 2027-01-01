# Files from USB drives

**Drives** in the console is for the computer where somebody brings a USB drive, a memory card, or a disc from outside. Gantry checks every file on it by the rules for transfers, cleans the files, and copies those that were released to another drive. The drive that came from outside goes no further.

## What you need

- Chrome or Edge, and a Gantry address that starts with `https`. Other browsers do not let a page read a folder and write to another. Nothing else has to be installed.
- A [transfer policy](reference/console/transfers.md) for such files. It says what is held for a reviewer, and how high files may be marked. One of its own, such as `removable-media`, keeps them apart from other transfers.
- An empty drive for the files that are released.

If the Gatekeeper profile says `Quarantine` for threats, a reviewer can release the cleaned copy of a file that is held for its score, such as a document without its macros. With `Block`, only an administrator can release it, as it was sent.

## Check a drive

1. Say what is written on the drive or where it is from, and why the files are needed. Choose the policy and the markings.
2. **Choose the drive**, and allow the browser to read it. Nothing is written to it.
3. **Check**. Each file becomes a transfer. The list says what became of it:

| Result | Meaning |
| --- | --- |
| Released | It can be copied. |
| Waits for a reviewer | Somebody else has to release it. Come back to the import to copy it then. |
| Rejected | It does not leave. |
| Left out | The file is empty, or has a name that Windows or macOS give to files of their own, such as `System Volume Information`. |
| Not checked | It could not be read or sent, it is larger than Gantry accepts, or somebody stopped. |

If the drive was taken out, or you were signed out, put it back in and click **Go on with this drive**. Only the files that are left are checked. Gantry signs people out after some time without a click or a key, also while a drive is checked, so stay nearby or set `GANTRY_SESSION_IDLE_MINUTES` to suit the computer.

## Copy the files to another drive

Click **Copy … to another drive**, and choose the empty one. Files keep their folders. A name that Windows does not allow is changed, and a file that became another kind gets the extension that fits: `plan.docm` is `plan.docx`.

Gantry reads each copy back and compares it, and never replaces a file. A computer can answer from its memory instead of the drive, so check the drive again where it is used.

When all copies are written, Gantry looks at each file once more and signs the list. A file that became known as malicious in the meantime is not on it, and its copy is taken off the drive again. If that is not possible, Gantry says so: then delete it there, or do not use the drive. A visitor at a station is told to give the drive to a staff member, and not why.

While Gantry copies, there is a file such as `_gantry/di-47e275f92cae4d4b copying 1f0c…` on the drive. It shows that the drive is still the same one: if somebody changes the drives in the middle, Gantry writes nothing to the other one and deletes nothing on it. If the file is still there later, the copies on that drive have no signed list, or a file is there that may not go in any more. Do not use that drive as it is: empty it, and copy the files again.

**Copied** in the record means that Gantry signed the list. If the drive is taken out in the very moment after that, the list is not on it. The page says so, and offers to copy all files again.

## Check a drive on another computer

Gantry puts a signed list on the drive each time it copies files, in a folder such as `_gantry/di-47e275f92cae4d4b 20261226-020647`:

| File | What it is |
| --- | --- |
| `SHA256SUMS` | The hash of each file, as `sha256sum` writes it |
| `SHA256SUMS.sig` | The Ed25519 signature of that list |
| `import.json` | The import, its label and marking, and the transfer of each file. It does not say who brought the drive, from where, or why. For a visitor, the label is the name of the station. |

First get the public key of your Gantry, once and over a way that you trust, not from the drive:

```bash
curl -sS -H "Authorization: Bearer $GANTRY_API_KEY" https://gantry.example/api/v4/drive/public-key | jq -r .api_response.public_key_pem > gantry.pem
```

**With the Gantry program**, without a server or a network:

```bash
gantry --check-drive /media/office-02 --public-key gantry.pem
```

It exits with `0` if every file is as Gantry released it, and with `2` if a file was changed, added, or taken away, or if there is no list with a valid signature. Folders that Windows and macOS add to every drive are named, and not checked.

**With standard tools**, from the top folder of the drive (OpenSSL 3 or later):

```bash
list="_gantry/di-47e275f92cae4d4b 20261226-020647"
openssl pkeyutl -verify -pubin -inkey gantry.pem -rawin -in "$list/SHA256SUMS" -sigfile "$list/SHA256SUMS.sig"
sha256sum -c "$list/SHA256SUMS"
```

This finds changed and missing files. It does not find files that somebody added.

## A station for visitors

Visitors, contractors, and couriers bring drives, and have no account. A **station** is a computer at a gate or a reception where they check a drive themselves. It shows four steps in plain words, and nothing else of Gantry.

### Set one up

1. As an administrator, open **Drives**, **Stations**, and click **Set up a station**.
2. Give it the name of the place, such as `Main gate`, and say where visitors get a clean drive. Choose the policy, the Gatekeeper profile, and the highest marking that visitors may bring. Visitors see that marking, and cannot change it.
3. Open the link on the computer of the station, in Chrome or Edge, and click **Open the station**. The link works once and for 24 hours. If the computer is replaced, get a **New link**; the old computer is signed out when that link is opened.

Make a transfer policy for stations alone. Then it can hold more for a reviewer than the one that your own people use.

### What visitors do

1. They type their name and organisation, whom they visit, and what the files are for.
2. They put in their drive, and choose it.
3. The station checks the files, and says which can go in, which are held back, and which are not allowed. It does not say what was found, so nobody can use it to try what gets through. The staff see that in the transfers.
4. They take out their drive, put in an empty one of yours, and get the cleaned files on it, with the signed list. The station refuses a drive that is not empty, and the one that they brought.

Gantry does not know who somebody at a station is, and takes the name that they type. A reviewer could send a file there, and release it with their own account. If that matters, choose a policy that needs two approvals, or have somebody at the station who looks at a pass.

At the end there is a receipt to print or to photograph, with a number and a QR code of it. If files are held back, a reviewer looks at them under **Transfers**. Nobody at the station can fetch them afterwards: open the transfer and pass the file on. To find the whole visit, type the number, the visitor, their organisation, the host, or the station in the search field next to **Earlier imports** under **Drives**, or scan the QR code there. Search runs on the server across every import you are cleared to see (however old) and reports how many imports were searched, with **Load older imports** to page through results. Pressing Enter on a full `di-` receipt number opens that import directly.

After three minutes without a touch, the station forgets who was there and starts again. While somebody fetches a clean drive, it waits for ten.

### Prepare the computer

A station is signed in to Gantry as itself. It can start a visit, send files, ask what became of them, and fetch what was released. It cannot read earlier visits, other transfers, or settings, and has no password or API key. The visitors share its session, so it sees only the visit that is going on, also if somebody has the number of another one. **Remove** signs it out at once.

Gantry cannot lock the computer that it is shown on. Besides what is under [What this does not do](#what-this-does-not-do):

- Use an account of the operating system without administrator rights, which starts the browser by itself. Allow only the address of Gantry, with the browser policies `URLBlocklist` and `URLAllowlist`.
- Start Chrome in full screen with `chrome --kiosk https://gantry.example/`. **Do not use the kiosk mode of Edge.** It is always an [InPrivate session](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-configure-kiosk-mode), so the computer is not a station any more after the browser was closed. The same goes for every setting that deletes cookies.
- Visitors choose their drive in a window of the operating system, which also shows other folders. Keep nothing on the computer that they should not see.
- Turn off the developer tools (`DeveloperToolsAvailability` set to `2`), so that nobody can copy the session of the station.
- Try the whole way with two drives on that computer before the first visitor comes. Policies such as `DefaultFileSystemReadGuardSetting` can stop pages from reading folders.

## The record

Gantry keeps who brought which drive, when and why, from where to where the files went, and what became of each. The people who can review and audit transfers see all imports, others see their own. For a station, the record also has the name and organisation of the visitor and whom they visited. The audit log has `drive.start` and `drive.list`, `station.create`, `station.change`, `station.link`, `station.open`, and `station.delete`, and the usual entries for each transfer. The Australian [guidelines for data transfers](https://www.cyber.gov.au/ism/2026-12/guidelines-for-data-transfers) ask for such a record.

## What this does not do

- **A browser sees files, and nothing else.** It does not see hidden partitions, boot sectors, deleted files, or alternate data streams. None of them is copied to the other drive.
- **It cannot protect the computer itself.** A device that looks like a drive can act as a keyboard or a network card. Use a computer for this alone, without rights to install anything, turn off automatic opening of drives, and allow only storage devices on its ports.
- **It does not lock the first drive.** The browser only reads from it. A write blocker makes sure that nothing else on the computer writes to it.
- **It does not wipe drives.** Do that before a drive is used again.
