# External share recipient page

> Route: `/share/:token` · Source: `frontend/src/pages/PublicSharePage.tsx` · Access: public (no Gantry account); possession of the link, plus the passphrase if one was set

## Purpose and access

This is the page an external recipient sees when they open a share link or dropbox link created under **Transfers → External shares** (see [transfers.md](transfers.md)). It does not use the console shell or a session. Depending on the share's mode, the recipient can upload a file into Gantry, download the file shared with them, or both.

Access rules enforced by the server (`crates/gantry-server/src/routes/transfers.rs:1107-1240, 3144-3620`):

- The token in the URL is the credential. The server stores only its SHA-256.
- The link must not be revoked, expired or used up, and the user who created it must still be active.
- For a download of a released transfer, that release must still be valid.
- If the share has a passphrase, uploads and downloads need it in the `X-Share-Passphrase` header. After **10 wrong passphrases the link is revoked automatically**.
- Each file that arrives and each download uses up one use, if the share has a use limit. A file that whoever sent it takes back gives its use back, as often as the link has uses.
- A cookie (`gantry_link`, `HttpOnly`, `SameSite=Strict`, 30 days, only for `/api/v4/public/share`) lets Gantry know the browser again. Only that browser sees what it sent, can take it back, and can repeat a download that broke off.

## Layout

1. **Theme toggle** (top right).
2. Gantry logo, **Gantry**, and **/ File exchange**.
3. A card that shows one of:
   - loading: spinner and **Checking share link…**;
   - unavailable: **Share link unavailable** and a reason;
   - the share details:
     - heading: the entity name, and next to it what the link is for (`You can send files`, `You can download a file`, or `You can send and download files`);
     - `Folder: <label>` if a folder label is set;
     - `Marking: <marking>` that the file was released under, or `For files up to <marking>` if they can only send;
     - `Expires <timestamp>`, and `Files that you can still send: <n>` (or `no limit`) or `Uses remaining: <n>` (or `Unlimited`);
     - for a share with a passphrase, first only **Passphrase needed**, the **Passphrase** field, and **Continue**. The rest comes after the right one;
     - error box (after a failed action);
     - **Available file** block with the file name and a **Download** button (read-only and read-write shares);
     - **Choose files** and **Upload file** (write-only and read-write shares);
     - **What you sent from this browser**, if there is something.

## Controls reference

| Control | Type | Values / default | Validation and errors | Effect / API call |
| --- | --- | --- | --- | --- |
| Theme toggle | button | light | — | Switches theme for this browser. |
| **Passphrase** | password | Empty. Placeholder `From whoever sent you the link`. A button shows what was typed | **Continue** is disabled while it is blank. Wrong: `The passphrase is wrong. After 10 wrong ones in all, the link ends`. Locked out: `Too many passphrase attempts; please wait before retrying`. After 10 failures: `Share link has been revoked after repeated failed passphrase attempts`. | **Continue** sends it, trimmed, in the `X-Share-Passphrase` header of `GET /api/v4/public/share/<token>`. The page then shows the details, and sends it with each upload and download. It is forgotten when the page is closed or loaded again. |
| **Download** | button | Shows **Downloading…** while running | Server message in the error box, else `Download failed (HTTP <status>)`. See the server messages table. | `GET /api/v4/public/share/<token>/download`. The browser saves the file; then the share details are reloaded. |
| **Choose files** | file input (several) | none | Empty: `“<name>” is empty.` Too large: `“<name>” is too large. This server takes files of up to 100 MB.` More than the link takes: `This link takes only <n> more files`, and **Upload** is disabled | Adds them to a list. **×** takes one out again. |
| **Upload file**, **Upload <n> files** | submit | Shows **Uploading…** while running; disabled with no file | Server message in the error box. If the connection breaks off, the page asks every 3 seconds, for up to a minute, whether the file has arrived. | One `POST /api/v4/public/share/<token>/upload` after another (multipart, `file` part), each with a number of its own in `X-Upload-Number`. The page shows how much was sent, and then that the file is being checked. Before that, leaving the page asks first. |
| **Wrong file? Take it back** | button, then **Take it back** or **Keep it** | For 24 hours, while the file is released or waits | Server message in the error box | `POST /api/v4/public/share/<token>/sent/<number>/withdraw` |

### Server messages

| Message | When |
| --- | --- |
| `Share link not found or invalid` | Unknown token. |
| `Share link has been revoked` | Revoked by the sender or an administrator. |
| `Share link has expired` | Past `expires_at`. |
| `Share link usage limit has been reached` | Uses used up. |
| `Share link is no longer active` | The creator's account is disabled or deleted. |
| `Underlying transfer release is no longer valid` / `Underlying transfer release has expired or been revoked` | Download share tied to a quarantine release that is no longer approved. |
| `This share link requires a valid X-Share-Passphrase header` | Passphrase missing (normally caught by the page). |
| `The passphrase is wrong. After 10 wrong ones in all, the link ends` | Wrong passphrase. |
| `This file was not sent from this browser` | Taking back a file from another browser. |
| `It was sent more than a day ago. Ask whoever gave you the link to take it back` | Taking back later than 24 hours after the upload. |
| `This share link does not permit uploads` / `This share link does not permit downloads` | Mode mismatch (normally not reachable from the page). |
| `Share link has no file attached for download` | Read share with no file. |
| `Share link is revoked, expired, or usage limit has been reached` | Lost a race for the last use. |
| `Multipart share upload requires a \`bin\` or \`file\` part` | No file sent. |

### What you sent from this browser

Name, size, and time of each file, the newest first, and what became of it:

| Text | `state` in the API | When |
| --- | --- | --- |
| **Arrived, and is being checked. You can close this page.** | `checking` | The checks are not finished. The page asks again every 3 seconds. |
| **Received and cleared** | `arrived` | Released |
| **Received. Somebody has to look at it first.** | `held` | Waits for a reviewer, or Gantry refused it by itself. The page asks again every 30 seconds. |
| **Not accepted. Ask whoever gave you the link what has to change.** | `refused` | A reviewer rejected it. |
| **Taken back** | `taken_back` | Whoever sent it, or somebody inside, took it back. |
| **Its time is over, and it was deleted. …** | `ended` | It expired and was never released, or its record is gone. One that was released and is over stays **Received and cleared**. |

`If you ask about it, give this number: tx-…` stands with files that are held or were rejected.

Uploads are screened before being accepted: Gatekeeper profile, directional transfer policy, content markings, and decryption where applicable. The file is held in quarantine for internal review when a required check blocks it or cannot finish, a reviewer must decide, decryption fails or the content requires a hold. Internal reviewers can see any limits on optional checks under **Transfers**. A file whose content recommends blocking is put in quarantine with status `Rejected`; the page still shows **Received. Somebody has to look at it first.**, because the answer must not help anybody to find out what gets through. The uploader never receives the cleaned file.

The number of uses is asked for again after each upload and download.

## User flows

### Open a share link

1. Open the `/share/<token>` URL you were sent.
2. The page shows **Checking share link…**, then the share details.
   - Unavailable: **Share link unavailable** with the server's reason (see the table), or "This link is invalid, expired, or revoked."

### Upload a file to a dropbox (write-only or read-write)

1. Open the link.
2. If **Passphrase needed** is shown, enter the passphrase the sender gave you, and click **Continue**.
3. Click **Choose files**, and choose one or several. On a phone, you can click it again to add more.
4. Click **Upload file**, and leave the page open until all files are in the list under **What you sent from this browser**.
   - **Received and cleared:** the recipient can receive the file under their policy. Optional checks may be incomplete. **Received. Somebody has to look at it first:** give the number next to it to your contact if you ask about it.
   - The connection broke off: stay on the page. It looks whether the file has arrived. If it has not, it says so, and you click **Upload file** again.
   - Link used up or expired: the matching message.
5. Wrong file? Click **Wrong file? Take it back**, confirm, and send the right one. This works for 24 hours, in the same browser.

### Download a shared file (read-only or read-write)

1. Open the link.
2. If **Passphrase needed** is shown, enter it, and click **Continue**. Check the name and the marking of the file.
3. Click **Download**.
   - Success: the browser saves the file, and the page says `<name> has arrived. Look in your downloads.` If the link is used up after that, it says that too, and shows no error.
   - It broke off: click **Download** again, in the same browser. That works up to three times without a new use. In another browser, it is a new use.
   - Failure: the server message appears in the error box.

### Open a passphrase-protected share

Until a correct passphrase is sent, the server hides the share's identifying details (`transfers.rs:3161-3199`):

1. The page loads the share details **without** the passphrase, and shows **Passphrase needed**, when the link expires, and how many uses remain.
2. Enter the passphrase, and click **Continue**. This does not use the link up.
   - Wrong: `The passphrase is wrong. After 10 wrong ones in all, the link ends`. After 10 wrong ones, the link ends, and whoever made it gets a mail.

   ![The page asks for the passphrase](../../assets/screenshots/14-partner-passphrase.png)

3. The page shows the partner name, the folder, the marking, and the name of the file. Then click **Download**, or choose a file and click **Upload file**.

## States

| State | What is shown |
| --- | --- |
| Loading | **Checking share link…** |
| Error (load) | **Share link unavailable** and the reason |
| Error (action) | Red box with the message |
| Uploading / downloading | **Uploading…** / **Downloading…**; button disabled |
| Success (upload) | Receipt panel |
| Empty | Not applicable |
| Permission denied | Revoked, expired or used-up links, shown as **Share link unavailable** |

## Related API endpoints

All public; no session needed.

- `GET /api/v4/public/share/{token}`: share details. Identifying fields are blank unless a valid `X-Share-Passphrase` is sent.
- `POST /api/v4/public/share/{token}/upload`: upload (multipart `bin` or `file`, or a raw body); 100 MiB limit.
- `GET /api/v4/public/share/{token}/download`: download.
