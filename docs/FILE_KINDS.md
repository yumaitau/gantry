# What happens to each kind of file

For everybody who sends or approves files and wants to know what arrives, and for administrators who choose the policies. Everything here is about the policies that come with Gantry, `default` for cleaning and `external-exchange` for transfers. Yours can be different: [each rule](reference/console/policies.md#rules) says what it changes.

Gantry rebuilds a copy according to the cleaning policy. Check the report and the copy before sharing sensitive material. For PDFs, Gantry removes recognised keys for the features listed below. Other keys can remain. For Office documents, cleaning can make previously hidden content visible, so remove confidential material in the source document first.

| Kind | What stays | What goes | What is held |
| :--- | :--- | :--- | :--- |
| **PDF**, also with thousands of pages | Pages, text, and pictures | Scripts, actions, forms, attached files, links, signatures, document details and application data in `/PieceInfo` | Locked files. Files whose fonts do not say which letters they show |
| **Scans** (PDF of an office scanner, TIFF) | Every page. Black and white pages dot for dot, colour ones as JPEG | Damaged parts, which the report lists | |
| **Word, Excel, PowerPoint** (`.docx`, `.xlsx`, `.pptx`) | Text, tables, formulas, pictures, video and sound. The hidden data rule reveals hidden sheets and slides. It removes Word’s Hidden formatting but leaves font colours unchanged. White text on white can still be invisible. Hidden Excel rows and columns stay hidden. Other rules can change their contents. Check for text that blends into the background even if the report lists no hidden text. Fields can keep their displayed text. | Macros, ActiveX, embedded files, external links, review comments and their author lists, tracked changes, author details, form data (`customXml`), Word variables and XML remarks. The check for unreferenced parts removes only plain XML parts without a more specific content type. `.docm` becomes `.docx` | Files with macros that count as a threat: a reviewer gets the cleaned copy if the profile says `Quarantine` |
| **Old Office** (`.doc`, `.xls`, `.ppt`), **RTF** | Text and layout | Macros and embedded files | RTF with an embedded file |
| **OpenDocument, EPUB** | As for Office | As for Office | |
| **Pictures** | The picture | Place, time, camera, notes, and what is hidden behind the end | |
| **Video, sound, phone pictures** | Picture and sound, in the same quality | [Notes, other tracks, places](RECORDINGS.md) | AVI, WMV, and encrypted recordings |
| **Web pages**, and the text of mails | Text, layout, ordinary links | Scripts, pictures from the internet, embedded pages, and where a form sends what people enter | |
| **Mails** (`.eml`, `.msg`, `winmail.dat`) | Text, and each attachment cleaned by its own kind. `winmail.dat` becomes an ordinary mail that every program can open | As for web pages. An S/MIME signature, after it was checked | Encrypted mails, pieces of a split mail, and mails with a file written out as text (uuencode, yEnc, BinHex) |
| **ZIP, 7z, TAR, and others** | Each file, cleaned by its own kind, in a new ZIP with a list of what was done | Programs and scripts. A note takes their place | Locked archives, more than 1,000 files, more than 3 levels, more than 500 MB unpacked |
| **CSV**, also with millions of rows | Every cell | Nothing. A cell that would run as a formula gets an apostrophe in front | |
| **XML, JSON, text** | Everything | Definitions in XML that read other files | |
| **Maps, drawings, building models** | [Every shape and number](MAPS_AND_SCANS.md), [every object](DRAWINGS_AND_MODELS.md) | Macros, embedded files, remarks, folders and servers | |
| **AI models** | [The weights](AI_MODELS.md) | What can run code | Models that cannot be converted |
| **Programs and scripts** | | | Always |

## Checked in every file

- **Malware,** also in files within files.
- **[Protective markings](reference/console/transfers.md#policies), caveats, and words on your list,** in the text, in pictures and scans, in QR codes, and in names. Letters that only look alike, such as a Cyrillic `Р` in `PROTECTED`, count as the ones that they look like.
- **Sensitive data,** such as card and tax file numbers, in the same places, and in the subject of a mail and the names of files.
- **Whether the content fits the name.** A program that is called `invoice.pdf` is held.
- **Signatures and [checksums](SIGNED_FILES.md),** if there are any.

Text under a black box in a PDF is still in the file, and whoever gets it can copy it. The analysis under **Triage → Submit** reports that as `HID-4`. A transfer does not stop such a file by itself: check a document that was blacked out there first.

## Sizes and times

| What | Limit | Where to change it |
| :--- | :--- | :--- |
| A file | 100 MB | [`GANTRY_MAX_FILE_MIB`](reference/CONFIGURATION.md#--max-file-mib--gantry_max_file_mib), up to 2 GB |
| A mail with everything in it | 25 MiB, which is about 18 MB of attachments | Fixed |
| Cleaning | 30 seconds, and more for large files | [Limits of the cleaning policy](reference/console/policies.md#limits) |
| Text in pictures and scans | 30 seconds, or 20 minutes for a file that is sent in the console or by a connector | `GANTRY_OCR_SECONDS` in the [configuration reference](reference/CONFIGURATION.md). The 20 minutes are 40 times that |

A scan with hundreds of pages can take minutes. **Send it in the console** under **Transfers → Send a file**: you can leave the page meanwhile, and the result is under **Quarantine**. Programs add the header [`Prefer: respond-async`](reference/API_REFERENCE.md#files-that-take-long-to-check). A mail with such a scan is held if there is not enough time.

## If something is missing in the file that arrived

1. Open the transfer, or [clean the file](reference/console/clean-file.md) again under **Clean file**. The report lists everything that was taken out, with a code.
2. Find the code or the rule in the [cleaning policies](reference/console/policies.md). An administrator can allow it, for one profile only, after they have thought about what else that lets through.
3. If the recipient needs what was taken out, the policy has to allow it, and the file has to be sent again. A signature never stays: [Signed files](SIGNED_FILES.md#what-receivers-get) says what receivers can check instead. Once there is a cleaned copy, an approval releases that one. Only a file that Gantry could not clean can leave as it was sent: an administrator approves it with **Urgent override**, if the policy allows that.

If a file that looks harmless is held as damaged, save it again with the program that made it, and send the new one.
