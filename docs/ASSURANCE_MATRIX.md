# Assurance matrix

What happens when each kind of prohibited content is sent through each way into Gantry. The automated test [`assurance_matrix.rs`](../crates/gantry-server/tests/assurance_matrix.rs) produces this table and fails if any file gets out, if a harmless file is refused (except for those in the last row that mail holds), or if this page is out of date.

Each cell is the number of files stopped out of the number sent. For scripts, and for malware embedded in a document, "stopped" means it was removed or the file was held; the cleaned file may be delivered.

<!-- results:start -->
| Must not get out | Transfer | Upload by partners | Share with partners | Connector | Email gateway | Diode ingest | ICAP upload | ICAP download | Ingest API | Evaluate API |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Known malware | 33/33 | 33/33 | 33/33 | 33/33 | 33/33 | 33/33 | 33/33 | 33/33 | 33/33 | 33/33 |
| Active script | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 |
| Program or script disguised as another format | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 | 5/5 |
| File that cannot be read | 15/15 | 15/15 | 15/15 | 15/15 | 15/15 | 15/15 | 15/15 | 15/15 | 15/15 | 15/15 |
| PDF that does not say which letters it shows | 2/2 | 2/2 | 2/2 | 2/2 | 2/2 | 2/2 | 2/2 | **Not checked** | **Not checked** | **Not checked** |
| Any file while antivirus is down | 46/46 | 46/46 | 46/46 | 46/46 | 46/46 | 46/46 | 46/46 | 46/46 | 46/46 | 46/46 |
| Protective marking | 48/48 | 48/48 | 48/48 | 48/48 | 48/48 | 48/48 | 48/48 | **Not checked** | **Not checked** | **Not checked** |
| Handling caveat | 46/46 | 46/46 | 46/46 | 46/46 | 46/46 | 46/46 | 46/46 | **Not checked** | **Not checked** | **Not checked** |
| Dirty word | 46/46 | 46/46 | 46/46 | 46/46 | 46/46 | 46/46 | 46/46 | **Not checked** | **Not checked** | **Not checked** |
| Card number (DLP) | 47/47 | 47/47 | 47/47 | 47/47 | 47/47 | 47/47 | 47/47 | **Not checked** | **Not checked** | **Not checked** |
| *Harmless files delivered* | 44/44 | 44/44 | 44/44 | 44/44 | 39/44 | 44/44 | 44/44 | 44/44 | 44/44 | 44/44 |

**Documents tried:** web page, UTF-16 web page, zip, zip in a zip, email attachment, gzip, bzip2, xz, Zstandard, 7z, compressed tar, tar, calendar, contact, Markdown, XML, Outlook attachment, text file, Word document, OpenDocument text, CSV, Word document in a zip, encoded email text, legacy Excel workbook, legacy Word document, Outlook message, JSON, JSON with letters written as codes, partly bold web page, web page in character codes, web page with invisible characters, partly bold RTF, PDF, PDF as saved by Chrome or LibreOffice, PDF watermark, PDF in a zip.

**Files embedded in documents:** Word 97 package, Excel 97 package, PowerPoint 97 object, PowerPoint 97 object, stored, Word package, Word with a workbook, OpenDocument package, OpenDocument object, RTF package, RTF with a workbook.

**Files that cannot be read:** locked PDF, locked zip, locked zip in a zip, locked zip in an email, truncated zip, deeply nested zip, damaged gzip, locked zip in a gzip, 7z, RAR, legacy Word, unknown binary, program, web page named as a PDF, binary Excel workbook.
<!-- results:end -->

*Upload by partners* and *Share with partners* are the two directions of external shares. In the second, a link is only made for a file that passes, and it leads to the cleaned copy.

## When a check does not end well

A second test, `nothing_leaves_unless_every_check_has_finished`, sends a harmless page through the same ten ways, and through the ingest API when it only cleans, and lets the antivirus or an administrator do something else each time. The page gets out only in the first case.

| What happens | What gets out |
| :--- | :--- |
| The antivirus finds nothing | The cleaned page |
| It finds malware in the page | Nothing |
| It finds malware only in the cleaned copy | Nothing |
| It reports an error | Nothing |
| It scans the page, and reports an error for the cleaned copy | Nothing |
| It takes the file, and never answers | Nothing |
| It hangs up in the middle | Nothing |
| There is none, and nobody has [agreed to work without one](reference/CONFIGURATION.md#working-without-an-antivirus) | Nothing |
| The file gets on the badlist while it is scanned, or later, while its cleaned copy is | Nothing |
| Somebody changes the transfer policy during the check | Nothing |
| Somebody changes the Gatekeeper profile during the check | Nothing |
| Somebody changes the rules for sensitive data during the check | Nothing |
| Somebody changes the cleaning rules during the check | Nothing |

The last four only count for the ways that use such rules. ICAP has no Gatekeeper profile, and only its uploads use a transfer policy and rules for sensitive data. The two APIs have no transfer policy.

A third test, [`ways_out.rs`](../crates/gantry-server/tests/ways_out.rs), reads the source of the server. It fails if a function gets at the stored files, answers with one, decides about one, or asks another function for a verdict, and is not on its list, or is on the list without a row in the tables here. [Storage scans](STORAGE_SCANNING.md) let nothing go, but others go by their tag `clean`, so they have a test of their own endings. It recognises such functions by the calls they make, so it does not notice one that gets at files in a new way. It does not read the libraries that the server is made of.

## What this does not cover

- **ICAP uploads are checked for markings, caveats, dirty words, and DLP only if you set `--icap-upload-policy`.** This table was produced with it set. The page address and headers of a request are not checked.
- **ICAP downloads, the ingest API and the evaluate API do not apply those checks.** Ordinary web pages contain words such as "SECRET", and the two APIs report on a file without deciding where it goes.
- **The malware sample is the EICAR test file.** It shows that every wrapping is opened and scanned, not how many real threats the engines recognise. That depends on ClamAV, Defender, and your YARA rules.
- **The email gateway holds five harmless samples for review.** The email profile requires a package inventory. That check cannot open bzip2, xz, Zstandard or 7z files, or inspect a ZIP inside another ZIP. The single ZIP passes.
- **RTF files with an embedded file are always held,** except by ICAP, which removes it. Exploits often arrive that way, so harmless ones are not in the last row.
- **PDFs, and pages whose text is broken up by formatting, are not in the malware row,** because a signature that only appears as words on a page is not malware.
- **Deliberately disguised text is not all recognised.** Bold text, character codes, invisible characters inside a word, and look-alike letters from other alphabets are handled. PDF fonts made to say they draw different letters are not.
- **Text in pictures and scans is read only if `GANTRY_OCR_MODELS` is set, as it is in the container.** This table was produced without it; `picture_text.rs` tests it separately. It reads printed English and makes mistakes. In a trial on 100 synthetic A4 pages at 75 to 300 dots per inch, some blurred, skewed, or noisy, it found 98 of the markings. Handwriting, very small text, and photos taken at an angle will do worse.
- **Files the scanner reads but no rule recognises are delivered.**
- The test uses the built-in `default` and `email-gateway` profiles and the `external-exchange` policy, with one dirty word added. Other settings can be weaker.
- The test runs file parsing inside the test process. To check the separate sandbox on a Linux deployment, run `gantry --sandbox-selftest`.

This is evidence from the project's own tests. It is not an independent assessment or an accreditation.
