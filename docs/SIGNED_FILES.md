# Signed files and checksums

People sign PDF files and mails so that others can tell who wrote them, and that nobody changed them on the way. Cleaning writes a file again, and no signature survives that. So Gantry checks signatures **before** it cleans a file, and keeps what it found: in the transfer, in its signed receipt, and in the audit log. The Information Security Manual asks gateways for that check (ISM-0677).

## What Gantry finds out

Under **Transfers**, each transfer lists the signatures of the file and of the files in it, such as the attachments of a mail or the files in an archive.

| It says | What that means | What happens |
| --- | --- | --- |
| **Signed by …** | The file is as it was when it was signed, and the policy trusts the signer. | It goes on as usual. |
| **Signed by …, and added to later** | The part that was signed is unchanged, but something follows it: a second signature, a filled in form, or something else. In a PDF, that can change what the pages show. | It goes on as usual, but does not count as signed. |
| **Signed by …, but only a part of it** | A mail has a signed part and others. Somebody could have put a mail that was signed long ago into a new one. | It goes on as usual, but does not count as signed. |
| **Signer not confirmed** | The file is as it was when it was signed, but the policy does not trust the certificate. | It goes on as usual, but does not count as signed. |
| **The signature does not match the file** | The file was changed after it was signed, or the signature is forged. | The file is held (`signature_broken`), with every policy. |
| **Signature not checked** | It was made with a method that can be forged (SHA-1, MD5, or RSA keys under 2,048 bits), with one that Gantry does not know, or it is in an Office file. It can also be that the signature does not say clearly what was signed. | It goes on as usual, but does not count as signed. |

**Signer not confirmed** is what most signatures get until a policy says whom it trusts. Everybody can make a certificate with the name of a minister in it.

A signature on a mail covers its text and attachments. It does not cover the subject, the date, and the receivers.

## Say whose signatures count

Open **Transfers**, **Policies**, and a policy. Under **Signatures**, click **Add certificate**, and choose a file (`.pem`, `.crt`, `.cer`, or `.der`):

- **The certificate of an authority**, such as the root of your department or of a partner. Gantry trusts everybody whose certificate it made, also through another authority in between, if that one is in the signature.
- **The certificate of one person or organisation.** Only that one counts.

Anybody can make a certificate with any name, so compare the fingerprint that Gantry shows with one that you got from the owner in another way, such as by phone.

**Only files with a trusted signature may go through** then holds everything else (`signature_missing`), also Word files and others that Gantry cannot check. In an archive, every file has to be signed. The attachments of a signed mail are a part of what was signed. A PDF counts only if a signature covers all of it.

A certificate counts while it is valid, by the clock of Gantry, and so does that of the authority. It has to be made for signatures: those of web servers are not, even from the same authority. In a mail, it has to be for the address that the mail says it is from, and the mail has to say exactly one.

In the API, these are the fields `trusted_signers` (PEM text) and `require_signature` of a [transfer policy](reference/API_REFERENCE.md#101-policies-transfer-submission-quarantine-and-external-shares).

## Signed mails

A mail that was signed with S/MIME gets through as an ordinary mail: with the same text and attachments, cleaned, and without the signature (`smime.p7s`), which would not fit any more. That is so in transfers and in the [mail gateway](ADMIN_GUIDE.md). Some programs put the whole mail into the signature (`smime.p7m`). Gantry opens these too.

Mails that are encrypted with S/MIME cannot be opened, and are held.

## Checksums

A checksum such as SHA-256 is a number that changes with every change to a file. It says nothing about who made the file, but it finds damage and changes on the way, if it came in another way than the file.

- **For one file:** Under **Transfers**, **Send a file**, **More options**, enter the **SHA-256 checksum from the sender**. In the API, that is `expected_sha256`. Gantry refuses another file at once, and notes it in the audit log (`transfer.checksum`).
- **For the files in an archive or a mail:** Lists of checksums often come with the files: `SHA256SUMS`, `SHA512SUMS`, `checksums.txt`, or `setup.zip.sha256` next to `setup.zip`. Gantry compares them by itself. If a file does not match, or a file in the list did not come, the transfer is held (`checksum_mismatch`), with every policy.

Gantry passes over MD5 and SHA-1, because two different files can be made with the same number.

## What receivers get

They cannot check the signature themselves, because the cleaned file has none. They can check the receipt of Gantry: `GET /api/v4/transfer/quarantine/{id}/receipt` has `source_signatures`, and Gantry signs the whole receipt.

Cleaning changes files, so a list of checksums does not match the cleaned files any more. Receivers can compare those with `output_sha256` in the receipt.

If a contract has to keep its signature, keep the signed file where it was made, and send the cleaned one for reading.

## What it does not do

- **Office files:** Gantry finds their signatures and says so, but does not check them.
- **OpenPGP** signatures and those in programs are not checked.
- **Authorities that may only make certificates for certain mail addresses** are not supported. Those signers are not confirmed.
- Gantry reads up to 20 signatures in a file.
- **Revoked certificates:** Gantry does not ask the authority whether a certificate was taken back. If one was stolen, remove it from the policy, or the authority that made it.
- **The time of a signature** is what the clock of the signer said. Gantry does not check time stamps, so a file does not count as signed any more when the certificate has run out.
- **A locked PDF** that Gantry opens with a password is another file after that, so its signature is not listed.
- Whoever changes a signed file can also take the signature out. Then it is an unsigned file like any other. Only a policy that asks for signatures stops that.
