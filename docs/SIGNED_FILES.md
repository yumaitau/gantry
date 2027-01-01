# Signed files and checksums

People sign PDF files and mails so that others can tell who wrote them, and that nobody changed them on the way. Cleaning writes a file again, and no signature survives that. So Gantry checks signatures **before** it cleans a file, and keeps what it found: in the transfer, in its signed receipt, and in the audit log. The Information Security Manual asks gateways for that check (ISM-0677).

## Before accepting a signed lodgement

**Keep the signed original in your records system before submission.** If the signature must remain verifiable, send a working copy for inspection. A trusted signature never exempts a file from cleaning, malware checks, classification or review. There is no policy to pass through an original just because it has a valid signature.

| Signature rule | Signed PDF | S/MIME mail |
| --- | --- | --- |
| Trusted signature optional | A valid signature is recorded. An unknown signer or a signature covering only an earlier revision does not by itself hold the file. | A valid signature is recorded. A signer outside the trust list or a signed part alone does not by itself hold the mail. |
| Trusted signature required | A trusted signature must cover the whole PDF. Otherwise expect a hold with `signature_missing` if there is no qualifying signature. | A trusted signature must cover the message and match its single sender address. A signed attachment alone does not qualify. Expect `signature_missing` without a qualifying signature. |
| Broken signature under either rule | Gantry holds the transfer with `signature_broken`. | Gantry holds the message. The SMTP gateway rejects delivery and records the hold. |

When a PDF is rebuilt, the recipient gets a reading copy without the original signature. The SMTP gateway checks the received message before removing its S/MIME signature and inspecting the parts. If it forwards the message, the recipient cannot validate the sender's signature on that copy.

### Review a transfer

1. In **Transfers**, find the submission by its transfer ID. Check the signer, coverage, trust, reasons and policy. Compare the input SHA-256 with the digest from your records system. Stop on a mismatch.
2. Gantry stores the submitted bytes in its local file store under the input hash, subject to retention. A reconstructed copy has its own hash. An approver can approve the permitted output subject to clearance, other checks and the required approvals. **There is no switch to choose the original instead of an available cleaned copy.** If no replacement exists, an unchanged file may leave only when the release checks permit it. After decryption the candidate is the inspected plaintext.
3. A missing required signature or a broken signature prevents ordinary approval, even with a cleaned copy. Ask for a fresh signed submission. An administrator may record an urgent override only where policy permits it. This does not restore a signature or select the original over a cleaned copy.
4. Match the audit event `transfer.submit` to the transfer ID. Its `sha256`, `signatures`, `reasons` and `clean_sha256` connect the input check to the proposed output. For forwarded SMTP mail, look for `smtp.gateway.forward` and its `signatures` instead.
5. After release, verify the [receipt](#what-receivers-get). Match `input_sha256` and `source_signatures` to the arrival record and `output_sha256` to the bytes delivered. Check `cdr_applied`, `approvers` and `urgent_override`. The receipt records Gantry's findings about the input. It cannot replace the signed original. Save the receipt while the released file is still available.

To rehearse with synthetic files, use the [PDF transfer tests](../crates/gantry-server/tests/signatures.rs) and the [SMTP test](../crates/gantry-server/src/smtp_gateway.rs) named `signed_mail_is_delivered_without_its_signature_unless_that_does_not_fit`. They cover a trusted submission, an altered document or message, a missing required signature, the PDF receipt and the forwarded mail.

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

When Gantry rebuilds S/MIME mail or forwards it through the [mail gateway](ADMIN_GUIDE.md), the delivered message lacks the original signature (`smime.p7s`). An unchanged file transferred without cleaning can retain its signature if the policy allows original bytes. Some programs put the whole mail into the signature (`smime.p7m`). Gantry opens these too.

Mails that are encrypted with S/MIME cannot be opened, and are held.

## Checksums

A checksum such as SHA-256 is a number that changes with every change to a file. It says nothing about who made the file, but it finds damage and changes on the way, if it came in another way than the file.

- **For one file:** Under **Transfers**, **Send a file**, **More options**, enter the **SHA-256 checksum from the sender**. In the API, that is `expected_sha256`. Gantry refuses another file at once, and notes it in the audit log (`transfer.checksum`).
- **For the files in an archive or a mail:** Lists of checksums often come with the files: `SHA256SUMS`, `SHA512SUMS`, `checksums.txt`, or `setup.zip.sha256` next to `setup.zip`. Gantry compares them by itself. If a file does not match, or a file in the list did not come, the transfer is held (`checksum_mismatch`), with every policy.

Gantry passes over MD5 and SHA-1, because two different files can be made with the same number.

## What receivers get

A rebuilt copy no longer carries the original file signature. Gantry’s signed release receipt records the input and output hashes. It omits `manifest.source_signatures` when there are no source signatures.

1. After release, an authorised submitter, sponsor, approver, auditor or effective administrator with the required clearance can fetch `GET /api/v4/transfer/quarantine/{id}/receipt`. Take the receipt object from `api_response`. If the recipient cannot fetch it directly, an authorised participant can send that object through an approved channel.
2. When verifying another agency’s receipt, obtain the sending agency’s public signing key through an independent trusted channel. Do not take the key from the receipt itself. Without an explicit key, the receiving server uses its own agency key.
3. On the receiving server, sign in and send `POST /api/v4/transfer/receipt/verify` with the receipt object in `receipt` and the trusted sender key in `trusted_public_key_pem`. Include the released bytes as `file_base64` to verify the file as well.
4. Require `api_response.valid` to be true. An HTTP 200 response alone does not establish validity. If you supplied the file, also require `api_response.file_verified` to be true. Otherwise compare the released file’s SHA-256 digest with `manifest.output_sha256` in the verified receipt.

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
