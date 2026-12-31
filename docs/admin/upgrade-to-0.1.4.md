# Before and after the update to 0.1.4

For administrators. Read the first part **before** you install it. It decides whether files still go the next morning.

## Before the update

### 1. Is an antivirus set up?

From 0.1.4 on, **automatic release normally requires a completed antivirus scan.** This also applies to mail and to changed copies. Empty files and files the scan clears against the safelist are exempt from the antivirus requirement. Other checks still apply. Built-in signatures alone do not count as an antivirus.

Open **System → Status**, and look under **Antivirus and threat intelligence**. One of these has to be there, and **Test** has to say **Works**:

- ClamAV (`GANTRY_CLAMD_ADDR`)
- Microsoft Defender on the same server (`GANTRY_MDE_LOCAL_CMD`)
- MetaDefender Core (`GANTRY_METADEFENDER_CORE_URL`)
- an antivirus that speaks ICAP (`GANTRY_ICAP_AV_ENDPOINTS`)

If there is none, choose one of two ways:

| Way | What to do |
| :--- | :--- |
| **Set one up first.** We suggest that. | [Connect the antivirus](../guides/02-administrator-setup.md#connect-the-antivirus), and test it. Then update. |
| **Go on without one,** for example because another system scans everything | Update at a quiet time. Right after the start, sign in as an administrator, open **System → Status**, click **Let files go without an antivirus…**, and say why. **Until then, files requiring an antivirus are held.** With `GANTRY_TWO_ADMINISTRATORS`, have the second administrator there. |

If you miss this step, **Overview** and **Status** show a red warning. With outgoing mail configured, Gantry emails active administrators who have an address. Files that were held in that time have to be sent again. **Bundles of a data diode** are not accepted in that time (`503`), and do not use up their number. Keep them, and take them in again once there is an antivirus.

### 2. Do you use the mail gateway?

The transfer policy (`GANTRY_SMTP_POLICY`, usually `external-exchange`) counts for mail as it does for files. Look at it under **Transfers → Policies**:

- **It has no sensitive data:** with this tick, a mail with a card number or a tax file number is held, and only an administrator can release it, also if the Gatekeeper profile only reports such data. Take the tick away in a policy of its own for mail if your people are supposed to get such data.
- **A second person approves files that go down:** a mail with a higher marking than where it goes waits. With `external-exchange`, which lets nothing higher out, only an administrator can release it.
- **A check that is turned off counts as missing.** If the policy says that mail has no sensitive data, or was cleaned, and the Gatekeeper profile `email-gateway` has that check turned off, mail is held: without the check for sensitive data every mail, and without cleaning every mail with a web page in it. Turn the check on, or take the tick away.
- **It was cleaned:** an attachment that cannot be cleaned needs an administrator.

### 3. Are all services on?

Open **Detection → Services**. Keep `YaraScanner` and at least one signature enabled for non-empty files. If `Extract` is off, formats that require unpacking cannot pass automatically.

### 4. Do you use a cleaning policy that does not scan web traffic?

Open **Policies**, and look for **Scan ICAP traffic for malware** in each cleaning policy. Where it is off, it only counts from this version on if an administrator has accepted to work without an antivirus. If not, web traffic is scanned like everything else, which takes longer, and is blocked if there is no antivirus.

### 5. Tell reviewers about files that wait

Open **Transfers → Quarantine** after the update. For a waiting file, look at who can release it.

- **Nobody can approve this transfer.** If the record cannot establish which copy may leave or which verdict applies, reject the transfer and request a fresh submission. An urgent override cannot replace missing evidence.
- **Only an administrator** can release a file with an unfinished check, and only with an urgent override if the policy permits one. This also applies if a required antivirus scan is missing. Prefer a fresh submission after the checks are working.

Do not approve waiting files before the update just to clear the queue.

### 6. Make a backup

As before each update: [how](deployment-guide.md#update-and-go-back).

## After the update

1. Check **Overview**. With an antivirus configured and no exception, there is no red antivirus warning. If you accepted working without one, the red **Files go without an antivirus** banner stays visible. Check the name, date and reason. End the exception under **System → Status** once the antivirus is ready.
2. Send a small file. It arrives.
3. Send yourself a mail through the gateway with a harmless attachment. It arrives.
4. Look at **Transfers → Quarantine**. Files and mails that wait with **Could not be looked into** were not scanned. Have them sent again.
5. [Check past releases](#check-past-releases) and [earlier antivirus coverage](#check-earlier-antivirus-coverage), including storage tags.

**It worked if** the file and the mail have arrived.

### Check past releases

Do this after upgrading if you used `zero-trust` or any profile that blacks out sensitive data. In 0.1.3 and earlier, a file released after a person approved it could still contain data that its record says was blacked out. Updating cannot recall a copy someone already has.

1. Sign in as an administrator cleared to see the transfers. Open **Clean & transfer → Transfers → Report**. Leave **Partner** empty. Set **Sent from** and **to** to cover the whole period you used those profiles, up to the update. Click **Show**. Save **Spreadsheet (CSV)** and keep it with the audit records under the same access controls. Ask a cleared administrator to cover any markings you cannot see.
2. Start with rows where `sensitive_data` contains `blacked out` and `released_at_utc` has a date. Group by `transfer_id` and retain all the link rows. Include releases later taken back or expired. Check `decisions` for a person's approval. A file released only by the policy, without a person, falls outside this particular fault. A file that was never released did not leave through that transfer.
3. Cross-check the records, even if the spreadsheet found nothing. Its sensitive data column contains what the check reported and can be empty. With the same administrator account, read `GET /api/v4/transfer/quarantine?limit=100&offset=0`. Check `api_response.items`. Add 100 to `offset` while `api_response.has_more` is true. Look for `status` of `approved_released` and `gatekeeper_summary.redacted` set to `true`. Check past approvals and the audit log as well, including releases taken back, expired or put back for review. The current status alone can miss them.
4. For each candidate, read `GET /api/v4/transfer/quarantine/{id}` with the transfer ID. Compare the following fields in `api_response` with the report.

   | Record | What to do |
   | :--- | :--- |
   | `redacted` is true in `gatekeeper_summary`, but `clean_sha256` is missing, empty or the same as `sha256` | There is no evidence of a separate blacked-out copy. Treat the data as exposed. The spreadsheet calls the copy hash `sha256_of_copy`. |
   | `gatekeeper_summary.clean_sha256_is_raw_plaintext` is true | The copy is the decrypted original. Treat it as exposed even though the hashes differ. |
   | A different copy is recorded | Its hash identifies the bytes. It cannot prove the data was removed. This matters especially for a file held for its threat score. Have a cleared reviewer check the exact retained copy in an approved environment. If it is unavailable, the evidence is incomplete or the data remains, treat it as exposed. |

5. For each exposed or uncertain release, open it in **Transfers** and choose **Take back the release** if still available. Give the reason. Check other releases of the same file and revoke any remaining links under **External shares**. Keep the transfer ID, dates, decisions, destinations and evidence. Follow your incident procedure, contact recipients through approved channels and arrange removal of copies. Ask the sender for a fresh submission and verify the new copy before releasing it.

A release shows when access was granted. It cannot prove who read the file. Check `taken_at_utc` for completed link downloads, `broke_off_at_utc` for interrupted ones and the audit and delivery records for other routes. Missing entries cannot rule out access. Do not roll back to retrieve a file Gantry refuses to release.

### Check earlier antivirus coverage

- An update does not scan old releases again. Files and links released without an antivirus in 0.1.3 can still work until they expire or you withdraw access. Use the report above for the dates when coverage was missing or uncertain. Check the scan evidence for each release. Take back affected releases and revoke remaining links, then have the sender submit the file again with a working antivirus. Issue new links only after the checks pass.
- A file that became known malware while it waited may now be refused at download even if an administrator previously approved it. Some older records with a high threat score from MetaDefender Core or ICAP antivirus cannot distinguish a malware finding from a score. If Gantry refuses approval, reject the waiting transfer and request a new scan through a fresh submission.
- A storage tag of `clean` from a time without antivirus coverage does not show that an antivirus checked the file. After connecting and testing the engine, use **Rescan everything** on each affected store before relying on those tags.

## What else is different

- The default [cleaning policy](../reference/console/policies.md#rules) removes Office comment author lists and PDF application data in `/PieceInfo`. Existing copies stay as they are. Clean the source again if you need a new copy.

- **Nobody can release known malware,** also not with an urgent override. If the antivirus is wrong about a file, put it on the safelist and have it sent again. A different cleaned copy still needs a complete scan. If the badlist is wrong, take the entry away. That also counts if it became known while the file waited for a reviewer. Gantry also checks for known malware before it hands over a released file.
- **Each download of a sample** from **Files** is in the audit log, as `file.download`, or as `file.download.restricted` for a restricted marking.
- **The cleaned copy is scanned too,** for malware and for sensitive data. Allow extra time for photos and scanned pages. See the [measured times](deployment-guide.md#how-big-the-server-has-to-be).
- **A check that did not finish** needs an administrator with an urgent override, as if it had found something.
- **If somebody changes a rule while a file is checked,** the file is held, or the mail is tried again, so that the new rule counts.
- **Storage scans** give files the tag `not-scanned`, and not `clean`, as long as no antivirus is set up and nobody has accepted that. A policy that lets people read only what is `clean` then keeps them from files that are scanned in this time.
- **`POST /api/v4/gatekeeper/evaluate` with `run_scan: false`** still says what the rules think, and gives no file back.

## Go back

If you must go back, pause transfers and access to shared files first. Install 0.1.3 with the same data. It ignores the antivirus exception and lacks the new checks on older records. Keep access paused until you can enforce those checks again.
