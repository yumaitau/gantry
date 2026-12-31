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
5. **Do you scan cloud storage,** and had no antivirus until now? Click **Rescan everything** once for each store, so that all tags are from a scan with the antivirus.

**It worked if** the file and the mail have arrived.

## What else is different

- The default [cleaning policy](../reference/console/policies.md#rules) removes Office comment author lists and PDF application data in `/PieceInfo`. Existing copies stay as they are. Clean the source again if you need a new copy.

- **Nobody can release known malware,** also not with an urgent override. If the antivirus is wrong about a file, put it on the safelist and have it sent again. A different cleaned copy still needs a complete scan. If the badlist is wrong, take the entry away. That also counts if it became known while the file waited for a reviewer. Gantry also checks for known malware before it hands over a released file.
- **Each download of a sample** from **Files** is in the audit log, as `file.download`, or as `file.download.restricted` for a restricted marking.
- **The cleaned copy is scanned too,** for malware and for sensitive data. A photo or a scanned page takes about a third longer for that.
- **A check that did not finish** needs an administrator with an urgent override, as if it had found something.
- **If somebody changes a rule while a file is checked,** the file is held, or the mail is tried again, so that the new rule counts.
- **Storage scans** give files the tag `not-scanned`, and not `clean`, as long as no antivirus is set up and nobody has accepted that. A policy that lets people read only what is `clean` then keeps them from files that are scanned in this time.
- **`POST /api/v4/gatekeeper/evaluate` with `run_scan: false`** still says what the rules think, and gives no file back.

## Go back

Install 0.1.3 again. It works with the same data. What administrators accepted about the antivirus has no meaning there.
