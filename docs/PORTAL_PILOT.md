# Pilot an upload route for a submissions portal

Use a separate test installation of Gantry 0.1.5 with the TLP marking preset. An applicant follows an individual upload link from the portal. The portal operator retrieves the permitted copy after a different person approves it. This exercise uses a manual handover. It does not build a connector or give the portal access to Gantry's file store.

If the portal already passes uploads to a scanner, see [ICAP and managed file transfer](ICAP_MFT_INTEROP.md). A scanning response alone does not provide this review queue.

## Prepare the route

1. Use HTTPS, a working antivirus connection and synthetic files. Give the sponsor permission to create a share and give both test accounts the approver role. This tests the ban on approving your own submission. Use a sponsor cleared for `TLP:GREEN` and an independent reviewer cleared for `TLP:AMBER` or higher. Keep an administrator available to configure the pilot.
2. Under **Gatekeeper → Sensitive data**, confirm that the built-in `strict` policy is enabled and detects email addresses under **Personal data**. Under **Profiles**, create `portal-pilot`. Select that policy, set **Sensitive data** to **Block**, enable CDR with the default cleaning policy, enable type verification and blocking of mismatches, and hold locked archives. Save the profile. See [inspection settings](reference/console/gatekeeper.md).
3. Record the current **Transfers → Policies → external-exchange** settings. Incoming shares use this policy. Editing it affects other shares on this installation. Allow higher and same classifications, require approval for files going up, set one approval and turn **Urgent override** off. Require cleaning, a clean sensitive-data result and a matching content marking. Confirm any required second administrator has accepted the change.
4. As sponsor, open **Transfers → External shares**. Enter a synthetic recipient, select **send files**, `TLP:GREEN`, profile `portal-pilot`, one hour, three files and a documented retention purpose. Create the share. Give the link only to the invited test user. Keep it out of public pages, analytics and logs. Send any passphrase separately.
5. Use [Status → Connections](reference/console/status.md#connections) to add **Microsoft Sentinel** only if an approved test destination already exists. Set its data collection rule URL and authentication through the protected form. Use a minimum score of zero for the pilot. Enable **Also send the audit log** only when the receiver is authorised for those details. Keep the default export restrictions. Without a receiver record this step as untested.

## Follow one submission

- In a separate browser session send `submission.txt` containing only `Planning submission for lot seven`. Check the [recipient page](reference/console/public-share.md) and open the file from **Files they sent**. For this example external input starts at the unrestricted marking and goes up to `TLP:GREEN`. Confirm it waits for approval. A same-level transfer does not exercise that rule. If it releases automatically, stop and check the effective policy before continuing.
- The sponsor must be unable to approve. As the independent approver, check the marking, scan details, destination and proposed output in [Quarantine](reference/console/transfers.md#quarantine). Select **Approve and release** only if the required checks passed. Retrieve the released file as sponsor, check the contents and match the output hash to the [receipt](SIGNED_FILES.md#what-receivers-get) before giving it to the portal operator.
- Repeat with a distinct file containing `test@example.org`. Check the sensitive-data finding and confirm no automatic delivery. Reject it. Then submit a text file with `TLP:AMBER` on the first line. As the independent reviewer inspect the detected marking and hold reason. Confirm that the sponsor cannot read the higher-marked file. Do not override it.
- With audit export enabled, compare transfer IDs, decisions and times in the audit log with `SubmissionId`, `Verdict` and `TimeGenerated` at the approved Sentinel receiver. Check **Sent**, failed, waiting and marking exclusions. A local entry alone cannot establish delivery.
- On a fresh test link, interrupt the connection after sending a file. Check the sender history and transfer list before retrying. Confirm only one submission arrived. Revoke the link, reload it and confirm a new upload is refused.

Restore the original policy, wait for queued events to drain before removing the pilot destination and retire the test links and profile. Retain only approved evidence. Repeat the exercised route after an [upgrade and recovery rehearsal](PROVIDER_OPERATIONS.md).

Gantry runs as one server without high availability. Its mail gateway does not filter spam. Read the [readiness audit](ENTERPRISE_READINESS_AUDIT.md) before connecting a live portal.
