# Operating Gantry for separate clients

**One installation per client.** Gantry is single-server software without multi-tenancy or high availability. A policy, marking, separate user or dashboard filter is not a client boundary. The mail gateway does not filter spam. Read the [readiness audit](ENTERPRISE_READINESS_AUDIT.md) before agreeing to service levels.

## Establish two isolated test installations

1. Follow the [Linux installation guide](LINUX_AND_OFFLINE.md) on two separate, isolated hosts. Use independent DNS names, TLS identities, administrators, API keys, data directories, volumes, encryption and signing keys, antivirus connections and backup destinations. Do not initialise the second server by copying the first server's data.
2. Record the owner, version, approved network paths, recovery objectives, marking preset, permitted recipients and escalation contact for each installation. Restrict administrative access by client. Test that an account and API key issued for the first installation cannot access the second.
3. Perform the [portal exercise](PORTAL_PILOT.md) separately using distinct synthetic file names. Check that the other installation shows none of the files, links, transfer IDs or audit events. A public share URL grants access to its issuing server. Account isolation alone cannot protect a forwarded link.

## Central monitoring

Use a separate receiver, credentials and access policy per client. The provider may aggregate health counts only where authorised. Restrict access to raw events and backups. Account names, addresses and filenames can identify people.

- In **Status → Connections → Add destination**, choose **CEF Syslog**, TLS, the approved host and port, and its trusted CA certificate. For Sentinel use **Microsoft Sentinel** with the client's approved rule URL and protected credential. See [destination configuration](reference/CONFIGURATION.md#15-siem-and-telemetry-output-sinks).
- For CEF, give each sending instance a stable, distinct `GANTRY_SINK_HOSTNAME`. Match `shost` and `externalId` to the sender and event. Set the minimum score to zero for the test. Audit export needs its own approval and **Also send the audit log**. Keep restricted exports disabled. Compare the receiver's event to the source and confirm it is absent from the other client's view.
- In the test environment interrupt one receiver. Inspect the waiting and failure counts, restore the connection and reconcile the events. For Sentinel identify the client by its destination. With audit export enabled, match the transfer ID to `SubmissionId` and compare `Verdict` and `TimeGenerated`. Sentinel records lack the CEF sender and event ID fields. Check the other installation continued independently. Record events excluded by marking separately from delivery failures. Remove console test destinations only after the queue drains. Deleting a destination loses its waiting events.

## Backup, upgrade and return to service

- At the agreed interval create and verify an [online backup](BACKUP_AND_DR.md). Store each client's escrowed keys separately from its backups. Check age, available space, retention, failed checks and delivery backlog. Practise restoration on a clean isolated host before relying on a backup.
- Schedule one client at a time. Verify the [signed release](RELEASES.md#check-what-you-downloaded), record the old version and digest, stop intake and reconcile outstanding deliveries. Save a verified pre-upgrade backup, keys and configuration. Keep the previous package. Follow the [upgrade instructions](LINUX_AND_OFFLINE.md) for the installation method.
- Check readiness, administrator sign-in, the audit chain, signing identity, an existing transfer and its bytes. Repeat a successful submission, a hold and a receiver check. Reopen intake only after the designated client owner accepts the evidence.
- To rehearse rollback, isolate the upgraded server, stop Gantry and confirm the service is inactive. The installer restarts a service it found running. Keep the migrated data separately. Reinstall the earlier version with the service stopped and [restore](BACKUP_AND_DR.md#restore) the pre-upgrade backup into empty storage. Restore the matching keys and configuration, verify the audit chain, then start Gantry. Do not start an older binary on migrated data. Reconcile later writes and approvals before resuming. Check the same transfer, audit and destination evidence again. Record elapsed outage time and any data gap for that client.
