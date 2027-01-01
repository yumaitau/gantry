# Gateway checks for a Gantry pilot

Gantry is **not an evaluated cross-domain solution (CDS)**. This is the project's own assessment of eight controls in the December 2026 Information Security Manual (ISM). Gantry has not undergone an IRAP assessment. Use the [full matrix](ISM_CONTROLS_MATRIX.md) for the scope, limits and remaining controls.

| Control | ASD wording | Gantry | Verify at your gateway |
| --- | --- | --- | --- |
| ISM-0659 | Files imported or exported via gateways or CDSs undergo content filtering checks. | Yes | Trace each import and export path through the filter. |
| ISM-0651 | Files identified by content filtering checks as malicious, or that cannot be inspected, are blocked. | Yes | Leave **Urgent override** off. Check that an unreadable file stays held. |
| ISM-0652 | Files identified by content filtering checks as suspicious are quarantined until reviewed and subsequently approved or not approved for release. | Yes | Assign reviewers. Confirm the sender cannot approve their own transfer. |
| ISM-1287 | Files imported or exported via gateways or CDSs undergo content sanitisation. | Yes | Inspect a rebuilt copy and the changes in its report. Check [format support](reference/console/policies.md). |
| ISM-1284 | Files imported or exported via gateways or CDSs undergo content validation. | Yes | Submit a malformed file of a supported type and check the refusal. |
| ISM-0649 | Files imported or exported via gateways or CDSs are filtered for allowed file types. | With a setting | Set **Kinds of files** in the transfer policy. Test a disallowed type inside an archive. |
| ISM-1288 | Files imported or exported via gateways or CDSs undergo antivirus scanning using multiple different scanning engines. | With a setting | Connect at least two different antivirus engines and check the results of each. |
| ISM-1389 | Executable files imported via gateways or CDSs are automatically executed in a sandbox to detect any suspicious behaviour. | No | Gantry does not run executables. Exclude them or arrange a separate sandbox. |

**Yes** means built in. **With a setting** requires configuration or another service. **No** means Gantry does not provide the control. None of these eight is rated **Partly**. Record the settings and results for your installation in the [pilot checklist](PILOT_CHECKLIST.md).

Control wording © Commonwealth of Australia, Australian Signals Directorate, [ISM guidelines for gateways](https://www.cyber.gov.au/business-government/asds-cyber-security-frameworks/ism/cyber-security-guidelines/guidelines-for-gateways), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Checks and ratings are Gantry's.
