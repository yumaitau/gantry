# Gateway checks for a Gantry pilot

Gantry is **not an evaluated cross-domain solution (CDS)**. This is the project's own assessment of eight controls in the Information Security Manual (ISM), release **2026.12.18**. This release applies to every row. Gantry has not undergone an IRAP assessment. Use the [full matrix](ISM_CONTROLS_MATRIX.md) for the scope, limits and remaining controls.

| Control | ASD wording | Gantry | Limits | Evidence to collect |
| --- | --- | --- | --- | --- |
| ISM-0659 | Files imported or exported via gateways or CDSs undergo content filtering checks. | Partly supports | Only traffic routed through Gantry is checked. ICAP upload checks depend on policy. | Record an import and export result for each route in the [assurance matrix](ASSURANCE_MATRIX.md). |
| ISM-0651 | Files identified by content filtering checks as malicious, or that cannot be inspected, are blocked. | Partly supports | **Urgent override** can allow an administrator to release the original. With a CVE threshold of **None**, package coverage is optional. | Disable the override and require package inspection. Confirm an unreadable file stays held using the [release tests](../crates/gantry-server/tests/advisories.rs). |
| ISM-0652 | Files identified by content filtering checks as suspicious are quarantined until reviewed and subsequently approved or not approved for release. | Partly supports | The review path depends on the policy and channel. Some files are refused outright. | Save a quarantine decision and evidence that the sender could not approve it. |
| ISM-1287 | Files imported or exported via gateways or CDSs undergo content sanitisation. | Partly supports | Cleaning depends on [format support](reference/console/policies.md) and the active policy. | Compare the released copy with its cleaning report. |
| ISM-1284 | Files imported or exported via gateways or CDSs undergo content validation. | Partly supports | Validation depends on the active parser and supported format. | Record a malformed file refusal and a matching valid file result. |
| ISM-0649 | Files imported or exported via gateways or CDSs are filtered for allowed file types. | Supports | Configure **Kinds of files** in each directional policy. | Retain the policy and the decision for a disallowed type inside an archive. |
| ISM-1288 | Files imported or exported via gateways or CDSs undergo antivirus scanning using multiple different scanning engines. | Partly supports | Multiple scanning engines must be supplied and connected separately. | Record two distinct engine results and test an unavailable engine. |
| ISM-1389 | Executable files imported via gateways or CDSs are automatically executed in a sandbox to detect any suspicious behaviour. | Agency's task | Gantry does not execute submitted programs. | Document the exclusion rule or collect evidence from a separate sandbox. |

- **Supports** means Gantry provides the described capability within the stated scope. Some checks require configuration or a connected service.
- **Partly supports** means a material part remains outside that capability or an exception can change the outcome.
- **Agency's task** means the agency or a separate system supplies the control.
- **Not applicable** means the control falls outside the assessed use case. The agency decides applicability for its system.

Record the settings and results for your installation in the [pilot checklist](PILOT_CHECKLIST.md).

Control wording © Commonwealth of Australia, Australian Signals Directorate, [ISM guidelines for gateways](https://www.cyber.gov.au/business-government/asds-cyber-security-frameworks/ism/cyber-security-guidelines/guidelines-for-gateways), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Checks and ratings are Gantry's.
