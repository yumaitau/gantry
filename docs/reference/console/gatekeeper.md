# Gatekeeper

> Route: `/gatekeeper` (tabs: `?tab=dlp`, `?tab=sbom`, `?tab=feeds`) · Source: `frontend/src/pages/GatekeeperPage.tsx`, `frontend/src/components/{DlpPolicyDialog,ThreatPlatforms}.tsx`, `crates/gantry-server/src/routes/gatekeeper.rs` · Access: any signed-in user can try files and look things up; only administrators can change anything

![Gatekeeper page](../../assets/screenshots/08-gatekeeper.png)

## Purpose and access

The Gatekeeper decides whether a file may pass: whether it is what its name says, whether it is malicious, whether it has sensitive data, whether it could be cleaned, and whether it has known vulnerabilities. Transfers, shares, and watched folders use its profiles. The page is in the group **Clean & transfer**.

| Tab | Address | What it is for |
| --- | --- | --- |
| **Profiles** | `/gatekeeper` | Which checks a file has to pass, and trying a file |
| **Sensitive data** | `?tab=dlp` | What counts as sensitive (DLP policies), and looking for it in a file |
| **Vulnerabilities** | `?tab=sbom` | The software in a file, and its known vulnerabilities |
| **Threat feeds** | `?tab=feeds` | Where the badlist gets its entries, and looking up an indicator |

What you entered in a tab, and its results, are gone when you go to another tab.

## Profiles

The table says what each profile does. Hover over a name for its description.

| Column | What it says |
| --- | --- |
| **Wrong file type** | What happens if a file is not what its name says: block, warn, or allow |
| **Threat score from** | From which score on, and what happens then |
| **Sensitive data** | What the profile does with it, or **By policy** and the DLP policy that decides |
| **Vulnerabilities** | From which severity on a file is blocked |
| **Locked archives** | What happens with archives and documents that need a password |
| **Cleaned with** | The [CDR policy](policies.md), and whether a watermark is added |

Four profiles come with Gantry:

| Profile | What it is for | Score | Wrong type | Sensitive data | Cleaned with | Vulnerabilities | Locked | Threats |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `default` | Everyday files. Threats are blocked, and locked archives are held. | 500 | Warn | By policy `default` (only reported where an older version made the profile) | `default` | Allow | Hold | Block |
| `zero-trust` | Uploads from the web. Sensitive data is blacked out in the copy that leaves, and anything doubtful is blocked. | 300 | Block | Redact (`strict`) | `strict`, watermark | Block critical | Block | Block |
| `email-gateway` | Attachments of emails. Threats and locked archives are held, and sensitive data is blocked. | 500 | Block | Block (`default`) | `default` | Block high | Hold | Hold |
| `kiosk` | Files from USB sticks and other media. The strictest one. | 100 | Block | Block (`strict`) | `strict`, watermark | Block high | Block | Block |

### Try a file

1. Choose the **Profile**.
2. Choose **Upload file** and then **Choose file**, or **Paste text**. There are samples to see how the checks work.
3. Click **Check file**. Nothing is stored or sent on.

| Result | Meaning |
| --- | --- |
| **Allowed** | The profile permits the file. Read the checks below for any gaps. |
| **Cleaned** | It can leave without what was taken out |
| **Held** | A reviewer has to decide about it |
| **Blocked** | The reasons are listed below |

If sensitive data was found and the file may leave with it, the result says so. **Download clean output** or **Download redacted output** has the file as it would leave. When a check has gaps, the button for an unchanged file reads **Download output**. The table below says what each check did: **File type**, **Threat score**, **Sensitive data**, **Cleaning**, and **Vulnerabilities**.

### Read the checks before relying on a result

**Allowed** is a policy decision. A count covers only what Gantry could inspect. The default profile follows the selected DLP policy and sets **Vulnerabilities** to **None (report only)**. Gantry still looks for packages with this setting.

| Check result | What happened | What to do |
| --- | --- | --- |
| **Pass** | The check finished under the selected rules. Only recognised formats and available advisories are covered. | Read the findings and any notes on the age or scope of the data. |
| **Partial** | Gantry reached a limit or could read only part of the file. A count of zero covers the part checked. | Obtain a complete copy or split the material into supported files and check each again. |
| **Skipped** | The profile omitted the check, the DLP policy was off, or all package workers were busy. | Check the reason. Choose an enabled policy or retry when a worker is free. |
| **Failed** | The optional package worker stopped without returning a report. | Check worker health and retry. If it happens again, have an administrator investigate. |
| **Unreadable** | Gantry could not read the archive or configured vulnerability data. | Verify the archive or replace the advisory data, then rerun the check. |

A profile can permit a file with gaps in optional checks. **It has no sensitive data** still requires a complete search with no matches. With a vulnerability threshold, an incomplete package check still stops the file or asks for a retry. Review the transfer decision separately from the profile result.

**After upgrading**, existing rules and saved transfers stay as they were. Earlier records may lack these distinctions. Check the original file again for fresh evidence before relying on an older zero count. No new setting is required.

### Make or change a profile

For administrators. Click **New profile**, or **Edit** in a row, and fill in the form below the table.

| Field | What it does |
| --- | --- |
| **Profile name** | Lower-case letters, digits, `-`, and `_`. It cannot be changed later. |
| **Channel** | A note on where the files come from, such as `email` |
| **Threat score from** | From this score on, a file is a threat. 500 at first. |
| **What happens then** | Both **Block** and **Hold** keep the file from leaving. With **Hold**, a reviewer gets the cleaned copy and can release that. With **Block**, only an administrator can release the file, as it was sent. **Clean** lets the cleaned file go. It also decides what happens if a check fails: with **Hold** the file is held, otherwise blocked. |
| **Sensitive data** | **As the DLP policy says**, or one action for everything that the policy looks for: report, redact, or block. **Off** looks for nothing. |
| **Policy for sensitive data** | The DLP policy, from the tab **Sensitive data** |
| **Cleaned with** | The [CDR policy](policies.md) |
| **Vulnerabilities** | From which severity on a file is blocked, or **None (report only)** |
| **Locked archives** | **Hold**, **Block**, or **Allow** |
| **Verify true file type**, **Block type mismatch** | Whether Gantry compares the content with the name, and whether a difference blocks the file |
| **Enable CDR** | Whether files are cleaned |
| **Apply watermark** | Whether cleaned files get a watermark |

Click **Save profile**.

Profiles that came with Gantry can be changed, but not deleted. If you delete one of your own, whatever names it is refused from then on, so change the shares and folders that use it first.

## Sensitive data

A DLP policy says what to look for, and what happens when it is found. A policy counts where a profile uses it, and the setting of the profile comes first.

| Column | What it covers |
| --- | --- |
| **Keys and tokens** | Private keys, and keys and tokens of AWS, GitHub, Google Cloud, Slack, and Stripe. Not passwords. |
| **Card and bank numbers** | Card numbers and IBANs |
| **Business numbers** | ABNs, ACNs, and BSBs. The `default` policy does not look for them, because they are public and on every Australian invoice. |
| **Government IDs** | Tax file, Medicare, and Australian passport numbers, and US social security numbers |
| **Personal data** | Email addresses and phone numbers |
| **Own rules** | How many patterns of your own the policy has |

### Make or change a DLP policy

For administrators. Click **New policy**, or **Edit** in a row. A new policy starts as a copy of another one.

1. For each kind, choose **Allow** (do not look for it), **Detect** (report it), **Redact** (replace it), or **Block** (refuse the file). If something is redacted, **Replace it with** has the text that takes its place.
2. Under **Own rules**, **Add rule** looks for a pattern of your own, written as a [regular expression](https://docs.rs/regex/latest/regex/#syntax). `CAB-\d{4,6}` finds CAB-20417, and `(?i)\bproject wattle\b` finds these words in upper or lower case. A policy can have 64 rules. A pattern with a mistake is refused, with the reason next to it.
3. The form names the profiles that use the policy, and what they make of it. If none does, choose the policy in a profile, or it has no effect.
4. Click **Save**.

While **This policy is on** is not ticked, nothing is looked for where the policy is used. **Reset** gives `default`, `strict`, and `redact` their first settings again. **Delete** removes others.

Transfer policies that ask for **It has no sensitive data** hold a file for anything that is found, also if it is only reported.

### Look for sensitive data

1. Choose the **Policy**, and **Paste text** or **Upload file** (text, CSV, HTML, Word, Excel, or PDF).
2. Tick **Black out what is found** for a copy without it.
3. Click **Scan**.

The result says how much was found, and whether the policy blocks the file. The table has the rule, where it was found, and the match, with most of it hidden. **Show result** shows a short text with the data blacked out, and **Download** saves it.

**Partial search** means the rest of the file remains unchecked. A disabled policy cannot run a standalone search. Choose an enabled one on the **Sensitive data** tab.

![Partial search with zero matches in the part checked](../../assets/screenshots/21-partial-search.png)

A block caused by an inspection limit still stops the file. The reason appears separately from the number of sensitive matches. Zero matches can therefore accompany a block. Check the original and any cleaned copy. A report-only match found in the cleaned copy appears in the stage detail and follows the transfer policy.

If the profile requests a search but the policy is disabled, **Skipped** leaves a gap. Open **Sensitive data**, select an enabled policy and check again. A profile that deliberately leaves the search off does not request the check.

![Allowed result with a skipped sensitive data search](../../assets/screenshots/25-skipped-policy.png)

## Vulnerabilities

1. Choose **Upload file**, for a lock file, an archive, or a Windows program, or **Paste manifest**. If you paste, the **Filename** says which kind it is, such as `package-lock.json`.
2. Click **Check file**.

**Vulnerabilities** has the advisories, with the installed version and the one that fixes it. **Packages** has everything that was found, and can be narrowed. **Download as CycloneDX** saves the list as a software bill of materials (`sbom.cdx.json`).

Gantry reads the lock files of npm, Yarn, pnpm, Python (pip, Poetry, uv, PDM, Pipenv), Cargo, Go, Maven, Composer, Bundler, NuGet, and Gradle. It checks them against advisories that it has with it, and needs no connection to the internet. If it does not know the format, the lists are empty.

A partial package list can help identify known risks. An empty list cannot establish that an unrecognised format contains no packages. When the inventory or advisory check is incomplete, the CycloneDX download carries `gantry:package_check` with value `incomplete` in `metadata.properties`. Check the warnings in Gantry for the reason.

### Upgrading inspection policies

Expect more holds when a profile requires a vulnerability check. If a supported manifest cannot be read in full, including one inside a ZIP or TAR, Gantry keeps any packages it could identify and marks the inventory incomplete. **None** reports the gap. A threshold such as **High** holds or blocks the file even with no known vulnerabilities. Regenerate the manifest with its package manager, rebuild the archive and check again. Unpack unsupported formats such as RAR and 7z in an approved environment and submit the supported files.

The package check reads manifests directly inside ZIP and TAR files. When an entry name indicates another archive, the report identifies that entry as uninspected. Extract it in an approved environment and submit the contents separately. Cleaning an inner document does not establish which packages the inner archive contains. Recognition by name cannot identify every renamed file.

After upgrading, a required check can hold a previously accepted JAR or WAR with embedded libraries, or a ZIP containing even a single compressed log or web asset such as `app.js.gz`. The package check does not decompress these nested gzip streams to distinguish ordinary files from archives. Rehearse the upgrade with examples from each route. Ask for flat inputs or inspect and resubmit the extracted files separately. A pass for one member does not clear the original archive.

For a TAR compressed with gzip, Gantry reads the gzip members together under one 32 MiB limit. It checks the later entries of concatenated TARs too. A damaged stream or exceeded limit makes the check incomplete. Regenerate the archive or submit smaller projects separately.

A **Partial** result can also mean the manifest was readable but some dependencies had **no fixed version**. Gantry gives a count. Ranges, aliases, workspace references and Maven dependencies managed elsewhere may leave the installed version unknown. Gantry can still compare a declared lower bound, and a known vulnerability can still stop the file. The missing version alone does not cause a hold. Supply a lock file from the build or a resolved dependency list. For declarations without a numeric estimate, such as `workspace:*`, a readable npm, Yarn or pnpm lock in the same directory clears this notice for names it lists with a fixed version. Check nested projects separately. Short npm versions such as `4.17` are ranges. A full prerelease such as `1.0.0-next.3` can be compared.

For a simple npm range such as `^1.2.3` or `~1.2.3`, keep `package.json` and the build’s `package-lock.json` in the same folder. A single compatible direct version in the lock’s `packages` section replaces the estimated lower bound in the inventory and advisory check. For example, `^1.2.3` with an installed `1.2.9` is checked at `1.2.9`. Other installed versions are checked separately. When two folders have identical manifests but different locks, the extracted copy cannot be matched to one set of installed versions. Gantry checks each folder in the archive and does not pass either lock to the copy. Submit the projects separately if the copy produces a finding for the lower bound. If the direct entry is missing, ambiguous or incompatible, the estimate remains and the report flags the unresolved declaration. This also applies when a folder contains different `package-lock.json` and `npm-shrinkwrap.json` files, even if only one lists the dependency. Submit the lock used by the build.

Gantry accepts empty Yarn lock files, both documents of a pnpm lock and local uv projects with dynamic versions. Git, path and URL references, editable installs and references to other requirements files can leave versions unknown. The count covers declarations, so an included file can represent several packages. Supply resolved versions from the build. An exact Python version is compared even when a range or exclusion comes before the pin. If Gantry reports an unreadable Python requirement, check the package name and regenerate the file as a single UTF-8 document.

A truncated record, a missing required section or an unsupported archive needs a fresh export or a supported archive format. Keep the final newline when exporting line-oriented lock files. For pnpm, Gantry limits indentation and nested collections before reading YAML. Re-export deeply nested input as a standard lock file. A cut exactly at a valid line boundary can be indistinguishable from a complete file. Compare the export with the build output before relying on it. Earlier reports have no count for dependencies without a fixed version.

ICAP uploads requiring a sensitive data check can also stop after upgrade if the default DLP policy is disabled. Enable it, confirm the rules and retry. Check the audit log for the refusal reason. Old reports and prior deliveries are unchanged.

![Package check after an interrupted archive upload](../../assets/screenshots/22-package-check.png)

## Threat feeds

### Threat intelligence platforms

For administrators. OpenCTI, MISP, and TAXII 2.1 servers that fill the [badlist](lists.md). Each row says how often it is synced, when it last was, and what went wrong.

Click **Add platform**, and enter the kind, a name, the address (for TAXII also the **Collection ID**), how to sign in, how often to **Sync**, and the **Marking** for indicators that have none. For MISP, **Only with these tags** narrows what is fetched.

- **Look indicators up there**: the platform is asked when somebody looks something up below, so it sees what they look for.
- **Administrators may send findings there**: through the API. Nothing is sent by itself.

**Test** signs in without fetching anything. **Sync now** fetches what is new. **Delete** removes the connection; indicators that came from it stay on the badlist.

### Vulnerability data

For administrators, for networks without internet. Without this data, Gantry knows only a few well-known vulnerabilities, and results say so.

[OSV](https://osv.dev) publishes one ZIP file for each of crates.io, Go, Maven, npm, NuGet, Packagist, PyPI, and RubyGems, and Gantry reads them as they are. They are at `https://osv-vulnerabilities.storage.googleapis.com/<name>/all.zip`, with each of these names.

1. Download the files that you need on a computer with internet. The one for npm is the largest, with about 230 MB.
2. Bring them over, and click **Import ZIP files**. You can choose several at once.

They are all called `all.zip`, and Gantry sees which one is which. A new file takes the place of the old data for the same packages. If something is wrong with it, it is older, or it has far fewer advisories, the old data stays. **Data from** says when the newest advisory was changed. After 30 days, results point out that the data is old.

If data is damaged, profiles that do not allow vulnerabilities hold files with such packages until you import it again.

The data also has packages that were made to do harm. They count as critical. Several advisories about one vulnerability become one line, with its CVE number if there is one, and with the version that fixes it according to all of them.

If a proxy in front of Gantry limits uploads, allow 300 MB, or use the command on the server: `sudo -u gantry /usr/local/bin/gantry --data-dir /var/lib/gantry --import-advisories npm.zip pypi.zip`. OSV does not sign its files, so check where they come from. The audit log has the SHA-256 of each one.

### Import a threat feed

For administrators, for networks without a connection. Choose the **Format**, paste the feed under **Content** or click **Load from file**, and click **Import feed**.

| Format | Where the entries go |
| --- | --- |
| **MalwareBazaar SHA-256**, **ThreatFox IOC JSON**, **STIX 2.1 Bundle** | The badlist |
| **YARA Ruleset Bundle** | The [signatures](signatures.md) |

Up to 5,000 entries are taken at once. Entries that you turned off stay off if you import them again.

### Look up an indicator

Choose the **Kind** (IP, domain, URL, or hash) and the **Classification**, enter the **Indicator**, and click **Look up**. The answer says how many sources know it as malicious.

Gantry asks the badlist first, then what it remembers from earlier, then platforms that are set up for it, and last MetaDefender Cloud, if there is a key for it. Nothing with a high marking is sent to outside services: `TLP:AMBER+STRICT` and `TLP:RED`, or `PROTECTED` and above. The page says so when you choose one.

### MetaDefender Cloud

Only there if a key is set up (`GANTRY_METADEFENDER_API_KEY`). It says whether the service answers, and how much of the quota is left. Only **Check** by an administrator asks it anew. Others see the last answer.

## Messages

| Message | Meaning |
| --- | --- |
| `Gatekeeper profile '<name>' not found`, `DLP policy '<name>' not found`, `CDR policy '<name>' not found` | Something names a policy or profile that was deleted. The file is refused, not let through. |
| `Payload size <n> bytes exceeds maximum allowed <max> bytes` | The file is larger than [`--max-file-mib`](../CONFIGURATION.md) allows |
| `Invalid hash IOC '<value>'; …` | A hash has 32, 40, or 64 digits |
| `External threat intelligence lookup rate limit exceeded; retry later` | At most 30 lookups in a minute for each person |

## API

| Method | Path | Used by |
| --- | --- | --- |
| GET, PUT, DELETE | `/api/v4/gatekeeper/profile`, `/{name}` | Profiles |
| POST | `/api/v4/gatekeeper/evaluate` | **Try a file** |
| GET, PUT, DELETE | `/api/v4/dlp/policy`, `/{name}` | DLP policies |
| POST | `/api/v4/dlp/scan` | **Scan** |
| POST | `/api/v4/sbom/assess` | **Vulnerabilities** |
| GET, POST, DELETE | `/api/v4/advisories` | **Vulnerability data** |
| GET, POST, DELETE | `/api/v4/intel/tip`, `/{id}`, `/{id}/test`, `/{id}/sync` | Threat intelligence platforms |
| POST | `/api/v4/feeds/import` | **Import feed** |
| POST | `/api/v4/intel/ioc` | **Look up** |
| GET | `/api/v4/intel/metadefender/status` | MetaDefender Cloud |

Reading, trying, and looking up needs a signed-in user. The rest needs an administrator, with an API key one that has `E`.
