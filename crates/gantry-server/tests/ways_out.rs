//! Every place in the server where content of a file can get out, and what guards it.
//!
//! `assurance_matrix.rs` sends files through every way out, with every way in which a check can end. That is worth
//! nothing for a way that nobody added there. So this test reads the source, and fails if a function hands out content or
//! decides about a file and is not in the lists below. Whoever adds one says here what guards it, and adds it to the
//! matrix if it decides by itself.

use std::collections::BTreeMap;
use std::path::Path;

/// Why content that is stored may be read there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Guard {
    /// `authorise_release_blob` looks at the transfer again, right before: its approval, the policy as it is now, and
    /// whether the file is known as malware.
    Release,
    /// It is checked as a new file, by the way out with this name in the matrix.
    Checked(&'static str),
    /// Nothing gets out. Gantry looks at the file for somebody who may see it, or for itself.
    StaysInside,
    /// Analysts get samples, also malicious ones. They need the clearance. Each download is written to the audit log, and
    /// for a restricted marking, also each look and each cleaned copy.
    ForAnalysts,
}
use Guard::*;

/// Functions that read files from the store.
const READS_FILES: &[(&str, &str, Guard)] = &[
    ("held_mail.rs", "send", Checked("Email")),
    ("hunt.rs", "look_at", StaysInside),
    ("kept_uploads.rs", "one", Checked("Share")),
    ("routes/file.rs", "download_file", ForAnalysts),
    ("routes/file.rs", "get_file_hex", ForAnalysts),
    ("routes/file.rs", "get_file_strings", ForAnalysts),
    ("routes/file.rs", "run_file_cdr", ForAnalysts),
    ("routes/look_inside.rs", "look_inside", StaysInside),
    ("routes/mcp.rs", "dispatch_tool", ForAnalysts),
    (
        "routes/transfers.rs",
        "check_before_sharing",
        Checked("ShareOut"),
    ),
    (
        "routes/transfers.rs",
        "deliver_approved_connector_item",
        Release,
    ),
    ("routes/transfers.rs", "download_quarantine", Release),
    ("routes/transfers.rs", "get_transfer_receipt", Release),
    ("routes/transfers.rs", "package_diode_transfer", Release),
    (
        "routes/transfers.rs",
        "public_share_download",
        Checked("ShareOut"),
    ),
    ("routes/worker.rs", "get_worker_file", ForAnalysts),
    ("safe_text.rs", "stored_file", StaysInside),
];

/// Functions that let a file go by what its checks have said. Each has a way out in the matrix.
const DECIDES: &[(&str, &str, &str)] = &[
    ("icap.rs", "scan_object", "IcapDownload"),
    ("routes/gatekeeper.rs", "evaluate", "EvaluateApi"),
    ("routes/ingest.rs", "ingest", "IngestApi"),
    ("routes/transfers.rs", "check_and_send", "Transfer"),
    ("routes/transfers.rs", "check_before_sharing", "ShareOut"),
    ("routes/transfers.rs", "ingest_diode_bundle", "Diode"),
    ("routes/transfers.rs", "sweep_connector_locked", "Connector"),
    ("routes/transfers.rs", "take_upload", "Share"),
    ("smtp_gateway.rs", "scan_part", "Email"),
];

/// Those that let nothing go by themselves, but say what others go by. A test of their own has the endings for them.
const VOUCHES: &[(&str, &str, &str)] = &[
    // The policy of a cloud store lets people read what has the tag `clean`.
    (
        "storage_scan.rs",
        "judge",
        "only_a_scan_that_ended_well_calls_a_file_clean",
    ),
];

/// Functions that answer with the content of a file, or with a copy of it.
const ANSWERS_WITH_FILES: &[(&str, &str, Guard)] = &[
    // Whoever has the file gets it cleaned or blacked out. It goes nowhere else, and the guide says that nobody looked for
    // malware in it.
    ("routes/cdr.rs", "protect", StaysInside),
    ("routes/gatekeeper.rs", "scan_dlp", StaysInside),
    ("routes/file.rs", "disarm_file", ForAnalysts),
    ("routes/file.rs", "download_file", ForAnalysts),
    ("routes/gatekeeper.rs", "evaluate", Checked("EvaluateApi")),
    ("routes/ingest.rs", "ingest", Checked("IngestApi")),
    ("routes/transfers.rs", "check_and_send", Checked("Transfer")),
    ("routes/transfers.rs", "download_quarantine", Release),
    ("routes/transfers.rs", "package_diode_transfer", Release),
    (
        "routes/transfers.rs",
        "public_share_download",
        Checked("ShareOut"),
    ),
];

/// Who asks for a verdict that somebody else has to act on: the function that gives it, and those that call it.
const ACTS_ON_IT: &[(&str, &[&str])] = &[
    ("scan_object(", &["inspect_object", "inspect_text"]),
    (
        "inspect_object(",
        &[
            "handle_mod_request",
            "handle_reqmod_multipart",
            "inspect_text",
        ],
    ),
    (
        "inspect_text(",
        &["handle_mod_request", "handle_reqmod_multipart"],
    ),
    ("scan_part(", &["process_and_relay_message"]),
    ("check_before_sharing(", &["clear_for_outsiders"]),
    ("scan_ingress_for_user(", &["ingest"]),
    ("scan_without_a_trace(", &["judge"]),
];

/// Those that ask the release gate, and do not decide by themselves.
const ASKS_THE_GATE: &[&str] = &[
    "check_and_send",
    "check_before_sharing",
    "ingest_diode_bundle",
    "sweep_connector_locked",
    "take_upload",
];

/// The functions of the server that are not tests, with their file and body.
fn functions() -> Vec<(String, String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut folders = vec![root.clone()];
    let mut found = Vec::new();
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                folders.push(path);
                continue;
            }
            let file = path.strip_prefix(&root).unwrap().to_str().unwrap();
            // macOS leaves files of its own beside the source on some drives.
            let is_hidden = path.file_name().unwrap().as_encoded_bytes()[0] == b'.';
            if is_hidden || path.extension().is_none_or(|kind| kind != "rs") {
                continue;
            }
            let source = std::fs::read_to_string(&path).unwrap();
            let source = source.split("\n#[cfg(test)]\n").next().unwrap();
            let mut current: Option<(String, String)> = None;
            for line in source.lines() {
                let words = line.trim_start();
                let is_top = line.len() - words.len() <= 4;
                let start = ["pub ", "pub(crate) ", "pub(super) "]
                    .iter()
                    .find_map(|it| words.strip_prefix(it))
                    .unwrap_or(words);
                let start = start.strip_prefix("async ").unwrap_or(start);
                if let Some(rest) = start.strip_prefix("fn ").filter(|_| is_top) {
                    let name: String = rest
                        .chars()
                        .take_while(|c| c.is_alphanumeric() || *c == '_')
                        .collect();
                    if let Some((name, body)) = current.take() {
                        found.push((file.to_string(), name, body));
                    }
                    current = Some((name, String::new()));
                }
                if let Some((_, body)) = &mut current {
                    // Calls can go over several lines.
                    body.push_str(line.split("//").next().unwrap().trim());
                }
            }
            if let Some((name, body)) = current {
                found.push((file.to_string(), name, body));
            }
        }
    }
    assert!(found.len() > 1000, "the source could not be read");
    found
}

fn those_with(functions: &[(String, String, String)], marks: &[&str]) -> Vec<(String, String)> {
    let has = |body: &str| marks.iter().any(|mark| body.contains(mark));
    let found = functions.iter().filter(|(_, _, body)| has(body));
    let mut found: Vec<_> = found
        .map(|(file, name, _)| (file.clone(), name.clone()))
        .collect();
    found.sort();
    found.dedup();
    found
}

fn listed<T>(list: &[(&str, &str, T)]) -> Vec<(String, String)> {
    let mut listed: Vec<_> = list
        .iter()
        .map(|(file, name, _)| (file.to_string(), name.to_string()))
        .collect();
    listed.sort();
    listed
}

/// Whether a function does more with the stored files than what lets nobody read them. It can also keep the store for
/// later, so only what is known to be harmless is left out.
fn reads_stored_files(body: &str) -> bool {
    let harmless = [
        ".put(",
        ".root(",
        ".exists(",
        ".delete(",
        ".size(",
        ".is_encrypted(",
        ".total_bytes(",
    ];
    let mut uses = body.split("filestore");
    let mut before = uses.next().unwrap_or_default();
    for after in uses {
        // Otherwise it is a word in a text.
        let is_the_store = before.ends_with('.');
        let after_call = after.strip_prefix("()").unwrap_or(after);
        if is_the_store && !harmless.iter().any(|it| after_call.starts_with(it)) {
            return true;
        }
        before = after;
    }
    false
}

/// Whether `call` is in there as a call, and not as the end of another name.
fn calls(body: &str, call: &str) -> bool {
    body.match_indices(call).any(|(at, _)| {
        let before = body[..at].chars().next_back();
        !before.is_some_and(|c| c.is_alphanumeric() || c == '_') && !body[..at].ends_with("fn ")
    })
}

#[test]
fn every_way_out_is_known_and_guarded() {
    let functions = functions();
    let reads = functions
        .iter()
        .filter(|(file, _, body)| file != "state.rs" && reads_stored_files(body));
    let mut reads: Vec<_> = reads
        .map(|(file, name, _)| (file.clone(), name.clone()))
        .collect();
    reads.sort();
    reads.dedup();
    assert_eq!(
        reads,
        listed(READS_FILES),
        "a function reads stored files that is not in the list, or the other way round: what guards it?"
    );
    let answers = [
        "save_as(",
        "build_download_response(",
        "\"output_base64\":",
        "\"clean_base64\":",
        "\"sanitized_base64\":",
        "sanitized_base64,",
        "\"redacted_base64\":",
        "\"bundle_base64\":",
    ];
    let known = listed(ANSWERS_WITH_FILES);
    let found = those_with(&functions, &answers);
    let found: Vec<_> = found
        .into_iter()
        .filter(|(file, name)| {
            file != "response.rs"
                && name != "build_download_response"
                && file != "routes/openapi.rs"
        })
        .collect();
    assert_eq!(
        found, known,
        "a function answers with the content of a file and is not in the list"
    );
    let decides = [".scan_for_release(", "ReleaseScan::from_event("];
    let mut known = [listed(DECIDES), listed(VOUCHES)].concat();
    known.sort();
    assert_eq!(
        those_with(&functions, &decides),
        known,
        "a function lets files go by their checks that is not in the list: add it to the matrix too"
    );
    for (call, known) in ACTS_ON_IT {
        let found = functions.iter().filter(|(_, _, body)| calls(body, call));
        let mut found: Vec<_> = found.map(|(_, name, _)| name.as_str()).collect();
        found.sort_unstable();
        found.dedup();
        assert_eq!(
            &found, known,
            "somebody new calls {call}): does it act on the answer?"
        );
    }
    let body_of: BTreeMap<(&str, &str), &str> = functions
        .iter()
        .map(|(file, name, body)| ((file.as_str(), name.as_str()), body.as_str()))
        .collect();
    for (file, name, guard) in READS_FILES {
        if *guard == Release {
            let body = body_of[&(*file, *name)];
            assert!(
                body.contains("authorise_release_blob("),
                "{file}: {name} hands a file out without looking at its release"
            );
        }
    }
    for name in ASKS_THE_GATE {
        let body = body_of[&("routes/transfers.rs", *name)];
        let after = body.split("= rule(").nth(1).unwrap_or_default();
        assert!(
            after.contains("ruling"),
            "{name} does not do what the gate says"
        );
        for needed in ["= rule(", "Rules::read(", ".scan_copy(", "Evidence {"] {
            let is_there =
                body.contains(needed) || (needed == "Rules::read(" && body.contains("read_rules("));
            assert!(is_there, "{name} does not call {needed}");
        }
    }

    for (_, name, test) in VOUCHES {
        let is_there = include_str!("storage_scan.rs").contains(&format!("async fn {test}()"));
        assert!(is_there, "{name} has no test of its endings");
    }

    // Each has a row of its own in the table of all endings.
    let matrix = include_str!("assurance_matrix.rs");
    let rows = matrix
        .split("const ENTRIES:")
        .nth(1)
        .unwrap()
        .split("];")
        .next()
        .unwrap();
    let all = READS_FILES.iter().chain(ANSWERS_WITH_FILES);
    let guarded = all.filter_map(|(_, _, guard)| match guard {
        Checked(entry) => Some(*entry),
        _ => None,
    });
    for entry in DECIDES.iter().map(|(_, _, entry)| *entry).chain(guarded) {
        assert!(
            rows.contains(&format!("Entry::{entry},")),
            "{entry} is not in the matrix"
        );
    }
}
