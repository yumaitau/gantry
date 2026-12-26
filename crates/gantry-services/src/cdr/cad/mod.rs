//! Drawings and models of engineers: STEP files, which include the building models of IFC, and DXF
//! drawings. All of them are text, and are written again piece by piece.

mod dxf;
mod solid;
mod step;

use std::collections::BTreeSet;
use std::time::Instant;

use gantry_models::{CdrAnalysisReport, CdrOutcome, CdrPolicy, PolicyAction, ProcessingResultCode};

use super::html_svg::{describe_remote, remote_host};
use super::{is_timed_out, sha256_hex, ReportCollector};

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Kind {
    Step,
    Drawing,
}

pub(super) fn kind_of(bytes: &[u8]) -> Option<Kind> {
    if gantry_identify::is_step(bytes) {
        Some(Kind::Step)
    } else if gantry_identify::is_dxf(bytes) {
        Some(Kind::Drawing)
    } else {
        None
    }
}

/// The texts of a drawing or model as people read them. The file breaks lines within words, writes
/// letters as numbers, and puts codes for fonts between them.
pub(crate) fn cad_text(source: &str) -> Option<String> {
    match kind_of(source.as_bytes())? {
        Kind::Step => Some(step::texts(source)),
        Kind::Drawing => Some(dxf::texts(source)),
    }
}

enum Problem {
    Damaged(String),
    Slow,
}

impl From<&str> for Problem {
    fn from(reason: &str) -> Self {
        Problem::Damaged(reason.to_string())
    }
}

/// What is taken out on the way. It is reported once it is all known.
struct Cleaning<'a> {
    policy: &'a CdrPolicy,
    started: Instant,
    collector: &'a mut ReportCollector,
    /// Remarks and data that no program shows
    hidden: u32,
    /// Who made the file, and with what
    metadata: u32,
    /// Folders, servers, and addresses that start something
    links: u32,
    /// Files and data of other programs
    embedded: u32,
    macros: u32,
    /// Where pictures and other drawings are loaded from
    hosts: BTreeSet<String>,
    remote: u32,
}

impl Cleaning<'_> {
    fn in_time(&self) -> Result<(), Problem> {
        match is_timed_out(self.started, self.policy) {
            true => Err(Problem::Slow),
            false => Ok(()),
        }
    }

    /// A text without the way to it, if it is a file in a folder or on a server, and nothing if it
    /// starts a program. `None` leaves it as it is.
    fn without_way(&mut self, text: &str) -> Option<String> {
        let settled = without_way(text)?;
        self.links = self.links.saturating_add(1);
        Some(settled)
    }

    /// The same for the name of a file that is loaded as soon as somebody opens this one.
    fn loaded(&mut self, address: &str) -> Option<String> {
        // `Level 1: walls` is a name, and not an address.
        let start = address.trim_start();
        let is_far = start.contains("://") || start.starts_with("//") || start.starts_with("\\\\");
        let Some(host) = remote_host(address).filter(|_| is_far) else {
            return self.without_way(address);
        };
        self.hosts.insert(host);
        self.remote = self.remote.saturating_add(1);
        let is_kept = self.policy.html_svg.remote_content == PolicyAction::Allow;
        (!is_kept).then(|| last_part(address))
    }

    fn report(&mut self) {
        let Cleaning {
            policy,
            collector,
            hosts,
            ..
        } = self;
        if self.remote > 0 {
            collector.apply_count(
                policy.html_svg.remote_content,
                3010,
                "REMOTE-CONTENT",
                "html_svg.remote_content",
                "drawing",
                describe_remote(hosts),
                "medium",
                self.remote,
            );
        }
        for (count, id, code, category, what, risk) in [
            (
                self.hidden,
                7402,
                "CAD-HIDDEN",
                "cad.hidden_data",
                "Remarks and other data that programs do not show",
                "low",
            ),
            (
                self.metadata,
                7403,
                "CAD-METADATA",
                "cad.metadata",
                "Who made the file, where, and with which program",
                "low",
            ),
            (
                self.links,
                7404,
                "CAD-LINKS",
                "cad.external_links",
                "Folders and servers in the names of other files, and addresses that start a program",
                "medium",
            ),
            (
                self.embedded,
                7405,
                "CAD-EMBEDDED",
                "cad.embedded_files",
                "Files and data of other programs, which Gantry cannot check",
                "high",
            ),
            (
                self.macros,
                7406,
                "CAD-MACROS",
                "cad.macros",
                "Macros that run in the program that opens the drawing",
                "critical",
            ),
        ] {
            if count > 0 {
                let always = PolicyAction::Sanitise;
                collector.apply_count(always, id, code, category, "drawing", what, risk, count);
            }
        }
    }
}

fn is_on_a_disk(address: &str) -> bool {
    let address = address.trim_start().as_bytes();
    matches!(address, [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic())
}

fn last_part(address: &str) -> String {
    let address = address.split(['?', '#']).next().unwrap_or_default();
    let parts = address.trim().rsplit(['/', '\\']);
    parts.into_iter().next().unwrap_or_default().to_string()
}

/// What programs open when somebody clicks on it. Not all that has a colon is one: walls are called
/// `Basic Wall:200mm`.
const STARTERS: &[&str] = &[
    "javascript",
    "vbscript",
    "livescript",
    "data",
    "shell",
    "search",
    "search-ms",
    "res",
    "jar",
    "mhtml",
    "mk",
    "ldap",
    "ldaps",
    "telnet",
    "ssh",
    "vscode",
    "hcp",
    "about",
    "blob",
    "view-source",
];

fn without_way(text: &str) -> Option<String> {
    let trimmed = text.trim();
    let lower = trimmed.get(..trimmed.len().min(24)).unwrap_or(trimmed);
    let lower = lower.to_ascii_lowercase();
    let scheme = lower.split_once(':').map(|(scheme, _)| scheme);
    if scheme.is_some_and(|s| STARTERS.contains(&s) || s.starts_with("ms-")) {
        return Some(String::new());
    }
    let is_share = |sep: char| {
        let host = trimmed.strip_prefix([sep, sep].iter().collect::<String>().as_str());
        host.is_some_and(|rest| {
            rest.starts_with(|c: char| c.is_alphanumeric() || matches!(c, '?' | '.' | '['))
                && rest.contains(sep)
        })
    };
    let is_home = [
        "/home/",
        "/users/",
        "/volumes/",
        "/mnt/",
        "/media/",
        "/root/",
        "/tmp/",
    ]
    .iter()
    .any(|start| lower.starts_with(start));
    let is_way = matches!(scheme, Some("file" | "smb"))
        || is_on_a_disk(trimmed)
        || is_share('\\')
        || is_share('/')
        || is_home;
    is_way.then(|| last_part(trimmed))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn protect(
    bytes: &[u8],
    kind: Kind,
    file_type: &str,
    original_filename: &str,
    safe_name: &str,
    original_sha256: &str,
    policy: &CdrPolicy,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let mut collector = ReportCollector::new();
    let mut cleaning = Cleaning {
        policy,
        started,
        collector: &mut collector,
        hidden: 0,
        metadata: 0,
        links: 0,
        embedded: 0,
        macros: 0,
        hosts: BTreeSet::new(),
        remote: 0,
    };
    let written = match kind {
        Kind::Step => step::cleaned(bytes, &mut cleaning),
        Kind::Drawing => dxf::cleaned(bytes, &mut cleaning),
    };
    cleaning.report();
    let clean = match written {
        Ok(_) if collector.disallowed => None,
        Ok(clean) => Some(clean),
        Err(Problem::Slow) => {
            let reason = format!(
                "Cleaning took longer than {} seconds",
                policy.sys.timeout_secs
            );
            let result = ProcessingResultCode::TimeoutExceeded;
            collector.record_issue(
                9005,
                "SYS-TIMEOUT",
                "sys.limits",
                "drawing",
                reason,
                "high",
                result,
            );
            None
        }
        Err(Problem::Damaged(reason)) => {
            let result = ProcessingResultCode::Rejected;
            collector.record_issue(
                7401,
                "CAD-MALFORMED",
                "cad.structure",
                "drawing",
                reason,
                "high",
                result,
            );
            None
        }
    };
    let outcome = match &clean {
        None => CdrOutcome::Disallowed,
        Some(_) if collector.modified => CdrOutcome::Sanitised,
        Some(_) => CdrOutcome::Clean,
    };
    let mime = match kind {
        Kind::Step => "model/step",
        Kind::Drawing => "image/vnd.dxf",
    };
    let sha256 = clean.as_deref().map(sha256_hex).unwrap_or_default();
    let report = collector.into_report(
        outcome,
        policy,
        "cad-cdr",
        file_type,
        original_filename,
        safe_name.to_string(),
        mime.to_string(),
        bytes.len(),
        clean.as_ref().map_or(0, Vec::len),
        original_sha256,
        sha256,
        "signature match",
        started,
        Vec::new(),
        None,
    );
    (report, clean)
}

#[cfg(test)]
mod tests {
    use super::without_way;

    #[test]
    fn a_way_to_a_file_goes_and_an_ordinary_text_stays() {
        for (text, left) in [
            (r"S:\projects\base.dwg", "base.dwg"),
            (r"\\server\share\base.dwg", "base.dwg"),
            ("//server/share/base.dwg", "base.dwg"),
            ("file:///C:/Users/jo/a.png", "a.png"),
            ("/Users/jo/a.png", "a.png"),
            (" javascript:alert(1)", ""),
            ("ms-msdt:/id", ""),
        ] {
            assert_eq!(without_way(text).as_deref(), Some(left), "{text}");
        }
        for text in [
            "base.dwg",
            "xref/base.dwg",
            "https://example.org/spec",
            "Basic Wall:200mm",
            "Note: see A/B",
            "// old",
            r"\\ two",
            "/m2/day",
            "ä:\\",
            "",
        ] {
            assert_eq!(without_way(text), None, "{text}");
        }
    }
}
