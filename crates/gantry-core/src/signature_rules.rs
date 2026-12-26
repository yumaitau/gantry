//! What a transfer policy says about signatures: a file that does not fit its signature is held, and a policy can let only signed files through (ISM-0677).

use chrono::{DateTime, Utc};
use gantry_models::{DirectionalPolicy, FileKind, FileSignature, SignatureState};
use gantry_services::signatures::{signatures_of, Trusted};

use crate::files_within::every_file;

/// In one report, and in the reasons why a file is held.
const MOST: usize = 200;
const MOST_NAMED: usize = 5;

#[derive(Debug, Default)]
pub(crate) struct Signatures {
    pub found: Vec<FileSignature>,
    /// Files that do not fit their signature
    pub broken: Vec<String>,
    /// Files that nobody signed whom the policy trusts, if it asks for that
    pub unsigned: Vec<String>,
}

pub(crate) fn look_at(
    name: &str,
    bytes: &[u8],
    policy: &DirectionalPolicy,
    now: DateTime<Utc>,
) -> Signatures {
    let mut out = Signatures::default();
    // They were read when the policy was saved. Without them, nobody is trusted.
    let trusted = Trusted::read(&policy.trusted_signers).unwrap_or_default();
    // For each file whether it is signed as the policy wants, or is in one that is.
    let mut is_covered: Vec<bool> = Vec::new();
    let is_complete = every_file(name, bytes, &mut |file| {
        let found = signatures_of(file.place, file.bytes, &trusted, now);
        let is_good = |one: &FileSignature| one.is_trusted && one.state == SignatureState::Fits;
        let covered = found.iter().any(is_good) || file.within.is_some_and(|n| is_covered[n]);
        is_covered.push(covered);
        // What is in an archive counts, and not the archive. A file that does not fit its signature
        // is named for that.
        let is_broken = |one: &FileSignature| one.state == SignatureState::Broken;
        let is_named = found.iter().any(is_broken) || file.kind == FileKind::Archives;
        if policy.require_signature && !covered && !is_named {
            let why = found.iter().find_map(|one| one.problem.clone());
            let why = why.map_or(String::new(), |why| format!(" ({why})"));
            out.unsigned.push(format!("'{}'{why}", file.place));
        }
        for one in found {
            if is_broken(&one) {
                out.broken
                    .push(format!("'{}', signature of {}", one.place, one.signer));
            }
            if out.found.len() < MOST {
                out.found.push(one);
            }
        }
    });
    if policy.require_signature && !is_complete && !is_covered.first().is_some_and(|it| *it) {
        out.unsigned
            .push(format!("'{name}', which could not be read to the end"));
    }
    out
}

impl Signatures {
    pub fn reasons(&self, policy: &str) -> Vec<String> {
        let named = |files: &[String], text: &dyn Fn(&str) -> String| {
            let mut reasons: Vec<String> =
                files.iter().take(MOST_NAMED).map(|it| text(it)).collect();
            if files.len() > MOST_NAMED {
                reasons.push(text(&format!("{} more files", files.len() - MOST_NAMED)));
            }
            reasons
        };
        let mut reasons = named(&self.broken, &|file| {
            format!("Changed after it was signed, or the signature is not real: {file}")
        });
        reasons.extend(named(&self.unsigned, &|file| {
            format!("Policy '{policy}' lets only files through that are signed by somebody whom it trusts. This one is not: {file}")
        }));
        reasons
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};

    use super::*;

    const SIGNED: &[u8] =
        include_bytes!("../../gantry-services/tests/fixtures/signatures/signed.pdf");
    const BY_ANYBODY: &[u8] =
        include_bytes!("../../gantry-services/tests/fixtures/signatures/self.pdf");
    const MAIL: &[u8] =
        include_bytes!("../../gantry-services/tests/fixtures/signatures/detached.eml");
    const CA: &str = include_str!("../../gantry-services/tests/fixtures/signatures/ca.pem");

    fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, bytes) in files {
            let options = zip::write::SimpleFileOptions::default();
            out.start_file(*name, options).unwrap();
            out.write_all(bytes).unwrap();
        }
        out.finish().unwrap().into_inner()
    }

    fn looked_at(name: &str, bytes: &[u8], require_signature: bool) -> Signatures {
        let policy = DirectionalPolicy {
            require_signature,
            trusted_signers: CA.to_string(),
            ..Default::default()
        };
        look_at(
            name,
            bytes,
            &policy,
            "2027-01-10T00:00:00Z".parse().unwrap(),
        )
    }

    #[test]
    fn every_file_in_an_archive_has_to_be_signed() {
        for (name, bytes, unsigned) in [
            ("a.pdf", SIGNED.to_vec(), 0),
            ("a.pdf", BY_ANYBODY.to_vec(), 1),
            ("a.txt", b"Hello".to_vec(), 1),
            ("a.zip", zip(&[("a.pdf", SIGNED), ("b.pdf", SIGNED)]), 0),
            ("a.zip", zip(&[("a.pdf", SIGNED), ("b.txt", b"Hi")]), 1),
            // Its attachment is a part of what was signed.
            ("a.eml", MAIL.to_vec(), 0),
            ("a.zip", zip(&[("a.eml", MAIL)]), 0),
        ] {
            let found = looked_at(name, &bytes, true);
            assert_eq!(found.unsigned.len(), unsigned, "{name}: {found:?}");
            assert!(looked_at(name, &bytes, false).reasons("p").is_empty());
        }
        let reasons = looked_at("a.pdf", BY_ANYBODY, true).reasons("p");
        assert!(reasons[0].contains("vouches for the signer"), "{reasons:?}");
    }

    #[test]
    fn a_changed_file_is_named_wherever_it_is() {
        let at = SIGNED.windows(6).position(|w| w == b"12,000").unwrap();
        let mut changed = SIGNED.to_vec();
        changed[at] = b'9';
        let found = looked_at("a.zip", &zip(&[("b.pdf", &changed)]), false);
        let reason = "Changed after it was signed, or the signature is not real: 'a.zip → b.pdf', signature of Jane Citizen (Example Department)";
        assert_eq!(found.reasons("p"), [reason]);
        assert_eq!(found.found.len(), 1);
    }
}
