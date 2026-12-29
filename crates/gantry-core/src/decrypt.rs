//! Pre-inspection decryption stage for encrypted ZIP archives (ZipCrypto & AES-256)
//! and password-protected PDF documents (ISM-1293).
//!
//! Tries an optional submitter-supplied password and/or a policy-configured password list.
//! Strictly fails closed whenever an encrypted container cannot be decrypted.

use std::io::{Cursor, Read, Write};

use gantry_services::pdf_extras::{open_pdf, unlock_pdf, OpenedPdf};
use serde::{Deserialize, Serialize};
use zip::write::SimpleFileOptions;
use zip::{ZipArchive, ZipWriter};

const MAX_PASSWORDS_TRIED: usize = 32;
const MAX_ARCHIVE_ENTRIES: usize = 10_000;

/// The most that the files of a locked archive may have together.
fn most_unpacked() -> usize {
    (64 << 20).max(2 * gantry_services::cdr::largest_file())
}

/// Outcome of the pre-inspection decryption stage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DecryptOutcome {
    /// File was not encrypted; proceed with original bytes.
    NotEncrypted,
    /// File was successfully decrypted into clean unencrypted bytes ready for inspection & CDR.
    Decrypted {
        format: String,
        password_source: String, // "submitter" | "policy_list"
        entries_decrypted: usize,
        #[serde(skip)]
        plaintext_bytes: Vec<u8>,
    },
    /// File is encrypted and could not be decrypted; caller MUST fail closed (block/quarantine).
    FailedClosed {
        format: String,
        reason: String,
        remediation: String,
    },
}

/// Inspect `bytes` for encryption (ZIP or PDF) and attempt controlled decryption using
/// `submitter_password` (if provided) followed by `policy_passwords`.
pub fn attempt_controlled_decryption(
    bytes: &[u8],
    filename: &str,
    submitter_password: Option<&str>,
    policy_passwords: &[String],
) -> DecryptOutcome {
    let _ = filename;
    let (lock, opened) = open_lock(bytes, submitter_password, policy_passwords);
    lock.outcome(opened, tried(submitter_password, policy_passwords).len())
}

/// What the file has instead of an open door. A process that reads the file can say this and no more, also no numbers
/// that people get to read: it knows the passwords, and whoever sent the file could learn them that way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Lock {
    None,
    Opened {
        kind: Kind,
        by_submitter: bool,
        entries: usize,
    },
    Stays(Kind, Why),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    Zip,
    Pdf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Why {
    Unparsable,
    TooManyFiles,
    NoPassword,
    WrongPassword,
    /// It fits the first file, but not all.
    NotForAll,
    UnsafePath,
    TooLarge,
    Damaged,
}

const REPACK: &str = "Re-package the files without password encryption, or as smaller archives with one password each.";

impl Lock {
    /// What to tell people, after `tried` passwords.
    pub(crate) fn outcome(self, opened: Option<Vec<u8>>, tried: usize) -> DecryptOutcome {
        let name = |kind| match kind {
            Kind::Zip => "zip".to_string(),
            Kind::Pdf => "pdf".to_string(),
        };
        match self {
            Self::None => DecryptOutcome::NotEncrypted,
            Self::Opened {
                kind,
                by_submitter,
                entries,
            } => DecryptOutcome::Decrypted {
                format: name(kind),
                password_source: match by_submitter {
                    true => "submitter",
                    false => "policy_list",
                }
                .to_string(),
                entries_decrypted: entries.min(MAX_ARCHIVE_ENTRIES),
                plaintext_bytes: opened.unwrap_or_default(),
            },
            Self::Stays(kind, why) => {
                let (reason, remediation) = match (kind, why) {
                    (_, Why::Unparsable) => (
                        "ZIP container could not be parsed for encryption inspection".to_string(),
                        "Re-create the ZIP archive with standard tooling and re-submit.",
                    ),
                    (_, Why::TooManyFiles) => (
                        format!(
                            "ZIP archive has more entries than the inspection cap ({MAX_ARCHIVE_ENTRIES})"
                        ),
                        "Split the archive into smaller bundles and re-submit.",
                    ),
                    (Kind::Zip, Why::NoPassword) => (
                        "ZIP archive is encrypted and no decryption password was supplied or configured".to_string(),
                        "Re-submit the archive with a valid decryption password via the controlled prompt or remove archive encryption before transfer.",
                    ),
                    (Kind::Pdf, Why::NoPassword) => (
                        "PDF document is encrypted and no decryption password was supplied or configured".to_string(),
                        "Re-submit the PDF with its password via the controlled prompt or supply an unencrypted copy.",
                    ),
                    (_, Why::NotForAll) => (
                        "Encrypted ZIP archive could not be opened completely: a file in it has another password, or is damaged".to_string(),
                        REPACK,
                    ),
                    (_, Why::UnsafePath) => (
                        "Encrypted ZIP archive could not be opened completely: it contains an unsafe path".to_string(),
                        REPACK,
                    ),
                    (_, Why::TooLarge) => (
                        format!("Encrypted ZIP archive could not be opened completely: its contents are larger than {} MB", most_unpacked() >> 20),
                        REPACK,
                    ),
                    (_, Why::Damaged) => (
                        "Encrypted ZIP archive could not be opened completely: it is damaged".to_string(),
                        REPACK,
                    ),
                    (Kind::Zip, Why::WrongPassword) => (
                        format!("Encrypted ZIP archive could not be decrypted with {tried} candidate password(s)"),
                        "Supply the correct archive password through the transfer prompt or re-package the files without password encryption.",
                    ),
                    (Kind::Pdf, Why::WrongPassword) => (
                        format!("Encrypted PDF could not be decrypted with {tried} candidate password(s)"),
                        "Provide the correct PDF password through the transfer prompt or save an unencrypted PDF before uploading.",
                    ),
                };
                DecryptOutcome::FailedClosed {
                    format: name(kind),
                    reason,
                    remediation: remediation.to_string(),
                }
            }
        }
    }
}

/// The passwords that are tried, and whether each is from whoever sent the file.
pub(crate) fn tried(
    submitter_password: Option<&str>,
    policy_passwords: &[String],
) -> Vec<(String, bool)> {
    let mut candidates: Vec<(String, bool)> = Vec::new();
    if let Some(pw) = submitter_password.map(str::trim).filter(|s| !s.is_empty()) {
        candidates.push((pw.to_string(), true));
    }
    for pw in policy_passwords.iter().take(MAX_PASSWORDS_TRIED) {
        let trimmed = pw.trim();
        if !trimmed.is_empty() && !candidates.iter().any(|(existing, _)| existing == trimmed) {
            candidates.push((trimmed.to_string(), false));
        }
    }

    candidates
}

/// Open the file with one of the passwords, if it needs one.
pub(crate) fn open_lock(
    bytes: &[u8],
    submitter_password: Option<&str>,
    policy_passwords: &[String],
) -> (Lock, Option<Vec<u8>>) {
    let candidates = tried(submitter_password, policy_passwords);
    let preceded = gantry_services::preceded_document(bytes);
    if bytes.starts_with(b"PK\x03\x04") || preceded.is_zip {
        return try_decrypt_zip(bytes, &candidates);
    }
    let bytes = preceded.pdf.unwrap_or(bytes);
    if bytes.starts_with(b"%PDF-") {
        return try_decrypt_pdf(bytes, &candidates);
    }

    (Lock::None, None)
}

/// Whether [`attempt_controlled_decryption`] could find something to open. It costs more to look at a large file
/// than to ask.
pub(crate) fn may_be_locked(bytes: &[u8]) -> bool {
    let has = |mark: &[u8]| bytes.windows(mark.len()).any(|part| part == mark);
    bytes.len() > 1 << 20 || has(b"PK\x03\x04") || has(b"PK\x05\x06") || has(b"%PDF-")
}

fn try_decrypt_zip(bytes: &[u8], candidates: &[(String, bool)]) -> (Lock, Option<Vec<u8>>) {
    let stays = |why| (Lock::Stays(Kind::Zip, why), None);
    let Ok(mut archive) = ZipArchive::new(Cursor::new(bytes)) else {
        // Council M6: Fail closed on unparseable ZIP-magic containers instead of NotEncrypted.
        return stays(Why::Unparsable);
    };

    if archive.len() > MAX_ARCHIVE_ENTRIES {
        return stays(Why::TooManyFiles);
    }

    let mut first_encrypted_idx: Option<usize> = None;
    for i in 0..archive.len() {
        if let Ok(raw) = archive.by_index_raw(i) {
            if raw.encrypted() {
                first_encrypted_idx = Some(i);
                break;
            }
        }
    }

    let Some(enc_idx) = first_encrypted_idx else {
        return (Lock::None, None);
    };

    if candidates.is_empty() {
        return stays(Why::NoPassword);
    }

    // Whether the archive could not be rebuilt with a password that opened its first file.
    let mut why = Why::WrongPassword;
    // Council M7: Probe the first encrypted entry cheaply before rebuilding the entire archive.
    for (pw, by_submitter) in candidates {
        let probe_ok = match archive.by_index_decrypt(enc_idx, pw.as_bytes()) {
            Ok(mut entry) => {
                let mut probe = [0u8; 64];
                entry.read(&mut probe).is_ok()
            }
            Err(_) => false,
        };
        if !probe_ok {
            continue;
        }
        match decrypt_zip_with_password(bytes, pw.as_bytes()) {
            Ok((rebuilt, entries)) => {
                let opened = Lock::Opened {
                    kind: Kind::Zip,
                    by_submitter: *by_submitter,
                    entries,
                };
                return (opened, Some(rebuilt));
            }
            Err(problem) => why = problem,
        }
    }
    stays(why)
}

fn decrypt_zip_with_password(bytes: &[u8], password: &[u8]) -> Result<(Vec<u8>, usize), Why> {
    let damaged = |_| Why::Damaged;
    let mut archive = ZipArchive::new(Cursor::new(bytes)).map_err(damaged)?;
    let mut out_cursor = Cursor::new(Vec::new());
    let mut decrypted_count = 0usize;
    let mut total_bytes = 0usize;
    {
        let mut writer = ZipWriter::new(&mut out_cursor);
        let opts =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        let count = archive.len();
        for i in 0..count {
            let mut entry = archive
                .by_index_decrypt(i, password)
                .map_err(|_| Why::NotForAll)?;
            let name = entry.name().map_err(damaged)?.into_owned();
            // Enforce strict Zip-Slip confinement during reassembly
            if name.starts_with('/')
                || name.contains('\\')
                || name.split('/').any(|part| part == "..")
            {
                return Err(Why::UnsafePath);
            }
            if entry.is_dir() {
                continue;
            }
            let remaining = most_unpacked().saturating_sub(total_bytes);
            let mut buf = Vec::new();
            let read_n = (&mut entry)
                .take((remaining + 1) as u64)
                .read_to_end(&mut buf)
                .map_err(|_| Why::Damaged)?;
            if read_n > remaining {
                return Err(Why::TooLarge);
            }
            total_bytes += read_n;
            writer.start_file(&name, opts).map_err(damaged)?;
            writer.write_all(&buf).map_err(|_| Why::Damaged)?;
            decrypted_count += 1;
        }
        writer.finish().map_err(damaged)?;
    }

    Ok((out_cursor.into_inner(), decrypted_count))
}

fn try_decrypt_pdf(bytes: &[u8], candidates: &[(String, bool)]) -> (Lock, Option<Vec<u8>>) {
    match open_pdf(bytes) {
        OpenedPdf::Encrypted => {}
        // Rebuilding refuses one that is damaged.
        OpenedPdf::Readable(_) | OpenedPdf::Damaged => return (Lock::None, None),
    }

    for (password, by_submitter) in candidates {
        if let Some(opened) = unlock_pdf(bytes, password) {
            let lock = Lock::Opened {
                kind: Kind::Pdf,
                by_submitter: *by_submitter,
                entries: 1,
            };
            return (lock, Some(opened));
        }
    }
    let why = match candidates.is_empty() {
        true => Why::NoPassword,
        false => Why::WrongPassword,
    };
    (Lock::Stays(Kind::Pdf, why), None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zip::write::SimpleFileOptions;

    fn make_aes_encrypted_zip(password: &str) -> Vec<u8> {
        let mut cur = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cur);
            let opts =
                SimpleFileOptions::default().with_aes_encryption(zip::AesMode::Aes256, password);
            zw.start_file("report.txt", opts).unwrap();
            zw.write_all(b"OFFICIAL report content inside encrypted archive")
                .unwrap();
            zw.finish().unwrap();
        }
        cur.into_inner()
    }

    #[test]
    fn says_what_is_wrong_when_the_password_is_right() {
        let zip = |files: &[(&str, &str, usize)]| {
            let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
            for (name, password, size) in files {
                let options = SimpleFileOptions::default()
                    .with_aes_encryption(zip::AesMode::Aes256, password);
                writer.start_file(*name, options).unwrap();
                writer.write_all(&vec![b'a'; *size]).unwrap();
            }
            writer.finish().unwrap().into_inner()
        };
        let open = |bytes: &[u8]| attempt_controlled_decryption(bytes, "a.zip", Some("one"), &[]);

        let dots = open(&zip(&[("reports/report..final.txt", "one", 9)]));
        assert!(matches!(dots, DecryptOutcome::Decrypted { .. }), "{dots:?}");
        for (files, expected) in [
            (vec![("../a.txt", "one", 9)], "unsafe path"),
            (
                vec![("a", "one", 9), ("b", "two", 9)],
                "has another password",
            ),
            (vec![("a", "one", most_unpacked() + 1)], "200 MB"),
            (vec![("a", "two", 9)], "candidate password"),
        ] {
            match open(&zip(&files)) {
                DecryptOutcome::FailedClosed { reason, .. } => {
                    assert!(reason.contains(expected), "{reason}")
                }
                other => panic!("{expected}: {other:?}"),
            }
        }
    }

    #[test]
    fn decrypts_aes256_zip_with_policy_or_submitter_password_and_fails_closed_otherwise() {
        let enc_zip = make_aes_encrypted_zip("Canberra2026!");

        // 1. No password -> strictly fails closed
        let fail_no_pw = attempt_controlled_decryption(&enc_zip, "bundle.zip", None, &[]);
        assert!(matches!(fail_no_pw, DecryptOutcome::FailedClosed { .. }));

        // 2. Wrong password -> strictly fails closed
        let fail_wrong = attempt_controlled_decryption(
            &enc_zip,
            "bundle.zip",
            Some("WrongPass"),
            &["AlsoWrong".to_string()],
        );
        assert!(matches!(fail_wrong, DecryptOutcome::FailedClosed { .. }));

        // 3. Correct policy password -> decrypts into clean unencrypted ZIP
        let ok_policy = attempt_controlled_decryption(
            &enc_zip,
            "bundle.zip",
            None,
            &["Other".to_string(), "Canberra2026!".to_string()],
        );
        match ok_policy {
            DecryptOutcome::Decrypted {
                format,
                password_source,
                entries_decrypted,
                plaintext_bytes,
            } => {
                assert_eq!(format, "zip");
                assert_eq!(password_source, "policy_list");
                assert_eq!(entries_decrypted, 1);
                let mut plain_zip = ZipArchive::new(Cursor::new(plaintext_bytes)).unwrap();
                let mut entry = plain_zip.by_index(0).unwrap();
                let mut s = String::new();
                entry.read_to_string(&mut s).unwrap();
                assert!(s.contains("OFFICIAL report content"));
            }
            other => panic!("expected Decrypted, got {other:?}"),
        }

        // 4. Correct submitter password -> takes priority
        let ok_sub =
            attempt_controlled_decryption(&enc_zip, "bundle.zip", Some("Canberra2026!"), &[]);
        assert!(matches!(
            ok_sub,
            DecryptOutcome::Decrypted {
                ref password_source,
                ..
            } if password_source == "submitter"
        ));
    }
}
