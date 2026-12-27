//! Compares the lists of checksums that come with files, such as `SHA256SUMS`, with these files (ISM-0677).

use std::collections::BTreeSet;

use sha2::{Digest, Sha256, Sha512};

use crate::files_within::every_file;

const LARGEST_LIST: usize = 4 << 20;
const MOST_LISTED: usize = 20_000;
const MOST_NAMED: usize = 5;
const LISTS: &[&str] = &[
    "sha256sums",
    "sha512sums",
    "sha256sums.txt",
    "sha512sums.txt",
    "sha256sum.txt",
    "sha512sum.txt",
    "checksums.txt",
];
/// `setup.zip.sha256` is for `setup.zip`.
const ENDINGS: &[&str] = &[".sha256", ".sha512", ".sha256sum", ".sha512sum"];

struct List {
    place: String,
    /// The archive or mail that it is in
    within: usize,
    /// The path of each file in there, and its hash
    files: Vec<(String, String)>,
}

/// Say which files do not match a list next to them, or are missing.
pub(crate) fn problems(name: &str, bytes: &[u8]) -> Vec<String> {
    let mut lists: Vec<List> = Vec::new();
    every_file(name, bytes, &mut |file| {
        let within = file.within.filter(|_| file.bytes.len() <= LARGEST_LIST);
        let files = within.map(|_| listed(file.name, file.bytes));
        if let (Some(within), Some(files)) = (within, files.filter(|files| !files.is_empty())) {
            let place = file.place.to_string();
            lists.push(List {
                place,
                within,
                files,
            });
        }
    });
    if lists.is_empty() {
        return Vec::new();
    }
    let mut wrong = Vec::new();
    let mut seen: BTreeSet<(usize, usize)> = BTreeSet::new();
    every_file(name, bytes, &mut |file| {
        let path = plain_path(file.name);
        for (n, list) in lists.iter().enumerate() {
            if file.within != Some(list.within) {
                continue;
            }
            for (at, (listed, hash)) in list.files.iter().enumerate() {
                if *listed != path {
                    continue;
                }
                seen.insert((n, at));
                let found = match hash.len() {
                    64 => hex::encode(Sha256::digest(file.bytes)),
                    _ => hex::encode(Sha512::digest(file.bytes)),
                };
                if found != *hash {
                    wrong.push(format!(
                        "'{}' does not match its checksum in '{}'",
                        file.place, list.place
                    ));
                }
            }
        }
    });
    for (n, list) in lists.iter().enumerate() {
        for (at, (listed, _)) in list.files.iter().enumerate() {
            if !seen.contains(&(n, at)) {
                let place = &list.place;
                wrong.push(format!("'{listed}' is in '{place}', but it did not come"));
            }
        }
    }
    let more = wrong.len().saturating_sub(MOST_NAMED);
    wrong.truncate(MOST_NAMED);
    if more > 0 {
        wrong.push(format!("{more} more files do not match their checksums"));
    }
    wrong
}

/// The path without `./` and with one kind of slash
fn plain_path(path: &str) -> String {
    let path = path.replace('\\', "/");
    let parts = path.split('/');
    let parts: Vec<&str> = parts.filter(|part| !matches!(*part, "" | ".")).collect();
    parts.join("/")
}

/// What `text` lists, if `name` is that of a list. Lines that are none are passed over.
fn listed(name: &str, text: &[u8]) -> Vec<(String, String)> {
    let path = plain_path(name);
    let (folder, leaf) = path.rsplit_once('/').unwrap_or(("", &path));
    let lower = leaf.to_ascii_lowercase();
    let ending = ENDINGS.iter().find(|ending| lower.ends_with(**ending));
    if ending.is_none() && !LISTS.contains(&lower.as_str()) {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(text);
    let text = text.trim_start_matches('\u{FEFF}');
    let own = ending.map(|ending| &leaf[..leaf.len() - ending.len()]);
    let line = |line: &str| {
        let line = line.trim();
        let (hash, name) = match line.split_once(") = ") {
            // As BSD writes it: SHA256 (name) = hash
            Some((name, hash)) => (hash, name.split_once(" (")?.1),
            None => match line.split_once([' ', '\t']) {
                Some((hash, name)) => (hash, name.trim_start().trim_start_matches('*')),
                None => (line, own?),
            },
        };
        let is_hash = matches!(hash.len(), 64 | 128) && hash.bytes().all(|b| b.is_ascii_hexdigit());
        let name = plain_path(&format!("{folder}/{name}"));
        is_hash.then(|| (name, hash.to_ascii_lowercase()))
    };
    text.lines().filter_map(line).take(MOST_LISTED).collect()
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};

    use super::*;

    fn zip(files: &[(&str, &str)]) -> Vec<u8> {
        let mut out = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, text) in files {
            let options = zip::write::SimpleFileOptions::default();
            out.start_file(*name, options).unwrap();
            out.write_all(text.as_bytes()).unwrap();
        }
        out.finish().unwrap().into_inner()
    }

    fn sha256(text: &str) -> String {
        hex::encode(Sha256::digest(text.as_bytes()))
    }

    #[test]
    fn files_are_compared_with_the_list_next_to_them() {
        let (a, b) = (sha256("one"), sha256("two").to_uppercase());
        let b512 = hex::encode(Sha512::digest(b"two"));
        for list in [
            format!("{a}  a.txt\n{b} *sub/b.txt\n"),
            format!("SHA256 (a.txt) = {a}\r\nSHA512 (sub/b.txt) = {b512}\r\n"),
            format!("# made by hand\n\n{a}  ./a.txt\n{b}  sub\\b.txt\n"),
        ] {
            let files = |text| zip(&[("a.txt", "one"), ("sub/b.txt", text), ("SHA256SUMS", &list)]);
            assert_eq!(problems("a.zip", &files("two")), Vec::<String>::new());
            let wrong = problems("a.zip", &files("three"));
            let why = "'a.zip → sub/b.txt' does not match its checksum in 'a.zip → SHA256SUMS'";
            assert_eq!(wrong, [why]);
        }
        let gone = zip(&[("a.txt", "one"), ("sha256sums.txt", &format!("{b}  b.txt"))]);
        let wrong = problems("a.zip", &gone);
        assert_eq!(
            wrong,
            ["'b.txt' is in 'a.zip → sha256sums.txt', but it did not come"]
        );
    }

    #[test]
    fn a_list_in_a_folder_is_about_that_folder() {
        let hash = sha256("one");
        let other = sha256("other");
        let own = zip(&[
            ("x/a.txt", "one"),
            ("x/a.txt.sha256", &hash),
            ("a.txt", "no"),
        ]);
        assert!(problems("a.zip", &own).is_empty());
        let own = zip(&[("x/a.txt", "one"), ("x/a.txt.sha256", &other)]);
        assert_eq!(problems("a.zip", &own).len(), 1);
        // One archive in another
        let list = format!("{other}  a.txt");
        let outer = zip(&[("a.txt", "one"), ("notes.txt", &list)]);
        assert!(problems("a.zip", &outer).is_empty(), "no list by its name");
        let many = vec![format!("{other}  a.txt"); 20].join("\n");
        let wrong = problems("a.zip", &zip(&[("a.txt", "one"), ("SHA256SUMS", &many)]));
        assert_eq!(wrong.len(), 6);
        assert!(wrong[5].starts_with("15 more files"));
    }
}
