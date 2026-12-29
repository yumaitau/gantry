//! Compares the lists of checksums that come with files, such as `SHA256SUMS`, with these files (ISM-0677).

use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256, Sha512};

use crate::files_within::every_file;

const LARGEST_LIST: usize = 4 << 20;
/// In all lists of a file together
const MOST_LISTED: usize = 100_000;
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
    /// The hashes that it has for each path. There is more than one if it contradicts itself, or has two kinds.
    files: BTreeMap<String, BTreeSet<String>>,
}

/// Say which files do not match a list next to them, or are missing.
pub(crate) fn problems(name: &str, bytes: &[u8]) -> Vec<String> {
    let mut lists: Vec<List> = Vec::new();
    let mut lines = 0;
    let mut unread = Vec::new();
    every_file(name, bytes, &mut |file| {
        let Some(within) = file.within.filter(|_| is_list(file.name)) else {
            return;
        };
        if file.bytes.len() > LARGEST_LIST || lines >= MOST_LISTED {
            unread.push(format!(
                "The checksums in '{}' are too many to compare",
                file.place
            ));
            return;
        }
        let mut files: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (path, hash) in listed(file.name, file.bytes) {
            lines += 1;
            if lines > MOST_LISTED {
                unread.push(format!(
                    "The checksums in '{}' are too many to compare",
                    file.place
                ));
                break;
            }
            files.entry(path).or_default().insert(hash);
        }
        if !files.is_empty() {
            let place = file.place.to_string();
            lists.push(List {
                place,
                within,
                files,
            });
        }
    });
    if lists.is_empty() && unread.is_empty() {
        return Vec::new();
    }
    let mut wrong = Vec::new();
    let mut seen: Vec<BTreeSet<String>> = vec![BTreeSet::new(); lists.len()];
    let mut lists_of: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (n, list) in lists.iter().enumerate() {
        lists_of.entry(list.within).or_default().push(n);
    }
    every_file(name, bytes, &mut |file| {
        let next_to_it = file.within.and_then(|within| lists_of.get(&within));
        let path = plain_path(file.name);
        // Each is worked out once, however many lists and lines name the file.
        let (sha256, sha512) = (OnceCell::new(), OnceCell::new());
        for &n in next_to_it.into_iter().flatten() {
            let Some(hashes) = lists[n].files.get(&path) else {
                continue;
            };
            seen[n].insert(path.clone());
            for hash in hashes {
                let found = match hash.len() {
                    64 => sha256.get_or_init(|| hex::encode(Sha256::digest(file.bytes))),
                    _ => sha512.get_or_init(|| hex::encode(Sha512::digest(file.bytes))),
                };
                if found != hash {
                    wrong.push(format!(
                        "'{}' does not match its checksum in '{}'",
                        file.place, lists[n].place
                    ));
                }
            }
        }
    });
    for (list, seen) in lists.iter().zip(&seen) {
        for path in list.files.keys().filter(|path| !seen.contains(*path)) {
            let place = &list.place;
            wrong.push(format!("'{path}' is in '{place}', but it did not come"));
        }
    }
    let more = wrong.len().saturating_sub(MOST_NAMED);
    wrong.truncate(MOST_NAMED);
    if more > 0 {
        wrong.push(format!("{more} more files do not match their checksums"));
    }
    unread.truncate(MOST_NAMED);
    wrong.extend(unread);
    wrong
}

/// The ending of a list for one file, or an empty one if `name` is that of a list for several.
fn ending_of_list(name: &str) -> Option<&'static str> {
    let path = plain_path(name);
    let leaf = path.rsplit('/').next().unwrap_or_default();
    let lower = leaf.to_ascii_lowercase();
    let ending = ENDINGS.iter().find(|ending| lower.ends_with(**ending));
    ending
        .copied()
        .or(LISTS.contains(&lower.as_str()).then_some(""))
}

fn is_list(name: &str) -> bool {
    ending_of_list(name).is_some()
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
    let Some(ending) = ending_of_list(name) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(text);
    let text = text.trim_start_matches('\u{FEFF}');
    let own = (!ending.is_empty()).then(|| &leaf[..leaf.len() - ending.len()]);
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
    text.lines()
        .filter_map(line)
        .take(MOST_LISTED + 1)
        .collect()
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};
    use std::time::Duration;

    use super::*;
    use crate::test_clock::Stopwatch;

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
        let many = |n: &dyn Fn(usize) -> String| {
            let lines: Vec<String> = (0..20).map(|at| format!("{}  a.txt", n(at))).collect();
            lines.join("\n")
        };
        let again = many(&|_| other.clone());
        let wrong = problems("a.zip", &zip(&[("a.txt", "one"), ("SHA256SUMS", &again)]));
        assert_eq!(wrong.len(), 1, "the same line again says nothing new");
        let many = many(&|at| sha256(&format!("other {at}")));
        let wrong = problems("a.zip", &zip(&[("a.txt", "one"), ("SHA256SUMS", &many)]));
        assert_eq!(wrong.len(), 6);
        assert!(wrong[5].starts_with("15 more files"));
    }

    #[test]
    fn a_file_is_hashed_once_however_often_it_is_listed() {
        // 8 MiB for each of 90,000 lines would take minutes.
        let large = "x".repeat(8 << 20);
        let hash = sha256(&large);
        let list = format!("{hash}  a.bin\n").repeat(30_000);
        let lists = ["1.sha256", "2.sha256", "SHA256SUMS"].map(|name| (name, list.as_str()));
        let files = zip(&[&[("a.bin", large.as_str())], &lists[..]].concat());
        let watch = Stopwatch::now();
        assert_eq!(problems("a.zip", &files), Vec::<String>::new());
        assert!(
            watch.elapsed() < Duration::from_secs(20),
            "{:?}",
            watch.elapsed()
        );
    }

    #[test]
    fn a_list_that_is_too_long_is_not_taken_for_one_that_fits() {
        let line = format!("{}  a.txt\n", sha256("one"));
        let fits = line.repeat(MOST_LISTED);
        let files = |list: &str| zip(&[("a.txt", "one"), ("SHA256SUMS", list)]);
        // This many lines are more than what a list may be long.
        assert_eq!(problems("a.zip", &files(&fits)).len(), 1);
        let short = format!("{}  a\n", sha256("one"));
        let two = short.repeat(MOST_LISTED / 2 + 1);
        let wrong = problems(
            "a.zip",
            &zip(&[("a", "one"), ("1.sha256", &two), ("2.sha256", &two)]),
        );
        assert_eq!(
            wrong,
            ["The checksums in 'a.zip → 2.sha256' are too many to compare"]
        );
    }
}
