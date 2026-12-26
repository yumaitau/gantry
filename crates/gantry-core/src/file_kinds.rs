//! Which kinds of files a transfer policy lets through. The content says what kind a file is, and each
//! file in an archive, a mail, or a document has to be of an allowed kind too.

use gantry_identify::identify_bytes_with_name;
use gantry_models::FileKind;
use gantry_services::{extract_mime_parts, files_inside, MimePartKind};

const DEEPEST: usize = 6;
const MOST_FILES: usize = 5_000;
/// In one reason.
const MOST_NAMED: usize = 5;

/// The kind of a file, by its type and, where that says too little, its name.
fn kind_of(file_type: &str, name: &str, bytes: &[u8]) -> FileKind {
    // Also one that is damaged, or for a computer that nobody has any more
    if file_type == "unknown" && bytes.starts_with(b"MZ") {
        return FileKind::Programs;
    }
    let name = name.to_ascii_lowercase();
    let ends = |endings: &[&str]| endings.iter().any(|ending| name.ends_with(ending));
    let (group, rest) = file_type.split_once('/').unwrap_or((file_type, ""));
    match group {
        "map" => FileKind::Maps,
        "db" if rest == "dbase" => FileKind::Maps,
        // Parts of a map that are text, and maps that are XML or JSON
        "text" | "code" | "archive"
            if ends(&[
                ".kml", ".kmz", ".gpx", ".gml", ".geojson", ".prj", ".qpj", ".cpg", ".shp.xml",
            ]) =>
        {
            FileKind::Maps
        }
        "archive" if ends(&[".ifczip"]) => FileKind::Drawings,
        "archive" => match rest {
            "apk" | "jar" | "rpm" | "chm" => FileKind::Programs,
            "pst" | "smime" => FileKind::Email,
            "parquet" => FileKind::Data,
            _ => FileKind::Archives,
        },
        "executable" | "java" | "android" | "shortcut" => FileKind::Programs,
        "code" => match rest {
            "html" => FileKind::WebPages,
            "json" | "xml" => FileKind::Data,
            _ => FileKind::Programs,
        },
        "image" => FileKind::Pictures,
        "audio" | "video" => FileKind::Recordings,
        "cad" => FileKind::Drawings,
        "model" => FileKind::AiModels,
        "db" => FileKind::Data,
        "text" => match rest {
            "calendar" | "vcard" => FileKind::Email,
            "html" => FileKind::WebPages,
            "csv" | "tab-separated-values" => FileKind::Spreadsheets,
            "plain" | "markdown" | "" if ends(&[".csv", ".tsv"]) => FileKind::Spreadsheets,
            "plain" | "markdown" | "" => FileKind::Text,
            _ => FileKind::Programs,
        },
        "document" => match rest {
            "pdf" => FileKind::Pdf,
            "office/word" | "office/rtf" | "odt/text" | "epub" => FileKind::Documents,
            "office/excel" | "odt/spreadsheet" => FileKind::Spreadsheets,
            "office/powerpoint" | "odt/presentation" => FileKind::Presentations,
            "office/visio" => FileKind::Drawings,
            _ if rest.starts_with("email") => FileKind::Email,
            _ => FileKind::Other,
        },
        _ => FileKind::Other,
    }
}

/// Files of a kind that is not allowed, and whether all files could be looked at.
struct Found {
    wrong: Vec<(String, FileKind)>,
    count: usize,
    is_complete: bool,
}

impl Found {
    fn look_at(
        &mut self,
        name: &str,
        place: &str,
        bytes: &[u8],
        allowed: &[FileKind],
        depth: usize,
    ) {
        self.count += 1;
        if self.count > MOST_FILES {
            self.is_complete = false;
            return;
        }
        let file_type = identify_bytes_with_name(bytes, Some(name)).file_type;
        let kind = kind_of(&file_type, name, bytes);
        if !allowed.contains(&kind) {
            self.wrong.push((place.to_string(), kind));
        }
        let inside: Vec<(String, Vec<u8>)> = if kind == FileKind::Email {
            // The text of a mail is not a file.
            let parts = extract_mime_parts(bytes).unwrap_or_default().into_iter();
            let is_file = |kind: MimePartKind| kind == MimePartKind::Attachment;
            parts
                .filter(|part| is_file(part.kind) && !part.bytes.is_empty())
                .map(|part| (part.name, part.bytes))
                .collect()
        } else {
            let is_office = file_type.starts_with("document/o");
            let can_hold_files = file_type.starts_with("archive/")
                || file_type.starts_with("document/")
                || bytes.starts_with(b"PK\x03\x04");
            if !can_hold_files {
                return;
            }
            let (files, is_complete) = files_inside(name, bytes);
            self.is_complete &= is_complete;
            let is_file = |name: &str| !is_office || name.contains("embeddings/");
            files
                .into_iter()
                .filter(|(name, _)| is_file(name))
                .collect()
        };
        if depth >= DEEPEST && !inside.is_empty() {
            self.is_complete = false;
            return;
        }
        for (name, bytes) in inside {
            let place = format!("{place} → {name}");
            self.look_at(&name, &place, &bytes, allowed, depth + 1);
        }
    }
}

/// Say why a policy that allows only some kinds of files does not let this one through.
pub(crate) fn why_not(name: &str, bytes: &[u8], allowed: &[FileKind], policy: &str) -> Vec<String> {
    if allowed.is_empty() {
        return Vec::new();
    }
    let mut found = Found {
        wrong: Vec::new(),
        count: 0,
        is_complete: true,
    };
    found.look_at(name, name, bytes, allowed, 0);
    let mut reasons: Vec<String> = found
        .wrong
        .iter()
        .take(MOST_NAMED)
        .map(|(place, kind)| format!("Policy '{policy}' does not let {kind} through: '{place}'"))
        .collect();
    if found.wrong.len() > MOST_NAMED {
        let more = found.wrong.len() - MOST_NAMED;
        reasons.push(format!(
            "Policy '{policy}' does not let {more} more files in it through"
        ));
    }
    if !found.is_complete {
        reasons.push(format!(
            "Policy '{policy}' lets only some kinds of files through, and not every file in '{name}' could be looked at"
        ));
    }
    reasons
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};

    use super::*;

    fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, bytes) in files {
            let options = zip::write::SimpleFileOptions::default();
            out.start_file(*name, options).unwrap();
            out.write_all(bytes).unwrap();
        }
        out.finish().unwrap().into_inner()
    }

    #[test]
    fn a_file_is_what_it_has_in_it_and_not_what_it_is_called() {
        let program = b"MZ\x90\0\x03\0\0\0\x04\0\0\0\xFF\xFF\0\0\xB8\0\0\0";
        let shapes = include_bytes!("../../gantry-services/tests/fixtures/maps/sites.shp");
        for (name, bytes, kind) in [
            ("a.pdf", &b"%PDF-1.7\n"[..], FileKind::Pdf),
            ("a.pdf", program, FileKind::Programs),
            ("a.txt", b"Hello", FileKind::Text),
            ("a.csv", b"a,b\n1,2\n", FileKind::Spreadsheets),
            ("a.ps1", b"Write-Host 'a'", FileKind::Programs),
            ("a.html", b"<html><p>a</p></html>", FileKind::WebPages),
            ("a.json", b"{\"a\": 1}", FileKind::Data),
            ("a.geojson", b"{\"type\": \"Point\"}", FileKind::Maps),
            ("a.shp", shapes, FileKind::Maps),
            (
                "a.eml",
                b"From: a@b.example\r\nTo: c@d.example\r\nSubject: x\r\n\r\nHi\r\n",
                FileKind::Email,
            ),
            (
                "a.dxf",
                b"0\nSECTION\n2\nENTITIES\n0\nENDSEC\n0\nEOF\n",
                FileKind::Drawings,
            ),
            ("a.bin", b"\x01\x02\x03\xFF", FileKind::Other),
        ] {
            let found = identify_bytes_with_name(bytes, Some(name)).file_type;
            assert_eq!(kind_of(&found, name, bytes), kind, "{name}: {found}");
        }
    }

    #[test]
    fn every_file_in_an_archive_or_a_mail_counts() {
        let program = b"MZ\x90\0\x03\0\0\0\x04\0\0\0\xFF\xFF\0\0\xB8\0\0\0";
        let inner = zip(&[("setup.exe", program), ("a.txt", b"Hello")]);
        let outer = zip(&[("b.zip", &inner), ("c.txt", b"Hi")]);
        let allowed = [FileKind::Text, FileKind::Archives, FileKind::Email];
        let reasons = why_not("a.zip", &outer, &allowed, "p");
        assert_eq!(
            reasons,
            ["Policy 'p' does not let programs and scripts through: 'a.zip → b.zip → setup.exe'"]
        );
        let mail = |name: &str, content: &str| {
            format!(
                "From: a@b.example\r\nTo: c@d.example\r\nSubject: x\r\nMIME-Version: 1.0\r\n\
                 Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/html\r\n\r\n\
                 <p>Hi</p>\r\n--B\r\nContent-Type: text/plain\r\n\
                 Content-Disposition: attachment; filename=\"{name}\"\r\n\r\n{content}\r\n--B--\r\n"
            )
            .into_bytes()
        };
        let reasons = |mail: Vec<u8>| why_not("a.eml", &mail, &allowed, "p");
        // The text of the mail is a web page, but not a file.
        assert_eq!(reasons(mail("a.txt", "Hello")), Vec::<String>::new());
        assert_eq!(reasons(mail("a.ps1", "Write-Host 'a'")).len(), 1);
        // A script stays one under another name.
        assert_eq!(reasons(mail("a.txt", "Write-Host 'a'")).len(), 1);
        assert!(why_not("a.zip", &outer, &[], "p").is_empty());
        let only_text = why_not("a.zip", &outer, &[FileKind::Text], "p");
        assert_eq!(only_text.len(), 3, "{only_text:?}");
    }

    #[test]
    fn what_cannot_be_looked_at_is_held() {
        let mut archive = zip(&[("a.txt", b"x")]);
        for _ in 0..DEEPEST + 1 {
            archive = zip(&[("a.zip", &archive)]);
        }
        let reasons = why_not(
            "a.zip",
            &archive,
            &[FileKind::Archives, FileKind::Text],
            "p",
        );
        assert!(reasons[0].contains("could be looked at"), "{reasons:?}");
        let rar = why_not(
            "a.rar",
            b"Rar!\x1A\x07\x01\0abc",
            &[FileKind::Archives],
            "p",
        );
        assert!(rar[0].contains("could be looked at"), "{rar:?}");
    }
}
