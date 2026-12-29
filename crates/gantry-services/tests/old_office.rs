//! What a reviewer reads of files of old Office versions. The documents are made by LibreOffice from the
//! files that `fixtures/old_office/make.py` writes.

use std::io::{Cursor, Write};

use gantry_services::{old_office_text, safe_text, HiddenTextAnalyzerService};

fn fixture(name: &str) -> Vec<u8> {
    let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/old_office/");
    std::fs::read(format!("{folder}{name}")).unwrap()
}

#[test]
fn a_document_is_read_in_its_order_and_says_what_it_hides() {
    let read = old_office_text(&fixture("letter.doc")).unwrap();
    assert_eq!(
        read.text,
        "Minutes of 12 January, Café Ünïcode 会议\nThe convoy leaves at six. Bring water.\n\
         See the plan.\nTruck\n\nNotes at the bottom of the page:\n\tAs agreed in December.\n\n\
         At the top and bottom of pages:\nPROTECTED\n\nComments:\nIs that still right?"
    );
    assert_eq!(
        read.hidden,
        [
            "We can pay up to 40,000.",
            "White words hereTiny words here",
            "HYPERLINK \"https://partner.example/plan\"",
        ]
    );
    let hidden = HiddenTextAnalyzerService::hidden(&fixture("letter.doc"), "letter.doc");
    assert!(
        hidden.contains(&"We can pay up to 40,000.".to_string()),
        "{hidden:?}"
    );
}

#[test]
fn a_workbook_is_read_cell_by_cell() {
    let read = old_office_text(&fixture("book.xls")).unwrap();
    let expected = "Sheet Loads:\nTruck\t\tTonnes\nNorth 4\t\t12.5\t1500\t25\nCafé 会议\t\tab\n\
                    On each printed page: Page";
    assert_eq!(read.text, expected);
    assert_eq!(
        read.hidden[..4],
        ["In a hidden column", "White cell", "x1", "In a hidden row"]
    );
    assert!(read.hidden[4].starts_with("Sheet Prices:\nUp to 40,000"));
}

/// A record of a presentation. The lowest bits of the head say whether there are others in it.
fn record(head: u16, kind: u16, body: &[u8]) -> Vec<u8> {
    let size = body.len() as u32;
    [
        &head.to_le_bytes(),
        &kind.to_le_bytes(),
        size.to_le_bytes().as_slice(),
        body,
    ]
    .concat()
}

#[test]
fn a_presentation_has_its_slides_and_then_the_notes() {
    let wide = |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() };
    let outline = record(0x0F, 4080, &record(0, 4000, &wide("Site visit, 会议")));
    let slide = [
        record(0, 4000, &wide("Site visit, 会议")),
        record(0, 4008, b"Two\rlamps"),
    ]
    .concat();
    let slide = record(0x0F, 1006, &record(0x0F, 0xF00D, &slide));
    let master = record(0x0F, 1016, &record(0, 4008, b"Click to edit"));
    let notes = record(0x0F, 1008, &record(0, 4008, b"Do not mention the price"));
    let stream = [record(0x0F, 1000, &outline), master, slide, notes].concat();
    let mut file = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
    file.create_stream("/PowerPoint Document")
        .unwrap()
        .write_all(&stream)
        .unwrap();
    file.flush().unwrap();
    let read = old_office_text(&file.into_inner().into_inner()).unwrap();
    let expected =
        "Site visit, 会议\nTwo\nlamps\n\nNotes of the speaker:\nDo not mention the price";
    assert_eq!(read.text, expected);
}

#[test]
fn an_assistant_still_gets_nothing_from_them() {
    let why = safe_text(&fixture("letter.doc"), "letter.doc").unwrap_err();
    assert!(why.contains("old Office versions"), "{why}");
    assert_eq!(old_office_text(b"plain text"), None);
}

#[test]
fn damaged_files_do_no_harm() {
    let mut seed = 11u32;
    let mut random = move |below: usize| {
        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        (seed >> 8) as usize % below
    };
    for name in ["letter.doc", "book.xls"] {
        let file = fixture(name);
        for _ in 0..1500 {
            let mut damaged = file.clone();
            for _ in 0..=random(4) {
                let at = 512 + random(damaged.len() - 512);
                damaged[at] = random(256) as u8;
            }
            old_office_text(&damaged);
        }
    }
}

/// A document with a package in it, as Office 2007 and later write them.
fn with_a_package(files: &[&str]) -> Vec<u8> {
    let mut package = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    for name in files {
        package.start_file(*name, options).unwrap();
        package.write_all(b"<a/>").unwrap();
    }
    let package = package.finish().unwrap().into_inner();
    let mut file = cfb::CompoundFile::open(Cursor::new(fixture("letter.doc"))).unwrap();
    let mut stream = file.create_stream("/Theme").unwrap();
    stream.write_all(&package).unwrap();
    drop(stream);
    file.flush().unwrap();
    file.into_inner().into_inner()
}

/// Such a document was taken for an archive, and only its theme was delivered.
#[test]
fn a_document_with_a_theme_keeps_its_text() {
    let policy = gantry_models::CdrPolicy::preset_default();
    let clean = |file: &[u8], name: &str| {
        gantry_services::cdr::protect_bytes(file, "document/office/word", name, &policy)
    };
    let theme = with_a_package(&[
        "[Content_Types].xml",
        "_rels/.rels",
        "theme/theme/theme1.xml",
        "theme/media/image1.jpeg",
    ]);
    let (report, copy) = clean(&theme, "letter.doc");
    let copy = copy.unwrap_or_else(|| panic!("{report:?}"));
    let text = |file: &[u8]| old_office_text(file).unwrap().text;
    assert_eq!(text(&copy), text(&fixture("letter.doc")));
    // By these, Windows and macOS know which program opens it.
    let file = cfb::CompoundFile::open(Cursor::new(&copy)).unwrap();
    assert_eq!(file.version(), cfb::Version::V3);
    let class = file.root_entry().clsid().to_string();
    assert_eq!(class, "00020906-0000-0000-c000-000000000046");

    // Whoever opens it as an archive must not find anything else.
    for other in ["theme/theme/run.exe", "word/document.xml", "a.js"] {
        let (_, copy) = clean(
            &with_a_package(&["[Content_Types].xml", other]),
            "letter.doc",
        );
        assert_eq!(copy, None, "{other}");
    }
}

/// The headers of a message that somebody received name the parts of a mail, which Outlook keeps elsewhere.
#[test]
fn a_received_message_can_be_looked_into() {
    let mut file = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
    let headers: &[u8] =
        b"Received: from mx.example by mail.example; Mon, 7 Dec 2026 09:14:00 +1100\r\n\
        From: a@x.test\r\nTo: b@y.test\r\nSubject: Minutes\r\nMIME-Version: 1.0\r\n\
        Content-Type: multipart/mixed; boundary=\"=_1\"\r\n\r\n";
    let text: &[u8] = b"The minutes are attached. Card 4111 1111 1111 1111";
    for (name, content) in [("007D001E", headers), ("1000001E", text)] {
        let mut stream = file.create_stream(format!("/__substg1.0_{name}")).unwrap();
        stream.write_all(content).unwrap();
    }
    file.flush().unwrap();
    let file = file.into_inner().into_inner();
    let policy = gantry_services::DlpPolicy::preset_default();
    let report = gantry_services::scan_bytes_dlp(&file, "document/email/msg", "a.msg", &policy);
    let found: Vec<_> = report
        .findings
        .iter()
        .map(|it| it.rule_id.as_str())
        .collect();
    assert_eq!(found, ["DLP-CC-LUHN"]);
}
