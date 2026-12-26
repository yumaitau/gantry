//! `winmail.dat` becomes a mail that every program can open, and everything in it is checked.

use gantry_models::{CdrOutcome, CdrPolicy};
use gantry_services::cdr::{
    collect_mime_leaves, protect_bytes, replace_mime_leaves, LeafReplacement,
};
use gantry_services::dlp::{redact_bytes_dlp, scan_bytes_dlp, DlpPolicy};
use gantry_services::{extract_mime_parts, MimePart, MimePartKind};

/// One attribute of the format: its level, kind, name, data, and the sum of its bytes.
fn attribute(level: u8, id: u32, data: &[u8]) -> Vec<u8> {
    let sum = data
        .iter()
        .fold(0u16, |sum, b| sum.wrapping_add(u16::from(*b)));
    let mut out = vec![level];
    out.extend(id.to_le_bytes());
    out.extend((data.len() as u32).to_le_bytes());
    out.extend(data);
    out.extend(sum.to_le_bytes());
    out
}

/// A value of Outlook that has a length.
fn property(kind: u16, id: u16, value: &[u8]) -> Vec<u8> {
    let mut out = [kind.to_le_bytes(), id.to_le_bytes()].concat();
    out.extend(1u32.to_le_bytes());
    out.extend((value.len() as u32).to_le_bytes());
    out.extend(value);
    out.resize(out.len().next_multiple_of(4), 0);
    out
}

fn wide(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn properties(all: &[Vec<u8>]) -> Vec<u8> {
    let mut out = (all.len() as u32).to_le_bytes().to_vec();
    out.extend(all.concat());
    out
}

fn file(attributes: &[Vec<u8>]) -> Vec<u8> {
    let mut out = b"\x78\x9F\x3E\x22\x01\0".to_vec();
    out.extend(attributes.concat());
    out
}

/// A mail with a page, a program in a document, a file with a long name, and another mail.
fn mail(word: &str) -> Vec<u8> {
    let inner = file(&[
        attribute(1, 0x0001_8004, b"An older mail\0"),
        attribute(1, 0x0002_800C, b"Its text\0"),
    ]);
    // A mail within a mail says first what kind of object it is.
    let object = [&[0u8; 16][..], &inner].concat();
    let page = format!("<html><body><p>Hello</p><script>a()</script>{word}</body></html>");
    file(&[
        attribute(1, 0x0008_9006, &1u32.to_le_bytes()),
        attribute(1, 0x0006_9007, &[0xE4, 4, 0, 0, 0, 0, 0, 0]),
        attribute(1, 0x0001_8004, b"Caf\xE9 plan\0"),
        attribute(
            1,
            0x0006_9003,
            &properties(&[property(0x0102, 0x1013, page.as_bytes())]),
        ),
        attribute(2, 0x0006_9002, &[0; 14]),
        attribute(2, 0x0001_8010, b"NOTES~1.TXT\0"),
        attribute(2, 0x0006_800F, format!("The notes {word}").as_bytes()),
        attribute(
            2,
            0x0006_9005,
            &properties(&[property(0x001F, 0x3707, &wide("Notes of the café.txt"))]),
        ),
        attribute(2, 0x0006_9002, &[0; 14]),
        attribute(
            2,
            0x0006_9005,
            &properties(&[property(0x000D, 0x3701, &object)]),
        ),
    ])
}

fn within(packed: &[u8]) -> Vec<u8> {
    use base64::Engine;
    let packed = base64::engine::general_purpose::STANDARD.encode(packed);
    format!(
        "From: a@b.example\r\nTo: c@d.example\r\nSubject: Plan\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"B\"\r\n\r\n\
         --B\r\nContent-Type: text/plain\r\n\r\nHello\r\n\
         --B\r\nContent-Type: application/ms-tnef; name=\"winmail.dat\"\r\n\
         Content-Disposition: attachment; filename=\"winmail.dat\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n{packed}\r\n--B--\r\n"
    )
    .into_bytes()
}

fn text_of(parts: &[MimePart], name: &str) -> String {
    let part = parts.iter().find(|part| part.name == name);
    let part = part.unwrap_or_else(|| {
        let names: Vec<&str> = parts.iter().map(|part| part.name.as_str()).collect();
        panic!("no {name} in {names:?}")
    });
    String::from_utf8_lossy(&part.bytes).into_owned()
}

#[test]
fn a_packed_mail_is_opened_like_any_other() {
    let parts = extract_mime_parts(&mail("x")).unwrap();
    let page = parts.iter().find(|part| part.kind == MimePartKind::Text);
    assert!(page.unwrap().text().unwrap().contains("<p>Hello</p>"));
    assert_eq!(text_of(&parts, "Notes of the café.txt"), "The notes x");
    let older = text_of(&parts, "attachment 2.eml");
    let older = extract_mime_parts(older.as_bytes()).unwrap();
    assert_eq!(older[0].text().unwrap(), "Its text");
}

#[test]
fn a_mail_with_a_packed_one_is_cleaned() {
    let policy = CdrPolicy::default();
    let (report, clean) = protect_bytes(&within(&mail("x")), "document/email", "a.eml", &policy);
    assert_eq!(report.outcome, CdrOutcome::Sanitised, "{report:?}");
    let clean = clean.unwrap();
    let text = String::from_utf8_lossy(&clean);
    assert!(!text.contains("ms-tnef"), "{text}");
    let parts = extract_mime_parts(&clean).unwrap();
    assert_eq!(text_of(&parts, "Notes of the café.txt"), "The notes x");
    let is_message = |part: &&MimePart| part.kind == MimePartKind::Message;
    assert_eq!(parts.iter().find(is_message).unwrap().name, "winmail.eml");
    assert!(parts
        .iter()
        .all(|part| !String::from_utf8_lossy(&part.bytes).contains("a()")));
    let (again, same) = protect_bytes(&clean, "document/email", "a.eml", &policy);
    assert_eq!(again.outcome, CdrOutcome::Clean, "{again:?}");
    assert_eq!(same, Some(clean));
}

/// The mail gateway cleans each attachment by itself and puts the results back.
#[test]
fn the_gateway_puts_an_ordinary_mail_in_its_place() {
    let raw = within(&mail("x"));
    let leaves = collect_mime_leaves(&raw).unwrap();
    let packed = leaves
        .iter()
        .position(|leaf| leaf.name == "winmail.dat")
        .unwrap();
    let policy = CdrPolicy::default();
    let (report, clean) = protect_bytes(&leaves[packed].bytes, "", "winmail.dat", &policy);
    let replacement = LeafReplacement {
        bytes: clean.unwrap(),
        renamed: Some((report.sanitized_filename, report.mime)),
    };
    let sent = replace_mime_leaves(&raw, &[(packed, replacement)].into()).unwrap();
    let text = String::from_utf8_lossy(&sent);
    assert!(text.contains("Content-Type: message/rfc822"), "{text}");
    let parts = extract_mime_parts(&sent).unwrap();
    assert_eq!(text_of(&parts, "Notes of the café.txt"), "The notes x");
}

#[test]
fn a_packed_mail_by_itself_becomes_an_ordinary_one() {
    let policy = CdrPolicy::default();
    let (report, clean) = protect_bytes(&mail("x"), "", "winmail.dat", &policy);
    assert_eq!(report.outcome, CdrOutcome::Sanitised, "{report:?}");
    assert_eq!(report.sanitized_filename, "winmail.eml");
    assert_eq!(report.mime, "message/rfc822");
    let parts = extract_mime_parts(&clean.unwrap()).unwrap();
    assert_eq!(text_of(&parts, "Notes of the café.txt"), "The notes x");
}

#[test]
fn card_numbers_in_a_packed_mail_are_found_and_not_let_through() {
    let packed = mail("4111 1111 1111 1111");
    for file in [packed.clone(), within(&packed)] {
        let report = scan_bytes_dlp(&file, "", "a.dat", &DlpPolicy::preset_strict());
        let count: usize = report.findings.iter().map(|found| found.count).sum();
        assert_eq!(count, 2, "{report:?}");
        let (report, out) = redact_bytes_dlp(&file, "", "a.dat", &DlpPolicy::preset_redact());
        assert!(report.blocked && out.is_none(), "{report:?}");
    }
}

#[test]
fn a_damaged_one_is_refused() {
    let policy = CdrPolicy::default();
    let mut changed = mail("x");
    let last = changed.len() - 10;
    changed[last] ^= 1;
    let short = mail("x")[..200].to_vec();
    for packed in [changed, short] {
        let (report, out) = protect_bytes(&packed, "", "winmail.dat", &policy);
        assert_eq!(report.outcome, CdrOutcome::Disallowed, "{report:?}");
        assert!(out.is_none());
        assert!(extract_mime_parts(&within(&packed)).is_err());
        let found = scan_bytes_dlp(&packed, "", "winmail.dat", &DlpPolicy::preset_strict());
        assert!(found.blocked, "{found:?}");
    }
}
