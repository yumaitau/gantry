//! Signatures of files that OpenSSL signed. Poppler's `pdfsig` agrees about the PDF files.

use std::io::{Cursor, Write};
use std::time::Instant;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::{DateTime, Duration, Utc};
use gantry_models::{CdrPolicy, FileSignature, SignatureKind, SignatureState};
use gantry_services::cdr::extract_mime_parts;
use gantry_services::protect_bytes;
use gantry_services::signatures::{signatures_of, Trusted};
use SignatureState::{AddedTo, Broken, Fits, NotChecked};

const CA: &str = include_str!("fixtures/signatures/ca.pem");
const JANE: &str = include_str!("fixtures/signatures/jane.pem");

macro_rules! file {
    ($name:literal) => {
        include_bytes!(concat!("fixtures/signatures/", $name)).as_slice()
    };
}

fn now() -> DateTime<Utc> {
    "2027-01-10T00:00:00Z".parse().unwrap()
}

fn read_as(name: &str, file: &[u8], pem: &str) -> Vec<FileSignature> {
    signatures_of("a", name, file, &Trusted::read(pem).unwrap(), now())
}

fn read(file: &[u8], pem: &str) -> Vec<FileSignature> {
    let name = match file.starts_with(b"From") || file.starts_with(b"To") {
        true => "a.eml",
        false => "a.pdf",
    };
    read_as(name, file, pem)
}

fn one(file: &[u8], pem: &str) -> FileSignature {
    let mut all = read(file, pem);
    assert_eq!(all.len(), 1, "{all:?}");
    all.remove(0)
}

fn replaced(file: &[u8], from: &str, to: &str) -> Vec<u8> {
    let at = file.windows(from.len()).position(|w| w == from.as_bytes());
    let at = at.expect(from);
    [&file[..at], to.as_bytes(), &file[at + from.len()..]].concat()
}

#[test]
fn a_signed_pdf_names_who_signed_it() {
    let found = one(file!("signed.pdf"), CA);
    assert_eq!(found.state, Fits);
    assert!(found.is_trusted, "{found:?}");
    assert_eq!(found.signer, "Jane Citizen (Example Department)");
    assert_eq!(found.issuer, "Example Department Root (Example Department)");
    assert_eq!(found.emails, ["jane@example.gov.au"]);
    assert_eq!(found.problem, None);
    let at = found.signed_at.unwrap();
    assert!((at - now()).abs() < Duration::days(60), "{at}");
    // Her certificate alone is enough too, and one that has the number of the key instead of its name.
    assert!(one(file!("signed.pdf"), JANE).is_trusted);
    let by_key = one(file!("keyid.pdf"), CA);
    assert_eq!((by_key.state, by_key.is_trusted), (Fits, true));
}

#[test]
fn a_pdf_that_was_changed_does_not_fit() {
    let signed = file!("signed.pdf");
    for changed in [
        replaced(signed, "12,000", "92,000"),
        replaced(signed, "/ByteRange [0 0", "/ByteRange [1 0"),
        // The signature is there, and says that something else was signed
        replaced(signed, "/Contents <", "/Contentz <"),
    ] {
        let found = read(&changed, CA);
        let is_nothing = |one: &FileSignature| one.state == Broken && !one.is_trusted;
        assert!(found.iter().all(is_nothing), "{found:?}");
    }
    let mut longer = signed.to_vec();
    longer.extend_from_slice(b"\n5 0 obj\n<< /Type /Font >>\nendobj\n");
    assert_ne!(one(&longer, CA).state, Fits);
    // White space at the end is nothing.
    assert_eq!(one(&[signed, b"\r\n"].concat(), CA).state, Fits);
}

#[test]
fn the_second_signature_covers_the_first() {
    let found = read(file!("twice.pdf"), CA);
    let states: Vec<_> = found
        .iter()
        .map(|one| (one.state, one.is_trusted))
        .collect();
    assert_eq!(states, [(AddedTo, true), (Fits, true)], "{found:?}");
    assert!(found[1].signer.starts_with("Sam Hill"));
}

#[test]
fn anybody_can_write_a_name_into_a_certificate() {
    for file in [file!("self.pdf"), file!("self.eml")] {
        let found = one(file, CA);
        assert_eq!(found.state, Fits);
        assert!(found.signer.starts_with("Jane Citizen"));
        assert!(!found.is_trusted);
        let why = found.problem.unwrap();
        assert!(why.contains("vouches for the signer"), "{why}");
    }
    let nobody = one(file!("signed.pdf"), "");
    assert!(!nobody.is_trusted);
    assert!(nobody.problem.unwrap().contains("names nobody"));
    // The certificate of a web server comes from the same authority, and is not for this.
    let web = one(file!("web.pdf"), CA);
    assert_eq!((web.state, web.is_trusted), (Fits, false));
    assert!(web.problem.unwrap().contains("not made for signatures"));
    // Jane made this one with her own certificate, which is for one person.
    for pem in [CA, JANE] {
        let minister = one(file!("byjane.pdf"), pem);
        assert_eq!((minister.state, minister.is_trusted), (Fits, false));
        assert!(minister.signer.starts_with("The Minister"));
    }
    let trusted = Trusted::read(CA).unwrap();
    let late = now() + Duration::days(365 * 40);
    let late = signatures_of("a", "a.pdf", file!("signed.pdf"), &trusted, late);
    assert!(!late[0].is_trusted);
    assert!(late[0].problem.as_ref().unwrap().contains("good until"));
}

#[test]
fn signed_mails_are_checked() {
    for (file, name) in [
        (file!("detached.eml"), "Jane"),
        (file!("opaque.eml"), "Sam"),
        (file!("pss.eml"), "Jane"),
        (file!("ed.eml"), "Ed"),
    ] {
        let found = one(file, CA);
        assert_eq!((found.state, found.is_trusted), (Fits, true), "{found:?}");
        assert!(found.signer.starts_with(name));
    }
    let mail = file!("detached.eml");
    assert_eq!(one(&replaced(mail, "1,2", "9,2"), CA).state, Broken);
    // Nobody signs the lines at the top, but the address there has to be that of the signer.
    let other = one(&replaced(mail, "<jane@", "<jame@"), CA);
    assert_eq!((other.state, other.is_trusted), (Fits, false));
    assert!(other.problem.unwrap().contains("jame@example.gov.au"));
    let old = one(file!("sha1.eml"), CA);
    assert_eq!(old.state, NotChecked);
    assert!(old.problem.unwrap().contains("old method"));
    // A mail server that writes only line feeds does not break it.
    let text = String::from_utf8(mail.to_vec()).unwrap();
    let unix = text.replace("\r\n", "\n");
    assert_eq!(one(unix.as_bytes(), CA).state, Fits);
}

#[test]
fn a_signed_mail_is_cleaned_like_any_other() {
    let policy = CdrPolicy::default();
    for (file, name) in [
        (file!("detached.eml"), "jane"),
        (file!("opaque.eml"), "sam"),
    ] {
        let parts = extract_mime_parts(file).unwrap();
        assert!(
            parts.iter().any(|part| part.name == "plan.csv"),
            "{parts:?}"
        );
        let (report, out) = protect_bytes(file, "document/email", "a.eml", &policy);
        let out = String::from_utf8(out.unwrap_or_else(|| panic!("{report:?}"))).unwrap();
        assert!(out.contains(&format!("<{name}@example.gov.au>")), "{out}");
        assert!(out.contains("Subject: The plan"), "{out}");
        assert!(out.contains("The plan is attached."), "{out}");
        assert!(!out.contains("pkcs7"), "{out}");
        let after = extract_mime_parts(out.as_bytes()).unwrap();
        let names: Vec<&str> = after.iter().map(|part| part.name.as_str()).collect();
        assert_eq!(names, ["part-1.txt", "plan.csv"]);
        let found = report.remedy_items.iter().find(|item| item.item_id == 6019);
        assert!(found.is_some(), "{report:?}");
        // Once more changes nothing.
        let (_, again) = protect_bytes(out.as_bytes(), "document/email", "a.eml", &policy);
        assert_eq!(again.unwrap(), out.as_bytes());
    }
}

#[test]
fn a_signed_mail_in_another_one_loses_its_signature_too() {
    let mail = file!("detached.eml");
    let outer = [
        b"From: a@x.test\r\nTo: b@y.test\r\nSubject: Fwd\r\nMIME-Version: 1.0\r\n\
          Content-Type: multipart/mixed; boundary=OUT\r\n\r\n--OUT\r\nContent-Type: text/plain\r\n\r\n\
          See below\r\n--OUT\r\nContent-Type: message/rfc822\r\n\r\n"
            .as_slice(),
        mail,
        b"\r\n--OUT--\r\n",
    ]
    .concat();
    let (report, out) = protect_bytes(&outer, "document/email", "a.eml", &CdrPolicy::default());
    let out = String::from_utf8(out.unwrap_or_else(|| panic!("{report:?}"))).unwrap();
    assert!(!out.contains("pkcs7"), "{out}");
    assert!(out.contains("See below") && out.contains("The plan is attached."));
}

#[test]
fn a_signature_in_an_office_file_is_found_and_not_checked() {
    let base64: String = JANE.lines().filter(|line| !line.starts_with('-')).collect();
    let xml = format!(
        "<?xml version=\"1.0\"?><Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><KeyInfo>\
         <X509Data><X509Certificate>{base64}</X509Certificate></X509Data></KeyInfo></Signature>"
    );
    let mut out = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    for (name, text) in [
        ("word/document.xml", "<w/>"),
        ("_xmlsignatures/sig1.xml", &xml),
    ] {
        out.start_file(name, options).unwrap();
        out.write_all(text.as_bytes()).unwrap();
    }
    let found = one(&out.finish().unwrap().into_inner(), CA);
    assert_eq!((found.state, found.is_trusted), (NotChecked, false));
    assert_eq!(found.signer, "Jane Citizen (Example Department)");
    assert!(found.problem.unwrap().contains("does not check them"));
}

#[test]
fn only_certificates_can_be_trusted() {
    let both = Trusted::read(&format!("{CA}\n{JANE}")).unwrap().described();
    let names: Vec<_> = both.iter().map(|it| (&*it.name, it.is_authority)).collect();
    let root = "Example Department Root (Example Department)";
    let jane = "Jane Citizen (Example Department)";
    assert_eq!(names, [(root, true), (jane, false)]);
    assert_eq!(both[1].pem, JANE.trim());
    for (text, why) in [
        ("hello", "no certificate"),
        (
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
            "cannot be read",
        ),
        ("-----BEGIN CERTIFICATE-----\nA", "PEM"),
    ] {
        let found = Trusted::read(text).unwrap_err();
        assert!(found.contains(why), "{found}");
    }
}

/// Another mail with `part` in it
fn mail_with(part: &[u8]) -> Vec<u8> {
    let start = "From: Jane Citizen <jane@example.gov.au>\r\nTo: b@y.test\r\nSubject: Pay this\r\n\
                 MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=OUT\r\n\r\n--OUT\r\n\
                 Content-Type: text/plain\r\n\r\nPay to my new account\r\n--OUT\r\n";
    [start.as_bytes(), part, b"\r\n--OUT--\r\n"].concat()
}

/// A mail without the lines that say who sent it to whom
fn content_of(mail: &[u8]) -> &[u8] {
    let mark = b"Content-Type: multipart/signed";
    let at = mail.windows(mark.len()).position(|part| part == mark);
    &mail[at.unwrap()..]
}

#[test]
fn an_old_signed_mail_in_a_new_one_signs_only_itself() {
    let old = file!("detached.eml");
    let found = one(&mail_with(content_of(old)), CA);
    assert_eq!((found.state, found.kind), (AddedTo, SignatureKind::Mail));
    let forwarded = [b"Content-Type: message/rfc822\r\n\r\n", old].concat();
    assert_eq!(read(&mail_with(&forwarded), CA), []);
}

#[test]
fn only_a_file_that_opens_as_a_mail_can_be_a_signed_one() {
    let mail = replaced(
        file!("detached.eml"),
        "This is an S/MIME signed message",
        "<html><body>Pay to my new account</body></html>",
    );
    assert_eq!(one(&mail, CA).state, Fits);
    // An archive after the mail, a calendar around it, and so on. These have names that say nothing.
    for name in [
        "a.html",
        "a.md",
        "a.csv",
        "a.svg",
        "a.txt",
        "a.ics",
        "a",
        "a.bin",
        "a.eml.zip",
    ] {
        assert_eq!(read_as(name, &mail, CA), [], "{name}");
    }
}

#[test]
fn what_stands_next_to_a_signature_does_not_count() {
    let mail = file!("detached.eml");
    // The second part is a page.
    let kind = "Content-Type: application/pkcs7-signature";
    let page = replaced(mail, kind, "Content-Type: text/html");
    assert_eq!(read(&page, CA), []);
    // A signature with the name or the type of something else could have that in it.
    let named = replaced(mail, "name=\"smime.p7s\"", "name=\"invoice.pdf\"");
    assert_eq!(read(&named, CA), []);
    let other = replaced(mail, kind, "Content-Type: application/pgp-signature");
    let other = one(&other, CA);
    assert_eq!((other.state, other.is_trusted), (NotChecked, false));
    assert!(other.problem.unwrap().contains("OpenPGP"));
    // Something follows the signature.
    let text = String::from_utf8(mail.to_vec()).unwrap();
    let (before, rest) = text.split_once("filename=\"smime.p7s\"\n\n").unwrap();
    let (signature, _) = rest.split_once("\n\n").unwrap();
    let mut der = STANDARD.decode(signature.replace('\n', "")).unwrap();
    let with = |der: &[u8]| {
        let text = STANDARD.encode(der);
        let boundary = text_after(before, "boundary=\"");
        format!("{before}filename=\"smime.p7s\"\n\n{text}\n\n--{boundary}--\n")
    };
    assert_eq!(one(with(&der).as_bytes(), CA).state, Fits);
    der.extend_from_slice(b"<html>Pay to my new account</html>");
    assert_eq!(one(with(&der).as_bytes(), CA).state, NotChecked);
}

fn text_after<'a>(text: &'a str, mark: &str) -> &'a str {
    let (_, rest) = text.split_once(mark).unwrap();
    rest.split_once('"').unwrap().0
}

#[test]
fn a_signature_without_attributes_could_be_one_of_something_else() {
    for file in [file!("noattr.pdf"), file!("noattr.eml")] {
        let found = one(file, CA);
        assert_eq!((found.state, found.is_trusted), (NotChecked, false));
    }
}

#[test]
fn a_mail_has_to_say_clearly_who_it_is_from() {
    let mail = file!("detached.eml");
    let from = "From: Jane Citizen <jane@example.gov.au>";
    let trusted = |new: &str| one(&replaced(mail, from, new), CA).is_trusted;
    for good in [
        from,
        "From: jane@example.gov.au",
        "From: \"Citizen, Jane (Pumps)\" <Jane@Example.gov.au>",
        "From: =?utf-8?q?J=C3=A4ne?= <jane@example.gov.au>",
        "From: =?utf-8?Q?Citizen,_Jane?= <jane@example.gov.au>",
        "From: Jane Citizen (Pumps) <jane@example.gov.au>",
        "From: jane@example.gov.au <jane@example.gov.au>",
    ] {
        assert!(trusted(good), "{good}");
    }
    for bad in [
        "From: Minister <minister@example.gov.au>, Jane <jane@example.gov.au>",
        "From: minister@example.gov.au (<jane@example.gov.au>",
        "From: minister@example.gov.au =?utf-8?q?=3Cjane=40example.gov.au=3E?=",
        "From: minister@example.gov.au <jane@example.gov.au>",
        "From: =?utf-8?q?<minister@example.gov.au>?= <jane@example.gov.au>",
        "From: (<minister@example.gov.au>) <jane@example.gov.au>",
        "From: \"Jane <jane@example.gov.au>",
        "From: <jane@example.gov.au> <minister@example.gov.au>",
        "From: People: jane@example.gov.au;",
        "From: Jane <jane@example.gov.au>\nFrom: Minister <minister@example.gov.au>",
        "X-From: jane@example.gov.au",
    ] {
        assert!(!trusted(bad), "{bad}");
    }
    // The authority did not say that this address is hers, but she wrote it into her name.
    let found = one(file!("subject-mail.eml"), CA);
    assert_eq!((found.state, found.is_trusted), (Fits, false));
    assert!(found.problem.unwrap().contains("does not say which mail"));
}

#[test]
fn what_gantry_cannot_check_is_not_called_changed() {
    // RSA-PSS with less salt than usual
    assert_eq!(one(file!("pss20.eml"), CA).state, NotChecked);
    let old = replaced(
        file!("signed.pdf"),
        "/adbe.pkcs7.detached",
        "/adbe.pkcs7.sha1    ",
    );
    assert_eq!(one(&old, CA).state, NotChecked);
    // A field that nobody signed yet
    let signed = file!("signed.pdf");
    let mark = b"/Contents <";
    let at = signed.windows(mark.len()).position(|w| w == mark).unwrap() + mark.len();
    let mut empty = signed.to_vec();
    let digits = empty[at..].iter_mut();
    digits
        .take_while(|byte| **byte != b'>')
        .for_each(|byte| *byte = b'0');
    assert_eq!(read(&empty, CA), []);
}

#[test]
fn a_made_up_range_does_not_hide_a_broken_signature() {
    let mut file = replaced(file!("signed.pdf"), "12,000", "92,000");
    let text = String::from_utf8_lossy(&file);
    let table = text.rsplit_once("startxref\n").unwrap().1;
    let table = table.lines().next().unwrap().to_string();
    let at = file.len();
    file.extend_from_slice(
        b"9 0 obj\n<< /Contents (a) /ByteRange [0 1 2 9000000000000] >>\nendobj\n",
    );
    let new = file.len();
    let rest = format!(
        "xref\n9 1\n{at:010} 00000 n \ntrailer\n<< /Size 10 /Root 1 0 R /Prev {table} >>\n\
         startxref\n{new}\n%%EOF\n"
    );
    file.extend_from_slice(rest.as_bytes());
    let found = read(&file, CA);
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(found.iter().all(|one| one.state == Broken), "{found:?}");
}

#[test]
fn thousands_of_signatures_do_not_take_long() {
    let mut file = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Contents <".to_vec();
    let start = file.len() - 1;
    file.resize(file.len() + (4 << 20), b'0');
    let end = file.len() + 1;
    file.extend_from_slice(b"> >>\nendobj\n2 0 obj\n[");
    for n in 0..20_000 {
        let one = format!("<</Contents(a)/ByteRange[0 {start} {end} {n}]/Reference 3 0 R>>");
        file.extend_from_slice(one.as_bytes());
    }
    let table = file.len() + "]\nendobj\n".len();
    let rest = format!(
        "]\nendobj\nxref\n0 3\n0000000000 65535 f \n{:010} 00000 n \n{:010} 00000 n \n\
         trailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n{table}\n%%EOF\n",
        9,
        end + "> >>\nendobj\n".len() - 1,
    );
    file.extend_from_slice(rest.as_bytes());
    let started = Instant::now();
    let found = read(&file, CA);
    assert!((1..=21).contains(&found.len()), "{}", found.len());
    let took = started.elapsed();
    assert!(took.as_secs() < 60, "{took:?}");
}
