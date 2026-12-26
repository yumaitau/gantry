//! Signatures of files that OpenSSL signed. Poppler's `pdfsig` agrees about the PDF files.

use std::io::{Cursor, Write};

use chrono::{DateTime, Duration, Utc};
use gantry_models::{CdrPolicy, FileSignature, SignatureState};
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

fn read(file: &[u8], pem: &str) -> Vec<FileSignature> {
    signatures_of("a", file, &Trusted::read(pem).unwrap(), now())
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
    let late = signatures_of("a", file!("signed.pdf"), &trusted, late);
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
