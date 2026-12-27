//! Whatever is done to a signed file, only what was signed counts as signed. And a mail without its
//! signature is still a mail.
#![no_main]
use std::sync::OnceLock;

use chrono::{DateTime, Utc};
use gantry_models::{SignatureKind, SignatureState};
use gantry_services::cdr::without_signatures;
use gantry_services::extract_mime_parts;
use gantry_services::signatures::{signatures_of, Trusted};
use libfuzzer_sys::fuzz_target;

macro_rules! file {
    ($name:literal) => {
        include_bytes!(concat!(
            "../../crates/gantry-services/tests/fixtures/signatures/",
            $name
        ))
        .as_slice()
    };
}

struct Known {
    trusted: Trusted,
    now: DateTime<Utc>,
    /// What stands before each signature of the PDF files. It has all of the text.
    pdfs: Vec<&'static [u8]>,
}

fn known() -> &'static Known {
    static KNOWN: OnceLock<Known> = OnceLock::new();
    KNOWN.get_or_init(|| {
        let mut pdfs = Vec::new();
        for file in [file!("signed.pdf"), file!("twice.pdf"), file!("keyid.pdf"), file!("noattr.pdf")] {
            let mark = b"/Contents <";
            let places = file.windows(mark.len()).enumerate();
            let places = places.filter(|(_, part)| part == mark);
            pdfs.extend(places.map(|(at, _)| &file[..at]));
        }
        let ca = String::from_utf8_lossy(file!("ca.pem"));
        Known {
            trusted: Trusted::read(&ca).unwrap(),
            now: "2027-01-10T00:00:00Z".parse().unwrap(),
            pdfs,
        }
    })
}

fuzz_target!(|file: &[u8]| {
    let known = known();
    // A web page can start like a mail.
    assert!(signatures_of("a", "a.html", file, &known.trusted, known.now)
        .iter()
        .all(|found| found.kind != SignatureKind::Mail));
    let name = match file.starts_with(b"%PDF") {
        true => "a.pdf",
        false => "a.eml",
    };
    for found in signatures_of("a", name, file, &known.trusted, known.now) {
        if !found.is_trusted {
            continue;
        }
        assert!(matches!(
            found.state,
            SignatureState::Fits | SignatureState::AddedTo
        ));
        if file.starts_with(b"%PDF") {
            assert!(known.pdfs.iter().any(|signed| file.starts_with(signed)));
        } else {
            let parts = extract_mime_parts(file).expect("a mail with a good signature can be read");
            let has = |text: &[u8]| parts.iter().any(|part| part.bytes.starts_with(text));
            assert!(has(b"The plan is attached.") && has(b"a,b"));
        }
    }
    if let Ok(Some(mail)) = without_signatures(file) {
        let again = without_signatures(&mail).expect("a mail that Gantry wrote can be read");
        assert!(again.is_none(), "a signature is left");
    }
});
