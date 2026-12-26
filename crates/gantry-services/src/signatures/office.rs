//! Signatures in Office and OpenDocument files. Gantry only finds them: checking them takes another way to
//! read XML than the rest of Gantry has.

use std::borrow::Cow;
use std::io::{Cursor, Read};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use zip::ZipArchive;

const MOST_PARTS: usize = 20;
const LARGEST_PART: u64 = 4 << 20;

/// The certificate of each signature. It is empty if the signature has none.
pub fn certificates(file: &[u8]) -> Vec<Vec<u8>> {
    if !file.starts_with(b"PK\x03\x04") {
        return Vec::new();
    }
    let Ok(mut archive) = ZipArchive::new(Cursor::new(file)) else {
        return Vec::new();
    };
    let is_signature = |name: &String| {
        let name = name.to_ascii_lowercase();
        let is_xml = name.ends_with(".xml");
        name.starts_with("_xmlsignatures/") && is_xml || name == "meta-inf/documentsignatures.xml"
    };
    let names: Vec<String> = archive
        .file_names()
        .flatten()
        .map(Cow::into_owned)
        .filter(is_signature)
        .take(MOST_PARTS)
        .collect();
    let mut found = Vec::new();
    for name in names {
        let mut xml = Vec::new();
        let Ok(part) = archive.by_name(&name) else {
            continue;
        };
        // One that is cut short names nobody.
        let _ = part.take(LARGEST_PART).read_to_end(&mut xml);
        let xml = String::from_utf8_lossy(&xml);
        // OpenDocument has all signatures in one file.
        for signature in xml.split("<Signature ").skip(1) {
            let certificate = signature.split_once("<X509Certificate>");
            let certificate = certificate.and_then(|(_, rest)| rest.split_once('<'));
            let base64: String =
                certificate.map_or(String::new(), |(text, _)| text.split_whitespace().collect());
            found.push(STANDARD.decode(base64).unwrap_or_default());
        }
    }
    found
}
