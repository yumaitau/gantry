//! Signatures in PDF files. Such a file says which of its bytes were signed: all of them, except for the
//! place of the signature itself.

use lopdf::{Dictionary, Document, Object};

use crate::pdf_extras::every_dictionary;

/// In a signature. One is usual.
const MOST_REFERENCES: usize = 10;

/// Where a signature is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Range {
    /// The first byte after what was signed, by what the file says
    pub end: usize,
    /// `None` if they are not four numbers
    numbers: Option<[usize; 4]>,
    /// Whether the signature has the SHA-1 hash of the file in it, and not that of another method
    pub is_old: bool,
}

pub struct Bytes<'a> {
    pub pieces: [&'a [u8]; 2],
    pub signature: Vec<u8>,
    /// Whether something follows after what was signed
    pub is_added_to: bool,
}

/// Signatures of people and organisations, the latest first. Time stamps are left out, and so are fields
/// that nobody signed yet.
pub fn ranges(file: &[u8]) -> Vec<Range> {
    let name = b"/ByteRange";
    if !file.starts_with(b"%PDF") || !file.windows(name.len()).any(|part| part == name) {
        return Vec::new();
    }
    let Ok(doc) = crate::pdf_load::load(file) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    every_dictionary(&doc, |dict| found.extend(range(dict, &doc)));
    found.sort();
    found.dedup();
    found.reverse();
    found
}

fn range(dict: &Dictionary, doc: &Document) -> Option<Range> {
    let numbers = dict.get_deref(b"ByteRange", doc).ok()?.as_array().ok();
    let signature = dict.get_deref(b"Contents", doc).ok()?.as_str();
    let is_empty = signature.is_ok_and(|bytes| bytes.iter().all(|byte| *byte == 0));
    if is_empty || is_by_a_program(dict, doc) {
        return None;
    }
    let numbers = numbers.filter(|numbers| numbers.len() == 4);
    let numbers = numbers.and_then(|numbers| {
        let numbers = numbers.iter().map(|number| number.as_i64().ok());
        let numbers = numbers.map(|number| usize::try_from(number?).ok());
        let numbers: Vec<usize> = numbers.collect::<Option<_>>()?;
        <[usize; 4]>::try_from(numbers).ok()
    });
    let kind = dict.get(b"SubFilter").and_then(Object::as_name);
    Some(Range {
        end: numbers.map_or(0, |[_, _, from, length]| from.saturating_add(length)),
        numbers,
        is_old: kind.is_ok_and(|kind| kind == b"adbe.pkcs7.sha1" || kind == b"adbe.x509.rsa_sha1"),
    })
}

/// A time stamp, or the right to fill in a form that Adobe sells to its makers.
fn is_by_a_program(dict: &Dictionary, doc: &Document) -> bool {
    let kind = dict.get(b"SubFilter").and_then(Object::as_name);
    if dict.has_type(b"DocTimeStamp") || kind.is_ok_and(|kind| kind == b"ETSI.RFC3161") {
        return true;
    }
    let references = dict.get_deref(b"Reference", doc).and_then(Object::as_array);
    let references = references.into_iter().flatten().take(MOST_REFERENCES);
    let mut references = references.filter_map(|reference| {
        let reference = doc.dereference(reference).ok()?.1;
        let method = reference.as_dict().ok()?.get(b"TransformMethod");
        method.and_then(Object::as_name).ok()
    });
    references.any(|method| method == b"UR" || method == b"UR3")
}

impl Range {
    /// What was signed, or `None` if that cannot be what the file says.
    pub fn bytes<'a>(&self, file: &'a [u8]) -> Option<Bytes<'a>> {
        let [start, length, from, rest] = self.numbers?;
        if start != 0 {
            return None;
        }
        let before = file.get(..length)?;
        let gap = file.get(length..from)?;
        let after = file.get(from..from.checked_add(rest)?)?;
        // Only the signature may stand between the two. Anything else there could be changed at will.
        if !before.trim_ascii_end().ends_with(b"/Contents") {
            return None;
        }
        let digits = gap.trim_ascii().strip_prefix(b"<")?.strip_suffix(b">")?;
        let digits: Vec<u8> = digits
            .iter()
            .filter(|byte| !byte.is_ascii_whitespace())
            .copied()
            .collect();
        Some(Bytes {
            pieces: [before, after],
            signature: hex::decode(digits).ok()?,
            is_added_to: !file[from + rest..].trim_ascii().is_empty(),
        })
    }
}
