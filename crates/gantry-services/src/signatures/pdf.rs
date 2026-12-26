//! Signatures in PDF files. Such a file says which of its bytes were signed: all of them, except for the
//! place of the signature itself.

use lopdf::{Dictionary, Document, Object};

use crate::pdf_extras::every_dictionary;

pub struct Place<'a> {
    /// `None` if the file says something about the signature that cannot be.
    pub signed: Option<Bytes<'a>>,
    end: usize,
}

pub struct Bytes<'a> {
    pub pieces: [&'a [u8]; 2],
    pub signature: Vec<u8>,
    /// Whether something follows after what was signed
    pub is_added_to: bool,
}

/// Signatures of people and organisations, the oldest first. Time stamps are left out.
pub fn places(file: &[u8]) -> Vec<Place<'_>> {
    let name = b"/ByteRange";
    if !file.starts_with(b"%PDF") || !file.windows(name.len()).any(|part| part == name) {
        return Vec::new();
    }
    let Ok(doc) = Document::load_mem(file) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    every_dictionary(&doc, |dict| {
        let is_stamp = dict.has_type(b"DocTimeStamp")
            || (dict.get(b"SubFilter").and_then(Object::as_name))
                .is_ok_and(|n| n == b"ETSI.RFC3161");
        if let (Some(range), false) = (range(dict, &doc), is_stamp) {
            found.push(range);
        }
    });
    found.sort();
    found.dedup();
    let place = |range: Option<[usize; 4]>| Place {
        signed: range.and_then(|range| bytes(file, range)),
        end: range.map_or(0, |[_, _, from, length]| from.saturating_add(length)),
    };
    let mut places: Vec<Place> = found.into_iter().map(place).collect();
    places.sort_by_key(|place| place.end);
    places
}

/// `None` if there is no signature, and `Some(None)` if its range is not one.
fn range(dict: &Dictionary, doc: &Document) -> Option<Option<[usize; 4]>> {
    if !dict.has(b"Contents") {
        return None;
    }
    let range = dict.get_deref(b"ByteRange", doc).ok()?;
    let numbers = range.as_array().ok().map(|numbers| {
        let numbers = numbers.iter().map(|number| number.as_i64().ok());
        let numbers = numbers.map(|number| usize::try_from(number?).ok());
        numbers.collect::<Option<Vec<usize>>>()
    });
    Some(numbers.flatten().and_then(|all| all.try_into().ok()))
}

fn bytes(file: &[u8], [start, length, from, rest]: [usize; 4]) -> Option<Bytes<'_>> {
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
