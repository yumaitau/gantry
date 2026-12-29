//! Opens PDF files, and gives up on those that would fill the memory or keep a computer busy.
//!
//! A PDF can keep its objects in packed lists, which are unpacked when it is opened. The library limits how large
//! each list may become, but not how large all of them are, and unpacks several at once. A list packed twice takes
//! some hundred bytes for each 200 MiB.

use lopdf::{DecompressError, Document, LoadOptions, Object, ObjectId, Stream};

/// What all lists of a file may be together. Those of a document with 100,000 objects take some 20 MiB.
const MOST_LISTED: usize = 256 * 1024 * 1024;
/// Where `set_aside` keeps the packed content of a list.
const PACKED: &[u8] = b"GantryPacked";

/// Open a PDF. One that has a password can be opened without it, but is not decrypted.
pub fn load(bytes: &[u8]) -> lopdf::Result<Document> {
    load_with(bytes, LoadOptions::default())
}

pub fn load_with_password(bytes: &[u8], password: &str) -> lopdf::Result<Document> {
    load_with(bytes, LoadOptions::with_password(password))
}

pub(crate) fn load_with(bytes: &[u8], options: LoadOptions) -> lopdf::Result<Document> {
    ensure_lists_fit(bytes, &options)?;
    Document::load_mem_with_options(bytes, options)
}

/// Whether `/ObjStm` is anywhere, also if one of its letters is written as a number, as in `/Obj#53tm`.
fn can_have_lists(bytes: &[u8]) -> bool {
    let is_letter = |code: &[u8]| {
        let code = std::str::from_utf8(code).ok();
        let letter = code.and_then(|code| u8::from_str_radix(code, 16).ok());
        letter.is_some_and(|letter| b"ObjStm".contains(&letter))
    };
    bytes.windows(6).any(|w| w == b"ObjStm")
        || bytes.windows(3).any(|w| w[0] == b'#' && is_letter(&w[1..]))
}

/// Unpack the lists one after the other, and stop where it becomes too much.
fn ensure_lists_fit(bytes: &[u8], options: &LoadOptions) -> lopdf::Result<()> {
    if !can_have_lists(bytes) {
        return Ok(());
    }
    let most = options.max_decompressed_size.unwrap_or(MOST_LISTED);
    let mut left = most.min(MOST_LISTED);
    let first = LoadOptions {
        filter: Some(set_aside),
        ..options.clone()
    };
    for object in Document::load_mem_with_options(bytes, first)?
        .objects
        .values()
    {
        let Object::Stream(list) = object else {
            continue;
        };
        let Ok(packed) = list.dict.get(PACKED).and_then(Object::as_str) else {
            continue;
        };
        let list = Stream::new(list.dict.clone(), packed.to_vec());
        match list.decompressed_content_with_limit(left) {
            Ok(content) => left -= content.len(),
            Err(lopdf::Error::Decompress(DecompressError::MemoryLimitExceeded { .. })) => {
                return Err(DecompressError::MemoryLimitExceeded { limit: MOST_LISTED }.into());
            }
            // Then the library cannot unpack it either.
            Err(_) => {}
        }
    }
    Ok(())
}

/// Leave nothing in a list that could be unpacked, and keep what was there next to it.
fn set_aside(id: ObjectId, object: &mut Object) -> Option<(ObjectId, Object)> {
    if let Object::Stream(stream) = object {
        if stream.dict.has_type(b"ObjStm") {
            let packed = std::mem::take(&mut stream.content);
            let packed = Object::String(packed, lopdf::StringFormat::Literal);
            stream.dict.set(PACKED, packed);
            stream.dict.set("Type", "GantryList");
        }
    }
    // Whether there is a result decides if the object is kept, as it is now.
    Some((id, Object::Null))
}
