//! Opens PDF files.

use lopdf::{Document, LoadOptions};

/// What one packed list of objects may become. Those of a document with 100,000 objects take some 20 MiB together.
const LARGEST_LIST: usize = 64 * 1024 * 1024;

/// Open a PDF. One that has a password can be opened without it, but is not decrypted.
pub fn load(bytes: &[u8]) -> lopdf::Result<Document> {
    load_with(bytes, None)
}

pub fn load_with_password(bytes: &[u8], password: &str) -> lopdf::Result<Document> {
    load_with(bytes, Some(password.to_string()))
}

fn load_with(bytes: &[u8], password: Option<String>) -> lopdf::Result<Document> {
    let options = LoadOptions {
        password,
        ..LoadOptions::with_max_decompressed_size(LARGEST_LIST)
    };
    Document::load_mem_with_options(bytes, options)
}
