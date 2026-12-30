use std::collections::BTreeSet;
use std::time::Instant;

use base64::Engine as _;
use gantry_identify::identify_bytes_with_name;
use gantry_models::{
    ArchiveMemberReport, CdrAnalysisReport, CdrOutcome, CdrPolicy, PolicyAction,
    ProcessingResultCode,
};

use sha2::{Digest, Sha256};

use crate::{signatures, tnef};

use super::calendar_text::record_unseen;
use super::mail_text::{without_unseen, Cleaned};
use super::text_encoding::{cp1252_char, decode_utf16_strict, page_in_utf8};
use super::{
    file_name, is_timed_out, make_item, percent_encoded, protect_bytes_with_depth,
    sanitize_filename_component, sha256_hex, ReportCollector,
};

const MAX_MIME_PARTS: usize = 64;
const MAX_HEADER_LINES: usize = 512;
const MAX_HEADER_BYTES: usize = 256 * 1024;
const DETECTION_PEEK_BYTES: usize = 4096;

/// Sensitive or tracking headers stripped from RFC 5322 email containers (`6001` `EML-HEADER`).
const STRIPPED_HEADERS: &[&str] = &[
    "x-originating-ip",
    "x-mailer",
    "x-php-originating-script",
    "return-receipt-to",
    "disposition-notification-to",
    "received",
    "x-sender-ip",
    "x-source-ip",
    "x-forwarded-for",
    "x-real-ip",
    "x-confirm-reading-to",
];

/// Standard RFC 5322 headers required for heuristic EML detection.
const STANDARD_DETECTION_HEADERS: &[&str] = &["from", "to", "subject", "date", "mime-version"];

#[derive(Debug, Clone)]
struct ParsedHeader {
    name: String,
    value: String,
}

#[derive(Debug, Clone)]
struct ParsedMessage<'a> {
    headers: Vec<ParsedHeader>,
    body: &'a [u8],
}

/// Find the header/body separator (`\r\n\r\n` or `\n\n`) and return `(header_end, body_start)`.
fn find_header_body_split(bytes: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                return Some((i, i + 2));
            }
            if i + 2 < bytes.len() && bytes[i + 1] == b'\r' && bytes[i + 2] == b'\n' {
                return Some((i, i + 3));
            }
        } else if bytes[i] == b'\r'
            && i + 3 < bytes.len()
            && bytes[i + 1] == b'\n'
            && bytes[i + 2] == b'\r'
            && bytes[i + 3] == b'\n'
        {
            return Some((i, i + 4));
        }
        i += 1;
    }
    None
}

fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| (0x21..=0x7E).contains(&b) && b != b':')
}

/// Validate and parse RFC 5322 headers (handling folded continuation lines).
///
/// Fails closed on bare `\r` (CR without LF), control characters, invalid header names,
/// and duplicate structural MIME headers (`Content-Type`, `Content-Transfer-Encoding`,
/// `Content-Disposition`, `MIME-Version`).
fn parse_headers(header_bytes: &[u8], strict: bool) -> Result<Vec<ParsedHeader>, &'static str> {
    if header_bytes.is_empty() {
        return Err("empty RFC 5322 header block");
    }
    if header_bytes.len() > MAX_HEADER_BYTES {
        return Err("RFC 5322 header block exceeds size limit");
    }
    for (idx, &b) in header_bytes.iter().enumerate() {
        if b == 0 || (b < 0x20 && !matches!(b, b'\r' | b'\n' | b'\t')) {
            return Err("invalid control characters in RFC 5322 header block");
        }
        if strict && b == b'\r' && header_bytes.get(idx + 1) != Some(&b'\n') {
            return Err("bare carriage return (CR) in RFC 5322 header block");
        }
    }
    let header_str = std::str::from_utf8(header_bytes)
        .map_err(|_| "non-UTF-8 bytes in RFC 5322 header block")?;

    let mut headers: Vec<ParsedHeader> = Vec::new();
    let mut seen_structural: BTreeSet<String> = BTreeSet::new();
    let mut line_count = 0usize;

    for raw_line in header_str.split('\n') {
        line_count += 1;
        if line_count > MAX_HEADER_LINES {
            return Err("RFC 5322 header line count exceeds limit");
        }
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            return Err("unexpected blank line in header block");
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            let Some(last) = headers.last_mut() else {
                return Err("folded continuation line without preceding header");
            };
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                if !last.value.is_empty() {
                    last.value.push(' ');
                }
                last.value.push_str(trimmed);
            }
            continue;
        }
        let Some((raw_name, raw_val)) = line.split_once(':') else {
            return Err("malformed RFC 5322 header line missing ':'");
        };
        if !is_valid_header_name(raw_name) {
            return Err("invalid RFC 5322 header field name");
        }
        let lower_name = raw_name.to_ascii_lowercase();
        if strict
            && matches!(
                lower_name.as_str(),
                "content-type"
                    | "content-transfer-encoding"
                    | "content-disposition"
                    | "mime-version"
            )
            && !seen_structural.insert(lower_name)
        {
            return Err("duplicate structural MIME header");
        }
        headers.push(ParsedHeader {
            name: raw_name.to_string(),
            value: raw_val.trim().to_string(),
        });
    }

    if headers.is_empty() {
        return Err("no RFC 5322 headers found");
    }
    if strict {
        for header in &mut headers {
            if header.name.eq_ignore_ascii_case("content-type") && header.value.contains("=?") {
                let decoded = decode_encoded_words(&header.value);
                // Decoded text must not add structure that other parsers would not see.
                let count = |text: &str| text.matches([';', '"']).count();
                if count(&decoded) != count(&header.value) || decoded.chars().any(char::is_control)
                {
                    return Err("encoded text adds parameters to Content-Type");
                }
                header.value = decoded;
            }
        }
    }
    Ok(headers)
}

/// Decode RFC 2047 encoded words (`=?utf-8?q?...?=`), leaving anything malformed as it was.
///
/// They are not allowed in `Content-Type` or quoted file names, but common software puts them
/// there and mail clients accept them.
pub fn decode_encoded_words(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut after_word = false;
    while let Some(start) = rest.find("=?") {
        let (before, candidate) = rest.split_at(start);
        // White space between two adjacent encoded words is not part of the text.
        if !(after_word && before.trim().is_empty()) {
            out.push_str(before);
        }
        match decode_encoded_word(candidate) {
            Some((decoded, len)) => {
                out.push_str(&decoded);
                rest = &candidate[len..];
                after_word = true;
            }
            None => {
                out.push_str("=?");
                rest = &candidate[2..];
                after_word = false;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Split off the content of an encoded word at its closing `?=`. Fails if another word starts first,
/// so an unfinished word cannot swallow the ones after it.
fn split_encoded_payload(text: &str) -> Option<(&str, &str)> {
    for (at, _) in text.match_indices('?') {
        if let Some(after) = text[at + 1..].strip_prefix('=') {
            return Some((&text[..at], after));
        }
        if text[..at].ends_with('=') {
            return None;
        }
    }
    None
}

/// Decode the encoded word at the start of `text`, returning it with its encoded length.
fn decode_encoded_word(text: &str) -> Option<(String, usize)> {
    let (charset, after_charset) = text.strip_prefix("=?")?.split_once('?')?;
    let (encoding, after_encoding) = after_charset.split_once('?')?;
    let (payload, after) = split_encoded_payload(after_encoding)?;
    let bytes = match encoding {
        "b" | "B" => base64::engine::general_purpose::STANDARD
            .decode(payload)
            .ok()?,
        "q" | "Q" => decode_quoted_printable(payload.replace('_', " ").as_bytes()),
        _ => return None,
    };
    // The character set may be followed by a language, as in `utf-8*en`.
    let charset = charset.split('*').next();
    let bytes = match transcode_mime_charset_to_utf8(bytes.clone(), charset) {
        Ok((text, _)) => text,
        Err(_) => bytes,
    };
    Some((
        String::from_utf8_lossy(&bytes).into_owned(),
        text.len() - after.len(),
    ))
}

fn parse_message(bytes: &[u8]) -> Result<ParsedMessage<'_>, &'static str> {
    let (hdr_end, body_start) =
        find_header_body_split(bytes).ok_or("missing RFC 5322 header/body separator")?;
    let headers = parse_headers(&bytes[..hdr_end], true)?;
    Ok(ParsedMessage {
        headers,
        body: &bytes[body_start..],
    })
}

/// Whether a mail says twice who wrote it or what it is about, and not the same. Gantry shows the first to the reviewer,
/// and the mail program of the recipient can show another one.
fn contradicts_itself(headers: &[ParsedHeader]) -> bool {
    ["from", "sender", "subject"].iter().any(|name| {
        let is_it = |it: &&ParsedHeader| it.name.eq_ignore_ascii_case(name);
        let mut all = headers.iter().filter(is_it);
        let first = all.next();
        all.any(|it| first.is_some_and(|first| first.value != it.value))
    })
}

/// Parse one part of a multipart body. Unlike a top-level message, a part may have no header block
/// at all (RFC 2046 §5.1) or no body.
fn parse_body_part(bytes: &[u8]) -> Result<ParsedMessage<'_>, &'static str> {
    for blank in [&b"\r\n"[..], &b"\n"[..]] {
        if let Some(body) = bytes.strip_prefix(blank) {
            return Ok(ParsedMessage {
                headers: Vec::new(),
                body,
            });
        }
    }
    if bytes.is_empty() {
        return Ok(ParsedMessage {
            headers: Vec::new(),
            body: &[],
        });
    }
    if find_header_body_split(bytes).is_none() {
        let mut head = bytes;
        while let Some(rest) = head
            .strip_suffix(b"\n")
            .or_else(|| head.strip_suffix(b"\r"))
        {
            head = rest;
        }
        return Ok(ParsedMessage {
            headers: parse_headers(head, true)?,
            body: &[],
        });
    }
    parse_message(bytes)
}

fn percent_decode(raw: &str) -> Vec<u8> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// Every filename a mail client could show for `key`, most preferred first: the RFC 2231 form
/// (`filename*`, or `filename*0` continuations), then the plain one.
fn param_name_candidates(params: &[(String, String)], key: &str) -> Vec<String> {
    let mut out = Vec::new();
    let decode_ext = |v: &str| -> String {
        let encoded = v.splitn(3, '\'').nth(2).unwrap_or(v);
        String::from_utf8_lossy(&percent_decode(encoded)).into_owned()
    };
    if let Some(v) = get_param(params, &format!("{key}*")) {
        out.push(decode_ext(v));
    }
    let mut joined = String::new();
    let mut extended = false;
    for n in 0..64 {
        if let Some(v) = get_param(params, &format!("{key}*{n}*")) {
            extended = true;
            joined.push_str(v);
        } else if let Some(v) = get_param(params, &format!("{key}*{n}")) {
            joined.push_str(v);
        } else {
            break;
        }
    }
    if !joined.is_empty() {
        out.push(if extended {
            decode_ext(&joined)
        } else {
            joined
        });
    }
    if let Some(v) = get_param(params, key) {
        out.push(decode_encoded_words(v));
    }
    out.retain(|n| !n.trim().is_empty());
    out
}

/// A name as a parameter of a header: in quotes, or encoded (RFC 2231) if it has letters beyond
/// English ones.
fn name_param(key: &str, name: &str) -> String {
    if name.is_ascii() {
        return format!("; {key}=\"{name}\"");
    }
    format!("; {key}*=UTF-8''{}", percent_encoded(name))
}

/// A word without anything that has a meaning in a header.
fn token(value: &str) -> String {
    let is_plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_');
    value
        .chars()
        .map(|c| if is_plain(c) { c } else { '_' })
        .collect()
}

/// Distinct attachment names declared by a part, `Content-Disposition` first.
fn declared_part_names(ct: &[(String, String)], cd: &[(String, String)]) -> Vec<String> {
    let mut names = param_name_candidates(cd, "filename");
    names.extend(param_name_candidates(ct, "name"));
    // A quote cannot be part of a Windows file name, and some programs simply leave it out, so
    // `a.b"at` has to be judged as `a.bat`.
    for name in &mut names {
        name.retain(|c| c != '"');
    }
    let mut seen = BTreeSet::new();
    names.retain(|n| seen.insert(sanitize_filename_component(n).to_ascii_lowercase()));
    names
}

/// Whether one of the names of a part shows as another one.
fn has_turned_name(ct: &[(String, String)], cd: &[(String, String)]) -> bool {
    let mut names = param_name_candidates(cd, "filename");
    names.extend(param_name_candidates(ct, "name"));
    names
        .iter()
        .any(|name| name.contains(file_name::turns_text))
}

/// True when a part labelled `text/plain` actually holds a binary or container format.
fn is_disguised_binary(bytes: &[u8]) -> bool {
    const MAGIC: [&[u8]; 9] = [
        b"MZ\x90\0",
        b"\x7fELF",
        b"PK\x03\x04",
        b"%PDF-",
        b"\xD0\xCF\x11\xE0",
        b"{\\rtf",
        b"\xCF\xFA\xED\xFE",
        b"Rar!",
        b"7z\xBC\xAF",
    ];
    MAGIC.iter().any(|m| bytes.starts_with(m))
        || (bytes.contains(&0)
            && !bytes.starts_with(&[0xFF, 0xFE])
            && !bytes.starts_with(&[0xFE, 0xFF]))
}

/// A part of a mail that somebody signed.
pub(crate) struct SignedPart<'a> {
    /// The address that the mail says it is from, or `None` if it does not say one clearly
    pub sender: Option<String>,
    /// `None` if it is inside the signature
    pub content: Option<&'a [u8]>,
    pub signature: Vec<u8>,
    /// Whether the signature is one of OpenPGP, which has another format
    pub is_pgp: bool,
    /// Whether this is all of the text and the attachments. Otherwise, somebody could put a mail that was
    /// signed long ago into another one.
    pub is_whole: bool,
}

const SIGNATURE_TYPES: &[&str] = &[
    "application/pkcs7-signature",
    "application/x-pkcs7-signature",
];
const PGP_SIGNATURE: &str = "application/pgp-signature";
const SIGNED_CONTENT_TYPES: &[&str] = &["application/pkcs7-mime", "application/x-pkcs7-mime"];
const MOST_SIGNED_PARTS: usize = 20;

/// The signed parts of a mail. Those of mails in it are not among them. There are none in a mail that
/// cannot be read to the end.
pub(crate) fn signed_parts(mail: &[u8]) -> Vec<SignedPart<'_>> {
    let start = &mail[..mail.len().min(MAX_HEADER_BYTES + 4)];
    let headers = find_header_body_split(start).and_then(|(end, _)| {
        // Only a mail has such lines at its start.
        parse_headers(&start[..end], true).ok()
    });
    let Some(headers) = headers else {
        return Vec::new();
    };
    let from: Vec<&ParsedHeader> = headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case("from"))
        .collect();
    let sender = match from[..] {
        [from] => only_address(&from.value),
        _ => None,
    };
    let mut found = Vec::new();
    match find_signed_parts(mail, 0, sender.as_deref(), &mut found) {
        Ok(()) => found,
        Err(_) => Vec::new(),
    }
}

/// The address in `Jane <jane@example.gov.au>`. `None` if there is more than one, or if a mail program
/// could take something else for it.
fn only_address(value: &str) -> Option<String> {
    let mut rest = value.trim();
    let mut name = String::new();
    // What stands in quotes, in a comment, or in an encoded word is not an address, if it ends and has
    // nothing in it that could be one.
    while let Some(letter) = rest.chars().next() {
        let end = match letter {
            '"' => quoted_length(rest)?,
            '(' => rest.find(')')? + 1,
            '=' if rest.starts_with("=?") => rest[2..].find("?=")? + 4,
            '<' => break,
            _ => {
                name.push(letter);
                rest = &rest[letter.len_utf8()..];
                continue;
            }
        };
        if letter != '"' && rest[1..end].contains(['<', '>', '@', '"', '(']) {
            return None;
        }
        name.push(' ');
        rest = &rest[end..];
    }
    let name = name.trim();
    let address = match rest.strip_prefix('<') {
        Some(rest) => rest.strip_suffix('>')?,
        None => name,
    };
    // More addresses, and groups
    let is_name = !name.contains([',', ';', ':', ')', '>', '@']);
    if !is_name && !name.eq_ignore_ascii_case(address) {
        return None;
    }
    let is_letter = |c: char| c.is_ascii_graphic() && !"<>()[],;:\"\\".contains(c);
    let is_one = address.matches('@').count() == 1 && address.chars().all(is_letter);
    is_one.then(|| address.to_string())
}

/// How long the text in quotes is that starts here.
fn quoted_length(text: &str) -> Option<usize> {
    let mut is_escaped = false;
    for (at, letter) in text.char_indices().skip(1) {
        match letter {
            _ if is_escaped => is_escaped = false,
            '\\' => is_escaped = true,
            '"' => return Some(at + 1),
            _ => {}
        }
    }
    None
}

fn find_signed_parts<'a>(
    entity: &'a [u8],
    depth: u32,
    sender: Option<&str>,
    found: &mut Vec<SignedPart<'a>>,
) -> Result<(), &'static str> {
    if depth > MAX_MIME_WALK_DEPTH {
        return Err("MIME nesting too deep");
    }
    let parsed = match depth {
        0 => parse_message(entity)?,
        _ => parse_body_part(entity)?,
    };
    let kind = find_header(&parsed.headers, "content-type").unwrap_or("text/plain");
    let (kind, params) = parse_mime_header_params_strict(kind, true)?;
    let mut signed = None;
    if kind.starts_with("multipart/") {
        let boundary = get_param(&params, "boundary").ok_or("multipart without a boundary")?;
        let (_, parts, _) = split_multipart_body(parsed.body, boundary)?;
        if let ("multipart/signed", [content, signature]) = (kind.as_str(), &parts[..]) {
            let signature = parse_body_part(signature)?;
            if let Some(is_pgp) = kind_of_signature(&signature.headers)? {
                signed = Some((Some(*content), body_of_part(&signature)?, is_pgp));
            }
        }
        for part in parts {
            find_signed_parts(part, depth + 1, sender, found)?;
        }
    } else if SIGNED_CONTENT_TYPES.contains(&kind.as_str()) {
        let signature = body_of_part(&parsed)?;
        if signatures::content_of(&signature).is_some() {
            signed = Some((None, signature, false));
        }
    }
    if let Some((content, signature, is_pgp)) = signed {
        if found.len() >= MOST_SIGNED_PARTS {
            return Err("too many signatures");
        }
        found.push(SignedPart {
            sender: sender.map(str::to_string),
            content,
            signature,
            is_pgp,
            is_whole: depth == 0,
        });
    }
    Ok(())
}

/// Whether the second of two parts is a signature, and then whether it is one of OpenPGP. One with the name
/// of another kind of file is none: people would open it as that.
fn kind_of_signature(headers: &[ParsedHeader]) -> Result<Option<bool>, &'static str> {
    let kind = find_header(headers, "content-type").unwrap_or("text/plain");
    let (kind, params) = parse_mime_header_params_strict(kind, true)?;
    let disposition = find_header(headers, "content-disposition").unwrap_or("");
    let (_, more) = parse_mime_header_params_strict(disposition, false)?;
    if kind == PGP_SIGNATURE {
        return Ok(Some(true));
    }
    let names = declared_part_names(&params, &more);
    let is_plain = |name: &String| name.trim().to_ascii_lowercase().ends_with(".p7s");
    Ok((SIGNATURE_TYPES.contains(&kind.as_str()) && names.iter().all(is_plain)).then_some(false))
}

fn body_of_part(part: &ParsedMessage<'_>) -> Result<Vec<u8>, &'static str> {
    let encoding = find_header(&part.headers, "content-transfer-encoding").unwrap_or("");
    let (encoding, _) = parse_mime_header_params_strict(encoding, false)?;
    decode_transfer_encoding(part.body, &encoding)
}

/// The mail as if nobody had signed it, or `None` if nobody did. A cleaned mail does not fit its
/// signature any more, and other programs cannot look into some signed mails.
pub fn without_signatures(mail: &[u8]) -> Result<Option<Vec<u8>>, &'static str> {
    without_signature(mail, true, 0)
}

fn without_signature(
    entity: &[u8],
    is_message: bool,
    depth: u32,
) -> Result<Option<Vec<u8>>, &'static str> {
    if depth > MAX_MIME_WALK_DEPTH {
        return Err("MIME nesting too deep");
    }
    let mut parsed = match is_message {
        true => parse_message(entity)?,
        false => parse_body_part(entity)?,
    };
    let kind = find_header(&parsed.headers, "content-type").unwrap_or("text/plain");
    let (kind, params) = parse_mime_header_params_strict(kind, true)?;
    let mut inner = None;
    if kind.starts_with("multipart/") {
        let boundary = get_param(&params, "boundary").ok_or("multipart without a boundary")?;
        let (preamble, parts, _) = split_multipart_body(parsed.body, boundary)?;
        if let ("multipart/signed", [content, signature]) = (kind.as_str(), &parts[..]) {
            if kind_of_signature(&parse_body_part(signature)?.headers)? == Some(false) {
                inner = Some(content.to_vec());
            }
        }
        if inner.is_none() {
            let mut rebuilt = Vec::with_capacity(parts.len());
            let mut is_changed = false;
            for part in parts {
                let new = without_signature(part, false, depth + 1)?;
                is_changed |= new.is_some();
                rebuilt.push(new.unwrap_or_else(|| part.to_vec()));
            }
            let headers = &mut parsed.headers;
            return Ok(is_changed.then(|| {
                rebuild_multipart(headers, &kind, &params, boundary, &preamble, &rebuilt)
            }));
        }
    } else if kind == "message/rfc822" {
        let message = body_of_part(&parsed)?;
        return Ok(
            without_signature(&message, true, depth + 1)?.map(|message| {
                let encoding = "8bit".to_string();
                set_or_replace_header(&mut parsed.headers, "Content-Transfer-Encoding", encoding);
                serialize_message(&parsed.headers, &message)
            }),
        );
    } else if SIGNED_CONTENT_TYPES.contains(&kind.as_str()) {
        inner = signatures::content_of(&body_of_part(&parsed)?);
    }
    let Some(inner) = inner else {
        return Ok(None);
    };
    let inner = without_signature(&inner, false, depth + 1)?.unwrap_or(inner);
    if !is_message {
        return Ok(Some(inner));
    }
    // The mail keeps who wrote it to whom, and gets what was signed as its content.
    let content = parse_body_part(&inner)?;
    let is_about_content = |header: &ParsedHeader| {
        let name = header.name.to_ascii_lowercase();
        name.starts_with("content-")
    };
    let mut headers = parsed.headers;
    headers.retain(|header| !is_about_content(header));
    headers.extend(content.headers.into_iter().filter(is_about_content));
    Ok(Some(serialize_message(&headers, content.body)))
}

/// One decoded, non-container part of an email.
#[derive(Debug, Clone)]
pub struct MimeLeaf {
    pub name: String,
    pub content_type: String,
    /// The part is message text (no filename, not an attachment), not a file.
    pub is_body_text: bool,
    /// The part declares different filenames in different headers.
    pub conflicting_names: bool,
    /// Transfer-decoded bytes. HTML, and text in a known charset, is also converted to UTF-8.
    pub bytes: Vec<u8>,
}

const MAX_MIME_WALK_DEPTH: u32 = 16;

/// Decode every leaf of an email, at any nesting depth, in document order.
pub fn collect_mime_leaves(raw: &[u8]) -> Result<Vec<MimeLeaf>, &'static str> {
    let mut leaves = Vec::new();
    walk_mime(raw, true, 0, &mut |leaf| {
        leaves.push(leaf);
        None
    })?;
    Ok(leaves)
}

/// What people read of an email besides its text: every subject, comment, and description, and all names of files,
/// also those of the emails that are attached to it.
pub fn mail_headlines(raw: &[u8]) -> Vec<String> {
    let mut found = Vec::new();
    // Whoever checks an email has read its parts before. One that cannot be read does not get this far.
    let _ = add_headlines(raw, true, 0, None, &mut found);
    found.retain(|it| !it.trim().is_empty());
    found
}

/// Those of [`mail_headlines`] that cannot be read where they are in the message, because they are encoded or go over
/// two lines. That the same words are readable in another place does not count.
pub fn encoded_headlines(raw: &[u8]) -> Vec<String> {
    let mut found = Vec::new();
    let _ = add_headlines(raw, true, 0, Some(true), &mut found);
    found.retain(|it| !it.trim().is_empty());
    found
}

/// `only_encoded` leaves out what can be read in `raw` as it is. It holds whether `raw` itself can be read in the
/// message, and is missing if everything is wanted.
fn add_headlines(
    raw: &[u8],
    is_message: bool,
    depth: u32,
    only_encoded: Option<bool>,
    found: &mut Vec<String>,
) -> Result<(), &'static str> {
    if depth > MAX_MIME_WALK_DEPTH {
        return Err("MIME nesting too deep");
    }
    let parsed = if is_message {
        parse_message(raw)?
    } else {
        parse_body_part(raw)?
    };
    let headers = parsed.headers;
    let head = &raw[..raw.len().saturating_sub(parsed.body.len())];
    let head = only_encoded.map(|is_readable| (is_readable, String::from_utf8_lossy(head)));
    let is_wanted = |shown: &String| match &head {
        Some((true, head)) => !head.contains(shown.trim()),
        _ => true,
    };
    let shown = ["subject", "comments", "keywords", "content-description"];
    let is_shown = |header: &&ParsedHeader| {
        let mut shown = shown.iter();
        shown.any(|name| header.name.eq_ignore_ascii_case(name))
    };
    let shown = headers.iter().filter(is_shown);
    let shown = shown.map(|header| decode_encoded_words(&header.value));
    found.extend(shown.filter(is_wanted));
    let params = |name: &str| {
        let value = find_header(&headers, name).unwrap_or_default();
        parse_mime_header_params_strict(value, false)
    };
    let (ct, ct_params) = params("content-type")?;
    let (_, cd_params) = params("content-disposition")?;
    let mut names = param_name_candidates(&cd_params, "filename");
    names.extend(param_name_candidates(&ct_params, "name"));
    found.extend(names.into_iter().filter(is_wanted));
    if ct.starts_with("multipart/") {
        let boundary = get_param(&ct_params, "boundary").ok_or("multipart without a boundary")?;
        for part in split_multipart_body(parsed.body, boundary)?.1 {
            add_headlines(part, false, depth + 1, only_encoded, found)?;
        }
    } else if ct == "message/rfc822" {
        let (cte, _) = params("content-transfer-encoding")?;
        let inner = decode_transfer_encoding(parsed.body, &cte)?;
        let only_encoded = only_encoded.map(|is_readable| is_readable && inner == parsed.body);
        add_headlines(&inner, true, depth + 1, only_encoded, found)?;
    }
    Ok(())
}

/// New content for a leaf of an email.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LeafReplacement {
    pub bytes: Vec<u8>,
    /// New file name and media type, when cleaning changed the format (`.docm` to `.docx`).
    pub renamed: Option<(String, String)>,
}

impl From<Vec<u8>> for LeafReplacement {
    fn from(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            renamed: None,
        }
    }
}

/// Rebuild an email with some leaves replaced, indexed as in [`collect_mime_leaves`]. Parts that
/// are not replaced keep their original bytes.
pub fn replace_mime_leaves(
    raw: &[u8],
    replacements: &std::collections::BTreeMap<usize, LeafReplacement>,
) -> Result<Vec<u8>, &'static str> {
    let mut idx = 0usize;
    let rebuilt = walk_mime(raw, true, 0, &mut |_| {
        idx += 1;
        replacements.get(&(idx - 1)).cloned()
    })?;
    Ok(rebuilt.unwrap_or_else(|| raw.to_vec()))
}

fn walk_mime(
    raw: &[u8],
    is_message: bool,
    depth: u32,
    visit: &mut dyn FnMut(MimeLeaf) -> Option<LeafReplacement>,
) -> Result<Option<Vec<u8>>, &'static str> {
    if depth > MAX_MIME_WALK_DEPTH {
        return Err("MIME nesting too deep");
    }
    let parsed = if is_message {
        parse_message(raw)?
    } else {
        parse_body_part(raw)?
    };
    if is_message && contradicts_itself(&parsed.headers) {
        return Err("it says twice who wrote it or what it is about, and not the same");
    }
    let mut headers = parsed.headers;
    let (mut ct, ct_params) = parse_mime_header_params_strict(
        find_header(&headers, "content-type").unwrap_or("text/plain"),
        true,
    )?;
    let (ct_params, _) = with_one_charset(ct_params);
    if ct.is_empty() {
        ct = "text/plain".to_string();
    }
    let (disposition, cd_params) = parse_mime_header_params_strict(
        find_header(&headers, "content-disposition").unwrap_or(""),
        false,
    )?;
    let (cte, _) = parse_mime_header_params_strict(
        find_header(&headers, "content-transfer-encoding").unwrap_or(""),
        false,
    )?;

    // The reader's program joins the pieces, so no piece can be checked for what the whole is.
    if ct == "message/partial" {
        return Err("it is one piece of a message that was split up, which cannot be checked");
    }

    if ct.starts_with("multipart/") {
        let boundary = get_param(&ct_params, "boundary").ok_or("multipart without a boundary")?;
        let (mut preamble, parts, epilogue) = split_multipart_body(parsed.body, boundary)?;
        let mut rebuilt = Vec::with_capacity(parts.len());
        // No mail program shows what is around the parts, and no check looks at it. So nothing leaves there.
        let mut changed = !says_nothing(&preamble) || !says_nothing(epilogue);
        if !says_nothing(&preamble) {
            preamble.clear();
        }
        for part in parts {
            let new = walk_mime(part, false, depth + 1, visit)?;
            changed |= new.is_some();
            rebuilt.push(new.unwrap_or_else(|| part.to_vec()));
        }
        return Ok(changed.then(|| {
            rebuild_multipart(&mut headers, &ct, &ct_params, boundary, &preamble, &rebuilt)
        }));
    }

    let decoded = decode_transfer_encoding(parsed.body, &cte)?;
    let names = declared_part_names(&ct_params, &cd_params);
    // A part that says it is a message, but whose name opens as something else, is a file.
    let opens_as_message = names
        .iter()
        .all(|n| file_name::engine_suits_name("email-cdr", "message/rfc822", n));
    if ct == "message/rfc822" && opens_as_message {
        let inner = walk_mime(&decoded, true, depth + 1, visit)?;
        let turned = has_turned_name(&ct_params, &cd_params);
        if inner.is_none() && !turned {
            return Ok(None);
        }
        if let Some(name) = names.first().filter(|_| turned) {
            let name = sanitize_filename_component(name);
            let content_type = format!("{ct}{}", name_param("name", &name));
            set_or_replace_header(&mut headers, "Content-Type", content_type);
            let disposition = format!("attachment{}", name_param("filename", &name));
            set_or_replace_header(&mut headers, "Content-Disposition", disposition);
        }
        set_or_replace_header(
            &mut headers,
            "Content-Transfer-Encoding",
            "8bit".to_string(),
        );
        return Ok(Some(serialize_message(&headers, &inner.unwrap_or(decoded))));
    }

    let is_html = matches!(
        ct.as_str(),
        "text/html" | "application/xhtml+xml" | "image/svg+xml"
    );
    let charset = get_param(&ct_params, "charset");
    let mut is_utf8_text = is_html;
    // It is delivered as it was read here, also if nothing else changes.
    let converted = is_html.then(|| page_in_utf8(&decoded, charset)).flatten();
    let bytes = if let Some(page) = &converted {
        page.clone()
    } else if is_html {
        transcode_mime_charset_to_utf8(decoded, charset)?.0
    } else if ct == "text/plain" {
        // Plain text cannot run, so an unknown charset is passed on as it is.
        match transcode_mime_charset_to_utf8(decoded.clone(), charset) {
            Ok((text, _)) => {
                is_utf8_text = true;
                text
            }
            Err(_) => decoded,
        }
    } else {
        decoded
    };
    let is_body_text = names.is_empty()
        && disposition != "attachment"
        && (is_html || (ct == "text/plain" && !is_disguised_binary(&bytes)));
    let name = match names.first() {
        Some(n) => n.clone(),
        None if ct == "text/html" => "body.html".to_string(),
        None if ct == "text/plain" => "body.txt".to_string(),
        None => format!("attachment.{}", infer_extension_for_mime(&ct)),
    };
    let leaf = MimeLeaf {
        name,
        content_type: ct.clone(),
        is_body_text,
        conflicting_names: names.len() > 1,
        bytes,
    };
    // A name that shows as another one is written again as it reads, also if nothing else changes.
    let turned =
        has_turned_name(&ct_params, &cd_params).then(|| (leaf.name.clone(), leaf.bytes.clone()));
    let mut new_body = visit(leaf).or(converted.map(LeafReplacement::from));
    if let Some((name, bytes)) = turned {
        let replacement = new_body.get_or_insert_with(|| LeafReplacement::from(bytes));
        if replacement.renamed.is_none() {
            replacement.renamed = Some((name, ct.clone()));
        }
    }
    let Some(new_body) = new_body else {
        return Ok(None);
    };
    if is_utf8_text {
        let updated = format_content_type_with_param(&ct, &ct_params, "charset", "utf-8");
        set_or_replace_header(&mut headers, "Content-Type", updated);
    }
    if let Some((name, media_type)) = &new_body.renamed {
        let name = sanitize_filename_component(name);
        let media_type = sanitize_header_value(media_type);
        // It is still the same text, so readers need to know how to read it.
        let mut kept = String::new();
        if media_type == ct {
            for (key, value) in &ct_params {
                let key = key.to_ascii_lowercase();
                let value = match key.as_str() {
                    "charset" if is_utf8_text => "utf-8",
                    "charset" | "format" | "delsp" => value,
                    _ => continue,
                };
                let value = sanitize_header_value(value).replace(['"', '\\'], "_");
                kept.push_str(&format!("; {key}=\"{value}\""));
            }
            if is_utf8_text && !kept.contains("; charset=") {
                kept.push_str("; charset=\"utf-8\"");
            }
        }
        set_or_replace_header(
            &mut headers,
            "Content-Type",
            format!("{media_type}{kept}{}", name_param("name", &name)),
        );
        set_or_replace_header(
            &mut headers,
            "Content-Disposition",
            format!("attachment{}", name_param("filename", &name)),
        );
        // RFC 2046 forbids base64 here, and some clients refuse to open it.
        if media_type == "message/rfc822" {
            set_or_replace_header(
                &mut headers,
                "Content-Transfer-Encoding",
                "8bit".to_string(),
            );
            return Ok(Some(serialize_message(&headers, &new_body.bytes)));
        }
    }
    set_or_replace_header(
        &mut headers,
        "Content-Transfer-Encoding",
        "base64".to_string(),
    );
    Ok(Some(serialize_message(
        &headers,
        &encode_base64_wrapped(&new_body.bytes),
    )))
}

/// Detect whether `bytes` looks like an RFC 5322 `.eml` email message.
///
/// Requires a valid ASCII/UTF-8 header block before `\r\n\r\n` or `\n\n` and at least
/// 2 standard RFC 5322 headers (`From:`, `To:`, `Subject:`, `Date:`, `MIME-Version:`)
/// within the first 4 KiB.
pub(crate) fn looks_like_eml(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let Some((hdr_end, _)) = find_header_body_split(bytes) else {
        return false;
    };
    if hdr_end == 0 || hdr_end > MAX_HEADER_BYTES {
        return false;
    }
    let header_bytes = &bytes[..hdr_end];
    if parse_headers(header_bytes, false).is_err() {
        return false;
    }

    let peek_end = hdr_end.min(DETECTION_PEEK_BYTES);
    let Ok(peek_str) = std::str::from_utf8(&bytes[..peek_end]) else {
        // Handle multi-byte UTF-8 boundary cleanly by validating full header_bytes above
        // and scanning lines that start within the first 4 KiB.
        return count_standard_headers_in_prefix(header_bytes, DETECTION_PEEK_BYTES) >= 2;
    };
    let mut found: BTreeSet<String> = BTreeSet::new();
    for raw_line in peek_str.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.starts_with(' ') || line.starts_with('\t') {
            continue;
        }
        if let Some((name, _)) = line.split_once(':') {
            let lower = name.to_ascii_lowercase();
            if STANDARD_DETECTION_HEADERS.contains(&lower.as_str()) {
                found.insert(lower);
                if found.len() >= 2 {
                    return true;
                }
            }
        }
    }
    false
}

fn count_standard_headers_in_prefix(header_bytes: &[u8], limit: usize) -> usize {
    let Ok(header_str) = std::str::from_utf8(header_bytes) else {
        return 0;
    };
    let mut found: BTreeSet<String> = BTreeSet::new();
    let mut offset = 0usize;
    for raw_line in header_str.split('\n') {
        if offset >= limit {
            break;
        }
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if !line.starts_with(' ') && !line.starts_with('\t') {
            if let Some((name, _)) = line.split_once(':') {
                let lower = name.to_ascii_lowercase();
                if STANDARD_DETECTION_HEADERS.contains(&lower.as_str()) {
                    found.insert(lower);
                }
            }
        }
        offset = offset.saturating_add(raw_line.len() + 1);
    }
    found.len()
}

fn find_header<'a>(headers: &'a [ParsedHeader], name_lower: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name_lower))
        .map(|h| h.value.as_str())
}

type ParsedMimeHeaderParams = (String, Vec<(String, String)>);

/// Strictly parse a MIME header value such as `multipart/mixed; boundary="abc"; name="foo.txt"`
/// into `(main_value_lower, Vec<(param_key_lower, param_value)>)`.
///
/// Fails closed on RFC 5322/2045 CFWS comments (`(...)`), unclosed quotes, whitespace inside
/// the main MIME token (e.g. `multipart / mixed`), or duplicate parameter keys.
fn parse_mime_header_params_strict(
    raw: &str,
    require_slash_token: bool,
) -> Result<ParsedMimeHeaderParams, &'static str> {
    let mut parts: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;

    for ch in raw.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if in_quotes {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            } else {
                current.push(ch);
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == '(' || ch == ')' {
            return Err("RFC 5322 comment (CFWS) not permitted in structural MIME header");
        } else if ch == ';' {
            parts.push(std::mem::take(&mut current));
        } else {
            current.push(ch);
        }
    }
    if in_quotes || escaped {
        return Err("unclosed quoted string in structural MIME header");
    }
    parts.push(current);

    let main = parts
        .first()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if !main.is_empty() {
        if main.chars().any(char::is_whitespace) {
            return Err("unexpected whitespace inside structural MIME type token");
        }
        if require_slash_token {
            let Some((maj, min)) = main.split_once('/') else {
                return Err("malformed Content-Type missing '/' subtype separator");
            };
            if !is_mime_token(maj) || !is_mime_token(min) {
                return Err("malformed Content-Type media type token");
            }
        }
    }

    let mut params = Vec::new();
    let mut seen_keys: BTreeSet<String> = BTreeSet::new();
    for seg in parts.iter().skip(1) {
        let seg_trimmed = seg.trim();
        if seg_trimmed.is_empty() {
            continue;
        }
        let Some((k, v)) = seg_trimmed.split_once('=') else {
            return Err("malformed MIME header parameter missing '='");
        };
        let key = k.trim().to_ascii_lowercase();
        if !is_mime_token(&key) {
            return Err("invalid MIME header parameter name");
        }
        if !seen_keys.insert(key.clone()) {
            return Err("duplicate MIME header parameter");
        }
        // Quotes may surround any part of a value: `a.b"at"` names the file `a.bat`.
        params.push((key, v.trim().to_string()));
    }
    Ok((main, params))
}

/// Whether a type or a parameter name uses only the characters that RFC 2045 allows. Others would
/// have been in quotes, which are gone by now, and would mean something else when written back.
fn is_mime_token(token: &str) -> bool {
    let is_allowed = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`{|}~".contains(&b);
    !token.is_empty() && token.bytes().all(is_allowed)
}

fn get_param<'a>(params: &'a [(String, String)], key_lower: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k == key_lower)
        .map(|(_, v)| v.as_str())
}

/// The parameters of a type with one name for the alphabet. Some programs read `charset*=` (RFC 2231) and
/// others only `charset=`, so with both, or only the first, two of them can read two texts. Returns whether
/// anything was changed.
fn with_one_charset(mut params: Vec<(String, String)>) -> (Vec<(String, String)>, bool) {
    let is_encoded = |key: &str| key.starts_with("charset*");
    if !params.iter().any(|(key, _)| is_encoded(key)) {
        return (params, false);
    }
    let name = param_name_candidates(&params, "charset").into_iter().next();
    params.retain(|(key, _)| key != "charset" && !is_encoded(key));
    params.extend(name.map(|name| ("charset".to_string(), name.trim().to_string())));
    (params, true)
}

fn decode_transfer_encoding(body: &[u8], encoding: &str) -> Result<Vec<u8>, &'static str> {
    match encoding.trim().to_ascii_lowercase().as_str() {
        "" | "7bit" | "8bit" | "binary" => Ok(body.to_vec()),
        "base64" => {
            let compact: Vec<u8> = body
                .iter()
                .copied()
                .filter(|b| !b.is_ascii_whitespace())
                .collect();
            if compact.is_empty() {
                return Ok(Vec::new());
            }
            base64::engine::general_purpose::STANDARD
                .decode(&compact)
                .map_err(|_| "invalid base64 MIME body encoding")
        }
        "quoted-printable" => Ok(decode_quoted_printable(body)),
        _ => Err("unsupported Content-Transfer-Encoding"),
    }
}

fn decode_quoted_printable(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0usize;
    while i < input.len() {
        if input[i] == b'=' {
            // At the end of a line, this joins it to the next one. Servers can add spaces after it.
            let after = &input[i + 1..];
            let spaces = after
                .iter()
                .take_while(|b| matches!(b, b' ' | b'\t'))
                .count();
            let line_end = match &after[spaces..] {
                [] => Some(0),
                [b'\r', b'\n', ..] => Some(2),
                [b'\n', ..] => Some(1),
                _ => None,
            };
            if let Some(line_end) = line_end {
                i += 1 + spaces + line_end;
                continue;
            }
            if i + 2 < input.len() {
                if let (Some(hi), Some(lo)) = (hex_val(input[i + 1]), hex_val(input[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn encode_base64_wrapped(bytes: &[u8]) -> Vec<u8> {
    let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
    let mut out = Vec::with_capacity(encoded.len() + (encoded.len() / 76) * 2 + 2);
    for (idx, chunk) in encoded.as_bytes().chunks(76).enumerate() {
        if idx > 0 {
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(chunk);
    }
    out
}

fn encode_quoted_printable(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + 32);
    let mut line_len = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
            out.extend_from_slice(b"\r\n");
            line_len = 0;
            i += 2;
            continue;
        }
        if b == b'\n' {
            out.extend_from_slice(b"\r\n");
            line_len = 0;
            i += 1;
            continue;
        }
        let needs_escape = b == b'='
            || !(0x20..=0x7E).contains(&b)
            || ((b == b' ' || b == b'\t')
                && (i + 1 == bytes.len() || bytes[i + 1] == b'\r' || bytes[i + 1] == b'\n'));
        if needs_escape {
            if line_len + 3 > 75 {
                out.extend_from_slice(b"=\r\n");
                line_len = 0;
            }
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push(b'=');
            out.push(HEX[(b >> 4) as usize]);
            out.push(HEX[(b & 0x0F) as usize]);
            line_len += 3;
        } else {
            if line_len + 1 > 75 {
                out.extend_from_slice(b"=\r\n");
                line_len = 0;
            }
            out.push(b);
            line_len += 1;
        }
        i += 1;
    }
    out
}

fn reencode_body_for_cte(bytes: &[u8], cte: &str) -> (Vec<u8>, Option<&'static str>) {
    match cte.trim().to_ascii_lowercase().as_str() {
        "base64" => (encode_base64_wrapped(bytes), None),
        "quoted-printable" => (encode_quoted_printable(bytes), None),
        "7bit" | "8bit" | "binary" | "" => (bytes.to_vec(), None),
        _ => (encode_base64_wrapped(bytes), Some("base64")),
    }
}

fn sanitize_header_value(val: &str) -> String {
    val.chars()
        .map(|c| {
            if c == '\r' || c == '\n' || c == '\0' {
                ' '
            } else {
                c
            }
        })
        .collect::<String>()
        .trim()
        .to_string()
}

fn set_or_replace_header(headers: &mut Vec<ParsedHeader>, name: &str, value: String) {
    let clean_val = sanitize_header_value(&value);
    let mut replaced = false;
    headers.retain_mut(|h| {
        if h.name.eq_ignore_ascii_case(name) {
            if !replaced {
                h.value = clean_val.clone();
                replaced = true;
                true
            } else {
                false
            }
        } else {
            true
        }
    });
    if !replaced {
        headers.push(ParsedHeader {
            name: name.to_string(),
            value: clean_val,
        });
    }
}

fn serialize_message(headers: &[ParsedHeader], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + headers.len() * 48 + 4);
    for h in headers {
        out.extend_from_slice(h.name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(sanitize_header_value(&h.value).as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

/// Split a `multipart/*` body cleanly by RFC 2046 `--{boundary}` / `--{boundary}--` markers
/// in a single O(1)-auxiliary-memory streaming pass (avoiding per-line span allocation DoS).
/// True when mail programs could disagree on whether `line`, which is not a valid boundary, separates
/// two parts. Some end a line at a lone carriage return, and some ignore whatever follows a boundary
/// after white space or a control character.
fn is_unclear_boundary(line: &[u8], delim: &[u8]) -> bool {
    line.split(|&b| b == b'\r').any(|line| {
        line.strip_prefix(delim).is_some_and(|rest| {
            let rest = rest.strip_prefix(b"--").unwrap_or(rest);
            rest.first()
                .is_none_or(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        })
    })
}

/// What programs write in front of the parts, for mail programs from before 1993.
const USUAL_PREAMBLES: [&str; 6] = [
    "this is a multi-part message in mime format.",
    "this is a multipart message in mime format.",
    "this is a mime-encapsulated message",
    "this is a cryptographically signed message in mime format.",
    "this is an openpgp/mime signed message (rfc 4880 and 3156)",
    "this message is in mime format.",
];

/// Whether the text around the parts of a mail is empty, or a sentence that says nothing about this mail.
fn says_nothing(around: &[u8]) -> bool {
    let words: Vec<String> = String::from_utf8_lossy(around)
        .split_ascii_whitespace()
        .map(str::to_ascii_lowercase)
        .collect();
    let text = words.join(" ");
    text.is_empty() || USUAL_PREAMBLES.contains(&text.as_str())
}

/// The text before the first part, the parts, and the text after the last one.
type Split<'a> = (Vec<u8>, Vec<&'a [u8]>, &'a [u8]);

fn split_multipart_body<'a>(body: &'a [u8], boundary: &str) -> Result<Split<'a>, &'static str> {
    if boundary.is_empty()
        || boundary.len() > 128
        || boundary.starts_with(' ')
        || boundary.ends_with(' ')
        || boundary
            .bytes()
            .any(|b| !(0x20..=0x7E).contains(&b) || b == b'"')
    {
        return Err("invalid or empty MIME multipart boundary");
    }

    let delim = format!("--{boundary}");
    let close_delim = format!("--{boundary}--");
    let delim_bytes = delim.as_bytes();
    let close_bytes = close_delim.as_bytes();

    let mut preamble = Vec::new();
    let mut parts: Vec<&'a [u8]> = Vec::new();
    let mut current_start: Option<usize> = None;
    let mut saw_close = false;
    let mut epilogue: &[u8] = &[];

    let mut pos = 0usize;
    while pos < body.len() {
        let line_start = pos;
        let rel_nl = body[pos..].iter().position(|&b| b == b'\n');
        let (nl_pos, next_start) = match rel_nl {
            Some(off) => (pos + off, pos + off + 1),
            None => (body.len(), body.len()),
        };
        let content_end = if nl_pos > line_start && body[nl_pos - 1] == b'\r' {
            nl_pos - 1
        } else {
            nl_pos
        };

        let line = &body[line_start..content_end];
        let line_trimmed = trim_trailing_lwsp(line);
        let is_boundary = line_trimmed == close_bytes || line_trimmed == delim_bytes;
        if !is_boundary && is_unclear_boundary(line, delim_bytes) {
            return Err("MIME boundary line is malformed");
        }
        // Mail programs that carry on after the closing boundary would show parts that were never
        // inspected.
        if saw_close && line_trimmed == delim_bytes {
            return Err("MIME parts continue after the closing boundary");
        }
        if line_trimmed == close_bytes && !saw_close {
            if let Some(pstart) = current_start {
                let pend = strip_single_trailing_crlf(body, pstart, line_start);
                parts.push(&body[pstart..pend]);
            }
            saw_close = true;
            epilogue = &body[next_start..];
        } else if line_trimmed == delim_bytes {
            if let Some(pstart) = current_start {
                if parts.len() >= MAX_MIME_PARTS {
                    return Err("MIME part count exceeds safety limit");
                }
                let pend = strip_single_trailing_crlf(body, pstart, line_start);
                parts.push(&body[pstart..pend]);
            } else if line_start > 0 {
                let pend = strip_single_trailing_crlf(body, 0, line_start);
                preamble.extend_from_slice(&body[..pend]);
            }
            current_start = Some(next_start);
        }

        pos = next_start;
    }

    if !saw_close {
        return Err("unterminated MIME multipart container (missing closing boundary)");
    }
    if parts.is_empty() {
        return Err("MIME multipart container contains no parts");
    }
    Ok((preamble, parts, epilogue))
}

fn bytes_contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Generate a fresh MIME boundary guaranteed not to collide with any byte sequence in
/// `preamble` or any rebuilt child part (preventing second-order MIME boundary injection).
fn generate_safe_boundary(
    old_boundary: &str,
    preamble: &[u8],
    rebuilt_parts: &[Vec<u8>],
) -> String {
    let mut counter = 0u64;
    loop {
        let mut hasher = Sha256::new();
        hasher.update(b"gantry-mime-boundary-v1:");
        hasher.update(old_boundary.as_bytes());
        hasher.update(counter.to_le_bytes());
        hasher.update((preamble.len() as u64).to_le_bytes());
        hasher.update(preamble);
        for part in rebuilt_parts {
            hasher.update((part.len() as u64).to_le_bytes());
            hasher.update(part);
        }
        let digest = hex::encode(hasher.finalize());
        let candidate = format!("=_gantry_{}", &digest[..32]);
        let needle = candidate.as_bytes();
        let collides = bytes_contains_subslice(preamble, needle)
            || rebuilt_parts
                .iter()
                .any(|p| bytes_contains_subslice(p, needle));
        if !collides {
            return candidate;
        }
        counter = counter.wrapping_add(1);
    }
}

/// Serialise a multipart entity from rebuilt parts.
///
/// Always uses a fresh non-colliding boundary, so sanitising cannot expose attacker-controlled
/// `--{boundary}` delimiters inside child parts.
fn rebuild_multipart(
    headers: &mut Vec<ParsedHeader>,
    content_type: &str,
    ct_params: &[(String, String)],
    boundary: &str,
    preamble: &[u8],
    parts: &[Vec<u8>],
) -> Vec<u8> {
    let safe_boundary = generate_safe_boundary(boundary, preamble, parts);
    let updated_ct =
        format_content_type_with_param(content_type, ct_params, "boundary", &safe_boundary);
    set_or_replace_header(headers, "Content-Type", updated_ct);

    let mut body_out = Vec::new();
    if !preamble.is_empty() {
        body_out.extend_from_slice(preamble);
        body_out.extend_from_slice(b"\r\n");
    }
    for part in parts {
        body_out.extend_from_slice(b"--");
        body_out.extend_from_slice(safe_boundary.as_bytes());
        body_out.extend_from_slice(b"\r\n");
        body_out.extend_from_slice(part);
        body_out.extend_from_slice(b"\r\n");
    }
    body_out.extend_from_slice(b"--");
    body_out.extend_from_slice(safe_boundary.as_bytes());
    body_out.extend_from_slice(b"--\r\n");
    serialize_message(headers, &body_out)
}

fn format_content_type_with_param(
    media_type: &str,
    existing_params: &[(String, String)],
    replace_key: &str,
    replace_val: &str,
) -> String {
    let mut out = media_type.to_string();
    let mut replaced = false;
    for (k, v) in existing_params {
        if k.eq_ignore_ascii_case(replace_key) {
            let safe_v = sanitize_header_value(replace_val).replace(['"', '\\'], "_");
            out.push_str(&format!("; {replace_key}=\"{safe_v}\""));
            replaced = true;
        } else {
            let safe_v = sanitize_header_value(v).replace(['"', '\\'], "_");
            out.push_str(&format!("; {k}=\"{safe_v}\""));
        }
    }
    if !replaced {
        let safe_v = sanitize_header_value(replace_val).replace(['"', '\\'], "_");
        out.push_str(&format!("; {replace_key}=\"{safe_v}\""));
    }
    out
}

/// A page of a mail in UTF-8, and whether that is not how it came.
fn page_of_mail(decoded: Vec<u8>, charset: Option<&str>) -> Result<(Vec<u8>, bool), &'static str> {
    match page_in_utf8(&decoded, charset) {
        Some(page) => Ok((page, true)),
        None => transcode_mime_charset_to_utf8(decoded, charset),
    }
}

/// Honor and normalize MIME `charset` parameters for HTML/SVG parts into canonical UTF-8,
/// failing closed on unsupported or ambiguous charsets (e.g. UTF-7, ISO-2022-*, Shift_JIS).
fn transcode_mime_charset_to_utf8(
    decoded: Vec<u8>,
    charset: Option<&str>,
) -> Result<(Vec<u8>, bool), &'static str> {
    let Some(raw_cs) = charset else {
        return Ok((decoded, false));
    };
    let cs = raw_cs.trim().to_ascii_lowercase();
    match cs.as_str() {
        "" | "utf-8" | "utf8" | "us-ascii" | "ascii" => Ok((decoded, false)),
        "iso-8859-1" | "latin1" | "windows-1252" | "cp1252" => {
            if std::str::from_utf8(&decoded).is_ok() {
                Ok((decoded, false))
            } else {
                let s: String = decoded.iter().map(|&b| cp1252_char(b)).collect();
                Ok((s.into_bytes(), true))
            }
        }
        "utf-16le" | "utf16le" => {
            let slice = decoded.strip_prefix(&[0xFF, 0xFE]).unwrap_or(&decoded);
            Ok((decode_utf16_strict(slice, true)?.into_bytes(), true))
        }
        "utf-16be" | "utf16be" => {
            let slice = decoded.strip_prefix(&[0xFE, 0xFF]).unwrap_or(&decoded);
            Ok((decode_utf16_strict(slice, false)?.into_bytes(), true))
        }
        "utf-16" | "utf16" => {
            if let Some(rest) = decoded.strip_prefix(&[0xFF, 0xFE]) {
                Ok((decode_utf16_strict(rest, true)?.into_bytes(), true))
            } else if let Some(rest) = decoded.strip_prefix(&[0xFE, 0xFF]) {
                Ok((decode_utf16_strict(rest, false)?.into_bytes(), true))
            } else {
                // Default BOM-less UTF-16 as little-endian if odd bytes are NUL, else big-endian
                let odd_nuls = decoded
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .filter(|c| c[1] == 0)
                    .count();
                let even_nuls = decoded
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .filter(|c| c[0] == 0)
                    .count();
                Ok((
                    decode_utf16_strict(&decoded, odd_nuls >= even_nuls)?.into_bytes(),
                    true,
                ))
            }
        }
        _ => Err("unsupported MIME charset parameter"),
    }
}

/// Detect executable email attachments by identified type, file extension, MIME Content-Type,
/// or executable magic bytes (PE, ELF, Mach-O, LNK, script shebang).
fn is_executable_attachment(
    file_type: &str,
    filename: &str,
    content_type: &str,
    bytes: &[u8],
) -> bool {
    if super::is_program(file_type) {
        return true;
    }

    let lower = filename.to_ascii_lowercase();
    const EXEC_EXTS: &[&str] = &[
        ".exe",
        ".dll",
        ".scr",
        ".com",
        ".bat",
        ".cmd",
        ".ps1",
        ".vbs",
        ".vbe",
        ".hta",
        ".msi",
        ".pif",
        ".lnk",
        ".url",
        ".website",
        ".scf",
        ".library-ms",
        ".search-ms",
        ".searchconnector-ms",
        ".settingcontent-ms",
        ".appref-ms",
        ".chm",
        ".iqy",
        ".slk",
        ".elf",
        ".so",
        ".dylib",
        ".js",
        ".jse",
        ".wsf",
        ".wsh",
        ".cpl",
        ".jar",
        ".apk",
        ".sh",
        ".chm",
        ".iso",
        ".img",
        ".vhd",
        ".reg",
        ".url",
        ".scf",
        ".xll",
        ".wll",
        ".msc",
        ".msp",
        ".mst",
        ".app",
        ".command",
        ".dmg",
        ".pkg",
    ];
    if EXEC_EXTS.iter().any(|ext| lower.ends_with(ext)) {
        return true;
    }

    if matches!(
        content_type,
        "application/x-msdownload"
            | "application/x-msdos-program"
            | "application/x-dosexec"
            | "application/x-executable"
            | "application/x-sharedlib"
            | "application/x-mach-binary"
            | "application/vnd.microsoft.portable-executable"
            | "application/x-sh"
            | "application/x-shellscript"
            | "application/x-csh"
            | "application/x-bat"
            | "application/javascript"
            | "text/javascript"
            | "application/x-javascript"
            | "application/hta"
            | "application/x-msi"
            | "application/java-archive"
            | "application/vnd.android.package-archive"
            | "application/x-ms-shortcut"
            | "application/x-iso9660-image"
    ) {
        return true;
    }

    // Magic-byte checks for PE (`MZ`), ELF (`\x7FELF`), Mach-O, Windows LNK, and Unix shebang (`#!`)
    if bytes.starts_with(b"MZ")
        || bytes.starts_with(b"\x7FELF")
        || bytes.starts_with(&[0xFE, 0xED, 0xFA, 0xCE])
        || bytes.starts_with(&[0xFE, 0xED, 0xFA, 0xCF])
        || bytes.starts_with(&[0xCE, 0xFA, 0xED, 0xFE])
        || bytes.starts_with(&[0xCF, 0xFA, 0xED, 0xFE])
        || bytes.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE])
        || bytes.starts_with(&[0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00])
        || bytes.starts_with(b"#!/")
        || bytes.starts_with(b"#! /")
    {
        return true;
    }

    false
}

/// Check whether an attachment is strictly a Gantry-generated plain-text CDR placeholder
/// so Pass-2 idempotency on previously placeholdered emails remains `Clean`.
fn is_gantry_placeholder_attachment(
    content_type: &str,
    safe_att_name: &str,
    ident_file_type: &str,
    decoded: &[u8],
) -> bool {
    if content_type != "text/plain"
        || !safe_att_name.to_ascii_lowercase().ends_with(".txt")
        || ident_file_type != "text/plain"
        || decoded.len() > 1024
        || decoded.contains(&0)
    {
        return false;
    }
    let Ok(text) = std::str::from_utf8(decoded) else {
        return false;
    };
    let lines: Vec<&str> = text.split("\r\n").collect();
    lines.len() == 5
        && lines[0] == "Gantry CDR Placeholder"
        && lines[1].starts_with("Original attachment: ")
        && lines[2] == "Outcome: disallowed"
        && lines[3].starts_with("Reason: ")
        && lines[4].is_empty()
}

/// Map an explicitly declared MIME `Content-Type` to a Gantry file type so attachments
/// disguised with benign filenames (e.g. `Content-Type: text/html; filename="note.txt"`)
/// are always routed through the matching CDR engine.
fn file_type_from_mime<'a>(content_type: &str, fallback: &'a str) -> &'a str {
    match content_type {
        "text/html" | "application/xhtml+xml" => "code/html",
        "image/svg+xml" => "image/svg",
        "message/rfc822" => "document/email",
        "text/csv" => "text/csv",
        "text/tab-separated-values" => "text/tab-separated-values",
        "application/rtf" | "text/rtf" => "document/rtf",
        "application/pdf" => "document/pdf",
        _ => fallback,
    }
}

fn trim_trailing_lwsp(mut s: &[u8]) -> &[u8] {
    while let Some(&last) = s.last() {
        if last == b' ' || last == b'\t' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn strip_single_trailing_crlf(buf: &[u8], start: usize, end: usize) -> usize {
    if end >= start + 2 && buf[end - 2] == b'\r' && buf[end - 1] == b'\n' {
        end - 2
    } else if end > start && buf[end - 1] == b'\n' {
        end - 1
    } else {
        end
    }
}

fn make_attachment_placeholder(original_name: &str, reason: &str) -> Vec<u8> {
    format!(
        "Gantry CDR Placeholder\r\nOriginal attachment: {original_name}\r\nOutcome: disallowed\r\nReason: {reason}\r\n"
    )
    .into_bytes()
}

fn infer_extension_for_mime(mime: &str) -> &'static str {
    match mime {
        "text/html" => "html",
        "image/svg+xml" => "svg",
        "application/pdf" => "pdf",
        "image/jpeg" => "jpg",
        "image/png" => "png",
        "image/gif" => "gif",
        "image/bmp" => "bmp",
        "image/webp" => "webp",
        "application/zip" => "zip",
        "text/csv" => "csv",
        "application/rtf" | "text/rtf" => "rtf",
        "message/rfc822" => "eml",
        "text/calendar" => "ics",
        "text/markdown" => "md",
        // Mail programs show these as text.
        "text/plain"
        | "text/enriched"
        | "text/rfc822-headers"
        | "message/delivery-status"
        | "message/disposition-notification"
        | "message/feedback-report" => "txt",
        // The usual name for one. Its content still has to be text.
        "application/pgp-signature" | "application/pgp-keys" => "asc",
        _ => "bin",
    }
}

/// How a mail client treats a part of an email.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MimePartKind {
    /// Message text or a delivery report, which is displayed.
    Text,
    /// A file the recipient can open.
    Attachment,
    /// A forwarded message. It is rebuilt as a whole; its own parts follow as `Enclosed`.
    Message,
    /// A part of the forwarded message before it.
    Enclosed,
}

/// One decoded part of an email. Multipart containers are walked, not returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MimePart {
    pub name: String,
    pub bytes: Vec<u8>,
    pub kind: MimePartKind,
    /// The same for parts that say the same in different ways, of which a program shows one.
    pub(crate) alternative: Option<usize>,
    charset: Option<String>,
    is_encoded: bool,
    is_signature: bool,
}

impl MimePart {
    /// Whether the part arrived in base64 or quoted-printable, so that its content cannot be read
    /// in the raw message.
    pub fn is_encoded(&self) -> bool {
        self.is_encoded
    }

    /// Whether the part is the signature of the one before it, and not a file.
    pub fn is_signature(&self) -> bool {
        self.is_signature
    }

    /// The part's content as text in its declared character set.
    ///
    /// Fails only when plain ASCII words would not be recognisable without decoding it. Other
    /// unsupported character sets keep ASCII readable, and lose just their accented characters.
    pub fn text(&self) -> Result<String, &'static str> {
        let charset = self.charset.as_deref();
        match transcode_mime_charset_to_utf8(self.bytes.clone(), charset) {
            Ok((text, _)) => Ok(String::from_utf8_lossy(&text).into_owned()),
            Err(err) => {
                let name = charset.unwrap_or_default().trim().to_ascii_lowercase();
                let hides_ascii = ["utf-7", "utf-16", "utf16", "utf-32", "utf32", "unicode"]
                    .iter()
                    .any(|prefix| name.starts_with(prefix));
                if hides_ascii {
                    Err(err)
                } else {
                    Ok(String::from_utf8_lossy(&self.bytes).into_owned())
                }
            }
        }
    }
}

/// Unnamed parts of these types are shown as message text or reports rather than as files.
const DISPLAYED_TYPES: &[&str] = &[
    "text/plain",
    "text/html",
    "text/enriched",
    "text/calendar",
    "text/x-amp-html",
    "text/rfc822-headers",
    "message/delivery-status",
    "message/disposition-notification",
    "message/feedback-report",
];
const MAX_MIME_WALK_PARTS: usize = 256;

/// Decode every part of an email, however deeply multiparts and forwarded messages nest.
///
/// Fails when any part cannot be decoded unambiguously, because a part that cannot be read can
/// be neither scanned nor rebuilt.
pub fn extract_mime_parts(raw: &[u8]) -> Result<Vec<MimePart>, &'static str> {
    let unpacked = tnef::as_mail(raw).transpose();
    let unpacked = unpacked.map_err(|_| "winmail.dat cannot be read")?;
    let raw = unpacked.as_deref().unwrap_or(raw);
    let mut walker = MimeWalker {
        enclosed: false,
        parts: Vec::new(),
    };
    walker.walk(raw, 0)?;
    Ok(walker.parts)
}

struct MimeWalker {
    enclosed: bool,
    parts: Vec<MimePart>,
}

impl MimeWalker {
    fn walk(&mut self, entity: &[u8], depth: u32) -> Result<(), &'static str> {
        if depth > MAX_MIME_WALK_DEPTH {
            return Err("MIME nesting exceeds the depth limit");
        }

        // RFC 2046 lets a body part omit its headers entirely by starting with a blank line.
        let headerless_body = entity
            .strip_prefix(b"\r\n")
            .or_else(|| entity.strip_prefix(b"\n"));
        let (headers, body) = match headerless_body {
            Some(body) => (Vec::new(), body),
            None if entity.is_empty() => (Vec::new(), entity),
            None => {
                // No blank line means the entity is all headers with an empty body.
                let (header_len, body_start) = find_header_body_split(entity)
                    .unwrap_or_else(|| (entity.trim_ascii_end().len(), entity.len()));
                // Raw 8-bit bytes are common in unstructured headers such as Subject.
                let header_text = String::from_utf8_lossy(&entity[..header_len]);
                (
                    parse_headers(header_text.as_bytes(), true)?,
                    &entity[body_start..],
                )
            }
        };

        let (content_type, ct_params) =
            match find_header(&headers, "content-type").filter(|v| !v.trim().is_empty()) {
                Some(raw_ct) => parse_mime_header_params_strict(raw_ct, true)?,
                None => ("text/plain".to_string(), Vec::new()),
            };
        let (ct_params, _) = with_one_charset(ct_params);

        if content_type.starts_with("multipart/") {
            let boundary = get_param(&ct_params, "boundary")
                .filter(|b| !b.is_empty())
                .ok_or("MIME multipart Content-Type missing boundary parameter")?;
            let (_preamble, parts, _) = split_multipart_body(body, boundary)?;
            let first = self.parts.len();
            let is_signed = content_type == "multipart/signed" && parts.len() == 2;
            for (number, part) in parts.into_iter().enumerate() {
                let start = self.parts.len();
                self.walk(part, depth + 1)?;
                if is_signed && number == 1 {
                    let is_one = kind_of_signature(&parse_body_part(part)?.headers)?.is_some();
                    let signature = &mut self.parts[start..];
                    signature
                        .iter_mut()
                        .for_each(|part| part.is_signature = is_one);
                }
            }
            if content_type == "multipart/alternative" {
                for part in &mut self.parts[first..] {
                    part.alternative.get_or_insert(first);
                }
            }
            return Ok(());
        }

        let encoding = match find_header(&headers, "content-transfer-encoding") {
            Some(raw_cte) => parse_mime_header_params_strict(raw_cte, false)?.0,
            None => String::new(),
        };
        let mut bytes = decode_transfer_encoding(body, &encoding)?;
        // The text and the attachments of a mail in one file, which is a mail for everybody here.
        if SIGNED_CONTENT_TYPES.contains(&content_type.as_str()) {
            if let Some(content) = signatures::content_of(&bytes) {
                let first = self.parts.len();
                self.walk(&content, depth + 1)?;
                // The mail has them in the Base64 of the signature.
                let parts = &mut self.parts[first..];
                parts.iter_mut().for_each(|part| part.is_encoded = true);
                return Ok(());
            }
        }
        let is_packed = tnef::is_tnef(&bytes);
        if let Some(mail) = tnef::as_mail(&bytes) {
            bytes = mail.map_err(|_| "winmail.dat cannot be read")?;
        }
        let (disposition, cd_params) = match find_header(&headers, "content-disposition") {
            Some(raw_cd) => parse_mime_header_params_strict(raw_cd, false)?,
            None => (String::new(), Vec::new()),
        };

        if self.parts.len() >= MAX_MIME_WALK_PARTS {
            return Err("MIME part count exceeds safety limit");
        }
        let given_name = declared_part_names(&ct_params, &cd_params)
            .iter()
            .find_map(|name| leaf_name(name));
        let is_message = is_packed || content_type == "message/rfc822";
        let kind = if self.enclosed {
            MimePartKind::Enclosed
        } else if is_message {
            MimePartKind::Message
        } else if given_name.is_none()
            && disposition != "attachment"
            && DISPLAYED_TYPES.contains(&content_type.as_str())
        {
            MimePartKind::Text
        } else {
            MimePartKind::Attachment
        };
        let mut name = given_name.unwrap_or_else(|| {
            format!(
                "part-{}.{}",
                self.parts.len() + 1,
                infer_extension_for_mime(&content_type)
            )
        });
        // The extension is what selects the email rebuilder for a message with few headers.
        if is_message && !name.to_ascii_lowercase().ends_with(".eml") {
            name.push_str(".eml");
        }

        let mut enclosed_parts = Vec::new();
        if is_message {
            let mut inner = MimeWalker {
                enclosed: true,
                parts: Vec::new(),
            };
            inner.walk(&bytes, depth + 1)?;
            enclosed_parts = inner.parts;
        }

        // A forwarded message inside another one is covered by the parts it contains.
        if !(is_message && self.enclosed) {
            self.parts.push(MimePart {
                name,
                kind,
                alternative: None,
                charset: get_param(&ct_params, "charset").map(str::to_string),
                is_encoded: matches!(encoding.as_str(), "base64" | "quoted-printable"),
                is_signature: false,
                bytes,
            });
        }
        self.parts.append(&mut enclosed_parts);
        if self.parts.len() > MAX_MIME_WALK_PARTS {
            return Err("MIME part count exceeds safety limit");
        }
        Ok(())
    }
}

/// The last part of a declared name, without control characters.
fn leaf_name(name: &str) -> Option<String> {
    let leaf: String = name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(255)
        .collect();
    (!leaf.is_empty()).then_some(leaf)
}

struct MimeContext<'a> {
    policy: &'a CdrPolicy,
    nested_archives: &'a mut usize,
    started: Instant,
    total_parts: usize,
    has_unsupported: bool,
    collector: &'a mut ReportCollector,
    archive_members: &'a mut Vec<ArchiveMemberReport>,
}

/// Recursively sanitize a MIME entity (either top-level email or nested multipart body part).
/// Returns `Ok((rebuilt_bytes, entity_modified))` or `Err(())` if disallowed/malformed.
fn process_mime_entity(
    raw_entity: &[u8],
    location_prefix: &str,
    is_top_level: bool,
    depth: u32,
    ctx: &mut MimeContext<'_>,
) -> Result<(Vec<u8>, bool), ()> {
    if is_timed_out(ctx.started, ctx.policy) {
        ctx.collector.record_issue(
            9005,
            "SYS-TIMEOUT",
            "sys.limits",
            location_prefix,
            format!(
                "Email CDR exceeded {}s timeout",
                ctx.policy.sys.timeout_secs
            ),
            "high",
            ProcessingResultCode::TimeoutExceeded,
        );
        return Err(());
    }

    if depth > ctx.policy.archive.max_depth {
        ctx.collector.record_issue(
            6004,
            "EML-MALFORMED",
            "email.structure",
            location_prefix,
            format!(
                "MIME nesting depth ({depth}) exceeded maximum ({})",
                ctx.policy.archive.max_depth
            ),
            "high",
            ProcessingResultCode::ExceededArchiveDepth,
        );
        return Err(());
    }

    let parsed = match if is_top_level {
        parse_message(raw_entity)
    } else {
        parse_body_part(raw_entity)
    } {
        Ok(m) => m,
        Err(err) => {
            ctx.collector.record_issue(
                6004,
                "EML-MALFORMED",
                "email.structure",
                location_prefix,
                format!("Malformed RFC 5322 / MIME entity: {err}"),
                "high",
                ProcessingResultCode::Rejected,
            );
            return Err(());
        }
    };

    ctx.collector.object_count = ctx.collector.object_count.saturating_add(1);

    let mut entity_modified = false;
    let mut kept_headers: Vec<ParsedHeader> = Vec::with_capacity(parsed.headers.len());

    // Scrub sensitive / tracking headers on the top-level message (and nested message/rfc822).
    for hdr in &parsed.headers {
        let lower = hdr.name.to_ascii_lowercase();
        if is_top_level && STRIPPED_HEADERS.contains(&lower.as_str()) {
            ctx.collector.modified = true;
            entity_modified = true;
            ctx.collector.sanitisation_items.push(make_item(
                6001,
                "EML-HEADER",
                "email.headers",
                format!("{location_prefix}/header/{}", hdr.name),
                format!("Stripped sensitive/tracking email header '{}'", hdr.name),
                "low",
                "sanitised",
                1,
            ));
            continue;
        }
        kept_headers.push(hdr.clone());
    }
    // Some mail programs pass over blank lines at the start of a message. Without any header, they
    // would take the first lines of the text for headers, which was checked as text.
    if is_top_level && kept_headers.is_empty() {
        entity_modified = true;
        kept_headers.push(ParsedHeader {
            name: "MIME-Version".to_string(),
            value: "1.0".to_string(),
        });
    }

    let ct_raw = find_header(&kept_headers, "content-type").unwrap_or("text/plain");
    let (content_type, ct_params) = match parse_mime_header_params_strict(ct_raw, true) {
        Ok(v) => v,
        Err(err) => {
            ctx.collector.record_issue(
                6004,
                "EML-MALFORMED",
                "email.structure",
                location_prefix,
                format!("Malformed Content-Type header: {err}"),
                "high",
                ProcessingResultCode::Rejected,
            );
            return Err(());
        }
    };
    let content_type = if content_type.is_empty() {
        "text/plain".to_string()
    } else {
        content_type
    };
    if ct_params
        .iter()
        .any(|(key, _)| key.starts_with("boundary*"))
    {
        ctx.collector.record_issue(
            6004,
            "EML-MALFORMED",
            "email.structure",
            location_prefix,
            "The boundary of the parts is encoded, so that programs can disagree on where they are",
            "high",
            ProcessingResultCode::Rejected,
        );
        return Err(());
    }
    let (ct_params, is_relabelled) = with_one_charset(ct_params);
    if is_relabelled {
        let charset = get_param(&ct_params, "charset")
            .unwrap_or_default()
            .to_string();
        let value = format_content_type_with_param(&content_type, &ct_params, "charset", &charset);
        set_or_replace_header(&mut kept_headers, "Content-Type", value);
        ctx.collector.record_remedy(
            6037,
            "EML-ENCODING",
            "email.structure",
            location_prefix,
            "The alphabet of a part is named in one way, so that every program reads the same",
            "low",
        );
        entity_modified = true;
    }

    let cd_raw = find_header(&kept_headers, "content-disposition").unwrap_or("");
    let (disposition, cd_params) = if cd_raw.is_empty() {
        (String::new(), Vec::new())
    } else {
        match parse_mime_header_params_strict(cd_raw, false) {
            Ok(v) => v,
            Err(err) => {
                ctx.collector.record_issue(
                    6004,
                    "EML-MALFORMED",
                    "email.structure",
                    location_prefix,
                    format!("Malformed Content-Disposition header: {err}"),
                    "high",
                    ProcessingResultCode::Rejected,
                );
                return Err(());
            }
        }
    };
    let cte_raw = find_header(&kept_headers, "content-transfer-encoding").unwrap_or("");
    let cte = if cte_raw.is_empty() {
        String::new()
    } else {
        match parse_mime_header_params_strict(cte_raw, false) {
            Ok((tok, _)) => tok,
            Err(err) => {
                ctx.collector.record_issue(
                    6004,
                    "EML-MALFORMED",
                    "email.structure",
                    location_prefix,
                    format!("Malformed Content-Transfer-Encoding header: {err}"),
                    "high",
                    ProcessingResultCode::Rejected,
                );
                return Err(());
            }
        }
    };

    // 1. Multipart container
    if content_type.starts_with("multipart/") {
        let Some(boundary) = get_param(&ct_params, "boundary").filter(|b| !b.is_empty()) else {
            ctx.collector.record_issue(
                6004,
                "EML-MALFORMED",
                "email.structure",
                location_prefix,
                "MIME multipart Content-Type missing boundary parameter",
                "high",
                ProcessingResultCode::Rejected,
            );
            return Err(());
        };

        if depth.saturating_add(1) > ctx.policy.archive.max_depth {
            ctx.collector.record_issue(
                6004,
                "EML-MALFORMED",
                "email.structure",
                location_prefix,
                format!(
                    "Nested MIME multipart depth ({}) exceeds policy max_depth ({})",
                    depth + 1,
                    ctx.policy.archive.max_depth
                ),
                "high",
                ProcessingResultCode::ExceededArchiveDepth,
            );
            return Err(());
        }

        let (mut preamble, parts, epilogue) = match split_multipart_body(parsed.body, boundary) {
            Ok(split) => split,
            Err(err) => {
                ctx.collector.record_issue(
                    6004,
                    "EML-MALFORMED",
                    "email.structure",
                    location_prefix,
                    format!("Malformed MIME multipart body: {err}"),
                    "high",
                    ProcessingResultCode::Rejected,
                );
                return Err(());
            }
        };

        if parts.len() > MAX_MIME_PARTS
            || ctx.total_parts.saturating_add(parts.len()) > MAX_MIME_PARTS
        {
            ctx.collector.record_issue(
                6004,
                "EML-MALFORMED",
                "email.structure",
                location_prefix,
                format!(
                    "MIME part count ({}) exceeds safety limit ({MAX_MIME_PARTS})",
                    ctx.total_parts.saturating_add(parts.len())
                ),
                "high",
                ProcessingResultCode::ExceededArchiveFileNumber,
            );
            return Err(());
        }
        ctx.total_parts = ctx.total_parts.saturating_add(parts.len());

        let mut rebuilt_parts: Vec<Vec<u8>> = Vec::with_capacity(parts.len());
        let mut any_part_modified = false;

        for (idx, part_bytes) in parts.iter().enumerate() {
            let part_loc = format!("{location_prefix}/part[{}]", idx + 1);
            let (child_bytes, child_mod) =
                process_mime_entity(part_bytes, &part_loc, false, depth + 1, ctx)?;
            if child_mod {
                any_part_modified = true;
            }
            rebuilt_parts.push(child_bytes);
        }

        // Mail programs do not show what is around the parts, but a terminal does. What follows the last one
        // goes when the mail is written again.
        let after = parts.last().map_or(0, |last| {
            last.as_ptr() as usize + last.len() - parsed.body.as_ptr() as usize
        });
        let before = without_unseen(&preamble, None);
        let after = without_unseen(&parsed.body[after..], None).filter(|_| !parts.is_empty());
        let mut counts = (0, 0, 0);
        for found in [&before, &after].into_iter().flatten() {
            counts.0 += found.counts.0;
            counts.1 += found.counts.1;
            counts.2 += found.counts.2;
            entity_modified = true;
        }
        record_unseen(ctx.collector, location_prefix, counts);
        if let Some(before) = before {
            preamble = before.body;
        }
        if !says_nothing(&preamble) || !says_nothing(epilogue) {
            ctx.collector.record_remedy(
                6004,
                "EML-AROUND",
                "email.structure",
                location_prefix,
                "Removed text around the parts, which no mail program shows",
                "low",
            );
            entity_modified = true;
            if !says_nothing(&preamble) {
                preamble.clear();
            }
        }

        if !entity_modified && !any_part_modified {
            return Ok((raw_entity.to_vec(), false));
        }

        return Ok((
            rebuild_multipart(
                &mut kept_headers,
                &content_type,
                &ct_params,
                boundary,
                &preamble,
                &rebuilt_parts,
            ),
            true,
        ));
    }

    // Determine whether this leaf entity is an inline HTML/SVG body or an attachment/binary part.
    let explicit_attachment = disposition == "attachment";
    let is_html_or_svg = content_type == "text/html"
        || content_type == "application/xhtml+xml"
        || content_type == "image/svg+xml";
    let is_plain_text = content_type == "text/plain";

    // 2. Inline HTML or SVG body part
    if is_html_or_svg && !explicit_attachment {
        let decoded_raw = match decode_transfer_encoding(parsed.body, &cte) {
            Ok(d) => d,
            Err(err) => {
                ctx.collector.record_issue(
                    6004,
                    "EML-MALFORMED",
                    "email.structure",
                    location_prefix,
                    format!("Failed to decode HTML/SVG MIME body: {err}"),
                    "high",
                    ProcessingResultCode::Rejected,
                );
                return Err(());
            }
        };

        let declared_charset = get_param(&ct_params, "charset");
        let (decoded, charset_transcoded) = match page_of_mail(decoded_raw, declared_charset) {
            Ok(v) => v,
            Err(err) => {
                ctx.collector.record_issue(
                    6004,
                    "EML-MALFORMED",
                    "email.structure",
                    location_prefix,
                    format!("Rejected HTML/SVG MIME body charset: {err}"),
                    "high",
                    ProcessingResultCode::Rejected,
                );
                return Err(());
            }
        };
        if charset_transcoded {
            let updated_ct =
                format_content_type_with_param(&content_type, &ct_params, "charset", "utf-8");
            set_or_replace_header(&mut kept_headers, "Content-Type", updated_ct);
            ctx.collector.record_remedy(
                6002,
                "EML-HTML",
                "email.html_body",
                location_prefix,
                "Transcoded non-UTF-8 MIME HTML/SVG body charset to canonical UTF-8",
                "low",
            );
            entity_modified = true;
        }

        let is_svg = content_type == "image/svg+xml";
        let part_ft = if is_svg { "image/svg" } else { "code/html" };
        let part_name = if is_svg { "body.svg" } else { "body.html" };
        let part_sha = sha256_hex(&decoded);

        let (html_rep, html_out) = super::html_svg::protect_html_svg(
            &decoded,
            part_ft,
            part_name,
            part_name,
            &part_sha,
            is_svg,
            "mime content-type",
            ctx.policy,
            ctx.started,
        );
        for item in &html_rep.allowed_items {
            let mut item = item.clone();
            item.location = format!("{location_prefix}::{}", item.location);
            ctx.collector.push_allowed_item(item);
        }

        match html_rep.outcome {
            CdrOutcome::Disallowed => {
                ctx.collector.record_issue(
                    6002,
                    "EML-HTML",
                    "email.html_body",
                    location_prefix,
                    format!("Email {content_type} body disallowed by HTML/SVG CDR policy"),
                    "high",
                    ProcessingResultCode::BlockedByCdr,
                );
                for mut item in html_rep.issue_items {
                    item.location = format!("{location_prefix}::{}", item.location);
                    ctx.collector.issue_items.push(item);
                }
                return Err(());
            }
            CdrOutcome::Sanitised => {
                ctx.collector.modified = true;
                let item_cnt = html_rep.sanitisation_items.len().max(1) as u32;
                ctx.collector.sanitisation_items.push(make_item(
                    6002,
                    "EML-HTML",
                    "email.html_body",
                    location_prefix,
                    format!(
                        "Sanitized active content in email {content_type} body ({item_cnt} finding(s))"
                    ),
                    "low",
                    "sanitised",
                    item_cnt,
                ));
                for mut item in html_rep.sanitisation_items {
                    item.location = format!("{location_prefix}::{}", item.location);
                    ctx.collector.sanitisation_items.push(item);
                }
                let sanitized_body = html_out.unwrap_or(decoded);
                let (reencoded, new_cte) = reencode_body_for_cte(&sanitized_body, &cte);
                if let Some(cte_name) = new_cte {
                    set_or_replace_header(
                        &mut kept_headers,
                        "Content-Transfer-Encoding",
                        cte_name.to_string(),
                    );
                }
                return Ok((serialize_message(&kept_headers, &reencoded), true));
            }
            CdrOutcome::Clean | CdrOutcome::Unsupported => {
                if charset_transcoded {
                    let body_bytes = html_out.unwrap_or(decoded);
                    let (reencoded, new_cte) = reencode_body_for_cte(&body_bytes, &cte);
                    if let Some(cte_name) = new_cte {
                        set_or_replace_header(
                            &mut kept_headers,
                            "Content-Transfer-Encoding",
                            cte_name.to_string(),
                        );
                    }
                    return Ok((serialize_message(&kept_headers, &reencoded), true));
                }
                if entity_modified {
                    return Ok((serialize_message(&kept_headers, parsed.body), true));
                }
                return Ok((raw_entity.to_vec(), false));
            }
        }
    }

    // 3. Inline plain text body. It stays as it is, unless a terminal would act on it.
    let mut part_names = declared_part_names(&ct_params, &cd_params);
    let is_body_text = is_plain_text
        && !explicit_attachment
        && part_names.is_empty()
        && decode_transfer_encoding(parsed.body, &cte).is_ok_and(|d| !is_disguised_binary(&d));
    if is_body_text {
        let decoded = decode_transfer_encoding(parsed.body, &cte).unwrap_or_default();
        let charset = get_param(&ct_params, "charset");
        if let Some(Cleaned {
            body,
            counts,
            is_utf8,
        }) = without_unseen(&decoded, charset)
        {
            record_unseen(ctx.collector, location_prefix, counts);
            if is_utf8 {
                ctx.collector.record_remedy(
                    6037,
                    "EML-ENCODING",
                    "email.structure",
                    location_prefix,
                    "Text of the mail written as UTF-8, so that every program reads the same",
                    "low",
                );
                let value =
                    format_content_type_with_param(&content_type, &ct_params, "charset", "utf-8");
                set_or_replace_header(&mut kept_headers, "Content-Type", value);
            }
            let (encoded, new_cte) = reencode_body_for_cte(&body, &cte);
            if let Some(name) = new_cte {
                let name = name.to_string();
                set_or_replace_header(&mut kept_headers, "Content-Transfer-Encoding", name);
            }
            return Ok((serialize_message(&kept_headers, &encoded), true));
        }
        if entity_modified {
            return Ok((serialize_message(&kept_headers, parsed.body), true));
        }
        return Ok((raw_entity.to_vec(), false));
    }

    // 4. Attachment or non-plain-text binary/document/nested-email part
    if part_names.is_empty() {
        part_names.push(format!(
            "attachment.{}",
            infer_extension_for_mime(&content_type)
        ));
    }
    // A forwarded message is often named after its subject, as in `Fwd: plan.xlsx`, and would then
    // open as something it is not.
    let named_after_subject = content_type == "message/rfc822"
        && !file_name::runs_code(&part_names[0])
        && !file_name::engine_suits_name("email-cdr", "message/rfc822", &part_names[0]);
    if named_after_subject {
        part_names[0].push_str(".eml");
    }
    let safe_att_name = sanitize_filename_component(&part_names[0]);
    if named_after_subject {
        ctx.collector.record_remedy(
            6003,
            "EML-ATTACH",
            "email.attachments",
            format!("{location_prefix}/{safe_att_name}"),
            format!("Attached message renamed to '{safe_att_name}' so that it opens as a message"),
            "low",
        );
        set_or_replace_header(
            &mut kept_headers,
            "Content-Type",
            format!("{content_type}{}", name_param("name", &safe_att_name)),
        );
        set_or_replace_header(
            &mut kept_headers,
            "Content-Disposition",
            format!("attachment{}", name_param("filename", &safe_att_name)),
        );
        entity_modified = true;
    }
    // Clients disagree on which of several names wins, so keep only the one inspected here.
    let is_turned = has_turned_name(&ct_params, &cd_params);
    if part_names.len() > 1 || is_turned {
        let why = if is_turned {
            format!("Attachment name shows as another one; renamed to '{safe_att_name}'")
        } else {
            format!("Attachment declared conflicting filenames; kept only '{safe_att_name}'")
        };
        ctx.collector.record_remedy(
            6003,
            "EML-ATTACH",
            "email.attachments",
            format!("{location_prefix}/{safe_att_name}"),
            why,
            "high",
        );
        set_or_replace_header(
            &mut kept_headers,
            "Content-Type",
            format!("{content_type}{}", name_param("name", &safe_att_name)),
        );
        let kind = if disposition.is_empty() {
            "attachment"
        } else {
            disposition.as_str()
        };
        set_or_replace_header(
            &mut kept_headers,
            "Content-Disposition",
            format!("{kind}{}", name_param("filename", &safe_att_name)),
        );
        entity_modified = true;
    }

    let decoded_raw = match decode_transfer_encoding(parsed.body, &cte) {
        Ok(d) => d,
        Err(err) => {
            ctx.collector.record_issue(
                6004,
                "EML-MALFORMED",
                "email.structure",
                format!("{location_prefix}/{safe_att_name}"),
                format!("Failed to decode attachment '{safe_att_name}': {err}"),
                "high",
                ProcessingResultCode::Rejected,
            );
            return Err(());
        }
    };

    if decoded_raw.len() as u64 > ctx.policy.sys.max_stream_bytes {
        ctx.collector.record_issue(
            6004,
            "EML-MALFORMED",
            "email.structure",
            format!("{location_prefix}/{safe_att_name}"),
            format!(
                "Decoded attachment '{}' ({} bytes) exceeds stream limit ({})",
                safe_att_name,
                decoded_raw.len(),
                ctx.policy.sys.max_stream_bytes
            ),
            "high",
            ProcessingResultCode::StructuralLimitExceeded,
        );
        return Err(());
    }

    // Honor MIME charset parameter on HTML/SVG attachments before recursive CDR
    let (decoded, att_charset_transcoded) = if is_html_or_svg {
        match page_of_mail(decoded_raw, get_param(&ct_params, "charset")) {
            Ok(v) => v,
            Err(err) => {
                ctx.collector.record_issue(
                    6004,
                    "EML-MALFORMED",
                    "email.structure",
                    format!("{location_prefix}/{safe_att_name}"),
                    format!("Rejected attachment '{safe_att_name}' charset: {err}"),
                    "high",
                    ProcessingResultCode::Rejected,
                );
                return Err(());
            }
        }
    } else {
        (decoded_raw, false)
    };

    let was_packed = tnef::is_tnef(&decoded);
    let ident = identify_bytes_with_name(&decoded, Some(&safe_att_name));

    // Preserve Gantry-generated plain-text CDR placeholders cleanly for Pass-2 idempotency
    if is_gantry_placeholder_attachment(&content_type, &safe_att_name, &ident.file_type, &decoded) {
        ctx.archive_members.push(ArchiveMemberReport {
            path: safe_att_name,
            file_type: ident.file_type,
            engine: "email-placeholder".to_string(),
            outcome: CdrOutcome::Clean,
            sanitised_count: 0,
            issue_count: 0,
            original_size: decoded.len(),
            sanitized_size: decoded.len(),
        });
        if entity_modified {
            return Ok((serialize_message(&kept_headers, parsed.body), true));
        }
        return Ok((raw_entity.to_vec(), false));
    }

    // Enforce `policy.archive.strip_executables` on email attachments (magic bytes, MIME, extension, type)
    if part_names.iter().any(|name| {
        is_executable_attachment(
            &ident.file_type,
            &sanitize_filename_component(name),
            &content_type,
            &decoded,
        )
    }) {
        let strip_exec = ctx.collector.apply(
            ctx.policy.archive.strip_executables,
            5003,
            "ARCH-EXEC",
            "archive.strip_executables",
            format!("{location_prefix}/{safe_att_name}"),
            format!("Executable email attachment '{safe_att_name}' detected ({content_type})"),
            "high",
        );
        if ctx.collector.disallowed {
            ctx.archive_members.push(ArchiveMemberReport {
                path: safe_att_name,
                file_type: ident.file_type,
                engine: "email-cdr".to_string(),
                outcome: CdrOutcome::Disallowed,
                sanitised_count: 0,
                issue_count: 1,
                original_size: decoded.len(),
                sanitized_size: 0,
            });
            return Err(());
        }
        if strip_exec {
            let ph_name = format!("{safe_att_name}.txt");
            let ph_body = make_attachment_placeholder(
                &safe_att_name,
                "Executable attachment stripped by CDR policy",
            );
            ctx.archive_members.push(ArchiveMemberReport {
                path: safe_att_name.clone(),
                file_type: ident.file_type,
                engine: "email-cdr".to_string(),
                outcome: CdrOutcome::Sanitised,
                sanitised_count: 1,
                issue_count: 0,
                original_size: decoded.len(),
                sanitized_size: 0,
            });
            set_or_replace_header(
                &mut kept_headers,
                "Content-Type",
                format!(
                    "text/plain; charset=\"utf-8\"{}",
                    name_param("name", &ph_name)
                ),
            );
            set_or_replace_header(
                &mut kept_headers,
                "Content-Disposition",
                format!("attachment{}", name_param("filename", &ph_name)),
            );
            set_or_replace_header(
                &mut kept_headers,
                "Content-Transfer-Encoding",
                "8bit".to_string(),
            );
            return Ok((serialize_message(&kept_headers, &ph_body), true));
        }
    }

    // Honor declared MIME Content-Type (e.g. text/html, image/svg+xml, message/rfc822) even if filename is .txt
    let effective_file_type = file_type_from_mime(&content_type, &ident.file_type);
    let (child_report, child_bytes_opt) = protect_bytes_with_depth(
        &decoded,
        effective_file_type,
        &safe_att_name,
        ctx.policy,
        depth + 1,
        ctx.nested_archives,
        ctx.started,
    );

    ctx.archive_members.push(ArchiveMemberReport {
        path: safe_att_name.clone(),
        file_type: effective_file_type.to_string(),
        engine: child_report.engine.clone(),
        outcome: child_report.outcome,
        sanitised_count: child_report.sanitisation_items.len(),
        issue_count: child_report.issue_items.len(),
        original_size: child_report.original_size,
        sanitized_size: child_report.sanitized_size,
    });

    match child_report.outcome {
        CdrOutcome::Sanitised => {
            ctx.collector.modified = true;
            ctx.collector.sanitisation_items.push(make_item(
                6003,
                "EML-ATTACH",
                "email.attachments",
                format!("{location_prefix}/{safe_att_name}"),
                format!(
                    "Recursively disarmed email attachment '{}' via {}",
                    safe_att_name, child_report.engine
                ),
                "low",
                "sanitised",
                1,
            ));
            for mut item in child_report.sanitisation_items {
                item.location = format!("{safe_att_name}::{}", item.location);
                ctx.collector.sanitisation_items.push(item);
            }
            for mut item in child_report.remedy_items {
                item.location = format!("{safe_att_name}::{}", item.location);
                ctx.collector.remedy_items.push(item);
            }

            let final_att_bytes = child_bytes_opt.unwrap_or(decoded);
            let final_att_name = sanitize_filename_component(&child_report.sanitized_filename);
            let final_mime = if !child_report.mime.is_empty() {
                child_report.mime
            } else {
                content_type
            };
            let disp_kind = if disposition.is_empty() {
                "attachment"
            } else {
                disposition.as_str()
            };

            // RFC 2046 forbids base64 on message/rfc822, and some clients refuse to open it.
            if final_mime == "message/rfc822" {
                if was_packed {
                    set_or_replace_header(
                        &mut kept_headers,
                        "Content-Type",
                        format!("message/rfc822{}", name_param("name", &final_att_name)),
                    );
                    set_or_replace_header(
                        &mut kept_headers,
                        "Content-Disposition",
                        format!("attachment{}", name_param("filename", &final_att_name)),
                    );
                }
                set_or_replace_header(
                    &mut kept_headers,
                    "Content-Transfer-Encoding",
                    "8bit".to_string(),
                );
                return Ok((serialize_message(&kept_headers, &final_att_bytes), true));
            }
            // An invitation is only recognised with its `method` parameter and as an inline part.
            if final_mime == "text/calendar" && !explicit_attachment {
                let method = get_param(&ct_params, "method")
                    .map(|m| format!("; method={}", token(m)))
                    .unwrap_or_default();
                set_or_replace_header(
                    &mut kept_headers,
                    "Content-Type",
                    format!("text/calendar; charset=\"utf-8\"{method}"),
                );
                set_or_replace_header(
                    &mut kept_headers,
                    "Content-Transfer-Encoding",
                    "base64".to_string(),
                );
                let encoded = encode_base64_wrapped(&final_att_bytes);
                return Ok((serialize_message(&kept_headers, &encoded), true));
            }

            let ct_val = if is_html_or_svg {
                format!(
                    "{final_mime}; charset=\"utf-8\"{}",
                    name_param("name", &final_att_name)
                )
            } else {
                format!("{final_mime}{}", name_param("name", &final_att_name))
            };
            set_or_replace_header(&mut kept_headers, "Content-Type", ct_val);
            set_or_replace_header(
                &mut kept_headers,
                "Content-Disposition",
                format!("{disp_kind}{}", name_param("filename", &final_att_name)),
            );
            set_or_replace_header(
                &mut kept_headers,
                "Content-Transfer-Encoding",
                "base64".to_string(),
            );
            let encoded = encode_base64_wrapped(&final_att_bytes);
            Ok((serialize_message(&kept_headers, &encoded), true))
        }
        CdrOutcome::Disallowed => {
            let allow_placeholder = ctx.policy.archive.write_placeholders
                && ctx.policy.archive.on_disallowed_member != PolicyAction::Disallow;
            if allow_placeholder {
                ctx.collector.modified = true;
                let reason = if !child_report.result_label.is_empty() {
                    format!("Attachment disallowed ({})", child_report.result_label)
                } else {
                    "Attachment disallowed by CDR policy".to_string()
                };
                let ph_name = format!("{safe_att_name}.txt");
                ctx.collector.sanitisation_items.push(make_item(
                    6003,
                    "EML-ATTACH",
                    "email.attachments",
                    format!("{location_prefix}/{safe_att_name}"),
                    format!(
                        "Replaced disallowed email attachment '{safe_att_name}' with placeholder '{ph_name}'"
                    ),
                    "high",
                    "sanitised",
                    1,
                ));
                let ph_body = make_attachment_placeholder(&safe_att_name, &reason);
                set_or_replace_header(
                    &mut kept_headers,
                    "Content-Type",
                    format!(
                        "text/plain; charset=\"utf-8\"{}",
                        name_param("name", &ph_name)
                    ),
                );
                set_or_replace_header(
                    &mut kept_headers,
                    "Content-Disposition",
                    format!("attachment{}", name_param("filename", &ph_name)),
                );
                set_or_replace_header(
                    &mut kept_headers,
                    "Content-Transfer-Encoding",
                    "8bit".to_string(),
                );
                Ok((serialize_message(&kept_headers, &ph_body), true))
            } else {
                ctx.collector.record_issue(
                    6003,
                    "EML-ATTACH",
                    "email.attachments",
                    format!("{location_prefix}/{safe_att_name}"),
                    format!(
                        "Email blocked because attachment '{safe_att_name}' was disallowed by policy"
                    ),
                    "high",
                    ProcessingResultCode::BlockedByCdr,
                );
                for mut item in child_report.issue_items {
                    item.location = format!("{safe_att_name}::{}", item.location);
                    ctx.collector.issue_items.push(item);
                }
                Err(())
            }
        }
        CdrOutcome::Clean => {
            if att_charset_transcoded {
                ctx.collector.modified = true;
                let final_att_bytes = child_bytes_opt.unwrap_or(decoded);
                set_or_replace_header(
                    &mut kept_headers,
                    "Content-Type",
                    format!(
                        "{content_type}; charset=\"utf-8\"{}",
                        name_param("name", &safe_att_name)
                    ),
                );
                set_or_replace_header(
                    &mut kept_headers,
                    "Content-Transfer-Encoding",
                    "base64".to_string(),
                );
                let encoded = encode_base64_wrapped(&final_att_bytes);
                return Ok((serialize_message(&kept_headers, &encoded), true));
            }
            if entity_modified {
                Ok((serialize_message(&kept_headers, parsed.body), true))
            } else {
                Ok((raw_entity.to_vec(), false))
            }
        }
        CdrOutcome::Unsupported => {
            // Never launder an Unsupported attachment into Clean or Sanitised.
            if ctx.policy.archive.on_disallowed_member == PolicyAction::Disallow {
                ctx.collector.record_issue(
                    6003,
                    "EML-ATTACH",
                    "email.attachments",
                    format!("{location_prefix}/{safe_att_name}"),
                    format!(
                        "Email blocked because attachment '{safe_att_name}' ({effective_file_type}) is an unsupported format"
                    ),
                    "high",
                    ProcessingResultCode::UnsupportedFileType,
                );
                return Err(());
            }
            ctx.has_unsupported = true;
            ctx.collector.content_items.push(make_item(
                9006,
                "SYS-UNSUPPORTED",
                "sys.filetype",
                format!("{location_prefix}/{safe_att_name}"),
                format!(
                    "Unsupported email attachment '{safe_att_name}' ({effective_file_type}) cannot be disarmed"
                ),
                "medium",
                "unsupported",
                1,
            ));
            if entity_modified {
                Ok((serialize_message(&kept_headers, parsed.body), true))
            } else {
                Ok((raw_entity.to_vec(), false))
            }
        }
    }
}

/// Pure-Rust RFC 5322 / MIME email Content Disarm & Reconstruction engine.
///
/// Scrubs sensitive tracking headers (`6001`), sanitizes HTML/SVG body parts (`6002`),
/// recursively disarms or placeholders attachments (`6003`), and fails closed on
/// malformed or overly nested MIME containers (`6004`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn protect_eml(
    bytes: &[u8],
    file_type: &str,
    filename: &str,
    safe_name: &str,
    original_sha256: &str,
    policy: &CdrPolicy,
    depth: u32,
    nested_archives: &mut usize,
    started: Instant,
) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let mut collector = ReportCollector::new();
    let mut archive_members: Vec<ArchiveMemberReport> = Vec::new();
    let mime = "message/rfc822".to_string();

    if depth > policy.archive.max_depth {
        collector.record_issue(
            6004,
            "EML-MALFORMED",
            "email.structure",
            safe_name,
            format!(
                "Nested email exceeded maximum recursion depth ({depth} > {})",
                policy.archive.max_depth
            ),
            "high",
            ProcessingResultCode::ExceededArchiveDepth,
        );
        return (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "email-cdr",
                file_type,
                filename,
                safe_name.to_string(),
                mime,
                bytes.len(),
                0,
                original_sha256,
                String::new(),
                "content heuristic",
                started,
                archive_members,
                None,
            ),
            None,
        );
    }

    let (result, has_unsupported) = {
        let mut ctx = MimeContext {
            policy,
            nested_archives,
            started,
            total_parts: 0,
            has_unsupported: false,
            collector: &mut collector,
            archive_members: &mut archive_members,
        };
        let res = process_mime_entity(bytes, "eml", true, depth, &mut ctx);
        (res, ctx.has_unsupported)
    };

    match result {
        Err(()) => (
            collector.into_report(
                CdrOutcome::Disallowed,
                policy,
                "email-cdr",
                file_type,
                filename,
                safe_name.to_string(),
                mime,
                bytes.len(),
                0,
                original_sha256,
                String::new(),
                "content heuristic",
                started,
                archive_members,
                None,
            ),
            None,
        ),
        Ok((rebuilt_bytes, modified)) => {
            if collector.disallowed {
                return (
                    collector.into_report(
                        CdrOutcome::Disallowed,
                        policy,
                        "email-cdr",
                        file_type,
                        filename,
                        safe_name.to_string(),
                        mime,
                        bytes.len(),
                        0,
                        original_sha256,
                        String::new(),
                        "content heuristic",
                        started,
                        archive_members,
                        None,
                    ),
                    None,
                );
            }

            let (outcome, final_bytes, sanitized_sha256) = if has_unsupported {
                let final_b = if modified || collector.modified {
                    rebuilt_bytes
                } else {
                    bytes.to_vec()
                };
                let sha = sha256_hex(&final_b);
                (CdrOutcome::Unsupported, final_b, sha)
            } else if modified || collector.modified {
                let sha = sha256_hex(&rebuilt_bytes);
                (CdrOutcome::Sanitised, rebuilt_bytes, sha)
            } else {
                (
                    CdrOutcome::Clean,
                    bytes.to_vec(),
                    original_sha256.to_string(),
                )
            };

            let report = collector.into_report(
                outcome,
                policy,
                "email-cdr",
                file_type,
                filename,
                safe_name.to_string(),
                mime,
                bytes.len(),
                final_bytes.len(),
                original_sha256,
                sanitized_sha256,
                "content heuristic",
                started,
                archive_members,
                None,
            );
            (report, Some(final_bytes))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A program can read there what no person sees, and what no check looked at.
    #[test]
    fn nothing_leaves_around_the_parts_of_a_mail() {
        let mail = |before: &str, inside: &str, after: &str| {
            format!(
                "From: a@x.test\r\nSubject: s\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n\
                 {before}--B\r\nContent-Type: multipart/alternative; boundary=C\r\n\r\n{inside}--C\r\n\r\nHello\r\n\
                 --C--\r\n{inside}--B--\r\n{after}"
            )
        };
        let through = |mail: &str| {
            let sent = replace_mime_leaves(mail.as_bytes(), &Default::default()).unwrap();
            String::from_utf8(sent).unwrap()
        };
        let secret = "card 4111 1111 1111 1111\r\n";
        for (before, inside, after) in [(secret, "", ""), ("", secret, ""), ("", "", secret)] {
            let sent = through(&mail(before, inside, after));
            assert!(!sent.contains("4111") && sent.contains("Hello"), "{sent}");
            assert_eq!(collect_mime_leaves(sent.as_bytes()).unwrap().len(), 1);
        }
        // What most programs write there stays, so that the signature of the sending server still fits.
        let usual = "This is a multi-part message in MIME format.\r\n";
        for before in [usual, "\r\n", ""] {
            let mail = mail(before, "", "\r\n");
            assert_eq!(through(&mail), mail);
        }
    }

    /// The reviewer sees one, and the mail program of the recipient can show the other.
    #[test]
    fn a_mail_says_once_who_wrote_it() {
        for (more, is_read) in [
            ("From: boss@agency.test", false),
            ("SUBJECT: another", false),
            ("From: a@x.test", true),
            ("X-Note: another", true),
        ] {
            let mail = format!("From: a@x.test\r\nSubject: s\r\n{more}\r\n\r\nHello\r\n");
            assert_eq!(
                collect_mime_leaves(mail.as_bytes()).is_ok(),
                is_read,
                "{more}"
            );
        }
    }

    /// Quotes are gone once a header is read, so what they hid would change it when written back.
    #[test]
    fn names_that_need_quotes_are_refused() {
        for bad in [
            "text/html; nam\"a(e=.tml\"",
            "text/html; \"a;name\"=b",
            "text/\"html;x\"",
            "text/ht(ml",
            "te<xt/html",
            "text/html; na:me=a.bat",
        ] {
            let headers = format!("Subject: a\r\nContent-Type: {bad}\r\n\r\nx\r\n");
            assert!(collect_mime_leaves(headers.as_bytes()).is_err(), "{bad}");
        }
        for good in [
            "text/html; charset=utf-8",
            "application/vnd.ms-excel.sheet.macroEnabled.12; name=\"a (1).xlsm\"",
            "text/plain; format=flowed; delsp=yes; x-mac-type=\"54455854\"; name*0*=UTF-8''a",
        ] {
            let headers = format!("Subject: a\r\nContent-Type: {good}\r\n\r\nx\r\n");
            assert!(collect_mime_leaves(headers.as_bytes()).is_ok(), "{good}");
        }
    }

    const NESTED: &str = "From: a@example.com\r\nMIME-Version: 1.0\r\n\
        Content-Type: multipart/mixed; boundary=\"OUT\"\r\n\r\npreamble\r\n\
        --OUT\r\n\r\nheaderless body\r\n\
        --OUT\r\nContent-Type: multipart/related; boundary=\"IN\"\r\n\r\n\
        --IN\r\nContent-Type: application/octet-stream;\r\n name=\"inner.bin\"\r\n\
        content-transfer-encoding:\r\n base64\r\nX-Keep: yes\r\n\r\naW5uZXI=\r\n--IN--\r\n\
        --OUT\r\nContent-Type: message/rfc822\r\n\r\n\
        Subject: forwarded\r\nContent-Type: text/html\r\n\r\n<p>fwd</p>\r\n\
        --OUT\r\nContent-Disposition: attachment;\r\n\
        \x20filename*0*=UTF-8''r%C3%A9; filename*1=\"sum.csv\"\r\n\
        Content-Transfer-Encoding: quoted-printable\r\n\r\na=3Db\r\n\
        --OUT--\r\nepilogue\r\n";

    #[test]
    fn walks_every_nested_part_and_rejects_undecodable_ones() {
        let parts = extract_mime_parts(NESTED.as_bytes()).expect("nested message");
        let got: Vec<(&str, &[u8], MimePartKind)> = parts
            .iter()
            .map(|p| (p.name.as_str(), p.bytes.as_slice(), p.kind))
            .collect();
        assert_eq!(got.len(), 5, "{got:?}");
        assert_eq!(
            (got[0].1, got[0].2),
            (&b"headerless body"[..], MimePartKind::Text)
        );
        assert_eq!(
            got[1],
            ("inner.bin", &b"inner"[..], MimePartKind::Attachment)
        );
        assert_eq!((got[2].0, got[2].2), ("part-3.eml", MimePartKind::Message));
        assert_eq!(
            (got[3].1, got[3].2),
            (&b"<p>fwd</p>"[..], MimePartKind::Enclosed)
        );
        assert_eq!(got[4], ("résum.csv", &b"a=b"[..], MimePartKind::Attachment));

        // A message whose whole body is the attachment
        let single = "Subject: x\r\nContent-Type: application/pdf; name=\"a.pdf\"\r\n\
            Content-Transfer-Encoding: base64\r\n\r\naGk=\r\n";
        let parts = extract_mime_parts(single.as_bytes()).unwrap();
        assert_eq!(
            (parts[0].name.as_str(), parts[0].bytes.as_slice()),
            ("a.pdf", &b"hi"[..])
        );

        let bad_b64 = single.replace("aGk=", "!!not base64!!");
        assert!(extract_mime_parts(bad_b64.as_bytes()).is_err());
        let unterminated = NESTED.replace("--OUT--", "");
        assert!(extract_mime_parts(unterminated.as_bytes()).is_err());
    }

    #[test]
    fn unfinished_encoded_words_are_kept_and_take_no_extra_time() {
        for unfinished in [
            "=?x?Q?AAAA",
            "=?x?B?AAAA",
            "=?x?B?A!",
            "=?x?Z?AA",
            "=?x",
            "=?",
        ] {
            let many = unfinished.repeat(200_000);
            let started = crate::test_clock::Stopwatch::now();
            assert_eq!(decode_encoded_words(&many), many);
            let text = format!("{many} =?utf-8?B?U0VDUkVU?=");
            assert!(
                decode_encoded_words(&text).ends_with("SECRET"),
                "{unfinished}"
            );
            assert!(started.elapsed().as_secs() < 10, "{unfinished}");
        }
    }

    #[test]
    fn encoded_words_in_type_and_name_are_decoded_but_cannot_add_structure() {
        // Produced by Python's `email` library for a long media type.
        let python = "Content-Type: application/=?utf-8?q?vnd=2Eopenxmlformats-officedocument=2Ewo?=\r\n \
            =?utf-8?q?rdprocessingml=2Edocument?=\r\n\
            Content-Disposition: attachment; filename=\"=?UTF-8?B?csOpc3Vtw6kuZG9jeA==?=\"\r\n\r\nx";
        let headers =
            parse_headers(python.split("\r\n\r\n").next().unwrap().as_bytes(), true).unwrap();
        assert_eq!(
            find_header(&headers, "content-type"),
            Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document")
        );
        let parts = extract_mime_parts(python.as_bytes()).unwrap();
        assert_eq!(parts[0].name, "résumé.docx");

        // A container hidden this way is still opened, and its attachment found.
        let hidden = "Content-Type: =?utf-8?q?multipart?=/mixed; boundary=B\r\n\r\n\
            --B\r\nContent-Type: application/pdf\r\n\r\nx\r\n--B--";
        let parts = extract_mime_parts(hidden.as_bytes()).unwrap();
        assert_eq!(parts[0].kind, MimePartKind::Attachment);

        let smuggled = "Content-Type: text/plain=?utf-8?q?=3B_name=3Da=2Eexe?=\r\n\r\nx";
        assert!(extract_mime_parts(smuggled.as_bytes()).is_err());
        assert_eq!(decode_encoded_words("a =?broken b"), "a =?broken b");
        assert_eq!(decode_encoded_words("=?utf-16be*en?B?AEgAaQ==?="), "Hi");
    }

    #[test]
    fn detects_valid_eml_and_rejects_non_eml() {
        let eml = b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: Hello\r\n\r\nHi Bob";
        assert!(looks_like_eml(eml));
        assert!(!looks_like_eml(b"<html><body>Not an email</body></html>"));
        assert!(!looks_like_eml(b"From: only-one-header\r\n\r\nbody"));
        assert!(!looks_like_eml(b"From: a@b\r\nTo: c@d\r\nno separator"));
    }

    #[test]
    fn strips_sensitive_headers_sanitizes_html_and_attachments_idempotently() {
        let dirty_html_att = base64::engine::general_purpose::STANDARD
            .encode(b"<html><script>alert(1)</script><p>Report</p></html>");
        let eml = format!(
            "Received: from internal.corp (10.0.0.5)\r\n\
             \tby mail.example.com; Mon, 01 Jan 2026 00:00:00 +0000\r\n\
             X-Originating-IP: [192.168.1.42]\r\n\
             X-Mailer: SecretMailer 1.0\r\n\
             From: alice@example.com\r\n\
             To: bob@example.com\r\n\
             Subject: Quarterly Update\r\n\
             Date: Mon, 01 Jan 2026 00:00:00 +0000\r\n\
             MIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"BND123\"\r\n\
             \r\n\
             --BND123\r\n\
             Content-Type: text/html; charset=\"utf-8\"\r\n\
             Content-Transfer-Encoding: 8bit\r\n\
             \r\n\
             <html><body><script>evil()</script><p>Hello Bob</p></body></html>\r\n\
             --BND123\r\n\
             Content-Type: text/html; name=\"brief.html\"\r\n\
             Content-Disposition: attachment; filename=\"brief.html\"\r\n\
             Content-Transfer-Encoding: base64\r\n\
             \r\n\
             {dirty_html_att}\r\n\
             --BND123--\r\n"
        );

        let policy = CdrPolicy::preset_default();
        let sha1 = sha256_hex(eml.as_bytes());
        let mut nested = 0usize;
        let (rep1, out1) = protect_eml(
            eml.as_bytes(),
            "document/email",
            "update.eml",
            "update.eml",
            &sha1,
            &policy,
            0,
            &mut nested,
            Instant::now(),
        );
        assert_eq!(rep1.outcome, CdrOutcome::Sanitised);
        assert!(rep1.sanitisation_items.iter().any(|i| i.item_id == 6001));
        assert!(rep1.sanitisation_items.iter().any(|i| i.item_id == 6002));
        assert!(rep1.sanitisation_items.iter().any(|i| i.item_id == 6003));

        let clean = out1.expect("sanitized eml bytes");
        let clean_str = String::from_utf8_lossy(&clean);
        assert!(!clean_str.contains("X-Originating-IP"));
        assert!(!clean_str.contains("X-Mailer"));
        assert!(!clean_str.contains("Received:"));
        assert!(!clean_str.contains("<script>"));
        assert!(clean_str.contains("Hello Bob"));

        // Pass 2 idempotency check
        let sha2 = sha256_hex(&clean);
        let mut nested2 = 0usize;
        let (rep2, out2) = protect_eml(
            &clean,
            "document/email",
            "update.eml",
            "update.eml",
            &sha2,
            &policy,
            0,
            &mut nested2,
            Instant::now(),
        );
        assert_eq!(rep2.outcome, CdrOutcome::Clean);
        assert!(rep2.sanitisation_items.is_empty());
        assert!(rep2.issue_items.is_empty());
        assert_eq!(out2.as_deref(), Some(clean.as_slice()));
    }

    #[test]
    fn a_message_never_starts_with_its_text() {
        let eml = b"Received: from a by b\r\nX-Mailer: c\r\n\r\n\
                    Content-Type: text/html\r\n\r\n<script>a()</script>\r\n";
        let (sha, mut nested) = (sha256_hex(eml), 0);
        let policy = CdrPolicy::preset_default();
        let now = Instant::now();
        let (_, clean) = protect_eml(
            eml,
            "document/email",
            "a.eml",
            "a.eml",
            &sha,
            &policy,
            0,
            &mut nested,
            now,
        );
        let clean = String::from_utf8(clean.unwrap()).unwrap();
        assert!(clean.starts_with("MIME-Version: 1.0\r\n\r\n"), "{clean}");
    }

    #[test]
    fn an_attachment_keeps_a_name_in_any_language() {
        let protect = |eml: &[u8]| {
            let (sha, mut nested) = (sha256_hex(eml), 0);
            let policy = CdrPolicy::preset_default();
            let name = "a.eml";
            let now = Instant::now();
            protect_eml(
                eml,
                "document/email",
                name,
                name,
                &sha,
                &policy,
                0,
                &mut nested,
                now,
            )
        };
        for (header, name) in [
            (
                "filename*=UTF-8''Caf%C3%A9%20men%C3%BC.html",
                "Café menü.html",
            ),
            ("filename=\"=?utf-8?B?5aCx5ZGKLmh0bWw=?=\"", "報告.html"),
            (
                "filename=\"Annual report (1).html\"",
                "Annual report (1).html",
            ),
        ] {
            let eml = format!(
                "From: a@example.org\r\nTo: b@example.org\r\nMIME-Version: 1.0\r\n\
                 Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\
                 Content-Type: text/html\r\nContent-Disposition: attachment; {header}\r\n\r\n\
                 <p>Menu</p><script>a()</script>\r\n--B--\r\n"
            );
            let (report, clean) = protect(eml.as_bytes());
            let clean = clean.unwrap_or_else(|| panic!("{:?}", report.issue_items));
            assert!(clean.is_ascii(), "{header}");
            let parts = extract_mime_parts(&clean).unwrap();
            let page = parts.iter().find(|part| part.name == name);
            let page =
                page.unwrap_or_else(|| panic!("{header}: {}", String::from_utf8_lossy(&clean)));
            assert!(!String::from_utf8_lossy(&page.bytes).contains("script"));
            assert_eq!(protect(&clean).0.outcome, CdrOutcome::Clean, "{header}");
        }
    }

    #[test]
    fn replaces_disallowed_attachment_with_placeholder_and_passes_pass2_clean() {
        let encrypted_pdf = b"%PDF-1.7\n1 0 obj << /Encrypt 2 0 R >> endobj\n%%EOF\n";
        let att_b64 = base64::engine::general_purpose::STANDARD.encode(encrypted_pdf);
        let eml = format!(
            "From: alice@example.com\r\n\
             To: bob@example.com\r\n\
             Subject: Locked PDF\r\n\
             MIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"B1\"\r\n\
             \r\n\
             --B1\r\n\
             Content-Type: application/pdf; name=\"locked.pdf\"\r\n\
             Content-Disposition: attachment; filename=\"locked.pdf\"\r\n\
             Content-Transfer-Encoding: base64\r\n\
             \r\n\
             {att_b64}\r\n\
             --B1--\r\n"
        );

        let policy = CdrPolicy::preset_default();
        let sha1 = sha256_hex(eml.as_bytes());
        let mut nested = 0usize;
        let (rep1, out1) = protect_eml(
            eml.as_bytes(),
            "document/email",
            "locked.eml",
            "locked.eml",
            &sha1,
            &policy,
            0,
            &mut nested,
            Instant::now(),
        );
        assert_eq!(rep1.outcome, CdrOutcome::Sanitised);
        let clean = out1.expect("rebuilt eml with placeholder");
        let clean_str = String::from_utf8_lossy(&clean);
        assert!(clean_str.contains("locked.pdf.txt"));
        assert!(clean_str.contains("Gantry CDR Placeholder"));

        // Pass 2 must be Clean
        let sha2 = sha256_hex(&clean);
        let mut nested2 = 0usize;
        let (rep2, _) = protect_eml(
            &clean,
            "document/email",
            "locked.eml",
            "locked.eml",
            &sha2,
            &policy,
            0,
            &mut nested2,
            Instant::now(),
        );
        assert_eq!(rep2.outcome, CdrOutcome::Clean);
        assert!(rep2.sanitisation_items.is_empty());
        assert!(rep2.issue_items.is_empty());
    }

    #[test]
    fn fails_closed_on_malformed_multipart_and_excessive_depth() {
        let bad = b"From: a@b\r\nTo: c@d\r\nContent-Type: multipart/mixed; boundary=\"X\"\r\n\r\n--X\r\nContent-Type: text/plain\r\n\r\nno closing boundary";
        let policy = CdrPolicy::preset_default();
        let sha = sha256_hex(bad);
        let mut nested = 0usize;
        let (rep, out) = protect_eml(
            bad,
            "document/email",
            "bad.eml",
            "bad.eml",
            &sha,
            &policy,
            0,
            &mut nested,
            Instant::now(),
        );
        assert_eq!(rep.outcome, CdrOutcome::Disallowed);
        assert!(out.is_none());
        assert!(rep.issue_items.iter().any(|i| i.item_id == 6004));

        // Depth exceeded
        let ok_eml = b"From: a@b\r\nTo: c@d\r\nSubject: Hi\r\n\r\nHello";
        let sha_ok = sha256_hex(ok_eml);
        let (rep_d, out_d) = protect_eml(
            ok_eml,
            "document/email",
            "deep.eml",
            "deep.eml",
            &sha_ok,
            &policy,
            policy.archive.max_depth + 1,
            &mut nested,
            Instant::now(),
        );
        assert_eq!(rep_d.outcome, CdrOutcome::Disallowed);
        assert!(out_d.is_none());
        assert!(rep_d.issue_items.iter().any(|i| i.item_id == 6004));
    }

    /// The mail after cleaning, and the codes of what was taken out.
    fn cleaned(mail: &[u8]) -> (Vec<u8>, Vec<String>) {
        let mut nested = 0;
        let (report, out) = protect_eml(
            mail,
            "document/email",
            "a.eml",
            "a.eml",
            &sha256_hex(mail),
            &CdrPolicy::preset_default(),
            0,
            &mut nested,
            Instant::now(),
        );
        let codes = report.sanitisation_items.iter().map(|it| it.code.clone());
        (out.expect("a clean mail"), codes.collect())
    }

    #[test]
    fn a_terminal_does_nothing_with_the_text_of_a_mail() {
        const HEAD: &str =
            "From: a@example.org\r\nTo: b@example.org\r\nSubject: Hi\r\nMIME-Version: 1.0\r\n";
        let text = "Before\x1b[2J\x1b]0;title\x07 the\u{202e} end\u{200b}.\x07\r\nNext\r\n";
        let clean = "Before the end.\r\nNext\r\n";
        let base64 = base64::engine::general_purpose::STANDARD.encode(text);
        for (kind, body) in [
            ("", text.to_string()),
            (
                "Content-Type: text/plain; charset=utf-8\r\n",
                text.to_string(),
            ),
            (
                "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n",
                base64,
            ),
            (
                "Content-Type: multipart/alternative; boundary=B\r\n",
                format!("--B\r\nContent-Type: text/plain\r\n\r\n{text}\r\n--B--\r\n"),
            ),
        ] {
            let mail = format!("{HEAD}{kind}\r\n{body}");
            let (out, codes) = cleaned(mail.as_bytes());
            for code in ["TXT-ANSI-ESCAPE", "TXT-BIDI-TROJAN", "TXT-INVISIBLE-STEGO"] {
                assert!(codes.iter().any(|it| it == code), "{kind}: {codes:?}");
            }
            let parts = extract_mime_parts(&out).unwrap();
            let texts: Vec<_> = parts.iter().map(|part| part.bytes.clone()).collect();
            let wanted = clean.trim_end().as_bytes();
            assert!(
                texts.iter().any(|it| it.trim_ascii_end() == wanted),
                "{kind}: {texts:?}"
            );
            // Nothing is left for a second time.
            assert_eq!(cleaned(&out).0, out, "{kind}");
        }

        // Around the parts, where no mail program looks.
        let mail = format!(
            "{HEAD}Content-Type: multipart/mixed; boundary=B\r\n\r\nHi\x1b[2J there\r\n--B\r\n\r\nText\r\n--B--\r\n\x1b]0;x\x07"
        );
        let (out, codes) = cleaned(mail.as_bytes());
        assert!(
            !out.contains(&0x1b) && codes == ["TXT-ANSI-ESCAPE"],
            "{codes:?}"
        );
        // What is said there goes too, because nobody sees it.
        assert!(!bytes_contains_subslice(&out, b"there") && bytes_contains_subslice(&out, b"Text"));
        assert_eq!(cleaned(&out).0, out);
    }

    #[test]
    fn the_alphabet_and_the_boundary_have_one_name() {
        let mail = |kind: &str, body: &[u8]| {
            let head =
                "From: a@example.org\r\nTo: b@example.org\r\nSubject: Hi\r\nMIME-Version: 1.0\r\n";
            [
                format!("{head}Content-Type: {kind}\r\n\r\n").as_bytes(),
                body,
            ]
            .concat()
        };
        let gb = encoding_rs::Encoding::for_label(b"gb18030").unwrap();
        let turned = gb.encode("ab\u{202e}cd").0.into_owned();
        for kind in [
            "text/plain; charset*=''gb18030",
            "text/plain; charset=us-ascii; charset*=''gb18030",
            "text/plain; charset*0=gb1; charset*1=8030",
        ] {
            let (out, codes) = cleaned(&mail(kind, &turned));
            assert!(out.ends_with(b"\r\n\r\nabcd"), "{kind}: {out:?}");
            assert!(!bytes_contains_subslice(&out, b"charset*"), "{kind}");
            assert_eq!(codes, ["TXT-BIDI-TROJAN"], "{kind}");
            assert_eq!(cleaned(&out).0, out, "{kind}");
        }
        let two = mail(
            "multipart/mixed; boundary=A; boundary*=''B",
            b"--A\r\n\r\nx\r\n--A--\r\n",
        );
        let mut nested = 0;
        let policy = CdrPolicy::preset_default();
        let sha = sha256_hex(&two);
        let (_, out) = protect_eml(
            &two,
            "document/email",
            "a.eml",
            "a.eml",
            &sha,
            &policy,
            0,
            &mut nested,
            Instant::now(),
        );
        assert!(out.is_none());
    }

    #[test]
    fn mails_in_other_alphabets_keep_their_letters() {
        let mail = |charset: &str, body: &[u8]| {
            let head = format!("From: a@example.org\r\nTo: b@example.org\r\nSubject: Hi\r\nMIME-Version: 1.0\r\nContent-Type: text/plain{charset}\r\nContent-Transfer-Encoding: 8bit\r\n\r\n");
            [head.as_bytes(), body].concat()
        };
        // These are good as they are, down to the last byte.
        for (charset, body) in [
            ("; charset=iso-2022-jp", &b"\x1b$B$3$s$K$A$O\x1b(B\r\n"[..]),
            ("", b"\x1b$B$3$s$K$A$O\x1b(B\r\n"),
            ("; charset=iso-2022-kr", b"\x1b$)C\x0eGQ1[\x0f\r\n"),
            ("; charset=csISO2022KR", b"\x1b$)C\x0eGQ1[\x0f\r\n"),
            ("", b"\x1b$)C\x0eGQ1[\x0f\r\n"),
            ("", b"\x1b$AVPND\x1b(B\r\n"),
            ("; charset=shift_jis", b"\x82\xb1\x82\xf1\r\n"),
            ("; charset=windows-1252", b"caf\xe9 \x93x\x94\r\n"),
            (
                "; charset=utf-8",
                "\u{feff}caf\u{e9} \u{1f468}\u{200d}\u{1f469}\r\n".as_bytes(),
            ),
            ("; format=flowed", b"Quote \r\n> text\ttab\r\n-- \r\n"),
        ] {
            let mail = mail(charset, body);
            let (out, codes) = cleaned(&mail);
            assert!(out == mail && codes.is_empty(), "{charset}: {codes:?}");
        }
        for (charset, body, wanted) in [
            (
                "; charset=iso-2022-jp",
                &b"\x1b$B$3\x1b(B\x1b[2Jx\x1b]0;t\x07y"[..],
                &b"\x1b$B$3\x1b(Bxy"[..],
            ),
            (
                "; charset=shift_jis",
                b"\x82\xb1\x1b[31m\x82\xf1",
                b"\x82\xb1\x82\xf1",
            ),
            ("; charset=windows-1252", b"caf\xe9\x1b[2J", b"caf\xe9"),
        ] {
            let (out, codes) = cleaned(&mail(charset, body));
            assert!(
                out.ends_with(&[&b"\r\n\r\n"[..], wanted].concat()),
                "{charset}: {out:?}"
            );
            assert_eq!(codes, ["TXT-ANSI-ESCAPE"], "{charset}");
            assert_eq!(cleaned(&out).0, out);
        }
    }
}
