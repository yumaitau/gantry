//! The character sets that text files come in. Everything that cleans text works in UTF-8, so
//! other text is converted first, and what is released is always UTF-8.

use std::sync::{LazyLock, OnceLock};

use encoding_rs::{Encoding, UTF_16BE, UTF_16LE, UTF_8, WINDOWS_1252, X_USER_DEFINED};
use regex::{Captures, Regex};

/// Where a page or an XML file says what character set it is in.
const MAX_DECLARATION_BYTES: usize = 2048;

/// Convert text in UTF-16 or Windows-1252, and name the character set it was in.
///
/// Returns `None` for text that is already UTF-8, and for anything whose character set can only be
/// guessed at: read wrongly, it would be released as different text.
pub(crate) fn to_utf8(bytes: &[u8]) -> Option<(String, &'static str)> {
    let wide = |bytes: &[u8], is_little| decode_utf16_strict(bytes, is_little).ok();
    let (text, name) = if bytes.starts_with(&[0xFF, 0xFE, 0, 0]) {
        return None; // UTF-32
    } else if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        (wide(rest, true)?, "UTF-16")
    } else if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        (wide(rest, false)?, "UTF-16")
    } else if let Some(is_little) = detect_bomless_utf16(bytes) {
        (wide(bytes, is_little)?, "UTF-16")
    } else if std::str::from_utf8(bytes).is_err() && is_western(bytes) {
        let text = bytes.iter().map(|b| cp1252_char(*b)).collect();
        (text, "Windows-1252")
    } else {
        return None;
    };
    Some((declare_utf8(text), name))
}

/// Whether bytes that are not UTF-8 are Windows-1252 text. Its accented letters mostly stand alone
/// between plain ones. In Cyrillic, Greek and East Asian character sets they come in runs.
fn is_western(bytes: &[u8]) -> bool {
    let is_possible = |b: &u8| match b {
        0x20..=0x7E | b'\t' | b'\n' | b'\r' | 0x0C => true,
        0x81 | 0x8D | 0x8F | 0x90 | 0x9D => false,
        b => *b >= 0x80,
    };
    if !bytes.iter().all(is_possible) {
        return false;
    }
    let head = &bytes[..bytes.len().min(MAX_DECLARATION_BYTES)];
    let head: String = head.iter().map(|b| cp1252_char(*b)).collect();
    if declared(&head).is_some_and(|(_, name)| !is_western_name(name)) {
        return false;
    }
    let accented = bytes.iter().filter(|b| **b >= 0x80).count();
    let plain = bytes.iter().filter(|b| b.is_ascii_alphabetic()).count();
    let in_runs = bytes
        .windows(2)
        .filter(|pair| pair[0] >= 0x80 && pair[1] >= 0x80 && pair[0] != pair[1])
        .count();
    accented <= plain && in_runs * 4 <= accented
}

fn is_western_name(name: &str) -> bool {
    let known = [
        "windows-1252",
        "cp1252",
        "iso-8859-1",
        "latin1",
        "us-ascii",
        "ascii",
        // Pages often claim UTF-8 without being it.
        "utf-8",
        "utf8",
    ];
    known.iter().any(|k| name.eq_ignore_ascii_case(k))
}

/// The character set that markup says it is in, and where it says so.
fn declared(text: &str) -> Option<(std::ops::Range<usize>, &str)> {
    static DECLARED: OnceLock<Regex> = OnceLock::new();
    let declared = DECLARED.get_or_init(|| {
        Regex::new(r#"(?i)<(?:\?xml|meta)\s[^<>]*?(?:charset|encoding)\s*=\s*["']?\s*([\w.:-]+)"#)
            .expect("static regex")
    });
    let end = text.floor_char_boundary(MAX_DECLARATION_BYTES);
    let found = declared.captures(&text[..end])?.get(1)?;
    Some((found.range(), found.as_str()))
}

fn declare_utf8(mut text: String) -> String {
    if let Some((range, _)) = declared(&text) {
        text.replace_range(range, "utf-8");
    }
    text
}

/// Detect BOM-less UTF-16LE/BE text by checking whether NUL bytes dominate one byte parity.
/// Returns whether it is little-endian.
pub(crate) fn detect_bomless_utf16(bytes: &[u8]) -> Option<bool> {
    if bytes.len() < 4 || !bytes.len().is_multiple_of(2) || !bytes.contains(&0) {
        return None;
    }
    // `<?` and `<!`, as in XML 1.0, appendix F.1.
    if bytes.starts_with(b"<\0?\0") || bytes.starts_with(b"<\0!\0") {
        return Some(true);
    }
    if bytes.starts_with(b"\0<\0?") || bytes.starts_with(b"\0<\0!") {
        return Some(false);
    }
    let sample = bytes[..bytes.len().min(512) & !1].as_chunks::<2>().0;
    let even_nul = sample.iter().filter(|pair| pair[0] == 0).count();
    let odd_nul = sample.iter().filter(|pair| pair[1] == 0).count();
    let (most, few) = (sample.len() * 3, sample.len());
    if odd_nul * 4 >= most && even_nul * 4 < few {
        Some(true)
    } else if even_nul * 4 >= most && odd_nul * 4 < few {
        Some(false)
    } else {
        None
    }
}

/// Decode UTF-16 without a byte order mark, failing on anything that is not valid.
pub(crate) fn decode_utf16_strict(
    bytes: &[u8],
    little_endian: bool,
) -> Result<String, &'static str> {
    if !bytes.len().is_multiple_of(2) {
        return Err("odd byte length in UTF-16 text");
    }
    let unit = if little_endian {
        u16::from_le_bytes
    } else {
        u16::from_be_bytes
    };
    char::decode_utf16(bytes.as_chunks::<2>().0.iter().map(|pair| unit(*pair)))
        .collect::<Result<String, _>>()
        .map_err(|_| "invalid UTF-16 surrogate sequence")
}

/// Windows-1252 byte to character. Text labelled ISO-8859-1 is read the same way, as browsers and
/// mail programs do.
pub(crate) fn cp1252_char(b: u8) -> char {
    const HIGH: [char; 32] = [
        '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž',
        '\u{8f}', '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9d}',
        'ž', 'Ÿ',
    ];
    match b {
        0x80..=0x9F => HIGH[(b - 0x80) as usize],
        _ => b as char,
    }
}

/// The alphabet called `label`, if pages in it can be written again in UTF-8. Those that hide ASCII letters, such as
/// UTF-7, are not among them. Neither are UTF-8, UTF-16, and Windows-1252, which is what ASCII and Latin-1 are taken
/// for: callers know those, and that they are often a wrong name for UTF-8.
fn encoding_of_page(label: &str) -> Option<&'static Encoding> {
    let encoding = Encoding::for_label_no_replacement(label.trim().as_bytes())?;
    let has_its_own_way =
        [UTF_8, UTF_16LE, UTF_16BE, WINDOWS_1252, X_USER_DEFINED].contains(&encoding);
    (!has_its_own_way).then_some(encoding)
}

/// A web page in UTF-8 that came in another alphabet, by `label` or else by what it says itself. `None` if it is to be
/// read as it is.
///
/// Programs do not agree on every byte in the alphabets of East Asia. So what was checked has to be what is delivered:
/// whoever calls this passes on the page from here, and says that it is UTF-8.
pub(crate) fn page_in_utf8(page: &[u8], label: Option<&str>) -> Option<Vec<u8>> {
    static META: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)(<meta\b[^>]*?\bcharset\s*=\s*["']?\s*|<\?xml\b[^>]*?\bencoding\s*=\s*["'])([a-z0-9_:.+-]+)"#)
            .expect("a valid pattern")
    });
    let label = label.map(str::trim).filter(|label| !label.is_empty());
    let is_utf8 = std::str::from_utf8(page).is_ok();
    let own = || {
        let start = String::from_utf8_lossy(&page[..page.len().min(4096)]);
        let found = META.captures(&start)?;
        encoding_of_page(&found[2])
    };
    let encoding = match label {
        Some(label) => encoding_of_page(label),
        None => own(),
    };
    let text = match encoding {
        Some(encoding) => encoding.decode_without_bom_handling(page).0,
        // The mail counts, and not what the page says: servers convert one and forget the other.
        None => String::from_utf8_lossy(page),
    };
    let relabelled = META.replace_all(&text, |found: &Captures| {
        match encoding_of_page(&found[2]) {
            Some(_) => format!("{}utf-8", &found[1]),
            None => found[0].to_string(),
        }
    });
    let is_other = encoding.is_some() || (label.is_some() && is_utf8 && relabelled != text);
    is_other.then(|| relabelled.into_owned().into_bytes())
}

/// `page` in ASCII, with other letters as numbers. That reads the same in nearly every alphabet.
pub(crate) fn page_in_ascii(page: &str) -> Vec<u8> {
    let mut out = String::with_capacity(page.len());
    for letter in page.chars() {
        match letter.is_ascii() {
            true => out.push(letter),
            false => out.push_str(&format!("&#{};", u32::from(letter))),
        }
    }
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(text: &str, unit: fn(u16) -> [u8; 2]) -> Vec<u8> {
        text.encode_utf16().flat_map(unit).collect()
    }

    #[test]
    fn text_from_windows_programs_is_converted() {
        let text = "Café “résumé” – 5 €";
        let western: &[u8] = b"Caf\xE9 \x93r\xE9sum\xE9\x94 \x96 5 \x80";
        assert_eq!(to_utf8(western), Some((text.into(), "Windows-1252")));
        for unit in [u16::to_le_bytes, u16::to_be_bytes] {
            let marked = wide(&format!("\u{feff}{text}"), unit);
            assert_eq!(to_utf8(&marked), Some((text.into(), "UTF-16")));
            let plain = wide("Plain words", unit);
            assert_eq!(to_utf8(&plain), Some(("Plain words".into(), "UTF-16")));
        }
    }

    #[test]
    fn what_a_file_says_about_itself_stays_true() {
        for (from, to) in [
            (
                &b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a>\xE9</a>"[..],
                "<?xml version=\"1.0\" encoding=\"utf-8\"?><a>é</a>",
            ),
            (
                b"<html><meta charset=windows-1252><p>caf\xE9</p>",
                "<html><meta charset=utf-8><p>café</p>",
            ),
        ] {
            assert_eq!(to_utf8(from).unwrap().0, to);
        }
        let xml = "<?xml version='1.0' encoding='utf-16'?><a>é</a>";
        let from = wide(&format!("\u{feff}{xml}"), u16::to_le_bytes);
        assert_eq!(to_utf8(&from).unwrap().0, xml.replace("utf-16", "utf-8"));
    }

    #[test]
    fn text_that_would_have_to_be_guessed_at_is_left_alone() {
        for (what, bytes) in [
            ("UTF-8", "Café".as_bytes()),
            ("ASCII", b"Plain"),
            ("nothing", b""),
            // "Привет, мир" and "こんにちは world".
            (
                "Windows-1251",
                b"\xCF\xF0\xE8\xE2\xE5\xF2, \xEC\xE8\xF0 and hello",
            ),
            (
                "Shift JIS",
                b"\x82\xB1\x82\xF1\x82\xC9\x82\xBF\x82\xCD hello world",
            ),
            (
                "a page in another character set",
                b"<html><meta charset=\"iso-8859-7\"><p>caf\xE9</p>",
            ),
            ("a program", b"MZ\x90\0\x03\0\0\0\x04"),
            ("control characters", b"caf\xE9 \x1b[31m"),
            ("UTF-32", b"\xFF\xFE\0\0a\0\0\0"),
            ("half a letter", b"\xFF\xFEa\0b"),
            ("half a pair", b"\xFF\xFE\x3D\xD8a\0"),
        ] {
            assert_eq!(to_utf8(bytes), None, "{what}");
        }
    }
}

#[cfg(test)]
mod pages {
    use super::*;

    #[test]
    fn pages_in_other_alphabets_are_written_in_utf8() {
        for (label, words) in [
            ("gb2312", "会议纪要"),
            ("GBK", "会议纪要"),
            ("big5", "會議紀要"),
            ("iso-2022-jp", "議事録"),
            ("Shift_JIS", "議事録"),
            ("euc-kr", "회의록"),
            ("windows-1251", "Протокол"),
            ("koi8-r", "Протокол"),
            ("iso-8859-2", "Zápis ze schůze"),
            ("windows-1256", "محضر"),
        ] {
            let page = format!("<html><head><meta http-equiv=Content-Type content=\"text/html; charset={label}\"></head><p>{words}</p></html>");
            let encoding = Encoding::for_label(label.as_bytes()).unwrap();
            let bytes = encoding.encode(&page).0;
            let expected = page.replace(label, "utf-8");
            // With what the mail says, and without.
            assert_eq!(
                page_in_utf8(&bytes, Some(label)).unwrap(),
                expected.as_bytes(),
                "{label}"
            );
            {
                assert_eq!(
                    page_in_utf8(&bytes, None).unwrap(),
                    expected.as_bytes(),
                    "{label}"
                );
            }
        }
        // The server converted it, and left the old name in it.
        let page = "<?xml version='1.0' encoding='gb2312'?><p>x</p>";
        let page = page_in_utf8(page.as_bytes(), None).unwrap();
        assert_eq!(page, b"<?xml version='1.0' encoding='utf-8'?><p>x</p>");
        let page = "<meta charset=\"gb2312\"><p>会议</p>";
        let page = page_in_utf8(page.as_bytes(), Some("utf-8")).unwrap();
        assert_eq!(page, "<meta charset=\"utf-8\"><p>会议</p>".as_bytes());
    }

    #[test]
    fn other_pages_are_left_to_others() {
        for (page, label) in [
            (&b"<p>Hello</p>"[..], None),
            (b"<p>Hello</p>", Some("utf-8")),
            (b"+ADw-script+AD4-", Some("utf-7")),
            (b"<p>x</p>", Some("iso-2022-kr")),
            ("<p>é</p>".as_bytes(), Some("us-ascii")),
            (b"<?xml version='1.0' encoding='utf-8'?><p>x</p>", None),
            (b"<p>x</p>", Some("no-such-thing")),
            (b"<meta charset=utf-7><p>x</p>", Some("utf-8")),
        ] {
            assert_eq!(page_in_utf8(page, label), None, "{label:?}");
        }
    }

    #[test]
    fn a_letter_that_is_cut_in_half_hides_no_tag() {
        let page = page_in_utf8(b"<p>\x81<script>x()</script>", Some("gbk")).unwrap();
        assert!(String::from_utf8(page).unwrap().contains("<script>"));
        assert_eq!(page_in_ascii("<p>é議</p>"), b"<p>&#233;&#35696;</p>");
    }
}
