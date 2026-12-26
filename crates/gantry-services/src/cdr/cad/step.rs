//! STEP files (ISO 10303-21): CAD models, and the building models of IFC. A file is a list of
//! records such as `#12=IFCWALL('2O2Fr$t4X7Zf8NOew3FNr2',#5,'Wall',$,$);`.

use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt::Write;

use encoding_rs::Encoding;
use gantry_models::CdrOutcome;

use super::{Cleaning, Problem};
use crate::cdr::image::{detect_image_format, protect_image, SupportedImageFormat};
use crate::cdr::text_encoding::to_utf8;
use crate::cdr::{sha256_hex, DRAWING_REMOVED};

const DEEPEST: usize = 64;

#[derive(Debug, Clone, PartialEq)]
enum Token<'a> {
    /// `(`, `)`, `,`, `;`, `=`, `$` for nothing, and `*` for something that follows from the rest
    Mark(u8),
    Word(&'a str),
    Text(Cow<'a, str>),
    Number(&'a str),
    Choice(&'a str),
    Record(&'a str),
    /// Hexadecimal digits, of which the first says how many bits of the second to leave out
    Bits(String),
}

struct Reader<'a> {
    text: &'a str,
    at: usize,
    remarks: u32,
}

/// What a backslash at the start of `rest` stands for, and how many bytes that takes. Many programs
/// write Windows paths with backslashes as they are, so one with no meaning is itself.
fn directive(rest: &str, page: &mut &'static Encoding) -> (String, usize) {
    let bytes = rest.as_bytes();
    let hex = |digits: usize| {
        let end = rest.find("\\X0\\")?;
        let code: String = rest[4..end].chars().filter(|c| !c.is_control()).collect();
        let is_code =
            code.len().is_multiple_of(digits) && code.bytes().all(|b| b.is_ascii_hexdigit());
        if !is_code {
            return None;
        }
        let numbers = code.as_bytes().chunks(digits).map(|number| {
            let number = std::str::from_utf8(number).unwrap_or_default();
            u32::from_str_radix(number, 16).unwrap_or(0xFFFD)
        });
        let said: String = match digits {
            4 => char::decode_utf16(numbers.map(|n| n as u16))
                .map(|c| c.unwrap_or('\u{FFFD}'))
                .collect(),
            _ => numbers
                .map(|n| char::from_u32(n).unwrap_or('\u{FFFD}'))
                .collect(),
        };
        Some((said, end + 4))
    };
    let known = match bytes {
        [_, b'\\', ..] => Some(("\\".to_string(), 2)),
        [_, b'N' | b'F', b'\\', ..] => Some((String::new(), 3)),
        [_, b'S', b'\\', letter @ 0x20..=0x7E, ..] => {
            Some((page.decode(&[letter | 0x80]).0.into_owned(), 4))
        }
        [_, b'P', letter @ b'A'..=b'I', b'\\', ..] => {
            let label = format!("iso-8859-{}", letter - b'A' + 1);
            *page = Encoding::for_label(label.as_bytes()).unwrap_or(encoding_rs::WINDOWS_1252);
            Some((String::new(), 4))
        }
        [_, b'X', b'\\', high, low, ..] => {
            let digit = |b: &u8| char::from(*b).to_digit(16);
            digit(high).zip(digit(low)).map(|(high, low)| {
                let code = char::from_u32(high * 16 + low).unwrap_or('\u{FFFD}');
                (code.to_string(), 5)
            })
        }
        [_, b'X', b'2', b'\\', ..] => hex(4),
        [_, b'X', b'4', b'\\', ..] => hex(8),
        _ => None,
    };
    known.unwrap_or_else(|| ("\\".to_string(), 1))
}

/// Write a text with nothing but plain letters, as every program can read it.
fn write_text(out: &mut String, text: &str) {
    out.push('\'');
    let mut code = "";
    for c in text.chars() {
        let needs = match c {
            ' '..='~' => "",
            '\u{0}'..='\u{FFFF}' => "\\X2\\",
            _ => "\\X4\\",
        };
        if needs != code {
            if !code.is_empty() {
                out.push_str("\\X0\\");
            }
            out.push_str(needs);
            code = needs;
        }
        // Writing to a text cannot fail.
        let _ = match (code, c) {
            ("", '\'') => write!(out, "''"),
            ("", '\\') => write!(out, "\\\\"),
            ("", c) => write!(out, "{c}"),
            ("\\X2\\", c) => write!(out, "{:04X}", u32::from(c)),
            (_, c) => write!(out, "{:08X}", u32::from(c)),
        };
    }
    if !code.is_empty() {
        out.push_str("\\X0\\");
    }
    out.push('\'');
}

fn write_tokens(out: &mut String, tokens: &[Token]) {
    for token in tokens {
        match token {
            Token::Mark(mark) => out.push(char::from(*mark)),
            Token::Word(word) | Token::Number(word) => out.push_str(word),
            Token::Text(text) => write_text(out, text),
            Token::Choice(choice) => {
                out.push('.');
                out.push_str(choice);
                out.push('.');
            }
            Token::Record(number) => {
                out.push('#');
                out.push_str(number);
            }
            Token::Bits(digits) => {
                out.push('"');
                out.push_str(digits);
                out.push('"');
            }
        }
    }
}

impl<'a> Reader<'a> {
    fn new(text: &'a str) -> Self {
        let text = text.trim_start_matches('\u{FEFF}');
        Reader {
            text,
            at: 0,
            remarks: 0,
        }
    }

    fn rest(&self) -> &'a str {
        &self.text[self.at..]
    }

    /// The place, for whoever has to find a mistake.
    fn damaged(&self, what: &str) -> Problem {
        let before = &self.text.as_bytes()[..self.at.min(self.text.len())];
        let line = before.iter().filter(|b| **b == b'\n').count() + 1;
        Problem::Damaged(format!("{what}, in line {line}"))
    }

    fn skip(&mut self) -> Result<(), Problem> {
        loop {
            let rest = self.rest();
            let trimmed = rest.trim_start_matches(|c: char| c.is_ascii_whitespace());
            self.at += rest.len() - trimmed.len();
            if let Some(remark) = trimmed.strip_prefix("/*") {
                let end = remark.find("*/");
                let end = end.ok_or_else(|| self.damaged("A remark has no end"))?;
                self.at += end + 4;
                self.remarks = self.remarks.saturating_add(1);
            } else if trimmed.starts_with("\\N\\") || trimmed.starts_with("\\F\\") {
                self.at += 3;
            } else {
                return Ok(());
            }
        }
    }

    fn take_while(&mut self, fits: impl Fn(u8) -> bool) -> &'a str {
        let rest = self.rest();
        let end = rest.bytes().position(|b| !fits(b)).unwrap_or(rest.len());
        self.at += end;
        &rest[..end]
    }

    fn next(&mut self) -> Result<Token<'a>, Problem> {
        self.skip()?;
        let rest = self.rest();
        let first = *rest
            .as_bytes()
            .first()
            .ok_or_else(|| self.damaged("The file is cut short"))?;
        Ok(match first {
            b'(' | b')' | b',' | b';' | b'=' | b'$' | b'*' => {
                self.at += 1;
                Token::Mark(first)
            }
            b'\'' => Token::Text(self.text()?),
            b'"' => {
                let end = rest[1..].find('"');
                let end = end.ok_or_else(|| self.damaged("A row of bits has no end"))?;
                let digits = rest[1..=end].chars().filter(|c| !c.is_ascii_whitespace());
                let digits: String = digits.collect();
                let is_whole = matches!(digits.as_bytes(), [b'0'..=b'3', hex @ ..]
                    if hex.iter().all(u8::is_ascii_hexdigit));
                if !is_whole {
                    return Err(self.damaged("A row of bits has other letters in it"));
                }
                self.at += end + 2;
                Token::Bits(digits)
            }
            b'#' => {
                self.at += 1;
                match self.take_while(|b| b.is_ascii_digit()) {
                    "" => return Err(self.damaged("A record has no number")),
                    number => Token::Record(number),
                }
            }
            b'.' if !matches!(rest.as_bytes().get(1), Some(b'0'..=b'9')) => {
                self.at += 1;
                let choice = self.take_while(|b| b.is_ascii_alphanumeric() || b == b'_');
                if choice.is_empty() || !self.rest().starts_with('.') {
                    return Err(self.damaged("A choice has no end"));
                }
                self.at += 1;
                Token::Choice(choice)
            }
            b'+' | b'-' | b'.' | b'0'..=b'9' => {
                let is_part =
                    |b: u8| b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'.' | b'E' | b'e');
                let number = self.take_while(is_part);
                match number.parse::<f64>() {
                    Ok(_) => Token::Number(number),
                    Err(_) => return Err(self.damaged("A number cannot be read")),
                }
            }
            b'!' | b'A'..=b'Z' | b'a'..=b'z' | b'_' => {
                let is_part = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'!' | b'_' | b'-');
                Token::Word(self.take_while(is_part))
            }
            _ => return Err(self.damaged("There is something that does not belong there")),
        })
    }

    fn text(&mut self) -> Result<Cow<'a, str>, Problem> {
        let rest = &self.rest()[1..];
        let ordinary = |b: u8| b != b'\'' && b != b'\\' && b >= b' ' && b != 0x7F;
        let mut at = rest.bytes().position(|b| !ordinary(b));
        let start = at.unwrap_or(rest.len());
        if rest[start..].starts_with('\'') && !rest[start + 1..].starts_with('\'') {
            self.at += start + 2;
            return Ok(Cow::Borrowed(&rest[..start]));
        }
        let mut said = rest[..start].to_string();
        let mut page = encoding_rs::WINDOWS_1252;
        while let Some(here) = at {
            let ahead = &rest[here..];
            let Some(c) = ahead.chars().next() else {
                break;
            };
            let length = match c {
                '\'' if ahead[1..].starts_with('\'') => {
                    said.push('\'');
                    2
                }
                '\'' => {
                    self.at += here + 2;
                    return Ok(Cow::Owned(said));
                }
                '\\' => {
                    let (meaning, length) = directive(ahead, &mut page);
                    said.push_str(&meaning);
                    length
                }
                // Lines are broken anywhere, also within words.
                c if c.is_control() => c.len_utf8(),
                c => {
                    said.push(c);
                    c.len_utf8()
                }
            };
            at = Some(here + length);
        }
        Err(self.damaged("A text has no end"))
    }

    fn expect(&mut self, mark: u8) -> Result<(), Problem> {
        match self.next()? {
            Token::Mark(found) if found == mark => Ok(()),
            _ => Err(self.damaged(&format!("There is no {:?}", char::from(mark)))),
        }
    }

    /// What is between two parentheses, of which the first was read already.
    fn values(&mut self) -> Result<Vec<Token<'a>>, Problem> {
        let mut all = vec![Token::Mark(b'(')];
        let mut depth = 1;
        loop {
            let token = self.next()?;
            let opened = all.last() == Some(&Token::Mark(b'('));
            let is_due = opened || all.last() == Some(&Token::Mark(b','));
            let fits = match &token {
                Token::Mark(b')') => opened || !is_due,
                Token::Mark(b',') => !is_due,
                Token::Mark(b';' | b'=') => false,
                _ => is_due,
            };
            if !fits {
                return Err(self.damaged("The values of a record cannot be read"));
            }
            if let Token::Word(word) = &token {
                check_word(word).map_err(|_| self.damaged("A name cannot be read"))?;
                all.push(token);
                self.expect(b'(')?;
                all.push(Token::Mark(b'('));
                depth += 1;
            } else {
                match token {
                    Token::Mark(b'(') => depth += 1,
                    Token::Mark(b')') => depth -= 1,
                    _ => {}
                }
                all.push(token);
            }
            if depth == 0 {
                return Ok(all);
            }
            if depth > DEEPEST {
                return Err(self.damaged("Lists are in too many others"));
            }
        }
    }
}

fn check_word(word: &str) -> Result<(), Problem> {
    let name = word.strip_prefix('!').unwrap_or(word);
    let is_name = name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    match is_name {
        true => Ok(()),
        false => Err("A name cannot be read".into()),
    }
}

/// Where each of the values starts and ends that stand side by side in a record.
fn sides(values: &[Token]) -> Vec<(usize, usize)> {
    let mut found = Vec::new();
    let mut depth = 0;
    let mut start = 1;
    for (at, token) in values.iter().enumerate() {
        match token {
            Token::Mark(b'(') => depth += 1,
            Token::Mark(b')') => depth -= 1,
            _ => {}
        }
        let is_end = depth == 0 || depth == 1 && *token == Token::Mark(b',');
        if is_end && at > start {
            found.push((start, at));
        }
        if is_end {
            start = at + 1;
        }
    }
    found
}

/// Take out what a record should not have.
fn settle(name: &str, values: &mut [Token], cleaning: &mut Cleaning) {
    let name = name.to_ascii_uppercase();
    if name == "IFCIMAGETEXTURE" {
        // Its last value is the address of the picture.
        if let Some(Token::Text(address)) = values.iter_mut().rev().nth(1) {
            if let Some(settled) = cleaning.loaded(address) {
                *address = Cow::Owned(settled);
            }
        }
    }
    if name == "IFCBLOBTEXTURE" {
        if let [.., Token::Text(format), Token::Mark(b','), Token::Bits(digits), _] = values {
            let (clean_format, clean) = clean_picture(digits, cleaning);
            *format = Cow::Borrowed(clean_format);
            *digits = format!("0{}", hex::encode_upper(clean));
        }
    }
    for value in values.iter_mut() {
        match value {
            Token::Text(text) => {
                if let Some(settled) = cleaning.without_way(text) {
                    *text = Cow::Owned(settled);
                }
            }
            // Colours of points are numbers. Everything else could be a file.
            Token::Bits(digits)
                if digits.len() > 1
                    && !matches!(name.as_str(), "IFCPIXELTEXTURE" | "IFCBLOBTEXTURE") =>
            {
                *digits = "0".to_string();
                cleaning.embedded = cleaning.embedded.saturating_add(1);
            }
            _ => {}
        }
    }
}

/// The picture in a building model, written again, or one that says that it was removed.
fn clean_picture(digits: &str, cleaning: &mut Cleaning) -> (&'static str, Vec<u8>) {
    let picture = digits
        .strip_prefix('0')
        .and_then(|hex| hex::decode(hex).ok());
    let picture = picture.unwrap_or_default();
    let format = detect_image_format(&picture, "").and_then(|(format, how)| {
        let name = match format {
            SupportedImageFormat::Jpeg => "JPG",
            SupportedImageFormat::Png => "PNG",
            SupportedImageFormat::Gif => "GIF",
            SupportedImageFormat::Bmp => "BMP",
            _ => return None,
        };
        Some((format, how, name))
    });
    const PLACE: &str = "picture in the model";
    if let Some((format, how, name)) = format {
        let (report, clean) = protect_image(
            &picture,
            format,
            how,
            format.mime(),
            "picture",
            "picture",
            &sha256_hex(&picture),
            cleaning.policy,
            cleaning.started,
        );
        cleaning.collector.note_allowed_qr_codes(&report, PLACE);
        if report.outcome != CdrOutcome::Disallowed {
            if let Some(clean) = clean {
                for mut item in report.sanitisation_items {
                    item.location = PLACE.to_string();
                    cleaning.collector.push_sanitisation_item(item);
                    cleaning.collector.modified = true;
                }
                return (name, clean);
            }
        }
    }
    cleaning.embedded = cleaning.embedded.saturating_add(1);
    ("PNG", DRAWING_REMOVED.to_vec())
}

pub(super) fn cleaned(bytes: &[u8], cleaning: &mut Cleaning) -> Result<Vec<u8>, Problem> {
    let converted;
    let text = match std::str::from_utf8(bytes) {
        Ok(text) => text,
        Err(_) => {
            converted = to_utf8(bytes).ok_or("The character set of the file is not known")?;
            &converted.0
        }
    };
    let mut reader = Reader::new(text);
    let mut out = String::with_capacity(text.len());
    let done = file(&mut reader, &mut out, cleaning);
    cleaning.hidden = cleaning.hidden.saturating_add(reader.remarks);
    done?;
    // Some programs end a file with the zero or the letter that once ended files on tapes.
    let after = reader.rest();
    if !after
        .trim_matches(['\0', '\u{1A}', ' ', '\r', '\n', '\t'])
        .is_empty()
    {
        cleaning.hidden = cleaning.hidden.saturating_add(1);
    }
    Ok(out.into_bytes())
}

fn file(reader: &mut Reader, out: &mut String, cleaning: &mut Cleaning) -> Result<(), Problem> {
    for word in ["ISO-10303-21", "HEADER"] {
        if reader.next()? != Token::Word(word) {
            return Err(reader.damaged("The file does not start as it should"));
        }
        reader.expect(b';')?;
        out.push_str(word);
        out.push_str(";\n");
    }
    header(reader, out, cleaning)?;
    let mut seen = HashSet::new();
    loop {
        match reader.next()? {
            Token::Word("DATA") => {
                out.push_str("DATA");
                match reader.next()? {
                    Token::Mark(b';') => {}
                    Token::Mark(b'(') => {
                        write_tokens(out, &reader.values()?);
                        reader.expect(b';')?;
                    }
                    _ => return Err(reader.damaged("A section does not start as it should")),
                }
                out.push_str(";\n");
                records(reader, out, cleaning, &mut seen)?;
            }
            Token::Word("END-ISO-10303-21") => {
                reader.expect(b';')?;
                out.push_str("END-ISO-10303-21;\n");
                return Ok(());
            }
            Token::Word("ANCHOR" | "REFERENCE") => {
                return Err("Parts of the model are in other files".into());
            }
            _ => return Err(reader.damaged("There is a section that is not known")),
        }
    }
}

fn header(reader: &mut Reader, out: &mut String, cleaning: &mut Cleaning) -> Result<(), Problem> {
    let mut has_schema = false;
    loop {
        let name = match reader.next()? {
            Token::Word("ENDSEC") => {
                reader.expect(b';')?;
                out.push_str("ENDSEC;\n");
                return match has_schema {
                    true => Ok(()),
                    false => Err(reader.damaged("The file does not say what it is")),
                };
            }
            Token::Word(name) => name,
            _ => return Err(reader.damaged("The start of the file cannot be read")),
        };
        reader.expect(b'(')?;
        let mut values = reader.values()?;
        reader.expect(b';')?;
        match name {
            "FILE_NAME" => {
                // Everything but the time: the name with its folder, people, and programs.
                let places = sides(&values);
                for (n, (start, end)) in places.into_iter().enumerate() {
                    for value in &mut values[start..end] {
                        if let Token::Text(text) = value {
                            if n != 1 && !text.trim().is_empty() {
                                cleaning.metadata = cleaning.metadata.saturating_add(1);
                                *text = Cow::Borrowed("");
                            }
                        }
                    }
                }
            }
            "FILE_DESCRIPTION" | "FILE_SCHEMA" | "FILE_POPULATION" | "SECTION_LANGUAGE"
            | "SECTION_CONTEXT" => has_schema |= name == "FILE_SCHEMA",
            // What other files belong to this one, and remarks that programs agreed on
            _ => {
                cleaning.hidden = cleaning.hidden.saturating_add(1);
                continue;
            }
        }
        settle(name, &mut values, cleaning);
        out.push_str(name);
        write_tokens(out, &values);
        out.push_str(";\n");
    }
}

fn records(
    reader: &mut Reader,
    out: &mut String,
    cleaning: &mut Cleaning,
    seen: &mut HashSet<u64>,
) -> Result<(), Problem> {
    loop {
        let number = match reader.next()? {
            Token::Word("ENDSEC") => {
                reader.expect(b';')?;
                out.push_str("ENDSEC;\n");
                return Ok(());
            }
            Token::Record(number) => number,
            _ => return Err(reader.damaged("There is no record where one should be")),
        };
        let as_number = number
            .parse()
            .map_err(|_| reader.damaged("The number of a record is too long"))?;
        // Programs do not agree on which of two to take.
        if !seen.insert(as_number) {
            return Err(reader.damaged(&format!("There are two records with the number {number}")));
        }
        cleaning.collector.object_count += 1;
        if seen.len().is_multiple_of(4096) {
            cleaning.in_time()?;
        }
        reader.expect(b'=')?;
        out.push('#');
        out.push_str(number);
        out.push('=');
        match reader.next()? {
            Token::Word(name) => record(name, reader, out, cleaning)?,
            // It can be several things at once.
            Token::Mark(b'(') => {
                out.push('(');
                loop {
                    match reader.next()? {
                        Token::Word(name) => record(name, reader, out, cleaning)?,
                        Token::Mark(b')') => break,
                        _ => return Err(reader.damaged("A record cannot be read")),
                    }
                }
                out.push(')');
            }
            _ => return Err(reader.damaged("A record cannot be read")),
        }
        reader.expect(b';')?;
        out.push_str(";\n");
    }
}

fn record(
    name: &str,
    reader: &mut Reader,
    out: &mut String,
    cleaning: &mut Cleaning,
) -> Result<(), Problem> {
    check_word(name).map_err(|_| reader.damaged("A name cannot be read"))?;
    reader.expect(b'(')?;
    let mut values = reader.values()?;
    settle(name, &mut values, cleaning);
    out.push_str(name);
    write_tokens(out, &values);
    Ok(())
}

/// Every text in the file, each in a line of its own. Also in a file that is damaged.
pub(super) fn texts(source: &str) -> String {
    let mut reader = Reader::new(source);
    let mut all = String::new();
    while reader.at < reader.text.len() {
        let rest = reader.rest();
        let Some(next) = rest.find(['\'', '/']) else {
            break;
        };
        reader.at += next;
        if rest[next..].starts_with('/') {
            let is_remark = rest[next..].starts_with("/*");
            let end = rest[next..].find("*/").filter(|_| is_remark);
            reader.at += end.map_or(1, |end| end + 2);
            continue;
        }
        match reader.text() {
            Ok(text) => {
                all.push_str(&text);
                all.push('\n');
            }
            Err(_) => reader.at += 1,
        }
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn letters_are_read_in_every_way_that_they_are_written() {
        for (written, meant) in [
            (r"'P\X2\00E400F6\X0\n'", "Päön"),
            (r"'\X\E4'", "ä"),
            (r"'\S\d'", "ä"),
            (r"'\S\''", "§"),
            (r"'\PB\\S\1'", "ą"),
            (r"'\X4\0001F600\X0\!'", "😀!"),
            (r"'\X2\D83DDE00\X0\'", "😀"),
            ("'it''s'", "it's"),
            ("'PROT\r\nEC\\N\\TED'", "PROTECTED"),
            (r"'C:\\a\\b'", r"C:\a\b"),
            (r"'C:\a\b'", r"C:\a\b"),
            (r"'\X2\00'", r"\X2\00"),
            ("'ä'", "ä"),
        ] {
            let mut reader = Reader::new(written);
            let text = reader.text().unwrap_or_else(|_| panic!("{written}"));
            assert_eq!(text, meant, "{written}");
            assert_eq!(reader.rest(), "", "{written}");
            let mut again = String::new();
            write_text(&mut again, meant);
            assert!(again.is_ascii());
            assert_eq!(Reader::new(&again).text().ok().unwrap(), meant);
        }
    }
}
