//! DXF, in which AutoCAD and most other programs exchange drawings. A file is a list of pairs of
//! lines: a number that says what comes, and the value. Every object starts with a pair of number 0.

use std::collections::HashSet;

use super::{solid, Cleaning, Problem};

const BINARY: &[u8] = b"AutoCAD Binary DXF";

#[derive(Debug, Clone, Copy, PartialEq)]
struct Pair<'a> {
    code: u16,
    value: &'a [u8],
}

/// The pairs of a file, one after the other.
struct Pairs<'a> {
    bytes: &'a [u8],
    at: usize,
    line: usize,
    remarks: u32,
}

impl<'a> Pairs<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        let start = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
            3
        } else {
            0
        };
        Pairs {
            bytes,
            at: start,
            line: 0,
            remarks: 0,
        }
    }

    fn damaged(&self, what: &str) -> Problem {
        Problem::Damaged(format!("{what}, in line {}", self.line))
    }

    fn line(&mut self) -> Option<&'a [u8]> {
        let rest = self.bytes.get(self.at..).filter(|rest| !rest.is_empty())?;
        let end = rest.iter().position(|b| *b == b'\n').unwrap_or(rest.len());
        self.at += end + 1;
        self.line += 1;
        let line = &rest[..end];
        Some(line.strip_suffix(b"\r").unwrap_or(line))
    }

    /// The next pair that is not a remark, or `None` at the end.
    fn next(&mut self) -> Result<Option<Pair<'a>>, Problem> {
        loop {
            let Some(code) = self.line() else {
                return Ok(None);
            };
            let digits = code.trim_ascii();
            if digits.is_empty() && self.at >= self.bytes.len() {
                return Ok(None);
            }
            let code = std::str::from_utf8(digits).ok();
            let code = code.and_then(|digits| digits.parse().ok());
            let code: u16 = code.ok_or_else(|| self.damaged("The number of a value is missing"))?;
            let value = self.line();
            let value = value.ok_or_else(|| self.damaged("The file is cut short"))?;
            if code != 999 {
                return Ok(Some(Pair { code, value }));
            }
            self.remarks = self.remarks.saturating_add(1);
        }
    }
}

#[derive(Debug, PartialEq)]
enum Meaning {
    Text,
    Number,
    /// The number of an object, with which others name it
    Handle,
    Binary,
}

fn meaning_of(code: u16) -> Option<Meaning> {
    Some(match code {
        5 | 105 | 320..=369 | 390..=399 | 480 | 481 | 1005 => Meaning::Handle,
        310..=319 | 1004 => Meaning::Binary,
        0..=9 | 100..=104 | 300..=309 | 410..=419 | 430..=439 | 470..=479 | 1000..=1009 => {
            Meaning::Text
        }
        10..=99 | 110..=299 | 370..=389 | 400..=409 | 420..=429 | 440..=469 | 1010..=1071 => {
            Meaning::Number
        }
        _ => return None,
    })
}

fn is_number(value: &[u8]) -> bool {
    let value = std::str::from_utf8(value).unwrap_or_default();
    value.parse::<f64>().is_ok_and(f64::is_finite)
}

fn is_hex(value: &[u8]) -> bool {
    value.iter().all(u8::is_ascii_hexdigit)
}

/// A piece of a file: an object, or the start or the end of a section.
struct Object<'a> {
    kind: &'a str,
    pairs: Vec<Pair<'a>>,
}

impl<'a> Object<'a> {
    fn first(&self, code: u16) -> Option<&'a [u8]> {
        let found = self.pairs.iter().find(|pair| pair.code == code)?;
        Some(found.value.trim_ascii())
    }
}

struct Objects<'a> {
    pairs: Pairs<'a>,
    next: Option<Pair<'a>>,
}

impl<'a> Objects<'a> {
    fn new(bytes: &'a [u8]) -> Result<Self, Problem> {
        let mut pairs = Pairs::new(bytes);
        let next = pairs.next()?;
        Ok(Objects { pairs, next })
    }

    fn next(&mut self) -> Result<Option<Object<'a>>, Problem> {
        let Some(start) = self.next.take() else {
            return Ok(None);
        };
        let kind = std::str::from_utf8(start.value.trim_ascii()).ok();
        let is_name = |name: &&str| {
            let is_part = |b: u8| b.is_ascii_graphic();
            !name.is_empty() && name.len() <= 255 && name.bytes().all(is_part)
        };
        let kind = kind.filter(|_| start.code == 0).filter(is_name);
        let kind = kind.ok_or_else(|| self.pairs.damaged("There is no object"))?;
        let mut object = Object {
            kind,
            pairs: Vec::new(),
        };
        // Nothing comes after the end.
        if kind == "EOF" {
            return Ok(Some(object));
        }
        while let Some(pair) = self.pairs.next()? {
            if pair.code == 0 {
                self.next = Some(pair);
                break;
            }
            object.pairs.push(pair);
        }
        Ok(Some(object))
    }
}

/// Objects that hold files or data of other programs, and macros. None of them can be checked.
fn is_foreign(kind: &str) -> bool {
    matches!(
        kind,
        "OLE2FRAME" | "OLEFRAME" | "ACAD_PROXY_ENTITY" | "ACAD_PROXY_OBJECT" | "VBA_PROJECT"
    )
}

fn is_solid(kind: &str) -> bool {
    matches!(kind, "3DSOLID" | "BODY" | "REGION") || kind.ends_with("SURFACE")
}

/// Objects whose texts are read on the drawing, whatever they look like.
fn shows_text(kind: &str) -> bool {
    matches!(
        kind,
        "TEXT"
            | "MTEXT"
            | "ATTRIB"
            | "ATTDEF"
            | "DIMENSION"
            | "MULTILEADER"
            | "MLEADER"
            | "ACAD_TABLE"
            | "TABLECONTENT"
            | "TOLERANCE"
            | "ARCALIGNEDTEXT"
            | "RTEXT"
    )
}

/// Objects that name a file which is loaded together with the drawing.
fn loads_a_file(object: &Object) -> bool {
    match object.kind {
        // A block of its own, or one that is another drawing
        "BLOCK" => object.first(70).is_some_and(|flags| {
            let flags = std::str::from_utf8(flags).ok().and_then(|f| f.parse().ok());
            flags.is_some_and(|flags: i64| flags & 0b1100 != 0)
        }),
        "DATALINK" | "POINTCLOUD" | "LIGHT" | "MATERIAL" | "STYLE" | "SHAPE" => true,
        kind => kind.ends_with("DEF") || kind.ends_with("DEFINITION") || kind.ends_with("DEF_EX"),
    }
}

struct Writer<'c, 'p> {
    out: Vec<u8>,
    cleaning: &'c mut Cleaning<'p>,
    /// The numbers of objects that go
    gone: HashSet<Vec<u8>>,
}

pub(super) fn cleaned(bytes: &[u8], cleaning: &mut Cleaning) -> Result<Vec<u8>, Problem> {
    if bytes.starts_with(BINARY) {
        return Err("This is a binary DXF file. Save the drawing as an ordinary DXF file".into());
    }
    let mut gone = HashSet::new();
    let mut objects = Objects::new(bytes)?;
    while let Some(object) = objects.next()? {
        if is_foreign(object.kind) {
            gone.extend(object.first(5).map(<[u8]>::to_ascii_uppercase));
        }
    }
    cleaning.in_time()?;
    let mut writer = Writer {
        out: Vec::with_capacity(bytes.len()),
        cleaning,
        gone,
    };
    let mut objects = Objects::new(bytes)?;
    let mut section: Option<&str> = None;
    let mut is_empty = true;
    let mut count = 0_usize;
    loop {
        let object = objects.next()?;
        let object = object.ok_or_else(|| objects.pairs.damaged("The file is cut short"))?;
        count += 1;
        if count.is_multiple_of(4096) {
            writer.cleaning.in_time()?;
        }
        match (object.kind, section) {
            ("SECTION", None) => {
                let name = object
                    .first(2)
                    .and_then(|name| std::str::from_utf8(name).ok());
                let name = name.ok_or_else(|| objects.pairs.damaged("A section has no name"))?;
                section = Some(name);
                is_empty &= !is_section(name);
                if name == "HEADER" {
                    writer.settings(&object)?;
                } else if is_section(name) {
                    writer.object(&object)?;
                } else {
                    writer.cleaning.hidden = writer.cleaning.hidden.saturating_add(1);
                }
            }
            ("ENDSEC", Some(name)) => {
                section = None;
                if is_section(name) {
                    writer.object(&object)?;
                }
            }
            ("EOF", None) => {
                writer.pair(0, b"EOF");
                break;
            }
            ("SECTION" | "ENDSEC" | "EOF", _) => {
                return Err(objects.pairs.damaged("A section has no end or no start"));
            }
            (_, Some("ACDSDATA")) => writer.solid(&object)?,
            // A small picture of the drawing, and sections that no version of the format knows
            (_, Some(name)) if !is_section(name) => {}
            (kind, Some(_)) if is_foreign(kind) => {
                let count = match kind {
                    "VBA_PROJECT" => &mut writer.cleaning.macros,
                    _ => &mut writer.cleaning.embedded,
                };
                *count = count.saturating_add(1);
            }
            (_, Some(_)) => writer.object(&object)?,
            (_, None) => return Err(objects.pairs.damaged("An object is in no section")),
        }
    }
    if is_empty {
        return Err("There is nothing in the drawing".into());
    }
    writer.cleaning.collector.object_count = count;
    let pairs = objects.pairs;
    let after = pairs.bytes.get(pairs.at..).unwrap_or_default();
    let has_more = after
        .iter()
        .any(|b| !b.is_ascii_whitespace() && !matches!(b, 0 | 0x1A));
    let hidden = pairs.remarks.saturating_add(u32::from(has_more));
    writer.cleaning.hidden = writer.cleaning.hidden.saturating_add(hidden);
    Ok(writer.out)
}

fn is_section(name: &str) -> bool {
    matches!(
        name,
        "HEADER" | "CLASSES" | "TABLES" | "BLOCKS" | "ENTITIES" | "OBJECTS" | "ACDSDATA"
    )
}

/// Work on a value as text. The character set may be any, so bytes that are not UTF-8 stand for the
/// first 256 letters, and are written as they were.
fn changed(value: &[u8], change: impl FnOnce(&str) -> Option<String>) -> Option<Vec<u8>> {
    match std::str::from_utf8(value) {
        Ok(text) => change(text).map(String::into_bytes),
        Err(_) => {
            let text: String = value.iter().map(|b| char::from(*b)).collect();
            change(&text).map(|text| text.chars().map(|c| c as u8).collect())
        }
    }
}

impl Writer<'_, '_> {
    fn pair(&mut self, code: u16, value: &[u8]) {
        self.out.extend(format!("{code:>3}\n").as_bytes());
        // Programs write a tab or a break as `^I` or `^J`, so other signs have no meaning.
        self.out
            .extend(value.iter().filter(|b| **b >= b' ' || **b == b'\t'));
        self.out.push(b'\n');
    }

    /// Write a pair if its value is of the kind that its number says.
    fn checked(&mut self, kind: &str, code: u16, value: &[u8]) -> Result<(), Problem> {
        let damaged = |what: &str| {
            let value = String::from_utf8_lossy(&value[..value.len().min(40)]);
            Problem::Damaged(format!(
                "{what} in {kind} cannot be read: {code}, {value:?}"
            ))
        };
        let trimmed = value.trim_ascii();
        match meaning_of(code).ok_or_else(|| damaged("A value"))? {
            Meaning::Text => self.pair(code, value),
            Meaning::Number if is_number(trimmed) => self.pair(code, trimmed),
            Meaning::Number => return Err(damaged("A number")),
            Meaning::Handle if is_hex(trimmed) => self.pair(code, trimmed),
            Meaning::Handle => return Err(damaged("The number of an object")),
            Meaning::Binary => return Err(damaged("Data")),
        }
        Ok(())
    }

    /// The settings at the start, each of which is a name and its values.
    fn settings(&mut self, section: &Object) -> Result<(), Problem> {
        self.pair(0, b"SECTION");
        let mut pairs = section.pairs.iter();
        for pair in pairs.by_ref().take(1) {
            self.checked("HEADER", pair.code, pair.value)?;
        }
        let mut name: &[u8] = b"";
        for pair in pairs {
            if pair.code == 9 {
                name = pair.value.trim_ascii();
            }
            match name {
                // The names and values that the author of the drawing thought of
                b"$CUSTOMPROPERTYTAG" | b"$CUSTOMPROPERTY" => {
                    self.cleaning.metadata = self.cleaning.metadata.saturating_add(1);
                    continue;
                }
                b"$LASTSAVEDBY" | b"$AUTHOR" | b"$TITLE" | b"$SUBJECT" | b"$KEYWORDS"
                | b"$COMMENTS" | b"$REVISIONNUMBER" | b"$PROJECTNAME" | b"$HYPERLINKBASE"
                    if pair.code != 9 && !pair.value.trim_ascii().is_empty() =>
                {
                    self.cleaning.metadata = self.cleaning.metadata.saturating_add(1);
                    self.checked("HEADER", pair.code, b"")?;
                }
                _ => self.settled("HEADER", *pair, false)?,
            }
        }
        Ok(())
    }

    /// Write a pair, with a file in a folder as the name of the file.
    fn settled(&mut self, kind: &str, pair: Pair, is_loaded: bool) -> Result<(), Problem> {
        let cleaning = &mut *self.cleaning;
        let is_text = meaning_of(pair.code) == Some(Meaning::Text);
        let settled = is_text.then(|| {
            changed(pair.value, |text| match is_loaded {
                true => cleaning.loaded(text),
                false => cleaning.without_way(text),
            })
        });
        match settled.flatten() {
            Some(settled) => self.checked(kind, pair.code, &settled),
            None => self.checked(kind, pair.code, pair.value),
        }
    }

    fn object(&mut self, object: &Object) -> Result<(), Problem> {
        let kind = object.kind;
        self.pair(0, kind.as_bytes());
        let is_loaded = loads_a_file(object);
        let is_dictionary = kind == "DICTIONARY" || kind == "ACDBDICTIONARYWDFLT";
        // The title and the author, in drawings of AutoCAD 2000 to 2002
        let is_about = kind == "XRECORD" && object.first(1) == Some(b"DWGPROPS COOKIE");
        let mut has_data = false;
        let mut names: HashSet<Vec<u8>> = HashSet::new();
        // Small pictures of a block, or of an object for programs that do not know it
        let mut is_picture = kind == "BLOCK_RECORD";
        let mut pairs = object.pairs.iter().peekable();
        while let Some(pair) = pairs.next() {
            let next = pairs.peek();
            let is_binary = |pair: &Pair| meaning_of(pair.code) == Some(Meaning::Binary);
            // How long the data is that comes next, which goes with it
            if matches!(pair.code, 92 | 160) && next.is_some_and(|next| is_binary(next)) {
                is_picture = true;
                continue;
            }
            if is_binary(pair) {
                has_data |= !pair.value.trim_ascii().is_empty();
                continue;
            }
            if is_dictionary && pair.code == 3 {
                let named = next.filter(|next| matches!(next.code, 350 | 360));
                let named = named.map(|next| next.value.trim_ascii().to_ascii_uppercase());
                if named.is_some_and(|handle| self.gone.contains(&handle)) {
                    pairs.next();
                    continue;
                }
                // Programs name an entry after its file, with the way to it. Names have to differ.
                let settled = changed(pair.value, |text| self.cleaning.loaded(text));
                let mut name = settled.unwrap_or_else(|| pair.value.to_vec());
                let short = name.clone();
                for n in 2.. {
                    if names.insert(name.trim_ascii().to_ascii_uppercase()) {
                        break;
                    }
                    name = [&short, format!(" ({n})").as_bytes()].concat();
                }
                self.checked(kind, pair.code, &name)?;
                continue;
            }
            if is_about
                && meaning_of(pair.code) == Some(Meaning::Text)
                && pair.code != 100
                && pair.value.trim_ascii() != b"DWGPROPS COOKIE"
            {
                let is_empty = matches!(pair.value.trim_ascii(), b"" | b"=");
                self.cleaning.metadata += u32::from(!is_empty);
                let empty: &[u8] = if pair.code >= 300 { b"=" } else { b"" };
                self.checked(kind, pair.code, empty)?;
                continue;
            }
            if is_solid(kind) && matches!(pair.code, 1 | 3) {
                if !solid::is_sound_line(pair.value) {
                    return Err("A solid in the drawing cannot be read".into());
                }
                self.pair(pair.code, pair.value);
                continue;
            }
            if shows_text(kind) && pair.code < 1000 {
                self.checked(kind, pair.code, pair.value)?;
                continue;
            }
            self.settled(kind, *pair, is_loaded)?;
        }
        if has_data {
            let count = match is_picture {
                true => &mut self.cleaning.hidden,
                false => &mut self.cleaning.embedded,
            };
            *count = count.saturating_add(1);
        }
        Ok(())
    }

    /// The solids of drawings since AutoCAD 2013, which are in a section of their own.
    fn solid(&mut self, object: &Object) -> Result<(), Problem> {
        let has_data = object.pairs.iter().any(|pair| pair.code == 310);
        if object.kind != "ACDSRECORD" || !has_data {
            return self.object(object);
        }
        // What the data is comes right before it.
        let name = object.pairs.iter().rfind(|pair| pair.code == 2);
        let is_solid = name.is_some_and(|name| name.value.trim_ascii() == b"ASM_Data");
        if !is_solid {
            // A small picture of the drawing
            self.cleaning.hidden = self.cleaning.hidden.saturating_add(1);
            return Ok(());
        }
        let digits = object.pairs.iter().filter(|pair| pair.code == 310);
        let digits: Vec<u8> = digits
            .flat_map(|pair| pair.value.trim_ascii())
            .copied()
            .collect();
        let data = hex::decode(&digits).unwrap_or_default();
        let length = object.first(94).and_then(|n| std::str::from_utf8(n).ok());
        let length = length.and_then(|n| n.parse().ok());
        if length != Some(data.len()) || !solid::is_sound(&data) {
            return Err("A solid in the drawing cannot be read".into());
        }
        self.pair(0, object.kind.as_bytes());
        for pair in object.pairs.iter().filter(|pair| pair.code != 310) {
            self.checked(object.kind, pair.code, pair.value)?;
        }
        let digits = hex::encode_upper(&data);
        for line in digits.as_bytes().chunks(254) {
            self.pair(310, line);
        }
        Ok(())
    }
}

/// The texts of a drawing without the codes in them, each in a line of its own. Also from a file
/// that is damaged further on.
pub(super) fn texts(source: &str) -> String {
    let mut all = String::new();
    let Ok(mut objects) = Objects::new(source.as_bytes()) else {
        return all;
    };
    while let Ok(Some(object)) = objects.next() {
        let has_formats = matches!(
            object.kind,
            "MTEXT" | "ATTRIB" | "ATTDEF" | "MULTILEADER" | "DIMENSION" | "ACAD_TABLE"
        );
        let mut said = String::new();
        for pair in &object.pairs {
            if meaning_of(pair.code) != Some(Meaning::Text) {
                continue;
            }
            let value = String::from_utf8_lossy(pair.value);
            said.push_str(&value);
            // Long texts come in pieces, of which the last has another number.
            if pair.code == 3 && has_formats || pair.code == 303 {
                continue;
            }
            let is_coded = said.contains(['\\', '%', '^', '{']);
            if is_coded || said.len() > value.len() {
                all.push_str(&shown(&said));
                all.push('\n');
            }
            said.clear();
        }
        if !said.is_empty() {
            all.push_str(&shown(&said));
            all.push('\n');
        }
    }
    all
}

/// What a text shows: without what fonts, colours, and sizes it has.
fn shown(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let bytes = rest.as_bytes();
        let length = match bytes {
            [b'{' | b'}', ..] => 1,
            [b'\\', b'U', b'+', ..] => match rest.get(3..7).and_then(from_hex) {
                Some(letter) => {
                    out.push(letter);
                    7
                }
                None => 1,
            },
            [b'\\', b'P' | b'N' | b'X' | b'n', ..] => {
                out.push('\n');
                2
            }
            [b'\\', b'~', ..] => {
                out.push(' ');
                2
            }
            [b'\\', sign @ (b'\\' | b'{' | b'}'), ..] => {
                out.push(char::from(*sign));
                2
            }
            [b'\\', b'L' | b'l' | b'O' | b'o' | b'K' | b'k', ..] => 2,
            // One text above another
            [b'\\', b'S', ..] => {
                let end = rest.find(';').unwrap_or(rest.len());
                out.push_str(&rest[2..end].replace(['^', '#'], "/"));
                (end + 1).min(rest.len())
            }
            [b'\\', b'A' | b'C' | b'c' | b'F' | b'f' | b'H' | b'Q' | b'T' | b'W' | b'p', ..] => {
                rest.find(';').map_or(2, |end| end + 1)
            }
            // `%%u` is a line under the text, `%%d` a degree, and `%%065` the letter with this number.
            [b'%', b'%', b'0'..=b'9', b'0'..=b'9', b'0'..=b'9', ..] => {
                let letter = rest[2..5].parse().ok().and_then(char::from_u32);
                out.extend(letter);
                5
            }
            [b'%', b'%', sign, ..] if sign.is_ascii() => {
                match sign.to_ascii_lowercase() {
                    b'd' => out.push('°'),
                    b'p' => out.push('±'),
                    b'c' => out.push('⌀'),
                    b'%' => out.push('%'),
                    _ => {}
                }
                3
            }
            [b'^', b'I' | b'J' | b'M', ..] => {
                out.push('\n');
                2
            }
            _ => {
                out.push(c);
                c.len_utf8()
            }
        };
        rest = &rest[length..];
    }
    out
}

fn from_hex(digits: &str) -> Option<char> {
    let is_hex = digits.bytes().all(|b| b.is_ascii_hexdigit());
    let number = u32::from_str_radix(digits, 16).ok().filter(|_| is_hex)?;
    char::from_u32(number)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_is_read_without_its_codes() {
        for (text, meant) in [
            (r"{\fArial|b1|i0;PROT}\C1;ECTED", "PROTECTED"),
            (r"PROT\H2.5x;ECTED", "PROTECTED"),
            (r"\U+0050ROTECTED", "PROTECTED"),
            (r"%%uPROT%%uECTED", "PROTECTED"),
            (r"%%080ROTECTED", "PROTECTED"),
            (r"One\PTwo\~three", "One\nTwo three"),
            (r"\S1/2; m 90%%d \\ \{a\}", "1/2 m 90° \\ {a}"),
            (r"\", "\\"),
            ("%%", "%%"),
            (r"\Sä", "ä"),
            (r"\U+00", "U+00"),
        ] {
            assert_eq!(shown(text), meant, "{text}");
        }
    }
}
