//! `winmail.dat`, in which Outlook packs the text and the attachments of a mail that is written in its
//! rich text format (TNEF). Other mail programs cannot open it.
//!
//! It is read as the mail that it stands for, so that everything that reads mails can read it.

use base64::{engine::general_purpose::STANDARD, Engine};
use encoding_rs::Encoding;

use crate::cdr::decode_compressed_rtf;
use crate::hidden_text::rtf_pieces;
use crate::outlook::encoding_of;
use crate::visible_text::page_in_rtf;

const MAGIC: [u8; 4] = [0x78, 0x9F, 0x3E, 0x22];
/// How many mails can be within each other.
const DEEPEST: usize = 4;
const MOST_PARTS: usize = 2_000;
const MOST_TEXT: usize = 64 << 20;

pub fn is_tnef(bytes: &[u8]) -> bool {
    bytes.starts_with(&MAGIC)
}

/// The mail that is in the file, as other programs write it. An error says why it cannot be read.
pub fn as_mail(bytes: &[u8]) -> Option<Result<Vec<u8>, String>> {
    is_tnef(bytes).then(|| Mail::read(bytes, 0).map(|mail| mail.to_mime()))
}

/// A mail and its attachments, or an attachment.
#[derive(Default)]
struct Mail {
    from: String,
    subject: String,
    page: Option<Vec<u8>>,
    rtf: Option<Vec<u8>>,
    plain: Option<String>,
    attachments: Vec<Attachment>,
}

#[derive(Default)]
struct Attachment {
    short_name: String,
    name: String,
    file: Option<Vec<u8>>,
    /// Another mail
    mail: Option<Box<Mail>>,
}

/// Reads numbers and pieces, and never past the end.
struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], String> {
        if length > self.0.len() {
            return Err("winmail.dat is cut short".to_string());
        }
        let (taken, rest) = self.0.split_at(length);
        self.0 = rest;
        Ok(taken)
    }

    fn u16(&mut self) -> Result<u16, String> {
        let bytes = self.take(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, String> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// Values start at every fourth byte.
    fn take_padded(&mut self, length: usize) -> Result<&'a [u8], String> {
        let taken = self.take(length)?;
        let gap = length.next_multiple_of(4) - length;
        self.take(gap.min(self.0.len()))?;
        Ok(taken)
    }
}

/// A value of Outlook with its kind and number.
struct Property<'a> {
    kind: u16,
    id: u16,
    value: &'a [u8],
}

fn properties(bytes: &[u8]) -> Result<Vec<Property<'_>>, String> {
    let mut input = Input(bytes);
    let mut all = Vec::new();
    for _ in 0..input.u32()? {
        let (kind, id) = (input.u16()?, input.u16()?);
        if id >= 0x8000 {
            // It has a name, which nothing here needs.
            input.take(16)?;
            match input.u32()? {
                0 => input.take(4)?,
                _ => {
                    let length = input.u32()? as usize;
                    input.take_padded(length)?
                }
            };
        }
        let is_list = kind & 0x1000 != 0;
        let kind = kind & !0x1000;
        let fixed = match kind {
            0x0002 | 0x0003 | 0x0004 | 0x000A | 0x000B => Some(4),
            0x0005 | 0x0006 | 0x0007 | 0x0014 | 0x0040 => Some(8),
            0x0048 => Some(16),
            0x001E | 0x001F | 0x000D | 0x0102 => None,
            _ => return Err("winmail.dat has a value of an unknown kind".to_string()),
        };
        let count = match is_list || fixed.is_none() {
            true => input.u32()?,
            false => 1,
        };
        for _ in 0..count {
            let length = match fixed {
                Some(length) => length,
                None => input.u32()? as usize,
            };
            let value = input.take_padded(length)?;
            if all.len() >= MOST_PARTS * 10 {
                return Err("winmail.dat has too many values".to_string());
            }
            all.push(Property { kind, id, value });
        }
    }
    Ok(all)
}

fn text_of(value: &[u8], kind: u16, encoding: &'static Encoding) -> String {
    let encoding = match kind {
        0x001F => encoding_rs::UTF_16LE,
        _ if std::str::from_utf8(value).is_ok() => encoding_rs::UTF_8,
        _ => encoding,
    };
    let text = encoding.decode_without_bom_handling(value).0;
    text.trim_end_matches('\0').to_string()
}

impl Mail {
    fn read(bytes: &[u8], depth: usize) -> Result<Self, String> {
        if depth > DEEPEST {
            return Err("winmail.dat has too many mails within each other".to_string());
        }
        let mut input = Input(bytes);
        input.take(6)?;
        let mut mail = Self::default();
        let mut encoding = encoding_rs::WINDOWS_1252;
        let mut parts = 0;
        while !input.0.is_empty() {
            parts += 1;
            if parts > MOST_PARTS * 10 || mail.attachments.len() > MOST_PARTS {
                return Err("winmail.dat has too many parts".to_string());
            }
            input.take(1)?;
            let id = input.u32()? & 0xFFFF;
            let length = input.u32()? as usize;
            let data = input.take(length)?;
            let sum = data
                .iter()
                .fold(0u16, |sum, b| sum.wrapping_add(u16::from(*b)));
            if input.u16()? != sum {
                return Err("winmail.dat is damaged".to_string());
            }
            let text = || text_of(data, 0x001E, encoding);
            match id {
                0x9007 => {
                    let page = Input(data).u32()?;
                    encoding = encoding_of(page);
                }
                0x8004 => mail.subject = text(),
                0x800C => mail.plain = Some(text()),
                0x9003 => mail.take_properties(data, encoding)?,
                // Everything that follows about an attachment is about this one.
                0x9002 => mail.attachments.push(Attachment::default()),
                0x8010 | 0x800F | 0x9005 => {
                    if mail.attachments.is_empty() {
                        mail.attachments.push(Attachment::default());
                    }
                    let Some(last) = mail.attachments.last_mut() else {
                        continue;
                    };
                    match id {
                        0x8010 => last.short_name = text(),
                        0x800F => last.file = Some(data.to_vec()),
                        _ => last.take_properties(data, encoding, depth)?,
                    }
                }
                _ => {}
            }
        }
        Ok(mail)
    }

    fn take_properties(&mut self, data: &[u8], encoding: &'static Encoding) -> Result<(), String> {
        for Property { kind, id, value } in properties(data)? {
            let text = || text_of(value, kind, encoding);
            match (id, kind) {
                (0x0037, 0x001E | 0x001F) => self.subject = text(),
                (0x0C1F | 0x5D01, 0x001E | 0x001F) if text().contains('@') => self.from = text(),
                (0x1000, 0x001E | 0x001F) => self.plain = Some(text()),
                (0x1013, 0x001E | 0x001F) => self.page = Some(text().into_bytes()),
                (0x1013, 0x0102) => self.page = Some(value.to_vec()),
                (0x1009, 0x0102) => {
                    let rtf = decode_compressed_rtf(value, MOST_TEXT);
                    let mut rtf = rtf.ok_or("The text of winmail.dat cannot be unpacked")?;
                    // Outlook marks its end with a zero.
                    while rtf.last() == Some(&0) {
                        rtf.pop();
                    }
                    self.rtf = Some(rtf);
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// The mail with a part for its text, and one for each attachment.
    fn to_mime(&self) -> Vec<u8> {
        let mut parts: Vec<Vec<u8>> = Vec::new();
        let mut add = |kind: &str, name: Option<&str>, content: &[u8]| {
            let place = match name {
                Some(name) => format!(
                    "Content-Disposition: attachment; filename*=UTF-8''{}\r\n",
                    urlencoding(name)
                ),
                None => String::new(),
            };
            let head =
                format!("Content-Type: {kind}\r\n{place}Content-Transfer-Encoding: base64\r\n\r\n");
            let packed = STANDARD.encode(content);
            let lines: Vec<&[u8]> = packed.as_bytes().chunks(76).collect();
            parts.push([head.as_bytes(), &lines.join(&b"\r\n"[..])].concat());
        };
        // The text comes in up to three forms. Outlook also keeps web pages in the form of RTF. Other
        // programs do not show RTF, so its words are written as text, and it comes along as a file.
        let rtf = self
            .rtf
            .as_deref()
            .map(|rtf| encoding_rs::WINDOWS_1252.decode(rtf).0);
        let page = self.page.clone();
        let page = page.or_else(|| page_in_rtf(rtf.as_deref()?).map(String::into_bytes));
        if let Some(page) = page {
            let kind = match std::str::from_utf8(&page) {
                Ok(_) => "text/html; charset=utf-8",
                Err(_) => "text/html; charset=windows-1252",
            };
            add(kind, None, &page);
        } else {
            let words = rtf.as_deref().map(|rtf| {
                let shown = rtf_pieces(rtf).into_iter().filter(|piece| !piece.is_hidden);
                shown.map(|piece| piece.text).collect::<String>()
            });
            let plain = words.filter(|words| !words.trim().is_empty());
            // A mail needs a part, even if there is nothing in it.
            let plain = plain
                .as_ref()
                .or(self.plain.as_ref())
                .map_or("", String::as_str);
            add("text/plain; charset=utf-8", None, plain.as_bytes());
            if let Some(rtf) = self.rtf.as_deref() {
                add("application/rtf", Some("message.rtf"), rtf.trim_ascii_end());
            }
        }
        for (number, attachment) in self.attachments.iter().enumerate() {
            let name = [&attachment.name, &attachment.short_name];
            let name = name.into_iter().find(|name| !name.trim().is_empty());
            let name = name.map_or(format!("attachment {}", number + 1), |name| {
                name.trim().to_string()
            });
            match (&attachment.mail, &attachment.file) {
                (Some(mail), _) => {
                    let name = match name.to_ascii_lowercase().ends_with(".eml") {
                        true => name,
                        false => format!("{name}.eml"),
                    };
                    add("application/octet-stream", Some(&name), &mail.to_mime());
                }
                (None, Some(file)) => add("application/octet-stream", Some(&name), file),
                (None, None) => {}
            }
        }
        // Nothing in Base64 looks like it, as it has a hyphen.
        let boundary = "gantry-winmail";
        let subject = one_line(&self.subject);
        let mut out = String::new();
        if !self.from.is_empty() {
            out += &format!(
                "From: {}\r\n",
                one_line(&self.from).replace(|c: char| !c.is_ascii(), "?")
            );
        }
        out += &format!("Subject: =?utf-8?B?{}?=\r\n", STANDARD.encode(&subject));
        out += &format!(
            "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n"
        );
        let mut out = out.into_bytes();
        for part in parts {
            out.extend(format!("--{boundary}\r\n").as_bytes());
            out.extend(part);
            out.extend(b"\r\n");
        }
        out.extend(format!("--{boundary}--\r\n").as_bytes());
        out
    }
}

fn one_line(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(500).collect()
}

fn urlencoding(name: &str) -> String {
    let bytes = one_line(name).into_bytes();
    let letters = bytes.iter().map(|b| match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_' => char::from(*b).to_string(),
        _ => format!("%{b:02X}"),
    });
    letters.collect()
}

impl Attachment {
    fn take_properties(
        &mut self,
        data: &[u8],
        encoding: &'static Encoding,
        depth: usize,
    ) -> Result<(), String> {
        for Property { kind, id, value } in properties(data)? {
            let text = || text_of(value, kind, encoding);
            match (id, kind) {
                (0x3707, 0x001E | 0x001F) => self.name = text(),
                (0x3704 | 0x3001, 0x001E | 0x001F) if self.short_name.is_empty() => {
                    self.short_name = text();
                }
                (0x3701, 0x0102) => self.file = Some(value.to_vec()),
                // The kind of the object comes first. A mail is one of these files again.
                (0x3701, 0x000D) => {
                    let object = value.get(16..).unwrap_or_default();
                    if is_tnef(object) {
                        self.mail = Some(Box::new(Mail::read(object, depth + 1)?));
                    } else {
                        self.file = Some(object.to_vec());
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}
