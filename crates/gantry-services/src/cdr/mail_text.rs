//! The plain text of a mail, without what a terminal acts on, what hides text, and what changes its order.
//!
//! Mails come in many alphabets, and their labels are often missing or wrong. So a text stays as it is, down to
//! the last byte, unless something is found in it. Then only that goes. It is written as UTF-8 only if a
//! program that believes the label would find it in another alphabet.

use encoding_rs::{Encoding, REPLACEMENT, UTF_16BE, UTF_16LE, UTF_8, WINDOWS_1252};

use super::calendar_text::strip_ansi_and_invisible;

pub(super) struct Cleaned {
    pub body: Vec<u8>,
    /// How many characters changed the order of others, were not seen, or were codes for a terminal
    pub counts: (u32, u32, u32),
    /// Whether it is in UTF-8 now, and was in something else
    pub is_utf8: bool,
}

/// `None` if there is nothing to take out.
pub(super) fn without_unseen(body: &[u8], charset: Option<&str>) -> Option<Cleaned> {
    let mut clean = look_once(body, charset)?;
    // Without a code at its start, a text can begin with the mark of UTF-16, and be another one.
    for _ in 0..4 {
        let charset = if clean.is_utf8 {
            Some("utf-8")
        } else {
            charset
        };
        let Some(next) = look_once(&clean.body, charset) else {
            break;
        };
        clean = Cleaned {
            body: next.body,
            counts: added(clean.counts, next.counts),
            is_utf8: clean.is_utf8 || next.is_utf8,
        };
    }
    Some(clean)
}

fn look_once(body: &[u8], charset: Option<&str>) -> Option<Cleaned> {
    let label = charset.unwrap_or_default().trim().to_ascii_lowercase();
    let is_ascii = label.contains("ascii") || label.contains("x3.4");
    // The alphabets that the standard for browsers knows but does not read come as `REPLACEMENT`.
    let known = Encoding::for_label(label.as_bytes());
    let known = known.filter(|it| *it != REPLACEMENT && !is_ascii);

    let mark = [(&[0xFF, 0xFE], UTF_16LE), (&[0xFE, 0xFF], UTF_16BE)];
    let mark = mark.into_iter().find(|(mark, _)| body.starts_with(*mark));
    let is_wide = |it: &&Encoding| *it == UTF_16LE || *it == UTF_16BE;
    let labelled = known.filter(is_wide);
    // Two bytes for each letter. Without a mark, and without the zeros of spaces and line ends, the label is
    // wrong. With a mark and another label, two programs read two texts, so it is written as one.
    let start = if mark.is_some() { 2 } else { 0 };
    let wide = mark.map(|it| it.1).or(labelled);
    let is_sure = body.contains(&0) || (mark.is_some() && labelled.is_some());
    if let Some(encoding) = wide.filter(|_| is_sure) {
        let (text, counts) = stripped(&encoding.decode_without_bom_handling(&body[start..]).0);
        // Programs that follow the label read the bytes the other way around.
        let is_turned = match encoding == UTF_16LE {
            true => label.ends_with("be"),
            false => label.ends_with("le"),
        };
        let is_found = counts != (0, 0, 0) || labelled.is_none() || (is_turned && mark.is_some());
        return is_found.then_some(Cleaned {
            body: text.into_bytes(),
            counts,
            is_utf8: true,
        });
    }
    // Without a mark and zeros, it can be so or be a wrong label, and nobody can tell. Looking at single bytes
    // would take letters away.
    if labelled.is_some() && std::str::from_utf8(body).is_err() {
        return None;
    }
    let known = known.filter(|it| !is_wide(it));

    // Old Japanese, Chinese, and Korean mails change between alphabets with the character that starts a
    // terminal code, and do not always say so.
    let is_change = |at: usize| matches!(body.get(at + 1..at + 3), Some([b'$', _] | b"(I"));
    let mut places = (0..body.len()).filter(|at| body[*at] == 0x1B && is_change(*at));
    let can_shift = known != Some(UTF_8) || body.is_ascii();
    let is_shifted = can_shift && (label.contains("2022") || places.any(|at| is_shift(body, at)));
    let (rest, codes) = without_codes(body, is_shifted);
    // Only a label for such an alphabet makes the rest of them mean nothing.
    let is_known_shift = label.contains("2022");
    let other = known.filter(|it| *it != UTF_8 && !is_known_shift);

    if let (None, false, Ok(text)) = (other, is_shifted, std::str::from_utf8(&rest)) {
        return finish(stripped(text), codes, false);
    }
    let (rest, (bidi, invisible, more)) = without_unseen_bytes(&rest);
    let counts = (bidi, invisible, codes + more);
    let as_utf8 = std::str::from_utf8(&rest).ok();
    let Some(encoding) = other else {
        // Without what made it unclear, it can be good UTF-8.
        if let (false, true, Some(text)) = (is_shifted, counts != (0, 0, 0), as_utf8) {
            let (text, more) = stripped(text);
            return finish((text, added(counts, more)), 0, false);
        }
        return finish_bytes(rest, counts);
    };
    let text = encoding.decode_without_bom_handling(&rest).0;
    // Some programs take this sign of Windows for the start of a code, because the label is not the one of
    // Windows.
    let is_misread = encoding == WINDOWS_1252 && !label.contains("1252") && has_sequence(&rest);
    if !is_misread && !has_unseen(&text) {
        return finish_bytes(rest, counts);
    }
    // The label is wrong, and only a program that believes it finds something.
    if let Some(text) = as_utf8.filter(|text| !text.is_ascii()) {
        let (text, more) = stripped(text);
        return Some(Cleaned {
            body: text.into_bytes(),
            counts: added(counts, more),
            is_utf8: true,
        });
    }
    // One byte for each letter, so the start of a code can go alone. The rest stays as it is, because this can
    // be good text of Windows under another label.
    if encoding.is_single_byte() && !text.contains(is_unseen) {
        let (rest, starts) = without_starts(rest);
        return finish_bytes(rest, added(counts, (0, 0, starts)));
    }
    // The bytes that mean nothing in this alphabet would be taken for codes in UTF-8.
    let is_control = |c: char| matches!(c, '\u{80}'..='\u{9F}');
    let (text, sequences) = without_sequences(&text);
    let (clean, more) = stripped(&text.replace(is_control, "\u{FFFD}"));
    Some(Cleaned {
        body: clean.into_bytes(),
        counts: added(added(counts, more), (0, 0, sequences)),
        is_utf8: true,
    })
}

type Counts = (u32, u32, u32);

fn added(a: Counts, b: Counts) -> Counts {
    (a.0 + b.0, a.1 + b.1, a.2 + b.2)
}

fn finish((text, counts): (String, Counts), codes: u32, is_utf8: bool) -> Option<Cleaned> {
    let counts = added(counts, (0, 0, codes));
    (counts != (0, 0, 0)).then_some(Cleaned {
        body: text.into_bytes(),
        counts,
        is_utf8,
    })
}

fn finish_bytes(body: Vec<u8>, counts: Counts) -> Option<Cleaned> {
    (counts != (0, 0, 0)).then_some(Cleaned {
        body,
        counts,
        is_utf8: false,
    })
}

/// Everything that is taken out of a text file goes. The mark at the start says that the text is UTF-8.
fn stripped(text: &str) -> (String, Counts) {
    let unmarked = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    let mark = &text[..text.len() - unmarked.len()];
    let (clean, bidi, invisible, codes) = strip_ansi_and_invisible(unmarked);
    (format!("{mark}{clean}"), (bidi, invisible, codes))
}

/// What can hide a message or turn it around. Marks for the direction of a single letter, joiners, and blank
/// letters are in good mails of some languages, and hide nothing.
fn is_unseen(c: char) -> bool {
    is_turning(c)
        || matches!(c, '\u{200B}' | '\u{2060}'..='\u{2064}' | '\u{206A}'..='\u{206F}' | '\u{FEFF}')
        || matches!(c, '\u{E0000}'..='\u{E007F}')
}

fn is_selector(c: char) -> bool {
    matches!(c, '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
}

fn ends_with_selector(body: &[u8]) -> bool {
    [3, 4].into_iter().any(|length| {
        let end = body.len().checked_sub(length).map(|start| &body[start..]);
        let end = end.and_then(|end| std::str::from_utf8(end).ok());
        end.is_some_and(|end| end.chars().count() == 1 && end.contains(is_selector))
    })
}

fn is_turning(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

fn has_unseen(text: &str) -> bool {
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    text.contains(is_unseen) || without_sequences(text).1 > 0
}

/// Whether this can be in a code between its start and its end. A terminal carries out the end of a line, and
/// then goes on with the code.
fn is_inside(byte: u8) -> bool {
    matches!(byte, b'0'..=b'?' | b'\t' | b'\r' | b'\n')
}

/// How long a code is that starts right before `after` with one character of its own (U+009B), and not with
/// Escape. It needs a number: the same byte is half of a letter in many alphabets, and never before a number.
fn sequence(after: &[u8]) -> Option<usize> {
    let inside = after.iter().take_while(|it| is_inside(**it)).count();
    let has_number = after[..inside].iter().any(|it| !it.is_ascii_whitespace());
    let has_end = after
        .get(inside)
        .is_some_and(|it| (b'@'..=b'~').contains(it));
    (has_number && has_end).then_some(inside + 1)
}

/// From the end, because one that goes can bring another one together.
fn without_starts(mut body: Vec<u8>) -> (Vec<u8>, u32) {
    let mut count = 0;
    let mut after: Vec<u8> = Vec::new();
    while let Some(byte) = body.pop() {
        // `after` is turned around, and only as much of it is looked at as a code has.
        let is_start = byte == 0x9B && {
            let ahead = after.iter().rev().copied();
            let inside: Vec<u8> = ahead.clone().take_while(|it| is_inside(*it)).collect();
            let end = ahead.skip(inside.len()).take(1);
            sequence(&inside.iter().copied().chain(end).collect::<Vec<u8>>()).is_some()
        };
        match is_start {
            true => count += 1,
            false => after.push(byte),
        }
    }
    after.reverse();
    (after, count)
}

fn has_sequence(body: &[u8]) -> bool {
    let mut starts = body.iter().enumerate().filter(|(_, it)| **it == 0x9B);
    starts.any(|(at, _)| sequence(&body[at + 1..]).is_some())
}

fn without_sequences(text: &str) -> (String, u32) {
    let mut out = String::with_capacity(text.len());
    let mut count = 0;
    let mut rest = text;
    while let Some(at) = rest.find('\u{9B}') {
        out.push_str(&rest[..at]);
        rest = &rest[at + '\u{9B}'.len_utf8()..];
        match sequence(rest.as_bytes()) {
            Some(length) => {
                count += 1;
                rest = &rest[length..];
            }
            None => out.push('\u{9B}'),
        }
    }
    out.push_str(rest);
    (out, count)
}

/// Take out what a program would show of UTF-8 in a text that is not all UTF-8. Two pieces of a character can
/// come together when something between them goes, so each new end is looked at.
fn without_unseen_bytes(body: &[u8]) -> (Vec<u8>, Counts) {
    let mut out: Vec<u8> = Vec::with_capacity(body.len());
    let mut counts = (0, 0, 0);
    for byte in body {
        out.push(*byte);
        if (b'@'..=b'~').contains(byte) {
            let inside = out.iter().rev().skip(1).take_while(|it| is_inside(**it));
            let start = out.len() - 1 - inside.count();
            if out[..start].ends_with(&[0xC2, 0x9B]) && sequence(&out[start..]).is_some() {
                out.truncate(start - 2);
                counts.2 += 1;
            }
        }
        if byte.is_ascii() {
            continue;
        }
        for length in [3, 4] {
            let Some(start) = out.len().checked_sub(length) else {
                break;
            };
            let end = std::str::from_utf8(&out[start..]).unwrap_or_default();
            let mut letters = end.chars();
            let (Some(letter), None) = (letters.next(), letters.next()) else {
                continue;
            };
            let is_mark = start == 0 && letter == '\u{FEFF}';
            // One after another selects nothing, but a row of them can hold a message.
            let is_extra = is_selector(letter) && ends_with_selector(&out[..start]);
            if (is_unseen(letter) && !is_mark) || is_extra {
                out.truncate(start);
                match is_turning(letter) {
                    true => counts.0 += 1,
                    false => counts.1 += 1,
                }
                break;
            }
        }
    }
    (out, counts)
}

fn is_code(byte: u8) -> bool {
    byte.is_ascii_control() && !matches!(byte, b'\t' | b'\n' | b'\r' | 0)
}

/// Whether the text changes to another alphabet at `at` (ISO-2022).
fn is_shift(body: &[u8], at: usize) -> bool {
    let next = |n: usize| body.get(at + n).copied().unwrap_or_default();
    match (body[at], next(1), next(2)) {
        (0x1B, b'$', b'(' | b')' | b'*' | b'+') => (b'@'..=b'_').contains(&next(3)),
        (0x1B, b'$', b'@' | b'A' | b'B') => true,
        (0x1B, b'(', b'B' | b'J' | b'I' | b'H') => true,
        (0x1B, b'.', b'A' | b'F') => true,
        (0x1B, b'N' | b'O', _) => true,
        (0x0E | 0x0F, ..) => true,
        _ => false,
    }
}

/// Without terminal codes. All the alphabets of mails write their characters like ASCII does, and none has one
/// of them inside of a letter.
fn without_codes(body: &[u8], is_shifted: bool) -> (Vec<u8>, u32) {
    let mut out = Vec::with_capacity(body.len());
    let (mut count, mut at) = (0u32, 0);
    while at < body.len() {
        let byte = body[at];
        at += 1;
        if !is_code(byte) || (is_shifted && is_shift(body, at - 1)) {
            out.push(byte);
            continue;
        }
        count += 1;
        if byte != 0x1B {
            continue;
        }
        match body.get(at) {
            Some(b'[') => {
                at += 1;
                let params = body[at..].iter();
                at += params.take_while(|it| (b' '..=b'?').contains(it)).count();
                at += usize::from(body.get(at).is_some_and(|it| (b'@'..=b'~').contains(it)));
            }
            Some(b']') => {
                at += 1;
                // Without an end in its line, only its start goes.
                let ends = |it: &u8| matches!(it, 0x07 | 0x1B | b'\n' | b'\r');
                let end = body[at..].iter().position(ends).map(|n| at + n);
                match end.map(|end| (end, body[end], body.get(end + 1))) {
                    Some((end, 0x07, _)) => at = end + 1,
                    Some((end, 0x1B, Some(b'\\'))) => at = end + 2,
                    _ => {}
                }
            }
            // As in `ESC ( B`, which changes the letters of a terminal
            Some(b' '..=b'/') => {
                let more = body[at..].iter();
                at += more.take_while(|it| (b' '..=b'/').contains(it)).count();
                at += usize::from(body.get(at).is_some_and(|it| (b'0'..=b'~').contains(it)));
            }
            Some(b'0'..=b'~') => at += 1,
            _ => {}
        }
    }
    (out, count)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn in_alphabet(encoding: &'static Encoding, text: &str) -> Vec<u8> {
        let (bytes, _, has_lost) = encoding.encode(text);
        assert!(!has_lost, "{text}");
        bytes.into_owned()
    }

    fn utf16(text: &str) -> Vec<u8> {
        let units = text.encode_utf16().flat_map(u16::to_le_bytes);
        [0xFF, 0xFE].into_iter().chain(units).collect()
    }

    /// The text after cleaning, as a program shows it that believes the label. Nothing is left for a second time.
    fn cleaned(body: &[u8], label: Option<&str>) -> String {
        let clean = without_unseen(body, label);
        let (body, label) = match &clean {
            Some(it) if it.is_utf8 => (it.body.as_slice(), Some("utf-8")),
            Some(it) => (it.body.as_slice(), label),
            None => (body, label),
        };
        let again = without_unseen(body, label);
        assert!(
            again.is_none(),
            "{label:?}: {body:?}, then {:?}",
            again.unwrap().body
        );
        let encoding = label.and_then(|it| Encoding::for_label(it.as_bytes()));
        encoding
            .unwrap_or(UTF_8)
            .decode_without_bom_handling(body)
            .0
            .into_owned()
    }

    const LANGUAGES: &[(&str, &str)] = &[
        (
            "shift_jis",
            "いつもお世話になっております。株式会社の田中です。つ旦つ曝つ彰。ｶﾀｶﾅﾂ",
        ),
        ("euc-jp", "いつもお世話になっております。"),
        ("gbk", "您好,请查收附件中的会议纪要。聙聛"),
        ("gb18030", "您好,请查收附件。㐀"),
        ("big5", "您好,請查收附件中的會議紀要。"),
        ("euc-kr", "안녕하세요. 첨부 파일을 확인해 주세요."),
        ("koi8-r", "Привет, это письмо о встрече."),
        ("windows-1251", "В… письме „много“ — В” и В„ всё."),
        ("windows-1250", "Byť či nebýť, Žižka šel domů ›sem‹ příště."),
        ("shift_jis", "一つ孵化した寺田です。青學と二つ孕む。"),
        ("gbk", "這件事沒有,事決。"),
        ("windows-1251", "‹ООО АБВ› is ready, Лев"),
        ("utf-8", "wśród, Děkuji, AOÛT, București ț, Лев"),
        ("utf-8", "Hi there. Bye, all - now\r\n"),
        ("windows-1252", "“Quoted” ‹text›s – 5 € … café"),
        ("windows-1253", "Β” Καλημέρα… Β…"),
        ("windows-1254", "Şişli'de ‹güzel› bir gün"),
        ("windows-1255", "שלום, \u{200f}הפגישה מחר\u{200e} (10:00)."),
        (
            "windows-1256",
            "مرحبا،\u{200f} شكرا لكم على الرسالة\u{200c}.",
        ),
        ("windows-874", "สวัสดีครับ…"),
        ("iso-8859-2", "Žižka šel domů"),
        ("iso-8859-15", "Œuvre à 5 €"),
        ("utf-8", "Grüße, 👨‍👩‍👧 می\u{200c}خواهم 안녕 ›x‹"),
    ];

    #[test]
    fn good_mails_stay_as_they_are_whatever_their_label_says() {
        for (alphabet, text) in LANGUAGES {
            let body = in_alphabet(Encoding::for_label(alphabet.as_bytes()).unwrap(), text);
            // The right label, none, and those that programs put on everything.
            let usual = [
                "us-ascii",
                "utf-8",
                "iso-8859-1",
                "windows-1252",
                "iso-8859-2",
                "iso-8859-15",
            ];
            let usual = usual
                .into_iter()
                .chain(["utf-16", "unicode", "x-unknown", *alphabet]);
            for label in usual.map(Some).chain([None]) {
                let found = without_unseen(&body, label);
                let found = found.map(|it| String::from_utf8_lossy(&it.body).into_owned());
                assert_eq!(found, None, "{alphabet} as {label:?}");
            }
        }
        for (label, body) in [
            (Some("iso-2022-jp"), &b"\x1b$B$3$s$K$A$O\x1b(B"[..]),
            (None, b"\x1b$B$3$s$K$A$O\x1b(B"),
            (None, b"\x1b(In\x1b(B"),
            // A list adds a line in another alphabet.
            (
                Some("iso-2022-jp"),
                b"\x1b$B$3$s\x1b(B\r\n-- \r\ncaf\xc3\xa9",
            ),
            (None, b"\x1b$B$3$s\x1b(B\r\n-- \r\ncaf\xe9"),
            (Some("iso-2022-kr"), b"\x1b$)C\x0eGQ1[\x0f"),
            (Some("csISO2022KR"), b"\x1b$)C\x0eGQ1[\x0f"),
            (Some("hz-gb-2312"), b"~{VPND~} text"),
            (Some("utf-7"), b"caf+AOk-"),
            (Some("utf-8"), b"\x1b$B$3$s\x1b(B"),
            (Some("gb18030"), b"\x84\x31\x95\x33text"),
            (Some("utf-16"), &utf16("Привет, it’s ok שלום")),
            (Some("unicode"), &utf16("Привет")),
        ] {
            assert!(without_unseen(body, label).is_none(), "{label:?}: {body:?}");
        }
    }

    #[test]
    fn codes_go_from_every_alphabet_and_the_letters_stay() {
        for (alphabet, text) in LANGUAGES {
            let encoding = Encoding::for_label(alphabet.as_bytes()).unwrap();
            let body = in_alphabet(encoding, text);
            let bad = [b"\x1b]0;t\x07".as_slice(), &body, b"\x1b[2J\x07"].concat();
            for label in [Some(*alphabet), None, Some("x-unknown")] {
                let clean = without_unseen(&bad, label).unwrap();
                assert!(
                    clean.body == body && !clean.is_utf8,
                    "{alphabet} as {label:?}"
                );
                assert_eq!(clean.counts, (0, 0, 3), "{alphabet} as {label:?}");
            }
        }
        for (label, body, wanted) in [
            (Some("hz-gb-2312"), &b"~{VPND~}\x07"[..], &b"~{VPND~}"[..]),
            (Some("utf-7"), b"caf+AOk-\x07", b"caf+AOk-"),
            (
                None,
                b"\x1b$B$3\x1b(B\x1b(0\x1b[2Jcaf\xe9",
                b"\x1b$B$3\x1b(Bcaf\xe9",
            ),
        ] {
            let clean = without_unseen(body, label).unwrap();
            assert!(
                clean.body == wanted && !clean.is_utf8,
                "{label:?}: {:?}",
                clean.body
            );
        }
    }

    #[test]
    fn a_label_or_a_wrong_byte_hides_nothing() {
        let unseen = "a\u{202e}b\u{200b}c\u{9b}2Jd\x1b[2Je";
        let with = |more: &[u8]| [unseen.as_bytes(), more].concat();
        let gb = Encoding::for_label(b"gb18030").unwrap();
        for (label, body) in [
            (None, with(b"")),
            (Some("utf-8"), with(b"\xff")),
            (None, with(b"\xff")),
            (Some("x-unknown"), with(b"\xff")),
            (Some("cp65001"), with(b"\xff")),
            (Some("utf-8"), with(b"\x1b$B\x1b(B")),
            (Some("iso-2022-x"), with(b"\x1b$B\x1b(B")),
            (None, with(b"\x1b$B\x1b(B\xff")),
            (Some("iso-8859-1"), with(b"")),
            (Some("iso-8859-2"), with(b"\xe9")),
            // Halves that come together when something between them goes
            (Some("x-unknown"), b"abcde\xe2\x07\x80\xae".to_vec()),
            (None, b"abcde\xe2\xe2\x80\xae\x80\xae\xff".to_vec()),
            (None, b"abcde\xc2\xe2\x80\xae\x9b2J\xff".to_vec()),
            (Some("gb18030"), in_alphabet(gb, "ab\u{202e}cde\u{200b}")),
            (
                Some("gb18030"),
                [in_alphabet(gb, "ab\u{202e}cde"), vec![0xFF]].concat(),
            ),
            (Some("iso-8859-1"), b"abcde\x9b2J".to_vec()),
            (Some("latin2"), b"abcde\x9b2J".to_vec()),
            (Some("utf-16"), utf16("abcde\u{202e}\x1b[2J")),
            (
                Some("utf-16"),
                [utf16("abcde\u{202e}\x1b[2J"), vec![b'x']].concat(),
            ),
            (None, utf16("abcde\u{202e}\x1b[2J")),
            (
                Some("utf-8"),
                with("\u{e0101}\u{e0102}\u{e0103}".as_bytes()),
            ),
            (None, b"abcde\xc2\x9b\n2\tJ\xff".to_vec()),
            (Some("latin2"), b"abcde\x9b\r\n2J".to_vec()),
            // A change of alphabet does not make the label mean nothing.
            (
                Some("gb18030"),
                [
                    b"\x1b$B\x1b(B".as_slice(),
                    &in_alphabet(gb, "ab\u{202e}cde"),
                ]
                .concat(),
            ),
            (Some("iso-8859-2"), b"\x1b$B\x1b(Babcde\x9b2J".to_vec()),
            // Without a mark, and without zeros
            (Some("utf-16le"), utf16("abcde\u{202e}")[2..].to_vec()),
            // The mark at the start is there to deceive.
            (
                Some("utf-8"),
                [b"\xff\xfe".as_slice(), "abcde\u{202e}\u{200b}\0".as_bytes()].concat(),
            ),
            // It is good in UTF-16, and clears the screen in the alphabet of its label.
            (Some("utf-8"), b"\xff\xfe\x1b[2Ja\0b\0c\0d\0e\0".to_vec()),
            (Some("utf-8"), b"\xff\xfe\x1b[2Jabcde".to_vec()),
        ] {
            let text = cleaned(&body, label);
            let shifts = ["\x1b$B", "\x1b(B"];
            let text = shifts.iter().fold(text, |text, it| text.replace(it, ""));
            let is_left = |c: char| is_unseen(c) || (c.is_control() && !matches!(c, '\r' | '\n'));
            assert!(!text.contains(is_left), "{label:?} {body:?}: {text:?}");
            if body.starts_with(&[0xFF, 0xFE]) && label == Some("utf-8") && body.contains(&0) {
                continue;
            }
            let letters: String = text.chars().filter(|c| ('a'..='e').contains(c)).collect();
            assert_eq!(letters, "abcde", "{label:?} {body:?}: {text:?}");
        }
    }

    #[test]
    fn a_wrong_label_is_corrected_if_it_makes_a_code_of_a_letter() {
        // In UTF-8 it is a letter with a number behind it, and clears the screen for a program that believes
        // the label.
        for label in ["iso-8859-2", "iso-8859-1", "latin1"] {
            let clean = without_unseen("wś2Jród".as_bytes(), Some(label)).unwrap();
            assert_eq!(clean.body, "wś2Jród".as_bytes(), "{label}");
            assert!(clean.is_utf8 && clean.counts == (0, 0, 0), "{label}");
        }
        // Only the start of a code goes from text of Windows under another label.
        for (label, body, wanted) in [
            (
                "iso-8859-1",
                &b"caf\xe9 \x9b2J \x93x\x94"[..],
                &b"caf\xe9 2J \x93x\x94"[..],
            ),
            (
                "iso-8859-15",
                b"\x8bFaust\x9b?\r\nNein \x96 \x84gar",
                b"\x8bFaust?\r\nNein \x96 \x84gar",
            ),
            (
                "iso-8859-2",
                b"\x8bsem\x9b:\r\nTak \x9eije",
                b"\x8bsem:\r\nTak \x9eije",
            ),
            ("iso-8859-2", b"\x9b\x9b2J", b"2J"),
        ] {
            let clean = without_unseen(body, Some(label)).unwrap();
            assert!(
                clean.body == wanted && !clean.is_utf8,
                "{label}: {:?}",
                clean.body
            );
        }
        // The mark says one order of the bytes, and the label the other.
        let turned = [b"\xfe\xff".as_slice(), &utf16("x\u{202e}\x1b[2J")[2..]].concat();
        assert!(without_unseen(&turned, Some("utf-16le")).unwrap().is_utf8);
        assert!(without_unseen(&utf16("您好。"), Some("utf-16")).is_none());
        assert!(without_unseen(&utf16("您好。")[2..], Some("utf-16le")).is_none());
        // Text in UTF-16 whose label says something else
        let clean = without_unseen(&utf16("Привет, it’s ok"), None).unwrap();
        assert_eq!(String::from_utf8(clean.body).unwrap(), "Привет, it’s ok");
    }

    #[test]
    fn a_second_time_finds_nothing_in_any_mix() {
        let pieces: &[&[u8]] = &[
            b"a",
            b"2",
            b"J",
            b" ",
            b"\n",
            b"[",
            b"]",
            b";",
            b"$",
            b"B",
            b"(",
            b"\0",
            b"\x07",
            b"\x1b",
            b"\x1b[",
            b"\x1b]",
            b"\x1b$B",
            b"\x1b(B",
            b"\x0e",
            b"\x9b",
            b"\xc2",
            b"\x9d",
            b"\xe2",
            b"\x80",
            b"\xae",
            b"\xff",
            b"\xfe",
            b"\xff\xfe",
            b"\xfe\xff",
            b"\xe9",
            b"\xef\xbb\xbf",
            b"\xc2\x9b",
            b"\xe2\x80\xae",
            b"\xe2\x80\x8b",
            b"\xe2\x80\x8d",
            b"\xf3\xa0\x84\x80",
            b"\x82\xc2",
            b"\x04",
        ];
        let labels = [
            "utf-8",
            "iso-8859-1",
            "iso-8859-2",
            "windows-1252",
            "windows-1256",
            "gb18030",
        ];
        let more = [
            "shift_jis",
            "iso-2022-jp",
            "utf-16",
            "utf-16be",
            "x-unknown",
            "us-ascii",
        ];
        let labels: Vec<_> = labels
            .into_iter()
            .chain(more)
            .map(Some)
            .chain([None])
            .collect();
        // The same numbers each time (xorshift).
        let mut seed = 0x2545_F491_4F6C_DD1D_u64;
        let mut next = |most: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % most as u64) as usize
        };
        for _ in 0..200_000 {
            let body: Vec<u8> = (0..next(12))
                .flat_map(|_| pieces[next(pieces.len())])
                .copied()
                .collect();
            let label = labels[next(labels.len())];
            let Some(clean) = without_unseen(&body, label) else {
                continue;
            };
            let label = if clean.is_utf8 { Some("utf-8") } else { label };
            let again = without_unseen(&clean.body, label).map(|it| it.body);
            assert!(
                again.is_none(),
                "{label:?}: {body:?}, {:?}, {again:?}",
                clean.body
            );
        }
    }

    #[test]
    fn long_texts_do_not_take_long() {
        let started = crate::test_clock::Stopwatch::now();
        for piece in [
            "\u{9b}", "\u{9b}1;", "\x1b]", "\u{202e}", "1;1;", "\u{e2}", "\x1b$B",
        ] {
            for label in [None, Some("iso-8859-1"), Some("gb18030"), Some("utf-8")] {
                let mut body = piece.repeat(200_000).into_bytes();
                body.push(0xFF);
                let _ = without_unseen(&body, label);
            }
        }
        assert!(started.elapsed().as_secs() < 60, "{:?}", started.elapsed());
    }
}
