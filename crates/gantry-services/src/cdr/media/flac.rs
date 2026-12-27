//! Writes FLAC files again (RFC 9639), with nothing but their sound.

use super::codecs;
use super::sound::tag;
use super::Found;

fn crc8(data: &[u8]) -> u8 {
    data.iter().fold(0, |sum, byte| {
        (0..8).fold(sum ^ byte, |sum, _| {
            sum << 1 ^ if sum & 0x80 != 0 { 7 } else { 0 }
        })
    })
}

const TABLE: [u16; 256] = {
    let mut table = [0; 256];
    let mut n = 0;
    while n < 256 {
        let mut value = (n as u16) << 8;
        let mut bit = 0;
        while bit < 8 {
            value = value << 1 ^ if value >> 15 == 1 { 0x8005 } else { 0 };
            bit += 1;
        }
        table[n] = value;
        n += 1;
    }
    table
};

/// Whether a frame starts here: its head has a checksum of its own.
fn is_frame(data: &[u8]) -> bool {
    let Some([0xFF, 0xF8 | 0xF9, sizes, channels, number]) = data.first_chunk::<5>() else {
        return false;
    };
    let digits = match number.leading_ones() {
        0 => 1,
        n @ 2..=7 => n as usize,
        _ => return false,
    };
    let (block, rate) = (sizes >> 4, sizes & 15);
    let more = |code: u8, one: u8, two: &[u8]| match code {
        _ if code == one => 1,
        _ if two.contains(&code) => 2,
        _ => 0,
    };
    let length = 4 + digits + more(block, 6, &[7]) + more(rate, 12, &[13, 14]);
    let is_known = block != 0 && rate != 15 && channels >> 4 <= 10 && channels & 1 == 0;
    let head = data.get(..length + 1).filter(|_| is_known);
    head.is_some_and(|head| crc8(head) == 0)
}

/// How long the frames at the start of `data` are together. Each ends with a checksum, and where one ends,
/// the next starts.
fn frames(data: &[u8]) -> usize {
    let (mut end, mut sum) = (0, 0u16);
    // The first place in the last frame where its checksum fits, although something else follows
    let mut maybe = None;
    if !is_frame(data) {
        return 0;
    }
    for (at, byte) in data.iter().enumerate() {
        sum = sum << 8 ^ TABLE[usize::from(sum >> 8) ^ usize::from(*byte)];
        if sum != 0 {
            continue;
        }
        let rest = &data[at + 1..];
        if rest.is_empty() || is_frame(rest) || tag(rest).is_some() {
            (end, maybe) = (at + 1, None);
            if !is_frame(rest) {
                break;
            }
        } else if at > end + 5 {
            maybe = maybe.or(Some(at + 1));
        }
    }
    maybe.unwrap_or(end)
}

type Block<'a> = (u8, &'a [u8]);

/// The blocks in front of the sound, with their kind, and where the sound starts.
fn blocks(file: &[u8]) -> Option<(Vec<Block<'_>>, usize)> {
    let (mut found, mut at) = (Vec::new(), 4);
    loop {
        let head = file.get(at..at + 4)?;
        let size = usize::from(head[1]) << 16 | usize::from(head[2]) << 8 | usize::from(head[3]);
        found.push((head[0] & 0x7F, file.get(at + 4..at + 4 + size)?));
        at += 4 + size;
        if head[0] & 0x80 != 0 {
            return Some((found, at));
        }
    }
}

pub(super) fn clean(file: &[u8], found: &mut Found) -> Result<Option<Vec<u8>>, String> {
    let damaged = "The start of the recording is damaged";
    let mut out = codecs::flac(file).ok_or(damaged)?;
    let (blocks, start) = blocks(file).ok_or(damaged)?;
    let mut steps = blocks
        .iter()
        .filter(|(kind, body)| *kind == 3 && body.len().is_multiple_of(18));
    if let Some((_, places)) = steps.next().filter(|(_, places)| !places.is_empty()) {
        out[4] = 0;
        out.push(0x83);
        out.extend(&(places.len() as u32).to_be_bytes()[1..]);
        out.extend(*places);
    }
    for (kind, body) in &blocks[1..] {
        match kind {
            1 => found.unused += body.iter().filter(|byte| **byte != 0).count(),
            3 => {}
            6 => {
                found.notes.insert("a picture".to_string());
            }
            _ => {
                found.look_in(body);
                found.notes.insert("a list of notes".to_string());
            }
        }
    }
    let sound = &file[start..];
    let length = frames(sound);
    if length == 0 {
        return Err("There is no sound in it".to_string());
    }
    let rest = &sound[length..];
    match tag(rest) {
        Some(_) => {
            found.look_in(rest);
            found.notes.insert("a tag with notes".to_string());
        }
        None => found.unused += rest.len(),
    }
    out.extend(&sound[..length]);
    Ok(Some(out))
}

/// Where the sound is.
pub(super) fn places(file: &[u8]) -> Option<Vec<(usize, usize)>> {
    let (_, start) = blocks(file)?;
    Some(vec![(start, start + frames(&file[start..]))])
}
