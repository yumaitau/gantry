//! Writes Ogg recordings again (RFC 3533), such as the voice messages of phones, with nothing but their sound.

use super::codecs;
use super::Found;

/// Pages that are damaged, before Gantry gives up
const MOST_DAMAGED: usize = 100;
const MOST_STREAMS: usize = 1_000;

const CONTINUES: u8 = 1;
const FIRST: u8 = 2;
const LAST: u8 = 4;

#[derive(Debug, Clone, Copy)]
struct Page<'a> {
    flags: u8,
    /// How far the sound is at the end of the page
    time: [u8; 8],
    serial: u32,
    sizes: &'a [u8],
    body: &'a [u8],
    /// Where the body starts in the file
    at: usize,
}

fn checksum(parts: &[&[u8]]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut table = [0; 256];
        let mut n = 0;
        while n < 256 {
            let mut value = (n as u32) << 24;
            let mut bit = 0;
            while bit < 8 {
                value = value << 1 ^ if value >> 31 == 1 { 0x04C1_1DB7 } else { 0 };
                bit += 1;
            }
            table[n] = value;
            n += 1;
        }
        table
    };
    let bytes = parts.iter().flat_map(|part| part.iter());
    bytes.fold(0, |sum: u32, byte| {
        sum << 8 ^ TABLE[(sum >> 24) as usize ^ usize::from(*byte)]
    })
}

/// The page at `at`, if there is a whole one that is not damaged, and where it ends.
fn page(file: &[u8], at: usize) -> Option<(Page<'_>, usize)> {
    let head = file.get(at..at + 27)?;
    let sizes = file.get(at + 27..at + 27 + usize::from(head[26]))?;
    let start = at + 27 + sizes.len();
    let length: usize = sizes.iter().map(|size| usize::from(*size)).sum();
    let body = file.get(start..start + length)?;
    let is_page = head.starts_with(b"OggS\0")
        && checksum(&[&head[..22], &[0; 4], &head[26..], sizes, body]).to_le_bytes()
            == head[22..26];
    let found = Page {
        flags: head[5],
        time: head[6..14].try_into().ok()?,
        serial: u32::from_le_bytes(head[14..18].try_into().ok()?),
        sizes,
        body,
        at: start,
    };
    is_page.then_some((found, start + length))
}

/// All pages, and how many bytes are in none.
fn pages(file: &[u8]) -> Result<(Vec<Page<'_>>, usize), String> {
    let (mut found, mut unused, mut at, mut damaged) = (Vec::new(), 0, 0, 0);
    while at < file.len() {
        if let Some((next, end)) = page(file, at) {
            found.push(next);
            at = end;
            continue;
        }
        let rest = &file[at + 1..];
        let next = rest.windows(4).position(|part| part == b"OggS");
        let skipped = next.map_or(file.len() - at, |n| n + 1);
        unused += skipped;
        at += skipped;
        damaged += 1;
        if damaged > MOST_DAMAGED {
            return Err("The recording is damaged".to_string());
        }
    }
    Ok((found, unused))
}

fn write_page(out: &mut Vec<u8>, page: &Page, serial: u32, number: u32) {
    let mut head = b"OggS\0".to_vec();
    head.push(page.flags & (CONTINUES | FIRST | LAST));
    head.extend(page.time);
    head.extend(serial.to_le_bytes());
    head.extend(number.to_le_bytes());
    let count = [page.sizes.len() as u8];
    let sum = checksum(&[&head, &[0; 4], &count, page.sizes, page.body]);
    out.extend(head);
    out.extend(sum.to_le_bytes());
    out.extend(count);
    out.extend(page.sizes);
    out.extend(page.body);
}

/// Write packets that come before the sound. Returns the number of the next page.
fn write_packets(
    out: &mut Vec<u8>,
    packets: &[Vec<u8>],
    flags: u8,
    serial: u32,
    number: u32,
) -> u32 {
    let mut sizes = Vec::new();
    for packet in packets {
        sizes.extend(vec![255; packet.len() / 255]);
        sizes.push((packet.len() % 255) as u8);
    }
    let whole = packets.concat();
    let (mut at, mut number, mut flags) = (0, number, flags);
    for sizes in sizes.chunks(255) {
        let length: usize = sizes.iter().map(|size| usize::from(*size)).sum();
        let page = Page {
            flags,
            time: [0; 8],
            serial,
            sizes,
            body: &whole[at..at + length],
            at: 0,
        };
        write_page(out, &page, serial, number);
        at += length;
        number += 1;
        flags = if sizes.last() == Some(&255) {
            CONTINUES
        } else {
            0
        };
    }
    number
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Opus,
    Vorbis,
    Flac,
}

/// A stream of sound or of something else, from its first page to its last.
struct Stream<'a> {
    /// `None` if it is not sound that Gantry knows
    format: Option<Format>,
    what: &'static str,
    pages: Vec<Page<'a>>,
}

fn kind(first: &[u8]) -> (Option<Format>, &'static str) {
    let starts: [(&[u8], Option<Format>, &str); 7] = [
        (b"OpusHead", Some(Format::Opus), ""),
        (b"\x01vorbis", Some(Format::Vorbis), ""),
        (b"\x7FFLAC", Some(Format::Flac), ""),
        (b"\x80theora", None, "video"),
        (b"Speex   ", None, "Speex sound"),
        (b"fishead\0", None, "an index"),
        (b"\x80kate", None, "subtitles"),
    ];
    let known = starts.iter().find(|(start, ..)| first.starts_with(start));
    known.map_or((None, "a track of another kind"), |(_, format, what)| {
        (*format, what)
    })
}

fn streams<'a>(pages: Vec<Page<'a>>) -> Result<Vec<Stream<'a>>, String> {
    let mut found: Vec<Stream> = Vec::new();
    // The numbers of the streams that go on
    let mut open: Vec<(u32, usize)> = Vec::new();
    for page in pages {
        if page.flags & FIRST != 0 {
            open.retain(|(serial, _)| *serial != page.serial);
            open.push((page.serial, found.len()));
            let (format, what) = kind(page.body);
            found.push(Stream {
                format,
                what,
                pages: Vec::new(),
            });
            if found.len() > MOST_STREAMS {
                return Err("There are too many recordings in it".to_string());
            }
        }
        let stream = open.iter().find(|(serial, _)| *serial == page.serial);
        let (_, number) = stream.ok_or("A part of the recording has no start")?;
        found[*number].pages.push(page);
    }
    Ok(found)
}

/// The packets that come before the sound, and how many pages they take.
fn heads<'a>(stream: &Stream<'a>, format: Format) -> Option<(Vec<Vec<u8>>, usize)> {
    let is_done = |packets: &[Vec<u8>]| match format {
        Format::Opus => packets.len() == 2,
        Format::Vorbis => packets.len() == 3,
        // Each block of notes is a packet, and the last says so.
        Format::Flac => {
            packets.len() > 1
                && packets
                    .last()
                    .is_some_and(|it| it.first().is_none_or(|kind| kind & 0x80 != 0))
        }
    };
    let (mut packets, mut open): (Vec<Vec<u8>>, Vec<u8>) = (Vec::new(), Vec::new());
    for (n, page) in stream.pages.iter().enumerate() {
        let mut at = 0;
        for size in page.sizes {
            let size = usize::from(*size);
            open.extend(&page.body[at..at + size]);
            at += size;
            if size < 255 {
                packets.push(std::mem::take(&mut open));
            }
        }
        if is_done(&packets) && open.is_empty() {
            return Some((packets, n + 1));
        }
        // The sound starts on a page of its own.
        if packets.len() > 1_000 || format != Format::Flac && packets.len() > 3 {
            return None;
        }
    }
    None
}

/// The packets as they are written, without notes
fn clean_heads(packets: &[Vec<u8>], format: Format, found: &mut Found) -> Option<[Vec<u8>; 2]> {
    let mut note = |packets: &[Vec<u8>], usual: &[u8]| {
        for packet in packets.iter().filter(|packet| *packet != usual) {
            found.look_in(packet);
            found.notes.insert("a list of notes".to_string());
        }
    };
    match format {
        Format::Opus => {
            let without = [&b"OpusTags"[..], &[0; 8]].concat();
            note(&packets[1..], &without);
            Some([codecs::opus(&packets[0])?, without])
        }
        Format::Vorbis => {
            let packets = [&packets[0][..], &packets[1], &packets[2]];
            let [first, notes, books] = codecs::vorbis(packets, found)?;
            // Both go into the same pages, and are told apart when they are written.
            Some([first, [notes, books].concat()])
        }
        Format::Flac => {
            let without = [&[0x84, 0, 0, 8][..], &[0; 8]].concat();
            note(&packets[1..], &without);
            let head = packets[0].strip_prefix(b"\x7FFLAC\x01\0")?;
            let numbers = codecs::flac(head.get(2..)?)?;
            // The number of blocks that follow, and that the first is not the last
            let mut first = [&b"\x7FFLAC\x01\0\0\x01"[..], &numbers].concat();
            first[13] = 0;
            Some([first, without])
        }
    }
}

pub(super) fn clean(file: &[u8], found: &mut Found) -> Result<Option<Vec<u8>>, String> {
    let (pages, unused) = pages(file)?;
    found.unused += unused;
    let streams = streams(pages)?;
    let is_unknown = |stream: &&Stream| matches!(stream.what, "video" | "Speex sound");
    if let Some(stream) = streams.iter().find(is_unknown) {
        found.cannot = Some(format!(
            "Gantry does not know {} in an Ogg file",
            stream.what
        ));
        return Ok(None);
    }
    let mut out = Vec::with_capacity(file.len());
    let mut serial = 0;
    for stream in &streams {
        let Some(format) = stream.format else {
            found.tracks.push(stream.what.to_string());
            continue;
        };
        serial += 1;
        let damaged = "The start of the recording is damaged";
        let (packets, count) = heads(stream, format).ok_or(damaged)?;
        let [first, notes] = clean_heads(&packets, format, found).ok_or(damaged)?;
        let mut number = write_packets(&mut out, &[first], FIRST, serial, 0);
        let rest = match format {
            // The notes are 16 bytes long now, and the books follow.
            Format::Vorbis => vec![notes[..16].to_vec(), notes[16..].to_vec()],
            _ => vec![notes],
        };
        number = write_packets(&mut out, &rest, 0, serial, number);
        for page in &stream.pages[count..] {
            write_page(&mut out, page, serial, number);
            number = number.wrapping_add(1);
        }
    }
    if serial == 0 {
        found.cannot = Some("There is no sound in it that Gantry knows".to_string());
        return Ok(None);
    }
    Ok(Some(out))
}

/// Where the sound is.
pub(super) fn places(file: &[u8]) -> Option<Vec<(usize, usize)>> {
    let mut found = Vec::new();
    for stream in &streams(pages(file).ok()?.0).ok()? {
        let count = stream
            .format
            .and_then(|format| Some(heads(stream, format)?.1));
        let sound = stream.pages.iter().skip(count.unwrap_or(usize::MAX));
        found.extend(sound.map(|page| (page.at, page.at + page.body.len())));
    }
    Some(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packets_of_any_length_are_written_and_read() {
        // The checksum of a page that ffmpeg wrote is in the tests of whole files.
        for length in [1, 254, 255, 256, 70_000, 65_025] {
            let head = b"OpusHead\x01\x02\x38\x01\x80\xBB\0\0\0\0\0".to_vec();
            let mut file = Vec::new();
            let next = write_packets(&mut file, &[head], FIRST, 7, 0);
            let notes = [&b"OpusTags"[..], &vec![b'n'; length]].concat();
            write_packets(&mut file, std::slice::from_ref(&notes), 0, 7, next);
            let (all, unused) = pages(&file).unwrap();
            assert_eq!(unused, 0);
            let streams = streams(all).unwrap();
            let (packets, _) = heads(&streams[0], Format::Opus).unwrap();
            assert_eq!(packets[1], notes, "{length}");
        }
    }

    #[test]
    fn a_page_that_was_changed_is_none() {
        let mut file = Vec::new();
        write_packets(&mut file, &[b"OpusHead".to_vec()], FIRST, 1, 0);
        assert!(page(&file, 0).is_some());
        *file.last_mut().unwrap() ^= 1;
        assert!(page(&file, 0).is_none());
        let (found, unused) = pages(&file).unwrap();
        assert!(found.is_empty() && unused == file.len());
        assert!(pages(&b"OggS".repeat(500)).is_err());
    }
}
