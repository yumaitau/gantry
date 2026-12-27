//! What a decoder has to know before the first picture or sound, for the formats in Matroska, WebM, and Ogg.
//! Some of it has room for notes, which is left out.

use super::units::{Codec, Units};
use super::Found;

/// More than any decoder of these needs
const LONGEST: usize = 64;

#[derive(Debug, Clone, Default)]
pub(super) struct Settings {
    pub written: Vec<u8>,
    pub units: Option<Units>,
}

impl From<Vec<u8>> for Settings {
    fn from(written: Vec<u8>) -> Self {
        let units = None;
        Self { written, units }
    }
}

/// The settings of a track in Matroska or WebM. `None` if Gantry does not know the format.
pub(super) fn settings(
    codec: &str,
    private: &[u8],
    found: &mut Found,
) -> Result<Option<Settings>, String> {
    let damaged = "The settings of the recording are damaged";
    let written = match codec {
        "V_MPEG4/ISO/AVC" | "V_MPEGH/ISO/HEVC" => {
            let codec = match codec {
                "V_MPEG4/ISO/AVC" => Codec::H264,
                _ => Codec::H265,
            };
            if private.is_empty() {
                let size_bytes = 0;
                let units = Some(Units { codec, size_bytes });
                let written = Vec::new();
                return Ok(Some(Settings { written, units }));
            }
            let units = Units::with_settings(codec, private).ok_or(damaged)?;
            let written = units.clean_settings(private).ok_or(damaged)?;
            found.hidden += private.len().saturating_sub(written.len());
            return Ok(Some(Settings {
                written,
                units: Some(units),
            }));
        }
        "V_VP8" => Vec::new(),
        "V_VP9" => vp9(private),
        "V_AV1" => av1(private).ok_or(damaged)?,
        "A_OPUS" => opus(private).ok_or(damaged)?,
        "A_VORBIS" => {
            let packets = packets_of_vorbis(private).ok_or(damaged)?;
            let packets = vorbis(packets, found).ok_or(damaged)?;
            in_matroska(&packets)
        }
        "A_FLAC" => flac(private).ok_or(damaged)?,
        "A_MPEG/L3" | "A_MPEG/L2" | "A_AC3" | "A_EAC3" | "A_DTS" => Vec::new(),
        "A_PCM/INT/LIT" | "A_PCM/INT/BIG" | "A_PCM/FLOAT/IEEE" => Vec::new(),
        _ if codec.starts_with("A_AAC") => private
            .get(..private.len().min(LONGEST))
            .map_or(Vec::new(), <[u8]>::to_vec),
        _ => return Ok(None),
    };
    Ok(Some(written.into()))
}

/// The profile and the level, each with a number, a length of one, and its value
fn vp9(private: &[u8]) -> Vec<u8> {
    let (rows, _) = private.as_chunks::<3>();
    let known = rows.iter().take(4).enumerate();
    let known = known.take_while(|(n, row)| usize::from(row[0]) == n + 1 && row[1] == 1);
    known.flat_map(|(_, row)| *row).collect()
}

/// Four bytes, and then units. Only the one that describes the pictures is needed.
fn av1(private: &[u8]) -> Option<Vec<u8>> {
    const PICTURES: u8 = 1;
    let (first, mut rest) = private.split_at_checked(4)?;
    let mut out = first.to_vec();
    while let Some(head) = rest.first() {
        let has_more = usize::from(head >> 2 & 1);
        let mut start = 1 + has_more;
        let size = match head >> 1 & 1 {
            1 => {
                let mut size = 0usize;
                for n in 0..5 {
                    let byte = *rest.get(start)?;
                    start += 1;
                    size |= usize::from(byte & 0x7F) << (7 * n);
                    if byte & 0x80 == 0 {
                        break;
                    }
                }
                size
            }
            _ => rest.len().checked_sub(start)?,
        };
        let whole = rest.get(..start.checked_add(size)?)?;
        if head >> 3 & 0xF == PICTURES {
            out.extend(whole);
        }
        rest = &rest[whole.len()..];
    }
    Some(out)
}

/// The head of an Opus stream, without what is behind it
pub(super) fn opus(head: &[u8]) -> Option<Vec<u8>> {
    let channels = usize::from(*head.get(9)?);
    let length = match head.get(18)? {
        0 => 19,
        _ => 21 + channels,
    };
    let head = head.strip_prefix(b"OpusHead").and(head.get(..length))?;
    (channels > 0).then(|| head.to_vec())
}

/// The three packets that Vorbis starts with, from the settings of a track in Matroska
fn packets_of_vorbis(private: &[u8]) -> Option<[&[u8]; 3]> {
    let mut rest = private.strip_prefix(&[2])?;
    let mut sizes = [0; 2];
    for size in &mut sizes {
        let full = rest.iter().take_while(|byte| **byte == 255).count();
        *size = full * 255 + usize::from(*rest.get(full)?);
        rest = &rest[full + 1..];
    }
    let (first, rest) = rest.split_at_checked(sizes[0])?;
    let (notes, books) = rest.split_at_checked(sizes[1])?;
    Some([first, notes, books])
}

/// The packets that Vorbis starts with, without the notes in the second.
pub(super) fn vorbis([first, notes, books]: [&[u8]; 3], found: &mut Found) -> Option<[Vec<u8>; 3]> {
    let is_one = |packet: &[u8], kind: u8| packet.starts_with(&[&[kind][..], b"vorbis"].concat());
    if !is_one(first, 1) || !is_one(notes, 3) || !is_one(books, 5) || first.len() < 30 {
        return None;
    }
    let without = [b"\x03vorbis", &[0; 8][..], &[1]].concat();
    if notes != without {
        found.look_in(notes);
        found.notes.insert("a list of notes".to_string());
    }
    Some([first[..30].to_vec(), without, books.to_vec()])
}

fn in_matroska(packets: &[Vec<u8>; 3]) -> Vec<u8> {
    let mut out = vec![2];
    for packet in &packets[..2] {
        out.extend(vec![255; packet.len() / 255]);
        out.push((packet.len() % 255) as u8);
    }
    out.extend(packets.concat());
    out
}

/// The numbers of a FLAC stream, which are the first block behind its name
pub(super) fn flac(head: &[u8]) -> Option<Vec<u8>> {
    let numbers = head.strip_prefix(b"fLaC")?.get(..38)?;
    let is_first = numbers[0] & 0x7F == 0 && numbers[1..4] == [0, 0, 34];
    is_first.then(|| [b"fLaC\x80\0\0\x22", &numbers[4..]].concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_a_decoder_needs_is_left() {
        let mut found = Found::default();
        // A description of the pictures, and a note of 3 bytes
        let av1_settings = [0x81, 0, 0, 0, 0x0A, 2, 7, 7, 0x2A, 3, b'a', b'b', b'c'];
        assert_eq!(av1(&av1_settings).unwrap(), av1_settings[..8]);
        assert!(av1(&av1_settings[..11]).is_none());
        assert_eq!(
            vp9(&[1, 1, 0, 2, 1, 31, b'n', b'o', b'!']),
            [1, 1, 0, 2, 1, 31]
        );
        let head = b"OpusHead\x01\x02\x38\x01\x80\xBB\0\0\0\0\0";
        let longer = [&head[..], b"note"].concat();
        assert_eq!(opus(&longer).unwrap(), head);
        assert!(opus(&head[..15]).is_none());

        let first = [&b"\x01vorbis"[..], &[7; 23]].concat();
        let notes = b"\x03vorbis\x04\0\0\0Lavf\x01\0\0\0\x0B\0\0\0artist=Alex\x01";
        let packets = [&first[..], notes, b"\x05vorbisbooks"].map(<[u8]>::to_vec);
        let private = in_matroska(&packets);
        let out = settings("A_VORBIS", &private, &mut found).unwrap().unwrap();
        assert!(!out.written.windows(4).any(|part| part == b"Alex"));
        assert!(out.written.ends_with(b"\x05vorbisbooks"));
        assert!(found.notes.contains("a name"), "{:?}", found.notes);
        let again = settings("A_VORBIS", &out.written, &mut Found::default());
        assert_eq!(again.unwrap().unwrap().written, out.written);
        assert!(settings("V_THEORA", &[], &mut found).unwrap().is_none());
    }
}
