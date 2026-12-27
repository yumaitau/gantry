//! Writes Matroska and WebM recordings again (RFC 9559), with nothing but their pictures and sound. Browsers,
//! screen recorders, and OBS make them.

use super::codecs::{self, Settings};
use super::ebml::{
    broken, element, elements, end, put, put_unsigned, small_number, start, Element, Id,
};
use super::{Found, Rules};

const HEADER: Id = 0x1A45_DFA3;
const DOCTYPE: Id = 0x4282;
const SEGMENT: Id = 0x1853_8067;
const SEEK_HEAD: Id = 0x114D_9B74;
const INFO: Id = 0x1549_A966;
const TRACKS: Id = 0x1654_AE6B;
const CLUSTER: Id = 0x1F43_B675;
const CUES: Id = 0x1C53_BB6B;
const CHAPTERS: Id = 0x1043_A770;
const ATTACHMENTS: Id = 0x1941_A469;
const TAGS: Id = 0x1254_C367;
const VOID: Id = 0xEC;
const CHECKSUM: Id = 0xBF;

const SCALE: Id = 0x2A_D7B1;
const DURATION: Id = 0x4489;
const TITLE: Id = 0x7BA9;
const DATE: Id = 0x4461;
const MUXING_APP: Id = 0x4D80;
const WRITING_APP: Id = 0x5741;

const TRACK: Id = 0xAE;
const NUMBER: Id = 0xD7;
const UID: Id = 0x73C5;
const KIND: Id = 0x83;
const LANGUAGE: Id = 0x22_B59C;
const NAME: Id = 0x536E;
const CODEC: Id = 0x86;
const PRIVATE: Id = 0x63A2;
const VIDEO: Id = 0xE0;
const AUDIO: Id = 0xE1;
const COLOUR: Id = 0x55B0;
const MASTERING: Id = 0x55D0;
const PROJECTION: Id = 0x7670;
const ENCODINGS: Id = 0x6D80;
const DEFAULT_DURATION: Id = 0x23_E383;
const ALPHA: Id = 0x53C0;

const TIME: Id = 0xE7;
const SIMPLE_BLOCK: Id = 0xA3;
const GROUP: Id = 0xA0;
const BLOCK: Id = 0xA1;
const BLOCK_DURATION: Id = 0x9B;
const REFERENCE: Id = 0xFB;
const DISCARD: Id = 0x75A2;
const ADDITIONS: Id = 0x75A1;

const MOST_TRACKS: usize = 64;
const US: &[u8] = b"Gantry";

/// The numbers of a track that players use: its flags, the delays of its codec, and its size on the screen.
const TRACK_NUMBERS: &[Id] = &[0xB9, 0x88, 0x55AA, 0x9C, 0x56AA, 0x56BB, 0x23_4E7A];
const VIDEO_NUMBERS: &[Id] = &[
    0x9A, 0x9D, 0x53B8, 0xB0, 0xBA, 0x54AA, 0x54BB, 0x54CC, 0x54DD, 0x54B0, 0x54BA, 0x54B2, 0x54B3,
];
const COLOUR_NUMBERS: &[Id] = &[
    0x55B1, 0x55B2, 0x55B3, 0x55B4, 0x55B5, 0x55B6, 0x55B7, 0x55B8, 0x55B9, 0x55BA, 0x55BB, 0x55BC,
    0x55BD,
];
const MASTERING_FLOATS: &[Id] = &[
    0x55D1, 0x55D2, 0x55D3, 0x55D4, 0x55D5, 0x55D6, 0x55D7, 0x55D8, 0x55D9, 0x55DA,
];
const AUDIO_NUMBERS: &[Id] = &[0x9F, 0x6264];
const AUDIO_FLOATS: &[Id] = &[0xB5, 0x78B5];
/// Where a part of the picture is not shown
const CROPS: &[Id] = &[0x54AA, 0x54BB, 0x54CC, 0x54DD];

pub(super) fn is_webm(file: &[u8]) -> bool {
    let header = element(file, 0).filter(|(header, _)| header.id == HEADER);
    let parts = header.and_then(|(header, _)| elements(&header).ok());
    let kind = parts.and_then(|parts| Some(one(&parts, DOCTYPE)?.text()));
    kind.is_some_and(|kind| kind == "webm")
}

fn one<'a>(parts: &[Element<'a>], id: Id) -> Option<Element<'a>> {
    parts.iter().find(|part| part.id == id).copied()
}

/// The parts of the recording itself: what describes it, and the clusters of pictures and sound.
struct Top<'a> {
    is_webm: bool,
    parts: Vec<Element<'a>>,
    /// Bytes behind the end
    unused: usize,
}

fn is_top(id: Id) -> bool {
    matches!(
        id,
        SEEK_HEAD
            | INFO
            | TRACKS
            | CLUSTER
            | CUES
            | CHAPTERS
            | ATTACHMENTS
            | TAGS
            | HEADER
            | SEGMENT
    )
}

/// The parts of a cluster. One that a recorder left open goes on until the next part of the file, and one that
/// was cut off ends with its last whole block. Returns how long it is.
fn blocks<'a>(cluster: &Element<'a>) -> Result<(Vec<Element<'a>>, usize), String> {
    if !cluster.is_open {
        return Ok((elements(cluster)?, cluster.body.len()));
    }
    let (mut found, mut at) = (Vec::new(), 0);
    while let Some((next, length)) = element(&cluster.body[at..], cluster.at + at) {
        if is_top(next.id) || next.is_open {
            break;
        }
        found.push(next);
        at += length;
    }
    Ok((found, at))
}

impl<'a> Top<'a> {
    fn read(file: &'a [u8]) -> Result<Self, String> {
        let (header, mut at) = element(file, 0).ok_or_else(broken)?;
        if header.id != HEADER || header.is_open {
            return Err(broken());
        }
        let kind = one(&elements(&header)?, DOCTYPE).map(|kind| kind.text());
        let is_webm = match kind.as_deref() {
            Some("webm") => true,
            Some("matroska") => false,
            _ => return Err("It is no Matroska or WebM recording".to_string()),
        };
        let segment = loop {
            let (next, length) = element(&file[at..], at).ok_or_else(broken)?;
            match next.id {
                SEGMENT => break next,
                VOID | CHECKSUM if !next.is_open => at += length,
                _ => return Err(broken()),
            }
        };
        let mut parts = Vec::new();
        at = 0;
        while let Some((mut next, mut length)) = element(&segment.body[at..], segment.at + at) {
            match next.id {
                HEADER | SEGMENT => return Err("There are two recordings in it".to_string()),
                CLUSTER if next.is_open => {
                    let whole = blocks(&next)?.1;
                    length -= next.body.len() - whole;
                    next.body = &next.body[..whole];
                    next.is_open = false;
                }
                // The recorder was switched off in the middle of it.
                _ if next.is_open => break,
                _ => {}
            }
            parts.push(next);
            at += length;
        }
        Ok(Self {
            is_webm,
            parts,
            unused: file.len() - segment.at - at,
        })
    }

    fn all(&self, id: Id) -> impl Iterator<Item = &Element<'a>> {
        self.parts.iter().filter(move |part| part.id == id)
    }

    fn only(&self, id: Id) -> Result<Element<'a>, String> {
        let mut all = self.all(id);
        match (all.next(), all.next()) {
            (Some(first), None) => Ok(*first),
            (Some(first), Some(second)) if first.body == second.body => Ok(*first),
            (None, _) => Err("The recording is not described".to_string()),
            _ => Err("The recording is described twice".to_string()),
        }
    }
}

struct Track {
    number: u64,
    is_video: bool,
    settings: Settings,
    /// What was taken from the start of each frame to save space
    prefix: Vec<u8>,
    /// Nanoseconds of a frame, or 0
    frame: u64,
    /// The track as it is written
    entry: Vec<u8>,
    /// Whether its blocks stay as they are, because the policy keeps other tracks
    is_other: bool,
}

/// What was taken from the start of each frame. An error says why the frames cannot be read.
fn prefix(entry: &[Element]) -> Result<Vec<u8>, &'static str> {
    let Some(encodings) = one(entry, ENCODINGS) else {
        return Ok(Vec::new());
    };
    const UNKNOWN: &str = "The recording is compressed in a way that Gantry does not know";
    let encodings = elements(&encodings).map_err(|_| UNKNOWN)?;
    let [encoding] = &encodings[..] else {
        return Err(UNKNOWN);
    };
    let encoding = elements(encoding).map_err(|_| UNKNOWN)?;
    let number =
        |parts: &[Element], id, usual| one(parts, id).map_or(Some(usual), |part| part.unsigned());
    if number(&encoding, 0x5033, 0) != Some(0) {
        return Err("The recording is encrypted");
    }
    let compression = one(&encoding, 0x5034).ok_or(UNKNOWN)?;
    let compression = elements(&compression).map_err(|_| UNKNOWN)?;
    let is_prefix = number(&compression, 0x4254, 0) == Some(3);
    let is_for_frames = number(&encoding, 0x5032, 1) == Some(1);
    let taken = one(&compression, 0x4255).map_or(&[][..], |part| part.body);
    match is_prefix && is_for_frames && taken.len() <= 64 {
        true => Ok(taken.to_vec()),
        false => Err(UNKNOWN),
    }
}

/// Copy the parts that are numbers of a known kind.
fn copy_numbers(parts: &[Element], unsigned: &[Id], floats: &[Id], out: &mut Vec<u8>) {
    for id in unsigned {
        one(parts, *id).and_then(|part| part.copy_unsigned(out));
    }
    for id in floats {
        one(parts, *id).and_then(|part| part.copy_float(out));
    }
}

fn picture(video: &Element, rules: Rules, found: &mut Found) -> Result<Vec<u8>, String> {
    let parts = elements(video)?;
    let mut out = Vec::new();
    copy_numbers(&parts, VIDEO_NUMBERS, &[], &mut out);
    let is_cropping = |id: &Id| one(&parts, *id).is_some_and(|part| part.unsigned() != Some(0));
    found.is_cropped |= CROPS.iter().any(is_cropping);
    if rules.keeps_tracks {
        copy_numbers(&parts, &[ALPHA], &[], &mut out);
    }
    if let Some(colour) = one(&parts, COLOUR) {
        let parts = elements(&colour)?;
        let mut inner = Vec::new();
        copy_numbers(&parts, COLOUR_NUMBERS, &[], &mut inner);
        if let Some(mastering) = one(&parts, MASTERING) {
            let mut floats = Vec::new();
            copy_numbers(&elements(&mastering)?, &[], MASTERING_FLOATS, &mut floats);
            put(&mut inner, MASTERING, &floats);
        }
        put(&mut out, COLOUR, &inner);
    }
    if let Some(projection) = one(&parts, PROJECTION) {
        let mut inner = Vec::new();
        let parts = elements(&projection)?;
        copy_numbers(&parts, &[0x7671], &[0x7673, 0x7674, 0x7675], &mut inner);
        put(&mut out, PROJECTION, &inner);
    }
    Ok(out)
}

/// Read a track, and write it again. `None` if it is left out, and an error in `found` if nobody can clean it.
fn track(entry: &Element, rules: Rules, found: &mut Found) -> Result<Option<Track>, String> {
    let parts = elements(entry)?;
    let number = one(&parts, NUMBER).and_then(|part| part.unsigned());
    let number = number.filter(|n| *n > 0 && *n < 1 << 28);
    let number = number.ok_or("A track has no number")?;
    let kind = one(&parts, KIND).and_then(|part| part.unsigned());
    let codec = one(&parts, CODEC).map_or(String::new(), |codec| codec.text());
    let mut out = Vec::new();
    let is_video = match kind {
        Some(1) => true,
        Some(2) => false,
        other => {
            found.tracks.push(match other {
                Some(0x11) => "subtitles".to_string(),
                Some(0x21) => "notes for each moment, such as places".to_string(),
                _ => "a track of another kind".to_string(),
            });
            put(&mut out, TRACK, entry.body);
            return Ok(rules.keeps_tracks.then_some(Track {
                number,
                is_video: false,
                settings: Settings::default(),
                prefix: Vec::new(),
                frame: 0,
                entry: out,
                is_other: true,
            }));
        }
    };
    let private = one(&parts, PRIVATE).map_or(&[][..], |part| part.body);
    let settings = codecs::settings(&codec, private, found)?;
    let (settings, prefix) = match (settings, prefix(&parts)) {
        (Some(settings), Ok(prefix)) => (settings, prefix),
        (None, _) => {
            let codec: String = codec.chars().filter(|c| c.is_ascii_graphic()).collect();
            let codec: String = codec.chars().take(40).collect();
            found.cannot = Some(format!("Gantry does not know the format '{codec}'"));
            return Ok(None);
        }
        (_, Err(why)) => {
            found.cannot = Some(why.to_string());
            return Ok(None);
        }
    };
    let mut body = Vec::new();
    put_unsigned(&mut body, NUMBER, number);
    put_unsigned(&mut body, UID, number);
    put_unsigned(&mut body, KIND, if is_video { 1 } else { 2 });
    copy_numbers(&parts, TRACK_NUMBERS, &[], &mut body);
    let frame = one(&parts, DEFAULT_DURATION).and_then(|part| part.unsigned());
    if let Some(frame) = frame {
        put_unsigned(&mut body, DEFAULT_DURATION, frame);
    }
    let language = one(&parts, LANGUAGE).map(|part| part.text());
    let is_language =
        |text: &String| text.len() == 3 && text.bytes().all(|b| b.is_ascii_lowercase());
    if let Some(language) = language.filter(is_language) {
        put(&mut body, LANGUAGE, language.as_bytes());
    }
    if let Some(name) = one(&parts, NAME).filter(|name| !name.body.is_empty()) {
        found.notes.insert("the name of a track".to_string());
        if rules.keeps_notes {
            put(&mut body, NAME, name.body);
        }
    }
    put(&mut body, CODEC, codec.as_bytes());
    if !settings.written.is_empty() {
        put(&mut body, PRIVATE, &settings.written);
    }
    if is_video {
        let video = one(&parts, VIDEO).ok_or("The size of the pictures is missing")?;
        put(&mut body, VIDEO, &picture(&video, rules, found)?);
    } else if let Some(audio) = one(&parts, AUDIO) {
        let mut inner = Vec::new();
        copy_numbers(&elements(&audio)?, AUDIO_NUMBERS, AUDIO_FLOATS, &mut inner);
        put(&mut body, AUDIO, &inner);
    }
    put(&mut out, TRACK, &body);
    Ok(Some(Track {
        number,
        is_video,
        settings,
        prefix,
        frame: frame.unwrap_or(0),
        entry: out,
        is_other: false,
    }))
}

/// A block, taken apart.
struct Block<'a> {
    track: u64,
    time: i16,
    flags: u8,
    frames: Vec<&'a [u8]>,
}

/// Frames can share a block. There are three ways to say how long each one is.
fn frames(kind: u8, data: &[u8]) -> Option<Vec<&[u8]>> {
    if kind == 0 {
        return Some(vec![data]);
    }
    let count = usize::from(*data.first()?) + 1;
    let mut rest = &data[1..];
    let mut sizes: Vec<usize> = Vec::with_capacity(count);
    match kind {
        // The same for all
        2 => {
            let is_even = rest.len().is_multiple_of(count);
            sizes = vec![rest.len() / count; is_even.then_some(count)? - 1];
        }
        // As many bytes of 255 as fit, and one with what is left
        1 => {
            for _ in 1..count {
                let full = rest.iter().take_while(|byte| **byte == 255).count();
                sizes.push(full * 255 + usize::from(*rest.get(full)?));
                rest = &rest[full + 1..];
            }
        }
        // The first, and then how much more or less than the one before
        _ => {
            for n in 1..count {
                let (value, length) = small_number(rest)?;
                rest = &rest[length..];
                let middle = (1i64 << (7 * length - 1)) - 1;
                let value = value as i64;
                let size = match sizes.last() {
                    None if n == 1 => value,
                    before => *before? as i64 + value - middle,
                };
                sizes.push(usize::try_from(size).ok()?);
            }
        }
    }
    let mut found = Vec::with_capacity(count);
    for size in sizes {
        let (frame, more) = rest.split_at_checked(size)?;
        found.push(frame);
        rest = more;
    }
    found.push(rest);
    Some(found)
}

impl<'a> Block<'a> {
    fn read(data: &'a [u8]) -> Option<Self> {
        let (track, length) = small_number(data)?;
        let head = data.get(length..length + 3)?;
        Some(Self {
            track,
            time: i16::from_be_bytes([head[0], head[1]]),
            flags: head[2],
            frames: frames(head[2] >> 1 & 3, &data[length + 3..])?,
        })
    }

    /// Write it again, for `track`. Returns how many bytes were left out, and nothing if no frame is left.
    fn write(&self, track: &Track, is_simple: bool) -> Result<(Vec<u8>, usize), String> {
        let (mut all, mut left_out) = (Vec::with_capacity(self.frames.len()), 0);
        for frame in &self.frames {
            let whole = [&track.prefix[..], frame].concat();
            let mut out = whole;
            if let Some(units) = track.settings.units {
                let mut kept = Vec::with_capacity(out.len());
                left_out += units.copy(&out, &mut kept)?;
                out = kept;
            }
            if !out.is_empty() {
                all.push(out);
            }
        }
        let Some((last, others)) = all.split_last() else {
            return Ok((Vec::new(), left_out));
        };
        let mut out = Vec::new();
        // Numbers of up to four bytes, with their length in the first bits
        let length = (1..4)
            .find(|n| track.number < (1 << (7 * n)) - 1)
            .unwrap_or(4);
        let marked = (track.number as u32) | 1 << (7 * length);
        out.extend(&marked.to_be_bytes()[4 - length..]);
        out.extend(self.time.to_be_bytes());
        // Whether it can be shown alone, is not shown, and can be left out. The others mean nothing.
        let known = if is_simple { 0x89 } else { 0x08 };
        let is_shared = !others.is_empty();
        out.push(self.flags & known | if is_shared { 2 } else { 0 });
        if is_shared {
            out.push(others.len() as u8);
            for frame in others {
                out.extend(vec![255; frame.len() / 255]);
                out.push((frame.len() % 255) as u8);
            }
        }
        others.iter().for_each(|frame| out.extend(frame));
        out.extend(last);
        Ok((out, left_out))
    }
}

/// What is known about the recording when all clusters are written.
struct Index {
    /// Time and place of clusters that a player can start with
    starts: Vec<(u64, u64)>,
    /// In the units of the recording
    end: f64,
}

pub(super) fn clean(
    file: &[u8],
    rules: Rules,
    found: &mut Found,
    is_late: &dyn Fn() -> bool,
) -> Result<Option<Vec<u8>>, String> {
    let top = Top::read(file)?;
    found.unused += top.unused;
    let info = elements(&top.only(INFO)?)?;
    let scale = one(&info, SCALE).and_then(|scale| scale.unsigned());
    let scale = scale.unwrap_or(1_000_000).max(1);

    let mut tracks: Vec<Track> = Vec::new();
    let mut numbers = Vec::new();
    for entry in elements(&top.only(TRACKS)?)? {
        if entry.id != TRACK {
            continue;
        }
        if numbers.len() == MOST_TRACKS {
            return Err("There are too many tracks".to_string());
        }
        let next = track(&entry, rules, found)?;
        if found.cannot.is_some() {
            return Ok(None);
        }
        let number = one(&elements(&entry)?, NUMBER).and_then(|part| part.unsigned());
        if numbers.contains(&number) {
            return Err("Two tracks have the same number".to_string());
        }
        numbers.push(number);
        tracks.extend(next);
    }
    if tracks.iter().all(|track| track.is_other) {
        found.cannot = Some("There is no video or sound in it".to_string());
        return Ok(None);
    }
    look_for_notes(&top, &info, found);

    let mut out = Vec::with_capacity(file.len() + 1024);
    let mut header = Vec::new();
    for (id, value) in [(0x4286, 1), (0x42F7, 1), (0x42F2, 4), (0x42F3, 8)] {
        put_unsigned(&mut header, id, value);
    }
    let kind: &[u8] = if top.is_webm { b"webm" } else { b"matroska" };
    put(&mut header, DOCTYPE, kind);
    put_unsigned(&mut header, 0x4287, 4);
    put_unsigned(&mut header, 0x4285, 2);
    put(&mut out, HEADER, &header);
    let segment = start(&mut out, SEGMENT);

    // What comes first has the same length whatever the numbers in it are.
    let description = |places: [u64; 3], duration: f64| {
        let mut seeks = Vec::new();
        for (id, place) in [INFO, TRACKS, CUES].iter().zip(places) {
            let mut seek = Vec::new();
            put(&mut seek, 0x53AB, &id.to_be_bytes());
            put(&mut seek, 0x53AC, &place.to_be_bytes());
            put(&mut seeks, 0x4DBB, &seek);
        }
        let mut about = Vec::new();
        put_unsigned(&mut about, SCALE, scale);
        put(&mut about, DURATION, &duration.to_be_bytes());
        put(&mut about, MUXING_APP, US);
        put(&mut about, WRITING_APP, US);
        if rules.keeps_notes {
            let notes = info.iter().filter(|part| matches!(part.id, TITLE | DATE));
            notes.for_each(|note| put(&mut about, note.id, note.body));
        }
        let mut whole = Vec::new();
        put(&mut whole, SEEK_HEAD, &seeks);
        let info_at = whole.len() as u64;
        put(&mut whole, INFO, &about);
        let tracks_at = whole.len() as u64;
        let entries: Vec<&[u8]> = tracks.iter().map(|track| &track.entry[..]).collect();
        put(&mut whole, TRACKS, &entries.concat());
        for part in &top.parts {
            let is_kept = match part.id {
                TAGS => rules.keeps_notes,
                CHAPTERS | ATTACHMENTS => rules.keeps_tracks,
                _ => false,
            };
            if is_kept {
                put(&mut whole, part.id, part.body);
            }
        }
        (whole, info_at, tracks_at)
    };
    let (first, info_at, tracks_at) = description([0; 3], 0.0);
    out.extend(&first);

    let index = write_clusters(
        &top, &tracks, rules, scale, segment, &mut out, found, is_late,
    )?;
    let cues_at = (out.len() - segment) as u64;
    let lead = tracks.iter().find(|track| track.is_video);
    let lead = lead.or(tracks.iter().find(|track| !track.is_other));
    let mut cues = Vec::new();
    for (time, place) in &index.starts {
        let (mut cue, mut position) = (Vec::new(), Vec::new());
        put_unsigned(&mut cue, 0xB3, *time);
        put_unsigned(&mut position, 0xF7, lead.map_or(1, |track| track.number));
        put_unsigned(&mut position, 0xF1, *place);
        put(&mut cue, 0xB7, &position);
        put(&mut cues, 0xBB, &cue);
    }
    put(&mut out, CUES, &cues);
    let said = one(&info, DURATION).and_then(|part| part.float());
    let duration = said.filter(|n| n.is_finite() && *n > 0.0);
    let duration = duration.unwrap_or(index.end);
    let (first, ..) = description([info_at, tracks_at, cues_at], duration);
    out[segment..segment + first.len()].copy_from_slice(&first);
    end(&mut out, segment);
    Ok(Some(out))
}

/// Note what is about the recording, and not a part of it.
fn look_for_notes(top: &Top, info: &[Element], found: &mut Found) {
    let ours = |part: &Element| part.body == US || part.body.is_empty();
    for part in info.iter().filter(|part| !ours(part)) {
        let what = match part.id {
            TITLE => "a title",
            DATE => "the time",
            MUXING_APP | WRITING_APP => "the program",
            0x73A4 | 0x4444 | 0x3C_B923 | 0x3E_B923 => "the number of the recording",
            0x7384 | 0x3C_83AB | 0x3E_83BB => "names of files",
            _ => continue,
        };
        found.notes.insert(what.to_string());
    }
    for tags in top.all(TAGS).filter(|tags| !tags.body.is_empty()) {
        found.look_in(tags.body);
        found.notes.insert("a list of notes".to_string());
    }
    for (id, what) in [(CHAPTERS, "chapters"), (ATTACHMENTS, "attached files")] {
        if top.all(id).next().is_some() {
            found.tracks.push(what.to_string());
        }
    }
    let is_unknown = |part: &&Element| !is_top(part.id) && part.id != CHECKSUM;
    for part in top.parts.iter().filter(is_unknown) {
        found.unused += part.body.iter().filter(|byte| **byte != 0).count();
    }
}

#[allow(clippy::too_many_arguments)]
fn write_clusters(
    top: &Top,
    tracks: &[Track],
    rules: Rules,
    scale: u64,
    segment: usize,
    out: &mut Vec<u8>,
    found: &mut Found,
    is_late: &dyn Fn() -> bool,
) -> Result<Index, String> {
    let has_video = tracks.iter().any(|track| track.is_video);
    let (mut starts, mut last) = (Vec::new(), 0.0f64);
    let mut has_layer = false;
    for cluster in top.all(CLUSTER) {
        if is_late() {
            return Err("Cleaning the recording took too long".to_string());
        }
        let parts = elements(cluster)?;
        let time = one(&parts, TIME).and_then(|time| time.unsigned());
        let time = time.ok_or("A part of the recording has no time")?;
        let place = (out.len() - segment) as u64;
        let from = out.len();
        let body = start(out, CLUSTER);
        put_unsigned(out, TIME, time);
        let (mut count, mut start_time) = (0, None);
        for part in &parts {
            let group = match part.id {
                GROUP => elements(part)?,
                SIMPLE_BLOCK => vec![*part],
                TIME | CHECKSUM | 0xA7 | 0xAB | 0x5854 => continue,
                _ => {
                    found.unused += part.body.iter().filter(|byte| **byte != 0).count();
                    continue;
                }
            };
            let is_simple = part.id == SIMPLE_BLOCK;
            let id = if is_simple { SIMPLE_BLOCK } else { BLOCK };
            let data = one(&group, id).ok_or_else(broken)?.body;
            let block = Block::read(data).ok_or("A picture or sound is damaged")?;
            let Some(track) = tracks.iter().find(|track| track.number == block.track) else {
                continue;
            };
            let (written, left_out) = match track.is_other {
                true => (data.to_vec(), 0),
                false => block.write(track, is_simple)?,
            };
            found.hidden += left_out;
            if written.is_empty() {
                continue;
            }
            count += 1;
            let at = time as f64 + f64::from(block.time);
            let mut length = track.frame as f64 / scale as f64 * block.frames.len() as f64;
            let is_whole = match is_simple {
                true => {
                    put(out, SIMPLE_BLOCK, &written);
                    block.flags & 0x80 != 0
                }
                false => {
                    let mut inner = Vec::with_capacity(written.len() + 16);
                    put(&mut inner, BLOCK, &written);
                    for part in &group {
                        match part.id {
                            BLOCK_DURATION => {
                                part.copy_unsigned(&mut inner).ok_or_else(broken)?;
                                length = part.unsigned().unwrap_or(0) as f64;
                            }
                            REFERENCE | DISCARD => {
                                part.copy_signed(&mut inner).ok_or_else(broken)?;
                            }
                            ADDITIONS => {
                                has_layer = true;
                                if rules.keeps_tracks {
                                    put(&mut inner, ADDITIONS, part.body);
                                }
                            }
                            _ => {}
                        }
                    }
                    put(out, GROUP, &inner);
                    one(&group, REFERENCE).is_none()
                }
            };
            last = last.max(at + length);
            let is_lead = track.is_video || !has_video && !track.is_other;
            if is_lead && is_whole && start_time.is_none() {
                start_time = Some(at.max(0.0) as u64);
            }
        }
        if count == 0 {
            out.truncate(from);
            continue;
        }
        end(out, body);
        starts.extend(start_time.map(|time| (time, place)));
    }
    if has_layer {
        let what = "a second layer of the pictures, such as what is transparent";
        found.tracks.push(what.to_string());
    }
    Ok(Index { starts, end: last })
}

/// Where the frames of video and sound are.
pub(super) fn places(file: &[u8]) -> Result<Vec<(usize, usize)>, String> {
    let top = Top::read(file)?;
    let mut media = Vec::new();
    for entry in elements(&top.only(TRACKS)?)? {
        let parts = elements(&entry).unwrap_or_default();
        let number = |id| one(&parts, id).and_then(|part| part.unsigned());
        if entry.id == TRACK && matches!(number(KIND), Some(1 | 2)) {
            media.extend(number(NUMBER));
        }
    }
    let mut found = Vec::new();
    for cluster in top.all(CLUSTER) {
        for part in elements(cluster)? {
            let block = match part.id {
                SIMPLE_BLOCK => Some(part),
                GROUP => one(&elements(&part)?, BLOCK),
                _ => None,
            };
            let Some(block) = block else {
                continue;
            };
            let track = small_number(block.body).filter(|(track, _)| media.contains(track));
            if let Some((_, length)) = track {
                found.push((
                    block.at + (length + 3).min(block.body.len()),
                    block.at + block.body.len(),
                ));
            }
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_that_share_a_block_are_told_apart() {
        let long = vec![9u8; 300];
        let xiph = [&[2, 255, 45, 1][..], &long, &[1], &[2, 2]].concat();
        assert_eq!(frames(1, &xiph).unwrap(), [&long[..], &[1], &[2, 2]]);
        assert_eq!(frames(2, &[1, 5, 6, 7, 8]).unwrap(), [[5, 6], [7, 8]]);
        // The second is one longer than the first.
        let ebml = [2, 0x82, 0x80 | (63 + 1), 1, 1, 2, 2, 2, 3];
        assert_eq!(frames(3, &ebml).unwrap(), [&[1, 1][..], &[2, 2, 2], &[3]]);
        for (kind, data) in [
            (1, &[][..]),
            (1, &[1, 5, 1]),
            (1, &[1, 255]),
            (2, &[1, 5, 6, 7]),
            (3, &[2, 0x82, 0x80, 1, 1]),
        ] {
            assert!(frames(kind, data).is_none(), "{kind} {data:?}");
        }
    }

    #[test]
    fn a_block_is_written_in_one_way() {
        let track = Track {
            number: 300,
            is_video: false,
            settings: Settings::default(),
            prefix: vec![0xFF],
            frame: 0,
            entry: Vec::new(),
            is_other: false,
        };
        let data = [0x41, 0x2C, 0, 5, 0x80 | 0x70 | 4, 1, 7, 8];
        let block = Block::read(&data).unwrap();
        assert_eq!((block.track, block.time), (300, 5));
        let (out, _) = block.write(&track, true).unwrap();
        assert_eq!(out, [0x41, 0x2C, 0, 5, 0x82, 1, 2, 0xFF, 7, 0xFF, 8]);
        let same = Track {
            prefix: Vec::new(),
            ..track
        };
        let again = Block::read(&out).unwrap().write(&same, true).unwrap();
        assert_eq!(again.0, out);
    }
}
