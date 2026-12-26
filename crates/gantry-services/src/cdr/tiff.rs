//! TIFF files: scans and faxes with many pages, and maps and measurements with their position.
//!
//! Every page is written again with the same numbers. A map that lost its position, or heights that
//! were squeezed into the shades of a picture, would look fine and be wrong. So what the numbers mean
//! stays, as far as it is numbers too. Text, thumbnails, and everything unknown is left out.

use std::io::{Read, Seek, SeekFrom, Write};
use std::time::Instant;

use flate2::write::ZlibEncoder;
use flate2::Compression;
use gantry_models::{CdrPolicy, PolicyAction, ProcessingResultCode};
use image::{DynamicImage, GrayImage, RgbImage};
use tiff::decoder::{Decoder, DecodingResult, Limits};

use super::{is_timed_out, largest_total, ReportCollector};
use crate::pdf_scans::{open_fax, FaxKind, Page as FaxPage};
use crate::picture_text::to_grey;
use crate::qr_codes;

const PLACE: &str = "image/tiff";
const MOST_PAGES: usize = 5_000;
const MOST_DOTS: u64 = 4_000_000_000;
/// A few bytes of a fax can say that a whole page is white. This is more than a plan of 1.2 m needs.
const MOST_FAX_DOTS: u64 = 1_000_000_000;
/// Codes are looked for in a picture of this size at most, which takes every second or third dot of a
/// larger one.
const MOST_SEARCHED: u64 = 60_000_000;
const JPEG_QUALITY: u8 = 90;

// The tags that say how a page is stored, and what its numbers are.
const SUBFILE: u16 = 254;
const WIDTH: u16 = 256;
const HEIGHT: u16 = 257;
const BITS: u16 = 258;
const COMPRESSION: u16 = 259;
const PHOTOMETRIC: u16 = 262;
const STRIP_OFFSETS: u16 = 273;
const ORIENTATION: u16 = 274;
const SAMPLES: u16 = 277;
const ROWS_PER_STRIP: u16 = 278;
const STRIP_SIZES: u16 = 279;
const X_RESOLUTION: u16 = 282;
const Y_RESOLUTION: u16 = 283;
const PLANAR: u16 = 284;
const FAX_OPTIONS: u16 = 292;
const RESOLUTION_UNIT: u16 = 296;
const PREDICTOR: u16 = 317;
const PALETTE: u16 = 320;
const TILE_WIDTH: u16 = 322;
const TILE_HEIGHT: u16 = 323;
const TILE_OFFSETS: u16 = 324;
const TILE_SIZES: u16 = 325;
const EXTRA_SAMPLES: u16 = 338;
const SAMPLE_FORMAT: u16 = 339;
const JPEG_TABLES: u16 = 347;
const SUBSAMPLING: u16 = 530;
const FILL_ORDER: u16 = 266;
/// What says where a map is: the size of a dot, points on it, a matrix, and the reference system.
const PIXEL_SCALE: u16 = 33550;
const TIE_POINTS: u16 = 33922;
const TRANSFORMATION: u16 = 34264;
const GEO_KEYS: u16 = 34735;
const GEO_NUMBERS: u16 = 34736;
const GEO_TEXT: u16 = 34737;
/// How to get the position of a dot in a satellite picture.
const RATIONAL_POLYNOMIAL: u16 = 50844;
const GDAL_METADATA: u16 = 42112;
const GDAL_NO_DATA: u16 = 42113;

/// Tags with notes about a file: descriptions, the camera, programs, names, dates, and places.
const NOTES: [u16; 16] = [
    269, 270, 271, 272, 285, 305, 306, 315, 316, 700, 33432, 33723, 34377, 34665, 34675, 34853,
];

#[derive(Debug, Clone)]
struct Entry {
    tag: u16,
    kind: u16,
    count: usize,
    /// The value as it is in the file, whose order of bytes it has.
    value: Vec<u8>,
}

fn size_of(kind: u16) -> usize {
    match kind {
        3 | 8 => 2,
        4 | 9 | 11 | 13 => 4,
        5 | 10 | 12 | 16 | 17 | 18 => 8,
        _ => 1,
    }
}

struct Source<'a> {
    bytes: &'a [u8],
    is_little: bool,
}

impl Source<'_> {
    fn u16_of(&self, b: &[u8]) -> u16 {
        let b = [b[0], b[1]];
        if self.is_little {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        }
    }

    fn u32_of(&self, b: &[u8]) -> u32 {
        let b = [b[0], b[1], b[2], b[3]];
        if self.is_little {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        }
    }

    fn f64_of(&self, b: &[u8]) -> f64 {
        let mut all = [0; 8];
        all.copy_from_slice(b);
        if self.is_little {
            f64::from_le_bytes(all)
        } else {
            f64::from_be_bytes(all)
        }
    }

    fn at(&self, start: usize, length: usize) -> Option<&[u8]> {
        self.bytes.get(start..start.checked_add(length)?)
    }

    fn integers(&self, entry: &Entry) -> Vec<u32> {
        let size = size_of(entry.kind);
        let parts = entry.value.chunks_exact(size);
        match entry.kind {
            1 => entry.value.iter().map(|&b| b.into()).collect(),
            3 => parts.map(|b| self.u16_of(b).into()).collect(),
            4 => parts.map(|b| self.u32_of(b)).collect(),
            _ => Vec::new(),
        }
    }

    fn numbers(&self, entry: &Entry) -> Vec<f64> {
        match entry.kind {
            12 => {
                let parts = entry.value.as_chunks::<8>().0;
                parts.iter().map(|b| self.f64_of(b)).collect()
            }
            _ => Vec::new(),
        }
    }
}

/// The directory of a page.
struct Directory {
    /// Where it is, as the file says it.
    start: [u8; 4],
    entries: Vec<Entry>,
}

impl Directory {
    fn get(&self, tag: u16) -> Option<&Entry> {
        self.entries.iter().find(|entry| entry.tag == tag)
    }

    fn integers(&self, source: &Source, tag: u16) -> Vec<u32> {
        self.get(tag)
            .map(|e| source.integers(e))
            .unwrap_or_default()
    }

    fn integer(&self, source: &Source, tag: u16) -> Option<u32> {
        self.integers(source, tag).first().copied()
    }
}

/// Read all directories. Also returns where the last thing ends that any of them mentions.
fn directories(source: &Source, most_entries: usize) -> Result<(Vec<Directory>, usize), Problem> {
    let mut all = Vec::new();
    let mut end = 8;
    let mut entries_left = most_entries;
    let mut seen = std::collections::HashSet::new();
    let mut next = source.at(4, 4).map(|b| source.u32_of(b) as usize);
    while let Some(start) = next.filter(|start| *start != 0) {
        if !seen.insert(start) || all.len() >= MOST_PAGES {
            return Err("Its list of pages has no end".into());
        }
        let count = source.at(start, 2).ok_or("A page is cut short")?;
        let count = usize::from(source.u16_of(count));
        let table = source.at(start + 2, count * 12 + 4);
        let table = table.ok_or("A page is cut short")?;
        end = end.max(start + 2 + table.len());
        entries_left = entries_left.checked_sub(count).ok_or_else(|| Problem {
            id: 9004,
            code: "SYS-OBJLIMIT",
            result: ProcessingResultCode::StructuralLimitExceeded,
            reason: "It has too many entries".to_string(),
        })?;
        let mut entries = Vec::with_capacity(count);
        for entry in table[..count * 12].as_chunks::<12>().0 {
            let (tag, kind) = (source.u16_of(entry), source.u16_of(&entry[2..]));
            let count = source.u32_of(&entry[4..]) as usize;
            let length = count
                .checked_mul(size_of(kind))
                .ok_or("An entry is too long")?;
            let value = if length <= 4 {
                &entry[8..8 + length]
            } else {
                let at = source.u32_of(&entry[8..]) as usize;
                end = end.max(at.saturating_add(length));
                source.at(at, length).ok_or("An entry is cut short")?
            };
            entries.push(Entry {
                tag,
                kind,
                count,
                value: value.to_vec(),
            });
        }
        let start = u32::try_from(start).unwrap_or_default();
        let start = if source.is_little {
            start.to_le_bytes()
        } else {
            start.to_be_bytes()
        };
        let directory = Directory { start, entries };
        for (offsets, sizes) in [(STRIP_OFFSETS, STRIP_SIZES), (TILE_OFFSETS, TILE_SIZES)] {
            let offsets = directory.integers(source, offsets);
            for (at, size) in offsets.iter().zip(directory.integers(source, sizes)) {
                end = end.max((*at as usize).saturating_add(size as usize));
            }
        }
        all.push(directory);
        next = Some(source.u32_of(&table[count * 12..]) as usize);
    }
    if all.is_empty() {
        return Err("It has no page".into());
    }
    Ok((all, end))
}

/// The file with a directory of our own behind it, which the decoder reads instead of all others.
struct WithDirectory<'a> {
    header: [u8; 8],
    bytes: &'a [u8],
    directory: Vec<u8>,
    at: u64,
}

impl Read for WithDirectory<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let at = usize::try_from(self.at).unwrap_or(usize::MAX);
        let from = match at {
            0..8 => &self.header[at..],
            _ if at < self.bytes.len() => &self.bytes[at..],
            _ => self.directory.get(at - self.bytes.len()..).unwrap_or(&[]),
        };
        let length = from.len().min(out.len());
        out[..length].copy_from_slice(&from[..length]);
        self.at += length as u64;
        Ok(length)
    }
}

impl Seek for WithDirectory<'_> {
    fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
        let end = (self.bytes.len() + self.directory.len()) as u64;
        let to = match to {
            SeekFrom::Start(at) => Some(at),
            SeekFrom::End(by) => end.checked_add_signed(by),
            SeekFrom::Current(by) => self.at.checked_add_signed(by),
        };
        self.at = to.ok_or(std::io::ErrorKind::InvalidInput)?;
        Ok(self.at)
    }
}

/// A page as the decoder shall see it: as numbers that mean nothing, so that it does not change them.
fn plain<'a>(source: &Source<'a>, page: &Directory) -> WithDirectory<'a> {
    const NEEDED: [u16; 16] = [
        WIDTH,
        HEIGHT,
        BITS,
        COMPRESSION,
        FILL_ORDER,
        STRIP_OFFSETS,
        SAMPLES,
        ROWS_PER_STRIP,
        STRIP_SIZES,
        PLANAR,
        PREDICTOR,
        TILE_WIDTH,
        TILE_HEIGHT,
        TILE_OFFSETS,
        TILE_SIZES,
        JPEG_TABLES,
    ];
    let u16_bytes = |n: u16| {
        if source.is_little {
            n.to_le_bytes()
        } else {
            n.to_be_bytes()
        }
    };
    let u32_bytes = |n: u32| {
        if source.is_little {
            n.to_le_bytes()
        } else {
            n.to_be_bytes()
        }
    };
    let black_is_zero = Entry {
        tag: PHOTOMETRIC,
        kind: 3,
        count: 1,
        value: u16_bytes(1).to_vec(),
    };
    let kept = page.entries.iter();
    let kept = kept.filter(|e| NEEDED.contains(&e.tag) || e.tag == SAMPLE_FORMAT);
    let mut entries: Vec<&Entry> = kept.chain([&black_is_zero]).collect();
    entries.sort_by_key(|entry| entry.tag);
    entries.dedup_by_key(|entry| entry.tag);

    let start = source.bytes.len();
    let values_at = start + 2 + entries.len() * 12 + 4;
    let (mut directory, mut values) = (Vec::new(), Vec::<u8>::new());
    directory.extend(u16_bytes(entries.len() as u16));
    for entry in entries {
        directory.extend(u16_bytes(entry.tag));
        directory.extend(u16_bytes(entry.kind));
        directory.extend(u32_bytes(entry.count as u32));
        if entry.value.len() <= 4 {
            let mut value = entry.value.clone();
            value.resize(4, 0);
            directory.extend(value);
        } else {
            directory.extend(u32_bytes((values_at + values.len()) as u32));
            values.extend(&entry.value);
        }
    }
    directory.extend([0; 4]);
    directory.extend(values);
    let mut header = [0; 8];
    header.copy_from_slice(&source.bytes[..8]);
    header[4..].copy_from_slice(&u32_bytes(start as u32));
    WithDirectory {
        header,
        bytes: source.bytes,
        directory,
        at: 0,
    }
}

/// How the numbers of a page are written.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Packing {
    /// Black and white, for fax machines and scanners.
    Fax,
    /// Photos that were packed like this before. Anything else would be ten times as long.
    Jpeg,
    /// Everything else, without changing a number.
    Zlib,
}

/// The file that is being written, in the order of bytes that nearly everybody uses.
struct Target {
    out: Vec<u8>,
    /// Where the address of the next directory goes.
    link: usize,
}

impl Target {
    fn new() -> Self {
        let mut out = b"II*\0".to_vec();
        out.extend([0; 4]);
        Self { out, link: 4 }
    }

    /// Add data, and return where it starts, which has to be an even number.
    fn add(&mut self, data: &[u8]) -> Result<u32, String> {
        if !self.out.len().is_multiple_of(2) {
            self.out.push(0);
        }
        let at = u32::try_from(self.out.len()).map_err(|_| "It is too large".to_string())?;
        self.out.extend(data);
        Ok(at)
    }

    fn directory(&mut self, mut fields: Vec<Field>) -> Result<(), String> {
        fields.sort_by_key(|field| field.tag);
        let mut table = (fields.len() as u16).to_le_bytes().to_vec();
        for field in &fields {
            let (kind, count, value) = field.value.to_bytes();
            table.extend(field.tag.to_le_bytes());
            table.extend(kind.to_le_bytes());
            table.extend((count as u32).to_le_bytes());
            if value.len() <= 4 {
                let mut value = value;
                value.resize(4, 0);
                table.extend(value);
            } else {
                table.extend(self.add(&value)?.to_le_bytes());
            }
        }
        table.extend([0; 4]);
        let at = self.add(&table)?;
        self.out[self.link..self.link + 4].copy_from_slice(&at.to_le_bytes());
        self.link = at as usize + table.len() - 4;
        Ok(())
    }
}

enum Value {
    Shorts(Vec<u16>),
    Longs(Vec<u32>),
    Fractions(Vec<u32>),
    Numbers(Vec<f64>),
    Text(String),
}

impl Value {
    fn to_bytes(&self) -> (u16, usize, Vec<u8>) {
        match self {
            Self::Shorts(all) => (
                3,
                all.len(),
                all.iter().flat_map(|n| n.to_le_bytes()).collect(),
            ),
            Self::Longs(all) => (
                4,
                all.len(),
                all.iter().flat_map(|n| n.to_le_bytes()).collect(),
            ),
            Self::Fractions(all) => {
                let bytes = all.iter().flat_map(|n| n.to_le_bytes()).collect();
                (5, all.len() / 2, bytes)
            }
            Self::Numbers(all) => (
                12,
                all.len(),
                all.iter().flat_map(|n| n.to_le_bytes()).collect(),
            ),
            Self::Text(text) => (2, text.len() + 1, [text.as_bytes(), b"\0"].concat()),
        }
    }
}

struct Field {
    tag: u16,
    value: Value,
}

fn little_endian(numbers: DecodingResult) -> Vec<u8> {
    macro_rules! bytes {
        ($all:expr) => {
            $all.iter().flat_map(|n| n.to_le_bytes()).collect()
        };
    }
    match numbers {
        DecodingResult::U8(all) => all,
        DecodingResult::I8(all) => bytes!(all),
        DecodingResult::U16(all) => bytes!(all),
        DecodingResult::I16(all) => bytes!(all),
        DecodingResult::F16(all) => all.iter().flat_map(|n| n.to_bits().to_le_bytes()).collect(),
        DecodingResult::U32(all) => bytes!(all),
        DecodingResult::I32(all) => bytes!(all),
        DecodingResult::F32(all) => bytes!(all),
        DecodingResult::U64(all) => bytes!(all),
        DecodingResult::I64(all) => bytes!(all),
        DecodingResult::F64(all) => bytes!(all),
    }
}

/// Differences between neighbours pack better than the numbers. `stride` is the bytes of one dot.
fn as_differences(rows: &mut [u8], row_bytes: usize, stride: usize, size: usize) {
    for row in rows.chunks_exact_mut(row_bytes) {
        let mut at = row.len();
        while at >= stride + size {
            at -= size;
            match size {
                1 => row[at] = row[at].wrapping_sub(row[at - stride]),
                _ => {
                    let of = |b: &[u8]| u16::from_le_bytes([b[0], b[1]]);
                    let less = of(&row[at..]).wrapping_sub(of(&row[at - stride..]));
                    row[at..at + 2].copy_from_slice(&less.to_le_bytes());
                }
            }
        }
    }
}

fn zlib(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::new(4));
    let done = encoder.write_all(data).and_then(|()| encoder.finish());
    done.map_err(|e| format!("It could not be packed: {e}"))
}

/// The colours that a camera or scanner stores as brightness and two differences.
fn to_rgb(dots: &mut [u8]) {
    for dot in dots.as_chunks_mut::<3>().0 {
        let (y, cb, cr) = (
            f32::from(dot[0]),
            f32::from(dot[1]) - 128.0,
            f32::from(dot[2]) - 128.0,
        );
        let limited = |v: f32| v.round().clamp(0.0, 255.0) as u8;
        dot[0] = limited(y + 1.402 * cr);
        dot[1] = limited(y - 0.344_136 * cb - 0.714_136 * cr);
        dot[2] = limited(y + 1.772 * cb);
    }
}

/// What a page is, as far as it matters here.
struct Page {
    width: u32,
    height: u32,
    samples: usize,
    bits: usize,
    photometric: u32,
    is_planar: bool,
    is_tiled: bool,
    /// The size of a tile, or of a strip.
    part: (u32, u32),
    compression: u32,
}

impl Page {
    fn read(source: &Source, page: &Directory) -> Result<Self, String> {
        let get = |tag: u16, usual: u32| page.integer(source, tag).unwrap_or(usual);
        let (width, height) = (get(WIDTH, 0), get(HEIGHT, 0));
        let dots = u64::from(width) * u64::from(height);
        if dots == 0 || dots > MOST_DOTS {
            return Err("A page has an unusual size".to_string());
        }
        let is_tiled = page.get(TILE_OFFSETS).is_some();
        let part = if is_tiled {
            (get(TILE_WIDTH, 0), get(TILE_HEIGHT, 0))
        } else {
            (width, get(ROWS_PER_STRIP, height).clamp(1, height))
        };
        let dots = u64::from(part.0) * u64::from(part.1);
        if dots == 0 || dots > MOST_DOTS {
            return Err("A page has parts of an unusual size".to_string());
        }
        Ok(Self {
            width,
            height,
            samples: get(SAMPLES, 1) as usize,
            bits: get(BITS, 1) as usize,
            photometric: get(PHOTOMETRIC, 1),
            is_planar: get(PLANAR, 1) == 2,
            is_tiled,
            part,
            compression: get(COMPRESSION, 1),
        })
    }

    fn samples_in_part(&self) -> usize {
        if self.is_planar {
            1
        } else {
            self.samples
        }
    }

    fn packing(&self) -> Packing {
        let is_small = self.part.0 <= 65_500 && self.part.1 <= 65_500;
        match (self.bits, self.samples_in_part(), self.compression) {
            (1, 1, _) if !self.is_tiled && self.width <= 65_000 => Packing::Fax,
            (8, 1 | 3, 7) if is_small && !self.is_planar => Packing::Jpeg,
            _ => Packing::Zlib,
        }
    }

    /// Whether the picture can be painted on, and written again as it was otherwise.
    fn can_be_painted(&self) -> bool {
        !self.is_planar
            && matches!(
                (self.bits, self.samples, self.photometric),
                (1 | 8, 1, 0 | 1) | (8, 3, 2 | 6)
            )
    }
}

/// How much red, green, and blue add to how light a dot looks.
const WEIGHTS: [f32; 3] = [0.299, 0.587, 0.114];

/// The page as somebody sees it, with every `step`th dot of every `step`th row.
struct Seen {
    picture: GrayImage,
    step: u32,
    /// For numbers with more than 8 bits, whose lightest and darkest are not known in advance.
    deep: Vec<f32>,
    /// How light each colour of the table is.
    palette: Vec<f32>,
    /// The number that stands for nothing, and whether numbers have a sign or a point.
    nothing: Option<f32>,
    format: u32,
    /// Which number of a dot says how much covers what is behind it, and how much that is.
    cover: Option<(usize, GrayImage)>,
}

impl Seen {
    fn new(source: &Source, directory: &Directory, page: &Page) -> Self {
        let is_deep = page.bits > 8;
        let most = if is_deep {
            MOST_SEARCHED / 2
        } else {
            MOST_SEARCHED
        };
        let dots = u64::from(page.width) * u64::from(page.height);
        let step = (1..).find(|step| dots / u64::from(step * step) <= most);
        let step: u32 = step.unwrap_or(1);
        let (width, height) = (page.width.div_ceil(step), page.height.div_ceil(step));
        let palette = directory.integers(source, PALETTE);
        let colours = palette.len() / 3;
        let light_of = |colour: usize| -> f32 {
            let parts = WEIGHTS.iter().enumerate();
            parts
                .map(|(part, weight)| palette[part * colours + colour] as f32 / 257.0 * weight)
                .sum()
        };
        let nothing = directory.get(GDAL_NO_DATA).and_then(|entry| {
            let text = std::str::from_utf8(&entry.value).ok()?;
            text.trim_end_matches('\0').trim().parse().ok()
        });
        let extra = directory.integers(source, EXTRA_SAMPLES);
        let cover = page.samples.checked_sub(extra.len());
        let cover = cover.filter(|_| matches!(extra.first(), Some(1 | 2)));
        Self {
            picture: GrayImage::new(width, height),
            cover: cover.map(|sample| (sample, GrayImage::new(width, height))),
            step,
            deep: vec![
                0.0;
                if is_deep {
                    width as usize * height as usize
                } else {
                    0
                }
            ],
            palette: match page.photometric {
                3 => (0..colours).map(light_of).collect(),
                _ => Vec::new(),
            },
            nothing,
            format: directory.integer(source, SAMPLE_FORMAT).unwrap_or(1),
        }
    }

    /// One number of a row, counted from its start.
    fn number(&self, row: &[u8], bits: usize, at: usize) -> f32 {
        macro_rules! read {
            ($kind:ty) => {{
                const SIZE: usize = std::mem::size_of::<$kind>();
                let mut bytes = [0; SIZE];
                bytes.copy_from_slice(&row[at * SIZE..][..SIZE]);
                <$kind>::from_le_bytes(bytes)
            }};
        }
        match (bits, self.format) {
            (1..=7, _) => {
                let from = at * bits;
                let last = 8usize.saturating_sub(from % 8 + bits);
                f32::from((row[from / 8] >> last) & ((1 << bits) - 1))
            }
            (8, _) => f32::from(row[at]),
            (16, 2) => f32::from(read!(i16)),
            (16, 3) => f32::from(half::f16::from_bits(read!(u16))),
            (16, _) => f32::from(read!(u16)),
            (32, 2) => read!(i32) as f32,
            (32, 3) => read!(f32),
            (32, _) => read!(u32) as f32,
            (64, 2) => read!(i64) as f32,
            (64, 3) => read!(f64) as f32,
            (64, _) => read!(u64) as f32,
            _ => 0.0,
        }
    }

    /// Add a part. If each colour has its own parts, `plane` says which it is.
    fn add(&mut self, page: &Page, plane: usize, part: &Part) {
        let row_bytes = page.row_bytes(part.size.0);
        let samples = page.samples_in_part();
        let is_colour = page.samples >= 3 && matches!(page.photometric, 2 | 6);
        let is_ink = page.photometric == 5 && page.samples >= 4 && !page.is_planar;
        let weight = match (page.is_planar, is_colour) {
            (false, _) => 1.0,
            (true, true) => WEIGHTS.get(plane).copied().unwrap_or(0.0),
            (true, false) => f32::from(u8::from(plane == 0)),
        };
        let format = self.format;
        let mut covers = self.cover.take();
        let cover_at = covers
            .as_ref()
            .and_then(|(sample, _)| match page.is_planar {
                true => (*sample == plane).then_some(0),
                false => Some(*sample),
            });
        // The largest number that is white.
        let most = ((1u32 << page.bits.min(8)) - 1) as f32;
        let step = self.step;
        for (row, y) in part.rows.chunks_exact(row_bytes).zip(part.at.1..) {
            if !y.is_multiple_of(step) {
                continue;
            }
            for column in
                (0..part.size.0).filter(|column| (part.at.0 + column).is_multiple_of(step))
            {
                let at = column as usize * samples;
                let number = |sample: usize| self.number(row, page.bits, at + sample);
                let (px, py) = ((part.at.0 + column) / step, y / step);
                if let (Some(sample), Some((_, cover))) = (cover_at, &mut covers) {
                    let share = match (page.bits, format) {
                        (_, 3) => 255.0,
                        (1..=8, _) => 255.0 / most,
                        (bits, _) => 255.0 / ((1u64 << (bits.min(63))) - 1) as f32,
                    };
                    cover.put_pixel(px, py, image::Luma([(number(sample) * share) as u8]));
                }
                if weight == 0.0 {
                    continue;
                }
                let mut light = if is_ink {
                    let ink: f32 = (0..3).map(|n| number(n) / most * WEIGHTS[n]).sum();
                    (1.0 - ink) * (1.0 - number(3) / most) * 255.0
                } else if is_colour && !page.is_planar {
                    (0..3).map(|n| number(n) * WEIGHTS[n]).sum()
                } else {
                    number(0)
                };
                if page.bits > 8 {
                    if self.nothing == Some(light) {
                        light = f32::NAN;
                    }
                    let at = py as usize * self.picture.width() as usize + px as usize;
                    self.deep[at] += light * weight;
                    continue;
                }
                if let Some(colour) = self.palette.get(light as usize) {
                    light = *colour;
                } else if !is_ink {
                    light *= 255.0 / most;
                }
                if page.photometric == 0 {
                    light = 255.0 - light;
                }
                let dot = self.picture.get_pixel_mut(px, py);
                dot.0[0] = dot.0[0].saturating_add((light * weight).round() as u8);
            }
        }
        self.cover = covers;
    }

    /// The picture, with the lowest number as black and the highest as white if it is not known
    /// what they mean.
    fn finish(mut self, page: &Page) -> GrayImage {
        if !self.deep.is_empty() {
            let known = || self.deep.iter().filter(|n| n.is_finite());
            let low = known().copied().fold(f32::INFINITY, f32::min);
            let high = known().copied().fold(f32::NEG_INFINITY, f32::max);
            let range = if high > low { high - low } else { 1.0 };
            for (dot, number) in self.picture.pixels_mut().zip(&self.deep) {
                // Nothing at all becomes black.
                let light = ((number - low) / range * 255.0) as u8;
                dot.0[0] = if page.photometric == 0 {
                    255 - light
                } else {
                    light
                };
            }
        }
        let Some((_, cover)) = self.cover else {
            return self.picture;
        };
        let dots = self.picture.iter().zip(cover.iter());
        let dots = dots.flat_map(|(light, cover)| [*light, *cover]).collect();
        let picture = image::GrayAlphaImage::from_raw(cover.width(), cover.height(), dots);
        to_grey(DynamicImage::ImageLumaA8(picture.unwrap_or_default()))
    }
}

/// The numbers of a page as they are in the file, part by part.
struct Parts<'a> {
    source: &'a Source<'a>,
    page: &'a Page,
    kind: PartKind<'a>,
    count: u32,
}

enum PartKind<'a> {
    Fax {
        kind: FaxKind,
        offsets: Vec<u32>,
        sizes: Vec<u32>,
        is_reversed: bool,
    },
    Other(Box<Decoder<WithDirectory<'a>>>),
}

/// One part: where it starts, its size, and its rows, each of which starts at a byte.
struct Part {
    at: (u32, u32),
    size: (u32, u32),
    rows: Vec<u8>,
}

impl Page {
    fn row_bytes(&self, width: u32) -> usize {
        (width as usize * self.samples_in_part() * self.bits).div_ceil(8)
    }
}

impl<'a> Parts<'a> {
    fn new(source: &'a Source<'a>, directory: &Directory, page: &'a Page) -> Result<Self, String> {
        let is_reversed = match directory.integer(source, FILL_ORDER) {
            None | Some(1) => false,
            Some(2) if matches!(page.compression, 2..=4) => true,
            Some(_) => return Err("Its bits are in an unusual order".to_string()),
        };
        if matches!(page.compression, 2..=4) {
            let dots = u64::from(page.width) * u64::from(page.part.1);
            if page.is_tiled || page.bits != 1 || page.samples != 1 || dots > MOST_FAX_DOTS {
                return Err("A fax page has an unusual structure".to_string());
            }
            let options = directory.integer(source, FAX_OPTIONS).unwrap_or(0);
            let kind = FaxKind {
                k: match page.compression {
                    4 => -1,
                    3 if options & 1 != 0 => 1,
                    _ => 0,
                },
                has_line_ends: page.compression == 3,
                has_page_end: page.compression != 2,
                starts_rows_at_bytes: page.compression == 2,
                black_is_one: false,
            };
            let offsets = directory.integers(source, STRIP_OFFSETS);
            let count = page.height.div_ceil(page.part.1);
            if offsets.len() < count as usize {
                return Err("A page lacks a part".to_string());
            }
            return Ok(Self {
                source,
                page,
                kind: PartKind::Fax {
                    kind,
                    offsets,
                    sizes: directory.integers(source, STRIP_SIZES),
                    is_reversed,
                },
                count,
            });
        }
        let mut limits = Limits::default();
        limits.decoding_buffer_size = 1 << 30;
        limits.intermediate_buffer_size = 1 << 30;
        limits.ifd_value_size = 64 << 20;
        let failed = |e: tiff::TiffError| format!("A page could not be read: {e}");
        let decoder = Decoder::new(plain(source, directory)).map_err(failed)?;
        let mut decoder = decoder.with_limits(limits);
        let count = if page.is_tiled {
            decoder.tile_count()
        } else {
            decoder.strip_count()
        };
        Ok(Self {
            source,
            page,
            count: count.map_err(failed)?,
            kind: PartKind::Other(Box::new(decoder)),
        })
    }

    fn in_plane(&self) -> u32 {
        let planes = if self.page.is_planar {
            self.page.samples
        } else {
            1
        };
        (self.count / planes as u32).max(1)
    }

    /// Which number of the dots a part has, if it does not have all.
    fn plane(&self, part: u32) -> usize {
        (part / self.in_plane()) as usize
    }

    fn read(&mut self, number: u32) -> Result<Part, String> {
        let page = self.page;
        let in_plane = number % self.in_plane();
        let (width, height) = page.part;
        let at = if page.is_tiled {
            let across = page.width.div_ceil(width);
            (in_plane % across * width, in_plane / across * height)
        } else {
            (0, in_plane * height)
        };
        if at.0 >= page.width || at.1 >= page.height {
            return Err("A page has more parts than it needs".to_string());
        }
        let size = (width.min(page.width - at.0), height.min(page.height - at.1));
        let mut rows = match &mut self.kind {
            PartKind::Fax {
                kind,
                offsets,
                sizes,
                is_reversed,
            } => {
                let start = offsets[number as usize] as usize;
                let rest = self.source.bytes.get(start..).unwrap_or(&[]);
                let length = sizes
                    .get(number as usize)
                    .map_or(rest.len(), |size| *size as usize);
                let mut data = rest[..length.min(rest.len())].to_vec();
                if *is_reversed {
                    data.iter_mut().for_each(|byte| *byte = byte.reverse_bits());
                }
                let fax = open_fax(&data, size.0, size.1, kind, None)?;
                if fax.is_cut_short {
                    return Err("A fax page is cut short".to_string());
                }
                // A white dot is 0 in this format, whatever that means for the page.
                fax.into_rows().iter().map(|dots| !dots).collect()
            }
            PartKind::Other(decoder) => {
                let part = decoder.read_chunk(number);
                let part = part.map_err(|e| format!("A page could not be read: {e}"))?;
                little_endian(part)
            }
        };
        let length = page.row_bytes(size.0) * size.1 as usize;
        if rows.len() < length {
            return Err("A page is cut short".to_string());
        }
        rows.truncate(length);
        Ok(Part { at, size, rows })
    }
}

/// The page in colours, to paint over something on it.
fn painted_page(
    source: &Source,
    directory: &Directory,
    page: &Page,
) -> Result<DynamicImage, String> {
    let mut parts = Parts::new(source, directory, page)?;
    let mut picture = match page.samples {
        1 => DynamicImage::ImageLuma8(GrayImage::new(page.width, page.height)),
        3 => DynamicImage::ImageRgb8(RgbImage::new(page.width, page.height)),
        _ => return Err("A code on a transparent page cannot be painted over".to_string()),
    };
    for number in 0..parts.count {
        let mut part = parts.read(number)?;
        if page.photometric == 6 {
            to_rgb(&mut part.rows);
        }
        let row_bytes = page.row_bytes(part.size.0);
        for (row, y) in part.rows.chunks_exact(row_bytes).zip(part.at.1..) {
            for x in 0..part.size.0 {
                let at = x as usize * page.samples;
                match &mut picture {
                    DynamicImage::ImageRgb8(picture) => {
                        let dot = image::Rgb([row[at], row[at + 1], row[at + 2]]);
                        picture.put_pixel(part.at.0 + x, y, dot);
                    }
                    DynamicImage::ImageLuma8(picture) => {
                        let light = match page.bits {
                            1 if row[at / 8] & (0x80 >> (at % 8)) != 0 => 255,
                            1 => 0,
                            _ => row[at],
                        };
                        let light = if page.photometric == 0 {
                            255 - light
                        } else {
                            light
                        };
                        picture.put_pixel(part.at.0 + x, y, image::Luma([light]));
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(picture)
}

/// The fields for a page, without those that say where its parts are.
fn fields_of(source: &Source, directory: &Directory, page: &Page) -> Vec<Field> {
    let mut fields = Vec::new();
    let mut add = |tag: u16, value: Value| fields.push(Field { tag, value });
    add(WIDTH, Value::Longs(vec![page.width]));
    add(HEIGHT, Value::Longs(vec![page.height]));
    add(SAMPLES, Value::Shorts(vec![page.samples as u16]));
    add(BITS, Value::Shorts(vec![page.bits as u16; page.samples]));
    add(
        PLANAR,
        Value::Shorts(vec![if page.is_planar { 2 } else { 1 }]),
    );
    let shorts = |tag: u16| -> Vec<u16> {
        let all = directory.integers(source, tag).into_iter();
        all.filter_map(|n| u16::try_from(n).ok()).collect()
    };
    if let [turned @ 2..=8] = shorts(ORIENTATION)[..] {
        add(ORIENTATION, Value::Shorts(vec![turned]));
    }
    // A mask that says which dots of the page before count.
    if directory
        .integer(source, SUBFILE)
        .is_some_and(|kind| kind & 4 != 0)
    {
        add(SUBFILE, Value::Longs(vec![4]));
    }
    let formats = shorts(SAMPLE_FORMAT);
    if formats.iter().any(|format| *format != 1) {
        add(SAMPLE_FORMAT, Value::Shorts(vec![formats[0]; page.samples]));
    }
    let extra = shorts(EXTRA_SAMPLES);
    if !extra.is_empty() && extra.len() <= page.samples && extra.iter().all(|kind| *kind <= 2) {
        add(EXTRA_SAMPLES, Value::Shorts(extra));
    }
    let palette = shorts(PALETTE);
    if page.photometric == 3 && palette.len() == 3 << page.bits.min(16) {
        add(PALETTE, Value::Shorts(palette));
    }
    for tag in [X_RESOLUTION, Y_RESOLUTION] {
        let fraction = directory.get(tag).filter(|e| e.kind == 5 && e.count == 1);
        if let Some(entry) = fraction {
            let (of, by) = (
                source.u32_of(&entry.value),
                source.u32_of(&entry.value[4..]),
            );
            if of > 0 && by > 0 {
                add(tag, Value::Fractions(vec![of, by]));
            }
        }
    }
    if let [unit @ 1..=3] = shorts(RESOLUTION_UNIT)[..] {
        add(RESOLUTION_UNIT, Value::Shorts(vec![unit]));
    }
    fields.extend(meaning_of(source, directory, page.samples));
    fields
}

/// What the numbers of a map mean: where it is, which numbers stand for nothing, and their scale.
fn meaning_of(source: &Source, directory: &Directory, samples: usize) -> Vec<Field> {
    let mut fields = Vec::new();
    let numbers = |tag: u16| {
        let all = directory.get(tag).map(|entry| source.numbers(entry));
        all.unwrap_or_default()
    };
    for (tag, is_right) in [
        (PIXEL_SCALE, (|n| n == 3) as fn(usize) -> bool),
        (TIE_POINTS, |n| n > 0 && n % 6 == 0 && n <= 6000),
        (TRANSFORMATION, |n| n == 16),
        (RATIONAL_POLYNOMIAL, |n| n == 92),
    ] {
        let value = numbers(tag);
        if is_right(value.len()) {
            fields.push(Field {
                tag,
                value: Value::Numbers(value),
            });
        }
    }

    let keys: Vec<u16> = directory
        .get(GEO_KEYS)
        .filter(|entry| entry.kind == 3)
        .map(|entry| {
            source
                .integers(entry)
                .into_iter()
                .map(|n| n as u16)
                .collect()
        })
        .unwrap_or_default();
    if let [version, revision, minor, _, keys @ ..] = &keys[..] {
        let geo_numbers = numbers(GEO_NUMBERS);
        // A key has its value next to it, or says where that is among the numbers. Names are text.
        let kept = keys.as_chunks::<4>().0.iter().filter(|key| match key[1] {
            0 => key[2] == 1,
            GEO_NUMBERS => usize::from(key[2]) + usize::from(key[3]) <= geo_numbers.len(),
            _ => false,
        });
        let kept: Vec<u16> = kept.flatten().copied().collect();
        if !kept.is_empty() {
            let mut all = vec![*version, *revision, *minor, (kept.len() / 4) as u16];
            let uses_numbers = kept
                .as_chunks::<4>()
                .0
                .iter()
                .any(|key| key[1] == GEO_NUMBERS);
            all.extend(kept);
            fields.push(Field {
                tag: GEO_KEYS,
                value: Value::Shorts(all),
            });
            if uses_numbers {
                fields.push(Field {
                    tag: GEO_NUMBERS,
                    value: Value::Numbers(geo_numbers),
                });
            }
        }
    }

    let text = |tag: u16| {
        let entry = directory.get(tag).filter(|entry| entry.kind == 2)?;
        let text = std::str::from_utf8(&entry.value).ok()?;
        Some(text.trim_end_matches('\0').trim().to_string())
    };
    let is_number = |text: &str| text.len() <= 40 && text.parse::<f64>().is_ok();
    if let Some(nothing) = text(GDAL_NO_DATA).filter(|text| is_number(text)) {
        fields.push(Field {
            tag: GDAL_NO_DATA,
            value: Value::Text(nothing),
        });
    }
    if let Some(notes) = text(GDAL_METADATA) {
        let scale = scales_in(&notes, samples);
        if !scale.is_empty() {
            let xml = format!("<GDALMetadata>\n{scale}</GDALMetadata>\n");
            fields.push(Field {
                tag: GDAL_METADATA,
                value: Value::Text(xml),
            });
        }
    }
    fields
}

/// The scale and offset of each band, which are needed to read its numbers, from notes of GDAL.
fn scales_in(notes: &str, samples: usize) -> String {
    use std::sync::OnceLock;
    static ITEM: OnceLock<regex::Regex> = OnceLock::new();
    let item = ITEM.get_or_init(|| {
        let item = r#"<Item name="(?:SCALE|OFFSET)" sample="(\d{1,4})" role="(scale|offset)">([-+0-9.eE]{1,40})</Item>"#;
        regex::Regex::new(item).expect("static regex")
    });
    let mut all = String::new();
    for found in item.captures_iter(notes).take(2 * samples) {
        let (band, role, number) = (&found[1], &found[2], &found[3]);
        let is_right = band.parse::<usize>().is_ok_and(|band| band < samples);
        if is_right && number.parse::<f64>().is_ok() {
            let name = role.to_uppercase();
            all.push_str(&format!(
                "  <Item name=\"{name}\" sample=\"{band}\" role=\"{role}\">{number}</Item>\n"
            ));
        }
    }
    all
}

/// Everything of a page that is written, and the codes on it.
struct Written {
    fields: Vec<Field>,
    parts: Vec<Vec<u8>>,
    is_tiled: bool,
}

/// Write a picture as strips.
fn as_strips(picture: &DynamicImage, mut fields: Vec<Field>) -> Result<Written, String> {
    const ROWS: usize = 256;
    let samples = usize::from(picture.color().channel_count());
    let photometric = if samples == 1 { 1 } else { 2 };
    fields.retain(|field| !matches!(field.tag, SAMPLES | BITS | PLANAR | EXTRA_SAMPLES));
    for (tag, value) in [
        (SAMPLES, vec![samples as u16]),
        (BITS, vec![8; samples]),
        (PLANAR, vec![1]),
        (PHOTOMETRIC, vec![photometric]),
        (COMPRESSION, vec![8]),
        (PREDICTOR, vec![2]),
    ] {
        fields.push(Field {
            tag,
            value: Value::Shorts(value),
        });
    }
    fields.push(Field {
        tag: ROWS_PER_STRIP,
        value: Value::Longs(vec![ROWS as u32]),
    });
    let row_bytes = picture.width() as usize * samples;
    let strips = picture.as_bytes().chunks(row_bytes * ROWS).map(|rows| {
        let mut rows = rows.to_vec();
        as_differences(&mut rows, row_bytes, samples, 1);
        zlib(&rows)
    });
    let parts = strips.collect::<Result<_, _>>()?;
    Ok(Written {
        fields,
        parts,
        is_tiled: false,
    })
}

/// Why a file cannot be cleaned.
struct Problem {
    id: u32,
    code: &'static str,
    result: ProcessingResultCode,
    reason: String,
}

impl From<String> for Problem {
    fn from(reason: String) -> Self {
        Self {
            id: 4004,
            code: "IMG-CORRUPT",
            result: ProcessingResultCode::Rejected,
            reason,
        }
    }
}

impl From<&str> for Problem {
    fn from(reason: &str) -> Self {
        reason.to_string().into()
    }
}

struct Job<'a> {
    source: Source<'a>,
    policy: &'a CdrPolicy,
    started: Instant,
    /// How many more bytes of numbers may be unpacked.
    left: u64,
}

impl Job<'_> {
    fn charge(&mut self, part: &Part) -> Result<(), Problem> {
        let left = self.left.checked_sub(part.rows.len() as u64);
        self.left = left.ok_or_else(|| Problem {
            id: 9003,
            code: "SYS-STREAMBOMB",
            result: ProcessingResultCode::StructuralLimitExceeded,
            reason: "Its pages are larger than the policy allows".to_string(),
        })?;
        if is_timed_out(self.started, self.policy) {
            let seconds = self.policy.sys.timeout_secs;
            return Err(Problem {
                id: 9005,
                code: "SYS-TIMEOUT",
                result: ProcessingResultCode::TimeoutExceeded,
                reason: format!("Cleaning took longer than {seconds} seconds"),
            });
        }
        Ok(())
    }

    fn write(
        &mut self,
        directory: &Directory,
        collector: &mut ReportCollector,
    ) -> Result<Written, Problem> {
        let page = Page::read(&self.source, directory)?;
        let known = matches!(page.photometric, 0..=6 | 8 | 9);
        // The two other numbers of a dot can be shared by its neighbours, unless they are in a JPEG.
        let is_shared = page.photometric == 6
            && page.compression != 7
            && directory.integers(&self.source, SUBSAMPLING) != [1, 1];
        if !known || is_shared || page.samples == 0 || page.samples > 1000 {
            return Err("The colours of a page are stored in an unusual way".into());
        }
        let source = Source {
            bytes: self.source.bytes,
            is_little: self.source.is_little,
        };
        let mut parts = Parts::new(&source, directory, &page)?;
        let packing = page.packing();
        let mut seen = Seen::new(&source, directory, &page);
        let mut fields = fields_of(&source, directory, &page);
        let mut packed = Vec::with_capacity(parts.count as usize);
        let mut fax = Vec::new();
        let formats = directory.integers(&source, SAMPLE_FORMAT);
        let is_whole = formats.first().is_none_or(|format| matches!(format, 1 | 2));
        // Rows of whole numbers of one or two bytes.
        let size = page.bits / 8;
        let has_differences = packing == Packing::Zlib && is_whole && matches!(page.bits, 8 | 16);

        for number in 0..parts.count {
            let mut part = parts.read(number)?;
            self.charge(&part)?;
            let row_bytes = page.row_bytes(part.size.0);
            if page.photometric == 6 && page.samples_in_part() == 3 {
                to_rgb(&mut part.rows);
            }
            seen.add(&page, parts.plane(number), &part);
            if packing == Packing::Fax {
                fax.extend(part.rows.iter().map(|dots| !dots));
                continue;
            }
            // Every tile has the same size, also those that stick out at the edges.
            let (width, height) = if page.is_tiled { page.part } else { part.size };
            let whole_row = page.row_bytes(width);
            if (width, height) != part.size {
                let mut tile = vec![0; whole_row * height as usize];
                for (row, tile) in part
                    .rows
                    .chunks_exact(row_bytes)
                    .zip(tile.chunks_exact_mut(whole_row))
                {
                    tile[..row_bytes].copy_from_slice(row);
                }
                part.rows = tile;
            }
            packed.push(match packing {
                Packing::Jpeg => {
                    let colour = match page.samples {
                        1 => image::ExtendedColorType::L8,
                        _ => image::ExtendedColorType::Rgb8,
                    };
                    let mut data = Vec::new();
                    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut data, JPEG_QUALITY)
                        .encode(&part.rows, width, height, colour)
                        .map_err(|e| format!("A page could not be written: {e}"))?;
                    data
                }
                _ => {
                    if has_differences {
                        let stride = size * page.samples_in_part();
                        as_differences(&mut part.rows, whole_row, stride, size);
                    }
                    zlib(&part.rows)?
                }
            });
        }

        if let Some(painted) = self.without_codes(&source, directory, &page, seen, collector)? {
            return Ok(as_strips(&painted, fields)?);
        }
        let mut photometric = page.photometric;
        let mut compression = 8;
        let mut rows_per_strip = page.part.1;
        match packing {
            Packing::Jpeg => {
                compression = 7;
                if page.samples == 3 {
                    photometric = 6;
                    fields.push(Field {
                        tag: SUBSAMPLING,
                        value: Value::Shorts(vec![1, 1]),
                    });
                }
            }
            Packing::Zlib if photometric == 6 => photometric = 2,
            Packing::Zlib => {}
            Packing::Fax => {
                let page = FaxPage::new(page.width, page.height, fax);
                rows_per_strip = page.height;
                packed.push(match page.to_fax() {
                    Some(data) if data.len() < page.rows().len() => {
                        compression = 4;
                        data
                    }
                    _ => {
                        let rows: Vec<u8> = page.rows().iter().map(|dots| !dots).collect();
                        zlib(&rows)?
                    }
                });
            }
        }
        fields.push(Field {
            tag: COMPRESSION,
            value: Value::Shorts(vec![compression]),
        });
        fields.push(Field {
            tag: PHOTOMETRIC,
            value: Value::Shorts(vec![photometric as u16]),
        });
        if has_differences {
            fields.push(Field {
                tag: PREDICTOR,
                value: Value::Shorts(vec![2]),
            });
        }
        if page.is_tiled {
            fields.push(Field {
                tag: TILE_WIDTH,
                value: Value::Longs(vec![page.part.0]),
            });
            fields.push(Field {
                tag: TILE_HEIGHT,
                value: Value::Longs(vec![page.part.1]),
            });
        } else {
            fields.push(Field {
                tag: ROWS_PER_STRIP,
                value: Value::Longs(vec![rows_per_strip]),
            });
        }
        Ok(Written {
            fields,
            parts: packed,
            is_tiled: page.is_tiled,
        })
    }

    /// The page with its QR codes painted over, if there are any and the policy asks for that.
    fn without_codes(
        &self,
        source: &Source,
        directory: &Directory,
        page: &Page,
        seen: Seen,
        collector: &mut ReportCollector,
    ) -> Result<Option<DynamicImage>, String> {
        let step = seen.step;
        let codes = qr_codes::in_picture(&seen.finish(page));
        let action = self.policy.image.qr_codes;
        let is_covered = !codes.is_empty()
            && collector.apply(
                action,
                4005,
                "IMG-QRCODE",
                "image.qr_codes",
                PLACE,
                codes.describe(),
                "medium",
            );
        if !is_covered || action != PolicyAction::Sanitise {
            return Ok(None);
        }
        if step != 1 || !page.can_be_painted() {
            return Err("A QR code could not be painted over on a page of this kind".to_string());
        }
        let mut painted = painted_page(source, directory, page)?;
        if !qr_codes::cover(&mut painted, &codes) {
            return Err("A QR code could not be painted over".to_string());
        }
        Ok(Some(painted))
    }
}

/// A page to look at.
pub(crate) struct PageToSee<'a> {
    source: &'a Source<'a>,
    directory: &'a Directory,
}

impl PageToSee<'_> {
    /// Where the page starts, as the header of the file would say it.
    pub(crate) fn start(&self) -> [u8; 4] {
        self.directory.start
    }

    /// A picture in shades of grey, or why there is none.
    pub(crate) fn in_grey(&self) -> Result<GrayImage, String> {
        let page = Page::read(self.source, self.directory)?;
        let mut seen = Seen::new(self.source, self.directory, &page);
        let mut parts = Parts::new(self.source, self.directory, &page)?;
        for number in 0..parts.count {
            let mut part = parts.read(number)?;
            if page.photometric == 6 && page.samples_in_part() == 3 {
                to_rgb(&mut part.rows);
            }
            seen.add(&page, parts.plane(number), &part);
        }
        Ok(seen.finish(&page))
    }

    /// A picture in colours if the page has any that are easy to get.
    pub(crate) fn picture(&self) -> Result<DynamicImage, String> {
        let page = Page::read(self.source, self.directory)?;
        let dots = u64::from(page.width) * u64::from(page.height);
        if page.can_be_painted() && dots <= MOST_SEARCHED {
            return painted_page(self.source, self.directory, &page);
        }
        self.in_grey().map(DynamicImage::ImageLuma8)
    }
}

/// The pages of a file, to look at.
pub(crate) struct Pages<'a> {
    source: Source<'a>,
    directories: Vec<Directory>,
}

impl<'a> Pages<'a> {
    pub(crate) fn open(bytes: &'a [u8]) -> Result<Self, String> {
        let source = Source {
            bytes,
            is_little: bytes.starts_with(b"II"),
        };
        if !bytes.starts_with(b"II*\0") && !bytes.starts_with(b"MM\0*") {
            return Err("it does not start like a TIFF file".to_string());
        }
        let found = directories(&source, usize::MAX);
        let (directories, _) = found.map_err(|problem| problem.reason)?;
        Ok(Self {
            source,
            directories,
        })
    }

    pub(crate) fn all(&self) -> Vec<PageToSee<'_>> {
        let source = &self.source;
        let all = self.directories.iter();
        all.map(|directory| PageToSee { source, directory })
            .collect()
    }
}

/// Clean a TIFF file. Returns `None` if that is not possible, and the reason is in the report then.
pub(super) fn clean(
    bytes: &[u8],
    policy: &CdrPolicy,
    started: Instant,
    collector: &mut ReportCollector,
) -> Option<Vec<u8>> {
    let cleaned = rewrite(bytes, policy, started, collector);
    match cleaned {
        Ok(out) if !collector.disallowed => Some(out),
        Ok(_) => None,
        // The policy refused it, which is in the report already.
        Err(_) if collector.disallowed => None,
        Err(Problem {
            id,
            code,
            result,
            reason,
        }) => {
            let category = if id == 4004 {
                "image.structure"
            } else {
                "sys.limits"
            };
            collector.record_issue(id, code, category, PLACE, reason, "high", result);
            None
        }
    }
}

fn rewrite(
    bytes: &[u8],
    policy: &CdrPolicy,
    started: Instant,
    collector: &mut ReportCollector,
) -> Result<Vec<u8>, Problem> {
    let is_little = match bytes.get(..4) {
        Some(b"II\x2A\0") => true,
        Some(b"MM\0\x2A") => false,
        Some(b"II\x2B\0" | b"MM\0\x2B") => return Err("BigTIFF files cannot be cleaned".into()),
        _ => return Err("It does not start like a TIFF file".into()),
    };
    let source = Source { bytes, is_little };
    let (pages, end) = directories(&source, policy.sys.max_object_count)?;
    collector.object_count = pages.iter().map(|page| page.entries.len()).sum();

    if end < bytes.len() {
        let trailing = bytes.len() - end;
        collector.apply(
            policy.image.trailing_data,
            4002,
            "IMG-TRAILING",
            "image.trailing_data",
            "image/tiff/eof",
            format!("Stripped {trailing} unreferenced trailing bytes after TIFF payload"),
            "high",
        );
    }
    let all_entries = || pages.iter().flat_map(|page| &page.entries);
    let is_note = |tag: u16| NOTES.contains(&tag) || tag == GEO_TEXT;
    let notes = all_entries().filter(|entry| is_note(entry.tag)).count();
    if notes > 0 {
        collector.apply_count(
            policy.image.metadata,
            4001,
            "IMG-META",
            "image.metadata",
            "image/tiff/ifd",
            "Notes: descriptions, names, programs, dates, places, and colour profiles",
            "low",
            notes as u32,
        );
    }
    if collector.disallowed {
        return Err("The policy does not allow what is in it".into());
    }

    let is_copy = |page: &Directory| {
        let kind = page.integer(&source, SUBFILE).unwrap_or(0);
        // The old way of saying it.
        kind & 1 != 0 || page.integer(&source, 255) == Some(2)
    };
    let mut job = Job {
        source: Source { bytes, is_little },
        policy,
        started,
        left: largest_total(policy),
    };
    let mut target = Target::new();
    let mut unknown = 0;
    let mut copies = 0;
    for (number, page) in pages.iter().enumerate() {
        if is_copy(page) && number > 0 {
            copies += 1;
            continue;
        }
        let written = job.write(page, collector);
        let written = written.map_err(|problem| match pages.len() {
            1 => problem,
            _ => Problem {
                reason: format!("Page {}: {}", number + 1, problem.reason),
                ..problem
            },
        })?;
        unknown += page
            .entries
            .iter()
            .filter(|e| !is_note(e.tag) && !is_known(e.tag))
            .count();
        let mut fields = written.fields;
        let mut offsets = Vec::with_capacity(written.parts.len());
        let sizes = written.parts.iter().map(|part| part.len() as u32).collect();
        for part in &written.parts {
            offsets.push(target.add(part)?);
        }
        let (offsets_tag, sizes_tag) = match written.is_tiled {
            true => (TILE_OFFSETS, TILE_SIZES),
            false => (STRIP_OFFSETS, STRIP_SIZES),
        };
        fields.push(Field {
            tag: offsets_tag,
            value: Value::Longs(offsets),
        });
        fields.push(Field {
            tag: sizes_tag,
            value: Value::Longs(sizes),
        });
        target.directory(fields)?;
    }
    for (count, what) in [
        (copies, "smaller copies of pages"),
        (unknown, "unknown fields"),
    ] {
        if count > 0 {
            let what = format!("Left out {count} {what}");
            collector.record_remedy(4003, "IMG-REENCODE", "image.structure", PLACE, what, "low");
        }
    }
    Ok(target.out)
}

/// Whether the cleaned file says the same in another way, so that leaving the field out loses nothing.
fn is_known(tag: u16) -> bool {
    matches!(
        tag,
        SUBFILE
            | 255
            | WIDTH
            | HEIGHT
            | BITS
            | COMPRESSION
            | PHOTOMETRIC
            | FILL_ORDER
            | STRIP_OFFSETS
            | ORIENTATION
            | SAMPLES
            | ROWS_PER_STRIP
            | STRIP_SIZES
            | X_RESOLUTION
            | Y_RESOLUTION
            | PLANAR
            | FAX_OPTIONS
            | 293
            | RESOLUTION_UNIT
            | 297
            | PREDICTOR
            | PALETTE
            | TILE_WIDTH
            | TILE_HEIGHT
            | TILE_OFFSETS
            | TILE_SIZES
            | EXTRA_SAMPLES
            | SAMPLE_FORMAT
            | JPEG_TABLES
            | 529
            ..=532
                | PIXEL_SCALE
                | TIE_POINTS
                | TRANSFORMATION
                | GEO_KEYS
                | GEO_NUMBERS
                | RATIONAL_POLYNOMIAL
                | GDAL_METADATA
                | GDAL_NO_DATA
    )
}
