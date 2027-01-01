//! The pictures that office scanners put in a PDF: black and white pages as fax data or JBIG2, and
//! colour ones as JPEG 2000.
//!
//! The decoders for these in PDF viewers have been attacked often, JBIG2 most of all. So a cleaned
//! file has none of what somebody else wrote: each picture is opened here, by decoders that cannot
//! touch memory that is not theirs, and written again as plain fax data or as a JPEG.

use std::time::Instant;

use hayro_ccitt::EncodingMode;
use image::{DynamicImage, GrayImage, RgbImage};
use lopdf::{Dictionary, Document, Object, ObjectId, Stream};

use crate::picture_text::{channels_of, indexed_shades, packed_picture, PackedPicture};

/// Colour needs 24 times the memory of black and white.
const MOST_COLOUR_DOTS: u64 = 60_000_000;
const MOST_DOTS: u64 = 270_000_000;
const MOST_MEMORY: usize = 256 << 20;
/// What the pages of a file share in JBIG2, such as the shapes of letters.
const MOST_SHARED: usize = 64 << 20;
const JPEG_QUALITY: u8 = 90;

/// A page in black and white, with one bit for each dot, 1 for white, and rows that start at a byte.
#[derive(Debug, PartialEq)]
pub(crate) struct Page {
    pub(crate) width: u32,
    pub(crate) height: u32,
    rows: Vec<u8>,
    /// Whether some of it was missing or damaged. It is white then.
    pub(crate) is_cut_short: bool,
}

impl Page {
    /// A page from rows that each start at a byte, in which 1 is white.
    pub(crate) fn new(width: u32, height: u32, rows: Vec<u8>) -> Self {
        Self {
            width,
            height,
            rows,
            is_cut_short: false,
        }
    }

    pub(crate) fn rows(&self) -> &[u8] {
        &self.rows
    }

    pub(crate) fn into_rows(self) -> Vec<u8> {
        self.rows
    }

    fn row_bytes(width: u32) -> usize {
        width.div_ceil(8) as usize
    }

    fn row(&self, number: u32) -> &[u8] {
        let length = Self::row_bytes(self.width);
        let start = number as usize * length;
        &self.rows[start..start + length]
    }

    fn dots(&self, row: u32) -> impl Iterator<Item = bool> + '_ {
        let row = self.row(row);
        (0..self.width as usize).map(move |x| row[x / 8] & (0x80 >> (x % 8)) != 0)
    }

    /// The same page with black and white swapped, as a PDF can ask for.
    fn inverted(mut self) -> Self {
        self.rows.iter_mut().for_each(|dots| *dots = !*dots);
        self
    }

    pub(crate) fn to_grey(&self) -> GrayImage {
        let mut grey = Vec::with_capacity(self.width as usize * self.height as usize);
        for row in 0..self.height {
            grey.extend(
                self.dots(row)
                    .map(|is_white| if is_white { 255 } else { 0 }),
            );
        }
        GrayImage::from_raw(self.width, self.height, grey).unwrap_or_default()
    }

    /// The page as fax data of group 4, which every viewer reads. `None` if that would not be the
    /// same page.
    pub(crate) fn to_fax(&self) -> Option<Vec<u8>> {
        let width = u16::try_from(self.width).ok()?;
        let mut encoder = fax::encoder::Encoder::new(fax::VecWriter::new());
        for row in 0..self.height {
            let dots = self.dots(row).map(|is_white| match is_white {
                true => fax::Color::White,
                false => fax::Color::Black,
            });
            encoder.encode_line(dots, u32::from(width)).ok()?;
        }
        let data = encoder.finish().ok()?.finish();
        let again = open_fax(&data, self.width, self.height, &FaxKind::default(), None).ok()?;
        let is_same =
            !again.is_cut_short && (0..self.height).all(|row| self.dots(row).eq(again.dots(row)));
        is_same.then_some(data)
    }
}

/// How fax data is written, as the PDF says.
#[derive(Debug)]
pub(crate) struct FaxKind {
    pub(crate) k: i64,
    pub(crate) has_line_ends: bool,
    pub(crate) has_page_end: bool,
    pub(crate) starts_rows_at_bytes: bool,
    pub(crate) black_is_one: bool,
}

impl Default for FaxKind {
    fn default() -> Self {
        Self {
            k: -1,
            has_line_ends: false,
            has_page_end: true,
            starts_rows_at_bytes: false,
            black_is_one: false,
        }
    }
}

struct Rows {
    page: Page,
    count: u32,
}

impl hayro_ccitt::Decoder for Rows {
    fn push_row(&mut self, changes: &[u32]) {
        if self.count == self.page.height {
            return;
        }
        let length = Page::row_bytes(self.page.width);
        let start = self.count as usize * length;
        let row = &mut self.page.rows[start..start + length];
        // The colour changes at each of these, and a row starts with white.
        for run in changes.chunks(2) {
            let from = run[0].min(self.page.width) as usize;
            let to = run.get(1).copied().unwrap_or(self.page.width);
            for x in from..to.min(self.page.width) as usize {
                row[x / 8] &= !(0x80 >> (x % 8));
            }
        }
        self.count += 1;
    }
}

fn in_time(until: Option<Instant>) -> impl Fn() -> bool + Send + Sync + 'static {
    move || until.is_some_and(|until| Instant::now() >= until)
}

pub(crate) fn open_fax(
    data: &[u8],
    width: u32,
    height: u32,
    kind: &FaxKind,
    until: Option<Instant>,
) -> Result<Page, String> {
    if width == 0 || height == 0 || u64::from(width) * u64::from(height) > MOST_DOTS {
        return Err("a fax page has an unusual size".to_string());
    }
    let settings = hayro_ccitt::DecodeSettings {
        columns: width,
        rows: height,
        end_of_block: kind.has_page_end,
        end_of_line: kind.has_line_ends,
        rows_are_byte_aligned: kind.starts_rows_at_bytes,
        encoding: match kind.k {
            ..0 => EncodingMode::Group4,
            0 => EncodingMode::Group3_1D,
            _ => EncodingMode::Group3_2D,
        },
        strict: false,
        cancel: Some(hayro_ccitt::CancelHandle::new(in_time(until))),
    };
    let mut rows = Rows {
        page: Page {
            width,
            height,
            rows: vec![0xFF; Page::row_bytes(width) * height as usize],
            is_cut_short: false,
        },
        count: 0,
    };
    let result = hayro_ccitt::decode(data, &mut rows, &settings);
    if result == Err(hayro_ccitt::DecodeError::Cancelled) {
        return Err("reading a fax page takes too long".to_string());
    }
    if rows.count == 0 {
        return Err("a fax page could not be read".to_string());
    }
    // Senders may stop early when the rest of a page is blank, but they say so.
    let says_so = kind.has_page_end && ends_with_a_mark(data);
    rows.page.is_cut_short = rows.count < height && (result.is_err() || !says_so);
    Ok(rows.page)
}

/// Whether the mark for the end of a line or page is among the last bits: eleven zeros and a one.
fn ends_with_a_mark(data: &[u8]) -> bool {
    let tail = &data[data.len().saturating_sub(12)..];
    let mut zeros = 0;
    for bit in tail
        .iter()
        .flat_map(|byte| (0..8).map(move |at| byte & (0x80 >> at) != 0))
    {
        if bit && zeros >= 11 {
            return true;
        }
        zeros = if bit { 0 } else { zeros + 1 };
    }
    false
}

pub(crate) fn open_jbig2(
    data: &[u8],
    shared: Option<&[u8]>,
    until: Option<Instant>,
) -> Result<Page, String> {
    let failed = |e: hayro_jbig2::DecodeError| format!("a JBIG2 page could not be read: {e}");
    let mut settings = hayro_jbig2::DecodeSettings {
        strict: true,
        memory_limit: Some(MOST_MEMORY),
        cancel: Some(hayro_jbig2::CancelHandle::new(in_time(until))),
    };
    let open = |settings: &hayro_jbig2::DecodeSettings| {
        let shared = shared.map(|shared| hayro_jbig2::Globals::new(shared, settings));
        let shared = shared.transpose()?;
        hayro_jbig2::Page::new_embedded(data, shared.as_ref(), settings)?.decode()
    };
    // Not every scanner keeps to the standard, but a page that lacks a part is not the same.
    let mut is_damaged = false;
    let bitmap = match open(&settings) {
        Err(_) => {
            settings.strict = false;
            is_damaged = true;
            open(&settings)
        }
        whole => whole,
    };
    let bitmap = bitmap.map_err(failed)?;
    let (width, height) = (bitmap.width(), bitmap.height());
    if width == 0 || height == 0 || u64::from(width) * u64::from(height) > MOST_DOTS {
        return Err("a JBIG2 page has an unusual size".to_string());
    }
    let length = Page::row_bytes(width);
    let mut rows = Vec::with_capacity(length * height as usize);
    for row in bitmap.rows() {
        let bytes = row.iter().flat_map(|word| (!word).to_be_bytes());
        rows.extend(bytes.take(length));
    }
    let page = Page {
        width,
        height,
        is_cut_short: is_damaged,
        rows,
    };
    let is_whole = page.rows.len() == length * height as usize;
    let is_empty = || (0..height).all(|row| page.dots(row).all(|is_white| is_white));
    if !is_whole || is_damaged && is_empty() {
        return Err("a JBIG2 page could not be read".to_string());
    }
    Ok(page)
}

/// Also returns whether some of it was missing or damaged.
pub(crate) fn open_jpeg2000(
    data: &[u8],
    until: Option<Instant>,
) -> Result<(DynamicImage, bool), String> {
    let open = |strict| {
        let settings = hayro_jpeg2000::DecodeSettings {
            strict,
            cancel: Some(hayro_jpeg2000::CancelHandle::new(in_time(until))),
            ..Default::default()
        };
        jpeg2000(data, &settings)
    };
    match open(true) {
        Ok(picture) => Ok((picture, false)),
        Err(_) => open(false).map(|picture| (picture, true)),
    }
}

fn jpeg2000(
    data: &[u8],
    settings: &hayro_jpeg2000::DecodeSettings,
) -> Result<DynamicImage, String> {
    let failed =
        |e: hayro_jpeg2000::DecodeError| format!("a JPEG 2000 picture could not be read: {e}");
    let picture = hayro_jpeg2000::Image::new(data, settings).map_err(failed)?;
    let (width, height) = (picture.width(), picture.height());
    let dots = u64::from(width) * u64::from(height);
    if dots == 0 || dots > MOST_COLOUR_DOTS {
        return Err("a JPEG 2000 picture has an unusual size".to_string());
    }
    let colours = usize::from(picture.color_space().num_channels());
    let mut context = hayro_jpeg2000::DecoderContext::default();
    let decoded = picture.decode(&mut context).map_err(failed)?;
    let channels = decoded.components().len();
    let has_all = |samples: usize| samples as u64 == dots;
    if channels < colours
        || !decoded
            .components()
            .iter()
            .all(|c| has_all(c.samples().len()))
    {
        return Err("a JPEG 2000 picture has an unusual structure".to_string());
    }
    let samples = decoded
        .data_u8()
        .map_err(|_| "reading a JPEG 2000 picture takes too long".to_string())?;
    // How opaque a dot is comes last, and a PDF says that elsewhere.
    let dots = samples.chunks_exact(channels).map(|dot| &dot[..colours]);
    let picture = match colours {
        1 => {
            let grey = dots.map(|dot| dot[0]).collect();
            GrayImage::from_raw(width, height, grey).map(DynamicImage::ImageLuma8)
        }
        3 => {
            let colour = dots.flatten().copied().collect();
            RgbImage::from_raw(width, height, colour).map(DynamicImage::ImageRgb8)
        }
        4 => {
            let colour = dots.flat_map(|dot| {
                let light = 255 - u32::from(dot[3]);
                [0, 1, 2].map(|ink| ((255 - u32::from(dot[ink])) * light / 255) as u8)
            });
            RgbImage::from_raw(width, height, colour.collect()).map(DynamicImage::ImageRgb8)
        }
        _ => None,
    };
    picture.ok_or_else(|| "a JPEG 2000 picture has an unusual number of colours".to_string())
}

/// What a scanner made, once it is open.
pub(crate) enum Scan {
    Page(Page),
    /// And whether some of it was missing or damaged.
    Colour(DynamicImage, bool),
}

/// Open a picture of a PDF in one of the formats of scanners. `None` if it is in another one.
pub(crate) fn open(
    doc: &Document,
    dict: &Dictionary,
    picture: &PackedPicture,
    until: Option<Instant>,
) -> Option<Result<Scan, String>> {
    let params = picture.params.as_ref().and_then(|p| p.as_dict().ok());
    let param = |key: &[u8]| params.and_then(|params| params.get_deref(key, doc).ok());
    let number = |key: &[u8]| param(key).and_then(|value| value.as_i64().ok());
    let is_set = |key: &[u8], usual: bool| {
        param(key).map_or(usual, |value| value.as_bool().unwrap_or(usual))
    };
    let open = || match picture.codec.as_deref()? {
        b"CCITTFaxDecode" | b"CCF" => {
            let width = u32::try_from(number(b"Columns").unwrap_or(1728)).unwrap_or(0);
            let kind = FaxKind {
                k: number(b"K").unwrap_or(0),
                has_line_ends: is_set(b"EndOfLine", false),
                has_page_end: is_set(b"EndOfBlock", true),
                starts_rows_at_bytes: is_set(b"EncodedByteAlign", false),
                black_is_one: is_set(b"BlackIs1", false),
            };
            let page = open_fax(&picture.data, width, picture.height, &kind, until);
            Some(page.map(|page| {
                Scan::Page(if kind.black_is_one {
                    page.inverted()
                } else {
                    page
                })
            }))
        }
        b"JBIG2Decode" => {
            let shared = match param(b"JBIG2Globals").map(Object::as_stream) {
                Some(Ok(stream)) if stream.is_compressed() => {
                    match stream.decompressed_content_with_limit(MOST_SHARED) {
                        Ok(shared) => Some(shared),
                        Err(e) => return Some(Err(format!("a JBIG2 page lacks a part: {e}"))),
                    }
                }
                Some(Ok(stream)) => Some(stream.content.clone()),
                Some(Err(_)) => return Some(Err("a JBIG2 page lacks a part".to_string())),
                None => None,
            };
            Some(open_jbig2(&picture.data, shared.as_deref(), until).map(Scan::Page))
        }
        b"JPXDecode" => {
            let is_transparent = dict.get_deref(b"SMaskInData", doc);
            if is_transparent.is_ok_and(|value| value.as_i64().is_ok_and(|kind| kind != 0)) {
                return Some(Err("a JPEG 2000 picture is transparent".to_string()));
            }
            Some(
                open_jpeg2000(&picture.data, until)
                    .map(|(picture, cut)| Scan::Colour(picture, cut)),
            )
        }
        _ => None,
    };
    // They are not written by us, and a page that nobody can read must not stop the server.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(open))
        .unwrap_or_else(|_| Some(Err("a scan could not be read".to_string())))
}

/// Write the pictures of scanners in a PDF again. Says for each what was done, or why it cannot be.
pub(crate) fn rewrite(
    doc: &mut Document,
    until: Instant,
) -> Vec<(ObjectId, Result<String, String>)> {
    let codec_of = |object: &Object| {
        let dict = &object.as_stream().ok()?.dict;
        let is_picture = dict.get_deref(b"Subtype", doc).and_then(Object::as_name);
        if is_picture.ok()? != b"Image" {
            return None;
        }
        let last = match dict.get_deref(b"Filter", doc).ok()? {
            Object::Array(filters) => match filters.last()? {
                Object::Reference(id) => doc.get_object(*id).ok()?,
                filter => filter,
            },
            filter => filter,
        };
        match last.as_name().ok()? {
            b"CCITTFaxDecode" | b"CCF" => Some("fax data"),
            b"JBIG2Decode" => Some("JBIG2"),
            b"JPXDecode" => Some("JPEG 2000"),
            _ => None,
        }
    };
    let scans = doc
        .objects
        .iter()
        .filter_map(|(id, object)| Some((*id, codec_of(object)?)));
    let scans: Vec<_> = scans.collect();
    let mut results = Vec::new();
    for (id, codec) in scans {
        let written = doc
            .get_object(id)
            .and_then(Object::as_stream)
            .map_err(|e| e.to_string())
            .and_then(|stream| written_again(doc, stream, until));
        results.push((
            id,
            written.map(|(stream, is_damaged)| {
                doc.objects.insert(id, stream.into());
                let note = if is_damaged {
                    ", though part of it is damaged"
                } else {
                    ""
                };
                format!("Picture of a scanner ({codec}) written again in a simpler format{note}")
            }),
        ));
    }
    results
}

/// The picture in another format, and whether some of it was missing.
fn written_again(
    doc: &Document,
    stream: &Stream,
    until: Instant,
) -> Result<(Stream, bool), String> {
    let old = &stream.dict;
    let picture = packed_picture(doc, stream)?;
    let scan = open(doc, old, &picture, Some(until)).ok_or("its format is unknown")??;
    let is_mask = old
        .get_deref(b"ImageMask", doc)
        .is_ok_and(|value| value.as_bool().unwrap_or(false));
    let mut dict = old.clone();
    for key in ["Filter", "DecodeParms", "Length", "SMaskInData"] {
        dict.remove(key.as_bytes());
    }
    let (width, height) = match &scan {
        Scan::Page(page) => (page.width, page.height),
        Scan::Colour(picture, _) => (picture.width(), picture.height()),
    };
    dict.set("Width", i64::from(width));
    dict.set("Height", i64::from(height));
    match scan {
        Scan::Page(page) => {
            dict.set("BitsPerComponent", 1);
            let is_damaged = page.is_cut_short;
            if !is_mask && !old.has(b"ColorSpace") {
                dict.set("ColorSpace", "DeviceGray");
            }
            if let Some(data) = page.to_fax().filter(|data| data.len() < page.rows.len()) {
                dict.set("Filter", "CCITTFaxDecode");
                let mut params = Dictionary::new();
                params.set("K", -1);
                params.set("Columns", i64::from(width));
                params.set("Rows", i64::from(height));
                dict.set("DecodeParms", params);
                return Ok((Stream::new(dict, data).with_compression(false), is_damaged));
            }
            Ok((packed(dict, page.rows)?, is_damaged))
        }
        Scan::Colour(picture, is_damaged) => {
            if is_mask {
                return Err("a mask is no JPEG 2000 picture".to_string());
            }
            dict.set("BitsPerComponent", 8);
            // The samples of this format say themselves what they mean.
            dict.remove(b"Decode");
            let colours = usize::from(picture.color().channel_count());
            let space = old.get_deref(b"ColorSpace", doc).ok();
            let palette = space
                .map(|space| indexed_shades(doc, space))
                .transpose()?
                .flatten();
            if palette.is_some() {
                // Each sample is the number of a colour, which a JPEG would change.
                return match picture {
                    DynamicImage::ImageLuma8(numbers) => {
                        Ok((packed(dict, numbers.into_raw())?, is_damaged))
                    }
                    _ => Err("a picture has colours of its own and a palette".to_string()),
                };
            }
            if space.and_then(|space| channels_of(doc, space, 0)) != Some(colours) {
                let name = if colours == 1 {
                    "DeviceGray"
                } else {
                    "DeviceRGB"
                };
                dict.set("ColorSpace", name);
            }
            let mut data = Vec::new();
            image::codecs::jpeg::JpegEncoder::new_with_quality(&mut data, JPEG_QUALITY)
                .encode_image(&picture)
                .map_err(|e| format!("a picture could not be written again: {e}"))?;
            dict.set("Filter", "DCTDecode");
            Ok((Stream::new(dict, data).with_compression(false), is_damaged))
        }
    }
}

fn packed(dict: Dictionary, samples: Vec<u8>) -> Result<Stream, String> {
    let mut stream = Stream::new(dict, samples);
    let done = stream.compress();
    done.map_err(|e| format!("a picture could not be written again: {e}"))?;
    Ok(stream)
}
