//! TIFF files keep every page and every number, and lose everything that is text.
//!
//! The files in `fixtures/tiffs` were made with GDAL and libtiff.

use std::io::Cursor;

use gantry_models::{CdrAnalysisReport, CdrOutcome, CdrPolicy, PolicyAction};
use gantry_services::cdr::protect_bytes;
use gantry_services::pictures_to_show::PicturesToShow;
use image::GrayImage;
use tiff::decoder::{Decoder, DecodingResult};
use tiff::encoder::{colortype, TiffEncoder};
use tiff::tags::Tag;

const HEIGHTS: &[u8] = include_bytes!("fixtures/tiffs/heights.tif");
const FOUR_BANDS: &[u8] = include_bytes!("fixtures/tiffs/four_bands.tif");
const MEASUREMENTS: &[u8] = include_bytes!("fixtures/tiffs/measurements.tif");
const AERIAL: &[u8] = include_bytes!("fixtures/tiffs/aerial.tif");
const FAXES: &[u8] = include_bytes!("fixtures/tiffs/faxes.tif");

fn clean_with(file: &[u8], policy: &CdrPolicy) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    protect_bytes(file, "image/tiff", "map.tif", policy)
}

/// The cleaned file. Cleaning that again finds nothing more.
fn cleaned(file: &[u8]) -> (CdrAnalysisReport, Vec<u8>) {
    let (report, clean) = clean_with(file, &CdrPolicy::default());
    let clean = clean.unwrap_or_else(|| panic!("{:?}", report.issue_items));
    let (again, _) = clean_with(&clean, &CdrPolicy::default());
    assert_eq!(again.outcome, CdrOutcome::Clean, "{again:?}");
    let has_name = clean.windows(7).any(|part| part == b"Citizen");
    assert!(!has_name, "a name is still in the file");
    (report, clean)
}

fn decoder(file: &[u8]) -> Decoder<Cursor<&[u8]>> {
    Decoder::new(Cursor::new(file)).unwrap()
}

/// All numbers of the first page, in the order of the file.
fn numbers(file: &[u8]) -> Vec<f64> {
    let mut decoder = decoder(file);
    let count = decoder.strip_count().or_else(|_| decoder.tile_count());
    let mut all = Vec::new();
    for part in 0..count.unwrap() {
        match decoder.read_chunk(part).unwrap() {
            DecodingResult::U8(part) => all.extend(part.into_iter().map(f64::from)),
            DecodingResult::U16(part) => all.extend(part.into_iter().map(f64::from)),
            DecodingResult::I16(part) => all.extend(part.into_iter().map(f64::from)),
            DecodingResult::F32(part) => all.extend(part.into_iter().map(f64::from)),
            other => panic!("{other:?}"),
        }
    }
    all
}

fn floats(file: &[u8], tag: Tag) -> Option<Vec<f64>> {
    decoder(file).get_tag_f64_vec(tag).ok()
}

fn text(file: &[u8], tag: Tag) -> Option<String> {
    decoder(file).get_tag_ascii_string(tag).ok()
}

fn assert_same_place(before: &[u8], after: &[u8]) {
    for tag in [Tag::ModelPixelScaleTag, Tag::ModelTiepointTag] {
        assert!(floats(before, tag).is_some());
        assert_eq!(floats(before, tag), floats(after, tag), "{tag:?}");
    }
    // The key 3072 names the reference system, by its number in the register of the EPSG.
    let keys = decoder(after).get_tag_u16_vec(Tag::GeoKeyDirectoryTag);
    let keys = keys.unwrap();
    assert!(
        keys.chunks(4).any(|key| key == [3072, 0, 1, 7855]),
        "{keys:?}"
    );
    assert_eq!(usize::from(keys[3]), keys.len() / 4 - 1);
    // What it says in words is left out, and nothing points there.
    assert_eq!(text(after, Tag::GeoAsciiParamsTag), None);
    assert!(keys.chunks(4).skip(1).all(|key| key[1] != 34737));
}

#[test]
fn heights_stay_heights_with_their_place_and_scale() {
    let (report, clean) = cleaned(HEIGHTS);
    assert_eq!(report.outcome, CdrOutcome::Sanitised);
    assert_same_place(HEIGHTS, &clean);
    assert_eq!(numbers(HEIGHTS), numbers(&clean));
    assert_eq!(text(&clean, Tag::GdalNodata).as_deref(), Some("-9999"));

    let notes = text(&clean, Tag::Unknown(42112)).unwrap();
    assert!(
        notes.contains(r#"<Item name="SCALE" sample="0" role="scale">0.10000000000000001</Item>"#)
    );
    assert!(notes.contains(r#"<Item name="OFFSET" sample="0" role="offset">12.5</Item>"#));
    assert!(!notes.contains("Survey") && !notes.contains("flown_by"));
    // The smaller copy of the page goes, as nobody checked that it shows the same.
    assert!(!decoder(&clean).more_images());
    let said = |what: &str| {
        report
            .remedy_items
            .iter()
            .any(|i| i.description.contains(what))
    };
    assert!(
        said("1 smaller copies of pages"),
        "{:?}",
        report.remedy_items
    );
}

#[test]
fn bands_that_nobody_sees_are_kept() {
    let (_, clean) = cleaned(FOUR_BANDS);
    assert_same_place(FOUR_BANDS, &clean);
    assert_eq!(numbers(FOUR_BANDS), numbers(&clean));
    assert_eq!(
        decoder(&clean).get_tag_u32(Tag::SamplesPerPixel).unwrap(),
        4
    );
}

#[test]
fn measurements_keep_their_fractions() {
    let (_, clean) = cleaned(MEASUREMENTS);
    assert_same_place(MEASUREMENTS, &clean);
    assert_eq!(numbers(MEASUREMENTS), numbers(&clean));
    assert!(numbers(&clean).iter().any(|number| number.fract() != 0.0));
}

#[test]
fn an_aerial_photo_looks_the_same() {
    let (_, clean) = cleaned(AERIAL);
    assert_same_place(AERIAL, &clean);
    // The colours the fixture was made from.
    let mut shown = PicturesToShow::new(1);
    shown.add_from(&clean, "map.tif");
    let picture = image::load_from_memory(&shown.pictures[0].file).unwrap();
    let picture = picture.into_rgb8();
    assert_eq!(picture.dimensions(), (128, 96));
    let mut off = 0.0;
    for (x, y, dot) in picture.enumerate_pixels() {
        let (x, y) = (f64::from(x), f64::from(y));
        let red = 128.0 + 100.0 * (x / 30.0).sin();
        let green = 128.0 + 90.0 * (y / 25.0).cos();
        for (is, was) in dot.0.iter().zip([red, green, x + y]) {
            off += (f64::from(*is) - was).abs();
        }
    }
    off /= f64::from(128 * 96 * 3);
    assert!(off < 3.0, "off by {off} on average");
}

/// A fax machine that sends the bits of a byte in reverse, and every other row as the difference to
/// the one before.
#[test]
fn every_page_of_a_fax_is_kept() {
    let (_, clean) = cleaned(FAXES);
    let mut decoder = decoder(&clean);
    for page in 0..3 {
        let DecodingResult::U8(rows) = decoder.read_image().unwrap() else {
            panic!("not a picture");
        };
        let picture = GrayImage::from_fn(200, 120, |x, y| {
            let byte = rows[(y * 200u32.div_ceil(8) + x / 8) as usize];
            image::Luma([if byte & (0x80 >> (x % 8)) != 0 {
                255
            } else {
                0
            }])
        });
        for (x, y, dot) in picture.enumerate_pixels() {
            let is_black = (20 + 50 * page..=45 + 50 * page).contains(&x) && (30..=80).contains(&y);
            assert_eq!(dot.0[0] == 0, is_black, "page {page} at {x}, {y}");
        }
        assert_eq!(decoder.more_images(), page < 2);
        if page < 2 {
            decoder.next_image().unwrap();
        }
    }
}

#[test]
fn a_fax_that_is_cut_short_is_refused() {
    let (report, clean) = clean_with(&FAXES[..FAXES.len() - 100], &CdrPolicy::default());
    assert_eq!(report.outcome, CdrOutcome::Disallowed);
    assert!(clean.is_none());
}

/// The length in the directory is not what the decoder gets. A fuzzer found this one.
#[test]
fn a_page_with_more_rows_than_it_says_does_no_harm() {
    let file = include_bytes!("fixtures/tiffs/more_rows.tif");
    let mut shown = PicturesToShow::new(1);
    shown.add_from(file, "map.tif");
    if let (_, Some(clean)) = clean_with(file, &CdrPolicy::default()) {
        cleaned(&clean);
    }
}

fn with_code() -> GrayImage {
    let code = include_bytes!("fixtures/tiffs/code.png");
    image::load_from_memory(code).unwrap().into_luma8()
}

#[test]
fn a_code_is_found_on_pages_that_are_no_ordinary_picture() {
    let picture = with_code();
    let (width, height) = picture.dimensions();
    let mut deep = Cursor::new(Vec::new());
    // Both shades are so dark that a decoder that only takes the upper 8 bits sees one.
    let dark: Vec<u16> = picture
        .iter()
        .map(|&light| u16::from(light) / 2 + 7)
        .collect();
    TiffEncoder::new(&mut deep)
        .unwrap()
        .write_image::<colortype::Gray16>(width, height, &dark)
        .unwrap();
    let mut policy = CdrPolicy::default();
    let (report, _) = clean_with(deep.get_ref(), &policy);
    let found = report
        .allowed_items
        .iter()
        .chain(&report.sanitisation_items);
    assert!(
        found.into_iter().any(|item| item.code == "IMG-QRCODE"),
        "{report:?}"
    );

    // Painting over it would mean to change measurements.
    policy.image.qr_codes = PolicyAction::Sanitise;
    let (report, clean) = clean_with(deep.get_ref(), &policy);
    assert_eq!(report.outcome, CdrOutcome::Disallowed);
    assert!(clean.is_none());
}

#[test]
fn a_code_is_painted_over_and_the_other_pages_stay() {
    let picture = with_code();
    let (width, height) = picture.dimensions();
    let plain: Vec<u8> = (0..width * height).map(|n| (n % 251) as u8).collect();
    let mut file = Cursor::new(Vec::new());
    let mut encoder = TiffEncoder::new(&mut file).unwrap();
    for page in [&plain, picture.as_raw()] {
        encoder
            .write_image::<colortype::Gray8>(width, height, page)
            .unwrap();
    }
    let mut policy = CdrPolicy::default();
    policy.image.qr_codes = PolicyAction::Sanitise;
    let (report, clean) = clean_with(file.get_ref(), &policy);
    assert_eq!(report.outcome, CdrOutcome::Sanitised, "{report:?}");
    let clean = clean.unwrap();
    let mut decoder = decoder(&clean);
    let page = |numbers: DecodingResult| match numbers {
        DecodingResult::U8(numbers) => numbers,
        other => panic!("{other:?}"),
    };
    assert_eq!(page(decoder.read_image().unwrap()), plain);
    decoder.next_image().unwrap();
    let second = page(decoder.read_image().unwrap());
    let second = GrayImage::from_raw(width, height, second).unwrap();
    assert!(gantry_services::qr_codes::in_picture(&second).is_empty());
    assert!(!gantry_services::qr_codes::in_picture(&picture).is_empty());
}
