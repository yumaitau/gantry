//! PDFs from office scanners are opened and written again without the formats of the scanner.
//!
//! `fixtures/scans` was made with jbig2enc (`letters.*` shares the shapes of letters between pages),
//! OpenJPEG, and Pillow.

use gantry_models::{CdrOutcome, CdrPolicy};
use gantry_services::cdr::protect_bytes;
use image::{DynamicImage, GrayImage};
use lopdf::{dictionary, Dictionary, Document, Object, Stream};

const PAGE: &[u8] = include_bytes!("fixtures/scans/page.png");
const JBIG2: &[u8] = include_bytes!("fixtures/scans/page.jb2");
const JBIG2_LETTERS: &[u8] = include_bytes!("fixtures/scans/letters.jb2");
const LETTERS: &[u8] = include_bytes!("fixtures/scans/letters.sym");
const PHOTO: &[u8] = include_bytes!("fixtures/scans/photo.png");
const JPEG_2000: &[u8] = include_bytes!("fixtures/scans/photo.jp2");
const CODESTREAM: &[u8] = include_bytes!("fixtures/scans/photo.j2k");

fn page() -> GrayImage {
    image::load_from_memory(PAGE).unwrap().to_luma8()
}

/// A PDF with one page that shows this picture.
fn pdf(picture: impl FnOnce(&mut Document) -> Stream) -> Vec<u8> {
    let mut doc = Document::with_version("1.7");
    let picture = picture(&mut doc);
    let picture = doc.add_object(picture);
    let content = Stream::new(dictionary! {}, b"q 595 0 0 842 0 0 cm /Im0 Do Q".to_vec());
    let content = doc.add_object(content);
    let parent = doc.new_object_id();
    let page = doc.add_object(dictionary! {
        "Type" => "Page", "Parent" => parent, "Contents" => content,
        "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
        "Resources" => dictionary! { "XObject" => dictionary! { "Im0" => picture } },
    });
    let tree = dictionary! { "Type" => "Pages", "Kids" => vec![page.into()], "Count" => 1 };
    doc.objects.insert(parent, tree.into());
    let catalog = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => parent });
    doc.trailer.set("Root", catalog);
    let mut bytes = Vec::new();
    doc.save_to(&mut bytes).unwrap();
    bytes
}

fn scan((width, height): (u32, u32), filter: &str, more: Dictionary, data: &[u8]) -> Stream {
    let mut dict = dictionary! {
        "Type" => "XObject", "Subtype" => "Image", "Filter" => filter,
        "Width" => i64::from(width), "Height" => i64::from(height),
    };
    dict.extend(&more);
    Stream::new(dict, data.to_vec())
}

/// The picture in a cleaned PDF, as its samples say, and how it is packed.
fn cleaned(name: &str, bytes: &[u8], policy: &CdrPolicy) -> (DynamicImage, String) {
    let (report, out) = protect_bytes(bytes, "document/pdf", "scan.pdf", policy);
    assert_eq!(report.outcome, CdrOutcome::Sanitised, "{name}: {report:?}");
    let doc = Document::load_mem(&out.unwrap()).unwrap();
    let is_picture = |stream: &&Stream| {
        let kind = stream.dict.get(b"Subtype").and_then(Object::as_name);
        kind.is_ok_and(|kind| kind == b"Image")
    };
    let streams = doc.objects.values().filter_map(|o| o.as_stream().ok());
    let stream = streams.into_iter().find(is_picture).unwrap();
    let number = |dict: &Dictionary, key: &[u8]| dict.get(key).unwrap().as_i64().unwrap() as u32;
    let (width, height) = (
        number(&stream.dict, b"Width"),
        number(&stream.dict, b"Height"),
    );
    let filter = stream.dict.get(b"Filter").unwrap().as_name().unwrap();
    let filter = String::from_utf8_lossy(filter).into_owned();
    let picture = match filter.as_str() {
        "DCTDecode" => image::load_from_memory(&stream.content).unwrap(),
        "CCITTFaxDecode" => {
            let params = stream.dict.get(b"DecodeParms").unwrap().as_dict().unwrap();
            assert_eq!(params.get(b"K").unwrap().as_i64().unwrap(), -1);
            assert_eq!(number(params, b"Columns"), width);
            let mut grey = GrayImage::new(width, height);
            let mut row = 0;
            let data = stream.content.iter().copied();
            fax::decoder::decode_g4(data, width as u16, Some(height as u16), |changes| {
                for (x, colour) in fax::decoder::pels(changes, width as u16).enumerate() {
                    let light = if colour == fax::Color::White { 255 } else { 0 };
                    grey.put_pixel(x as u32, row, image::Luma([light]));
                }
                row += 1;
            })
            .unwrap();
            assert_eq!(row, height, "{name}");
            grey.into()
        }
        other => panic!("{name}: {other}"),
    };
    (picture, filter)
}

/// How many of a hundred dots are the same.
fn likeness(a: &GrayImage, b: &GrayImage) -> f64 {
    assert_eq!(a.dimensions(), b.dimensions());
    let same = a
        .iter()
        .zip(b.iter())
        .filter(|(a, b)| a.abs_diff(**b) < 24)
        .count();
    100.0 * same as f64 / a.len() as f64
}

fn fax_data(page: &GrayImage) -> Vec<u8> {
    let mut encoder = fax::encoder::Encoder::new(fax::VecWriter::new());
    for row in page.rows() {
        let dots = row.map(|dot| match dot.0[0] {
            0 => fax::Color::Black,
            _ => fax::Color::White,
        });
        encoder.encode_line(dots, page.width() as u16).unwrap();
    }
    encoder.finish().unwrap().finish()
}

#[test]
fn black_and_white_pages_stay_as_they_are() {
    let page = page();
    let size = page.dimensions();
    let policy = CdrPolicy::preset_default();
    let grey = || dictionary! { "ColorSpace" => "DeviceGray", "BitsPerComponent" => 1 };
    let fax = |black_is_one: bool| {
        let mut dict = grey();
        let params = dictionary! {
            "K" => -1, "Columns" => i64::from(size.0), "Rows" => i64::from(size.1),
            "BlackIs1" => black_is_one,
        };
        dict.set("DecodeParms", params);
        dict
    };

    let jbig2 = pdf(|_| scan(size, "JBIG2Decode", grey(), JBIG2));
    let (picture, filter) = cleaned("JBIG2", &jbig2, &policy);
    assert_eq!(filter, "CCITTFaxDecode");
    assert!(picture.to_luma8() == page, "JBIG2");

    let letters = pdf(|doc| {
        let shared = doc.add_object(Stream::new(dictionary! {}, LETTERS.to_vec()));
        let mut dict = grey();
        dict.set("DecodeParms", dictionary! { "JBIG2Globals" => shared });
        scan(size, "JBIG2Decode", dict, JBIG2_LETTERS)
    });
    let (picture, _) = cleaned("JBIG2 with letters", &letters, &policy);
    // This way of packing takes letters that look alike for the same.
    assert!(likeness(&picture.to_luma8(), &page) > 99.0);

    let data = fax_data(&page);
    let g4 = pdf(|_| scan(size, "CCITTFaxDecode", fax(false), &data));
    let (picture, _) = cleaned("fax", &g4, &policy);
    assert!(picture.to_luma8() == page, "fax");

    let inverted = pdf(|_| scan(size, "CCITTFaxDecode", fax(true), &data));
    let (mut picture, _) = cleaned("inverted fax", &inverted, &policy);
    picture.invert();
    assert!(picture.to_luma8() == page, "inverted fax");
}

#[test]
fn colour_pictures_are_written_as_jpeg() {
    let photo = image::load_from_memory(PHOTO).unwrap().to_luma8();
    let policy = CdrPolicy::preset_default();
    for (name, data) in [("JP2", JPEG_2000), ("codestream", CODESTREAM)] {
        // The colours can be left to the picture itself.
        for space in [None, Some("DeviceRGB")] {
            let mut more = dictionary! {};
            if let Some(space) = space {
                more.set("ColorSpace", space);
                more.set("BitsPerComponent", 8);
            }
            let bytes = pdf(|_| scan(photo.dimensions(), "JPXDecode", more, data));
            let (picture, filter) = cleaned(name, &bytes, &policy);
            assert_eq!(
                (filter.as_str(), picture.color().channel_count()),
                ("DCTDecode", 3)
            );
            let same = likeness(&picture.to_luma8(), &photo);
            assert!(same > 97.0, "{name}: {same}");
        }
    }
}

#[test]
fn a_scan_that_cannot_be_opened_is_refused() {
    let grey = || dictionary! { "ColorSpace" => "DeviceGray", "BitsPerComponent" => 1 };
    for (filter, data) in [
        ("JBIG2Decode", &b"no JBIG2"[..]),
        ("JBIG2Decode", &JBIG2[..40]),
        ("JPXDecode", b"no JPEG 2000"),
        ("JPXDecode", &JPEG_2000[..120]),
    ] {
        let bytes = pdf(|_| scan(page().dimensions(), filter, grey(), data));
        let (report, out) = protect_bytes(
            &bytes,
            "document/pdf",
            "scan.pdf",
            &CdrPolicy::preset_default(),
        );
        assert_eq!(
            (report.outcome, out),
            (CdrOutcome::Disallowed, None),
            "{filter}"
        );
    }
}
