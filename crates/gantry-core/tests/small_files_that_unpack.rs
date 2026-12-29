//! A small PDF must not fill the memory of the server or keep it busy for long, however much comes out of its parts.
//! What could not all be read is held.

#[path = "../../gantry-services/src/test_clock.rs"]
mod test_clock;

use std::io::Write;
use std::sync::OnceLock;
use std::time::Duration;

use flate2::write::ZlibEncoder;
use flate2::Compression;
use gantry_core::marking_detector::inspect_file_markings_and_keywords;
use gantry_markings::{au_pspf_ism_config, ClassificationEngine};
use gantry_models::DirectionalPolicy;
use gantry_services::dlp::{scan_bytes_dlp, DlpPolicy};
use lopdf::{dictionary, Document, Object, Stream};

const MANY: usize = 150;
/// One of them alone takes up to a second without optimisation. All of them take minutes.
const LIMIT: Duration = Duration::from_secs(20);

fn packed(write: impl FnOnce(&mut ZlibEncoder<Vec<u8>>)) -> Vec<u8> {
    let mut out = ZlibEncoder::new(Vec::new(), Compression::best());
    write(&mut out);
    out.finish().unwrap()
}

/// Some hundred bytes that become 200 MiB of spaces, packed twice. That is less than what one part may be.
fn bomb() -> Vec<u8> {
    static BOMB: OnceLock<Vec<u8>> = OnceLock::new();
    let make = || {
        let once = packed(|out| {
            let piece = vec![b' '; 1 << 20];
            (0..200).for_each(|_| out.write_all(&piece).unwrap());
        });
        packed(|out| out.write_all(&once).unwrap())
    };
    BOMB.get_or_init(make).clone()
}

/// A page, and next to it `MANY` streams with this dictionary.
fn pdf(entry: impl Fn() -> lopdf::Dictionary) -> Vec<u8> {
    let mut doc = Document::with_version("1.7");
    let pages = doc.new_object_id();
    let text = doc.add_object(Stream::new(dictionary! {}, b"BT (Minutes) Tj ET".to_vec()));
    let page = doc.add_object(dictionary! {
        "Type" => "Page", "Parent" => pages, "Contents" => text,
        "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
    });
    doc.objects.insert(
        pages,
        Object::Dictionary(
            dictionary! { "Type" => "Pages", "Kids" => vec![page.into()], "Count" => 1 },
        ),
    );
    let root = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages });
    doc.trailer.set("Root", root);
    let bomb = bomb();
    for _ in 0..MANY {
        let mut entry = entry();
        entry.set(
            "Filter",
            vec![Object::from("FlateDecode"), "FlateDecode".into()],
        );
        doc.add_object(Stream::new(entry, bomb.clone()).with_compression(false));
    }
    let mut out = Vec::new();
    doc.save_to(&mut out).unwrap();
    assert!(out.len() < 3 << 20, "{} bytes", out.len());
    out
}

fn look_at(what: &str, bytes: &[u8]) {
    let markings = ClassificationEngine::new(au_pspf_ism_config()).unwrap();
    let mut policy = DirectionalPolicy::preset_external_exchange();
    let started = test_clock::Stopwatch::now();
    let report = inspect_file_markings_and_keywords(
        bytes, "a.pdf", "OFFICIAL", "OFFICIAL", &policy, &markings,
    );
    let took = started.elapsed();
    assert!(took < LIMIT, "{what}, markings: {took:?}");
    assert!(!report.hold_reasons.is_empty(), "{what}, with markings");
    println!("{what}, markings: {took:?}");

    // Words that are not allowed count without the markings too.
    policy.enforce_content_marking_match = false;
    policy.dirty_words = vec!["falcon".to_string()];
    let report = inspect_file_markings_and_keywords(
        bytes, "a.pdf", "OFFICIAL", "OFFICIAL", &policy, &markings,
    );
    assert!(!report.hold_reasons.is_empty(), "{what}, without markings");

    let started = test_clock::Stopwatch::now();
    let _ = scan_bytes_dlp(bytes, "", "a.pdf", &DlpPolicy::preset_strict());
    let took = started.elapsed();
    assert!(took < LIMIT, "{what}, DLP: {took:?}");
    println!("{what}, DLP: {took:?}");
}

#[test]
fn many_streams() {
    look_at("streams", &pdf(|| dictionary! {}));
}

#[test]
fn many_forms() {
    look_at(
        "forms",
        &pdf(|| dictionary! { "Type" => "XObject", "Subtype" => "Form" }),
    );
}

/// The limits do not keep anything from being read in an ordinary file, whose objects are all in lists.
#[test]
fn an_ordinary_file_with_packed_objects_is_read() {
    let mut doc = Document::with_version("1.7");
    let pages = doc.new_object_id();
    let font = doc.add_object(
        dictionary! { "Type" => "Font", "Subtype" => "Type1", "BaseFont" => "Helvetica" },
    );
    let text = b"BT /F1 12 Tf 72 720 Td (PROTECTED) Tj ET".to_vec();
    let text = doc.add_object(Stream::new(dictionary! {}, text));
    let page = doc.add_object(dictionary! {
        "Type" => "Page", "Parent" => pages, "Contents" => text,
        "Resources" => dictionary! { "Font" => dictionary! { "F1" => font } },
        "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
    });
    doc.objects.insert(
        pages,
        Object::Dictionary(
            dictionary! { "Type" => "Pages", "Kids" => vec![page.into()], "Count" => 1 },
        ),
    );
    let root = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages });
    doc.trailer.set("Root", root);
    let mut packed = Vec::new();
    doc.save_modern(&mut packed).unwrap();
    assert!(packed.windows(6).any(|w| w == b"ObjStm"));
    let read = gantry_services::pdf_load::load(&packed).unwrap();
    assert_eq!(read.get_pages().len(), 1);
    assert!(read.objects.contains_key(&font) && read.objects.contains_key(&page));
    let markings = ClassificationEngine::new(au_pspf_ism_config()).unwrap();
    let policy = DirectionalPolicy::preset_external_exchange();
    let report = inspect_file_markings_and_keywords(
        &packed, "a.pdf", "OFFICIAL", "OFFICIAL", &policy, &markings,
    );
    assert_eq!(
        report.highest_detected_marking.as_deref(),
        Some("PROTECTED")
    );
}
