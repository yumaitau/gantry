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

/// Lists of objects are unpacked when the file is opened.
#[test]
fn many_object_streams() {
    let bomb = bomb();
    let mut out = b"%PDF-1.7\n".to_vec();
    let mut table = "0000000000 65535 f \n".to_string();
    let mut add = |object: &[u8]| {
        table += &format!("{:010} 00000 n \n", out.len());
        out.extend(format!("{} 0 obj\n", table.lines().count() - 1).bytes());
        out.extend(object);
        out.extend(b"\nendobj\n");
    };
    add(b"<< /Type /Catalog /Pages 2 0 R >>");
    add(b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    add(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >>");
    let start = format!(
        // The name can be written in many ways.
        "<< /Type /Obj#53tm /N 1 /First 4 /Filter [/FlateDecode /FlateDecode] /Length {} >>\nstream\n",
        bomb.len()
    );
    let list = [start.as_bytes(), &bomb, b"\nendstream"].concat();
    (0..MANY).for_each(|_| add(&list));
    let (at, size) = (out.len(), table.lines().count());
    out.extend(format!("xref\n0 {size}\n{table}trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{at}\n%%EOF\n").bytes());
    look_at("object streams", &out);
}
