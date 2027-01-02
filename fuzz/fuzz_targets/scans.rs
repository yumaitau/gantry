//! Pages of scanners that come out of CDR hold nothing in the formats of the scanner.
#![no_main]
use gantry_models::{CdrOutcome, CdrPolicy};
use gantry_services::protect_bytes;
use libfuzzer_sys::fuzz_target;
use lopdf::{dictionary, Dictionary, Document, Object, Stream};

fuzz_target!(|data: &[u8]| {
    let [kind, width, height, params, data @ ..] = data else {
        return;
    };
    let (width, height) = (i64::from(*width) * 8 + 1, i64::from(*height) * 8 + 1);
    let mut doc = Document::with_version("1.7");
    let mut dict = dictionary! {
        "Type" => "XObject", "Subtype" => "Image", "Width" => width, "Height" => height,
        "ColorSpace" => "DeviceGray", "BitsPerComponent" => 1,
    };
    let mut content = data;
    let filter = match kind % 4 {
        0 => {
            let params: Dictionary = dictionary! {
                "K" => i64::from(params % 3) - 1, "Columns" => width, "Rows" => height,
                "BlackIs1" => params & 8 != 0, "EncodedByteAlign" => params & 16 != 0,
                "EndOfLine" => params & 32 != 0, "EndOfBlock" => params & 64 != 0,
            };
            dict.set("DecodeParms", params);
            "CCITTFaxDecode"
        }
        1 => "JBIG2Decode",
        2 => {
            // First how long the shared part is.
            let [high, low, rest @ ..] = data else {
                return;
            };
            let length = usize::from(u16::from_be_bytes([*high, *low]));
            let (shared, page) = rest.split_at(length.min(rest.len()));
            let shared = doc.add_object(Stream::new(dictionary! {}, shared.to_vec()));
            dict.set("DecodeParms", dictionary! { "JBIG2Globals" => shared });
            content = page;
            "JBIG2Decode"
        }
        _ => {
            dict.remove(b"ColorSpace");
            "JPXDecode"
        }
    };
    dict.set("Filter", filter);
    let picture = doc.add_object(Stream::new(dict, content.to_vec()));
    let drawn = doc.add_object(Stream::new(dictionary! {}, b"/Im0 Do".to_vec()));
    let parent = doc.new_object_id();
    let page = doc.add_object(dictionary! {
        "Type" => "Page", "Parent" => parent, "Contents" => drawn,
        "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
        "Resources" => dictionary! { "XObject" => dictionary! { "Im0" => picture } },
    });
    let tree = dictionary! { "Type" => "Pages", "Kids" => vec![page.into()], "Count" => 1 };
    doc.objects.insert(parent, tree.into());
    let catalog = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => parent });
    doc.trailer.set("Root", catalog);
    let mut bytes = Vec::new();
    doc.save_to(&mut bytes).unwrap();

    let (report, out) =
        protect_bytes(&bytes, "document/pdf", "a.pdf", &CdrPolicy::preset_default());
    let Some(out) = out else {
        return;
    };
    assert_eq!(report.outcome, CdrOutcome::Sanitised);
    let doc = Document::load_mem(&out).unwrap();
    for stream in doc.objects.values().filter_map(|o| o.as_stream().ok()) {
        let filter = stream.dict.get(b"Filter").and_then(Object::as_name);
        assert!(!matches!(filter, Ok(b"JBIG2Decode" | b"JPXDecode")));
    }
});
