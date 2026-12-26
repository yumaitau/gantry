//! Drawings and CAD models that were cleaned are clean, and their text can always be read.
#![no_main]
use gantry_models::{CdrOutcome, CdrPolicy};
use gantry_services::protect_bytes;
use gantry_services::visible_text::displayed_text;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let [kind, data @ ..] = data else {
        return;
    };
    // Most of what a fuzzer changes is in the records, so it does not have to find the frame.
    let (name, file) = match kind % 4 {
        0 => ("a.ifc", data.to_vec()),
        1 => ("a.dxf", data.to_vec()),
        2 => {
            let start = b"ISO-10303-21;HEADER;FILE_SCHEMA(('IFC4'));ENDSEC;DATA;";
            let end = b"ENDSEC;END-ISO-10303-21;";
            ("a.ifc", [&start[..], data, end].concat())
        }
        _ => {
            let start = b"0\nSECTION\n2\nENTITIES\n";
            let end = b"\n0\nENDSEC\n0\nEOF\n";
            ("a.dxf", [&start[..], data, end].concat())
        }
    };
    if let Ok(text) = std::str::from_utf8(&file) {
        let _ = displayed_text(text);
    }
    let policy = CdrPolicy::preset_default();
    let kind = gantry_identify::identify_bytes_with_name(&file, Some(name)).file_type;
    let (_, out) = protect_bytes(&file, &kind, name, &policy);
    let Some(out) = out.filter(|_| kind.starts_with("cad/")) else {
        return;
    };
    let kind = gantry_identify::identify_bytes_with_name(&out, Some(name)).file_type;
    let (report, again) = protect_bytes(&out, &kind, name, &policy);
    assert_eq!(report.outcome, CdrOutcome::Clean, "{report:?}");
    assert_eq!(again, Some(out));
});
