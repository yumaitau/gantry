//! Maps that were cleaned load nothing, and nothing more is found in them.
#![no_main]
use gantry_models::{CdrOutcome, CdrPolicy};
use gantry_services::protect_bytes;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let [kind, data @ ..] = data else {
        return;
    };
    let name = ["a.shp", "a.shx", "a.dbf", "a.kml", "a.html", "a.md", "a.svg"][usize::from(kind % 7)];
    let policy = CdrPolicy::preset_default();
    let kind = gantry_identify::identify_bytes_with_name(data, Some(name)).file_type;
    let _ = gantry_services::cdr::table_text(data);
    let (_, out) = protect_bytes(data, &kind, name, &policy);
    // A drawing with nothing to keep is empty.
    let Some(out) = out.filter(|out| !out.is_empty()) else {
        return;
    };
    let kind = gantry_identify::identify_bytes_with_name(&out, Some(name)).file_type;
    let (report, again) = protect_bytes(&out, &kind, name, &policy);
    if name == "a.kml" || name.starts_with("a.s") || name == "a.dbf" {
        assert_eq!(report.outcome, CdrOutcome::Clean, "{report:?}");
        assert_eq!(again, Some(out));
    } else {
        let left = report.sanitisation_items.iter();
        assert!(!left.clone().any(|item| item.code == "REMOTE-CONTENT"), "{report:?}");
    }
});
