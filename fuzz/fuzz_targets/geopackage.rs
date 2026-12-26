//! A database can be read whatever is in it, and a map that was cleaned is clean.
#![no_main]
use gantry_models::{CdrOutcome, CdrPolicy};
use gantry_services::cdr::{pictures_in_map, table_text};
use gantry_services::protect_bytes;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut map = data.to_vec();
    // It should not have to find out how such a file starts.
    let start = b"SQLite format 3\0";
    if map.len() < 512 {
        return;
    }
    map[..start.len()].copy_from_slice(start);
    map[68..72].copy_from_slice(b"GPKG");
    let _ = table_text(&map);
    let _ = pictures_in_map(&map);
    let policy = CdrPolicy::preset_default();
    let clean = |map: &[u8]| protect_bytes(map, "map/geopackage", "a.gpkg", &policy);
    let Some(out) = clean(&map).1 else {
        return;
    };
    let (report, again) = clean(&out);
    assert_eq!(report.outcome, CdrOutcome::Clean, "{report:?}");
    assert!(again.is_some());
});
