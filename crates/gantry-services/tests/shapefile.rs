//! Shapefiles keep every shape and every row, and nothing that is hidden between them.
//!
//! The maps in `fixtures/maps` were made with GDAL.

use std::io::{Cursor, Read, Write};

use gantry_models::{CdrAnalysisReport, CdrOutcome, CdrPolicy};
use gantry_services::cdr::protect_bytes;

const SITES: &[u8] = include_bytes!("fixtures/maps/sites.shp");
const SITES_INDEX: &[u8] = include_bytes!("fixtures/maps/sites.shx");
const SITES_TABLE: &[u8] = include_bytes!("fixtures/maps/sites.dbf");
const ROADS: &[u8] = include_bytes!("fixtures/maps/roads.shp");
const AREAS: &[u8] = include_bytes!("fixtures/maps/areas.shp");

fn clean(file: &[u8], name: &str) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let kind = gantry_identify::identify_bytes_with_name(file, Some(name)).file_type;
    protect_bytes(file, &kind, name, &CdrPolicy::default())
}

/// The cleaned file with the finding, in which nothing more is found.
fn cleaned(file: &[u8], name: &str, code: &str) -> Vec<u8> {
    let (report, clean_file) = clean(file, name);
    assert_eq!(report.outcome, CdrOutcome::Sanitised, "{name}: {report:?}");
    let has_code = report.remedy_items.iter().any(|item| item.code == code);
    assert!(has_code, "{name}: {report:?}");
    let clean_file = clean_file.unwrap();
    let (again, same) = clean(&clean_file, name);
    assert_eq!(again.outcome, CdrOutcome::Clean, "{name}: {again:?}");
    assert_eq!(same.as_ref(), Some(&clean_file));
    clean_file
}

#[test]
fn an_ordinary_map_stays_as_it_is() {
    for (name, file) in [
        ("sites.shp", SITES),
        ("sites.shx", SITES_INDEX),
        ("sites.prj", include_bytes!("fixtures/maps/sites.prj")),
        ("sites.cpg", include_bytes!("fixtures/maps/sites.cpg")),
        ("roads.shp", ROADS),
        ("roads.shx", include_bytes!("fixtures/maps/roads.shx")),
        ("areas.shp", AREAS),
        ("areas.shx", include_bytes!("fixtures/maps/areas.shx")),
    ] {
        let (report, same) = clean(file, name);
        assert_eq!(report.outcome, CdrOutcome::Clean, "{name}: {report:?}");
        assert_eq!(same.as_deref(), Some(file), "{name}");
    }
    let (report, table) = clean(SITES_TABLE, "sites.dbf");
    assert_eq!(report.outcome, CdrOutcome::Clean, "{report:?}");
    // Only the day of the last change is another.
    let table = table.unwrap();
    assert_eq!(table[4..], SITES_TABLE[4..]);
}

#[test]
fn a_whole_map_goes_through_an_archive() {
    let mut archive = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    for (name, content) in [
        ("sites.shp", SITES),
        ("sites.shx", SITES_INDEX),
        ("sites.dbf", SITES_TABLE),
    ] {
        archive.start_file(name, options).unwrap();
        archive.write_all(content).unwrap();
    }
    let archive = archive.finish().unwrap().into_inner();
    let (_, out) = clean(&archive, "sites.zip");
    let mut out = zip::ZipArchive::new(Cursor::new(out.unwrap())).unwrap();
    let mut shapes = Vec::new();
    out.by_name("sites.shp")
        .unwrap()
        .read_to_end(&mut shapes)
        .unwrap();
    assert_eq!(shapes, SITES);
    assert!(out.by_name("sites.shx").is_ok() && out.by_name("sites.dbf").is_ok());
    assert!(out.by_name("sites.dbf.txt").is_err());
}

/// Behind the last shape, and in the header
#[test]
fn data_between_shapes_goes_and_the_index_still_fits() {
    let mut shapes = SITES.to_vec();
    shapes.extend(b"SECRET-TAIL!");
    shapes[8..14].copy_from_slice(b"SECRET");
    let clean_shapes = cleaned(&shapes, "sites.shp", "MAP-HIDDEN");
    assert_eq!(clean_shapes, SITES);

    // An index in which the second shape comes ten words later.
    let mut index = SITES_INDEX.to_vec();
    for entry in [108, 116] {
        let place = i32::from_be_bytes(index[entry..entry + 4].try_into().unwrap()) + 10;
        index[entry..entry + 4].copy_from_slice(&place.to_be_bytes());
    }
    let (_, clean_index) = clean(&index, "sites.shx");
    assert_eq!(clean_index.as_deref(), Some(SITES_INDEX));
}

#[test]
fn deleted_rows_are_emptied_and_stay_where_they_are() {
    let start = usize::from(u16::from_le_bytes([SITES_TABLE[8], SITES_TABLE[9]]));
    let length = usize::from(u16::from_le_bytes([SITES_TABLE[10], SITES_TABLE[11]]));
    let second = start + length;
    let mut table = SITES_TABLE.to_vec();
    table[second] = b'*';
    // The name of the first column is `id`, which leaves room behind it.
    table[36..40].copy_from_slice(b"HIDE");
    let table = cleaned(&table, "sites.dbf", "MAP-DELETED");
    assert_eq!(table.len(), SITES_TABLE.len());
    assert_eq!(table[start..second], SITES_TABLE[start..second]);
    assert_eq!(table[second], b'*');
    assert!(table[second + 1..second + length]
        .iter()
        .all(|b| *b == b' '));
    assert_eq!(table[second + length..], SITES_TABLE[second + length..]);
    let has = |what: &[u8]| table.windows(what.len()).any(|part| part == what);
    assert!(!has(b"HIDE") && !has(b"Old gate") && has("Pump café".as_bytes()));
}

#[test]
fn what_is_not_a_map_is_refused() {
    // More dots than there are
    let mut shapes = ROADS.to_vec();
    shapes[108 + 40] += 1;
    // A part that starts after the last dot
    let mut parts = ROADS.to_vec();
    parts[108 + 48] = 200;
    // A program in a column for numbers
    let mut table = SITES_TABLE.to_vec();
    let start = usize::from(u16::from_le_bytes([table[8], table[9]]));
    table[start + 1..start + 5].copy_from_slice(b"=cmd");
    for (name, file) in [
        ("a.shp", &shapes[..]),
        ("a.shp", &parts),
        ("a.shp", &ROADS[..ROADS.len() - 8]),
        ("a.dbf", &table),
        ("a.dbf", &SITES_TABLE[..SITES_TABLE.len() - 60]),
    ] {
        let (report, out) = clean(file, name);
        assert_eq!(report.outcome, CdrOutcome::Disallowed, "{name}: {report:?}");
        assert!(out.is_none());
    }
    // Only the start of one
    assert!(clean(&SITES[..90], "sites.shp").1.is_none());
    // Under a name that opens something else
    assert!(clean(SITES, "sites.hta").1.is_none());
}
