//! A GeoPackage keeps every row, shape, and picture, and nothing that runs or hides.
//!
//! `fixtures/maps/survey.gpkg` was made with GDAL.

use std::path::PathBuf;

use gantry_models::{CdrAnalysisReport, CdrOutcome, CdrPolicy};
use gantry_services::cdr::{pictures_in_map, protect_bytes, table_text};
use rusqlite::types::Value;
use rusqlite::Connection;

const SURVEY: &[u8] = include_bytes!("fixtures/maps/survey.gpkg");
const PHOTO: &[u8] = include_bytes!("../src/cdr/drawing_removed.png");

/// The map after somebody changed it with SQL.
fn changed(sql: &str) -> Vec<u8> {
    let folder = tempfile::tempdir().unwrap();
    let path: PathBuf = folder.path().join("a.gpkg");
    std::fs::write(&path, SURVEY).unwrap();
    let map = Connection::open(&path).unwrap();
    // The rules of the map need functions that only programs for maps have.
    let rules = "SELECT name FROM sqlite_schema WHERE type = 'trigger' AND tbl_name = 'sites'";
    let mut found = map.prepare(rules).unwrap();
    let rules: Vec<String> = found
        .query_map([], |row| row.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    drop(found);
    for rule in rules {
        map.execute_batch(&format!("DROP TRIGGER \"{rule}\""))
            .unwrap();
    }
    map.execute_batch(sql).unwrap();
    drop(map);
    std::fs::read(&path).unwrap()
}

/// All rows that a query finds in a map.
fn rows(map: &[u8], sql: &str) -> Vec<Vec<Value>> {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("a.gpkg");
    std::fs::write(&path, map).unwrap();
    let map = Connection::open(&path).unwrap();
    let sound: String = map
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .unwrap();
    assert_eq!(sound, "ok");
    let mut found = map.prepare(sql).unwrap();
    let width = found.column_count();
    let read = |row: &rusqlite::Row| (0..width).map(|n| row.get(n)).collect();
    let all = found.query_map([], read).unwrap();
    all.map(Result::unwrap).collect()
}

fn clean(map: &[u8]) -> (CdrAnalysisReport, Option<Vec<u8>>) {
    let kind = gantry_identify::identify_bytes_with_name(map, Some("a.gpkg")).file_type;
    protect_bytes(map, &kind, "a.gpkg", &CdrPolicy::default())
}

/// The cleaned map, in which nothing more is found.
fn cleaned(map: &[u8], expected: &[&str]) -> Vec<u8> {
    let (report, out) = clean(map);
    let codes: Vec<&str> = report
        .sanitisation_items
        .iter()
        .map(|i| i.code.as_str())
        .collect();
    assert_eq!(codes, expected, "{report:?}");
    let out = out.unwrap();
    let (again, same) = clean(&out);
    assert_eq!(again.outcome, CdrOutcome::Clean, "{again:?}");
    assert_eq!(same.as_ref(), Some(&out));
    out
}

fn has(bytes: &[u8], word: &str) -> bool {
    bytes
        .windows(word.len())
        .any(|part| part == word.as_bytes())
}

#[test]
fn a_map_keeps_every_row_and_finds_its_shapes() {
    let out = cleaned(SURVEY, &["MAP-METADATA"]);
    for sql in [
        "SELECT * FROM sites",
        "SELECT * FROM zones",
        "SELECT * FROM gpkg_geometry_columns",
        "SELECT * FROM gpkg_spatial_ref_sys",
        "SELECT table_name, data_type, identifier, min_x, max_y, srs_id FROM gpkg_contents",
        // Versions of SQLite round the boxes in other ways.
        "SELECT id, round(minx, 3), round(maxy, 3) FROM rtree_sites_geom",
        "SELECT * FROM gpkg_extensions WHERE extension_name = 'gpkg_rtree_index'",
        "SELECT name FROM sqlite_schema WHERE name LIKE 'rtree_%' ORDER BY name",
        "PRAGMA application_id",
        "PRAGMA user_version",
    ] {
        let (before, after) = (rows(SURVEY, sql), rows(&out, sql));
        assert!(!before.is_empty(), "{sql}");
        assert_eq!(before, after, "{sql}");
    }
    let text = table_text(&out).unwrap();
    assert!(
        text.contains("\nBore ä\n") && text.contains(&"x".repeat(6000)),
        "{text}"
    );
}

#[test]
fn what_runs_and_what_hides_goes() {
    let photo = hex::encode([PHOTO, b"behind the photo"].concat());
    let map = changed(&format!(
        "CREATE TRIGGER evil AFTER INSERT ON sites BEGIN SELECT load_extension('evil.dll'); END;
         CREATE VIEW everything AS SELECT 'a query';
         CREATE TABLE layer_styles (id INTEGER PRIMARY KEY, styleQML TEXT);
         INSERT INTO layer_styles VALUES (1, '<editforminitcode>import os</editforminitcode>');
         CREATE TABLE qgis_projects (name TEXT, content BLOB);
         CREATE TABLE gpkg_notes (note TEXT);
         INSERT INTO gpkg_notes VALUES ('a strange table');
         CREATE INDEX my_index ON sites (name) WHERE name <> 'only in an index';
         CREATE TABLE extra (id INTEGER PRIMARY KEY, photo BLOB, file BLOB, CHECK (id <> 'a rule'));
         INSERT INTO extra VALUES (7, X'{photo}', X'504B0304');
         UPDATE sites SET geom = CAST(geom || 'behind the shape' AS BLOB) WHERE fid = 1;
         DELETE FROM sites WHERE fid = 2;"
    ));
    let out = cleaned(
        &map,
        &[
            "MAP-DELETED",
            "MAP-HIDDEN",
            "MAP-METADATA",
            "MAP-ACTIVE",
            "MAP-EMBEDDED",
        ],
    );
    for gone in [
        "evil",
        "a query",
        "editforminitcode",
        "qgis_projects",
        "strange",
        "only in an index",
        "a rule",
        "behind",
        "xxxxxxxx",
        "GDAL",
    ] {
        assert!(!has(&out, gone), "{gone}");
    }
    let sites = "SELECT fid, name FROM sites";
    assert_eq!(rows(&map, sites), rows(&out, sites));
    let extra = rows(&out, "SELECT * FROM extra");
    assert_eq!(extra[0][0], Value::Integer(7));
    assert!(matches!(&extra[0][1], Value::Blob(photo) if photo.starts_with(b"\x89PNG")));
    assert_eq!(extra[0][2], Value::Null);
    assert_eq!(pictures_in_map(&map).len(), 1);
}

#[test]
fn a_table_of_the_map_that_is_not_there_is_not_listed() {
    let map = changed("DROP TABLE zones; DROP TABLE rtree_zones_geom;");
    let (report, out) = clean(&map);
    let out = out.unwrap_or_else(|| panic!("{report:?}"));
    for table in ["gpkg_contents", "gpkg_geometry_columns", "gpkg_extensions"] {
        let sql = format!("SELECT * FROM {table} WHERE table_name = 'zones'");
        assert!(!rows(&map, &sql).is_empty(), "{table}");
        assert!(rows(&out, &sql).is_empty(), "{table}");
    }
}

#[test]
fn a_damaged_map_is_refused() {
    let refused = |map: &[u8], why: &str| {
        let (report, out) = clean(map);
        assert_eq!(report.outcome, CdrOutcome::Disallowed, "{why}: {report:?}");
        assert!(out.is_none());
        let said = &report.issue_items[0].description;
        assert!(said.contains(why), "{said}");
    };
    refused(
        &changed("UPDATE sites SET geom = X'47500001' WHERE fid = 3"),
        "The shape in row 3",
    );
    refused(
        &changed("UPDATE sites SET geom = 'a text' WHERE fid = 3"),
        "The shape in row 3",
    );
    refused(
        &changed("UPDATE sites SET geom = substr(geom, 1, 20) WHERE fid = 1"),
        "The shape in row 1 of \"sites\"",
    );
    refused(
        &changed("CREATE TABLE odd (a TEXT PRIMARY KEY) WITHOUT ROWID"),
        "\"odd\" is of a kind that cannot be read",
    );
    refused(&SURVEY[..SURVEY.len() / 3], "missing");
    // Pages that lead back to themselves
    let mut circle = SURVEY.to_vec();
    let last_child = 100 + 8;
    assert_eq!(circle[100], 0x05);
    circle[last_child..last_child + 4].copy_from_slice(&1u32.to_be_bytes());
    refused(&circle, "Page 1 of the database cannot be read");
}

#[test]
fn a_database_can_be_read_whatever_its_letters() {
    for encoding in ["UTF-8", "UTF-16le", "UTF-16be"] {
        let mut data = Connection::open_in_memory().unwrap();
        data.execute_batch(&format!(
            "PRAGMA encoding = '{encoding}'; CREATE TABLE a (b TEXT, c TEXT);
             INSERT INTO a VALUES ('PROTECTED', 'ä'), ('x', NULL);"
        ))
        .unwrap();
        let bytes = data.serialize(rusqlite::MAIN_DB).unwrap().to_vec();
        assert_eq!(
            table_text(&bytes).unwrap(),
            "a\nb\nc\nPROTECTED\nä\nx\n",
            "{encoding}"
        );
    }
}
