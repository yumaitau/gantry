//! GeoPackage, the maps of QGIS and of many agencies. A map is a SQLite database, which can also have
//! rules that run when somebody changes it, styles and projects with Python, and deleted rows.
//!
//! Every row, shape, and picture is read and written to a new database, and nothing else.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::time::Instant;

use gantry_models::{CdrOutcome, CdrPolicy, PolicyAction};
use rusqlite::types::{ToSqlOutput, ValueRef};
use rusqlite::{Connection, ToSql, MAIN_DB};

use super::shapefile::Problem;
use super::{is_timed_out, protect_bytes_with_depth, ReportCollector};
use crate::sqlite::{is_database, table_of, Column, Database, Entry, Table, Value};

/// `GPKG`, and `GP10` and `GP11` in the first versions
const APPLICATIONS: [usize; 3] = [0x4750_4B47, 0x4750_3130, 0x4750_3131];
const LONG_AGO: &str = "2000-01-01T00:00:00.000Z";

/// Tables that say what the others are, and the columns that they have.
const KNOWN: &[(&str, &[&str])] = &[
    (
        "gpkg_spatial_ref_sys",
        &[
            "srs_name",
            "srs_id",
            "organization",
            "organization_coordsys_id",
            "definition",
            "description",
            "definition_12_063",
            "epoch",
        ],
    ),
    (
        "gpkg_contents",
        &[
            "table_name",
            "data_type",
            "identifier",
            "description",
            "last_change",
            "min_x",
            "min_y",
            "max_x",
            "max_y",
            "srs_id",
        ],
    ),
    (
        "gpkg_geometry_columns",
        &[
            "table_name",
            "column_name",
            "geometry_type_name",
            "srs_id",
            "z",
            "m",
        ],
    ),
    (
        "gpkg_tile_matrix_set",
        &["table_name", "srs_id", "min_x", "min_y", "max_x", "max_y"],
    ),
    (
        "gpkg_tile_matrix",
        &[
            "table_name",
            "zoom_level",
            "matrix_width",
            "matrix_height",
            "tile_width",
            "tile_height",
            "pixel_x_size",
            "pixel_y_size",
        ],
    ),
    (
        "gpkg_extensions",
        &[
            "table_name",
            "column_name",
            "extension_name",
            "definition",
            "scope",
        ],
    ),
    (
        "gpkg_data_columns",
        &[
            "table_name",
            "column_name",
            "name",
            "title",
            "description",
            "mime_type",
            "constraint_name",
        ],
    ),
    (
        "gpkg_data_column_constraints",
        &[
            "constraint_name",
            "constraint_type",
            "value",
            "min",
            "min_is_inclusive",
            "max",
            "max_is_inclusive",
            "description",
        ],
    ),
    (
        "gpkg_2d_gridded_coverage_ancillary",
        &[
            "id",
            "tile_matrix_set_name",
            "datatype",
            "scale",
            "offset",
            "precision",
            "data_null",
            "grid_cell_encoding",
            "uom",
            "field_name",
            "quantity_definition",
        ],
    ),
    (
        "gpkg_2d_gridded_tile_ancillary",
        &[
            "id",
            "tpudt_name",
            "tpudt_id",
            "scale",
            "offset",
            "min",
            "max",
            "mean",
            "std_dev",
        ],
    ),
    (
        "gpkgext_relations",
        &[
            "id",
            "base_table_name",
            "base_primary_column",
            "related_table_name",
            "related_primary_column",
            "relation_name",
            "mapping_table_name",
        ],
    ),
];

/// In these columns is the name of another table, which has to be there.
const NAMES_OF_TABLES: &[&str] = &[
    "table_name",
    "tile_matrix_set_name",
    "tpudt_name",
    "base_table_name",
    "related_table_name",
    "mapping_table_name",
];

const EXTENSIONS: &[&str] = &[
    "gpkg_zoom_other",
    "gpkg_webp",
    "gpkg_crs_wkt",
    "gpkg_crs_wkt_1_1",
    "gpkg_schema",
    "gpkg_2d_gridded_coverage",
    "gpkg_related_tables",
    "related_tables",
    "gdal_aspatial",
];
const INDEX: &str = "gpkg_rtree_index";

/// Let SQLite fetch its random numbers, for which it opens a file. That is not possible any more once
/// the sandbox is closed.
pub fn prepare_for_sandbox() {
    let first = Connection::open_in_memory()
        .and_then(|data| data.query_row("SELECT random()", [], |row| row.get::<_, i64>(0)));
    // A map would be refused then, and nothing else needs it.
    drop(first);
}

/// A small GeoPackage, with an index of its shapes, to try the sandbox with.
pub fn sample_map() -> rusqlite::Result<Vec<u8>> {
    let mut map = Connection::open_in_memory()?;
    map.execute_batch(
        "PRAGMA application_id = 1196444487;
         CREATE TABLE gpkg_geometry_columns (table_name TEXT, column_name TEXT);
         CREATE TABLE gpkg_extensions (table_name TEXT, column_name TEXT, extension_name TEXT);
         CREATE TABLE sites (id INTEGER PRIMARY KEY AUTOINCREMENT, shape POINT, name TEXT UNIQUE);
         INSERT INTO gpkg_geometry_columns VALUES ('sites', 'shape');
         INSERT INTO gpkg_extensions VALUES ('sites', 'shape', 'gpkg_rtree_index');
         INSERT INTO sites VALUES
             (1, X'47500001000000000101000000000000000000F03F0000000000000040', 'Pump');",
    )?;
    Ok(map.serialize(MAIN_DB)?.to_vec())
}

pub(super) fn is_geopackage(bytes: &[u8]) -> bool {
    is_database(bytes)
        && Database::open(bytes).is_ok_and(|map| APPLICATIONS.contains(&map.application()))
}

fn same(one: &str, other: &str) -> bool {
    one.eq_ignore_ascii_case(other)
}

fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn is_name_in(names: &[&str], name: &str) -> bool {
    names.iter().any(|known| same(known, name))
}

/// Tables that a program keeps for itself, next to one of a kind of its own.
fn is_behind(entry: &Entry, special: &[&Entry]) -> bool {
    special.iter().any(|main| {
        let rest = entry.name.get(main.name.len()..).unwrap_or_default();
        entry.name.is_char_boundary(main.name.len())
            && same(
                &entry.name[..main.name.len().min(entry.name.len())],
                &main.name,
            )
            && rest.starts_with('_')
    })
}

#[derive(Default)]
struct Found {
    metadata: u32,
    active: u32,
    embedded: u32,
    hidden: u32,
}

/// What a table is for, which says how its values are read.
struct Kept<'e> {
    entry: &'e Entry,
    table: Table,
    /// The columns that are written, and their number in the old table
    columns: Vec<usize>,
    is_known: bool,
    shapes: Option<usize>,
}

struct Map<'a> {
    database: Database<'a>,
    policy: &'a CdrPolicy,
    started: Instant,
    found: Found,
    rows: usize,
}

pub(super) fn cleaned(
    bytes: &[u8],
    policy: &CdrPolicy,
    started: Instant,
    collector: &mut ReportCollector,
) -> Result<Vec<u8>, Problem> {
    let mut map = Map {
        database: Database::open(bytes)?,
        policy,
        started,
        found: Found::default(),
        rows: 0,
    };
    let clean = map.clean();
    let Map {
        found,
        rows,
        database,
        ..
    } = map;
    collector.object_count = rows;
    if database.has_free_pages() {
        let what = "Pages that were given up, in which deleted rows still are";
        let (code, category) = ("MAP-DELETED", "map.hidden_data");
        collector.apply(
            PolicyAction::Sanitise,
            7303,
            code,
            category,
            "map",
            what,
            "medium",
        );
    }
    for (count, id, code, category, what, risk) in [
        (
            found.hidden,
            7302,
            "MAP-HIDDEN",
            "map.structure",
            "Data that belongs to no part of the map",
            "medium",
        ),
        (
            found.metadata,
            7304,
            "MAP-METADATA",
            "map.metadata",
            "Notes about who made the map, and how",
            "low",
        ),
        (
            found.active,
            7305,
            "MAP-ACTIVE",
            "map.active_content",
            "Styles, projects, queries, and rules, which can run code",
            "medium",
        ),
        (
            found.embedded,
            7306,
            "MAP-EMBEDDED",
            "map.embedded_files",
            "Files in the rows of a map that are not pictures, or that cannot be cleaned",
            "high",
        ),
    ] {
        if count > 0 {
            let always = PolicyAction::Sanitise;
            collector.apply_count(always, id, code, category, "map", what, risk, count);
        }
    }
    clean
}

impl From<rusqlite::Error> for Problem {
    fn from(error: rusqlite::Error) -> Self {
        Problem::Damaged(format!("The map cannot be written again: {error}"))
    }
}

impl From<String> for Problem {
    fn from(reason: String) -> Self {
        Problem::Damaged(reason)
    }
}

impl<'a> Map<'a> {
    fn clean(&mut self) -> Result<Vec<u8>, Problem> {
        let entries = self.database.entries()?;
        let mut kept = self.choose(&entries)?;
        let columns = |name: &str| self.known_rows(&kept, name);
        let shapes: HashMap<String, String> = columns("gpkg_geometry_columns")?
            .iter()
            .filter_map(|row| Some((text_in(row, 0)?.to_lowercase(), text_in(row, 1)?)))
            .collect();
        let indexes: Vec<(String, String)> = columns("gpkg_extensions")?
            .iter()
            .filter(|row| text_in(row, 2).is_some_and(|name| same(&name, INDEX)))
            .filter_map(|row| Some((text_in(row, 0)?.to_lowercase(), text_in(row, 1)?)))
            .collect();

        for one in &mut kept {
            one.shapes = shapes
                .get(&one.entry.name.to_lowercase())
                .and_then(|shape| {
                    let is_it = |c: &Column| same(&c.name, shape);
                    one.table.columns.iter().position(is_it)
                });
        }
        let names: Vec<&str> = kept.iter().map(|one| one.entry.name.as_str()).collect();

        let mut connection = Connection::open_in_memory()?;
        connection.execute_batch(&format!(
            "PRAGMA temp_store = MEMORY; PRAGMA page_size = 4096; PRAGMA foreign_keys = OFF; PRAGMA application_id = {};
             PRAGMA user_version = {}; BEGIN;",
            self.database.application(),
            self.database.version(),
        ))?;
        let mut boxes: HashMap<String, Vec<(i64, [f64; 4])>> = HashMap::new();
        for one in &kept {
            connection.execute_batch(&definition(one))?;
            let found = self.copy(&connection, one, &names, &indexes, &shapes)?;
            boxes.insert(one.entry.name.to_lowercase(), found);
        }
        for one in &kept {
            let index = indexes
                .iter()
                .find(|(table, _)| same(table, &one.entry.name));
            let boxes = boxes.get(&one.entry.name.to_lowercase());
            if let (Some((_, shape)), Some(boxes), Some(key)) = (index, boxes, one.table.row_number)
            {
                if shapes.contains_key(&one.entry.name.to_lowercase()) {
                    let key = &one.table.columns[key].name;
                    self.index(&connection, &one.entry.name, shape, key, boxes)?;
                }
            }
        }
        connection.execute_batch("COMMIT;")?;
        let whole = connection.serialize(MAIN_DB)?;
        Ok(whole.to_vec())
    }

    /// The tables that are a part of the map.
    fn choose<'e>(&mut self, entries: &'e [Entry]) -> Result<Vec<Kept<'e>>, Problem> {
        let is_special = |entry: &&Entry| entry.kind == "table" && entry.root == 0;
        let special: Vec<&Entry> = entries.iter().filter(is_special).collect();
        let mut kept: Vec<Kept> = Vec::new();
        for entry in entries {
            let name = entry.name.as_str();
            let lower = name.to_lowercase();
            let is_own = match entry.kind.as_str() {
                "table" if entry.root == 0 => lower.starts_with("rtree_"),
                "table" => {
                    lower.starts_with("sqlite_")
                        || lower == "gpkg_ogr_contents"
                        || is_behind(entry, &special)
                }
                "index" => true,
                // Rules that keep the numbers in a map right. Programs know them.
                "trigger" => {
                    [
                        "rtree_",
                        "gpkg_",
                        "trigger_insert_feature_count_",
                        "trigger_delete_feature_count_",
                    ]
                    .iter()
                    .any(|start| lower.starts_with(start))
                        || ["_zoom", "_tile_column", "_tile_row"].iter().any(|what| {
                            lower.ends_with(&format!("{what}_insert"))
                                || lower.ends_with(&format!("{what}_update"))
                        })
                }
                _ => false,
            };
            if is_own {
                continue;
            }
            let count = match lower.as_str() {
                "gpkg_metadata" | "gpkg_metadata_reference" => Some(&mut self.found.metadata),
                "layer_styles" | "qgis_projects" => Some(&mut self.found.active),
                _ if entry.kind != "table" || entry.root == 0 => Some(&mut self.found.active),
                _ => None,
            };
            if let Some(count) = count {
                *count = count.saturating_add(1);
                continue;
            }
            let known = KNOWN.iter().find(|(known, _)| same(known, name));
            if known.is_none() && lower.starts_with("gpkg") {
                self.found.hidden = self.found.hidden.saturating_add(1);
                continue;
            }
            let table = table_of(&entry.sql);
            let table = table
                .ok_or_else(|| format!("The table {name:?} is of a kind that cannot be read"))?;
            let numbers = 0..table.columns.len();
            let columns: Vec<usize> = match known {
                Some((_, known)) => numbers
                    .filter(|n| is_name_in(known, &table.columns[*n].name))
                    .collect(),
                None => numbers.collect(),
            };
            if columns.len() < table.columns.len() {
                self.found.hidden = self.found.hidden.saturating_add(1);
            }
            kept.push(Kept {
                entry,
                table,
                columns,
                is_known: known.is_some(),
                shapes: None,
            });
        }
        Ok(kept)
    }

    /// The rows of one of the tables that say what the others are, with its columns in our order.
    fn known_rows(&self, kept: &[Kept], name: &str) -> Result<Vec<Vec<Value<'a>>>, Problem> {
        let mut all = Vec::new();
        let Some(one) = kept.iter().find(|one| same(&one.entry.name, name)) else {
            return Ok(all);
        };
        let known = KNOWN.iter().find(|(known, _)| same(known, name));
        let wanted = known.map(|(_, columns)| *columns).unwrap_or_default();
        self.database.rows(one.entry.root, |row, values| {
            let values = one.table.whole(row, values);
            let value_of = |column: &&str| {
                let is_it = |c: &Column| same(&c.name, column);
                let at = one.table.columns.iter().position(is_it);
                at.map_or(Value::Null, |at| values[at].clone())
            };
            all.push(wanted.iter().map(value_of).collect());
            Ok(())
        })?;
        Ok(all)
    }

    /// Write the rows of a table. Returns where the shapes in it are, for the index.
    fn copy(
        &mut self,
        connection: &Connection,
        one: &Kept,
        tables: &[&str],
        indexes: &[(String, String)],
        shapes: &HashMap<String, String>,
    ) -> Result<Vec<(i64, [f64; 4])>, Problem> {
        let columns = &one.table.columns;
        let names: Vec<String> = one
            .columns
            .iter()
            .map(|n| quoted(&columns[*n].name))
            .collect();
        let marks = vec!["?"; names.len()].join(", ");
        // Without a column for it, the number of a row still counts.
        let (extra, mark) = match one.table.row_number {
            Some(_) => ("", ""),
            None => ("rowid, ", "?, "),
        };
        let sql = format!(
            "INSERT INTO {} ({extra}{}) VALUES ({mark}{marks})",
            quoted(&one.entry.name),
            names.join(", ")
        );
        let has_own_rowid = columns.iter().any(|column| same(&column.name, "rowid"));
        let sql = match has_own_rowid && !extra.is_empty() {
            true => sql.replacen("(rowid, ", "(_rowid_, ", 1),
            false => sql,
        };
        let mut statement = connection.prepare(&sql)?;
        let mut boxes = Vec::new();
        let mut problem = None;
        let is_extensions = same(&one.entry.name, "gpkg_extensions");
        let root = one.entry.root;
        let database = self.database;
        let mut row_of = |row: i64, values: Vec<Value>| -> Result<(), Problem> {
            self.rows += 1;
            if self.rows.is_multiple_of(256) && is_timed_out(self.started, self.policy) {
                return Err(Problem::Slow);
            }
            let mut values = one.table.whole(row, values);
            if one.is_known {
                let is_there = |name: &str| tables.iter().any(|table| same(table, name));
                for n in &one.columns {
                    let column = &columns[*n].name;
                    if let (true, Value::Text(name)) =
                        (is_name_in(NAMES_OF_TABLES, column), &values[*n])
                    {
                        if !is_there(name) {
                            return Ok(());
                        }
                    }
                    if same(column, "last_change") {
                        values[*n] = Value::Text(LONG_AGO.to_string());
                    }
                }
                if is_extensions && !self.is_known_extension(one, &values, indexes, shapes) {
                    return Ok(());
                }
            }
            for n in &one.columns {
                let value = &values[*n];
                if one.shapes == Some(*n) && *value != Value::Null {
                    let read = match value {
                        Value::Blob(blob) => shape(blob),
                        _ => None,
                    };
                    let (shape, around, has_more) = read.ok_or_else(|| {
                        let table = &one.entry.name;
                        format!("The shape in row {row} of {table:?} cannot be read")
                    })?;
                    self.found.hidden = self.found.hidden.saturating_add(u32::from(has_more));
                    boxes.extend(around.map(|around| (row, around)));
                    values[*n] = Value::Blob(Cow::Owned(shape));
                } else if let Value::Blob(blob) = value {
                    let clean = self.picture(blob);
                    values[*n] = match clean {
                        Some(clean) => Value::Blob(Cow::Owned(clean)),
                        None if blob.is_empty() => continue,
                        None => {
                            self.found.embedded = self.found.embedded.saturating_add(1);
                            match columns[*n].is_needed {
                                true => Value::Blob(Cow::Borrowed(&[])),
                                false => Value::Null,
                            }
                        }
                    };
                }
            }
            let number = Value::Whole(row);
            let number = one.table.row_number.is_none().then_some(&number);
            let all = number
                .into_iter()
                .chain(one.columns.iter().map(|n| &values[*n]));
            statement.execute(rusqlite::params_from_iter(all.map(Written)))?;
            Ok(())
        };
        // The reader is of another kind of problem, so ours waits here until it is back.
        let read = database.rows(root, |row, values| {
            row_of(row, values).map_err(|why| {
                problem = Some(why);
                String::new()
            })
        });
        match problem {
            Some(problem) => Err(problem),
            None => Ok(read.map(|()| boxes)?),
        }
    }

    fn is_known_extension(
        &mut self,
        one: &Kept,
        values: &[Value],
        indexes: &[(String, String)],
        shapes: &HashMap<String, String>,
    ) -> bool {
        let value = |name: &str| {
            let at = one.table.columns.iter().position(|c| same(&c.name, name))?;
            text_in(values, at)
        };
        let name = value("extension_name").unwrap_or_default().to_lowercase();
        if name == INDEX {
            // Ours is made again if there is a table with shapes for it.
            let table = value("table_name").unwrap_or_default().to_lowercase();
            return shapes.contains_key(&table) && indexes.iter().any(|(of, _)| *of == table);
        }
        let is_known = name.starts_with("gpkg_geom_") || EXTENSIONS.contains(&name.as_str());
        if !is_known && name != "gpkg_metadata" {
            self.found.hidden = self.found.hidden.saturating_add(1);
        }
        is_known
    }

    /// A picture, written again.
    fn picture(&self, bytes: &[u8]) -> Option<Vec<u8>> {
        let kind = gantry_identify::identify_binary(bytes)?.file_type;
        let is_picture = matches!(
            kind.as_str(),
            "image/png" | "image/jpeg" | "image/gif" | "image/webp" | "image/bmp" | "image/tiff"
        );
        let mut nested = 0;
        let clean = is_picture.then(|| {
            let name = kind.replace('/', ".");
            protect_bytes_with_depth(
                bytes,
                &kind,
                &name,
                self.policy,
                1,
                &mut nested,
                self.started,
            )
        });
        let (report, clean) = clean?;
        clean.filter(|_| report.outcome != CdrOutcome::Disallowed)
    }

    /// The index with which programs find the shapes in a part of the map, and the rules that keep it
    /// right, as the standard has them.
    fn index(
        &self,
        connection: &Connection,
        table: &str,
        shape: &str,
        key: &str,
        boxes: &[(i64, [f64; 4])],
    ) -> Result<(), Problem> {
        let index = format!("rtree_{table}_{shape}");
        let named = |what: &str| quoted(&format!("{index}_{what}"));
        let (i, t, c, k) = (quoted(&index), quoted(table), quoted(shape), quoted(key));
        connection.execute_batch(&format!(
            "CREATE VIRTUAL TABLE {i} USING rtree(id, minx, maxx, miny, maxy);"
        ))?;
        let sql = format!("INSERT INTO {i} VALUES (?, ?, ?, ?, ?)");
        let mut statement = connection.prepare(&sql)?;
        for (row, [left, right, bottom, top]) in boxes {
            statement.execute((row, left, right, bottom, top))?;
        }
        let around = |row: &str| {
            format!(
                "ST_MinX({row}.{c}), ST_MaxX({row}.{c}), ST_MinY({row}.{c}), ST_MaxY({row}.{c})"
            )
        };
        let is_there = |row: &str| format!("({row}.{c} NOTNULL AND NOT ST_IsEmpty({row}.{c}))");
        let is_not = |row: &str| format!("({row}.{c} ISNULL OR ST_IsEmpty({row}.{c}))");
        let (insert, update, new, no_new) = (
            named("insert"),
            named("update6"),
            is_there("NEW"),
            is_not("NEW"),
        );
        let (old, no_old, put) = (is_there("OLD"), is_not("OLD"), around("NEW"));
        connection.execute_batch(&format!(
            "CREATE TRIGGER {insert} AFTER INSERT ON {t} WHEN {new} BEGIN \
             INSERT OR REPLACE INTO {i} VALUES (NEW.{k}, {put}); END;
             CREATE TRIGGER {update} AFTER UPDATE OF {c} ON {t} WHEN OLD.{k} = NEW.{k} AND {new} AND {old} BEGIN \
             UPDATE {i} SET minx = ST_MinX(NEW.{c}), maxx = ST_MaxX(NEW.{c}), miny = ST_MinY(NEW.{c}), \
             maxy = ST_MaxY(NEW.{c}) WHERE id = NEW.{k}; END;
             CREATE TRIGGER {} AFTER UPDATE OF {c} ON {t} WHEN OLD.{k} = NEW.{k} AND {new} AND {no_old} BEGIN \
             INSERT INTO {i} VALUES (NEW.{k}, {put}); END;
             CREATE TRIGGER {} AFTER UPDATE OF {c} ON {t} WHEN OLD.{k} = NEW.{k} AND {no_new} BEGIN \
             DELETE FROM {i} WHERE id = OLD.{k}; END;
             CREATE TRIGGER {} AFTER UPDATE ON {t} WHEN OLD.{k} != NEW.{k} AND {new} BEGIN \
             DELETE FROM {i} WHERE id = OLD.{k}; INSERT OR REPLACE INTO {i} VALUES (NEW.{k}, {put}); END;
             CREATE TRIGGER {} AFTER UPDATE ON {t} WHEN OLD.{k} != NEW.{k} AND {no_new} BEGIN \
             DELETE FROM {i} WHERE id IN (OLD.{k}, NEW.{k}); END;
             CREATE TRIGGER {} AFTER DELETE ON {t} WHEN OLD.{c} NOT NULL BEGIN \
             DELETE FROM {i} WHERE id = OLD.{k}; END;",
            named("update7"),
            named("update2"),
            named("update5"),
            named("update4"),
            named("delete"),
        ))?;
        Ok(())
    }
}

fn text_in(values: &[Value], at: usize) -> Option<String> {
    match values.get(at)? {
        Value::Text(text) => Some(text.clone()),
        _ => None,
    }
}

struct Written<'v>(&'v Value<'v>);

impl ToSql for Written<'_> {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(ToSqlOutput::Borrowed(match self.0 {
            Value::Null => ValueRef::Null,
            Value::Whole(whole) => ValueRef::Integer(*whole),
            Value::Real(real) => ValueRef::Real(*real),
            Value::Text(text) => ValueRef::Text(text.as_bytes()),
            Value::Blob(blob) => ValueRef::Blob(blob),
        }))
    }
}

/// The words that make a table, with nothing in them but names, types, and which values are unique.
fn definition(one: &Kept) -> String {
    let table = &one.table;
    let mut parts = Vec::new();
    for n in &one.columns {
        let column = &table.columns[*n];
        let mut part = quoted(&column.name);
        if is_type(&column.kind) {
            part.push(' ');
            part.push_str(&column.kind);
        }
        if table.row_number == Some(*n) {
            part.push_str(" PRIMARY KEY");
            if table.never_reuses_numbers {
                part.push_str(" AUTOINCREMENT");
            }
        }
        if column.is_needed {
            part.push_str(" NOT NULL");
        }
        // QGIS leaves it out when it adds a layer.
        if one.is_known && same(&column.name, "last_change") {
            part.push_str(" DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))");
        }
        parts.push(part);
    }
    let mut seen = HashSet::new();
    for unique in &table.unique {
        let is_whole = unique.iter().all(|n| one.columns.contains(n));
        if is_whole && seen.insert(unique) {
            let names: Vec<String> = unique
                .iter()
                .map(|n| quoted(&table.columns[*n].name))
                .collect();
            parts.push(format!("UNIQUE ({})", names.join(", ")));
        }
    }
    format!(
        "CREATE TABLE {} ({});",
        quoted(&one.entry.name),
        parts.join(", ")
    )
}

/// Whether this is the name of a type, such as `TEXT(20)` or `DOUBLE PRECISION`.
fn is_type(kind: &str) -> bool {
    let (name, size) = kind.split_once('(').unwrap_or((kind, ""));
    let is_letter = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | ' ');
    let is_size = |c: char| c.is_ascii_digit() || matches!(c, ',' | ' ');
    let size = size.strip_suffix(')').unwrap_or(size);
    name.starts_with(|c: char| c.is_ascii_alphabetic())
        && kind.len() <= 64
        && name.chars().all(is_letter)
        && size.chars().all(is_size)
        && (kind.contains('(') == (kind.ends_with(')') && !size.is_empty()))
}

/// A shape, the box around it unless it is empty, and whether something was behind it.
type Shape = (Vec<u8>, Option<[f64; 4]>, bool);

/// Read a shape from start to end. All of its bytes are counts and numbers then.
fn shape(blob: &[u8]) -> Option<Shape> {
    let flags = *blob.get(3)?;
    // The last two bits have no meaning yet, and the one before is for shapes of other programs.
    if !blob.starts_with(b"GP\0") || flags & 0b1110_0000 != 0 {
        return None;
    }
    let around = match (flags >> 1) & 0b111 {
        0 => 0,
        1 => 32,
        2 | 3 => 48,
        4 => 64,
        _ => return None,
    };
    let start = 8 + around;
    let mut reader = Wkb {
        rest: blob.get(start..)?,
        around: None,
    };
    reader.shape(0)?;
    let end = blob.len() - reader.rest.len();
    Some((blob[..end].to_vec(), reader.around, end < blob.len()))
}

/// Reads a shape as other programs write it too (well-known binary).
struct Wkb<'a> {
    rest: &'a [u8],
    around: Option<[f64; 4]>,
}

impl Wkb<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (taken, rest) = self.rest.split_first_chunk::<N>()?;
        self.rest = rest;
        Some(*taken)
    }

    fn count(&mut self, is_little: bool) -> Option<u32> {
        let bytes = self.take::<4>()?;
        Some(match is_little {
            true => u32::from_le_bytes(bytes),
            false => u32::from_be_bytes(bytes),
        })
    }

    fn point(&mut self, is_little: bool, numbers: usize) -> Option<()> {
        let mut place = [f64::NAN; 2];
        for n in 0..numbers {
            let bytes = self.take::<8>()?;
            let number = match is_little {
                true => f64::from_le_bytes(bytes),
                false => f64::from_be_bytes(bytes),
            };
            if let Some(place) = place.get_mut(n) {
                *place = number;
            }
        }
        let [x, y] = place;
        // A point without numbers is an empty one.
        if x.is_nan() || y.is_nan() {
            return Some(());
        }
        let [left, right, bottom, top] = self.around.unwrap_or([x, x, y, y]);
        self.around = Some([left.min(x), right.max(x), bottom.min(y), top.max(y)]);
        Some(())
    }

    fn points(&mut self, is_little: bool, numbers: usize) -> Option<()> {
        for _ in 0..self.count(is_little)? {
            self.point(is_little, numbers)?;
        }
        Some(())
    }

    fn shape(&mut self, depth: usize) -> Option<()> {
        if depth > 16 {
            return None;
        }
        let is_little = match self.take::<1>()? {
            [0] => false,
            [1] => true,
            _ => return None,
        };
        let kind = self.count(is_little)?;
        let numbers = match kind / 1000 {
            0 => 2,
            1 | 2 => 3,
            3 => 4,
            _ => return None,
        };
        match kind % 1000 {
            1 => self.point(is_little, numbers)?,
            2 | 8 => self.points(is_little, numbers)?,
            3 | 17 => {
                for _ in 0..self.count(is_little)? {
                    self.points(is_little, numbers)?;
                }
            }
            4..=7 | 9..=12 | 15 | 16 => {
                for _ in 0..self.count(is_little)? {
                    self.shape(depth + 1)?;
                }
            }
            _ => return None,
        }
        Some(())
    }
}

/// The pictures in the rows of a map, such as photos of a place. Those that the map is made of are
/// left out, because they are cut into pieces.
pub fn pictures_in_map(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    if !is_geopackage(bytes) {
        return all;
    }
    let Ok(database) = Database::open(bytes) else {
        return all;
    };
    let entries = database.entries().unwrap_or_default();
    for entry in entries.iter().filter(|e| e.kind == "table" && e.root > 0) {
        let columns = table_of(&entry.sql).unwrap_or_default().columns;
        if columns.iter().any(|column| same(&column.name, "tile_data")) {
            continue;
        }
        let _ = database.rows(entry.root, |_, values| {
            for value in values {
                if let Value::Blob(blob) = value {
                    let kind = gantry_identify::identify_binary(&blob);
                    if kind.is_some_and(|kind| kind.file_type.starts_with("image/")) {
                        all.push(blob.into_owned());
                    }
                }
            }
            Ok(())
        });
    }
    all
}
