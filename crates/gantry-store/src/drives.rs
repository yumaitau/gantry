//! Imports from drives, and the files that were on them.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use gantry_models::{DriveCounts, DriveFile, DriveFileState, DriveImport};
use rusqlite::types::{ToSql, ToSqlOutput, ValueRef};
use rusqlite::{params, OptionalExtension, Row};

use crate::datastore::{fmt_dt, parse_dt, Datastore};
use crate::error::{StoreError, StoreResult};

/// Position of a drive import in descending `(started_at, id)` order for keyset pagination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriveImportPosition {
    started_at: RawKey,
    id: RawKey,
}

/// A value to sort by, with the bytes that SQLite has. A damaged one still says where the next page
/// starts, so it cannot stop the list for everybody.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RawKey {
    bytes: Vec<u8>,
    is_text: bool,
}

impl RawKey {
    fn read(row: &Row, col: &str) -> rusqlite::Result<Self> {
        match row.get_ref(col)? {
            ValueRef::Text(bytes) => Ok(Self {
                bytes: bytes.to_vec(),
                is_text: true,
            }),
            other => Ok(Self {
                bytes: other.as_blob()?.to_vec(),
                is_text: false,
            }),
        }
    }

    fn damage(&self, col: &str) -> Option<String> {
        let err = std::str::from_utf8(&self.bytes).err()?;
        Some(format!("{col} is not valid UTF-8: {err}"))
    }
}

impl ToSql for RawKey {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(ToSqlOutput::Borrowed(match self.is_text {
            true => ValueRef::Text(&self.bytes),
            false => ValueRef::Blob(&self.bytes),
        }))
    }
}

/// One row read while scanning `drive_imports`: either a valid import or a damaged row, of which
/// one column or more could not be read.
// Almost every scanned row is `Ok`; keep `DriveImport` inline in chunk vectors to avoid per-row boxing.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriveImportEntry {
    Ok(DriveImport),
    Damaged {
        id: String,
        /// `None` if the stored `username` column itself could not be decoded as UTF-8 text.
        username: Option<String>,
        /// Each marking that could be read, whatever else is damaged, so that callers can hide the
        /// row from those who are not cleared for it. `None` means unknown, and never unmarked.
        classification: Option<String>,
        target_classification: Option<String>,
        reason: String,
    },
}

pub(crate) const TABLES: &str = "
CREATE TABLE IF NOT EXISTS drive_imports (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL COLLATE NOCASE,
    started_at TEXT NOT NULL,
    copied_at TEXT,
    data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_drive_imports_started ON drive_imports(started_at DESC);
CREATE INDEX IF NOT EXISTS idx_drive_imports_started_id ON drive_imports(started_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_drive_imports_user_started_id ON drive_imports(username, started_at DESC, id DESC);
CREATE TABLE IF NOT EXISTS drive_files (
    import_id TEXT NOT NULL REFERENCES drive_imports(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    size INTEGER NOT NULL,
    transfer_id TEXT,
    is_left_out INTEGER NOT NULL,
    why TEXT NOT NULL,
    copy_to TEXT COLLATE NOCASE,
    copied_at TEXT,
    copied_sha256 TEXT,
    PRIMARY KEY (import_id, path),
    UNIQUE (import_id, copy_to)
);
";

/// The state of a file is that of its transfer now.
const STATE: &str = "CASE
    WHEN f.transfer_id IS NULL THEN iif(f.is_left_out, 'left_out', 'not_checked')
    WHEN t.status = 'approved_released' THEN 'released'
    WHEN t.status = 'pending_review' THEN 'held'
    WHEN t.status IN ('rejected', 'remediated') THEN 'rejected'
    ELSE 'gone' END";

fn state(name: &str) -> DriveFileState {
    match name {
        "released" => DriveFileState::Released,
        "held" => DriveFileState::Held,
        "rejected" => DriveFileState::Rejected,
        "left_out" => DriveFileState::LeftOut,
        "not_checked" => DriveFileState::NotChecked,
        _ => DriveFileState::Gone,
    }
}

fn time(row: &Row, column: &str) -> rusqlite::Result<Option<DateTime<Utc>>> {
    let at: Option<String> = row.get(column)?;
    Ok(at.and_then(|at| parse_dt(&at).ok()))
}

fn raw_import(row: &Row) -> rusqlite::Result<(String, Option<String>)> {
    Ok((row.get("data")?, row.get("copied_at")?))
}

fn parse_import((data, copied_at): (String, Option<String>)) -> StoreResult<DriveImport> {
    let mut import: DriveImport = serde_json::from_str(&data)?;
    import.copied_at = copied_at
        .as_deref()
        .map(parse_dt)
        .transpose()
        .map_err(|_| StoreError::Damaged("unreadable drive import timestamp".to_string()))?;
    Ok(import)
}

// An import without a number cannot be compared with others, so it cannot say where a page starts, and a
// page that starts at the same time would leave it out. `SQL_WITHOUT_ID` gets these after the last page.
const SQL_PAGE_ALL_FIRST: &str =
    "SELECT started_at, id, username, data, copied_at FROM drive_imports
    WHERE id IS NOT NULL
    ORDER BY started_at DESC, id DESC LIMIT ?1";
const SQL_PAGE_ALL_AFTER: &str =
    "SELECT started_at, id, username, data, copied_at FROM drive_imports
    WHERE (started_at, id) < (?1, ?2) AND id IS NOT NULL
    ORDER BY started_at DESC, id DESC LIMIT ?3";
const SQL_PAGE_USER_FIRST: &str =
    "SELECT started_at, id, username, data, copied_at FROM drive_imports
    WHERE username = ?1 AND id IS NOT NULL
    ORDER BY started_at DESC, id DESC LIMIT ?2";
const SQL_PAGE_USER_AFTER: &str =
    "SELECT started_at, id, username, data, copied_at FROM drive_imports
    WHERE username = ?1 AND (started_at, id) < (?2, ?3) AND id IS NOT NULL
    ORDER BY started_at DESC, id DESC LIMIT ?4";
const SQL_WITHOUT_ID: &str = "SELECT username, data, copied_at FROM drive_imports
    WHERE id IS NULL AND (?1 IS NULL OR username = ?1)";

enum RawCell {
    Null,
    Bytes(Vec<u8>),
    OtherType,
}

fn raw_cell(row: &Row, col: &str) -> rusqlite::Result<RawCell> {
    match row.get_ref(col)? {
        ValueRef::Null => Ok(RawCell::Null),
        ValueRef::Text(bytes) | ValueRef::Blob(bytes) => Ok(RawCell::Bytes(bytes.to_vec())),
        ValueRef::Integer(_) | ValueRef::Real(_) => Ok(RawCell::OtherType),
    }
}

fn raw_cell_to_string(col: &str, cell: RawCell) -> Result<String, String> {
    match cell {
        RawCell::Bytes(bytes) => {
            String::from_utf8(bytes).map_err(|err| format!("{col} is not valid UTF-8: {err}"))
        }
        RawCell::Null => Err(format!("{col} is unexpectedly NULL")),
        RawCell::OtherType => Err(format!("{col} has unexpected SQL type")),
    }
}

fn opt_raw_cell_to_string(col: &str, cell: RawCell) -> Result<Option<String>, String> {
    match cell {
        RawCell::Null => Ok(None),
        other => raw_cell_to_string(col, other).map(Some),
    }
}

/// The markings in a payload of which another part is damaged.
fn markings_of(data: &str) -> (Option<String>, Option<String>) {
    let payload: serde_json::Value = serde_json::from_str(data).unwrap_or_default();
    let marking = |name: &str| payload[name].as_str().map(str::to_string);
    (marking("classification"), marking("target_classification"))
}

fn parse_import_entry(
    id: Option<&RawKey>,
    started_at: Option<&RawKey>,
    username_cell: RawCell,
    data_cell: RawCell,
    copied_at_cell: RawCell,
) -> DriveImportEntry {
    let username = raw_cell_to_string("username", username_cell);
    let data = raw_cell_to_string("data", data_cell);
    let copied_at = opt_raw_cell_to_string("copied_at", copied_at_cell).and_then(|at| {
        let at = at.as_deref().map(parse_dt).transpose();
        at.map_err(|_| "unreadable drive import copied_at timestamp".to_string())
    });
    let key_damage = match id {
        Some(id) => id.damage("id"),
        None => Some("id is missing".to_string()),
    }
    .or_else(|| started_at.and_then(|at| at.damage("started_at")));
    let import = data.as_deref().map_err(String::clone).and_then(|data| {
        serde_json::from_str::<DriveImport>(data)
            .map_err(|err| format!("invalid drive import JSON: {err}"))
    });
    let (username, reason) = match (key_damage, username, import, copied_at) {
        (None, Ok(_), Ok(mut import), Ok(copied_at)) => {
            import.copied_at = copied_at;
            return DriveImportEntry::Ok(import);
        }
        (Some(reason), username, _, _) => (username.ok(), reason),
        (_, Err(reason), _, _) => (None, reason),
        (_, Ok(username), Err(reason), _) | (_, Ok(username), _, Err(reason)) => {
            (Some(username), reason)
        }
    };
    let (classification, target_classification) =
        data.as_deref().map(markings_of).unwrap_or_default();
    DriveImportEntry::Damaged {
        id: id.map_or_else(
            || "(missing)".to_string(),
            |id| String::from_utf8_lossy(&id.bytes).into_owned(),
        ),
        username,
        classification,
        target_classification,
        reason,
    }
}

fn scan_row(row: &Row) -> rusqlite::Result<(DriveImportPosition, RawCell, RawCell, RawCell)> {
    Ok((
        DriveImportPosition {
            started_at: RawKey::read(row, "started_at")?,
            id: RawKey::read(row, "id")?,
        },
        raw_cell(row, "username")?,
        raw_cell(row, "data")?,
        raw_cell(row, "copied_at")?,
    ))
}

impl Datastore {
    pub fn add_drive_import(&self, import: &DriveImport) -> StoreResult<()> {
        self.conn()?.execute(
            "INSERT INTO drive_imports (id, username, started_at, data) VALUES (?1, ?2, ?3, ?4)",
            params![
                import.id,
                import.username,
                fmt_dt(import.started_at),
                serde_json::to_string(import)?,
            ],
        )?;
        Ok(())
    }

    pub fn get_drive_import(&self, id: &str) -> StoreResult<Option<DriveImport>> {
        let conn = self.conn()?;
        let sql = "SELECT data, copied_at FROM drive_imports WHERE id = ?1";
        let found = conn.query_row(sql, [id], raw_import).optional()?;
        found.map(parse_import).transpose()
    }

    /// Fetch a single drive import row without aborting before ownership and clearance checks when
    /// a column contains damaged UTF-8, invalid JSON, or an unreadable timestamp.
    pub fn get_drive_import_entry(&self, id: &str) -> StoreResult<Option<DriveImportEntry>> {
        let conn = self.conn()?;
        let sql = "SELECT id, username, data, copied_at FROM drive_imports WHERE id = ?1";
        let found = conn
            .query_row(sql, [id], |row| {
                Ok((
                    RawKey::read(row, "id")?,
                    raw_cell(row, "username")?,
                    raw_cell(row, "data")?,
                    raw_cell(row, "copied_at")?,
                ))
            })
            .optional()?;
        Ok(found.map(|(row_id, u, d, c)| parse_import_entry(Some(&row_id), None, u, d, c)))
    }

    /// The import whose list of files has this transfer.
    pub fn drive_import_with(&self, transfer: &str) -> StoreResult<Option<DriveImport>> {
        let conn = self.conn()?;
        let sql = "SELECT id, data, copied_at FROM drive_imports
             WHERE id = (SELECT import_id FROM drive_files WHERE transfer_id = ?1 LIMIT 1)";
        let found = conn.query_row(sql, [transfer], raw_import).optional()?;
        found.map(parse_import).transpose()
    }

    /// The import that `username` had begun last by then. At a station, that is the visit of the time.
    pub fn drive_import_at(
        &self,
        username: &str,
        at: DateTime<Utc>,
    ) -> StoreResult<Option<DriveImport>> {
        let conn = self.conn()?;
        let sql = "SELECT id, data, copied_at FROM drive_imports
             WHERE username = ?1 AND started_at <= ?2 ORDER BY started_at DESC, id DESC LIMIT 1";
        let found = conn
            .query_row(sql, params![username, fmt_dt(at)], raw_import)
            .optional()?;
        found.map(parse_import).transpose()
    }

    /// One page of imports, newest first by `(started_at, id)`, starting after `position`.
    /// Uses index-backed keyset queries and yields damaged rows explicitly instead of aborting the scan.
    pub fn drive_imports_page(
        &self,
        username: Option<&str>,
        position: Option<&DriveImportPosition>,
        limit: usize,
    ) -> StoreResult<(Vec<DriveImportEntry>, Option<DriveImportPosition>)> {
        let conn = self.conn()?;
        let limit = limit.max(1);
        let limit_i64 = limit as i64;
        let raw_rows: Vec<(DriveImportPosition, RawCell, RawCell, RawCell)> =
            match (username, position) {
                (None, None) => {
                    let mut stmt = conn.prepare_cached(SQL_PAGE_ALL_FIRST)?;
                    let mapped = stmt.query_map(params![limit_i64], scan_row)?;
                    mapped.collect::<Result<_, _>>()?
                }
                (None, Some(pos)) => {
                    let mut stmt = conn.prepare_cached(SQL_PAGE_ALL_AFTER)?;
                    let mapped =
                        stmt.query_map(params![&pos.started_at, &pos.id, limit_i64], scan_row)?;
                    mapped.collect::<Result<_, _>>()?
                }
                (Some(user), None) => {
                    let mut stmt = conn.prepare_cached(SQL_PAGE_USER_FIRST)?;
                    let mapped = stmt.query_map(params![user, limit_i64], scan_row)?;
                    mapped.collect::<Result<_, _>>()?
                }
                (Some(user), Some(pos)) => {
                    let mut stmt = conn.prepare_cached(SQL_PAGE_USER_AFTER)?;
                    let mapped = stmt
                        .query_map(params![user, &pos.started_at, &pos.id, limit_i64], scan_row)?;
                    mapped.collect::<Result<_, _>>()?
                }
            };

        let mut entries = Vec::with_capacity(raw_rows.len());
        let mut last = None;
        for (pos, row_username, data, copied_at) in raw_rows {
            entries.push(parse_import_entry(
                Some(&pos.id),
                Some(&pos.started_at),
                row_username,
                data,
                copied_at,
            ));
            last = Some(pos);
        }
        let next = last.filter(|_| entries.len() == limit);
        if next.is_none() {
            let mut stmt = conn.prepare_cached(SQL_WITHOUT_ID)?;
            let mut rows = stmt.query([username])?;
            while let Some(row) = rows.next()? {
                entries.push(parse_import_entry(
                    None,
                    None,
                    raw_cell(row, "username")?,
                    raw_cell(row, "data")?,
                    raw_cell(row, "copied_at")?,
                ));
            }
        }
        Ok((entries, next))
    }

    /// File state counts for a set of import IDs.
    pub fn drive_import_counts(&self, ids: &[&str]) -> StoreResult<HashMap<String, DriveCounts>> {
        let conn = self.conn()?;
        let mut count = conn.prepare(&format!(
            "SELECT {STATE} AS state, f.copied_at IS NOT NULL AS is_copied, COUNT(*) AS files
             FROM drive_files f LEFT JOIN transfer_quarantine t ON t.id = f.transfer_id
             WHERE f.import_id = ?1 GROUP BY 1, 2"
        ))?;
        let mut all = HashMap::with_capacity(ids.len());
        for &id in ids {
            let mut counts = DriveCounts::default();
            let mut rows = count.query([id])?;
            while let Some(row) = rows.next()? {
                let name: String = row.get("state")?;
                let files = row.get::<_, i64>("files")?.max(0) as usize;
                counts.add(state(&name), row.get("is_copied")?, files);
            }
            drop(rows);
            all.insert(id.to_string(), counts);
        }
        Ok(all)
    }

    /// The newest imports, of everybody or of `username`, with what became of their files.
    pub fn drive_imports(
        &self,
        username: Option<&str>,
        most: usize,
    ) -> StoreResult<Vec<(DriveImport, DriveCounts)>> {
        let (entries, _) = self.drive_imports_page(username, None, most)?;
        let mut imports = Vec::with_capacity(entries.len());
        for entry in entries {
            match entry {
                DriveImportEntry::Ok(import) => imports.push(import),
                DriveImportEntry::Damaged { id, reason, .. } => {
                    return Err(StoreError::Damaged(format!(
                        "drive import {id} is unreadable: {reason}"
                    )));
                }
            }
        }
        let ids: Vec<&str> = imports.iter().map(|it| it.id.as_str()).collect();
        let mut counts = self.drive_import_counts(&ids)?;
        Ok(imports
            .into_iter()
            .map(|import| {
                let c = counts.remove(&import.id).unwrap_or_default();
                (import, c)
            })
            .collect())
    }

    pub fn drive_files(&self, import: &str) -> StoreResult<Vec<DriveFile>> {
        let conn = self.conn()?;
        let mut statement = conn.prepare(&format!(
            "SELECT f.*, {STATE} AS state
             FROM drive_files f LEFT JOIN transfer_quarantine t ON t.id = f.transfer_id
             WHERE f.import_id = ?1 ORDER BY f.path"
        ))?;
        let files = statement.query_map([import], |row| {
            Ok(DriveFile {
                path: row.get("path")?,
                size: row.get::<_, i64>("size")?.max(0) as u64,
                transfer_id: row.get("transfer_id")?,
                why: row.get("why")?,
                copy_to: row.get("copy_to")?,
                copied_at: time(row, "copied_at")?,
                copied_sha256: row.get("copied_sha256")?,
                state: state(&row.get::<_, String>("state")?),
            })
        })?;
        Ok(files.collect::<Result<_, _>>()?)
    }

    pub fn count_drive_files(&self, import: &str) -> StoreResult<usize> {
        let sql = "SELECT COUNT(*) FROM drive_files WHERE import_id = ?1";
        let files: i64 = self.conn()?.query_row(sql, [import], |row| row.get(0))?;
        Ok(files.max(0) as usize)
    }

    /// Note a file of an import. One with the same path is replaced, unless it was copied already.
    /// If another file goes to the same place, this one gets a number. Returns where it goes.
    pub fn put_drive_file(&self, import: &str, file: &DriveFile) -> StoreResult<Option<String>> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut copy_to = file.copy_to.clone();
        let mut number = 1;
        while let Some(wanted) = &copy_to {
            let is_taken: bool = tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM drive_files
                 WHERE import_id = ?1 AND copy_to = ?2 AND path <> ?3)",
                params![import, wanted, file.path],
                |row| row.get(0),
            )?;
            if !is_taken {
                break;
            }
            number += 1;
            copy_to = file.copy_to.as_deref().map(|to| with_number(to, number));
        }
        tx.execute(
            "INSERT INTO drive_files
                (import_id, path, size, transfer_id, is_left_out, why, copy_to)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT (import_id, path) DO UPDATE SET size = excluded.size,
                transfer_id = excluded.transfer_id, is_left_out = excluded.is_left_out,
                why = excluded.why, copy_to = excluded.copy_to
             WHERE copied_at IS NULL",
            params![
                import,
                file.path,
                file.size as i64,
                file.transfer_id,
                file.state == DriveFileState::LeftOut,
                file.why,
                copy_to
            ],
        )?;
        tx.commit()?;
        Ok(copy_to)
    }

    /// Drives that a transfer was copied to: the import, who made it, and when.
    pub fn drives_with(&self, transfer: &str) -> StoreResult<Vec<(String, String, String)>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT i.id, i.username, f.copied_at FROM drive_files f JOIN drive_imports i ON i.id = f.import_id
             WHERE f.transfer_id = ?1 AND f.copied_at IS NOT NULL",
        )?;
        let rows = stmt.query_map([transfer], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Note that these files are on another drive now, by their paths and with their hashes.
    pub fn note_drive_copies(&self, import: &str, files: &[(String, String)]) -> StoreResult<()> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        let now = fmt_dt(Utc::now());
        for (path, sha256) in files {
            tx.execute(
                "UPDATE drive_files SET copied_at = ?3, copied_sha256 = ?4
                 WHERE import_id = ?1 AND path = ?2",
                params![import, path, now, sha256],
            )?;
        }
        tx.execute(
            "UPDATE drive_imports SET copied_at = ?2 WHERE id = ?1",
            params![import, now],
        )?;
        tx.commit()?;
        Ok(())
    }
}

/// `a/b.txt` as `a/b (2).txt`.
fn with_number(path: &str, number: usize) -> String {
    let (folder, name) = path.rsplit_once('/').map_or(("", path), |(f, n)| (f, n));
    let slash = if folder.is_empty() { "" } else { "/" };
    match name.rsplit_once('.').filter(|(stem, _)| !stem.is_empty()) {
        Some((stem, extension)) => format!("{folder}{slash}{stem} ({number}).{extension}"),
        None => format!("{folder}{slash}{name} ({number})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn a_name_gets_a_number_before_its_extension() {
        let numbered = |path| with_number(path, 2);
        assert_eq!(numbered("a/b.c/d.txt"), "a/b.c/d (2).txt");
        assert_eq!(numbered("a.b/c"), "a.b/c (2)");
        assert_eq!(numbered(".profile"), ".profile (2)");
    }

    #[test]
    fn drive_imports_page_uses_index_for_keyset_pagination() {
        let dir = tempfile::tempdir().unwrap();
        let db = Datastore::open(dir.path().join("gantry.db")).unwrap();
        let conn = db.conn().unwrap();

        let explain = |sql: &str, args: &[&dyn rusqlite::ToSql]| -> String {
            let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            let rows = stmt
                .query_map(args, |r| r.get::<_, String>(3))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            rows.join(" | ")
        };

        let all_after = explain(
            SQL_PAGE_ALL_AFTER,
            &[&"2026-01-01T00:00:00Z", &"di-1", &500i64],
        );
        assert!(
            all_after.contains("SEARCH drive_imports USING INDEX idx_drive_imports_started_id"),
            "expected index seek for global keyset page, got: {all_after}"
        );
        assert!(
            !all_after.contains("SCAN drive_imports"),
            "global keyset page must not fall back to SCAN: {all_after}"
        );

        let user_after = explain(
            SQL_PAGE_USER_AFTER,
            &[&"ada", &"2026-01-01T00:00:00Z", &"di-1", &500i64],
        );
        assert!(
            user_after
                .contains("SEARCH drive_imports USING INDEX idx_drive_imports_user_started_id"),
            "expected index seek for per-user keyset page, got: {user_after}"
        );
        assert!(
            !user_after.contains("SCAN drive_imports"),
            "per-user keyset page must not fall back to SCAN: {user_after}"
        );
    }

    #[test]
    fn drive_imports_page_returns_damaged_entry_without_blocking_other_rows() {
        let dir = tempfile::tempdir().unwrap();
        let db = Datastore::open(dir.path().join("gantry.db")).unwrap();
        let base = Utc::now();

        for (i, (id, owner, marking)) in [
            ("di-0000000000000001", "ada", "TLP:CLEAR"),
            ("di-0000000000000002", "boss", "TLP:RED"),
            ("di-0000000000000003", "ada", "TLP:CLEAR"),
            ("di-0000000000000004", "boss", "TLP:RED"),
            ("di-0000000000000005", "ada", "TLP:CLEAR"),
        ]
        .into_iter()
        .enumerate()
        {
            db.add_drive_import(&DriveImport {
                id: id.to_string(),
                label: format!("Drive {i}"),
                reason: "Test".to_string(),
                username: owner.to_string(),
                policy_name: "external-exchange".to_string(),
                profile_name: "default".to_string(),
                source_domain: "Camera".to_string(),
                target_domain: "Office".to_string(),
                classification: marking.to_string(),
                target_classification: marking.to_string(),
                started_at: base + Duration::seconds(i as i64),
                copied_at: None,
                visitor: None,
            })
            .unwrap();
        }

        // Damage JSON on row 1, copied_at on row 2, invalid UTF-8 TEXT data on row 3,
        // invalid UTF-8 TEXT username on row 4 (with valid TLP:RED JSON), invalid UTF-8 BLOB data on
        // row 5. Row 6 stays healthy.
        db.add_drive_import(&DriveImport {
            id: "di-0000000000000006".to_string(),
            label: "Drive 6".to_string(),
            reason: "Check".to_string(),
            username: "ada".to_string(),
            policy_name: "external-exchange".to_string(),
            profile_name: "default".to_string(),
            source_domain: "Camera".to_string(),
            target_domain: "Office".to_string(),
            classification: "TLP:CLEAR".to_string(),
            target_classification: "TLP:CLEAR".to_string(),
            started_at: base + Duration::seconds(6),
            copied_at: None,
            visitor: None,
        })
        .unwrap();

        {
            let conn = db.conn().unwrap();
            conn.execute(
                "UPDATE drive_imports SET data = '{bad' WHERE id = 'di-0000000000000001'",
                [],
            )
            .unwrap();
            conn.execute(
                "UPDATE drive_imports SET copied_at = 'bad-ts' WHERE id = 'di-0000000000000002'",
                [],
            )
            .unwrap();
            conn.execute(
                "UPDATE drive_imports SET data = CAST(X'FFFE' AS TEXT) WHERE id = 'di-0000000000000003'",
                [],
            )
            .unwrap();
            conn.execute(
                "UPDATE drive_imports SET username = CAST(X'FFFE' AS TEXT) WHERE id = 'di-0000000000000004'",
                [],
            )
            .unwrap();
            conn.execute(
                "UPDATE drive_imports SET data = X'FFFE' WHERE id = 'di-0000000000000005'",
                [],
            )
            .unwrap();
        }

        let (entries, next) = db.drive_imports_page(None, None, 10).unwrap();
        assert!(next.is_none());
        assert_eq!(entries.len(), 6);
        assert!(
            matches!(&entries[0], DriveImportEntry::Ok(imp) if imp.id == "di-0000000000000006")
        );
        assert!(matches!(
            &entries[1],
            DriveImportEntry::Damaged {
                id,
                classification: None,
                target_classification: None,
                ..
            } if id == "di-0000000000000005"
        ));
        // Damaged username with valid TLP:RED JSON preserves both markings while leaving username None.
        assert!(matches!(
            &entries[2],
            DriveImportEntry::Damaged {
                id,
                username: None,
                classification: Some(c),
                target_classification: Some(tc),
                ..
            } if id == "di-0000000000000004" && c == "TLP:RED" && tc == "TLP:RED"
        ));
        assert!(matches!(
            &entries[3],
            DriveImportEntry::Damaged {
                id,
                classification: None,
                target_classification: None,
                ..
            } if id == "di-0000000000000003"
        ));
        assert!(matches!(
            &entries[4],
            DriveImportEntry::Damaged {
                id,
                classification: Some(c),
                target_classification: Some(tc),
                ..
            } if id == "di-0000000000000002" && c == "TLP:RED" && tc == "TLP:RED"
        ));
        assert!(matches!(
            &entries[5],
            DriveImportEntry::Damaged {
                id,
                classification: None,
                target_classification: None,
                ..
            } if id == "di-0000000000000001"
        ));

        // Direct lookup via get_drive_import_entry preserves readable markings on damaged rows too.
        let single = db
            .get_drive_import_entry("di-0000000000000002")
            .unwrap()
            .unwrap();
        assert!(matches!(
            single,
            DriveImportEntry::Damaged {
                username: Some(u),
                classification: Some(c),
                target_classification: Some(tc),
                ..
            } if u == "boss" && c == "TLP:RED" && tc == "TLP:RED"
        ));
    }

    #[test]
    fn a_damaged_sort_key_neither_stops_the_pages_nor_hides_the_rows_after_it() {
        let dir = tempfile::tempdir().unwrap();
        let db = Datastore::open(dir.path().join("gantry.db")).unwrap();
        for n in 1..=5 {
            let import = serde_json::from_value::<DriveImport>(serde_json::json!({
                "id": format!("di-{n}"), "label": "Drive", "reason": "Check", "username": "ada",
                "policy_name": "external-exchange", "profile_name": "default",
                "source_domain": "Camera", "target_domain": "Office",
                "classification": "TLP:RED", "target_classification": "TLP:AMBER",
                "started_at": Utc::now() + Duration::seconds(n),
            }));
            db.add_drive_import(&import.unwrap()).unwrap();
        }
        {
            let conn = db.conn().unwrap();
            for change in [
                "started_at = CAST(X'FFFE' AS TEXT) WHERE id = 'di-2'",
                "started_at = X'FFFE' WHERE id = 'di-3'",
                "id = CAST(X'64692DFF' AS TEXT) WHERE id = 'di-4'",
            ] {
                let sql = format!("UPDATE drive_imports SET {change}");
                assert_eq!(conn.execute(&sql, []).unwrap(), 1);
            }
        }
        for username in [None, Some("ada")] {
            let (mut healthy, mut damaged, mut position) = (Vec::new(), Vec::new(), None);
            // One row for each page, so that every key has to say where the next one starts.
            for _ in 0..10 {
                let (page, next) = db
                    .drive_imports_page(username, position.as_ref(), 1)
                    .unwrap();
                for entry in page {
                    match entry {
                        DriveImportEntry::Ok(import) => healthy.push(import.id),
                        DriveImportEntry::Damaged {
                            id,
                            classification,
                            target_classification,
                            ..
                        } => {
                            assert_eq!(classification.as_deref(), Some("TLP:RED"));
                            assert_eq!(target_classification.as_deref(), Some("TLP:AMBER"));
                            damaged.push(id);
                        }
                    }
                }
                position = next;
                if position.is_none() {
                    break;
                }
            }
            assert_eq!(healthy, ["di-5", "di-1"]);
            damaged.sort();
            assert_eq!(damaged, ["di-2", "di-3", "di-\u{FFFD}"]);
        }
    }

    #[test]
    fn imports_without_a_number_are_reported_and_leave_the_others_alone() {
        let dir = tempfile::tempdir().unwrap();
        let db = Datastore::open(dir.path().join("gantry.db")).unwrap();
        // All began at the same time, so that only the number says which comes next.
        let at = Utc::now();
        for n in 1..=5 {
            let import = serde_json::from_value::<DriveImport>(serde_json::json!({
                "id": format!("di-{n}"), "label": "Drive", "reason": "Check", "username": "ada",
                "policy_name": "external-exchange", "profile_name": "default",
                "source_domain": "Camera", "target_domain": "Office",
                "classification": "TLP:RED", "target_classification": "TLP:AMBER", "started_at": at,
            }));
            db.add_drive_import(&import.unwrap()).unwrap();
        }
        let sql = "UPDATE drive_imports SET id = NULL WHERE id IN ('di-2', 'di-4')";
        assert_eq!(db.conn().unwrap().execute(sql, []).unwrap(), 2);

        for (username, without) in [(None, 2), (Some("ada"), 2), (Some("bob"), 0)] {
            for limit in [1, 2, 3, 50] {
                let (mut healthy, mut missing, mut position) = (Vec::new(), 0, None);
                for _ in 0..10 {
                    let (page, next) = db
                        .drive_imports_page(username, position.as_ref(), limit)
                        .unwrap();
                    for entry in page {
                        match entry {
                            DriveImportEntry::Ok(import) => healthy.push(import.id),
                            DriveImportEntry::Damaged {
                                classification,
                                reason,
                                ..
                            } => {
                                assert_eq!(classification.as_deref(), Some("TLP:RED"));
                                assert_eq!(reason, "id is missing");
                                missing += 1;
                            }
                        }
                    }
                    position = next;
                    if position.is_none() {
                        break;
                    }
                }
                let all: &[&str] = match without {
                    0 => &[],
                    _ => &["di-5", "di-3", "di-1"],
                };
                assert_eq!(healthy, all, "{username:?} {limit}");
                assert_eq!(missing, without, "{username:?} {limit}");
            }
        }
    }

    #[test]
    fn markings_are_read_even_if_another_field_is_damaged() {
        let data = |text: &str| RawCell::Bytes(text.as_bytes().to_vec());
        let key = RawKey {
            bytes: b"di-1".to_vec(),
            is_text: true,
        };
        for (json, expected) in [
            (
                r#"{"label":42,"classification":"TLP:RED","target_classification":"TLP:GREEN"}"#,
                (Some("TLP:RED"), Some("TLP:GREEN")),
            ),
            (
                r#"{"classification":"TLP:RED","target_classification":7}"#,
                (Some("TLP:RED"), None),
            ),
            (r#"["TLP:RED"]"#, (None, None)),
            ("{not-json", (None, None)),
        ] {
            let entry =
                parse_import_entry(Some(&key), None, data("ada"), data(json), RawCell::Null);
            let DriveImportEntry::Damaged {
                classification,
                target_classification,
                ..
            } = entry
            else {
                panic!("{json} was read as a whole import");
            };
            assert_eq!(
                (classification.as_deref(), target_classification.as_deref()),
                expected
            );
        }
    }
}
