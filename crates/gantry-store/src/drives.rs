//! Imports from drives, and the files that were on them.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use gantry_models::{DriveCounts, DriveFile, DriveFileState, DriveImport};
use rusqlite::{params, OptionalExtension, Row};

use crate::datastore::{fmt_dt, parse_dt, Datastore};
use crate::error::{StoreError, StoreResult};

/// Position of a drive import in descending `(started_at, id)` order for keyset pagination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriveImportPosition {
    pub started_at: String,
    pub id: String,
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
    /// Also returns the position of the next page, or `None` at the end.
    pub fn drive_imports_page(
        &self,
        username: Option<&str>,
        position: Option<&DriveImportPosition>,
        limit: usize,
    ) -> StoreResult<(Vec<DriveImport>, Option<DriveImportPosition>)> {
        let conn = self.conn()?;
        let limit = limit.max(1);
        let mut statement = conn.prepare(
            "SELECT started_at, id, data, copied_at FROM drive_imports
             WHERE (?1 IS NULL OR username = ?1)
               AND (?2 IS NULL OR (started_at, id) < (?2, ?3))
             ORDER BY started_at DESC, id DESC LIMIT ?4",
        )?;
        let rows = statement.query_map(
            params![
                username,
                position.map(|p| &p.started_at),
                position.map(|p| &p.id),
                limit as i64
            ],
            |row| {
                Ok((
                    DriveImportPosition {
                        started_at: row.get("started_at")?,
                        id: row.get("id")?,
                    },
                    raw_import(row)?,
                ))
            },
        )?;
        let mut imports = Vec::new();
        let mut last = None;
        for row in rows {
            let (pos, raw) = row?;
            imports.push(parse_import(raw)?);
            last = Some(pos);
        }
        let next = last.filter(|_| imports.len() == limit);
        Ok((imports, next))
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
        let (imports, _) = self.drive_imports_page(username, None, most)?;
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

    #[test]
    fn a_name_gets_a_number_before_its_extension() {
        let numbered = |path| with_number(path, 2);
        assert_eq!(numbered("a/b.c/d.txt"), "a/b.c/d (2).txt");
        assert_eq!(numbered("a.b/c"), "a.b/c (2)");
        assert_eq!(numbered(".profile"), ".profile (2)");
    }
}
