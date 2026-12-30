//! Who sent out many files in a short time. It counts what [`crate::look_back`] remembers.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use gantry_models::{ManyFiles, Passage};
use rusqlite::{params, Row};

use crate::datastore::{fmt_dt, parse_dt, Datastore};
use crate::error::StoreResult;
use crate::look_back::MOST_CONTENTS;

pub(crate) const TABLES: &str = "
CREATE INDEX IF NOT EXISTS idx_passages_sender ON passages(sender COLLATE NOCASE, at);

-- Somebody sent out more files than people usually do. It is open until somebody else has looked into it.
CREATE TABLE IF NOT EXISTS many_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL COLLATE NOCASE,
    since TEXT NOT NULL,
    found_at TEXT NOT NULL,
    last_at TEXT NOT NULL,
    files INTEGER NOT NULL,
    reviewed_by TEXT,
    reviewed_at TEXT,
    note TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_many_files_open ON many_files(username) WHERE reviewed_at IS NULL;
";

/// Files that went out from one person, as the record has them. Those that came in do not count.
const OUTGOING: &str = "
    FROM passages p LEFT JOIN transfer_quarantine q ON q.id = p.transfer_id
    WHERE p.sender = ?1 COLLATE NOCASE AND p.at > ?2 AND p.channel <> 'web'
        AND COALESCE(json_extract(q.data, '$.direction'), '')
            NOT IN ('low_to_high', 'one_way_low_to_high', 'external_ingress')";

/// By the ending. A file whose content is something else does not get this far under the policies that come with Gantry.
fn is_called_a_document(name: &str) -> bool {
    const ENDINGS: [&str; 6] = ["doc", "xls", "ppt", "vs", "od", "epub"];
    let ending = name.rsplit_once('.').map(|(_, it)| it.to_ascii_lowercase());
    ending.is_some_and(|it| it.len() <= 4 && ENDINGS.iter().any(|known| it.starts_with(known)))
}

/// How many files somebody would say that an archive has, by the names in it. The parts that an Office file or an e-book
/// is made of are none. A folder of an ordinary archive can have the same name as one of theirs, such as `Pictures`.
fn files_in(names: &[String]) -> u64 {
    const OFFICE: [&str; 10] = [
        "word/",
        "xl/",
        "ppt/",
        "visio/",
        "docprops/",
        "customxml/",
        "docmetadata/",
        "_rels/",
        "_xmlsignatures/",
        "[content_types].xml",
    ];
    const OPEN_DOCUMENT: [&str; 10] = [
        "meta-inf/",
        "pictures/",
        "thumbnails/",
        "configurations2/",
        "mimetype",
        "content.xml",
        "styles.xml",
        "meta.xml",
        "settings.xml",
        "manifest.rdf",
    ];
    const BOOK: [&str; 3] = ["meta-inf/", "oebps/", "mimetype"];
    let names: Vec<String> = names.iter().map(|it| it.to_ascii_lowercase()).collect();
    let has = |name: &str| names.iter().any(|it| it == name);
    let mut parts: Vec<&str> = Vec::new();
    if has("[content_types].xml") {
        parts.extend(OFFICE);
    }
    if has("mimetype") && has("content.xml") {
        parts.extend(OPEN_DOCUMENT);
    }
    if has("mimetype") && has("meta-inf/container.xml") {
        parts.extend(BOOK);
    }
    let is_part = |name: &str| {
        (parts.iter()).any(|it| name == *it || (it.ends_with('/') && name.starts_with(it)))
    };
    let files = names.iter().filter(|it| !it.ends_with('/') && !is_part(it));
    files.count() as u64
}

fn found(row: &Row<'_>) -> rusqlite::Result<[Option<String>; 6]> {
    Ok([
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
    ])
}

impl Datastore {
    /// Those who sent anything out since then.
    pub fn senders_since(&self, since: DateTime<Utc>) -> StoreResult<Vec<String>> {
        let conn = self.conn()?;
        let mut query = conn
            .prepare("SELECT DISTINCT sender FROM passages WHERE at > ?1 AND channel <> 'web'")?;
        let rows = query.query_map([fmt_dt(since)], |r| r.get::<_, String>(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// How many different files went out from these names, which are those of one person. An archive counts as the files
    /// in it, and the same file as one, however often it went out.
    pub fn count_sent_out(&self, names: &[String], since: DateTime<Utc>) -> StoreResult<u64> {
        let conn = self.conn()?;
        // By its hash, and whether its name says that it is a document.
        let mut outer: BTreeMap<String, bool> = BTreeMap::new();
        let mut query = conn.prepare(&format!("SELECT DISTINCT p.sha256, p.name {OUTGOING}"))?;
        for name in names {
            let rows = query.query_map(params![name, fmt_dt(since)], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            for row in rows {
                let (sha256, name) = row?;
                *outer.entry(sha256).or_default() |= is_called_a_document(&name);
            }
        }
        let mut inside = conn.prepare(
            "SELECT name FROM file_contents WHERE outer_sha256 = ?1 AND sha256 <> ?1 LIMIT 5000",
        )?;
        let mut count = 0;
        for (sha256, is_document) in &outer {
            let names = inside.query_map([sha256], |r| r.get::<_, String>(0))?;
            let names: Vec<String> = names.collect::<Result<_, _>>()?;
            // Not all names of a very large one are kept, so what says that it is a document can be missing.
            let is_cut_off = names.len() >= MOST_CONTENTS / 2;
            count += match is_cut_off && *is_document {
                true => 1,
                false => files_in(&names).max(1),
            };
        }
        Ok(count)
    }

    /// Whether nobody has looked yet into the many files that this person sent out.
    pub fn has_open_many_files(&self, username: &str) -> StoreResult<bool> {
        let query =
            "SELECT EXISTS(SELECT 1 FROM many_files WHERE username = ?1 AND reviewed_at IS NULL)";
        Ok(self.conn()?.query_row(query, [username], |r| r.get(0))?)
    }

    /// What went out from these names, newest first.
    pub fn sent_out(
        &self,
        names: &[String],
        since: DateTime<Utc>,
        until: DateTime<Utc>,
        most: usize,
    ) -> StoreResult<Vec<Passage>> {
        let conn = self.conn()?;
        let columns = "p.at, p.channel, p.sha256, p.clean_sha256, p.name, p.sender, p.receiver, p.classification, p.transfer_id";
        let mut query = conn.prepare(&format!(
            "SELECT {columns} {OUTGOING} AND p.at <= ?4 ORDER BY p.at DESC LIMIT ?3"
        ))?;
        let mut all = BTreeMap::new();
        for name in names {
            let rows = query.query_map(
                params![name, fmt_dt(since), most as i64, fmt_dt(until)],
                |r| {
                    let at: String = r.get(0)?;
                    Ok((
                        at,
                        Passage {
                            at: Utc::now(),
                            channel: r.get(1)?,
                            sha256: r.get(2)?,
                            clean_sha256: r.get(3)?,
                            name: r.get(4)?,
                            sender: r.get(5)?,
                            receiver: r.get(6)?,
                            classification: r.get(7)?,
                            transfer_id: r.get(8)?,
                        },
                    ))
                },
            )?;
            for row in rows {
                let (at, mut passage) = row?;
                passage.at = parse_dt(&at)?;
                all.insert((passage.at, passage.sha256.clone(), all.len()), passage);
            }
        }
        Ok(all.into_values().rev().take(most).collect())
    }

    /// Up to when somebody has looked into what this person sent out. Counting begins again after that.
    pub fn many_files_reviewed_at(&self, username: &str) -> StoreResult<Option<DateTime<Utc>>> {
        let at: Option<String> = self.conn()?.query_row(
            "SELECT MAX(reviewed_at) FROM many_files WHERE username = ?1",
            [username],
            |r| r.get(0),
        )?;
        at.map(|at| parse_dt(&at)).transpose()
    }

    /// Note that somebody sent out many files. `None` if that is open already; then only the number changes.
    pub fn note_many_files(
        &self,
        username: &str,
        since: DateTime<Utc>,
        files: u64,
    ) -> StoreResult<Option<i64>> {
        let now = fmt_dt(Utc::now());
        self.in_transaction(|tx| {
            let changed = tx.execute(
                "UPDATE many_files SET files = MAX(files, ?2), last_at = ?3
                 WHERE username = ?1 AND reviewed_at IS NULL",
                params![username, files as i64, now],
            )?;
            if changed > 0 {
                return Ok(None);
            }
            tx.execute(
                "INSERT INTO many_files (username, since, found_at, last_at, files) VALUES (?1, ?2, ?3, ?3, ?4)",
                params![username, fmt_dt(since), now, files as i64],
            )?;
            Ok(Some(tx.last_insert_rowid()))
        })
    }

    /// Open ones first, then the newest.
    pub fn list_many_files(&self, most: usize) -> StoreResult<Vec<ManyFiles>> {
        let conn = self.conn()?;
        let mut query = conn.prepare(
            "SELECT id, username, since, found_at, last_at, files, reviewed_by, reviewed_at, note FROM many_files
             ORDER BY reviewed_at IS NOT NULL, found_at DESC LIMIT ?1",
        )?;
        let rows = query.query_map([most as i64], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(5)?,
                found(r)?,
            ))
        })?;
        rows.map(|row| {
            let (id, username, files, [since, found_at, last_at, reviewed_by, reviewed_at, note]) =
                row?;
            let time = |at: Option<String>| parse_dt(&at.unwrap_or_default());
            Ok(ManyFiles {
                id,
                username,
                since: time(since)?,
                found_at: time(found_at)?,
                last_at: time(last_at)?,
                files: files.max(0) as u64,
                reviewed_by,
                reviewed_at: reviewed_at.map(|at| parse_dt(&at)).transpose()?,
                note,
            })
        })
        .collect()
    }

    /// Close one, if it is still open.
    pub fn review_many_files(&self, id: i64, by: &str, note: &str) -> StoreResult<bool> {
        let changed = self.conn()?.execute(
            "UPDATE many_files SET reviewed_by = ?2, reviewed_at = ?3, note = ?4
             WHERE id = ?1 AND reviewed_at IS NULL",
            params![id, by, fmt_dt(Utc::now()), note],
        )?;
        Ok(changed > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::{files_in, is_called_a_document};

    #[test]
    fn documents_are_known_by_their_endings() {
        for name in ["Plan.PPTX", "a.docm", "b.xlsx", "c.odt", "d.epub", "e.vsdx"] {
            assert!(is_called_a_document(name), "{name}");
        }
        for name in ["plans.zip", "docx", "a.7z", "a.doc.zip", "a.docker"] {
            assert!(!is_called_a_document(name), "{name}");
        }
    }

    #[test]
    fn a_document_is_one_file_and_a_folder_of_pictures_is_many() {
        let files = |fixed: &[&str], folder: &str| {
            let many = (0..200).map(|n| format!("{folder}/{n}.jpg"));
            let names: Vec<String> = fixed.iter().map(|it| it.to_string()).chain(many).collect();
            files_in(&names)
        };
        assert_eq!(
            files(&["[Content_Types].xml", "word/document.xml"], "word/media"),
            0
        );
        assert_eq!(
            files(&["mimetype", "content.xml", "styles.xml"], "Pictures"),
            0
        );
        for folder in ["Pictures", "pictures", "word", "images"] {
            assert_eq!(files(&[], folder), 200, "{folder}");
        }
        // One document among the pictures does not hide them.
        assert_eq!(
            files(&["[Content_Types].xml", "word/document.xml"], "Pictures"),
            200
        );
    }
}
