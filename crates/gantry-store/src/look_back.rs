//! What went out through Gantry, so that people can be told if one of those files turns out to be
//! malicious later.
//!
//! Triggers in the database keep the record of transfers, and note what has become known as malicious.
//! No code that releases a transfer or fills the badlist has to think of it.

use chrono::{DateTime, Utc};
use gantry_models::{ContainedFile, LookBackFinding, LookBackReason, Passage, Received};
use rusqlite::{params, Connection, OptionalExtension, Row};

use crate::datastore::{fmt_dt, parse_dt, Datastore};
use crate::error::StoreResult;

/// A result with at least this score says that a file is malicious.
pub const MALICIOUS: i32 = 500;
/// Files in one archive or mail that are remembered.
pub(crate) const MOST_CONTENTS: usize = 2000;

const TABLES: &str = "
CREATE TABLE IF NOT EXISTS passages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    transfer_id TEXT UNIQUE,
    at TEXT NOT NULL,
    channel TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    clean_sha256 TEXT,
    name TEXT NOT NULL,
    sender TEXT NOT NULL,
    receiver TEXT NOT NULL,
    classification TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_passages_sha256 ON passages(sha256);
CREATE INDEX IF NOT EXISTS idx_passages_clean_sha256 ON passages(clean_sha256);
CREATE INDEX IF NOT EXISTS idx_passages_at ON passages(at);

-- The hashes of a file and of everything in it. An advisory names the program, and not the archive
-- that it came in.
CREATE TABLE IF NOT EXISTS file_contents (
    outer_sha256 TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    sha1 TEXT NOT NULL,
    md5 TEXT NOT NULL,
    name TEXT NOT NULL,
    noted_at TEXT NOT NULL,
    PRIMARY KEY (outer_sha256, sha256)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_file_contents_sha256 ON file_contents(sha256);
CREATE INDEX IF NOT EXISTS idx_file_contents_sha1 ON file_contents(sha1);
CREATE INDEX IF NOT EXISTS idx_file_contents_md5 ON file_contents(md5);
CREATE INDEX IF NOT EXISTS idx_file_contents_noted_at ON file_contents(noted_at);

-- What has become known as malicious, and was not looked for yet. Points that an engine gives because it could
-- not scan do not count.
CREATE TABLE IF NOT EXISTS look_back_queue (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    ref TEXT NOT NULL
);

-- When each of them became known, the last time that it did. An entry of the badlist can be turned off and
-- on again. Results are deleted after a time, so the file is noted here too.
CREATE TABLE IF NOT EXISTS became_malicious (
    kind TEXT NOT NULL,
    ref TEXT NOT NULL,
    at TEXT NOT NULL,
    sha256 TEXT,
    score INTEGER,
    PRIMARY KEY (kind, ref)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_became_malicious_at ON became_malicious(at);
CREATE INDEX IF NOT EXISTS idx_became_malicious_sha256 ON became_malicious(sha256);
CREATE TRIGGER IF NOT EXISTS note_what_became_malicious AFTER INSERT ON look_back_queue BEGIN
    INSERT INTO became_malicious (kind, ref, at, sha256, score)
    VALUES (NEW.kind, NEW.ref, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
        CASE NEW.kind WHEN 'result' THEN (SELECT lower(sha256) FROM results WHERE key = NEW.ref) END,
        CASE NEW.kind WHEN 'result' THEN (SELECT score FROM results WHERE key = NEW.ref) END)
    ON CONFLICT DO UPDATE SET at = excluded.at, sha256 = excluded.sha256, score = excluded.score;
END;
-- A feed that lists something again after the entry had ended.
CREATE TRIGGER IF NOT EXISTS bad_file_extended AFTER UPDATE OF expiry_ts ON badlist
WHEN NEW.enabled = 1 AND COALESCE(NEW.hash_sha256, NEW.hash_sha1, NEW.hash_md5) IS NOT NULL
    AND OLD.expiry_ts <= strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
    AND (NEW.expiry_ts IS NULL OR NEW.expiry_ts > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')) BEGIN
    INSERT INTO look_back_queue (kind, ref) VALUES ('badlist', NEW.id);
END;

CREATE TABLE IF NOT EXISTS look_back_findings (
    id TEXT PRIMARY KEY,
    outer_sha256 TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    is_open INTEGER NOT NULL,
    classification TEXT NOT NULL,
    found_at TEXT NOT NULL,
    data TEXT NOT NULL,
    UNIQUE (outer_sha256, sha256)
);
CREATE INDEX IF NOT EXISTS idx_look_back_open ON look_back_findings(is_open, found_at);
CREATE INDEX IF NOT EXISTS idx_storage_objects_sha256
    ON storage_objects(json_extract(data, '$.sha256'));

-- One can be released again after a restore. OR IGNORE does not count if the statement outside has a rule of its own.
DROP TRIGGER IF EXISTS released_transfer_added;
CREATE TRIGGER released_transfer_added AFTER INSERT ON transfer_quarantine
WHEN NEW.status = 'approved_released' BEGIN
    INSERT OR IGNORE INTO passages
        (transfer_id, at, channel, sha256, clean_sha256, name, sender, receiver, classification)
    SELECT transfer_id, at, channel, sha256, clean_sha256, name, sender, receiver, classification
    FROM released_transfers WHERE transfer_id = NEW.id
        AND NOT EXISTS (SELECT 1 FROM passages WHERE transfer_id = NEW.id);
END;
DROP TRIGGER IF EXISTS released_transfer_changed;
CREATE TRIGGER released_transfer_changed AFTER UPDATE OF status ON transfer_quarantine
WHEN NEW.status = 'approved_released' AND OLD.status <> NEW.status BEGIN
    INSERT OR IGNORE INTO passages
        (transfer_id, at, channel, sha256, clean_sha256, name, sender, receiver, classification)
    SELECT transfer_id, at, channel, sha256, clean_sha256, name, sender, receiver, classification
    FROM released_transfers WHERE transfer_id = NEW.id
        AND NOT EXISTS (SELECT 1 FROM passages WHERE transfer_id = NEW.id);
END;

CREATE TRIGGER IF NOT EXISTS bad_file_added AFTER INSERT ON badlist
WHEN NEW.enabled = 1 AND COALESCE(NEW.hash_sha256, NEW.hash_sha1, NEW.hash_md5) IS NOT NULL BEGIN
    INSERT INTO look_back_queue (kind, ref) VALUES ('badlist', NEW.id);
END;
CREATE TRIGGER IF NOT EXISTS bad_file_changed AFTER UPDATE ON badlist
WHEN NEW.enabled = 1 AND COALESCE(NEW.hash_sha256, NEW.hash_sha1, NEW.hash_md5) IS NOT NULL
    AND (OLD.enabled <> 1 OR OLD.hash_sha256 IS NOT NEW.hash_sha256
        OR OLD.hash_sha1 IS NOT NEW.hash_sha1 OR OLD.hash_md5 IS NOT NEW.hash_md5) BEGIN
    INSERT INTO look_back_queue (kind, ref) VALUES ('badlist', NEW.id);
END;
DROP TRIGGER IF EXISTS bad_result_added;
CREATE TRIGGER bad_result_added AFTER INSERT ON results
WHEN NEW.score >= 500 AND (NEW.score - COALESCE((
        SELECT SUM(CASE WHEN j.key = 'heuristic' AND j.type = 'object'
                AND json_extract(j.value, '$.heur_id') IN ('CLAMAV-2', 'ICAPAV-3', 'MDCORE-3', 'MDE-2')
            THEN json_extract(j.value, '$.score') END)
        FROM json_tree(CASE WHEN json_valid(NEW.data) THEN NEW.data ELSE '{}' END) j), 0)) >= 500 BEGIN
    INSERT INTO look_back_queue (kind, ref) VALUES ('result', NEW.key);
END;
DROP TRIGGER IF EXISTS bad_result_changed;
CREATE TRIGGER bad_result_changed AFTER UPDATE OF score ON results
WHEN NEW.score >= 500 AND (NEW.score - COALESCE((
        SELECT SUM(CASE WHEN j.key = 'heuristic' AND j.type = 'object'
                AND json_extract(j.value, '$.heur_id') IN ('CLAMAV-2', 'ICAPAV-3', 'MDCORE-3', 'MDE-2')
            THEN json_extract(j.value, '$.score') END)
        FROM json_tree(CASE WHEN json_valid(NEW.data) THEN NEW.data ELSE '{}' END) j), 0)) >= 500
    AND NOT EXISTS (SELECT 1 FROM became_malicious WHERE kind = 'result' AND ref = NEW.key) BEGIN
    INSERT INTO look_back_queue (kind, ref) VALUES ('result', NEW.key);
END;
CREATE TRIGGER IF NOT EXISTS bad_result_withdrawn AFTER UPDATE OF score ON results
WHEN NEW.score < 500 BEGIN
    DELETE FROM became_malicious WHERE kind = 'result' AND ref = NEW.key;
END;
";

/// Transfers as passages. A clean copy counts as one if it differs from the file.
const RELEASED: &str = "
CREATE VIEW IF NOT EXISTS released_transfers AS
SELECT id AS transfer_id, updated_at AS at, 'transfer' AS channel,
    lower(json_extract(data, '$.sha256')) AS sha256,
    NULLIF(lower(json_extract(data, '$.clean_sha256')), lower(json_extract(data, '$.sha256')))
        AS clean_sha256,
    json_extract(data, '$.filename') AS name,
    json_extract(data, '$.submitter') AS sender,
    COALESCE(json_extract(data, '$.target_domain'), '') AS receiver,
    classification
FROM transfer_quarantine WHERE status = 'approved_released' AND json_valid(data);
";

/// Create the tables. The first time, transfers that were released before are taken in, and looked
/// at with all that is on the badlist.
pub(crate) fn prepare(conn: &mut Connection) -> StoreResult<()> {
    let is_new = !conn.table_exists(None, "passages")?;
    let has_times = conn.table_exists(None, "became_malicious")?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    tx.execute_batch(RELEASED)?;
    tx.execute_batch(TABLES)?;
    tx.execute_batch(crate::many_files::TABLES)?;
    if is_new {
        tx.execute_batch(
            "INSERT OR IGNORE INTO passages
                (transfer_id, at, channel, sha256, clean_sha256, name, sender, receiver, classification)
             SELECT transfer_id, at, channel, sha256, clean_sha256, name, sender, receiver, classification
             FROM released_transfers;
             INSERT INTO look_back_queue (kind, ref)
             SELECT 'badlist', id FROM badlist WHERE enabled = 1
                AND COALESCE(hash_sha256, hash_sha1, hash_md5) IS NOT NULL;",
        )?;
    }
    if !has_times {
        // Last, because what is new in the queue counts as new here too.
        tx.execute_batch(
            "INSERT INTO became_malicious (kind, ref, at)
             SELECT 'badlist', id, COALESCE(json_extract(data, '$.added'), updated) FROM badlist
             WHERE enabled = 1 AND json_valid(data)
             ON CONFLICT DO UPDATE SET at = excluded.at;
             INSERT INTO became_malicious (kind, ref, at, sha256, score)
             SELECT 'result', r.key, r.created, lower(r.sha256), r.score FROM results r
             WHERE r.score >= 500 AND (r.score - COALESCE((
        SELECT SUM(CASE WHEN j.key = 'heuristic' AND j.type = 'object'
                AND json_extract(j.value, '$.heur_id') IN ('CLAMAV-2', 'ICAPAV-3', 'MDCORE-3', 'MDE-2')
            THEN json_extract(j.value, '$.score') END)
        FROM json_tree(CASE WHEN json_valid(r.data) THEN r.data ELSE '{}' END) j), 0)) >= 500
             ON CONFLICT DO UPDATE SET at = excluded.at;",
        )?;
    }
    tx.commit()?;
    Ok(())
}

fn passage(row: &Row) -> rusqlite::Result<Passage> {
    Ok(Passage {
        at: parse_dt(&row.get::<_, String>("at")?).unwrap_or_default(),
        channel: row.get("channel")?,
        sha256: row.get("sha256")?,
        clean_sha256: row.get("clean_sha256")?,
        name: row.get("name")?,
        sender: row.get("sender")?,
        receiver: row.get("receiver")?,
        classification: row.get("classification")?,
        transfer_id: row.get("transfer_id")?,
    })
}

/// Why a file is known as malicious, and since when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownAsMalicious {
    /// Which of the files that somebody asked about.
    pub outer_sha256: String,
    /// It, or the file in it that is malicious.
    pub sha256: String,
    pub reason: LookBackReason,
    /// Of the result.
    pub score: Option<i64>,
    pub at: DateTime<Utc>,
}

/// A file that went out and is known as malicious now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LookBackMatch {
    /// The file that went out.
    pub outer_sha256: String,
    /// It, or the file in it that is malicious.
    pub sha256: String,
    pub name: String,
    pub reason: LookBackReason,
}

impl Datastore {
    /// Remember that a file went out.
    pub fn add_passage(&self, passage: &Passage) -> StoreResult<()> {
        let conn = self.conn()?;
        conn.execute(
            "INSERT OR IGNORE INTO passages
                (transfer_id, at, channel, sha256, clean_sha256, name, sender, receiver, classification)
             VALUES (?1, ?2, ?3, lower(?4), lower(?5), ?6, ?7, ?8, ?9)",
            params![
                passage.transfer_id,
                fmt_dt(passage.at),
                passage.channel,
                passage.sha256,
                passage.clean_sha256,
                passage.name,
                passage.sender,
                passage.receiver,
                passage.classification,
            ],
        )?;
        Ok(())
    }

    /// Remember the hashes of a file and of all that is in it.
    pub fn note_contents(&self, outer: &str, contents: &[ContainedFile]) -> StoreResult<()> {
        let mut conn = self.conn()?;
        let tx = conn.transaction()?;
        {
            let mut insert = tx.prepare(
                "INSERT INTO file_contents (outer_sha256, sha256, sha1, md5, name, noted_at)
                 VALUES (lower(?1), lower(?2), lower(?3), lower(?4), ?5, ?6)
                 ON CONFLICT DO UPDATE SET noted_at = excluded.noted_at",
            )?;
            let now = fmt_dt(Utc::now());
            for file in contents.iter().take(MOST_CONTENTS) {
                let of = (&file.sha256, &file.sha1, &file.md5, &file.name);
                insert.execute(params![outer, of.0, of.1, of.2, of.3, now])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Take up to `most` things that have become known as malicious, and find the files that went out
    /// with them. The flag says whether there is more to take.
    pub fn look_back(&self, most: usize) -> StoreResult<(Vec<LookBackMatch>, bool)> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let last: Option<i64> = tx.query_row(
            "SELECT MAX(id) FROM (SELECT id FROM look_back_queue ORDER BY id LIMIT ?1)",
            [most as i64],
            |r| r.get(0),
        )?;
        let Some(last) = last else {
            return Ok((Vec::new(), false));
        };
        let mut matches = Vec::new();
        {
            let mut query = tx.prepare(
                "WITH bad AS (
                    SELECT 'badlist' AS kind, b.id AS ref, b.hash_sha256 AS sha256,
                        b.hash_sha1 AS sha1, b.hash_md5 AS md5
                    FROM look_back_queue q JOIN badlist b ON b.id = q.ref
                    WHERE q.kind = 'badlist' AND q.id <= ?1 AND b.enabled = 1
                        AND (b.expiry_ts IS NULL OR b.expiry_ts > ?3)
                    UNION
                    SELECT 'result', r.key, lower(r.sha256), NULL, NULL
                    FROM look_back_queue q JOIN results r ON r.key = q.ref
                    WHERE q.kind = 'result' AND q.id <= ?1 AND r.score >= ?2
                 ),
                 found AS (
                    SELECT kind, ref, c.outer_sha256, c.sha256, c.name
                    FROM bad JOIN file_contents c ON c.sha256 = bad.sha256
                    UNION
                    SELECT kind, ref, c.outer_sha256, c.sha256, c.name
                    FROM bad JOIN file_contents c ON c.sha1 = bad.sha1
                    UNION
                    SELECT kind, ref, c.outer_sha256, c.sha256, c.name
                    FROM bad JOIN file_contents c ON c.md5 = bad.md5
                    UNION
                    SELECT kind, ref, p.sha256, p.sha256, p.name
                    FROM bad JOIN passages p ON p.sha256 = bad.sha256
                    UNION
                    SELECT kind, ref, p.sha256, p.clean_sha256, p.name
                    FROM bad JOIN passages p ON p.clean_sha256 = bad.sha256
                    UNION
                    SELECT kind, ref, p.sha256, c.sha256, c.name
                    FROM bad JOIN file_contents c
                        ON c.sha256 = bad.sha256 OR c.sha1 = bad.sha1 OR c.md5 = bad.md5
                    JOIN passages p ON p.clean_sha256 = c.outer_sha256
                 )
                 SELECT kind, ref, outer_sha256, sha256, MIN(name) FROM found
                 WHERE EXISTS (SELECT 1 FROM passages p WHERE p.sha256 = outer_sha256)
                    -- One that was dealt with is found again if the file went out after that.
                    AND NOT EXISTS (SELECT 1 FROM look_back_findings f
                        WHERE f.outer_sha256 = found.outer_sha256 AND f.sha256 = found.sha256
                            AND (f.is_open = 1 OR NOT EXISTS (SELECT 1 FROM passages p
                                WHERE p.sha256 = f.outer_sha256
                                    AND p.at > json_extract(f.data, '$.reviews[#-1].at'))))
                 GROUP BY outer_sha256, sha256",
            )?;
            let now = fmt_dt(Utc::now());
            let rows = query.query_map(params![last, MALICIOUS, now], |r| {
                let (kind, reference): (String, String) = (r.get(0)?, r.get(1)?);
                Ok(LookBackMatch {
                    outer_sha256: r.get(2)?,
                    sha256: r.get(3)?,
                    name: r.get(4)?,
                    reason: LookBackReason { kind, reference },
                })
            })?;
            for row in rows {
                matches.push(row?);
            }
        }
        // Files in storage are scanned again, which also puts them away if that is wanted.
        tx.execute(
            "UPDATE storage_objects SET data = json_set(data, '$.version', '')
             WHERE is_there = 1 AND word <> 'malicious' AND json_extract(data, '$.sha256') IN (
                SELECT b.hash_sha256 FROM look_back_queue q JOIN badlist b ON b.id = q.ref
                WHERE q.kind = 'badlist' AND q.id <= ?1 AND b.enabled = 1
                    AND b.hash_sha256 IS NOT NULL)",
            [last],
        )?;
        tx.execute("DELETE FROM look_back_queue WHERE id <= ?1", [last])?;
        let more = tx.query_row("SELECT EXISTS (SELECT 1 FROM look_back_queue)", [], |r| {
            r.get(0)
        })?;
        tx.commit()?;
        Ok((matches, more))
    }

    /// How often a file went out, and the latest times that it did.
    pub fn passages_of(&self, outer: &str, most: usize) -> StoreResult<(Vec<Passage>, u64)> {
        let conn = self.conn()?;
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM passages WHERE sha256 = lower(?1)",
            [outer],
            |r| r.get(0),
        )?;
        let mut query = conn
            .prepare("SELECT * FROM passages WHERE sha256 = lower(?1) ORDER BY at DESC LIMIT ?2")?;
        let rows = query.query_map(params![outer, most as i64], passage)?;
        Ok((rows.collect::<Result<_, _>>()?, count as u64))
    }

    /// Why one of these files, or something that is known to be in them, is known as malicious, and since when: by
    /// the badlist, or by a scan. That is what look back reports too. What a scan found does not count if the file
    /// is on the safelist.
    pub fn known_as_malicious(&self, files: &[&str]) -> StoreResult<Vec<KnownAsMalicious>> {
        let conn = self.conn()?;
        let mut query = conn.prepare_cached(
            "WITH mine AS (
                SELECT lower(?1) AS sha256, NULL AS sha1, NULL AS md5
                UNION SELECT sha256, NULLIF(sha1, ''), NULLIF(md5, '') FROM files
                    WHERE sha256 = lower(?1)
                UNION SELECT sha256, NULLIF(sha1, ''), NULLIF(md5, '') FROM file_contents
                    WHERE outer_sha256 = lower(?1)
             ),
             listed AS (
                SELECT mine.sha256, b.id, b.enabled, b.expiry_ts
                    FROM mine JOIN badlist b ON b.hash_sha256 = mine.sha256
                UNION SELECT mine.sha256, b.id, b.enabled, b.expiry_ts
                    FROM mine JOIN badlist b ON b.hash_sha1 = mine.sha1
                UNION SELECT mine.sha256, b.id, b.enabled, b.expiry_ts
                    FROM mine JOIN badlist b ON b.hash_md5 = mine.md5
             )
             SELECT m.kind, m.ref, m.at, listed.sha256, NULL FROM listed
                JOIN became_malicious m ON m.kind = 'badlist' AND m.ref = listed.id
                WHERE listed.enabled = 1 AND (listed.expiry_ts IS NULL OR listed.expiry_ts > ?2)
             UNION SELECT m.kind, m.ref, m.at, mine.sha256, m.score FROM mine
                JOIN became_malicious m ON m.sha256 = mine.sha256
                WHERE NOT EXISTS (SELECT 1 FROM safelist s WHERE s.hash_sha256 = mine.sha256
                    AND s.enabled = 1 AND (s.expiry_ts IS NULL OR s.expiry_ts > ?2))",
        )?;
        let mut known = Vec::new();
        for file in files {
            let rows = query.query_map(params![file, fmt_dt(Utc::now())], |r| {
                let (kind, reference): (String, String) = (r.get(0)?, r.get(1)?);
                let at: String = r.get(2)?;
                Ok(KnownAsMalicious {
                    outer_sha256: file.to_ascii_lowercase(),
                    sha256: r.get(3)?,
                    reason: LookBackReason { kind, reference },
                    score: r.get(4)?,
                    // One without a readable time counts as new.
                    at: parse_dt(&at).unwrap_or(DateTime::<Utc>::MAX_UTC),
                })
            })?;
            for row in rows {
                known.push(row?);
            }
        }
        Ok(known)
    }

    /// The first of these files that an entry of the badlist names which was made after `since`. The files need
    /// not be stored.
    pub fn badlisted_since(
        &self,
        files: &[ContainedFile],
        since: DateTime<Utc>,
    ) -> StoreResult<Option<String>> {
        let conn = self.conn()?;
        let mut query = conn.prepare_cached(
            "SELECT b.hash_sha256, b.hash_sha1, b.hash_md5 FROM became_malicious m
             INDEXED BY idx_became_malicious_at
             JOIN badlist b ON b.id = m.ref WHERE m.kind = 'badlist' AND m.at >= ?1
             AND b.enabled = 1 AND (b.expiry_ts IS NULL OR b.expiry_ts > ?2)",
        )?;
        // The database notes the time in milliseconds.
        let since = since.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string();
        let rows = query.query_map(params![since, fmt_dt(Utc::now())], |r| {
            Ok([r.get(0)?, r.get(1)?, r.get(2)?])
        })?;
        for row in rows {
            let [sha256, sha1, md5]: [Option<String>; 3] = row?;
            let same = |listed: &Option<String>, hash: &str| {
                let listed = listed.as_deref();
                listed.is_some_and(|it| !it.is_empty() && it.eq_ignore_ascii_case(hash))
            };
            let named = files.iter().find(|file| {
                same(&sha256, &file.sha256) || same(&sha1, &file.sha1) || same(&md5, &file.md5)
            });
            if let Some(file) = named {
                return Ok(Some(file.sha256.clone()));
            }
        }
        Ok(None)
    }

    /// What somebody got, if the malicious file is `sha256`.
    pub fn received(&self, passage: &Passage, sha256: &str) -> StoreResult<Received> {
        let Some(copy) = &passage.clean_sha256 else {
            return Ok(Received::AsItWas);
        };
        let conn = self.conn()?;
        let (known, has_it): (bool, bool) = conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM file_contents WHERE outer_sha256 = lower(?1)),
                EXISTS (SELECT 1 FROM file_contents
                    WHERE outer_sha256 = lower(?1) AND sha256 = lower(?2))",
            [copy.as_str(), sha256],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let is_the_copy = copy.eq_ignore_ascii_case(sha256);
        Ok(match (known, has_it || is_the_copy) {
            (_, true) => Received::StillInside,
            (true, false) => Received::Cleaned,
            (false, false) => Received::Unknown,
        })
    }

    /// The files that went out with this SHA-256, SHA-1, or MD5, or with a file in them that has it:
    /// the hash of each, and the hash and name of the file that was asked for.
    pub fn files_that_went_out_with(
        &self,
        hash: &str,
    ) -> StoreResult<Vec<(String, String, String)>> {
        let column = match hash.len() {
            64 => "sha256",
            40 => "sha1",
            32 => "md5",
            _ => return Ok(Vec::new()),
        };
        let conn = self.conn()?;
        let mut query = conn.prepare(&format!(
            "SELECT outer_sha256, MIN(sha256), MIN(name) FROM (
                SELECT outer_sha256, sha256, name FROM file_contents WHERE {column} = lower(?1)
                UNION ALL
                SELECT p.sha256, c.sha256, c.name FROM file_contents c
                    JOIN passages p ON p.clean_sha256 = c.outer_sha256
                    WHERE c.{column} = lower(?1)
                UNION ALL
                SELECT sha256, lower(?1), name FROM passages
                    WHERE sha256 = lower(?1) OR clean_sha256 = lower(?1)
             ) WHERE outer_sha256 IN (SELECT sha256 FROM passages)
             GROUP BY outer_sha256 LIMIT 200"
        ))?;
        let rows = query.query_map([hash], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// `false` if this was found before.
    pub fn add_look_back_finding(&self, finding: &LookBackFinding) -> StoreResult<bool> {
        let conn = self.conn()?;
        let added = conn.execute(
            "INSERT OR IGNORE INTO look_back_findings
                (id, outer_sha256, sha256, is_open, classification, found_at, data)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                finding.id,
                finding.outer_sha256,
                finding.sha256,
                !finding.is_closed,
                finding.classification,
                fmt_dt(finding.found_at),
                serde_json::to_string(finding)?,
            ],
        )?;
        Ok(added == 1)
    }

    /// The ID of the finding about `sha256` in `outer_sha256`, if somebody has dealt with it.
    pub fn closed_look_back_finding(
        &self,
        outer_sha256: &str,
        sha256: &str,
    ) -> StoreResult<Option<String>> {
        let conn = self.conn()?;
        let id = conn.query_row(
            "SELECT id FROM look_back_findings
             WHERE outer_sha256 = ?1 AND sha256 = ?2 AND is_open = 0",
            [outer_sha256, sha256],
            |r| r.get(0),
        );
        Ok(id.optional()?)
    }

    /// Change a finding without undoing what somebody else changes at the same time. `None` if it is not there.
    pub fn change_look_back_finding(
        &self,
        id: &str,
        change: impl FnOnce(&mut LookBackFinding),
    ) -> StoreResult<Option<LookBackFinding>> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let sql = "SELECT data FROM look_back_findings WHERE id = ?1";
        let data: Option<String> = tx.query_row(sql, [id], |r| r.get(0)).optional()?;
        let Some(data) = data else {
            return Ok(None);
        };
        let mut finding: LookBackFinding = serde_json::from_str(&data)?;
        change(&mut finding);
        tx.execute(
            "UPDATE look_back_findings SET is_open = ?2, classification = ?3, data = ?4 WHERE id = ?1",
            params![
                id,
                !finding.is_closed,
                finding.classification,
                serde_json::to_string(&finding)?
            ],
        )?;
        tx.commit()?;
        Ok(Some(finding))
    }

    pub fn get_look_back_finding(&self, id: &str) -> StoreResult<Option<LookBackFinding>> {
        let conn = self.conn()?;
        let sql = "SELECT data FROM look_back_findings WHERE id = ?1";
        let data: Option<String> = conn.query_row(sql, [id], |r| r.get(0)).optional()?;
        data.map(|data| Ok(serde_json::from_str(&data)?))
            .transpose()
    }

    /// What was found, open ones first, latest first.
    pub fn list_look_back_findings(&self, most: usize) -> StoreResult<Vec<LookBackFinding>> {
        let conn = self.conn()?;
        let mut query = conn.prepare(
            "SELECT data FROM look_back_findings ORDER BY is_open DESC, found_at DESC LIMIT ?1",
        )?;
        let rows = query.query_map([most as i64], |r| r.get::<_, String>(0))?;
        let mut findings = Vec::new();
        for row in rows {
            findings.push(serde_json::from_str(&row?)?);
        }
        Ok(findings)
    }

    /// How many findings are open, for each marking.
    pub fn open_look_back_findings(&self) -> StoreResult<Vec<(String, u64)>> {
        let conn = self.conn()?;
        let mut query = conn.prepare(
            "SELECT classification, COUNT(*) FROM look_back_findings WHERE is_open = 1 GROUP BY 1",
        )?;
        let rows = query.query_map([], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// How many times files went out, and since when that is on record.
    pub fn passages_on_record(&self) -> StoreResult<(u64, Option<DateTime<Utc>>)> {
        let conn = self.conn()?;
        let sql = "SELECT COUNT(*), MIN(at) FROM passages";
        let (count, since): (i64, Option<String>) =
            conn.query_row(sql, [], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok((count as u64, since.and_then(|s| parse_dt(&s).ok())))
    }

    /// Forget what went out before `before`. What was found stays.
    pub fn forget_passages(&self, before: DateTime<Utc>) -> StoreResult<u64> {
        let conn = self.conn()?;
        let before = fmt_dt(before);
        let forgotten = conn.execute("DELETE FROM passages WHERE at < ?1", [&before])?;
        conn.execute(
            // What can still be handed over, or approved, has to be known by what is in it.
            "DELETE FROM file_contents WHERE noted_at < ?1
             AND outer_sha256 NOT IN (SELECT sha256 FROM released_transfers WHERE sha256 IS NOT NULL)
             AND outer_sha256 NOT IN
                (SELECT clean_sha256 FROM released_transfers WHERE clean_sha256 IS NOT NULL)
             AND outer_sha256 NOT IN
                (SELECT f FROM (SELECT lower(json_extract(data, '$.sha256')) AS f
                    FROM transfer_quarantine WHERE status = 'pending_review'
                    UNION SELECT lower(json_extract(data, '$.clean_sha256'))
                    FROM transfer_quarantine WHERE status = 'pending_review')
                 WHERE f IS NOT NULL)
             AND outer_sha256 NOT IN
                (SELECT f FROM (SELECT lower(json_extract(data, '$.file_sha256')) AS f
                    FROM external_shares WHERE revoked = 0
                    UNION SELECT lower(json_extract(data, '$.original_sha256'))
                    FROM external_shares WHERE revoked = 0) WHERE f IS NOT NULL)
             AND outer_sha256 NOT IN (SELECT sha256 FROM passages)
             AND outer_sha256 NOT IN
                (SELECT clean_sha256 FROM passages WHERE clean_sha256 IS NOT NULL)",
            [&before],
        )?;
        Ok(forgotten as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gantry_models::BadlistEntry;
    use serde_json::json;

    fn hash(c: char, len: usize) -> String {
        c.to_string().repeat(len)
    }

    fn contained(c: char, name: &str) -> ContainedFile {
        ContainedFile {
            sha256: hash(c, 64),
            sha1: hash(c, 40),
            md5: hash(c, 32),
            name: name.to_string(),
        }
    }

    fn mail(c: char, clean: Option<char>) -> Passage {
        Passage {
            at: Utc::now(),
            channel: "mail".to_string(),
            sha256: hash(c, 64),
            clean_sha256: clean.map(|c| hash(c, 64)),
            name: format!("{c}.zip"),
            sender: "a@example.org".to_string(),
            receiver: "b@example.org".to_string(),
            classification: "TLP:CLEAR".to_string(),
            transfer_id: None,
        }
    }

    fn put_bad(db: &Datastore, hashes: serde_json::Value, enabled: bool) {
        let entry: BadlistEntry = serde_json::from_value(json!({
            "id": hashes.to_string(), "type": "file", "hashes": hashes, "enabled": enabled,
            "classification": "TLP:CLEAR", "added": Utc::now(), "updated": Utc::now(),
            "sources": [],
        }))
        .unwrap();
        db.put_badlist(&entry).unwrap();
    }

    fn found(db: &Datastore) -> Vec<(char, char)> {
        let (matches, more) = db.look_back(1000).unwrap();
        assert!(!more);
        let first = |hash: &str| hash.chars().next().unwrap();
        let of = |m: &LookBackMatch| (first(&m.outer_sha256), first(&m.sha256));
        let mut found: Vec<_> = matches.iter().map(of).collect();
        found.sort_unstable();
        found
    }

    #[test]
    fn a_file_is_found_by_any_hash_and_in_what_it_came_in() {
        let db = Datastore::in_memory().unwrap();
        let contents = [contained('a', "a.zip"), contained('b', "tools/b.exe")];
        db.note_contents(&hash('a', 64), &contents).unwrap();
        db.add_passage(&mail('a', None)).unwrap();
        db.add_passage(&mail('c', Some('d'))).unwrap();
        // This one was scanned, but did not go out.
        db.note_contents(&hash('e', 64), &[contained('f', "f.exe")])
            .unwrap();
        assert_eq!(found(&db), []);
        put_bad(&db, json!({ "md5": hash('b', 32) }), true);
        put_bad(&db, json!({ "sha1": hash('a', 40) }), true);
        put_bad(&db, json!({ "sha256": hash('d', 64) }), true);
        put_bad(&db, json!({ "sha256": hash('f', 64) }), true);
        put_bad(&db, json!({ "sha256": hash('c', 64) }), false);
        assert_eq!(found(&db), [('a', 'a'), ('a', 'b'), ('c', 'd')]);
        assert_eq!(found(&db), [], "each entry is looked at once");
        put_bad(&db, json!({ "sha256": hash('c', 64) }), true);
        assert_eq!(found(&db), [('c', 'c')]);

        let asked = db.files_that_went_out_with(&hash('b', 40)).unwrap();
        let name = "tools/b.exe".to_string();
        assert_eq!(asked, [(hash('a', 64), hash('b', 64), name)]);
        let asked = db.files_that_went_out_with(&hash('D', 64)).unwrap();
        assert_eq!(asked[0].0, hash('c', 64));
        assert!(db
            .files_that_went_out_with(&hash('f', 64))
            .unwrap()
            .is_empty());
        assert_eq!(db.passages_of(&hash('a', 64), 10).unwrap().1, 1);
    }

    #[test]
    fn a_copy_counts_as_clean_only_if_the_file_is_not_in_it() {
        let db = Datastore::in_memory().unwrap();
        let got = |copy: Option<char>, bad: char| db.received(&mail('a', copy), &hash(bad, 64));
        assert_eq!(got(None, 'b').unwrap(), Received::AsItWas);
        assert_eq!(got(Some('c'), 'b').unwrap(), Received::Unknown);
        assert_eq!(got(Some('c'), 'c').unwrap(), Received::StillInside);
        // An archive that was packed again, with one of its two files changed.
        let copy = [contained('c', "a.zip"), contained('b', "b.exe")];
        db.note_contents(&hash('c', 64), &copy).unwrap();
        assert_eq!(got(Some('c'), 'b').unwrap(), Received::StillInside);
        assert_eq!(got(Some('c'), 'd').unwrap(), Received::Cleaned);

        // Something that is only in the copy is found too.
        db.add_passage(&mail('a', Some('c'))).unwrap();
        put_bad(&db, json!({ "md5": hash('b', 32) }), true);
        assert_eq!(found(&db), [('a', 'b')]);
        assert_eq!(
            db.files_that_went_out_with(&hash('b', 40)).unwrap().len(),
            1
        );
    }

    #[test]
    fn a_large_feed_is_taken_in_parts() {
        let db = Datastore::in_memory().unwrap();
        db.add_passage(&mail('a', None)).unwrap();
        for c in ['1', '2', '3', 'a'] {
            put_bad(&db, json!({ "sha256": hash(c, 64) }), true);
        }
        let (matches, more) = db.look_back(3).unwrap();
        assert!(matches.is_empty() && more);
        let (matches, more) = db.look_back(3).unwrap();
        assert!(matches.len() == 1 && !more);
    }

    /// Turned off, turned on, ended, listed again, and in a database from before the times were noted.
    #[test]
    fn it_is_known_when_a_file_became_malicious() {
        let db = Datastore::in_memory().unwrap();
        db.note_contents(&hash('a', 64), &[contained('b', "b.exe")])
            .unwrap();
        let bad = |since| {
            let known = db.known_as_malicious(&[&hash('A', 64)]).unwrap();
            known.iter().any(|it| it.at > since)
        };
        let a_moment_ago = || Utc::now() - chrono::Duration::milliseconds(20);
        let wait = || std::thread::sleep(std::time::Duration::from_millis(40));
        let long_ago = Utc::now() - chrono::Duration::days(900);
        let listed = json!({ "sha1": hash('b', 40) });
        put_bad(&db, listed.clone(), true);
        assert!(bad(a_moment_ago()));
        wait();
        assert!(!bad(a_moment_ago()) && bad(long_ago));
        put_bad(&db, listed.clone(), true);
        assert!(!bad(a_moment_ago()), "nothing has changed");
        put_bad(&db, listed.clone(), false);
        assert!(!bad(long_ago));
        put_bad(&db, listed.clone(), true);
        assert!(bad(a_moment_ago()));

        let mut entry = db.get_badlist(&listed.to_string()).unwrap().unwrap();
        entry.expiry_ts = Some(a_moment_ago());
        db.put_badlist(&entry).unwrap();
        assert!(!bad(long_ago));
        wait();
        entry.expiry_ts = Some(Utc::now() + chrono::Duration::days(1));
        db.put_badlist(&entry).unwrap();
        assert!(bad(a_moment_ago()));

        let mut conn = db.conn().unwrap();
        // As in a database from before all of this, where the entry is a year old.
        conn.execute_batch(
            "UPDATE badlist SET data = json_set(data, '$.added', '2025-01-01T00:00:00Z');
             DROP TABLE became_malicious; DROP TABLE passages;",
        )
        .unwrap();
        prepare(&mut conn).unwrap();
        drop(conn);
        assert!(!bad(a_moment_ago()) && bad(DateTime::UNIX_EPOCH));
    }

    fn put_result(db: &Datastore, key: &str, heuristics: &[(&str, i32)]) {
        let section = |&(id, score): &(&str, i32)| {
            json!({
                "title_text": id, "classification": "TLP:CLEAR", "subsections": [],
                "heuristic": { "heur_id": id, "name": id, "score": score },
            })
        };
        let sections: Vec<_> = heuristics.iter().map(section).collect();
        let score: i32 = heuristics.iter().map(|it| it.1).sum();
        let result = json!({
            "key": key, "sha256": hash('a', 64), "service_name": "ClamAV", "service_version": "1",
            "classification": "TLP:CLEAR", "created": Utc::now(), "score": score,
            "sections": [{
                "title_text": "x", "classification": "TLP:CLEAR", "subsections": sections,
            }],
        });
        db.put_result(&serde_json::from_value(result).unwrap())
            .unwrap();
    }

    /// Engines give points if they cannot scan, and results are deleted after a time.
    #[test]
    fn a_scan_counts_if_it_found_something() {
        let db = Datastore::in_memory().unwrap();
        let known = || db.known_as_malicious(&[&hash('a', 64)]).unwrap().len();
        put_result(&db, "down", &[("CLAMAV-2", 1000), ("X-1", 100)]);
        assert_eq!(known(), 0);
        put_result(&db, "one of two", &[("ICAPAV-3", 1000), ("ICAPAV-1", 1000)]);
        assert_eq!(known(), 1);
        put_result(&db, "down", &[("CLAMAV-1", 1000)]);
        assert_eq!(known(), 2);
        put_result(&db, "down", &[]);
        assert_eq!(known(), 1, "the same scan does not find it any more");
        db.conn()
            .unwrap()
            .execute("DELETE FROM results", [])
            .unwrap();
        assert_eq!(known(), 1);
        let entry = json!({
            "id": "ok", "type": "file", "hashes": { "sha256": hash('a', 64) },
            "added": Utc::now(), "updated": Utc::now(),
        });
        db.put_safelist(&serde_json::from_value(entry).unwrap())
            .unwrap();
        assert_eq!(known(), 0);
        put_bad(&db, json!({ "sha256": hash('a', 64) }), true);
        assert_eq!(known(), 1, "the badlist counts all the same");
    }

    #[test]
    fn the_record_is_kept_for_a_time() {
        let db = Datastore::in_memory().unwrap();
        db.note_contents(&hash('a', 64), &[contained('a', "a.zip")])
            .unwrap();
        db.add_passage(&mail('a', None)).unwrap();
        let yesterday = Utc::now() - chrono::Duration::days(1);
        assert_eq!(db.forget_passages(yesterday).unwrap(), 0);
        assert_eq!(db.passages_on_record().unwrap().0, 1);
        assert_eq!(db.forget_passages(Utc::now()).unwrap(), 1);
        assert!(db
            .files_that_went_out_with(&hash('a', 32))
            .unwrap()
            .is_empty());
        assert_eq!(db.passages_on_record().unwrap(), (0, None));

        // What is in a released file has to be known for as long as somebody can get it.
        for (c, status) in [
            ('c', "approved_released"),
            ('d', "rejected"),
            ('e', "pending_review"),
        ] {
            let item = serde_json::from_value(json!({
                "id": c.to_string(), "filename": "c.zip", "sha256": hash(c, 64), "submitter": "bo",
                "status": status, "direction": "lateral", "policy_name": "external-exchange",
                "classification": "TLP:CLEAR", "target_classification": "TLP:CLEAR",
            }));
            db.put_quarantine_item(&item.unwrap()).unwrap();
            db.note_contents(&hash(c, 64), &[contained('b', "b.exe")])
                .unwrap();
        }
        db.forget_passages(Utc::now()).unwrap();
        put_bad(&db, json!({ "sha1": hash('b', 40) }), true);
        let is_bad = |c| !db.known_as_malicious(&[&hash(c, 64)]).unwrap().is_empty();
        assert!(is_bad('c') && !is_bad('d') && is_bad('e'));
    }
}
