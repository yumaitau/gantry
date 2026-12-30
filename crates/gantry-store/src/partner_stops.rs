//! Partners to and from whom nothing goes for now.

use chrono::Utc;
use gantry_models::PartnerStop;
use rusqlite::{params, OptionalExtension, Row};

use crate::datastore::{fmt_dt, parse_dt, Datastore};
use crate::error::StoreResult;

pub(crate) const TABLES: &str = "
CREATE TABLE IF NOT EXISTS partner_stops (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    words TEXT NOT NULL,
    mail_domains TEXT NOT NULL,
    reason TEXT NOT NULL,
    stopped_by TEXT NOT NULL,
    stopped_at TEXT NOT NULL,
    ended_by TEXT,
    ended_at TEXT,
    end_note TEXT
);
CREATE INDEX IF NOT EXISTS idx_partner_stops_open ON partner_stops(id) WHERE ended_at IS NULL;
";

const COLUMNS: &str =
    "id, name, words, mail_domains, reason, stopped_by, stopped_at, ended_by, ended_at, end_note";

fn texts(row: &Row<'_>) -> rusqlite::Result<[Option<String>; 10]> {
    let mut all: [Option<String>; 10] = Default::default();
    for (at, text) in all.iter_mut().enumerate() {
        *text = row.get(at)?;
    }
    Ok(all)
}

fn stop(texts: [Option<String>; 10]) -> StoreResult<PartnerStop> {
    let [id, name, words, mail_domains, reason, stopped_by, stopped_at, ended_by, ended_at, end_note] =
        texts;
    Ok(PartnerStop {
        id: id.unwrap_or_default(),
        name: name.unwrap_or_default(),
        words: serde_json::from_str(&words.unwrap_or_default())?,
        mail_domains: serde_json::from_str(&mail_domains.unwrap_or_default())?,
        reason: reason.unwrap_or_default(),
        stopped_by: stopped_by.unwrap_or_default(),
        stopped_at: parse_dt(&stopped_at.unwrap_or_default())?,
        ended_by,
        ended_at: ended_at.map(|at| parse_dt(&at)).transpose()?,
        end_note,
    })
}

impl Datastore {
    pub fn add_partner_stop(&self, stop: &PartnerStop) -> StoreResult<()> {
        self.conn()?.execute(
            "INSERT INTO partner_stops (id, name, words, mail_domains, reason, stopped_by, stopped_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                stop.id,
                stop.name,
                serde_json::to_string(&stop.words)?,
                serde_json::to_string(&stop.mail_domains)?,
                stop.reason,
                stop.stopped_by,
                fmt_dt(stop.stopped_at)
            ],
        )?;
        Ok(())
    }

    /// The stops that count now.
    pub fn open_partner_stops(&self) -> StoreResult<Vec<PartnerStop>> {
        let conn = self.conn()?;
        let mut query = conn.prepare_cached(&format!(
            "SELECT {COLUMNS} FROM partner_stops WHERE ended_at IS NULL ORDER BY stopped_at DESC"
        ))?;
        let rows = query.query_map([], texts)?;
        rows.map(|row| stop(row?)).collect()
    }

    /// Those that count first, then the newest.
    pub fn list_partner_stops(&self, most: usize) -> StoreResult<Vec<PartnerStop>> {
        let conn = self.conn()?;
        let mut query = conn.prepare(&format!(
            "SELECT {COLUMNS} FROM partner_stops ORDER BY ended_at IS NOT NULL, stopped_at DESC LIMIT ?1"
        ))?;
        let rows = query.query_map([most as i64], texts)?;
        rows.map(|row| stop(row?)).collect()
    }

    pub fn get_partner_stop(&self, id: &str) -> StoreResult<Option<PartnerStop>> {
        let found = self
            .conn()?
            .query_row(
                &format!("SELECT {COLUMNS} FROM partner_stops WHERE id = ?1"),
                [id],
                texts,
            )
            .optional()?;
        found.map(stop).transpose()
    }

    /// Let the partner back in. `false` if somebody has done that already.
    pub fn end_partner_stop(&self, id: &str, by: &str, note: &str) -> StoreResult<bool> {
        let changed = self.conn()?.execute(
            "UPDATE partner_stops SET ended_by = ?2, ended_at = ?3, end_note = ?4
             WHERE id = ?1 AND ended_at IS NULL",
            params![id, by, fmt_dt(Utc::now()), note],
        )?;
        Ok(changed > 0)
    }
}
