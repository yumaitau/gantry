//! Stations, at which people without an account check their drives, and the links that open them.

use chrono::{DateTime, Utc};
use gantry_models::{Station, STATION_PREFIX};
use rusqlite::{params, OptionalExtension};

use crate::datastore::{fmt_dt, hash_api_key, parse_dt, Datastore};
use crate::error::StoreResult;

pub(crate) const TABLES: &str = "
CREATE TABLE IF NOT EXISTS stations (
    id TEXT PRIMARY KEY,
    data TEXT NOT NULL,
    code_hash TEXT,
    code_expires_at TEXT,
    visit TEXT,
    is_removed INTEGER NOT NULL DEFAULT 0
);
";

/// Whether a computer is signed in as the station, and when somebody last used it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StationUse {
    pub is_open: bool,
    pub last_used_at: Option<DateTime<Utc>>,
    /// Until when a link that nobody opened yet works.
    pub link_expires_at: Option<DateTime<Utc>>,
}

impl Datastore {
    /// Add a station. Returns whether its ID was free.
    pub fn add_station(&self, station: &Station) -> StoreResult<bool> {
        let added = self.conn()?.execute(
            "INSERT INTO stations (id, data) VALUES (?1, ?2) ON CONFLICT(id) DO NOTHING",
            params![station.id, serde_json::to_string(station)?],
        )?;
        Ok(added > 0)
    }

    /// Change what a station does. Returns whether there is one.
    pub fn change_station(&self, station: &Station) -> StoreResult<bool> {
        let changed = self.conn()?.execute(
            "UPDATE stations SET data = ?2 WHERE id = ?1 AND is_removed = 0",
            params![station.id, serde_json::to_string(station)?],
        )?;
        Ok(changed > 0)
    }

    pub fn get_station(&self, id: &str) -> StoreResult<Option<Station>> {
        let conn = self.conn()?;
        let sql = "SELECT data FROM stations WHERE id = ?1 AND is_removed = 0";
        let data: Option<String> = conn.query_row(sql, [id], |row| row.get(0)).optional()?;
        Ok(data.map(|data| serde_json::from_str(&data)).transpose()?)
    }

    pub fn stations(&self) -> StoreResult<Vec<(Station, StationUse)>> {
        let conn = self.conn()?;
        let mut statement = conn.prepare(
            "SELECT s.data, s.code_expires_at, MAX(COALESCE(o.last_active_at, o.created_at)), COUNT(o.token)
             FROM stations s
             LEFT JOIN sessions o ON o.username = ?1 || s.id AND o.expires_at > ?2
             WHERE s.is_removed = 0
             GROUP BY s.id ORDER BY s.id",
        )?;
        let now = Utc::now();
        let rows = statement.query_map(params![STATION_PREFIX, fmt_dt(now)], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?;
        let mut all = Vec::new();
        for row in rows {
            let (data, expires, last_used, open) = row?;
            let time = |at: Option<String>| at.and_then(|at| parse_dt(&at).ok());
            let used = StationUse {
                is_open: open > 0,
                last_used_at: time(last_used),
                link_expires_at: time(expires).filter(|at| *at > now),
            };
            all.push((serde_json::from_str(&data)?, used));
        }
        Ok(all)
    }

    /// Remove a station, and sign its computer out. Its ID stays taken: another station with it would
    /// be taken for this one in the records, and could go on with what it did.
    pub fn delete_station(&self, station: &Station) -> StoreResult<bool> {
        let deleted = self.conn()?.execute(
            "UPDATE stations SET is_removed = 1, code_hash = NULL, code_expires_at = NULL, visit = NULL
             WHERE id = ?1 AND is_removed = 0",
            [&station.id],
        )?;
        self.delete_user_sessions(&station.username())?;
        Ok(deleted > 0)
    }

    /// Let whoever has `code` open the station once, until `expires_at`. An earlier code is void.
    pub fn put_station_code(
        &self,
        id: &str,
        code: &str,
        expires_at: DateTime<Utc>,
    ) -> StoreResult<bool> {
        let changed = self.conn()?.execute(
            "UPDATE stations SET code_hash = ?2, code_expires_at = ?3
             WHERE id = ?1 AND is_removed = 0",
            params![id, hash_api_key(code), fmt_dt(expires_at)],
        )?;
        Ok(changed > 0)
    }

    /// The station that `code` opens. The code is used up, also if two computers have it.
    pub fn use_station_code(&self, code: &str) -> StoreResult<Option<Station>> {
        let conn = self.conn()?;
        let data: Option<String> = conn
            .query_row(
                "UPDATE stations SET code_hash = NULL, code_expires_at = NULL
                 WHERE code_hash = ?1 AND code_expires_at > ?2 AND is_removed = 0 RETURNING data",
                params![hash_api_key(code), fmt_dt(Utc::now())],
                |row| row.get(0),
            )
            .optional()?;
        Ok(data.map(|data| serde_json::from_str(&data)).transpose()?)
    }

    /// Note whose drive is at a station now, or that nobody is there.
    pub fn set_station_visit(&self, id: &str, import: Option<&str>) -> StoreResult<()> {
        let sql = "UPDATE stations SET visit = ?2 WHERE id = ?1 AND is_removed = 0";
        self.conn()?.execute(sql, params![id, import])?;
        Ok(())
    }

    /// The import of whoever is at a station now.
    pub fn station_visit(&self, id: &str) -> StoreResult<Option<String>> {
        let conn = self.conn()?;
        let sql = "SELECT visit FROM stations WHERE id = ?1 AND is_removed = 0";
        let visit: Option<Option<String>> =
            conn.query_row(sql, [id], |row| row.get(0)).optional()?;
        Ok(visit.flatten())
    }
}
