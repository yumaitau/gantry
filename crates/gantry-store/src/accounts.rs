//! When accounts were used last, and when somebody turned them on again.

use chrono::{DateTime, Utc};
use gantry_models::User;
use rusqlite::{params, OptionalExtension};

use crate::datastore::{fmt_dt, parse_dt, Datastore};
use crate::error::StoreResult;

pub(crate) const TABLES: &str = "
CREATE TABLE IF NOT EXISTS accounts_enabled (
    username TEXT PRIMARY KEY,
    at TEXT NOT NULL
);
";

impl Datastore {
    /// Note that an administrator turned an account on again. It counts as used from then on.
    pub fn note_account_enabled(&self, username: &str) -> StoreResult<()> {
        self.conn()?.execute(
            "INSERT INTO accounts_enabled (username, at) VALUES (?1, ?2)
             ON CONFLICT(username) DO UPDATE SET at = excluded.at",
            params![username, fmt_dt(Utc::now())],
        )?;
        Ok(())
    }

    /// When somebody last signed in to an account or used one of its API keys, or otherwise when it was
    /// made or turned on again.
    pub fn account_last_used(&self, user: &User) -> StoreResult<DateTime<Utc>> {
        let sql = "SELECT at FROM accounts_enabled WHERE username = ?1";
        let enabled: Option<String> = self
            .conn()?
            .query_row(sql, [&user.username], |row| row.get(0))
            .optional()?;
        let enabled = enabled.map(|at| parse_dt(&at)).transpose()?;
        let keys = user.api_keys.values().filter_map(|key| key.last_used);
        let times = keys.chain(user.last_login).chain(enabled);
        Ok(times.fold(user.created, DateTime::max))
    }
}
