//! The checks of the log of transfers, and who did them.

use chrono::{DateTime, Utc};
use gantry_models::LogCheck;
use rusqlite::{params, OptionalExtension, TransactionBehavior};

use crate::datastore::{fmt_dt, parse_dt, Datastore};
use crate::error::StoreResult;

pub(crate) const TABLES: &str = "
CREATE TABLE IF NOT EXISTS log_checks (
    id TEXT PRIMARY KEY,
    until TEXT NOT NULL,
    done_at TEXT,
    data TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_log_checks_open ON log_checks(done_at IS NULL) WHERE done_at IS NULL;
";

/// With these in the audit log, a transfer comes into the record under its own number.
pub const ARRIVALS: [&str; 2] = ["transfer.submit", "smtp.gateway.quarantine"];

impl Datastore {
    /// Start a check. Returns whether that was possible: there is only one at a time.
    pub fn add_log_check(&self, check: &LogCheck) -> StoreResult<bool> {
        let added = self.conn()?.execute(
            "INSERT INTO log_checks (id, until, data) VALUES (?1, ?2, ?3) ON CONFLICT DO NOTHING",
            params![check.id, fmt_dt(check.to), serde_json::to_string(check)?],
        )?;
        Ok(added > 0)
    }

    pub fn log_check(&self, id: &str) -> StoreResult<Option<LogCheck>> {
        let conn = self.conn()?;
        let sql = "SELECT data FROM log_checks WHERE id = ?1";
        let data: Option<String> = conn.query_row(sql, [id], |row| row.get(0)).optional()?;
        Ok(data.map(|data| serde_json::from_str(&data)).transpose()?)
    }

    /// All checks, the newest first.
    pub fn log_checks(&self) -> StoreResult<Vec<LogCheck>> {
        let conn = self.conn()?;
        let mut found = conn.prepare("SELECT data FROM log_checks ORDER BY until DESC")?;
        let rows = found.query_map([], |row| row.get::<_, String>(0))?;
        rows.map(|data| Ok(serde_json::from_str(&data?)?)).collect()
    }

    /// Change a check that goes on. `change` says no with an error, and nothing is changed then. Returns
    /// `None` if there is no such check, or if it is done.
    pub fn change_log_check<E>(
        &self,
        id: &str,
        change: impl FnOnce(&mut LogCheck) -> Result<(), E>,
    ) -> StoreResult<Option<Result<LogCheck, E>>> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let sql = "SELECT data FROM log_checks WHERE id = ?1 AND done_at IS NULL";
        let data: Option<String> = tx.query_row(sql, [id], |row| row.get(0)).optional()?;
        let Some(data) = data else {
            return Ok(None);
        };
        let mut check: LogCheck = serde_json::from_str(&data)?;
        if let Err(why) = change(&mut check) {
            return Ok(Some(Err(why)));
        }
        tx.execute(
            "UPDATE log_checks SET data = ?2, done_at = ?3 WHERE id = ?1",
            params![
                id,
                serde_json::to_string(&check)?,
                check.done_at.map(fmt_dt)
            ],
        )?;
        tx.commit()?;
        Ok(Some(Ok(check)))
    }

    /// When the first transfer came, for the first check. The audit log counts too: the record of that
    /// transfer can be gone.
    pub fn first_transfer_at(&self) -> StoreResult<Option<DateTime<Utc>>> {
        let sql = "SELECT MIN(at) FROM (
            SELECT MIN(created_at) AS at FROM transfer_quarantine
            UNION ALL SELECT MIN(ts) FROM audit_log WHERE action IN (?1, ?2))";
        let first: Option<String> = self.conn()?.query_row(sql, ARRIVALS, |row| row.get(0))?;
        first.map(|at| parse_dt(&at)).transpose()
    }

    /// How many transfers arrived after `from`, up to and with `to`, and are not in the record any more.
    pub fn transfers_without_record(
        &self,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> StoreResult<usize> {
        let sql = "SELECT COUNT(DISTINCT target) FROM audit_log
            WHERE action IN (?1, ?2) AND ts > ?3 AND ts <= ?4
            AND NOT EXISTS (SELECT 1 FROM transfer_quarantine WHERE id = target)";
        let [submit, mail] = ARRIVALS;
        let params = params![submit, mail, fmt_dt(from), fmt_dt(to)];
        let gone: u32 = self.conn()?.query_row(sql, params, |row| row.get(0))?;
        Ok(gone as usize)
    }
}
