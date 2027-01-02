//! When accounts were used last, when somebody turned them on again, and when somebody confirmed that they
//! still need their roles.

use chrono::{DateTime, Utc};
use gantry_models::User;
use rusqlite::{params, Connection, OptionalExtension};

use crate::datastore::{fmt_dt, parse_dt, Datastore};
use crate::error::StoreResult;

pub(crate) const TABLES: &str = "
CREATE TABLE IF NOT EXISTS accounts_enabled (
    username TEXT PRIMARY KEY,
    at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS roles_confirmed (
    username TEXT PRIMARY KEY,
    at TEXT NOT NULL,
    reminders INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS former_sign_ons (
    username TEXT PRIMARY KEY,
    at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS passwords_given (
    username TEXT PRIMARY KEY,
    by_whom TEXT NOT NULL,
    is_changed INTEGER NOT NULL DEFAULT 0
);
";

/// Note that somebody else chose the password of an account, or with `None`, that somebody who was signed in
/// to it changed it. In the transaction that stores the password, or a crash could leave the wrong name.
pub(crate) fn note_password_from(
    tx: &Connection,
    username: &str,
    by: Option<&str>,
) -> StoreResult<()> {
    match by {
        Some(by) => tx.execute(
            "INSERT OR REPLACE INTO passwords_given (username, by_whom) VALUES (?1, ?2)",
            [username, by],
        )?,
        None => tx.execute(
            "UPDATE passwords_given SET is_changed = 1 WHERE username = ?1",
            [username],
        )?,
    };
    Ok(())
}

impl Datastore {
    /// Who else knows the password of an account, because they chose it.
    pub fn password_given_by(&self, username: &str) -> StoreResult<Option<String>> {
        let sql = "SELECT by_whom FROM passwords_given WHERE username = ?1 AND is_changed = 0";
        let conn = self.conn()?;
        Ok(conn
            .query_row(sql, [username], |row| row.get(0))
            .optional()?)
    }

    /// Who last chose the password of an account for somebody else, also if it was changed since. They can
    /// have signed in first, and changed it themselves.
    pub fn password_last_given_by(&self, username: &str) -> StoreResult<Option<String>> {
        let sql = "SELECT by_whom FROM passwords_given WHERE username = ?1";
        let conn = self.conn()?;
        Ok(conn
            .query_row(sql, [username], |row| row.get(0))
            .optional()?)
    }

    /// Note that an account got its roles now, or that somebody confirmed that it still needs them.
    pub fn confirm_roles(&self, username: &str) -> StoreResult<()> {
        self.conn()?.execute(
            "INSERT INTO roles_confirmed (username, at) VALUES (?1, ?2)
             ON CONFLICT(username) DO UPDATE SET at = excluded.at, reminders = 0",
            params![username, fmt_dt(Utc::now())],
        )?;
        Ok(())
    }

    /// Note that the administrators were told for the `count`th time that these roles end. `false` if they
    /// were told that already.
    pub fn note_reminder_of_roles(&self, username: &str, count: u32) -> StoreResult<bool> {
        let sql =
            "UPDATE roles_confirmed SET reminders = ?2 WHERE username = ?1 AND reminders < ?2";
        Ok(self.conn()?.execute(sql, params![username, count])? > 0)
    }

    pub fn roles_confirmed_at(&self, username: &str) -> StoreResult<Option<DateTime<Utc>>> {
        let sql = "SELECT at FROM roles_confirmed WHERE username = ?1";
        let conn = self.conn()?;
        let at: Option<String> = conn
            .query_row(sql, [username], |row| row.get(0))
            .optional()?;
        at.map(|at| parse_dt(&at)).transpose()
    }

    /// Forget who got or kept roles when, so that the time starts again.
    pub fn forget_confirmed_roles(&self) -> StoreResult<()> {
        self.conn()?.execute("DELETE FROM roles_confirmed", [])?;
        Ok(())
    }

    /// Whether single sign-on sets the roles of an account again at each sign-in. It does if the provider
    /// has group mappings.
    pub fn sign_on_sets_roles(&self, username: &str) -> StoreResult<bool> {
        let ids: Vec<String> = {
            let conn = self.conn()?;
            let sql = "SELECT provider_id FROM oidc_identities WHERE username = ?1 AND protocol = 'entra_saml'";
            let mut stmt = conn.prepare(sql)?;
            let rows = stmt.query_map([username], |row| row.get(0))?;
            rows.collect::<Result<_, _>>()?
        };
        for id in ids {
            let provider = self.get_sso_provider(&id)?;
            if provider
                .is_some_and(|p| p.enabled && p.kind == "entra_saml" && !p.role_mappings.is_empty())
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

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
