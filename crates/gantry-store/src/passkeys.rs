//! Passkeys and security keys of accounts, and sessions that open only if nothing changed meanwhile.

use chrono::{DateTime, Duration, Utc};
use gantry_models::SecondFactor;
use rusqlite::{params, Connection, OptionalExtension, Row, TransactionBehavior};

use crate::datastore::{
    clear_api_keys, fmt_dt, hash_api_key, insert_session, new_session, parse_dt, Datastore, Session,
};
use crate::error::StoreResult;

pub(crate) const TABLES: &str = "
CREATE TABLE IF NOT EXISTS passkeys (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    name TEXT NOT NULL,
    host TEXT NOT NULL,
    credential_id TEXT NOT NULL UNIQUE,
    data TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_used_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_passkeys_username ON passkeys(username);
CREATE TABLE IF NOT EXISTS passkey_codes (
    username TEXT PRIMARY KEY,
    code_hash TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyRecord {
    pub id: String,
    pub username: String,
    /// What its owner calls it
    pub name: String,
    /// The name of the server that it works for
    pub host: String,
    /// The number that the device gave it, in Base64
    pub credential_id: String,
    /// Its public key and counter, as JSON
    pub data: String,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
}

/// What has to be so when a passkey is added. It can have changed since its owner was asked for it.
pub struct AddedBy<'a> {
    /// The session that asked
    pub token: &'a str,
    pub password_hash: &'a str,
    /// The hash of the code from an administrator, if one was needed
    pub setup_code: Option<&'a str>,
}

#[derive(Debug)]
pub enum AddedPasskey {
    /// With the session that takes the place of the one that asked
    Added { session: Session, is_first: bool },
    /// Another account has it, or this one
    InUse,
    /// The account has [`MOST_PASSKEYS`].
    TooMany,
    /// The session, the password, or the code does not count any more.
    Refused,
}

/// As many as an account can have.
pub const MOST_PASSKEYS: usize = 20;

const COLUMNS: &str = "id, username, name, host, credential_id, data, created_at, last_used_at";

type Columns = ([String; 7], Option<String>);

fn columns(row: &Row<'_>) -> rusqlite::Result<Columns> {
    let mut texts: [String; 7] = Default::default();
    for (at, text) in texts.iter_mut().enumerate() {
        *text = row.get(at)?;
    }
    Ok((texts, row.get(7)?))
}

fn record((texts, last_used_at): Columns) -> StoreResult<PasskeyRecord> {
    let [id, username, name, host, credential_id, data, created_at] = texts;
    Ok(PasskeyRecord {
        id,
        username,
        name,
        host,
        credential_id,
        data,
        created_at: parse_dt(&created_at)?,
        last_used_at: last_used_at.map(|at| parse_dt(&at)).transpose()?,
    })
}

fn is_in(conn: &Connection, table: &str, username: &str) -> StoreResult<bool> {
    let sql = format!("SELECT EXISTS (SELECT 1 FROM {table} WHERE username = ?1)");
    Ok(conn.query_row(&sql, [username], |row| row.get(0))?)
}

/// A passkey that somebody signed in with. `before` is what was read at the start, and `after` has its new
/// counter.
pub struct UsedPasskey<'a> {
    pub id: &'a str,
    pub before: &'a str,
    pub after: &'a str,
}

fn has_codes(tx: &Connection, username: &str) -> StoreResult<bool> {
    let sql = "SELECT EXISTS (SELECT 1 FROM user_mfa WHERE username = ?1 AND enabled = 1)";
    Ok(tx.query_row(sql, [username], |row| row.get(0))?)
}

/// Whether an account still has what somebody showed. An administrator can have reset it since.
fn still_has(tx: &Connection, username: &str, second_factor: SecondFactor) -> StoreResult<bool> {
    match second_factor {
        SecondFactor::Passkey => is_in(tx, "passkeys", username),
        SecondFactor::Code | SecondFactor::RecoveryCode => has_codes(tx, username),
        SecondFactor::None | SecondFactor::SingleSignOn => Ok(true),
    }
}

impl Datastore {
    /// Add a passkey, and replace the session that asked for it. With the first one, everything ends that
    /// was opened without it: the other sessions, and the keys of programs.
    pub fn add_passkey(
        &self,
        passkey: &PasskeyRecord,
        by: &AddedBy<'_>,
        ttl_secs: i64,
    ) -> StoreResult<AddedPasskey> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let username = &passkey.username;
        let token = hash_api_key(by.token);
        let is_same: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM sessions JOIN users USING (username)
             WHERE token = ?1 AND username = ?2 AND password_hash = ?3 AND is_active = 1)",
            params![token, username, by.password_hash],
            |row| row.get(0),
        )?;
        if !is_same {
            return Ok(AddedPasskey::Refused);
        }
        if let Some(code) = by.setup_code {
            let used = tx.execute(
                "DELETE FROM passkey_codes WHERE username = ?1 AND code_hash = ?2 AND expires_at > ?3",
                params![username, code, fmt_dt(Utc::now())],
            )?;
            if used == 0 {
                return Ok(AddedPasskey::Refused);
            }
        }
        let is_first = !is_in(&tx, "passkeys", username)?;
        let added = tx.execute(
            "INSERT INTO passkeys (id, username, name, host, credential_id, data, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) ON CONFLICT DO NOTHING",
            params![
                passkey.id,
                username,
                passkey.name,
                passkey.host,
                passkey.credential_id,
                passkey.data,
                fmt_dt(passkey.created_at),
            ],
        )?;
        if added == 0 {
            return Ok(AddedPasskey::InUse);
        }
        // Several can have been begun at once.
        let sql = "SELECT COUNT(*) FROM passkeys WHERE username = ?1";
        let count: u32 = tx.query_row(sql, [username], |row| row.get(0))?;
        if count as usize > MOST_PASSKEYS {
            return Ok(AddedPasskey::TooMany);
        }
        if is_first {
            tx.execute("DELETE FROM sessions WHERE username = ?1", [username])?;
            clear_api_keys(&tx, username)?;
        } else {
            tx.execute("DELETE FROM sessions WHERE token = ?1", [token])?;
        }
        let session = new_session(username, ttl_secs, SecondFactor::Passkey);
        insert_session(&tx, &session)?;
        tx.commit()?;
        Ok(AddedPasskey::Added { session, is_first })
    }

    /// Those of an account, the oldest first.
    pub fn passkeys(&self, username: &str) -> StoreResult<Vec<PasskeyRecord>> {
        let conn = self.conn()?;
        let sql = format!("SELECT {COLUMNS} FROM passkeys WHERE username = ?1 ORDER BY created_at");
        let mut found = conn.prepare(&sql)?;
        let rows = found.query_map([username], columns)?;
        rows.map(|row| record(row?)).collect()
    }

    /// How many passkeys there are that do not work for `host`.
    pub fn passkeys_for_other_hosts(&self, host: &str) -> StoreResult<u32> {
        let sql = "SELECT COUNT(*) FROM passkeys WHERE host <> ?1";
        Ok(self.conn()?.query_row(sql, [host], |row| row.get(0))?)
    }

    /// Remove a passkey of an account, and end the keys of programs, which somebody who had the passkey can
    /// have made, and its sessions except for the one with `token`. If no passkey is left, a session that
    /// was opened with one counts as one without. Returns the name of the passkey.
    pub fn remove_passkey(
        &self,
        username: &str,
        id: &str,
        token: &str,
    ) -> StoreResult<Option<String>> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // An answer can only be for a session that still counts.
        let sql = "SELECT EXISTS (SELECT 1 FROM sessions WHERE token = ?1 AND username = ?2)";
        let token_hash = hash_api_key(token);
        if !tx.query_row(sql, [&token_hash, username], |row| row.get(0))? {
            return Ok(None);
        }
        let sql = "DELETE FROM passkeys WHERE id = ?1 AND username = ?2 RETURNING name";
        let name: Option<String> = tx
            .query_row(sql, [id, username], |row| row.get(0))
            .optional()?;
        if name.is_some() {
            tx.execute(
                "DELETE FROM sessions WHERE username = ?1 AND token <> ?2",
                params![username, token_hash],
            )?;
            clear_api_keys(&tx, username)?;
            if !is_in(&tx, "passkeys", username)? {
                // Not one that a recovery code opened: its owner lost the passkey, and may have no other
                // code left to add a new one.
                let sql = "UPDATE sessions SET second_factor = ?2
                           WHERE username = ?1 AND second_factor = ?3";
                let (none, passkey) = (SecondFactor::None as i64, SecondFactor::Passkey as i64);
                tx.execute(sql, params![username, none, passkey])?;
            }
        }
        tx.commit()?;
        Ok(name)
    }

    /// Take the codes and all passkeys from an account, and end its sessions and the keys of programs.
    /// Returns whether there were codes, and how many passkeys.
    pub fn reset_second_factor(&self, username: &str) -> StoreResult<(bool, usize)> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let codes = tx.execute("DELETE FROM user_mfa WHERE username = ?1", [username])?;
        let passkeys = tx.execute("DELETE FROM passkeys WHERE username = ?1", [username])?;
        tx.execute("DELETE FROM passkey_codes WHERE username = ?1", [username])?;
        tx.execute("DELETE FROM sessions WHERE username = ?1", [username])?;
        clear_api_keys(&tx, username)?;
        tx.commit()?;
        Ok((codes > 0, passkeys))
    }

    /// Let an account add its first passkey with a code, for so many hours. An earlier code ends.
    pub fn put_passkey_code(&self, username: &str, code_hash: &str, hours: i64) -> StoreResult<()> {
        self.conn()?.execute(
            "INSERT OR REPLACE INTO passkey_codes (username, code_hash, expires_at) VALUES (?1, ?2, ?3)",
            params![username, code_hash, fmt_dt(Utc::now() + Duration::hours(hours))],
        )?;
        Ok(())
    }

    /// End the code with which an account could add a passkey.
    pub fn end_passkey_code(&self, username: &str) -> StoreResult<()> {
        let sql = "DELETE FROM passkey_codes WHERE username = ?1";
        self.conn()?.execute(sql, [username])?;
        Ok(())
    }

    pub fn is_passkey_code(&self, username: &str, code_hash: &str) -> StoreResult<bool> {
        let sql = "SELECT EXISTS (SELECT 1 FROM passkey_codes
                   WHERE username = ?1 AND code_hash = ?2 AND expires_at > ?3)";
        let params = params![username, code_hash, fmt_dt(Utc::now())];
        Ok(self.conn()?.query_row(sql, params, |row| row.get(0))?)
    }

    /// Open a session for somebody whose password had this hash. Returns `None` if the account is not
    /// active any more, has another password, or asks for more than `second_factor` since then.
    pub fn open_session(
        &self,
        username: &str,
        password_hash: &str,
        ttl_secs: i64,
        second_factor: SecondFactor,
    ) -> StoreResult<Option<Session>> {
        self.open_session_with(username, password_hash, ttl_secs, second_factor, None)
    }

    /// The same for somebody who used a passkey. Also returns `None` if that one is gone, or if another
    /// sign-in with it came first. All of that is one step, so a reset comes before it or ends the session.
    pub fn open_session_with_passkey(
        &self,
        username: &str,
        password_hash: &str,
        ttl_secs: i64,
        used: &UsedPasskey<'_>,
    ) -> StoreResult<Option<Session>> {
        let passkey = SecondFactor::Passkey;
        self.open_session_with(username, password_hash, ttl_secs, passkey, Some(used))
    }

    fn open_session_with(
        &self,
        username: &str,
        password_hash: &str,
        ttl_secs: i64,
        second_factor: SecondFactor,
        used: Option<&UsedPasskey<'_>>,
    ) -> StoreResult<Option<Session>> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let is_same: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM users
             WHERE username = ?1 AND password_hash = ?2 AND is_active = 1)",
            [username, password_hash],
            |row| row.get(0),
        )?;
        let is_enough = match second_factor {
            SecondFactor::Code => !is_in(&tx, "passkeys", username)?,
            SecondFactor::None => !is_in(&tx, "passkeys", username)? && !has_codes(&tx, username)?,
            _ => true,
        };
        if !is_same || !is_enough || !still_has(&tx, username, second_factor)? {
            return Ok(None);
        }
        if let Some(used) = used {
            let changed = tx.execute(
                "UPDATE passkeys SET data = ?4, last_used_at = ?5
                 WHERE id = ?1 AND username = ?2 AND data = ?3",
                params![
                    used.id,
                    username,
                    used.before,
                    used.after,
                    fmt_dt(Utc::now())
                ],
            )?;
            if changed == 0 {
                return Ok(None);
            }
        }
        let session = new_session(username, ttl_secs, second_factor);
        insert_session(&tx, &session)?;
        tx.commit()?;
        drop(conn);
        let password_change_due = self.is_password_change_due(username)?;
        Ok(Some(Session {
            password_change_due,
            ..session
        }))
    }
}
