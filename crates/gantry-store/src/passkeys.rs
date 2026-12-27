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
    /// The session, the password, or the code does not count any more.
    Refused,
}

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

    /// Note that a passkey was used. `data` has its new counter. Returns `false` if it is gone, or if
    /// another sign-in with it came first: `before` is what was read at the start.
    pub fn passkey_was_used(&self, id: &str, before: &str, data: &str) -> StoreResult<bool> {
        let changed = self.conn()?.execute(
            "UPDATE passkeys SET data = ?3, last_used_at = ?4 WHERE id = ?1 AND data = ?2",
            params![id, before, data, fmt_dt(Utc::now())],
        )?;
        Ok(changed > 0)
    }

    /// Remove a passkey of an account, and end its sessions except for the one with `token`. If no
    /// passkey is left, that one counts as one without. Returns the name of the passkey.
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
            if !is_in(&tx, "passkeys", username)? {
                let none = SecondFactor::None as i64;
                let sql = "UPDATE sessions SET second_factor = ?2 WHERE username = ?1";
                tx.execute(sql, params![username, none])?;
                clear_api_keys(&tx, username)?;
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
        use SecondFactor::{Code, None as Nothing, Passkey, RecoveryCode, SingleSignOn};
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let is_same: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM users
             WHERE username = ?1 AND password_hash = ?2 AND is_active = 1)",
            [username, password_hash],
            |row| row.get(0),
        )?;
        let has_codes: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM user_mfa WHERE username = ?1 AND enabled = 1)",
            [username],
            |row| row.get(0),
        )?;
        let has_passkeys = is_in(&tx, "passkeys", username)?;
        let is_enough = match second_factor {
            Passkey | RecoveryCode | SingleSignOn => true,
            Code => !has_passkeys,
            Nothing => !has_passkeys && !has_codes,
        };
        if !is_same || !is_enough {
            return Ok(None);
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
