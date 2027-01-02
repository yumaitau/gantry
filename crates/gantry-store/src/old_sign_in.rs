//! Versions up to 0.1.5 signed people in with OpenID Connect, from any provider. This one has Microsoft Entra
//! ID by SAML instead. Taking the old connections out of use cannot be undone without a backup, so somebody has
//! to ask for it, and it must not leave an installation that nobody can sign in to.

use std::path::Path;

use chrono::{DateTime, Utc};
use rusqlite::Connection;

use crate::datastore::{check_classification_preset, check_master_key, retire_sign_on, Datastore};
use crate::error::{StoreError, StoreResult};

/// What an older version left: connections that are in use, and who signs in with them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OldSignIn {
    /// The names of the connections that are turned on.
    pub connections: Vec<String>,
    /// Active accounts that sign in through a connection.
    pub people: usize,
    /// Active administrators who sign in with an account of Gantry itself, and when they did so last.
    pub local_administrators: Vec<(String, Option<DateTime<Utc>>)>,
}

impl OldSignIn {
    /// An account can be there without anybody knowing its password.
    pub fn nobody_signed_in(&self) -> bool {
        self.local_administrators.iter().all(|(_, at)| at.is_none())
    }
}

/// What the server was started with. Each has to fit the data before anything is taken out of use.
#[derive(Debug, Clone, Copy)]
pub struct StartedWith<'a> {
    /// How many administrators have to be able to sign in afterwards.
    pub administrators: usize,
    /// The identifier of the master key, if there is one.
    pub master_key: Option<&'a str>,
    pub accept_new_master_key: bool,
    pub classification_preset: &'a str,
}

impl std::fmt::Display for OldSignIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names = match self.connections.as_slice() {
            [] => "connections that are turned off".to_string(),
            names => names.join(", "),
        };
        write!(
            f,
            "this version no longer has the single sign-on that is set up here with OpenID Connect ({names}). \
             Active accounts that sign in with it: {}. Active administrators with an account of Gantry itself: ",
            self.people
        )?;
        for (n, (name, at)) in self.local_administrators.iter().enumerate() {
            let comma = if n == 0 { "" } else { ", " };
            match at {
                Some(at) => write!(f, "{comma}{name} (last sign-in {})", at.format("%Y-%m-%d"))?,
                None => write!(f, "{comma}{name} (never signed in)")?,
            }
        }
        match self.local_administrators.is_empty() {
            true => f.write_str("none. ")?,
            false if self.nobody_signed_in() => f.write_str(
                ". NONE OF THEM EVER SIGNED IN: first make sure that somebody knows a password. ",
            )?,
            false => f.write_str(". ")?,
        }
        f.write_str("Nothing was changed, and the version from before still starts with this data")
    }
}

fn exists(conn: &Connection, sql: &str) -> StoreResult<bool> {
    Ok(conn.query_row(&format!("SELECT EXISTS({sql})"), [], |row| row.get(0))?)
}

/// What is left from before, or `None` if there is nothing or it was taken out of use already.
fn look(conn: &Connection) -> StoreResult<Option<OldSignIn>> {
    let has_table = |name: &str| {
        let sql = format!("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = '{name}'");
        exists(conn, &sql)
    };
    if !has_table("oidc_identities")? || !has_table("sso_providers")? || !has_table("users")? {
        return Ok(None);
    }
    let is_done = "SELECT 1 FROM pragma_table_info('oidc_identities') WHERE name = 'protocol'";
    if exists(conn, is_done)? {
        return Ok(None);
    }
    let mut names =
        conn.prepare("SELECT name FROM sso_providers WHERE enabled = 1 ORDER BY name")?;
    let connections = names.query_map([], |row| row.get(0))?;
    let connections: Vec<String> = connections.collect::<Result<_, _>>()?;
    let count = |sql: &str| conn.query_row(sql, [], |row| row.get::<_, i64>(0));
    let people = count(
        "SELECT COUNT(*) FROM users u WHERE u.is_active = 1
         AND EXISTS (SELECT 1 FROM oidc_identities i WHERE i.username = u.username)",
    )?;
    if connections.is_empty() && people == 0 {
        return Ok(None);
    }
    let mut locals = conn.prepare(
        "SELECT u.username, u.data FROM users u
         WHERE u.is_active = 1 AND u.is_admin = 1 AND u.password_hash <> ''
         AND NOT EXISTS (SELECT 1 FROM oidc_identities i WHERE i.username = u.username)
         ORDER BY u.username",
    )?;
    let locals = locals.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut local_administrators = Vec::new();
    for row in locals {
        let (name, data) = row?;
        let data: serde_json::Value = serde_json::from_str(&data)?;
        let at = data["last_login"].as_str().and_then(|at| at.parse().ok());
        local_administrators.push((name, at));
    }
    Ok(Some(OldSignIn {
        connections,
        people: people.max(0) as usize,
        local_administrators,
    }))
}

/// Stops before the first change to data that still has a sign-in of an older version.
pub(crate) fn ensure_none(path: &Path) -> StoreResult<()> {
    if !path.is_file() {
        return Ok(());
    }
    match look(&Connection::open(path)?)? {
        Some(old) => Err(StoreError::OldSignIn(old)),
        None => Ok(()),
    }
}

impl Datastore {
    /// Takes the sign-in of older versions out of use, if there is any: the sessions and API keys of those
    /// who used it end, and their accounts stay. The audit log has it in the same step. Refuses, and changes
    /// nothing, if the data does not fit what the server was started with, or if too few administrators
    /// could sign in afterwards.
    pub fn retire_old_sign_in(
        path: impl AsRef<Path>,
        with: StartedWith<'_>,
    ) -> StoreResult<Option<OldSignIn>> {
        let path = path.as_ref();
        if !path.is_file() {
            return Ok(None);
        }
        let db = Self::open_as_it_is(path)?;
        let conn = db.conn()?;
        let Some(old) = look(&conn)? else {
            return Ok(None);
        };
        // A start that fails afterwards would have ended the sign-in of these people for nothing.
        check_master_key(&conn, with.master_key, with.accept_new_master_key)?;
        check_classification_preset(&conn, with.classification_preset)?;
        drop(conn);
        if old.local_administrators.len() < with.administrators {
            let need = match with.administrators {
                1 => "Nobody could sign in as an administrator afterwards. Start the version from before, make an \
                      administrator with a password of Gantry itself, and sign in with it once"
                    .to_string(),
                many => format!(
                    "Changes need the approval of another administrator here, so {many} of them need an \
                     account of Gantry itself. Start the version from before, make them, and sign in with each once"
                ),
            };
            return Err(StoreError::NoWayToSignIn(old, need));
        }
        let detail = serde_json::json!({
            "connections": old.connections,
            "people": old.people,
            "local_administrators": old.local_administrators.iter().map(|(name, _)| name).collect::<Vec<_>>(),
        });
        db.write_with_entry("server", "sso.retire", "oidc", "success", detail, |tx| {
            retire_sign_on(tx)?;
            Ok(true)
        })?;
        Ok(Some(old))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WITH: StartedWith<'static> = StartedWith {
        administrators: 1,
        master_key: None,
        accept_new_master_key: false,
        classification_preset: "tlp",
    };

    /// Data as 0.1.5 left it: `linked` sign in through a connection, and `local` are administrators without one.
    fn old_data(path: &Path, connection: Option<bool>, linked: &[&str], local: &[&str]) {
        let db = Datastore::open(path).unwrap();
        db.seed_default_admin("password", "TLP:RED").unwrap();
        let admin = db.get_user("admin").unwrap().unwrap();
        for name in linked.iter().chain(local) {
            let username = name.to_string();
            db.put_user(&gantry_models::User {
                username,
                ..admin.clone()
            })
            .unwrap();
            db.create_session(name, 3600).unwrap();
        }
        db.delete_user("admin").unwrap();
        drop(db);
        let conn = Connection::open(path).unwrap();
        conn.execute_batch("ALTER TABLE oidc_identities DROP COLUMN protocol")
            .unwrap();
        for name in linked {
            let sql =
                "INSERT INTO oidc_identities (provider_id, issuer, subject, username, created_at)
                       VALUES ('okta', 'https://idp.example', ?1, ?1, '2026-01-01T00:00:00Z')";
            conn.execute(sql, [name]).unwrap();
        }
        if let Some(enabled) = connection {
            let sql = "INSERT INTO sso_providers VALUES ('okta', 'Okta', ?1, '2026-01-01T00:00:00Z', '{}')";
            conn.execute(sql, [enabled]).unwrap();
        }
    }

    fn sessions(path: &Path) -> Vec<String> {
        let conn = Connection::open(path).unwrap();
        let mut all = conn
            .prepare("SELECT username FROM sessions ORDER BY username")
            .unwrap();
        let all = all.query_map([], |row| row.get(0)).unwrap();
        all.collect::<Result<_, _>>().unwrap()
    }

    #[test]
    fn old_sign_ins_stop_the_start_before_anything_is_changed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gantry.db");
        old_data(&path, Some(true), &["jo", "sam"], &["boss"]);
        for _ in 0..2 {
            let err = Datastore::open(&path).err().expect("it must not open");
            let StoreError::OldSignIn(old) = &err else {
                panic!("{err}");
            };
            assert_eq!(old.connections, ["Okta"]);
            assert_eq!(old.people, 2);
            assert_eq!(old.local_administrators, [("boss".to_string(), None)]);
            assert!(err.to_string().contains("Nothing was changed"), "{err}");
        }
        assert_eq!(sessions(&path), ["boss", "jo", "sam"]);

        // Somebody asks for it: only those who used the connection lose their sessions.
        let old = Datastore::retire_old_sign_in(&path, WITH).unwrap().unwrap();
        assert_eq!(old.people, 2);
        assert_eq!(sessions(&path), ["boss"]);
        let db = Datastore::open(&path).unwrap();
        assert_eq!(db.retired_sign_ons().unwrap().len(), 2);
        assert!(db.verify_audit_chain().unwrap().valid);
        drop(db);
        // Asked again, or left in the settings, it does nothing.
        assert_eq!(Datastore::retire_old_sign_in(&path, WITH).unwrap(), None);
    }

    #[test]
    fn nobody_is_locked_out() {
        for (local, administrators, is_enough) in [
            (&[][..], 1, false),
            (&["boss"][..], 1, true),
            (&["boss"][..], 2, false),
            (&["boss", "deputy"][..], 2, true),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("gantry.db");
            // An administrator who signs in through the connection does not count.
            old_data(&path, Some(true), &["jo"], local);
            let before = sessions(&path);
            let done = Datastore::retire_old_sign_in(
                &path,
                StartedWith {
                    administrators,
                    ..WITH
                },
            );
            assert_eq!(
                done.is_ok(),
                is_enough,
                "{local:?} {administrators}: {done:?}"
            );
            if !is_enough {
                assert!(matches!(done, Err(StoreError::NoWayToSignIn(..))));
                assert_eq!(sessions(&path), before);
                assert!(Datastore::open(&path).is_err());
            }
        }
    }

    #[test]
    fn installations_without_old_sign_ins_are_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        // A connection that was turned off and that nobody used, and none at all.
        for (n, connection) in [Some(false), None].into_iter().enumerate() {
            let path = dir.path().join(format!("{n}.db"));
            old_data(&path, connection, &[], &["boss"]);
            Datastore::open(&path).unwrap();
            assert_eq!(sessions(&path), ["boss"]);
        }
        // Turned off, but people are still linked to it: their accounts would be retired.
        let path = dir.path().join("linked.db");
        old_data(&path, Some(false), &["jo"], &["boss"]);
        assert!(matches!(
            Datastore::open(&path),
            Err(StoreError::OldSignIn(_))
        ));
        // A new installation has nothing to stop for.
        Datastore::open(dir.path().join("new.db")).unwrap();
    }

    #[test]
    fn a_start_that_fails_anyway_ends_no_sign_in() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gantry.db");
        old_data(&path, Some(true), &["jo"], &["boss"]);
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "INSERT OR REPLACE INTO system_meta VALUES ('master_key_id', 'right', '2026-01-01T00:00:00Z');
             INSERT OR REPLACE INTO system_meta VALUES ('classification_preset', 'tlp', '2026-01-01T00:00:00Z');
             INSERT INTO ontologies VALUES ('k', 's', 'h', 'n', 'TLP:CLEAR', '{}');",
        )
        .unwrap();
        let right = StartedWith {
            master_key: Some("right"),
            ..WITH
        };
        for wrong in [
            StartedWith {
                master_key: Some("wrong"),
                ..WITH
            },
            WITH,
            StartedWith {
                classification_preset: "au_pspf_ism",
                ..right
            },
        ] {
            let refused = Datastore::retire_old_sign_in(&path, wrong);
            assert!(refused.is_err(), "{wrong:?}");
            assert_eq!(sessions(&path), ["boss", "jo"]);
            assert!(matches!(
                Datastore::open(&path),
                Err(StoreError::OldSignIn(_))
            ));
        }
        let before: i64 = conn
            .query_row("SELECT COUNT(*) FROM audit_log", [], |row| row.get(0))
            .unwrap();
        // If the log cannot be written, nothing is taken out of use either.
        conn.execute_batch(
            "CREATE TRIGGER full BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT, 'full'); END;",
        )
        .unwrap();
        assert!(Datastore::retire_old_sign_in(&path, right).is_err());
        assert_eq!(sessions(&path), ["boss", "jo"]);
        conn.execute_batch("DROP TRIGGER full").unwrap();

        Datastore::retire_old_sign_in(&path, right)
            .unwrap()
            .unwrap();
        assert_eq!(sessions(&path), ["boss"]);
        let (count, action): (i64, String) = conn
            .query_row(
                "SELECT COUNT(*), MAX(CASE action WHEN 'sso.retire' THEN action END) FROM audit_log",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!((count, action.as_str()), (before + 1, "sso.retire"));
    }

    #[test]
    fn an_administrator_whose_password_nobody_may_know_is_pointed_out() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gantry.db");
        old_data(&path, Some(true), &["jo"], &["boss", "deputy"]);
        let said = Datastore::open(&path).err().unwrap().to_string();
        assert!(
            said.contains("boss (never signed in), deputy (never signed in)"),
            "{said}"
        );
        assert!(said.contains("NONE OF THEM EVER SIGNED IN"), "{said}");
        let conn = Connection::open(&path).unwrap();
        let sql = "UPDATE users SET data = json_set(data, '$.last_login', '2026-12-30T08:00:00Z') WHERE username = 'boss'";
        conn.execute(sql, []).unwrap();
        let said = Datastore::open(&path).err().unwrap().to_string();
        assert!(
            said.contains("boss (last sign-in 2026-12-30), deputy (never signed in)"),
            "{said}"
        );
        assert!(!said.contains("EVER SIGNED IN"), "{said}");
    }
}
