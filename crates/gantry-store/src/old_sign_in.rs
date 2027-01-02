//! Versions up to 0.1.5 signed people in with OpenID Connect, from any provider. This one has Microsoft Entra
//! ID by SAML instead. Taking the old connections out of use cannot be undone without a backup, so somebody has
//! to ask for it, and it must not leave an installation that nobody can sign in to.

use std::path::Path;

use rusqlite::Connection;

use crate::datastore::{migrate_sign_on, Datastore};
use crate::error::{StoreError, StoreResult};

/// What an older version left: connections that are in use, and who signs in with them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OldSignIn {
    /// The names of the connections that are turned on.
    pub connections: Vec<String>,
    /// Active accounts that sign in through a connection.
    pub people: usize,
    /// Active administrators who sign in with an account of Gantry itself.
    pub local_administrators: usize,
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
             Active accounts that sign in with it: {}. Active administrators with an account of Gantry itself: {}. \
             Nothing was changed, and the version from before still starts with this data",
            self.people, self.local_administrators
        )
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
    let local_administrators = count(
        "SELECT COUNT(*) FROM users u WHERE u.is_active = 1 AND u.is_admin = 1 AND u.password_hash <> ''
         AND NOT EXISTS (SELECT 1 FROM oidc_identities i WHERE i.username = u.username)",
    )?;
    Ok(Some(OldSignIn {
        connections,
        people: people.max(0) as usize,
        local_administrators: local_administrators.max(0) as usize,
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
    /// who used it end, and their accounts stay. Refuses if fewer than `administrators` could sign in then.
    pub fn retire_old_sign_in(
        path: impl AsRef<Path>,
        administrators: usize,
    ) -> StoreResult<Option<OldSignIn>> {
        let path = path.as_ref();
        if !path.is_file() {
            return Ok(None);
        }
        let mut conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA busy_timeout = 5000; PRAGMA synchronous = FULL; PRAGMA secure_delete = ON;
             PRAGMA foreign_keys = ON;",
        )?;
        let Some(old) = look(&conn)? else {
            return Ok(None);
        };
        if old.local_administrators < administrators {
            let need = match administrators {
                1 => "Nobody could sign in as an administrator afterwards. Start the version from before, make an \
                      administrator with a password of Gantry itself, and sign in with it once"
                    .to_string(),
                _ => format!(
                    "Changes need the approval of another administrator here, so {administrators} of them need an \
                     account of Gantry itself. Start the version from before, make them, and sign in with each once"
                ),
            };
            return Err(StoreError::NoWayToSignIn(old, need));
        }
        migrate_sign_on(&mut conn)?;
        Ok(Some(old))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            assert_eq!((old.people, old.local_administrators), (2, 1));
            assert!(err.to_string().contains("Nothing was changed"), "{err}");
        }
        assert_eq!(sessions(&path), ["boss", "jo", "sam"]);

        // Somebody asks for it: only those who used the connection lose their sessions.
        let old = Datastore::retire_old_sign_in(&path, 1).unwrap().unwrap();
        assert_eq!(old.people, 2);
        assert_eq!(sessions(&path), ["boss"]);
        let db = Datastore::open(&path).unwrap();
        assert_eq!(db.retired_sign_ons().unwrap().len(), 2);
        drop(db);
        // Asked again, or left in the settings, it does nothing.
        assert_eq!(Datastore::retire_old_sign_in(&path, 1).unwrap(), None);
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
            let done = Datastore::retire_old_sign_in(&path, administrators);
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
}
