//! An upgrade from 0.1.5, where people sign in through OpenID Connect, which this version no longer has. The
//! program itself has to stop before anything is changed, and say what to do.

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use gantry_store::Datastore;

/// Data as 0.1.5 left it. `jo` signs in through Okta and has an API key, and `locals` are administrators.
fn old_data(folder: &Path, locals: &[&str]) {
    let path = folder.join("gantry.db");
    let db = Datastore::open(&path).unwrap();
    db.seed_default_admin("a-long-password-2026", "TLP:RED")
        .unwrap();
    let admin = db.get_user("admin").unwrap().unwrap();
    for name in locals.iter().chain(&["jo"]) {
        let username = name.to_string();
        db.put_user(&gantry_models::User {
            username,
            ..admin.clone()
        })
        .unwrap();
        db.create_session(name, 3600).unwrap();
        let key = serde_json::json!({
            "key_hash": gantry_store::hash_api_key(name), "name": "script", "acl": ["R"],
            "created": "2026-01-01T00:00:00Z",
        });
        db.add_user_api_key(name, "script", serde_json::from_value(key).unwrap())
            .unwrap();
    }
    db.delete_user("admin").unwrap();
    drop(db);
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch(
        "ALTER TABLE oidc_identities DROP COLUMN protocol;
         INSERT INTO oidc_identities VALUES ('okta', 'https://idp.example', '1', 'jo', '2026-01-01T00:00:00Z');
         INSERT INTO sso_providers VALUES ('okta', 'Agency Okta', 1, '2026-01-01T00:00:00Z', '{}');",
    )
    .unwrap();
}

/// Everything in the database that an upgrade could change.
fn content(folder: &Path) -> Vec<String> {
    let conn = rusqlite::Connection::open(folder.join("gantry.db")).unwrap();
    let mut all = Vec::new();
    for sql in [
        "SELECT type || name || COALESCE(sql, '') FROM sqlite_master ORDER BY 1",
        "SELECT username || token FROM sessions ORDER BY 1",
        "SELECT username || key_hash FROM api_keys ORDER BY 1",
        "SELECT username || data FROM users ORDER BY 1",
        "SELECT id || enabled || data FROM sso_providers ORDER BY 1",
        "SELECT COUNT(*) || '' FROM audit_log",
    ] {
        let mut rows = conn.prepare(sql).unwrap();
        let rows = rows.query_map([], |row| row.get::<_, String>(0)).unwrap();
        all.extend(rows.map(Result::unwrap));
    }
    all
}

fn gantry(folder: &Path, options: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_gantry"));
    for (name, _) in std::env::vars().filter(|(name, _)| name.starts_with("GANTRY_")) {
        command.env_remove(name);
    }
    // It would hide the line that says that Gantry is ready.
    command.env_remove("RUST_LOG");
    command.args([
        "--bind",
        "127.0.0.1:0",
        "--log-format",
        "json",
        "--data-dir",
    ]);
    command.arg(folder).args(options);
    command
}

/// It has to stop by itself, and soon. What it says comes back.
fn refused(folder: &Path, options: &[&str]) -> String {
    let mut server = gantry(folder, options)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let end = Instant::now() + Duration::from_secs(60);
    while server.try_wait().unwrap().is_none() {
        if Instant::now() > end {
            let _ = server.kill();
            let _ = server.wait();
            panic!("it started although it has to refuse: {options:?}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let output = server.wait_with_output().unwrap();
    let said = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(!output.status.success(), "{said}");
    said
}

/// Start it, wait until it is ready, and stop it again.
fn starts(folder: &Path, options: &[&str]) {
    let mut server = gantry(folder, options)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let said = BufReader::new(server.stdout.take().unwrap());
    let (tell, ready) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut lines = said.lines().map_while(Result::ok);
        let _ = tell.send(lines.any(|line| line.contains("Gantry server started and ready")));
    });
    let is_ready = ready.recv_timeout(Duration::from_secs(60)).unwrap_or(false);
    let _ = server.kill();
    let output = server.wait_with_output().unwrap();
    assert!(is_ready, "{}", String::from_utf8_lossy(&output.stderr));
}

#[test]
fn an_upgrade_stops_before_people_lose_their_sign_in() {
    let dir = tempfile::tempdir().unwrap();
    old_data(dir.path(), &["boss"]);
    let before = content(dir.path());

    let said = refused(dir.path(), &[]);
    for part in [
        "Agency Okta",
        "Active accounts that sign in with it: 1",
        "account of Gantry itself: boss (never signed in)",
        "ONLY 0 OF THE 1 ADMINISTRATORS WHO ARE NEEDED EVER SIGNED IN",
        "Nothing was changed",
        "GANTRY_RETIRE_OIDC_SIGN_IN=true",
        "ENTRA_SAML.md#before-upgrading",
    ] {
        assert!(said.contains(part), "{part} is missing: {said}");
    }
    // Commands that open the data do not slip past it either.
    let zip = dir.path().join("none.zip");
    let said = refused(dir.path(), &["--import-advisories", zip.to_str().unwrap()]);
    assert!(said.contains("Nothing was changed"), "{said}");
    assert!(
        before == content(dir.path()),
        "the version from before has to start with this data"
    );

    starts(dir.path(), &["--retire-oidc-sign-in"]);
    let db = Datastore::open(dir.path().join("gantry.db")).unwrap();
    assert!(db.find_user_by_api_key("jo").unwrap().is_none());
    assert!(db.find_user_by_api_key("boss").unwrap().is_some());
    assert!(
        db.get_user("jo").unwrap().unwrap().is_active,
        "the account stays, to be linked"
    );
    drop(db);
    let log = content(dir.path());
    assert_eq!(
        log.iter().filter(|it| it.starts_with("jo")).count(),
        1,
        "only the account is left"
    );
    // The setting is no longer needed, and does no harm.
    starts(dir.path(), &[]);
    starts(dir.path(), &["--retire-oidc-sign-in"]);

    // Jo administers as well, but cannot sign in. That must not keep the way back in closed.
    let db = Datastore::open(dir.path().join("gantry.db")).unwrap();
    assert!(db.get_user("jo").unwrap().unwrap().is_admin);
    assert!(db.get_user("admin").unwrap().is_none());
    db.update_existing_user_atomic("boss", |user| {
        user.is_active = false;
        Ok(())
    })
    .unwrap();
    starts(dir.path(), &[]);
    assert!(db.get_user("admin").unwrap().is_some_and(|it| it.is_admin));
}

/// 0.1.5 did not look at it either. An upgrade must not stop because of what is left over in a file.
#[test]
fn a_setting_without_effect_stops_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let left_over = ["--icap-upload-classification", "nonsense"];
    starts(dir.path(), &left_over);
    let policy = ["--icap-upload-policy", "mistyped"];
    starts(dir.path(), &[left_over, policy].concat());
    let icap = ["--icap-bind", "127.0.0.1:0"];
    starts(dir.path(), &[left_over, icap].concat());
    let said = refused(dir.path(), &[left_over, icap, policy].concat());
    assert!(said.contains("--icap-upload-classification"), "{said}");
}

/// Somebody can have tried it once, and everybody signs in with a password.
#[test]
fn a_connection_without_people_stops_an_upgrade_only_while_it_is_on() {
    let dir = tempfile::tempdir().unwrap();
    old_data(dir.path(), &["boss"]);
    let conn = rusqlite::Connection::open(dir.path().join("gantry.db")).unwrap();
    conn.execute_batch("DELETE FROM oidc_identities").unwrap();
    let said = refused(dir.path(), &[]);
    assert!(said.contains("Agency Okta"), "{said}");
    assert!(said.contains("sign in with it: 0"), "{said}");
    conn.execute_batch("UPDATE sso_providers SET enabled = 0")
        .unwrap();
    starts(dir.path(), &[]);
}

/// An account that came through the connection stays when that is turned off or deleted. In the version from
/// before, its person could come back with it. The guide says to make the account inactive as well.
#[test]
fn an_account_from_a_deleted_connection_stops_an_upgrade_while_it_is_active() {
    let dir = tempfile::tempdir().unwrap();
    old_data(dir.path(), &["boss"]);
    let conn = rusqlite::Connection::open(dir.path().join("gantry.db")).unwrap();
    for change in [
        "UPDATE sso_providers SET enabled = 0",
        "DELETE FROM sso_providers",
    ] {
        conn.execute_batch(change).unwrap();
        let said = refused(dir.path(), &[]);
        for part in [
            "off or were deleted",
            "sign in with it: 1",
            "make them inactive in the version from before",
        ] {
            assert!(said.contains(part), "{part} is missing: {said}");
        }
    }
    conn.execute_batch("UPDATE users SET is_active = 0 WHERE username = 'jo'")
        .unwrap();
    starts(dir.path(), &[]);
}

#[test]
fn an_upgrade_leaves_somebody_who_can_sign_in() {
    for (locals, options, why) in [
        (
            &[][..],
            &["--retire-oidc-sign-in"][..],
            "Nobody could sign in as an administrator",
        ),
        (
            &["boss"][..],
            &["--retire-oidc-sign-in", "--two-administrators"][..],
            "2 of them need an account of Gantry itself",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        old_data(dir.path(), locals);
        let before = content(dir.path());
        let said = refused(dir.path(), options);
        assert!(said.contains(why), "{said}");
        assert!(before == content(dir.path()));
    }
}

/// A start that fails for another reason must not have ended anybody's sign-in before.
#[test]
fn a_wrong_setting_ends_no_sign_in() {
    let dir = tempfile::tempdir().unwrap();
    old_data(dir.path(), &["boss"]);
    let conn = rusqlite::Connection::open(dir.path().join("gantry.db")).unwrap();
    conn.execute_batch(
        "INSERT OR REPLACE INTO system_meta VALUES ('classification_preset', 'tlp', '2026-01-01T00:00:00Z');
         INSERT INTO ontologies VALUES ('k', 's', 'h', 'n', 'TLP:CLEAR', '{}');",
    )
    .unwrap();
    let before = content(dir.path());
    let in_use = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let taken = in_use.local_addr().unwrap().to_string();
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let twice = free.local_addr().unwrap().to_string();
    drop(free);
    let inside = dir.path().join("backups");
    let icap = ["--icap-bind", "127.0.0.1:0"];
    let smtp = ["--smtp-bind", "127.0.0.1:0"];
    for (wrong, why) in [
        (&["--public-url", "nonsense"][..], "GANTRY_PUBLIC_URL"),
        (
            &[icap[0], icap[1], "--icap-policy", "mistyped"],
            "--icap-policy 'mistyped'",
        ),
        (
            &[icap[0], icap[1], "--icap-upload-policy", "mistyped"],
            "--icap-upload-policy 'mistyped'",
        ),
        (
            &[icap[0], icap[1], "--icap-tls-cert", "/nowhere"],
            "--icap-tls-key",
        ),
        (&["--icap-bind", &taken], "failed to bind"),
        (
            &[
                "--icap-bind",
                &twice,
                smtp[0],
                &twice,
                "--smtp-upstream",
                "mail:25",
            ],
            "failed to bind",
        ),
        (&smtp, "--smtp-upstream"),
        (
            &[
                smtp[0],
                smtp[1],
                "--smtp-upstream",
                "mail:25",
                "--smtp-tls-cert",
                "/nowhere",
            ],
            "--smtp-tls-key",
        ),
        (
            &["--tls-cert", "/nowhere", "--tls-key", "/nowhere"],
            "HTTPS",
        ),
        (&["--trusted-proxies", "nonsense"], "--trusted-proxies"),
        (
            &["--two-administrators", "--no-auth"],
            "--two-administrators",
        ),
        (&["--backup-dir", inside.to_str().unwrap()], "--backup-dir"),
        (&["--ocr-models", "/nowhere"], "--ocr-models"),
        (&["--require-passkey"][..], "GANTRY_REQUIRE_PASSKEY"),
        (&["--password-blocklist", "/nowhere"][..], "nowhere"),
        (
            &["--classification-preset", "au_pspf_ism"][..],
            "classification preset mismatch",
        ),
    ] {
        let options = [&["--retire-oidc-sign-in"], wrong].concat();
        let said = refused(dir.path(), &options);
        assert!(said.contains(why), "{said}");
        assert!(before == content(dir.path()), "{wrong:?}");
    }
    conn.execute_batch(
        "INSERT OR REPLACE INTO system_meta VALUES ('master_key_id', 'another', '2026-01-01T00:00:00Z')",
    )
    .unwrap();
    let before = content(dir.path());
    let said = refused(dir.path(), &["--retire-oidc-sign-in"]);
    assert!(said.contains("master key 'another'"), "{said}");
    assert!(before == content(dir.path()));
}
