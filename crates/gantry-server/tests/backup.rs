//! A backup that is made while Gantry works can be checked and restored.

#[path = "support/mail.rs"]
mod mail;

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use gantry_core::GantryEngine;
use gantry_models::SubmissionParams;
use gantry_server::backup;
use gantry_server::backup_schedule::{back_up, BackupSettings, Backups};
use gantry_server::AppState;
use gantry_store::{AtRestCipher, BlobStore, Storage};
use mail::mail_server;
use sha2::{Digest, Sha256};

fn engine(dir: &Path, cipher: Option<AtRestCipher>) -> GantryEngine {
    let storage = Storage::open_with_cipher(dir, Default::default(), cipher).unwrap();
    let engine = GantryEngine::with_defaults(storage);
    engine.bootstrap().unwrap();
    // These tests are about something else than the antivirus.
    let nobody = gantry_store::WithoutAntivirus::new("test", "no antivirus here");
    engine.db().set_without_antivirus(Some(&nobody)).unwrap();
    engine
}

async fn scan(engine: &GantryEngine, text: &str) -> String {
    let params = SubmissionParams::default();
    engine
        .submit_and_wait(text.as_bytes().to_vec(), "note.txt", params, "jo")
        .await
        .unwrap();
    hex::encode(Sha256::digest(text))
}

fn stored(dir: &Path, sha256: &str) -> std::path::PathBuf {
    let shard: Vec<&str> = (0..4).map(|i| &sha256[i..=i]).collect();
    dir.join("filestore").join(shard.join("/")).join(sha256)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_backup_made_during_work_has_every_file_that_it_names() {
    let (data, backups, new) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let engine = engine(data.path(), None);
    let first = scan(&engine, "The first note").await;
    let is_done = Arc::new(AtomicBool::new(false));
    let work = {
        let (engine, is_done) = (engine.clone(), is_done.clone());
        tokio::spawn(async move {
            let mut n = 0;
            while !is_done.load(Ordering::Relaxed) {
                scan(&engine, &format!("Note number {n}")).await;
                n += 1;
            }
            n
        })
    };
    let mut made = Vec::new();
    for _ in 0..3 {
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        let (from, to) = (data.path().to_path_buf(), backups.path().to_path_buf());
        made.push(
            tokio::task::spawn_blocking(move || backup::create(&from, &to).unwrap())
                .await
                .unwrap(),
        );
    }
    is_done.store(true, Ordering::Relaxed);
    assert!(work.await.unwrap() > 3);

    for (n, (directory, manifest)) in made.iter().enumerate() {
        assert_eq!(manifest.missing_files, [""; 0]);
        assert_eq!(manifest.unchanged_files > 0, n > 0, "{manifest:?}");
        let (_, problems) = backup::verify(directory).unwrap();
        assert_eq!(problems, [""; 0]);
    }
    assert!(made[2].1.files > made[0].1.files);

    let target = new.path().join("data");
    backup::restore(&made[2].0, &target).unwrap();
    let restored = self::engine(&target, None);
    let content = restored.filestore().get(&first).await.unwrap().unwrap();
    assert_eq!(content, b"The first note");
    assert!(restored.db().verify_audit_chain().unwrap().valid);
    // Older backups do not change when files are shared with newer ones.
    fs::remove_dir_all(&made[0].0).unwrap();
    assert!(backup::verify(&made[2].0).unwrap().1.is_empty());
}

#[tokio::test]
async fn damage_is_found_and_never_restored() {
    let (data, backups) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let engine = engine(data.path(), None);
    let note = scan(&engine, "A note").await;
    let fresh = |n: usize| {
        let root = backups.path().join(n.to_string());
        backup::create(data.path(), &root).unwrap().0
    };
    type Damage<'a> = Box<dyn Fn(&Path) + 'a>;
    let damage: [(&str, Damage); 6] = [
        (
            "is damaged",
            Box::new(|b: &Path| fs::write(stored(b, &note), "Another").unwrap()),
        ),
        (
            "is missing",
            Box::new(|b: &Path| fs::remove_file(stored(b, &note)).unwrap()),
        ),
        (
            "gantry.db is damaged",
            Box::new(|b: &Path| {
                let mut db = fs::read(b.join("gantry.db")).unwrap();
                let middle = db.len() / 2;
                db[middle] ^= 0xff;
                fs::write(b.join("gantry.db"), db).unwrap();
            }),
        ),
        (
            "SHA256SUMS has been changed",
            Box::new(|b: &Path| {
                let sums = fs::read_to_string(b.join("SHA256SUMS")).unwrap();
                let fewer: Vec<&str> = sums.lines().skip(1).collect();
                fs::write(b.join("SHA256SUMS"), fewer.join("\n") + "\n").unwrap();
            }),
        ),
        (
            "not part of the backup",
            Box::new(|b: &Path| {
                fs::write(b.join("filestore/extra"), "x").unwrap();
            }),
        ),
        (
            "altered",
            Box::new(|b: &Path| {
                // Somebody who can also write new digests is found by the audit log.
                let db = rusqlite::Connection::open(b.join("gantry.db")).unwrap();
                db.execute_batch("DROP TRIGGER IF EXISTS trg_audit_log_no_update; DROP TRIGGER IF EXISTS trg_audit_log_no_delete;").unwrap();
                for name in db
                .prepare("SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'audit_log'")
                .unwrap()
                .query_map([], |r| r.get::<_, String>(0))
                .unwrap()
                .flatten()
                .collect::<Vec<_>>()
            {
                db.execute_batch(&format!("DROP TRIGGER \"{name}\"")).unwrap();
            }
                db.execute("UPDATE audit_log SET actor = 'somebody else'", [])
                    .unwrap();
                drop(db);
                rewrite_sums(b);
            }),
        ),
    ];
    engine
        .db()
        .append_audit_log("jo", "test", "x", "success", serde_json::json!({}))
        .unwrap();
    for (n, (expected, damage)) in damage.iter().enumerate() {
        let directory = fresh(n);
        damage(&directory);
        let (_, problems) = backup::verify(&directory).unwrap();
        assert!(
            problems.iter().any(|p| p.contains(expected)),
            "{expected}: {problems:?}"
        );
        let target = backups.path().join(format!("restored-{n}"));
        assert!(backup::restore(&directory, &target).is_err());
        assert!(!target.exists(), "{expected}");
    }

    // Nothing is overwritten, but the keys may be there already.
    let directory = fresh(100);
    let target = backups.path().join("restored");
    fs::create_dir(&target).unwrap();
    fs::write(target.join("gantry.master.key"), "key").unwrap();
    let connectors = target.join("connectors");
    fs::create_dir(&connectors).unwrap();
    fs::write(connectors.join("waiting.pdf"), "x").unwrap();
    assert!(backup::restore(&directory, &target).is_err());
    fs::remove_file(connectors.join("waiting.pdf")).unwrap();
    fs::create_dir(target.join("filestore")).unwrap();
    // So may the empty directories of a new volume.
    backup::restore(&directory, &target).unwrap();
    let err = backup::restore(&directory, &target).unwrap_err();
    assert!(err.to_string().contains("is not empty"), "{err:#}");
    let inside = data.path().join("backups");
    let err = backup::create(data.path(), &inside).unwrap_err();
    assert!(err.to_string().contains("inside"), "{err:#}");
}

/// As somebody would who wants a changed backup to pass.
fn rewrite_sums(backup: &Path) {
    let path = backup.join("SHA256SUMS");
    let sums = fs::read_to_string(&path).unwrap();
    let sums: String = sums
        .lines()
        .map(|line| {
            let (_, file) = line.split_once("  ").unwrap();
            let digest = hex::encode(Sha256::digest(fs::read(backup.join(file)).unwrap()));
            format!("{digest}  {file}\n")
        })
        .collect();
    fs::write(&path, &sums).unwrap();
    let path = backup.join("backup.json");
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    manifest["sums_sha256"] = hex::encode(Sha256::digest(sums)).into();
    fs::write(&path, manifest.to_string()).unwrap();
}

#[tokio::test]
async fn an_encrypted_backup_names_its_key_and_shows_no_content() {
    let (data, backups) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let cipher = AtRestCipher::from_env_or_file_with(data.path(), true, false)
        .unwrap()
        .unwrap();
    let engine = engine(data.path(), Some(cipher.clone()));
    // As at start-up.
    engine.db().verify_or_store_master_key(false).unwrap();
    let note = scan(&engine, "Nobody may read this in a backup").await;
    let (directory, manifest) = backup::create(data.path(), backups.path()).unwrap();
    assert_eq!(manifest.master_key_id.as_deref(), Some(cipher.key_id()));
    assert!(!directory.join("gantry.master.key").exists());
    let copy = fs::read(stored(&directory, &note)).unwrap();
    assert!(!copy.windows(6).any(|w| w == b"Nobody"));
    assert!(backup::verify(&directory).unwrap().1.is_empty());

    let target = backups.path().join("data");
    backup::restore(&directory, &target).unwrap();
    let restored = self::engine(&target, Some(cipher));
    let content = restored.filestore().get(&note).await.unwrap().unwrap();
    assert_eq!(content, b"Nobody may read this in a backup");
}

fn scheduled(data: &Path, folder: &Path, keep: usize) -> Arc<Backups> {
    let settings = BackupSettings {
        folder: folder.to_path_buf(),
        every_hours: 24,
        keep,
    };
    Arc::new(Backups::new(settings, data).unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn gantry_makes_backups_by_itself_and_deletes_old_ones() {
    let (data, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let folder = other.path().join("backups");
    let engine = engine(data.path(), None);
    let note = scan(&engine, "A note").await;
    let state = AppState::new(engine.clone(), false, None, 500);
    let old = |name: &str| folder.join(name);
    let names = || {
        let found = fs::read_dir(&folder).unwrap();
        let mut names: Vec<String> = found
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    };
    let in_the_log = || {
        let (entries, _) = engine
            .db()
            .list_audit_logs(1, 0, Some("backup.make"))
            .unwrap();
        (entries[0].outcome.clone(), entries[0].detail.clone())
    };

    let backups = scheduled(data.path(), &folder, 2);
    assert!(backups.status().last.is_none());
    assert!(back_up(&state, &backups).await);
    let first = backups.status().last.unwrap();
    let (outcome, detail) = in_the_log();
    assert_eq!(
        (outcome.as_str(), &detail["is_checked"]),
        ("success", &true.into())
    );
    assert_eq!(detail["sums_sha256"].as_str().unwrap().len(), 64);
    // Two that are older, one that was never completed, and things that are not backups.
    for name in ["gantry-20200101T000000Z", "gantry-20210101T000000Z"] {
        fs::rename(old(&first.name), old(name)).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        assert!(backup::create(data.path(), &folder).is_ok());
        let made = names();
        fs::rename(old(made.last().unwrap()), old(&first.name)).unwrap();
    }
    for name in [
        ".gantry-20200102T000000Z.partial",
        "gantry-notes",
        "gantry-20190101T000000Z",
    ] {
        fs::create_dir(old(name)).unwrap();
        fs::write(old(name).join("a file"), "x").unwrap();
    }
    assert_eq!(names().len(), 6);
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert!(back_up(&state, &backups).await);
    let second = backups.status().last.unwrap();
    let left = [
        "gantry-20190101T000000Z",
        &first.name,
        &second.name,
        "gantry-notes",
    ];
    assert_eq!(names(), left);
    let deleted = ["gantry-20200101T000000Z", "gantry-20210101T000000Z"];
    assert_eq!(in_the_log().1["deleted"], serde_json::json!(deleted));

    // Backups share files that did not change, so one that is damaged would be in all that follow.
    fs::write(stored(&old(&second.name), &note), "B note").unwrap();
    let backups = scheduled(data.path(), &folder, 2);
    assert_eq!(backups.status().last.unwrap().name, second.name);
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert!(!back_up(&state, &backups).await);
    let problem = backups.status().problem.unwrap();
    assert!(problem.contains("is damaged"), "{problem}");
    assert_eq!(names(), left, "it neither stays nor pushes out another");
    assert_eq!(in_the_log().0, "failure");
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert!(back_up(&state, &backups).await);
    let status = backups.status();
    assert!(status.problem.is_none() && !status.is_running);
    let newest = status.last.unwrap().name;
    let whole = backup::verify(&old(&newest)).unwrap().1;
    assert_eq!(whole, [""; 0]);

    // Somebody makes room, and later makes one with the command.
    fs::remove_dir_all(old(&newest)).unwrap();
    backups.look_what_is_there();
    assert_eq!(backups.status().last.unwrap().name, second.name);
    for name in names() {
        fs::remove_dir_all(old(&name)).unwrap();
    }
    backups.look_what_is_there();
    assert!(backups.status().last.is_none());
    let (by_hand, _) = backup::create(data.path(), &folder).unwrap();
    backups.look_what_is_there();
    let name = by_hand.file_name().unwrap().to_str().unwrap();
    assert_eq!(backups.status().last.unwrap().name, name);
    // The clock was wrong once. That one must not make the next backup due every minute.
    let later = old("gantry-20990101T000000Z");
    fs::rename(&by_hand, &later).unwrap();
    let manifest = later.join("backup.json");
    let mut content: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest).unwrap()).unwrap();
    content["created_at"] = "2099-01-01T00:00:00Z".into();
    fs::write(&manifest, content.to_string()).unwrap();
    backups.look_what_is_there();
    assert!(backups.status().last.is_none());
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert!(back_up(&state, &backups).await);
    let made = backups.status().last.unwrap().name;
    backups.look_what_is_there();
    assert_eq!(backups.status().last.unwrap().name, made);

    let inside = BackupSettings {
        folder: data.path().join("backups"),
        every_hours: 24,
        keep: 2,
    };
    assert!(Backups::new(inside, data.path()).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn administrators_get_a_mail_when_a_backup_fails_and_when_it_works_again() {
    let (address, mails) = mail_server().await;
    std::env::set_var("GANTRY_NOTIFY_SMTP_ADDR", address);
    let (data, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let engine = engine(data.path(), None);
    for (name, is_admin) in [("ada", true), ("jo", false)] {
        let user = serde_json::json!({
            "username": name, "name": name, "email": format!("{name}@example.org"),
            "classification": "TLP:CLEAR", "roles": ["user"], "is_admin": is_admin, "is_active": true,
            "created": chrono::Utc::now(),
        });
        engine
            .db()
            .put_user(&serde_json::from_value(user).unwrap())
            .unwrap();
    }
    let state = AppState::new(engine, false, None, 500);
    // A file is where the folder has to be.
    let folder = other.path().join("backups");
    fs::write(&folder, "in the way").unwrap();
    let backups = scheduled(data.path(), &folder, 2);
    let subjects = async |count: usize| {
        for _ in 0..200 {
            if mails.lock().unwrap().len() >= count {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        let mails = mails.lock().unwrap();
        let subject = |text: &str| {
            text.lines()
                .find(|l| l.starts_with("Subject:"))
                .unwrap()
                .to_string()
        };
        let found: Vec<_> = mails
            .iter()
            .map(|(to, text)| (to.clone(), subject(text)))
            .collect();
        found
    };
    assert!(!back_up(&state, &backups).await);
    assert!(
        !back_up(&state, &backups).await,
        "only the first one is news"
    );
    let first = (
        "ada@example.org".to_string(),
        "Subject: [Gantry] Backup failed [TLP:CLEAR]".to_string(),
    );
    assert_eq!(subjects(1).await, std::slice::from_ref(&first));
    fs::remove_file(&folder).unwrap();
    assert!(back_up(&state, &backups).await);
    let second = (
        first.0.clone(),
        "Subject: [Gantry] Backups work again [TLP:CLEAR]".to_string(),
    );
    assert_eq!(subjects(2).await, [first, second]);
}
