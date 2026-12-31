//! What a database looks like after months: most transfers are over, and somebody sends the next one all the same.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use chrono::Utc;
use gantry_models::TransferQuarantineItem;
use gantry_store::{BlobStore, Storage};
use serde_json::{json, Value};

fn storage(dir: &std::path::Path) -> Storage {
    Storage::open(dir, Default::default()).unwrap()
}

fn put(storage: &Storage, id: &str, sha256: &str, more: Value) {
    let mut item = json!({
        "id": id, "filename": format!("{id}.txt"), "sha256": sha256, "submitter": "maya",
        "status": "approved_released", "direction": "lateral", "policy_name": "external-exchange",
        "classification": "TLP:CLEAR", "target_classification": "TLP:CLEAR", "approvals": [],
    });
    for (field, value) in more.as_object().unwrap() {
        item[field] = value.clone();
    }
    let item: TransferQuarantineItem = serde_json::from_value(item).unwrap();
    storage.db.put_quarantine_item(&item).unwrap();
}

async fn blob(storage: &Storage, content: &str) -> String {
    use sha2::{Digest, Sha256};
    let sha256 = hex::encode(Sha256::digest(content));
    storage
        .filestore
        .put(&sha256, content.as_bytes())
        .await
        .unwrap();
    sha256
}

const LONG_AGO: &str = "2020-01-01T00:00:00Z";

/// Gantry looked through all transfers for each one that was over, every minute, and nobody could write meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn the_clean_up_does_not_keep_people_from_working_after_months() {
    let dir = tempfile::tempdir().unwrap();
    let storage = storage(dir.path());
    let new = blob(&storage, "just over").await;
    let disk = rusqlite::Connection::open(dir.path().join("gantry.db")).unwrap();
    put(&storage, "first", &new, json!({ "expires_at": LONG_AGO }));
    // As if thousands had been sent and ended since.
    disk.execute_batch(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 6000)
         INSERT INTO transfer_quarantine (id, status, submitter, classification, created_at, updated_at, expires_at, data)
         SELECT 'tx-' || i, IIF(i % 2, 'expired', 'approved_released'), submitter, classification, created_at, updated_at,
             IIF(i % 2, expires_at, NULL),
             json_set(data, '$.id', 'tx-' || i, '$.sha256', printf('%064x', i), '$.expires_at', NULL,
                 '$.gatekeeper_summary', json_object('stages', hex(zeroblob(2000))))
         FROM transfer_quarantine, n WHERE id = 'first'",
    )
    .unwrap();
    storage.filestore.forget_recent_puts();

    static IS_OVER: AtomicBool = AtomicBool::new(false);
    let db = storage.db.clone();
    let writer = std::thread::spawn(move || {
        let mut longest = Duration::ZERO;
        while !IS_OVER.load(Ordering::Relaxed) {
            let began = Instant::now();
            db.append_audit_log("maya", "transfer.submit", "x", "success", json!({}))
                .unwrap();
            longest = longest.max(began.elapsed());
            std::thread::sleep(Duration::from_millis(5));
        }
        longest
    });
    let began = Instant::now();
    let report = storage.purge_expired(Utc::now()).await.unwrap();
    let took = began.elapsed();
    IS_OVER.store(true, Ordering::Relaxed);
    let longest = writer.join().unwrap();
    assert_eq!(report.expired_file_sha256s, std::slice::from_ref(&new));
    assert!(!storage.filestore.exists(&new).await.unwrap());
    // A look at each of them by itself took minutes here. Another check can keep this computer busy.
    assert!(took < Duration::from_secs(20), "{took:?}");
    assert!(longest < Duration::from_secs(4), "{longest:?}");
}

/// Each took the longer the more had been released, and hundreds end in the same minute.
#[tokio::test]
async fn ending_the_links_of_many_transfers_takes_no_time() {
    let dir = tempfile::tempdir().unwrap();
    let storage = storage(dir.path());
    let new = blob(&storage, "released").await;
    put(&storage, "first", &new, json!({}));
    let disk = rusqlite::Connection::open(dir.path().join("gantry.db")).unwrap();
    disk.execute_batch(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 5000)
         INSERT INTO transfer_quarantine (id, status, submitter, classification, created_at, updated_at, expires_at, data)
         SELECT 'tx-' || i, status, submitter, classification, created_at, updated_at, NULL,
             json_set(data, '$.id', 'tx-' || i, '$.sha256', printf('%064x', i),
                 '$.gatekeeper_summary', json_object('stages', hex(zeroblob(2000))))
         FROM transfer_quarantine, n WHERE id = 'first'",
    )
    .unwrap();
    // Somebody shared a file without a transfer, so each has to be compared with it.
    let share = json!({ "id": "s", "token_hash": "s", "entity_name": "Pilots", "mode": "read_only", "file_sha256": new,
        "classification": "TLP:CLEAR", "created_by": "tom", "created_at": Utc::now(),
        "expires_at": Utc::now() + chrono::Duration::days(1) });
    let mut share: gantry_models::ExternalShare = serde_json::from_value(share).unwrap();
    share.token_hash = "s".to_string();
    storage.db.put_external_share(&share).unwrap();
    let began = Instant::now();
    for i in 1..=400 {
        let ended = storage
            .db
            .revoke_shares_of(&format!("tx-{i}"), true, "it is over")
            .unwrap();
        assert!(ended.is_empty());
    }
    assert!(
        began.elapsed() < Duration::from_secs(5),
        "{:?}",
        began.elapsed()
    );
    // The one that has to end still does.
    let ended = storage
        .db
        .revoke_shares_of("first", true, "it is over")
        .unwrap();
    assert_eq!(ended.len(), 1);
}

/// Whatever is still needed for anything stays.
#[tokio::test]
async fn only_files_that_nothing_needs_are_deleted() {
    let dir = tempfile::tempdir().unwrap();
    let storage = storage(dir.path());
    let now = Utc::now();
    let ago = |days: i64| (now - chrono::Duration::days(days)).to_rfc3339();
    let rejected = |at: &str| {
        json!({ "status": "rejected", "created_at": at, "updated_at": at,
            "approvals": [{ "reviewer": "tom", "action": "reject", "decided_at": at }] })
    };
    let mail = |state: &str| {
        json!({ "message_sha256": "", "sender": "a@example.test", "recipients": [], "part": gantry_models::HeldPart::default(),
            "delivery": { "state": state, "at": LONG_AGO, "tries": 1 } })
    };
    let (yesterday, long_ago) = (ago(1), ago(30));
    let cases = [
        ("open", json!({}), true),
        (
            "open until tomorrow",
            json!({ "expires_at": ago(-1) }),
            true,
        ),
        ("over", json!({ "expires_at": yesterday }), false),
        ("expired", json!({ "status": "expired" }), false),
        ("rejected yesterday", rejected(&yesterday), true),
        ("rejected long ago", rejected(&long_ago), false),
        // Gantry refused it by itself, so nobody can put it back.
        ("refused", json!({ "status": "rejected" }), false),
    ];
    let mut expected = Vec::new();
    for (name, more, stays) in cases {
        let (file, copy) = (
            blob(&storage, name).await,
            blob(&storage, &format!("clean {name}")).await,
        );
        let mut more = more;
        more["clean_sha256"] = json!(copy);
        put(&storage, name, &file, more);
        expected.extend([
            (name.to_string(), file, stays),
            (format!("clean {name}"), copy, stays),
        ]);
    }
    for (state, stays) in [("waiting", true), ("failed", true), ("delivered", false)] {
        let (file, message) = (
            blob(&storage, state).await,
            blob(&storage, &format!("mail {state}")).await,
        );
        let mut mail = mail(state);
        mail["message_sha256"] = json!(message);
        put(&storage, state, &file, json!({ "mail": mail }));
        expected.extend([
            (state.to_string(), file, true),
            (format!("mail {state}"), message, stays),
        ]);
    }
    // The same file twice: once over, and once still open. Its checksum is written in another way there.
    let twice = blob(&storage, "twice").await;
    put(
        &storage,
        "twice, over",
        &twice,
        json!({ "status": "expired" }),
    );
    put(&storage, "twice, open", &twice.to_uppercase(), json!({}));
    expected.push(("twice".to_string(), twice, true));
    for (name, ends, stays) in [
        ("shared", ago(-1), true),
        ("was shared", yesterday.clone(), false),
    ] {
        let file = blob(&storage, name).await;
        put(&storage, name, &file, json!({ "status": "expired" }));
        let share = json!({ "id": name, "token_hash": name, "entity_name": "Pilots", "mode": "read_only", "file_sha256": file,
            "classification": "TLP:CLEAR", "created_by": "tom", "created_at": long_ago, "expires_at": ends });
        let mut share: gantry_models::ExternalShare = serde_json::from_value(share).unwrap();
        share.token_hash = name.to_string();
        storage.db.put_external_share(&share).unwrap();
        expected.push((name.to_string(), file, stays));
    }

    storage.filestore.forget_recent_puts();
    // Twice, as every minute.
    for _ in 0..2 {
        storage.purge_expired(now).await.unwrap();
        for (name, sha256, stays) in &expected {
            assert_eq!(
                storage.filestore.exists(sha256).await.unwrap(),
                *stays,
                "{name}"
            );
            assert_eq!(
                storage.db.is_blob_referenced(sha256).unwrap(),
                *stays,
                "{name}"
            );
        }
    }
}
