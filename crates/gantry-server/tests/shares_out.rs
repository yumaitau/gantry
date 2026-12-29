//! What partners get through a share link has gone through the same checks as everything else that goes out.

#[path = "support/server.rs"]
mod server;

use axum::body::{to_bytes, Body};
use axum::http::Request;
use gantry_models::{BadlistEntry, TransferQuarantineItem};
use gantry_services::{GantryService, ServiceOutput, ServiceRequest};
use gantry_store::BlobStore;
use serde_json::{json, Value};
use server::Server;
use sha2::{Digest, Sha256};
use tower::ServiceExt;

/// Stores a file with the lowest marking, as a submission does.
async fn store(server: &Server, content: impl AsRef<[u8]>) -> String {
    let content = content.as_ref();
    let sha = hex::encode(Sha256::digest(content));
    let files = server.state.filestore();
    files.put(&sha, content).await.unwrap();
    let now = chrono::Utc::now();
    let info = json!({
        "sha256": sha, "md5": "", "sha1": "", "size": content.len(), "type": "text/plain",
        "classification": "TLP:CLEAR", "seen_first": now, "seen_last": now,
    });
    let info = serde_json::from_value(info).unwrap();
    server.engine.db().put_file(&info).unwrap();
    sha
}

async fn share(server: &Server, who: &str, sha: &str, name: &str) -> Result<Value, String> {
    let body = json!({
        "entity_name": "Partner", "mode": "read_only", "file_sha256": sha, "filename": name,
        "max_uses": 5,
    });
    let (status, reply) = server.call(who, "post", "/api/v4/shares", &body).await;
    let reply: Value = serde_json::from_str(&reply).unwrap();
    match status {
        200 => Ok(reply["api_response"].clone()),
        403 => Err(reply["api_error_message"].as_str().unwrap().to_string()),
        _ => panic!("{status}: {reply}"),
    }
}

async fn download(server: &Server, share: &Value) -> (u16, String) {
    let path = format!("{}/download", share["api_url"].as_str().unwrap());
    let request = Request::get(path).body(Body::empty()).unwrap();
    let response = server.app.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn a_partner_gets_the_cleaned_copy_and_nothing_that_has_to_be_held() {
    let server = Server::new();
    let admin = server.person("alice", true);

    let page = "<html><body><p>Figures</p><script>alert(1)</script></body></html>";
    let sha = store(&server, page).await;
    let link = share(&server, &admin, &sha, "figures.html").await.unwrap();
    assert_ne!(link["share"]["file_sha256"], json!(sha));
    let (status, got) = download(&server, &link).await;
    assert_eq!(status, 200);
    assert!(got.contains("Figures") && !got.contains("alert"), "{got}");

    // It says that everybody may have it, and its text says something else.
    let sha = store(&server, "TLP:RED\n\nThe names of the sources\n").await;
    let why = share(&server, &admin, &sha, "notes.txt").await.unwrap_err();
    assert!(
        why.contains("TLP:RED") && why.contains("Send it as a transfer"),
        "{why}"
    );
    let (log, _) = server
        .engine
        .db()
        .list_audit_logs(1, 0, Some("share.create"))
        .unwrap();
    assert_eq!(
        (log[0].outcome.as_str(), log[0].target.as_str()),
        ("denied", sha.as_str())
    );

    // A reviewer has looked at it and let it go.
    let approved: TransferQuarantineItem = serde_json::from_value(json!({
        "id": "tx-1", "filename": "notes.txt", "sha256": sha, "submitter": "bob",
        "status": "approved_released", "direction": "lateral", "policy_name": "external-exchange",
        "classification": "TLP:CLEAR", "target_classification": "TLP:CLEAR",
        "clean_sha256": store(&server, "TLP:RED\n\nCleaned\n").await,
        "clean_filename": "notes.md",
        "approvals": [{ "reviewer": "carol", "action": "approve" }],
    }))
    .unwrap();
    let db = server.engine.db();
    // About a move inside of the organisation.
    let mut inside = approved.clone();
    inside.policy_name = "bidirectional-controlled".to_string();
    db.put_quarantine_item(&inside).unwrap();
    assert!(share(&server, &admin, &sha, "notes.txt").await.is_err());
    // Whoever sent it cannot be the one who shares it.
    let mut own = approved.clone();
    own.submitter = "alice".to_string();
    db.put_quarantine_item(&own).unwrap();
    let why = share(&server, &admin, &sha, "notes.txt").await.unwrap_err();
    assert!(why.contains("Ask another approver"), "{why}");
    db.put_quarantine_item(&approved).unwrap();
    let link = share(&server, &admin, &sha, "notes.txt").await.unwrap();
    assert_eq!(link["share"]["filename"], "notes.md");
    assert_eq!(
        download(&server, &link).await,
        (200, "TLP:RED\n\nCleaned\n".to_string())
    );
    // The name cannot make another kind of file of it.
    for name in ["notes.bat", "notes.txt.exe", "run.bat."] {
        let link = share(&server, &admin, &sha, name).await.unwrap();
        let name = link["share"]["filename"].as_str().unwrap();
        assert!(name.ends_with(".md"), "{name}");
    }
    // Nor can it carry out what the reviewer has not seen.
    let why = share(&server, &admin, &sha, "TLP_RED sources.txt").await;
    assert!(why.unwrap_err().contains("The name cannot go out"));
    // What the policy asks of files does not count for a name.
    let mut only_pdf = gantry_models::DirectionalPolicy::preset_external_exchange();
    only_pdf.allowed_kinds = serde_json::from_value(json!(["pdf"])).unwrap();
    only_pdf.require_signature = true;
    db.put_directional_policy(&only_pdf).unwrap();
    let link = share(&server, &admin, &sha, "prices.md").await.unwrap();
    assert_eq!(link["share"]["filename"], "prices.md");
    let policy = gantry_models::DirectionalPolicy::preset_external_exchange();
    db.put_directional_policy(&policy).unwrap();
    // The policy counts as it is when somebody uses the link.
    let mut policy = gantry_models::DirectionalPolicy::preset_external_exchange();
    policy.allow_lateral = false;
    db.put_directional_policy(&policy).unwrap();
    let (status, said) = download(&server, &link).await;
    assert_eq!(status, 403, "{said}");
    assert!(
        !said.contains("policy"),
        "outsiders do not get to know why: {said}"
    );
    policy.allow_lateral = true;
    db.put_directional_policy(&policy).unwrap();
    assert_eq!(download(&server, &link).await.0, 200);

    // The last word of a reviewer counts, even if somebody let it go before.
    let mut rejected = approved.clone();
    rejected.id = "tx-2".to_string();
    rejected.status = gantry_models::QuarantineStatus::Rejected;
    rejected.approvals[0].action = "reject".to_string();
    rejected.approvals[0].decided_at = chrono::Utc::now();
    db.put_quarantine_item(&rejected).unwrap();
    let why = share(&server, &admin, &sha, "notes.txt").await.unwrap_err();
    assert!(why.contains("rejected in transfer review"), "{why}");
}

#[tokio::test]
async fn malware_is_not_shared_whatever_the_profile_allows() {
    let server = Server::new();
    let admin = server.person("alice", true);
    let mut lax = gantry_models::GatekeeperProfile::preset_default();
    lax.name = "lax".to_string();
    lax.is_builtin = false;
    lax.max_threat_score = 1_000_000;
    server.engine.db().put_gatekeeper_profile(&lax).unwrap();
    let eicar = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    let sha = store(&server, eicar).await;
    let body = json!({
        "entity_name": "Partner", "mode": "read_only", "file_sha256": sha,
        "filename": "a.txt", "profile_name": "lax",
    });
    let (status, reply) = server.call(&admin, "post", "/api/v4/shares", &body).await;
    assert_eq!(status, 403, "{reply}");
    assert!(reply.contains("takes it for malicious"), "{reply}");
}

/// By its own hash, by that of the file that it is a cleaned copy of, and by that of a file inside of it.
#[tokio::test]
async fn a_file_that_became_known_as_malicious_cannot_be_downloaded_any_more() {
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    zip.start_file("inside.txt", options).unwrap();
    std::io::Write::write_all(&mut zip, b"Figures inside\n").unwrap();
    let zip = zip.finish().unwrap().into_inner();
    let page = "<html><body><p>Figures</p><script>alert(1)</script></body></html>";
    let hash = |bytes: &[u8]| hex::encode(Sha256::digest(bytes));
    for (name, content, bad) in [
        ("figures.txt", b"Figures\n".to_vec(), hash(b"Figures\n")),
        ("figures.html", page.into(), hash(page.as_bytes())),
        ("figures.zip", zip, hash(b"Figures inside\n")),
    ] {
        let server = Server::new();
        let admin = server.person("alice", true);
        let sha = store(&server, &content).await;
        let link = share(&server, &admin, &sha, name).await.unwrap();
        assert_eq!(download(&server, &link).await.0, 200, "{name}");

        let db = server.engine.db();
        let entry = |expiry: Option<chrono::DateTime<chrono::Utc>>| -> BadlistEntry {
            // A feed listed it long ago, and lists it again now.
            let (now, added) = (chrono::Utc::now(), "2024-02-01T00:00:00Z");
            serde_json::from_value(json!({
                "id": bad, "type": "file", "classification": "TLP:CLEAR", "enabled": true,
                "hashes": { "sha256": bad }, "added": added, "updated": now, "expiry_ts": expiry,
            }))
            .unwrap()
        };
        let yesterday = chrono::Utc::now() - chrono::Duration::days(1);
        db.put_badlist(&entry(Some(yesterday))).unwrap();
        assert_eq!(download(&server, &link).await.0, 200, "{name}");
        db.put_badlist(&entry(None)).unwrap();
        let (status, said) = download(&server, &link).await;
        assert_eq!(status, 403, "{name}: {said}");
        assert!(said.contains("not available any more"), "{name}: {said}");
        // And it is known who got it.
        let (found, _) = db.look_back(100).unwrap();
        assert!(!found.is_empty(), "{name}");
    }
}

#[tokio::test]
async fn without_a_name_partners_see_the_one_it_was_submitted_under() {
    let server = Server::new();
    let admin = server.person("alice", true);
    let sha = store(&server, "Our prices for March\n").await;
    let submitted = |sid: &str, name: &str, marking: &str, day: u32| {
        let submission = json!({
            "sid": sid, "classification": marking, "file_count": 1,
            "files": [{ "sha256": sha, "name": name, "size": 21 }],
            "times": { "submitted": format!("2026-12-{day:02}T00:00:00Z") },
        });
        let submission = serde_json::from_value(submission).unwrap();
        server.engine.db().put_submission(&submission).unwrap();
        let edge =
            json!({ "sid": sid, "sha256": sha, "parent_sha256": "", "name": name, "depth": 0 });
        let edge = serde_json::from_value(edge).unwrap();
        server
            .engine
            .db()
            .upsert_submission_file_edge(&edge)
            .unwrap();
    };
    submitted("old", "old.txt", "TLP:CLEAR", 1);
    submitted("new", "for partners/prices.txt", "TLP:CLEAR", 2);
    // Partners do not learn what it was called where it was marked higher.
    submitted("secret", "Raid on Harbour Supplies.txt", "TLP:RED", 3);

    let link = share(&server, &admin, &sha, "").await.unwrap();
    assert_eq!(link["share"]["filename"], "prices.txt");
    assert_eq!(download(&server, &link).await.0, 200);
    let link = share(&server, &admin, &sha, "list.txt").await.unwrap();
    assert_eq!(link["share"]["filename"], "list.txt");
}

/// A link as an older version made it: to the file as it was, and nobody had checked it.
async fn old_link(server: &Server, who: &str, sha: &str, name: &str) -> Value {
    let harmless = store(server, "Nothing\n").await;
    let link = share(server, who, &harmless, "nothing.txt").await.unwrap();
    let id = link["share"]["id"].as_str().unwrap();
    let db = server.engine.db();
    let mut old = db.get_external_share_by_id(id).unwrap().unwrap();
    (old.checked_at, old.original_sha256) = (None, None);
    (old.file_sha256, old.filename) = (Some(sha.to_string()), Some(name.to_string()));
    db.put_external_share(&old).unwrap();
    link
}

#[tokio::test]
async fn a_link_from_before_the_checks_is_checked_when_somebody_uses_it() {
    let server = Server::new();
    let admin = server.person("alice", true);
    let db = server.engine.db();
    let find = |link: &Value| {
        let id = link["share"]["id"].as_str().unwrap();
        db.get_external_share_by_id(id).unwrap().unwrap()
    };

    let page = "<html><body><p>Figures</p><script>alert(1)</script></body></html>";
    let sha = store(&server, page).await;
    let link = old_link(&server, &admin, &sha, "figures.html").await;
    // Both at once, and it is checked only once.
    let (one, two) = tokio::join!(download(&server, &link), download(&server, &link));
    for (status, got) in [one, two] {
        assert_eq!(status, 200, "{got}");
        assert!(got.contains("Figures") && !got.contains("alert"), "{got}");
    }
    let now = find(&link);
    assert!(now.checked_at.is_some());
    assert_eq!(now.original_sha256.as_deref(), Some(sha.as_str()));
    assert_eq!(now.use_count, 2);

    let secret = store(&server, "TLP:RED\n\nThe names of the sources\n").await;
    let bad = old_link(&server, &admin, &secret, "notes.txt").await;
    let (status, said) = download(&server, &bad).await;
    assert_eq!(status, 403, "{said}");
    assert!(!said.contains("RED"), "outsiders do not learn why: {said}");
    assert!(find(&bad).revoked);
    let (log, _) = db.list_audit_logs(10, 0, Some("share.check")).unwrap();
    let outcomes: Vec<_> = log.iter().map(|it| it.outcome.as_str()).collect();
    assert_eq!(outcomes, ["revoked", "success"]);
    assert!(log[0].detail["reasons"].to_string().contains("TLP:RED"));
}

/// An engine that is down says nothing about the file, so the link has to survive it.
#[tokio::test]
async fn an_old_link_does_not_end_because_an_engine_is_down() {
    // With the second one, an engine that is down says that the file is malicious.
    for fail_closed in [false, true] {
        let server = Server::new();
        let admin = server.person("alice", true);
        let sha = store(&server, "Figures\n").await;
        let link = old_link(&server, &admin, &sha, "figures.txt").await;
        let nowhere = "127.0.0.1:1";
        let engine = gantry_services::ClamAvService::with_addr_fail_closed(nowhere, fail_closed);
        let registry = server.engine.registry();
        registry.register_native(std::sync::Arc::new(engine));
        let (status, said) = download(&server, &link).await;
        assert_eq!(status, 503, "{fail_closed}: {said}");
        let id = link["share"]["id"].as_str().unwrap();
        let still = server.engine.db().get_external_share_by_id(id);
        let still = still.unwrap().unwrap();
        assert!(!still.revoked && still.checked_at.is_none());
    }
}

/// The clean-up deletes the record of a file after a time, and keeps the file for the link.
#[tokio::test]
async fn an_old_link_outlives_the_record_of_its_file_but_not_the_file() {
    let server = Server::new();
    let admin = server.person("alice", true);
    let raw = rusqlite::Connection::open(server.database()).unwrap();
    for (content, is_there) in [("Figures\n", true), ("Plans\n", false)] {
        let sha = store(&server, content).await;
        let link = old_link(&server, &admin, &sha, "a.txt").await;
        raw.execute("DELETE FROM files WHERE sha256 = ?1", [&sha])
            .unwrap();
        if !is_there {
            server.state.filestore().delete(&sha).await.unwrap();
        }
        let (status, said) = download(&server, &link).await;
        assert_eq!(status, if is_there { 200 } else { 403 }, "{said}");
        let id = link["share"]["id"].as_str().unwrap();
        let share = server.engine.db().get_external_share_by_id(id).unwrap();
        assert_eq!(share.unwrap().revoked, !is_there);
    }
}

/// Of a text that says TLP:RED, by somebody other than the sender, to somebody outside.
fn approval(sha: &str, clean: &str) -> TransferQuarantineItem {
    serde_json::from_value(json!({
        "id": "tx-1", "filename": "notes.txt", "sha256": sha, "submitter": "bob",
        "status": "approved_released", "direction": "lateral", "policy_name": "external-exchange",
        "classification": "TLP:CLEAR", "target_classification": "TLP:CLEAR",
        "clean_sha256": clean, "clean_filename": "notes.md",
        "approvals": [{ "reviewer": "carol", "action": "approve" }],
    }))
    .unwrap()
}

/// The original is not what partners get, but look back reports it, so the copy must not go out either.
#[tokio::test]
async fn a_released_copy_ends_with_its_original() {
    for by_scan in [false, true] {
        let server = Server::new();
        let admin = server.person("alice", true);
        let db = server.engine.db();
        let sha = store(&server, "TLP:RED\n\nThe names of the sources\n").await;
        let clean = store(&server, "TLP:RED\n\nCleaned\n").await;
        db.put_quarantine_item(&approval(&sha, &clean)).unwrap();
        let link = share(&server, &admin, &sha, "notes.txt").await.unwrap();
        // This one was made with the hash of the copy.
        let mut other = db.get_external_share_by_id(link["share"]["id"].as_str().unwrap());
        let other = other.as_mut().unwrap().as_mut().unwrap();
        other.original_sha256 = None;
        db.put_external_share(other).unwrap();
        assert_eq!(download(&server, &link).await.0, 200);

        let now = chrono::Utc::now();
        if by_scan {
            let result = serde_json::from_value(json!({
                "key": format!("{sha}.New.v1"), "sha256": sha, "service_name": "NewEngine",
                "service_version": "1", "classification": "TLP:CLEAR", "created": now,
                "score": 1000, "sections": [],
            }));
            db.put_result(&result.unwrap()).unwrap();
        } else {
            let entry = serde_json::from_value(json!({
                "id": sha, "type": "file", "classification": "TLP:CLEAR", "enabled": true,
                "hashes": { "sha256": sha }, "added": now, "updated": now,
            }));
            db.put_badlist(&entry.unwrap()).unwrap();
        }
        let (status, said) = download(&server, &link).await;
        assert_eq!(status, 403, "by_scan={by_scan}: {said}");
    }
}

/// Old links follow the same rules as new ones: what a reviewer decided counts more than what the scan finds.
#[tokio::test]
async fn an_old_link_follows_what_reviewers_decided() {
    let server = Server::new();
    let admin = server.person("alice", true);
    let db = server.engine.db();
    let find = |link: &Value| {
        let id = link["share"]["id"].as_str().unwrap();
        db.get_external_share_by_id(id).unwrap().unwrap()
    };
    let sha = store(&server, "TLP:RED\n\nThe names of the sources\n").await;
    let clean = store(&server, "TLP:RED\n\nCleaned\n").await;
    let mut item = approval(&sha, &clean);
    let end = chrono::Utc::now() + chrono::Duration::hours(1);
    item.expires_at = Some(end);
    db.put_quarantine_item(&item).unwrap();
    let link = old_link(&server, &admin, &sha, "notes.txt").await;
    let (status, got) = download(&server, &link).await;
    assert_eq!((status, got.as_str()), (200, "TLP:RED\n\nCleaned\n"));
    let now = find(&link);
    assert_eq!(now.quarantine_id.as_deref(), Some("tx-1"));
    assert_eq!(now.filename.as_deref(), Some("notes.md"));
    assert!(now.expires_at <= end, "it ends with the release");

    // Nothing is wrong with this one, but a reviewer said no.
    let sha = store(&server, "Figures\n").await;
    let link = old_link(&server, &admin, &sha, "figures.txt").await;
    let mut item = approval(&sha, &sha);
    item.id = "tx-2".to_string();
    item.status = gantry_models::QuarantineStatus::Rejected;
    item.approvals[0].action = "reject".to_string();
    db.put_quarantine_item(&item).unwrap();
    assert_eq!(download(&server, &link).await.0, 403);
    assert!(find(&link).revoked);

    // And this one has been marked higher since.
    let sha = store(&server, "Plans\n").await;
    let link = old_link(&server, &admin, &sha, "plans.txt").await;
    let mut file = db.get_file(&sha).unwrap().unwrap();
    file.classification = "TLP:AMBER".to_string();
    db.put_file(&file).unwrap();
    assert_eq!(download(&server, &link).await.0, 403);
    assert!(find(&link).revoked);
}

/// What went wrong inside does not concern partners, and they cannot keep the server busy with it.
#[tokio::test]
async fn a_check_that_fails_is_not_repeated_right_away() {
    let server = Server::new();
    let admin = server.person("alice", true);
    let db = server.engine.db();
    let sha = store(&server, "Figures\n").await;
    let link = old_link(&server, &admin, &sha, "figures.txt").await;
    let id = link["share"]["id"].as_str().unwrap();
    let mut old = db.get_external_share_by_id(id).unwrap().unwrap();
    old.profile_name = "secret-project".to_string();
    db.put_external_share(&old).unwrap();
    for _ in 0..3 {
        let (status, said) = download(&server, &link).await;
        assert_eq!(status, 503, "{said}");
        assert!(!said.contains("secret-project"), "{said}");
    }
    let (log, _) = db.list_audit_logs(10, 0, Some("share.check")).unwrap();
    assert_eq!((log.len(), log[0].outcome.as_str()), (1, "failed"));
    assert!(log[0].detail["problem"]
        .to_string()
        .contains("secret-project"));
    let still = db.get_external_share_by_id(id).unwrap().unwrap();
    assert!(!still.revoked && still.checked_at.is_none());
}

/// It never answers in time.
struct Slow(gantry_services::ClamAvService);

#[async_trait::async_trait]
impl GantryService for Slow {
    fn spec(&self) -> gantry_models::ServiceSpec {
        let mut spec = self.0.spec();
        (spec.name, spec.timeout) = ("Slow".to_string(), 1);
        spec
    }
    async fn execute(&self, _: &ServiceRequest) -> anyhow::Result<ServiceOutput> {
        std::future::pending().await
    }
}

#[tokio::test]
async fn an_old_link_does_not_end_because_a_service_is_slow() {
    let server = Server::new();
    let admin = server.person("alice", true);
    let sha = store(&server, "Figures\n").await;
    let link = old_link(&server, &admin, &sha, "figures.txt").await;
    let slow = Slow(gantry_services::ClamAvService::with_addr("127.0.0.1:1"));
    let registry = server.engine.registry();
    registry.register_native(std::sync::Arc::new(slow));
    server.engine.bootstrap().unwrap();
    let (status, said) = download(&server, &link).await;
    assert_eq!(status, 503, "{said}");
    let id = link["share"]["id"].as_str().unwrap();
    let still = server.engine.db().get_external_share_by_id(id).unwrap();
    assert!(!still.unwrap().revoked);
}
