//! What partners get through a share link has gone through the same checks as everything else that goes out.

#[path = "support/server.rs"]
mod server;

use axum::body::{to_bytes, Body};
use axum::http::Request;
use gantry_models::{BadlistEntry, TransferQuarantineItem};
use gantry_store::BlobStore;
use serde_json::{json, Value};
use server::Server;
use sha2::{Digest, Sha256};
use tower::ServiceExt;

/// Stores a file with the lowest marking, as a submission does.
async fn store(server: &Server, content: &str) -> String {
    let sha = hex::encode(Sha256::digest(content));
    let files = server.state.filestore();
    files.put(&sha, content.as_bytes()).await.unwrap();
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
        "approvals": [{ "reviewer": "carol", "action": "approve", "timestamp": chrono::Utc::now() }],
    }))
    .unwrap();
    server.engine.db().put_quarantine_item(&approved).unwrap();
    let link = share(&server, &admin, &sha, "notes.txt").await.unwrap();
    assert_eq!(
        download(&server, &link).await,
        (200, "TLP:RED\n\nCleaned\n".to_string())
    );
}

#[tokio::test]
async fn a_file_that_became_known_as_malicious_cannot_be_downloaded_any_more() {
    let server = Server::new();
    let admin = server.person("alice", true);
    let sha = store(&server, "Figures for the last quarter\n").await;
    let link = share(&server, &admin, &sha, "figures.txt").await.unwrap();
    assert_eq!(download(&server, &link).await.0, 200);

    let shared = link["share"]["file_sha256"].as_str().unwrap();
    let now = chrono::Utc::now();
    let entry: BadlistEntry = serde_json::from_value(json!({
        "id": shared, "type": "file", "classification": "TLP:CLEAR", "enabled": true,
        "hashes": { "sha256": shared }, "added": now, "updated": now,
    }))
    .unwrap();
    server.engine.db().put_badlist(&entry).unwrap();
    let (status, said) = download(&server, &link).await;
    assert_eq!(status, 403, "{said}");
    assert!(said.contains("not available any more"), "{said}");
}
