//! What a partner sends through a link: somebody can always get it, and a decision about one file is about that file.

#[path = "support/server.rs"]
mod server;

use axum::body::Body;
use axum::http::Request;
use serde_json::{json, Value};
use server::Server;
use tower::ServiceExt;

fn person(server: &Server, name: &str, roles: &[&str]) -> String {
    let session = server.person(name, false);
    let mut user = server.engine.db().get_user(name).unwrap().unwrap();
    user.classification = "TLP:RED".into();
    user.roles.extend(roles.iter().map(|it| it.to_string()));
    server.engine.db().put_user(&user).unwrap();
    session
}

async fn call(server: &Server, who: &str, method: &str, path: &str, body: Value) -> (u16, Value) {
    let (status, reply) = server.call(who, method, path, &body).await;
    let reply: Value = serde_json::from_str(&reply).unwrap_or(json!(reply));
    let answer = reply["api_response"].clone();
    (status, if answer.is_null() { reply } else { answer })
}

async fn upload(server: &Server, link: &Value, name: &str, content: &str) -> (u16, Value) {
    let form = format!(
        "--B\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n\r\n{content}\r\n--B--\r\n"
    );
    let request = Request::post(format!("{}/upload", link["api_url"].as_str().unwrap()))
        .header("content-type", "multipart/form-data; boundary=B")
        .body(Body::from(form));
    let answer = server.app.clone().oneshot(request.unwrap()).await.unwrap();
    let status = answer.status().as_u16();
    let body = axum::body::to_bytes(answer.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap_or_default())
}

async fn link(server: &Server, who: &str) -> Value {
    let ask = json!({ "entity_name": "Pilots", "mode": "write_only", "max_uses": 9, "classification": "TLP:CLEAR" });
    let (status, link) = call(server, who, "post", "/api/v4/shares", ask).await;
    assert_eq!(status, 200, "{link}");
    link
}

/// Before, only its name was kept. Nobody could get the file, and the next clean-up deleted it.
#[tokio::test]
async fn whoever_made_the_link_gets_a_file_that_passed_and_look_back_knows_it() {
    let server = Server::new();
    let (amira, gus) = (person(&server, "amira", &[]), person(&server, "gus", &[]));
    let link = link(&server, &amira).await;
    let (status, sent) = upload(&server, &link, "tides.txt", "High tide 06:12\n").await;
    assert_eq!(
        (status, &sent["api_response"]["status"]),
        (200, &json!("accepted")),
        "{sent}"
    );
    assert!(
        sent["api_response"]["quarantine_id"].is_null(),
        "the partner learns nothing about it: {sent}"
    );
    gantry_core::housekeeping::run_housekeeping_once(server.engine.storage()).await;

    let (_, list) = call(
        &server,
        &amira,
        "get",
        "/api/v4/transfer/quarantine",
        Value::Null,
    )
    .await;
    let item = &list["items"][0];
    assert_eq!(
        (&item["filename"], &item["status"]),
        (&json!("tides.txt"), &json!("approved_released")),
        "{list}"
    );
    let id = item["id"].as_str().unwrap();
    let path = format!("/api/v4/transfer/quarantine/{id}/download");
    let (status, file) = server.call(&amira, "get", &path, &Value::Null).await;
    assert_eq!((status, file.as_str()), (200, "High tide 06:12\n"));
    assert_eq!(
        server.call(&gus, "get", &path, &Value::Null).await.0,
        403,
        "it is not for everybody"
    );
    let (_, shares) = call(&server, &amira, "get", "/api/v4/shares", Value::Null).await;
    assert_eq!(
        shares["items"][0]["uploaded_files"][0]["quarantine_id"],
        *id
    );

    // It turns out to be bad later.
    let sha = item["sha256"].as_str().unwrap();
    let bad = json!({ "id": sha, "type": "file", "hashes": { "sha256": sha }, "classification": "TLP:CLEAR",
        "added": chrono::Utc::now(), "updated": chrono::Utc::now(), "sources": [] });
    server
        .engine
        .db()
        .put_badlist(&serde_json::from_value(bad).unwrap())
        .unwrap();
    assert_eq!(
        gantry_server::look_back::look_back(&server.state).unwrap(),
        1
    );
}

#[tokio::test]
async fn rejecting_one_file_does_not_end_the_link_that_it_came_through() {
    let server = Server::new();
    let (amira, dana) = (
        person(&server, "amira", &["approver"]),
        person(&server, "dana", &["approver"]),
    );
    let link = link(&server, &amira).await;
    let (_, sent) = upload(&server, &link, "crew.txt", "Tax file number: 123 456 782\n").await;
    let id = sent["api_response"]["quarantine_id"]
        .as_str()
        .unwrap()
        .to_string();
    let review = format!("/api/v4/transfer/quarantine/{id}/review");
    let decide = |action: &str| json!({ "action": action, "justification": "Not from us" });
    // Seeing it is not deciding about it.
    assert_eq!(
        call(&server, &amira, "post", &review, decide("approve"))
            .await
            .0,
        403
    );
    assert_eq!(
        call(&server, &dana, "post", &review, decide("reject"))
            .await
            .0,
        200
    );
    gantry_core::housekeeping::run_housekeeping_once(server.engine.storage()).await;
    let (status, sent) = upload(&server, &link, "tides.txt", "High tide 06:12\n").await;
    assert_eq!(status, 200, "{sent}");
}

/// Somebody has to be able to show who ended a link, and when.
#[tokio::test]
async fn a_link_that_ends_with_a_rejection_is_in_the_audit_log() {
    let server = Server::new();
    let dana = person(&server, "dana", &["approver"]);
    let db = server.engine.db();
    let sha = "ab".repeat(32);
    let item = json!({ "id": "tx-1", "filename": "plan.txt", "sha256": sha, "submitter": "sam", "status": "pending_review",
        "direction": "high_to_low", "policy_name": "external-exchange", "classification": "TLP:AMBER",
        "target_classification": "TLP:CLEAR", "reasons": ["high_to_low_release"] });
    server.put_transfer(&serde_json::from_value(item).unwrap());
    let now = chrono::Utc::now();
    let share = json!({ "id": "shr-1", "token_hash": "x", "mode": "read_only", "entity_name": "Pilots", "created_by": "ben",
        "created_at": now, "updated_at": now, "expires_at": now + chrono::Duration::days(9), "classification": "TLP:AMBER",
        "profile_name": "default", "file_sha256": sha, "quarantine_id": "tx-1", "use_count": 0, "revoked": false });
    db.put_external_share(&serde_json::from_value(share).unwrap())
        .unwrap();
    let reject = json!({ "action": "reject", "justification": "Their mailbox was taken over" });
    let (status, reply) = call(
        &server,
        &dana,
        "post",
        "/api/v4/transfer/quarantine/tx-1/review",
        reject,
    )
    .await;
    assert_eq!(status, 200, "{reply}");
    let (log, _) = db
        .list_audit_logs(1, 0, Some("transfer.links_ended"))
        .unwrap();
    assert_eq!(
        (log[0].actor.as_str(), &log[0].detail["links"][0]["id"]),
        ("dana", &json!("shr-1"))
    );
}
