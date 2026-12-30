//! What happens after a release: it can be taken back, and a record that somebody changed lets nothing out.

#[path = "support/server.rs"]
mod server;

use axum::body::Body;
use axum::http::Request;
use futures::StreamExt;
use gantry_models::TransferQuarantineItem;
use gantry_store::BlobStore;
use serde_json::{json, Value};
use server::Server;
use sha2::{Digest, Sha256};
use tower::ServiceExt;

async fn store(server: &Server, content: &[u8]) -> String {
    let sha = hex::encode(Sha256::digest(content));
    let files = &server.engine.storage().filestore;
    files.put(&sha, content).await.unwrap();
    sha
}

fn released(sha: &str) -> TransferQuarantineItem {
    serde_json::from_value(json!({
        "id": "tx-1", "filename": "plan.txt", "sha256": sha, "clean_sha256": sha, "submitter": "sam",
        "status": "approved_released", "direction": "high_to_low", "policy_name": "external-exchange",
        "classification": "TLP:AMBER", "target_classification": "TLP:CLEAR", "reasons": ["high_to_low_release"],
        "gatekeeper_summary": { "stages": [
            { "stage": "deep_cdr", "status": "pass" }, { "stage": "proactive_dlp", "status": "pass" },
        ] },
        "approvals": [{ "reviewer": "kim", "action": "approve" }],
    }))
    .unwrap()
}

async fn call(server: &Server, who: &str, method: &str, path: &str, body: Value) -> (u16, Value) {
    let (status, reply) = server.call(who, method, path, &body).await;
    (status, serde_json::from_str(&reply).unwrap_or(json!(reply)))
}

const REVIEW: &str = "/api/v4/transfer/quarantine/tx-1/review";
const DOWNLOAD: &str = "/api/v4/transfer/quarantine/tx-1/download";

#[tokio::test]
async fn a_release_can_be_taken_back_and_says_who_had_the_file() {
    let server = Server::new();
    let admin = server.person("alice", true);
    let sha = store(&server, b"Plan\n").await;
    server.put_transfer(&released(&sha));
    let share = json!({ "entity_name": "Harbour Supplies", "mode": "read_only", "file_sha256": sha,
        "classification": "TLP:AMBER", "max_uses": 5 });
    let (status, link) = call(&server, &admin, "post", "/api/v4/shares", share).await;
    assert_eq!(status, 200, "{link}");
    let link = format!(
        "{}/download",
        link["api_response"]["api_url"].as_str().unwrap()
    );
    let partner = async || {
        let request = Request::get(&link).body(Body::empty()).unwrap();
        let answer = server.app.clone().oneshot(request).await.unwrap();
        let status = answer.status().as_u16();
        axum::body::to_bytes(answer.into_body(), 1 << 20)
            .await
            .unwrap();
        status
    };
    assert_eq!(partner().await, 200);
    assert_eq!(
        call(&server, &admin, "get", DOWNLOAD, Value::Null).await.0,
        200
    );

    let back = |why: &str| json!({ "action": "withdraw", "justification": why });
    let stranger = server.person("lee", false);
    assert_eq!(
        call(&server, &stranger, "post", REVIEW, back("x")).await.0,
        403
    );
    // Whoever sent it may, although nobody may approve their own file.
    let mut sam = server.engine.db().get_user("lee").unwrap().unwrap();
    (sam.username, sam.classification) = ("sam".into(), "TLP:RED".into());
    server.engine.db().put_user(&sam).unwrap();
    let session = server.engine.db().create_session("sam", 3600).unwrap();
    let sam = format!("gantry_session={}", session.token);
    assert_eq!(call(&server, &sam, "post", REVIEW, back("  ")).await.0, 400);
    let (status, reply) = call(&server, &sam, "post", REVIEW, back("The wrong file")).await;
    assert_eq!(status, 200, "{reply}");
    let reply = &reply["api_response"];
    assert_eq!(reply["status"], "rejected");
    assert_eq!(reply["links_ended"], 1);
    // The sender does not get to know who else has it. The log does.
    assert_eq!(
        (&reply["had_left"], &reply["had_left_to"]),
        (&json!(2), &Value::Null)
    );
    let db = server.engine.db();
    let (log, _) = db.list_audit_logs(1, 0, Some("transfer.review")).unwrap();
    let who = log[0].detail["had_left_to"].as_array().unwrap();
    let who: Vec<_> = who.iter().map(|it| &it["who"]).collect();
    assert_eq!(who, ["alice", "Harbour Supplies"], "{reply}");

    assert_eq!(partner().await, 403);
    assert_ne!(
        call(&server, &admin, "get", DOWNLOAD, Value::Null).await.0,
        200
    );
    let (status, reply) = call(&server, &sam, "post", REVIEW, back("Again")).await;
    assert_eq!(status, 409, "{reply}");
    // Whoever looks later sees it too, if they may.
    let transfer = "/api/v4/transfer/quarantine/tx-1";
    let (_, seen) = call(&server, &admin, "get", transfer, Value::Null).await;
    let left = seen["api_response"]["had_left_to"].as_array().unwrap();
    assert_eq!(left.len(), 2, "{seen}");
    let (status, seen) = call(&server, &sam, "get", transfer, Value::Null).await;
    assert_eq!(status, 200);
    assert_eq!(seen["api_response"]["had_left_to"], Value::Null);
    let approve = json!({ "action": "approve", "justification": "x" });
    let (status, reply) = call(&server, &admin, "post", REVIEW, approve).await;
    assert_eq!(status, 409);
    let said = reply["api_error_message"].as_str().unwrap();
    assert!(
        said.contains("sam has rejected this transfer already"),
        "{said}"
    );
    let (log, _) = server
        .engine
        .db()
        .list_audit_logs(1, 0, Some("transfer.review"))
        .unwrap();
    assert_eq!(
        (log[0].actor.as_str(), &log[0].detail["action"]),
        ("sam", &json!("withdraw"))
    );
}

#[tokio::test]
async fn a_record_that_was_changed_in_the_database_lets_nothing_out() {
    let server = Server::new();
    let admin = server.person("alice", true);
    let (sha, held) = (
        store(&server, b"Plan\n").await,
        store(&server, b"Not for you\n").await,
    );
    let db = server.engine.db();
    let good = released(&sha);
    server.put_transfer(&good);
    let get = async || call(&server, &admin, "get", DOWNLOAD, Value::Null).await;
    assert_eq!(get().await.0, 200);

    let mut forged = good.clone();
    forged.approvals[0].reviewer = "lee".to_string();
    let mut overridden = good.clone();
    overridden.approvals[0].urgent_override = true;
    let mut unapproved = good.clone();
    unapproved.approvals.clear();
    // The log knows this file, but not this transfer.
    let mut same_file = good.clone();
    same_file.id = "tx-3".into();
    same_file.approvals.clear();
    same_file.reasons.clear();
    let mut other_copy = good.clone();
    other_copy.clean_sha256 = Some(held.clone());
    let mut unknown = good.clone();
    (unknown.id, unknown.sha256, unknown.clean_sha256) = ("tx-2".into(), held.clone(), Some(held));
    unknown.approvals.clear();
    unknown.reasons.clear();
    for (item, what) in [
        (&forged, "does not have the decision of lee"),
        (&overridden, "does not have the decision of kim"),
        (&unapproved, "left with 0 of 1 approvals"),
        (&unknown, "does not have this transfer"),
        (&same_file, "does not have this transfer"),
        (&other_copy, "another file"),
    ] {
        db.put_quarantine_item(item).unwrap();
        let path = format!("/api/v4/transfer/quarantine/{}/download", item.id);
        let (status, reply) = call(&server, &admin, "get", &path, Value::Null).await;
        assert_eq!(status, 403, "{what}: {reply}");
        let said = reply["api_error_message"].as_str().unwrap();
        assert!(said.contains("does not fit the audit log"), "{said}");
    }
    let (log, _) = db
        .list_audit_logs(9, 0, Some("transfer.record_changed"))
        .unwrap();
    // Once for each transfer.
    assert_eq!(log.len(), 3);
    assert_eq!(
        log[2].detail["differences"],
        json!(["The audit log does not have the decision of lee"])
    );
    db.put_quarantine_item(&good).unwrap();
    assert_eq!(get().await.0, 200);
}

/// A crash or a full disk between the two must not leave a release that nobody can trace.
#[tokio::test]
async fn a_decision_that_cannot_be_recorded_does_not_count() {
    let server = Server::new();
    let admin = server.person("alice", true);
    let sha = store(&server, b"Plan\n").await;
    let mut item = released(&sha);
    (item.status, item.approvals) = (gantry_models::QuarantineStatus::PendingReview, Vec::new());
    server.put_transfer(&item);
    let disk = rusqlite::Connection::open(server.database()).unwrap();
    let full =
        "CREATE TRIGGER full BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT, 'full'); END;";
    disk.execute_batch(full).unwrap();
    let approve = json!({ "action": "approve", "justification": "Agreed" });
    let (status, _) = call(&server, &admin, "post", REVIEW, approve.clone()).await;
    assert!(status >= 500, "{status}");
    let db = server.engine.db();
    assert_eq!(
        (db.audit_log_works(), db.audit_write_failures()),
        (false, 1)
    );
    let now = server
        .engine
        .db()
        .get_quarantine_item("tx-1")
        .unwrap()
        .unwrap();
    assert_eq!(now.status, gantry_models::QuarantineStatus::PendingReview);
    disk.execute_batch("DROP TRIGGER full").unwrap();
    assert_eq!(call(&server, &admin, "post", REVIEW, approve).await.0, 200);
    assert_eq!(
        call(&server, &admin, "get", DOWNLOAD, Value::Null).await.0,
        200
    );
}

/// Whoever has the link, and breaks their downloads off just before the end, must not get more copies than the link allows.
#[tokio::test]
async fn after_a_download_that_broke_off_only_the_same_browser_may_try_again() {
    let server = Server::new();
    let admin = server.person("alice", true);
    let content = b"One line of a long report\n".repeat(20_000);
    let sha = store(&server, &content).await;
    server.put_transfer(&released(&sha));
    let share = json!({ "entity_name": "Partner", "mode": "read_only", "file_sha256": sha,
        "classification": "TLP:AMBER", "max_uses": 1 });
    let (_, link) = call(&server, &admin, "post", "/api/v4/shares", share).await;
    let link = link["api_response"]["api_url"]
        .as_str()
        .unwrap()
        .to_string();
    let encoding = std::cell::Cell::new("identity");
    let get = async |path: &str, cookie: &str, pieces: usize| {
        let request = Request::get(format!("{link}{path}")).header("cookie", cookie);
        let request = request.header("accept-encoding", encoding.get());
        let request = request.body(Body::empty()).unwrap();
        let answer = server.app.clone().oneshot(request).await.unwrap();
        let header = |name: &str| {
            let value = answer.headers().get(name);
            value.map(|it| it.to_str().unwrap().to_string())
        };
        let (status, length) = (answer.status().as_u16(), header("content-length"));
        let cookie = header("set-cookie").unwrap_or_default();
        let got = answer.into_body().into_data_stream().take(pieces);
        let got: Vec<_> = got.map(Result::unwrap).collect().await;
        (status, length, cookie, got.concat())
    };
    // The page of the partner gets the number, and nobody else.
    let (_, _, cookie, _) = get("", "", 9).await;
    assert!(
        cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"),
        "{cookie}"
    );
    let partner = cookie.split(';').next().unwrap().to_string();
    assert_eq!(get("/download", &partner, 1).await.0, 200);
    for stranger in [
        "",
        "gantry_link=0123456789012345678901234567890123456789012",
    ] {
        assert_eq!(get("/download", stranger, 1).await.0, 403);
        assert_eq!(get("", stranger, 9).await.0, 403);
    }
    let (_, _, _, page) = get("", &partner, 9).await;
    let page: Value = serde_json::from_slice(&page).unwrap();
    assert_eq!(page["api_response"]["tries_left"], 3);
    assert_eq!(page["api_response"]["remaining_uses"], 0);
    for _ in 0..2 {
        assert_eq!(get("/download", &partner, 1).await.0, 200);
    }
    // As browsers ask for it. The content is so regular that all of it fits into the first piece.
    encoding.set("gzip");
    let (status, length, _, got) = get("/download", &partner, usize::MAX).await;
    assert_eq!((status, length), (200, None));
    assert!(got.starts_with(&[0x1f, 0x8b]) && got.len() < content.len());
    assert_eq!(get("/download", &partner, 1).await.0, 403, "it has arrived");
    let (log, _) = server
        .engine
        .db()
        .list_audit_logs(9, 0, Some("share.external_download"))
        .unwrap();
    let broken = log.iter().filter(|it| it.outcome == "broken_off");
    let left: Vec<_> = broken
        .map(|it| it.detail["tries_left"].as_u64().unwrap())
        .collect();
    assert_eq!(left, [1, 2, 3]);
}

#[tokio::test]
async fn a_browser_that_breaks_off_again_and_again_gets_no_more_tries() {
    let server = Server::new();
    let admin = server.person("alice", true);
    let content = b"One line of a long report\n".repeat(20_000);
    let sha = store(&server, &content).await;
    server.put_transfer(&released(&sha));
    let share = json!({ "entity_name": "Partner", "mode": "read_only", "file_sha256": sha,
        "classification": "TLP:AMBER", "max_uses": 1 });
    let (_, link) = call(&server, &admin, "post", "/api/v4/shares", share).await;
    let link = format!(
        "{}/download",
        link["api_response"]["api_url"].as_str().unwrap()
    );
    let mut answers = Vec::new();
    for _ in 0..6 {
        let cookie = "gantry_link=0123456789012345678901234567890123456789012";
        let request = Request::get(&link).header("cookie", cookie);
        let answer = server
            .app
            .clone()
            .oneshot(request.body(Body::empty()).unwrap());
        let answer = answer.await.unwrap();
        answers.push(answer.status().as_u16());
        let _ = answer.into_body().into_data_stream().take(1).count().await;
    }
    assert_eq!(answers, [200, 200, 200, 200, 403, 403]);
}

/// A partner who treats a file by the wrong marking does harm. The one that it had inside is nobody's business outside.
#[tokio::test]
async fn a_partner_sees_the_marking_that_a_file_was_released_under() {
    let server = Server::new();
    let admin = server.person("alice", true);
    let sha = store(&server, b"Plan\n").await;
    server.put_transfer(&released(&sha));
    let share = json!({ "entity_name": "Partner", "mode": "read_write", "file_sha256": sha,
        "classification": "TLP:AMBER", "max_uses": 5 });
    let (_, made) = call(&server, &admin, "post", "/api/v4/shares", share).await;
    let made = &made["api_response"];
    let link = made["api_url"].as_str().unwrap();
    for path in [link.to_string(), format!("{link}/download")] {
        let request = Request::get(&path).body(Body::empty()).unwrap();
        let answer = server.app.clone().oneshot(request).await.unwrap();
        let headers = format!("{:?}", answer.headers());
        let body = axum::body::to_bytes(answer.into_body(), 1 << 20)
            .await
            .unwrap();
        let body = String::from_utf8_lossy(&body);
        assert!(
            !body.contains("AMBER") && !headers.contains("AMBER"),
            "{headers} {body}"
        );
        assert!(body.contains("TLP:CLEAR") || body == "Plan\n", "{body}");
    }
    // Whoever made the link sees both.
    let (_, list) = call(&server, &admin, "get", "/api/v4/shares", Value::Null).await;
    for share in [&made["share"], &list["api_response"]["items"][0]] {
        assert_eq!(share["classification"], "TLP:AMBER");
        assert_eq!(share["partner_sees"], "TLP:CLEAR");
    }
    let db = server.engine.db();
    for action in ["share.create", "share.external_download"] {
        let (log, _) = db.list_audit_logs(1, 0, Some(action)).unwrap();
        assert_eq!(log[0].detail["released_as"], "TLP:CLEAR", "{action}");
    }
}

/// The wrong button on a Friday evening must not lose the file.
#[tokio::test]
async fn a_rejection_by_mistake_can_be_put_back_for_review() {
    let server = Server::new();
    let admin = server.person("alice", true);
    let db = server.engine.db();
    let reviewer = |name: &str| {
        let session = server.person(name, false);
        let mut user = db.get_user(name).unwrap().unwrap();
        user.classification = "TLP:RED".into();
        user.roles.push("approver".into());
        db.put_user(&user).unwrap();
        session
    };
    let (tom, rae, sam) = (reviewer("tom"), reviewer("rae"), reviewer("sam"));
    let sha = store(&server, b"Plan\n").await;
    let mut item = released(&sha);
    (item.id, item.status) = (
        "tx-friday".into(),
        gantry_models::QuarantineStatus::PendingReview,
    );
    (item.approvals, item.required_approvals) = (Vec::new(), 2);
    server.put_transfer(&item);
    let review = "/api/v4/transfer/quarantine/tx-friday/review";
    let act = async |who: &str, action: &str| {
        let body = json!({ "action": action, "justification": "x" });
        call(&server, who, "post", review, body).await
    };
    // The clean-up deletes a file as soon as nothing needs it.
    let stays = || db.is_blob_referenced(&sha).unwrap();
    assert_eq!(act(&rae, "approve").await.0, 200);
    assert_eq!(act(&rae, "reopen").await.0, 409, "it waits already");
    let (_, rejected) = act(&tom, "reject").await;
    assert!(
        rejected["api_response"]["reopen_until"].is_string(),
        "{rejected}"
    );
    assert!(stays(), "it would be deleted at once");
    assert_eq!(
        act(&sam, "reopen").await.0,
        403,
        "nobody decides about their own"
    );
    let (status, reply) = act(&tom, "reopen").await;
    assert_eq!(status, 200, "{reply}");
    let reply = &reply["api_response"];
    assert_eq!(reply["status"], "pending_review");
    assert_eq!(reply["approvals"], json!([]), "it needs all of them again");
    let earlier: Vec<_> = reply["earlier_decisions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|it| &it["action"])
        .collect();
    assert_eq!(earlier, ["approve", "reject", "reopen"]);
    let download = "/api/v4/transfer/quarantine/tx-friday/download";
    let get = async || call(&server, &admin, "get", download, Value::Null).await.0;
    assert_ne!(
        act(&rae, "approve").await.1["api_response"]["status"],
        "approved_released"
    );
    assert_ne!(get().await, 200);
    assert_eq!(
        act(&tom, "approve").await.1["api_response"]["status"],
        "approved_released"
    );
    assert_eq!(get().await, 200, "the record has to fit the log");

    // It is not there for ever, and an administrator can want it gone at once.
    let back = json!({ "action": "withdraw", "justification": "x" });
    assert_eq!(call(&server, &admin, "post", review, back).await.0, 200);
    db.keep_rejected_for(0);
    assert_eq!(act(&tom, "reopen").await.0, 409);
    assert!(!stays());
    let files = &server.engine.storage().filestore;
    assert!(files.delete(&sha).await.unwrap());
    db.keep_rejected_for(7);
    let (status, reply) = act(&tom, "reopen").await;
    assert_eq!(status, 409, "{reply}");
    assert!(reply.to_string().contains("deleted already"), "{reply}");
}

#[tokio::test]
async fn a_policy_stays_as_long_as_files_wait_under_it() {
    let server = Server::new();
    let admin = server.person("alice", true);
    let mut policy = gantry_models::DirectionalPolicy::preset_external_exchange();
    (policy.name, policy.is_builtin) = ("harbour".to_string(), false);
    server.engine.db().put_directional_policy(&policy).unwrap();
    let mut item = released(&store(&server, b"Plan\n").await);
    (item.status, item.policy_name) = (
        gantry_models::QuarantineStatus::PendingReview,
        "harbour".into(),
    );
    server.engine.db().put_quarantine_item(&item).unwrap();
    let path = "/api/v4/transfer/policy/harbour";
    let (status, reply) = call(&server, &admin, "delete", path, Value::Null).await;
    assert_eq!(status, 409, "{reply}");
    assert!(reply["api_error_message"]
        .as_str()
        .unwrap()
        .starts_with("One transfer waits"));
    item.status = gantry_models::QuarantineStatus::Rejected;
    server.engine.db().put_quarantine_item(&item).unwrap();
    assert_eq!(
        call(&server, &admin, "delete", path, Value::Null).await.0,
        200
    );
}

/// Whatever happened to a transfer last counts, and not what the record says about it.
#[tokio::test]
async fn a_transfer_that_was_not_let_go_stays_in_when_its_record_is_changed() {
    let server = Server::new();
    let admin = server.person("alice", true);
    let db = server.engine.db();
    let sha = store(&server, b"Plan\n").await;
    let mut good = released(&sha);
    // Administrators are told once for each transfer, whatever other tests do at the same time.
    good.id = "tx-9".into();
    let gets_out = async |id: &str| {
        let path = format!("/api/v4/transfer/quarantine/{id}/download");
        call(&server, &admin, "get", &path, Value::Null).await.0 == 200
    };

    let mut held = good.clone();
    held.id = "tx-held".into();
    held.approvals.clear();
    held.status = gantry_models::QuarantineStatus::PendingReview;
    server.put_transfer(&held);
    held.status = gantry_models::QuarantineStatus::ApprovedReleased;
    held.reasons.clear();
    db.put_quarantine_item(&held).unwrap();
    assert!(!gets_out("tx-held").await);

    let mut rejected = good.clone();
    rejected.id = "tx-rejected".into();
    rejected.status = gantry_models::QuarantineStatus::Rejected;
    rejected.approvals[0].action = "reject".into();
    server.put_transfer(&rejected);
    rejected.status = gantry_models::QuarantineStatus::ApprovedReleased;
    rejected.approvals[0].action = "approve".into();
    db.put_quarantine_item(&rejected).unwrap();
    assert!(!gets_out("tx-rejected").await);

    server.put_transfer(&good);
    assert!(gets_out("tx-9").await);
    let back = json!({ "action": "withdraw", "justification": "Wrong" });
    let (status, reply) = call(
        &server,
        &admin,
        "post",
        "/api/v4/transfer/quarantine/tx-9/review",
        back,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(reply["api_response"]["had_left_to"][0]["who"], "alice");
    db.put_quarantine_item(&good).unwrap();
    assert!(!gets_out("tx-9").await);

    // If there was no cleaned copy, there is none later either.
    let mut as_sent = good.clone();
    (as_sent.id, as_sent.clean_sha256) = ("tx-raw".into(), None);
    server.put_transfer(&as_sent);
    as_sent.clean_sha256 = Some(store(&server, b"Not for you\n").await);
    db.put_quarantine_item(&as_sent).unwrap();
    assert!(!gets_out("tx-raw").await);
}

/// Somebody who takes back a file of their own that was released by itself does not end what others do with it.
#[tokio::test]
async fn taking_back_what_nobody_approved_leaves_the_links_of_others() {
    let server = Server::new();
    let admin = server.person("alice", true);
    let sha = store(&server, b"Opening hours\n").await;
    let now = chrono::Utc::now();
    let file = json!({ "sha256": sha, "md5": "", "sha1": "", "size": 14, "type": "text/plain",
        "classification": "TLP:CLEAR", "seen_first": now, "seen_last": now });
    let db = server.engine.db();
    db.put_file(&serde_json::from_value(file).unwrap()).unwrap();
    let share = json!({ "entity_name": "P", "mode": "read_only", "file_sha256": sha, "filename": "hours.txt", "max_uses": 5 });
    let (status, link) = call(&server, &admin, "post", "/api/v4/shares", share.clone()).await;
    assert_eq!(status, 200, "{link}");
    let id = link["api_response"]["share"]["id"].as_str().unwrap();

    let mut own = released(&sha);
    own.approvals.clear();
    own.reasons.clear();
    (own.classification, own.direction) = (
        "TLP:CLEAR".into(),
        gantry_models::TransferDirection::Lateral,
    );
    server.put_transfer(&own);
    let back = json!({ "action": "withdraw", "justification": "Not needed" });
    let (status, reply) = call(&server, &admin, "post", REVIEW, back).await;
    assert_eq!(
        (status, &reply["api_response"]["links_ended"]),
        (200, &json!(0))
    );
    assert!(!db.get_external_share_by_id(id).unwrap().unwrap().revoked);
    // Nor does the cleaning up afterwards.
    gantry_core::housekeeping::run_housekeeping_once(server.engine.storage()).await;
    assert!(!db.get_external_share_by_id(id).unwrap().unwrap().revoked);
    assert_eq!(
        call(&server, &admin, "post", "/api/v4/shares", share)
            .await
            .0,
        200
    );
}

/// Whoever made the link that a file came through answers for it.
#[tokio::test]
async fn a_sponsor_can_take_a_release_back() {
    let server = Server::new();
    let sponsor = server.person("lee", false);
    let mut item = released(&store(&server, b"Plan\n").await);
    item.submitter = "Harbour Supplies".into();
    item.sponsor = Some("Lee".into());
    server.put_transfer(&item);
    let back = json!({ "action": "withdraw", "justification": "The wrong file" });
    // Not what they are not cleared for.
    let (status, _) = call(&server, &sponsor, "post", REVIEW, back.clone()).await;
    assert_eq!(status, 403);
    item.id = "tx-2".into();
    item.classification = "TLP:CLEAR".into();
    server.put_transfer(&item);
    let path = "/api/v4/transfer/quarantine/tx-2/review";
    let (status, reply) = call(&server, &sponsor, "post", path, back).await;
    assert_eq!(status, 200, "{reply}");
}

/// The release is taken back between the check of a download and its entry in the audit log.
#[tokio::test]
async fn a_download_that_is_under_way_stops_when_the_release_is_taken_back() {
    let server = Server::new();
    let admin = server.person("alice", true);
    let sha = store(&server, b"Plan\n").await;
    server.put_transfer(&released(&sha));
    let share = json!({ "entity_name": "Harbour Supplies", "mode": "read_only", "file_sha256": sha,
        "classification": "TLP:AMBER", "max_uses": 5 });
    let (status, link) = call(&server, &admin, "post", "/api/v4/shares", share).await;
    assert_eq!(status, 200, "{link}");
    let link = link["api_response"]["api_url"].as_str().unwrap();
    let disk = rusqlite::Connection::open(server.database()).unwrap();
    for (path, action) in [
        (DOWNLOAD.to_string(), "transfer.download"),
        (
            "/api/v4/transfer/quarantine/tx-1/receipt?bundle=true".to_string(),
            "transfer.receipt.issue",
        ),
        (format!("{link}/download"), "share.external_download"),
    ] {
        let status = |to: &str| {
            format!("UPDATE transfer_quarantine SET status = '{to}', data = json_set(data, '$.status', '{to}')")
        };
        let meanwhile = format!(
            "CREATE TRIGGER meanwhile AFTER INSERT ON audit_log WHEN NEW.action = '{action}' BEGIN {}; END;",
            status("rejected")
        );
        let (before, _) = call(&server, &admin, "get", &path, Value::Null).await;
        assert_eq!(before, 200, "{path}");
        disk.execute_batch(&meanwhile).unwrap();
        let (during, reply) = call(&server, &admin, "get", &path, Value::Null).await;
        assert_eq!(during, 403, "{path}: {reply}");
        assert!(!reply.to_string().contains("Plan"));
        disk.execute_batch("DROP TRIGGER meanwhile").unwrap();
        disk.execute_batch(&status("approved_released")).unwrap();
    }
}

/// Links for the same file end with a release that somebody approved, and whoever used them is named.
#[tokio::test]
async fn whoever_got_the_file_through_another_link_is_named() {
    let server = Server::new();
    let admin = server.person("alice", true);
    let sha = store(&server, b"Plan\n").await;
    server.put_transfer(&released(&sha));
    let share = json!({ "entity_name": "Harbour Supplies", "mode": "read_only", "file_sha256": sha,
        "classification": "TLP:AMBER", "max_uses": 5 });
    let (_, link) = call(&server, &admin, "post", "/api/v4/shares", share).await;
    let db = server.engine.db();
    let id = link["api_response"]["share"]["id"].as_str().unwrap();
    let mut other = db.get_external_share_by_id(id).unwrap().unwrap();
    (other.quarantine_id, other.use_count) = (None, 1);
    db.put_external_share(&other).unwrap();
    // This one belongs to the transfer, and somebody has ended it before.
    let mut old = other.clone();
    (old.id, old.token_hash, old.entity_name) = ("shr-old".into(), "old".into(), "Pilots".into());
    (old.quarantine_id, old.revoked) = (Some("tx-1".into()), true);
    db.put_external_share(&old).unwrap();
    // The first of these was in the folder for a moment, and the other never.
    for (connector, may_have_arrived) in [("harbour", true), ("depot", false)] {
        let what = json!({ "connector": connector, "may_have_arrived": may_have_arrived });
        db.append_audit_log("connector", "connector.delivery", "tx-1", "failed", what)
            .unwrap();
    }
    let back = json!({ "action": "withdraw", "justification": "The wrong file" });
    let (status, reply) = call(&server, &admin, "post", REVIEW, back).await;
    assert_eq!(status, 200, "{reply}");
    let reply = &reply["api_response"];
    assert_eq!(reply["links_ended"], 1);
    let who = reply["had_left_to"].as_array().unwrap().iter();
    let mut who: Vec<_> = who.map(|it| it["who"].as_str().unwrap()).collect();
    who.sort_unstable();
    let all = [
        "Harbour Supplies",
        "Pilots",
        "the folder or server of harbour",
    ];
    assert_eq!(who, all);
    // Whoever opens the transfer later sees it as well, also when the old links are deleted.
    let disk = rusqlite::Connection::open(server.database()).unwrap();
    disk.execute_batch("DELETE FROM external_shares").unwrap();
    let path = "/api/v4/transfer/quarantine/tx-1";
    let (_, later) = call(&server, &admin, "get", path, Value::Null).await;
    let later = &later["api_response"]["had_left_to"];
    assert_eq!(later, &reply["had_left_to"]);
    assert_eq!(later.as_array().unwrap().len(), 3);
}

/// With one of two markings that do not fit together, a file would look open to people who must not see it.
#[tokio::test]
async fn a_file_with_markings_that_do_not_fit_together_is_not_shared() {
    let markings =
        gantry_markings::ClassificationEngine::new(gantry_markings::au_pspf_ism_config());
    let server = Server::with_markings(markings.unwrap(), false);
    let admin = server.person("alice", true);
    let db = server.engine.db();
    let mut alice = db.get_user("alice").unwrap().unwrap();
    alice.classification = "PROTECTED//REL FVEY".into();
    db.put_user(&alice).unwrap();
    let sha = store(&server, b"Plan\n").await;
    let mut older = released(&sha);
    older.classification = "PROTECTED//REL FVEY".into();
    older.target_classification = "OFFICIAL".into();
    server.put_transfer(&older);
    let mut newer = older.clone();
    (newer.id, newer.classification) = ("tx-2".into(), "SECRET//AUSTEO".into());
    newer.approvals.clear();
    newer.status = gantry_models::QuarantineStatus::PendingReview;
    newer.created_at += chrono::Duration::seconds(1);
    server.put_transfer(&newer);
    let share = json!({ "entity_name": "Harbour Supplies", "mode": "read_only", "file_sha256": sha,
        "classification": older.classification, "max_uses": 5 });
    let (status, reply) = call(&server, &admin, "post", "/api/v4/shares", share).await;
    let said = reply["api_error_message"].as_str().unwrap();
    assert!(
        status == 409 && said.contains("do not fit together"),
        "{reply}"
    );
    // It does not say which markings.
    assert!(!said.contains("SECRET"));
}

/// Version 0.1.0 did not write down which transfer a file from a diode became.
#[tokio::test]
async fn an_old_file_from_a_diode_leaves_only_as_itself() {
    let server = Server::new();
    let admin = server.person("alice", true);
    let db = server.engine.db();
    let mut item = released(&store(&server, b"Plan\n").await);
    // Administrators are told once for each transfer, whatever other tests do at the same time.
    item.id = "tx-diode".into();
    item.submitter = "diode:rx".into();
    item.approvals.clear();
    item.reasons.clear();
    let other = store(&server, b"Another plan\n").await;
    for (name, sha) in [("plan.txt", &item.sha256), ("other.txt", &other)] {
        let what = json!({ "filename": name, "payload_sha256": sha, "clean_sha256": sha });
        db.append_audit_log("alice", "diode.ingest", "rx", "accepted", what)
            .unwrap();
    }
    db.put_quarantine_item(&item).unwrap();
    let path = "/api/v4/transfer/quarantine/tx-diode/download";
    let get = async || call(&server, &admin, "get", path, Value::Null).await.0;
    assert_eq!(get().await, 200);
    item.clean_sha256 = Some(other);
    db.put_quarantine_item(&item).unwrap();
    assert_eq!(get().await, 403);
}
