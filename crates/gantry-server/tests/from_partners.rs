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

/// Before, only its name was kept, and its content without anything that led to it.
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

/// The checksum of `The copy of the older version`
const OLD_COPY: &str = "dac59a5755d859b9a9d8e0e6367a76d7c725b0bc6aef299036185533f2db7350";

/// Put a file there as version 0.1.2 left it: the content, a line in the list of the link, and an entry in the log.
async fn as_before(
    server: &Server,
    link: &Value,
    name: &str,
    content: &str,
    is_there: bool,
) -> String {
    use gantry_store::BlobStore;
    let db = server.engine.db();
    let sha256 = {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(content.as_bytes()))
    };
    if is_there {
        let files = &server.engine.storage().filestore;
        files.put(&sha256, content.as_bytes()).await.unwrap();
    }
    let id = link["share"]["id"].as_str().unwrap();
    let upload = json!({ "filename": name, "sha256": sha256, "size": content.len(), "uploaded_at": chrono::Utc::now(),
        "gatekeeper_action": "allow", "quarantine_id": null });
    db.append_external_share_upload(id, serde_json::from_value(upload).unwrap())
        .unwrap();
    let detail = json!({ "entity_name": "Pilots", "filename": name, "sha256": sha256, "clean_sha256": OLD_COPY,
        "size": content.len(), "gatekeeper_action": "allow", "quarantine_id": null });
    db.append_audit_log(
        "external:Pilots",
        "share.external_upload",
        id,
        "accepted",
        detail,
    )
    .unwrap();
    sha256
}

#[tokio::test]
async fn files_that_an_older_version_kept_closed_can_be_opened_after_the_update() {
    let server = Server::new();
    let amira = person(&server, "amira", &[]);
    let gus = person(&server, "gus", &[]);
    let link = link(&server, &amira).await;
    as_before(&server, &link, "tides.txt", "High tide 06:12", true).await;
    as_before(&server, &link, "tides.txt", "High tide 06:12", true).await;
    as_before(
        &server,
        &link,
        "crew.txt",
        "Tax file number: 123 456 782",
        true,
    )
    .await;
    as_before(&server, &link, "lost.txt", "Not there any more", false).await;
    // One from now is no such file.
    upload(&server, &link, "new.txt", "Berth 4").await;

    let recover = || gantry_server::kept_uploads::recover(&server.state, true);
    let found = recover().await.unwrap();
    assert_eq!(
        (found.opened, found.held, found.gone),
        (2, 1, 1),
        "{found:?}"
    );
    assert_eq!(recover().await.unwrap(), Default::default(), "only once");

    let (_, shares) = call(&server, &amira, "get", "/api/v4/shares", Value::Null).await;
    let files = shares["items"][0]["uploaded_files"]
        .as_array()
        .unwrap()
        .clone();
    let transfer = |at: usize| files[at]["quarantine_id"].as_str().map(str::to_string);
    let (first, second) = (transfer(0).unwrap(), transfer(1).unwrap());
    assert_ne!(first, second, "each upload is one of its own");
    assert!(transfer(3).is_none(), "{files:?}");
    let said: Vec<&str> = files
        .iter()
        .map(|it| it["gatekeeper_action"].as_str().unwrap())
        .collect();
    assert_eq!(said[..3], ["allow", "allow", "quarantine"]);
    let path = |id: &str| format!("/api/v4/transfer/quarantine/{id}");
    let get = async |who: &str, id: &str| {
        server
            .call(who, "get", &format!("{}/download", path(id)), &Value::Null)
            .await
    };
    assert_eq!(
        get(&amira, &first).await,
        (200, "High tide 06:12".to_string())
    );
    assert_eq!(get(&gus, &first).await.0, 403);
    // The rules of today count, and not what the older version had said.
    assert_ne!(get(&amira, &transfer(2).unwrap()).await.0, 200);
    let (_, item) = call(&server, &amira, "get", &path(&first), Value::Null).await;
    assert!(
        item["reason_details"]
            .to_string()
            .contains("nobody could open it"),
        "{item}"
    );
}

/// The link is deleted one day, and its files stay.
#[tokio::test]
async fn a_kept_file_is_found_without_its_link() {
    let server = Server::new();
    let amira = person(&server, "amira", &[]);
    let mut link = link(&server, &amira).await;
    let id = link["share"]["id"].as_str().unwrap().to_string();
    let log = server
        .engine
        .db()
        .audit_logs_about(&id, &["share.create"])
        .unwrap();
    let other = "shr-that-is-gone";
    let db = server.engine.db();
    db.append_audit_log(
        "amira",
        "share.create",
        other,
        "success",
        log[0].detail.clone(),
    )
    .unwrap();
    link["share"]["id"] = json!(other);
    let sha256 = as_before(&server, &link, "tides.txt", "High tide 06:12", true).await;
    let found = gantry_server::kept_uploads::recover(&server.state, true)
        .await
        .unwrap();
    // Nobody knows how strict the check of that link was.
    assert_eq!((found.opened, found.held), (0, 1), "{found:?}");
    let item = &db.quarantine_items_for_file(&sha256).unwrap()[0];
    assert_eq!(item.sponsor.as_deref(), Some("amira"));
    let path = format!("/api/v4/transfer/quarantine/{}", item.id);
    let dana = person(&server, "dana", &["approver"]);
    let approve = json!({ "action": "approve", "justification": "Only a tide table" });
    let (status, why) = call(&server, &dana, "post", &format!("{path}/review"), approve).await;
    assert_eq!(status, 200, "{why}");
    let download = format!("{path}/download");
    assert_eq!(
        server.call(&amira, "get", &download, &Value::Null).await.0,
        200
    );
}

#[tokio::test]
async fn a_kept_file_whose_profile_is_deleted_waits_for_a_reviewer() {
    let server = Server::new();
    let (root, amira) = (server.person("root", true), person(&server, "amira", &[]));
    let (_, all) = call(
        &server,
        &root,
        "get",
        "/api/v4/gatekeeper/profile",
        Value::Null,
    )
    .await;
    let mut profile = all["items"][0].clone();
    profile["name"] = json!("ours");
    let path = "/api/v4/gatekeeper/profile/ours";
    assert_eq!(call(&server, &root, "put", path, profile).await.0, 200);
    let ask = json!({ "entity_name": "Pilots", "mode": "write_only", "max_uses": 9, "classification": "TLP:CLEAR",
        "profile_name": "ours" });
    let (status, link) = call(&server, &amira, "post", "/api/v4/shares", ask).await;
    assert_eq!(status, 200, "{link}");
    as_before(&server, &link, "tides.txt", "High tide 06:12", true).await;
    assert_eq!(
        call(&server, &root, "delete", path, Value::Null).await.0,
        200
    );
    let found = gantry_server::kept_uploads::recover(&server.state, true)
        .await
        .unwrap();
    assert_eq!((found.opened, found.held), (0, 1), "{found:?}");
}

/// The antivirus needs longer to start than Gantry. The file is no worse for that.
#[tokio::test]
async fn kept_files_are_tried_again_until_the_antivirus_answers() {
    use gantry_services::ClamAvService;
    let server = Server::new();
    let amira = person(&server, "amira", &[]);
    let link = link(&server, &amira).await;
    let registry = server.engine.registry();
    registry.register_native(std::sync::Arc::new(ClamAvService::with_addr_fail_closed(
        "127.0.0.1:1",
        true,
    )));
    let sha256 = as_before(&server, &link, "tides.txt", "High tide 06:12", true).await;
    let recover = || gantry_server::kept_uploads::recover(&server.state, true);
    let found = recover().await.unwrap();
    assert_eq!((found.left, found.held), (1, 0), "{found:?}");
    assert!(server
        .engine
        .db()
        .quarantine_items_for_file(&sha256)
        .unwrap()
        .is_empty());
    // Another transfer of the same content was refused long ago. Its clean-up must not take the content away.
    let refused = json!({ "id": "tx-refused", "filename": "tides.txt", "sha256": sha256, "submitter": "amira",
        "status": "rejected", "direction": "external_ingress", "policy_name": "external-exchange",
        "classification": "TLP:CLEAR", "target_classification": "TLP:CLEAR" });
    let db = server.engine.db();
    db.put_quarantine_item(&serde_json::from_value(refused).unwrap())
        .unwrap();
    server.engine.storage().filestore.forget_recent_puts();
    gantry_core::housekeeping::run_housekeeping_once(server.engine.storage()).await;

    registry.register_native(std::sync::Arc::new(ClamAvService::new()));
    let found = recover().await.unwrap();
    assert_eq!((found.opened, found.left), (1, 0), "{found:?}");
}

#[tokio::test]
async fn a_stop_in_the_middle_and_damaged_content_do_no_harm() {
    use gantry_store::BlobStore;
    let server = Server::new();
    let amira = person(&server, "amira", &[]);
    let link = link(&server, &amira).await;
    let (db, files) = (server.engine.db(), &server.engine.storage().filestore);
    files
        .put(OLD_COPY, b"The copy of the older version")
        .await
        .unwrap();
    let recover = || gantry_server::kept_uploads::recover(&server.state, true);
    let sha256 = as_before(&server, &link, "tides.txt", "High tide 06:12", true).await;
    recover().await.unwrap();
    files.forget_recent_puts();

    // The transfer of the second one is there already, without its entries in the log.
    as_before(&server, &link, "tides.txt", "High tide 06:12", true).await;
    let entry = db
        .audit_logs_of("share.external_upload")
        .unwrap()
        .pop()
        .unwrap();
    let mut item = db.quarantine_items_for_file(&sha256).unwrap().remove(0);
    item.id = "tx-stopped-in-between".into();
    item.gatekeeper_summary["kept_entry"] = json!(entry.id);
    db.put_quarantine_item(&item).unwrap();
    // Somebody or something changed this one on the disk.
    let damaged = as_before(&server, &link, "plan.txt", "Berth 4", true).await;
    std::fs::write(files.shard_path(&damaged).unwrap(), "Berth 5").unwrap();

    let found = recover().await.unwrap();
    assert_eq!(
        (found.opened, found.gone, found.left),
        (1, 1, 0),
        "{found:?}"
    );
    assert_eq!(
        db.quarantine_items_for_file(&sha256).unwrap().len(),
        2,
        "no third one"
    );
    let path = "/api/v4/transfer/quarantine/tx-stopped-in-between/download";
    let (status, got) = server.call(&amira, "get", path, &Value::Null).await;
    assert_eq!((status, got.as_str()), (200, "High tide 06:12"));
    let outcome = db
        .audit_logs_of("share.upload_recovered")
        .unwrap()
        .pop()
        .unwrap()
        .outcome;
    assert_eq!(outcome, "damaged");
    assert!(
        !files.exists(OLD_COPY).await.unwrap(),
        "the old copy leads nowhere"
    );
    // The mails were about each file once.
    let told = db.audit_logs_of("share.recovery_told").unwrap();
    let opened: Vec<_> = told.iter().map(|it| it.detail["opened"].clone()).collect();
    assert_eq!(opened, [json!(1), json!(1)]);
}

/// Follow docs/PORTAL_PILOT.md with two independent application stores.
#[tokio::test]
async fn portal_uploads_need_an_independent_decision_and_stay_with_one_client() {
    let server = Server::new();
    let other = Server::new();
    let sponsor = person(&server, "sponsor", &["approver"]);
    let reviewer = person(&server, "reviewer", &["approver"]);
    let db = server.engine.db();
    let mut sponsor_user = db.get_user("sponsor").unwrap().unwrap();
    sponsor_user.classification = "TLP:GREEN".into();
    db.put_user(&sponsor_user).unwrap();
    let mut profile = gantry_models::GatekeeperProfile::preset_default();
    profile.name = "portal-pilot".into();
    profile.is_builtin = false;
    profile.block_on_type_mismatch = true;
    profile.dlp_mode = gantry_models::DlpGateMode::Block;
    profile.dlp_policy_name = "strict".into();
    db.put_gatekeeper_profile(&profile).unwrap();
    let mut policy = gantry_models::DirectionalPolicy::preset_external_exchange();
    policy.require_human_approval_low_to_high = true;
    policy.allow_urgent_override = false;
    db.put_directional_policy(&policy).unwrap();
    let ask = json!({
        "entity_name": "Applicant", "mode": "write_only", "classification": "TLP:GREEN",
        "profile_name": "portal-pilot", "max_uses": 3, "expires_in_hours": 1,
        "retention_purpose": "Portal pilot"
    });
    let (status, share) = call(&server, &sponsor, "post", "/api/v4/shares", ask).await;
    assert_eq!(status, 200);
    let text = "Planning submission for lot seven";
    assert!(upload(&other, &share, "wrong.txt", text).await.0 >= 400);
    for (name, data, reason) in [
        ("submission.txt", text, None),
        (
            "contact.txt",
            "Contact test@example.org",
            Some("dlp_violation"),
        ),
        (
            "marked.txt",
            "TLP:AMBER\nMinutes of today",
            Some("marking_mismatch"),
        ),
    ] {
        let (status, sent) = upload(&server, &share, name, data).await;
        assert_eq!(status, 200, "{name}");
        let id = sent["api_response"]["quarantine_id"]
            .as_str()
            .expect("held");
        let item = db.get_quarantine_item(id).unwrap().unwrap();
        assert_eq!(item.status.as_str(), "pending_review");
        assert!(other.engine.db().get_quarantine_item(id).unwrap().is_none());
        let path = format!("/api/v4/transfer/quarantine/{id}");
        let download = format!("{path}/download");
        assert!(
            server
                .call(&sponsor, "get", &download, &Value::Null)
                .await
                .0
                >= 400
        );
        let review = format!("{path}/review");
        let decide =
            |action: &str| json!({"action":action,"justification":"Portal pilot decision"});
        assert_eq!(
            call(&server, &sponsor, "post", &review, decide("approve"))
                .await
                .0,
            403
        );
        let action = if let Some(reason) = reason {
            let reasons = serde_json::to_value(item.reasons).unwrap();
            assert!(
                reasons.as_array().unwrap().contains(&json!(reason)),
                "{name}: {reasons}"
            );
            "reject"
        } else {
            "approve"
        };
        let (code, reply) = call(&server, &reviewer, "post", &review, decide(action)).await;
        assert_eq!(code, 200, "{name}: {reply}");
        let (code, content) = server.call(&sponsor, "get", &download, &Value::Null).await;
        if reason.is_none() {
            assert_eq!((code, content.as_str()), (200, text));
        } else {
            let rejected = db.get_quarantine_item(id).unwrap().unwrap();
            assert_eq!(
                rejected.status,
                gantry_models::QuarantineStatus::Rejected,
                "{name}"
            );
            let decision = rejected.approvals.last().expect("recorded rejection");
            assert_eq!(decision.action, "reject", "{name}");
            assert_eq!(decision.reviewer, "reviewer", "{name}");
            assert!(code >= 400, "{name}");
        }
    }
}
