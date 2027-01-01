//! What an auditor has to be able to show about one partner, and what a sender sees about their own files.

#[path = "support/server.rs"]
mod server;

use axum::body::Body;
use axum::http::Request;
use gantry_store::BlobStore;
use serde_json::{json, Value};
use server::Server;
use sha2::{Digest, Sha256};
use tower::ServiceExt;

async fn call(server: &Server, who: &str, method: &str, path: &str, body: Value) -> (u16, Value) {
    let (status, reply) = server.call(who, method, path, &body).await;
    let reply: Value = serde_json::from_str(&reply).unwrap_or(json!(reply));
    let answer = &reply["api_response"];
    (
        status,
        if answer.is_null() {
            reply
        } else {
            answer.clone()
        },
    )
}

/// Somebody with these roles, who is cleared for everything.
fn person(server: &Server, name: &str, roles: &[&str]) -> String {
    let session = server.person(name, false);
    let mut user = server.engine.db().get_user(name).unwrap().unwrap();
    user.classification = "TLP:RED".into();
    user.roles.extend(roles.iter().map(|it| it.to_string()));
    server.engine.db().put_user(&user).unwrap();
    session
}

async fn send(server: &Server, who: &str, name: &str, content: &str, marking: &str) -> Value {
    let path = format!(
        "/api/v4/transfer/submit?filename={name}&policy=external-exchange&classification={marking}\
         &target_classification=TLP:CLEAR&target_domain=Harbour%20Supplies&retention_purpose=Agreed"
    );
    let request = Request::post(path)
        .header("cookie", who)
        .header("content-type", "application/octet-stream")
        .body(Body::from(content.to_string()))
        .unwrap();
    let answer = server.app.clone().oneshot(request).await.unwrap();
    let body = axum::body::to_bytes(answer.into_body(), 1 << 20)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert!(body["api_response"]["transfer"]["id"].is_string(), "{body}");
    body["api_response"].clone()
}

async fn download(server: &Server, link: &Value) -> u16 {
    let path = format!("{}/download", link["api_url"].as_str().unwrap());
    let request = Request::get(path).body(Body::empty()).unwrap();
    let answer = server.app.clone().oneshot(request).await.unwrap();
    let status = answer.status().as_u16();
    axum::body::to_bytes(answer.into_body(), 1 << 20)
        .await
        .unwrap();
    status
}

fn share(sha256: &Value, marking: &str) -> Value {
    json!({ "entity_name": "Harbour Supplies", "mode": "read_only", "file_sha256": sha256,
        "classification": marking, "max_uses": 3 })
}

fn review(id: &Value) -> String {
    format!(
        "/api/v4/transfer/quarantine/{}/review",
        id.as_str().unwrap()
    )
}

const PERIOD: &str = "from=2020-01-01T00:00:00%2B11:00&to=2099-01-01T00:00:00Z";

#[tokio::test]
async fn an_auditor_can_show_what_one_partner_got() {
    let server = Server::new();
    let (maya, tom, olivia) = (
        person(&server, "maya", &[]),
        person(&server, "tom", &["approver"]),
        person(&server, "olivia", &["auditor"]),
    );
    let plan = send(
        &server,
        &maya,
        "plan.txt",
        "Crane 2 is out of service\n",
        "TLP:AMBER",
    )
    .await;
    let plan = &plan["transfer"];
    let approve = json!({ "action": "approve", "justification": "Read it, agreed" });
    assert_eq!(
        call(&server, &tom, "post", &review(&plan["id"]), approve)
            .await
            .0,
        200
    );
    let (status, link) = call(
        &server,
        &tom,
        "post",
        "/api/v4/shares",
        share(&plan["sha256"], "TLP:AMBER"),
    )
    .await;
    assert_eq!(status, 200, "{link}");
    assert_eq!(download(&server, &link).await, 200);
    // Whoever sent it sees that the partner has it.
    let own = format!(
        "/api/v4/transfer/quarantine/{}",
        plan["id"].as_str().unwrap()
    );
    let (_, seen) = call(&server, &maya, "get", &own, Value::Null).await;
    assert_eq!(seen["links"][0]["partner"], "Harbour Supplies", "{seen}");
    assert_eq!(seen["links"][0]["downloads"], 1);
    // One by the policy, one that is rejected, and one for somebody else.
    let tides = send(
        &server,
        &maya,
        "tides.txt",
        "High tide 06:12\n",
        "TLP:CLEAR",
    )
    .await;
    assert_eq!(tides["released"], true, "{tides}");
    let fuel = send(
        &server,
        &maya,
        "fuel.txt",
        "Fuel for the tug\n",
        "TLP:AMBER",
    )
    .await;
    let reject = json!({ "action": "reject", "justification": "Not for them" });
    assert_eq!(
        call(
            &server,
            &tom,
            "post",
            &review(&fuel["transfer"]["id"]),
            reject
        )
        .await
        .0,
        200
    );

    let report = format!("/api/v4/transfer/report?partner=harbour&{PERIOD}");
    assert_eq!(
        call(&server, &tom, "get", &report, Value::Null).await.0,
        403
    );
    let (status, answer) = call(
        &server,
        &olivia,
        "get",
        &format!("{report}&sign=true"),
        Value::Null,
    )
    .await;
    assert_eq!(status, 200, "{answer}");
    assert!(answer["signature"]["signature_b64"].is_string());
    let report_of = |answer: &Value| -> Value {
        serde_json::from_str(answer["payload"].as_str().unwrap()).unwrap()
    };
    let lines = report_of(&answer)["lines"].clone();
    let outcomes: Vec<_> = lines
        .as_array()
        .unwrap()
        .iter()
        .map(|it| &it["outcome"])
        .collect();
    assert_eq!(outcomes, ["Released", "Released", "Rejected"], "{lines}");
    let first = &lines[0];
    assert_eq!(
        (&first["marking"], &first["released_as"]),
        (&json!("TLP:AMBER"), &json!("TLP:CLEAR"))
    );
    assert_eq!(first["decisions"][0]["why"], "Read it, agreed");
    assert_eq!(
        (
            &first["links"][0]["made_by"],
            first["links"][0]["taken_at"].as_array().unwrap().len()
        ),
        (&json!("tom"), 1)
    );
    assert_eq!(first["misfits"], json!([]));
    assert_eq!(
        (&lines[1]["released_by_policy"], &lines[1]["links"]),
        (&json!(true), &json!([]))
    );

    // The reason for the approval stays when the release is taken back.
    let back = json!({ "action": "withdraw", "justification": "An old version" });
    assert_eq!(
        call(&server, &maya, "post", &review(&plan["id"]), back)
            .await
            .0,
        200
    );
    let (_, answer) = call(
        &server,
        &olivia,
        "get",
        &format!("{report}&format=csv"),
        Value::Null,
    )
    .await;
    let csv = answer["payload"].as_str().unwrap();
    let line = csv.lines().find(|it| it.contains("plan.txt")).unwrap();
    assert!(
        line.contains("Taken back") && line.contains("agreed") && line.contains("An old version"),
        "{line}"
    );
    let (_, other) = call(
        &server,
        &olivia,
        "get",
        &format!("/api/v4/transfer/report?partner=pilots&{PERIOD}"),
        Value::Null,
    )
    .await;
    assert_eq!(other["total"], 0);
    // The log finds the partner as well, and exports just that.
    for path in [
        "/api/v4/system/audit?text=harbour%20supplies",
        "/api/v4/system/audit/export?format=json&text=harbour%20supplies",
    ] {
        let (status, found) = call(&server, &olivia, "get", path, Value::Null).await;
        assert_eq!(status, 200, "{found}");
        let found = found.to_string();
        assert!(
            found.contains("share.external_download") && found.contains("transfer.submit"),
            "{found}"
        );
        assert!(!found.contains("auth.login"));
    }
}

/// Somebody who can write to the database moves a transfer into another month.
#[tokio::test]
async fn another_date_in_the_record_does_not_fit_the_log() {
    let server = Server::new();
    let (maya, olivia) = (
        person(&server, "maya", &[]),
        person(&server, "olivia", &["auditor"]),
    );
    let sent = send(
        &server,
        &maya,
        "tides.txt",
        "High tide 06:12\n",
        "TLP:CLEAR",
    )
    .await;
    let db = server.engine.db();
    let mut item = db
        .get_quarantine_item(sent["transfer"]["id"].as_str().unwrap())
        .unwrap()
        .unwrap();
    item.created_at -= chrono::Duration::days(40);
    db.put_quarantine_item(&item).unwrap();
    // The date has a column of its own.
    let disk = rusqlite::Connection::open(server.database()).unwrap();
    disk.execute(
        "UPDATE transfer_quarantine SET created_at = ?1",
        [item.created_at.to_rfc3339()],
    )
    .unwrap();
    let (_, answer) = call(
        &server,
        &olivia,
        "get",
        &format!("/api/v4/transfer/report?{PERIOD}"),
        Value::Null,
    )
    .await;
    let answer = answer["payload"].as_str().unwrap();
    assert!(answer.contains("by the audit log, and on"), "{answer}");
}

/// A file without a mark can be shared by its checksum. Whoever sent it has to be able to stop that, and to know who has it.
#[tokio::test]
async fn a_link_to_a_file_that_the_policy_released_ends_with_its_transfer() {
    let server = Server::new();
    let (maya, tom) = (
        person(&server, "maya", &[]),
        person(&server, "tom", &["approver"]),
    );
    let sent = send(
        &server,
        &maya,
        "tides.txt",
        "High tide 06:12\n",
        "TLP:CLEAR",
    )
    .await;
    let item = &sent["transfer"];
    assert_eq!(
        (&sent["released"], &item["can_be_shared"]),
        (&json!(true), &json!(true))
    );
    let (status, link) = call(
        &server,
        &tom,
        "post",
        "/api/v4/shares",
        share(&item["sha256"], "TLP:CLEAR"),
    )
    .await;
    assert_eq!(status, 200, "{link}");
    assert_eq!(link["share"]["quarantine_id"], item["id"]);
    assert_eq!(download(&server, &link).await, 200);
    let back = json!({ "action": "withdraw", "justification": "An old version" });
    let (status, reply) = call(&server, &maya, "post", &review(&item["id"]), back).await;
    assert_eq!(status, 200, "{reply}");
    assert_eq!(
        (
            &reply["links_ended"],
            &reply["links_left"],
            &reply["had_left"]
        ),
        (&json!(1), &json!(0), &json!(1))
    );
    assert_eq!(download(&server, &link).await, 403);
}

#[tokio::test]
async fn whoever_sent_a_file_can_call_it_off_while_it_waits() {
    let server = Server::new();
    let (maya, tom) = (
        person(&server, "maya", &[]),
        person(&server, "tom", &["approver"]),
    );
    let sent = send(
        &server,
        &maya,
        "plan.txt",
        "Crane 2 is out of service\n",
        "TLP:AMBER",
    )
    .await;
    let item = &sent["transfer"];
    assert_eq!(item["who_can_release"], "approver", "{sent}");
    let back = json!({ "action": "withdraw", "justification": "The wrong version" });
    assert_eq!(
        call(&server, &tom, "post", &review(&item["id"]), back.clone())
            .await
            .0,
        409,
        "a reviewer rejects it"
    );
    let (status, reply) = call(&server, &maya, "post", &review(&item["id"]), back).await;
    assert_eq!(
        (status, &reply["status"]),
        (200, &json!("rejected")),
        "{reply}"
    );
    let approve = json!({ "action": "approve", "justification": "x" });
    assert_eq!(
        call(&server, &tom, "post", &review(&item["id"]), approve)
            .await
            .0,
        409
    );
    // The refusal says what helps.
    let approve = json!({ "action": "approve", "justification": "x" });
    let (_, reply) = call(&server, &tom, "post", &review(&item["id"]), approve).await;
    assert!(
        reply.to_string().contains("put it back for review"),
        "{reply}"
    );
    let files = &server.engine.storage().filestore;
    assert!(files
        .exists(item["sha256"].as_str().unwrap())
        .await
        .unwrap());
}

/// An inspector asks about February, and the file was approved in January.
#[tokio::test]
async fn the_report_has_what_was_shared_in_the_period_however_old_the_file_is() {
    let server = Server::new();
    let (maya, tom, olivia) = (
        person(&server, "maya", &[]),
        person(&server, "tom", &["approver"]),
        person(&server, "olivia", &["auditor"]),
    );
    let plan = send(
        &server,
        &maya,
        "plan.txt",
        "Crane 2 is out of service\n",
        "TLP:AMBER",
    )
    .await;
    let plan = &plan["transfer"];
    let approve = json!({ "action": "approve", "justification": "Read it, agreed" });
    call(&server, &tom, "post", &review(&plan["id"]), approve).await;
    let db = server.engine.db();
    let mut item = db
        .get_quarantine_item(plan["id"].as_str().unwrap())
        .unwrap()
        .unwrap();
    let long_ago = item.created_at - chrono::Duration::days(20);
    (item.created_at, item.updated_at) = (long_ago, long_ago);
    item.approvals[0].decided_at = long_ago;
    db.put_quarantine_item(&item).unwrap();
    let disk = rusqlite::Connection::open(server.database()).unwrap();
    let change = "UPDATE transfer_quarantine SET created_at = ?1, updated_at = ?1";
    disk.execute(change, [long_ago.to_rfc3339()]).unwrap();
    // The log is from then too, so that both fit together.
    let at = |days: i64| {
        (chrono::Utc::now() - chrono::Duration::days(days)).format("%Y-%m-%dT%H:%M:%SZ")
    };
    let recent = format!(
        "/api/v4/transfer/report?partner=harbour&from={}&to={}",
        at(2),
        at(-1)
    );
    let (_, answer) = call(&server, &olivia, "get", &recent, Value::Null).await;
    assert_eq!(answer["total"], 0, "nothing happened with it: {answer}");
    // Its record does not fit the log any more, so the link is written there directly.
    let link = json!({ "entity_name": "Harbour Supplies", "sha256": item.sha256, "filename": "plan.txt",
        "classification": "TLP:AMBER", "quarantine_id": item.id });
    db.append_audit_log("tom", "share.create", "shr-1", "success", link)
        .unwrap();
    db.append_audit_log(
        "external:Harbour Supplies",
        "share.external_download",
        "shr-1",
        "success",
        json!({}),
    )
    .unwrap();
    let (_, answer) = call(&server, &olivia, "get", &recent, Value::Null).await;
    assert_eq!(answer["total"], 1, "{answer}");
    let payload = answer["payload"].as_str().unwrap();
    assert!(
        payload.contains("plan.txt") && payload.contains("Read it, agreed"),
        "{payload}"
    );
}

#[tokio::test]
async fn the_report_leaves_out_what_the_reader_is_not_cleared_for() {
    let server = Server::new();
    let maya = person(&server, "maya", &[]);
    let ada = server.person("ada", true);
    let mut user = server.engine.db().get_user("ada").unwrap().unwrap();
    user.classification = "TLP:CLEAR".into();
    server.engine.db().put_user(&user).unwrap();
    send(
        &server,
        &maya,
        "secret-plan.txt",
        "Crane 2 is out of service\n",
        "TLP:RED",
    )
    .await;
    send(
        &server,
        &maya,
        "tides.txt",
        "High tide 06:12\n",
        "TLP:CLEAR",
    )
    .await;
    let path = format!("/api/v4/transfer/report?{PERIOD}");
    let (status, answer) = call(&server, &ada, "get", &path, Value::Null).await;
    assert_eq!(
        (status, &answer["total"], &answer["above_clearance"]),
        (200, &json!(1), &json!(1))
    );
    let answer = answer.to_string();
    assert!(
        !answer.contains("secret-plan") && answer.contains("tides.txt"),
        "{answer}"
    );
}

/// One of two has approved it, and then its sender calls it off. It was never out.
#[tokio::test]
async fn one_of_two_approvals_releases_nothing_and_ends_no_links() {
    let server = Server::new();
    let (maya, tom, olivia) = (
        person(&server, "maya", &[]),
        person(&server, "tom", &["approver"]),
        person(&server, "olivia", &["auditor"]),
    );
    let tides = send(
        &server,
        &maya,
        "tides.txt",
        "High tide 06:12\n",
        "TLP:CLEAR",
    )
    .await;
    let sha256 = tides["transfer"]["sha256"].clone();
    let (status, link) = call(
        &server,
        &tom,
        "post",
        "/api/v4/shares",
        share(&sha256, "TLP:CLEAR"),
    )
    .await;
    assert_eq!(status, 200, "{link}");
    let again = json!({
        "id": "tx-2", "filename": "tides-again.txt", "sha256": sha256, "submitter": "maya",
        "status": "pending_review", "direction": "high_to_low", "policy_name": "external-exchange",
        "classification": "TLP:CLEAR", "target_classification": "TLP:CLEAR", "target_domain": "Harbour Supplies",
        "reasons": ["manual_hold"], "required_approvals": 2,
        "approvals": [{ "reviewer": "kim", "action": "approve" }],
    });
    server.put_transfer(&serde_json::from_value(again).unwrap());
    let off = json!({ "action": "withdraw", "justification": "Sent twice" });
    let (status, reply) = call(&server, &maya, "post", &review(&json!("tx-2")), off).await;
    assert_eq!((status, &reply["links_ended"]), (200, &json!(0)), "{reply}");
    gantry_core::housekeeping::run_housekeeping_once(server.engine.storage()).await;
    assert_eq!(
        download(&server, &link).await,
        200,
        "it has nothing to do with that"
    );
    let path = format!("/api/v4/transfer/report?{PERIOD}");
    let (_, answer) = call(&server, &olivia, "get", &path, Value::Null).await;
    let report: Value = serde_json::from_str(answer["payload"].as_str().unwrap()).unwrap();
    let lines = report["lines"].as_array().unwrap();
    let line = lines.iter().find(|it| it["transfer_id"] == "tx-2").unwrap();
    assert_eq!(
        (&line["outcome"], &line["released_at"]),
        (&json!("Called off"), &Value::Null)
    );
}

/// The same bytes can be at a higher place too. A partner learns neither that marking nor the name there.
#[tokio::test]
async fn a_link_to_a_public_file_says_nothing_about_other_transfers_of_it() {
    let transfer = |id: &str, name: &str, sha256: &Value, from: &str, to: &str| {
        let is_down = from != "TLP:CLEAR";
        let approvals = match is_down {
            true => json!([{ "reviewer": "kim", "action": "approve" }]),
            false => json!([]),
        };
        json!({
            "id": id, "filename": name, "sha256": sha256, "clean_sha256": sha256, "submitter": "maya",
            "status": "approved_released", "policy_name": "external-exchange",
            "direction": if is_down { "high_to_low" } else { "low_to_high" }, "target_domain": "Fleet HQ",
            "classification": from, "target_classification": to, "approvals": approvals,
            "gatekeeper_summary": { "stages": [
                { "stage": "deep_cdr", "status": "pass" }, { "stage": "proactive_dlp", "status": "pass" },
            ] },
        })
    };
    // Sent to a public place too, only up, and only from one place above to another.
    for (is_sent, others) in [
        (true, vec![("tx-up", "TLP:CLEAR", "TLP:AMBER")]),
        (false, vec![("tx-up", "TLP:CLEAR", "TLP:AMBER")]),
        (false, vec![("tx-down", "TLP:AMBER", "TLP:GREEN")]),
    ] {
        let server = Server::new();
        let (maya, tom, olivia) = (
            person(&server, "maya", &[]),
            person(&server, "tom", &["approver"]),
            person(&server, "olivia", &["auditor"]),
        );
        let content = "High tide 06:12\n";
        let sha256 = json!(hex::encode(Sha256::digest(content)));
        let db = server.engine.db();
        if is_sent {
            send(&server, &maya, "tides.txt", content, "TLP:CLEAR").await;
        } else {
            let files = &server.engine.storage().filestore;
            files
                .put(sha256.as_str().unwrap(), content.as_bytes())
                .await
                .unwrap();
            let now = chrono::Utc::now();
            let file = json!({ "sha256": sha256, "md5": "", "sha1": "", "size": 16, "type": "text/plain",
                "classification": "TLP:CLEAR", "seen_first": now, "seen_last": now });
            db.put_file(&serde_json::from_value(file).unwrap()).unwrap();
        }
        for (id, from, to) in &others {
            let item = transfer(id, "operation-heron.txt", &sha256, from, to);
            server.put_transfer(&serde_json::from_value(item).unwrap());
        }
        let mut ask = share(&sha256, "TLP:CLEAR");
        if !is_sent {
            let (status, why) = call(&server, &tom, "post", "/api/v4/shares", ask.clone()).await;
            let why = why.to_string();
            assert!(
                status == 403 && why.contains("Enter one under Name that they see"),
                "{why}"
            );
            assert!(!why.contains("heron"), "{why}");
            ask["filename"] = json!("high-water.txt");
        }
        let (status, link) = call(&server, &tom, "post", "/api/v4/shares", ask).await;
        assert_eq!(status, 200, "{others:?}: {link}");
        let page = link["api_url"].as_str().unwrap();
        let (_, page) = call(&server, "", "get", page, Value::Null).await;
        assert_eq!(page["classification"], "TLP:CLEAR", "{others:?}: {page}");
        assert!(!page.to_string().contains("heron"), "{others:?}: {page}");
        let name = if is_sent {
            "tides.txt"
        } else {
            "high-water.txt"
        };
        assert_eq!(page["filename"], name, "{page}");
        // Nor does the report say that the other transfer went to this partner.
        let path = format!("/api/v4/transfer/report?partner=harbour&{PERIOD}");
        let (_, answer) = call(&server, &olivia, "get", &path, Value::Null).await;
        let report = answer["payload"].as_str().unwrap();
        assert!(
            answer["total"] == 1 && !report.contains("heron"),
            "{others:?}: {report}"
        );
    }
}

/// Whoever takes a release back wants to know who had the file, also after two months.
#[tokio::test]
async fn links_that_have_ended_stay_on_record() {
    let server = Server::new();
    let (maya, tom) = (
        person(&server, "maya", &[]),
        person(&server, "tom", &["approver"]),
    );
    let tides = send(
        &server,
        &maya,
        "tides.txt",
        "High tide 06:12\n",
        "TLP:CLEAR",
    )
    .await;
    let (_, link) = call(
        &server,
        &tom,
        "post",
        "/api/v4/shares",
        share(&tides["transfer"]["sha256"], "TLP:CLEAR"),
    )
    .await;
    let id = link["share"]["id"].as_str().unwrap();
    let db = server.engine.db();
    db.keep_shares_for(365);
    let disk = rusqlite::Connection::open(server.database()).unwrap();
    // It was made long ago, and ended today.
    let long_ago = (chrono::Utc::now() - chrono::Duration::days(400)).to_rfc3339();
    disk.execute("UPDATE external_shares SET created_at = ?1", [long_ago])
        .unwrap();
    db.revoke_external_share(id, "by sam").unwrap();
    // Ending it again does not make it younger.
    let ended = db.get_external_share_by_id(id).unwrap().unwrap().revoked_at;
    assert!(ended.is_some());
    db.revoke_external_share(id, "by sam").unwrap();
    assert_eq!(
        db.get_external_share_by_id(id).unwrap().unwrap().revoked_at,
        ended
    );
    gantry_core::housekeeping::run_housekeeping_once(server.engine.storage()).await;
    assert!(db.get_external_share_by_id(id).unwrap().is_some());
    for (days, is_there) in [(60, true), (400, false)] {
        let ended = (chrono::Utc::now() - chrono::Duration::days(days)).to_rfc3339();
        disk.execute("UPDATE external_shares SET expires_at = ?1", [ended])
            .unwrap();
        gantry_core::housekeeping::run_housekeeping_once(server.engine.storage()).await;
        assert_eq!(
            db.get_external_share_by_id(id).unwrap().is_some(),
            is_there,
            "{days} days"
        );
    }
}

/// Two links to a public file from long ago, of which only one was used now. Both belong to what happened to the file.
#[tokio::test]
async fn the_report_has_the_other_links_to_a_file_too() {
    let server = Server::new();
    let olivia = person(&server, "olivia", &["auditor"]);
    let at = |days: i64| chrono::Utc::now() - chrono::Duration::days(days);
    let (sha256, db) = ("ab".repeat(32), server.engine.db());
    let item = json!({
        "id": "tx-old", "filename": "tides.txt", "sha256": sha256, "submitter": "maya", "status": "expired",
        "direction": "lateral", "policy_name": "external-exchange", "target_domain": "Harbour Supplies",
        "classification": "TLP:CLEAR", "target_classification": "TLP:CLEAR", "created_at": at(60), "updated_at": at(50),
    });
    server.put_transfer(&serde_json::from_value(item).unwrap());
    let link = json!({ "entity_name": "Harbour Supplies", "sha256": sha256, "filename": "tides.txt",
        "classification": "TLP:CLEAR" });
    for id in ["shr-idle", "shr-used"] {
        db.append_audit_log("tom", "share.create", id, "success", link.clone())
            .unwrap();
    }
    // The period begins after both were made. Nobody can put an earlier time into the log.
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let from = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    db.append_audit_log(
        "external:Harbour Supplies",
        "share.external_download",
        "shr-used",
        "success",
        json!({}),
    )
    .unwrap();
    let path =
        format!("/api/v4/transfer/report?partner=harbour&from={from}&to=2099-01-01T00:00:00Z");
    let (status, answer) = call(&server, &olivia, "get", &path, Value::Null).await;
    assert_eq!((status, &answer["total"]), (200, &json!(1)), "{answer}");
    let report: Value = serde_json::from_str(answer["payload"].as_str().unwrap()).unwrap();
    let links = report["lines"][0]["links"].as_array().unwrap();
    assert_eq!(links.len(), 2, "{report}");
}

#[tokio::test]
async fn a_link_without_a_transfer_has_no_record_of_either_check() {
    let server = Server::new();
    let who = person(&server, "olivia", &["auditor"]);
    let link = json!({ "entity_name":"Harbour", "sha256":"ab".repeat(32), "filename":"notice.txt", "classification":"TLP:CLEAR" });
    server
        .engine
        .db()
        .append_audit_log("tom", "share.create", "shr-alone", "success", link)
        .unwrap();
    for format in ["json", "csv"] {
        let path = format!("/api/v4/transfer/report?{PERIOD}&format={format}");
        let (code, answer) = call(&server, &who, "get", &path, Value::Null).await;
        assert_eq!(code, 200);
        let payload = answer["payload"].as_str().unwrap();
        assert_eq!(
            payload.to_lowercase().matches("not recorded").count(),
            2,
            "{payload}"
        );
    }
}
