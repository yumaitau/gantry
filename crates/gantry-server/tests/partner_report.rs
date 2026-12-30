//! What an auditor has to be able to show about one partner, and what a sender sees about their own files.

#[path = "support/server.rs"]
mod server;

use axum::body::Body;
use axum::http::Request;
use gantry_store::BlobStore;
use serde_json::{json, Value};
use server::Server;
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
    assert_eq!(outcomes, ["Sent out", "Sent out", "Rejected"], "{lines}");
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
    let files = &server.engine.storage().filestore;
    assert!(files
        .exists(item["sha256"].as_str().unwrap())
        .await
        .unwrap());
}
