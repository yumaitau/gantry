//! Stop everything to and from a partner in one place, and let them back in.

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

/// What somebody outside gets who opens the link.
async fn open(server: &Server, link: &Value) -> u16 {
    let request = Request::get(link["api_url"].as_str().unwrap()).body(Body::empty());
    let answer = server.app.clone().oneshot(request.unwrap()).await.unwrap();
    answer.status().as_u16()
}

async fn link(server: &Server, who: &str, partner: &str) -> (u16, Value) {
    let ask = json!({ "entity_name": partner, "mode": "write_only", "max_uses": 9, "classification": "TLP:CLEAR" });
    call(server, who, "post", "/api/v4/shares", ask).await
}

fn entries(server: &Server, action: &str) -> usize {
    let (log, _) = server.engine.db().list_audit_logs(500, 0, None).unwrap();
    log.iter().filter(|it| it.action == action).count()
}

const STOPS: &str = "/api/v4/partners/stops";

#[tokio::test]
async fn a_stop_counts_everywhere_at_once_and_ends_without_a_loss() {
    let server = Server::new();
    let (dana, sam) = (
        person(&server, "dana", &["approver"]),
        person(&server, "sam", &[]),
    );
    let root = server.person("root", true);
    let (_, theirs) = link(&server, &sam, "Harbour Pilots").await;
    let (_, others) = link(&server, &sam, "Port Office").await;
    let send = json!({ "content": "Tides", "filename": "tides.txt", "target_domain": "HARBOUR PILOTS",
        "policy": "one-way-low-to-high" });
    let (status, sent) = call(
        &server,
        &sam,
        "post",
        "/api/v4/transfer/submit",
        send.clone(),
    )
    .await;
    assert_eq!(status, 200, "{sent}");
    let sent = sent["transfer"]["id"].as_str().unwrap().to_string();

    let ask = json!({ "name": "Harbour Pilots", "words": ["harbour pilots"], "mail_domains": ["@pilots.example"],
        "reason": "Somebody else reads their mail" });
    let (status, reach) = call(
        &server,
        &dana,
        "post",
        &format!("{STOPS}/preview"),
        json!({ "words": ["harbour pilots"] }),
    )
    .await;
    assert_eq!(status, 200, "{reach}");
    assert_eq!(reach["links"], json!({ "Harbour Pilots": 1 }));
    assert_eq!(reach["other_names"], json!(["Port Office"]));
    assert_eq!(open(&server, &theirs).await, 200, "a preview stops nothing");

    assert_eq!(call(&server, &sam, "post", STOPS, ask.clone()).await.0, 403);
    let (status, stopped) = call(&server, &dana, "post", STOPS, ask).await;
    assert_eq!(status, 200, "{stopped}");
    for _ in 0..3 {
        assert_eq!(open(&server, &theirs).await, 403);
    }
    assert_eq!(
        entries(&server, "share.refused"),
        1,
        "one entry for many tries"
    );
    assert_eq!(open(&server, &others).await, 200);
    let (status, refused) = link(&server, &sam, "harbour  pilots").await;
    assert_eq!(status, 403, "{refused}");
    assert_eq!(
        call(&server, &sam, "post", "/api/v4/transfer/submit", send)
            .await
            .0,
        403
    );
    let path = format!("/api/v4/transfer/quarantine/{sent}/download");
    assert_eq!(server.call(&sam, "get", &path, &Value::Null).await.0, 403);
    assert!(entries(&server, "partner.turned_away") >= 1);
    let (_, shares) = call(&server, &sam, "get", "/api/v4/shares", Value::Null).await;
    let items = shares["items"].as_array().unwrap();
    let theirs_in_list = items
        .iter()
        .find(|it| it["id"] == theirs["share"]["id"])
        .unwrap();
    assert_eq!(
        (&theirs_in_list["stopped"], &theirs_in_list["revoked"]),
        (&json!(true), &json!(false))
    );

    // On Monday.
    let end = format!("{STOPS}/{}/end", stopped["stop"]["id"].as_str().unwrap());
    let back = json!({ "note": "They have new passwords", "end_links": false });
    assert_eq!(
        call(&server, &dana, "post", &end, back.clone()).await.0,
        403,
        "that is for administrators"
    );
    assert_eq!(
        call(&server, &root, "post", &end, back.clone()).await.0,
        200
    );
    assert_eq!(open(&server, &theirs).await, 200, "nothing was lost");
    assert_eq!(server.call(&sam, "get", &path, &Value::Null).await.0, 200);
    assert_eq!(call(&server, &root, "post", &end, back).await.0, 409);
    assert_eq!(
        (
            entries(&server, "partner.stop"),
            entries(&server, "partner.stop.end")
        ),
        (1, 1)
    );
}

/// Whoever read the partner's mail has the links in it too.
#[tokio::test]
async fn links_from_before_can_end_when_the_partner_comes_back() {
    let server = Server::new();
    let (root, sam) = (server.person("root", true), person(&server, "sam", &[]));
    let (_, theirs) = link(&server, &sam, "Pilots").await;
    let (_, others) = link(&server, &sam, "Port Office").await;
    let ask = json!({ "name": "Pilots", "words": ["pilots"], "reason": "Mailbox taken over" });
    let (_, stopped) = call(&server, &root, "post", STOPS, ask).await;
    let end = format!("{STOPS}/{}/end", stopped["stop"]["id"].as_str().unwrap());
    let back = json!({ "note": "New passwords", "end_links": true });
    let (status, answer) = call(&server, &root, "post", &end, back).await;
    assert_eq!(
        (status, &answer["links_ended"]),
        (200, &json!(1)),
        "{answer}"
    );
    assert_eq!(open(&server, &theirs).await, 403);
    assert_eq!(open(&server, &others).await, 200);
    assert_eq!(
        link(&server, &sam, "Pilots").await.0,
        200,
        "a new one works"
    );
}

#[tokio::test]
async fn a_stop_that_would_stop_nobody_or_everybody_is_refused() {
    let server = Server::new();
    let root = server.person("root", true);
    for (words, domains) in [
        (json!([]), json!([])),
        (json!(["a"]), json!([])),
        (json!(["bo@pilots.example"]), json!([])),
        (json!([]), json!(["example"])),
        (json!([]), json!(["pilots,example"])),
    ] {
        let ask =
            json!({ "name": "Pilots", "reason": "Test", "words": words, "mail_domains": domains });
        let (status, answer) = call(&server, &root, "post", STOPS, ask).await;
        assert_eq!(status, 400, "{answer}");
    }
    assert!(server.engine.db().open_partner_stops().unwrap().is_empty());
}

#[tokio::test]
async fn a_folder_of_a_stopped_partner_is_left_alone() {
    let server = Server::new();
    let root = server.person("root", true);
    let folder = json!({ "id": "drop", "name": "Harbour Pilots inbox", "kind": "watched_folder",
        "watch_subdir": "in", "output_subdir": "out", "quarantine_subdir": "held",
        "classification": "TLP:CLEAR", "target_classification": "TLP:CLEAR" });
    let (status, saved) = call(
        &server,
        &root,
        "put",
        "/api/v4/transfer/connectors/drop",
        folder,
    )
    .await;
    assert_eq!(status, 200, "{saved}");
    let run = "/api/v4/transfer/connectors/drop/run";
    assert_eq!(call(&server, &root, "post", run, Value::Null).await.0, 200);
    let ask = json!({ "name": "Pilots", "words": ["harbour pilots"], "reason": "Test" });
    let (_, stopped) = call(&server, &root, "post", STOPS, ask).await;
    assert_eq!(
        stopped["reach"]["folder_names"],
        json!(["Harbour Pilots inbox"])
    );
    let (status, refused) = call(&server, &root, "post", run, Value::Null).await;
    assert_eq!(status, 403, "{refused}");
}

/// Before, the report only looked at where a transfer went, and a folder says there what its policy says.
#[tokio::test]
async fn the_report_has_what_came_and_went_through_a_folder_of_the_partner() {
    let server = Server::new();
    let root = server.person("root", true);
    let folder = json!({ "id": "pilots-in", "name": "Harbour Pilots inbox", "kind": "watched_folder",
        "watch_subdir": "in", "output_subdir": "out", "quarantine_subdir": "held",
        "classification": "TLP:CLEAR", "target_classification": "TLP:CLEAR" });
    let path = "/api/v4/transfer/connectors/pilots-in";
    assert_eq!(call(&server, &root, "put", path, folder).await.0, 200);
    let place = server.state.data_dir().join("transfers/in");
    std::fs::create_dir_all(&place).unwrap();
    std::fs::write(place.join("tides.txt"), "High tide 06:12").unwrap();
    let (status, run) = call(&server, &root, "post", &format!("{path}/run"), Value::Null).await;
    assert_eq!((status, &run["processed"]), (200, &json!(1)), "{run}");
    for (partner, expected) in [("harbour pilots", 1), ("port office", 0)] {
        let partner = partner.replace(' ', "%20");
        let ask = format!("/api/v4/transfer/report?partner={partner}&from=2026-01-01T00:00:00Z&to=2099-01-01T00:00:00Z");
        let (status, report) = call(&server, &root, "get", &ask, Value::Null).await;
        assert_eq!(
            (status, &report["total"]),
            (200, &json!(expected)),
            "{report}"
        );
    }
}

/// The name of a folder does not always say whose it is. Its policy says where the files go.
#[tokio::test]
async fn a_folder_that_only_its_policy_names_is_left_alone_too() {
    let server = Server::new();
    let root = server.person("root", true);
    let (_, all) = call(
        &server,
        &root,
        "get",
        "/api/v4/transfer/policy",
        Value::Null,
    )
    .await;
    let items = all["items"].as_array().unwrap();
    let mut policy = items
        .iter()
        .find(|it| it["name"] == "one-way-low-to-high")
        .unwrap()
        .clone();
    policy["name"] = json!("to-pilots");
    policy["is_builtin"] = json!(false);
    policy["target_domain"] = json!("HARBOUR PILOTS");
    assert_eq!(
        call(
            &server,
            &root,
            "put",
            "/api/v4/transfer/policy/to-pilots",
            policy
        )
        .await
        .0,
        200
    );
    let folder = json!({ "id": "outbox-3", "name": "Outbox 3", "kind": "watched_folder", "watch_subdir": "in",
        "output_subdir": "out", "quarantine_subdir": "held", "directional_policy_name": "to-pilots",
        "classification": "TLP:CLEAR", "target_classification": "TLP:CLEAR" });
    let path = "/api/v4/transfer/connectors/outbox-3";
    assert_eq!(call(&server, &root, "put", path, folder).await.0, 200);
    let ask = json!({ "name": "Pilots", "words": ["harbour pilots"], "reason": "Test" });
    let (_, stopped) = call(&server, &root, "post", STOPS, ask).await;
    assert_eq!(stopped["reach"]["folder_names"], json!(["Outbox 3"]));
    let run = format!("{path}/run");
    assert_eq!(call(&server, &root, "post", &run, Value::Null).await.0, 403);
}

#[tokio::test]
async fn nobody_approves_a_file_for_a_stopped_partner_and_everybody_can_reject_it() {
    let server = Server::new();
    let (root, dana) = (
        server.person("root", true),
        person(&server, "dana", &["approver"]),
    );
    let send = json!({ "content": "Berths", "filename": "berths.txt", "target_domain": "Harbour Pilots",
        "policy": "bidirectional-controlled", "classification": "TLP:GREEN", "target_classification": "TLP:CLEAR" });
    let (_, sent) = call(&server, &root, "post", "/api/v4/transfer/submit", send).await;
    let id = sent["transfer"]["id"].as_str().unwrap();
    let ask = json!({ "name": "Pilots", "words": ["pilots"], "reason": "Test" });
    let (status, stopped) = call(&server, &dana, "post", STOPS, ask).await;
    assert_eq!(
        (status, &stopped["reach"]["waiting"]),
        (200, &json!(1)),
        "{stopped}"
    );
    let review = format!("/api/v4/transfer/quarantine/{id}/review");
    let decide = |action: &str| json!({ "action": action, "justification": "Test" });
    let (status, why) = call(&server, &dana, "post", &review, decide("approve")).await;
    assert_eq!(status, 403, "{why}");
    assert!(
        why.to_string()
            .contains("Nothing goes to or comes from Pilots for now"),
        "{why}"
    );
    assert_eq!(
        call(&server, &dana, "post", &review, decide("reject"))
            .await
            .0,
        200
    );
}

/// An approver sees the names of partners nowhere else, if the marking of the link is above their clearance.
#[tokio::test]
async fn what_a_stop_is_about_names_nobody_above_the_clearance() {
    let server = Server::new();
    let root = server.person("root", true);
    let ask = json!({ "entity_name": "Secret Shipyard", "mode": "write_only", "classification": "TLP:RED" });
    assert_eq!(
        call(&server, &root, "post", "/api/v4/shares", ask).await.0,
        200
    );
    let dana = person(&server, "dana", &["approver"]);
    let mut user = server.engine.db().get_user("dana").unwrap().unwrap();
    user.classification = "TLP:CLEAR".into();
    server.engine.db().put_user(&user).unwrap();
    for word in ["pilots", "shipyard"] {
        let path = format!("{STOPS}/preview");
        let (status, reach) = call(&server, &dana, "post", &path, json!({ "words": [word] })).await;
        assert_eq!((status, &reach["withheld"]), (200, &json!(1)), "{reach}");
        assert!(!reach.to_string().contains("Secret"), "{reach}");
    }
}

#[tokio::test]
async fn whoever_ends_one_of_two_stops_hears_about_the_other() {
    let server = Server::new();
    let root = server.person("root", true);
    let mut ids = Vec::new();
    for name in ["Harbour Pilots", "Pilots"] {
        let ask = json!({ "name": name, "words": [name], "reason": "Test" });
        let (_, stopped) = call(&server, &root, "post", STOPS, ask).await;
        ids.push(stopped["stop"]["id"].as_str().unwrap().to_string());
    }
    let back = json!({ "note": "New passwords", "end_links": false });
    let mut still = Vec::new();
    for id in ids {
        let (_, ended) = call(
            &server,
            &root,
            "post",
            &format!("{STOPS}/{id}/end"),
            back.clone(),
        )
        .await;
        still.push(ended["still_stopped_by"].clone());
    }
    assert_eq!(still, [json!("Pilots"), Value::Null]);
}

/// The title of a link can say whose it is, and the name on it somebody else's.
#[tokio::test]
async fn a_file_that_came_through_a_link_with_their_title_is_stopped_too() {
    let server = Server::new();
    let (root, sam) = (server.person("root", true), person(&server, "sam", &[]));
    let ask = json!({ "entity_name": "Port Office", "folder_label": "Harbour Pilots", "mode": "write_only",
        "classification": "TLP:CLEAR" });
    let (_, link) = call(&server, &sam, "post", "/api/v4/shares", ask).await;
    let form = "--B\r\nContent-Disposition: form-data; name=\"file\"; filename=\"tides.txt\"\r\n\r\nTides\r\n--B--\r\n";
    let request = Request::post(format!("{}/upload", link["api_url"].as_str().unwrap()))
        .header("content-type", "multipart/form-data; boundary=B")
        .body(Body::from(form));
    let answer = server.app.clone().oneshot(request.unwrap()).await.unwrap();
    assert_eq!(answer.status().as_u16(), 200);
    let (_, list) = call(
        &server,
        &sam,
        "get",
        "/api/v4/transfer/quarantine",
        Value::Null,
    )
    .await;
    let path = format!(
        "/api/v4/transfer/quarantine/{}/download",
        list["items"][0]["id"].as_str().unwrap()
    );
    assert_eq!(server.call(&sam, "get", &path, &Value::Null).await.0, 200);
    // A link forgets its oldest uploads one day.
    let mut later: gantry_models::ShareUploadedFile = serde_json::from_value(
        json!({ "filename": "x", "sha256": "ab".repeat(32), "size": 1,
            "uploaded_at": chrono::Utc::now(), "gatekeeper_action": "allow" }),
    )
    .unwrap();
    for n in 0..200 {
        later.filename = format!("{n}.txt");
        let id = link["share"]["id"].as_str().unwrap();
        (server.engine.db())
            .append_external_share_upload(id, later.clone())
            .unwrap();
    }
    let ask = json!({ "name": "Pilots", "words": ["harbour pilots"], "reason": "Test" });
    assert_eq!(call(&server, &root, "post", STOPS, ask).await.0, 200);
    assert_eq!(server.call(&sam, "get", &path, &Value::Null).await.0, 403);
}
