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
    let sent = sent["quarantine_id"]
        .as_str()
        .or(sent["id"].as_str())
        .map(str::to_string);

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
    if let Some(id) = &sent {
        let path = format!("/api/v4/transfer/quarantine/{id}/download");
        assert_eq!(server.call(&root, "get", &path, &Value::Null).await.0, 403);
    }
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
    assert_eq!(stopped["reach"]["folders"], json!(["Harbour Pilots inbox"]));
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
