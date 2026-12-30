//! A station lets people without an account check a drive, and lets them do nothing else.

#[path = "support/server.rs"]
mod server;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request};
use serde_json::{json, Value};
use server::Server;
use tower::ServiceExt;

async fn call(server: &Server, who: &str, method: &str, path: &str, body: Value) -> (u16, Value) {
    let (status, reply) = server
        .call(who, method, &format!("/api/v4/{path}"), &body)
        .await;
    let reply: Value = serde_json::from_str(&reply).unwrap_or(Value::Null);
    let said = match status {
        200 => "api_response",
        _ => "api_error_message",
    };
    (status, reply[said].clone())
}

async fn done(server: &Server, who: &str, method: &str, path: &str, body: Value) -> Value {
    let (status, reply) = call(server, who, method, path, body).await;
    assert_eq!(status, 200, "{path}: {reply}");
    reply
}

/// Use the code of a station. Returns the status and the cookie.
async fn open(server: &Server, code: &str) -> (u16, String) {
    let request = Request::post("/api/v4/station/open")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "code": code }).to_string()))
        .unwrap();
    let reply = server.app.clone().oneshot(request).await.unwrap();
    let cookie = reply.headers().get(header::SET_COOKIE);
    let cookie = cookie.map(|cookie| cookie.to_str().unwrap().to_string());
    let status = reply.status().as_u16();
    to_bytes(reply.into_body(), 1 << 20).await.unwrap();
    let cookie = cookie.unwrap_or_default();
    assert!(
        cookie.is_empty() || cookie.contains("; HttpOnly; SameSite=Lax"),
        "{cookie}"
    );
    (status, cookie.split(';').next().unwrap().to_string())
}

fn settings() -> Value {
    json!({
        "name": "Main gate", "greeting": "Welcome", "goodbye": "Give the drive to reception",
        "policy": "from-visitors", "source_domain": "Visitors", "target_domain": "Site office",
        "classification": "TLP:CLEAR", "target_classification": "TLP:GREEN",
    })
}

/// Ada, who set up a station, and the cookie of its computer.
async fn ready() -> (Server, String, String) {
    let server = Server::new();
    let ada = server.person("ada", true);
    let policy = json!({
        "name": "from-visitors", "allow_low_to_high": true, "allow_lateral": true,
        "max_target_classification": "TLP:RED", "dirty_words": ["falcon"],
    });
    done(
        &server,
        &ada,
        "put",
        "transfer/policy/from-visitors",
        policy,
    )
    .await;
    let made = done(&server, &ada, "post", "station", settings()).await;
    assert_eq!(made["station"]["id"], "main-gate");
    let (status, gate) = open(&server, made["code"].as_str().unwrap()).await;
    assert_eq!(status, 200);
    (server, ada, gate)
}

fn visit(name: &str) -> Value {
    json!({
        "name": name, "organisation": "Pump Works", "host": "Bob Lee", "reason": "Service report",
    })
}

async fn send(server: &Server, who: &str, name: &str, content: &str, more: Value) -> Value {
    let mut file = json!({ "filename": name, "content": content });
    let more = more.as_object().unwrap().clone();
    file.as_object_mut().unwrap().extend(more);
    done(server, who, "post", "transfer/submit", file).await
}

/// The transfer as those who review it see it.
async fn transfer(server: &Server, ada: &str, sent: &Value) -> Value {
    let id = sent["transfer"]["id"].as_str().unwrap();
    let path = format!("transfer/quarantine/{id}");
    done(server, ada, "get", &path, json!({})).await
}

#[tokio::test]
async fn a_visitor_checks_a_drive() {
    let (server, ada, gate) = ready().await;
    let this = done(&server, &gate, "get", "station/this", json!({})).await;
    assert_eq!(this["name"], "Main gate");
    assert_eq!(this["goodbye"], "Give the drive to reception");

    let import = done(&server, &gate, "post", "station/visit", visit("Jo Citizen")).await;
    let id = import["id"].as_str().unwrap();
    assert_eq!(import["label"], "Drive of Jo Citizen, Pump Works");
    assert_eq!(import["username"], "station:main-gate");
    assert_eq!(import["policy_name"], "from-visitors");

    // Whatever the computer asks for, the station has its rules.
    let more = json!({
        "policy": "external-exchange", "classification": "TLP:RED", "target_domain": "Elsewhere",
        "callback_url": "https://t.example/", "urgent": true, "urgent_justification": "x",
    });
    let fine = send(&server, &gate, "a.html", "<p>A<script>x</script></p>", more).await;
    let held = send(&server, &gate, "b.txt", "Project Falcon", json!({})).await;
    // The station does not learn why, or a visitor could try what gets through.
    let mut said: Vec<&String> = held.as_object().unwrap().keys().collect();
    said.sort();
    assert_eq!(
        said,
        ["clean_base64", "idempotent_replay", "released", "transfer"]
    );
    assert_eq!(held["transfer"].as_object().unwrap().len(), 2, "{held}");
    let fine = transfer(&server, &ada, &fine).await;
    let held = transfer(&server, &ada, &held).await;
    assert_eq!(
        [&fine["status"], &held["status"]],
        ["approved_released", "pending_review"]
    );
    assert_eq!(fine["policy_name"], "from-visitors");
    assert_eq!(fine["target_domain"], "Site office");
    assert_eq!(fine["classification"], "TLP:CLEAR");
    assert_eq!(fine["target_classification"], "TLP:GREEN");
    assert!(
        fine["callback_url"].is_null() && fine["is_urgent"] != true,
        "{fine}"
    );

    let files = json!({ "files": [
        { "path": "a.html", "size": 26, "transfer_id": fine["id"] },
        { "path": "b.txt", "size": 14, "transfer_id": held["id"] },
    ]});
    done(&server, &gate, "post", &format!("drive/{id}/files"), files).await;
    let whole = done(&server, &gate, "get", &format!("drive/{id}"), json!({})).await;
    assert_eq!(
        [&whole["counts"]["released"], &whole["counts"]["held"]],
        [1, 1]
    );
    let copy = json!({ "files": [{ "path": "a.html", "sha256": fine["clean_sha256"] }] });
    let list = done(&server, &gate, "post", &format!("drive/{id}/list"), copy).await;
    // The clean drive leaves the building.
    assert!(!list.to_string().contains("Jo Citizen"), "{list}");
    assert!(list["about"].to_string().contains("Checked at Main gate"));
    let download = format!(
        "/api/v4/transfer/quarantine/{}/download",
        fine["id"].as_str().unwrap()
    );
    assert_eq!(
        server.call(&gate, "get", &download, &json!({})).await.0,
        200
    );

    // Those who review see who it was, and the audit log has it.
    let all = done(&server, &ada, "get", "drive", json!({})).await;
    let visitor = json!({
        "name": "Jo Citizen", "organisation": "Pump Works", "host": "Bob Lee", "station": "Main gate",
    });
    assert_eq!(all[0]["visitor"], visitor);
    let used = done(&server, &ada, "get", "station", json!({})).await;
    assert_eq!(used[0]["is_open"], true);
    assert!(used[0]["last_used_at"].is_string() && used[0]["link_expires_at"].is_null());
}

/// All visitors have the session of the station, and each has the number on their receipt.
#[tokio::test]
async fn a_visitor_cannot_see_those_before_them() {
    let (server, ada, gate) = ready().await;
    let nobody = json!({ "filename": "a.txt", "content": "A" });
    let (status, _) = call(&server, &gate, "post", "transfer/submit", nobody).await;
    assert_eq!(status, 403);

    let jo = done(&server, &gate, "post", "station/visit", visit("Jo")).await;
    let sent = send(&server, &gate, "a.txt", "What Jo brought", json!({})).await;
    let file = |sent: &Value, size: usize| json!({ "files": [{ "path": "a.txt", "size": size, "transfer_id": sent["transfer"]["id"] }] });
    let jo_id = jo["id"].as_str().unwrap();
    let files = format!("drive/{jo_id}/files");
    done(&server, &gate, "post", &files, file(&sent, 15)).await;
    let sees_jo = async || {
        let id = sent["transfer"]["id"].as_str().unwrap();
        let mut seen = Vec::new();
        for (method, path, body) in [
            ("get", format!("drive/{jo_id}"), json!({})),
            ("post", files.clone(), file(&sent, 15)),
            (
                "get",
                format!("transfer/quarantine/{id}/download"),
                json!({}),
            ),
        ] {
            seen.push(
                server
                    .call(&gate, method, &format!("/api/v4/{path}"), &body)
                    .await
                    .0,
            );
        }
        seen
    };
    assert_eq!(sees_jo().await, [200, 200, 200]);

    let kim = done(&server, &gate, "post", "station/visit", visit("Kim")).await;
    assert_eq!(sees_jo().await, [404, 404, 403]);
    // Nor can Kim put a file of Jo on their own list.
    let files = format!("drive/{}/files", kim["id"].as_str().unwrap());
    let (status, _) = call(&server, &gate, "post", &files, file(&sent, 15)).await;
    assert_eq!(status, 404);
    let sent = send(&server, &gate, "a.txt", "What Kim brought", json!({})).await;
    done(&server, &gate, "post", &files, file(&sent, 16)).await;

    done(&server, &gate, "post", "station/visit/over", json!({})).await;
    let (status, _) = call(&server, &gate, "post", &files, file(&sent, 16)).await;
    assert_eq!(status, 404);
    assert_eq!(
        done(&server, &ada, "get", "drive", json!({}))
            .await
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

/// Every request that Gantry knows, except for the few that a visitor needs.
#[tokio::test]
async fn a_station_can_do_nothing_else() {
    let (server, ada, gate) = ready().await;
    let import = done(&server, &gate, "post", "station/visit", visit("Jo Citizen")).await;
    let id = import["id"].as_str().unwrap();
    // The same requests without anybody signed in tell which ones are for everybody.
    let spec = server
        .call(&ada, "get", "/api/v4/openapi.json", &json!({}))
        .await
        .1;
    let spec: Value = serde_json::from_str(&spec).unwrap();
    let mut refused = 0;
    let mut let_through = Vec::new();
    for (path, methods) in spec["paths"].as_object().unwrap() {
        for method in methods.as_object().unwrap().keys() {
            let place = path.replace("{id}", id).replace(['{', '}'], "");
            let (as_nobody, _) = server.call("", method, &place, &json!({})).await;
            let (status, reply) = server.call(&gate, method, &place, &json!({})).await;
            if status == 403 && reply.contains("A station can only") {
                refused += 1;
            // Some, such as those of workers, take no browser session at all.
            } else if as_nobody == 401 && status != 401 {
                let_through.push(format!("{method} {path}"));
            }
        }
    }
    let_through.sort();
    let expected = [
        "get /api/v4/drive/{id}",
        "get /api/v4/station/this",
        "get /api/v4/transfer/checks/{id}",
        "get /api/v4/transfer/quarantine/{id}/download",
        "get /api/v4/user/whoami",
        "post /api/v4/drive/{id}/files",
        "post /api/v4/drive/{id}/list",
        "post /api/v4/station/visit",
        "post /api/v4/station/visit/over",
        "post /api/v4/transfer/submit",
    ];
    let unexpected: Vec<_> = let_through
        .iter()
        .filter(|one| !expected.contains(&one.as_str()))
        .collect();
    assert!(unexpected.is_empty(), "a station can also: {unexpected:#?}");
    assert!(refused > 100, "{refused}");
}

#[tokio::test]
async fn a_link_works_once_and_a_new_one_moves_the_station() {
    let (server, ada, gate) = ready().await;
    assert_eq!(open(&server, "0123456789").await.0, 401);
    let new = done(&server, &ada, "post", "station/main-gate/link", json!({})).await;
    let newer = done(&server, &ada, "post", "station/main-gate/link", json!({})).await;
    // The computer at the gate goes on until another one takes over.
    done(&server, &gate, "get", "station/this", json!({})).await;
    assert_eq!(open(&server, new["code"].as_str().unwrap()).await.0, 401);
    let (status, other) = open(&server, newer["code"].as_str().unwrap()).await;
    assert_eq!(status, 200);
    assert_eq!(open(&server, newer["code"].as_str().unwrap()).await.0, 401);
    assert_eq!(
        call(&server, &gate, "get", "station/this", json!({}))
            .await
            .0,
        401
    );

    // Changes count from the next visitor on.
    let mut changed = settings();
    changed["name"] = json!("North gate");
    changed["target_domain"] = json!("Workshop");
    done(&server, &ada, "put", "station/main-gate", changed).await;
    let import = done(&server, &other, "post", "station/visit", visit("Kim")).await;
    assert_eq!(import["target_domain"], "Workshop");
    assert_eq!(import["visitor"]["station"], "North gate");

    done(&server, &ada, "delete", "station/main-gate", json!({})).await;
    assert_eq!(
        call(&server, &other, "get", "station/this", json!({}))
            .await
            .0,
        401
    );
    let all = done(&server, &ada, "get", "drive", json!({})).await;
    assert_eq!(all[0]["visitor"]["name"], "Kim");
    // Another one with the name is another station, in the records too.
    let mut again = settings();
    again["name"] = json!("Main gate");
    let again = done(&server, &ada, "post", "station", again).await;
    assert_eq!(again["station"]["id"], "main-gate-2");
}

#[tokio::test]
async fn a_station_waits_for_days_and_forgets_its_visitors() {
    let (server, ada, gate) = ready().await;
    let id = done(&server, &gate, "post", "station/visit", visit("Jo")).await["id"].clone();
    let id = id.as_str().unwrap();
    let conn = rusqlite::Connection::open(server.database()).unwrap();
    let days_ago = (chrono::Utc::now() - chrono::Duration::days(3)).to_rfc3339();
    conn.execute(
        "UPDATE sessions SET last_active_at = ?1, created_at = ?1",
        [&days_ago],
    )
    .unwrap();
    let old = "UPDATE drive_imports SET data = json_set(data, '$.started_at', ?1)";
    conn.execute(old, [&days_ago]).unwrap();
    done(&server, &gate, "get", "station/this", json!({})).await;
    let (status, _) = call(&server, &gate, "get", &format!("drive/{id}"), json!({})).await;
    assert_eq!(status, 404);
    // A person is signed out after that time.
    assert_eq!(call(&server, &ada, "get", "drive", json!({})).await.0, 401);
}

#[tokio::test]
async fn only_administrators_set_up_stations_and_nobody_gets_the_name_of_one() {
    let (server, ada, _) = ready().await;
    let bob = server.person("bob", false);
    for (method, path) in [
        ("get", "station"),
        ("post", "station"),
        ("put", "station/main-gate"),
        ("post", "station/main-gate/link"),
        ("delete", "station/main-gate"),
        ("get", "station/this"),
        ("post", "station/visit"),
        ("post", "station/visit/over"),
    ] {
        let body = match (method, path) {
            (_, "station/visit") => visit("Bob"),
            ("get" | "delete", _) | (_, "station/visit/over") => json!({}),
            _ => settings(),
        };
        let (status, _) = call(&server, &bob, method, path, body).await;
        assert_eq!(status, 403, "{method} {path}");
    }
    let user = json!({ "name": "x", "password": "correct horse battery staple" });
    let (status, reply) = call(&server, &ada, "post", "user/Station:main-gate", user).await;
    assert_eq!(
        (status, reply.as_str().unwrap().contains("for stations")),
        (400, true)
    );
    let mut twin = settings();
    twin["policy"] = json!("no-such-policy");
    assert_eq!(call(&server, &ada, "post", "station", twin).await.0, 404);
    let mut twin = settings();
    twin["name"] = json!("MAIN gate");
    let (status, reply) = call(&server, &ada, "post", "station", twin.clone()).await;
    assert_eq!(
        (status, reply.as_str().unwrap().contains("already")),
        (409, true)
    );
    twin["name"] = json!("Main gate (old)");
    done(&server, &ada, "post", "station", twin.clone()).await;
    twin["name"] = json!("Main-gate");
    let twin = done(&server, &ada, "post", "station", twin).await;
    assert_eq!(twin["station"]["id"], "main-gate-2");
}

/// All files of one import follow the same rules, whatever an administrator does in the meantime.
#[tokio::test]
async fn changes_of_a_station_count_from_the_next_visitor_on() {
    let (server, ada, gate) = ready().await;
    let import = done(&server, &gate, "post", "station/visit", visit("Jo")).await;
    let mut changed = settings();
    for marking in ["classification", "target_classification"] {
        changed[marking] = json!("TLP:AMBER");
    }
    done(&server, &ada, "put", "station/main-gate", changed).await;
    let sent = send(&server, &gate, "a.txt", "What Jo brought", json!({})).await;
    let files = json!({ "files": [
        { "path": "a.txt", "size": 15, "transfer_id": sent["transfer"]["id"] },
    ]});
    let path = format!("drive/{}/files", import["id"].as_str().unwrap());
    let noted = done(&server, &gate, "post", &path, files).await;
    assert_eq!(noted[0]["state"], "released");
    let of_jo = transfer(&server, &ada, &sent).await;
    assert_eq!(
        of_jo["target_classification"],
        import["target_classification"]
    );

    done(&server, &gate, "post", "station/visit", visit("Kim")).await;
    let sent = send(&server, &gate, "b.txt", "What Kim brought", json!({})).await;
    let of_kim = transfer(&server, &ada, &sent).await;
    assert_eq!(of_kim["target_classification"], "TLP:AMBER");
}

/// Their organisation is stopped while they stand there.
#[tokio::test]
async fn a_visitor_from_a_stopped_partner_goes_no_further() {
    let (server, ada, gate) = ready().await;
    done(&server, &gate, "post", "station/visit", visit("Jo")).await;
    let file = |name: &str| json!({ "filename": name, "content": name });
    let sent = done(&server, &gate, "post", "transfer/submit", file("one.txt")).await;
    let organisation = visit("Jo")["organisation"].clone();
    let stop = json!({ "name": "Theirs", "words": [organisation], "reason": "Test" });
    done(&server, &ada, "post", "partners/stops", stop).await;
    let (status, why) = call(&server, &gate, "post", "transfer/submit", file("two.txt")).await;
    assert_eq!(status, 403, "{why}");
    assert!(!why.to_string().contains("Theirs"), "{why}");
    let (status, _) = call(&server, &gate, "post", "station/visit", visit("Kim")).await;
    assert_eq!(status, 403);
    // What they had brought before does not go on either.
    let id = sent["transfer"]["id"].as_str().unwrap();
    let path = format!("/api/v4/transfer/quarantine/{id}/download");
    let (status, why) = server.call(&ada, "get", &path, &Value::Null).await;
    assert_eq!(status, 403, "{why}");
}

/// A file has the time at which it was checked. That can take minutes, and by then the next visitor is there.
#[tokio::test]
async fn a_file_stays_with_the_visitor_who_brought_it() {
    let (server, ada, gate) = ready().await;
    let first = done(&server, &gate, "post", "station/visit", visit("Jo")).await;
    let jos = json!({ "filename": "jo.txt", "content": "Pumps" });
    let sent = done(&server, &gate, "post", "transfer/submit", jos).await;
    let id = sent["transfer"]["id"].as_str().unwrap();
    let mut kim = visit("Kim");
    kim["organisation"] = json!("Port Office");
    done(&server, &gate, "post", "station/visit", kim).await;
    let db = server.engine.db();
    let mut item = db.get_quarantine_item(id).unwrap().unwrap();
    item.created_at = chrono::Utc::now();
    db.put_quarantine_item(&item).unwrap();

    let path = format!("/api/v4/transfer/quarantine/{id}/download");
    let (status, got) = server.call(&gate, "get", &path, &Value::Null).await;
    assert_ne!(status, 200, "Kim gets what Jo brought: {got}");
    // One from before the update has no visit on it, and is on the list of its import.
    item.gatekeeper_summary
        .as_object_mut()
        .unwrap()
        .remove("visit")
        .unwrap();
    db.put_quarantine_item(&item).unwrap();
    let file =
        json!({ "path": "jo.txt", "size": 5, "transfer_id": id, "state": "released", "why": "" });
    db.put_drive_file(
        first["id"].as_str().unwrap(),
        &serde_json::from_value(file).unwrap(),
    )
    .unwrap();
    let (status, got) = server.call(&gate, "get", &path, &Value::Null).await;
    assert_ne!(status, 200, "Kim gets what Jo brought: {got}");
    let stop = json!({ "name": "Pumps", "words": ["pump works"], "reason": "Test" });
    done(&server, &ada, "post", "partners/stops", stop).await;
    let (status, why) = server.call(&ada, "get", &path, &Value::Null).await;
    assert!(
        status == 403 && why.contains("Nothing goes to or comes from Pumps"),
        "{why}"
    );
}
