//! A transfer policy can let only some kinds of files through (ISM-0649).

#[path = "support/server.rs"]
mod server;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use server::Server;

async fn save(server: &Server, who: &str, changes: Value) -> (u16, String) {
    let mut policy = json!({
        "name": "few-kinds", "source_domain": "A", "target_domain": "B", "allow_low_to_high": true,
        "allow_lateral": true, "max_target_classification": "TLP:RED", "allow_urgent_override": true,
        "allowed_kinds": ["text", "archives"],
    });
    policy
        .as_object_mut()
        .unwrap()
        .extend(changes.as_object().unwrap().clone());
    server
        .call(who, "put", "/api/v4/transfer/policy/few-kinds", &policy)
        .await
}

async fn send(server: &Server, who: &str, name: &str, bytes: &[u8]) -> Value {
    let file = json!({ "policy": "few-kinds", "filename": name, "content_base64": STANDARD.encode(bytes) });
    let (status, reply) = server
        .call(who, "post", "/api/v4/transfer/submit", &file)
        .await;
    assert_eq!(status, 200, "{reply}");
    let reply: Value = serde_json::from_str(&reply).unwrap();
    reply["api_response"]["transfer"].clone()
}

fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    use std::io::Write;
    let mut out = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, bytes) in files {
        out.start_file(*name, zip::write::SimpleFileOptions::default())
            .unwrap();
        out.write_all(bytes).unwrap();
    }
    out.finish().unwrap().into_inner()
}

#[tokio::test]
async fn only_the_kinds_in_the_policy_go_through() {
    let server = Server::new();
    let (ada, eve, jo) = (
        server.person("ada", true),
        server.person("eve", true),
        server.person("jo", false),
    );
    let (status, reply) = save(&server, &ada, json!({ "allowed_kinds": ["everything"] })).await;
    assert_eq!(status, 400, "{reply}");
    assert_eq!(save(&server, &ada, json!({})).await.0, 200);

    let page = b"<html><p>Hi</p></html>";
    assert_eq!(
        send(&server, &jo, "a.txt", b"Hello").await["status"],
        "approved_released"
    );
    // The archive gets a list of what is in it from Gantry, which does not count.
    let fine = zip(&[("a.txt", b"Hello"), ("b/c.txt", b"Hi")]);
    assert_eq!(
        send(&server, &jo, "a.zip", &fine).await["status"],
        "approved_released"
    );
    let mut held = Vec::new();
    for (name, bytes) in [
        ("a.html", page.to_vec()),
        ("page.txt.html", page.to_vec()),
        ("b.zip", zip(&[("a.txt", b"Hello"), ("b.html", page)])),
    ] {
        let sent = send(&server, &jo, name, &bytes).await;
        assert_eq!(sent["status"], "pending_review", "{name}: {sent}");
        assert_eq!(sent["reasons"], json!(["kind_not_allowed"]), "{name}");
        let why = sent["reason_details"].to_string();
        assert!(why.contains("does not let web pages through"), "{why}");
        held.push(sent["id"].as_str().unwrap().to_string());
    }

    // An ordinary approval does not do, and an administrator has to say that it is an exception.
    let path = format!("/api/v4/transfer/quarantine/{}/review", held[0]);
    let mut decision = json!({ "action": "approve", "justification": "Needed" });
    let (status, reply) = server.call(&ada, "post", &path, &decision).await;
    assert_eq!(status, 403, "{reply}");
    decision["urgent_override"] = json!(true);
    let (status, reply) = server.call(&eve, "post", &path, &decision).await;
    assert_eq!(status, 200, "{reply}");

    // Without a list, all kinds go through.
    assert_eq!(
        save(&server, &ada, json!({ "allowed_kinds": [] })).await.0,
        200
    );
    assert_eq!(
        send(&server, &jo, "a.html", page).await["status"],
        "approved_released"
    );
}
