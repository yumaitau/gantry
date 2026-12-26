//! Whoever sends a file can ask for the result later, instead of holding the request open.

#[path = "support/server.rs"]
mod server;

use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};
use server::Server;
use tower::ServiceExt;

/// Send a file, and return the status, where the result will be, and the reply.
async fn send(server: &Server, who: &str, policy: &str) -> (u16, Option<String>, Value) {
    let page = STANDARD.encode("<p>Hello</p><script>run()</script>");
    let body = json!({
        "filename": "page.html", "content_base64": page, "policy": policy,
        "classification": "TLP:CLEAR", "target_classification": "TLP:GREEN",
    });
    let request = Request::builder()
        .method("POST")
        .uri("/api/v4/transfer/submit")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, who)
        .header("Prefer", "respond-async, wait=5")
        .body(Body::from(body.to_string()))
        .unwrap();
    let reply = server.app.clone().oneshot(request).await.unwrap();
    let place = reply.headers().get(header::LOCATION);
    let place = place.map(|place| place.to_str().unwrap().to_string());
    let status = reply.status().as_u16();
    let body = to_bytes(reply.into_body(), 1 << 20).await.unwrap();
    (status, place, serde_json::from_slice(&body).unwrap())
}

async fn get(server: &Server, who: &str, path: &str) -> (u16, Value) {
    let (status, reply) = server.call(who, "get", path, &Value::Null).await;
    let reply: Value = serde_json::from_str(&reply).unwrap();
    (status, reply["api_response"].clone())
}

async fn result(server: &Server, who: &str, path: &str) -> Value {
    for _ in 0..600 {
        let (status, check) = get(server, who, path).await;
        assert_eq!(status, 200, "{check}");
        if check["state"] != "running" {
            return check;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("it never ends");
}

#[tokio::test]
async fn the_result_can_be_asked_for_later() {
    let server = Server::new();
    let ada = server.person("ada", true);
    let bob = server.person("bob", true);
    let (status, place, reply) = send(&server, &ada, "one-way-low-to-high").await;
    assert_eq!(status, 202, "{reply}");
    assert_eq!(reply["api_response"]["state"], "running");
    let place = place.unwrap();
    assert_eq!(reply["api_response"]["url"], place);

    let done = result(&server, &ada, &place).await;
    assert_eq!(
        (&done["state"], &done["status_code"]),
        (&json!("done"), &json!(200))
    );
    let transfer = &done["result"]["transfer"];
    assert_eq!(transfer["status"], "approved_released", "{done}");
    // The file is where every released one is, and does not have to be kept here as well.
    assert_eq!(done["result"]["clean_base64"], Value::Null);
    let id = transfer["id"].as_str().unwrap();
    let path = format!("/api/v4/transfer/quarantine/{id}/download");
    let (status, page) = server.call(&ada, "get", &path, &Value::Null).await;
    assert_eq!(status, 200);
    assert!(page.contains("Hello") && !page.contains("run()"), "{page}");

    // Nobody else can ask for it, not even another administrator.
    assert_eq!(get(&server, &bob, &place).await.0, 404);
    let (_, list) = get(&server, &bob, "/api/v4/transfer/checks").await;
    assert_eq!(list["items"], json!([]));
    let (_, list) = get(&server, &ada, "/api/v4/transfer/checks").await;
    assert_eq!(list["items"][0]["filename"], "page.html");

    // What a request would have been refused for is the result.
    let (status, place, _) = send(&server, &ada, "no-such-policy").await;
    assert_eq!(status, 202);
    let failed = result(&server, &ada, &place.unwrap()).await;
    assert_eq!(
        (&failed["state"], &failed["status_code"]),
        (&json!("failed"), &json!(404))
    );
    assert!(
        failed["error"].as_str().unwrap().contains("no-such-policy"),
        "{failed}"
    );
}
