//! Two administrators work at the same time. Neither may undo the work of the other without knowing it.

#[path = "support/server.rs"]
mod server;

use axum::body::Body;
use axum::http::Request;
use serde_json::{json, Value};
use server::Server;
use tower::ServiceExt;

/// The status, the state that the answer is from, and the answer.
async fn ask(
    server: &Server,
    who: &str,
    method: &str,
    path: &str,
    seen: Option<i64>,
    body: &Value,
) -> (u16, i64, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("cookie", who)
        .header("content-type", "application/json");
    if let Some(seen) = seen {
        request = request.header("x-gantry-seen", seen);
    }
    let request = request.body(Body::from(body.to_string())).unwrap();
    let answer = server.app.clone().oneshot(request).await.unwrap();
    let status = answer.status().as_u16();
    let revision = answer
        .headers()
        .get("x-gantry-revision")
        .map_or(-1, |it| it.to_str().unwrap().parse().unwrap());
    let body = axum::body::to_bytes(answer.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        revision,
        serde_json::from_slice(&body).unwrap_or_default(),
    )
}

#[tokio::test]
async fn an_old_form_does_not_turn_an_account_on_again() {
    let server = Server::new();
    let (priya, tomas) = (server.person("priya", true), server.person("tomas", true));
    server.person("kofi", false);
    let (_, opened, _) = ask(
        &server,
        &priya,
        "GET",
        "/api/v4/user/list",
        None,
        &Value::Null,
    )
    .await;
    let off = json!({ "is_active": false });
    assert_eq!(
        ask(
            &server,
            &tomas,
            "POST",
            "/api/v4/user/kofi",
            Some(opened),
            &off
        )
        .await
        .0,
        200
    );
    // The form has all fields, also those that nobody touched.
    let form = json!({ "email": "kofi@site.test", "is_active": true });
    let (status, _, why) = ask(
        &server,
        &priya,
        "POST",
        "/api/v4/user/kofi/",
        Some(opened),
        &form,
    )
    .await;
    assert_eq!(status, 409, "{why}");
    let why = why["api_error_message"].as_str().unwrap();
    assert!(
        why.starts_with("tomas has changed this after you opened it"),
        "{why}"
    );
    let kofi = server.engine.db().get_user("kofi").unwrap().unwrap();
    assert!(!kofi.is_active && kofi.email.as_deref() != Some("kofi@site.test"));

    // Somebody else's account is not affected, nor is a form that was opened after the change.
    server.person("mei", false);
    assert_eq!(
        ask(
            &server,
            &priya,
            "POST",
            "/api/v4/user/mei",
            Some(opened),
            &json!({ "name": "Mei" })
        )
        .await
        .0,
        200
    );
    let (_, opened, _) = ask(
        &server,
        &priya,
        "GET",
        "/api/v4/user/kofi",
        None,
        &Value::Null,
    )
    .await;
    let (status, saved, _) = ask(
        &server,
        &priya,
        "POST",
        "/api/v4/user/kofi",
        Some(opened),
        &form,
    )
    .await;
    assert_eq!(status, 200);
    // Saving twice in a row is fine, with the state from the first answer.
    assert_eq!(
        ask(
            &server,
            &priya,
            "POST",
            "/api/v4/user/kofi",
            Some(saved),
            &form
        )
        .await
        .0,
        200
    );
    // Programs that say nothing about it work as before.
    assert_eq!(
        ask(&server, &tomas, "POST", "/api/v4/user/kofi", None, &off)
            .await
            .0,
        200
    );
    // Others learn nothing from it.
    let kofi = server.person("lee", false);
    let (status, _, why) = ask(&server, &kofi, "POST", "/api/v4/user/kofi", Some(0), &form).await;
    assert!(status == 403 && !why.to_string().contains("tomas"), "{why}");
}

#[tokio::test]
async fn nor_does_it_undo_a_change_to_a_rule() {
    let server = Server::new();
    let (priya, tomas) = (server.person("priya", true), server.person("tomas", true));
    for (list, name) in [
        ("/api/v4/transfer/policy", "external-exchange"),
        ("/api/v4/dlp/policy", "default"),
        ("/api/v4/gatekeeper/profile", "default"),
        ("/api/v4/cdr/policy", "default"),
    ] {
        let (_, opened, found) = ask(&server, &priya, "GET", list, None, &Value::Null).await;
        let found = &found["api_response"];
        let items = if found.is_array() {
            found
        } else {
            &found["items"]
        };
        let rule = items
            .as_array()
            .unwrap()
            .iter()
            .find(|it| it["name"] == name)
            .unwrap()
            .clone();
        let path = format!("{list}/{name}");
        let (status, _, saved) = ask(&server, &tomas, "PUT", &path, Some(opened), &rule).await;
        assert_eq!(status, 200, "{path}: {saved}");
        let (status, _, why) = ask(&server, &priya, "PUT", &path, Some(opened), &rule).await;
        assert!(
            status == 409 && why.to_string().contains("tomas has changed this"),
            "{path}: {status} {why}"
        );
    }
}

/// Somebody who does two things to the same account in a row is not stopped by themselves, and still by a colleague.
#[tokio::test]
async fn only_what_others_changed_counts() {
    let server = Server::new();
    let (priya, tomas) = (server.person("priya", true), server.person("tomas", true));
    server.person("kofi", false);
    let kofi = "/api/v4/user/kofi";
    let (_, opened, _) = ask(
        &server,
        &priya,
        "GET",
        "/api/v4/user/list",
        None,
        &Value::Null,
    )
    .await;
    for name in ["Kofi", "Kofi A."] {
        let (status, _, why) = ask(
            &server,
            &priya,
            "POST",
            kofi,
            Some(opened),
            &json!({ "name": name }),
        )
        .await;
        assert_eq!(status, 200, "{why}");
    }
    let off = json!({ "is_active": false });
    assert_eq!(ask(&server, &tomas, "POST", kofi, None, &off).await.0, 200);
    // Her own change comes after his.
    assert_eq!(
        ask(
            &server,
            &priya,
            "POST",
            kofi,
            None,
            &json!({ "name": "Kofi" })
        )
        .await
        .0,
        200
    );
    let form = json!({ "name": "Kofi", "is_active": true });
    let (status, _, why) = ask(&server, &priya, "POST", kofi, Some(opened), &form).await;
    assert_eq!(status, 409, "{why}");
    assert!(why.to_string().contains("tomas has changed this"), "{why}");
}

/// The log had only the new password, and an old form turned the account on again.
#[tokio::test]
async fn what_is_changed_together_with_a_password_counts() {
    let server = Server::new();
    let (priya, tomas) = (server.person("priya", true), server.person("tomas", true));
    server.person("kofi", false);
    let kofi = "/api/v4/user/kofi";
    let (_, opened, _) = ask(
        &server,
        &priya,
        "GET",
        "/api/v4/user/list",
        None,
        &Value::Null,
    )
    .await;
    let off = json!({ "is_active": false, "password": "seven grey herons at dawn" });
    assert_eq!(ask(&server, &tomas, "POST", kofi, None, &off).await.0, 200);
    let on = json!({ "is_active": true });
    let (status, _, why) = ask(&server, &priya, "POST", kofi, Some(opened), &on).await;
    assert_eq!(status, 409, "{why}");
}

/// A new password takes a while, and the colleague saves in the meantime.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_that_is_being_made_does_not_undo_another_one() {
    let server = Server::new();
    let (priya, tomas) = (server.person("priya", true), server.person("tomas", true));
    server.person("kofi", false);
    let kofi = "/api/v4/user/kofi";
    let (_, opened, _) = ask(
        &server,
        &priya,
        "GET",
        "/api/v4/user/list",
        None,
        &Value::Null,
    )
    .await;
    let form = json!({ "is_active": true, "password": "seven grey herons at dawn" });
    let off = json!({ "is_active": false });
    let later = async {
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        ask(&server, &tomas, "POST", kofi, None, &off).await.0
    };
    let (saved, turned_off) = tokio::join!(
        ask(&server, &priya, "POST", kofi, Some(opened), &form),
        later
    );
    assert_eq!(turned_off, 200);
    let is_active = server
        .engine
        .db()
        .get_user("kofi")
        .unwrap()
        .unwrap()
        .is_active;
    assert!(!is_active, "{} {}", saved.0, saved.2);
}
