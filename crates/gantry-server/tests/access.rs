//! Who can reach what. Every route in the router is tried, so a new one that does not check who is
//! asking is found here.

#[path = "support/routes.rs"]
mod routes;
#[path = "support/server.rs"]
mod server;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request};
use gantry_models::ApiKeyRecord;
use gantry_store::{hash_api_key, SecondFactor};
use routes::routes;
use serde_json::{json, Value};
use server::Server;
use tower::ServiceExt;

#[tokio::test]
async fn only_public_routes_answer_without_signing_in() {
    const PUBLIC: &[&str] = &[
        "/healthz",
        "/readyz",
        "/api/v4/openapi.json",
        "/api/v4/public/share/{token}",
        "/api/v4/public/share/{token}/upload",
        "/api/v4/public/share/{token}/download",
        // Only the browser that sent the file has the cookie for it
        "/api/v4/public/share/{token}/sent/{number}/withdraw",
        "/api/v4/auth/sso/providers",
        "/api/v4/auth/oidc/{id}/authorize",
        "/api/v4/auth/login",
        // Asks for the answer to a question that comes only after the password
        "/api/v4/auth/login/passkey",
        "/api/v4/auth/logout",
        // Asks for the code in the link of a station
        "/api/v4/station/open",
    ];
    let server = Server::new();
    for (path, method) in routes() {
        let (status, body) = server
            .call("", method, &path.replace(['{', '}'], ""), &json!({}))
            .await;
        // Changing the providers has the same path as listing them.
        if !PUBLIC.contains(&path.as_str()) {
            assert_eq!(status, 401, "{method} {path}: {body}");
        }
    }
}

#[tokio::test]
async fn nothing_secret_is_shown_to_an_ordinary_user() {
    let server = Server::new();
    let (boss, jo) = (server.person("boss", true), server.person("jo", false));
    let first = async |path: &str| -> Value {
        let (_, reply) = server.call(&boss, "get", path, &Value::Null).await;
        let reply: Value = serde_json::from_str(&reply).unwrap();
        let list = &reply["api_response"];
        list.get("items").unwrap_or(list)[0].clone()
    };
    let changed = |mut value: Value, changes: Value| {
        let changes = changes.as_object().unwrap().clone();
        value.as_object_mut().unwrap().extend(changes);
        value
    };
    let policy = changed(
        first("/api/v4/transfer/policy").await,
        json!({
            "name": "mine", "is_builtin": false, "decryption_passwords": ["CANARY-password"],
            "dirty_words": ["CANARY-word"], "blocked_caveats": ["CANARY-caveat"],
        }),
    );
    let dlp = changed(
        first("/api/v4/dlp/policy").await,
        json!({
            "name": "mine", "is_builtin": false,
            "custom_rules": [{
                "id": "C1", "name": "Rule", "pattern": "CANARY-pattern",
                "category": "custom", "severity": "high", "action": "block",
            }],
        }),
    );
    let red = "TLP:RED";
    for (method, path, body) in [
        ("put", "/api/v4/transfer/policy/mine", policy),
        ("put", "/api/v4/dlp/policy/mine", dlp),
        (
            "put",
            "/api/v4/service/VirusTotal",
            json!({ "config": { "api_key": "CANARY-key" } }),
        ),
        (
            "put",
            "/api/v4/service/ClamAV",
            json!({ "config": { "addr": "CANARY-host:3310" } }),
        ),
        (
            "put",
            "/api/v4/auth/sso/providers/sso",
            json!({
                "id": "sso", "name": "Agency", "enabled": true, "client_id": "CANARY-client",
                "issuer_url": "https://login.example.com/CANARY-tenant",
                "authorization_endpoint": "https://login.example.com/authorize",
                "client_secret_env": "GANTRY_OIDC_CANARY", "role_mappings": { "CANARY-group": ["admin"] },
            }),
        ),
        (
            "post",
            "/api/v4/intel/tip",
            json!({
                "id": "tip", "name": "Threats", "kind": "misp", "url": "https://CANARY.example.com",
                "api_token": "CANARY-token", "enabled": false,
            }),
        ),
        (
            "post",
            "/api/v4/system/sinks",
            json!({
                "name": "CANARY-sink", "kind": "generic_webhook", "url": "https://siem.example.com/CANARY",
            }),
        ),
        (
            "post",
            "/api/v4/badlist",
            json!({
                "type": "file", "hashes": { "sha256": "b".repeat(64) }, "classification": red,
                "file": { "name": ["CANARY-file"] },
                "sources": [{ "name": "CANARY-source", "reason": ["CANARY-reason"], "type": "user" }],
            }),
        ),
        (
            "post",
            "/api/v4/signature",
            json!({
                "name": "CANARY_rule", "type": "yara", "source": "local", "classification": red,
                "status": "DEPLOYED", "data": "rule CANARY_rule { condition: false }",
            }),
        ),
        (
            "post",
            "/api/v4/workflow",
            json!({
                "name": "CANARY-workflow", "query": "sid:CANARY", "classification": red, "status": "ASSESS",
            }),
        ),
        (
            "post",
            "/api/v4/ingest",
            json!({
                "filename": "CANARY.txt", "content": "CANARY text", "classification": red, "persist": "always",
            }),
        ),
        (
            "post",
            "/api/v4/transfer/submit",
            json!({
                "filename": "CANARY.txt", "content": "CANARY text", "policy": "bidirectional-controlled",
                "classification": red, "target_classification": "TLP:CLEAR",
            }),
        ),
    ] {
        let (status, reply) = server.call(&boss, method, path, &body).await;
        assert_eq!(status, 200, "{method} {path}: {reply}");
    }

    let mut asked = 0;
    let lists = routes()
        .into_iter()
        .filter(|(path, method)| *method == "get" && !path.contains('{'));
    let searches = [
        "submission",
        "alert",
        "file",
        "result",
        "signature",
        "badlist",
        "workflow",
    ]
    .map(|index| format!("/api/v4/search/{index}?query=*"));
    let known = [
        "/api/v4/transfer/policy/mine",
        "/api/v4/service/VirusTotal",
        "/api/v4/service/ClamAV",
        "/api/v4/user/boss",
        "/metrics",
    ]
    .map(str::to_string);
    let by_hash = [format!("/api/v4/hash_search/{}", "b".repeat(64))];
    let paths = lists
        .map(|(path, _)| path)
        .chain(searches)
        .chain(known)
        .chain(by_hash);
    for path in paths {
        let (status, reply) = server.call(&jo, "get", &path, &Value::Null).await;
        assert!(!reply.contains("CANARY"), "{path}: {status} {reply}");
        asked += 1;
    }
    for tool in [
        "list_directional_policies",
        "list_gatekeeper_profiles",
        "list_quarantine",
        "list_services",
        "list_sinks",
        "search_alerts",
        "search_signatures",
        "search_submissions",
    ] {
        let call = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": tool, "arguments": {} },
        });
        let (_, reply) = server.call(&jo, "post", "/api/v4/mcp", &call).await;
        assert!(!reply.contains("CANARY"), "{tool}: {reply}");
    }
    assert!(asked > 50);
}

/// Somebody who sent malware must not be able to remove every sign of it.
#[tokio::test]
async fn deleting_a_submission_or_dismissing_an_alert_leaves_a_trace() {
    let server = Server::new();
    let jo = server.person("jo", false);
    let eicar = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    let file = json!({ "filename": "a.com", "content": eicar, "persist": "always" });
    let (status, reply) = server.call(&jo, "post", "/api/v4/ingest", &file).await;
    assert_eq!(status, 200, "{reply}");
    let db = server.engine.db();
    let alerts = db
        .search_alerts("*", 0, 10, None, None, None)
        .unwrap()
        .items;
    let alert = alerts.first().expect("an alert").clone();
    let path = format!("/api/v4/alert/status/{}", alert.alert_id);
    let dismiss = json!({ "status": "NON-MALICIOUS" });
    let (status, reply) = server.call(&jo, "post", &path, &dismiss).await;
    assert_eq!(status, 200, "{reply}");
    let path = format!("/api/v4/submission/{}", alert.sid);
    let (status, reply) = server.call(&jo, "delete", &path, &Value::Null).await;
    assert_eq!(status, 200, "{reply}");

    let entry = |action: &str| {
        let (entries, _) = db.list_audit_logs(10, 0, Some(action)).unwrap();
        assert_eq!(entries.len(), 1, "{action}");
        assert_eq!(entries[0].actor, "jo");
        entries[0].clone()
    };
    assert_eq!(entry("alert.update").detail["status"], "NON-MALICIOUS");
    let deleted = entry("submission.delete");
    assert_eq!(deleted.target, alert.sid);
    assert!(deleted.detail["max_score"].as_i64().unwrap() >= 1000);
    assert_eq!(deleted.detail["sha256"].as_array().unwrap().len(), 1);

    // The file stays for whoever looks into it, until an administrator deletes it.
    let sha256 = &alert.file.sha256;
    assert!(db.get_file(sha256).unwrap().is_some());
    let boss = server.person("boss", true);
    let (_, reply) = server.call(&boss, "post", "/api/v4/ingest", &file).await;
    let reply: Value = serde_json::from_str(&reply).unwrap();
    let sid = reply["api_response"]["submission_id"].as_str().unwrap();
    let path = format!("/api/v4/submission/{sid}");
    let (_, reply) = server.call(&boss, "delete", &path, &Value::Null).await;
    assert!(reply.contains(r#""files_deleted":1"#), "{reply}");
    assert!(db.get_file(sha256).unwrap().is_none());
}

/// With `GANTRY_REQUIRE_MFA`, the password of an administrator is not enough to change anything.
#[tokio::test]
async fn an_administrator_needs_a_second_factor_for_every_change() {
    let server = Server::with_policy(true);
    let (jo, boss) = (server.person("jo", false), server.person("boss", true));
    let both = server
        .engine
        .db()
        .create_session_with("boss", 3600, SecondFactor::Code)
        .unwrap();
    let both = format!("gantry_session={}", both.token);
    let missing = |reply: &str| reply.contains("needs multi-factor authentication");
    let mut asked = 0;
    let changes = |(path, method): &&(String, &str)| *method != "get" && !path.ends_with("/logout");
    for (path, method) in routes().iter().filter(changes) {
        let path = path.replace(['{', '}'], "");
        let (_, reply) = server.call(&jo, method, &path, &json!({})).await;
        if !reply.contains("Administrator privileges required") {
            continue;
        }
        let (status, reply) = server.call(&boss, method, &path, &json!({})).await;
        assert!(
            status == 403 && missing(&reply),
            "{method} {path}: {status} {reply}"
        );
        let (_, reply) = server.call(&both, method, &path, &json!({})).await;
        assert!(!missing(&reply), "{method} {path}: {reply}");
        asked += 1;
    }
    assert!(asked >= 45, "{asked}");

    // Changes that ordinary users can make too, but only to what is theirs.
    let account = json!({ "password": "a-long-enough-password", "is_admin": true });
    let key = json!({ "name": "k", "acl": ["R"] });
    let listed = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "add_safelist", "arguments": { "sha256": "a".repeat(64) } },
    });
    for (path, body) in [
        ("/api/v4/user/new", &account),
        ("/api/v4/auth/apikey", &key),
        ("/api/v4/mcp", &listed),
    ] {
        let (_, reply) = server.call(&boss, "post", path, body).await;
        assert!(missing(&reply), "{path}: {reply}");
        let (status, reply) = server.call(&both, "post", path, body).await;
        assert!(status == 200 && !missing(&reply), "{path}: {reply}");
    }

    // Looking is allowed, and so is what it takes to set up a second factor.
    let (status, reply) = server
        .call(&boss, "get", "/api/v4/user/whoami", &Value::Null)
        .await;
    assert!(
        status == 200 && reply.contains(r#""second_factor_missing":true"#),
        "{reply}"
    );
    let (_, reply) = server
        .call(&both, "get", "/api/v4/user/whoami", &Value::Null)
        .await;
    assert!(
        reply.contains(r#""second_factor_missing":false"#),
        "{reply}"
    );
    let mut ask = Vec::new();
    for (path, body) in [
        ("/api/v4/auth/mfa/enroll", json!({})),
        ("/api/v4/user/boss", json!({ "name": "The Boss" })),
        ("/api/v4/user/boss", json!({ "roles": ["approver"] })),
    ] {
        let (_, reply) = server.call(&boss, "post", path, &body).await;
        ask.push(missing(&reply));
    }
    assert_eq!(ask, [false, false, true]);
}

/// An agent that only looks things up needs no key with which it could change them.
#[tokio::test]
async fn a_read_only_key_can_use_the_read_only_tools_of_mcp() {
    let server = Server::new();
    let jo = server.person("jo", false);
    for (permission, tool, is_allowed) in [
        ("R", "search_submissions", true),
        ("R", "submit_content", false),
        ("R", "triage_alert", false),
        ("R", "list_sinks", false),
        ("W", "submit_content", true),
        ("W", "search_submissions", false),
    ] {
        let key = json!({ "name": format!("{permission}-{tool}"), "acl": [permission] });
        let (status, reply) = server.call(&jo, "post", "/api/v4/auth/apikey", &key).await;
        assert_eq!(status, 200, "{reply}");
        let reply: Value = serde_json::from_str(&reply).unwrap();
        let key = reply["api_response"]["apikey"].as_str().unwrap();
        let ask = async |path: &str, body: Value| {
            let request = Request::builder()
                .method("POST")
                .uri(path)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {key}"))
                .body(Body::from(body.to_string()))
                .unwrap();
            let response = server.app.clone().oneshot(request).await.unwrap();
            let status = response.status().as_u16();
            let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
            let body: Value = serde_json::from_slice(&body).unwrap();
            (status, body["result"]["isError"].clone())
        };
        let arguments = match tool {
            "submit_content" => json!({ "content": "hello", "name": "a.txt" }),
            _ => json!({}),
        };
        let call = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": tool, "arguments": arguments },
        });
        let (status, is_error) = ask("/api/v4/mcp", call).await;
        assert_eq!(
            (status, is_error),
            (200, json!(!is_allowed)),
            "{permission} {tool}"
        );
        if permission == "R" {
            let (status, _) = ask("/api/v4/submit", json!({ "content": "aGk=" })).await;
            assert_eq!(status, 403);
        }
    }
}

/// A password that somebody else chose opens nothing but the way to replace it.
#[tokio::test]
async fn a_password_from_somebody_else_must_be_replaced_first() {
    let server = Server::new();
    let boss = server.person("boss", true);
    let account = "/api/v4/user/sam@example.test";
    let too_short = json!({ "password": "1234567" });
    let (status, reply) = server.call(&boss, "post", account, &too_short).await;
    assert!(
        status == 400 && reply.contains("at least 8 characters"),
        "{reply}"
    );
    let new_user =
        json!({ "password": "from-the-boss", "is_admin": true, "must_change_password": true });
    let (status, reply) = server.call(&boss, "post", account, &new_user).await;
    assert_eq!(status, 200, "{reply}");

    let sign_in = async |password: &str| {
        let body = json!({ "user": "sam@example.test", "password": password });
        let request = Request::builder()
            .method("POST")
            .uri("/api/v4/auth/login")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = server.app.clone().oneshot(request).await.unwrap();
        let cookie = response.headers().get(header::SET_COOKIE).cloned();
        let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        let cookie = cookie.map(|c| c.to_str().unwrap().split(';').next().unwrap().to_string());
        (cookie, body["api_response"]["password_change_due"].clone())
    };
    let (cookie, is_due) = sign_in("from-the-boss").await;
    assert_eq!(is_due, true);
    let sam = cookie.unwrap();
    for (path, method) in routes() {
        let is_open = path == "/api/v4/user/whoami" && method == "get"
            || path.starts_with("/api/v4/public/")
            || path.starts_with("/api/v4/auth/")
            || path == "/api/v4/station/open"
            || !path.starts_with("/api/v4/")
            || path.ends_with("openapi.json");
        if !is_open {
            let (status, reply) = server
                .call(&sam, method, &path.replace(['{', '}'], ""), &json!({}))
                .await;
            assert_eq!(status, 403, "{method} {path}: {reply}");
            assert!(reply.contains("new password"), "{method} {path}: {reply}");
        }
    }
    for (method, path) in [
        ("post", "/api/v4/auth/apikey"),
        ("post", "/api/v4/auth/mfa/enroll"),
    ] {
        let (status, _) = server
            .call(&sam, method, path, &json!({ "name": "x" }))
            .await;
        assert_eq!(status, 403, "{path}");
    }
    let (_, me) = server
        .call(&sam, "get", "/api/v4/user/whoami", &Value::Null)
        .await;
    assert!(me.contains("\"password_change_due\":true"), "{me}");

    let change = |new: &str| json!({ "current_password": "from-the-boss", "password": new });
    let (status, reply) = server
        .call(&sam, "post", account, &change("from-the-boss"))
        .await;
    assert_eq!(status, 400, "{reply}");
    let encoded = account.replace('@', "%40");
    let (status, reply) = server
        .call(&sam, "post", &encoded, &change("chosen-by-sam"))
        .await;
    assert_eq!(status, 200, "{reply}");
    // The same session goes on, and the next one starts as usual.
    let (status, _) = server
        .call(&sam, "get", "/api/v4/user/list", &Value::Null)
        .await;
    assert_eq!(status, 200);
    let (cookie, is_due) = sign_in("chosen-by-sam").await;
    assert!(cookie.is_some());
    assert_eq!(is_due, false);

    // An administrator can ask for it later, which counts at once.
    let (status, _) = server
        .call(
            &boss,
            "post",
            account,
            &json!({ "must_change_password": true }),
        )
        .await;
    assert_eq!(status, 200);
    let (status, _) = server
        .call(&sam, "get", "/api/v4/user/list", &Value::Null)
        .await;
    assert_eq!(status, 403);
    // Nobody can lift it from themselves.
    let lift = json!({ "must_change_password": false });
    server.call(&sam, "post", account, &lift).await;
    let (status, _) = server
        .call(&sam, "get", "/api/v4/user/list", &Value::Null)
        .await;
    assert_eq!(status, 403);
}

/// The password that Gantry made is of no use once there is another, so its file goes.
#[tokio::test]
async fn the_file_with_the_first_password_goes_with_it() {
    let server = Server::new();
    let (boss, _) = (server.person("boss", true), server.person("admin", true));
    let data_dir = server.engine.filestore().root().parent().unwrap();
    let file = data_dir.join(gantry_server::BOOTSTRAP_PASSWORD_FILE);
    std::fs::write(&file, "generated").unwrap();
    for (body, is_there) in [
        (json!({ "name": "Admin" }), true),
        (json!({ "password": "a-new-password-1" }), false),
        (json!({ "password": "a-new-password-2" }), false),
    ] {
        let (status, reply) = server
            .call(&boss, "post", "/api/v4/user/admin", &body)
            .await;
        assert_eq!(status, 200, "{reply}");
        assert_eq!(file.exists(), is_there, "{body}");
    }
}

/// Whoever has a stolen session can send the start of a request, and keep the rest for later.
#[tokio::test]
async fn a_request_that_was_kept_open_does_not_count_after_a_new_password() {
    use axum::body::{Body, Bytes};
    use tower::ServiceExt;

    let server = Server::new();
    let boss = server.person("boss", true);
    let form = "multipart/form-data; boundary=B";
    let part = "--B\r\nContent-Disposition: form-data; name=\"bin\"; filename=\"a.txt\"\r\n\r\nHi\r\n--B--\r\n";
    for (path, kind, body) in [
        (
            "auth/apikey",
            "application/json",
            r#"{"name":"later","acl":["R"]}"#,
        ),
        (
            "user/ghost",
            "application/json",
            r#"{"password":"a long enough one","is_admin":true}"#,
        ),
        ("transfer/submit", form, part),
        (
            "auth/mfa/enroll",
            "application/json",
            r#"{"current_password":"x"}"#,
        ),
    ] {
        for is_signed_out in [false, true] {
            let session = server.engine.db().create_session("boss", 3600).unwrap();
            let (send, receive) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(4);
            let body_later = futures::stream::unfold(receive, |mut receive| async {
                receive.recv().await.map(|piece| (piece, receive))
            });
            let request = axum::http::Request::builder()
                .method("POST")
                .uri(format!("/api/v4/{path}"))
                .header("content-type", kind)
                .header("cookie", format!("gantry_session={}", session.token))
                .body(Body::from_stream(body_later))
                .unwrap();
            let (first, rest) = body.split_at(1);
            send.send(Ok(Bytes::from(first))).await.unwrap();
            let reply = tokio::spawn(server.app.clone().oneshot(request));
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            if is_signed_out {
                server.engine.db().delete_user_sessions("boss").unwrap();
            }
            send.send(Ok(Bytes::from(rest))).await.unwrap();
            drop(send);
            let reply = reply.await.unwrap().unwrap();
            let status = reply.status().as_u16();
            let body = axum::body::to_bytes(reply.into_body(), 1 << 20)
                .await
                .unwrap();
            let said = String::from_utf8_lossy(&body);
            let is_refused = status == 401 && said.contains("signed out in the meantime");
            assert_eq!(is_refused, is_signed_out, "{path}: {status} {said}");
        }
    }
    let (status, _) = server
        .call(&boss, "get", "/api/v4/user/whoami", &Value::Null)
        .await;
    assert_eq!(status, 401);
}

/// The codes that a key was made with can be turned off while a request with it is still arriving.
#[tokio::test]
async fn a_key_that_counts_for_less_makes_no_key_that_counts_for_more() {
    let server = Server::new();
    server.person("boss", true);
    let db = server.engine.db().clone();
    let key = ApiKeyRecord {
        name: "old".to_string(),
        acl: vec!["R".to_string(), "W".to_string(), "E".to_string()],
        key_hash: hash_api_key("gnt_old"),
        created: chrono::Utc::now(),
        last_used: None,
        expiry_ts: None,
        second_factor: Some(SecondFactor::Code),
    };
    assert!(db.add_user_api_key("boss", "old", key).unwrap());
    for is_turned_off in [false, true] {
        let name = format!("new-{is_turned_off}");
        let body = json!({ "name": name, "acl": ["R"] }).to_string();
        let db = db.clone();
        // This runs once the headers were read, and the key was found.
        let body_later = futures::stream::once(async move {
            if is_turned_off {
                db.update_existing_user_atomic("boss", |user| {
                    let key = user.api_keys.get_mut("old").unwrap();
                    key.second_factor = Some(SecondFactor::None);
                    Ok(())
                })
                .unwrap();
            }
            Ok::<_, std::io::Error>(axum::body::Bytes::from(body))
        });
        let request = axum::http::Request::builder()
            .method("POST")
            .uri("/api/v4/auth/apikey")
            .header("content-type", "application/json")
            .header("authorization", "Bearer gnt_old")
            .body(Body::from_stream(body_later))
            .unwrap();
        let reply = server.app.clone().oneshot(request).await.unwrap();
        let expected = if is_turned_off { 401 } else { 200 };
        assert_eq!(reply.status().as_u16(), expected);
        let boss = server.engine.db().get_user("boss").unwrap().unwrap();
        assert_eq!(boss.api_keys.contains_key(&name), !is_turned_off);
    }
    // Taking back a key leaves a newer one with its name.
    let db = server.engine.db();
    assert!(!db
        .remove_this_api_key("boss", "old", "another hash")
        .unwrap());
    let hash = hash_api_key("gnt_old");
    assert!(db.remove_this_api_key("boss", "old", &hash).unwrap());
}

#[tokio::test]
async fn an_administrator_cannot_take_over_their_own_account_with_a_session() {
    let server = Server::new();
    let (boss, _) = (server.person("boss", true), server.person("jo", false));
    let new = json!({ "password": "blue pumps run quietly" });
    let own = "/api/v4/user/boss";
    let (status, why) = server.call(&boss, "post", own, &new).await;
    assert_eq!(status, 400, "{why}");
    assert!(why.contains("current_password"), "{why}");
    let (status, _) = server
        .call(&boss, "delete", "/api/v4/user/boss/mfa", &json!({}))
        .await;
    assert_eq!(status, 409);
    let (status, why) = server.call(&boss, "post", "/api/v4/user/jo", &new).await;
    assert_eq!(status, 200, "{why}");
}

#[tokio::test]
async fn sharing_and_the_settings_of_others_need_a_second_factor() {
    let server = Server::with_policy(true);
    let (boss, _) = (server.person("boss", true), server.person("jo", false));
    let share = json!({ "entity_name": "Partner", "mode": "read_only", "profile_name": "default" });
    let settings = json!({ "classification": "TLP:CLEAR" });
    for (path, body) in [("shares", share), ("user/settings/jo", settings.clone())] {
        let (status, why) = server
            .call(&boss, "post", &format!("/api/v4/{path}"), &body)
            .await;
        assert_eq!(status, 403, "{path}: {why}");
        assert!(why.contains("GANTRY_REQUIRE_MFA"), "{path}: {why}");
    }
    let own = "/api/v4/user/settings/boss";
    assert_eq!(server.call(&boss, "post", own, &settings).await.0, 200);
}
