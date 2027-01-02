//! Integration tests for network peer-access visibility (`network_access` on
//! `GET /api/v4/system/status`), admin-only scoping, startup validation, and startup warnings.

#[path = "support/server.rs"]
mod server;

use std::process::{Command, Stdio};
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request};
use gantry_core::{EngineConfig, GantryEngine};
use gantry_models::{ApiKeyRecord, User};
use gantry_server::{build_router, AppState, NetworkAccessStatus, PeerPolicySetting};
use gantry_store::{hash_api_key, Storage};
use serde_json::{json, Value};
use server::Server;
use tokio::io::{AsyncBufReadExt, BufReader};
use tower::ServiceExt;

fn state_with_network_access(network_access: NetworkAccessStatus) -> (tempfile::TempDir, AppState) {
    let dir = tempfile::tempdir().unwrap();
    let storage = Storage::open(dir.path(), Default::default()).unwrap();
    let engine = GantryEngine::new(storage, EngineConfig::default());
    engine.bootstrap().unwrap();
    let state = AppState::new(engine, false, None, 500)
        .with_runtime_flags(false, false)
        .with_network_access(network_access);
    (dir, state)
}

fn add_user_cookie(state: &AppState, username: &str, is_admin: bool) -> String {
    let clearance = if is_admin { "TLP:RED" } else { "TLP:CLEAR" };
    let user: User = serde_json::from_value(json!({
        "username": username,
        "name": username,
        "classification": clearance,
        "roles": ["user"],
        "is_admin": is_admin,
        "is_active": true,
        "password_hash": "test-password-hash",
        "email": format!("{username}@example.test"),
        "created": chrono::Utc::now(),
        "settings": { "classification": clearance },
    }))
    .unwrap();
    state.db().put_user(&user).unwrap();
    let session = state.db().create_session(username, 3600).unwrap();
    format!("gantry_session={}", session.token)
}

async fn get_status(app: &axum::Router, cookie: &str) -> (u16, Value) {
    let req = Request::builder()
        .method("GET")
        .uri("/api/v4/system/status")
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let code = resp.status().as_u16();
    let bytes = to_bytes(resp.into_body(), 4 << 20).await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    (code, body)
}

#[tokio::test]
async fn admin_status_reports_default_loopback_with_gateways_disabled() {
    let server = Server::new();
    let admin = server.person("admin_user", true);
    let (code, body) = server
        .call(&admin, "get", "/api/v4/system/status", &Value::Null)
        .await;
    assert_eq!(code, 200, "{body}");
    let reply: Value = serde_json::from_str(&body).unwrap();
    let na = &reply["api_response"]["network_access"];

    assert_eq!(
        na["http"],
        json!({
            "enabled": true,
            "bind": "127.0.0.1:0",
            "loopback_only": true,
            "policy": "loopback",
            "peer_rules": null,
            "enforced_by_gantry": true,
            "enforcement_verified": true,
            "open_to_reachable_clients": false,
            "setting_hint": null,
        })
    );
    assert_eq!(
        na["icap"],
        json!({
            "enabled": false,
            "bind": null,
            "loopback_only": false,
            "policy": "disabled",
            "peer_rules": null,
            "enforced_by_gantry": false,
            "enforcement_verified": false,
            "open_to_reachable_clients": false,
            "setting_hint": null,
        })
    );
    assert_eq!(
        na["smtp"],
        json!({
            "enabled": false,
            "bind": null,
            "loopback_only": false,
            "policy": "disabled",
            "peer_rules": null,
            "enforced_by_gantry": false,
            "enforcement_verified": false,
            "open_to_reachable_clients": false,
            "setting_hint": null,
        })
    );
}

#[tokio::test]
async fn admin_status_reports_non_loopback_open_without_helm_policy() {
    let network_access = NetworkAccessStatus::new(
        Some("0.0.0.0:8080"),
        None,
        Some("[::]:1344"),
        None,
        Some("10.0.0.5:2525"),
        None,
    );
    let (_dir, state) = state_with_network_access(network_access);
    let admin = add_user_cookie(&state, "operator", true);
    let app = build_router(state);

    let (code, body) = get_status(&app, &admin).await;
    assert_eq!(code, 200);
    let na = &body["api_response"]["network_access"];

    assert_eq!(
        na["http"],
        json!({
            "enabled": true,
            "bind": "0.0.0.0:8080",
            "loopback_only": false,
            "policy": "network_open",
            "peer_rules": null,
            "enforced_by_gantry": false,
            "enforcement_verified": false,
            "open_to_reachable_clients": true,
            "setting_hint": "GANTRY_BIND",
        })
    );
    assert_eq!(
        na["icap"],
        json!({
            "enabled": true,
            "bind": "[::]:1344",
            "loopback_only": false,
            "policy": "network_open",
            "peer_rules": null,
            "enforced_by_gantry": false,
            "enforcement_verified": false,
            "open_to_reachable_clients": true,
            "setting_hint": "GANTRY_ICAP_BIND",
        })
    );
    assert_eq!(
        na["smtp"],
        json!({
            "enabled": true,
            "bind": "10.0.0.5:2525",
            "loopback_only": false,
            "policy": "network_open",
            "peer_rules": null,
            "enforced_by_gantry": false,
            "enforcement_verified": false,
            "open_to_reachable_clients": true,
            "setting_hint": "GANTRY_SMTP_BIND",
        })
    );
}

#[tokio::test]
async fn admin_status_reports_helm_open_disabled_and_unrestricted_policies() {
    let network_access = NetworkAccessStatus::new(
        Some("0.0.0.0:8080"),
        Some(PeerPolicySetting::Open),
        Some("0.0.0.0:1344"),
        Some(PeerPolicySetting::PolicyDisabled),
        Some("0.0.0.0:2525"),
        Some(PeerPolicySetting::UnrestrictedRule),
    );
    let (_dir, state) = state_with_network_access(network_access);
    let admin = add_user_cookie(&state, "operator", true);
    let app = build_router(state);

    let (code, body) = get_status(&app, &admin).await;
    assert_eq!(code, 200);
    let na = &body["api_response"]["network_access"];

    assert_eq!(
        na["http"],
        json!({
            "enabled": true,
            "bind": "0.0.0.0:8080",
            "loopback_only": false,
            "policy": "open",
            "peer_rules": null,
            "enforced_by_gantry": false,
            "enforcement_verified": false,
            "open_to_reachable_clients": true,
            "setting_hint": "networkPolicy.from",
        })
    );
    assert_eq!(
        na["icap"],
        json!({
            "enabled": true,
            "bind": "0.0.0.0:1344",
            "loopback_only": false,
            "policy": "policy_disabled",
            "peer_rules": null,
            "enforced_by_gantry": false,
            "enforcement_verified": false,
            "open_to_reachable_clients": true,
            "setting_hint": "networkPolicy.enabled",
        })
    );
    assert_eq!(
        na["smtp"],
        json!({
            "enabled": true,
            "bind": "0.0.0.0:2525",
            "loopback_only": false,
            "policy": "unrestricted_rule",
            "peer_rules": null,
            "enforced_by_gantry": false,
            "enforcement_verified": false,
            "open_to_reachable_clients": true,
            "setting_hint": "networkPolicy.smtpFrom",
        })
    );
}

#[tokio::test]
async fn admin_status_reports_external_network_policy_as_unverified() {
    let network_access = NetworkAccessStatus::new(
        Some("0.0.0.0:8080"),
        Some(PeerPolicySetting::NetworkPolicy(None)),
        Some("0.0.0.0:1344"),
        Some(PeerPolicySetting::NetworkPolicy(Some(1))),
        Some("0.0.0.0:2525"),
        Some(PeerPolicySetting::NetworkPolicy(Some(4))),
    );
    let (_dir, state) = state_with_network_access(network_access);
    let admin = add_user_cookie(&state, "operator", true);
    let app = build_router(state);

    let (code, body) = get_status(&app, &admin).await;
    assert_eq!(code, 200);
    let na = &body["api_response"]["network_access"];

    assert_eq!(
        na["http"],
        json!({
            "enabled": true,
            "bind": "0.0.0.0:8080",
            "loopback_only": false,
            "policy": "network_policy",
            "peer_rules": null,
            "enforced_by_gantry": false,
            "enforcement_verified": false,
            "open_to_reachable_clients": false,
            "setting_hint": "networkPolicy.from",
        })
    );
    assert_eq!(
        na["icap"],
        json!({
            "enabled": true,
            "bind": "0.0.0.0:1344",
            "loopback_only": false,
            "policy": "network_policy",
            "peer_rules": 1,
            "enforced_by_gantry": false,
            "enforcement_verified": false,
            "open_to_reachable_clients": false,
            "setting_hint": "networkPolicy.icapFrom",
        })
    );
    assert_eq!(
        na["smtp"],
        json!({
            "enabled": true,
            "bind": "0.0.0.0:2525",
            "loopback_only": false,
            "policy": "network_policy",
            "peer_rules": 4,
            "enforced_by_gantry": false,
            "enforcement_verified": false,
            "open_to_reachable_clients": false,
            "setting_hint": "networkPolicy.smtpFrom",
        })
    );
}

#[tokio::test]
async fn non_admin_and_read_only_admin_key_do_not_receive_network_access() {
    let network_access = NetworkAccessStatus::new(
        Some("0.0.0.0:8080"),
        Some(PeerPolicySetting::Open),
        None,
        None,
        None,
        None,
    );
    let (_dir, state) = state_with_network_access(network_access);
    let non_admin = add_user_cookie(&state, "analyst", false);
    let _admin_cookie = add_user_cookie(&state, "boss", true);

    // Mint a read-only API key ("R") and an admin API key ("E") for the admin user.
    let ro_key = "gnt_readonly_network_access_test_key_0000000000000001";
    let admin_key = "gnt_extended_network_access_test_key_0000000000000002";
    assert!(state
        .db()
        .add_user_api_key(
            "boss",
            "ro",
            ApiKeyRecord {
                key_hash: hash_api_key(ro_key),
                name: "ro".to_string(),
                acl: vec!["R".to_string()],
                created: chrono::Utc::now(),
                last_used: None,
                expiry_ts: None,
                second_factor: None,
            },
        )
        .unwrap());
    assert!(state
        .db()
        .add_user_api_key(
            "boss",
            "ext",
            ApiKeyRecord {
                key_hash: hash_api_key(admin_key),
                name: "ext".to_string(),
                acl: vec!["E".to_string()],
                created: chrono::Utc::now(),
                last_used: None,
                expiry_ts: None,
                second_factor: None,
            },
        )
        .unwrap());

    let app = build_router(state);

    // Regular user must NOT receive network_access.
    let (code, body) = get_status(&app, &non_admin).await;
    assert_eq!(code, 200);
    assert!(
        body["api_response"].get("network_access").is_none(),
        "non-admin unexpectedly received network_access: {body}"
    );

    // Admin with read-only API key (not effective admin) must NOT receive network_access.
    let req = Request::builder()
        .method("GET")
        .uri("/api/v4/system/status")
        .header(header::AUTHORIZATION, format!("Bearer {ro_key}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let ro_body: Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), 4 << 20).await.unwrap()).unwrap();
    assert!(
        ro_body["api_response"].get("network_access").is_none(),
        "read-only API key unexpectedly received network_access: {ro_body}"
    );

    // Admin with extended ('E') API key DOES receive network_access.
    let req = Request::builder()
        .method("GET")
        .uri("/api/v4/system/status")
        .header(header::AUTHORIZATION, format!("Bearer {admin_key}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let ext_body: Value =
        serde_json::from_slice(&to_bytes(resp.into_body(), 4 << 20).await.unwrap()).unwrap();
    assert_eq!(
        ext_body["api_response"]["network_access"]["http"]["policy"],
        "open"
    );
}

#[tokio::test]
async fn openapi_documents_network_access_on_system_status() {
    let server = Server::new();
    let (code, body) = server
        .call("", "get", "/api/v4/openapi.json", &Value::Null)
        .await;
    assert_eq!(code, 200);
    let spec: Value = serde_json::from_str(&body).unwrap();
    let status_get = &spec["paths"]["/api/v4/system/status"]["get"];
    assert_eq!(
        status_get["responses"]["200"]["content"]["application/json"]["schema"]["properties"]
            ["api_response"]["properties"]["network_access"]["$ref"],
        "#/components/schemas/NetworkAccessStatus"
    );
    assert!(spec["components"]["schemas"]["NetworkAccessStatus"].is_object());
    assert!(spec["components"]["schemas"]["ServiceNetworkAccess"].is_object());
}

#[test]
fn binary_refuses_to_start_with_invalid_peer_policy_settings() {
    let cases = [
        ("GANTRY_HTTP_PEER_POLICY", "bogus"),
        ("GANTRY_HTTP_PEER_POLICY", "   "),
        ("GANTRY_ICAP_PEER_POLICY", "network_policy:0"),
        ("GANTRY_SMTP_PEER_POLICY", "restricted"),
    ];

    for (env_var, bad_value) in cases {
        let dir = tempfile::tempdir().unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_gantry"))
            .args(["--bind", "127.0.0.1:0", "--data-dir"])
            .arg(dir.path())
            .env_remove("GANTRY_HTTP_PEER_POLICY")
            .env_remove("GANTRY_ICAP_PEER_POLICY")
            .env_remove("GANTRY_SMTP_PEER_POLICY")
            .env_remove("GANTRY_ICAP_BIND")
            .env_remove("GANTRY_SMTP_BIND")
            .env(env_var, bad_value)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success(),
            "expected startup failure for {env_var}={bad_value:?}, got success"
        );
        assert!(
            stderr.contains(env_var) && stderr.contains("invalid peer policy"),
            "unexpected stderr for {env_var}={bad_value:?}: {stderr}"
        );
    }

    // Explicit empty CLI flag must also fail closed.
    let dir = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_gantry"))
        .args([
            "--bind",
            "127.0.0.1:0",
            "--http-peer-policy",
            "",
            "--data-dir",
        ])
        .arg(dir.path())
        .env_remove("GANTRY_HTTP_PEER_POLICY")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("GANTRY_HTTP_PEER_POLICY"), "{stderr}");
}

/// The Helm chart passes on an empty value for a gateway that is off. It must count as not set, so
/// the start goes on to the next wrong setting.
#[test]
fn empty_peer_policies_count_as_not_set() {
    let dir = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_gantry"))
        .args(["--bind", "127.0.0.1:0", "--smtp-bind", "0.0.0.0:0"])
        .args(["--smtp-upstream", "127.0.0.1:25", "--data-dir"])
        .arg(dir.path())
        .env("GANTRY_HTTP_PEER_POLICY", "")
        .env("GANTRY_ICAP_PEER_POLICY", "")
        .env("GANTRY_SMTP_PEER_POLICY", "")
        .env_remove("GANTRY_SMTP_ALLOWED_DOMAINS")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(!stderr.contains("peer policy"), "{stderr}");
    assert!(stderr.contains("GANTRY_SMTP_ALLOWED_DOMAINS"), "{stderr}");
}

struct ChildGuard(tokio::process::Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.start_kill();
    }
}

#[tokio::test]
async fn live_binary_resolves_ephemeral_binds_and_emits_warn_not_error() {
    let dir = tempfile::tempdir().unwrap();
    let mut child = ChildGuard(
        tokio::process::Command::new(env!("CARGO_BIN_EXE_gantry"))
            .args([
                "--no-auth",
                "--bind",
                "127.0.0.1:0",
                "--icap-bind",
                "127.0.0.1:0",
                "--smtp-bind",
                "127.0.0.1:0",
                "--smtp-upstream",
                "127.0.0.1:25",
                "--log-format",
                "json",
                "--log-level",
                "info",
                "--data-dir",
            ])
            .arg(dir.path())
            .env_remove("RUST_LOG")
            .env("GANTRY_HTTP_PEER_POLICY", "open")
            .env("GANTRY_ICAP_PEER_POLICY", "network_policy:2")
            .env("GANTRY_SMTP_PEER_POLICY", "policy_disabled")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );

    let stdout = child.0.stdout.take().unwrap();
    let mut stderr = child.0.stderr.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut startup_lines: Vec<Value> = Vec::new();
    let mut base_url: Option<String> = None;

    let read_result = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.unwrap();
            if n == 0 {
                break;
            }
            if let Ok(entry) = serde_json::from_str::<Value>(&line) {
                let msg = entry["fields"]["message"].as_str().unwrap_or("");
                if msg == "Gantry server started and ready" {
                    base_url = entry["fields"]["url"].as_str().map(str::to_string);
                    startup_lines.push(entry);
                    break;
                }
                startup_lines.push(entry);
            }
        }
    })
    .await;

    if read_result.is_err() || base_url.is_none() {
        let _ = child.0.kill().await;
        let mut err_buf = Vec::new();
        let _ = tokio::io::AsyncReadExt::read_to_end(&mut stderr, &mut err_buf).await;
        panic!(
            "server did not report ready URL in JSON logs (timed_out={}); logs={startup_lines:?}; stderr={}",
            read_result.is_err(),
            String::from_utf8_lossy(&err_buf)
        );
    }
    let base_url = base_url.unwrap();

    // Verify startup warning uses WARN (never ERROR) for open HTTP policy, and INFO for network_policy.
    assert!(
        startup_lines.iter().any(|entry| {
            entry["level"] == "WARN"
                && entry["fields"]["service"] == "HTTP"
                && entry["fields"]["policy"] == "open"
        }),
        "expected WARN log for HTTP policy=open; logs: {startup_lines:?}"
    );
    assert!(
        startup_lines.iter().any(|entry| {
            entry["level"] == "INFO"
                && entry["fields"]["service"] == "ICAP"
                && entry["fields"]["policy"] == "network_policy"
                && entry["fields"]["peer_rules"] == 2
        }),
        "expected INFO log for ICAP policy=network_policy; logs: {startup_lines:?}"
    );
    assert!(
        !startup_lines.iter().any(|entry| {
            entry["level"] == "ERROR"
                && !entry["fields"]["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("no antivirus is set up")
        }),
        "unexpected ERROR log on startup: {startup_lines:?}"
    );

    // Query live /api/v4/system/status and confirm resolved ephemeral ports & policies.
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let resp: Value = client
        .get(format!("{base_url}/api/v4/system/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let na = &resp["api_response"]["network_access"];

    for svc in ["http", "icap", "smtp"] {
        let bind = na[svc]["bind"].as_str().expect("resolved bind address");
        assert!(
            !bind.ends_with(":0"),
            "{svc} bind should resolve ephemeral port 0, got {bind}"
        );
        assert!(
            na[svc]["loopback_only"].as_bool().unwrap(),
            "{svc} bind {bind} should be loopback_only"
        );
    }
    assert_eq!(na["http"]["policy"], "open");
    assert_eq!(na["http"]["open_to_reachable_clients"], true);
    assert_eq!(na["http"]["enforcement_verified"], false);
    assert_eq!(na["icap"]["policy"], "network_policy");
    assert_eq!(na["icap"]["peer_rules"], 2);
    assert_eq!(na["icap"]["enforcement_verified"], false);
    assert_eq!(na["smtp"]["policy"], "policy_disabled");
    assert_eq!(na["smtp"]["open_to_reachable_clients"], true);
    assert_eq!(na["smtp"]["enforced_by_gantry"], false);
    assert_eq!(na["smtp"]["enforcement_verified"], false);

    let _ = child.0.kill().await;
    let _ = child.0.wait().await;
}
