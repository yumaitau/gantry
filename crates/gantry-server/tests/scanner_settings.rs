//! The pages that show and test the scanners say what the scanners really do.

#[path = "support/server.rs"]
mod server;

use serde_json::{json, Value};
use server::Server;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tower::ServiceExt;

/// A ClamAV that answers, but whose signatures detect nothing.
async fn blind_clamd() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut asked = Vec::new();
                loop {
                    let mut buffer = [0; 1024];
                    let n = stream.read(&mut buffer).await.unwrap_or(0);
                    asked.extend_from_slice(&buffer[..n]);
                    let is_version = asked.starts_with(b"zVERSION");
                    if n == 0 || is_version || asked.ends_with(&[0; 4]) {
                        let reply: &[u8] = match is_version {
                            true => b"ClamAV 1.4.1/27000/Thu Dec 25 08:00:00 2026\0",
                            false => b"stream: OK\0",
                        };
                        let _ = stream.write_all(reply).await;
                        return;
                    }
                }
            });
        }
    });
    address
}

#[tokio::test]
async fn a_scanner_set_up_on_the_services_page_is_not_shown_as_missing() {
    std::env::set_var("GANTRY_CLAMD_ADDR", blind_clamd().await);
    let server = Server::new();
    let boss = server.person("boss", true);
    let health = async || {
        let (status, reply) = server
            .call(&boss, "get", "/api/v4/av/health", &Value::Null)
            .await;
        assert_eq!(status, 200, "{reply}");
        serde_json::from_str::<Value>(&reply).unwrap()["api_response"].clone()
    };
    let before = health().await;
    assert_eq!(before["icap_multi_av"]["configured"], false);
    assert_eq!(before["clamav"]["fail_closed"], false);

    for (service, config) in [
        (
            "IcapMultiAv",
            json!({ "endpoints": "one=icap://127.0.0.1:1/scan", "min_consensus": 2 }),
        ),
        ("ClamAV", json!({ "fail_closed": true })),
        ("VirusTotal", json!({ "api_key": "0123456789abcdef" })),
    ] {
        let path = format!("/api/v4/service/{service}");
        let body = json!({ "config": config });
        let (status, reply) = server.call(&boss, "put", &path, &body).await;
        assert_eq!(status, 200, "{service}: {reply}");
    }
    for refused in ["icap://169.254.169.254/scan", "icap://user@10.0.0.1/scan"] {
        let body = json!({ "config": { "endpoints": refused } });
        let path = "/api/v4/service/IcapMultiAv";
        let (status, reply) = server.call(&boss, "put", path, &body).await;
        assert_eq!(status, 400, "{refused}: {reply}");
    }
    let after = health().await;
    assert_eq!(after["icap_multi_av"]["configured"], true);
    assert_eq!(after["icap_multi_av"]["min_consensus"], 2);
    assert_eq!(after["clamav"]["fail_closed"], true);
    assert_eq!(after["virustotal"]["configured"], true);

    // Who changed the key is recorded, and the key is not.
    let log = server.engine.db().list_audit_logs(50, 0, None).unwrap().0;
    assert!(log.iter().any(|entry| entry.target == "VirusTotal"));
    assert!(!format!("{log:?}").contains("0123456789abcdef"));

    // The test file of the antivirus industry is there to be found.
    let clamav = json!({ "engine": "clamav" });
    let (_, reply) = server.call(&boss, "post", "/api/v4/av/test", &clamav).await;
    assert!(reply.contains("did not detect the EICAR"), "{reply}");
    let reply: Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(reply["api_response"]["ok"], false, "{reply}");
}

/// An administrator can replace a key, but not read it, and not send it elsewhere.
#[tokio::test]
async fn nobody_reads_the_key_of_a_service() {
    let server = Server::new();
    let boss = server.person("boss", true);
    let path = "/api/v4/service/VirusTotal";
    let put = async |config: Value| {
        let body = json!({ "config": config });
        server.call(&boss, "put", path, &body).await
    };
    let stored = || {
        let spec = server.engine.registry().get_spec("VirusTotal").unwrap();
        json!(spec.unwrap().config)
    };
    let first = json!({
        "api_key": "CANARY-1", "max_tokens": 5, "base_url": "https://one.example.org",
        "more": { "auth": { "password": "CANARY-2" }, "keys": ["CANARY-3"] },
    });
    assert_eq!(put(first.clone()).await.0, 200);
    let mut seen = Value::Null;
    for path in ["/api/v4/service/all", path] {
        let (_, reply) = server.call(&boss, "get", path, &Value::Null).await;
        assert!(!reply.contains("CANARY"), "{reply}");
        let reply: Value = serde_json::from_str(&reply).unwrap();
        seen = reply["api_response"].clone();
    }
    let mut config = seen["config"].clone();
    assert_eq!(config["api_key"], "[hidden]");
    assert_eq!(config["more"]["auth"]["password"], "[hidden]");
    assert_eq!(config["more"]["keys"][0], "[hidden]");
    assert_eq!(config["max_tokens"], 5);

    // What was shown can be saved again.
    config["max_tokens"] = json!(6);
    assert_eq!(put(config.clone()).await.0, 200);
    let mut expected = first;
    expected["max_tokens"] = json!(6);
    assert_eq!(stored(), expected);

    config["base_url"] = json!("https://two.example.org");
    let (status, why) = put(config.clone()).await;
    assert!(status == 400 && why.contains("Enter the keys"), "{why}");
    config["other_token"] = json!("[hidden]");
    let (status, why) = put(config.clone()).await;
    assert!(status == 400 && why.contains("other_token"), "{why}");
    assert_eq!(stored(), expected);

    let new = json!({ "api_key": "CANARY-4", "base_url": "https://two.example.org" });
    assert_eq!(put(new.clone()).await.0, 200);
    assert_eq!(stored(), new);

    // The parameters that people can set for each file have defaults of their own.
    let params = |value: &str| {
        let mut params = seen["submission_params"].clone();
        let mut all = params.as_array_mut().unwrap().iter_mut();
        all.find(|it| it["name"] == "api_key").unwrap()["value"] = json!(value);
        json!({ "submission_params": params })
    };
    let (status, why) = server.call(&boss, "put", path, &params("CANARY-5")).await;
    assert_eq!(status, 200, "{why}");
    let (_, reply) = server.call(&boss, "get", path, &Value::Null).await;
    assert!(!reply.contains("CANARY"), "{reply}");
    let (status, _) = server.call(&boss, "put", path, &params("[hidden]")).await;
    assert_eq!(status, 200);
    let spec = server.engine.registry().get_spec("VirusTotal").unwrap();
    let mut params = spec.unwrap().submission_params.into_iter();
    assert_eq!(
        params.find(|it| it.name == "api_key").unwrap().value,
        "CANARY-5"
    );

    // A key that the request leaves out goes along too, so it counts as well.
    let there = "https://three.example.org";
    let elsewhere = json!({ "name": "base_url", "type": "str", "value": there, "default": "" });
    for body in [
        json!({ "submission_params": [elsewhere] }),
        json!({ "config": { "api_key": "typed again", "base_url": there } }),
        json!({ "config": { "api_key": "[hidden]", "server": there } }),
    ] {
        let (status, why) = server.call(&boss, "put", path, &body).await;
        assert!(
            status == 400 && why.contains("Enter the keys"),
            "{body}: {why}"
        );
    }
    assert_eq!(stored(), new);
    let body = json!({ "timeout": 61 });
    assert_eq!(server.call(&boss, "put", path, &body).await.0, 200);
    let body = json!({ "config": { "api_key": "a", "base_url": there }, "submission_params": [] });
    assert_eq!(server.call(&boss, "put", path, &body).await.0, 200);

    // Keys in a list have no names of their own.
    assert_eq!(put(json!({ "keys": ["one", "two"] })).await.0, 200);
    let (status, why) = put(json!({ "keys": ["[hidden]"] })).await;
    assert!(status == 400 && why.contains("is different"), "{why}");
    assert_eq!(put(json!({ "keys": ["[hidden]", "three"] })).await.0, 200);
    assert_eq!(stored(), json!({ "keys": ["one", "three"] }));
}

/// What somebody would try who wants the key of a service that another administrator entered.
#[tokio::test]
async fn a_key_goes_nowhere_else_unless_somebody_enters_it() {
    let server = Server::new();
    let boss = server.person("boss", true);
    let put = async |body: Value| {
        let path = "/api/v4/service/VirusTotal";
        server.call(&boss, "put", path, &body).await
    };
    let (good, evil) = ("https://good.example.org", "https://evil.example.org");
    let param =
        |place: &str| json!([{ "name": "base_url", "type": "str", "value": place, "default": "" }]);
    // The address of the parameter waits behind the one in the settings.
    let planted = |config: Value| json!({ "config": config, "submission_params": param(evil) });
    for (stored, asked) in [
        (
            json!({ "api_key": "K", "base_url": good }),
            json!({ "api_key": "[hidden]", "a": { "base_url": good } }),
        ),
        (
            json!({ "api_key": "K", "base_url": "" }),
            json!({ "api_key": "[hidden]" }),
        ),
        (
            json!({ "api_key": "K" }),
            json!({ "api_key": "[hidden]", "base_url": "" }),
        ),
        (
            json!({ "a": { "host": "x.org", "key": "K" }, "b": { "host": "y.org", "key": "L" } }),
            json!({ "0": { "host": "x.org" }, "a": { "host": "y.org", "key": "[hidden]" } }),
        ),
        (
            json!({ "all": [{ "name": "a", "pwd": "K" }, { "name": "b", "pwd": "L" }] }),
            json!({ "all": [{ "name": "b", "pwd": "[hidden]" }] }),
        ),
        (
            json!({ "all": [{ "name": "a", "pwd": "K" }, { "name": "b", "pwd": "L" }] }),
            json!({ "all": [{ "name": "b", "pwd": "[hidden]" }, { "name": "a", "pwd": "[hidden]" }] }),
        ),
        (
            json!({ "api_key": "K", "note": "x" }),
            json!({ "api_key": "[hidden]", "note": "[hidden]" }),
        ),
    ] {
        let (status, why) = put(planted(stored.clone())).await;
        assert_eq!(status, 200, "{stored}: {why}");
        let (status, why) = put(json!({ "config": asked })).await;
        assert_eq!(status, 400, "{asked}: {why}");
        let spec = server.engine.registry().get_spec("VirusTotal").unwrap();
        assert_eq!(json!(spec.unwrap().config), stored);
    }
}

#[tokio::test]
async fn a_password_in_an_address_is_a_key_too() {
    let server = Server::new();
    let boss = server.person("boss", true);
    let path = "/api/v4/service/VirusTotal";
    let put = async |config: Value| {
        let body = json!({ "config": config });
        server.call(&boss, "put", path, &body).await
    };
    let stored = json!({ "base_url": "https://jo:CANARY@one.example.org/api", "all": ["ftp://KEY-CANARY@a"] });
    assert_eq!(put(stored.clone()).await.0, 200);
    let (_, reply) = server.call(&boss, "get", path, &Value::Null).await;
    assert!(!reply.contains("CANARY"), "{reply}");
    let reply: Value = serde_json::from_str(&reply).unwrap();
    let mut config = reply["api_response"]["config"].clone();
    assert_eq!(
        config["base_url"],
        "https://jo:[hidden]@one.example.org/api"
    );
    assert_eq!(config["all"][0], "ftp://[hidden]@a");

    config["note"] = json!("x");
    assert_eq!(put(config.clone()).await.0, 200);
    let spec = server.engine.registry().get_spec("VirusTotal").unwrap();
    let now = spec.unwrap().config;
    assert_eq!(
        (&now["base_url"], &now["all"]),
        (&stored["base_url"], &stored["all"])
    );
    for elsewhere in [
        "jo:[hidden]@two.example.org/api",
        "eve:[hidden]@one.example.org/api",
    ] {
        config["base_url"] = json!(format!("https://{elsewhere}"));
        let (status, why) = put(config.clone()).await;
        assert!(
            status == 400 && why.contains("enter its password again"),
            "{why}"
        );
    }
    let log = server.engine.db().list_audit_logs(50, 0, None).unwrap().0;
    assert!(!format!("{log:?}").contains("CANARY"));
}

/// Whoever is no administrator sees no more than one.
#[tokio::test]
async fn others_see_no_key_of_an_external_service_either() {
    let server = Server::new();
    let (boss, jo) = (server.person("boss", true), server.person("jo", false));
    let spec = |version: &str, key: Value| {
        json!({
            "name": "Outside", "version": version,
            "submission_params": [{ "name": "auth_key", "type": "str", "value": key, "default": "" }],
        })
    };
    let key = json!({ "name": "worker", "acl": ["R", "W", "E"] });
    let (_, made) = server
        .call(&boss, "post", "/api/v4/auth/apikey", &key)
        .await;
    let made: Value = serde_json::from_str(&made).unwrap();
    let key = made["api_response"]["apikey"].as_str().unwrap();
    for spec in [spec("1", json!("CANARY")), spec("2", Value::Null)] {
        let request = axum::http::Request::builder()
            .method("PUT")
            .uri("/api/v1/service/register")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {key}"))
            .body(axum::body::Body::from(spec.to_string()))
            .unwrap();
        let reply = server.app.clone().oneshot(request).await.unwrap();
        assert_eq!(reply.status().as_u16(), 200);
        let reply = axum::body::to_bytes(reply.into_body(), 1 << 20).await;
        let reply = String::from_utf8_lossy(&reply.unwrap()).into_owned();
        assert!(!reply.contains("CANARY"), "{reply}");
    }
    let path = "/api/v4/service/all";
    for who in [&boss, &jo] {
        let (_, reply) = server.call(who, "get", path, &Value::Null).await;
        assert!(reply.contains("auth_key") && !reply.contains("CANARY"));
    }
}
