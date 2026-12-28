//! The pages that show and test the scanners say what the scanners really do.

#[path = "support/server.rs"]
mod server;

use serde_json::{json, Value};
use server::Server;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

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
    assert!(
        status == 400 && why.contains("Enter the key again"),
        "{why}"
    );
    config["other_token"] = json!("[hidden]");
    let (status, why) = put(config.clone()).await;
    assert!(status == 400 && why.contains("other_token"), "{why}");
    assert_eq!(stored(), expected);

    let new = json!({ "api_key": "CANARY-4", "base_url": "https://two.example.org" });
    assert_eq!(put(new.clone()).await.0, 200);
    assert_eq!(stored(), new);

    // The parameters that people can set for each file have defaults of their own.
    let params = |value: &str| json!({ "submission_params": [{ "name": "api_key", "type": "str", "value": value, "default": "" }] });
    let (status, why) = server.call(&boss, "put", path, &params("CANARY-5")).await;
    assert_eq!(status, 200, "{why}");
    let (_, reply) = server.call(&boss, "get", path, &Value::Null).await;
    assert!(!reply.contains("CANARY"), "{reply}");
    let (status, _) = server.call(&boss, "put", path, &params("[hidden]")).await;
    assert_eq!(status, 200);
    let spec = server.engine.registry().get_spec("VirusTotal").unwrap();
    assert_eq!(spec.unwrap().submission_params[0].value, "CANARY-5");
}
