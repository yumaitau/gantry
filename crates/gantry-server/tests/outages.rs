//! An engine that is set to fail closed gives every file 1,000 points while it is down. Nobody has found anything then.

#[path = "support/server.rs"]
mod server;

use std::io::Write;
use std::sync::Arc;

use gantry_models::{Submission, SubmissionParams, SubmissionState};
use gantry_services::ClamAvService;
use serde_json::Value;
use server::Server;

const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

fn with_engine(is_down: bool) -> Server {
    let server = Server::new();
    if is_down {
        let clam = ClamAvService::with_addr_fail_closed("127.0.0.1:1", true);
        server.engine.registry().register_native(Arc::new(clam));
    }
    server
}

async fn submit(server: &Server, files: &[(&str, &[u8])], generate_alert: bool) -> Submission {
    let params = SubmissionParams {
        generate_alert,
        ..Default::default()
    };
    let files = files
        .iter()
        .map(|(name, content)| (name.to_string(), content.to_vec()));
    let done = server
        .engine
        .submit_files_and_wait(files.collect(), params, "ada");
    done.await.unwrap()
}

/// Otherwise there is one for every file, and one that was closed says nothing when something is found later.
#[tokio::test]
async fn an_outage_raises_no_alerts() {
    let server = with_engine(true);
    server.person("ada", true);
    let db = server.engine.db();
    let note = submit(&server, &[("a.txt", b"Lunch is at noon.")], false).await;
    assert!(
        note.max_score >= 1000,
        "it still says that the file was not scanned"
    );
    assert!(db.get_alert(&note.sid).unwrap().is_none());

    let asked = submit(&server, &[("b.txt", b"Lunch is at one.")], true).await;
    let alert = db.get_alert(&asked.sid).unwrap().unwrap();
    assert!(alert.score < 100, "{}", alert.score);

    let worm = submit(&server, &[("worm.com", EICAR)], false).await;
    let alert = db.get_alert(&worm.sid).unwrap().unwrap();
    assert!((1000..2000).contains(&alert.score), "{}", alert.score);
}

/// Other programs block what they are told is malicious.
#[tokio::test]
async fn each_exported_file_has_its_own_verdict() {
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    zip.start_file("worm.com", options).unwrap();
    zip.write_all(EICAR).unwrap();
    let zip = zip.finish().unwrap().into_inner();
    for is_down in [false, true] {
        let server = with_engine(is_down);
        let admin = server.person("ada", true);
        let files: [(&str, &[u8]); 2] = [("a.txt", b"Lunch is at noon."), ("b.zip", &zip)];
        let done = submit(&server, &files, false).await;
        let path = format!("/api/v4/intel/stix/submission/{}", done.sid);
        let (status, bundle) = server.call(&admin, "get", &path, &Value::Null).await;
        assert_eq!(status, 200, "{bundle}");
        let bundle: Value = serde_json::from_str(&bundle).unwrap();
        let objects = bundle["objects"].as_array().unwrap();
        for (name, expected) in [
            ("a.txt", "anomalous-activity"),
            ("b.zip", "malicious-activity"),
        ] {
            let of_file = |it: &&Value| {
                it["type"] == "indicator"
                    && it["name"]
                        .as_str()
                        .unwrap()
                        .ends_with(&format!("file: {name}"))
            };
            let indicator = objects.iter().find(of_file).unwrap();
            assert_eq!(
                indicator["indicator_types"][0], expected,
                "{is_down}: {indicator}"
            );
        }
    }
}

#[tokio::test]
async fn stix_requires_a_finished_analysis() {
    let server = Server::new();
    let who = server.person("ada", true);
    let mut sub = submit(&server, &[("notice.txt", b"Meeting at noon.")], false).await;
    let path = format!("/api/v4/intel/stix/submission/{}", sub.sid);
    for state in [SubmissionState::Error, SubmissionState::Submitted] {
        sub.state = state;
        server.engine.db().put_submission(&sub).unwrap();
        let (code, body) = server.call(&who, "get", &path, &Value::Null).await;
        assert_eq!(code, 409);
        assert!(!body.contains("indicator_types"));
    }
}

async fn mcp(server: &Server, who: &str, name: &str, arguments: Value) -> Value {
    let request = serde_json::json!({"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":name,"arguments":arguments}});
    let (code, reply) = server.call(who, "post", "/api/v4/mcp", &request).await;
    assert_eq!(code, 200, "{reply}");
    serde_json::from_str::<Value>(&reply).unwrap()["result"].clone()
}

#[tokio::test]
async fn mcp_reports_a_disabled_policy() {
    let server = Server::new();
    let who = server.person("ada", true);
    let mut policy = gantry_services::dlp::DlpPolicy::preset_default();
    policy.enabled = false;
    server
        .engine
        .db()
        .put_dlp_policy_json("default", true, &serde_json::json!(policy))
        .unwrap();
    let result = mcp(
        &server,
        &who,
        "scan_dlp",
        serde_json::json!({"content":"hello"}),
    )
    .await;
    assert_eq!(result["isError"], true, "{result}");
    assert!(result["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("turned off"));
}

#[tokio::test]
async fn mcp_keeps_the_package_check_problem_in_the_inventory() {
    let server = Server::new();
    let who = server.person("ada", true);
    let done = submit(&server, &[("sample.txt", b"test")], false).await;
    let args = serde_json::json!({"sha256":done.files[0].sha256,"filename":"example.tar"});
    let result = mcp(&server, &who, "assess_sbom", args).await;
    assert_eq!(result["isError"], false, "{result}");
    let report = result["content"][0]["text"].as_str().unwrap();
    assert!(
        report.contains("shorter than 512-byte header") && report.contains("gantry:package_check"),
        "{report}"
    );
}
