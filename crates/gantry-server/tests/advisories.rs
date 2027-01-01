//! Vulnerability data that administrators import is used wherever Gantry looks for vulnerabilities.

#[path = "support/server.rs"]
mod server;

use std::io::Write;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request};
use serde_json::{json, Value};
use server::Server;
use tower::ServiceExt;

fn zip_of(id: &str, package: &str, modified: &str) -> Vec<u8> {
    let advisory = json!({
        "id": id, "modified": modified, "summary": "Runs what it is given",
        "affected": [{
            "package": { "ecosystem": "npm", "name": package },
            "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "0" }, { "fixed": "2.0.0" }] }],
        }],
        "database_specific": { "severity": "CRITICAL" },
    });
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    zip.start_file(
        format!("{id}.json"),
        zip::write::SimpleFileOptions::default(),
    )
    .unwrap();
    zip.write_all(advisory.to_string().as_bytes()).unwrap();
    zip.finish().unwrap().into_inner()
}

async fn upload(server: &Server, who: &str, zip: Vec<u8>) -> (u16, Value) {
    let request = Request::post("/api/v4/advisories")
        .header(header::CONTENT_TYPE, "application/zip")
        .header(header::COOKIE, who)
        .body(Body::from(zip))
        .unwrap();
    let response = server.app.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

async fn call(server: &Server, who: &str, method: &str, path: &str, body: Value) -> (u16, Value) {
    let (status, reply) = server.call(who, method, path, &body).await;
    (status, serde_json::from_str(&reply).unwrap())
}

const LOCK_FILE: &str = r#"{"name":"app","version":"1.0.0","lockfileVersion":3,"packages":{"node_modules/made-up-package":{"version":"1.2.3"}}}"#;

/// The report about a file that uses version 1.2.3 of a package.
async fn assess(server: &Server, who: &str) -> Value {
    let body = json!({ "content": LOCK_FILE, "filename": "package-lock.json" });
    let (status, reply) = call(server, who, "post", "/api/v4/sbom/assess", body).await;
    assert_eq!(status, 200, "{reply}");
    reply["api_response"]["report"].clone()
}

/// What a profile that does not allow vulnerabilities says about the same file.
async fn pass_the_gate(server: &Server, who: &str) -> Value {
    evaluate(server, who, "zero-trust", LOCK_FILE).await
}

async fn evaluate(server: &Server, who: &str, profile: &str, content: &str) -> Value {
    let body = json!({ "content": content, "filename": "package-lock.json", "profile": profile });
    let (status, reply) = call(server, who, "post", "/api/v4/gatekeeper/evaluate", body).await;
    assert_eq!(status, 200, "{reply}");
    let decision = &reply["api_response"]["decision"];
    let stages = decision["stages"].as_array().expect("stages").iter();
    let stage = stages.clone().find(|stage| stage["stage"] == "vuln_sbom");
    stage.unwrap_or_else(|| panic!("{reply}")).clone()
}

fn project_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut archive = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for &(name, bytes) in files {
        archive
            .start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        archive.write_all(bytes).unwrap();
    }
    archive.finish().unwrap().into_inner()
}

// Use the same framing as the production parser process. Check the handoff
// across two processes so no in-memory archive state can mask a missing lock.
fn package_worker(name: &str, bytes: &[u8], temp: Value) -> Value {
    use std::process::{Command, Stdio};
    let hashes = gantry_identify::compute_digests(bytes);
    let now = chrono::Utc::now();
    let metadata = json!({
        "service_name": "VulnSbom", "sid": "worker-test", "file_name": name,
        "sha256": hashes.sha256, "depth": 0, "max_depth": 3, "deep_scan": false,
        "service_params": {}, "temp_data": temp, "timeout_secs": 15,
        "file_info": {
            "sha256": hashes.sha256, "sha1": hashes.sha1, "md5": hashes.md5,
            "type": if name.ends_with(".zip") { "archive/zip" } else { "text/json" },
            "size": bytes.len(), "seen_first": now, "seen_last": now
        }
    });
    let mut worker = Command::new(env!("CARGO_BIN_EXE_gantry"))
        .arg("--parser-worker")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = worker.stdin.take().unwrap();
    for part in [serde_json::to_vec(&metadata).unwrap().as_slice(), bytes] {
        stdin.write_all(&(part.len() as u32).to_be_bytes()).unwrap();
        stdin.write_all(part).unwrap();
    }
    drop(stdin);
    let output = worker.wait_with_output().unwrap();
    assert!(output.status.success(), "{}", output.status);
    let (size, payload) = output.stdout.split_at(4);
    assert_eq!(
        u32::from_be_bytes(size.try_into().unwrap()) as usize,
        payload.len()
    );
    let mut response: Value = serde_json::from_slice(payload).unwrap();
    response["SbomReport"].take()
}

#[test]
fn parser_worker_uses_the_folder_lock_only_for_an_unambiguous_manifest() {
    let manifest = br#"{"dependencies":{"lodash":"^4.17.15"}}"#;
    let fixed = br#"{"packages":{"node_modules/lodash":{"version":"4.17.21"}}}"#;
    let other = br#"{"packages":{"node_modules/lodash":{"version":"4.17.16"}}}"#;
    let digest = gantry_identify::compute_digests(manifest).sha256;
    let files = [
        ("app/package.json", manifest.as_slice()),
        ("app/package-lock.json", fixed.as_slice()),
        ("other/package.json", manifest.as_slice()),
        ("other/package-lock.json", other.as_slice()),
    ];
    let report = package_worker("app.zip", &project_zip(&files[..2]), json!({}));
    let lock = &report[1][&digest];
    assert_eq!(lock, &json!({"lodash": "4.17.21"}));
    let child = package_worker(
        "app_package.json",
        manifest,
        json!({(gantry_services::sbom_vuln::NPM_LOCK_KEY): lock}),
    );
    assert_eq!(child[0]["components"][0]["version"], "4.17.21");
    assert_eq!(child[0]["vulnerabilities"], json!([]));
    for members in [&files[..3], &files[..]] {
        let result = package_worker("both.zip", &project_zip(members), json!({}));
        assert_eq!(result[0]["truncated"], false);
        assert_eq!(result[1], Value::Null);
    }
}

fn split_project(lock: &str) -> Vec<u8> {
    let mut archive = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(lock.len() as u64);
    archive
        .append_data(&mut header, "package-lock.json", lock.as_bytes())
        .unwrap();
    let bytes = archive.into_inner().unwrap();
    let mut stream = Vec::new();
    for chunk in [&bytes[..180], &bytes[180..]] {
        let mut member = flate2::write::GzEncoder::new(&mut stream, flate2::Compression::default());
        member.write_all(chunk).unwrap();
        member.finish().unwrap();
    }
    stream
}

/// A High threshold still permits a readable manifest with no pinned versions.
/// Damaged inventory and a known critical dependency must still hold the transfer.
async fn check_package_transfers(server: &Server, admin: &str) {
    let mut profile = gantry_models::GatekeeperProfile::preset_default();
    profile.name = "packages".into();
    profile.is_builtin = false;
    profile.cdr_enabled = false;
    profile.cve_gate = gantry_models::CveSeverityGate::High;
    let db = server.engine.db();
    db.put_gatekeeper_profile(&profile).unwrap();
    let mut policy = gantry_models::DirectionalPolicy::preset_external_exchange();
    policy.name = "packages".into();
    policy.require_cdr_before_release = false;
    db.put_directional_policy(&policy).unwrap();

    let manifest = br#"{"dependencies":{"lodash":"^4.17.15"}}"#;
    let project = |version: &str| {
        let lock = json!({"packages":{"node_modules/lodash":{"version":version}}}).to_string();
        project_zip(&[
            ("package.json", manifest),
            ("package-lock.json", lock.as_bytes()),
        ])
    };
    let locked = project("4.17.21");
    let fixed = br#"{"packages":{"node_modules/lodash":{"version":"4.17.21"}}}"#;
    let affected = br#"{"packages":{"node_modules/lodash":{"version":"4.17.16"}}}"#;
    let folder = project_zip(&[
        ("my-app/package.json", manifest),
        ("my-app/package-lock.json", fixed),
    ]);
    let two_folders = project_zip(&[
        ("my-app/package.json", manifest),
        ("my-app/package-lock.json", fixed),
        ("other/package.json", manifest),
        ("other/package-lock.json", affected),
    ]);
    // One change per pair, so another advisory cannot explain a hold.
    let fixed_lock = LOCK_FILE.replace("1.2.3", "2.0.0");
    let flat = project_zip(&[("package-lock.json", fixed_lock.as_bytes())]);
    let split = split_project(&fixed_lock);
    let mut damaged = split.clone();
    damaged.pop();
    let nested = project_zip(&[("child.zip", &flat)]);
    let with_lock = |lock: &[u8]| {
        project_zip(&[
            (
                "package.json",
                br#"{"dependencies":{"made-up-package":"^2.0.0"}}"#,
            ),
            ("package-lock.json", lock),
        ])
    };
    for (file, content, allowed, status) in [
        (
            "package.json",
            br#"{"dependencies":{"app":"workspace:*"}}"#.to_vec(),
            true,
            "partial",
        ),
        ("package.json", b"{".to_vec(), false, "blocked"),
        (
            "package-lock.json",
            LOCK_FILE.as_bytes().to_vec(),
            false,
            "blocked",
        ),
        ("locked.zip", locked, true, "pass"),
        (
            "ambiguous.zip",
            project_zip(&[
                ("app/package.json", manifest),
                ("app/package-lock.json", fixed),
                ("app/npm-shrinkwrap.json", br#"{"packages":{}}"#),
            ]),
            false,
            "blocked",
        ),
        ("folder.zip", folder, true, "pass"),
        ("two-folders.zip", two_folders, false, "blocked"),
        ("package.json", manifest.to_vec(), false, "blocked"),
        ("vulnerable.zip", project("4.17.16"), false, "blocked"),
        ("incompatible.zip", project("5.1.0"), false, "blocked"),
        (
            "fixed-lock.zip",
            with_lock(fixed_lock.as_bytes()),
            true,
            "pass",
        ),
        ("broken-lock.zip", with_lock(b"{"), false, "blocked"),
        ("flat.zip", flat, true, "pass"),
        ("nested.zip", nested, false, "blocked"),
        ("split.tar.gz", split, true, "pass"),
        (
            "affected.tar.gz",
            split_project(LOCK_FILE),
            false,
            "blocked",
        ),
        ("damaged.tar.gz", damaged, false, "blocked"),
    ] {
        let path = format!("/api/v4/transfer/submit?filename={file}&profile=packages&policy=packages&classification=TLP:CLEAR&target_classification=TLP:CLEAR&target_domain=Harbour&retention_purpose=Agreed");
        let request = Request::post(path)
            .header(header::COOKIE, admin)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(Body::from(content))
            .unwrap();
        let response = server.app.clone().oneshot(request).await.unwrap();
        assert!(
            response.status().is_success(),
            "{file}: {}",
            response.status()
        );
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        let result = &body["api_response"];
        let gate = &result["gatekeeper"];
        let stage = gate["stages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|stage| stage["stage"] == "vuln_sbom")
            .unwrap();
        assert_eq!(stage["status"], status, "{file}: {stage}");
        let reason = match file {
            "nested.zip" => Some("child.zip"),
            "damaged.tar.gz" => Some("GZIP stream could not be decompressed"),
            "broken-lock.zip" => Some("package-lock.json"),
            "affected.tar.gz" => Some("GHSA-made-up"),
            "vulnerable.zip" | "two-folders.zip" | "ambiguous.zip" => Some("CVE-2021-23337"),
            _ => None,
        };
        if let Some(reason) = reason {
            assert!(
                stage["detail"].as_str().unwrap().contains(reason),
                "{file}: {stage}"
            );
        }
        assert_eq!(gate["allowed"], allowed, "{file}: {stage}");
        assert_eq!(
            result["released"], allowed,
            "{file}: {}",
            result["transfer"]["reason_details"]
        );
    }
}

#[tokio::test]
async fn imported_advisories_are_used_everywhere_and_damaged_ones_hold_files() {
    let server = Server::new();
    let (admin, user) = (server.person("alice", true), server.person("bob", false));
    let folder = server.state.data_dir().join("advisories");
    gantry_services::advisories::use_folder(folder.clone());

    let report = assess(&server, &user).await;
    assert_eq!(report["vulnerabilities"], json!([]));
    let remark = report["remarks"][0].as_str().unwrap();
    assert!(
        remark.contains("no vulnerability data for packages of npm"),
        "{remark}"
    );
    let stage = pass_the_gate(&server, &user).await;
    assert_eq!(stage["status"], "pass");
    assert!(stage["detail"]
        .as_str()
        .unwrap()
        .contains("no vulnerability data"));

    let today = chrono::Utc::now().to_rfc3339();
    let data = zip_of("GHSA-made-up", "made-up-package", &today);
    assert_eq!(upload(&server, &user, data.clone()).await.0, 403);
    let (status, reply) = upload(&server, &admin, b"no zip".to_vec()).await;
    assert_eq!(status, 400);
    let said = reply["api_error_message"].as_str().unwrap();
    assert!(
        said.starts_with("Nothing was imported: this is not a ZIP file"),
        "{said}"
    );

    let (status, reply) = upload(&server, &admin, data.clone()).await;
    assert_eq!(status, 200, "{reply}");
    assert_eq!(reply["api_response"]["name"], "npm");
    assert_eq!(reply["api_response"]["imported_by"], "alice");
    assert_eq!(reply["api_response"]["is_old"], false);
    let (_, list) = call(&server, &user, "get", "/api/v4/advisories", Value::Null).await;
    assert_eq!(list["api_response"], json!([reply["api_response"]]));

    let report = assess(&server, &user).await;
    assert_eq!(report["vulnerabilities"][0]["advisory_id"], "GHSA-made-up");
    assert_eq!(report["highest_severity"], "critical");
    assert_eq!(report["remarks"], Value::Null);
    let stage = pass_the_gate(&server, &user).await;
    assert_ne!(stage["status"], "pass", "{stage}");
    assert!(
        stage["detail"].as_str().unwrap().contains("GHSA-made-up"),
        "{stage}"
    );

    check_package_transfers(&server, &admin).await;

    // Old data stays in use, and says so.
    let (status, _) = call(
        &server,
        &admin,
        "delete",
        "/api/v4/advisories/npm",
        Value::Null,
    )
    .await;
    assert_eq!(status, 200);
    let old = zip_of("GHSA-old", "made-up-package", "2025-01-02T00:00:00Z");
    let (_, reply) = upload(&server, &admin, old.clone()).await;
    assert_eq!(reply["api_response"]["is_old"], true);
    let report = assess(&server, &user).await;
    assert_eq!(report["vulnerabilities"][0]["advisory_id"], "GHSA-old");
    assert!(report["remarks"][0]
        .as_str()
        .unwrap()
        .contains("is from 2025-01-02"));

    // Nobody can say that a file is fine while the data cannot be read.
    std::fs::write(folder.join("npm.db"), "damaged").unwrap();
    let (_, list) = call(&server, &user, "get", "/api/v4/advisories", Value::Null).await;
    assert!(list["api_response"][0]["problem"].is_string(), "{list}");
    let report = assess(&server, &user).await;
    assert!(report["warnings"][0]
        .as_str()
        .unwrap()
        .contains("npm cannot be read"));
    let stage = pass_the_gate(&server, &user).await;
    assert_ne!(stage["status"], "pass", "{stage}");
    assert!(
        stage["detail"]
            .as_str()
            .unwrap()
            .contains("npm cannot be read"),
        "{stage}"
    );
    let stage = evaluate(&server, &user, "default", LOCK_FILE).await;
    assert_eq!(stage["status"], "unreadable");
    assert_eq!(
        report["cyclonedx_json"]["metadata"]["properties"][0]["value"],
        "incomplete"
    );
    assert!(
        stage["detail"]
            .as_str()
            .unwrap()
            .contains("npm cannot be read"),
        "{stage}"
    );
    assert_eq!(upload(&server, &admin, data).await.0, 200);

    // Nobody knows what is in the part of a list that was not read.
    let packages: Vec<String> = (0..20_001)
        .map(|n| format!(r#""node_modules/p{n}":{{"version":"1.0.0"}}"#))
        .collect();
    let long = format!(
        r#"{{"lockfileVersion":3,"packages":{{{}}}}}"#,
        packages.join(",")
    );
    let stage = evaluate(&server, &user, "zero-trust", &long).await;
    assert_ne!(stage["status"], "pass", "{stage}");
    assert!(
        stage["detail"].as_str().unwrap().contains("too large"),
        "{stage}"
    );

    let gone = || {
        call(
            &server,
            &admin,
            "delete",
            "/api/v4/advisories/npm",
            Value::Null,
        )
    };
    assert_eq!((gone().await.0, gone().await.0), (200, 404));
    let feed = json!({ "kind": "osv_advisory_bundle", "data": "[]" });
    let (status, reply) = call(&server, &admin, "post", "/api/v4/feeds/import", feed).await;
    assert_eq!(status, 400);
    assert!(reply["api_error_message"]
        .as_str()
        .unwrap()
        .contains("/api/v4/advisories"));

    let (log, _) = server.engine.db().list_audit_logs(100, 0, None).unwrap();
    let count = |action: &str, outcome: &str| {
        log.iter()
            .filter(|entry| entry.action == action && entry.outcome == outcome)
            .count()
    };
    assert_eq!(count("advisories.import", "success"), 3);
    assert_eq!(count("advisories.import", "failure"), 1);
    assert_eq!(count("advisories.remove", "success"), 2);
}

async fn scan_manifest(
    server: &Server,
    user: &str,
    filename: &str,
    content: &str,
    initial: Value,
) -> Value {
    let params = json!({
        "classification": "TLP:CLEAR", "services": { "selected": ["VulnSbom"] },
        "initial_data": initial.to_string(),
    });
    let body = json!({ "content": content, "filename": filename, "params": params });
    let (status, reply) = call(server, user, "post", "/api/v4/submit", body).await;
    assert_eq!(status, 200, "{reply}");
    let sid = reply["api_response"]["sid"].as_str().unwrap().to_string();
    for _ in 0..500 {
        let path = format!("/api/v4/submission/{sid}");
        let (_, reply) = call(server, user, "get", &path, Value::Null).await;
        let submission = &reply["api_response"];
        if submission["state"] == "completed" {
            return submission.clone();
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("the submission does not end");
}

/// A result from before an import must not be used again after it.
#[tokio::test]
async fn a_file_that_is_submitted_again_is_looked_up_again() {
    let server = Server::new();
    let user = server.person("bob", false);
    let submit = || async {
        let submission =
            scan_manifest(&server, &user, "package-lock.json", LOCK_FILE, json!({})).await;
        let results = submission["results"].as_array().unwrap().clone();
        let ours = |key: &Value| key.as_str().is_some_and(|key| key.contains("VulnSbom"));
        results
            .into_iter()
            .find(ours)
            .expect("a result of VulnSbom")
    };
    assert_ne!(submit().await, submit().await);
}

#[tokio::test]
async fn submitter_cannot_invent_a_sibling_lock() {
    let server = Server::new();
    let user = server.person("bob", false);
    let initial = json!({(gantry_services::sbom_vuln::NPM_LOCK_KEY): {"lodash":"4.17.21"}});
    let result = scan_manifest(
        &server,
        &user,
        "package.json",
        r#"{"dependencies":{"lodash":"^4.17.15"}}"#,
        initial,
    )
    .await;
    assert!(result["max_score"].as_i64().unwrap() >= 500, "{result}");
}
