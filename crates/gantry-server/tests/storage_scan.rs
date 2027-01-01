//! Files are scanned where they are stored, get their verdict as a tag, and are put away if they
//! should not be there.

#[path = "support/clamd.rs"]
mod clamd;
#[path = "support/cloud.rs"]
mod cloud;
#[path = "support/server.rs"]
mod server;

use std::time::Duration;

use axum::extract::Path;
use axum::http::HeaderMap;
use axum::routing::{get, put};
use axum::{Json, Router};
use clamd::antivirus;
use cloud::Cloud;
use gantry_core::{azure_put_to, ObjectStore};
use gantry_models::{ConnectorKind, MftEndpointConfig};
use gantry_server::storage_scan::start_due;
use serde_json::{json, Value};
use server::Server;
use sha2::{Digest, Sha256};

const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
const SECRET_PLAN: &[u8] = b"TLP:RED\n\nThe plan for the exercise, for named recipients only.\n";

/// Set before anything runs, and the same for all tests.
fn give_secrets() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        std::env::set_var("GANTRY_MFT_TEST_S3", "secret");
        std::env::set_var("GANTRY_MFT_TEST_AZURE", "c2VjcmV0");
    });
}

struct Place {
    server: Server,
    cloud: Cloud,
    admin: String,
    kind: &'static str,
}

impl Place {
    async fn new(kind: &'static str) -> Self {
        give_secrets();
        let server = Server::new();
        let admin = server.person("ada", true);
        Self {
            server,
            cloud: Cloud::start().await,
            admin,
            kind,
        }
    }

    fn settings(&self, more: Value) -> Value {
        let (id, secret) = match self.kind {
            "s3" => ("AKIA", "GANTRY_MFT_TEST_S3"),
            _ => ("acct", "GANTRY_MFT_TEST_AZURE"),
        };
        let mut settings = json!({
            "name": "Records", "kind": self.kind, "endpoint": self.cloud.url, "bucket": "files",
            "access_id": id, "secret_env": secret, "classification": "TLP:GREEN",
        });
        let more = more.as_object().unwrap().clone();
        settings.as_object_mut().unwrap().extend(more);
        settings
    }

    async fn call(&self, who: &str, method: &str, path: &str, body: &Value) -> (u16, Value) {
        let path = format!("/api/v4/storage{path}");
        let (status, reply) = self.server.call(who, method, &path, body).await;
        let reply: Value = serde_json::from_str(&reply).unwrap();
        let said = if status == 200 {
            "api_response"
        } else {
            "api_error_message"
        };
        (status, reply[said].clone())
    }

    async fn admin(&self, method: &str, path: &str, body: &Value) -> Value {
        let (status, reply) = self.call(&self.admin, method, path, body).await;
        assert_eq!(status, 200, "{method} {path}: {reply}");
        reply
    }

    async fn add(&self, more: Value) -> String {
        let scan = self.admin("post", "", &self.settings(more)).await;
        scan["id"].as_str().unwrap().to_string()
    }

    /// Scan the store, and wait until that is done.
    async fn run(&self, id: &str, how: &str) -> Value {
        self.admin("post", &format!("/{id}/run{how}"), &Value::Null)
            .await;
        self.finished(id).await
    }

    async fn finished(&self, id: &str) -> Value {
        for _ in 0..600 {
            let scan = self.admin("get", &format!("/{id}"), &Value::Null).await;
            if scan["is_running"] == false {
                return scan;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the scan does not end");
    }

    async fn object(&self, id: &str, name: &str) -> Value {
        let path = format!("/{id}/objects?q={name}");
        let found = self.admin("get", &path, &Value::Null).await;
        assert_eq!(found["total"], 1, "{name}: {found}");
        found["items"][0].clone()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn every_file_gets_its_verdict() {
    for kind in ["s3", "azure_blob"] {
        let place = Place::new(kind).await;
        let cloud = &place.cloud;
        for n in 0..7 {
            cloud.put(&format!("in/note {n} & more.txt"), b"Lunch is at noon.");
        }
        cloud.put("in/sub/worm.com", EICAR);
        cloud.put("in/plan.txt", SECRET_PLAN);
        cloud.put("elsewhere.com", EICAR);
        cloud.give_tag("in/note 1 & more.txt", "team", "R&D");
        let id = place.add(json!({ "path": "in/" })).await;
        let scan = place.run(&id, "").await;
        assert_eq!(scan["run"]["error"], Value::Null, "{kind}: {scan}");
        assert_eq!(
            (&scan["run"]["seen"], &scan["run"]["scanned"]),
            (&json!(9), &json!(9))
        );
        assert_eq!(scan["run"]["found"], 2, "{kind}: {scan}");
        assert_eq!(scan["counts"]["clean"], 7);
        assert_eq!(scan["counts"]["malicious"], 1);
        assert_eq!(scan["counts"]["spill"], 1);

        let tag = |name| cloud.tag(name, "gantry-verdict");
        assert_eq!(tag("in/note 1 & more.txt").as_deref(), Some("clean"));
        assert_eq!(
            cloud.tag("in/note 1 & more.txt", "team").as_deref(),
            Some("R&D")
        );
        assert_eq!(tag("in/sub/worm.com").as_deref(), Some("malicious"));
        assert_eq!(tag("in/plan.txt").as_deref(), Some("spill"));
        assert_eq!(tag("elsewhere.com"), None);

        // Only malware is kept, as a submission, because a copy of a spill is another spill.
        let worm = place.object(&id, "worm.com").await;
        let sid = worm["sid"].as_str().unwrap();
        let submission = place
            .server
            .engine
            .db()
            .get_submission(sid)
            .unwrap()
            .unwrap();
        assert_eq!(submission.classification, "TLP:GREEN");
        let plan = place.object(&id, "plan").await;
        assert_eq!(plan["sid"], Value::Null);
        assert_eq!(plan["marking"], "TLP:RED", "{plan}");
        assert_eq!(plan["classification"], "TLP:RED");
        assert_eq!(
            cloud.names().len(),
            10,
            "files stay unless the settings say otherwise"
        );
        cloud.take_reads();

        // What did not change is not read again, except if somebody asks for it.
        cloud.put("in/note 3 & more.txt", b"Lunch is at one.");
        cloud.delete("in/note 4 & more.txt");
        cloud.delete("in/plan.txt");
        let scan = place.run(&id, "").await;
        assert_eq!(cloud.take_reads(), ["in/note 3 & more.txt"]);
        assert_eq!(scan["run"]["unchanged"], 6);
        assert_eq!(scan["counts"]["clean"], 6);
        assert_eq!(scan["counts"]["put-away"], 1);
        assert_eq!(scan["files"], 8);
        assert_eq!(place.object(&id, "plan").await["action"], "gone");
        assert_eq!(tag("in/note 3 & more.txt").as_deref(), Some("clean"));
        place.run(&id, "?full=true").await;
        assert_eq!(cloud.take_reads().len(), 7);
        let again = place.object(&id, "worm.com").await;
        assert_eq!(again["sid"], sid, "the same file is not submitted twice");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn files_that_should_not_be_there_are_put_away() {
    for kind in ["s3", "azure_blob"] {
        let place = Place::new(kind).await;
        let cloud = &place.cloud;
        cloud.put("worm.com", EICAR);
        cloud.put("plan.txt", SECRET_PLAN);
        cloud.put("note.txt", b"Lunch is at noon.");
        cloud.put("both.txt", &[b"TLP:RED\n", EICAR].concat());
        let id = place.add(json!({ "quarantine_path": "held" })).await;
        let scan = place.run(&id, "").await;
        assert_eq!(cloud.names().len(), 4);
        assert_eq!(scan["counts"]["spill"], 2, "{scan}");

        // Other actions are for what was found before, too.
        let settings = json!({
            "quarantine_path": "held", "on_malware": "delete", "on_spill": "quarantine"
        });
        let settings = place.settings(settings);
        place.admin("put", &format!("/{id}"), &settings).await;
        cloud.take_reads();
        place.run(&id, "").await;
        assert_eq!(cloud.take_reads(), ["both.txt", "plan.txt", "worm.com"]);
        assert_eq!(place.object(&id, "worm.com").await["action"], "deleted");
        // Gantry keeps no copy of a spill, so malware in one is not deleted.
        assert_eq!(place.object(&id, "both").await["action"], "quarantined");
        let plan = place.object(&id, "plan").await;
        assert_eq!(plan["action"], "quarantined", "{plan}");
        let names = cloud.names();
        assert_eq!(names.len(), 3, "{names:?}");
        let held = |name: &str| {
            names
                .iter()
                .find(|n| n.starts_with("held/") && n.ends_with(name))
        };
        assert!(held("/both.txt").is_some());
        let plan = held("/plan.txt").unwrap();
        assert_eq!(cloud.get(plan).unwrap().bytes, SECRET_PLAN);
        assert_eq!(cloud.tag(plan, "gantry-verdict").as_deref(), Some("spill"));

        // What is in quarantine is not scanned, and what was found stays on record.
        let scan = place.run(&id, "?full=true").await;
        assert_eq!(cloud.take_reads(), ["note.txt"]);
        assert_eq!(scan["counts"]["malicious"], 0);
        assert_eq!(scan["counts"]["put-away"], 3);
        assert_eq!(place.object(&id, "plan").await["action"], "quarantined");

        // In another place, nothing is known, and the schedule goes on.
        let mut settings = place.settings(json!({ "interval_minutes": 60 }));
        settings["path"] = json!("elsewhere/");
        let scan = place.admin("put", &format!("/{id}"), &settings).await;
        assert_eq!((&scan["files"], &scan["run"]), (&json!(0), &Value::Null));
        start_due(&place.server.state);
        assert_eq!(place.finished(&id).await["run"]["seen"], 0);
    }
}

/// An engine that is told to fail closed gives every file 1,000 points while it is down, and also if it may not get
/// the file because of its marking.
#[tokio::test(flavor = "multi_thread")]
async fn files_stay_if_an_engine_cannot_look_at_them() {
    for (address, marking) in [
        ("127.0.0.1:1", "TLP:GREEN"),
        ("203.0.113.9:3310", "TLP:RED"),
    ] {
        let place = Place::new("s3").await;
        let cloud = &place.cloud;
        cloud.put("worm.com", EICAR);
        cloud.put("note.txt", b"Lunch is at noon.");
        let registry = place.server.engine.registry();
        let clam = gantry_services::ClamAvService::with_addr_fail_closed(address, true);
        registry.register_native(std::sync::Arc::new(clam));
        let settings = json!({ "on_malware": "delete", "classification": marking });
        let id = place.add(settings).await;
        place.run(&id, "").await;
        // The built-in rules found the other one.
        assert_eq!(cloud.names(), ["note.txt"], "{marking}");
        let note = place.object(&id, "note").await;
        let nothing = (&Value::Null, &Value::Null);
        assert_eq!((&note["verdict"], &note["action"]), nothing, "{note}");

        let clam = gantry_services::ClamAvService::new();
        registry.register_native(std::sync::Arc::new(clam));
        place.run(&id, "?full=true").await;
        let note = place.object(&id, "note").await;
        assert_eq!(note["verdict"], "info", "{note}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_is_checked_again_when_its_label_could_not_be_matched() {
    let label = "01234567-89ab-cdef-0123-456789abcdef";
    let note = format!("MSIP_Label_{label}_Enabled=true; MSIP_Label_{label}_Name=Board only");
    for kind in ["s3", "azure_blob"] {
        let place = Place::new(kind).await;
        let cloud = &place.cloud;
        cloud.put("note.txt", note.as_bytes());
        let id = place.add(json!({ "write_tags": true })).await;
        let tag = || cloud.tag("note.txt", "gantry-verdict");

        let scan = place.run(&id, "").await;
        let file = place.object(&id, "note").await;
        assert!(
            file["detail"]
                .as_str()
                .unwrap_or_default()
                .contains("no classification mapping"),
            "{file}"
        );
        assert_eq!(tag().as_deref(), Some("not-scanned"), "{kind}: {file}");
        assert_eq!(file["verdict"], Value::Null);
        assert_eq!(file["action"], Value::Null);
        assert_eq!(scan["counts"]["not-scanned"], 1);
        assert_eq!(scan["counts"]["clean"], 0);
        assert_eq!(scan["run"]["not_scanned"], 1);
        cloud.take_reads();

        // A transfer policy now tells Gantry what the same label means.
        let mut policy = gantry_models::DirectionalPolicy::preset_bidirectional_controlled();
        policy
            .mip_label_map
            .insert(label.into(), "TLP:GREEN".into());
        place
            .server
            .engine
            .db()
            .put_directional_policy(&policy)
            .unwrap();
        let scan = place.run(&id, "").await;
        assert_eq!(cloud.take_reads(), ["note.txt"]);
        assert_eq!(tag().as_deref(), Some("clean"), "{kind}: {scan}");
        assert_eq!(scan["counts"]["clean"], 1);
        assert_eq!(scan["run"]["scanned"], 1);
    }
}

/// The policy of a store lets people read what is called clean, so the same counts as for a file that leaves.
#[tokio::test(flavor = "multi_thread")]
async fn only_a_scan_that_ended_well_calls_a_file_clean() {
    const NOTE: &[u8] = b"Lunch is at noon.";
    for (ending, verdict) in [
        ("finds nothing", "clean"),
        ("finds malware", "malicious"),
        ("reports an error", "not-scanned"),
        ("hangs up", "not-scanned"),
        ("is missing", "not-scanned"),
        ("looks while somebody lists the file", "not-scanned"),
    ] {
        let place = Place::new("s3").await;
        let engine = place.server.engine.clone();
        engine.db().set_without_antivirus(None).unwrap();
        if ending != "is missing" {
            let db = engine.db().clone();
            let address = antivirus(move |_| match ending {
                "finds malware" => b"stream: Test.Malware FOUND\0",
                "reports an error" => b"stream: Can't allocate memory ERROR\0",
                "hangs up" => b"",
                "looks while somebody lists the file" => {
                    let sha256 = hex::encode(Sha256::digest(NOTE));
                    let now = chrono::Utc::now();
                    let entry = json!({
                        "id": sha256, "type": "file", "hashes": { "sha256": sha256 }, "enabled": true,
                        "classification": "TLP:CLEAR", "added": now, "updated": now,
                        "sources": [{ "name": "test", "type": "user", "reason": ["seen elsewhere"], "classification": "TLP:CLEAR" }],
                    });
                    db.put_badlist(&serde_json::from_value(entry).unwrap()).unwrap();
                    b"stream: OK\0"
                }
                _ => b"stream: OK\0",
            })
            .await;
            let service = gantry_services::ClamAvService::with_addr(&address);
            engine
                .registry()
                .register_native(std::sync::Arc::new(service));
        }
        place.cloud.put("in/note.txt", NOTE);
        let id = place
            .add(json!({ "path": "in/", "write_tags": true }))
            .await;
        place.run(&id, "").await;
        let tag = place.cloud.tag("in/note.txt", "gantry-verdict");
        assert_eq!(tag.as_deref(), Some(verdict), "{ending}");
        if ending == "is missing" {
            // It is not forgotten once there is one.
            let address = antivirus(|_| clamd::NOTHING).await;
            let service = gantry_services::ClamAvService::with_addr(&address);
            engine
                .registry()
                .register_native(std::sync::Arc::new(service));
            place.run(&id, "").await;
            let tag = place.cloud.tag("in/note.txt", "gantry-verdict");
            assert_eq!(tag.as_deref(), Some("clean"));
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn restored_antivirus_rechecks_a_retained_malware_finding() {
    let place = Place::new("s3").await;
    place.cloud.put("note.txt", b"Ordinary text.");
    let id = place.add(json!({"rescan_days": 0})).await;
    place.run(&id, "").await;
    let engine = &place.server.engine;
    let db = engine.db();
    let mut old = db
        .storage_objects_named(&id, &["note.txt"])
        .unwrap()
        .remove("note.txt")
        .unwrap();
    old.verdict = Some(gantry_models::Verdict::Malicious);
    old.sid = Some("previous".into());
    old.score = 600;
    db.put_storage_object(&id, 1, &old).unwrap();
    db.set_without_antivirus(None).unwrap();
    place.run(&id, "?full=true").await;
    assert_eq!(
        place.cloud.tag("note.txt", "gantry-verdict").as_deref(),
        Some("malicious")
    );
    place.cloud.take_reads();
    place.run(&id, "").await;
    assert!(place.cloud.take_reads().is_empty());

    let address = antivirus(|_| clamd::NOTHING).await;
    let service = gantry_services::ClamAvService::with_addr(&address);
    engine
        .registry()
        .register_native(std::sync::Arc::new(service));
    place.run(&id, "").await;
    assert_eq!(place.cloud.take_reads(), ["note.txt"]);
    assert_eq!(
        place.cloud.tag("note.txt", "gantry-verdict").as_deref(),
        Some("clean")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_found_after_an_outage_is_announced() {
    let place = Place::new("s3").await;
    let cloud = &place.cloud;
    let content = b"Only the other engine knows what this is.";
    cloud.put("note.txt", content);
    let registry = place.server.engine.registry();
    let clam = gantry_services::ClamAvService::with_addr_fail_closed("127.0.0.1:1", true);
    registry.register_native(std::sync::Arc::new(clam));
    let id = place.add(json!({})).await;
    place.run(&id, "").await;
    let db = place.server.engine.db();
    let announced = || {
        let log = db.list_audit_logs(10, 0, Some("storage.finding"));
        log.unwrap().1
    };
    assert_eq!(announced(), 0);

    let now = chrono::Utc::now();
    let entry = json!({
        "id": "bad", "type": "file", "classification": "TLP:CLEAR", "enabled": true,
        "hashes": { "sha256": place.object(&id, "note").await["sha256"] },
        "added": now, "updated": now,
    });
    db.put_badlist(&serde_json::from_value(entry).unwrap())
        .unwrap();
    let clam = gantry_services::ClamAvService::new();
    registry.register_native(std::sync::Arc::new(clam));
    for _ in 0..2 {
        place.run(&id, "?full=true").await;
        assert_eq!(announced(), 1, "once");
    }
}

/// Programs that read the tag must not let people have the file again.
#[tokio::test(flavor = "multi_thread")]
async fn what_was_found_is_not_forgotten_while_an_engine_cannot_look() {
    let place = Place::new("s3").await;
    let cloud = &place.cloud;
    // The built-in rules find nothing in the first, and not much in the second.
    cloud.put("note.txt", b"Only the other engine knows what this is.");
    cloud.put(
        "odd.txt",
        b"powershell.exe -NoProfile -WindowStyle Hidden -Command Get-Date\n",
    );
    let settings = json!({ "write_tags": true, "classification": "TLP:RED" });
    let id = place.add(settings.clone()).await;
    place.run(&id, "").await;
    let odd = place.object(&id, "odd").await;
    assert_eq!(odd["verdict"], "suspicious", "{odd}");
    let db = place.server.engine.db();
    let names = ["note.txt", "odd.txt"];
    for (_, mut known) in db.storage_objects_named(&id, &names).unwrap() {
        known.verdict = Some(gantry_models::Verdict::HighlyMalicious);
        (known.score, known.sid) = (1000, Some("s1".to_string()));
        db.put_storage_object(&id, 1, &known).unwrap();
    }

    // It is down, or it may not get the files.
    let registry = place.server.engine.registry();
    for address in ["127.0.0.1:1", "203.0.113.9:3310"] {
        let clam = gantry_services::ClamAvService::with_addr_fail_closed(address, true);
        registry.register_native(std::sync::Arc::new(clam));
        place.run(&id, "?full=true").await;
        for name in names {
            let object = place.object(&id, name).await;
            let is = (&object["score"], &object["sid"]);
            assert_eq!(is, (&json!(1000), &json!("s1")), "{address}: {object}");
            let tag = cloud.tag(name, "gantry-verdict");
            assert_eq!(tag.as_deref(), Some("malicious"));
        }
    }

    // Somebody has looked at one of them, and says that it is harmless.
    let now = chrono::Utc::now();
    let entry = json!({
        "id": "ok", "type": "file", "added": now, "updated": now,
        "hashes": { "sha256": place.object(&id, "note").await["sha256"] },
    });
    db.put_safelist(&serde_json::from_value(entry).unwrap())
        .unwrap();
    let mut settings = place.settings(settings);
    settings["on_malware"] = json!("delete");
    place.admin("put", &format!("/{id}"), &settings).await;
    place.run(&id, "?full=true").await;
    assert_eq!(cloud.names(), ["note.txt"]);
    assert_ne!(
        place.object(&id, "note").await["verdict"],
        "highly_malicious"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_that_is_replaced_in_between_gets_no_verdict() {
    let place = Place::new("s3").await;
    let cloud = &place.cloud;
    cloud.put("a.txt", b"Lunch is at noon.");
    cloud.put("b.txt", EICAR);
    cloud.replace_after_read("a.txt", EICAR);
    cloud.replace_after_read("b.txt", b"Lunch is at one.");
    let id = place.add(json!({ "on_malware": "delete" })).await;
    place.run(&id, "").await;
    assert_eq!(cloud.tag("a.txt", "gantry-verdict"), None);
    assert_eq!(cloud.get("b.txt").unwrap().bytes, b"Lunch is at one.");
    assert_eq!(cloud.tag("b.txt", "gantry-verdict"), None);
    place.run(&id, "").await;
    assert_eq!(cloud.names(), ["b.txt"]);
    assert_eq!(
        cloud.tag("b.txt", "gantry-verdict").as_deref(),
        Some("clean")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rights_protected_file_stays_held_without_repeated_downloads() {
    let place = Place::new("s3").await;
    place.cloud.put("rights.pfile", b"A protected document.");
    let id = place.add(json!({})).await;
    place.run(&id, "").await;
    let file = place.object(&id, "rights").await;
    assert_eq!(file["verdict"], Value::Null, "{file}");
    assert!(
        file["detail"]
            .as_str()
            .unwrap()
            .contains("rights-protected"),
        "{file}"
    );
    place.cloud.take_reads();
    place.run(&id, "").await;
    assert!(place.cloud.take_reads().is_empty());
    place.run(&id, "?full=true").await;
    assert_eq!(place.cloud.take_reads(), ["rights.pfile"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_busy_or_stopped_marking_worker_neither_clears_a_spill_nor_vouches_for_a_file() {
    use gantry_core::checks::{self, NotAnswered, Question};
    // Only intercept the two named marking requests. All other checks still run.
    checks::set_worker(std::sync::Arc::new(|question, bytes| {
        Box::pin(async move {
            if let Question::Content(about) = &question {
                match about.name.as_str() {
                    "busy-check.txt" => return Err(NotAnswered::Busy),
                    "stopped-check.txt" => {
                        return Err(NotAnswered::Stopped("not available".into()))
                    }
                    _ => {}
                }
            }
            tokio::task::spawn_blocking(move || question.answer(&bytes))
                .await
                .unwrap()
                .map_err(NotAnswered::Stopped)
        })
    }));
    for kind in ["s3", "azure_blob"] {
        let place = Place::new(kind).await;
        let names = ["busy-check.txt", "stopped-check.txt"];
        for name in names {
            place.cloud.put(name, b"Note");
        }
        let id = place.add(json!({})).await;
        let scan = place.run(&id, "").await;
        assert_eq!(scan["counts"]["not-scanned"], 2, "{scan}");
        let db = place.server.engine.db();
        for (_, mut old) in db.storage_objects_named(&id, &names).unwrap() {
            assert_eq!(
                place.cloud.tag(&old.key, "gantry-verdict").as_deref(),
                Some("not-scanned")
            );
            assert!(old.version.is_empty());
            old.is_spill = true;
            old.classification = "TLP:RED".into();
            old.marking = Some(old.classification.clone());
            db.put_storage_object(&id, 1, &old).unwrap();
        }
        place.cloud.take_reads();
        let scan = place.run(&id, "").await;
        assert_eq!(place.cloud.take_reads(), names);
        assert_eq!(scan["counts"]["spill"], 2, "{scan}");
        for name in names {
            let entry = place.object(&id, name).await;
            assert_eq!(entry["classification"], "TLP:RED", "{entry}");
            assert_eq!(entry["marking"], "TLP:RED");
            assert_eq!(
                place.cloud.tag(name, "gantry-verdict").as_deref(),
                Some("spill")
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_replacement_keeps_its_tags_even_if_s3_refuses_the_first_removal() {
    for kind in ["s3", "azure_blob"] {
        let place = Place::new(kind).await;
        place.cloud.put("note.txt", b"First version");
        place.cloud.replace_on_tag(b"Second version");
        let id = place.add(json!({})).await;
        place.run(&id, "").await;
        let now = place.cloud.get("note.txt").unwrap();
        assert_eq!(now.bytes, b"Second version");
        if kind == "azure_blob" {
            assert_eq!(now.tags, [("owner".into(), "second".into())].into());
        } else {
            assert!(now.tags.is_empty(), "{kind}: {:?}", now.tags);
        }
        place.run(&id, "").await;
        assert_eq!(
            place.cloud.tag("note.txt", "gantry-verdict").as_deref(),
            Some("clean")
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cleanup_keeps_the_tags_of_a_second_replacement() {
    let place = Place::new("s3").await;
    place.cloud.put("note.txt", b"First version");
    place.cloud.give_tag("note.txt", "owner", "first");
    place.cloud.replace_on_tag(b"Second version");
    place.cloud.replace_during_cleanup();
    let id = place.add(json!({})).await;
    place.run(&id, "").await;
    let now = place.cloud.get("note.txt").unwrap();
    assert_eq!(now.bytes, b"Third version");
    assert_eq!(now.tags, [("owner".into(), "third".into())].into());
}

#[tokio::test(flavor = "multi_thread")]
async fn cleanup_after_an_unconfirmed_write_keeps_a_tag_only_update() {
    let place = Place::new("s3").await;
    place.cloud.put("note.txt", b"Same content");
    place.cloud.give_tag("note.txt", "owner", "first");
    place.cloud.retag_after_failure();
    let id = place.add(json!({})).await;
    place.run(&id, "").await;
    let now = place.cloud.get("note.txt").unwrap();
    assert_eq!(now.tags, [("owner".into(), "updated".into())].into());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tag_retry_uses_the_version_returned_by_head() {
    for kind in ["s3", "azure_blob"] {
        let place = Place::new(kind).await;
        place.cloud.put("note.txt", b"Ordinary text.");
        place.cloud.require_version();
        place.cloud.refuse_tags(true);
        let id = place.add(json!({})).await;
        place.run(&id, "").await;
        place.cloud.take_reads();
        place.cloud.refuse_tags(false);
        place.run(&id, "").await;
        assert!(place.cloud.take_reads().is_empty());
        assert_eq!(
            place.cloud.tag("note.txt", "gantry-verdict").as_deref(),
            Some("clean"),
            "{kind}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn only_a_store_with_the_caveat_accepts_the_file() {
    let mut place = Place::new("s3").await;
    let markings =
        gantry_markings::ClassificationEngine::new(gantry_markings::au_pspf_ism_config()).unwrap();
    place.server = Server::with_markings(markings, false);
    place.admin = place.server.person("ada", true);
    let db = place.server.engine.db();
    let mut admin = db.get_user("ada").unwrap().unwrap();
    admin.classification = "PROTECTED//AUSTEO".into();
    db.put_user(&admin).unwrap();
    place.cloud.put("note.txt", b"PROTECTED//AUSTEO");
    for (classification, word) in [("PROTECTED//AUSTEO", "clean"), ("PROTECTED", "not-scanned")] {
        let id = place
            .add(json!({"name": word, "classification": classification}))
            .await;
        let scan = place.run(&id, "").await;
        let tag = place.cloud.tag("note.txt", "gantry-verdict");
        assert_eq!(tag.as_deref(), Some(word), "{scan}");
        place.cloud.take_reads();
        place.run(&id, "").await;
        assert!(place.cloud.take_reads().is_empty(), "{classification}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn old_results_with_unresolved_details_are_rechecked_even_when_rescans_are_off() {
    let place = Place::new("s3").await;
    for name in ["held", "tag", "plain"] {
        place.cloud.put(name, b"Note");
    }
    let id = place.add(json!({"rescan_days": 0})).await;
    place.run(&id, "").await;
    let db = place.server.engine.db();
    for (_, mut old) in db.storage_objects_named(&id, &["held", "tag"]).unwrap() {
        old.detail = Some(
            if old.key == "tag" {
                "No tag: AccessDenied"
            } else {
                "Unknown label; No tag: AccessDenied"
            }
            .into(),
        );
        db.put_storage_object(&id, 1, &old).unwrap();
    }
    place.cloud.take_reads();
    place.run(&id, "").await;
    assert_eq!(place.cloud.take_reads(), ["held"]);
    place.run(&id, "").await;
    assert!(place.cloud.take_reads().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_complete_malware_check_can_clear_an_earlier_finding_despite_a_label_hold() {
    let place = Place::new("azure_blob").await;
    place.cloud.put(
        "note.txt",
        b"MSIP_Label_01234567-89ab-cdef-0123-456789abcdef_Enabled=true",
    );
    let id = place.add(json!({"on_malware": "delete"})).await;
    place.run(&id, "").await;
    let db = place.server.engine.db();
    let mut old = db
        .storage_objects_named(&id, &["note.txt"])
        .unwrap()
        .remove("note.txt")
        .unwrap();
    assert_eq!(old.verdict, None);
    old.verdict = Some(gantry_models::Verdict::Malicious);
    old.sid = Some("previous".into());
    old.score = 600;
    db.put_storage_object(&id, 1, &old).unwrap();
    place.run(&id, "").await;
    assert_eq!(place.cloud.names(), ["note.txt"]);
    assert_eq!(
        place.cloud.tag("note.txt", "gantry-verdict").as_deref(),
        Some("not-scanned")
    );
    assert_eq!(place.object(&id, "note").await["sid"], Value::Null);
}

#[tokio::test(flavor = "multi_thread")]
async fn findings_survive_an_unavailable_download_only_for_the_same_version() {
    for kind in ["s3", "azure_blob"] {
        let place = Place::new(kind).await;
        let cloud = &place.cloud;
        cloud.put("plan.txt", SECRET_PLAN);
        cloud.put("sample.com", EICAR);
        let id = place.add(json!({})).await;
        place.run(&id, "").await;
        cloud.refuse_reads(true);
        for how in ["?full=true", ""] {
            let scan = place.run(&id, how).await;
            assert_eq!(scan["run"]["scanned"], 0);
            assert_eq!(scan["run"]["not_scanned"], 2);
            let plan = place.object(&id, "plan").await;
            assert_eq!(plan["is_spill"], true, "{plan}");
            assert_eq!(plan["classification"], "TLP:RED");
            assert_eq!(plan["marking"], "TLP:RED");
            assert!(plan["detail"].as_str().unwrap().contains("AccessDenied"));
            assert!(place.object(&id, "sample").await["sid"].is_string());
        }
        cloud.put("plan.txt", b"Other contents");
        place.run(&id, "").await;
        assert_eq!(place.object(&id, "plan").await["is_spill"], false);
        cloud.refuse_reads(false);
        cloud.take_reads();
        place.run(&id, "").await;
        assert_eq!(cloud.take_reads(), ["plan.txt", "sample.com"]);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn tags_that_were_refused_are_written_later_without_another_scan() {
    let place = Place::new("azure_blob").await;
    let cloud = &place.cloud;
    cloud.put("a.txt", b"Lunch is at noon.");
    cloud.refuse_tags(true);
    let id = place.add(json!({})).await;
    let scan = place.run(&id, "").await;
    assert_eq!(scan["run"]["error"], Value::Null);
    let object = place.object(&id, "a.txt").await;
    assert_eq!(object["verdict"], "info");
    let detail = object["detail"].as_str().unwrap();
    assert!(detail.contains("AccessDenied"), "{detail}");
    cloud.refuse_tags(false);
    cloud.take_reads();
    place.run(&id, "").await;
    assert_eq!(cloud.take_reads(), Vec::<String>::new());
    assert_eq!(
        cloud.tag("a.txt", "gantry-verdict").as_deref(),
        Some("clean")
    );

    // Ten is the most, and none of the others is given up for ours.
    cloud.put("b.txt", b"Lunch is at one.");
    for n in 0..9 {
        cloud.give_tag("b.txt", &format!("t{n}"), "x");
    }
    place.run(&id, "").await;
    assert_eq!(cloud.get("b.txt").unwrap().tags.len(), 9);
    let detail = place.object(&id, "b.txt").await["detail"].clone();
    assert!(detail.as_str().unwrap().contains("9 tags"), "{detail}");
}

#[tokio::test(flavor = "multi_thread")]
async fn only_those_with_clearance_see_what_was_spilled() {
    let place = Place::new("s3").await;
    place.cloud.put("plan.txt", SECRET_PLAN);
    place.cloud.put("note.txt", b"Lunch is at noon.");
    let id = place.add(json!({ "classification": "TLP:CLEAR" })).await;
    let green = place.add(json!({})).await;
    place.run(&id, "").await;
    let person = place.server.person("bo", false);
    let (_, list) = place.call(&person, "get", "", &Value::Null).await;
    assert_eq!(list["total"], 1, "{list}");
    assert_eq!(list["items"][0]["withheld"], 1);
    assert_eq!(list["items"][0]["counts"]["spill"], 0);
    assert!(list["items"][0].get("access_id").is_none());
    let path = format!("/{id}/objects");
    let (_, files) = place.call(&person, "get", &path, &Value::Null).await;
    assert!(!files.to_string().contains("plan"), "{files}");
    assert_eq!(
        (&files["total"], &files["withheld"]),
        (&json!(1), &json!(1))
    );
    let (status, said) = place
        .call(&person, "get", &format!("/{green}"), &Value::Null)
        .await;
    let (missing, other) = place.call(&person, "get", "/st-none", &Value::Null).await;
    assert_eq!((status, missing), (404, 404));
    assert_eq!(
        said.to_string().replace(&green, "st-none"),
        other.to_string()
    );
    for (method, path) in [
        ("post", format!("/{id}/run")),
        ("post", format!("/{id}/stop")),
        ("delete", format!("/{id}")),
    ] {
        let (status, _) = place.call(&person, method, &path, &Value::Null).await;
        assert_eq!(status, 403, "{method} {path}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn stores_are_scanned_by_themselves_and_after_a_restart() {
    let place = Place::new("s3").await;
    place.cloud.put("a.txt", b"Lunch is at noon.");
    let quiet = place.add(json!({})).await;
    let hourly = place.add(json!({ "interval_minutes": 60 })).await;
    let state = &place.server.state;
    start_due(state);
    let scan = place.finished(&hourly).await;
    assert_eq!(scan["run"]["scanned"], 1, "{scan}");
    let run = |id: &str| {
        let scan = place.server.engine.db().get_storage_scan(id).unwrap();
        scan.unwrap().run
    };
    assert_eq!(run(&quiet), None);
    start_due(state);
    place.finished(&hourly).await;
    assert_eq!(run(&hourly).unwrap().number, 1, "it is not due yet");

    // Gantry was stopped after the first page.
    let db = place.server.engine.db();
    let mut scan = db.get_storage_scan(&quiet).unwrap().unwrap();
    scan.run = Some(gantry_models::StorageRun {
        number: 4,
        started_at: chrono::Utc::now(),
        resume: Some("a.txt".to_string()),
        seen: 1,
        ..Default::default()
    });
    db.put_storage_scan(&scan).unwrap();
    place.cloud.put("b.txt", b"Lunch is at one.");
    place.cloud.take_reads();
    start_due(state);
    place.finished(&quiet).await;
    assert_eq!(place.cloud.take_reads(), ["b.txt"]);
    let run = run(&quiet).unwrap();
    assert_eq!((run.number, run.seen), (4, 2));
    assert!(run.finished_at.is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn mistakes_in_the_settings_are_explained() {
    let place = Place::new("s3").await;
    for (more, why) in [
        (json!({ "kind": "sftp" }), "kind must be"),
        (json!({ "bucket": "a/b" }), "bucket must be"),
        (
            json!({ "endpoint": "http://169.254.169.254" }),
            "not a file server",
        ),
        (json!({ "secret_env": "HOME" }), "GANTRY_MFT_"),
        (json!({ "on_spill": "delete" }), "on_spill must be"),
        (json!({ "quarantine_path": "" }), "quarantine_path must be"),
        (
            json!({ "path": "gantry-quarantine/x" }),
            "Nothing would be scanned",
        ),
        (json!({ "colour": "blue" }), "colour"),
    ] {
        let settings = place.settings(more);
        let (status, said) = place.call(&place.admin, "post", "", &settings).await;
        assert_eq!(status, 400, "{said}");
        assert!(said.as_str().unwrap().contains(why), "{said}");
    }
    for (more, why) in [
        (json!({}), ""),
        (json!({ "access_id": "WRONG" }), "AccessDenied"),
        (json!({ "bucket": "other" }), "NoSuchBucket"),
        (
            json!({ "endpoint": "http://127.0.0.1:1" }),
            "could not be reached",
        ),
        (
            json!({ "secret_env": "GANTRY_MFT_NOT_SET" }),
            "GANTRY_MFT_NOT_SET",
        ),
    ] {
        let settings = place.settings(more);
        let said = place.admin("post", "/test", &settings).await;
        assert_eq!(said["ok"], why.is_empty(), "{said}");
        assert!(
            said["error"].as_str().unwrap_or_default().contains(why),
            "{said}"
        );
    }
    let id = place.add(json!({ "bucket": "other" })).await;
    let scan = place.run(&id, "").await;
    let error = scan["run"]["error"].as_str().unwrap();
    assert!(error.contains("NoSuchBucket"), "{error}");
}

/// What AWS and Azure tell a server about itself.
async fn metadata_service() -> String {
    let about = |headers: HeaderMap, Path(what): Path<String>| async move {
        assert_eq!(headers["x-aws-ec2-metadata-token"], "session-of-the-server");
        match what.as_str() {
            "" => "gantry-role".to_string(),
            "gantry-role" => json!({
                "AccessKeyId": "ASIA", "SecretAccessKey": "s", "Token": "session",
                "Expiration": "2030-01-01T00:00:00Z",
            })
            .to_string(),
            other => panic!("{other}"),
        }
    };
    let first = |headers: HeaderMap| async move {
        assert_eq!(headers["x-aws-ec2-metadata-token"], "session-of-the-server");
        "gantry-role"
    };
    let identity = |headers: HeaderMap| async move {
        assert_eq!(headers["metadata"], "true");
        Json(json!({ "access_token": "identity" }))
    };
    let app = Router::new()
        .route(
            "/latest/api/token",
            put(|| async { "session-of-the-server" }),
        )
        .route("/latest/meta-data/iam/security-credentials/", get(first))
        .route(
            "/latest/meta-data/iam/security-credentials/{*what}",
            get(about),
        )
        .route("/identity", get(identity));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_with_a_role_needs_no_secret() {
    let cloud = Cloud::start().await;
    let about = metadata_service().await;
    std::env::set_var("AWS_EC2_METADATA_SERVICE_ENDPOINT", &about);
    cloud.put("a.txt", b"Lunch is at noon.");
    let http = reqwest::Client::new();
    let mut settings = MftEndpointConfig {
        endpoint: cloud.url.clone(),
        bucket_or_drive: Some("files".to_string()),
        token_endpoint: Some(format!("{about}/identity")),
        ..Default::default()
    };
    for kind in [ConnectorKind::S3, ConnectorKind::AzureBlob] {
        let store = ObjectStore::connect(&http, kind, &settings).await.unwrap();
        let (files, _) = store.list(None, 10).await.unwrap();
        assert_eq!(files[0].remote_key, "a.txt");
        let file = store.get("a.txt", 100).await.unwrap();
        assert_eq!(file.bytes, b"Lunch is at noon.");
        assert!(store.get("a.txt", 5).await.is_err());
        if kind == ConnectorKind::AzureBlob {
            let there = format!("{}/files/out", cloud.url);
            azure_put_to(&store, &there, "b.txt", b"b".to_vec())
                .await
                .unwrap();
            azure_put_to(&store, "out", "c.txt", b"c".to_vec())
                .await
                .unwrap();
        }
    }
    assert_eq!(cloud.names(), ["a.txt", "out/b.txt", "out/c.txt"]);
    // The keys of a role are only for the cloud that it is in.
    for (kind, why) in [
        (ConnectorKind::S3, "not Amazon S3"),
        (ConnectorKind::AzureBlob, "not Azure"),
    ] {
        settings.endpoint = "https://files.example.org".to_string();
        let refused = ObjectStore::connect(&http, kind, &settings)
            .await
            .err()
            .unwrap();
        assert!(refused.to_string().contains(why), "{refused}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn connectors_pull_from_the_same_stores() {
    for kind in ["s3", "azure_blob"] {
        let place = Place::new(kind).await;
        place.cloud.put("in/a.txt", b"Lunch is at noon.");
        place.cloud.put("out.txt", b"Not for the connector.");
        let settings = place.settings(json!({}));
        let connector = json!({
            "id": "pull", "name": "Pull", "kind": kind, "watch_subdir": "c/in",
            "output_subdir": "c/out", "quarantine_subdir": "c/held",
            "directional_policy_name": "one-way-low-to-high",
            "classification": "TLP:CLEAR", "target_classification": "TLP:GREEN",
            "mft_config": {
                "endpoint": place.cloud.url, "bucket_or_drive": "files",
                "remote_inbound_path": "in/", "remote_outbound_path": "clean",
                "username_or_client_id": settings["access_id"], "secret_env": settings["secret_env"],
            },
        });
        let path = "/api/v4/transfer/connectors/pull";
        let (status, reply) = place
            .server
            .call(&place.admin, "put", path, &connector)
            .await;
        assert_eq!(status, 200, "{reply}");
        let path = "/api/v4/transfer/connectors/pull/run";
        let (status, reply) = place
            .server
            .call(&place.admin, "post", path, &json!({}))
            .await;
        assert_eq!(status, 200, "{reply}");
        let names = place.cloud.names();
        assert_eq!(names.len(), 2, "{names:?} {reply}");
        assert!(
            names[0].starts_with("clean/") && names[0].ends_with("_a.txt"),
            "{names:?}"
        );
        assert_eq!(names[1], "out.txt");
    }
}
