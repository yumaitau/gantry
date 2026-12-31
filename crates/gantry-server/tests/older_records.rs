//! What an older version held or released goes by the rules of this one, and a false alarm can be cleared.

#[path = "support/clamd.rs"]
mod clamd;
#[path = "support/server.rs"]
mod server;

use std::sync::Arc;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use gantry_models::{QuarantineReason, QuarantineStatus, TransferQuarantineItem};
use serde_json::{json, Value};
use server::Server;
use sha2::{Digest, Sha256};

const PAGE: &[u8] = b"<html><body><p>Quarterly figures</p><script>track()</script></body></html>";

struct Place {
    server: Server,
    boss: String,
    approver: String,
}

impl Place {
    /// With a policy that asks for one approval for everything, and allows an urgent override.
    async fn new() -> Self {
        let server = Server::new();
        let boss = server.person("max", true);
        let approver = server.person("rae", false);
        let db = server.engine.db();
        let mut rae = db.get_user("rae").unwrap().unwrap();
        rae.roles.push("approver".to_string());
        rae.classification = "TLP:RED".to_string();
        db.put_user(&rae).unwrap();
        for (name, asks) in [("asks", true), ("goes", false)] {
            let policy = json!({
                "name": name, "allow_high_to_low": true, "allow_low_to_high": true,
                "require_human_approval_low_to_high": asks, "required_approvals": 1,
                "allow_urgent_override": true,
            });
            let path = format!("/api/v4/transfer/policy/{name}");
            let (status, reply) = server.call(&boss, "put", &path, &policy).await;
            assert_eq!(status, 200, "{reply}");
        }
        Self {
            server,
            boss,
            approver,
        }
    }

    async fn send(&self, name: &str, file: &[u8], policy: &str) -> TransferQuarantineItem {
        let sender = self.server.person("sam", false);
        let body = json!({
            "name": name, "content_base64": STANDARD.encode(file), "policy": policy,
            "classification": "TLP:CLEAR", "target_classification": "TLP:GREEN",
        });
        let path = "/api/v4/transfer/submit";
        let (status, reply) = self.server.call(&sender, "post", path, &body).await;
        assert_eq!(status, 200, "{reply}");
        let reply: Value = serde_json::from_str(&reply).unwrap();
        let id = reply["api_response"]["transfer"]["id"].as_str().unwrap();
        self.get(id)
    }

    fn get(&self, id: &str) -> TransferQuarantineItem {
        let db = self.server.engine.db();
        db.get_quarantine_item(id).unwrap().unwrap()
    }

    async fn approve(&self, who: &str, id: &str, urgent: bool) -> (u16, String) {
        let path = format!("/api/v4/transfer/quarantine/{id}/review");
        let body =
            json!({ "action": "approve", "justification": "Checked.", "urgent_override": urgent });
        self.server.call(who, "post", &path, &body).await
    }

    async fn who_can(&self, id: &str) -> String {
        let path = format!("/api/v4/transfer/quarantine/{id}");
        let (_, reply) = self
            .server
            .call(&self.boss, "get", &path, &Value::Null)
            .await;
        let reply: Value = serde_json::from_str(&reply).unwrap();
        reply["api_response"]["who_can_release"]
            .as_str()
            .unwrap()
            .to_string()
    }

    async fn use_antivirus(&self, answer: fn(&[u8]) -> &'static [u8]) {
        let address = clamd::antivirus(answer).await;
        let service = gantry_services::ClamAvService::with_addr(&address);
        self.server
            .engine
            .registry()
            .register_native(Arc::new(service));
        self.server.engine.db().set_without_antivirus(None).unwrap();
    }
}

#[tokio::test]
async fn a_file_that_waits_and_that_no_antivirus_has_scanned_needs_an_administrator() {
    let place = Place::new().await;
    let held = place.send("plan.txt", b"The plan", "asks").await;
    assert_eq!(held.status, QuarantineStatus::PendingReview);
    assert_eq!(place.who_can(&held.id).await, "approver");
    let db = place.server.engine.db();
    db.set_without_antivirus(None).unwrap();
    assert_eq!(place.who_can(&held.id).await, "administrator");
    let (status, reply) = place.approve(&place.approver, &held.id, false).await;
    assert_eq!(status, 403, "{reply}");
    assert!(reply.contains("No antivirus has scanned"), "{reply}");
    let (status, reply) = place.approve(&place.boss, &held.id, true).await;
    assert_eq!(status, 200, "{reply}");

    // One that an antivirus has scanned is not affected.
    place.use_antivirus(|_| clamd::NOTHING).await;
    let held = place.send("notes.txt", b"The notes", "asks").await;
    let (status, reply) = place.approve(&place.approver, &held.id, false).await;
    assert_eq!(status, 200, "{reply}");
}

/// A record of an older version may lack something that this one asks for.
#[tokio::test]
async fn nobody_releases_a_file_whose_older_record_does_not_say_enough() {
    let place = Place::new().await;
    let db = place.server.engine.db();
    for (engine, is_old, has_reason, released) in [
        ("IcapMultiAv", true, true, false),
        ("MetaDefenderCore", true, true, false),
        ("MetaDefenderCore", true, false, false),
        ("ClamAV", true, true, true),
        ("IcapMultiAv", false, true, true),
    ] {
        let name = format!("{engine}-{is_old}-{has_reason}.txt");
        let mut held = place.send(&name, name.as_bytes(), "asks").await;
        if has_reason {
            held.reasons.push(QuarantineReason::ThreatScoreExceeded);
        }
        let scan = &mut held.gatekeeper_summary["malware_evidence"];
        scan["engines"] = json!([{ "name": engine, "version": "1", "status": "completed" }]);
        if !has_reason {
            scan["score"] = json!(1000);
        }
        if is_old {
            scan.as_object_mut()
                .unwrap()
                .remove("asked_each_antivirus")
                .unwrap();
        }
        db.put_quarantine_item(&held).unwrap();
        let (status, reply) = place.approve(&place.boss, &held.id, true).await;
        assert_eq!(status == 200, released, "{name}: {reply}");
        assert!(
            released || reply.contains("An older version scanned"),
            "{reply}"
        );
        if !released {
            assert_eq!(place.who_can(&held.id).await, "nobody");
            // It does not matter that it is released.
            held.status = QuarantineStatus::ApprovedReleased;
            db.put_quarantine_item(&held).unwrap();
            let review = json!({ "action": "approve", "urgent_override": true });
            db.append_audit_log(
                "max",
                "transfer.review",
                &held.id,
                "approved_released",
                review,
            )
            .unwrap();
            let decision = json!({
                "reviewer": "max", "action": "approve", "justification": "Known", "urgent_override": true,
                "decided_at": chrono::Utc::now(),
            });
            held.approvals
                .push(serde_json::from_value(decision).unwrap());
            db.put_quarantine_item(&held).unwrap();
            let path = format!("/api/v4/transfer/quarantine/{}/download", held.id);
            let (status, reply) = place
                .server
                .call(&place.boss, "get", &path, &Value::Null)
                .await;
            assert_eq!(status, 403, "{reply}");
            assert!(reply.contains("An older version scanned"), "{reply}");
        }
    }
}

#[tokio::test]
async fn the_record_and_the_copy_must_agree_at_review_and_download() {
    for (name, raw, released) in [
        ("first.txt", false, false),
        ("second.txt", true, false),
        ("third.txt", false, true),
    ] {
        let place = Place::new().await;
        let mut file = place
            .send(
                name,
                name.as_bytes(),
                if released { "goes" } else { "asks" },
            )
            .await;
        // Give the imported record its own matching arrival entry.
        file.id = format!("tx-imported-{name}");
        file.clean_sha256 = None;
        file.gatekeeper_summary["malware_evidence"]
            .as_object_mut()
            .unwrap()
            .remove("asked_each_antivirus");
        file.gatekeeper_summary["redacted"] = json!(true);
        if raw {
            file.clean_sha256 = Some(hex::encode(Sha256::digest(b"Plaintext")));
            file.gatekeeper_summary["clean_sha256_is_raw_plaintext"] = json!(true);
        }
        place.server.put_transfer(&file);
        if released {
            assert_eq!(file.status, QuarantineStatus::ApprovedReleased);
            let path = format!("/api/v4/transfer/quarantine/{}/download", file.id);
            let (status, reply) = place
                .server
                .call(&place.boss, "get", &path, &Value::Null)
                .await;
            assert_eq!(status, 403, "{reply}");
            assert!(reply.contains("An older version scanned"), "{reply}");
        } else {
            for (who, urgent) in [(&place.boss, true), (&place.approver, false)] {
                let (status, reply) = place.approve(who, &file.id, urgent).await;
                assert_eq!(status, 403, "{reply}");
                assert!(reply.contains("An older version scanned"), "{reply}");
            }
            assert_eq!(place.who_can(&file.id).await, "nobody");
            assert_eq!(place.get(&file.id).status, QuarantineStatus::PendingReview);
        }
    }
}

#[tokio::test]
async fn the_copy_counts_when_the_record_confirms_how_it_was_made() {
    for (older, score_hold, allowed) in [
        (true, true, false),
        (true, false, true),
        (false, true, true),
    ] {
        let place = Place::new().await;
        let mut file = place.send("page.html", PAGE, "asks").await;
        assert_ne!(file.clean_sha256.as_deref().unwrap(), file.sha256);
        file.gatekeeper_summary["redacted"] = json!(true);
        if older {
            file.gatekeeper_summary["malware_evidence"]
                .as_object_mut()
                .unwrap()
                .remove("asked_each_antivirus");
        }
        if score_hold {
            file.reasons.push(QuarantineReason::ThreatScoreExceeded);
        }
        place.server.engine.db().put_quarantine_item(&file).unwrap();
        let (status, reply) = place.approve(&place.boss, &file.id, true).await;
        assert_eq!(status, if allowed { 200 } else { 403 }, "{reply}");
        if !allowed {
            assert!(reply.contains("An older version scanned"), "{reply}");
        }
    }
}

#[tokio::test]
async fn the_record_of_each_check_counts_alongside_the_reasons() {
    for outcome in ["complete", "unfinished", "error", "busy", "incomplete"] {
        let place = Place::new().await;
        let mut file = place.send("plan.txt", b"Schedules", "asks").await;
        file.reasons = vec![QuarantineReason::ManualHold];
        match outcome {
            "complete" => (),
            "unfinished" => file.gatekeeper_summary["malware_evidence"]["complete"] = json!(false),
            status => {
                file.gatekeeper_summary["stages"] =
                    json!([{"stage":"proactive_dlp","status":status}]);
            }
        }
        place.server.engine.db().put_quarantine_item(&file).unwrap();
        let role = if outcome == "complete" {
            "approver"
        } else {
            "administrator"
        };
        assert_eq!(place.who_can(&file.id).await, role, "{outcome}");
        let (status, reply) = place.approve(&place.approver, &file.id, false).await;
        if outcome == "complete" {
            assert_eq!(status, 200, "{reply}");
        } else {
            assert_eq!(status, 403, "{reply}");
            let (status, reply) = place.approve(&place.boss, &file.id, true).await;
            assert_eq!(status, 200, "{reply}");
        }
    }
}

/// Whatever was decided about it before.
#[tokio::test]
async fn known_malware_is_not_handed_over_whoever_released_it() {
    let place = Place::new().await;
    let held = place.send("plan.txt", b"The plan", "asks").await;
    let sha256 = hex::encode(Sha256::digest(b"The plan"));
    let now = chrono::Utc::now();
    let entry = json!({
        "id": sha256, "type": "file", "hashes": { "sha256": sha256 }, "enabled": true,
        "classification": "TLP:CLEAR", "added": now, "updated": now,
        "sources": [{ "name": "test", "type": "user", "reason": ["seen elsewhere"], "classification": "TLP:CLEAR" }],
    });
    let db = place.server.engine.db();
    db.put_badlist(&serde_json::from_value(entry).unwrap())
        .unwrap();
    // Include the approval and its audit entry so that this is a complete release record.
    let mut item = place.get(&held.id);
    item.status = QuarantineStatus::ApprovedReleased;
    let decision = json!({
        "reviewer": "max", "action": "approve", "justification": "Known", "urgent_override": true,
        "decided_at": chrono::Utc::now(),
    });
    item.approvals
        .push(serde_json::from_value(decision).unwrap());
    db.put_quarantine_item(&item).unwrap();
    let what = json!({ "action": "approve", "urgent_override": true });
    db.append_audit_log(
        "max",
        "transfer.review",
        &item.id,
        "approved_released",
        what,
    )
    .unwrap();
    let path = format!("/api/v4/transfer/quarantine/{}/download", item.id);
    let (status, reply) = place
        .server
        .call(&place.boss, "get", &path, &Value::Null)
        .await;
    assert_eq!(status, 403, "{reply}");
    assert!(reply.contains("known as malicious"), "{reply}");
}

/// Put something on the safelist or the badlist, by the hash of this name.
fn list(place: &Place, is_safe: bool, hash: &str, value: &str, marking: &str) {
    let now = chrono::Utc::now();
    let entry = json!({
        "id": value, "type": "file", "hashes": { hash: value }, "enabled": true,
        "classification": marking, "added": now, "updated": now,
        "sources": [{ "name": "max", "type": "user", "reason": ["Test"], "classification": marking }],
    });
    let db = place.server.engine.db();
    match is_safe {
        true => db
            .put_safelist(&serde_json::from_value(entry).unwrap())
            .unwrap(),
        false => db
            .put_badlist(&serde_json::from_value(entry).unwrap())
            .unwrap(),
    }
}

/// Its cleaned copy can be another one each time, so nobody could put that on the safelist.
#[tokio::test]
async fn a_false_alarm_ends_with_the_file_on_the_safelist_also_if_it_is_cleaned() {
    let sha256 = hex::encode(Sha256::digest(PAGE));
    let md5 = hex::encode(md5::Md5::digest(PAGE));
    for (hash, value) in [("sha256", &sha256), ("md5", &md5)] {
        let place = Place::new().await;
        place
            .use_antivirus(
                |file| match String::from_utf8_lossy(file).contains("figures") {
                    true => clamd::MALWARE,
                    false => clamd::NOTHING,
                },
            )
            .await;
        let held = place.send("page.html", PAGE, "goes").await;
        assert_eq!(held.status, QuarantineStatus::Rejected);
        list(&place, true, hash, value, "TLP:CLEAR");
        let again = place.send("page.html", PAGE, "goes").await;
        let why = &again.reason_details;
        assert_eq!(
            again.status,
            QuarantineStatus::ApprovedReleased,
            "{hash}: {why:?}"
        );
        assert!(again.clean_sha256.is_some_and(|clean| clean != sha256));
    }
}

/// The scan does not go by an entry that is marked higher than the file, so the copy has to be scanned as any other.
#[tokio::test]
async fn an_entry_that_the_scan_does_not_go_by_clears_no_copy() {
    let place = Place::new().await;
    place
        .use_antivirus(|file| {
            let text = String::from_utf8_lossy(file);
            match text.contains("figures") && !text.contains("track()") {
                true => clamd::MALWARE,
                false => clamd::NOTHING,
            }
        })
        .await;
    let sha256 = hex::encode(Sha256::digest(PAGE));
    list(&place, true, "sha256", &sha256, "TLP:RED");
    let held = place.send("page.html", PAGE, "goes").await;
    assert_eq!(
        held.status,
        QuarantineStatus::Rejected,
        "{:?}",
        held.reason_details
    );
}

/// Nobody has looked into the archive, because it is on the safelist.
#[tokio::test]
async fn the_badlist_counts_for_what_is_in_a_file_on_the_safelist() {
    const NOTE: &[u8] = b"Lunch is at noon.";
    let mut archive = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, file) in [("page.html", PAGE), ("note.txt", NOTE)] {
        let options = zip::write::SimpleFileOptions::default();
        archive.start_file(name, options).unwrap();
        std::io::Write::write_all(&mut archive, file).unwrap();
    }
    let archive = archive.finish().unwrap().into_inner();
    // Also if whoever sends it may not see the entry.
    for marking in [None, Some("TLP:CLEAR"), Some("TLP:RED")] {
        let is_listed = marking.is_some();
        let place = Place::new().await;
        let of_archive = hex::encode(Sha256::digest(&archive));
        list(&place, true, "sha256", &of_archive, "TLP:CLEAR");
        if let Some(marking) = marking {
            let of_note = hex::encode(Sha256::digest(NOTE));
            list(&place, false, "sha256", &of_note, marking);
        }
        let body = json!({ "name": "both.zip", "content_base64": STANDARD.encode(&archive) });
        for (path, more, copy) in [
            (
                "/api/v4/ingest/",
                json!({ "profile": "default" }),
                "sanitized_base64",
            ),
            (
                "/api/v4/ingest/",
                json!({ "cdr": true }),
                "sanitized_base64",
            ),
            (
                "/api/v4/gatekeeper/evaluate",
                json!({ "profile": "default" }),
                "output_base64",
            ),
        ] {
            let mut body = body.clone();
            body.as_object_mut()
                .unwrap()
                .extend(more.as_object().unwrap().clone());
            let (status, reply) = place.server.call(&place.boss, "post", path, &body).await;
            assert_eq!(status, 200, "{reply}");
            let reply: Value = serde_json::from_str(&reply).unwrap();
            let is_there = reply["api_response"][copy].is_string();
            assert_eq!(is_there, !is_listed, "{path} {more}");
        }
        let sent = place.send("both.zip", &archive, "goes").await;
        assert_eq!(
            sent.status == QuarantineStatus::ApprovedReleased,
            !is_listed
        );
    }
}

#[tokio::test]
async fn safelisted_files_keep_their_exemption_through_approval() {
    let place = Place::new().await;
    let db = place.server.engine.db();
    db.set_without_antivirus(None).unwrap();
    let bytes = b"Quarterly figures";
    let hash = hex::encode(Sha256::digest(bytes));
    list(&place, true, "sha256", &hash, "TLP:CLEAR");
    let held = place.send("plan.txt", bytes, "asks").await;
    let scan = &held.gatekeeper_summary["malware_evidence"];
    assert_eq!(scan["antivirus_exempt"], true, "{scan}");
    assert_eq!(scan["relied_on_acceptance"], false);
    assert_eq!(place.who_can(&held.id).await, "approver");
    let (status, reply) = place.approve(&place.approver, &held.id, false).await;
    assert_eq!(status, 200, "{reply}");
}

#[tokio::test]
async fn a_copy_that_needed_acceptance_still_needs_it_at_approval() {
    let place = Place::new().await;
    let hash = hex::encode(Sha256::digest(PAGE));
    list(&place, true, "sha256", &hash, "TLP:CLEAR");
    let held = place.send("page.html", PAGE, "asks").await;
    assert!(held.clean_sha256.is_some());
    let scan = &held.gatekeeper_summary["malware_evidence"];
    assert_eq!(scan["antivirus_exempt"], true, "{scan}");
    assert_eq!(scan["relied_on_acceptance"], true, "{scan}");
    assert_eq!(place.who_can(&held.id).await, "approver");
    place
        .server
        .engine
        .db()
        .set_without_antivirus(None)
        .unwrap();
    assert_eq!(place.who_can(&held.id).await, "administrator");
    let (status, reply) = place.approve(&place.approver, &held.id, false).await;
    assert_eq!(status, 403, "{reply}");
}

#[tokio::test]
async fn a_safelisted_original_still_needs_a_complete_copy_scan() {
    let place = Place::new().await;
    let hash = hex::encode(Sha256::digest(PAGE));
    list(&place, true, "sha256", &hash, "TLP:CLEAR");
    place
        .server
        .engine
        .db()
        .set_without_antivirus(None)
        .unwrap();
    let held = place.send("page.html", PAGE, "goes").await;
    assert_eq!(held.status, QuarantineStatus::PendingReview);
    assert!(held.reasons.contains(&QuarantineReason::NotChecked));
    assert_eq!(
        held.gatekeeper_summary["malware_evidence"]["complete"],
        false
    );
}

#[tokio::test]
async fn disabled_inline_scan_does_not_call_an_engine_for_the_copy() {
    let place = Place::new().await;
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = calls.clone();
    let address = clamd::antivirus(move |_| {
        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        clamd::MALWARE
    })
    .await;
    place.server.engine.registry().register_native(Arc::new(
        gantry_services::ClamAvService::with_addr(&address),
    ));
    let body = json!({"name":"page.html", "content_base64":STANDARD.encode(PAGE), "policy":"goes", "run_scan":false});
    let (status, reply) = place
        .server
        .call(&place.boss, "post", "/api/v4/transfer/submit", &body)
        .await;
    assert_eq!(status, 200, "{reply}");
    let reply: Value = serde_json::from_str(&reply).unwrap();
    let held = place.get(reply["api_response"]["transfer"]["id"].as_str().unwrap());
    assert!(held.clean_sha256.is_some());
    assert_eq!(held.status, QuarantineStatus::PendingReview);
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test]
async fn evaluation_rechecks_a_profile_removed_during_scanning() {
    let place = Place::new().await;
    let db = place.server.engine.db().clone();
    let mut profile = db.get_gatekeeper_profile("default").unwrap().unwrap();
    profile.name = "temporary".into();
    db.put_gatekeeper_profile(&profile).unwrap();
    let address = clamd::antivirus(move |_| {
        db.delete_gatekeeper_profile("temporary").unwrap();
        clamd::NOTHING
    })
    .await;
    place.server.engine.registry().register_native(Arc::new(
        gantry_services::ClamAvService::with_addr(&address),
    ));
    let body = json!({"filename":"page.html", "content_base64":STANDARD.encode(PAGE), "profile":"temporary"});
    let (status, reply) = place
        .server
        .call(&place.boss, "post", "/api/v4/gatekeeper/evaluate", &body)
        .await;
    assert_eq!(status, 200, "{reply}");
    let reply: Value = serde_json::from_str(&reply).unwrap();
    assert!(reply["api_response"]["output_base64"].is_null(), "{reply}");
    assert!(reply.to_string().contains("changed the rules"), "{reply}");
}

#[tokio::test]
async fn audit_failure_prevents_acceptance_but_allows_revocation() {
    let place = Place::new().await;
    let db = place.server.engine.db();
    let sql = rusqlite::Connection::open(place.server.database()).unwrap();
    sql.execute_batch(
        "CREATE TRIGGER fail_acceptance BEFORE INSERT ON audit_log
        WHEN NEW.action = 'system.without_antivirus' BEGIN SELECT RAISE(ABORT, 'test'); END;",
    )
    .unwrap();
    let path = "/api/v4/system/without-antivirus";
    for accept in [false, true] {
        let body = json!({"accept":accept,"why":"test"});
        let (status, _) = place.server.call(&place.boss, "put", path, &body).await;
        assert!(status >= 500, "{status}");
        assert!(db.without_antivirus().unwrap().is_none());
    }
    assert!(db.audit_write_failures() >= 2);
    sql.execute_batch("DROP TRIGGER fail_acceptance").unwrap();
    let body = json!({"accept":true,"why":"test"});
    let (status, reply) = place.server.call(&place.boss, "put", path, &body).await;
    assert_eq!(status, 200, "{reply}");
    assert_eq!(db.without_antivirus().unwrap().unwrap().by, "max");
    let count: i64 = sql
        .query_row(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'system.without_antivirus'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
}
