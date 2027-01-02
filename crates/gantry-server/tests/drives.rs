//! Files from a drive are recorded, and the list for another drive names only what was released.

#[path = "support/server.rs"]
mod server;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use gantry_core::drive_list;
use serde_json::{json, Value};
use server::Server;

async fn call(server: &Server, who: &str, method: &str, path: &str, body: Value) -> (u16, Value) {
    let (status, reply) = server
        .call(who, method, &format!("/api/v4/{path}"), &body)
        .await;
    let reply: Value = serde_json::from_str(&reply).unwrap();
    let said = if status == 200 {
        "api_response"
    } else {
        "api_error_message"
    };
    (status, reply[said].clone())
}

async fn done(server: &Server, who: &str, method: &str, path: &str, body: Value) -> Value {
    let (status, reply) = call(server, who, method, path, body).await;
    assert_eq!(status, 200, "{path}: {reply}");
    reply
}

// The name must not occur by chance in hexadecimal key IDs or file hashes.
const IMPORTER: &str = "ada-inspector";

/// Ada, who brings a drive, and the policy for it. What is marked is held.
async fn ready() -> (Server, String, String) {
    let server = Server::new();
    let ada = server.person(IMPORTER, true);
    let policy = json!({
        "name": "from-drives", "allow_low_to_high": true, "allow_lateral": true,
        "max_target_classification": "TLP:RED", "dirty_words": ["falcon"],
    });
    done(&server, &ada, "put", "transfer/policy/from-drives", policy).await;
    let new = json!({
        "label": "Field camera 3", "reason": "Photos for the report", "policy": "from-drives",
        "source_domain": "Camera", "classification": "TLP:CLEAR",
    });
    let import = done(&server, &ada, "post", "drive", new).await;
    let id = import["id"].as_str().unwrap().to_string();
    (server, ada, id)
}

async fn send(server: &Server, who: &str, name: &str, content: &str) -> Value {
    let file = json!({
        "filename": name, "content": content, "policy": "from-drives",
        "classification": "TLP:CLEAR", "target_classification": "TLP:CLEAR",
    });
    done(server, who, "post", "transfer/submit", file).await["transfer"].clone()
}

fn released_sha256(transfer: &Value) -> String {
    let clean = transfer["clean_sha256"].as_str();
    clean.or(transfer["sha256"].as_str()).unwrap().to_string()
}

#[tokio::test]
async fn the_list_for_another_drive_has_what_was_released_and_nothing_else() {
    let (server, ada, id) = ready().await;
    let fine = send(
        &server,
        &ada,
        "notes.html",
        "<p>Notes<script>x</script></p>",
    )
    .await;
    let twin = send(&server, &ada, "notes.html", "<p>Other notes</p>").await;
    let held = send(&server, &ada, "plan.html", "<p>Project Falcon</p>").await;
    assert_eq!(
        [&fine["status"], &twin["status"], &held["status"]],
        ["approved_released", "approved_released", "pending_review"]
    );

    let files = json!({ "files": [
        { "path": "2026/a: b/notes.html", "size": fine["size"], "transfer_id": fine["id"] },
        { "path": "2026/a? b/notes.html", "size": twin["size"], "transfer_id": twin["id"] },
        { "path": "plan.html", "size": held["size"], "transfer_id": held["id"] },
        { "path": "empty.txt", "size": 0, "why": "It is empty", "is_left_out": true },
        { "path": "torn.bin", "size": 9, "why": "It could not be read" },
    ]});
    let noted = done(&server, &ada, "post", &format!("drive/{id}/files"), files).await;
    let of = |field: &str| -> Vec<Value> {
        noted
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f[field].clone())
            .collect()
    };
    assert_eq!(
        of("state"),
        ["released", "released", "held", "left_out", "not_checked"]
    );
    // Two folders have the same name after it was cleaned.
    assert_eq!(of("copy_to")[0], "2026/a_ b/notes.html");
    assert_eq!(of("copy_to")[1], "2026/a_ b/notes (2).html");

    let list = format!("drive/{id}/list");
    let copy = |path: &str, sha256: &str| json!({ "files": [{ "path": path, "sha256": sha256 }] });
    let refused = [
        ("plan.html", released_sha256(&held), 403, "not released"),
        ("empty.txt", released_sha256(&fine), 403, "not released"),
        (
            "other.txt",
            released_sha256(&fine),
            404,
            "not a file of this import",
        ),
        // The file as it was on the drive, or one that the drive damaged.
        (
            "2026/a: b/notes.html",
            fine["sha256"].as_str().unwrap().into(),
            409,
            "not the file",
        ),
    ];
    for (path, sha256, code, why) in refused {
        let (status, reply) = call(&server, &ada, "post", &list, copy(path, &sha256)).await;
        assert_eq!(status, code, "{path}: {reply}");
        assert!(reply.as_str().unwrap().contains(why), "{reply}");
    }

    let both = json!({ "files": [
        { "path": "2026/a: b/notes.html", "sha256": released_sha256(&fine) },
        { "path": "2026/a? b/notes.html", "sha256": released_sha256(&twin) },
    ]});
    let signed = done(&server, &ada, "post", &list, both).await;

    // The other drive, as the console writes it.
    let drive = tempfile::tempdir().unwrap();
    let write = |path: &str, content: &[u8]| {
        let path = drive.path().join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    };
    let folder = signed["folder"].as_str().unwrap();
    let signature = STANDARD
        .decode(signed["signature_b64"].as_str().unwrap())
        .unwrap();
    write(
        &format!("{folder}/SHA256SUMS"),
        signed["sums"].as_str().unwrap().as_bytes(),
    );
    write(&format!("{folder}/SHA256SUMS.sig"), &signature);
    write(
        &format!("{folder}/import.json"),
        signed["about"].as_str().unwrap().as_bytes(),
    );
    for (transfer, place) in [(&fine, 0), (&twin, 1)] {
        let blob = server.engine.storage().filestore.clone();
        let blob = gantry_store::BlobStore::get(&*blob, &released_sha256(transfer)).await;
        write(
            of("copy_to")[place].as_str().unwrap(),
            &blob.unwrap().unwrap(),
        );
    }
    let key = done(&server, &ada, "get", "drive/public-key", Value::Null).await;
    let key = key["public_key_pem"].as_str().unwrap();
    let report = drive_list::check(drive.path(), key).unwrap();
    assert!(report.is_as_released(), "{report:?}");
    // What leaves on the drive does not say who took it from where, or why.
    let about = signed["about"].as_str().unwrap();
    for secret in [IMPORTER, "Camera\"", "Photos", "falcon"] {
        assert!(!about.contains(secret), "{secret} is in {about}");
    }

    let whole = done(&server, &ada, "get", &format!("drive/{id}"), Value::Null).await;
    let counts = json!({
        "files": 5, "released": 2, "held": 1, "rejected": 0, "left_out": 1, "not_checked": 1,
        "gone": 0, "copied": 2,
    });
    assert_eq!(whole["counts"], counts);
    assert!(whole["copied_at"].is_string());

    // A reviewer releases the third, and it can be copied later.
    let bea = server.person("bea", true);
    let review = format!(
        "transfer/quarantine/{}/review",
        held["id"].as_str().unwrap()
    );
    let decision = json!({
        "action": "approve", "justification": "checked", "urgent_override": false,
    });
    let (_, reply) = call(&server, &bea, "post", &review, decision).await;
    assert!(
        reply.to_string().contains("cleaning does not take away"),
        "{reply}"
    );
    let decision = json!({ "action": "reject", "justification": "names a project" });
    done(&server, &bea, "post", &review, decision).await;
    let whole = done(&server, &bea, "get", &format!("drive/{id}"), Value::Null).await;
    assert_eq!(whole["counts"]["rejected"], 1);
}

#[tokio::test]
async fn an_import_belongs_to_whoever_brought_the_drive() {
    let (server, ada, id) = ready().await;
    let (bea, cy) = (server.person("bea", true), server.person("cy", false));
    // Others do not even learn that there is one.
    let (status, _) = call(&server, &cy, "get", &format!("drive/{id}"), Value::Null).await;
    assert_eq!(status, 404);
    let all = done(&server, &cy, "get", "drive", Value::Null).await;
    assert_eq!(all, json!([]));
    let all = done(&server, &bea, "get", "drive", Value::Null).await;
    assert_eq!(all[0]["label"], "Field camera 3");

    // A reviewer sees it, and does not add to it, nor can anybody use a transfer of somebody else.
    let file = json!({ "files": [{ "path": "a.txt", "size": 1, "why": "x" }] });
    let files = format!("drive/{id}/files");
    let (status, _) = call(&server, &bea, "post", &files, file).await;
    assert_eq!(status, 403);
    let other = send(&server, &bea, "a.txt", "text").await;
    let file = json!({ "files": [{ "path": "a.txt", "size": 1, "transfer_id": other["id"] }] });
    let (status, _) = call(&server, &ada, "post", &files, file).await;
    assert_eq!(status, 404);

    let (status, why) = call(
        &server,
        &ada,
        "post",
        "drive",
        json!({
            "label": "x", "reason": " ", "policy": "from-drives",
        }),
    )
    .await;
    assert_eq!(
        (status, why.as_str().unwrap()),
        (400, "`reason` must not be empty")
    );
    let log = done(&server, &ada, "get", "system/audit?limit=50", Value::Null).await;
    assert!(log.to_string().contains("drive.start"));
}

/// The browser says which transfer belongs to which file, and the signed list has the marking of the import.
#[tokio::test]
async fn a_transfer_counts_only_for_its_own_file_and_marking() {
    let (server, ada, id) = ready().await;
    let files = format!("drive/{id}/files");
    let fine = send(&server, &ada, "notes.txt", "Notes").await;
    let note = |transfer: &Value, size: &Value| json!({ "files": [{ "path": "worm.exe", "size": size, "transfer_id": transfer["id"] }] });
    let (status, reply) = call(&server, &ada, "post", &files, note(&fine, &json!(90_000))).await;
    assert_eq!(status, 400, "{reply}");
    assert!(reply
        .as_str()
        .unwrap()
        .contains("is about a file of 5 bytes"));

    let file = json!({
        "filename": "names.txt", "content": "Names", "policy": "from-drives",
        "classification": "TLP:CLEAR", "target_classification": "TLP:AMBER",
    });
    let higher = done(&server, &ada, "post", "transfer/submit", file).await["transfer"].clone();
    assert_eq!(higher["status"], "approved_released");
    let (status, reply) = call(&server, &ada, "post", &files, note(&higher, &json!(5))).await;
    assert_eq!(status, 400, "{reply}");
    assert!(
        reply.as_str().unwrap().contains("is for TLP:AMBER"),
        "{reply}"
    );
    // Other rules for checking and cleaning.
    let mut lax = gantry_models::GatekeeperProfile::preset_default();
    (lax.name, lax.is_builtin) = ("lax".to_string(), false);
    server.engine.db().put_gatekeeper_profile(&lax).unwrap();
    let file = json!({
        "filename": "names.txt", "content": "Names", "policy": "from-drives", "profile": "lax",
        "classification": "TLP:CLEAR", "target_classification": "TLP:CLEAR",
    });
    let other = done(&server, &ada, "post", "transfer/submit", file).await["transfer"].clone();
    assert_eq!(other["profile_name"], "lax");
    let (status, reply) = call(&server, &ada, "post", &files, note(&other, &json!(5))).await;
    assert_eq!(status, 400, "{reply}");
    assert!(
        reply.as_str().unwrap().contains("Gatekeeper profile"),
        "{reply}"
    );

    let whole = done(&server, &ada, "get", &format!("drive/{id}"), Value::Null).await;
    assert_eq!(whole["counts"]["files"], 0);
    done(&server, &ada, "post", &files, note(&fine, &json!(5))).await;
}

/// Otherwise the others are on the drive without a list, and the bad one with them.
#[tokio::test]
async fn one_refused_copy_does_not_keep_the_others_from_their_list() {
    let (server, ada, id) = ready().await;
    let good = send(&server, &ada, "good.txt", "Good").await;
    let bad = send(&server, &ada, "bad.txt", "Bad").await;
    let files = json!({ "files": [
        { "path": "good.txt", "size": good["size"], "transfer_id": good["id"] },
        { "path": "bad.txt", "size": bad["size"], "transfer_id": bad["id"] },
    ]});
    done(&server, &ada, "post", &format!("drive/{id}/files"), files).await;
    let now = chrono::Utc::now();
    let entry = json!({
        "id": "bad", "type": "file", "classification": "TLP:CLEAR", "enabled": true,
        "hashes": { "sha256": bad["sha256"] }, "added": now, "updated": now,
    });
    let entry = serde_json::from_value(entry).unwrap();
    server.engine.db().put_badlist(&entry).unwrap();

    let copies = |of: &[(&str, &Value)]| {
        let copies: Vec<Value> = of
            .iter()
            .map(|(path, sent)| json!({ "path": path, "sha256": released_sha256(sent) }))
            .collect();
        json!({ "files": copies })
    };
    let list = format!("drive/{id}/list");
    let both = copies(&[("bad.txt", &bad), ("good.txt", &good)]);
    let signed = done(&server, &ada, "post", &list, both).await;
    assert_eq!(signed["refused"][0]["path"], "bad.txt");
    assert_eq!(signed["refused"].as_array().unwrap().len(), 1);
    let sums = signed["sums"].as_str().unwrap();
    assert!(
        sums.contains("good.txt") && !sums.contains("bad.txt"),
        "{sums}"
    );
    let whole = done(&server, &ada, "get", &format!("drive/{id}"), Value::Null).await;
    assert_eq!(whole["counts"]["copied"], 1);

    let (status, _) = call(&server, &ada, "post", &list, copies(&[("bad.txt", &bad)])).await;
    assert_eq!(status, 403, "there is nothing to sign");
}

fn person_with(server: &Server, name: &str, roles: &[&str], clearance: &str) -> String {
    person_with_admin(server, name, roles, clearance, false)
}

fn person_with_admin(
    server: &Server,
    name: &str,
    roles: &[&str],
    clearance: &str,
    is_admin: bool,
) -> String {
    let user: gantry_models::User = serde_json::from_value(json!({
        "username": name,
        "name": name,
        "classification": clearance,
        "roles": roles,
        "is_admin": is_admin,
        "is_active": true,
        "password_hash": "CANARY-password-hash",
        "email": format!("{name}@example.test"),
        "created": chrono::Utc::now(),
        "settings": { "classification": clearance },
    }))
    .unwrap();
    server.engine.db().put_user(&user).unwrap();
    let session = server.engine.db().create_session(name, 3600).unwrap();
    format!("gantry_session={}", session.token)
}

#[tokio::test]
async fn older_imports_beyond_200_are_found_with_visibility_applied_before_counts_and_paging() {
    use chrono::{Duration, Utc};
    use gantry_models::{DriveImport, Visitor};

    let server = Server::new();
    let boss = server.person("boss", true);
    let clear_approver = person_with(&server, "pat", &["user", "approver"], "TLP:CLEAR");
    let clear_auditor = person_with(&server, "sam", &["user", "auditor"], "TLP:CLEAR");
    let cy = person_with(&server, "cy", &["user"], "TLP:CLEAR");
    let db = server.engine.db();

    let base = Utc::now() - Duration::hours(24);
    let make = |idx: i64,
                id: &str,
                username: &str,
                label: &str,
                reason: &str,
                class: &str,
                target_class: &str,
                visitor: Option<Visitor>| DriveImport {
        id: id.to_string(),
        label: label.to_string(),
        reason: reason.to_string(),
        username: username.to_string(),
        policy_name: "external-exchange".to_string(),
        profile_name: "default".to_string(),
        source_domain: "Camera".to_string(),
        target_domain: "Office".to_string(),
        classification: class.to_string(),
        target_classification: target_class.to_string(),
        started_at: base + Duration::seconds(idx),
        copied_at: None,
        visitor,
    };

    let oldest_id = "di-0000000000000000";
    db.add_drive_import(&make(
        0,
        oldest_id,
        "ada",
        "Older Camera Receipt",
        "Harbour inspection photos",
        "TLP:CLEAR",
        "TLP:CLEAR",
        Some(Visitor {
            name: "Ülrike Vance".to_string(),
            organisation: "Harbour Works".to_string(),
            host: "Bob Lee".to_string(),
            station: "North Gate".to_string(),
        }),
    ))
    .unwrap();
    // Both source and target classifications must be cleared.
    db.add_drive_import(&make(
        1,
        "di-0000000000000001",
        "ada",
        "Higher Target Camera",
        "Upgraded marking",
        "TLP:CLEAR",
        "TLP:RED",
        None,
    ))
    .unwrap();
    db.add_drive_import(&make(
        2,
        "di-0000000000000002",
        "ada",
        "Higher Source Camera",
        "Downgraded marking",
        "TLP:RED",
        "TLP:CLEAR",
        None,
    ))
    .unwrap();
    let cy_old_id = "di-0000000000000003";
    db.add_drive_import(&make(
        3,
        cy_old_id,
        "cy",
        "Cy Older Drive",
        "Field logs",
        "TLP:CLEAR",
        "TLP:CLEAR",
        None,
    ))
    .unwrap();

    // 205 newer high-classification imports push the older CLEAR rows past the legacy 200 cap.
    for n in 4..209 {
        db.add_drive_import(&make(
            n,
            &format!("di-{n:016x}"),
            "boss",
            &format!("Classified Drive {n}"),
            "Restricted bundle",
            "TLP:RED",
            "TLP:RED",
            None,
        ))
        .unwrap();
    }
    // Six newest CLEAR rows, including two with an identical timestamp to test deterministic paging.
    for (offset, (id, owner, label, ts_idx)) in [
        ("di-0000000000000209", "ada", "Recent Ada 1", 209),
        ("di-000000000000020a", "cy", "Recent Cy 1", 210),
        ("di-000000000000020b", "ada", "Recent Ada Tie A", 211),
        ("di-000000000000020c", "cy", "Recent Cy Tie B", 211),
        ("di-000000000000020d", "ada", "Recent Ada 2", 212),
        ("di-000000000000020e", "cy", "Recent Cy 2", 213),
    ]
    .into_iter()
    .enumerate()
    {
        let _ = offset;
        db.add_drive_import(&make(
            ts_idx,
            id,
            owner,
            label,
            "Daily transfer",
            "TLP:CLEAR",
            "TLP:CLEAR",
            None,
        ))
        .unwrap();
    }

    // Existing API clients calling GET /api/v4/drive with no query params still get a JSON array,
    // and clearance filtering now happens before the 200-row cap.
    let legacy_approver = done(&server, &clear_approver, "get", "drive", Value::Null).await;
    let legacy_ids: Vec<&str> = legacy_approver
        .as_array()
        .expect("legacy GET /api/v4/drive must remain an array")
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect();
    assert_eq!(legacy_ids.len(), 8, "all 8 CLEAR imports must be returned");
    assert!(legacy_ids.contains(&oldest_id));
    assert!(legacy_ids.contains(&cy_old_id));
    assert!(!legacy_ids.contains(&"di-0000000000000001"));
    assert!(!legacy_ids.contains(&"di-0000000000000002"));

    // Server search finds receipts older than 200 rows and counts only visible imports in `searched`.
    // Multi-word search works across fields (`Older` in label + `Camera` in source_domain matches both #0 and #3).
    let found_cross_field = done(
        &server,
        &clear_approver,
        "get",
        "drive?q=Older+Camera",
        Value::Null,
    )
    .await;
    assert_eq!(found_cross_field["total"], 2);
    assert_eq!(found_cross_field["searched"], 8);
    assert_eq!(found_cross_field["has_more"], false);

    let found_old = done(
        &server,
        &clear_approver,
        "get",
        "drive?q=Older+Receipt",
        Value::Null,
    )
    .await;
    assert_eq!(found_old["total"], 1);
    assert_eq!(found_old["searched"], 8);
    assert_eq!(found_old["has_more"], false);
    assert_eq!(found_old["items"][0]["id"], oldest_id);

    // Unicode + multi-word visitor/station match works across fields.
    let found_visitor = done(
        &server,
        &clear_auditor,
        "get",
        "drive?q=%C3%BClrike+north+gate",
        Value::Null,
    )
    .await;
    assert_eq!(found_visitor["total"], 1);
    assert_eq!(found_visitor["searched"], 8);
    assert_eq!(found_visitor["items"][0]["id"], oldest_id);

    // Hidden rows (higher source or target classification) never match and never inflate counts.
    let hidden_class = done(
        &server,
        &clear_approver,
        "get",
        "drive?q=Higher",
        Value::Null,
    )
    .await;
    assert_eq!(hidden_class["items"], json!([]));
    assert_eq!(hidden_class["total"], 0);
    assert_eq!(hidden_class["searched"], 8);
    assert_eq!(hidden_class["has_more"], false);

    // Regular user sees only own imports; other users' imports are hidden from matches and counts.
    let cy_older = done(&server, &cy, "get", "drive?q=Older", Value::Null).await;
    assert_eq!(cy_older["total"], 1);
    assert_eq!(cy_older["searched"], 4);
    assert_eq!(cy_older["items"][0]["id"], cy_old_id);
    let cy_other = done(&server, &cy, "get", "drive?q=Harbour", Value::Null).await;
    assert_eq!(cy_other["items"], json!([]));
    assert_eq!(cy_other["total"], 0);
    assert_eq!(cy_other["searched"], 4);

    // Admin with RED clearance searches all 215 imports and still finds #0 beyond 200.
    let admin_old = done(
        &server,
        &boss,
        "get",
        &format!("drive?q={oldest_id}"),
        Value::Null,
    )
    .await;
    assert_eq!(admin_old["total"], 1);
    assert_eq!(admin_old["searched"], 215);
    assert_eq!(admin_old["items"][0]["id"], oldest_id);

    // Paging across boundaries and identical timestamps never duplicates or drops rows.
    let p1 = done(
        &server,
        &clear_approver,
        "get",
        "drive?limit=3&offset=0",
        Value::Null,
    )
    .await;
    let p2 = done(
        &server,
        &clear_approver,
        "get",
        "drive?limit=3&offset=3",
        Value::Null,
    )
    .await;
    let p3 = done(
        &server,
        &clear_approver,
        "get",
        "drive?limit=3&offset=6",
        Value::Null,
    )
    .await;
    assert_eq!(
        (
            p1["total"].as_u64(),
            p1["searched"].as_u64(),
            p1["has_more"].as_bool()
        ),
        (Some(8), Some(8), Some(true))
    );
    assert_eq!(
        (
            p2["total"].as_u64(),
            p2["searched"].as_u64(),
            p2["has_more"].as_bool()
        ),
        (Some(8), Some(8), Some(true))
    );
    assert_eq!(
        (
            p3["total"].as_u64(),
            p3["searched"].as_u64(),
            p3["has_more"].as_bool()
        ),
        (Some(8), Some(8), Some(false))
    );
    let mut paged_ids = Vec::new();
    for page in [&p1, &p2, &p3] {
        for row in page["items"].as_array().unwrap() {
            paged_ids.push(row["id"].as_str().unwrap().to_string());
        }
    }
    assert_eq!(paged_ids.len(), 8);
    assert_eq!(
        paged_ids
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len(),
        8
    );
    assert_eq!(paged_ids.last().map(String::as_str), Some(oldest_id));

    // Exact and past-end offsets return empty items with accurate totals.
    let at_end = done(
        &server,
        &clear_approver,
        "get",
        "drive?limit=3&offset=8",
        Value::Null,
    )
    .await;
    assert_eq!(at_end["items"], json!([]));
    assert_eq!(at_end["total"], 8);
    assert_eq!(at_end["searched"], 8);
    assert_eq!(at_end["has_more"], false);

    // Limit clamping and validation.
    let clamped_low = done(
        &server,
        &clear_approver,
        "get",
        "drive?limit=0",
        Value::Null,
    )
    .await;
    assert_eq!(clamped_low["limit"], 1);
    assert_eq!(clamped_low["items"].as_array().unwrap().len(), 1);
    let clamped_high = done(&server, &boss, "get", "drive?limit=999", Value::Null).await;
    assert_eq!(clamped_high["limit"], 200);
    assert_eq!(clamped_high["items"].as_array().unwrap().len(), 200);
    assert_eq!(clamped_high["has_more"], true);

    let (status, _) = call(&server, &boss, "get", "drive?unknown=1", Value::Null).await;
    assert_eq!(status, 400);
    let long_q = "a".repeat(501);
    let (status, _) = call(
        &server,
        &boss,
        "get",
        &format!("drive?q={long_q}"),
        Value::Null,
    )
    .await;
    assert_eq!(status, 400);
    let (status, _) = call(&server, &boss, "get", "drive?q=bad%0Aline", Value::Null).await;
    assert_eq!(status, 400);

    // A station session cannot list or search earlier imports.
    let created = done(
        &server,
        &boss,
        "post",
        "station",
        json!({
            "name": "South Gate",
            "policy": "external-exchange",
            "classification": "TLP:CLEAR",
            "target_classification": "TLP:CLEAR",
        }),
    )
    .await;
    let code = created["code"].as_str().unwrap();
    let req = axum::http::Request::builder()
        .method("POST")
        .uri("/api/v4/station/open")
        .header(axum::http::header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(json!({ "code": code }).to_string()))
        .unwrap();
    let resp = tower::ServiceExt::oneshot(server.app.clone(), req)
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let station_cookie = resp
        .headers()
        .get(axum::http::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let (status, _) = call(
        &server,
        &station_cookie,
        "get",
        "drive?q=Older",
        Value::Null,
    )
    .await;
    assert_eq!(status, 403);

    // Damaged rows must not block readable listings, must never be omitted silently, and must not
    // tell callers without clearance that a hidden row exists.
    let conn = rusqlite::Connection::open(server.database()).unwrap();
    let red_row_id = "di-0000000000000004";

    // 1) Corrupt `copied_at` on a TLP:RED row owned by boss: JSON is still readable, so its
    //    TLP:RED markings are known. A TLP:CLEAR approver must NOT see `incomplete: true` or any leak.
    conn.execute(
        "UPDATE drive_imports SET copied_at = 'not-a-timestamp' WHERE id = ?1",
        [red_row_id],
    )
    .unwrap();
    let clear_unaffected = done(
        &server,
        &clear_approver,
        "get",
        "drive?q=Older+Receipt",
        Value::Null,
    )
    .await;
    assert_eq!(clear_unaffected["incomplete"], false);
    assert!(clear_unaffected.get("unreadable").is_none());
    assert_eq!(clear_unaffected["items"][0]["id"], oldest_id);
    // Legacy unpaged array for clear_approver also succeeds because no in-scope row is unreadable.
    let clear_legacy = done(&server, &clear_approver, "get", "drive", Value::Null).await;
    assert_eq!(clear_legacy.as_array().unwrap().len(), 8);

    // Full-clearance admin sees the readable rows plus `incomplete: true` and `unreadable: 1`.
    let boss_partial = done(&server, &boss, "get", "drive?limit=50", Value::Null).await;
    assert_eq!(boss_partial["incomplete"], true);
    assert_eq!(boss_partial["unreadable"], 1);
    assert_eq!(boss_partial["searched"], 214);
    assert_eq!(boss_partial["items"].as_array().unwrap().len(), 50);
    // Legacy unpaged array cannot carry an `incomplete` mark, so it fails closed with 500.
    let (status, _) = call(&server, &boss, "get", "drive", Value::Null).await;
    assert_eq!(
        status, 500,
        "legacy array cannot carry an incomplete mark and must fail closed"
    );
    // Direct fetch of the damaged TLP:RED row:
    // - Unauthorized non-owner `cy` and uncleared `clear_approver` receive 404 (no existence leak).
    // - Authorized full-clearance `boss` receives an explicit 500 damage error.
    let (status, _) = call(
        &server,
        &cy,
        "get",
        &format!("drive/{red_row_id}"),
        Value::Null,
    )
    .await;
    assert_eq!(status, 404);
    let (status, _) = call(
        &server,
        &clear_approver,
        "get",
        &format!("drive/{red_row_id}"),
        Value::Null,
    )
    .await;
    assert_eq!(status, 404);
    let (status, _) = call(
        &server,
        &boss,
        "get",
        &format!("drive/{red_row_id}"),
        Value::Null,
    )
    .await;
    assert_eq!(status, 500);

    // 1b) Corrupt `username` as invalid UTF-8 TEXT on another TLP:RED row while leaving its JSON
    //     valid: readable above-clearance markings must still hide it from TLP:CLEAR approvers.
    let red_bad_user_id = "di-0000000000000005";
    conn.execute(
        "UPDATE drive_imports SET username = CAST(X'FFFE' AS TEXT) WHERE id = ?1",
        [red_bad_user_id],
    )
    .unwrap();
    let clear_still_unaffected = done(
        &server,
        &clear_approver,
        "get",
        "drive?q=Older+Receipt",
        Value::Null,
    )
    .await;
    assert_eq!(clear_still_unaffected["incomplete"], false);
    assert!(clear_still_unaffected.get("unreadable").is_none());
    let clear_legacy_again = done(&server, &clear_approver, "get", "drive", Value::Null).await;
    assert_eq!(clear_legacy_again.as_array().unwrap().len(), 8);
    let (status, _) = call(
        &server,
        &clear_approver,
        "get",
        &format!("drive/{red_bad_user_id}"),
        Value::Null,
    )
    .await;
    assert_eq!(status, 404);

    // 1c) Another field of the JSON is of the wrong type: the TLP:RED markings beside it still hide
    //     the row, and whoever is cleared for them is told of the damage.
    conn.execute(
        "UPDATE drive_imports SET copied_at = NULL, data = json_set(data, '$.label', 42) WHERE id = ?1",
        [red_row_id],
    )
    .unwrap();
    // 1d) What the list is sorted by cannot be read either. The pages after that row still come.
    conn.execute(
        "UPDATE drive_imports SET started_at = CAST(X'FFFE' AS TEXT) WHERE id = ?1",
        [red_bad_user_id],
    )
    .unwrap();
    let clear_page = done(
        &server,
        &clear_approver,
        "get",
        "drive?q=Older+Receipt",
        Value::Null,
    )
    .await;
    assert_eq!(clear_page["incomplete"], false);
    assert_eq!(clear_page["items"][0]["id"], oldest_id);
    let clear_list = done(&server, &clear_approver, "get", "drive", Value::Null).await;
    assert_eq!(clear_list.as_array().unwrap().len(), 8);
    for (who, expected) in [(&clear_approver, 404), (&boss, 500)] {
        let path = format!("drive/{red_row_id}");
        let (status, _) = call(&server, who, "get", &path, Value::Null).await;
        assert_eq!(status, expected);
    }
    // Boss is cleared for both damaged rows, and is told how many there are.
    let boss_two_damaged = done(&server, &boss, "get", "drive?q=Recent", Value::Null).await;
    assert_eq!(boss_two_damaged["incomplete"], true);
    assert_eq!(boss_two_damaged["unreadable"], 2);

    // 2) Corrupt `data` JSON on oldest_id (owned by ada):
    //    - Regular user `cy` only scans own rows, so `cy` is completely unaffected (`incomplete: false`).
    //    - TLP:CLEAR approver cannot prove the unreadable row was above clearance, so gets readable
    //      rows with neutral `incomplete: true` and NO `unreadable` count.
    //    - Boss has the highest level, which does not prove that they are cleared for a marking that
    //      nobody can read. They get `incomplete: true` without a count as well.
    conn.execute(
        "UPDATE drive_imports SET data = '{not-json' WHERE id = ?1",
        [oldest_id],
    )
    .unwrap();
    let cy_clean = done(&server, &cy, "get", "drive?q=Cy", Value::Null).await;
    assert_eq!(cy_clean["incomplete"], false);
    assert!(cy_clean.get("unreadable").is_none());
    assert_eq!(cy_clean["searched"], 4);

    let clear_partial = done(
        &server,
        &clear_approver,
        "get",
        "drive?q=Recent",
        Value::Null,
    )
    .await;
    assert_eq!(clear_partial["incomplete"], true);
    assert!(
        clear_partial.get("unreadable").is_none(),
        "roles without full clearance must not receive an unreadable count"
    );
    assert_eq!(clear_partial["total"], 6);
    assert_eq!(clear_partial["searched"], 7);

    let boss_three_damaged = done(&server, &boss, "get", "drive?q=Recent", Value::Null).await;
    assert_eq!(boss_three_damaged["incomplete"], true);
    assert!(boss_three_damaged.get("unreadable").is_none());
    assert_eq!(boss_three_damaged["total"], 6);
    assert_eq!(boss_three_damaged["searched"], 212);

    // An administrator without full clearance must NOT receive the exact unreadable count.
    let clear_admin = person_with_admin(&server, "low-admin", &["user"], "TLP:CLEAR", true);
    let clear_admin_partial =
        done(&server, &clear_admin, "get", "drive?q=Recent", Value::Null).await;
    assert_eq!(clear_admin_partial["incomplete"], true);
    assert!(
        clear_admin_partial.get("unreadable").is_none(),
        "administrator without full clearance must not receive an unreadable count"
    );

    // 3) Invalid UTF-8 bytes stored as SQLite TEXT (`CAST(X'FFFE' AS TEXT)`) as well as BLOB (`X'FFFE'`)
    //    must both yield damaged rows rather than aborting the scan with HTTP 500.
    let bad_utf8_text_id = "di-0000000000000006";
    let bad_utf8_blob_id = "di-0000000000000007";
    conn.execute(
        "UPDATE drive_imports SET data = CAST(X'FFFE' AS TEXT) WHERE id = ?1",
        [bad_utf8_text_id],
    )
    .unwrap();
    conn.execute(
        "UPDATE drive_imports SET data = X'FFFE' WHERE id = ?1",
        [bad_utf8_blob_id],
    )
    .unwrap();
    let boss_five_damaged = done(&server, &boss, "get", "drive?q=Recent", Value::Null).await;
    assert_eq!(boss_five_damaged["incomplete"], true);
    assert!(boss_five_damaged.get("unreadable").is_none());
    assert_eq!(boss_five_damaged["total"], 6);
    assert_eq!(boss_five_damaged["searched"], 210);

    // Direct fetch of the corrupt JSON row:
    // nobody can show that they are cleared for it, not even `boss`, so all get the same 404.
    let (status, _) = call(
        &server,
        &cy,
        "get",
        &format!("drive/{oldest_id}"),
        Value::Null,
    )
    .await;
    assert_eq!(status, 404);
    let (status, _) = call(
        &server,
        &clear_approver,
        "get",
        &format!("drive/{oldest_id}"),
        Value::Null,
    )
    .await;
    assert_eq!(status, 404);
    let (status, _) = call(
        &server,
        &boss,
        "get",
        &format!("drive/{oldest_id}"),
        Value::Null,
    )
    .await;
    assert_eq!(status, 404);
}

#[tokio::test]
async fn multi_chunk_scan_beyond_500_rows_preserves_equal_timestamps_across_chunk_boundary() {
    use chrono::{Duration, Utc};
    use gantry_models::DriveImport;

    let server = Server::new();
    let boss = server.person("boss", true);
    let db = server.engine.db();

    let base = Utc::now() - Duration::hours(48);
    let total_rows = 1050i64;
    for n in 0..total_rows {
        // Ordered newest first (n = 1049..0), SCAN_CHUNK = 500 splits between rows 550/549 and 50/49.
        // Force identical timestamps right across both chunk boundaries (545..555 and 45..55).
        let ts_bucket = if (545..555).contains(&n) {
            550
        } else if (45..55).contains(&n) {
            50
        } else {
            n
        };
        let import = DriveImport {
            id: format!("di-{n:016x}"),
            label: if n == 0 {
                "Deep Chunk Receipt Zero".to_string()
            } else {
                format!("Batch Drive {n}")
            },
            reason: "Multi-chunk test".to_string(),
            username: "boss".to_string(),
            policy_name: "external-exchange".to_string(),
            profile_name: "default".to_string(),
            source_domain: "Camera".to_string(),
            target_domain: "Office".to_string(),
            classification: "TLP:CLEAR".to_string(),
            target_classification: "TLP:CLEAR".to_string(),
            started_at: base + Duration::seconds(ts_bucket),
            copied_at: None,
            visitor: None,
        };
        db.add_drive_import(&import).unwrap();
    }

    // Search finds row 0 across three 500-row chunks.
    let found = done(
        &server,
        &boss,
        "get",
        "drive?q=Deep+Chunk+Receipt+Zero",
        Value::Null,
    )
    .await;
    assert_eq!(found["total"], 1);
    assert_eq!(found["searched"], 1050);
    assert_eq!(found["incomplete"], false);
    assert_eq!(found["items"][0]["id"], "di-0000000000000000");

    // Walk all 1,050 rows in 200-row pages and confirm zero duplicates and zero drops across boundaries.
    let mut seen = Vec::with_capacity(total_rows as usize);
    let mut offset = 0usize;
    loop {
        let page = done(
            &server,
            &boss,
            "get",
            &format!("drive?limit=200&offset={offset}"),
            Value::Null,
        )
        .await;
        assert_eq!(page["total"], 1050);
        assert_eq!(page["searched"], 1050);
        assert_eq!(page["incomplete"], false);
        let items = page["items"].as_array().unwrap();
        for item in items {
            seen.push(item["id"].as_str().unwrap().to_string());
        }
        if !page["has_more"].as_bool().unwrap() {
            break;
        }
        offset += items.len();
    }
    assert_eq!(seen.len(), 1050);
    assert_eq!(
        seen.iter().collect::<std::collections::HashSet<_>>().len(),
        1050,
        "every row across equal-timestamp chunk boundaries must appear exactly once"
    );
    assert_eq!(seen.last().map(String::as_str), Some("di-0000000000000000"));
}
