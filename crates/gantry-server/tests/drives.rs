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
