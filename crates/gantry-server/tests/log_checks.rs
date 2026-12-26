//! Auditors check the log of transfers, and Gantry finds what does not fit together in it.

#[path = "support/server.rs"]
mod server;

use serde_json::{json, Value};
use server::Server;

async fn call(server: &Server, who: &str, method: &str, path: &str, body: Value) -> (u16, Value) {
    let (status, reply) = server
        .call(who, method, &format!("/api/v4/{path}"), &body)
        .await;
    let reply: Value = serde_json::from_str(&reply).unwrap_or(Value::Null);
    let said = if status == 200 {
        "api_response"
    } else {
        "api_error_message"
    };
    (status, reply[said].clone())
}

async fn done(server: &Server, who: &str, method: &str, path: &str, body: Value) -> Value {
    let (status, reply) = call(server, who, method, path, body).await;
    assert_eq!(status, 200, "{method} {path}: {reply}");
    reply
}

struct People {
    ada: String,
    eve: String,
    jo: String,
    /// An auditor, who is no administrator
    kim: String,
}

async fn save_policy(server: &Server, who: &str, changes: Value) {
    let mut policy = json!({
        "name": "words", "allow_low_to_high": true, "allow_lateral": true, "allow_urgent_override": true,
        "max_target_classification": "TLP:RED", "dirty_words": ["falcon"],
    });
    let changes = changes.as_object().unwrap().clone();
    policy.as_object_mut().unwrap().extend(changes);
    done(server, who, "put", "transfer/policy/words", policy).await;
}

async fn ready() -> (Server, People) {
    let server = Server::new();
    let person = |name: &str, is_admin: bool| server.person(name, is_admin);
    let people = People {
        ada: person("ada", true),
        eve: person("eve", true),
        jo: person("jo", false),
        kim: person("kim", false),
    };
    let db = server.engine.db();
    let mut kim = db.get_user("kim").unwrap().unwrap();
    kim.roles.push("auditor".to_string());
    kim.classification = "TLP:RED".to_string();
    db.put_user(&kim).unwrap();
    let policy = json!({
        "name": "words", "allow_low_to_high": true, "allow_lateral": true, "allow_urgent_override": true,
        "max_target_classification": "TLP:RED", "dirty_words": ["falcon"],
    });
    done(&server, &people.ada, "put", "transfer/policy/words", policy).await;
    (server, people)
}

async fn send(server: &Server, who: &str, name: &str, content: &str) -> String {
    let file = json!({ "policy": "words", "filename": name, "content": content });
    let sent = done(server, who, "post", "transfer/submit", file).await;
    sent["transfer"]["id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn an_auditor_looks_at_what_went_through() {
    let (server, people) = ready().await;
    let (ada, eve, jo, kim) = (&people.ada, &people.eve, &people.jo, &people.kim);
    let start = json!({ "scope": "some" });
    assert_eq!(
        call(&server, jo, "get", "log-check", json!({})).await.0,
        403
    );
    assert_eq!(
        call(&server, kim, "post", "log-check", start.clone())
            .await
            .0,
        409
    );

    let fine = send(&server, jo, "a.txt", "Hello").await;
    // Changes to the rules since the last check are a part of it.
    save_policy(
        &server,
        eve,
        json!({ "required_approvals": 1, "allow_lateral": false }),
    )
    .await;
    save_policy(&server, eve, json!({})).await;
    let held = send(&server, jo, "b.txt", "Project Falcon").await;
    let of_kim = send(&server, kim, "c.txt", "From the auditor").await;
    let review =
        json!({ "action": "approve", "justification": "Agreed with Bob", "urgent_override": true });
    let path = format!("transfer/quarantine/{held}/review");
    done(&server, ada, "post", &path, review).await;
    let waiting = done(&server, kim, "get", "log-check", json!({})).await["not_checked"].clone();
    assert_eq!(
        (&waiting["transfers"], &waiting["is_due"]),
        (&json!(3), &json!(false))
    );

    let check = done(&server, kim, "post", "log-check", start.clone()).await;
    let id = check["id"].as_str().unwrap().to_string();
    assert_eq!(
        (&check["transfers"], &check["misfits"]),
        (&json!(3), &json!(0)),
        "{check}"
    );
    assert_eq!(check["log_problem"], Value::Null);
    let rule = &check["rule_changes"][0];
    assert_eq!(
        (&rule["action"], &rule["who"]),
        (&json!("directional_policy.save"), &json!("eve"))
    );
    assert_eq!(rule["changes"], json!(["allow_lateral: true → false"]));
    let item = |check: &Value, id: &str| {
        let items = check["items"].as_array().unwrap();
        items.iter().find(|item| item["id"] == id).unwrap().clone()
    };
    // What stands out comes first.
    assert_eq!(check["items"][0]["id"], held);
    assert_eq!(
        check["items"][0]["remarks"],
        json!(["ada released it as an exception to the policy"])
    );
    assert_eq!(item(&check, &fine)["transfer"]["filename"], "a.txt");
    assert_eq!(item(&check, &of_kim)["not_for_you"], "You sent it");
    assert_eq!(
        call(&server, eve, "post", "log-check", start.clone())
            .await
            .0,
        409
    );

    let look = format!("log-check/{id}/look");
    let say = |id: &str, is_right: bool, note: &str| json!({ "transfer_id": id, "is_right": is_right, "note": note });
    done(&server, kim, "post", &look, say(&fine, true, "")).await;
    let (status, why) = call(&server, kim, "post", &look, say(&of_kim, true, "")).await;
    assert_eq!(
        (status, why.as_str().unwrap().contains("Somebody else")),
        (403, true)
    );
    let (status, _) = call(&server, ada, "post", &look, say(&held, true, "")).await;
    assert_eq!(status, 403, "she decided about it");
    assert_eq!(
        call(&server, eve, "post", &look, say(&held, false, ""))
            .await
            .0,
        400
    );
    // A misclick can be taken back, but only by whoever made it.
    done(&server, eve, "post", &look, say(&held, true, "")).await;
    done(
        &server,
        eve,
        "post",
        &look,
        say(&held, false, "Bob knows nothing of it"),
    )
    .await;
    let (status, why) = call(&server, kim, "post", &look, say(&held, true, "")).await;
    assert_eq!(
        (status, why.as_str().unwrap()),
        (409, "eve has judged this transfer already")
    );

    let finish = format!("log-check/{id}/finish");
    let (status, why) = call(&server, kim, "post", &finish, json!({})).await;
    assert_eq!(
        (status, why.as_str().unwrap()),
        (409, "Nobody has looked at 1 transfer yet")
    );
    done(&server, eve, "post", &look, say(&of_kim, true, "")).await;
    let (status, why) = call(&server, kim, "post", &finish, json!({})).await;
    assert_eq!(
        (status, why.as_str().unwrap()),
        (409, "Say what you do about what was wrong")
    );
    let report = format!("log-check/{id}/report");
    assert_eq!(call(&server, kim, "get", &report, json!({})).await.0, 409);
    let note = json!({ "note": "Told the security team" });
    let over = done(&server, kim, "post", &finish, note).await;
    assert_eq!(
        (&over["done_by"], &over["not_right"]),
        (&json!("kim"), &json!(1))
    );
    let late = call(&server, eve, "post", &look, say(&held, true, "")).await;
    assert_eq!(late.0, 404, "it is over");

    // The report says by itself what was judged.
    let signed = done(&server, kim, "get", &report, json!({})).await;
    let payload = signed["payload"].as_str().unwrap();
    for part in [
        "Bob knows nothing of it",
        "ISM-1294",
        "b.txt",
        "Agreed with Bob",
        "allow_lateral",
    ] {
        assert!(payload.contains(part), "{part}: {payload}");
    }
    let signature = signed["signature"]["signature_b64"].as_str().unwrap();
    let key = &server.state.signing_key;
    assert_eq!(key.sign_bytes(payload.as_bytes()), signature);

    // The next one starts where this one ended.
    let next = send(&server, jo, "d.txt", "Later").await;
    let check = done(&server, kim, "post", "log-check", json!({ "scope": "all" })).await;
    assert_eq!(
        (&check["transfers"], &check["from"]),
        (&json!(1), &over["to"])
    );
    assert_eq!(check["items"][0]["id"], next);
}

#[tokio::test]
async fn nothing_is_shown_above_the_clearance_of_an_auditor() {
    let (server, people) = ready().await;
    let db = server.engine.db();
    let mut kim = db.get_user("kim").unwrap().unwrap();
    kim.classification = "TLP:GREEN".to_string();
    db.put_user(&kim).unwrap();
    let file = json!({
        "policy": "words", "filename": "secret plan.txt", "content": "Project Falcon",
        "classification": "TLP:RED", "target_classification": "TLP:RED",
    });
    let sent = done(&server, &people.eve, "post", "transfer/submit", file).await;
    let id = sent["transfer"]["id"].as_str().unwrap();
    let check = done(
        &server,
        &people.kim,
        "post",
        "log-check",
        json!({ "scope": "all" }),
    )
    .await;
    let item = &check["items"][0];
    assert_eq!(
        (&item["is_above"], &item["transfer"]),
        (&json!(true), &Value::Null)
    );
    assert_eq!(item["not_for_you"], "It is above your clearance");
    assert!(!check.to_string().contains("secret plan"), "{check}");

    let path = format!("log-check/{}", check["id"].as_str().unwrap());
    let judged = json!({ "transfer_id": id, "is_right": true });
    let look = format!("{path}/look");
    assert_eq!(
        call(&server, &people.kim, "post", &look, judged.clone())
            .await
            .0,
        403
    );
    done(&server, &people.ada, "post", &look, judged).await;
    done(
        &server,
        &people.kim,
        "post",
        &format!("{path}/finish"),
        json!({}),
    )
    .await;
    let report = format!("{path}/report");
    assert_eq!(
        call(&server, &people.kim, "get", &report, json!({}))
            .await
            .0,
        403
    );
    done(&server, &people.ada, "get", &report, json!({})).await;
}

/// Somebody who can write to the database does not get away with it.
#[tokio::test]
async fn what_was_changed_behind_the_back_of_gantry_is_found() {
    let (server, people) = ready().await;
    let mut sent = Vec::new();
    for n in 0..7 {
        let word = if n < 3 { "Falcon" } else { "Hello" };
        sent.push(
            send(
                &server,
                &people.jo,
                &format!("{n}.txt"),
                &format!("{word} {n}"),
            )
            .await,
        );
    }
    let db = server.engine.db();
    let change = |id: &str, change: &dyn Fn(&mut Value)| {
        let item = db.get_quarantine_item(id).unwrap().unwrap();
        let mut item = serde_json::to_value(item).unwrap();
        change(&mut item);
        db.put_quarantine_item(&serde_json::from_value(item).unwrap())
            .unwrap();
    };
    let decision =
        |who: &str| json!([{ "reviewer": who, "action": "approve", "justification": "x" }]);
    change(&sent[0], &|item| {
        item["status"] = json!("approved_released")
    });
    change(&sent[1], &|item| {
        item["status"] = json!("approved_released");
        item["approvals"] = decision("ada");
    });
    change(&sent[2], &|item| {
        item["status"] = json!("approved_released");
        item["approvals"] = decision("JO");
    });
    change(&sent[3], &|item| item["sha256"] = json!("ab".repeat(32)));
    change(&sent[4], &|item| {
        item["highest_detected_marking"] = json!("TLP:RED")
    });
    let conn = rusqlite::Connection::open(server.database()).unwrap();
    conn.execute("DELETE FROM transfer_quarantine WHERE id = ?1", [&sent[6]])
        .unwrap();
    let check = done(
        &server,
        &people.kim,
        "post",
        "log-check",
        json!({ "scope": "some" }),
    )
    .await;
    let problems = |id: &str| {
        let items = check["items"].as_array().unwrap();
        items.iter().find(|item| item["id"] == id).unwrap()["problems"].to_string()
    };
    for (n, why) in [
        (0, "left with 0 of 1 approvals"),
        (1, "does not have the decision of ada"),
        (2, "JO approved a transfer of their own"),
        (3, "another file"),
        (4, "It is marked TLP:RED, and went to TLP:CLEAR"),
        (
            6,
            "The record of this transfer is gone. By the audit log, jo sent",
        ),
    ] {
        assert!(
            problems(&sent[n]).contains(why),
            "{n}: {}",
            problems(&sent[n])
        );
    }
    assert_eq!(problems(&sent[5]), "[]");
    assert_eq!(
        (&check["misfits"], &check["transfers"]),
        (&json!(6), &json!(7))
    );
    // What does not fit cannot be waved through.
    let look = format!("log-check/{}/look", check["id"].as_str().unwrap());
    let mut judged = json!({ "transfer_id": sent[6], "is_right": true });
    let (status, why) = call(&server, &people.kim, "post", &look, judged.clone()).await;
    assert_eq!(status, 400, "{why}");
    judged["note"] = json!("Taken out after the restore of a backup");
    done(&server, &people.kim, "post", &look, judged).await;

    // A second check would start where this one ends, so the first has to be finished before. Here,
    // the log itself is changed.
    conn.execute("DELETE FROM log_checks", []).unwrap();
    // Two triggers forbid changes to the log, but whoever has the file can remove them.
    let triggers =
        "SELECT name FROM sqlite_schema WHERE type = 'trigger' AND tbl_name = 'audit_log'";
    let mut found = conn.prepare(triggers).unwrap();
    let names = found.query_map([], |row| row.get::<_, String>(0)).unwrap();
    let names: Vec<String> = names.map(Result::unwrap).collect();
    assert!(!names.is_empty());
    for name in names {
        conn.execute(&format!("DROP TRIGGER \"{name}\""), [])
            .unwrap();
    }
    conn.execute("UPDATE audit_log SET actor = 'nobody' WHERE id = 2", [])
        .unwrap();
    let check = done(
        &server,
        &people.kim,
        "post",
        "log-check",
        json!({ "scope": "all" }),
    )
    .await;
    let why = check["log_problem"].as_str().unwrap();
    assert!(why.contains("tampered at id=2"), "{why}");
}

#[tokio::test]
async fn whatever_way_a_transfer_came_its_record_cannot_vanish() {
    let (server, people) = ready().await;
    let db = server.engine.db();
    let mut eve = db.get_user("eve").unwrap().unwrap();
    eve.classification = "TLP:RED".to_string();
    db.put_user(&eve).unwrap();
    let spoof = "<html><script>alert(1)</script></html>";

    let connector = json!({
        "id": "pull", "name": "Pull", "watch_subdir": "in", "output_subdir": "out",
        "quarantine_subdir": "held", "directional_policy_name": "one-way-low-to-high",
        "classification": "TLP:CLEAR", "target_classification": "TLP:GREEN",
    });
    let path = "transfer/connectors/pull";
    done(&server, &people.ada, "put", path, connector).await;
    let watched = server.database().with_file_name("transfers").join("in");
    std::fs::create_dir_all(&watched).unwrap();
    std::fs::write(watched.join("spoof.pdf"), spoof).unwrap();
    let path = "transfer/connectors/pull/run";
    let run = done(&server, &people.ada, "post", path, json!({})).await;
    assert_eq!(run["quarantined"], 1, "{run}");

    let share = json!({
        "entity_name": "Partner", "folder_label": "in", "mode": "write_only",
        "profile_name": "default", "expires_in_hours": 24, "max_uses": 1,
    });
    let share = done(&server, &people.eve, "post", "shares", share).await;
    let path = format!("public/share/{}/upload", share["token"].as_str().unwrap());
    let file = json!({ "filename": "other.pdf", "content": spoof });
    done(&server, "", "post", &path, file).await;

    let conn = rusqlite::Connection::open(server.database()).unwrap();
    assert_eq!(
        conn.execute("DELETE FROM transfer_quarantine", []).unwrap(),
        2
    );
    let waiting = done(&server, &people.kim, "get", "log-check", json!({})).await;
    assert_eq!(waiting["not_checked"]["transfers"], 2, "{waiting}");
    let start = json!({ "scope": "some" });
    let check = done(&server, &people.kim, "post", "log-check", start).await;
    let id = check["id"].as_str().unwrap().to_string();
    let path = format!("log-check/{id}");
    for (who, other, file) in [
        (&people.ada, "eve", "spoof.pdf"),
        (&people.eve, "ada", "other.pdf"),
    ] {
        let check = done(&server, who, "get", &path, json!({})).await;
        let items = check["items"].as_array().unwrap();
        assert_eq!(items.len(), 2, "{check}");
        let mine: Vec<&Value> = items
            .iter()
            .filter(|item| !item["not_for_you"].is_null())
            .collect();
        assert_eq!(mine.len(), 1, "{other} has to look at one: {check}");
        assert!(mine[0]["problems"][0].as_str().unwrap().contains(file));
        let judged =
            json!({ "transfer_id": mine[0]["id"], "is_right": true, "note": "Nothing to see" });
        let (status, _) = call(&server, who, "post", &format!("{path}/look"), judged).await;
        assert_eq!(status, 403);
    }
    // Somebody without the clearance learns that there is one, and no more.
    let mut kim = db.get_user("kim").unwrap().unwrap();
    kim.classification = "TLP:CLEAR".to_string();
    db.put_user(&kim).unwrap();
    let check = done(&server, &people.kim, "get", &path, json!({})).await;
    assert!(!check.to_string().contains("spoof.pdf"), "{check}");
}
