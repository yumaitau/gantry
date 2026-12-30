//! Somebody sends out many files in a short time. Each of them can be fine, and still the others want to know.

#[path = "support/server.rs"]
mod server;

use std::io::Write as _;

use axum::body::Body;
use axum::http::Request;
use chrono::{Duration, Utc};
use gantry_models::Passage;
use gantry_server::many_files::ManyFilesRule;
use serde_json::{json, Value};
use server::Server;
use tower::ServiceExt;

fn server(holds: bool) -> Server {
    let except = vec!["Exporter".to_string()];
    let rule = ManyFilesRule {
        limit: 5,
        hours: 24,
        holds,
        except,
    };
    let mut server = Server::new();
    server.state = server.state.clone().with_many_files(rule);
    server.app = gantry_server::build_router(server.state.clone());
    server
}

fn person(server: &Server, name: &str, roles: &[&str], marking: &str) -> String {
    let session = server.person(name, false);
    let mut user = server.engine.db().get_user(name).unwrap().unwrap();
    user.classification = marking.into();
    user.roles.extend(roles.iter().map(|it| it.to_string()));
    server.engine.db().put_user(&user).unwrap();
    session
}

async fn call(server: &Server, who: &str, method: &str, path: &str, body: Value) -> (u16, Value) {
    let (status, reply) = server.call(who, method, path, &body).await;
    let reply: Value = serde_json::from_str(&reply).unwrap_or(json!(reply));
    let answer = reply["api_response"].clone();
    (status, if answer.is_null() { reply } else { answer })
}

async fn send(server: &Server, who: &str, name: &str, content: Vec<u8>, to: &str) -> Value {
    let path = format!("/api/v4/transfer/submit?filename={name}&policy=external-exchange&classification=TLP:CLEAR&target_classification={to}&target_domain=Harbour");
    let request = Request::post(path)
        .header("cookie", who)
        .header("content-type", "application/octet-stream");
    let answer = server
        .app
        .clone()
        .oneshot(request.body(Body::from(content)).unwrap())
        .await
        .unwrap();
    let body = axum::body::to_bytes(answer.into_body(), 1 << 20)
        .await
        .unwrap();
    serde_json::from_slice::<Value>(&body).unwrap()["api_response"].clone()
}

fn text(n: usize) -> Vec<u8> {
    format!("Depth at berth {n}: {n} m\n").into_bytes()
}

const LIST: &str = "/api/v4/look-back/many-files";

#[tokio::test]
async fn many_files_from_one_person_are_told_once_and_somebody_else_looks_into_it() {
    let server = server(false);
    let maya = person(&server, "maya", &["approver"], "TLP:RED");
    let tom = person(&server, "tom", &["approver"], "TLP:CLEAR");
    let lee = person(&server, "lee", &[], "TLP:CLEAR");
    for n in 0..4 {
        send(&server, &maya, &format!("{n}.txt"), text(n), "TLP:CLEAR").await;
    }
    // The same again is no other file.
    send(&server, &maya, "again.txt", text(1), "TLP:CLEAR").await;
    let look = || gantry_server::many_files::look(&server.state).unwrap();
    assert!(look().is_empty(), "four are fine");
    send(&server, &maya, "5.txt", text(5), "TLP:CLEAR").await;
    assert_eq!(look(), ["maya"]);
    assert!(look().is_empty(), "each is told once");
    // One that this reviewer is not cleared for.
    let more = Passage {
        at: Utc::now(),
        channel: "share".into(),
        sha256: "ab".repeat(32),
        clean_sha256: None,
        name: "red.txt".into(),
        sender: "Maya".into(),
        receiver: "Pilots".into(),
        classification: "TLP:RED".into(),
        transfer_id: None,
    };
    server.engine.db().add_passage(&more).unwrap();
    look();

    assert_eq!(call(&server, &lee, "get", LIST, Value::Null).await.0, 403);
    let (_, found) = call(&server, &tom, "get", LIST, Value::Null).await;
    let entry = &found["items"][0];
    assert_eq!(
        (&entry["username"], &entry["files"]),
        (&json!("maya"), &json!(6)),
        "{found}"
    );
    let (_, waits) = call(
        &server,
        &tom,
        "get",
        "/api/v4/transfer/waiting",
        Value::Null,
    )
    .await;
    assert_eq!(waits["many_files"], 1);
    let one = format!("{LIST}/{}", entry["id"]);
    let (_, sent) = call(&server, &tom, "get", &one, Value::Null).await;
    assert_eq!(
        (
            sent["passages"].as_array().unwrap().len(),
            &sent["withheld"]
        ),
        (6, &json!(1)),
        "{sent}"
    );
    assert!(!sent.to_string().contains("red.txt"));

    let ok = json!({ "note": "End of the project" });
    assert_eq!(
        call(&server, &maya, "post", &one, ok.clone()).await.0,
        403,
        "her own"
    );
    assert_eq!(
        call(&server, &tom, "post", &one, json!({ "note": " " }))
            .await
            .0,
        400
    );
    assert_eq!(call(&server, &tom, "post", &one, ok.clone()).await.0, 200);
    assert_eq!(call(&server, &tom, "post", &one, ok).await.0, 409);
    assert!(look().is_empty(), "counting begins again");
    for n in 10..15 {
        send(&server, &maya, &format!("{n}.txt"), text(n), "TLP:CLEAR").await;
    }
    assert_eq!(look(), ["maya"]);
    let (log, _) = server
        .engine
        .db()
        .list_audit_logs(9, 0, Some("transfer.many_files*"))
        .unwrap();
    let actions: Vec<_> = log.iter().map(|it| it.action.as_str()).collect();
    assert_eq!(
        actions,
        [
            "transfer.many_files",
            "transfer.many_files.review",
            "transfer.many_files"
        ]
    );
}

#[tokio::test]
async fn an_archive_counts_as_its_files_and_what_comes_in_or_from_a_program_not_at_all() {
    let server = server(false);
    let zip = |names: &[&str]| {
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (n, name) in names.iter().enumerate() {
            zip.start_file(*name, zip::write::SimpleFileOptions::default())
                .unwrap();
            zip.write_all(&text(n)).unwrap();
        }
        zip.finish().unwrap().into_inner()
    };
    let db = server.engine.db();
    let look = || gantry_server::many_files::look(&server.state).unwrap();
    let note = |who: &str, file: &[u8], days: i64| {
        let sha256 = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(file));
        let inside = gantry_core::checks::Question::FilesWithin {
            name: "a.zip".into(),
        };
        let Ok((gantry_core::checks::Answer::Files(inside), _)) = inside.answer(file) else {
            panic!("no list");
        };
        db.note_contents(&sha256, &inside).unwrap();
        let passage = Passage {
            at: Utc::now() - Duration::days(days),
            channel: "share".into(),
            sha256,
            clean_sha256: None,
            name: "a.zip".into(),
            sender: who.into(),
            receiver: "Pilots".into(),
            classification: "TLP:CLEAR".into(),
            transfer_id: None,
        };
        db.add_passage(&passage).unwrap();
    };
    for name in ["ann", "ben", "cai", "exporter", "eve"] {
        person(&server, name, &[], "TLP:CLEAR");
    }
    // A document is one file, whatever it is made of.
    note(
        "ann",
        &zip(&[
            "[Content_Types].xml",
            "word/document.xml",
            "word/styles.xml",
            "word/media/1.png",
            "word/media/2.png",
            "docProps/app.xml",
        ]),
        0,
    );
    // An archive in an archive does not hide them. Mails are on record under the address.
    let inner = zip(&["1.dwg", "2.dwg", "3.dwg", "4.dwg", "5.dwg"]);
    let mut outer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    outer
        .start_file("inner.zip", zip::write::SimpleFileOptions::default())
        .unwrap();
    outer.write_all(&inner).unwrap();
    note("ben@example.test", &outer.finish().unwrap().into_inner(), 0);
    note("cai", &inner, 2);
    note("exporter", &inner, 0);
    assert_eq!(look(), ["ben"]);
    // What comes in is no loss.
    let eve = server
        .engine
        .db()
        .create_session("eve", 3600)
        .unwrap()
        .token;
    for n in 0..6 {
        let sent = send(
            &server,
            &format!("gantry_session={eve}"),
            &format!("{n}.txt"),
            text(n),
            "TLP:AMBER",
        )
        .await;
        assert_eq!(sent["transfer"]["direction"], "low_to_high", "{sent}");
    }
    assert!(look().is_empty());
}

#[tokio::test]
async fn further_files_wait_if_the_rule_says_so() {
    let server = server(true);
    let maya = person(&server, "maya", &["approver"], "TLP:RED");
    let tom = person(&server, "tom", &["approver"], "TLP:RED");
    for n in 0..5 {
        assert_eq!(
            send(&server, &maya, &format!("{n}.txt"), text(n), "TLP:CLEAR").await["released"],
            true
        );
    }
    let next = send(&server, &maya, "6.txt", text(6), "TLP:CLEAR").await;
    assert_eq!(
        (&next["released"], &next["transfer"]["status"]),
        (&json!(false), &json!("pending_review")),
        "{next}"
    );
    assert!(
        next["transfer"]["reason_details"]
            .to_string()
            .contains("sent out 5 files in 24 hours"),
        "{next}"
    );
    assert_eq!(next["transfer"]["who_can_release"], "approver");
    // Nor does she get around it with a link.
    let sha256 = &next["transfer"]["sha256"];
    let link = json!({ "entity_name": "Pilots", "mode": "read_only", "file_sha256": sha256, "classification": "TLP:CLEAR" });
    let (status, why) = call(&server, &maya, "post", "/api/v4/shares", link).await;
    assert_eq!(status, 403);
    assert!(
        why.to_string().contains("sent out 5 files in 24 hours"),
        "{why}"
    );
    // Nobody else has to wait because of her.
    assert_eq!(
        send(&server, &tom, "7.txt", text(7), "TLP:CLEAR").await["released"],
        true
    );
    gantry_server::many_files::look(&server.state).unwrap();
    let (_, found) = call(&server, &tom, "get", LIST, Value::Null).await;
    let one = format!("{LIST}/{}", found["items"][0]["id"]);
    assert_eq!(
        call(&server, &tom, "post", &one, json!({ "note": "Agreed" }))
            .await
            .0,
        200
    );
    assert_eq!(
        send(&server, &maya, "8.txt", text(8), "TLP:CLEAR").await["released"],
        true
    );
}

/// Before, the hold ended by itself when the files were a day old.
#[tokio::test]
async fn further_files_wait_until_somebody_has_looked_however_long_that_takes() {
    let server = server(true);
    let omar = person(&server, "omar", &[], "TLP:RED");
    let kim = person(&server, "kim", &["approver"], "TLP:RED");
    let week_ago = chrono::Utc::now() - chrono::Duration::days(7);
    let id = server
        .engine
        .db()
        .note_many_files("omar", week_ago, 400)
        .unwrap()
        .unwrap();
    let sent = send(&server, &omar, "one.txt", b"One".to_vec(), "TLP:CLEAR").await;
    assert_eq!(sent["transfer"]["status"], "pending_review", "{sent}");
    let path = format!("/api/v4/look-back/many-files/{id}");
    let (status, _) = call(
        &server,
        &kim,
        "post",
        &path,
        json!({ "note": "End of the project" }),
    )
    .await;
    assert_eq!(status, 200);
    let sent = send(&server, &omar, "two.txt", b"Two".to_vec(), "TLP:CLEAR").await;
    assert_eq!(sent["transfer"]["status"], "approved_released", "{sent}");
}
