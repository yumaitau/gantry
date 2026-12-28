//! What several people do at the same time is all kept.

#[path = "support/server.rs"]
mod server;

use std::sync::Arc;

use gantry_models::SubmissionParams;
use serde_json::{json, Value};
use server::Server;

const PEOPLE: usize = 8;

/// All of them do the same at once.
async fn all_at_once(server: &Arc<Server>, people: &[String], path: &str, body: &Value) {
    let start = Arc::new(tokio::sync::Barrier::new(people.len()));
    let mut going = Vec::new();
    for who in people {
        let (server, start) = (Arc::clone(server), Arc::clone(&start));
        let (who, path, body) = (who.clone(), path.to_string(), body.clone());
        going.push(tokio::spawn(async move {
            start.wait().await;
            let (status, reply) = server.call(&who, "post", &path, &body).await;
            assert_eq!(status, 200, "{reply}");
        }));
    }
    for one in going {
        one.await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn every_vote_on_a_submission_counts() {
    let server = Arc::new(Server::new());
    let people: Vec<_> = (0..PEOPLE)
        .map(|n| server.person(&format!("p{n}"), true))
        .collect();
    let params = SubmissionParams {
        generate_alert: true,
        ..Default::default()
    };
    let content = b"a note".to_vec();
    let submission = server
        .engine
        .submit_and_wait(content, "note.txt", params, "p0")
        .await
        .unwrap();
    let db = server.engine.db();
    for round in 0..10 {
        let verdict = ["malicious", "non_malicious"][round % 2];
        let path = format!("/api/v4/alert/verdict/{}/{verdict}", submission.sid);
        all_at_once(&server, &people, &path, &Value::Null).await;
        let votes = db.get_submission(&submission.sid).unwrap().unwrap();
        let votes = votes.verdict_votes;
        let votes = [votes.malicious.len(), votes.non_malicious.len()];
        let expected = [[PEOPLE, 0], [0, PEOPLE]][round % 2];
        assert_eq!(votes, expected, "round {round}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn every_note_on_a_finding_is_kept() {
    let server = Arc::new(Server::new());
    let people: Vec<_> = (0..PEOPLE)
        .map(|n| server.person(&format!("p{n}"), true))
        .collect();
    let finding = json!({
        "id": "lb-1", "outer_sha256": "a".repeat(64), "outer_name": "a.zip", "sha256": "b".repeat(64),
        "name": "b.exe", "reason": { "kind": "badlist", "reference": "x" }, "why": "",
        "found_at": chrono::Utc::now(), "classification": "TLP:CLEAR",
    });
    let finding = serde_json::from_value(finding).unwrap();
    let db = server.engine.db();
    db.add_look_back_finding(&finding).unwrap();
    for round in 1..=10 {
        let body = json!({ "is_closed": round % 2 == 1, "note": "I called them." });
        all_at_once(&server, &people, "/api/v4/look-back/lb-1", &body).await;
        let finding = db.get_look_back_finding("lb-1").unwrap().unwrap();
        assert_eq!(finding.reviews.len(), round * PEOPLE);
    }
}
