//! What external workers send back belongs to the submission that they worked on.

#[path = "support/server.rs"]
mod server;

use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request};
use gantry_models::{Submission, SubmissionParams};
use serde_json::{json, Value};
use server::Server;
use sha2::{Digest, Sha256};
use tower::ServiceExt;

/// A worker with the API key of an administrator.
struct Worker<'a> {
    server: &'a Server,
    key: String,
}

impl Worker<'_> {
    async fn new(server: &Server, timeout: u64) -> Worker<'_> {
        let admin = server.person("ada", true);
        let body = json!({ "name": "worker", "acl": ["R", "W", "E"] });
        let (status, reply) = server
            .call(&admin, "post", "/api/v4/auth/apikey", &body)
            .await;
        assert_eq!(status, 200, "{reply}");
        let reply: Value = serde_json::from_str(&reply).unwrap();
        let key = reply["api_response"]["apikey"]
            .as_str()
            .unwrap()
            .to_string();
        let worker = Worker { server, key };
        let spec = json!({
            "name": "Unpacker", "version": "1", "description": "", "category": "Static Analysis",
            "stage": "CORE", "enabled": true, "accepts": "text/.*", "timeout": timeout,
        });
        let body = serde_json::to_vec(&spec).unwrap();
        let (status, reply) = worker.send("PUT", "register", None, body).await;
        assert_eq!(status, 200, "{reply}");
        worker
    }

    async fn send(
        &self,
        method: &str,
        path: &str,
        task: Option<&str>,
        body: Vec<u8>,
    ) -> (u16, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("/api/v1/service/{path}"))
            .header(header::AUTHORIZATION, format!("Bearer {}", self.key))
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(task) = task {
            request = request.header("x-task-id", task);
        }
        let request = request.body(Body::from(body)).unwrap();
        let response = self.server.app.clone().oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    async fn task(&self) -> Value {
        let (_, reply) = self
            .send("GET", "task?service=Unpacker&timeout=20", None, vec![])
            .await;
        let task = reply["api_response"].clone();
        assert!(task.is_object(), "{reply}");
        task
    }

    async fn upload(&self, content: &str, task: Option<&str>) -> (u16, Value) {
        let path = format!("file/{}", sha256(content));
        self.send("PUT", &path, task, content.into()).await
    }

    async fn finish(&self, task: &Value, found: &str) -> (u16, Value) {
        let extracted =
            json!([{ "name": "found.bin", "sha256": sha256(found), "description": "" }]);
        let result = json!({
            "task_id": task["task_id"], "service_name": "Unpacker", "extracted": extracted,
        });
        let result = serde_json::to_vec(&result).unwrap();
        self.send("POST", "task", None, result).await
    }
}

/// The server keeps the active tasks for the whole process.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn sha256(content: &str) -> String {
    hex::encode(Sha256::digest(content))
}

/// Submits a file that nothing but the worker looks at.
async fn submit(server: &Server, content: &str, marking: &str) -> Submission {
    let params: SubmissionParams = serde_json::from_value(json!({
        "classification": marking, "ttl": 90, "services": { "selected": ["Unpacker"] },
    }))
    .unwrap();
    let content = content.as_bytes().to_vec();
    let done = server.engine.submit_bytes(content, "a.txt", params, "ada");
    done.await.unwrap()
}

async fn finished(server: &Server, submission: &Submission) -> Submission {
    for _ in 0..600 {
        let now = server.engine.db().get_submission(&submission.sid);
        let now = now.unwrap().unwrap();
        if now.times.completed.is_some() {
            return now;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("it does not finish");
}

#[tokio::test]
async fn an_unpacked_file_is_marked_like_the_one_that_it_comes_from() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let server = Server::new();
    let worker = Worker::new(&server, 60).await;
    let submission = submit(&server, "plans of the site", "TLP:AMBER").await;
    let task = worker.task().await;
    // It must not be marked like the file of another task.
    let (status, reply) = worker.upload("\x01the plans", None).await;
    assert_eq!(status, 400, "{reply}");
    assert!(reply["api_error_message"]
        .as_str()
        .unwrap()
        .contains("X-Task-Id"));
    let (status, reply) = worker
        .upload("\x01the plans", task["task_id"].as_str())
        .await;
    assert_eq!(status, 200, "{reply}");
    let marking = || {
        let file = server.engine.db().get_file(&sha256("\x01the plans"));
        file.unwrap().unwrap()
    };
    assert_eq!(
        marking().classification,
        "TLP:AMBER",
        "before the result is there"
    );
    let person = server.person("bo", false);
    let file = format!("/api/v4/file/download/{}", sha256("\x01the plans"));
    let (status, _) = server.call(&person, "get", &file, &Value::Null).await;
    assert_eq!(status, 404);

    let (status, reply) = worker.finish(&task, "\x01the plans").await;
    assert_eq!(status, 200, "{reply}");
    finished(&server, &submission).await;
    assert_eq!(marking().classification, "TLP:AMBER");
    let (file, all) = (marking().expiry_ts.unwrap(), submission.expiry_ts.unwrap());
    assert!(all > chrono::Utc::now() + chrono::Duration::days(80));
    assert_eq!(file, all, "it is kept as long");
}

/// The submitter must not learn about the other marking, but the file has to be looked at.
#[tokio::test]
async fn an_unpacked_file_that_somebody_else_marked_higher_is_analysed_too() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let server = Server::new();
    let worker = Worker::new(&server, 60).await;
    let found = "\x01the same content";
    let now = chrono::Utc::now();
    let info = json!({
        "sha256": sha256(found), "md5": "", "sha1": "", "size": found.len(), "type": "unknown",
        "classification": "TLP:RED", "seen_first": now, "seen_last": now,
    });
    let db = server.engine.db();
    db.put_file(&serde_json::from_value(info).unwrap()).unwrap();

    let submission = submit(&server, "a letter", "TLP:CLEAR").await;
    let task = worker.task().await;
    let id = task["task_id"].as_str();
    let (status, reply) = worker.finish(&task, found).await;
    assert_eq!(status, 400, "it is not there yet: {reply}");
    assert_eq!(worker.upload(found, id).await.0, 200);
    let (status, reply) = worker.finish(&task, found).await;
    assert_eq!(status, 200, "{reply}");
    let done = finished(&server, &submission).await;
    let files = db.get_submission_tree_edges(&done.sid).unwrap();
    assert!(
        files.iter().any(|it| it.sha256 == sha256(found)),
        "{files:?}"
    );
    let still = db.get_file(&sha256(found)).unwrap().unwrap();
    assert_eq!(still.classification, "TLP:RED");
}

#[tokio::test]
async fn uploads_and_downloads_belong_to_a_task_that_somebody_waits_for() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let server = Server::new();
    let worker = Worker::new(&server, 5).await;
    let first = submit(&server, "one", "TLP:CLEAR").await;
    let one = worker.task().await;
    let second = submit(&server, "two", "TLP:CLEAR").await;
    let two = worker.task().await;
    assert_eq!(
        worker.upload("\x01found", two["task_id"].as_str()).await.0,
        200
    );
    let file = format!("file/{}", sha256("one"));
    let get = async || {
        worker
            .send("GET", &file, one["task_id"].as_str(), vec![])
            .await
            .0
    };
    assert_eq!(get().await, 200);

    // Nobody answers in time.
    finished(&server, &first).await;
    finished(&server, &second).await;
    assert_eq!(get().await, 403);
    let (status, reply) = worker.finish(&two, "\x01found").await;
    assert_eq!(status, 200, "{reply}");
    assert_eq!(reply["api_response"]["accepted"], false, "too late");
}

/// Somebody marked the same file higher before. That is not for this submitter to know.
#[tokio::test]
async fn an_unpacked_file_is_marked_as_in_this_submission() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let server = Server::new();
    let worker = Worker::new(&server, 60).await;
    let info = json!({
        "sha256": sha256("a known letter"), "md5": "", "sha1": "", "size": 14, "type": "text/plain",
        "classification": "TLP:RED", "seen_first": chrono::Utc::now(), "seen_last": chrono::Utc::now(),
    });
    let db = server.engine.db();
    db.put_file(&serde_json::from_value(info).unwrap()).unwrap();
    server.person("bo", false);
    let params = serde_json::from_value(json!({
        "classification": "TLP:CLEAR", "services": { "selected": ["Unpacker"] },
    }));
    let content = b"a known letter".to_vec();
    let submission = server
        .engine
        .submit_bytes(content, "a.txt", params.unwrap(), "bo")
        .await
        .unwrap();
    let task = worker.task().await;
    let (status, reply) = worker
        .upload("\x01its seal", task["task_id"].as_str())
        .await;
    assert_eq!(status, 200, "{reply}");
    assert_eq!(worker.finish(&task, "\x01its seal").await.0, 200);
    finished(&server, &submission).await;
    let file = db.get_file(&sha256("\x01its seal")).unwrap().unwrap();
    assert_eq!(file.classification, "TLP:CLEAR");
}
