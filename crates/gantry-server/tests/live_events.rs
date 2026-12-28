//! The live progress of a submission.

#[path = "support/server.rs"]
mod server;

use std::time::Duration;

use gantry_models::{Submission, SubmissionState};
use serde_json::json;
use server::Server;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Opens the stream, and reads until `wanted` has come or nothing comes any more.
async fn read_until(stream: &mut TcpStream, wanted: &str) -> String {
    let mut got = Vec::new();
    let mut piece = [0; 4096];
    let reading = async {
        while let Ok(size @ 1..) = stream.read(&mut piece).await {
            got.extend_from_slice(&piece[..size]);
            if String::from_utf8_lossy(&got).contains(wanted) {
                break;
            }
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(15), reading).await;
    String::from_utf8_lossy(&got).into_owned()
}

#[tokio::test]
async fn whoever_missed_the_last_event_still_learns_that_it_is_complete() {
    let server = Server::new();
    let cookie = server.person("alice", true);
    let submitted: Submission = serde_json::from_value(json!({
        "sid": "sub-1", "state": "submitted", "classification": "TLP:CLEAR", "files": [],
        "params": {}, "submitter": "alice",
        "times": { "submitted": chrono::Utc::now() },
    }))
    .unwrap();
    let db = server.engine.db();
    db.put_submission(&submitted).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = server.app.clone();
    tokio::spawn(async move { axum::serve(listener, app).await });
    let mut stream = TcpStream::connect(address).await.unwrap();
    let ask = format!(
        "GET /api/v4/ws/submission/sub-1 HTTP/1.1\r\nHost: {address}\r\nConnection: Upgrade\r\n\
         Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nCookie: {cookie}\r\n\r\n"
    );
    stream.write_all(ask.as_bytes()).await.unwrap();
    let start = read_until(&mut stream, "sub-1").await;
    assert!(start.starts_with("HTTP/1.1 101"), "{start}");

    // Without an event, as it is for somebody who fell too far behind.
    let mut completed = submitted;
    completed.state = SubmissionState::Completed;
    db.put_submission(&completed).unwrap();
    let end = read_until(&mut stream, "\"state\":\"completed\"").await;
    assert!(end.contains("\"state\":\"completed\""), "{end}");
}
