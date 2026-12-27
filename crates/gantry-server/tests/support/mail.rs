//! A mail server for tests.

use std::sync::{Arc, Mutex};

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

/// A mail server that keeps what it gets: who it is for, and the message.
pub async fn mail_server() -> (String, Arc<Mutex<Vec<(String, String)>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let kept = Arc::new(Mutex::new(Vec::new()));
    let mails = kept.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let mails = mails.clone();
            tokio::spawn(async move {
                let mut stream = BufReader::new(stream);
                stream.write_all(b"220 ready\r\n").await.unwrap();
                let (mut to, mut text, mut in_data) = (String::new(), String::new(), false);
                let mut line = String::new();
                while stream.read_line(&mut line).await.is_ok_and(|n| n > 0) {
                    let reply = match line.trim_end() {
                        "." if in_data => {
                            in_data = false;
                            let mail = (to.clone(), std::mem::take(&mut text));
                            mails.lock().unwrap().push(mail);
                            "250 kept\r\n"
                        }
                        _ if in_data => {
                            text.push_str(&line);
                            ""
                        }
                        "DATA" => {
                            in_data = true;
                            "354 go on\r\n"
                        }
                        said => {
                            if let Some(receiver) = said.strip_prefix("RCPT TO:") {
                                to = receiver.trim_matches(['<', '>']).to_string();
                            }
                            "250 fine\r\n"
                        }
                    };
                    line.clear();
                    stream.write_all(reply.as_bytes()).await.unwrap();
                }
            });
        }
    });
    (addr, kept)
}
