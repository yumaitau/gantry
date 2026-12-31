//! An antivirus for tests that speaks as `clamd` does.

use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

// Not every test needs all of them.
#[allow(dead_code)]
pub const NOTHING: &[u8] = b"stream: OK\0";
#[allow(dead_code)]
pub const MALWARE: &[u8] = b"stream: Test.Malware FOUND\0";
#[allow(dead_code)]
pub const FAILS: &[u8] = b"stream: Can't allocate memory ERROR\0";

/// Says about each file what `answer` returns, and hangs up if that is nothing. Returns its address.
pub async fn antivirus(answer: impl Fn(&[u8]) -> &'static [u8] + Send + Sync + 'static) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let answer = Arc::new(answer);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let answer = answer.clone();
            tokio::spawn(async move {
                let mut command = Vec::new();
                while !command.ends_with(b"\0") {
                    let Ok(byte) = stream.read_u8().await else {
                        return;
                    };
                    command.push(byte);
                }
                let said: &[u8] = match command.as_slice() {
                    b"zPING\0" => b"PONG\0",
                    b"zINSTREAM\0" => {
                        let mut file = Vec::new();
                        while let Ok(length @ 1..) = stream.read_u32().await {
                            let mut piece = vec![0; length as usize];
                            stream.read_exact(&mut piece).await.unwrap();
                            file.extend(piece);
                        }
                        answer(&file)
                    }
                    _ => b"ClamAV 1.4.3/27800/Thu Dec 31 08:00:00 2026\0",
                };
                let _ = stream.write_all(said).await;
            });
        }
    });
    address
}
