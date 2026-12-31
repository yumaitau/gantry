//! What goes through ICAP is the copy that Gantry wrote, also if nothing had to be taken out of the file.

use std::sync::Arc;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use gantry_core::GantryEngine;
use gantry_markings::ClassificationEngine;
use gantry_server::{serve_icap, IcapMetrics};
use gantry_store::Storage;
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Stands for bytes that some reader stumbles over, and that no rule knows.
const ODD: &str = "%odd-bytes-between-two-objects";

async fn start() -> (String, TempDir) {
    let dir = TempDir::new().unwrap();
    let storage = Storage::open(dir.path(), ClassificationEngine::default()).unwrap();
    let engine = GantryEngine::with_defaults(storage);
    engine.bootstrap().unwrap();
    // These tests are about something else than the antivirus.
    let nobody = gantry_store::WithoutAntivirus::new("test", "no antivirus here");
    engine.db().set_without_antivirus(Some(&nobody)).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let metrics = Arc::new(IcapMetrics::new());
    let policy = "default".to_string();
    tokio::spawn(serve_icap(
        listener,
        engine,
        metrics,
        policy,
        std::future::pending(),
    ));
    (addr, dir)
}

/// The answer to a client that would take a 204.
async fn raw_exchange(addr: &str, method: &str, req: &str, res: &str, body: &[u8]) -> Vec<u8> {
    let (at, both) = (req.len(), req.len() + res.len());
    let parts = match res {
        "" => format!("req-hdr=0, req-body={at}"),
        _ => format!("req-hdr=0, res-hdr={at}, res-body={both}"),
    };
    let start = format!(
        "{method} icap://{addr}/{} ICAP/1.0\r\nHost: {addr}\r\nAllow: 204\r\nEncapsulated: {parts}\r\n\r\n{req}{res}{:x}\r\n",
        method.to_lowercase(),
        body.len()
    );
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let frame = [start.as_bytes(), body, b"\r\n0\r\n\r\n"].concat();
    stream.write_all(&frame).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut out = Vec::new();
    stream.read_to_end(&mut out).await.unwrap();
    out
}

async fn exchange(addr: &str, method: &str, req: &str, res: &str, body: &[u8]) -> String {
    let answer = raw_exchange(addr, method, req, res, body).await;
    String::from_utf8_lossy(&answer).into_owned()
}

/// The hash of the PDF in an answer. It comes in one piece, after a line with its length.
fn hash_of_pdf(answer: &[u8]) -> String {
    let start = answer.windows(5).position(|w| w == b"%PDF-").unwrap();
    let line = answer[..start - 2].rsplit(|&b| b == b'\n').next().unwrap();
    let length = usize::from_str_radix(std::str::from_utf8(line).unwrap(), 16).unwrap();
    hex::encode(Sha256::digest(&answer[start..start + length]))
}

async fn download(addr: &str, name: &str, headers: &str, body: &[u8]) -> String {
    let req = format!("GET /{name} HTTP/1.1\r\nHost: files.example.invalid\r\n\r\n");
    let res = format!(
        "HTTP/1.1 200 OK\r\n{headers}Content-Length: {}\r\n\r\n",
        body.len()
    );
    exchange(addr, "RESPMOD", &req, &res, body).await
}

async fn upload(addr: &str, headers: &str, body: &[u8]) -> String {
    let req = format!(
        "POST /in HTTP/1.1\r\nHost: files.example.invalid\r\n{headers}Content-Length: {}\r\n\r\n",
        body.len()
    );
    exchange(addr, "REQMOD", &req, "", body).await
}

fn pdf() -> Vec<u8> {
    let text = "BT /F1 12 Tf 72 720 Td (Minutes of the meeting) Tj ET";
    let objects = [
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R \
         /Resources << /Font << /F1 5 0 R >> >> >>"
            .to_string(),
        format!("<< /Length {} >>\nstream\n{text}\nendstream", text.len()),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_string(),
    ];
    let mut out = "%PDF-1.7\n".to_string();
    let mut table = "0000000000 65535 f \n".to_string();
    for (n, object) in objects.iter().enumerate() {
        table += &format!("{:010} 00000 n \n", out.len());
        out += &format!("{} 0 obj\n{object}\nendobj\n{ODD}\n", n + 1);
    }
    let at = out.len();
    out +=
        &format!("xref\n0 6\n{table}trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{at}\n%%EOF\n");
    out.into_bytes()
}

#[tokio::test]
async fn a_download_is_the_copy_that_gantry_wrote() {
    let (addr, _dir) = start().await;
    let headers = "Content-Type: application/pdf\r\nContent-MD5: AAAA\r\nDigest: sha-256=AAAA\r\nX-Kept: yes\r\n";
    let answer = download(&addr, "minutes.pdf", headers, &pdf()).await;
    assert!(answer.starts_with("ICAP/1.0 200 OK"), "{answer}");
    assert!(answer.contains("X-Gantry-CDR-Outcome: clean"), "{answer}");
    assert!(
        answer.contains("%PDF-") && answer.contains("X-Kept: yes"),
        "{answer}"
    );
    assert!(!answer.contains(ODD), "the original went through: {answer}");
    // They were of the original.
    assert!(
        !answer.contains("sha-256=") && !answer.contains("Content-MD5"),
        "{answer}"
    );

    let text = download(
        &addr,
        "a.txt",
        "Content-Type: text/plain\r\n",
        b"Nothing to write anew",
    )
    .await;
    assert!(text.starts_with("ICAP/1.0 204"), "{text}");
}

#[tokio::test]
async fn the_record_is_about_what_was_delivered() {
    let (addr, dir) = start().await;
    let pdf = pdf();
    let req = "GET /minutes.pdf HTTP/1.1\r\nHost: files.example.invalid\r\n\r\n";
    let res = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\nContent-Length: {}\r\n\r\n",
        pdf.len()
    );
    let answer = raw_exchange(&addr, "RESPMOD", req, &res, &pdf).await;
    let data = rusqlite::Connection::open(dir.path().join("gantry.db")).unwrap();
    let noted: (String, Option<String>) = data
        .query_row("SELECT sha256, clean_sha256 FROM passages", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .unwrap();
    let original = hex::encode(Sha256::digest(&pdf));
    assert_eq!(noted, (original, Some(hash_of_pdf(&answer))));

    // What somebody typed is no file.
    let answer = upload(
        &addr,
        "Content-Type: application/json\r\n",
        b"{\"a\":\"b\"}",
    )
    .await;
    assert!(answer.starts_with("ICAP/1.0 204"), "{answer}");
    let all: i64 = data
        .query_row("SELECT COUNT(*) FROM passages", [], |row| row.get(0))
        .unwrap();
    assert_eq!(all, 1);
}

#[tokio::test]
async fn an_upload_is_the_copy_that_gantry_wrote() {
    let (addr, _dir) = start().await;
    let answer = upload(&addr, "Content-Type: application/pdf\r\n", &pdf()).await;
    assert!(
        answer.contains("X-Gantry-CDR-Outcome: clean") && !answer.contains(ODD),
        "{answer}"
    );

    let form = [
        b"--B\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nas agreed\r\n--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"minutes.pdf\"\r\nContent-Type: application/pdf\r\n\r\n".as_slice(),
        &pdf(),
        b"\r\n--B--\r\n",
    ]
    .concat();
    let answer = upload(
        &addr,
        "Content-Type: multipart/form-data; boundary=B\r\n",
        &form,
    )
    .await;
    assert!(answer.starts_with("ICAP/1.0 200 OK"), "{answer}");
    assert!(answer.contains("X-Gantry-CDR-Outcome: clean"), "{answer}");
    assert!(
        answer.contains("as agreed") && answer.contains("%PDF-"),
        "{answer}"
    );
    assert!(!answer.contains(ODD), "the original went through: {answer}");
}

#[tokio::test]
async fn a_file_that_cannot_be_replaced_in_its_text_is_refused() {
    let (addr, _dir) = start().await;
    let json = "Content-Type: application/json\r\n";
    let body = format!(
        r#"{{"name":"minutes.pdf","data":"{}"}}"#,
        STANDARD.encode(pdf())
    );
    let answer = upload(&addr, json, body.as_bytes()).await;
    assert!(
        answer.contains("X-Gantry-CDR-Outcome: disallowed"),
        "{answer}"
    );
    for fine in [
        r#"{"name":"minutes","n":1}"#,
        r#"{"text":"<b>as agreed</b>"}"#,
    ] {
        let answer = upload(&addr, json, fine.as_bytes()).await;
        assert!(answer.starts_with("ICAP/1.0 204"), "{fine}: {answer}");
    }
}

#[tokio::test]
async fn an_upload_that_can_be_read_in_two_ways_is_refused() {
    let (addr, _dir) = start().await;
    let part =
        "Content-Disposition: form-data; name=\"f\"; filename=\"run.bat\"\r\n\r\necho gantry\r\n";
    let body = format!(
        "--A\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n--B\r\n{part}--B--\r\n--A--\r\n"
    );
    let form = "Content-Type: multipart/form-data";
    for headers in [
        format!("{form}; boundary=A\r\n{form}; boundary=B\r\n"),
        format!("{form}; boundary=A; boundary=B\r\n"),
        format!("{form}; boundary=A; boundary*=utf-8''B\r\n"),
        format!("{form}; boundary=\"A;boundary=B\"\r\n"),
        format!("{form}; boundary=A;\r\n boundary=B\r\n"),
        format!("{form}; boundary='A'\r\n"),
        format!("{form}; boundary=A,B\r\n"),
        format!("{form}; boundary=\"A \"\r\n"),
        format!("{form}; boundary=\"A\\\"B\"\r\n"),
    ] {
        let answer = upload(&addr, &headers, body.as_bytes()).await;
        assert!(
            answer.contains("X-Gantry-CDR-Outcome: disallowed"),
            "{headers}: {answer}"
        );
    }
}
