//! A file that would fill the memory of the server, or keep it busy, is stopped where it cannot do harm, and held.

use std::io::Write;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use flate2::{write::ZlibEncoder, Compression};
use serde_json::{json, Value};
use tempfile::TempDir;

/// The real program, because the tests cannot start themselves as a worker.
struct Gantry {
    program: Child,
    base: String,
    http: reqwest::Client,
    /// Of what is sent, and of where it goes.
    marking: &'static str,
    _data: TempDir,
}

impl Drop for Gantry {
    fn drop(&mut self) {
        let _ = self.program.kill();
        let _ = self.program.wait();
    }
}

impl Gantry {
    async fn start(seconds: u64) -> Self {
        let seconds = seconds.to_string();
        Self::start_with(&[("GANTRY_CHECK_SECONDS", &seconds)], "TLP:CLEAR").await
    }

    async fn start_with(settings: &[(&str, &str)], marking: &'static str) -> Self {
        let data = TempDir::new().unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = port.local_addr().unwrap().to_string();
        drop(port);
        let program = Command::new(env!("CARGO_BIN_EXE_gantry"))
            .args(["--no-auth", "--bind", &address, "--data-dir"])
            .arg(data.path())
            .envs(settings.iter().copied())
            .env("GANTRY_API_RATE_LIMIT_RPM", "0")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let gantry = Self {
            program,
            base: format!("http://{address}"),
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            marking,
            _data: data,
        };
        for _ in 0..240 {
            if gantry.is_well().await {
                // These tests are about something else than the antivirus.
                let path = format!("{}/api/v4/system/without-antivirus", gantry.base);
                let body = json!({ "accept": true, "why": "a test without one" });
                let answer = gantry.http.put(path).json(&body).send().await.unwrap();
                assert!(answer.status().is_success(), "{answer:?}");
                return gantry;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        panic!("it does not start");
    }

    async fn is_well(&self) -> bool {
        let answer = self.http.get(format!("{}/readyz", self.base));
        let answer = answer.timeout(Duration::from_secs(10)).send().await;
        answer.is_ok_and(|answer| answer.status().is_success())
    }

    async fn get(&self, path: &str) -> (u16, Value) {
        let answer = self.http.get(format!("{}{path}", self.base));
        let answer = answer.send().await.unwrap();
        (answer.status().as_u16(), answer.json().await.unwrap())
    }

    async fn submit(&self, name: &str, file: &[u8]) -> (u16, Value) {
        let body = json!({
            "filename": name, "content_base64": STANDARD.encode(file),
            "policy": "bidirectional-controlled", "classification": self.marking,
            "target_classification": self.marking,
        });
        let answer = self
            .http
            .post(format!("{}/api/v4/transfer/submit", self.base));
        let answer = answer.json(&body).send().await.unwrap();
        (answer.status().as_u16(), answer.json().await.unwrap())
    }
}

/// A PDF whose packed lists of objects become `size` MiB each, of `piece` again and again.
fn pdf(lists: usize, size: usize, piece: &[u8]) -> Vec<u8> {
    let pack = |bytes: &mut dyn FnMut(&mut ZlibEncoder<Vec<u8>>)| {
        let mut out = ZlibEncoder::new(Vec::new(), Compression::best());
        bytes(&mut out);
        out.finish().unwrap()
    };
    let block = piece.repeat((1 << 20) / piece.len());
    let once = pack(&mut |out| {
        out.write_all(b"9 0 [").unwrap();
        (0..size).for_each(|_| out.write_all(&block).unwrap());
        out.write_all(b"]").unwrap();
    });
    let packed = pack(&mut |out| out.write_all(&once).unwrap());

    let mut out = b"%PDF-1.7\n".to_vec();
    let mut table = "0000000000 65535 f \n".to_string();
    let mut add = |object: &[u8]| {
        table += &format!("{:010} 00000 n \n", out.len());
        out.extend(format!("{} 0 obj\n", table.lines().count() - 1).bytes());
        out.extend(object);
        out.extend(b"\nendobj\n");
    };
    add(b"<< /Type /Catalog /Pages 2 0 R >>");
    add(b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    add(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >>");
    let start = format!(
        "<< /Type /ObjStm /N 1 /First 4 /Filter [/FlateDecode /FlateDecode] /Length {} >>\nstream\n",
        packed.len()
    );
    let list = [start.as_bytes(), &packed, b"\nendstream"].concat();
    (0..lists).for_each(|_| add(&list));
    let (at, count) = (out.len(), table.lines().count());
    out.extend(
        format!("xref\n0 {count}\n{table}trailer\n<< /Size {count} /Root 1 0 R >>\nstartxref\n{at}\n%%EOF\n")
            .bytes(),
    );
    assert!(out.len() < 1 << 20, "{} bytes", out.len());
    out
}

async fn is_stopped_and_held(gantry: &Gantry, file: &[u8]) {
    let started = Instant::now();
    let submitted = gantry.submit("minutes.pdf", file);
    // Others are served while it is looked at.
    let others = async {
        for _ in 0..8 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert!(gantry.is_well().await, "the server does not answer");
        }
    };
    let ((status, answer), ()) = tokio::join!(submitted, others);
    assert_eq!(status, 200, "{answer}");
    let answer = &answer["api_response"];
    assert_eq!(answer["released"], false, "{answer}");
    let transfer = &answer["transfer"];
    assert_ne!(transfer["status"], "approved_released", "{answer}");
    let why = transfer["reason_details"].to_string();
    assert!(why.contains("Gantry could not look into the file"), "{why}");
    println!("held after {:?}", started.elapsed());

    // A reviewer who opens it does not make the server read it either.
    let id = transfer["id"].as_str().unwrap();
    let (status, said) = gantry
        .get(&format!("/api/v4/transfer/quarantine/{id}/content"))
        .await;
    assert_eq!(status, 400, "{said}");
    assert!(said.to_string().contains("could not be read"), "{said}");
    assert!(gantry.is_well().await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_small_file_that_takes_too_long_is_stopped_and_held() {
    let gantry = Gantry::start(4).await;
    is_stopped_and_held(&gantry, &pdf(400, 60, b" ")).await;

    // Nothing of that counts for the next file.
    let (status, answer) = gantry.submit("a.txt", b"An ordinary note").await;
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["api_response"]["released"], true, "{answer}");
    let (_, answer) = gantry
        .submit("b.txt", b"TLP:RED\n\nThe names of the sources")
        .await;
    assert_eq!(answer["api_response"]["released"], false, "{answer}");
    assert!(answer.to_string().contains("TLP:RED"), "{answer}");
}

/// Its kernel rules answer an attempt to open a file with an error, where the others end the process.
#[cfg(target_os = "linux")]
#[test]
fn the_process_that_reads_pictures_can_open_no_file() {
    let out = Command::new(env!("CARGO_BIN_EXE_gantry"))
        .args(["--sandbox-selftest", "--sandbox-selftest-probe"])
        .arg("open-for-pictures")
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(out.stdout.starts_with(b"refused"), "{out:?}");
}

/// Then the process has threads, which have to start before it gives up its rights.
#[tokio::test(flavor = "multi_thread")]
async fn files_are_looked_into_while_text_in_pictures_is_read() {
    let models = concat!(env!("CARGO_MANIFEST_DIR"), "/../../models/ocr");
    let settings = [
        ("GANTRY_OCR_MODELS", models),
        ("GANTRY_CLASSIFICATION_PRESET", "au_pspf_ism"),
    ];
    let gantry = Gantry::start_with(&settings, "OFFICIAL").await;
    // Threads that do not start in time would show in some of them only.
    for n in 0..8 {
        let note = format!("Note {n}");
        let (status, answer) = gantry.submit(&format!("{n}.txt"), note.as_bytes()).await;
        assert_eq!(status, 200, "{answer}");
        assert_eq!(answer["api_response"]["released"], true, "{answer}");
    }
    let scan = include_bytes!("../../gantry-core/tests/fixtures/pictures/scan.jpg");
    let (status, answer) = gantry.submit("scan.jpg", scan).await;
    assert_eq!(status, 200, "{answer}");
    let transfer = &answer["api_response"]["transfer"];
    assert_eq!(
        transfer["highest_detected_marking"], "PROTECTED",
        "{answer}"
    );
}

/// Only Linux can limit the memory of a process.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn a_small_file_that_takes_too_much_memory_is_stopped_and_held() {
    let gantry = Gantry::start(120).await;
    let started = Instant::now();
    // Each number becomes an object that is many times larger.
    is_stopped_and_held(&gantry, &pdf(4, 60, b"0 ")).await;
    assert!(
        started.elapsed() < Duration::from_secs(90),
        "it was not the memory that stopped it"
    );
}
