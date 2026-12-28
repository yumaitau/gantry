//! SFTP pulls from a real OpenSSH server, which the test starts for itself with keys of its own.
//!
//! SMB uses a stand-in `smbclient` that prints the documented listing format. This file holds a single test
//! because it changes `PATH` for the whole process.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use axum::body::{to_bytes, Body};
use axum::http::{header, Method, Request, StatusCode};
use gantry_core::GantryEngine;
use gantry_markings::ClassificationEngine;
use gantry_server::{build_router, AppState};
use gantry_store::Storage;
use serde_json::{json, Value};
use tower::ServiceExt;

fn write_script(path: &Path, body: &str) {
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// Handles `ls`, `get`, and `del` against the directory passed with `-D`, which `smbclient` takes
/// relative to the share root.
const FAKE_SMBCLIENT: &str = r#"#!/bin/bash
while [ $# -gt 0 ]; do
  case "$1" in
    -A) grep -q '^password=hunter2$' "$2" || { echo NT_STATUS_LOGON_FAILURE; exit 1; }; shift ;;
    -D) cd "/$2" || exit 1; shift ;;
    -c) commands="$2"; shift ;;
  esac
  shift
done
IFS=';' read -ra parts <<< "$commands"
for part in "${parts[@]}"; do
  eval "set -- $part"
  case "$1" in
    rename) mv -- "$2" "$3" ;;
    get) cp -- "$2" "$3" ;;
    del) rm -- "$2" ;;
    ls)
      echo "  .                                   D        0  Wed Dec 23 10:11:12 2026"
      for f in *; do
        [ -f "$f" ] && printf '  %-34s  A %8d  Tue Dec  1 08:00:00 2026\n' "$f" "$(wc -c < "$f")"
      done
      printf '\n\t\t41152812 blocks of size 1024. 30000000 blocks available\n' ;;
  esac
done
"#;

/// An SSH server for whoever runs the tests. It ends with the test.
struct Sshd {
    process: std::process::Child,
    port: u16,
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn run(program: &str, arguments: &[&str]) -> String {
    let done = std::process::Command::new(program)
        .args(arguments)
        .output()
        .unwrap();
    assert!(done.status.success(), "{program}: {done:?}");
    String::from_utf8(done.stdout).unwrap().trim().to_string()
}

impl Sshd {
    /// `kind` is that of the key of the server. `None` if OpenSSH is not installed.
    fn start(dir: &Path, kind: &str) -> Option<Self> {
        let find = |places: &[&str]| {
            places
                .iter()
                .find(|it| Path::new(it).exists())
                .map(|it| it.to_string())
        };
        let sshd = find(&["/usr/sbin/sshd", "/usr/bin/sshd"])?;
        let sftp = find(&[
            "/usr/libexec/sftp-server",
            "/usr/lib/openssh/sftp-server",
            "/usr/libexec/openssh/sftp-server",
        ])?;
        std::fs::create_dir_all(dir).unwrap();
        let file = |name: &str| dir.join(name).to_str().unwrap().to_string();
        let new_key = |name: &str, kind: &str, passphrase: &str| {
            run(
                "ssh-keygen",
                &[
                    "-q",
                    "-t",
                    kind,
                    "-N",
                    passphrase,
                    "-C",
                    "",
                    "-f",
                    &file(name),
                ],
            );
        };
        new_key("host", kind, "");
        new_key("client", "ed25519", "");
        new_key("stranger", "ed25519", "");
        new_key("client_rsa", "rsa", "correct horse");
        let public = ["client.pub", "client_rsa.pub"]
            .map(|name| std::fs::read_to_string(file(name)).unwrap());
        std::fs::write(file("authorized"), public.concat()).unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let config = format!(
            "ListenAddress 127.0.0.1:{port}\nHostKey {}\nAuthorizedKeysFile {}\nPidFile none\nStrictModes no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nSubsystem sftp {sftp}\n",
            file("host"),
            file("authorized"),
        );
        std::fs::write(file("config"), config).unwrap();
        let key = std::fs::read_to_string(file("host.pub")).unwrap();
        std::fs::write(file("known_hosts"), format!("[127.0.0.1]:{port} {key}")).unwrap();
        let process = std::process::Command::new(sshd)
            .args(["-D", "-e", "-f", &file("config")])
            .stderr(std::fs::File::create(file("log")).unwrap())
            .spawn()
            .unwrap();
        let server = Self { process, port };
        for _ in 0..200 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return Some(server);
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        panic!("{}", std::fs::read_to_string(file("log")).unwrap());
    }

    fn config(&self, dir: &Path, client_key: &str) -> Value {
        json!({
            "endpoint": "127.0.0.1",
            "port": self.port,
            "username_or_client_id": run("id", &["-un"]),
            "ssh_identity_file": dir.join(client_key),
            "ssh_known_hosts_file": dir.join("known_hosts"),
        })
    }
}

#[test]
fn sftp_and_smb_connectors_pull_scan_and_clear_the_remote_folder() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("ssh");
    let Some(server) = Sshd::start(&keys, "ed25519") else {
        eprintln!("skipped: OpenSSH is not installed");
        return;
    };
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(only_a_known_server_with_a_known_key(dir.path()));

    let bin = dir.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    write_script(&bin.join("smbclient"), FAKE_SMBCLIENT);
    std::env::set_var(
        "PATH",
        format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()),
    );
    std::env::set_var("GANTRY_MFT_TEST_SMB", "hunter2");
    runtime.block_on(pull_from_both(dir.path(), server.config(&keys, "client")));
}

/// With each kind of key that servers have.
async fn only_a_known_server_with_a_known_key(dir: &Path) {
    std::env::set_var("GANTRY_MFT_TEST_PASSPHRASE", "correct horse");
    let folder = dir.join("listed");
    std::fs::create_dir(&folder).unwrap();
    std::fs::write(folder.join("Zoë (1).csv"), "id\n").unwrap();
    let list = async |config: &Value, more: Value| {
        let mut config = config.clone();
        config["remote_inbound_path"] = json!(folder);
        config
            .as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        let config = serde_json::from_value(config).unwrap();
        let found = gantry_core::sftp_list_files(&config).await;
        found.map_err(|why| format!("{why:#}")).map(|files| {
            let names = files.into_iter().map(|file| (file.remote_key, file.size));
            names.collect::<Vec<_>>()
        })
    };
    for kind in ["ed25519", "ecdsa", "rsa"] {
        let keys = dir.join(kind);
        let server = Sshd::start(&keys, kind).unwrap();
        let good = server.config(&keys, "client");
        let wanted = Ok(vec![("Zoë (1).csv".to_string(), Some(3))]);
        assert_eq!(list(&good, json!({})).await, wanted, "{kind}");

        let locked = json!({
            "ssh_identity_file": keys.join("client_rsa"), "secret_env": "GANTRY_MFT_TEST_PASSPHRASE",
        });
        assert_eq!(list(&good, locked).await, wanted, "{kind}");
        for (bad, reason) in [
            (
                json!({ "ssh_identity_file": keys.join("stranger") }),
                "does not let",
            ),
            (
                json!({ "ssh_identity_file": keys.join("client_rsa") }),
                "has a passphrase",
            ),
            (
                json!({ "ssh_identity_file": keys.join("none") }),
                "cannot be used",
            ),
            (
                json!({ "ssh_known_hosts_file": keys.join("none") }),
                "is not in known_hosts",
            ),
            (
                json!({ "remote_inbound_path": "/no/such/folder" }),
                "cannot be read",
            ),
        ] {
            let why = list(&good, bad).await.unwrap_err();
            assert!(why.contains(reason), "{kind}: {why}");
        }

        // Somebody else answers, or the key was stolen and marked.
        let known = std::fs::read_to_string(keys.join("known_hosts")).unwrap();
        let place = known.split(' ').next().unwrap();
        let other = std::fs::read_to_string(keys.join("stranger.pub")).unwrap();
        for (text, reason) in [
            (format!("{place} {other}"), "Find out whether"),
            (format!("{known}@revoked {known}"), "revoked"),
        ] {
            std::fs::write(keys.join("changed"), text).unwrap();
            let changed = json!({ "ssh_known_hosts_file": keys.join("changed") });
            let why = list(&good, changed).await.unwrap_err();
            assert!(why.contains(reason), "{kind}: {why}");
        }
        move_files(&good, &folder.join(kind)).await;
        // As OpenSSH writes it on many systems.
        run(
            "ssh-keygen",
            &["-q", "-H", "-f", keys.join("known_hosts").to_str().unwrap()],
        );
        assert_eq!(list(&good, json!({})).await, wanted, "{kind}");
    }
}

async fn move_files(config: &Value, folder: &Path) {
    let (remote, local) = (folder.join("remote"), folder.join("local"));
    std::fs::create_dir_all(&remote).unwrap();
    std::fs::create_dir_all(&local).unwrap();
    let mut config = config.clone();
    config["remote_inbound_path"] = json!(remote);
    let config = serde_json::from_value(config).unwrap();
    // More than one window of the connection, and no round number.
    let large: Vec<u8> = (0..20_000_003_u32).map(|n| (n % 251) as u8).collect();
    std::fs::write(remote.join("large.bin"), &large).unwrap();
    std::fs::write(remote.join("small.txt"), "small").unwrap();
    std::fs::write(remote.join("taken.txt"), "taken").unwrap();

    let mut files = gantry_core::sftp_list_files(&config).await.unwrap();
    files.sort_by(|a, b| a.remote_key.cmp(&b.remote_key));
    let names = |files: &[gantry_core::RemoteMftObject]| {
        let mut names: Vec<_> = files.iter().map(|it| it.remote_key.clone()).collect();
        names.sort();
        names
    };
    assert_eq!(names(&files), ["large.bin", "small.txt", "taken.txt"]);
    // The listing says less than the server sends then.
    files[1].size = Some(4);
    // A name that is taken stays with the file that has it.
    let renames = [("small.txt", "taken.txt")];
    let after = gantry_core::sftp_fetch_files(&config, &renames, &files, &local)
        .await
        .unwrap();
    assert_eq!(names(&after), ["large.bin", "small.txt", "taken.txt"]);
    assert!(std::fs::read(local.join("0")).unwrap() == large);
    assert!(!local.join("1").exists());
    assert_eq!(std::fs::read_to_string(local.join("2")).unwrap(), "taken");

    let target = remote.join("cleaned.bin");
    gantry_core::sftp_push_file(&config, &local.join("0"), target.to_str().unwrap())
        .await
        .unwrap();
    assert!(std::fs::read(&target).unwrap() == large);
    let left = gantry_core::sftp_delete_files(&config, &files[..2])
        .await
        .unwrap();
    assert_eq!(names(&left), ["cleaned.bin", "taken.txt"]);
    for bad in ["../large.bin", "a/b", "", ".."] {
        files[0].remote_key = bad.to_string();
        assert!(gantry_core::sftp_delete_files(&config, &files[..1])
            .await
            .is_err());
    }
}

async fn pull_from_both(dir: &Path, ssh: Value) {
    let storage = Storage::open(dir.join("data"), ClassificationEngine::default()).unwrap();
    storage
        .db
        .seed_default_admin("test-admin-pw", storage.markings.restricted())
        .unwrap();
    let engine = GantryEngine::with_defaults(storage);
    engine.bootstrap().unwrap();
    let session = engine.db().create_session("admin", 3600).unwrap();
    let state = AppState::new(engine, false, None, 500).with_runtime_flags(false, false);
    let app = build_router(state.clone());
    let call = |method: Method, path: String, body: Value| {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::COOKIE, format!("gantry_session={}", session.token))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let app = app.clone();
        async move {
            let response = app.oneshot(request).await.unwrap();
            let status = response.status();
            let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
            let reply: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(status, StatusCode::OK, "{reply}");
            reply["api_response"].clone()
        }
    };

    for kind in ["sftp", "smb"] {
        let remote = dir.join(format!("remote {kind}"));
        std::fs::create_dir_all(remote.join("folder.csv")).unwrap();
        std::fs::write(remote.join("Bob's figures (1).csv"), "id\n1\n").unwrap();
        std::fs::write(remote.join("-dash.csv"), "id\n2\n").unwrap();
        std::fs::write(remote.join("upload.csv.filepart"), "id\n").unwrap();
        std::os::unix::fs::symlink("/etc/hosts", remote.join("link.csv")).unwrap();
        if kind == "smb" {
            // The stand-in follows links; a real server decides for itself.
            std::fs::remove_file(remote.join("link.csv")).unwrap();
        }

        let mut mft = match kind {
            "sftp" => ssh.clone(),
            _ => json!({
                "endpoint": "files.example.test", "username_or_client_id": "gantry",
                "secret_env": "GANTRY_MFT_TEST_SMB", "bucket_or_drive": "share",
            }),
        };
        mft["remote_inbound_path"] = json!(remote);
        call(
            Method::PUT,
            format!("/api/v4/transfer/connectors/{kind}"),
            json!({
                "id": kind, "name": kind, "kind": kind,
                "watch_subdir": format!("{kind}_in"),
                "output_subdir": format!("{kind}_out"),
                "quarantine_subdir": format!("{kind}_quar"),
                "target_classification": "TLP:AMBER",
                "mft_config": mft,
            }),
        )
        .await;

        // Too long to be renamed first, so it is ingested and left where it is.
        let long = format!("{}.csv", "n".repeat(236));
        std::fs::write(remote.join(&long), "id\n4\n").unwrap();
        // Left behind by a sweep that was interrupted after renaming the file.
        std::fs::write(remote.join("late.csv.0123456789ab.gantry-claim"), "id\n3\n").unwrap();
        // The sender replaces a file as soon as Gantry starts on it.
        let folder = remote.clone();
        let sender = std::thread::spawn(move || {
            let original = folder.join("-dash.csv");
            for _ in 0..4000 {
                if !original.exists() {
                    std::fs::write(&original, "id\n2\n22\n").unwrap();
                    return true;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            false
        });
        let run = || {
            call(
                Method::POST,
                format!("/api/v4/transfer/connectors/{kind}/run"),
                Value::Null,
            )
        };
        let report = run().await;
        assert_eq!(report["processed"], 4, "{kind}: {report}");
        assert_eq!(report["released"], 4, "{kind}: {report}");
        std::fs::remove_file(remote.join(&long)).unwrap();
        assert!(sender.join().unwrap(), "{kind}");
        assert_eq!(
            std::fs::read_to_string(remote.join("-dash.csv")).unwrap(),
            "id\n2\n22\n",
            "{kind}: the replacement was never read, so it must not be deleted"
        );
        let report = run().await;
        assert_eq!(report["released"], 1, "{kind}: {report}");

        let mut left: Vec<_> = std::fs::read_dir(&remote)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        let expected: &[&str] = if kind == "sftp" {
            &["folder.csv", "link.csv", "upload.csv.filepart"]
        } else {
            &["folder.csv", "upload.csv.filepart"]
        };
        assert_eq!(left, expected, "{kind}");

        let staging = dir.join("data/transfers").join(format!("{kind}_in"));
        assert_eq!(std::fs::read_dir(staging).unwrap().count(), 0, "{kind}");
        assert_eq!(
            state
                .db()
                .get_transfer_connector(kind)
                .unwrap()
                .unwrap()
                .last_error,
            None
        );
    }

    // Whoever sets one up on a server without the programs learns it at once, and not from a run that fails.
    std::env::set_var("PATH", dir.join("nothing"));
    for (kind, needs) in [("sftp", false), ("smb", true)] {
        for is_on in [true, false] {
            let body = json!({
                "id": "later", "name": "later", "kind": kind, "enabled": is_on,
                "watch_subdir": "later_in", "output_subdir": "later_out", "quarantine_subdir": "later_quar",
                "mft_config": {
                    "endpoint": "files.example.test", "username_or_client_id": "gantry",
                    "secret_env": "GANTRY_MFT_TEST_SMB", "bucket_or_drive": "share",
                },
            });
            let request = Request::builder()
                .method(Method::PUT)
                .uri("/api/v4/transfer/connectors/later")
                .header(header::COOKIE, format!("gantry_session={}", session.token))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            let reply = app.clone().oneshot(request).await.unwrap();
            let status = reply.status();
            let reply = to_bytes(reply.into_body(), 1 << 20).await.unwrap();
            let reply = String::from_utf8_lossy(&reply);
            assert_eq!(
                status == StatusCode::OK,
                !(is_on && needs),
                "{kind}: {reply}"
            );
            assert_eq!(
                reply.contains("`smbclient`"),
                is_on && needs,
                "{kind}: {reply}"
            );
        }
    }
}
