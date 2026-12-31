//! Connectors pull from a real OpenSSH server and a real Samba server, which the tests start for themselves
//! with keys and passwords of their own. A test is skipped if its server is not installed.
#![cfg(unix)]

use std::path::{Path, PathBuf};

use axum::body::{to_bytes, Body};
use axum::http::{header, Method, Request, StatusCode};
use gantry_core::GantryEngine;
use gantry_markings::ClassificationEngine;
use gantry_server::{build_router, AppState};
use gantry_store::Storage;
use serde_json::{json, Value};
use tower::ServiceExt;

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

/// A Windows share for whoever runs the tests. It ends with the test.
struct Samba {
    process: std::process::Child,
    port: u16,
    folder: PathBuf,
}

impl Drop for Samba {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Samba {
    /// `None` if Samba is not installed.
    fn start(dir: &Path, can_encrypt: bool) -> Option<Self> {
        let find = |places: &[&str]| {
            let mut places = places.iter();
            places
                .find(|it| Path::new(it).exists())
                .map(|it| it.to_string())
        };
        // Not /usr/sbin/smbd on macOS, which is another program with that name.
        let smbd = find(&[
            "/opt/homebrew/opt/samba/sbin/samba-dot-org-smbd",
            "/usr/local/opt/samba/sbin/samba-dot-org-smbd",
        ])
        .or_else(|| find(&["/usr/sbin/smbd"]).filter(|_| cfg!(target_os = "linux")))?;
        let pdbedit = find(&[
            "/opt/homebrew/opt/samba/bin/pdbedit",
            "/usr/local/opt/samba/bin/pdbedit",
            "/usr/bin/pdbedit",
        ])?;
        let folder = dir.join("share");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::create_dir_all(dir.join("state")).unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let (state, me) = (dir.join("state").display().to_string(), run("id", &["-un"]));
        let encrypt = if can_encrypt { "default" } else { "off" };
        let config = format!(
            "[global]\nserver role = standalone server\nsmb ports = {port}\ninterfaces = 127.0.0.1/8\nbind interfaces only = yes\nprivate dir = {state}\nlock directory = {state}\nstate directory = {state}\ncache directory = {state}\npid directory = {state}\nncalrpc dir = {state}/ncalrpc\npassdb backend = tdbsam:{state}/passdb.tdb\nmap to guest = bad user\nguest account = {me}\nload printers = no\ndisable spoolss = yes\nserver smb encrypt = {encrypt}\n[drop]\npath = {}\nread only = no\nguest ok = yes\n[strict]\npath = {}\nread only = no\nveto files = /*.part/\n",
            folder.display(),
            folder.display(),
        );
        let file = dir.join("smb.conf");
        std::fs::write(&file, config).unwrap();
        let mut add = std::process::Command::new(pdbedit)
            .args(["-s", file.to_str().unwrap(), "-a", "-t", "-u", &me])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        use std::io::Write;
        let password = add.stdin.take().unwrap().write_all(b"hunter2\nhunter2\n");
        password.unwrap();
        assert!(add.wait().unwrap().success());
        let log = std::fs::File::create(dir.join("log")).unwrap();
        let process = std::process::Command::new(smbd)
            .args(["--foreground", "--no-process-group", "--debug-stdout"])
            .arg(format!("--configfile={}", file.display()))
            .stdin(std::process::Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        let server = Self {
            process,
            port,
            folder,
        };
        for _ in 0..400 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return Some(server);
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        panic!("{}", std::fs::read_to_string(dir.join("log")).unwrap());
    }

    fn config(&self) -> Value {
        json!({
            "endpoint": "127.0.0.1", "port": self.port, "bucket_or_drive": "drop",
            "username_or_client_id": run("id", &["-un"]), "secret_env": "GANTRY_MFT_TEST_SMB",
        })
    }
}

#[test]
fn sftp_connectors_pull_scan_and_clear_the_remote_folder() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("ssh");
    let Some(server) = Sshd::start(&keys, "ed25519") else {
        eprintln!("skipped: OpenSSH is not installed");
        return;
    };
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(only_a_known_server_with_a_known_key(dir.path()));
    let remote = dir.path().join("remote sftp");
    let mut config = server.config(&keys, "client");
    config["remote_inbound_path"] = json!(remote);
    runtime.block_on(pull_everything(dir.path(), "sftp", &remote, config));
}

#[test]
fn smb_connectors_pull_scan_and_clear_the_remote_folder() {
    let dir = tempfile::tempdir().unwrap();
    let Some(server) = Samba::start(&dir.path().join("samba"), true) else {
        eprintln!("skipped: Samba is not installed");
        return;
    };
    std::env::set_var("GANTRY_MFT_TEST_SMB", "hunter2");
    std::env::set_var("GANTRY_MFT_TEST_WRONG", "hunter3");
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(only_with_the_password_and_encryption(dir.path(), &server));
    runtime.block_on(move_files_on_a_share(&server, dir.path()));
    let mut config = server.config();
    config["remote_inbound_path"] = json!("/remote smb/");
    let remote = server.folder.join("remote smb");
    runtime.block_on(pull_everything(dir.path(), "smb", &remote, config));
}

fn with(config: &Value, more: Value) -> gantry_models::MftEndpointConfig {
    let mut config = config.clone();
    let settings = config.as_object_mut().unwrap();
    settings.extend(more.as_object().unwrap().clone());
    serde_json::from_value(config).unwrap()
}

async fn only_with_the_password_and_encryption(dir: &Path, server: &Samba) {
    std::fs::create_dir(server.folder.join("listed")).unwrap();
    std::fs::write(server.folder.join("listed/Zoë (1).csv"), "id\n").unwrap();
    let good = server.config();
    let list = async |config: &Value, more: Value| {
        let mut config = with(config, json!({ "remote_inbound_path": "listed" }));
        config = with(&json!(config), more);
        let password = gantry_core::resolve_mft_secret(&config).unwrap();
        let found = gantry_core::smb_list_files(&config, password.as_deref()).await;
        found.map_err(|why| format!("{why:#}")).map(|files| {
            let names = files.into_iter().map(|file| (file.remote_key, file.size));
            names.collect::<Vec<_>>()
        })
    };
    let wanted = Ok(vec![("Zoë (1).csv".to_string(), Some(3))]);
    assert_eq!(list(&good, json!({})).await, wanted);
    let me = run("id", &["-un"]);
    let in_domain = json!({ "username_or_client_id": format!("WORKGROUP\\{me}") });
    assert_eq!(list(&good, in_domain).await, wanted);
    for (bad, reason) in [
        (
            json!({ "secret_env": "GANTRY_MFT_TEST_WRONG" }),
            "does not accept",
        ),
        // Samba takes somebody whom it does not know for a guest.
        (
            json!({ "username_or_client_id": "nobody-here" }),
            "as a guest",
        ),
        (
            json!({ "username_or_client_id": "nobody-here", "allow_unencrypted": true }),
            "as a guest",
        ),
        (json!({ "username_or_client_id": "" }), "username required"),
        (json!({ "bucket_or_drive": "none" }), "no such share"),
        (
            json!({ "remote_inbound_path": "none" }),
            "no such share, folder, or file",
        ),
        (
            json!({ "endpoint": "169.254.169.254" }),
            "not a file server",
        ),
        (json!({ "endpoint": "127.0.0.1/drop" }), "only the server"),
        (json!({ "endpoint": "127.0.0.1:445" }), "only the server"),
    ] {
        let why = list(&good, bad.clone()).await.unwrap_err();
        assert!(why.contains(reason), "{bad}: {why}");
    }

    let old = Samba::start(&dir.join("old"), false).unwrap();
    std::fs::create_dir(old.folder.join("listed")).unwrap();
    std::fs::write(old.folder.join("listed/Zoë (1).csv"), "id\n").unwrap();
    let why = list(&old.config(), json!({})).await.unwrap_err();
    assert!(why.contains("cannot encrypt"), "{why}");
    let allowed = json!({ "allow_unencrypted": true });
    assert_eq!(list(&old.config(), allowed.clone()).await, wanted);
    assert_eq!(list(&good, allowed).await, wanted);
    let guest =
        json!({ "allow_unencrypted": true, "username_or_client_id": "", "secret_env": null });
    assert_eq!(list(&old.config(), guest).await, wanted);
}

/// Passes a connection on to `port` until that many bytes went there, and nothing more after it. Ends when the
/// client does.
async fn stall_after(port: u16, most: usize) -> (tokio::task::JoinHandle<()>, u16) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let own = listener.local_addr().unwrap().port();
    let passing = tokio::spawn(async move {
        let (client, _) = listener.accept().await.unwrap();
        let server = tokio::net::TcpStream::connect(("127.0.0.1", port)).await;
        let (mut from_client, mut to_client) = client.into_split();
        let (mut from_server, mut to_server) = server.unwrap().into_split();
        let back = tokio::spawn(async move {
            let _ = tokio::io::copy(&mut from_server, &mut to_client).await;
            to_client
        });
        let (mut passed, mut piece) = (0, vec![0; 1 << 16]);
        while let Ok(size @ 1..) = from_client.read(&mut piece).await {
            passed += size;
            if passed < most {
                to_server.write_all(&piece[..size]).await.unwrap();
            }
        }
        back.abort();
    });
    (passing, own)
}

async fn move_files_on_a_share(server: &Samba, dir: &Path) {
    let (remote, local) = (server.folder.join("moved"), dir.join("moved"));
    std::fs::create_dir_all(&remote).unwrap();
    std::fs::create_dir_all(&local).unwrap();
    let config = with(
        &server.config(),
        json!({ "remote_inbound_path": "moved", "remote_outbound_path": "/moved" }),
    );
    let password = Some("hunter2");
    let large: Vec<u8> = (0..20_000_003_u32).map(|n| (n % 251) as u8).collect();
    std::fs::write(remote.join("large.bin"), &large).unwrap();
    std::fs::write(remote.join("small.txt"), "small").unwrap();
    std::fs::write(remote.join("taken.txt"), "taken").unwrap();
    std::fs::write(remote.join("empty.txt"), "").unwrap();

    let names = |files: &[gantry_core::RemoteMftObject]| {
        let mut names: Vec<_> = files.iter().map(|it| it.remote_key.clone()).collect();
        names.sort();
        names
    };
    let all = ["empty.txt", "large.bin", "small.txt", "taken.txt"];
    let listed = gantry_core::smb_list_files(&config, password).await;
    let mut files = listed.unwrap();
    files.sort_by(|a, b| a.remote_key.cmp(&b.remote_key));
    assert_eq!(names(&files), all);
    // The listing says less than the server has then.
    files[2].size = Some(4);
    // A name that is taken stays with the file that has it.
    let renames = [("small.txt", "taken.txt")];
    let after = gantry_core::smb_fetch_files(&config, password, &renames, &files, &local);
    assert_eq!(names(&after.await.unwrap()), all);
    assert_eq!(std::fs::read(local.join("0")).unwrap(), b"");
    assert!(std::fs::read(local.join("1")).unwrap() == large);
    assert!(!local.join("2").exists());
    assert_eq!(std::fs::read_to_string(local.join("3")).unwrap(), "taken");

    // Nobody finds half of a file that is still going up, or that never arrives completely.
    let (stalled, port) = stall_after(server.port, 3_000_000).await;
    let mut slow = config.clone();
    slow.port = Some(port);
    let from = std::fs::read(local.join("1")).unwrap();
    let push = gantry_core::smb_push_file(&slow, password, &from, "never.bin");
    let given_up = tokio::time::timeout(std::time::Duration::from_secs(4), push).await;
    assert!(given_up.is_err(), "the server says nothing any more");
    let gone = tokio::time::timeout(std::time::Duration::from_secs(5), stalled).await;
    gone.expect("Gantry ends the connection when it gives up")
        .unwrap();
    let there: Vec<_> = std::fs::read_dir(&remote)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| !all.contains(&name.as_str()))
        .collect();
    assert!(
        there.iter().all(|name| name.ends_with(".part")),
        "{there:?}"
    );
    for name in there {
        std::fs::remove_file(remote.join(name)).unwrap();
    }

    // A shorter file takes the place of a longer one completely.
    std::fs::write(remote.join("cleaned.bin"), vec![1; 21_000_000]).unwrap();
    let push = async |from: &str, to: &str| {
        let from = std::fs::read(local.join(from)).unwrap();
        let pushed = gantry_core::smb_push_file(&config, password, &from, to).await;
        pushed.unwrap();
    };
    push("1", "cleaned.bin").await;
    assert!(std::fs::read(remote.join("cleaned.bin")).unwrap() == large);
    push("0", "nothing.txt").await;
    // This share takes no files with the temporary name.
    let strict = with(&json!(config), json!({ "bucket_or_drive": "strict" }));
    let pushed = gantry_core::smb_push_file(&strict, password, b"taken", "direct.txt").await;
    pushed.unwrap();
    assert_eq!(
        std::fs::read_to_string(remote.join("direct.txt")).unwrap(),
        "taken"
    );
    std::fs::remove_file(remote.join("direct.txt")).unwrap();
    assert_eq!(std::fs::read(remote.join("nothing.txt")).unwrap(), b"");

    let left = gantry_core::smb_delete_files(&config, password, &files[..3]).await;
    assert_eq!(
        names(&left.unwrap()),
        ["cleaned.bin", "nothing.txt", "taken.txt"]
    );
    for bad in ["../large.bin", "a/b", "", "..", r"..\x"] {
        files[0].remote_key = bad.to_string();
        let deleted = gantry_core::smb_delete_files(&config, password, &files[..1]).await;
        assert!(deleted.is_err(), "{bad}");
    }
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
    // The new file takes the place of the old one in one step, so nobody ever finds half of one.
    std::fs::write(&target, vec![1; 21_000_000]).unwrap();
    let before = std::fs::metadata(&target).unwrap();
    gantry_core::sftp_push_file(
        &config,
        &std::fs::read(local.join("0")).unwrap(),
        target.to_str().unwrap(),
    )
    .await
    .unwrap();
    assert!(std::fs::read(&target).unwrap() == large);
    use std::os::unix::fs::MetadataExt;
    assert_ne!(std::fs::metadata(&target).unwrap().ino(), before.ino());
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

/// `mft` is how Gantry reaches the folder `remote`.
async fn pull_everything(dir: &Path, kind: &str, remote: &Path, mft: Value) {
    let remote = remote.to_path_buf();
    let storage = Storage::open(dir.join("data"), ClassificationEngine::default()).unwrap();
    storage
        .db
        .seed_default_admin("test-admin-pw", storage.markings.restricted())
        .unwrap();
    let engine = GantryEngine::with_defaults(storage);
    engine.bootstrap().unwrap();
    // These tests are about something else than the antivirus.
    let nobody = gantry_store::WithoutAntivirus::new("test", "no antivirus here");
    engine.db().set_without_antivirus(Some(&nobody)).unwrap();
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

    std::fs::create_dir_all(remote.join("folder.csv")).unwrap();
    std::fs::write(remote.join("Bob's figures (1).csv"), "id\n1\n").unwrap();
    std::fs::write(remote.join("-dash.csv"), "id\n2\n").unwrap();
    std::fs::write(remote.join("upload.csv.filepart"), "id\n").unwrap();
    std::os::unix::fs::symlink("/etc/hosts", remote.join("link.csv")).unwrap();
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
    let expected = ["folder.csv", "link.csv", "upload.csv.filepart"];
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
