//! A fresh test-only SAML certificate. Nothing private is stored in the repository.
use std::sync::LazyLock;

pub static SIGNER: LazyLock<(String, String)> = LazyLock::new(signer);

pub fn signer() -> (String, String) {
    let dir = tempfile::tempdir().unwrap();
    let made = std::process::Command::new("openssl")
        .current_dir(dir.path())
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "2",
            "-subj",
            "/CN=Test-Entra",
            "-keyout",
            "test.key",
            "-out",
            "test.pem",
        ])
        .output()
        .unwrap();
    assert!(made.status.success());
    let read = |f: &str| std::fs::read_to_string(dir.path().join(f)).unwrap();
    (read("test.pem"), read("test.key"))
}

pub const TENANT: &str = "1b54efb2-c219-4e36-9f4f-0c8a687333ed";
