//! Transfers say who signed a file, and hold one that was changed after that.

#[path = "support/server.rs"]
mod server;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};
use server::Server;

const SIGNED: &[u8] = include_bytes!("../../gantry-services/tests/fixtures/signatures/signed.pdf");
const BY_ANYBODY: &[u8] =
    include_bytes!("../../gantry-services/tests/fixtures/signatures/self.pdf");
const CA: &str = include_str!("../../gantry-services/tests/fixtures/signatures/ca.pem");

async fn call(server: &Server, who: &str, method: &str, path: &str, body: Value) -> (u16, Value) {
    let path = format!("/api/v4/transfer/{path}");
    let (status, reply) = server.call(who, method, &path, &body).await;
    let reply: Value = serde_json::from_str(&reply).unwrap_or(Value::Null);
    let said = match status {
        200 => "api_response",
        _ => "api_error_message",
    };
    (status, reply[said].clone())
}

async fn sent(server: &Server, who: &str, file: &[u8]) -> Value {
    let body = json!({
        "policy": "signed", "filename": "a.pdf", "content_base64": STANDARD.encode(file),
    });
    let (status, reply) = call(server, who, "post", "submit", body).await;
    assert_eq!(status, 200, "{reply}");
    reply["transfer"].clone()
}

fn policy(require_signature: bool, trusted_signers: &str) -> Value {
    json!({
        "name": "signed", "allow_low_to_high": true, "allow_lateral": true,
        "max_target_classification": "TLP:RED", "require_signature": require_signature,
        "trusted_signers": trusted_signers,
    })
}

#[tokio::test]
async fn a_transfer_says_who_signed_the_file() {
    let server = Server::new();
    let ada = server.person("ada", true);
    let (status, why) = call(&server, &ada, "put", "policy/signed", policy(false, CA)).await;
    assert_eq!(status, 200, "{why}");

    let item = sent(&server, &ada, SIGNED).await;
    assert_eq!(item["status"], "approved_released", "{item}");
    let signature = &item["signatures"][0];
    assert_eq!(signature["signer"], "Jane Citizen (Example Department)");
    assert_eq!(
        (&signature["state"], &signature["is_trusted"]),
        (&json!("fits"), &json!(true))
    );
    let events = server
        .engine
        .db()
        .audit_logs_about(item["id"].as_str().unwrap(), &["transfer.submit"])
        .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].detail["signatures"][0], *signature);
    assert_eq!(events[0].detail["sha256"], item["sha256"]);
    // The cleaned file has no signature any more, so the receipt says it.
    let path = format!("quarantine/{}/receipt", item["id"].as_str().unwrap());
    let (_, receipt) = call(&server, &ada, "get", &path, json!({})).await;
    assert_eq!(&receipt["manifest"]["source_signatures"][0], signature);
    assert_eq!(receipt["manifest"]["input_sha256"], item["sha256"]);
    assert_eq!(
        receipt["manifest"]["output_sha256"],
        events[0].detail["clean_sha256"]
    );
    assert_ne!(receipt["manifest"]["output_sha256"], item["sha256"]);
    let (status, checked) = call(
        &server,
        &ada,
        "post",
        "receipt/verify",
        json!({ "receipt": receipt }),
    )
    .await;
    assert_eq!(
        (status, &checked["valid"]),
        (200, &json!(true)),
        "{checked}"
    );

    // A receiver with its own signing identity needs the sender's trusted key.
    let receiver = Server::new();
    let recipient = receiver.person("recipient", false);
    for (trusted, valid) in [
        (None, false),
        (Some(server.state.signing_key.public_key_pem()), true),
    ] {
        let (status, checked) = call(
            &receiver,
            &recipient,
            "post",
            "receipt/verify",
            json!({ "receipt": receipt, "trusted_public_key_pem": trusted }),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(checked["valid"], valid);
    }

    let mut changed = SIGNED.to_vec();
    let at = SIGNED.windows(6).position(|w| w == b"12,000").unwrap();
    changed[at] = b'9';
    let item = sent(&server, &ada, &changed).await;
    assert_eq!(item["status"], "pending_review", "{item}");
    assert_eq!(item["reasons"], json!(["signature_broken"]));
    // Without that, a signature by somebody unknown stops nothing.
    let item = sent(&server, &ada, BY_ANYBODY).await;
    assert_eq!(item["status"], "approved_released", "{item}");
    assert_eq!(item["signatures"][0]["is_trusted"], false);
}

#[tokio::test]
async fn a_policy_can_ask_for_a_signature() {
    let server = Server::new();
    let ada = server.person("ada", true);
    for (wrong, why) in [
        (policy(true, ""), "Say whose signatures the policy trusts"),
        (policy(true, "Jane"), "no certificate"),
        (policy(false, "Jane"), "no certificate"),
    ] {
        let (status, said) = call(&server, &ada, "put", "policy/signed", wrong).await;
        assert_eq!(status, 400);
        assert!(said.as_str().unwrap().contains(why), "{said}");
    }
    let (status, why) = call(&server, &ada, "put", "policy/signed", policy(true, CA)).await;
    assert_eq!(status, 200, "{why}");
    let item = sent(&server, &ada, SIGNED).await;
    assert_eq!(item["status"], "approved_released", "{item}");
    for file in [BY_ANYBODY, b"%PDF-1.4\n".as_slice()] {
        let item = sent(&server, &ada, file).await;
        assert_eq!(item["status"], "pending_review", "{item}");
        let reasons = item["reasons"].as_array().unwrap();
        assert!(reasons.contains(&json!("signature_missing")), "{item}");
    }
}

#[tokio::test]
async fn a_file_has_to_match_the_checksum_of_its_sender() {
    use sha2::{Digest, Sha256};
    let server = Server::new();
    let ada = server.person("ada", true);
    let good = hex::encode(Sha256::digest(b"Minutes"));
    for (expected, status, why) in [
        (good.to_uppercase(), 200, ""),
        (String::new(), 200, ""),
        (
            "ab".repeat(32),
            400,
            "not the file that the checksum is for",
        ),
        ("abc".to_string(), 400, "64 digits"),
    ] {
        let body = json!({
            "policy": "external-exchange", "filename": "a.txt", "content": "Minutes",
            "expected_sha256": expected,
        });
        let (found, reply) = call(&server, &ada, "post", "submit", body).await;
        assert_eq!(found, status, "{reply}");
        assert!(
            status == 200 || reply.as_str().unwrap().contains(why),
            "{reply}"
        );
    }
    let (logged, _) = server
        .engine
        .db()
        .list_audit_logs(10, 0, Some("transfer.checksum"))
        .unwrap();
    assert_eq!(logged.len(), 1);
    assert_eq!(logged[0].detail["sha256"], good);
}
