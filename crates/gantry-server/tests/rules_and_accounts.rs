//! Changes to the rules and to accounts that people made by mistake, or that the log told wrongly.

#[path = "support/server.rs"]
mod server;

use serde_json::{json, Value};
use server::Server;

async fn call(server: &Server, who: &str, method: &str, path: &str, body: Value) -> (u16, Value) {
    let (status, reply) = server.call(who, method, path, &body).await;
    let reply: Value = serde_json::from_str(&reply).unwrap_or(json!(reply));
    let answer = reply["api_response"].clone();
    (status, if answer.is_null() { reply } else { answer })
}

fn newest(server: &Server, action: &str) -> Value {
    let (log, _) = server
        .engine
        .db()
        .list_audit_logs(1, 0, Some(action))
        .unwrap();
    log[0].detail.clone()
}

/// Before, the log said that somebody had created the policy, and not what they had changed.
#[tokio::test]
async fn the_first_change_to_a_built_in_rule_is_on_record_as_a_change() {
    let server = Server::new();
    let root = server.person("root", true);
    let (_, all) = call(&server, &root, "get", "/api/v4/dlp/policy", Value::Null).await;
    let items = all["items"].as_array().unwrap();
    let mut policy = items
        .iter()
        .find(|it| it["name"] == "default")
        .unwrap()
        .clone();
    let was = policy["gov_id_action"].clone();
    policy["gov_id_action"] = json!("allow");
    let path = "/api/v4/dlp/policy/default";
    assert_eq!(call(&server, &root, "put", path, policy).await.0, 200);
    let logged = newest(&server, "dlp_policy.save");
    assert_eq!(
        logged["changes"],
        json!({ "gov_id_action": { "from": was, "to": "allow" } }),
        "{logged}"
    );
    assert_eq!(
        call(&server, &root, "delete", path, Value::Null).await.0,
        200
    );
    let logged = newest(&server, "dlp_policy.reset");
    assert_eq!(
        logged["changes"]["gov_id_action"],
        json!({ "from": "allow", "to": was }),
        "{logged}"
    );
}

/// The policies come with a limit in another scheme. The log told of a change that nobody had made.
#[tokio::test]
async fn saving_a_transfer_policy_as_it_is_changes_no_marking() {
    let server = Server::new();
    let root = server.person("root", true);
    let (_, all) = call(
        &server,
        &root,
        "get",
        "/api/v4/transfer/policy",
        Value::Null,
    )
    .await;
    for policy in all["items"].as_array().unwrap() {
        let path = format!(
            "/api/v4/transfer/policy/{}",
            policy["name"].as_str().unwrap()
        );
        assert_eq!(
            call(&server, &root, "put", &path, policy.clone()).await.0,
            200
        );
        let changes = newest(&server, "directional_policy.save")["changes"].clone();
        assert!(changes["max_target_classification"].is_null(), "{changes}");
    }
}

#[tokio::test]
async fn a_file_with_sensitive_data_says_so() {
    let server = Server::new();
    let root = server.person("root", true);
    let send = json!({ "content": "Crew: Jo Example, passport number PA1234567\n", "filename": "crew.txt",
        "policy": "external-exchange", "classification": "TLP:CLEAR", "target_classification": "TLP:CLEAR" });
    let (status, sent) = call(&server, &root, "post", "/api/v4/transfer/submit", send).await;
    assert_eq!(status, 200, "{sent}");
    let text = sent.to_string();
    assert!(text.contains("dlp_violation"), "{sent}");
    assert!(
        text.contains("There is sensitive data in the file"),
        "{sent}"
    );
}

#[tokio::test]
async fn mistakes_in_accounts_are_refused() {
    let server = Server::new();
    let root = server.person("root", true);
    let new = |email: &str| json!({ "password": "a-long-made-up-password-77", "email": email, "create_only": true });
    let path = "/api/v4/user/anna.nguyen";
    for wrong in ["mei.kaur@harbour,example", "mei", "a b@harbour.example"] {
        assert_eq!(
            call(&server, &root, "post", path, new(wrong)).await.0,
            400,
            "{wrong}"
        );
    }
    let (status, made) = call(&server, &root, "post", path, new("anna@harbour.example")).await;
    assert_eq!(status, 200, "{made}");
    let (status, twice) = call(&server, &root, "post", "/api/v4/user/Anna.Nguyen", new("")).await;
    assert_eq!(status, 409, "{twice}");

    let provider = |role: &str| {
        json!({ "id": "staff", "name": "Staff", "kind": "entra_saml", "enabled": false,
        "tenant_id": entra::TENANT, "origin": "https://gantry.example.org", "signing_certificate": entra::SIGNER.0,
        "role_mappings": { "Reviewers": [role] } })
    };
    let path = "/api/v4/auth/sso/providers/staff";
    let (status, refused) = call(&server, &root, "put", path, provider("aprover")).await;
    assert_eq!(status, 400, "{refused}");
    let (status, saved) = call(&server, &root, "put", path, provider("Approver")).await;
    assert_eq!(status, 200, "{saved}");
}

#[path = "support/entra.rs"]
mod entra;
