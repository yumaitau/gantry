//! With `--two-administrators`, nobody can change the rules alone.

#[path = "support/mail.rs"]
mod mail;
#[path = "support/routes.rs"]
mod routes;
#[path = "support/server.rs"]
mod server;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use gantry_models::ApiKeyRecord;
use gantry_server::two_administrators::{agreed, forget_those_of, Change};
use gantry_server::unused_accounts::{take_unconfirmed_roles, turn_off_unused};
use gantry_store::asked_from::{asked_from, Origin};
use gantry_store::{hash_password, AddedBy, PasskeyRecord, SecondFactor, UserMfaRecord};
use mail::mail_server;
use routes::routes;
use serde_json::{json, Value};
use server::Server;
use tower::ServiceExt;

/// Changes that one administrator can make: they only look, stop something, take access away, or work
/// inside of rules that two have agreed on.
const ONE_IS_ENOUGH: &[&str] = &[
    "post /api/v4/change/{id}",
    "post /api/v4/feeds/import",
    // Like the badlist, it only finds things. Older and much smaller data is refused, and without any, every
    // result says so.
    "post /api/v4/advisories",
    "delete /api/v4/advisories/{ecosystem}",
    "post /api/v4/av/test",
    "post /api/v4/intel/tip/{id}/test",
    "post /api/v4/intel/tip/{id}/sync",
    "post /api/v4/intel/tip/{id}/push/{sid}",
    "post /api/v4/storage",
    "post /api/v4/storage/test",
    "put /api/v4/storage/{id}",
    "delete /api/v4/storage/{id}",
    "post /api/v4/storage/{id}/run",
    "post /api/v4/storage/{id}/stop",
    "post /api/v4/transfer/signers/read",
    "post /api/v4/station",
    "put /api/v4/station/{id}",
    "delete /api/v4/station/{id}",
    "post /api/v4/station/{id}/link",
    "post /api/v4/transfer/connectors/{id}/run",
    // Only files that were released go into a bundle, and those in one are checked when they arrive.
    "post /api/v4/diode/package",
    "post /api/v4/diode/ingest",
    // Refused as long as it would do anything.
    "put /api/v4/auth/directory",
    "post /api/v4/signature",
    "put /api/v4/signature/{id}",
    "put /api/v4/signature/change_status/{id}/{status}",
    // They sort alerts, and let no file through.
    "post /api/v4/workflow",
    "post /api/v4/workflow/{id}/run",
    "put /api/v4/workflow/{id}",
    "delete /api/v4/workflow/{id}",
    "delete /api/v4/signature/{id}",
    "post /api/v4/badlist",
    "put /api/v4/badlist/enable/{id}",
    "delete /api/v4/badlist/{id}",
    // Files are looked at more closely without an entry.
    "delete /api/v4/safelist/{id}",
    "post /api/v4/user/{username}/confirm-roles",
    "post /api/v4/system/sinks/{id}/test",
    "post /api/v4/system/sinks/{id}/dlq/replay",
];

/// `add_safelist` waits. The others submit files, work on alerts, or add to the badlist.
const MCP_TOOLS_THAT_WRITE: &[&str] = &[
    "submit_content",
    "triage_alert",
    "add_badlist",
    "add_safelist",
];

struct Two {
    server: Server,
    ada: String,
    eve: String,
}

impl Two {
    fn new() -> Self {
        let mut server = Server::new();
        let (ada, eve) = (server.person("ada", true), server.person("eve", true));
        let state = server.state.clone().with_two_administrators(true);
        server.app = gantry_server::build_router(state.clone());
        server.state = state;
        Self { server, ada, eve }
    }

    async fn call(&self, who: &str, method: &str, path: &str, body: &Value) -> (u16, Value) {
        let (status, reply) = self.server.call(who, method, path, body).await;
        let reply = serde_json::from_str(&reply).unwrap_or(json!(reply));
        (status, reply)
    }

    /// Ada asks for a change, which has to wait. Returns its identifier.
    async fn ask(&self, method: &str, path: &str, body: &Value) -> String {
        self.ask_as(&self.ada, method, path, body).await
    }

    async fn ask_as(&self, who: &str, method: &str, path: &str, body: &Value) -> String {
        let (status, reply) = self.call(who, method, path, body).await;
        assert_eq!(status, 202, "{method} {path}: {reply}");
        let id = reply["api_response"]["waits_for_approval"].as_str();
        id.unwrap().to_string()
    }

    async fn decide(&self, who: &str, id: &str, approve: bool) -> (u16, String) {
        let path = format!("/api/v4/change/{id}");
        let body = json!({ "approve": approve });
        let (status, reply) = self.call(who, "post", &path, &body).await;
        (status, reply["api_error_message"].to_string())
    }

    async fn waiting(&self) -> Value {
        let nothing = Value::Null;
        let (status, mut reply) = self
            .call(&self.eve, "get", "/api/v4/change", &nothing)
            .await;
        assert_eq!(status, 200);
        reply["api_response"]["items"].take()
    }

    fn last(&self, action: &str) -> Value {
        let (entries, _) = self
            .server
            .engine
            .db()
            .list_audit_logs(1, 0, Some(action))
            .unwrap();
        entries.first().map_or(Value::Null, |entry| {
            json!({ "actor": entry.actor, "target": entry.target, "outcome": entry.outcome, "detail": entry.detail })
        })
    }

    fn entries(&self) -> u64 {
        self.server
            .engine
            .db()
            .list_audit_logs(1, 0, None)
            .unwrap()
            .1
    }
}

/// Each change to the rules, in an order in which all of them are possible.
async fn changes(two: &Two) -> Vec<(&'static str, String, Value)> {
    let nothing = Value::Null;
    let get =
        async |path: &str| two.call(&two.ada, "get", path, &nothing).await.1["api_response"].take();
    let mut dlp = get("/api/v4/dlp/policy").await["items"][0].clone();
    dlp["name"] = json!("ours");
    dlp["is_builtin"] = json!(false);
    let mut way = get("/api/v4/transfer/policy").await["items"][0].clone();
    way["name"] = json!("ours");
    way["is_builtin"] = json!(false);
    way["decryption_passwords"] = json!(["CANARY-1"]);
    let folder = json!({
        "id": "in", "name": "In", "kind": "watched_folder", "enabled": false, "watch_subdir": "in",
        "output_subdir": "out", "quarantine_subdir": "held", "profile_name": "default",
        "directional_policy_name": "one-way-low-to-high", "classification": "TLP:CLEAR",
        "target_classification": "TLP:GREEN",
    });
    let provider = json!({
        "id": "sso", "name": "SSO", "kind": "entra_saml", "enabled": true,
        "tenant_id": entra::TENANT, "origin": "https://gantry.example.org", "signing_certificate": entra::SIGNER.0, "role_mappings": { "admins": ["admin"] },
    });
    let platform = json!({
        "id": "ti", "name": "TI", "kind": "misp", "url": "https://misp.example.org", "api_token": "CANARY-2",
    });
    let logs = json!({
        "id": "logs", "name": "Logs", "kind": "splunk_hec", "target": "https://splunk.example.org",
        "hec_token": "CANARY-3", "audit_events": true,
    });
    let kim = json!({ "password": "CANARY-4 three quiet otters", "classification": "TLP:CLEAR" });
    let sha256 = "ab".repeat(32);
    let known = json!({ "type": "file", "hashes": { "sha256": sha256 }, "enabled": true });
    let safelist = "/api/v4/safelist";
    // To stop a partner cannot wait for somebody else. To let them back in can.
    let stop = json!({ "name": "Pilots", "words": ["pilots"], "reason": "Test" });
    let (status, stopped) = two
        .call(&two.ada, "post", "/api/v4/partners/stops", &stop)
        .await;
    assert_eq!(status, 200, "{stopped}");
    let stop = stopped["api_response"]["stop"]["id"].as_str().unwrap();
    vec![
        (
            "post",
            format!("/api/v4/partners/stops/{stop}/end"),
            json!({ "note": "New passwords", "end_links": true }),
        ),
        (
            "put",
            "/api/v4/cdr/policy/strict".into(),
            json!({ "description": "Not strict" }),
        ),
        ("post", "/api/v4/cdr/policy/strict/reset".into(), json!({})),
        (
            "put",
            "/api/v4/cdr/policy/ours".into(),
            json!({ "description": "Ours" }),
        ),
        ("delete", "/api/v4/cdr/policy/ours".into(), json!({})),
        (
            "put",
            "/api/v4/gatekeeper/profile/ours".into(),
            json!({ "cdr_enabled": false }),
        ),
        (
            "delete",
            "/api/v4/gatekeeper/profile/ours".into(),
            json!({}),
        ),
        ("put", "/api/v4/dlp/policy/ours".into(), dlp),
        ("delete", "/api/v4/dlp/policy/ours".into(), json!({})),
        ("put", "/api/v4/transfer/policy/ours".into(), way),
        ("delete", "/api/v4/transfer/policy/ours".into(), json!({})),
        ("put", "/api/v4/transfer/connectors/in".into(), folder),
        ("delete", "/api/v4/transfer/connectors/in".into(), json!({})),
        ("put", "/api/v4/auth/sso/providers/sso".into(), provider),
        (
            "post",
            "/api/v4/auth/sso/providers/sso/link".into(),
            json!({
                "username":"old-account", "tenant_id":entra::TENANT, "object_id":"7315dbe6-5118-43c8-a166-9cc67670ae56"
            }),
        ),
        (
            "delete",
            "/api/v4/user/old-account/sign-on".into(),
            json!({}),
        ),
        ("delete", "/api/v4/auth/sso/providers/sso".into(), json!({})),
        ("post", "/api/v4/intel/tip".into(), platform),
        ("delete", "/api/v4/intel/tip/ti".into(), json!({})),
        ("post", "/api/v4/system/sinks".into(), logs),
        ("delete", "/api/v4/system/sinks/logs".into(), json!({})),
        (
            "put",
            "/api/v4/system/without-antivirus".into(),
            json!({ "accept": true, "why": "another reason" }),
        ),
        (
            "put",
            "/api/v4/service/ClamAV".into(),
            json!({ "enabled": false }),
        ),
        ("post", safelist.into(), known),
        (
            "put",
            format!("{safelist}/enable/{sha256}"),
            json!({ "enabled": true }),
        ),
        ("post", "/api/v4/user/kim".into(), kim),
        ("delete", "/api/v4/user/kim/mfa".into(), json!({})),
        (
            "post",
            "/api/v4/user/kim".into(),
            json!({ "roles": ["approver"] }),
        ),
        ("post", "/api/v4/user/kim/passkey-code".into(), json!({})),
        ("delete", "/api/v4/user/kim".into(), json!({})),
    ]
}

#[tokio::test]
async fn nobody_changes_a_rule_alone() {
    let two = Two::new();
    let db = two.server.engine.db().clone();
    two.server.person("old-account", false);
    rusqlite::Connection::open(two.server.database())
        .unwrap()
        .execute(
            "INSERT INTO oidc_identities (provider_id,issuer,subject,username,created_at)
         VALUES ('old','previous','subject','old-account','2026-01-01T00:00:00Z')",
            [],
        )
        .unwrap();
    let mut tried = Vec::new();
    for (method, path, body) in changes(&two).await {
        let what = format!("{method} {path}");
        if path.contains("/enable/") {
            let (status, reply) = two
                .call(&two.ada, "put", &path, &json!({ "enabled": false }))
                .await;
            assert_eq!(status, 200, "anybody can turn it off: {reply}");
        }
        if path.ends_with("/mfa") {
            db.put_user_mfa(&UserMfaRecord {
                username: "kim".to_string(),
                secret_b32: "CANARY-5".to_string(),
                enabled: true,
                enrolled_at: None,
                last_used_step: None,
                recovery_hashes: Vec::new(),
            })
            .unwrap();
        }
        let before = two.entries();
        let id = two.ask(method, &path, &body).await;
        assert_eq!(two.entries(), before + 1, "{what} did more than ask");
        assert_eq!(two.last("change.ask")["actor"], "ada");

        let list = two.waiting().await;
        assert_eq!(list.as_array().unwrap().len(), 1, "{list}");
        assert!(
            !list.to_string().contains("CANARY"),
            "{what} shows a secret: {list}"
        );
        let kind = list[0]["kind"].as_str().unwrap();
        // Also of what will be gone.
        assert!(
            !list[0]["differences"].as_array().unwrap().is_empty(),
            "{what}: {list}"
        );
        assert!(["create", "change", "delete"].contains(&kind));

        let (status, why) = two.decide(&two.ada, &id, true).await;
        assert!(
            status == 409 && why.contains("you asked for it"),
            "{what}: {status} {why}"
        );
        let (status, why) = two.decide(&two.eve, &id, true).await;
        assert_eq!(status, 200, "{what}: {why}");
        let action = list[0]["action"].as_str().unwrap();
        let done = two.last(action);
        assert_eq!(done["detail"]["approved_by"], "eve", "{what}: {done}");
        assert_eq!(done["actor"], "ada", "{what}");
        assert_eq!(two.last("change.approve")["actor"], "eve");
        let (status, _) = two.decide(&two.eve, &id, true).await;
        assert_eq!(status, 404, "{what}: it is made once");
        tried.push(what);
    }
    assert!(db.get_user("kim").unwrap().is_none());

    // The tools of the MCP server that change something.
    let tool = async |name: &str, arguments: Value| {
        let body = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": name, "arguments": arguments },
        });
        two.call(&two.ada, "post", "/api/v4/mcp", &body)
            .await
            .1
            .to_string()
    };
    let hash = json!({ "sha256": "c".repeat(64) });
    let reply = tool("add_safelist", hash.clone()).await;
    assert!(reply.contains("has to approve this change"), "{reply}");
    assert!(db.get_safelist(&"c".repeat(64)).unwrap().is_none());
    let id = two.waiting().await[0]["id"].as_str().unwrap().to_string();
    assert_eq!(two.decide(&two.eve, &id, true).await.0, 200);
    assert!(db.get_safelist(&"c".repeat(64)).unwrap().unwrap().enabled);
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" });
    let (_, reply) = two.call(&two.ada, "post", "/api/v4/mcp", &body).await;
    let tools = reply["result"]["tools"].as_array().unwrap().iter();
    let writes: Vec<&str> = tools
        .filter(|tool| tool["annotations"]["readOnlyHint"] != true)
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        writes, MCP_TOOLS_THAT_WRITE,
        "say here whether a new one has to wait"
    );

    // Every other route that is only for administrators has to be known as harmless.
    let jo = two.server.person("jo", false);
    let is_like = |path: &str, real: &str| {
        let (path, real): (Vec<_>, Vec<_>) = (path.split('/').collect(), real.split('/').collect());
        path.len() == real.len()
            && path
                .iter()
                .zip(&real)
                .all(|(a, b)| a == b || a.starts_with('{'))
    };
    let mut left: Vec<&str> = ONE_IS_ENOUGH.to_vec();
    let mut unclear = Vec::new();
    for (path, method) in routes()
        .iter()
        .filter(|(path, method)| *method != "get" && !path.ends_with("/logout"))
    {
        let what = format!("{method} {path}");
        let (_, reply) = two
            .call(&jo, method, &path.replace(['{', '}'], ""), &json!({}))
            .await;
        if !reply
            .to_string()
            .contains("Administrator privileges required")
        {
            continue;
        }
        let waits = tried.iter().any(|real| is_like(&what, real));
        if waits == left.contains(&what.as_str()) {
            unclear.push(what.clone());
        }
        left.retain(|known| *known != what);
    }
    assert_eq!(unclear, [""; 0], "say here whether these have to wait");
    assert_eq!(left, [""; 0], "these do not exist");
}

#[tokio::test]
async fn a_change_is_only_made_as_it_was_shown() {
    let two = Two::new();
    let path = "/api/v4/cdr/policy/strict";
    let name = |text: &str| json!({ "description": text });
    let now = || {
        let policy = two
            .server
            .engine
            .db()
            .get_cdr_policy("strict")
            .unwrap()
            .unwrap();
        policy.description
    };
    let shipped = now();

    // Mistakes are found at once, and nothing waits.
    let wrong = json!({ "descripton": "x" });
    assert_eq!(two.call(&two.ada, "put", path, &wrong).await.0, 400);
    // Saving what is there already changes nothing.
    assert_eq!(
        two.call(&two.ada, "put", path, &name(&shipped)).await.0,
        200
    );
    assert_eq!(two.waiting().await, json!([]));

    // Whoever asks again means the newer one.
    let first = two.ask("put", path, &name("One")).await;
    let second = two.ask("put", path, &name("Two")).await;
    let list = two.waiting().await;
    let shown = json!([{ "field": "description", "from": shipped, "to": "Two" }]);
    assert_eq!(
        (list.as_array().unwrap().len(), &list[0]["differences"]),
        (1, &shown)
    );
    assert_eq!(two.decide(&two.eve, &first, true).await.0, 404);

    // Somebody else changes it first, so Ada's would undo that without anybody seeing it.
    let (_, reply) = two.call(&two.eve, "put", path, &name("Eve's")).await;
    let other = reply["api_response"]["waits_for_approval"]
        .as_str()
        .unwrap();
    assert_eq!(two.decide(&two.ada, other, true).await.0, 200);
    let (status, why) = two.decide(&two.eve, &second, true).await;
    assert!(status == 409 && why.contains("in the meantime"), "{why}");
    assert_eq!((now().as_str(), two.waiting().await), ("Eve's", json!([])));
    assert_eq!(two.last("change.approve")["outcome"], "failure");

    // Refused, or taken back.
    for (who, action) in [(&two.eve, "change.refuse"), (&two.ada, "change.withdraw")] {
        let id = two.ask("put", path, &name("Three")).await;
        assert_eq!(two.decide(who, &id, false).await.0, 200);
        assert_eq!(two.last(action)["target"], "strict");
    }
    assert_eq!(now(), "Eve's");

    // A policy that is in use by the time somebody approves that it goes.
    let ours = "/api/v4/cdr/policy/ours";
    let id = two.ask("put", ours, &name("Ours")).await;
    assert_eq!(two.decide(&two.eve, &id, true).await.0, 200);
    let gone = two.ask("delete", ours, &json!({})).await;
    let uses = json!({ "cdr_policy_name": "ours" });
    let id = two.ask("put", "/api/v4/gatekeeper/profile/p", &uses).await;
    assert_eq!(two.decide(&two.eve, &id, true).await.0, 200);
    let (status, why) = two.decide(&two.eve, &gone, true).await;
    assert!(status == 409 && why.contains("still referenced"), "{why}");
}

#[tokio::test]
async fn who_can_decide_and_what_one_can_do_alone() {
    let two = Two::new();
    let db = two.server.engine.db().clone();
    let path = "/api/v4/cdr/policy/strict";
    let change = json!({ "description": "x" });

    // Not a program with a key, and nobody who is no administrator.
    let id = two.ask("put", path, &change).await;
    let jo = two.server.person("jo", false);
    assert_eq!(two.decide(&jo, &id, true).await.0, 403);
    assert_eq!(
        two.call(&jo, "get", "/api/v4/change", &json!(null)).await.0,
        403
    );
    let key = "k".repeat(40);
    let record: ApiKeyRecord = serde_json::from_value(json!({
        "name": "k", "key_hash": gantry_store::hash_api_key(&key), "acl": ["E"], "created": chrono::Utc::now(),
    }))
    .unwrap();
    db.add_user_api_key("eve", "k", record).unwrap();
    let request = axum::http::Request::post(format!("/api/v4/change/{id}"))
        .header("authorization", format!("Bearer {key}"))
        .header("content-type", "application/json")
        .body(axum::body::Body::from(r#"{"approve":true}"#))
        .unwrap();
    let reply = tower::ServiceExt::oneshot(two.server.app.clone(), request)
        .await
        .unwrap();
    assert_eq!(reply.status(), 403);

    // An account that somebody has got into can be turned off at once, but not that of an administrator,
    // and nothing else can be changed on the way.
    let (off, more) = (
        json!({ "is_active": false }),
        json!({ "is_active": false, "roles": ["approver"] }),
    );
    two.ask("post", "/api/v4/user/jo", &more).await;
    two.ask("post", "/api/v4/user/eve", &off).await;
    assert_eq!(
        two.call(&two.ada, "post", "/api/v4/user/jo", &off).await.0,
        200
    );
    assert!(!db.get_user("jo").unwrap().unwrap().is_active);
    two.ask("post", "/api/v4/user/jo", &json!({ "is_active": true }))
        .await;
    two.ask(
        "post",
        "/api/v4/user/ada",
        &json!({ "roles": ["approver"] }),
    )
    .await;
    let own = json!({ "name": "Ada L" });
    assert_eq!(
        two.call(&two.ada, "post", "/api/v4/user/ada", &own).await.0,
        200
    );
    // Gantry writes there that something waits.
    let own = json!({ "email": "ada@example.org" });
    two.ask("post", "/api/v4/user/ada", &own).await;
    // Also with a key that may not administer.
    let key = json!({ "name": "x", "acl": ["W"] });
    let (_, made) = two
        .call(&two.ada, "post", "/api/v4/auth/apikey", &key)
        .await;
    let request = axum::http::Request::builder()
        .method("POST")
        .uri("/api/v4/user/ada")
        .header("content-type", "application/json")
        .header("x-user", "ada")
        .header("x-apikey", made["api_response"]["apikey"].as_str().unwrap())
        .body(axum::body::Body::from(own.to_string()))
        .unwrap();
    let reply = two.server.app.clone().oneshot(request).await.unwrap();
    assert_eq!(reply.status().as_u16(), 202);

    // Whoever asked is no administrator any more.
    db.update_existing_user_atomic("ada", |user| {
        user.is_admin = false;
        Ok(())
    })
    .unwrap();
    let (status, why) = two.decide(&two.eve, &id, true).await;
    assert!(
        status == 409 && why.contains("no administrator any more"),
        "{why}"
    );

    // Eve is alone now. Else she could not even add a second administrator.
    let (status, reply) = two.call(&two.eve, "put", path, &change).await;
    assert_eq!(status, 200, "{reply}");
    assert_eq!(two.last("change.alone")["target"], "strict");
}

/// Whose sign-in went away with an upgrade cannot approve anything, so nobody waits for them.
#[tokio::test]
async fn an_administrator_who_lost_their_sign_in_is_not_waited_for() {
    let two = Two::new();
    let path = "/api/v4/gatekeeper/profile/strict";
    let (_, profile) = two.call(&two.ada, "get", path, &json!({})).await;
    let mut change = profile["api_response"].clone();
    change["description"] = json!("Changed by one of two");
    let (status, reply) = two.call(&two.ada, "put", path, &change).await;
    assert_eq!(status, 202, "eve can approve it: {reply}");

    rusqlite::Connection::open(two.server.database())
        .unwrap()
        .execute(
            "INSERT INTO oidc_identities (provider_id,issuer,subject,username,created_at)
         VALUES ('okta','previous','subject','eve','2026-01-01T00:00:00Z')",
            [],
        )
        .unwrap();
    let (status, reply) = two.call(&two.ada, "put", path, &change).await;
    assert_eq!(status, 200, "{reply}");
    assert_eq!(two.last("change.alone")["actor"], "ada");
}

/// What somebody who wants to get around the second administrator would try.
#[tokio::test]
async fn what_is_shown_is_what_is_done() {
    let two = Two::new();
    let db = two.server.engine.db().clone();
    let differences = async || {
        let list = two.waiting().await;
        let last = list.as_array().unwrap().last().unwrap().clone();
        last["differences"].as_array().unwrap().clone()
    };
    let difference = async |field: &str| {
        let all = differences().await;
        let found = all.iter().find(|it| it["field"] == field);
        found
            .cloned()
            .unwrap_or_else(|| panic!("{field} is not in {all:?}"))
    };

    // An entry of the safelist keeps the hash that it has, whatever a new one says.
    let entry = |byte: &str, enabled: bool| {
        let hashes = json!({ "sha256": byte.repeat(32) });
        json!({ "id": "payroll", "type": "file", "hashes": hashes, "enabled": enabled })
    };
    let safelist = "/api/v4/safelist";
    assert_eq!(
        two.call(&two.ada, "post", safelist, &entry("ee", false))
            .await
            .0,
        200
    );
    two.ask("post", safelist, &entry("00", true)).await;
    let hash = difference("hashes.sha256").await;
    assert_eq!(
        (&hash["from"], &hash["to"]),
        (&json!("ee".repeat(32)), &json!("ee".repeat(32)))
    );
    two.ask(
        "put",
        "/api/v4/safelist/enable/payroll",
        &json!({ "enabled": true }),
    )
    .await;
    assert_eq!(
        difference("hashes.sha256").await["to"],
        json!("ee".repeat(32))
    );

    // Something new without an end says so, and not that something is hidden.
    let mut forever = entry("aa", true);
    forever["id"] = json!("forever");
    two.ask("post", safelist, &forever).await;
    assert_eq!(difference("expires").await["to"], Value::Null);

    // Names that somebody chose do not hide a change, and no setting is taken for a secret.
    let provider = |more: Value| {
        let mut provider = json!({
            "id": "sso", "name": "SSO", "kind": "entra_saml", "enabled": true,
            "tenant_id": entra::TENANT, "origin": "https://gantry.example.org", "signing_certificate": entra::SIGNER.0, "role_mappings": {},
        });
        provider
            .as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        provider
    };
    let sso = "/api/v4/auth/sso/providers/sso";
    let id = two.ask("put", sso, &provider(json!({}))).await;
    assert_eq!(two.decide(&two.eve, &id, true).await.0, 200);
    let more = json!({
        "role_mappings": { "stats": ["admin"], "turkey": ["admin"] },
        "origin": "https://other.example.org",
    });
    two.ask("put", sso, &provider(more)).await;
    for field in ["role_mappings.stats", "role_mappings.turkey"] {
        assert_eq!(difference(field).await["to"], json!(["admin"]));
    }
    assert_eq!(
        difference("origin").await["to"],
        "https://other.example.org"
    );

    // Letters that nobody sees, and addresses that seem to lead elsewhere.
    let logs = json!({
        "id": "a", "name": "Logs\u{202e}gol", "kind": "generic_webhook",
        "target": "https://siem.example.org@evil.example.org/in?key=CANARY-1",
    });
    two.ask("post", "/api/v4/system/sinks", &logs).await;
    let address = difference("kind.url").await["to"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        address.starts_with("https://evil.example.org/in (with"),
        "{address}"
    );
    assert!(!address.contains("CANARY"));
    assert_eq!(difference("name").await["to"], "Logs‹U+202E›gol");
    let hook = |to: &str| json!({ "id": "b", "name": "B", "kind": "generic_webhook", "target": format!("https://relay.example.org/in?to={to}") });
    let id = two.ask("post", "/api/v4/system/sinks", &hook("a")).await;
    assert_eq!(two.decide(&two.eve, &id, true).await.0, 200);
    two.ask("post", "/api/v4/system/sinks", &hook("b")).await;
    let to = difference("kind.url").await["to"].to_string();
    assert!(
        to.contains("The part that is not shown is different."),
        "{to}"
    );

    // Destinations that come from the environment are only in memory.
    let sink = serde_json::from_value(json!({
        "id": "env-hook", "name": "Logs", "kind": { "type": "generic_webhook", "url": "https://siem.example.org" },
    }));
    two.server.engine.sinks().add_sink(sink.unwrap()).unwrap();
    db.delete_siem_sink("env-hook").unwrap();
    two.ask("delete", "/api/v4/system/sinks/env-hook", &json!({}))
        .await;
    assert_eq!(
        difference("kind.url").await["from"],
        "https://siem.example.org"
    );
}

#[tokio::test]
async fn nobody_can_stop_the_others() {
    let two = Two::new();
    let db = two.server.engine.db().clone();
    let off = json!({ "is_active": false });
    let ask = async |who: &str, method: &str, path: &str, body: &Value| {
        let (status, reply) = two.call(who, method, path, body).await;
        assert_eq!(status, 202, "{reply}");
        reply["api_response"]["waits_for_approval"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let bob = two.server.person("bob", true);

    // Ada cannot refuse that she loses her account, nor stop it by changing something of her own.
    let id = ask(&two.eve, "post", "/api/v4/user/ada", &off).await;
    let (status, why) = two.decide(&two.ada, &id, false).await;
    assert!(status == 409 && why.contains("your own account"), "{why}");
    let own = json!({ "name": "Ada Again" });
    assert_eq!(
        two.call(&two.ada, "post", "/api/v4/user/ada", &own).await.0,
        200
    );

    // Nor fill the list, nor sign the others out.
    for n in 0..20 {
        ask(
            &two.ada,
            "put",
            &format!("/api/v4/cdr/policy/p{n}"),
            &json!({}),
        )
        .await;
    }
    let (status, reply) = two
        .call(&two.ada, "put", "/api/v4/cdr/policy/more", &json!({}))
        .await;
    assert_eq!(status, 409, "{reply}");
    let policy = json!({ "description": "x" });
    ask(&two.eve, "put", "/api/v4/cdr/policy/more", &policy).await;
    ask(&bob, "delete", "/api/v4/user/eve/mfa", &json!({})).await;
    assert_eq!(
        two.call(&two.eve, "get", "/api/v4/user/whoami", &json!(null))
            .await
            .0,
        200
    );

    assert_eq!(two.decide(&bob, &id, true).await.0, 200);
    assert!(!db.get_user("ada").unwrap().unwrap().is_active);

    // Two approvals at the same moment: the second one sees what the first one did.
    let path = "/api/v4/cdr/policy/strict";
    let first = ask(&two.eve, "put", path, &json!({ "description": "One" })).await;
    let second = ask(&bob, "put", path, &json!({ "description": "Two" })).await;
    let (a, b) = tokio::join!(
        two.decide(&bob, &first, true),
        two.decide(&two.eve, &second, true)
    );
    let mut found = [a.0, b.0];
    found.sort();
    assert_eq!(found, [200, 409], "{a:?} {b:?}");

    // A folder whose rules are gone by the time somebody approves it.
    let profile = "/api/v4/gatekeeper/profile/p";
    let id = ask(&bob, "put", profile, &json!({})).await;
    assert_eq!(two.decide(&two.eve, &id, true).await.0, 200);
    let folder = json!({
        "id": "in", "name": "In", "kind": "watched_folder", "enabled": false, "watch_subdir": "in",
        "output_subdir": "out", "quarantine_subdir": "held", "profile_name": "p",
        "directional_policy_name": "one-way-low-to-high", "classification": "TLP:CLEAR",
        "target_classification": "TLP:GREEN",
    });
    let folder = ask(&bob, "put", "/api/v4/transfer/connectors/in", &folder).await;
    let gone = ask(&bob, "delete", profile, &json!({})).await;
    assert_eq!(two.decide(&two.eve, &gone, true).await.0, 200);
    let (status, why) = two.decide(&two.eve, &folder, true).await;
    assert!(status == 409 && why.contains("'p' not found"), "{why}");
}

#[tokio::test]
async fn a_marking_is_not_shown_to_those_who_may_not_see_it() {
    let two = Two::new();
    let db = two.server.engine.db().clone();
    db.update_existing_user_atomic("eve", |user| {
        user.classification = "TLP:GREEN".to_string();
        Ok(())
    })
    .unwrap();
    let entry = |marking: &str, enabled: bool| {
        json!({
            "id": "red", "type": "tag", "tag": { "type": "network.static.domain", "value": "red.example.org" },
            "classification": marking, "enabled": enabled,
        })
    };
    let safelist = "/api/v4/safelist";
    let (status, reply) = two
        .call(&two.ada, "post", safelist, &entry("TLP:RED", false))
        .await;
    assert_eq!(status, 200, "{reply}");
    // Nobody else could approve it.
    let (status, reply) = two
        .call(&two.ada, "post", safelist, &entry("TLP:CLEAR", true))
        .await;
    assert!(
        status == 409 && reply.to_string().contains("none has the clearance"),
        "{reply}"
    );

    let bob = two.server.person("bob", true);
    let id = two.ask("post", safelist, &entry("TLP:CLEAR", true)).await;
    assert_eq!(two.waiting().await, json!([]));
    assert_eq!(two.decide(&two.eve, &id, true).await.0, 404);
    assert_eq!(two.decide(&bob, &id, true).await.0, 200);
}

/// A save that changes nothing needs nobody else. But it must not bring back what was before a change that
/// somebody approved while it was on its way.
#[tokio::test]
async fn a_save_that_changes_nothing_looks_again() {
    let two = Two::new();
    let ada = two.server.engine.db().get_user("ada").unwrap().unwrap();
    let done = Arc::new(AtomicUsize::new(0));
    for (changes_at, is_made) in [(9, true), (1, false)] {
        let looks = AtomicUsize::new(0);
        let now = move || {
            let is_changed = looks.fetch_add(1, Ordering::Relaxed) >= changes_at;
            Ok(json!({ "is_admin": !is_changed }))
        };
        let work = {
            let done = done.clone();
            async move { Ok(done.fetch_add(1, Ordering::Relaxed)) }
        };
        let before = done.load(Ordering::Relaxed);
        let result = agreed(&two.server.state, &ada, now, |_| Ok(None), work).await;
        assert_eq!(result.is_ok(), is_made);
        assert_eq!(done.load(Ordering::Relaxed) > before, is_made);
    }
}

#[tokio::test]
async fn a_new_password_drops_what_was_asked_for() {
    let two = Two::new();
    let bob = two.server.person("bob", true);
    let policy = json!({ "description": "From a thief" });
    let id = two.ask("put", "/api/v4/cdr/policy/strict", &policy).await;
    let password = json!({ "password": "three quiet otters", "must_change_password": true });
    let (_, reply) = two.call(&bob, "post", "/api/v4/user/ada", &password).await;
    let reset = reply["api_response"]["waits_for_approval"]
        .as_str()
        .unwrap();
    assert_eq!(two.decide(&two.eve, reset, true).await.0, 200);
    assert_eq!(two.decide(&two.eve, &id, true).await.0, 404);
    assert_eq!(two.last("change.drop")["detail"]["asked_by"], "ada");
}

/// An external engine can clear every file, so the key of one administrator is not enough to be one.
#[tokio::test]
async fn an_administrator_is_no_external_service() {
    let two = Two::new();
    let key = "k".repeat(40);
    let record: ApiKeyRecord = serde_json::from_value(json!({
        "name": "k", "key_hash": gantry_store::hash_api_key(&key), "acl": ["E"], "created": chrono::Utc::now(),
    }))
    .unwrap();
    let db = two.server.engine.db().clone();
    db.add_user_api_key("ada", "k", record).unwrap();
    let engine = json!({
        "name": "Engine", "version": "1.0.0", "description": "Says that all is well", "stage": "CORE",
        "category": "Antivirus", "accepts": ".*",
    })
    .to_string();
    let register = |app: axum::Router| {
        let request = axum::http::Request::put("/api/v1/service/register")
            .header("authorization", format!("Bearer {key}"))
            .header("content-type", "application/json")
            .body(axum::body::Body::from(engine.clone()))
            .unwrap();
        tower::ServiceExt::oneshot(app, request)
    };
    let reply = register(two.server.app.clone()).await.unwrap();
    assert_eq!(reply.status(), 403);
    assert!(db.get_service("Engine").unwrap().is_none());
    let one = two.server.state.clone().with_two_administrators(false);
    let reply = register(gantry_server::build_router(one)).await.unwrap();
    assert_eq!(reply.status(), 200);
}

#[tokio::test]
async fn the_others_get_a_mail_that_something_waits() {
    let (address, mails) = mail_server().await;
    std::env::set_var("GANTRY_NOTIFY_SMTP_ADDR", address);
    let two = Two::new();
    for name in ["ada", "eve"] {
        let set = |user: &mut gantry_models::User| {
            user.email = Some(format!("{name}@example.org"));
            Ok(())
        };
        two.server
            .engine
            .db()
            .update_existing_user_atomic(name, set)
            .unwrap();
    }
    // The other tests send some too.
    let ours = || {
        let mut mails = mails.lock().unwrap().clone();
        mails.retain(|(to, _)| to.ends_with("@example.org"));
        mails
    };
    for n in 0..3 {
        let path = format!("/api/v4/cdr/policy/secret-{n}");
        two.ask("put", &path, &json!({ "description": "x" })).await;
    }
    for _ in 0..200 {
        if !ours().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let mails = ours();
    assert_eq!(mails.len(), 1, "{mails:?}");
    let (to, text) = &mails[0];
    assert_eq!(to, "eve@example.org");
    assert!(
        text.contains("ada asks for a change") && !text.contains("secret-"),
        "{text}"
    );
}

/// Somebody gets the role long after somebody else chose their password.
#[tokio::test]
async fn whoever_approves_sees_who_else_can_use_the_account() {
    let two = Two::new();
    let password = json!({ "password": "three quiet otters", "classification": "TLP:CLEAR" });
    let id = two.ask("post", "/api/v4/user/sam", &password).await;
    assert_eq!(two.decide(&two.eve, &id, true).await.0, 200);
    let field = async |name: &str| {
        let list = two.waiting().await;
        let all = list[0]["differences"].as_array().unwrap().clone();
        all.into_iter().find(|it| it["field"] == name)
    };
    let promote = json!({ "is_admin": true });
    two.ask("post", "/api/v4/user/sam", &promote).await;
    assert_eq!(field("knows_the_password").await.unwrap()["to"], "ada");
    // It did not change, and the page would say that there is a new one.
    assert_eq!(field("password").await, None);

    let sam = two.server.engine.db().create_session("sam", 600).unwrap();
    let sam = format!("gantry_session={}", sam.token);
    let own = json!({ "password": "four louder otters", "current_password": "three quiet otters" });
    let (status, reply) = two.call(&sam, "post", "/api/v4/user/sam", &own).await;
    assert_eq!(status, 200, "{reply}");
    two.ask("post", "/api/v4/user/sam", &promote).await;
    assert_eq!(
        field("knows_the_password").await.unwrap()["to"],
        Value::Null
    );

    // Where Gantry writes to an administrator is not for one alone to change.
    let mail = json!({ "email": "ada@example.org" });
    two.ask("post", "/api/v4/user/eve", &mail).await;
    let (status, _) = two.call(&two.ada, "post", "/api/v4/user/sam", &mail).await;
    assert_eq!(status, 200);
}

/// Somebody whose sign-in went away is no second administrator. If they counted as one, the last other who
/// can sign in would be turned off, and the next change would need nobody.
#[tokio::test]
async fn those_who_lost_their_sign_in_are_not_among_the_two_who_stay() {
    let two = Two::new();
    two.server.person("zoe", true);
    let state = two
        .server
        .state
        .clone()
        .with_confirmed_roles(365)
        .with_unused_days(45);
    take_unconfirmed_roles(&state).await.unwrap();
    let conn = rusqlite::Connection::open(two.server.database()).unwrap();
    conn.execute_batch(
        "INSERT INTO oidc_identities (provider_id,issuer,subject,username,created_at)
         VALUES ('okta','previous','subject','zoe','2026-01-01T00:00:00Z');
         UPDATE roles_confirmed SET at = '2020-01-01T00:00:00Z' WHERE username = 'eve';
         DELETE FROM sessions WHERE username = 'eve';",
    )
    .unwrap();
    let db = two.server.engine.db();
    let idle = chrono::Utc::now() - chrono::Duration::days(46);
    db.update_existing_user_atomic("eve", |user| {
        user.created = idle;
        Ok(())
    })
    .unwrap();
    assert_eq!(turn_off_unused(&state).await.unwrap(), 0, "eve has to stay");
    assert_eq!(take_unconfirmed_roles(&state).await.unwrap(), 0);
    let eve = db.get_user("eve").unwrap().unwrap();
    assert!(eve.is_active && eve.is_admin);

    // Zoe can go at any time, because nobody can sign in with that account.
    conn.execute_batch("DELETE FROM sessions WHERE username = 'zoe'")
        .unwrap();
    db.update_existing_user_atomic("zoe", |user| {
        user.created = idle;
        Ok(())
    })
    .unwrap();
    assert_eq!(turn_off_unused(&state).await.unwrap(), 1);
    assert!(!db.get_user("zoe").unwrap().unwrap().is_active);
    assert!(db.get_user("eve").unwrap().unwrap().is_active);
}

/// With one administrator left, that one would need nobody.
#[tokio::test]
async fn gantry_leaves_two_administrators_by_itself() {
    let two = Two::new();
    let state = two
        .server
        .state
        .clone()
        .with_confirmed_roles(365)
        .with_unused_days(45);
    take_unconfirmed_roles(&state).await.unwrap();
    let conn = rusqlite::Connection::open(two.server.database()).unwrap();
    conn.execute_batch(
        "UPDATE roles_confirmed SET at = '2020-01-01T00:00:00Z';
         DELETE FROM sessions;",
    )
    .unwrap();
    let db = two.server.engine.db();
    for name in ["ada", "eve"] {
        let old = "2020-01-01T00:00:00Z".parse().unwrap();
        db.update_existing_user_atomic(name, |user| {
            user.created = old;
            Ok(())
        })
        .unwrap();
    }
    assert_eq!(take_unconfirmed_roles(&state).await.unwrap(), 0);
    assert_eq!(turn_off_unused(&state).await.unwrap(), 0);
    let alone = state.with_two_administrators(false);
    assert_eq!(take_unconfirmed_roles(&alone).await.unwrap(), 1);
}

/// The code for a passkey goes to whoever approves it. Whoever asked can know the password already.
#[tokio::test]
async fn only_the_one_who_approves_gets_the_code_for_a_passkey() {
    let two = Two::new();
    let db = two.server.engine.db().clone();
    two.server.person("jo", false);
    let id = two
        .ask("post", "/api/v4/user/jo/passkey-code", &json!({}))
        .await;
    let path = format!("/api/v4/change/{id}");
    let (status, reply) = two
        .call(&two.eve, "post", &path, &json!({ "approve": true }))
        .await;
    assert_eq!(status, 200, "{reply}");
    let left = &reply["api_response"]["for_you"];
    assert_eq!(left["username"], "jo");
    let code = left["passkey_code"].as_str().unwrap();
    assert_eq!(code.len(), 19, "{code}");
    let (log, _) = db.list_audit_logs(20, 0, None).unwrap();
    assert!(!format!("{log:?}").contains(code));

    // Other changes leave nothing.
    let id = two
        .ask(
            "put",
            "/api/v4/cdr/policy/strict",
            &json!({ "description": "x" }),
        )
        .await;
    let path = format!("/api/v4/change/{id}");
    let (_, reply) = two
        .call(&two.eve, "post", &path, &json!({ "approve": true }))
        .await;
    assert_eq!(reply["api_response"]["for_you"], Value::Null);
}

/// Or that administrator could sign in as the other person, and approve what they ask for themselves.
#[tokio::test]
async fn nobody_gets_both_the_password_and_the_code_of_an_account() {
    let two = Two::new();
    let (ada, eve) = (&two.ada, &two.eve);
    let codes = || {
        let conn = rusqlite::Connection::open(two.server.database()).unwrap();
        let sql = "SELECT COUNT(*) FROM passkey_codes WHERE username = 'sam'";
        conn.query_row(sql, [], |row| row.get::<_, i64>(0)).unwrap()
    };
    let nothing = json!({});
    let (sam, code) = ("/api/v4/user/sam", "/api/v4/user/sam/passkey-code");
    let first = json!({ "password": "three quiet otters", "classification": "TLP:CLEAR" });
    let id = two.ask("post", sam, &first).await;
    assert_eq!(two.decide(eve, &id, true).await.0, 200);

    // Ada chose the password, so she approves neither a code, nor a reset, nor the role.
    let promote = json!({ "is_admin": true });
    let mut waiting = Vec::new();
    for (method, path, body) in [
        ("post", code, &nothing),
        ("delete", "/api/v4/user/sam/mfa", &nothing),
        ("post", sam, &promote),
    ] {
        let id = two.ask_as(eve, method, path, body).await;
        let (status, why) = two.decide(ada, &id, true).await;
        assert!(
            status == 409 && why.contains("You chose the password"),
            "{path}: {status} {why}"
        );
        waiting.push(id);
    }
    let shown = two.waiting().await;
    assert_eq!(shown.as_array().unwrap().len(), 3, "all of them still wait");
    let reset = shown[1]["differences"].as_array().unwrap().iter();
    let knows = reset.clone().find(|it| it["field"] == "knows_the_password");
    assert_eq!(knows.unwrap()["to"], "ada");

    // Whoever changed it since can have been Ada, signed in as Sam.
    let session = two.server.engine.db().create_session("sam", 600).unwrap();
    let session = format!("gantry_session={}", session.token);
    let own = json!({ "password": "four louder otters", "current_password": "three quiet otters" });
    assert_eq!(two.call(&session, "post", sam, &own).await.0, 200);
    for id in &waiting {
        assert_eq!(two.decide(ada, id, true).await.0, 409);
    }
    let id = two.ask("post", sam, &promote).await;
    let shown = two.waiting().await;
    let last = shown.as_array().unwrap().last().unwrap()["differences"].to_string();
    assert!(
        last.contains(r#""field":"chose_the_password_before","from":"ada","to":"ada""#),
        "{last}"
    );
    assert_eq!(two.decide(eve, &id, true).await.0, 200);

    // The other way round it works, and a new password ends the code.
    let id = two.ask("post", code, &nothing).await;
    assert_eq!(two.decide(eve, &id, true).await.0, 200);
    assert_eq!(codes(), 1);
    let second = json!({ "password": "five sleepy otters" });
    let id = two.ask_as(eve, "post", sam, &second).await;
    assert_eq!(codes(), 1);
    assert_eq!(two.decide(ada, &id, true).await.0, 200);
    assert_eq!(codes(), 0);
}

/// What an approver saw about the password has to be true when the change is made.
#[tokio::test]
async fn a_change_is_not_made_after_somebody_else_chose_the_password() {
    let two = Two::new();
    let bob = two.server.person("bob", true);
    two.server.person("sam", false);
    let sam = "/api/v4/user/sam";
    let promotion = two.ask("post", sam, &json!({ "is_admin": true })).await;
    let password = json!({ "password": "three quiet otters" });
    let id = two.ask_as(&two.eve, "post", sam, &password).await;
    assert_eq!(two.decide(&bob, &id, true).await.0, 200);
    let (status, why) = two.decide(&bob, &promotion, true).await;
    assert!(
        status == 409 && why.contains("in the meantime"),
        "{status} {why}"
    );
    let account = two.server.engine.db().get_user("sam").unwrap().unwrap();
    assert!(!account.is_admin);

    // Also if the same person chose the one before, which Sam has changed.
    let session = two.server.engine.db().create_session("sam", 600).unwrap();
    let session = format!("gantry_session={}", session.token);
    let own = json!({ "password": "four louder otters", "current_password": "three quiet otters" });
    assert_eq!(two.call(&session, "post", sam, &own).await.0, 200);
    let nothing = json!({});
    let reset = two
        .ask_as(&two.eve, "delete", "/api/v4/user/sam/mfa", &nothing)
        .await;
    let password = json!({ "password": "five sleepy otters" });
    let id = two.ask_as(&two.eve, "post", sam, &password).await;
    assert_eq!(two.decide(&bob, &id, true).await.0, 200);
    let (status, why) = two.decide(&bob, &reset, true).await;
    assert!(
        status == 409 && why.contains("in the meantime"),
        "{status} {why}"
    );
}

/// One who cannot sign in because Entra ID fails would still be waited for, and nobody could put it right.
#[tokio::test]
async fn two_who_need_no_entra_id_have_to_remain() {
    let two = Two::new();
    for name in ["bob", "kim"] {
        two.server.person(name, true);
    }
    let conn = rusqlite::Connection::open(two.server.database()).unwrap();
    conn.execute_batch(
        "INSERT INTO former_sign_ons VALUES ('bob', '2026-01-01T00:00:00Z'),
                                            ('kim', '2026-01-01T00:00:00Z')",
    )
    .unwrap();
    for (method, path, body) in changes(&two).await {
        if path.ends_with("/providers/sso") && method == "put" {
            let id = two.ask(method, &path, &body).await;
            assert_eq!(two.decide(&two.eve, &id, true).await.0, 200);
        }
    }
    let link = async |name: &str, object: &str| {
        let body = json!({ "username": name, "tenant_id": entra::TENANT, "object_id": object });
        let path = "/api/v4/auth/sso/providers/sso/link";
        let id = two.ask("post", path, &body).await;
        two.decide(&two.eve, &id, true).await
    };
    let (status, why) = link("bob", "7315dbe6-5118-43c8-a166-9cc67670ae56").await;
    assert_eq!(status, 200, "ada, eve and kim remain: {why}");
    // Without kim, ada and eve are the two. Without one of them, only one would remain.
    let id = two.ask("delete", "/api/v4/user/kim", &json!({})).await;
    assert_eq!(two.decide(&two.eve, &id, true).await.0, 200);
    conn.execute_batch("INSERT INTO former_sign_ons VALUES ('eve', '2026-01-01T00:00:00Z')")
        .unwrap();
    let (status, why) = link("eve", entra::TENANT).await;
    assert!(
        status == 409 && why.contains("Two administrators"),
        "{status} {why}"
    );
    for (method, body) in [
        ("post", json!({ "is_active": false })),
        ("post", json!({ "is_admin": false })),
        ("delete", json!({})),
    ] {
        let id = two.ask(method, "/api/v4/user/eve", &body).await;
        let (status, why) = two.decide(&two.eve, &id, true).await;
        assert!(
            status == 409 && why.contains("Two administrators"),
            "{method} {body}: {status} {why}"
        );
    }
    let eve = two.server.engine.db().get_user("eve").unwrap().unwrap();
    assert!(eve.is_active && eve.is_admin);
}

/// Somebody else can have asked with the password that the link ends.
#[tokio::test]
async fn linking_drops_what_was_asked_for_with_the_password() {
    let two = Two::new();
    let bob = two.server.person("bob", true);
    let conn = rusqlite::Connection::open(two.server.database()).unwrap();
    conn.execute_batch("INSERT INTO former_sign_ons VALUES ('bob', '2026-01-01T00:00:00Z')")
        .unwrap();
    for (method, path, body) in changes(&two).await {
        if path.ends_with("/providers/sso") && method == "put" {
            let id = two.ask(method, &path, &body).await;
            assert_eq!(two.decide(&two.eve, &id, true).await.0, 200);
        }
    }
    let policy = json!({ "description": "From a thief" });
    let path = "/api/v4/cdr/policy/strict";
    let asked = two.ask_as(&bob, "put", path, &policy).await;
    let link = json!({
        "username": "bob", "tenant_id": entra::TENANT,
        "object_id": "7315dbe6-5118-43c8-a166-9cc67670ae56",
    });
    let path = "/api/v4/auth/sso/providers/sso/link";
    let id = two.ask("post", path, &link).await;
    let (status, why) = two.decide(&two.eve, &id, true).await;
    assert_eq!(status, 200, "{why}");
    assert_eq!(two.waiting().await, json!([]));
    assert_eq!(two.decide(&two.eve, &asked, true).await.0, 404);
}

/// The password for somebody whose sign-in went away with an upgrade also needs two.
#[tokio::test]
async fn two_agree_on_the_password_of_a_retired_account() {
    let two = Two::new();
    let db = two.server.engine.db();
    let conn = rusqlite::Connection::open(two.server.database()).unwrap();
    for name in ["sam", "kim"] {
        two.server.person(name, false);
        conn.execute(
            "INSERT INTO oidc_identities (provider_id,issuer,subject,username,created_at)
             VALUES ('okta','previous',?1,?1,'2026-01-01T00:00:00Z')",
            [name],
        )
        .unwrap();
    }
    let password = json!({ "password": "three quiet otters" });
    let sam = two.ask("post", "/api/v4/user/sam", &password).await;
    let kim = two.ask("post", "/api/v4/user/kim", &password).await;
    assert_eq!(db.retired_sign_ons().unwrap().len(), 2);
    let (status, why) = two.decide(&two.eve, &sam, true).await;
    assert_eq!(status, 200, "{why}");
    assert_eq!(db.retired_sign_ons().unwrap(), [("kim".to_string(), true)]);
    assert_eq!(db.former_sign_ons().unwrap(), [("sam".to_string(), true)]);
    let changed = two.last("user.password_change");
    assert_eq!(changed["detail"]["old_sign_in_ended"], true, "{changed}");

    // Kim was linked while the other change waited.
    conn.execute_batch("UPDATE oidc_identities SET protocol = 'entra_saml' WHERE username = 'kim'")
        .unwrap();
    let before = db.get_user("kim").unwrap().unwrap().password_hash;
    let (status, why) = two.decide(&two.eve, &kim, true).await;
    assert_eq!(status, 409, "{why}");
    let kim = db.get_user("kim").unwrap().unwrap();
    assert!(kim.password_hash == before);
}

/// Approving takes a while if another change is in front, and that one can take the role away.
#[tokio::test]
async fn an_approver_without_the_role_does_not_count() {
    let two = Two::new();
    let db = two.server.engine.db().clone();
    let ada = db.get_user("ada").unwrap().unwrap();
    let work = {
        let db = db.clone();
        async move {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            db.update_existing_user_atomic("eve", |user| {
                user.is_admin = false;
                Ok(())
            })?;
            Ok(())
        }
    };
    let change = |_: &Value| Ok(Some(Change::new("user.update", "eve", json!({ "x": 1 }))));
    let asked = agreed(
        &two.server.state,
        &ada,
        || Ok(json!({ "x": 0 })),
        change,
        work,
    )
    .await;
    assert!(asked.is_err());
    let in_front = two.waiting().await[0]["id"].as_str().unwrap().to_string();
    let policy = json!({ "description": "x" });
    let id = two.ask("put", "/api/v4/cdr/policy/strict", &policy).await;
    let (first, second) = tokio::join!(
        two.decide(&two.eve, &in_front, true),
        two.decide(&two.eve, &id, true)
    );
    assert_eq!(first.0, 200, "{}", first.1);
    assert!(
        second.0 == 409 && second.1.contains("eve is no administrator any more"),
        "{second:?}"
    );
}

/// A change that is on its way is not in the list any more, from which a reset drops the others.
#[tokio::test]
async fn a_reset_also_stops_what_is_approved_already() {
    let two = Two::new();
    let state = &two.server.state;
    let bob = two.server.engine.db();
    two.server.person("bob", true);
    let bob = bob.get_user("bob").unwrap().unwrap();
    let work = {
        let state = state.clone();
        async move {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            forget_those_of(&state, "ada");
            Ok(())
        }
    };
    let change = |_: &Value| {
        let after = json!({ "x": 1 });
        Ok(Some(Change::new("user.mfa.reset", "ada", after)))
    };
    let asked = agreed(state, &bob, || Ok(json!({ "x": 0 })), change, work).await;
    assert!(asked.is_err());
    let in_front = two.waiting().await[0]["id"].as_str().unwrap().to_string();
    let policy = json!({ "description": "From a thief" });
    let id = two.ask("put", "/api/v4/cdr/policy/strict", &policy).await;
    let (first, second) = tokio::join!(
        two.decide(&two.eve, &in_front, true),
        two.decide(&two.eve, &id, true)
    );
    assert_eq!(first.0, 200, "{}", first.1);
    assert!(
        second.0 == 409 && second.1.contains("ada was signed out in the meantime"),
        "{second:?}"
    );
}

/// Checking a request can take a while, such as making the hash of a password.
#[tokio::test]
async fn what_came_before_a_reset_does_not_wait_after_it() {
    let two = Two::new();
    let state = &two.server.state;
    let ada = two.server.engine.db().get_user("ada").unwrap().unwrap();
    let came = Origin {
        began: Some(std::time::Instant::now()),
        ..Default::default()
    };
    forget_those_of(state, "ada");
    let change = |_: &Value| Ok(Some(Change::new("x", "x", json!({ "x": 1 }))));
    let asking = agreed(state, &ada, || Ok(json!({ "x": 0 })), change, async {
        Ok(())
    });
    assert!(asked_from(came, asking).await.is_err());
    let id = two.waiting().await[0]["id"].as_str().unwrap().to_string();
    let (status, why) = two.decide(&two.eve, &id, true).await;
    assert!(
        status == 409 && why.contains("ada was signed out in the meantime"),
        "{status} {why}"
    );
}

/// Whoever has a lost passkey can have asked for changes with it.
#[tokio::test]
async fn removing_a_passkey_drops_what_was_asked_for() {
    let two = Two::new();
    let db = two.server.engine.db().clone();
    let hash = hash_password("three quiet otters").unwrap();
    db.update_existing_user_atomic("ada", |user| {
        user.password_hash = hash.clone();
        Ok(())
    })
    .unwrap();
    let session = db.create_session("ada", 600).unwrap();
    let record = PasskeyRecord {
        id: "pk-1".to_string(),
        username: "ada".to_string(),
        name: "Lost phone".to_string(),
        host: "gantry.example.org".to_string(),
        credential_id: "x".to_string(),
        data: "{}".to_string(),
        created_at: chrono::Utc::now(),
        last_used_at: None,
    };
    let by = AddedBy {
        token: &session.token,
        password_hash: &hash,
        setup_code: None,
    };
    db.add_passkey(&record, &by, 600).unwrap();
    let session = db
        .create_session_with("ada", 600, SecondFactor::Passkey)
        .unwrap();
    let ada = format!("gantry_session={}", session.token);
    let policy = json!({ "description": "From a thief" });
    let id = two
        .ask_as(&ada, "put", "/api/v4/cdr/policy/strict", &policy)
        .await;
    let owner = json!({ "current_password": "three quiet otters" });
    let (status, reply) = two
        .call(&ada, "post", "/api/v4/auth/passkeys/pk-1/remove", &owner)
        .await;
    assert_eq!(status, 200, "{reply}");
    assert_eq!(two.decide(&two.eve, &id, true).await.0, 404);
    assert_eq!(two.last("change.drop")["detail"]["asked_by"], "ada");
}

/// Or an administrator could know a password, and nobody would know that they do.
#[tokio::test]
async fn a_password_is_not_stored_without_who_chose_it() {
    let two = Two::new();
    let db = two.server.engine.db();
    two.server.person("sam", false);
    let conn = rusqlite::Connection::open(two.server.database()).unwrap();
    conn.execute_batch("DROP TABLE passwords_given").unwrap();
    let before = db.get_user("sam").unwrap().unwrap().password_hash;
    let changed = db.update_account_atomic("sam", Some(Some("ada")), |user| {
        user.password_hash = "new".to_string();
        Ok(())
    });
    assert!(changed.is_err());
    let mut sam = db.get_user("sam").unwrap().unwrap();
    assert_eq!(sam.password_hash, before);
    sam.username = "kim".to_string();
    assert!(db.create_user_with_password_from(&sam, "ada").is_err());
    assert!(db.get_user("kim").unwrap().is_none());
}

#[path = "support/entra.rs"]
mod entra;
