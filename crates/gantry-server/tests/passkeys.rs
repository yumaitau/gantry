//! Signing in with passkeys, with a key made of software that answers like a real one.

use axum::body::{to_bytes, Body};
use axum::http::{header, Request};
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use gantry_core::{EngineConfig, GantryEngine};
use gantry_server::enterprise_auth::{hash_recovery_code, totp_code_at};
use gantry_server::passkeys::Passkeys;
use gantry_server::routes::passkeys::new_setup_code;
use gantry_server::{build_router, AppState};
use gantry_store::{
    hash_password, AddedBy, AddedPasskey, PasskeyRecord, SecondFactor, Storage, UsedPasskey,
    UserMfaRecord, MOST_PASSKEYS,
};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

const ADDRESS: &str = "https://gantry.example.gov.au";
const PASSWORD: &str = "green pumps run quietly";
const SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

fn code_now() -> String {
    let now = chrono::Utc::now().timestamp() as u64;
    totp_code_at(SECRET, now).unwrap()
}

struct Gantry {
    app: Router,
    engine: GantryEngine,
    _dir: tempfile::TempDir,
}

/// A reply: its status, its text, and the session that it opened
struct Reply(u16, Value, Option<String>);

impl Gantry {
    fn new(address: Option<&str>, is_required: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path(), Default::default()).unwrap();
        let engine = GantryEngine::new(storage, EngineConfig::default());
        engine.bootstrap().unwrap();
        // These tests are about something else than the antivirus.
        let nobody = gantry_store::WithoutAntivirus::new("test", "no antivirus here");
        engine.db().set_without_antivirus(Some(&nobody)).unwrap();
        let passkeys = address.map_or_else(Passkeys::default, |at| Passkeys::at(at).unwrap());
        let state =
            AppState::new(engine.clone(), false, None, 500).with_passkeys(passkeys, is_required);
        for (name, is_admin) in [("ada", true), ("bo", false)] {
            let user = serde_json::from_value(json!({
                "username": name, "name": name, "classification": "TLP:CLEAR", "roles": ["user"],
                "is_admin": is_admin, "is_active": true,
                "password_hash": hash_password(PASSWORD).unwrap(),
                "email": "a@example.test", "created": chrono::Utc::now(),
                "settings": { "classification": "TLP:CLEAR" },
            }));
            engine.db().put_user(&user.unwrap()).unwrap();
        }
        Self {
            app: build_router(state),
            engine,
            _dir: dir,
        }
    }

    async fn call(&self, session: &str, method: &str, path: &str, body: Value) -> Reply {
        let request = Request::builder()
            .method(method)
            .uri(format!("/api/v4/{path}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, session)
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let cookies = response.headers().get_all(header::SET_COOKIE).iter();
        let mut cookies = cookies.map(|c| c.to_str().unwrap().split(';').next().unwrap());
        let session = cookies.find(|c| c.starts_with("gantry_session=") && c.len() > 20);
        let session = session.map(str::to_string);
        let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        Reply(status, serde_json::from_slice(&body).unwrap(), session)
    }

    async fn login(&self, name: &str, more: Value) -> Reply {
        let mut body = json!({ "user": name, "password": PASSWORD });
        let more = more.as_object().unwrap().clone();
        body.as_object_mut().unwrap().extend(more);
        self.call("", "POST", "auth/login", body).await
    }

    /// Add `key` to the account of this session. Returns the new session.
    async fn add(&self, session: &str, key: &mut Key) -> String {
        self.add_with(session, key, json!({})).await
    }

    async fn add_with(&self, session: &str, key: &mut Key, more: Value) -> String {
        let Reply(status, asked, _) = self.start(session, more).await;
        assert_eq!(status, 200, "{asked}");
        let asked = &asked["api_response"];
        let answer = json!({
            "id": asked["id"], "name": "Blue key", "credential": key.made(&asked["options"]),
        });
        let Reply(status, added, session) = self
            .call(session, "POST", "auth/passkeys/finish", answer)
            .await;
        assert_eq!(status, 200, "{added}");
        assert_eq!(added["api_response"]["name"], "Blue key");
        session.unwrap()
    }

    async fn start(&self, session: &str, more: Value) -> Reply {
        let mut body = json!({ "current_password": PASSWORD });
        let more = more.as_object().unwrap().clone();
        body.as_object_mut().unwrap().extend(more);
        self.call(session, "POST", "auth/passkeys/start", body)
            .await
    }

    /// Give an account codes of an app, as if it had set them up
    fn with_codes(&self, name: &str) {
        let codes = UserMfaRecord {
            username: name.to_string(),
            secret_b32: SECRET.to_string(),
            enabled: true,
            enrolled_at: None,
            last_used_step: None,
            recovery_hashes: vec![
                hash_recovery_code("AAAA-BBBB-CCCC"),
                hash_recovery_code("DDDD-EEEE-FFFF"),
            ],
        };
        self.engine.db().put_user_mfa(&codes).unwrap();
    }

    /// What Gantry asks for after the right password
    async fn asked(&self, name: &str) -> Value {
        let Reply(status, asked, session) = self.login(name, json!({})).await;
        assert_eq!((status, session), (401, None), "{asked}");
        asked["api_response"]["passkey_required"].clone()
    }

    async fn answer(&self, asked: &Value, credential: Value) -> Reply {
        let answer = json!({ "id": asked["id"], "credential": credential });
        self.call("", "POST", "auth/login/passkey", answer).await
    }
}

struct Key {
    pair: EcdsaKeyPair,
    id: Vec<u8>,
    counter: u32,
    /// Where the browser says that it is
    origin: String,
    /// The address that the key was made for
    host: String,
    /// Whether its owner typed the PIN
    has_pin: bool,
}

impl Key {
    fn new(number: u8) -> Self {
        let random = SystemRandom::new();
        let method = &ECDSA_P256_SHA256_ASN1_SIGNING;
        let pair = EcdsaKeyPair::generate_pkcs8(method, &random).unwrap();
        Self {
            pair: EcdsaKeyPair::from_pkcs8(method, pair.as_ref(), &random).unwrap(),
            id: vec![number; 32],
            counter: 0,
            origin: ADDRESS.to_string(),
            host: "gantry.example.gov.au".to_string(),
            has_pin: true,
        }
    }

    fn client_data(&self, kind: &str, options: &Value) -> Vec<u8> {
        let data = json!({
            "type": kind, "challenge": options["challenge"], "origin": self.origin,
            "crossOrigin": false,
        });
        data.to_string().into_bytes()
    }

    /// The first part of what a key signs. `more` says that its public key follows.
    fn state(&mut self, more: u8) -> Vec<u8> {
        self.counter += 1;
        let pin = if self.has_pin { 4 } else { 0 };
        let mut data = Sha256::digest(self.host.as_bytes()).to_vec();
        data.push(1 | pin | more);
        data.extend(self.counter.to_be_bytes());
        data
    }

    /// The answer to being asked for a new passkey
    fn made(&mut self, options: &Value) -> Value {
        let mut data = self.state(0x40);
        data.extend([0; 16]);
        data.extend([0, 32]);
        data.extend(&self.id);
        // CBOR: the kind of key, its method, its curve, and the two halves of the point
        let point = &self.pair.public_key().as_ref()[1..];
        data.extend([0xA5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32]);
        data.extend(&point[..32]);
        data.extend([0x22, 0x58, 32]);
        data.extend(&point[32..]);
        let mut whole = b"\xA3\x63fmt\x64none\x67attStmt\xA0\x68authData\x58".to_vec();
        whole.push(data.len() as u8);
        whole.extend(data);
        json!({
            "id": URL_SAFE_NO_PAD.encode(&self.id), "rawId": URL_SAFE_NO_PAD.encode(&self.id),
            "type": "public-key",
            "response": {
                "attestationObject": URL_SAFE_NO_PAD.encode(whole),
                "clientDataJSON":
                    URL_SAFE_NO_PAD.encode(self.client_data("webauthn.create", options)),
            },
        })
    }

    /// The answer to being asked to sign in
    fn signed(&mut self, options: &Value) -> Value {
        let data = self.state(0);
        let client = self.client_data("webauthn.get", options);
        let message = [&data[..], &Sha256::digest(&client)].concat();
        let signature = self.pair.sign(&SystemRandom::new(), &message).unwrap();
        json!({
            "id": URL_SAFE_NO_PAD.encode(&self.id), "rawId": URL_SAFE_NO_PAD.encode(&self.id),
            "type": "public-key",
            "response": {
                "authenticatorData": URL_SAFE_NO_PAD.encode(data),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client),
                "signature": URL_SAFE_NO_PAD.encode(signature.as_ref()),
                "userHandle": null,
            },
        })
    }
}

async fn session(gantry: &Gantry, name: &str) -> String {
    let Reply(status, reply, session) = gantry.login(name, json!({})).await;
    assert_eq!(status, 200, "{reply}");
    session.unwrap()
}

#[tokio::test]
async fn a_passkey_takes_the_place_of_the_code() {
    let gantry = Gantry::new(Some(ADDRESS), false);
    let (old, other) = (session(&gantry, "ada").await, session(&gantry, "ada").await);
    let mut key = Key::new(1);
    let new = gantry.add(&old, &mut key).await;
    // Both sessions were opened with the password alone.
    for ended in [&old, &other] {
        let Reply(status, ..) = gantry.call(ended, "GET", "auth/passkeys", json!({})).await;
        assert_eq!(status, 401);
    }
    let Reply(_, list, _) = gantry.call(&new, "GET", "auth/passkeys", json!({})).await;
    let list = &list["api_response"];
    assert_eq!(list["passkeys"][0]["name"], "Blue key");
    assert_eq!(list["address"], ADDRESS);

    let asked = gantry.asked("ada").await;
    let answer = key.signed(&asked["options"]);
    let Reply(status, reply, opened) = gantry.answer(&asked, answer.clone()).await;
    assert_eq!(status, 200, "{reply}");
    assert_eq!(reply["api_response"]["username"], "ada");
    let Reply(status, ..) = gantry
        .call(&opened.unwrap(), "GET", "user/whoami", json!({}))
        .await;
    assert_eq!(status, 200);
    // Nobody can answer twice, also not to another question.
    assert_eq!(gantry.answer(&asked, answer.clone()).await.0, 401);
    let next = gantry.asked("ada").await;
    assert_eq!(gantry.answer(&next, answer).await.0, 401);
}

#[tokio::test]
async fn an_answer_that_a_false_page_got_is_worth_nothing() {
    let gantry = Gantry::new(Some(ADDRESS), false);
    let mut key = Key::new(1);
    gantry.add(&session(&gantry, "ada").await, &mut key).await;
    let mut stranger = Key::new(1);
    stranger.counter = 50;
    let mut unknown = Key::new(2);
    let change = |key: &mut Key, n: usize| match n {
        0 => key.origin = "https://gantry.example-gov.au".to_string(),
        1 => key.host = "example-gov.au".to_string(),
        2 => key.has_pin = false,
        _ => {}
    };
    for n in 0..3 {
        let (origin, host) = (key.origin.clone(), key.host.clone());
        change(&mut key, n);
        let asked = gantry.asked("ada").await;
        let answer = key.signed(&asked["options"]);
        assert_eq!(gantry.answer(&asked, answer).await.0, 401, "{n}");
        (key.origin, key.host, key.has_pin) = (origin, host, true);
    }
    for key in [&mut stranger, &mut unknown] {
        let asked = gantry.asked("ada").await;
        let answer = key.signed(&asked["options"]);
        assert_eq!(gantry.answer(&asked, answer).await.0, 401);
    }
    // A copy of the key that was used less than the real one
    let asked = gantry.asked("ada").await;
    let answer = key.signed(&asked["options"]);
    assert_eq!(gantry.answer(&asked, answer).await.0, 200);
    key.counter = 1;
    let asked = gantry.asked("ada").await;
    let answer = key.signed(&asked["options"]);
    assert_eq!(gantry.answer(&asked, answer).await.0, 401);
    let logged = gantry
        .engine
        .db()
        .list_audit_logs(100, 0, Some("auth.login"));
    let (logged, _) = logged.unwrap();
    let refused = logged.iter().filter(|it| it.outcome == "passkey_invalid");
    assert_eq!(refused.count(), 6);
}

#[tokio::test]
async fn a_code_does_not_replace_a_passkey_but_a_recovery_code_does() {
    let gantry = Gantry::new(Some(ADDRESS), false);
    let mut key = Key::new(1);
    gantry.add(&session(&gantry, "bo").await, &mut key).await;
    gantry.with_codes("bo");
    let code = code_now();
    for more in [
        json!({ "totp_code": code }),
        json!({ "totp_code": code, "recovery_code": "wrong" }),
        json!({ "totp_code": code, "recovery_code": " " }),
    ] {
        let Reply(status, reply, session) = gantry.login("bo", more).await;
        assert_eq!((status, session), (401, None), "{reply}");
    }
    let good = json!({ "recovery_code": "AAAA-BBBB-CCCC" });
    let Reply(status, _, opened) = gantry.login("bo", good.clone()).await;
    assert_eq!(status, 200);
    assert_eq!(gantry.login("bo", good).await.0, 401, "used once");
    // Somebody who has one code left needs it to sign in, and can replace the passkey then.
    let opened = opened.unwrap();
    gantry.add(&opened, &mut Key::new(2)).await;
    let logged = gantry
        .engine
        .db()
        .list_audit_logs(100, 0, Some("auth.login"));
    let (logged, _) = logged.unwrap();
    let is_noted =
        |entry: &gantry_store::AuditLogEntry| entry.detail["second_factor"] == "recovery_code";
    assert!(logged.iter().any(is_noted));
}

#[tokio::test]
async fn the_password_alone_does_not_replace_a_code() {
    let gantry = Gantry::new(Some(ADDRESS), false);
    let without = session(&gantry, "bo").await;
    gantry.with_codes("bo");
    // Somebody has this session and the password, but not the phone.
    for more in [
        json!({}),
        json!({ "code": "000000" }),
        json!({ "code": "" }),
    ] {
        assert_eq!(gantry.start(&without, more).await.0, 401);
    }
    gantry
        .add_with(&without, &mut Key::new(1), json!({ "code": code_now() }))
        .await;
    let logged = gantry
        .engine
        .db()
        .list_audit_logs(100, 0, Some("auth.passkey.add"));
    let (logged, _) = logged.unwrap();
    let refused = logged.iter().filter(|it| it.outcome == "failure");
    assert_eq!(refused.count(), 3);
}

#[tokio::test]
async fn nothing_from_before_the_first_passkey_goes_on() {
    let gantry = Gantry::new(Some(ADDRESS), false);
    gantry.with_codes("bo");
    let Reply(_, _, old) = gantry.login("bo", json!({ "totp_code": code_now() })).await;
    let old = old.unwrap();
    let key = json!({ "name": "sync", "acl": ["R"] });
    let Reply(status, made, _) = gantry.call(&old, "POST", "auth/apikey", key.clone()).await;
    assert_eq!(status, 200, "{made}");
    let more = json!({ "code": "AAAA-BBBB-CCCC" });
    let new = gantry.add_with(&old, &mut Key::new(1), more).await;
    let bo = gantry.engine.db().get_user("bo").unwrap().unwrap();
    assert!(bo.api_keys.is_empty());
    assert_eq!(
        gantry.call(&old, "GET", "auth/passkeys", json!({})).await.0,
        401
    );
    // A key says what its owner had signed in with.
    assert_eq!(gantry.call(&new, "POST", "auth/apikey", key).await.0, 200);
    let bo = gantry.engine.db().get_user("bo").unwrap().unwrap();
    assert_eq!(
        bo.api_keys["sync"].second_factor,
        Some(SecondFactor::Passkey)
    );
}

#[tokio::test]
async fn a_passkey_is_not_added_after_the_owner_changed_the_password() {
    let gantry = Gantry::new(Some(ADDRESS), false);
    let bo = session(&gantry, "bo").await;
    let Reply(_, asked, _) = gantry.start(&bo, json!({})).await;
    let asked = &asked["api_response"];
    let passkey = Key::new(1).made(&asked["options"]);
    // What the server has read of the session before the body of the request came is not enough.
    let db = gantry.engine.db();
    let token = bo.split_once('=').unwrap().1;
    let record = PasskeyRecord {
        id: "pk-1".to_string(),
        username: "bo".to_string(),
        name: "Key".to_string(),
        host: "gantry.example.gov.au".to_string(),
        credential_id: "AA".to_string(),
        data: "{}".to_string(),
        created_at: chrono::Utc::now(),
        last_used_at: None,
    };
    let before = db.get_user("bo").unwrap().unwrap().password_hash;
    let by = |token, password_hash| AddedBy {
        token,
        password_hash,
        setup_code: None,
    };
    // Several can be begun before the last one that fits is there.
    let hash = db.get_user("ada").unwrap().unwrap().password_hash;
    let mut session = db.create_session("ada", 60).unwrap();
    for number in 0..=MOST_PASSKEYS {
        let more = PasskeyRecord {
            id: format!("pk-more-{number}"),
            credential_id: format!("more-{number}"),
            username: "ada".to_string(),
            ..record.clone()
        };
        let token = session.token.clone();
        let by = AddedBy {
            token: &token,
            password_hash: &hash,
            setup_code: None,
        };
        match db.add_passkey(&more, &by, 60).unwrap() {
            AddedPasskey::Added { session: next, .. } => session = next,
            other => {
                assert!(matches!(other, AddedPasskey::TooMany) && number == MOST_PASSKEYS);
            }
        }
    }
    assert_eq!(db.passkeys("ada").unwrap().len(), MOST_PASSKEYS);

    for by in [by(token, "another"), by("another", &before)] {
        let added = db.add_passkey(&record, &by, 60).unwrap();
        assert!(matches!(added, AddedPasskey::Refused));
    }
    let change = json!({ "password": "blue pumps run quietly", "current_password": PASSWORD });
    assert_eq!(gantry.call(&bo, "POST", "user/bo", change).await.0, 200);
    let added = json!({ "id": asked["id"], "name": "x", "credential": passkey });
    let Reply(status, why, opened) = gantry
        .call(&bo, "POST", "auth/passkeys/finish", added)
        .await;
    assert_eq!((status, opened), (401, None), "{why}");
    assert!(db.passkeys("bo").unwrap().is_empty());
}

#[tokio::test]
async fn only_the_owner_adds_and_removes_passkeys() {
    let gantry = Gantry::new(Some(ADDRESS), false);
    let (ada, bo) = (session(&gantry, "ada").await, session(&gantry, "bo").await);
    let wrong = json!({ "current_password": "wrong" });
    let start = "auth/passkeys/start";
    assert_eq!(gantry.call(&ada, "POST", start, wrong.clone()).await.0, 401);
    let right = json!({ "current_password": PASSWORD });
    let Reply(_, asked, _) = gantry.call(&ada, "POST", start, right.clone()).await;
    let asked = &asked["api_response"];
    let mut key = Key::new(1);
    let made = json!({ "id": asked["id"], "name": "x", "credential": key.made(&asked["options"]) });
    let finish = "auth/passkeys/finish";
    // Somebody else cannot finish it, and the question is gone after that.
    assert_eq!(gantry.call(&bo, "POST", finish, made.clone()).await.0, 403);
    assert_eq!(gantry.call(&ada, "POST", finish, made).await.0, 400);

    let ada = gantry.add(&ada, &mut key).await;
    // The same key on another account
    let Reply(_, asked, _) = gantry.call(&bo, "POST", start, right.clone()).await;
    let asked = &asked["api_response"];
    let made = json!({ "id": asked["id"], "name": "x", "credential": key.made(&asked["options"]) });
    assert_eq!(gantry.call(&bo, "POST", finish, made).await.0, 409);

    let Reply(_, list, _) = gantry.call(&ada, "GET", "auth/passkeys", json!({})).await;
    let id = list["api_response"]["passkeys"][0]["id"].as_str().unwrap();
    let remove = format!("auth/passkeys/{id}/remove");
    assert_eq!(
        gantry.call(&bo, "POST", &remove, right.clone()).await.0,
        404
    );
    assert_eq!(gantry.call(&ada, "POST", &remove, wrong).await.0, 401);
    // Somebody is signing in with it at this moment.
    let asked = gantry.asked("ada").await;
    let answer = key.signed(&asked["options"]);
    assert_eq!(gantry.call(&ada, "POST", &remove, right).await.0, 200);
    assert_eq!(gantry.answer(&asked, answer).await.0, 401);
    assert_eq!(
        gantry.login("ada", json!({})).await.0,
        200,
        "no passkey is left"
    );
}

#[tokio::test]
async fn administrators_need_a_passkey_if_the_setting_says_so() {
    let gantry = Gantry::new(Some(ADDRESS), true);
    let ada = session(&gantry, "ada").await;
    let change = json!({ "name": "Bo", "classification": "TLP:CLEAR" });
    let Reply(status, why, _) = gantry.call(&ada, "POST", "user/bo", change.clone()).await;
    assert_eq!(status, 403, "{why}");
    let why = why["api_error_message"].as_str().unwrap();
    assert!(why.contains("GANTRY_REQUIRE_PASSKEY"), "{why}");
    assert!(why.contains("under Account"), "{why}");
    let share = json!({ "entity_name": "Partner", "mode": "read_only", "profile_name": "default" });
    assert_eq!(gantry.call(&ada, "POST", "shares", share).await.0, 403);
    let settings = json!({ "classification": "TLP:CLEAR" });
    let path = "user/settings/bo";
    assert_eq!(gantry.call(&ada, "POST", path, settings).await.0, 403);

    // The password is not enough for the first passkey, or whoever has it could add their own.
    let mut key = Key::new(1);
    for more in [json!({}), json!({ "setup_code": "ABCD-EFGH-JKLM-NPQR" })] {
        assert_eq!(gantry.start(&ada, more).await.0, 401);
    }
    let code = new_setup_code(gantry.engine.db(), "ada").unwrap();
    let more = json!({ "setup_code": code.to_lowercase().replace('-', " ") });
    let ada = gantry.add_with(&ada, &mut key, more.clone()).await;
    let change_bo = async |session: &str| {
        let Reply(status, ..) = gantry
            .call(session, "POST", "user/bo", change.clone())
            .await;
        status
    };
    assert_eq!(change_bo(&ada).await, 200);
    // Codes from a false page do not add a passkey, but a passkey does.
    let with_recovery_code = session_with(&gantry, "ada", SecondFactor::RecoveryCode);
    let Reply(status, ..) = gantry.start(&with_recovery_code, json!({})).await;
    assert_eq!(status, 401);
    gantry.add(&ada, &mut Key::new(3)).await;
    // A session with a code is not enough, and neither is a key that was made in one.
    let ada = session_with(&gantry, "ada", SecondFactor::Passkey);
    for (second_factor, status) in [
        (SecondFactor::None, 403),
        (SecondFactor::Code, 403),
        (SecondFactor::RecoveryCode, 403),
        (SecondFactor::SingleSignOn, 200),
    ] {
        let session = session_with(&gantry, "ada", second_factor);
        assert_eq!(change_bo(&session).await, status, "{second_factor:?}");
    }

    // An administrator gives somebody else a code, and helps when they lost everything.
    let bo = session(&gantry, "bo").await;
    let path = "user/bo/passkey-code";
    assert_eq!(gantry.call(&bo, "POST", path, json!({})).await.0, 403);
    let own = "user/ada/passkey-code";
    assert_eq!(gantry.call(&ada, "POST", own, json!({})).await.0, 409);
    let Reply(status, made, _) = gantry.call(&ada, "POST", path, json!({})).await;
    assert_eq!(status, 200, "{made}");
    assert_eq!(
        gantry.start(&bo, more).await.0,
        401,
        "a code of somebody else"
    );
    let more = json!({ "setup_code": made["api_response"]["code"] });
    let bo = gantry.add_with(&bo, &mut Key::new(2), more.clone()).await;
    let reset = "user/bo/mfa";
    let Reply(status, reply, _) = gantry.call(&ada, "DELETE", reset, json!({})).await;
    assert_eq!(status, 200);
    assert_eq!(reply["api_response"]["passkeys_removed"], 1);
    assert_eq!(
        gantry.call(&bo, "GET", "auth/passkeys", json!({})).await.0,
        401
    );
    let bo = session(&gantry, "bo").await;
    assert_eq!(gantry.start(&bo, more).await.0, 401, "a code counts once");
    // Another code helps somebody who lost their passkey and has recovery codes.
    let Reply(_, made, _) = gantry.call(&ada, "POST", path, json!({})).await;
    let more = json!({ "setup_code": made["api_response"]["code"] });
    gantry.add_with(&bo, &mut Key::new(4), more).await;
    let Reply(_, made, _) = gantry.call(&ada, "POST", path, json!({})).await;
    let more = json!({ "setup_code": made["api_response"]["code"] });
    let bo = session_with(&gantry, "bo", SecondFactor::RecoveryCode);
    gantry.add_with(&bo, &mut Key::new(5), more).await;
}

fn session_with(gantry: &Gantry, name: &str, second_factor: SecondFactor) -> String {
    let session = gantry
        .engine
        .db()
        .create_session_with(name, 3600, second_factor);
    format!("gantry_session={}", session.unwrap().token)
}

#[tokio::test]
async fn without_its_address_nobody_gets_in_with_less() {
    let gantry = Gantry::new(None, false);
    let ada = session(&gantry, "ada").await;
    let Reply(status, why, _) = gantry.start(&ada, json!({})).await;
    assert_eq!(status, 409);
    assert!(why.to_string().contains("GANTRY_PUBLIC_URL"), "{why}");
    // One from the time when there was another address
    let add = |gantry: &Gantry| {
        let path = gantry._dir.path().join("gantry.db");
        let conn = rusqlite::Connection::open(path).unwrap();
        conn.execute(
            "INSERT INTO passkeys (id, username, name, host, credential_id, data, created_at)
             VALUES ('pk-1', 'ada', 'Key', 'old.example.gov.au', 'AA', '{}', '2026-01-01T00:00:00Z')",
            [],
        )
        .unwrap();
    };
    add(&gantry);
    let Reply(status, _, session) = gantry.login("ada", json!({})).await;
    assert_eq!((status, session), (409, None));
    let moved = Gantry::new(Some(ADDRESS), false);
    add(&moved);
    let Reply(status, why, session) = moved.login("ada", json!({})).await;
    assert_eq!((status, session), (409, None));
    assert!(
        why.to_string().contains("only at old.example.gov.au"),
        "{why}"
    );
    // With recovery codes, the page can offer them.
    moved.with_codes("ada");
    let Reply(status, why, session) = moved.login("ada", json!({})).await;
    assert_eq!((status, session), (401, None));
    assert_eq!(why["api_response"]["passkey_required"], Value::Null);
    assert_eq!(why["api_response"]["has_recovery_codes"], true);
    let code = json!({ "totp_code": code_now() });
    assert_eq!(moved.login("ada", code).await.2, None);
    let code = json!({ "recovery_code": "AAAA-BBBB-CCCC" });
    assert_eq!(moved.login("ada", code).await.0, 200);
    let host = "gantry.example.gov.au";
    assert_eq!(moved.engine.db().passkeys_for_other_hosts(host).unwrap(), 1);
}

#[tokio::test]
async fn an_answer_can_only_be_as_long_as_one_is() {
    let gantry = Gantry::new(Some(ADDRESS), false);
    let long = json!({ "id": "x".repeat(20_000), "credential": {} });
    let Reply(status, ..) = gantry.call("", "POST", "auth/login/passkey", long).await;
    assert_eq!(status, 413);
}

/// Whoever had a passkey, and lost it to a reset, does not get in with what they began before it.
#[tokio::test]
async fn a_reset_ends_what_was_begun_before_it() {
    let gantry = Gantry::new(Some(ADDRESS), true);
    let db = gantry.engine.db();
    let code = new_setup_code(db, "ada").unwrap();
    let ada = session_with(&gantry, "ada", SecondFactor::None);
    let ada = gantry
        .add_with(&ada, &mut Key::new(1), json!({ "setup_code": code }))
        .await;
    let Reply(status, asked, _) = gantry.start(&ada, json!({})).await;
    assert_eq!(status, 200, "{asked}");
    db.reset_second_factor("ada").unwrap();

    let ada = session(&gantry, "ada").await;
    let asked = &asked["api_response"];
    let answer = json!({
        "id": asked["id"], "name": "Mine", "credential": Key::new(2).made(&asked["options"]),
    });
    let Reply(status, reply, _) = gantry
        .call(&ada, "POST", "auth/passkeys/finish", answer)
        .await;
    assert_eq!(status, 400, "{reply}");
    assert!(db.passkeys("ada").unwrap().is_empty());

    // Nor does a sign-in that was checked before the reset.
    let hash = db.get_user("ada").unwrap().unwrap().password_hash;
    for second_factor in [SecondFactor::Passkey, SecondFactor::RecoveryCode] {
        let opened = db.open_session("ada", &hash, 600, second_factor).unwrap();
        assert!(opened.is_none(), "{second_factor:?}");
    }
}

/// Their phone had the passkey and the codes, and there is one recovery code left.
#[tokio::test]
async fn one_recovery_code_is_enough_after_a_lost_phone() {
    let gantry = Gantry::new(Some(ADDRESS), false);
    let db = gantry.engine.db();
    let ada = session(&gantry, "ada").await;
    gantry.add(&ada, &mut Key::new(1)).await;
    gantry.with_codes("ada");
    let lost = db.passkeys("ada").unwrap().remove(0).id;
    let recovery = json!({ "recovery_code": "AAAA-BBBB-CCCC" });
    let Reply(status, reply, ada) = gantry.login("ada", recovery).await;
    assert_eq!(status, 200, "{reply}");
    let ada = ada.unwrap();

    // Without the codes, nothing would be left to sign in with.
    let off = json!({ "current_password": PASSWORD, "recovery_code": "DDDD-EEEE-FFFF" });
    let Reply(status, reply, _) = gantry.call(&ada, "POST", "auth/mfa/disable", off).await;
    assert_eq!(status, 403, "{reply}");

    let owner = json!({ "current_password": PASSWORD });
    let path = format!("auth/passkeys/{lost}/remove");
    let Reply(status, reply, _) = gantry.call(&ada, "POST", &path, owner).await;
    assert_eq!(status, 200, "{reply}");
    gantry.add(&ada, &mut Key::new(2)).await;
}

/// The passkey that somebody signs in with is taken away while they do.
#[tokio::test]
async fn a_passkey_that_is_gone_opens_nothing() {
    let gantry = Gantry::new(Some(ADDRESS), false);
    let db = gantry.engine.db();
    let ada = session(&gantry, "ada").await;
    let ada = gantry.add(&ada, &mut Key::new(1)).await;
    gantry.add(&ada, &mut Key::new(2)).await;
    let hash = db.get_user("ada").unwrap().unwrap().password_hash;
    let first = db.passkeys("ada").unwrap().remove(0);
    let open = |id: &str, before: &str| {
        let used = UsedPasskey {
            id,
            before,
            after: "{}",
        };
        db.open_session_with_passkey("ada", &hash, 600, &used)
            .unwrap()
            .is_some()
    };
    // Another one is left, but it was not that one.
    assert!(!open("pk-gone", &first.data));
    assert!(!open(&first.id, "used by a copy"));
    assert!(open(&first.id, &first.data));
    assert!(!open(&first.id, &first.data), "once");
}

/// Codes from an administrator cannot be tried without end.
#[tokio::test]
async fn wrong_codes_from_an_administrator_are_counted() {
    let gantry = Gantry::new(Some(ADDRESS), true);
    let ada = session(&gantry, "ada").await;
    let mut found = Vec::new();
    for _ in 0..11 {
        found.push(gantry.start(&ada, json!({ "setup_code": "AAAA" })).await.0);
    }
    assert_eq!((found[0], found[10]), (401, 429), "{found:?}");
}
