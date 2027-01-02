//! Exercise the redirect, signed POST, browser binding and local account policy together.
#[path = "support/entra.rs"]
mod entra;
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::Router;
use chrono::Utc;
use entra::{SIGNER, TENANT};
#[path = "support/entra_response.rs"]
mod fixture;
use gantry_core::{EngineConfig, GantryEngine};
use gantry_markings::{au_pspf_ism_config, ClassificationEngine};
use gantry_models::User;
use gantry_server::{build_router, AppState};
use gantry_store::{hash_password, Storage};
use saml_rs::{
    Attribute, Attributes, CertificatePem, Credentials, EntityId, IdentityProvider,
    InMemoryReplayCache, MetadataTrustPolicy, NameId, PrivateKeyPem, SpDescriptor, SsoAssertion,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};
use tempfile::tempdir;
use tower::ServiceExt;

const CONFIG: &str = "/api/v4/auth/sso/providers/agency";
const ACS: &str = "/api/v4/auth/saml/acs";
const BINDING: &str = "__Host-gantry_saml_binding=";
const OBJECT: &str = "7315dbe6-5118-43c8-a166-9cc67670ae56";

fn settings() -> Value {
    json!({
        "id":"agency","name":"Agency","kind":"entra_saml","tenant_id":TENANT,
        "origin":"https://gantry.example.org","signing_certificate":SIGNER.0,
        "enabled":true,"allow_jit_provisioning":true,
    })
}

fn mock() -> IdentityProvider {
    IdentityProvider::builder(format!("https://sts.windows.net/{TENANT}/"))
        .sso_redirect(format!("https://login.microsoftonline.com/{TENANT}/saml2"))
        .credentials(Credentials::signing(
            CertificatePem::new(SIGNER.0.clone()),
            PrivateKeyPem::new(SIGNER.1.clone()),
        ))
        .build()
        .unwrap()
}

async fn setup_gantry_app() -> (tempfile::TempDir, Router, String) {
    setup_gantry_app_with(false).await
}

async fn setup_gantry_app_with(require_mfa: bool) -> (tempfile::TempDir, Router, String) {
    setup_with_approval(require_mfa, false).await
}

async fn setup_with_approval(require_mfa: bool, two: bool) -> (tempfile::TempDir, Router, String) {
    let dir = tempdir().expect("tempdir");
    let classification = ClassificationEngine::new(au_pspf_ism_config()).expect("au pspf");
    let storage = Storage::open(dir.path(), classification).expect("storage");
    let engine = GantryEngine::new(
        storage,
        EngineConfig {
            alert_threshold: 500,
            ..EngineConfig::default()
        },
    );
    engine.bootstrap().expect("bootstrap");
    // These tests are about something else than the antivirus.
    let nobody = gantry_store::WithoutAntivirus::new("test", "no antivirus here");
    engine.db().set_without_antivirus(Some(&nobody)).unwrap();

    let admin = User {
        username: "admin".to_string(),
        name: "Administrator".to_string(),
        email: Some("admin@agency.gov.au".to_string()),
        classification: "TOP SECRET".to_string(),
        roles: vec!["admin".to_string(), "user".to_string()],
        is_admin: true,
        is_active: true,
        password_hash: hash_password("AdminPass!2026").unwrap(),
        api_keys: BTreeMap::new(),
        settings: gantry_models::UserSettings::default(),
        groups: vec![],
        created: Utc::now(),
        last_login: None,
    };
    engine.db().put_user(&admin).unwrap();
    let admin_session = engine
        .db()
        .create_session_with(
            "admin",
            3600,
            if require_mfa {
                gantry_store::SecondFactor::Code
            } else {
                gantry_store::SecondFactor::None
            },
        )
        .unwrap();

    let state = AppState::new(engine, false, None, 500)
        .with_runtime_flags(false, false)
        .with_two_administrators(two)
        .with_defence_auth_policy(require_mfa, false);
    let router = build_router(state);
    (
        dir,
        router,
        format!("gantry_session={}", admin_session.token),
    )
}

async fn send(app: &Router, request: Request<axum::body::Body>) -> (StatusCode, HeaderMap, Value) {
    let resp = app.clone().oneshot(request).await.unwrap();
    let (status, headers) = (resp.status(), resp.headers().clone());
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    (
        status,
        headers,
        serde_json::from_slice(&body).unwrap_or(Value::Null),
    )
}

fn put_json(uri: &str, cookie: &str, body: &Value) -> Request<axum::body::Body> {
    Request::builder()
        .method("PUT")
        .uri(uri)
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(body.to_string()))
        .unwrap()
}

fn get_as_browser(uri: &str, cookie: &str) -> Request<axum::body::Body> {
    Request::builder()
        .uri(uri)
        .header(header::COOKIE, cookie)
        .header(header::ACCEPT, "text/html,application/xhtml+xml,*/*;q=0.8")
        .body(axum::body::Body::empty())
        .unwrap()
}

async fn begin(app: &Router) -> (String, String) {
    let (status, headers, payload) = send(
        app,
        get_as_browser("/api/v4/auth/saml/agency/authorize", ""),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cookie = headers[header::SET_COOKIE].to_str().unwrap();
    assert!(
        cookie.starts_with(BINDING)
            && cookie.contains("SameSite=None")
            && cookie.contains("Secure")
            && cookie.contains("HttpOnly")
    );
    let location = payload["api_response"]["authorize_url"].as_str().unwrap();
    let url = url::Url::parse(location).unwrap();
    assert_eq!(url.host_str(), Some("login.microsoftonline.com"));
    assert_eq!(url.path(), format!("/{TENANT}/saml2"));
    (
        cookie.split(';').next().unwrap().to_owned(),
        url.query().unwrap().to_owned(),
    )
}

fn response(idp: &IdentityProvider, query: &str, claims: &Value) -> String {
    let entity = "https://gantry.example.org/saml/agency";
    let metadata = format!(
        r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{entity}">
       <SPSSODescriptor WantAssertionsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
         <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://gantry.example.org{ACS}" index="0"/>
       </SPSSODescriptor></EntityDescriptor>"#
    );
    let sp = SpDescriptor::from_metadata_xml(
        EntityId::try_new(entity).unwrap(),
        &metadata,
        MetadataTrustPolicy::Unverified,
    )
    .unwrap();
    let peer = idp.service_provider(&sp);
    let request = peer
        .receive_login(Duration::from_secs(600))
        .redirect(query, &mut InMemoryReplayCache::new())
        .unwrap();
    let mut attrs = vec![
        Attribute::text(
            "http://schemas.microsoft.com/identity/claims/tenantid",
            [claims["tenant"].as_str().unwrap_or(TENANT)],
        ),
        Attribute::text(
            "http://schemas.microsoft.com/identity/claims/objectidentifier",
            [claims["sub"].as_str().unwrap_or(OBJECT)],
        ),
        Attribute::text(
            "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
            [claims["preferred_username"].as_str().unwrap_or("jo")],
        ),
    ];
    if let Some(groups) = claims["groups"].as_array() {
        attrs.push(Attribute::text(
            "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
            groups.iter().map(|v| v.as_str().unwrap()),
        ));
    }
    if let Some(link) = claims["groups.link"].as_str() {
        attrs.push(Attribute::text(
            "http://schemas.microsoft.com/claims/groups.link",
            [link],
        ));
    }
    if claims["amr"]
        .as_array()
        .is_some_and(|v| v.iter().any(|a| a == "mfa"))
    {
        attrs.push(Attribute::text(
            "http://schemas.microsoft.com/claims/authnmethodsreferences",
            ["http://schemas.microsoft.com/claims/multipleauthn"],
        ));
    }
    let assertion = SsoAssertion::new(NameId::persistent("account").unwrap(), SystemTime::now())
        .attributes(Attributes::new(attrs));
    let issued = peer.respond_login(&request, assertion).post().unwrap();
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    for field in issued.post_form().unwrap().fields() {
        form.append_pair(field.name(), field.value());
    }
    form.finish()
}

async fn post(
    app: &Router,
    cookie: &str,
    form: String,
    accept: &str,
) -> (StatusCode, HeaderMap, Value) {
    let request = Request::post(ACS)
        .header(header::COOKIE, cookie)
        .header(header::ACCEPT, accept)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(axum::body::Body::from(form))
        .unwrap();
    send(app, request).await
}

async fn sign_in(
    app: &Router,
    idp: &IdentityProvider,
    claims: Value,
) -> (StatusCode, HeaderMap, Value) {
    let (cookie, query) = begin(app).await;
    post(
        app,
        &cookie,
        response(idp, &query, &claims),
        "application/json",
    )
    .await
}

#[tokio::test]
async fn only_the_matching_browser_can_use_a_signed_response_once() {
    let (dir, app, admin) = setup_gantry_app().await;
    let db = gantry_store::Datastore::open(dir.path().join("gantry.db")).unwrap();
    let idp = mock();
    let mut config = settings();
    config["allow_jit_provisioning"] = json!(false);
    assert_eq!(
        send(&app, put_json(CONFIG, &admin, &config)).await.0,
        StatusCode::OK
    );
    assert_eq!(
        sign_in(&app, &idp, json!({})).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(&app, put_json(CONFIG, &admin, &settings())).await.0,
        StatusCode::OK
    );
    let (cookie, query) = begin(&app).await;
    let form = response(&idp, &query, &json!({}));
    assert_eq!(
        post(&app, &cookie, form.clone(), "application/json")
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        post(&app, &cookie, form, "application/json").await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        last_reason(&db, "auth.saml.callback"),
        "reused_or_expired_state"
    );
    let (_, query) = begin(&app).await;
    let form = response(&idp, &query, &json!({}));
    assert_eq!(
        post(&app, &cookie, form, "application/json").await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        sign_in(&app, &idp, json!({"tenant":OBJECT})).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(last_reason(&db, "auth.saml.callback"), "tenant");
    let (cookie, query) = begin(&app).await;
    let form = response(&idp, &query, &json!({}));
    assert_eq!(
        send(&app, put_json(CONFIG, &admin, &settings())).await.0,
        StatusCode::OK
    );
    assert_eq!(
        post(&app, &cookie, form, "application/json").await.0,
        StatusCode::UNAUTHORIZED
    );
    let (cookie, query) = begin(&app).await;
    let form = response(&idp, &query, &json!({}));
    let mut params: Vec<_> = url::form_urlencoded::parse(form.as_bytes())
        .into_owned()
        .collect();
    let message = params
        .iter_mut()
        .find(|(name, _)| name == "SAMLResponse")
        .unwrap();
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let xml = String::from_utf8(STANDARD.decode(&message.1).unwrap()).unwrap();
    assert!(xml.contains(OBJECT));
    message.1 = STANDARD.encode(xml.replace(OBJECT, TENANT));
    let changed = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params)
        .finish();
    let (status, headers, _) = post(&app, &cookie, changed, "text/html").await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(headers[header::LOCATION], "/?sso_error=failed");
    assert!(!headers.contains_key(header::SET_COOKIE));
}

async fn check_signed_response(case: &str, reason: &str) {
    let (dir, app, admin) = setup_gantry_app().await;
    let db = gantry_store::Datastore::open(dir.path().join("gantry.db")).unwrap();
    assert_eq!(
        send(&app, put_json(CONFIG, &admin, &settings())).await.0,
        StatusCode::OK
    );
    let (cookie, query) = begin(&app).await;
    let form = fixture::form(&response(&mock(), &query, &json!({})), case);
    let (status, headers, _) = post(&app, &cookie, form, "application/json").await;
    if case == "valid" {
        assert_eq!(status, StatusCode::OK, "control failed");
    } else {
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{case}");
        assert!(!headers.contains_key(header::SET_COOKIE), "{case}");
        assert!(db.get_user(OBJECT).unwrap().is_none());
        assert_eq!(last_reason(&db, "auth.saml.callback"), reason, "{case}");
    }
}

macro_rules! signed_case {
    ($name:ident, $case:literal, $reason:literal) => {
        #[tokio::test]
        async fn $name() {
            check_signed_response($case, $reason).await;
        }
    };
}
signed_case!(accepts_both_signatures, "valid", "");
signed_case!(refuses_another_signing_key, "other_key", "signature");
signed_case!(requires_response_signature, "assertion_only", "signature");
signed_case!(requires_assertion_signature, "response_only", "signature");
signed_case!(refuses_another_audience, "audience", "audience");
signed_case!(requires_an_audience, "missing_audience", "audience");
signed_case!(refuses_another_recipient, "recipient", "recipient");
signed_case!(refuses_expired_assertions, "expired", "time");
signed_case!(refuses_sha1_signatures, "sha1", "signature");
signed_case!(refuses_wrapped_assertions, "wrapped", "structure");

fn last_detail(db: &gantry_store::Datastore, action: &str) -> Value {
    let (entries, ..) = db.list_audit_logs(100, 0, None).unwrap();
    let last = entries.into_iter().find(|item| item.action == action);
    last.unwrap().detail
}

fn last_reason(db: &gantry_store::Datastore, action: &str) -> Value {
    db.list_audit_logs(100, 0, None)
        .unwrap()
        .0
        .into_iter()
        .find(|item| item.action == action && item.outcome == "failure")
        .unwrap()
        .detail["reason"]
        .clone()
}

#[tokio::test]
async fn cannot_remove_the_last_administrator_at_sign_in() {
    let (dir, app, admin) = setup_gantry_app().await;
    let db = gantry_store::Datastore::open(dir.path().join("gantry.db")).unwrap();
    let group = "f72a3353-69ab-4bd0-81be-86e25e2c3ab1";
    let mut provider = settings();
    provider["role_mappings"] = json!({(group): ["admin"]});
    assert_eq!(
        send(&app, put_json(CONFIG, &admin, &provider)).await.0,
        StatusCode::OK
    );
    let idp = mock();
    assert_eq!(
        sign_in(&app, &idp, json!({"groups":[group]})).await.0,
        StatusCode::OK
    );
    let mut local = db.get_user("admin").unwrap().unwrap();
    local.is_active = false;
    db.put_user(&local).unwrap();
    let before = db.get_user("jo").unwrap().unwrap();
    assert!(before.is_admin);
    let (status, headers, _) = sign_in(&app, &idp, json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(!headers.contains_key(header::SET_COOKIE));
    assert_eq!(last_reason(&db, "auth.saml.login"), "last_administrator");
    let after = db.get_user("jo").unwrap().unwrap();
    assert!(after.is_admin);
    assert_eq!(before.roles, after.roles);
    assert_eq!(before.last_login, after.last_login);
}

fn post_json(uri: &str, cookie: &str, body: &Value) -> Request<axum::body::Body> {
    let mut req = put_json(uri, cookie, body);
    *req.method_mut() = axum::http::Method::POST;
    req
}

#[tokio::test]
async fn move_one_retired_identity_with_a_second_administrator() {
    let (dir, app, admin) = setup_with_approval(false, true).await;
    let path = dir.path().join("gantry.db");
    let db = gantry_store::Datastore::open(&path).unwrap();
    let mut user = db.get_user("admin").unwrap().unwrap();
    user.username = "second".into();
    db.put_user(&user).unwrap();
    let other = format!(
        "gantry_session={}",
        db.create_session("second", 3600).unwrap().token
    );
    user.username = "existing".into();
    user.is_admin = false;
    user.roles = vec!["user".into()];
    let mut key: gantry_models::ApiKeyRecord =
        serde_json::from_value(json!({"name":"prior","acl":["R"],"created":Utc::now()})).unwrap();
    let mut local = db.get_user("second").unwrap().unwrap();
    key.key_hash = "b".repeat(64);
    local.api_keys.insert("prior".into(), key.clone());
    db.put_user(&local).unwrap();
    key.key_hash = "a".repeat(64);
    user.api_keys.insert("prior".into(), key);
    db.put_user(&user).unwrap();
    let old_session = db.create_session("existing", 3600).unwrap();

    // Write the previous schema and provider JSON directly, including a subject
    // whose spelling alone is indistinguishable from a new-style binding.
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch("ALTER TABLE oidc_identities DROP COLUMN protocol")
        .unwrap();
    let old = json!({"id":"agency","kind":"oidc","name":"Former connection","enabled":true,
        "issuer_url":"https://id.example.org","client_id":"legacy","role_mappings":{"staff":["admin"]},
        "updated_at":Utc::now()});
    conn.execute("INSERT INTO sso_providers(id,name,enabled,updated_at,data) VALUES('agency','Former connection',1,?1,?2)",
        [Utc::now().to_rfc3339(),old.to_string()]).unwrap();
    conn.execute(
        "INSERT INTO oidc_identities VALUES('agency',?1,?2,'existing',?3)",
        [
            format!("https://sts.windows.net/{TENANT}/"),
            format!("entra-saml:{OBJECT}"),
            Utc::now().to_rfc3339(),
        ],
    )
    .unwrap();
    db.run_migrations().unwrap();
    assert!(db
        .get_user("second")
        .unwrap()
        .unwrap()
        .api_keys
        .contains_key("prior"));
    assert!(db.get_session(&old_session.token).unwrap().is_none());
    assert!(db
        .get_user("existing")
        .unwrap()
        .unwrap()
        .api_keys
        .is_empty());
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM api_keys WHERE username='existing'",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
    assert!(!db.sign_on_sets_roles("existing").unwrap());
    let list = "/api/v4/auth/sso/providers";
    assert_eq!(
        send(&app, get_as_browser(list, "")).await.2["api_response"]["retired_accounts"],
        json!([])
    );
    assert_eq!(
        send(&app, get_as_browser(list, &admin)).await.2["api_response"]["retired_accounts"][0]
            ["username"],
        "existing"
    );
    let mut provider = settings();
    provider["role_mappings"] = json!({(TENANT):["approver"]});
    let (status, _, body) = send(&app, put_json(CONFIG, &admin, &provider)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let decide = |body: &Value, who: &str| {
        post_json(
            &format!(
                "/api/v4/change/{}",
                body["api_response"]["waits_for_approval"].as_str().unwrap()
            ),
            who,
            &json!({"approve":true}),
        )
    };
    assert_eq!(send(&app, decide(&body, &other)).await.0, StatusCode::OK);
    let idp = mock();
    assert_eq!(
        sign_in(&app, &idp, json!({})).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(last_reason(&db, "auth.saml.login"), "migration_pending");
    assert!(db.get_user("jo").unwrap().is_none());
    let link = |who: &str, name: &str| {
        post_json(
            &format!("{CONFIG}/link"),
            who,
            &json!({"username":name,"tenant_id":TENANT,"object_id":OBJECT}),
        )
    };
    assert_eq!(
        send(&app, link(&admin, "admin")).await.0,
        StatusCode::CONFLICT
    );
    let (status, _, body) = send(&app, link(&admin, "existing")).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_ne!(send(&app, decide(&body, &admin)).await.0, StatusCode::OK);
    assert!(!db.retired_sign_ons().unwrap().is_empty());
    assert_eq!(send(&app, decide(&body, &other)).await.0, StatusCode::OK);
    assert!(db.retired_sign_ons().unwrap().is_empty());
    assert!(db.sign_on_sets_roles("existing").unwrap());
    let audit = db
        .list_audit_logs(100, 0, None)
        .unwrap()
        .0
        .into_iter()
        .find(|a| a.action == "sso.link")
        .unwrap();
    assert_eq!(audit.detail["approved_by"], "second");
    let (status, _, body) = sign_in(&app, &idp, json!({"groups":[TENANT]})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["api_response"]["username"], "existing");
    assert!(db.get_user("jo").unwrap().is_none());
    let session = db.create_session("existing", 3600).unwrap();
    db.run_migrations().unwrap();
    assert!(db.get_session(&session.token).unwrap().is_some());
}

#[tokio::test]
async fn retired_connections_are_hidden_but_a_local_admin_can_remove_them() {
    let (dir, app, admin) = setup_gantry_app().await;
    let db = gantry_store::Datastore::open(dir.path().join("gantry.db")).unwrap();
    // Simulate saved settings from before the upgrade, without using the new PUT handler.
    let old = serde_json::from_value(json!({
        "id": "agency", "name": "Previous connection", "kind": "oidc", "enabled": true,
        "issuer_url": "https://id.example.org", "client_id": "gantry",
        "redirect_uri": "https://gantry.example.org/api/v4/auth/oidc/callback"
    }))
    .unwrap();
    db.put_sso_provider(&old).unwrap();
    let list = "/api/v4/auth/sso/providers";
    let (status, _, public) = send(&app, get_as_browser(list, "")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(public["api_response"]["items"], json!([]));
    let (status, _, saved) = send(&app, get_as_browser(list, &admin)).await;
    assert_eq!(status, StatusCode::OK);
    let retired = &saved["api_response"]["items"][0];
    assert_eq!(retired["kind"], "oidc");
    assert_eq!(retired["enabled"], false);
    let (status, headers, _) = send(
        &app,
        get_as_browser("/api/v4/auth/saml/agency/authorize", ""),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(last_reason(&db, "auth.saml.start"), "provider_unavailable");
    assert!(!headers.contains_key(header::SET_COOKIE));
    let remove = Request::delete(CONFIG)
        .header(header::COOKIE, &admin)
        .body(axum::body::Body::empty())
        .unwrap();
    assert_eq!(send(&app, remove).await.0, StatusCode::OK);
    assert!(db.get_sso_provider("agency").unwrap().is_none());
}

/// People whose provider has no connection any more go on with the same account and a password.
#[tokio::test]
async fn a_password_turns_a_retired_account_into_a_local_one() {
    let (dir, app, admin) = setup_gantry_app().await;
    let path = dir.path().join("gantry.db");
    let db = gantry_store::Datastore::open(&path).unwrap();
    let mut user = db.get_user("admin").unwrap().unwrap();
    for name in ["okta-jo", "okta-sam"] {
        user.username = name.into();
        user.password_hash = "nobody-knows".into();
        db.put_user(&user).unwrap();
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute(
            "INSERT INTO oidc_identities (provider_id, issuer, subject, username, created_at)
             VALUES ('okta', 'https://okta.example', ?1, ?1, '2026-01-01T00:00:00Z')",
            [name],
        )
        .unwrap();
    }
    let names = || db.retired_sign_ons().unwrap();
    assert_eq!(names().len(), 2);

    let list = send(&app, get_as_browser("/api/v4/user/list", &admin))
        .await
        .2;
    for user in list["api_response"]["items"].as_array().unwrap() {
        let is_retired = user["username"].as_str().unwrap().starts_with("okta-");
        assert_eq!(user["retired_sign_in"], is_retired, "{user}");
    }

    // Anything else leaves the link as it is.
    let change = |body: Value| post_json("/api/v4/user/okta-jo", &admin, &body);
    let (status, _, reply) = send(&app, change(json!({ "name": "Jo" }))).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(names().len(), 2);

    let password = "a-first-password-2027";
    let body = json!({ "password": password, "must_change_password": true });
    let (status, _, reply) = send(&app, change(body)).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(names(), [("okta-sam".to_string(), true)]);
    assert!(!db.has_oidc_identity("okta-jo").unwrap());
    let detail = last_detail(&db, "user.password_change");
    assert_eq!(detail["old_sign_in_ended"], true, "{detail}");

    let login = json!({ "username": "okta-jo", "password": password });
    let (status, _, reply) = send(&app, post_json("/api/v4/auth/login", "", &login)).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert!(db.is_password_change_due("okta-jo").unwrap());
    let jo = db.get_user("okta-jo").unwrap().unwrap();
    assert!(jo.is_admin && jo.name == "Jo", "the account is the same");
    assert!(
        !db.is_last_active_admin("admin").unwrap(),
        "jo counts again"
    );
}

/// As an upgrade from 0.1.5 leaves somebody who signed in through Okta.
fn add_retired(path: &std::path::Path, name: &str, is_admin: bool) {
    let db = gantry_store::Datastore::open(path).unwrap();
    let mut user = db.get_user("admin").unwrap().unwrap();
    user.username = name.into();
    user.is_admin = is_admin;
    user.password_hash = "nobody-knows".into();
    db.put_user(&user).unwrap();
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute(
        "INSERT INTO oidc_identities (provider_id, issuer, subject, username, created_at)
         VALUES ('okta', 'https://okta.example', ?1, ?1, '2026-01-01T00:00:00Z')",
        [name],
    )
    .unwrap();
}

/// A password is often only for the time until Entra ID is set up. Afterwards it must not stay a second way in.
#[tokio::test]
async fn an_account_that_got_a_password_can_still_move_to_entra() {
    let (dir, app, admin) = setup_gantry_app().await;
    let path = dir.path().join("gantry.db");
    let db = gantry_store::Datastore::open(&path).unwrap();
    add_retired(&path, "okta-jo", false);
    let password = "a-first-password-2027";
    let set = |who: &str, password: &str| {
        let body = json!({ "password": password });
        post_json(&format!("/api/v4/user/{who}"), &admin, &body)
    };
    assert_eq!(send(&app, set("okta-jo", password)).await.0, StatusCode::OK);
    assert_eq!(
        send(&app, put_json(CONFIG, &admin, &settings())).await.0,
        StatusCode::OK
    );
    let list = "/api/v4/auth/sso/providers";
    let (_, _, seen) = send(&app, get_as_browser(list, &admin)).await;
    assert_eq!(seen["api_response"]["retired_accounts"], json!([]));
    assert_eq!(
        seen["api_response"]["former_accounts"],
        json!([{ "username": "okta-jo", "active": true }])
    );
    let (_, _, public) = send(&app, get_as_browser(list, "")).await;
    assert_eq!(public["api_response"]["former_accounts"], json!([]));
    let idp = mock();
    let (status, _, reply) = sign_in(&app, &idp, json!({ "sub": TENANT })).await;
    assert_eq!(status, StatusCode::OK, "new people need not wait: {reply}");

    let login = json!({ "username": "okta-jo", "password": password });
    let login = || post_json("/api/v4/auth/login", "", &login);
    assert_eq!(send(&app, login()).await.0, StatusCode::OK);
    let session = db.create_session("okta-jo", 3600).unwrap();
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch(
        "INSERT INTO password_changes_due (username) VALUES ('okta-jo');
         INSERT INTO user_mfa (username, secret_b32, enabled, recovery_hashes_json)
         VALUES ('okta-jo', 'x', 1, '[]');",
    )
    .unwrap();
    let link = |name: &str| {
        let body = json!({ "username": name, "tenant_id": TENANT, "object_id": OBJECT });
        post_json(&format!("{CONFIG}/link"), &admin, &body)
    };
    assert_eq!(send(&app, link("admin")).await.0, StatusCode::CONFLICT);
    let (status, _, reply) = send(&app, link("okta-jo")).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert!(db.former_sign_ons().unwrap().is_empty());
    assert_eq!(send(&app, login()).await.0, StatusCode::UNAUTHORIZED);
    assert!(db.get_session(&session.token).unwrap().is_none());
    for table in ["password_changes_due", "user_mfa", "passwords_given"] {
        let sql = format!("SELECT COUNT(*) FROM {table} WHERE username = 'okta-jo'");
        let left: i64 = conn.query_row(&sql, [], |row| row.get(0)).unwrap();
        assert_eq!(left, 0, "{table}");
    }
    let (status, _, reply) = sign_in(&app, &idp, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(reply["api_response"]["username"], "okta-jo");

    let is_linked = || -> bool {
        let sql = "SELECT COUNT(*) FROM oidc_identities
                   WHERE username = 'okta-jo' AND protocol = 'entra_saml'";
        conn.query_row(sql, [], |row| row.get(0)).unwrap()
    };

    // The form can have been open since before.
    let (status, _, reply) = send(&app, set("okta-jo", "another-password-2027")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{reply}");
    let why = reply["api_error_message"].as_str().unwrap();
    assert!(why.contains("signs in with Entra ID"), "{why}");
    assert!(is_linked());

    // If somebody knows their password from before, changing it must not end the link.
    let hash = hash_password(password).unwrap();
    db.update_existing_user_atomic("okta-jo", |user| {
        user.password_hash = hash;
        Ok(())
    })
    .unwrap();
    let session = db.create_session("okta-jo", 3600).unwrap();
    let cookie = format!("gantry_session={}", session.token);
    let own = json!({ "password": "my-own-password-2027", "current_password": password });
    let own = post_json("/api/v4/user/okta-jo", &cookie, &own);
    let (status, _, reply) = send(&app, own).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert!(is_linked());
    assert!(db.former_sign_ons().unwrap().is_empty());
}

/// When Microsoft cannot be reached, somebody has to be able to come in.
#[tokio::test]
async fn the_last_local_administrator_does_not_move_to_entra() {
    let (dir, app, admin) = setup_gantry_app().await;
    let path = dir.path().join("gantry.db");
    let db = gantry_store::Datastore::open(&path).unwrap();
    for name in ["okta-jo", "okta-sam"] {
        add_retired(&path, name, true);
    }
    assert_eq!(
        send(&app, put_json(CONFIG, &admin, &settings())).await.0,
        StatusCode::OK
    );
    // Nobody can sign in as jo or sam, so admin is the last who can, and has to stay.
    let turn_off = json!({ "is_active": false });
    let turn_off = || post_json("/api/v4/user/admin", &admin, &turn_off);
    assert_eq!(send(&app, turn_off()).await.0, StatusCode::CONFLICT);
    assert!(db.get_user("admin").unwrap().unwrap().is_active);

    let password = json!({ "password": "a-first-password-2027" });
    let set = post_json("/api/v4/user/okta-jo", &admin, &password);
    assert_eq!(send(&app, set).await.0, StatusCode::OK);
    let jo = db.create_session("okta-jo", 3600).unwrap();
    let jo = format!("gantry_session={}", jo.token);
    assert_eq!(send(&app, turn_off()).await.0, StatusCode::OK);
    let link = |name: &str| {
        let body = json!({ "username": name, "tenant_id": TENANT, "object_id": OBJECT });
        post_json(&format!("{CONFIG}/link"), &jo, &body)
    };
    let (status, _, reply) = send(&app, link("okta-jo")).await;
    assert_eq!(status, StatusCode::CONFLICT, "{reply}");
    let why = reply["api_error_message"].as_str().unwrap();
    assert!(why.contains("only administrator"), "{why}");
    assert_eq!(db.former_sign_ons().unwrap().len(), 1, "nothing changed");
    let (status, _, reply) = send(&app, link("okta-sam")).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
}

fn delete(uri: &str, cookie: &str) -> Request<axum::body::Body> {
    Request::delete(uri)
        .header(header::COOKIE, cookie)
        .body(axum::body::Body::empty())
        .unwrap()
}

fn link(cookie: &str, name: &str, object: &str) -> Request<axum::body::Body> {
    let body = json!({ "username": name, "tenant_id": TENANT, "object_id": object });
    post_json(&format!("{CONFIG}/link"), cookie, &body)
}

/// The same as before, in the other order: first the others move, and then the last one is taken away.
#[tokio::test]
async fn whoever_moved_to_entra_cannot_remove_the_last_local_administrator() {
    let (dir, app, admin) = setup_gantry_app().await;
    let path = dir.path().join("gantry.db");
    let db = gantry_store::Datastore::open(&path).unwrap();
    add_retired(&path, "okta-jo", true);
    let provider = put_json(CONFIG, &admin, &settings());
    assert_eq!(send(&app, provider).await.0, StatusCode::OK);
    let (status, _, reply) = send(&app, link(&admin, "okta-jo", OBJECT)).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let jo = db.create_session("okta-jo", 3600).unwrap();
    let jo = format!("gantry_session={}", jo.token);
    let account = "/api/v4/user/admin";
    let attempts = || {
        [
            post_json(account, &jo, &json!({ "is_active": false })),
            post_json(account, &jo, &json!({ "is_admin": false })),
            delete(account, &jo),
        ]
    };
    for attempt in attempts() {
        let what = format!("{} {:?}", attempt.method(), attempt.body());
        let (status, _, reply) = send(&app, attempt).await;
        assert_eq!(status, StatusCode::CONFLICT, "{what}: {reply}");
        let why = reply["api_error_message"].as_str().unwrap();
        assert!(why.contains("when Entra ID fails"), "{why}");
        let admin = db.get_user("admin").unwrap().unwrap();
        assert!(admin.is_active && admin.is_admin, "{what}");
    }
    let mut second = db.get_user("admin").unwrap().unwrap();
    second.username = "second".into();
    db.put_user(&second).unwrap();
    for attempt in attempts() {
        let (status, _, reply) = send(&app, attempt).await;
        assert_eq!(status, StatusCode::OK, "{reply}");
        let back = |user: &mut User| {
            (user.is_active, user.is_admin) = (true, true);
            Ok(())
        };
        db.update_existing_user_atomic("admin", back).unwrap();
    }
    assert!(db.get_user("admin").unwrap().is_none());
}

/// People get another object ID when they are made again in Entra ID, and somebody can choose the wrong one.
#[tokio::test]
async fn a_link_can_be_ended_and_made_again() {
    let (dir, app, admin) = setup_gantry_app().await;
    let path = dir.path().join("gantry.db");
    let db = gantry_store::Datastore::open(&path).unwrap();
    add_retired(&path, "okta-jo", false);
    let provider = put_json(CONFIG, &admin, &settings());
    assert_eq!(send(&app, provider).await.0, StatusCode::OK);
    let (status, _, reply) = send(&app, link(&admin, "okta-jo", OBJECT)).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let session = db.create_session("okta-jo", 3600).unwrap();

    let end = |name: &str| delete(&format!("/api/v4/user/{name}/sign-on"), &admin);
    assert_eq!(send(&app, end("nobody")).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&app, end("admin")).await.0, StatusCode::CONFLICT);
    let (status, _, reply) = send(&app, end("okta-jo")).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let subject = format!("entra-saml:{OBJECT}");
    assert_eq!(last_detail(&db, "sso.unlink")["subject"], subject);
    assert!(db.get_session(&session.token).unwrap().is_none());
    // Nobody can sign in with it now, and it is shown like that.
    assert_eq!(
        db.retired_sign_ons().unwrap(),
        [("okta-jo".to_string(), true)]
    );
    let idp = mock();
    let (status, _, _) = sign_in(&app, &idp, json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(last_reason(&db, "auth.saml.login"), "migration_pending");
    assert_eq!(send(&app, end("okta-jo")).await.0, StatusCode::CONFLICT);

    // The object ID belongs to somebody else, whose account can have it before this one is settled.
    add_retired(&path, "okta-sam", false);
    let (status, _, reply) = send(&app, link(&admin, "okta-sam", OBJECT)).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let (status, _, reply) = send(&app, link(&admin, "okta-jo", TENANT)).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let (status, _, reply) = sign_in(&app, &idp, json!({ "sub": TENANT })).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(reply["api_response"]["username"], "okta-jo");
    let (status, _, reply) = sign_in(&app, &idp, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(reply["api_response"]["username"], "okta-sam");

    // Jo again, who administers now, and ends nobody's access by ending the own link.
    let both = |user: &mut User| {
        user.is_admin = true;
        Ok(())
    };
    db.update_existing_user_atomic("okta-jo", both).unwrap();
    let jo = db.create_session("okta-jo", 3600).unwrap();
    let jo = format!("gantry_session={}", jo.token);
    let own = delete("/api/v4/user/okta-jo/sign-on", &jo);
    assert_eq!(send(&app, own).await.0, StatusCode::CONFLICT);
    assert!(db.is_linked_to_entra("okta-jo").unwrap());
}

/// Somebody who signs in before their account is linked gets a second one.
#[tokio::test]
async fn a_deleted_second_account_does_not_block_the_link() {
    let (dir, app, admin) = setup_gantry_app().await;
    let path = dir.path().join("gantry.db");
    add_retired(&path, "okta-jo", false);
    let password = json!({ "password": "a-first-password-2027" });
    let password = post_json("/api/v4/user/okta-jo", &admin, &password);
    assert_eq!(send(&app, password).await.0, StatusCode::OK);
    let provider = put_json(CONFIG, &admin, &settings());
    assert_eq!(send(&app, provider).await.0, StatusCode::OK);
    let idp = mock();
    let (status, _, reply) = sign_in(&app, &idp, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(reply["api_response"]["username"], "jo");

    let move_jo = || link(&admin, "okta-jo", OBJECT);
    assert_eq!(send(&app, move_jo()).await.0, StatusCode::CONFLICT);
    let second = delete("/api/v4/user/jo", &admin);
    assert_eq!(send(&app, second).await.0, StatusCode::OK);
    // Without a decision of an administrator, somebody who was deleted does not come back.
    let (status, _, _) = sign_in(&app, &idp, json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, reply) = send(&app, move_jo()).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let (status, _, reply) = sign_in(&app, &idp, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(reply["api_response"]["username"], "okta-jo");
}

#[tokio::test]
async fn browser_post_redirects_home_with_a_working_session_and_clears_the_binding() {
    let (_dir, app, admin) = setup_gantry_app().await;
    assert_eq!(
        send(&app, put_json(CONFIG, &admin, &settings())).await.0,
        StatusCode::OK
    );
    let (binding, query) = begin(&app).await;
    let form = response(&mock(), &query, &json!({}));
    let (status, headers, _) = post(&app, &binding, form, "text/html").await;
    assert_eq!(status, StatusCode::FOUND);
    assert_eq!(headers[header::LOCATION], "/");
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    let cookies: Vec<_> = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|header| header.to_str().unwrap())
        .collect();
    assert!(cookies
        .iter()
        .any(|c| c.starts_with(BINDING) && c.contains("Max-Age=0")));
    let session = cookies
        .iter()
        .find(|c| c.starts_with("gantry_session="))
        .unwrap();
    assert!(session.contains("HttpOnly") && session.contains("Secure"));
    let cookie = session.split(';').next().unwrap();
    let (status, _, who) = send(&app, get_as_browser("/api/v4/user/whoami", cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(who["api_response"]["username"], "jo");
}

#[tokio::test]
async fn group_overage_prevents_provisioning_but_an_absent_claim_clears_grants() {
    let (dir, app, admin) = setup_gantry_app().await;
    let db = gantry_store::Datastore::open(dir.path().join("gantry.db")).unwrap();
    let idp = mock();
    let group = "f72a3353-69ab-4bd0-81be-86e25e2c3ab1";
    let mut provider = settings();
    provider["role_mappings"] = json!({(group): ["admin"]});
    assert_eq!(
        send(&app, put_json(CONFIG, &admin, &provider)).await.0,
        StatusCode::OK
    );

    let overage = json!({"groups.link": "https://example.invalid/groups"});
    assert_eq!(
        sign_in(&app, &idp, overage).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(last_reason(&db, "auth.saml.callback"), "groups_incomplete");
    // A different object can still provision the same, unused account name.
    let (status, _, body) = sign_in(&app, &idp, json!({"sub": TENANT, "groups": [group]})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["api_response"]["is_admin"], true);
    let (status, _, body) = sign_in(&app, &idp, json!({"sub": TENANT})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["api_response"]["is_admin"], false);
    assert_eq!(body["api_response"]["roles"], json!(["user"]));
}

#[tokio::test]
async fn a_changed_upn_keeps_the_link_and_removing_the_last_mapping_resets_access() {
    let (_dir, app, admin) = setup_gantry_app().await;
    let idp = mock();
    let group = "f72a3353-69ab-4bd0-81be-86e25e2c3ab1";
    let mut provider = settings();
    provider["role_mappings"] = json!({(group): ["admin"]});
    provider["clearance_mappings"] = json!({(group): "PROTECTED"});
    assert_eq!(
        send(&app, put_json(CONFIG, &admin, &provider)).await.0,
        StatusCode::OK
    );

    let (status, _, body) = sign_in(&app, &idp, json!({"groups":[group]})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["api_response"]["is_admin"], true);
    assert_eq!(body["api_response"]["classification"], "PROTECTED");

    let mut no_mappings = settings();
    no_mappings["allow_jit_provisioning"] = json!(false);
    assert_eq!(
        send(&app, put_json(CONFIG, &admin, &no_mappings)).await.0,
        StatusCode::OK
    );
    let renamed =
        json!({"groups":[group], "preferred_username":"jo_example.org#EXT#@agency.example"});
    let (status, _, body) = sign_in(&app, &idp, renamed).await;
    assert_eq!(status, StatusCode::OK);
    let account = &body["api_response"];
    assert_eq!(account["username"], "jo");
    assert_eq!(account["roles"], json!(["user"]));
    assert_eq!(account["is_admin"], false);
    let markings = ClassificationEngine::new(au_pspf_ism_config()).unwrap();
    assert_eq!(account["classification"], markings.unrestricted());

    // A new guest cannot choose a local account name via an unsupported UPN.
    assert_eq!(
        send(&app, put_json(CONFIG, &admin, &settings())).await.0,
        StatusCode::OK
    );
    let guest = json!({"sub":TENANT, "preferred_username":"guest#EXT#@agency.example"});
    let (status, _, body) = sign_in(&app, &idp, guest).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["api_response"]["username"], TENANT);
}

#[tokio::test]
async fn other_providers_and_directory_sync_cannot_be_turned_on() {
    let (_dir, app, admin) = setup_gantry_app().await;
    for kind in ["saml", "oauth2", "oidc", "okta", ""] {
        let mut p = settings();
        p["kind"] = json!(kind);
        assert_eq!(
            send(&app, put_json(CONFIG, &admin, &p)).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    for tenant in [
        "common",
        "organizations",
        "123",
        "https://other.example.org",
    ] {
        let mut p = settings();
        p["tenant_id"] = json!(tenant);
        assert_eq!(
            send(&app, put_json(CONFIG, &admin, &p)).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        send(&app, put_json(CONFIG, &admin, &settings())).await.0,
        StatusCode::OK
    );
    for path in [
        "/api/v4/auth/oidc/agency/authorize",
        "/api/v4/auth/oidc/callback",
        "/api/v4/auth/sso/callback",
    ] {
        assert!(!send(&app, get_as_browser(path, "")).await.0.is_success());
    }
    let mut directory = json!({ "enabled": true, "protocol": "ldaps", "host": "dc.agency.gov.au" });
    let (status, _, _) = send(&app, put_json("/api/v4/auth/directory", &admin, &directory)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    directory["enabled"] = json!(false);
    let (status, _, _) = send(&app, put_json("/api/v4/auth/directory", &admin, &directory)).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn an_open_page_does_not_keep_a_session_alive() {
    let dir = tempdir().unwrap();
    let storage = Storage::open(
        dir.path(),
        ClassificationEngine::new(au_pspf_ism_config()).unwrap(),
    )
    .unwrap();
    let engine = GantryEngine::new(storage, EngineConfig::default());
    engine.bootstrap().unwrap();
    // These tests are about something else than the antivirus.
    let nobody = gantry_store::WithoutAntivirus::new("test", "no antivirus here");
    engine.db().set_without_antivirus(Some(&nobody)).unwrap();
    engine
        .db()
        .seed_default_admin("AdminPass!2026", "TOP SECRET")
        .unwrap();
    let app = build_router(AppState::new(engine.clone(), false, None, 500));
    let whoami = |token: &str, header_name: Option<&'static str>| {
        let mut request = Request::builder()
            .uri("/api/v4/user/whoami")
            .header(header::COOKIE, format!("gantry_session={token}"));
        if let Some(name) = header_name {
            request = request.header(name, "1");
        }
        request.body(axum::body::Body::empty()).unwrap()
    };
    let session_left_for = |minutes: i64| {
        let session = gantry_store::Session {
            token: format!("token-{minutes}-{}", rand::random::<u64>()),
            username: "admin".to_string(),
            created_at: Utc::now() - chrono::Duration::minutes(minutes),
            expires_at: Utc::now() + chrono::Duration::hours(8),
            second_factor: gantry_store::SecondFactor::None,
            password_change_due: false,
        };
        engine.db().put_session(&session).unwrap();
        session.token
    };

    let (status, _, body) = send(&app, whoami(&session_left_for(14), None)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["api_response"]["session_idle_secs"], 900);
    let (status, _, _) = send(&app, whoami(&session_left_for(16), None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Neither a timed refresh nor a live-update connection counts as somebody being there.
    for name in ["x-gantry-background", "upgrade"] {
        let token = session_left_for(14);
        let (status, _, _) = send(&app, whoami(&token, Some(name))).await;
        assert_eq!(status, StatusCode::OK);
        let session = engine.db().get_active_session(&token, 13 * 60, false);
        assert!(session.unwrap().is_none(), "{name} restarted the clock");
    }
}

/// What an administrator taking access away does here, losing a group at the provider does too.
#[tokio::test]
async fn losing_a_group_revokes_what_was_set_up_with_it() {
    let idp = mock();
    let (_dir, app, admin) = setup_gantry_app().await;
    let provider = json!({
        "id": "agency", "name": "Agency", "tenant_id": TENANT, "origin": "https://gantry.example.org","signing_certificate":SIGNER.0,
        "enabled": true, "allow_jit_provisioning": true,
        "role_mappings": { "f72a3353-69ab-4bd0-81be-86e25e2c3ab1": ["admin", "user"], "f72a3353-69ab-4bd0-81be-86e25e2c3ab3": ["user"] },
        "clearance_mappings": { "f72a3353-69ab-4bd0-81be-86e25e2c3ab2": "PROTECTED" },
    });
    let uri = "/api/v4/auth/sso/providers/agency";
    assert_eq!(
        send(&app, put_json(uri, &admin, &provider)).await.0,
        StatusCode::OK
    );

    let jo = |groups: Value| json!({ "sub": OBJECT, "preferred_username": "jo@agency.gov.au", "groups": groups });
    let cookie_of = |headers: &HeaderMap| {
        let cookies = headers.get_all(header::SET_COOKIE).iter();
        let mut cookies = cookies.filter_map(|c| c.to_str().ok()?.split(';').next());
        cookies
            .find(|c| c.starts_with("gantry_session="))
            .unwrap()
            .to_string()
    };
    let whoami = |name: header::HeaderName, value: String| {
        let request = Request::builder()
            .uri("/api/v4/user/whoami")
            .header(name, value);
        send(&app, request.body(axum::body::Body::empty()).unwrap())
    };

    let (status, headers, _) = sign_in(
        &app,
        &idp,
        jo(json!([
            "f72a3353-69ab-4bd0-81be-86e25e2c3ab1",
            "f72a3353-69ab-4bd0-81be-86e25e2c3ab2"
        ])),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let old_session = cookie_of(&headers);
    let request = Request::builder()
        .method("POST")
        .uri("/api/v4/auth/apikey")
        .header(header::COOKIE, &old_session)
        .header(header::CONTENT_TYPE, "application/json")
        .body(axum::body::Body::from(
            json!({ "name": "script", "acl": ["R"] }).to_string(),
        ))
        .unwrap();
    let (status, _, reply) = send(&app, request).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let key = format!(
        "Bearer {}",
        reply["api_response"]["apikey"].as_str().unwrap()
    );
    assert_eq!(
        whoami(header::AUTHORIZATION, key.clone()).await.0,
        StatusCode::OK
    );

    // An overage indicator means the assertion lacks a complete membership list.
    // Refuse it even if a normal groups attribute accompanies the indicator.
    for mut claims in [
        jo(Value::Null),
        jo(json!(["f72a3353-69ab-4bd0-81be-86e25e2c3ab3"])),
    ] {
        claims["groups.link"] = json!("https://example.invalid/groups");
        assert_eq!(
            sign_in(&app, &idp, claims).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            whoami(header::AUTHORIZATION, key.clone()).await.0,
            StatusCode::OK
        );
        let (status, _, body) = whoami(header::COOKIE, old_session.clone()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["api_response"]["is_admin"], true);
        assert_eq!(body["api_response"]["classification"], "PROTECTED");
    }

    // Signing in again with the same groups changes nothing.
    sign_in(
        &app,
        &idp,
        jo(json!([
            "f72a3353-69ab-4bd0-81be-86e25e2c3ab1",
            "f72a3353-69ab-4bd0-81be-86e25e2c3ab2"
        ])),
    )
    .await;
    assert_eq!(
        whoami(header::AUTHORIZATION, key.clone()).await.0,
        StatusCode::OK
    );
    assert_eq!(
        whoami(header::COOKIE, old_session.clone()).await.0,
        StatusCode::OK
    );

    let (status, headers, body) = sign_in(
        &app,
        &idp,
        jo(json!(["f72a3353-69ab-4bd0-81be-86e25e2c3ab3"])),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["api_response"]["is_admin"], false);
    assert_eq!(
        whoami(header::AUTHORIZATION, key).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        whoami(header::COOKIE, old_session).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        whoami(header::COOKIE, cookie_of(&headers)).await.0,
        StatusCode::OK
    );

    // Somebody else whose name comes out the same does not get the account.
    let other = json!({ "sub": TENANT, "preferred_username": "JO@agency.gov.au" });
    assert_eq!(sign_in(&app, &idp, other).await.0, StatusCode::FORBIDDEN);

    // A disabled account stays disabled.
    let uri = "/api/v4/user/jo@agency.gov.au";
    let (status, _, reply) = send(&app, {
        let mut request = put_json(uri, &admin, &json!({ "is_active": false }));
        *request.method_mut() = axum::http::Method::POST;
        request
    })
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    for _ in 0..2 {
        let (status, _, _) = sign_in(
            &app,
            &idp,
            jo(json!(["f72a3353-69ab-4bd0-81be-86e25e2c3ab1"])),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
}

/// With `GANTRY_REQUIRE_MFA`, reviewing needs a second factor in this sign-in. For single sign-on
/// that is up to the provider, because Gantry does not ask for its own code there.
#[tokio::test]
async fn reviewing_after_single_sign_on_needs_the_providers_second_factor() {
    let idp = mock();
    let (dir, app, admin) = setup_gantry_app_with(true).await;
    let mut provider = json!({
        "id": "agency", "name": "Agency", "tenant_id": TENANT, "origin": "https://gantry.example.org","signing_certificate":SIGNER.0,
        "enabled": true, "allow_jit_provisioning": true,
        "role_mappings": { "f72a3353-69ab-4bd0-81be-86e25e2c3ab4": ["approver"] },
    });
    let uri = "/api/v4/auth/sso/providers/agency";
    assert_eq!(
        send(&app, put_json(uri, &admin, &provider)).await.0,
        StatusCode::OK
    );
    let jo = |amr: Value| json!({ "sub": OBJECT, "preferred_username": "jo", "groups": ["f72a3353-69ab-4bd0-81be-86e25e2c3ab4"], "amr": amr });
    // Reviewing a transfer that does not exist gets past the check to `404`.
    let review = async |claims: Value| {
        let (status, headers, body) = sign_in(&app, &idp, claims).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let mut cookies = headers.get_all(header::SET_COOKIE).iter();
        let cookie = cookies
            .find_map(|c| {
                let cookie = c.to_str().ok()?.split(';').next()?;
                cookie.starts_with("gantry_session=").then_some(cookie)
            })
            .unwrap();
        let request = |method: &str, uri: &str, body: Value| {
            Request::builder()
                .method(method)
                .uri(uri)
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(body.to_string()))
                .unwrap()
        };
        let (_, _, mfa) = send(&app, request("GET", "/api/v4/auth/mfa/status", Value::Null)).await;
        assert_eq!(mfa["api_response"]["single_sign_on"], true);
        let body = json!({ "action": "approve", "justification": "Checked by hand" });
        let uri = "/api/v4/transfer/quarantine/none/review";
        let (status, _, reply) = send(&app, request("POST", uri, body)).await;
        let was_let_in = status == StatusCode::NOT_FOUND;
        assert!(was_let_in || status == StatusCode::FORBIDDEN, "{reply}");
        assert_eq!(mfa["api_response"]["signed_in_with_mfa"], was_let_in);
        was_let_in
    };

    assert!(!review(jo(Value::Null)).await);
    assert!(!review(jo(json!(["pwd"]))).await);
    assert!(review(jo(json!(["pwd", "mfa"]))).await);

    // A Gantry code of their own does not count, because nobody asked for it.
    let db = gantry_store::Datastore::open(dir.path().join("gantry.db")).unwrap();
    db.put_user_mfa(&gantry_store::UserMfaRecord {
        username: "jo".to_string(),
        secret_b32: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_string(),
        enabled: true,
        enrolled_at: Some(Utc::now()),
        last_used_step: None,
        recovery_hashes: Vec::new(),
    })
    .unwrap();
    assert!(!review(jo(json!(["pwd"]))).await);

    // An administrator can say that the provider always asks for one.
    provider["enforces_mfa"] = json!(true);
    assert_eq!(
        send(&app, put_json(uri, &admin, &provider)).await.0,
        StatusCode::OK
    );
    assert!(review(jo(Value::Null)).await);
}
