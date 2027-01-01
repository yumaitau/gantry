//! Passwords that others have, long sessions, and accounts that nobody uses.

#[path = "support/server.rs"]
mod server;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request};
use chrono::{Duration, Utc};
use gantry_server::unused_accounts::{remind_of_roles, take_unconfirmed_roles, turn_off_unused};
use serde_json::{json, Value};
use server::Server;
use tower::ServiceExt;

#[tokio::test]
async fn a_new_password_has_to_be_long_and_not_one_that_others_have() {
    let server = Server::new();
    let ada = server.person("ada", true);
    let make = async |name: &str, password: &str| {
        let body = json!({ "password": password });
        let path = format!("/api/v4/user/{name}");
        server.call(&ada, "post", &path, &body).await
    };
    for (password, why) in [
        ("sevenis", "at least 8 characters"),
        ("Password2026!", "Many people have this password"),
        ("123456789012345", "Many people have this password"),
        ("kim-lee-1", "the name of the account"),
    ] {
        let (status, reply) = make("kim-lee", password).await;
        assert_eq!(status, 400, "{password}: {reply}");
        assert!(reply.contains(why), "{password}: {reply}");
        assert!(!reply.contains(password), "{reply}");
    }
    assert_eq!(make("kim-lee", "green pumps").await.0, 200);

    let strict = server.state.clone().with_defence_auth_policy(false, true);
    let app = gantry_server::build_router(strict);
    let ask = async |method: &str, path: &str, body: Value| {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, &ada)
            .body(Body::from(body.to_string()))
            .unwrap();
        let reply = app.clone().oneshot(request).await.unwrap();
        let status = reply.status().as_u16();
        let body = to_bytes(reply.into_body(), 1 << 20).await.unwrap();
        (status, String::from_utf8_lossy(&body).into_owned())
    };
    // 14 characters of all kinds are too few, and 15 plain ones are enough.
    let new = |password: &str| json!({ "password": password });
    let (status, reply) = ask("POST", "/api/v4/user/lee", new("Tr0ub4dor!&3xy")).await;
    assert_eq!((status, reply.contains("15 characters")), (400, true));
    assert_eq!(
        ask("POST", "/api/v4/user/lee", new("green pumps run"))
            .await
            .0,
        200
    );
    let (_, me) = ask("GET", "/api/v4/user/whoami", Value::Null).await;
    assert!(me.contains("\"password_min_chars\":15"), "{me}");
}

#[tokio::test]
async fn an_account_that_nobody_uses_is_turned_off() {
    let mut server = Server::new();
    let ada = server.person("ada", true);
    let db = server.engine.db().clone();
    let days_ago = |days: i64| Utc::now() - Duration::days(days);
    for (name, is_admin) in [
        ("bob", false),
        ("eve", true),
        ("new", false),
        ("key", false),
    ] {
        server.person(name, is_admin);
    }
    let change = |name: &str, change: &dyn Fn(&mut gantry_models::User)| {
        let mut user = db.get_user(name).unwrap().unwrap();
        change(&mut user);
        db.put_user(&user).unwrap();
    };
    for name in ["ada", "bob", "eve", "key"] {
        change(name, &|user| user.created = days_ago(400));
    }
    change("ada", &|user| user.last_login = Some(days_ago(60)));
    change("bob", &|user| user.last_login = Some(days_ago(46)));
    change("eve", &|user| user.last_login = Some(days_ago(90)));
    // A program that uses its key does not sign in.
    change("key", &|user| {
        let used = json!({ "name": "k", "acl": ["R"], "created": days_ago(400), "last_used": days_ago(1) });
        let key = serde_json::from_value(used).unwrap();
        user.api_keys.insert("k".to_string(), key);
    });

    let is_active = |name: &str| db.get_user(name).unwrap().unwrap().is_active;
    assert_eq!(turn_off_unused(&server.state).await.unwrap(), 0);
    server.state = server.state.clone().with_unused_days(45);
    // One administrator has to be left, even if nobody signs in for years.
    assert_eq!(turn_off_unused(&server.state).await.unwrap(), 2);
    assert!(!is_active("bob") && is_active("new") && is_active("key"));
    assert!(is_active("ada") != is_active("eve"));
    assert_eq!(turn_off_unused(&server.state).await.unwrap(), 0);
    let left = if is_active("ada") { "ada" } else { "eve" };
    let boss = db.create_session(left, 3600).unwrap().token;
    let boss = format!("gantry_session={boss}");
    let audit = server
        .call(&boss, "get", "/api/v4/system/audit", &json!({}))
        .await
        .1;
    assert!(audit.contains("user.unused"), "{audit}");

    // Turned on again, it has as much time as a new one.
    let on = json!({ "is_active": true });
    let (status, reply) = server.call(&boss, "post", "/api/v4/user/bob", &on).await;
    assert_eq!(status, 200, "{reply}");
    assert_eq!(turn_off_unused(&server.state).await.unwrap(), 0);
    assert!(is_active("bob"));
    drop(ada);
}

#[tokio::test]
async fn roles_end_unless_somebody_confirms_them() {
    let mut server = Server::new();
    let (ada, _) = (server.person("ada", true), server.person("eve", true));
    server.person("jo", false);
    let db = server.engine.db().clone();
    let role = json!({ "roles": ["user", "Approver"] });
    let (status, why) = server.call(&ada, "post", "/api/v4/user/jo", &role).await;
    assert_eq!(status, 200, "{why}");
    let database = server.database();
    let years_ago = |name: &str| {
        let conn = rusqlite::Connection::open(&database).unwrap();
        let old = "UPDATE roles_confirmed SET at = '2020-01-01T00:00:00Z' WHERE username = ?1";
        assert_eq!(conn.execute(old, [name]).unwrap(), 1, "{name}");
    };
    years_ago("jo");
    // Without the setting nobody loses anything, and turning it on starts the time.
    assert_eq!(take_unconfirmed_roles(&server.state).await.unwrap(), 0);
    let state = server.state.clone().with_confirmed_roles(365);
    server.app = gantry_server::build_router(state.clone());

    assert_eq!(take_unconfirmed_roles(&state).await.unwrap(), 0);
    years_ago("jo");
    // Another change to the account is no confirmation.
    let change = json!({ "name": "Jo Jones" });
    assert_eq!(
        server
            .call(&ada, "post", "/api/v4/user/jo", &change)
            .await
            .0,
        200
    );
    assert_eq!(take_unconfirmed_roles(&state).await.unwrap(), 1);
    let has = |name: &str| {
        let user = db.get_user(name).unwrap().unwrap();
        user.is_admin || user.roles.iter().any(|role| role == "Approver")
    };
    assert!(!has("jo") && has("ada") && has("eve"));
    assert_eq!(db.get_user("jo").unwrap().unwrap().roles, ["user"]);

    // The administrators are told twice, and again only after somebody confirmed the roles.
    let ends_in = |name: &str, days: i64| {
        let conn = rusqlite::Connection::open(&database).unwrap();
        let at = (Utc::now() - chrono::Duration::days(365 - days)).to_rfc3339();
        let sql = "UPDATE roles_confirmed SET at = ?2 WHERE username = ?1";
        assert_eq!(conn.execute(sql, [name, &at]).unwrap(), 1);
    };
    for (days, told) in [(40, false), (29, true), (28, false), (6, true), (5, false)] {
        ends_in("eve", days);
        let names = remind_of_roles(&state).unwrap();
        assert_eq!(names.contains(&"eve".to_string()), told, "{days}");
        assert!(!names.contains(&"ada".to_string()));
    }
    db.confirm_roles("eve").unwrap();
    ends_in("eve", 20);
    assert_eq!(remind_of_roles(&state).unwrap(), ["eve"]);

    for name in ["ada", "eve"] {
        years_ago(name);
    }
    let confirm = async |name: &str| {
        let path = format!("/api/v4/user/{name}/confirm-roles");
        server.call(&ada, "post", &path, &json!({})).await
    };
    let (status, why) = confirm("ada").await;
    assert_eq!(status, 409, "{why}");
    assert_eq!(confirm("jo").await.0, 409);
    let (status, reply) = confirm("eve").await;
    assert_eq!(status, 200);
    let end: Value = serde_json::from_str(&reply).unwrap();
    let end: chrono::DateTime<Utc> = end["api_response"]["roles_end_at"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((364..=365).contains(&(end - Utc::now()).num_days()));
    let (_, list) = server
        .call(&ada, "get", "/api/v4/user/list", &Value::Null)
        .await;
    assert_eq!(list.matches("\"roles_end_at\":\"").count(), 2, "{list}");

    // Nobody confirmed Ada, and Eve is still there to help.
    assert_eq!(take_unconfirmed_roles(&state).await.unwrap(), 1);
    assert!(!has("ada") && has("eve"));
    // The last one keeps them.
    years_ago("eve");
    assert_eq!(take_unconfirmed_roles(&state).await.unwrap(), 0);
    assert!(has("eve"));
    let (logged, _) = db.list_audit_logs(10, 0, Some("user.roles_ended")).unwrap();
    assert_eq!(logged.len(), 2);
}

#[tokio::test]
async fn people_sign_in_again_after_half_a_day() {
    let server = Server::new();
    assert_eq!(server.state.session_duration_secs, 12 * 60 * 60);
    let shorter = server.state.clone().with_session_hours(8);
    assert_eq!(shorter.session_duration_secs, 8 * 60 * 60);
}

/// ISM-0408 asks for a notice that reminds people of what they are responsible for.
#[tokio::test]
async fn people_read_the_notice_before_they_sign_in() {
    let server = Server::new();
    let ways = "/api/v4/auth/sso/providers";
    let (status, reply) = server.call("", "get", ways, &Value::Null).await;
    assert_eq!(
        (status, reply.contains("\"sign_in_notice\":null")),
        (200, true)
    );
    let state = server
        .state
        .clone()
        .with_sign_in_notice(Some(" For official use.\nAll use is logged. "));
    let request = Request::get(ways).body(Body::empty()).unwrap();
    let reply = gantry_server::build_router(state)
        .oneshot(request)
        .await
        .unwrap();
    let body = to_bytes(reply.into_body(), 1 << 20).await.unwrap();
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        body["api_response"]["sign_in_notice"],
        "For official use.\nAll use is logged."
    );
}

#[tokio::test]
async fn an_entrusted_directory_does_not_replace_the_last_local_admin() {
    let server = Server::new();
    server.person("local", true);
    let db = server.engine.db();
    let mut admin = db.get_user("local").unwrap().unwrap();
    let ago = Utc::now() - Duration::days(90);
    admin.created = ago;
    admin.last_login = Some(ago);
    db.put_user(&admin).unwrap();
    admin.username = "directory".into();
    admin.last_login = Some(Utc::now());
    db.create_sso_user(&admin, "agency", "issuer", "subject")
        .unwrap();
    let state = server.state.clone().with_unused_days(30);
    assert_eq!(turn_off_unused(&state).await.unwrap(), 0);
    assert!(db.get_user("local").unwrap().unwrap().is_active);
}
