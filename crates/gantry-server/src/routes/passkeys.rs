//! Sign-in with passkeys and security keys. The password comes first, and the passkey takes the place of the
//! code from an app.

use axum::extract::{Path, State};
use axum::http::header::SET_COOKIE;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::Utc;
use gantry_models::User;
use gantry_store::{
    hash_api_key, verify_password, AddedBy, AddedPasskey, Datastore, PasskeyRecord, SecondFactor,
    StoreResult, UsedPasskey, MOST_PASSKEYS,
};
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;
use webauthn_rs::prelude::{PublicKeyCredential, RegisterPublicKeyCredential};

use super::auth::{attach_no_store_headers, cookie_for, session_token, signed_in, MaybeClientIp};
use crate::auth::{AdminUser, CallerAuth};
use crate::client_ip::ClientIp;
use crate::enterprise_auth::{hash_recovery_code, verify_totp};
use crate::error::{ApiError, ApiResult};
use crate::passkeys::{number_of, read, About, Question};
use crate::request::Json;
use crate::response::{ok, ApiJson};
use crate::routes::user::{change_of_account, who_can_know, who_chose};
use crate::state::AppState;
use crate::two_administrators::{agreed, forget_those_of, ForTheOther};

/// How long a code for a new passkey counts.
const SETUP_CODE_HOURS: i64 = 24;
const LONGEST_NAME: usize = 60;
const MOST_ATTEMPTS: u32 = 10;

fn shown(passkey: &PasskeyRecord) -> Value {
    json!({
        "id": passkey.id,
        "name": passkey.name,
        "created_at": passkey.created_at,
        "last_used_at": passkey.last_used_at,
    })
}

/// What somebody has to show besides their password before their passkeys are changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Proof {
    /// They signed in with a passkey or a recovery code, or there is nothing that they could show.
    Nothing,
    /// A code of their app, or a recovery code
    Code,
    /// They have a passkey, and did not use it to sign in.
    RecoveryCode,
    /// The same, and there are no recovery codes. An administrator has to help.
    Passkey,
}

fn proof_from(state: &AppState, caller: &CallerAuth) -> ApiResult<Proof> {
    // A second recovery code would lock those out who have one left. Somebody who lost their passkey needs
    // the first to sign in.
    if matches!(
        caller.session_second_factor,
        SecondFactor::Passkey | SecondFactor::RecoveryCode
    ) {
        return Ok(Proof::Nothing);
    }
    let codes = state.db().get_user_mfa(&caller.user.username)?;
    let codes = codes.filter(|codes| codes.enabled);
    let has_passkeys = !state.db().passkeys(&caller.user.username)?.is_empty();
    Ok(match (codes, has_passkeys) {
        (None, false) => Proof::Nothing,
        (Some(_), false) => Proof::Code,
        (Some(codes), true) if !codes.recovery_hashes.is_empty() => Proof::RecoveryCode,
        (_, true) => Proof::Passkey,
    })
}

/// Whether a new passkey needs a code from an administrator: where passkeys are a must, and nobody used one
/// to sign in. Whoever has the password, or codes that a false page got, could add their own otherwise.
fn needs_setup_code(state: &AppState, caller: &CallerAuth) -> bool {
    state.require_passkey && caller.session_second_factor != SecondFactor::Passkey
}

/// Refuse to change how an account with a passkey is signed in to, unless the passkey was used.
pub(super) fn ensure_passkey_was_used(state: &AppState, caller: &CallerAuth) -> ApiResult<()> {
    if caller.session_second_factor == SecondFactor::Passkey
        || state.db().passkeys(&caller.user.username)?.is_empty()
    {
        return Ok(());
    }
    Err(ApiError::Forbidden(
        "Sign in with your passkey first".to_string(),
    ))
}

/// `GET /api/v4/auth/passkeys`: those of the caller, where they work, and what is needed to change them.
pub async fn list(State(state): State<AppState>, caller: CallerAuth) -> ApiResult<ApiJson<Value>> {
    let username = &caller.user.username;
    let passkeys = state.db().passkeys(username)?;
    ok(json!({
        "passkeys": passkeys.iter().map(shown).collect::<Vec<_>>(),
        "address": state.passkeys.address(),
        "is_required": state.require_passkey,
        "needs": proof_from(&state, &caller)?,
        "needs_setup_code": needs_setup_code(&state, &caller),
    }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Owner {
    pub current_password: String,
    /// Of an app, or a recovery code
    #[serde(default)]
    pub code: Option<String>,
    /// From an administrator
    #[serde(default)]
    pub setup_code: Option<String>,
}

fn note(state: &AppState, client: Option<ClientIp>, who: &str, what: &str, how: &str, more: Value) {
    let mut detail = more;
    detail["client_ip"] = json!(client.map(|c| c.0));
    let _ = state.db().append_audit_log(who, what, who, how, detail);
}

/// Only the owner of an account may change how it is signed in to. Whoever has a session and the password,
/// but not what the account asks for besides, could otherwise lock the owner out.
async fn is_owner(
    state: &AppState,
    caller: &CallerAuth,
    client: Option<ClientIp>,
    what: &str,
    owner: &Owner,
) -> ApiResult<()> {
    if state.no_auth || !caller.is_session_cookie {
        return Err(ApiError::Forbidden(
            "Passkeys are for people who signed in to the console".to_string(),
        ));
    }
    let username = &caller.user.username;
    let rate_key = attempts_of(username);
    if !state.try_consume_login_attempt(&rate_key, MOST_ATTEMPTS) {
        note(state, client, username, what, "rate_limited", json!({}));
        return Err(ApiError::TooManyRequests(
            "Too many attempts. Wait a few minutes".to_string(),
        ));
    }
    let refused = |reason: &str, why: &str| {
        note(
            state,
            client,
            username,
            what,
            "failure",
            json!({ "reason": reason }),
        );
        Err(ApiError::Unauthorized(why.to_string()))
    };
    let password = owner.current_password.clone();
    let hash = caller.user.password_hash.clone();
    let permit = state.argon2_semaphore.acquire().await;
    let permit = permit.map_err(|_| ApiError::Internal("Gantry is stopping".to_string()))?;
    let is_right = tokio::task::spawn_blocking(move || verify_password(&password, &hash));
    let is_right = is_right.await.unwrap_or(false);
    drop(permit);
    if !is_right {
        return refused("invalid_password", "The password is wrong");
    }
    let code = owner.code.as_deref().map(str::trim).unwrap_or_default();
    let is_shown = match proof_from(state, caller)? {
        Proof::Nothing => true,
        Proof::Code => is_code(state, username, code)? || is_recovery_code(state, username, code)?,
        Proof::RecoveryCode => is_recovery_code(state, username, code)?,
        Proof::Passkey => {
            return refused(
                "passkey_not_used",
                "Sign in with your passkey first. If you lost it, an administrator can reset it",
            )
        }
    };
    if !is_shown {
        return refused("invalid_code", "The code is wrong");
    }
    Ok(())
}

fn attempts_of(username: &str) -> String {
    format!("passkeys:{}", username.to_ascii_lowercase())
}

fn is_code(state: &AppState, username: &str, code: &str) -> ApiResult<bool> {
    let Some(codes) = state.db().get_user_mfa(username)?.filter(|it| it.enabled) else {
        return Ok(false);
    };
    let now = Utc::now().timestamp().max(0) as u64;
    let step = verify_totp(&codes.secret_b32, code, now, 1);
    let step = step.map(|step| state.db().try_advance_mfa_step(username, step));
    Ok(step.transpose()?.unwrap_or(false))
}

fn is_recovery_code(state: &AppState, username: &str, code: &str) -> ApiResult<bool> {
    let hash = hash_recovery_code(code);
    Ok(!code.is_empty() && state.db().try_consume_mfa_recovery_hash(username, &hash)?)
}

fn checker(state: &AppState) -> ApiResult<&webauthn_rs::Webauthn> {
    let missing = || {
        ApiError::Conflict(
            "Passkeys work only when Gantry knows its address. Set GANTRY_PUBLIC_URL".to_string(),
        )
    };
    state.passkeys.checker().ok_or_else(missing)
}

fn too_many() -> ApiError {
    ApiError::Conflict(format!(
        "An account can have {MOST_PASSKEYS} passkeys. Remove one first"
    ))
}

fn hash_of_setup_code(code: &str) -> String {
    let letters = code.chars().filter(|letter| letter.is_ascii_alphanumeric());
    let code: String = letters.map(|letter| letter.to_ascii_uppercase()).collect();
    hash_api_key(&format!("passkey-code:{code}"))
}

/// Make a code with which an account can add a passkey, for a day.
pub fn new_setup_code(db: &Datastore, username: &str) -> StoreResult<String> {
    // Without letters and digits that look alike
    const LETTERS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    let letters: Vec<char> = bytes
        .iter()
        .map(|byte| char::from(LETTERS[usize::from(*byte) % LETTERS.len()]))
        .collect();
    let groups: Vec<String> = letters
        .chunks(4)
        .map(|four| four.iter().collect())
        .collect();
    let code = groups.join("-");
    db.put_passkey_code(username, &hash_of_setup_code(&code), SETUP_CODE_HOURS)?;
    Ok(code)
}

/// `POST /api/v4/user/{username}/passkey-code`: a code with which somebody can add a passkey. They
/// get it from an administrator in person.
pub async fn make_setup_code(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    MaybeClientIp(client): MaybeClientIp,
    Path(username): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let username = username.trim();
    let missing = || ApiError::NotFound(format!("User '{username}' not found"));
    let user = state.db().get_user(username)?.ok_or_else(missing)?;
    if user.username == admin.username {
        return Err(ApiError::Conflict(
            "Somebody else has to make a code for you, or `gantry --passkey-code` on the server"
                .to_string(),
        ));
    }
    let shown = |user: &User, can_add: bool, chose: (Option<String>, Option<String>)| {
        let (knows, before) = chose;
        json!({
            "can_add_a_passkey_with_a_code": can_add, "is_admin": user.is_admin,
            "roles": user.roles, "knows_the_password": knows,
            "chose_the_password_before": before,
        })
    };
    let after = shown(&user, true, who_chose(state.db(), &user.username)?);
    // Whoever asks can have chosen the password, so the other one gets the code, who must not have.
    let for_the_other = ForTheOther::default();
    let change = change_of_account("user.passkey_code", username, after)
        .compares_only(&["is_admin"])
        .not_by(who_can_know(&state, &user.username))
        .leaves(&for_the_other);
    let now = {
        let (db, name) = (state.db().clone(), user.username.clone());
        move || {
            let chose = who_chose(&db, &name)?;
            let user = db.get_user(&name)?;
            Ok(user.map_or(Value::Null, |user| shown(&user, false, chose)))
        }
    };
    let work = {
        let (state, admin) = (state.clone(), admin.clone());
        async move {
            let code = new_setup_code(state.db(), &user.username)?;
            state.db().append_audit_log(
                &admin.username,
                "user.passkey_code",
                &user.username,
                "success",
                json!({ "hours": SETUP_CODE_HOURS, "client_ip": client.map(|c| c.0) }),
            )?;
            let made = json!({ "code": code, "hours": SETUP_CODE_HOURS });
            let left = json!({ "passkey_code": code, "username": user.username });
            *for_the_other.lock().unwrap_or_else(|e| e.into_inner()) = Some(left);
            ok(made)
        }
    };
    agreed(&state, &admin, now, |_| Ok(Some(change)), work).await
}

/// `POST /api/v4/auth/passkeys/start`: what the browser needs to add a passkey.
pub async fn start(
    State(state): State<AppState>,
    caller: CallerAuth,
    MaybeClientIp(client): MaybeClientIp,
    Json(owner): Json<Owner>,
) -> ApiResult<ApiJson<Value>> {
    const WHAT: &str = "auth.passkey.add";
    is_owner(&state, &caller, client, WHAT, &owner).await?;
    let needs_setup_code = needs_setup_code(&state, &caller);
    let user = caller.user;
    let mut setup_code = None;
    if needs_setup_code {
        let hash = hash_of_setup_code(owner.setup_code.as_deref().unwrap_or_default());
        if !state.db().is_passkey_code(&user.username, &hash)? {
            let reason = json!({ "reason": "invalid_setup_code" });
            note(&state, client, &user.username, WHAT, "failure", reason);
            return Err(ApiError::Unauthorized(
                "The code from an administrator is wrong, or older than a day".to_string(),
            ));
        }
        setup_code = Some(hash);
    }
    // Only now, or somebody could try as many codes from an administrator as they like.
    state.clear_login_failures(&attempts_of(&user.username));
    let known = state.db().passkeys(&user.username)?;
    if known.len() >= MOST_PASSKEYS {
        return Err(too_many());
    }
    let known = known.iter().map(read).collect::<Result<Vec<_>, _>>()?;
    let known = known.iter().map(|passkey| passkey.cred_id().clone());
    let number = number_of(&user.username, state.signing_key.key_id());
    let started = checker(&state)?.start_passkey_registration(
        number,
        &user.username,
        &user.name,
        Some(known.collect()),
    );
    let (options, question) =
        started.map_err(|why| ApiError::Internal(format!("Passkeys do not work: {why}")))?;
    let id = state.passkeys.ask(
        client,
        Question {
            username: user.username,
            password_hash: user.password_hash,
            about: About::Adding {
                state: question,
                setup_code,
            },
        },
    );
    ok(json!({ "id": id, "options": options.public_key }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Added {
    pub id: String,
    pub name: String,
    pub credential: RegisterPublicKeyCredential,
}

/// `POST /api/v4/auth/passkeys/finish`: keep the passkey that the device made. The session counts as one with
/// a passkey from now on.
pub async fn finish(
    State(state): State<AppState>,
    caller: CallerAuth,
    MaybeClientIp(client): MaybeClientIp,
    headers: HeaderMap,
    Json(added): Json<Added>,
) -> ApiResult<Response> {
    const WHAT: &str = "auth.passkey.add";
    let name = added.name.trim();
    if name.is_empty() || name.chars().count() > LONGEST_NAME || name.chars().any(char::is_control)
    {
        return Err(ApiError::BadRequest(format!(
            "Give the passkey a name of at most {LONGEST_NAME} characters"
        )));
    }
    let me = &caller.user.username;
    let question = state.passkeys.answered(&added.id);
    let too_late = || ApiError::BadRequest("This took too long. Start again".to_string());
    let Some(Question {
        username,
        password_hash,
        about: About::Adding {
            state: question,
            setup_code,
        },
    }) = question
    else {
        return Err(too_late());
    };
    if username != *me {
        return Err(ApiError::Forbidden(
            "Somebody else asked for this passkey".to_string(),
        ));
    }
    let token = session_token(&headers).filter(|_| caller.is_session_cookie);
    let token = token.ok_or_else(too_late)?;
    // Who asked can have had a passkey then, which an administrator has reset since.
    if needs_setup_code(&state, &caller) && setup_code.is_none() {
        let reason = json!({ "reason": "account_changed_meanwhile" });
        note(&state, client, me, WHAT, "failure", reason);
        return Err(too_late());
    }
    let made = checker(&state)?.finish_passkey_registration(&added.credential, &question);
    let made = made.map_err(|why| {
        let reason = json!({ "reason": why.to_string() });
        note(&state, client, me, WHAT, "failure", reason);
        ApiError::BadRequest(format!("The passkey cannot be used: {why}"))
    })?;
    let record = PasskeyRecord {
        id: format!("pk-{}", &Uuid::new_v4().simple().to_string()[..12]),
        username,
        name: name.to_string(),
        host: state.passkeys.host().to_string(),
        credential_id: URL_SAFE_NO_PAD.encode(made.cred_id()),
        data: serde_json::to_string(&made)?,
        created_at: Utc::now(),
        last_used_at: None,
    };
    let by = AddedBy {
        token: &token,
        password_hash: &password_hash,
        setup_code: setup_code.as_deref(),
    };
    let seconds = state.session_duration_secs;
    let (session, is_first) = match state.db().add_passkey(&record, &by, seconds)? {
        AddedPasskey::Added { session, is_first } => (session, is_first),
        AddedPasskey::InUse => {
            return Err(ApiError::Conflict(
                "This passkey is in use already".to_string(),
            ))
        }
        AddedPasskey::TooMany => return Err(too_many()),
        AddedPasskey::Refused => {
            let reason = json!({ "reason": "account_changed_meanwhile" });
            note(&state, client, me, WHAT, "failure", reason);
            return Err(ApiError::Unauthorized(
                "Your account was changed in the meantime. Sign in again".to_string(),
            ));
        }
    };
    let detail = json!({
        "id": record.id, "name": record.name, "is_first": is_first,
        "with_setup_code": setup_code.is_some(),
    });
    if is_first {
        // The other sessions ended, and somebody else can have asked in one of them.
        forget_those_of(&state, me);
    }
    note(&state, client, me, WHAT, "success", detail);
    let mut resp = ApiJson::ok(shown(&record)).into_response();
    attach_no_store_headers(&mut resp);
    let cookie = cookie_for(&state, &headers, &session)?;
    resp.headers_mut().append(SET_COOKIE, cookie);
    Ok(resp)
}

/// `POST /api/v4/auth/passkeys/{id}/remove`: take a passkey away, for example one that is lost. All other
/// sessions end.
pub async fn remove(
    State(state): State<AppState>,
    caller: CallerAuth,
    MaybeClientIp(client): MaybeClientIp,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(owner): Json<Owner>,
) -> ApiResult<ApiJson<Value>> {
    const WHAT: &str = "auth.passkey.remove";
    is_owner(&state, &caller, client, WHAT, &owner).await?;
    state.clear_login_failures(&attempts_of(&caller.user.username));
    let me = &caller.user.username;
    let token = session_token(&headers).unwrap_or_default();
    let removed = state.db().remove_passkey(me, id.trim(), &token)?;
    let name = removed.ok_or_else(|| ApiError::NotFound("There is no such passkey".to_string()))?;
    let detail = json!({ "id": id.trim(), "name": name });
    note(&state, client, me, WHAT, "success", detail);
    // Whoever has the lost one can have asked for changes too.
    forget_those_of(&state, me);
    ok(json!({ "removed": true }))
}

/// What the browser needs to sign `user` in with one of their passkeys. Their password was right.
pub(super) fn ask_to_sign_in(
    state: &AppState,
    client: Option<ClientIp>,
    user: &User,
    records: Vec<PasskeyRecord>,
) -> ApiResult<Value> {
    let host = state.passkeys.host();
    let other = records.first().map(|record| record.host.clone());
    let records: Vec<_> = records.into_iter().filter(|it| it.host == host).collect();
    if let (true, Some(other), true) = (records.is_empty(), other, !host.is_empty()) {
        return Err(ApiError::Conflict(format!(
            "The passkey of this account works only at {other}. An administrator can reset it"
        )));
    }
    let mut passkeys = Vec::with_capacity(records.len());
    for record in records {
        let passkey = read(&record)?;
        passkeys.push((record.id, passkey, record.data));
    }
    let known: Vec<_> = passkeys.iter().map(|(_, it, _)| it.clone()).collect();
    let started = checker(state)?.start_passkey_authentication(&known);
    let (options, question) =
        started.map_err(|why| ApiError::Internal(format!("Passkeys do not work: {why}")))?;
    let id = state.passkeys.ask(
        client,
        Question {
            username: user.username.clone(),
            password_hash: user.password_hash.clone(),
            about: About::SigningIn {
                passkeys,
                state: question,
            },
        },
    );
    Ok(json!({ "id": id, "options": options.public_key }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    pub id: String,
    pub credential: PublicKeyCredential,
}

/// `POST /api/v4/auth/login/passkey`: sign in with the answer of the device. The password came before.
pub async fn sign_in(
    State(state): State<AppState>,
    MaybeClientIp(client): MaybeClientIp,
    headers: HeaderMap,
    Json(answer): Json<Answer>,
) -> ApiResult<Response> {
    let again = || ApiError::Unauthorized("Signing in did not work. Start again".to_string());
    let Some(Question {
        username,
        password_hash,
        about: About::SigningIn {
            mut passkeys,
            state: question,
        },
    }) = state.passkeys.answered(&answer.id)
    else {
        return Err(again());
    };
    let refused = |reason: &str| {
        let _ = state.db().append_audit_log(
            &username,
            "auth.login",
            &username,
            "passkey_invalid",
            json!({ "reason": reason, "client_ip": client.map(|c| c.0) }),
        );
        again()
    };
    let checked = checker(&state)?.finish_passkey_authentication(&answer.credential, &question);
    let checked = checked.map_err(|why| refused(&why.to_string()))?;
    let used = passkeys
        .iter_mut()
        .find(|(_, passkey, _)| passkey.cred_id() == checked.cred_id());
    let (id, passkey, before) = used.ok_or_else(|| refused("unknown_passkey"))?;
    passkey.update_credential(&checked);
    let after = serde_json::to_string(passkey)?;
    let used = UsedPasskey {
        id,
        before,
        after: &after,
    };
    let user = state.db().get_user(&username)?;
    let user = user.filter(|user| user.is_active && user.password_hash == password_hash);
    let user = user.ok_or_else(|| refused("account_changed_during_login"))?;
    // The passkey can have been removed, or used by a copy of it, in the meantime.
    let passkey = SecondFactor::Passkey;
    let opened = signed_in(&state, &headers, client, &user, passkey, Some(&used))?;
    opened.ok_or_else(|| refused("account_changed_during_login"))
}
