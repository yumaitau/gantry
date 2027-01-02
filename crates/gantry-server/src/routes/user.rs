use std::collections::BTreeMap;

use axum::extract::{Path, State};
use axum::http::{header::COOKIE, HeaderMap};
use chrono::Utc;
use gantry_markings::ClassificationEngine;
use gantry_models::{User, UserSettings, STATION_PREFIX};
use gantry_store::{hash_password, verify_password, StoreError};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::audit_detail::with_changes;
use crate::auth::{extract_session_cookie, AdminUser, CallerAuth};
use crate::error::{ApiError, ApiResult};
use crate::request::Json;
use crate::response::{ok, ApiJson};
use crate::routes::transfers::caller_has_explicit_role;
use crate::state::{AppState, SecondFactorFor};
use crate::two_administrators::{agreed, forget_those_of, Change};
use crate::unused_accounts::fewest_administrators;
use crate::unused_accounts::{has_roles, roles_end_at};

const MAX_USERNAME_BYTES: usize = 256;
const MAX_PASSWORD_BYTES: usize = 1024;
/// Held by whoever changes accounts in a way that could leave no administrator.
pub(crate) static ADMIN_CHANGE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn clamp_user_settings(mut settings: UserSettings) -> UserSettings {
    settings.ttl = settings.ttl.clamp(1, 365);
    settings
}

/// Whether somebody can now do or see less than before.
pub(crate) fn access_was_reduced(
    before: &User,
    after: &User,
    markings: &ClassificationEngine,
) -> bool {
    let deactivated = before.is_active && !after.is_active;
    let admin_removed = before.is_admin && !after.is_admin;
    let roles_removed = before.roles.iter().any(|r| !after.roles.contains(r));
    let clearance_lowered = before.classification != after.classification
        && !markings
            .is_accessible(&after.classification, &before.classification)
            .unwrap_or(false);
    deactivated || admin_removed || roles_removed || clearance_lowered
}

/// End everything that would go on working with the access somebody had before: API keys, other
/// sessions, share links, and workflows. API keys are also cleared where the account is changed.
pub(crate) fn revoke_what_they_set_up(
    state: &AppState,
    username: &str,
    keep_session: Option<&str>,
) {
    let _ = state.db().revoke_all_user_api_keys(username);
    let _ = state
        .db()
        .delete_user_sessions_except(username, keep_session);
    let _ = state.db().revoke_shares_for_creator(username);
    disable_workflows_for_user(state, username);
    forget_those_of(state, username);
}

fn disable_workflows_for_user(state: &AppState, username: &str) {
    if let Ok(workflows) = state.db().list_enabled_workflows() {
        for mut wf in workflows {
            if wf.creator.eq_ignore_ascii_case(username) {
                wf.enabled = false;
                wf.last_edit = Utc::now();
                let _ = state.db().put_workflow(&wf);
            }
        }
    }
}

/// `GET /api/v4/user/list`
pub async fn list_users(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
) -> ApiResult<ApiJson<Value>> {
    let db = state.db();
    let retired = db.retired_sign_ons()?;
    let mut items = Vec::new();
    for user in db.list_users()? {
        let mut item = serde_json::to_value(&user)?;
        let mfa = db.get_user_mfa(&user.username)?;
        item["mfa_enabled"] = json!(mfa.is_some_and(|m| m.enabled));
        item["passkeys"] = json!(db.passkeys(&user.username)?.len());
        item["single_sign_on"] = json!(db.has_oidc_identity(&user.username)?);
        item["retired_sign_in"] = json!(retired.iter().any(|(name, _)| name == &user.username));
        item["roles_end_at"] = json!(roles_end_at(&state, &user)?);
        items.push(item);
    }
    ok(json!({
        "total": items.len(),
        "items": items,
    }))
}

/// `GET /api/v4/user/{username}`
pub async fn get_user(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(username): Path<String>,
) -> ApiResult<ApiJson<User>> {
    if !caller.is_effective_admin() && caller.user.username != username {
        return Err(ApiError::Forbidden(
            "Cannot inspect another user's profile".to_string(),
        ));
    }
    let user = state
        .db()
        .get_user(&username)?
        .ok_or_else(|| ApiError::NotFound(format!("User '{username}' not found")))?;
    ok(user)
}

#[derive(Debug, Deserialize)]
pub struct SaveUserRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub current_password: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub classification: Option<String>,
    #[serde(default)]
    pub roles: Option<Vec<String>>,
    #[serde(default)]
    pub is_admin: Option<bool>,
    #[serde(default)]
    pub is_active: Option<bool>,
    #[serde(default)]
    pub groups: Option<Vec<String>>,
    #[serde(default)]
    pub settings: Option<UserSettings>,
    /// When `true`, the request only creates a new account and fails with 409 Conflict if the
    /// username already exists (the console's "Create user" form sets this).
    #[serde(default)]
    pub create_only: bool,
    /// Whether the user must choose a new password at the next sign-in. For administrators, about
    /// other people.
    #[serde(default)]
    pub must_change_password: Option<bool>,
}

fn ensure_password_is_acceptable(
    state: &AppState,
    username: &str,
    password: &str,
) -> Result<(), ApiError> {
    let rules = &state.password_rules;
    rules
        .check(username, password)
        .map_err(ApiError::BadRequest)
}

/// `POST /api/v4/user/{username}`
pub async fn save_user(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(username): Path<String>,
    headers: HeaderMap,
    Json(req): Json<SaveUserRequest>,
) -> ApiResult<ApiJson<Value>> {
    let uname = username.trim();
    if uname.is_empty() {
        return Err(ApiError::BadRequest("Username cannot be empty".to_string()));
    }
    if uname.to_ascii_lowercase().starts_with(STATION_PREFIX) {
        return Err(ApiError::BadRequest(format!(
            "Names that start with `{STATION_PREFIX}` are for stations"
        )));
    }
    if uname.len() > MAX_USERNAME_BYTES {
        return Err(ApiError::BadRequest(format!(
            "Username exceeds maximum allowed length of {MAX_USERNAME_BYTES} bytes"
        )));
    }
    if req
        .password
        .as_deref()
        .is_some_and(|p| p.len() > MAX_PASSWORD_BYTES)
        || req
            .current_password
            .as_deref()
            .is_some_and(|p| p.len() > MAX_PASSWORD_BYTES)
    {
        return Err(ApiError::BadRequest(format!(
            "Password exceeds maximum allowed length of {MAX_PASSWORD_BYTES} bytes"
        )));
    }

    let is_admin = caller.is_effective_admin();
    // Authorize BEFORE looking up `uname` in the database so non-admins cannot use
    // differing 403 messages to enumerate existing usernames.
    if !is_admin && caller.user.username != uname {
        return Err(ApiError::Forbidden(
            "Cannot modify another user's account".to_string(),
        ));
    }

    let is_administration = caller.user.username != uname
        || req.classification.is_some()
        || req.roles.is_some()
        || req.groups.is_some()
        || req.is_admin.is_some()
        || req.is_active.is_some();
    if is_admin && is_administration {
        state.ensure_second_factor(&caller, SecondFactorFor::Administration, uname)?;
    }

    let existing = state.db().get_user(uname)?;
    if existing.is_none() && !is_admin {
        return Err(ApiError::Unauthorized(
            "Account is no longer active".to_string(),
        ));
    }
    if existing.is_some() && req.create_only {
        return Err(ApiError::Conflict(format!("User '{uname}' already exists")));
    }

    let address_now = existing.as_ref().and_then(|it| it.email.as_deref());
    if let Some(address) = req.email.as_deref().filter(|it| Some(*it) != address_now) {
        crate::notices::check_address(address)?;
    }

    if let Some(existing_snapshot) = existing {
        // --- Existing user update (atomic transaction after Argon2id work) ---
        // Nobody decides about a mail from their own address, so approvers cannot give themselves another one.
        let address = existing_snapshot.email.as_deref().unwrap_or_default();
        let is_new_address = req.email.as_deref().is_some_and(|it| it.trim() != address);
        if is_new_address && !is_admin && caller_has_explicit_role(&existing_snapshot, "approver") {
            let _ = state.db().append_audit_log(
                &caller.user.username,
                "user.update",
                uname,
                "denied",
                json!({ "reason": "approvers cannot change their own email address" }),
            );
            return Err(ApiError::Forbidden(
                "People who approve transfers cannot change their own email address. Ask an administrator"
                    .to_string(),
            ));
        }
        let mut new_password_hash: Option<String> = None;
        let mut expected_prev_password_hash: Option<String> = None;

        if let Some(pw) = req.password.as_deref().filter(|p| !p.is_empty()) {
            ensure_password_is_acceptable(&state, uname, pw)?;
            // Whoever changes their own password has to know the old one, also an administrator:
            // somebody else could sit at their screen, or have their cookie.
            let is_own = caller.user.username == uname;
            let require_current = is_own || !is_admin || req.current_password.is_some();
            if require_current && !state.no_auth {
                let supplied_current = req
                    .current_password
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        ApiError::BadRequest(
                            "current_password is required when changing your password".to_string(),
                        )
                    })?
                    .to_string();
                let pw_rate_key = format!("pwchange:{}", uname.to_ascii_lowercase());
                if !state.try_consume_login_attempt(&pw_rate_key, 15) {
                    return Err(ApiError::TooManyRequests(
                        "Too many password verification attempts; please wait before retrying"
                            .to_string(),
                    ));
                }
                let stored_hash = existing_snapshot.password_hash.clone();
                let verified = {
                    let _argon_permit = state.turn_for_password().await?;
                    tokio::task::spawn_blocking(move || {
                        verify_password(&supplied_current, &stored_hash)
                    })
                    .await
                    .unwrap_or(false)
                };
                if !verified {
                    let _ = state.db().append_audit_log(
                        &caller.user.username,
                        "user.password_change",
                        uname,
                        "failure",
                        json!({ "reason": "invalid_current_password" }),
                    );
                    return Err(ApiError::Unauthorized(
                        "Current password is incorrect".to_string(),
                    ));
                }
                state.clear_login_failures(&pw_rate_key);
            }

            if caller.password_change_due && caller.user.username == uname {
                let (given, new) = (existing_snapshot.password_hash.clone(), pw.to_string());
                let is_same = tokio::task::spawn_blocking(move || verify_password(&new, &given));
                if is_same.await.unwrap_or(false) {
                    return Err(ApiError::BadRequest(
                        "Choose a password that is different from the one you were given"
                            .to_string(),
                    ));
                }
            }

            let pw_owned = pw.to_string();
            let hashed = {
                let _argon_permit = state.turn_for_password().await?;
                tokio::task::spawn_blocking(move || hash_password(&pw_owned))
                    .await
                    .map_err(|e| ApiError::Internal(format!("password hashing failed: {e}")))??
            };
            new_password_hash = Some(hashed);
            expected_prev_password_hash = Some(existing_snapshot.password_hash.clone());
        }

        // Normalize user clearance with `skip_auto_select = true` so auto-select markings are not
        // implicitly granted to a user's clearance ceiling.
        let normalized_classification = if is_admin {
            if let Some(ref c12n) = req.classification {
                Some(
                    state
                        .markings()
                        .normalize_classification_with_options(c12n, true, true)?,
                )
            } else {
                None
            }
        } else {
            None
        };

        let change = AccountChange {
            name: req.name,
            email: req.email,
            password_hash: new_password_hash,
            classification: normalized_classification,
            roles: req.roles.filter(|_| is_admin),
            is_admin: req.is_admin.filter(|_| is_admin),
            is_active: req.is_active.filter(|_| is_admin),
            groups: req.groups.filter(|_| is_admin),
            settings: req.settings.map(clamp_user_settings),
        };
        let password_changed = change.password_hash.is_some();
        let req_must_change = req.must_change_password;
        let markings = state.markings().clone();

        let mut proposed = existing_snapshot.clone();
        change.clone().apply(&mut proposed);
        let now = {
            let (db, name) = (state.db().clone(), uname.to_string());
            move || access_now(&db, &name)
        };
        let work = {
            let (state, uname) = (state.clone(), uname.to_string());
            let caller = caller.clone();
            async move {
                let uname = uname.as_str();
                let mut revoked_credentials = false;
                let mut revoked_shares_and_workflows = false;
                let mut race_abort_reason: Option<&'static str> = None;

                // Serialise changes that can remove an administrator, so two of them cannot each see the
                // other as the one that remains.
                let _admin_guard = ADMIN_CHANGE_LOCK.lock().await;
                if change.is_admin == Some(false) || change.is_active == Some(false) {
                    state
                        .db()
                        .administrator_remains_without(uname, fewest_administrators(&state))?;
                }

                let is_own = caller.user.username == uname;
                // Whoever has a code for a passkey must not get to know the password as well.
                if state.two_administrators && password_changed && !is_own {
                    state.db().end_passkey_code(uname)?;
                }
                let by = (!is_own).then_some(caller.user.username.as_str());
                // An upgrade took away the connection that they signed in with.
                let was_retired = state
                    .db()
                    .retired_sign_ons()?
                    .iter()
                    .any(|(name, _)| name == &existing_snapshot.username);
                let updated_opt = state
                    .db()
                    .update_account_atomic(uname, password_changed.then_some(by), |u| {
                        // Non-admin self-updates must never succeed if the account was concurrently
                        // deactivated or its password was concurrently reset by an admin.
                        if !is_admin && !u.is_active {
                            race_abort_reason = Some("inactive");
                            return Err(StoreError::InvalidKey("account_inactive".to_string()));
                        }
                        // An administrator's own change must not undo a reset either.
                        if !is_admin || is_own {
                            if let Some(ref prev_hash) = expected_prev_password_hash {
                                if u.password_hash != *prev_hash {
                                    race_abort_reason = Some("password_conflict");
                                    return Err(StoreError::InvalidKey(
                                        "concurrent_password_change".to_string(),
                                    ));
                                }
                            }
                        }

                        // Somebody can have become an approver in the meantime.
                        if !is_admin && is_new_address && caller_has_explicit_role(u, "approver") {
                            race_abort_reason = Some("rights");
                            return Err(StoreError::InvalidKey("concurrent_change".to_string()));
                        }

                        let before = u.clone();
                        // Roles can also end by themselves, at any moment.
                        if state.two_administrators && rights(u) != rights(&existing_snapshot) {
                            race_abort_reason = Some("rights");
                            return Err(StoreError::InvalidKey("concurrent_change".to_string()));
                        }

                        change.apply(u);

                        if password_changed || access_was_reduced(&before, u, &markings) {
                            // Clear API keys inside the same IMMEDIATE transaction so pre-existing keys
                            // cannot survive deactivation, password reset, demotion, or clearance downgrade.
                            u.api_keys.clear();
                            revoked_credentials = true;
                            revoked_shares_and_workflows = true;
                        }

                        Ok(())
                    })
                    .map_err(|err| {
                        match race_abort_reason {
                Some("inactive") => ApiError::Unauthorized("User account is disabled".to_string()),
                Some("rights") => ApiError::Conflict("The account was changed in the meantime. Look at it as it is now".to_string()),
                Some("password_conflict") => ApiError::Conflict(
                    "Account credentials changed concurrently; please re-authenticate and retry"
                        .to_string(),
                ),
                _ => ApiError::from(err),
            }
                    })?;

                let Some(updated_user) = updated_opt else {
                    return Err(ApiError::NotFound(format!("User '{uname}' not found")));
                };
                let ended_old_sign_in = was_retired && password_changed;

                if updated_user.is_active && !existing_snapshot.is_active {
                    state.db().note_account_enabled(&updated_user.username)?;
                }
                // Whoever gets a role now does not need somebody to confirm it soon. One that they had does not
                // last longer for it.
                let is_new =
                    |has: fn(&User) -> bool| has(&updated_user) && !has(&existing_snapshot);
                if is_new(has_roles) || is_new(|user| user.is_admin) {
                    state.db().confirm_roles(&updated_user.username)?;
                }

                if is_own && password_changed {
                    state
                        .db()
                        .set_password_change_due(&updated_user.username, false)?;
                } else if let (true, false, Some(must_change)) = (is_admin, is_own, req_must_change)
                {
                    state
                        .db()
                        .set_password_change_due(&updated_user.username, must_change)?;
                }

                if password_changed && updated_user.username == "admin" {
                    let file = state.data_dir().join(crate::BOOTSTRAP_PASSWORD_FILE);
                    match std::fs::remove_file(&file) {
                        Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                            tracing::warn!("could not delete {}: {err}", file.display());
                        }
                        _ => {}
                    }
                }

                // A user changing their own password from the console keeps the browser session that
                // made the change; every other session and all API keys are still revoked.
                let keep_session = if caller.is_session_cookie
                    && caller.user.username == updated_user.username
                    && updated_user.is_active
                {
                    headers
                        .get(COOKIE)
                        .and_then(|v| v.to_str().ok())
                        .and_then(extract_session_cookie)
                } else {
                    None
                };
                if revoked_credentials {
                    revoke_what_they_set_up(
                        &state,
                        &updated_user.username,
                        keep_session.as_deref(),
                    );
                }

                let audit_action = if password_changed {
                    "user.password_change"
                } else {
                    "user.update"
                };
                let _ = state.db().append_audit_log(
            &caller.user.username,
            audit_action,
            &updated_user.username,
            "success",
            with_changes(json!({
                "is_admin": updated_user.is_admin,
                "is_active": updated_user.is_active,
                "classification": updated_user.classification,
                "sessions_revoked": revoked_credentials,
                "current_session_kept": revoked_credentials && keep_session.is_some(),
                "api_keys_revoked": revoked_credentials,
                "shares_and_workflows_revoked": revoked_shares_and_workflows,
                "must_change_password": state.db().is_password_change_due(&updated_user.username)?,
                "old_sign_in_ended": ended_old_sign_in,
            }), Some(&existing_snapshot), &updated_user),
        );
                // A new password says nothing about the rest. Whoever has an old form open has to hear of that.
                let mut other = existing_snapshot.clone();
                other.password_hash.clone_from(&updated_user.password_hash);
                if password_changed && json!(other) != json!(updated_user) {
                    let _ = state.db().append_audit_log(
                        &caller.user.username,
                        "user.update",
                        &updated_user.username,
                        "success",
                        with_changes(
                            json!({ "is_active": updated_user.is_active, "with_password": true }),
                            Some(&other),
                            &updated_user,
                        ),
                    );
                }
                ok(json!({ "success": true }))
            }
        };
        let of_account = |before: &Value| {
            let is_due = req_must_change.unwrap_or(before["must_change_password"] == true);
            let mut after = access_of(
                &proposed,
                is_due,
                &Some(caller.user.username.clone()),
                &None,
            );
            let is_own = caller.user.username == uname;
            if !password_changed {
                for field in WHO_CHOSE_IT {
                    after[field] = before[field].clone();
                }
            } else if is_own {
                let [knows, chose_before] = WHO_CHOSE_IT.map(|field| before[field].clone());
                after["knows_the_password"] = Value::Null;
                after["chose_the_password_before"] = match knows {
                    Value::Null => chose_before,
                    knows => knows,
                };
            }
            // Gantry writes there that something waits, also to the one who changes it.
            let is_new_address = before["email"] != after["email"];
            // A key that may not administer can still change its own account.
            let needs_another = ((is_admin && is_administration)
                || (caller.user.is_admin && is_new_address))
                && !one_is_enough(before, &after);
            let change = change_of_account("user.update", uname, after);
            // A new password from somebody else ends what the last one knows, and nobody can use an account
            // that is off.
            let is_theirs = proposed.is_active && (is_own || !password_changed);
            let change = match is_theirs {
                true => change.not_by(who_can_know(&state, uname)),
                false => change,
            };
            Ok(needs_another.then_some(change))
        };
        return agreed(&state, &caller.user, now, of_account, work).await;
    }

    // --- New user creation (admin only) ---
    if state.db().is_username_deleted(uname)? {
        return Err(ApiError::Conflict(format!(
            "Username '{uname}' was previously deleted and cannot be reused"
        )));
    }
    let mut all = state.db().list_users()?.into_iter();
    if let Some(same) = all.find(|it| it.username.eq_ignore_ascii_case(uname)) {
        return Err(ApiError::Conflict(format!(
            "There is an account '{}' already. Two accounts that differ only in capital letters would be taken for one another",
            same.username
        )));
    }

    let password = req
        .password
        .as_deref()
        .filter(|p| !p.is_empty())
        .ok_or_else(|| {
            ApiError::BadRequest("Password is required when creating a new user".to_string())
        })?
        .to_string();
    ensure_password_is_acceptable(&state, uname, &password)?;
    let password_hash = {
        let _argon_permit = state.turn_for_password().await?;
        tokio::task::spawn_blocking(move || hash_password(&password))
            .await
            .map_err(|e| ApiError::Internal(format!("password hashing failed: {e}")))??
    };
    let classification = state.markings().normalize_classification_with_options(
        req.classification
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| state.markings().unrestricted()),
        true,
        true,
    )?;
    let new_is_admin = req.is_admin.unwrap_or(false);
    let roles = req.roles.unwrap_or_else(|| {
        if new_is_admin {
            vec!["administration".to_string()]
        } else {
            vec![
                "submission_create".to_string(),
                "submission_view".to_string(),
            ]
        }
    });
    let settings = clamp_user_settings(req.settings.unwrap_or_else(|| UserSettings {
        classification: classification.clone(),
        ..UserSettings::default()
    }));
    let user = User {
        username: uname.to_string(),
        name: req.name.unwrap_or_else(|| uname.to_string()),
        email: req.email.filter(|s| !s.trim().is_empty()),
        classification,
        roles,
        is_admin: new_is_admin,
        is_active: req.is_active.unwrap_or(true),
        password_hash,
        api_keys: BTreeMap::new(),
        settings,
        groups: req.groups.unwrap_or_else(|| vec!["USERS".to_string()]),
        created: Utc::now(),
        last_login: None,
    };

    let must_change = req.must_change_password.unwrap_or(false);
    let change = change_of_account(
        "user.create",
        uname,
        access_of(
            &user,
            must_change,
            &Some(caller.user.username.clone()),
            &None,
        ),
    );
    let now = {
        let (db, name) = (state.db().clone(), uname.to_string());
        move || access_now(&db, &name)
    };
    let work = {
        let (state, caller) = (state.clone(), caller.clone());
        async move {
            // Insert-only so a concurrent create of the same username cannot overwrite the account.
            let by = &caller.user.username;
            state.db().create_user_with_password_from(&user, by)?;
            if has_roles(&user) {
                state.db().confirm_roles(&user.username)?;
            }
            state
                .db()
                .set_password_change_due(&user.username, must_change)?;
            let _ = state.db().append_audit_log(
                &caller.user.username,
                "user.create",
                &user.username,
                "success",
                json!({
                    "is_admin": user.is_admin,
                    "is_active": user.is_active,
                    "classification": user.classification,
                    "sessions_revoked": false,
                    "must_change_password": must_change,
                }),
            );
            ok(json!({ "success": true }))
        }
    };
    agreed(&state, &caller.user, now, |_| Ok(Some(change)), work).await
}

/// What a request changes in an account.
#[derive(Clone)]
struct AccountChange {
    name: Option<String>,
    email: Option<String>,
    password_hash: Option<String>,
    classification: Option<String>,
    roles: Option<Vec<String>>,
    is_admin: Option<bool>,
    is_active: Option<bool>,
    groups: Option<Vec<String>>,
    settings: Option<UserSettings>,
}

impl AccountChange {
    fn apply(self, user: &mut User) {
        fn set<T>(field: &mut T, new: Option<T>) {
            if let Some(new) = new {
                *field = new;
            }
        }
        set(&mut user.name, self.name);
        let email = self
            .email
            .map(|it| Some(it).filter(|it| !it.trim().is_empty()));
        set(&mut user.email, email);
        set(&mut user.password_hash, self.password_hash);
        set(&mut user.classification, self.classification);
        set(&mut user.roles, self.roles);
        set(&mut user.is_admin, self.is_admin);
        set(&mut user.is_active, self.is_active);
        set(&mut user.groups, self.groups);
        set(&mut user.settings, self.settings);
    }
}

fn rights(user: &User) -> (&str, &[String], &[String], bool, bool) {
    let (roles, groups) = (&user.roles, &user.groups);
    (
        &user.classification,
        roles,
        groups,
        user.is_admin,
        user.is_active,
    )
}

/// People can change their names and passwords alone, so these do not count for whether an account is still
/// as it was when somebody asked for the change.
pub(super) fn change_of_account(action: &'static str, username: &str, after: Value) -> Change {
    Change::new(action, username, after)
        .about(username)
        // What it is already can matter more than what is different, such as being an administrator's.
        .with_everything()
        .with_secrets(|field| field == "password")
        .compares_only(&["classification", "roles", "groups", "is_admin", "is_active"])
}

/// What an account may do, for whoever approves a change to it. The password is only in it so that a new
/// one makes a difference.
fn access_of(
    user: &User,
    must_change_password: bool,
    knows: &Option<String>,
    chose_before: &Option<String>,
) -> Value {
    json!({
        "name": user.name, "email": user.email, "classification": user.classification,
        "roles": user.roles, "groups": user.groups, "is_admin": user.is_admin,
        "is_active": user.is_active, "password": user.password_hash,
        "must_change_password": must_change_password, "knows_the_password": knows,
        "chose_the_password_before": chose_before,
    })
}

const WHO_CHOSE_IT: [&str; 2] = ["knows_the_password", "chose_the_password_before"];

/// Who else knows the password of an account, and who else chose the one before if it was changed since.
pub(super) fn who_chose(
    db: &gantry_store::Datastore,
    username: &str,
) -> ApiResult<(Option<String>, Option<String>)> {
    let knows = db.password_given_by(username)?;
    let last = db.password_last_given_by(username)?;
    let before = last.filter(|_| knows.is_none());
    Ok((knows, before))
}

/// Who else can sign in to an account, because they chose its password. It does not matter if it was changed
/// since: they can have signed in and done that themselves.
pub(super) fn who_can_know(
    state: &AppState,
    username: &str,
) -> impl Fn() -> ApiResult<Option<String>> {
    let (db, name) = (state.db().clone(), username.to_string());
    move || Ok(db.password_last_given_by(&name)?)
}

fn access_now(db: &gantry_store::Datastore, username: &str) -> ApiResult<Value> {
    let must_change = db.is_password_change_due(username)?;
    let (knows, before) = who_chose(db, username)?;
    let user = db.get_user(username)?;
    let access = |user: User| access_of(&user, must_change, &knows, &before);
    Ok(user.map_or(Value::Null, access))
}

/// Whether one administrator may change an account like this. They can turn off one that is not an
/// administrator's, in case somebody else has got into it. The address of an administrator is where Gantry
/// writes that something waits, or that their role ends.
fn one_is_enough(before: &Value, after: &Value) -> bool {
    let (mut before, mut after) = (before.clone(), after.clone());
    for account in [&mut before, &mut after] {
        account["name"] = Value::Null;
        if account["is_admin"] == false {
            account["email"] = Value::Null;
        }
    }
    if before["is_admin"] == false && after["is_active"] == false {
        before["is_active"] = json!(false);
    }
    before == after
}

/// `DELETE /api/v4/user/{username}`
pub async fn delete_user(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(username): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    if admin.username == username {
        return Err(ApiError::BadRequest(
            "You cannot delete your own account".to_string(),
        ));
    }
    let change = change_of_account("user.delete", &username, Value::Null);
    let now = {
        let (db, name) = (state.db().clone(), username.clone());
        move || access_now(&db, &name)
    };
    let work = {
        let (state, admin) = (state.clone(), admin.clone());
        async move {
            let _admin_guard = ADMIN_CHANGE_LOCK.lock().await;
            // Decisions stay with the name of the account. Whoever reads them later has to know who that was.
            let name = state.db().get_user(&username)?.map(|user| user.name);
            state
                .db()
                .administrator_remains_without(&username, fewest_administrators(&state))?;
            let deleted = state.db().delete_user(&username)?;
            if !deleted {
                return Err(ApiError::NotFound(format!("User '{username}' not found")));
            }
            let _ = state.db().append_audit_log(
                &admin.username,
                "user.delete",
                &username,
                "success",
                json!({ "name": name }),
            );
            ok(json!({ "success": true }))
        }
    };
    agreed(&state, &admin, now, |_| Ok(Some(change)), work).await
}

/// `DELETE /api/v4/user/{username}/mfa` (AdminUser: recover a locked-out user's MFA enrollment)
pub async fn reset_user_mfa(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(username): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let missing = || ApiError::NotFound(format!("User '{username}' not found"));
    let user = state.db().get_user(&username)?.ok_or_else(missing)?;
    if admin.username == username && !state.no_auth {
        return Err(ApiError::Conflict(
            "Change your own second factor under Account. If you lost it, another administrator can reset it, or `gantry --remove-second-factor` on the server"
                .to_string(),
        ));
    }
    // It also signs them out, so it is never without effect.
    let shown =
        |user: &User, is_on: bool, is_signed_out: bool, chose: (Option<String>, Option<String>)| {
            let (knows, before) = chose;
            json!({
                "two_factor_authentication": is_on, "is_signed_out": is_signed_out,
                "is_admin": user.is_admin, "roles": user.roles, "knows_the_password": knows,
                "chose_the_password_before": before,
            })
        };
    let after = shown(&user, false, true, who_chose(state.db(), &username)?);
    let change = change_of_account("user.mfa.reset", &username, after)
        .compares_only(&["two_factor_authentication", "is_admin"])
        .not_by(who_can_know(&state, &username));
    let now = {
        let (db, name) = (state.db().clone(), username.clone());
        move || {
            let is_on = db.get_user_mfa(&name)?.is_some() || !db.passkeys(&name)?.is_empty();
            let chose = who_chose(&db, &name)?;
            let user = db.get_user(&name)?;
            Ok(user.map_or(Value::Null, |user| shown(&user, is_on, false, chose)))
        }
    };
    let work = {
        let (state, admin) = (state.clone(), admin.clone());
        async move {
            let (removed, passkeys) = state.db().reset_second_factor(&username)?;
            forget_those_of(&state, &username);
            let _ = state.db().append_audit_log(
                &admin.username,
                "user.mfa.reset",
                &username,
                "success",
                json!({ "mfa_removed": removed, "passkeys_removed": passkeys }),
            );
            ok(json!({ "success": true, "mfa_removed": removed, "passkeys_removed": passkeys }))
        }
    };
    agreed(&state, &admin, now, |_| Ok(Some(change)), work).await
}

/// `DELETE /api/v4/user/{username}/sign-on`: end the link to Entra ID. Afterwards nobody can sign in with the
/// account until it is linked again or gets a password.
pub async fn end_sign_on(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(username): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let missing = || ApiError::NotFound(format!("User '{username}' not found"));
    let user = state.db().get_user(&username)?.ok_or_else(missing)?;
    if admin.username == username {
        return Err(ApiError::Conflict(
            "Another administrator has to end your own link".to_string(),
        ));
    }
    let not_linked = || ApiError::Conflict("This account is not linked to Entra ID".to_string());
    if !state.db().is_linked_to_entra(&username)? {
        return Err(not_linked());
    }
    let shown = |user: &User, is_linked: bool| {
        json!({
            "single_sign_on": is_linked, "is_signed_out": !is_linked,
            "is_admin": user.is_admin, "roles": user.roles,
        })
    };
    let change = change_of_account("sso.unlink", &username, shown(&user, false))
        .compares_only(&["single_sign_on", "is_admin"]);
    let now = {
        let (db, name) = (state.db().clone(), username.clone());
        move || {
            let is_linked = db.is_linked_to_entra(&name)?;
            let user = db.get_user(&name)?;
            Ok(user.map_or(Value::Null, |user| shown(&user, is_linked)))
        }
    };
    let work = {
        let (state, admin) = (state.clone(), admin.clone());
        async move {
            let _admin_guard = ADMIN_CHANGE_LOCK.lock().await;
            state
                .db()
                .administrator_remains_without(&username, fewest_administrators(&state))?;
            if !state.db().end_sign_on(&admin.username, &username)? {
                return Err(not_linked());
            }
            revoke_what_they_set_up(&state, &username, None);
            ok(json!({ "success": true }))
        }
    };
    agreed(&state, &admin, now, |_| Ok(Some(change)), work).await
}

/// `POST /api/v4/user/{username}/confirm-roles`: say that somebody still needs their roles. Nobody can do that
/// for themselves.
pub async fn confirm_roles(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(username): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let username = username.trim();
    let missing = || ApiError::NotFound(format!("User '{username}' not found"));
    // Not while Gantry takes roles away.
    let _guard = ADMIN_CHANGE_LOCK.lock().await;
    let user = state.db().get_user(username)?.ok_or_else(missing)?;
    if user.username == admin.username {
        return Err(ApiError::Conflict(
            "Another administrator has to confirm your roles".to_string(),
        ));
    }
    if !has_roles(&user) {
        return Err(ApiError::Conflict(format!(
            "{} is no administrator, approver, or auditor",
            user.username
        )));
    }
    state.db().confirm_roles(&user.username)?;
    state.db().append_audit_log(
        &admin.username,
        "user.confirm_roles",
        &user.username,
        "success",
        json!({ "is_admin": user.is_admin, "roles": user.roles }),
    )?;
    ok(json!({ "roles_end_at": roles_end_at(&state, &user)? }))
}

/// `GET /api/v4/user/settings/{username}`
pub async fn get_user_settings(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(username): Path<String>,
) -> ApiResult<ApiJson<UserSettings>> {
    if !caller.is_effective_admin() && caller.user.username != username {
        return Err(ApiError::Forbidden(
            "Cannot view another user's settings".to_string(),
        ));
    }
    let user = state
        .db()
        .get_user(&username)?
        .ok_or_else(|| ApiError::NotFound(format!("User '{username}' not found")))?;
    ok(user.settings)
}

/// `POST /api/v4/user/settings/{username}`
pub async fn save_user_settings(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(username): Path<String>,
    Json(settings): Json<UserSettings>,
) -> ApiResult<ApiJson<Value>> {
    if !caller.is_effective_admin() && caller.user.username != username {
        return Err(ApiError::Forbidden(
            "Cannot modify another user's settings".to_string(),
        ));
    }
    if caller.user.username != username {
        state.ensure_second_factor(&caller, SecondFactorFor::Administration, &username)?;
    }
    let clamped = clamp_user_settings(settings);
    let updated = state
        .db()
        .update_user_settings_atomic(&username, &clamped)?;
    if !updated {
        return Err(ApiError::NotFound(format!(
            "User '{username}' not found or inactive"
        )));
    }
    let _ = state.db().append_audit_log(
        &caller.user.username,
        "user.settings.update",
        &username,
        "success",
        json!({ "default_classification": clamped.classification }),
    );
    ok(json!({ "success": true }))
}
