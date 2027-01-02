//! Accounts that nobody uses are turned off, because nobody notices when somebody else does
//! (ISM-1404 and ISM-1648). And administrators, approvers, and auditors lose their roles if nobody confirms
//! that they still need them (ISM-1647).

use std::collections::HashSet;
use std::time::Duration;

use chrono::{DateTime, Utc};
use gantry_models::User;
use gantry_store::StoreResult;
use serde_json::json;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{info, warn};

use crate::notices::tell_administrators;
use crate::routes::user::{revoke_what_they_set_up, ADMIN_CHANGE_LOCK};
use crate::state::AppState;

const TICK: Duration = Duration::from_secs(60 * 60);

/// Turn off accounts that were not used for `state.unused_days`, and take roles that nobody confirmed for
/// `state.confirm_roles_days`, every hour until `shutdown`.
pub fn spawn_unused_accounts(
    state: AppState,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(TICK);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return;
                    }
                }
                _ = ticker.tick() => {
                    if let Err(err) = turn_off_unused(&state).await {
                        warn!("could not look for accounts that nobody uses: {err}");
                    }
                    if let Err(err) = remind_of_roles(&state) {
                        warn!("could not look for roles that end soon: {err}");
                    }
                    if let Err(err) = take_unconfirmed_roles(&state).await {
                        warn!("could not look for roles that nobody confirmed: {err}");
                    }
                }
            }
        }
    })
}

/// How many administrators have to be left. With only one, nobody could turn the others on again. Where two
/// have to agree, the only one who is left would need nobody.
pub(crate) fn fewest_administrators(state: &AppState) -> usize {
    1 + usize::from(state.two_administrators)
}

/// Administrators whose sign-in went away with an upgrade. Nobody can sign in with their accounts, so they
/// do not count among those who are left, and may always be turned off.
fn retired(state: &AppState) -> StoreResult<HashSet<String>> {
    let accounts = state.db().retired_sign_ons()?;
    Ok(accounts.into_iter().map(|(name, _)| name).collect())
}

// A federated administrator cannot restore access when the directory is unavailable.
fn local_admins(state: &AppState, users: &[User]) -> StoreResult<HashSet<String>> {
    let mut names = HashSet::new();
    for user in users.iter().filter(|user| user.is_active && user.is_admin) {
        if !state.db().has_oidc_identity(&user.username)? {
            names.insert(user.username.clone());
        }
    }
    Ok(names)
}

/// Turn off every account that was not used for the number of days in the settings. The only
/// administrator who is left keeps theirs, or nobody could turn the others on again. Returns how many
/// that were.
pub async fn turn_off_unused(state: &AppState) -> StoreResult<usize> {
    if state.unused_days == 0 {
        return Ok(0);
    }
    let _guard = ADMIN_CHANGE_LOCK.lock().await;
    let before = Utc::now() - chrono::Duration::days(i64::from(state.unused_days));
    let users = state.db().list_users()?;
    let mut local = local_admins(state, &users)?;
    let retired = retired(state)?;
    let counts = |user: &User| user.is_admin && !retired.contains(&user.username);
    let mut admins = users.iter().filter(|u| u.is_active && counts(u)).count();
    let mut count = 0;
    for user in users.iter().filter(|user| user.is_active) {
        let last_used = state.db().account_last_used(user)?;
        if last_used >= before {
            continue;
        }
        if counts(user)
            && (admins <= fewest_administrators(state)
                || (local.len() <= fewest_administrators(state) && local.contains(&user.username)))
        {
            info!(username = %user.username, "an administrator did not sign in for a long time, and has to stay");
            continue;
        }
        let changed = state
            .db()
            .update_existing_user_atomic(&user.username, |user| {
                user.is_active = false;
                user.api_keys.clear();
                Ok(())
            })?;
        if changed.is_none() {
            continue;
        }
        local.remove(&user.username);
        admins -= usize::from(counts(user));
        count += 1;
        revoke_what_they_set_up(state, &user.username, None);
        state.db().append_audit_log(
            "gantry",
            "user.unused",
            &user.username,
            "success",
            json!({ "is_active": false, "last_used_at": last_used, "days": state.unused_days }),
        )?;
        info!(username = %user.username, %last_used, "turned off an account that nobody uses");
    }
    Ok(count)
}

const ROLES: [&str; 2] = ["approver", "auditor"];

fn is_role(name: &str) -> bool {
    ROLES
        .iter()
        .any(|role| name.trim().eq_ignore_ascii_case(role))
}

/// Whether an account can do more than others: change settings, approve transfers, or see all of them.
pub(crate) fn has_roles(user: &User) -> bool {
    user.is_admin || user.roles.iter().any(|role| is_role(role))
}

/// When an account loses its roles. `None` if it has none, or if they do not end: without the setting, and
/// where the identity provider sets them at each sign-in.
pub(crate) fn roles_end_at(state: &AppState, user: &User) -> StoreResult<Option<DateTime<Utc>>> {
    let is_about = state.confirm_roles_days > 0 && user.is_active && has_roles(user);
    if !is_about || state.db().sign_on_sets_roles(&user.username)? {
        return Ok(None);
    }
    let confirmed = state.db().roles_confirmed_at(&user.username)?;
    let days = chrono::Duration::days(i64::from(state.confirm_roles_days));
    Ok(Some(confirmed.unwrap_or_else(Utc::now) + days))
}

/// Days before the end of somebody's roles at which the administrators are told.
const REMINDERS: [i64; 2] = [30, 7];

/// Tell the administrators whose roles end soon. Returns who that is.
pub fn remind_of_roles(state: &AppState) -> StoreResult<Vec<String>> {
    if state.confirm_roles_days == 0 {
        return Ok(Vec::new());
    }
    let (mut names, mut lines) = (Vec::new(), String::new());
    for user in state.db().list_users()? {
        // Those without a time get one now, for as long as anybody can have.
        if state.db().roles_confirmed_at(&user.username)?.is_none() {
            continue;
        }
        let Some(end) = roles_end_at(state, &user)? else {
            continue;
        };
        let left = (end - Utc::now()).num_days();
        let count = REMINDERS.iter().filter(|days| left < **days).count() as u32;
        if count == 0 || !state.db().note_reminder_of_roles(&user.username, count)? {
            continue;
        }
        let day = end.format("%-d %B %Y");
        lines += &format!("- {}, on {day}\n", user.username);
        names.push(user.username);
    }
    if !names.is_empty() {
        let text = format!(
            "These people lose their roles unless another administrator confirms that they still need them:\n\n\
             {lines}\nOpen Users in Gantry, and click Confirm next to the date. Nobody can confirm their own roles."
        );
        tell_administrators(state, "roles.end_soon", "Roles end soon", text)?;
    }
    Ok(names)
}

/// Take the roles from every account that nobody confirmed for the number of days in the settings. The only
/// administrator who is left keeps theirs. The time starts when the setting is turned on, or when somebody
/// gets their roles. Returns how many accounts that were.
pub async fn take_unconfirmed_roles(state: &AppState) -> StoreResult<usize> {
    if state.confirm_roles_days == 0 {
        // Or everybody would lose their roles at once if somebody turned the setting on after a year.
        state.db().forget_confirmed_roles()?;
        return Ok(0);
    }
    let _guard = ADMIN_CHANGE_LOCK.lock().await;
    let users = state.db().list_users()?;
    let mut local = local_admins(state, &users)?;
    let retired = retired(state)?;
    let counts = |user: &User| user.is_admin && !retired.contains(&user.username);
    let mut admins = users.iter().filter(|u| u.is_active && counts(u)).count();
    let mut count = 0;
    for user in &users {
        let Some(end) = roles_end_at(state, user)? else {
            continue;
        };
        if state.db().roles_confirmed_at(&user.username)?.is_none() {
            state.db().confirm_roles(&user.username)?;
            continue;
        }
        if end > Utc::now() {
            continue;
        }
        if counts(user)
            && (admins <= fewest_administrators(state)
                || (local.len() <= fewest_administrators(state) && local.contains(&user.username)))
        {
            info!(username = %user.username, "nobody confirmed the roles of an administrator, who has to stay");
            continue;
        }
        let changed = state
            .db()
            .update_existing_user_atomic(&user.username, |user| {
                user.is_admin = false;
                user.roles
                    .retain(|role| !is_role(role) && role != "administration");
                user.api_keys.clear();
                Ok(())
            })?;
        if changed.is_none() {
            continue;
        }
        local.remove(&user.username);
        admins -= usize::from(counts(user));
        count += 1;
        revoke_what_they_set_up(state, &user.username, None);
        state.db().append_audit_log(
            "gantry",
            "user.roles_ended",
            &user.username,
            "success",
            json!({
                "was_admin": user.is_admin, "had_roles": user.roles, "ended_at": end,
                "days": state.confirm_roles_days,
            }),
        )?;
        info!(username = %user.username, "took roles that nobody confirmed");
    }
    Ok(count)
}
