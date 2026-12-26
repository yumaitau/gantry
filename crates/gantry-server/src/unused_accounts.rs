//! Accounts that nobody uses are turned off, because nobody notices when somebody else does
//! (ISM-1404 and ISM-1648).

use std::time::Duration;

use chrono::Utc;
use gantry_store::StoreResult;
use serde_json::json;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{info, warn};

use crate::routes::user::{revoke_what_they_set_up, ADMIN_CHANGE_LOCK};
use crate::state::AppState;

const TICK: Duration = Duration::from_secs(60 * 60);

/// Turn off accounts that were not used for `state.unused_days`, every hour until `shutdown`.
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
                }
            }
        }
    })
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
    let mut admins = users.iter().filter(|u| u.is_active && u.is_admin).count();
    let mut count = 0;
    for user in users.iter().filter(|user| user.is_active) {
        let last_used = state.db().account_last_used(user)?;
        if last_used >= before {
            continue;
        }
        if user.is_admin && admins == 1 {
            info!(username = %user.username, "the only administrator did not sign in for a long time");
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
        admins -= usize::from(user.is_admin);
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
