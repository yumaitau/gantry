//! Mails to the administrators about what needs one of them.

use gantry_core::{spawn_notices, Notice};
use gantry_models::User;
use gantry_store::StoreResult;
use serde_json::json;

use crate::state::AppState;

/// Mail every administrator who has an address, and tell the operator's webhook about `event`, as far as
/// they are set up. The text must not say anything that is marked.
pub(crate) fn tell_administrators(
    state: &AppState,
    event: &str,
    subject: &str,
    text: String,
) -> StoreResult<()> {
    let mut admins = state.db().list_users()?;
    admins.retain(|user| user.is_admin && user.is_active);
    tell(state, admins, event, subject, text);
    Ok(())
}

/// The same for these people only.
pub(crate) fn tell(state: &AppState, people: Vec<User>, event: &str, subject: &str, text: String) {
    let addresses = people.into_iter().filter_map(|user| user.email);
    let notice = Notice {
        subject: subject.to_string(),
        text,
        classification: state.markings().unrestricted().to_string(),
        recipients: addresses.filter(|it| !it.trim().is_empty()).collect(),
    };
    let event = json!({ "event": event, "summary": subject, "timestamp": chrono::Utc::now() });
    spawn_notices(vec![notice], event, state.callback_signing_secret.clone());
}
