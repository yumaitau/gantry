//! Mails to the administrators about what needs one of them.

use gantry_core::{spawn_notices, Notice};
use gantry_models::User;
use gantry_store::StoreResult;
use serde_json::json;

use crate::error::{ApiError, ApiResult};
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

/// Whether a mail can go to an address, before it is saved. A comma instead of a dot would only show when a mail does not
/// arrive.
pub(crate) fn check_address(address: &str) -> ApiResult<()> {
    let address = address.trim();
    let is_odd = |c: char| c.is_whitespace() || c.is_control() || "<>,;:\"()".contains(c);
    let is_usable = match address.rsplit_once('@') {
        Some((name, host)) => !name.is_empty() && !host.is_empty() && !address.contains(is_odd),
        None => false,
    };
    if address.is_empty() || (is_usable && address.len() <= 254) {
        return Ok(());
    }
    Err(ApiError::BadRequest(format!(
        "'{}' is not an email address",
        address.escape_debug()
    )))
}

/// The first administrator starts with an address that no mail server knows.
pub(crate) fn is_real(address: &str) -> bool {
    let address = address.trim().to_ascii_lowercase();
    !address.is_empty() && !address.ends_with("@gantry.local")
}

/// Whether mails are set up, and no administrator has an address for them. Then nobody hears about a full disk, a
/// certificate that ends, or a failed backup.
pub(crate) fn reach_no_administrator(state: &AppState) -> StoreResult<bool> {
    let has_server = std::env::var("GANTRY_NOTIFY_SMTP_ADDR").is_ok_and(|it| !it.trim().is_empty());
    let users = state.db().list_users()?;
    let mut admins = users.iter().filter(|it| it.is_admin && it.is_active);
    Ok(has_server && !admins.any(|it| it.email.as_deref().is_some_and(is_real)))
}

/// The same for these people only.
pub(crate) fn tell(state: &AppState, people: Vec<User>, event: &str, subject: &str, text: String) {
    let marking = state.markings().unrestricted().to_string();
    tell_marked(state, people, event, subject, text, &marking);
}

/// The same with the marking of what the mail is about. Only the mail has the subject, and not the webhook.
pub(crate) fn tell_marked(
    state: &AppState,
    people: Vec<User>,
    event: &str,
    subject: &str,
    text: String,
    marking: &str,
) {
    let is_marked = marking != state.markings().unrestricted();
    let addresses = people.into_iter().filter_map(|user| user.email);
    let notice = Notice {
        subject: subject.to_string(),
        text,
        classification: marking.to_string(),
        recipients: addresses.filter(|it| is_real(it)).collect(),
    };
    let summary = if is_marked { "About a file" } else { subject };
    let event = json!({ "event": event, "summary": summary, "timestamp": chrono::Utc::now() });
    spawn_notices(vec![notice], event, state.callback_signing_secret.clone());
}
