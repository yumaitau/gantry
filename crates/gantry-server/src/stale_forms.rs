//! Somebody has a form open while a colleague changes the same account or rule. Saving the form would undo that without a
//! word, and could turn the account of somebody on again who has just left.
//!
//! Each answer with accounts or rules says how far the audit log had got. Whoever saves sends that number back, and is
//! refused if somebody else has changed the same thing since. Programs that send no number save as before.

use std::hash::{Hash, Hasher};

use axum::extract::{FromRequestParts, Request, State};
use axum::http::{HeaderName, HeaderValue, Method};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use tokio::sync::Mutex;

use crate::auth::CallerAuth;
use crate::error::ApiError;
use crate::state::AppState;

/// In an answer: the newest entry of the audit log when it was made.
pub(crate) const REVISION: HeaderName = HeaderName::from_static("x-gantry-revision");
/// In a request that changes something: the same number from the answer that the form was filled in with.
pub(crate) const SEEN: HeaderName = HeaderName::from_static("x-gantry-seen");

/// Where things are changed, and how the entries of the audit log about that begin.
const THINGS: [(&str, &str); 10] = [
    ("/api/v4/user/", "user."),
    ("/api/v4/transfer/policy/", "directional_policy."),
    ("/api/v4/transfer/connectors/", "connector."),
    ("/api/v4/dlp/policy/", "dlp_policy."),
    ("/api/v4/gatekeeper/profile/", "gatekeeper_profile."),
    ("/api/v4/cdr/policy/", "cdr.policy."),
    ("/api/v4/auth/sso/providers/", "sso."),
    ("/api/v4/service/", "service."),
    ("/api/v4/signature/", "signature."),
    ("/api/v4/workflow/", "workflow."),
];
/// These say that something was used, or are about parts that no form has.
const NO_CHANGES: [&str; 6] = [
    "connector.delivery",
    "connector.run",
    "service.register",
    "user.password_change",
    "user.settings.update",
    "workflow.run",
];

/// The thing that a path is about, and the beginning of its entries. A list has no name.
fn thing(path: &str) -> Option<(String, &'static str)> {
    let path = format!("{}/", path.trim_end_matches('/'));
    let (rest, prefix) = THINGS
        .iter()
        .find_map(|(at, prefix)| Some((path.strip_prefix(at)?, *prefix)))?;
    let name = rest.split('/').next().filter(|it| !it.is_empty())?;
    let name = crate::icap_names::percent_decode(name);
    Some((name.trim().to_string(), prefix))
}

/// Whether a path runs a folder or a workflow. An account can be called `run` too.
fn is_run(path: &str) -> bool {
    let of = |at: &str| {
        let rest = path.trim_end_matches('/').strip_prefix(at);
        rest.and_then(|it| it.split_once('/'))
            .is_some_and(|(name, what)| !name.is_empty() && what == "run")
    };
    of("/api/v4/transfer/connectors/") || of("/api/v4/workflow/")
}

/// One of a few locks. Two things can have the same one, and then wait a moment for one another.
fn turn_of(name: &str, prefix: &str) -> &'static Mutex<()> {
    static TURNS: [Mutex<()>; 64] = [const { Mutex::const_new(()) }; 64];
    let mut hasher = std::hash::DefaultHasher::new();
    (name.to_lowercase(), prefix).hash(&mut hasher);
    &TURNS[(hasher.finish() % 64) as usize]
}

pub(crate) async fn refuse_stale_forms(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path().to_string();
    let is_list = THINGS
        .iter()
        .any(|(at, _)| path.trim_end_matches('/') == at.trim_end_matches('/'));
    let about = thing(&path);
    if !is_list && about.is_none() {
        return next.run(request).await;
    }
    let is_reading = request.method() == Method::GET;
    let seen = request
        .headers()
        .get(&SEEN)
        .and_then(|it| it.to_str().ok()?.trim().parse::<i64>().ok());
    // Before the answer is made, so that a change in between counts as unseen.
    let before = state.db().newest_audit_id().ok();
    let (mut parts, body) = request.into_parts();
    let mut _turn = None;
    if let (false, Some((name, prefix))) = (is_reading, &about) {
        // The refusal names a colleague, so it is only for those who could have saved. Nobody else can make others wait.
        let caller = CallerAuth::from_request_parts(&mut parts, &state).await;
        let caller = caller.ok().filter(CallerAuth::is_effective_admin);
        // Saving can take a while, such as for a new password. A colleague's change to the same thing comes before or
        // after that, and not in between. Runs of a folder or a workflow take minutes, and change nothing.
        if caller.is_some() && !is_run(&path) {
            _turn = Some(turn_of(name, prefix).lock().await);
        }
        if let (Some(caller), Some(seen)) = (caller, seen) {
            let me = &caller.user.username;
            match (state.db()).change_since(me, name, prefix, &NO_CHANGES, seen) {
                Ok(Some(entry)) => {
                    let time = entry.ts.format("%-d %B %Y, %H:%M UTC");
                    let why = format!(
                        "{} has changed this after you opened it, {time}. Nothing was saved. Load the page again, look at the \
                         change, and then make yours",
                        entry.actor
                    );
                    return ApiError::Conflict(why).into_response();
                }
                Ok(None) => {}
                Err(err) => return ApiError::from(err).into_response(),
            }
        }
    }
    let mut answer = next.run(Request::from_parts(parts, body)).await;
    let revision = match is_reading {
        true => before,
        false => state.db().newest_audit_id().ok(),
    };
    if let Some(revision) = revision.filter(|_| answer.status().is_success()) {
        answer
            .headers_mut()
            .insert(REVISION, HeaderValue::from(revision));
    }
    answer
}

#[cfg(test)]
mod tests {
    use super::is_run;

    #[test]
    fn only_folders_and_workflows_are_run() {
        for path in [
            "/api/v4/transfer/connectors/in/run",
            "/api/v4/workflow/w1/run/",
        ] {
            assert!(is_run(path), "{path}");
        }
        for path in [
            "/api/v4/user/run",
            "/api/v4/workflow/run",
            "/api/v4/transfer/connectors/run/",
        ] {
            assert!(!is_run(path), "{path}");
        }
    }
}
