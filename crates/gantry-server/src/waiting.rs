//! What waits for a person: files and mails that a reviewer has to decide about, and approved mails that have not
//! arrived. The console counts them, and the reviewers get a mail about new ones.

use std::time::Duration;

use axum::extract::State;
use chrono::{DateTime, Utc};
use gantry_core::{send_notices, Notice, Told};
use gantry_models::{
    user_can_approve, MailDeliveryState, QuarantineStatus, TransferQuarantineItem, User,
};
use gantry_store::StoreResult;
use serde::Serialize;
use serde_json::json;
use tokio::sync::watch;
use tracing::{error, warn};

use crate::auth::CallerAuth;
use crate::error::{ApiError, ApiResult};
use crate::response::{ok, ApiJson};
use crate::routes::transfers::{caller_can_approve, is_own, may_decide};
use crate::state::AppState;

const TICK: Duration = Duration::from_secs(60);

/// Counted for one person, who learns nothing from it about what is marked above their clearance.
#[derive(Debug, Default, PartialEq, Serialize)]
pub(crate) struct Waiting {
    /// They wait for a decision that this person may make.
    pub to_decide: usize,
    /// Those of them that a restored backup brought back. They may have been decided and sent since.
    pub after_restore: usize,
    /// Mails that somebody approved, and that the mail server has not taken yet.
    pub mails_to_send: usize,
    /// Mails that somebody approved, and that Gantry has given up.
    pub mails_failed: usize,
    /// People who sent out many files, and nobody has looked into it.
    pub many_files: usize,
    /// For administrators: they wait, and no approver is cleared for them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub without_reviewer: Option<usize>,
}

fn has_failed(item: &TransferQuarantineItem) -> bool {
    let delivery = item.mail.as_ref().and_then(|it| it.delivery.as_ref());
    delivery.is_some_and(|it| it.state == MailDeliveryState::Failed)
}

/// The first of two who have to approve it waits for the second one.
fn has_decided(user: &User, item: &TransferQuarantineItem) -> bool {
    let mut names = item.approvals.iter().map(|it| &it.reviewer);
    names.any(|it| it.eq_ignore_ascii_case(&user.username))
}

/// Active people who may decide about transfers, as far as they are cleared for them.
fn reviewers(state: &AppState) -> StoreResult<Vec<User>> {
    let mut people = state.db().list_users()?;
    people.retain(|it| it.is_active && user_can_approve(it));
    Ok(people)
}

fn count(state: &AppState, caller: &CallerAuth) -> ApiResult<Waiting> {
    let items = state.db().transfers_for_somebody()?;
    let user = &caller.user;
    let mut waiting = Waiting {
        many_files: crate::many_files::open(state)?,
        ..Waiting::default()
    };
    for item in items.iter().filter(|it| may_decide(state, user, it)) {
        match item.status {
            QuarantineStatus::PendingReview if is_own(user, item) || has_decided(user, item) => {}
            QuarantineStatus::PendingReview => {
                waiting.to_decide += 1;
                waiting.after_restore += usize::from(crate::held_mail::is_from_backup(item));
            }
            _ if has_failed(item) => waiting.mails_failed += 1,
            _ => waiting.mails_to_send += 1,
        }
    }
    if caller.is_effective_admin() {
        let people = reviewers(state)?;
        let nobody = |it: &&TransferQuarantineItem| {
            it.status == QuarantineStatus::PendingReview
                && !(people.iter()).any(|user| may_decide(state, user, it) && !is_own(user, it))
        };
        waiting.without_reviewer = Some(items.iter().filter(nobody).count());
    }
    Ok(waiting)
}

/// `GET /api/v4/transfer/waiting`
pub(crate) async fn waiting(
    State(state): State<AppState>,
    caller: CallerAuth,
) -> ApiResult<ApiJson<Waiting>> {
    if !caller_can_approve(&caller) {
        return Err(ApiError::Forbidden(
            "Approver or administrator role required to see what waits".to_string(),
        ));
    }
    ok(count(&state, &caller)?)
}

/// How many transfers there are of each kind, for all markings.
pub(crate) fn for_metrics(state: &AppState) -> StoreResult<[(&'static str, usize); 3]> {
    let items = state.db().transfers_for_somebody()?;
    let failed = items.iter().filter(|it| has_failed(it)).count();
    let is_pending = |it: &&TransferQuarantineItem| it.status == QuarantineStatus::PendingReview;
    let to_decide = items.iter().filter(is_pending).count();
    Ok([
        ("decision", to_decide),
        ("mail_server", items.len() - to_decide - failed),
        ("mail_given_up", failed),
    ])
}

/// Tell the reviewers about what is new, unless they heard something less than `state.notify_reviewers_minutes` ago.
pub fn spawn_notices_to_reviewers(state: AppState, mut shutdown: watch::Receiver<bool>) {
    let every = chrono::Duration::minutes(i64::from(state.notify_reviewers_minutes));
    if every.is_zero() || !gantry_core::notices_are_set_up() {
        return;
    }
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(TICK);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut told_at: Option<DateTime<Utc>> = None;
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    let now = Utc::now();
                    if told_at.is_some_and(|at| now < at + every) {
                        continue;
                    }
                    match tell_reviewers(&state).await {
                        Ok(true) => told_at = Some(now),
                        Ok(false) => {}
                        Err(err) => error!(error = %err, "the reviewers were not told what waits"),
                    }
                }
            }
        }
    });
}

fn times(count: usize, one: &str, more: &str) -> String {
    match count {
        1 => format!("1 {one}"),
        _ => format!("{count} {more}"),
    }
}

/// A mail for each reviewer who may decide about something new.
fn mails(
    state: &AppState,
    items: &[TransferQuarantineItem],
    new: &[(String, String)],
) -> StoreResult<Vec<(Notice, Vec<String>)>> {
    let is_new = |it: &TransferQuarantineItem| new.iter().any(|(id, _)| *id == it.id);
    let mut notices = Vec::new();
    for user in reviewers(state)? {
        let email = user.email.as_deref().map(str::trim).unwrap_or_default();
        let theirs = |it: &&TransferQuarantineItem| {
            may_decide(state, &user, it) && !is_own(&user, it) && !has_decided(&user, it)
        };
        let theirs: Vec<_> = items.iter().filter(theirs).collect();
        let waits = |it: &&&TransferQuarantineItem| it.status == QuarantineStatus::PendingReview;
        let (waiting, failed): (Vec<_>, Vec<_>) = (
            theirs.iter().filter(waits).collect(),
            theirs.iter().filter(|it| has_failed(it)).collect(),
        );
        let new_failed = failed.iter().filter(|it| is_new(it)).count();
        let new_waiting = waiting.iter().filter(|it| is_new(it)).count();
        if !crate::notices::is_real(email) || new_failed + new_waiting == 0 {
            continue;
        }
        let mut text = String::new();
        if new_waiting > 0 {
            let count = times(waiting.len(), "file or mail waits", "files and mails wait");
            text += &format!("{count} for your decision, {new_waiting} of them new. Nothing goes before that.\n\n");
        }
        if new_failed > 0 {
            let count = times(failed.len(), "approved mail", "approved mails");
            text += &format!(
                "{count} did not arrive, and Gantry does not try again by itself. Open each one to see why, and to send it again.\n\n"
            );
        }
        text += "Open Transfers in Gantry.";
        let subject = match new_waiting {
            0 => "An approved mail did not arrive".to_string(),
            _ => format!(
                "{} for your decision",
                times(waiting.len(), "transfer waits", "transfers wait")
            ),
        };
        let about = theirs.iter().filter(|it| is_new(it));
        let about = about.map(|it| it.id.clone()).collect();
        let notice = Notice {
            subject,
            text,
            // Numbers only, and none of what they are not cleared for.
            classification: state.markings().unrestricted().to_string(),
            recipients: vec![email.to_string()],
        };
        notices.push((notice, about));
    }
    Ok(notices)
}

/// Those of `new` that somebody heard of who can do something about it. `about` has what stood in the mail to each of
/// `addresses`.
fn heard_of(
    told: &Told,
    mut new: Vec<(String, String)>,
    addresses: &[String],
    about: &[Vec<String>],
) -> Vec<(String, String)> {
    new.retain(|(id, _)| {
        let mut mails = addresses
            .iter()
            .zip(about)
            .filter(|(_, about)| about.contains(id));
        match (told.has_mail_server, mails.clone().next().is_some()) {
            (true, true) => mails.any(|(to, _)| told.addresses.contains(to)),
            // Nobody has an address, or there are no mails here. Then the webhook is all there is.
            _ => told.webhook,
        }
    });
    new
}

/// Whether anything was new. Each is told once, and again after somebody put it back or the first of two approved it.
async fn tell_reviewers(state: &AppState) -> StoreResult<bool> {
    // In this order: what comes in between is new the next time.
    let new = state.db().not_told_yet()?;
    let items = state.db().transfers_for_somebody()?;
    if new.is_empty() {
        return Ok(false);
    }
    let notices = mails(state, &items, &new)?;
    if notices.is_empty() {
        warn!(
            count = new.len(),
            "transfers wait, and nobody who may decide about them has a mail address"
        );
    }
    let event = json!({
        "event": "transfer.waiting",
        "summary": "Transfers wait for a decision, or approved mails did not arrive",
        "new": new.len(),
        "total": items.iter().filter(|it| it.status == QuarantineStatus::PendingReview || has_failed(it)).count(),
        "timestamp": Utc::now(),
    });
    // If nobody heard it, they are told the next time: the mail server may be away, or nobody has an address yet.
    let secret = state.callback_signing_secret.clone();
    let (notices, about): (Vec<_>, Vec<_>) = notices.into_iter().unzip();
    let addresses: Vec<String> = notices
        .iter()
        .flat_map(|it| it.recipients.clone())
        .collect();
    let told = send_notices(notices, event, secret).await;
    state
        .db()
        .note_told(&heard_of(&told, new, &addresses, &about))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use gantry_models::User;

    fn person(state: &AppState, name: &str, role: &str, marking: &str) -> CallerAuth {
        let user: User = serde_json::from_value(json!({
            "username": name, "name": name, "email": format!("{name}@agency.test"), "classification": marking,
            "is_admin": role == "administration", "is_active": true, "roles": ["user", role], "password_hash": "x",
            "created": Utc::now(),
        }))
        .unwrap();
        state.db().put_user(&user).unwrap();
        CallerAuth {
            user,
            api_key_acls: None,
            is_session_cookie: true,
            session_second_factor: Default::default(),
            key_second_factor: None,
            password_change_due: false,
        }
    }

    fn put(state: &AppState, id: &str, marking: &str, more: serde_json::Value) {
        let mut item = json!({
            "id": id, "filename": "secret-name.txt", "sha256": "ab".repeat(32), "submitter": "bo",
            "status": "pending_review", "direction": "lateral", "policy_name": "default",
            "classification": marking, "target_classification": marking,
        });
        item.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        state
            .db()
            .put_quarantine_item(&serde_json::from_value(item).unwrap())
            .unwrap();
    }

    /// Whoever has to decide does not sit in front of the list all day.
    #[tokio::test]
    async fn reviewers_hear_once_of_what_they_may_decide_and_nothing_of_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(
            crate::smtp_gateway::tests::test_engine(dir.path()),
            false,
            None,
            500,
        );
        let kim = person(&state, "kim", "approver", "TLP:CLEAR");
        let lee = person(&state, "lee", "approver", "TLP:AMBER");
        let ada = person(&state, "ada", "administration", "TLP:RED");
        person(&state, "olivia", "auditor", "TLP:RED");
        put(&state, "clear", "TLP:CLEAR", json!({}));
        put(
            &state,
            "from-kim",
            "TLP:CLEAR",
            json!({ "submitter": "kim" }),
        );
        put(&state, "amber", "TLP:AMBER", json!({}));
        put(&state, "red", "TLP:RED", json!({ "submitter": "ada" }));
        let mail = |sent: &str| {
            json!({
                "status": "approved_released",
                "mail": { "sender": "x@a.test", "recipients": ["y@b.test"], "message_sha256": "cd".repeat(32),
                "part": { "sha256": "", "name": "", "content_type": "", "is_text": true, "problems": [] },
                    "delivery": { "state": sent, "tries": 1, "at": Utc::now() } },
            })
        };
        for sent in ["failed", "waiting", "delivered"] {
            put(&state, sent, "TLP:CLEAR", mail(sent));
        }

        let tell = || {
            let (items, new) = (
                state.db().transfers_for_somebody().unwrap(),
                state.db().not_told_yet().unwrap(),
            );
            state.db().note_told(&new).unwrap();
            let told = mails(&state, &items, &new).unwrap();
            let mut told: Vec<Notice> = told.into_iter().map(|it| it.0).collect();
            told.sort_by(|a, b| a.recipients.cmp(&b.recipients));
            told
        };
        let told = tell();
        let what = |of: &Notice| (of.recipients.join(""), of.subject.clone());
        let expected = [
            ("ada", "3 transfers wait for your decision"),
            ("kim", "1 transfer waits for your decision"),
            ("lee", "3 transfers wait for your decision"),
        ];
        let expected =
            expected.map(|(name, text)| (format!("{name}@agency.test"), text.to_string()));
        assert_eq!(told.iter().map(what).collect::<Vec<_>>(), expected);
        for notice in &told {
            assert!(
                notice.text.contains("1 approved mail did not arrive"),
                "{}",
                notice.text
            );
            assert!(
                !notice.text.contains("secret-name"),
                "it goes to a mail server"
            );
        }
        assert!(tell().is_empty(), "each is told once");

        // Somebody put it back, or the first of two approved it.
        put(
            &state,
            "amber",
            "TLP:AMBER",
            json!({ "updated_at": Utc::now() + chrono::Duration::seconds(5) }),
        );
        let told = tell();
        let to: Vec<_> = told.iter().map(|it| it.recipients.join("")).collect();
        assert_eq!(
            to,
            ["ada@agency.test", "lee@agency.test"],
            "Kim is not cleared for it"
        );
        assert!(told[0].text.contains("1 of them new"), "{}", told[0].text);

        let of = |caller| count(&state, caller).unwrap();
        assert_eq!(
            (of(&kim).to_decide, of(&lee).to_decide, of(&ada).to_decide),
            (1, 3, 3)
        );
        assert_eq!((of(&kim).mails_to_send, of(&kim).mails_failed), (1, 1));
        // Only the administrator who sent it is cleared for the red one.
        assert_eq!(
            (of(&ada).without_reviewer, of(&kim).without_reviewer),
            (Some(1), None)
        );
        // Lee has approved it, and it waits for a second one.
        let approved = json!({ "approvals": [{ "reviewer": "Lee", "action": "approve" }], "required_approvals": 2 });
        put(&state, "amber", "TLP:AMBER", approved);
        assert_eq!((of(&lee).to_decide, of(&ada).to_decide), (2, 3));
        let metrics = for_metrics(&state).unwrap();
        assert_eq!(metrics.map(|(_, count)| count), [4, 1, 1]);
    }

    /// The mail server can be away, or nobody has an address yet.
    #[tokio::test]
    async fn what_nobody_heard_is_told_again() {
        let dir = tempfile::tempdir().unwrap();
        let engine = crate::smtp_gateway::tests::test_engine(dir.path());
        let state = AppState::new(engine, false, None, 500);
        put(&state, "clear", "TLP:CLEAR", json!({}));
        let new = || state.db().not_told_yet().unwrap().len();
        // No mail server is set up here.
        assert!(tell_reviewers(&state).await.unwrap());
        assert_eq!(new(), 1);
        let read = state.db().not_told_yet().unwrap();
        // It changes before that is noted.
        let later = Utc::now() + chrono::Duration::seconds(5);
        put(&state, "clear", "TLP:CLEAR", json!({ "updated_at": later }));
        state.db().note_told(&read).unwrap();
        assert_eq!(new(), 1);
    }

    #[test]
    fn a_webhook_does_not_stand_in_for_a_mail_that_did_not_go() {
        let new = || {
            ["a", "b", "c"]
                .map(|id| (id.to_string(), "then".to_string()))
                .to_vec()
        };
        let list = |all: &[&str]| all.iter().map(|it| it.to_string()).collect::<Vec<_>>();
        // Nobody who may decide about c has an address.
        let (to, about) = (list(&["lee", "kim"]), [list(&["a"]), list(&["a", "b"])]);
        let heard = |webhook, has_mail_server, addresses: &[&str]| -> String {
            let addresses = list(addresses);
            let told = Told {
                webhook,
                has_mail_server,
                addresses,
            };
            heard_of(&told, new(), &to, &about)
                .into_iter()
                .map(|it| it.0)
                .collect()
        };
        assert_eq!(heard(true, true, &["lee", "kim"]), "abc");
        assert_eq!(heard(true, true, &["lee"]), "ac");
        assert_eq!(heard(true, true, &[]), "c", "the mail server is away");
        assert_eq!(heard(false, true, &["kim"]), "ab");
        assert_eq!(heard(true, false, &[]), "abc", "there is only a webhook");
        assert_eq!(heard(false, false, &[]), "");
    }

    /// Before, the notice about a full disk went to an address that does not exist, and only the log said so.
    #[tokio::test]
    async fn the_address_that_the_first_administrator_starts_with_is_none() {
        for (address, real) in [
            ("admin@gantry.local", false),
            (" ", false),
            ("ops@agency.test", true),
        ] {
            assert_eq!(crate::notices::is_real(address), real, "{address}");
        }
    }
}
