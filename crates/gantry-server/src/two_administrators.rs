//! Changes to the rules that a second administrator has to approve before Gantry makes them (ISM-0616).
//!
//! A handler checks a change as always, and gives the rest of its work to [`agreed`]. With
//! `--two-administrators`, that work waits here until somebody else approves it. It waits in memory only,
//! because it can have secrets in it, such as the key of a log server.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use chrono::{DateTime, Utc};
use gantry_models::User;
use gantry_store::asked_from::{asked_from, origin, Origin};
use serde::Serialize;
use serde_json::{json, Value};

use crate::audit_detail::{flat, hide_in_addresses, without_volatile, HIDDEN};
use crate::enterprise_auth::generate_state_token;
use crate::error::{ApiError, ApiResult};
use crate::notices::tell;
use crate::state::AppState;

/// How long a change waits.
const DAYS: i64 = 7;
/// Whoever asks for a lot at once does not send as many mails.
const MINUTES_BETWEEN_MAILS: i64 = 10;
/// Nobody can fill the list, so that the others can always ask for something.
const MOST_FOR_EACH: usize = 20;
const CHOSEN_MEANWHILE: &str =
    "An administrator chose the password of this account in the meantime";

/// What an administrator wants to change, and what the one who approves it has to know.
pub struct Change {
    action: &'static str,
    target: String,
    after: Value,
    is_secret: fn(&str) -> bool,
    compares: Option<&'static [&'static str]>,
    shows_all: bool,
    about: Option<String>,
    classifications: Vec<String>,
    for_the_other: ForTheOther,
    who_knows: Option<WhoKnows>,
}

/// Who knows the password of the account that a change is about, because they chose it.
type WhoKnows = Box<dyn Fn() -> ApiResult<Option<String>> + Send>;

/// What only the administrator gets who approves a change, once it is made. Whoever asked does not see it.
pub type ForTheOther = Arc<Mutex<Option<Value>>>;

impl Change {
    /// `action` is as in the audit log, such as `cdr.policy.save`. `after` is how it will be, or `null` if
    /// it will be gone.
    pub fn new(action: &'static str, target: &str, after: Value) -> Self {
        Self {
            action,
            target: target.to_string(),
            after,
            is_secret: |_| false,
            compares: None,
            shows_all: false,
            about: None,
            classifications: Vec::new(),
            for_the_other: ForTheOther::default(),
            who_knows: None,
        }
    }

    /// Whoever knows the password must not approve this, or they could use the account and approve what
    /// they ask for themselves.
    pub fn not_by(
        mut self,
        who_knows: impl Fn() -> ApiResult<Option<String>> + Send + 'static,
    ) -> Self {
        self.who_knows = Some(Box::new(who_knows));
        self
    }

    /// Where the work leaves something for the administrator who approves it.
    pub fn leaves(mut self, there: &ForTheOther) -> Self {
        self.for_the_other = there.clone();
        self
    }

    /// Which fields are not shown. Whoever approves only sees that they differ.
    pub fn with_secrets(mut self, is_secret: fn(&str) -> bool) -> Self {
        self.is_secret = is_secret;
        self
    }

    /// Show what stays as it is too, because the name does not say enough.
    pub fn with_everything(mut self) -> Self {
        self.shows_all = true;
        self
    }

    /// Only these fields must not change until somebody approves it. The person whose account it is can
    /// change the others alone, and could stop everything with them.
    pub fn compares_only(mut self, fields: &'static [&'static str]) -> Self {
        self.compares = Some(fields);
        self
    }

    /// Whose account this is about. They cannot refuse it.
    pub fn about(mut self, username: &str) -> Self {
        self.about = Some(username.to_string());
        self
    }

    /// Only those who may see something with this marking see the change.
    pub fn classified(mut self, classification: &str) -> Self {
        self.classifications.push(classification.to_string());
        self
    }
}

/// One value of a setting before and after a change.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Difference {
    pub field: String,
    pub from: Value,
    pub to: Value,
}

/// What administrators see of a change that waits.
#[derive(Debug, Clone, Serialize)]
pub struct WaitingChange {
    pub id: String,
    pub action: &'static str,
    pub target: String,
    /// `create`, `change`, or `delete`.
    pub kind: &'static str,
    pub by: String,
    pub at: DateTime<Utc>,
    pub until: DateTime<Utc>,
    /// Whose account it is about.
    pub about: Option<String>,
    pub differences: Vec<Difference>,
    #[serde(skip)]
    classifications: Vec<String>,
}

type Now = Box<dyn Fn() -> ApiResult<Value> + Send>;
type Work = Pin<Box<dyn Future<Output = ApiResult<()>> + Send>>;

struct Waiting {
    shown: WaitingChange,
    /// As it is stored, and not as it is shown.
    target: String,
    asked: Instant,
    /// Where it was asked from.
    origin: Origin,
    before: Value,
    compares: Option<&'static [&'static str]>,
    for_the_other: ForTheOther,
    who_knows: Option<WhoKnows>,
    /// What `who_knows` said when it was asked for.
    knew: Option<String>,
    now: Now,
    work: Work,
}

/// The changes that wait.
#[derive(Default)]
pub struct Changes {
    waiting: Mutex<Vec<Waiting>>,
    /// Held while one is made, so that no other one is in between the last look and the work.
    turn: Arc<tokio::sync::Mutex<()>>,
    /// When the others last got a mail about each person who asks.
    told: Mutex<BTreeMap<String, DateTime<Utc>>>,
    /// When the access of each person last ended. A change can be on its way then, and not in the list.
    ended: Mutex<BTreeMap<String, Instant>>,
}

impl Changes {
    fn has_ended_since(&self, username: &str, then: Instant) -> bool {
        let ended = self.ended.lock().unwrap_or_else(|e| e.into_inner());
        ended.get(username).is_some_and(|at| *at >= then)
    }

    fn lock(&self) -> MutexGuard<'_, Vec<Waiting>> {
        self.waiting.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Do `work` if one administrator is enough. If not, keep it until another one approves it, and return
/// [`ApiError::Waits`].
///
/// `now` returns how things are, or why the change is not possible. It runs again before the change is
/// made. `change` gets that and says what will be different, or `None` if one administrator is enough.
/// Neither runs without `--two-administrators`.
pub async fn agreed<T, W>(
    state: &AppState,
    admin: &User,
    now: impl Fn() -> ApiResult<Value> + Send + 'static,
    change: impl FnOnce(&Value) -> ApiResult<Option<Change>>,
    work: W,
) -> ApiResult<T>
where
    W: Future<Output = ApiResult<T>> + Send + 'static,
{
    if !state.two_administrators {
        return work.await;
    }
    let before = readable(now())?;
    let change = change(&before)?
        .filter(|change| without_volatile(&before) != without_volatile(&change.after));
    let Some(change) = change else {
        // Another change can have been made since. Without a second look, what is saved here would bring
        // back what was before it, and nobody would have approved that.
        let _turn = state.changes.turn.clone().lock_owned().await;
        if without_volatile(&readable(now())?) != without_volatile(&before) {
            return Err(ApiError::Conflict(
                "This was changed in the meantime. Look at it as it is now".to_string(),
            ));
        }
        return work.await;
    };
    let detail = json!({ "action": change.action, "target": change.target });
    let mut others = state.db().list_users()?;
    others.retain(|it| it.is_admin && it.is_active && it.username != admin.username);
    // Those whose connection is gone cannot sign in, so waiting for them would never end.
    let retired = state.db().retired_sign_ons()?;
    others.retain(|it| retired.iter().all(|(name, _)| *name != it.username));
    if others.is_empty() {
        // Nobody could approve it, not even the account of a second administrator.
        log(
            state,
            &admin.username,
            "change.alone",
            &change.target,
            detail,
        )?;
        return work.await;
    }
    let sees_it = |it: &User| may_see(state, it, &change.classifications);
    if !others.iter().any(sees_it) {
        return Err(ApiError::Conflict(
            "Another administrator has to approve this, and none has the clearance to see it"
                .to_string(),
        ));
    }

    let knew = match &change.who_knows {
        Some(who_knows) => who_knows()?,
        None => None,
    };
    forget_old(state);
    let at = Utc::now();
    let shown = WaitingChange {
        id: generate_state_token()[..16].to_string(),
        action: change.action,
        target: visible(&change.target),
        kind: match (&before, &change.after) {
            (Value::Null, _) => "create",
            (_, Value::Null) => "delete",
            _ => "change",
        },
        by: admin.username.clone(),
        at,
        until: at + chrono::Duration::days(DAYS),
        differences: differences(&before, &change),
        about: change.about,
        classifications: change.classifications,
    };
    {
        let mut waiting = state.changes.lock();
        // Whoever asks again means the newer one.
        waiting.retain(|old| {
            (old.shown.action, &old.target, &old.shown.by)
                != (shown.action, &change.target, &shown.by)
        });
        if waiting.iter().filter(|it| it.shown.by == shown.by).count() >= MOST_FOR_EACH {
            return Err(ApiError::Conflict(format!(
                "{MOST_FOR_EACH} of your changes wait already. Take some of them back first"
            )));
        }
        waiting.push(Waiting {
            shown: shown.clone(),
            target: change.target.clone(),
            asked: came_at(),
            origin: origin(),
            before,
            compares: change.compares,
            for_the_other: change.for_the_other,
            who_knows: change.who_knows,
            knew,
            now: Box::new(now),
            work: Box::pin(async move { work.await.map(drop) }),
        });
    }
    let detail = json!({ "action": shown.action, "target": change.target, "id": shown.id });
    if let Err(err) = log(state, &shown.by, "change.ask", &change.target, detail) {
        state.changes.lock().retain(|it| it.shown.id != shown.id);
        return Err(err);
    }
    others.retain(|it| may_see(state, it, &shown.classifications));
    tell_the_others(state, others, &shown);
    Err(ApiError::Waits(shown.id))
}

/// When the request came that Gantry works on. Its sender can lose their access while it is being checked.
fn came_at() -> Instant {
    origin().began.unwrap_or_else(Instant::now)
}

/// Mail those who can approve it. It does not say what the change is, because that can be marked.
fn tell_the_others(state: &AppState, others: Vec<User>, change: &WaitingChange) {
    {
        let mut told = state.changes.told.lock().unwrap_or_else(|e| e.into_inner());
        let pause = chrono::Duration::minutes(MINUTES_BETWEEN_MAILS);
        if told
            .get(&change.by)
            .is_some_and(|last| change.at - *last < pause)
        {
            return;
        }
        told.insert(change.by.clone(), change.at);
    }
    let text = format!(
        "{} asks for a change to the rules of Gantry, and another administrator has to approve it.\n\n\
         Open Changes in Gantry to see what would be different. It waits until {}.",
        visible(&change.by),
        change.until.format("%-d %B %Y"),
    );
    tell(
        state,
        others,
        "change.waits",
        "A change waits for you",
        text,
    );
}

/// Something that cannot be read, for example after the master key was lost, can still be replaced or
/// deleted.
fn readable(now: ApiResult<Value>) -> ApiResult<Value> {
    match now {
        Err(ApiError::Internal(_)) => Ok(json!({ "cannot_be_read": true })),
        now => now,
    }
}

/// Drop what somebody asked for, because their access ends or they get a new password: it can have been
/// somebody else who asked.
pub fn forget_those_of(state: &AppState, username: &str) {
    let mut theirs = Vec::new();
    {
        let mut ended = state
            .changes
            .ended
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        ended.insert(username.to_string(), Instant::now());
    }
    state.changes.lock().retain(|it| {
        let is_theirs = it.shown.by == username;
        if is_theirs {
            theirs.push((it.target.clone(), detail_of(it)));
        }
        !is_theirs
    });
    for (target, detail) in theirs {
        let _ = log(state, "gantry", "change.drop", &target, detail);
    }
}

/// The changes that wait and that `admin` may see, the oldest first.
pub fn waiting(state: &AppState, admin: &User) -> Vec<WaitingChange> {
    forget_old(state);
    let waiting = state.changes.lock();
    let shown = waiting.iter().map(|it| &it.shown);
    shown
        .filter(|it| may_see(state, admin, &it.classifications))
        .cloned()
        .collect()
}

/// Make a change that somebody else asked for. Returns what it leaves for the one who approves it.
pub async fn approve(state: &AppState, admin: &User, id: &str) -> ApiResult<Option<Value>> {
    let it = take(state, admin, id, |it| {
        if it.shown.by == admin.username {
            return Err(ApiError::Conflict(
                "Another administrator has to approve this, because you asked for it".to_string(),
            ));
        }
        let knows = match &it.who_knows {
            Some(who_knows) => who_knows()?,
            None => None,
        };
        if knows.as_ref() == Some(&admin.username) {
            return Err(ApiError::Conflict(
                "You chose the password of this account, so you cannot approve this. Ask for it yourself, and let another administrator approve it"
                    .to_string(),
            ));
        }
        Ok(())
    })?;
    let (state, approved_by, approved) = (state.clone(), admin.username.clone(), came_at());
    let for_the_other = it.for_the_other.clone();
    // In a task of its own, so that it is not cut short if the connection drops.
    let done = tokio::spawn(asked_from(origin(), async move {
        let _turn = state.changes.turn.clone().lock_owned().await;
        make(&state, approved_by, approved, it).await?;
        let mut left = for_the_other.lock().unwrap_or_else(|e| e.into_inner());
        Ok(left.take())
    }));
    done.await
        .map_err(|err| ApiError::Internal(format!("a change failed: {err}")))?
}

async fn make(
    state: &AppState,
    approved_by: String,
    approved: Instant,
    it: Waiting,
) -> ApiResult<()> {
    let (detail, asker) = (detail_of(&it), &it.shown.by);
    let fail = |why: String| {
        let mut detail = detail.clone();
        detail["error"] = json!(why);
        let _ = state.db().append_audit_log(
            &approved_by,
            "change.approve",
            &it.target,
            "failure",
            detail,
        );
        ApiError::Conflict(format!("{why}. Nothing was changed, so ask for it again"))
    };
    // Another change can have taken the role from either of them while this one waited for its turn.
    for (who, since) in [(asker, it.asked), (&approved_by, approved)] {
        // It can have been somebody else in their account.
        if state.changes.has_ended_since(who, since) {
            return Err(fail(format!("{who} was signed out in the meantime")));
        }
        let user = state.db().get_user(who)?;
        if !user.is_some_and(|user| user.is_admin && user.is_active) {
            return Err(fail(format!("{who} is no administrator any more")));
        }
    }
    if let Some(who_knows) = &it.who_knows {
        let knows = who_knows()?;
        if knows.is_some() && (knows != it.knew || knows.as_ref() == Some(&approved_by)) {
            return Err(fail(CHOSEN_MEANWHILE.to_string()));
        }
    }
    let of_interest = |value: &Value| match (it.compares, value) {
        (Some(fields), Value::Object(_)) => {
            fields.iter().map(|field| value[field].clone()).collect()
        }
        _ => without_volatile(value),
    };
    match readable((it.now)()) {
        // The page said that nobody knows the password any more, or that somebody else does.
        Ok(now)
            if it.who_knows.is_some()
                && !now["knows_the_password"].is_null()
                && now["knows_the_password"] != it.before["knows_the_password"] =>
        {
            return Err(fail(CHOSEN_MEANWHILE.to_string()))
        }
        Ok(now) if of_interest(&now) == of_interest(&it.before) => {}
        Ok(_) => return Err(fail("This was changed in the meantime".to_string())),
        Err(why) => return Err(fail(why.to_string())),
    }
    log(
        state,
        &approved_by,
        "change.approve",
        &it.target,
        detail.clone(),
    )?;
    let origin = Origin {
        approved_by: Some(approved_by.clone()),
        ..it.origin.clone()
    };
    match asked_from(origin, it.work).await {
        Ok(()) => Ok(()),
        Err(ApiError::Internal(why)) => {
            let _ = fail("It failed".to_string());
            Err(ApiError::Internal(why))
        }
        Err(why) => Err(fail(why.to_string())),
    }
}

/// Drop a change that waits. Whoever asked for it can do that too, but not the person it is about.
pub fn refuse(state: &AppState, admin: &User, id: &str) -> ApiResult<()> {
    let it = take(state, admin, id, |it| {
        let is_about_them = it.shown.about.as_ref() == Some(&admin.username);
        if is_about_them && it.shown.by != admin.username {
            return Err(ApiError::Conflict(
                "This is about your own account, so somebody else has to decide".to_string(),
            ));
        }
        Ok(())
    })?;
    let action = match it.shown.by == admin.username {
        true => "change.withdraw",
        false => "change.refuse",
    };
    log(state, &admin.username, action, &it.target, detail_of(&it))
}

fn take(
    state: &AppState,
    admin: &User,
    id: &str,
    check: impl Fn(&Waiting) -> ApiResult<()>,
) -> ApiResult<Waiting> {
    forget_old(state);
    let mut waiting = state.changes.lock();
    let place = waiting
        .iter()
        .position(|it| it.shown.id == id && may_see(state, admin, &it.shown.classifications))
        .ok_or_else(|| {
            ApiError::NotFound(
                "This change does not wait any more. Somebody else decided, it is too old, or Gantry was restarted"
                    .to_string(),
            )
        })?;
    check(&waiting[place])?;
    Ok(waiting.remove(place))
}

fn may_see(state: &AppState, admin: &User, classifications: &[String]) -> bool {
    classifications
        .iter()
        .all(|it| state.ensure_accessible(admin, it).is_ok())
}

fn forget_old(state: &AppState) {
    let now = Utc::now();
    let mut old = Vec::new();
    state.changes.lock().retain(|it| {
        let is_old = it.shown.until <= now;
        if is_old {
            old.push((it.target.clone(), detail_of(it)));
        }
        !is_old
    });
    for (target, detail) in old {
        let _ = log(state, "gantry", "change.expire", &target, detail);
    }
}

fn detail_of(it: &Waiting) -> Value {
    json!({
        "id": it.shown.id, "action": it.shown.action, "target": it.target,
        "asked_by": it.shown.by, "asked_at": it.shown.at,
    })
}

fn log(state: &AppState, who: &str, action: &str, target: &str, detail: Value) -> ApiResult<()> {
    state
        .db()
        .append_audit_log(who, action, target, "success", detail)?;
    Ok(())
}

/// What is different, in full, because whoever approves it answers for all of it.
fn differences(before: &Value, change: &Change) -> Vec<Difference> {
    let (before, after) = (flat(before), flat(&change.after));
    let mut fields: Vec<&String> = before.keys().chain(after.keys()).collect();
    fields.sort();
    fields.dedup();
    let show = |field: &str, value: Option<&Value>| {
        let value = value.cloned().unwrap_or_default();
        let is_empty = value == json!("") || value == json!([]);
        // An address is shown without what is secret in it.
        let is_address = value.as_str().is_some_and(is_address);
        let has_text = value.is_string() || value.is_array();
        match (change.is_secret)(field) && has_text && !is_empty && !is_address {
            true => json!(HIDDEN),
            false => shown(value),
        }
    };
    fields
        .into_iter()
        // What is not there at all has one value without a name.
        .filter(|field| !field.is_empty())
        .filter_map(|field| {
            let is_same = before.get(field) == after.get(field);
            let (from, mut to) = (
                show(field, before.get(field)),
                show(field, after.get(field)),
            );
            // A secret that stays says nothing.
            if is_same && (!change.shows_all || from == HIDDEN) {
                return None;
            }
            // Something new has no value where there is none now either.
            if !is_same && from == to && to != HIDDEN && !to.is_null() {
                let text = to.as_str().unwrap_or_default();
                to = json!(format!("{text} The part that is not shown is different."));
            }
            Some(Difference {
                field: visible(field),
                from,
                to,
            })
        })
        .collect()
}

fn shown(value: Value) -> Value {
    match value {
        Value::String(text) => json!(visible(&without_password(&text))),
        Value::Array(items) => items.into_iter().map(shown).collect(),
        Value::Object(fields) => fields
            .into_iter()
            .map(|(name, value)| (visible(&name), shown(value)))
            .collect(),
        value => value,
    }
}

fn is_address(text: &str) -> bool {
    let start: String = text.trim_start().chars().take(8).collect();
    let start = start.to_ascii_lowercase();
    start.starts_with("http://") || start == "https://"
}

/// An address without the parts that can have a password or key in them, and with a note if there are any.
fn without_password(text: &str) -> String {
    if !is_address(text) {
        return hide_in_addresses(text);
    }
    let Ok(mut url) = reqwest::Url::parse(text) else {
        return hide_in_addresses(text);
    };
    if url.username().is_empty() && url.password().is_none() && url.query().is_none() {
        return hide_in_addresses(text);
    }
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.set_query(None);
    // More addresses can follow after a comma.
    let url = hide_in_addresses(url.as_str());
    format!("{url} (with a name, password, or settings that are not shown)")
}

/// The text with a mark for each character that nobody would see, or that changes the order of others.
fn visible(text: &str) -> String {
    let inner = text.trim_matches(' ');
    if inner.len() != text.len() {
        let start = text.len() - text.trim_start_matches(' ').len();
        let end = text.len() - start - inner.len();
        let mark = |count: usize| "‹space›".repeat(count);
        return format!("{}{}{}", mark(start), visible(inner), mark(end));
    }
    let is_unseen = |c: char| {
        // The sign that starts a mark, so that nobody can write one.
        c == '‹'
            || (c.is_control() && !matches!(c, '\n' | '\t'))
            || (c.is_whitespace() && !matches!(c, ' ' | '\n' | '\t'))
            || matches!(c, '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{2800}' | '\u{3164}'
                | '\u{ffa0}' | '\u{fe00}'..='\u{fe0f}' | '\u{e0100}'..='\u{e01ef}'
                | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}')
    };
    if !text.contains(is_unseen) {
        return text.to_string();
    }
    let mut out = String::new();
    for c in text.chars() {
        match is_unseen(c) {
            true => out.push_str(&format!("‹U+{:04X}›", u32::from(c))),
            false => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whoever_approves_sees_what_they_would_not_notice() {
        assert_eq!(visible("admin\u{202e}nimda"), "admin‹U+202E›nimda");
        assert_eq!(visible("Zoë's plan\n2"), "Zoë's plan\n2");
        assert_eq!(visible(" AUSTEO\u{a0} "), "‹space›AUSTEO‹U+00A0›‹space›");
        assert_eq!(visible("  "), "‹space›‹space›");
        assert_ne!(visible("a\u{200b}"), visible("a‹U+200B›"));
        assert_eq!(visible("eve\u{3164}"), "eve‹U+3164›");
        assert!(
            !without_password("HTTPS://a.example.org@b.example.org/?k=1").contains("a.example")
        );
        let address = "https://user:pw@splunk.example.org:8088/in?sig=CANARY";
        let seen = without_password(address);
        assert!(
            seen.starts_with("https://splunk.example.org:8088/in (with"),
            "{seen}"
        );
        // The part before the sign is a name, and not the server.
        let trick = without_password("https://splunk.example.gov.au@evil.example.org/");
        assert!(trick.starts_with("https://evil.example.org/"), "{trick}");
        for list in [
            "https://a.example.org/x,https://c:CANARY@d",
            "https://b:x@a/y,https://c:CANARY@d",
        ] {
            assert!(!without_password(list).contains("CANARY"), "{list}");
        }
        assert_eq!(
            without_password("https://a.example.org/x"),
            "https://a.example.org/x"
        );
    }
}
