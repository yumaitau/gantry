//! Notices when one person sends out many files in a short time, for example before they leave. Each file can be fine for
//! itself, so nothing else would say so. An archive counts as the files in it.

use std::time::Duration;

use axum::extract::{Path, State};
use chrono::{DateTime, Utc};
use gantry_models::{user_can_approve, user_can_audit, ManyFiles, Passage, User};
use gantry_store::StoreResult;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::watch;
use tracing::{error, warn};

use crate::auth::CallerAuth;
use crate::error::{ApiError, ApiResult};
use crate::request::Json;
use crate::response::{ok, ApiJson};
use crate::routes::transfers::{caller_can_approve, caller_can_audit};
use crate::state::{AppState, SecondFactorFor};

const TICK: Duration = Duration::from_secs(60);
const MOST_LISTED: usize = 100;
const MOST_PASSAGES: usize = 1000;

#[derive(Debug, Clone, Default)]
pub struct ManyFilesRule {
    /// 0 never says anything.
    pub limit: u32,
    pub hours: u32,
    /// Whether further files of that person wait for a reviewer.
    pub holds: bool,
    /// Accounts of programs, which send many files every day.
    pub except: Vec<String>,
}

impl ManyFilesRule {
    fn is_about(&self, user: &User) -> bool {
        self.limit > 0 && !(self.except.iter()).any(|it| it.eq_ignore_ascii_case(&user.username))
    }
}

/// The names under which files of a person are on record: mails have their address.
fn names_of(user: &User) -> Vec<String> {
    let email = user.email.iter().map(|it| it.trim().to_string());
    let mut names = vec![user.username.clone()];
    names.extend(email.filter(|it| !it.is_empty()));
    names
}

/// How many files went out from somebody lately, and since when they count: from the beginning of the period, or since
/// somebody looked into it the last time.
fn lately(state: &AppState, user: &User) -> StoreResult<(u64, DateTime<Utc>)> {
    let begin = Utc::now() - chrono::Duration::hours(i64::from(state.many_files.hours));
    let reviewed = state.db().many_files_reviewed_at(&user.username)?;
    let since = reviewed.map_or(begin, |at| at.max(begin));
    Ok((state.db().count_sent_out(&names_of(user), since)?, since))
}

/// Why a file of this person has to wait, if the rule is set to hold and they have sent out too many.
pub(crate) fn why_it_waits(state: &AppState, user: &User) -> StoreResult<Option<String>> {
    if !state.many_files.holds || !state.many_files.is_about(user) {
        return Ok(None);
    }
    let (files, _) = lately(state, user)?;
    let hours = state.many_files.hours;
    // The days go by, and those files with them. That is no reason to go on.
    if files < u64::from(state.many_files.limit)
        && state.db().has_open_many_files(&user.username)?
    {
        return Ok(Some(format!(
            "{} has sent out many files, and nobody has looked into it yet. That is under Look back",
            user.username
        )));
    }
    Ok((files >= u64::from(state.many_files.limit)).then(|| {
        format!(
            "{} has sent out {files} files in {hours} hours, so somebody else has to look at the next ones",
            user.username
        )
    }))
}

/// Look at everybody who sent something out in the period, and tell the others about those with too many. Returns who is new.
pub fn look(state: &AppState) -> StoreResult<Vec<String>> {
    let rule = &state.many_files;
    let begin = Utc::now() - chrono::Duration::hours(i64::from(rule.hours));
    let senders = state.db().senders_since(begin)?;
    let mut new = Vec::new();
    for user in state.db().list_users()? {
        let names = names_of(&user);
        let has_sent = names
            .iter()
            .any(|name| senders.iter().any(|it| it.eq_ignore_ascii_case(name)));
        if !has_sent || !rule.is_about(&user) {
            continue;
        }
        let (files, since) = lately(state, &user)?;
        if files < u64::from(rule.limit) {
            continue;
        }
        if state
            .db()
            .note_many_files(&user.username, since, files)?
            .is_none()
        {
            continue;
        }
        warn!(user = %user.username, files, "somebody has sent out many files");
        state.db().append_audit_log(
            "system",
            "transfer.many_files",
            &user.username,
            "warning",
            json!({ "files": files, "since": since, "limit": rule.limit, "hours": rule.hours, "holds": rule.holds }),
        )?;
        tell(state, &user, files)?;
        new.push(user.username);
    }
    Ok(new)
}

/// How many entries nobody has looked into.
pub(crate) fn open(state: &AppState) -> StoreResult<usize> {
    let all = state.db().list_many_files(MOST_LISTED)?;
    Ok(all.iter().filter(|it| it.reviewed_at.is_none()).count())
}

fn tell(state: &AppState, about: &User, files: u64) -> StoreResult<()> {
    let mut others = state.db().list_users()?;
    others.retain(|it| {
        it.is_active
            && it.username != about.username
            && (user_can_approve(it) || user_can_audit(it))
    });
    let hours = state.many_files.hours;
    let next = match state.many_files.holds {
        true => "Further files of theirs wait for a reviewer until somebody has looked into it.",
        false => "Nothing is held because of this.",
    };
    let text = format!(
        "The account {} has sent out {files} files in the last {hours} hours. That can be right, for example at the end of a \
         project. Open Look back in Gantry to see which files went to whom, and say there what it was. {next} If it is not \
         right, an administrator can turn the account off under Users, which ends its links too.",
        about.username
    );
    crate::notices::tell(
        state,
        others,
        "transfer.many_files",
        "Many files from one person",
        text,
    );
    Ok(())
}

pub fn spawn_watch(state: AppState, mut shutdown: watch::Receiver<bool>) {
    if state.many_files.limit == 0 {
        return;
    }
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(TICK);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    let state = state.clone();
                    let looked = tokio::task::spawn_blocking(move || look(&state)).await;
                    if let Ok(Err(err)) = looked {
                        error!(error = %err, "could not see whether somebody sends out many files");
                    }
                }
            }
        }
    });
}

fn ensure_reviewer(caller: &CallerAuth) -> ApiResult<()> {
    if caller_can_approve(caller) || caller_can_audit(caller) {
        return Ok(());
    }
    let why = "Only approvers, auditors, and administrators can see who sent out many files";
    Err(ApiError::Forbidden(why.to_string()))
}

#[derive(Debug, Serialize)]
pub(crate) struct Overview {
    /// 0 if nothing is watched.
    limit: u32,
    hours: u32,
    holds: bool,
    items: Vec<ManyFiles>,
}

/// `GET /api/v4/look-back/many-files`: who sent out many files, those first that nobody has looked into.
pub(crate) async fn list(
    State(state): State<AppState>,
    caller: CallerAuth,
) -> ApiResult<ApiJson<Overview>> {
    ensure_reviewer(&caller)?;
    let rule = &state.many_files;
    ok(Overview {
        limit: rule.limit,
        hours: rule.hours,
        holds: rule.holds,
        items: state.db().list_many_files(MOST_LISTED)?,
    })
}

#[derive(Debug, Serialize)]
pub(crate) struct SentOut {
    #[serde(flatten)]
    about: ManyFiles,
    /// The newest ones that the caller may see.
    passages: Vec<Passage>,
    /// Marked above the caller's clearance.
    withheld: usize,
}

fn one(state: &AppState, id: i64) -> ApiResult<ManyFiles> {
    let all = state.db().list_many_files(usize::from(u16::MAX))?;
    let found = all.into_iter().find(|it| it.id == id);
    found.ok_or_else(|| ApiError::NotFound(format!("There is no entry {id}")))
}

/// `GET /api/v4/look-back/many-files/{id}`: the same with the files.
pub(crate) async fn read(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(id): Path<i64>,
) -> ApiResult<ApiJson<SentOut>> {
    ensure_reviewer(&caller)?;
    let about = one(&state, id)?;
    let names = match state.db().get_user(&about.username)? {
        Some(user) => names_of(&user),
        None => vec![about.username.clone()],
    };
    let until = about.reviewed_at.unwrap_or_else(Utc::now);
    let mut passages = (state.db()).sent_out(&names, about.since, until, MOST_PASSAGES)?;
    let all = passages.len();
    passages.retain(|it| {
        state
            .ensure_accessible(&caller.user, &it.classification)
            .is_ok()
    });
    ok(SentOut {
        about,
        withheld: all - passages.len(),
        passages,
    })
}

#[derive(Debug, Deserialize)]
pub(crate) struct Review {
    #[serde(default)]
    note: String,
}

/// `POST /api/v4/look-back/many-files/{id}`: say what it was. Counting begins again after that.
pub(crate) async fn review(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(id): Path<i64>,
    Json(review): Json<Review>,
) -> ApiResult<ApiJson<ManyFiles>> {
    ensure_reviewer(&caller)?;
    // Files that wait because of it go on after this.
    if state.many_files.holds {
        state.ensure_second_factor(&caller, SecondFactorFor::Review, "many-files")?;
    }
    let note: String = review.note.trim().chars().take(2000).collect();
    if note.is_empty() {
        return Err(ApiError::BadRequest("Say what it was".to_string()));
    }
    let about = one(&state, id)?;
    let by = &caller.user.username;
    if by.eq_ignore_ascii_case(&about.username) {
        return Err(ApiError::Forbidden(
            "These are your own files, so somebody else has to look into it".to_string(),
        ));
    }
    let too_late = || ApiError::Conflict("Somebody else has looked into it already".to_string());
    if about.reviewed_at.is_some() {
        return Err(too_late());
    }
    state.db().append_audit_log(
        by,
        "transfer.many_files.review",
        &about.username,
        "success",
        json!({ "files": about.files, "since": about.since, "note": note }),
    )?;
    if !state.db().review_many_files(id, by, &note)? {
        return Err(too_late());
    }
    ok(one(&state, id)?)
}
