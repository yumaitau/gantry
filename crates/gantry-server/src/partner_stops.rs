//! One place to stop everything to and from a partner, for example because somebody took over their mailbox, and to let them
//! back in later. It is checked whenever something is used, sent, or taken, and nothing is deleted.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::extract::{Path, State};
use chrono::Utc;
use gantry_models::{
    user_can_approve, user_can_audit, ExternalShare, PartnerStop, QuarantineStatus,
    TransferConnector, TransferQuarantineItem, User, STATION_PREFIX,
};
use gantry_store::datastore::Datastore;
use gantry_store::StoreResult;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::auth::{AdminUser, CallerAuth};
use crate::error::{ApiError, ApiResult};
use crate::policies;
use crate::request::Json;
use crate::response::{ok, ApiJson};
use crate::routes::transfers::{caller_can_approve, caller_can_audit, LINK_TITLE};
use crate::state::AppState;
use crate::two_administrators::{agreed, Change};

const MOST_LISTED: usize = 100;
const MOST_WORDS: usize = 20;
/// Whoever tries the same thing again and again does not fill the audit log.
const BETWEEN_ENTRIES: Duration = Duration::from_secs(600);

/// Whether this happened in the last minutes already.
fn is_repeated(what: &str) -> bool {
    static SEEN: Mutex<Option<HashMap<String, Instant>>> = Mutex::new(None);
    let mut seen = SEEN.lock().unwrap_or_else(PoisonError::into_inner);
    let seen = seen.get_or_insert_with(HashMap::new);
    seen.retain(|_, at| at.elapsed() < BETWEEN_ENTRIES);
    if seen.contains_key(what) {
        return true;
    }
    seen.insert(what.to_string(), Instant::now());
    false
}

/// Note that somebody outside tried a link that does not work. Once in a while for each link and reason.
pub(crate) fn note_refused_link(state: &AppState, share: &ExternalShare, why: &str) {
    if is_repeated(&format!("{} {why}", share.id)) {
        return;
    }
    let _ = state.db().append_audit_log(
        &format!("external:{}", share.entity_name),
        "share.refused",
        &share.id,
        "denied",
        json!({ "entity_name": share.entity_name, "made_by": share.created_by, "reason": why }),
    );
}

/// The stop that one of these names or addresses falls under.
pub(crate) fn stop_of<'a>(
    db: &Datastore,
    names: impl IntoIterator<Item = &'a str>,
) -> StoreResult<Option<PartnerStop>> {
    let stops = db.open_partner_stops()?;
    if stops.is_empty() {
        return Ok(None);
    }
    let names: Vec<&str> = names.into_iter().collect();
    Ok(stops
        .into_iter()
        .find(|stop| names.iter().any(|name| stop.is_about(name))))
}

/// Note what a stop kept from going through. `what` says which thing it was, and is noted once in a while.
pub(crate) fn note_turned_away(
    db: &Datastore,
    actor: &str,
    stop: &PartnerStop,
    what: &str,
) -> StoreResult<()> {
    if is_repeated(&format!("{} {actor} {what}", stop.id)) {
        return Ok(());
    }
    db.append_audit_log(
        actor,
        "partner.turned_away",
        &stop.name,
        "denied",
        json!({ "stop": stop.id, "what": what }),
    )?;
    Ok(())
}

/// What a colleague reads who wants to send something to the partner, or to take something from them.
fn why(stop: &PartnerStop) -> String {
    format!(
        "Nothing goes to or comes from {} for now. {} stopped that on {}. Ask them, or an administrator, who can let the \
         partner back in",
        stop.name,
        stop.stopped_by,
        stop.stopped_at.format("%-d %B %Y at %H:%M UTC")
    )
}

/// Refuse something that is to or from a stopped partner, and note it.
pub(crate) fn ensure_not_stopped<'a>(
    state: &AppState,
    actor: &str,
    what: &str,
    names: impl IntoIterator<Item = &'a str>,
) -> ApiResult<()> {
    let Some(stop) = stop_of(state.db(), names)? else {
        return Ok(());
    };
    note_turned_away(state.db(), actor, &stop, what)?;
    Err(ApiError::Forbidden(why(&stop)))
}

/// The names under which the other side of a transfer is on record. Colleagues who sent it are none.
pub(crate) fn names_in(
    state: &AppState,
    item: &TransferQuarantineItem,
) -> StoreResult<Vec<String>> {
    let mut names = vec![item.source_domain.clone(), item.target_domain.clone()];
    if let Some(name) = item.submitter.strip_prefix("external:") {
        names.push(name.to_string());
        // A stop can be about the title of the link too. Transfers from before version 0.1.3 do not have it.
        match item.gatekeeper_summary[LINK_TITLE].as_str() {
            Some(title) => names.push(title.to_string()),
            None => {
                let owner = item.sponsor.as_deref().unwrap_or_default();
                let link = state.db().link_of_upload(owner, &item.id)?;
                names.extend(link.map(|it| it.folder_label));
            }
        }
    }
    if item.submitter.starts_with(STATION_PREFIX) {
        let visit = crate::routes::stations::visit_of(state, item)?;
        names.extend(visit.and_then(|it| it.visitor).map(|it| it.organisation));
    }
    if let Some(id) = item.submitter.strip_prefix("connector:") {
        names.push(id.to_string());
        names.extend(state.db().get_transfer_connector(id)?.map(|it| it.name));
    }
    if let Some(mail) = &item.mail {
        names.push(mail.sender.clone());
        names.extend(mail.from_addresses.iter().cloned());
        names.extend(mail.recipients.iter().cloned());
    }
    Ok(names)
}

/// Refuse a transfer that is to or from a stopped partner, whatever way it would leave, and note it.
pub(crate) fn ensure_item_not_stopped(
    state: &AppState,
    actor: &str,
    item: &TransferQuarantineItem,
) -> ApiResult<()> {
    match stop_of(
        state.db(),
        names_in(state, item)?.iter().map(String::as_str),
    )? {
        Some(stop) => {
            note_turned_away(state.db(), actor, &stop, &format!("transfer {}", item.id))?;
            Err(ApiError::Forbidden(why(&stop)))
        }
        None => Ok(()),
    }
}

/// The names under which a watched folder can be a partner's: its own, and where its transfers come from and go to.
pub(crate) fn names_of_folder(
    state: &AppState,
    folder: &TransferConnector,
) -> StoreResult<Vec<String>> {
    let mut names = vec![folder.id.clone(), folder.name.clone()];
    if let Ok(policy) = policies::directional_policy(state.db(), &folder.directional_policy_name) {
        names.extend([policy.source_domain, policy.target_domain]);
    }
    Ok(names)
}

/// Refuse to take files from a folder of a stopped partner, or to deliver any there.
pub(crate) fn ensure_folder_not_stopped(
    state: &AppState,
    actor: &str,
    folder: &TransferConnector,
) -> ApiResult<()> {
    let names = names_of_folder(state, folder)?;
    let names = names.iter().map(String::as_str);
    ensure_not_stopped(state, actor, "a watched folder", names)
}

fn names_of_link(link: &ExternalShare) -> [&str; 2] {
    [&link.entity_name, &link.folder_label]
}

/// Whether a link falls under one of these stops.
pub(crate) fn is_link_stopped(stops: &[PartnerStop], link: &ExternalShare) -> bool {
    let is_meant = |stop: &PartnerStop| names_of_link(link).iter().any(|it| stop.is_about(it));
    stops.iter().any(is_meant)
}

fn working_links(state: &AppState) -> StoreResult<Vec<ExternalShare>> {
    let mut links = Vec::new();
    loop {
        let (page, all) =
            state
                .db()
                .list_external_shares_page(None, true, |_| true, links.len() as u64, 500)?;
        let is_last = page.is_empty();
        links.extend(page);
        if is_last || links.len() as u64 >= all {
            return Ok(links);
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Ask {
    /// What people call the partner. Not needed to see what would be stopped.
    #[serde(default)]
    name: String,
    #[serde(default)]
    words: Vec<String>,
    #[serde(default)]
    mail_domains: Vec<String>,
    #[serde(default)]
    reason: String,
}

impl Ask {
    fn into_stop(self, by: &str) -> ApiResult<PartnerStop> {
        let bad = |why: String| Err(ApiError::BadRequest(why));
        let clean = |all: Vec<String>| -> Vec<String> {
            let all = all.iter().map(|it| it.trim().to_string());
            let mut all: Vec<String> = all.filter(|it| !it.is_empty()).collect();
            let mut seen = BTreeSet::new();
            all.retain(|it| seen.insert(it.to_lowercase()));
            all
        };
        let words = clean(self.words);
        let mail_domains: Vec<String> = clean(self.mail_domains)
            .iter()
            .map(|it| it.rsplit('@').next().unwrap_or(it).to_ascii_lowercase())
            .collect();
        if words.is_empty() && mail_domains.is_empty() {
            return bad("Say how to recognise the partner: by words in their name, by their mail domains, or both".into());
        }
        if words.len() + mail_domains.len() > MOST_WORDS {
            return bad(format!("No more than {MOST_WORDS} words and domains"));
        }
        if let Some(word) = words
            .iter()
            .find(|it| it.chars().count() < 2 || it.chars().count() > 128 || it.contains('@'))
        {
            return bad(format!(
                "'{word}' cannot be a part of a name: it needs 2 to 128 letters, and no '@'. Addresses go to the mail domains"
            ));
        }
        let is_domain = |it: &str| {
            let mut labels = it.split('.');
            it.contains('.')
                && it.len() <= 253
                && labels.all(|label| {
                    !label.is_empty()
                        && !label.starts_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
        };
        if let Some(domain) = mail_domains.iter().find(|it| !is_domain(it)) {
            return bad(format!(
                "'{domain}' is no mail domain. Write it as in partner.example"
            ));
        }
        Ok(PartnerStop {
            id: uuid::Uuid::new_v4().simple().to_string(),
            name: self.name.trim().to_string(),
            words,
            mail_domains,
            reason: self.reason.trim().to_string(),
            stopped_by: by.to_string(),
            stopped_at: Utc::now(),
            ended_by: None,
            ended_at: None,
            end_note: None,
        })
    }
}

/// What a stop is about, as far as it is known now.
#[derive(Debug, Default, Serialize)]
pub(crate) struct Reach {
    /// Links that work now, by the name of the partner on them.
    links: BTreeMap<String, usize>,
    /// Names on links that work now and that the stop is not about. The partner can be among them under another name.
    other_names: BTreeSet<String>,
    /// Working links that are marked above the caller's clearance, so that their names are not said.
    withheld: usize,
    /// Watched folders that are switched on.
    folders: usize,
    /// Only for administrators, as the list of the folders.
    folder_names: Vec<String>,
    /// Transfers and mails that wait for a decision.
    waiting: usize,
    /// Transfers and mails in the last 30 days.
    transfers: usize,
}

fn reach(state: &AppState, reader: &User, stop: &PartnerStop) -> StoreResult<Reach> {
    let mut reach = Reach::default();
    for link in working_links(state)? {
        let is_meant = is_link_stopped(std::slice::from_ref(stop), &link);
        let may_know = state
            .ensure_accessible(reader, &link.classification)
            .is_ok();
        match (is_meant, may_know) {
            (true, true) => *reach.links.entry(link.entity_name).or_default() += 1,
            (false, true) => {
                reach.other_names.insert(link.entity_name);
            }
            (_, false) => reach.withheld += 1,
        }
    }
    for folder in state.db().list_transfer_connectors()? {
        let names = names_of_folder(state, &folder)?;
        if folder.enabled && names.iter().any(|it| stop.is_about(it)) {
            reach.folders += 1;
            reach
                .folder_names
                .extend(reader.is_admin.then_some(folder.name));
        }
    }
    let begin = Utc::now() - chrono::Duration::days(30);
    for item in state.db().quarantine_items_in_period(Some(begin), None)? {
        if names_in(state, &item)?.iter().any(|it| stop.is_about(it)) {
            reach.transfers += 1;
            reach.waiting += usize::from(item.status == QuarantineStatus::PendingReview);
        }
    }
    Ok(reach)
}

fn ensure_approver(caller: &CallerAuth) -> ApiResult<()> {
    if caller_can_approve(caller) {
        return Ok(());
    }
    let why = "Only approvers and administrators can stop a partner";
    Err(ApiError::Forbidden(why.to_string()))
}

/// `POST /api/v4/partners/stops/preview`: what a stop would be about.
pub(crate) async fn preview(
    State(state): State<AppState>,
    caller: CallerAuth,
    Json(ask): Json<Ask>,
) -> ApiResult<ApiJson<Reach>> {
    ensure_approver(&caller)?;
    let stop = ask.into_stop(&caller.user.username)?;
    let user = caller.user;
    ok(in_a_thread(move || Ok(reach(&state, &user, &stop)?)).await?)
}

async fn in_a_thread<T: Send + 'static>(
    work: impl FnOnce() -> ApiResult<T> + Send + 'static,
) -> ApiResult<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| ApiError::Internal(format!("The task failed: {e}")))?
}

/// `GET /api/v4/partners/stops`: the stops that count, and the ones before.
pub(crate) async fn list(
    State(state): State<AppState>,
    caller: CallerAuth,
) -> ApiResult<ApiJson<Vec<PartnerStop>>> {
    if !caller_can_approve(&caller) && !caller_can_audit(&caller) {
        let why = "Only approvers, auditors, and administrators can see which partners are stopped";
        return Err(ApiError::Forbidden(why.to_string()));
    }
    ok(state.db().list_partner_stops(MOST_LISTED)?)
}

/// `POST /api/v4/partners/stops`: stop everything to and from a partner, at once.
pub(crate) async fn begin(
    State(state): State<AppState>,
    caller: CallerAuth,
    Json(ask): Json<Ask>,
) -> ApiResult<ApiJson<Value>> {
    ensure_approver(&caller)?;
    let stop = ask.into_stop(&caller.user.username)?;
    if stop.name.is_empty() || stop.name.chars().count() > 128 {
        let why = "Say who the partner is, in no more than 128 letters";
        return Err(ApiError::BadRequest(why.to_string()));
    }
    if stop.reason.is_empty() || stop.reason.chars().count() > 2000 {
        let why = "Say why, in no more than 2,000 letters";
        return Err(ApiError::BadRequest(why.to_string()));
    }
    state.db().add_partner_stop(&stop)?;
    state.db().append_audit_log(
        &caller.user.username,
        "partner.stop",
        &stop.name,
        "success",
        json!({ "stop": stop.id, "words": stop.words, "mail_domains": stop.mail_domains, "reason": stop.reason }),
    )?;
    let user = caller.user;
    ok(in_a_thread(move || {
        // It counts already. Whatever goes wrong from here on does not change that.
        let reach = reach(&state, &user, &stop)?;
        let text = format!(
            "{} has stopped everything to and from {}. Their links, their mails, and transfers and folders for them do not \
             work until an administrator lets them back in. Send them nothing in another way before you have asked {}. \
             Reviewers see the reason in Gantry, under Transfers, External shares.",
            user.name, stop.name, user.name
        );
        tell(&state, &user, &stop, "partner.stop", "A partner is stopped", text)?;
        Ok(json!({ "stop": stop, "reach": reach }))
    })
    .await?)
}

/// Tell the reviewers and those with links for the partner, except whoever did it.
fn tell(
    state: &AppState,
    by: &User,
    stop: &PartnerStop,
    event: &str,
    subject: &str,
    text: String,
) -> StoreResult<()> {
    let links = working_links(state)?;
    let owners: BTreeSet<&str> = links
        .iter()
        .filter(|it| is_link_stopped(std::slice::from_ref(stop), it))
        .map(|it| it.created_by.as_str())
        .collect();
    let mut people = state.db().list_users()?;
    people.retain(|it| {
        let has_links = owners
            .iter()
            .any(|name| name.eq_ignore_ascii_case(&it.username));
        it.is_active
            && it.username != by.username
            && (user_can_approve(it) || user_can_audit(it) || has_links)
    });
    crate::notices::tell(state, people, event, subject, text);
    Ok(())
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct End {
    /// Why the partner may come back.
    note: String,
    /// End the links from before for good. Whoever had the mailbox has them too.
    end_links: bool,
}

/// `POST /api/v4/partners/stops/{id}/end`: let the partner back in. For administrators.
pub(crate) async fn end(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<String>,
    Json(end): Json<End>,
) -> ApiResult<ApiJson<Value>> {
    let note = end.note.trim().to_string();
    if note.is_empty() || note.chars().count() > 2000 {
        let why = "Say why they may come back, in no more than 2,000 letters";
        return Err(ApiError::BadRequest(why.to_string()));
    }
    let find = {
        let (state, id) = (state.clone(), id.clone());
        move || -> ApiResult<PartnerStop> {
            let found = state.db().get_partner_stop(&id)?;
            let stop =
                found.ok_or_else(|| ApiError::NotFound(format!("There is no stop '{id}'")))?;
            match (&stop.ended_by, stop.ended_at) {
                (Some(who), Some(at)) => Err(ApiError::Conflict(format!(
                    "{who} let them back in already, on {}",
                    at.format("%-d %B %Y at %H:%M UTC")
                ))),
                _ => Ok(stop),
            }
        }
    };
    let stop = find()?;
    let now = {
        let find = find.clone();
        move || Ok(json!({ "partner": find()?.name, "stopped": true }))
    };
    let after =
        json!({ "partner": stop.name, "stopped": false, "note": note, "end_links": end.end_links });
    let change = Change::new("partner.stop.end", &stop.name, after);
    let work = {
        let (state, admin) = (state.clone(), admin.clone());
        // Not in a thread of its own: the audit log would not know who approved it.
        async move { ok(let_back_in(&state, &admin, &find()?, &note, end.end_links)?) }
    };
    agreed(&state, &admin, now, |_| Ok(Some(change)), work).await
}

fn let_back_in(
    state: &AppState,
    admin: &User,
    stop: &PartnerStop,
    note: &str,
    end_links: bool,
) -> ApiResult<Value> {
    let mut ended = Vec::new();
    let why = format!(
        "by {}, who let the partner back in without the links from before",
        admin.username
    );
    // The links first, so that none works for a moment in between.
    if end_links {
        for link in working_links(state)? {
            if is_link_stopped(std::slice::from_ref(stop), &link) {
                state.db().revoke_external_share(&link.id, &why)?;
                ended.push(
                    json!({ "id": link.id, "who": link.entity_name, "made_by": link.created_by }),
                );
            }
        }
    }
    let owners: BTreeSet<String> = ended
        .iter()
        .filter_map(|it| it["made_by"].as_str().map(str::to_string))
        .collect();
    if !state
        .db()
        .end_partner_stop(&stop.id, &admin.username, note)?
    {
        return Err(ApiError::Conflict(
            "Somebody let them back in already".to_string(),
        ));
    }
    state.db().append_audit_log(
        &admin.username,
        "partner.stop.end",
        &stop.name,
        "success",
        json!({ "stop": stop.id, "note": note, "links_ended": ended }),
    )?;
    let names = stop.words.iter().map(String::as_str);
    let addresses: Vec<String> = stop
        .mail_domains
        .iter()
        .map(|it| format!("@{it}"))
        .collect();
    let still = stop_of(
        state.db(),
        names.chain(addresses.iter().map(String::as_str)),
    )?;
    let about_links = match (end_links, ended.len()) {
        (true, 0) => "They had no links that could still work.",
        (true, _) => {
            "Their links from before have ended. If they still need a file, make a new link."
        }
        (false, _) => "Their links from before work again until they expire.",
    };
    let text = format!(
        "{} has let {} back in. {} {about_links}",
        admin.name,
        stop.name,
        match &still {
            Some(other) => format!(
                "Another stop still counts for some or all of them, for {}, by {}.",
                other.name, other.stopped_by
            ),
            None => "Mails, transfers, and folders work as before.".to_string(),
        }
    );
    let mut people = state.db().list_users()?;
    people.retain(|it| {
        let had_links = owners
            .iter()
            .any(|name| name.eq_ignore_ascii_case(&it.username));
        it.is_active
            && it.username != admin.username
            && (user_can_approve(it) || user_can_audit(it) || had_links)
    });
    let subject = "A partner is let back in";
    crate::notices::tell(state, people, "partner.stop.end", subject, text);
    Ok(json!({ "links_ended": ended.len(), "still_stopped_by": still.map(|it| it.name) }))
}
