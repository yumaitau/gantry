//! Regular checks of the log of transfers. Gantry compares every transfer with the audit log, and people
//! look at those that stand out and at some that chance picks. The ISM asks for that every month
//! (ISM-1294 and ISM-0660), and for a look at the rules every three (ISM-1523).

use std::collections::{HashMap, HashSet};

use axum::extract::{Path, State};
use chrono::{DateTime, Duration, Utc};
use gantry_models::{
    CheckedTransfer, LogCheck, LogCheckScope, QuarantineStatus, RuleChange, TransferQuarantineItem,
};
use gantry_store::AuditLogEntry;
use rand::seq::SliceRandom;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::auth::CallerAuth;
use crate::error::{ApiError, ApiResult};
use crate::request::Json;
use crate::response::{ok, ApiJson};
use crate::routes::transfers::{caller_can_audit, can_see_transfer};
use crate::state::AppState;

/// After this many days, the next check is due.
const DAYS_BETWEEN: i64 = 31;
/// One of so many transfers is picked by chance, and at least and at most so many.
const ONE_IN: usize = 10;
const FEWEST: usize = 10;
const MOST: usize = 100;
const MOST_LOOKED_AT: usize = 20_000;
const LONGEST_NOTE: usize = 2_000;
const RULES: &[&str] = &[
    "directional_policy.",
    "gatekeeper",
    "cdr.policy.",
    "dlp_policy.",
];

fn auditor(caller: &CallerAuth) -> ApiResult<()> {
    match caller_can_audit(caller) {
        true => Ok(()),
        false => Err(ApiError::Forbidden(
            "Only auditors and administrators can check the log of transfers".to_string(),
        )),
    }
}

fn note(text: &str) -> ApiResult<String> {
    let text = text.trim();
    match text.chars().count() <= LONGEST_NOTE {
        true => Ok(text.to_string()),
        false => Err(ApiError::BadRequest(format!(
            "A note may have at most {LONGEST_NOTE} characters"
        ))),
    }
}

fn same(one: &str, other: &str) -> bool {
    one.trim().eq_ignore_ascii_case(other.trim())
}

/// What the audit log says, by the transfers and files that its entries name.
#[derive(Default)]
struct Log {
    entries: Vec<AuditLogEntry>,
    about: HashMap<String, Vec<usize>>,
}

impl Log {
    /// Everything from `from` on.
    fn read(state: &AppState, from: DateTime<Utc>) -> ApiResult<Self> {
        let mut log = Log::default();
        let from = from.to_rfc3339();
        let mut after = 0;
        loop {
            let (entries, has_more) =
                state
                    .db()
                    .export_audit_logs_ordered(after, Some(&from), None, None, 50_000)?;
            for entry in entries {
                after = entry.id;
                let names = ["transfer_id", "quarantine_id", "sha256", "payload_sha256"];
                let named = names.iter().filter_map(|name| entry.detail[name].as_str());
                let named: HashSet<&str> = named.chain([entry.target.as_str()]).collect();
                for name in named.into_iter().filter(|name| !name.is_empty()) {
                    let number = log.entries.len();
                    log.about.entry(name.to_string()).or_default().push(number);
                }
                log.entries.push(entry);
            }
            if !has_more {
                return Ok(log);
            }
        }
    }

    fn about(&self, name: &str) -> impl Iterator<Item = &AuditLogEntry> {
        let numbers = self.about.get(name).into_iter().flatten();
        numbers.map(|number| &self.entries[*number])
    }

    fn rule_changes(&self, from: DateTime<Utc>, to: DateTime<Utc>) -> Vec<RuleChange> {
        let is_one = |entry: &&AuditLogEntry| {
            entry.ts > from
                && entry.ts <= to
                && RULES.iter().any(|rule| entry.action.starts_with(rule))
        };
        let changes = self.entries.iter().filter(is_one);
        let changes = changes.map(|entry| RuleChange {
            at: entry.ts,
            who: entry.actor.clone(),
            action: entry.action.clone(),
            name: entry.target.clone(),
        });
        changes.collect()
    }
}

/// Compare a transfer with the audit log and with the rules that always hold. Returns what does not
/// fit, and what is allowed but needs a look.
fn compare(
    state: &AppState,
    item: &TransferQuarantineItem,
    log: &Log,
) -> (Vec<String>, Vec<String>) {
    let (mut problems, mut remarks) = (Vec::new(), Vec::new());
    let is_released = item.status == QuarantineStatus::ApprovedReleased;
    let own: Vec<&AuditLogEntry> = log.about(&item.id).collect();
    let is_known = !own.is_empty() || log.about(&item.sha256).next().is_some();
    if is_released && !is_known {
        problems.push("The audit log does not have this transfer".to_string());
    }
    for entry in own.iter().filter(|entry| entry.action == "transfer.submit") {
        let said = |name: &str| entry.detail[name].as_str().unwrap_or_default().to_string();
        if !said("sha256").is_empty() && said("sha256") != item.sha256 {
            problems.push("The audit log has another file for it than the record".to_string());
        }
        let clean = item.clean_sha256.as_deref().unwrap_or_default();
        if !entry.detail["clean_sha256"].is_null() && said("clean_sha256") != clean {
            problems.push("What left is another file than the one in the audit log".to_string());
        }
        for (name, now) in [
            ("classification", &item.classification),
            ("target_classification", &item.target_classification),
        ] {
            if !said(name).is_empty() && said(name) != *now {
                problems.push(format!(
                    "The audit log says {}, and the record {now}",
                    said(name)
                ));
            }
        }
    }

    let approvers = item.distinct_approvers();
    for decision in &item.approvals {
        let who = &decision.reviewer;
        let is_logged = own.iter().any(|entry| {
            matches!(
                entry.action.as_str(),
                "transfer.review" | "transfer.approval_recorded"
            ) && same(&entry.actor, who)
        });
        if !is_logged {
            problems.push(format!("The audit log does not have the decision of {who}"));
        }
        if decision.urgent_override {
            remarks.push(format!(
                "{who} released it as an exception: {}",
                decision.justification.trim()
            ));
        }
    }
    for who in &approvers {
        let sent = same(who, &item.submitter);
        if sent
            || item
                .sponsor
                .as_deref()
                .is_some_and(|sponsor| same(sponsor, who))
        {
            problems.push(format!("{who} approved a transfer of their own"));
        }
    }
    if !is_released {
        return (problems, remarks);
    }
    let needed = item.effective_required_approvals() as usize;
    if !item.reasons.is_empty() && approvers.len() < needed {
        problems.push(format!(
            "It was held, and left with {} of {needed} approvals",
            approvers.len()
        ));
    }
    if let Some(marking) = &item.highest_detected_marking {
        let fits = state
            .markings()
            .document_dominates(&item.target_classification, marking);
        if !fits.unwrap_or(false) {
            let text = format!(
                "It is marked {marking}, and went to {}",
                item.target_classification
            );
            match remarks.is_empty() {
                true => problems.push(text),
                false => remarks.push(text),
            }
        }
    }
    (problems, remarks)
}

/// What the page needs to know about a check in a list.
#[derive(Debug, Serialize)]
pub struct CheckInShort {
    pub id: String,
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    pub scope: LogCheckScope,
    pub started_by: String,
    pub started_at: DateTime<Utc>,
    pub transfers: usize,
    pub looked_at: usize,
    pub to_look_at: usize,
    pub wrong: usize,
    pub has_log_problem: bool,
    pub done_by: Option<String>,
    pub done_at: Option<DateTime<Utc>>,
}

impl From<LogCheck> for CheckInShort {
    fn from(check: LogCheck) -> Self {
        CheckInShort {
            looked_at: check.items.len() - check.left(),
            to_look_at: check.items.len(),
            wrong: check.wrong(),
            has_log_problem: check.log_problem.is_some(),
            id: check.id,
            from: check.from,
            to: check.to,
            scope: check.scope,
            started_by: check.started_by,
            started_at: check.started_at,
            transfers: check.transfers,
            done_by: check.done_by,
            done_at: check.done_at,
        }
    }
}

/// Transfers that no check was about yet.
#[derive(Debug, Serialize)]
pub struct NotChecked {
    pub from: DateTime<Utc>,
    pub transfers: usize,
    pub due_at: DateTime<Utc>,
    pub is_due: bool,
}

/// Where the next check starts: at the end of the last one, or before the first transfer.
fn next_start(state: &AppState, checks: &[LogCheck]) -> ApiResult<Option<DateTime<Utc>>> {
    if let Some(last) = checks.first() {
        return Ok(Some(last.to));
    }
    let first = state.db().first_transfer_at()?;
    Ok(first.map(|first| first - Duration::milliseconds(1)))
}

fn transfers_in(
    state: &AppState,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> ApiResult<Vec<TransferQuarantineItem>> {
    let after = from + Duration::nanoseconds(1);
    let items = state
        .db()
        .quarantine_items_in_period(Some(after), Some(to))?;
    Ok(items)
}

/// `GET /api/v4/log-check`: the checks so far, and what waits for the next one.
pub async fn list(State(state): State<AppState>, caller: CallerAuth) -> ApiResult<ApiJson<Value>> {
    auditor(&caller)?;
    let checks = state.db().log_checks()?;
    let waiting = match next_start(&state, &checks)? {
        None => None,
        Some(from) => {
            let now = Utc::now();
            let due_at = from + Duration::days(DAYS_BETWEEN);
            let transfers = transfers_in(&state, from, now)?.len();
            Some(NotChecked {
                from,
                transfers,
                due_at,
                is_due: transfers > 0 && due_at <= now,
            })
        }
    };
    let checks: Vec<CheckInShort> = checks.into_iter().map(CheckInShort::from).collect();
    ok(json!({ "checks": checks, "not_checked": waiting }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Start {
    pub scope: LogCheckScope,
}

/// `POST /api/v4/log-check`: start a check of all transfers since the last one.
pub async fn start(
    State(state): State<AppState>,
    caller: CallerAuth,
    Json(Start { scope }): Json<Start>,
) -> ApiResult<ApiJson<WholeCheck>> {
    auditor(&caller)?;
    let checks = state.db().log_checks()?;
    if checks.first().is_some_and(|check| check.done_at.is_none()) {
        return Err(ApiError::Conflict(
            "There is a check that is not finished yet".to_string(),
        ));
    }
    let to = Utc::now();
    let nothing = || ApiError::Conflict("There is no transfer that was not checked".to_string());
    let from = next_start(&state, &checks)?.ok_or_else(nothing)?;
    let (reader, who) = (state.clone(), caller.user.username.clone());
    let made = tokio::task::spawn_blocking(move || make(&reader, who, scope, from, to));
    let failed = |e| ApiError::Internal(format!("The log could not be compared: {e}"));
    let check = made.await.map_err(failed)??;
    if check.transfers == 0 {
        return Err(nothing());
    }
    state.db().append_audit_log(
        &caller.user.username,
        "log_check.start",
        &check.id,
        "success",
        json!({
            "from": check.from, "to": check.to, "scope": check.scope,
            "transfers": check.transfers, "to_look_at": check.items.len(),
            "problems": check.wrong(), "log_problem": check.log_problem,
        }),
    )?;
    if !state.db().add_log_check(&check)? {
        return Err(ApiError::Conflict(
            "Somebody else started a check at the same time".to_string(),
        ));
    }
    ok(whole(&state, &caller, check)?)
}

fn make(
    state: &AppState,
    who: String,
    scope: LogCheckScope,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> ApiResult<LogCheck> {
    // A transfer gets its time a moment before it is stored, and would be in no check otherwise.
    std::thread::sleep(std::time::Duration::from_secs(1));
    let transfers = transfers_in(state, from, to)?;
    // One that was sent before this time can have been decided in it.
    let oldest = transfers.iter().map(|item| item.created_at).min();
    let log = Log::read(state, oldest.map_or(from, |oldest| oldest.min(from)))?;
    let chain = state.db().verify_audit_chain()?;
    let lost = state.db().audit_write_failures();
    let log_problem = match chain.valid {
        false => Some(
            chain
                .error
                .unwrap_or_else(|| "The audit log was changed".to_string()),
        ),
        true if lost > 0 => Some(format!(
            "{lost} entries of the audit log could not be written"
        )),
        true => None,
    };

    let mut items = Vec::new();
    let mut ordinary = Vec::new();
    for item in &transfers {
        let (problems, remarks) = compare(state, item, &log);
        let stands_out = !problems.is_empty() || !remarks.is_empty();
        let found = CheckedTransfer {
            id: item.id.clone(),
            problems,
            remarks,
            looked_by: None,
            looked_at: None,
            is_right: None,
            note: String::new(),
        };
        match stands_out {
            true => items.push(found),
            false => ordinary.push(found),
        }
    }
    if scope == LogCheckScope::Some {
        let wanted = ordinary.len().div_ceil(ONE_IN).clamp(FEWEST, MOST);
        ordinary.shuffle(&mut rand::rng());
        ordinary.truncate(wanted);
    }
    items.extend(ordinary);
    if items.len() > MOST_LOOKED_AT {
        return Err(ApiError::BadRequest(format!(
            "There are {} transfers to look at, and a check can have {MOST_LOOKED_AT}. Look at some of \
             them instead of all",
            items.len()
        )));
    }
    Ok(LogCheck {
        id: format!("lc-{}", &Uuid::new_v4().simple().to_string()[..12]),
        from,
        to,
        scope,
        started_by: who,
        started_at: Utc::now(),
        transfers: transfers.len(),
        log_problem,
        rule_changes: log.rule_changes(from, to),
        items,
        done_by: None,
        done_at: None,
        note: String::new(),
    })
}

/// A transfer in a check, with what somebody has to know to judge it.
#[derive(Debug, Serialize)]
pub struct ShownTransfer {
    #[serde(flatten)]
    pub found: CheckedTransfer,
    /// `None` if it is above the clearance of the caller, or is gone
    pub transfer: Option<Value>,
    /// Why the caller cannot judge it
    pub not_for_you: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct WholeCheck {
    #[serde(flatten)]
    pub short: CheckInShort,
    pub log_problem: Option<String>,
    pub rule_changes: Vec<RuleChange>,
    pub note: String,
    pub items: Vec<ShownTransfer>,
}

/// Why `caller` should not judge a transfer: nobody checks what they did themselves.
fn not_for(state: &AppState, caller: &CallerAuth, item: &TransferQuarantineItem) -> Option<String> {
    let me = &caller.user.username;
    if !can_see_transfer(state, caller, item) {
        return Some("It is above your clearance".to_string());
    }
    if same(me, &item.submitter) || item.sponsor.as_deref().is_some_and(|who| same(me, who)) {
        return Some("You sent it".to_string());
    }
    let decided = item
        .approvals
        .iter()
        .any(|decision| same(me, &decision.reviewer));
    decided.then(|| "You decided about it".to_string())
}

fn whole(state: &AppState, caller: &CallerAuth, check: LogCheck) -> ApiResult<WholeCheck> {
    let mut items = Vec::new();
    for found in &check.items {
        let item = state.db().get_quarantine_item(&found.id)?;
        let not_for_you = match &item {
            Some(item) => not_for(state, caller, item),
            None => None,
        };
        let shown = item.filter(|item| can_see_transfer(state, caller, item));
        let transfer = shown.map(|item| {
            json!({
                "filename": item.filename, "submitter": item.submitter, "created_at": item.created_at,
                "status": item.status, "policy_name": item.policy_name,
                "source_domain": item.source_domain, "target_domain": item.target_domain,
                "classification": item.classification,
                "target_classification": item.target_classification,
                "highest_detected_marking": item.highest_detected_marking,
                "reasons": item.reasons, "approvals": item.approvals,
            })
        });
        items.push(ShownTransfer {
            found: found.clone(),
            transfer,
            not_for_you,
        });
    }
    Ok(WholeCheck {
        log_problem: check.log_problem.clone(),
        rule_changes: check.rule_changes.clone(),
        note: check.note.clone(),
        items,
        short: check.into(),
    })
}

fn missing(id: &str) -> ApiError {
    ApiError::NotFound(format!("Check '{}' not found", id.trim()))
}

/// `GET /api/v4/log-check/{id}`
pub async fn get_check(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<WholeCheck>> {
    auditor(&caller)?;
    let check = state
        .db()
        .log_check(id.trim())?
        .ok_or_else(|| missing(&id))?;
    ok(whole(&state, &caller, check)?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Judgement {
    pub transfer_id: String,
    pub is_right: bool,
    #[serde(default)]
    pub note: String,
}

/// `POST /api/v4/log-check/{id}/look`: say whether a transfer went as it should.
pub async fn look(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(id): Path<String>,
    Json(judgement): Json<Judgement>,
) -> ApiResult<ApiJson<CheckedTransfer>> {
    auditor(&caller)?;
    let note = note(&judgement.note)?;
    if !judgement.is_right && note.is_empty() {
        return Err(ApiError::BadRequest("Say what is not right".to_string()));
    }
    let wanted = judgement.transfer_id.trim();
    let transfer = state.db().get_quarantine_item(wanted)?;
    if let Some(why) = transfer.and_then(|item| not_for(&state, &caller, &item)) {
        return Err(ApiError::Forbidden(format!(
            "{why}. Somebody else has to look at this transfer"
        )));
    }
    let who = caller.user.username.clone();
    let changed = state.db().change_log_check(id.trim(), |check| {
        let item = check.items.iter_mut().find(|item| item.id == wanted);
        let item = item.ok_or("This transfer is not one to look at in this check")?;
        item.is_right = Some(judgement.is_right);
        item.note.clone_from(&note);
        item.looked_by = Some(who.clone());
        item.looked_at = Some(Utc::now());
        Ok::<_, &str>(())
    })?;
    let changed = changed.ok_or_else(|| missing(&id))?;
    let check = changed.map_err(|why| ApiError::NotFound(why.to_string()))?;
    state.db().append_audit_log(
        &who,
        "log_check.look",
        wanted,
        if judgement.is_right { "right" } else { "wrong" },
        json!({ "check": check.id, "note": note }),
    )?;
    let item = check.items.into_iter().find(|item| item.id == wanted);
    ok(item.ok_or_else(|| missing(&id))?)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finish {
    #[serde(default)]
    pub note: String,
}

/// `POST /api/v4/log-check/{id}/finish`: sign the check off, once somebody looked at every transfer.
pub async fn finish(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(id): Path<String>,
    Json(Finish { note: said }): Json<Finish>,
) -> ApiResult<ApiJson<WholeCheck>> {
    auditor(&caller)?;
    let said = note(&said)?;
    let who = caller.user.username.clone();
    let changed = state.db().change_log_check(id.trim(), |check| {
        if check.left() > 0 {
            return Err(format!(
                "Nobody has looked at {} transfers yet",
                check.left()
            ));
        }
        if said.is_empty() && (check.wrong() > 0 || check.log_problem.is_some()) {
            return Err("Say what you do about what was wrong".to_string());
        }
        check.done_by = Some(who.clone());
        check.done_at = Some(Utc::now());
        check.note.clone_from(&said);
        Ok(())
    })?;
    let check = changed
        .ok_or_else(|| missing(&id))?
        .map_err(ApiError::Conflict)?;
    state.db().append_audit_log(
        &who,
        "log_check.finish",
        &check.id,
        if check.wrong() == 0 { "right" } else { "wrong" },
        json!({ "transfers": check.transfers, "looked_at": check.items.len(), "wrong": check.wrong(), "note": said }),
    )?;
    ok(whole(&state, &caller, check)?)
}

/// `GET /api/v4/log-check/{id}/report`: the check with the signature of this Gantry, for whoever asks
/// for proof later.
pub async fn report(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    auditor(&caller)?;
    let check = state
        .db()
        .log_check(id.trim())?
        .ok_or_else(|| missing(&id))?;
    if check.done_at.is_none() {
        return Err(ApiError::Conflict(
            "This check is not finished yet".to_string(),
        ));
    }
    let payload = serde_json::to_string_pretty(&json!({
        "report_type": "transfer_log_check",
        "ism_controls": ["ISM-1294", "ISM-0660", "ISM-1523"],
        "check": check,
    }))?;
    let key = &state.signing_key;
    ok(json!({
        "payload": payload,
        "signature": {
            "algorithm": "Ed25519",
            "key_id": key.key_id(),
            "public_key_pem": key.public_key_pem(),
            "signature_b64": key.sign_bytes(payload.as_bytes()),
        },
    }))
}
