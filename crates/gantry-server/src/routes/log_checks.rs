//! Regular checks of the log of transfers. Gantry compares every transfer with the audit log, and people
//! look at those that stand out and at some that chance picks. The ISM asks for that every month
//! (ISM-1294 and ISM-0660), and for a look at the rules every three (ISM-1523).

use std::collections::{HashMap, HashSet};

use axum::extract::{Path, State};
use chrono::{DateTime, Duration, Utc};
use gantry_models::{
    ApprovalDecision, CheckedTransfer, LogCheck, LogCheckScope, LoggedTransfer, QuarantineStatus,
    RuleChange, TransferFacts, TransferQuarantineItem,
};
use gantry_store::log_checks::ARRIVALS;
use gantry_store::AuditLogEntry;
use rand::seq::SliceRandom;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::audit_detail::HIDDEN;
use crate::auth::CallerAuth;
use crate::error::{ApiError, ApiResult};
use crate::request::Json;
use crate::response::{ok, ApiJson};
use crate::routes::transfers::caller_can_audit;
use crate::state::AppState;

/// After this many days, the next check is due.
const DAYS_BETWEEN: i64 = 31;
/// One of so many transfers is picked by chance, and at least and at most so many.
const ONE_IN: usize = 10;
const FEWEST: usize = 10;
const MOST: usize = 100;
const MOST_LOOKED_AT: usize = 20_000;
const LONGEST_NOTE: usize = 2_000;
/// Changes to the rules start with one of these in the audit log.
const RULES: &[&str] = &[
    "directional_policy.",
    "gatekeeper_profile.",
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
            let found =
                state
                    .db()
                    .export_audit_logs_ordered(after, Some(&from), None, None, None, 50_000);
            let (entries, has_more) = found?;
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
            let is_rule = RULES.iter().any(|rule| entry.action.starts_with(rule));
            is_rule && entry.ts > from && entry.ts <= to
        };
        let changes = self.entries.iter().filter(is_one);
        let changes = changes.map(|entry| RuleChange {
            at: entry.ts,
            who: entry.actor.clone(),
            action: entry.action.clone(),
            name: entry.target.clone(),
            changes: what_changed(&entry.detail),
        });
        changes.collect()
    }

    /// Transfers that arrived in this time by the audit log, and are not in the record any more.
    fn without_record(
        &self,
        state: &AppState,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> ApiResult<Vec<CheckedTransfer>> {
        let mut missing = Vec::new();
        for entry in &self.entries {
            let is_arrival = ARRIVALS.contains(&entry.action.as_str());
            if !is_arrival || entry.ts <= from || entry.ts > to {
                continue;
            }
            if state.db().get_quarantine_item(&entry.target)?.is_some() {
                continue;
            }
            let file = entry.detail["filename"].as_str().unwrap_or("a file");
            let at = entry.ts.format("%Y-%m-%d %H:%M:%S UTC");
            let who = &entry.actor;
            let problem = format!(
                "The record of this transfer is gone. By the audit log, {who} sent \"{file}\" at {at}"
            );
            let mut found = unjudged(&entry.target, None, vec![problem], Vec::new());
            found.logged = Some(self.logged(state, entry));
            missing.push(found);
        }
        Ok(missing)
    }

    fn logged(&self, state: &AppState, arrival: &AuditLogEntry) -> LoggedTransfer {
        let said = |name: &str| arrival.detail[name].as_str().map(str::to_string);
        let decisions = self
            .about(&arrival.target)
            .filter(|entry| is_decision(entry));
        let deciders = decisions.map(|entry| entry.actor.clone());
        let people = [Some(arrival.actor.clone()), said("sponsor")];
        let mut markings: Vec<String> = [
            "classification",
            "target_classification",
            "highest_detected_marking",
        ]
        .into_iter()
        .filter_map(said)
        .collect();
        if markings.is_empty() {
            markings.push(state.markings().restricted().to_string());
        }
        LoggedTransfer {
            people: people.into_iter().flatten().chain(deciders).collect(),
            markings,
        }
    }
}

/// Written when a mail goes back into the queue after a restore.
pub(crate) const HELD_AFTER_RESTORE: &str = "smtp.gateway.hold_after_restore";

/// Written when somebody puts a rejected transfer back for review.
pub(crate) const REOPENED: &str = "transfer.reopen";

const WAITS_AGAIN: [&str; 2] = [HELD_AFTER_RESTORE, REOPENED];

const DECISIONS: [&str; 2] = ["transfer.review", "transfer.approval_recorded"];

fn is_decision(entry: &AuditLogEntry) -> bool {
    DECISIONS.contains(&entry.action.as_str())
}

/// The settings in an entry about a rule, with what they were and are.
fn what_changed(detail: &Value) -> Vec<String> {
    let text = |value: &Value| match value {
        Value::Null => "nothing".to_string(),
        Value::String(text) => text.clone(),
        value => value.to_string(),
    };
    let changes = detail["changes"].as_object().into_iter().flatten();
    let changes = changes.map(|(name, change)| {
        let (from, to) = (text(&change["from"]), text(&change["to"]));
        if from == HIDDEN || to == HIDDEN {
            return format!("{name} (the audit log leaves out what it says)");
        }
        format!("{name}: {from} → {to}")
    });
    let mut changes: Vec<String> = changes.collect();
    if let Some(left) = detail["more_changes"].as_u64() {
        changes.push(format!("{left} more that the audit log leaves out"));
    }
    changes
}

fn unjudged(
    id: &str,
    transfer: Option<TransferFacts>,
    problems: Vec<String>,
    remarks: Vec<String>,
) -> CheckedTransfer {
    CheckedTransfer {
        id: id.to_string(),
        transfer,
        logged: None,
        problems,
        remarks,
        looked_by: None,
        looked_at: None,
        is_right: None,
        note: String::new(),
    }
}

fn facts(item: &TransferQuarantineItem) -> TransferFacts {
    TransferFacts {
        filename: item.filename.clone(),
        sha256: item.sha256.clone(),
        clean_sha256: item.clean_sha256.clone(),
        submitter: item.submitter.clone(),
        sponsor: item.sponsor.clone(),
        created_at: item.created_at,
        status: item.status,
        policy_name: item.policy_name.clone(),
        source_domain: item.source_domain.clone(),
        target_domain: item.target_domain.clone(),
        classification: item.classification.clone(),
        target_classification: item.target_classification.clone(),
        highest_detected_marking: item.highest_detected_marking.clone(),
        reasons: item.reasons.clone(),
        approvals: item.approvals.clone(),
    }
}

/// Compare a transfer with the audit log and with the rules that always hold. Returns what does not
/// fit, and what is allowed but needs a look.
fn compare(
    state: &AppState,
    item: &TransferQuarantineItem,
    log: &Log,
) -> (Vec<String>, Vec<String>) {
    let own: Vec<&AuditLogEntry> = log.about(&item.id).collect();
    let is_known = !own.is_empty() || log.about(&item.sha256).next().is_some();
    let mut problems = differences(item, &own, is_known);
    let exceptions = item.approvals.iter().filter(|it| it.urgent_override);
    let exception = |it: &ApprovalDecision| {
        format!("{} released it as an exception to the policy", it.reviewer)
    };
    let mut remarks: Vec<String> = exceptions.map(exception).collect();
    let is_released = item.status == QuarantineStatus::ApprovedReleased;
    if let Some(marking) = item
        .highest_detected_marking
        .as_ref()
        .filter(|_| is_released)
    {
        let target = &item.target_classification;
        let fits = state.markings().document_dominates(target, marking);
        if !fits.unwrap_or(false) {
            let text = format!("It is marked {marking}, and went to {target}");
            match remarks.is_empty() {
                true => problems.push(text),
                false => remarks.push(text),
            }
        }
    }
    (problems, remarks)
}

/// What the record of a transfer says, and the audit log does not. Nothing of that can come from Gantry itself.
fn differences(
    item: &TransferQuarantineItem,
    own: &[&AuditLogEntry],
    is_known: bool,
) -> Vec<String> {
    let mut problems = Vec::new();
    let is_released = item.status == QuarantineStatus::ApprovedReleased;
    if is_released && !is_known {
        problems.push("The audit log does not have this transfer".to_string());
    }
    // The last entry about its state has to say that it was released.
    let is_state = |entry: &&&AuditLogEntry| {
        let action = entry.action.as_str();
        entry.target == item.id
            && (ARRIVALS.contains(&action) || is_decision(entry) || WAITS_AGAIN.contains(&action))
    };
    if let Some(last) = own.iter().filter(is_state).max_by_key(|entry| entry.id) {
        if is_released && last.outcome != QuarantineStatus::ApprovedReleased.as_str() {
            problems.push("By the audit log, it is not released".to_string());
        }
    }
    let is_arrival = |entry: &&&AuditLogEntry| ARRIVALS.contains(&entry.action.as_str());
    let arrived = own.iter().filter(is_arrival);
    for entry in arrived {
        // The entry is written right after the record. Another date would move the transfer into another report.
        if (item.created_at - entry.ts).abs() > Duration::hours(1) {
            let day = |at: DateTime<Utc>| at.format("%-d %B %Y, %H:%M UTC").to_string();
            problems.push(format!(
                "It came on {} by the audit log, and on {} by the record",
                day(entry.ts),
                day(item.created_at)
            ));
        }
        let said = |name: &str| entry.detail[name].as_str().unwrap_or_default().to_string();
        if !said("sha256").is_empty() && said("sha256") != item.sha256 {
            problems.push("The audit log has another file for it than the record".to_string());
        }
        let clean = item.clean_sha256.as_deref().unwrap_or_default();
        // It is null if there is no cleaned copy. Older entries do not have it.
        if entry.detail.get("clean_sha256").is_some() && said("clean_sha256") != clean {
            problems.push("What left is another file than the one in the audit log".to_string());
        }
        for (name, what, now) in [
            ("classification", "file", &item.classification),
            (
                "target_classification",
                "destination",
                &item.target_classification,
            ),
        ] {
            let then = said(name);
            if !then.is_empty() && then != *now {
                problems.push(format!(
                    "Marking of the {what}: {then} in the audit log, and {now} in the record now"
                ));
            }
        }
    }

    let approvers = item.distinct_approvers();
    for decision in &item.approvals {
        let who = &decision.reviewer;
        let is_logged = own.iter().any(|entry| {
            is_decision(entry)
                && same(&entry.actor, who)
                && entry.detail["action"]
                    .as_str()
                    .is_none_or(|it| it == decision.action)
                && entry.detail["urgent_override"]
                    .as_bool()
                    .is_none_or(|it| it == decision.urgent_override)
        });
        if !is_logged {
            problems.push(format!("The audit log does not have the decision of {who}"));
        }
    }
    let sponsor = item.sponsor.as_deref().unwrap_or(&item.submitter);
    for who in &approvers {
        if same(who, &item.submitter) || same(who, sponsor) {
            problems.push(format!("{who} approved a transfer of their own"));
        }
    }
    let needed = item.effective_required_approvals() as usize;
    if is_released && !item.reasons.is_empty() && approvers.len() < needed {
        problems.push(format!(
            "It was held, and left with {} of {needed} approvals",
            approvers.len()
        ));
    }
    problems
}

/// The same for a transfer that is about to be handed out. Somebody who can write to the database, and to nothing
/// else, gets no file out with that.
pub(crate) fn what_was_changed(
    state: &AppState,
    item: &TransferQuarantineItem,
) -> ApiResult<Vec<String>> {
    let [submit, mail] = ARRIVALS;
    let [review, vote] = DECISIONS;
    let about = [submit, mail, review, vote, HELD_AFTER_RESTORE, REOPENED];
    let entries = state.db().audit_logs_about(&item.id, &about)?;
    let own: Vec<&AuditLogEntry> = entries.iter().collect();
    let has_state = own
        .iter()
        .any(|entry| ARRIVALS.contains(&entry.action.as_str()) || is_decision(entry));
    // Up to version 0.1.0, what came through a diode was only noted for its channel, with its name and the copy that was
    // accepted.
    let copy = item.clean_sha256.as_ref().unwrap_or(&item.sha256);
    let is_known = has_state
        || match item.submitter.strip_prefix("diode:") {
            Some(channel) => (state.db()).is_accepted_from_diode(channel, &item.filename, copy)?,
            None => false,
        };
    Ok(differences(item, &own, is_known))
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
    /// What people found wrong
    pub not_right: usize,
    /// What does not fit the audit log or the rules
    pub misfits: usize,
    pub has_log_problem: bool,
    pub done_by: Option<String>,
    pub done_at: Option<DateTime<Utc>>,
}

impl From<LogCheck> for CheckInShort {
    fn from(check: LogCheck) -> Self {
        CheckInShort {
            looked_at: check.items.len() - check.left(),
            to_look_at: check.items.len(),
            not_right: check.not_right(),
            misfits: check.misfits(),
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
            let gone = state.db().transfers_without_record(from, now)?;
            let transfers = transfers_in(&state, from, now)?.len() + gone;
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
            "misfits": check.misfits(), "log_problem": check.log_problem,
        }),
    )?;
    if !state.db().add_log_check(&check)? {
        return Err(ApiError::Conflict(
            "Somebody else started a check at the same time".to_string(),
        ));
    }
    ok(whole(&state, &caller, check))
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

    let mut items = log.without_record(state, from, to)?;
    let gone = items.len();
    let mut ordinary = Vec::new();
    for item in &transfers {
        let (problems, remarks) = compare(state, item, &log);
        let stands_out = !problems.is_empty() || !remarks.is_empty();
        let found = unjudged(&item.id, Some(facts(item)), problems, remarks);
        match stands_out {
            true => items.push(found),
            false => ordinary.push(found),
        }
    }
    // What does not fit comes before what is only unusual.
    items.sort_by_key(|item| item.problems.is_empty());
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
        transfers: transfers.len() + gone,
        log_problem,
        rule_changes: log.rule_changes(from, to),
        items,
        done_by: None,
        done_at: None,
        note: String::new(),
    })
}

/// A transfer in a check, as `caller` may see it.
#[derive(Debug, Serialize)]
pub struct ShownTransfer {
    #[serde(flatten)]
    pub found: CheckedTransfer,
    /// Whether it is above the clearance of the caller. Nothing about it is shown then.
    pub is_above: bool,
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

fn is_above(state: &AppState, caller: &CallerAuth, found: &CheckedTransfer) -> bool {
    let transfer = found.transfer.iter().flat_map(|transfer| {
        let detected = transfer.highest_detected_marking.as_ref();
        [&transfer.classification, &transfer.target_classification]
            .into_iter()
            .chain(detected)
    });
    let logged = found.logged.iter().flat_map(|logged| &logged.markings);
    let mut markings = transfer.chain(logged);
    markings.any(|marking| state.ensure_accessible(&caller.user, marking).is_err())
}

/// Why `caller` should not judge a transfer: nobody checks what they did themselves.
fn not_for(state: &AppState, caller: &CallerAuth, found: &CheckedTransfer) -> Option<String> {
    let me = &caller.user.username;
    if is_above(state, caller, found) {
        return Some("It is above your clearance".to_string());
    }
    if let Some(logged) = &found.logged {
        let is_mine = logged.people.iter().any(|who| same(me, who));
        return is_mine.then(|| "You sent it or decided about it".to_string());
    }
    let transfer = found.transfer.as_ref()?;
    let sponsor = transfer.sponsor.as_ref().unwrap_or(&transfer.submitter);
    if same(me, &transfer.submitter) || same(me, sponsor) {
        return Some("You sent it".to_string());
    }
    let mut decisions = transfer.approvals.iter();
    let decided = decisions.any(|decision| same(me, &decision.reviewer));
    decided.then(|| "You decided about it".to_string())
}

fn whole(state: &AppState, caller: &CallerAuth, check: LogCheck) -> WholeCheck {
    let shown = |found: &CheckedTransfer| {
        let is_above = is_above(state, caller, found);
        let not_for_you = not_for(state, caller, found);
        let mut found = found.clone();
        if is_above {
            // What does not fit names markings, and a note can say anything.
            found.transfer = None;
            found.logged = None;
            found.problems.clear();
            found.remarks.clear();
            found.note.clear();
        }
        ShownTransfer {
            found,
            is_above,
            not_for_you,
        }
    };
    WholeCheck {
        items: check.items.iter().map(shown).collect(),
        log_problem: check.log_problem.clone(),
        rule_changes: check.rule_changes.clone(),
        note: check.note.clone(),
        short: check.into(),
    }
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
    let check = state.db().log_check(id.trim())?;
    let check = check.ok_or_else(|| missing(&id))?;
    ok(whole(&state, &caller, check))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Judgement {
    pub transfer_id: String,
    pub is_right: bool,
    #[serde(default)]
    pub note: String,
}

/// `POST /api/v4/log-check/{id}/look`: say whether a transfer went as it should. Whoever said it can
/// change it until the check is finished.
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
    let who = caller.user.username.clone();
    let changed = state.db().change_log_check(id.trim(), |check| {
        let item = check.items.iter_mut().find(|item| item.id == wanted);
        let item = item.ok_or_else(|| {
            ApiError::NotFound("This transfer is not one to look at in this check".to_string())
        })?;
        if let Some(why) = not_for(&state, &caller, item) {
            return Err(ApiError::Forbidden(format!(
                "{why}. Somebody else has to look at this transfer"
            )));
        }
        // Two people can have the same list open.
        let other = item.looked_by.as_ref().filter(|other| !same(other, &who));
        if let Some(other) = other {
            return Err(ApiError::Conflict(format!(
                "{other} has judged this transfer already"
            )));
        }
        if judgement.is_right && !item.problems.is_empty() && note.is_empty() {
            return Err(ApiError::BadRequest(
                "Something does not fit in this transfer. Say why it is right all the same"
                    .to_string(),
            ));
        }
        item.is_right = Some(judgement.is_right);
        item.note.clone_from(&note);
        item.looked_by = Some(who.clone());
        item.looked_at = Some(Utc::now());
        Ok(())
    })?;
    let check = changed.ok_or_else(|| missing(&id))??;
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
    let is_fine = |check: &LogCheck| {
        check.not_right() == 0 && check.misfits() == 0 && check.log_problem.is_none()
    };
    let changed = state.db().change_log_check(id.trim(), |check| {
        let refuse = |why: String| Err(ApiError::Conflict(why));
        match check.left() {
            0 => {}
            1 => return refuse("Nobody has looked at 1 transfer yet".to_string()),
            left => return refuse(format!("Nobody has looked at {left} transfers yet")),
        }
        if said.is_empty() && !is_fine(check) {
            return refuse("Say what you do about what was wrong".to_string());
        }
        if said.is_empty() && !check.rule_changes.is_empty() {
            return refuse("Say whether the changes to the rules were right".to_string());
        }
        check.done_by = Some(who.clone());
        check.done_at = Some(Utc::now());
        check.note.clone_from(&said);
        Ok(())
    })?;
    let check = changed.ok_or_else(|| missing(&id))??;
    state.db().append_audit_log(
        &who,
        "log_check.finish",
        &check.id,
        if is_fine(&check) { "right" } else { "wrong" },
        json!({
            "transfers": check.transfers, "looked_at": check.items.len(),
            "not_right": check.not_right(), "misfits": check.misfits(), "note": said,
        }),
    )?;
    ok(whole(&state, &caller, check))
}

/// `GET /api/v4/log-check/{id}/report`: the check with the signature of this Gantry, for whoever asks
/// for proof later.
pub async fn report(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    auditor(&caller)?;
    let check = state.db().log_check(id.trim())?;
    let check = check.ok_or_else(|| missing(&id))?;
    if check.done_at.is_none() {
        return Err(ApiError::Conflict(
            "This check is not finished yet".to_string(),
        ));
    }
    // Without a part of it, the signature would not fit.
    let mut items = check.items.iter();
    if items.any(|item| is_above(&state, &caller, item)) {
        return Err(ApiError::Forbidden(
            "This report has transfers that are above your clearance".to_string(),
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
