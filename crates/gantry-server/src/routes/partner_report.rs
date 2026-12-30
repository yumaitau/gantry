//! What went out to a partner, and everything that somebody has to show about it: one line for each file and link, put
//! together from the transfers and from the audit log.

use std::collections::{HashMap, HashSet};

use axum::extract::{Query, State};
use chrono::{DateTime, Utc};
use gantry_models::{
    ApprovalDecision, MailDeliveryState, QuarantineStatus, TransferQuarantineItem, User,
};
use gantry_store::AuditLogEntry;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::log_checks::what_was_changed;
use super::system::{csv_escape_field, AuditReader};
use super::transfers::{is_cleared_for, is_public};
use crate::error::{ApiError, ApiResult};
use crate::response::{ok, ApiJson};
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct ReportQuery {
    /// A part of the name of the partner. Everybody without it.
    #[serde(default)]
    pub partner: Option<String>,
    /// When the files were sent, decided about, shared, or downloaded, with the time zone.
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    /// `json` or `csv`
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub sign: bool,
}

/// A link that somebody made for the partner, and what became of it.
#[derive(Debug, Clone, Serialize)]
struct Link {
    id: String,
    partner: String,
    made_by: String,
    made_at: DateTime<Utc>,
    /// Downloads to the end.
    taken_at: Vec<DateTime<Utc>>,
    broke_off_at: Vec<DateTime<Utc>>,
    /// Which transfer it rests on. A file with the lowest marking needs none.
    #[serde(skip)]
    transfer: Option<String>,
    #[serde(skip)]
    sha256: String,
    #[serde(skip)]
    filename: String,
    #[serde(skip)]
    marking: String,
}

#[derive(Debug, Serialize)]
struct Decision {
    who: String,
    action: String,
    at: DateTime<Utc>,
    why: String,
    /// When they had read the content to its end.
    read_at: Option<DateTime<Utc>>,
    /// Somebody put the transfer back for review after this, so it does not count any more.
    is_over: bool,
}

#[derive(Debug, Serialize)]
struct Line {
    sent_at: DateTime<Utc>,
    file: String,
    /// Its name when it left, if cleaning made another kind of file of it.
    left_as: Option<String>,
    transfer_id: Option<String>,
    sent_by: String,
    purpose: Option<String>,
    from: String,
    to: String,
    marking: String,
    /// The marking that the partner sees.
    released_as: String,
    outcome: &'static str,
    released_at: Option<DateTime<Utc>>,
    /// Nobody decided: the policy lets such files go.
    released_by_policy: bool,
    decisions: Vec<Decision>,
    links: Vec<Link>,
    sha256: String,
    sha256_of_copy: Option<String>,
    /// What the search for sensitive data said, if it found any. It says so too if the rules let that go.
    sensitive_data: Option<String>,
    /// What does not fit the audit log. It is empty if all does.
    misfits: Vec<String>,
}

/// `GET /api/v4/transfer/report`: what was sent to a partner in a period, who decided about it and why, and whether the
/// partner took it. For auditors and administrators.
pub async fn report(
    State(state): State<AppState>,
    AuditReader(reader): AuditReader,
    Query(query): Query<ReportQuery>,
) -> ApiResult<ApiJson<Value>> {
    let format = query
        .format
        .as_deref()
        .unwrap_or("json")
        .to_ascii_lowercase();
    if !["json", "csv"].contains(&format.as_str()) {
        let message = "Invalid 'format'; expected 'json' or 'csv'";
        return Err(ApiError::BadRequest(message.to_string()));
    }
    if query.from > query.to {
        return Err(ApiError::BadRequest(
            "The first day is after the last one".to_string(),
        ));
    }
    let partner = query
        .partner
        .as_deref()
        .map(str::trim)
        .unwrap_or_default()
        .to_string();
    let (from, to, name) = (query.from, query.to, partner.clone());
    let (lines, above_clearance) = {
        let (state, reader) = (state.clone(), reader.clone());
        tokio::task::spawn_blocking(move || lines(&state, &reader, &name, from, to))
            .await
            .map_err(|e| ApiError::Internal(format!("The report failed: {e}")))??
    };
    let total = lines.len();
    let (content_type, payload) = match format.as_str() {
        "csv" => ("text/csv", in_csv(&lines)),
        _ => {
            let report = json!({
                "report_type": "partner_report", "partner": partner, "from": from, "to": to,
                "generated_at": Utc::now(), "generated_by": reader.username,
                "gantry_version": env!("CARGO_PKG_VERSION"), "above_clearance": above_clearance,
                "lines": lines,
            });
            ("application/json", serde_json::to_string(&report)?)
        }
    };
    let signature = query.sign.then(|| {
        json!({
            "algorithm": "Ed25519",
            "key_id": state.signing_key.key_id(),
            "public_key_pem": state.signing_key.public_key_pem(),
            "signature_b64": state.signing_key.sign_bytes(payload.as_bytes()),
        })
    });
    let _ = state.db().append_audit_log(
        &reader.username,
        "transfer.report.partner",
        if partner.is_empty() {
            "everybody"
        } else {
            &partner
        },
        "success",
        json!({ "from": from, "to": to, "format": format, "signed": query.sign, "lines": total,
            "above_clearance": above_clearance }),
    );
    ok(json!({
        "format": format, "content_type": content_type, "total": total,
        "above_clearance": above_clearance, "payload": payload, "signature": signature,
    }))
}

/// The lines that the reader is cleared for, and how many others there are.
fn lines(
    state: &AppState,
    reader: &User,
    partner: &str,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> ApiResult<(Vec<Line>, usize)> {
    let partner = partner.to_lowercase();
    let is_theirs = |name: &str| name.to_lowercase().contains(&partner);
    let period = from..=to;
    let mut links = links(state)?;
    // A file can have been sent and approved long before somebody shared it, or before the partner took it.
    let has_news = |it: &Link| {
        let mut times = [&it.made_at].into_iter().chain(&it.taken_at);
        times.any(|at| period.contains(at))
    };
    let mut items = state
        .db()
        .quarantine_items_in_period(Some(from), Some(to))?;
    // One without a transfer belongs to the last time before it that the file was sent to a place like that. A transfer
    // to a higher place has nothing to do with it.
    let last_transfer = |link: &Link| -> ApiResult<Option<String>> {
        let sent = state.db().quarantine_items_for_file(&link.sha256)?;
        let before = sent
            .into_iter()
            .filter(|it| it.created_at <= link.made_at && is_public(state, it));
        Ok(before.max_by_key(|it| it.created_at).map(|it| it.id))
    };
    let mut known: HashSet<String> = items.iter().map(|it| it.id.clone()).collect();
    for link in links.iter_mut().filter(|it| has_news(it)) {
        if link.transfer.is_none() {
            link.transfer = last_transfer(link)?;
        }
        let Some(id) = link.transfer.as_ref().filter(|id| !known.contains(*id)) else {
            continue;
        };
        if let Some(item) = state.db().get_quarantine_item(id)? {
            known.insert(id.clone());
            items.push(item);
        }
    }
    // The other links to these files are a part of what happened to them.
    let files = items
        .iter()
        .flat_map(|it| [Some(&it.sha256), it.clean_sha256.as_ref()]);
    let files: HashSet<String> = files.flatten().cloned().collect();
    for link in links.iter_mut().filter(|it| !has_news(it)) {
        if link.transfer.is_none() && files.contains(&link.sha256) {
            link.transfer = last_transfer(link)?;
        }
    }
    let mut links_of: HashMap<&str, Vec<&Link>> = HashMap::new();
    for link in &links {
        if let Some(id) = &link.transfer {
            links_of.entry(id).or_default().push(link);
        }
    }
    let connectors = state.db().list_transfer_connectors()?.into_iter();
    let names_of_connectors: HashMap<_, _> = connectors.map(|it| (it.id, it.name)).collect();
    let mut lines = Vec::new();
    let mut above = 0;
    for item in &items {
        // A folder or a server for a partner has their name, and not always the domain.
        let connector = item
            .submitter
            .strip_prefix("connector:")
            .unwrap_or_default();
        let name = names_of_connectors.get(connector);
        let is_for_them = is_theirs(&item.target_domain)
            || (!connector.is_empty() && is_theirs(connector))
            || name.is_some_and(|it| is_theirs(it));
        let mut own = links_of.remove(item.id.as_str()).unwrap_or_default();
        own.retain(|it| is_for_them || is_theirs(&it.partner));
        if !is_for_them && own.is_empty() {
            continue;
        }
        if !is_cleared_for(state, reader, item) {
            above += 1;
            continue;
        }
        lines.push(line(state, item, own.into_iter().cloned().collect())?);
    }
    for link in &links {
        // Its transfer is gone, or there never was one.
        let is_alone = !link.transfer.as_ref().is_some_and(|id| known.contains(id));
        if is_alone && has_news(link) && is_theirs(&link.partner) {
            if state.ensure_accessible(reader, &link.marking).is_err() {
                above += 1;
                continue;
            }
            lines.push(Line {
                sent_at: link.made_at,
                file: link.filename.clone(),
                left_as: None,
                transfer_id: None,
                sent_by: link.made_by.clone(),
                purpose: None,
                from: String::new(),
                to: link.partner.clone(),
                marking: link.marking.clone(),
                released_as: link.marking.clone(),
                outcome: "Shared without a transfer",
                released_at: Some(link.made_at),
                released_by_policy: true,
                decisions: Vec::new(),
                links: vec![link.clone()],
                sha256: link.sha256.clone(),
                sha256_of_copy: None,
                sensitive_data: None,
                misfits: Vec::new(),
            });
        }
    }
    lines.sort_by_key(|it| it.sent_at);
    Ok((lines, above))
}

/// All links to files, from the audit log: old ones are deleted from the list of links.
fn links(state: &AppState) -> ApiResult<Vec<Link>> {
    let mut downloads: HashMap<String, Vec<AuditLogEntry>> = HashMap::new();
    for entry in state
        .db()
        .audit_logs_since("share.external_download", None)?
    {
        downloads
            .entry(entry.target.clone())
            .or_default()
            .push(entry);
    }
    let text = |value: &Value| value.as_str().unwrap_or_default().to_string();
    let mut links = Vec::new();
    for entry in state.db().audit_logs_since("share.create", None)? {
        // Links for sending in have no file.
        if entry.outcome != "success" || !entry.detail["sha256"].is_string() {
            continue;
        }
        let (mut taken_at, mut broke_off_at) = (Vec::new(), Vec::new());
        for download in downloads.remove(&entry.target).unwrap_or_default() {
            match download.outcome.as_str() {
                "success" => taken_at.push(download.ts),
                // This is about the one that began before it.
                "broken_off" => {
                    taken_at.pop();
                    broke_off_at.push(download.ts);
                }
                _ => {}
            }
        }
        links.push(Link {
            partner: text(&entry.detail["entity_name"]),
            made_by: entry.actor,
            made_at: entry.ts,
            taken_at,
            broke_off_at,
            transfer: entry.detail["quarantine_id"].as_str().map(str::to_string),
            sha256: text(&entry.detail["sha256"]),
            filename: text(&entry.detail["filename"]),
            marking: text(&entry.detail["classification"]),
            id: entry.target,
        });
    }
    Ok(links)
}

fn line(state: &AppState, item: &TransferQuarantineItem, links: Vec<Link>) -> ApiResult<Line> {
    let last = item.approvals.last().map(|it| it.action.as_str());
    let approvals = item.approvals.iter().filter(|it| it.action == "approve");
    let approved_at = approvals.map(|it| it.decided_at).max();
    let has_enough = item.distinct_approvers().len() as u32 >= item.effective_required_approvals();
    // Of two approvals, one releases nothing.
    let was_approved = item.status == QuarantineStatus::ApprovedReleased || has_enough;
    let approved_at = approved_at.filter(|_| was_approved && last != Some("call_off"));
    let could_go = match item.status {
        QuarantineStatus::ApprovedReleased | QuarantineStatus::Expired => true,
        QuarantineStatus::Rejected => last == Some("withdraw"),
        _ => false,
    };
    let by_policy = could_go
        && item.approvals.iter().all(|it| it.action != "approve")
        && item.reasons.is_empty();
    let delivery = item
        .mail
        .as_ref()
        .map(|it| it.delivery.as_ref().map(|it| it.state));
    let outcome = match item.status {
        QuarantineStatus::PendingReview => "Waits for a decision",
        QuarantineStatus::ApprovedReleased => match delivery {
            None => "Released",
            Some(Some(MailDeliveryState::Delivered)) => "Delivered",
            Some(Some(MailDeliveryState::HeldAgain)) => {
                "Approved, but another part of the mail was held"
            }
            Some(Some(MailDeliveryState::Failed)) => "Approved, but not delivered",
            Some(Some(MailDeliveryState::Waiting) | None) => "Approved, waits for the mail server",
        },
        QuarantineStatus::Rejected if last == Some("withdraw") => "Taken back",
        QuarantineStatus::Rejected if last == Some("call_off") => "Called off",
        QuarantineStatus::Rejected => "Rejected",
        QuarantineStatus::Remediated => "Remediated",
        QuarantineStatus::Expired if approved_at.is_some() || by_policy => "Release has ended",
        QuarantineStatus::Expired => "Expired without a decision",
    };
    let decision = |it: &ApprovalDecision, is_over| Decision {
        who: it.reviewer.clone(),
        action: it.action.clone(),
        at: it.decided_at,
        why: it.justification.clone(),
        read_at: it.looked_at,
        is_over,
    };
    let earlier = item.earlier_decisions.iter().map(|it| decision(it, true));
    let decisions = earlier.chain(item.approvals.iter().map(|it| decision(it, false)));
    Ok(Line {
        sent_at: item.created_at,
        file: item.filename.clone(),
        left_as: item.clean_filename.clone(),
        transfer_id: Some(item.id.clone()),
        sent_by: item.submitter.clone(),
        purpose: item.retention_purpose.clone(),
        from: item.source_domain.clone(),
        to: item.target_domain.clone(),
        marking: item.classification.clone(),
        released_as: item.target_classification.clone(),
        outcome,
        released_at: approved_at.or_else(|| by_policy.then_some(item.created_at)),
        released_by_policy: by_policy,
        decisions: decisions.collect(),
        links,
        sha256: item.sha256.clone(),
        sha256_of_copy: item.clean_sha256.clone(),
        sensitive_data: sensitive_data(&item.gatekeeper_summary),
        misfits: what_was_changed(state, item)?,
    })
}

/// What the search for sensitive data said, if it found any.
fn sensitive_data(summary: &Value) -> Option<String> {
    let mut stages = summary["stages"].as_array()?.iter();
    let looked = stages.find(|it| it["stage"] == "proactive_dlp")?;
    let is_clean = matches!(looked["status"].as_str(), Some("pass" | "skipped") | None);
    let said = looked["detail"].as_str().filter(|_| !is_clean)?;
    Some(said.to_string())
}

/// One row for each link, and one for a file without any. Times are in UTC.
fn in_csv(lines: &[Line]) -> String {
    let mut csv = String::from(
        "sent_at_utc,file,left_as,marking,released_as,from,to,outcome,sent_by,purpose,released_at_utc,decisions,link_for,\
         link_made_by,link_made_at_utc,taken_at_utc,broke_off_at_utc,transfer_id,sha256,sha256_of_copy,misfits,sensitive_data\n",
    );
    let time = |at: &DateTime<Utc>| at.format("%Y-%m-%d %H:%M:%S").to_string();
    let times = |all: &[DateTime<Utc>]| all.iter().map(time).collect::<Vec<_>>().join("; ");
    for line in lines {
        let decisions: Vec<String> = line
            .decisions
            .iter()
            .map(|it| {
                let read = it.read_at.map_or(String::new(), |at| {
                    format!(", read to the end {}", time(&at))
                });
                format!(
                    "{} {} {}{read}: {}",
                    it.who,
                    it.action,
                    time(&it.at),
                    it.why
                )
            })
            .collect();
        let decisions = match line.released_by_policy {
            true if decisions.is_empty() => "released by the policy, without a person".to_string(),
            _ => decisions.join(" | "),
        };
        let none = vec![None];
        let links: Vec<Option<&Link>> = line.links.iter().map(Some).collect();
        for link in if links.is_empty() { none } else { links } {
            let of_link = |get: &dyn Fn(&Link) -> String| link.map(get).unwrap_or_default();
            let fields = [
                time(&line.sent_at),
                line.file.clone(),
                line.left_as.clone().unwrap_or_default(),
                line.marking.clone(),
                line.released_as.clone(),
                line.from.clone(),
                line.to.clone(),
                line.outcome.to_string(),
                line.sent_by.clone(),
                line.purpose.clone().unwrap_or_default(),
                line.released_at.as_ref().map(time).unwrap_or_default(),
                decisions.clone(),
                of_link(&|it| it.partner.clone()),
                of_link(&|it| it.made_by.clone()),
                of_link(&|it| time(&it.made_at)),
                of_link(&|it| times(&it.taken_at)),
                of_link(&|it| times(&it.broke_off_at)),
                line.transfer_id.clone().unwrap_or_default(),
                line.sha256.clone(),
                line.sha256_of_copy.clone().unwrap_or_default(),
                line.misfits.join("; "),
                line.sensitive_data.clone().unwrap_or_default(),
            ];
            let fields: Vec<String> = fields.iter().map(|it| csv_escape_field(it)).collect();
            csv.push_str(&fields.join(","));
            csv.push('\n');
        }
    }
    csv
}
