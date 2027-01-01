//! What went out to a partner, and everything that somebody has to show about it: one line for each file and link, put
//! together from the transfers and from the audit log.

use std::collections::{BTreeMap, HashMap, HashSet};

use axum::extract::{Query, State};
use chrono::{DateTime, Utc};
use gantry_models::{
    ApprovalDecision, MailDeliveryState, QuarantineStatus, TransferDirection,
    TransferQuarantineItem, User,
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
    /// A part of the name of the partner, or several with semicolons between them, because people write the same name
    /// in different ways. Names can have commas in them. Everybody without it.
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
    made_by_name: Option<String>,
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
    /// The full name that belonged to the account then.
    name: Option<String>,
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
    sent_by_name: Option<String>,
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
    /// Findings and incomplete checks, even if the rules let the file go.
    sensitive_data: Option<String>,
    package_check: Option<String>,
    /// What does not fit the audit log. It is empty if all does.
    misfits: Vec<String>,
}

/// Until when an account had this full name.
type NameUntil = (DateTime<Utc>, Option<String>);

/// The full names of accounts. Decisions outlive the people who made them, so this also knows deleted accounts.
struct Names<'a> {
    state: &'a AppState,
    /// The name now with the time from which it counts, and what the log says about deleted accounts, oldest first.
    known: HashMap<String, Vec<NameUntil>>,
}

impl<'a> Names<'a> {
    fn new(state: &'a AppState) -> Self {
        Self {
            state,
            known: HashMap::new(),
        }
    }

    /// Whose account it was at that time. A name can belong to somebody else after an account is deleted.
    fn of(&mut self, account: &str, at: DateTime<Utc>) -> ApiResult<Option<String>> {
        // Partners, connectors, and other servers are no accounts.
        if account.contains(':') {
            return Ok(None);
        }
        if !self.known.contains_key(account) {
            let db = self.state.db();
            let shown = |name: &str| {
                Some(name.trim().to_string()).filter(|it| !it.is_empty() && it != account)
            };
            let deleted = db.audit_logs_about(account, &["user.delete"])?.into_iter();
            let deleted = deleted.filter(|it| it.outcome == "success");
            let mut ends: Vec<_> = deleted
                .map(|it| (it.ts, it.detail["name"].as_str().and_then(shown)))
                .collect();
            if let Some(user) = db.get_user(account)? {
                ends.push((DateTime::<Utc>::MAX_UTC, shown(&user.name)));
            }
            self.known.insert(account.to_string(), ends);
        }
        let ends = &self.known[account];
        let then = ends.iter().find(|(until, _)| at <= *until);
        Ok(then.and_then(|(_, name)| name.clone()))
    }
}

/// `Peter Voss (peter)`, or just `peter` if nobody knows more.
fn with_name(account: &str, name: Option<&String>) -> String {
    match name {
        Some(name) => format!("{name} ({account})"),
        None => account.to_string(),
    }
}

/// What the report has, and what a reader has to know about what it does not have.
struct Report {
    lines: Vec<Line>,
    /// Files that the reader is not cleared for.
    above_clearance: usize,
    /// Everybody else that something was sent to in these days, and how many files. One of them can be the same partner,
    /// written in another way.
    other_names: BTreeMap<String, usize>,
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
    let report = {
        let (state, reader) = (state.clone(), reader.clone());
        tokio::task::spawn_blocking(move || lines(&state, &reader, &name, from, to))
            .await
            .map_err(|e| ApiError::Internal(format!("The report failed: {e}")))??
    };
    let Report {
        lines,
        above_clearance,
        other_names,
    } = report;
    let records_since = state.db().first_record()?;
    let total = lines.len();
    let (content_type, payload) = match format.as_str() {
        "csv" => {
            let mut csv = in_csv(&lines);
            // Whoever gets only this one has to know what was looked for, and what is not in it.
            if query.sign {
                let names = other_names
                    .iter()
                    .map(|(name, files)| format!("{name} ({files})"));
                let names = names.collect::<Vec<_>>().join("; ");
                let since = records_since.map_or(String::new(), |at| at.to_rfc3339());
                for (what, value) in [
                    (
                        "Report about",
                        if partner.is_empty() {
                            "everybody"
                        } else {
                            &partner
                        },
                    ),
                    ("From", &from.to_rfc3339()),
                    ("To", &to.to_rfc3339()),
                    ("Made at", &Utc::now().to_rfc3339()),
                    ("Made by", &with_name(&reader.username, Some(&reader.name))),
                    ("Records of this Gantry begin at", &since),
                    (
                        "Files marked above the clearance of the reader, and left out",
                        &above_clearance.to_string(),
                    ),
                    (
                        "Files in these days that went to other names, and are not in this report",
                        &names,
                    ),
                ] {
                    csv.push_str(&format!(
                        "\n{},{}",
                        csv_escape_field(what),
                        csv_escape_field(value)
                    ));
                }
                csv.push('\n');
            }
            ("text/csv", csv)
        }
        _ => {
            let report = json!({
                "report_type": "partner_report", "partner": partner, "from": from, "to": to,
                "generated_at": Utc::now(), "generated_by": reader.username,
                "gantry_version": env!("CARGO_PKG_VERSION"), "above_clearance": above_clearance,
                "records_since": records_since, "other_names": other_names, "lines": lines,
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
        "above_clearance": above_clearance, "records_since": records_since, "other_names": other_names,
        "payload": payload, "signature": signature,
    }))
}

/// The lines that the reader is cleared for, and what is not in them.
fn lines(
    state: &AppState,
    reader: &User,
    partner: &str,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> ApiResult<Report> {
    let partner = partner.to_lowercase();
    let wanted = partner.split(';').map(str::trim);
    let wanted: Vec<&str> = wanted.filter(|it| !it.is_empty()).collect();
    let is_theirs = |name: &str| {
        let name = name.to_lowercase();
        wanted.is_empty() || wanted.iter().any(|it| name.contains(it))
    };
    let mut names = Names::new(state);
    let mut other_names = BTreeMap::new();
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
        let all = links_of.remove(item.id.as_str()).unwrap_or_default();
        let is_cleared = is_cleared_for(state, reader, item);
        let mut others: HashSet<&str> = all.iter().map(|it| it.partner.trim()).collect();
        others.insert(name.unwrap_or(&item.target_domain).trim());
        // What a partner sent in goes to nobody outside.
        let goes_out = item.direction != TransferDirection::ExternalIngress;
        others.retain(|it| is_cleared && goes_out && !it.is_empty() && !is_theirs(it));
        let mut own = all;
        own.retain(|it| is_for_them || is_theirs(&it.partner));
        if !is_for_them && own.is_empty() {
            for other in others {
                *other_names.entry(other.to_string()).or_default() += 1;
            }
            continue;
        }
        if !is_cleared {
            above += 1;
            continue;
        }
        lines.push(line(
            state,
            &mut names,
            item,
            own.into_iter().cloned().collect(),
        )?);
    }
    for link in &links {
        // Its transfer is gone, or there never was one.
        let is_alone = !link.transfer.as_ref().is_some_and(|id| known.contains(id));
        if is_alone && has_news(link) {
            let is_cleared = state.ensure_accessible(reader, &link.marking).is_ok();
            if !is_theirs(&link.partner) {
                if is_cleared && !link.partner.trim().is_empty() {
                    let name = link.partner.trim().to_string();
                    *other_names.entry(name).or_default() += 1;
                }
                continue;
            }
            if !is_cleared {
                above += 1;
                continue;
            }
            let mut link = link.clone();
            link.made_by_name = names.of(&link.made_by, link.made_at)?;
            lines.push(Line {
                sent_at: link.made_at,
                file: link.filename.clone(),
                left_as: None,
                transfer_id: None,
                sent_by: link.made_by.clone(),
                sent_by_name: link.made_by_name.clone(),
                purpose: None,
                from: String::new(),
                to: link.partner.clone(),
                marking: link.marking.clone(),
                released_as: link.marking.clone(),
                outcome: "Shared without a transfer",
                released_at: Some(link.made_at),
                released_by_policy: true,
                decisions: Vec::new(),
                sha256: link.sha256.clone(),
                links: vec![link],
                sha256_of_copy: None,
                sensitive_data: Some("Not recorded".into()),
                package_check: Some("Not recorded".into()),
                misfits: Vec::new(),
            });
        }
    }
    lines.sort_by_key(|it| it.sent_at);
    Ok(Report {
        lines,
        above_clearance: above,
        other_names,
    })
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
            made_by_name: None,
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

fn line(
    state: &AppState,
    names: &mut Names,
    item: &TransferQuarantineItem,
    mut links: Vec<Link>,
) -> ApiResult<Line> {
    for link in &mut links {
        link.made_by_name = names.of(&link.made_by, link.made_at)?;
    }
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
    let mut decision = |it: &ApprovalDecision, is_over| {
        ApiResult::Ok(Decision {
            name: names.of(&it.reviewer, it.decided_at)?,
            who: it.reviewer.clone(),
            action: it.action.clone(),
            at: it.decided_at,
            why: it.justification.clone(),
            read_at: it.looked_at,
            is_over,
        })
    };
    let earlier = item.earlier_decisions.iter().map(|it| (it, true));
    let all = earlier.chain(item.approvals.iter().map(|it| (it, false)));
    let decisions = all.map(|(it, is_over)| decision(it, is_over));
    let decisions = decisions.collect::<ApiResult<Vec<_>>>()?;
    Ok(Line {
        sent_at: item.created_at,
        file: item.filename.clone(),
        left_as: item.clean_filename.clone(),
        transfer_id: Some(item.id.clone()),
        sent_by: item.submitter.clone(),
        sent_by_name: names.of(&item.submitter, item.created_at)?,
        purpose: item.retention_purpose.clone(),
        from: item.source_domain.clone(),
        to: item.target_domain.clone(),
        marking: item.classification.clone(),
        released_as: item.target_classification.clone(),
        outcome,
        released_at: approved_at.or_else(|| by_policy.then_some(item.created_at)),
        released_by_policy: by_policy,
        decisions,
        links,
        sha256: item.sha256.clone(),
        sha256_of_copy: item.clean_sha256.clone(),
        sensitive_data: inspection_note(&item.gatekeeper_summary, "proactive_dlp"),
        package_check: inspection_note(&item.gatekeeper_summary, "vuln_sbom"),
        misfits: what_was_changed(state, item)?,
    })
}

#[test]
fn coverage_earlier_mail_parts_reach_the_partner_report() {
    let summary = json!({
        "stages": [{"stage":"proactive_dlp","status":"pass"},{"stage":"vuln_sbom","status":"blocked","detail":"held"}],
        "checks": [
            {"stage":"proactive_dlp","filename":"a.txt","status":"blocked","detail":"unfinished"},
            {"stage":"vuln_sbom","filename":"b.zip","status":"partial","detail":"no fixed version"}
        ]
    });
    let data = inspection_note(&summary, "proactive_dlp").unwrap();
    assert!(data.contains("a.txt") && data.contains("unfinished"));
    let packages = inspection_note(&summary, "vuln_sbom").unwrap();
    assert!(
        packages.contains("b.zip")
            && packages.contains("no fixed version")
            && packages.contains("held")
    );
}

/// Keep the findings and limits of each check even when the file could leave.
fn inspection_note(summary: &Value, name: &str) -> Option<String> {
    let entries = |key: &str| {
        summary[key]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|c| c["stage"] == name)
    };
    let mut notes: Vec<_> = entries("checks")
        .filter_map(|check| {
            let detail = check["detail"].as_str()?;
            Some(match check["filename"].as_str() {
                Some(part) => format!("{part}: {detail}"),
                None => detail.to_string(),
            })
        })
        .collect();
    for stage in entries("stages") {
        if matches!(stage["status"].as_str(), Some("pass") | None)
            || entries("checks").any(|c| c["detail"] == stage["detail"])
        {
            continue;
        }
        if let Some(detail) = stage["detail"].as_str() {
            notes.push(detail.to_string());
        }
    }
    (!notes.is_empty()).then(|| notes.join("; "))
}

/// One row for each link, and one for a file without any. Times are in UTC.
fn in_csv(lines: &[Line]) -> String {
    let mut csv = String::from(
        "sent_at_utc,file,left_as,marking,released_as,from,to,outcome,sent_by,purpose,released_at_utc,decisions,link_for,\
         link_made_by,link_made_at_utc,taken_at_utc,broke_off_at_utc,transfer_id,sha256,sha256_of_copy,misfits,sensitive_data,\
         sent_by_name,link_made_by_name,package_check\n",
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
                    with_name(&it.who, it.name.as_ref()),
                    it.action,
                    time(&it.at),
                    it.why
                )
            })
            .collect();
        // It says so too if somebody took the file back later.
        let by_policy = line
            .released_by_policy
            .then(|| "released by the policy, without a person".to_string());
        let decisions = by_policy.into_iter().chain(decisions);
        let decisions = decisions.collect::<Vec<_>>().join(" | ");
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
                line.sent_by_name.clone().unwrap_or_default(),
                of_link(&|it| it.made_by_name.clone().unwrap_or_default()),
                line.package_check.clone().unwrap_or_default(),
            ];
            let fields: Vec<String> = fields.iter().map(|it| csv_escape_field(it)).collect();
            csv.push_str(&fields.join(","));
            csv.push('\n');
        }
    }
    csv
}
