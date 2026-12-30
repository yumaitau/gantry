//! Before version 0.1.3, a file that a partner sent through a link, and that passed the checks, got no transfer. Its content
//! stayed on the disk, and nobody could open or delete it. After the update, each of them is checked again and gets one.
//!
//! The audit log says which they are: such an upload has an entry without a transfer. What became of it is an entry too,
//! so this can stop at any time and go on at the next start.

use std::collections::{BTreeMap, HashSet};

use gantry_models::{ExternalShare, QuarantineStatus};
use gantry_store::{AuditLogEntry, BlobStore};
use serde_json::{json, Value};
use tracing::{info, warn};

use crate::error::ApiResult;
use crate::policies;
use crate::routes::transfers::{take_upload, tell_the_owner, KeptUpload, KEPT_ENTRY};
use crate::state::AppState;

const DONE: &str = "share.upload_recovered";

/// How many files can be opened now, wait for a reviewer or were refused, or are not on the disk any more.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Recovered {
    pub opened: usize,
    pub held: usize,
    pub gone: usize,
}

pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        match recover(&state).await {
            Ok(found) if found == Recovered::default() => {}
            Ok(found) => info!(?found, "files from partners that nobody could open"),
            Err(err) => {
                warn!(error = %err, "could not look for files from partners that nobody could open");
            }
        }
    });
}

/// Make transfers of all uploads that have none. Returns what became of them.
pub async fn recover(state: &AppState) -> ApiResult<Recovered> {
    let done = state.db().audit_logs_of(DONE)?;
    let done: HashSet<i64> = (done.iter())
        .filter_map(|it| it.detail["entry"].as_i64())
        .collect();
    let mut kept = state.db().audit_logs_of("share.external_upload")?;
    kept.retain(|it| {
        it.outcome == "accepted" && it.detail["transfer"].is_null() && !done.contains(&it.id)
    });
    let mut found = Recovered::default();
    // Files that they can open now, and those that wait, by who made the link.
    let mut news: BTreeMap<String, [usize; 2]> = BTreeMap::new();
    for entry in kept {
        match one(state, &entry).await {
            Ok(None) => found.gone += 1,
            Ok(Some((owner, status))) => {
                let is_open = status == QuarantineStatus::ApprovedReleased;
                match is_open {
                    true => found.opened += 1,
                    false => found.held += 1,
                }
                news.entry(owner).or_default()[usize::from(!is_open)] += 1;
            }
            // Such as a full disk. The next start tries it again.
            Err(err) => {
                warn!(entry = entry.id, error = %err, "a file from a partner still cannot be opened")
            }
        }
    }
    for (owner, [open, held]) in news {
        let text = format!(
            "Partners sent files through your links that an older version of Gantry let pass, and that nobody could open. \
             They were checked again. You can download {open} of them now, and {held} wait for a reviewer or were refused. \
             You find them under Transfers, External shares, below each link."
        );
        let subject = "Files from partners can be opened now";
        tell_the_owner(state, &owner, "share.recovered", subject, text);
    }
    if found != Recovered::default() {
        let text = format!(
            "An older version of Gantry let files from partners pass, and nobody could open them. They were checked again: \
             {} can be opened now, {} wait for a reviewer or were refused, and {} are not on the disk any more. The audit \
             log has each of them as {DONE}. Those who made the links have a mail.",
            found.opened, found.held, found.gone
        );
        let subject = "Files from partners were recovered";
        crate::notices::tell_administrators(state, "share.recovered", subject, text)?;
    }
    Ok(found)
}

/// The link of an upload. If it is deleted already, what the audit log says about it.
fn link_of(state: &AppState, entry: &AuditLogEntry) -> ApiResult<ExternalShare> {
    if let Some(mut link) = state.db().get_external_share_by_id(&entry.target)? {
        if policies::gatekeeper_profile(state.db(), &link.profile_name).is_err() {
            link.profile_name = "default".to_string();
        }
        return Ok(link);
    }
    let made = state
        .db()
        .audit_logs_about(&entry.target, &["share.create"])?;
    let made = made.first();
    let of = |name: &str| made.and_then(|it| it.detail[name].as_str());
    // Without a marking, nobody but those with the highest clearance may see it.
    let marking = of("classification").unwrap_or(state.markings().restricted());
    let link = json!({
        "id": entry.target,
        "entity_name": entry.detail["entity_name"].as_str().or(of("entity_name")).unwrap_or("unknown"),
        "folder_label": of("folder_label").unwrap_or_default(),
        "created_by": made.map_or("", |it| it.actor.as_str()),
        "classification": marking,
        "profile_name": "default",
        "expires_at": entry.ts,
        "retention_days": 30,
    });
    Ok(serde_json::from_value(link)?)
}

async fn one(
    state: &AppState,
    entry: &AuditLogEntry,
) -> ApiResult<Option<(String, QuarantineStatus)>> {
    let id = entry.id;
    let text = |name: &str| entry.detail[name].as_str().unwrap_or_default().to_string();
    let (sha256, filename) = (text("sha256"), text("filename"));
    let note = |outcome: &str, transfer: Option<&str>| {
        let detail = json!({ "entry": id, "received_at": entry.ts, "filename": filename, "sha256": sha256,
            "transfer": transfer });
        state
            .db()
            .append_audit_log("system", DONE, &entry.target, outcome, detail)
    };
    // It can have ended between the transfer and the note.
    let has_one = state.db().quarantine_items_for_file(&sha256)?;
    let has_one = has_one
        .into_iter()
        .find(|it| it.gatekeeper_summary[KEPT_ENTRY] == json!(id));
    let item = match has_one {
        Some(item) => item,
        None => {
            let Some(bytes) = state.filestore().get(&sha256).await? else {
                note("gone", None)?;
                return Ok(None);
            };
            let link = link_of(state, entry)?;
            let kept = KeptUpload {
                entry: id,
                received_at: entry.ts,
            };
            take_upload(state, &link, Some(&filename), bytes, Some(&kept))
                .await?
                .item
        }
    };
    state
        .db()
        .note_transfer_of_upload(&entry.target, &sha256, &item.filename, &item.id)?;
    note(item.status.as_str(), Some(&item.id))?;
    // The copy that the older version had made leads nowhere either.
    if let Value::String(copy) = &entry.detail["clean_sha256"] {
        state.engine.storage().delete_if_unused(copy)?;
    }
    let owner = item.sponsor.unwrap_or_default();
    Ok(Some((owner, item.status)))
}
