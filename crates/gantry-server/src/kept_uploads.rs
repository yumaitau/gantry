//! Before version 0.1.3, a file that a partner sent through a link, and that passed the checks, got no transfer. Its content
//! stayed on the disk, and nobody could open or delete it. After the update, each of them is checked again and gets one.
//!
//! The audit log says which they are: such an upload has an entry without a transfer. What became of it is an entry too,
//! so this can stop at any time and go on at the next start.

use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

use gantry_models::{ExternalShare, QuarantineStatus, TransferQuarantineItem};
use gantry_store::{AuditLogEntry, BlobStore, StoreError};
use serde_json::json;
use tracing::{info, warn};

use crate::error::ApiResult;
use crate::policies;
use crate::routes::transfers::{
    note_kept_arrival, take_upload, tell_the_owner, KeptUpload, KEPT_ENTRY,
};
use crate::state::AppState;

/// What became of one file.
const DONE: &str = "share.upload_recovered";
/// The mails about all files up to an entry of that kind have gone out.
const TOLD: &str = "share.recovery_told";
/// An antivirus needs minutes to start, and somebody has to make room on a full disk.
const FIRST_WAIT: Duration = Duration::from_secs(30);
const LONGEST_WAIT: Duration = Duration::from_secs(3600);

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Recovered {
    /// They can be opened now.
    pub opened: usize,
    /// They wait for a reviewer or were refused.
    pub held: usize,
    /// Their content is not on the disk any more, or is damaged.
    pub gone: usize,
    /// They could not be checked, and have to be tried again.
    pub left: usize,
}

pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        let mut wait = FIRST_WAIT;
        let mut is_first = true;
        loop {
            match recover(&state, is_first).await {
                Ok(found) if found == Recovered::default() => return,
                Ok(found) => {
                    info!(?found, "files from partners that nobody could open");
                    if found.left == 0 {
                        return;
                    }
                }
                Err(err) => {
                    warn!(error = %err, "could not look for files from partners that nobody could open");
                }
            }
            is_first = false;
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(LONGEST_WAIT);
        }
    });
}

/// Make transfers of all uploads that have none. With `says_what_is_left`, the administrators also hear of those that
/// could not be checked now.
pub async fn recover(state: &AppState, says_what_is_left: bool) -> ApiResult<Recovered> {
    let done = state.db().audit_logs_of(DONE)?;
    let done: HashSet<i64> = (done.iter())
        .filter_map(|it| it.detail["entry"].as_i64())
        .collect();
    let mut kept = state.db().audit_logs_of("share.external_upload")?;
    kept.retain(|it| {
        it.outcome == "accepted" && it.detail["transfer"].is_null() && !done.contains(&it.id)
    });
    // An old copy of one can be the content of another that has not had its turn.
    let mut needed: BTreeMap<String, usize> = BTreeMap::new();
    for entry in &kept {
        *needed.entry(text(entry, "sha256")).or_default() += 1;
    }
    let mut found = Recovered::default();
    for entry in kept {
        match one(state, &entry).await {
            Ok(outcome) => {
                match outcome {
                    None => found.gone += 1,
                    Some(QuarantineStatus::ApprovedReleased) => found.opened += 1,
                    Some(_) => found.held += 1,
                }
                let own = text(&entry, "sha256");
                if let Some(times) = needed.get_mut(&own) {
                    *times -= 1;
                }
                // The copy that the older version had made leads nowhere either.
                let copy = text(&entry, "clean_sha256");
                let is_needed = |it: &str| needed.get(it).is_some_and(|times| *times > 0);
                if !copy.is_empty() && !is_needed(&copy) {
                    if let Err(err) = state.engine.storage().delete_if_unused(&copy).await {
                        warn!(sha256 = copy, error = %err, "could not delete an old copy");
                    }
                }
            }
            Err(err) => {
                found.left += 1;
                warn!(entry = entry.id, error = %err, "a file from a partner still cannot be opened, and is tried again");
            }
        }
    }
    tell(state, found.left, says_what_is_left)?;
    Ok(found)
}

fn text(entry: &AuditLogEntry, name: &str) -> String {
    entry.detail[name].as_str().unwrap_or_default().to_string()
}

/// Mails about everything since the last ones, also if Gantry had stopped in between.
fn tell(state: &AppState, left: usize, says_what_is_left: bool) -> ApiResult<()> {
    let told = state.db().audit_logs_of(TOLD)?;
    let told = told.last().and_then(|it| it.detail["up_to"].as_i64());
    let mut news = state.db().audit_logs_of(DONE)?;
    news.retain(|it| told.is_none_or(|last| it.id > last));
    let open = QuarantineStatus::ApprovedReleased.as_str();
    let is_gone = |it: &AuditLogEntry| it.detail["transfer"].is_null();
    let count = |of: &dyn Fn(&AuditLogEntry) -> bool| news.iter().filter(|it| of(it)).count();
    let (opened, gone) = (count(&|it| it.outcome == open), count(&is_gone));
    let held = news.len() - opened - gone;
    if news.is_empty() && (left == 0 || !says_what_is_left) {
        return Ok(());
    }
    if let Some(last) = news.last() {
        let detail =
            json!({ "up_to": last.id, "opened": opened, "held": held, "gone": gone, "left": left });
        (state.db()).append_audit_log("system", TOLD, "uploads", "success", detail)?;
    }
    let mut owners: BTreeMap<&str, [usize; 3]> = BTreeMap::new();
    for it in &news {
        let owner = it.detail["owner"].as_str().unwrap_or_default();
        let kind = match (is_gone(it), it.outcome == open) {
            (true, _) => 2,
            (_, true) => 0,
            _ => 1,
        };
        owners.entry(owner).or_default()[kind] += 1;
    }
    for (owner, [open, held, gone]) in owners {
        let text = format!(
            "Partners sent files through your links that an older version of Gantry let pass, and that nobody could open. \
             They were checked again. Files that you can download now: {open}. Files that wait for a reviewer or were \
             refused: {held}. Files whose content is lost, so that you have to ask the partner again: {gone}. You find them \
             under Transfers, External shares, below each link, and under Quarantine."
        );
        let subject = "Files from partners can be opened now";
        tell_the_owner(state, owner, "share.recovered", subject, text);
    }
    let text = format!(
        "An older version of Gantry let files from partners pass, and nobody could open them. They were checked again. Files \
         that can be opened now: {opened}. Files that wait for a reviewer or were refused: {held}. Files whose content is \
         lost: {gone}. Files that could not be checked yet: {left}. Gantry tries those again by itself, and its log says \
         why. The audit log has each of the others as {DONE}. Those who made the links get a mail too, if their accounts \
         are on."
    );
    let subject = "Files from partners were recovered";
    crate::notices::tell_administrators(state, "share.recovered", subject, text)?;
    Ok(())
}

/// The link of an upload, and whether its Gatekeeper profile is known. If the link is deleted already, it is what the
/// audit log says about it.
fn link_of(state: &AppState, entry: &AuditLogEntry) -> ApiResult<(ExternalShare, bool)> {
    if let Some(mut link) = state.db().get_external_share_by_id(&entry.target)? {
        let is_known = policies::gatekeeper_profile(state.db(), &link.profile_name).is_ok();
        if !is_known {
            link.profile_name = "default".to_string();
        }
        return Ok((link, is_known));
    }
    let made = state
        .db()
        .audit_logs_about(&entry.target, &["share.create"])?;
    let made = made.first();
    let of = |name: &str| made.and_then(|it| it.detail[name].as_str());
    // Without a marking, nobody but those with the highest clearance may see it.
    let marking = of("classification").unwrap_or(state.markings().restricted());
    let name = entry.detail["entity_name"].as_str().or(of("entity_name"));
    let link = json!({
        "id": entry.target,
        "entity_name": name.unwrap_or("unknown"),
        "folder_label": of("folder_label").unwrap_or_default(),
        "created_by": made.map_or("", |it| it.actor.as_str()),
        "classification": marking,
        "profile_name": "default",
        "expires_at": entry.ts,
        "retention_days": 30,
    });
    Ok((serde_json::from_value(link)?, false))
}

/// Make a transfer of one upload. `None` if its content is lost.
async fn one(state: &AppState, entry: &AuditLogEntry) -> ApiResult<Option<QuarantineStatus>> {
    let (sha256, filename) = (text(entry, "sha256"), text(entry, "filename"));
    let note = |outcome: &str, item: Option<&TransferQuarantineItem>, owner: &str| {
        let detail = json!({ "entry": entry.id, "received_at": entry.ts, "filename": filename, "sha256": sha256,
            "transfer": item.map(|it| &it.id), "owner": owner });
        (state.db()).append_audit_log("system", DONE, &entry.target, outcome, detail)
    };
    // It can have ended between the transfer and the note.
    let has_one = state.db().quarantine_items_for_file(&sha256)?;
    let has_one = has_one
        .into_iter()
        .find(|it| it.gatekeeper_summary[KEPT_ENTRY] == json!(entry.id));
    let (item, said) = match has_one {
        Some(item) => {
            let arrived = state
                .db()
                .audit_logs_about(&item.id, &["transfer.submit"])?;
            if arrived.is_empty() {
                note_kept_arrival(state, &entry.target, &item, entry.ts)?;
            }
            let said = match item.status {
                QuarantineStatus::ApprovedReleased => text(entry, "gatekeeper_action"),
                _ => "quarantine".to_string(),
            };
            (item, said)
        }
        None => {
            let (link, is_known) = link_of(state, entry)?;
            let bytes = match state.filestore().get(&sha256).await {
                Ok(Some(bytes)) => bytes,
                Ok(None) => {
                    note("gone", None, &link.created_by)?;
                    return Ok(None);
                }
                // With a key, that is how damage shows. Gantry does not start with the wrong one.
                Err(StoreError::Damaged(why) | StoreError::Crypto(why))
                    if state.filestore().is_encrypted() || !why.contains("master key") =>
                {
                    warn!(
                        entry = entry.id,
                        why, "the content of a file from a partner is damaged"
                    );
                    note("damaged", None, &link.created_by)?;
                    return Ok(None);
                }
                Err(err) => return Err(err.into()),
            };
            let kept = KeptUpload {
                entry: entry.id,
                received_at: entry.ts,
                is_profile_unknown: !is_known,
            };
            let taken = take_upload(state, &link, Some(&filename), bytes, Some(&kept)).await?;
            let said = taken.in_short();
            (taken.item, said)
        }
    };
    (state.db()).note_transfer_of_upload(
        &entry.target,
        &sha256,
        &item.filename,
        &item.id,
        &said,
    )?;
    note(
        item.status.as_str(),
        Some(&item),
        item.sponsor.as_deref().unwrap_or_default(),
    )?;
    Ok(Some(item.status))
}
