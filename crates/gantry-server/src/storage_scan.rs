//! Scans files where they are stored, in buckets and containers, and writes on each file what came
//! out. Finds malware, and files whose marking is higher than the store may hold.

use std::collections::BTreeMap;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use chrono::Utc;
use futures::{stream, StreamExt};
use gantry_core::checks::{self, About};
use gantry_core::{
    ContentInspectionReport, ObjectStore, ReleaseScan, ReleaseScanRequest, RemoteMftObject,
    ScanScope, SinkEvent, StoredObject, MAX_TAGS, NO_ANTIVIRUS,
};
use gantry_models::{
    DirectionalPolicy, StorageObject, StorageRun, StorageScan, StoreAction, SubmissionParams,
    Verdict,
};
use gantry_services::picture_text::without_hurry;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::{watch, Mutex, Semaphore};
use tokio::task::JoinHandle;
use tracing::{info, warn};

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::turns::Turn;

/// How often to look whether a store is due.
const TICK: Duration = Duration::from_secs(20);
/// Files listed at a time. Both clouds give this many.
const PAGE: usize = 1000;
/// Files of one store that are scanned at the same time.
const AT_ONCE: usize = 4;
const SCAN_SECS: u64 = 180;
/// Files of all stores together that are read at the same time.
const MEMORY_MIB: usize = 128;
static MEMORY: Semaphore = Semaphore::const_new(MEMORY_MIB);
/// A store that failed is not asked again before that, however short its interval is.
const RETRY_MINUTES: i64 = 10;
const MAX_REASONS: usize = 12;
const MAX_DETAIL_CHARS: usize = 400;
const VERDICT_TAG: &str = "gantry-verdict";
const TIME_TAG: &str = "gantry-scanned";
const ACTOR: &str = "storage-scan";

/// Begin a run over a store, or go on with one that was interrupted. With `is_full`, files that did
/// not change are scanned again too.
pub(crate) fn start(state: &AppState, id: &str, is_full: bool) -> ApiResult<()> {
    start_if(state, id, is_full, |_| true)
}

/// The same, if the scan is still as `is_wanted` says once nobody else can start it.
fn start_if(
    state: &AppState,
    id: &str,
    is_full: bool,
    is_wanted: impl FnOnce(&StorageScan) -> bool,
) -> ApiResult<()> {
    let turn = Turn::take(&state.storage_scans, id)
        .ok_or_else(|| ApiError::Conflict("This store is being scanned already".to_string()))?;
    let scan = state
        .db()
        .get_storage_scan(id)?
        .ok_or_else(|| ApiError::NotFound(format!("Storage scan '{id}' not found")))?;
    if !is_wanted(&scan) {
        return Ok(());
    }
    let last = scan.run.clone();
    let number = last.as_ref().map_or(0, |run| run.number);
    let unfinished = last.filter(|run| run.finished_at.is_none() && !is_full);
    let run = match unfinished {
        Some(run) => StorageRun {
            is_stopped: false,
            error: None,
            ..run
        },
        None => StorageRun {
            number: number + 1,
            started_at: Utc::now(),
            is_full,
            ..Default::default()
        },
    };
    let begun = StorageScan {
        run: Some(run.clone()),
        ..scan.clone()
    };
    state.db().put_storage_scan(&begun)?;
    let state = state.clone();
    tokio::spawn(async move { keep_record(&state, &scan, run, &turn).await });
    Ok(())
}

/// Run over the store, and keep how it ended.
async fn keep_record(state: &AppState, scan: &StorageScan, mut run: StorageRun, turn: &Turn) {
    let outcome = go_through(state, scan, &mut run, turn).await;
    match &outcome {
        Ok(()) if turn.is_stopped() => run.is_stopped = true,
        Ok(()) => run.finished_at = Some(Utc::now()),
        Err(err) => {
            run.error = Some(shortened(&format!("{err:#}")));
            run.finished_at = Some(Utc::now());
            // The place may be what the store did not understand.
            run.resume = None;
        }
    }
    if run.finished_at.is_some() && run.error.is_none() {
        if let Err(err) = state.db().storage_objects_gone(&scan.id, run.number) {
            warn!(store = %scan.id, "could not forget files that are gone: {err}");
        }
    }
    if let Err(err) = state.db().update_storage_run(&scan.id, &run) {
        warn!(store = %scan.id, "could not keep how the scan went: {err}");
    }
    let result = match (&run.error, run.is_stopped) {
        (Some(_), _) => "failure",
        (None, true) => "stopped",
        (None, false) => "success",
    };
    info!(store = %scan.id, result, scanned = run.scanned, found = run.found, "storage scan");
    let detail = json!({
        "seen": run.seen,
        "scanned": run.scanned,
        "unchanged": run.unchanged,
        "found": run.found,
        "not_scanned": run.not_scanned,
        "error": run.error,
    });
    let _ = state
        .db()
        .append_audit_log(ACTOR, "storage.scan", &scan.id, result, detail);
}

async fn go_through(
    state: &AppState,
    scan: &StorageScan,
    run: &mut StorageRun,
    turn: &Turn,
) -> Result<()> {
    let settings = scan.store();
    let mut policy = label_policy(state)?;
    // The detector already holds undeclared caveats. A store need not impose
    // the transfer preset's additional ban on declared ones.
    policy.blocked_caveats.clear();
    loop {
        // Keys of a role run out, so they are asked for anew.
        let store = ObjectStore::connect(&state.outbound_http, scan.kind, &settings).await?;
        let (mut listed, next) = store.list(run.resume.as_deref(), PAGE).await?;
        listed.retain(|file| !scan.is_put_away(&file.remote_key));
        let names: Vec<&str> = listed.iter().map(|f| f.remote_key.as_str()).collect();
        let known = state.db().storage_objects_named(&scan.id, &names)?;
        let can_vouch = state.engine.has_antivirus() || state.db().without_antivirus()?.is_some();
        let (same, other): (Vec<_>, Vec<_>) = listed
            .iter()
            .partition(|file| is_known(can_vouch, scan, run, file, known.get(&file.remote_key)));
        run.seen += listed.len() as u64;
        run.unchanged += same.len() as u64;
        let names: Vec<&str> = same.iter().map(|f| f.remote_key.as_str()).collect();
        state
            .db()
            .storage_objects_seen(&scan.id, run.number, &names)?;

        let untagged = |file: &&RemoteMftObject| {
            let known = known.get(&file.remote_key);
            scan.write_tags && known.is_some_and(|k| !k.is_tagged && k.action.is_none())
        };
        for file in same.into_iter().filter(untagged) {
            if turn.is_stopped() {
                return Ok(());
            }
            let mut object = known[&file.remote_key].clone();
            let tagged = tag(&store, &object, None, file.etag.as_deref()).await;
            note_tagging(&mut object, tagged);
            state
                .db()
                .put_storage_object(&scan.id, run.number, &object)?;
        }

        let (store, policy, known) = (&store, &policy, &known);
        let work = other.into_iter().cloned().map(|file| async move {
            // Files that were begun are finished.
            if turn.is_stopped() {
                return Ok(None);
            }
            let known = known.get(&file.remote_key);
            let object = check(state, scan, store, policy, &file, known).await;
            object.map(Some)
        });
        let mut results = stream::iter(work).buffer_unordered(AT_ONCE);
        while let Some(object) = results.next().await {
            let Some((object, scanned)) = object? else {
                continue;
            };
            if scanned {
                run.scanned += 1;
                run.bytes += object.size.unwrap_or(0);
            } else {
                run.not_scanned += 1;
            }
            run.found += u64::from(object.is_malware() || object.is_spill);
            state
                .db()
                .put_storage_object(&scan.id, run.number, &object)?;
            if (run.scanned + run.not_scanned).is_multiple_of(20) {
                ensure_same_run(state, scan, run)?;
            }
        }
        if turn.is_stopped() {
            return Ok(());
        }
        ensure!(
            next.is_none() || next != run.resume,
            "the store gives the same page again and again"
        );
        run.resume = next;
        ensure_same_run(state, scan, run)?;
        if run.resume.is_none() {
            return Ok(());
        }
    }
}

fn ensure_same_run(state: &AppState, scan: &StorageScan, run: &StorageRun) -> Result<()> {
    let is_same = state.db().update_storage_run(&scan.id, run)?;
    ensure!(is_same, "the settings were changed or deleted");
    Ok(())
}

/// Whether a file was scanned already, and that still counts.
fn is_known(
    can_vouch: bool,
    scan: &StorageScan,
    run: &StorageRun,
    file: &RemoteMftObject,
    known: Option<&StorageObject>,
) -> bool {
    let Some(known) = known.filter(|known| known.version == file.version) else {
        return false;
    };
    let is_old = scan.rescan_days > 0
        && known.scanned_at + chrono::Duration::days(i64::from(scan.rescan_days)) < Utc::now();
    let is_asked_for = run.is_full && known.scanned_at < run.started_at;
    // It was not scanned because there was no antivirus, and now there is one, or somebody has accepted that.
    let detail = known.detail.as_deref().unwrap_or_default();
    let can_be_scanned = can_vouch && detail.contains(NO_ANTIVIRUS);
    // Earlier scans could save a low score alongside an inspection note.
    // A tag failure alone still needs only a tag retry.
    let needs_review =
        known.word() == "clean" && !detail.is_empty() && !detail.starts_with("No tag:");
    !(is_old || is_asked_for || can_be_scanned || needs_review || file.version.is_empty())
}

/// Purview labels mean what any transfer policy says.
/// A policy that knows the labels of all others.
pub(crate) fn label_policy(state: &AppState) -> Result<DirectionalPolicy> {
    let mut policy = DirectionalPolicy::preset_bidirectional_controlled();
    policy.enforce_content_marking_match = true;
    for other in state.db().list_directional_policies()? {
        policy.mip_label_map.extend(other.mip_label_map);
    }
    Ok(policy)
}

/// Return the record and whether this run got a verdict. A retained finding
/// alone does not count as a successful scan or any bytes processed.
async fn check(
    state: &AppState,
    scan: &StorageScan,
    store: &ObjectStore<'_>,
    policy: &DirectionalPolicy,
    file: &RemoteMftObject,
    known: Option<&StorageObject>,
) -> Result<(StorageObject, bool)> {
    let mut object = StorageObject {
        key: file.remote_key.clone(),
        version: file.version.clone(),
        retry_version: None,
        size: file.size,
        sha256: None,
        verdict: None,
        score: 0,
        heuristics: BTreeMap::new(),
        marking: None,
        is_spill: false,
        classification: scan.classification.clone(),
        action: None,
        detail: None,
        sid: None,
        is_tagged: false,
        scanned_at: Utc::now(),
    };
    // Before we have bytes to hash, only a matching store identity can
    // establish continuity. Never carry a clean verdict across a failed read.
    let previous = known.filter(|old| {
        file.etag.is_some()
            && !file.version.is_empty()
            && old.retry_version.as_ref().unwrap_or(&old.version) == &file.version
            && (old.is_spill || old.is_malware())
    });
    let most = state.engine.config().max_file_size;
    if file.size.is_some_and(|size| size > most) {
        let most = most / (1024 * 1024);
        if let Some(old) = previous {
            keep_findings(&mut object, old);
        }
        object.detail = Some(format!("Not scanned: larger than {most} MiB"));
        let tagged = tag_if_wanted(scan, store, &object, None, file.etag.as_deref()).await;
        note_tagging(&mut object, tagged);
        return Ok((object, false));
    }
    // Every file is in memory several times while it is looked at.
    let size = file.size.unwrap_or(most).div_ceil(1024 * 1024) as usize;
    let room = u32::try_from(size.clamp(1, MEMORY_MIB))?;
    let _room = MEMORY.acquire_many(room).await?;
    let read = match store.get(&file.remote_key, most as usize).await {
        Ok(read) => read,
        Err(err) => {
            if let Some(old) = previous {
                keep_findings(&mut object, old);
                object.retry_version = Some(file.version.clone());
            }
            object.detail = Some(shortened(&format!("Not scanned: {err:#}")));
            object.version.clear();
            return Ok((object, false));
        }
    };
    // The listing and the download can refer to different versions.
    if !same_content(file.etag.as_deref(), read.etag.as_deref()) {
        object.version.clear();
    }
    object.size = Some(read.bytes.len() as u64);
    let sha256 = hex::encode(Sha256::digest(&read.bytes));
    let is_cleared = state
        .db()
        .find_safelist_by_hash(Some(&sha256), None, None)?
        .is_some();
    object.sha256 = Some(sha256);
    let coverage = judge(state, scan, policy, &file.filename, &read, &mut object).await?;

    let scanned = object.verdict.is_some();
    let same = known.filter(|old| old.sha256 == object.sha256);
    if let Some(old) = same {
        if !coverage.markings && old.is_spill && !object.is_spill {
            keep_spill(&mut object, old);
        }
        if !coverage.malware
            && !is_cleared
            && object.score >= 0
            && old.is_malware()
            && object.verdict < old.verdict
        {
            keep_malware(&mut object, old);
        }
    }
    let is_bad = object.is_malware() || object.is_spill;
    // A copy of a spilled file would be another spill.
    if object.is_malware() && !object.is_spill {
        object.sid = same.and_then(|known| known.sid.clone());
        if object.sid.is_none() {
            match submit(state, scan, &object, &file.filename, read.bytes.clone()).await {
                Ok(sid) => object.sid = Some(sid),
                Err(err) => object.detail = Some(shortened(&format!("Not submitted: {err}"))),
            }
        }
    }
    let version = read.version_id.as_deref();
    let tagged = tag_if_wanted(scan, store, &object, version, read.etag.as_deref()).await;
    note_tagging(&mut object, tagged);
    if is_bad {
        put_away(scan, store, &read, &mut object).await;
        // The same content without a verdict was not scanned to the end.
        let is_new = known.is_none_or(|known| {
            known.sha256 != object.sha256 || !(known.is_malware() || known.is_spill)
        });
        if is_new || object.action.is_some() {
            announce(state, scan, &object);
        }
    }
    if is_bad
        && object.version.is_empty()
        && same_content(file.etag.as_deref(), read.etag.as_deref())
    {
        object.retry_version = Some(file.version.clone());
    }
    Ok((object, scanned))
}

fn keep_spill(object: &mut StorageObject, old: &StorageObject) {
    object.is_spill = true;
    object.marking.clone_from(&old.marking);
    object.classification.clone_from(&old.classification);
}

fn keep_malware(object: &mut StorageObject, old: &StorageObject) {
    (object.verdict, object.score) = (old.verdict, old.score);
    object.heuristics.clone_from(&old.heuristics);
}

fn keep_findings(object: &mut StorageObject, old: &StorageObject) {
    object.sha256.clone_from(&old.sha256);
    if old.is_spill {
        keep_spill(object, old);
    }
    if old.is_malware() {
        keep_malware(object, old);
        object.sid.clone_from(&old.sid);
    }
}

struct Coverage {
    malware: bool,
    markings: bool,
}

/// The two checks can finish independently.
async fn judge(
    state: &AppState,
    scan: &StorageScan,
    policy: &DirectionalPolicy,
    name: &str,
    read: &StoredObject,
    object: &mut StorageObject,
) -> Result<Coverage> {
    let marking = &scan.classification;
    let about = About::new(name, marking, marking, policy, state.engine.markings());
    // As a task, so that both go on at the same time.
    // Nobody waits for it, so it leaves room for others.
    let inspection = tokio::spawn(without_hurry(checks::content(read.bytes.clone(), about)));
    let request = ReleaseScanRequest {
        bytes: read.bytes.clone(),
        filename: name.to_string(),
        source: format!("storage:{}", scan.id),
        classification: scan.classification.clone(),
        actor: ACTOR.to_string(),
        clearance: None,
        scope: ScanScope::LocalOnly,
        timeout_secs: SCAN_SECS,
    };
    let started = Utc::now();
    let scanned = state.engine.scan_without_a_trace(request).await;
    let inspection = inspection
        .await?
        .unwrap_or_else(|busy| ContentInspectionReport {
            is_unread: true,
            hold_reasons: vec![busy.to_string()],
            ..Default::default()
        });
    // A permanent hold still prevents a clean result. Reading the same
    // bytes again only helps if the worker or the label mapping can change.
    let markings = !inspection.is_unread
        && !inspection.block_recommended
        && inspection.hold_reasons.is_empty();
    if inspection.is_unread || inspection.has_unmapped_label {
        object.version.clear();
    }

    let mut notes = Vec::new();
    let mut malware = false;
    match scanned {
        Ok(event) => {
            malware = event.scan.complete;
            object.sha256 = Some(event.file.sha256.clone());
            // An engine that is down, or may not get the file, can say that every file is malicious. That holds what
            // is on its way out, but nobody has found anything, and what is stored here would be deleted.
            let score = event.scan.found_score;
            let verdict = Verdict::from_score(score);
            object.score = score;
            for id in event.scan.heuristics.iter().take(MAX_REASONS) {
                let known = state.db().get_heuristic(id)?;
                let name = known.map_or_else(|| id.clone(), |heuristic| heuristic.name);
                object.heuristics.insert(id.clone(), name);
            }
            // A low score says nothing if a part of the file was not looked at.
            let is_conclusive = (malware && (markings || inspection.exceeds_target_classification))
                || verdict >= Verdict::Suspicious;
            object.verdict = is_conclusive.then_some(verdict);
            if !event.scan.complete {
                notes.extend(event.scan.incomplete_reasons.iter().cloned());
                if ReleaseScan::from_event(&event).retryable {
                    object.version.clear();
                }
            }
            // People can read what is called clean, so this is the same as letting it go.
            let mut release = ReleaseScan::from_event(&event);
            let (was_known, was_held) = (release.known_malware, release.hold_reason.is_some());
            release.started = Some(started);
            let received = event.file.sha256.as_str();
            state
                .engine
                .hold_if_listed_since(&mut release, received, None);
            // It can also be that the badlist could not be read.
            let is_new = (release.known_malware && !was_known)
                || (release.hold_reason.is_some() && !was_held);
            if is_new && object.verdict < Some(Verdict::Malicious) {
                malware = false;
                object.verdict = None;
                object.version.clear();
                notes.extend(release.hold_reason);
            }
        }
        Err(err) => {
            notes.push(format!("Not scanned: {err}"));
            object.version.clear();
        }
    }
    object.is_spill = inspection.exceeds_target_classification;
    object.marking = inspection.highest_detected_marking;
    if let Some(marking) = object.marking.as_deref().filter(|_| object.is_spill) {
        let markings = state.engine.markings();
        let marking = markings.normalize_classification(marking, true);
        object.classification = marking.unwrap_or_else(|_| markings.restricted().to_string());
    } else {
        notes.extend(inspection.hold_reasons);
    }
    notes.truncate(3);
    object.detail = (!notes.is_empty()).then(|| shortened(&notes.join("; ")));
    Ok(Coverage { malware, markings })
}

/// Keep the file with everything that is found in it, for whoever looks into it.
async fn submit(
    state: &AppState,
    scan: &StorageScan,
    object: &StorageObject,
    name: &str,
    bytes: Vec<u8>,
) -> Result<String> {
    let params = SubmissionParams {
        classification: scan.classification.clone(),
        description: format!("{} in {}", object.key, scan.name),
        submission_type: "STORAGE".to_string(),
        submitter: ACTOR.to_string(),
        generate_alert: true,
        ..Default::default()
    };
    let submission = state
        .engine
        .submit_bytes(bytes, name, params, ACTOR)
        .await?;
    Ok(submission.sid)
}

fn same_content(one: Option<&str>, other: Option<&str>) -> bool {
    let plain = |etag: &str| etag.trim_start_matches("W/").trim_matches('"').to_string();
    one.is_some() && one.map(plain) == other.map(plain)
}

fn is_ours((name, _): &(String, String)) -> bool {
    name == VERDICT_TAG || name == TIME_TAG
}

async fn tag_if_wanted(
    scan: &StorageScan,
    store: &ObjectStore<'_>,
    object: &StorageObject,
    version: Option<&str>,
    etag: Option<&str>,
) -> Result<bool> {
    if scan.write_tags {
        tag(store, object, version, etag).await
    } else {
        Ok(false)
    }
}

/// Write the verdict on a file, next to the tags that it has. `Ok(false)` if the file was replaced in
/// the meantime, because nobody scanned what is there now.
async fn tag(
    store: &ObjectStore<'_>,
    object: &StorageObject,
    version: Option<&str>,
    etag: Option<&str>,
) -> Result<bool> {
    let key = object.key.as_str();
    // Two scan definitions can cover the same key. Keep their read-modify-write
    // sequences together, with a bounded number of locks even for large buckets.
    static WRITERS: [Mutex<()>; 64] = [const { Mutex::const_new(()) }; 64];
    let mut hash = DefaultHasher::new();
    key.hash(&mut hash);
    let _guard = WRITERS[hash.finish() as usize % WRITERS.len()].lock().await;

    let looked_up = if version.is_none() {
        let (current, id) = store.etag_and_version(key).await?;
        if !same_content(current.as_deref(), etag) {
            return Ok(false);
        }
        id
    } else {
        None
    };
    let version = version.or(looked_up.as_deref());
    let mut tags = store.tags(key, version).await?;
    tags.retain(|tag| !is_ours(tag));
    ensure!(
        tags.len() + 2 <= MAX_TAGS,
        "the file has {} tags already, and there can be {MAX_TAGS}",
        tags.len()
    );
    let time = object.scanned_at.format("%Y-%m-%dT%H:%M:%SZ").to_string();
    tags.push((VERDICT_TAG.to_string(), object.word().to_string()));
    tags.push((TIME_TAG.to_string(), time.clone()));
    if version.is_some() {
        store.set_tags(key, version, &tags).await?;
        return Ok(true);
    }
    if store.supports_conditional_tags() {
        store
            .set_tags_if_match(key, etag.context("missing blob ETag")?, &tags)
            .await?;
        return Ok(true);
    }

    // Unversioned S3 has no atomic condition on PutObjectTagging. Check
    // immediately before writing as well as afterwards.
    if !same_content(store.etag(key).await?.as_deref(), etag) {
        return Ok(false);
    }
    let written = store.set_tags(key, None, &tags).await;
    // An error after a write does not tell us whether it took effect.
    let after = store.etag(key).await;
    if written.is_ok()
        && after
            .as_ref()
            .is_ok_and(|now| same_content(now.as_deref(), etag))
    {
        return Ok(true);
    }
    // Read the replacement's tags afresh on each attempt. Do not restore
    // unrelated tags from the previous file or remove a newer scan's tags.
    let remove = || async {
        let (before, id) = store.etag_and_version(key).await?;
        let version = id.as_deref();
        let mut current = store.tags(key, version).await?;
        if current
            .iter()
            .any(|(name, value)| name == TIME_TAG && value == &time)
            && current
                .iter()
                .any(|(name, value)| name == VERDICT_TAG && value == object.word())
        {
            if version.is_none() {
                // Tag-only changes leave the ETag alone. Check both, and
                // retry from scratch on a conflict. External writers still
                // need to leave this key alone until the scan finishes.
                let mut latest = store.tags(key, None).await?;
                latest.sort_unstable();
                current.sort_unstable();
                ensure!(
                    current == latest
                        && same_content(store.etag(key).await?.as_deref(), before.as_deref()),
                    "object or tags changed during cleanup"
                );
            }
            current.retain(|tag| !is_ours(tag));
            store.set_tags(key, version, &current).await?;
        }
        Ok::<(), anyhow::Error>(())
    };
    if remove().await.is_err() {
        remove().await.context("could not remove unverified tags")?;
    }
    written?;
    after?;
    Ok(false)
}

fn note_tagging(object: &mut StorageObject, tagged: Result<bool>) {
    match tagged {
        Ok(is_tagged) => object.is_tagged = is_tagged,
        Err(err) => add_note(object, &format!("No tag: {err:#}")),
    }
}

fn add_note(object: &mut StorageObject, note: &str) {
    let detail = match object.detail.take() {
        Some(detail) if !detail.contains(note) => format!("{detail}; {note}"),
        _ => note.to_string(),
    };
    object.detail = Some(shortened(&detail));
}

/// Move or delete a file that should not be there, if the settings say so.
async fn put_away(
    scan: &StorageScan,
    store: &ObjectStore<'_>,
    read: &StoredObject,
    object: &mut StorageObject,
) {
    let mut action = StoreAction::Report;
    if object.is_spill {
        action = scan.on_spill;
    }
    if object.is_malware() && scan.on_malware != StoreAction::Report {
        action = scan.on_malware;
    }
    // Nothing would be left to look into. Gantry has no copy of a spill, and may have failed to keep one
    // of something else.
    if action == StoreAction::Delete && object.sid.is_none() {
        action = StoreAction::Quarantine;
    }
    let done = match action {
        StoreAction::Report => return,
        StoreAction::Quarantine => move_away(scan, store, read, object).await,
        StoreAction::Delete => remove(store, read, object).await.map(|()| None),
    };
    match done {
        Ok(place) => {
            let word = if place.is_some() {
                "quarantined"
            } else {
                "deleted"
            };
            object.action = Some(word.to_string());
            if let Some(place) = place {
                add_note(object, &format!("Moved to {place}"));
            }
        }
        Err(err) => {
            // The next run tries it once more.
            object.version.clear();
            add_note(object, &format!("Still there: {err:#}"));
        }
    }
}

async fn move_away(
    scan: &StorageScan,
    store: &ObjectStore<'_>,
    read: &StoredObject,
    object: &StorageObject,
) -> Result<Option<String>> {
    let time = object.scanned_at.format("%Y%m%dT%H%M%SZ");
    let folder = scan.quarantine_path.trim_matches('/');
    let place = format!("{folder}/{time}/{}", object.key.trim_start_matches('/'));
    let written = store.put(&place, read.bytes.clone()).await;
    written.context("could not copy it to quarantine")?;
    let verdict = StorageObject {
        key: place.clone(),
        ..object.clone()
    };
    if object.is_tagged {
        let etag = store.etag(&place).await.ok().flatten();
        let _ = tag(store, &verdict, None, etag.as_deref()).await;
    }
    remove(store, read, object).await?;
    Ok(Some(place))
}

/// Delete exactly the content that was scanned.
async fn remove(
    store: &ObjectStore<'_>,
    read: &StoredObject,
    object: &StorageObject,
) -> Result<()> {
    if !store.delete(&object.key, read.etag.as_deref()).await? {
        bail!("it was replaced while it was scanned");
    }
    Ok(())
}

/// Say in the audit log, and to the SIEM, that a file should not be where it is.
fn announce(state: &AppState, scan: &StorageScan, object: &StorageObject) {
    let mut detail = json!({
        "sha256": object.sha256,
        "score": object.score,
        "marking": object.marking,
        "is_spill": object.is_spill,
        "action": object.action,
        "sid": object.sid,
    });
    let outcome = object.word();
    let mut event = SinkEvent::from_audit(ACTOR, "storage.finding", &scan.id, outcome, &detail);
    event.score = if object.is_malware() {
        object.score
    } else {
        600
    };
    state.engine.sinks().enqueue_event(&event);
    // The name can say more than everybody with access to the SIEM may know.
    detail["object"] = json!(object.key);
    let _ = state
        .db()
        .append_audit_log(ACTOR, "storage.finding", &scan.id, outcome, detail);
}

fn shortened(text: &str) -> String {
    let mut out: String = text.chars().take(MAX_DETAIL_CHARS).collect();
    if out.len() < text.len() {
        out.push('…');
    }
    out
}

/// What a store answers to somebody who sets up a scan.
pub(crate) async fn try_out(
    state: &AppState,
    scan: &StorageScan,
) -> Result<BTreeMap<String, String>> {
    let settings = scan.store();
    let store = ObjectStore::connect(&state.outbound_http, scan.kind, &settings).await?;
    let (files, next) = store.list(None, PAGE).await?;
    let files: Vec<_> = files
        .into_iter()
        .filter(|file| !scan.is_put_away(&file.remote_key))
        .collect();
    let more = if next.is_some() { " or more" } else { "" };
    let mut said = BTreeMap::new();
    said.insert("files".to_string(), format!("{}{more}", files.len()));
    if let Some(file) = files.first() {
        let key = file.remote_key.as_str();
        store
            .etag(key)
            .await
            .context("the files can be listed, but not read")?;
        if scan.write_tags {
            let tags = store.tags(key, None).await;
            tags.context("the files can be read, but not their tags")?;
        }
    }
    Ok(said)
}

/// Run the scans that have an interval until `shutdown`, and go on with those that were interrupted.
pub fn spawn_storage_scans(state: AppState, mut shutdown: watch::Receiver<bool>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(TICK);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return;
                    }
                }
                _ = ticker.tick() => start_due(&state),
            }
        }
    })
}

/// Start every scan whose time has come.
pub fn start_due(state: &AppState) {
    let scans = match state.db().list_storage_scans() {
        Ok(scans) => scans,
        Err(err) => return warn!("could not read the storage scans: {err}"),
    };
    for scan in scans {
        if state.storage_scans.has(&scan.id) || !is_due(&scan) {
            continue;
        }
        // It can have ended or been stopped since the list was read.
        if let Err(err) = start_if(state, &scan.id, false, is_due) {
            warn!(store = %scan.id, "the storage scan could not be started: {err}");
        }
    }
}

fn is_due(scan: &StorageScan) -> bool {
    let after = |minutes: i64| {
        let from = scan.run.as_ref().map(|run| run.started_at);
        from.is_none_or(|from| from + chrono::Duration::minutes(minutes) <= Utc::now())
    };
    let interval = i64::from(scan.interval_minutes);
    match &scan.run {
        // It waits for whoever stopped it.
        Some(run) if run.is_stopped => false,
        Some(run) if run.error.is_some() => interval > 0 && after(interval.max(RETRY_MINUTES)),
        // Gantry was shut down in the middle of it.
        Some(run) if run.finished_at.is_none() => true,
        _ => interval > 0 && after(interval),
    }
}
