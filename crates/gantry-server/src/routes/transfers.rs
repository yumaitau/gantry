use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Component, Path as StdPath, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};

use axum::body::Body;
use axum::body::Bytes;
use axum::extract::{FromRequestParts, Path, Request, State};
use axum::http::header::{
    CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_LENGTH, CONTENT_SECURITY_POLICY, CONTENT_TYPE,
    COOKIE, PRAGMA, SET_COOKIE, VARY, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chrono::{DateTime, Duration, Utc};
use gantry_core::checks::{self, About};
use gantry_core::{
    antivirus_has_looked, azure_put_to, deliver_status_callback, evaluate_gatekeeper,
    evaluate_gatekeeper_with_cdr, evaluate_stated_and_found, names_known_malware,
    pack_diode_bundle, remediation_steps_for_reasons, resolve_confined_transfer_dir,
    sign_release_receipt, spawn_transfer_notification, validate_callback_url,
    verify_and_unpack_diode_bundle, verify_signed_release_receipt, ContentInspectionReport,
    DecryptOutcome, GatekeeperEvalOutput, ObjectStore, ReleaseReceiptManifest, ReleaseScan,
    ReleaseScanRequest, ScanScope, SignedReleaseReceipt, TransferNotificationEvent,
    TransferNotificationPayload, MAX_DIODE_PAYLOAD_BYTES,
};
use gantry_models::{
    check_separation_of_duties, ApiEnvelope, ApprovalDecision, CdrOutcome, CdrPolicy,
    DirectionalEvalResult, DirectionalPolicy, DirectoryConfig, ExternalShare, FileSignature,
    GatekeeperProfile, LookBackReason, MfaStatusResponse, Passage, ProcessingResultCode,
    QuarantineReason, QuarantineStatus, ShareMode, ShareUploadedFile, SsoProviderConfig,
    TransferConnector, TransferDirection, TransferQuarantineItem, User,
};
use gantry_services::dlp::DlpPolicy;
use gantry_services::picture_text::without_hurry;
use gantry_services::safe_name;
use gantry_services::signatures::{Trusted, TrustedSigner};
use gantry_store::asked_from::{asked_from, origin};
use gantry_store::look_back::KnownAsMalicious;
use gantry_store::{
    hash_password, verify_password, AuditLogEntry, BlobStore, Datastore, IdempotencyRecord,
    OidcStateFull, SecondFactor, ShareArrival, SsoAccount, StateOfTransfer, StoreError,
    UserMfaRecord,
};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::{passkeys, stations, transfer_checks};
use crate::audit_detail::{with_arrival, with_changes};
use crate::auth::{extract_session_cookie, AdminUser, AuthUser, CallerAuth, SESSION_COOKIE_NAME};
use crate::cdr_sandbox::protect_bytes_with_isolation;
use crate::client_ip::ClientIp;
use crate::connector_pull::{pull_remote_files, TEMP_PREFIX};
use crate::enterprise_auth::{self, ApiRateLimiter};
use crate::error::{ApiError, ApiResult};
use crate::look_back::{note_contents, note_copy, note_passage};
use crate::partner_stops::{
    ensure_folder_not_stopped, ensure_item_not_stopped, ensure_not_stopped,
};
use crate::policies;
use crate::release_gate::{rule, Evidence, Rules, Ruling};
use crate::request::{check_size, file_in_json, Json, OtherBody, Query, RawBody, Upload};
use crate::response::{ok, save_as, ApiJson};
use crate::routes::auth::MaybeClientIp;
use crate::routes::system::{csv_escape_field, AuditReader};
use crate::routes::user::{access_was_reduced, revoke_what_they_set_up};
use crate::smtp_gateway::with_extension_of;
use crate::state::{AppState, SecondFactorFor};
use crate::two_administrators::{agreed, forget_those_of, Change};

const IDEMPOTENCY_TTL_SECS: i64 = 86_400;
const MAX_IDEMPOTENCY_KEY_LEN: usize = 128;
pub(crate) const MAX_CONNECTOR_SWEEP_FILES: usize = 32;
/// A watched file must be this old before a scheduled sweep takes it, so a copy still in progress
/// is left alone.
const WATCHED_FILE_SETTLE_SECS: u64 = 5;
const DEFAULT_SHARE_EXPIRY_HOURS: u32 = 72;
const MAX_SHARE_EXPIRY_HOURS: u32 = 24 * 365;
const MAX_ACTIVE_SHARES_PER_USER: u64 = 50;
const MAX_METADATA_FILENAME_BYTES: usize = 255;
const OIDC_STATE_TTL_MINS: i64 = 10;
const MAX_PENDING_OIDC_STATES: usize = 10_000;
/// From one address. A whole office can have the same one.
const SSO_SIGN_INS_EACH_MINUTE: u32 = 300;
const OIDC_BINDING_COOKIE_NAME: &str = "gantry_oidc_binding";
const TOTP_ISSUER: &str = "Gantry";
const MAX_SHARE_PASSPHRASE_FAILURES: u32 = 10;
const MAX_MFA_ATTEMPTS: u32 = 5;

static ACTIVE_CONNECTOR_SWEEPS: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

// ============================================================================
// Shared Helpers
// ============================================================================

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn non_empty(opt: Option<String>) -> Option<String> {
    opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn validate_identifier_name(raw: &str, label: &str) -> ApiResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(ApiError::BadRequest(format!(
            "{label} name must be 1-64 characters and contain only ASCII alphanumeric, '-', or '_' characters"
        )));
    }
    Ok(trimmed.to_string())
}

fn validate_sha256_hex(raw: &str) -> ApiResult<String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.len() != 64 || !lower.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::BadRequest(format!(
            "Invalid SHA-256 digest: '{raw}'"
        )));
    }
    Ok(lower)
}

fn sanitize_metadata_filename(raw: &str, default_name: &str) -> String {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(raw)
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>();
    // Reviewers have to read the name as it is, not turned around.
    let base = gantry_services::cdr::without_turns(&base);
    let trimmed = base.trim();
    if trimmed.is_empty() {
        return default_name.to_string();
    }
    if trimmed.len() <= MAX_METADATA_FILENAME_BYTES {
        return trimmed.to_string();
    }
    let mut end = MAX_METADATA_FILENAME_BYTES;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let capped = trimmed[..end].trim();
    if capped.is_empty() {
        default_name.to_string()
    } else {
        capped.to_string()
    }
}

fn request_is_https(headers: &HeaderMap, state: &AppState) -> bool {
    if state.cookie_secure {
        return true;
    }
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|p| {
            p.split(',')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("https")
        })
}

#[allow(clippy::too_many_arguments)]
async fn evaluate_gatekeeper_isolated(
    state: &AppState,
    bytes: Vec<u8>,
    filename: String,
    threat_score: i32,
    classification: String,
    profile: GatekeeperProfile,
    cdr_policy: CdrPolicy,
    dlp_policy: DlpPolicy,
) -> ApiResult<GatekeeperEvalOutput> {
    if !state.cdr_sandbox {
        return tokio::task::spawn_blocking(move || {
            evaluate_gatekeeper(
                &bytes,
                &filename,
                threat_score,
                &classification,
                &profile,
                &cdr_policy,
                &dlp_policy,
            )
        })
        .await
        .map_err(|e| ApiError::Internal(format!("Gatekeeper evaluation task failed: {e}")));
    }

    let evaluated = evaluate_gatekeeper_with_cdr(
        &bytes,
        &filename,
        threat_score,
        &classification,
        &profile,
        &cdr_policy,
        &dlp_policy,
        move |cdr_bytes, file_type, fname, policy| async move {
            protect_bytes_with_isolation(cdr_bytes, file_type, fname, policy, true).await
        },
    )
    .await;
    // Nobody has to decide about a file for which there was only no time.
    if evaluated.was_busy() {
        return Err(checks::Busy.into());
    }
    Ok(evaluated)
}

struct IdempotencyClaimGuard {
    db: Arc<Datastore>,
    key: String,
    request_hash: String,
    armed: bool,
}

impl IdempotencyClaimGuard {
    fn new(db: Arc<Datastore>, key: String, request_hash: String) -> Self {
        Self {
            db,
            key,
            request_hash,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for IdempotencyClaimGuard {
    fn drop(&mut self) {
        if self.armed {
            if let Err(err) = self
                .db
                .delete_idempotency_if_in_progress(&self.key, &self.request_hash)
            {
                tracing::warn!(
                    key = %self.key,
                    error = %err,
                    "failed releasing in-progress idempotency claim on drop"
                );
            }
        }
    }
}

/// Files each connector tried to take and could not, and in what order. They go to the back of the
/// queue, or enough of them would block everything that sorts after them for good.
static NOT_TAKEN: LazyLock<Mutex<HashMap<String, HashMap<PathBuf, u64>>>> =
    LazyLock::new(Mutex::default);

/// Pick the files for one sweep: new ones by name, then those that failed before, longest ago first.
fn take_turns(connector_id: &str, mut waiting: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut not_taken = NOT_TAKEN.lock().unwrap_or_else(|e| e.into_inner());
    let failed = not_taken.entry(connector_id.to_string()).or_default();
    let present: HashSet<&PathBuf> = waiting.iter().collect();
    failed.retain(|path, _| present.contains(path));
    waiting.sort_by_cached_key(|path| (failed.get(path).copied().unwrap_or(0), path.clone()));
    waiting.truncate(MAX_CONNECTOR_SWEEP_FILES);
    // Assume the worst of each. `taken` corrects this for the ones that work out.
    let last = failed.values().copied().max().unwrap_or(0);
    for (n, path) in waiting.iter().enumerate() {
        failed.insert(path.clone(), last + 1 + n as u64);
    }
    waiting
}

fn taken(connector_id: &str, path: &StdPath) {
    let mut not_taken = NOT_TAKEN.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(failed) = not_taken.get_mut(connector_id) {
        failed.remove(path);
    }
}

struct ConnectorSweepGuard {
    connector_id: String,
}

impl ConnectorSweepGuard {
    fn try_acquire(connector_id: &str) -> Result<Self, ApiError> {
        let set = ACTIVE_CONNECTOR_SWEEPS.get_or_init(|| Mutex::new(HashSet::new()));
        let mut guard = set.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.insert(connector_id.to_string()) {
            return Err(ApiError::Conflict(format!(
                "Transfer connector '{connector_id}' sweep is already in progress"
            )));
        }
        Ok(Self {
            connector_id: connector_id.to_string(),
        })
    }
}

impl Drop for ConnectorSweepGuard {
    fn drop(&mut self) {
        if let Some(set) = ACTIVE_CONNECTOR_SWEEPS.get() {
            let mut guard = set.lock().unwrap_or_else(|e| e.into_inner());
            guard.remove(&self.connector_id);
        }
    }
}

async fn remove_confined_quarantine_artifact(data_dir: &StdPath, rel: &str) {
    let trimmed = rel.trim();
    if trimmed.is_empty() {
        return;
    }
    let mut parts: Vec<&str> = Vec::new();
    for comp in StdPath::new(trimmed).components() {
        match comp {
            Component::Normal(os) => {
                let Some(s) = os.to_str() else {
                    return;
                };
                if s.is_empty() || s == "." || s == ".." {
                    return;
                }
                parts.push(s);
            }
            _ => return,
        }
    }
    let Some((file_name, parent_parts)) = parts.split_last() else {
        return;
    };
    let target_path = if parent_parts.is_empty() {
        let transfers_root = data_dir.join("transfers");
        if tokio::fs::symlink_metadata(&transfers_root)
            .await
            .is_ok_and(|m| m.file_type().is_symlink())
        {
            return;
        }
        transfers_root.join(file_name)
    } else {
        let parent_rel = parent_parts.join("/");
        let Ok(confined_dir) = resolve_confined_transfer_dir(data_dir, &parent_rel) else {
            return;
        };
        confined_dir.join(file_name)
    };
    if let Ok(meta) = tokio::fs::symlink_metadata(&target_path).await {
        if meta.file_type().is_file() {
            if let Err(err) = tokio::fs::remove_file(&target_path).await {
                tracing::warn!(
                    path = %target_path.display(),
                    error = %err,
                    "failed removing confined quarantine artifact"
                );
            }
        }
    }
}

fn is_external_egress_prohibited(state: &AppState, classification: &str) -> bool {
    if state.is_restricted_classification(classification) {
        return true;
    }
    if !state
        .markings()
        .restricted()
        .eq_ignore_ascii_case(state.markings().unrestricted())
        && state
            .markings()
            .document_dominates(classification, state.markings().restricted())
            .unwrap_or(false)
    {
        return true;
    }
    false
}

/// Key in `gatekeeper_summary` recording that `clean_sha256` is the decrypted original rather than
/// CDR output. The hash stays in `clean_sha256` so retention still tracks the blob.
const RAW_PLAINTEXT_MARKER: &str = "clean_sha256_is_raw_plaintext";

fn gatekeeper_summary_json(
    gk_eval: &GatekeeperEvalOutput,
    scan: &ReleaseScan,
    was_decrypted: bool,
) -> Value {
    let mut summary = scan.attach_to(&gk_eval.decision);
    if let Some(summary) = summary.as_object_mut().filter(|_| was_decrypted) {
        // The copy that leaves opens without it, which people have to know.
        summary.insert("password_removed".to_string(), Value::Bool(true));
        if gk_eval.cleaned_bytes().is_none() {
            summary.insert(RAW_PLAINTEXT_MARKER.to_string(), Value::Bool(true));
        }
    }
    summary
}

/// The name of a file that cleaning made another kind of file, or `None` if it keeps its own.
fn name_after_cleaning(name: &str, gk_eval: &GatekeeperEvalOutput) -> Option<String> {
    gk_eval.cleaned_bytes()?;
    let report = gk_eval.cdr_report.as_ref()?;
    with_extension_of(name, &report.sanitized_filename)
}

/// Hash of the copy that leaves instead of the original, or `None` if there is none.
pub(crate) fn sha_of_copy(item: &TransferQuarantineItem) -> Option<&str> {
    let is_raw = item
        .gatekeeper_summary
        .get(RAW_PLAINTEXT_MARKER)
        .and_then(Value::as_bool)
        .unwrap_or(false);
    item.clean_sha256.as_deref().filter(|_| !is_raw)
}

/// Hash of the sanitised artifact, or `None` if the file was not cleaned.
pub(crate) fn sanitized_artifact_sha(item: &TransferQuarantineItem) -> Option<&str> {
    // A profile can leave cleaning out, and take out only what DLP found. The policy can ask for cleaning later.
    let is_skipped = gatekeeper_stage(item, "deep_cdr") == Some("skipped");
    sha_of_copy(item).filter(|_| !is_skipped)
}

/// Whether CDR really ran on the released artifact, for the signed receipt.
fn receipt_cdr_applied(item: &TransferQuarantineItem) -> bool {
    sanitized_artifact_sha(item).is_some() && gatekeeper_stage_passed(item, "deep_cdr")
}

fn gatekeeper_stage<'a>(item: &'a TransferQuarantineItem, stage: &str) -> Option<&'a str> {
    let stages = item.gatekeeper_summary.get("stages")?.as_array()?;
    let found = stages
        .iter()
        .find(|s| s.get("stage").and_then(Value::as_str) == Some(stage))?;
    found.get("status")?.as_str()
}

fn gatekeeper_stage_passed(item: &TransferQuarantineItem, stage: &str) -> bool {
    matches!(gatekeeper_stage(item, stage), Some("pass" | "sanitized"))
}

fn quarantine_item_cdr_ok(item: &TransferQuarantineItem) -> bool {
    if sanitized_artifact_sha(item).is_none() {
        return false;
    }
    if item.reasons.iter().any(|r| {
        matches!(
            r,
            QuarantineReason::CdrDisallowed
                | QuarantineReason::UnsupportedFileType
                | QuarantineReason::EncryptedArchive
        )
    }) {
        return false;
    }
    if let Some(stages) = item
        .gatekeeper_summary
        .get("stages")
        .and_then(Value::as_array)
    {
        if let Some(cdr_stage) = stages
            .iter()
            .find(|s| s.get("stage").and_then(Value::as_str) == Some("deep_cdr"))
        {
            return matches!(
                cdr_stage.get("status").and_then(Value::as_str),
                Some("pass" | "sanitized")
            );
        }
    }
    false
}

fn quarantine_item_dlp_blocked(item: &TransferQuarantineItem) -> bool {
    // A held mail records the stages of one MIME part, not clearance for the whole message.
    if item.gatekeeper_summary["source"] == "smtp_gateway" {
        return true;
    }
    if item.reasons.contains(&QuarantineReason::DlpViolation) {
        return true;
    }
    if item
        .gatekeeper_summary
        .get("dlp_matches")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        > 0
    {
        return true;
    }
    if let Some(stages) = item
        .gatekeeper_summary
        .get("stages")
        .and_then(Value::as_array)
    {
        if let Some(dlp_stage) = stages
            .iter()
            .find(|s| s.get("stage").and_then(Value::as_str) == Some("proactive_dlp"))
        {
            return dlp_stage.get("status").and_then(Value::as_str) != Some("pass");
        }
    }
    true
}

fn quarantine_item_has_active_hazard(item: &TransferQuarantineItem) -> bool {
    item.reasons.iter().any(|r| {
        matches!(
            r,
            QuarantineReason::ThreatScoreExceeded
                | QuarantineReason::CdrDisallowed
                | QuarantineReason::UnsupportedFileType
                | QuarantineReason::DlpViolation
                | QuarantineReason::TypeMismatch
                | QuarantineReason::CveGateBlocked
                | QuarantineReason::EncryptedArchive
                | QuarantineReason::MarkingMismatch
                | QuarantineReason::MipLabelMismatch
                | QuarantineReason::RmsProtected
                | QuarantineReason::DirtyWordMatch
                | QuarantineReason::CaveatBlocked
                | QuarantineReason::StructuredDataInvalid
                | QuarantineReason::KindNotAllowed
                | QuarantineReason::SignatureBroken
                | QuarantineReason::SignatureMissing
                | QuarantineReason::ChecksumMismatch
                | QuarantineReason::NotChecked
        )
    })
}

/// Content-policy hazards that CDR alone does NOT remediate (embedded protective markings,
/// MIP labels, RMS encryption, dirty words, caveats, or invalid structured schemas).
fn quarantine_item_has_content_policy_hazard(item: &TransferQuarantineItem) -> bool {
    item.reasons.iter().any(|r| {
        matches!(
            r,
            QuarantineReason::MarkingMismatch
                | QuarantineReason::MipLabelMismatch
                | QuarantineReason::RmsProtected
                | QuarantineReason::DirtyWordMatch
                | QuarantineReason::CaveatBlocked
                | QuarantineReason::StructuredDataInvalid
                | QuarantineReason::KindNotAllowed
                | QuarantineReason::SignatureBroken
                | QuarantineReason::SignatureMissing
                | QuarantineReason::ChecksumMismatch
                | QuarantineReason::NotChecked
        )
    })
}

/// Lift an item's effective source classification against any higher marking detected inside the
/// file so clearance and directional checks evaluate against `max(declared, detected)`.
fn effective_source_classification(
    state: &AppState,
    declared: &str,
    highest_detected: Option<&str>,
) -> String {
    let Some(det) = highest_detected.map(str::trim).filter(|s| !s.is_empty()) else {
        return declared.to_string();
    };
    state
        .markings()
        .max_classification(declared, det)
        .unwrap_or_else(|_| det.to_string())
}

/// Open a file if it has a password, and look for markings and words in it. Whoever sent it decides what is read
/// there, so this does not happen in the server itself.
async fn inspect_and_decrypt_off_thread(
    state: &AppState,
    bytes: Vec<u8>,
    filename: String,
    file_password: Option<String>,
    declared_classification: String,
    target_classification: String,
    dir_policy: DirectionalPolicy,
) -> ApiResult<(
    DecryptOutcome,
    Vec<u8>,
    Option<String>,
    ContentInspectionReport,
)> {
    let about = About::new(
        &filename,
        &declared_classification,
        &target_classification,
        &dir_policy,
        state.markings(),
    );
    let known = &dir_policy.decryption_passwords;
    let opened = checks::open(bytes.clone(), about, file_password, known).await?;
    let decrypt_failed_reason = match &opened.outcome {
        DecryptOutcome::FailedClosed { reason, .. } => Some(reason.clone()),
        _ => None,
    };
    let effective_bytes = opened.file.unwrap_or(bytes);
    Ok((
        opened.outcome,
        effective_bytes,
        decrypt_failed_reason,
        opened.report,
    ))
}

/// Inspect what the rebuild step produced, if it changed anything, and return the report about both
/// files. What is released is the rebuilt one.
#[allow(clippy::too_many_arguments)]
async fn inspect_rebuilt(
    state: &AppState,
    report: ContentInspectionReport,
    evaluated: &GatekeeperEvalOutput,
    original: &[u8],
    filename: &str,
    declared_classification: &str,
    target_classification: &str,
    dir_policy: &DirectionalPolicy,
) -> ApiResult<ContentInspectionReport> {
    let Some(rebuilt) = evaluated.cleaned_bytes().map(<[u8]>::to_vec) else {
        return Ok(report);
    };
    if rebuilt == original {
        return Ok(report);
    }
    let about = About::new(
        filename,
        declared_classification,
        target_classification,
        dir_policy,
        state.markings(),
    );
    Ok(checks::rebuilt(rebuilt, about, report).await?)
}

pub(crate) fn apply_content_reasons(
    reasons: &mut Vec<QuarantineReason>,
    reason_details: &mut Vec<String>,
    decrypt_failed_reason: Option<String>,
    content_report: &ContentInspectionReport,
) {
    if let Some(dec_msg) = decrypt_failed_reason {
        push_unique_reason(reasons, QuarantineReason::EncryptedArchive);
        reason_details.push(dec_msg);
    }
    if content_report.rms_protected {
        push_unique_reason(reasons, QuarantineReason::RmsProtected);
    }
    if content_report.exceeds_declared_classification
        || content_report.exceeds_target_classification
    {
        push_unique_reason(reasons, QuarantineReason::MarkingMismatch);
    }
    if content_report.mip_exceeds_target_classification {
        push_unique_reason(reasons, QuarantineReason::MipLabelMismatch);
    }
    if !content_report.dirty_word_hits.is_empty() {
        push_unique_reason(reasons, QuarantineReason::DirtyWordMatch);
    }
    if !content_report.blocked_caveat_hits.is_empty() {
        push_unique_reason(reasons, QuarantineReason::CaveatBlocked);
    }
    if content_report.has_kind_not_allowed {
        push_unique_reason(reasons, QuarantineReason::KindNotAllowed);
    }
    if content_report.has_broken_signature {
        push_unique_reason(reasons, QuarantineReason::SignatureBroken);
    }
    if content_report.lacks_signature {
        push_unique_reason(reasons, QuarantineReason::SignatureMissing);
    }
    if content_report.has_wrong_checksum {
        push_unique_reason(reasons, QuarantineReason::ChecksumMismatch);
    }
    if content_report.is_unread {
        push_unique_reason(reasons, QuarantineReason::NotChecked);
    }
    for msg in &content_report.hold_reasons {
        reason_details.push(msg.clone());
    }
}

/// Redact exact agency dirty-word patterns from non-admin responses so submitters cannot probe the
/// secret keyword list.
fn redact_content_report_for_non_admin(
    report: &ContentInspectionReport,
) -> ContentInspectionReport {
    let mut r = report.clone();
    if !r.dirty_word_hits.is_empty() {
        for hit in &mut r.dirty_word_hits {
            hit.term = "[redacted]".to_string();
        }
    }
    r
}

/// A PDF that was unlocked is another file than the one that somebody signed, so nobody can tell.
fn found_signatures(
    report: &ContentInspectionReport,
    was_locked: bool,
) -> Option<Vec<FileSignature>> {
    let is_pdf = report.format_inspected == "pdf";
    (!(was_locked && is_pdf)).then(|| report.signatures.clone())
}

fn extract_idempotency_key(req: &Request) -> ApiResult<Option<String>> {
    let Some(raw) = req.headers().get("idempotency-key") else {
        return Ok(None);
    };
    let text = raw.to_str().map_err(|_| {
        ApiError::BadRequest("Idempotency-Key header must be valid ASCII".to_string())
    })?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_IDEMPOTENCY_KEY_LEN {
        return Err(ApiError::BadRequest(format!(
            "Idempotency-Key must be at most {MAX_IDEMPOTENCY_KEY_LEN} characters"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(ApiError::BadRequest(
            "Idempotency-Key must not contain control characters".to_string(),
        ));
    }
    Ok(Some(trimmed.to_string()))
}

fn build_download_response(bytes: Vec<u8>, filename: &str) -> Response {
    let mut resp = Response::new(Body::from(bytes));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    save_as(resp.headers_mut(), filename, "download.bin");
    resp.headers_mut()
        .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    resp.headers_mut().insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; sandbox"),
    );
    resp.headers_mut().insert(
        CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate"),
    );
    resp.headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
    resp.headers_mut().insert(
        VARY,
        HeaderValue::from_static("Cookie, Authorization, X-Share-Passphrase"),
    );
    resp
}

/// As many as the decryption tries for one file.
const MAX_POLICY_PASSWORDS: usize = 32;

pub(crate) fn caller_has_explicit_role(user: &User, role: &str) -> bool {
    user.roles.iter().any(|r| r.eq_ignore_ascii_case(role))
}

pub(crate) fn caller_can_approve(caller: &CallerAuth) -> bool {
    caller.is_effective_admin() || caller_has_explicit_role(&caller.user, "approver")
}

pub(crate) fn caller_can_audit(caller: &CallerAuth) -> bool {
    caller.is_effective_admin() || caller_has_explicit_role(&caller.user, "auditor")
}

fn caller_can_view_quarantine_item(caller: &CallerAuth, item: &TransferQuarantineItem) -> bool {
    caller_can_approve(caller)
        || caller_can_audit(caller)
        || item.submitter.eq_ignore_ascii_case(&caller.user.username)
        // Whoever made the link that a partner sent it through is waiting for it.
        || item.sponsor.as_deref().is_some_and(|it| it.eq_ignore_ascii_case(&caller.user.username))
}

/// Whether a transfer is listed for `caller`: for reviewers, and whoever sent it, within all markings.
pub(crate) fn can_see_transfer(
    state: &AppState,
    caller: &CallerAuth,
    item: &TransferQuarantineItem,
) -> bool {
    is_cleared_for(state, &caller.user, item) && caller_can_view_quarantine_item(caller, item)
}

pub(crate) fn is_cleared_for(state: &AppState, user: &User, item: &TransferQuarantineItem) -> bool {
    [
        Some(item.classification.as_str()),
        Some(item.target_classification.as_str()).filter(|c| !c.trim().is_empty()),
        item.highest_detected_marking.as_deref(),
    ]
    .into_iter()
    .flatten()
    .all(|marking| state.ensure_accessible(user, marking).is_ok())
}

/// Whether somebody is a reviewer who is cleared for a transfer. It can still be their own, see [`is_own`].
pub(crate) fn may_decide(state: &AppState, user: &User, item: &TransferQuarantineItem) -> bool {
    gantry_models::user_can_approve(user) && is_cleared_for(state, user, item)
}

/// Whether somebody sent it, or is behind the link or the connector that it came through. Then others decide about it.
pub(crate) fn is_own(user: &User, item: &TransferQuarantineItem) -> bool {
    let is_theirs = |name: &str| check_separation_of_duties(name, &user.username).is_err();
    is_theirs(&item.submitter)
        || item.sponsor.as_deref().is_some_and(is_theirs)
        || is_own_mail(user, item)
}

/// A held mail names its sender by address, which is not the name of an account.
fn is_own_mail(user: &User, item: &TransferQuarantineItem) -> bool {
    let Some(mail) = &item.mail else {
        return false;
    };
    let own = user.email.as_deref().map(str::trim);
    let mut from = mail.from_addresses.clone();
    if from.is_empty() {
        // It was held by a version that did not note them.
        from = crate::smtp_gateway::addresses_of(mail.from.as_deref().unwrap_or_default());
    }
    let mut addresses = from.iter().map(String::as_str).chain([mail.sender.trim()]);
    own.filter(|it| !it.is_empty())
        .is_some_and(|own| addresses.any(|it| own.eq_ignore_ascii_case(it)))
}

fn compute_transfer_request_hash(parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 {
            hasher.update([0u8]);
        }
        hasher.update(part.as_bytes());
    }
    hex::encode(hasher.finalize())
}

pub(crate) fn push_unique_reason(reasons: &mut Vec<QuarantineReason>, reason: QuarantineReason) {
    if !reasons.contains(&reason) {
        reasons.push(reason);
    }
}

/// Why the Gatekeeper does not let a file go, for the list of transfers.
pub(crate) fn gatekeeper_reasons(
    gk_eval: &GatekeeperEvalOutput,
    reasons: &mut Vec<QuarantineReason>,
    details: &mut Vec<String>,
) {
    for stage in &gk_eval.decision.stages {
        match (stage.stage.as_str(), stage.status.as_str()) {
            ("true_type", "blocked") => {
                push_unique_reason(reasons, QuarantineReason::TypeMismatch);
            }
            ("malware_scan", "blocked" | "quarantined") => {
                push_unique_reason(reasons, QuarantineReason::ThreatScoreExceeded);
            }
            ("proactive_dlp", "blocked" | "quarantined") => {
                push_unique_reason(reasons, QuarantineReason::DlpViolation);
            }
            ("vuln_sbom", "blocked" | "quarantined") => {
                push_unique_reason(reasons, QuarantineReason::CveGateBlocked);
            }
            // Nobody knows what is in the file, which is no better than if something had been found.
            (_, "error" | "busy" | "incomplete") => {
                push_unique_reason(reasons, QuarantineReason::NotChecked);
            }
            _ => {}
        }
    }

    if let Some(ref cdr) = gk_eval.cdr_report {
        let is_encrypted = cdr.result_code == ProcessingResultCode::EncryptedArchive.code()
            || cdr.result_code == ProcessingResultCode::PasswordProtectedDocument.code();
        if is_encrypted && !gk_eval.decision.allowed {
            push_unique_reason(reasons, QuarantineReason::EncryptedArchive);
        }
        if cdr.outcome == CdrOutcome::Disallowed {
            push_unique_reason(reasons, QuarantineReason::CdrDisallowed);
        }
        if cdr.outcome == CdrOutcome::Unsupported && !gk_eval.decision.allowed {
            push_unique_reason(reasons, QuarantineReason::UnsupportedFileType);
        }
    }

    for reason in &gk_eval.decision.blocked_reasons {
        if !details.contains(reason) {
            details.push(reason.clone());
        }
    }
}

pub(crate) fn collect_quarantine_reasons(
    gk_eval: &GatekeeperEvalOutput,
    dir_eval: Option<&DirectionalEvalResult>,
    urgent: bool,
    urgent_justification: Option<&str>,
) -> (Vec<QuarantineReason>, Vec<String>) {
    let mut reasons = Vec::new();
    let mut details = Vec::new();

    if let Some(dir) = dir_eval {
        if dir.requires_human_approval {
            if dir.direction == TransferDirection::HighToLow {
                push_unique_reason(&mut reasons, QuarantineReason::HighToLowRelease);
            } else {
                push_unique_reason(&mut reasons, QuarantineReason::ManualHold);
            }
        }
        // The policy does not let it go because of what was found in it, even if that is only to be reported. Whoever
        // sent it can do something about that.
        let found = gk_eval
            .dlp_report
            .as_ref()
            .is_some_and(|it| it.total_matches > 0);
        let is_why = |it: &String| it.ends_with(gantry_core::directional::SENSITIVE_DATA_STOPS);
        if found && dir.reasons.iter().any(is_why) {
            push_unique_reason(&mut reasons, QuarantineReason::DlpViolation);
        }
        if !dir.allowed {
            push_unique_reason(&mut reasons, QuarantineReason::DirectionalBlocked);
        }
        details.extend(dir.reasons.iter().cloned());
    }

    gatekeeper_reasons(gk_eval, &mut reasons, &mut details);

    if urgent {
        push_unique_reason(&mut reasons, QuarantineReason::ManualHold);
        let detail = urgent_justification
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|j| format!("Urgent transfer flagged for expedited review: {j}"))
            .unwrap_or_else(|| "Urgent transfer flagged for expedited human review".to_string());
        details.push(detail);
    }

    (reasons, details)
}

/// Council H6: CDR gate passes ONLY when CDR actually ran and returned `Clean` or `Sanitised`.
/// Unsupported formats hold for human review when `require_cdr_before_release` is enabled.
pub(crate) fn is_cdr_clean_or_sanitized(gk_eval: &GatekeeperEvalOutput) -> bool {
    gk_eval
        .cdr_report
        .as_ref()
        .is_some_and(|rep| matches!(rep.outcome, CdrOutcome::Clean | CdrOutcome::Sanitised))
}

/// Council H6: DLP gate fails closed when DLP did not run (`None`), did not finish, or detected any matches
/// (even in detect-only mode) or blocked the payload.
pub(crate) fn is_dlp_blocked(gk_eval: &GatekeeperEvalOutput) -> bool {
    match gk_eval.dlp_report.as_ref() {
        Some(rep) => {
            rep.blocked || rep.truncated || rep.total_matches > 0 || !rep.findings.is_empty()
        }
        None => true,
    }
}

fn ensure_disjoint_non_nested_dirs(
    watch_dir: &StdPath,
    output_dir: &StdPath,
    quarantine_dir: &StdPath,
) -> ApiResult<()> {
    let pairs = [
        ("watch_subdir", watch_dir, "output_subdir", output_dir),
        (
            "watch_subdir",
            watch_dir,
            "quarantine_subdir",
            quarantine_dir,
        ),
        (
            "output_subdir",
            output_dir,
            "quarantine_subdir",
            quarantine_dir,
        ),
    ];
    for (name_a, a, name_b, b) in pairs {
        if a == b || a.starts_with(b) || b.starts_with(a) {
            return Err(ApiError::BadRequest(format!(
                "{name_a} and {name_b} must be distinct and non-nested directories"
            )));
        }
    }
    Ok(())
}

/// Council H5: Open a connector source file without following symlinks (`O_NOFOLLOW` on Unix),
/// verify `fstat` metadata on the open file descriptor (regular file, bounded size), and read
/// strictly up to `max_size + 1` bytes so a symlink swap cannot read arbitrary server files.
fn read_connector_file_nofollow(path: &StdPath, max_size: u64) -> Result<Vec<u8>, String> {
    use std::io::Read as _;

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("Failed opening file safely: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Failed inspecting open file metadata: {e}"))?;
    if !meta.file_type().is_file() {
        return Err("Target path is not a regular file".to_string());
    }
    if meta.len() == 0 || meta.len() > max_size {
        return Err(format!(
            "File size {} bytes outside allowed bounds (1..={max_size})",
            meta.len()
        ));
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(64 * 1024));
    file.take(max_size.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed reading file bytes: {e}"))?;
    if buf.is_empty() || (buf.len() as u64) > max_size {
        return Err(format!(
            "File size {} bytes outside allowed bounds (1..={max_size})",
            buf.len()
        ));
    }
    Ok(buf)
}

async fn write_file_atomic_in_dir(
    dir: &StdPath,
    filename: &str,
    bytes: &[u8],
) -> Result<PathBuf, String> {
    let dest = dir.join(filename);
    if tokio::fs::symlink_metadata(&dest)
        .await
        .is_ok_and(|m| m.file_type().is_symlink())
    {
        return Err(format!(
            "Refusing to overwrite symlink at '{}'",
            dest.display()
        ));
    }
    let tmp_name = format!(".tmp-{}-{filename}", Uuid::new_v4().simple());
    let tmp_path = dir.join(&tmp_name);
    let write_synced = async {
        use tokio::io::AsyncWriteExt;
        let mut f = tokio::fs::File::create(&tmp_path).await?;
        f.write_all(bytes).await?;
        // Callers may delete the only other copy next, so the data must be on disk first.
        f.sync_all().await
    };
    if let Err(e) = write_synced.await {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(format!("Failed writing temp output file: {e}"));
    }
    if let Err(err) = tokio::fs::rename(&tmp_path, &dest).await {
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return Err(format!("Failed finalizing output file: {err}"));
    }
    Ok(dest)
}

fn spawn_callback_delivery(
    callback_url: Option<String>,
    signing_secret: Option<String>,
    payload: Value,
) {
    let Some(url) = callback_url
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty())
    else {
        return;
    };
    tokio::spawn(async move {
        if let Err(err) = deliver_status_callback(&url, signing_secret.as_deref(), &payload).await {
            // The address is left out, because the rest of it can be a secret.
            tracing::warn!(error = %err, "transfer status callback delivery failed");
        }
    });
}

/// Council C2: Minimize callback payload to non-sensitive status metadata (no attacker-controlled
/// filename, classification, or quarantine reason strings that could act as a high->low covert channel).
fn build_transfer_callback_payload(
    event: &str,
    item: &TransferQuarantineItem,
    released: bool,
) -> Value {
    json!({
        "event": event,
        "transfer_id": item.id,
        "status": item.status,
        "released": released,
        "direction": item.direction,
        "updated_at": item.updated_at,
    })
}

/// The same for somebody outside. The audit log says when they tried a link that does not work.
fn let_in_by_link(state: &AppState, share: &ExternalShare, tries_left: u32) -> ApiResult<()> {
    let may = validate_share_access(state, share, tries_left);
    if let Err(ApiError::Forbidden(why)) = &may {
        crate::partner_stops::note_refused_link(state, share, why);
    }
    may
}

/// `tries_left` is how often this browser may take the file again, because its download broke off.
fn validate_share_access(
    state: &AppState,
    share: &ExternalShare,
    tries_left: u32,
) -> ApiResult<()> {
    if share.revoked {
        return Err(ApiError::Forbidden(
            "Share link has been revoked".to_string(),
        ));
    }
    if crate::partner_stops::is_link_stopped(&state.db().open_partner_stops()?, share) {
        // Whoever has the link need not learn that somebody noticed.
        return Err(ApiError::Forbidden(
            "This link does not work at the moment. Ask whoever gave it to you".to_string(),
        ));
    }
    let now = Utc::now();
    if now >= share.expires_at {
        return Err(ApiError::Forbidden("Share link has expired".to_string()));
    }
    let is_used_up = share.max_uses.is_some_and(|limit| share.use_count >= limit);
    if is_used_up && tries_left == 0 {
        return Err(ApiError::Forbidden(
            "Share link usage limit has been reached".to_string(),
        ));
    }
    if !state.no_auth {
        match state.db().get_user(&share.created_by)? {
            Some(creator) if creator.is_active => {}
            _ => {
                return Err(ApiError::Forbidden(
                    "Share link is no longer active".to_string(),
                ));
            }
        }
    }
    if let Some(ref qid) = share.quarantine_id {
        let Some(q_item) = state.db().get_quarantine_item(qid)? else {
            return Err(ApiError::Forbidden(
                "Underlying transfer release is no longer valid".to_string(),
            ));
        };
        if q_item.status != QuarantineStatus::ApprovedReleased
            || q_item.expires_at.is_some_and(|exp| exp <= now)
        {
            return Err(ApiError::Forbidden(
                "Underlying transfer release has expired or been revoked".to_string(),
            ));
        }
    }
    Ok(())
}

fn ok_no_store<T: Serialize>(data: T) -> ApiResult<Response> {
    let envelope = ApiEnvelope::with_status(StatusCode::OK.as_u16(), data, "");
    let body = serde_json::to_string(&envelope)?;
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp.headers_mut().insert(
        CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate"),
    );
    resp.headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
    Ok(resp)
}

const WRONG_PASSPHRASE: &str = "The passphrase is wrong. After 10 wrong ones in all, the link ends";

async fn verify_share_passphrase(
    state: &AppState,
    share: &ExternalShare,
    headers: &HeaderMap,
) -> ApiResult<()> {
    if !share.has_passphrase {
        return Ok(());
    }
    let provided = headers
        .get("x-share-passphrase")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::Unauthorized(
                "This share link requires a valid X-Share-Passphrase header".to_string(),
            )
        })?
        .to_string();

    let Some(hash) = share.passphrase_hash.clone() else {
        return Err(ApiError::Unauthorized(WRONG_PASSPHRASE.to_string()));
    };

    // Atomically pre-reserve an attempt slot BEFORE Argon2id verification so concurrent
    // bursts cannot bypass the 10-attempt lockout or exhaust blocking workers (F-8dd5f0651f).
    let rate_key = format!("share_pass:{}", share.id);
    if !state.try_consume_login_attempt(&rate_key, MAX_SHARE_PASSPHRASE_FAILURES) {
        return Err(ApiError::TooManyRequests(
            "Too many passphrase attempts; please wait before retrying".to_string(),
        ));
    }

    let _permit =
        state.argon2_semaphore.acquire().await.map_err(|_| {
            ApiError::Internal("Passphrase verification semaphore closed".to_string())
        })?;

    // Council M2: Offload Argon2 verification onto the blocking threadpool so bad passphrase
    // floods cannot starve Tokio async workers, and track persistent failures with auto-lockout.
    let valid = tokio::task::spawn_blocking(move || verify_password(&provided, &hash))
        .await
        .map_err(|e| ApiError::Internal(format!("Passphrase verification task failed: {e}")))?;

    if !valid {
        let auto_revoked = state
            .db()
            .record_share_passphrase_failure(&share.id, MAX_SHARE_PASSPHRASE_FAILURES)?;
        if auto_revoked {
            let _ = state.db().append_audit_log(
                &format!("external:{}", share.entity_name),
                "share.passphrase_lockout",
                &share.id,
                "revoked",
                json!({
                    "entity_name": share.entity_name,
                    "max_attempts": MAX_SHARE_PASSPHRASE_FAILURES,
                }),
            );
            let text = format!(
                "Somebody entered a wrong passphrase {MAX_SHARE_PASSPHRASE_FAILURES} times for a link that you made under \
                 Transfers, External shares, so Gantry ended the link. If it was your partner, make a new one, and tell \
                 them the passphrase by phone."
            );
            tell_the_owner(
                state,
                &share.created_by,
                "share.locked",
                "One of your links has ended",
                text,
            );
            return Err(ApiError::Forbidden(
                "Share link has been revoked after repeated failed passphrase attempts".to_string(),
            ));
        }
        return Err(ApiError::Unauthorized(WRONG_PASSPHRASE.to_string()));
    }
    state.clear_login_failures(&rate_key);
    Ok(())
}

// ============================================================================
// 1. Directional Cross-Domain Policies
// ============================================================================

/// Merge built-in directional policy presets with persisted custom overrides.
pub fn merged_directional_policies(state: &AppState) -> ApiResult<Vec<DirectionalPolicy>> {
    let mut by_name: BTreeMap<String, DirectionalPolicy> = BTreeMap::new();
    for preset in DirectionalPolicy::builtins() {
        by_name.insert(preset.name.clone(), preset);
    }
    for stored in state.db().list_directional_policies()? {
        by_name.insert(stored.name.clone(), stored);
    }

    let mut items = Vec::with_capacity(by_name.len());
    for builtin in policies::BUILTIN_DIRECTIONAL_POLICY_NAMES {
        if let Some(p) = by_name.remove(builtin) {
            items.push(p);
        }
    }
    items.extend(by_name.into_values());
    Ok(items)
}

/// `GET /api/v4/transfer/policy` — List built-in and custom directional cross-domain policies.
/// Sensitive policy secrets (`decryption_passwords`, `dirty_words`, `blocked_caveats`) are
/// redacted for non-admin callers.
pub async fn list_directional_policies(
    State(state): State<AppState>,
    caller: CallerAuth,
) -> ApiResult<ApiJson<Value>> {
    let mut items = merged_directional_policies(&state)?;
    for policy in &mut items {
        in_our_scheme(&state, policy);
    }
    if !caller.is_effective_admin() {
        for p in &mut items {
            p.decryption_passwords.clear();
            p.dirty_words.clear();
            p.blocked_caveats.clear();
        }
    }
    let total = items.len();
    ok(json!({
        "items": items,
        "total": total,
    }))
}

/// The policies that come with Gantry have their limit in another scheme than the one in use.
fn in_our_scheme(state: &AppState, policy: &mut DirectionalPolicy) {
    let limit = &mut policy.max_target_classification;
    if let Ok(shown) = state.markings().normalize_classification(limit, true) {
        *limit = shown;
    }
}

/// A policy for whoever approves a change to it. `null` if there is none.
fn directional_policy_now(state: &AppState, name: &str) -> ApiResult<Value> {
    let mut policy = state.db().get_directional_policy(name)?;
    if let Some(policy) = &mut policy {
        in_our_scheme(state, policy);
    }
    Ok(json!(policy))
}

/// `PUT /api/v4/transfer/policy/{name}` — Create or update a directional policy (Admin only).
pub async fn put_directional_policy(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(name): Path<String>,
    Json(mut policy): Json<DirectionalPolicy>,
) -> ApiResult<ApiJson<DirectionalPolicy>> {
    let normalized_name =
        validate_identifier_name(&name, "Directional policy")?.to_ascii_lowercase();
    let is_builtin = policies::is_builtin(
        &policies::BUILTIN_DIRECTIONAL_POLICY_NAMES,
        &normalized_name,
    );
    if normalized_name == "one-way-low-to-high"
        && (policy.allow_high_to_low || policy.allow_urgent_override)
    {
        return Err(ApiError::BadRequest(
            "Built-in 'one-way-low-to-high' diode policy cannot enable high-to-low release or urgent_override"
                .to_string(),
        ));
    }
    policy.name = normalized_name;
    policy.is_builtin = is_builtin;
    policy.description = policy.description.trim().to_string();
    policy.source_domain = policy.source_domain.trim().to_string();
    policy.target_domain = policy.target_domain.trim().to_string();
    policy.max_target_classification = policy.max_target_classification.trim().to_string();
    // Council M4: Validate max_target_classification on save if non-empty.
    if !policy.max_target_classification.is_empty() {
        policy.max_target_classification = state
            .markings()
            .normalize_classification(&policy.max_target_classification, true)
            .map_err(|e| ApiError::BadRequest(format!("Invalid max_target_classification: {e}")))?;
    }
    for (label, marking) in &mut policy.mip_label_map {
        if label.trim().is_empty() {
            return Err(ApiError::BadRequest(
                "A sensitivity label in 'mip_label_map' has no name".to_string(),
            ));
        }
        *marking = state
            .markings()
            .normalize_classification(marking, true)
            .map_err(|e| {
                ApiError::BadRequest(format!("The marking for the label '{label}' is wrong: {e}"))
            })?;
    }
    policy.trusted_signers = policy.trusted_signers.trim().to_string();
    let trusted = Trusted::read(&policy.trusted_signers)
        .map_err(|why| ApiError::BadRequest(format!("The trusted signers: {why}")))?;
    if policy.require_signature && trusted.is_empty() {
        return Err(ApiError::BadRequest(
            "Say whose signatures the policy trusts. Without that, no file could go through"
                .to_string(),
        ));
    }
    policy.rms_encrypted_policy = policy.rms_encrypted_policy.trim().to_ascii_lowercase();
    if !matches!(policy.rms_encrypted_policy.as_str(), "hold" | "block") {
        return Err(ApiError::BadRequest(
            "'rms_encrypted_policy' has to be 'hold' or 'block'".to_string(),
        ));
    }
    for list in [
        &mut policy.dirty_words,
        &mut policy.blocked_caveats,
        &mut policy.decryption_passwords,
    ] {
        list.retain(|entry| !entry.trim().is_empty());
        let mut seen = std::collections::HashSet::new();
        list.retain(|entry| seen.insert(entry.clone()));
    }
    if policy.decryption_passwords.len() > MAX_POLICY_PASSWORDS {
        return Err(ApiError::BadRequest(format!(
            "A policy can have {MAX_POLICY_PASSWORDS} passwords for locked files. More are not tried"
        )));
    }
    // No schema registry exists, so a named schema could never be checked. Refuse the setting
    // rather than accept a control that does nothing.
    if policy
        .structured_schema_name
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        return Err(ApiError::BadRequest(
            "structured_schema_name is not supported on transfer policies; validate payloads with /api/v4/gatekeeper/structured/validate"
                .to_string(),
        ));
    }
    policy.required_approvals = policy
        .required_approvals
        .clamp(1, gantry_models::MAX_REQUIRED_APPROVALS);
    policy.updated_at = Utc::now();

    let change = Change::new("directional_policy.save", &policy.name, json!(policy))
        .with_secrets(|field| field == "decryption_passwords");
    let now = {
        let (state, name) = (state.clone(), policy.name.clone());
        move || directional_policy_now(&state, &name)
    };
    let work = {
        let (state, admin) = (state.clone(), admin.clone());
        async move {
            // In the words of this deployment, or the log would have changes of markings that nobody made.
            let before = directional_policy_now(&state, &policy.name)?;
            let before = (!before.is_null()).then_some(before);
            state.db().put_directional_policy(&policy)?;
            let _ = state.db().append_audit_log(
        &admin.username,
        "directional_policy.save",
        &policy.name,
        "success",
        with_changes(
            json!({
                "is_builtin": policy.is_builtin,
                "source_domain": policy.source_domain,
                "target_domain": policy.target_domain,
                "allow_low_to_high": policy.allow_low_to_high,
                "allow_high_to_low": policy.allow_high_to_low,
                "require_human_approval_high_to_low": policy.require_human_approval_high_to_low,
                "required_approvals": policy.required_approvals,
                "require_cdr_before_release": policy.require_cdr_before_release,
                "require_dlp_clean": policy.require_dlp_clean,
            }),
            before.as_ref(),
            &json!(policy),
        ),
    );

            ok(policy)
        }
    };
    agreed(&state, &admin, now, |_| Ok(Some(change)), work).await
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadSigners {
    /// One or more certificates in PEM format
    pub certificates: String,
}

/// `POST /api/v4/transfer/signers/read`: say what is in certificates, before a policy trusts them.
pub async fn read_signers(
    AdminUser(_): AdminUser,
    Json(ReadSigners { certificates }): Json<ReadSigners>,
) -> ApiResult<ApiJson<Vec<TrustedSigner>>> {
    let trusted = Trusted::read(&certificates).map_err(ApiError::BadRequest)?;
    ok(trusted.described())
}

/// `DELETE /api/v4/transfer/policy/{name}` — Delete a custom directional policy (Admin only).
pub async fn delete_directional_policy(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(name): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let normalized = name.trim().to_ascii_lowercase();
    let shipped = DirectionalPolicy::builtins()
        .into_iter()
        .find(|policy| policy.name == normalized);
    if let Some(shipped) = shipped {
        let mut after = shipped.clone();
        in_our_scheme(&state, &mut after);
        let change = Change::new("directional_policy.reset", &normalized, json!(after))
            .with_secrets(|field| field == "decryption_passwords");
        let now = {
            let (state, name) = (state.clone(), normalized.clone());
            move || directional_policy_now(&state, &name)
        };
        let work = {
            let (state, admin) = (state.clone(), admin.clone());
            async move {
                let before = directional_policy_now(&state, &normalized)?;
                state.db().put_directional_policy(&shipped)?;
                let _ = state.db().append_audit_log(
                    &admin.username,
                    "directional_policy.reset",
                    &normalized,
                    "success",
                    with_changes(
                        json!({}),
                        Some(&before),
                        &directional_policy_now(&state, &normalized)?,
                    ),
                );
                ok(json!({ "deleted": false, "reset": true, "name": normalized }))
            }
        };
        return agreed(&state, &admin, now, |_| Ok(Some(change)), work).await;
    }
    no_connector_uses(&state, &normalized)?;
    let waiting = state.db().transfers_waiting_under(&normalized)?;
    if waiting > 0 {
        let what = match waiting {
            1 => "One transfer waits".to_string(),
            more => format!("{more} transfers wait"),
        };
        return Err(ApiError::Conflict(format!(
            "{what} for a reviewer under this policy, and nobody could approve it without the policy. Decide about it first"
        )));
    }
    let change = Change::new("directional_policy.delete", &normalized, Value::Null)
        .with_secrets(|field| field == "decryption_passwords");
    let now = {
        let (state, name) = (state.clone(), normalized.clone());
        move || {
            no_connector_uses(&state, &name)?;
            directional_policy_now(&state, &name)
        }
    };
    let work = {
        let (state, admin) = (state.clone(), admin.clone());
        async move {
            if !state.db().delete_directional_policy(&normalized)? {
                return Err(ApiError::NotFound(format!(
                    "Directional policy '{normalized}' not found"
                )));
            }
            let _ = state.db().append_audit_log(
                &admin.username,
                "directional_policy.delete",
                &normalized,
                "success",
                json!({}),
            );
            ok(json!({ "deleted": true, "name": normalized }))
        }
    };
    agreed(&state, &admin, now, |_| Ok(Some(change)), work).await
}

fn no_connector_uses(state: &AppState, policy: &str) -> ApiResult<()> {
    refuse_if_connectors_use("directional policy", policy, state, |conn| {
        &conn.directional_policy_name
    })
}

/// Refuse to delete a profile or policy that connectors still name, because they would stop.
pub(crate) fn refuse_if_connectors_use(
    what: &str,
    name: &str,
    state: &AppState,
    named: impl Fn(&TransferConnector) -> &str,
) -> ApiResult<()> {
    let users: Vec<String> = state
        .db()
        .list_transfer_connectors()?
        .into_iter()
        .filter(|conn| named(conn).trim().eq_ignore_ascii_case(name))
        .map(|conn| conn.name)
        .collect();
    if users.is_empty() {
        return Ok(());
    }
    Err(ApiError::Conflict(format!(
        "Cannot delete {what} '{name}': still used by connector(s): {}",
        users.join(", ")
    )))
}

// ============================================================================
// 2. Controlled Transfer Submission
// ============================================================================

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct TransferSettings {
    policy: Option<String>,
    profile: Option<String>,
    source_domain: Option<String>,
    target_domain: Option<String>,
    classification: Option<String>,
    target_classification: Option<String>,
    urgent: Option<bool>,
    urgent_justification: Option<String>,
    callback_url: Option<String>,
    retention_days: Option<u32>,
    retention_purpose: Option<String>,
    #[serde(alias = "scan_threat")]
    run_scan: Option<bool>,
    #[serde(alias = "file_password")]
    password: Option<String>,
    /// The checksum that the sender of the file gave. Another file is refused.
    expected_sha256: Option<String>,
}

/// `POST /api/v4/transfer/submit` — Submit a controlled cross-domain transfer with optional
/// `Idempotency-Key`, directional policy enforcement, Gatekeeper evaluation, quarantine hold,
/// and HMAC-signed webhook callback delivery.
///
/// Checking a file can take minutes. With the header `Prefer: respond-async`, the answer comes as soon
/// as the file has arrived, and says where to ask for the result.
pub async fn submit_transfer(
    State(state): State<AppState>,
    caller: CallerAuth,
    req: Request,
) -> ApiResult<Response> {
    let idempotency_key = extract_idempotency_key(&req)?;
    let header_password = super::file_password_header(req.headers())?;
    let answers_at_once = transfer_checks::answers_at_once(req.headers());
    let (settings, file) = Upload::<TransferSettings>::read(req, &state, OtherBody::JsonOrFile)
        .await?
        .one_file()?;
    let station = stations::station_of(&state, &caller)?;
    let mut visit = None;
    if let Some(station) = &station {
        visit = stations::visit_now(&state, station)?;
        if visit.is_none() {
            return Err(ApiError::Forbidden("Nobody is at this station".to_string()));
        }
        if let Some(visitor) = visit.as_ref().and_then(|it| it.visitor.as_ref()) {
            stations::ensure_visitor_not_stopped(&state, station, visitor)?;
        }
    }
    let is_station = station.is_some();
    let visit_id = visit.as_ref().map(|it| it.id.clone());
    let settings = match visit {
        // Whoever is at a station does not choose the rules for their files. If an administrator changes the station,
        // that is for the next visitor: all files of one import follow the same rules.
        Some(visit) => TransferSettings {
            policy: Some(visit.policy_name),
            profile: Some(visit.profile_name),
            source_domain: Some(visit.source_domain),
            target_domain: Some(visit.target_domain),
            classification: Some(visit.classification),
            target_classification: Some(visit.target_classification),
            ..TransferSettings::default()
        },
        None => settings,
    };
    check_size(&state, &file.bytes)?;
    if let Some(expected) = settings.expected_sha256.as_deref() {
        is_as_expected(&state, &caller, &file, expected)?;
    }
    let password = match header_password {
        Some(password) => Some(password),
        None => super::file_password(settings.password.as_deref().unwrap_or_default())?,
    };
    let name = file.name.as_deref().unwrap_or("transfer.bin");
    let name = sanitize_metadata_filename(name, "transfer.bin");
    let checks = state.transfer_checks.clone();
    let owner = caller.user.username.clone();
    let sent = SentFile {
        settings,
        bytes: file.bytes,
        filename: name.clone(),
        password,
        idempotency_key,
        returns_file: !answers_at_once,
        says_why: !is_station,
        visit: visit_id,
    };
    // It goes on to the end even if the connection drops. The transfer is in the list then.
    let check = asked_from(origin(), check_and_send(state, caller, sent));
    let failed = |_| ApiError::Internal("Checking the file failed".to_string());
    if !answers_at_once {
        return tokio::spawn(check).await.map_err(failed)?;
    }

    let id = checks.start(&owner, &name)?;
    let check = tokio::spawn(without_hurry(check));
    tokio::spawn({
        let id = id.clone();
        async move {
            let reply = check.await.map_err(failed).and_then(|reply| reply);
            checks.finish(&id, reply.into_response()).await;
        }
    });
    let place = format!("/api/v4/transfer/checks/{id}");
    let accepted = json!({ "id": id, "filename": name, "state": "running", "url": place });
    let accepted = ApiEnvelope::with_status(StatusCode::ACCEPTED.as_u16(), accepted, "");
    let headers = [(axum::http::header::LOCATION, place)];
    Ok((StatusCode::ACCEPTED, headers, axum::Json(accepted)).into_response())
}

/// Refuse a file that has another SHA-256 than its sender said.
fn is_as_expected(
    state: &AppState,
    caller: &CallerAuth,
    file: &crate::request::SentFile,
    expected: &str,
) -> ApiResult<()> {
    let expected = expected.trim().to_ascii_lowercase();
    if expected.is_empty() {
        return Ok(());
    }
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ApiError::BadRequest(
            "'expected_sha256' has to be 64 digits from 0 to 9 and a to f".to_string(),
        ));
    }
    let found = sha256_hex(&file.bytes);
    if found == expected {
        return Ok(());
    }
    state.db().append_audit_log(
        &caller.user.username,
        "transfer.checksum",
        file.name.as_deref().unwrap_or_default(),
        "mismatch",
        json!({ "expected_sha256": expected, "sha256": found }),
    )?;
    Err(ApiError::BadRequest(format!(
        "This is not the file that the checksum is for. Its SHA-256 is {found}. Ask the sender for the file again"
    )))
}

/// A file that somebody sent, and what is to happen to it.
struct SentFile {
    settings: TransferSettings,
    bytes: Vec<u8>,
    filename: String,
    password: Option<String>,
    idempotency_key: Option<String>,
    /// Whether the reply has the file that is released.
    returns_file: bool,
    /// Whether the reply says what was found. Visitors could use that to try what gets through.
    says_why: bool,
    /// The visit at a station that it belongs to. By the time that it is checked, somebody else can stand there.
    visit: Option<String>,
}

async fn check_and_send(
    state: AppState,
    caller: CallerAuth,
    sent: SentFile,
) -> ApiResult<Response> {
    let user = caller.user.clone();
    let SentFile {
        settings,
        bytes,
        filename: final_filename,
        password: file_password,
        idempotency_key,
        returns_file,
        says_why,
        visit,
    } = sent;
    let TransferSettings {
        policy: policy_name,
        profile: profile_name,
        source_domain,
        target_domain,
        classification: classification_raw,
        target_classification: target_classification_raw,
        urgent,
        urgent_justification,
        callback_url,
        retention_days,
        retention_purpose,
        run_scan,
        password: _,
        expected_sha256: _,
    } = settings;

    let effective_policy_name = policy_name
        .unwrap_or_else(|| "one-way-low-to-high".to_string())
        .trim()
        .to_ascii_lowercase();
    let effective_profile_name = profile_name
        .unwrap_or_else(|| "default".to_string())
        .trim()
        .to_ascii_lowercase();

    let mut classification = state.declared_classification(&user, classification_raw.as_deref())?;
    let stated_classification = classification.clone();
    let orig_sha = sha256_hex(&bytes);
    // Council H2 + X-e792af1393 + F-6f72d4650f: If this exact artifact already exists in
    // Gantry's file registry, lift the effective source classification fail-closed (never
    // ignoring DisjointGroups) and never disclose the stored classification marking to
    // uncleared callers.
    if let Some(existing_file) = state.db().get_file(&orig_sha)? {
        let existing_accessible = !state.markings().enforce()
            || state
                .markings()
                .is_accessible(&user.classification, &existing_file.classification)
                .unwrap_or(false);
        if !existing_accessible {
            return Err(ApiError::Forbidden(
                "Transfer rejected: insufficient classification clearance for artifact".to_string(),
            ));
        }
        match state
            .markings()
            .max_classification(&classification, &existing_file.classification)
        {
            Ok(lifted) => {
                classification = lifted;
            }
            Err(_) => {
                return Err(ApiError::Forbidden(
                    "Transfer rejected: artifact classification is incompatible with requested source classification"
                        .to_string(),
                ));
            }
        }
        let lifted_accessible = !state.markings().enforce()
            || state
                .markings()
                .is_accessible(&user.classification, &classification)
                .unwrap_or(false);
        if !lifted_accessible {
            return Err(ApiError::Forbidden(
                "Transfer rejected: insufficient classification clearance for artifact".to_string(),
            ));
        }
    }

    let target_classification = match target_classification_raw.as_deref() {
        Some(raw) => state
            .markings()
            .normalize_classification(raw, true)
            .map_err(|e| ApiError::BadRequest(format!("Invalid target_classification: {e}")))?,
        None => classification.clone(),
    };

    let urgent_str = urgent.map(|b| b.to_string()).unwrap_or_default();
    let retention_days_str = retention_days.map(|d| d.to_string()).unwrap_or_default();
    let run_scan_str = run_scan.map(|b| b.to_string()).unwrap_or_default();
    let password_hash = file_password
        .as_deref()
        .map(|p| sha256_hex(p.as_bytes()))
        .unwrap_or_default();
    let request_hash = compute_transfer_request_hash(&[
        &user.username,
        &final_filename,
        &orig_sha,
        &effective_policy_name,
        &effective_profile_name,
        &classification,
        &target_classification,
        source_domain.as_deref().unwrap_or(""),
        target_domain.as_deref().unwrap_or(""),
        &urgent_str,
        urgent_justification.as_deref().unwrap_or(""),
        callback_url.as_deref().unwrap_or(""),
        &retention_days_str,
        retention_purpose.as_deref().unwrap_or(""),
        &run_scan_str,
        &password_hash,
    ]);

    let scoped_idem_key = idempotency_key
        .as_ref()
        .map(|k| format!("transfer:{}:{k}", user.username));
    let mut idem_guard: Option<IdempotencyClaimGuard> = None;
    if let Some(ref scoped_key) = scoped_idem_key {
        if let Some(existing) = state.db().claim_or_get_idempotency(
            scoped_key,
            &request_hash,
            Utc::now(),
            crate::seconds_per_request() as i64,
        )? {
            if existing.request_hash != request_hash {
                return Err(ApiError::Conflict(
                    "Idempotency-Key already used with different request payload".to_string(),
                ));
            }
            if existing.status_code == 102 {
                return Err(ApiError::Conflict(
                    "Transfer with this Idempotency-Key is currently in progress; retry shortly"
                        .to_string(),
                ));
            }
            // Council M1: Re-check user clearance before returning cached metadata.
            state.ensure_accessible(&user, &classification)?;
            let status = StatusCode::from_u16(existing.status_code).unwrap_or(StatusCode::OK);
            let replayed_body = match serde_json::from_str::<Value>(&existing.response_json) {
                Ok(mut val) => {
                    if let Some(obj) = val.get_mut("api_response").and_then(Value::as_object_mut) {
                        obj.insert("idempotent_replay".to_string(), Value::Bool(true));
                    }
                    serde_json::to_string(&val).unwrap_or(existing.response_json)
                }
                Err(_) => existing.response_json,
            };
            let mut resp = Response::new(Body::from(replayed_body));
            *resp.status_mut() = status;
            resp.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            resp.headers_mut().insert(
                HeaderName::from_static("x-idempotency-replayed"),
                HeaderValue::from_static("true"),
            );
            return Ok(resp);
        }
        idem_guard = Some(IdempotencyClaimGuard::new(
            Arc::clone(state.db()),
            scoped_key.clone(),
            request_hash.clone(),
        ));
    }

    if let Some(ref url) = callback_url {
        if let Err(err) = validate_callback_url(url) {
            return Err(ApiError::Forbidden(format!(
                "Transfer callback_url rejected: {err}"
            )));
        }
    }

    let rules = Rules::read(state.db(), &effective_profile_name, &effective_policy_name)?;
    let (profile, dir_policy) = (rules.profile.clone(), rules.policy.clone());
    let (cdr_policy, dlp_policy) = (rules.cdr.clone(), rules.dlp.clone());
    let places = [
        source_domain.as_ref().unwrap_or(&dir_policy.source_domain),
        target_domain.as_ref().unwrap_or(&dir_policy.target_domain),
    ];
    let places = places.into_iter().map(String::as_str);
    ensure_not_stopped(&state, &user.username, "a transfer", places)?;

    state.filestore().put(&orig_sha, &bytes).await?;

    let cdr_passwords: Vec<String> = file_password
        .iter()
        .chain(dir_policy.decryption_passwords.iter())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .take(8)
        .map(str::to_string)
        .collect();

    // Priority 1 Items 1, 2, 3, 5: Off-thread decryption + protective markings, MIP labels,
    // RMS detection, caveats (AUSTEO/AGAO/REL TO), and per-policy dirty-word lists.
    let (decrypt_outcome, effective_bytes, decrypt_failed_reason, content_report) =
        inspect_and_decrypt_off_thread(
            &state,
            bytes.clone(),
            final_filename.clone(),
            file_password,
            classification.clone(),
            target_classification.clone(),
            dir_policy.clone(),
        )
        .await?;
    let was_decrypted = matches!(decrypt_outcome, DecryptOutcome::Decrypted { .. });
    let was_locked = !matches!(decrypt_outcome, DecryptOutcome::NotEncrypted);
    let effective_sha = if was_decrypted {
        let sha = sha256_hex(&effective_bytes);
        state.filestore().put(&sha, &effective_bytes).await?;
        Some(sha)
    } else {
        None
    };

    let should_scan = run_scan.unwrap_or(true);
    let scan_request = ReleaseScanRequest {
        bytes: effective_bytes.clone(),
        filename: final_filename.clone(),
        source: format!("transfer:{}", dir_policy.name),
        classification: classification.clone(),
        actor: user.username.clone(),
        clearance: Some(user.classification.clone()),
        scope: ScanScope::Full,
        timeout_secs: crate::seconds_to_scan(effective_bytes.len()),
    };
    let mut scan = if should_scan {
        state.engine.scan_for_release(scan_request.clone()).await
    } else {
        ReleaseScan::not_run(
            "Inline malware scan disabled by caller, so a person has to look at it",
        )
    };

    let mut effective_cdr_policy = cdr_policy.clone();
    effective_cdr_policy.decryption_passwords = cdr_passwords;

    let mut gk_eval = evaluate_gatekeeper_isolated(
        &state,
        effective_bytes.clone(),
        final_filename.clone(),
        scan.score,
        classification.clone(),
        profile.clone(),
        effective_cdr_policy,
        dlp_policy.clone(),
    )
    .await?;
    if should_scan {
        state
            .engine
            .scan_copy(
                &mut scan,
                gk_eval.cleaned_bytes(),
                rules.profile.max_threat_score,
                &scan_request,
            )
            .await;
    }
    scan.annotate(&mut gk_eval.decision);
    let content_report = inspect_rebuilt(
        &state,
        content_report,
        &gk_eval,
        &effective_bytes,
        &final_filename,
        &classification,
        &target_classification,
        &dir_policy,
    )
    .await?;
    let effective_src_cls = effective_source_classification(
        &state,
        &classification,
        content_report.highest_detected_marking.as_deref(),
    );

    let cdr_ok = is_cdr_clean_or_sanitized(&gk_eval) && decrypt_failed_reason.is_none();
    let dlp_blocked = is_dlp_blocked(&gk_eval);
    let dir_eval = evaluate_stated_and_found(
        state.markings(),
        &dir_policy,
        (&classification, &effective_src_cls),
        &target_classification,
        cdr_ok,
        dlp_blocked,
    );

    let clean_sha256 = if let Some(clean_bytes) = gk_eval.cleaned_bytes() {
        let sha = sha256_hex(clean_bytes);
        state.filestore().put(&sha, clean_bytes).await?;
        Some(sha)
    } else if was_decrypted {
        // Ensure inspected plaintext bytes (never the encrypted wrapper) are stored for release.
        effective_sha.clone()
    } else {
        None
    };
    let copy = gk_eval.cleaned_bytes().unwrap_or(&effective_bytes);
    note_copy(
        state.db(),
        clean_sha256.as_deref(),
        &orig_sha,
        &final_filename,
        copy,
    )
    .await;

    let clean = clean_sha256.as_deref();
    state
        .engine
        .hold_if_listed_since(&mut scan, &orig_sha, clean);
    let urgent_flag = urgent.unwrap_or(false);
    // What comes in is no loss, however much it is.
    let comes_in = matches!(
        dir_eval.direction,
        TransferDirection::LowToHigh
            | TransferDirection::OneWayLowToHigh
            | TransferDirection::ExternalIngress
    );
    let too_many = match comes_in {
        true => None,
        false => crate::many_files::why_it_waits(&state, &user)?,
    };
    let evidence = Evidence {
        scan: &scan,
        gatekeeper: &gk_eval,
        content: &content_report,
        direction: &dir_eval,
        not_opened: decrypt_failed_reason,
        rules: &rules,
        urgent: urgent_flag.then_some(urgent_justification.as_deref()),
        also: too_many
            .map(|why| (QuarantineReason::ManualHold, why))
            .into_iter()
            .collect(),
    };
    let (ruling, reasons, reason_details) = rule(&state, evidence);
    let released = ruling == Ruling::Goes;
    let item_status = ruling.status();
    let remediation_steps = remediation_steps_for_reasons(&reasons);

    let now = Utc::now();
    let expires_at = state.db().end_of_transfer(retention_days, now);

    let mut summary = gatekeeper_summary_json(&gk_eval, &scan, was_decrypted);
    if let Some(visit) = visit {
        summary[stations::VISIT] = json!(visit);
    }
    let item = TransferQuarantineItem {
        mail: None,
        id: format!("tx-{}", &Uuid::new_v4().simple().to_string()[..16]),
        clean_filename: name_after_cleaning(&final_filename, &gk_eval),
        filename: final_filename,
        sha256: orig_sha,
        clean_sha256,
        size: bytes.len() as u64,
        file_type: gk_eval.decision.true_type.detected_type.clone(),
        source_domain: source_domain.unwrap_or_else(|| dir_policy.source_domain.clone()),
        target_domain: target_domain.unwrap_or_else(|| dir_policy.target_domain.clone()),
        classification,
        target_classification,
        highest_detected_marking: content_report.highest_detected_marking.clone(),
        signatures: found_signatures(&content_report, was_locked),
        direction: dir_eval.direction,
        policy_name: dir_policy.name.clone(),
        profile_name: profile.name.clone(),
        submitter: user.username.clone(),
        sponsor: None,
        status: item_status,
        reasons,
        reason_details,
        urgent: urgent_flag,
        urgent_justification,
        callback_url,
        retention_purpose,
        expires_at,
        created_at: now,
        updated_at: now,
        required_approvals: dir_policy
            .required_approvals
            .clamp(1, gantry_models::MAX_REQUIRED_APPROVALS),
        approvals: Vec::new(),
        earlier_decisions: Vec::new(),
        gatekeeper_summary: summary,
        quarantine_file_rel: None,
    };

    note_contents(&state, &item.sha256, &scan);
    state.db().put_quarantine_item(&item)?;
    let tx_sink_ev = gantry_core::SinkEvent::from_transfer(
        "transfer_submit",
        &item,
        &user.username,
        std::collections::BTreeMap::new(),
    );
    state.engine.sinks().enqueue_event(&tx_sink_ev);
    if let Some(ref cdr_rep) = gk_eval.cdr_report {
        let cdr_ev = gantry_core::SinkEvent::from_cdr_report(
            cdr_rep,
            &user.username,
            "transfer",
            &item.classification,
        );
        state.engine.sinks().enqueue_event(&cdr_ev);
    }
    let _ = state.db().append_audit_log(
        &user.username,
        "transfer.submit",
        &item.id,
        item.status.as_str(),
        with_arrival(json!({ "malware_scan": scan.audit_summary() }), &item),
    );

    // Council C2: Hold callbacks on HighToLow transfers until a human reviewer makes a decision,
    // preventing pre-review exfiltration signals.
    if item.callback_url.is_some() && item.direction != TransferDirection::HighToLow {
        let cb_payload = build_transfer_callback_payload("transfer.submitted", &item, released);
        spawn_callback_delivery(
            item.callback_url.clone(),
            state.callback_signing_secret.clone(),
            cb_payload,
        );
    }

    let clean_base64 = if released && returns_file {
        gk_eval
            .output_bytes
            .as_ref()
            .map(|b| STANDARD.encode(b))
            .or_else(|| {
                if was_decrypted {
                    Some(STANDARD.encode(&effective_bytes))
                } else {
                    None
                }
            })
    } else {
        None
    };

    let notif_event = match item.status {
        QuarantineStatus::ApprovedReleased => TransferNotificationEvent::Released,
        QuarantineStatus::Rejected => TransferNotificationEvent::Rejected,
        _ => TransferNotificationEvent::Held,
    };
    spawn_transfer_notification(
        TransferNotificationPayload {
            event: notif_event.as_str().to_string(),
            transfer_id: item.id.clone(),
            filename: item.filename.clone(),
            status: item.status.as_str().to_string(),
            submitter: item.submitter.clone(),
            source_domain: item.source_domain.clone(),
            target_domain: item.target_domain.clone(),
            classification: item.classification.clone(),
            target_classification: item.target_classification.clone(),
            summary: match item.status {
                QuarantineStatus::ApprovedReleased => {
                    "The transfer policy allowed this file.".to_string()
                }
                QuarantineStatus::Rejected => {
                    "The policy does not let it go, and nobody can approve it.".to_string()
                }
                _ => "Nothing has gone yet. You get a mail when somebody has decided.".to_string(),
            },
            reasons: item
                .reasons
                .iter()
                .map(|r| r.as_str().to_string())
                .collect(),
            remediation_steps: remediation_steps.clone(),
            timestamp: now,
        },
        // Whoever sent a file that went at once has read so on the page. Of 400 files, that would be 400 mails.
        user.email.clone().filter(|_| !released),
        state.callback_signing_secret.clone(),
    );

    let visible_report = if caller.is_effective_admin() {
        content_report.clone()
    } else {
        redact_content_report_for_non_admin(&content_report)
    };
    let cached_response_data = match says_why {
        true => json!({
            "transfer": for_reviewers(&state, &item, &mut HashMap::new()),
            // Another one than the sender chose, if Gantry knows the file by a higher marking.
            "stated_classification": stated_classification,
            "directional": dir_eval,
            "gatekeeper": gk_eval.decision,
            "content_inspection": visible_report,
            "decryption": decrypt_outcome,
            "remediation_steps": remediation_steps,
            "released": released,
            "clean_base64": Value::Null,
            "idempotent_replay": false,
        }),
        false => json!({
            "transfer": { "id": item.id, "status": item.status },
            "released": released,
            "idempotent_replay": false,
        }),
    };
    let mut live_response_data = cached_response_data.clone();
    if let Value::Object(ref mut map) = live_response_data {
        map.insert(
            "clean_base64".to_string(),
            clean_base64.map(Value::String).unwrap_or(Value::Null),
        );
    }
    let live_envelope = ApiEnvelope::with_status(StatusCode::OK.as_u16(), live_response_data, "");
    let live_envelope_json = serde_json::to_string(&live_envelope)?;

    // Council M1 + X-2675d7d041 + X-6e7ad2c7bb: Never persist raw file bytes (`clean_base64`)
    // inside `idempotency_keys`, finalize atomically matching key + request_hash + status=102,
    // and disarm the RAII Drop guard only once finalized.
    if let Some(mut guard) = idem_guard {
        let cached_envelope =
            ApiEnvelope::with_status(StatusCode::OK.as_u16(), cached_response_data, "");
        match serde_json::to_string(&cached_envelope) {
            Ok(cached_json) => {
                let finalized_at = Utc::now();
                let rec = IdempotencyRecord {
                    key: guard.key.clone(),
                    request_hash: request_hash.clone(),
                    status_code: StatusCode::OK.as_u16(),
                    response_json: cached_json,
                    created_at: finalized_at,
                    expires_at: finalized_at + Duration::seconds(IDEMPOTENCY_TTL_SECS),
                };
                match state.db().finalize_idempotency_record(&rec) {
                    Ok(true) => {
                        guard.disarm();
                    }
                    Ok(false) => {
                        tracing::warn!(
                            key = %guard.key,
                            "idempotency claim was not finalized (lease expired or superseded)"
                        );
                    }
                    Err(err) => {
                        tracing::error!(
                            key = %guard.key,
                            error = %err,
                            "failed finalizing idempotency record"
                        );
                    }
                }
            }
            Err(err) => {
                tracing::error!(
                    key = %guard.key,
                    error = %err,
                    "failed serializing cached idempotency response"
                );
            }
        }
    }

    let mut resp = Response::new(Body::from(live_envelope_json));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    Ok(resp)
}

// ============================================================================
// 3. Quarantine Queue, Separation-of-Duties Approval & Released Download
// ============================================================================

/// Query parameters for `GET /api/v4/transfer/quarantine`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct QuarantineListQuery {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    /// How many of the items the caller may see to skip.
    #[serde(default)]
    pub offset: Option<usize>,
    /// Only those that have this text in the name of the file, the sender, where they come from or go to, the mail, or the
    /// reasons.
    #[serde(default)]
    pub q: Option<String>,
}

/// Request payload for `POST /api/v4/transfer/quarantine/{id}/review`.
#[derive(Debug, Clone, Deserialize)]
pub struct ReviewQuarantineRequest {
    pub action: String,
    #[serde(default)]
    pub justification: String,
    #[serde(default)]
    pub urgent_override: bool,
}

/// `GET /api/v4/transfer/quarantine` — List quarantined transfers filtered by clearance and role.
pub async fn list_quarantine(
    State(state): State<AppState>,
    caller: CallerAuth,
    Query(q): Query<QuarantineListQuery>,
) -> ApiResult<ApiJson<Value>> {
    let offset = q.offset.unwrap_or(0);
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let (items, has_more) = match q.q.as_deref().map(str::trim).filter(|it| !it.is_empty()) {
        None => visible_quarantine_items(&state, &caller, q.status.as_deref(), offset, limit)?,
        // It reads all of them.
        Some(text) => {
            let (state, caller, text) = (state.clone(), caller.clone(), text.to_lowercase());
            let status = q.status.clone();
            let search = move || {
                let status = status.as_deref();
                find_quarantine_items(&state, &caller, status, offset, limit, |it| {
                    has_text(it, &text)
                })
            };
            let found = tokio::task::spawn_blocking(search).await;
            found.map_err(|e| ApiError::Internal(format!("The search failed: {e}")))??
        }
    };
    let total = items.len();
    let mut known = HashMap::new();
    let items: Vec<Value> = items
        .iter()
        .map(|item| for_reviewers(&state, item, &mut known))
        .collect();
    ok(json!({
        "items": items,
        "total": total,
        "offset": offset,
        "limit": limit,
        "has_more": has_more,
    }))
}

/// Transfers that `caller` may see, newest first, and whether there are more after them.
///
/// Items the caller may not see are passed over rather than counted. Otherwise a busy system would
/// hide people's own transfers from them, and older ones still waiting from reviewers.
pub(crate) fn visible_quarantine_items(
    state: &AppState,
    caller: &CallerAuth,
    status: Option<&str>,
    offset: usize,
    limit: usize,
) -> ApiResult<(Vec<TransferQuarantineItem>, bool)> {
    find_quarantine_items(state, caller, status, offset, limit, |_| true)
}

/// Whether what people see of a transfer in the list has this text, in small letters.
fn has_text(item: &TransferQuarantineItem, text: &str) -> bool {
    let has = |it: &str| it.to_lowercase().contains(text);
    let mail = item.mail.as_ref();
    [
        &item.filename,
        &item.id,
        &item.submitter,
        &item.source_domain,
        &item.target_domain,
        &item.sha256,
    ]
    .into_iter()
    .any(|it| has(it))
        || mail.is_some_and(|it| {
            it.subject.as_deref().is_some_and(has)
                || it.from.as_deref().is_some_and(has)
                || it.recipients.iter().any(|it| has(it))
        })
        || item.reason_details.iter().any(|it| has(it))
}

fn find_quarantine_items(
    state: &AppState,
    caller: &CallerAuth,
    status: Option<&str>,
    offset: usize,
    limit: usize,
    is_wanted: impl Fn(&TransferQuarantineItem) -> bool,
) -> ApiResult<(Vec<TransferQuarantineItem>, bool)> {
    let sees_all = caller_can_approve(caller) || caller_can_audit(caller);
    let submitter = (!sees_all).then_some(caller.user.username.as_str());

    let mut visible = Vec::new();
    let mut to_skip = offset;
    let mut position = None;
    loop {
        let (page, next) = state
            .db()
            .quarantine_page(status, submitter, position.as_ref(), 500)?;
        let shown = page
            .into_iter()
            .filter(|item| is_wanted(item) && can_see_transfer(state, caller, item));
        for item in shown {
            if to_skip > 0 {
                to_skip -= 1;
            } else if visible.len() == limit {
                return Ok((visible, true));
            } else {
                visible.push(item);
            }
        }
        if next.is_none() {
            return Ok((visible, false));
        }
        position = next;
    }
}

/// A transfer, and whether only an administrator can release it, so that approvers read that before they decide, and
/// not afterwards. `known` has the policies that were read already.
fn for_reviewers(
    state: &AppState,
    item: &TransferQuarantineItem,
    known: &mut HashMap<String, Option<DirectionalPolicy>>,
) -> Value {
    let is_waiting = item.status == QuarantineStatus::PendingReview;
    let leaves = item.clean_sha256.as_ref().unwrap_or(&item.sha256);
    // What cannot be read counts as bad news.
    let (has_news, is_malware) = match is_waiting {
        false => (false, false),
        true => match news_since(state, item, &[leaves, &item.sha256], None) {
            Err(_) => (true, true),
            Ok(news) => {
                let is_malware = |it| {
                    let said = says_known_malware(state, it);
                    said.map_or(true, |said| said.unwrap_or(true))
                };
                (!news.is_empty(), news.iter().any(is_malware))
            }
        },
    };
    let needs_administrator = is_waiting && {
        let policy = known
            .entry(item.policy_name.clone())
            .or_insert_with(|| policies::directional_policy(state.db(), &item.policy_name).ok());
        policy.as_ref().is_none_or(|policy| {
            let direction = live_direction(state, item, policy);
            has_news
                || lacks_an_antivirus(state, item).unwrap_or(true)
                || refused_to_approvers(item, &direction, policy).is_some()
        })
    };
    let until = reopen_until(state, item);
    let who_can_release = is_waiting.then(|| {
        match is_malware || is_known_malware(item) || needs_resubmission(item) {
            true => "nobody",
            false => who_can_release(state, item, needs_administrator),
        }
    });
    let is_public = item
        .classification
        .eq_ignore_ascii_case(state.markings().unrestricted());
    let is_out = item.status == QuarantineStatus::ApprovedReleased && item.mail.is_none();
    let can_be_shared = is_out
        && !needs_resubmission(item)
        && (is_public || is_released_to_outsiders(state, item, "", Utc::now()));
    let mut item = json!(item);
    item["who_can_release"] = json!(who_can_release);
    item["can_be_shared"] = json!(can_be_shared);
    item["needs_administrator"] = json!(needs_administrator);
    item["reopen_until"] = json!(until);
    // For the question before a rejection.
    item["rejected_days"] = json!(state.db().rejected_days());
    item
}

/// `approver`, `administrator`, or `nobody`. Whoever waits for a decision that nobody can make has to do something else.
fn who_can_release(
    state: &AppState,
    item: &TransferQuarantineItem,
    needs_administrator: bool,
) -> &'static str {
    let Ok(policy) = policies::directional_policy(state.db(), &item.policy_name) else {
        return "nobody";
    };
    let goes_down = item.direction == TransferDirection::HighToLow
        || live_direction(state, item, &policy).direction == TransferDirection::HighToLow;
    let is_locked = item.reasons.contains(&QuarantineReason::RmsProtected);
    match needs_administrator {
        _ if is_locked || (goes_down && !policy.allow_high_to_low) => "nobody",
        true if !policy.allow_urgent_override => "nobody",
        true => "administrator",
        false => "approver",
    }
}

/// The links that rest on a transfer, for whoever sent the file: whether the partner has taken it.
fn links_of(state: &AppState, item: &TransferQuarantineItem) -> ApiResult<Value> {
    let links = state.db().shares_for_quarantine(&item.id)?;
    let stops = state.db().open_partner_stops()?;
    let links = links
        .iter()
        .filter(|it| it.mode != ShareMode::WriteOnly)
        .map(|it| {
            json!({
                "is_stopped": crate::partner_stops::is_link_stopped(&stops, it),
                "partner": it.entity_name, "made_by": it.created_by, "made_at": it.created_at,
                "expires_at": it.expires_at, "has_ended": it.revoked, "downloads": it.use_count,
                "broken_off": it.broken_off, "last_at": it.last_accessed_at,
            })
        });
    Ok(links.collect())
}

/// `GET /api/v4/transfer/quarantine/{id}` — Fetch a single quarantined transfer item.
pub async fn get_quarantine(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let item = item_for(&state, &caller, &id)?;
    let mut answer = for_reviewers(&state, &item, &mut HashMap::new());
    answer["links"] = links_of(&state, &item)?;
    let was_withdrawn = item
        .approvals
        .last()
        .is_some_and(|it| it.action == "withdraw");
    if was_withdrawn && (caller_can_approve(&caller) || caller_can_audit(&caller)) {
        answer["had_left_to"] = json!(who_has_it(&state, &item)?);
    }
    ok(answer)
}

/// A transfer, if the caller may see it.
fn item_for(state: &AppState, caller: &CallerAuth, id: &str) -> ApiResult<TransferQuarantineItem> {
    let item = item_they_are_cleared_for(state, caller, id)?;
    if !caller_can_view_quarantine_item(caller, &item) {
        return Err(ApiError::Forbidden(
            "Insufficient permissions to view this quarantined transfer".to_string(),
        ));
    }
    Ok(item)
}

/// The same for taking its release back. Whoever made the link that a file came through may do that too.
fn item_to_take_back(
    state: &AppState,
    caller: &CallerAuth,
    id: &str,
) -> ApiResult<TransferQuarantineItem> {
    let item = item_they_are_cleared_for(state, caller, id)?;
    let name = &caller.user.username;
    match &item.sponsor {
        Some(sponsor) if sponsor.eq_ignore_ascii_case(name) => Ok(item),
        _ => item_for(state, caller, id),
    }
}

fn item_they_are_cleared_for(
    state: &AppState,
    caller: &CallerAuth,
    id: &str,
) -> ApiResult<TransferQuarantineItem> {
    let user = &caller.user;
    let trimmed = id.trim();
    let item = state
        .db()
        .get_quarantine_item(trimmed)?
        .ok_or_else(|| ApiError::NotFound(format!("Transfer '{trimmed}' not found")))?;
    state.ensure_accessible(user, &item.classification)?;
    state.ensure_accessible(user, &item.target_classification)?;
    if let Some(ref detected_cls) = item.highest_detected_marking {
        state.ensure_accessible(user, detected_cls)?;
    }
    Ok(item)
}

/// Until when a transfer that somebody rejected can be put back for review. After that, its file is deleted.
fn reopen_until(state: &AppState, item: &TransferQuarantineItem) -> Option<DateTime<Utc>> {
    let is_over = matches!(
        item.status,
        QuarantineStatus::Rejected | QuarantineStatus::Remediated
    );
    // Without a decision, it was Gantry that rejected it, for what is in it.
    if !is_over || item.approvals.is_empty() {
        return None;
    }
    let days = i64::from(state.db().rejected_days());
    Some(item.updated_at + Duration::days(days)).filter(|until| *until > Utc::now())
}

/// Undo a rejection, or a release that was taken back, by mistake. Nothing leaves by it: the transfer waits again, and
/// needs all of its approvals again.
async fn put_back_for_review(
    state: &AppState,
    caller: &CallerAuth,
    mut item: TransferQuarantineItem,
    justification: &str,
) -> ApiResult<ApiJson<Value>> {
    let user = &caller.user;
    if justification.is_empty() {
        return Err(ApiError::BadRequest(
            "Say why the transfer is put back for review".to_string(),
        ));
    }
    let mail = item.mail.as_ref();
    let was_sent = mail.is_some_and(|it| it.delivery.is_some());
    if reopen_until(state, &item).is_none() || was_sent {
        return Err(ApiError::Conflict(
            "Only a transfer that somebody rejected in the last days can be put back for review. It has to be sent again"
                .to_string(),
        ));
    }
    let message = mail.map(|it| it.message_sha256.as_str());
    let needed = [
        Some(item.sha256.as_str()),
        item.clean_sha256.as_deref(),
        message,
    ];
    for sha256 in needed.into_iter().flatten() {
        if !state.filestore().exists(sha256).await? {
            return Err(ApiError::Conflict(
                "The file is deleted already, so it has to be sent again".to_string(),
            ));
        }
    }
    let (now, before, was) = (Utc::now(), item.updated_at, item.status);
    let decisions = std::mem::take(&mut item.approvals);
    let last = decisions
        .last()
        .map(|it| it.reviewer.clone())
        .unwrap_or_default();
    item.earlier_decisions.extend(decisions);
    item.earlier_decisions.push(ApprovalDecision {
        reviewer: user.username.clone(),
        action: "reopen".to_string(),
        justification: justification.to_string(),
        urgent_override: false,
        decided_at: now,
        looked_at: None,
    });
    item.status = QuarantineStatus::PendingReview;
    item.updated_at = now.max(before + chrono::Duration::microseconds(1));
    item.quarantine_file_rel = None;
    let soon = now + Duration::days(7);
    item.expires_at = item.expires_at.map(|it| it.max(soon));
    let detail = json!({
        "filename": item.filename, "sha256": item.sha256, "submitter": item.submitter, "was": was,
        "decided_before_by": last, "justification": justification,
    });
    let entry = (user.username.as_str(), super::log_checks::REOPENED, detail);
    if !(state.db()).decide_about_quarantine_item(&item.id, was, before, &item, entry)? {
        return Err(ApiError::Conflict(
            "Somebody else has just changed this transfer. Look at it again".to_string(),
        ));
    }
    if !last.eq_ignore_ascii_case(&user.username) {
        let text = format!(
            "A transfer that you had rejected or taken back waits for review again. {} has put it back. Open it under \
             Transfers to see why: {}",
            user.name, item.id
        );
        tell_the_owner(
            state,
            &last,
            "transfer.reopened",
            "A transfer waits for review again",
            text,
        );
    }
    let event = gantry_core::SinkEvent::from_transfer(
        "transfer_review",
        &item,
        &user.username,
        [("review_action".to_string(), "reopen".to_string())].into(),
    );
    state.engine.sinks().enqueue_event(&event);
    ok(for_reviewers(state, &item, &mut HashMap::new()))
}

/// What the policy says about a transfer now. It can have changed since the file came.
fn live_direction(
    state: &AppState,
    item: &TransferQuarantineItem,
    dir_policy: &DirectionalPolicy,
) -> DirectionalEvalResult {
    let found = item.highest_detected_marking.as_deref();
    let effective_src_cls = effective_source_classification(state, &item.classification, found);
    evaluate_stated_and_found(
        state.markings(),
        dir_policy,
        (&item.classification, &effective_src_cls),
        &item.target_classification,
        quarantine_item_cdr_ok(item),
        quarantine_item_dlp_blocked(item),
    )
}

/// What to tell a reviewer whose colleague was faster.
fn already_decided(state: &AppState, item: &TransferQuarantineItem) -> ApiError {
    let what = match item.status {
        QuarantineStatus::ApprovedReleased => "released",
        QuarantineStatus::Rejected => "rejected",
        QuarantineStatus::Remediated => "marked as remediated",
        QuarantineStatus::Expired => {
            return ApiError::Conflict("This transfer has expired. It has to be sent again".into())
        }
        QuarantineStatus::PendingReview => {
            return ApiError::Conflict(
                "Somebody else has just decided about this transfer. Look at it again".into(),
            )
        }
    };
    let text = match item.approvals.last() {
        Some(last) => format!("{} has {what} this transfer already", last.reviewer),
        None => format!("This transfer was {what} already"),
    };
    let more = match item.status {
        QuarantineStatus::ApprovedReleased => ". If that was a mistake, take the release back",
        _ if reopen_until(state, item).is_some() => {
            ". If that was a mistake, put it back for review"
        }
        _ => ". If that was a mistake, it has to be sent again",
    };
    ApiError::Conflict(format!("{text}{more}"))
}

/// Take back a release that was a mistake: nobody can get the file from Gantry any more, and its links end. Whoever sent
/// the file can do this too, because nothing leaves by it.
async fn withdraw_release(
    state: &AppState,
    caller: &CallerAuth,
    mut item: TransferQuarantineItem,
    justification: &str,
) -> ApiResult<ApiJson<Value>> {
    let user = &caller.user;
    let is_theirs = |name: &str| name.eq_ignore_ascii_case(&user.username);
    if !caller_can_approve(caller)
        && !is_theirs(&item.submitter)
        && !item.sponsor.as_deref().is_some_and(is_theirs)
    {
        return Err(ApiError::Forbidden(
            "Only approvers, administrators, and whoever sent the file can take a release back"
                .to_string(),
        ));
    }
    if justification.is_empty() {
        return Err(ApiError::BadRequest(
            "Say why the release is taken back".to_string(),
        ));
    }
    // Whoever sent a file can also call it off before anybody has decided. Reviewers have a decision for that.
    let is_own = is_theirs(&item.submitter) || item.sponsor.as_deref().is_some_and(is_theirs);
    let who = Taker {
        account: &user.username,
        name: &user.name,
        is_own,
        is_outside: false,
    };
    let (taken, links) = take_back(state, &who, item, justification).await?;
    item = taken;
    let left = who_has_it(state, &item)?;
    let mut answer = for_reviewers(state, &item, &mut HashMap::new());
    answer["had_left"] = json!(left.len());
    // Whoever sent it may not know all of these people and partners.
    if caller_can_approve(caller) || caller_can_audit(caller) {
        answer["had_left_to"] = json!(left);
    }
    answer["links_ended"] = json!(links);
    // Others had shared the same file before, and that is their decision.
    let copy = item.clean_sha256.as_deref().filter(|it| *it != item.sha256);
    let mut links_left: BTreeSet<String> = BTreeSet::new();
    for sha256 in [Some(item.sha256.as_str()), copy].into_iter().flatten() {
        let shares = state.db().shares_of_file(sha256)?.into_iter();
        let works = shares.filter(|it| validate_share_access(state, it, 0).is_ok());
        links_left.extend(works.map(|it| it.id));
    }
    answer["links_left"] = json!(links_left.len());
    ok(answer)
}

/// Who takes a file back.
struct Taker<'a> {
    /// The name of the account, or `external:` and the name of the partner.
    account: &'a str,
    name: &'a str,
    /// Whether they sent it, or it came through their link.
    is_own: bool,
    /// A partner. What people inside shared for other reasons is none of their business.
    is_outside: bool,
}

/// Take a release back, or call a transfer off that waits, and tell those whom it concerns. Returns the transfer as it is
/// then, and how many links ended with it.
async fn take_back(
    state: &AppState,
    who: &Taker<'_>,
    mut item: TransferQuarantineItem,
    justification: &str,
) -> ApiResult<(TransferQuarantineItem, usize)> {
    let is_theirs = |name: &str| name.eq_ignore_ascii_case(who.account);
    let is_own = who.is_own;
    let was = item.status;
    let is_waiting = was == QuarantineStatus::PendingReview && item.mail.is_none();
    if was != QuarantineStatus::ApprovedReleased && !(is_own && is_waiting) {
        return Err(ApiError::Conflict(
            "This transfer is not released, so there is nothing to take back".to_string(),
        ));
    }
    let claim = crate::held_mail::Claim::on(state, &item.id);
    // It can have been sent since it was read. While this holds the claim, nobody sends it.
    let now = state.db().get_quarantine_item(&item.id)?;
    item = now.ok_or_else(|| ApiError::NotFound("The transfer is gone".to_string()))?;
    if let Some(mail) = &mut item.mail {
        let is_gone = mail.delivery.as_ref().is_some_and(|it| {
            matches!(
                it.state,
                gantry_models::MailDeliveryState::Delivered
                    | gantry_models::MailDeliveryState::HeldAgain
            )
        });
        if is_gone || claim.is_none() {
            return Err(ApiError::Conflict(
                "The mail has gone to the mail server already, and cannot be taken back. Ask the recipients to delete it"
                    .to_string(),
            ));
        }
        mail.delivery = None;
    }
    if item.status != was {
        return Err(already_decided(state, &item));
    }
    if claim.is_none() {
        return Err(ApiError::Conflict(
            "A connector is just delivering this file. Try again in a minute. Gantry then says where it went"
                .to_string(),
        ));
    }
    let was_released = was == QuarantineStatus::ApprovedReleased;
    let had_approval = was_released && item.approvals.iter().any(|it| it.action == "approve");
    let action = if was_released { "withdraw" } else { "call_off" };
    let now = Utc::now();
    let before = item.updated_at;
    item.status = QuarantineStatus::Rejected;
    item.updated_at = now.max(before + chrono::Duration::microseconds(1));
    item.approvals.push(ApprovalDecision {
        reviewer: who.account.to_string(),
        action: action.to_string(),
        justification: justification.to_string(),
        urgent_override: false,
        decided_at: now,
        looked_at: None,
    });
    let detail = json!({
        "filename": item.filename, "sha256": item.sha256, "action": action,
        "submitter": item.submitter, "justification": justification,
        "had_left_to": who_has_it(state, &item)?,
    });
    let done = state.db().decide_about_quarantine_item(
        &item.id,
        was,
        before,
        &item,
        (who.account, "transfer.review", detail),
    )?;
    if !done {
        return Err(ApiError::Conflict(
            "Somebody else has just changed this transfer. Look at it again".to_string(),
        ));
    }
    // Without an approval, others may share the same file for reasons of their own.
    let links = end_links(state, who, &item, had_approval && !who.is_outside)?;
    if !is_theirs(&item.submitter) {
        let text = format!(
            "{} has taken back a file that you had sent. Nobody can get it from Gantry any more. Open Transfers to see why: {}",
            who.name, item.id
        );
        tell_the_owner(
            state,
            &item.submitter,
            "transfer.taken_back",
            "Your file was taken back",
            text,
        );
    }
    let sponsor = item.sponsor.as_deref().filter(|it| !is_theirs(it));
    if let Some(sponsor) = sponsor.filter(|_| item.submitter.starts_with("external:")) {
        let text = format!(
            "{} has taken back a file that came through your link: {}\n\nThe reason: {justification}. Nobody can get it \
             from Gantry any more. If you have a copy, delete it. {}",
            who.name, item.filename, item.id
        );
        let subject = format!("Taken back: {}", item.filename);
        tell_about_a_file(state, sponsor, "transfer.taken_back", &subject, text, &item);
    }
    // Only now, so that a download that was under way is in it. One that comes later is refused.
    // Partners and folders can have the same name as an account, so only entries of accounts count.
    let entries = (state.db())
        .audit_logs_about(&item.id, &["transfer.download", "transfer.receipt.issue"])?;
    let took = |it: &&AuditLogEntry| {
        it.outcome == "success" && (it.action == "transfer.download" || it.detail["bundle"] == true)
    };
    let people: BTreeSet<&str> = entries
        .iter()
        .filter(took)
        .map(|it| it.actor.as_str())
        .collect();
    let others = |name: &&str| !is_theirs(name) && !name.eq_ignore_ascii_case(&item.submitter);
    let others = others_than(sponsor, people.into_iter().filter(others));
    for person in others {
        let text = format!(
            "{} has taken back a file that you downloaded: {}\n\nThe reason: {justification}. Delete your copy, and tell \
             those whom you gave it to. {}",
            who.name, item.filename, item.id
        );
        let subject = format!("Delete your copy: {}", item.filename);
        tell_about_a_file(state, person, "transfer.taken_back", &subject, text, &item);
    }
    let event = gantry_core::SinkEvent::from_transfer(
        "transfer_review",
        &item,
        who.account,
        [("review_action".to_string(), action.to_string())].into(),
    );
    state.engine.sinks().enqueue_event(&event);
    Ok((item, links.len()))
}

/// Without the one who has heard of it already.
fn others_than<'a>(
    known: Option<&'a str>,
    people: impl Iterator<Item = &'a str> + 'a,
) -> impl Iterator<Item = &'a str> + 'a {
    people.filter(move |it| known.is_none_or(|known| !known.eq_ignore_ascii_case(it)))
}

const LINKS_ENDED: &str = "transfer.links_ended";
/// Why a link from before version 0.1.0 ended when somebody opened it.
const OLD_LINK_ENDED: &str =
    "when it was opened, because the file does not pass the checks for partners";

/// End the links that rest on a transfer, note which those were, and tell the people who made them.
fn end_links(
    state: &AppState,
    who: &Taker,
    item: &TransferQuarantineItem,
    also_same_file: bool,
) -> ApiResult<Vec<ExternalShare>> {
    let why = format!("with the transfer {}, by {}", item.id, who.account);
    let links = state
        .db()
        .revoke_shares_of(&item.id, also_same_file, &why)?;
    // Links for the same file do not say later that they ended with this transfer, and old links are deleted one day,
    // also those that somebody had ended before.
    let own = state.db().shares_for_quarantine(&item.id)?;
    let before = own
        .iter()
        .filter(|it| links.iter().all(|link| link.id != it.id));
    let ended: Vec<_> = links
        .iter()
        .chain(before)
        .map(|it| {
            let was_used = may_have_got_it(it);
            json!({ "id": it.id, "who": it.entity_name, "was_used": was_used, "at": it.last_accessed_at })
        })
        .collect();
    if !ended.is_empty() {
        state.db().append_audit_log(
            who.account,
            LINKS_ENDED,
            &item.id,
            "success",
            json!({ "links": ended }),
        )?;
    }
    let owners: BTreeSet<&str> = links.iter().map(|it| it.created_by.as_str()).collect();
    for owner in owners
        .into_iter()
        .filter(|it| !it.eq_ignore_ascii_case(who.account))
    {
        let count = links.iter().filter(|it| it.created_by == owner).count();
        let text = format!(
            "{} has ended {count} of your links for partners, because the file may not go out any more. Open Transfers to \
             see why: {}",
            who.name, item.id
        );
        tell_the_owner(
            state,
            owner,
            "share.ended",
            "Your link for a partner has ended",
            text,
        );
    }
    Ok(links)
}

/// Entries of the audit log that say that a file was handed out.
const HANDED_OUT: [&str; 5] = [
    LINKS_ENDED,
    "transfer.download",
    "transfer.receipt.issue",
    "connector.delivery",
    "transfer.submit",
];

/// Everybody and everything that got the file of a transfer from Gantry, as far as Gantry knows.
fn who_has_it(state: &AppState, item: &TransferQuarantineItem) -> ApiResult<Vec<Value>> {
    let mut left = Vec::new();
    let own = state.db().shares_for_quarantine(&item.id)?;
    let mut in_the_log: Vec<String> = Vec::new();
    for entry in state.db().audit_logs_about(&item.id, &HANDED_OUT)? {
        if entry.action == LINKS_ENDED {
            let links = entry.detail["links"].as_array().into_iter().flatten();
            let others = links.filter(|it| own.iter().all(|own| it["id"] != own.id));
            let used = others.filter(|it| it["was_used"] == true);
            for it in used {
                left.push(json!({ "who": it["who"], "at": it["at"] }));
                in_the_log.extend(it["id"].as_str().map(str::to_string));
            }
            continue;
        }
        let connector = entry.detail["connector"].as_str();
        let who = match entry.action.as_str() {
            "transfer.download" if entry.outcome == "success" => entry.actor.clone(),
            "transfer.receipt.issue" if entry.detail["bundle"] == true => entry.actor.clone(),
            "connector.delivery"
                if entry.outcome == "success" || entry.detail["may_have_arrived"] == true =>
            {
                format!(
                    "the folder or server of {}",
                    connector.unwrap_or("a connector")
                )
            }
            "transfer.submit" if entry.detail["output_file"].is_string() => {
                format!(
                    "the folder or server of {}",
                    connector.unwrap_or("a connector")
                )
            }
            _ => continue,
        };
        left.push(json!({ "who": who, "at": entry.ts }));
    }
    for (channel, at) in state.db().diode_bundles_of(&item.id)? {
        left.push(json!({ "who": format!("the diode channel {channel}"), "at": at }));
    }
    for (import, who, at) in state.db().drives_with(&item.id)? {
        left.push(json!({ "who": format!("the drive of import {import} ({who})"), "at": at }));
    }
    for share in own.iter().filter(|it| may_have_got_it(it)) {
        left.push(json!({ "who": share.entity_name, "at": share.last_accessed_at }));
    }
    // A file with the lowest marking can be shared without its transfer. It is the same file all the same.
    let copy = item.clean_sha256.as_deref().filter(|it| *it != item.sha256);
    let mut known: Vec<String> = own.into_iter().map(|it| it.id).chain(in_the_log).collect();
    for sha256 in [Some(item.sha256.as_str()), copy].into_iter().flatten() {
        for share in state.db().shares_of_file(sha256)? {
            if may_have_got_it(&share) && !known.contains(&share.id) {
                left.push(json!({ "who": share.entity_name, "at": share.last_accessed_at }));
                known.push(share.id);
            }
        }
    }
    Ok(left)
}

/// Whether a partner used a link to get a file. Nobody knows how much of a download that broke off has arrived.
fn may_have_got_it(share: &ExternalShare) -> bool {
    (share.use_count > 0 || share.broken_off > 0) && share.mode != ShareMode::WriteOnly
}

const KNOWN_MALWARE: &str =
    "This is known malware, so nobody can let it go. If the antivirus is wrong, an administrator \
     puts the file on the safelist, and it is sent again";

const KNOWN_SINCE: &str =
    "This file has become known as malware since it was scanned, so nobody can let it go. Reject \
     it. If the badlist or the antivirus is wrong, an administrator corrects the entry, or puts the \
     file on the safelist, and it is sent again";

/// Whether an antivirus or the badlist knew the file, something in it, or its cleaned copy when it came.
fn is_known_malware(item: &TransferQuarantineItem) -> bool {
    item.gatekeeper_summary["malware_evidence"]["known_malware"] == true
}

const FROM_BEFORE: &str =
    "An older version scanned this file, and its record does not say all that this version asks for. So nobody can let it go or get \
     it. Have it sent again";

/// A release needs evidence for the actual copy, even with an urgent override.
fn needs_resubmission(item: &TransferQuarantineItem) -> bool {
    let scan = &item.gatekeeper_summary["malware_evidence"];
    if item.gatekeeper_summary["redacted"] == true {
        // A decrypted original is not a redacted copy. For a hold on score, require
        // evidence from a version that carries redaction through the hold.
        let held_on_score = item
            .reasons
            .contains(&QuarantineReason::ThreatScoreExceeded)
            || matches!(
                gatekeeper_stage(item, "malware_scan"),
                Some("blocked" | "quarantined")
            );
        if sha_of_copy(item)
            .is_none_or(|sha| sha.is_empty() || sha.eq_ignore_ascii_case(&item.sha256))
            || (held_on_score && scan["asked_each_antivirus"] != true)
        {
            return true;
        }
    }
    let mut engines = scan["engines"].as_array().into_iter().flatten();
    let was_asked = |it: &Value| it["name"] == "MetaDefenderCore" || it["name"] == "IcapMultiAv";
    // Both give 1,000 points if they name malware. A profile that only reports threats noted no reason.
    let has_the_points = scan["score"].as_i64().is_some_and(|it| it >= 1000);
    let is_threat = has_the_points
        || item
            .reasons
            .contains(&QuarantineReason::ThreatScoreExceeded);
    // A mail is scanned again before it goes.
    item.mail.is_none()
        && is_threat
        && scan["asked_each_antivirus"] != true
        && engines.any(|it| was_asked(it) && it["status"] == "completed")
}

/// Whether no antivirus has scanned a file that waits, and that is not accepted now. An older version held it for
/// another reason, or it was accepted when the file came.
fn lacks_an_antivirus(state: &AppState, item: &TransferQuarantineItem) -> ApiResult<bool> {
    let evidence = &item.gatekeeper_summary["malware_evidence"];
    // A mail is scanned again before it goes.
    Ok(item.mail.is_none()
        && !antivirus_has_looked(evidence)
        && state.db().without_antivirus()?.is_none())
}

/// Why only an administrator can release a transfer, with an urgent override.
fn refused_to_approvers(
    item: &TransferQuarantineItem,
    direction: &DirectionalEvalResult,
    dir_policy: &DirectionalPolicy,
) -> Option<&'static str> {
    if !direction.allowed || item.reasons.contains(&QuarantineReason::DirectionalBlocked) {
        return Some(
            "The policy does not allow this to go. Only an administrator can release it, with Urgent override, if the policy allows that",
        );
    }
    // Read the stored results too. Older records can use a general hold reason.
    let summary = &item.gatekeeper_summary;
    if summary["malware_evidence"]["complete"] == false
        || summary["stages"].as_array().is_some_and(|stages| {
            stages.iter().any(|stage| {
                matches!(
                    stage["status"].as_str(),
                    Some("error" | "busy" | "incomplete")
                )
            })
        })
    {
        return Some("A check did not finish. Only an administrator can release this file, with Urgent override, if the policy allows that");
    }
    // Council H1 + C2: Refuse approving raw unsanitized artifacts OR content-policy hazards (marking mismatch, MIP
    // mismatch, dirty words, blocked caveats, invalid structured data) that CDR does not remove.
    // A copy that only lacks the sensitive data has everything else in it that the file is held for.
    let has_no_clean_copy = item.gatekeeper_summary["copy_only_lacks_data"] == true
        || sanitized_artifact_sha(item).is_none();
    let is_raw_hazard = has_no_clean_copy
        && (quarantine_item_has_active_hazard(item) || dir_policy.require_cdr_before_release);
    (is_raw_hazard || quarantine_item_has_content_policy_hazard(item)).then_some(
        "Something was found that cleaning does not take away. Only an administrator can release it, with Urgent override, if the policy allows that",
    )
}

/// What whoever sent a file has to do after a decision about it. Why it was held matters only if it does not go.
fn what_to_do_after(item: &TransferQuarantineItem, is_from_partner: bool) -> Vec<String> {
    let step = match item.status {
        QuarantineStatus::ApprovedReleased if is_from_partner => "Nothing has to be done. You can download it now.",
        QuarantineStatus::ApprovedReleased if item.mail.is_some() => "Nothing has to be done. The mail goes to its recipients.",
        QuarantineStatus::ApprovedReleased if item.submitter.starts_with("connector:") => "Nothing has to be done.",
        QuarantineStatus::ApprovedReleased => {
            "It may go now. If a partner is to download it, they need a link: ask a reviewer for one. The transfer in Gantry \
             says whether there is one already."
        }
        QuarantineStatus::PendingReview => "Somebody else has to approve it as well. You need to do nothing.",
        _ if is_from_partner => {
            "Tell the partner what has to change. Their page says only that the file was not accepted, and not why."
        }
        _ => return remediation_steps_for_reasons(&item.reasons),
    };
    vec![step.to_string()]
}

/// An urgent override goes against what the policy says, so others than whoever used it have to hear of it.
fn tell_about_override(
    state: &AppState,
    by: &User,
    item: &TransferQuarantineItem,
) -> ApiResult<()> {
    let mut others = state.db().list_users()?;
    others.retain(|it| {
        let has_to_know = it.is_admin || caller_has_explicit_role(it, "auditor");
        has_to_know && it.is_active && !it.username.eq_ignore_ascii_case(&by.username)
    });
    let text = format!(
        "{} released a transfer with an urgent override, so although its checks or its policy say that it must not go. Look at \
         it, and at the reason: {}\n\nIf it should not have gone, open it under Transfers and take it back.",
        by.name, item.id
    );
    let subject = "A file was released with an urgent override";
    crate::notices::tell(state, others, "transfer.urgent_override", subject, text);
    Ok(())
}

/// `POST /api/v4/transfer/quarantine/{id}/review` — Approve, reject, or remediate a quarantined
/// transfer with RBAC and strict Separation-of-Duties enforcement.
pub async fn review_quarantine(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(id): Path<String>,
    Json(req): Json<ReviewQuarantineRequest>,
) -> ApiResult<ApiJson<Value>> {
    let user = &caller.user;
    if req.action.trim().eq_ignore_ascii_case("withdraw") {
        let item = item_to_take_back(&state, &caller, &id)?;
        return withdraw_release(&state, &caller, item, req.justification.trim()).await;
    }
    if !caller_can_approve(&caller) {
        return Err(ApiError::Forbidden(
            "Approver or administrator role required to review quarantined transfers".to_string(),
        ));
    }
    state.ensure_second_factor(&caller, SecondFactorFor::Review, id.trim())?;
    if req.urgent_override && !caller.is_effective_admin() {
        return Err(ApiError::Forbidden(
            "Only an administrator with extended (E) privileges may use urgent_override"
                .to_string(),
        ));
    }

    let trimmed = id.trim();
    let mut item = state
        .db()
        .get_quarantine_item(trimmed)?
        .ok_or_else(|| ApiError::NotFound(format!("Transfer '{trimmed}' not found")))?;

    state.ensure_accessible(user, &item.classification)?;
    state.ensure_accessible(user, &item.target_classification)?;
    if let Some(ref detected_cls) = item.highest_detected_marking {
        state.ensure_accessible(user, detected_cls)?;
    }

    if let Err(sod_err) = check_separation_of_duties(&item.submitter, &user.username) {
        let sod_details = json!({
            "submitter": item.submitter,
            "sponsor": item.sponsor,
            "reviewer": user.username,
            "action": req.action,
            "reason": sod_err,
        });
        let _ = state.db().append_audit_log(
            &user.username,
            "transfer.sod_blocked",
            &item.id,
            "denied",
            sod_details.clone(),
        );
        let sod_ev = gantry_core::SinkEvent::from_audit(
            &user.username,
            "transfer.sod_blocked",
            &item.id,
            "denied",
            &sod_details,
        );
        state.engine.sinks().enqueue_event(&sod_ev);
        return Err(ApiError::Forbidden(
            "Separation of duties violation: submitter cannot review or approve their own transfer"
                .to_string(),
        ));
    }
    if is_own_mail(user, &item) {
        let _ = state.db().append_audit_log(
            &user.username,
            "transfer.sod_blocked",
            &item.id,
            "denied",
            json!({ "submitter": item.submitter, "reviewer": user.username, "action": req.action }),
        );
        return Err(ApiError::Forbidden(
            "Separation of duties violation: this mail was sent from your own address".to_string(),
        ));
    }
    // Council M1: Also enforce Separation of Duties against the sponsoring internal user who
    // created the external share dropbox or ran the watched-folder connector.
    if let Some(ref sponsor) = item.sponsor {
        if let Err(sod_err) = check_separation_of_duties(sponsor, &user.username) {
            let _ = state.db().append_audit_log(
                &user.username,
                "transfer.sod_blocked",
                &item.id,
                "denied",
                json!({
                    "submitter": item.submitter,
                    "sponsor": sponsor,
                    "reviewer": user.username,
                    "action": req.action,
                    "reason": sod_err,
                }),
            );
            return Err(ApiError::Forbidden(
                "Separation of duties violation: share or connector sponsor cannot review or approve transfers they sponsored"
                    .to_string(),
            ));
        }
    }

    let now = Utc::now();
    if req.action.trim().eq_ignore_ascii_case("reopen") {
        return put_back_for_review(&state, &caller, item, req.justification.trim()).await;
    }
    if req.action.trim().eq_ignore_ascii_case("send") {
        let item = crate::held_mail::send_now(&state, &user.username, item)?;
        return ok(for_reviewers(&state, &item, &mut HashMap::new()));
    }
    if item.status != QuarantineStatus::PendingReview {
        return Err(already_decided(&state, &item));
    }
    // Council H4: Reject review of items already past retention expiry even before housekeeping runs.
    if item.expires_at.is_some_and(|exp| exp <= now) {
        return Err(ApiError::Conflict(format!(
            "Transfer '{}' has expired and cannot be reviewed",
            item.id
        )));
    }

    let justification = req.justification.trim();
    if justification.is_empty() {
        return Err(ApiError::BadRequest(
            "Review justification must not be empty".to_string(),
        ));
    }

    let action = req.action.trim().to_ascii_lowercase();
    let leaves = item.clean_sha256.as_ref().unwrap_or(&item.sha256);
    let looked_at = state.db().last_look(&item.id, &user.username, leaves)?;
    let new_status = match action.as_str() {
        "approve" => {
            ensure_item_not_stopped(&state, &user.username, &item)?;
            if is_known_malware(&item) {
                return Err(ApiError::Forbidden(KNOWN_MALWARE.to_string()));
            }
            if needs_resubmission(&item) {
                return Err(ApiError::Forbidden(FROM_BEFORE.to_string()));
            }
            // X-de4cc246b4 & X-67cd454859: Fail closed if the governing directional policy was
            // deleted, and ALWAYS re-evaluate against the live DirectionalPolicy.
            let dir_policy =
                policies::directional_policy(state.db(), &item.policy_name).map_err(|_| {
                    ApiError::Forbidden(format!(
                        "Directional policy '{}' no longer exists; transfer cannot be approved",
                        item.policy_name
                    ))
                })?;
            let live_dir_eval = live_direction(&state, &item, &dir_policy);

            // Never allow approving RMS-encrypted artifacts whose contents could not be inspected.
            if item.reasons.contains(&QuarantineReason::RmsProtected) {
                return Err(ApiError::Forbidden(
                    "RMS-encrypted files cannot be inspected by the gateway and cannot be approved for release; remove RMS protection and resubmit"
                        .to_string(),
                ));
            }

            // Council H3: Never allow breaking a unidirectional diode (`allow_high_to_low == false`)
            // or using urgent_override when forbidden by policy.
            if (item.direction == TransferDirection::HighToLow
                || live_dir_eval.direction == TransferDirection::HighToLow)
                && !dir_policy.allow_high_to_low
            {
                return Err(ApiError::Forbidden(format!(
                    "Policy '{}' prohibits high-to-low release; this unidirectional block cannot be approved",
                    dir_policy.name
                )));
            }
            if req.urgent_override && !dir_policy.allow_urgent_override {
                return Err(ApiError::Forbidden(format!(
                    "Policy '{}' does not permit urgent_override",
                    dir_policy.name
                )));
            }
            let effective_override = caller.is_effective_admin()
                && req.urgent_override
                && dir_policy.allow_urgent_override;

            // The scan is from when the file came, and the reviewer sees only that.
            let files = [leaves.as_str(), &item.sha256];
            let news = news_since(&state, &item, &files, None)?;
            for reason in &news {
                if says_known_malware(&state, reason)?.unwrap_or(true) {
                    return Err(ApiError::Forbidden(KNOWN_SINCE.to_string()));
                }
            }
            if !effective_override && lacks_an_antivirus(&state, &item)? {
                return Err(ApiError::Forbidden(
                    "No antivirus has scanned this file to the end. Reject it, and have it sent again. If it has to go out, an administrator can approve it with an urgent override"
                        .to_string(),
                ));
            }
            if !effective_override && !news.is_empty() {
                return Err(ApiError::Forbidden(
                    "This file is known as malicious, and its scan did not say so. Reject it. If it has to go out, an administrator can approve it with an urgent override"
                        .to_string(),
                ));
            }

            if let Some(why) = refused_to_approvers(&item, &live_dir_eval, &dir_policy)
                .filter(|_| !effective_override)
            {
                return Err(ApiError::Forbidden(why.to_string()));
            }
            if dir_policy.require_look_before_approval && looked_at.is_none() {
                return Err(ApiError::Forbidden(
                    "The policy asks reviewers to look at the content of the file before they approve it"
                        .to_string(),
                ));
            }
            // Enforce multi-approver quorum (N-of-M distinct human reviewers):
            // 1. A reviewer cannot approve the same transfer twice.
            if item.has_reviewer_approved(&user.username) {
                let _ = state.db().append_audit_log(
                    &user.username,
                    "transfer.duplicate_approval_blocked",
                    &item.id,
                    "denied",
                    json!({
                        "reviewer": user.username,
                        "approvals_collected": item.approvals_collected(),
                        "required_approvals": item.effective_required_approvals(),
                    }),
                );
                return Err(ApiError::Conflict(format!(
                    "Reviewer '{}' has already approved transfer '{}'; a distinct approver is required to satisfy quorum",
                    user.username, item.id
                )));
            }
            // 2. Honor the stricter of the item's required_approvals or live policy's required_approvals.
            let effective_required = item.effective_required_approvals().max(
                dir_policy
                    .required_approvals
                    .clamp(1, gantry_models::MAX_REQUIRED_APPROVALS),
            );
            item.required_approvals = effective_required;
            let approvals_after_this = item.approvals_collected().saturating_add(1);
            if approvals_after_this >= effective_required {
                QuarantineStatus::ApprovedReleased
            } else {
                QuarantineStatus::PendingReview
            }
        }
        "reject" => QuarantineStatus::Rejected,
        "remediate" => QuarantineStatus::Remediated,
        _ => {
            return Err(ApiError::BadRequest(
                "Review action must be one of: approve, reject, remediate, withdraw, reopen"
                    .to_string(),
            ));
        }
    };

    let expected_updated_at = item.updated_at;
    let next_updated_at = if now <= expected_updated_at {
        expected_updated_at + chrono::Duration::microseconds(1)
    } else {
        now
    };
    item.status = new_status;
    item.updated_at = next_updated_at;
    crate::held_mail::keep_until_sent(&mut item);
    item.approvals.push(ApprovalDecision {
        reviewer: user.username.clone(),
        action: action.clone(),
        justification: justification.to_string(),
        urgent_override: req.urgent_override,
        decided_at: now,
        looked_at,
    });

    // Council H4 + Multi-Approver Quorum CAS: Atomic conditional update checking both status and
    // updated_at prevents concurrent approve/reject races and simultaneous quorum clobbering.
    let is_partial_quorum = item.status == QuarantineStatus::PendingReview;
    let collected = item.approvals_collected();
    let required = item.effective_required_approvals();
    let audit_event = if is_partial_quorum {
        "transfer.approval_recorded"
    } else {
        "transfer.review"
    };
    let detail = json!({
            // So that the entry says by itself what was let go.
            "filename": item.filename,
            "sha256": item.sha256,
            "action": action,
            "submitter": item.submitter,
            "justification": justification,
            "urgent_override": req.urgent_override,
            "status": item.status,
            "approvals_collected": collected,
            "required_approvals": required,
            "remaining_approvals": required.saturating_sub(collected),});
    let transitioned = state.db().decide_about_quarantine_item(
        &item.id,
        QuarantineStatus::PendingReview,
        expected_updated_at,
        &item,
        (&user.username, audit_event, detail),
    )?;
    if !transitioned {
        let now = state.db().get_quarantine_item(&item.id)?;
        return Err(already_decided(&state, now.as_ref().unwrap_or(&item)));
    }

    // X-8f560d5d50: Remove any confined raw copy in quarantine_subdir once a final review decision is reached.
    if !is_partial_quorum {
        if let Some(ref rel) = item.quarantine_file_rel {
            let data_dir = state.data_dir();
            remove_confined_quarantine_artifact(&data_dir, rel).await;
        }
    }
    if matches!(
        item.status,
        QuarantineStatus::Rejected | QuarantineStatus::Remediated
    ) {
        let who = Taker {
            account: &user.username,
            name: &user.name,
            is_own: false,
            is_outside: false,
        };
        end_links(&state, &who, &item, true)?;
    }
    if item.status == QuarantineStatus::ApprovedReleased {
        deliver_approved_connector_item(&state, &item).await;
        crate::held_mail::deliver_soon(&state, &item);
    }

    let mut review_extra = std::collections::BTreeMap::new();
    review_extra.insert("review_action".to_string(), action.clone());
    review_extra.insert(
        "remaining_approvals".to_string(),
        required.saturating_sub(collected).to_string(),
    );
    let review_sink_ev = gantry_core::SinkEvent::from_transfer(
        "transfer_review",
        &item,
        &user.username,
        review_extra,
    );
    state.engine.sinks().enqueue_event(&review_sink_ev);

    if !is_partial_quorum && item.callback_url.is_some() {
        let released = item.status == QuarantineStatus::ApprovedReleased;
        let cb_payload = build_transfer_callback_payload("transfer.reviewed", &item, released);
        spawn_callback_delivery(
            item.callback_url.clone(),
            state.callback_signing_secret.clone(),
            cb_payload,
        );
    }

    // Partners have no account. Whoever made the link for them has to tell them.
    let is_from_partner = item.submitter.starts_with("external:");
    let sponsor = item.sponsor.as_deref().filter(|_| is_from_partner);
    let whom = state.db().get_user(sponsor.unwrap_or(&item.submitter));
    let whom = whom.ok().flatten().filter(|it| it.is_active);
    // Whoever sent a file knows its name. Whoever made a link for somebody else may not be cleared for it.
    let may_know = whom
        .as_ref()
        .is_some_and(|it| sponsor.is_none() || is_cleared_for(&state, it, &item));
    if let Some(sponsor) = sponsor.filter(|_| !may_know) {
        tell_about_a_file(
            &state,
            sponsor,
            "transfer.reviewed",
            "",
            String::new(),
            &item,
        );
    }
    let submitter_email = whom.filter(|_| may_know).and_then(|it| it.email);
    let review_event = match item.status {
        QuarantineStatus::ApprovedReleased => TransferNotificationEvent::Released,
        QuarantineStatus::Rejected => TransferNotificationEvent::Rejected,
        _ => TransferNotificationEvent::Held,
    };
    spawn_transfer_notification(
        TransferNotificationPayload {
            event: review_event.as_str().to_string(),
            transfer_id: item.id.clone(),
            filename: item.filename.clone(),
            status: item.status.as_str().to_string(),
            submitter: item.submitter.clone(),
            source_domain: item.source_domain.clone(),
            target_domain: item.target_domain.clone(),
            classification: item.classification.clone(),
            target_classification: item.target_classification.clone(),
            summary: format!(
                "{} {}: {justification}",
                user.username,
                match item.status {
                    QuarantineStatus::ApprovedReleased => "released it",
                    QuarantineStatus::Rejected => "rejected it",
                    QuarantineStatus::Remediated => "marked it as remediated",
                    _ => "approved it, and somebody else has to as well",
                }
            ),
            reasons: item
                .reasons
                .iter()
                .map(|r| r.as_str().to_string())
                .collect(),
            remediation_steps: what_to_do_after(&item, is_from_partner),
            timestamp: now,
        },
        submitter_email,
        state.callback_signing_secret.clone(),
    );
    if item.status == QuarantineStatus::ApprovedReleased && req.urgent_override {
        tell_about_override(&state, user, &item)?;
    }

    ok(for_reviewers(&state, &item, &mut HashMap::new()))
}

/// `GET /api/v4/transfer/quarantine/{id}/download` — Download an approved & released transfer blob.
pub async fn download_quarantine(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    let user = &caller.user;
    let trimmed = id.trim();
    let item = state
        .db()
        .get_quarantine_item(trimmed)?
        .ok_or_else(|| ApiError::NotFound(format!("Transfer '{trimmed}' not found")))?;

    // X-2f9762d686: Enforce RBAC and clearance BEFORE inspecting or disclosing status or expiry.
    if !caller_can_view_quarantine_item(&caller, &item)
        || !stations::is_of_visit(&state, &caller, &item)?
    {
        return Err(ApiError::Forbidden(
            "Insufficient permissions to download this transfer".to_string(),
        ));
    }
    if item.status == QuarantineStatus::ApprovedReleased {
        // Council M5 + CDS marking guard: Approved releases are gated on target_classification
        // AND any unresolved detected marking inside the artifact.
        state.ensure_accessible(user, &item.target_classification)?;
        if let Some(ref detected_cls) = item.highest_detected_marking {
            state.ensure_accessible(user, detected_cls)?;
        }
    } else {
        state.ensure_accessible(user, &item.classification)?;
        state.ensure_accessible(user, &item.target_classification)?;
        if let Some(ref detected_cls) = item.highest_detected_marking {
            state.ensure_accessible(user, detected_cls)?;
        }
        return Err(ApiError::Forbidden(format!(
            "Transfer '{}' cannot be downloaded while status is '{}' (must be approved_released)",
            item.id, item.status
        )));
    }
    ensure_item_not_stopped(&state, &user.username, &item)?;
    let blob_sha = authorise_release_blob(&state, &item)?;
    refuse_if_malicious_since(&state, &item, &blob_sha, &user.username)?;
    let Some(bytes) = state.filestore().get(&blob_sha).await? else {
        return Err(ApiError::NotFound(format!(
            "Transfer blob '{blob_sha}' not found in filestore"
        )));
    };

    state.audit_before_handing_over(
        &user.username,
        "transfer.download",
        &item.id,
        json!({
            "filename": item.released_filename(),
            "blob_sha256": blob_sha,
            "size": bytes.len(),
            "classification": item.target_classification,
        }),
    )?;
    refuse_if_taken_back(&state, &item.id)?;

    Ok(build_download_response(bytes, item.released_filename()))
}

/// The last look before a file is handed out, after the entry in the audit log. Either whoever takes the release back at
/// the same moment finds that entry, or this finds that it was taken back.
fn refuse_if_taken_back(state: &AppState, id: &str) -> ApiResult<()> {
    let now = state.db().get_quarantine_item(id)?;
    match now.is_some_and(|it| it.status == QuarantineStatus::ApprovedReleased) {
        true => Ok(()),
        false => Err(ApiError::Forbidden(
            "The release of this file was just taken back".to_string(),
        )),
    }
}

/// Refuses to hand over a file that has become known as malicious since it was released. If it was known
/// before, whoever released it decided with that knowledge.
pub(crate) fn refuse_if_malicious_since(
    state: &AppState,
    item: &TransferQuarantineItem,
    blob_sha: &str,
    who: &str,
) -> ApiResult<()> {
    let Some(reason) = malicious_since_release(state, item, blob_sha)? else {
        return Ok(());
    };
    let _ = state.db().append_audit_log(
        who,
        "transfer.download",
        &item.id,
        "denied",
        json!({ "blob_sha256": blob_sha, "why": reason }),
    );
    Err(ApiError::Forbidden(format!(
        "{BECAME_MALICIOUS}. Look back says who got it"
    )))
}

const BECAME_MALICIOUS: &str = "This file has become known as malicious since it was released";

/// Why a released file has become known as malicious after somebody let it go, if it has.
fn malicious_since_release(
    state: &AppState,
    item: &TransferQuarantineItem,
    blob_sha: &str,
) -> ApiResult<Option<LookBackReason>> {
    let approvals = item.approvals.iter().filter(|it| it.action == "approve");
    let released_at = approvals.map(|it| it.decided_at).max();
    let files = [blob_sha, &item.sha256];
    let news = news_since(state, item, &files, released_at)?;
    if let Some(reason) = news.into_iter().next() {
        return Ok(Some(reason));
    }
    // Whatever was decided before, and by which version.
    for reason in news_since(state, item, &files, None)? {
        if says_known_malware(state, &reason)? == Some(true) {
            return Ok(Some(reason));
        }
    }
    Ok(None)
}

/// Why `files` are known as malicious, if neither the scan of the transfer said so, nor could the reviewer know who
/// released it at `decided_at`. Each file counts for itself: that there was malware in the original says nothing
/// about the cleaned copy, or about another file in it.
fn news_since(
    state: &AppState,
    item: &TransferQuarantineItem,
    files: &[&str],
    decided_at: Option<DateTime<Utc>>,
) -> ApiResult<Vec<LookBackReason>> {
    let known = state.db().known_as_malicious(files)?;
    let is_listed = |it: &KnownAsMalicious| it.reason.kind == "badlist";
    let was_known = |it: &KnownAsMalicious| decided_at.is_some_and(|at| it.at <= at);
    let scan = &item.gatekeeper_summary["malware_evidence"];
    let started = scan["started"].as_str().and_then(|at| at.parse().ok());
    let started: DateTime<Utc> = started.unwrap_or(item.created_at);
    let named = scan["malware"].as_array();
    // Nobody saw the points of a transfer that was released automatically. Points that an engine gave because it
    // could not scan are in there too, if the scan is not complete.
    let is_seen = decided_at.is_some() || item.status != QuarantineStatus::ApprovedReleased;
    let points = |sha256: &str| {
        if !is_seen || scan["complete"] != true {
            return None;
        }
        match scan["points"].as_object() {
            Some(points) => points.get(sha256)?.as_i64(),
            // From an older version, which noted only the highest.
            None if sha256.eq_ignore_ascii_case(&item.sha256) => scan["score"].as_i64(),
            None => None,
        }
    };
    let said_the_scan = |it: &KnownAsMalicious| {
        let is_original = it.outer_sha256.eq_ignore_ascii_case(&item.sha256);
        let is_named = match named {
            Some(named) => named.iter().any(|sha| *sha == it.sha256),
            // From an older version.
            None => scan["known_malware"] == true && it.sha256 == it.outer_sha256,
        };
        let had_as_many = || {
            it.score
                .is_some_and(|score| Some(score) <= points(&it.sha256))
        };
        is_original && (is_named || had_as_many())
    };
    let is_covered = |it: &KnownAsMalicious| {
        let is_same = |other: &&KnownAsMalicious| {
            other.outer_sha256 == it.outer_sha256 && other.sha256 == it.sha256
        };
        said_the_scan(it)
            || was_known(it)
            // The scan has its own opinion about older results.
            || (!is_listed(it) && it.at <= started)
            // Another list names the same file.
            || known.iter().filter(is_same).any(|it| is_listed(it) && was_known(it))
    };
    let mut news = Vec::new();
    for it in &known {
        // A later antivirus identification is independent of any earlier heuristic score.
        if !is_covered(it)
            || (it.at > started
                && !was_known(it)
                && says_known_malware(state, &it.reason)?.unwrap_or(true))
        {
            news.push(it.reason.clone());
        }
    }
    Ok(news)
}

/// Whether the badlist or an antivirus says so, and not only many points from something else. `None` if nobody knows any
/// more what the result said, because results are only kept for a time.
fn says_known_malware(state: &AppState, reason: &LookBackReason) -> ApiResult<Option<bool>> {
    if reason.kind == "badlist" {
        return Ok(Some(true));
    }
    let result = state.db().get_result(&reason.reference)?;
    Ok(result.map(|it| names_known_malware(&it.sections)))
}

/// Decide which stored blob may leave for an approved transfer, re-checking expiry and the live
/// directional policy. Download, receipt bundles and diode packages all release bytes, so all
/// three go through here.
pub(crate) fn authorise_release_blob(
    state: &AppState,
    item: &TransferQuarantineItem,
) -> ApiResult<String> {
    if item.expires_at.is_some_and(|exp| exp <= Utc::now()) {
        return Err(ApiError::Forbidden(format!(
            "Transfer '{}' has expired and is no longer available for download",
            item.id
        )));
    }

    ensure_item_not_stopped(state, "system", item)?;
    let changed = crate::routes::log_checks::what_was_changed(state, item)?;
    if !changed.is_empty() {
        return Err(refuse_changed_record(state, item, changed));
    }

    if is_known_malware(item) {
        return Err(ApiError::Forbidden(KNOWN_MALWARE.to_string()));
    }
    if needs_resubmission(item) {
        return Err(ApiError::Forbidden(FROM_BEFORE.to_string()));
    }
    // X-de4cc246b4 & X-67cd454859: Fail closed if the directional policy was deleted and
    // re-enforce current directional prohibitions (direction & max_target_classification).
    let dir_policy = policies::directional_policy(state.db(), &item.policy_name).map_err(|_| {
        ApiError::Forbidden(format!(
            "Directional policy '{}' no longer exists; transfer download is blocked",
            item.policy_name
        ))
    })?;
    let cdr_ok = quarantine_item_cdr_ok(item);
    let dlp_blocked = quarantine_item_dlp_blocked(item);
    let effective_src_cls = effective_source_classification(
        state,
        &item.classification,
        item.highest_detected_marking.as_deref(),
    );
    let live_dir_eval = evaluate_stated_and_found(
        state.markings(),
        &dir_policy,
        (&item.classification, &effective_src_cls),
        &item.target_classification,
        cdr_ok,
        dlp_blocked,
    );
    let has_override = item.approvals.iter().any(|a| a.urgent_override);
    if (item.direction == TransferDirection::HighToLow
        || live_dir_eval.direction == TransferDirection::HighToLow)
        && !dir_policy.allow_high_to_low
    {
        return Err(ApiError::Forbidden(format!(
            "Policy '{}' prohibits high-to-low release; download is blocked",
            dir_policy.name
        )));
    }
    let direction_prohibited = matches!(
        live_dir_eval.direction,
        TransferDirection::LowToHigh if !dir_policy.allow_low_to_high
    ) || matches!(
        live_dir_eval.direction,
        TransferDirection::Lateral if !dir_policy.allow_lateral
    );
    let max_cls = dir_policy.max_target_classification.trim();
    let exceeds_max_target = !max_cls.is_empty()
        && !state
            .markings()
            .document_dominates(max_cls, &item.target_classification)
            .unwrap_or(false);
    if (direction_prohibited || exceeds_max_target)
        && !(has_override && dir_policy.allow_urgent_override)
    {
        return Err(ApiError::Forbidden(format!(
            "Current directional policy '{}' prohibits releasing this transfer",
            dir_policy.name
        )));
    }

    // Council H1 + X-c109f04e74: Never silently fall back to raw unsanitized bytes when CDR
    // is required or active hazards (including CveGateBlocked/EncryptedArchive) are present,
    // unless an administrator recorded an explicit urgent_override permitted by policy.
    let has_active_hazard = quarantine_item_has_active_hazard(item);
    if let Some(clean) = sanitized_artifact_sha(item) {
        return Ok(clean.to_string());
    }
    if (dir_policy.require_cdr_before_release || has_active_hazard)
        && !(has_override && dir_policy.allow_urgent_override)
    {
        return Err(ApiError::Forbidden(
            "Transfer policy requires a CDR-cleaned artifact; raw original download is blocked"
                .to_string(),
        ));
    }
    // For a decrypted file this is the inspected plaintext, never the encrypted wrapper.
    Ok(item.clean_sha256.as_ref().unwrap_or(&item.sha256).clone())
}

// ============================================================================
// 4. External Share Links & Entity Dropboxes (Qld CSU RFI-04142)
// ============================================================================

/// Request payload for `POST /api/v4/transfer/share`.
#[derive(Debug, Clone, Deserialize)]
pub struct CreateShareRequest {
    pub entity_name: String,
    #[serde(default)]
    pub folder_label: Option<String>,
    #[serde(default)]
    pub mode: ShareMode,
    #[serde(default)]
    pub classification: Option<String>,
    #[serde(default)]
    pub profile_name: Option<String>,
    #[serde(default)]
    pub file_sha256: Option<String>,
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(default)]
    pub max_uses: Option<u32>,
    #[serde(default)]
    pub expires_in_hours: Option<u32>,
    #[serde(default)]
    pub retention_days: Option<u32>,
    #[serde(default)]
    pub retention_purpose: Option<String>,
    #[serde(default)]
    pub passphrase: Option<String>,
}

/// The file is all there is to an upload to a share.
#[derive(Debug, Default, Deserialize)]
struct NoSettings {}

/// Query parameters for `GET /api/v4/shares`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ShareListQuery {
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub limit: Option<u64>,
    #[serde(default)]
    pub active_only: Option<bool>,
}

/// `GET /api/v4/transfer/share` — List external share links visible to the authenticated user.
pub async fn list_shares(
    State(state): State<AppState>,
    caller: CallerAuth,
    Query(q): Query<ShareListQuery>,
) -> ApiResult<ApiJson<Value>> {
    let user = &caller.user;
    let can_see_all = caller.is_effective_admin() || caller_can_audit(&caller);
    let owner_filter = if can_see_all {
        None
    } else {
        Some(user.username.as_str())
    };
    let active_only = q.active_only.unwrap_or(false);
    let offset = q.offset.unwrap_or(0);
    let limit = q.limit.unwrap_or(100).clamp(1, 500);

    let (items, total_matching) = state.db().list_external_shares_page(
        owner_filter,
        active_only,
        |marking| state.ensure_accessible(user, marking).is_ok(),
        offset,
        limit,
    )?;
    let mut items: Vec<Value> = items
        .iter()
        .map(|it| for_its_owner(&state, it))
        .collect::<ApiResult<_>>()?;
    note_what_became_of_uploads(&state, &mut items)?;
    let total = items.len();
    ok(json!({
        "items": items,
        "total": total,
        "offset": offset,
        "limit": limit,
        "total_matching": total_matching,
    }))
}

/// What the check said when a file came is not what became of it: somebody can have decided about it since.
fn note_what_became_of_uploads(state: &AppState, shares: &mut [Value]) -> ApiResult<()> {
    let files = |share: &Value| {
        share["uploaded_files"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    };
    let id_of = |file: &Value| file["quarantine_id"].as_str().map(str::to_string);
    let ids: Vec<String> = shares
        .iter()
        .flat_map(files)
        .filter_map(|it| id_of(&it))
        .collect();
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    let states = state.db().states_of_transfers(&ids)?;
    for share in shares {
        for file in share["uploaded_files"].as_array_mut().into_iter().flatten() {
            let known = id_of(file).and_then(|id| states.get(&id));
            file["state"] = json!(known.map(|it| match it.last_decision.as_deref() {
                Some("withdraw") if it.status == "rejected" => "taken_back",
                Some("call_off") if it.status == "rejected" => "called_off",
                _ => it.status.as_str(),
            }));
        }
    }
    Ok(())
}

/// The marking that a partner sees: the one that the file was released under. The one that it had before, who changed it,
/// and why are nobody's business outside.
fn marking_outside(state: &AppState, share: &ExternalShare) -> ApiResult<String> {
    let release = match &share.quarantine_id {
        Some(id) => state.db().get_quarantine_item(id)?,
        None => None,
    };
    let released_as = release.map(|it| it.target_classification);
    Ok(released_as
        .filter(|it| !it.trim().is_empty())
        .unwrap_or_else(|| share.classification.clone()))
}

/// A share for whoever made it, with the marking that the partner sees.
fn for_its_owner(state: &AppState, share: &ExternalShare) -> ApiResult<Value> {
    let marking = marking_outside(state, share)?;
    let is_stopped =
        crate::partner_stops::is_link_stopped(&state.db().open_partner_stops()?, share);
    let mut share = json!(share);
    share["partner_sees"] = json!(marking);
    share["stopped"] = json!(is_stopped);
    Ok(share)
}

/// `POST /api/v4/transfer/share` — Create a tokenized time-limited external share or entity dropbox.
pub async fn create_share(
    State(state): State<AppState>,
    caller: CallerAuth,
    Json(req): Json<CreateShareRequest>,
) -> ApiResult<Response> {
    let user = &caller.user;
    let entity_name = req.entity_name.trim().to_string();
    if entity_name.is_empty() || entity_name.len() > 128 {
        return Err(ApiError::BadRequest(
            "entity_name must be between 1 and 128 characters".to_string(),
        ));
    }
    let names = [Some(entity_name.as_str()), req.folder_label.as_deref()];
    let names = names.into_iter().flatten();
    ensure_not_stopped(&state, &user.username, "a new link", names)?;

    // X-0d0f5c3662: Creating read-capable external shares requires R ACL (blocking W-only keys)
    // and either an explicit approver role or effective admin (requiring E ACL on API keys).
    if matches!(req.mode, ShareMode::ReadOnly | ShareMode::ReadWrite) {
        if !caller.allows_acl("R") {
            return Err(ApiError::Forbidden(
                "API key lacks required 'R' ACL to create read-capable external shares".to_string(),
            ));
        }
        if !caller_can_approve(&caller) {
            return Err(ApiError::Forbidden(
                "Approver or administrator role required to create read-capable external shares"
                    .to_string(),
            ));
        }
        state.ensure_second_factor(&caller, SecondFactorFor::Share, &entity_name)?;
    }

    if !caller.is_effective_admin() {
        let active_shares = state
            .db()
            .count_active_external_shares_by_user(&user.username)?;
        if active_shares >= MAX_ACTIVE_SHARES_PER_USER {
            return Err(ApiError::TooManyRequests(format!(
                "Active external share limit ({MAX_ACTIVE_SHARES_PER_USER}) reached; revoke unused shares first"
            )));
        }
    }

    let classification =
        state.normalize_and_check_classification(user, req.classification.as_deref())?;
    let requested_profile_name = non_empty(req.profile_name)
        .unwrap_or_else(|| "default".to_string())
        .to_ascii_lowercase();
    let profile = policies::gatekeeper_profile(state.db(), &requested_profile_name)?;
    let profile_name = profile.name.clone();

    let now = Utc::now();
    let mut file_sha256: Option<String> = None;
    let mut original_sha256 = None;
    let mut filename = non_empty(req.filename).map(|f| sanitize_metadata_filename(&f, "file.bin"));
    let mut backing_quarantine_id: Option<String> = None;
    let mut backing_expires_at = None;

    if let Some(raw_sha) = non_empty(req.file_sha256) {
        let sha_lower = validate_sha256_hex(&raw_sha)?;
        if matches!(req.mode, ShareMode::ReadOnly | ShareMode::ReadWrite) {
            let file_classification = marking_of_file(&state, &sha_lower)?
                .ok_or_else(|| ApiError::NotFound(format!("File '{sha_lower}' not found")))?;
            state.ensure_accessible(user, &file_classification)?;
            if let Some(why) = crate::many_files::why_it_waits(&state, user)? {
                return Err(ApiError::Forbidden(format!("{why}. Ask another approver")));
            }

            let asked = AskedFor {
                sha256: &sha_lower,
                filename: filename.as_deref(),
                classification: &classification,
                profile: &profile,
                sharer: &user.username,
            };
            let cleared = match clear_for_outsiders(&state, &file_classification, asked).await? {
                Clearance::Given(cleared) => cleared,
                Clearance::Refused(why) => {
                    let _ = state.db().append_audit_log(
                        &user.username,
                        "share.create",
                        &sha_lower,
                        "denied",
                        json!({
                            "entity_name": entity_name,
                            "filename": filename,
                            "reasons": why.reasons,
                            "malware_scan": why.scan,
                        }),
                    );
                    return Err(ApiError::Forbidden(why.message));
                }
            };
            backing_quarantine_id = cleared.quarantine_id;
            backing_expires_at = cleared.expires_at;
            original_sha256 = cleared.original_sha256;
            filename = Some(cleared.filename);
            file_sha256 = Some(cleared.sha256);
        } else {
            if filename.is_none() {
                filename = Some(format!("{sha_lower}.bin"));
            }
            file_sha256 = Some(sha_lower);
        }
    } else if req.mode == ShareMode::ReadOnly {
        return Err(ApiError::BadRequest(
            "Read-only external share requires file_sha256".to_string(),
        ));
    }

    let mut token_bytes = [0u8; 32];
    UnwrapErr(SysRng).fill_bytes(&mut token_bytes);
    let token = URL_SAFE_NO_PAD.encode(token_bytes);
    let token_hash = sha256_hex(token.as_bytes());

    // F-70805b079e: Offload Argon2id passphrase hashing off the Tokio async worker pool
    // and bound concurrency with state.argon2_semaphore.
    let (passphrase_hash, has_passphrase) = match non_empty(req.passphrase) {
        Some(pass) => {
            // It is sent in a header, which cannot have others. Phones like to write curly quotes.
            if !pass.chars().all(|it| it == ' ' || it.is_ascii_graphic()) {
                return Err(ApiError::BadRequest(
                    "The partner could not enter this passphrase. Use letters from A to Z, digits, spaces, and plain signs, without curly quotes or accents".to_string(),
                ));
            }
            let _permit =
                state.argon2_semaphore.acquire().await.map_err(|_| {
                    ApiError::Internal("Password hashing semaphore closed".to_string())
                })?;
            let hashed = tokio::task::spawn_blocking(move || hash_password(&pass))
                .await
                .map_err(|e| {
                    ApiError::Internal(format!("Passphrase hashing task failed: {e}"))
                })??;
            (Some(hashed), true)
        }
        None => (None, false),
    };

    let hours = req
        .expires_in_hours
        .unwrap_or(DEFAULT_SHARE_EXPIRY_HOURS)
        .clamp(1, MAX_SHARE_EXPIRY_HOURS);
    let mut expires_at = now + Duration::hours(i64::from(hours));
    if let Some(rel_exp) = backing_expires_at {
        if rel_exp < expires_at {
            expires_at = rel_exp;
        }
    }

    let share = ExternalShare {
        id: format!("shr-{}", &Uuid::new_v4().simple().to_string()[..16]),
        token_hash,
        entity_name,
        folder_label: non_empty(req.folder_label).unwrap_or_default(),
        mode: req.mode,
        created_by: user.username.clone(),
        classification,
        profile_name,
        file_sha256,
        original_sha256,
        checked_at: Some(now),
        filename,
        max_uses: req.max_uses.filter(|&m| m > 0),
        use_count: 0,
        broken_off: 0,
        expires_at,
        retention_days: req.retention_days.map(|d| d.clamp(1, 3650)),
        retention_purpose: non_empty(req.retention_purpose),
        passphrase_hash,
        has_passphrase,
        failed_passphrase_attempts: 0,
        revoked: false,
        revoked_at: None,
        revoked_why: None,
        created_at: now,
        last_accessed_at: None,
        uploaded_files: Vec::new(),
        quarantine_id: backing_quarantine_id,
    };

    state.db().put_external_share(&share)?;
    let _ = state.db().append_audit_log(
        &user.username,
        "share.create",
        &share.id,
        "success",
        json!({
            "entity_name": share.entity_name,
            "folder_label": share.folder_label,
            "mode": share.mode,
            "classification": share.classification,
            "released_as": marking_outside(&state, &share)?,
            "has_passphrase": share.has_passphrase,
            "expires_at": share.expires_at,
            "max_uses": share.max_uses,
            "quarantine_id": share.quarantine_id,
            "filename": share.filename,
            "sha256": share.file_sha256,
        }),
    );

    let public_url = format!("/share/{token}");
    let api_url = format!("/api/v4/public/share/{token}");
    ok_no_store(json!({
        "share": for_its_owner(&state, &share)?,
        "token": token,
        "public_url": public_url,
        "api_url": api_url,
    }))
}

const OWN_TRANSFER: &str = "A reviewer has released it, but whoever sent the transfer or sponsored it cannot share the file. Ask another approver to do that";

/// `name` with the extension of the file that was released. The reviewer saw that one, and `notes.txt` shared as
/// `notes.bat` would be a program.
fn name_of_copy(name: &str, released: &TransferQuarantineItem) -> String {
    let released = released.released_filename();
    match (name.contains('.'), released.contains('.')) {
        (true, true) => with_extension_of(name, released).unwrap_or_else(|| name.to_string()),
        (true, false) => released.to_string(),
        (false, _) => name.to_string(),
    }
}

/// The record of a transfer says something that the audit log does not. The administrators hear about each one once.
fn refuse_changed_record(
    state: &AppState,
    item: &TransferQuarantineItem,
    changed: Vec<String>,
) -> ApiError {
    static TOLD: std::sync::Mutex<BTreeSet<String>> = std::sync::Mutex::new(BTreeSet::new());
    tracing::error!(
        transfer_id = item.id,
        ?changed,
        "the record of a transfer does not fit the audit log, so nothing of it leaves"
    );
    let is_new = {
        let mut told = TOLD.lock().unwrap_or_else(|e| e.into_inner());
        told.insert(item.id.clone())
    };
    if is_new {
        let _ = state.db().append_audit_log(
            "system",
            "transfer.record_changed",
            &item.id,
            "denied",
            json!({ "differences": changed }),
        );
        let text = format!(
            "Somebody asked for the file of the transfer {}, and its record does not fit the audit log. Gantry does not \
             hand it out. This happens if somebody writes to the database without Gantry. Look at the transfer and at \
             the audit log, and find out who can write to the data folder of Gantry.",
            item.id
        );
        let subject = "The record of a transfer was changed";
        let told =
            crate::notices::tell_administrators(state, "transfer.record_changed", subject, text);
        if let Err(err) = told {
            tracing::error!("could not tell the administrators about a changed record: {err}");
        }
    }
    ApiError::Forbidden(
        "The record of this transfer does not fit the audit log, so Gantry does not hand the file out. The administrators have been told"
            .to_string(),
    )
}

/// Whether a reviewer other than those involved has let this file out of the organisation, and that still stands.
/// `sharer` is who wants to share it.
fn is_released_to_outsiders(
    state: &AppState,
    it: &TransferQuarantineItem,
    sharer: &str,
    now: DateTime<Utc>,
) -> bool {
    if it.status != QuarantineStatus::ApprovedReleased {
        return false;
    }
    if it.expires_at.is_some_and(|exp| exp <= now) {
        return false;
    }
    let is_outward = match it.direction {
        TransferDirection::HighToLow | TransferDirection::ExternalEgress => true,
        // Nothing is lower than the lowest marking.
        TransferDirection::Lateral => {
            let unrestricted = state.markings().unrestricted();
            // Others are about moves inside of the organisation.
            it.policy_name == "external-exchange"
                && it.target_classification.eq_ignore_ascii_case(unrestricted)
        }
        _ => false,
    };
    if !is_outward {
        return false;
    }
    if is_external_egress_prohibited(state, &it.target_classification) {
        return false;
    }
    if it.submitter.eq_ignore_ascii_case(sharer) {
        return false;
    }
    if it
        .sponsor
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case(sharer))
    {
        return false;
    }
    let has_valid_human_approval = it.approvals.iter().any(|a| {
        a.action.eq_ignore_ascii_case("approve")
            && check_separation_of_duties(&it.submitter, &a.reviewer).is_ok()
            && it
                .sponsor
                .as_deref()
                .is_none_or(|s| check_separation_of_duties(s, &a.reviewer).is_ok())
    });
    if !has_valid_human_approval {
        return false;
    }
    let Ok(dir_policy) = policies::directional_policy(state.db(), &it.policy_name) else {
        return false;
    };
    let has_override = it.approvals.iter().any(|a| a.urgent_override);
    !(dir_policy.require_cdr_before_release
        && sanitized_artifact_sha(it).is_none()
        && !(has_override && dir_policy.allow_urgent_override))
}

/// A file that somebody wants to share, and how.
struct AskedFor<'a> {
    sha256: &'a str,
    filename: Option<&'a str>,
    /// Of the share.
    classification: &'a str,
    profile: &'a GatekeeperProfile,
    sharer: &'a str,
}

/// What outsiders may get.
struct Cleared {
    sha256: String,
    /// The file, if `sha256` is a cleaned copy of it.
    original_sha256: Option<String>,
    filename: String,
    /// The release that this rests on, and when that ends.
    quarantine_id: Option<String>,
    expires_at: Option<DateTime<Utc>>,
}

struct Refusal {
    message: String,
    reasons: Vec<String>,
    scan: Value,
    /// It is not about the file: the scan could not be completed.
    is_passing: bool,
}

enum Clearance {
    Given(Cleared),
    Refused(Refusal),
}

/// Whether a transfer is one between places with the lowest marking. The name of a file at a higher place is not for
/// everybody, also if its content is.
pub(crate) fn is_public(state: &AppState, item: &TransferQuarantineItem) -> bool {
    let lowest = state.markings().unrestricted();
    [&item.classification, &item.target_classification]
        .iter()
        .all(|it| it.trim().is_empty() || it.trim().eq_ignore_ascii_case(lowest))
}

/// What the file is called in its transfers, or else in its submissions, newest first. Names from those that are
/// marked higher than the lowest marking stay inside.
fn known_name(
    state: &AppState,
    sha256: &str,
    transfers: &[TransferQuarantineItem],
) -> ApiResult<Option<String>> {
    let unrestricted = state.markings().unrestricted();
    let transfer = transfers.iter().find(|it| is_public(state, it));
    let name = match transfer {
        Some(it) => Some(it.filename.clone()),
        None => state.db().submitted_name(sha256, unrestricted)?,
    };
    Ok(name.map(|name| sanitize_metadata_filename(&name, "file.bin")))
}

/// What a file is marked. One that was never submitted for analysis has the highest marking of its transfers, also one
/// that was found in it.
fn marking_of_file(state: &AppState, sha256: &str) -> ApiResult<Option<String>> {
    if let Some(file) = state.db().get_file(sha256)? {
        return Ok(Some(file.classification));
    }
    let transfers = state.db().quarantine_items_for_file(sha256)?;
    let mut highest: Option<String> = None;
    for it in &transfers {
        let found = it.highest_detected_marking.as_deref().map(str::trim);
        for marking in [
            Some(it.classification.as_str()),
            found.filter(|it| !it.is_empty()),
        ] {
            let Some(marking) = marking else { continue };
            highest = Some(match highest {
                None => marking.to_string(),
                // Either of the two alone would leave out who else must not see it.
                Some(so_far) => (state.markings().max_classification(&so_far, marking)).map_err(|_| {
                    ApiError::Conflict(
                        "The transfers of this file have markings that do not fit together, so nobody can say how it is marked. It cannot be shared".to_string(),
                    )
                })?,
            });
        }
    }
    Ok(highest)
}

/// What is missing before a file with a marking can go to a partner, and what to do.
fn why_not_released(
    state: &AppState,
    transfers: &[TransferQuarantineItem],
    marking: &str,
    now: DateTime<Utc>,
) -> String {
    let rule = format!("A file marked '{marking}' can only be shared after a transfer to a lower marking or to outside was approved by somebody else than its sender");
    let outward = |it: &&TransferQuarantineItem| {
        matches!(
            it.direction,
            TransferDirection::HighToLow | TransferDirection::ExternalEgress
        )
    };
    // The newest is what people mean.
    let Some(it) = transfers.iter().find(outward) else {
        return format!("{rule}. Send it under Send a file, with the marking of the partner as the target. After the release, open the transfer and share it from there");
    };
    let released = it.status == QuarantineStatus::ApprovedReleased;
    let what = match it.status {
        QuarantineStatus::PendingReview => {
            "The transfer still waits for a reviewer. Share it when it is released"
        }
        _ if released && it.expires_at.is_some_and(|at| at <= now) => {
            "The release has ended. Send the file again"
        }
        _ if released && is_external_egress_prohibited(state, &it.target_classification) => {
            "It was released to a marking that must not leave the organisation"
        }
        _ if released && it.approvals.is_empty() => {
            "It was released by the policy, and no person has approved it. A share needs that"
        }
        _ if released => "The policy does not let this release leave any more",
        _ => "The transfer was not approved",
    };
    format!("{rule}. {what}")
}

/// Decides whether outsiders may get a file, for new links and for those from before files were checked.
async fn clear_for_outsiders(
    state: &AppState,
    file_classification: &str,
    asked: AskedFor<'_>,
) -> ApiResult<Clearance> {
    let now = Utc::now();
    let refused = |message: String| {
        Ok(Clearance::Refused(Refusal {
            reasons: vec![message.clone()],
            message,
            scan: Value::Null,
            is_passing: false,
        }))
    };
    // Enforce strict document-to-document lattice dominance, so that disjunctive group expansion cannot
    // downgrade a share's classification.
    let dominates = state
        .markings()
        .document_dominates(asked.classification, file_classification)
        .map_err(|e| ApiError::BadRequest(format!("Classification comparison failed: {e}")))?;
    if !dominates {
        return refused(format!(
            "The file is marked '{file_classification}', and the share only '{}'. Choose the marking of the file for the share",
            asked.classification
        ));
    }

    let transfers = state.db().quarantine_items_for_file(asked.sha256)?;
    let unrestricted = state.markings().unrestricted();
    let is_unrestricted = file_classification.eq_ignore_ascii_case(unrestricted);
    if is_unrestricted {
        // These need no release, but a rejection or an open hold still stands. Of what people decided about it,
        // the last word counts.
        let is_released =
            |it: &TransferQuarantineItem| it.status == QuarantineStatus::ApprovedReleased;
        // Whoever took back what nobody had approved has only withdrawn their own transfer.
        let transfers: Vec<_> = transfers
            .iter()
            .filter(|it| !it.was_only_theirs())
            .collect();
        let decisions = transfers.iter().flat_map(|it| &it.approvals);
        let last = decisions
            .filter(|it| {
                ["approve", "reject", "withdraw", "call_off"].contains(&it.action.as_str())
            })
            .max_by_key(|it| it.decided_at);
        let is_rejected = last.is_some_and(|it| it.action != "approve");
        if is_rejected || (!transfers.is_empty() && !transfers.iter().any(|it| is_released(it))) {
            return refused(
                "This file is held or was rejected in transfer review and cannot be shared"
                    .to_string(),
            );
        }
    }

    // A reviewer has decided already, about the cleaned copy if there is one.
    let released = transfers
        .iter()
        .filter(|it| is_released_to_outsiders(state, it, asked.sharer, now))
        // A file with the lowest marking needs no release, so the partner learns nothing of those for other places.
        .filter(|it| !is_unrestricted || is_public(state, it));
    let mut became_malicious = None;
    for rel in released {
        if needs_resubmission(rel) {
            return refused(FROM_BEFORE.to_string());
        }
        let sha256 = rel.clean_sha256.clone();
        let sha256 = sha256.unwrap_or_else(|| asked.sha256.to_string());
        if let Some(reason) = malicious_since_release(state, rel, &sha256)? {
            became_malicious = Some(reason);
            continue;
        }
        // Without another name, it is the one that the reviewer has seen.
        let filename = match asked.filename {
            Some(name) => name_of_copy(name, rel),
            None => sanitize_metadata_filename(rel.released_filename(), "file.bin"),
        };
        let is_reviewed = [rel.released_filename(), &rel.filename].contains(&filename.as_str());
        if !is_reviewed && !may_be_a_name(state, &filename, asked.profile).await? {
            return refused(
                "The name cannot go out: it has a marking, a word that the policy does not let out, or sensitive data. Give the file another name, or none to use the one that was released"
                    .to_string(),
            );
        }
        return Ok(Clearance::Given(Cleared {
            original_sha256: (!sha256.eq_ignore_ascii_case(&rel.sha256))
                .then(|| rel.sha256.clone()),
            filename,
            sha256,
            quarantine_id: Some(rel.id.clone()),
            expires_at: rel.expires_at,
        }));
    }
    if let Some(reason) = became_malicious {
        return refused(format!("{BECAME_MALICIOUS} ({})", reason.kind));
    }
    let is_own = transfers
        .iter()
        .any(|it| is_released_to_outsiders(state, it, "", now));
    if !is_unrestricted {
        // Classified files need an unexpired, human-approved release to outside or to a lower marking.
        return refused(if is_own {
            OWN_TRANSFER.to_string()
        } else {
            why_not_released(state, &transfers, file_classification, now)
        });
    }

    // Without a person, the policy let it go. The link then shares the copy that was released, which can be opened when the
    // file itself is locked, and it ends when the release does.
    // One that went to a higher marking is for another place, and its name can say more than this partner may know.
    let released = transfers.iter().find(|it| {
        it.status == QuarantineStatus::ApprovedReleased
            && is_public(state, it)
            && it.mail.is_none()
            && it.expires_at.is_none_or(|end| end > now)
    });
    if let Some(rel) = released {
        if needs_resubmission(rel) {
            return refused(FROM_BEFORE.to_string());
        }
        let copy = rel.clean_sha256.as_deref().unwrap_or(&rel.sha256);
        let name = match asked.filename {
            Some(name) => name_of_copy(name, rel),
            None => sanitize_metadata_filename(rel.released_filename(), "file.bin"),
        };
        let checked = check_before_sharing(state, copy, &name, asked.profile).await?;
        let is_the_same = checked.sha256.eq_ignore_ascii_case(copy);
        if checked.reasons.is_empty() && is_the_same {
            return Ok(Clearance::Given(Cleared {
                original_sha256: (!copy.eq_ignore_ascii_case(&rel.sha256))
                    .then(|| rel.sha256.clone()),
                sha256: copy.to_string(),
                filename: checked.filename,
                quarantine_id: Some(rel.id.clone()),
                expires_at: rel.expires_at,
            }));
        }
    }

    let name = match asked.filename {
        Some(name) => Some(name.to_string()),
        None => known_name(state, asked.sha256, &transfers)?,
    };
    let has_name = name.is_some();
    let name = name.unwrap_or_else(|| format!("{}.bin", asked.sha256));
    let checked = check_before_sharing(state, asked.sha256, &name, asked.profile).await?;
    if !checked.reasons.is_empty() {
        let advice = if !has_name {
            "Gantry knows no name of it that may go out, and the name says what kind of file it is. Enter one under Name that they see"
        } else if is_own {
            OWN_TRANSFER
        } else {
            "Send it as a transfer with the policy external-exchange, so that a reviewer can decide. After that, somebody other than the sender can share it"
        };
        return Ok(Clearance::Refused(Refusal {
            message: format!(
                "This file cannot be shared as it is: {}. {advice}",
                checked.reasons.join("; ")
            ),
            reasons: checked.reasons,
            scan: checked.scan,
            is_passing: checked.is_passing,
        }));
    }
    let is_copy = !checked.sha256.eq_ignore_ascii_case(asked.sha256);
    Ok(Clearance::Given(Cleared {
        original_sha256: is_copy.then(|| asked.sha256.to_string()),
        sha256: checked.sha256,
        filename: checked.filename,
        quarantine_id: None,
        expires_at: None,
    }))
}

/// Whether outsiders may see a name that no reviewer has seen.
async fn may_be_a_name(
    state: &AppState,
    name: &str,
    profile: &GatekeeperProfile,
) -> ApiResult<bool> {
    let marking = state.markings().unrestricted().to_string();
    // The checks of files look at their names too, so this is one that has nothing in it. What the policy says about
    // the file itself was looked at before.
    let mut dir_policy = policies::directional_policy(state.db(), "external-exchange")?;
    dir_policy.allowed_kinds.clear();
    dir_policy.require_signature = false;
    let (bytes, filename) = (b"Name of a file\n".to_vec(), format!("{name}.txt"));
    let (_, _, not_opened, report) = inspect_and_decrypt_off_thread(
        state,
        bytes.clone(),
        filename.clone(),
        None,
        marking.clone(),
        marking.clone(),
        dir_policy,
    )
    .await?;
    let checked = evaluate_gatekeeper_isolated(
        state,
        bytes,
        filename,
        0,
        marking.clone(),
        profile.clone(),
        policies::cdr_policy(state.db(), &profile.cdr_policy_name)?,
        policies::dlp_policy(state.db(), &profile.dlp_policy_name)?,
    )
    .await?;
    let found = report.highest_detected_marking.as_deref();
    let found = effective_source_classification(state, &marking, found);
    Ok(found.eq_ignore_ascii_case(&marking)
        && not_opened.is_none()
        && report.hold_reasons.is_empty()
        && !report.block_recommended
        && !is_dlp_blocked(&checked))
}

struct CheckedBeforeSharing {
    /// The cleaned copy, or the file itself if it did not need cleaning.
    sha256: String,
    filename: String,
    /// Why it cannot go out. Empty if it can.
    reasons: Vec<String>,
    /// The scan could not be completed because an engine did not answer or a service was slow, and it may work later.
    is_passing: bool,
    scan: Value,
}

/// Puts a file that says it is unrestricted through what every other file goes through on its way out: malware
/// scan, cleaning, and the search for markings, sensitive data, and words that the policy does not let out.
async fn check_before_sharing(
    state: &AppState,
    sha256: &str,
    filename: &str,
    profile: &GatekeeperProfile,
) -> ApiResult<CheckedBeforeSharing> {
    let bytes = state.filestore().get(sha256).await?;
    let bytes = bytes.ok_or_else(|| ApiError::NotFound(format!("File '{sha256}' not found")))?;
    let rules = Rules::read(state.db(), &profile.name, "external-exchange")?;
    let (profile, dir_policy) = (rules.profile.clone(), rules.policy.clone());
    let (cdr_policy, dlp_policy) = (rules.cdr.clone(), rules.dlp.clone());
    let marking = state.markings().unrestricted().to_string();

    let (opened, _, not_opened, content_report) = inspect_and_decrypt_off_thread(
        state,
        bytes.clone(),
        filename.to_string(),
        None,
        marking.clone(),
        marking.clone(),
        dir_policy.clone(),
    )
    .await?;
    let scan_request = ReleaseScanRequest {
        bytes: bytes.clone(),
        filename: filename.to_string(),
        source: "share".to_string(),
        classification: marking.clone(),
        actor: "share".to_string(),
        clearance: Some(marking.clone()),
        scope: ScanScope::Full,
        timeout_secs: crate::seconds_to_scan(bytes.len()),
    };
    let mut scan = state.engine.scan_for_release(scan_request.clone()).await;
    let mut gk_eval = evaluate_gatekeeper_isolated(
        state,
        bytes.clone(),
        filename.to_string(),
        scan.score,
        marking.clone(),
        profile.clone(),
        cdr_policy,
        dlp_policy,
    )
    .await?;
    let (copy, threshold) = (gk_eval.cleaned_bytes(), rules.profile.max_threat_score);
    let engine = &state.engine;
    engine
        .scan_copy(&mut scan, copy, threshold, &scan_request)
        .await;
    let clean = gk_eval.cleaned_bytes().map(sha256_hex);
    engine.hold_if_listed_since(&mut scan, sha256, clean.as_deref());
    scan.annotate(&mut gk_eval.decision);
    let content_report = inspect_rebuilt(
        state,
        content_report,
        &gk_eval,
        &bytes,
        filename,
        &marking,
        &marking,
        &dir_policy,
    )
    .await?;
    let found_marking = effective_source_classification(
        state,
        &marking,
        content_report.highest_detected_marking.as_deref(),
    );
    let was_locked = !matches!(opened, DecryptOutcome::NotEncrypted);
    let cdr_ok = is_cdr_clean_or_sanitized(&gk_eval) && !was_locked;
    let dir_eval = evaluate_stated_and_found(
        state.markings(),
        &dir_policy,
        (&marking, &found_marking),
        &marking,
        cdr_ok,
        is_dlp_blocked(&gk_eval),
    );

    let evidence = Evidence {
        scan: &scan,
        gatekeeper: &gk_eval,
        content: &content_report,
        direction: &dir_eval,
        not_opened: not_opened.or(was_locked.then(|| "The file is locked with a password".into())),
        rules: &rules,
        urgent: None,
        also: Vec::new(),
    };
    let (ruling, _, mut reasons) = rule(state, evidence);
    note_contents(state, sha256, &scan);
    // Look back would report it as malicious right after, so it does not go out whatever the profile allows.
    // Engines give points too if they cannot scan.
    let is_malicious =
        scan.known_malware || (scan.complete && scan.score >= gantry_store::look_back::MALICIOUS);
    if is_malicious {
        reasons.push("The malware scan takes it for malicious".to_string());
    }
    let is_held = ruling != Ruling::Goes || is_malicious || was_locked;
    if is_held && reasons.is_empty() {
        reasons.push("The profile or the policy does not let it out".to_string());
    }
    if !is_held {
        reasons.clear();
    }

    let mut checked = CheckedBeforeSharing {
        sha256: sha256.to_string(),
        filename: name_after_cleaning(filename, &gk_eval).unwrap_or_else(|| filename.to_string()),
        // An engine that cannot take the copy would never take it, and the link would say "not now" for ever.
        is_passing: (scan.retryable || scan.slow) && !scan.known_malware && !scan.copy_unscanned,
        reasons,
        scan: json!(scan.audit_summary()),
    };
    if let Some(clean) = gk_eval.cleaned_bytes().filter(|_| !is_held) {
        checked.sha256 = sha256_hex(clean);
        state.filestore().put(&checked.sha256, clean).await?;
        let copy = Some(checked.sha256.as_str());
        note_copy(state.db(), copy, sha256, filename, clean).await;
    }
    Ok(checked)
}

/// `DELETE /api/v4/transfer/share/{id}` — Revoke an external share link (owner or admin only).
pub async fn revoke_share(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let user = &caller.user;
    let trimmed = id.trim();
    let share = state
        .db()
        .get_external_share_by_id(trimmed)?
        .ok_or_else(|| ApiError::NotFound(format!("External share '{trimmed}' not found")))?;

    state.ensure_accessible(user, &share.classification)?;
    if !caller.is_effective_admin() && !share.created_by.eq_ignore_ascii_case(&user.username) {
        return Err(ApiError::Forbidden(
            "Only the share creator or an administrator may revoke this share".to_string(),
        ));
    }

    let by = format!("by {}", user.username);
    let revoked = state.db().revoke_external_share(&share.id, &by)?;
    let _ = state.db().append_audit_log(
        &user.username,
        "share.revoke",
        &share.id,
        "success",
        json!({
            "entity_name": share.entity_name,
            "revoked": revoked,
        }),
    );

    ok(json!({
        "id": share.id,
        "revoked": revoked,
    }))
}

/// `GET /api/v4/public/share/{token}` — Public token metadata lookup (no session required).
pub async fn public_share_info(
    State(state): State<AppState>,
    Path(token): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let token_hash = sha256_hex(token.trim().as_bytes());
    let share = state
        .db()
        .get_external_share_by_token_hash(&token_hash)?
        .ok_or_else(|| ApiError::NotFound("Share link not found or invalid".to_string()))?;

    let browser = LinkBrowser::of(&headers);
    let tries_left = state.db().tries_left(&share.id, &browser.hash())?;
    let sent = state.db().arrivals(&share.id, &browser.hash())?;
    // A link that is used up still says what became of the files, to the browser that sent them.
    let_in_by_link(&state, &share, tries_left.max(u32::from(!sent.is_empty())))?;

    let remaining_uses = share
        .max_uses
        .map(|limit| limit.saturating_sub(share.use_count));

    // X-ff8335377a: On passphrase-protected shares, redact sensitive metadata (filename,
    // folder_label, entity_name) unless a valid X-Share-Passphrase header is verified.
    let passphrase_verified = if share.has_passphrase {
        let has_hdr = headers
            .get("x-share-passphrase")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        if has_hdr {
            verify_share_passphrase(&state, &share, &headers).await?;
            true
        } else {
            false
        }
    } else {
        true
    };

    let largest = state.engine.config().max_file_size;
    let mut answer = json!({
        "entity_name": "",
        "folder_label": "",
        "mode": share.mode,
        "filename": Value::Null,
        "expires_at": share.expires_at,
        "has_passphrase": share.has_passphrase,
        "remaining_uses": remaining_uses,
        "max_file_size": largest,
        "tries_left": tries_left,
    });
    if passphrase_verified {
        answer["entity_name"] = json!(share.entity_name);
        answer["folder_label"] = json!(share.folder_label);
        answer["filename"] = json!(share.filename);
        answer["classification"] = json!(marking_outside(&state, &share)?);
        answer["sent"] = json!(for_whoever_sent(&state, &sent)?);
    }
    let mut reply = ok_no_store(answer)?;
    browser.remember(&state, &headers, &mut reply)?;
    Ok(reply)
}

/// How long whoever sent a file through a link can take it back by themselves. Later, people may count on it.
const HOURS_TO_TAKE_BACK: i64 = 24;

/// What became of files, for the browser that sent them. Why one is held or refused is for the people inside.
fn for_whoever_sent(state: &AppState, sent: &[ShareArrival]) -> ApiResult<Vec<Value>> {
    let ids = sent.iter().filter_map(|it| it.transfer_id.as_deref());
    let states = state.db().states_of_transfers(&ids.collect::<Vec<_>>())?;
    let now = Utc::now();
    let shown = sent.iter().map(|it| {
        let known = it.transfer_id.as_ref().map(|id| states.get(id));
        let (became, is_open) = match known {
            None => ("checking", false),
            _ if it.is_taken_back => ("taken_back", false),
            // Its record was deleted.
            Some(None) => ("ended", false),
            Some(Some(state)) => what_became(state),
        };
        let is_new = now < it.at + Duration::hours(HOURS_TO_TAKE_BACK);
        json!({
            "number": it.number, "filename": it.filename, "size": it.size, "at": it.at, "state": became,
            "can_take_back": is_open && is_new,
            // Whoever asks about it needs that. Of one that passed, nobody does.
            "receipt": it.transfer_id.as_ref().filter(|_| became != "arrived"),
        })
    });
    Ok(shown.collect())
}

/// The state of a transfer in the words of somebody who sent the file, and whether they can still take it back.
fn what_became(state: &StateOfTransfer) -> (&'static str, bool) {
    match (state.status.as_str(), state.last_decision.as_deref()) {
        ("pending_review", _) => ("held", true),
        ("approved_released", _) => ("arrived", true),
        ("rejected", Some("withdraw" | "call_off")) => ("taken_back", false),
        // Gantry refused it by itself. The answer must not help anybody to find out what gets through.
        ("rejected", None) => ("held", true),
        ("rejected" | "remediated", _) => ("refused", false),
        // Its time is over. It may never have been cleared.
        _ if state.was_released => ("arrived", false),
        _ => ("ended", false),
    }
}

/// The number that the page chose for an upload, if it did.
fn number_of_upload(headers: &HeaderMap) -> Option<String> {
    let number = headers.get("x-upload-number")?.to_str().ok()?.trim();
    let is_usual = |c: char| c.is_ascii_alphanumeric() || c == '-';
    ((8..=64).contains(&number.len()) && number.chars().all(is_usual)).then(|| number.to_string())
}

/// `POST /api/v4/public/share/{token}/sent/{number}/withdraw`: whoever sent a file through a link takes it back, because
/// it was the wrong one. Only the browser that sent it can, and only for a day.
pub async fn public_share_withdraw(
    State(state): State<AppState>,
    Path((token, number)): Path<(String, String)>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let token_hash = sha256_hex(token.trim().as_bytes());
    let share = state
        .db()
        .get_external_share_by_token_hash(&token_hash)?
        .ok_or_else(|| ApiError::NotFound("Share link not found or invalid".to_string()))?;
    let browser = LinkBrowser::of(&headers).hash();
    let sent = state.db().arrivals(&share.id, &browser)?;
    let_in_by_link(&state, &share, u32::from(!sent.is_empty()))?;
    verify_share_passphrase(&state, &share, &headers).await?;
    let missing = || ApiError::NotFound("This file was not sent from this browser".to_string());
    let arrival = sent.into_iter().find(|it| it.number == number);
    let arrival = arrival.ok_or_else(missing)?;
    if Utc::now() >= arrival.at + Duration::hours(HOURS_TO_TAKE_BACK) {
        return Err(ApiError::Conflict(
            "It was sent more than a day ago. Ask whoever gave you the link to take it back"
                .to_string(),
        ));
    }
    let Some(id) = &arrival.transfer_id else {
        return Err(ApiError::Conflict(
            "The file is still being checked. Try again in a minute".to_string(),
        ));
    };
    let item = state.db().get_quarantine_item(id)?.ok_or_else(missing)?;
    if arrival.is_taken_back {
        return Err(ApiError::Conflict("It was taken back already".to_string()));
    }
    if item.status == QuarantineStatus::Rejected && item.approvals.is_empty() {
        // Gantry has refused it, so there is nothing to take back. Whoever sent it must not see a difference.
        state.db().append_audit_log(
            &item.submitter,
            "share.upload_called_off",
            &item.id,
            "success",
            json!({ "share": share.id, "filename": item.filename, "was_refused_before": true }),
        )?;
    } else {
        let who = Taker {
            account: &item.submitter.clone(),
            name: &share.entity_name,
            is_own: true,
            is_outside: true,
        };
        take_back(&state, &who, item, "It was the wrong file").await?;
    }
    state
        .db()
        .give_use_back_for(&share.id, &browser, &arrival.number)?;
    let share = state.db().get_external_share_by_id(&share.id)?;
    let share = share.ok_or_else(missing)?;
    let sent = state.db().arrivals(&share.id, &browser)?;
    let limit = share.max_uses;
    ok_no_store(json!({
        "remaining_uses": limit.map(|limit| limit.saturating_sub(share.use_count)),
        "sent": for_whoever_sent(&state, &sent)?,
    }))
}

/// `POST /api/v4/public/share/{token}/upload` — Public tokenized dropbox upload with Gatekeeper
/// screening and automatic quarantine hold on blocked/quarantined artifacts.
pub async fn public_share_upload(
    State(state): State<AppState>,
    Path(token): Path<String>,
    headers: HeaderMap,
    req: Request,
) -> ApiResult<Response> {
    let token_hash = sha256_hex(token.trim().as_bytes());
    let share = state
        .db()
        .get_external_share_by_token_hash(&token_hash)?
        .ok_or_else(|| ApiError::NotFound("Share link not found or invalid".to_string()))?;

    let browser = LinkBrowser::of(&headers);
    let number = number_of_upload(&headers).filter(|_| !browser.is_new);
    let browser = browser.hash();
    if let Some(number) = &number {
        // It came before, and only the answer was lost. The link may be used up by that.
        let sent = state.db().arrivals(&share.id, &browser)?;
        if let Some(before) = sent.iter().find(|it| it.number == *number) {
            let_in_by_link(&state, &share, 1)?;
            verify_share_passphrase(&state, &share, &headers).await?;
            return came_before(&state, &share, before);
        }
    }
    let_in_by_link(&state, &share, 0)?;
    if !matches!(share.mode, ShareMode::WriteOnly | ShareMode::ReadWrite) {
        return Err(ApiError::Forbidden(
            "This share link does not permit uploads".to_string(),
        ));
    }
    verify_share_passphrase(&state, &share, &headers).await?;

    let (NoSettings {}, file) = Upload::read(req, &state, OtherBody::JsonOrFile)
        .await?
        .one_file()?;
    let (filename, bytes) = (file.name, file.bytes);
    check_size(&state, &bytes)?;

    // Council H4: Atomically reserve one share use in an IMMEDIATE SQLite transaction BEFORE
    // running slow AV/Gatekeeper/CDR work, and never overwrite `revoked` or concurrent uploads.
    let share = state
        .db()
        .reserve_external_share_use(&token_hash, &[ShareMode::WriteOnly, ShareMode::ReadWrite])?
        .ok_or_else(|| {
            ApiError::Forbidden(
                "Share link is revoked, expired, or usage limit has been reached".to_string(),
            )
        })?;
    let mut share_use = ShareUse {
        db: Arc::clone(state.db()),
        share_id: Some(share.id.clone()),
        arrival: None,
    };
    if let Some(number) = number {
        let name = filename.as_deref().unwrap_or("external_upload.bin");
        let arrival = ShareArrival {
            number,
            filename: sanitize_metadata_filename(name, "external_upload.bin"),
            size: bytes.len() as u64,
            at: Utc::now(),
            transfer_id: None,
            is_taken_back: false,
        };
        if !state.db().note_arrival(&share.id, &browser, &arrival)? {
            // Twice at the same moment. This one gives its use back.
            return came_before(&state, &share, &arrival);
        }
        share_use.arrival = Some((browser, arrival.number));
    }

    // In a task of its own, so that a sender who stops waiting for a slow scan still gets the file
    // across.
    tokio::spawn(asked_from(origin(), async move {
        let (reply, transfer_id) = receive_share_upload(state, share, filename, bytes).await?;
        share_use.spend(&transfer_id);
        Ok(reply)
    }))
    .await
    .map_err(|e| ApiError::Internal(format!("Share upload task failed: {e}")))?
}

/// The answer to an upload that is here already.
fn came_before(
    state: &AppState,
    share: &ExternalShare,
    before: &ShareArrival,
) -> ApiResult<Response> {
    let sent = for_whoever_sent(state, std::slice::from_ref(before))?;
    ok_no_store(json!({
        "share_id": share.id, "filename": before.filename, "size": before.size, "came_before": true,
        "state": sent[0]["state"],
    }))
}

/// One use of a share link, given back if the upload it was for fails. A link often has only one,
/// and the sender could not try again.
struct ShareUse {
    db: Arc<gantry_store::Datastore>,
    share_id: Option<String>,
    /// The browser and the number of the upload.
    arrival: Option<(String, String)>,
}

impl ShareUse {
    fn spend(mut self, transfer_id: &str) {
        self.note(Some(transfer_id));
        self.share_id = None;
    }

    fn note(&self, transfer_id: Option<&str>) {
        let (Some(share_id), Some((browser, number))) = (&self.share_id, &self.arrival) else {
            return;
        };
        let noted = self
            .db
            .finish_arrival(share_id, browser, number, transfer_id);
        if let Err(err) = noted {
            tracing::warn!(%share_id, error = %err, "whoever sent a file does not see what became of it");
        }
    }
}

impl Drop for ShareUse {
    fn drop(&mut self) {
        if self.share_id.is_some() {
            self.note(None);
        }
        if let Some(share_id) = self.share_id.take() {
            if let Err(err) = self.db.return_external_share_use(&share_id) {
                tracing::warn!(%share_id, error = %err, "failed giving back the use of a share link");
            }
        }
    }
}

/// Key in `gatekeeper_summary` for the title of the link that a transfer came through. A link only knows its last uploads.
pub(crate) const LINK_TITLE: &str = "link_title";

/// An upload that a version before 0.1.3 had checked and let pass, and that nobody could open.
pub(crate) struct KeptUpload {
    /// Its entry in the audit log.
    pub entry: i64,
    pub received_at: DateTime<Utc>,
    /// The link or its Gatekeeper profile is deleted, so nobody knows how strict the check had to be.
    pub is_profile_unknown: bool,
}

/// Key in `gatekeeper_summary` for the entry of the audit log that such an upload has.
pub(crate) const KEPT_ENTRY: &str = "kept_entry";

/// What became of a file that somebody sent through a link.
pub(crate) struct TakenUpload {
    pub item: TransferQuarantineItem,
    /// What the Gatekeeper says about it, and whether it would let it go.
    action: String,
    is_allowed: bool,
    scan: Value,
}

impl TakenUpload {
    /// What the list of the link says about it.
    pub(crate) fn in_short(&self) -> String {
        match self.item.status != QuarantineStatus::ApprovedReleased && self.is_allowed {
            true => "quarantine".to_string(),
            false => self.action.clone(),
        }
    }
}

/// Write to the audit log what a transfer of a kept upload was when it came. Without that, nobody gets it.
pub(crate) fn note_kept_arrival(
    state: &AppState,
    share: &str,
    item: &TransferQuarantineItem,
    received_at: DateTime<Utc>,
) -> ApiResult<()> {
    state.db().append_audit_log(
        &item.submitter,
        "transfer.submit",
        &item.id,
        item.status.as_str(),
        with_arrival(json!({ "share": share, "received_at": received_at }), item),
    )?;
    Ok(())
}

/// Check a file that came through a link, and make a transfer of it.
pub(crate) async fn take_upload(
    state: &AppState,
    share: &ExternalShare,
    filename: Option<&str>,
    bytes: Vec<u8>,
    kept: Option<&KeptUpload>,
) -> ApiResult<TakenUpload> {
    // X-70289359b9: Bound and sanitize external filename before persistence in share, quarantine,
    // and audit_log records.
    let final_filename = sanitize_metadata_filename(
        filename.unwrap_or("external_upload.bin"),
        "external_upload.bin",
    );
    let orig_sha = sha256_hex(&bytes);
    state.filestore().put(&orig_sha, &bytes).await?;

    let rules = Rules::read(state.db(), &share.profile_name, "external-exchange")?;
    let (profile, dir_policy) = (rules.profile.clone(), rules.policy.clone());
    let (cdr_policy, dlp_policy) = (rules.cdr.clone(), rules.dlp.clone());
    let external_actor = format!("external:{}", share.entity_name);

    let (decrypt_outcome, effective_bytes, decrypt_failed_reason, content_report) =
        inspect_and_decrypt_off_thread(
            state,
            bytes.clone(),
            final_filename.clone(),
            None,
            state.markings().unrestricted().to_string(),
            share.classification.clone(),
            dir_policy.clone(),
        )
        .await?;
    let was_decrypted = matches!(decrypt_outcome, DecryptOutcome::Decrypted { .. });
    let was_locked = !matches!(decrypt_outcome, DecryptOutcome::NotEncrypted);
    let effective_sha = if was_decrypted {
        let sha = sha256_hex(&effective_bytes);
        state.filestore().put(&sha, &effective_bytes).await?;
        Some(sha)
    } else {
        None
    };
    let scan_request = ReleaseScanRequest {
        bytes: effective_bytes.clone(),
        filename: final_filename.clone(),
        source: format!("share:{}", share.id),
        classification: share.classification.clone(),
        actor: external_actor.clone(),
        clearance: Some(state.markings().unrestricted().to_string()),
        scope: ScanScope::Full,
        timeout_secs: crate::seconds_to_scan(effective_bytes.len()),
    };
    let mut scan = state.engine.scan_for_release(scan_request.clone()).await;

    let mut gk_eval = evaluate_gatekeeper_isolated(
        state,
        effective_bytes.clone(),
        final_filename.clone(),
        scan.score,
        share.classification.clone(),
        profile.clone(),
        cdr_policy.clone(),
        dlp_policy.clone(),
    )
    .await?;
    let copy = gk_eval.cleaned_bytes();
    let engine = &state.engine;
    engine
        .scan_copy(
            &mut scan,
            copy,
            rules.profile.max_threat_score,
            &scan_request,
        )
        .await;
    scan.annotate(&mut gk_eval.decision);
    let content_report = inspect_rebuilt(
        state,
        content_report,
        &gk_eval,
        &effective_bytes,
        &final_filename,
        state.markings().unrestricted(),
        &share.classification,
        &dir_policy,
    )
    .await?;
    let effective_src_cls = effective_source_classification(
        state,
        state.markings().unrestricted(),
        content_report.highest_detected_marking.as_deref(),
    );

    // F-d9a166bb3d: Enforce external-exchange directional policy, CDR cleanliness, DLP, and
    // embedded marking/MIP/RMS/dirty-word checks consistently with submit_transfer.
    let cdr_ok = is_cdr_clean_or_sanitized(&gk_eval) && decrypt_failed_reason.is_none();
    let dlp_blocked = is_dlp_blocked(&gk_eval);
    let dir_eval = evaluate_stated_and_found(
        state.markings(),
        &dir_policy,
        (state.markings().unrestricted(), &effective_src_cls),
        &share.classification,
        cdr_ok,
        dlp_blocked,
    );

    let clean_sha256 = if let Some(clean_bytes) = gk_eval.cleaned_bytes() {
        let sha = sha256_hex(clean_bytes);
        state.filestore().put(&sha, clean_bytes).await?;
        Some(sha)
    } else if was_decrypted {
        effective_sha
    } else {
        None
    };
    let copy = gk_eval.cleaned_bytes().unwrap_or(&effective_bytes);
    note_copy(
        state.db(),
        clean_sha256.as_deref(),
        &orig_sha,
        &final_filename,
        copy,
    )
    .await;

    let clean = clean_sha256.as_deref();
    state
        .engine
        .hold_if_listed_since(&mut scan, &orig_sha, clean);
    let now = Utc::now();
    // It has waited for long. It need not be held because an antivirus is just starting.
    if kept.is_some() && scan.retryable {
        return Err(ApiError::ServiceUnavailable(
            "the antivirus does not answer yet".to_string(),
        ));
    }
    // It is a transfer in any case. Otherwise nobody could find it or get it, and Look back would not know it.
    let q_item = {
        let mut also = Vec::new();
        if kept.is_some_and(|it| it.is_profile_unknown) {
            also.push((
                QuarantineReason::ManualHold,
                "Its link or the Gatekeeper profile of that is deleted, so nobody knows how strict the check had to be"
                    .to_string(),
            ));
        }
        let evidence = Evidence {
            scan: &scan,
            gatekeeper: &gk_eval,
            content: &content_report,
            direction: &dir_eval,
            not_opened: decrypt_failed_reason,
            rules: &rules,
            urgent: None,
            also,
        };
        let (ruling, reasons, mut reason_details) = rule(state, evidence);
        if let Some(kept) = kept {
            reason_details.push(format!(
                "It came on {}. The version of Gantry that was running then let it pass, and nobody could open it, so \
                 it was checked again",
                kept.received_at.format("%-d %B %Y at %H:%M UTC")
            ));
        }
        // Nobody could get a file that was kept, so its days begin now.
        let expires_at = state.db().end_of_transfer(share.retention_days, now);
        let mut summary = gatekeeper_summary_json(&gk_eval, &scan, was_decrypted);
        summary[LINK_TITLE] = json!(share.folder_label);
        if let Some(kept) = kept {
            summary[KEPT_ENTRY] = json!(kept.entry);
        }
        let q_item = TransferQuarantineItem {
            mail: None,
            id: format!("tx-{}", &Uuid::new_v4().simple().to_string()[..16]),
            filename: final_filename.clone(),
            clean_filename: name_after_cleaning(&final_filename, &gk_eval),
            sha256: orig_sha.clone(),
            clean_sha256: clean_sha256.clone(),
            size: bytes.len() as u64,
            file_type: gk_eval.decision.true_type.detected_type.clone(),
            source_domain: format!("EXTERNAL:{}", share.entity_name),
            target_domain: "INTERNAL".to_string(),
            classification: share.classification.clone(),
            target_classification: share.classification.clone(),
            highest_detected_marking: content_report.highest_detected_marking.clone(),
            signatures: found_signatures(&content_report, was_locked),
            direction: TransferDirection::ExternalIngress,
            policy_name: dir_policy.name.clone(),
            profile_name: profile.name.clone(),
            submitter: external_actor.clone(),
            sponsor: Some(share.created_by.clone()).filter(|it| !it.is_empty()),
            status: ruling.status(),
            reasons,
            reason_details,
            urgent: false,
            urgent_justification: None,
            callback_url: None,
            retention_purpose: share.retention_purpose.clone(),
            expires_at,
            created_at: now,
            updated_at: now,
            required_approvals: dir_policy
                .required_approvals
                .clamp(1, gantry_models::MAX_REQUIRED_APPROVALS),
            approvals: Vec::new(),
            earlier_decisions: Vec::new(),
            gatekeeper_summary: summary,
            quarantine_file_rel: None,
        };
        note_contents(state, &q_item.sha256, &scan);
        state.db().put_quarantine_item(&q_item)?;
        match kept {
            Some(kept) => note_kept_arrival(state, &share.id, &q_item, kept.received_at)?,
            None => {
                let _ = state.db().append_audit_log(
                    &external_actor,
                    "transfer.submit",
                    &q_item.id,
                    q_item.status.as_str(),
                    with_arrival(json!({ "share": share.id }), &q_item),
                );
            }
        }
        q_item
    };
    Ok(TakenUpload {
        item: q_item,
        action: gk_eval.decision.final_action.as_str().to_string(),
        is_allowed: gk_eval.decision.allowed,
        scan: scan.audit_summary(),
    })
}

async fn receive_share_upload(
    state: AppState,
    share: ExternalShare,
    filename: Option<String>,
    bytes: Vec<u8>,
) -> ApiResult<(Response, String)> {
    let size = bytes.len() as u64;
    let taken = take_upload(&state, &share, filename.as_deref(), bytes, None).await?;
    let said = taken.in_short();
    let q_item = taken.item;
    let external_actor = &q_item.submitter;
    // The partner does not learn the number of one that passed.
    let is_open = q_item.status == QuarantineStatus::ApprovedReleased;
    let quarantine_id = (!is_open).then(|| q_item.id.clone());

    let uploaded_record = ShareUploadedFile {
        filename: q_item.filename.clone(),
        sha256: q_item.sha256.clone(),
        size,
        uploaded_at: q_item.created_at,
        gatekeeper_action: said,
        quarantine_id: Some(q_item.id.clone()),
    };
    state
        .db()
        .append_external_share_upload(&share.id, uploaded_record)?;

    let _ = state.db().append_audit_log(
        external_actor,
        "share.external_upload",
        &share.id,
        if quarantine_id.is_some() {
            "quarantined"
        } else {
            "accepted"
        },
        json!({
            "entity_name": share.entity_name,
            "filename": q_item.filename,
            "sha256": q_item.sha256,
            "clean_sha256": q_item.clean_sha256,
            "size": size,
            "gatekeeper_action": taken.action,
            "quarantine_id": quarantine_id,
            // Entries of older versions do not have it.
            "transfer": q_item.id,
            "malware_scan": taken.scan,
        }),
    );

    let remaining_uses = share
        .max_uses
        .map(|limit| limit.saturating_sub(share.use_count));

    // X-b91d7ff339: Redact detailed internal GatekeeperDecision (threat scores, thresholds,
    // DLP counts, internal policy names) from unauthenticated external dropbox responses.
    let status_label = if quarantine_id.is_some() {
        "quarantined"
    } else {
        "accepted"
    };
    // Why it is held is for the people inside. The answer must not help anybody to find out what gets through.
    let verdict_label = match quarantine_id {
        Some(_) => "quarantine",
        None => "allow",
    };
    let news = match quarantine_id {
        Some(_) => "It is held, and a reviewer has to look at it. You made the link, so that has to be somebody else.",
        None => "The transfer policy allowed the file. You can download it.",
    };
    let link = match share.folder_label.trim() {
        "" => "your link".to_string(),
        title => format!("your link \"{title}\""),
    };
    let text = format!(
        "{} sent a file through {link}: {}\n\n{news} You find it under Transfers: {}\n\nIf it is not the file that you \
         expected, take it back there, and ask them for the right one.",
        share.entity_name, q_item.filename, q_item.id
    );
    tell_about_a_file(
        &state,
        &share.created_by,
        "share.received",
        &format!("File from {}: {}", share.entity_name, q_item.filename),
        text,
        &q_item,
    );
    let reply = ok_no_store(json!({
        "share_id": share.id,
        "filename": q_item.filename,
        "sha256": q_item.sha256,
        "size": size,
        "status": status_label,
        "verdict": verdict_label,
        "quarantine_id": quarantine_id,
        "remaining_uses": remaining_uses,
    }))?;
    Ok((reply, q_item.id))
}

const UNTIL_ANOTHER_CHECK_ENDS: std::time::Duration = std::time::Duration::from_secs(20);
/// Counted from the end of a check.
const UNTIL_THE_NEXT_CHECK: std::time::Duration = std::time::Duration::from_secs(60);

/// Links from before Gantry checked files for shares are checked when somebody uses them for the first time. If the
/// file must not go out, the link ends.
async fn check_old_share(state: AppState, share: ExternalShare) -> ApiResult<ExternalShare> {
    // Partners can start this, and it is a lot of work: one at a time, and not again right away for a link whose
    // check was not completed.
    static NOT_BEFORE: tokio::sync::Mutex<BTreeMap<String, std::time::Instant>> =
        tokio::sync::Mutex::const_new(BTreeMap::new());
    let not_now = || {
        ApiError::ServiceUnavailable(
            "The file cannot be checked at the moment. Try again in a few minutes".to_string(),
        )
    };
    let gone = || ApiError::Forbidden("This file is not available any more".to_string());
    let mut not_before = tokio::time::timeout(UNTIL_ANOTHER_CHECK_ENDS, NOT_BEFORE.lock())
        .await
        .map_err(|_| not_now())?;
    let again = || state.db().get_external_share_by_id(&share.id);
    let share = again()?.ok_or_else(gone)?;
    if share.checked_at.is_some() {
        return Ok(share);
    }
    not_before.retain(|_, until| *until > std::time::Instant::now());
    if not_before.contains_key(&share.id) {
        return Err(not_now());
    }
    let started = Utc::now();
    let sha = share.file_sha256.clone().unwrap_or_default();
    let (outcome, detail) = match clear_old_share(&state, &share, &sha).await {
        Ok(Clearance::Given(cleared)) => {
            let detail = json!({ "file_sha256": cleared.sha256 });
            state.db().note_checked_share(&share.id, |share| {
                share.checked_at = Some(started);
                share.file_sha256 = Some(cleared.sha256);
                share.original_sha256 = cleared.original_sha256;
                share.filename = Some(cleared.filename);
                share.quarantine_id = cleared.quarantine_id;
                if let Some(end) = cleared.expires_at {
                    share.expires_at = share.expires_at.min(end);
                }
            })?;
            ("success", detail)
        }
        Ok(Clearance::Refused(why)) => {
            let detail = json!({ "reasons": why.reasons, "malware_scan": why.scan });
            if why.is_passing {
                ("failed", detail)
            } else {
                state
                    .db()
                    .revoke_external_share(&share.id, OLD_LINK_ENDED)?;
                ("revoked", detail)
            }
        }
        // Such as a profile that somebody has deleted. What it is does not concern outsiders.
        Err(err) => ("failed", json!({ "problem": err.to_string() })),
    };
    let mut detail = detail;
    detail["entity_name"] = json!(share.entity_name);
    detail["created_by"] = json!(share.created_by);
    detail["sha256"] = json!(sha);
    let db = state.db();
    db.append_audit_log("server", "share.check", &share.id, outcome, detail)?;
    match outcome {
        "success" => again()?.ok_or_else(gone),
        "revoked" => Err(gone()),
        _ => {
            let until = std::time::Instant::now() + UNTIL_THE_NEXT_CHECK;
            not_before.insert(share.id.clone(), until);
            Err(not_now())
        }
    }
}

async fn clear_old_share(
    state: &AppState,
    share: &ExternalShare,
    sha256: &str,
) -> ApiResult<Clearance> {
    if !state.filestore().exists(sha256).await? {
        let message = "The file is not there any more".to_string();
        return Ok(Clearance::Refused(Refusal {
            reasons: vec![message.clone()],
            message,
            scan: Value::Null,
            is_passing: false,
        }));
    }
    // The record of a file is deleted before the file if a link still needs that. The marking of the link was at
    // least as high then.
    let file = state.db().get_file(sha256)?;
    let file_classification =
        file.map_or_else(|| share.classification.clone(), |it| it.classification);
    let profile = policies::gatekeeper_profile(state.db(), &share.profile_name)?;
    let asked = AskedFor {
        sha256,
        filename: share.filename.as_deref(),
        classification: &share.classification,
        profile: &profile,
        sharer: &share.created_by,
    };
    clear_for_outsiders(state, &file_classification, asked).await
}

/// `GET /api/v4/public/share/{token}/download` — Public tokenized download with hardened headers.
pub async fn public_share_download(
    State(state): State<AppState>,
    Path(token): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let token_hash = sha256_hex(token.trim().as_bytes());
    let share = state
        .db()
        .get_external_share_by_token_hash(&token_hash)?
        .ok_or_else(|| ApiError::NotFound("Share link not found or invalid".to_string()))?;

    let browser = LinkBrowser::of(&headers);
    let tries_left = state.db().tries_left(&share.id, &browser.hash())?;
    let_in_by_link(&state, &share, tries_left)?;
    if !matches!(share.mode, ShareMode::ReadOnly | ShareMode::ReadWrite) {
        return Err(ApiError::Forbidden(
            "This share link does not permit downloads".to_string(),
        ));
    }
    verify_share_passphrase(&state, &share, &headers).await?;
    // One with a release has been through a transfer that a reviewer approved.
    let share = if share.checked_at.is_none() && share.quarantine_id.is_none() {
        // In a task of its own, so that it is done for the next try if somebody does not wait.
        let checking = tokio::spawn(asked_from(origin(), check_old_share(state.clone(), share)));
        let checked = checking.await;
        checked.map_err(|e| ApiError::Internal(format!("Share check failed: {e}")))??
    } else {
        share
    };

    let sha = share.file_sha256.clone().ok_or_else(|| {
        ApiError::NotFound("Share link has no file attached for download".to_string())
    })?;
    // It can have become known as malicious since it was shared, or since a reviewer released it.
    let release = match &share.quarantine_id {
        Some(id) => state.db().get_quarantine_item(id)?,
        None => None,
    };
    // Nor has it to be allowed any more: the policy counts as it is now, as for all other ways out.
    if let Some(release) = &release {
        let may_go = authorise_release_blob(&state, release);
        let why = match may_go {
            Ok(copy) if copy.eq_ignore_ascii_case(&sha) => None,
            Ok(_) => Some("another copy of the file was released".to_string()),
            Err(err) if err.status_code().is_server_error() => return Err(err),
            Err(err) => Some(err.to_string()),
        };
        if let Some(why) = why {
            let _ = state.db().append_audit_log(
                &format!("external:{}", share.entity_name),
                "share.external_download",
                &share.id,
                "denied",
                json!({ "entity_name": share.entity_name, "sha256": sha, "why": why }),
            );
            return Err(ApiError::Forbidden(
                "This file is not available any more".to_string(),
            ));
        }
    }
    let reason = match &release {
        Some(release) => malicious_since_release(&state, release, &sha)?,
        None => {
            let original = share.original_sha256.as_deref();
            let files: Vec<&str> = original.into_iter().chain([sha.as_str()]).collect();
            // Nothing on the badlist passes the check. The check has its own opinion about older results.
            let checked_at = share.checked_at.unwrap_or(share.created_at);
            let known = state.db().known_as_malicious(&files)?;
            let news = known
                .into_iter()
                .find(|it| it.reason.kind == "badlist" || it.at > checked_at);
            news.map(|it| it.reason)
        }
    };
    if let Some(reason) = reason {
        let _ = state.db().append_audit_log(
            &format!("external:{}", share.entity_name),
            "share.external_download",
            &share.id,
            "denied",
            json!({ "entity_name": share.entity_name, "sha256": sha, "why": reason }),
        );
        return Err(ApiError::Forbidden(
            "This file is not available any more".to_string(),
        ));
    }
    let Some(bytes) = state.filestore().get(&sha).await? else {
        return Err(ApiError::NotFound(format!(
            "Shared file blob '{sha}' not found"
        )));
    };

    // Council H4: Atomically reserve one use without overwriting `revoked` or `uploaded_files`.
    // Whoever takes the file again after a download that broke off has used the link already.
    let is_again = tries_left > 0 && state.db().take_again(&share.id, &browser.hash())?;
    let share = if is_again {
        share
    } else {
        state
            .db()
            .reserve_external_share_use(&token_hash, &[ShareMode::ReadOnly, ShareMode::ReadWrite])?
            .ok_or_else(|| {
                ApiError::Forbidden(
                    "Share link is revoked, expired, or usage limit has been reached".to_string(),
                )
            })?
    };

    let download_name = share
        .filename
        .clone()
        .unwrap_or_else(|| format!("{sha}.bin"));

    let external_actor = format!("external:{}", share.entity_name);
    state.audit_before_handing_over(
        &external_actor,
        "share.external_download",
        &share.id,
        json!({
            "entity_name": share.entity_name,
            "sha256": sha,
            "filename": download_name,
            "size": bytes.len(),
            "use_count": share.use_count,
            "again_after_it_broke_off": is_again,
            "released_as": marking_outside(&state, &share)?,
        }),
    )?;
    if let Some(id) = &share.quarantine_id {
        refuse_if_taken_back(&state, id)
            .map_err(|_| ApiError::Forbidden("This file is not available any more".to_string()))?;
    }

    note_passage(
        state.db(),
        Passage {
            at: Utc::now(),
            channel: "share".to_string(),
            clean_sha256: share.original_sha256.as_ref().map(|_| sha.clone()),
            sha256: share.original_sha256.clone().unwrap_or(sha),
            name: download_name.clone(),
            sender: share.created_by.clone(),
            receiver: share.entity_name.clone(),
            classification: share.classification.clone(),
            transfer_id: None,
        },
        &[],
    );

    let taken = TakenDownload {
        db: Arc::clone(state.db()),
        share_id: share.id,
        browser: browser.hash(),
        who: external_actor,
        is_complete: bytes.is_empty(),
        is_again,
    };
    let mut reply = build_download_response(Vec::new(), &download_name);
    reply
        .headers_mut()
        .insert(CONTENT_LENGTH, HeaderValue::from(bytes.len()));
    browser.remember(&state, &headers, &mut reply)?;
    *reply.body_mut() = in_pieces(bytes.into(), taken);
    Ok(reply)
}

/// Mail whoever made a link about it. Nothing that is marked, and no name of a file, may be in the text.
pub(crate) fn tell_the_owner(
    state: &AppState,
    owner: &str,
    event: &str,
    subject: &str,
    text: String,
) {
    match state.db().get_user(owner) {
        Ok(owner) => {
            let owner = owner.into_iter().filter(|it| it.is_active).collect();
            crate::notices::tell(state, owner, event, subject, text);
        }
        Err(err) => tracing::warn!(error = %err, "could not tell the owner of a link"),
    }
}

/// Mail somebody about a file by its name. The mail has the marking of the file, as those about own transfers do. Whoever
/// is not cleared for the file hears only that there is something.
fn tell_about_a_file(
    state: &AppState,
    who: &str,
    event: &str,
    subject: &str,
    text: String,
    item: &TransferQuarantineItem,
) {
    match state.db().get_user(who) {
        Ok(who) => {
            let Some(who) = who.filter(|it| it.is_active) else {
                return;
            };
            if !is_cleared_for(state, &who, item) {
                let text = format!(
                    "There is news about a file that came through your link, or that you downloaded. It is marked higher than \
                     you are cleared for, so this mail does not name it. Ask a reviewer about {}",
                    item.id
                );
                let subject = "News about a file that you may not see";
                return crate::notices::tell(state, vec![who], event, subject, text);
            }
            let found = item.highest_detected_marking.as_deref();
            let marking = effective_source_classification(state, &item.classification, found);
            crate::notices::tell_marked(state, vec![who], event, subject, text, &marking);
        }
        Err(err) => tracing::warn!(error = %err, "could not tell somebody about a file"),
    }
}

/// How often a browser may take the file again after its download broke off.
const TRIES_AFTER_BREAK: u32 = 3;

/// The browser that a link is open in, by a random number in a cookie. Only the one whose download broke off may take the
/// file again: somebody else with the link has never got that number.
struct LinkBrowser {
    number: String,
    is_new: bool,
}

const LINK_COOKIE: &str = "gantry_link";

impl LinkBrowser {
    fn of(headers: &HeaderMap) -> Self {
        let known = extract_cookie_value(headers, LINK_COOKIE).filter(|it| it.len() == 43);
        let is_new = known.is_none();
        let number = known.unwrap_or_else(|| {
            let mut bytes = [0u8; 32];
            UnwrapErr(SysRng).fill_bytes(&mut bytes);
            URL_SAFE_NO_PAD.encode(bytes)
        });
        Self { number, is_new }
    }

    fn hash(&self) -> String {
        sha256_hex(self.number.as_bytes())
    }

    fn remember(
        &self,
        state: &AppState,
        headers: &HeaderMap,
        reply: &mut Response,
    ) -> ApiResult<()> {
        if !self.is_new {
            return Ok(());
        }
        let secure = if super::auth::request_is_https(headers, state) {
            "; Secure"
        } else {
            ""
        };
        let cookie = format!(
            "{LINK_COOKIE}={}; Path=/api/v4/public/share; HttpOnly; SameSite=Strict; Max-Age=2592000{secure}",
            self.number
        );
        let cookie = HeaderValue::from_str(&cookie)
            .map_err(|e| ApiError::Internal(format!("Cookie of a link: {e}")))?;
        reply.headers_mut().append(SET_COOKIE, cookie);
        Ok(())
    }
}

/// A download through a link.
struct TakenDownload {
    db: Arc<gantry_store::Datastore>,
    share_id: String,
    browser: String,
    who: String,
    is_complete: bool,
    is_again: bool,
}

impl Drop for TakenDownload {
    fn drop(&mut self) {
        if self.is_complete {
            if self.is_again {
                if let Err(err) = self.db.forget_tries(&self.share_id, &self.browser) {
                    tracing::warn!(error = %err, "a link can still be used again after a download that broke off");
                }
            }
            return;
        }
        let noted =
            (self.db).note_broken_download(&self.share_id, Some(&self.browser), TRIES_AFTER_BREAK);
        let left = noted.unwrap_or_else(|err| {
            tracing::warn!(error = %err, "a download that broke off cannot be tried again");
            0
        });
        let _ = self.db.append_audit_log(
            &self.who,
            "share.external_download",
            &self.share_id,
            "broken_off",
            json!({ "tries_left": left }),
        );
    }
}

/// A file piece by piece, to know whether it was taken to the end.
fn in_pieces(file: Bytes, taken: TakenDownload) -> Body {
    const PIECE: usize = 64 * 1024;
    let pieces = futures::stream::unfold((file, taken), |(mut rest, mut taken)| async move {
        if rest.is_empty() {
            return None;
        }
        let piece = rest.split_to(rest.len().min(PIECE));
        // The server does not ask again after the last one.
        taken.is_complete = rest.is_empty();
        Some((Ok::<_, std::convert::Infallible>(piece), (rest, taken)))
    });
    // Compression asks once more after the end.
    Body::from_stream(futures::StreamExt::fuse(pieces))
}

// ============================================================================
// 5. Watched Folder / Scheduled Transfer Connectors
// ============================================================================

/// `GET /api/v4/transfer/connector` — List configured watched-folder / scheduled connectors (Admin only).
pub async fn list_connectors(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
) -> ApiResult<ApiJson<Value>> {
    let items = state.db().list_transfer_connectors()?;
    let total = items.len();
    ok(json!({
        "items": items,
        "total": total,
    }))
}

/// `PUT /api/v4/transfer/connector/{id}` — Create or update a confined transfer connector (Admin only).
pub async fn put_connector(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<String>,
    Json(mut conn): Json<TransferConnector>,
) -> ApiResult<ApiJson<TransferConnector>> {
    let normalized_id = validate_identifier_name(&id, "Transfer connector")?;
    conn.id = normalized_id;
    conn.name = conn.name.trim().to_string();
    if conn.name.is_empty() {
        conn.name = conn.id.clone();
    }
    conn.watch_subdir = conn.watch_subdir.trim().to_string();
    conn.output_subdir = conn.output_subdir.trim().to_string();
    conn.quarantine_subdir = conn.quarantine_subdir.trim().to_string();
    conn.profile_name = {
        let p = conn.profile_name.trim().to_ascii_lowercase();
        if p.is_empty() {
            "default".to_string()
        } else {
            p
        }
    };
    conn.directional_policy_name = {
        let d = conn.directional_policy_name.trim().to_ascii_lowercase();
        if d.is_empty() {
            "one-way-low-to-high".to_string()
        } else {
            d
        }
    };
    rules_exist(&state, &conn)?;
    conn.poll_interval_secs = conn.poll_interval_secs.clamp(5, 86_400);

    if matches!(
        conn.kind,
        gantry_models::ConnectorKind::Sftp
            | gantry_models::ConnectorKind::Smb
            | gantry_models::ConnectorKind::S3
            | gantry_models::ConnectorKind::AzureBlob
            | gantry_models::ConnectorKind::Sharepoint
    ) {
        let Some(ref mft) = conn.mft_config else {
            return Err(ApiError::BadRequest(format!(
                "Connector kind '{}' requires 'mft_config'",
                conn.kind
            )));
        };
        gantry_core::validate_mft_config(conn.kind, mft)
            .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    }

    let data_dir = state.data_dir();
    let watch_dir = resolve_confined_transfer_dir(&data_dir, &conn.watch_subdir)
        .map_err(|e| ApiError::BadRequest(format!("Invalid watch_subdir: {e}")))?;
    let output_dir = resolve_confined_transfer_dir(&data_dir, &conn.output_subdir)
        .map_err(|e| ApiError::BadRequest(format!("Invalid output_subdir: {e}")))?;
    let quarantine_dir = resolve_confined_transfer_dir(&data_dir, &conn.quarantine_subdir)
        .map_err(|e| ApiError::BadRequest(format!("Invalid quarantine_subdir: {e}")))?;

    ensure_disjoint_non_nested_dirs(&watch_dir, &output_dir, &quarantine_dir)?;

    let change = Change::new(
        "connector.save",
        &conn.id,
        connector_shown(&conn, &admin.username),
    );
    let now = {
        let (state, conn) = (state.clone(), conn.clone());
        move || {
            rules_exist(&state, &conn)?;
            connector_now(state.db(), &conn.id)
        }
    };
    let work = {
        let (state, admin) = (state.clone(), admin.clone());
        async move {
            // Run history and ownership belong to the server, whatever the client sent.
            let previous = state.db().get_transfer_connector(&conn.id)?;
            let mut conn = conn;
            conn.last_run = previous.as_ref().and_then(|p| p.last_run);
            conn.files_processed = previous.as_ref().map_or(0, |p| p.files_processed);
            conn.files_quarantined = previous.as_ref().map_or(0, |p| p.files_quarantined);
            conn.configured_by = Some(admin.username.clone());
            conn.last_error = None;
            conn.updated_at = Utc::now();
            state.db().put_transfer_connector(&conn)?;
            let _ = state.db().append_audit_log(
                &admin.username,
                "connector.save",
                &conn.id,
                "success",
                with_changes(
                    json!({
                        "name": conn.name,
                        "kind": conn.kind,
                        "enabled": conn.enabled,
                        "watch_subdir": conn.watch_subdir,
                        "output_subdir": conn.output_subdir,
                        "quarantine_subdir": conn.quarantine_subdir,
                        "profile_name": conn.profile_name,
                        "directional_policy_name": conn.directional_policy_name,
                    }),
                    previous.as_ref(),
                    &conn,
                ),
            );

            ok(conn)
        }
    };
    agreed(&state, &admin, now, |_| Ok(Some(change)), work).await
}

fn rules_exist(state: &AppState, conn: &TransferConnector) -> ApiResult<()> {
    let exists = policies::gatekeeper_profile(state.db(), &conn.profile_name)
        .map(drop)
        .and_then(|()| {
            policies::directional_policy(state.db(), &conn.directional_policy_name).map(drop)
        });
    if let Err(ApiError::NotFound(why)) = exists {
        return Err(ApiError::BadRequest(why));
    }
    Ok(())
}

/// `DELETE /api/v4/transfer/connector/{id}` — Delete a transfer connector (Admin only).
pub async fn delete_connector(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let trimmed = id.trim();
    let change = Change::new("connector.delete", trimmed, Value::Null);
    let now = {
        let (db, id) = (state.db().clone(), trimmed.to_string());
        move || connector_now(&db, &id)
    };
    let work = {
        let (state, admin) = (state.clone(), admin.clone());
        async move {
            let trimmed = id.trim();
            let deleted = state.db().delete_transfer_connector(trimmed)?;
            let _ = state.db().append_audit_log(
                &admin.username,
                "connector.delete",
                trimmed,
                "success",
                json!({ "deleted": deleted }),
            );
            ok(json!({
                "deleted": deleted,
                "id": trimmed,
            }))
        }
    };
    agreed(&state, &admin, now, |_| Ok(Some(change)), work).await
}

/// What somebody who approves a change to a connector sees. It works with the rights of whoever set it up.
fn connector_shown(conn: &TransferConnector, set_up_by: &str) -> Value {
    let mut shown = json!(conn);
    shown["works_with_the_rights_of"] = json!(set_up_by);
    shown
}

fn connector_now(db: &Datastore, id: &str) -> ApiResult<Value> {
    let conn = db.get_transfer_connector(id)?;
    let by = conn.as_ref().and_then(|conn| conn.configured_by.clone());
    Ok(conn.map_or(Value::Null, |conn| {
        connector_shown(&conn, by.as_deref().unwrap_or_default())
    }))
}

/// Size and modification time of a file nobody is still writing, or `None` if it is changing.
async fn settled_file_stamp(path: &StdPath) -> Option<(u64, std::time::SystemTime)> {
    async fn stamp(path: &StdPath) -> Option<(u64, std::time::SystemTime)> {
        let meta = tokio::fs::symlink_metadata(path).await.ok()?;
        Some((meta.len(), meta.modified().ok()?))
    }
    let first = stamp(path).await?;
    let is_fresh = first
        .1
        .elapsed()
        .map_or(true, |age| age < std::time::Duration::from_secs(1));
    if is_fresh {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        return (stamp(path).await? == first).then_some(first);
    }
    Some(first)
}

/// Write a released file to the connector's output folder and push it to the remote target.
/// On a failed push the local copy is removed again, so a retry starts clean. With the error comes whether somebody may
/// have got the file all the same.
async fn deliver_connector_release(
    state: &AppState,
    conn: &TransferConnector,
    output_dir: &StdPath,
    out_name: &str,
    out_bytes: &[u8],
) -> Result<Option<String>, (String, bool)> {
    let local_path = write_file_atomic_in_dir(output_dir, out_name, out_bytes)
        .await
        .map_err(|reason| (reason, false))?;
    let target = conn.mft_config.as_ref().and_then(|mft| {
        mft.remote_outbound_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|prefix| (mft, prefix))
    });
    let Some((mft, prefix)) = target else {
        return Ok(None);
    };
    match push_connector_release(state, conn.kind, mft, prefix, out_name, out_bytes).await {
        Ok(()) => Ok(Some("pushed".to_string())),
        Err(err) => {
            let _ = tokio::fs::remove_file(&local_path).await;
            Err((format!("Remote push failed: {err:#}"), true))
        }
    }
}

async fn push_connector_release(
    state: &AppState,
    kind: gantry_models::ConnectorKind,
    mft: &gantry_models::MftEndpointConfig,
    prefix: &str,
    out_name: &str,
    out_bytes: &[u8],
) -> anyhow::Result<()> {
    use gantry_models::ConnectorKind;
    let http = &state.oidc_http;
    let secret = gantry_core::resolve_mft_secret(mft)?;
    match kind {
        ConnectorKind::S3 => {
            let store = ObjectStore::connect(http, kind, mft).await?;
            let key = format!("{}/{out_name}", prefix.trim_matches('/'));
            store
                .put(key.trim_start_matches('/'), out_bytes.to_vec())
                .await
        }
        ConnectorKind::AzureBlob => {
            let store = ObjectStore::connect(http, kind, mft).await?;
            azure_put_to(&store, prefix, out_name, out_bytes.to_vec()).await
        }
        ConnectorKind::Sharepoint => {
            let tok = gantry_core::sharepoint_acquire_token(http, mft, &secret.unwrap_or_default())
                .await?;
            gantry_core::sharepoint_upload_item(http, mft, &tok, out_name, out_bytes).await
        }
        ConnectorKind::Sftp => {
            let dest = format!("{}/{out_name}", prefix.trim_end_matches('/'));
            gantry_core::sftp_push_file(mft, out_bytes, &dest).await
        }
        ConnectorKind::Smb => {
            gantry_core::smb_push_file(mft, secret.as_deref(), out_bytes, out_name).await
        }
        _ => Ok(()),
    }
}

const AUDIT_LOG_BROKEN: &str = "Nothing is delivered while the audit log cannot be written to";

/// The markings of what a connector takes, and of where it delivers. Without the second, it is the first.
fn markings_of_connector(
    state: &AppState,
    conn: &TransferConnector,
) -> ApiResult<(String, String)> {
    let src_cls_raw = conn.classification.trim();
    let classification = if src_cls_raw.is_empty() {
        state.markings().unrestricted().to_string()
    } else {
        state
            .markings()
            .normalize_classification(src_cls_raw, true)
            .map_err(|e| ApiError::BadRequest(format!("Invalid connector classification: {e}")))?
    };
    let dst_cls_raw = conn.target_classification.trim();
    let target_classification = if dst_cls_raw.is_empty() {
        classification.clone()
    } else {
        state
            .markings()
            .normalize_classification(dst_cls_raw, true)
            .map_err(|e| {
                ApiError::BadRequest(format!("Invalid connector target_classification: {e}"))
            })?
    };
    Ok((classification, target_classification))
}

/// Key in `gatekeeper_summary` for where the connector delivered to when it took the file.
const DESTINATION: &str = "connector_destination";

/// Stands for where a connector delivers to. The name of a password does not matter for that.
fn destination_of(conn: &TransferConnector) -> String {
    let server = conn.mft_config.as_ref().map(|mft| {
        json!([
            mft.endpoint,
            mft.port,
            mft.username_or_client_id,
            mft.bucket_or_drive,
            mft.region_or_tenant,
            mft.remote_outbound_path,
            mft.token_endpoint,
            mft.ssh_known_hosts_file,
            mft.allow_unencrypted,
        ])
    });
    sha256_hex(
        json!([conn.kind, conn.output_subdir, server])
            .to_string()
            .as_bytes(),
    )
}

/// A reviewer approves that a file goes to where the connector delivered at that time, for what may go there.
fn ensure_same_destination(
    state: &AppState,
    conn: &TransferConnector,
    item: &TransferQuarantineItem,
) -> Result<(), String> {
    if !conn.enabled {
        return Err("The connector is turned off".to_string());
    }
    let (_, target) = markings_of_connector(state, conn).map_err(|e| e.to_string())?;
    let is_same_marking = item.target_classification == target;
    // Transfers from before this was recorded have none.
    let known = item.gatekeeper_summary[DESTINATION].as_str();
    if !is_same_marking || known.is_some_and(|known| known != destination_of(conn)) {
        return Err(
            "The connector was changed after it took this file, and would deliver it to another place or \
             marking. Download the file, or send it in again"
                .to_string(),
        );
    }
    Ok(())
}

/// Deliver a connector transfer that a reviewer has just approved. Automatic releases are
/// delivered during the sweep; held ones have to be delivered here or they never leave.
async fn deliver_approved_connector_item(state: &AppState, item: &TransferQuarantineItem) {
    let Some(conn_id) = item.submitter.strip_prefix("connector:") else {
        return;
    };
    let mut may_be_out = false;
    let outcome: Result<(Option<String>, crate::held_mail::Claim), String> = async {
        // Until it is there, and the audit log says so, nobody can take the release back. Whoever does that now is done
        // in a moment.
        let mut claim = crate::held_mail::Claim::on(state, &item.id);
        for _ in 0..100 {
            if claim.is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            claim = crate::held_mail::Claim::on(state, &item.id);
        }
        let claim = claim.ok_or("somebody else is changing this transfer")?;
        refuse_if_taken_back(state, &item.id).map_err(|e| e.to_string())?;
        let conn = state
            .db()
            .get_transfer_connector(conn_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("connector '{conn_id}' no longer exists"))?;
        ensure_same_destination(state, &conn, item)?;
        let blob_sha = authorise_release_blob(state, item).map_err(|e| e.to_string())?;
        refuse_if_malicious_since(state, item, &blob_sha, &item.submitter)
            .map_err(|e| e.to_string())?;
        state
            .db()
            .ensure_audit_log_works()
            .map_err(|e| format!("{AUDIT_LOG_BROKEN}: {e}"))?;
        let bytes = state
            .filestore()
            .get(&blob_sha)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "released blob is missing from the filestore".to_string())?;
        let output_dir = resolve_confined_transfer_dir(&state.data_dir(), &conn.output_subdir)
            .map_err(|e| e.to_string())?;
        tokio::fs::create_dir_all(&output_dir)
            .await
            .map_err(|e| e.to_string())?;
        let out_name = format!(
            "{}_{}",
            &item.sha256[..8],
            safe_name(item.released_filename(), "download.bin")
        );
        let push = deliver_connector_release(state, &conn, &output_dir, &out_name, &bytes)
            .await
            .map_err(|(reason, is_out)| {
                may_be_out = is_out;
                reason
            })?;
        Ok((push, claim))
    }
    .await;
    let mut _claim = None;
    let (status, detail) = match outcome {
        Ok((push, claim)) => {
            _claim = Some(claim);
            let detail = json!({ "connector": conn_id, "remote_push": push });
            ("success", detail)
        }
        Err(reason) => {
            tracing::warn!(transfer_id = %item.id, %reason, "delivering approved connector item failed");
            let detail =
                json!({ "connector": conn_id, "reason": reason, "may_have_arrived": may_be_out });
            ("failed", detail)
        }
    };
    let _ = state.db().append_audit_log(
        &item.submitter,
        "connector.delivery",
        &item.id,
        status,
        detail,
    );
}

/// `POST /api/v4/transfer/connector/{id}/run` — Run a connector now (Admin only).
pub async fn run_connector_now(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let run = SweepRun {
        actor: admin.username.clone(),
        clearance: admin.classification.clone(),
        sponsor: Some(admin.username.clone()),
        scheduled: false,
    };
    ok(sweep_connector(&state, id.trim(), &run).await?)
}

/// Who a connector sweep runs for.
pub(crate) struct SweepRun {
    /// Recorded in the audit log as having run the connector.
    pub actor: String,
    /// Clearance used to filter scan findings.
    pub clearance: String,
    /// Person barred from approving anything this sweep quarantines. `None` means whoever is
    /// responsible for the connector's configuration.
    pub sponsor: Option<String>,
    /// Scheduled sweeps leave alone files that are still being written or were already ingested.
    /// A manual run takes everything.
    pub scheduled: bool,
}

/// Pull, scan, and release or quarantine everything waiting for one connector.
pub(crate) async fn sweep_connector(
    state: &AppState,
    id: &str,
    run: &SweepRun,
) -> ApiResult<Value> {
    // X-97e078cfb2: Serialize per-connector sweeps so concurrent runs cannot double-process
    // watch_subdir files or race counter updates.
    let _sweep_guard = ConnectorSweepGuard::try_acquire(id)?;
    // Everything below uses this one copy, so the person barred from approving is always the one
    // responsible for the configuration that ran.
    let conn = state
        .db()
        .get_transfer_connector(id)?
        .ok_or_else(|| ApiError::NotFound(format!("Transfer connector '{id}' not found")))?;
    let had_problem = conn.last_error.is_some();
    let sponsor = match run.sponsor.clone() {
        Some(sponsor) => sponsor,
        None => connector_owner(state, &conn)?,
    };

    let result = sweep_connector_locked(state, &conn, run, &sponsor).await;

    let problem = match &result {
        Ok(report) => report["results"].as_array().and_then(|results| {
            results.iter().find_map(|r| {
                let reason = match r["status"].as_str() {
                    Some("error" | "skipped" | "source_not_deleted" | "delivery_failed") => {
                        r["reason"].as_str()
                    }
                    _ => r["remote_push"]
                        .as_str()
                        .filter(|push| push.starts_with("push_failed")),
                }?;
                Some(format!(
                    "{}: {reason}",
                    r["filename"].as_str().unwrap_or("file")
                ))
            })
        }),
        Err(err) => Some(err.to_string()),
    };
    state
        .db()
        .set_transfer_connector_error(id, problem.as_deref())?;

    // Scheduled sweeps that find nothing would bury the audit log, so record those only when
    // files moved or the connector broke or recovered.
    let processed = result
        .as_ref()
        .ok()
        .and_then(|r| r["processed"].as_u64())
        .unwrap_or(0);
    if !run.scheduled || processed > 0 || had_problem != problem.is_some() {
        let files = result
            .as_ref()
            .map_or(Value::Null, |r| r["results"].clone());
        let _ = state.db().append_audit_log(
            &run.actor,
            "connector.run",
            id,
            if result.is_ok() { "success" } else { "error" },
            json!({
                "scheduled": run.scheduled,
                "sponsor": sponsor,
                "processed": processed,
                "files": files,
                "problem": problem,
            }),
        );
    }
    result
}

/// Who is responsible for a connector's configuration.
fn connector_owner(state: &AppState, conn: &TransferConnector) -> ApiResult<String> {
    if let Some(ref owner) = conn.configured_by {
        return Ok(owner.clone());
    }
    // Connectors saved before Gantry recorded an owner still have one in the audit log.
    let owner = state.db().last_audit_actor("connector.save", &conn.id)?;
    let saved_since = state
        .db()
        .get_transfer_connector(&conn.id)?
        .is_none_or(|now| now.updated_at != conn.updated_at);
    if saved_since {
        return Err(ApiError::Conflict(
            "The connector was changed as the sweep started".to_string(),
        ));
    }
    owner.ok_or_else(|| {
        let problem = "Save this connector again to run it on a schedule. Gantry needs to know who is responsible for it, so they cannot approve its transfers.";
        if let Err(err) = state
            .db()
            .set_transfer_connector_error(&conn.id, Some(problem))
        {
            tracing::warn!(connector_id = %conn.id, error = %err, "could not record connector problem");
        }
        ApiError::Forbidden(problem.to_string())
    })
}

async fn sweep_connector_locked(
    state: &AppState,
    conn: &TransferConnector,
    run: &SweepRun,
    sponsor: &str,
) -> ApiResult<Value> {
    if !conn.enabled {
        return Err(ApiError::Conflict(format!(
            "Transfer connector '{}' is currently disabled",
            conn.id
        )));
    }
    ensure_folder_not_stopped(state, &run.actor, conn)?;

    if matches!(
        conn.kind,
        gantry_models::ConnectorKind::Sftp
            | gantry_models::ConnectorKind::Smb
            | gantry_models::ConnectorKind::S3
            | gantry_models::ConnectorKind::AzureBlob
            | gantry_models::ConnectorKind::Sharepoint
    ) {
        let Some(ref mft) = conn.mft_config else {
            return Err(ApiError::BadRequest(format!(
                "Connector kind '{}' requires 'mft_config'",
                conn.kind
            )));
        };
        gantry_core::validate_mft_config(conn.kind, mft)
            .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    }

    let data_dir = state.data_dir();
    let watch_dir = resolve_confined_transfer_dir(&data_dir, &conn.watch_subdir)
        .map_err(|e| ApiError::BadRequest(format!("Invalid watch_subdir: {e}")))?;
    let output_dir = resolve_confined_transfer_dir(&data_dir, &conn.output_subdir)
        .map_err(|e| ApiError::BadRequest(format!("Invalid output_subdir: {e}")))?;
    let quarantine_dir = resolve_confined_transfer_dir(&data_dir, &conn.quarantine_subdir)
        .map_err(|e| ApiError::BadRequest(format!("Invalid quarantine_subdir: {e}")))?;
    ensure_disjoint_non_nested_dirs(&watch_dir, &output_dir, &quarantine_dir)?;

    tokio::fs::create_dir_all(&watch_dir)
        .await
        .map_err(|e| ApiError::Internal(format!("Failed creating watch directory: {e}")))?;
    tokio::fs::create_dir_all(&output_dir)
        .await
        .map_err(|e| ApiError::Internal(format!("Failed creating output directory: {e}")))?;
    tokio::fs::create_dir_all(&quarantine_dir)
        .await
        .map_err(|e| ApiError::Internal(format!("Failed creating quarantine directory: {e}")))?;

    // Resolve policies before pulling, so a misconfigured connector never empties its source.
    let read_rules = || {
        Rules::read(
            state.db(),
            &conn.profile_name,
            &conn.directional_policy_name,
        )
    };
    read_rules()?;

    let (classification, target_classification) = markings_of_connector(state, conn)?;

    // Files pulled from a remote server go through the same decryption, marking, malware scan,
    // CDR, DLP, quarantine, and audit controls as files dropped in a local folder.
    let mut file_results = pull_remote_files(state, conn, &watch_dir, run.scheduled)
        .await
        .map_err(|e| ApiError::ServiceUnavailable(format!("Remote pull failed: {e:#}")))?;

    // The remote pull only leaves complete files behind, so `watch_dir` is then just staging.
    let is_staging = conn.kind.is_remote();
    let remove_source = conn.delete_source_after_ingest || is_staging;
    let max_size = state.engine.config().max_file_size;
    let mut oversized = 0usize;
    let mut candidates = Vec::new();
    let mut read_dir = tokio::fs::read_dir(&watch_dir)
        .await
        .map_err(|e| ApiError::Internal(format!("Failed reading watch directory: {e}")))?;
    while let Some(entry) = read_dir
        .next_entry()
        .await
        .map_err(|e| ApiError::Internal(format!("Failed iterating watch directory: {e}")))?
    {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(TEMP_PREFIX) {
            continue;
        }
        let Ok(meta) = tokio::fs::symlink_metadata(&path).await else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(".tmp-") {
            continue;
        }
        // Oversized files stay in the folder, so they must not use up the per-sweep allowance and
        // block everything sorted after them.
        if meta.len() > max_size {
            if oversized < MAX_CONNECTOR_SWEEP_FILES {
                file_results.push(json!({
                    "filename": name,
                    "status": "skipped",
                    "reason": format!("File size ({} bytes) exceeds the {max_size}-byte limit", meta.len()),
                }));
            }
            oversized += 1;
            continue;
        }
        let version = file_version(&meta);
        if run.scheduled && !is_staging {
            let settled = meta
                .modified()
                .ok()
                .and_then(|m| m.elapsed().ok())
                .is_some_and(|age| age.as_secs() >= WATCHED_FILE_SETTLE_SECS);
            if !settled
                || (!remove_source
                    && state
                        .db()
                        .connector_object_seen(&conn.id, &name, &version)?)
            {
                continue;
            }
        }
        candidates.push(path);
    }
    let candidates = take_turns(&conn.id, candidates);

    let connector_actor = format!("connector:{}", conn.id);
    let mut processed_now = 0u64;
    let mut released_now = 0u64;
    let mut quarantined_now = 0u64;
    let mut delivery_failed_now = 0u64;

    for path in candidates {
        // X-97e078cfb2: Re-check live connector existence, enabled status, and policy bindings
        // before processing each file so concurrent deletion/disablement/hardening stops the sweep.
        let Some(live_conn) = state.db().get_transfer_connector(&conn.id)? else {
            break;
        };
        if !live_conn.enabled
            || live_conn.profile_name != conn.profile_name
            || live_conn.directional_policy_name != conn.directional_policy_name
            || live_conn.classification != conn.classification
            || live_conn.target_classification != conn.target_classification
        {
            break;
        }

        let orig_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file.bin")
            .to_string();
        let safe_name = safe_name(&orig_name, "download.bin");
        // Somebody can stop the partner while this goes on. The rest waits in the folder.
        if ensure_folder_not_stopped(state, &run.actor, conn).is_err() {
            break;
        }
        // For each file: there can be dozens, and somebody can tighten a rule meanwhile.
        let rules = read_rules()?;
        let (profile, dir_policy) = (rules.profile.clone(), rules.policy.clone());
        let (cdr_policy, dlp_policy) = (rules.cdr.clone(), rules.dlp.clone());
        if !is_staging && settled_file_stamp(&path).await.is_none() {
            file_results.push(json!({
                "filename": orig_name,
                "status": "skipped",
                "reason": "File is still being written; it will be picked up by the next sweep",
            }));
            continue;
        };

        // Council H5: Open with O_NOFOLLOW + fstat + bounded read inside spawn_blocking so a
        // concurrent symlink swap cannot trick Gantry into reading arbitrary server files.
        let version_on_disk = || async {
            let meta = tokio::fs::symlink_metadata(&path).await.ok()?;
            Some(file_version(&meta))
        };
        let version = version_on_disk().await;
        let read_path = path.clone();
        let bytes = match tokio::task::spawn_blocking(move || {
            read_connector_file_nofollow(&read_path, max_size)
        })
        .await
        {
            Ok(Ok(b)) => b,
            Ok(Err(reason)) => {
                file_results.push(json!({
                    "filename": orig_name,
                    "status": "skipped",
                    "reason": reason,
                }));
                continue;
            }
            Err(err) => {
                file_results.push(json!({
                    "filename": orig_name,
                    "status": "error",
                    "reason": format!("File read task failed: {err}"),
                }));
                continue;
            }
        };

        // The version must belong to the bytes that were read, or cleanup below would keep a file
        // that was ingested or forget one that was not.
        let version = match (version, version_on_disk().await) {
            (Some(before), Some(after)) if before == after => before,
            _ => {
                file_results.push(json!({
                    "filename": orig_name,
                    "status": "skipped",
                    "reason": "File is still being written; it will be picked up by the next sweep",
                }));
                continue;
            }
        };

        let orig_sha = sha256_hex(&bytes);
        // X-7b191d89b4: Lift effective source classification against existing file registry
        // records (failing closed on DisjointGroups) so known higher-classified files dropped
        // into a low-side connector cannot auto-release across domains.
        let mut effective_classification = classification.clone();
        let mut lift_error_reason: Option<String> = None;
        if let Some(existing_file) = state.db().get_file(&orig_sha)? {
            match state
                .markings()
                .max_classification(&effective_classification, &existing_file.classification)
            {
                Ok(lifted) => {
                    effective_classification = lifted;
                }
                Err(err) => {
                    effective_classification = existing_file.classification.clone();
                    lift_error_reason = Some(format!(
                        "Source classification lift failed closed (incomparable markings): {err}"
                    ));
                }
            }
        }

        if let Err(err) = state.filestore().put(&orig_sha, &bytes).await {
            file_results.push(json!({
                "filename": orig_name,
                "status": "error",
                "reason": format!("Filestore write failed: {err}"),
            }));
            continue;
        }

        // From here on, one bad file must not stop the rest: under a schedule it would block the
        // connector on every sweep.
        let inspected = inspect_and_decrypt_off_thread(
            state,
            bytes.clone(),
            orig_name.clone(),
            None,
            effective_classification.clone(),
            target_classification.clone(),
            dir_policy.clone(),
        )
        .await;
        let (decrypt_outcome, effective_bytes, decrypt_failed_reason, content_report) =
            match inspected {
                Ok(parts) => parts,
                Err(err) => {
                    file_results.push(json!({
                        "filename": orig_name,
                        "status": "error",
                        "reason": format!("Content inspection failed: {err}"),
                    }));
                    continue;
                }
            };
        let was_decrypted = matches!(decrypt_outcome, DecryptOutcome::Decrypted { .. });
        let was_locked = !matches!(decrypt_outcome, DecryptOutcome::NotEncrypted);
        let effective_sha = if was_decrypted {
            let sha = sha256_hex(&effective_bytes);
            let _ = state.filestore().put(&sha, &effective_bytes).await;
            Some(sha)
        } else {
            None
        };
        let effective_src_cls = effective_source_classification(
            state,
            &effective_classification,
            content_report.highest_detected_marking.as_deref(),
        );

        let scan_request = ReleaseScanRequest {
            bytes: effective_bytes.clone(),
            filename: orig_name.clone(),
            source: connector_actor.clone(),
            classification: effective_src_cls.clone(),
            actor: connector_actor.clone(),
            clearance: Some(run.clearance.clone()),
            scope: ScanScope::Full,
            timeout_secs: crate::seconds_to_scan(effective_bytes.len()),
        };
        let mut scan = state.engine.scan_for_release(scan_request.clone()).await;

        let evaluated = evaluate_gatekeeper_isolated(
            state,
            effective_bytes.clone(),
            orig_name.clone(),
            scan.score,
            effective_src_cls.clone(),
            profile.clone(),
            cdr_policy.clone(),
            dlp_policy.clone(),
        )
        .await;
        let mut gk_eval = match evaluated {
            Ok(eval) => eval,
            Err(err) => {
                file_results.push(json!({
                    "filename": orig_name,
                    "status": "error",
                    "reason": format!("Gatekeeper evaluation failed: {err}"),
                }));
                continue;
            }
        };
        let copy = gk_eval.cleaned_bytes();
        let engine = &state.engine;
        engine
            .scan_copy(
                &mut scan,
                copy,
                rules.profile.max_threat_score,
                &scan_request,
            )
            .await;
        scan.annotate(&mut gk_eval.decision);
        let inspected = inspect_rebuilt(
            state,
            content_report,
            &gk_eval,
            &effective_bytes,
            &orig_name,
            &effective_classification,
            &target_classification,
            &dir_policy,
        )
        .await;
        let content_report = match inspected {
            Ok(report) => report,
            Err(err) => {
                file_results.push(json!({
                    "filename": orig_name,
                    "status": "error",
                    "reason": format!("Content inspection failed: {err}"),
                }));
                continue;
            }
        };
        let effective_src_cls = effective_source_classification(
            state,
            &effective_classification,
            content_report.highest_detected_marking.as_deref(),
        );

        let cdr_ok = is_cdr_clean_or_sanitized(&gk_eval) && decrypt_failed_reason.is_none();
        let dlp_blocked = is_dlp_blocked(&gk_eval);
        let dir_eval = evaluate_stated_and_found(
            state.markings(),
            &dir_policy,
            (&effective_classification, &effective_src_cls),
            &target_classification,
            cdr_ok,
            dlp_blocked,
        );

        let clean_sha256 = if let Some(clean_bytes) = gk_eval.cleaned_bytes() {
            let sha = sha256_hex(clean_bytes);
            state.filestore().put(&sha, clean_bytes).await?;
            Some(sha)
        } else if was_decrypted {
            effective_sha
        } else {
            None
        };
        let copy = gk_eval.cleaned_bytes().unwrap_or(&effective_bytes);
        note_copy(
            state.db(),
            clean_sha256.as_deref(),
            &orig_sha,
            &orig_name,
            copy,
        )
        .await;

        // X-97e078cfb2: Re-check connector existence & enabled state right before releasing or
        // committing file output in case it was deleted/disabled during scan/Gatekeeper work.
        let Some(live_before_release) = state.db().get_transfer_connector(&conn.id)? else {
            break;
        };
        if !live_before_release.enabled
            || live_before_release.profile_name != conn.profile_name
            || live_before_release.directional_policy_name != conn.directional_policy_name
            || live_before_release.classification != conn.classification
            || live_before_release.target_classification != conn.target_classification
        {
            break;
        }

        let clean = clean_sha256.as_deref();
        state
            .engine
            .hold_if_listed_since(&mut scan, &orig_sha, clean);
        let evidence = Evidence {
            scan: &scan,
            gatekeeper: &gk_eval,
            content: &content_report,
            direction: &dir_eval,
            not_opened: decrypt_failed_reason,
            rules: &rules,
            urgent: None,
            also: lift_error_reason
                .map(|why| (QuarantineReason::DirectionalBlocked, why))
                .into_iter()
                .collect(),
        };
        let (ruling, reasons, reason_details) = rule(state, evidence);

        if ruling == Ruling::Goes {
            // Checking it can have taken minutes.
            if ensure_folder_not_stopped(state, &run.actor, conn).is_err() {
                break;
            }
            if let Err(err) = state.db().ensure_audit_log_works() {
                delivery_failed_now += 1;
                file_results.push(json!({
                    "filename": orig_name,
                    "sha256": orig_sha,
                    "status": "delivery_failed",
                    "reason": format!("{AUDIT_LOG_BROKEN}: {err}"),
                }));
                continue;
            }
            let out_bytes = gk_eval.output_bytes.as_deref().unwrap_or(&effective_bytes);
            let out_name = match name_after_cleaning(&safe_name, &gk_eval) {
                Some(name) => format!("{}_{name}", &orig_sha[..8]),
                None => format!("{}_{safe_name}", &orig_sha[..8]),
            };
            let remote_push_status =
                match deliver_connector_release(state, conn, &output_dir, &out_name, out_bytes)
                    .await
                {
                    Ok(pushed) => pushed,
                    Err((reason, _)) => {
                        // The source stays in the watch folder, so the next sweep retries.
                        delivery_failed_now += 1;
                        file_results.push(json!({
                            "filename": orig_name,
                            "sha256": orig_sha,
                            "status": "delivery_failed",
                            "reason": reason,
                        }));
                        continue;
                    }
                };
            // Record each automatic release, so receipts, reports and the audit trail cover it.
            let now = Utc::now();
            let rel_item = TransferQuarantineItem {
                mail: None,
                id: format!("tx-{}", &Uuid::new_v4().simple().to_string()[..16]),
                filename: orig_name.clone(),
                clean_filename: name_after_cleaning(&orig_name, &gk_eval),
                sha256: orig_sha.clone(),
                clean_sha256: clean_sha256.clone(),
                size: bytes.len() as u64,
                file_type: gk_eval.decision.true_type.detected_type.clone(),
                source_domain: dir_policy.source_domain.clone(),
                target_domain: dir_policy.target_domain.clone(),
                classification: effective_classification.clone(),
                target_classification: target_classification.clone(),
                highest_detected_marking: content_report.highest_detected_marking.clone(),
                signatures: found_signatures(&content_report, was_locked),
                direction: dir_eval.direction,
                policy_name: dir_policy.name.clone(),
                profile_name: profile.name.clone(),
                submitter: connector_actor.clone(),
                sponsor: Some(sponsor.to_string()),
                status: QuarantineStatus::ApprovedReleased,
                reasons: Vec::new(),
                reason_details: Vec::new(),
                urgent: false,
                urgent_justification: None,
                callback_url: None,
                retention_purpose: conn.retention_purpose.clone(),
                expires_at: conn
                    .retention_days
                    .map(|d| now + Duration::days(i64::from(d.clamp(1, 3650)))),
                created_at: now,
                updated_at: now,
                required_approvals: dir_policy
                    .required_approvals
                    .clamp(1, gantry_models::MAX_REQUIRED_APPROVALS),
                approvals: Vec::new(),
                earlier_decisions: Vec::new(),
                gatekeeper_summary: gatekeeper_summary_json(&gk_eval, &scan, was_decrypted),
                quarantine_file_rel: None,
            };
            note_contents(state, &rel_item.sha256, &scan);
            state.db().put_quarantine_item(&rel_item)?;
            let _ = state.db().append_audit_log(
                &connector_actor,
                "transfer.submit",
                &rel_item.id,
                rel_item.status.as_str(),
                with_arrival(
                    json!({ "connector": conn.id, "output_file": out_name }),
                    &rel_item,
                ),
            );
            released_now += 1;
            file_results.push(json!({
                "filename": orig_name,
                "sha256": orig_sha,
                "clean_sha256": clean_sha256,
                "status": "released",
                "transfer_id": rel_item.id,
                "output_file": out_name,
                "remote_push": remote_push_status,
                "malware_scan": scan.audit_summary(),
            }));
        } else {
            let now = Utc::now();
            let expires_at = state.db().end_of_transfer(conn.retention_days, now);
            let q_id = format!("tx-{}", &Uuid::new_v4().simple().to_string()[..16]);
            let q_filename = format!("{q_id}_{safe_name}");
            let q_subdir_clean = conn.quarantine_subdir.trim().trim_matches('/');
            let q_rel = if q_subdir_clean.is_empty() {
                q_filename.clone()
            } else {
                format!("{q_subdir_clean}/{q_filename}")
            };

            if let Err(reason) =
                write_file_atomic_in_dir(&quarantine_dir, &q_filename, &bytes).await
            {
                file_results.push(json!({
                    "filename": orig_name,
                    "status": "error",
                    "reason": reason,
                }));
                continue;
            }

            let mut summary = gatekeeper_summary_json(&gk_eval, &scan, was_decrypted);
            summary[DESTINATION] = json!(destination_of(conn));
            let q_item = TransferQuarantineItem {
                mail: None,
                id: q_id.clone(),
                filename: orig_name.clone(),
                clean_filename: name_after_cleaning(&orig_name, &gk_eval),
                sha256: orig_sha.clone(),
                clean_sha256,
                size: bytes.len() as u64,
                file_type: gk_eval.decision.true_type.detected_type.clone(),
                source_domain: dir_policy.source_domain.clone(),
                target_domain: dir_policy.target_domain.clone(),
                classification: effective_classification.clone(),
                target_classification: target_classification.clone(),
                highest_detected_marking: content_report.highest_detected_marking.clone(),
                signatures: found_signatures(&content_report, was_locked),
                direction: dir_eval.direction,
                policy_name: dir_policy.name.clone(),
                profile_name: profile.name.clone(),
                submitter: connector_actor.clone(),
                sponsor: Some(sponsor.to_string()),
                status: ruling.status(),
                reasons,
                reason_details,
                urgent: false,
                urgent_justification: None,
                callback_url: None,
                retention_purpose: conn.retention_purpose.clone(),
                expires_at,
                created_at: now,
                updated_at: now,
                required_approvals: dir_policy
                    .required_approvals
                    .clamp(1, gantry_models::MAX_REQUIRED_APPROVALS),
                approvals: Vec::new(),
                earlier_decisions: Vec::new(),
                gatekeeper_summary: summary,
                quarantine_file_rel: Some(q_rel),
            };
            note_contents(state, &q_item.sha256, &scan);
            if let Err(err) = state.db().put_quarantine_item(&q_item) {
                let _ = tokio::fs::remove_file(quarantine_dir.join(&q_filename)).await;
                file_results.push(json!({
                    "filename": orig_name,
                    "status": "error",
                    "reason": format!("Failed persisting quarantine item: {err}"),
                }));
                continue;
            }
            let _ = state.db().append_audit_log(
                &connector_actor,
                "transfer.submit",
                &q_item.id,
                q_item.status.as_str(),
                with_arrival(json!({ "connector": conn.id }), &q_item),
            );

            quarantined_now += 1;
            file_results.push(json!({
                "filename": orig_name,
                "sha256": orig_sha,
                "status": "quarantined",
                "quarantine_id": q_item.id,
                "quarantine_file": q_filename,
                "malware_scan": scan.audit_summary(),
            }));
        }

        // Leave a file that was rewritten while it was being processed; the new content has not
        // been ingested, and the next sweep will take it.
        let unchanged = version_on_disk().await.as_ref() == Some(&version);
        if remove_source && unchanged {
            if let Err(err) = tokio::fs::remove_file(&path).await {
                tracing::warn!(
                    connector_id = %conn.id,
                    path = %path.display(),
                    error = %err,
                    "failed removing processed connector source file"
                );
            }
        } else if !remove_source {
            state
                .db()
                .record_connector_object(&conn.id, &orig_name, &version)?;
        }
        taken(&conn.id, &path);
        processed_now += 1;
    }

    // X-97e078cfb2: Atomically update only runtime counters if the connector row still exists;
    // never upsert a stale snapshot that would resurrect a deleted connector or revert edits.
    let now = Utc::now();
    let updated = state.db().update_transfer_connector_stats(
        &conn.id,
        now,
        processed_now,
        quarantined_now,
    )?;
    let latest_conn = if updated {
        state
            .db()
            .get_transfer_connector(&conn.id)?
            .unwrap_or(conn.clone())
    } else {
        conn.clone()
    };

    Ok(json!({
        "connector": latest_conn,
        "processed": processed_now,
        "released": released_now,
        "quarantined": quarantined_now,
        "delivery_failed": delivery_failed_now,
        "results": file_results,
    }))
}

/// Marker that changes when a local file's content is rewritten.
fn file_version(meta: &std::fs::Metadata) -> String {
    let modified = meta
        .modified()
        .ok()
        .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    format!("{};{modified}", meta.len())
}

// ============================================================================
// 6. Enterprise Identity (TOTP MFA, OIDC/SSO Providers, AD/LDAP Directory)
// ============================================================================

/// Request body for TOTP MFA enrollment (requires `current_password` when auth is enabled).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct MfaEnrollRequest {
    #[serde(default)]
    pub current_password: Option<String>,
}

/// Request body for TOTP MFA verification and disablement.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct MfaCodeRequest {
    #[serde(default)]
    pub totp_code: Option<String>,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub recovery_code: Option<String>,
    #[serde(default)]
    pub current_password: Option<String>,
}

/// `GET /api/v4/auth/mfa/status` — Return TOTP MFA enrollment status for the current user.
pub async fn mfa_status(
    State(state): State<AppState>,
    caller: CallerAuth,
) -> ApiResult<ApiJson<MfaStatusResponse>> {
    let user = &caller.user;
    let mut status = match state.db().get_user_mfa(&user.username)? {
        Some(rec) => MfaStatusResponse {
            enabled: rec.enabled,
            enrolled_at: rec.enrolled_at,
            recovery_codes_remaining: rec.recovery_hashes.len(),
            pending: !rec.enabled,
            ..MfaStatusResponse::default()
        },
        None => MfaStatusResponse::default(),
    };
    status.signed_in_with_mfa = caller.session_second_factor.is_any();
    status.single_sign_on = state.db().has_oidc_identity(&user.username)?;
    ok(status)
}

/// `POST /api/v4/auth/mfa/enroll` — Start TOTP MFA enrollment, returning secret, `otpauth://` URI,
/// and 8 single-use recovery codes ONCE (MFA remains disabled until verified).
pub async fn mfa_enroll(
    State(state): State<AppState>,
    caller: CallerAuth,
    RawBody(body): RawBody,
) -> ApiResult<Response> {
    let user = &caller.user;
    // X-ab4173b4d1, X-4a66dd8d6f, X-2c90d28920: Reject API keys on interactive MFA lifecycle
    // mutations so compromised automation keys cannot enroll attacker-controlled TOTP devices.
    if caller.is_api_key() && !state.no_auth {
        return Err(ApiError::Forbidden(
            "MFA enrollment requires an interactive browser session (API keys are not permitted)"
                .to_string(),
        ));
    }

    passkeys::ensure_passkey_was_used(&state, &caller)?;
    // Council H1: Never silently overwrite an active MFA enrollment without proof.
    if state
        .db()
        .get_user_mfa(&user.username)?
        .is_some_and(|existing| existing.enabled)
    {
        return Err(ApiError::Conflict(
            "MFA is already enabled for this account; disable existing MFA with a valid code before re-enrolling"
                .to_string(),
        ));
    }

    let req: MfaEnrollRequest = if body.iter().all(|b| b.is_ascii_whitespace()) {
        MfaEnrollRequest::default()
    } else {
        serde_json::from_slice(&body)?
    };

    if !state.no_auth {
        let rate_key = format!("mfa_enroll:{}", user.username.to_ascii_lowercase());
        if !state.try_consume_login_attempt(&rate_key, MAX_MFA_ATTEMPTS) {
            return Err(ApiError::TooManyRequests(
                "Too many MFA enrollment attempts; please wait before retrying".to_string(),
            ));
        }
        let pw = non_empty(req.current_password).ok_or_else(|| {
            ApiError::Unauthorized(
                "current_password is required to start MFA enrollment".to_string(),
            )
        })?;
        let hash = user.password_hash.clone();
        let _permit = state.argon2_semaphore.acquire().await.map_err(|_| {
            ApiError::Internal("Password verification semaphore closed".to_string())
        })?;
        let pw_ok = tokio::task::spawn_blocking(move || verify_password(&pw, &hash))
            .await
            .map_err(|e| ApiError::Internal(format!("Password verification task failed: {e}")))?;
        if !pw_ok {
            return Err(ApiError::Unauthorized(
                "Invalid current password".to_string(),
            ));
        }
        state.clear_login_failures(&rate_key);
    }

    let secret_b32 = enterprise_auth::generate_totp_secret();
    let otpauth_uri = enterprise_auth::build_otpauth_uri(TOTP_ISSUER, &user.username, &secret_b32);
    let (recovery_codes, recovery_hashes) = enterprise_auth::generate_recovery_codes(8);

    let rec = UserMfaRecord {
        username: user.username.clone(),
        secret_b32: secret_b32.clone(),
        enabled: false,
        enrolled_at: None,
        last_used_step: None,
        recovery_hashes,
    };
    // X-b96c7a7584 & X-01627fbad8: Atomically store pending enrollment guarded by enabled = 0.
    if !state.db().put_user_mfa_pending(&rec)? {
        return Err(ApiError::Conflict(
            "MFA is already enabled for this account; disable existing MFA with a valid code before re-enrolling"
                .to_string(),
        ));
    }

    let _ = state.db().append_audit_log(
        &user.username,
        "auth.mfa_enroll_started",
        &user.username,
        "success",
        json!({ "recovery_codes_issued": recovery_codes.len() }),
    );

    ok_no_store(json!({
        "secret_b32": secret_b32,
        "otpauth_uri": otpauth_uri,
        "qr_code": enterprise_auth::qr_code_rows(&otpauth_uri),
        "recovery_codes": recovery_codes,
    }))
}

/// `POST /api/v4/auth/mfa/verify` — Verify a 6-digit TOTP code and activate MFA for the user.
pub async fn mfa_verify(
    State(state): State<AppState>,
    caller: CallerAuth,
    headers: HeaderMap,
    Json(req): Json<MfaCodeRequest>,
) -> ApiResult<Response> {
    let user = &caller.user;
    if caller.is_api_key() && !state.no_auth {
        return Err(ApiError::Forbidden(
            "MFA activation requires an interactive browser session (API keys are not permitted)"
                .to_string(),
        ));
    }

    passkeys::ensure_passkey_was_used(&state, &caller)?;
    // X-a4e86ec30a: Rate-limit TOTP verification probes in an isolated bucket.
    let rate_key = format!("mfa_verify:{}", user.username.to_ascii_lowercase());
    if !state.try_consume_login_attempt(&rate_key, MAX_MFA_ATTEMPTS) {
        return Err(ApiError::TooManyRequests(
            "Too many MFA verification attempts; please wait before retrying".to_string(),
        ));
    }

    let rec = state.db().get_user_mfa(&user.username)?.ok_or_else(|| {
        ApiError::BadRequest("MFA enrollment has not been started for this user".to_string())
    })?;
    if rec.enabled {
        return Err(ApiError::Conflict(
            "MFA is already enabled for this account".to_string(),
        ));
    }

    let code = non_empty(req.totp_code)
        .or_else(|| non_empty(req.code))
        .ok_or_else(|| ApiError::BadRequest("totp_code is required".to_string()))?;

    let now_secs = Utc::now().timestamp().max(0) as u64;
    let Some(step) = enterprise_auth::verify_totp(&rec.secret_b32, &code, now_secs, 1) else {
        return Err(ApiError::Unauthorized(
            "Invalid TOTP verification code".to_string(),
        ));
    };

    if rec.last_used_step.is_some_and(|prev| step <= prev) {
        return Err(ApiError::Unauthorized(
            "TOTP code has already been used; wait for the next 30-second window".to_string(),
        ));
    }

    // X-a4e86ec30a, X-b96c7a7584, X-01627fbad8: Atomically transition enabled 0 -> 1 without
    // overwriting recovery_hashes_json.
    let Some(activated) = state
        .db()
        .enable_user_mfa_atomic(&user.username, step as i64)?
    else {
        return Err(ApiError::Conflict(
            "MFA is already enabled or pending enrollment no longer exists".to_string(),
        ));
    };
    state.clear_login_failures(&rate_key);

    // X-e20c444521: Upon MFA activation, revoke ALL user API keys, delete ALL pre-MFA sessions,
    // and issue a brand-new rotated session token via Set-Cookie so stolen cookies cannot survive.
    let revoked_keys = state
        .db()
        .revoke_all_user_api_keys(&user.username)
        .unwrap_or(0);
    let _ = state.db().delete_user_sessions(&user.username);
    forget_those_of(&state, &user.username);
    let rotated_session = if !state.no_auth {
        let second_factor = match caller.session_second_factor {
            // These count for more.
            it @ (SecondFactor::Passkey | SecondFactor::SingleSignOn) => it,
            _ => SecondFactor::Code,
        };
        let (name, hash) = (&user.username, &user.password_hash);
        let seconds = state.session_duration_secs;
        state
            .db()
            .open_session(name, hash, seconds, second_factor)?
    } else {
        None
    };

    let _ = state.db().append_audit_log(
        &user.username,
        "auth.mfa_enabled",
        &user.username,
        "success",
        json!({
            "enrolled_at": activated.enrolled_at,
            "api_keys_revoked": revoked_keys,
            "session_rotated": rotated_session.is_some(),
        }),
    );
    if rotated_session.is_none() && !state.no_auth {
        return Err(ApiError::Unauthorized(
            "The codes are on now, but your account was changed in the meantime. Sign in again"
                .to_string(),
        ));
    }

    let mut resp = ok_no_store(MfaStatusResponse {
        enabled: activated.enabled,
        enrolled_at: activated.enrolled_at,
        recovery_codes_remaining: activated.recovery_hashes.len(),
        pending: false,
        signed_in_with_mfa: true,
        single_sign_on: state.db().has_oidc_identity(&user.username)?,
    })?;
    if let Some(session) = rotated_session {
        let secure_attr = if request_is_https(&headers, &state) {
            "; Secure"
        } else {
            ""
        };
        let cookie = format!(
            "{SESSION_COOKIE_NAME}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{secure_attr}",
            session.token, state.session_duration_secs
        );
        if let Ok(val) = HeaderValue::from_str(&cookie) {
            resp.headers_mut().append(SET_COOKIE, val);
        }
    }
    Ok(resp)
}

/// `POST /api/v4/auth/mfa/disable` — Disable TOTP MFA after verifying password and TOTP/recovery code.
pub async fn mfa_disable(
    State(state): State<AppState>,
    caller: CallerAuth,
    headers: HeaderMap,
    Json(req): Json<MfaCodeRequest>,
) -> ApiResult<Response> {
    let user = &caller.user;
    if caller.is_api_key() && !state.no_auth {
        return Err(ApiError::Forbidden(
            "MFA disablement requires an interactive browser session (API keys are not permitted)"
                .to_string(),
        ));
    }

    // Or somebody who lost their passkey would lose their recovery codes too, and be locked out.
    passkeys::ensure_passkey_was_used(&state, &caller)?;

    let rate_key = format!("mfa_disable:{}", user.username.to_ascii_lowercase());
    if !state.try_consume_login_attempt(&rate_key, MAX_MFA_ATTEMPTS) {
        return Err(ApiError::TooManyRequests(
            "Too many MFA disable attempts; please wait before retrying".to_string(),
        ));
    }

    if let Some(rec) = state.db().get_user_mfa(&user.username)? {
        if rec.enabled {
            // X-4a66dd8d6f & X-2c90d28920: Require verified current_password when auth is enabled.
            if !state.no_auth {
                let pw = non_empty(req.current_password).ok_or_else(|| {
                    ApiError::Unauthorized(
                        "current_password is required to disable MFA".to_string(),
                    )
                })?;
                let hash = user.password_hash.clone();
                let _permit = state.argon2_semaphore.acquire().await.map_err(|_| {
                    ApiError::Internal("Password verification semaphore closed".to_string())
                })?;
                let pw_ok = tokio::task::spawn_blocking(move || verify_password(&pw, &hash))
                    .await
                    .map_err(|e| {
                        ApiError::Internal(format!("Password verification task failed: {e}"))
                    })?;
                if !pw_ok {
                    return Err(ApiError::Unauthorized(
                        "Invalid current password".to_string(),
                    ));
                }
            }

            let now_secs = Utc::now().timestamp().max(0) as u64;
            let raw_code = non_empty(req.totp_code).or_else(|| non_empty(req.code));
            let mut verified = false;

            // Council M3: Atomically advance last_used_step to prevent 90-second TOTP replay.
            if let Some(ref c) = raw_code {
                if let Some(step) = enterprise_auth::verify_totp(&rec.secret_b32, c, now_secs, 1) {
                    if state.db().try_advance_mfa_step(&user.username, step)? {
                        verified = true;
                    } else {
                        return Err(ApiError::Unauthorized(
                            "TOTP code has already been used; wait for the next 30-second window"
                                .to_string(),
                        ));
                    }
                }
            }

            if !verified {
                let recovery_candidate = non_empty(req.recovery_code).or(raw_code);
                if let Some(rc) = recovery_candidate {
                    let rc_hash = enterprise_auth::hash_recovery_code(&rc);
                    if state
                        .db()
                        .try_consume_mfa_recovery_hash(&user.username, &rc_hash)?
                    {
                        verified = true;
                    }
                }
            }

            if !verified {
                return Err(ApiError::Unauthorized(
                    "Valid totp_code or recovery_code is required to disable MFA".to_string(),
                ));
            }

            state.db().delete_user_mfa(&user.username)?;
            // Programs with a key that was made after such a code do not have one behind them any more.
            state
                .db()
                .update_existing_user_atomic(&user.username, |user| {
                    for key in user.api_keys.values_mut() {
                        let made_with = key.second_factor.unwrap_or_default();
                        if matches!(made_with, SecondFactor::Code | SecondFactor::RecoveryCode) {
                            key.second_factor = Some(SecondFactor::None);
                        }
                    }
                    Ok(())
                })?;
            // X-4a66dd8d6f: Revoke all other active sessions when MFA is disabled.
            let current_cookie = headers
                .get(COOKIE)
                .and_then(|v| v.to_str().ok())
                .and_then(extract_session_cookie);
            let _ = state
                .db()
                .delete_user_sessions_except(&user.username, current_cookie.as_deref());
            forget_those_of(&state, &user.username);
        } else {
            // X-b96c7a7584 & X-01627fbad8: Atomically delete only if still disabled (enabled = 0),
            // preventing a TOCTOU race against concurrent mfa_verify activation.
            if !state.db().delete_user_mfa_if_disabled(&user.username)? {
                return Err(ApiError::Conflict(
                    "MFA was concurrently enabled; provide current_password and a TOTP or recovery code to disable it"
                        .to_string(),
                ));
            }
        }

        state.clear_login_failures(&rate_key);
        let _ = state.db().append_audit_log(
            &user.username,
            "auth.mfa_disabled",
            &user.username,
            "success",
            json!({ "was_enabled": rec.enabled }),
        );
    }

    ok_no_store(MfaStatusResponse::default())
}

/// Earlier versions let an administrator save a SAML provider, which was never able to sign anyone in.
fn can_sign_in_with(provider: &SsoProviderConfig) -> bool {
    provider.enabled && provider.kind != "saml"
}

/// `GET /api/v4/auth/sso/providers` — List configured SSO providers.
///
/// Council M7 & M4: Unauthenticated or non-admin callers only receive `{id, name, kind}` for
/// enabled providers so disabled providers and internal IdP group-to-role / group-to-clearance
/// mappings are never leaked publicly. Authenticated administrators receive the full provider
/// configuration (with `client_secret_env` stripped).
pub async fn list_sso_providers(
    State(state): State<AppState>,
    req: Request,
) -> ApiResult<ApiJson<Value>> {
    let (mut parts, _body) = req.into_parts();
    let is_admin = AdminUser::from_request_parts(&mut parts, &state)
        .await
        .is_ok();
    let providers = state.db().list_sso_providers()?;
    let items: Vec<Value> = providers
        .into_iter()
        .filter(|p| is_admin || can_sign_in_with(p))
        .map(|mut p| {
            if is_admin {
                p.client_secret_env = None;
                let mut val = serde_json::to_value(p).unwrap_or_else(|_| json!({}));
                if let Value::Object(ref mut map) = val {
                    map.remove("client_secret_env");
                }
                val
            } else {
                json!({
                    "id": p.id,
                    "name": p.name,
                    "kind": p.kind,
                })
            }
        })
        .collect();
    let total = items.len();
    ok(json!({
        "items": items,
        "total": total,
        "sign_in_notice": state.sign_in_notice.as_deref(),
    }))
}

/// What a group of the identity provider can be. The last ones are names of rights that older settings can have, and give
/// nothing more than being a user does.
const ROLES_FOR_GROUPS: [&str; 9] = [
    "admin",
    "administrator",
    "approver",
    "auditor",
    "user",
    "analyst",
    "submission_create",
    "submission_view",
    "file_detail",
];

/// `PUT /api/v4/auth/sso/providers/{id}` — Create or update an OIDC/SSO provider (Admin only).
pub async fn put_sso_provider(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<String>,
    Json(mut p): Json<SsoProviderConfig>,
) -> ApiResult<ApiJson<SsoProviderConfig>> {
    let normalized_id = validate_identifier_name(&id, "SSO provider")?;
    p.id = normalized_id;
    p.name = p.name.trim().to_string();
    if p.name.is_empty() {
        p.name = p.id.clone();
    }
    p.kind = p.kind.trim().to_ascii_lowercase();
    if p.kind.is_empty() {
        p.kind = "oidc".to_string();
    }
    if p.kind == "saml" {
        return Err(ApiError::BadRequest(
            "SAML sign-in is not available. Connect the identity provider with OpenID Connect (kind 'oidc')"
                .to_string(),
        ));
    }
    if !matches!(p.kind.as_str(), "oidc" | "oauth2") {
        return Err(ApiError::BadRequest(
            "SSO provider kind must be one of: oidc, oauth2".to_string(),
        ));
    }
    p.issuer_url = p.issuer_url.trim().to_string();
    p.client_id = p.client_id.trim().to_string();
    p.redirect_uri = p.redirect_uri.trim().to_string();
    p.authorization_endpoint = non_empty(p.authorization_endpoint);
    p.token_endpoint = non_empty(p.token_endpoint);
    p.jwks_uri = non_empty(p.jwks_uri);
    p.userinfo_endpoint = non_empty(p.userinfo_endpoint);
    // The list of providers leaves this out, so a caller that edits one may not know it.
    if p.client_secret_env.is_none() {
        p.client_secret_env = state
            .db()
            .get_sso_provider(&p.id)?
            .and_then(|saved| saved.client_secret_env);
    }
    p.client_secret_env = non_empty(p.client_secret_env);
    if let Some(ref secret_env) = p.client_secret_env {
        if !enterprise_auth::is_allowed_oidc_secret_env(secret_env) {
            return Err(ApiError::BadRequest(
                "client_secret_env must start with 'GANTRY_OIDC_' and contain only uppercase ASCII letters, digits, and underscores"
                    .to_string(),
            ));
        }
    }

    let test_redirect = if p.redirect_uri.is_empty() {
        "https://gantry.invalid/api/v4/auth/oidc/callback"
    } else {
        p.redirect_uri.as_str()
    };
    enterprise_auth::build_oidc_authorize_url_with_mode(
        &p.issuer_url,
        p.authorization_endpoint.as_deref(),
        &p.client_id,
        test_redirect,
        &p.scopes,
        "validation-state",
        "validation-challenge",
        state.oidc_allow_loopback,
    )
    .map_err(|e| ApiError::BadRequest(e.to_string()))?;

    // Council L4 & L2: Validate token_endpoint, jwks_uri, userinfo_endpoint, and redirect_uri URLs.
    if let Some(ref token_ep) = p.token_endpoint {
        enterprise_auth::validate_oidc_url_with_mode(
            token_ep,
            "token_endpoint",
            state.oidc_allow_loopback,
        )
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    }
    if let Some(ref jwks) = p.jwks_uri {
        enterprise_auth::validate_oidc_url_with_mode(jwks, "jwks_uri", state.oidc_allow_loopback)
            .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    }
    if let Some(ref ui) = p.userinfo_endpoint {
        enterprise_auth::validate_oidc_url_with_mode(
            ui,
            "userinfo_endpoint",
            state.oidc_allow_loopback,
        )
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    }
    if !p.redirect_uri.is_empty() {
        enterprise_auth::validate_oidc_url_with_mode(
            &p.redirect_uri,
            "redirect_uri",
            state.oidc_allow_loopback,
        )
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    }

    for (group, roles) in &p.role_mappings {
        let is_known = |role: &&String| {
            let role = role.trim().to_ascii_lowercase();
            role.is_empty() || ROLES_FOR_GROUPS.contains(&role.as_str())
        };
        if let Some(role) = roles.iter().find(|role| !is_known(role)) {
            return Err(ApiError::BadRequest(format!(
                "role_mappings: '{group}' has the role '{role}', which does not exist. The roles are admin, approver, auditor, and user"
            )));
        }
    }
    for (group, clearance) in &p.clearance_mappings {
        if let Err(err) = state.markings().parts(clearance) {
            return Err(ApiError::BadRequest(format!(
                "clearance_mappings: '{group}' has a marking that does not exist: {err}"
            )));
        }
    }

    p.updated_at = Utc::now();
    let change = Change::new("sso.save", &p.id, json!(p));
    let now = {
        let (db, name) = (state.db().clone(), p.id.clone());
        move || Ok(json!(db.get_sso_provider(&name)?))
    };
    let work = {
        let (state, admin) = (state.clone(), admin.clone());
        async move {
            let before = state.db().get_sso_provider(&p.id)?;
            state.db().put_sso_provider(&p)?;
            let _ = state.db().append_audit_log(
                &admin.username,
                "sso.save",
                &p.id,
                "success",
                with_changes(
                    json!({
                        "name": p.name,
                        "kind": p.kind,
                        "enabled": p.enabled,
                        "issuer_url": p.issuer_url,
                        "role_mappings": p.role_mappings,
                        "clearance_mappings": p.clearance_mappings,
                        "allow_jit_provisioning": p.allow_jit_provisioning,
                        "enforces_mfa": p.enforces_mfa,
                    }),
                    before.as_ref(),
                    &p,
                ),
            );

            ok(p)
        }
    };
    agreed(&state, &admin, now, |_| Ok(Some(change)), work).await
}

/// `DELETE /api/v4/auth/sso/providers/{id}` — Delete an OIDC/SSO provider (Admin only).
pub async fn delete_sso_provider(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let trimmed = id.trim();
    let change = Change::new("sso.delete", trimmed, Value::Null);
    let now = {
        let (db, id) = (state.db().clone(), trimmed.to_string());
        move || Ok(json!(db.get_sso_provider(&id)?))
    };
    let work = {
        let (state, admin) = (state.clone(), admin.clone());
        async move {
            let trimmed = id.trim();
            let deleted = state.db().delete_sso_provider(trimmed)?;
            let _ = state.db().append_audit_log(
                &admin.username,
                "sso.delete",
                trimmed,
                "success",
                json!({ "deleted": deleted }),
            );
            ok(json!({
                "deleted": deleted,
                "id": trimmed,
            }))
        }
    };
    agreed(&state, &admin, now, |_| Ok(Some(change)), work).await
}

fn sign_ins_begun() -> &'static ApiRateLimiter {
    static BEGUN: OnceLock<ApiRateLimiter> = OnceLock::new();
    BEGUN.get_or_init(|| ApiRateLimiter::new(SSO_SIGN_INS_EACH_MINUTE))
}

/// `GET /api/v4/auth/sso/{id}/authorize` — Initiate an OIDC Authorization Code + PKCE (`S256`) flow.
pub async fn oidc_authorize(
    State(state): State<AppState>,
    MaybeClientIp(client): MaybeClientIp,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let trimmed = id.trim();
    // F-b8cf32ac17: Unify missing and disabled provider responses to identical 404 Not Found
    // so unauthenticated callers cannot enumerate disabled SSO providers.
    let Some(provider) = state
        .db()
        .get_sso_provider(trimmed)?
        .filter(can_sign_in_with)
    else {
        return Err(ApiError::NotFound(format!(
            "SSO provider '{trimmed}' not found"
        )));
    };

    // F-b8cf32ac17: Opportunistically purge expired OIDC states and enforce a strict table cap.
    // Whoever fills the table does not keep others out: the oldest go first, and one address can only add so many.
    let who = client.map(ClientIp::rate_key);
    if who.is_some_and(|who| !sign_ins_begun().check(&who).allowed) {
        return Err(ApiError::TooManyRequests(
            "Too many sign-ins were begun from your address. Try again in a minute".to_string(),
        ));
    }
    let _ = state.db().purge_expired_oidc_states();
    state
        .db()
        .drop_oldest_oidc_states(MAX_PENDING_OIDC_STATES - 1)?;

    // Every provider has its own path for this: Entra ID, Okta, and Keycloak all differ.
    let authorization_endpoint = match provider.authorization_endpoint.clone() {
        Some(endpoint) => endpoint,
        None => state
            .oidc_discovery
            .get(
                &state.oidc_http,
                &provider.issuer_url,
                state.oidc_allow_loopback,
            )
            .await
            .and_then(|doc| {
                doc.authorization_endpoint
                    .ok_or_else(|| anyhow::anyhow!("no authorization_endpoint in discovery document"))
            })
            .map_err(|e| {
                let _ = state.db().append_audit_log(
                    "anonymous",
                    "auth.oidc.authorize",
                    &provider.id,
                    "failure",
                    json!({ "reason": "discovery_failed", "detail": e.to_string() }),
                );
                ApiError::ServiceUnavailable(
                    "The identity provider could not be reached. Try again, or ask an administrator to check its issuer URL"
                        .to_string(),
                )
            })?,
    };

    let (code_verifier, code_challenge) = enterprise_auth::generate_pkce_pair();
    let state_token = enterprise_auth::generate_state_token();
    // X-f68f5a2074: Generate OIDC nonce and per-browser binding secret to prevent ID token replay
    // and Login CSRF.
    let nonce = enterprise_auth::generate_state_token();
    let browser_binding = enterprise_auth::generate_state_token();
    let browser_binding_hash = sha256_hex(browser_binding.as_bytes());
    let redirect_uri = if provider.redirect_uri.trim().is_empty() {
        "https://gantry.invalid/api/v4/auth/oidc/callback"
    } else {
        provider.redirect_uri.trim()
    };

    let base_authorize_url = enterprise_auth::build_oidc_authorize_url_with_mode(
        &provider.issuer_url,
        Some(&authorization_endpoint),
        &provider.client_id,
        redirect_uri,
        &provider.scopes,
        &state_token,
        &code_challenge,
        state.oidc_allow_loopback,
    )
    .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let authorize_url = format!("{base_authorize_url}&nonce={nonce}");

    let state_rec = OidcStateFull {
        state_token: state_token.clone(),
        provider_id: provider.id.clone(),
        code_verifier,
        expires_at: Utc::now() + Duration::minutes(OIDC_STATE_TTL_MINS),
        provider_updated_at: Some(provider.updated_at),
        browser_binding_hash: Some(browser_binding_hash),
        nonce: Some(nonce),
        redirect_uri: Some(redirect_uri.to_string()),
    };
    state.db().put_oidc_state_full(&state_rec)?;

    let mut resp = ok_no_store(json!({
        "authorize_url": authorize_url,
        "state": state_token,
        "provider_id": provider.id,
    }))?;
    let secure_attr = if request_is_https(&headers, &state) {
        "; Secure"
    } else {
        ""
    };
    let binding_cookie = format!(
        "{OIDC_BINDING_COOKIE_NAME}={browser_binding}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{secure_attr}",
        OIDC_STATE_TTL_MINS * 60
    );
    if let Ok(val) = HeaderValue::from_str(&binding_cookie) {
        resp.headers_mut().append(SET_COOKIE, val);
    }
    Ok(resp)
}

/// Query parameters delivered by an OIDC Identity Provider (Entra ID, Okta, Keycloak, etc.)
/// to `GET /api/v4/auth/oidc/callback`.
#[derive(Debug, Default, Deserialize)]
pub struct OidcCallbackQuery {
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub error_description: Option<String>,
}

fn extract_cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    for raw in headers.get_all(axum::http::header::COOKIE) {
        if let Ok(s) = raw.to_str() {
            for part in s.split(';') {
                let trimmed = part.trim();
                if let Some((k, v)) = trimmed.split_once('=') {
                    if k.trim() == name {
                        let val = v.trim();
                        if !val.is_empty() {
                            return Some(val.to_string());
                        }
                    }
                }
            }
        }
    }
    None
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn accepts(headers: &HeaderMap, media_type: &str) -> bool {
    headers
        .get(axum::http::header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains(media_type))
}

fn sanitize_oidc_audit_fragment(raw: &str) -> String {
    raw.chars().filter(|c| !c.is_control()).take(128).collect()
}

/// `GET /api/v4/auth/oidc/callback` (alias `/api/v4/auth/sso/callback`) —
/// Complete OIDC Authorization Code + PKCE (`S256`) login:
/// 1. Atomically consume single-use state token and verify per-browser binding cookie (anti-CSRF).
/// 2. Exchange authorization code + PKCE `code_verifier` at provider `token_endpoint`.
/// 3. Fetch provider JWKS (`jwks_uri` or OIDC discovery) and cryptographically verify `id_token`
///    (asymmetric signature, `exp`/`nbf`, `iss`, `aud`/`azp`, and `nonce`).
/// 4. Map external IdP groups/roles to Gantry roles and security clearance (Entra ID & Okta).
/// 5. Provision or update the user, create a hashed session, set `gantry_session`, and log audit event.
///
/// The identity provider sends the person's browser here, so a failure returns them to the sign-in
/// page with a reason they can act on. The details are in the audit log.
pub async fn oidc_callback(
    State(state): State<AppState>,
    // Identity providers add settings of their own.
    axum::extract::Query(query): axum::extract::Query<OidcCallbackQuery>,
    MaybeClientIp(client): MaybeClientIp,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let in_browser = accepts(&headers, "text/html");
    let result = complete_oidc_login(state, query, client, headers).await;
    let location = match &result {
        Err(ApiError::Forbidden(_)) if in_browser => "/?sso_error=no_account",
        Err(_) if in_browser => "/?sso_error=failed",
        _ => return result,
    };
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = StatusCode::FOUND;
    resp.headers_mut().insert(
        axum::http::header::LOCATION,
        HeaderValue::from_static(location),
    );
    resp.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    Ok(resp)
}

async fn complete_oidc_login(
    state: AppState,
    query: OidcCallbackQuery,
    client: Option<ClientIp>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let audit = |who: &str, action: &str, provider: &str, outcome: &str, mut detail: Value| {
        detail["client_ip"] = json!(client.map(|c| c.0));
        let _ = state
            .db()
            .append_audit_log(who, action, provider, outcome, detail);
    };
    // The person is told only that it failed. An administrator can find out why.
    let refuse = |provider: &str, detail: Value| {
        audit(
            "anonymous",
            "auth.oidc.callback",
            provider,
            "failure",
            detail,
        );
        ApiError::Unauthorized("OIDC authentication failed".to_string())
    };
    if let Some(ref err_code) = query.error {
        let code_clean = sanitize_oidc_audit_fragment(err_code);
        let desc_clean =
            sanitize_oidc_audit_fragment(query.error_description.as_deref().unwrap_or(""));
        return Err(refuse(
            "oidc",
            json!({ "error": code_clean, "error_description": desc_clean }),
        ));
    }

    let state_token = query
        .state
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::Unauthorized("OIDC authentication failed".to_string()))?;
    let auth_code = query
        .code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::Unauthorized("OIDC authentication failed".to_string()))?;

    // 1. Atomically consume single-use state token (also verifies provider enabled & unchanged).
    let Some(state_rec) = state.db().consume_oidc_state_full(state_token)? else {
        return Err(refuse(
            "oidc",
            json!({ "reason": "invalid_or_expired_state" }),
        ));
    };

    // 2. Mandatory per-browser binding cookie check (anti-Login-CSRF). Fail closed if absent.
    let Some(expected_hash) = state_rec
        .browser_binding_hash
        .as_deref()
        .filter(|s| !s.is_empty())
    else {
        return Err(refuse(
            &state_rec.provider_id,
            json!({ "reason": "state_missing_browser_binding_hash" }),
        ));
    };
    let Some(cookie_val) = extract_cookie_value(&headers, OIDC_BINDING_COOKIE_NAME) else {
        return Err(refuse(
            &state_rec.provider_id,
            json!({ "reason": "missing_browser_binding_cookie" }),
        ));
    };
    let actual_hash = sha256_hex(cookie_val.as_bytes());
    if !constant_time_str_eq(&actual_hash, expected_hash) {
        return Err(refuse(
            &state_rec.provider_id,
            json!({ "reason": "mismatched_browser_binding_cookie" }),
        ));
    }

    let expected_nonce = state_rec
        .nonce
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::Unauthorized("OIDC authentication failed".to_string()))?;

    let Some(provider) = state
        .db()
        .get_sso_provider(&state_rec.provider_id)?
        .filter(can_sign_in_with)
    else {
        return Err(ApiError::Unauthorized(
            "OIDC authentication failed".to_string(),
        ));
    };

    let http = &state.oidc_http;

    // 3. Resolve token_endpoint and jwks_uri via explicit config or OIDC discovery.
    let mut token_endpoint = provider.token_endpoint.clone();
    let mut jwks_uri = provider.jwks_uri.clone();
    if token_endpoint.is_none() || jwks_uri.is_none() {
        let doc = state
            .oidc_discovery
            .get(http, &provider.issuer_url, state.oidc_allow_loopback)
            .await
            .map_err(|e| {
                refuse(
                    &provider.id,
                    json!({ "reason": "discovery_failed", "detail": e.to_string() }),
                )
            })?;
        if token_endpoint.is_none() {
            token_endpoint = doc.token_endpoint;
        }
        if jwks_uri.is_none() {
            jwks_uri = doc.jwks_uri;
        }
    }

    let token_ep = token_endpoint
        .ok_or_else(|| ApiError::Unauthorized("OIDC authentication failed".to_string()))?;
    let jwks_url =
        jwks_uri.ok_or_else(|| ApiError::Unauthorized("OIDC authentication failed".to_string()))?;
    enterprise_auth::validate_oidc_url_with_mode(
        &token_ep,
        "token_endpoint",
        state.oidc_allow_loopback,
    )
    .map_err(|e| {
        refuse(
            &provider.id,
            json!({ "reason": "invalid_token_endpoint", "detail": e.to_string() }),
        )
    })?;
    enterprise_auth::validate_oidc_url_with_mode(&jwks_url, "jwks_uri", state.oidc_allow_loopback)
        .map_err(|e| {
            refuse(
                &provider.id,
                json!({ "reason": "invalid_jwks_uri", "detail": e.to_string() }),
            )
        })?;

    let redirect_uri = state_rec
        .redirect_uri
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(provider.redirect_uri.trim());

    // 4. Exchange authorization code + PKCE verifier at provider token_endpoint.
    let mut form_params: Vec<(&str, String)> = vec![
        ("grant_type", "authorization_code".to_string()),
        ("code", auth_code.to_string()),
        ("redirect_uri", redirect_uri.to_string()),
        ("client_id", provider.client_id.clone()),
        ("code_verifier", state_rec.code_verifier.clone()),
    ];
    if let Some(ref secret_env) = provider.client_secret_env {
        if enterprise_auth::is_allowed_oidc_secret_env(secret_env) {
            if let Ok(secret_val) = std::env::var(secret_env.trim()) {
                if !secret_val.is_empty() {
                    form_params.push(("client_secret", secret_val));
                }
            }
        }
    }

    let token_http = http
        .post(&token_ep)
        .form(&form_params)
        .send()
        .await
        .map_err(|e| {
            refuse(
                &provider.id,
                json!({ "reason": "token_exchange_network_error", "detail": e.to_string() }),
            )
        })?;
    let token_status = token_http.status();
    let token_bytes =
        enterprise_auth::read_capped_bytes(token_http, 512 * 1024, "OIDC token response")
            .await
            .map_err(|e| {
                refuse(
                    &provider.id,
                    json!({ "reason": "token_response_read_error", "detail": e.to_string() }),
                )
            })?;
    let token_resp: enterprise_auth::OidcTokenResponse = serde_json::from_slice(&token_bytes)
        .map_err(|e| {
            refuse(
                &provider.id,
                json!({ "reason": "token_response_json_error", "detail": e.to_string() }),
            )
        })?;
    if !token_status.is_success() || token_resp.error.is_some() {
        let err_msg = sanitize_oidc_audit_fragment(
            token_resp
                .error
                .as_deref()
                .unwrap_or(&format!("HTTP {token_status}")),
        );
        return Err(refuse(
            &provider.id,
            json!({ "reason": "token_exchange_rejected", "error": err_msg }),
        ));
    }
    let id_token = token_resp
        .id_token
        .as_deref()
        .ok_or_else(|| refuse(&provider.id, json!({ "reason": "missing_id_token" })))?;

    // 5. Fetch JWKS and verify ID token signature, expiry, issuer, audience, and nonce.
    let jwks = enterprise_auth::fetch_oidc_jwks(http, &jwks_url, state.oidc_allow_loopback)
        .await
        .map_err(|e| {
            refuse(
                &provider.id,
                json!({ "reason": "jwks_fetch_failed", "detail": e.to_string() }),
            )
        })?;

    let verified = enterprise_auth::verify_oidc_id_token(
        id_token,
        &jwks,
        &provider.issuer_url,
        &provider.client_id,
        expected_nonce,
        &provider.group_claim,
        &provider.allowed_tenant_ids,
    )
    .map_err(|e| {
        refuse(
            &provider.id,
            json!({ "reason": "id_token_validation_failed", "detail": e.to_string() }),
        )
    })?;

    // 6. Map external IdP groups/roles to Gantry roles and security clearance.
    let (mut mapped_roles, mapped_clearance) = enterprise_auth::map_external_groups(
        &verified.groups,
        &provider.role_mappings,
        &provider.clearance_mappings,
        state.markings(),
    );
    if mapped_roles.is_empty() {
        mapped_roles.push("user".to_string());
    }
    let is_admin = mapped_roles
        .iter()
        .any(|r| r.eq_ignore_ascii_case("admin") || r.eq_ignore_ascii_case("administrator"));
    let normalized_clearance = state
        .markings()
        .normalize_classification(&mapped_clearance, true)
        .unwrap_or_else(|_| state.markings().unrestricted().to_string());

    // 7. Resolve user strictly via durable `(provider_id, issuer, subject)` identity binding
    //    (Council C1: NEVER auto-link to an existing unlinked local account by username/email!).
    let deny = |who: &str, detail: Value, message: &str| {
        audit(who, "auth.oidc.login", &provider.id, "failure", detail);
        ApiError::Forbidden(message.to_string())
    };
    let linked_username =
        state
            .db()
            .get_oidc_identity(&provider.id, &verified.issuer, &verified.subject)?;
    let (linked_username, new_user) = match linked_username {
        Some(username) => (Some(username), None),
        None => {
            if !provider.allow_jit_provisioning {
                return Err(deny(
                    &verified.username,
                    json!({ "reason": "jit_provisioning_disabled", "sub": verified.subject }),
                    "User account is not linked to this SSO identity and just-in-time provisioning is disabled",
                ));
            }
            // An unguessable password, so that nobody can sign in to the account with a local one.
            let password = format!(
                "{}{}",
                enterprise_auth::generate_state_token(),
                enterprise_auth::generate_state_token()
            );
            let password_hash = tokio::task::spawn_blocking(move || hash_password(&password))
                .await
                .map_err(|e| ApiError::Internal(format!("Password hash task failed: {e}")))?
                .map_err(|e| ApiError::Internal(format!("Password hash error: {e}")))?;
            let now = Utc::now();
            let user = gantry_models::User {
                username: verified.username.clone(),
                name: verified.display_name.clone(),
                email: Some(verified.email.clone()).filter(|email| !email.is_empty()),
                classification: normalized_clearance.clone(),
                roles: mapped_roles.clone(),
                is_admin,
                is_active: true,
                password_hash,
                api_keys: BTreeMap::new(),
                settings: gantry_models::UserSettings {
                    classification: normalized_clearance.clone(),
                    ..Default::default()
                },
                groups: verified.groups.clone(),
                created: now,
                last_login: Some(now),
            };
            // Refuse to collide with or hijack any existing local/other-IdP account, including one
            // called `admin` that does not exist at the moment.
            let account = if verified.username.eq_ignore_ascii_case("admin") {
                SsoAccount::NameTaken
            } else {
                state.db().create_sso_user(
                    &user,
                    &provider.id,
                    &verified.issuer,
                    &verified.subject,
                )?
            };
            match account {
                SsoAccount::Created => (None, Some(user)),
                SsoAccount::AlreadyLinked(username) => (Some(username), None),
                SsoAccount::NameTaken => {
                    return Err(deny(
                        &verified.username,
                        json!({
                            "reason": "local_account_collision_blocked",
                            "issuer": verified.issuer,
                            "sub": verified.subject,
                        }),
                        "SSO username collides with an existing local account; automatic linking is prohibited",
                    ));
                }
            }
        }
    };
    let mut access_reduced = false;
    let user_record = match (linked_username, new_user) {
        (None, Some(user)) => user,
        (username, _) => {
            let username = username.unwrap_or_default();
            // One step, so that this cannot undo an administrator disabling the account meanwhile.
            let mut is_disabled = false;
            let updated = state.db().update_existing_user_atomic(&username, |u| {
                if !u.is_active {
                    is_disabled = true;
                    return Err(StoreError::InvalidKey("account_inactive".to_string()));
                }
                let before = u.clone();
                if !verified.email.is_empty() {
                    u.email = Some(verified.email.clone());
                }
                u.name = verified.display_name.clone();
                u.groups = verified.groups.clone();
                if !provider.role_mappings.is_empty() {
                    u.roles = mapped_roles.clone();
                    u.is_admin = is_admin;
                }
                if !provider.clearance_mappings.is_empty() {
                    u.classification = normalized_clearance.clone();
                }
                u.last_login = Some(Utc::now());
                access_reduced = access_was_reduced(&before, u, state.markings());
                if access_reduced {
                    u.api_keys.clear();
                }
                Ok(())
            });
            if is_disabled {
                return Err(deny(
                    &username,
                    json!({ "reason": "account_disabled" }),
                    "Account is disabled",
                ));
            }
            updated?.ok_or_else(|| {
                deny(
                    &username,
                    json!({ "reason": "linked_user_missing", "sub": verified.subject }),
                    "Linked user account no longer exists",
                )
            })?
        }
    };
    // Losing a group at the identity provider has the same effect as an administrator taking the
    // access away here.
    if access_reduced {
        revoke_what_they_set_up(&state, &user_record.username, None);
    }

    // 8. Issue hashed Gantry session cookie & clear single-use binding cookie.
    let had_second_factor = verified.second_factor || provider.enforces_mfa;
    let second_factor = match had_second_factor {
        true => SecondFactor::SingleSignOn,
        false => SecondFactor::None,
    };
    let session = state.db().create_session_with(
        &user_record.username,
        state.session_duration_secs,
        second_factor,
    )?;
    audit(
        &user_record.username,
        "auth.oidc.login",
        &provider.id,
        "success",
        json!({ "access_reduced": access_reduced,
            "second_factor": had_second_factor,
            "issuer": verified.issuer,
            "subject": verified.subject,
            "is_admin": user_record.is_admin,
            "roles": user_record.roles,
            "classification": user_record.classification,
        }),
    );

    let secure_attr = if request_is_https(&headers, &state) {
        "; Secure"
    } else {
        ""
    };
    let session_cookie = format!(
        "gantry_session={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{secure_attr}",
        session.token, state.session_duration_secs
    );
    let clear_binding_cookie = format!(
        "{OIDC_BINDING_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure_attr}"
    );

    let mut resp = if accepts(&headers, "application/json") {
        ok_no_store(json!({
            "authenticated": true,
            "provider_id": provider.id,
            "username": user_record.username,
            "name": user_record.name,
            "email": user_record.email,
            "is_admin": user_record.is_admin,
            "roles": user_record.roles,
            "classification": user_record.classification,
        }))?
    } else {
        let mut r = Response::new(Body::empty());
        *r.status_mut() = StatusCode::FOUND;
        r.headers_mut()
            .insert(axum::http::header::LOCATION, HeaderValue::from_static("/"));
        r.headers_mut().insert(
            axum::http::header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
        r
    };

    if let Ok(val) = HeaderValue::from_str(&session_cookie) {
        resp.headers_mut().append(SET_COOKIE, val);
    }
    if let Ok(val) = HeaderValue::from_str(&clear_binding_cookie) {
        resp.headers_mut().append(SET_COOKIE, val);
    }
    Ok(resp)
}

/// `GET /api/v4/auth/directory` — Fetch AD/LDAP directory synchronization configuration (Admin only).
pub async fn get_directory_config(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
) -> ApiResult<ApiJson<DirectoryConfig>> {
    let mut cfg = state.db().get_directory_config()?;
    // Nothing reads these settings yet, whatever an earlier version saved.
    cfg.enabled = false;
    ok(cfg)
}

/// `PUT /api/v4/auth/directory` — Save AD/LDAP directory configuration enforcing TLS (`ldaps` / `ldap_starttls`) (Admin only).
pub async fn put_directory_config(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Json(mut cfg): Json<DirectoryConfig>,
) -> ApiResult<ApiJson<DirectoryConfig>> {
    let protocol = cfg.protocol.trim().to_ascii_lowercase();
    if !matches!(protocol.as_str(), "ldaps" | "ldap_starttls") {
        return Err(ApiError::BadRequest(
            "Directory protocol must be 'ldaps' or 'ldap_starttls' (plaintext LDAP is not permitted)"
                .to_string(),
        ));
    }
    cfg.protocol = protocol;
    cfg.host = cfg.host.trim().to_string();
    cfg.bind_dn = cfg.bind_dn.trim().to_string();
    cfg.base_dn = cfg.base_dn.trim().to_string();
    cfg.user_filter = cfg.user_filter.trim().to_string();
    cfg.group_filter = cfg.group_filter.trim().to_string();
    cfg.bind_password_env = non_empty(cfg.bind_password_env);
    cfg.sync_interval_mins = cfg.sync_interval_mins.clamp(1, 1440);

    if cfg.enabled {
        return Err(ApiError::BadRequest(
            "Directory synchronization is not available. Use an OpenID Connect provider, which can map directory groups to roles and clearances"
                .to_string(),
        ));
    }

    cfg.updated_at = Utc::now();
    state.db().put_directory_config(&cfg)?;
    let _ = state.db().append_audit_log(
        &admin.username,
        "directory.save",
        "default",
        "success",
        json!({
            "enabled": cfg.enabled,
            "protocol": cfg.protocol,
            "host": cfg.host,
            "port": cfg.port,
            "base_dn": cfg.base_dn,
            "sync_interval_mins": cfg.sync_interval_mins,
        }),
    );

    ok(cfg)
}

// ============================================================================
// 7. Signed Release Receipts & Transfer Bundles (ISM-0664, ISM-0675)
//    Transfer Status & Remediation Visibility, and Monthly ISM Report (ISM-1586)
// ============================================================================

#[derive(Debug, Default, Deserialize)]
pub struct ReceiptQuery {
    /// When `true`, returns a ZIP bundle (`manifest.signed.json` + released file + detached `.sig`).
    #[serde(default)]
    pub bundle: Option<bool>,
    /// Include detached Ed25519 signature over the released file bytes (default `true`).
    #[serde(default)]
    pub detached_sig: Option<bool>,
}

/// `GET /api/v4/transfer/quarantine/{id}/receipt` — Generate an Ed25519-signed release receipt
/// manifest (JSON) or a downloadable signed transfer bundle (ZIP when `?bundle=true`).
pub async fn get_transfer_receipt(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(id): Path<String>,
    Query(query): Query<ReceiptQuery>,
) -> ApiResult<Response> {
    let trimmed = id.trim();
    let Some(item) = state.db().get_quarantine_item(trimmed)? else {
        return Err(ApiError::NotFound(format!(
            "Transfer '{trimmed}' not found"
        )));
    };
    // Check ownership/role BEFORE classification so unauthorised callers cannot probe clearances.
    if !caller_can_view_quarantine_item(&caller, &item) {
        return Err(ApiError::NotFound(format!(
            "Transfer '{trimmed}' not found"
        )));
    }
    state.ensure_accessible(&caller.user, &item.classification)?;
    if let Some(ref detected_cls) = item.highest_detected_marking {
        state.ensure_accessible(&caller.user, detected_cls)?;
    }
    if item.status != QuarantineStatus::ApprovedReleased {
        return Err(ApiError::Forbidden(format!(
            "Signed release receipt is only available for approved/released transfers (current status: '{}')",
            item.status
        )));
    }

    let output_sha = authorise_release_blob(&state, &item)?;
    // The receipt alone is evidence, and stays available.
    if query.bundle.unwrap_or(false) {
        refuse_if_malicious_since(&state, &item, &output_sha, &caller.user.username)?;
    }
    let file_bytes = state.filestore().get(&output_sha).await?.ok_or_else(|| {
        ApiError::NotFound("Released file blob is no longer available in filestore".to_string())
    })?;

    let approvers = item.distinct_approvers();
    let cdr_applied = receipt_cdr_applied(&item);
    let urgent_override = item.approvals.iter().any(|a| a.urgent_override);

    let manifest = ReleaseReceiptManifest {
        source_signatures: item.signatures.clone().unwrap_or_default(),
        schema_version: "1.0".to_string(),
        transfer_id: item.id.clone(),
        sequence_number: None,
        channel_id: None,
        filename: item.released_filename().to_string(),
        input_sha256: item.sha256.clone(),
        output_sha256: output_sha,
        output_size_bytes: file_bytes.len() as u64,
        source_domain: item.source_domain.clone(),
        target_domain: item.target_domain.clone(),
        source_classification: item.classification.clone(),
        target_classification: item.target_classification.clone(),
        policy_name: item.policy_name.clone(),
        profile_name: item.profile_name.clone(),
        submitter: item.submitter.clone(),
        approvers,
        cdr_applied,
        urgent_override,
        verdicts: item.gatekeeper_summary.clone(),
        issued_at: Utc::now(),
        detached_file_signature_b64: None,
    };

    let include_detached = query.detached_sig.unwrap_or(true);
    let receipt = sign_release_receipt(
        &state.signing_key,
        manifest,
        if include_detached {
            Some(&file_bytes)
        } else {
            None
        },
    )
    .map_err(|e| ApiError::Internal(format!("Failed signing release receipt: {e}")))?;

    state.audit_before_handing_over(
        &caller.user.username,
        "transfer.receipt.issue",
        &item.id,
        json!({
            "key_id": receipt.key_id,
            "bundle": query.bundle.unwrap_or(false),
            "output_sha256": receipt.manifest.output_sha256,
            "cdr_applied": cdr_applied,
            "urgent_override": urgent_override,
        }),
    )?;
    refuse_if_taken_back(&state, &item.id)?;

    if query.bundle.unwrap_or(false) {
        let receipt_json = serde_json::to_vec_pretty(&receipt)
            .map_err(|e| ApiError::Internal(format!("Receipt JSON serialization error: {e}")))?;
        let safe_name = sanitize_metadata_filename(item.released_filename(), "released.bin");
        let detached_sig = receipt.manifest.detached_file_signature_b64.clone();
        let zip_bytes = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<u8>> {
            use std::io::Write;
            let mut cursor = std::io::Cursor::new(Vec::new());
            {
                let mut zw = zip::ZipWriter::new(&mut cursor);
                let opts = zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Stored);
                zw.start_file("manifest.signed.json", opts)?;
                zw.write_all(&receipt_json)?;
                zw.start_file(&safe_name, opts)?;
                zw.write_all(&file_bytes)?;
                if let Some(ref detached) = detached_sig {
                    zw.start_file(format!("{safe_name}.sig"), opts)?;
                    zw.write_all(detached.as_bytes())?;
                }
                zw.finish()?;
            }
            Ok(cursor.into_inner())
        })
        .await
        .map_err(|e| ApiError::Internal(format!("ZIP bundle task failed: {e}")))?
        .map_err(|e| ApiError::Internal(format!("ZIP bundle error: {e}")))?;

        let mut resp = Response::new(Body::from(zip_bytes));
        *resp.status_mut() = StatusCode::OK;
        resp.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/zip"));
        let disp = format!("attachment; filename=\"{}-signed-bundle.zip\"", item.id);
        if let Ok(v) = HeaderValue::from_str(&disp) {
            resp.headers_mut().insert(CONTENT_DISPOSITION, v);
        }
        resp.headers_mut()
            .insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
        resp.headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return Ok(resp);
    }

    ok_no_store(serde_json::to_value(&receipt).unwrap_or_else(|_| json!({})))
}

#[derive(Debug, Deserialize)]
pub struct VerifyReceiptRequest {
    pub receipt: SignedReleaseReceipt,
    #[serde(default)]
    pub trusted_public_key_pem: Option<String>,
    #[serde(default)]
    pub file_base64: Option<String>,
}

/// `POST /api/v4/transfer/receipt/verify` — Receiving-side verification of an Ed25519 signed
/// release receipt (and optional released file bytes + detached signature).
/// ALWAYS verifies against either the caller-supplied `trusted_public_key_pem` or this agency's
/// local signing key — NEVER trusts the untrusted key embedded inside the receipt itself.
pub async fn verify_transfer_receipt(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Json(req): Json<VerifyReceiptRequest>,
) -> ApiResult<ApiJson<Value>> {
    let file_bytes = match req
        .file_base64
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(b64) => Some(
            STANDARD
                .decode(b64)
                .map_err(|e| ApiError::BadRequest(format!("Invalid file_base64: {e}")))?,
        ),
        None => None,
    };

    let (trusted_pem, key_source) = match req
        .trusted_public_key_pem
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(explicit) => (explicit.to_string(), "explicit"),
        None => (
            state.signing_key.public_key_pem().to_string(),
            "local_agency",
        ),
    };

    match verify_signed_release_receipt(&req.receipt, &trusted_pem, file_bytes.as_deref()) {
        Ok(manifest) => {
            let _ = state.db().append_audit_log(
                &user.username,
                "transfer.receipt.verify",
                &manifest.transfer_id,
                "success",
                json!({
                    "key_id": req.receipt.key_id,
                    "trusted_key_source": key_source,
                    "output_sha256": manifest.output_sha256,
                    "file_verified": file_bytes.is_some(),
                }),
            );
            ok(json!({
                "valid": true,
                "trusted": true,
                "trusted_key_source": key_source,
                "key_id": req.receipt.key_id,
                "file_verified": file_bytes.is_some(),
                "manifest": manifest,
            }))
        }
        Err(err) => {
            let _ = state.db().append_audit_log(
                &user.username,
                "transfer.receipt.verify",
                &req.receipt.manifest.transfer_id,
                "failure",
                json!({
                    "trusted_key_source": key_source,
                    "error": err.to_string(),
                }),
            );
            ok(json!({
                "valid": false,
                "trusted": false,
                "trusted_key_source": key_source,
                "error": err.to_string(),
            }))
        }
    }
}

/// `GET /api/v4/transfer/status/{id}` — Submitter and reviewer transfer status visibility
/// including structured reasons and clear, non-jargon remediation steps.
pub async fn get_transfer_status(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let trimmed = id.trim();
    let Some(item) = state.db().get_quarantine_item(trimmed)? else {
        return Err(ApiError::NotFound(format!(
            "Transfer '{trimmed}' not found"
        )));
    };
    if !caller_can_view_quarantine_item(&caller, &item) {
        return Err(ApiError::NotFound(format!(
            "Transfer '{trimmed}' not found"
        )));
    }
    state.ensure_accessible(&caller.user, &item.classification)?;
    if let Some(ref detected_cls) = item.highest_detected_marking {
        state.ensure_accessible(&caller.user, detected_cls)?;
    }

    let remediation_steps = remediation_steps_for_reasons(&item.reasons);
    ok(json!({
        "transfer_id": item.id,
        "filename": item.filename,
        "status": item.status,
        "submitter": item.submitter,
        "source_domain": item.source_domain,
        "target_domain": item.target_domain,
        "classification": item.classification,
        "target_classification": item.target_classification,
        "highest_detected_marking": item.highest_detected_marking,
        "direction": item.direction,
        "policy_name": item.policy_name,
        "profile_name": item.profile_name,
        "reasons": item.reasons,
        "reason_details": item.reason_details,
        "remediation_steps": remediation_steps,
        "required_approvals": item.effective_required_approvals(),
        "approvals_collected": item.approvals_collected(),
        "approvals": item.approvals,
        "created_at": item.created_at,
        "updated_at": item.updated_at,
    }))
}

#[derive(Debug, Default, Deserialize)]
pub struct MonthlyReportQuery {
    /// Optional calendar month filter (`YYYY-MM`, e.g. `2026-12`).
    #[serde(default)]
    pub month: Option<String>,
    /// Optional inclusive start RFC 3339 timestamp.
    #[serde(default)]
    pub from: Option<String>,
    /// Optional inclusive end RFC 3339 timestamp.
    #[serde(default)]
    pub to: Option<String>,
    /// Output format: `"json"` (default) or `"csv"`.
    #[serde(default)]
    pub format: Option<String>,
    /// Sign exported monthly verification report with agency Ed25519 key (`true`/`false`).
    #[serde(default)]
    pub sign: Option<bool>,
}

/// `GET /api/v4/transfer/report/monthly` — ISM-1586 / ISM-1294 / ISM-0660 monthly transfer log
/// verification export showing who authorised what, from where to where, when, why, and how
/// (administrators and auditors, supports `json` / `csv` and optional Ed25519 signature).
pub async fn monthly_transfer_report(
    State(state): State<AppState>,
    AuditReader(reader): AuditReader,
    Query(query): Query<MonthlyReportQuery>,
) -> ApiResult<ApiJson<Value>> {
    let format = query
        .format
        .as_deref()
        .unwrap_or("json")
        .trim()
        .to_ascii_lowercase();
    if format != "json" && format != "csv" {
        return Err(ApiError::BadRequest(
            "Invalid 'format' parameter; expected 'json' or 'csv'".to_string(),
        ));
    }
    let sign = query.sign.unwrap_or(false);

    let (from_dt, to_dt) = if let Some(ref month) = query.month {
        let trimmed = month.trim();
        let parts: Vec<&str> = trimmed.split('-').collect();
        if parts.len() != 2 {
            return Err(ApiError::BadRequest(
                "Invalid 'month' parameter; expected YYYY-MM".to_string(),
            ));
        }
        let year: i32 = parts[0]
            .parse()
            .map_err(|_| ApiError::BadRequest("Invalid year in 'month'".to_string()))?;
        let mon: u32 = parts[1]
            .parse()
            .map_err(|_| ApiError::BadRequest("Invalid month in 'month'".to_string()))?;
        let start = chrono::NaiveDate::from_ymd_opt(year, mon, 1)
            .and_then(|d| d.and_hms_opt(0, 0, 0))
            .map(|dt| chrono::DateTime::<Utc>::from_naive_utc_and_offset(dt, Utc))
            .ok_or_else(|| ApiError::BadRequest("Invalid YYYY-MM date".to_string()))?;
        let (next_y, next_m) = if mon == 12 {
            (year + 1, 1)
        } else {
            (year, mon + 1)
        };
        let end = chrono::NaiveDate::from_ymd_opt(next_y, next_m, 1)
            .and_then(|d| d.and_hms_opt(0, 0, 0))
            .map(|dt| {
                chrono::DateTime::<Utc>::from_naive_utc_and_offset(dt, Utc)
                    - Duration::nanoseconds(1)
            })
            .ok_or_else(|| ApiError::BadRequest("Invalid YYYY-MM range".to_string()))?;
        (Some(start), Some(end))
    } else {
        let f = match query
            .from
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(s) => Some(
                chrono::DateTime::parse_from_rfc3339(s)
                    .map_err(|_| {
                        ApiError::BadRequest(
                            "Invalid 'from' timestamp; expected RFC 3339 format".to_string(),
                        )
                    })?
                    .with_timezone(&Utc),
            ),
            None => None,
        };
        let t = match query.to.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => Some(
                chrono::DateTime::parse_from_rfc3339(s)
                    .map_err(|_| {
                        ApiError::BadRequest(
                            "Invalid 'to' timestamp; expected RFC 3339 format".to_string(),
                        )
                    })?
                    .with_timezone(&Utc),
            ),
            None => None,
        };
        // `23:59:59` means all of that second, or transfers in it would be in no day's report.
        let t = t.map(|t| match t.timestamp_subsec_nanos() {
            0 => t + Duration::nanoseconds(999_999_999),
            _ => t,
        });
        (f, t)
    };

    let db = state.db().clone();
    let all_items =
        tokio::task::spawn_blocking(move || db.quarantine_items_in_period(from_dt, to_dt))
            .await
            .map_err(|e| ApiError::Internal(format!("Monthly report query task failed: {e}")))??;

    let mut rows = Vec::with_capacity(all_items.len());
    for item in all_items {
        let who_approved: Vec<String> = item
            .approvals
            .iter()
            .filter(|a| a.action.eq_ignore_ascii_case("approve"))
            .map(|a| a.reviewer.clone())
            .collect();
        let who_rejected: Vec<String> = item
            .approvals
            .iter()
            .filter(|a| a.action.eq_ignore_ascii_case("reject"))
            .map(|a| a.reviewer.clone())
            .collect();
        let approvers: Vec<String> = item
            .approvals
            .iter()
            .map(|a| format!("{}({})", a.reviewer, a.action))
            .collect();
        let authorized_at = item
            .approvals
            .last()
            .map(|a| a.decided_at.to_rfc3339())
            .unwrap_or_default();
        let why = item
            .approvals
            .last()
            .map(|a| a.justification.clone())
            .filter(|s| !s.trim().is_empty())
            .or_else(|| item.retention_purpose.clone())
            .or_else(|| item.urgent_justification.clone())
            .unwrap_or_else(|| {
                if item.reason_details.is_empty() {
                    "Automated policy release".to_string()
                } else {
                    item.reason_details.join("; ")
                }
            });

        rows.push(json!({
            "transfer_id": item.id,
            "who_submitted": item.submitter,
            "who_authorised": approvers,
            "who_approved": who_approved,
            "who_rejected": who_rejected,
            "what_filename": item.filename,
            "what_file_type": item.file_type,
            "what_size_bytes": item.size,
            "what_input_sha256": item.sha256,
            "what_output_sha256": item.clean_sha256,
            "from_domain": item.source_domain,
            "from_classification": item.classification,
            "highest_detected_marking": item.highest_detected_marking,
            "to_domain": item.target_domain,
            "to_classification": item.target_classification,
            "when_submitted": item.created_at.to_rfc3339(),
            "when_authorised": authorized_at,
            "why": why,
            "how_policy": item.policy_name,
            "how_profile": item.profile_name,
            "how_direction": item.direction.as_str(),
            "status": item.status.as_str(),
        }));
    }

    let (content_type, payload_text) = if format == "csv" {
        let mut csv = String::from(
            "transfer_id,who_submitted,who_authorised,what_filename,what_file_type,what_size_bytes,what_input_sha256,what_output_sha256,from_domain,from_classification,to_domain,to_classification,when_submitted,when_authorised,why,how_policy,how_profile,how_direction,status,who_approved,who_rejected,highest_detected_marking\n",
        );
        for r in &rows {
            let joined = |field: &str| {
                let people = r[field].as_array().into_iter().flatten();
                let people: Vec<_> = people.filter_map(Value::as_str).collect();
                people.join(";")
            };
            let fields = [
                r["transfer_id"].as_str().unwrap_or(""),
                r["who_submitted"].as_str().unwrap_or(""),
                &joined("who_authorised"),
                r["what_filename"].as_str().unwrap_or(""),
                r["what_file_type"].as_str().unwrap_or(""),
                &r["what_size_bytes"].to_string(),
                r["what_input_sha256"].as_str().unwrap_or(""),
                r["what_output_sha256"].as_str().unwrap_or(""),
                r["from_domain"].as_str().unwrap_or(""),
                r["from_classification"].as_str().unwrap_or(""),
                r["to_domain"].as_str().unwrap_or(""),
                r["to_classification"].as_str().unwrap_or(""),
                r["when_submitted"].as_str().unwrap_or(""),
                r["when_authorised"].as_str().unwrap_or(""),
                r["why"].as_str().unwrap_or(""),
                r["how_policy"].as_str().unwrap_or(""),
                r["how_profile"].as_str().unwrap_or(""),
                r["how_direction"].as_str().unwrap_or(""),
                r["status"].as_str().unwrap_or(""),
                &joined("who_approved"),
                &joined("who_rejected"),
                r["highest_detected_marking"].as_str().unwrap_or(""),
            ];
            let line = fields
                .iter()
                .map(|f| csv_escape_field(f))
                .collect::<Vec<_>>()
                .join(",");
            csv.push_str(&line);
            csv.push('\n');
        }
        ("text/csv", csv)
    } else {
        let doc = json!({
            "report_type": "ism_monthly_transfer_verification",
            "ism_controls": ["ISM-1586", "ISM-1294", "ISM-0660"],
            "generated_at": Utc::now().to_rfc3339(),
            "generated_by": reader.username,
            "period_month": query.month,
            "from": from_dt.map(|d| d.to_rfc3339()),
            "to": to_dt.map(|d| d.to_rfc3339()),
            "total_transfers": rows.len(),
            "transfers": rows,
        });
        (
            "application/json",
            serde_json::to_string(&doc)
                .map_err(|e| ApiError::Internal(format!("Report JSON error: {e}")))?,
        )
    };

    let signature_obj = if sign {
        json!({
            "algorithm": "Ed25519",
            "key_id": state.signing_key.key_id(),
            "public_key_pem": state.signing_key.public_key_pem(),
            "signature_b64": state.signing_key.sign_bytes(payload_text.as_bytes()),
        })
    } else {
        Value::Null
    };

    let _ = state.db().append_audit_log(
        &reader.username,
        "transfer.report.monthly",
        query.month.as_deref().unwrap_or("custom"),
        "success",
        json!({
            "format": format,
            "signed": sign,
            "total_transfers": rows.len(),
        }),
    );

    ok(json!({
        "format": format,
        "content_type": content_type,
        "total_transfers": rows.len(),
        "payload": payload_text,
        "signature": signature_obj,
    }))
}

// ============================================================================
// Priority 2 Item 8: Diode-Friendly One-Way Transport
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct DiodePackageRequest {
    pub channel_id: String,
    pub transfer_id: String,
    /// Optional Forward Error Correction (FEC) group size for unidirectional UDP diode framing (1..=64).
    #[serde(default)]
    pub fec_group_size: Option<u32>,
    /// Optional redundant UDP pass count (1..=4).
    #[serde(default)]
    pub repeat_count: Option<u8>,
}

/// `POST /api/v4/diode/package` — Package an approved/released transfer into a sequenced,
/// Ed25519-signed one-way diode ZIP bundle (Admin only).
pub async fn package_diode_transfer(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Json(req): Json<DiodePackageRequest>,
) -> ApiResult<ApiJson<Value>> {
    let channel_id = validate_identifier_name(&req.channel_id, "Diode channel")?;
    let tx_id = req.transfer_id.trim();
    let Some(item) = state.db().get_quarantine_item(tx_id)? else {
        return Err(ApiError::NotFound(format!("Transfer '{tx_id}' not found")));
    };
    state.ensure_accessible(&admin, &item.classification)?;
    if let Some(ref detected) = item.highest_detected_marking {
        state.ensure_accessible(&admin, detected)?;
    }
    if item.status != QuarantineStatus::ApprovedReleased {
        return Err(ApiError::Forbidden(format!(
            "Only approved/released transfers can be packaged for diode transport (status: '{}')",
            item.status
        )));
    }
    let output_sha = authorise_release_blob(&state, &item)?;
    refuse_if_malicious_since(&state, &item, &output_sha, &admin.username)?;
    let file_bytes = state.filestore().get(&output_sha).await?.ok_or_else(|| {
        ApiError::NotFound("Released file blob not found in filestore".to_string())
    })?;

    // Checked before a number is used, or the receiver would report a bundle missing.
    if file_bytes.len() > MAX_DIODE_PAYLOAD_BYTES {
        return Err(ApiError::BadRequest(format!(
            "The file is larger than {} MB, the most that one diode bundle can carry",
            MAX_DIODE_PAYLOAD_BYTES / (1024 * 1024)
        )));
    }

    let seq = state.db().next_diode_send_sequence(&channel_id)?;
    let approvers = item.distinct_approvers();
    let manifest = ReleaseReceiptManifest {
        source_signatures: item.signatures.clone().unwrap_or_default(),
        schema_version: "1.0".to_string(),
        transfer_id: item.id.clone(),
        sequence_number: Some(seq),
        channel_id: None,
        filename: item.released_filename().to_string(),
        input_sha256: item.sha256.clone(),
        output_sha256: output_sha,
        output_size_bytes: file_bytes.len() as u64,
        source_domain: item.source_domain.clone(),
        target_domain: item.target_domain.clone(),
        source_classification: item.classification.clone(),
        target_classification: item.target_classification.clone(),
        policy_name: item.policy_name.clone(),
        profile_name: item.profile_name.clone(),
        submitter: item.submitter.clone(),
        approvers,
        cdr_applied: receipt_cdr_applied(&item),
        urgent_override: item.approvals.iter().any(|a| a.urgent_override),
        verdicts: item.gatekeeper_summary.clone(),
        issued_at: Utc::now(),
        detached_file_signature_b64: None,
    };

    let signing_key = Arc::clone(&state.signing_key);
    let ch_clone = channel_id.clone();
    let packed = tokio::task::spawn_blocking(move || {
        pack_diode_bundle(&signing_key, &ch_clone, seq, manifest, &file_bytes)
    })
    .await
    .map_err(|e| ApiError::Internal(format!("Diode bundle pack task failed: {e}")))?
    .map_err(|e| ApiError::Internal(format!("Diode bundle pack error: {e}")))?;

    state.audit_before_handing_over(
        &admin.username,
        "diode.package",
        &channel_id,
        json!({
            "transfer_id": item.id,
            "sequence_number": packed.sequence_number,
            "bundle_filename": packed.bundle_filename,
            "bundle_size": packed.bundle_bytes.len(),
            "key_id": packed.receipt.key_id,
        }),
    )?;
    refuse_if_taken_back(&state, &item.id)?;

    let fec_group_size = req
        .fec_group_size
        .unwrap_or(gantry_core::DEFAULT_DIODE_FEC_GROUP_SIZE)
        .clamp(1, gantry_core::MAX_DIODE_FEC_GROUP_SIZE);
    let repeat_count = req.repeat_count.unwrap_or(1).clamp(1, 4);
    let data_chunks = packed
        .bundle_bytes
        .len()
        .div_ceil(gantry_core::DIODE_UDP_CHUNK_BYTES) as u32;
    let parity_chunks = data_chunks.div_ceil(fec_group_size);
    let total_datagrams = (data_chunks + parity_chunks).saturating_mul(repeat_count as u32);

    ok(json!({
        "channel_id": channel_id,
        "sequence_number": packed.sequence_number,
        "bundle_filename": packed.bundle_filename,
        "bundle_size_bytes": packed.bundle_bytes.len(),
        "bundle_base64": STANDARD.encode(&packed.bundle_bytes),
        "fec_plan": {
            "protocol": "GNTF-XOR-FEC",
            "fec_group_size": fec_group_size,
            "data_chunks": data_chunks,
            "parity_chunks": parity_chunks,
            "repeat_count": repeat_count,
            "total_datagrams": total_datagrams,
            "max_recoverable_drops_per_group": 1,
        },
        "receipt": packed.receipt,
    }))
}

#[derive(Debug, Deserialize)]
pub struct DiodeIngestRequest {
    pub channel_id: String,
    pub trusted_public_key_pem: String,
    pub bundle_base64: String,
    /// Sender-side channel name the bundle must have been signed for.
    #[serde(default)]
    pub expected_sender_channel: Option<String>,
    #[serde(default)]
    pub policy: Option<String>,
    #[serde(default)]
    pub profile: Option<String>,
}

/// `POST /api/v4/diode/ingest` — High-side diode receiver: verifies Ed25519 signature, SHA-256,
/// detached file signature, monotonic sequence (detecting gaps & rejecting duplicates), and
/// executes Pass-2 content/Gatekeeper verification (Admin only).
pub async fn ingest_diode_bundle(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Json(req): Json<DiodeIngestRequest>,
) -> ApiResult<ApiJson<Value>> {
    let channel_id = validate_identifier_name(&req.channel_id, "Diode channel")?;
    let trusted_pem = req.trusted_public_key_pem.trim().to_string();
    if trusted_pem.is_empty() {
        return Err(ApiError::BadRequest(
            "trusted_public_key_pem is required for high-side diode verification".to_string(),
        ));
    }
    let cleaned_b64: String = req
        .bundle_base64
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let bundle_bytes = STANDARD
        .decode(cleaned_b64)
        .map_err(|e| ApiError::BadRequest(format!("Invalid bundle_base64: {e}")))?;

    let verified = tokio::task::spawn_blocking(move || {
        verify_and_unpack_diode_bundle(&bundle_bytes, &trusted_pem)
    })
    .await
    .map_err(|e| ApiError::Internal(format!("Diode verify task failed: {e}")))?
    .map_err(|e| {
        let _ = state.db().append_audit_log(
            &admin.username,
            "diode.ingest",
            &channel_id,
            "rejected_signature",
            json!({ "error": e.to_string() }),
        );
        ApiError::Forbidden(format!(
            "Diode bundle cryptographic verification failed: {e}"
        ))
    })?;

    // Each side may name its channel locally, so the sender's signed name is only enforced when the
    // receiver pins it.
    if let Some(expected) = non_empty(req.expected_sender_channel) {
        if verified.manifest.channel_id.as_deref() != Some(expected.as_str()) {
            return Err(ApiError::Forbidden(format!(
                "Diode bundle was not sealed for sender channel '{expected}'"
            )));
        }
    }

    // Nobody is cleared for a marking that this side does not know, so nobody could see the file.
    let marking = |raw: &str| {
        state.markings().normalize_classification(raw, true).map_err(|_| {
            ApiError::BadRequest(format!(
                "The bundle is marked '{raw}', which this side does not know. Its sequence number was not used"
            ))
        })
    };
    let from = [verified.manifest.source_domain.as_str()];
    ensure_not_stopped(&state, &admin.username, "a package from another side", from)?;
    let source_classification = marking(&verified.manifest.source_classification)?;
    let target_classification = marking(&verified.manifest.target_classification)?;

    // Resolve configuration before the sequence number is spent: a diode has no return channel, so
    // a mistyped policy name must stay retryable.
    let policy_name = req
        .policy
        .as_deref()
        .unwrap_or("one-way-low-to-high")
        .trim()
        .to_ascii_lowercase();
    let profile_name = req
        .profile
        .as_deref()
        .unwrap_or("default")
        .trim()
        .to_ascii_lowercase();
    let rules = Rules::read(state.db(), &profile_name, &policy_name)?;
    let (profile, dir_policy) = (rules.profile.clone(), rules.policy.clone());
    let (cdr_policy, dlp_policy) = (rules.cdr.clone(), rules.dlp.clone());

    // Keep the payload even if Pass-2 holds it. The sender cannot be asked for another copy.
    let received_sha = sha256_hex(&verified.payload_bytes);
    state
        .filestore()
        .put(&received_sha, &verified.payload_bytes)
        .await?;

    // If there is too much to do now, the bundle comes again, and is not a replay then.
    let or_later = |err: ApiError| -> ApiError {
        if matches!(err, ApiError::ServiceUnavailable(_)) {
            let number = verified.sequence_number;
            if let Err(why) = state.db().defer_diode_receive_sequence(&channel_id, number) {
                return why.into();
            }
        }
        err
    };
    let (dec_outcome, effective_bytes, decrypt_err, content_report) =
        inspect_and_decrypt_off_thread(
            &state,
            verified.payload_bytes.clone(),
            verified.payload_filename.clone(),
            None,
            source_classification.clone(),
            target_classification.clone(),
            dir_policy.clone(),
        )
        .await
        .map_err(or_later)?;
    let scan_request = ReleaseScanRequest {
        bytes: effective_bytes.clone(),
        filename: verified.payload_filename.clone(),
        source: format!("diode:{channel_id}"),
        classification: target_classification.clone(),
        actor: admin.username.clone(),
        clearance: None,
        scope: ScanScope::LocalOnly,
        timeout_secs: crate::seconds_to_scan(effective_bytes.len()),
    };
    let mut scan = state.engine.scan_for_release(scan_request.clone()).await;
    // Scan before recording the sequence number. A recorded bundle is rejected as a replay, and a
    // one-way link has no way to ask for another copy, so an engine outage must not use it up.
    let defer = |scan: &ReleaseScan| -> ApiError {
        let number = verified.sequence_number;
        if let Err(err) = state.db().defer_diode_receive_sequence(&channel_id, number) {
            return err.into();
        }
        let _ = state.db().append_audit_log(
            &admin.username,
            "diode.ingest",
            &channel_id,
            "deferred_scan_unavailable",
            json!({
                "sequence_number": number,
                "transfer_id": verified.manifest.transfer_id,
                "malware_scan": scan.audit_summary(),
            }),
        );
        let why = scan.hold_reason.as_deref().unwrap_or_default();
        ApiError::ServiceUnavailable(format!(
            "{why}. The bundle was not accepted and its sequence number was not used; ingest it again once scanning is available"
        ))
    };
    if (scan.retryable || scan.lacks_antivirus) && !scan.known_malware {
        return Err(defer(&scan));
    }
    let was_decrypted = matches!(dec_outcome, DecryptOutcome::Decrypted { .. });
    let was_locked = !matches!(dec_outcome, DecryptOutcome::NotEncrypted);

    // Pass-2 content inspection & Gatekeeper verification on the receiving high side.

    let profile_name = profile.name.clone();
    let mut gk_eval = evaluate_gatekeeper_isolated(
        &state,
        effective_bytes.clone(),
        verified.payload_filename.clone(),
        scan.score,
        target_classification.clone(),
        profile,
        cdr_policy,
        dlp_policy,
    )
    .await
    .map_err(or_later)?;
    let copy = gk_eval.cleaned_bytes();
    let engine = &state.engine;
    engine
        .scan_copy(
            &mut scan,
            copy,
            rules.profile.max_threat_score,
            &scan_request,
        )
        .await;
    if scan.copy_unscanned && !scan.known_malware {
        return Err(defer(&scan));
    }
    scan.enforce(&mut gk_eval.decision);
    let content_report = inspect_rebuilt(
        &state,
        content_report,
        &gk_eval,
        &effective_bytes,
        &verified.payload_filename,
        &source_classification,
        &target_classification,
        &dir_policy,
    )
    .await
    .map_err(or_later)?;

    // The receiving side enforces its own transfer policy; the sender's may differ or be wrong.
    let effective_src_cls = effective_source_classification(
        &state,
        &source_classification,
        content_report.highest_detected_marking.as_deref(),
    );
    let dir_eval = evaluate_stated_and_found(
        state.markings(),
        &dir_policy,
        (&source_classification, &effective_src_cls),
        &target_classification,
        is_cdr_clean_or_sanitized(&gk_eval) && decrypt_err.is_none(),
        is_dlp_blocked(&gk_eval),
    );
    let clean_sha = match gk_eval.cleaned_bytes() {
        Some(out) => Some(sha256_hex(out)),
        None if was_decrypted => Some(sha256_hex(&effective_bytes)),
        None => None,
    };
    if let Some(ref sha) = clean_sha {
        let out = gk_eval.cleaned_bytes().unwrap_or(&effective_bytes);
        state.filestore().put(sha, out).await?;
        let name = &verified.payload_filename;
        note_copy(state.db(), Some(sha), &received_sha, name, out).await;
    }
    state
        .engine
        .hold_if_listed_since(&mut scan, &received_sha, clean_sha.as_deref());
    if scan.lacks_antivirus && !scan.known_malware {
        return Err(defer(&scan));
    }
    let stored_sha = clean_sha.clone().unwrap_or_else(|| received_sha.clone());

    // Every received bundle becomes a transfer record: accepted ones can be downloaded, held ones
    // reviewed.
    let evidence = Evidence {
        scan: &scan,
        gatekeeper: &gk_eval,
        content: &content_report,
        direction: &dir_eval,
        not_opened: decrypt_err,
        rules: &rules,
        urgent: None,
        also: Vec::new(),
    };
    let (ruling, reasons, reason_details) = rule(&state, evidence);
    let pass2_clean = ruling == Ruling::Goes;
    let now = Utc::now();
    let item = TransferQuarantineItem {
        mail: None,
        id: format!("tx-{}", &Uuid::new_v4().simple().to_string()[..16]),
        filename: verified.payload_filename.clone(),
        clean_filename: name_after_cleaning(&verified.payload_filename, &gk_eval),
        sha256: received_sha.clone(),
        clean_sha256: clean_sha.clone(),
        size: verified.payload_bytes.len() as u64,
        file_type: gk_eval.decision.true_type.detected_type.clone(),
        source_domain: verified.manifest.source_domain.clone(),
        target_domain: verified.manifest.target_domain.clone(),
        classification: source_classification.clone(),
        target_classification: target_classification.clone(),
        highest_detected_marking: content_report.highest_detected_marking.clone(),
        signatures: found_signatures(&content_report, was_locked),
        direction: TransferDirection::LowToHigh,
        policy_name: dir_policy.name.clone(),
        profile_name,
        submitter: format!("diode:{channel_id}"),
        sponsor: Some(admin.username.clone()),
        status: ruling.status(),
        reasons,
        reason_details,
        urgent: false,
        urgent_justification: None,
        callback_url: None,
        retention_purpose: None,
        expires_at: state.db().end_of_transfer(None, now),
        created_at: now,
        updated_at: now,
        required_approvals: dir_policy
            .required_approvals
            .clamp(1, gantry_models::MAX_REQUIRED_APPROVALS),
        approvals: Vec::new(),
        earlier_decisions: Vec::new(),
        gatekeeper_summary: gatekeeper_summary_json(&gk_eval, &scan, was_decrypted),
        quarantine_file_rel: None,
    };

    // Track monotonic sequence (reject duplicate replays; flag gaps). This comes last, so that a
    // failure on the way leaves the bundle to be ingested again.
    let seq_check = state.db().record_diode_receive_sequence(
        &channel_id,
        verified.sequence_number,
        Some(&item),
    )?;
    if seq_check.duplicate {
        let _ = state.db().append_audit_log(
            &admin.username,
            "diode.ingest",
            &channel_id,
            "rejected_duplicate",
            json!({
                "sequence_number": verified.sequence_number,
                "transfer_id": verified.manifest.transfer_id,
            }),
        );
        return Err(ApiError::Conflict(format!(
            "Duplicate/replayed diode sequence number {} rejected on channel '{}'",
            verified.sequence_number, channel_id
        )));
    }

    let _ = state.db().append_audit_log(
        &item.submitter,
        "transfer.submit",
        &item.id,
        item.status.as_str(),
        with_arrival(json!({ "diode": channel_id }), &item),
    );
    let _ = state.db().append_audit_log(
        &admin.username,
        "diode.ingest",
        &channel_id,
        if pass2_clean {
            "accepted"
        } else {
            "held_pass2"
        },
        json!({
            "sequence_number": verified.sequence_number,
            "missing_sequences": seq_check.new_missing_sequences,
            "transfer_id": verified.manifest.transfer_id,
            "filename": verified.payload_filename,
            "payload_sha256": stored_sha,
            "clean_sha256": clean_sha,
            "pass2_clean": pass2_clean,
            "policy_reasons": dir_eval.reasons,
            "malware_scan": scan.audit_summary(),
        }),
    );

    ok(json!({
        "channel_id": channel_id,
        "accepted": pass2_clean,
        "sequence": seq_check,
        "manifest": verified.manifest,
        "filename": verified.payload_filename,
        "payload_sha256": stored_sha,
        "clean_sha256": clean_sha,
        "received_sha256": received_sha,
        "local_transfer_id": item.id,
        "pass2_clean": pass2_clean,
        "pass2_policy": dir_eval,
        "pass2_content_inspection": content_report,
        "pass2_gatekeeper": gk_eval.decision,
        "pass2_malware_scan": scan,
    }))
}

/// `GET /api/v4/diode/channels` — List diode channel monotonic sequence & gap telemetry (Admin only).
pub async fn list_diode_channels(
    State(state): State<AppState>,
    AdminUser(_admin): AdminUser,
) -> ApiResult<ApiJson<Value>> {
    let channels = state.db().list_diode_channels()?;
    ok(json!({
        "total": channels.len(),
        "items": channels,
    }))
}

// ============================================================================
// Priority 2 Item 12: Structured Data Guard (XML / JSON Schema / Fixed CSV)
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct StructuredValidateRequest {
    pub rule: gantry_core::StructuredSchemaRule,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub content_base64: Option<String>,
    /// When true, canonically reconstructs valid XML/JSON/CSV to destroy covert channels.
    #[serde(default)]
    pub canonicalize: bool,
}

/// `POST /api/v4/gatekeeper/structured/validate` — Validate (and optionally canonically sanitize)
/// an XML, JSON, or fixed-layout CSV payload against a strict schema allow-list rule.
pub async fn validate_structured_payload(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Json(req): Json<StructuredValidateRequest>,
) -> ApiResult<ApiJson<Value>> {
    let bytes = file_in_json(req.content, req.content_base64)?
        .map(|file| file.bytes)
        .unwrap_or_default();
    check_size(&state, &bytes)?;
    let rule = req.rule;
    let canonicalize = req.canonicalize;
    if canonicalize {
        let san = tokio::task::spawn_blocking(move || {
            gantry_core::sanitize_structured_data(&bytes, &rule)
        })
        .await
        .map_err(|e| ApiError::Internal(format!("Structured sanitize worker failed: {e}")))?;
        let _ = state.db().append_audit_log(
            &user.username,
            "gatekeeper.structured.sanitize",
            &san.validation.schema_name,
            if san.validation.valid {
                "valid"
            } else {
                "invalid"
            },
            json!({
                "kind": san.validation.kind,
                "elements_checked": san.validation.elements_checked,
                "rows_checked": san.validation.rows_checked,
                "violation_count": san.validation.violations.len(),
                "modified": san.modified,
                "covert_channels_stripped": san.covert_channels_stripped,
            }),
        );
        let canonical_b64 = san.canonical_bytes.as_deref().map(|b| STANDARD.encode(b));
        return ok(json!({
            "valid": san.validation.valid,
            "schema_name": san.validation.schema_name,
            "kind": san.validation.kind,
            "elements_checked": san.validation.elements_checked,
            "rows_checked": san.validation.rows_checked,
            "violations": san.validation.violations,
            "modified": san.modified,
            "canonical_sha256": san.canonical_sha256,
            "canonical_output_base64": canonical_b64,
            "covert_channels_stripped": san.covert_channels_stripped,
        }));
    }

    let result =
        tokio::task::spawn_blocking(move || gantry_core::validate_structured_data(&bytes, &rule))
            .await
            .map_err(|e| ApiError::Internal(format!("Structured validation worker failed: {e}")))?;
    let _ = state.db().append_audit_log(
        &user.username,
        "gatekeeper.structured.validate",
        &result.schema_name,
        if result.valid { "valid" } else { "invalid" },
        json!({
            "kind": result.kind,
            "elements_checked": result.elements_checked,
            "rows_checked": result.rows_checked,
            "violation_count": result.violations.len(),
        }),
    );
    ok(serde_json::to_value(result).unwrap_or_else(|_| json!({})))
}

/// `POST /api/v4/gatekeeper/structured/sanitize` — Validate and canonically reconstruct an XML,
/// JSON, or fixed-layout CSV payload to eliminate covert channels (comments, CDATA, key/attribute
/// ordering, whitespace steganography). Fails closed if validation fails.
pub async fn sanitize_structured_payload(
    State(state): State<AppState>,
    AuthUser(user): AuthUser,
    Json(mut req): Json<StructuredValidateRequest>,
) -> ApiResult<ApiJson<Value>> {
    req.canonicalize = true;
    validate_structured_payload(State(state), AuthUser(user), Json(req)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_change_of_the_server_is_another_destination() {
        let connector = json!({
            "id": "drop", "name": "drop", "kind": "sftp", "watch_subdir": "in", "output_subdir": "out",
            "quarantine_subdir": "held",
            "mft_config": {
                "endpoint": "sftp.example.invalid", "port": 22, "username_or_client_id": "gantry",
                "remote_outbound_path": "/in", "secret_env": "GANTRY_MFT_A",
            },
        });
        let place = |change: &dyn Fn(&mut Value)| {
            let mut connector = connector.clone();
            change(&mut connector);
            destination_of(&serde_json::from_value(connector).unwrap())
        };
        let before = place(&|_| ());
        let changes: [&dyn Fn(&mut Value); 9] = [
            &|it| it["kind"] = json!("smb"),
            &|it| it["output_subdir"] = json!("other"),
            &|it| it["mft_config"]["endpoint"] = json!("other.example.invalid"),
            &|it| it["mft_config"]["port"] = json!(2222),
            &|it| it["mft_config"]["username_or_client_id"] = json!("other"),
            &|it| it["mft_config"]["bucket_or_drive"] = json!("other"),
            &|it| it["mft_config"]["remote_outbound_path"] = json!("/other"),
            &|it| it["mft_config"]["ssh_known_hosts_file"] = json!("/other"),
            &|it| it["mft_config"]["allow_unencrypted"] = json!(true),
        ];
        for (n, change) in changes.iter().enumerate() {
            assert_ne!(place(change), before, "change {n}");
        }
        // Another password is not another place, nor is what it takes.
        assert_eq!(
            place(&|it| it["mft_config"]["secret_env"] = json!("GANTRY_MFT_B")),
            before
        );
        assert_eq!(place(&|it| it["watch_subdir"] = json!("other")), before);
    }

    #[test]
    fn a_connector_without_a_marking_for_its_target_delivers_too() {
        let dir = tempfile::tempdir().unwrap();
        let markings = gantry_markings::ClassificationEngine::default();
        let storage = gantry_store::Storage::open(dir.path(), markings).unwrap();
        let engine = gantry_core::GantryEngine::with_defaults(storage);
        let state = AppState::new(engine, false, None, 500);
        let connector = |classification: &str, target: &str| -> TransferConnector {
            let connector = json!({
                "id": "drop", "name": "drop", "watch_subdir": "in", "output_subdir": "out",
                "quarantine_subdir": "held", "classification": classification,
                "target_classification": target,
            });
            serde_json::from_value(connector).unwrap()
        };
        for (classification, target) in [("TLP:AMBER", ""), ("", ""), ("TLP:CLEAR", "TLP:AMBER")] {
            let taken_by = connector(classification, target);
            // As the sweep notes it.
            let (_, goes_to) = markings_of_connector(&state, &taken_by).unwrap();
            let item = json!({
                "id": "tx-1", "filename": "a.txt", "sha256": "aa", "submitter": "connector:drop",
                "target_classification": goes_to,
                "gatekeeper_summary": { (DESTINATION): destination_of(&taken_by) },
            });
            let item = serde_json::from_value(item).unwrap();
            ensure_same_destination(&state, &taken_by, &item).unwrap();
            let changed = connector(classification, "TLP:GREEN");
            assert!(ensure_same_destination(&state, &changed, &item).is_err());
        }
    }

    #[test]
    fn a_file_that_was_not_cleaned_is_no_cleaned_copy() {
        let item = |status: &str| -> TransferQuarantineItem {
            let item = json!({
                "id": "tx-1", "filename": "a.txt", "sha256": "aa", "clean_sha256": "bb", "submitter": "bob",
                "gatekeeper_summary": { "stages": [{ "stage": "deep_cdr", "status": status }] },
            });
            serde_json::from_value(item).unwrap()
        };
        assert_eq!(sanitized_artifact_sha(&item("sanitized")), Some("bb"));
        assert_eq!(sanitized_artifact_sha(&item("skipped")), None);
        // It is another file than the original all the same.
        assert_eq!(sha_of_copy(&item("skipped")), Some("bb"));
    }
}
