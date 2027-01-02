//! Import from a drive: the console reads a USB drive, sends each file as a transfer, and writes what
//! was released to another drive. This keeps the record of it, and signs the list of what was copied.

use std::collections::HashMap;

use axum::extract::{Path, State};
use chrono::Utc;
use gantry_core::drive_list::{self, AboutImport, ListedFile, SignedList, LISTS};
use gantry_models::{
    DriveCounts, DriveFile, DriveFileState, DriveImport, QuarantineStatus, TransferQuarantineItem,
};
use gantry_services::safe_name;
use gantry_store::DriveImportEntry;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::auth::CallerAuth;
use crate::error::{ApiError, ApiResult};
use crate::policies;
use crate::request::{Json, Query};
use crate::response::{ok, ApiJson};
use crate::routes::stations;
use crate::routes::transfers::{
    authorise_release_blob, caller_can_approve, caller_can_audit, refuse_if_malicious_since,
};
use crate::state::AppState;

/// Files in one request, and in one import.
const MOST_AT_ONCE: usize = 500;
const MOST_FILES: usize = 50_000;
const DEFAULT_IMPORTS_PAGE: usize = 50;
const MOST_IMPORTS: usize = 200;
const SCAN_CHUNK: usize = 500;
/// In a request that names all files of an import.
pub const MOST_BYTES: usize = 64 << 20;
const LONGEST_TEXT: usize = 500;
const LONGEST_PATH: usize = 1_000;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewImport {
    pub label: String,
    pub reason: String,
    pub policy: String,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub source_domain: Option<String>,
    #[serde(default)]
    pub target_domain: Option<String>,
    #[serde(default)]
    pub classification: Option<String>,
    #[serde(default)]
    pub target_classification: Option<String>,
}

/// An import with what became of its files.
#[derive(Debug, Serialize)]
pub struct ImportInShort {
    #[serde(flatten)]
    pub import: DriveImport,
    pub counts: DriveCounts,
}

#[derive(Debug, Serialize)]
pub struct WholeImport {
    #[serde(flatten)]
    pub short: ImportInShort,
    pub files: Vec<DriveFile>,
}

pub(super) fn text(name: &str, value: &str) -> ApiResult<String> {
    let value = value.trim();
    if value.is_empty() {
        return Err(ApiError::BadRequest(format!("`{name}` must not be empty")));
    }
    if value.chars().count() > LONGEST_TEXT || value.contains(char::is_control) {
        return Err(ApiError::BadRequest(format!(
            "`{name}` must be one line of up to {LONGEST_TEXT} characters"
        )));
    }
    Ok(value.to_string())
}

pub(super) fn new_import_id() -> String {
    format!("di-{}", &Uuid::new_v4().simple().to_string()[..16])
}

/// `POST /api/v4/drive`: somebody brings a drive.
pub async fn start_import(
    State(state): State<AppState>,
    caller: CallerAuth,
    Json(new): Json<NewImport>,
) -> ApiResult<ApiJson<ImportInShort>> {
    let policy = policies::directional_policy(state.db(), &new.policy.trim().to_ascii_lowercase())?;
    let profile = new.profile.as_deref().map(str::trim).unwrap_or_default();
    let profile = match profile {
        "" => "default".to_string(),
        name => name.to_ascii_lowercase(),
    };
    let profile = policies::gatekeeper_profile(state.db(), &profile)?;
    let classification =
        state.declared_classification(&caller.user, new.classification.as_deref())?;
    let target = new.target_classification.as_deref().map(str::trim);
    let target_classification = match target.filter(|marking| !marking.is_empty()) {
        Some(marking) => state.normalize_and_check_classification(&caller.user, Some(marking))?,
        None => classification.clone(),
    };
    let domain = |name: &str, given: &Option<String>, usual: &str| match given.as_deref() {
        Some(given) if !given.trim().is_empty() => text(name, given),
        _ => Ok(usual.to_string()),
    };
    let import = DriveImport {
        id: new_import_id(),
        label: text("label", &new.label)?,
        reason: text("reason", &new.reason)?,
        username: caller.user.username.clone(),
        source_domain: domain("source_domain", &new.source_domain, &policy.source_domain)?,
        target_domain: domain("target_domain", &new.target_domain, &policy.target_domain)?,
        policy_name: policy.name,
        profile_name: profile.name,
        classification,
        target_classification,
        started_at: Utc::now(),
        copied_at: None,
        visitor: None,
    };
    state.db().append_audit_log(
        &import.username,
        "drive.start",
        &import.id,
        "success",
        serde_json::to_value(&import)?,
    )?;
    state.db().add_drive_import(&import)?;
    ok(ImportInShort {
        import,
        counts: DriveCounts::default(),
    })
}

/// The import, if the caller may see it: their own, or any for those who review and audit transfers.
/// For a damaged row, ownership, station scope, and clearance are checked first so unauthorized
/// callers receive the same 404 as for a missing import, while authorized callers get an explicit error.
fn import_of(state: &AppState, caller: &CallerAuth, id: &str) -> ApiResult<DriveImport> {
    let trimmed = id.trim();
    let missing = || ApiError::NotFound(format!("Import '{trimmed}' not found"));
    match state.db().get_drive_import_entry(trimmed)? {
        None => Err(missing()),
        Some(DriveImportEntry::Ok(import)) => match can_see(state, caller, &import) {
            true => Ok(import),
            false => Err(missing()),
        },
        Some(DriveImportEntry::Damaged {
            id: row_id,
            username,
            classification,
            target_classification,
            reason,
        }) => {
            tracing::error!(
                import_id = %row_id,
                error = %reason,
                "Unreadable drive_imports row requested by ID"
            );
            let is_present = match stations::station_of(state, caller) {
                Ok(None) => true,
                Ok(Some(station)) => stations::visit_now(state, &station)
                    .is_ok_and(|visit| visit.is_some_and(|visit| visit.id == row_id)),
                Err(_) => false,
            };
            if !is_present {
                return Err(missing());
            }
            let sees_all = caller_can_approve(caller) || caller_can_audit(caller);
            let allowed_owner = sees_all
                || username
                    .as_deref()
                    .is_some_and(|u| u.eq_ignore_ascii_case(&caller.user.username));
            if !allowed_owner {
                return Err(missing());
            }
            // Nobody is known to be cleared for a marking that cannot be read, not even for the highest
            // level: a caveat or a group can be needed on top of it. The log above names the row.
            let is_cleared = !state.markings().enforce()
                || [&classification, &target_classification]
                    .iter()
                    .all(|marking| {
                        marking.as_deref().is_some_and(|marking| {
                            state.ensure_accessible(&caller.user, marking).is_ok()
                        })
                    });
            if !is_cleared {
                return Err(missing());
            }
            Err(ApiError::Internal(format!(
                "Drive import '{row_id}' could not be read: {reason}"
            )))
        }
    }
}

fn can_see(state: &AppState, caller: &CallerAuth, import: &DriveImport) -> bool {
    // The next visitor at a station does not see those before them.
    let is_present = match stations::station_of(state, caller) {
        Ok(None) => true,
        Ok(Some(station)) => stations::visit_now(state, &station)
            .is_ok_and(|visit| visit.is_some_and(|visit| visit.id == import.id)),
        Err(_) => false,
    };
    if !is_present {
        return false;
    }
    let is_cleared = [&import.classification, &import.target_classification]
        .iter()
        .all(|marking| state.ensure_accessible(&caller.user, marking).is_ok());
    is_cleared && (caller_can_approve(caller) || caller_can_audit(caller) || is_own(caller, import))
}

fn is_own(caller: &CallerAuth, import: &DriveImport) -> bool {
    import.username.eq_ignore_ascii_case(&caller.user.username)
}

/// Only whoever brought the drive adds to the record of it.
fn own_import(state: &AppState, caller: &CallerAuth, id: &str) -> ApiResult<DriveImport> {
    let import = import_of(state, caller, id)?;
    match is_own(caller, &import) {
        true => Ok(import),
        false => Err(ApiError::Forbidden(format!(
            "Only {} can go on with this import",
            import.username
        ))),
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListImportsQuery {
    /// Whitespace-separated terms matched case-insensitively across receipt metadata.
    #[serde(default)]
    pub q: Option<String>,
    /// Page size when paging/searching (default 50, clamped to 1..=200).
    #[serde(default)]
    pub limit: Option<usize>,
    /// Visible matching imports to skip before returning a page.
    #[serde(default)]
    pub offset: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct ImportPage {
    pub items: Vec<ImportInShort>,
    /// Total readable visible imports matching `q`.
    pub total: usize,
    /// Total readable visible imports searched (before applying `q`).
    pub searched: usize,
    pub offset: usize,
    pub limit: usize,
    pub has_more: bool,
    /// True when at least one in-scope stored record could not be read and was skipped.
    pub incomplete: bool,
    /// How many records were skipped. Only for those who see the imports of everybody, and only if
    /// they are cleared for each of these records.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unreadable: Option<usize>,
}

fn matches_words(import: &DriveImport, words: &[String]) -> bool {
    if words.is_empty() {
        return true;
    }
    let visitor = import.visitor.as_ref();
    let fields = [
        import.id.as_str(),
        import.label.as_str(),
        import.reason.as_str(),
        import.username.as_str(),
        import.source_domain.as_str(),
        import.target_domain.as_str(),
        visitor.map_or("", |v| v.name.as_str()),
        visitor.map_or("", |v| v.organisation.as_str()),
        visitor.map_or("", |v| v.station.as_str()),
        visitor.map_or("", |v| v.host.as_str()),
    ];
    let lowered: Vec<String> = fields
        .into_iter()
        .filter(|field| !field.is_empty())
        .map(str::to_lowercase)
        .collect();
    words
        .iter()
        .all(|word| lowered.iter().any(|field| field.contains(word)))
}

fn find_visible_imports(
    state: &AppState,
    caller: &CallerAuth,
    words: &[String],
    offset: usize,
    limit: usize,
) -> ApiResult<ImportPage> {
    let station = stations::station_of(state, caller)?;
    let sees_all = caller_can_approve(caller) || caller_can_audit(caller);
    let clearance = state
        .markings()
        .prepare_clearance(&caller.user.classification);
    let is_enforced = state.markings().enforce();
    let mut marking_cache: HashMap<String, Result<bool, String>> = HashMap::new();
    let mut check_marking = |marking: &str| -> Result<bool, String> {
        if let Some(cached) = marking_cache.get(marking) {
            return cached.clone();
        }
        let outcome = clearance.is_accessible(marking).map_err(|e| e.to_string());
        marking_cache.insert(marking.to_string(), outcome.clone());
        outcome
    };
    let mut check = |marking: Option<&str>| match marking {
        Some(marking) => check_marking(marking),
        None if !is_enforced => Ok(true),
        None => Err("the marking could not be read".to_string()),
    };
    // One marking above the clearance is enough to hide a row, even if the other is unknown.
    let mut check_pair =
        |class: Option<&str>, target_class: Option<&str>| -> Result<bool, String> {
            match (check(class), check(target_class)) {
                (Ok(false), _) | (_, Ok(false)) => Ok(false),
                (Ok(true), Ok(true)) => Ok(true),
                (Err(err), _) | (_, Err(err)) => Err(err),
            }
        };

    let mut searched = 0usize;
    let mut total = 0usize;
    let mut page = Vec::new();
    let mut incomplete = false;
    let mut unreadable_count = 0usize;
    // A row whose marking is unknown may be above the clearance of anybody, so its number is not given away.
    let mut has_unknown_marking = false;

    if let Some(station) = station {
        if let Some(visit) = stations::visit_now(state, &station)? {
            match check_pair(
                Some(&visit.classification),
                Some(&visit.target_classification),
            ) {
                Ok(true) => {
                    searched = 1;
                    if matches_words(&visit, words) {
                        if offset == 0 && limit > 0 {
                            page.push(visit);
                        }
                        total = 1;
                    }
                }
                Ok(false) => {}
                Err(err) => {
                    tracing::error!(
                        import_id = %visit.id,
                        error = %err,
                        "Unreadable classification marking on drive_imports row; hiding row"
                    );
                    incomplete = true;
                    has_unknown_marking = true;
                }
            }
        }
    } else {
        let username = (!sees_all).then_some(caller.user.username.as_str());
        let mut position = None;
        loop {
            let (chunk, next) =
                state
                    .db()
                    .drive_imports_page(username, position.as_ref(), SCAN_CHUNK)?;
            for entry in chunk {
                match entry {
                    DriveImportEntry::Ok(import) => {
                        let allowed_owner = sees_all || is_own(caller, &import);
                        if !allowed_owner {
                            continue;
                        }
                        match check_pair(
                            Some(&import.classification),
                            Some(&import.target_classification),
                        ) {
                            Ok(true) => {
                                searched += 1;
                                if matches_words(&import, words) {
                                    if total >= offset && page.len() < limit {
                                        page.push(import);
                                    }
                                    total += 1;
                                }
                            }
                            Ok(false) => continue,
                            Err(err) => {
                                tracing::error!(
                                    import_id = %import.id,
                                    error = %err,
                                    "Unreadable classification marking on drive_imports row; hiding row"
                                );
                                incomplete = true;
                                has_unknown_marking = true;
                                continue;
                            }
                        }
                    }
                    DriveImportEntry::Damaged {
                        id,
                        username: row_owner,
                        classification,
                        target_classification,
                        reason,
                    } => {
                        tracing::error!(
                            import_id = %id,
                            error = %reason,
                            "Unreadable drive_imports row skipped while listing drive imports"
                        );
                        let allowed_owner = sees_all
                            || row_owner
                                .as_deref()
                                .is_some_and(|u| u.eq_ignore_ascii_case(&caller.user.username));
                        if !allowed_owner {
                            continue;
                        }
                        // Whoever is not cleared for what can be read of the markings never learns of the row.
                        match check_pair(
                            classification.as_deref(),
                            target_classification.as_deref(),
                        ) {
                            Ok(false) => continue,
                            Ok(true) => unreadable_count += 1,
                            Err(_) => has_unknown_marking = true,
                        }
                        incomplete = true;
                    }
                }
            }
            if next.is_none() {
                break;
            }
            position = next;
        }
    }

    let ids: Vec<&str> = page.iter().map(|it| it.id.as_str()).collect();
    let mut counts = state.db().drive_import_counts(&ids)?;
    let items: Vec<ImportInShort> = page
        .into_iter()
        .map(|import| {
            let counts = counts.remove(&import.id).unwrap_or_default();
            ImportInShort { import, counts }
        })
        .collect();
    let has_more = offset.saturating_add(items.len()) < total;
    Ok(ImportPage {
        items,
        total,
        searched,
        offset,
        limit,
        has_more,
        incomplete,
        unreadable: (incomplete && sees_all && !has_unknown_marking).then_some(unreadable_count),
    })
}

/// `GET /api/v4/drive`: list or search imports the caller may see.
///
/// With no query parameters, returns the legacy JSON array of up to 200 visible imports (with
/// ownership, clearances and station restrictions applied before the cap). Because a bare JSON
/// array cannot carry an `incomplete` marker, the legacy form fails closed with HTTP 500 if any
/// in-scope record is unreadable. With `q`, `limit`, or `offset`, returns a paged object
/// `{ items, total, searched, offset, limit, has_more, incomplete, unreadable? }`.
pub async fn list_imports(
    State(state): State<AppState>,
    caller: CallerAuth,
    Query(query): Query<ListImportsQuery>,
) -> ApiResult<ApiJson<serde_json::Value>> {
    let is_paged = query.q.is_some() || query.limit.is_some() || query.offset.is_some();
    let words: Vec<String> = match query.q.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.chars().count() > LONGEST_TEXT || trimmed.contains(char::is_control) {
                return Err(ApiError::BadRequest(format!(
                    "`q` must be one line of up to {LONGEST_TEXT} characters"
                )));
            }
            trimmed.split_whitespace().map(str::to_lowercase).collect()
        }
        None => Vec::new(),
    };
    let offset = if is_paged {
        query.offset.unwrap_or(0)
    } else {
        0
    };
    let limit = if is_paged {
        query
            .limit
            .unwrap_or(DEFAULT_IMPORTS_PAGE)
            .clamp(1, MOST_IMPORTS)
    } else {
        MOST_IMPORTS
    };

    let (state, caller) = (state.clone(), caller.clone());
    let found = tokio::task::spawn_blocking(move || {
        find_visible_imports(&state, &caller, &words, offset, limit)
    })
    .await
    .map_err(|e| ApiError::Internal(format!("The import search failed: {e}")))??;

    if is_paged {
        ok(serde_json::to_value(found)?)
    } else if found.incomplete {
        Err(ApiError::Internal(
            "Some drive import records could not be read; use the paged API (?limit=50) to \
             inspect readable entries and ask an administrator to check the server log"
                .to_string(),
        ))
    } else {
        ok(serde_json::to_value(found.items)?)
    }
}

/// `GET /api/v4/drive/{id}`: an import with all its files.
pub async fn get_import(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<WholeImport>> {
    let import = import_of(&state, &caller, &id)?;
    ok(whole(&state, import)?)
}

fn whole(state: &AppState, import: DriveImport) -> ApiResult<WholeImport> {
    let files = state.db().drive_files(&import.id)?;
    let mut counts = DriveCounts::default();
    for file in &files {
        counts.add(file.state, file.copied_at.is_some(), 1);
    }
    Ok(WholeImport {
        short: ImportInShort { import, counts },
        files,
    })
}

/// `GET /api/v4/drive/public-key`: the key that a computer needs to check a drive.
pub async fn public_key(
    State(state): State<AppState>,
    _caller: CallerAuth,
) -> ApiResult<ApiJson<serde_json::Value>> {
    let key = &state.signing_key;
    ok(json!({ "key_id": key.key_id(), "public_key_pem": key.public_key_pem() }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeenFiles {
    pub files: Vec<SeenFile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeenFile {
    /// Where it is on the drive, with `/` between folders.
    pub path: String,
    pub size: u64,
    #[serde(default)]
    pub transfer_id: Option<String>,
    /// Without a transfer: why it was left out, or could not be checked.
    #[serde(default)]
    pub why: String,
    /// Whether it was left out on purpose. If not, somebody still has to check it.
    #[serde(default)]
    pub is_left_out: bool,
}

/// `POST /api/v4/drive/{id}/files`: note files that are on the drive, with the transfers that check
/// them, or why there is none.
pub async fn note_files(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(id): Path<String>,
    Json(seen): Json<SeenFiles>,
) -> ApiResult<ApiJson<Vec<DriveFile>>> {
    let import = own_import(&state, &caller, &id)?;
    if seen.files.len() > MOST_AT_ONCE {
        return Err(ApiError::BadRequest(format!(
            "Send up to {MOST_AT_ONCE} files at a time"
        )));
    }
    let known = state.db().count_drive_files(&import.id)?;
    if known + seen.files.len() > MOST_FILES {
        return Err(ApiError::BadRequest(format!(
            "An import has up to {MOST_FILES} files. Start another one for the rest"
        )));
    }
    let mut noted = Vec::new();
    for file in seen.files {
        noted.push(note_file(&state, &caller, &import, file)?);
    }
    ok(noted)
}

fn note_file(
    state: &AppState,
    caller: &CallerAuth,
    import: &DriveImport,
    file: SeenFile,
) -> ApiResult<DriveFile> {
    let path: String = file.path.chars().take(LONGEST_PATH + 1).collect();
    if path.is_empty() || path.chars().count() > LONGEST_PATH {
        return Err(ApiError::BadRequest(format!(
            "`path` must have 1 to {LONGEST_PATH} characters"
        )));
    }
    let transfer = match file.transfer_id.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(id) => {
            let transfer = state.db().get_quarantine_item(id)?;
            let of_caller = |sender: &str| sender.eq_ignore_ascii_case(&caller.user.username);
            let transfer = transfer.filter(|item| of_caller(&item.submitter));
            let missing = || ApiError::NotFound(format!("Transfer '{id}' not found"));
            let transfer = transfer.ok_or_else(missing)?;
            if !stations::is_of_visit(state, caller, &transfer)? {
                return Err(missing());
            }
            if transfer.policy_name != import.policy_name {
                return Err(ApiError::BadRequest(format!(
                    "Transfer '{id}' does not follow the policy '{}' of this import",
                    import.policy_name
                )));
            }
            // The policy says where files may go, and the profile how they are checked and cleaned.
            if transfer.profile_name != import.profile_name {
                return Err(ApiError::BadRequest(format!(
                    "Transfer '{id}' does not follow the Gatekeeper profile '{}' of this import",
                    import.profile_name
                )));
            }
            // The browser says which transfer belongs to which file. One that was not checked must not count as released.
            if transfer.size != file.size {
                return Err(ApiError::BadRequest(format!(
                    "Transfer '{id}' is about a file of {} bytes, and '{path}' has {}",
                    transfer.size, file.size
                )));
            }
            ensure_fits(state, import, &transfer)?;
            Some(transfer)
        }
    };
    let why: String = file.why.trim().chars().take(LONGEST_TEXT).collect();
    if transfer.is_none() && why.is_empty() {
        return Err(ApiError::BadRequest(format!(
            "'{path}' needs a `transfer_id`, or `why` it has none"
        )));
    }
    let state_of = |status: QuarantineStatus| match status {
        QuarantineStatus::ApprovedReleased => DriveFileState::Released,
        QuarantineStatus::PendingReview => DriveFileState::Held,
        QuarantineStatus::Rejected | QuarantineStatus::Remediated => DriveFileState::Rejected,
        QuarantineStatus::Expired => DriveFileState::Gone,
    };
    let mut noted = DriveFile {
        copy_to: transfer
            .as_ref()
            .map(|transfer| place_for(&path, transfer.released_filename())),
        state: match &transfer {
            Some(transfer) => state_of(transfer.status),
            None if file.is_left_out => DriveFileState::LeftOut,
            None => DriveFileState::NotChecked,
        },
        transfer_id: transfer.map(|transfer| transfer.id),
        path,
        size: file.size,
        why,
        copied_at: None,
        copied_sha256: None,
    };
    noted.copy_to = state.db().put_drive_file(&import.id, &noted)?;
    Ok(noted)
}

/// The signed list on the other drive has the marking of the import, so nothing on it may be marked higher.
fn ensure_fits(
    state: &AppState,
    import: &DriveImport,
    transfer: &TransferQuarantineItem,
) -> ApiResult<()> {
    let marking = &transfer.target_classification;
    let fits = state
        .markings()
        .document_dominates(&import.target_classification, marking);
    if fits.unwrap_or(false) {
        return Ok(());
    }
    Err(ApiError::BadRequest(format!(
        "Transfer '{}' is for {marking}, and this import is for {}",
        transfer.id, import.target_classification
    )))
}

/// Where the cleaned copy of the file at `path` goes, with names that every computer accepts.
fn place_for(path: &str, name: &str) -> String {
    let folders = path.rsplit_once('/').map_or("", |(folders, _)| folders);
    let folders = folders.split(['/', '\\']);
    let folders = folders.filter(|part| !part.is_empty() && !part.chars().all(|c| c == '.'));
    let mut parts: Vec<String> = folders.map(|part| safe_name(part, "folder")).collect();
    parts.push(safe_name(name, "file"));
    // This folder is for the signed lists.
    if parts[0].eq_ignore_ascii_case(LISTS) {
        parts[0].push_str(" (2)");
    }
    parts.join("/")
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopiedFiles {
    pub files: Vec<CopiedFile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopiedFile {
    /// Where it was on the drive that somebody brought.
    pub path: String,
    /// Of the copy, as it was read back from the other drive.
    pub sha256: String,
}

/// A copy that is not on the signed list, and has to come off the drive.
#[derive(Debug, Serialize)]
pub struct RefusedCopy {
    pub path: String,
    pub why: String,
}

#[derive(Debug, Serialize)]
pub struct ListOfCopies {
    #[serde(flatten)]
    pub list: SignedList,
    pub refused: Vec<RefusedCopy>,
}

/// `POST /api/v4/drive/{id}/list`: say which copies are on the other drive now, and get the signed list
/// for it. A copy has to be the file that was released. One can have become known as malicious since it was copied:
/// the others are listed all the same, or they would be on the drive without a list, and that one with them.
pub async fn sign_list(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(id): Path<String>,
    Json(copied): Json<CopiedFiles>,
) -> ApiResult<ApiJson<ListOfCopies>> {
    let import = own_import(&state, &caller, &id)?;
    if copied.files.is_empty() {
        return Err(ApiError::BadRequest("There is nothing to list".to_string()));
    }
    let known = state.db().drive_files(&import.id)?;
    let known: std::collections::HashMap<&str, &DriveFile> = known
        .iter()
        .map(|file| (file.path.as_str(), file))
        .collect();
    let may_go = |copy: &CopiedFile| -> ApiResult<ListedFile> {
        let path = &copy.path;
        let missing = || ApiError::NotFound(format!("'{path}' is not a file of this import"));
        let file = known.get(path.as_str()).ok_or_else(missing)?;
        let (Some(id), Some(place)) = (&file.transfer_id, &file.copy_to) else {
            return Err(ApiError::Forbidden(format!("'{path}' was not released")));
        };
        let item = state.db().get_quarantine_item(id)?.ok_or_else(missing)?;
        if item.status != QuarantineStatus::ApprovedReleased {
            return Err(ApiError::Forbidden(format!("'{path}' was not released")));
        }
        ensure_fits(&state, &import, &item)?;
        let released = authorise_release_blob(&state, &item)?;
        refuse_if_malicious_since(&state, &item, &released, &item.submitter)?;
        if !released.eq_ignore_ascii_case(copy.sha256.trim()) {
            return Err(ApiError::Conflict(format!(
                "The copy of '{path}' is not the file that was released. Copy it again, and use \
                 another drive if that happens twice"
            )));
        }
        Ok(ListedFile {
            path: place.clone(),
            sha256: released,
            transfer: id.clone(),
        })
    };
    let (mut listed, mut copies) = (Vec::new(), Vec::new());
    let (mut refused, mut first) = (Vec::new(), None);
    for copy in &copied.files {
        match may_go(copy) {
            Ok(file) => {
                copies.push((copy.path.clone(), file.sha256.clone()));
                listed.push(file);
            }
            // Something is wrong with Gantry, and not with this file.
            Err(why) if why.status_code().is_server_error() => return Err(why),
            Err(why) => {
                refused.push(RefusedCopy {
                    path: copy.path.clone(),
                    why: why.to_string(),
                });
                first.get_or_insert(why);
            }
        }
    }
    if let Some(why) = first.filter(|_| listed.is_empty()) {
        return Err(why);
    }
    listed.sort_by(|a, b| a.path.cmp(&b.path));
    let about = AboutImport {
        import: import.id.clone(),
        // The drive leaves the building, and the label of a visitor's import has their name.
        label: match &import.visitor {
            Some(visitor) => format!("Checked at {}", visitor.station),
            None => import.label.clone(),
        },
        classification: import.target_classification.clone(),
        made_at: Utc::now(),
        key_id: state.signing_key.key_id().to_string(),
        files: listed,
    };
    let list = drive_list::sign(&state.signing_key, &about)
        .map_err(|why| ApiError::Internal(format!("The list could not be signed: {why}")))?;
    state.audit_before_handing_over(
        &caller.user.username,
        "drive.list",
        &import.id,
        json!({
            "files": about.files.len(),
            "key_id": about.key_id,
            "label": about.label,
            "refused": refused.len(),
        }),
    )?;
    state.db().note_drive_copies(&import.id, &copies)?;
    ok(ListOfCopies { list, refused })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_copy_goes_to_the_same_folder_under_a_name_that_works_everywhere() {
        let place = |path: &str, name: &str| place_for(path, name);
        assert_eq!(place("a.docm", "a.docx"), "a.docx");
        assert_eq!(
            place("2026/Q3: plans/a.txt", "a.txt"),
            "2026/Q3_ plans/a.txt"
        );
        assert_eq!(place("../../etc/a.txt", "a.txt"), "etc/a.txt");
        assert_eq!(place("_gantry/a.txt", "a.txt"), "_gantry (2)/a.txt");
        for path in ["CON/a.txt", "x\u{202e}y/a.txt", "a\\b/c.txt"] {
            assert!(drive_list::is_safe_path(&place(path, "a.txt")), "{path:?}");
        }
    }

    #[test]
    fn damaged_drive_import_logs_exact_import_id_and_returns_readable_rows() {
        use std::sync::{Arc, Mutex};
        use tracing_subscriber::fmt::MakeWriter;

        #[derive(Clone, Default)]
        struct BufWriter(Arc<Mutex<Vec<u8>>>);
        struct Guard(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Guard {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl<'a> MakeWriter<'a> for BufWriter {
            type Writer = Guard;
            fn make_writer(&'a self) -> Self::Writer {
                Guard(self.0.clone())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let storage = gantry_store::Storage::open(dir.path(), Default::default()).unwrap();
        let engine = gantry_core::GantryEngine::new(storage, gantry_core::EngineConfig::default());
        engine.bootstrap().unwrap();
        let state =
            AppState::new(engine.clone(), false, None, 500).with_runtime_flags(false, false);

        let admin_user: gantry_models::User = serde_json::from_value(json!({
            "username": "boss",
            "name": "boss",
            "classification": "TLP:RED",
            "roles": ["user"],
            "is_admin": true,
            "is_active": true,
            "password_hash": "CANARY-password-hash",
            "email": "boss@example.test",
            "created": Utc::now(),
            "settings": { "classification": "TLP:RED" },
        }))
        .unwrap();
        engine.db().put_user(&admin_user).unwrap();
        let caller = CallerAuth {
            user: admin_user,
            api_key_acls: None,
            is_session_cookie: true,
            session_second_factor: gantry_models::SecondFactor::None,
            key_second_factor: None,
            password_change_due: false,
        };

        let damaged_id = "di-deadbeef12345678";
        let bad_marking_id = "di-baadf00d12345678";
        let healthy_id = "di-0000000000000099";
        for (id, label, marking) in [
            (damaged_id, "Broken", "TLP:CLEAR"),
            (bad_marking_id, "Bad Marking", "NOT_A_MARKING"),
            (healthy_id, "Healthy", "TLP:CLEAR"),
        ] {
            engine
                .db()
                .add_drive_import(&DriveImport {
                    id: id.to_string(),
                    label: label.to_string(),
                    reason: "Test".to_string(),
                    username: "boss".to_string(),
                    policy_name: "external-exchange".to_string(),
                    profile_name: "default".to_string(),
                    source_domain: "Camera".to_string(),
                    target_domain: "Office".to_string(),
                    classification: marking.to_string(),
                    target_classification: "TLP:CLEAR".to_string(),
                    started_at: Utc::now(),
                    copied_at: None,
                    visitor: None,
                })
                .unwrap();
        }
        let conn = rusqlite::Connection::open(dir.path().join("gantry.db")).unwrap();
        conn.execute(
            "UPDATE drive_imports SET data = '{corrupt' WHERE id = ?1",
            [damaged_id],
        )
        .unwrap();

        let logs = BufWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(logs.clone())
            .finish();
        let page = tracing::subscriber::with_default(subscriber, || {
            find_visible_imports(&state, &caller, &[], 0, 50).unwrap()
        });

        assert!(page.incomplete);
        // Neither marking can be read, so nobody is told how many such rows there are.
        assert_eq!(page.unreadable, None);
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].import.id, healthy_id);

        let logged = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        assert!(
            logged.contains(damaged_id),
            "server log must name the exact damaged import ID {damaged_id}, got: {logged}"
        );
        assert!(
            logged.contains(bad_marking_id),
            "server log must name the exact unreadable-marking import ID {bad_marking_id}, got: {logged}"
        );
    }
}
