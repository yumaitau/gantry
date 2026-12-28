//! Vulnerability data for servers that cannot ask OSV.dev: administrators bring in the ZIP files that
//! OSV publishes.

use std::io::ErrorKind;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::Extension;
use chrono::Utc;
use futures::StreamExt;
use gantry_services::advisories::{Advisories, AdvisorySet};
use serde_json::{json, Value};
use tokio::io::{AsyncSeekExt, AsyncWriteExt};

use crate::auth::{AdminUser, AuthUser};
use crate::error::{ApiError, ApiResult};
use crate::request::StillAllowed;
use crate::response::{ok, ApiJson};
use crate::state::AppState;

/// The file for npm, by far the largest, has 230 MB at the end of 2026.
const MAX_ZIP_BYTES: u64 = 2 << 30;

/// Where the data is, below the data folder.
pub fn data_in(data_dir: &std::path::Path) -> Advisories {
    Advisories::new(data_dir.join("advisories"))
}

fn shown(set: &AdvisorySet) -> Value {
    let mut shown = json!(set);
    shown["is_old"] = set.is_old(Utc::now()).into();
    shown
}

/// `GET /api/v4/advisories`: what vulnerability data there is, and how old it is.
pub async fn list(State(state): State<AppState>, _: AuthUser) -> ApiResult<ApiJson<Vec<Value>>> {
    let data = data_in(&state.data_dir());
    let sets = in_background(move || {
        let sets = data.sets().into_iter();
        Ok(sets
            .map(|(ecosystem, name, set)| match set {
                Ok(set) => shown(&set),
                Err(err) => {
                    tracing::warn!("the vulnerability data for {name} cannot be read: {err:#}");
                    json!({ "ecosystem": ecosystem, "name": name, "problem": "This data is damaged. Import it again. Until then, profiles that do not allow vulnerabilities hold files with such packages." })
                }
            })
            .collect())
    })
    .await?;
    ok(sets)
}

/// `POST /api/v4/advisories`: take in a ZIP file, which is the body.
pub async fn import(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    allowed: Option<Extension<StillAllowed>>,
    body: Body,
) -> ApiResult<ApiJson<Value>> {
    // Next to the data and not in the folder for temporary files, which can be small.
    let file = tempfile::tempfile_in(state.data_dir()).map_err(not_stored)?;
    let mut file = tokio::fs::File::from_std(file);
    let mut parts = body.into_data_stream();
    let mut size = 0;
    while let Some(part) = parts.next().await {
        let part = part.map_err(|_| ApiError::BadRequest("The upload broke off".to_string()))?;
        size += part.len() as u64;
        if size > MAX_ZIP_BYTES {
            return Err(ApiError::PayloadTooLarge(
                "The file has more than 2 GB".to_string(),
            ));
        }
        file.write_all(&part).await.map_err(not_stored)?;
    }
    file.flush().await.map_err(not_stored)?;
    file.rewind().await.map_err(not_stored)?;
    let file = file.into_std().await;
    // Large files take a while.
    StillAllowed::ensure(allowed.map(|Extension(allowed)| allowed))?;

    // Goes on, and gets into the audit log, also if the browser does not wait for the answer.
    let set = in_background(move || {
        let by = &admin.username;
        match data_in(&state.data_dir()).import(file, by) {
            Ok(set) => {
                let detail = json!(set);
                log(
                    &state,
                    by,
                    "advisories.import",
                    &set.ecosystem,
                    "success",
                    detail,
                );
                Ok(set)
            }
            Err(err) => {
                let detail = json!({ "problem": format!("{err:#}"), "bytes": size });
                log(&state, by, "advisories.import", "", "failure", detail);
                Err(explained(&err))
            }
        }
    })
    .await?;
    ok(shown(&set))
}

/// Whether it is the fault of the file, or of this server.
fn explained(err: &anyhow::Error) -> ApiError {
    let is_ours = err.chain().any(|cause| {
        cause.is::<rusqlite::Error>()
            || cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
                !matches!(
                    io.kind(),
                    ErrorKind::InvalidData | ErrorKind::InvalidInput | ErrorKind::UnexpectedEof
                )
            })
    });
    if is_ours {
        not_stored(err)
    } else {
        ApiError::BadRequest(format!("Nothing was imported: {err:#}"))
    }
}

fn not_stored(err: impl std::fmt::Display) -> ApiError {
    tracing::error!("vulnerability data could not be stored: {err:#}");
    ApiError::Internal(
        "Nothing was imported, because the server could not store it. Its log says why".to_string(),
    )
}

/// `DELETE /api/v4/advisories/{ecosystem}`
pub async fn remove(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(ecosystem): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let data = data_in(&state.data_dir());
    let which = ecosystem.clone();
    let was_there = in_background(move || {
        data.remove(&which)
            .map_err(|err| ApiError::Internal(err.to_string()))
    })
    .await?;
    if !was_there {
        return Err(ApiError::NotFound(
            "There is no vulnerability data with this name".to_string(),
        ));
    }
    log(
        &state,
        &admin.username,
        "advisories.remove",
        &ecosystem,
        "success",
        json!({}),
    );
    ok(json!({ "removed": ecosystem }))
}

async fn in_background<T: Send + 'static>(
    work: impl FnOnce() -> ApiResult<T> + Send + 'static,
) -> ApiResult<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|err| ApiError::Internal(err.to_string()))?
}

fn log(state: &AppState, who: &str, action: &str, target: &str, outcome: &str, detail: Value) {
    let _ = state
        .db()
        .append_audit_log(who, action, target, outcome, detail);
}
