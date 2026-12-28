//! Vulnerability data for servers that cannot ask OSV.dev: administrators bring in the ZIP files that
//! OSV publishes.

use axum::body::Body;
use axum::extract::{Path, State};
use chrono::Utc;
use futures::StreamExt;
use gantry_services::advisories::{Advisories, AdvisorySet};
use serde_json::{json, Value};
use tokio::io::{AsyncSeekExt, AsyncWriteExt};

use crate::auth::{AdminUser, AuthUser};
use crate::error::{ApiError, ApiResult};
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
                    json!({ "ecosystem": ecosystem, "name": name, "problem": "It cannot be read. Import it again." })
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
    body: Body,
) -> ApiResult<ApiJson<Value>> {
    let broken = |err: std::io::Error| ApiError::Internal(format!("could not store it: {err}"));
    // Next to the data and not in the folder for temporary files, which can be small.
    let file = tempfile::tempfile_in(state.data_dir()).map_err(broken)?;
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
        file.write_all(&part).await.map_err(broken)?;
    }
    file.flush().await.map_err(broken)?;
    file.rewind().await.map_err(broken)?;
    let file = file.into_std().await;

    let data = data_in(&state.data_dir());
    let by = admin.username.clone();
    let imported = tokio::task::spawn_blocking(move || data.import(file, &by))
        .await
        .map_err(|err| ApiError::Internal(err.to_string()))?;
    let result = match imported {
        Ok(set) => {
            log(
                &state,
                &admin.username,
                "advisories.import",
                &set.ecosystem,
                "success",
                json!(set),
            );
            Ok(set)
        }
        Err(err) => {
            let problem = format!("{err:#}");
            let detail = json!({ "problem": problem, "bytes": size });
            log(
                &state,
                &admin.username,
                "advisories.import",
                "",
                "failure",
                detail,
            );
            Err(ApiError::BadRequest(format!(
                "Nothing was imported: {problem}"
            )))
        }
    };
    ok(shown(&result?))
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
