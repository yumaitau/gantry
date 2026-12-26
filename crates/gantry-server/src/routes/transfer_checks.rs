//! Checks of files that can take minutes, for whoever sent one and does not want to hold a request
//! open for that long. Many proxies cut such a request off after 60 seconds.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use axum::body::to_bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::auth::CallerAuth;
use crate::error::{ApiError, ApiResult};
use crate::response::{ok, ApiJson};
use crate::state::AppState;

/// How long the result can be asked for. The transfer itself stays in the list of transfers.
const KEPT: Duration = Duration::from_secs(3600);
/// The files of all of these are in memory.
const MOST_AT_ONCE: usize = 8;
const MOST_FOR_ALL: usize = 32;

struct Check {
    owner: String,
    filename: String,
    started_at: DateTime<Utc>,
    /// When it was done, its status, and what the request would have answered.
    done: Option<(Instant, u16, Value)>,
}

impl Check {
    fn describe(&self, id: &str) -> Value {
        json!({
            "id": id,
            "filename": self.filename,
            "started_at": self.started_at,
            "state": match self.done {
                None => "running",
                Some((_, 200, _)) => "done",
                Some(_) => "failed",
            },
        })
    }
}

#[derive(Clone, Default)]
pub struct TransferChecks(Arc<Mutex<HashMap<String, Check>>>);

impl TransferChecks {
    fn all(&self) -> MutexGuard<'_, HashMap<String, Check>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Note a new check, and return its ID.
    pub(super) fn start(&self, owner: &str, filename: &str) -> ApiResult<String> {
        let mut all = self.all();
        all.retain(|_, check| match check.done {
            Some((at, ..)) => at.elapsed() < KEPT,
            None => true,
        });
        let running = || all.values().filter(|check| check.done.is_none());
        let own = running().filter(|check| check.owner == owner).count();
        if own >= MOST_AT_ONCE || running().count() >= MOST_FOR_ALL {
            return Err(ApiError::TooManyRequests(
                "Too many files are being checked. Wait until one of them is done.".to_string(),
            ));
        }
        let id = format!("check-{}", Uuid::new_v4().simple());
        let check = Check {
            owner: owner.to_string(),
            filename: filename.to_string(),
            started_at: Utc::now(),
            done: None,
        };
        all.insert(id.clone(), check);
        Ok(id)
    }

    pub(super) async fn finish(&self, id: &str, reply: Response) {
        let status = reply.status().as_u16();
        let body = to_bytes(reply.into_body(), 16 << 20).await;
        let reply = body
            .ok()
            .and_then(|body| serde_json::from_slice(&body).ok())
            .unwrap_or(Value::Null);
        if let Some(check) = self.all().get_mut(id) {
            check.done = Some((Instant::now(), status, reply));
        }
    }
}

/// Whether the sender asks for an answer before the file is checked (RFC 7240).
pub(super) fn answers_at_once(headers: &HeaderMap) -> bool {
    let preferences = headers.get_all("prefer").iter();
    preferences
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split([',', ';']))
        .any(|wish| wish.trim().eq_ignore_ascii_case("respond-async"))
}

/// `GET /api/v4/transfer/checks`: the files that the caller sent and that are being checked, or were
/// in the last hour. The newest comes first.
pub async fn list(State(state): State<AppState>, caller: CallerAuth) -> ApiResult<ApiJson<Value>> {
    let all = state.transfer_checks.all();
    let own = all
        .iter()
        .filter(|(_, check)| check.owner == caller.user.username);
    let mut own: Vec<_> = own.collect();
    own.sort_by_key(|(_, check)| std::cmp::Reverse(check.started_at));
    let items: Vec<Value> = own.iter().map(|(id, check)| check.describe(id)).collect();
    ok(json!({ "items": items }))
}

/// `GET /api/v4/transfer/checks/{id}`: whether the check is done, and then its result.
pub async fn get(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<Value>> {
    let all = state.transfer_checks.all();
    let own = all
        .get(&id)
        .filter(|check| check.owner == caller.user.username);
    let check = own.ok_or_else(|| ApiError::NotFound("No such check".to_string()))?;
    let mut found = check.describe(&id);
    if let Some((_, status, reply)) = &check.done {
        found["status_code"] = json!(status);
        let is_done = *status == StatusCode::OK.as_u16();
        let key = if is_done { "result" } else { "error" };
        found[key] = reply[if is_done {
            "api_response"
        } else {
            "api_error_message"
        }]
        .clone();
    }
    ok(found)
}
