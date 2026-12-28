//! The changes that wait for a second administrator.

use axum::extract::{Path, State};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{AdminUser, CallerAuth};
use crate::error::{ApiError, ApiResult};
use crate::request::Json;
use crate::response::{ok, ApiJson};
use crate::state::AppState;
use crate::two_administrators::{approve, refuse, waiting};

/// `GET /api/v4/change`
pub async fn list(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
) -> ApiResult<ApiJson<Value>> {
    let items = waiting(&state, &admin);
    let for_me = items.iter().filter(|it| it.by != admin.username).count();
    ok(json!({ "is_on": state.two_administrators, "for_me": for_me, "items": items }))
}

#[derive(Debug, Deserialize)]
pub struct Decision {
    approve: bool,
}

/// `POST /api/v4/change/{id}`: approve a change, which makes it, or refuse it.
pub async fn decide(
    State(state): State<AppState>,
    caller: CallerAuth,
    AdminUser(admin): AdminUser,
    Path(id): Path<String>,
    Json(decision): Json<Decision>,
) -> ApiResult<ApiJson<Value>> {
    // A person has to look at it, and not a program with a key.
    if caller.is_api_key() {
        return Err(ApiError::Forbidden(
            "Sign in to approve or refuse a change. An API key cannot do that".to_string(),
        ));
    }
    let mut for_you = None;
    if decision.approve {
        for_you = approve(&state, &admin, &id).await?;
    } else {
        refuse(&state, &admin, &id)?;
    }
    ok(json!({ "success": true, "for_you": for_you }))
}
