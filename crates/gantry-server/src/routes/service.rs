use std::collections::BTreeMap;

use axum::extract::{Path, State};
use gantry_models::{is_secret_name, ServiceParam, ServiceSpec, ServiceStage};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::audit_detail::{with_changes, HIDDEN};
use crate::auth::{AdminUser, AuthUser, CallerAuth};
use crate::error::{ApiError, ApiResult};
use crate::request::Json;
use crate::response::{ok, ApiJson};
use crate::state::AppState;
use crate::two_administrators::{agreed, Change};

const REDACTED_VALUE: &str = "[REDACTED]";

/// Redact `ServiceSpec.config` values and hidden/sensitive `submission_params` for non-admin
/// callers (`F-0ac26612e1`, `F-ecab9c10fb`). Administrators see the settings, and that there is a key, but not
/// the key itself.
pub(crate) fn redact_service_spec_for_caller(spec: &mut ServiceSpec, is_admin: bool) {
    if is_admin {
        for (name, value) in &mut spec.config {
            hide_secrets(value, is_key(name));
        }
        for param in &mut spec.submission_params {
            let is_secret = is_key(&param.name);
            let values = [&mut param.value, &mut param.default];
            for value in values.into_iter().chain(&mut param.list) {
                hide_secrets(value, is_secret);
            }
        }
        return;
    }
    for val in spec.config.values_mut() {
        *val = Value::String(REDACTED_VALUE.to_string());
    }
    spec.submission_params.retain(|p| !p.hide);
    for p in &mut spec.submission_params {
        if is_secret_name(&p.name) {
            p.value = Value::String(REDACTED_VALUE.to_string());
            p.default = Value::String(REDACTED_VALUE.to_string());
            p.list.clear();
        }
    }
}

fn is_key(name: &str) -> bool {
    let end = name.to_ascii_lowercase();
    is_secret_name(name) || end.ends_with("key") || end.ends_with("keys")
}

/// Numbers and switches stay, such as `max_tokens`.
fn hide_secrets(value: &mut Value, is_secret: bool) {
    match value {
        Value::String(text) if is_secret && !text.is_empty() => *text = HIDDEN.to_string(),
        Value::Array(items) => {
            for item in items {
                hide_secrets(item, is_secret);
            }
        }
        Value::Object(fields) => {
            for (name, value) in fields {
                hide_secrets(value, is_secret || is_key(name));
            }
        }
        _ => {}
    }
}

/// Put back what is stored where `value` only says that something is hidden. Returns whether there was any.
fn put_back(name: &str, value: &mut Value, stored: Option<&Value>) -> ApiResult<bool> {
    let mut is_any = false;
    match value {
        Value::String(text) if text == HIDDEN => match stored {
            Some(Value::String(stored)) => {
                *text = stored.clone();
                is_any = true;
            }
            _ => {
                return Err(ApiError::BadRequest(format!(
                    "No value is stored for '{name}', so enter one instead of {HIDDEN}"
                )))
            }
        },
        Value::Array(items) => {
            for (index, item) in items.iter_mut().enumerate() {
                is_any |= put_back(name, item, stored.and_then(|it| it.get(index)))?;
            }
        }
        Value::Object(fields) => {
            for (name, value) in fields {
                is_any |= put_back(name, value, stored.and_then(|it| it.get(name)))?;
            }
        }
        _ => {}
    }
    Ok(is_any)
}

/// Every setting that says where a service connects to.
fn places(spec: &ServiceSpec) -> Vec<(String, Value)> {
    fn add(name: &str, value: &Value, out: &mut Vec<(String, Value)>) {
        if is_url_or_host_key(name) || name.to_ascii_lowercase().contains("addr") {
            out.push((name.to_string(), value.clone()));
        } else if let Value::Object(fields) = value {
            for (name, value) in fields {
                add(name, value, out);
            }
        } else if let Value::Array(items) = value {
            for item in items {
                add("", item, out);
            }
        }
    }
    let mut out = Vec::new();
    for (name, value) in &spec.config {
        add(name, value, &mut out);
    }
    for param in &spec.submission_params {
        add(&param.name, &param.value, &mut out);
        add(&param.name, &param.default, &mut out);
    }
    out
}

fn is_url_or_host_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("url")
        || lower.contains("uri")
        || lower.contains("endpoint")
        || lower.contains("webhook")
        || lower.contains("proxy")
        || lower == "host"
        || lower.ends_with("_host")
        || lower.ends_with(".host")
}

fn validate_config_value_ssrf(key: &str, val: &Value) -> ApiResult<()> {
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed == REDACTED_VALUE {
                return Ok(());
            }
            let lower = trimmed.to_ascii_lowercase();
            if lower.starts_with("http://") || lower.starts_with("https://") {
                gantry_core::validate_sink_url(trimmed)?;
            } else if is_url_or_host_key(key) {
                if lower.contains("://") {
                    return Err(ApiError::BadRequest(format!(
                        "Service config '{key}' must use http:// or https:// scheme"
                    )));
                }
                if trimmed
                    .bytes()
                    .any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
                    || trimmed.contains('\\')
                    || trimmed.contains('@')
                {
                    return Err(ApiError::BadRequest(format!(
                        "Service config '{key}' contains forbidden host characters"
                    )));
                }
                let synthetic = if trimmed.contains(':') && !trimmed.starts_with('[') {
                    // Could be `host:port` or raw IPv6
                    if trimmed.matches(':').count() == 1 {
                        format!("http://{trimmed}")
                    } else {
                        format!("http://[{trimmed}]")
                    }
                } else {
                    format!("http://{trimmed}")
                };
                gantry_core::validate_sink_url(&synthetic)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                validate_config_value_ssrf(key, item)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for (k, v) in map {
                validate_config_value_ssrf(k, v)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn validate_setting(service: &str, key: &str, value: &Value) -> ApiResult<()> {
    if service != "IcapMultiAv" || key != "endpoints" {
        return validate_config_value_ssrf(key, value);
    }
    // These are ICAP servers, for example `one=icap://10.0.0.10:1344/scan`.
    match value {
        Value::Null => Ok(()),
        Value::String(list) if list.trim().is_empty() => Ok(()),
        Value::String(list) => gantry_services::parse_icap_av_endpoints(list)
            .map(drop)
            .map_err(|err| ApiError::BadRequest(format!("'endpoints' cannot be used: {err}"))),
        _ => Err(ApiError::BadRequest(
            "'endpoints' has to be text, with a comma between the addresses".to_string(),
        )),
    }
}

/// `GET /api/v4/service/all`
pub async fn list_services(
    State(state): State<AppState>,
    caller: CallerAuth,
) -> ApiResult<ApiJson<Vec<ServiceSpec>>> {
    let is_admin = caller.is_effective_admin();
    let mut services = state.engine.registry().list_specs()?;
    for svc in &mut services {
        redact_service_spec_for_caller(svc, is_admin);
    }
    ok(services)
}

/// `GET /api/v4/service/constants`
pub async fn service_constants(AuthUser(_user): AuthUser) -> ApiResult<ApiJson<Value>> {
    let stages: Vec<&str> = ServiceStage::ALL.iter().map(ServiceStage::as_str).collect();
    ok(json!({
        "stages": stages,
        "categories": [
            "Antivirus",
            "Dynamic Analysis",
            "External",
            "Extraction",
            "Filtering",
            "Internet Connected",
            "Networking",
            "Static Analysis",
        ],
        "accepted_formats": [
            ".*",
            "archive/.*",
            "code/.*",
            "document/.*",
            "executable/.*",
            "image/.*",
            "network/.*",
            "text/.*",
        ],
    }))
}

/// `GET /api/v4/service/{name}`
pub async fn get_service(
    State(state): State<AppState>,
    caller: CallerAuth,
    Path(name): Path<String>,
) -> ApiResult<ApiJson<ServiceSpec>> {
    let mut svc = state
        .engine
        .registry()
        .get_spec(&name)?
        .ok_or_else(|| ApiError::NotFound(format!("Service '{name}' not found")))?;
    redact_service_spec_for_caller(&mut svc, caller.is_effective_admin());
    ok(svc)
}

#[derive(Debug, Deserialize, Default)]
pub struct ServicePatch {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub timeout: Option<u64>,
    #[serde(default)]
    pub accepts: Option<String>,
    #[serde(default)]
    pub rejects: Option<String>,
    #[serde(default)]
    pub disable_cache: Option<bool>,
    #[serde(default)]
    pub default_result_classification: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub stage: Option<ServiceStage>,
    #[serde(default)]
    pub config: Option<BTreeMap<String, Value>>,
    #[serde(default)]
    pub submission_params: Option<Vec<ServiceParam>>,
}

/// The dispatcher treats a pattern it cannot compile as "no match", which would silently turn a
/// scanner off (`accepts`) or drop an exclusion (`rejects`).
fn ensure_valid_regex(field: &str, pattern: &str) -> ApiResult<()> {
    regex::Regex::new(pattern)
        .map(|_| ())
        .map_err(|e| ApiError::BadRequest(format!("Invalid '{field}' regex: {e}")))
}

/// `PUT /api/v4/service/{name}`
pub async fn update_service(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(name): Path<String>,
    Json(patch): Json<ServicePatch>,
) -> ApiResult<ApiJson<Value>> {
    let mut spec = state
        .engine
        .registry()
        .get_spec(&name)?
        .ok_or_else(|| ApiError::NotFound(format!("Service '{name}' not found")))?;
    let before = spec.clone();

    if let Some(enabled) = patch.enabled {
        spec.enabled = enabled;
    }
    if let Some(timeout) = patch.timeout {
        if timeout == 0 {
            return Err(ApiError::BadRequest(
                "Service timeout must be greater than 0".to_string(),
            ));
        }
        spec.timeout = timeout;
    }
    if let Some(accepts) = patch.accepts {
        let trimmed = accepts.trim();
        if trimmed.is_empty() {
            return Err(ApiError::BadRequest(
                "Service 'accepts' regex cannot be empty".to_string(),
            ));
        }
        ensure_valid_regex("accepts", trimmed)?;
        spec.accepts = trimmed.to_string();
    }
    if let Some(rejects) = patch.rejects {
        let trimmed = rejects.trim();
        ensure_valid_regex("rejects", trimmed)?;
        spec.rejects = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
    }
    if let Some(disable_cache) = patch.disable_cache {
        spec.disable_cache = disable_cache;
    }
    if let Some(c12n) = patch.default_result_classification {
        let norm = state.markings().normalize_classification(&c12n, true)?;
        spec.default_result_classification = norm;
    }
    if let Some(desc) = patch.description {
        spec.description = desc;
    }
    if let Some(cat) = patch.category {
        spec.category = cat;
    }
    if let Some(stage) = patch.stage {
        spec.stage = stage;
    }
    let mut keeps_a_secret = false;
    if let Some(mut config) = patch.config {
        for (name, value) in &mut config {
            keeps_a_secret |= put_back(name, value, before.config.get(name))?;
        }
        for (k, v) in &config {
            validate_setting(&spec.name, k, v)?;
        }
        spec.config = config;
    }
    if let Some(mut params) = patch.submission_params {
        for param in &mut params {
            let mut stored = before.submission_params.iter();
            let stored = stored.find(|it| it.name == param.name);
            let name = param.name.clone();
            keeps_a_secret |= put_back(&name, &mut param.value, stored.map(|it| &it.value))?;
            keeps_a_secret |= put_back(&name, &mut param.default, stored.map(|it| &it.default))?;
            for (index, value) in param.list.iter_mut().enumerate() {
                let stored = stored.and_then(|it| it.list.get(index));
                keeps_a_secret |= put_back(&name, value, stored)?;
            }
        }
        for p in &params {
            validate_setting(&spec.name, &p.name, &p.value)?;
            validate_setting(&spec.name, &p.name, &p.default)?;
        }
        spec.submission_params = params;
    }

    // Else somebody could send a key that they cannot see to a server of their own.
    if keeps_a_secret && places(&spec) != places(&before) {
        return Err(ApiError::BadRequest(
            "Enter the key again, because the address leads to another server".to_string(),
        ));
    }

    let detail = with_changes(json!({ "enabled": spec.enabled }), Some(&before), &spec);
    let change = Change::new("service.update", &name, json!(spec)).with_secrets(is_secret);
    let now = {
        let (state, name) = (state.clone(), name.clone());
        move || Ok(json!(state.engine.registry().get_spec(&name)?))
    };
    let work = {
        let (state, admin) = (state.clone(), admin.clone());
        async move {
            // It may have run in the meantime.
            if let Some(now) = state.engine.registry().get_spec(&name)? {
                spec.stats = now.stats;
            }
            state.engine.registry().update_service_spec(spec)?;
            let _ = state.db().append_audit_log(
                &admin.username,
                "service.update",
                &name,
                "success",
                detail,
            );
            ok(json!({ "success": true }))
        }
    };
    agreed(&state, &admin, now, |_| Ok(Some(change)), work).await
}

/// Whether a setting of a service is a key. Each service has names of its own.
fn is_secret(field: &str) -> bool {
    let is_setting = field.starts_with("config.") || field.starts_with("submission_params.");
    let name = field.to_ascii_lowercase();
    is_setting
        && ["secret", "password", "token", "key", "credential"]
            .iter()
            .any(|word| name.contains(word))
}
