//! Stations: computers at which people without an account, such as visitors at a gate, check the drives
//! that they bring. An administrator sets one up and opens a link on its computer. After that, the
//! computer can do what a visitor needs, and nothing else.

use axum::extract::{Path, State};
use axum::http::header::SET_COOKIE;
use axum::http::{HeaderMap, HeaderValue, Method};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Duration, Utc};
use gantry_models::{
    DriveCounts, DriveImport, Station, TransferQuarantineItem, User, UserSettings, Visitor,
    STATION_PREFIX,
};
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::auth::{AdminUser, CallerAuth, SESSION_COOKIE_NAME};
use crate::enterprise_auth::qr_code_rows;
use crate::error::{ApiError, ApiResult};
use crate::partner_stops::{note_turned_away, stop_of};
use crate::policies;
use crate::request::Json;
use crate::response::{ok, ApiJson};
use crate::routes::auth::{attach_no_store_headers, request_is_https, MaybeClientIp};
use crate::routes::drives::{new_import_id, text, ImportInShort};
use crate::state::AppState;
use gantry_store::SecondFactor;
use gantry_store::StoreResult;

/// A role that no account can have.
const ROLE_STATION: &str = "station";
/// How long the link of a new station works.
const LINK_HOURS: i64 = 24;
/// Browsers keep a cookie for this long at most.
const OPEN_DAYS: i64 = 400;
const MOST_STATIONS: usize = 500;

/// Whether a station may send this request. Everything that is not here is refused.
pub(crate) fn may_send(method: &Method, path: &str) -> bool {
    let path = path.trim_end_matches('/');
    let parts: Vec<&str> = path
        .strip_prefix("/api/v4/")
        .unwrap_or_default()
        .split('/')
        .collect();
    match (method, &parts[..]) {
        (&Method::GET, ["user", "whoami"] | ["station", "this"]) => true,
        (&Method::POST, ["station", "visit"] | ["station", "visit", "over"]) => true,
        // `public-key` is not an import, and nobody at a station needs it.
        (&Method::GET, ["drive", id]) => id.starts_with("di-"),
        (&Method::POST, ["drive", id, "files" | "list"]) => id.starts_with("di-"),
        (&Method::POST, ["transfer", "submit"]) => true,
        (&Method::GET, ["transfer", "checks", _]) => true,
        (&Method::GET, ["transfer", "quarantine", _, "download"]) => true,
        _ => false,
    }
}

/// Who a request from the computer of a station comes from. Not an account: it has no password, no
/// keys, and nothing to change.
pub(crate) fn as_user(station: &Station, clearance: &str) -> User {
    User {
        username: station.username(),
        name: station.name.clone(),
        email: None,
        classification: clearance.to_string(),
        roles: vec![ROLE_STATION.to_string()],
        is_admin: false,
        is_active: true,
        password_hash: String::new(),
        api_keys: Default::default(),
        settings: UserSettings {
            classification: clearance.to_string(),
            ..UserSettings::default()
        },
        groups: Vec::new(),
        created: station.created_at,
        last_login: None,
    }
}

/// The station that the caller is, if they are one.
pub(crate) fn station_of(state: &AppState, caller: &CallerAuth) -> ApiResult<Option<Station>> {
    let Some(id) = caller.user.username.strip_prefix(STATION_PREFIX) else {
        return Ok(None);
    };
    // One that was removed a moment ago does not become an ordinary person.
    let gone = || ApiError::Unauthorized("This station was removed".to_string());
    Ok(Some(state.db().get_station(id)?.ok_or_else(gone)?))
}

/// For how long a visit can last.
const VISIT_HOURS: i64 = 12;

/// The import of the visitor who is at the station now. All visitors use the same session, so a station
/// sees nothing but this, whatever number somebody has from the receipt of another one.
pub(crate) fn visit_now(state: &AppState, station: &Station) -> ApiResult<Option<DriveImport>> {
    let Some(id) = state.db().station_visit(&station.id)? else {
        return Ok(None);
    };
    let import = state.db().get_drive_import(&id)?;
    let is_now = |import: &DriveImport| {
        import.username == station.username()
            && Utc::now() - import.started_at < Duration::hours(VISIT_HOURS)
    };
    Ok(import.filter(is_now))
}

/// Refuse a visitor from a partner that somebody has stopped, also in the middle of their visit.
pub(crate) fn ensure_visitor_not_stopped(
    state: &AppState,
    station: &Station,
    visitor: &Visitor,
) -> ApiResult<()> {
    let Some(stop) = stop_of(state.db(), [visitor.organisation.as_str()])? else {
        return Ok(());
    };
    note_turned_away(
        state.db(),
        &station.username(),
        &stop,
        "a visitor at a station",
    )?;
    // The visitor reads this, and need not learn why.
    Err(ApiError::Forbidden(
        "This station cannot take your files now. Ask whom you visit".to_string(),
    ))
}

/// Key in `gatekeeper_summary` for the visit that a transfer belongs to. Those from before version 0.1.3 have none.
pub(crate) const VISIT: &str = "visit";

/// The visit that a transfer of a station belongs to.
pub(crate) fn visit_of(
    state: &AppState,
    item: &TransferQuarantineItem,
) -> StoreResult<Option<DriveImport>> {
    match item.gatekeeper_summary[VISIT].as_str() {
        Some(id) => state.db().get_drive_import(id),
        None => match state.db().drive_import_with(&item.id)? {
            Some(listed) => Ok(Some(listed)),
            None => (state.db()).drive_import_at(&item.submitter, item.created_at),
        },
    }
}

/// Whether a transfer is of the visitor who is at the station now, if the caller is a station.
pub(crate) fn is_of_visit(
    state: &AppState,
    caller: &CallerAuth,
    item: &TransferQuarantineItem,
) -> ApiResult<bool> {
    let Some(station) = station_of(state, caller)? else {
        return Ok(true);
    };
    let visit = visit_now(state, &station)?;
    // Its time is when it was checked, and that can be after the next visitor has come.
    let theirs = visit_of(state, item)?;
    Ok(item.submitter == station.username()
        && visit.is_some_and(|visit| theirs.is_some_and(|it| it.id == visit.id)))
}

fn this_station(state: &AppState, caller: &CallerAuth) -> ApiResult<Station> {
    station_of(state, caller)?
        .ok_or_else(|| ApiError::Forbidden("Only a station can do this".to_string()))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StationSettings {
    pub name: String,
    #[serde(default)]
    pub greeting: String,
    #[serde(default)]
    pub goodbye: String,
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

impl StationSettings {
    /// What they mean, with the names as Gantry writes them.
    fn read(self, state: &AppState, admin: &User) -> ApiResult<Station> {
        let policy =
            policies::directional_policy(state.db(), &self.policy.trim().to_ascii_lowercase())?;
        let given = |value: &Option<String>| {
            let value = value.as_deref().map(str::trim).unwrap_or_default();
            Some(value.to_string()).filter(|value| !value.is_empty())
        };
        let profile = given(&self.profile).unwrap_or_else(|| "default".to_string());
        let profile = policies::gatekeeper_profile(state.db(), &profile.to_ascii_lowercase())?;
        let classification = given(&self.classification);
        let classification = state.declared_classification(admin, classification.as_deref())?;
        let target_classification = match given(&self.target_classification) {
            Some(marking) => state.normalize_and_check_classification(admin, Some(&marking))?,
            None => classification.clone(),
        };
        let line = |name: &str, value: &str| match value.trim() {
            "" => Ok(String::new()),
            value => text(name, value),
        };
        let domain = |name: &str, value: &Option<String>, usual: &str| match given(value) {
            Some(value) => text(name, &value),
            None => Ok(usual.to_string()),
        };
        Ok(Station {
            id: String::new(),
            name: text("name", &self.name)?,
            greeting: line("greeting", &self.greeting)?,
            goodbye: line("goodbye", &self.goodbye)?,
            source_domain: domain("source_domain", &self.source_domain, &policy.source_domain)?,
            target_domain: domain("target_domain", &self.target_domain, &policy.target_domain)?,
            policy_name: policy.name,
            profile_name: profile.name,
            classification,
            target_classification,
            created_by: admin.username.clone(),
            created_at: Utc::now(),
        })
    }
}

/// An ID that says which station it is, such as `main-gate`.
fn id_from(name: &str) -> String {
    let letters = name.chars().map(|c| match c.is_ascii_alphanumeric() {
        true => c.to_ascii_lowercase(),
        false => '-',
    });
    let letters: String = letters.collect();
    let words: Vec<&str> = letters.split('-').filter(|word| !word.is_empty()).collect();
    let id: String = words.join("-").chars().take(40).collect();
    match id.trim_end_matches('-') {
        "" => "station".to_string(),
        id => id.to_string(),
    }
}

/// A station with what its computer does, for administrators.
#[derive(Debug, Serialize)]
pub struct StationInUse {
    #[serde(flatten)]
    pub station: Station,
    /// Whether a computer is signed in as this station.
    pub is_open: bool,
    pub last_used_at: Option<DateTime<Utc>>,
    /// Until when a link that nobody opened yet works.
    pub link_expires_at: Option<DateTime<Utc>>,
}

/// `GET /api/v4/station`
pub async fn list(
    State(state): State<AppState>,
    AdminUser(_): AdminUser,
) -> ApiResult<ApiJson<Vec<StationInUse>>> {
    let all = state.db().stations()?.into_iter();
    let all = all.map(|(station, used)| StationInUse {
        station,
        is_open: used.is_open,
        last_used_at: used.last_used_at,
        link_expires_at: used.link_expires_at,
    });
    ok(all.collect())
}

/// A station with the code for its computer, which is shown once.
#[derive(Debug, Serialize)]
pub struct StationWithCode {
    pub station: Station,
    /// What comes after `/station#` in the link.
    pub code: String,
    pub expires_at: DateTime<Utc>,
}

fn with_new_code(state: &AppState, station: Station) -> ApiResult<Response> {
    let mut bytes = [0u8; 24];
    rand::rng().fill_bytes(&mut bytes);
    let code = hex::encode(bytes);
    let expires_at = Utc::now() + Duration::hours(LINK_HOURS);
    state
        .db()
        .put_station_code(&station.id, &code, expires_at)?;
    let mut reply = ApiJson::ok(StationWithCode {
        station,
        code,
        expires_at,
    })
    .into_response();
    attach_no_store_headers(&mut reply);
    Ok(reply)
}

fn needs_sign_in(state: &AppState) -> ApiResult<()> {
    match state.no_auth {
        true => Err(ApiError::Conflict(
            "Gantry runs without sign-in, so everybody can do everything at every computer. Turn \
             sign-in on to use stations"
                .to_string(),
        )),
        false => Ok(()),
    }
}

/// Two stations with one name could be taken for each other.
fn is_free(state: &AppState, station: &Station) -> ApiResult<()> {
    let name = station.name.to_lowercase();
    let is_other = |other: &Station| other.id != station.id && other.name.to_lowercase() == name;
    match state
        .db()
        .stations()?
        .iter()
        .any(|(other, _)| is_other(other))
    {
        true => Err(ApiError::Conflict(format!(
            "There is a station called \"{}\" already",
            station.name
        ))),
        false => Ok(()),
    }
}

/// `POST /api/v4/station`: set up a station, and get the code for its computer.
pub async fn create(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Json(settings): Json<StationSettings>,
) -> ApiResult<Response> {
    needs_sign_in(&state)?;
    let mut station = settings.read(&state, &admin)?;
    if state.db().stations()?.len() >= MOST_STATIONS {
        let reason = format!("There can be up to {MOST_STATIONS} stations");
        return Err(ApiError::Conflict(reason));
    }
    is_free(&state, &station)?;
    let wanted = id_from(&station.name);
    let ids = (2..).map(|n| format!("{wanted}-{n}"));
    for id in std::iter::once(wanted.clone()).chain(ids) {
        station.id = id;
        if state.db().add_station(&station)? {
            break;
        }
    }
    state.db().append_audit_log(
        &admin.username,
        "station.create",
        &station.id,
        "success",
        serde_json::to_value(&station)?,
    )?;
    with_new_code(&state, station)
}

fn known(state: &AppState, id: &str) -> ApiResult<Station> {
    let missing = || ApiError::NotFound(format!("Station '{}' not found", id.trim()));
    state.db().get_station(id.trim())?.ok_or_else(missing)
}

/// `PUT /api/v4/station/{id}`: change what a station does, from the next visitor on.
pub async fn change(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<String>,
    Json(settings): Json<StationSettings>,
) -> ApiResult<ApiJson<Station>> {
    let before = known(&state, &id)?;
    let station = Station {
        id: before.id.clone(),
        created_by: before.created_by.clone(),
        created_at: before.created_at,
        ..settings.read(&state, &admin)?
    };
    is_free(&state, &station)?;
    state.db().append_audit_log(
        &admin.username,
        "station.change",
        &station.id,
        "success",
        json!({ "before": before, "after": station }),
    )?;
    state.db().change_station(&station)?;
    ok(station)
}

/// `POST /api/v4/station/{id}/link`: get a new code, for another computer. The one that is the station
/// now goes on until the code is used.
pub async fn link(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<String>,
) -> ApiResult<Response> {
    needs_sign_in(&state)?;
    let station = known(&state, &id)?;
    state.db().append_audit_log(
        &admin.username,
        "station.link",
        &station.id,
        "success",
        json!({}),
    )?;
    with_new_code(&state, station)
}

/// `DELETE /api/v4/station/{id}`: sign its computer out, and forget the station. The record of its
/// visitors stays.
pub async fn delete(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<String>,
) -> ApiResult<ApiJson<serde_json::Value>> {
    let station = known(&state, &id)?;
    state.db().append_audit_log(
        &admin.username,
        "station.delete",
        &station.id,
        "success",
        serde_json::to_value(&station)?,
    )?;
    state.db().delete_station(&station)?;
    ok(json!({ "success": true }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Code {
    pub code: String,
}

/// `POST /api/v4/station/open`: make this computer the station that the code is for. Whatever computer
/// was it before is signed out.
pub async fn open(
    State(state): State<AppState>,
    MaybeClientIp(client): MaybeClientIp,
    headers: HeaderMap,
    Json(Code { code }): Json<Code>,
) -> ApiResult<Response> {
    needs_sign_in(&state)?;
    let from = client.map_or_else(|| "local".to_string(), |client| client.rate_key());
    if !state.try_consume_login_attempt(&format!("station:{from}"), 60) {
        let reason = "Too many attempts. Wait a few minutes".to_string();
        return Err(ApiError::TooManyRequests(reason));
    }
    let address = json!({ "client_ip": client.map(|client| client.0) });
    let Some(station) = state.db().use_station_code(code.trim())? else {
        state
            .db()
            .append_audit_log("station", "station.open", "", "failure", address)?;
        return Err(ApiError::Unauthorized(
            "This link was used before, or is too old. Ask an administrator for a new one"
                .to_string(),
        ));
    };
    let username = station.username();
    state
        .db()
        .append_audit_log(&username, "station.open", &station.id, "success", address)?;
    state.db().delete_user_sessions(&username)?;
    let seconds = OPEN_DAYS * 24 * 60 * 60;
    let session = state
        .db()
        .create_session_with(&username, seconds, SecondFactor::None)?;
    let mut reply = ApiJson::ok(json!({ "name": station.name })).into_response();
    attach_no_store_headers(&mut reply);
    let secure = match request_is_https(&headers, &state) {
        true => "; Secure",
        false => "",
    };
    let cookie = format!(
        "{SESSION_COOKIE_NAME}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={seconds}{secure}",
        session.token
    );
    let cookie = HeaderValue::from_str(&cookie);
    let cookie = cookie.map_err(|e| ApiError::Internal(e.to_string()))?;
    reply.headers_mut().append(SET_COOKIE, cookie);
    Ok(reply)
}

/// What the computer of a station shows.
#[derive(Debug, Serialize)]
pub struct ThisStation {
    pub name: String,
    pub greeting: String,
    pub goodbye: String,
    pub classification: String,
}

/// `GET /api/v4/station/this`
pub async fn this(
    State(state): State<AppState>,
    caller: CallerAuth,
) -> ApiResult<ApiJson<ThisStation>> {
    let station = this_station(&state, &caller)?;
    ok(ThisStation {
        name: station.name,
        greeting: station.greeting,
        goodbye: station.goodbye,
        classification: station.classification,
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Visit {
    pub name: String,
    pub organisation: String,
    #[serde(default)]
    pub host: String,
    pub reason: String,
}

/// The import of a visitor, with what goes on their receipt.
#[derive(Debug, Serialize)]
pub struct VisitStarted {
    #[serde(flatten)]
    pub started: ImportInShort,
    /// The rows of a QR code with the ID of the import, in which `1` is dark.
    pub qr_code: Vec<String>,
}

/// `POST /api/v4/station/visit`: somebody brings a drive to this station. What happens to its files is
/// up to the station, and not to them.
pub async fn visit(
    State(state): State<AppState>,
    caller: CallerAuth,
    Json(visit): Json<Visit>,
) -> ApiResult<ApiJson<VisitStarted>> {
    let station = this_station(&state, &caller)?;
    policies::directional_policy(state.db(), &station.policy_name)?;
    let visitor = Visitor {
        name: text("name", &visit.name)?,
        organisation: text("organisation", &visit.organisation)?,
        host: match visit.host.trim() {
            "" => String::new(),
            host => text("host", host)?,
        },
        station: station.name.clone(),
    };
    ensure_visitor_not_stopped(&state, &station, &visitor)?;
    let import = DriveImport {
        id: new_import_id(),
        label: format!("Drive of {}, {}", visitor.name, visitor.organisation),
        reason: text("reason", &visit.reason)?,
        username: station.username(),
        policy_name: station.policy_name,
        profile_name: station.profile_name,
        source_domain: station.source_domain,
        target_domain: station.target_domain,
        classification: station.classification,
        target_classification: station.target_classification,
        started_at: Utc::now(),
        copied_at: None,
        visitor: Some(visitor),
    };
    state.db().append_audit_log(
        &import.username,
        "drive.start",
        &import.id,
        "success",
        serde_json::to_value(&import)?,
    )?;
    state.db().add_drive_import(&import)?;
    // Whoever was here before is gone.
    state
        .db()
        .set_station_visit(&station.id, Some(&import.id))?;
    ok(VisitStarted {
        qr_code: qr_code_rows(&import.id),
        started: ImportInShort {
            import,
            counts: DriveCounts::default(),
        },
    })
}

/// `POST /api/v4/station/visit/over`: the visitor has left. The station cannot see their files any more.
pub async fn visit_over(
    State(state): State<AppState>,
    caller: CallerAuth,
) -> ApiResult<ApiJson<serde_json::Value>> {
    let station = this_station(&state, &caller)?;
    state.db().set_station_visit(&station.id, None)?;
    ok(json!({ "success": true }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_station_may_do_what_a_visitor_needs_and_nothing_else() {
        let get = Method::GET;
        for (method, path) in [
            (&get, "/api/v4/user/whoami/"),
            (&get, "/api/v4/drive/di-0123456789abcdef"),
            (&get, "/api/v4/transfer/quarantine/tx-1/download"),
            (&Method::POST, "/api/v4/drive/di-0123456789abcdef/list"),
        ] {
            assert!(may_send(method, path), "{path}");
        }
        for (method, path) in [
            (&get, "/api/v4/drive"),
            (&get, "/api/v4/drive/public-key"),
            (&get, "/api/v4/station"),
            (&get, "/api/v4/transfer/checks"),
            (&get, "/api/v4/transfer/quarantine"),
            (&get, "/api/v4/transfer/quarantine/tx-1"),
            (&get, "/api/v4/transfer/quarantine/tx-1/content"),
            (&get, "/api/v4/search/submission"),
            (&get, "/api/v4/ws/live"),
            (&Method::POST, "/api/v4/drive"),
            (&Method::POST, "/api/v4/user/station:gate"),
            (&Method::POST, "/api/v4/transfer/quarantine/tx-1/review"),
            (&Method::POST, "/api/v4/station"),
            (&Method::DELETE, "/api/v4/drive/di-1"),
            (&get, "/other/v4/drive/di-1"),
        ] {
            assert!(!may_send(method, path), "{path}");
        }
    }

    #[test]
    fn an_id_comes_from_the_name() {
        for (name, id) in [
            ("Main gate", "main-gate"),
            ("  Café – North (2) ", "caf-north-2"),
            ("日本", "station"),
        ] {
            assert_eq!(id_from(name), id);
        }
        assert_eq!(id_from(&"long name ".repeat(9)).len(), 39);
    }
}
