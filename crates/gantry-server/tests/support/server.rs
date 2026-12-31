use axum::body::{to_bytes, Body};
use axum::http::{header, Request};
use axum::Router;
use gantry_core::{EngineConfig, GantryEngine};
use gantry_models::User;
use gantry_server::{build_router, AppState};
use gantry_store::Storage;
use serde_json::{json, Value};
use tower::ServiceExt;

/// Gantry with an empty data directory. Requests go straight to the router.
pub struct Server {
    pub app: Router,
    #[allow(dead_code)]
    pub state: AppState,
    pub engine: GantryEngine,
    _dir: tempfile::TempDir,
}

impl Server {
    pub fn new() -> Self {
        Self::with_policy(false)
    }

    /// With or without `GANTRY_REQUIRE_MFA`.
    pub fn with_policy(require_mfa: bool) -> Self {
        Self::with_markings(Default::default(), require_mfa)
    }

    pub fn with_markings(
        markings: gantry_markings::ClassificationEngine,
        require_mfa: bool,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path(), markings).unwrap();
        let engine = GantryEngine::new(storage, EngineConfig::default());
        engine.bootstrap().unwrap();
        // These tests are about something else than the antivirus.
        let nobody = gantry_store::WithoutAntivirus::new("test", "no antivirus here");
        engine.db().set_without_antivirus(Some(&nobody)).unwrap();
        let state =
            AppState::new(engine.clone(), false, None, 500).with_runtime_flags(false, false);
        let state = state.with_defence_auth_policy(require_mfa, false);
        Self {
            app: build_router(state.clone()),
            state,
            engine,
            _dir: dir,
        }
    }

    /// Add somebody, and return their session cookie.
    pub fn person(&self, name: &str, is_admin: bool) -> String {
        let clearance = if is_admin { "TLP:RED" } else { "TLP:CLEAR" };
        let user: User = serde_json::from_value(json!({
            "username": name, "name": name, "classification": clearance, "roles": ["user"],
            "is_admin": is_admin, "is_active": true, "password_hash": "CANARY-password-hash",
            "email": format!("{name}@example.test"), "created": chrono::Utc::now(),
            "settings": { "classification": clearance },
        }))
        .unwrap();
        self.engine.db().put_user(&user).unwrap();
        let session = self.engine.db().create_session(name, 3600).unwrap();
        format!("gantry_session={}", session.token)
    }

    /// Stores a transfer with its entries in the audit log, as Gantry does. Without them, nothing of it leaves.
    #[allow(dead_code)]
    pub fn put_transfer(&self, item: &gantry_models::TransferQuarantineItem) {
        let db = self.engine.db();
        db.put_quarantine_item(item).unwrap();
        let sent = json!({ "sha256": item.sha256, "clean_sha256": item.clean_sha256 });
        let status = item.status.as_str();
        db.append_audit_log(&item.submitter, "transfer.submit", &item.id, status, sent)
            .unwrap();
        for decision in &item.approvals {
            let what =
                json!({ "action": decision.action, "urgent_override": decision.urgent_override });
            db.append_audit_log(
                &decision.reviewer,
                "transfer.review",
                &item.id,
                status,
                what,
            )
            .unwrap();
        }
    }

    #[allow(dead_code)]
    pub fn database(&self) -> std::path::PathBuf {
        self._dir.path().join("gantry.db")
    }

    #[allow(dead_code)]
    pub async fn call(&self, who: &str, method: &str, path: &str, body: &Value) -> (u16, String) {
        let request = Request::builder()
            .method(method.to_uppercase().as_str())
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, who)
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let body = to_bytes(response.into_body(), 32 << 20).await.unwrap();
        (status, String::from_utf8_lossy(&body).into_owned())
    }
}
