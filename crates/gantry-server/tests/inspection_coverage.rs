//! One process for the test worker, so other tests keep their own checks.
#[path = "support/server.rs"]
mod server;

use std::sync::Arc;

use axum::body::Body;
use axum::http::Request;
use gantry_core::checks::{self, Answer, NotAnswered};
use serde_json::{json, Value};
use server::Server;
use tower::ServiceExt;

#[tokio::test]
async fn a_partial_search_and_skipped_package_check_survive_storage_and_export() {
    checks::set_worker(Arc::new(|question, bytes| {
        Box::pin(async move {
            if question.kind() == "packages" {
                return Err(NotAnswered::Busy);
            }
            let (mut answer, copy) = question.answer(&bytes).map_err(NotAnswered::Stopped)?;
            if let Answer::Dlp(report) = &mut answer {
                report.truncated = true;
            }
            Ok((answer, copy))
        })
    }));
    let mut server = Server::new();
    // Run the worker path. This test binary cannot itself act as the CDR process.
    server.state.cdr_sandbox = true;
    server.app = gantry_server::build_router(server.state.clone());
    let mut profile = gantry_models::GatekeeperProfile::preset_default();
    profile.name = "test".into();
    profile.is_builtin = false;
    profile.cdr_enabled = false;
    server.engine.db().put_gatekeeper_profile(&profile).unwrap();
    let who = server.person("operator", true);
    let mut details = vec![];
    for required in [true, false] {
        let mut policy = gantry_models::DirectionalPolicy::preset_external_exchange();
        policy.name = "test".into();
        policy.require_cdr_before_release = false;
        policy.require_dlp_clean = required;
        server.engine.db().put_directional_policy(&policy).unwrap();
        let path = "/api/v4/transfer/submit?filename=note.txt&profile=test&policy=test&classification=TLP:CLEAR&target_classification=TLP:CLEAR&target_domain=Harbour&retention_purpose=Agreed";
        let request = Request::post(path)
            .header("cookie", &who)
            .header("content-type", "application/octet-stream")
            .body(Body::from("Lunch at noon."))
            .unwrap();
        let answer = server.app.clone().oneshot(request).await.unwrap();
        let body = axum::body::to_bytes(answer.into_body(), 1 << 20)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            body["api_response"]["released"], !required,
            "{}",
            body["api_response"]["transfer"]["reason_details"]
        );
        if !required {
            assert_eq!(
                body["api_response"]["remediation_steps"][0],
                "Review the recorded checks under Transfers."
            );
        }
        let transfer = &body["api_response"]["transfer"];
        let id = transfer["id"].as_str().expect("transfer id");
        let stored = server.engine.db().get_quarantine_item(id).unwrap().unwrap();
        assert_eq!(stored.gatekeeper_summary, transfer["gatekeeper_summary"]);
        let stages = stored.gatekeeper_summary["stages"].as_array().unwrap();
        let stage = |name: &str| stages.iter().find(|s| s["stage"] == name).unwrap();
        assert_eq!(stage("proactive_dlp")["status"], "partial");
        assert_eq!(stage("vuln_sbom")["status"], "skipped");
        assert_eq!(stored.gatekeeper_summary["dlp_matches"], 0);
        assert_eq!(
            body["api_response"]["gatekeeper"]["stages"],
            stored.gatekeeper_summary["stages"]
        );
        if required {
            for name in ["proactive_dlp", "vuln_sbom"] {
                details.push(stage(name)["detail"].as_str().unwrap().to_owned());
            }
        }
    }
    let path = "/api/v4/transfer/report?from=2020-01-01T00:00:00Z&to=2099-01-01T00:00:00Z";
    for format in ["json", "csv"] {
        let (status, reply) = server
            .call(
                &who,
                "get",
                &format!("{path}&format={format}"),
                &Value::Null,
            )
            .await;
        assert_eq!(status, 200);
        let reply: Value = serde_json::from_str(&reply).unwrap();
        let payload = reply["api_response"]["payload"].as_str().unwrap();
        for detail in &details {
            assert_eq!(payload.matches(detail).count(), 2, "{format}: {detail}");
        }
    }
}

#[tokio::test]
async fn a_disabled_policy_cannot_report_a_clean_search() {
    let server = Server::new();
    let who = server.person("operator", true);
    let mut policy = gantry_services::dlp::DlpPolicy::preset_default();
    policy.name = "paused".into();
    policy.enabled = false;
    server
        .engine
        .db()
        .put_dlp_policy_json("paused", false, &json!(policy))
        .unwrap();
    let (status, reply) = server
        .call(
            &who,
            "post",
            "/api/v4/dlp/scan",
            &json!({"filename":"note.txt", "content":"Lunch at noon.", "policy":"paused"}),
        )
        .await;
    assert_eq!(status, 400);
    assert!(reply.contains("turned off"));
}
