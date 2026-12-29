//! A file can take over the process that looks into it. These answers are what such a process could give.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use gantry_core::checks::{self, About, Answer, Answered, NotAnswered, Question};
use gantry_core::decrypt::{Kind, Lock};
use gantry_core::{evaluate_gatekeeper_with_cdr, ContentInspectionReport, GatekeeperEvalOutput};
use gantry_markings::{au_pspf_ism_config, ClassificationEngine};
use gantry_models::{
    CdrPolicy, DirectionalPolicy, DlpGateMode, GatekeeperAction, GatekeeperProfile,
};
use gantry_services::cdr::protect_bytes;
use gantry_services::dlp::{DlpPolicy, DlpReport};

type Script = Arc<Mutex<VecDeque<Result<Answered, NotAnswered>>>>;

/// What the process says next. Questions that nobody wrote an answer for are answered honestly.
static ASKED: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());

fn about(policy: &DirectionalPolicy) -> About {
    let markings = ClassificationEngine::new(au_pspf_ism_config()).unwrap();
    About::new("a.pdf", "OFFICIAL", "OFFICIAL", policy, &markings)
}

fn nothing_found() -> DlpReport {
    serde_json::from_value(serde_json::json!({
        "policy_name": "strict", "total_matches": 0, "blocked": false, "redacted": false,
        "findings": [], "truncated": false,
    }))
    .unwrap()
}

async fn evaluate(profile: &GatekeeperProfile, file: &[u8]) -> GatekeeperEvalOutput {
    evaluate_gatekeeper_with_cdr(
        file,
        "a.html",
        0,
        "OFFICIAL",
        profile,
        &CdrPolicy::preset_default(),
        &DlpPolicy::preset_strict(),
        |file, kind, name, policy| async move { Ok(protect_bytes(&file, &kind, &name, &policy)) },
    )
    .await
}

/// One test, because the worker is set once for all of the program.
#[tokio::test]
async fn whatever_the_process_says_the_server_decides() {
    let script: Script = Arc::default();
    let next = Arc::clone(&script);
    checks::set_worker(Arc::new(move |question: Question, file| {
        ASKED.lock().unwrap().push(question.kind());
        let answer = next.lock().unwrap().pop_front();
        let answer = answer.unwrap_or_else(|| question.answer(&file).map_err(NotAnswered::Stopped));
        Box::pin(async move { answer })
    }));
    let say = |answer: Result<Answered, NotAnswered>| script.lock().unwrap().push_back(answer);
    let busy = || Err(NotAnswered::Busy);
    let stopped = || Err(NotAnswered::Stopped("it was stopped".to_string()));

    // --- Opening a file
    let policy = DirectionalPolicy::preset_external_exchange();
    let known = ["hunter2".to_string()];
    let pdf = b"%PDF-1.7 nothing much".to_vec();
    let open = || checks::open(pdf.clone(), about(&policy), None, &known);
    let opened = Lock::Opened {
        kind: Kind::Zip,
        by_submitter: false,
        entries: usize::MAX,
    };
    // It says that it opened the file, and does not give it. Or it gives one that it did not open.
    say(Ok((Answer::Unlocked(opened), None)));
    assert!(open().await.unwrap().report.is_unread);
    say(Ok((
        Answer::Unlocked(Lock::None),
        Some(b"another file".to_vec()),
    )));
    let result = open().await.unwrap();
    assert!(result.report.is_unread && result.file.is_none());
    // It says something about another question.
    say(Ok((Answer::Watermarked, None)));
    assert!(open().await.unwrap().report.is_unread);
    say(stopped());
    assert!(open().await.unwrap().report.is_unread);
    say(busy());
    assert!(open().await.is_err());
    // Numbers can carry a password too.
    say(Ok((Answer::Unlocked(opened), Some(b"a note".to_vec()))));
    let said = serde_json::to_string(&open().await.unwrap().outcome).unwrap();
    assert!(!said.contains(&usize::MAX.to_string()), "{said}");

    // --- What is in a file
    let report = |report: ContentInspectionReport| Ok((Answer::Report(Box::new(report)), None));
    let content = || checks::content(b"PROTECTED".to_vec(), about(&policy));
    say(report(ContentInspectionReport {
        highest_detected_marking: Some("HARMLESS".to_string()),
        ..Default::default()
    }));
    let invented = content().await.unwrap();
    assert!(
        invented.is_unread && !invented.hold_reasons.is_empty(),
        "{invented:?}"
    );
    for answer in [Ok((Answer::Watermarked, None)), stopped()] {
        say(answer);
        assert!(content().await.unwrap().is_unread);
    }
    // What was known about the original stays.
    let known_before = content().await.unwrap();
    assert!(known_before.exceeds_target_classification);
    say(report(ContentInspectionReport::default()));
    let both = checks::rebuilt(b"a copy".to_vec(), about(&policy), known_before);
    let both = both.await.unwrap();
    assert!(both.exceeds_target_classification && !both.hold_reasons.is_empty());

    // --- The Gatekeeper
    let page = b"<html><body><p>Hello</p><script>alert(1)</script></body></html>".as_slice();
    let bad = b"<html><script>evil()</script></html>".to_vec();
    let mut profile = GatekeeperProfile::preset_default();
    profile.dlp_mode = DlpGateMode::Block;
    // Nothing was found, and here is another file. Nobody asked for one.
    let mut changed = nothing_found();
    changed.redacted = true;
    for with_cleaning in [true, false] {
        profile.cdr_enabled = with_cleaning;
        say(Ok((
            Answer::Dlp(Box::new(changed.clone())),
            Some(bad.clone()),
        )));
        let out = evaluate(&profile, page).await;
        assert!(
            !out.decision.allowed && out.output_bytes.is_none(),
            "{:?}",
            out.decision
        );
    }
    profile.cdr_enabled = true;
    say(Ok((
        Answer::Dlp(Box::new(nothing_found())),
        Some(bad.clone()),
    )));
    let out = evaluate(&profile, page).await;
    let copy = out.output_bytes.expect("nothing speaks against the page");
    let copy = String::from_utf8_lossy(&copy).into_owned();
    // It is cleaned, whatever the first process said.
    assert!(copy.contains("Hello") && !copy.contains("script"), "{copy}");
    for answer in [Ok((Answer::Watermarked, None)), stopped()] {
        say(answer);
        let out = evaluate(&profile, page).await;
        assert!(!out.decision.allowed && out.output_bytes.is_none() && !out.was_busy());
        assert_ne!(out.decision.final_action, GatekeeperAction::Allow);
    }
    say(busy());
    let out = evaluate(&profile, page).await;
    assert!(out.was_busy() && !out.decision.allowed);

    // What kind of file it is, and what the profile says about that, is not asked at all.
    let asked: Vec<&str> = std::mem::take(&mut *ASKED.lock().unwrap());
    let expected = ["unlock", "content", "rebuilt", "dlp", "packages"];
    assert!(
        asked.iter().all(|kind| expected.contains(kind)),
        "{asked:?}"
    );
}
