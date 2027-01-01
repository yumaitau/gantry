use std::future::Future;

use crate::checks::{self, Answer, NotAnswered, Packages, Question};
use chrono::Utc;
use gantry_identify::{identify_bytes_with_name, IdentifyResult};
use gantry_models::{
    CdrAnalysisReport, CdrOutcome, CdrPolicy, CdrReportItem, CveSeverityGate, DlpGateMode,
    EncryptedArchiveAction, GatekeeperAction, GatekeeperDecision, GatekeeperProfile,
    GatekeeperStageOutcome, ProcessingResultCode, TrueTypeCheckResult,
};
use gantry_services::cdr::{apply_image_watermark, apply_pdf_watermark, protect_bytes};
use gantry_services::dlp::{redact_bytes_dlp, scan_bytes_dlp, DlpAction, DlpPolicy, DlpReport};
use gantry_services::picture_text::on_own_thread;
use gantry_services::sbom_vuln::{
    add_local_advisories, assess_bytes_sbom_vuln, CveSeverity, SbomVulnReport,
    MAX_ARCHIVE_METADATA_ENTRIES, MAX_MANIFEST_ENTRY_BYTES, MAX_TOTAL_EXTRACTED_BYTES,
};
use gantry_services::threat_feeds::check_true_file_type;

/// Complete output of evaluating an artifact through a unified Gatekeeper Workflow Profile.
#[derive(Debug, Clone)]
pub struct GatekeeperEvalOutput {
    pub decision: GatekeeperDecision,
    pub output_bytes: Option<Vec<u8>>,
    /// The cleaned file, if the profile holds it for its threat score alone, or if sensitive data was blacked out in it.
    /// It does not go out, but a reviewer can release it, instead of the file that was sent.
    pub held_bytes: Option<Vec<u8>>,
    pub dlp_report: Option<DlpReport>,
    pub cdr_report: Option<CdrAnalysisReport>,
    pub sbom_report: Option<SbomVulnReport>,
}

impl GatekeeperEvalOutput {
    /// The cleaned file, whether it goes out now or waits for a reviewer.
    pub fn cleaned_bytes(&self) -> Option<&[u8]> {
        self.output_bytes.as_deref().or(self.held_bytes.as_deref())
    }
}

/// Evaluate a file buffer through all 5 MetaDefender-Core-equivalent pure-Rust stages:
///
/// 1. True File Type Verification (`check_true_file_type`)
/// 2. Threat Score & Encrypted Archive Gate
/// 3. Proactive DLP (`Detect` / `Redact` / `Block`)
/// 4. Deep CDR Sanitization + Optional Provenance Watermark
/// 5. File-Based Vulnerability Assessment & CycloneDX SBOM Gate
pub fn evaluate_gatekeeper(
    bytes: &[u8],
    filename: &str,
    threat_score: i32,
    classification: &str,
    profile: &GatekeeperProfile,
    cdr_policy: &CdrPolicy,
    dlp_policy: &DlpPolicy,
) -> GatekeeperEvalOutput {
    let ident = identify_bytes_with_name(bytes, Some(filename));
    let looked = dlp_wanted(profile, dlp_policy).map(|(policy, is_redacted)| {
        Ok(match is_redacted {
            true => redact_bytes_dlp(bytes, &ident.file_type, filename, &policy),
            false => (
                scan_bytes_dlp(bytes, &ident.file_type, filename, &policy),
                None,
            ),
        })
    });
    let mut state = evaluate_stages_1_to_3(
        bytes,
        filename,
        ident,
        threat_score,
        profile,
        dlp_policy,
        looked,
    );

    let mut cdr_result: Option<CdrResult> = if profile.cdr_enabled {
        let input_ref = state.to_clean().unwrap_or(bytes);
        Some(Ok(protect_bytes(
            input_ref,
            &state.ident.file_type,
            filename,
            cdr_policy,
        )))
    } else {
        None
    };
    if let Some((mime, label)) = label_for(profile, classification, cdr_result.as_ref()) {
        let copy = cdr_result
            .as_ref()
            .and_then(|it| it.as_ref().ok()?.1.as_deref());
        let marked = copy.and_then(|copy| watermarked(copy, &mime, &label));
        take_marked(&mut cdr_result, marked, &label);
    }
    let packages = packages_in(bytes, &state.ident.file_type, filename, &state.ident.sha256);
    let mut done =
        finalize_stages_4_and_5(&mut state, threat_score, profile, cdr_result, Ok(packages));
    if let Some((copy, file_type, policy)) = copy_to_look_at(&done, bytes, profile, dlp_policy) {
        let found = scan_bytes_dlp(&copy, &file_type, filename, &policy);
        note_data_in_copy(&mut done, Ok(found), profile, dlp_policy);
    }
    done
}

/// The copy that leaves, if it is another file than the one that sensitive data was looked for in, with its kind and the
/// policy to look with. Cleaning can bring to light what was hidden, and black-out can miss something.
fn copy_to_look_at(
    done: &GatekeeperEvalOutput,
    original: &[u8],
    profile: &GatekeeperProfile,
    dlp_policy: &DlpPolicy,
) -> Option<(Vec<u8>, String, DlpPolicy)> {
    let (policy, _) = dlp_wanted(profile, dlp_policy)?;
    let copy = done.cleaned_bytes().filter(|copy| *copy != original)?;
    let name = done
        .cdr_report
        .as_ref()
        .map(|it| it.sanitized_filename.as_str());
    let kind = identify_bytes_with_name(copy, name).file_type;
    Some((copy.to_vec(), kind, policy))
}

/// Hold the file if sensitive data that the policy does not let out is in the copy, or if nobody could look.
fn note_data_in_copy(
    done: &mut GatekeeperEvalOutput,
    looked: Result<DlpReport, NotAnswered>,
    profile: &GatekeeperProfile,
    dlp_policy: &DlpPolicy,
) {
    let (status, why) = match looked {
        Ok(mut found) => {
            let is_refused = |it: &gantry_services::dlp::DlpFinding| {
                matches!(it.action_taken, DlpAction::Block | DlpAction::Redact)
            };
            let is_refused = found.blocked || found.findings.iter().any(is_refused);
            let problem = found.inspection_problem().map(str::to_owned);
            // If not all of the file itself could be searched, that has been judged already.
            let was_partial = done.dlp_report.as_ref().is_some_and(|it| it.truncated);
            let (count, is_partial) = (found.total_matches, found.truncated && !was_partial);
            // What is only reported counts as well: a transfer policy can ask for files that have none.
            if count > done.decision.dlp_matches && !done.decision.redacted {
                done.decision.dlp_matches = count;
                if !is_refused && !is_partial {
                    if let Some(stage) = done
                        .decision
                        .stages
                        .iter_mut()
                        .find(|it| it.stage == "proactive_dlp")
                    {
                        if stage.status == "pass" || stage.status == "warn" {
                            stage.status = "warn".into();
                            stage.detail = format!(
                                "{count} found in the cleaned copy, which is only reported"
                            );
                        } else {
                            stage
                                .detail
                                .push_str(&format!(". {count} found in the cleaned copy"));
                        }
                    }
                }
                found.truncated |= was_partial;
                done.dlp_report = Some(found);
            } else if let Some(report) = &mut done.dlp_report {
                // A failed search can block a copy without adding a match.
                report.truncated |= found.truncated;
                report.blocked |= found.blocked;
            }
            if !is_refused && !is_partial {
                return;
            }
            let why = match (is_refused, problem) {
                (_, Some(why)) => format!("Sensitive data search of the cleaned copy was incomplete: {why}"),
                (true, None) => format!(
                    "Sensitive data that policy '{}' does not let out is in the cleaned copy: {count} found",
                    dlp_policy.name
                ),
                (false, None) => "Not all of the cleaned copy could be searched for sensitive data".to_string(),
            };
            (if is_refused { "blocked" } else { "incomplete" }, why)
        }
        Err(why) => (
            status_of(&why),
            format!("Gantry could not look for sensitive data in the cleaned copy: {why}"),
        ),
    };
    let decision = &mut done.decision;
    decision.allowed = false;
    decision.final_action = escalate_action(decision.final_action, fail_closed_action(profile));
    (decision.redacted, decision.copy_only_lacks_data) = (false, false);
    decision.blocked_reasons.push(why.clone());
    if let Some(stage) = decision
        .stages
        .iter_mut()
        .find(|it| it.stage == "proactive_dlp")
    {
        (stage.status, stage.detail) = (status.to_string(), why);
    }
    (done.output_bytes, done.held_bytes) = (None, None);
}

/// Async variant of [`evaluate_gatekeeper`] that delegates Stage 4 Deep CDR to an injected
/// asynchronous runner (such as `cdr_sandbox::protect_bytes_with_isolation`) so untrusted
/// document/image parsers execute inside an isolated `--cdr-worker` child process whenever
/// `--cdr-sandbox` is enabled (`F-07a8ad98fa`).
#[allow(clippy::too_many_arguments)]
pub async fn evaluate_gatekeeper_with_cdr<F, Fut>(
    bytes: &[u8],
    filename: &str,
    threat_score: i32,
    classification: &str,
    profile: &GatekeeperProfile,
    cdr_policy: &CdrPolicy,
    dlp_policy: &DlpPolicy,
    cdr_runner: F,
) -> GatekeeperEvalOutput
where
    F: FnOnce(Vec<u8>, String, String, CdrPolicy) -> Fut,
    Fut: Future<Output = anyhow::Result<(CdrAnalysisReport, Option<Vec<u8>>)>>,
{
    // What kind of file it is, and what the profile says about that, is not left to a process that reads the file:
    // the file could have taken it over.
    let ident = {
        let (bytes, filename) = (bytes.to_vec(), filename.to_string());
        on_own_thread(move || identify_bytes_with_name(&bytes, Some(&filename)))
            .await
            .unwrap_or_else(|failed| std::panic::resume_unwind(failed.into_panic()))
    };
    let looked = match dlp_wanted(profile, dlp_policy) {
        Some((policy, is_redacted)) => Some(
            checks::dlp(
                bytes.to_vec(),
                &ident.file_type,
                filename,
                &policy,
                is_redacted,
                None,
            )
            .await,
        ),
        None => None,
    };
    let mut state = evaluate_stages_1_to_3(
        bytes,
        filename,
        ident,
        threat_score,
        profile,
        dlp_policy,
        looked,
    );

    let mut cdr_result = if profile.cdr_enabled {
        let input_owned = state.to_clean().unwrap_or(bytes).to_vec();
        Some(
            cdr_runner(
                input_owned,
                state.ident.file_type.clone(),
                filename.to_string(),
                cdr_policy.clone(),
            )
            .await,
        )
    } else {
        None
    };
    if let Some((mime, label)) = label_for(profile, classification, cdr_result.as_ref()) {
        let copy = cdr_result
            .as_ref()
            .and_then(|it| it.as_ref().ok()?.1.clone());
        let question = Question::Watermark {
            mime,
            label: label.clone(),
        };
        match checks::ask(question, copy.unwrap_or_default()).await {
            Ok((_, marked)) => take_marked(&mut cdr_result, marked, &label),
            // Not every kind of file can have one. This one can, and whoever gets it has to see it.
            Err(why) => {
                let reason = format!("The watermark could not be put on the file: {why}");
                state.blocked_reasons.push(reason.clone());
                state.final_action =
                    escalate_action(state.final_action, fail_closed_action(profile));
                state.working_bytes = None;
                state.stages.push(GatekeeperStageOutcome {
                    stage: "watermark".to_string(),
                    status: status_of(&why).to_string(),
                    detail: reason,
                });
            }
        }
    }

    let question = Question::Packages {
        name: filename.to_string(),
        file_type: state.ident.file_type.clone(),
        sha256: state.ident.sha256.clone(),
    };
    let packages = match checks::ask(question, bytes.to_vec()).await {
        Ok((Answer::Packages(packages), None)) => Ok(*packages),
        Ok(_) => Err(NotAnswered::Stopped("the answer made no sense".to_string())),
        Err(why) => Err(why),
    };
    // There can be many packages to compare with what is known about them.
    let own = profile.clone();
    let mut done = on_own_thread(move || {
        finalize_stages_4_and_5(&mut state, threat_score, &own, cdr_result, packages)
    })
    .await
    .unwrap_or_else(|failed| std::panic::resume_unwind(failed.into_panic()));
    if let Some((copy, file_type, policy)) = copy_to_look_at(&done, bytes, profile, dlp_policy) {
        let looked = checks::dlp(copy, &file_type, filename, &policy, false, None).await;
        note_data_in_copy(
            &mut done,
            looked.map(|(found, _)| found),
            profile,
            dlp_policy,
        );
    }
    done
}

/// The status of a stage that did not take place because there was too much to do.
const BUSY: &str = "busy";

fn status_of(why: &NotAnswered) -> &'static str {
    match why {
        NotAnswered::Busy => BUSY,
        NotAnswered::Stopped(_) => "error",
    }
}

impl GatekeeperEvalOutput {
    /// Whether the file was only stopped because there was too much to do. It can be sent again.
    pub fn was_busy(&self) -> bool {
        self.decision.stages.iter().any(|it| it.status == BUSY)
    }
}

impl Packages {
    /// Keep the same inspection limits on the profile, standalone report and downloaded inventory.
    pub fn assess(self) -> (SbomVulnReport, Option<String>) {
        let Self {
            mut report,
            problem,
        } = self;
        if let Some(reason) = problem
            .as_ref()
            .filter(|why| !report.warnings.contains(why))
        {
            report.warnings.push(reason.clone());
        }
        let unread = add_local_advisories(&mut report);
        let problem = problem
            .or_else(|| {
                (!report.components.is_empty() && !unread.is_empty()).then(|| unread.join(" "))
            })
            .or_else(|| {
                report.truncated.then(|| {
                    report
                        .warnings
                        .first()
                        .cloned()
                        .unwrap_or_else(|| "it is too large, or it lists too many".to_string())
                })
            });
        if problem.is_some() {
            report.note_incomplete();
        }
        (report, problem)
    }
}

/// The packages in a file, and why some may be missing.
pub(crate) fn packages_in(bytes: &[u8], file_type: &str, filename: &str, sha256: &str) -> Packages {
    Packages {
        report: assess_bytes_sbom_vuln(bytes, file_type, filename, sha256, None),
        problem: inspect_sbom_archive_integrity(bytes, file_type, filename),
    }
}

/// The file with `label` on every page, or `None` if that is not possible.
pub(crate) fn watermarked(bytes: &[u8], mime: &str, label: &str) -> Option<Vec<u8>> {
    if mime == "application/pdf" {
        apply_pdf_watermark(bytes, label).ok()
    } else if mime.starts_with("image/") && mime != "image/svg+xml" {
        apply_image_watermark(bytes, mime, label).ok()
    } else {
        None
    }
}

/// The label for the copy, if the profile wants one and there is a copy.
fn label_for(
    profile: &GatekeeperProfile,
    classification: &str,
    cdr_result: Option<&CdrResult>,
) -> Option<(String, String)> {
    let (report, copy) = cdr_result?.as_ref().ok()?;
    let is_copy = matches!(report.outcome, CdrOutcome::Sanitised | CdrOutcome::Clean);
    let can_have_one = report.mime == "application/pdf"
        || (report.mime.starts_with("image/") && report.mime != "image/svg+xml");
    (profile.cdr_watermark && can_have_one && is_copy && copy.is_some()).then(|| {
        let label = format!(
            "GANTRY CDR [{}] {} {}",
            profile.name,
            classification,
            Utc::now().format("%Y-%m-%d")
        );
        (report.mime.clone(), label)
    })
}

/// Put the marked copy in the place of the other one.
fn take_marked(cdr_result: &mut Option<CdrResult>, marked: Option<Vec<u8>>, label: &str) {
    let (Some(Ok((rep, copy))), Some(marked)) = (cdr_result, marked) else {
        return;
    };
    rep.sanitized_size = marked.len();
    rep.remedy_items.push(CdrReportItem {
        item_id: 6013,
        code: "CDR-WATERMARK".to_string(),
        category: "cdr.watermark".to_string(),
        location: rep.sanitized_filename.clone(),
        description: format!("Applied sanitization watermark ({label})"),
        risk_level: "low".to_string(),
        action_taken: "remedied".to_string(),
        instance_count: 1,
    });
    *copy = Some(marked);
}

type CdrResult = anyhow::Result<(CdrAnalysisReport, Option<Vec<u8>>)>;

struct GatekeeperEvalState {
    ident: IdentifyResult,
    true_type: TrueTypeCheckResult,
    stages: Vec<GatekeeperStageOutcome>,
    blocked_reasons: Vec<String>,
    final_action: GatekeeperAction,
    working_bytes: Option<Vec<u8>>,
    sanitized: bool,
    /// The file without its sensitive data, if that was blacked out.
    without_data: Option<Vec<u8>>,
    dlp_report: Option<DlpReport>,
    dlp_matches: usize,
}

impl GatekeeperEvalState {
    /// The file as it is to be cleaned. One that is held already still loses its sensitive data: a reviewer can release
    /// the copy.
    fn to_clean(&self) -> Option<&[u8]> {
        let working = self.working_bytes.as_deref();
        working.or(self.without_data.as_deref())
    }

    /// The file is held, and there is no copy without the sensitive data. Whoever decides must not take it for one that
    /// has none.
    fn note_that_the_data_is_still_there(&mut self) {
        self.without_data = None;
        let Some(stage) = self
            .stages
            .iter_mut()
            .find(|it| it.stage == "proactive_dlp")
        else {
            return;
        };
        stage.status = "blocked".to_string();
        stage.detail = format!(
            "Sensitive data ({} found) is still in the file. There is no copy without it, because the file is held for \
             another reason",
            self.dlp_matches
        );
        self.blocked_reasons.push(stage.detail.clone());
    }
}

fn fail_closed_action(profile: &GatekeeperProfile) -> GatekeeperAction {
    match profile.on_threat_action {
        GatekeeperAction::Quarantine => GatekeeperAction::Quarantine,
        _ => GatekeeperAction::Block,
    }
}

/// What a search for sensitive data found, and the copy without it.
type Looked = Result<(DlpReport, Option<Vec<u8>>), NotAnswered>;

/// The policy to look for sensitive data with, and whether it is blacked out. `None` if nobody has to look.
pub fn dlp_wanted(
    profile: &GatekeeperProfile,
    dlp_policy: &DlpPolicy,
) -> Option<(DlpPolicy, bool)> {
    if profile.dlp_mode == DlpGateMode::Off || !dlp_policy.enabled {
        return None;
    }
    let mut effective_dlp = dlp_policy.clone();
    // The mode of the profile comes before what the policy says, for what Gantry knows by itself
    // and for custom rules alike. What the policy allows is not looked for in any mode.
    let mode = profile.dlp_mode;
    let enforced = |action: DlpAction| match (mode, action) {
        (_, DlpAction::Allow) => DlpAction::Allow,
        (DlpGateMode::Redact, _) => DlpAction::Redact,
        (DlpGateMode::Block, _) => DlpAction::Block,
        (DlpGateMode::Detect, DlpAction::Block) => DlpAction::Detect,
        (DlpGateMode::Off | DlpGateMode::Detect | DlpGateMode::Policy, action) => action,
    };
    let built_in = [
        &mut effective_dlp.secrets_action,
        &mut effective_dlp.financial_action,
        &mut effective_dlp.gov_id_action,
        &mut effective_dlp.pii_action,
    ];
    let business = effective_dlp.business_numbers_action.as_mut();
    let custom = effective_dlp.custom_rules.iter_mut();
    let chosen = built_in.into_iter().chain(business);
    for action in chosen.chain(custom.map(|r| &mut r.action)) {
        *action = enforced(*action);
    }
    Some((effective_dlp, mode != DlpGateMode::Detect))
}

/// Whether something may be blacked out at all.
fn is_black_out_wanted(profile: &GatekeeperProfile, dlp_policy: &DlpPolicy) -> bool {
    dlp_wanted(profile, dlp_policy).is_some_and(|(policy, _)| {
        let built_in = [
            policy.secrets_action,
            policy.financial_action,
            policy.business_action(),
            policy.gov_id_action,
            policy.pii_action,
        ];
        let custom = policy.custom_rules.iter().map(|rule| rule.action);
        let mut all = built_in.into_iter().chain(custom);
        all.any(|action| action == DlpAction::Redact)
    })
}

fn evaluate_stages_1_to_3(
    bytes: &[u8],
    filename: &str,
    ident: IdentifyResult,
    threat_score: i32,
    profile: &GatekeeperProfile,
    dlp_policy: &DlpPolicy,
    looked: Option<Looked>,
) -> GatekeeperEvalState {
    let true_type = check_true_file_type(filename, &ident.file_type);

    let mut stages = Vec::new();
    let mut blocked_reasons = Vec::new();
    let mut final_action = GatekeeperAction::Allow;
    let mut working_bytes: Option<Vec<u8>> = Some(bytes.to_vec());
    let mut without_data = None;

    // ------------------------------------------------------------------------
    // Stage 1: True File Type Verification
    // ------------------------------------------------------------------------
    if profile.verify_true_type {
        if true_type.mismatch {
            let reason = true_type.reason.clone().unwrap_or_else(|| {
                format!("Extension does not match detected type {}", ident.file_type)
            });
            if profile.block_on_type_mismatch {
                blocked_reasons.push(format!("True-type mismatch: {reason}"));
                final_action = escalate_action(final_action, GatekeeperAction::Block);
                working_bytes = None;
                stages.push(GatekeeperStageOutcome {
                    stage: "true_type".to_string(),
                    status: "blocked".to_string(),
                    detail: reason,
                });
            } else {
                stages.push(GatekeeperStageOutcome {
                    stage: "true_type".to_string(),
                    status: "warn".to_string(),
                    detail: reason,
                });
            }
        } else {
            stages.push(GatekeeperStageOutcome {
                stage: "true_type".to_string(),
                status: "pass".to_string(),
                detail: format!("It is what its name says ({})", ident.file_type),
            });
        }
    } else {
        stages.push(GatekeeperStageOutcome {
            stage: "true_type".to_string(),
            status: "skipped".to_string(),
            detail: "Not part of this profile".to_string(),
        });
    }

    // ------------------------------------------------------------------------
    // Stage 2: Threat Score Gate
    // ------------------------------------------------------------------------
    if threat_score >= profile.max_threat_score {
        let reason = format!(
            "The threat score is {threat_score}, and the profile stops files from {}",
            profile.max_threat_score
        );
        blocked_reasons.push(reason.clone());
        final_action = escalate_action(final_action, profile.on_threat_action);
        if matches!(
            profile.on_threat_action,
            GatekeeperAction::Block | GatekeeperAction::Quarantine
        ) {
            working_bytes = None;
        }
        stages.push(GatekeeperStageOutcome {
            stage: "malware_scan".to_string(),
            status: match profile.on_threat_action {
                GatekeeperAction::Quarantine => "quarantined",
                GatekeeperAction::Block => "blocked",
                _ => "warn",
            }
            .to_string(),
            detail: reason,
        });
    } else {
        stages.push(GatekeeperStageOutcome {
            stage: "malware_scan".to_string(),
            status: "pass".to_string(),
            detail: format!(
                "The threat score is {threat_score}. The profile stops files from {}",
                profile.max_threat_score
            ),
        });
    }

    // ------------------------------------------------------------------------
    // Stage 3: Proactive DLP (Detect / Redact / Block)
    // ------------------------------------------------------------------------
    let mut dlp_report: Option<DlpReport> = None;
    let mut dlp_matches = 0usize;

    if profile.dlp_mode == DlpGateMode::Off {
        stages.push(GatekeeperStageOutcome {
            stage: "proactive_dlp".to_string(),
            status: "skipped".to_string(),
            detail: "Not part of this profile".to_string(),
        });
    } else if !dlp_policy.enabled {
        stages.push(GatekeeperStageOutcome {
            stage: "proactive_dlp".to_string(),
            status: "skipped".to_string(),
            detail: format!("DLP policy '{}' is turned off", dlp_policy.name),
        });
    } else if let Some(Ok((rep, maybe_redacted))) = looked {
        let effective_dlp = dlp_policy;
        dlp_matches = rep.total_matches;
        let has_unredacted_redact_findings = rep
            .findings
            .iter()
            .any(|f| f.action_taken == DlpAction::Redact);
        if rep.blocked || (profile.dlp_mode == DlpGateMode::Block && rep.total_matches > 0) {
            let reason = match rep.inspection_problem() {
                Some(why) => format!("Policy '{}' blocked the file because the sensitive data search was incomplete: {why}. Matches in the part checked: {}", effective_dlp.name, rep.total_matches),
                None => format!("Sensitive data that policy '{1}' does not allow: {0} found", rep.total_matches, effective_dlp.name),
            };
            blocked_reasons.push(reason.clone());
            final_action = escalate_action(final_action, GatekeeperAction::Block);
            working_bytes = None;
            stages.push(GatekeeperStageOutcome {
                stage: "proactive_dlp".to_string(),
                status: "blocked".to_string(),
                detail: reason,
            });
        } else if rep.redacted && !is_black_out_wanted(profile, dlp_policy) {
            // Nobody asked for another copy, so this is not one that may go.
            let reason = "The search for sensitive data changed the file, and was not meant to";
            blocked_reasons.push(reason.to_string());
            final_action = escalate_action(final_action, fail_closed_action(profile));
            working_bytes = None;
            stages.push(GatekeeperStageOutcome {
                stage: "proactive_dlp".to_string(),
                status: "error".to_string(),
                detail: reason.to_string(),
            });
        } else if rep.redacted && maybe_redacted.is_some() {
            if working_bytes.is_some() {
                working_bytes.clone_from(&maybe_redacted);
            }
            without_data = maybe_redacted;
            final_action = escalate_action(final_action, GatekeeperAction::Sanitize);
            stages.push(GatekeeperStageOutcome {
                stage: "proactive_dlp".to_string(),
                status: "redacted".to_string(),
                detail: format!(
                    "{} blacked out under policy '{}'",
                    rep.total_matches, effective_dlp.name
                ),
            });
        } else if rep.total_matches > 0
            && (profile.dlp_mode == DlpGateMode::Redact || has_unredacted_redact_findings)
        {
            // F-bee7457758: Fail closed when DLP Redact mode finds sensitive matches in a format
            // that cannot be redacted inline (e.g. PDF/binary) or when redaction returned None.
            let fail_action = fail_closed_action(profile);
            let reason = format!(
                "Sensitive data ({} found) that cannot be blacked out in this kind of file ({}), as policy '{}' asks",
                rep.total_matches, ident.file_type, effective_dlp.name
            );
            blocked_reasons.push(reason.clone());
            final_action = escalate_action(final_action, fail_action);
            working_bytes = None;
            stages.push(GatekeeperStageOutcome {
                stage: "proactive_dlp".to_string(),
                status: match fail_action {
                    GatekeeperAction::Quarantine => "quarantined",
                    _ => "blocked",
                }
                .to_string(),
                detail: reason,
            });
        } else if rep.truncated {
            stages.push(GatekeeperStageOutcome {
                stage: "proactive_dlp".to_string(),
                status: "partial".to_string(),
                detail: format!(
                    "Only part of the file was searched for sensitive data. Matches in the part checked: {}",
                    rep.total_matches
                ),
            });
        } else if rep.total_matches > 0 {
            stages.push(GatekeeperStageOutcome {
                stage: "proactive_dlp".to_string(),
                status: "warn".to_string(),
                detail: format!("{} found, which is only reported", rep.total_matches),
            });
        } else {
            stages.push(GatekeeperStageOutcome {
                stage: "proactive_dlp".to_string(),
                status: "pass".to_string(),
                detail: "Nothing found".to_string(),
            });
        }
        if rep.truncated {
            if let Some(stage) = stages.last_mut().filter(|it| it.status != "partial") {
                stage
                    .detail
                    .push_str(". The search for sensitive data was incomplete.");
            }
        }
        dlp_report = Some(rep);
    } else {
        // Nobody knows what is in the file.
        let why = match looked {
            Some(Err(why)) => why,
            _ => NotAnswered::Stopped("nobody looked".to_string()),
        };
        let reason = format!("Gantry could not look for sensitive data in the file: {why}");
        blocked_reasons.push(reason.clone());
        final_action = escalate_action(final_action, fail_closed_action(profile));
        working_bytes = None;
        stages.push(GatekeeperStageOutcome {
            stage: "proactive_dlp".to_string(),
            status: status_of(&why).to_string(),
            detail: reason,
        });
    }

    GatekeeperEvalState {
        ident,
        true_type,
        stages,
        blocked_reasons,
        final_action,
        working_bytes,
        sanitized: false,
        without_data,
        dlp_report,
        dlp_matches,
    }
}

fn finalize_stages_4_and_5(
    state: &mut GatekeeperEvalState,
    threat_score: i32,
    profile: &GatekeeperProfile,
    cdr_result: Option<CdrResult>,
    packages: Result<Packages, NotAnswered>,
) -> GatekeeperEvalOutput {
    // ------------------------------------------------------------------------
    // Stage 4: Deep CDR + Optional Provenance Watermark
    // ------------------------------------------------------------------------
    let mut cdr_report: Option<CdrAnalysisReport> = None;
    let mut held_bytes: Option<Vec<u8>> = None;
    match cdr_result {
        Some(Ok((rep, mut maybe_clean))) => {
            // Enforce encrypted archive / password-protected document policy
            let is_encrypted = rep.result_code == ProcessingResultCode::EncryptedArchive.code()
                || rep.result_code == ProcessingResultCode::PasswordProtectedDocument.code();
            if is_encrypted {
                match profile.encrypted_archive_action {
                    EncryptedArchiveAction::Allow => {}
                    EncryptedArchiveAction::Quarantine => {
                        let reason = "Encrypted archive or password-protected document quarantined"
                            .to_string();
                        state.blocked_reasons.push(reason);
                        state.final_action =
                            escalate_action(state.final_action, GatekeeperAction::Quarantine);
                        state.working_bytes = None;
                        maybe_clean = None;
                    }
                    EncryptedArchiveAction::Block => {
                        let reason =
                            "Encrypted archive or password-protected document blocked".to_string();
                        state.blocked_reasons.push(reason);
                        state.final_action =
                            escalate_action(state.final_action, GatekeeperAction::Block);
                        state.working_bytes = None;
                        maybe_clean = None;
                    }
                }
            }

            match rep.outcome {
                CdrOutcome::Disallowed => {
                    let reason = format!("The file was not cleaned: {}", problems(&rep));
                    state.blocked_reasons.push(reason.clone());
                    state.final_action =
                        escalate_action(state.final_action, GatekeeperAction::Block);
                    state.working_bytes = None;
                    state.stages.push(GatekeeperStageOutcome {
                        stage: "deep_cdr".to_string(),
                        status: "blocked".to_string(),
                        detail: reason,
                    });
                }
                CdrOutcome::Unsupported => {
                    // X-f4358efdd1: Fail closed when Deep CDR is enabled but the format is
                    // unsupported. Clear working_bytes so raw unsanitized bytes are never released.
                    let fail_action = fail_closed_action(profile);
                    let reason = format!(
                        "Gantry cannot clean this kind of file ({})",
                        state.ident.file_type
                    );
                    state.blocked_reasons.push(reason.clone());
                    state.final_action = escalate_action(state.final_action, fail_action);
                    state.working_bytes = None;
                    state.stages.push(GatekeeperStageOutcome {
                        stage: "deep_cdr".to_string(),
                        status: "unsupported".to_string(),
                        detail: reason,
                    });
                }
                CdrOutcome::Sanitised => {
                    if let Some(clean_bytes) = maybe_clean {
                        match state.working_bytes.is_some() {
                            true => state.working_bytes = Some(clean_bytes),
                            false => held_bytes = Some(clean_bytes),
                        }
                        state.sanitized = true;
                        state.final_action =
                            escalate_action(state.final_action, GatekeeperAction::Sanitize);
                        state.stages.push(GatekeeperStageOutcome {
                            stage: "deep_cdr".to_string(),
                            status: "sanitized".to_string(),
                            detail: match rep.sanitisation_items.len() + rep.remedy_items.len() {
                                1 => "One thing taken out or changed".to_string(),
                                all => format!("{all} things taken out or changed"),
                            },
                        });
                    } else {
                        let fail_action = fail_closed_action(profile);
                        let reason = format!(
                            "The file was not cleaned: '{}' returned no file",
                            rep.engine
                        );
                        state.blocked_reasons.push(reason.clone());
                        state.final_action = escalate_action(state.final_action, fail_action);
                        state.working_bytes = None;
                        state.stages.push(GatekeeperStageOutcome {
                            stage: "deep_cdr".to_string(),
                            status: match fail_action {
                                GatekeeperAction::Quarantine => "quarantined",
                                _ => "blocked",
                            }
                            .to_string(),
                            detail: reason,
                        });
                    }
                }
                CdrOutcome::Clean => {
                    if let Some(clean_bytes) = maybe_clean {
                        match state.working_bytes.is_some() {
                            true => state.working_bytes = Some(clean_bytes),
                            false => held_bytes = Some(clean_bytes),
                        }
                    } else if state.working_bytes.is_none() {
                        held_bytes.clone_from(&state.without_data);
                    }
                    state.stages.push(GatekeeperStageOutcome {
                        stage: "deep_cdr".to_string(),
                        status: "pass".to_string(),
                        detail: "Nothing had to be taken out".to_string(),
                    });
                }
            }
            cdr_report = Some(rep);
        }
        Some(Err(err)) => {
            // Fail closed if the sandboxed CDR runner crashes, times out, or fails.
            let fail_action = fail_closed_action(profile);
            let reason = format!("The file could not be cleaned: {err}");
            state.blocked_reasons.push(reason.clone());
            state.final_action = escalate_action(state.final_action, fail_action);
            state.working_bytes = None;
            state.stages.push(GatekeeperStageOutcome {
                stage: "deep_cdr".to_string(),
                status: "error".to_string(),
                detail: reason,
            });
        }
        None => {
            state.stages.push(GatekeeperStageOutcome {
                stage: "deep_cdr".to_string(),
                status: "skipped".to_string(),
                detail: "Not part of this profile".to_string(),
            });
            held_bytes.clone_from(&state.without_data);
        }
    }
    if state.without_data.is_some() {
        // The next stage can hold it as well.
        held_bytes = held_bytes.or_else(|| state.working_bytes.clone());
    }

    // ------------------------------------------------------------------------
    // Stage 5: File-Based Vulnerability Assessment & CycloneDX SBOM Gate
    // ------------------------------------------------------------------------
    let was_busy = matches!(packages, Err(NotAnswered::Busy));
    let (sbom_rep, archive_problem, coverage, summary) = match packages {
        Ok(packages) => {
            let (report, problem) = packages.assess();
            let (status, mut detail) = match &problem {
                Some(reason) if report.truncated => {
                    ("partial", format!("Package check incomplete: {reason}"))
                }
                Some(reason) => (
                    "unreadable",
                    format!("The archive or vulnerability data could not be read: {reason}"),
                ),
                None if report.unfixed_dependencies > 0 => {
                    ("partial", packages_and_vulnerabilities(&report))
                }
                None => ("pass", packages_and_vulnerabilities(&report)),
            };
            if problem.is_some() {
                if let Some(notice) = report.version_notice() {
                    detail.push_str(&format!(". {notice}"));
                }
            }
            if problem.is_some() && !report.vulnerabilities.is_empty() {
                detail.push_str(&format!(
                    ". Known vulnerabilities found: {}",
                    report.vulnerabilities.len()
                ));
            }
            (Some(report), problem, status, detail)
        }
        Err(why) => {
            let status = if was_busy { "skipped" } else { "failed" };
            (
                None,
                Some(why.to_string()),
                status,
                format!("Package check {status}: {why}"),
            )
        }
    };
    let vulnerabilities = sbom_rep
        .as_ref()
        .map_or(&[][..], |it| it.vulnerabilities.as_slice());
    let cve_count = vulnerabilities.len();
    // A readable declaration without a fixed version affects coverage only.
    // A required check still fails closed if the inventory or advisory data could not be read.
    let blocked = if profile.cve_gate == CveSeverityGate::None {
        None
    } else {
        let blocking_cves: Vec<&str> = vulnerabilities
            .iter()
            .filter(|v| profile.cve_gate.blocks_severity(v.severity.as_str()))
            .map(|v| v.advisory_id.as_str())
            .collect();
        if blocking_cves.is_empty() {
            archive_problem.map(|why| {
                format!(
                    "The packages in the file could not all be checked for vulnerabilities: {why}"
                )
            })
        } else {
            Some(format!(
                "Known vulnerabilities that the profile does not allow: {}",
                blocking_cves.join(", ")
            ))
        }
    };
    let (status, detail) = if let Some(mut reason) = blocked {
        if let Some(notice) = sbom_rep.as_ref().and_then(SbomVulnReport::version_notice) {
            reason.push_str(&format!(". {notice}"));
        }
        let fail_action = fail_closed_action(profile);
        state.blocked_reasons.push(reason.clone());
        state.final_action = escalate_action(state.final_action, fail_action);
        state.working_bytes = None;
        let status = match fail_action {
            _ if was_busy => BUSY,
            GatekeeperAction::Quarantine => "quarantined",
            _ => "blocked",
        };
        (status, reason)
    } else {
        (coverage, summary)
    };
    state.stages.push(GatekeeperStageOutcome {
        stage: "vuln_sbom".to_string(),
        status: status.to_string(),
        detail,
    });

    if matches!(
        state.final_action,
        GatekeeperAction::Allow | GatekeeperAction::Sanitize
    ) && state.working_bytes.is_none()
    {
        // Whoever gets this answer could take the file that was sent for the one that may go.
        let reason = "There is no file that may go".to_string();
        state.blocked_reasons.push(reason);
        state.final_action = fail_closed_action(profile);
    }
    let allowed = matches!(
        state.final_action,
        GatekeeperAction::Allow | GatekeeperAction::Sanitize
    );

    let is_held_for_score_alone = state.final_action == GatekeeperAction::Quarantine
        && threat_score >= profile.max_threat_score
        && state.blocked_reasons.len() == 1;
    // What is wrong with the file is still in `blocked_reasons`, so the same people as before have to decide.
    let held_bytes = held_bytes
        .filter(|_| !allowed && (is_held_for_score_alone || state.without_data.is_some()));
    if !allowed && held_bytes.is_none() && state.without_data.is_some() {
        state.note_that_the_data_is_still_there();
    }

    let decision = GatekeeperDecision {
        profile_name: profile.name.clone(),
        final_action: state.final_action,
        allowed,
        sanitized: state.sanitized,
        redacted: state.without_data.is_some(),
        copy_only_lacks_data: held_bytes.is_some() && !is_held_for_score_alone,
        blocked_reasons: std::mem::take(&mut state.blocked_reasons),
        true_type: state.true_type.clone(),
        threat_score,
        dlp_matches: state.dlp_matches,
        cve_count,
        stages: std::mem::take(&mut state.stages),
    };

    GatekeeperEvalOutput {
        decision,
        output_bytes: if allowed {
            state.working_bytes.take()
        } else {
            None
        },
        held_bytes,
        dlp_report: state.dlp_report.take(),
        cdr_report,
        sbom_report: sbom_rep,
    }
}

fn is_sbom_manifest_entry_name(name: &str) -> bool {
    let base = name
        .replace('\\', "/")
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "cargo.toml"
            | "cargo.lock"
            | "package.json"
            | "package-lock.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "requirements.txt"
            | "pipfile.lock"
            | "poetry.lock"
            | "go.mod"
            | "go.sum"
            | "pom.xml"
            | "composer.json"
            | "composer.lock"
            | "metadata"
            | "pkg-info"
            | "manifest.mf"
            | "gemfile.lock"
    ) || base.ends_with(".pom")
        || base.ends_with(".csproj")
}

fn is_zip_like_archive(bytes: &[u8], file_type: &str, filename: &str) -> bool {
    if bytes.len() >= 4
        && (&bytes[..4] == b"PK\x03\x04"
            || &bytes[..4] == b"PK\x05\x06"
            || &bytes[..4] == b"PK\x07\x08")
    {
        return true;
    }
    let ft = file_type.to_ascii_lowercase();
    if ft.starts_with("archive/zip")
        || ft.starts_with("archive/jar")
        || ft.starts_with("java/jar")
        || ft.starts_with("android/apk")
    {
        return true;
    }
    let lower = filename.to_ascii_lowercase();
    lower.ends_with(".zip")
        || lower.ends_with(".jar")
        || lower.ends_with(".war")
        || lower.ends_with(".ear")
        || lower.ends_with(".whl")
        || lower.ends_with(".apk")
}

fn is_gzip_like_archive(bytes: &[u8], file_type: &str, filename: &str) -> bool {
    if bytes.len() >= 2 && bytes[0] == 0x1F && bytes[1] == 0x8B {
        return true;
    }
    let ft = file_type.to_ascii_lowercase();
    let lower = filename.to_ascii_lowercase();
    ft.contains("gzip") || lower.ends_with(".tar.gz") || lower.ends_with(".tgz")
}

fn is_tar_like_archive(bytes: &[u8], file_type: &str, filename: &str) -> bool {
    (bytes.len() >= 265 && &bytes[257..262] == b"ustar")
        || file_type.to_ascii_lowercase().contains("tar")
        || filename.to_ascii_lowercase().ends_with(".tar")
}

/// Inspect archive headers/limits matching `gantry_services::sbom_vuln` extraction bounds so
/// malformed, encrypted, truncated, or over-limit archives fail closed when CVE blocking is active
/// (`X-5793d51592`).
fn inspect_sbom_archive_integrity(bytes: &[u8], file_type: &str, filename: &str) -> Option<String> {
    if is_zip_like_archive(bytes, file_type, filename) {
        return inspect_zip_integrity(bytes);
    }
    if is_gzip_like_archive(bytes, file_type, filename) {
        return inspect_gzip_integrity(bytes);
    }
    if is_tar_like_archive(bytes, file_type, filename) {
        return inspect_tar_integrity(bytes);
    }
    gantry_services::sbom_vuln::unsupported_archive_reason(file_type, filename)
}

fn inspect_zip_integrity(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 22 {
        return Some("ZIP archive is truncated (shorter than EOCD header)".to_string());
    }
    let search_start = bytes.len().saturating_sub(22 + 65_535);
    let mut eocd_pos = None;
    let mut pos = bytes.len() - 22;
    loop {
        if &bytes[pos..pos + 4] == b"PK\x05\x06" {
            let comment_len = u16::from_le_bytes([bytes[pos + 20], bytes[pos + 21]]) as usize;
            if pos + 22 + comment_len == bytes.len() {
                eocd_pos = Some(pos);
                break;
            }
        }
        if pos == search_start {
            break;
        }
        pos -= 1;
    }
    let Some(eocd) = eocd_pos else {
        return Some("ZIP archive is malformed or truncated (missing EOCD record)".to_string());
    };

    let total_entries = u16::from_le_bytes([bytes[eocd + 10], bytes[eocd + 11]]) as usize;
    let cd_size = u32::from_le_bytes([
        bytes[eocd + 12],
        bytes[eocd + 13],
        bytes[eocd + 14],
        bytes[eocd + 15],
    ]) as usize;
    let cd_offset = u32::from_le_bytes([
        bytes[eocd + 16],
        bytes[eocd + 17],
        bytes[eocd + 18],
        bytes[eocd + 19],
    ]) as usize;

    if total_entries == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF {
        return Some("ZIP64 archive exceeds SBOM inspection limits".to_string());
    }
    if total_entries > MAX_ARCHIVE_METADATA_ENTRIES {
        return Some(format!(
            "ZIP archive contains {total_entries} entries, exceeding SBOM limit of {MAX_ARCHIVE_METADATA_ENTRIES}"
        ));
    }
    let Some(cd_end) = cd_offset.checked_add(cd_size) else {
        return Some("ZIP central directory bounds overflow".to_string());
    };
    if cd_end > eocd {
        return Some("ZIP central directory is truncated or corrupt".to_string());
    }

    let mut cursor = cd_offset;
    let mut total_manifest_bytes: usize = 0;
    for _ in 0..total_entries {
        if cursor + 46 > cd_end || &bytes[cursor..cursor + 4] != b"PK\x01\x02" {
            return Some(
                "ZIP central directory entry header is malformed or truncated".to_string(),
            );
        }
        let flags = u16::from_le_bytes([bytes[cursor + 8], bytes[cursor + 9]]);
        if (flags & 0x0001) != 0 || (flags & 0x0040) != 0 {
            return Some(
                "ZIP archive contains encrypted entry that cannot be inspected for CVEs"
                    .to_string(),
            );
        }
        let uncomp_size = u32::from_le_bytes([
            bytes[cursor + 24],
            bytes[cursor + 25],
            bytes[cursor + 26],
            bytes[cursor + 27],
        ]) as usize;
        let name_len = u16::from_le_bytes([bytes[cursor + 28], bytes[cursor + 29]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[cursor + 30], bytes[cursor + 31]]) as usize;
        let comment_len = u16::from_le_bytes([bytes[cursor + 32], bytes[cursor + 33]]) as usize;
        let local_offset = u32::from_le_bytes([
            bytes[cursor + 42],
            bytes[cursor + 43],
            bytes[cursor + 44],
            bytes[cursor + 45],
        ]) as usize;

        let name_start = cursor + 46;
        let Some(name_end) = name_start.checked_add(name_len) else {
            return Some("ZIP entry name length overflow".to_string());
        };
        let Some(next_cursor) = name_end
            .checked_add(extra_len)
            .and_then(|v| v.checked_add(comment_len))
        else {
            return Some("ZIP central directory entry length overflow".to_string());
        };
        if next_cursor > cd_end {
            return Some("ZIP central directory entry is truncated".to_string());
        }
        if local_offset + 30 > eocd || &bytes[local_offset..local_offset + 4] != b"PK\x03\x04" {
            return Some("ZIP local file header is missing or corrupted".to_string());
        }

        let Ok(entry_name) = std::str::from_utf8(&bytes[name_start..name_end]) else {
            return Some("ZIP entry contains invalid UTF-8 filename".to_string());
        };
        if is_sbom_manifest_entry_name(entry_name) {
            if uncomp_size == 0xFFFF_FFFF || uncomp_size > MAX_MANIFEST_ENTRY_BYTES {
                return Some(format!(
                    "ZIP manifest entry '{entry_name}' has more than {} MiB",
                    MAX_MANIFEST_ENTRY_BYTES >> 20
                ));
            }
            total_manifest_bytes = total_manifest_bytes.saturating_add(uncomp_size);
            if total_manifest_bytes > MAX_TOTAL_EXTRACTED_BYTES {
                return Some(format!(
                    "ZIP archive has more than {} MiB of package lists",
                    MAX_TOTAL_EXTRACTED_BYTES >> 20
                ));
            }
        }
        cursor = next_cursor;
    }

    None
}

fn inspect_gzip_integrity(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 18 || bytes[0] != 0x1F || bytes[1] != 0x8B || bytes[2] != 0x08 {
        return Some("GZIP archive is malformed or truncated".to_string());
    }
    if (bytes[3] & 0xE0) != 0 {
        return Some("GZIP header has invalid reserved flag bits".to_string());
    }
    let isize_val = u32::from_le_bytes([
        bytes[bytes.len() - 4],
        bytes[bytes.len() - 3],
        bytes[bytes.len() - 2],
        bytes[bytes.len() - 1],
    ]) as usize;
    if isize_val > MAX_TOTAL_EXTRACTED_BYTES || bytes.len() > MAX_TOTAL_EXTRACTED_BYTES {
        return Some(format!(
            "GZIP stream has more than {} MiB (declared ISIZE={isize_val})",
            MAX_TOTAL_EXTRACTED_BYTES >> 20
        ));
    }
    None
}

fn inspect_tar_integrity(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 512 {
        return Some("TAR archive is truncated (shorter than 512-byte header)".to_string());
    }
    let mut offset = 0usize;
    let mut entries = 0usize;
    let mut total_manifest_bytes = 0usize;

    while offset + 512 <= bytes.len() {
        let hdr = &bytes[offset..offset + 512];
        if hdr.iter().all(|&b| b == 0) {
            return None;
        }
        // Verify standard unsigned TAR header checksum
        let chksum_str = match std::str::from_utf8(&hdr[148..156]) {
            Ok(v) => v.trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace()),
            Err(_) => return Some("TAR header has non-UTF-8 checksum".to_string()),
        };
        let expected_chksum = match u32::from_str_radix(chksum_str, 8) {
            Ok(v) => v,
            Err(_) => return Some("TAR header has invalid octal checksum".to_string()),
        };
        let mut computed: u32 = 0;
        for (i, &b) in hdr.iter().enumerate() {
            computed += if (148..156).contains(&i) {
                b' ' as u32
            } else {
                b as u32
            };
        }
        if computed != expected_chksum {
            return Some("TAR header checksum mismatch (corrupted archive)".to_string());
        }

        entries += 1;
        if entries > MAX_ARCHIVE_METADATA_ENTRIES {
            return Some(format!(
                "TAR archive exceeds SBOM entry limit of {MAX_ARCHIVE_METADATA_ENTRIES}"
            ));
        }

        let size_field = &hdr[124..136];
        let entry_size: u64 = if (size_field[0] & 0x80) != 0 {
            // GNU base-256 size encoding
            let mut acc = 0u64;
            for &b in &size_field[4..12] {
                acc = (acc << 8) | (b as u64);
            }
            acc
        } else {
            let s = match std::str::from_utf8(size_field) {
                Ok(v) => v.trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace()),
                Err(_) => return Some("TAR entry has non-UTF-8 size field".to_string()),
            };
            if s.is_empty() {
                0
            } else {
                match u64::from_str_radix(s, 8) {
                    Ok(v) => v,
                    Err(_) => return Some("TAR entry has invalid octal size field".to_string()),
                }
            }
        };

        let name_raw = hdr[0..100].split(|&b| b == 0).next().unwrap_or(&[]);
        let entry_name = String::from_utf8_lossy(name_raw);
        let data_start = offset + 512;
        let Ok(size_usize) = usize::try_from(entry_size) else {
            return Some("TAR entry size overflows addressable range".to_string());
        };
        let Some(data_end) = data_start.checked_add(size_usize) else {
            return Some("TAR entry bounds overflow".to_string());
        };
        if data_end > bytes.len() {
            return Some("TAR archive is truncated mid-entry".to_string());
        }

        if is_sbom_manifest_entry_name(&entry_name) {
            if size_usize > MAX_MANIFEST_ENTRY_BYTES {
                return Some(format!(
                    "TAR manifest entry '{entry_name}' has more than {} MiB",
                    MAX_MANIFEST_ENTRY_BYTES >> 20
                ));
            }
            total_manifest_bytes = total_manifest_bytes.saturating_add(size_usize);
            if total_manifest_bytes > MAX_TOTAL_EXTRACTED_BYTES {
                return Some(format!(
                    "TAR archive has more than {} MiB of package lists",
                    MAX_TOTAL_EXTRACTED_BYTES >> 20
                ));
            }
        }

        let padded = (size_usize + 511) & !511;
        offset = match data_start.checked_add(padded) {
            Some(next) => next,
            None => return Some("TAR archive offset overflow".to_string()),
        };
    }

    if offset < bytes.len() {
        return Some("TAR archive has trailing truncated block".to_string());
    }
    None
}

/// Why a file was not cleaned. More than the first few problems help nobody.
fn problems(report: &CdrAnalysisReport) -> String {
    const SHOWN: usize = 3;
    let mut all: Vec<&str> = Vec::new();
    for item in &report.issue_items {
        if !all.contains(&item.description.as_str()) {
            all.push(&item.description);
        }
    }
    match all.len() {
        0 => "its policy does not allow what is in it".to_string(),
        count if count > SHOWN => {
            format!("{}; and {} more", all[..SHOWN].join("; "), count - SHOWN)
        }
        _ => all.join("; "),
    }
}

fn packages_and_vulnerabilities(report: &SbomVulnReport) -> String {
    let count = |n: usize, one: &str, many: &str| match n {
        1 => format!("1 {one}"),
        n => format!("{n} {many}"),
    };
    let packages = report.components.len();
    let mut said = Vec::new();
    if packages == 0 {
        return report
            .version_notice()
            .unwrap_or_else(|| "Gantry identified no packages in a supported format".to_string());
    }
    let vulnerabilities = &report.vulnerabilities;
    let without_severity = vulnerabilities
        .iter()
        .filter(|v| v.severity == CveSeverity::Unknown)
        .count();
    let unrated = match without_severity {
        0 => String::new(),
        n => format!(", {n} of them without a known severity"),
    };
    said.push(format!(
        "{}, {}{unrated}.",
        count(packages, "software package", "software packages"),
        count(
            vulnerabilities.len(),
            "known vulnerability",
            "known vulnerabilities"
        ),
    ));
    said.extend(report.warnings.iter().chain(&report.remarks).cloned());
    said.join(" ").trim_end_matches('.').to_string()
}

fn escalate_action(current: GatekeeperAction, next: GatekeeperAction) -> GatekeeperAction {
    fn rank(a: GatekeeperAction) -> u8 {
        match a {
            GatekeeperAction::Allow => 0,
            GatekeeperAction::Sanitize => 1,
            GatekeeperAction::Quarantine => 2,
            GatekeeperAction::Block => 3,
        }
    }
    if rank(next) > rank(current) {
        next
    } else {
        current
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gantry_services::dlp::{DlpCategory, DlpCustomRule, DlpSeverity};

    #[test]
    fn dlp_redact_mode_fails_closed_on_unredactable_binary() {
        let mut profile = GatekeeperProfile::preset_zero_trust();
        profile.cdr_enabled = false;
        profile.cve_gate = CveSeverityGate::None;
        profile.verify_true_type = false;

        // Binary payload with embedded AWS key (not inline-redactable)
        let mut payload = vec![0x00u8, 0x01, 0x02, 0x7f, 0x80, 0x81];
        payload.extend_from_slice(b"AKIAIOSFODNN7EXAMPLE");
        payload.extend_from_slice(&[0x00, 0xff, 0xfe]);

        let out = evaluate_gatekeeper(
            &payload,
            "blob.bin",
            0,
            "TLP:CLEAR",
            &profile,
            &CdrPolicy::preset_default(),
            &DlpPolicy::preset_redact(),
        );
        assert!(
            !out.decision.allowed,
            "DLP Redact must fail closed on unredactable binary"
        );
        assert!(out.output_bytes.is_none());
        assert!(matches!(
            out.decision.final_action,
            GatekeeperAction::Block | GatekeeperAction::Quarantine
        ));
    }

    #[test]
    fn a_file_held_for_its_score_alone_has_a_cleaned_copy() {
        let page = b"<html><body><p>Plan</p><script>alert(1)</script></body></html>";
        let evaluate = |action, file: &[u8]| {
            let mut profile = GatekeeperProfile::preset_default();
            profile.on_threat_action = action;
            profile.dlp_mode = DlpGateMode::Block;
            evaluate_gatekeeper(
                file,
                "plan.html",
                profile.max_threat_score,
                "TLP:CLEAR",
                &profile,
                &CdrPolicy::preset_default(),
                &DlpPolicy::preset_default(),
            )
        };
        let held = evaluate(GatekeeperAction::Quarantine, page);
        assert!(!held.decision.allowed && held.output_bytes.is_none());
        let copy = String::from_utf8(held.held_bytes.clone().unwrap()).unwrap();
        assert!(copy.contains("Plan") && !copy.contains("alert"), "{copy}");
        assert_eq!(held.cleaned_bytes(), Some(copy.as_bytes()));

        // Not if the profile blocks it, nor if something else holds it as well.
        let blocked = evaluate(GatekeeperAction::Block, page);
        assert!(blocked.cleaned_bytes().is_none());
        let card = b"<p>4111 1111 1111 1111</p><script>alert(1)</script>";
        let twice = evaluate(GatekeeperAction::Quarantine, card);
        assert_eq!(twice.decision.blocked_reasons.len(), 2);
        assert!(twice.cleaned_bytes().is_none());
    }

    /// What a reviewer can release, and what the decision says about it, have to be the same.
    #[test]
    fn a_held_file_whose_data_was_blacked_out_has_a_copy_without_it() {
        let card = "4111 1111 1111 1111";
        let evaluate = |action, name: &str, file: String, change: fn(&mut GatekeeperProfile)| {
            let mut profile = GatekeeperProfile::preset_zero_trust();
            profile.on_threat_action = action;
            change(&mut profile);
            evaluate_gatekeeper(
                file.as_bytes(),
                name,
                profile.max_threat_score,
                "TLP:CLEAR",
                &profile,
                &CdrPolicy::preset_default(),
                &DlpPolicy::preset_default(),
            )
        };
        let page = format!("<p>Plan, card {card}</p><script>alert(1)</script>");
        for action in [GatekeeperAction::Block, GatekeeperAction::Quarantine] {
            for (name, file) in [
                ("a.csv", format!("name,card\nKim,{card}\n")),
                ("a.html", page.clone()),
            ] {
                for change in [
                    |_: &mut GatekeeperProfile| (),
                    |it: &mut GatekeeperProfile| it.cdr_enabled = false,
                ] {
                    let held = evaluate(action, name, file.clone(), change);
                    assert!(!held.decision.allowed && held.output_bytes.is_none());
                    assert!(held.decision.redacted, "{name}");
                    let copy = String::from_utf8(held.held_bytes.unwrap()).unwrap();
                    assert!(!copy.contains(card), "{name}: {copy}");
                }
            }
        }
        // No cleaning for this kind of file, so there is no copy, and nothing says that there is one.
        let odd = evaluate(
            GatekeeperAction::Block,
            "a.bat",
            format!("echo {card}\n"),
            |it| {
                it.block_on_type_mismatch = false;
            },
        );
        assert!(!odd.decision.allowed);
        assert_eq!(odd.decision.redacted, odd.held_bytes.is_some());
        let stage = odd
            .decision
            .stages
            .iter()
            .find(|it| it.stage == "proactive_dlp");
        let status = stage.unwrap().status.as_str();
        assert_eq!(status == "redacted", odd.held_bytes.is_some(), "{stage:?}");
    }

    #[test]
    fn deep_cdr_unsupported_format_fails_closed_and_clears_output() {
        let mut profile = GatekeeperProfile::preset_zero_trust();
        profile.dlp_mode = DlpGateMode::Off;
        profile.cve_gate = CveSeverityGate::None;
        profile.verify_true_type = false;

        let payload = b"\x00\x01\x02\x03unsupported-binary-payload".to_vec();
        let out = evaluate_gatekeeper(
            &payload,
            "payload.bin",
            0,
            "TLP:CLEAR",
            &profile,
            &CdrPolicy::preset_default(),
            &DlpPolicy::preset_default(),
        );
        assert!(
            !out.decision.allowed,
            "CdrOutcome::Unsupported must fail closed when cdr_enabled=true"
        );
        assert!(out.output_bytes.is_none());
        let cdr_stage = out
            .decision
            .stages
            .iter()
            .find(|s| s.stage == "deep_cdr")
            .expect("deep_cdr stage");
        assert_eq!(cdr_stage.status, "unsupported");
    }

    #[test]
    fn coverage_project_versions_are_advisory_but_damage_and_known_risks_still_hold() {
        use std::io::{Cursor, Write};
        let mut profile = GatekeeperProfile::preset_default();
        profile.cdr_enabled = false;
        profile.verify_true_type = false;
        profile.dlp_mode = DlpGateMode::Off;
        profile.cve_gate = CveSeverityGate::High;
        let evaluate = |data: &[u8], name: &str| {
            evaluate_gatekeeper(
                data,
                name,
                0,
                "TLP:CLEAR",
                &profile,
                &CdrPolicy::preset_default(),
                &DlpPolicy::preset_default(),
            )
        };
        for damaged in [false, true] {
            let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
            for (name, body) in [
                (
                    "package-lock.json",
                    r#"{"packages":{"packages/app":{"name":"app"},"node_modules/app":{"link":true}}}"#,
                ),
                (
                    "node_modules/a/package.json",
                    r#"{"dependencies":{"one":"*","two":"workspace:*","three":"npm:other@1"}}"#,
                ),
                ("requirements.txt", "requests>=2.0\n"),
                ("other/package.json", if damaged { "{" } else { "{}" }),
            ] {
                zip.start_file(name, zip::write::SimpleFileOptions::default())
                    .unwrap();
                zip.write_all(body.as_bytes()).unwrap();
            }
            let out = evaluate(&zip.finish().unwrap().into_inner(), "project.zip");
            let stage = out
                .decision
                .stages
                .iter()
                .find(|s| s.stage == "vuln_sbom")
                .unwrap();
            assert_eq!(out.decision.allowed, !damaged, "{stage:?}");
            assert!(stage.detail.contains("5 dependencies"), "{stage:?}");
            assert_eq!(stage.detail.matches("5 dependencies").count(), 1);
            assert_eq!(stage.status == "partial", !damaged);
        }
        assert!(
            !evaluate("\u{feff}PyYAML==5.3.1\n".as_bytes(), "requirements.txt")
                .decision
                .allowed
        );
        assert!(
            !evaluate(b"a@1:\n  version \"1.0.0\"", "yarn.lock")
                .decision
                .allowed
        );
    }

    #[test]
    fn unreadable_manifests_keep_their_status_alone_and_inside_an_archive() {
        use std::io::{Cursor, Write};
        let broken = br#"{"packages":{"node_modules/a":{"version":"1"#;
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in [
            ("package-lock.json", broken.as_slice()),
            ("requirements.txt", b"sample==1.2\n"),
        ] {
            zip.start_file(name, zip::write::SimpleFileOptions::default())
                .unwrap();
            zip.write_all(data).unwrap();
        }
        let archive = zip.finish().unwrap().into_inner();
        for gate in [CveSeverityGate::None, CveSeverityGate::High] {
            let mut profile = GatekeeperProfile::preset_default();
            profile.cdr_enabled = false;
            profile.verify_true_type = false;
            profile.dlp_mode = DlpGateMode::Off;
            profile.cve_gate = gate;
            for (name, data) in [
                ("package-lock.json", broken.as_slice()),
                ("files.zip", archive.as_slice()),
            ] {
                let out = evaluate_gatekeeper(
                    data,
                    name,
                    0,
                    "TLP:CLEAR",
                    &profile,
                    &CdrPolicy::preset_default(),
                    &DlpPolicy::preset_default(),
                );
                let report = out.sbom_report.unwrap();
                assert!(report.truncated, "{name}");
                assert!(report
                    .cyclonedx_json
                    .to_string()
                    .contains("gantry:package_check"));
                assert_eq!(report.components.len(), usize::from(name == "files.zip"));
                let stage = out.decision.stages.last().unwrap();
                assert!(stage.detail.contains("manifest"), "{}", stage.detail);
                assert_eq!(out.decision.allowed, gate == CveSeverityGate::None);
                assert_eq!(out.output_bytes.is_some(), out.decision.allowed);
                assert_eq!(stage.status == "partial", out.decision.allowed);
            }
        }
    }

    #[test]
    fn a_report_only_match_in_the_copy_is_in_the_stage_too() {
        let mut profile = GatekeeperProfile::preset_default();
        profile.cdr_enabled = false;
        profile.dlp_mode = DlpGateMode::Detect;
        let policy = DlpPolicy::preset_default();
        let mut done = evaluate_gatekeeper(
            b"hello",
            "a.txt",
            0,
            "TLP:CLEAR",
            &profile,
            &CdrPolicy::preset_default(),
            &policy,
        );
        let mut found = done.dlp_report.clone().unwrap();
        found.total_matches = 2;
        note_data_in_copy(&mut done, Ok(found), &profile, &policy);
        assert!(done.decision.allowed);
        assert_eq!(done.decision.dlp_matches, 2);
        let stage = done
            .decision
            .stages
            .iter()
            .find(|it| it.stage == "proactive_dlp")
            .unwrap();
        assert_eq!(stage.status, "warn");
        assert!(stage.detail.contains('2') && stage.detail.contains("copy"));
    }

    #[test]
    fn a_refused_copy_stays_blocked_even_with_no_matches() {
        let mut profile = GatekeeperProfile::preset_default();
        profile.cdr_enabled = false;
        profile.dlp_mode = DlpGateMode::Detect;
        let policy = DlpPolicy::preset_default();
        let mut done = evaluate_gatekeeper(
            b"hello",
            "a.txt",
            0,
            "TLP:CLEAR",
            &profile,
            &CdrPolicy::preset_default(),
            &policy,
        );
        let mut found = done.dlp_report.clone().unwrap();
        found.blocked = true;
        found.truncated = true;
        note_data_in_copy(&mut done, Ok(found), &profile, &policy);
        assert!(!done.decision.allowed && done.output_bytes.is_none());
        let report = done.dlp_report.unwrap();
        assert!(report.blocked && report.truncated);
        assert_eq!(done.decision.dlp_matches, 0);
    }

    #[test]
    fn optional_package_checks_describe_what_ran_without_changing_the_decision() {
        let file = b"ordinary text";
        for gate in [CveSeverityGate::None, CveSeverityGate::High] {
            let mut profile = GatekeeperProfile::preset_default();
            profile.cve_gate = gate;
            profile.cdr_enabled = false;
            profile.dlp_mode = DlpGateMode::Off;
            let packages = || packages_in(file, "text/plain", "note.txt", "");
            let mut partial = packages();
            partial.report.truncated = true;
            let mut unreadable = packages();
            unreadable.problem = Some("Could not read the archive".into());
            for (answer, expected) in [
                (Ok(packages()), "pass"),
                (Err(NotAnswered::Busy), "skipped"),
                (Err(NotAnswered::Stopped("worker stopped".into())), "failed"),
                (Ok(partial), "partial"),
                (Ok(unreadable), "unreadable"),
            ] {
                let ident = identify_bytes_with_name(file, Some("note.txt"));
                let mut state = evaluate_stages_1_to_3(
                    file,
                    "note.txt",
                    ident,
                    0,
                    &profile,
                    &DlpPolicy::preset_default(),
                    None,
                );
                let out = finalize_stages_4_and_5(&mut state, 0, &profile, None, answer);
                let stage = out.decision.stages.last().unwrap();
                let allowed = gate == CveSeverityGate::None || expected == "pass";
                assert_eq!(out.decision.allowed, allowed, "{expected}");
                assert_eq!(out.output_bytes.is_some(), allowed);
                if allowed {
                    assert_eq!(stage.status, expected, "{}", stage.detail);
                } else {
                    assert!(matches!(
                        stage.status.as_str(),
                        "busy" | "blocked" | "quarantined"
                    ));
                }
            }
        }
    }

    #[test]
    fn vuln_sbom_fails_closed_on_malformed_and_oversized_archives() {
        let mut profile = GatekeeperProfile::preset_zero_trust();
        profile.dlp_mode = DlpGateMode::Off;
        profile.cdr_enabled = false;
        profile.verify_true_type = false;
        profile.cve_gate = CveSeverityGate::High;

        // Truncated/corrupted ZIP header
        let malformed_zip = b"PK\x03\x04not-a-valid-zip-archive";
        let out = evaluate_gatekeeper(
            malformed_zip,
            "broken.zip",
            0,
            "TLP:CLEAR",
            &profile,
            &CdrPolicy::preset_default(),
            &DlpPolicy::preset_default(),
        );
        assert!(!out.decision.allowed);
        assert!(out.output_bytes.is_none());
        let sbom_stage = out
            .decision
            .stages
            .iter()
            .find(|s| s.stage == "vuln_sbom")
            .expect("vuln_sbom stage");
        assert_ne!(sbom_stage.status, "pass");
    }

    #[tokio::test]
    async fn evaluate_gatekeeper_with_cdr_fails_closed_on_runner_error() {
        let mut profile = GatekeeperProfile::preset_zero_trust();
        profile.dlp_mode = DlpGateMode::Off;
        profile.cve_gate = CveSeverityGate::None;
        profile.verify_true_type = false;

        let out = evaluate_gatekeeper_with_cdr(
            b"col1,col2\n1,2\n",
            "report.csv",
            0,
            "TLP:CLEAR",
            &profile,
            &CdrPolicy::preset_default(),
            &DlpPolicy::preset_default(),
            |_bytes, _ft, _name, _pol| async { Err(anyhow::anyhow!("sandbox worker OOM killed")) },
        )
        .await;
        assert!(!out.decision.allowed);
        assert!(out.output_bytes.is_none());
        let cdr_stage = out
            .decision
            .stages
            .iter()
            .find(|s| s.stage == "deep_cdr")
            .expect("deep_cdr stage");
        assert_eq!(cdr_stage.status, "error");
    }

    /// Only that mode does what the policy says. The others report, redact, or block everything.
    #[test]
    fn a_dlp_policy_counts_as_it_was_written_if_the_profile_says_so() {
        let cdr = CdrPolicy::preset_default();
        let mut dlp = DlpPolicy::preset_default();
        dlp.pii_action = DlpAction::Redact;
        dlp.custom_rules = vec![DlpCustomRule {
            id: "D".to_string(),
            name: "Docket".to_string(),
            pattern: "CAB-[0-9]+".to_string(),
            category: DlpCategory::Custom,
            severity: DlpSeverity::High,
            action: DlpAction::Block,
        }];
        let check = |text: &str, mode: DlpGateMode| {
            let mut profile = GatekeeperProfile::preset_default();
            profile.dlp_mode = mode;
            profile.cdr_enabled = false;
            let eval = evaluate_gatekeeper(
                text.as_bytes(),
                "a.txt",
                0,
                "TLP:CLEAR",
                &profile,
                &cdr,
                &dlp,
            );
            let text = eval.output_bytes.map(|b| String::from_utf8(b).unwrap());
            (eval.decision.allowed, text)
        };
        assert!(!check("See CAB-1", DlpGateMode::Policy).0);
        assert!(check("See CAB-1", DlpGateMode::Detect).0);
        let (is_allowed, text) = check("Ask jo@agency.test", DlpGateMode::Policy);
        assert!(is_allowed);
        assert!(text.unwrap().contains("[REDACTED]"));
        // The policy only reports this, and the profile has no say in it.
        let key = "AKIAIOSFODNN7EXAMPLE";
        let (is_allowed, text) = check(key, DlpGateMode::Policy);
        assert!(is_allowed && text.is_none_or(|t| t.contains(key)));
        assert!(!check(key, DlpGateMode::Block).0);
    }
}
