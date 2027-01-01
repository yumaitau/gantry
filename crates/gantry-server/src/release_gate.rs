//! The one place that decides whether a file that was checked may leave by itself.
//!
//! Transfers, uploads of partners, connectors, and diodes all ask [`rule`]. It wants to see that every check has
//! finished, and it does not trust what it does not know: a stage that is missing, or that ended in a way that has no
//! name here, holds the file.

use gantry_core::{ContentInspectionReport, GatekeeperEvalOutput, ReleaseScan};
use gantry_models::{
    CdrPolicy, CveSeverityGate, DirectionalEvalResult, DirectionalPolicy, GatekeeperProfile,
    QuarantineReason, QuarantineStatus,
};
use gantry_services::dlp::DlpPolicy;
use gantry_store::Datastore;
use serde_json::json;

use crate::error::ApiResult;
use crate::policies;
use crate::routes::transfers::{
    apply_content_reasons, collect_quarantine_reasons, push_unique_reason,
};
use crate::state::AppState;

/// The rules that a file is checked with, as they were when that began.
#[derive(Debug, Clone)]
pub(crate) struct Rules {
    pub profile: GatekeeperProfile,
    pub cdr: CdrPolicy,
    pub dlp: DlpPolicy,
    pub policy: DirectionalPolicy,
}

impl Rules {
    pub fn read(db: &Datastore, profile: &str, policy: &str) -> ApiResult<Self> {
        let profile = policies::gatekeeper_profile(db, profile)?;
        Ok(Self {
            cdr: policies::cdr_policy(db, &profile.cdr_policy_name)?,
            dlp: policies::dlp_policy(db, &profile.dlp_policy_name)?,
            policy: policies::directional_policy(db, policy)?,
            profile,
        })
    }

    /// Whether a profile and its rules are still the same, where there is no transfer policy.
    pub fn profile_still_counts(
        db: &Datastore,
        (profile, cdr, dlp): (&GatekeeperProfile, &CdrPolicy, &DlpPolicy),
        fallback: bool,
    ) -> bool {
        let now = || -> ApiResult<_> {
            let now = if fallback {
                db.get_gatekeeper_profile("default")?
                    .unwrap_or_else(GatekeeperProfile::preset_default)
            } else {
                policies::gatekeeper_profile(db, &profile.name)?
            };
            let cdr = policies::cdr_policy(db, &now.cdr_policy_name)?;
            let dlp = policies::dlp_policy(db, &now.dlp_policy_name)?;
            Ok(json!([now, cdr, dlp]))
        };
        now().is_ok_and(|now| now == json!([profile, cdr, dlp]))
    }

    /// Whether they are still the same. A check can take minutes, and somebody tightens a rule because of something that
    /// has just happened. Rules that cannot be read have changed.
    pub fn still_count(&self, db: &Datastore) -> bool {
        let as_json = |it: &Self| json!([it.profile, it.cdr, it.dlp, it.policy]);
        Self::read(db, &self.profile.name, &self.policy.name)
            .is_ok_and(|now| as_json(&now) == as_json(self))
    }
}

/// What the checks have found.
pub(crate) struct Evidence<'a> {
    /// With what became known since, and with the scan of the copy.
    pub scan: &'a ReleaseScan,
    pub gatekeeper: &'a GatekeeperEvalOutput,
    pub content: &'a ContentInspectionReport,
    pub direction: &'a DirectionalEvalResult,
    /// Why the file could not be opened, if it is locked.
    pub not_opened: Option<String>,
    pub rules: &'a Rules,
    /// Whoever sent it wants somebody to look at it soon, and why.
    pub urgent: Option<Option<&'a str>>,
    /// Anything else that a person has to decide about.
    pub also: Vec<(QuarantineReason, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub(crate) enum Ruling {
    Goes,
    /// A reviewer decides.
    Waits,
    /// Nobody can let it go.
    Refused,
}

impl Ruling {
    pub fn status(self) -> QuarantineStatus {
        match self {
            Self::Goes => QuarantineStatus::ApprovedReleased,
            Self::Waits => QuarantineStatus::PendingReview,
            Self::Refused => QuarantineStatus::Rejected,
        }
    }
}

/// The checks that every file goes through, and how each of them can end if the file may go. Whatever else a stage says
/// means that it found something, or that it did not finish.
const STAGES: &[(&str, &[&str])] = &[
    ("true_type", &["pass", "warn", "skipped"]),
    ("malware_scan", &["pass", "warn"]),
    ("proactive_dlp", &["pass", "warn", "redacted", "skipped"]),
    ("deep_cdr", &["pass", "sanitized", "skipped"]),
    // Gatekeeper denies failed required checks and blocking advisories. A readable
    // manifest without a fixed version can still be allowed with partial coverage.
    ("vuln_sbom", &["pass", "partial"]),
];

/// The endings of a stage that say that nobody knows what is in the file.
const NOT_FINISHED: &[&str] = &["error", "busy", "incomplete"];

/// Checks that did not finish or did not take place.
pub(crate) fn unfinished_stages(gatekeeper: &GatekeeperEvalOutput) -> Vec<&'static str> {
    let ended = |name: &str| {
        let mut stages = gatekeeper.decision.stages.iter();
        stages
            .find(|it| it.stage == name)
            .map(|it| it.status.as_str())
    };
    let names = STAGES.iter().map(|(name, _)| *name);
    names
        .filter(|name| ended(name).is_none_or(|it| NOT_FINISHED.contains(&it)))
        .collect()
}

/// Whether the Gatekeeper lets the file go, and each of its stages ended in a way that allows that.
fn lets_it_go(gatekeeper: &GatekeeperEvalOutput, rules: &Rules) -> bool {
    let decision = &gatekeeper.decision;
    let is_fine = |(name, fine): &(&str, &[&str])| {
        let mut stages = decision
            .stages
            .iter()
            .filter(|it| it.stage == *name)
            .peekable();
        stages.peek().is_some()
            && stages.all(|it| {
                fine.contains(&it.status.as_str())
                    || match (*name, it.status.as_str()) {
                        ("proactive_dlp", "partial") => !rules.policy.require_dlp_clean,
                        ("vuln_sbom", "unreadable" | "skipped" | "failed") => {
                            rules.profile.cve_gate == CveSeverityGate::None
                        }
                        _ => false,
                    }
            })
    };
    decision.allowed && STAGES.iter().all(is_fine)
}

/// Decide, and say why if the file does not go.
pub(crate) fn rule(
    state: &AppState,
    evidence: Evidence<'_>,
) -> (Ruling, Vec<QuarantineReason>, Vec<String>) {
    let Evidence {
        scan,
        gatekeeper,
        content,
        direction,
        not_opened,
        rules,
        urgent,
        also,
    } = evidence;
    let rules_count = rules.still_count(state.db());
    let revoked =
        scan.relied_on_acceptance && !matches!(state.db().without_antivirus(), Ok(Some(_)));
    let goes = !revoked
        && lets_it_go(gatekeeper, rules)
        && scan.complete
        && !scan.known_malware
        && scan.hold_reason.is_none()
        && direction.allowed
        && !direction.requires_human_approval
        && not_opened.is_none()
        && content.hold_reasons.is_empty()
        && !content.is_unread
        && !content.block_recommended
        && urgent.is_none()
        && also.is_empty()
        && rules_count;
    if goes {
        return (Ruling::Goes, Vec::new(), Vec::new());
    }

    let is_urgent = urgent.is_some();
    let (mut reasons, mut details) =
        collect_quarantine_reasons(gatekeeper, Some(direction), is_urgent, urgent.flatten());
    note_scan(scan, &mut reasons, &mut details);
    if revoked && !scan.lacks_antivirus {
        push_unique_reason(&mut reasons, QuarantineReason::NotChecked);
        details.push(gantry_core::NO_ANTIVIRUS.to_string());
    }
    for stage in unfinished_stages(gatekeeper) {
        push_unique_reason(&mut reasons, QuarantineReason::NotChecked);
        // The scan and the Gatekeeper mostly say why themselves.
        if details.is_empty() {
            details.push(format!("The check '{stage}' did not finish"));
        }
    }
    apply_content_reasons(&mut reasons, &mut details, not_opened, content);
    for (reason, detail) in also {
        push_unique_reason(&mut reasons, reason);
        details.push(detail);
    }
    if !rules_count {
        push_unique_reason(&mut reasons, QuarantineReason::ManualHold);
        details.push(
            "Somebody changed the rules while the file was checked. Send it again, so that the new ones count"
                .to_string(),
        );
    }
    if reasons.is_empty() {
        push_unique_reason(&mut reasons, QuarantineReason::NotChecked);
        details.push("Not every check ended in a way that lets a file go".to_string());
    }
    let is_refused = content.block_recommended || scan.known_malware;
    match is_refused {
        true => (Ruling::Refused, reasons, details),
        false => (Ruling::Waits, reasons, details),
    }
}

/// What the scan says about the file, for the people who decide.
pub(crate) fn note_scan(
    scan: &ReleaseScan,
    reasons: &mut Vec<QuarantineReason>,
    details: &mut Vec<String>,
) {
    if scan.known_malware {
        push_unique_reason(reasons, QuarantineReason::ThreatScoreExceeded);
        details.push("This is known malware, so nobody can let it go".to_string());
    }
    let Some(why) = &scan.hold_reason else {
        return;
    };
    // Nobody knows what is in the file. That needs at least the approval that it would need if something was found.
    push_unique_reason(
        reasons,
        match scan.complete {
            true => QuarantineReason::ManualHold,
            false => QuarantineReason::NotChecked,
        },
    );
    if !details.contains(why) {
        details.push(why.clone());
    }
}
