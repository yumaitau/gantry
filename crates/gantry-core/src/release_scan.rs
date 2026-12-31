//! The malware scan every file must pass before Gantry releases it across a boundary.
//!
//! Transfers, external shares, connectors, the SMTP gateway, diode ingest, and ICAP all call
//! [`GantryEngine::scan_for_release`]. It never returns an error for the caller to mishandle: a
//! scan that did not finish comes back as a [`ReleaseScan`] with a `hold_reason`.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use gantry_models::{
    AnalysisError, AnalysisResult, ContainedFile, ErrorType, GatekeeperAction, GatekeeperDecision,
    ResultSection, Submission, Verdict,
};
use gantry_services::ScanEngineAvailability;
use gantry_store::StoreResult;
use gantry_store::SubmissionFileEdge;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tracing::warn;

use crate::dispatcher::build_effective_service_params;
use crate::error::{CoreError, CoreResult};
use crate::ingester::GantryEngine;
use crate::ingress::{IngressOptions, PersistMode, StrelkaScanEvent};

/// Services that enrich a report or duplicate a later Gatekeeper stage. Losing one of these does
/// not mean malware went unchecked, so their failures do not hold a file.
const NON_GATING_SERVICES: &[&str] = &[
    "MetaDefender",
    "VirusTotal",
    "CapeSandbox",
    "MicrosoftDefenderCloud",
    "CdrSanitizer",
    "ProactiveDlp",
    "VulnSbom",
];

/// Heuristics raised only by an exact match against known malware.
const ON_THE_BADLIST: &str = "SB-1";
const KNOWN_MALWARE_HEURISTICS: &[&str] =
    &[ON_THE_BADLIST, "CLAMAV-1", "MDE-1", "MDCORE-1", "ICAPAV-1"];

/// Heuristics an engine raises to say it could not scan. Fail-closed modes report an outage this
/// way instead of returning an error.
const SCAN_FAILED_HEURISTICS: &[&str] = &["CLAMAV-2", "ICAPAV-3", "MDCORE-3", "MDE-2"];

/// The points that engines gave because they could not scan. They hold a file that is on its way out, but nobody has
/// found anything in it.
pub(crate) fn points_for_outages(sections: &[ResultSection]) -> i32 {
    let points = |section: &ResultSection| {
        let heuristic = section.heuristic.as_ref();
        let heuristic =
            heuristic.filter(|it| SCAN_FAILED_HEURISTICS.contains(&it.heur_id.as_str()));
        let own = heuristic.map_or(0, |it| it.score);
        own.saturating_add(points_for_outages(&section.subsections))
    };
    sections.iter().map(points).fold(0, i32::saturating_add)
}

/// A submission with the scores of what was found in it, for whoever acts on that or is told about it. An engine
/// that is down can give points to every file.
pub fn as_found(submission: &Submission, results: &BTreeMap<String, AnalysisResult>) -> Submission {
    let mut found = submission.clone();
    // Old submissions have only the highest score.
    if found.per_file_scores.is_empty() {
        for result in results.values() {
            let score = found
                .per_file_scores
                .entry(result.sha256.to_ascii_lowercase());
            let score = score.or_insert(0);
            *score = score.saturating_add(result.score);
        }
    }
    let mut all = 0i32;
    for result in results.values() {
        let points = points_for_outages(&result.sections);
        all = all.saturating_add(points);
        let score = found
            .per_file_scores
            .get_mut(&result.sha256.to_ascii_lowercase());
        if let Some(score) = score {
            *score = score.saturating_sub(points);
        }
    }
    if all > 0 {
        let highest = found.per_file_scores.values().copied().max();
        found.max_score = highest.unwrap_or_else(|| submission.max_score.saturating_sub(all));
        found.verdict = Verdict::from_score(found.max_score);
    }
    found
}

/// The same for other programs, which get the submitted files and not what was in them: each of those has the
/// highest score of everything that came out of it.
pub fn as_found_in_each_file(
    submission: &Submission,
    results: &BTreeMap<String, AnalysisResult>,
    edges: &[SubmissionFileEdge],
) -> Submission {
    let mut found = as_found(submission, results);
    let mut inside: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for edge in edges {
        if let Some(parent) = &edge.parent_sha256 {
            inside.entry(parent).or_default().push(&edge.sha256);
        }
    }
    let highest_in = |root: &str| {
        let (mut seen, mut to_do) = (BTreeSet::from([root]), vec![root]);
        let mut highest = None;
        while let Some(file) = to_do.pop() {
            highest = highest.max(found.per_file_scores.get(file).copied());
            let new = inside.get(file).into_iter().flatten();
            to_do.extend(new.filter(|file| seen.insert(file)));
        }
        highest
    };
    let roots = submission
        .files
        .iter()
        .map(|file| file.sha256.to_ascii_lowercase());
    let scores: Vec<_> = roots
        .filter_map(|root| Some((root.clone(), highest_in(&root)?)))
        .collect();
    found.per_file_scores.extend(scores);
    found
}

/// So that the evidence of a transfer stays small. What is left out counts as not known.
const MOST_MALWARE_NAMED: usize = 200;

/// Whether an antivirus or the badlist has named something in this result.
pub fn names_known_malware(sections: &[ResultSection]) -> bool {
    sections.iter().any(|section| {
        let heuristic = section.heuristic.as_ref();
        heuristic.is_some_and(|it| KNOWN_MALWARE_HEURISTICS.contains(&it.heur_id.as_str()))
            || names_known_malware(&section.subsections)
    })
}

const ANTIVIRUS_CATEGORY: &str = "Antivirus";

/// Engines that know malware by themselves. The rules and lists that come with Gantry find only what somebody wrote into
/// them, so they are not among these, whatever their category says. A new one has to be added here to count.
const REAL_ENGINES: &[&str] = &[
    "ClamAV",
    "IcapMultiAv",
    "MetaDefenderCore",
    "MicrosoftDefender",
];
const RULES: &str = "YaraScanner";
const UNPACKER: &str = "Extract";

/// Why a file is held that no antivirus has looked at.
pub const NO_ANTIVIRUS: &str = "no antivirus has scanned the file";
const MAX_REPORTED_REASONS: usize = 8;

/// Whether a real antivirus has scanned a file to the end, or did not have to, by the evidence that is stored with it.
pub fn antivirus_has_looked(evidence: &Value) -> bool {
    let engines = evidence["engines"].as_array().into_iter().flatten();
    let mut real = engines.filter(|it| REAL_ENGINES.iter().any(|name| it["name"] == *name));
    evidence["complete"] == true
        && evidence["relied_on_acceptance"] != true
        && (evidence["antivirus_exempt"] == true
            || real.any(|it| it["status"] == "completed" || it["status"] == "skipped"))
}

/// What happened to one malware engine during a scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineRunStatus {
    /// Scanned the file and returned a verdict.
    Completed,
    /// Not needed: the file's hash is on the administrator's safelist, or the file is empty.
    Skipped,
    /// No daemon or command is configured.
    NotConfigured,
    /// Turned off by an administrator.
    Disabled,
    /// Configured, but policy forbids sending it this file.
    Withheld,
    /// Returned an error or timed out.
    Failed,
    /// Ran, but did not check everything, for example because the file is over a limit.
    Incomplete,
    /// Expected to run but produced neither a result nor an error.
    NotRun,
}

/// Evidence of whether one malware engine scanned the file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineRun {
    pub name: String,
    pub version: String,
    pub status: EngineRunStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// What a scan covered, and why it does not cover everything if it does not.
#[derive(Debug, Default)]
pub(crate) struct ScanCoverage {
    pub engines: Vec<EngineRun>,
    pub incomplete_reasons: Vec<String>,
    /// Something was missing for a reason that has nothing to do with the file.
    pub outage: bool,
    pub slow: bool,
    /// The file is on the safelist, and the scan went by that.
    pub safelisted: bool,
    pub relied_on_acceptance: bool,
}

/// Which services take part in a release scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanScope {
    /// Every enabled service, including external reputation lookups.
    Full,
    /// Only the malware engines the operator runs: the built-in ones and any configured antivirus
    /// daemon or appliance. Cloud lookups are left out, and stages the caller runs separately
    /// (CDR, DLP, SBOM) are not repeated.
    LocalOnly,
}

/// A file awaiting release and the context to scan it in.
#[derive(Debug, Clone)]
pub struct ReleaseScanRequest {
    pub bytes: Vec<u8>,
    pub filename: String,
    pub source: String,
    pub classification: String,
    pub actor: String,
    /// Clearance used to filter what the scan reports. `None` for system actors such as gateways.
    pub clearance: Option<String>,
    pub scope: ScanScope,
    pub timeout_secs: u64,
}

/// Outcome of a release scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReleaseScan {
    pub complete: bool,
    pub score: i32,
    /// That of the copy that leaves instead, if there is another one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub copy_score: Option<i32>,
    /// A known-malware hash or antivirus signature matched, rather than a behavioural heuristic.
    pub known_malware: bool,
    /// Whether this version has judged that. A record without this is from an older one.
    pub asked_each_antivirus: bool,
    /// The original was empty or the scan honoured a safelist entry.
    pub antivirus_exempt: bool,
    /// At least one required scan depended on the administrator's acceptance.
    pub relied_on_acceptance: bool,
    /// The SHA-256 of the files that are, which can be inside of the scanned one.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub malware: Vec<String>,
    /// Which files got so many points that they count as malicious, and how many.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub points: BTreeMap<String, i32>,
    /// When it began. What became known later may not be in it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started: Option<DateTime<Utc>>,
    pub engines: Vec<EngineRun>,
    /// `Some` when the file must not be released on the strength of this scan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hold_reason: Option<String>,
    /// The scan failed for reasons unrelated to the file, so trying again later may succeed.
    #[serde(skip)]
    pub retryable: bool,
    /// The scan is incomplete because a service took too long.
    #[serde(skip)]
    pub slow: bool,
    /// The file is on the safelist, and the scan went by that.
    #[serde(skip)]
    pub cleared: bool,
    /// It is the badlist that knows it, or something in it.
    #[serde(skip)]
    pub listed: bool,
    /// No antivirus is set up, and nobody has accepted that.
    #[serde(skip)]
    pub lacks_antivirus: bool,
    /// The file itself was scanned, and an engine did not scan the copy, also when it was asked again.
    #[serde(skip)]
    pub copy_unscanned: bool,
    /// The hashes of the file and of all that was unpacked from it.
    #[serde(skip)]
    pub contents: Vec<ContainedFile>,
}

impl ReleaseScan {
    /// A scan that was never attempted. Always holds the file.
    pub fn not_run(reason: impl Into<String>) -> Self {
        Self {
            complete: false,
            score: 0,
            copy_score: None,
            known_malware: false,
            asked_each_antivirus: true,
            malware: Vec::new(),
            points: BTreeMap::new(),
            started: None,
            engines: Vec::new(),
            hold_reason: Some(reason.into()),
            retryable: false,
            slow: false,
            antivirus_exempt: false,
            relied_on_acceptance: false,
            cleared: false,
            listed: false,
            lacks_antivirus: false,
            copy_unscanned: false,
            contents: Vec::new(),
        }
    }

    /// Judge a finished ingress scan.
    pub fn from_event(event: &StrelkaScanEvent) -> Self {
        let scan = &event.scan;
        let hold_reason = if !scan.complete {
            Some(format!(
                "Malware scan incomplete ({}), so a person has to look at it",
                scan.incomplete_reasons.join("; ")
            ))
        } else if scan.withheld_detection {
            Some("Held by malware scanning policy; an authorised reviewer must inspect it".into())
        } else {
            None
        };
        Self {
            complete: scan.complete,
            score: scan.score,
            copy_score: None,
            known_malware: scan
                .heuristics
                .iter()
                .any(|h| KNOWN_MALWARE_HEURISTICS.contains(&h.as_str())),
            asked_each_antivirus: true,
            malware: event
                .malware
                .iter()
                .take(MOST_MALWARE_NAMED)
                .cloned()
                .collect(),
            points: event
                .points
                .iter()
                .filter(|(_, points)| **points >= gantry_store::look_back::MALICIOUS)
                .take(MOST_MALWARE_NAMED)
                .map(|(sha256, points)| (sha256.clone(), *points))
                .collect(),
            started: None,
            engines: scan.engines.clone(),
            retryable: !scan.complete && scan.outage,
            slow: !scan.complete && scan.slow,
            antivirus_exempt: scan.safelisted || event.file.size == 0,
            relied_on_acceptance: scan.relied_on_acceptance,
            cleared: scan.safelisted,
            listed: scan.heuristics.iter().any(|it| it == ON_THE_BADLIST),
            lacks_antivirus: scan.incomplete_reasons.iter().any(|it| it == NO_ANTIVIRUS),
            copy_unscanned: false,
            hold_reason,
            contents: event.contents.clone(),
        }
    }

    /// Names of the engines that returned a verdict, for audit entries and response headers.
    pub fn completed_engines(&self) -> Vec<&str> {
        self.engines
            .iter()
            .filter(|e| e.status == EngineRunStatus::Completed)
            .map(|e| e.name.as_str())
            .collect()
    }

    /// Compact evidence for audit log entries.
    pub fn audit_summary(&self) -> Value {
        json!({
            "complete": self.complete,
            "score": self.score,
            "engines": self.completed_engines(),
        })
    }

    /// Record which engines ran on the decision's `malware_scan` stage.
    pub fn annotate(&self, decision: &mut GatekeeperDecision) {
        for stage in &mut decision.stages {
            if stage.stage != "malware_scan" {
                continue;
            }
            match self.hold_reason {
                Some(ref reason) if stage.status == "pass" => {
                    stage.status = "incomplete".to_string();
                    stage.detail = reason.clone();
                }
                _ => {
                    stage.detail = format!(
                        "{}; engines: {}",
                        stage.detail,
                        self.completed_engines().join(", ")
                    );
                }
            }
        }
    }

    /// Annotate `decision` and, when the scan holds the file or knows it as malware, withdraw its approval.
    pub fn enforce(&self, decision: &mut GatekeeperDecision) {
        self.annotate(decision);
        if self.known_malware {
            decision.allowed = false;
            decision.final_action = GatekeeperAction::Block;
            let why = "This is known malware".to_string();
            if !decision.blocked_reasons.contains(&why) {
                decision.blocked_reasons.push(why);
            }
        }
        if let Some(ref reason) = self.hold_reason {
            decision.allowed = false;
            decision.blocked_reasons.push(reason.clone());
            if decision.final_action != GatekeeperAction::Block {
                decision.final_action = GatekeeperAction::Quarantine;
            }
        }
    }

    /// The decision as JSON, with this scan attached as evidence under `malware_evidence`.
    pub fn attach_to(&self, decision: &GatekeeperDecision) -> Value {
        let mut summary = serde_json::to_value(decision).unwrap_or_else(|_| json!({}));
        summary["malware_evidence"] = json!(self);
        summary
    }
}

impl GantryEngine {
    /// Scan a file that is about to cross a boundary.
    pub async fn scan_for_release(&self, req: ReleaseScanRequest) -> ReleaseScan {
        let source = req.source.clone();
        let started = Utc::now();
        match self.scan_without_a_trace(req).await {
            Ok(event) => {
                let mut scan = ReleaseScan::from_event(&event);
                scan.started = Some(started);
                let received = event.file.sha256.as_str();
                self.hold_if_listed_since(&mut scan, received, None);
                if let Some(ref reason) = scan.hold_reason {
                    warn!(%source, sha256 = %event.file.sha256, reason, "release scan held file");
                }
                scan
            }
            Err(err) => {
                warn!(%source, error = %err, "release scan failed");
                let mut scan = ReleaseScan::not_run(format!(
                    "Malware scan failed ({err}), so a person has to look at it"
                ));
                scan.retryable = matches!(
                    err,
                    CoreError::Timeout
                        | CoreError::Busy(_)
                        | CoreError::Service(_)
                        | CoreError::Store(_)
                );
                scan
            }
        }
    }

    /// Scan the copy that leaves instead of the file, if it is another one. Cleaning takes files apart and writes them
    /// again, and what comes out of that is what somebody opens. `threshold` is the score from which the profile stops
    /// files. `like` says how the file itself was scanned.
    pub async fn scan_copy(
        &self,
        scan: &mut ReleaseScan,
        copy: Option<&[u8]>,
        threshold: i32,
        like: &ReleaseScanRequest,
    ) {
        let Some(copy) = copy.filter(|copy| **copy != like.bytes[..]) else {
            return;
        };
        let started = Instant::now();
        let mut tries = 0;
        let of_copy = loop {
            let of_copy = self
                .scan_for_release(ReleaseScanRequest {
                    bytes: copy.to_vec(),
                    source: format!("{}:copy", like.source),
                    ..like.clone()
                })
                .await;
            tries += 1;
            // The engines have just scanned the file itself, so an outage is mostly over soon.
            let is_worth_it = of_copy.retryable && !of_copy.known_malware && scan.complete;
            if !is_worth_it || tries == 3 || started.elapsed() > Duration::from_secs(10) {
                break of_copy;
            }
            tokio::time::sleep(Duration::from_secs(tries * tries)).await;
        };
        scan.relied_on_acceptance |= of_copy.relied_on_acceptance;
        scan.lacks_antivirus |= of_copy.lacks_antivirus;
        // Only a complete scan can clear a false alarm. A withheld finding still holds the copy.
        if scan.cleared
            && of_copy.complete
            && !of_copy.listed
            && of_copy.hold_reason.is_none()
            && !of_copy.contents.is_empty()
        {
            // An administrator has said that the file is harmless although an antivirus names it, and that antivirus
            // names its copy too. Nobody could put the copy on the safelist, because it can be another one each time.
            // The badlist still counts: nobody has looked at what is in the file, only at its hash.
            return;
        }
        let found = if of_copy.known_malware {
            Some("The cleaned copy is known as malware".to_string())
        } else if of_copy.score >= threshold && scan.score < threshold {
            Some(format!(
                "The cleaned copy has a threat score of {}, and the profile stops files from {threshold}",
                of_copy.score
            ))
        } else {
            None
        };
        let not_done = || {
            let why = of_copy.hold_reason.as_ref();
            why.map(|why| format!("The cleaned copy: {why}"))
        };
        scan.complete &= of_copy.complete;
        scan.slow |= of_copy.slow;
        // It can be the copy that an engine cannot take. Whoever tries again for ever would never hear of that, so it
        // does not count as an outage.
        scan.copy_unscanned = of_copy.retryable;
        if of_copy.known_malware {
            scan.known_malware = true;
            scan.listed |= of_copy.listed;
            scan.malware.extend(of_copy.malware);
        }
        scan.copy_score = Some(of_copy.score);
        // What was found is news, also to somebody who has accepted the first reason.
        scan.hold_reason = match (scan.hold_reason.take(), found) {
            (Some(first), Some(found)) => Some(format!("{first}. {found}")),
            (None, found) => found.or_else(not_done),
            (first, None) => first,
        };
    }

    /// Recheck any antivirus exception and whether the file or its contents were listed during scanning. A long
    /// scan has looked at the badlist long before it ends, and cleaning takes time too. Look back does not know yet
    /// that the file goes out, so call this right before it does.
    ///
    /// `received` is the file as it came. If it was locked, the scan saw only what was in it.
    pub fn hold_if_listed_since(
        &self,
        scan: &mut ReleaseScan,
        received: &str,
        clean_sha256: Option<&str>,
    ) {
        if scan.relied_on_acceptance && !matches!(self.db().without_antivirus(), Ok(Some(_))) {
            scan.complete = false;
            scan.lacks_antivirus = true;
            scan.hold_reason
                .get_or_insert_with(|| NO_ANTIVIRUS.to_string());
        }
        let Some(started) = scan.started else {
            return;
        };
        let why = match self.listed_since(scan, started, received, clean_sha256) {
            Ok(None) => return,
            Ok(Some(sha256)) => {
                scan.known_malware = true;
                scan.listed = true;
                if !scan.malware.contains(&sha256) {
                    scan.malware.push(sha256);
                }
                "The file got on the badlist while it was checked".to_string()
            }
            Err(err) => format!("The badlist could not be read ({err}); held for manual review"),
        };
        scan.hold_reason.get_or_insert(why);
    }

    fn listed_since(
        &self,
        scan: &ReleaseScan,
        started: DateTime<Utc>,
        received: &str,
        clean_sha256: Option<&str>,
    ) -> StoreResult<Option<String>> {
        let db = self.db();
        let is_received = |file: &ContainedFile| file.sha256.eq_ignore_ascii_case(received);
        // Nobody has looked for this one, so it does not matter when it was listed.
        if !scan.contents.iter().any(is_received)
            && db
                .find_badlist_by_hash(Some(received), None, None)?
                .is_some()
        {
            return Ok(Some(received.to_ascii_lowercase()));
        }
        if let Some(listed) = db.badlisted_since(&scan.contents, started)? {
            return Ok(Some(listed));
        }
        let Some(clean) = clean_sha256 else {
            return Ok(None);
        };
        // With what is known to be in the copy. No scan has looked at what cleaning made.
        let was_scanned = |sha256: &str| {
            let mut contents = scan.contents.iter();
            contents.any(|file| file.sha256.eq_ignore_ascii_case(sha256))
        };
        let mut known = db.known_as_malicious(&[clean])?.into_iter();
        let listed = known.find(|it| {
            it.reason.kind == "badlist" && (it.at >= started || !was_scanned(&it.sha256))
        });
        Ok(listed.map(|it| it.sha256))
    }

    /// Scan a file, and keep nothing of it.
    pub async fn scan_without_a_trace(
        &self,
        req: ReleaseScanRequest,
    ) -> CoreResult<StrelkaScanEvent> {
        let clearance = req
            .clearance
            .unwrap_or_else(|| self.markings().restricted().to_string());
        let opts = IngressOptions {
            filename: req.filename,
            source: Some(req.source),
            classification: Some(req.classification),
            persist: PersistMode::Never,
            timeout_secs: req.timeout_secs,
            metadata: BTreeMap::new(),
            excluded_services: match req.scope {
                ScanScope::Full => Vec::new(),
                ScanScope::LocalOnly => NON_GATING_SERVICES.iter().map(|s| s.to_string()).collect(),
            },
            wait_for_slot: true,
        };
        self.scan_ingress_for_user(req.bytes, opts, &req.actor, Some(&clearance))
            .await
    }

    /// Whether an antivirus is set up and turned on. It may not answer all the same.
    pub fn has_antivirus(&self) -> bool {
        let specs = self.registry().list_specs().unwrap_or_default();
        let mut real = specs
            .iter()
            .filter(|it| it.enabled && !it.is_external && REAL_ENGINES.contains(&it.name.as_str()));
        real.any(|spec| {
            let settings = build_effective_service_params(spec, &Default::default());
            let engine = self.registry().get_native(&spec.name);
            let ready = engine.and_then(|it| it.scan_engine("", &settings));
            matches!(ready, Some(it) if it != ScanEngineAvailability::NotConfigured)
        })
    }

    /// Work out which malware engines scanned the submission's root file, and why the scan does
    /// not cover everything if it does not.
    pub(crate) fn assess_scan_coverage(
        &self,
        submission: &Submission,
        file_type: &str,
        results: &BTreeMap<String, AnalysisResult>,
        errors: &[AnalysisError],
    ) -> CoreResult<ScanCoverage> {
        let Some(root) = submission.files.first() else {
            return Ok(ScanCoverage {
                incomplete_reasons: vec!["no file was scanned".to_string()],
                ..Default::default()
            });
        };
        let empty_file = root.size == 0;
        let on_root = |r: &&AnalysisResult| r.sha256.eq_ignore_ascii_case(&root.sha256);
        let safelisted = results.values().filter(on_root).any(|r| r.drop_file);

        let mut engines = Vec::new();
        let mut reasons = BTreeSet::new();
        let mut antivirus_completed = false;
        // If they cannot be read, there are none for this scan.
        let has_rules = self.db().has_deployed_signatures().unwrap_or(false);

        for spec in self.registry().list_specs()? {
            let is_off = !spec.enabled;
            if spec.name == UNPACKER && is_off && crate::dispatcher::takes(&spec, file_type) {
                reasons.insert(format!(
                    "the service {UNPACKER} is turned off, so nobody looked at what is inside"
                ));
            }
            if spec.name == RULES && (is_off || !has_rules) && !empty_file {
                reasons.insert("there are no signatures to compare the file with".to_string());
            }
            let availability = if spec.is_external {
                if spec.category != ANTIVIRUS_CATEGORY {
                    continue;
                }
                None
            } else {
                let settings = build_effective_service_params(&spec, &submission.params);
                let engine = self
                    .registry()
                    .get_native(&spec.name)
                    .and_then(|svc| svc.scan_engine(&submission.params.classification, &settings));
                match engine {
                    Some(availability) => Some(availability),
                    None => continue,
                }
            };
            let result = results
                .values()
                .filter(on_root)
                .find(|r| r.service_name == spec.name);
            let (skipped, faults): (Vec<_>, Vec<_>) = errors
                .iter()
                .filter(|e| e.service_name == spec.name)
                .partition(|e| e.error_type == ErrorType::MaxFilesReached);
            let failed = !faults.is_empty()
                || results
                    .values()
                    .filter(|r| r.service_name == spec.name)
                    .flat_map(|r| &r.sections)
                    .filter_map(|s| s.heuristic.as_ref())
                    .any(|h| SCAN_FAILED_HEURISTICS.contains(&h.heur_id.as_str()));

            let (status, detail) = match availability {
                _ if !spec.enabled => (EngineRunStatus::Disabled, None),
                Some(ScanEngineAvailability::NotConfigured) => {
                    (EngineRunStatus::NotConfigured, None)
                }
                Some(ScanEngineAvailability::Withheld(why)) => {
                    reasons.insert(format!("{}: {why}", spec.name));
                    (EngineRunStatus::Withheld, Some(why))
                }
                _ if failed => {
                    reasons.insert(format!("{} did not complete", spec.name));
                    (
                        EngineRunStatus::Failed,
                        Some("returned an error or timed out".to_string()),
                    )
                }
                _ if !skipped.is_empty() => {
                    let why = skipped[0].message.clone();
                    reasons.insert(format!("{} did not check everything: {why}", spec.name));
                    (EngineRunStatus::Incomplete, Some(why))
                }
                _ if result.is_some() => (EngineRunStatus::Completed, None),
                _ if safelisted || empty_file => (EngineRunStatus::Skipped, None),
                // Inline scans run in memory and do not dispatch to external workers.
                None => {
                    reasons.insert(format!(
                        "{} is an external worker, which cannot scan files on their way out",
                        spec.name
                    ));
                    (
                        EngineRunStatus::NotRun,
                        Some("external workers do not take part in inline scans".to_string()),
                    )
                }
                Some(ScanEngineAvailability::Ready) => {
                    reasons.insert(format!("{} did not run", spec.name));
                    (EngineRunStatus::NotRun, None)
                }
            };
            antivirus_completed |=
                status == EngineRunStatus::Completed && REAL_ENGINES.contains(&spec.name.as_str());
            engines.push(EngineRun {
                name: spec.name,
                version: result.map_or(spec.version, |r| r.service_version.clone()),
                status,
                detail,
            });
        }

        let needs_antivirus = !antivirus_completed && !safelisted && !empty_file;
        let lacks_antivirus = needs_antivirus && self.db().without_antivirus()?.is_none();
        let mut slow = false;
        let mut outage = engines.iter().any(|e| e.status == EngineRunStatus::Failed);
        for err in errors {
            let is_engine = engines.iter().any(|e| e.name == err.service_name);
            if is_engine || NON_GATING_SERVICES.contains(&err.service_name.as_str()) {
                continue;
            }
            outage |= err.error_type == ErrorType::ServiceDown;
            slow |= err.error_type == ErrorType::ServiceBusy;
            reasons.insert(match err.error_type {
                ErrorType::MaxDepthReached => "archive nesting exceeds the depth limit".to_string(),
                // The extractor says what it could not unpack or pass on; nothing scanned that.
                ErrorType::MaxFilesReached | ErrorType::ServiceDown => err.message.clone(),
                _ => format!("{} could not finish inspecting the file", err.service_name),
            });
        }
        Ok(ScanCoverage {
            engines,
            // This one first, because not all are reported.
            incomplete_reasons: lacks_antivirus
                .then(|| NO_ANTIVIRUS.to_string())
                .into_iter()
                .chain(reasons)
                .take(MAX_REPORTED_REASONS)
                .collect(),
            outage,
            slow,
            safelisted,
            relied_on_acceptance: needs_antivirus && !lacks_antivirus,
        })
    }
}
