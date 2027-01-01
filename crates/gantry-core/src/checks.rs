//! What Gantry asks about the content of a file before it lets the file go: whether it can be opened, what it says,
//! what sensitive data and packages it has.
//!
//! Whoever sent the file decides what these programs read, so they do not run in the server if that can be avoided.
//! The server sets a [`Worker`] that answers in a process of its own, without rights and with little memory and time.
//! If that process is stopped, nobody knows what is in the file, and it is held.
//!
//! A file can take over the process that reads it. So an answer only says what was found, and the server decides what
//! that means. The worst that such an answer can do is to hide what is in this one file.

use std::future::Future;
use std::io::Read;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use gantry_identify::open_zip_validated;
use gantry_markings::{ClassificationDefinition, ClassificationEngine};
use gantry_models::{ContainedFile, DirectionalPolicy};
use gantry_services::dlp::{redact_bytes_dlp, scan_bytes_dlp, DlpPolicy, DlpReport};
use gantry_services::picture_text::{on_own_thread, passing_over_pictures, FileTimer};
use gantry_services::{extract_mime_parts, SbomVulnReport};
use md5::Md5;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::decrypt::{may_be_locked, open_lock, tried, DecryptOutcome, Lock};
use crate::gatekeeper::{packages_in, watermarked};
use crate::marking_detector::{
    inspect_email_text_markings, inspect_file_markings_and_keywords, inspect_integrity,
    inspect_rebuilt_file, ContentInspectionReport,
};

/// What is asked.
#[derive(Debug, Serialize, Deserialize)]
pub enum Question {
    /// Open the file with one of these passwords, if it needs one.
    Unlock {
        password: Option<String>,
        known: Vec<String>,
    },
    Content(About),
    /// Only the headers and the text of a mail, and not what is attached.
    MessageText(About),
    Integrity(About),
    /// Look at the copy that Gantry wrote, and add that to what is known about the original.
    Rebuilt {
        about: About,
        known: Box<ContentInspectionReport>,
    },
    Dlp {
        name: String,
        file_type: String,
        policy: Box<DlpPolicy>,
        is_redacted: bool,
        seconds_for_pictures: Option<u64>,
    },
    Packages {
        name: String,
        file_type: String,
        sha256: String,
    },
    Watermark {
        mime: String,
        label: String,
    },
    /// The hashes of the file, and of all files in it.
    FilesWithin {
        name: String,
    },
}

impl Question {
    fn about(&self) -> Option<&About> {
        match self {
            Self::Content(about)
            | Self::MessageText(about)
            | Self::Integrity(about)
            | Self::Rebuilt { about, .. } => Some(about),
            _ => None,
        }
    }

    /// A short name for it.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Unlock { .. } => "unlock",
            Self::Content(_) => "content",
            Self::MessageText(_) => "message",
            Self::Integrity(_) => "integrity",
            Self::Rebuilt { .. } => "rebuilt",
            Self::Dlp { .. } => "dlp",
            Self::Packages { .. } => "packages",
            Self::Watermark { .. } => "watermark",
            Self::FilesWithin { .. } => "files",
        }
    }

    /// Whether it takes a look at pictures, which needs much more memory and time.
    pub fn reads_pictures(&self) -> bool {
        match self {
            Self::Content(about) | Self::MessageText(about) | Self::Rebuilt { about, .. } => {
                !about.passes_over_pictures
            }
            Self::Dlp { .. } => true,
            Self::Unlock { .. }
            | Self::Integrity(_)
            | Self::Packages { .. }
            | Self::Watermark { .. }
            | Self::FilesWithin { .. } => false,
        }
    }
}

/// The end of a name that is longer than file systems allow. The extension is what matters.
fn usual_name(name: &str) -> String {
    const LONGEST: usize = 1_000;
    let more = name.chars().count().saturating_sub(LONGEST);
    name.chars().skip(more).collect()
}

/// The file, and what counts for it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct About {
    pub name: String,
    pub declared: String,
    pub target: String,
    pub policy: DirectionalPolicy,
    pub markings: ClassificationDefinition,
    /// For somebody who waits, and gives up after a while.
    pub seconds_for_pictures: Option<u64>,
    pub passes_over_pictures: bool,
}

impl About {
    pub fn new(
        name: &str,
        declared: &str,
        target: &str,
        policy: &DirectionalPolicy,
        markings: &ClassificationEngine,
    ) -> Self {
        // Nothing is opened with them here, and this process may not see more than it needs.
        let policy = DirectionalPolicy {
            decryption_passwords: Vec::new(),
            ..policy.clone()
        };
        Self {
            name: usual_name(name),
            declared: declared.to_string(),
            target: target.to_string(),
            policy,
            markings: markings.definition().clone(),
            seconds_for_pictures: None,
            passes_over_pictures: false,
        }
    }

    fn look<T>(&self, look: impl FnOnce(&ClassificationEngine) -> T) -> Result<T, String> {
        let markings = ClassificationEngine::new(self.markings.clone());
        let markings = markings.map_err(|err| format!("the markings are not valid: {err}"))?;
        let _timer = timer(self.seconds_for_pictures);
        Ok(match self.passes_over_pictures {
            true => passing_over_pictures(|| look(&markings)),
            false => look(&markings),
        })
    }

    fn content(&self, file: &[u8]) -> Result<ContentInspectionReport, String> {
        let Self {
            name,
            declared,
            target,
            policy,
            ..
        } = self;
        self.look(|markings| {
            inspect_file_markings_and_keywords(file, name, declared, target, policy, markings)
        })
    }
}

fn timer(seconds_for_pictures: Option<u64>) -> FileTimer {
    FileTimer::at_most(seconds_for_pictures.map_or(Duration::MAX, Duration::from_secs))
}

/// A file can come with an answer: the opened, blacked out, or marked copy.
#[derive(Debug, Serialize, Deserialize)]
pub enum Answer {
    Unlocked(Lock),
    Report(Box<ContentInspectionReport>),
    Dlp(Box<DlpReport>),
    Packages(Box<Packages>),
    Watermarked,
    Files(Vec<ContainedFile>),
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Packages {
    pub report: SbomVulnReport,
    /// Why some of them may be missing.
    pub problem: Option<String>,
}

pub type Answered = (Answer, Option<Vec<u8>>);

impl Question {
    /// Answer here and now. The error says why there is no answer.
    pub fn answer(self, file: &[u8]) -> Result<Answered, String> {
        let report = |report| (Answer::Report(Box::new(report)), None);
        Ok(match self {
            Self::Unlock { password, known } => {
                let (lock, opened) = open_lock(file, password.as_deref(), &known);
                (Answer::Unlocked(lock), opened)
            }
            Self::Content(about) => report(about.content(file)?),
            Self::MessageText(about) => report(about.look(|markings| {
                let (declared, target) = (&about.declared, &about.target);
                inspect_email_text_markings(file, declared, target, &about.policy, markings)
            })?),
            Self::Integrity(about) => report(inspect_integrity(file, &about.name, &about.policy)),
            Self::Rebuilt { about, mut known } => {
                about.look(|markings| {
                    let (name, declared) = (&about.name, &about.declared);
                    let (target, policy) = (&about.target, &about.policy);
                    inspect_rebuilt_file(
                        &mut known, file, name, declared, target, policy, markings,
                    );
                })?;
                (Answer::Report(known), None)
            }
            Self::Dlp {
                name,
                file_type,
                policy,
                is_redacted,
                seconds_for_pictures,
            } => {
                let _timer = timer(seconds_for_pictures);
                let (report, copy) = match is_redacted {
                    true => redact_bytes_dlp(file, &file_type, &name, &policy),
                    false => (scan_bytes_dlp(file, &file_type, &name, &policy), None),
                };
                (Answer::Dlp(Box::new(report)), copy)
            }
            Self::Packages {
                name,
                file_type,
                sha256,
            } => {
                let packages = packages_in(file, &file_type, &name, &sha256);
                (Answer::Packages(Box::new(packages)), None)
            }
            Self::Watermark { mime, label } => {
                (Answer::Watermarked, watermarked(file, &mime, &label))
            }
            Self::FilesWithin { name } => (Answer::Files(files_within(&name, file)), None),
        })
    }
}

/// Why there is no answer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NotAnswered {
    /// That says nothing about the file, and it can be asked again.
    #[error("all processes that look into files were busy")]
    Busy,
    /// The process was stopped, or ended by itself. It can be the file that did that.
    #[error("{0}")]
    Stopped(String),
}

/// Too much is going on to look at a file now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("Too many files are being looked at. Try again in a minute")]
pub struct Busy;

type Coming = Pin<Box<dyn Future<Output = Result<Answered, NotAnswered>> + Send>>;
pub type Worker = Arc<dyn Fn(Question, Vec<u8>) -> Coming + Send + Sync>;

static WORKER: OnceLock<Worker> = OnceLock::new();

/// Have all questions answered by `worker` from now on. Without one, they are answered in this process.
pub fn set_worker(worker: Worker) {
    let _ = WORKER.set(worker);
}

pub async fn ask(question: Question, file: Vec<u8>) -> Result<Answered, NotAnswered> {
    if let Some(worker) = WORKER.get() {
        return worker(question, file).await;
    }
    let answered = on_own_thread(move || question.answer(&file)).await;
    let answered = answered.unwrap_or_else(|_| Err("a program that read it failed".to_string()));
    answered.map_err(NotAnswered::Stopped)
}

/// What is known about a file that nobody could look into: nothing, so somebody has to decide.
fn held(why: &str) -> ContentInspectionReport {
    ContentInspectionReport {
        format_inspected: "unknown".to_string(),
        is_unread: true,
        hold_reasons: vec![format!(
            "Gantry could not look into the file, so it is held for review: {why}"
        )],
        ..ContentInspectionReport::default()
    }
}

/// Most characters of a line that a process says about a file. People read these, and they are kept.
const LONGEST_LINE: usize = 2_000;
const MOST_LINES: usize = 200;

fn shortened(line: &mut String) {
    if let Some((end, _)) = line.char_indices().nth(LONGEST_LINE) {
        line.truncate(end);
        line.push('…');
    }
}

/// The report without what no honest process would say.
fn within_reason(mut report: ContentInspectionReport) -> ContentInspectionReport {
    report.hold_reasons.truncate(MOST_LINES);
    let lines = report.hold_reasons.iter_mut();
    lines
        .chain([&mut report.format_inspected])
        .chain(&mut report.rms_reason)
        .for_each(shortened);
    report
}

fn not_the_answer() -> NotAnswered {
    NotAnswered::Stopped("the process gave another answer than it was asked for".to_string())
}

/// A file, as it is after it was opened.
pub struct Opened {
    pub outcome: DecryptOutcome,
    /// `None` if it is the file as it came.
    pub file: Option<Vec<u8>>,
    pub report: ContentInspectionReport,
}

/// Open a file if it has a password, and look at what is in it. Only the first step gets the `known` passwords.
pub async fn open(
    file: Vec<u8>,
    about: About,
    password: Option<String>,
    known: &[String],
) -> Result<Opened, Busy> {
    let (outcome, opened) = if may_be_locked(&file) {
        let question = Question::Unlock {
            password: password.clone(),
            known: known.to_vec(),
        };
        match ask(question, file.clone()).await {
            Ok((Answer::Unlocked(lock), opened)) => {
                let is_open = matches!(lock, Lock::Opened { .. });
                // An answer without the file would let the locked one pass for it.
                if is_open != opened.is_some() {
                    return Ok(not_opened(&not_the_answer()));
                }
                let tried = tried(password.as_deref(), known).len();
                (lock.outcome(None, tried), opened)
            }
            Ok(_) => return Ok(not_opened(&not_the_answer())),
            Err(NotAnswered::Busy) => return Err(Busy),
            Err(why) => return Ok(not_opened(&why)),
        }
    } else {
        (DecryptOutcome::NotEncrypted, None)
    };
    let report = content(opened.clone().unwrap_or(file), about).await?;
    Ok(Opened {
        outcome,
        file: opened,
        report,
    })
}

fn not_opened(why: &NotAnswered) -> Opened {
    Opened {
        outcome: DecryptOutcome::NotEncrypted,
        file: None,
        report: held(&why.to_string()),
    }
}

/// Ask for a report about a file. If there is no answer, the report says that the file has to be held.
async fn report(question: Question, file: Vec<u8>) -> Result<ContentInspectionReport, Busy> {
    let markings = question.about().map(|about| about.markings.clone());
    match ask(question, file).await {
        Ok((Answer::Report(report), None)) => Ok(believed(*report, markings)),
        Ok(_) => Ok(held(&not_the_answer().to_string())),
        Err(NotAnswered::Busy) => Err(Busy),
        Err(why) => Ok(held(&why.to_string())),
    }
}

/// The report as far as it can be true. Others compare the marking in it, and could take an unknown one for low.
fn believed(
    report: ContentInspectionReport,
    markings: Option<ClassificationDefinition>,
) -> ContentInspectionReport {
    let report = within_reason(report);
    let Some(found) = report.highest_detected_marking.as_deref() else {
        return report;
    };
    let markings = markings.and_then(|it| ClassificationEngine::new(it).ok());
    let is_known = markings.is_some_and(|it| it.normalize_classification(found, true).is_ok());
    match is_known {
        true => report,
        false => held(&not_the_answer().to_string()),
    }
}

pub async fn content(file: Vec<u8>, about: About) -> Result<ContentInspectionReport, Busy> {
    report(Question::Content(about), file).await
}

pub async fn message_text(file: Vec<u8>, about: About) -> Result<ContentInspectionReport, Busy> {
    report(Question::MessageText(about), file).await
}

pub async fn integrity(file: Vec<u8>, about: About) -> Result<ContentInspectionReport, Busy> {
    report(Question::Integrity(about), file).await
}

/// Add what is in the copy that Gantry wrote to what is `known` about the original.
pub async fn rebuilt(
    copy: Vec<u8>,
    about: About,
    known: ContentInspectionReport,
) -> Result<ContentInspectionReport, Busy> {
    let markings = Some(about.markings.clone());
    let question = Question::Rebuilt {
        about,
        known: Box::new(known.clone()),
    };
    match ask(question, copy).await {
        // Whatever was found before stays, also if this process says something else.
        Ok((Answer::Report(both), None)) => Ok(known.and(believed(*both, markings))),
        Ok(_) => Ok(known.and(held(&not_the_answer().to_string()))),
        Err(NotAnswered::Busy) => Err(Busy),
        Err(why) => Ok(known.and(held(&why.to_string()))),
    }
}

/// Look for sensitive data.
pub async fn dlp(
    file: Vec<u8>,
    file_type: &str,
    name: &str,
    policy: &DlpPolicy,
    is_redacted: bool,
    seconds_for_pictures: Option<u64>,
) -> Result<(DlpReport, Option<Vec<u8>>), NotAnswered> {
    policy.require_enabled().map_err(NotAnswered::Stopped)?;
    let question = Question::Dlp {
        name: usual_name(name),
        file_type: file_type.to_string(),
        policy: Box::new(policy.clone()),
        is_redacted,
        seconds_for_pictures,
    };
    match ask(question, file).await? {
        // Nobody asked for another copy.
        (Answer::Dlp(_), Some(_)) if !is_redacted => Err(not_the_answer()),
        (Answer::Dlp(report), copy) => Ok((*report, copy)),
        _ => Err(not_the_answer()),
    }
}

/// The packages in a file, with what is known about their vulnerabilities without asking anybody.
pub async fn packages(
    file: Vec<u8>,
    file_type: &str,
    name: &str,
    sha256: &str,
) -> Result<Packages, NotAnswered> {
    let question = Question::Packages {
        name: usual_name(name),
        file_type: file_type.to_string(),
        sha256: sha256.to_string(),
    };
    match ask(question, file).await? {
        (Answer::Packages(packages), None) => Ok(*packages),
        _ => Err(not_the_answer()),
    }
}

/// The hashes of a file, and of all files in it.
pub async fn files_in(file: Vec<u8>, name: &str) -> Result<Vec<ContainedFile>, NotAnswered> {
    let name = usual_name(name);
    match ask(Question::FilesWithin { name }, file).await? {
        (Answer::Files(mut files), None) => {
            files.truncate(MOST_WITHIN);
            Ok(files)
        }
        _ => Err(not_the_answer()),
    }
}

const MOST_WITHIN: usize = 2000;

/// The file and all that is in it: ZIP files, which archives are rebuilt as, and mail.
fn files_within(name: &str, file: &[u8]) -> Vec<ContainedFile> {
    let mut found = Vec::new();
    let mut left = 512 * 1024 * 1024;
    unpack(name, file, 0, &mut left, &mut found);
    found
}

fn unpack(name: &str, bytes: &[u8], depth: usize, left: &mut u64, found: &mut Vec<ContainedFile>) {
    const DEEPEST: usize = 5;
    if found.len() >= MOST_WITHIN {
        return;
    }
    found.push(ContainedFile {
        sha256: hex::encode(Sha256::digest(bytes)),
        sha1: hex::encode(Sha1::digest(bytes)),
        md5: hex::encode(Md5::digest(bytes)),
        name: name.to_string(),
    });
    if depth >= DEEPEST {
        return;
    }
    if bytes.starts_with(b"PK\x03\x04") {
        let Ok(mut archive) = open_zip_validated(bytes) else {
            return;
        };
        for index in 0..archive.len().min(MOST_WITHIN) {
            let Ok(entry) = archive.by_index(index) else {
                continue;
            };
            let name = entry.name().map(|name| name.into_owned());
            let mut content = Vec::new();
            if entry.take(*left).read_to_end(&mut content).is_ok() {
                *left -= content.len() as u64;
                unpack(&name.unwrap_or_default(), &content, depth + 1, left, found);
            }
        }
    } else if name.to_ascii_lowercase().ends_with(".eml") {
        for part in extract_mime_parts(bytes).unwrap_or_default() {
            unpack(&part.name, &part.bytes, depth + 1, left, found);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn about(name: &str) -> About {
        let policy = DirectionalPolicy::preset_external_exchange();
        let markings = ClassificationEngine::new(gantry_markings::au_pspf_ism_config()).unwrap();
        About::new(name, "OFFICIAL", "OFFICIAL", &policy, &markings)
    }

    #[test]
    fn a_question_and_its_answer_survive_the_way_to_another_process() {
        let there_and_back = |question: Question, file: &[u8]| {
            let sent = serde_json::to_vec(&question).unwrap();
            let question: Question = serde_json::from_slice(&sent).unwrap();
            let (answer, copy) = question.answer(file).unwrap();
            let sent = serde_json::to_vec(&answer).unwrap();
            (serde_json::from_slice::<Answer>(&sent).unwrap(), copy)
        };
        let text = b"PROTECTED\n\nThe plan";
        let direct = Question::Content(about("a.txt")).answer(text).unwrap();
        let (Answer::Report(direct), None) = direct else {
            panic!("{direct:?}");
        };
        assert_eq!(
            direct.highest_detected_marking.as_deref(),
            Some("PROTECTED")
        );
        match there_and_back(Question::Content(about("a.txt")), text) {
            (Answer::Report(sent), None) => assert_eq!(sent, direct),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_file_that_nobody_could_look_into_is_held() {
        let opened = not_opened(&NotAnswered::Stopped("it took too long".to_string()));
        assert!(opened.report.hold_reasons[0].contains("it took too long"));
        assert!(opened.report.is_unread);
        // What was known before does not get lost.
        let known = ContentInspectionReport {
            format_inspected: "pdf".to_string(),
            has_broken_signature: true,
            hold_reasons: vec!["The signature is broken".to_string()],
            ..Default::default()
        };
        let both = known.and(held("it took too long"));
        assert!(both.has_broken_signature && both.is_unread);
        assert_eq!(both.hold_reasons.len(), 2);
        assert_eq!(both.format_inspected, "pdf");
    }

    #[test]
    fn a_process_that_reads_a_file_does_not_get_the_passwords() {
        let mut policy = DirectionalPolicy::preset_external_exchange();
        policy.decryption_passwords = vec!["hunter2".to_string()];
        let markings = ClassificationEngine::new(gantry_markings::au_pspf_ism_config()).unwrap();
        let about = About::new("a.txt", "OFFICIAL", "OFFICIAL", &policy, &markings);
        assert!(!serde_json::to_string(&about).unwrap().contains("hunter2"));
    }

    #[test]
    fn a_process_cannot_say_more_than_people_can_read() {
        let report = ContentInspectionReport {
            hold_reasons: vec!["ä".repeat(100_000); 5_000],
            ..Default::default()
        };
        let report = within_reason(report);
        assert_eq!(report.hold_reasons.len(), MOST_LINES);
        assert_eq!(report.hold_reasons[0].chars().count(), LONGEST_LINE + 1);
    }
}
