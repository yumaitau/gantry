//! Backups that Gantry makes by itself (ISM-1511), for places without a timer, such as containers.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::json;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

use crate::backup::{self, BackupManifest};
use crate::notices::tell_administrators;
use crate::state::AppState;

const TICK: Duration = Duration::from_secs(60);
/// How long to wait after a backup that failed, unless they are made more often.
const RETRY_HOURS: i64 = 1;
/// Reading every file of a backup takes long, so it is done once a day even if there are more backups.
const CHECK_HOURS: i64 = 23;

/// Where backups go, how often one is made, and how many are kept (`0`: all).
#[derive(Debug, Clone)]
pub struct BackupSettings {
    pub folder: PathBuf,
    pub every_hours: u32,
    pub keep: usize,
}

/// What administrators see of the backups.
#[derive(Debug, Clone, Default, Serialize)]
pub struct BackupStatus {
    pub every_hours: u32,
    pub keep: usize,
    pub is_running: bool,
    /// The newest complete backup.
    pub last: Option<LastBackup>,
    /// When every file of a backup was last compared with its digest since Gantry was started.
    pub checked_at: Option<DateTime<Utc>>,
    /// Why the newest try failed.
    pub problem: Option<String>,
    pub failed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LastBackup {
    pub name: String,
    pub made_at: DateTime<Utc>,
    pub files: u64,
    pub bytes: u64,
}

impl LastBackup {
    fn new(directory: &Path, manifest: &BackupManifest) -> Self {
        let name = directory.file_name().unwrap_or_default();
        Self {
            name: name.to_string_lossy().into_owned(),
            made_at: manifest.created_at,
            files: manifest.files,
            bytes: manifest.bytes,
        }
    }
}

#[derive(Debug)]
pub struct Backups {
    settings: BackupSettings,
    stop: AtomicBool,
    /// Whether a file of the last backup was damaged. The next one must not share it.
    is_damaged: AtomicBool,
    status: Mutex<BackupStatus>,
}

/// Where a path leads, also if the last parts of it do not exist yet.
fn without_links(path: &Path) -> std::io::Result<PathBuf> {
    let path = std::path::absolute(path)?;
    let found = path.ancestors().find_map(|there| {
        let rest = path.strip_prefix(there).ok()?;
        Some(there.canonicalize().ok()?.join(rest))
    });
    Ok(found.unwrap_or(path))
}

/// What one round did.
struct Made {
    directory: PathBuf,
    manifest: BackupManifest,
    is_checked: bool,
    deleted: Vec<String>,
}

impl Backups {
    /// Fails if the backups would be inside `data_dir`, and lost with it.
    pub fn new(settings: BackupSettings, data_dir: &Path) -> Result<Self> {
        ensure!(
            !without_links(&settings.folder)?.starts_with(without_links(data_dir)?),
            "--backup-dir must not be inside the data directory, which the backups are to protect"
        );
        let last = backup::all(&settings.folder).ok().and_then(|all| {
            let (directory, manifest) = all.last()?;
            Some(LastBackup::new(directory, manifest))
        });
        let status = BackupStatus {
            every_hours: settings.every_hours,
            keep: settings.keep,
            last,
            ..Default::default()
        };
        Ok(Self {
            settings,
            stop: AtomicBool::new(false),
            is_damaged: AtomicBool::new(false),
            status: Mutex::new(status),
        })
    }

    fn lock(&self) -> MutexGuard<'_, BackupStatus> {
        self.status.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn status(&self) -> BackupStatus {
        self.lock().clone()
    }

    /// People delete backups to make room, and make some by themselves. What counts is what is there. It stays as it was
    /// if the folder cannot be read.
    pub fn look_what_is_there(&self) {
        let folder = &self.settings.folder;
        let all = match folder.is_dir() {
            true => match backup::all(folder) {
                Ok(all) => all,
                Err(_) => return,
            },
            false => Vec::new(),
        };
        // One from the future was made while the clock was wrong. It must not make the next one due again and again.
        let now = Utc::now();
        let last = all
            .iter()
            .rfind(|(_, manifest)| manifest.created_at <= now)
            .map(|(directory, manifest)| LastBackup::new(directory, manifest));
        let mut status = self.lock();
        let name = |it: &Option<LastBackup>| it.as_ref().map(|it| it.name.clone());
        if name(&status.last) != name(&last) {
            if let Some(gone) = status
                .last
                .as_ref()
                .filter(|it| !folder.join(&it.name).is_dir())
            {
                warn!(backup = %gone.name, "the newest backup is not there any more");
            }
            status.last = last;
        }
    }

    fn is_due(&self, now: DateTime<Utc>) -> bool {
        let every = i64::from(self.settings.every_hours);
        let status = self.lock();
        let is_over = |at: Option<DateTime<Utc>>, hours: i64| {
            at.is_none_or(|at| now - at >= chrono::Duration::hours(hours) || at > now)
        };
        is_over(status.last.as_ref().map(|last| last.made_at), every)
            && is_over(status.failed_at, every.min(RETRY_HOURS))
    }

    fn work(&self, data_dir: &Path, with_check: bool) -> Result<Made> {
        let folder = &self.settings.folder;
        let was_damaged = self.is_damaged.load(Ordering::Relaxed);
        let (directory, manifest) =
            backup::create_unless(data_dir, folder, !was_damaged, &self.stop)?;
        let with_check = with_check || was_damaged;
        if with_check {
            let (_, problems) = backup::verify_unless(&directory, &self.stop)?;
            self.is_damaged
                .store(!problems.is_empty(), Ordering::Relaxed);
            if !problems.is_empty() {
                // Nobody could restore it, and it must not push out a good one.
                std::fs::remove_dir_all(&directory)?;
                let most: Vec<&str> = problems.iter().take(5).map(String::as_str).collect();
                bail!(
                    "the new backup could not be used, and was deleted: {}",
                    most.join("; ")
                );
            }
        }
        // Only now, so that there is always a good one.
        let deleted = match self.settings.keep {
            0 => Vec::new(),
            keep => backup::delete_old(folder, keep).context("could not delete old backups")?,
        };
        Ok(Made {
            directory,
            manifest,
            is_checked: with_check,
            deleted,
        })
    }
}

/// Make a backup now, delete those that are too many, and record it. Returns whether that worked.
pub async fn back_up(state: &AppState, backups: &Arc<Backups>) -> bool {
    let now = Utc::now();
    let with_check = {
        let mut status = backups.lock();
        status.is_running = true;
        let checked = status.checked_at;
        checked.is_none_or(|at| now - at >= chrono::Duration::hours(CHECK_HOURS))
    };
    let (data_dir, worker) = (state.data_dir(), backups.clone());
    let made = tokio::task::spawn_blocking(move || worker.work(&data_dir, with_check)).await;
    let made = made.unwrap_or_else(|err| Err(err.into()));
    // Why it failed, or `None` if it works again.
    let news: Option<Option<String>>;
    let (outcome, target, detail) = match made {
        Ok(made) => {
            let last = LastBackup::new(&made.directory, &made.manifest);
            let mut status = backups.lock();
            let name = last.name.clone();
            status.last = Some(last);
            (news, status.failed_at) = (status.problem.take().map(|_| None), None);
            if made.is_checked {
                status.checked_at = Some(Utc::now());
            }
            let manifest = &made.manifest;
            info!(backup = %name, files = manifest.files, bytes = manifest.bytes, "made a backup");
            // The digest of the digests is what somebody who changes a backup cannot change as well.
            let detail = json!({
                "files": manifest.files, "bytes": manifest.bytes,
                "missing_files": manifest.missing_files.len(), "is_checked": made.is_checked,
                "sums_sha256": manifest.sums_sha256, "deleted": made.deleted,
            });
            ("success", name, detail)
        }
        // Gantry stops.
        Err(_) if backups.stop.load(Ordering::Relaxed) => {
            backups.lock().is_running = false;
            return false;
        }
        Err(err) => {
            let why = format!("{err:#}");
            error!("could not make a backup: {why}");
            let mut status = backups.lock();
            // Not again each hour until somebody has seen to it.
            news = status.problem.is_none().then(|| Some(why.clone()));
            (status.problem, status.failed_at) = (Some(why.clone()), Some(Utc::now()));
            ("failure", String::new(), json!({ "error": why }))
        }
    };
    backups.lock().is_running = false;
    let _ = state
        .db()
        .append_audit_log("gantry", "backup.make", &target, outcome, detail);
    if let Some(news) = news {
        if let Err(err) = tell(state, news) {
            error!("could not tell the administrators about the backups: {err}");
        }
    }
    outcome == "success"
}

fn tell(state: &AppState, problem: Option<String>) -> gantry_store::StoreResult<()> {
    let Some(why) = problem else {
        let text = "Gantry made a backup again.".to_string();
        return tell_administrators(state, "backup.works", "Backups work again", text);
    };
    let text = format!(
        "Gantry could not make a backup:\n\n{why}\n\nIt tries again every hour. Status in Gantry says when it made \
         the last good one."
    );
    tell_administrators(state, "backup.failed", "Backup failed", text)
}

/// Make a backup whenever one is due, until `shutdown`.
pub fn spawn_backups(state: AppState, mut shutdown: watch::Receiver<bool>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let Some(backups) = state.backups.clone() else {
            return;
        };
        let mut ticker = tokio::time::interval(TICK);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = ticker.tick() => {}
            }
            let there = backups.clone();
            let _ = tokio::task::spawn_blocking(move || there.look_what_is_there()).await;
            if !backups.is_due(Utc::now()) {
                continue;
            }
            let mut work = std::pin::pin!(back_up(&state, &backups));
            tokio::select! {
                _ = &mut work => {}
                _ = shutdown.changed() => {
                    backups.stop.store(true, Ordering::Relaxed);
                    work.await;
                    return;
                }
            }
        }
    })
}
