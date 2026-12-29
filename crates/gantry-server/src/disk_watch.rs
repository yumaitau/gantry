//! Tells the administrators before the disk is full.

use std::time::Duration;

use gantry_store::disk::DiskSpace;
use tokio::sync::watch;
use tracing::{error, info, warn};

use crate::notices::tell_administrators;
use crate::state::AppState;

const TICK: Duration = Duration::from_secs(60);

/// What was said last.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Level {
    Enough,
    Low,
    Full,
}

/// A disk that is just at the limit must not cause a message each minute, so it has to get a little better first.
fn level(disk: &DiskSpace, before: Level) -> Level {
    let is_better = |was: Level, limit_bytes: u64| before != was || disk.free_bytes > limit_bytes;
    if disk.is_full
        || (before == Level::Full && !is_better(Level::Full, 2 * gantry_store::disk::RESERVE))
    {
        return Level::Full;
    }
    let low_again = disk.total_bytes / 8;
    if disk.is_low || (before != Level::Enough && !is_better(before, low_again.min(12 << 30))) {
        return Level::Low;
    }
    Level::Enough
}

fn look(state: &AppState, before: Level) -> Level {
    let Some(disk) = DiskSpace::at(&state.data_dir()) else {
        return before;
    };
    let now = level(&disk, before);
    if now == before {
        return now;
    }
    let free = disk.free_bytes / (1024 * 1024);
    let (action, subject, text) = match now {
        Level::Enough => {
            info!(free_mib = free, "there is enough room on the disk again");
            let text = format!("There are {free} MiB free on the disk of Gantry again.");
            ("disk.enough", "Enough disk space again", text)
        }
        Level::Low => {
            warn!(free_mib = free, "there is little room left on the disk");
            let text = format!(
                "There are only {free} MiB free on the disk of Gantry. When it is full, Gantry takes no more files, and \
                 mail that has to be held waits with its sender. Make the disk larger, or delete old submissions and backups."
            );
            ("disk.low", "Little disk space left", text)
        }
        Level::Full => {
            error!(
                free_mib = free,
                "the disk is full, so no new files are taken"
            );
            let text = format!(
                "There are only {free} MiB free on the disk of Gantry, so it takes no more files, and mail that has \
                 to be held waits with its sender. Make the disk larger, or delete old submissions and backups. Gantry goes on by itself then."
            );
            ("disk.full", "Disk full: no new files are taken", text)
        }
    };
    if let Err(err) = tell_administrators(state, action, subject, text) {
        error!("could not tell the administrators about the disk: {err}");
    }
    now
}

pub fn spawn_disk_watch(state: AppState, mut shutdown: watch::Receiver<bool>) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(TICK);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut now = Level::Enough;
        loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = ticker.tick() => now = look(&state, now),
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_says_each_thing_once() {
        let mib = 1 << 20;
        let disk = |free: u64| DiskSpace {
            free_bytes: free * mib,
            total_bytes: 10_000 * mib,
            is_low: free < 1000,
            is_full: free < 50,
        };
        let mut before = Level::Enough;
        for (free, now) in [
            (1001, Level::Enough),
            (999, Level::Low),
            (1001, Level::Low),
            (49, Level::Full),
            (51, Level::Full),
            (101, Level::Low),
            (1300, Level::Enough),
            (1001, Level::Enough),
        ] {
            before = level(&disk(free), before);
            assert_eq!(before, now, "{free} MiB");
        }
    }
}
