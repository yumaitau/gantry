//! How much room there is on the disk with the data.

use std::path::Path;

use serde::Serialize;

const MIB: u64 = 1024 * 1024;

/// New files are refused before the disk is full. What is left is for the database, so that people can still sign in,
/// everything is still written to the audit log, and administrators can delete something.
pub const RESERVE: u64 = 50 * MIB;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DiskSpace {
    pub free_bytes: u64,
    pub total_bytes: u64,
    /// Somebody should make room soon.
    pub is_low: bool,
    /// No new files are taken.
    pub is_full: bool,
}

impl DiskSpace {
    fn new(free_bytes: u64, total_bytes: u64) -> Self {
        let low = (total_bytes / 10).clamp(2 * RESERVE, 10 * 1024 * MIB);
        Self {
            free_bytes,
            total_bytes,
            is_low: free_bytes < low,
            is_full: free_bytes < RESERVE,
        }
    }

    /// `None` if the system does not say.
    pub fn at(path: &Path) -> Option<Self> {
        #[cfg(unix)]
        {
            let disk = rustix::fs::statvfs(path).ok()?;
            let bytes = |blocks: u64| blocks.saturating_mul(disk.f_frsize);
            Some(Self::new(bytes(disk.f_bavail), bytes(disk.f_blocks)))
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_warns_before_it_is_full() {
        let gib = 1024 * MIB;
        for (free, total, is_low, is_full) in [
            (500 * gib, 1000 * gib, false, false),
            (9 * gib, 1000 * gib, true, false),
            (6 * gib, 50 * gib, false, false),
            (4 * gib, 50 * gib, true, false),
            (90 * MIB, gib, true, false),
            (49 * MIB, 50 * gib, true, true),
        ] {
            let disk = DiskSpace::new(free, total);
            assert_eq!((disk.is_low, disk.is_full), (is_low, is_full), "{disk:?}");
        }
        assert!(DiskSpace::at(&std::env::temp_dir()).unwrap().total_bytes > 0);
    }
}
