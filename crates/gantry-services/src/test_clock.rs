//! For tests that limit how much work something is.

use std::time::Duration;

/// Counts what this thread computes. On a computer that is busy with something else, much more time goes by. Work in
/// other threads does not count, so do not use it for that.
pub struct Stopwatch(Duration);

impl Stopwatch {
    pub fn now() -> Self {
        Self(computing_time())
    }

    pub fn elapsed(&self) -> Duration {
        computing_time() - self.0
    }
}

#[cfg(unix)]
fn computing_time() -> Duration {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `time` is valid for writing, and the clock exists on every system that Gantry runs on.
    let result = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut time) };
    assert_eq!(result, 0);
    Duration::new(time.tv_sec as u64, time.tv_nsec as u32)
}

#[cfg(not(unix))]
fn computing_time() -> Duration {
    static STARTED: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    STARTED.get_or_init(std::time::Instant::now).elapsed()
}
