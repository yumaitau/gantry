//! For whom Gantry does what it is doing, so that the audit log can say it (ISM-0585).

use std::future::Future;
use std::net::IpAddr;

/// Where some work came from.
#[derive(Debug, Clone, Default)]
pub struct Origin {
    /// The address of the computer that asked for it.
    pub address: Option<IpAddr>,
    /// The second person, if it needed one.
    pub approved_by: Option<String>,
}

tokio::task_local! {
    static ORIGIN: Origin;
}

/// Do `work` that came from there. Every entry of the audit log that it writes says so. That does not
/// reach tasks that `work` starts: they need [`origin`].
pub async fn asked_from<F: Future>(origin: Origin, work: F) -> F::Output {
    ORIGIN.scope(origin, work).await
}

/// Where the work came from that Gantry is doing. Nothing is known of what it does by itself.
pub fn origin() -> Origin {
    ORIGIN.try_with(Origin::clone).unwrap_or_default()
}

/// The address of the computer that Gantry is working for.
pub fn address() -> Option<IpAddr> {
    origin().address
}
