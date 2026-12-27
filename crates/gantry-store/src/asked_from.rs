//! Which computer asked for what Gantry is doing, so that the audit log can say it (ISM-0585).

use std::future::Future;
use std::net::IpAddr;

tokio::task_local! {
    static ADDRESS: IpAddr;
}

/// Do `work` for the computer with this address. Every entry of the audit log that it writes has the
/// address as `client_ip`. It does not reach tasks that `work` starts: they need [`address`].
pub async fn asked_from<F: Future>(address: Option<IpAddr>, work: F) -> F::Output {
    match address {
        Some(address) => ADDRESS.scope(address, work).await,
        None => work.await,
    }
}

/// The address of the computer that Gantry is working for. `None` for what it does by itself.
pub fn address() -> Option<IpAddr> {
    ADDRESS.try_with(|address| *address).ok()
}
