//! TLS for everything that Gantry listens on, and the HTTPS listener for Axum.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use anyhow::Context;
use axum::serve::Listener;
use chrono::{DateTime, Utc};
use rustls_pki_types::pem::{Error as PemError, PemObject};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::crypto::CryptoProvider;
use tokio_rustls::rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use tokio_rustls::rustls::sign::CertifiedKey;
use tokio_rustls::rustls::version::{TLS12, TLS13};
use tokio_rustls::rustls::{RootCertStore, ServerConfig, SupportedProtocolVersion};
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use tracing::{info, warn};
use x509_cert::der::Decode as _;

/// Whether clients that only know TLS 1.2 are turned away.
static ONLY_LATEST: AtomicBool = AtomicBool::new(false);

/// Take no connections with anything older than TLS 1.3 from now on (ISM-1139).
pub fn use_only_tls13() {
    ONLY_LATEST.store(true, Ordering::Relaxed);
}

/// The versions of TLS that Gantry takes connections with.
pub(crate) fn versions(only_latest: bool) -> &'static [&'static SupportedProtocolVersion] {
    static LATEST: [&SupportedProtocolVersion; 1] = [&TLS13];
    static BOTH: [&SupportedProtocolVersion; 2] = [&TLS13, &TLS12];
    match only_latest {
        true => &LATEST,
        false => &BOTH,
    }
}

pub(crate) const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// TLS for the web server, with client certificates (mTLS) if `client_ca_path` is given.
pub fn load_http_tls_acceptor(
    cert_path: &Path,
    key_path: &Path,
    client_ca_path: Option<&Path>,
) -> anyhow::Result<TlsAcceptor> {
    load_tls_acceptor("web", cert_path, key_path, client_ca_path, &[b"http/1.1"])
}

/// TLS for the mail gateway (STARTTLS).
pub fn load_smtp_tls_acceptor(cert_path: &Path, key_path: &Path) -> anyhow::Result<TlsAcceptor> {
    load_tls_acceptor("mail", cert_path, key_path, None, &[])
}

/// A certificate that Gantry shows to others, and that is read again when its files change.
#[derive(Debug)]
struct Certificate {
    /// `web`, `mail`, or `icap`
    what: &'static str,
    cert_path: PathBuf,
    key_path: PathBuf,
    provider: Arc<CryptoProvider>,
    now: RwLock<Loaded>,
    refused: Mutex<Refused>,
}

/// New files that cannot be used. One of the two can just be on its way, so it counts from the second time on.
#[derive(Debug, Default)]
struct Refused {
    times: u32,
    why: String,
}

#[derive(Debug)]
struct Loaded {
    key: Arc<CertifiedKey>,
    /// Of both files.
    digest: [u8; 32],
    not_after: DateTime<Utc>,
}

/// Those of all listeners.
static IN_USE: Mutex<Vec<Arc<Certificate>>> = Mutex::new(Vec::new());

impl Certificate {
    fn load(
        what: &'static str,
        cert_path: &Path,
        key_path: &Path,
        provider: &Arc<CryptoProvider>,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            what,
            cert_path: cert_path.to_path_buf(),
            key_path: key_path.to_path_buf(),
            provider: Arc::clone(provider),
            now: RwLock::new(read(cert_path, key_path, provider)?),
            refused: Mutex::default(),
        })
    }

    /// The same, and remember why the files cannot be used if they cannot.
    fn renew_or_say_why(&self) -> anyhow::Result<bool> {
        let renewed = self.renew();
        let mut refused = self.refused.lock().unwrap_or_else(|e| e.into_inner());
        match &renewed {
            Ok(_) => *refused = Refused::default(),
            Err(err) => (refused.times, refused.why) = (refused.times + 1, format!("{err:#}")),
        }
        renewed
    }

    fn why_refused(&self) -> Option<String> {
        let refused = self.refused.lock().unwrap_or_else(|e| e.into_inner());
        (refused.times > 1).then(|| refused.why.clone())
    }

    /// Use the files as they are now. Returns whether they are others than before.
    fn renew(&self) -> anyhow::Result<bool> {
        let digest = digest_of(&self.cert_path, &self.key_path)?;
        if self.now.read().unwrap_or_else(|e| e.into_inner()).digest == digest {
            return Ok(false);
        }
        let loaded = read(&self.cert_path, &self.key_path, &self.provider)?;
        *self.now.write().unwrap_or_else(|e| e.into_inner()) = loaded;
        Ok(true)
    }
}

impl ResolvesServerCert for Certificate {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let now = self.now.read().unwrap_or_else(|e| e.into_inner());
        Some(Arc::clone(&now.key))
    }
}

fn digest_of(cert_path: &Path, key_path: &Path) -> anyhow::Result<[u8; 32]> {
    let mut digest = Sha256::new();
    for path in [cert_path, key_path] {
        let content = std::fs::read(path)
            .with_context(|| format!("Failed reading TLS file '{}'", path.display()))?;
        digest.update((content.len() as u64).to_be_bytes());
        digest.update(content);
    }
    Ok(digest.finalize().into())
}

fn read(cert_path: &Path, key_path: &Path, provider: &CryptoProvider) -> anyhow::Result<Loaded> {
    let digest = digest_of(cert_path, key_path)?;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .with_context(|| format!("Failed opening TLS cert '{}'", cert_path.display()))?
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("Invalid PEM certificate in '{}'", cert_path.display()))?;
    let Some(first) = certs.first() else {
        anyhow::bail!("No PEM certificates found in '{}'", cert_path.display());
    };
    let parsed = x509_cert::Certificate::from_der(first)
        .map_err(|e| anyhow::anyhow!("Invalid certificate in '{}': {e}", cert_path.display()))?;
    let not_after = parsed
        .tbs_certificate()
        .validity()
        .not_after
        .to_system_time();

    let key = PrivateKeyDer::from_pem_file(key_path).map_err(|e| match e {
        PemError::NoItemsFound => {
            anyhow::anyhow!("No private key found in '{}'", key_path.display())
        }
        PemError::Io(io_err) => {
            anyhow::anyhow!("Failed reading TLS key '{}': {io_err}", key_path.display())
        }
        e => anyhow::anyhow!("Invalid PEM private key in '{}': {e}", key_path.display()),
    })?;
    let key = CertifiedKey::from_der(certs, key, provider)
        .map_err(|e| anyhow::anyhow!("Failed building TLS configuration: {e}"))?;
    Ok(Loaded {
        key: Arc::new(key),
        digest,
        not_after: not_after.into(),
    })
}

/// Read certificates again whose files have changed, as after a renewal. If the new files cannot be used, such as when
/// only one of them has been written, the old certificate stays, and this tries again the next time.
pub(crate) fn renew_certificates() {
    let all = IN_USE.lock().unwrap_or_else(|e| e.into_inner()).clone();
    for certificate in all {
        match certificate.renew_or_say_why() {
            Ok(false) => {}
            Ok(true) => info!(what = certificate.what, "the new TLS certificate is in use"),
            Err(err) => warn!(
                what = certificate.what,
                error = format!("{err:#}"),
                "the new TLS certificate cannot be used, so the one from before stays"
            ),
        }
    }
}

/// What each listener shows its certificate for, until when that is valid, and why the new files cannot be used if there
/// are any.
pub(crate) fn certificates() -> Vec<(&'static str, DateTime<Utc>, Option<String>)> {
    let all = IN_USE.lock().unwrap_or_else(|e| e.into_inner());
    let end = |it: &Arc<Certificate>| it.now.read().unwrap_or_else(|e| e.into_inner()).not_after;
    let all = all.iter();
    all.map(|it| (it.what, end(it), it.why_refused())).collect()
}

/// TLS with the PEM certificate chain and private key at these paths. `protocols` are offered with
/// ALPN.
pub(crate) fn load_tls_acceptor(
    what: &'static str,
    cert_path: &Path,
    key_path: &Path,
    client_ca_path: Option<&Path>,
    protocols: &[&[u8]],
) -> anyhow::Result<TlsAcceptor> {
    let provider = Arc::new(gantry_core::tls_crypto());
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(versions(ONLY_LATEST.load(Ordering::Relaxed)))
        .map_err(|e| anyhow::anyhow!("Failed configuring TLS protocol versions: {e}"))?;

    let certificate = Arc::new(Certificate::load(what, cert_path, key_path, &provider)?);
    IN_USE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(Arc::clone(&certificate));

    let mut server_cfg = if let Some(ca_path) = client_ca_path {
        let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(ca_path)
            .with_context(|| format!("Failed opening mTLS client CA '{}'", ca_path.display()))?
            .collect::<Result<Vec<_>, _>>()
            .with_context(|| format!("Invalid PEM CA cert in '{}'", ca_path.display()))?;
        if ca_certs.is_empty() {
            anyhow::bail!("No PEM CA certificates found in '{}'", ca_path.display());
        }
        let mut root_store = RootCertStore::empty();
        for c in ca_certs {
            root_store
                .add(c)
                .map_err(|e| anyhow::anyhow!("Failed adding mTLS client CA cert: {e}"))?;
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(root_store), provider)
            .build()
            .map_err(|e| anyhow::anyhow!("Failed building mTLS client verifier: {e}"))?;
        builder
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(certificate)
    } else {
        builder
            .with_no_client_auth()
            .with_cert_resolver(certificate)
    };

    server_cfg.alpn_protocols = protocols.iter().map(|p| p.to_vec()).collect();
    Ok(TlsAcceptor::from(Arc::new(server_cfg)))
}

/// Handshakes allowed to be in progress at once. Further clients wait in the TCP backlog.
const MAX_PENDING_TLS_HANDSHAKES: usize = 256;

/// Axum `Listener` wrapping a `TcpListener` with `tokio-rustls` TLS / mTLS termination.
///
/// Each handshake runs in its own task. Awaiting it inside `accept` would let one client that
/// connects and stays silent hold up every other new connection.
pub struct RustlsTcpListener {
    local_addr: std::io::Result<SocketAddr>,
    ready: tokio::sync::mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
    accept_task: tokio::task::JoinHandle<()>,
}

impl RustlsTcpListener {
    pub fn new(inner: TcpListener, acceptor: TlsAcceptor) -> Self {
        let local_addr = inner.local_addr();
        let (tx, ready) = tokio::sync::mpsc::channel(32);
        let accept_task = tokio::spawn(async move {
            let slots = Arc::new(tokio::sync::Semaphore::new(MAX_PENDING_TLS_HANDSHAKES));
            loop {
                let Ok(permit) = slots.clone().acquire_owned().await else {
                    return;
                };
                let (tcp, peer) = match inner.accept().await {
                    Ok(pair) => pair,
                    Err(err) => {
                        warn!(error = %err, "HTTPS TCP accept error");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let acceptor = acceptor.clone();
                let tx = tx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = tcp.set_nodelay(true);
                    match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                        Ok(Ok(tls_stream)) => {
                            let _ = tx.send((tls_stream, peer)).await;
                        }
                        Ok(Err(err)) => {
                            warn!(peer = %peer, error = %err, "HTTPS TLS/mTLS handshake rejected");
                        }
                        Err(_) => warn!(peer = %peer, "HTTPS TLS handshake timed out"),
                    }
                });
            }
        });
        Self {
            local_addr,
            ready,
            accept_task,
        }
    }
}

impl Drop for RustlsTcpListener {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

impl Listener for RustlsTcpListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.ready.recv().await {
            Some(pair) => pair,
            // The accept task only ends when this listener is dropped.
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        match &self.local_addr {
            Ok(addr) => Ok(*addr),
            Err(err) => Err(std::io::Error::new(err.kind(), err.to_string())),
        }
    }
}

/// Peer socket address extracted by Axum's `ConnectInfo` for native TLS 1.3 / mTLS connections.
#[derive(Debug, Clone, Copy)]
pub struct TlsPeerAddr(pub SocketAddr);

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, RustlsTcpListener>>
    for TlsPeerAddr
{
    fn connect_info(stream: axum::serve::IncomingStream<'_, RustlsTcpListener>) -> Self {
        Self(*stream.remote_addr())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpStream as Client;

    /// A client that connects and says nothing must not delay anyone else's connection.
    #[test]
    fn older_versions_can_be_turned_away() {
        assert_eq!(super::versions(false).len(), 2);
        let only = super::versions(true);
        assert_eq!(only, [&super::TLS13]);
    }

    fn make_certificate(dir: &Path, name: &str, days: &str) -> (PathBuf, PathBuf) {
        let (cert, key) = (
            dir.join(format!("{name}.pem")),
            dir.join(format!("{name}.key")),
        );
        let made = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
            ])
            .args(["-nodes", "-subj", "/CN=localhost", "-days", days, "-keyout"])
            .arg(&key)
            .arg("-out")
            .arg(&cert)
            .output()
            .unwrap();
        assert!(made.status.success());
        (cert, key)
    }

    #[test]
    fn a_new_certificate_is_used_as_soon_as_both_files_fit() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = make_certificate(dir.path(), "now", "2");
        let (new_cert, new_key) = make_certificate(dir.path(), "new", "300");
        let provider = Arc::new(gantry_core::tls_crypto());
        let used = Certificate::load("web", &cert, &key, &provider).unwrap();
        let days = || (used.now.read().unwrap().not_after - Utc::now()).num_days();
        assert_eq!((days(), used.renew().unwrap()), (1, false));

        std::fs::copy(&new_cert, &cert).unwrap();
        used.renew_or_say_why().unwrap_err();
        assert_eq!(days(), 1, "the old one stays");
        // The key may just be on its way. If it does not come, somebody has to hear why.
        assert!(used.why_refused().is_none());
        used.renew_or_say_why().unwrap_err();
        assert!(used.why_refused().is_some());
        std::fs::copy(&new_key, &key).unwrap();
        assert!(used.renew_or_say_why().unwrap());
        assert!(used.why_refused().is_none());
        assert_eq!((days(), used.renew().unwrap()), (299, false));
        std::fs::remove_file(&cert).unwrap();
        used.renew().unwrap_err();
        assert_eq!(days(), 299);
    }

    #[tokio::test]
    async fn silent_client_does_not_block_others() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
        let made = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
            ])
            .args(["-nodes", "-days", "2", "-subj", "/CN=localhost", "-keyout"])
            .arg(&key)
            .arg("-out")
            .arg(&cert)
            .output()
            .unwrap();
        assert!(made.status.success());
        let acceptor = load_http_tls_acceptor(&cert, &key, None).unwrap();
        let inner = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = inner.local_addr().unwrap();
        let mut listener = RustlsTcpListener::new(inner, acceptor);

        let _silent = Client::connect(addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let http = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .build()
            .unwrap();
        let request =
            tokio::spawn(async move { http.get(format!("https://{addr}/")).send().await });
        tokio::time::timeout(Duration::from_secs(3), listener.accept())
            .await
            .expect("a silent client held up the next connection");
        request.abort();
    }
}
