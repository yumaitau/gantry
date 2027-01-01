//! Native Rust SMTP Email Gateway / Relay Mode (Priority 2 Item 11).
//!
//! Binds an RFC 5321 SMTP listener (`--smtp-bind`, e.g. `0.0.0.0:2525`), inspects every incoming
//! email and MIME attachment through Gantry's decryption, protective-marking/MIP/dirty-word
//! detector, Deep CDR rebuild, and DLP Gatekeeper pipeline:
//! - Clean or CDR-rebuilt messages have their attachments replaced in-place with the sanitized
//!   bytes, stamped with `X-Gantry-Gateway`, and forwarded to `--smtp-upstream` (e.g. Microsoft
//!   Exchange / Postfix / smart host).
//! - Policy-violating messages (disallowed CDR, DLP violation, marking/MIP mismatch, blocked
//!   caveat, dirty word, un-decryptable archive) are quarantined in Gantry's SQLite transfer
//!   queue, recorded in the tamper-evident audit chain, and rejected with `550 5.7.1` (fail closed).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use chrono::Utc;
use gantry_core::checks::{self, About};
use gantry_core::{
    dlp_wanted, evaluate_gatekeeper_with_cdr, evaluate_stated_and_found, ContentInspectionReport,
    DecryptOutcome, GantryEngine, GatekeeperEvalOutput, MailServer, MailStream, ReleaseScan,
    ReleaseScanRequest, ScanScope, SmtpClient, SmtpRefusal,
};
use gantry_models::{
    CdrPolicy, CveSeverityGate, DirectionalEvalResult, DirectionalPolicy, DlpGateMode,
    GatekeeperAction, GatekeeperProfile, HeldMail, HeldPart, Passage, QuarantineReason,
    QuarantineStatus, TransferDirection, TransferQuarantineItem,
};
use gantry_services::cdr::{
    collect_mime_leaves, mail_headlines, replace_mime_leaves, without_signatures, LeafReplacement,
};
use gantry_services::{
    cdr::without_turns,
    decode_encoded_words,
    dlp::{mask_sensitive_value, DlpAction, DlpFinding},
    message_in_invisible_characters, with_plain_letters, without_invisible_characters, DlpPolicy,
};
use gantry_store::asked_from::{asked_from, Origin};
use gantry_store::{BlobStore, Storage};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::audit_detail::with_arrival;
use crate::cdr_sandbox::{protect_bytes_with_isolation, was_busy};
use crate::look_back::{note_copy, note_passage};
use crate::policies;
use crate::release_gate::{unfinished_stages, Rules};
use crate::routes::transfers::{
    apply_content_reasons, gatekeeper_reasons, is_cdr_clean_or_sanitized, is_dlp_blocked,
    push_unique_reason,
};
use crate::tls::TLS_HANDSHAKE_TIMEOUT;

const MAX_SMTP_CONNECTIONS: usize = 64;
const SMTP_SCAN_TIMEOUT_SECS: u64 = 60;
const MAX_SMTP_MESSAGE_BYTES: usize = 25 * 1024 * 1024;
const MAX_SMTP_COMMAND_BYTES: usize = 4096;
const MAX_SMTP_RECIPIENTS: usize = 100;
const SMTP_IO_TIMEOUT: Duration = Duration::from_secs(60);
/// How long one message may take to arrive, so that a sender who trickles does not keep a connection.
const SMTP_MESSAGE_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// How long a connection may stay without getting a message through. The arrival of a message is not part of it.
const SMTP_IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// Commands that a connection may send without getting a message through.
const MAX_IDLE_COMMANDS: usize = 300;
/// A message that passed through this many mail servers is going in circles (RFC 5321, 6.3).
const MAX_HOPS: usize = 50;
/// After this long, nobody expects a mail any more, and it is not kept.
const DAYS_TO_DECIDE: i64 = 30;

const MALWARE: &str = "malware";
const UNREADABLE: &str = "unreadable";
/// It goes as it came, if it goes.
const NOT_CLEANED: &str = "not cleaned";
const THREAT: &str = "threat: ";

/// Encryption of incoming mail (STARTTLS).
#[derive(Clone)]
pub struct SmtpTls {
    pub acceptor: TlsAcceptor,
    /// Refuse mail on connections that are not encrypted.
    pub required: bool,
}

impl std::fmt::Debug for SmtpTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SmtpTls {{ required: {} }}", self.required)
    }
}

/// Runtime configuration for the native SMTP email gateway relay.
#[derive(Debug, Clone)]
pub struct SmtpGatewayConfig {
    pub upstream: Option<MailServer>,
    pub tls: Option<SmtpTls>,
    pub directional_policy: String,
    pub gatekeeper_profile: String,
    /// The highest marking of mail that the mail server may get. Empty is the lowest level.
    pub target_classification: String,
    pub cdr_sandbox: bool,
    /// Recipient domains this gateway accepts mail for. Empty accepts any domain.
    pub allowed_recipient_domains: Vec<String>,
    /// How many connections one address may have, so that nobody can take all of them. 0 is any number.
    pub connections_each: usize,
}

/// Mail servers open some at a time, and come back later if they are told to.
pub const SMTP_CONNECTIONS_EACH: usize = 20;

impl Default for SmtpGatewayConfig {
    fn default() -> Self {
        Self {
            upstream: None,
            tls: None,
            directional_policy: "external-exchange".to_string(),
            gatekeeper_profile: "email-gateway".to_string(),
            target_classification: String::new(),
            cdr_sandbox: true,
            allowed_recipient_domains: Vec::new(),
            connections_each: SMTP_CONNECTIONS_EACH,
        }
    }
}

/// Atomic counters for the native SMTP email gateway.
#[derive(Debug, Default)]
pub struct SmtpGatewayMetrics {
    pub messages_total: AtomicU64,
    pub messages_forwarded: AtomicU64,
    pub messages_sanitised: AtomicU64,
    pub messages_quarantined: AtomicU64,
    /// Turned away before they were looked at, such as for a recipient that is not allowed.
    pub messages_refused: AtomicU64,
    pub errors_total: AtomicU64,
    last_problem: Mutex<Option<GatewayProblem>>,
}

/// The newest thing that kept a mail from arriving, other than that it was held.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayProblem {
    pub at: chrono::DateTime<Utc>,
    pub what: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmtpGatewayStatus {
    pub enabled: bool,
    pub bind: Option<String>,
    pub upstream: Option<String>,
    /// Whether senders can (`offered`) or have to (`required`) encrypt, or cannot (`off`).
    pub tls: String,
    /// Whether mail is only passed on encrypted.
    pub upstream_tls: bool,
    pub messages_total: u64,
    pub messages_forwarded: u64,
    pub messages_sanitised: u64,
    pub messages_quarantined: u64,
    pub messages_refused: u64,
    pub errors_total: u64,
    /// Administrators only, because it names addresses.
    pub last_problem: Option<GatewayProblem>,
}

impl SmtpGatewayMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    /// What the gateway does with `config` on `bind`. Without them, it is not running.
    pub fn snapshot(&self, running: Option<(&str, &SmtpGatewayConfig)>) -> SmtpGatewayStatus {
        let config = running.map(|(_, config)| config);
        let upstream = config.and_then(|c| c.upstream.as_ref());
        let tls = match config.and_then(|c| c.tls.as_ref()) {
            Some(tls) if tls.required => "required",
            Some(_) => "offered",
            None => "off",
        };
        SmtpGatewayStatus {
            enabled: running.is_some(),
            bind: running.map(|(bind, _)| bind.to_string()),
            upstream: upstream.map(|u| u.address().to_string()),
            tls: tls.to_string(),
            upstream_tls: upstream.is_some_and(MailServer::is_encrypted),
            messages_total: self.messages_total.load(Ordering::Relaxed),
            messages_forwarded: self.messages_forwarded.load(Ordering::Relaxed),
            messages_sanitised: self.messages_sanitised.load(Ordering::Relaxed),
            messages_quarantined: self.messages_quarantined.load(Ordering::Relaxed),
            messages_refused: self.messages_refused.load(Ordering::Relaxed),
            errors_total: self.errors_total.load(Ordering::Relaxed),
            last_problem: (self.last_problem.lock())
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        }
    }

    fn note(&self, what: String) {
        let what = what.chars().filter(|c| !c.is_control()).take(300).collect();
        let mut last = self
            .last_problem
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *last = Some(GatewayProblem {
            at: Utc::now(),
            what,
        });
    }

    /// A mail, or a recipient of one, was turned away. Nothing is stored about it, so say it here.
    fn refused(&self, peer: IpAddr, sender: &str, why: &str) {
        self.messages_refused.fetch_add(1, Ordering::Relaxed);
        let sender: String = sender
            .chars()
            .filter(|c| !c.is_control())
            .take(254)
            .collect();
        warn!(peer = %peer, sender, why, "mail refused");
        self.note(format!("Refused mail from {sender} ({peer}): {why}"));
    }
}

/// Start the pure-Rust SMTP email CDR/DLP gateway on `listener` until `shutdown` resolves.
pub async fn serve_smtp_gateway<F>(
    listener: TcpListener,
    engine: GantryEngine,
    metrics: Arc<SmtpGatewayMetrics>,
    config: SmtpGatewayConfig,
    shutdown: F,
) -> Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let local_addr = listener.local_addr()?;
    let sem = Arc::new(Semaphore::new(MAX_SMTP_CONNECTIONS));
    let config = Arc::new(config);
    let callers = Callers::default();

    info!(
        bind = %local_addr,
        upstream = config.upstream.as_ref().map(MailServer::address),
        upstream_encrypted = config.upstream.as_ref().is_some_and(MailServer::is_encrypted),
        policy = %config.directional_policy,
        profile = %config.gatekeeper_profile,
        "Gantry native SMTP Email Gateway listening"
    );

    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => {
                info!(bind = %local_addr, "SMTP Email Gateway shutting down");
                break;
            }
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(p) => p,
                    Err(e) => {
                        warn!(error = %e, "SMTP accept error");
                        metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                        // Descriptor exhaustion fails instantly; do not spin on it.
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let place = callers.enter(peer.ip().to_canonical(), config.connections_each);
                let (Some(place), Ok(permit)) = (place, sem.clone().try_acquire_owned()) else {
                    // It fits into the buffer of a new connection. Anybody who does not take it is not waited for.
                    let _ = stream.try_write(b"421 4.7.0 Too many concurrent connections\r\n");
                    continue;
                };
                let metrics = metrics.clone();
                let config = config.clone();
                let engine = engine.clone();
                tokio::spawn(async move {
                    let _permit = (permit, place);
                    let origin = Origin {
                        address: Some(peer.ip().to_canonical()),
                        ..Origin::default()
                    };
                    let session = handle_smtp_session(stream, engine, metrics, config);
                    if let Err(err) = asked_from(origin, session).await {
                        debug!(peer = %peer, error = %err, "SMTP session ended");
                    }
                });
            }
        }
    }
    Ok(())
}

/// How many connections each address has.
#[derive(Clone, Default)]
struct Callers(Arc<Mutex<HashMap<IpAddr, usize>>>);

struct Place {
    callers: Callers,
    who: IpAddr,
}

impl Callers {
    /// A place for one more connection, if there is one. It is free again when the result is dropped.
    fn enter(&self, address: IpAddr, most: usize) -> Option<Place> {
        let who = match address {
            // One customer of a provider has at least this many addresses.
            IpAddr::V6(it) if !it.is_loopback() => {
                IpAddr::V6((u128::from(it) & !u128::from(u64::MAX)).into())
            }
            it => it,
        };
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let count = all.entry(who).or_default();
        if most > 0 && *count >= most {
            return None;
        }
        *count += 1;
        Some(Place {
            callers: self.clone(),
            who,
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut all = self
            .callers
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = all.get_mut(&self.who) {
            *count -= 1;
            if *count == 0 {
                all.remove(&self.who);
            }
        }
    }
}

/// The size that a client announces with `MAIL FROM:<…> SIZE=…` (RFC 1870).
fn announced_size(upper: &str) -> Option<u64> {
    let (_, parameters) = upper.rsplit_once('>')?;
    parameters
        .split_whitespace()
        .find_map(|p| p.strip_prefix("SIZE="))?
        .parse()
        .ok()
}

fn extract_envelope_addr(arg: &str) -> String {
    let trimmed = arg.trim();
    if let (Some(lt), Some(gt)) = (trimmed.find('<'), trimmed.find('>')) {
        if gt > lt {
            return trimmed[lt + 1..gt]
                .chars()
                .filter(|c| !c.is_control())
                .take(256)
                .collect();
        }
    }
    trimmed
        .split_whitespace()
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(256)
        .collect()
}

/// Read one line, including its `\n`, without buffering more than `max` bytes.
/// An empty result means the peer closed the connection.
async fn read_line_bounded<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    max: usize,
) -> Result<Vec<u8>> {
    let mut line = Vec::new();
    let mut limited = reader.take(max as u64 + 1);
    tokio::time::timeout(SMTP_IO_TIMEOUT, limited.read_until(b'\n', &mut line))
        .await
        .context("SMTP read timeout")??;
    if line.len() > max {
        bail!("SMTP line exceeds {max} bytes");
    }
    Ok(line)
}

/// What a client may call itself in `EHLO`, as far as it can go into a header.
fn announced_name(argument: &str) -> String {
    let name: String = argument
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']'))
        .take(255)
        .collect();
    if name.is_empty() {
        "unknown".to_string()
    } else {
        name
    }
}

/// How many mail servers a message says that it passed through.
fn hops(message: &[u8]) -> usize {
    message
        .split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .take_while(|line| !line.is_empty())
        .filter(|line| {
            line.get(..9)
                .is_some_and(|start| start.eq_ignore_ascii_case(b"received:"))
        })
        .count()
}

const PARTNER_IS_STOPPED: &[u8] = b"550 5.7.1 Mail between these addresses is stopped for now\r\n";
const CANNOT_TELL: &[u8] = b"451 4.3.0 Gantry cannot take mail now\r\n";

/// Whether somebody stopped everything to and from the partner that one of these addresses is of. The page about the
/// gateway and the audit log say so.
fn is_stopped<'a>(
    engine: &GantryEngine,
    metrics: &SmtpGatewayMetrics,
    peer: IpAddr,
    sender: &str,
    addresses: impl IntoIterator<Item = &'a str>,
) -> gantry_store::StoreResult<bool> {
    let db = engine.db();
    let stop = crate::partner_stops::stop_of(db, addresses).inspect_err(|err| {
        warn!(error = %err, "could not see whether a partner is stopped");
        metrics.errors_total.fetch_add(1, Ordering::Relaxed);
    })?;
    let Some(stop) = stop else {
        return Ok(false);
    };
    metrics.refused(
        peer,
        sender,
        &format!("everything to and from {} is stopped", stop.name),
    );
    let noted =
        crate::partner_stops::note_turned_away(db, &format!("smtp:{sender}"), &stop, "a mail");
    if let Err(err) = noted {
        warn!(error = %err, "could not note a mail that was refused");
    }
    Ok(true)
}

pub(crate) fn recipient_allowed(config: &SmtpGatewayConfig, addr: &str) -> bool {
    config.allowed_recipient_domains.is_empty()
        || config.allowed_recipient_domains.iter().any(|d| d == "*")
        || addr.rsplit_once('@').is_some_and(|(_, domain)| {
            config
                .allowed_recipient_domains
                .iter()
                .any(|d| d.eq_ignore_ascii_case(domain))
        })
}

async fn handle_smtp_session(
    tcp: TcpStream,
    engine: GantryEngine,
    metrics: Arc<SmtpGatewayMetrics>,
    config: Arc<SmtpGatewayConfig>,
) -> Result<()> {
    let peer = tcp.peer_addr()?.ip().to_canonical();
    let mut stream: BufReader<Box<dyn MailStream>> = BufReader::new(Box::new(tcp));
    stream
        .write_all(b"220 gantry.local ESMTP Gantry Email CDR Gateway\r\n")
        .await?;
    stream.flush().await?;

    let mut mail_from: Option<String> = None;
    let mut rcpt_to: Vec<String> = Vec::new();
    let mut asking: Option<SmtpClient> = None;
    let mut client_name = "unknown".to_string();
    let mut protocol = "SMTP";
    let mut is_encrypted = false;
    let mut idle_commands = 0;
    let mut idle_since = Instant::now();

    loop {
        let raw_line = read_line_bounded(&mut stream, MAX_SMTP_COMMAND_BYTES).await?;
        if raw_line.is_empty() {
            return Ok(());
        }
        idle_commands += 1;
        if idle_commands > MAX_IDLE_COMMANDS || idle_since.elapsed() > SMTP_IDLE_TIMEOUT {
            stream
                .write_all(b"421 4.7.0 Too many commands without a message\r\n")
                .await?;
            stream.flush().await?;
            return Ok(());
        }
        let Ok(line) = std::str::from_utf8(&raw_line) else {
            stream
                .write_all(b"500 5.5.2 Command is not valid UTF-8\r\n")
                .await?;
            stream.flush().await?;
            continue;
        };
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let upper = trimmed.to_ascii_uppercase();

        if upper.starts_with("EHLO ") || upper == "EHLO" {
            client_name = announced_name(&trimmed[4..]);
            protocol = if is_encrypted { "ESMTPS" } else { "ESMTP" };
            mail_from = None;
            rcpt_to.clear();
            stop_asking(&mut asking).await;
            let starttls = match &config.tls {
                Some(_) if !is_encrypted => "250-STARTTLS\r\n",
                _ => "",
            };
            stream.write_all(
                format!(
                    "250-gantry.local\r\n250-SIZE {MAX_SMTP_MESSAGE_BYTES}\r\n250-8BITMIME\r\n{starttls}250 OK\r\n"
                )
                .as_bytes(),
            )
            .await?;
        } else if upper.starts_with("HELO ") || upper == "HELO" {
            client_name = announced_name(&trimmed[4..]);
            mail_from = None;
            rcpt_to.clear();
            stop_asking(&mut asking).await;
            stream.write_all(b"250 gantry.local\r\n").await?;
        } else if upper == "STARTTLS" && config.tls.is_some() {
            if is_encrypted {
                stream
                    .write_all(b"503 5.5.1 The connection is already encrypted\r\n")
                    .await?;
            } else if !stream.buffer().is_empty() {
                // Commands that came along in the clear could be from somebody in between, and
                // would be taken for encrypted ones.
                stream
                    .write_all(b"501 5.5.4 Wait for the reply to STARTTLS\r\n")
                    .await?;
                stream.flush().await?;
                return Ok(());
            } else if let Some(tls) = &config.tls {
                stream
                    .write_all(b"220 2.0.0 Ready to start TLS\r\n")
                    .await?;
                stream.flush().await?;
                let handshake = tls.acceptor.accept(stream.into_inner());
                let encrypted = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, handshake)
                    .await
                    .context("the TLS handshake took too long")?
                    .context("the TLS handshake failed")?;
                stream = BufReader::new(Box::new(encrypted));
                is_encrypted = true;
                // Nothing that was said before counts any more (RFC 3207, 4.2).
                mail_from = None;
                rcpt_to.clear();
                stop_asking(&mut asking).await;
                continue;
            }
        } else if upper.starts_with("MAIL FROM:") {
            mail_from = None;
            rcpt_to.clear();
            stop_asking(&mut asking).await;
            if !is_encrypted && config.tls.as_ref().is_some_and(|tls| tls.required) {
                let sender = extract_envelope_addr(&trimmed[10..]);
                metrics.refused(
                    peer,
                    &sender,
                    "the connection is not encrypted, and GANTRY_SMTP_REQUIRE_TLS is on",
                );
                stream
                    .write_all(b"530 5.7.0 Must issue a STARTTLS command first\r\n")
                    .await?;
            } else if announced_size(&upper)
                .is_some_and(|size| size > MAX_SMTP_MESSAGE_BYTES as u64)
            {
                let sender = extract_envelope_addr(&trimmed[10..]);
                metrics.refused(peer, &sender, "the message is larger than 25 MiB");
                // Before the sender transfers all of it for nothing.
                stream
                    .write_all(b"552 5.3.4 Message exceeds the maximum size\r\n")
                    .await?;
            } else {
                let sender = extract_envelope_addr(&trimmed[10..]);
                let is_stopped = is_stopped(&engine, &metrics, peer, &sender, [sender.as_str()]);
                let reply: &[u8] = match is_stopped {
                    Ok(false) => {
                        mail_from = Some(sender);
                        b"250 2.1.0 Sender OK\r\n"
                    }
                    Ok(true) => PARTNER_IS_STOPPED,
                    Err(_) => CANNOT_TELL,
                };
                stream.write_all(reply).await?;
            }
        } else if upper.starts_with("RCPT TO:") {
            let addr = extract_envelope_addr(&trimmed[8..]);
            let reply: &[u8] = if rcpt_to.len() >= MAX_SMTP_RECIPIENTS {
                b"452 4.5.3 Too many recipients\r\n"
            } else if !recipient_allowed(&config, &addr) {
                let why = format!("{addr} is not in a domain of GANTRY_SMTP_ALLOWED_DOMAINS");
                metrics.refused(peer, mail_from.as_deref().unwrap_or_default(), &why);
                b"550 5.7.1 Relaying to this recipient domain is not permitted\r\n"
            } else if let Some(sender) = &mail_from {
                match is_stopped(&engine, &metrics, peer, sender, [addr.as_str()]) {
                    Ok(false) => {}
                    stopped => {
                        let reply = stopped.map_or(CANNOT_TELL, |_| PARTNER_IS_STOPPED);
                        stream.write_all(reply).await?;
                        stream.flush().await?;
                        continue;
                    }
                }
                let answer = match &config.upstream {
                    Some(upstream) => {
                        ask_about_recipient(&mut asking, upstream, sender, &addr).await
                    }
                    // Refused when the message arrives, with the reason.
                    None => Ok(()),
                };
                match answer {
                    Ok(()) => {
                        rcpt_to.push(addr);
                        b"250 2.1.5 Recipient OK\r\n"
                    }
                    Err(err) => match err.downcast_ref::<SmtpRefusal>() {
                        Some(refusal) if refusal.is_final() && refusal.stage == "MAIL FROM" => {
                            let why = format!(
                                "the mail server does not accept this sender: {}",
                                refusal.text
                            );
                            metrics.refused(peer, sender, &why);
                            b"550 5.7.1 The mail server does not accept mail from this sender\r\n"
                        }
                        Some(refusal) if refusal.is_final() => {
                            let why =
                                format!("the mail server does not accept {addr}: {}", refusal.text);
                            metrics.refused(peer, sender, &why);
                            b"550 5.1.1 The mail server does not accept mail for this recipient\r\n"
                        }
                        _ => {
                            warn!(
                                error = format!("{err:#}"),
                                "could not check a recipient with the mail server"
                            );
                            metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                            metrics.note(format!(
                                "Could not ask the mail server about {addr}: {err:#}"
                            ));
                            b"451 4.4.1 The mail server cannot take mail for this recipient now\r\n"
                        }
                    },
                }
            } else {
                b"503 5.5.1 Need MAIL command first\r\n"
            };
            stream.write_all(reply).await?;
        } else if upper == "RSET" {
            mail_from = None;
            rcpt_to.clear();
            stop_asking(&mut asking).await;
            stream.write_all(b"250 2.0.0 Reset OK\r\n").await?;
        } else if upper == "NOOP" {
            stream.write_all(b"250 2.0.0 OK\r\n").await?;
        } else if upper == "QUIT" {
            stream.write_all(b"221 2.0.0 Bye\r\n").await?;
            stream.flush().await?;
            return Ok(());
        } else if upper == "DATA" {
            let Some(sender) = mail_from.clone() else {
                stream
                    .write_all(b"503 5.5.1 Need MAIL command first\r\n")
                    .await?;
                stream.flush().await?;
                continue;
            };
            if rcpt_to.is_empty() {
                stream
                    .write_all(b"503 5.5.1 Need RCPT command first\r\n")
                    .await?;
                stream.flush().await?;
                continue;
            }
            stop_asking(&mut asking).await;
            stream
                .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                .await?;
            stream.flush().await?;

            let mut raw_msg = Vec::new();
            let mut oversized = false;
            let started = Instant::now();
            loop {
                if started.elapsed() > SMTP_MESSAGE_TIMEOUT {
                    bail!("the message took too long to arrive");
                }
                let data_line = read_line_bounded(&mut stream, MAX_SMTP_MESSAGE_BYTES + 2).await?;
                if data_line.is_empty() {
                    return Ok(());
                }
                if data_line == b".\r\n" {
                    break;
                }
                // Some servers take a CR alone for the end of a line too, and could see another message in this one.
                let has_bare_cr = data_line
                    .windows(2)
                    .any(|two| two[0] == b'\r' && two[1] != b'\n');
                if has_bare_cr {
                    metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                    let why = "a line ends with CR alone, which is not allowed";
                    metrics.refused(peer, mail_from.as_deref().unwrap_or_default(), why);
                    stream
                        .write_all(b"550 5.5.2 Bare <CR> is not permitted in message data\r\n")
                        .await?;
                    stream.flush().await?;
                    return Ok(());
                }
                // A bare LF lets two servers disagree on where a message ends, which is how SMTP
                // smuggling forges a second message. RFC 5321 forbids it, so end the session.
                if !data_line.ends_with(b"\r\n") {
                    metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                    let why = "a line ends with LF alone, which is not allowed";
                    metrics.refused(peer, mail_from.as_deref().unwrap_or_default(), why);
                    stream
                        .write_all(b"550 5.5.2 Bare <LF> is not permitted in message data\r\n")
                        .await?;
                    stream.flush().await?;
                    return Ok(());
                }
                // RFC 5321 §4.5.2 dot-unstuffing
                let slice = if data_line.starts_with(b".") {
                    &data_line[1..]
                } else {
                    &data_line[..]
                };
                if raw_msg.len().saturating_add(slice.len()) > MAX_SMTP_MESSAGE_BYTES {
                    oversized = true;
                } else {
                    raw_msg.extend_from_slice(slice);
                }
            }

            if oversized {
                metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                metrics.refused(peer, &sender, "the message is larger than 25 MiB");
                stream
                    .write_all(b"552 5.3.4 Message exceeds maximum permitted size\r\n")
                    .await?;
                stream.flush().await?;
                mail_from = None;
                rcpt_to.clear();
                continue;
            }

            idle_commands = 0;
            metrics.messages_total.fetch_add(1, Ordering::Relaxed);
            if hops(&raw_msg) > MAX_HOPS {
                metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                metrics.refused(
                    peer,
                    &sender,
                    "it is going in circles; does the mail server send it back to Gantry?",
                );
                stream
                    .write_all(b"554 5.4.6 Too many hops, the message is going in circles\r\n")
                    .await?;
                stream.flush().await?;
                mail_from = None;
                rcpt_to.clear();
                continue;
            }
            // The address that people see can be another one than the one on the envelope.
            let from = addresses_of(&raw_header(&raw_msg, "from").unwrap_or_default());
            // The others were asked about before, and somebody can have stopped a partner since.
            let all = from
                .iter()
                .chain(&rcpt_to)
                .chain([&sender])
                .map(String::as_str);
            match is_stopped(&engine, &metrics, peer, &sender, all) {
                Ok(false) => {}
                stopped => {
                    let reply = stopped.map_or(CANNOT_TELL, |_| PARTNER_IS_STOPPED);
                    stream.write_all(reply).await?;
                    stream.flush().await?;
                    mail_from = None;
                    rcpt_to.clear();
                    continue;
                }
            }
            let trace = format!(
                "Received: from {client_name} ([{peer}])\r\n\tby gantry.local with {protocol}; {}\r\n",
                Utc::now().to_rfc2822()
            );
            let arrived = Arrived {
                sender: &sender,
                recipients: &rcpt_to,
                trace: &trace,
                message: &raw_msg,
                approved: &[],
            };
            match process_and_relay_message(&engine, &config, &arrived).await {
                Ok(MessageOutcome::Forwarded {
                    sanitised,
                    attachments_scanned,
                    ..
                }) => {
                    metrics.messages_forwarded.fetch_add(1, Ordering::Relaxed);
                    if sanitised {
                        metrics.messages_sanitised.fetch_add(1, Ordering::Relaxed);
                    }
                    let msg = format!(
                        "250 2.0.0 OK (Gantry scanned {attachments_scanned} attachment(s), sanitised={sanitised})\r\n"
                    );
                    stream.write_all(msg.as_bytes()).await?;
                }
                Ok(MessageOutcome::Quarantined {
                    quarantine_id,
                    summary,
                }) => {
                    metrics.messages_quarantined.fetch_add(1, Ordering::Relaxed);
                    let safe_summary: String = summary
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(180)
                        .collect();
                    let item = engine.db().get_quarantine_item(&quarantine_id);
                    let is_rejected = item.is_ok_and(|it| {
                        it.is_some_and(|it| it.status == QuarantineStatus::Rejected)
                    });
                    let next = if is_rejected {
                        "The policy does not let it through"
                    } else {
                        "A reviewer decides"
                    };
                    let msg = format!(
                        "550 5.7.1 Message quarantined by Gantry Email Gateway (id={quarantine_id}): {safe_summary}. {next}; quote the id if you ask\r\n"
                    );
                    stream.write_all(msg.as_bytes()).await?;
                }
                Err(err) => {
                    metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                    warn!(error = format!("{err:#}"), "SMTP gateway processing error");
                    metrics.note(format!(
                        "A mail from {sender} could not be processed: {err:#}"
                    ));
                    // Pass a permanent upstream refusal on as permanent, so the sender gets a
                    // bounce now instead of retrying for days.
                    let reply: &[u8] = match err.downcast_ref::<SmtpRefusal>() {
                        Some(refusal) if refusal.is_final() => {
                            b"554 5.0.0 Message permanently refused by the downstream mail server\r\n"
                        }
                        _ => {
                            b"451 4.3.0 Temporary local error in Gantry Email Gateway (fail closed)\r\n"
                        }
                    };
                    stream.write_all(reply).await?;
                }
            }
            mail_from = None;
            rcpt_to.clear();
            idle_since = Instant::now();
        } else {
            stream
                .write_all(b"500 5.5.2 Command not recognized\r\n")
                .await?;
        }
        stream.flush().await?;
    }
}

/// The most that is kept of a header, to show it.
const SHOWN_CHARS: usize = 1000;

/// The first header of a message with this name, as a person reads it.
fn header_of(raw: &[u8], name: &str) -> Option<String> {
    let read = without_turns(&decode_encoded_words(raw_header(raw, name)?.trim()));
    let shown = read.chars().filter(|c| !c.is_control());
    Some(shown.take(SHOWN_CHARS).collect())
}

/// A header as it was sent, on one line.
fn raw_header(raw: &[u8], name: &str) -> Option<String> {
    let head = raw.split(|&b| b == b'\n').map_while(|line| {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        (!line.is_empty()).then(|| String::from_utf8_lossy(line))
    });
    let mut value: Option<String> = None;
    for line in head {
        match &mut value {
            Some(found) if line.starts_with([' ', '\t']) => {
                found.push(' ');
                found.push_str(line.trim_start());
            }
            Some(_) => break,
            None => {
                let (key, rest) = line.split_once(':').unwrap_or_default();
                if key.eq_ignore_ascii_case(name) {
                    value = Some(rest.to_string());
                }
            }
        }
    }
    value
}

/// The addresses in the `From` line of a mail.
pub(crate) fn addresses_of(from: &str) -> Vec<String> {
    let from = without_quotes(from);
    let words = from.split(|c: char| c.is_whitespace() || "<>,;:".contains(c));
    words
        .filter(|it| it.contains('@'))
        .map(str::to_string)
        .collect()
}

/// The `From` line of a mail without what is only there to be read: names in quotation marks, and comments. Anybody can
/// write the address of a reviewer there. An address can have quotation marks itself, as in `"carol"@example.org`.
fn without_quotes(from: &str) -> String {
    let (mut kept, mut quoted, mut depth) = (String::new(), None::<String>, 0usize);
    let mut letters = from.chars().peekable();
    while let Some(c) = letters.next() {
        let is_escaped = c == '\\';
        let c = if is_escaped {
            letters.next().unwrap_or(c)
        } else {
            c
        };
        match (c, &mut quoted) {
            ('"', None) if !is_escaped && depth == 0 => quoted = Some(String::new()),
            ('"', Some(name)) if !is_escaped => {
                if letters.peek() == Some(&'@') {
                    kept.push_str(name);
                }
                quoted = None;
            }
            (_, Some(name)) => name.push(c),
            ('(', None) if !is_escaped => depth += 1,
            (')', None) if !is_escaped => depth = depth.saturating_sub(1),
            _ if depth == 0 => kept.push(c),
            _ => {}
        }
    }
    kept
}

/// Why a message was held, for whoever sent it. The words that were found, and what a process said that read the file,
/// are for the people who can see the transfer.
fn for_the_sender(reasons: &[QuarantineReason]) -> String {
    let mut all: Vec<String> = Vec::new();
    for reason in reasons {
        let reason = match reason {
            QuarantineReason::DlpViolation => "sensitive data".to_string(),
            QuarantineReason::CdrDisallowed => "could not be cleaned".to_string(),
            QuarantineReason::ThreatScoreExceeded => "may be malicious".to_string(),
            other => other.as_str().replace('_', " "),
        };
        if !all.contains(&reason) {
            all.push(reason);
        }
    }
    match all.is_empty() {
        true => "not allowed by the policy".to_string(),
        false => all.join(", "),
    }
}

/// Trying again does not help.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct CannotBeSent(pub String);

pub(crate) enum MessageOutcome {
    Forwarded {
        /// The recipients that the mail server refuses. Only an approved mail goes to the others then, because
        /// there is no sender who waits for the answer.
        refused: Vec<String>,
        checks: Vec<Value>,
        sanitised: bool,
        attachments_scanned: usize,
    },
    Quarantined {
        quarantine_id: String,
        summary: String,
    },
}

fn scan_request(name: &str, bytes: Vec<u8>, classification: &str) -> ReleaseScanRequest {
    ReleaseScanRequest {
        bytes,
        filename: name.to_string(),
        source: "smtp-gateway".to_string(),
        classification: classification.to_string(),
        actor: "smtp-gateway".to_string(),
        clearance: None,
        scope: ScanScope::LocalOnly,
        timeout_secs: SMTP_SCAN_TIMEOUT_SECS,
    }
}

async fn scan_part(
    engine: &GantryEngine,
    name: &str,
    bytes: Vec<u8>,
    classification: &str,
) -> ReleaseScan {
    let request = scan_request(name, bytes, classification);
    engine.scan_for_release(request).await
}

/// What the transfer policy says about a mail or a part of it, as a transfer would hear it.
fn asked_policy(
    markings: &gantry_markings::ClassificationEngine,
    policy: &DirectionalPolicy,
    (found, target): (&str, &str),
    is_clean: bool,
    has_sensitive_data: bool,
) -> DirectionalEvalResult {
    // Nobody states a marking for a mail, so it is the lowest one until another is found in it.
    let stated = markings.unrestricted();
    let found = (stated, found);
    evaluate_stated_and_found(
        markings,
        policy,
        found,
        target,
        is_clean,
        has_sensitive_data,
    )
}

/// The same as problems that a reviewer can accept.
fn policy_problems(asked: &DirectionalEvalResult) -> Vec<String> {
    let mut problems: Vec<String> = Vec::new();
    if !asked.allowed {
        problems.extend(asked.reasons.iter().map(|why| format!("policy: {why}")));
        if problems.is_empty() {
            problems.push("policy: it does not let this go".to_string());
        }
    }
    if asked.requires_human_approval {
        problems.push("policy: somebody has to approve it".to_string());
    }
    problems
}

fn note_policy(
    asked: &DirectionalEvalResult,
    reasons: &mut Vec<QuarantineReason>,
    details: &mut Vec<String>,
) {
    if !asked.allowed {
        push_unique_reason(reasons, QuarantineReason::DirectionalBlocked);
    }
    if asked.requires_human_approval {
        let goes_down = asked.direction == TransferDirection::HighToLow;
        push_unique_reason(
            reasons,
            match goes_down {
                true => QuarantineReason::HighToLowRelease,
                false => QuarantineReason::ManualHold,
            },
        );
    }
    details.extend(asked.reasons.iter().cloned());
}

/// What reviewers accepted for exactly this part.
fn accepted_for<'a>(part: &HeldPart, approved: &'a [HeldPart]) -> BTreeSet<&'a str> {
    let is_it = |it: &&HeldPart| {
        (&it.sha256, &it.name, &it.content_type, it.is_text)
            == (&part.sha256, &part.name, &part.content_type, part.is_text)
    };
    let problems = approved.iter().filter(is_it).flat_map(|it| &it.problems);
    problems.map(String::as_str).collect()
}

/// Whether somebody accepted `problem`. A file that got more points since is a new problem.
pub(crate) fn is_accepted(problem: &str, accepted: &BTreeSet<&str>) -> bool {
    let points = |it: &str| it.strip_prefix(THREAT)?.parse::<i32>().ok();
    accepted.contains(problem)
        || points(problem).is_some_and(|new| {
            let known = accepted.iter().filter_map(|it| points(it));
            known.max().is_some_and(|known| new <= known)
        })
}

fn content_problems(report: &ContentInspectionReport) -> Vec<String> {
    let reasons = report.hold_reasons.iter();
    let reasons = reasons.map(|why| format!("content: {why}"));
    // The reasons do not say which words were found.
    let words = report
        .dirty_word_hits
        .iter()
        .chain(&report.blocked_caveat_hits);
    let words = words.map(|it| format!("content: {} {}", it.kind, it.term.to_lowercase()));
    reasons.chain(words).collect()
}

fn has_failed(eval: &GatekeeperEvalOutput, stage: &str) -> bool {
    let mut stages = eval.decision.stages.iter();
    stages.any(|it| it.stage == stage && is_failure(&it.stage, &it.status))
}

fn is_failure(stage: &str, status: &str) -> bool {
    !matches!(
        (stage, status),
        (_, "pass" | "skipped" | "warn" | "sanitized" | "redacted")
            | ("proactive_dlp", "partial")
            | ("vuln_sbom", "partial" | "unreadable" | "failed")
    )
}

/// Why the Gatekeeper refuses a part, with each piece of sensitive data.
fn gatekeeper_problems(eval: &GatekeeperEvalOutput) -> Vec<String> {
    if eval.decision.allowed {
        return Vec::new();
    }
    let (mut reasons, mut details) = (Vec::new(), Vec::new());
    gatekeeper_reasons(eval, &mut reasons, &mut details);
    let checks = reasons.iter().map(check_of);
    let stages = eval
        .decision
        .stages
        .iter()
        .filter(|it| is_failure(&it.stage, &it.status));
    let stages = stages.map(|it| format!("check: {} {}", it.stage, it.status));
    let not_cleaned = has_failed(eval, "deep_cdr").then(|| NOT_CLEANED.to_string());
    let checks: Vec<String> = checks.chain(stages).chain(not_cleaned).collect();
    let checks = match checks.is_empty() {
        true => vec![check_of(&QuarantineReason::CdrDisallowed)],
        false => checks,
    };
    let findings = eval.dlp_report.iter().flat_map(|it| &it.findings);
    let data = findings.map(|it| format!("data: {} {}", it.rule_id, it.masked_match));
    checks.into_iter().chain(data).collect()
}

fn check_of(reason: &QuarantineReason) -> String {
    format!("check: {}", reason.as_str())
}

/// Whether a problem is about words or numbers, and not about malware or a file that cannot be cleaned. Data that is
/// masked completely does not count, because nobody can tell whether it is the same.
fn is_in_text(problem: &str) -> bool {
    problem.starts_with("content: ")
        || (problem.starts_with("data: ") && !problem.contains("[REDACTED"))
        || problem == check_of(&QuarantineReason::DlpViolation)
        || problem == "check: proactive_dlp blocked"
        || problem == "check: proactive_dlp quarantined"
        || problem.ends_with(gantry_core::directional::SENSITIVE_DATA_STOPS)
}

/// The text of a mail as people see it.
struct Shown {
    /// Only its letters and digits.
    text: String,
    /// Long numbers, words that can be a key or a password, and all that was found.
    numbers: Vec<String>,
    /// Whether everything that was found is in `numbers`.
    is_clear: bool,
}

impl Shown {
    /// The search for sensitive data reads a text in several ways, so this has to do the same.
    fn of(text: &[u8], part: &HeldPart) -> Self {
        let source = String::from_utf8_lossy(text);
        let says_more = message_in_invisible_characters(&source).is_some()
            || gantry_services::qr_codes::said_in(&source).is_some();
        let source = without_invisible_characters(&source).unwrap_or_else(|| source.to_string());
        let displayed = match part.content_type.as_str() {
            "text/plain" => None,
            _ => gantry_services::displayed_text(&source),
        };
        let plain = |text: &str| with_plain_letters(text).unwrap_or_else(|| text.to_string());
        let shown = plain(displayed.as_deref().unwrap_or(&source));
        let source = plain(&source);

        let mut numbers: Vec<String> = numbers_in(&shown).map(digits_of).collect();
        let words = shown.split_whitespace().map(letters_of);
        let has_digit = |word: &str| word.contains(|c: char| c.is_ascii_digit());
        numbers.extend(words.filter(|it| it.len() >= 16 || (it.len() >= 8 && has_digit(it))));

        // Of what is found only the ends are told, and something else can have the same ones.
        let mut told: HashMap<&str, bool> = (part.problems.iter())
            .filter_map(|it| it.strip_prefix("data: ")?.split_once(' '))
            .map(|(_, masked)| (masked, false))
            .collect();
        if !told.is_empty() {
            for text in [&shown, &source] {
                for one in numbers_in(text).chain(text.split_whitespace()) {
                    for one in [one, one.trim_matches(|c: char| !c.is_alphanumeric())] {
                        if let Some(is_there) = told.get_mut(&*mask_sensitive_value(one)) {
                            *is_there = true;
                            numbers.push(letters_of(one));
                        }
                    }
                }
            }
        }
        Self {
            text: letters_of(&shown),
            numbers,
            is_clear: !says_more && told.values().all(|is_there| *is_there),
        }
    }
}

fn numbers_in(text: &str) -> impl Iterator<Item = &str> {
    let in_number =
        |c: char| c.is_ascii_digit() || matches!(c, ' ' | '-' | '.' | '+' | '(' | ')' | '\u{a0}');
    text.split(move |c| !in_number(c))
        .filter(|run| run.chars().filter(char::is_ascii_digit).count() >= 6)
}

fn digits_of(text: &str) -> String {
    text.chars().filter(char::is_ascii_digit).collect()
}

fn letters_of(text: &str) -> String {
    text.chars().filter(|c| c.is_alphanumeric()).collect()
}

/// Whether every number in `new` was also in a text that somebody approved. Findings show only a part of a number, so
/// two of them can look the same.
fn holds_numbers_of(known: &str, new: &Shown) -> bool {
    new.is_clear
        && new
            .numbers
            .iter()
            .all(|number| known.contains(number.as_str()))
}

/// Clean a part and look at it, by the rules of `profile`. What the malware scan says is not in it.
async fn look_at_part(
    bytes: &[u8],
    about: About,
    (name, threat_score, target_cls): (&str, i32, &str),
    profile: GatekeeperProfile,
    (cdr_policy, dlp_policy): (&CdrPolicy, &DlpPolicy),
    opened: &ContentInspectionReport,
    cdr_sandbox: bool,
) -> Result<(GatekeeperEvalOutput, ContentInspectionReport)> {
    let gk_eval = if cdr_sandbox {
        evaluate_gatekeeper_with_cdr(
            bytes,
            name,
            threat_score,
            target_cls,
            &profile,
            cdr_policy,
            dlp_policy,
            move |cdr_bytes, file_type, fname, policy| async move {
                protect_bytes_with_isolation(cdr_bytes, file_type, fname, policy, true).await
            },
        )
        .await
    } else {
        let (bytes, name, target_cls) = (bytes.to_vec(), name.to_string(), target_cls.to_string());
        let (cdr_policy, dlp_policy) = (cdr_policy.clone(), dlp_policy.clone());
        tokio::task::spawn_blocking(move || {
            gantry_core::evaluate_gatekeeper(
                &bytes,
                &name,
                threat_score,
                &target_cls,
                &profile,
                &cdr_policy,
                &dlp_policy,
            )
        })
        .await
        .context("SMTP attachment Gatekeeper task failed")?
    };
    // That says nothing about the message, so the sender tries again.
    if gk_eval.was_busy() || gk_eval.cdr_report.as_ref().is_some_and(was_busy) {
        bail!("all processes that clean files were busy");
    }
    let rebuilt = gk_eval.output_bytes.clone();
    let report = match rebuilt.filter(|rebuilt| rebuilt != bytes) {
        Some(rebuilt) => checks::rebuilt(rebuilt, about, opened.clone()).await?,
        None => opened.clone(),
    };
    Ok((gk_eval, report))
}

/// Why a scanned part stops the message, or `None` if it may continue.
fn scan_verdict(
    scan: &ReleaseScan,
    name: &str,
    profile: &GatekeeperProfile,
) -> Option<(QuarantineReason, String)> {
    if let Some(ref reason) = scan.hold_reason {
        let kind = match (scan.known_malware, scan.complete) {
            (true, _) => QuarantineReason::ThreatScoreExceeded,
            (_, true) => QuarantineReason::ManualHold,
            // Nobody knows what is in it. That needs an administrator, as for a file.
            (_, false) => QuarantineReason::NotChecked,
        };
        return Some((kind, format!("'{name}': {reason}")));
    }
    let blocks = matches!(
        profile.on_threat_action,
        GatekeeperAction::Block | GatekeeperAction::Quarantine
    );
    if scan.known_malware || (blocks && scan.score >= profile.max_threat_score) {
        return Some((
            QuarantineReason::ThreatScoreExceeded,
            format!("'{name}' was identified as a threat (score {})", scan.score),
        ));
    }
    None
}

/// `name` with the extension of `rebuilt`, or `None` if rebuilding kept the extension.
pub(crate) fn with_extension_of(name: &str, rebuilt: &str) -> Option<String> {
    let (_, extension) = rebuilt.rsplit_once('.')?;
    let (stem, current) = name.rsplit_once('.')?;
    (!current.eq_ignore_ascii_case(extension)).then(|| format!("{stem}.{extension}"))
}

/// A message on its way, and what somebody has decided about it.
pub(crate) struct Arrived<'a> {
    pub sender: &'a str,
    pub recipients: &'a [String],
    /// The line about its arrival, for its headers.
    pub trace: &'a str,
    pub message: &'a [u8],
    /// What reviewers approved although it was held. Whatever was not wrong with it then holds it again, as it does
    /// any other part.
    pub approved: &'a [HeldPart],
}

/// Keep limits on what was checked separate from the reasons that hold a message.
fn record_inspection_gaps(
    checks: &mut Vec<Value>,
    name: &str,
    profile: &GatekeeperProfile,
    eval: &GatekeeperEvalOutput,
) {
    for stage in &eval.decision.stages {
        let requested = match stage.stage.as_str() {
            "proactive_dlp" => profile.dlp_mode != DlpGateMode::Off,
            "vuln_sbom" => true,
            _ => false,
        };
        let partial = match stage.stage.as_str() {
            "proactive_dlp" => eval.dlp_report.as_ref().is_some_and(|r| r.truncated),
            "vuln_sbom" => eval
                .sbom_report
                .as_ref()
                .is_some_and(|r| r.truncated || r.unfixed_dependencies > 0),
            _ => false,
        };
        if partial
            || matches!(
                stage.status.as_str(),
                "partial" | "unreadable" | "failed" | "incomplete" | "error" | "busy"
            )
            || (requested && stage.status == "skipped")
        {
            checks.push(json!({"filename": name, "stage": stage.stage, "status": stage.status, "detail": stage.detail}));
        }
    }
}

pub(crate) async fn process_and_relay_message(
    engine: &GantryEngine,
    config: &SmtpGatewayConfig,
    arrived: &Arrived<'_>,
) -> Result<MessageOutcome> {
    let Arrived {
        sender,
        recipients,
        trace,
        message: raw_msg,
        approved,
    } = *arrived;
    let mut checks = Vec::new();
    let whole = HeldPart {
        sha256: hex::encode(Sha256::digest(raw_msg)),
        name: "message.eml".to_string(),
        content_type: "message/rfc822".to_string(),
        ..HeldPart::default()
    };
    let for_whole: BTreeSet<&str> = accepted_for(&whole, approved);
    let storage = engine.storage();
    // An unknown policy is an error, not a reason to fall back to a different one.
    let mut dir_policy = storage
        .db
        .get_directional_policy(&config.directional_policy)?
        .or_else(|| {
            DirectionalPolicy::builtins()
                .into_iter()
                .find(|p| p.name == config.directional_policy)
        })
        .with_context(|| {
            format!(
                "SMTP directional policy '{}' does not exist",
                config.directional_policy
            )
        })?;
    let profile = storage
        .db
        .get_gatekeeper_profile(&config.gatekeeper_profile)?
        .or_else(|| {
            GatekeeperProfile::builtins()
                .into_iter()
                .find(|p| p.name == config.gatekeeper_profile)
        })
        .with_context(|| {
            format!(
                "SMTP Gatekeeper profile '{}' does not exist",
                config.gatekeeper_profile
            )
        })?;
    let cdr_policy = policies::cdr_policy(&storage.db, &profile.cdr_policy_name)?;
    let dlp_policy = policies::dlp_policy(&storage.db, &profile.dlp_policy_name)?;
    let rules = Rules {
        profile: profile.clone(),
        cdr: cdr_policy.clone(),
        dlp: dlp_policy.clone(),
        policy: dir_policy.clone(),
    };

    let target_cls = if config.target_classification.trim().is_empty() {
        storage.markings.unrestricted().to_string()
    } else {
        storage
            .markings
            .normalize_classification(&config.target_classification, true)
            .unwrap_or_else(|_| storage.markings.unrestricted().to_string())
    };
    // Nobody declares a classification for an email, so there is none that its marking can exceed.
    let any_cls = storage.markings.restricted().to_string();

    // 1. Inspect the headers and message text for protective markings, dirty words, and caveats.
    //    Attachments are inspected in step 2, once any that are encrypted have been opened.
    let about = |name: &str, policy: &DirectionalPolicy| {
        About::new(name, &any_cls, &target_cls, policy, &storage.markings)
    };
    let eml_report =
        checks::message_text(raw_msg.to_vec(), about("message.eml", &dir_policy)).await?;
    let message_cls = eml_report
        .highest_detected_marking
        .as_deref()
        .and_then(|m| storage.markings.normalize_classification(m, true).ok())
        .unwrap_or_else(|| storage.markings.unrestricted().to_string());
    let is_known = |report: &ContentInspectionReport| {
        let problems = content_problems(report);
        !report.block_recommended && problems.iter().all(|it| for_whole.contains(it.as_str()))
    };
    if (!eml_report.hold_reasons.is_empty() || eml_report.block_recommended)
        && !is_known(&eml_report)
    {
        let mut reasons = Vec::new();
        let mut details = Vec::new();
        apply_content_reasons(&mut reasons, &mut details, None, &eml_report);
        if reasons.is_empty() {
            reasons.push(QuarantineReason::ManualHold);
        }
        let summary = for_the_sender(&reasons);
        let qid = quarantine_smtp_message(
            storage,
            &checks,
            &[],
            arrived,
            HeldPart {
                problems: content_problems(&eml_report),
                ..whole.clone()
            },
            raw_msg,
            &dir_policy,
            &profile,
            &message_cls,
            &target_cls,
            &eml_report,
            reasons,
            details,
            eml_report.block_recommended,
            Value::Null,
        )
        .await?;
        return Ok(MessageOutcome::Quarantined {
            quarantine_id: qid,
            summary,
        });
    }

    // The policy counts for mail as it does for transfers. What it says about the content comes with each part.
    let asked = asked_policy(
        &storage.markings,
        &dir_policy,
        (&message_cls, &target_cls),
        true,
        false,
    );
    let problems = policy_problems(&asked);
    if !problems.iter().all(|it| for_whole.contains(it.as_str())) {
        let (mut reasons, mut details) = (Vec::new(), Vec::new());
        note_policy(&asked, &mut reasons, &mut details);
        let summary = for_the_sender(&reasons);
        let qid = quarantine_smtp_message(
            storage,
            &checks,
            &[],
            arrived,
            HeldPart {
                problems,
                ..whole.clone()
            },
            raw_msg,
            &dir_policy,
            &profile,
            &message_cls,
            &target_cls,
            &eml_report,
            reasons,
            details,
            false,
            Value::Null,
        )
        .await?;
        return Ok(MessageOutcome::Quarantined {
            quarantine_id: qid,
            summary,
        });
    }

    // 2. Compare the message with its signature, and then take that out: it does not fit a cleaned
    //    message. After this, the parts need no signatures of their own.
    let signatures = checks::integrity(raw_msg.to_vec(), about("message.eml", &dir_policy)).await?;
    if !signatures.hold_reasons.is_empty() && !is_known(&signatures) {
        let (mut reasons, mut details) = (Vec::new(), Vec::new());
        apply_content_reasons(&mut reasons, &mut details, None, &signatures);
        let summary = for_the_sender(&reasons);
        let qid = quarantine_smtp_message(
            storage,
            &checks,
            &[],
            arrived,
            HeldPart {
                problems: content_problems(&signatures),
                ..whole.clone()
            },
            raw_msg,
            &dir_policy,
            &profile,
            &message_cls,
            &target_cls,
            &signatures,
            reasons,
            details,
            false,
            Value::Null,
        )
        .await?;
        return Ok(MessageOutcome::Quarantined {
            quarantine_id: qid,
            summary,
        });
    }
    dir_policy.require_signature = false;
    // An error means that the message cannot be read, which the next step finds too.
    let unsigned = without_signatures(raw_msg).unwrap_or_default();
    let had_signature = unsigned.is_some();
    let received = raw_msg;
    let raw_msg = unsigned.as_deref().unwrap_or(raw_msg);

    // 3. Inspect every decoded part at any nesting depth, and rebuild the ones that change. A
    //    message that cannot be parsed cannot be inspected, so it is never forwarded.
    let raw_owned = raw_msg.to_vec();
    let leaves = match tokio::task::spawn_blocking(move || collect_mime_leaves(&raw_owned))
        .await
        .context("MIME parser task failed")?
    {
        Ok(leaves) => leaves,
        Err(err) if for_whole.contains(UNREADABLE) => {
            bail!(CannotBeSent(format!("the message cannot be read: {err}")))
        }
        Err(err) => {
            let summary = format!("Message could not be parsed as valid MIME: {err}");
            let qid = quarantine_smtp_message(
                storage,
                &checks,
                &[],
                arrived,
                HeldPart {
                    problems: vec![UNREADABLE.to_string()],
                    ..whole.clone()
                },
                received,
                &dir_policy,
                &profile,
                &message_cls,
                &target_cls,
                &signatures,
                vec![QuarantineReason::CdrDisallowed],
                vec![summary.clone()],
                false,
                Value::Null,
            )
            .await?;
            return Ok(MessageOutcome::Quarantined {
                quarantine_id: qid,
                summary,
            });
        }
    };
    // People read the subject and the names of files, so sensitive data in them leaves too. It cannot be blacked out
    // there, so what the policy wants blacked out is held.
    let mut headlines = mail_headlines(raw_msg);
    // The names of its own files are looked at with each file. Nobody looks at empty ones.
    let looked_at = leaves.iter().filter(|leaf| !leaf.bytes.is_empty());
    let looked_at: HashSet<&str> = looked_at.map(|leaf| leaf.name.as_str()).collect();
    headlines.retain(|it| !looked_at.contains(it.as_str()));
    let wanted = dlp_wanted(&profile, &dlp_policy).filter(|_| !headlines.is_empty());
    if let Some((policy, _)) = wanted {
        let text = headlines.join("\n").into_bytes();
        let looked = checks::dlp(text, "text/plain", "", &policy, false, None).await;
        let (found, _) =
            looked.map_err(|why| anyhow::anyhow!("the subject was not looked at: {why}"))?;
        if found.truncated {
            checks.push(json!({"filename":"message headers","stage":"proactive_dlp","status":"partial","detail":"Only part of the subject and filenames could be searched"}));
        }
        let is_refused =
            |it: &&DlpFinding| matches!(it.action_taken, DlpAction::Block | DlpAction::Redact);
        let problems: Vec<String> = (found.findings.iter().filter(is_refused))
            .map(|it| format!("headline: {} {}", it.rule_id, it.masked_match))
            .collect();
        let blocks = !problems.is_empty();
        if blocks && !problems.iter().all(|it| for_whole.contains(it.as_str())) {
            let summary = for_the_sender(&[QuarantineReason::DlpViolation]);
            let detail = match found.inspection_problem() {
                Some(why) => format!("Sensitive data search of the subject or filename was incomplete: {why}"),
                None => format!("The subject or the name of a file holds sensitive data that policy '{}' does not allow: {} found",
                dlp_policy.name, found.total_matches),
            };
            let qid = quarantine_smtp_message(
                storage,
                &checks,
                &[],
                arrived,
                HeldPart {
                    problems,
                    ..whole.clone()
                },
                received,
                &dir_policy,
                &profile,
                &message_cls,
                &target_cls,
                &eml_report,
                vec![QuarantineReason::DlpViolation],
                vec![detail],
                false,
                Value::Null,
            )
            .await?;
            return Ok(MessageOutcome::Quarantined {
                quarantine_id: qid,
                summary,
            });
        }
    }
    let mut attachments_scanned = 0usize;
    let mut relied_on_acceptance = false;
    let mut any_sanitised = had_signature;
    let mut replacements: std::collections::BTreeMap<usize, LeafReplacement> =
        std::collections::BTreeMap::new();
    let mut scanned: Vec<(String, String, ReleaseScan)> = Vec::new();
    let mut names_of_files: HashSet<String> = HashSet::new();
    // By content and name, because cleaning depends on both.
    let mut cleaned: HashMap<(String, String), String> = HashMap::new();
    // What was scanned, and the locked attachments that it came in.
    let mut locked: Vec<(String, String)> = Vec::new();
    // What was accepted in each text that somebody approved, and its letters and digits.
    let mut approved_texts: Vec<(BTreeSet<&str>, String)> = Vec::new();
    for (idx, leaf) in leaves.into_iter().enumerate() {
        if leaf.bytes.is_empty() {
            continue;
        }
        // Plain message text has no active content to disarm, and rebuilding it could damage
        // charsets and languages the text engine does not model. It still gets DLP and marking
        // checks.
        let is_plain_body = leaf.is_body_text && leaf.content_type == "text/plain";
        let mut leaf_profile = profile.clone();
        if is_plain_body {
            leaf_profile.cdr_enabled = false;
            leaf_profile.verify_true_type = false;
        }
        let att_name = leaf.name.clone();
        let att_bytes = leaf.bytes.clone();
        if !leaf.is_body_text {
            attachments_scanned += 1;
        }

        // Decrypt + inspect markings/MIP/dirty words + Deep CDR/DLP on attachment
        let opened = checks::open(
            att_bytes.clone(),
            about(&att_name, &dir_policy),
            None,
            &dir_policy.decryption_passwords,
        )
        .await?;
        let (eff_bytes, dec_err) = match opened.outcome {
            DecryptOutcome::FailedClosed { reason, .. } => (att_bytes.clone(), Some(reason)),
            _ => (opened.file.unwrap_or_else(|| att_bytes.clone()), None),
        };
        let opened_report = opened.report;
        // Mail clients open every part, so message text is scanned too. A locked attachment holds the
        // message below, and scanning it would find nothing.
        let sha = hex::encode(Sha256::digest(&eff_bytes));
        // The name matters too, because the badlist can hold file names.
        let known = scanned
            .iter()
            .find(|(hash, name, _)| *hash == sha && *name == att_name);
        let scan = match known {
            Some((_, _, scan)) => scan.clone(),
            None if dec_err.is_some() => {
                ReleaseScan::not_run(format!("'{att_name}' is locked and was not scanned"))
            }
            None => {
                let scan = scan_part(engine, &att_name, eff_bytes.clone(), &message_cls).await;
                scanned.push((sha, att_name.clone(), scan.clone()));
                scan
            }
        };
        let mut scan = scan;
        // The scan saw what is in a locked attachment, if that could be opened, but not the attachment itself.
        let received = hex::encode(Sha256::digest(&att_bytes));
        let is_locked = dec_err.is_some() || eff_bytes != att_bytes;
        let is_listed = is_locked
            && storage
                .db
                .find_badlist_by_hash(Some(&received), None, None)?
                .is_some();
        if is_listed {
            scan.known_malware = true;
            scan.malware.push(received.clone());
            let why = "The locked file is on the badlist".to_string();
            scan.hold_reason = Some(why);
        } else if eff_bytes != att_bytes {
            locked.push((hex::encode(Sha256::digest(&eff_bytes)), received.clone()));
        }
        if scan.retryable {
            bail!("malware scan unavailable: {:?}", scan.hold_reason);
        }
        let threat_score = scan.score;

        let look = |profile: GatekeeperProfile| {
            look_at_part(
                &eff_bytes,
                about(&att_name, &dir_policy),
                (&att_name, threat_score, &target_cls),
                profile,
                (&cdr_policy, &dlp_policy),
                &opened_report,
                config.cdr_sandbox,
            )
        };
        let (mut gk_eval, mut att_report) = look(leaf_profile.clone()).await?;
        record_inspection_gaps(&mut checks, &att_name, &leaf_profile, &gk_eval);
        let scan_of_file = scan.clone();
        let request = scan_request(&att_name, eff_bytes.clone(), &message_cls);
        let threshold = profile.max_threat_score;
        engine
            .scan_copy(&mut scan, gk_eval.cleaned_bytes(), threshold, &request)
            .await;
        let mut threat = scan_verdict(&scan, &att_name, &profile);
        // What is marked no higher than the mail itself was asked about with that.
        let own_marking = att_report.highest_detected_marking.as_deref().filter(|it| {
            !storage
                .markings
                .document_dominates(&message_cls, it)
                .unwrap_or(false)
        });
        let own_marking = own_marking.unwrap_or(storage.markings.unrestricted());
        // Plain text has nothing in it that cleaning could take out.
        let is_clean = dec_err.is_none() && (is_plain_body || is_cdr_clean_or_sanitized(&gk_eval));
        let asked = asked_policy(
            &storage.markings,
            &dir_policy,
            (own_marking, &target_cls),
            is_clean,
            is_dlp_blocked(&gk_eval),
        );
        let mut part = HeldPart {
            sha256: received,
            name: att_name.clone(),
            content_type: leaf.content_type.clone(),
            is_text: leaf.is_body_text,
            problems: Vec::new(),
        };
        let own = [
            (dec_err.is_some(), "locked"),
            (leaf.conflicting_names, "names"),
            (scan.known_malware, MALWARE),
            (dec_err.is_some(), NOT_CLEANED),
        ];
        let own = own.into_iter().filter(|(is_there, _)| *is_there);
        part.problems = own.map(|(_, name)| name.to_string()).collect();
        if let Some(why) = &scan.hold_reason {
            part.problems.push(format!("scan: {why}"));
        }
        if threat.is_some() {
            part.problems.push(format!("{THREAT}{threat_score}"));
        }
        part.problems.extend(content_problems(&att_report));
        part.problems.extend(gatekeeper_problems(&gk_eval));
        part.problems.extend(policy_problems(&asked));

        let mut blocked =
            !part.problems.is_empty() || att_report.block_recommended || !gk_eval.decision.allowed;
        // Nobody can accept known malware.
        if blocked && !approved.is_empty() && !att_report.block_recommended && !scan.known_malware {
            // Nobody can have seen what could not be read.
            let is_read = part.is_text && !att_report.is_unread;
            let shown = is_read.then(|| Shown::of(&eff_bytes, &part));
            let mut accepted = accepted_for(&part, approved);
            if let Some(shown) = &shown {
                // Most mails say the same twice, as plain text and as a page. Nobody has to approve that twice.
                let known = approved_texts
                    .iter()
                    .filter(|(_, known)| holds_numbers_of(known, shown));
                accepted.extend(
                    known
                        .flat_map(|(problems, _)| problems)
                        .filter(|it| is_in_text(it)),
                );
                // What was wrong with the text as a whole was wrong with this too.
                accepted.extend(for_whole.iter().filter(|it| is_in_text(it)));
            }
            let is_new = |it: &String| !is_accepted(it, &accepted);
            blocked = part.problems.iter().any(is_new);
            if !blocked && !gk_eval.decision.allowed {
                // Nobody asks for these again, but it is cleaned if it can be.
                if has_failed(&gk_eval, "proactive_dlp") {
                    leaf_profile.dlp_mode = DlpGateMode::Off;
                }
                if has_failed(&gk_eval, "malware_scan") {
                    leaf_profile.max_threat_score = i32::MAX;
                }
                if has_failed(&gk_eval, "true_type") {
                    leaf_profile.block_on_type_mismatch = false;
                }
                if has_failed(&gk_eval, "vuln_sbom") {
                    leaf_profile.cve_gate = CveSeverityGate::None;
                }
                if has_failed(&gk_eval, "watermark") {
                    leaf_profile.cdr_watermark = false;
                }
                (gk_eval, att_report) = look(leaf_profile.clone()).await?;
                record_inspection_gaps(&mut checks, &att_name, &leaf_profile, &gk_eval);
                for problem in content_problems(&att_report)
                    .into_iter()
                    .chain(gatekeeper_problems(&gk_eval))
                {
                    if !part.problems.contains(&problem) {
                        part.problems.push(problem);
                    }
                }
                // Everything else that can keep a cleaned copy back is turned off now.
                let has_copy = gk_eval.decision.allowed || gk_eval.cleaned_bytes().is_some();
                if !has_copy && !part.problems.iter().any(|it| it == NOT_CLEANED) {
                    part.problems.push(NOT_CLEANED.to_string());
                }
                // It is another copy than the one that was scanned above.
                let mut again = scan_of_file.clone();
                engine
                    .scan_copy(&mut again, gk_eval.cleaned_bytes(), threshold, &request)
                    .await;
                let why = again.hold_reason.iter().map(|why| format!("scan: {why}"));
                let is_known = again.known_malware.then(|| MALWARE.to_string());
                for problem in why.chain(is_known) {
                    if !part.problems.contains(&problem) {
                        part.problems.push(problem);
                    }
                }
                // Nobody can accept known malware, whatever they have accepted before.
                blocked = again.known_malware || part.problems.iter().any(is_new);
                threat = scan_verdict(&again, &att_name, &profile);
                scan = again;
            }
            if let Some(shown) = shown.filter(|_| !blocked) {
                approved_texts.push((accepted, shown.text));
            }
        }
        relied_on_acceptance |= scan.relied_on_acceptance;
        scan.enforce(&mut gk_eval.decision);

        if blocked {
            let mut reasons = Vec::new();
            let mut details = Vec::new();
            // The Gatekeeper refuses a threat as well, but that is not a second problem.
            let only_threat = threat.is_some();
            if let Some((reason, detail)) = threat {
                reasons.push(reason);
                details.push(detail);
            }
            if leaf.conflicting_names {
                reasons.push(QuarantineReason::ManualHold);
                details.push(format!(
                    "Attachment '{att_name}' declares conflicting filenames"
                ));
            }
            apply_content_reasons(&mut reasons, &mut details, dec_err, &att_report);
            // The scan has said so already if it was the scan.
            let mut unfinished = unfinished_stages(&gk_eval).into_iter();
            if let Some(stage) = unfinished.find(|stage| *stage != "malware_scan") {
                if !reasons.contains(&QuarantineReason::NotChecked) {
                    reasons.push(QuarantineReason::NotChecked);
                    details.push(format!("'{att_name}': the check '{stage}' did not finish"));
                }
            }
            if !gk_eval.decision.allowed && !only_threat {
                let mut why = Vec::new();
                gatekeeper_reasons(&gk_eval, &mut reasons, &mut why);
                if reasons.is_empty() {
                    reasons.push(QuarantineReason::CdrDisallowed);
                }
                details.extend(why.iter().map(|why| format!("'{att_name}': {why}")));
            }
            if !policy_problems(&asked).is_empty() {
                note_policy(&asked, &mut reasons, &mut details);
            }
            let summary = for_the_sender(&reasons);
            let qid = quarantine_smtp_message(
                storage,
                &checks,
                &gk_eval.decision.stages,
                arrived,
                part,
                &att_bytes,
                &dir_policy,
                &profile,
                &message_cls,
                &target_cls,
                &att_report,
                reasons,
                details,
                att_report.block_recommended,
                json!(scan),
            )
            .await?;
            return Ok(MessageOutcome::Quarantined {
                quarantine_id: qid,
                summary,
            });
        }

        let original = hex::encode(Sha256::digest(&eff_bytes));
        // If the Gatekeeper refuses it, somebody has approved that. A cleaned copy goes all the same if there is one.
        let cleaned_copy = gk_eval.output_bytes.or(gk_eval.held_bytes);
        let rebuilt = cleaned_copy.unwrap_or(eff_bytes);
        if !leaf.is_body_text {
            names_of_files.insert(att_name.clone());
            let now = hex::encode(Sha256::digest(&rebuilt));
            if now != original {
                note_copy(&storage.db, Some(&now), &original, &att_name, &rebuilt).await;
                cleaned.insert((original, att_name.clone()), now);
            }
        }
        any_sanitised |= gk_eval.decision.sanitized || rebuilt != att_bytes;
        if rebuilt != att_bytes {
            let renamed = gk_eval.cdr_report.filter(|_| !leaf.is_body_text);
            let renamed = renamed.and_then(|report| {
                let name = with_extension_of(&att_name, &report.sanitized_filename)?;
                Some((name, report.mime))
            });
            let replacement = LeafReplacement {
                bytes: rebuilt,
                renamed,
            };
            replacements.insert(idx, replacement);
        }
    }
    let body = replace_mime_leaves(raw_msg, &replacements)
        .map_err(|e| anyhow::anyhow!("failed rebuilding sanitised message: {e}"))?;
    // A page in another alphabet is written again in UTF-8, also if nothing else changes.
    any_sanitised |= body != raw_msg;
    let outcome = if !checks.is_empty() {
        "incomplete"
    } else if any_sanitised {
        "sanitised"
    } else {
        "clean"
    };
    let mut rebuilt_msg = format!(
        "{trace}X-Gantry-Gateway: scanned; outcome={outcome}; attachments={attachments_scanned}\r\n"
    )
    .into_bytes();
    rebuilt_msg.extend_from_slice(&body);

    // 4. Forward rebuilt clean message to upstream SMTP relay (if configured).
    //    Without one, a `250` would tell the sender that mail we are about to drop was delivered.
    let upstream = config
        .upstream
        .as_ref()
        .context("no SMTP upstream is configured, so the message cannot be delivered")?;
    storage
        .db
        .ensure_audit_log_works()
        .context("the audit log cannot be written to, so no mail is delivered")?;
    // The scans of the other parts can have taken minutes. And no scan has looked at a locked attachment itself.
    for (sha, name, scan) in &scanned {
        let mut scan = scan.clone();
        let (was_held, was_known) = (scan.hold_reason.is_some(), scan.known_malware);
        let clean = cleaned.get(&(sha.clone(), name.clone()));
        let clean = clean.map(String::as_str);
        let came_in = locked.iter().filter(|(inside, _)| inside == sha);
        for received in came_in.map(|(_, outer)| outer).chain([sha]) {
            engine.hold_if_listed_since(&mut scan, received, clean);
        }
        let became_known = scan.known_malware && !was_known;
        let Some(reason) = scan
            .hold_reason
            .clone()
            .filter(|_| !was_held || became_known)
        else {
            continue;
        };
        let summary = format!("'{name}': {reason}");
        if !scan.known_malware {
            bail!("the message cannot be delivered now: {summary}");
        }
        // It is stored as it came, so with its signatures.
        let mut report = eml_report.clone();
        report.signatures.clone_from(&signatures.signatures);
        let qid = quarantine_smtp_message(
            storage,
            &checks,
            &[],
            arrived,
            HeldPart {
                problems: vec![MALWARE.to_string()],
                ..whole.clone()
            },
            received,
            &dir_policy,
            &profile,
            &message_cls,
            &target_cls,
            &report,
            vec![
                QuarantineReason::ManualHold,
                QuarantineReason::ThreatScoreExceeded,
            ],
            vec![summary.clone()],
            false,
            json!(scan),
        )
        .await?;
        return Ok(MessageOutcome::Quarantined {
            quarantine_id: qid,
            summary,
        });
    }
    // Checking can take minutes. The sender tries again, and hears then that it is stopped. A mail that was held waits.
    let from = addresses_of(&raw_header(received, "from").unwrap_or_default());
    let all = recipients
        .iter()
        .chain(&from)
        .map(String::as_str)
        .chain([sender]);
    if let Some(stop) = crate::partner_stops::stop_of(&storage.db, all)? {
        bail!("{} was stopped while this mail was checked", stop.name);
    }
    if !rules.still_count(&storage.db)
        || (relied_on_acceptance && storage.db.without_antivirus()?.is_none())
    {
        bail!("somebody changed the rules while this mail was checked, so it is checked again");
    }
    let refused = forward_smtp_message(
        upstream,
        sender,
        recipients,
        &rebuilt_msg,
        !approved.is_empty(),
    )
    .await?;
    let recipients: Vec<String> = (recipients.iter())
        .filter(|it| !refused.contains(it))
        .cloned()
        .collect();

    for (sha, name, scan) in &scanned {
        // The text of the mail itself is no file.
        if !names_of_files.contains(name) {
            continue;
        }
        let passage = Passage {
            at: Utc::now(),
            channel: "mail".to_string(),
            sha256: sha.clone(),
            clean_sha256: cleaned.get(&(sha.clone(), name.clone())).cloned(),
            name: name.clone(),
            sender: sender.to_string(),
            receiver: recipients.join(", "),
            classification: message_cls.clone(),
            transfer_id: None,
        };
        note_passage(&storage.db, passage, &scan.contents);
    }
    let _ = storage.db.append_audit_log(
        &format!("smtp:{sender}"),
        "smtp.gateway.forward",
        &recipients.join(","),
        if approved.is_empty() {
            outcome
        } else {
            "approved"
        },
        json!({
            "message_id": header_of(received, "message-id"),
            "sender": sender,
            "recipients": recipients,
            "checks": checks,
            "attachments_scanned": attachments_scanned,
            "sanitised": any_sanitised,
            "signatures": signatures.signatures,
            "upstream": upstream.address(),
            "upstream_encrypted": upstream.is_encrypted(),
            "malware_scan": scanned
                .iter()
                .map(|(sha, name, scan)| {
                    json!({ "sha256": sha, "filename": name, "scan": scan.audit_summary() })
                })
                .collect::<Vec<_>>(),
        }),
    );

    Ok(MessageOutcome::Forwarded {
        refused,
        checks,
        sanitised: any_sanitised,
        attachments_scanned,
    })
}

#[allow(clippy::too_many_arguments)]
async fn quarantine_smtp_message(
    storage: &Storage,
    checks: &[Value],
    stages: &[gantry_models::GatekeeperStageOutcome],
    arrived: &Arrived<'_>,
    part: HeldPart,
    bytes: &[u8],
    dir_policy: &DirectionalPolicy,
    profile: &GatekeeperProfile,
    message_cls: &str,
    target_cls: &str,
    report: &ContentInspectionReport,
    reasons: Vec<QuarantineReason>,
    reason_details: Vec<String>,
    block_recommended: bool,
    malware_evidence: Value,
) -> Result<String> {
    let (sender, recipients) = (arrived.sender, arrived.recipients);
    let sha = hex::encode(Sha256::digest(bytes));
    storage.filestore.put(&sha, bytes).await?;
    // The whole message is kept as long as somebody can still let it go.
    let filename = without_turns(&part.name).replace(char::is_control, "_");
    let reason_details: Vec<String> = reason_details.iter().map(|it| without_turns(it)).collect();
    let mail = if block_recommended {
        None
    } else {
        let message_sha256 = hex::encode(Sha256::digest(arrived.message));
        storage
            .filestore
            .put(&message_sha256, arrived.message)
            .await?;
        Some(HeldMail {
            subject: header_of(arrived.message, "subject").map(|it| it.chars().take(200).collect()),
            from: header_of(arrived.message, "from"),
            from_addresses: addresses_of(&raw_header(arrived.message, "from").unwrap_or_default()),
            sender: sender.to_string(),
            recipients: recipients.to_vec(),
            message_sha256,
            trace: arrived.trace.to_string(),
            part,
            approved: arrived.approved.to_vec(),
            delivery: None,
        })
    };
    let now = Utc::now();
    let qid = format!("tx-{}", &Uuid::new_v4().simple().to_string()[..16]);
    let item = TransferQuarantineItem {
        id: qid.clone(),
        filename,
        clean_filename: None,
        sha256: sha,
        clean_sha256: None,
        size: bytes.len() as u64,
        file_type: "email/attachment".to_string(),
        source_domain: format!("SMTP:{sender}"),
        target_domain: format!("SMTP:{}", recipients.join(",")),
        classification: message_cls.to_string(),
        target_classification: target_cls.to_string(),
        highest_detected_marking: report.highest_detected_marking.clone(),
        signatures: (!reasons.contains(&QuarantineReason::EncryptedArchive))
            .then(|| report.signatures.clone()),
        direction: TransferDirection::ExternalIngress,
        policy_name: dir_policy.name.clone(),
        profile_name: profile.name.clone(),
        submitter: format!("smtp:{sender}"),
        sponsor: None,
        status: if block_recommended {
            QuarantineStatus::Rejected
        } else {
            QuarantineStatus::PendingReview
        },
        reasons,
        reason_details,
        urgent: false,
        urgent_justification: None,
        callback_url: None,
        retention_purpose: Some("SMTP Email Gateway Quarantine".to_string()),
        expires_at: mail
            .is_some()
            .then(|| now + chrono::Duration::days(DAYS_TO_DECIDE)),
        created_at: now,
        updated_at: now,
        required_approvals: dir_policy
            .required_approvals
            .clamp(1, gantry_models::MAX_REQUIRED_APPROVALS),
        approvals: Vec::new(),
        earlier_decisions: Vec::new(),
        gatekeeper_summary: json!({
            "source": "smtp_gateway",
            "stages": stages,
            "checks": checks,
            "malware_evidence": malware_evidence,
        }),
        quarantine_file_rel: None,
        mail,
    };
    storage.db.put_quarantine_item(&item)?;
    let _ = storage.db.append_audit_log(
        &format!("smtp:{sender}"),
        "smtp.gateway.quarantine",
        &qid,
        item.status.as_str(),
        with_arrival(
            json!({ "recipients": recipients, "message_id": header_of(arrived.message, "message-id") }),
            &item,
        ),
    );
    Ok(qid)
}

/// Forward a clean or rebuilt message to the mail server behind Gantry (Exchange or Postfix, say).
async fn forward_smtp_message(
    server: &MailServer,
    sender: &str,
    recipients: &[String],
    message: &[u8],
    without_refused: bool,
) -> Result<Vec<String>> {
    let mut upstream = server.connect().await?;
    upstream.sender(sender).await?;
    let mut refused = Vec::new();
    for recipient in recipients {
        let Err(err) = upstream.recipient(recipient).await else {
            continue;
        };
        let is_final = (err.downcast_ref::<SmtpRefusal>()).is_some_and(SmtpRefusal::is_final);
        // Somebody has to get it.
        if !without_refused || !is_final || refused.len() + 1 == recipients.len() {
            return Err(err);
        }
        refused.push(recipient.clone());
    }
    upstream.message(message).await?;
    upstream.quit().await;
    Ok(refused)
}

/// Ask the mail server whether it takes mail for `recipient`, keeping the conversation open in
/// `asking` for the next one.
///
/// A message can only be answered as a whole. If a recipient were refused after the others had been
/// accepted, nobody would get it, so the sender has to hear about each one when naming them.
async fn ask_about_recipient(
    asking: &mut Option<SmtpClient>,
    server: &MailServer,
    sender: &str,
    recipient: &str,
) -> Result<()> {
    let mut upstream = match asking.take() {
        Some(upstream) => upstream,
        None => {
            let mut upstream = server.connect().await?;
            upstream.sender(sender).await?;
            upstream
        }
    };
    let answer = upstream.recipient(recipient).await;
    let still_talking = match &answer {
        Ok(()) => true,
        Err(err) => err.is::<SmtpRefusal>(),
    };
    if still_talking {
        *asking = Some(upstream);
    }
    answer
}

async fn stop_asking(asking: &mut Option<SmtpClient>) {
    if let Some(upstream) = asking.take() {
        upstream.quit().await;
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use gantry_markings::{au_pspf_ism_config, ClassificationEngine};
    use gantry_services::{extract_mime_parts, ClamAvService, MimePart, MimePartKind};
    use tokio::sync::Mutex;

    async fn read_smtp_reply<R: AsyncBufReadExt + Unpin>(reader: &mut R) -> Result<(u16, String)> {
        let mut full = String::new();
        loop {
            let start = full.len();
            anyhow::ensure!(reader.read_line(&mut full).await? > 0, "closed");
            let line = &full[start..];
            if line.as_bytes().get(3) != Some(&b'-') {
                return Ok((line[..3].parse()?, full));
            }
        }
    }

    pub(crate) async fn start_mock_upstream_exchange() -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let received = Arc::new(Mutex::new(Vec::new()));
        let rec_clone = received.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let rec = rec_clone.clone();
                tokio::spawn(async move {
                    let (r, mut w) = stream.into_split();
                    let mut reader = BufReader::new(r);
                    let _ = w.write_all(b"220 exchange.mock ESMTP\r\n").await;
                    let mut line = String::new();
                    loop {
                        line.clear();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                            break;
                        }
                        let up = line.trim().to_ascii_uppercase();
                        if up.starts_with("RCPT TO:<GONE@") {
                            let _ = w
                                .write_all(b"550-5.1.1 No such\r\n550 5.1.1 user\r\n")
                                .await;
                        } else if up.starts_with("EHLO")
                            || up.starts_with("HELO")
                            || up.starts_with("MAIL FROM")
                            || up.starts_with("RCPT TO")
                        {
                            let _ = w.write_all(b"250 OK\r\n").await;
                        } else if up == "DATA" {
                            let _ = w.write_all(b"354 Go ahead\r\n").await;
                            let mut body = String::new();
                            loop {
                                let mut dl = String::new();
                                if reader.read_line(&mut dl).await.unwrap_or(0) == 0 {
                                    break;
                                }
                                if dl == ".\r\n" || dl == ".\n" {
                                    break;
                                }
                                body.push_str(&dl);
                            }
                            rec.lock().await.push(body);
                            let _ = w.write_all(b"250 2.0.0 Queued\r\n").await;
                        } else if up == "QUIT" {
                            let _ = w.write_all(b"221 Bye\r\n").await;
                            break;
                        }
                    }
                });
            }
        });
        (addr, received)
    }

    async fn send_raw_smtp(addr: &str, from: &str, to: &str, data: &str) -> String {
        let stream = TcpStream::connect(addr).await.unwrap();
        let (r, mut w) = stream.into_split();
        let mut reader = BufReader::new(r);
        let _ = read_smtp_reply(&mut reader).await.unwrap();
        w.write_all(b"EHLO client.test\r\n").await.unwrap();
        let _ = read_smtp_reply(&mut reader).await.unwrap();
        w.write_all(format!("MAIL FROM:<{from}>\r\n").as_bytes())
            .await
            .unwrap();
        let _ = read_smtp_reply(&mut reader).await.unwrap();
        w.write_all(format!("RCPT TO:<{to}>\r\n").as_bytes())
            .await
            .unwrap();
        let _ = read_smtp_reply(&mut reader).await.unwrap();
        w.write_all(b"DATA\r\n").await.unwrap();
        let _ = read_smtp_reply(&mut reader).await.unwrap();
        w.write_all(format!("{data}\r\n.\r\n").as_bytes())
            .await
            .unwrap();
        let (_code, reply) = read_smtp_reply(&mut reader).await.unwrap();
        let _ = w.write_all(b"QUIT\r\n").await;
        reply
    }

    #[test]
    fn only_the_addresses_of_a_sender_count_and_not_what_is_written_next_to_them() {
        for (from, addresses) in [
            (r#""bob@x.test" <carol@x.test>"#, " <carol@x.test>"),
            (r#""a \" bob@x.test" <carol@x.test>"#, " <carol@x.test>"),
            ("carol@x.test (bob@x.test (and more))", "carol@x.test "),
            (r#""carol"@x.test"#, "carol@x.test"),
            (
                "Carol <carol@x.test>, lee@x.test",
                "Carol <carol@x.test>, lee@x.test",
            ),
        ] {
            assert_eq!(without_quotes(from), addresses, "{from}");
        }
    }

    #[test]
    fn a_subject_on_two_lines_reads_as_one() {
        let mail = b"To: b@x.test\r\nSubject: Quarterly\r\n\treport\r\n\r\nSubject: no";
        let subject = header_of(mail, "subject");
        assert_eq!(subject.as_deref(), Some("Quarterly report"));
        // What is shown is cut, but the address behind a long name still counts.
        let mail = format!("From: {} <carol@x.test>\r\n\r\nhi", "Carol ".repeat(300));
        let from = raw_header(mail.as_bytes(), "from").unwrap();
        assert_eq!(addresses_of(&from), ["carol@x.test"]);
        assert!(!header_of(mail.as_bytes(), "from").unwrap().contains('@'));
    }

    #[tokio::test]
    async fn smtp_gateway_sanitises_html_attachment_and_quarantines_marked_email() {
        let dir = tempfile::tempdir().unwrap();
        let engine = test_engine(dir.path());
        let (upstream_addr, delivered) = start_mock_upstream_exchange().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = listener.local_addr().unwrap().to_string();
        let metrics = Arc::new(SmtpGatewayMetrics::new());
        let (tx_stop, rx_stop) = tokio::sync::oneshot::channel::<()>();

        let gw_cfg = SmtpGatewayConfig {
            upstream: Some(MailServer::plain(upstream_addr)),
            directional_policy: "external-exchange".to_string(),
            gatekeeper_profile: "email-gateway".to_string(),
            target_classification: "OFFICIAL".to_string(),
            cdr_sandbox: false,
            ..SmtpGatewayConfig::default()
        };
        let m_clone = metrics.clone();
        let gw_task = tokio::spawn(async move {
            let _ = serve_smtp_gateway(listener, engine, m_clone, gw_cfg, async move {
                let _ = rx_stop.await;
            })
            .await;
        });

        // 1. Multipart email with HTML attachment containing <script> -> CDR strips script & forwards!
        let dirty_html = b"<html><body><p>Hello</p><script>alert(1)</script></body></html>";
        let html_b64 = STANDARD.encode(dirty_html);
        let eml1 = format!(
            "From: partner@external.example\r\n\
             To: analyst@agency.gov.au\r\n\
             Subject: Monthly briefing\r\n\
             MIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"BND123\"\r\n\
             \r\n\
             --BND123\r\n\
             Content-Type: text/plain\r\n\
             \r\n\
             Please see attached report.\r\n\
             --BND123\r\n\
             Content-Type: text/html; name=\"brief.html\"\r\n\
             Content-Transfer-Encoding: base64\r\n\
             Content-Disposition: attachment; filename=\"brief.html\"\r\n\
             \r\n\
             {html_b64}\r\n\
             --BND123--"
        );
        let reply1 = send_raw_smtp(
            &gw_addr,
            "partner@external.example",
            "analyst@agency.gov.au",
            &eml1,
        )
        .await;
        assert!(reply1.starts_with("250 "), "expected 250 OK, got: {reply1}");
        {
            let msgs = delivered.lock().await;
            assert_eq!(msgs.len(), 1);
            assert!(msgs[0].contains("X-Gantry-Gateway: scanned; outcome=sanitised"));
            // Decoded rebuilt attachment must NOT contain <script>
            assert!(!msgs[0].contains(&html_b64));
        }

        // 2. Email carrying PROTECTED // AUSTEO header into OFFICIAL target -> 550 quarantined, NOT forwarded!
        let eml2 = "From: leak@external.example\r\n\
             To: analyst@agency.gov.au\r\n\
             Subject: Classified [SEC=PROTECTED]\r\n\
             X-Protective-Marking: VER=2018.4, NS=gov.au, SEC=PROTECTED, CAVEAT=AUSTEO\r\n\
             \r\n\
             PROTECTED // AUSTEO sensitive payload";
        let reply2 = send_raw_smtp(
            &gw_addr,
            "leak@external.example",
            "analyst@agency.gov.au",
            eml2,
        )
        .await;
        assert!(
            reply2.starts_with("550 5.7.1"),
            "expected 550 quarantine rejection, got: {reply2}"
        );
        assert_eq!(
            delivered.lock().await.len(),
            1,
            "blocked email must never reach Exchange"
        );
        assert_eq!(metrics.messages_quarantined.load(Ordering::Relaxed), 1);

        let _ = tx_stop.send(());
        let _ = gw_task.await;
    }

    async fn gateway(upstream: Option<String>, domains: &[&str]) -> (String, tempfile::TempDir) {
        gateway_for(upstream, domains, "").await
    }

    async fn gateway_for(
        upstream: Option<String>,
        domains: &[&str],
        target: &str,
    ) -> (String, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let engine = test_engine(dir.path());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let cfg = SmtpGatewayConfig {
            upstream: upstream.map(MailServer::plain),
            target_classification: target.to_string(),
            cdr_sandbox: false,
            allowed_recipient_domains: domains.iter().map(|d| d.to_string()).collect(),
            ..SmtpGatewayConfig::default()
        };
        let metrics = Arc::new(SmtpGatewayMetrics::new());
        tokio::spawn(serve_smtp_gateway(
            listener,
            engine,
            metrics,
            cfg,
            std::future::pending(),
        ));
        (addr, dir)
    }

    const HEAD: &str = "From: a@x.test\r\nTo: b@y.test\r\nSubject: t\r\nMIME-Version: 1.0\r\n";

    #[tokio::test]
    async fn active_content_is_found_wherever_it_sits_in_the_message() {
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let (addr, _dir) = gateway(Some(upstream), &[]).await;
        let html = STANDARD.encode("<p>hi</p><script>alert(1)</script>");
        for body in [
            // The whole message is the file.
            format!("Content-Type: text/html; name=x.html\r\nContent-Transfer-Encoding: base64\r\n\r\n{html}"),
            // Nested container, and a name only in RFC 2231 form.
            format!("Content-Type: multipart/mixed; boundary=O\r\n\r\n--O\r\nContent-Type: multipart/mixed; boundary=I\r\n\r\n--I\r\nContent-Type: text/html\r\nContent-Disposition: attachment; filename*=UTF-8''x.html\r\nContent-Transfer-Encoding:\r\n base64\r\n\r\n{html}\r\n--I--\r\n--O--"),
            // Unnamed HTML body.
            "Content-Type: text/html\r\n\r\n<p>hi</p><script>alert(1)</script>".to_string(),
        ] {
            let reply = send_raw_smtp(&addr, "a@x.test", "b@y.test", &format!("{HEAD}{body}")).await;
            assert!(reply.starts_with("250 "), "{reply}");
            let mail = delivered.lock().await.pop().unwrap();
            assert!(mail.contains("outcome=sanitised"), "{mail}");
            assert!(!mail.contains(&html) && !mail.contains("<script>"), "{mail}");
        }
        let broken = format!("{HEAD}Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\r\nx");
        let reply = send_raw_smtp(&addr, "a@x.test", "b@y.test", &broken).await;
        assert!(reply.starts_with("550 "), "{reply}");
        assert!(delivered.lock().await.is_empty());
    }

    #[tokio::test]
    async fn an_invoice_arrives_and_a_reviewer_reads_why_other_mail_does_not() {
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let (addr, dir) = gateway(Some(upstream), &[]).await;
        let send = |text: &str| {
            let message = format!("{HEAD}Content-Type: text/plain\r\n\r\n{text}");
            let addr = addr.clone();
            async move { send_raw_smtp(&addr, "a@x.test", "b@y.test", &message).await }
        };
        // Every Australian business has these on its invoices.
        let reply = send(
            "Tax invoice\r\nHarbour Supplies Pty Ltd, ABN 51 824 753 556, ACN 004 085 616\r\n\
             BSB: 062-000, account number: 12345678",
        );
        let reply = reply.await;
        assert!(reply.starts_with("250 "), "{reply}");
        assert_eq!(delivered.lock().await.len(), 1);

        let reply = send("Tax file number: 123 456 782").await;
        assert!(reply.starts_with("550 "), "{reply}");
        assert!(reply.contains("sensitive data"), "{reply}");
        assert_eq!(delivered.lock().await.len(), 1);
        let held = test_engine(dir.path())
            .storage()
            .db
            .list_quarantine_items(None, 10)
            .unwrap();
        let why = held[0].reason_details.join(" ");
        assert!(why.contains("Sensitive data"), "{why}");
        // The policy asks for mails without any, as it does for transfers.
        let expected = [
            QuarantineReason::DlpViolation,
            QuarantineReason::DirectionalBlocked,
        ];
        assert_eq!(held[0].reasons, expected);
    }

    #[tokio::test]
    async fn pages_in_other_alphabets_are_delivered_as_they_were_read() {
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let (addr, _dir) = gateway(Some(upstream), &[]).await;
        // Pages that say themselves which alphabet they are in, as mail programs write them.
        for (charset, words, sent) in [
            ("gb2312", "会议纪要", "PGh0bWw+PGhlYWQ+PG1ldGEgY2hhcnNldD1nYjIzMTI+PC9oZWFkPjxib2R5PjxwPrvh0um8zdKqPC9wPjwvYm9keT48L2h0bWw+"),
            ("windows-1251", "Протокол", "PGh0bWw+PGhlYWQ+PG1ldGEgY2hhcnNldD13aW5kb3dzLTEyNTE+PC9oZWFkPjxib2R5PjxwPs/w7vLu6u7rPC9wPjwvYm9keT48L2h0bWw+"),
        ] {
            let message = format!(
                "{HEAD}Content-Type: text/html; charset={charset}\r\n\
                 Content-Transfer-Encoding: base64\r\n\r\n{sent}"
            );
            let reply = send_raw_smtp(&addr, "a@x.test", "b@y.test", &message).await;
            assert!(reply.starts_with("250 "), "{charset}: {reply}");
            let mail = delivered.lock().await.pop().unwrap();
            let (head, body) = mail.split_once("\r\n\r\n").unwrap();
            assert!(head.to_ascii_lowercase().contains("utf-8"), "{head}");
            let body: String = body.split_whitespace().take_while(|it| *it != ".").collect();
            let body = String::from_utf8(STANDARD.decode(body).unwrap()).unwrap();
            assert!(body.contains(words) && !body.contains(charset), "{body}");
        }
    }

    /// Its frame for counting readers, its links, and its buttons came to the 500 points of malware.
    #[tokio::test]
    async fn a_newsletter_is_cleaned_and_delivered() {
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let (addr, _dir) = gateway(Some(upstream), &[]).await;
        let page = "<html><body><h1>News of the week</h1>\r\n\
            <a href=\"https://news.example/1\" onmouseover=\"status='Read'\">Read more</a>\r\n\
            <iframe src=\"https://count.example/1\" width=1 height=1 style=\"display:none\"></iframe>\r\n\
            <img src=\"https://count.example/2.gif\" width=1 height=1></body></html>";
        let message = format!("{HEAD}Content-Type: text/html\r\n\r\n{page}");
        let reply = send_raw_smtp(&addr, "a@x.test", "b@y.test", &message).await;
        assert!(reply.starts_with("250 "), "{reply}");
        let mail = delivered.lock().await.pop().unwrap();
        let body = mail.split_once("\r\n\r\n").unwrap().1;
        let body: String = body
            .split_whitespace()
            .take_while(|it| *it != ".")
            .collect();
        let mail = String::from_utf8(STANDARD.decode(body).unwrap()).unwrap();
        assert!(mail.contains("News of the week"), "{mail}");
        assert!(
            !mail.contains("<iframe") && !mail.contains("onmouseover"),
            "{mail}"
        );
    }

    #[tokio::test]
    async fn undeliverable_relayed_and_smuggled_mail_is_refused() {
        let plain = format!("{HEAD}\r\nhello");
        let (addr, _dir) = gateway(None, &[]).await;
        let reply = send_raw_smtp(&addr, "a@x.test", "b@y.test", &plain).await;
        assert!(
            reply.starts_with("451 "),
            "accepted mail it cannot deliver: {reply}"
        );

        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let (addr, _dir) = gateway(Some(upstream), &["agency.test"]).await;
        let reply = send_raw_smtp(&addr, "a@x.test", "b@elsewhere.test", &plain).await;
        assert!(reply.starts_with('5'), "{reply}");
        let smuggled = format!("{plain}\n.\nMAIL FROM:<ceo@agency.test>\r\nx");
        let reply = send_raw_smtp(&addr, "a@x.test", "b@agency.test", &smuggled).await;
        assert!(reply.starts_with("550 5.5.2"), "{reply}");
        let smuggled = format!("{plain}\r.\rMAIL FROM:<ceo@agency.test>\r\nx");
        let reply = send_raw_smtp(&addr, "a@x.test", "b@agency.test", &smuggled).await;
        assert!(reply.starts_with("550 5.5.2"), "{reply}");
        assert!(delivered.lock().await.is_empty());
    }

    #[tokio::test]
    async fn mail_from_and_to_a_stopped_partner_is_refused_until_they_are_let_back_in() {
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let (addr, dir) = gateway(Some(upstream), &[]).await;
        let same = test_engine(dir.path());
        let stop = serde_json::json!({ "id": "s1", "name": "Pilots", "words": ["pilots"], "mail_domains": ["pilots.test"],
            "reason": "Test", "stopped_by": "dana", "stopped_at": Utc::now() });
        same.db()
            .add_partner_stop(&serde_json::from_value(stop).unwrap())
            .unwrap();
        let mail = |from: &str| {
            format!("From: {from}\r\nTo: b@y.test\r\nSubject: t\r\nMIME-Version: 1.0\r\n\r\nhello")
        };
        for (sender, to, from) in [
            ("bo@pilots.test", "b@y.test", "bo@pilots.test"),
            ("bo@mail.PILOTS.test", "b@y.test", "a@x.test"),
            ("a@x.test", "bo@pilots.test", "a@x.test"),
            // Somebody else's server sends it in their name.
            ("a@x.test", "b@y.test", "Bo <bo@pilots.test>"),
        ] {
            let reply = send_raw_smtp(&addr, sender, to, &mail(from)).await;
            assert!(!reply.starts_with("250"), "{sender} {to} {from}: {reply}");
        }
        assert!(delivered.lock().await.is_empty());
        // A colleague whose own name has the word is somebody else.
        let reply = send_raw_smtp(&addr, "pilots@x.test", "b@y.test", &mail("pilots@x.test")).await;
        assert!(reply.starts_with("250"), "{reply}");
        let (log, _) = same
            .db()
            .list_audit_logs(100, 0, Some("partner.turned_away"))
            .unwrap();
        assert!(!log.is_empty());

        assert!(same.db().end_partner_stop("s1", "root", "Back").unwrap());
        let reply =
            send_raw_smtp(&addr, "bo@pilots.test", "b@y.test", &mail("bo@pilots.test")).await;
        assert!(reply.starts_with("250"), "{reply}");
        assert_eq!(delivered.lock().await.len(), 2);
    }

    /// The recipient was asked about before somebody stopped the partner.
    #[tokio::test]
    async fn a_stop_counts_for_a_mail_that_is_just_arriving() {
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let (addr, dir) = gateway(Some(upstream), &[]).await;
        let (r, mut w) = TcpStream::connect(&addr).await.unwrap().into_split();
        let mut reader = BufReader::new(r);
        read_smtp_reply(&mut reader).await.unwrap();
        for command in [
            "EHLO x.test",
            "MAIL FROM:<a@x.test>",
            "RCPT TO:<bo@pilots.test>",
            "DATA",
        ] {
            w.write_all(format!("{command}\r\n").as_bytes())
                .await
                .unwrap();
            let (code, reply) = read_smtp_reply(&mut reader).await.unwrap();
            assert!(code < 400, "{command}: {reply}");
        }
        let stop = serde_json::json!({ "id": "s1", "name": "Pilots", "words": [], "mail_domains": ["pilots.test"],
            "reason": "Test", "stopped_by": "dana", "stopped_at": Utc::now() });
        let stop = serde_json::from_value(stop).unwrap();
        test_engine(dir.path())
            .db()
            .add_partner_stop(&stop)
            .unwrap();
        w.write_all(format!("{HEAD}\r\nhello\r\n.\r\n").as_bytes())
            .await
            .unwrap();
        let (code, reply) = read_smtp_reply(&mut reader).await.unwrap();
        assert_eq!(code, 550, "{reply}");
        assert!(delivered.lock().await.is_empty());
    }

    /// Just before it is passed on, all addresses are looked at once more, also the one that people see.
    #[tokio::test]
    async fn a_mail_is_not_passed_on_if_a_partner_was_stopped_while_it_was_checked() {
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let dir = tempfile::tempdir().unwrap();
        let engine = test_engine(dir.path());
        let config = SmtpGatewayConfig {
            upstream: Some(MailServer::plain(upstream)),
            cdr_sandbox: false,
            ..SmtpGatewayConfig::default()
        };
        let stop = serde_json::json!({ "id": "s1", "name": "Pilots", "words": [], "mail_domains": ["pilots.test"],
            "reason": "Test", "stopped_by": "dana", "stopped_at": Utc::now() });
        (engine
            .db()
            .add_partner_stop(&serde_json::from_value(stop).unwrap()))
        .unwrap();
        for (sender, to, from) in [
            ("bo@pilots.test", "b@y.test", "a@x.test"),
            ("a@x.test", "bo@pilots.test", "a@x.test"),
            ("a@x.test", "b@y.test", "Bo <bo@pilots.test>"),
        ] {
            let message = format!(
                "From: {from}\r\nTo: {to}\r\nSubject: t\r\nMIME-Version: 1.0\r\n\r\nhello\r\n"
            );
            let arrived = Arrived {
                sender,
                recipients: &[to.to_string()],
                trace: "Received: from x.test\r\n",
                message: message.as_bytes(),
                approved: &[],
            };
            let sent = process_and_relay_message(&engine, &config, &arrived).await;
            let why = sent.err().expect("it is not passed on").to_string();
            assert!(why.contains("was stopped while"), "{why}");
        }
        assert!(delivered.lock().await.is_empty());
    }

    #[tokio::test]
    async fn one_address_cannot_take_all_connections() {
        let (addr, _dir) = gateway(None, &[]).await;
        let greeting = || async {
            let mut stream = BufReader::new(TcpStream::connect(&addr).await.unwrap());
            let (code, _) = read_smtp_reply(&mut stream).await.unwrap();
            (code, stream)
        };
        let mut open = Vec::new();
        for _ in 0..SMTP_CONNECTIONS_EACH {
            let (code, stream) = greeting().await;
            assert_eq!(code, 220);
            open.push(stream);
        }
        assert_eq!(greeting().await.0, 421);
        // There is a place again once somebody leaves.
        open.pop();
        let mut code = 0;
        for _ in 0..100 {
            code = greeting().await.0;
            if code == 220 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(code, 220);

        let callers = Callers::default();
        let place = |address: &str| callers.enter(address.parse().unwrap(), SMTP_CONNECTIONS_EACH);
        let taken: Vec<_> = (0..SMTP_CONNECTIONS_EACH)
            .map(|n| place(&format!("2001:db8::{n}")).unwrap())
            .collect();
        assert!(
            place("2001:db8::ffff:1").is_none(),
            "one network of a customer"
        );
        assert!(place("2001:db8:0:1::1").is_some());
        drop(taken);
        assert!(callers.0.lock().unwrap().is_empty());
    }

    async fn converse(addr: &str, steps: &[(&str, u16)]) {
        let (r, mut w) = TcpStream::connect(addr).await.unwrap().into_split();
        let mut reader = BufReader::new(r);
        read_smtp_reply(&mut reader).await.unwrap();
        for (command, expected) in steps {
            w.write_all(format!("{command}\r\n").as_bytes())
                .await
                .unwrap();
            let (code, reply) = read_smtp_reply(&mut reader).await.unwrap();
            assert_eq!(code, *expected, "{command}: {reply}");
        }
    }

    /// One person who has left must not cost everybody else the message.
    #[tokio::test]
    async fn a_message_that_is_too_large_is_refused_before_it_is_sent() {
        let (addr, _dir) = gateway(None, &[]).await;
        let steps = [
            ("EHLO test", 250),
            ("MAIL FROM:<a@example.org> SIZE=999999999", 552),
            ("RCPT TO:<b@example.org>", 503),
            ("MAIL FROM:<a@example.org> SIZE=2048 BODY=8BITMIME", 250),
            ("QUIT", 221),
        ];
        converse(&addr, &steps).await;
    }

    #[tokio::test]
    async fn marked_mail_goes_to_a_mail_system_that_may_have_it() {
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        for (target, marking, expected) in [
            ("", "OFFICIAL", Ok(())),
            ("", "OFFICIAL:Sensitive", Err("marking mismatch")),
            ("PROTECTED", "OFFICIAL:Sensitive", Ok(())),
            ("PROTECTED", "PROTECTED", Ok(())),
            ("PROTECTED", "SECRET", Err("marking mismatch")),
            (
                "PROTECTED",
                "PROTECTED, CAVEAT=RI:AUSTEO",
                Err("caveat blocked"),
            ),
        ] {
            let (addr, dir) = gateway_for(Some(upstream.clone()), &[], target).await;
            let text = marking.split(',').next().unwrap();
            let note = STANDARD.encode(format!("{text}\nMinutes of the meeting"));
            let mail = format!(
                "X-Protective-Marking: VER=2018.4, NS=gov.au, SEC={marking}, ORIGIN=a@x.test\r\n{HEAD}\
                 Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n\r\nHello\r\n--B\r\n\
                 Content-Type: text/plain; name=note.txt\r\nContent-Transfer-Encoding: base64\r\n\r\n\
                 {note}\r\n--B--"
            );
            let reply = send_raw_smtp(&addr, "a@x.test", "b@y.test", &mail).await;
            let arrived = delivered.lock().await.pop();
            match expected {
                Ok(()) => {
                    assert!(reply.starts_with("250 "), "{target} {marking}: {reply}");
                    assert!(arrived.is_some());
                }
                Err(why) => {
                    assert!(
                        reply.starts_with("550 5.7.1"),
                        "{target} {marking}: {reply}"
                    );
                    assert!(reply.contains(why), "{target} {marking}: {reply}");
                    assert!(arrived.is_none());
                    let store =
                        gantry_store::Datastore::open(dir.path().join("gantry.db")).unwrap();
                    let held = store.list_quarantine_items(None, 10).unwrap().remove(0);
                    let markings = ClassificationEngine::new(au_pspf_ism_config()).unwrap();
                    let marked = markings.normalize_classification(text, true).unwrap();
                    assert_eq!(held.classification, marked);
                }
            }
        }
    }

    #[tokio::test]
    async fn mail_that_goes_in_circles_is_refused() {
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let (addr, _dir) = gateway(Some(upstream), &[]).await;
        for (hops, expected) in [(50, "250 "), (51, "554 5.4.6")] {
            let trace = "Received: from a by b; Thu, 1 Jan 2026 00:00:00 +0000\r\n".repeat(hops);
            // What the text says does not count.
            let message = format!("{trace}{HEAD}\r\nReceived: yes\r\n");
            let reply = send_raw_smtp(&addr, "a@x.test", "b@y.test", &message).await;
            assert!(reply.starts_with(expected), "{hops}: {reply}");
        }
        assert_eq!(delivered.lock().await.len(), 1);
        assert_eq!(announced_name(" ex.test\r\nX: (a) "), "ex.testX:a");
        assert_eq!(announced_name(" ()"), "unknown");
    }

    #[tokio::test]
    async fn a_refused_recipient_does_not_stop_the_others_from_getting_the_message() {
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let (addr, _dir) = gateway(Some(upstream), &[]).await;
        let message = format!("{HEAD}\r\nhello\r\n.");
        converse(
            &addr,
            &[
                ("EHLO test", 250),
                ("RCPT TO:<early@agency.test>", 503),
                ("MAIL FROM:<a@x.test>", 250),
                ("RCPT TO:<gone@agency.test>", 550),
                ("RCPT TO:<jo@agency.test>", 250),
                ("RCPT TO:<gone@agency.test>", 550),
                ("RCPT TO:<sam@agency.test>", 250),
                ("DATA", 354),
                (&message, 250),
            ],
        )
        .await;
        assert_eq!(delivered.lock().await.len(), 1);

        // A mail server that is down is a reason to try later, not to give up.
        let (addr, _dir) = gateway(Some("127.0.0.1:1".to_string()), &[]).await;
        converse(
            &addr,
            &[
                ("MAIL FROM:<a@x.test>", 250),
                ("RCPT TO:<jo@agency.test>", 451),
            ],
        )
        .await;
    }

    pub(crate) fn test_engine(dir: &std::path::Path) -> GantryEngine {
        let markings = ClassificationEngine::new(au_pspf_ism_config()).unwrap();
        let engine = GantryEngine::with_defaults(Storage::open(dir, markings).unwrap());
        engine.bootstrap().unwrap();
        // These tests are about something else than the antivirus.
        let nobody = gantry_store::WithoutAntivirus::new("test", "no antivirus here");
        engine.db().set_without_antivirus(Some(&nobody)).unwrap();
        engine
    }

    fn mixed_email(parts: &str) -> String {
        format!(
            "From: partner@external.example\r\nTo: analyst@agency.gov.au\r\n\
             Subject: Monthly briefing\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"OUT\"\r\n\r\n\
             --OUT\r\nContent-Type: text/plain\r\n\r\nPlease see attached.\r\n\
             {parts}\r\n--OUT--"
        )
    }

    /// While a part with this name is scanned, a feed lists the file with this SHA-256.
    struct FeedLists(Arc<gantry_store::Datastore>, &'static str, String);

    #[async_trait::async_trait]
    impl gantry_services::GantryService for FeedLists {
        fn spec(&self) -> gantry_models::ServiceSpec {
            ClamAvService::new().spec()
        }
        async fn execute(
            &self,
            req: &gantry_services::ServiceRequest,
        ) -> anyhow::Result<gantry_services::ServiceOutput> {
            if req.file_name == self.1 {
                self.0.put_badlist(&listed(&self.2))?;
            }
            Ok(Default::default())
        }
    }

    pub(crate) fn listed(sha256: &str) -> gantry_models::BadlistEntry {
        let now = Utc::now();
        serde_json::from_value(json!({
            "id": sha256, "type": "file", "classification": "TLP:CLEAR", "enabled": true,
            "hashes": { "sha256": sha256 }, "added": now, "updated": now,
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn malware_in_any_mime_part_is_quarantined_and_engine_outages_defer_mail() {
        let dir = tempfile::tempdir().unwrap();
        let engine = test_engine(dir.path());
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let config = SmtpGatewayConfig {
            upstream: Some(MailServer::plain(upstream)),
            target_classification: "OFFICIAL".to_string(),
            cdr_sandbox: false,
            ..Default::default()
        };
        tokio::spawn(serve_smtp_gateway(
            listener,
            engine.clone(),
            Arc::new(SmtpGatewayMetrics::new()),
            config,
            std::future::pending(),
        ));
        let send = |eml: String| {
            let addr = addr.clone();
            async move { send_raw_smtp(&addr, "p@external.example", "a@agency.gov.au", &eml).await }
        };

        let page = STANDARD.encode("<html><body><p>Figures</p></body></html>");
        let clean = mixed_email(&format!(
            "--OUT\r\nContent-Type: text/html; name=\"figures.html\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{page}"
        ));
        let reply = send(clean.clone()).await;
        assert!(reply.starts_with("250 "), "{reply}");
        assert_eq!(delivered.lock().await.len(), 1);

        // What went out is remembered, in case it turns out to be malicious. The text of a mail is not.
        let hash = hex::encode(Sha256::digest("<html><body><p>Figures</p></body></html>"));
        let (passages, times) = engine.db().passages_of(&hash, 10).unwrap();
        assert_eq!((times, engine.db().passages_on_record().unwrap().0), (1, 1));
        let passage = &passages[0];
        assert_eq!(
            (passage.channel.as_str(), passage.name.as_str()),
            ("mail", "figures.html")
        );
        assert_eq!(passage.receiver, "a@agency.gov.au");

        // Unnamed, and inside a nested multipart.
        let eicar = STANDARD
            .encode(r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
        let nested = mixed_email(&format!(
            "--OUT\r\nContent-Type: multipart/related; boundary=\"IN\"\r\n\r\n\
             --IN\r\nContent-Type: application/octet-stream\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{eicar}\r\n--IN--"
        ));
        let single = format!(
            "Subject: x\r\nContent-Type: application/octet-stream; name=\"a.com\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{eicar}"
        );
        for eml in [nested, single] {
            let reply = send(eml).await;
            assert!(reply.starts_with("550 5.7.1"), "{reply}");
        }
        let held = engine.db().list_quarantine_items(None, 10).unwrap();
        assert_eq!(held.len(), 2);
        let expected = [
            QuarantineReason::ThreatScoreExceeded,
            QuarantineReason::DirectionalBlocked,
        ];
        assert_eq!(held[0].reasons, expected);
        assert_eq!(
            held[0].gatekeeper_summary["malware_evidence"]["complete"],
            true
        );

        // Nor is mail delivered while the audit log cannot be written to. The message that finds
        // this out has gone already.
        let disk = rusqlite::Connection::open(dir.path().join("gantry.db")).unwrap();
        disk.execute_batch(
            "CREATE TRIGGER full BEFORE INSERT ON audit_log
             BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END;",
        )
        .unwrap();
        let _ = engine
            .db()
            .append_audit_log("jo", "test", "", "success", json!({}));
        let reply = send(clean.clone()).await;
        assert!(reply.starts_with("451 "), "{reply}");
        assert_eq!(delivered.lock().await.len(), 1);
        disk.execute_batch("DROP TRIGGER full").unwrap();
        let reply = send(clean.clone()).await;
        assert!(reply.starts_with("250 "), "{reply}");
        assert_eq!(delivered.lock().await.len(), 2);

        // With antivirus down, the sender keeps the message and retries.
        engine
            .registry()
            .register_native(Arc::new(ClamAvService::with_addr("127.0.0.1:1")));
        let reply = send(clean.clone()).await;
        assert!(reply.starts_with("451 "), "{reply}");
        assert_eq!(
            engine.db().list_quarantine_items(None, 10).unwrap().len(),
            2
        );
        engine
            .registry()
            .register_native(Arc::new(ClamAvService::new()));
        assert!(send(clean).await.starts_with("250 "));
        assert_eq!(delivered.lock().await.len(), 3);

        // While the second attachment is scanned, a feed lists the first.
        let first = STANDARD.encode("<p>The first one</p>");
        let parts = [("one.html", &first), ("two.html", &page)].map(|(name, content)| {
            format!(
                "--OUT\r\nContent-Type: text/html; name=\"{name}\"\r\n\
                 Content-Transfer-Encoding: base64\r\n\r\n{content}"
            )
        });
        let both = mixed_email(&parts.join("\r\n"));
        engine.registry().register_native(Arc::new(FeedLists(
            engine.db().clone(),
            "two.html",
            hex::encode(Sha256::digest("<p>The first one</p>")),
        )));
        let reply = send(both).await;
        assert!(reply.starts_with("550 5.7.1"), "{reply}");
        assert_eq!(delivered.lock().await.len(), 3);
        let held = engine.db().list_quarantine_items(None, 10).unwrap();
        assert_eq!(held.len(), 3);
        let held = held.iter().find(|it| it.filename == "message.eml");
        assert!(held.unwrap().reason_details[0].contains("'one.html'"));
        engine
            .registry()
            .register_native(Arc::new(ClamAvService::new()));

        // An advisory names a locked file, and the policy has its password.
        let mut policy = engine
            .db()
            .get_directional_policy("external-exchange")
            .unwrap()
            .unwrap();
        policy.decryption_passwords.push("minutes".to_string());
        engine.db().put_directional_policy(&policy).unwrap();
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .with_aes_encryption(zip::AesMode::Aes256, "minutes");
        zip.start_file("a.txt", options).unwrap();
        std::io::Write::write_all(&mut zip, b"Minutes of the meeting").unwrap();
        let zip = zip.finish().unwrap().into_inner();
        let mail = mixed_email(&format!(
            "--OUT\r\nContent-Type: application/zip; name=\"a.zip\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{}",
            STANDARD.encode(&zip)
        ));
        let reply = send(mail.clone()).await;
        assert!(reply.starts_with("250 "), "{reply}");
        let entry = listed(&hex::encode(Sha256::digest(&zip)));
        engine.db().put_badlist(&entry).unwrap();
        let reply = send(mail).await;
        assert!(reply.starts_with("550 5.7.1"), "{reply}");

        // The second of two identical attachments has a name that is on the badlist.
        let now = Utc::now();
        let entry = serde_json::from_value(json!({
            "id": "bad-name", "type": "tag",
            "tag": { "type": "file.name.extracted", "value": "bad.html" },
            "classification": engine.markings().unrestricted(), "added": now, "updated": now,
        }))
        .unwrap();
        engine.db().put_badlist(&entry).unwrap();
        let attachment = |name: &str| {
            format!(
                "--OUT\r\nContent-Type: text/html; name=\"{name}\"\r\n\
                 Content-Transfer-Encoding: base64\r\n\r\n{page}"
            )
        };
        let twins = format!("{}\r\n{}", attachment("good.html"), attachment("bad.html"));
        let reply = send(mixed_email(&twins)).await;
        assert!(reply.starts_with("550 5.7.1"), "{reply}");
    }

    #[tokio::test]
    async fn attachments_are_rebuilt_wherever_they_sit_and_the_rest_is_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let engine = test_engine(dir.path());
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let config = SmtpGatewayConfig {
            upstream: Some(MailServer::plain(upstream)),
            target_classification: "OFFICIAL".to_string(),
            cdr_sandbox: false,
            ..Default::default()
        };
        tokio::spawn(serve_smtp_gateway(
            listener,
            engine,
            Arc::new(SmtpGatewayMetrics::new()),
            config,
            std::future::pending(),
        ));

        let page = "<html><body><p>Figures</p><script>alert(1)</script></body></html>";
        let b64 = STANDARD.encode(page);
        let base64_page = format!("Content-Transfer-Encoding: base64\r\n\r\n{b64}");
        let html = "Content-Type: text/html; name=\"figures.html\"\r\n";
        let cases = [
            (
                "one multipart deeper",
                mixed_email(&format!(
                    "--OUT\r\nContent-Type: multipart/related; boundary=\"IN\"\r\n\r\n\
                     --IN\r\n{html}{base64_page}\r\n--IN--"
                )),
            ),
            (
                "no name",
                mixed_email(&format!(
                    "--OUT\r\nContent-Type: application/octet-stream\r\n{base64_page}"
                )),
            ),
            (
                "only an international name",
                mixed_email(&format!(
                    "--OUT\r\nContent-Type: text/html\r\n\
                     Content-Disposition: attachment; filename*=UTF-8''r%C3%A9sum%C3%A9.html\r\n\
                     {base64_page}"
                )),
            ),
            (
                "quoted-printable",
                mixed_email(&format!(
                    "--OUT\r\n{html}Content-Transfer-Encoding: quoted-printable\r\n\r\n{}",
                    page.replace("<script>", "<scr=\r\nipt>")
                )),
            ),
            (
                "inside a forwarded message",
                mixed_email(&format!(
                    "--OUT\r\nContent-Type: message/rfc822\r\n\r\n\
                     From: x@external.example\r\nSubject: original\r\n\
                     Content-Type: multipart/mixed; boundary=\"FWD\"\r\n\r\n\
                     --FWD\r\n{html}{base64_page}\r\n--FWD--"
                )),
            ),
            (
                "the whole message",
                format!("From: p@external.example\r\nSubject: x\r\n{html}{base64_page}"),
            ),
        ];
        for (case, eml) in cases {
            let before = extract_mime_parts(eml.as_bytes()).unwrap();
            let decoded = |parts: &[MimePart]| {
                parts
                    .iter()
                    .filter(|p| p.kind != MimePartKind::Message)
                    .map(|p| String::from_utf8_lossy(&p.bytes).into_owned())
                    .collect::<Vec<_>>()
            };
            assert!(
                decoded(&before).iter().any(|t| t.contains("<script")),
                "{case}"
            );

            let reply = send_raw_smtp(&addr, "p@external.example", "a@agency.gov.au", &eml).await;
            assert!(reply.starts_with("250 "), "{case}: {reply}");
            let message = delivered.lock().await.pop().unwrap();
            assert!(
                message.contains("outcome=sanitised; attachments=1"),
                "{case}: {message}"
            );
            assert!(!message.contains(&b64), "{case}: {message}");
            let after = decoded(&extract_mime_parts(message.as_bytes()).unwrap());
            assert_eq!(after.len(), decoded(&before).len(), "{case}");
            assert!(
                after.iter().any(|t| t.contains("Figures")),
                "{case}: {after:?}"
            );
            assert!(
                after.iter().all(|t| !t.contains("<script")),
                "{case}: {after:?}"
            );
        }

        // With nothing to rebuild, the message arrives exactly as it was sent.
        let clean = mixed_email(
            "--OUT\r\nContent-Type: text/html\r\nContent-Transfer-Encoding: quoted-printable\r\n\
             \r\n<p>caf=C3=A9</p>",
        );
        let reply = send_raw_smtp(&addr, "p@external.example", "a@agency.gov.au", &clean).await;
        assert!(reply.starts_with("250 "), "{reply}");
        let message = delivered.lock().await.pop().unwrap();
        let (stamps, rest) = message.split_once("attachments=0\r\n").unwrap();
        assert!(
            stamps.starts_with(
                "Received: from client.test ([127.0.0.1])\r\n\tby gantry.local with ESMTP; "
            ),
            "{stamps}"
        );
        assert!(stamps.ends_with("\r\nX-Gantry-Gateway: scanned; outcome=clean; "));
        assert_eq!(rest.trim_end(), clean);
    }

    #[tokio::test]
    async fn encoded_markings_are_held_and_locked_attachments_are_still_opened() {
        use std::io::Write as _;

        let dir = tempfile::tempdir().unwrap();
        let engine = test_engine(dir.path());
        let mut policy = DirectionalPolicy::preset_external_exchange();
        policy.dirty_words = vec!["Project Falcon".to_string()];
        policy.decryption_passwords = vec!["Canberra2026!".to_string()];
        engine.db().put_directional_policy(&policy).unwrap();
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let config = SmtpGatewayConfig {
            upstream: Some(MailServer::plain(upstream)),
            target_classification: "OFFICIAL".to_string(),
            cdr_sandbox: false,
            ..Default::default()
        };
        tokio::spawn(serve_smtp_gateway(
            listener,
            engine.clone(),
            Arc::new(SmtpGatewayMetrics::new()),
            config,
            std::future::pending(),
        ));

        let encoded = |subject: &str, body: &str| {
            format!(
                "From: a@external.example\r\nSubject: {subject}\r\n\
                 Content-Transfer-Encoding: base64\r\n\r\n{}",
                STANDARD.encode(body)
            )
        };
        for (eml, reason) in [
            (
                encoded("x", "PROTECTED\r\n\r\nBrief"),
                QuarantineReason::MarkingMismatch,
            ),
            (
                encoded("=?utf-8?Q?Caf=C3=A9_=5BSEC=3DPROTECTED=5D?=", "Hello"),
                QuarantineReason::MarkingMismatch,
            ),
            (
                encoded("x", "Notes on project falcon"),
                QuarantineReason::DirtyWordMatch,
            ),
        ] {
            let reply = send_raw_smtp(&addr, "a@external.example", "b@agency.gov.au", &eml).await;
            assert!(reply.starts_with("550 5.7.1"), "{reply}");
            let id = reply
                .split("id=")
                .nth(1)
                .unwrap()
                .split(')')
                .next()
                .unwrap();
            let held = engine.db().get_quarantine_item(id).unwrap().unwrap();
            assert_eq!(held.reasons, [reason], "{:?}", held.reason_details);
        }
        assert!(delivered.lock().await.is_empty());

        // The policy knows this archive's password, so it is opened rather than held as unreadable.
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let locked = zip::write::SimpleFileOptions::default()
            .with_aes_encryption(zip::AesMode::Aes256, "Canberra2026!");
        zip.start_file("page.html", locked).unwrap();
        zip.write_all(b"<html><body><p>Figures</p></body></html>")
            .unwrap();
        let archive = STANDARD.encode(zip.finish().unwrap().into_inner());
        let eml = mixed_email(&format!(
            "--OUT\r\nContent-Type: application/zip; name=\"figures.zip\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{archive}"
        ));
        let reply = send_raw_smtp(&addr, "a@external.example", "b@agency.gov.au", &eml).await;
        assert!(reply.starts_with("250 "), "{reply}");
    }

    #[tokio::test]
    async fn signed_mail_is_delivered_without_its_signature_unless_that_does_not_fit() {
        let dir = tempfile::tempdir().unwrap();
        let engine = test_engine(dir.path());
        let mut policy = DirectionalPolicy::preset_external_exchange();
        policy.trusted_signers =
            include_str!("../../gantry-services/tests/fixtures/signatures/ca.pem").to_string();
        policy.require_signature = true;
        engine.db().put_directional_policy(&policy).unwrap();
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let config = SmtpGatewayConfig {
            upstream: Some(MailServer::plain(upstream)),
            cdr_sandbox: false,
            ..Default::default()
        };
        tokio::spawn(serve_smtp_gateway(
            listener,
            engine.clone(),
            Arc::new(SmtpGatewayMetrics::new()),
            config,
            std::future::pending(),
        ));
        let detached = include_str!("../../gantry-services/tests/fixtures/signatures/detached.eml");
        let opaque = include_str!("../../gantry-services/tests/fixtures/signatures/opaque.eml");
        // OpenSSL ends only the lines of what it signs as mails do.
        let as_sent = |mail: &str| mail.replace("\r\n", "\n").replace('\n', "\r\n");
        let (detached, opaque) = (&as_sent(detached), &as_sent(opaque));
        let (from, to) = ("jane@example.gov.au", "b@agency.gov.au");
        for (mail, who) in [(detached, "Jane Citizen"), (opaque, "Sam Hill")] {
            let reply = send_raw_smtp(&addr, from, to, mail).await;
            assert!(reply.starts_with("250"), "{reply}");
            let sent = delivered.lock().await.pop().unwrap();
            assert!(sent.contains("The plan is attached."), "{sent}");
            assert!(
                sent.contains("plan.csv") && !sent.contains("pkcs7"),
                "{sent}"
            );
            let entries = engine
                .db()
                .list_audit_logs(1, 0, Some("smtp.gateway.forward"));
            let detail = &entries.unwrap().0[0].detail;
            let signature = &detail["signatures"][0];
            assert!(signature["signer"].as_str().unwrap().starts_with(who));
            assert_eq!(signature["is_trusted"], true);
        }
        for (mail, reason) in [
            (
                detached.replace("is attached", "was attached"),
                QuarantineReason::SignatureBroken,
            ),
            (
                "From: a@b.example\r\nTo: b@agency.gov.au\r\nSubject: x\r\n\r\nHello\r\n"
                    .to_string(),
                QuarantineReason::SignatureMissing,
            ),
        ] {
            let reply = send_raw_smtp(&addr, from, to, &mail).await;
            assert!(reply.starts_with("550 5.7.1"), "{reply}");
            let id = reply.split("id=").nth(1).unwrap();
            let id = id.split(')').next().unwrap();
            let held = engine.db().get_quarantine_item(id).unwrap().unwrap();
            assert!(held.reasons.contains(&reason), "{:?}", held.reason_details);
        }
        assert!(delivered.lock().await.is_empty());

        // Whoever reviews it sees who signed it, also if it is held for something else right before delivery.
        let entries = engine
            .db()
            .list_audit_logs(1, 0, Some("smtp.gateway.forward"));
        let parts = &entries.unwrap().0[0].detail["malware_scan"];
        let text = parts[0]["sha256"].as_str().unwrap().to_string();
        let feed = FeedLists(engine.db().clone(), "plan.csv", text);
        engine.registry().register_native(Arc::new(feed));
        let reply = send_raw_smtp(&addr, from, to, opaque).await;
        assert!(reply.starts_with("550 5.7.1"), "{reply}");
        let id = reply.split("id=").nth(1).unwrap();
        let id = id.split(')').next().unwrap();
        let held = engine.db().get_quarantine_item(id).unwrap().unwrap();
        assert_eq!(held.filename, "message.eml");
        let signatures = held.signatures.unwrap();
        assert!(signatures[0].signer.starts_with("Sam Hill"));
    }

    /// Whether and how a file is cleaned depends on its name too.
    #[tokio::test]
    async fn the_same_content_under_two_names_has_two_copies() {
        let dir = tempfile::tempdir().unwrap();
        let engine = test_engine(dir.path());
        let (upstream, _delivered) = start_mock_upstream_exchange().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let config = SmtpGatewayConfig {
            upstream: Some(MailServer::plain(upstream)),
            cdr_sandbox: false,
            ..Default::default()
        };
        tokio::spawn(serve_smtp_gateway(
            listener,
            engine.clone(),
            Arc::new(SmtpGatewayMetrics::new()),
            config,
            std::future::pending(),
        ));
        let page = "a,b\r\n=1+1,<b>2</b>\r\n";
        let part = |name: &str| {
            format!(
                "--OUT\r\nContent-Type: application/octet-stream; name=\"{name}\"\r\n\
                 Content-Transfer-Encoding: base64\r\n\r\n{}",
                STANDARD.encode(page)
            )
        };
        let mail = mixed_email(&[part("one.csv"), part("two.txt")].join("\r\n"));
        let reply = send_raw_smtp(&addr, "a@b.example", "c@agency.gov.au", &mail).await;
        assert!(reply.starts_with("250 "), "{reply}");
        let hash = hex::encode(Sha256::digest(page));
        let (passages, _) = engine.db().passages_of(&hash, 10).unwrap();
        let copy_of = |name: &str| {
            let passage = passages.iter().find(|it| it.name == name);
            passage.unwrap().clean_sha256.clone()
        };
        let (one, two) = (copy_of("one.csv"), copy_of("two.txt"));
        assert_ne!(one, two);

        // The first copy counts as much as the last.
        engine.db().put_badlist(&listed(&one.unwrap())).unwrap();
        let reply = send_raw_smtp(&addr, "a@b.example", "c@agency.gov.au", &mail).await;
        assert!(reply.starts_with("550 5.7.1"), "{reply}");
    }

    #[test]
    fn coverage_approved_mail_remembers_the_first_search() {
        let mut profile = GatekeeperProfile::preset_email_gateway();
        profile.cdr_enabled = false;
        profile.dlp_mode = DlpGateMode::Detect;
        let mut result = gantry_core::evaluate_gatekeeper(
            b"hello",
            "a.txt",
            0,
            "TLP:CLEAR",
            &profile,
            &CdrPolicy::preset_default(),
            &DlpPolicy::preset_default(),
        );
        result.dlp_report.as_mut().unwrap().truncated = true;
        let stage = result
            .decision
            .stages
            .iter_mut()
            .find(|s| s.stage == "proactive_dlp")
            .unwrap();
        stage.status = "blocked".into();
        stage.detail = "The search was incomplete".into();
        let mut checks = Vec::new();
        record_inspection_gaps(&mut checks, "a.txt", &profile, &result);
        profile.dlp_mode = DlpGateMode::Off;
        result.dlp_report = None;
        result.decision.stages.clear();
        record_inspection_gaps(&mut checks, "a.txt", &profile, &result);
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0]["status"], "blocked");
    }

    #[tokio::test]
    async fn forwarded_and_held_mail_keep_incomplete_checks() {
        let dir = tempfile::tempdir().unwrap();
        let engine = test_engine(dir.path());
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let config = SmtpGatewayConfig {
            upstream: Some(MailServer::plain(upstream)),
            target_classification: "OFFICIAL".to_string(),
            cdr_sandbox: false,
            ..Default::default()
        };
        tokio::spawn(serve_smtp_gateway(
            listener,
            engine.clone(),
            Arc::new(SmtpGatewayMetrics::new()),
            config,
            std::future::pending(),
        ));
        let message = |body: &str| {
            let attachment = STANDARD.encode(body);
            mixed_email(&format!(
                "--OUT\r\nContent-Type: application/json; name=\"package.json\"\r\n\
             Content-Disposition: attachment; filename=\"package.json\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{attachment}"
            ))
        };
        let eml = message("{\"dependencies\":");
        let send = || send_raw_smtp(&addr, "a@external.example", "b@agency.gov.au", &eml);
        let mut profile = GatekeeperProfile::preset_email_gateway();
        profile.cdr_enabled = false;
        let mut policy = DirectionalPolicy::preset_external_exchange();
        policy.require_cdr_before_release = false;
        engine.db().put_directional_policy(&policy).unwrap();
        profile.cve_gate = CveSeverityGate::None;
        engine.db().put_gatekeeper_profile(&profile).unwrap();
        let reply = send().await;
        assert!(reply.starts_with("250 "), "{reply}");
        assert!(delivered.lock().await[0].contains("outcome=incomplete"));
        let logs = engine
            .db()
            .list_audit_logs(1, 0, Some("smtp.gateway.forward"))
            .unwrap()
            .0;
        assert_eq!(logs[0].outcome, "incomplete");
        assert!(logs[0].detail["checks"].to_string().contains("vuln_sbom"));

        profile.cve_gate = CveSeverityGate::High;
        engine.db().put_gatekeeper_profile(&profile).unwrap();
        let readable = message(r#"{"dependencies":{"one":"workspace:*"}}"#);
        let reply = send_raw_smtp(&addr, "a@external.example", "b@agency.gov.au", &readable).await;
        assert!(reply.starts_with("250 "), "{reply}");
        assert!(delivered.lock().await[1].contains("outcome=incomplete"));
        let logs = engine
            .db()
            .list_audit_logs(1, 0, Some("smtp.gateway.forward"))
            .unwrap()
            .0;
        assert!(logs[0].detail["checks"]
            .to_string()
            .contains("1 dependency has no fixed version"));

        let reply = send().await;
        assert!(reply.starts_with("550 "), "{reply}");
        let held = engine.db().list_quarantine_items(None, 1).unwrap();
        assert!(held[0].gatekeeper_summary["stages"]
            .to_string()
            .contains("vuln_sbom"));
    }

    #[tokio::test]
    async fn mail_is_checked_with_the_policies_that_the_profile_names() {
        let dir = tempfile::tempdir().unwrap();
        let engine = test_engine(dir.path());
        let (upstream, delivered) = start_mock_upstream_exchange().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let config = SmtpGatewayConfig {
            upstream: Some(MailServer::plain(upstream)),
            target_classification: "OFFICIAL".to_string(),
            cdr_sandbox: false,
            ..Default::default()
        };
        tokio::spawn(serve_smtp_gateway(
            listener,
            engine.clone(),
            Arc::new(SmtpGatewayMetrics::new()),
            config,
            std::future::pending(),
        ));
        let attachment = STANDARD.encode("Contact: jo.citizen@example.org, 0412 345 678\n");
        let eml = mixed_email(&format!(
            "--OUT\r\nContent-Type: text/plain; name=\"contacts.txt\"\r\n\
             Content-Disposition: attachment; filename=\"contacts.txt\"\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{attachment}"
        ));
        let send = || send_raw_smtp(&addr, "a@external.example", "b@agency.gov.au", &eml);
        let mut profile = GatekeeperProfile::preset_email_gateway();

        // The default policy allows personal information. The strict one looks for it.
        engine.db().put_gatekeeper_profile(&profile).unwrap();
        assert!(send().await.starts_with("250 "));
        profile.dlp_policy_name = "strict".to_string();
        engine.db().put_gatekeeper_profile(&profile).unwrap();
        let reply = send().await;
        assert!(reply.starts_with("550 5.7.1"), "{reply}");

        // A policy that does not exist is a fault here, so the sender's server tries again later.
        for (dlp, cdr) in [("missing", "default"), ("default", "missing")] {
            profile.dlp_policy_name = dlp.to_string();
            profile.cdr_policy_name = cdr.to_string();
            engine.db().put_gatekeeper_profile(&profile).unwrap();
            let reply = send().await;
            assert!(reply.starts_with("451 "), "{reply}");
        }
        assert_eq!(delivered.lock().await.len(), 1);
    }

    #[test]
    fn rebuilt_attachments_take_their_new_extension() {
        let renamed = with_extension_of("Q3 plan.docm", "Q3_plan.docx");
        assert_eq!(renamed.as_deref(), Some("Q3 plan.docx"));
        assert_eq!(with_extension_of("a.PDF", "a.pdf"), None);
        assert_eq!(with_extension_of("README", "README"), None);
    }
}
