//! A connection to an SFTP server, for the connectors.
//!
//! The key of the server has to be in `known_hosts`, and Gantry signs in with a private key. Only algorithms
//! that nobody has broken are offered: AES, HMAC with SHA-2, elliptic curves with or without ML-KEM, and no
//! signature with SHA-1.

use std::borrow::Cow;
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{bail, Context as _, Result};
use gantry_models::MftEndpointConfig;
use gantry_services::net_guard::{is_metadata_host, is_never_a_server};
use hmac::{Hmac, KeyInit, Mac};
use russh::client::{self, Handle};
use russh::keys::{
    load_secret_key, Algorithm, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKey,
    PublicKeyOrCertificate,
};
use russh::{cipher, kex, mac, ChannelStream, Preferred};
use russh_sftp::client::error::Error;
use russh_sftp::client::{RawSftpSession, SftpSession};
use russh_sftp::protocol::StatusCode;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::oneshot;

use crate::smb::Pushed;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// For one answer. A whole batch has a limit of its own.
const ANSWER_TIMEOUT_SECS: u64 = 60;
const MOST_ENTRIES: usize = 100_000;
/// In bytes, for all names of a folder.
const MOST_NAMES: usize = 32 << 20;

const KEX: &[kex::Name] = &[
    kex::MLKEM768X25519_SHA256,
    kex::CURVE25519,
    kex::CURVE25519_PRE_RFC_8731,
    kex::ECDH_SHA2_NISTP384,
    kex::ECDH_SHA2_NISTP256,
    kex::EXTENSION_SUPPORT_AS_CLIENT,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
];
const CIPHERS: &[cipher::Name] = &[
    cipher::AES_256_GCM,
    cipher::AES_256_CTR,
    cipher::AES_192_CTR,
    cipher::AES_128_CTR,
];
const MACS: &[mac::Name] = &[
    mac::HMAC_SHA512_ETM,
    mac::HMAC_SHA256_ETM,
    mac::HMAC_SHA512,
    mac::HMAC_SHA256,
];

/// A file in a folder of the server.
pub(crate) struct Entry {
    /// With `\` and a number for each byte that is no letter in UTF-8, so that nobody takes it for a name.
    pub name: String,
    pub size: Option<u64>,
    /// In seconds since 1970
    pub changed: Option<u32>,
}

pub(crate) struct Sftp {
    files: SftpSession,
    session: Handle<Server>,
    // The connection ends with it.
    _cord: Cord,
}

/// The library works on a connection in a task of its own, which can go on after everybody else has given up.
/// So the connection itself ends as soon as the cord of it is dropped.
struct Cord(#[allow(dead_code)] [oneshot::Sender<()>; 2]);

struct Corded<S> {
    stream: S,
    for_reading: oneshot::Receiver<()>,
    for_writing: oneshot::Receiver<()>,
}

impl<S> Corded<S> {
    fn new(stream: S) -> (Self, Cord) {
        let ((one, for_reading), (two, for_writing)) = (oneshot::channel(), oneshot::channel());
        (
            Self {
                stream,
                for_reading,
                for_writing,
            },
            Cord([one, two]),
        )
    }
}

/// Nothing is ever sent, so the end can only be that of the cord.
fn is_cut(end: &mut oneshot::Receiver<()>, cx: &mut Context<'_>) -> bool {
    Pin::new(end).poll(cx).is_ready()
}

fn cut<T>() -> Poll<std::io::Result<T>> {
    Poll::Ready(Err(std::io::ErrorKind::ConnectionAborted.into()))
}

impl<S: AsyncRead + Unpin> AsyncRead for Corded<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if is_cut(&mut self.for_reading, cx) {
            return cut();
        }
        Pin::new(&mut self.stream).poll_read(cx, buffer)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Corded<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if is_cut(&mut self.for_writing, cx) {
            return cut();
        }
        Pin::new(&mut self.stream).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if is_cut(&mut self.for_writing, cx) {
            return cut();
        }
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// What is known of the server.
struct Server {
    host: String,
    port: u16,
    keys: Vec<PublicKey>,
    revoked: Vec<PublicKey>,
}

impl client::Handler for Server {
    type Error = anyhow::Error;

    async fn check_server_key(&mut self, shown: &PublicKeyOrCertificate) -> Result<bool> {
        let PublicKeyOrCertificate::PublicKey { key, .. } = shown else {
            bail!("the server showed a certificate, and Gantry only knows keys");
        };
        let is_same = |known: &PublicKey| known.key_data() == key.key_data();
        let print = key.fingerprint(HashAlg::Sha256);
        let (host, port) = (&self.host, self.port);
        if self.revoked.iter().any(is_same) {
            bail!("the key of {host} ({print}) is marked as revoked in known_hosts");
        }
        if !self.keys.iter().any(is_same) {
            bail!(
                "the server at {host}, port {port}, has the key {print}, and known_hosts has another one. Find out whether it was changed on purpose, or somebody else answers"
            );
        }
        Ok(true)
    }
}

impl Sftp {
    /// Connect, check who answers, and sign in. `passphrase` is for the private key.
    pub(crate) async fn connect(cfg: &MftEndpointConfig, passphrase: Option<&str>) -> Result<Self> {
        let host = cfg.endpoint.trim().to_string();
        let port = cfg.port.unwrap_or(22);
        let user = cfg.username_or_client_id.as_deref().map(str::trim);
        let user = user.filter(|user| !user.is_empty());
        let user = user.context("SFTP username required")?;

        let (keys, revoked) = known_keys(cfg, &host, port)?;
        if keys.is_empty() {
            bail!(
                "the key of {host}, port {port}, is not in known_hosts. Get it with `ssh-keyscan -p {port} {host}`, compare it with what the owner of the server says, and add it"
            );
        }
        let mut config = client::Config::default();
        config.preferred = Preferred {
            kex: Cow::Borrowed(KEX),
            key: Cow::Owned(algorithms_of(&keys)),
            cipher: Cow::Borrowed(CIPHERS),
            mac: Cow::Borrowed(MACS),
            ..Preferred::DEFAULT
        };
        config.keepalive_interval = Some(Duration::from_secs(15));
        // For servers that say nothing at all.
        config.inactivity_timeout = Some(Duration::from_secs(2 * ANSWER_TIMEOUT_SECS));
        let place = resolve(&host, port).await?;
        let server = Server {
            host: host.clone(),
            port,
            keys,
            revoked,
        };
        let connecting = async {
            let stream = tokio::net::TcpStream::connect(place.as_slice()).await?;
            stream.set_nodelay(true)?;
            let (stream, cord) = Corded::new(stream);
            let session = client::connect_stream(Arc::new(config), stream, server).await;
            anyhow::Ok((session.map_err(|why| in_words(why, &host))?, cord))
        };
        let connected = tokio::time::timeout(CONNECT_TIMEOUT, connecting).await;
        let (mut session, cord) = connected.with_context(|| format!("{host} did not answer"))??;

        sign_in(&mut session, cfg, user, passphrase).await?;
        let files = SftpSession::new_with_config(open(&session).await?, settings()).await;
        let files = files.map_err(status).context("the server has no SFTP")?;
        Ok(Self {
            files,
            session,
            _cord: cord,
        })
    }

    /// The ordinary files in `folder`, without links and folders.
    pub(crate) async fn list(&self, folder: &str) -> Result<Vec<Entry>> {
        let folder = if folder.is_empty() { "." } else { folder };
        let server = RawSftpSession::new_with_config(open(&self.session).await?, settings());
        let files = list_with(&server, folder).await;
        files.with_context(|| format!("the folder '{folder}' cannot be read"))
    }

    /// Download a file to `to`, but not more than `most` bytes of it.
    pub(crate) async fn fetch(&self, from: &str, to: &Path, most: u64) -> Result<()> {
        let mut source = self.files.open(from).await.map_err(status)?;
        let mut target = tokio::fs::File::create(to).await?;
        let mut source = tokio::io::AsyncReadExt::take(&mut source, most.saturating_add(1));
        let copied = tokio::io::copy(&mut source, &mut target).await?;
        target.flush().await?;
        if copied > most {
            bail!("the server sent more data than it listed");
        }
        Ok(())
    }

    /// Give a file another name. It does not replace one that has that name.
    pub(crate) async fn rename(&self, from: &str, to: &str) -> Result<()> {
        self.files.rename(from, to).await.map_err(status)
    }

    pub(crate) async fn delete(&self, name: &str) -> Result<()> {
        self.files.remove_file(name).await.map_err(status)
    }

    /// Upload a file as `to`, which replaces one that is there. Nobody finds half of it under that name: it goes
    /// up as `part` first.
    pub(crate) async fn push(&self, from: &Path, part: &str, to: &str) -> Result<Pushed> {
        // Some servers only take files with certain names.
        if self.files.create(part).await.is_err() {
            return Ok(Pushed::OnlyDirectly);
        }
        if let Err(why) = self.push_directly(from, part).await {
            let _ = self.delete(part).await;
            return Err(why);
        }
        // This one replaces a file that is there. Servers that do not know it only have the other one.
        let is_replaced = matches!(self.files.posix_rename(part, to).await, Ok(true));
        if is_replaced || self.rename(part, to).await.is_ok() {
            return Ok(Pushed::Completely);
        }
        let _ = self.delete(part).await;
        Ok(Pushed::OnlyDirectly)
    }

    /// Upload a file under its own name, for folders where nobody may rename files.
    pub(crate) async fn push_directly(&self, from: &Path, to: &str) -> Result<()> {
        let mut source = tokio::fs::File::open(from).await?;
        let mut target = self.files.create(to).await.map_err(status)?;
        tokio::io::copy(&mut source, &mut target).await?;
        // Only now the server has said for every piece that it has it.
        target.flush().await?;
        target.shutdown().await?;
        Ok(())
    }
}

async fn open(session: &Handle<Server>) -> Result<ChannelStream<client::Msg>> {
    let channel = session.channel_open_session().await?;
    channel.request_subsystem(true, "sftp").await?;
    Ok(channel.into_stream())
}

fn settings() -> russh_sftp::client::Config {
    russh_sftp::client::Config {
        request_timeout_secs: ANSWER_TIMEOUT_SECS,
        ..Default::default()
    }
}

/// Not with what the library has for this: it calls itself for each `.` and `..`, so that a server could send
/// enough of them to crash Gantry, and it keeps as many names as a server sends.
async fn list_with(server: &RawSftpSession, folder: &str) -> Result<Vec<Entry>> {
    server.init().await.map_err(status)?;
    let handle = server.opendir(folder).await.map_err(status)?.handle;
    let mut files = Vec::new();
    let (mut count, mut size) = (0, 0);
    loop {
        let piece = match server.readdir(handle.clone()).await {
            Ok(piece) => piece.files,
            Err(Error::Status(end)) if end.status_code == StatusCode::Eof => break,
            Err(why) => return Err(status(why)),
        };
        count += piece.len();
        size += piece
            .iter()
            .map(|file| file.filename.as_bytes().len())
            .sum::<usize>();
        if count > MOST_ENTRIES || size > MOST_NAMES {
            bail!("it has more than {MOST_ENTRIES} entries");
        }
        let entries = piece
            .into_iter()
            .filter(|file| file.attrs.file_type().is_file());
        files.extend(entries.map(|file| Entry {
            name: readable(file.filename.as_bytes()),
            size: file.attrs.size,
            changed: file.attrs.mtime,
        }));
    }
    server.close(handle).await.map_err(status)?;
    Ok(files)
}

/// What a server says about an error, without its own words: they could be meant for whoever reads the log.
fn status(why: Error) -> anyhow::Error {
    match why {
        Error::Status(status) => anyhow::anyhow!("{}", status.status_code),
        Error::Timeout => anyhow::anyhow!("the server took too long"),
        why => why.into(),
    }
}

fn in_words(why: anyhow::Error, host: &str) -> anyhow::Error {
    let Some(russh::Error::NoCommonAlgo { kind, theirs, .. }) = why.downcast_ref() else {
        return why;
    };
    // Before anybody knows who the server is.
    let is_name = |it: &&String| {
        it.len() <= 64
            && it
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"@.-_".contains(&b))
    };
    let theirs: Vec<_> = theirs
        .iter()
        .filter(is_name)
        .take(8)
        .map(String::as_str)
        .collect();
    let theirs = theirs.join(", ");
    match kind {
        russh::AlgorithmKind::Key => anyhow::anyhow!(
            "{host} has keys of other kinds ({theirs}) than the one in known_hosts. Find out whether that was changed on purpose, or somebody else answers"
        ),
        _ => anyhow::anyhow!(
            "{host} offers only algorithms that are too old for Gantry ({theirs}). Its SSH server needs an update"
        ),
    }
}

fn readable(name: &[u8]) -> String {
    let mut out = String::with_capacity(name.len());
    for piece in name.utf8_chunks() {
        out.push_str(piece.valid());
        out.extend(piece.invalid().iter().map(|byte| format!("\\{byte:03o}")));
    }
    out
}

/// The addresses of the server, without those where no file server can be.
pub(crate) async fn resolve(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    let found = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((host, port))).await;
    let found = found.with_context(|| format!("looking up {host} took too long"))?;
    let found = found.with_context(|| format!("{host} was not found"))?;
    let found: Vec<_> = found.filter(|it| !is_never_a_server(it.ip())).collect();
    if found.is_empty() || is_metadata_host(&host.to_ascii_lowercase()) {
        bail!("'{host}' is not a file server");
    }
    Ok(found)
}

fn ssh_folder() -> Option<PathBuf> {
    std::env::home_dir().map(|home| home.join(".ssh"))
}

fn given(path: &Option<String>) -> Option<PathBuf> {
    let path = path
        .as_deref()
        .map(str::trim)
        .filter(|path| !path.is_empty());
    path.map(PathBuf::from)
}

/// The keys of the server, and all that are revoked.
fn known_keys(
    cfg: &MftEndpointConfig,
    host: &str,
    port: u16,
) -> Result<(Vec<PublicKey>, Vec<PublicKey>)> {
    let places = match given(&cfg.ssh_known_hosts_file) {
        Some(file) => vec![file],
        None => {
            let own = ssh_folder().map(|folder| folder.join("known_hosts"));
            own.into_iter()
                .chain([PathBuf::from("/etc/ssh/ssh_known_hosts")])
                .collect()
        }
    };
    let mut all = String::new();
    for place in places {
        match std::fs::read(&place) {
            Ok(text) => all.push_str(&format!("{}\n", String::from_utf8_lossy(&text))),
            Err(why) if why.kind() == std::io::ErrorKind::NotFound => {}
            Err(why) => {
                return Err(why).with_context(|| format!("{} cannot be read", place.display()))
            }
        }
    }
    keys_in(&all, host, port)
}

fn keys_in(text: &str, host: &str, port: u16) -> Result<(Vec<PublicKey>, Vec<PublicKey>)> {
    let host = host.to_ascii_lowercase();
    // As OpenSSH does it: an entry without a port is for all of them, if there is none with it.
    let names = match port {
        22 => vec![host],
        _ => vec![format!("[{host}]:{port}"), host],
    };
    let mut keys = vec![Vec::new(); names.len()];
    let mut revoked = Vec::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#'))
    {
        let mut fields = line.split_whitespace().peekable();
        let marker = fields.next_if(|field| field.starts_with('@'));
        let (Some(hosts), Some(_), Some(key)) = (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let key = russh::keys::parse_public_key_base64(key);
        match (marker, key) {
            // For whatever server it says: nobody should go on using such a key.
            (Some("@revoked"), key) => {
                revoked.push(key.context("known_hosts has a revoked key that cannot be read")?);
            }
            (None, Ok(key)) => {
                for (name, keys) in names.iter().zip(&mut keys) {
                    if is_for(hosts, name) {
                        keys.push(key.clone());
                    }
                }
            }
            // The authority of certificates, which Gantry does not use, or a key of a kind that it does not know.
            _ => {}
        }
    }
    let keys = keys.into_iter().find(|keys| !keys.is_empty());
    Ok((keys.unwrap_or_default(), revoked))
}

/// Whether the first part of a line in `known_hosts` is for a server with this name.
fn is_for(hosts: &str, name: &str) -> bool {
    let mut is_one = false;
    for pattern in hosts.split(',') {
        if let Some(pattern) = pattern.strip_prefix('!') {
            if fits(pattern.to_ascii_lowercase().as_bytes(), name.as_bytes()) {
                return false;
            }
        } else if let Some(hashed) = pattern.strip_prefix("|1|") {
            is_one |= is_hash_of(hashed, name);
        } else {
            is_one |= fits(pattern.to_ascii_lowercase().as_bytes(), name.as_bytes());
        }
    }
    is_one
}

/// `*` stands for any letters, and `?` for one.
fn fits(pattern: &[u8], name: &[u8]) -> bool {
    let (mut at, mut from) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while from < name.len() {
        match pattern.get(at) {
            Some(b'*') => {
                star = Some((at + 1, from));
                at += 1;
            }
            Some(letter) if *letter == b'?' || *letter == name[from] => {
                at += 1;
                from += 1;
            }
            // The last star takes one letter more.
            _ => match star.as_mut() {
                Some((after, taken)) => {
                    *taken += 1;
                    (at, from) = (*after, *taken);
                }
                None => return false,
            },
        }
    }
    pattern[at..].iter().all(|letter| *letter == b'*')
}

fn is_hash_of(hashed: &str, name: &str) -> bool {
    use base64::Engine as _;
    let decode = |text: &str| base64::engine::general_purpose::STANDARD.decode(text).ok();
    let Some((salt, hash)) = hashed
        .split_once('|')
        .and_then(|(a, b)| Some((decode(a)?, decode(b)?)))
    else {
        return false;
    };
    let Ok(mut mac) = Hmac::<sha1::Sha1>::new_from_slice(&salt) else {
        return false;
    };
    mac.update(name.as_bytes());
    mac.verify_slice(&hash).is_ok()
}

/// Ask for a key of a kind that is known. A server can have several, and would show another one.
fn algorithms_of(keys: &[PublicKey]) -> Vec<Algorithm> {
    let mut out: Vec<Algorithm> = Vec::new();
    for key in keys {
        let kinds = match key.algorithm() {
            Algorithm::Rsa { .. } => [HashAlg::Sha512, HashAlg::Sha256]
                .map(|hash| Algorithm::Rsa { hash: Some(hash) })
                .to_vec(),
            other => vec![other],
        };
        for kind in kinds {
            if !out.contains(&kind) {
                out.push(kind);
            }
        }
    }
    out
}

fn own_key(path: &Path, passphrase: Option<&str>) -> Result<PrivateKey> {
    #[cfg(unix)]
    if let Ok(about) = std::fs::metadata(path) {
        use std::os::unix::fs::PermissionsExt;
        // Not refused, because the secrets of containers are often like this.
        if about.permissions().mode() & 0o077 != 0 {
            tracing::warn!(
                "others on this computer can read the private key {}",
                path.display()
            );
        }
    }
    let key = load_secret_key(path, passphrase);
    // A key without a passphrase is good with one as well.
    let key = match key {
        Err(_) if passphrase.is_some() => load_secret_key(path, None).or(key),
        key => key,
    };
    key.with_context(|| {
        format!(
            "the private key {} cannot be used. If it has a passphrase, put that into the variable that 'secret_env' names",
            path.display()
        )
    })
}

async fn sign_in(
    session: &mut Handle<Server>,
    cfg: &MftEndpointConfig,
    user: &str,
    passphrase: Option<&str>,
) -> Result<()> {
    let keys = match given(&cfg.ssh_identity_file) {
        Some(file) => vec![own_key(&file, passphrase)?],
        None => {
            let folder = ssh_folder().unwrap_or_default();
            let usual = ["id_ed25519", "id_ecdsa", "id_rsa"].map(|name| folder.join(name));
            let usual = usual.iter().filter(|file| file.is_file());
            usual
                .map(|file| own_key(file, passphrase))
                .collect::<Result<_>>()?
        }
    };
    if keys.is_empty() {
        bail!("SFTP needs a private key. Name its file in 'ssh_identity_file'");
    }
    for key in keys {
        // Never SHA-1, which is what `None` means.
        let hash = match key.algorithm().is_rsa() {
            true => session
                .best_supported_rsa_hash()
                .await?
                .flatten()
                .or(Some(HashAlg::Sha256)),
            false => None,
        };
        let key = PrivateKeyWithHashAlg::new(Arc::new(key), hash);
        if session.authenticate_publickey(user, key).await?.success() {
            return Ok(());
        }
    }
    bail!("the server does not let '{user}' in with this key")
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED25519: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ";
    const OTHER: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIA6rWI3G2sz07DnfFlrouTcysQlj2P+jpNSOEWD9OJ3X";

    fn config(known_hosts: &Path) -> MftEndpointConfig {
        MftEndpointConfig {
            ssh_known_hosts_file: Some(known_hosts.to_str().unwrap().to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn only_the_keys_of_this_server_and_port_count() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("known_hosts");
        let text = format!(
            "# a note\nfiles.example.org,10.0.0.1 ssh-ed25519 {ED25519} somebody\n[files.example.org]:2222 ssh-ed25519 {OTHER}\n@revoked * ssh-ed25519 {OTHER}\n@cert-authority *.example.net ssh-ed25519 {OTHER}\n"
        );
        std::fs::write(&file, text).unwrap();
        let cfg = config(&file);
        let known = |host: &str, port| known_keys(&cfg, host, port).unwrap();
        let (keys, revoked) = known("files.example.org", 22);
        assert_eq!((keys.len(), revoked.len()), (1, 1));
        assert_eq!(algorithms_of(&keys), [Algorithm::Ed25519]);
        assert_eq!(known("10.0.0.1", 22).0, keys);
        assert_ne!(known("files.example.org", 2222).0, keys);
        // Without one for this port, the entry without a port counts.
        assert_eq!(known("files.example.org", 23).0, keys);
        // The authority of another server's certificates is no key of a server.
        for (host, port) in [("other.example.org", 22), ("a.example.net", 22)] {
            assert!(known(host, port).0.is_empty(), "{host}:{port}");
        }
        assert!(
            known_keys(&config(&dir.path().join("none")), "files.example.org", 22)
                .unwrap()
                .0
                .is_empty()
        );
    }

    #[test]
    fn known_hosts_is_read_as_openssh_reads_it() {
        let line = |hosts: &str| format!("  {hosts}\tssh-ed25519 \t{ED25519} note\n");
        for (hosts, host, port, is_known) in [
            ("*.example.org", "files.example.org", 22, true),
            (
                "*.example.org,!files.example.org",
                "files.example.org",
                22,
                false,
            ),
            (
                "!files.example.org,*.example.org",
                "files.example.org",
                22,
                false,
            ),
            ("f?les.*.org", "files.example.org", 22, true),
            ("Files.Example.org", "FILES.example.ORG", 22, true),
            ("files.example.org", "files.example.org", 2222, true),
            ("[files.example.org]:2222", "files.example.org", 22, false),
            ("[*]:2222", "files.example.org", 2222, true),
            ("*", "files.example.org", 22, true),
            ("example.org", "files.example.org", 22, false),
            ("files.example.or", "files.example.org", 22, false),
            ("::1", "::1", 22, true),
            // `ssh-keygen -H` for `files.example.org`
            (
                "|1|MDEyMzQ1Njc4OTAxMjM0NTY3ODk=|KEY=",
                "files.example.org",
                22,
                false,
            ),
        ] {
            let keys = keys_in(&line(hosts), host, port).unwrap().0;
            assert_eq!(!keys.is_empty(), is_known, "{hosts} for {host}:{port}");
        }
        // A line that nobody can read is no reason to refuse the others.
        let text = format!("a ssh-new AAAA\na\nb\n{}", line("a"));
        assert_eq!(keys_in(&text, "a", 22).unwrap().0.len(), 1);
        assert!(keys_in("@revoked * ssh-new AAAA\n", "a", 22).is_err());
        let slow = format!("{}b", "*a".repeat(200));
        assert!(!fits(slow.as_bytes(), "a".repeat(20_000).as_bytes()));
    }

    fn packet(kind: u8, body: &[u8]) -> Vec<u8> {
        let length = u32::try_from(body.len() + 1).unwrap();
        [&length.to_be_bytes()[..], &[kind], body].concat()
    }

    fn text(text: &str) -> Vec<u8> {
        [
            &u32::try_from(text.len()).unwrap().to_be_bytes()[..],
            text.as_bytes(),
        ]
        .concat()
    }

    /// A server that answers each question for more names with `names`, or says that it has no more.
    async fn listing_of(names: Vec<Vec<u8>>, is_endless: bool) -> Result<Vec<Entry>> {
        use tokio::io::AsyncReadExt;
        let (here, mut there) = tokio::io::duplex(1 << 20);
        tokio::spawn(async move {
            let mut names = names.into_iter().peekable();
            loop {
                let Ok(length) = there.read_u32().await else {
                    return;
                };
                let mut asked = vec![0; length as usize];
                there.read_exact(&mut asked).await.unwrap();
                let id = asked[1..5].to_vec();
                let end = |code: u32, words: &str| {
                    [
                        id.clone(),
                        code.to_be_bytes().to_vec(),
                        text(words),
                        text(""),
                    ]
                    .concat()
                };
                let answer = match asked[0] {
                    1 => packet(2, &3_u32.to_be_bytes()),
                    11 => packet(102, &[id, text("handle")].concat()),
                    12 => match names.peek().cloned().or_else(|| names.next()) {
                        Some(list) => {
                            if !is_endless {
                                names.next();
                            }
                            packet(104, &[id, list].concat())
                        }
                        None => packet(101, &end(1, "")),
                    },
                    _ => packet(101, &end(0, "")),
                };
                if there.write_all(&answer).await.is_err() {
                    return;
                }
            }
        });
        list_with(&RawSftpSession::new_with_config(here, settings()), "/in").await
    }

    fn names(names: impl Iterator<Item = &'static str>) -> Vec<u8> {
        let entries: Vec<_> = names
            // Its size, its mode (an ordinary file), and when it was changed
            .map(|name| {
                [
                    text(name),
                    text(""),
                    vec![0, 0, 0, 13],
                    vec![0, 0, 0, 0, 0, 0, 0, 7],
                    vec![0, 0, 0x81, 0xA4],
                    vec![0, 0, 0, 1, 0, 0, 0, 2],
                ]
                .concat()
            })
            .collect();
        let count = u32::try_from(entries.len()).unwrap();
        [&count.to_be_bytes()[..], &entries.concat()].concat()
    }

    #[tokio::test]
    async fn a_server_that_sends_too_many_names_does_no_harm() {
        let good = listing_of(
            vec![names(["a", "b"].into_iter()), names(["c"].into_iter())],
            false,
        )
        .await
        .unwrap();
        let good: Vec<_> = good
            .iter()
            .map(|it| (it.name.as_str(), it.size, it.changed))
            .collect();
        assert_eq!(
            good,
            [
                ("a", Some(7), Some(2)),
                ("b", Some(7), Some(2)),
                ("c", Some(7), Some(2))
            ]
        );
        // The library would call itself for each of these, until the process ends.
        let dots = names(std::iter::repeat_n(".", 6_000));
        let many = listing_of(vec![dots.clone(); 10], false).await.unwrap();
        assert_eq!(many.len(), 60_000);
        let why = listing_of(vec![dots], true).await.err().unwrap();
        assert!(why.to_string().contains("more than"), "{why:#}");
    }

    #[tokio::test]
    async fn a_server_that_says_nothing_keeps_no_connection() {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("known_hosts");
        let port = listener.local_addr().unwrap().port();
        std::fs::write(&file, format!("127.0.0.1 ssh-ed25519 {ED25519}\n")).unwrap();
        let cfg = MftEndpointConfig {
            endpoint: "127.0.0.1".to_string(),
            port: Some(port),
            username_or_client_id: Some("gantry".to_string()),
            ..config(&file)
        };
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            // Its name, and then nothing.
            stream.write_all(b"SSH-2.0-x\r\n").await.unwrap();
            let mut heard = Vec::new();
            // Until Gantry hangs up.
            let _ = stream.read_to_end(&mut heard).await;
        });
        assert!(
            tokio::time::timeout(Duration::from_secs(1), Sftp::connect(&cfg, None))
                .await
                .is_err()
        );
        let end = tokio::time::timeout(Duration::from_secs(5), server).await;
        assert!(end.is_ok(), "the connection is still there");
    }

    #[test]
    fn a_name_that_is_no_text_is_not_taken_for_one() {
        assert_eq!(readable("Zoë.pdf".as_bytes()), "Zoë.pdf");
        assert_eq!(readable(b"caf\xe9.pdf"), "caf\\351.pdf");
    }
}
