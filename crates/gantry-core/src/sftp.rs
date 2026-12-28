//! A connection to an SFTP server, for the connectors.
//!
//! The key of the server has to be in `known_hosts`, and Gantry signs in with a private key. Only algorithms
//! that nobody has broken are offered: AES, HMAC with SHA-2, elliptic curves with or without ML-KEM, and no
//! signature with SHA-1.

use std::borrow::Cow;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use gantry_models::MftEndpointConfig;
use gantry_services::net_guard::{is_metadata_host, is_never_a_server};
use russh::client::{self, Handle};
use russh::keys::known_hosts::known_host_keys_path;
use russh::keys::{
    load_secret_key, Algorithm, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKey,
    PublicKeyOrCertificate,
};
use russh::{cipher, kex, mac, Preferred};
use russh_sftp::client::fs::Metadata;
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::SftpString;
use tokio::io::AsyncWriteExt;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// For one answer. A whole batch has a limit of its own.
const ANSWER_TIMEOUT_SECS: u64 = 60;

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
    // The connection ends with it.
    _session: Handle<Server>,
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
        config.nodelay = true;
        let place = resolve(&host, port).await?;
        let server = Server {
            host: host.clone(),
            port,
            keys,
            revoked,
        };
        let session = client::connect(Arc::new(config), place.as_slice(), server);
        let session = tokio::time::timeout(CONNECT_TIMEOUT, session).await;
        let mut session = session
            .with_context(|| format!("{host} did not answer"))?
            .map_err(|why| in_words(why, &host))?;

        sign_in(&mut session, cfg, user, passphrase).await?;
        let channel = session.channel_open_session().await?;
        channel.request_subsystem(true, "sftp").await?;
        let settings = russh_sftp::client::Config {
            request_timeout_secs: ANSWER_TIMEOUT_SECS,
            ..Default::default()
        };
        let files = SftpSession::new_with_config(channel.into_stream(), settings).await;
        let files = files.context("the server has no SFTP")?;
        Ok(Self {
            files,
            _session: session,
        })
    }

    /// The ordinary files in `folder`, without links and folders.
    pub(crate) async fn list(&self, folder: &str) -> Result<Vec<Entry>> {
        let folder = if folder.is_empty() { "." } else { folder };
        let entries = self.files.read_dir(folder).await;
        let entries = entries.with_context(|| format!("the folder '{folder}' cannot be read"))?;
        let files = entries.filter(|entry| entry.file_type().is_file());
        let entry = |(name, about): (SftpString, Metadata)| Entry {
            name: readable(name.as_bytes()),
            size: about.size,
            changed: about.mtime,
        };
        Ok(files
            .map(|it| (it.file_name(), it.metadata()))
            .map(entry)
            .collect())
    }

    /// Download a file to `to`, but not more than `most` bytes of it.
    pub(crate) async fn fetch(&self, from: &str, to: &Path, most: u64) -> Result<()> {
        let mut source = self.files.open(from).await?;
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
        Ok(self.files.rename(from, to).await?)
    }

    pub(crate) async fn delete(&self, name: &str) -> Result<()> {
        Ok(self.files.remove_file(name).await?)
    }

    pub(crate) async fn push(&self, from: &Path, to: &str) -> Result<()> {
        let mut source = tokio::fs::File::open(from).await?;
        let mut target = self.files.create(to).await?;
        tokio::io::copy(&mut source, &mut target).await?;
        // Only now the server has said for every piece that it has it.
        target.flush().await?;
        target.shutdown().await?;
        Ok(())
    }
}

fn in_words(why: anyhow::Error, host: &str) -> anyhow::Error {
    let Some(russh::Error::NoCommonAlgo { kind, theirs, .. }) = why.downcast_ref() else {
        return why;
    };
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
async fn resolve(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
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
    let (mut keys, mut revoked) = (Vec::new(), Vec::new());
    for place in places {
        let text = match std::fs::read(&place) {
            Ok(text) => String::from_utf8_lossy(&text).into_owned(),
            Err(why) if why.kind() == std::io::ErrorKind::NotFound => continue,
            Err(why) => {
                return Err(why).with_context(|| format!("{} cannot be read", place.display()))
            }
        };
        let known = known_host_keys_path(host, port, &place);
        let known =
            known.with_context(|| format!("{} has a line that cannot be read", place.display()))?;
        keys.extend(known.into_iter().map(|(_, key)| key));
        // For whatever server it says: nobody should go on using such a key.
        let marked = text
            .lines()
            .filter_map(|line| line.trim_start().strip_prefix("@revoked"));
        let key = |line: &str| {
            line.split_whitespace()
                .nth(2)
                .map(russh::keys::parse_public_key_base64)
        };
        for key in marked.filter_map(key) {
            revoked.push(key.with_context(|| {
                format!("{} has a revoked key that cannot be read", place.display())
            })?);
        }
    }
    Ok((keys, revoked))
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
        // The authority of another server's certificates is no key of a server.
        for (host, port) in [
            ("other.example.org", 22),
            ("files.example.org", 23),
            ("a.example.net", 22),
        ] {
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
    fn a_name_that_is_no_text_is_not_taken_for_one() {
        assert_eq!(readable("Zoë.pdf".as_bytes()), "Zoë.pdf");
        assert_eq!(readable(b"caf\xe9.pdf"), "caf\\351.pdf");
    }
}
