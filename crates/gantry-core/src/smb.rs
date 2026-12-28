//! A connection to a Windows share, for the connectors. It speaks SMB 2 and 3, not SMB 1.
//!
//! What goes over it is signed and, unless the settings of the connector allow otherwise, encrypted. Nobody is
//! signed in as a guest who gave a name, and a share cannot send Gantry on to another server.

use std::io::Read;
use std::path::Path;
use std::time::Duration;

use anyhow::{bail, Context as _, Result};
use gantry_models::MftEndpointConfig;
use smb2::{ClientConfig, DfsTargetPolicy, Error, ErrorKind, SmbClient, Tree};
use tokio::io::AsyncWriteExt;

use crate::sftp::resolve;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// For one answer. A whole batch has a limit of its own.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(60);
const MOST_ENTRIES: usize = 100_000;
/// In bytes, for all names of a folder.
const MOST_NAMES: usize = 32 << 20;
const PIECE: usize = 1 << 20;

/// A file in a folder of the share.
pub(crate) struct Entry {
    pub name: String,
    pub size: u64,
    /// In the units and since the year that Windows uses
    pub changed: u64,
}

pub(crate) struct Share {
    client: SmbClient,
    tree: Tree,
}

impl Share {
    pub(crate) async fn connect(cfg: &MftEndpointConfig, password: Option<&str>) -> Result<Self> {
        let host = cfg.endpoint.trim().trim_matches('/');
        let port = cfg.port.unwrap_or(445);
        let share = cfg.bucket_or_drive.as_deref().map(str::trim);
        let share = share.filter(|share| !share.is_empty());
        let share = share.context("SMB share name (bucket_or_drive) required")?;
        let user = cfg.username_or_client_id.as_deref().unwrap_or("").trim();
        let (domain, username) = account(user);
        if username.is_empty() && !cfg.allow_unencrypted {
            bail!("SMB username required. Guests can only connect without encryption");
        }

        let places = resolve(host, port).await?;
        let mut problem = None;
        for place in places {
            let config = ClientConfig {
                addr: place.to_string(),
                timeout: CONNECT_TIMEOUT,
                response_timeout: Some(ANSWER_TIMEOUT),
                username: username.to_string(),
                password: password.unwrap_or("").to_string(),
                domain: domain.to_string(),
                auto_reconnect: false,
                // Files are compressed already, and what a server sends cannot grow in memory.
                compression: false,
                dfs_target_policy: DfsTargetPolicy::SameServerOnly,
                require_encryption: !cfg.allow_unencrypted,
                ..ClientConfig::default()
            };
            match SmbClient::connect(config).await {
                Ok(mut client) => {
                    let tree = client.connect_share(share).await.map_err(in_words);
                    let tree = tree.with_context(|| format!("the share '{share}' on {host}"))?;
                    return Ok(Self { client, tree });
                }
                // Another address of the same server can only help if this one is not there.
                Err(why)
                    if matches!(why.kind(), ErrorKind::ConnectionLost | ErrorKind::TimedOut) =>
                {
                    problem = Some(why);
                }
                Err(why) => return Err(in_words(why).context(host.to_string())),
            }
        }
        match problem {
            Some(why) => Err(in_words(why).context(host.to_string())),
            None => bail!("{host} has no address"),
        }
    }

    /// The ordinary files in `folder`, without links and folders.
    pub(crate) async fn list(&mut self, folder: &str) -> Result<Vec<Entry>> {
        let files = self.list_all(folder).await;
        files.with_context(|| format!("the folder '{folder}' cannot be read"))
    }

    async fn list_all(&mut self, folder: &str) -> Result<Vec<Entry>> {
        let mut reader = self
            .client
            .open_directory_reader(&mut self.tree, folder)
            .await
            .map_err(in_words)?;
        let mut files = Vec::new();
        let (mut count, mut size) = (0, 0);
        while let Some(batch) = reader.next_batch().await.map_err(in_words)? {
            count += batch.len();
            size += batch.iter().map(|file| file.name.len()).sum::<usize>();
            if count > MOST_ENTRIES || size > MOST_NAMES {
                bail!("it has more than {MOST_ENTRIES} entries");
            }
            let entries = batch
                .into_iter()
                .filter(|file| !file.is_directory && !file.is_link());
            files.extend(entries.map(|file| Entry {
                size: file.size,
                changed: file.modified.0,
                name: file.name,
            }));
        }
        Ok(files)
    }

    /// Download a file to `to`, but not more than `most` bytes of it.
    pub(crate) async fn fetch(&mut self, from: &str, to: &Path, most: u64) -> Result<()> {
        let opened = self.client.open_file_download(&self.tree, from).await;
        let mut source = opened.map_err(in_words)?;
        let size = source.size();
        if size > most {
            bail!("it is larger than it was listed");
        }
        let mut target = tokio::fs::File::create(to).await?;
        let mut copied = 0;
        while let Some(piece) = source.next_chunk().await {
            let piece = piece.map_err(in_words)?;
            copied += piece.len() as u64;
            if copied > size {
                bail!("the server sent more data than the file has");
            }
            target.write_all(&piece).await?;
        }
        target.flush().await?;
        if copied != size {
            bail!("the server sent {copied} of {size} bytes");
        }
        Ok(())
    }

    /// Give a file another name. It does not replace one that has that name.
    pub(crate) async fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        let renamed = self.client.rename(&self.tree, from, to).await;
        renamed.map_err(in_words)
    }

    pub(crate) async fn delete(&mut self, name: &str) -> Result<()> {
        let deleted = self.client.delete_file(&self.tree, name).await;
        deleted.map_err(in_words)
    }

    pub(crate) async fn push(&mut self, from: &Path, to: &str) -> Result<()> {
        let mut source = std::fs::File::open(from)?;
        let size = source.metadata()?.len();
        let mut next = || {
            let mut piece = Vec::with_capacity(PIECE);
            match (&mut source).take(PIECE as u64).read_to_end(&mut piece) {
                Ok(0) => None,
                Ok(_) => Some(Ok(piece)),
                Err(why) => Some(Err(why)),
            }
        };
        let written = self.client.write_file_streamed(&self.tree, to, &mut next);
        let written = written.await.map_err(in_words)?;
        if written != size {
            bail!("the server took {written} of {size} bytes");
        }
        Ok(())
    }

    /// The server closes everything by itself if this does not get through.
    pub(crate) async fn close(mut self) {
        let _ = self.client.disconnect_share(&self.tree).await;
    }
}

/// The domain and the name in `DOMAIN\name`. In `name@domain` they stay together, which servers read as well.
fn account(user: &str) -> (&str, &str) {
    user.split_once('\\').unwrap_or(("", user))
}

/// What went wrong, in words for whoever set the connector up, and without any that the server chose.
fn in_words(why: Error) -> anyhow::Error {
    if matches!(why, Error::EncryptionRequired) {
        return anyhow::anyhow!(
            "the server cannot encrypt the connection, for which it needs SMB 3. Turn that on there, or allow connections without encryption for this connector"
        );
    }
    let words = match why.kind() {
        ErrorKind::AuthRequired => "the server does not accept the username and password",
        ErrorKind::GuestSessionRefused => {
            "the server only offered a session as a guest. That is what some do if the username or password is wrong"
        }
        ErrorKind::AccessDenied => "the account is not allowed to do that",
        ErrorKind::NotFound => "there is no such share, folder, or file",
        ErrorKind::AlreadyExists => "there is a file with this name already",
        ErrorKind::SharingViolation => "somebody has the file open",
        ErrorKind::DiskFull => "the disk of the server is full",
        ErrorKind::TimedOut => "the server took too long",
        ErrorKind::ConnectionLost => "the server cannot be reached, or it ended the connection",
        ErrorKind::DfsReferral | ErrorKind::DfsTargetNotAllowed | ErrorKind::DfsTargetUnreachable => {
            "the files are on another server. Enter that one instead of the DFS address"
        }
        ErrorKind::SignatureInvalid | ErrorKind::NegotiateValidationFailed => {
            "an answer had no valid signature. Somebody may have changed it on the way"
        }
        _ => {
            tracing::debug!("SMB: {why:?}");
            "the server gave an answer that Gantry does not understand"
        }
    };
    anyhow::anyhow!("{words}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_domain_is_taken_from_the_username() {
        assert_eq!(account(r"AGENCY\svc-gantry"), ("AGENCY", "svc-gantry"));
        assert_eq!(account("svc@agency.gov.au"), ("", "svc@agency.gov.au"));
        assert_eq!(account("svc"), ("", "svc"));
    }

    #[tokio::test]
    async fn a_server_that_says_nothing_or_nonsense_is_given_up() {
        use tokio::io::AsyncReadExt;
        let cfg = |port, allow_unencrypted| MftEndpointConfig {
            endpoint: "127.0.0.1".to_string(),
            port: Some(port),
            username_or_client_id: Some("svc".to_string()),
            bucket_or_drive: Some("drop".to_string()),
            allow_unencrypted,
            ..Default::default()
        };
        let nonsense = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = nonsense.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = nonsense.accept().await.unwrap();
                let mut asked = [0; 512];
                let _ = stream.read(&mut asked).await;
                // A frame of 16 MB that never comes, and then the end.
                let _ = stream.write_all(&[0, 0xff, 0xff, 0xff, 1, 2, 3]).await;
            }
        });
        for allow_unencrypted in [false, true] {
            let cfg = cfg(port, allow_unencrypted);
            let connecting = Share::connect(&cfg, Some("x"));
            let done = tokio::time::timeout(Duration::from_secs(20), connecting).await;
            assert!(done.expect("it gives up").is_err());
        }

        let mut guest = cfg(port, false);
        guest.username_or_client_id = None;
        let why = Share::connect(&guest, None)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(why.contains("username required"), "{why}");
    }
}
