//! A connection to a Windows share, for the connectors. It speaks SMB 2 and 3, not SMB 1.
//!
//! What goes over it is signed and, unless the settings of the connector allow otherwise, encrypted. Nobody who
//! gave a name is signed in as a guest, and Gantry does not follow a share to another server.

use std::future::Future;
use std::io::{ErrorKind as ErrorKindOfIo, Read};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context as _, Result};
use async_trait::async_trait;
use gantry_models::MftEndpointConfig;
use smb2::client::Connection;
use smb2::transport::{
    ConnectOptions, ReceiveProgress, SendProgress, TcpTransport, TransportReceive, TransportSend,
};
use smb2::{Error, ErrorKind, RenameOptions, Session, Tree};
use tokio::io::AsyncWriteExt;
use tokio::sync::watch;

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

/// How an upload under a temporary name went.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Pushed {
    Completely,
    /// The server does not take the temporary name, or does not let Gantry rename files.
    OnlyDirectly,
}

pub(crate) struct Share {
    connection: Connection,
    tree: Tree,
    // The connection ends with it.
    _cord: watch::Sender<()>,
}

/// The library goes on with a connection in tasks of its own after everybody else has given up, and keeps files
/// open on the server meanwhile. So the connection itself ends as soon as the cord of it is dropped.
struct Corded {
    stream: Arc<TcpTransport>,
    cord: watch::Receiver<()>,
}

impl Corded {
    async fn unless_cut<T>(&self, work: impl Future<Output = smb2::Result<T>>) -> smb2::Result<T> {
        let mut cord = self.cord.clone();
        tokio::select! {
            // Nothing is ever sent, so this can only be the end of the cord.
            biased;
            _ = cord.changed() => Err(Error::Io(ErrorKindOfIo::ConnectionAborted.into())),
            done = work => done,
        }
    }
}

#[async_trait]
impl TransportSend for Corded {
    async fn send(&self, data: &[u8]) -> smb2::Result<()> {
        self.unless_cut(self.stream.send(data)).await
    }

    fn send_progress(&self) -> Option<Arc<SendProgress>> {
        self.stream.send_progress()
    }
}

#[async_trait]
impl TransportReceive for Corded {
    async fn receive(&self) -> smb2::Result<Vec<u8>> {
        self.unless_cut(self.stream.receive()).await
    }

    fn receive_progress(&self) -> Option<Arc<ReceiveProgress>> {
        self.stream.receive_progress()
    }
}

/// Whom to sign in where.
struct Account<'a> {
    host: &'a str,
    share: &'a str,
    domain: &'a str,
    name: &'a str,
    password: &'a str,
}

impl Share {
    pub(crate) async fn connect(cfg: &MftEndpointConfig, password: Option<&str>) -> Result<Self> {
        let host = cfg.endpoint.trim().trim_matches('/');
        let port = cfg.port.unwrap_or(445);
        let share = cfg.bucket_or_drive.as_deref().map(str::trim);
        let share = share.filter(|share| !share.is_empty());
        let share = share.context("SMB share name (bucket_or_drive) required")?;
        let user = cfg.username_or_client_id.as_deref().unwrap_or("").trim();
        let (domain, name) = account(user);
        let is_guest = name.is_empty() || name.eq_ignore_ascii_case("guest");
        if is_guest && !cfg.allow_unencrypted {
            bail!("SMB username required. Guests can only connect without encryption");
        }
        let account = Account {
            host,
            share,
            domain,
            name: if name.is_empty() { "guest" } else { name },
            password: password.unwrap_or(""),
        };

        let mut problem = None;
        for place in resolve(host, port).await? {
            let mut connected = Self::sign_in(place, &account, true).await;
            if cfg.allow_unencrypted && matches!(connected, Err(Error::EncryptionRequired)) {
                tracing::warn!("{host} cannot encrypt, so files go to and from it in the clear");
                connected = Self::sign_in(place, &account, false).await;
            }
            match connected {
                Ok(share) => return Ok(share),
                // Another address of the same server can only help if this one is not there.
                Err(why)
                    if matches!(why.kind(), ErrorKind::ConnectionLost | ErrorKind::TimedOut) =>
                {
                    problem = Some(why);
                }
                Err(why) => return Err(in_words(why).context(place_of(&account))),
            }
        }
        let problem = problem.map_or_else(|| anyhow::anyhow!("it has no address"), in_words);
        Err(problem.context(place_of(&account)))
    }

    async fn sign_in(
        place: SocketAddr,
        account: &Account<'_>,
        encrypt: bool,
    ) -> smb2::Result<Self> {
        let options = ConnectOptions::with_timeout(CONNECT_TIMEOUT);
        let stream = Arc::new(TcpTransport::connect_with(place, options).await?);
        let (sender, cord) = watch::channel(());
        let half = || Corded {
            stream: Arc::clone(&stream),
            cord: cord.clone(),
        };
        let (out, back) = (Box::new(half()), Box::new(half()));
        // With the name and not the address, because some servers want to hear their own.
        let mut connection = Connection::from_transport(out, back, account.host);
        // Files are compressed already.
        connection.set_compression_requested(false);
        connection.set_require_encryption(encrypt);
        connection.set_response_timeout(Some(ANSWER_TIMEOUT));
        connection.negotiate().await?;
        let Account {
            name,
            password,
            domain,
            share,
            ..
        } = account;
        Session::setup(&mut connection, name, password, domain).await?;
        let tree = Tree::connect(&mut connection, share).await?;
        Ok(Self {
            connection,
            tree,
            _cord: sender,
        })
    }

    /// The files in `folder`, without folders and links that the server shows as such.
    pub(crate) async fn list(&mut self, folder: &str) -> Result<Vec<Entry>> {
        let files = self.list_all(folder).await;
        files.with_context(|| format!("the folder '{folder}' cannot be read"))
    }

    async fn list_all(&mut self, folder: &str) -> Result<Vec<Entry>> {
        let connection = self.connection.clone();
        let reader = self.tree.open_directory_reader(connection, folder).await;
        let mut reader = reader.map_err(in_words)?;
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
        let opened = self.tree.download(&mut self.connection, from).await;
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
        self.rename_with(from, to, false).await
    }

    async fn rename_with(&mut self, from: &str, to: &str, replace: bool) -> Result<()> {
        let options = RenameOptions::new().replace_if_exists(replace);
        let connection = &mut self.connection;
        let renamed = self.tree.rename_with(connection, from, to, options).await;
        renamed.map_err(in_words)
    }

    pub(crate) async fn delete(&mut self, name: &str) -> Result<()> {
        let deleted = self.tree.delete_file(&mut self.connection, name).await;
        deleted.map_err(in_words)
    }

    /// Upload a file as `to`, which replaces one that is there. Nobody finds half of it under that name: it goes
    /// up as `part` first.
    pub(crate) async fn push(&mut self, from: &Path, part: &str, to: &str) -> Result<Pushed> {
        use ErrorKind::{AccessDenied, InvalidName, NotFound, Unsupported};
        if let Err(why) = self.write(from, part).await? {
            // Some servers only take files with certain names.
            if matches!(
                why.kind(),
                AccessDenied | InvalidName | NotFound | Unsupported
            ) {
                return Ok(Pushed::OnlyDirectly);
            }
            let _ = self.delete(part).await;
            return Err(in_words(why));
        }
        if self.rename_with(part, to, true).await.is_ok() {
            return Ok(Pushed::Completely);
        }
        let _ = self.delete(part).await;
        Ok(Pushed::OnlyDirectly)
    }

    /// Upload a file under its own name, for folders where nobody may rename files.
    pub(crate) async fn push_directly(&mut self, from: &Path, to: &str) -> Result<()> {
        self.write(from, to).await?.map_err(in_words)
    }

    /// The outer error is about the file here, and the inner one about the server.
    async fn write(&mut self, from: &Path, to: &str) -> Result<smb2::Result<()>> {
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
        let connection = &mut self.connection;
        let written = self.tree.write_file_streamed(connection, to, &mut next);
        let written = match written.await {
            Ok(written) => written,
            Err(why) => return Ok(Err(why)),
        };
        if written != size {
            bail!("the server took {written} of {size} bytes");
        }
        Ok(Ok(()))
    }

    /// Say goodbye. The work is done, so nobody has to know if the server does not answer.
    pub(crate) async fn close(mut self) {
        let goodbye = self.tree.disconnect(&mut self.connection);
        let _ = tokio::time::timeout(Duration::from_secs(2), goodbye).await;
    }
}

fn place_of(account: &Account<'_>) -> String {
    format!("the share '{}' on {}", account.share, account.host)
}

/// The domain and the name in `DOMAIN\name` or `DOMAIN/name`. In `name@domain` they stay together, which is how
/// Active Directory wants it.
fn account(user: &str) -> (&str, &str) {
    user.split_once(['\\', '/']).unwrap_or(("", user))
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
        assert_eq!(account("AGENCY/svc-gantry"), ("AGENCY", "svc-gantry"));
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
