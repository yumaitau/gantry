//! Native Managed File Transfer (MFT) connectors (Priority 2 Item 9):
//! - **SharePoint / OneDrive via Microsoft Graph** (OAuth2 client credentials + Graph DriveItem API)
//! - **SFTP pull/push** (a client of its own, which only talks to servers whose key is known)
//! - **SMB pull/push** to Windows shares (encrypted, with an account)
//!
//! All secret credentials are loaded strictly from `GANTRY_MFT_*` environment variables so secrets
//! are never persisted in SQLite or leaked on command lines.

use std::path::Path;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use gantry_models::{ConnectorKind, MftEndpointConfig};
use gantry_services::cdr::largest_file;
use gantry_services::net_guard::{is_metadata_host, is_never_a_server};

use crate::sftp::{Entry, Sftp};
use crate::smb::{Pushed, Share};
use gantry_services::with_plain_letters;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::sinks::is_official_entra_login_host;

/// The time to move files of this size: at least 30 seconds, and 1 MiB in a second.
pub(crate) fn time_to_move(bytes: usize) -> Duration {
    Duration::from_secs(30 + (bytes >> 20) as u64)
}

/// The time to fetch these files from a file server.
fn time_to_fetch(files: &[RemoteMftObject]) -> Duration {
    let sizes = files.iter().map(|file| file.size.unwrap_or(0));
    REMOTE_FETCH_TIMEOUT.max(time_to_move(sizes.sum::<u64>() as usize))
}
/// Maximum number of objects fetched in a single connector sweep.
pub const MAX_MFT_SWEEP_ITEMS: usize = 64;

/// A remote file discovered by an MFT connector ready for Gantry inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteMftObject {
    /// Remote identifier (S3 object key, Graph item ID, or relative filename).
    pub remote_key: String,
    /// Safe leaf filename for Gantry metadata & CDR.
    pub filename: String,
    /// Optional size reported by the remote store.
    pub size: Option<u64>,
    /// Opaque marker that changes when the remote file's content changes (ETag, or size and time).
    #[serde(default)]
    pub version: String,
    /// The store's own content tag, for deleting only the version that was downloaded.
    pub etag: Option<String>,
}

/// Validate that a secret environment variable name belongs strictly to the `GANTRY_MFT_*`
/// namespace (prevents exfiltrating `GANTRY_ADMIN_PASSWORD`, `GANTRY_SIGNING_KEY_PEM`, etc.).
pub fn is_allowed_mft_secret_env(var_name: &str) -> bool {
    let trimmed = var_name.trim();
    trimmed.starts_with("GANTRY_MFT_")
        && trimmed.len() > "GANTRY_MFT_".len()
        && trimmed.len() <= 128
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Check an address that a connector sends requests to, and return its host.
///
/// With `private`, credentials travel in the request itself, so plain HTTP is only allowed to this
/// machine (Azurite, tests).
pub(crate) fn check_endpoint(label: &str, raw: &str, private: bool) -> Result<String> {
    let url = reqwest::Url::parse(raw.trim())
        .ok()
        .filter(|url| matches!(url.scheme(), "http" | "https"))
        .with_context(|| format!("{label} must be an http:// or https:// URL"))?;
    if !url.username().is_empty() || url.password().is_some() {
        bail!("{label} must not contain a user name or password");
    }
    let host = url
        .host_str()
        .unwrap_or_default()
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    let ip = host.parse::<std::net::IpAddr>().ok();
    if is_metadata_host(&host) || ip.is_some_and(is_never_a_server) {
        bail!("{label} host '{host}' is not a file server");
    }
    if private && url.scheme() == "http" && !is_this_machine(&host) {
        bail!("{label} requires https:// for any host other than localhost");
    }
    Ok(host)
}

pub(crate) fn is_this_machine(host: &str) -> bool {
    host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Load a secret strictly from an allowlisted `GANTRY_MFT_*` environment variable.
pub fn resolve_mft_secret(cfg: &MftEndpointConfig) -> Result<Option<String>> {
    let Some(ref env_name) = cfg
        .secret_env
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    if !is_allowed_mft_secret_env(env_name) {
        bail!(
            "MFT secret_env '{env_name}' rejected: must start with 'GANTRY_MFT_' and contain only uppercase ASCII letters, digits, and underscores"
        );
    }
    match std::env::var(env_name) {
        Ok(val) if !val.is_empty() => Ok(Some(val)),
        _ => bail!("Required MFT secret environment variable '{env_name}' is not set"),
    }
}

/// Validate an MFT endpoint configuration before persisting or running a connector.
pub fn validate_mft_config(kind: ConnectorKind, cfg: &MftEndpointConfig) -> Result<()> {
    if let Some(env_name) = cfg
        .secret_env
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !is_allowed_mft_secret_env(env_name) {
            bail!(
                "MFT secret_env must start with 'GANTRY_MFT_' and contain only uppercase ASCII letters, digits, and underscores"
            );
        }
    }
    let endpoint = cfg.endpoint.trim();
    if endpoint.is_empty() {
        bail!("MFT endpoint must not be empty for connector kind '{kind}'");
    }
    if endpoint.chars().any(char::is_control) {
        bail!("MFT endpoint must not contain control characters");
    }
    for path_opt in [
        Some(cfg.remote_inbound_path.as_str()),
        cfg.remote_outbound_path.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if path_opt.contains("..") || path_opt.chars().any(char::is_control) {
            bail!("MFT remote path must not contain '..' traversal or control characters");
        }
        // They are not part of any name on Windows, or have a meaning in some programs.
        if kind == ConnectorKind::Smb && path_opt.contains(['"', ';', '!', '`', '|']) {
            bail!("SMB remote path must not contain any of: \" ; ! ` |");
        }
    }
    match kind {
        ConnectorKind::S3 => {
            check_endpoint("S3 endpoint", endpoint, false)?;
            if cfg
                .bucket_or_drive
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
            {
                bail!("S3 connector requires 'bucket_or_drive' (S3 bucket name)");
            }
        }
        ConnectorKind::AzureBlob => {
            check_endpoint("AzureBlob endpoint", endpoint, true)?;
            // This can name another storage account.
            if let Some(url) = cfg
                .remote_outbound_path
                .as_deref()
                .map(str::trim)
                .filter(|path| path.contains("://"))
            {
                check_endpoint("AzureBlob remote_outbound_path", url, true)?;
            }
            if cfg
                .bucket_or_drive
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
            {
                bail!("AzureBlob connector requires 'bucket_or_drive' (Azure Blob container name)");
            }
        }
        ConnectorKind::Sharepoint => {
            check_endpoint("SharePoint Graph endpoint", endpoint, true)?;
            if let Some(token_endpoint) = cfg
                .token_endpoint
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                // The client secret goes here.
                let host = check_endpoint("SharePoint token_endpoint", token_endpoint, true)?;
                if !is_this_machine(&host) && !is_official_entra_login_host(&host) {
                    bail!("SharePoint token_endpoint host '{host}' is not a Microsoft Entra ID sign-in host");
                }
            }
            if cfg
                .bucket_or_drive
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
            {
                bail!("SharePoint connector requires 'bucket_or_drive' (Microsoft Graph drive ID)");
            }
        }
        ConnectorKind::Sftp => {
            if endpoint.starts_with('-')
                || !endpoint
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
            {
                bail!("SFTP endpoint must be a valid hostname or IP address");
            }
        }
        ConnectorKind::Smb => {
            if endpoint.starts_with('-')
                || !endpoint.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'/' | b':')
                })
            {
                bail!("SMB endpoint must be the name or address of a server");
            }
            let host = endpoint.trim_matches('/');
            if host.contains('/') {
                bail!("SMB endpoint is only the server. The share goes into bucket_or_drive, and folders into the paths");
            }
            if host.contains(':') && host.parse::<std::net::Ipv6Addr>().is_err() {
                bail!("SMB endpoint is only the server. Its port goes into port");
            }
        }
        ConnectorKind::WatchedFolder | ConnectorKind::ScheduledPull => {}
    }
    Ok(())
}

/// Returns `true` when a scheduled connector is due to run based on `last_run` and
/// `poll_interval_secs`.
pub fn is_connector_due(
    last_run: Option<DateTime<Utc>>,
    poll_interval_secs: u64,
    now: DateTime<Utc>,
) -> bool {
    let interval = poll_interval_secs.max(10) as i64;
    match last_run {
        None => true,
        Some(ts) => now.signed_duration_since(ts).num_seconds() >= interval,
    }
}

pub(crate) fn sanitize_leaf_filename(raw: &str) -> String {
    let leaf = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("object.bin")
        .trim();
    const MAX_CHARS: usize = 128;
    // `é` becomes `e`, because not every server takes other letters.
    let plain = with_plain_letters(leaf);
    let mut clean: String = plain
        .as_deref()
        .unwrap_or(leaf)
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.len() > MAX_CHARS {
        // The extension decides how the file is checked and opened, so shorten what comes before it.
        let ext_at = clean.rfind('.').filter(|at| clean.len() - at <= 16);
        let ext = ext_at.map_or(String::new(), |at| clean[at..].to_string());
        clean.truncate(MAX_CHARS - ext.len());
        clean.push_str(&ext);
    }
    if clean.is_empty() || clean == "." || clean == ".." {
        "object.bin".to_string()
    } else {
        clean
    }
}

pub(crate) fn sha256_hex_bytes(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Pure-Rust RFC 2104 HMAC-SHA256 using `sha2::Sha256`.
pub(crate) fn hmac_sha256_raw(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_LEN: usize = 64;
    let mut k_block = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        let h = Sha256::digest(key);
        k_block[..32].copy_from_slice(&h);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK_LEN];
    let mut opad = [0x5cu8; BLOCK_LEN];
    for i in 0..BLOCK_LEN {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

pub(crate) fn uri_encode_aws(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let keep = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || (!encode_slash && b == b'/');
        if keep {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Local filename for a pulled object. Objects can share a leaf name (`a/r.pdf`, `b/r.pdf`) or
/// differ only in characters that sanitising removes, so those get a prefix derived from the key.
pub fn local_name_for_remote(obj: &RemoteMftObject, taken: bool) -> String {
    let leaf = original_name(obj.remote_key.rsplit('/').next().unwrap_or_default());
    if !taken && leaf == obj.filename {
        obj.filename.clone()
    } else {
        let digest = sha256_hex_bytes(obj.remote_key.as_bytes());
        format!("{}_{}", &digest[..12], obj.filename)
    }
}

// ============================================================================
// 1. Microsoft SharePoint / OneDrive via Microsoft Graph API
// ============================================================================

#[derive(Debug, Deserialize)]
struct GraphTokenResp {
    access_token: String,
}

#[derive(Debug, Deserialize)]
struct GraphChildrenResp {
    #[serde(default)]
    value: Vec<GraphDriveItem>,
    #[serde(default, rename = "@odata.nextLink")]
    next_link: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GraphDriveItem {
    id: String,
    name: String,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    file: Option<serde_json::Value>,
    #[serde(default, rename = "eTag")]
    etag: Option<String>,
    #[serde(default, rename = "lastModifiedDateTime")]
    last_modified: Option<String>,
}

/// Acquire a Microsoft Graph OAuth2 client-credentials bearer token.
pub async fn sharepoint_acquire_token(
    http: &reqwest::Client,
    cfg: &MftEndpointConfig,
    client_secret: &str,
) -> Result<String> {
    let client_id = cfg
        .username_or_client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("SharePoint client_id (username_or_client_id) required"))?;
    let token_url = match cfg
        .token_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(custom) => custom.to_string(),
        None => {
            let tenant = cfg
                .region_or_tenant
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!("SharePoint Entra tenant ID (region_or_tenant) required")
                })?;
            format!("https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token")
        }
    };

    let resp = http
        .post(&token_url)
        .timeout(Duration::from_secs(15))
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", client_id),
            ("client_secret", client_secret),
            ("scope", "https://graph.microsoft.com/.default"),
        ])
        .send()
        .await
        .context("Microsoft Graph token request failed")?;
    if !resp.status().is_success() {
        bail!(
            "Microsoft Graph token endpoint returned HTTP {}",
            resp.status()
        );
    }
    let parsed: GraphTokenResp = resp
        .json()
        .await
        .context("invalid Microsoft Graph token JSON")?;
    Ok(parsed.access_token)
}

/// List the first page of files in a SharePoint Document Library folder via Microsoft Graph.
pub async fn sharepoint_list_files(
    http: &reqwest::Client,
    cfg: &MftEndpointConfig,
    bearer_token: &str,
) -> Result<Vec<RemoteMftObject>> {
    Ok(sharepoint_list_page(http, cfg, bearer_token, None).await?.0)
}

/// List one page of files, returning the link to the next page if there is one.
pub async fn sharepoint_list_page(
    http: &reqwest::Client,
    cfg: &MftEndpointConfig,
    bearer_token: &str,
    next_link: Option<&str>,
) -> Result<(Vec<RemoteMftObject>, Option<String>)> {
    let base = cfg.endpoint.trim().trim_end_matches('/');
    let drive_id = cfg
        .bucket_or_drive
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("SharePoint drive ID required"))?;
    let folder = cfg.remote_inbound_path.trim().trim_matches('/');
    let url = if let Some(link) = next_link {
        // The bearer token goes with this request, so never follow a link to another host.
        if !link.starts_with(&format!("{base}/")) {
            bail!("SharePoint next-page link points outside the configured endpoint");
        }
        link.to_string()
    } else if folder.is_empty() {
        format!("{base}/v1.0/drives/{drive_id}/root/children?$top={MAX_MFT_SWEEP_ITEMS}")
    } else {
        format!(
            "{base}/v1.0/drives/{drive_id}/root:/{}:/children?$top={MAX_MFT_SWEEP_ITEMS}",
            uri_encode_aws(folder, false)
        )
    };
    let resp = http
        .get(&url)
        .bearer_auth(bearer_token)
        .timeout(Duration::from_secs(20))
        .send()
        .await
        .context("SharePoint list children request failed")?;
    if !resp.status().is_success() {
        bail!("SharePoint Graph list returned HTTP {}", resp.status());
    }
    let parsed: GraphChildrenResp = resp
        .json()
        .await
        .context("invalid SharePoint children JSON")?;
    let files = parsed
        .value
        .into_iter()
        .filter(|item| item.file.is_some())
        .map(|item| RemoteMftObject {
            remote_key: item.id,
            filename: sanitize_leaf_filename(&item.name),
            size: item.size,
            version: item.etag.or(item.last_modified).unwrap_or_default(),
            etag: None,
        })
        .collect();
    Ok((files, parsed.next_link))
}

/// Download a SharePoint DriveItem by ID via Microsoft Graph `/content`.
pub async fn sharepoint_download_item(
    http: &reqwest::Client,
    cfg: &MftEndpointConfig,
    bearer_token: &str,
    item_id: &str,
) -> Result<Vec<u8>> {
    let base = cfg.endpoint.trim().trim_end_matches('/');
    let drive_id = cfg
        .bucket_or_drive
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("SharePoint drive ID required"))?;
    let url = format!("{base}/v1.0/drives/{drive_id}/items/{item_id}/content");
    let mut resp = http
        .get(&url)
        .bearer_auth(bearer_token)
        .timeout(time_to_move(largest_file()))
        .send()
        .await
        .context("SharePoint download request failed")?;
    // Graph answers `/content` with a redirect to a short-lived pre-authenticated URL. The shared
    // client never follows redirects, so follow this one hop here, without the bearer token.
    if resp.status().is_redirection() {
        let location = resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| anyhow::anyhow!("SharePoint redirect without a Location header"))?
            .to_string();
        if !location.starts_with("https://") && !location.starts_with(&format!("{base}/")) {
            bail!("SharePoint redirected the download to a non-HTTPS URL");
        }
        resp = http
            .get(&location)
            .timeout(time_to_move(largest_file()))
            .send()
            .await
            .context("SharePoint redirected download failed")?;
    }
    if !resp.status().is_success() {
        bail!("SharePoint Graph download returned HTTP {}", resp.status());
    }
    let mut data = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if data.len().saturating_add(chunk.len()) > largest_file() {
            bail!("SharePoint file exceeds {}-byte limit", largest_file());
        }
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}

/// Upload a cleaned file to a SharePoint Document Library folder via Microsoft Graph.
pub async fn sharepoint_upload_item(
    http: &reqwest::Client,
    cfg: &MftEndpointConfig,
    bearer_token: &str,
    filename: &str,
    bytes: &[u8],
) -> Result<()> {
    let base = cfg.endpoint.trim().trim_end_matches('/');
    let drive_id = cfg
        .bucket_or_drive
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("SharePoint drive ID required"))?;
    let folder = cfg
        .remote_outbound_path
        .as_deref()
        .unwrap_or("released")
        .trim()
        .trim_matches('/');
    let safe_name = sanitize_leaf_filename(filename);
    let rel_path = if folder.is_empty() {
        safe_name
    } else {
        format!("{folder}/{safe_name}")
    };
    let url = format!(
        "{base}/v1.0/drives/{drive_id}/root:/{}:/content",
        uri_encode_aws(&rel_path, false)
    );
    let resp = http
        .put(&url)
        .bearer_auth(bearer_token)
        .header("content-type", "application/octet-stream")
        .timeout(time_to_move(bytes.len()))
        .body(bytes.to_vec())
        .send()
        .await
        .context("SharePoint upload request failed")?;
    if !resp.status().is_success() {
        bail!("SharePoint Graph upload returned HTTP {}", resp.status());
    }
    Ok(())
}

// ============================================================================
// 2. SFTP Connector
// ============================================================================

/// Timeout for one SFTP or SMB session that only lists or deletes.
const REMOTE_COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
/// The least time for one SFTP or SMB session that downloads a batch of files.
const REMOTE_FETCH_TIMEOUT: Duration = Duration::from_secs(300);

/// Do `work` on the SFTP server, within `limit` for all of it.
async fn on_sftp<T>(
    cfg: &MftEndpointConfig,
    limit: Duration,
    work: impl AsyncFnOnce(&Sftp) -> Result<T>,
) -> Result<T> {
    validate_mft_config(ConnectorKind::Sftp, cfg)?;
    let passphrase = resolve_mft_secret(cfg)?;
    let all = async {
        let server = Sftp::connect(cfg, passphrase.as_deref()).await?;
        work(&server).await
    };
    let done = tokio::time::timeout(limit, all).await;
    done.context("SFTP operation timed out")?
}

/// Whether a remote name is safe to use on an SFTP or SMB server.
///
/// Rejects quoting, globbing, and command separators, so a file name chosen by the remote party
/// can only ever refer to that one file.
fn is_safe_remote_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && !name
            .chars()
            .any(|c| c.is_control() || matches!(c, '"' | '\\' | '/' | ';' | '*' | '?' | '[' | ']'))
}

/// The name of a file while it is being uploaded as `name`. Gantry and others skip names that end like this. A
/// second try has the same one, so that nothing piles up.
fn partial_name(name: &str) -> String {
    let tag = hex::encode(Sha256::digest(name));
    format!(".gantry-{}.part", &tag[..CLAIM_TAG_LEN])
}

/// Said when a file goes up under its own name, because receivers can then find half of it.
fn warn_about_direct_push(to: &str) {
    tracing::warn!("the server does not let Gantry upload '{to}' under another name first, so it goes up directly");
}

const CLAIM_SUFFIX: &str = ".gantry-claim";
const CLAIM_TAG_LEN: usize = 12;

/// The file under the private name it is given before it is downloaded and deleted, so that a
/// replacement uploaded in the meantime keeps the original name and is never deleted unread.
///
/// A file that already has such a name, left by an interrupted sweep, keeps it. Returns `None`
/// when the new name would be too long.
pub fn claimed_file(file: &RemoteMftObject) -> Option<RemoteMftObject> {
    if is_claimed(file) {
        return Some(file.clone());
    }
    let tag = uuid::Uuid::new_v4().simple().to_string();
    let remote_key = format!(
        "{}.{}{CLAIM_SUFFIX}",
        file.remote_key,
        &tag[..CLAIM_TAG_LEN]
    );
    is_safe_remote_name(&remote_key).then(|| RemoteMftObject {
        remote_key,
        ..file.clone()
    })
}

/// Whether a file has the private name that [`claimed_file`] gives.
pub fn is_claimed(file: &RemoteMftObject) -> bool {
    original_name(&file.remote_key) != file.remote_key
}

/// The name a file had before [`claimed_file`] renamed it.
fn original_name(name: &str) -> &str {
    name.strip_suffix(CLAIM_SUFFIX)
        .and_then(|rest| rest.rsplit_once('.'))
        .filter(|(original, tag)| {
            !original.is_empty()
                && tag.len() == CLAIM_TAG_LEN
                && tag.bytes().all(|b| b.is_ascii_hexdigit())
        })
        .map_or(name, |(original, _)| original)
}

fn remote_inbound_dir(cfg: &MftEndpointConfig) -> Result<&str> {
    let dir = cfg.remote_inbound_path.trim();
    if dir.contains(['"', '\\', ';', '*', '?', '[', ']', '\n', '\r']) || dir.contains("..") {
        bail!("Unsafe remote inbound path");
    }
    Ok(dir)
}

/// The path of `name` in the inbound folder.
fn sftp_path(folder: &str, name: &str) -> Result<String> {
    if !is_safe_remote_name(name) {
        bail!("Unsafe SFTP file name");
    }
    Ok(match folder.trim_end_matches('/') {
        "" if folder.is_empty() => name.to_string(),
        folder => format!("{folder}/{name}"),
    })
}

async fn sftp_listing(server: &Sftp, folder: &str) -> Result<Vec<RemoteMftObject>> {
    let object = |file: Entry| RemoteMftObject {
        filename: sanitize_leaf_filename(original_name(&file.name)),
        version: format!("{};{}", file.size.unwrap_or(0), file.changed.unwrap_or(0)),
        size: file.size,
        etag: None,
        remote_key: file.name,
    };
    Ok(server.list(folder).await?.into_iter().map(object).collect())
}

/// List regular files in the SFTP inbound directory.
pub async fn sftp_list_files(cfg: &MftEndpointConfig) -> Result<Vec<RemoteMftObject>> {
    let folder = remote_inbound_dir(cfg)?;
    on_sftp(cfg, REMOTE_COMMAND_TIMEOUT, async |server| {
        sftp_listing(server, folder).await
    })
    .await
}

/// Rename files as given in `renames`, download `files` into `dest_dir`, naming each by its index,
/// then list the inbound directory again so the caller can tell whether anything changed.
///
/// One file that cannot be renamed or read does not keep the others from it.
pub async fn sftp_fetch_files(
    cfg: &MftEndpointConfig,
    renames: &[(&str, &str)],
    files: &[RemoteMftObject],
    dest_dir: &Path,
) -> Result<Vec<RemoteMftObject>> {
    let folder = remote_inbound_dir(cfg)?;
    let path = |name: &str| sftp_path(folder, name);
    let renames = renames
        .iter()
        .map(|(from, to)| Ok((path(from)?, path(to)?)));
    let renames = renames.collect::<Result<Vec<_>>>()?;
    let sources = files
        .iter()
        .map(|file| Ok((path(&file.remote_key)?, file.size.unwrap_or(0))));
    let sources = sources.collect::<Result<Vec<_>>>()?;
    on_sftp(cfg, time_to_fetch(files), async |server| {
        for (from, to) in &renames {
            if let Err(why) = server.rename(from, to).await {
                tracing::debug!("'{from}' was not renamed: {why:#}");
            }
        }
        for (index, (from, size)) in sources.iter().enumerate() {
            let to = dest_dir.join(index.to_string());
            if let Err(why) = server.fetch(from, &to, *size).await {
                tracing::debug!("'{from}' was not downloaded: {why:#}");
                // Half of a file must not be taken for all of it.
                let _ = tokio::fs::remove_file(&to).await;
            }
        }
        sftp_listing(server, folder).await
    })
    .await
}

/// Delete `files` from the SFTP inbound directory and return what is left there.
pub async fn sftp_delete_files(
    cfg: &MftEndpointConfig,
    files: &[RemoteMftObject],
) -> Result<Vec<RemoteMftObject>> {
    let folder = remote_inbound_dir(cfg)?;
    let paths = files.iter().map(|file| sftp_path(folder, &file.remote_key));
    let paths = paths.collect::<Result<Vec<_>>>()?;
    on_sftp(cfg, REMOTE_COMMAND_TIMEOUT, async |server| {
        for path in &paths {
            if let Err(why) = server.delete(path).await {
                tracing::debug!("'{path}' was not deleted: {why:#}");
            }
        }
        sftp_listing(server, folder).await
    })
    .await
}

/// Push a cleaned file from `local_src` to an SFTP server.
pub async fn sftp_push_file(
    cfg: &MftEndpointConfig,
    local_src: &Path,
    remote_dest: &str,
) -> Result<()> {
    if remote_dest.contains(['\n', '\r', '"']) || remote_dest.contains("..") {
        bail!("Unsafe SFTP destination path");
    }
    let size = tokio::fs::metadata(local_src).await?.len();
    let limit = time_to_move(size as usize);
    let part = match remote_dest.rsplit_once('/') {
        Some((folder, name)) => format!("{folder}/{}", partial_name(name)),
        None => partial_name(remote_dest),
    };
    let pushed = on_sftp(cfg, limit, async |server| {
        server.push(local_src, &part, remote_dest).await
    });
    if pushed.await? == Pushed::Completely {
        return Ok(());
    }
    warn_about_direct_push(remote_dest);
    on_sftp(cfg, limit, async |server| {
        server.push_directly(local_src, remote_dest).await
    })
    .await
}

// ============================================================================
// 3. SMB Connector
// ============================================================================

/// Do `work` on the share, within `limit` for all of it.
async fn on_smb<T>(
    cfg: &MftEndpointConfig,
    password: Option<&str>,
    limit: Duration,
    work: impl AsyncFnOnce(&mut Share) -> Result<T>,
) -> Result<T> {
    validate_mft_config(ConnectorKind::Smb, cfg)?;
    let end = tokio::time::Instant::now() + limit;
    let connected = tokio::time::timeout_at(end, Share::connect(cfg, password)).await;
    let mut share = connected.context("SMB operation timed out")??;
    let done = tokio::time::timeout_at(end, work(&mut share)).await;
    let done = done.context("SMB operation timed out")?;
    // Not within the limit: what was done stays done.
    share.close().await;
    done
}

/// The path of `name` in a folder of the share. An empty `folder` is the share itself.
fn smb_path(folder: &str, name: &str) -> Result<String> {
    if !is_safe_remote_name(name) {
        bail!("Unsafe SMB file name");
    }
    Ok(match folder {
        "" => name.to_string(),
        folder => format!("{folder}/{name}"),
    })
}

fn smb_inbound_dir(cfg: &MftEndpointConfig) -> Result<&str> {
    Ok(remote_inbound_dir(cfg)?.trim_matches('/'))
}

async fn smb_listing(share: &mut Share, folder: &str) -> Result<Vec<RemoteMftObject>> {
    let files = share.list(folder).await?.into_iter();
    Ok(files
        .map(|file| RemoteMftObject {
            filename: sanitize_leaf_filename(original_name(&file.name)),
            version: format!("{};{}", file.size, file.changed),
            size: Some(file.size),
            etag: None,
            remote_key: file.name,
        })
        .collect())
}

/// List files in the SMB inbound directory.
pub async fn smb_list_files(
    cfg: &MftEndpointConfig,
    password: Option<&str>,
) -> Result<Vec<RemoteMftObject>> {
    let folder = smb_inbound_dir(cfg)?;
    on_smb(cfg, password, REMOTE_COMMAND_TIMEOUT, async |share| {
        smb_listing(share, folder).await
    })
    .await
}

/// Rename files as given in `renames`, download `files` into `dest_dir`, naming each by its index,
/// then list the inbound directory again so the caller can tell whether anything changed.
///
/// One file that cannot be renamed or read does not keep the others from it.
pub async fn smb_fetch_files(
    cfg: &MftEndpointConfig,
    password: Option<&str>,
    renames: &[(&str, &str)],
    files: &[RemoteMftObject],
    dest_dir: &Path,
) -> Result<Vec<RemoteMftObject>> {
    let folder = smb_inbound_dir(cfg)?;
    let path = |name: &str| smb_path(folder, name);
    let renames = renames
        .iter()
        .map(|(from, to)| Ok((path(from)?, path(to)?)));
    let renames = renames.collect::<Result<Vec<_>>>()?;
    let sources = files
        .iter()
        .map(|file| Ok((path(&file.remote_key)?, file.size.unwrap_or(0))));
    let sources = sources.collect::<Result<Vec<_>>>()?;
    on_smb(cfg, password, time_to_fetch(files), async |share| {
        for (from, to) in &renames {
            if let Err(why) = share.rename(from, to).await {
                tracing::debug!("'{from}' was not renamed: {why:#}");
            }
        }
        for (index, (from, size)) in sources.iter().enumerate() {
            let to = dest_dir.join(index.to_string());
            if let Err(why) = share.fetch(from, &to, *size).await {
                tracing::debug!("'{from}' was not downloaded: {why:#}");
                // Half of a file must not be taken for all of it.
                let _ = tokio::fs::remove_file(&to).await;
            }
        }
        smb_listing(share, folder).await
    })
    .await
}

/// Delete `files` from the SMB inbound directory and return what is left there.
pub async fn smb_delete_files(
    cfg: &MftEndpointConfig,
    password: Option<&str>,
    files: &[RemoteMftObject],
) -> Result<Vec<RemoteMftObject>> {
    let folder = smb_inbound_dir(cfg)?;
    let paths = files.iter().map(|file| smb_path(folder, &file.remote_key));
    let paths = paths.collect::<Result<Vec<_>>>()?;
    on_smb(cfg, password, REMOTE_COMMAND_TIMEOUT, async |share| {
        for path in &paths {
            if let Err(why) = share.delete(path).await {
                tracing::debug!("'{path}' was not deleted: {why:#}");
            }
        }
        smb_listing(share, folder).await
    })
    .await
}

/// Push a cleaned file to an SMB share.
pub async fn smb_push_file(
    cfg: &MftEndpointConfig,
    password: Option<&str>,
    local_src: &Path,
    remote_filename: &str,
) -> Result<()> {
    let name = sanitize_leaf_filename(remote_filename);
    let folder = cfg.remote_outbound_path.as_deref().unwrap_or("").trim();
    let folder = folder.replace('\\', "/");
    let path = |name: &str| match folder.trim_matches('/') {
        "" => name.to_string(),
        folder => format!("{folder}/{name}"),
    };
    let (part, to) = (path(&partial_name(&name)), path(&name));
    let size = tokio::fs::metadata(local_src).await?.len();
    let limit = time_to_move(size as usize);
    let pushed = on_smb(cfg, password, limit, async |share| {
        share.push(local_src, &part, &to).await
    });
    if pushed.await? == Pushed::Completely {
        return Ok(());
    }
    warn_about_direct_push(&to);
    on_smb(cfg, password, limit, async |share| {
        share.push_directly(local_src, &to).await
    })
    .await
}

/// Why a remote file cannot be pulled, or `None` if it can.
pub fn remote_file_problem(file: &RemoteMftObject) -> Option<&'static str> {
    if !is_safe_remote_name(&file.remote_key) {
        return Some("file name contains unsupported characters");
    }
    is_too_large(file).then_some(TOO_LARGE_PROBLEM)
}

pub const TOO_LARGE_PROBLEM: &str = "file exceeds the connector size limit";

/// Whether the server lists a file as larger than a connector will download.
pub fn is_too_large(file: &RemoteMftObject) -> bool {
    file.size.is_some_and(|s| s > largest_file() as u64)
}

/// Whether a remote name follows a common convention for an upload still in progress.
pub fn is_partial_upload_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with('.')
        || [".part", ".partial", ".filepart", ".tmp", ".crdownload"]
            .iter()
            .any(|suffix| lower.ends_with(suffix))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn long_names_are_shortened_without_losing_their_extension() {
        let name = format!("{}.csv", "n".repeat(240));
        let short = sanitize_leaf_filename(&name);
        assert_eq!((short.len(), short.ends_with("n.csv")), (128, true));
        assert_eq!(sanitize_leaf_filename(&"n".repeat(240)).len(), 128);
        assert_eq!(sanitize_leaf_filename("a/b c.csv"), "b_c.csv");
        assert_eq!(sanitize_leaf_filename("Résumé.docx"), "Resume.docx");
    }

    #[test]
    fn validates_mft_secret_env_namespace_and_schedule_due() {
        assert!(is_allowed_mft_secret_env("GANTRY_MFT_S3_SECRET"));
        assert!(!is_allowed_mft_secret_env("GANTRY_ADMIN_PASSWORD"));
        assert!(!is_allowed_mft_secret_env("AWS_SECRET_ACCESS_KEY"));
        assert!(!is_allowed_mft_secret_env("GANTRY_MFT_"));
        assert!(!is_allowed_mft_secret_env("GANTRY_MFT_lower"));

        let now = Utc::now();
        assert!(is_connector_due(None, 60, now));
        assert!(!is_connector_due(
            Some(now - chrono::Duration::seconds(30)),
            60,
            now
        ));
        assert!(is_connector_due(
            Some(now - chrono::Duration::seconds(65)),
            60,
            now
        ));
    }

    #[test]
    fn rejects_unsafe_names() {
        for bad in [
            "a\"b",
            "x; del *",
            "a*",
            "..",
            "",
            "a/b",
            "a\\b",
            "new\nline",
        ] {
            assert!(!is_safe_remote_name(bad), "{bad:?}");
        }
        assert!(is_partial_upload_name("big.iso.filepart"));
        assert!(is_partial_upload_name(".report.pdf.Xy12"));
        assert!(!is_partial_upload_name("report.pdf"));
    }

    #[test]
    fn pulled_objects_never_share_a_local_name() {
        let obj = |k: &str| RemoteMftObject {
            remote_key: k.to_string(),
            filename: sanitize_leaf_filename(k),
            size: None,
            version: String::new(),
            etag: None,
        };
        assert_eq!(local_name_for_remote(&obj("a/r.pdf"), false), "r.pdf");
        assert_ne!(
            local_name_for_remote(&obj("a/r.pdf"), true),
            local_name_for_remote(&obj("b/r.pdf"), true)
        );
        assert_ne!(
            local_name_for_remote(&obj("é.pdf"), false),
            local_name_for_remote(&obj("ü.pdf"), false)
        );
    }

    #[test]
    fn refuses_cleartext_azure_and_smb_command_injection() {
        let mut cfg = MftEndpointConfig {
            endpoint: "http://acct.blob.core.windows.net".to_string(),
            bucket_or_drive: Some("inbound".to_string()),
            ..Default::default()
        };
        assert!(validate_mft_config(ConnectorKind::AzureBlob, &cfg).is_err());
        cfg.endpoint = "http://127.0.0.1:10000".to_string();
        assert!(validate_mft_config(ConnectorKind::AzureBlob, &cfg).is_ok());
        // This only looks local: "localhost" is a user name here.
        cfg.endpoint = "http://localhost:x@acct.example.org".to_string();
        assert!(validate_mft_config(ConnectorKind::AzureBlob, &cfg).is_err());
        cfg.endpoint = "https://acct.blob.core.windows.net".to_string();
        cfg.remote_outbound_path = Some("outbound/reports".to_string());
        assert!(validate_mft_config(ConnectorKind::AzureBlob, &cfg).is_ok());
        cfg.remote_outbound_path = Some("http://other.blob.core.windows.net/out".to_string());
        assert!(validate_mft_config(ConnectorKind::AzureBlob, &cfg).is_err());
        cfg.endpoint = "//fs/share".to_string();
        cfg.remote_outbound_path = Some("x\"; put /etc/passwd p; put \"y".to_string());
        assert!(validate_mft_config(ConnectorKind::Smb, &cfg).is_err());
    }

    #[test]
    fn credentials_only_go_where_they_should() {
        let mut cfg = MftEndpointConfig {
            endpoint: "https://graph.microsoft.com".to_string(),
            bucket_or_drive: Some("drive".to_string()),
            ..Default::default()
        };
        let sharepoint = |cfg: &MftEndpointConfig| {
            validate_mft_config(ConnectorKind::Sharepoint, cfg).map_err(|e| e.to_string())
        };
        assert_eq!(sharepoint(&cfg), Ok(()));
        for ok in [
            "https://login.microsoftonline.com/t/oauth2/v2.0/token",
            "http://127.0.0.1:9/token",
        ] {
            cfg.token_endpoint = Some(ok.to_string());
            assert_eq!(sharepoint(&cfg), Ok(()), "{ok}");
        }
        for bad in [
            "https://collector.example.org/token",
            "http://login.microsoftonline.com/t/oauth2/v2.0/token",
            "https://login.microsoftonline.com@collector.example.org/token",
        ] {
            cfg.token_endpoint = Some(bad.to_string());
            assert!(sharepoint(&cfg).is_err(), "{bad}");
        }
        cfg.token_endpoint = None;
        cfg.endpoint = "http://graph.microsoft.com".to_string();
        assert!(sharepoint(&cfg).is_err());

        for (endpoint, accepted) in [
            ("https://s3.ap-southeast-2.amazonaws.com", true),
            ("http://minio.example.org:9000", true),
            ("http://10.0.0.5:9000", true),
            ("http://169.254.169.254", false),
            ("http://[::ffff:169.254.169.254]", false),
            ("http://2852039166", false),
            ("http://metadata.google.internal", false),
            ("file:///etc/passwd", false),
        ] {
            cfg.endpoint = endpoint.to_string();
            assert_eq!(
                validate_mft_config(ConnectorKind::S3, &cfg).is_ok(),
                accepted,
                "{endpoint}"
            );
        }
    }

    #[tokio::test]
    async fn sharepoint_roundtrip() {
        // Answers the token, the listing, the download, and the upload.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let (status, ct, body) = if first_line.starts_with("POST /oauth2/token") {
                        (
                            "200 OK",
                            "application/json",
                            r#"{"access_token":"mock-graph-token"}"#,
                        )
                    } else if first_line.starts_with("GET /v1.0/drives/drv1/root") {
                        (
                            "200 OK",
                            "application/json",
                            r#"{"value":[{"id":"item-1","name":"brief.txt","size":9,"file":{}}]}"#,
                        )
                    } else if first_line.starts_with("GET /v1.0/drives/drv1/items/item-1/content") {
                        ("200 OK", "application/octet-stream", "sp-bytes!")
                    } else if first_line
                        .starts_with("PUT /v1.0/drives/drv1/root:/clean/brief.txt:/content")
                    {
                        ("201 Created", "application/json", r#"{"id":"item-2"}"#)
                    } else {
                        ("404 Not Found", "text/plain", "not found")
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let http = reqwest::Client::new();
        let sp_cfg = MftEndpointConfig {
            endpoint: format!("http://{addr}"),
            token_endpoint: Some(format!("http://{addr}/oauth2/token")),
            username_or_client_id: Some("client-1".to_string()),
            bucket_or_drive: Some("drv1".to_string()),
            remote_inbound_path: "inbox".to_string(),
            remote_outbound_path: Some("clean".to_string()),
            ..Default::default()
        };
        let token = sharepoint_acquire_token(&http, &sp_cfg, "client-sec")
            .await
            .unwrap();
        assert_eq!(token, "mock-graph-token");
        let sp_items = sharepoint_list_files(&http, &sp_cfg, &token).await.unwrap();
        assert_eq!(sp_items.len(), 1);
        assert_eq!(sp_items[0].filename, "brief.txt");
        let sp_bytes = sharepoint_download_item(&http, &sp_cfg, &token, &sp_items[0].remote_key)
            .await
            .unwrap();
        assert_eq!(sp_bytes, b"sp-bytes!");
        sharepoint_upload_item(&http, &sp_cfg, &token, "brief.txt", &sp_bytes)
            .await
            .unwrap();
    }
}
