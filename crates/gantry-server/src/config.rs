use std::path::PathBuf;

use clap::builder::BoolishValueParser;
use clap::{ArgAction, CommandFactory, FromArgMatches, Parser};

/// The largest value of `--max-file-mib`.
pub const MOST_FILE_MIB: u32 = 2048;

/// Gantry server CLI & environment configuration.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "gantry",
    version,
    about = "Gantry: Automated file triage and malware analysis pipeline"
)]
pub struct ServerConfig {
    /// Socket address to bind the HTTP/WebSocket server on.
    #[arg(long, env = "GANTRY_BIND", default_value = "127.0.0.1:8080")]
    pub bind: String,

    /// External ingress peer policy reported for the HTTP listener (`open`, `policy_disabled`,
    /// `unrestricted_rule`, `network_policy`, or `network_policy:<N>` where N >= 1). Set by the
    /// Helm chart or orchestrator to describe external network rules; Gantry does not enforce IP
    /// filtering from this setting.
    #[arg(long, env = "GANTRY_HTTP_PEER_POLICY")]
    pub http_peer_policy: Option<String>,

    /// Optional PEM certificate chain path to enable native HTTPS TLS 1.3 on `--bind`.
    #[arg(long, env = "GANTRY_TLS_CERT")]
    pub tls_cert: Option<PathBuf>,

    /// Optional PEM private key path paired with `--tls-cert` for native HTTPS TLS 1.3.
    #[arg(long, env = "GANTRY_TLS_KEY")]
    pub tls_key: Option<PathBuf>,

    /// Optional PEM client CA certificate bundle enabling mandatory Mutual TLS (mTLS)
    /// client-certificate authentication on HTTPS.
    #[arg(long, env = "GANTRY_TLS_CLIENT_CA")]
    pub tls_client_ca: Option<PathBuf>,

    /// Oldest version of TLS that clients of the console, the ICAP gateway, and the mail gateway may use
    /// (`1.2` or `1.3`). ISM-1139 asks for `1.3`.
    #[arg(long, env = "GANTRY_TLS_MIN_VERSION", default_value = "1.2", value_parser = ["1.2", "1.3"])]
    pub tls_min_version: String,

    /// Text that people see before they sign in, for example what they are responsible for (ISM-0408).
    /// Up to 2,000 characters.
    #[arg(long, env = "GANTRY_SIGN_IN_NOTICE")]
    pub sign_in_notice: Option<String>,

    /// PEM file with certificate authorities to trust as well as the public ones, for example that of
    /// your organisation. It counts wherever Gantry connects to with TLS.
    #[arg(long, env = "GANTRY_EXTRA_CA_FILE")]
    pub extra_ca_file: Option<PathBuf>,

    /// Web proxy for connections to the outside, for example `http://proxy.agency.gov.au:8080`.
    /// Private and loopback addresses are always connected to directly.
    #[arg(long, env = "GANTRY_OUTBOUND_PROXY")]
    pub outbound_proxy: Option<String>,

    /// Hosts, domains, and networks to connect to without `--outbound-proxy`, separated by commas,
    /// for example `.agency.gov.au,10.0.0.0/8`.
    #[arg(long, env = "GANTRY_OUTBOUND_PROXY_EXCEPT")]
    pub outbound_proxy_except: Option<String>,

    /// Enable AES-256-GCM application-level encryption at rest for SQLite secrets (`user_mfa`,
    /// `siem_sinks`, `sso_providers`, `tip_connectors`) and sharded filestore blobs (ISM-1080).
    #[arg(long, env = "GANTRY_ENCRYPT_AT_REST", default_value_t = false)]
    pub encrypt_at_rest: bool,

    /// Start although the data is encrypted with another master key, or with one that is missing.
    /// What was encrypted with it stays unreadable. Only for when that key is lost for good.
    #[arg(long, env = "GANTRY_ACCEPT_NEW_MASTER_KEY", default_value_t = false)]
    pub accept_new_master_key: bool,

    /// Take the single sign-on of version 0.1.5 and older out of use, which worked with OpenID Connect and any
    /// provider. Without this, Gantry does not start while it is set up, and changes nothing. The sessions and
    /// API keys of those who sign in with it end. There is no way back without a backup.
    #[arg(long, env = "GANTRY_RETIRE_OIDC_SIGN_IN", default_value_t = false)]
    pub retire_oidc_sign_in: bool,

    /// Require a second factor for reviewing transfers and for changes by administrators.
    #[arg(long, env = "GANTRY_REQUIRE_MFA", default_value_t = false)]
    pub require_mfa: bool,

    /// Let a second administrator approve every change to policies, accounts, single sign-on, and other
    /// rules before Gantry makes it (ISM-0616).
    #[arg(long, env = "GANTRY_TWO_ADMINISTRATORS", default_value_t = false)]
    pub two_administrators: bool,

    /// Address of the console in the browser, for example `https://gantry.agency.gov.au`. Passkeys and
    /// security keys work only there, and need it.
    #[arg(long, env = "GANTRY_PUBLIC_URL")]
    pub public_url: Option<String>,

    /// Require a passkey or a security key, or single sign-on with a second factor, for reviewing
    /// transfers and for changes by administrators (ISM-1682). Whoever did not sign in with a passkey
    /// needs a code from an administrator to add one then. Needs `--public-url`.
    #[arg(long, env = "GANTRY_REQUIRE_PASSKEY", default_value_t = false)]
    pub require_passkey: bool,

    /// Make a code with which an account can add a passkey within a day, and exit. With
    /// `--require-passkey`, the first administrator needs one. Others get theirs from an administrator.
    #[arg(long, value_name = "USERNAME")]
    pub passkey_code: Option<String>,

    /// Take the codes and all passkeys from an account, for somebody who lost them, and exit. All of its
    /// sessions and API keys end.
    #[arg(long, value_name = "USERNAME", conflicts_with = "passkey_code")]
    pub remove_second_factor: Option<String>,

    /// Ask for passwords of at least 15 characters, as ISM-0421 does up to PROTECTED.
    #[arg(long, env = "GANTRY_ISM_PASSWORD_POLICY", default_value_t = false)]
    pub ism_password_policy: bool,

    /// Fewest characters of a new password (8 to 64). For SECRET systems the ISM asks for 17, and for
    /// TOP SECRET ones for 20.
    #[arg(long, env = "GANTRY_PASSWORD_MIN_CHARS", default_value_t = crate::passwords::LEAST_CHARS, value_parser = clap::value_parser!(u32).range(8..=64))]
    pub password_min_chars: u32,

    /// File with more passwords that nobody may choose, one in each line, as they are or as SHA-1. The
    /// 10,000 most common ones are refused anyway.
    #[arg(long, env = "GANTRY_PASSWORD_BLOCKLIST", value_name = "FILE")]
    pub password_blocklist: Option<PathBuf>,

    /// Tell the administrators when the malware definitions of ClamAV are this many days old. `0` never does.
    #[arg(long, env = "GANTRY_DEFINITIONS_DAYS", default_value_t = 7)]
    pub definitions_days: u32,

    /// Reviewers get a mail when files or mails wait for them, at most one in so many minutes. `0` never sends any.
    #[arg(long, env = "GANTRY_NOTIFY_REVIEWERS_MINUTES", default_value_t = 15, value_parser = clap::value_parser!(u32).range(..=1440))]
    pub notify_reviewers_minutes: u32,

    /// Tell the reviewers when one person has sent out this many files in `--many-files-hours`. `0` never does.
    #[arg(long, env = "GANTRY_MANY_FILES", default_value_t = 200)]
    pub many_files: u32,

    /// The period that `--many-files` counts in.
    #[arg(long, env = "GANTRY_MANY_FILES_HOURS", default_value_t = 24, value_parser = clap::value_parser!(u32).range(1..=720))]
    pub many_files_hours: u32,

    /// Also hold the next files of that person for a reviewer, until somebody has looked into it.
    #[arg(long, env = "GANTRY_MANY_FILES_HOLD", default_value_t = false)]
    pub many_files_hold: bool,

    /// Accounts that `--many-files` does not count, for programs that send many files every day.
    #[arg(long, env = "GANTRY_MANY_FILES_EXCEPT", value_delimiter = ',')]
    pub many_files_except: Vec<String>,

    /// For how many days the file of a transfer stays if nobody said how long when it was sent. After that, nobody can
    /// download it any more, and it is deleted. The record stays. `0` keeps such files for good.
    #[arg(long, env = "GANTRY_TRANSFER_DAYS", default_value_t = 0, value_parser = clap::value_parser!(u32).range(..=3650))]
    pub transfer_days: u32,

    /// For how many days the file of a rejected transfer stays, so that a reviewer can put it back for review. `0`
    /// deletes it with the next clean-up.
    #[arg(long, env = "GANTRY_REJECTED_DAYS", default_value_t = gantry_store::DEFAULT_REJECTED_DAYS, value_parser = clap::value_parser!(u32).range(..=365))]
    pub rejected_days: u32,

    /// Turn off accounts that nobody used for this many days (ISM-1404 and ISM-1648 ask for 45). `0`
    /// never does.
    #[arg(long, env = "GANTRY_DISABLE_UNUSED_DAYS", default_value_t = 0)]
    pub disable_unused_days: u32,

    /// Take the roles of administrators, approvers, and auditors after this many days, unless another
    /// administrator confirms that they still need them (ISM-1647 asks for 365). `0` never does.
    #[arg(long, env = "GANTRY_CONFIRM_ROLES_DAYS", default_value_t = 0)]
    pub confirm_roles_days: u32,

    /// Hours after which people have to sign in again, whatever they did meanwhile (1 to 24).
    #[arg(long, env = "GANTRY_SESSION_HOURS", default_value_t = crate::state::DEFAULT_SESSION_HOURS, value_parser = clap::value_parser!(u32).range(1..=24))]
    pub session_hours: u32,

    /// Comma-separated addresses or CIDR ranges of the load balancers and reverse proxies in front of
    /// Gantry. Their `X-Forwarded-For` header then says who each request is from. Without this,
    /// everybody behind a proxy shares one limit on sign-in attempts and requests.
    #[arg(long, env = "GANTRY_TRUSTED_PROXIES")]
    pub trusted_proxies: Option<String>,

    /// Days to remember which files went out through transfers, mail, the web gateway, and shares, so
    /// that people can be told if one turns out to be malicious later (`0` remembers nothing).
    #[arg(long, env = "GANTRY_LOOK_BACK_DAYS", default_value_t = crate::look_back::DEFAULT_LOOK_BACK_DAYS)]
    pub look_back_days: u32,

    /// Largest file that is taken, in MiB (1 to 2048). Uploads, transfers, connectors, storage scans
    /// and the ICAP gateway follow it. A server needs several times this in memory for each file.
    #[arg(long, env = "GANTRY_MAX_FILE_MIB", default_value_t = 100, value_parser = clap::value_parser!(u32).range(1..=MOST_FILE_MIB as i64))]
    pub max_file_mib: u32,

    /// Minutes without activity before a person is signed out of the console (ISM-0428). A page
    /// refreshing itself does not count as activity. `0` sets no limit.
    #[arg(long, env = "GANTRY_SESSION_IDLE_MINUTES", default_value_t = crate::state::DEFAULT_SESSION_IDLE_MINUTES)]
    pub session_idle_minutes: u32,

    /// Folder with the text recognition models (`models/ocr`). With it, pictures and scanned pages
    /// are read for markings, caveats, dirty words, and DLP. Unset or empty, they are not looked at.
    #[arg(long, env = "GANTRY_OCR_MODELS")]
    pub ocr_models: Option<String>,

    /// Seconds allowed for reading the pictures in one file. If any are left unread, it is held.
    #[arg(long, env = "GANTRY_OCR_SECONDS", default_value_t = 30)]
    pub ocr_seconds: u64,

    /// Check whether Gantry is ready, and exit (`0` if it is, `1` if not). Without a URL, this asks
    /// the Gantry that uses `--data-dir`.
    #[arg(long, value_name = "URL", num_args = 0..=1, default_missing_value = "")]
    pub healthcheck: Option<String>,

    /// Data directory for SQLite database (`gantry.db`) and sharded filestore.
    #[arg(long, env = "GANTRY_DATA_DIR", default_value = "./data")]
    pub data_dir: PathBuf,

    /// Bootstrap password for the default `admin` account (used only on first seed).
    /// Must be provided when binding a non-loopback address on a new datastore.
    #[arg(long, env = "GANTRY_ADMIN_PASSWORD")]
    pub admin_password: Option<String>,

    /// Disable authentication checks and auto-authenticate every request as `admin`
    /// (intended for single-user local lab mode).
    #[arg(long, env = "GANTRY_NO_AUTH", default_value_t = false)]
    pub no_auth: bool,

    /// Let `--no-auth` work on an address that others can reach. They are all administrators then.
    #[arg(long, env = "GANTRY_NO_AUTH_ON_NETWORK", default_value_t = false)]
    pub no_auth_on_network: bool,

    /// Optional filesystem directory override for serving the React SPA instead of
    /// the embedded `rust-embed` frontend bundle.
    #[arg(long, env = "GANTRY_STATIC_DIR")]
    pub static_dir: Option<PathBuf>,

    /// Minimum submission max_score that automatically generates an Alert.
    #[arg(long, env = "GANTRY_ALERT_THRESHOLD", default_value_t = 500)]
    pub alert_threshold: i32,

    /// Tracing log level / filter directive (e.g. `info`, `debug`, `gantry_server=debug,info`).
    #[arg(long, env = "GANTRY_LOG_LEVEL", default_value = "info")]
    pub log_level: String,

    /// Structured log output format (`pretty` or `json`).
    #[arg(
        long,
        env = "GANTRY_LOG_FORMAT",
        default_value = "pretty",
        ignore_case = true
    )]
    #[arg(value_parser = ["pretty", "json"])]
    pub log_format: String,

    /// Optional socket address to bind the built-in RFC 3507 ICAP CDR server on (e.g. `0.0.0.0:1344`).
    #[arg(long, env = "GANTRY_ICAP_BIND")]
    pub icap_bind: Option<String>,

    /// External ingress peer policy reported for the ICAP listener (`open`, `policy_disabled`,
    /// `unrestricted_rule`, `network_policy`, or `network_policy:<N>` where N >= 1). Set by the
    /// Helm chart or orchestrator to describe external network rules; Gantry does not enforce IP
    /// filtering from this setting.
    #[arg(long, env = "GANTRY_ICAP_PEER_POLICY")]
    pub icap_peer_policy: Option<String>,

    /// Default CDR policy applied to ICAP requests without an explicit `?policy=<name>` parameter.
    #[arg(long, env = "GANTRY_ICAP_POLICY", default_value = "default")]
    pub icap_policy: String,

    /// Transfer policy that files leaving through ICAP must satisfy: markings, caveats, dirty
    /// words, and DLP. Without it, uploads are only scanned for malware and rebuilt.
    #[arg(long, env = "GANTRY_ICAP_UPLOAD_POLICY")]
    pub icap_upload_policy: Option<String>,

    /// Classification of where ICAP uploads go. Files marked higher are blocked. Defaults to the
    /// lowest level.
    #[arg(long, env = "GANTRY_ICAP_UPLOAD_CLASSIFICATION")]
    pub icap_upload_classification: Option<String>,

    /// Optional PEM certificate chain path to enable ICAPS (ICAP over TLS, e.g. port 11344).
    #[arg(long, env = "GANTRY_ICAP_TLS_CERT")]
    pub icap_tls_cert: Option<PathBuf>,

    /// Optional PEM private key path paired with `--icap-tls-cert` for ICAPS (ICAP over TLS).
    #[arg(long, env = "GANTRY_ICAP_TLS_KEY")]
    pub icap_tls_key: Option<PathBuf>,

    /// Optional socket address to bind the native SMTP Email Gateway relay (e.g. `0.0.0.0:2525`).
    #[arg(long, env = "GANTRY_SMTP_BIND")]
    pub smtp_bind: Option<String>,

    /// External ingress peer policy reported for the SMTP listener (`open`, `policy_disabled`,
    /// `unrestricted_rule`, `network_policy`, or `network_policy:<N>` where N >= 1). Set by the
    /// Helm chart or orchestrator to describe external network rules; Gantry does not enforce IP
    /// filtering from this setting.
    #[arg(long, env = "GANTRY_SMTP_PEER_POLICY")]
    pub smtp_peer_policy: Option<String>,

    /// Upstream SMTP smart host (`host:port`, e.g. Exchange relay) to forward clean/rebuilt emails to.
    #[arg(long, env = "GANTRY_SMTP_UPSTREAM")]
    pub smtp_upstream: Option<String>,

    /// Pass mail on to `--smtp-upstream` only encrypted (STARTTLS), and only if it shows a
    /// certificate for its host name from an authority that is trusted.
    #[arg(long, env = "GANTRY_SMTP_UPSTREAM_TLS", default_value_t = false)]
    pub smtp_upstream_tls: bool,

    /// PEM file with the authorities to trust for `--smtp-upstream-tls`, instead of the public ones.
    #[arg(long, env = "GANTRY_SMTP_UPSTREAM_CA")]
    pub smtp_upstream_ca: Option<PathBuf>,

    /// PEM certificate chain with which the SMTP gateway offers encryption (STARTTLS) to senders.
    #[arg(long, env = "GANTRY_SMTP_TLS_CERT")]
    pub smtp_tls_cert: Option<PathBuf>,

    /// PEM private key for `--smtp-tls-cert`.
    #[arg(long, env = "GANTRY_SMTP_TLS_KEY")]
    pub smtp_tls_key: Option<PathBuf>,

    /// Refuse mail from senders that do not encrypt. Needs `--smtp-tls-cert`.
    #[arg(long, env = "GANTRY_SMTP_REQUIRE_TLS", default_value_t = false)]
    pub smtp_require_tls: bool,

    /// Directional policy applied by the native SMTP Email Gateway (default: `external-exchange`).
    #[arg(long, env = "GANTRY_SMTP_POLICY", default_value = "external-exchange")]
    pub smtp_policy: String,

    /// Highest classification of mail that `--smtp-upstream` may get. Mail and attachments that are
    /// marked higher are held. Defaults to the lowest level.
    #[arg(long, env = "GANTRY_SMTP_CLASSIFICATION")]
    pub smtp_classification: Option<String>,

    /// Comma-separated recipient domains the SMTP gateway accepts mail for. When unset it relays
    /// to any domain, so set it unless only trusted hosts can reach the listener.
    #[arg(long, env = "GANTRY_SMTP_ALLOWED_DOMAINS")]
    pub smtp_allowed_domains: Option<String>,

    /// How many connections one address may have to the SMTP gateway at once. 0 is any number, for a gateway
    /// that sees the same address for everybody.
    #[arg(long, env = "GANTRY_SMTP_CONNECTIONS_EACH", default_value_t = crate::smtp_gateway::SMTP_CONNECTIONS_EACH)]
    pub smtp_connections_each: usize,

    /// Optional comma-separated list of allowed CORS origins (empty = same-origin only).
    #[arg(long, env = "GANTRY_CORS_ORIGINS")]
    pub cors_origins: Option<String>,

    /// Dedicated shared secret for external service workers calling `/api/v1/service/*`.
    #[arg(long, env = "GANTRY_SERVICE_API_KEY")]
    pub service_api_key: Option<String>,

    /// Force the `Secure` attribute on `gantry_session` cookies (also auto-enabled when
    /// `X-Forwarded-Proto: https` is present).
    #[arg(long, env = "GANTRY_COOKIE_SECURE", default_value_t = false)]
    pub cookie_secure: bool,

    /// Isolate CDR document parsing & reconstruction in a resource-limited child process
    /// (`gantry --cdr-worker`).
    #[arg(long, env = "GANTRY_CDR_SANDBOX", default_value_t = true)]
    pub cdr_sandbox: bool,

    /// Allow unauthenticated scraping of Prometheus `/metrics` (default `false`: admin-only).
    #[arg(long, env = "GANTRY_METRICS_PUBLIC", default_value_t = false)]
    pub metrics_public: bool,

    /// Classification marking preset (`tlp` for TLP 2.0 or `au_pspf_ism` for Australian Government PSPF/ISM).
    #[arg(long, env = "GANTRY_CLASSIFICATION_PRESET", default_value = "tlp")]
    pub classification_preset: String,

    /// API requests per minute for each client address (`0` disables API rate limiting).
    #[arg(long, env = "GANTRY_API_RATE_LIMIT_RPM", default_value_t = 600)]
    pub api_rate_limit_rpm: u32,

    /// Optional HMAC-SHA256 signing secret for outbound transfer status callback webhooks.
    #[arg(long, env = "GANTRY_CALLBACK_SECRET")]
    pub callback_secret: Option<String>,

    /// How many seconds Gantry may look for markings, sensitive data and packages in a file. A larger file gets one
    /// more for each MiB, and pictures what `--ocr-seconds` says. A file that takes longer is held.
    #[arg(long, env = "GANTRY_CHECK_SECONDS", default_value_t = 120)]
    pub check_seconds: u64,

    /// Internal mode: execute a single sandboxed CDR task over stdin/stdout and exit.
    #[arg(long, hide = true, default_value_t = false)]
    pub cdr_worker: bool,

    /// Internal mode: execute a single sandboxed untrusted-file parser task over stdin/stdout and exit.
    #[arg(long, hide = true, default_value_t = false)]
    pub parser_worker: bool,

    /// Internal mode: look into one file over stdin/stdout and exit.
    #[arg(long, hide = true, default_value_t = false)]
    pub check_worker: bool,

    /// Internal mode: verify kernel seccomp-bpf + rlimit worker lockdown and exit.
    #[arg(long, hide = true, default_value_t = false)]
    pub sandbox_selftest: bool,

    /// Optional syscall probe to execute after locking down `--sandbox-selftest` (`open`, `socket`, `exec`).
    #[arg(long, hide = true)]
    pub sandbox_selftest_probe: Option<String>,

    /// Back up `--data-dir` into a new directory under this one, and exit. Gantry can keep running.
    #[arg(long, value_name = "DIRECTORY")]
    pub backup: Option<PathBuf>,

    /// Make backups into this folder while Gantry runs. It must be on another disk than `--data-dir` to
    /// help if that one breaks.
    #[arg(long, env = "GANTRY_BACKUP_DIR", value_name = "DIRECTORY")]
    pub backup_dir: Option<PathBuf>,

    /// Hours between two backups in `--backup-dir`.
    #[arg(long, env = "GANTRY_BACKUP_EVERY_HOURS", default_value_t = 24, value_parser = clap::value_parser!(u32).range(1..=720))]
    pub backup_every_hours: u32,

    /// How many backups to keep in `--backup-dir`. Older ones are deleted after a new one was made. `0`
    /// keeps all.
    #[arg(long, env = "GANTRY_BACKUP_KEEP", default_value_t = 30)]
    pub backup_keep: usize,

    /// Check a backup made with `--backup`, and exit (`0` if it can be restored, `1` if not).
    #[arg(long, value_name = "BACKUP")]
    pub verify_backup: Option<PathBuf>,

    /// Restore a backup made with `--backup` into `--data-dir`, which must be empty, and exit.
    #[arg(long, value_name = "BACKUP")]
    pub restore: Option<PathBuf>,

    /// Import vulnerability data, and exit: the ZIP files that OSV publishes for ecosystems such as npm.
    /// Gantry can keep running.
    #[arg(long, value_name = "FILE", num_args = 1..)]
    pub import_advisories: Vec<PathBuf>,

    /// Check an AI model, or every one in a folder, without running it, and exit (`0` if nothing was
    /// found, `2` if something was). There is no limit on the size.
    #[arg(long, value_name = "PATH")]
    pub check_model: Option<PathBuf>,

    /// Write the weights of a PyTorch model next to it as safetensors, which cannot hold code, and exit.
    #[arg(long, value_name = "FILE")]
    pub convert_model: Option<PathBuf>,

    /// Compare everything on a drive with the signed list that Gantry put there, and exit (`0` if it is
    /// as Gantry released it, `2` if not). Needs `--public-key`, and no server.
    #[arg(long, value_name = "FOLDER", requires = "public_key")]
    pub check_drive: Option<PathBuf>,

    /// The public key of the Gantry that released the files, for `--check-drive`.
    #[arg(long, value_name = "FILE", requires = "check_drive")]
    pub public_key: Option<PathBuf>,

    /// Encrypt everything in `--data-dir` with the master key in this file, and exit. If there is no
    /// such file, a new key is made. Gantry must be stopped.
    #[arg(long, value_name = "FILE")]
    pub change_master_key: Option<PathBuf>,

    /// Verify the SHA-256 tamper-evident hash chain over `audit_log` in `--data-dir` and exit
    /// (`0` if valid, `1` if tampered).
    #[arg(long, default_value_t = false)]
    pub verify_audit_log: bool,
}

impl ServerConfig {
    /// Read the command line and the environment, or say what is wrong with them and exit.
    ///
    /// Call this before the first thread is started, because it changes the environment.
    pub fn read() -> Self {
        // Compose files and orchestrators pass on variables that nobody set as empty ones.
        for (name, value) in std::env::vars_os() {
            if value.is_empty() && name.to_string_lossy().starts_with("GANTRY_") {
                std::env::remove_var(name);
            }
        }
        Self::parse_arguments(std::env::args_os()).unwrap_or_else(|err| err.exit())
    }

    fn parse_arguments(
        arguments: impl IntoIterator<Item = std::ffi::OsString>,
    ) -> Result<Self, clap::Error> {
        // `--flag`, `--flag=false`, and `GANTRY_FLAG=1` all say what they mean.
        let command = Self::command().mut_args(|arg| match (arg.get_action(), arg.get_env()) {
            (ArgAction::SetTrue, Some(_)) => arg
                .action(ArgAction::Set)
                .num_args(0..=1)
                .require_equals(true)
                .default_missing_value("true")
                .value_parser(BoolishValueParser::new()),
            _ => arg,
        });
        Self::from_arg_matches(&command.try_get_matches_from(arguments)?)
    }
}

/// Variables that look like a setting of Gantry with a mistake in its name, and which one.
pub fn misspelt_settings(
    variables: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> Vec<(String, String)> {
    let command = <ServerConfig as clap::CommandFactory>::command();
    let known: Vec<String> = command
        .get_arguments()
        .filter_map(|it| Some(it.get_env()?.to_string_lossy().into_owned()))
        .collect();
    variables
        .into_iter()
        .filter_map(|(name, _)| {
            let name = name.into_string().ok()?;
            if !name.starts_with("GANTRY_") || known.contains(&name) {
                return None;
            }
            let near = known.iter().find(|it| is_near(&name, it))?;
            Some((name, near.clone()))
        })
        .collect()
}

/// Whether two names differ by one or two letters that are missing, extra, or wrong.
fn is_near(one: &str, other: &str) -> bool {
    if one.len().abs_diff(other.len()) > 2 {
        return false;
    }
    let other = other.as_bytes();
    let mut row: Vec<usize> = (0..=other.len()).collect();
    for (i, a) in one.bytes().enumerate() {
        let mut before = std::mem::replace(&mut row[0], i + 1);
        for (j, b) in other.iter().enumerate() {
            let change = before + usize::from(a != *b);
            before = row[j + 1];
            row[j + 1] = change.min(row[j] + 1).min(row[j + 1] + 1);
        }
    }
    row[other.len()] <= 2
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(arguments: &[&str]) -> Result<ServerConfig, String> {
        let arguments = std::iter::once(&"gantry").chain(arguments);
        ServerConfig::parse_arguments(arguments.map(Into::into)).map_err(|e| e.to_string())
    }

    #[test]
    fn switches_can_be_turned_on_and_off() {
        let config = read(&[]).unwrap();
        assert!(config.cdr_sandbox && !config.no_auth && !config.require_mfa);
        let config = read(&["--no-auth", "--cdr-sandbox=false", "--require-mfa=yes"]).unwrap();
        assert!(!config.cdr_sandbox && config.no_auth && config.require_mfa);
        // A mistake is an error. It must not leave protection off that somebody asked for.
        assert!(read(&["--require-mfa=ture"]).is_err());
        assert!(read(&["--require-mfa="]).is_err());
        // The next argument is not the value of a switch.
        assert!(read(&["--require-mfa", "false"]).is_err());
    }

    #[test]
    fn a_mistyped_log_format_is_an_error() {
        assert!(read(&["--log-format", "JSON"]).is_ok());
        assert!(read(&["--log-format=jsno"]).unwrap_err().contains("pretty"));
    }

    #[test]
    fn a_setting_with_a_mistake_in_its_name_is_noticed() {
        let variables = [
            "GANTRY_SMTP_ALLOWED_DOMAIN",
            "GANTRY_SMTP_UPSTEAM",
            "GANTRY_DATA_DIR",
            "GANTRY_OIDC_CLIENT_SECRET",
            "GANTRY_MY_PARTNER_TOKEN",
            "PATH",
        ]
        .map(|it| (it.into(), "x".into()));
        let found = misspelt_settings(variables);
        assert_eq!(
            found,
            [
                (
                    "GANTRY_SMTP_ALLOWED_DOMAIN".to_string(),
                    "GANTRY_SMTP_ALLOWED_DOMAINS".to_string()
                ),
                (
                    "GANTRY_SMTP_UPSTEAM".to_string(),
                    "GANTRY_SMTP_UPSTREAM".to_string()
                ),
            ]
        );
    }

    #[test]
    fn peer_policy_flags_parse_and_typos_are_detected() {
        let config = read(&[
            "--http-peer-policy",
            "network_policy:2",
            "--icap-peer-policy=open",
            "--smtp-peer-policy",
            "policy_disabled",
        ])
        .unwrap();
        assert_eq!(config.http_peer_policy.as_deref(), Some("network_policy:2"));
        assert_eq!(config.icap_peer_policy.as_deref(), Some("open"));
        assert_eq!(config.smtp_peer_policy.as_deref(), Some("policy_disabled"));

        let variables = [
            "GANTRY_HTTP_PEER_POLICY",
            "GANTRY_ICAP_PEER_POLICY",
            "GANTRY_SMTP_PEER_POLICY",
            "GANTRY_HTTP_PEER_POLCY",
            "GANTRY_ICAP_PEER_POLCY",
            "GANTRY_SMTP_PEER_POLCY",
        ]
        .map(|it| (it.into(), "open".into()));
        let found = misspelt_settings(variables);
        assert_eq!(
            found,
            [
                (
                    "GANTRY_HTTP_PEER_POLCY".to_string(),
                    "GANTRY_HTTP_PEER_POLICY".to_string()
                ),
                (
                    "GANTRY_ICAP_PEER_POLCY".to_string(),
                    "GANTRY_ICAP_PEER_POLICY".to_string()
                ),
                (
                    "GANTRY_SMTP_PEER_POLCY".to_string(),
                    "GANTRY_SMTP_PEER_POLICY".to_string()
                ),
            ]
        );
    }
}
