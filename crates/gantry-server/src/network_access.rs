//! Visibility into who may connect to Gantry's network listeners (HTTP, ICAP, SMTP).
//!
//! Gantry itself does not enforce IP allowlists in-process. When a listener binds only to a
//! loopback address, the OS socket bind enforces local-only reachability. When a listener binds
//! to a non-loopback address (for example `0.0.0.0:8080` inside Kubernetes or a container), any
//! peer restriction must come from an external layer such as a Kubernetes `NetworkPolicy` or a
//! host firewall.
//!
//! Orchestrators (such as the Gantry Helm chart) can pass `--http-peer-policy`,
//! `--icap-peer-policy`, and `--smtp-peer-policy` so Gantry can surface the configured external
//! peer policy in startup warnings and the administrator-only `GET /api/v4/system/status` payload.
//! Because Gantry cannot inspect the cluster CNI or host firewall, `enforcement_verified` is
//! always `false` for externally declared policies.

use std::net::SocketAddr;

use serde::Serialize;
use tracing::{info, warn};

/// Which Gantry network listener a [`ServiceNetworkAccess`] entry describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceKind {
    Http,
    Icap,
    Smtp,
}

impl ServiceKind {
    /// Human-readable service name used in startup logs.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Http => "HTTP",
            Self::Icap => "ICAP",
            Self::Smtp => "SMTP",
        }
    }

    /// Helm chart setting controlling allowed ingress peers for this listener.
    pub const fn helm_from_hint(self) -> &'static str {
        match self {
            Self::Http => "networkPolicy.from",
            Self::Icap => "networkPolicy.icapFrom",
            Self::Smtp => "networkPolicy.smtpFrom",
        }
    }

    /// Server environment variable controlling the listen address for this listener.
    pub const fn bind_env_hint(self) -> &'static str {
        match self {
            Self::Http => "GANTRY_BIND",
            Self::Icap => "GANTRY_ICAP_BIND",
            Self::Smtp => "GANTRY_SMTP_BIND",
        }
    }
}

/// Parsed value of `--http-peer-policy`, `--icap-peer-policy`, or `--smtp-peer-policy`.
///
/// Supplied by an external orchestrator (such as the Helm chart) to describe external ingress peer
/// rules. These settings do NOT themselves enforce IP filtering inside Gantry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerPolicySetting {
    /// External policy layer is enabled, but its peer list is empty (open to all reachable clients).
    Open,
    /// External policy layer is disabled (e.g. `networkPolicy.enabled=false`).
    PolicyDisabled,
    /// External policy layer contains a wildcard rule matching all clients (e.g. `0.0.0.0/0`,
    /// `::/0`, or an empty `namespaceSelector: {}`).
    UnrestrictedRule,
    /// External Kubernetes `NetworkPolicy` configured with non-empty peer rules (and optional
    /// explicit rule count `N >= 1`). Neither enforced nor verified by Gantry.
    NetworkPolicy(Option<usize>),
}

impl PeerPolicySetting {
    /// Parse a raw `--*-peer-policy` / `GANTRY_*_PEER_POLICY` value.
    ///
    /// Fails closed on empty, malformed, zero-rule, negative, or unknown values.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let lower = trimmed.to_ascii_lowercase();
        match lower.as_str() {
            "open" => Ok(Self::Open),
            "policy_disabled" => Ok(Self::PolicyDisabled),
            "unrestricted_rule" => Ok(Self::UnrestrictedRule),
            "network_policy" => Ok(Self::NetworkPolicy(None)),
            _ => {
                if let Some(count_str) = lower.strip_prefix("network_policy:") {
                    if !count_str.is_empty() && count_str.bytes().all(|b| b.is_ascii_digit()) {
                        if let Ok(count) = count_str.parse::<usize>() {
                            if count >= 1 {
                                return Ok(Self::NetworkPolicy(Some(count)));
                            }
                        }
                    }
                }
                Err(format!(
                    "invalid peer policy '{raw}'; expected one of: open, policy_disabled, unrestricted_rule, network_policy, or network_policy:<N> (where N is a positive integer >= 1)"
                ))
            }
        }
    }
}

/// Return `true` only if `addr` is a loopback socket address (`127.0.0.0/8`, `[::1]`, or
/// IPv4-mapped `[::ffff:127.0.0.0/8]`) or strictly `localhost:<port>`. Any other address or
/// unparseable string returns `false` (fail safe).
pub fn is_loopback_bind(addr: &str) -> bool {
    let trimmed = addr.trim();
    if let Ok(socket_addr) = trimmed.parse::<SocketAddr>() {
        return socket_addr.ip().to_canonical().is_loopback();
    }
    if let Some((host, port)) = trimmed.rsplit_once(':') {
        return host.eq_ignore_ascii_case("localhost") && port.parse::<u16>().is_ok();
    }
    false
}

/// Effective peer-access visibility for one Gantry listener.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServiceNetworkAccess {
    pub enabled: bool,
    pub bind: Option<String>,
    pub loopback_only: bool,
    /// One of: `"disabled"`, `"loopback"`, `"network_open"`, `"open"`, `"policy_disabled"`,
    /// `"unrestricted_rule"`, `"network_policy"`.
    pub policy: &'static str,
    /// Positive peer-rule count when explicitly provided via `network_policy:<N>`; `null` when
    /// omitted (such as Helm's zero-restart `network_policy` value) or not applicable.
    pub peer_rules: Option<usize>,
    pub enforced_by_gantry: bool,
    pub enforcement_verified: bool,
    pub open_to_reachable_clients: bool,
    pub setting_hint: Option<&'static str>,
}

impl ServiceNetworkAccess {
    /// Compute the peer-access status for `kind` given its resolved bind address (or `None` when
    /// disabled) and any externally declared [`PeerPolicySetting`].
    pub fn for_service(
        kind: ServiceKind,
        bind: Option<&str>,
        configured_policy: Option<PeerPolicySetting>,
    ) -> Self {
        let Some(addr_str) = bind.map(str::trim).filter(|s| !s.is_empty()) else {
            return Self {
                enabled: false,
                bind: None,
                loopback_only: false,
                policy: "disabled",
                peer_rules: None,
                enforced_by_gantry: false,
                enforcement_verified: false,
                open_to_reachable_clients: false,
                setting_hint: None,
            };
        };

        let loopback_only = is_loopback_bind(addr_str);
        let bind_owned = Some(addr_str.to_string());

        match configured_policy {
            Some(PeerPolicySetting::Open) | Some(PeerPolicySetting::NetworkPolicy(Some(0))) => {
                Self {
                    enabled: true,
                    bind: bind_owned,
                    loopback_only,
                    policy: "open",
                    peer_rules: None,
                    enforced_by_gantry: false,
                    enforcement_verified: false,
                    open_to_reachable_clients: true,
                    setting_hint: Some(kind.helm_from_hint()),
                }
            }
            Some(PeerPolicySetting::PolicyDisabled) => Self {
                enabled: true,
                bind: bind_owned,
                loopback_only,
                policy: "policy_disabled",
                peer_rules: None,
                enforced_by_gantry: false,
                enforcement_verified: false,
                open_to_reachable_clients: true,
                setting_hint: Some("networkPolicy.enabled"),
            },
            Some(PeerPolicySetting::UnrestrictedRule) => Self {
                enabled: true,
                bind: bind_owned,
                loopback_only,
                policy: "unrestricted_rule",
                peer_rules: None,
                enforced_by_gantry: false,
                enforcement_verified: false,
                open_to_reachable_clients: true,
                setting_hint: Some(kind.helm_from_hint()),
            },
            Some(PeerPolicySetting::NetworkPolicy(count)) => Self {
                enabled: true,
                bind: bind_owned,
                loopback_only,
                policy: "network_policy",
                peer_rules: count,
                enforced_by_gantry: false,
                enforcement_verified: false,
                open_to_reachable_clients: false,
                setting_hint: Some(kind.helm_from_hint()),
            },
            None if loopback_only => Self {
                enabled: true,
                bind: bind_owned,
                loopback_only: true,
                policy: "loopback",
                peer_rules: None,
                enforced_by_gantry: true,
                enforcement_verified: true,
                open_to_reachable_clients: false,
                setting_hint: None,
            },
            None => Self {
                enabled: true,
                bind: bind_owned,
                loopback_only: false,
                policy: "network_open",
                peer_rules: None,
                enforced_by_gantry: false,
                enforcement_verified: false,
                open_to_reachable_clients: true,
                setting_hint: Some(kind.bind_env_hint()),
            },
        }
    }
}

/// Combined network peer-access visibility across all three Gantry listeners.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NetworkAccessStatus {
    pub http: ServiceNetworkAccess,
    pub icap: ServiceNetworkAccess,
    pub smtp: ServiceNetworkAccess,
}

impl Default for NetworkAccessStatus {
    fn default() -> Self {
        Self {
            http: ServiceNetworkAccess::for_service(ServiceKind::Http, Some("127.0.0.1:0"), None),
            icap: ServiceNetworkAccess::for_service(ServiceKind::Icap, None, None),
            smtp: ServiceNetworkAccess::for_service(ServiceKind::Smtp, None, None),
        }
    }
}

impl NetworkAccessStatus {
    /// Build a [`NetworkAccessStatus`] from the resolved listener bind addresses and parsed
    /// external peer-policy settings.
    pub fn new(
        http_bind: Option<&str>,
        http_policy: Option<PeerPolicySetting>,
        icap_bind: Option<&str>,
        icap_policy: Option<PeerPolicySetting>,
        smtp_bind: Option<&str>,
        smtp_policy: Option<PeerPolicySetting>,
    ) -> Self {
        Self {
            http: ServiceNetworkAccess::for_service(ServiceKind::Http, http_bind, http_policy),
            icap: ServiceNetworkAccess::for_service(ServiceKind::Icap, icap_bind, icap_policy),
            smtp: ServiceNetworkAccess::for_service(ServiceKind::Smtp, smtp_bind, smtp_policy),
        }
    }

    /// Iterate over the three listeners paired with their [`ServiceKind`].
    pub fn services(&self) -> [(ServiceKind, &ServiceNetworkAccess); 3] {
        [
            (ServiceKind::Http, &self.http),
            (ServiceKind::Icap, &self.icap),
            (ServiceKind::Smtp, &self.smtp),
        ]
    }

    /// Emit startup `WARN` / `INFO` log entries describing peer access for each enabled listener.
    ///
    /// Never emits `ERROR` so fresh-cluster startup checks remain unaffected.
    pub fn log_startup_summary(&self) {
        for (kind, access) in self.services() {
            if !access.enabled {
                continue;
            }
            let service = kind.label();
            let bind = access.bind.as_deref().unwrap_or("<unknown>");
            if access.open_to_reachable_clients {
                let hint = access.setting_hint.unwrap_or(kind.bind_env_hint());
                match access.policy {
                    "open" => {
                        warn!(
                            service,
                            bind,
                            policy = access.policy,
                            setting_hint = hint,
                            "{service} listener on {bind} accepts connections from all reachable clients (policy=open, no peer rules configured). Configure allowed peers in {hint}"
                        );
                    }
                    "policy_disabled" => {
                        let from_hint = kind.helm_from_hint();
                        warn!(
                            service,
                            bind,
                            policy = access.policy,
                            setting_hint = hint,
                            "{service} listener on {bind} accepts connections from all reachable clients (policy=policy_disabled). Enable {hint} and configure allowed peers in {from_hint}"
                        );
                    }
                    "unrestricted_rule" => {
                        warn!(
                            service,
                            bind,
                            policy = access.policy,
                            setting_hint = hint,
                            "{service} listener on {bind} accepts connections from all reachable clients (policy=unrestricted_rule, wildcard peer rule configured). Replace wildcard entries in {hint} with explicit peers"
                        );
                    }
                    _ => {
                        warn!(
                            service,
                            bind,
                            policy = access.policy,
                            setting_hint = hint,
                            "{service} listener on {bind} accepts connections from all reachable clients (policy={}). Bind to a loopback address ({hint}) or restrict access with a host firewall or network policy",
                            access.policy
                        );
                    }
                }
            } else if access.policy == "network_policy" {
                match access.peer_rules {
                    Some(count) => info!(
                        service,
                        bind,
                        policy = access.policy,
                        peer_rules = count,
                        enforced_by_gantry = access.enforced_by_gantry,
                        enforcement_verified = access.enforcement_verified,
                        "{service} listener on {bind} reports external network policy with {count} peer rule(s); enforcement is not verified by Gantry and depends on the cluster's network plugin"
                    ),
                    None => info!(
                        service,
                        bind,
                        policy = access.policy,
                        enforced_by_gantry = access.enforced_by_gantry,
                        enforcement_verified = access.enforcement_verified,
                        "{service} listener on {bind} reports external network policy; enforcement is not verified by Gantry and depends on the cluster's network plugin"
                    ),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_peer_policy_settings() {
        assert_eq!(
            PeerPolicySetting::parse("open"),
            Ok(PeerPolicySetting::Open)
        );
        assert_eq!(
            PeerPolicySetting::parse("  OPEN \n"),
            Ok(PeerPolicySetting::Open)
        );
        assert_eq!(
            PeerPolicySetting::parse("policy_disabled"),
            Ok(PeerPolicySetting::PolicyDisabled)
        );
        assert_eq!(
            PeerPolicySetting::parse("POLICY_DISABLED"),
            Ok(PeerPolicySetting::PolicyDisabled)
        );
        assert_eq!(
            PeerPolicySetting::parse("unrestricted_rule"),
            Ok(PeerPolicySetting::UnrestrictedRule)
        );
        assert_eq!(
            PeerPolicySetting::parse("network_policy"),
            Ok(PeerPolicySetting::NetworkPolicy(None))
        );
        assert_eq!(
            PeerPolicySetting::parse("network_policy:1"),
            Ok(PeerPolicySetting::NetworkPolicy(Some(1)))
        );
        assert_eq!(
            PeerPolicySetting::parse("network_policy:3"),
            Ok(PeerPolicySetting::NetworkPolicy(Some(3)))
        );
        assert_eq!(
            PeerPolicySetting::parse("  Network_Policy:42 "),
            Ok(PeerPolicySetting::NetworkPolicy(Some(42)))
        );
    }

    #[test]
    fn rejects_invalid_peer_policy_settings() {
        for bad in [
            "",
            "   ",
            "restricted",
            "bogus",
            "loopback",
            "disabled",
            "network_open",
            "network_policy:",
            "network_policy:0",
            "network_policy:00",
            "network_policy:-1",
            "network_policy:+1",
            "network_policy:abc",
            "network_policy:1abc",
            "network_policy: 1",
            "network_policy:1 2",
            "network_policy:1:2",
            "network_policy:99999999999999999999999999999999999",
        ] {
            assert!(
                PeerPolicySetting::parse(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn detects_loopback_and_non_loopback_binds() {
        for loopback in [
            "127.0.0.1:8080",
            "127.0.0.1:0",
            "127.1.2.3:8080",
            "[::1]:8080",
            "[::ffff:127.0.0.1]:8080",
            "localhost:8080",
            "LOCALHOST:443",
            " 127.0.0.1:8080 ",
        ] {
            assert!(is_loopback_bind(loopback), "expected loopback: {loopback}");
        }

        for non_loopback in [
            "0.0.0.0:8080",
            "[::]:8080",
            "10.0.0.5:2525",
            "192.168.1.10:1344",
            "[fe80::1]:8080",
            "localhost",
            "localhost:notaport",
            "localhost:99999",
            "localhost.evil.test:8080",
            "127.evil.test:8080",
            "",
        ] {
            assert!(
                !is_loopback_bind(non_loopback),
                "expected non-loopback: {non_loopback}"
            );
        }
    }

    #[test]
    fn disabled_service_ignores_configured_policy() {
        for policy in [
            None,
            Some(PeerPolicySetting::Open),
            Some(PeerPolicySetting::PolicyDisabled),
            Some(PeerPolicySetting::UnrestrictedRule),
            Some(PeerPolicySetting::NetworkPolicy(None)),
            Some(PeerPolicySetting::NetworkPolicy(Some(3))),
        ] {
            let status = ServiceNetworkAccess::for_service(ServiceKind::Icap, None, policy);
            assert_eq!(
                status,
                ServiceNetworkAccess {
                    enabled: false,
                    bind: None,
                    loopback_only: false,
                    policy: "disabled",
                    peer_rules: None,
                    enforced_by_gantry: false,
                    enforcement_verified: false,
                    open_to_reachable_clients: false,
                    setting_hint: None,
                }
            );
        }

        let blank = ServiceNetworkAccess::for_service(
            ServiceKind::Smtp,
            Some("   "),
            Some(PeerPolicySetting::NetworkPolicy(Some(2))),
        );
        assert!(!blank.enabled);
        assert_eq!(blank.policy, "disabled");
        assert_eq!(blank.peer_rules, None);
    }

    #[test]
    fn resolves_local_and_external_policies_accurately() {
        let loopback_v4 =
            ServiceNetworkAccess::for_service(ServiceKind::Http, Some("127.0.0.1:8080"), None);
        assert_eq!(loopback_v4.policy, "loopback");
        assert!(loopback_v4.enabled);
        assert!(loopback_v4.loopback_only);
        assert!(loopback_v4.enforced_by_gantry);
        assert!(loopback_v4.enforcement_verified);
        assert!(!loopback_v4.open_to_reachable_clients);
        assert_eq!(loopback_v4.setting_hint, None);

        let loopback_v6 =
            ServiceNetworkAccess::for_service(ServiceKind::Http, Some("[::1]:8080"), None);
        assert_eq!(loopback_v6.policy, "loopback");
        assert!(loopback_v6.loopback_only);
        assert!(loopback_v6.enforced_by_gantry);
        assert!(loopback_v6.enforcement_verified);

        let open_net =
            ServiceNetworkAccess::for_service(ServiceKind::Smtp, Some("10.0.0.5:2525"), None);
        assert_eq!(open_net.policy, "network_open");
        assert!(!open_net.loopback_only);
        assert!(!open_net.enforced_by_gantry);
        assert!(!open_net.enforcement_verified);
        assert!(open_net.open_to_reachable_clients);
        assert_eq!(open_net.setting_hint, Some("GANTRY_SMTP_BIND"));

        let helm_open = ServiceNetworkAccess::for_service(
            ServiceKind::Http,
            Some("0.0.0.0:8080"),
            Some(PeerPolicySetting::Open),
        );
        assert_eq!(helm_open.policy, "open");
        assert!(helm_open.open_to_reachable_clients);
        assert!(!helm_open.enforced_by_gantry);
        assert!(!helm_open.enforcement_verified);
        assert_eq!(helm_open.setting_hint, Some("networkPolicy.from"));

        let helm_disabled = ServiceNetworkAccess::for_service(
            ServiceKind::Icap,
            Some("0.0.0.0:1344"),
            Some(PeerPolicySetting::PolicyDisabled),
        );
        assert_eq!(helm_disabled.policy, "policy_disabled");
        assert!(helm_disabled.open_to_reachable_clients);
        assert!(!helm_disabled.enforced_by_gantry);
        assert!(!helm_disabled.enforcement_verified);
        assert_eq!(helm_disabled.setting_hint, Some("networkPolicy.enabled"));

        let helm_wildcard = ServiceNetworkAccess::for_service(
            ServiceKind::Smtp,
            Some("0.0.0.0:2525"),
            Some(PeerPolicySetting::UnrestrictedRule),
        );
        assert_eq!(helm_wildcard.policy, "unrestricted_rule");
        assert!(helm_wildcard.open_to_reachable_clients);
        assert!(!helm_wildcard.enforced_by_gantry);
        assert!(!helm_wildcard.enforcement_verified);
        assert_eq!(helm_wildcard.setting_hint, Some("networkPolicy.smtpFrom"));

        let helm_np = ServiceNetworkAccess::for_service(
            ServiceKind::Icap,
            Some("[::]:1344"),
            Some(PeerPolicySetting::NetworkPolicy(Some(3))),
        );
        assert_eq!(helm_np.policy, "network_policy");
        assert_eq!(helm_np.peer_rules, Some(3));
        assert!(!helm_np.open_to_reachable_clients);
        assert!(!helm_np.enforced_by_gantry);
        assert!(!helm_np.enforcement_verified);
        assert_eq!(helm_np.setting_hint, Some("networkPolicy.icapFrom"));

        let helm_np_uncounted = ServiceNetworkAccess::for_service(
            ServiceKind::Http,
            Some("0.0.0.0:8080"),
            Some(PeerPolicySetting::NetworkPolicy(None)),
        );
        assert_eq!(helm_np_uncounted.policy, "network_policy");
        assert_eq!(helm_np_uncounted.peer_rules, None);
        assert!(!helm_np_uncounted.open_to_reachable_clients);
        assert!(!helm_np_uncounted.enforcement_verified);

        // Defensive fail-closed guard if zero rules were ever passed programmatically.
        let zero_rules = ServiceNetworkAccess::for_service(
            ServiceKind::Http,
            Some("0.0.0.0:8080"),
            Some(PeerPolicySetting::NetworkPolicy(Some(0))),
        );
        assert_eq!(zero_rules.policy, "open");
        assert_eq!(zero_rules.peer_rules, None);
        assert!(zero_rules.open_to_reachable_clients);
        assert!(!zero_rules.enforcement_verified);
    }

    #[test]
    fn default_status_is_loopback_http_with_gateways_disabled() {
        let status = NetworkAccessStatus::default();
        assert!(status.http.enabled);
        assert_eq!(status.http.bind.as_deref(), Some("127.0.0.1:0"));
        assert!(status.http.loopback_only);
        assert_eq!(status.http.policy, "loopback");
        assert!(status.http.enforced_by_gantry);
        assert!(status.http.enforcement_verified);
        assert!(!status.http.open_to_reachable_clients);

        assert!(!status.icap.enabled);
        assert_eq!(status.icap.policy, "disabled");
        assert!(!status.smtp.enabled);
        assert_eq!(status.smtp.policy, "disabled");
    }
}
