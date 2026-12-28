use std::collections::BTreeMap;
use std::ops::Range;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::common::default_classification;
use crate::detection::Heuristic;

/// Ordered pipeline execution stages for analysis services.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ServiceStage {
    Filter,
    Extract,
    #[default]
    Core,
    Secondary,
    Post,
}

impl ServiceStage {
    /// All stages in execution order.
    pub const ALL: [ServiceStage; 5] = [
        ServiceStage::Filter,
        ServiceStage::Extract,
        ServiceStage::Core,
        ServiceStage::Secondary,
        ServiceStage::Post,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            ServiceStage::Filter => "FILTER",
            ServiceStage::Extract => "EXTRACT",
            ServiceStage::Core => "CORE",
            ServiceStage::Secondary => "SECONDARY",
            ServiceStage::Post => "POST",
        }
    }
}

/// Allowed parameter types for per-submission service parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ServiceParamType {
    #[default]
    Str,
    Int,
    Bool,
    List,
}

/// User-overridable submission parameter declared by a service.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServiceParam {
    pub name: String,
    #[serde(rename = "type", alias = "param_type", default)]
    pub param_type: ServiceParamType,
    #[serde(default)]
    pub default: serde_json::Value,
    #[serde(default)]
    pub value: serde_json::Value,
    #[serde(default)]
    pub list: Vec<serde_json::Value>,
    #[serde(default)]
    pub hide: bool,
}

/// Whether a setting called `name` is a secret, such as an API key. This one rule says what is encrypted, what
/// nobody is shown, and what the audit log leaves out.
pub fn is_secret_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let mut words = name.split(|c: char| !c.is_ascii_alphanumeric());
    let is_word = words.any(|word| {
        word.ends_with("key")
            || word.ends_with("keys")
            || ["pwd", "bearer", "cookie"].contains(&word)
    });
    is_word
        || [
            "secret",
            "token",
            "api_key",
            "apikey",
            "password",
            "passwd",
            "credential",
            "passphrase",
            "authorization",
            "auth_header",
        ]
        .iter()
        .any(|part| name.contains(part))
}

/// Where the passwords are in the addresses in `text`, such as `https://name:password@host`. A name without a
/// password is one too, because some servers take a key there.
pub fn secrets_in_addresses(text: &str) -> Vec<Range<usize>> {
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(colon) = text[from..].find(':').map(|n| from + n) {
        from = colon + 1;
        let is_part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.');
        let before = &text[..colon];
        let scheme = &before[before.trim_end_matches(is_part).len()..];
        let rest = &text[from..];
        let start = text.len() - rest.trim_start_matches(['/', '\\']).len();
        // Programs open these with any number of slashes, also with none.
        let is_web = ["http", "https", "ws", "wss", "ftp"];
        let is_web = is_web.iter().any(|it| scheme.eq_ignore_ascii_case(it));
        if scheme.is_empty() || !(is_web || rest.starts_with("//")) {
            continue;
        }
        let place = &text[start..];
        let place = &place[..place.find(['/', '?', '#', '\\']).unwrap_or(place.len())];
        // A password can have a space in it, but text can also go on after an address.
        let word = &place[..place.find(char::is_whitespace).unwrap_or(place.len())];
        let place = if word.contains(':') { place } else { word };
        // The last sign counts, because a password can have one in it.
        let Some(host) = place.rfind('@') else {
            continue;
        };
        let name = place[..host].find(':').unwrap_or(host);
        let password = (name + 1).min(host)..host;
        let secret = if password.is_empty() {
            0..name
        } else {
            password
        };
        if !secret.is_empty() {
            found.push(start + secret.start..start + secret.end);
        }
        from = start + host;
    }
    found
}

/// Runtime execution metrics for a service.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct ServiceStats {
    #[serde(default)]
    pub runs: u64,
    #[serde(default)]
    pub errors: u64,
    #[serde(default)]
    pub avg_ms: f64,
    #[serde(default)]
    pub last_run: Option<DateTime<Utc>>,
}

/// Service specification and runtime configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServiceSpec {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_category")]
    pub category: String,
    #[serde(default)]
    pub stage: ServiceStage,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub is_external: bool,
    #[serde(default = "default_accepts")]
    pub accepts: String,
    #[serde(default)]
    pub rejects: Option<String>,
    #[serde(default = "default_timeout")]
    pub timeout: u64,
    #[serde(default)]
    pub disable_cache: bool,
    #[serde(default = "default_classification")]
    pub default_result_classification: String,
    #[serde(default)]
    pub submission_params: Vec<ServiceParam>,
    #[serde(default)]
    pub config: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub heuristics: Vec<Heuristic>,
    #[serde(default)]
    pub stats: ServiceStats,
    /// Which settings of a built-in service an administrator changed, for those that would
    /// otherwise follow the version of Gantry: `accepts`, `rejects`, `stage`, and so on.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub customized: Vec<String>,
}

impl ServiceSpec {
    /// The settings of this service that differ from `shipped`, by name.
    pub fn changed_from(&self, shipped: &ServiceSpec) -> Vec<String> {
        [
            ("accepts", self.accepts != shipped.accepts),
            ("rejects", self.rejects != shipped.rejects),
            ("stage", self.stage != shipped.stage),
            ("description", self.description != shipped.description),
            ("category", self.category != shipped.category),
        ]
        .into_iter()
        .filter(|(_, changed)| *changed)
        .map(|(name, _)| name.to_string())
        .collect()
    }

    /// Keep the settings that an administrator changed in `stored`, when this is what a new version
    /// ships.
    pub fn keep_customized(&mut self, stored: &ServiceSpec) {
        for name in &stored.customized {
            match name.as_str() {
                "accepts" => self.accepts.clone_from(&stored.accepts),
                "rejects" => self.rejects.clone_from(&stored.rejects),
                "stage" => self.stage = stored.stage,
                "description" => self.description.clone_from(&stored.description),
                "category" => self.category.clone_from(&stored.category),
                _ => continue,
            }
            self.customized.push(name.clone());
        }
    }
}

/// Alias for `ServiceSpec` when referenced as runtime service configuration.
pub type ServiceConfig = ServiceSpec;

fn default_category() -> String {
    "Static Analysis".to_string()
}

fn default_true() -> bool {
    true
}

fn default_accepts() -> String {
    ".*".to_string()
}

fn default_timeout() -> u64 {
    60
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_in_addresses_are_found() {
        for (text, wanted) in [
            ("https://jo:pass@host/x", vec!["pass"]),
            ("https://jo:p@ss:w@host", vec!["p@ss:w"]),
            ("https://key@host:8080/", vec!["key"]),
            ("https://key:@host", vec!["key"]),
            ("a=ftp://a:b@one, https://c:d@two?x=y@z", vec!["b", "d"]),
            ("https://one,https://c:d@two", vec!["d"]),
            ("https://host/path@x", vec![]),
            ("https://@host", vec![]),
            ("https://host see jo@example.org", vec![]),
            ("jo@example.org", vec![]),
            ("://", vec![]),
            ("https:", vec![]),
            ("https://jo:pa<s\"s>@host", vec!["pa<s\"s>"]),
            ("https://jo:pa\u{a0}s s@host", vec!["pa\u{a0}s s"]),
            ("https:///jo:pass@host", vec!["pass"]),
            ("HTTPS:/jo:pass@host", vec!["pass"]),
            ("https:jo:pass@host", vec!["pass"]),
            ("https:\\\\jo:pass@host", vec!["pass"]),
            ("https://ftp:x@host", vec!["x"]),
            ("https://j\u{f6}:p\u{e4}ss@host", vec!["p\u{e4}ss"]),
            ("smb://dom;jo:pass@host", vec!["pass"]),
            ("time: 12:30, ratio 1:2@3", vec![]),
        ] {
            let found = secrets_in_addresses(text).into_iter().map(|it| &text[it]);
            assert_eq!(found.collect::<Vec<_>>(), wanted, "{text}");
        }
    }
}
