use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::common::default_classification;
use crate::submission::ServiceSelection;

/// What was used to sign in, besides the password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecondFactor {
    #[default]
    None,
    /// A code of an app. A false page can ask for it and use it.
    Code,
    /// A passkey or a security key, which works only at the right address
    Passkey,
    /// One of the identity provider
    SingleSignOn,
    /// One of those for somebody who lost the others
    RecoveryCode,
}

impl SecondFactor {
    pub fn is_any(self) -> bool {
        self != Self::None
    }

    /// The one with this number in the database.
    pub fn from_number(number: i64) -> Self {
        match number {
            1 => Self::Code,
            2 => Self::Passkey,
            3 => Self::SingleSignOn,
            4 => Self::RecoveryCode,
            _ => Self::None,
        }
    }
}

/// Stored API key record associated with a user (hash is never serialized to API clients).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiKeyRecord {
    pub name: String,
    #[serde(default)]
    pub acl: Vec<String>,
    #[serde(default, skip_serializing)]
    pub key_hash: String,
    pub created: DateTime<Utc>,
    #[serde(default)]
    pub last_used: Option<DateTime<Utc>>,
    #[serde(default)]
    pub expiry_ts: Option<DateTime<Utc>>,
    /// What its owner had signed in with when they made it. `None` for one from before this was noted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_factor: Option<SecondFactor>,
}

/// Per-user default submission and console UI settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSettings {
    #[serde(default = "default_classification")]
    pub classification: String,
    #[serde(default)]
    pub deep_scan: bool,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_download_encoding")]
    pub download_encoding: String,
    #[serde(default = "default_expand_min_score")]
    pub expand_min_score: i32,
    #[serde(default)]
    pub ignore_cache: bool,
    #[serde(default)]
    pub ignore_filtering: bool,
    #[serde(default)]
    pub ignore_recursion_prevention: bool,
    #[serde(default = "default_priority")]
    pub priority: u16,
    #[serde(default = "default_submission_view")]
    pub submission_view: String,
    #[serde(default = "default_ttl")]
    pub ttl: u32,
    #[serde(default = "default_theme")]
    pub theme: String,
    #[serde(default)]
    pub services: ServiceSelection,
}

impl Default for UserSettings {
    fn default() -> Self {
        Self {
            classification: default_classification(),
            deep_scan: false,
            description: String::new(),
            download_encoding: default_download_encoding(),
            expand_min_score: default_expand_min_score(),
            ignore_cache: false,
            ignore_filtering: false,
            ignore_recursion_prevention: false,
            priority: default_priority(),
            submission_view: default_submission_view(),
            ttl: default_ttl(),
            theme: default_theme(),
            services: ServiceSelection::default(),
        }
    }
}

fn default_download_encoding() -> String {
    "raw".to_string()
}
fn default_expand_min_score() -> i32 {
    500
}
fn default_priority() -> u16 {
    1000
}
fn default_submission_view() -> String {
    "report".to_string()
}
fn default_ttl() -> u32 {
    30
}
fn default_theme() -> String {
    "dark".to_string()
}
fn default_true() -> bool {
    true
}

/// User account document. `password_hash` is always skipped during JSON serialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    #[serde(alias = "uname")]
    pub username: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default = "default_classification")]
    pub classification: String,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub is_admin: bool,
    #[serde(default = "default_true")]
    pub is_active: bool,
    #[serde(default, skip_serializing)]
    pub password_hash: String,
    #[serde(default)]
    pub api_keys: BTreeMap<String, ApiKeyRecord>,
    #[serde(default)]
    pub settings: UserSettings,
    #[serde(default)]
    pub groups: Vec<String>,
    pub created: DateTime<Utc>,
    #[serde(default)]
    pub last_login: Option<DateTime<Utc>>,
}
