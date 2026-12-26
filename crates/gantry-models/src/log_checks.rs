//! Regular checks of the log of transfers (ISM-1294, ISM-0660, and ISM-1523).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::transfer::{ApprovalDecision, QuarantineReason, QuarantineStatus};

/// Which transfers a person looks at. Gantry compares all of them with the audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogCheckScope {
    /// Those that stand out, and some that chance picks
    Some,
    All,
}

/// A transfer as it was when the check began, so that the check says later what somebody judged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferFacts {
    pub filename: String,
    pub sha256: String,
    pub clean_sha256: Option<String>,
    pub submitter: String,
    /// Who set up the share or the connector that it came through
    pub sponsor: Option<String>,
    pub created_at: DateTime<Utc>,
    pub status: QuarantineStatus,
    pub policy_name: String,
    pub source_domain: String,
    pub target_domain: String,
    pub classification: String,
    pub target_classification: String,
    pub highest_detected_marking: Option<String>,
    pub reasons: Vec<QuarantineReason>,
    pub approvals: Vec<ApprovalDecision>,
}

/// What the audit log says about a transfer whose record is gone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoggedTransfer {
    /// Who sent it, who set up its share or connector, and who decided about it
    pub people: Vec<String>,
    /// Those of the file and of its destination
    pub markings: Vec<String>,
}

/// A transfer that somebody has to look at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckedTransfer {
    pub id: String,
    /// `None` if only the audit log has it.
    pub transfer: Option<TransferFacts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logged: Option<LoggedTransfer>,
    /// What does not fit together. The transfer should not have gone like this.
    #[serde(default)]
    pub problems: Vec<String>,
    /// What is allowed, and still needs a look, such as an exception by an administrator.
    #[serde(default)]
    pub remarks: Vec<String>,
    #[serde(default)]
    pub looked_by: Option<String>,
    #[serde(default)]
    pub looked_at: Option<DateTime<Utc>>,
    /// What that person said. `None` until then.
    #[serde(default)]
    pub is_right: Option<bool>,
    #[serde(default)]
    pub note: String,
}

/// A change to the rules in the time that a check is about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleChange {
    pub at: DateTime<Utc>,
    pub who: String,
    /// The action in the audit log, such as `directional_policy.save`
    pub action: String,
    pub name: String,
    /// Each setting that is another one now, with both values
    #[serde(default)]
    pub changes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogCheck {
    pub id: String,
    /// Transfers after this, up to and with `to`
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    pub scope: LogCheckScope,
    pub started_by: String,
    pub started_at: DateTime<Utc>,
    /// All in that time, which Gantry compared with the audit log
    pub transfers: usize,
    /// Why the audit log itself cannot be relied on, if that is so
    #[serde(default)]
    pub log_problem: Option<String>,
    #[serde(default)]
    pub rule_changes: Vec<RuleChange>,
    /// Those that a person has to look at
    pub items: Vec<CheckedTransfer>,
    #[serde(default)]
    pub done_by: Option<String>,
    #[serde(default)]
    pub done_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub note: String,
}

impl LogCheck {
    pub fn left(&self) -> usize {
        let is_left = |item: &&CheckedTransfer| item.is_right.is_none();
        self.items.iter().filter(is_left).count()
    }

    /// Transfers that somebody found wrong.
    pub fn not_right(&self) -> usize {
        let is_wrong = |item: &&CheckedTransfer| item.is_right == Some(false);
        self.items.iter().filter(is_wrong).count()
    }

    /// Transfers that do not fit the audit log or the rules, whatever people said about them.
    pub fn misfits(&self) -> usize {
        let is_one = |item: &&CheckedTransfer| !item.problems.is_empty();
        self.items.iter().filter(is_one).count()
    }
}
