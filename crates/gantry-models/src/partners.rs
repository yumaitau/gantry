use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Everything to and from a partner is stopped, for example because somebody took over their mailbox. Nothing is deleted:
/// what is stopped works again when the stop ends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartnerStop {
    pub id: String,
    /// What people call the partner.
    pub name: String,
    /// The partner is meant wherever one of these is a part of a name: of a link, a place that a transfer goes to or comes
    /// from, or a watched folder.
    pub words: Vec<String>,
    /// The partner is meant by all addresses in these domains and the domains under them.
    pub mail_domains: Vec<String>,
    pub reason: String,
    pub stopped_by: String,
    pub stopped_at: DateTime<Utc>,
    /// Who let the partner back in. Missing while the stop counts.
    pub ended_by: Option<String>,
    pub ended_at: Option<DateTime<Utc>>,
    pub end_note: Option<String>,
}

/// Small letters, and one space wherever there are some, so that `Harbour  Pilots` is `harbour pilots`.
fn plain(text: &str) -> String {
    let words: Vec<&str> = text.split_whitespace().collect();
    words.join(" ").to_lowercase()
}

impl PartnerStop {
    /// Whether a name or a mail address is about this partner. A text with an `@` counts as addresses only, so that a word
    /// does not stop colleagues whose address has it.
    pub fn is_about(&self, text: &str) -> bool {
        if text.contains('@') {
            let addresses = text.split(|c: char| c.is_whitespace() || "<>,;".contains(c));
            let mut domains = addresses.filter_map(|it| it.rsplit_once('@'));
            return domains.any(|(_, domain)| self.has_domain(domain));
        }
        let text = plain(text);
        self.words.iter().any(|word| {
            let word = plain(word);
            // `bp` is a name, and also in many words.
            match word.chars().count() {
                0 => false,
                1..=2 => text
                    .split(|c: char| !c.is_alphanumeric())
                    .any(|it| it == word),
                _ => text.contains(&word),
            }
        })
    }

    fn has_domain(&self, domain: &str) -> bool {
        let domain = domain.trim_end_matches(['.', '>']).to_lowercase();
        self.mail_domains.iter().any(|stopped| {
            let stopped = stopped.to_lowercase();
            domain == stopped
                || domain
                    .strip_suffix(&stopped)
                    .is_some_and(|rest| rest.ends_with('.'))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stop(words: &[&str], mail_domains: &[&str]) -> PartnerStop {
        let all = |of: &[&str]| of.iter().map(|it| it.to_string()).collect();
        PartnerStop {
            id: "1".into(),
            name: "Pilots".into(),
            words: all(words),
            mail_domains: all(mail_domains),
            reason: "Test".into(),
            stopped_by: "dana".into(),
            stopped_at: Utc::now(),
            ended_by: None,
            ended_at: None,
            end_note: None,
        }
    }

    #[test]
    fn it_is_about_the_partner_and_nobody_else() {
        let stop = stop(&["Harbour Pilots"], &["pilots.example"]);
        for theirs in [
            "HARBOUR  pilots Pty Ltd",
            "EXTERNAL:Harbour Pilots",
            "bo@pilots.example",
            "SMTP:Bo@Mail.Pilots.Example.",
            "SMTP:anna@port.example,bo@pilots.example",
            "Bo <bo@pilots.example>",
        ] {
            assert!(stop.is_about(theirs), "{theirs}");
        }
        for not in [
            "Harbour Master",
            "pilots.example",
            "bo@notpilots.example",
            "bo@pilots.example.org",
            "\"harbour pilots\"@port.example",
            "",
        ] {
            assert!(!stop.is_about(not), "{not}");
        }
        let short = super::tests::stop(&["BP"], &[]);
        assert!(short.is_about("bp Marine") && short.is_about("EXTERNAL:BP"));
        assert!(!short.is_about("Subpart Ltd"));
    }
}
