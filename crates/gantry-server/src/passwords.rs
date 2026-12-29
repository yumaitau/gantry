//! What a new password has to be. Long ones that nobody else has are strong, and rules about digits
//! and signs only make people write them down (ISM-0421, ISM-2078, and ISM-2080).

use std::collections::HashSet;
use std::path::Path;

use anyhow::Context;
use sha1::{Digest, Sha1};

/// The start of the SHA-1 of a password, as lists of stolen passwords have it.
type Print = [u8; 8];

/// Made from the 10,000 most common passwords in SecLists by `scripts/common-passwords.py`.
const COMMON: &[u8] = include_bytes!("common_passwords.bin");

/// For passwords without a second factor on systems up to PROTECTED (ISM-0421).
pub const ISM_LEAST_CHARS: u32 = 15;
pub const LEAST_CHARS: u32 = 8;

#[derive(Debug, Clone)]
pub struct PasswordRules {
    pub least_chars: usize,
    refused: HashSet<Print>,
}

fn print_of(password: &str) -> Print {
    let digest = Sha1::digest(password.as_bytes());
    digest.first_chunk().copied().unwrap_or_default()
}

impl Default for PasswordRules {
    fn default() -> Self {
        PasswordRules {
            least_chars: LEAST_CHARS as usize,
            refused: COMMON.as_chunks().0.iter().copied().collect(),
        }
    }
}

impl PasswordRules {
    pub fn new(least_chars: u32) -> Self {
        PasswordRules {
            least_chars: least_chars as usize,
            ..Self::default()
        }
    }

    /// Refuse the passwords in a file too: one in each line, as it is or as the SHA-1 of it. What is
    /// behind a colon after a hash, such as how often it was stolen, does not count.
    pub fn refuse_those_in(&mut self, file: &Path) -> anyhow::Result<usize> {
        let text = std::fs::read(file)
            .with_context(|| format!("cannot read the list of passwords {}", file.display()))?;
        let before = self.refused.len();
        for line in String::from_utf8_lossy(&text).lines() {
            let hash = line.split(':').next().unwrap_or_default().trim();
            let hash = (hash.len() == 40).then(|| hex::decode(hash).ok()).flatten();
            let print = match hash.as_deref().and_then(<[u8]>::first_chunk) {
                Some(print) => *print,
                None if line.trim().is_empty() => continue,
                None => print_of(&line.trim().to_lowercase()),
            };
            self.refused.insert(print);
        }
        Ok(self.refused.len() - before)
    }

    fn is_known(&self, password: &str) -> bool {
        self.refused.contains(&print_of(password))
            || self.refused.contains(&print_of(&password.to_lowercase()))
    }

    /// Whether anybody could guess it: one that many people have, also with digits and signs around
    /// it, the same few letters again and again, or letters in a row.
    fn is_easy(&self, password: &str) -> bool {
        let is_letter = |c: char| c.is_alphabetic();
        let word = password.trim_matches(|c| !is_letter(c));
        let letters: Vec<char> = password.to_lowercase().chars().collect();
        let repeats = (1..=letters.len() / 2).find(|length| {
            let unit = &letters[..*length];
            letters.chunks(*length).all(|part| unit.starts_with(part))
        });
        let is_repeated = repeats.is_some_and(|length| {
            let unit: String = letters[..length].iter().collect();
            length <= 4 || self.is_known(&unit)
        });
        let step = |pair: &[char]| match (pair[0], pair[1]) {
            ('9', '0') => 1,
            ('0', '9') => -1,
            (one, other) => i64::from(u32::from(other)) - i64::from(u32::from(one)),
        };
        let mut steps = letters.windows(2).map(step);
        let first = steps.next().unwrap_or_default();
        let is_in_a_row = first.abs() <= 1 && steps.all(|step| step == first);
        self.is_known(password)
            || word.chars().count() >= 4 && self.is_known(word)
            || is_repeated
            || is_in_a_row
    }

    /// Say why a password for `username` cannot be taken.
    pub fn check(&self, username: &str, password: &str) -> Result<(), String> {
        if password.chars().count() < self.least_chars {
            return Err(format!(
                "The password must have at least {} characters. Several words are easy to remember",
                self.least_chars
            ));
        }
        let name = username
            .split('@')
            .next()
            .unwrap_or_default()
            .to_lowercase();
        let has_name = name.chars().count() >= 4 && password.to_lowercase().contains(&name);
        if has_name && password.chars().count() < name.chars().count() + self.least_chars {
            return Err("The password has the name of the account in it, and little else".into());
        }
        if self.is_easy(password) {
            return Err(
                "Many people have this password, or one like it, so it is easy to guess. Choose another"
                    .into(),
            );
        }
        Ok(())
    }
}

/// Whether `secret` is what a guide has in the place of a real one. Whoever reads the guides knows it.
pub fn is_from_a_guide(secret: &str) -> bool {
    let secret = secret.trim().to_lowercase();
    let examples = [
        "gantry-admin",
        "replace-with",
        "change-me",
        "change-this",
        "changeme",
        "choose-a",
        "a-long-random",
    ];
    examples.iter().any(|it| secret.starts_with(it))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_password_that_others_have_is_refused() {
        let rules = PasswordRules::default();
        for bad in [
            "short",
            "password",
            "PassWord",
            "Password1",
            "password2026!",
            "!!dragon!!",
            "aaaaaaaaaaaaaaaa",
            "abcabcabcabcabc",
            "monkeymonkeymonkey",
            "123456789012345",
            "9876543210",
            "abcdefghijklmnop",
            "jo.smith1",
        ] {
            assert!(rules.check("jo.smith@example.test", bad).is_err(), "{bad}");
        }
        for good in [
            "correct horse battery staple",
            "from-the-boss",
            "x8273645120938471",
            "Die Pumpe läuft",
            "jo.smith likes green pumps",
        ] {
            assert_eq!(rules.check("jo.smith@example.test", good), Ok(()), "{good}");
        }
    }

    #[test]
    fn a_secret_from_a_guide_is_noticed() {
        for copied in [
            "replace-with-a-long-random-passphrase",
            "Change-Me",
            " choose-a-strong-password",
        ] {
            assert!(is_from_a_guide(copied), "{copied}");
        }
        assert!(!is_from_a_guide("9f2c31d07ab4") && !is_from_a_guide("we replace pumps"));
    }

    #[test]
    fn nobody_is_asked_for_digits_and_signs() {
        let rules = PasswordRules::new(ISM_LEAST_CHARS);
        assert!(
            rules.check("jo", "Tr0ub4dor!&3xy").is_err(),
            "14 characters"
        );
        assert_eq!(rules.check("jo", "green pumps run"), Ok(()));
    }

    #[test]
    fn a_list_of_stolen_passwords_can_be_added() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let hash = hex::encode_upper(Sha1::digest(b"northside pumps"));
        std::fs::write(file.path(), format!("Blue Valve Seven\n\n{hash}:12\r\n")).unwrap();
        let mut rules = PasswordRules::default();
        assert_eq!(rules.refuse_those_in(file.path()).unwrap(), 2);
        for bad in ["blue valve seven", "Blue Valve Seven", "northside pumps"] {
            assert!(rules.check("jo", bad).is_err(), "{bad}");
        }
        assert!(rules.refuse_those_in(Path::new("/no/such/list")).is_err());
    }
}
