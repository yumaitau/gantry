//! Marking words in which the text recognition took a letter for one that looks like it.

/// The words that markings are made of. Shorter ones are left out, as they become other words easily.
const WORDS: [&str; 12] = [
    "OFFICIAL",
    "PROTECTED",
    "SECRET",
    "SENSITIVE",
    "CONFIDENTIAL",
    "RESTRICTED",
    "UNCLASSIFIED",
    "CLASSIFIED",
    "CABINET",
    "NATIONAL",
    "NOFORN",
    "AUSTEO",
];

/// Letters that look alike in print. `T` and `J` are not here, since PROJECTED is a word of its own.
const ALIKE: [&str; 10] = [
    THIN, "EFCBL", "O0QDCG", "CG(", "S5$8B", "RPKAB", "PF", "VYU", "HNM", "DBE",
];
/// These are taken for each other most often, and count half.
const THIN: &str = "ILT1!|l";

fn looks_like(read: char, letter: char, group: &str) -> bool {
    group.contains(read) && group.contains(letter)
}

/// How much differs, or `None` if one of the letters does not look like what it should be.
fn differences(read: &[char], word: &[char]) -> Option<usize> {
    if read.len() != word.len() {
        return None;
    }
    let mut count = 0;
    for (&read, &letter) in read.iter().zip(word) {
        if read == letter {
            continue;
        }
        count += match looks_like(read, letter, THIN) {
            true => 1,
            false if ALIKE.iter().any(|group| looks_like(read, letter, group)) => 2,
            false => return None,
        };
    }
    Some(count)
}

/// The same without one of its thin letters, which get lost between others.
fn without_a_thin_letter(all: &[char]) -> impl Iterator<Item = Vec<char>> + '_ {
    let thin = all.iter().enumerate();
    let thin = thin.filter(|(_, letter)| matches!(letter, 'I' | 'L' | '1' | '|' | 'l' | '!'));
    thin.map(|(at, _)| [&all[..at], &all[at + 1..]].concat())
}

/// The marking word at the start of `text` if it is there with a mistake, and how long it is there.
fn marking_word(text: &[char]) -> Option<(&'static str, usize)> {
    let mut best: Option<(usize, &'static str, usize)> = None;
    for word in WORDS {
        let letters: Vec<char> = word.chars().collect();
        let most = if letters.len() < 8 { 2 } else { 4 };
        for length in letters.len() - 1..=letters.len() + 1 {
            let Some(read) = text.get(..length) else {
                continue;
            };
            // It goes on, so it is another word, unless only the gap before the next one was lost.
            let rest = &text[length..];
            let goes_on = rest.first().is_some_and(|c| c.is_alphanumeric());
            let is_next = rest
                .get(..4)
                .is_some_and(|next| next == ['S', 'e', 'n', 's']);
            if goes_on && !is_next {
                continue;
            }
            let found = match length.cmp(&letters.len()) {
                std::cmp::Ordering::Equal => differences(read, &letters),
                std::cmp::Ordering::Less => without_a_thin_letter(&letters)
                    .filter_map(|letters| differences(read, &letters))
                    .min()
                    .map(|count| count + 1),
                std::cmp::Ordering::Greater => without_a_thin_letter(read)
                    .filter_map(|read| differences(&read, &letters))
                    .min()
                    .map(|count| count + 1),
            };
            // One without a mistake is found anyway.
            match found {
                Some(0) => return None,
                Some(count) if count <= most && best.is_none_or(|(least, ..)| count < least) => {
                    best = Some((count, word, length));
                }
                _ => {}
            }
        }
    }
    best.map(|(_, word, length)| (word, length))
}

/// The line with its marking words as they were probably written, if any was misread.
fn corrected(line: &str) -> Option<String> {
    let letters: Vec<char> = line.chars().collect();
    let (mut out, mut at, mut is_changed) = (String::new(), 0, false);
    while at < letters.len() {
        let is_start = at == 0 || !letters[at - 1].is_alphanumeric();
        let found = is_start.then(|| marking_word(&letters[at..])).flatten();
        if let Some((word, length)) = found {
            out.push_str(word);
            at += length;
            is_changed = true;
        } else {
            out.push(letters[at]);
            at += 1;
        }
    }
    is_changed.then_some(out)
}

/// The lines of a text in which a marking word was misread, corrected.
pub(crate) fn corrected_lines(text: &str) -> String {
    let mut all = String::new();
    for line in text.lines().filter_map(corrected) {
        all.push('\n');
        all.push_str(&line);
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn letters_that_look_alike_are_put_right() {
        for (read, meant) in [
            ("OFFICTAL: Sensitive", "OFFICIAL: Sensitive"),
            ("OFFICTALSensitive", "OFFICIALSensitive"),
            ("OFFICAL", "OFFICIAL"),
            ("OFFICIIAL", "OFFICIAL"),
            ("0FFlCIAL", "OFFICIAL"),
            ("PROTECIED", "PROTECTED"),
            ("PROTECTEO // CABINFT", "PROTECTED // CABINET"),
            ("Page 3 of 9 SFCRET", "Page 3 of 9 SECRET"),
            ("TOP SECREI", "TOP SECRET"),
            ("[RESTRICTFD]", "[RESTRICTED]"),
            ("OFFTCTAT.", "OFFICIAL."),
            ("PROTECTEB", "PROTECTED"),
        ] {
            assert_eq!(corrected(read).as_deref(), Some(meant), "{read}");
        }
    }

    #[test]
    fn other_words_stay() {
        for text in [
            "PROJECTED PROTESTED DETECTED PROTECTS PROTECTOR PROTECTION",
            "SECRETS SECRETARY SECRETE SECRETED SECTOR REGRET",
            "OFFICIALS OFFICER OFFICE OFFICIATE INITIAL",
            "RESTRICT CONFIDENT CONFIDENTIALLY SENSITIZE SENSITIVITY",
            "Official Protected Secret secret protected",
            "CLASSIFY GLASSFUL CABINETS CABIN NATIONALS NOTIONAL RATIONAL",
            "OFFICIAL: Sensitive PROTECTED SECRET",
            "",
        ] {
            assert_eq!(corrected(text), None, "{text}");
        }
    }
}
