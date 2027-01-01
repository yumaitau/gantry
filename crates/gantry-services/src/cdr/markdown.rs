//! Markdown may hold HTML, and some programs show it as it is. Each tag is read here the way a
//! browser reads it, whatever comes before it, because programs disagree about where code, comments
//! and tags begin.

use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;

use regex::{Captures, Regex};

use super::html_svg::{is_dangerous_style, is_script_uri, remote_host, without_remote_attributes};

/// Elements that run something, load something, or change how the text after them is read.
const ACTIVE: &[&str] = &[
    "animate",
    "animatemotion",
    "animatetransform",
    "applet",
    "base",
    "embed",
    "frame",
    "frameset",
    "iframe",
    "link",
    "math",
    "meta",
    "object",
    "portal",
    "script",
    "set",
    "style",
    "svg",
    "template",
];

/// How much of the text may be looked at for every byte of it, so that tags without an end cannot
/// make this slow. An ordinary document needs less than one.
const MAX_EFFORT: usize = 8;

/// Make tags that could run something plain text, and stop links that do. Returns how many.
pub(super) fn without_active_markup(text: &str) -> (String, u32) {
    let (text, scripts) = without_scripts(text);
    let (text, links) = without_script_links(&text);
    let bytes = text.as_bytes();
    let mut effort = bytes.len().saturating_mul(MAX_EFFORT);
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    let mut tags = 0u32;
    for (at, _) in text.match_indices('<') {
        let rest = &bytes[at + 1..];
        if !rest.first().is_some_and(u8::is_ascii_alphabetic) {
            continue;
        }
        let (is_active, length) = read_tag(&text[at + 1..], effort);
        effort = effort.saturating_sub(length);
        if is_active {
            out.push_str(&text[copied..at]);
            out.push_str("&lt;");
            copied = at + 1;
            tags = tags.saturating_add(1);
        }
    }
    out.push_str(&text[copied..]);
    (out, tags.saturating_add(links).saturating_add(scripts))
}

/// Make links of the pictures that load from the internet, so that they only do for somebody who
/// follows one. Returns how many there were, and adds where they lead to `hosts`.
pub(super) fn without_remote_pictures(text: &str, hosts: &mut BTreeSet<String>) -> (String, u32) {
    let mut count = 0u32;
    let mut cleaned = String::with_capacity(text.len());
    let mut copied = 0;
    for (start, host) in remote_pictures(text) {
        // Without it, a second one in front would do the same.
        let signs = text[copied..start].trim_end_matches('!').len();
        cleaned.push_str(&text[copied..copied + signs]);
        let said = &text[start + 1..];
        copied = start + 1;
        if let Some(rest) = said.strip_prefix('[') {
            let gap = rest.len() - rest.trim_start_matches([' ', '\t']).len();
            if rest[gap..].starts_with(']') {
                cleaned.push_str("[picture");
                copied += 1 + gap;
            }
        }
        hosts.insert(host);
        count = count.saturating_add(1);
    }
    cleaned.push_str(&text[copied..]);
    let (cleaned, in_tags) = without_remote_attributes(&cleaned, hosts);
    (cleaned, count.saturating_add(in_tags))
}

/// Where a link or picture leads, if that is the internet. What a backslash is for depends on the
/// program that shows the text.
fn host_of(address: &str) -> Option<String> {
    remote_host(address).or_else(|| remote_host(&address.replace('\\', "")))
}

/// The `!` of each picture that loads from the internet, and from where.
///
/// `![text](address)`, `![text][name]`, and `![name]` are pictures. The text can have brackets, and
/// more pictures, in it.
fn remote_pictures(text: &str) -> Vec<(usize, String)> {
    static DEFINITION: OnceLock<Regex> = OnceLock::new();
    let definition = DEFINITION.get_or_init(|| {
        Regex::new(r"(?m)^[ >]{0,20}\[([^\[\]\n]{1,999})\]:\s{0,20}<?([^\s<>]+)")
            .expect("static regex")
    });
    // Names are the same in capitals, and with any gaps.
    let named = |name: &str| {
        let words: Vec<String> = name.split_whitespace().map(str::to_lowercase).collect();
        words.join(" ")
    };
    let defined = definition.captures_iter(text);
    let defined = defined.filter_map(|found| Some((named(&found[1]), host_of(&found[2])?)));
    let defined: HashMap<String, String> = defined.collect();

    // The address behind a text that ends here, if it is on the internet.
    let host_behind = |end: usize| -> Option<String> {
        let rest = text[end + 1..].strip_prefix('(')?.trim_start();
        let rest = rest.strip_prefix('<').unwrap_or(rest);
        // The host is at the start, after whatever stands for its first letters.
        let mut may_be_far = false;
        let mut end = 0;
        for byte in rest.as_bytes().iter().take(2_100) {
            match byte {
                b' ' | b'\t' | b'\r' | b'\n' | b'<' | b'>' | b')' => break,
                b':' | b'&' | b'/' | b'\\' => may_be_far = true,
                _ => {}
            }
            end += 1;
        }
        let address = &rest[..floor(rest, end)];
        may_be_far.then(|| host_of(address)).flatten()
    };
    // The same for a text that has the name of an address, or is one.
    let host_named = |said: &str, end: usize| -> Option<String> {
        if defined.is_empty() {
            return None;
        }
        let rest = text[end + 1..].strip_prefix('[');
        let rest = rest.map(|rest| &rest[..floor(rest, 1_000)]);
        let name = rest.and_then(|rest| rest.split(['[', ']', '\n']).next());
        let name = name.map(named).filter(|name| !name.is_empty());
        let said = || named(&said[..floor(said, 1_000)]);
        defined.get(&name.unwrap_or_else(said)).cloned()
    };

    let bytes = text.as_bytes();
    let mut found = Vec::new();
    // Pictures of which nobody can say where they end: a bracket in code, in a tag, or behind a
    // backslash is one for some programs, and for others not.
    let mut unclear: Vec<usize> = Vec::new();
    let mut open: Vec<usize> = Vec::new();
    let mut last_host: Option<String> = None;
    let mut specials = 0usize;
    let mut specials_at: HashMap<usize, usize> = HashMap::new();
    let mut backslashes = 0usize;
    let settle = |unclear: &mut Vec<usize>, host: &mut Option<String>, found: &mut Vec<_>| {
        if let Some(host) = host.take().or_else(|| defined.values().next().cloned()) {
            found.extend(unclear.iter().map(|start| (*start, host.clone())));
        }
        unclear.clear();
    };
    for (at, byte) in bytes.iter().enumerate() {
        let is_escaped = backslashes % 2 == 1;
        backslashes = if *byte == b'\\' { backslashes + 1 } else { 0 };
        match byte {
            b'\\' | b'`' | b'<' => specials += 1,
            // An empty line ends a text.
            b'\n' => {
                let next = &bytes[at + 1..];
                let gap = next
                    .iter()
                    .take_while(|b| matches!(b, b' ' | b'\t' | b'\r'))
                    .count();
                if matches!(next.get(gap), None | Some(b'\n')) {
                    let is_picture = |start: &usize| *start > 0 && bytes[start - 1] == b'!';
                    let ambiguous = |start: &usize| specials_at.get(start) != Some(&specials);
                    let left = open.drain(..).filter(is_picture).filter(ambiguous);
                    unclear.extend(left.map(|start| start - 1));
                    settle(&mut unclear, &mut last_host, &mut found);
                    specials_at.clear();
                }
            }
            b'[' if !is_escaped => {
                open.push(at);
                specials_at.insert(at, specials);
            }
            b']' => {
                let behind = host_behind(at);
                if behind.is_some() {
                    last_host.clone_from(&behind);
                }
                let Some(start) = open.pop_if(|_| !is_escaped) else {
                    continue;
                };
                let is_plain = specials_at.remove(&start) == Some(specials);
                let host = behind.or_else(|| host_named(&text[start + 1..at], at));
                if start == 0 || bytes[start - 1] != b'!' {
                    continue;
                }
                let is_word = {
                    let before = bytes[..start - 1].iter().rev();
                    before.take_while(|b| **b == b'\\').count() % 2 == 1
                };
                match host {
                    _ if is_word => {}
                    Some(host) => found.push((start - 1, host)),
                    None if !is_plain => unclear.push(start - 1),
                    None => {}
                }
            }
            _ => {}
        }
    }
    let is_picture = |start: &usize| *start > 0 && bytes[start - 1] == b'!';
    let ambiguous = |start: &usize| specials_at.get(start) != Some(&specials);
    let left = open.iter().copied().filter(is_picture).filter(ambiguous);
    unclear.extend(left.map(|start| start - 1));
    settle(&mut unclear, &mut last_host, &mut found);
    found.sort();
    found.dedup_by_key(|(start, _)| *start);
    found
}

/// Scripts written on one line go altogether. Of others only the tags are changed, because a guide
/// that mentions `<script>` in one place and `</script>` in another would lose all in between.
fn without_scripts(text: &str) -> (String, u32) {
    static TAG: OnceLock<Regex> = OnceLock::new();
    let tag = TAG.get_or_init(|| {
        Regex::new(r"(?i)<script(?:\s[^<>]*)?>|</script\s*>").expect("static regex")
    });
    let mut out = String::with_capacity(text.len());
    let mut count = 0u32;
    for line in text.split_inclusive('\n') {
        let mut copied = 0;
        let mut open = None;
        for found in tag.find_iter(line) {
            if !found.as_str().starts_with("</") {
                open = open.or(Some(found.start()));
            } else if let Some(start) = open.take() {
                out.push_str(&line[copied..start]);
                copied = found.end();
                count = count.saturating_add(1);
            }
        }
        out.push_str(&line[copied..]);
    }
    (out, count)
}

/// Links and link definitions, whose target may be on the next line.
fn without_script_links(text: &str) -> (String, u32) {
    static TARGET: OnceLock<Regex> = OnceLock::new();
    let target = TARGET.get_or_init(|| {
        Regex::new(r"(\]\(\s*|\]:\s*)(?:<([^<>\n]*)|((?:[^\s<>()]|\([^\s<>()]*\))+))")
            .expect("static regex")
    });
    let mut count = 0u32;
    let cleaned = target.replace_all(text, |found: &Captures<'_>| {
        let (angle, address) = match (found.get(2), found.get(3)) {
            (Some(address), _) => ("<", address.as_str()),
            (_, address) => ("", address.map_or("", |a| a.as_str())),
        };
        // A backslash in front of a character stands for that character.
        if !is_script_uri(address) && !is_script_uri(&address.replace('\\', "")) {
            return found[0].to_string();
        }
        count = count.saturating_add(1);
        format!("{}{angle}#blocked", &found[1])
    });
    (cleaned.into_owned(), count)
}

/// Read the tag after a `<` as the HTML standard says to, and tell whether it could run something
/// and how many bytes it has. A tag that is too long to read counts as active.
fn read_tag(tag: &str, effort: usize) -> (bool, usize) {
    #[inline]
    fn is_space(b: u8) -> bool {
        matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0C)
    }
    #[inline]
    fn scan_until(bytes: &[u8], from: usize, limit: usize, stop: impl Fn(u8) -> bool) -> usize {
        if from >= limit {
            return limit;
        }
        match bytes[from..limit].iter().position(|&b| stop(b)) {
            Some(n) => from + n,
            None => limit,
        }
    }

    let bytes = tag.as_bytes();
    let limit = bytes.len().min(effort);
    let mut at = scan_until(bytes, 0, limit, |b| is_space(b) || matches!(b, b'/' | b'>'));
    let tag_name = &tag[..floor(tag, at)];
    // `<javascript:x()>` is a link in Markdown.
    if ACTIVE
        .iter()
        .any(|active| active.eq_ignore_ascii_case(tag_name))
        || is_script_uri(tag_name)
    {
        return (true, at);
    }
    loop {
        at = scan_until(bytes, at, limit, |b| !is_space(b) && b != b'/');
        if at >= effort {
            return (true, at);
        }
        if at >= bytes.len() || bytes[at] == b'>' {
            return (false, at);
        }
        let start = at;
        // An equals sign at the start belongs to the name.
        at = scan_until(bytes, at + 1, limit, |b| {
            is_space(b) || matches!(b, b'/' | b'>' | b'=')
        });
        let name = &tag[floor(tag, start)..floor(tag, at)];
        let after = scan_until(bytes, at, limit, |b| !is_space(b));
        if after >= effort {
            return (true, after);
        }
        let mut value = "";
        let has_value = bytes[..limit].get(after) == Some(&b'=');
        if has_value {
            let start = scan_until(bytes, after + 1, limit, |b| !is_space(b));
            if start >= effort {
                return (true, start);
            }
            let quote = bytes[..limit]
                .get(start)
                .copied()
                .filter(|b| matches!(b, b'"' | b'\''));
            let (from, to) = match quote {
                Some(quote) => (
                    start + 1,
                    scan_until(bytes, start + 1, limit, |b| b == quote),
                ),
                None => (
                    start,
                    scan_until(bytes, start, limit, |b| is_space(b) || b == b'>'),
                ),
            };
            value = &tag[floor(tag, from)..floor(tag, to)];
            at = (to + usize::from(quote.is_some())).min(bytes.len());
        }
        let runs = has_value && name.len() >= 2 && name.as_bytes()[..2].eq_ignore_ascii_case(b"on");
        let is_style = name.eq_ignore_ascii_case("style") && is_dangerous_style(value);
        if runs
            || is_style
            || name.eq_ignore_ascii_case("srcdoc")
            || (!value.is_empty() && is_script_uri(value))
        {
            return (true, at);
        }
    }
}

/// The start of the character at `at`, for the places where a tag was too long to read.
fn floor(text: &str, at: usize) -> usize {
    text.floor_char_boundary(at)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_markup_becomes_text() {
        for (from, to) in [
            ("<img src=x onerror=a()>", "&lt;img src=x onerror=a()>"),
            (
                "<img\nsrc=x\nonerror\n=\na()>",
                "&lt;img\nsrc=x\nonerror\n=\na()>",
            ),
            ("<img a='>' onerror=a()>", "&lt;img a='>' onerror=a()>"),
            ("<img src='x'onerror=a()>", "&lt;img src='x'onerror=a()>"),
            ("<x/onclick=a()>", "&lt;x/onclick=a()>"),
            (
                "<a title=\"<img src=x onerror=a()>\">",
                "<a title=\"&lt;img src=x onerror=a()>\">",
            ),
            (
                "<a href='java\nscript:a()'>b</a>",
                "&lt;a href='java\nscript:a()'>b</a>",
            ),
            (
                "<a href=\"&#106;avascript:a()\">",
                "&lt;a href=\"&#106;avascript:a()\">",
            ),
            (
                "<button formaction=javascript:a()>",
                "&lt;button formaction=javascript:a()>",
            ),
            ("a <SCRIPT>a()</SCRIPT> b", "a  b"),
            ("<script>\na()\n</script>", "&lt;script>\na()\n</script>"),
            (
                "Use `<script>` or `<iframe>`.",
                "Use `&lt;script>` or `&lt;iframe>`.",
            ),
            ("[a](javascript:b('c'))", "[a](#blocked)"),
            ("<svg/onload=a()>", "&lt;svg/onload=a()>"),
            (
                "<set attributeName=onmouseover to=a()>",
                "&lt;set attributeName=onmouseover to=a()>",
            ),
            ("<p srcdoc='x'>", "&lt;p srcdoc='x'>"),
            ("<img src=x onerror=a()", "&lt;img src=x onerror=a()"),
            ("<javascript:a()>", "&lt;javascript:a()>"),
            ("[a](javascript:b)", "[a](#blocked)"),
            ("[a](\n javascript:b)", "[a](\n #blocked)"),
            ("[a](java\\script\\:b)", "[a](#blocked)"),
            ("[a](<java\tscript:b>)", "[a](<#blocked>)"),
            ("[a]:\n  <javascript:b>", "[a]:\n  <#blocked>"),
            ("[a]: javascript&colon;b", "[a]: #blocked"),
        ] {
            let (cleaned, count) = without_active_markup(from);
            assert_eq!(cleaned, to);
            assert!(count > 0, "{from}");
            assert_eq!(without_active_markup(&cleaned), (cleaned, 0));
        }
    }

    #[test]
    fn ordinary_markdown_is_left_alone() {
        for text in [
            "# Title\n\nSome *text* with [a link](https://example.com \"title\") & <https://example.com>.\n",
            "<p align=\"center\"><img src=\"a.png\" width=\"40%\" alt=\"on and off\"></p>\n",
            "<details open>\n<summary>More</summary>\n\n- [x] done\n</details>\n",
            "`Vec<String>` and `HashMap<K, V>`; if a <b && c> d {}\n",
            "```c\nfor (int i = 0; i<n; i++) { a->b = one; }\n```\n",
            "<!-- a comment --> 1 < 2, a<3 and </b>\n",
            "[1]: https://example.com/javascript:void\n",
            "<img src=\"data:image/png;base64,QUJD\">\n",
            "x <y only if z> w\n",
            "<b style=\"color: red\">caf\u{e9}</b> <caf\u{e9}>",
            "<",
            "",
        ] {
            assert_eq!(without_active_markup(text), (text.to_string(), 0));
        }
    }

    /// Found by a fuzzer. As a link, the outer picture shows the inner one.
    #[test]
    fn a_picture_in_what_another_one_says_is_found() {
        let text = "![a ![b ![c](https://t.example/c.png)](https://t.example/b.png)](https://t.example/a.png)";
        let mut hosts = BTreeSet::new();
        let (cleaned, count) = without_remote_pictures(text, &mut hosts);
        assert!(!cleaned.contains("!["), "{cleaned}");
        assert_eq!(count, 3);
        assert_eq!(without_remote_pictures(&cleaned, &mut hosts).1, 0);

        for (text, is_remote) in [
            ("![a [b [c](d)](e)](https://t.example/a)", true),
            ("![a `]`](https://t.example/a)", true),
            ("![a `[`](https://t.example/a)", true),
            ("![a`](x.png)`](https://t.example/a)", true),
            (r"![a \](x.png)](https://t.example/a)", true),
            ("![a <b c=\"]\">](https://t.example/a)", true),
            ("!![a](https://t.example/a)", true),
            ("!![](https://t.example/a)", true),
            ("![a\nb](https://t.example/a)", true),
            ("![a][ b  C ]\n\n[B c]: https://t.example/a", true),
            ("![a`]`][b]\n\n[b]: https://t.example/a", true),
            (r"\![a](https://t.example/a)", false),
            (
                "![logo](logo.png) See `this` and [that](https://t.example/a).",
                false,
            ),
            ("![a](x.png)\n\n`]` [b](https://t.example/a)", false),
            ("a[1] and !b[2] (https://t.example/a)", false),
        ] {
            let (cleaned, count) = without_remote_pictures(text, &mut hosts);
            assert_eq!(count > 0, is_remote, "{text}: {cleaned}");
            assert_eq!(cleaned != text, is_remote, "{text}: {cleaned}");
            let again = without_remote_pictures(&cleaned, &mut hosts);
            assert_eq!(again, (cleaned, 0), "{text}");
        }

        let deep = format!(
            "{}x{}",
            "![".repeat(50_000),
            "](https://t.example/a)".repeat(50_000)
        );
        let started = crate::test_clock::Stopwatch::now();
        let (cleaned, _) = without_remote_pictures(&deep, &mut hosts);
        assert_eq!(without_remote_pictures(&cleaned, &mut hosts).1, 0);
        assert!(started.elapsed().as_secs() < 20);
    }

    #[test]
    fn remote_pictures_become_links() {
        for (from, to) in [
            (
                "![Logo](https://t.example/a.png \"T\")",
                "[Logo](https://t.example/a.png \"T\")",
            ),
            (
                "![](https://t.example/a.png)",
                "[picture](https://t.example/a.png)",
            ),
            (
                "![a\nb](\n<//t.example/a b>)",
                "[a\nb](\n<//t.example/a b>)",
            ),
            (
                "[![b](https://t.example/b.svg)](https://ok.example)",
                "[[b](https://t.example/b.svg)](https://ok.example)",
            ),
            (
                "![x][Pic  1]\n\n[pic 1]: https://t.example/a.png",
                "[x][Pic  1]\n\n[pic 1]: https://t.example/a.png",
            ),
            (
                "![pic]\n\n> [PIC]: <https://t.example/a.png>",
                "[pic]\n\n> [PIC]: <https://t.example/a.png>",
            ),
            (
                "![x](https\\://t.example/a.png)",
                "[x](https\\://t.example/a.png)",
            ),
            (
                "<img alt=Logo src=https://t.example/a.png width=9>",
                "<img alt=Logo width=9>",
            ),
        ] {
            let mut hosts = BTreeSet::new();
            assert_eq!(
                without_remote_pictures(from, &mut hosts),
                (to.to_string(), 1),
                "{from}"
            );
            assert_eq!(hosts.into_iter().collect::<Vec<_>>(), ["t.example"]);
            assert_eq!(
                without_remote_pictures(to, &mut BTreeSet::new()).1,
                0,
                "{to}"
            );
        }
        for text in [
            "![a](a.png) ![b](../b.png) ![c](data:image/png;base64,QUJD)",
            "[a](https://ok.example) <https://ok.example> <a href='https://ok.example'>",
            "![x][local]\n\n[local]: pictures/a.png",
            "Wow![1] That is new.\n",
        ] {
            let same = (text.to_string(), 0);
            assert_eq!(without_remote_pictures(text, &mut BTreeSet::new()), same);
        }
    }

    #[test]
    fn exhausted_effort_budget_at_quote_fails_closed_without_panicking() {
        assert_eq!(read_tag("a b=\"c\"", 4), (true, 4));
        assert_eq!(read_tag("a b='c'", 3), (true, 3));

        for text in [
            format!("{}a={}'ok'", "<x ".repeat(11), " ".repeat(21)),
            format!("{}<a b=\"c{}", "<a ".repeat(9), "x".repeat(79)),
        ] {
            let (cleaned, count) = without_active_markup(&text);
            assert!(count > 0, "budget-exhausted tag must fail closed: {text}");
            assert!(cleaned.contains("&lt;"), "{cleaned}");
        }
    }

    #[test]
    fn tags_without_an_end_do_not_take_long() {
        // Enough to take far longer if the time grew with the square of the size. GitHub's machines
        // need more than 20 seconds for four times as much, although it grows evenly.
        let started = crate::test_clock::Stopwatch::now();
        for text in [
            "<script>",
            "<script></script>",
            "<a ",
            "<a b='",
            "<a b=\"\u{e9}",
            "[a](",
            "]:\n",
            "<a/",
        ] {
            without_active_markup(&text.repeat(50_000));
            without_remote_pictures(&text.repeat(50_000), &mut BTreeSet::new());
        }
        assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
    }
}
