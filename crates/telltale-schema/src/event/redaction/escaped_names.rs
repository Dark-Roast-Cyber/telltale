//! The values whose name another rule took along into its own marker, or a URL into
//! itself. A line break written as an escape is no end for a path, a URL, a value or a
//! package's name, so each of these goes on into the word after it:
//! `/home/a/x.log\nBearer …`, `https://host/x%0A--password …`. What names the value is
//! then gone or not read, and the rules see a word like any other.
//!
//! This does not ask which rule did that. It reads the names behind such an escape, or
//! a quote, in the text before all rules, and lets the rules for assignments and for
//! `Bearer` and `Basic` read each on its own: what they hide there is the value. In the
//! finished text it covers those words alone, and only where they stand directly behind
//! a marker or such a name. So it hides no word that the rules would not hide behind
//! the same name without the text before it.
//!
//! It is a part of the last step ([`super::neighbour_values`]), which only adds markers.
//! Each name is read with the text up to the next one, its line's end or
//! [`MAX_READ_BYTES`], so the work is linear in the text.

use std::collections::BTreeSet;
use std::ops::{Bound, Range};
use std::sync::LazyLock;

use regex::Regex;

use super::cover::hidden_parts;
use super::declared_values::{merged, shows};
use super::neighbour_values::{marker_at, names_secret};
use super::{
    CREDENTIAL_BEARER_RE, JSON_ESCAPE, OTHER_ESCAPE, REDACTED_SECRET, TRUNCATED_SUFFIX,
    ends_inside_url, floor_char_boundary, is_authorization_prose, redact_assignments, uncharged,
};

/// The most that is read behind one name for its value.
const MAX_READ_BYTES: usize = 1024;
/// The fewest bytes at the end of a value that tell it where its start is gone.
const MIN_END_BYTES: usize = 4;

/// What can name a value directly behind an escape, a character reference of a line
/// break or a quote: a scheme, a flag, or a name before a colon or a `=`.
static NAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?:(?P<escape>{JSON_ESCAPE}|{OTHER_ESCAPE})|&#(?:0*1[03]|[xX]0*[aAdD]);|["'`])(?i:(?P<scheme>(?:Bearer|Basic)\s+)(?P<word>[^\s"'`\\]*)|(?P<flag>--?[a-z0-9_-]+)[\s=]|(?P<key>[a-z0-9_.-]+)(?:\\*["'])?\s*[:=])"#
    ))
    .expect("escaped name regex")
});

/// The words of the values that names behind an escape tell in a text.
pub(super) struct EscapedNames {
    words: BTreeSet<String>,
    /// Each from its end on, to look one up by that.
    reversed: BTreeSet<String>,
}

/// The names of `text`: where each starts, and where what it names can start.
fn names(text: &str) -> impl Iterator<Item = Range<usize>> + '_ {
    NAME_RE.captures_iter(text).filter_map(|found| {
        let escape = found.name("escape").map_or("", |escape| escape.as_str());
        let start = found.get(0)?.start();
        if let Some(scheme) = found.name("scheme") {
            // The last word of a link, or prose behind a color.
            let is_break = |escape: &str| {
                let escape = escape.to_ascii_lowercase();
                escape == "%0a" || escape == "%0d"
            };
            let in_link =
                escape.starts_with('%') && !is_break(escape) && ends_inside_url(&text[..start]);
            let is_json =
                escape.starts_with('\\') && escape[1..].starts_with(['b', 'f', 'n', 'r', 't', 'u']);
            let is_prose = || is_authorization_prose(scheme.as_str(), &found["word"]);
            return (!in_link && (is_json || !is_prose())).then(|| scheme.range());
        }
        let name = found.name("flag").or_else(|| found.name("key"))?;
        names_secret(name.as_str()).then(|| name.start()..found.get(0).map_or(0, |all| all.end()))
    })
}

fn is_between(c: char) -> bool {
    c.is_whitespace() || "\"'`\\,;|<>[]{}()&".contains(c)
}

/// The words of `text` in order, without the markers and what stands between them.
fn words(text: &str) -> impl Iterator<Item = Range<usize>> + '_ {
    let mut at = 0;
    std::iter::from_fn(move || {
        loop {
            let next = text[at..].chars().next()?;
            if let Some(marker) = marker_at(text, at) {
                at += marker;
            } else if is_between(next) {
                at += next.len_utf8();
            } else {
                break;
            }
        }
        let start = at;
        at += text[at..].find(is_between).unwrap_or(text.len() - at);
        Some(start..at)
    })
}

fn is_scheme(word: &str) -> bool {
    word.eq_ignore_ascii_case("Bearer") || word.eq_ignore_ascii_case("Basic")
}

/// `word` without the signs that can stand before a value (`:x`, `=x`), or end a label
/// or a sentence behind it.
fn value_of(text: &str, word: Range<usize>) -> Range<usize> {
    let value = text[word.clone()].trim_start_matches([':', '=']);
    let start = word.end - value.len();
    start..start + value.trim_end_matches([':', '.', '!', '?']).len()
}

/// `value` without the signs that can end one, of which the rules leave some out.
fn told_as(value: &str) -> &str {
    value.trim_end_matches(['/', '+', '=', '~', '-'])
}

impl EscapedNames {
    pub(super) fn of(text: &str) -> Self {
        let mut found = Self {
            words: BTreeSet::new(),
            reversed: BTreeSet::new(),
        };
        let mut names = names(text).map(|name| name.start).peekable();
        while let Some(start) = names.next() {
            let limit = floor_char_boundary(text, start + MAX_READ_BYTES);
            let end = names.peek().map_or(limit, |next| limit.min(*next));
            let line = text[start..end].split(['\r', '\n']).next();
            found.read(line.unwrap_or_default());
        }
        found.reversed = found.words.iter().map(|word| reversed(word)).collect();
        found
    }

    /// Add what the rules hide in `text`, which starts with a name.
    fn read(&mut self, text: &str) {
        let shown = CREDENTIAL_BEARER_RE.replace_all(text, REDACTED_SECRET);
        let Ok(shown) = redact_assignments(&shown, true, &mut uncharged);
        for part in hidden_parts(text, &shown) {
            let part = &text[part];
            for word in words(part) {
                let word = &part[value_of(part, word)];
                if word.contains(char::is_alphanumeric) && !is_scheme(word) {
                    self.words.insert(told_as(word).to_owned());
                }
            }
        }
    }

    /// The ranges of the finished `text` to cover.
    pub(super) fn values(&self, text: &str) -> Vec<Range<usize>> {
        if self.words.is_empty() {
            return Vec::new();
        }
        let mut starts: Vec<usize> = names(text).map(|name| name.end).collect();
        starts.extend(
            text.match_indices(['[', '<'])
                .filter_map(|(at, _)| Some(at + marker_at(text, at)?)),
        );
        starts.sort_unstable();
        let mut found: Vec<Range<usize>> = Vec::new();
        let mut read_to = 0;
        for start in starts {
            if start < read_to {
                continue;
            }
            for word in words(&text[start..]) {
                let word = start + word.start..start + word.end;
                read_to = word.end;
                let value = value_of(text, word);
                let is_name = is_scheme(&text[value.clone()]) || value.is_empty();
                if !is_name && !self.holds(text, &value) {
                    break;
                }
                if is_name || !shows(&text[value.clone()], char::is_alphanumeric) {
                    continue;
                }
                match found.last_mut() {
                    // One marker does for the words of one value.
                    Some(last) if text[last.end..value.start].trim().is_empty() => {
                        last.end = value.end;
                    }
                    _ => found.push(value),
                }
            }
        }
        merged(found)
    }

    /// Whether the word at `at` is one of them, or what a marker or a cut left of one.
    fn holds(&self, text: &str, at: &Range<usize>) -> bool {
        let word = told_as(&text[at.clone()]);
        let starts_one = |words: &BTreeSet<String>, start: &str| {
            let from = (Bound::Included(start), Bound::Unbounded);
            let next = words.range::<str, _>(from).next();
            next.is_some_and(|next| next.starts_with(start))
        };
        let after = &text[at.end..];
        let is_start = after.is_empty() || marker_at(text, at.end).is_some();
        let is_cut = after == TRUNCATED_SUFFIX;
        self.words.contains(word)
            || (is_start || is_cut) && starts_one(&self.words, word)
            || word.len() >= MIN_END_BYTES && starts_one(&self.reversed, &reversed(word))
    }
}

fn reversed(word: &str) -> String {
    word.chars().rev().collect()
}
