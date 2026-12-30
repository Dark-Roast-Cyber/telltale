//! The values whose name another rule took along into its own marker, or a URL into
//! itself. A line break written as an escape is no end for a path, a URL, a value or a
//! package's name, so each of these goes on into the word after it:
//! `/home/a/x.log\nBearer …`, `https://host/x%0A--password …`. What names the value is
//! then gone or not read, and the rules see a word like any other.
//!
//! This does not ask which rule did that. It reads the names behind such an escape in
//! the text before all rules, and lets the rules for assignments and for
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
use super::declared_values::{is_quote, merged, shows};
use super::neighbour_values::{marker_at, markers, names_secret};
use super::{
    CREDENTIAL_BEARER_RE, JSON_ESCAPE, OTHER_ESCAPE, REDACTED_SECRET, TRUNCATED_SUFFIX,
    ends_inside_url, floor_char_boundary, is_authorization_prose, redact_assignments, uncharged,
};

/// The most that is read behind one name for its value.
const MAX_READ_BYTES: usize = 1024;
/// The fewest bytes at the end of a value that tell it where its start is gone.
const MIN_END_BYTES: usize = 4;

/// What can name a value directly behind an escape or a character reference of a line
/// break: a scheme, a flag, or a name before a colon or a `=`. Behind a quote only a
/// scheme: a quote can close a value that ends in a name (`password="token="; …`), and
/// what is read behind that name would be a command.
static NAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    let scheme = r#"(?i:Bearer|Basic)\s+"#;
    let word = r"[A-Za-z0-9._~+/=:-]*";
    Regex::new(&format!(
        r#"(?:{JSON_ESCAPE}|(?P<other>{OTHER_ESCAPE})|&#(?:0*1[03]|[xX]0*[aAdD]);)(?:(?P<scheme>{scheme})(?P<word>{word})|(?P<flag>--?[A-Za-z0-9_-]+)[\s=]|(?P<key>[A-Za-z0-9_.-]+)(?:\\*["'])?\s*[:=])|["'`](?P<quoted>{scheme})"#
    ))
    .expect("escaped name regex")
});

/// The words of the values that names behind an escape tell in a text.
pub(super) struct EscapedNames {
    /// The first of each value, and each of these from its end on, to look one up by that.
    first: BTreeSet<String>,
    reversed: BTreeSet<String>,
    /// Those after it.
    later: BTreeSet<String>,
}

/// The names of `text`: where each starts, and where what it names can start.
fn names(text: &str) -> impl Iterator<Item = Range<usize>> + '_ {
    NAME_RE.captures_iter(text).filter_map(|found| {
        let start = found.get(0)?.start();
        if let Some(scheme) = found.name("quoted") {
            return Some(scheme.range());
        }
        if let Some(scheme) = found.name("scheme") {
            // Prose behind a color, or behind the last word of a link.
            let other = found.name("other").map_or("", |other| other.as_str());
            let is_break = other.eq_ignore_ascii_case("%0a") || other.eq_ignore_ascii_case("%0d");
            let is_link = other.starts_with('%') && !is_break && ends_inside_url(&text[..start]);
            let is_prose = !other.is_empty()
                && is_authorization_prose(
                    scheme.as_str(),
                    found["word"].trim_end_matches(['.', ':']),
                );
            return (!is_link && !is_prose).then(|| scheme.range());
        }
        let name = found.name("flag").or_else(|| found.name("key"))?;
        names_secret(name.as_str()).then(|| name.start()..found.get(0).map_or(0, |all| all.end()))
    })
}

fn is_between(c: char) -> bool {
    c.is_whitespace() || c.is_control() || "\"'`\\,;|<>[]{}()&".contains(c)
}

/// Where `text` ends its line at a percent escape, or its whole length.
pub(super) fn line_end(text: &str) -> usize {
    let mut escapes = text.match_indices("%0");
    let line = escapes.find(|(at, _)| is_line_end(&text[*at..]));
    line.map_or(text.len(), |(at, _)| at)
}

fn is_line_end(text: &str) -> bool {
    ["%0a", "%0A", "%0d", "%0D"]
        .iter()
        .any(|end| text.starts_with(end))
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
            } else if is_escaped_blank(&text[at..]) {
                at += 3;
            } else {
                break;
            }
        }
        let start = at;
        let mut signs = text[at..].char_indices();
        let end = signs.find(|(end, c)| is_between(*c) || is_escaped_blank(&text[at + end..]));
        at = end.map_or(text.len(), |(end, _)| at + end);
        Some(start..at)
    })
}

/// Whether `text` starts with a percent escape of a blank or a line end. The other escapes
/// start with a sign that is between two words.
fn is_escaped_blank(text: &str) -> bool {
    is_line_end(text) || text.starts_with("%09") || text.starts_with("%20")
}

/// Whether a value ends in `gap`, which stands before a word of it: at a command's
/// separator or a line break. Behind its first word also at a quote with a blank behind
/// it, and at an escape, which can stand for a line break.
fn ends_value(gap: &str, is_first: bool) -> bool {
    let closes = |(at, _): (usize, &str)| gap[at + 1..].starts_with(char::is_whitespace);
    gap.contains([';', '|', '&', '`', '\r', '\n'])
        || line_end(gap) < gap.len()
        || gap.contains("$(")
        || !is_first && (gap.contains('\\') || gap.match_indices(['"', '\'']).any(closes))
}

/// Whether the value at `part` of `text` starts with a quote, or behind one, that no
/// other closes.
fn is_open_value(text: &str, part: &Range<usize>) -> bool {
    let before = text[..part.start].chars().next_back();
    let value = text[part.clone()].trim_start_matches(|c: char| c.is_whitespace() || c == '\\');
    let after = text[part.end..].trim_start_matches('\\');
    let own = value.chars().next().filter(|c| is_quote(*c));
    match (own, before.filter(|c| is_quote(*c))) {
        (Some(quote), _) => !value[1..].contains(quote) && !after.starts_with(quote),
        (None, Some(quote)) => !after.starts_with(quote),
        (None, None) => false,
    }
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
            first: BTreeSet::new(),
            reversed: BTreeSet::new(),
            later: BTreeSet::new(),
        };
        let mut names = names(text).map(|name| name.start).peekable();
        while let Some(start) = names.next() {
            let limit = floor_char_boundary(text, start + MAX_READ_BYTES);
            let end = names.peek().map_or(limit, |next| limit.min(*next));
            let line = text[start..end].split(['\r', '\n']).next();
            found.read(line.unwrap_or_default());
        }
        found.reversed = found.first.iter().map(|word| reversed(word)).collect();
        found
    }

    /// Add what the rules hide in `text`, which starts with a name.
    fn read(&mut self, text: &str) {
        let shown = CREDENTIAL_BEARER_RE.replace_all(text, REDACTED_SECRET);
        let Ok(shown) = redact_assignments(&shown, true, &mut uncharged);
        for part in hidden_parts(text, &shown) {
            // Of a value that no quote closes only the first word counts: a command can
            // stand behind it.
            let is_open = is_open_value(text, &part);
            let part = &text[part];
            let mut read_to = 0;
            let mut is_first = true;
            for word in words(part) {
                let is_masked = markers(&part[read_to..word.start]).next().is_some();
                read_to = word.end;
                let word = &part[value_of(part, word)];
                if is_masked {
                    // Nothing names what stands behind a value that is masked already.
                    break;
                }
                if !word.contains(char::is_alphanumeric) || is_scheme(word) {
                    continue;
                }
                let to = if is_first {
                    &mut self.first
                } else {
                    &mut self.later
                };
                to.insert(told_as(word).to_owned());
                is_first = false;
                if is_open {
                    break;
                }
            }
        }
    }

    /// The ranges of the finished `text` to cover.
    pub(super) fn values(&self, text: &str) -> Vec<Range<usize>> {
        if self.first.is_empty() {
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
        for (nth, &start) in starts.iter().enumerate() {
            let next = starts.get(nth + 1).copied().unwrap_or(text.len());
            // What stands behind the next one is read from there, so a run is read once.
            let is_first_whole = words(&text[start..next]).next().is_some_and(|word| {
                start + word.end < next
                    || text[next..].chars().next().is_none_or(is_between)
                    || is_escaped_blank(&text[next..])
            });
            if start < read_to || !is_first_whole {
                continue;
            }
            let mut after = start;
            let mut is_first = true;
            for word in words(&text[start..]) {
                let word = start + word.start..start + word.end;
                if ends_value(&text[after..word.start], is_first) {
                    break;
                }
                after = word.end;
                let value = value_of(text, word.clone());
                let is_name = is_scheme(&text[value.clone()]) || value.is_empty();
                if !is_name && !self.holds(text, &value, is_first) {
                    break;
                }
                read_to = word.end;
                if is_name || !shows(&text[value.clone()], char::is_alphanumeric) {
                    continue;
                }
                is_first = false;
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

    /// Whether the word at `at` is the first of a value, or what a marker or a cut left of
    /// it, or else one after it.
    fn holds(&self, text: &str, at: &Range<usize>, is_first: bool) -> bool {
        let word = told_as(&text[at.clone()]);
        let words = if is_first { &self.first } else { &self.later };
        words.contains(word)
            || is_cut_at(text, at.end) && starts_one(words, word)
            || is_first
                && word.len() >= MIN_END_BYTES
                && starts_one(&self.reversed, &reversed(word))
    }
}

/// Whether one of `words` starts with `start`.
pub(super) fn starts_one(words: &BTreeSet<String>, start: &str) -> bool {
    let from = (Bound::Included(start), Bound::Unbounded);
    let next = words.range::<str, _>(from).next();
    next.is_some_and(|next| next.starts_with(start))
}

/// Whether a marker or a cut can have taken what stood at `end`.
pub(super) fn is_cut_at(text: &str, end: usize) -> bool {
    let after = &text[end..];
    after.is_empty() || after == TRUNCATED_SUFFIX || marker_at(text, end).is_some()
}

fn reversed(word: &str) -> String {
    word.chars().rev().collect()
}
