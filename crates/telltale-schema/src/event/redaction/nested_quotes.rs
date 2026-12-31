//! The value of a secret in single quotes that stand inside a single-quoted word:
//! `bash -c 'export PASSWORD='\''x y'\'''`. A shell has no escape in such a word, so each
//! quote in it is written as `'\''` or as `'"'"'`. A list of arguments rendered as one
//! line holds them, and people write them too. The passes take the first signs of such a
//! quote for the whole value. A part of the last step ([`super::neighbour_values`]).
//!
//! It reads one exact form, directly behind a secret's name and its separator, and ends the
//! value at the next quote written the same way. What it does not read is what quotes mean
//! elsewhere in the text: joined lines have no sure end of a command.
//!
//! - A word in a word in a word has longer quotes ([`forms`]). The value's own quote is the
//!   next longer one, so it ends no value.
//! - Any other `'` ends the word around the value, and so the value.
//! - It has as many line breaks as one in plain quotes ([`MAX_QUOTED_VALUE_BREAKS`]).
//! - One that no quote closes is covered up to the end of its word or line, or, where a
//!   command can stand in that, only its first word.
//! - A quote behind which a blank or a command's separator stands closes something, and
//!   opens no value.

use std::ops::Range;
use std::sync::LazyLock;

use regex::{Captures, Regex};

use super::declared_values::shows;
use super::neighbour_values::{Told, ends_word, marker_at, markers, names_secret};
use super::{MAX_QUOTED_VALUE_BREAKS, REDACTED_SECRET, TRUNCATED_SUFFIX, floor_char_boundary};

/// The most that is read behind one name for its value.
const MAX_VALUE_BYTES: usize = 16 * 1024;
/// How many words around a value are read: one, or a word in a word.
const MAX_DEPTH: usize = 3;

/// A `'` in a single-quoted word. JSON text has more backslashes, also before a `"`.
const FORM: &str = r#"'(?:\\{1,8}''|\\{0,8}"'\\{0,8}"')"#;

/// The quotes inside `depth` words, of which the first one is `first`: each quote and each
/// backslash of [`FORM`] stands in a word again.
fn forms(first: &str, depth: usize) -> String {
    (1..depth).fold(first.to_owned(), |first, inner| {
        let quote = forms(FORM, inner);
        format!(r#"{first}(?:\\{{1,8}}{quote}{quote}|\\{{0,8}}"{quote}\\{{0,8}}"{quote})"#)
    })
}

/// A secret's name, what separates it from its value, and the quote before that: the
/// deepest that fits, or else one in no word. The passes leave their marker in the first
/// one (`'[redacted-secret]\''`, and for `'"'"'` a `'[redacted-secret]'"'`), which tells
/// that a secret's name stood there. Of one with four backslashes and more it is all that
/// they leave (`'[redacted-secret]'`), which only the rest of a deeper one tells.
static OPEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    let marker = regex::escape(REDACTED_SECRET);
    let marked = format!(r#"'{marker}(?:\\{{1,8}}''|'\\{{0,8}}"')"#);
    let deep = |first: &str| {
        let deepest_first = (2..=MAX_DEPTH).rev().map(|depth| forms(first, depth));
        deepest_first.collect::<Vec<_>>().join("|")
    };
    let first = format!("(?:{FORM}|{marked})");
    let flag = r#"--[A-Za-z0-9_.-]+[\\"']*(?:\s+|\s*,\s*)"#;
    let name = format!(r#"(?:{marker}|[A-Za-z0-9_.-]+)(?:[\\"']+\]|[\\"']*)\s*[:=]\s*"#);
    let prefix = format!(r"{marker}|\$|[bBrRuUfF]{{1,2}}|");
    // `'[redacted-secret]'"'"'` is a value in no word, and behind it a quote of its own.
    Regex::new(&format!(
        "(?P<name>{flag}|{name})(?:(?P<prefix>{prefix})(?:(?P<deep>{})|(?P<own>'{marker}{FORM})|(?P<open>{first}))|(?P<plain>'))|(?P<marked>{}|{marked})",
        deep(&format!("(?:{first}|'{marker}')")),
        deep(&format!("(?:{marked}|'{marker}')")),
    ))
    .expect("nested quote regex")
});

/// A whole [`FORM`] at the start of a text.
static FORM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!("^{FORM}")).expect("quote form regex"));

/// A quote in one word or more, and nothing else.
static QUOTE_RE: LazyLock<Regex> = LazyLock::new(|| {
    let any = (1..=MAX_DEPTH).map(|depth| forms(FORM, depth));
    let any = any.collect::<Vec<_>>().join("|");
    Regex::new(&format!("^(?:{any})$")).expect("quote regex")
});

/// The backslashes in a quote that has more than the passes decode.
static SLASHES_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"'(\\{4,8})''").expect("backslash regex"));

/// Where the reading of a value ended.
enum End {
    /// At the quote that closes it.
    Closed,
    /// At the end of the word around it.
    Word,
    /// At a line break, the end of the text, or a quote that opens another string.
    Open,
}

/// What a value holds and what ends it.
struct Value {
    end: usize,
    how: End,
    /// Its own quotes.
    own: Vec<Range<usize>>,
}

/// The value from `from` on that `quote` opened. A quote of its own is written as `quote`,
/// a backslash and `quote` twice, or with a `"` on each side of the second. In no word it
/// is a [`FORM`]. It holds up to `most_breaks` line breaks.
fn value_at(text: &str, from: usize, quote: &str, most_breaks: usize) -> Value {
    let limit = floor_char_boundary(text, from + MAX_VALUE_BYTES);
    let level = escapes(quote);
    let mut own = Vec::new();
    let mut at = from;
    let mut breaks_left = most_breaks;
    let how = loop {
        let rest = text.get(at..limit).unwrap_or_default();
        let next = rest.find(['\'', '"']);
        let part = &rest[..next.unwrap_or(rest.len())];
        let is_break = |(at, sign): &(usize, &str)| *sign == "\r" || !part[..*at].ends_with('\r');
        let mut breaks = part.match_indices(['\r', '\n']).filter(is_break);
        if let Some((last, _)) = breaks.nth(breaks_left) {
            at += last;
            break End::Open;
        }
        let Some(next) = next else {
            at += rest.len();
            break End::Open;
        };
        breaks_left -= part.match_indices(['\r', '\n']).filter(is_break).count();
        at += next;
        let rest = &text[at..];
        if let Some(after) = rest.strip_prefix('"') {
            // Of JSON text, one with fewer backslashes ends the string.
            let own = text[from..at].len() - text[from..at].trim_end_matches('\\').len();
            if own < level || own == level && closes_around(after, at - own == from) {
                at -= own;
                break End::Word;
            }
            at += 1;
        } else if let Some(length) = own_quote(rest, quote) {
            own.push(at..at + length);
            at += length;
        } else if let Some(after) = rest.strip_prefix(quote) {
            break if opens_string(&text[from..at], after) {
                End::Open
            } else {
                End::Closed
            };
        } else {
            break End::Word;
        }
    };
    Value { end: at, how, own }
}

/// The backslashes that JSON text puts before a `"` where `quote` stands: a `\\` of a
/// [`FORM`] gets as many, and itself.
fn escapes(quote: &str) -> usize {
    let signs = quote.trim_start_matches('\'');
    let slashes = signs.len() - signs.trim_start_matches('\\').len();
    match signs[slashes..].starts_with('"') {
        true => slashes,
        false => slashes.saturating_sub(1),
    }
}

/// `text` without the blanks at its start, also those written as an escape, and whether
/// there is a line break in them.
fn past_blanks(text: &str) -> (&str, bool) {
    let mut rest = text;
    loop {
        let next = rest.trim_start();
        let escape = next.trim_start_matches('\\');
        let is_blank = escape.len() < next.len() && escape.starts_with(['n', 'r', 't']);
        if !is_blank {
            let blanks = &text[..text.len() - next.len()];
            return (next, blanks.contains(['\r', '\n', 'r', 'n']));
        }
        rest = &escape[1..];
    }
}

/// Whether the `"` before `after`, which can be the first sign of a value, closes a string
/// around the secret's name: a command's separator or another line of commands follows.
/// Lines of JSON start with other signs.
fn closes_around(after: &str, is_first: bool) -> bool {
    let (next, has_break) = past_blanks(after);
    is_first && next.len() < after.len()
        || next.starts_with([';', '|', '&', ')'])
        || next.starts_with(r"\u0026")
        || has_break && next.starts_with(|c: char| !"\\\"'}],".contains(c))
}

/// The length of the quote at the start of `text` that is one of a value in `quote`.
fn own_quote(text: &str, quote: &str) -> Option<usize> {
    if quote == "'" {
        return FORM_RE.find(text).map(|own| own.len());
    }
    let sign = text.strip_prefix(quote)?;
    let second = sign.trim_start_matches('\\');
    let rest = match second.strip_prefix('"') {
        Some(second) => {
            let sign = second.strip_prefix(quote)?.trim_start_matches('\\');
            sign.strip_prefix('"')?.strip_prefix(quote)?
        }
        None if second.len() < sign.len() => second.strip_prefix(quote)?.strip_prefix(quote)?,
        None => return None,
    };
    Some(text.len() - rest.len())
}

/// Whether a quote between `before` and `after` looks like one that opens a string, as
/// [`super::continued_search`] tells it.
fn opens_string(before: &str, after: &str) -> bool {
    // The end of base64, and of no assignment.
    if before.ends_with("==") && after.starts_with(['\r', '\n']) {
        return false;
    }
    let next = after.trim_start_matches([' ', '\t']).chars().next();
    before.ends_with(|c: char| c.is_whitespace() || "=(,:[{".contains(c))
        && next.is_some_and(|next| {
            matches!(next, '\r' | '\n')
                || next == after.chars().next().unwrap_or(next) && !";,)]}&|<>\"'`\\".contains(next)
        })
}

/// Where to stop covering `value`, which nothing closes and which ends with its word or the
/// text: at the end of its line, or of its first word where a command can stand behind
/// that. `own` are the quotes in it that are its own, from `from` on.
fn open_end(value: &str, from: usize, own: &[Range<usize>], has_lines: bool) -> usize {
    let line = value.split(['\r', '\n']).next().unwrap_or_default();
    let has_command = [";", "|", "&", "`", "$(", r"\n", r"\r", r"\u0026"]
        .iter()
        .any(|sign| line.contains(sign));
    if has_lines && !has_command {
        return line.trim_end_matches(TRUNCATED_SUFFIX).trim_end().len();
    }
    let start = line.len() - line.trim_start_matches(['\\', '"']).len();
    let mut own = own
        .iter()
        .map(|own| own.start - from..own.end - from)
        .peekable();
    let end = line.char_indices().find(|(at, c)| {
        while own.next_if(|own| own.end <= *at).is_some() {}
        *at >= start && ends_word(*c) && !own.peek().is_some_and(|own| own.contains(at))
    });
    end.map_or(line.len(), |(at, _)| at)
}

/// The values of a text, to know one in the finished text where a cut took its end.
pub(super) struct NestedQuotes {
    told: Told,
    has_any: bool,
    has_lines: bool,
}

impl NestedQuotes {
    pub(super) fn of(text: &str) -> Self {
        let has_lines = text.contains(['\r', '\n']);
        let mut told = Vec::new();
        let mut add = |value: Range<usize>, own: &[Range<usize>]| {
            // Also what stands behind each of its own quotes: the passes can take the rest.
            let ends = own.iter().skip(1).map(|own| own.start).chain([value.end]);
            told.extend(own.iter().zip(ends).map(|(own, end)| own.end..end));
            told.push(value);
        };
        read(text, None, MAX_QUOTED_VALUE_BREAKS, &mut add);
        if has_lines {
            // Evidence joins the lines, and then plain quotes hold any number of them.
            read(text, None, usize::MAX, &mut add);
        }
        Self {
            has_any: !told.is_empty(),
            told: Told::of(text, &told),
            has_lines,
        }
    }

    /// The ranges to cover in `text`, which can be the finished one.
    pub(super) fn values(&self, text: &str) -> Vec<Range<usize>> {
        let mut found = Vec::new();
        read(text, Some(self), MAX_QUOTED_VALUE_BREAKS, |value, _| {
            found.push(value);
        });
        found
    }

    /// Whether `value`, in which the passes can have put markers, is one of them or the
    /// start of one.
    fn holds(&self, value: &str) -> bool {
        shows(value, char::is_alphanumeric)
            && if markers(value).next().is_some() {
                self.told.has_all_of_or_many(value)
            } else {
                self.told.holds_start(value)
            }
    }
}

/// The values in nested quotes that `text` itself names.
pub(super) fn nested_values(text: &str) -> Vec<Range<usize>> {
    let mut found = Vec::new();
    read(text, None, MAX_QUOTED_VALUE_BREAKS, |value, _| {
        found.push(value);
    });
    found
}

/// Give `found` each value to cover in `text`, of up to `most_breaks` line breaks, with its
/// own quotes. `source` knows those of the text before the passes.
fn read(
    text: &str,
    source: Option<&NestedQuotes>,
    most_breaks: usize,
    mut found: impl FnMut(Range<usize>, &[Range<usize>]),
) {
    let is_quoted = || {
        ["\\'", "'\"", "\"'"]
            .iter()
            .any(|signs| text.contains(signs))
    };
    if !source.map_or_else(is_quoted, |source| source.has_any) {
        return;
    }
    // Once lines are joined, nothing tells where one ended.
    let has_lines = source.is_none_or(|source| !source.has_lines) || text.contains('\n');
    let mut at = 0;
    while let Some(open) = OPEN_RE.captures_at(text, at) {
        let mut from = open.get(0).map_or(text.len(), |all| all.end());
        at = from;
        if open.name("name").is_some_and(|name| !names(name.as_str())) {
            continue;
        }
        let Some(mut quote) = quote_of(&open) else {
            continue;
        };
        if let Some(own) = open.name("own") {
            (from, quote) = (own.start() + 1, "'".to_owned());
        }
        let Value { end, how, own } = value_at(text, from, &quote, most_breaks);
        let value = &text[from..end];
        if value.is_empty() || value.starts_with(|c: char| c.is_whitespace() || ";|&)".contains(c))
        {
            continue;
        }
        if quote == "'" && own.is_empty() {
            // The passes read it, but for one whose quote has more backslashes than they
            // decode: of that they take all but the last sign.
            let mut read_to = end;
            while let Some(source) = source.filter(|_| value == REDACTED_SECRET)
                && let Some(value) = behind_quote(text, read_to, source)
            {
                read_to = value.end;
                found(value, &[]);
            }
            at = at.max(read_to);
            continue;
        }
        let is_told = |value| source.is_some_and(|source| source.holds(value));
        let is_whole = matches!(how, End::Closed) || is_told(value) && ends_text(text, end);
        let covered = if is_whole {
            at = at.max(end);
            value.trim_end_matches(TRUNCATED_SUFFIX).trim_end().len()
        } else {
            open_end(value, from, &own, has_lines || matches!(how, End::Word))
        };
        // The passes read one in no word up to its first own quote. That has to stay, or
        // they would read on for the end where nothing closes the value.
        let behind = own.first().filter(|_| quote == "'" && !is_whole);
        let covered = behind.map_or(from, |own| own.end)..from + covered;
        // A `*` is the marker of a full text.
        let is_shown = |c: char| !c.is_whitespace() && !"\"'\\*".contains(c);
        // A marker can stand for a whole value, and the quote behind it close that. So what
        // is behind one is a value's only if the text had it.
        let is_masked = marker_at(text, from).is_some()
            || open
                .name("prefix")
                .is_some_and(|prefix| prefix.as_str() == REDACTED_SECRET)
            || open
                .name("name")
                .is_some_and(|name| name.as_str().starts_with(REDACTED_SECRET));
        let value = text.get(covered.clone()).unwrap_or_default();
        if !shows(value, is_shown) || is_masked && !is_told(value) {
            continue;
        }
        let own: Vec<_> = own
            .into_iter()
            .filter(|own| own.end <= covered.end)
            .collect();
        found(covered, &own);
    }
}

fn ends_text(text: &str, at: usize) -> bool {
    let rest = text[at..].trim_start_matches(|c: char| c.is_whitespace() || "'\"\\".contains(c));
    rest.is_empty() || rest == TRUNCATED_SUFFIX
}

/// Whether the name before a separator is a secret's, or a marker that stands for one.
fn names(name: &str) -> bool {
    let is_end = |c: char| c.is_whitespace() || "\\\"':=,".contains(c);
    let name = name.trim_end_matches(is_end);
    // `environ['PASSWORD'] =`: a marker has no quote before its bracket.
    let subscript = name.strip_suffix(']').filter(|key| key.ends_with(is_end));
    let name = subscript.map_or(name, |key| key.trim_end_matches(is_end));
    name == REDACTED_SECRET || names_secret(name)
}

/// The quote that opened a value, as it was before the passes put their marker into it.
fn quote_of(open: &Captures) -> Option<String> {
    let quote = ["deep", "open", "marked"]
        .iter()
        .find_map(|name| open.name(name));
    let quote = quote.map_or("'", |quote| quote.as_str());
    let Some((_, rest)) = quote.split_once(REDACTED_SECRET) else {
        return Some(quote.to_owned());
    };
    let Some(second) = rest.strip_prefix('\'').filter(|_| !rest.starts_with("''")) else {
        return Some(format!("'{rest}"));
    };
    // They took the first `"` with its backslashes, which the next one has too, or a `'`
    // with those that the next one has.
    let slashes = &second[..second.len() - second.trim_start_matches('\\').len()];
    let next = SLASHES_RE
        .captures(rest)
        .map_or("", |next| next.get(1).map_or("", |next| next.as_str()));
    [format!("'{slashes}\"{rest}"), format!("'{next}'{rest}")]
        .into_iter()
        .find(|quote| QUOTE_RE.is_match(quote))
}

/// The value behind the quote that closes a marker at `at`, up to the next quote in a
/// word, or its first word, if `source` has it.
fn behind_quote(text: &str, at: usize, source: &NestedQuotes) -> Option<Range<usize>> {
    let rest = text[at..].trim_start_matches(['\'', '\\', '"']);
    let from = text.len() - rest.len();
    let limit = floor_char_boundary(text, from + MAX_VALUE_BYTES);
    let value = text[from..limit].split('\'').next()?;
    let value = value.trim_end_matches(TRUNCATED_SUFFIX).trim_end();
    let word = value.split(ends_word).next()?;
    let value = [value, word]
        .into_iter()
        .find(|value| source.holds(value))?;
    Some(from..from + value.len())
}
