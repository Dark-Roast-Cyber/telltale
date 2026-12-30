//! The password in the `user:password` that a `curl` gets with `-u`, `--user`, `-U` or
//! `--proxy-user`: what stands behind the first colon. The name of the user stays. A part
//! of the last step ([`super::neighbour_values`]).
//!
//! Other programs give these options a group, an ID or a destination. So they are read in
//! two places alone: in a list whose first item is a `curl`, and in text where every word
//! between the `curl` and the option starts with a `-`. No next command does, also where
//! the lines of a text were joined.
//!
//! A quote before a value can close a string as well as open one, and then a shell runs
//! what stands in the value. So each value is read as if it had no quotes, up to a blank
//! or a sign that parts commands, redirects or substitutes ([`Value::word`]). The rest up
//! to the closing quote ([`Value::quoted`]) counts only where the whole text before it
//! tells that the quote opens a string ([`opens`]), and that of each such value there.

use std::collections::BTreeSet;
use std::ops::{Bound, Range};
use std::sync::LazyLock;

use regex::Regex;

use super::declared_values::{is_quote, shows};
use super::escaped_names::{is_cut_at, line_end, starts_one};
use super::neighbour_values::{marker_at, markers, starts_url};
use super::{
    JSON_ESCAPE, OTHER_ESCAPE, TRUNCATED_SUFFIX, TRUNCATED_TAIL_MARKER, floor_char_boundary,
};

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("curl password regex")
}

static NAME_RE: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)curl(?:\.exe)?"));

/// What ends in a letter or digit but is no part of the word behind it.
static ESCAPE_BEFORE_RE: LazyLock<Regex> =
    LazyLock::new(|| regex(&format!("(?:{JSON_ESCAPE}|{OTHER_ESCAPE})$")));

/// Blanks between two words, also written as escapes, and line breaks behind a `\`.
static GAP_RE: LazyLock<Regex> = LazyLock::new(|| regex(r"^(?:\s|\\+(?:\s|[nrt]))+"));

/// A word that starts with a `-`, without quotes.
static DASHED_RE: LazyLock<Regex> = LazyLock::new(|| regex(r#"^-(?:<path>|[^\s"'`\\;|&<>()])*"#));

/// One of the options. A short one can stand behind others that take no argument.
const OPTION: &str = r"(?:--(?:proxy-)?user|-[#:0-46aBfgGiIjJklLMnNOpqRsSvVZ]*[uU])";
static OPTION_RE: LazyLock<Regex> = LazyLock::new(|| regex(&format!("^{OPTION}")));

/// One of them anywhere, as a word or an item.
static ANY_OPTION_RE: LazyLock<Regex> =
    LazyLock::new(|| regex(&format!(r#"(?:^|[\s"']|\\[nrt])(?P<option>{OPTION})"#)));

/// What stands between an option and its value where they are two items of a list.
static NEXT_ITEM_RE: LazyLock<Regex> =
    LazyLock::new(|| regex(r#"^\\*["'](?:\s|\\+[nrt])*,(?:\s|\\+[nrt])*"#));

/// A quote with the backslashes before it, or as JSON text can hold it.
const QUOTE: &str = r#"(?:\\*["']|\\+u002[27])"#;
static QUOTE_RE: LazyLock<Regex> = LazyLock::new(|| regex(&format!("^{QUOTE}")));
/// Several of them, as a shell's string can hold one.
static QUOTES_RE: LazyLock<Regex> = LazyLock::new(|| regex(&format!("^{QUOTE}+")));
static ANY_QUOTE_RE: LazyLock<Regex> = LazyLock::new(|| regex(QUOTE));

/// The value of a variable, also one that has to be set.
const VARIABLE: &str =
    r"(?:\\*\$(?:env:\w+|\w+|\{(?:env:)?\w+(?::?\?[^{}]{0,64})?\})|%\w+%|\{\{[^{}]{0,64}\}\})";
static VARIABLE_RE: LazyLock<Regex> = LazyLock::new(|| regex(&format!("^{VARIABLE}")));
static VARIABLES_RE: LazyLock<Regex> = LazyLock::new(|| regex(&format!("^{VARIABLE}+$")));

/// The options of another program that take the name of one: `docker run --entrypoint curl`.
const NAMING_OPTIONS: [&str; 3] = ["--entrypoint", "--name", "--hostname"];

/// The most of a path that is read before the name.
const MAX_PATH_BYTES: usize = 1024;
/// The most that is read for the quote that closes a value.
const MAX_QUOTED_BYTES: usize = 1024;
/// The most that is read of a text to tell which quotes open a string.
const MAX_OPENS_BYTES: usize = 4 * 1024 * 1024;
/// The most passwords that one with a marker in it is compared with.
const MAX_COMPARED: usize = 64;

/// The length of what `pattern` finds at `at`.
fn length_at(pattern: &Regex, text: &str, at: usize) -> Option<usize> {
    pattern.find(&text[at..]).map(|found| found.len())
}

/// Where what `pattern` finds at `at` ends: `at`, if that is nothing.
fn past(pattern: &Regex, text: &str, at: usize) -> usize {
    at + length_at(pattern, text, at).unwrap_or(0)
}

/// How far the next item of a list starts behind the end of the one before, at `at`. What
/// starts with no quote is not searched for a comma.
fn next_item(text: &str, at: usize) -> Option<usize> {
    let is_quote = QUOTE_RE.is_match(&text[at..]);
    is_quote
        .then(|| length_at(&NEXT_ITEM_RE, text, at))
        .flatten()
}

/// Where the last one of the quotes at `at` starts. The ones before it are closed again.
fn last_quote(text: &str, at: Range<usize>) -> Option<usize> {
    let last = ANY_QUOTE_RE.find_iter(&text[at.clone()]).last()?;
    Some(at.start + last.start())
}

/// A `user:password`.
struct Value {
    /// Where the user starts.
    start: usize,
    /// The password up to where it ends without quotes.
    word: Range<usize>,
    /// Where the quote stands that can open it.
    quote: Option<usize>,
    /// It up to its closing quote, or up to where the text ends in it, if that is more.
    quoted: Option<Range<usize>>,
}

impl Value {
    /// The one at `at`. The quote around it can stand further before, at `open`.
    fn at(text: &str, at: usize, open: Option<usize>) -> Option<Self> {
        let is_dollar = ["$'", "$\""]
            .iter()
            .any(|open| text[at..].starts_with(open));
        let first = at + usize::from(is_dollar);
        let start = past(&QUOTES_RE, text, first);
        let mut quote = open.or_else(|| last_quote(text, first..start));
        let mut colon = word_end(text, start, true);
        if !text[colon..].starts_with(':') {
            // The user can have quotes of its own: `"ann":x`.
            quote.take()?;
            colon = past(&QUOTE_RE, text, colon);
        }
        if !text[colon..].starts_with(':') {
            return None;
        }
        let mut from = colon + 1;
        if quote.is_none() && QUOTE_RE.is_match(&text[from..]) {
            let start = past(&QUOTES_RE, text, from);
            quote = last_quote(text, from..start);
            from = start;
            // One that closes a string around an empty password opens none.
            if text[from..].starts_with(|c: char| ",)]}:".contains(c)) {
                return None;
            }
        }
        let word = from..word_end(text, from, false);
        let user = text[start..colon].trim_end_matches(|c| is_quote(c) || c == '\\');
        let quoted = quote.and_then(|quote| quoted(text, quote, from));
        is_password(user, &text[word.clone()]).then(|| Self {
            start,
            quote,
            quoted: quoted.filter(|quoted| quoted.end > word.end),
            word,
        })
    }

    /// The end of it that is told by the whole `text` alone: at its closing quote, if the
    /// other one opens a string. `None` where that is not clear.
    fn clear_end(&self, text: &str) -> Option<usize> {
        let Some(open) = self.quote else {
            return Some(self.word.end);
        };
        let quote = &text[open..past(&QUOTE_RE, text, open)];
        let closes = |end: &usize| text[*end..].starts_with(quote);
        if closes(&self.word.end) {
            return Some(self.word.end);
        }
        let end = self
            .quoted
            .as_ref()
            .map(|quoted| quoted.end)
            .filter(closes)?;
        let is_shown = markers(&text[self.word.start..end]).next().is_none();
        (is_shown && opens(&text[..open], quote)).then_some(end)
    }
}

/// The text from `from` up to the quote that closes the one at `open`, or up to a cut. None
/// with another quote, a line break, a substitution or a URL in it.
fn quoted(text: &str, open: usize, from: usize) -> Option<Range<usize>> {
    let quote = &text[open..past(&QUOTE_RE, text, open)];
    let limit = floor_char_boundary(text, from + MAX_QUOTED_BYTES);
    let end = match ANY_QUOTE_RE.find(&text[from..limit]) {
        Some(close) if close.as_str() == quote => from + close.start(),
        None if limit == text.len() => from + without_cut(&text[from..]).len(),
        _ => return None,
    };
    let breaks = ["`", "$(", "\n", "\r", r"\n", r"\r", "://"];
    let has_break = breaks.iter().any(|sign| text[from..end].contains(sign));
    (!has_break).then_some(from..end)
}

/// Whether `password` behind `user` is one: no ID behind an ID, no part of a URL and not
/// only a variable.
fn is_password(user: &str, password: &str) -> bool {
    let is_number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    let is_url = password.contains("://")
        || password.starts_with("//") && starts_url(&format!("{user}:{password}"));
    !is_url
        && !(is_number(user) && is_number(password))
        && !VARIABLES_RE.is_match(password)
        && shows(password, char::is_alphanumeric)
}

/// Whether no word goes on behind `c` without quotes.
fn ends_word(c: char) -> bool {
    c.is_whitespace() || c.is_control() || ";|&<>()`".contains(c)
}

/// Where the word at `at` ends if its quotes are none: a user also at a colon and at each
/// quote, and a password at a quote that no letter or digit follows.
fn word_end(text: &str, mut at: usize, is_user: bool) -> usize {
    while let Some(c) = text[at..].chars().next() {
        let rest = &text[at..];
        if let Some(marker) = marker_at(text, at) {
            if [TRUNCATED_SUFFIX, TRUNCATED_TAIL_MARKER].contains(&&rest[..marker]) {
                break;
            }
            at += marker;
        } else if let Some(quotes) = length_at(&QUOTES_RE, text, at) {
            if is_user || !rest[quotes..].starts_with(char::is_alphanumeric) {
                break;
            }
            at += quotes;
        } else if c == '\\' {
            let slashes = rest.bytes().take_while(|b| *b == b'\\').count();
            let escaped = &rest[slashes..];
            let Some(next) = escaped.chars().next() else {
                break;
            };
            let code = escaped.strip_prefix('u').and_then(|code| code.get(..4));
            let code = code.and_then(|code| u32::from_str_radix(code, 16).ok());
            // A `\` parts a user from its domain, and can stand twice.
            let is_line = "nrt".contains(next) && !(is_user && slashes % 2 == 0);
            if ends_word(next) || is_line || code.and_then(char::from_u32).is_some_and(ends_word) {
                break;
            }
            at += slashes + if code.is_some() { 5 } else { next.len_utf8() };
        } else if ends_word(c)
            || rest.starts_with("$(")
            || rest.get(..3).is_some_and(|escape| line_end(escape) == 0)
            || is_user && c == ':'
        {
            break;
        } else if is_user && let Some(variable) = length_at(&VARIABLE_RE, text, at) {
            at += variable;
        } else {
            at += c.len_utf8();
        }
    }
    at
}

/// Whether `quote` behind `before`, all of the text before it, opens a string. In JSON
/// text that is asked of the string it stands in.
fn opens(before: &str, quote: &str) -> bool {
    if before.starts_with(['{', '['])
        && let Some(start) = open_json_string(before)
    {
        let decoded = |text: &str| serde_json::from_str::<String>(&format!("\"{text}\"")).ok();
        let both = decoded(&before[start..]).zip(decoded(quote));
        return both.is_some_and(|(before, quote)| opens(&before, &quote));
    }
    if quote.len() != 1 {
        return false;
    }
    match open_string(before) {
        Some(None) => true,
        // A string in the other quotes can be the command of another shell.
        Some(Some((mark, start))) => {
            !quote.starts_with(mark) && open_string(&before[start..]) == Some(None)
        }
        None => false,
    }
}

/// The quote of the string that is open at the end of `before`, and where that starts.
/// `None` where a shell can read the quotes in another way: with an escaped one, one in
/// a string of the other ones, a comment, a document or a substitution.
fn open_string(before: &str) -> Option<Option<(char, usize)>> {
    let mut open = None;
    let mut last = ' ';
    for (at, c) in before.char_indices() {
        let is_unclear = is_quote(c) && ['\\', '$', '^'].contains(&last)
            || c == '`'
            || c == '(' && last == '$'
            || c == '<' && last == '<'
            || c == '#' && open.is_none();
        if is_unclear {
            return None;
        }
        match open {
            // Other shells read a quote in the other ones in another way.
            Some((mark, start)) if mark == c => {
                if before[start..at].contains(is_quote) {
                    return None;
                }
                open = None;
            }
            None if is_quote(c) => open = Some((c, at + 1)),
            _ => {}
        }
        last = c;
    }
    Some(open)
}

/// Where the string starts that is open at the end of `before`, if that is JSON text.
fn open_json_string(before: &str) -> Option<usize> {
    let mut open = None;
    let mut is_escaped = false;
    for (at, c) in before.char_indices() {
        if open.is_some() {
            if c == '"' && !is_escaped {
                open = None;
            }
            is_escaped = c == '\\' && !is_escaped;
        } else if c == '"' {
            open = Some(at + 1);
        } else if !c.is_ascii_whitespace() && !"{}[]:,+-.0123456789Eaeflnrstu".contains(c) {
            return None;
        }
    }
    open
}

/// The values that each `curl` in `text` gets.
fn curl_values(text: &str) -> Vec<Value> {
    let mut found = Vec::new();
    let mut read_to = 0;
    for name in NAME_RE.find_iter(text) {
        if let Some(quote) = list_quote(text, &name.range()) {
            read_list(text, name.end(), quote, &mut found);
        } else if name.start() >= read_to && is_command(text, &name.range()) {
            // One in the options of the one before was read with them.
            read_to = read_options(text, name.end(), &mut found);
        }
    }
    found
}

/// Whether `name` is a word of its own or ends a path, and options follow it.
fn is_command(text: &str, name: &Range<usize>) -> bool {
    let from = floor_char_boundary(text, name.start.saturating_sub(MAX_PATH_BYTES));
    let before = &text[from..name.start];
    let is_part = |c: char| c.is_alphanumeric() || "_-.".contains(c);
    if before.ends_with(is_part) && !ESCAPE_BEFORE_RE.is_match(before) {
        return false;
    }
    let end = past(&QUOTE_RE, text, name.end);
    let next = past(&GAP_RE, text, end);
    if next == end || !text[next..].starts_with('-') {
        return false;
    }
    let ends = |c: char| c.is_whitespace() || "\"'`;|&<>()\\".contains(c);
    let mut path = before.rsplit(ends).next().unwrap_or_default();
    let is_url = path
        .rfind("://")
        .is_some_and(|at| line_end(&path[at..]) == path.len() - at);
    let quote = &text[name.end..end];
    if !quote.is_empty() {
        // It has to open before the path, in which blanks can stand.
        let Some(open) = before.rfind(quote) else {
            return false;
        };
        path = &before[open + quote.len()..];
        let is_path = path.starts_with('/') || path.get(1..2) == Some(":");
        if !path.is_empty() && !(is_path && path.ends_with(['/', '\\'])) {
            return false;
        }
    }
    let word = before[..before.len() - path.len()]
        .trim_end_matches(|c: char| c.is_whitespace() || "=\"'\\".contains(c));
    !is_url && !NAMING_OPTIONS.iter().any(|option| word.ends_with(option))
}

/// The values of the options from `at` on, up to the first word that is none. Where the
/// reading ended.
fn read_options(text: &str, mut at: usize, found: &mut Vec<Value>) -> usize {
    at = past(&QUOTE_RE, text, at);
    loop {
        let next = past(&GAP_RE, text, at);
        if next == at || !text[next..].starts_with('-') {
            return next;
        }
        at = past(&DASHED_RE, text, next);
        let Some(option) = option_at(text, next) else {
            continue;
        };
        let gap = past(&GAP_RE, text, option);
        if gap > option && text[gap..].starts_with('-') {
            continue;
        }
        let value = Value::at(text, gap, None);
        at = value.as_ref().map_or(at, |value| at.max(value.word.end));
        found.extend(value);
        if gap > option {
            return at;
        }
    }
}

/// Where the option at `at` ends, with a `=` behind it, if one of those stands there.
fn option_at(text: &str, at: usize) -> Option<usize> {
    let end = at + length_at(&OPTION_RE, text, at)?;
    if text[at..].starts_with("--") {
        let is_joined = text[end..].starts_with('=');
        let ends = is_joined || GAP_RE.is_match(&text[end..]) || QUOTE_RE.is_match(&text[end..]);
        return ends.then_some(end + usize::from(is_joined));
    }
    Some(end)
}

/// The quote around `name` with its path, if this is the first item of a list.
fn list_quote<'a>(text: &'a str, name: &Range<usize>) -> Option<&'a str> {
    let quote = &text[name.end..past(&QUOTE_RE, text, name.end)];
    next_item(text, name.end)?;
    let from = floor_char_boundary(text, name.start.saturating_sub(MAX_PATH_BYTES));
    let before = &text[from..name.start];
    let open = before.rfind(is_quote)?;
    let path = &before[open + 1..];
    let mut start = before[..=open].strip_suffix(quote)?.trim_end();
    // A line break can stand there as an escape.
    while let Some(rest) = start.strip_suffix(['n', 'r', 't']) {
        start = rest.strip_suffix('\\')?.trim_end_matches('\\').trim_end();
    }
    let is_path = path.is_empty() || path.ends_with(['/', '\\']);
    (start.ends_with('[') && is_path).then_some(quote)
}

/// The values in the items of a list behind its first one, which ends at `at` and stands
/// in `quote`.
fn read_list(text: &str, mut at: usize, quote: &str, found: &mut Vec<Value>) {
    let mut is_value = false;
    while let Some(next) = next_item(text, at) {
        let open = at + next;
        let start = past(&QUOTE_RE, text, open);
        if start - open != quote.len() {
            return;
        }
        let end = item_end(text, start, &text[open..start]);
        let option = option_at(text, start).filter(|option| end.is_none_or(|end| *option <= end));
        let value = if is_value { Some(start) } else { option };
        found.extend(value.and_then(|value| Value::at(text, value, Some(open))));
        let Some(end) = end else { return };
        is_value = !is_value && option == Some(end);
        at = end;
    }
}

/// Where the item from `start` on ends, which `quote` opened.
fn item_end(text: &str, start: usize, quote: &str) -> Option<usize> {
    let own = quote.len() - 1;
    for (at, _) in text[start..].match_indices(&quote[own..]) {
        let before = text[start..start + at].bytes().rev();
        let slashes = before.take_while(|b| *b == b'\\').count();
        if slashes < own {
            return None;
        }
        if slashes == own || own == 0 && slashes % 2 == 0 {
            return Some(start + at - own);
        }
    }
    None
}

/// The value behind each of the options in `text`, whatever program gets it.
fn any_values(text: &str) -> impl Iterator<Item = Value> + '_ {
    let mut read_to = 0;
    ANY_OPTION_RE.captures_iter(text).filter_map(move |option| {
        let start = option.name("option")?.start();
        let end = option_at(text, start).filter(|_| start >= read_to)?;
        let value = if let Some(next) = next_item(text, end) {
            let open = end + next;
            let quote = length_at(&QUOTE_RE, text, open)?;
            Value::at(text, open + quote, Some(open))
        } else {
            let quote = text[..start].strip_suffix(is_quote);
            let quote = quote.map(|before| before.trim_end_matches('\\').len());
            Value::at(text, past(&GAP_RE, text, end), quote)
        }?;
        read_to = value.word.end;
        Some(value)
    })
}

/// `text` without the marks of a cut at its end, and the blanks before them.
fn without_cut(text: &str) -> &str {
    let mut text = text.trim_end();
    let marks = [TRUNCATED_SUFFIX, TRUNCATED_TAIL_MARKER];
    while let Some(rest) = marks.iter().find_map(|mark| text.strip_suffix(mark)) {
        text = rest.trim_end();
    }
    text
}

/// The passwords of a text, to find them in what other rules and a cut made of it.
#[derive(Default)]
pub(super) struct CurlPasswords {
    /// Each up to where it ends without quotes.
    words: BTreeSet<String>,
    /// The same with its user, for one whose option was taken too.
    whole: BTreeSet<String>,
    /// Those that go on up to their closing quote.
    quoted: BTreeSet<String>,
}

impl CurlPasswords {
    /// Those of `text`, which `is_whole` if nothing was cut off before it.
    pub(super) fn of(text: &str, is_whole: bool) -> Self {
        let mut found = Self::default();
        let values = curl_values(text);
        if values.is_empty() {
            return found;
        }
        for value in &values {
            found.words.insert(text[value.word.clone()].to_owned());
            found
                .whole
                .insert(text[value.start..value.word.end].to_owned());
        }
        let own: BTreeSet<_> = values.iter().map(|value| value.word.start).collect();
        for value in any_values(text) {
            // What another program gets too stays there.
            if !own.contains(&value.word.start) {
                found.words.remove(&text[value.word]);
            }
        }
        let mut read = 0;
        for value in values {
            read += value.quote.unwrap_or(0);
            let end = if is_whole && read <= MAX_OPENS_BYTES {
                value.clear_end(text)
            } else {
                None
            };
            let Some(end) = end else {
                // One that a shell runs a part of can read like one that is all password.
                found.quoted.clear();
                break;
            };
            if end > value.word.end {
                found.quoted.insert(text[value.word.start..end].to_owned());
            }
        }
        found
    }

    /// The ranges to cover in `text`, which can be the finished one.
    pub(super) fn values(&self, text: &str) -> Vec<Range<usize>> {
        let mut found = curl_values(text);
        if !self.words.is_empty() {
            let is_told = |value: &Value| holds(&self.words, text, value.word.clone());
            found.extend(any_values(text).filter(is_told));
            // Where the reading behind an option and behind a user ended.
            let mut read_to = [0; 2];
            for marker in markers(text) {
                // A path can end in the name of a user, or in the option.
                let is_user = text[marker.end..].starts_with(':');
                let read_to = &mut read_to[usize::from(is_user)];
                if marker.end < *read_to {
                    continue;
                }
                let start = past(&GAP_RE, text, marker.end);
                *read_to = word_end(text, start, false);
                found.extend(Value::at(text, start, None).filter(|value| {
                    is_user && is_told(value)
                        || holds(&self.whole, text, value.start..value.word.end)
                }));
            }
        }
        let covered = |value: Value| match value.quoted {
            Some(quoted) if self.holds_quoted(text, &quoted) => quoted,
            _ => value.word,
        };
        found.into_iter().map(covered).collect()
    }

    /// Whether the one at `at` goes on up to its closing quote in the text these are of, or
    /// is what markers and a cut left of such a one.
    fn holds_quoted(&self, text: &str, at: &Range<usize>) -> bool {
        let shown = &text[at.clone()];
        let is_cut = without_cut(&text[at.end..]).is_empty();
        let mut markers = markers(shown);
        let (start, end) = match markers.next() {
            None if self.quoted.contains(shown) => return true,
            None if !is_cut => return false,
            None => (shown.trim_end_matches('\\'), ""),
            Some(first) => {
                let last = markers.last().map_or(first.end, |last| last.end);
                (
                    &shown[..first.start],
                    if is_cut { "" } else { &shown[last..] },
                )
            }
        };
        let from = (Bound::Included(start), Bound::Unbounded);
        let mut told = self.quoted.range::<str, _>(from).take(MAX_COMPARED);
        told.any(|told| told.starts_with(start) && told.ends_with(end))
    }
}

/// The passwords that each `curl` in the whole `text` gets.
pub(super) fn curl_passwords(text: &str) -> Vec<Range<usize>> {
    CurlPasswords::of(text, true).values(text)
}

/// Whether the text at `at` is one of `told`, or what a marker or a cut left of one: that
/// can go through the quote behind it.
fn holds(told: &BTreeSet<String>, text: &str, at: Range<usize>) -> bool {
    let marker = markers(&text[at.clone()]).next();
    let end = marker.map_or(at.end, |marker| at.start + marker.start);
    let shown = &text[at.start..end];
    let is_cut = is_cut_at(text, end) || without_cut(&text[end..]).is_empty();
    !shown.is_empty()
        && (told.contains(shown) || is_cut && starts_one(told, shown.trim_end_matches('\\')))
}
