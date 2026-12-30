//! The password in the `user:password` that a `curl` gets with `-u`, `--user`, `-U` or
//! `--proxy-user`: what stands behind the first colon. The name of the user stays. A part
//! of the last step ([`super::neighbour_values`]).
//!
//! Other programs give these options a group, an ID or a destination. So they are read in
//! two places alone: in a list whose first item is a `curl`, and in text where every word
//! between the `curl` and the option starts with a `-`. No next command does, also where
//! the lines of a text were joined.
//!
//! A quote can be read the wrong way round, and then a command stands behind it. So of a
//! value in quotes with blanks in it, only what comes before a sign that parts commands
//! is covered, and of one that no quote closes only its first word.

use std::collections::BTreeSet;
use std::ops::Range;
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

/// A quote with the backslashes before it.
static QUOTE_RE: LazyLock<Regex> = LazyLock::new(|| regex(r#"^\\*["']"#));

/// A `'` of a command that stands in single quotes itself: `sh -c 'curl -u '\''a:x'\'`.
static NESTED_QUOTE_RE: LazyLock<Regex> = LazyLock::new(|| regex(r#"^'(?:\\+'|\\*"'\\*")'"#));

/// A `'` in a string in single quotes, up to where that goes on.
static OWN_QUOTE_RE: LazyLock<Regex> = LazyLock::new(|| regex(r#"^(?:\\+'|\\*"'\\*")'"#));

/// The value of a variable, also one that has to be set.
const VARIABLE: &str =
    r"(?:\\*\$(?:env:\w+|\w+|\{(?:env:)?\w+(?::?\?[^{}]{0,64})?\})|%\w+%|\{\{[^{}]{0,64}\}\})";
static VARIABLE_RE: LazyLock<Regex> = LazyLock::new(|| regex(&format!("^{VARIABLE}")));
static VARIABLES_RE: LazyLock<Regex> = LazyLock::new(|| regex(&format!("^{VARIABLE}+$")));

/// The options of another program that take the name of one: `docker run --entrypoint curl`.
const NAMING_OPTIONS: [&str; 3] = ["--entrypoint", "--name", "--hostname"];

/// The most of a path that is read before the name.
const MAX_PATH_BYTES: usize = 1024;
/// The most that is read of a string in quotes.
const MAX_QUOTED_BYTES: usize = 4096;

/// The length of what `pattern` finds at `at`.
fn length_at(pattern: &Regex, text: &str, at: usize) -> Option<usize> {
    pattern.find(&text[at..]).map(|found| found.len())
}

/// Where what `pattern` finds at `at` ends: `at`, if that is nothing.
fn past(pattern: &Regex, text: &str, at: usize) -> usize {
    at + length_at(pattern, text, at).unwrap_or(0)
}

/// The passwords that each `curl` in `text` gets.
pub(super) fn curl_passwords(text: &str) -> Vec<Range<usize>> {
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

/// The word before `name` that ends in it: its path.
fn path<'a>(text: &'a str, name: &Range<usize>) -> &'a str {
    let from = floor_char_boundary(text, name.start.saturating_sub(MAX_PATH_BYTES));
    let before = &text[from..name.start];
    let ends = |c: char| c.is_whitespace() || "\"'`;|&<>()\\".contains(c);
    &before[before.rfind(ends).map_or(0, |at| {
        at + before[at..].chars().next().map_or(0, char::len_utf8)
    })..]
}

/// Whether `name` is a word of its own or ends a path, and options follow it.
fn is_command(text: &str, name: &Range<usize>) -> bool {
    let before = &text[..name.start];
    let is_part = |c: char| c.is_alphanumeric() || "_-.".contains(c);
    if before.ends_with(is_part) {
        let from = floor_char_boundary(text, name.start.saturating_sub(MAX_PATH_BYTES));
        if !ESCAPE_BEFORE_RE.is_match(&before[from..]) {
            return false;
        }
    }
    let quote = length_at(&QUOTE_RE, text, name.end);
    let end = name.end + quote.unwrap_or(0);
    let next = past(&GAP_RE, text, end);
    if next == end || !text[next..].starts_with('-') {
        return false;
    }
    let path = path(text, name);
    let start = name.start - path.len();
    // The quote behind the name has to open before its path.
    if quote.is_some() && !text[..start].ends_with(&text[name.end..end]) {
        return false;
    }
    let is_url = path
        .rfind("://")
        .is_some_and(|at| line_end(&path[at..]) == path.len() - at);
    let word = text[..start].trim_end_matches(|c: char| c.is_whitespace() || "=\"'\\".contains(c));
    !is_url && !NAMING_OPTIONS.iter().any(|option| word.ends_with(option))
}

/// The passwords in the options from `at` on, up to the first word that is none. Where the
/// reading ended.
fn read_options(text: &str, mut at: usize, found: &mut Vec<Range<usize>>) -> usize {
    at = past(&QUOTE_RE, text, at);
    loop {
        let next = past(&GAP_RE, text, at);
        if next == at || !text[next..].starts_with('-') {
            return next;
        }
        at = past(&DASHED_RE, text, next);
        if let Some(option) = option_at(text, next) {
            let gap = past(&GAP_RE, text, option);
            if gap == option {
                // In one word with the option.
                at = at.max(read_word(text, option, found));
            } else if !text[gap..].starts_with('-') {
                return read_word(text, gap, found);
            }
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
    let quote = length_at(&QUOTE_RE, text, name.end)?;
    length_at(&NEXT_ITEM_RE, text, name.end)?;
    let quote = &text[name.end..name.end + quote];
    let from = floor_char_boundary(text, name.start.saturating_sub(MAX_PATH_BYTES));
    let before = &text[from..name.start];
    let open = before.rfind(is_quote)?;
    let path = &before[open + 1..];
    let before = before[..=open].strip_suffix(quote)?;
    // A line break can stand there as an escape.
    let before = before.trim_end_matches(char::is_whitespace);
    let mut start = before;
    while let Some(rest) = start.strip_suffix(['n', 'r', 't']) {
        let rest = rest.strip_suffix('\\')?;
        start = rest.trim_end_matches('\\').trim_end();
    }
    let is_first = start.ends_with('[');
    let is_path = path.is_empty() || path.ends_with(['/', '\\']);
    (is_first && is_path).then_some(quote)
}

/// The passwords in the items of a list behind its first one, which ends at `at` and
/// stands in `quote`.
fn read_list(text: &str, mut at: usize, quote: &str, found: &mut Vec<Range<usize>>) {
    let slashes = quote.len() - 1;
    let mut is_value = false;
    while let Some(next) = length_at(&NEXT_ITEM_RE, text, at) {
        let Some(item) = Quoted::at(text, at + next, true, usize::MAX) else {
            return;
        };
        if item.slashes != slashes {
            return;
        }
        let option = option_at(text, item.content.start).filter(|end| *end <= item.content.end);
        if is_value {
            found.extend(item.password(text, item.content.start));
        } else if let Some(option) = option {
            found.extend(item.password(text, option));
        }
        is_value = !is_value && option == Some(item.content.end);
        if !item.is_closed {
            return;
        }
        at = item.content.end;
    }
}

/// A string in quotes.
struct Quoted {
    slashes: usize,
    mark: char,
    content: Range<usize>,
    is_closed: bool,
    is_item: bool,
    end: usize,
}

impl Quoted {
    /// The one that opens at `at`, of which at most `most` is read. In an item of a list
    /// (`is_item`) and in double quotes a `\` can stand before a quote in it.
    fn at(text: &str, at: usize, is_item: bool, most: usize) -> Option<Self> {
        if let Some(open) = length_at(&NESTED_QUOTE_RE, text, at).filter(|_| !is_item) {
            let start = at + open;
            let limit = floor_char_boundary(text, start.saturating_add(most).min(text.len()));
            let close = text[start..limit].find(&text[at..start]);
            let end = close.map_or(limit, |close| start + close);
            return Some(Self {
                slashes: 0,
                mark: '\'',
                content: start..end,
                is_closed: close.is_some(),
                is_item,
                end: close.map_or(limit, |_| end + open),
            });
        }
        let open = length_at(&QUOTE_RE, text, at)?;
        let start = at + open;
        let slashes = open - 1;
        let mark = text[at..start].chars().next_back()?;
        // How many strings this one is in. The backslashes of its own text stand in pairs
        // before those of the quote that closes it.
        let depth = (slashes + 1).trailing_zeros();
        let is_plain = mark == '\'' && slashes == 0 && !is_item;
        let limit = floor_char_boundary(text, start.saturating_add(most).min(text.len()));
        let mut end = None;
        for (quote, _) in text[start..limit].match_indices(mark) {
            let before = text[start..start + quote].bytes().rev();
            let before = before.take_while(|b| *b == b'\\').count();
            let of_it = (before + 1).trailing_zeros();
            if is_plain {
                end = Some((quote, 1, true));
            } else if of_it == depth {
                end = Some((quote + 1 - (1 << depth), 1 << depth, true));
            } else if of_it < depth {
                // A string around it ends.
                end = Some((quote - before, 0, false));
            } else {
                continue;
            }
            break;
        }
        let (length, quote, is_closed) = end.unwrap_or((limit - start, 0, false));
        Some(Self {
            slashes,
            mark,
            content: start..start + length,
            is_closed,
            is_item,
            end: start + length + quote,
        })
    }

    /// What to cover of the password in it, if a user and a password start at `at`.
    fn password(&self, text: &str, at: usize) -> Option<Range<usize>> {
        let colon = at + colon(text.get(at..self.content.end)?)?;
        let covered = self.covered(text, colon + 1)?;
        is_password(&text[at..colon], &text[covered.clone()]).then_some(covered)
    }

    /// What to cover of it from `at` on.
    fn covered(&self, text: &str, at: usize) -> Option<Range<usize>> {
        let content = &text[at..self.content.end];
        let blanks = content.len() - content.trim_start().len();
        let (at, content) = (at + blanks, &content[blanks..]);
        let word = content.find(char::is_whitespace).unwrap_or(content.len());
        let is_cut = !self.is_closed && {
            let uncut = without_cut(text);
            uncut.len() < text.len() && self.content.end >= uncut.len()
        };
        let runs = content
            .find("$(")
            .into_iter()
            .chain(content.find('`'))
            .min();
        let is_word = word == content.len();
        let end = if !self.is_closed && !is_cut {
            let ends = |c: char| c.is_whitespace() || ";|&`\\".contains(c);
            content.find(ends).unwrap_or(content.len())
        } else if self.is_closed && is_word && (self.is_item || self.mark == '\'') {
            content.len()
        } else if self.is_closed && is_word {
            runs.unwrap_or(content.len())
        } else if content.contains("://") {
            // A URL behind the first word is no part of it.
            word
        } else {
            let breaks = [
                ";", "|", "&", "`", "$(", "<(", ">(", "\n", "\r", r"\n", r"\r", r"\u00",
            ];
            let others = |quote: char| {
                let mut quotes = content.match_indices(quote).map(|(at, _)| at);
                let first = quotes.next();
                quotes.next().and(first)
            };
            let breaks = breaks.iter().filter_map(|sign| content.find(sign));
            let breaks = breaks.chain(others('"')).chain(others('\''));
            breaks.min().unwrap_or(content.len())
        };
        let shown = without_cut(&content[..end]);
        (!shown.is_empty()).then(|| at..at + shown.len())
    }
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

/// The first colon of `text` that is none of a variable.
fn colon(text: &str) -> Option<usize> {
    let mut at = 0;
    while let Some(sign) = text[at..].find([':', '$', '%', '{']) {
        at += sign;
        if text[at..].starts_with(':') {
            return Some(at);
        }
        at += length_at(&VARIABLE_RE, text, at).unwrap_or(1);
    }
    None
}

/// Whether `password` behind `user` is one: no ID behind an ID, no part of a URL, not only
/// a variable, and nothing behind another command.
fn is_password(user: &str, password: &str) -> bool {
    let is_number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    let first = password.split(char::is_whitespace).next();
    let first = first.unwrap_or_default();
    let is_url =
        first.contains("://") || first.starts_with("//") && starts_url(&format!("{user}:{first}"));
    !is_url
        && !user.contains(|c: char| c.is_whitespace() || is_quote(c) || ";|&<>()`".contains(c))
        && !(is_number(user) && is_number(password))
        && !VARIABLES_RE.is_match(password)
        && shows(password, char::is_alphanumeric)
}

/// The password in the word of a shell at `start`, which can be made of several strings.
/// Where the reading ended.
fn read_word(text: &str, start: usize, found: &mut Vec<Range<usize>>) -> usize {
    read_word_behind(text, start, None, found)
}

/// The same, where the password starts at `user` if that is known.
fn read_word_behind(
    text: &str,
    start: usize,
    mut user: Option<usize>,
    found: &mut Vec<Range<usize>>,
) -> usize {
    let mut at = user.unwrap_or(start);
    let mut parts: Vec<Range<usize>> = Vec::new();
    loop {
        let is_own = OWN_QUOTE_RE.is_match(&text[at..]) && at > start;
        let is_ansi = text[at..].starts_with("$'") || text[at..].starts_with("$\"");
        let quote = at + usize::from(is_ansi);
        let opens = at == start || is_own || user == Some(at) || {
            // Behind a colon that ends a string: `"ann:"'x'`.
            user.is_some() && parts.is_empty()
        };
        if opens && QUOTE_RE.is_match(&text[quote..]) {
            let quote = if is_own {
                past(&OWN_QUOTE_RE, text, at) - 1
            } else {
                quote
            };
            // The quote that closes a string around an empty password opens none.
            let nested = past(&NESTED_QUOTE_RE, text, quote);
            let content = nested.max(past(&QUOTE_RE, text, quote));
            let closes = |c: char| c.is_whitespace() || ",;|&)]}>:\"'\\".contains(c);
            let is_outer = !is_own && at > start && text[content..].starts_with(closes);
            if is_outer || content == text.len() {
                break;
            }
            let Some(string) = Quoted::at(text, quote, is_ansi, MAX_QUOTED_BYTES) else {
                break;
            };
            let from = match user {
                Some(_) => Some(string.content.start),
                None => colon(&text[string.content.clone()]).map(|colon| {
                    let colon = string.content.start + colon;
                    user = Some(colon + 1);
                    colon + 1
                }),
            };
            parts.extend(from.and_then(|from| string.covered(text, from)));
            at = string.end;
            if !string.is_closed {
                break;
            }
            continue;
        }
        let end = plain_end(text, at, user.is_none());
        if end == at {
            break;
        }
        if user.is_some() {
            parts.push(at..end);
        } else if let Some(colon) = colon(&text[at..end]) {
            // Read again from there, as a password.
            user = Some(at + colon + 1);
            at += colon + 1;
            continue;
        }
        at = end;
    }
    let (Some(user), Some(first), Some(last)) = (user, parts.first(), parts.last()) else {
        return at;
    };
    let quotes = |c: char| is_quote(c) || c == '\\';
    let name = text[start..user - 1].trim_matches(quotes);
    let password = if parts.len() == 1 {
        text[first.clone()].to_owned()
    } else {
        parts.iter().map(|part| &text[part.clone()]).collect()
    };
    if last.end > user && is_password(name, &password) {
        found.extend(parts);
    }
    at
}

/// Where the part without quotes at `start` of a shell's word ends. In the name of a user
/// a `\` parts it from its domain.
fn plain_end(text: &str, start: usize, is_user: bool) -> usize {
    let is_word = |c: char| c.is_alphanumeric();
    let mut at = start;
    let mut quotes = [0usize; 2];
    let mut has_marker = false;
    let mut line = word_end(text, start);
    while let Some(c) = text[at..].chars().next().filter(|_| at < line) {
        if let Some(marker) = marker_at(text, at) {
            if text[at..].starts_with(TRUNCATED_SUFFIX) {
                break;
            }
            at += marker;
            has_marker = true;
            continue;
        }
        if is_user && let Some(variable) = length_at(&VARIABLE_RE, text, at) {
            at += variable;
            continue;
        }
        let slashes = text[at..].bytes().take_while(|b| *b == b'\\').count();
        let next = text[at + slashes..].chars().next();
        if is_quote(c) || slashes > 0 && next.is_some_and(is_quote) {
            // One in the word, and not one that closes a string around it.
            let mark = usize::from(next == Some('\''));
            let behind = &text[at + slashes + 1..];
            let closes_own = quotes[mark] % 2 == 1;
            if at == start || is_user || !behind.starts_with(is_word) && !closes_own {
                break;
            }
            quotes[mark] += 1;
            at += slashes + 1;
        } else if slashes > 0 {
            let Some(next) = next else { break };
            let is_escape = "nrt".contains(next) && (!is_user || slashes % 2 == 1)
                || text[at + slashes..].starts_with("u00");
            let is_blank = next == ' ' && !is_user && {
                let behind = &text[at + slashes + 1..];
                let is_next = behind.starts_with(|c: char| c.is_whitespace() || "-\\".contains(c));
                !is_next && !starts_url(behind) && !has_marker
            };
            if is_escape || next.is_whitespace() && !is_blank {
                break;
            }
            at += slashes + next.len_utf8();
            if is_blank {
                // The word goes on behind it.
                line = word_end(text, at);
            }
        } else if ";|&<>()`".contains(c) {
            break;
        } else {
            at += c.len_utf8();
        }
    }
    at
}

/// Where the word at `start` ends: at a blank or an escaped line end.
fn word_end(text: &str, start: usize) -> usize {
    let rest = &text[start..];
    let word = &rest[..rest.find(char::is_whitespace).unwrap_or(rest.len())];
    start + line_end(word)
}

/// The passwords behind the option at `option`, whatever program gets it. Where the name
/// of the user starts.
fn behind_option(text: &str, option: Range<usize>, found: &mut Vec<Range<usize>>) -> usize {
    let start = if let Some(next) = length_at(&NEXT_ITEM_RE, text, option.end) {
        let start = option.end + next;
        let item = Quoted::at(text, start, true, MAX_QUOTED_BYTES);
        found.extend(item.and_then(|item| item.password(text, item.content.start)));
        start
    } else if let Some(item) = item_of(text, option.start)
        && option.end < item.content.end
    {
        found.extend(item.password(text, option.end));
        option.end
    } else {
        let start = past(&GAP_RE, text, option.end);
        read_word(text, start, found);
        start
    };
    past(&QUOTE_RE, text, start)
}

/// The string in quotes whose content starts at `at`.
fn item_of(text: &str, at: usize) -> Option<Quoted> {
    let before = text[..at].strip_suffix(is_quote)?;
    let open = before.trim_end_matches('\\').len();
    Quoted::at(text, open, true, MAX_QUOTED_BYTES)
}

/// The passwords of a text, to find them where another rule or a cut took the `curl`.
pub(super) struct CurlPasswords {
    passwords: BTreeSet<String>,
    /// Each with its user, for one whose option was taken too.
    whole: BTreeSet<String>,
}

impl CurlPasswords {
    pub(super) fn of(text: &str) -> Self {
        let found = curl_passwords(text);
        let own: BTreeSet<_> = found.iter().map(|at| at.start).collect();
        let mut passwords: BTreeSet<_> = found.into_iter().map(|at| text[at].to_owned()).collect();
        let mut whole = BTreeSet::new();
        if !passwords.is_empty() {
            for (start, value) in any_options(text) {
                if own.contains(&value.start) {
                    whole.insert(text[start..value.end].to_owned());
                } else {
                    // What another program gets too stays there.
                    passwords.remove(&text[value]);
                }
            }
        }
        Self { passwords, whole }
    }

    /// The ranges to cover in the finished `text`.
    pub(super) fn values(&self, text: &str) -> Vec<Range<usize>> {
        let mut found = curl_passwords(text);
        if self.passwords.is_empty() {
            return found;
        }
        let behind_options = any_options(text).map(|(_, value)| value);
        found.extend(
            behind_options.filter(|value| holds(&self.passwords, text, value.start, value)),
        );
        let mut read_to = 0;
        for marker in markers(text) {
            // A path can end in the name of a user, or in the option.
            let at = marker.end;
            if text[at..].starts_with(':') {
                let mut parts = Vec::new();
                read_word_behind(text, at, Some(at + 1), &mut parts);
                let first = parts.first();
                if first.is_some_and(|part| holds(&self.passwords, text, part.start, part)) {
                    found.extend(parts);
                }
            } else if at >= read_to {
                let start = past(&GAP_RE, text, at);
                let mut parts = Vec::new();
                read_to = read_word(text, start, &mut parts);
                let first = parts.first().map_or(start, |part| part.end);
                let start = past(&QUOTE_RE, text, start);
                if holds(&self.whole, text, start, &(start..first.max(start))) {
                    found.extend(parts);
                }
            }
        }
        found
    }
}

/// Whether the text from `start` to the end of `value` is one of `told`, or what a marker
/// or a cut left of one: that can go through the quote behind it.
fn holds(told: &BTreeSet<String>, text: &str, start: usize, value: &Range<usize>) -> bool {
    let marker = markers(&text[value.clone()]).next();
    let end = marker.map_or(value.end, |marker| value.start + marker.start);
    let shown = &text[start..end];
    let is_cut = is_cut_at(text, end) || without_cut(&text[end..]).is_empty();
    end > value.start
        && (told.contains(shown) || is_cut && starts_one(told, shown.trim_end_matches('\\')))
}

/// What reads as a password behind each of the options in `text`, and where its user
/// starts.
fn any_options(text: &str) -> impl Iterator<Item = (usize, Range<usize>)> + '_ {
    let mut read_to = 0;
    ANY_OPTION_RE.captures_iter(text).flat_map(move |option| {
        let mut found = Vec::new();
        let mut user = 0;
        let start = option.name("option").map_or(0, |option| option.start());
        if start >= read_to
            && let Some(end) = option_at(text, start)
        {
            user = behind_option(text, start..end, &mut found);
            read_to = found.last().map_or(end, |last| last.end);
        }
        found.into_iter().map(move |value| (user, value))
    })
}
