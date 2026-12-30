//! The password in the `user:password` that a `curl` gets with `-u`, `--user`, `-U` or
//! `--proxy-user`: what stands behind the first colon. The name of the user stays. A part
//! of the last step ([`super::neighbour_values`]).
//!
//! Between the `curl` and the option only options without an argument can stand, as words
//! or as items of a list. The password is then a run of plain characters: up to the first
//! blank, quote or sign that a shell can act on. Whatever the quotes around it do, such a
//! run is a part of that one word, so it can be no command.
//!
//! What stands behind such a sign counts only where nothing can run it
//! ([`quoted_end`]): in quotes in a text that is that `curl` alone, and in a list in JSON
//! text. A second shell, a function or a later command can run it in any other text.

use std::collections::BTreeSet;
use std::ops::{Bound, Range};
use std::sync::LazyLock;

use regex::Regex;

use super::declared_values::{is_quote, shows};
use super::escaped_names::line_end;
use super::neighbour_values::{beside_all_markers, blanks, marker_at, markers};
use super::{
    JSON_ESCAPE, OTHER_ESCAPE, REPLACEMENT_MARKERS, TRUNCATED_SUFFIX, TRUNCATED_TAIL_MARKER,
    floor_char_boundary,
};

/// Blanks between two words, also written as escapes, and line breaks behind a `\`.
const GAP: &str = r"(?:\s|\\+(?:\s|[nrt]))+";
/// A quote with the backslashes before it, or as JSON text can hold it.
const QUOTE: &str = r#"(?:\\*["']|\\+u002[27])"#;
/// The letters of the options without an argument, which can stand in one word.
const LETTERS: &str = "[#:0-46aBfgGiIjJklLMnNOpqRsSvVZ]";
/// The same of the long ones.
const LONG: &str = "anyauth|append|basic|ca-native|cert-status|compressed|compressed-ssh|\
    create-dirs|crlf|digest|disable|fail|fail-early|fail-with-body|ftp-create-dirs|ftp-pasv|\
    ftp-ssl-control|get|globoff|haproxy-protocol|head|http0\\.9|http1\\.0|http1\\.1|http2|\
    http2-prior-knowledge|http3|http3-only|include|insecure|ipv4|ipv6|junk-session-cookies|\
    list-only|location|location-trusted|negotiate|netrc|netrc-optional|next|no-alpn|\
    no-buffer|no-clobber|no-keepalive|no-progress-meter|no-sessionid|ntlm|parallel|\
    parallel-immediate|path-as-is|post301|post302|post303|progress-bar|proxy-anyauth|\
    proxy-basic|proxy-digest|proxy-insecure|proxy-negotiate|proxy-ntlm|proxytunnel|raw|\
    remote-header-name|remote-name|remote-name-all|remote-time|remove-on-error|\
    retry-all-errors|retry-connrefused|show-error|show-headers|silent|ssl|ssl-no-revoke|\
    ssl-reqd|sslv2|sslv3|styled-output|tcp-fastopen|tcp-nodelay|tlsv1|tlsv1\\.[0-3]|\
    trace-ids|trace-time|use-ascii|verbose";
/// What ends a password that no quotes tell, and is in no name of a user.
const SIGNS: &str = "\"'`\\\\$(){}\\[\\]<>|;&,‘’‚‛“”„‟";

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("curl password regex")
}

/// One of the options behind `before`, up to where its password starts.
fn option_regex(before: &str) -> Regex {
    let next = format!(r"(?:{GAP}|{QUOTE}\s*,(?:\s|\\+[nrt])*{QUOTE})");
    let before = before.replace("NEXT", &next);
    let user = user_pattern();
    regex(&format!(
        r"{before}(?:-{LETTERS}*[uU]{next}?|--(?:proxy-)?user(?:=|{next}))(?:\$?{QUOTE}+)?(?P<user>{user}):{QUOTE}*"
    ))
}

fn marker_pattern() -> String {
    let markers = REPLACEMENT_MARKERS.map(regex::escape);
    format!("(?:{})", markers.join("|"))
}

fn user_pattern() -> String {
    let marker = marker_pattern();
    format!(r"(?:{marker}|[^\s\pC:%{SIGNS}]|\\\\?[a-mo-qsvwyzA-Z])*")
}

/// One behind a `curl`, with nothing between them but options without an argument.
static CURL_RE: LazyLock<Regex> = LazyLock::new(|| {
    option_regex(&format!(
        r"(?:^|[^\w.\-]|{JSON_ESCAPE}|{OTHER_ESCAPE})(?P<name>(?i:curl(?:\.exe)?)){QUOTE}??(?:NEXT(?:-{LETTERS}+|--(?:{LONG})))*NEXT"
    ))
});
/// What is left where a marker or a cut took the option too, or the user.
static LEFT_RE: LazyLock<Regex> = LazyLock::new(|| {
    let (marker, user) = (marker_pattern(), user_pattern());
    regex(&format!(
        "(?P<name>{marker}|^[^\\s:]*?)(?:{GAP})?{QUOTE}*(?P<user>{user}):{QUOTE}*"
    ))
});
/// The same option of any program.
static ANY_RE: LazyLock<Regex> =
    LazyLock::new(|| option_regex(r#"(?P<name>)(?:^|[\s"'`]|\\[nrt])"#));

/// A run of what a password can hold without quotes.
static PLAIN_RE: LazyLock<Regex> = LazyLock::new(|| regex(&format!(r"^[^\s\pC{SIGNS}]+")));
/// The value of a variable of `cmd` in it, which can hold a blank.
static PERCENT_RE: LazyLock<Regex> = LazyLock::new(|| regex("%[A-Za-z_][^%]*%"));

/// What ends a string in double quotes, or can run something in it.
static DOUBLE_ENDS_RE: LazyLock<Regex> = LazyLock::new(|| regex("[\"$`\\\\]"));
/// The same in JSON text, which a shell can read too.
static JSON_ENDS_RE: LazyLock<Regex> = LazyLock::new(|| regex(r#"["'`\\]|\$[({]"#));

/// The most that is read of a value that does not end at a sign, and of a path.
const MAX_QUOTED_BYTES: usize = 1024;
/// The most passwords that one with a marker in it is compared with.
const MAX_COMPARED: usize = 64;

/// Where an option with a `user:password` stands.
struct Found {
    name: Range<usize>,
    user: Range<usize>,
    /// Where the password starts.
    from: usize,
}

fn find_all<'a>(pattern: &'a Regex, text: &'a str) -> impl Iterator<Item = Found> + 'a {
    pattern.captures_iter(text).filter_map(|found| {
        let name = found.name("name")?.range();
        // The last part of a URL is no program.
        let from = floor_char_boundary(text, name.start.saturating_sub(MAX_QUOTED_BYTES));
        let ends = |c: char| c.is_whitespace() || "\\;|&\"'".contains(c);
        let word = text[from..name.start].rsplit(ends).next()?;
        let is_url = word
            .rfind("://")
            .is_some_and(|at| line_end(&word[at..]) == word.len() - at);
        (!is_url).then_some(Found {
            name,
            user: found.name("user")?.range(),
            from: found.get(0)?.end(),
        })
    })
}

/// Where the run of plain characters at `from` ends.
fn plain_end(text: &str, from: usize) -> usize {
    let run = PLAIN_RE.find(&text[from..]).map_or("", |run| run.as_str());
    let run = &run[..line_end(run)];
    from + PERCENT_RE
        .find(run)
        .map_or(run.len(), |found| found.start())
}

/// Where the password of `found` ends in its quotes, or before what can run something in
/// them. `json_to` is where the first sign stands that a shell could read another way, if
/// `text` is JSON text, and `is_whole` says that nothing was cut off before it.
fn quoted_end(text: &str, found: &Found, json_to: Option<usize>, is_whole: bool) -> Option<usize> {
    let limit = floor_char_boundary(text, found.from + MAX_QUOTED_BYTES);
    let value = &text[found.from..limit];
    let end_at = |ends: &Regex| Some(found.from + ends.find(value)?.start());
    // One with a marker was read before, in a text that can have lost its line breaks.
    let is_line = |end: &usize| {
        let value = &text[found.from..*end];
        !value.contains(['\n', '\r']) && markers(value).next().is_none()
    };
    if text[found.name.end..].starts_with('"') && json_to.is_some_and(|to| found.from <= to) {
        return end_at(&JSON_ENDS_RE).filter(is_line);
    }
    let is_open = text[..found.from].ends_with(is_quote);
    let open = if is_open {
        found.from
    } else {
        found.user.start
    } - 1;
    let quote = text[open..].chars().next().filter(|c| is_quote(*c))?;
    // It is the first quote, and no other sign makes it another one.
    if text[found.name.end..open].contains(['"', '\'', '$']) || text[..open].ends_with('\\') {
        return None;
    }
    let is_path = |c: char| c.is_alphanumeric() || "/._-~".contains(c);
    let before = text[..found.name.start]
        .trim_end_matches(is_path)
        .trim_end();
    let (end, rest) = if before.is_empty() && is_whole {
        let end = match quote {
            '"' => end_at(&DOUBLE_ENDS_RE)?,
            _ => found.from + value.find(quote)?,
        };
        (end, &text[end..])
    } else if before.ends_with('"') && json_to.is_some_and(|to| open <= to) {
        let end = end_at(&JSON_ENDS_RE).filter(|end| text[*end..].starts_with(quote))?;
        (end, text[end..].split('"').next()?)
    } else {
        return None;
    };
    // A command behind it could read it again, or what the `curl` writes.
    let is_alone = !rest.contains([';', '|', '&', '(', '`', '\\', '\n', '\r']);
    Some(end).filter(is_line).filter(|_| is_alone)
}

/// Whether `password` behind `user` is one: no ID behind an ID and no part of a URL.
fn is_password(user: &str, password: &str) -> bool {
    let is_number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    let is_url = password.starts_with("//") || password.contains("://");
    !is_url && !(is_number(user) && is_number(password)) && shows(password, char::is_alphanumeric)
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

/// The passwords of a text, to finish those that other rules and a cut left a part of.
#[derive(Default)]
pub(super) struct CurlPasswords {
    /// Those that no other program gets in the same text.
    told: BTreeSet<String>,
    /// Whether one of them has a sign in it.
    has_quoted: bool,
    /// Whether there is one, and what it says stands nowhere else in the text.
    is_only: bool,
}

impl CurlPasswords {
    /// Those of `text`, which `is_whole` if nothing was cut off before it.
    pub(super) fn of(text: &str, is_whole: bool) -> Self {
        let own: Vec<_> = find_all(&CURL_RE, text).collect();
        if own.is_empty() {
            return Self::default();
        }
        let is_json = text.starts_with(['{', '['])
            && serde_json::from_str::<serde::de::IgnoredAny>(text).is_ok();
        let json_to = is_json.then(|| text.find(['\'', '$', '`', '\\']).unwrap_or(text.len()));
        let (mut words, mut quoted) = (BTreeSet::new(), BTreeSet::new());
        // Those that stand where a shell can run what follows them.
        let mut bare = BTreeSet::new();
        for found in &own {
            let end = plain_end(text, found.from);
            let word = &text[found.from..end];
            words.insert(word);
            match quoted_end(text, found, json_to, is_whole).filter(|quoted| *quoted > end) {
                Some(end) => quoted.insert((word, &text[found.from..end])),
                None => bare.insert(word),
            };
        }
        let places: BTreeSet<_> = own.iter().map(|found| found.from).collect();
        for found in find_all(&ANY_RE, text).filter(|found| !places.contains(&found.from)) {
            let word = &text[found.from..plain_end(text, found.from)];
            words.remove(word);
            bare.insert(word);
        }
        quoted.retain(|(word, _)| !bare.contains(word));
        words.remove("");
        let is_only = own.len() == 1
            && words
                .first()
                .is_some_and(|word| text.matches(word).count() == 1);
        let quoted_forms = quoted
            .iter()
            .flat_map(|(_, quoted)| [(*quoted).to_owned(), blanks(quoted)]);
        Self {
            has_quoted: !quoted.is_empty(),
            is_only,
            told: words
                .iter()
                .map(|word| (*word).to_owned())
                .chain(quoted_forms)
                .collect(),
        }
    }

    /// The ranges to cover in `text`, which can be the finished one.
    pub(super) fn values(&self, text: &str) -> Vec<Range<usize>> {
        let cut = without_cut(text).len();
        let own = find_all(&CURL_RE, text).map(|found| {
            let end = self.told_end(text, found.from, cut);
            let end = end.unwrap_or_else(|| plain_end(text, found.from));
            (found, end)
        });
        // A marker or a cut can have taken the name. Another program can stand there too,
        // so those have to be told.
        let marked = (!self.told.is_empty()).then(|| find_all(&ANY_RE, text));
        let left = self.is_only.then(|| find_all(&LEFT_RE, text));
        let marked = marked.into_iter().flatten();
        let marked = marked
            .chain(left.into_iter().flatten())
            .filter_map(|found| Some((self.told_end(text, found.from, cut)?, found)))
            .map(|(end, found)| (found, end));
        own.chain(marked)
            .filter(|(found, end)| is_password(&text[found.user.clone()], &text[found.from..*end]))
            .map(|(found, end)| found.from..end)
            .collect()
    }

    /// Where the one at `from` ends if it is a told one, or what markers and a cut at
    /// `cut` left of one.
    fn told_end(&self, text: &str, from: usize, cut: usize) -> Option<usize> {
        let word = &text[from..plain_end(text, from)];
        let mut run = from + word.len();
        while let Some(marker) = marker_at(text, run).filter(|_| run < cut) {
            run = plain_end(text, run + marker);
        }
        let limit = floor_char_boundary(text, from + MAX_QUOTED_BYTES);
        let close = |quote| Some(from + text[from..limit].find(quote)?);
        let quotes = ['"', '\''].map(|quote| self.has_quoted.then(|| close(quote)).flatten());
        let ends = [Some(run), quotes[0], quotes[1], Some(cut)];
        let start = (Bound::Included(word), Bound::Unbounded);
        let told = || {
            let told = self.told.range::<str, _>(start);
            told.take_while(|told| told.starts_with(word))
                .take(MAX_COMPARED)
        };
        let ends = ends.into_iter().flatten();
        ends.filter(|end| (from + 1..=limit).contains(end))
            .filter(|end| told().any(|told| is_left_of(told, &text[from..*end], *end == cut)))
            .max()
    }
}

/// Whether `shown` is `told`, or what markers left of it, and a cut if it `is_cut`.
fn is_left_of(told: &str, shown: &str, is_cut: bool) -> bool {
    let mut parts: Vec<_> = beside_all_markers(shown).collect();
    let last = parts.pop().unwrap_or_default();
    let mut rest = told;
    for (nth, part) in parts.iter().enumerate() {
        let Some(at) = rest.find(part).filter(|at| nth > 0 || *at == 0) else {
            return false;
        };
        rest = &rest[at + part.len()..];
    }
    match (parts.is_empty(), is_cut) {
        (true, true) => rest.starts_with(last),
        (true, false) => rest == last,
        (false, true) => rest.contains(last),
        (false, false) => rest.ends_with(last),
    }
}

/// The passwords that each `curl` in the whole `text` gets.
pub(super) fn curl_passwords(text: &str) -> Vec<Range<usize>> {
    CurlPasswords::of(text, true).values(text)
}
