//! The password in the `user:password` that a `curl` gets with `-u`, `--user`, `-U` or
//! `--proxy-user`: the run of plain characters behind the first colon. The name of the
//! user stays. A part of the last step ([`super::neighbour_values`]).
//!
//! The run ends at the first blank, quote or sign that a shell can act on, whatever stands
//! around it. What quotes mean depends on the whole text and on who reads it again, so
//! they tell nothing here. The most that this can hide is one such word.
//!
//! Between the `curl` and the option only options without an argument can stand, as words
//! or as items of a list: else the option can be the argument of the one before it.

use std::collections::BTreeSet;
use std::ops::{Bound, Range};
use std::sync::LazyLock;

use regex::Regex;

use super::declared_values::shows;
use super::escaped_names::line_end;
use super::neighbour_values::{beside_all_markers, marker_at};
use super::{
    DIAGNOSTIC_PATH, JSON_ESCAPE, OTHER_ESCAPE, REPLACEMENT_MARKERS, TRUNCATED_SUFFIX,
    TRUNCATED_TAIL_MARKER, floor_char_boundary,
};

/// Blanks between two words, and line breaks behind a `\`, also as JSON text holds both,
/// once (`\\\n`) or twice: with more before the `n` than its own.
const GAP: &str =
    r"(?:[^\S\r\n]|\\+[^\S\r\n]|\\+\r?\n|\\{1,2}t|(?:\\\\(?:\\{4})+|\\(?:\\\\)+)(?:r\\{1,2})?n)+";
/// A quote with the backslashes before it, or as JSON text can hold it.
const QUOTE: &str = r#"(?:\\*["']|\\+u002[27])"#;
/// The letters of the options without an argument, which can stand in one word.
const LETTERS: &str = "[#:0-46aBfgGiIjJklLMnNOpqRsSvVZ]";
/// The same of the long ones.
const LONG: &str = "anyauth|append|basic|ca-native|cert-status|compressed|compressed-ssh|\
    create-dirs|crlf|digest|disable|fail|fail-early|fail-with-body|follow|ftp-create-dirs|\
    ftp-pasv|ftp-ssl-control|get|globoff|haproxy-protocol|head|http0\\.9|http1\\.0|http1\\.1|http2|\
    http2-prior-knowledge|http3|http3-only|include|insecure|ipv4|ipv6|junk-session-cookies|\
    list-only|location|location-trusted|negotiate|netrc|netrc-optional|next|no-alpn|\
    no-buffer|no-clobber|no-keepalive|no-progress-meter|no-sessionid|ntlm|parallel|\
    parallel-immediate|path-as-is|post301|post302|post303|progress-bar|proxy-anyauth|\
    proxy-basic|proxy-digest|proxy-insecure|proxy-negotiate|proxy-ntlm|proxytunnel|raw|\
    remote-header-name|remote-name|remote-name-all|remote-time|remove-on-error|\
    retry-all-errors|retry-connrefused|show-error|show-headers|silent|ssl|ssl-no-revoke|\
    ssl-reqd|sslv2|sslv3|styled-output|tcp-fastopen|tcp-nodelay|tlsv1|tlsv1\\.[0-3]|\
    trace-ids|trace-time|use-ascii|verbose";
/// What ends a password, and is in no name of a user.
const SIGNS: &str = "\"'`\\\\$(){}\\[\\]<>|;&,‘’‚‛“”„‟";
/// Parameters of PowerShell's `curl` that take a value behind a colon, and read as `-U`
/// and `-O`. Their names can be cut short.
const PARAMETERS: [&str; 2] = ["uri", "outfile"];
/// The most that is read of a path before a name, and compared of a password.
const MAX_BYTES: usize = 1024;
/// The most passwords that one with a marker in it is compared with.
const MAX_COMPARED: usize = 64;

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("curl password regex")
}

/// One of the options behind `name` and `between`, up to where its password starts. Words
/// have a gap between them, and items a comma: in `between`, `FIRST` stands for that
/// behind the name, which can be in quotes, and `NEXT` for the others.
fn option_regex(name: &str, between: &str) -> Regex {
    let markers = REPLACEMENT_MARKERS.map(regex::escape).join("|");
    let items = format!(r"{QUOTE}\s*,(?:\s|\\+[nrt])*{QUOTE}");
    let first = format!("{QUOTE}?{GAP}");
    let option = [(first.as_str(), GAP), (&items, &items)].map(|(first, next)| {
        let between = between.replace("FIRST", first).replace("NEXT", next);
        format!("{between}(?:-{LETTERS}*[uU](?:{next})?|--(?:proxy-)?user(?:=|{next}))")
    });
    regex(&format!(
        r"{name}(?:{})(?:\$?{QUOTE}+)?(?P<user>(?:{markers}|[^\s\pC:%{SIGNS}]|\\\\?[a-mo-qsvwyzA-Z])*):{QUOTE}*",
        option.join("|")
    ))
}

/// Those of a `curl`.
static CURL_RE: LazyLock<Regex> = LazyLock::new(|| {
    option_regex(
        &format!(r"(?:^|[^\w.\-]|{JSON_ESCAPE}|{OTHER_ESCAPE})(?P<name>)(?i:curl(?:\.exe)?)"),
        &format!("FIRST(?:(?:-{LETTERS}+|--(?:{LONG}))NEXT)*"),
    )
});
/// Those of any program.
static ANY_RE: LazyLock<Regex> =
    LazyLock::new(|| option_regex(r#"(?P<name>)(?:^|[\s"'`]|\\[nrt])"#, ""));

/// A run of what a password can hold.
static PLAIN_RE: LazyLock<Regex> = LazyLock::new(|| regex(&format!(r"^[^\s\pC{SIGNS}]+")));
/// The value of a variable of `cmd` in it, which can hold a blank.
static PERCENT_RE: LazyLock<Regex> = LazyLock::new(|| regex("%[A-Za-z_][^%]*%"));

/// Where the user and the password start that `pattern` finds.
fn find_all<'a>(
    pattern: &'a Regex,
    text: &'a str,
) -> impl Iterator<Item = (Range<usize>, usize)> + 'a {
    let is_end = |c: char| c.is_whitespace() || "\\;|&\"'".contains(c);
    pattern.captures_iter(text).filter_map(move |found| {
        let (user, name) = (found.name("user")?.range(), found.name("name")?.start());
        let from = floor_char_boundary(text, name.saturating_sub(MAX_BYTES));
        let before = text[from..name].rsplit(is_end).next()?;
        // The last part of a URL is no program.
        let is_url = before
            .rfind("://")
            .is_some_and(|at| line_end(&before[at..]) == before.len() - at);
        let from = floor_char_boundary(text, user.end.saturating_sub(16));
        let option = text[from..user.end]
            .rsplit(is_end)
            .next()?
            .to_ascii_lowercase();
        let is_parameter = option.strip_prefix('-').is_some_and(|option| {
            option.len() > 1 && PARAMETERS.iter().any(|name| name.starts_with(option))
        });
        (!is_url && !is_parameter).then_some((user, found.get(0)?.end()))
    })
}

/// Where the run of plain characters at `from` ends.
fn plain_end(text: &str, from: usize) -> usize {
    let run = PLAIN_RE.find(&text[from..]).map_or("", |run| run.as_str());
    let run = &run[..line_end(run)];
    let variable = PERCENT_RE.find(run);
    from + variable.map_or(run.len(), |found| found.start())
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

/// The passwords of a text, to know them in the finished one, where a marker can have
/// taken the name of the `curl` or a part of the password.
#[derive(Default)]
pub(super) struct CurlPasswords {
    /// Those that no other program gets in the same text.
    told: BTreeSet<String>,
    /// Whether the text itself has a `<path>`, which is two redirects. The other markers
    /// hold no sign that a shell acts on.
    has_redirects: bool,
}

impl CurlPasswords {
    pub(super) fn of(text: &str) -> Self {
        let own: BTreeSet<_> = find_all(&CURL_RE, text).map(|(_, from)| from).collect();
        let word = |from: usize| &text[from..plain_end(text, from)];
        let mut told: BTreeSet<_> = own.iter().map(|from| word(*from)).collect();
        if !told.is_empty() {
            for (_, from) in find_all(&ANY_RE, text).filter(|(_, from)| !own.contains(from)) {
                told.remove(word(from));
            }
        }
        told.remove("");
        Self {
            told: told.into_iter().map(str::to_owned).collect(),
            has_redirects: text.contains(DIAGNOSTIC_PATH),
        }
    }

    /// The ranges to cover in `text`, which can be the finished one.
    pub(super) fn values(&self, text: &str) -> Vec<Range<usize>> {
        let cut = without_cut(text).len();
        let own = find_all(&CURL_RE, text).map(|(user, from)| {
            let end = self.told_end(text, from, cut);
            (user, from..end.unwrap_or_else(|| plain_end(text, from)))
        });
        let any = (!self.told.is_empty()).then(|| find_all(&ANY_RE, text));
        let any = any.into_iter().flatten();
        let any =
            any.filter_map(|(user, from)| Some((user, from..self.told_end(text, from, cut)?)));
        own.chain(any)
            .filter(|(user, _)| {
                !(self.has_redirects && text[user.clone()].contains(DIAGNOSTIC_PATH))
            })
            .filter(|(user, value)| is_password(&text[user.clone()], &text[value.clone()]))
            .map(|(_, value)| value)
            .collect()
    }

    /// Where the one at `from` ends if it is a told one, or what markers and a cut at
    /// `cut` left of one.
    fn told_end(&self, text: &str, from: usize, cut: usize) -> Option<usize> {
        let word = &text[from..plain_end(text, from)];
        let mut end = from + word.len();
        let is_redirect =
            |end: usize| self.has_redirects && text[end..].starts_with(DIAGNOSTIC_PATH);
        while let Some(marker) = marker_at(text, end).filter(|_| end < cut && !is_redirect(end)) {
            end = plain_end(text, end + marker);
        }
        let shown = &text[from..end];
        if self.told.contains(shown) {
            return Some(end);
        }
        let from = (Bound::Included(word), Bound::Unbounded);
        let mut told = self.told.range::<str, _>(from).take(MAX_COMPARED);
        told.any(|told| told.len() <= MAX_BYTES && is_left_of(told, shown, end == cut))
            .then_some(end)
    }
}

/// Whether `shown` is what markers left of `told`, and a cut if it `is_cut`.
fn is_left_of(told: &str, shown: &str, is_cut: bool) -> bool {
    let mut rest = Some(told);
    for (nth, part) in beside_all_markers(shown).enumerate() {
        rest = rest.and_then(|rest| match nth {
            0 => rest.strip_prefix(part),
            _ => rest.split_once(part).map(|(_, after)| after),
        });
    }
    let last = beside_all_markers(shown).last().unwrap_or_default();
    rest.is_some_and(|rest| {
        is_cut || rest.is_empty() || last.len() < shown.len() && told.ends_with(last)
    })
}

/// The passwords that each `curl` in `text` gets.
pub(super) fn curl_passwords(text: &str) -> Vec<Range<usize>> {
    CurlPasswords::of(text).values(text)
}
