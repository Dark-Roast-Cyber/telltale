//! The values of cookies: of a `Cookie:` and a `Set-Cookie:` header, also as a member of
//! an object or in quotes, and of each `-b` of a `curl`. The names stay, and so do the
//! attributes of a `Set-Cookie:`. A part of the last step ([`super::neighbour_values`]).

use std::collections::BTreeSet;
use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use super::escaped_names::{is_cut_at, line_end, starts_one};
use super::floor_char_boundary;
use super::neighbour_values::markers;

/// A header's name and what stands before its first cookie.
static HEADER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?P<set>set-)?cookie[\\"']*\s*:(?P<open>[\s\\"'\[]*)"#)
        .expect("cookie header regex")
});

/// A `curl` up to the end of its line, which a `\` before a line break continues. Before
/// it can be a letter of an escape (`\ncurl`).
static CURL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"curl\b(?:[^\\\r\n]|\\\r?\n|\\[^\r\n])*").expect("curl regex"));

/// An option of it for cookies, also behind others in one word (`-sb`). The line can go on
/// between it and them.
static OPTION_RE: LazyLock<Regex> = LazyLock::new(|| {
    let option = r#"[\s"'](?:-[a-zA-Z&&[^b]]{0,8}b|--cookie)(?P<open>(?:[\\"']*[\s,=]+(?:\\\r?\n\s*)*)?[\\"']*)"#;
    Regex::new(option).expect("cookie option regex")
});

/// Where cookies stand. That tells what ends a value.
#[derive(Clone, Copy)]
enum Place {
    /// In single quotes, which the next one closes. `'\''` stands for one.
    Quoted,
    /// In no quotes or in double ones: a `'` is a part of the value.
    Other,
    /// A word of a command: also at `&&`, `|`, `<` and `>`.
    Word,
}

impl Place {
    const ALL: [Self; 3] = [Self::Quoted, Self::Other, Self::Word];

    /// Of cookies behind `open`, or behind `before` where that holds no quote.
    fn of(before: &str, open: &str, is_option: bool) -> Self {
        let own = open.trim_end_matches(['\\', '[']).chars().next_back();
        let quote = own.filter(|c| matches!(c, '"' | '\''));
        let outer = before.chars().next_back().filter(|_| !is_option);
        match quote.or(outer) {
            Some('\'') => Self::Quoted,
            _ if is_option && quote.is_none() => Self::Word,
            _ => Self::Other,
        }
    }

    /// One cookie at the start of a text, any name with a value in one, and a value at
    /// its start.
    fn patterns(self) -> &'static (Regex, Regex, Regex) {
        static PATTERNS: LazyLock<[(Regex, Regex, Regex); 3]> = LazyLock::new(|| {
            // JSON can hold signs such as `&` as an escape.
            let sign = r"\\u00(?:2[5-7]|3[CDEcde])";
            [
                format!(r#"\\*"?(?:[^\s;"'\\]|'\\''|{sign})*"#),
                format!(r#"\\*"?(?:[^\s;"\\]|{sign})*"#),
                format!(r#"\\*"?(?:[^\s;"\\&|<>]|&[^\s;"\\&|<>]|{sign})*"#),
            ]
            .map(|value| {
                let name = r#"[^\s=;,"'\\\[\]]+"#;
                let first = format!(r#"^{name}(?:=(?P<value>{value}))?(?P<next>\\*"?\s*;\s*)?"#);
                let any = format!("{name}=(?P<value>{value})");
                [first, any, format!("^{value}")]
                    .map(|pattern| Regex::new(&pattern).expect("cookie regex"))
            })
            .map(|[first, any, value]| (first, any, value))
        });
        &PATTERNS[self as usize]
    }
}

/// The rest of one string in a list of a header's cookies, up to the next one. If the list
/// is itself in a string, each quote has a `\`. Else one with a `\` is a part of a value.
static NEXT_RE: LazyLock<Regex> = LazyLock::new(|| {
    let next = r#"^(?:[^\r\n"]*\\"\s*,\s*\\+"|(?:[^\r\n"\\]|\\[^\r\n])*"\s*,\s*")"#;
    Regex::new(next).expect("next cookie regex")
});

/// The most that is read behind the cookies of one string in a list for the next one.
const MAX_REST_BYTES: usize = 1024;

/// The value at `at` up to an escaped line end, without a last `'`, which can close a
/// quote further before it.
fn value_at(text: &str, at: Range<usize>) -> Range<usize> {
    let value = &text[at.clone()];
    let value = value[..line_end(value)].trim_end_matches('\'');
    at.start..at.start + value.len()
}

/// The values of the cookies in `text`.
pub(super) fn cookies(text: &str) -> Vec<Range<usize>> {
    let mut found = Vec::new();
    let mut read_to = 0;
    for head in HEADER_RE.captures_iter(text) {
        let (start, open) = (head.get(0).map_or(0, |head| head.start()), &head["open"]);
        let place = Place::of(&text[..start], open, false);
        let is_set = head.name("set").is_some();
        let from = start + head[0].len();
        // One in the cookies of the header before was read with them.
        if from >= read_to {
            read_to = read(text, from, place, is_set, open.contains('['), &mut found);
        }
    }
    read_to = 0;
    for curl in CURL_RE.find_iter(text) {
        for option in OPTION_RE.captures_iter(curl.as_str()) {
            let from = curl.start() + option.get(0).map_or(0, |option| option.end());
            let place = Place::of("", &option["open"], true);
            if from >= read_to {
                read_to = read(text, from, place, false, false, &mut found);
            }
        }
    }
    found
}

/// Add the values of the cookies at `at` to `found`: of one if `is_set`, and of the other
/// strings of a list. Where the reading ended.
fn read(
    text: &str,
    mut at: usize,
    place: Place,
    is_set: bool,
    is_list: bool,
    found: &mut Vec<Range<usize>>,
) -> usize {
    let mut read_to = at;
    while let Some(cookie) = place.patterns().0.captures(&text[at..]) {
        let value = cookie.name("value");
        found.extend(value.map(|v| value_at(text, at + v.start()..at + v.end())));
        at += cookie[0].len();
        read_to = at;
        if !is_set && cookie.name("next").is_some() {
            continue;
        }
        let end = floor_char_boundary(text, at + MAX_REST_BYTES);
        let next = is_list.then(|| NEXT_RE.find(&text[at..end])).flatten();
        let Some(next) = next else { break };
        at += next.len();
    }
    read_to
}

/// The cookies of a text, to find them where another rule took the header's name.
pub(super) struct Cookies {
    /// Each with its name.
    named: BTreeSet<String>,
    /// The values alone, for one whose own name was taken too.
    values: BTreeSet<String>,
}

impl Cookies {
    pub(super) fn of(text: &str) -> Self {
        let is_before = |c: char| c.is_whitespace() || "=;,\"'\\[]".contains(c);
        let named = |value: &Range<usize>| {
            let name = text[..value.start - 1].rsplit(is_before).next();
            text[value.start - 1 - name.map_or(0, str::len)..value.end].to_owned()
        };
        let found = cookies(text);
        Self {
            named: found.iter().map(named).collect(),
            values: found.into_iter().map(|at| text[at].to_owned()).collect(),
        }
    }

    /// The ranges to cover in the finished `text`.
    pub(super) fn values(&self, text: &str) -> Vec<Range<usize>> {
        let mut found = cookies(text);
        if self.named.is_empty() {
            return found;
        }
        for place in Place::ALL {
            let (_, any, value) = place.patterns();
            for cookie in any.captures_iter(text) {
                let Some(value) = cookie.name("value") else {
                    continue;
                };
                let name = value.start() - (cookie[0].len() - value.len());
                let value = value_at(text, value.range());
                if holds(&self.named, text, name, &value) {
                    found.push(value);
                }
            }
            let mut markers = markers(text).peekable();
            while let Some(marker) = markers.next() {
                let end = markers.peek().map_or(text.len(), |next| next.start);
                let behind = value.find(&text[marker.end..end]);
                let end = marker.end + behind.map_or(0, |value| value.end());
                let value = value_at(text, marker.end..end);
                if holds(&self.values, text, value.start, &value) {
                    found.push(value);
                }
            }
        }
        found
    }
}

/// Whether the text from `start` to the end of `value` is one of `cookies`, or what a
/// marker or a cut left of one.
fn holds(cookies: &BTreeSet<String>, text: &str, start: usize, value: &Range<usize>) -> bool {
    let marker = markers(&text[value.clone()]).next();
    let end = marker.map_or(value.end, |marker| value.start + marker.start);
    let shown = &text[start..end];
    end > value.start
        && (cookies.contains(shown) || is_cut_at(text, end) && starts_one(cookies, shown))
}
