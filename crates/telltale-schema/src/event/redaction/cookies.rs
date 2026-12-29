//! The values of cookies: of a `Cookie:` and a `Set-Cookie:` header, also as a member of
//! an object or in quotes, and of `curl -b`. The names stay, and so do the attributes of
//! a `Set-Cookie:`. A part of the last step ([`super::neighbour_values`]).

use std::collections::BTreeSet;
use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

/// What stands before the first cookie: a header's name, or `curl` with its `-b`, which
/// can have other options before it. Read one by one, since a `curl` can have both.
static HEAD_RES: LazyLock<[Regex; 2]> = LazyLock::new(|| {
    [
        r#"(?i)(?P<set>set-)?cookie[\\"']*\s*:[\s\\"'\[]*"#,
        r#"\bcurl\b[^\r\n]*?[\s"'](?:-[a-zA-Z]{0,8}b|--cookie)(?:[\\"']*[\s,=]+)?[\\"']*"#,
    ]
    .map(|head| Regex::new(head).expect("cookie head regex"))
});

/// One cookie or attribute, and what stands before the next.
static PAIR_RE: LazyLock<Regex> = LazyLock::new(|| {
    let pair = r#"^[^\s=;,"'\\\[\]]+(?:=(?P<value>\\*"?[^\s;"'\\]*))?(?P<next>\\*"?\s*;\s*)?"#;
    Regex::new(pair).expect("cookie regex")
});

/// A cookie where nothing tells that it is one.
static WORD_RE: LazyLock<Regex> = LazyLock::new(|| {
    let word = r#"[^\s=;,"'\\\[\]]+=(?P<value>\\*"?[^\s;"'\\]*)"#;
    Regex::new(word).expect("cookie word regex")
});

/// The values of the cookies in `text`.
pub(super) fn cookies(text: &str) -> Vec<Range<usize>> {
    let mut found = Vec::new();
    for head_re in HEAD_RES.iter() {
        let mut read_to = 0;
        for head in head_re.captures_iter(text) {
            let is_set = head.name("set").is_some();
            let mut at = head.get(0).map_or(text.len(), |head| head.end());
            if at < read_to {
                // In the cookies of the one before: each is read once.
                continue;
            }
            while let Some(pair) = PAIR_RE.captures(&text[at..]) {
                found.extend(pair.name("value").map(|v| at + v.start()..at + v.end()));
                at += pair[0].len();
                read_to = at;
                if is_set || pair.name("next").is_none() {
                    break;
                }
            }
        }
    }
    found
}

/// The cookies of a text, to find them where another rule took the header's name.
pub(super) struct Cookies(BTreeSet<String>);

impl Cookies {
    pub(super) fn of(text: &str) -> Self {
        let is_before = |c: char| c.is_whitespace() || "=;,\"'\\[]".contains(c);
        let pair = |value: Range<usize>| {
            let name = text[..value.start - 1].rsplit(is_before).next();
            text[value.start - 1 - name.map_or(0, str::len)..value.end].to_owned()
        };
        Self(cookies(text).into_iter().map(pair).collect())
    }

    /// The ranges to cover in the finished `text`.
    pub(super) fn values(&self, text: &str) -> Vec<Range<usize>> {
        let mut found = cookies(text);
        if !self.0.is_empty() {
            let words = WORD_RE.captures_iter(text);
            let told = words.filter(|word| self.0.contains(&word[0]));
            found.extend(told.filter_map(|word| Some(word.name("value")?.range())));
        }
        found
    }
}
