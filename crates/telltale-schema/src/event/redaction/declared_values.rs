//! The values of secrets that the passes of [`super::run_passes`] miss or end too
//! early: one declared with a type (`password: str = "x"`), which they take for
//! the value, and one that holds a `//`, which they read as a URL.
//!
//! This reads what they leave, and [`super::cover`] puts a marker over what it
//! finds, once the passes are done with the text. So it can show nothing they
//! hide, whatever it finds or misses.
//!
//! What they leave names the place: their marker, and behind it the rest of the
//! value, or the rest of a type and a `=`.

use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use super::{
    AUTHORIZATION_KEY_WORDS, REDACTED_SECRET, REPLACEMENT_MARKERS, SECRET_KEY_WORD_RE,
    TRUNCATED_SUFFIX, URL_RE, authorization_value_end, decode_assignment_syntax,
    ends_with_guard_word, line_end,
};

/// The longest rest of a type, with a run of whitespace as one byte.
const MAX_TYPE_BYTES: usize = 128;

/// The backslashes before a quote in JSON text inside JSON text. The passes decode
/// no more, and with the limit few quotes can be sought in vain.
const MAX_QUOTE_ESCAPES: usize = 3;

const QUOTES: [&str; 4] = ["\"\"\"", "'''", "\"", "'"];

/// One type of a union: no blank outside its brackets.
const MEMBER: &str = r"(?:[^\s|=;{}\\\[(<]|\[[^\]]*\]|\([^)]*\)|<[^>]*>)+";

/// What can stand between a type's first word or closing bracket and the value.
/// Any whitespace fits, so a text reads the same once its lines are joined.
static TYPE_END_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"\A(?:(?:\[\]|[?!*])*(?:\s*->\s*{MEMBER})?(?:\s*\|\s*{MEMBER})*\s*:?=|(?:\s+&\s+{MEMBER})+\s+:?=)"
    ))
    .expect("type end regex")
});

/// A reference (`&'static str =`), of which the marker covers nothing.
static REFERENCE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"\A&(?:'\w+\s+)?(?:mut\s+)?{MEMBER}(?:\s*\|\s*{MEMBER})*(?:\s+:?=|:?=["'`])"#
    ))
    .expect("reference regex")
});

/// A string type up to its `=` and a quote where no colon comes before it, so
/// that nothing masks it: Go's `password string = "`, SQL's `@password
/// VARCHAR(50) = '`, TypeScript's `password?: string | null = "`. Other words
/// there are prose.
static STRING_TYPE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)[A-Z0-9_.-](?:\s+(?:as\s+)?|[?!]:\s*)[\[\]*]*(?:string|byte|n?(?:var)?char2?|character\s+varying|n?text|clob)(?:\s*\(\s*\w+(?:\s+\w+)?\s*\))?(?:\s*\|\s*\w+)*\s*:?=(?:\s|\\[nrt])*["'`]"#,
    )
    .expect("string type regex")
});

/// A name of an authorization header, whose value runs to the end of its line:
/// the whole name, as the passes read it, not one that only ends in it (`X-Auth`).
static AUTHORIZATION_WORD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?i)\A(?:{})\z",
        AUTHORIZATION_KEY_WORDS.join("|")
    ))
    .expect("authorization word regex")
});

/// The ranges of `text` to cover with a marker, in order and apart.
pub(super) fn uncovered_values(text: &str) -> Vec<Range<usize>> {
    let mut spans = declared_values(text);
    spans.extend(cut_values(text));
    spans.sort_unstable_by_key(|span| span.start);
    spans.dedup_by(|next, span| {
        let joined = next.start <= span.end;
        if joined {
            span.end = span.end.max(next.end);
        }
        joined
    });
    spans
}

/// The values a marker covers only the start of, with that marker. The passes end
/// a value at a `//`, which starts a URL without a scheme, and at any quote, also
/// one the value escapes (`"a\"b"`).
fn cut_values(text: &str) -> Vec<Range<usize>> {
    let mut spans: Vec<Range<usize>> = Vec::new();
    let mut urls = URL_RE.find_iter(text).map(|url| url.range()).peekable();
    for (at, marker) in text.match_indices(REDACTED_SECRET) {
        while urls.next_if(|url| url.end <= at).is_some() {}
        let in_url = urls.peek().is_some_and(|url| url.start < at);
        if in_url || spans.last().is_some_and(|span| at < span.end) {
            continue;
        }
        let start = at + marker.len();
        spans.extend(if text[start..].starts_with("//") {
            Some(slashed_value(text, at, start))
        } else {
            escaping_value(text, at, start)
        });
    }
    spans
}

/// What to cover of a value that goes on with a `//` at `start`, behind its marker
/// at `marker`: up to where one without it ends, or to a URL with a scheme. A
/// quote nothing closes is covered too: it would take in the next line once they
/// are joined.
fn slashed_value(text: &str, marker: usize, start: usize) -> Range<usize> {
    let before = &text[..marker];
    let name = before.trim_end_matches(is_assignment_syntax);
    // No value ends in whitespace.
    let trimmed = |end: usize| text[..end].trim_end().len();
    let value = if ends_with_guard_word(name, &AUTHORIZATION_WORD_RE) {
        marker..trimmed(authorization_value_end(text, start))
    } else if let Some(quote) = before.chars().next_back().filter(|quote| is_quote(*quote)) {
        let own = escapes(&before[..marker - 1]);
        match quote_outside(text, start, quote, own) {
            Some(closing) => marker..closing,
            None => marker - 1 - own..trimmed(line_end(text, start)),
        }
    } else {
        marker..start + unquoted_length(&text[start..])
    };
    let url = URL_RE
        .find_iter(&text[start..value.end])
        .find(|url| !url.as_str().starts_with("//"));
    value.start..url.map_or(value.end, |url| start + url.start())
}

/// What to cover of a value in double quotes that goes on with an escaped one at
/// `start`, behind its marker at `marker`. PowerShell reads `"a\"` as closed, so a
/// command behind it is not taken for more of the value. The first quote is
/// covered too then: it would pair with a later one.
fn escaping_value(text: &str, marker: usize, start: usize) -> Option<Range<usize>> {
    let own = escapes(text[..marker].strip_suffix('"')?);
    let rest = text[start..].trim_start_matches('\\');
    let escaped = text.len() - rest.len() - start;
    if escaped <= own || own > MAX_QUOTE_ESCAPES || !rest.starts_with('"') {
        return None;
    }
    let closing = quote_outside(text, start, '"', own)?;
    Some(match text[start..closing].find([';', '|', '&']) {
        Some(command) => marker - 1 - own..text[..start + command].trim_end().len(),
        None => marker..closing,
    })
}

/// The first `quote` on the line at `start` with no more than `own` backslashes
/// before it, and where these start.
fn quote_outside(text: &str, start: usize, quote: char, own: usize) -> Option<usize> {
    text[start..]
        .match_indices([quote, '\r', '\n'])
        .map(|(at, found)| (start + at, found, escapes(&text[start..start + at])))
        .find(|(_, found, escapes)| !found.starts_with(quote) || *escapes <= own)
        .filter(|(_, found, _)| found.starts_with(quote))
        .map(|(at, _, escapes)| at - escapes)
}

/// How many backslashes end `text`.
fn escapes(text: &str) -> usize {
    text.len() - text.trim_end_matches('\\').len()
}

/// The values of secrets declared with a type.
fn declared_values(text: &str) -> Vec<Range<usize>> {
    if !text.contains('=') && !text.contains(REDACTED_SECRET) {
        return Vec::new();
    }
    let decoded = text
        .contains('\\')
        .then(|| decode_assignment_syntax(text))
        .flatten();
    let scan = decoded.as_ref().map_or(text, |decoded| &decoded.text);
    let mut values: Vec<usize> = scan
        .match_indices(REDACTED_SECRET)
        .flat_map(|(at, _)| values_after_marker(scan, at).into_iter().flatten())
        .collect();
    values.extend(STRING_TYPE_RE.find_iter(scan).filter_map(|found| {
        let name = &scan[..=found.start()];
        ends_with_guard_word(name, &SECRET_KEY_WORD_RE).then(|| found.end() - 1)
    }));
    if values.is_empty() {
        return Vec::new();
    }
    values.sort_unstable();
    // A URL has its own rules, and ends a value as it ends an assignment's. One
    // without a scheme can be any text with a `//`.
    let urls: Vec<_> = URL_RE
        .find_iter(scan)
        .filter(|url| !url.as_str().starts_with("//"))
        .map(|url| url.range())
        .collect();
    let mut spans: Vec<Range<usize>> = Vec::new();
    let mut read_to = 0;
    for value in values {
        let next = urls.partition_point(|url| url.end <= value);
        let end = urls.get(next).map_or(scan.len(), |url| url.start);
        if value < read_to || end <= value {
            continue;
        }
        if let Some(span) = readable_value(&scan[..end], value) {
            read_to = span.end;
            spans.push(span);
        }
    }
    if let Some(decoded) = &decoded {
        for span in &mut spans {
            *span = decoded.source_offset(span.start)..decoded.source_offset(span.end);
        }
    }
    spans
}

/// The end of a quoted value behind a secret's name, which ends at `name_end`, and
/// something like a type, in text no pass has read. Of a text that starts inside
/// such a value nothing else tells what it is, so this takes more for a type than
/// is one.
pub(super) fn quoted_value_end(text: &str, name_end: usize) -> Option<usize> {
    let length = text[name_end..]
        .bytes()
        .take(MAX_TYPE_BYTES)
        .position(|byte| matches!(byte, b'=' | b';' | b'\r' | b'\n'))?;
    let (between, value) = text[name_end..].split_at(length);
    let value = value.strip_prefix('=')?.trim_start();
    if between.trim().is_empty() {
        return None;
    }
    let quote = QUOTES.into_iter().find(|quote| value.starts_with(quote))?;
    let inner = text.len() - value.len() + quote.len();
    let closing = closing_quote(text, inner, inner, quote);
    Some(closing.map_or_else(|| line_end(text, inner), |at| at + quote.len()))
}

/// `text` with `marker` over each of `spans`.
pub(super) fn covered(text: &str, spans: &[Range<usize>], marker: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut from = 0;
    for span in spans {
        out.push_str(&text[from..span.start]);
        out.push_str(marker);
        from = span.end;
    }
    out.push_str(&text[from..]);
    out
}

/// Where the value of a declaration starts whose type the marker at `at` masks,
/// after a secret's name and a colon. A quote directly behind the marker can open
/// that value, or stand in the rest of the type (`Literal['a'] = "x"`).
fn values_after_marker(text: &str, at: usize) -> [Option<usize>; 2] {
    let before = &text[..at];
    let quoted = before.strip_suffix(is_quote);
    let name = quoted.unwrap_or(before).trim_end().strip_suffix(':');
    let name = name.unwrap_or_default().trim_end();
    let name = name.strip_suffix(is_quote).unwrap_or(name);
    if !ends_with_guard_word(name, &SECRET_KEY_WORD_RE) {
        return [None; 2];
    }
    let mut rest = at + REDACTED_SECRET.len();
    if let Some(quoted) = quoted {
        if !text[rest..].starts_with(&before[quoted.len()..]) {
            return [None; 2];
        }
        rest += 1;
    }
    let literal = (quoted.is_none() && starts_quoted(&text[rest..])).then_some(rest);
    let declared = type_end(&text[rest..])
        .map(|end| rest + end)
        .filter(|equals| !text[*equals..].starts_with(['=', '~', '>']))
        .map(|equals| equals + gap(&text[equals..]));
    [literal, declared]
}

/// Whether a quoted value starts `text`, directly behind a marker that took a
/// type and its `=` (`password:str="x"`). Nothing else shows that it did, so
/// neither a quote that ends a value counts, nor one in prose (`Bob's`).
fn starts_quoted(text: &str) -> bool {
    let Some(quote) = text.chars().next().filter(|quote| is_quote(*quote)) else {
        return false;
    };
    let Some((value, _)) = text[1..].split_once(quote) else {
        return false;
    };
    let ends_a_value = |next: char| next.is_whitespace() || ",;:.)]}+&|<>=/\\\"'`".contains(next);
    let other_text = |c: char| matches!(c, '\r' | '\n') || quote == '\'' && c.is_whitespace();
    value.chars().next().is_some_and(|next| !ends_a_value(next)) && !value.contains(other_text)
}

/// The offset after the `=` that ends a type, of which `rest` is what stands
/// behind the marker: nothing, the other members of a union, or all up to a
/// bracket whose opening one the marker covers.
fn type_end(rest: &str) -> Option<usize> {
    let mut bytes = 0;
    let mut blank = false;
    let window = rest
        .char_indices()
        .find(|(_, character)| {
            let is_blank = character.is_whitespace();
            if !(is_blank && blank) {
                bytes += character.len_utf8();
            }
            blank = is_blank;
            bytes > MAX_TYPE_BYTES
        })
        .map_or(rest, |(at, _)| &rest[..at]);
    if !window.contains('=') {
        return None;
    }
    let end_at = |at: usize| {
        TYPE_END_RE
            .find(&window[at..])
            .map(|found| at + found.end())
    };
    if let Some(end) = end_at(0) {
        return Some(end);
    }
    if let Some(found) = REFERENCE_RE.find(window) {
        return Some(found.end() - usize::from(!found.as_str().ends_with('=')));
    }
    let mut open = 0_usize;
    let mut previous = ' ';
    let mut at = 0;
    while let Some(character) = window[at..].chars().next() {
        at += character.len_utf8();
        match character {
            '"' | '\'' => match window[at..].find(character) {
                Some(length) => at += length + 1,
                // `'a` can be a lifetime.
                None if character == '\'' => {}
                None => return None,
            },
            '(' | '[' | '<' => open += 1,
            '>' if matches!(previous, '-' | '=') => {}
            ')' | ']' | '>' if open > 0 => open -= 1,
            // It can close the parameters the name is one of.
            ')' => {}
            ']' | '>' => {
                if let Some(end) = end_at(at) {
                    return Some(end);
                }
            }
            '=' if open == 0 && !window[at..].starts_with('>') => return None,
            // Only in the brackets of an array: `[u8; 16]`.
            ';' if open == 0 && at > 1 => return None,
            '{' | '}' | '\\' => return None,
            _ => {}
        }
        previous = character;
    }
    None
}

/// The length of what stands between a `=` and the value: whitespace, and in
/// JSON text the escapes for it, except one that may start the value
/// (`\network`).
fn gap(text: &str) -> usize {
    let mut rest = text;
    while let Some(next) = rest.strip_prefix(char::is_whitespace).or_else(|| {
        [r"\n", r"\r", r"\t"]
            .iter()
            .find_map(|escape| rest.strip_prefix(escape))
    }) {
        rest = next;
    }
    let gap = text.len() - rest.len();
    let may_start_value = rest.starts_with(char::is_alphanumeric)
        && gap > 0
        && !text[..gap].ends_with(char::is_whitespace);
    gap - if may_start_value { r"\n".len() } else { 0 }
}

/// The part of the value at `value` to cover, if it shows anything: what is in
/// its quotes, or all of it up to where an assignment's value ends. `text` ends
/// where the value has to.
fn readable_value(text: &str, value: usize) -> Option<Range<usize>> {
    let rest = &text[value..];
    // A `|` or `>` starts a YAML block, which no declaration holds.
    if rest.starts_with(REDACTED_SECRET) || rest.starts_with(['|', '>']) {
        return None;
    }
    let quote = QUOTES.into_iter().find(|quote| rest.starts_with(quote));
    let Some(quote) = quote else {
        let end = value + unquoted_length(rest);
        return shows(&text[value..end], char::is_alphanumeric).then_some(value..end);
    };
    let inner = value + quote.len();
    let first = text[inner..]
        .find(|character: char| !character.is_whitespace())
        .map_or(text.len(), |at| inner + at);
    let shows = |end: usize| shows(&text[inner..end], |character| !character.is_whitespace());
    let Some(closing) = closing_quote(text, inner, first, quote) else {
        // Without a closing quote the value is the rest of its line, or a word of
        // another one. Its quote goes too: it would pair with a later one, or take
        // in the next line once they are joined.
        let same_line = !text[inner..first].contains(['\r', '\n']);
        let end = if !same_line || quote.len() == 3 && first > inner {
            word_end(text, first)
        } else {
            let kept = text[..line_end(text, first)]
                .trim_end()
                .trim_end_matches(TRUNCATED_SUFFIX);
            kept.trim_end().len()
        };
        let more = text[end..].trim().trim_end_matches(TRUNCATED_SUFFIX);
        return (end >= inner && (shows(end) || !more.is_empty())).then_some(value..end);
    };
    if !shows(closing) {
        return None;
    }
    // A quoted marker before a separator would read as a secret's name. There the
    // quotes go too.
    let after = text[closing + quote.len()..]
        .trim_start_matches(|character: char| character.is_whitespace() || is_quote(character));
    if after.starts_with(['=', ':']) {
        let end = text.len() - after.len();
        return Some(value..text[..end].trim_end().len());
    }
    Some(inner..closing)
}

/// The offset of the `quote` that closes a value whose text starts at `inner`, with
/// its first character that is no blank at `first`. One of three characters can
/// close it on any line.
fn closing_quote(text: &str, inner: usize, first: usize, quote: &str) -> Option<usize> {
    let mut read_to = first;
    for (at, _) in text[first..].match_indices(quote) {
        let at = first + at;
        if quote.len() == 1 && text[read_to..at].contains(['\r', '\n']) {
            return None;
        }
        if at == inner || !text[..at].ends_with('\\') {
            return Some(at);
        }
        read_to = at;
    }
    None
}

/// The end of the word at `start`: before a blank, or what ends a command.
pub(super) fn word_end(text: &str, start: usize) -> usize {
    text[start..]
        .find(|character: char| character.is_whitespace() || ";|&".contains(character))
        .map_or(text.len(), |length| start + length)
}

/// The length of an unquoted value: up to what ends an assignment's, with a
/// marker read as one character.
fn unquoted_length(text: &str) -> usize {
    let mut at = 0;
    while let Some(character) = text[at..].chars().next() {
        if let Some(marker) = REPLACEMENT_MARKERS
            .iter()
            .find(|marker| text[at..].starts_with(**marker))
        {
            if *marker == TRUNCATED_SUFFIX {
                break;
            }
            at += marker.len();
            continue;
        }
        if character.is_whitespace() || ",;}])\"'&#".contains(character) {
            break;
        }
        at += character.len_utf8();
    }
    at
}

/// Whether `text` holds a character like `readable` outside of markers. The start
/// of one that ends `text` counts as one: a cut to a size leaves it, and covering
/// it would only make the text longer than the cut again.
pub(super) fn shows(text: &str, readable: impl Fn(char) -> bool) -> bool {
    let mut rest = text;
    while let Some(character) = rest.chars().next() {
        if let Some(after) = REPLACEMENT_MARKERS
            .iter()
            .find_map(|marker| rest.strip_prefix(marker))
        {
            rest = after;
        } else if REPLACEMENT_MARKERS
            .iter()
            .any(|marker| marker.starts_with(rest))
        {
            return false;
        } else if readable(character) {
            return true;
        } else {
            rest = &rest[character.len_utf8()..];
        }
    }
    false
}

pub(super) fn is_quote(character: char) -> bool {
    matches!(character, '"' | '\'')
}

/// What can stand between a secret's name and its value.
pub(super) fn is_assignment_syntax(character: char) -> bool {
    character.is_whitespace() || is_quote(character) || matches!(character, '=' | ':' | '\\')
}
