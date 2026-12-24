//! The values of secrets that the passes of [`super::run_passes`] miss or end too
//! early: one declared with a type (`password: str = "x"`), which they take for
//! the value; a literal behind a prefix or in a call that only holds it (`b"x"`,
//! `$'x'`, `SecretStr("x")`), where they take what comes before it; one after
//! `:=`, where they take the `=`; one of a subscript that names a secret
//! (`os.environ["PASSWORD"] = "x"`), which they do not read; one that holds a
//! `//`, which they read as a URL; and a credential after a scheme
//! (`Proxy-Authorization: Basic x`).
//!
//! This reads what they leave, and [`super::cover()`] puts a marker over what it
//! finds, once the passes are done with the text. So it can show nothing they
//! hide, whatever it finds or misses.
//!
//! What they leave names the place: their marker, and behind it the rest of the
//! value, or the rest of a type and a `=`. Only what their marker took after a
//! `=` or a colon is read in the text before them ([`Source`]): a prefix or a
//! call.

use std::cell::OnceCell;
use std::collections::HashSet;
use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use super::neighbour_values::named_values;
use super::{
    AUTHORIZATION_KEY_WORDS, DecodedAssignmentSyntax, REDACTED_SECRET, REPLACEMENT_MARKERS,
    SECRET_KEY_WORD_RE, TRUNCATED_SUFFIX, URL_RE, authorization_value_end, continued_quote,
    decode_assignment_syntax, ends_with_guard_word, line_end, value_closing_quote,
};

/// The longest rest of a type, with a run of whitespace as one byte.
const MAX_TYPE_BYTES: usize = 128;
/// The most literals after secrets' names in a text that one another rule masked
/// part of is compared with.
const MAX_MASKED_SOURCES: usize = 64;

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

/// A secret's name in quotes as a subscript, up to the quote of its value:
/// `os.environ["PASSWORD"] = "x"`.
static SUBSCRIPT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\[\s*(?:"[\w.-]+"|'[\w.-]+')\s*\]\s*=\s*["'`]"#).expect("subscript regex")
});

/// A call that only holds the value it is given, so that a literal in it is the
/// value: a secret's type (`SecretStr("x")`, `Secret::new("x")`), a conversion to
/// a string or bytes (`String::from("x")`, `str("x")`, `bytes("x")`,
/// `[]byte("x")`), or an option or a result (`Some("x")`, `Ok("x")`). Of another
/// call the literal can be the name a getter reads, or an encoding. A path counts
/// before a type, not an object (`vault.Secret("db")`), and before pydantic's
/// types its module.
const WRAPPER: &str = r"(?:(?:\w+::)*(?:Secret(?:String)?(?:::(?:new|from))?|String::from|Some|Ok)|(?:\w+\.)*Secret(?:Str|Bytes)|str|bytes|\[\]byte)\(";

/// What can stand before the literal a value starts with, and its quote: one or
/// more of these calls, and a prefix, which is too short to be a secret (`b`,
/// `$`, `@`, `u8`).
fn before_literal() -> String {
    format!(r#"(?:(?:{WRAPPER})+(?:[$@\w]{{1,3}})?|[$@\w]{{1,3}})["']"#)
}

static LITERAL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!(r"\A{}", before_literal())).expect("literal regex"));

static WRAPPED_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&before_literal()).expect("wrapped literal regex"));

/// A name of an authorization header, whose value runs to the end of its line:
/// the whole name, as the passes read it, not one that only ends in it (`X-Auth`).
static AUTHORIZATION_WORD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?i)\A(?:{})\z",
        AUTHORIZATION_KEY_WORDS.join("|")
    ))
    .expect("authorization word regex")
});

/// A credential's scheme and the whitespace after it, maybe escaped (`Bearer\ `);
/// what stands between a marker and a credential: blanks on the marker's line and
/// such a scheme; and a scheme's word alone.
const SCHEME: &str = r"(?i:Bearer|Basic)";
static SCHEME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!(r"\b{SCHEME}(?:\\?\s)+")).expect("scheme regex"));
static GAP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"\A(?:\\?[ \t])*(?:{SCHEME}(?:\\?\s)+)?")).expect("gap regex")
});
static SCHEME_WORD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!(r"\A{SCHEME}\z")).expect("scheme word regex"));

/// The text that a path's passes read, for what their marker took before a
/// literal: a prefix or a call, which after them read alike, so that
/// `SecretStr("x")` reads as `os.getenv("x")` does. It is read for that only
/// once a literal directly behind a marker asks.
pub(super) struct Source<'a> {
    text: &'a str,
    decoded: OnceCell<Option<DecodedAssignmentSyntax>>,
    wrapped: OnceCell<HashSet<String>>,
    /// After secrets' names and a colon: the literals behind another call or a
    /// marker, and the others.
    after_colon: OnceCell<[HashSet<String>; 2]>,
    /// The credentials after a scheme on its line, with their names.
    credentials: OnceCell<HashSet<String>>,
    /// The text with more around it, for a name that a cut took from its value.
    around: &'a str,
    /// The values that a secret's name beside them in an object tells.
    named: OnceCell<HashSet<String>>,
}

impl<'a> Source<'a> {
    pub(super) fn new(text: &'a str) -> Self {
        Self::within(text, text)
    }

    /// [`Self::new`] of a text cut out of `around`.
    pub(super) fn within(text: &'a str, around: &'a str) -> Self {
        Self {
            text,
            decoded: OnceCell::new(),
            wrapped: OnceCell::new(),
            after_colon: OnceCell::new(),
            credentials: OnceCell::new(),
            around,
            named: OnceCell::new(),
        }
    }

    /// The values of objects that a secret's name beside them tells.
    pub(super) fn named_values(&self) -> &HashSet<String> {
        self.named.get_or_init(|| named_values(self.around))
    }

    fn credentials(&self) -> &HashSet<String> {
        self.credentials
            .get_or_init(|| credentials(self.scan(), false))
    }

    /// Whether the text holds `literal` after a secret's name behind a prefix or
    /// in a call that only holds it, or cannot tell: then it is taken for one.
    /// Each run of whitespace counts as one blank, since session text joins and
    /// collapses the lines of one.
    fn wraps(&self, literal: &str) -> bool {
        let wrapped = self.wrapped.get_or_init(|| {
            let text = self.scan();
            let wrapped = WRAPPED_RE.find_iter(text).filter_map(|found| {
                let before = &text[..found.start()];
                secret_name(before).filter(|_| before.ends_with(is_assignment_syntax))?;
                literal_at(text, found.end() - 1)
            });
            wrapped.map(collapsed).collect()
        });
        holds(wrapped, &collapsed(literal)).unwrap_or(true)
    }

    /// Whether the text holds `literal` after a secret's name and a colon only
    /// behind another call (`get(`, `Token::Char(`), or behind a marker of text the
    /// passes read again, which tells nothing of what it took. Behind a prefix, a
    /// call that only holds it, a type and its `=` or a bracket it is a value, and
    /// so is one that this text does not show there.
    fn follows_other_call(&self, literal: &str) -> bool {
        let [others, values] = self.after_colon.get_or_init(|| {
            let text = self.scan();
            let mut literals = [HashSet::new(), HashSet::new()];
            // The first quote or line break after what follows a colon, and the
            // literal it opens: found once for all colons before it. A value can
            // start on a later line.
            let (mut stop, mut opened) = (0, None);
            for (colon, _) in text.match_indices(':') {
                let from = text.len() - text[colon + 1..].trim_start().len();
                if from > stop {
                    let length = text[from..].find(['"', '\'', '\r', '\n']);
                    stop = length.map_or(text.len(), |length| from + length);
                    opened = literal_after(text, stop);
                }
                let name = text[..colon].trim_end();
                let name = name.strip_suffix(is_quote).unwrap_or(name);
                let names_secret = || ends_with_guard_word(name, &SECRET_KEY_WORD_RE);
                if let Some((literal, other)) =
                    opened.filter(|_| stop - colon <= MAX_TYPE_BYTES && names_secret())
                {
                    literals[usize::from(!other)].insert(literal.to_owned());
                }
            }
            literals
        });
        holds(others, literal) == Some(true) && holds(values, literal) == Some(false)
    }

    /// The text with the escapes decoded that the passes' output is read with.
    fn scan(&self) -> &str {
        let decoded = self.decoded.get_or_init(|| {
            self.text
                .contains('\\')
                .then(|| decode_assignment_syntax(self.text))
                .flatten()
        });
        decoded.as_ref().map_or(self.text, |decoded| &decoded.text)
    }
}

/// `text` with each run of whitespace as one blank.
fn collapsed(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Whether the text before the passes holds `literal`, of `literals` found there:
/// as it is, or with markers in place of parts of it, where another rule masked
/// them. Of more literals than [`MAX_MASKED_SOURCES`] none is compared that way,
/// so of a literal with a marker in it this tells nothing (`None`). Nor does a
/// marker at the start for one of [`AFTER_QUOTE`], which was not looked up
/// before (`DocComment("/// x")`), unless another literal reads so.
pub(super) fn holds(literals: &HashSet<String>, literal: &str) -> Option<bool> {
    if literals.contains(literal) {
        return Some(true);
    }
    let mut pieces = Vec::new();
    let mut rest = literal;
    while let Some((at, length)) = REPLACEMENT_MARKERS
        .iter()
        .filter_map(|marker| Some((rest.find(marker)?, marker.len())))
        .min()
    {
        pieces.push(&rest[..at]);
        rest = &rest[at + length..];
    }
    pieces.push(rest);
    let [first, middle @ .., last] = pieces.as_slice() else {
        return Some(false);
    };
    if literals.len() > MAX_MASKED_SOURCES {
        return None;
    }
    let found = |sure: bool| {
        literals.iter().any(|source| {
            let unsure = first.is_empty() && source.starts_with(AFTER_QUOTE);
            unsure != sure && masked_as(source, first, middle, last)
        })
    };
    let sure = found(true);
    (sure || !found(false)).then_some(sure)
}

/// Whether `source` reads as `first`, `middle` and `last` with a marker for at
/// least one character between each two.
fn masked_as(source: &str, first: &str, middle: &[&str], last: &str) -> bool {
    let past = |at: usize| source[at..].chars().next().map(|c| at + c.len_utf8());
    if !source.starts_with(first) || !source.ends_with(last) {
        return false;
    }
    let mut at = first.len();
    for piece in middle {
        let Some(found) = past(at).and_then(|from| Some(from + source[from..].find(piece)?)) else {
            return false;
        };
        at = found + piece.len();
    }
    past(at).is_some_and(|from| from <= source.len() - last.len())
}

/// The literal whose quote is at `quote`, if it is closed.
fn literal_at(text: &str, quote: usize) -> Option<&str> {
    let after = behind_literal(&text[quote..])?;
    Some(&text[quote + 1..text.len() - after.len() - 1])
}

/// The literal at `quote`, and whether a marker or a call that does more than hold
/// it stands directly before it. A parenthesis without a name is no call.
fn literal_after(text: &str, quote: usize) -> Option<(&str, bool)> {
    let before = &text[..quote];
    let marker = REPLACEMENT_MARKERS
        .iter()
        .any(|marker| before.ends_with(marker));
    let call = before.strip_suffix('(').is_some_and(|call| {
        // Its name, with a path of types (`Token::Char`).
        let mut start = call.len();
        loop {
            let rest = &call[..start];
            match rest.chars().next_back() {
                Some(next) if next.is_alphanumeric() || "_.!".contains(next) => {
                    start -= next.len_utf8();
                }
                Some(':') if rest.ends_with("::") => start -= 2,
                _ => break,
            }
        }
        // An escape before it is no part of it (`\nSome(` in JSON text).
        if call[..start].ends_with('\\') && call[start..].starts_with(['n', 'r', 't']) {
            start += 1;
        }
        let named = start < call.len();
        let start = call[..start].strip_suffix("[]").map_or(start, str::len);
        named && !LITERAL_RE.is_match(&text[start..])
    });
    Some((literal_at(text, quote)?, marker || call))
}

/// The ranges of `text` to cover with a marker, in order and apart. `source` is
/// the text that the passes made `text` from. With `schemes`, a credential after a
/// scheme too, once there is no other value, so that its marker takes no name one
/// is read behind; not in lines that are joined later, which can show one.
pub(super) fn uncovered_values(text: &str, source: &Source, schemes: bool) -> Vec<Range<usize>> {
    let mut spans = declared_values(text, source, false);
    spans.extend(cut_values(text));
    if spans.is_empty() && schemes {
        spans = declared_values(text, source, true);
    }
    merged(spans)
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
/// quoted one ends where an assignment's value does, also on a later line. A
/// quote nothing closes is covered too: it would take in the next line once they
/// are joined.
fn slashed_value(text: &str, marker: usize, start: usize) -> Range<usize> {
    let before = &text[..marker];
    let name = before.trim_end_matches(is_assignment_syntax);
    // No value ends in whitespace.
    let trimmed = |end: usize| text[..end].trim_end().len();
    let quoted = before.chars().next_back().filter(|quote| is_quote(*quote));
    let value = if quoted.is_none() && ends_with_guard_word(name, &AUTHORIZATION_WORD_RE) {
        marker..trimmed(authorization_value_end(text, start))
    } else if let Some(quote) = quoted {
        let own = escapes(&before[..marker - 1]);
        let later = || continued_quote(text, start, quote as u8, own == 1);
        match quote_outside(text, start, quote, own).or_else(|| (own < 2).then(later).flatten()) {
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

/// Where the values of secrets declared with a string type or as a subscript
/// start in `scan`: at their quotes.
pub(super) fn declared_starts(scan: &str) -> impl Iterator<Item = usize> + '_ {
    let typed = STRING_TYPE_RE.find_iter(scan).filter_map(|found| {
        let name = &scan[..=found.start()];
        ends_with_guard_word(name, &SECRET_KEY_WORD_RE).then(|| found.end() - 1)
    });
    let subscript = SUBSCRIPT_RE.find_iter(scan).filter_map(|found| {
        let name = found.as_str().split(is_quote).nth(1)?;
        ends_with_guard_word(name, &SECRET_KEY_WORD_RE).then(|| found.end() - 1)
    });
    typed.chain(subscript)
}

/// The values of secrets declared with a type.
fn declared_values(text: &str, source: &Source, schemes: bool) -> Vec<Range<usize>> {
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
        .flat_map(|(at, _)| values_after_marker(scan, at, source).into_iter().flatten())
        .collect();
    values.extend(declared_starts(scan));
    // With `schemes`, the credentials after a scheme instead, each to its end: on its
    // line in the text the passes read, or where the scheme still shows, also on
    // the next line.
    let mut values: Vec<Range<usize>> = if schemes {
        let known = [source.credentials(), &credentials(scan, true)];
        let markers = scan.match_indices(REDACTED_SECRET);
        markers
            .filter_map(|(at, _)| credential_after(scan, at, &known))
            .collect()
    } else {
        values.into_iter().map(|value| value..scan.len()).collect()
    };
    if values.is_empty() {
        return Vec::new();
    }
    values.sort_unstable_by_key(|value| value.start);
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
        let next = urls.partition_point(|url| url.end <= value.start);
        let url = urls.get(next).map_or(value.end, |url| url.start);
        let end = url.min(value.end);
        if value.start < read_to || end <= value.start {
            continue;
        }
        if let Some(span) = readable_value(&scan[..end], value.start) {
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

/// `spans` in order, with those that touch as one.
pub(super) fn merged(mut spans: Vec<Range<usize>>) -> Vec<Range<usize>> {
    spans.sort_unstable_by_key(|span| span.start);
    spans.dedup_by(|next, span| {
        let touch = next.start <= span.end;
        if touch {
            span.end = span.end.max(next.end);
        }
        touch
    });
    spans
}

/// Where values start behind the marker at `at`, after a secret's name, of which
/// the marker took what stands before them: a type and its `=` after a colon
/// (`password: str = "x"`), the `=` of a `:=`, or a prefix or a call that only
/// holds a literal (`b"x"`, `SecretStr("x")`), which `source` tells. After a
/// colon, a quote directly behind the marker can open the value, or stand in the
/// rest of the type (`Literal['a'] = "x"`), unless another call stands before it.
fn values_after_marker(text: &str, at: usize, source: &Source) -> [Option<usize>; 2] {
    let before = &text[..at];
    let quoted = before.strip_suffix(is_quote);
    let mut rest = at + REDACTED_SECRET.len();
    let Some(typed) = quoted.unwrap_or(before).trim_end().strip_suffix(':') else {
        if quoted.is_some() || secret_name(before).is_none() {
            return [None; 2];
        }
        // Of Go's `[]byte("x")` the marker took the `[`.
        let literal = text[rest..].strip_prefix("]byte(").unwrap_or(&text[rest..]);
        // A literal before a `]`, `:` or `=` is a subscript's, an object's or an
        // assignment's key.
        let value = behind_literal(literal)
            .filter(|after| !after.starts_with([']', ':', '=']))
            .filter(|after| source.wraps(&literal[1..literal.len() - after.len() - 1]))
            .map(|_| text.len() - literal.len());
        return [value, None];
    };
    let name = typed.trim_end();
    let name = name.strip_suffix(is_quote).unwrap_or(name);
    if !ends_with_guard_word(name, &SECRET_KEY_WORD_RE) {
        return [None; 2];
    }
    if let Some(quoted) = quoted {
        if !text[rest..].starts_with(&before[quoted.len()..]) {
            return [None; 2];
        }
        rest += 1;
    }
    let literal = behind_literal(&text[rest..])
        .filter(|after| {
            let literal = &text[rest + 1..text.len() - after.len() - 1];
            quoted.is_none() && !source.follows_other_call(literal)
        })
        .map(|_| rest);
    let declared = match type_end(&text[rest..]) {
        Some(end) => Some(rest + end)
            .filter(|equals| !text[*equals..].starts_with(['=', '~', '>']))
            .map(|equals| equals + gap(&text[equals..])),
        // `password :=`: a blank before the colon, none after it, and the value
        // on the same line.
        None if typed.ends_with(char::is_whitespace) && before.ends_with(':') => {
            let value = text.len() - text[rest..].trim_start_matches([' ', '\t']).len();
            let is_value = |text| literal_start(text).is_some() || is_last_word(text);
            (value > rest && is_value(&text[value..])).then_some(value)
        }
        None => None,
    };
    [literal, declared]
}

/// The credential behind the marker at `at`, which took its scheme, or a blank
/// before it, for the value of a secret's name (`X-Token: Bearer x`), with its
/// quotes, if one of `known` has it after that name. Not one with a quoted string
/// directly after it (`x"y"`, `"x""y"`), before which the marker of an unquoted one
/// would read as a prefix.
fn credential_after(text: &str, at: usize, known: &[&HashSet<String>]) -> Option<Range<usize>> {
    let rest = &text[at + REDACTED_SECRET.len()..];
    let word = &rest[GAP_RE.find(rest).map_or(0, |gap| gap.end())..];
    let name = credential_name(&text[..at]).filter(|_| word.len() < rest.len())?;
    let credential = credential_at(word)?;
    let key = format!("{name} {credential}");
    let found = known.iter().any(|keys| keys.contains(&key));
    let start = text.len() - word.len();
    let quoted = usize::from(unquoted_length(word) == 0);
    let end = start + 2 * quoted + credential.len();
    (found && behind_literal(&text[end..]).is_none()).then_some(start..end)
}

/// Each secret's name in `text` with a scheme after it and the credential behind,
/// as one key; on the scheme's line, unless `across_lines`.
fn credentials(text: &str, across_lines: bool) -> HashSet<String> {
    let credentials = SCHEME_RE.find_iter(text).filter_map(|scheme| {
        #[cfg(test)]
        SCHEMES_READ.with(|read| read.set(read.get() + 1));
        let name = credential_name(&text[..scheme.start()])?;
        let on_line = across_lines || !scheme.as_str().contains(['\r', '\n']);
        let credential = credential_at(&text[scheme.end()..]).filter(|_| on_line)?;
        Some(format!("{name} {credential}"))
    });
    credentials.collect()
}

// The schemes `credentials` read on this thread, for tests.
#[cfg(test)]
thread_local! {
    pub(super) static SCHEMES_READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The secret's name that ends `text` before what can stand between a name and its
/// value, as far as it is read for one.
fn secret_name(text: &str) -> Option<&str> {
    let name = text.trim_end_matches(is_assignment_syntax);
    let start = name.trim_end_matches(|c: char| c.is_alphanumeric() || "_.-".contains(c));
    ends_with_guard_word(name, &SECRET_KEY_WORD_RE).then(|| &name[start.len()..])
}

/// The secret's name that ends `text` before a credential, which a scheme's word is
/// not: a run of them (`Bearer Bearer …`) would make each one's credential the next.
fn credential_name(text: &str) -> Option<&str> {
    secret_name(text).filter(|name| !SCHEME_WORD_RE.is_match(name))
}

/// The credential that starts `text`: an unquoted value, up to a pipe or a
/// redirection too (`x|nc …`), or a quoted literal.
fn credential_at(text: &str) -> Option<&str> {
    let value = &text[..unquoted_length(text)];
    let length = value.find(['|', '<', '>']).unwrap_or(value.len());
    (length > 0)
        .then(|| &text[..length])
        .or_else(|| literal_at(text, 0))
}

/// What base64 and text after a closing quote can start with (`"a"+b`, `"a".x`).
const AFTER_QUOTE: [char; 3] = ['+', '/', '.'];

/// What follows a quoted value that starts `text`, directly behind a marker that
/// took what stands before it (`password:str="x"`, `b"x"`). Nothing else shows
/// that it did, so neither a quote that ends a value counts, nor one in prose
/// (`Bob's`). One that starts with [`AFTER_QUOTE`] counts, but not a `.` that ends
/// a sentence. A literal runs over lines only to the quote that closes an
/// assignment's value there ([`value_closing_quote`]).
fn behind_literal(text: &str) -> Option<&str> {
    let quote = text.chars().next().filter(|quote| is_quote(*quote))?;
    let (value, after) = text[1..].split_once(quote)?;
    let ends_a_value = |next: char| next.is_whitespace() || ",;:)]}&|<>=\\\"'`".contains(next);
    let closes_later =
        || value_closing_quote(text, 1, quote as u8) == Some(text.len() - after.len() - 1);
    let lines = !value.contains(['\r', '\n']) || closes_later();
    let other_text = |c: char| quote == '\'' && c.is_whitespace() && !matches!(c, '\r' | '\n');
    let ends_a_sentence = |next: char| next == '.' || ends_a_value(next);
    let sentence = value.starts_with('.') && value[1..].chars().next().is_none_or(ends_a_sentence);
    let starts = !sentence && value.chars().next().is_some_and(|next| !ends_a_value(next));
    (starts && lines && !value.contains(other_text)).then_some(after)
}

/// The offset of the quote that opens a literal at the start of `text`, also
/// behind a prefix or in a call, or behind the marker that took one, closed
/// or not.
pub(super) fn literal_quote(text: &str) -> usize {
    match text.strip_prefix(REDACTED_SECRET) {
        Some(rest) if rest.starts_with(['"', '\'']) => REDACTED_SECRET.len(),
        _ => LITERAL_RE.find(text).map_or(0, |found| found.end() - 1),
    }
}

/// The offset of the quote of a literal that starts `text`, also one behind a
/// prefix or as a call's first argument. Behind these the quote has to open a
/// literal, and not close an outer one (`2",`).
fn literal_start(text: &str) -> Option<usize> {
    if text.starts_with(['"', '\'', '`']) {
        return Some(0);
    }
    let quote = LITERAL_RE.find(text)?.end() - 1;
    behind_literal(&text[quote..]).map(|_| quote)
}

/// Whether `text` starts with the last word of its line, which holds no
/// expression: no blank or bracket in it, and only blanks after it. In JSON text
/// an escape can end the line.
fn is_last_word(text: &str) -> bool {
    let ends_line = |rest: &str| {
        rest.is_empty()
            || [r"\n", r"\r", "\n", "\r"]
                .iter()
                .any(|end| rest.starts_with(end))
    };
    let end = text
        .char_indices()
        .find(|(at, next)| {
            next.is_whitespace() || "()[]{}".contains(*next) || ends_line(&text[*at..])
        })
        .map_or(text.len(), |(at, _)| at);
    end > 0 && ends_line(text[end..].trim_start_matches([' ', '\t']))
}

/// The offset after the `=` that ends a type, of which `rest` is what stands
/// behind the marker: nothing, the other members of a union, or all up to a
/// bracket whose opening one the marker covers.
pub(super) fn type_end(rest: &str) -> Option<usize> {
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
    // Of a literal in a call or behind a prefix only the literal is the value. A
    // prefix before one of `AFTER_QUOTE` stays covered, as it was, with the quotes.
    let start = literal_start(&text[value..]).unwrap_or(0);
    let prefix = (start > 0 && text[value + start + 1..].starts_with(AFTER_QUOTE)).then_some(value);
    let value = value + start;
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
        return Some(prefix.unwrap_or(value)..text[..end].trim_end().len());
    }
    Some(prefix.map_or(inner..closing, |prefix| prefix..closing + quote.len()))
}

/// The offset of the `quote` that closes a value whose text starts at `inner`, with
/// its first character that is no blank at `first`. One of three characters can
/// close it on any line, one character as an assignment's value closes
/// ([`value_closing_quote`]).
fn closing_quote(text: &str, inner: usize, first: usize, quote: &str) -> Option<usize> {
    if quote.len() == 1 {
        return value_closing_quote(text, first, quote.as_bytes()[0]);
    }
    text[first..]
        .match_indices(quote)
        .map(|(at, _)| first + at)
        .find(|at| *at == inner || !text[..*at].ends_with('\\'))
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
