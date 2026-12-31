//! The values of secrets that only a neighbour names, which the passes of
//! [`super::run_passes`] do not read as assignments:
//!
//! - the item after a flag in a list: `["--password", "x"]`, also a YAML one;
//! - the `value` of an object, a call or a tag with a `name` or `key`, in either order:
//!   `{"name": "DB_PASSWORD", "value": "x"}`, also with a line for each in YAML;
//! - the strings after the first in a list that a secret's name holds:
//!   `{"token": ["x", "y"]}`, also one more inside, or the `value` of an object there;
//! - the value of a secret's name in JSON text inside more strings than the passes
//!   decode (`\\\"password\\\":\\\"x\\\"`), and there also one whose quote the
//!   passes read as a value of its own.
//!
//! This is the last step of every path. It starts from the finished text of all the
//! others and only puts markers into it, so nothing that they hide shows here. A full
//! transcript is read once, so its markers are all there is to do ([`mask_all`]).
//! Other text has a size, and the others read it again. Each value is masked there
//! ([`mask_neighbours`]) unless they would then hide something beside it, since a
//! marker is longer than its value or joins two words. That is asked of each value,
//! so one that stays readable takes no marker from another.
//!
//! It covers the value alone: not a URL in it, and never what follows it. Of a value
//! without quotes, one that no quote closes, or one that has blanks and reads as a
//! command ([`is_one_item`]), only the first word is covered, so that quotes built to
//! be read the wrong way round hide no command between them. Where blanks or signs
//! come first, this is the first word behind them.
//!
//! Evidence joins the lines of a text, and an excerpt is cut out of it. What the lines
//! told is therefore found first ([`Neighbours::values`]) and covered in the finished
//! text.
//!
//! The work is linear in the text: it is split into tokens in one pass, and three
//! more link the members of its objects and give each value the name that is nearest
//! to it ([`Tokens::objects`]), so each value is read once.

use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::{Bound, Range};

use super::cookies::{Cookies, cookies};
use super::curl_passwords::CurlPasswords;
use super::declared_values::{is_quote, merged, shows};
use super::escaped_names::EscapedNames;
use super::nested_quotes::{NestedQuotes, nested_values};
use super::{
    EvidenceExcerpt, KeySuffixes, REDACTED_SECRET, REPLACEMENT_MARKERS, TRUNCATED_SUFFIX,
    floor_char_boundary, is_key_byte,
};

/// The deepest string inside strings that is read: a quote at depth `n` has
/// `2^n - 1` backslashes. A command in five nested shells in a log of JSON text
/// inside JSON text is at 7.
pub(super) const MAX_DEPTH: usize = 8;
/// The first depth whose quoted names the passes do not decode.
const FIRST_UNREAD_DEPTH: usize = 2;
/// The backslashes the passes leave of a deeper quote whose first ones they took for
/// a value: those they decode as a quote.
const SPLIT_QUOTE_SLASHES: usize = (1 << FIRST_UNREAD_DEPTH) - 1;
/// How far outside a text cut out of another the name of its value is sought.
const MAX_NAME_DISTANCE_BYTES: usize = 128 * 1024;
/// The most read of a string that no quote closes.
const MAX_OPEN_BYTES: usize = 4096;
/// The most values that one with markers in it is compared with.
pub(super) const MAX_VALUES_READ: usize = 4096;
/// The readings of a text before it is left as the other steps made it.
const MAX_ROUNDS: usize = 4;
/// The marker of a value where [`REDACTED_SECRET`] has no room.
const SHORT_MARKER: &str = "[redacted]";
/// What stands for a password of a `curl`, or a value in nested quotes, where that has no
/// room either.
const STARS: &str = "***";
/// What a value without quotes says when it is none.
const LITERALS: [&str; 5] = ["null", "true", "false", "none", "undefined"];

/// What a text was before the passes, with what stood around it.
pub(super) struct Neighbours<'a> {
    text: &'a str,
    told: OnceCell<Told>,
    /// Those of its lines, once [`Self::values`] read them.
    of_lines: OnceCell<Told>,
    escaped: OnceCell<(EscapedNames, Cookies, CurlPasswords, NestedQuotes)>,
}

/// The values that a neighbour names in a text, each run of whitespace as one blank.
pub(super) struct Told {
    values: BTreeSet<String>,
    /// The bytes of the longest.
    longest: usize,
}

impl<'a> Neighbours<'a> {
    pub(super) fn new(text: &'a str) -> Self {
        Self::around(text, 0..text.len())
    }

    /// Of the text at `range` in `text`.
    pub(super) fn around(text: &'a str, range: Range<usize>) -> Self {
        let start = range.start.saturating_sub(MAX_NAME_DISTANCE_BYTES);
        let start = floor_char_boundary(text, start);
        let end = floor_char_boundary(text, range.end + MAX_NAME_DISTANCE_BYTES);
        Self {
            text: &text[start..end],
            told: OnceCell::new(),
            of_lines: OnceCell::new(),
            escaped: OnceCell::new(),
        }
    }

    /// The ranges to cover in `lines`, which the passes made of the text before its
    /// lines were joined or cut.
    pub(super) fn values(&self, lines: &str) -> Vec<Range<usize>> {
        let mut values = Tokens::new(lines).values(Some(self));
        values.extend(self.behind_escapes().2.values(lines));
        values.extend(self.behind_escapes().3.values(lines));
        let values = beside_urls(lines, values);
        self.of_lines.get_or_init(|| Told::of(lines, &values));
        values
    }

    /// Those of `values`, of the lines and carried into `text` since, that hold nothing
    /// beside their value: where nothing tells what became of the end of one, it is
    /// taken to reach up to what follows.
    pub(super) fn carried(&self, text: &str, mut values: Vec<Range<usize>>) -> Vec<Range<usize>> {
        let of_lines = self.of_lines.get();
        values.retain(|value| of_lines.is_some_and(|told| told.has_all_of(&text[value.clone()])));
        values
    }

    fn behind_escapes(&self) -> &(EscapedNames, Cookies, CurlPasswords, NestedQuotes) {
        self.escaped.get_or_init(|| {
            (
                EscapedNames::of(self.text),
                Cookies::of(self.text),
                CurlPasswords::of(self.text),
                NestedQuotes::of(self.text),
            )
        })
    }

    /// The ranges to cover in the finished `text` of cookies and of the passwords of a
    /// `curl`, those in nested quotes, and those whose names stood behind an escape.
    fn escaped(&self, text: &str) -> Vec<Range<usize>> {
        let (names, cookies, passwords, nested) = self.behind_escapes();
        let mut found = beside_urls(text, names.values(text));
        found.extend(beside_urls(text, nested.values(text)));
        found.extend(whole(text, cookies.values(text)));
        found.extend(whole(text, passwords.values(text)));
        merged(found)
    }

    fn told(&self) -> &Told {
        self.told
            .get_or_init(|| Told::of(self.text, &Tokens::new(self.text).values(None)))
    }
}

impl Told {
    pub(super) fn of(text: &str, values: &[Range<usize>]) -> Self {
        let values: BTreeSet<_> = values
            .iter()
            .map(|value| blanks(&text[value.clone()]))
            .collect();
        let longest = values.iter().map(String::len).max().unwrap_or(0);
        Self { values, longest }
    }

    /// Whether one of them holds each part of `value` between its markers, in order.
    pub(super) fn has_all_of(&self, value: &str) -> bool {
        let value = blanks(value);
        let parts: Vec<_> = beside_all_markers(&value).map(str::trim).collect();
        self.values.iter().any(|told| {
            let mut rest = told.as_str();
            parts.iter().all(|part| {
                let found = rest.split_once(part);
                found.inspect(|(_, after)| rest = after).is_some()
            })
        })
    }

    /// [`Self::has_all_of`] for one of many values. `None` where there are too many to
    /// compare each with all.
    pub(super) fn has_all_of_few(&self, value: &str) -> Option<bool> {
        if self.values.len() > MAX_VALUES_READ {
            return None;
        }
        #[cfg(test)]
        VALUES_COMPARED.with(|read| read.set(read.get() + self.values.len()));
        Some(self.has_all_of(value))
    }

    /// Whether `value`, in which the passes can have put markers, is one of them.
    fn holds(&self, value: &str) -> bool {
        let value = blanks(value);
        if self.values.contains(&value) {
            return true;
        }
        let mut markers = markers(&value);
        let Some(first) = markers.next() else {
            return false;
        };
        let last = markers.last().unwrap_or_else(|| first.clone());
        let (start, end) = (&value[..first.start], &value[last.end..]);
        // One that is not found in so many is taken for one of them.
        self.from(start).enumerate().any(|(read, told)| {
            read == MAX_VALUES_READ || told.len() > start.len() + end.len() && told.ends_with(end)
        })
    }

    /// Whether one of them starts with `value`, which was cut off.
    pub(super) fn holds_start(&self, value: &str) -> bool {
        self.from(&blanks(value)).next().is_some()
    }

    fn from<'a>(&'a self, start: &'a str) -> impl Iterator<Item = &'a String> {
        self.values
            .range::<str, _>((Bound::Included(start), Bound::Unbounded))
            .take_while(move |told| told.starts_with(start))
    }
}

// The values that `Told::has_all_of_few` compared on this thread, for tests.
#[cfg(test)]
thread_local! {
    pub(super) static VALUES_COMPARED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The markers in `text`, in one pass.
pub(super) fn markers(text: &str) -> impl Iterator<Item = Range<usize>> + '_ {
    let mut read_to = 0;
    text.match_indices(['[', '<']).filter_map(move |(at, _)| {
        let marker = marker_at(text, at).filter(|_| at >= read_to)?;
        read_to = at + marker;
        Some(at..read_to)
    })
}

/// The length of the marker at `at`, if there is one.
pub(super) fn marker_at(text: &str, at: usize) -> Option<usize> {
    let mut markers = REPLACEMENT_MARKERS.iter();
    let marker = markers.find(|marker| text[at..].starts_with(**marker));
    marker.map(|marker| marker.len())
}

fn blanks(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The ranges of `text` with the values that only a neighbour names, also where one
/// is repeated, in order. `None` once `goes_on` says no.
pub(super) fn named_values(text: &str, goes_on: &dyn Fn() -> bool) -> Option<Vec<Range<usize>>> {
    let tokens = Tokens::new(text);
    if !goes_on() {
        return None;
    }
    let mut found = tokens.values(None);
    let source = Neighbours::new(text);
    if !source
        .told
        .get_or_init(|| Told::of(text, &found))
        .values
        .is_empty()
    {
        if !goes_on() {
            return None;
        }
        found.extend(tokens.values(Some(&source)));
    }
    goes_on().then(|| {
        let mut found = beside_urls(text, found);
        found.extend(whole(text, cookies(text)));
        found.extend(beside_urls(text, nested_values(text)));
        merged(found)
    })
}

/// `end`, the finished text of every other step for a full transcript, with a marker
/// over each value that only a neighbour names. `source` is what it was made of.
pub(super) fn mask_all(mut end: String, source: &Neighbours) -> String {
    // A marker can be the name of another value.
    for _ in 0..MAX_ROUNDS {
        let mut spans = values_in(&end, Vec::new(), source);
        spans.extend(source.escaped(&end));
        let spans = merged(spans);
        if spans.is_empty() {
            break;
        }
        let markers: Vec<_> = spans.into_iter().map(|s| (s, REDACTED_SECRET)).collect();
        end = put(&end, &markers);
    }
    end
}

/// The ranges of `text` to cover, in their order: `told`, those that `source` tells,
/// and those that whoever reads the text later finds, with only that to go by.
fn values_in(text: &str, mut told: Vec<Range<usize>>, source: &Neighbours) -> Vec<Range<usize>> {
    let tokens = Tokens::new(text);
    // What is left of one behind a marker can be the signs after it.
    told.retain(|value| shows(&text[value.clone()], char::is_alphanumeric));
    told.extend(tokens.values(Some(source)));
    told.extend(tokens.values(Some(&Neighbours::new(text))));
    beside_urls(text, told)
}

/// `end`, the finished text of every other step, with a marker over each value that
/// only a neighbour names. `told` are those that its lines told. `source` is what the
/// text was made of. `again` is all of the other steps for such a text that was cut
/// or not, and whether it is now, and `fit` brings a text back to its size.
pub(super) fn mask_neighbours(
    end: EvidenceExcerpt,
    mut told: Vec<Range<usize>>,
    source: &Neighbours,
    again: impl Fn(&str, bool) -> (String, bool),
    fit: impl Fn(&mut EvidenceExcerpt),
) -> EvidenceExcerpt {
    let mask = |end: &EvidenceExcerpt, spans: Vec<Range<usize>>| {
        let marking = Marking {
            end,
            left: OnceCell::new(),
            again: &again,
            fit: &fit,
        };
        let masked = (!spans.is_empty()).then(|| marking.all(spans))?;
        (masked.text != end.text).then_some(masked)
    };
    let mut found = end;
    for _ in 0..MAX_ROUNDS {
        // Those that a name still tells come first: a full text has room for few.
        let named = values_in(&found.text, std::mem::take(&mut told), source);
        let masked = mask(&found, named).or_else(|| mask(&found, source.escaped(&found.text)));
        let Some(masked) = masked else { break };
        found = masked;
    }
    // A password of a `curl` and a value in nested quotes are masked in a full text too,
    // where no marker has room.
    let (_, _, passwords, nested) = source.behind_escapes();
    let mut left = whole(&found.text, passwords.values(&found.text));
    left.extend(beside_urls(&found.text, nested.values(&found.text)));
    let left = merged(left);
    if !left.is_empty() {
        let marking = Marking {
            end: &found,
            left: OnceCell::new(),
            again: &again,
            fit: &fit,
        };
        let stars = |span: &Range<usize>| {
            let stars = &STARS[..span.len().min(STARS.len())];
            vec![(span.clone(), stars)]
        };
        let mut masked = found.clone();
        marking.add(&left, &stars, &mut Vec::new(), &mut masked);
        found = masked;
    }
    found
}

/// The values of a text that are masked together.
struct Marking<'a, A, F> {
    /// The text without their markers.
    end: &'a EvidenceExcerpt,
    /// The words that the other steps leave of it, if they hide some themselves when
    /// they read it again.
    left: OnceCell<Option<Words>>,
    again: A,
    fit: F,
}

type Marker = (Range<usize>, &'static str);
/// The words of a text, and how often each stands there.
type Words = BTreeMap<String, usize>;

impl<A, F> Marking<'_, A, F>
where
    A: Fn(&str, bool) -> (String, bool),
    F: Fn(&mut EvidenceExcerpt),
{
    /// The text with a marker over each of `spans` that can have one.
    fn all(&self, spans: Vec<Range<usize>>) -> EvidenceExcerpt {
        let wide: Vec<_> = spans.iter().map(|s| (s.clone(), REDACTED_SECRET)).collect();
        if let Some(masked) = self.marked(&wide) {
            return masked;
        }
        // Those that make the text no longer come first.
        let short = |span: &Range<usize>| span.len() < SHORT_MARKER.len();
        let (short, long): (Vec<_>, Vec<_>) = spans.into_iter().partition(short);
        let mut kept = Vec::new();
        let mut masked = self.end.clone();
        let markers = |span: &Range<usize>| self.short_markers(span);
        self.add(&long, &markers, &mut kept, &mut masked);
        self.add(&short, &markers, &mut kept, &mut masked);
        masked
    }

    /// Add to `kept` what `over` puts on each of `spans` that can have it, and make `masked` the text
    /// with those. Half of them at a time, so that a few that cannot cost little. All of
    /// this is of a text of at most [`super::MAX_INPUT_BYTES`].
    fn add(
        &self,
        spans: &[Range<usize>],
        over: &dyn Fn(&Range<usize>) -> Vec<Marker>,
        kept: &mut Vec<Marker>,
        masked: &mut EvidenceExcerpt,
    ) {
        if spans.is_empty() {
            return;
        }
        let mut markers = kept.clone();
        markers.extend(spans.iter().flat_map(over));
        markers.sort_unstable_by_key(|(span, _)| span.start);
        if let Some(text) = self.marked(&markers) {
            (*kept, *masked) = (markers, text);
        } else if spans.len() > 1 {
            let (first, second) = spans.split_at(spans.len() / 2);
            self.add(first, over, kept, masked);
            self.add(second, over, kept, masked);
        }
    }

    /// [`SHORT_MARKER`] over `span`, and where there is room for two, a blank of it
    /// between them: then the words around it are not one.
    fn short_markers(&self, span: &Range<usize>) -> Vec<Marker> {
        let value = &self.end.text[span.clone()];
        let after = self.end.text[span.end..].trim_start();
        if after == TRUNCATED_SUFFIX && span.len() < SHORT_MARKER.len() {
            // The end of a cut text, whose mark does for it.
            return vec![(span.clone(), "")];
        }
        let first = value.find(char::is_whitespace).unwrap_or(value.len());
        let rest = span.end - value[first..].trim_start().len();
        if rest == span.end || span.len() <= SHORT_MARKER.len() * 2 {
            return vec![(span.clone(), SHORT_MARKER)];
        }
        vec![
            (span.start..span.start + first, SHORT_MARKER),
            (rest..span.end, SHORT_MARKER),
        ]
    }

    /// The text with `markers`, as the other steps leave it, where that hides nothing
    /// beside them. Where those do not leave the text without them as it is either, it
    /// is not read, and only what they would hide more counts.
    fn marked(&self, markers: &[Marker]) -> Option<EvidenceExcerpt> {
        let text = put(&self.end.text, markers);
        let mut found = self.end.clone();
        found.change(text.clone());
        (self.fit)(&mut found);
        if found.text != text {
            return None;
        }
        let unread = found.clone();
        let was_cut = found.elided_after;
        for _ in 0..=MAX_ROUNDS {
            let (text, cut) = (self.again)(&found.text, was_cut);
            if cut && !was_cut {
                break;
            }
            if text == found.text {
                let mut left = shown(&text);
                if shown(&unread.text).all(|one| left.any(|other| other == one)) {
                    return Some(found);
                }
                break;
            }
            found.change(text);
        }
        let left = self.left.get_or_init(|| {
            let (again, _) = (self.again)(&self.end.text, was_cut);
            (again != self.end.text).then(|| words([again.as_str()]))
        });
        if let Some(left) = left {
            let (again, _) = (self.again)(&text, was_cut);
            let values = markers.iter().map(|(span, _)| &self.end.text[span.clone()]);
            let now = words(values.chain([again.as_str()]));
            let hidden = left.iter().map(|(word, count)| {
                let kept = now.get(word).copied().unwrap_or(0);
                word.len() * count.saturating_sub(kept)
            });
            let hidden: usize = hidden.sum();
            // Those steps change the length too, so a cut to the size can come earlier.
            let grown = text.len().saturating_sub(self.end.text.len());
            let cut = again.ends_with(TRUNCATED_SUFFIX);
            if hidden == 0 || cut && hidden <= grown + REDACTED_SECRET.len() {
                return Some(unread);
            }
        }
        None
    }
}

fn words<'a>(texts: impl IntoIterator<Item = &'a str>) -> Words {
    let mut words = Words::new();
    for word in texts.into_iter().flat_map(beside_all_markers) {
        for word in word.split(|c: char| !c.is_alphanumeric()) {
            *words.entry(word.to_owned()).or_default() += 1;
        }
    }
    words.remove("");
    words
}

/// `text` with each marker over its range, and over a marker right after it: one does
/// for a value whose rest already has one.
fn put(text: &str, markers: &[(Range<usize>, &str)]) -> String {
    let mut marked = String::with_capacity(text.len());
    let mut read_to = 0;
    for (span, marker) in markers {
        marked.push_str(&text[read_to..span.start]);
        marked.push_str(marker);
        let rest = &text[span.end..];
        let mut own = [REDACTED_SECRET, SHORT_MARKER].into_iter();
        let next = own.find(|own| rest.starts_with(own));
        read_to = span.end + next.map_or(0, str::len);
    }
    marked + &text[read_to..]
}

/// The characters of `text` without its markers and blanks.
fn shown(text: &str) -> impl Iterator<Item = char> {
    let parts = beside_all_markers(text).flat_map(str::chars);
    parts.filter(|c| !c.is_whitespace())
}

/// The parts of `text` between its markers.
pub(super) fn beside_all_markers(text: &str) -> impl Iterator<Item = &str> {
    let mut read_to = 0;
    let markers = markers(text).chain(std::iter::once(text.len()..text.len()));
    markers.map(move |marker| {
        let part = &text[read_to..marker.start];
        read_to = marker.end;
        // A cut can go through a marker (`[reda[truncated]`).
        let last = part.rfind(['[', '<']).unwrap_or(part.len());
        let is_split = text[marker].starts_with(TRUNCATED_SUFFIX)
            && REPLACEMENT_MARKERS
                .iter()
                .any(|own| own.starts_with(&part[last..]));
        if is_split { &part[..last] } else { part }
    })
}

/// `spans` of `text` in their order, none of which starts or ends inside a marker.
fn beside_markers(text: &str, spans: Vec<Range<usize>>) -> Vec<Range<usize>> {
    let mut spans = merged(spans);
    if spans.is_empty() {
        return spans;
    }
    let markers: Vec<_> = markers(text).collect();
    let around = |at: usize| {
        let next = markers.partition_point(|marker| marker.end <= at);
        markers.get(next).filter(|marker| marker.start < at)
    };
    for span in &mut spans {
        let start = around(span.start).map_or(span.start, |marker| marker.end);
        let end = around(span.end).map_or(span.end, |marker| marker.start);
        *span = start..end.max(start);
    }
    spans.retain(|span| !span.is_empty());
    spans
}

/// `spans` of `text` in their order, with the URLs in them: those of cookies.
fn whole(text: &str, spans: Vec<Range<usize>>) -> Vec<Range<usize>> {
    let mut spans = beside_markers(text, spans);
    spans.retain(|span| shows(&text[span.clone()], char::is_alphanumeric));
    spans
}

/// `spans` of `text` in their order, without the URLs with a scheme in them: the
/// passes leave these readable, without their credentials.
fn beside_urls(text: &str, spans: Vec<Range<usize>>) -> Vec<Range<usize>> {
    let mut found = Vec::new();
    for span in beside_markers(text, spans) {
        let mut push = |part: Range<usize>| {
            let shown = &text[part.clone()];
            if shows(shown, char::is_alphanumeric) {
                let start = part.end - shown.trim_start().len();
                found.push(start..start + shown.trim().len());
            }
        };
        let mut start = span.start;
        while let Some(at) = text[start..span.end].find("://") {
            let before = &text[start..start + at];
            let is_part = |b: &u8| b.is_ascii_alphanumeric() || b"+.-".contains(b);
            let scheme = before.bytes().rev().take_while(is_part).count();
            let scheme = &before[before.len() - scheme..];
            let scheme = scheme.trim_start_matches(|c: char| !c.is_ascii_alphabetic());
            if scheme.is_empty() {
                // No URL: all up to here is the value's.
                push(start..start + at);
            } else {
                push(start..start + at - scheme.len());
            }
            let url = &text[start + at..span.end];
            let ends = |c: char| c.is_whitespace() || "<>\"'\\".contains(c);
            start += at
                + if scheme.is_empty() {
                    3
                } else {
                    url.find(ends).unwrap_or(url.len())
                };
        }
        if start == span.start {
            // A value can be all signs.
            found.push(span);
        } else {
            push(start..span.end);
        }
    }
    found
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// A quote with the backslashes before it.
    Quote {
        slashes: usize,
        /// In how many strings the string it opens or closes stands.
        depth: usize,
        mark: u8,
    },
    /// Text without blanks, quotes and separators. A marker is part of one.
    Word,
    /// One separator.
    Mark(u8),
    /// A line break, also one written as an escape (`\n`).
    Break,
}

#[derive(Clone, Copy)]
struct Token {
    kind: Kind,
    start: usize,
    end: usize,
    /// For a quote, the index of the one that closes the string it opens, and of the
    /// one that opens the string it closes.
    close: Option<usize>,
    open: Option<usize>,
    /// For a quote, whether a string in the other quotes starts before the one it opens
    /// and does not reach past it: `'"a","'; b"`.
    crossed: bool,
    /// For a word, the token after the value it starts, and where that ends: `:`
    /// and `=` separate a name, but are part of a value (`a:b=c`).
    next: usize,
    value_end: usize,
    /// For a bracket that opens a list, an object or a call, the token after the one
    /// that closes it.
    past: Option<usize>,
    /// The first token from this one on that is no line break.
    past_breaks: usize,
}

/// A text split into tokens.
struct Tokens<'a> {
    text: &'a str,
    all: Vec<Token>,
    /// Where the text ends without the mark of a cut, and without the blanks before that.
    /// Many values can reach up to there.
    kept_end: usize,
    /// The blanks behind each marker, from its end.
    behind_markers: Vec<Range<usize>>,
}

/// What stands in value position.
#[derive(Clone)]
struct Item {
    /// The quote that opens it, for a string.
    quote: Option<usize>,
    /// What it holds: of a string that no quote closes, what follows its quote, up to
    /// [`MAX_OPEN_BYTES`] of it.
    content: Range<usize>,
    /// The token after it, unless nothing closes it.
    next: Option<usize>,
}

/// What the `name` or `key` of an object says of its value.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Name {
    Other,
    /// The passes put a marker over it.
    Masked,
    Secret,
}

/// What parts the members of an object.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    /// Commas, as in JSON and in a call.
    Commas,
    /// Line breaks, as in YAML.
    Lines,
    /// Blanks, as in a tag.
    Tag,
}

/// A name and its value.
struct Member {
    key: Range<usize>,
    /// The token its value starts with.
    value: usize,
}

/// What a member of an object knows of the others.
#[derive(Clone, Copy, Default)]
struct Place {
    /// The next member, and what parts the two.
    next: Option<(usize, Form)>,
    /// What parts it from the one before.
    behind: Option<Form>,
    /// Whether the object is a tag.
    in_tag: bool,
    /// Whether a marker is before it, or for a member before it. It can stand for the
    /// bracket of the object, and then a secret's name holds that.
    masked: bool,
    /// What the names before it say that no other value has, and whether in quotes:
    /// the one that says most.
    before: Option<(Name, bool)>,
    /// The same of the first name after it that can be a secret's.
    after: Option<(Name, bool)>,
}

impl<'a> Tokens<'a> {
    fn new(text: &'a str) -> Self {
        let bytes = text.as_bytes();
        let mut all: Vec<Token> = Vec::new();
        let mut push = |kind, start, end| {
            all.push(Token {
                kind,
                start,
                end,
                close: None,
                open: None,
                crossed: false,
                next: 0,
                value_end: end,
                past: None,
                past_breaks: 0,
            });
        };
        let (mut at, mut word) = (0, None);
        while at < bytes.len() {
            let start = at;
            let slashes = bytes[at..].iter().take_while(|b| **b == b'\\').count();
            let after = bytes.get(at + slashes);
            let kind = match bytes[at] {
                b'\\' => match after {
                    Some(mark @ (b'"' | b'\'')) => {
                        at += slashes;
                        Some(Kind::Quote {
                            slashes,
                            // The backslashes of the string's own text come before
                            // those of the quote, in pairs at the string's depth.
                            depth: (slashes + 1).trailing_zeros() as usize,
                            mark: *mark,
                        })
                    }
                    Some(b'n' | b'r') => {
                        at += slashes;
                        Some(Kind::Break)
                    }
                    Some(b't') if word.is_none() => {
                        at += slashes + 1;
                        continue;
                    }
                    _ => {
                        word.get_or_insert(start);
                        at += slashes;
                        continue;
                    }
                },
                mark @ (b'"' | b'\'') => Some(Kind::Quote {
                    slashes: 0,
                    depth: 0,
                    mark,
                }),
                b'\n' | b'\r' => Some(Kind::Break),
                b'[' | b'<' if marker_at(text, at).is_some() => {
                    word.get_or_insert(start);
                    at += marker_at(text, at).unwrap_or(1);
                    continue;
                }
                mark if b"{}[]()<>,;|&=:`".contains(&mark) => Some(Kind::Mark(mark)),
                _ => {
                    let next = text[at..].chars().next().expect("in the text");
                    if next.is_whitespace() {
                        if let Some(start) = word.take() {
                            push(Kind::Word, start, at);
                        }
                    } else {
                        word.get_or_insert(start);
                    }
                    at += next.len_utf8();
                    continue;
                }
            };
            if let Some(word) = word.take() {
                push(Kind::Word, word, start);
            }
            at += 1;
            push(kind.expect("a token of its own"), start, at);
        }
        if let Some(start) = word {
            push(Kind::Word, start, text.len());
        }
        let uncut = text.strip_suffix(TRUNCATED_SUFFIX).unwrap_or(text);
        let markers = text.match_indices(REDACTED_SECRET);
        let mut tokens = Self {
            text,
            all,
            kept_end: uncut.trim_end().len(),
            behind_markers: markers
                .map(|(at, marker)| {
                    let end = at + marker.len();
                    end..text.len() - text[end..].trim_start().len()
                })
                .collect(),
        };
        tokens.link();
        tokens
    }

    /// Find what each quote closes and where the value of each word ends.
    fn link(&mut self) {
        // The next quote of a kind at the same depth closes a string, unless one of
        // the strings around it ends first.
        let mut closes = [[None; MAX_DEPTH + 1]; 2];
        // Of each token, the one after the bracket that closes what it stands in, read from
        // that token on.
        let mut outside = vec![None; self.all.len() + 1];
        for index in (0..self.all.len()).rev() {
            let token = self.all[index];
            self.all[index].past_breaks = match token.kind {
                Kind::Break => self.past_breaks(index + 1),
                _ => index,
            };
            match token.kind {
                Kind::Quote { depth, mark, .. } if depth <= MAX_DEPTH => {
                    let closes = &mut closes[usize::from(mark == b'\'')];
                    let close = closes[depth].replace(index);
                    closes[depth + 1..].fill(None);
                    self.all[index].close = close;
                }
                Kind::Word | Kind::Mark(b':' | b'=') => {
                    let next = self.all.get(index + 1).filter(|next| {
                        next.start == token.end
                            && matches!(next.kind, Kind::Word | Kind::Mark(b':' | b'='))
                    });
                    let (next, value_end) =
                        next.map_or((index + 1, token.end), |next| (next.next, next.value_end));
                    self.all[index].next = next;
                    self.all[index].value_end = value_end;
                }
                Kind::Mark(b'{' | b'[' | b'(') => self.all[index].past = outside[index + 1],
                _ => {}
            }
            outside[index] = match token.kind {
                Kind::Mark(b'}' | b']' | b')') => Some(index + 1),
                Kind::Mark(b'{' | b'[' | b'(') => self.all[index].past.and_then(|at| outside[at]),
                Kind::Mark(_) | Kind::Break => outside[index + 1],
                _ => {
                    let next = self.item(index).and_then(|item| item.next);
                    next.and_then(|at| outside[at])
                }
            };
        }
        // Read from the start, every other quote of those opens a string.
        let mut last: [Option<usize>; 2] = [None; 2];
        for index in 0..self.all.len() {
            let token = self.all[index];
            let Kind::Quote { mark, .. } = token.kind else {
                continue;
            };
            let kind = usize::from(mark == b'\'');
            let other = last[1 - kind];
            if let Some(open) = token.open {
                // What starts in a string ends with it.
                last[1 - kind] = other.filter(|other| *other < open);
                continue;
            }
            self.all[index].crossed = other.is_some_and(|other| {
                let close = self.all[other].close;
                close.is_none_or(|close| close > index && token.close.is_none_or(|own| close < own))
            });
            if let Some(close) = token.close {
                self.all[close].open.get_or_insert(index);
            }
            // Not the one in `it's`.
            if !self.text[..token.start].ends_with(char::is_alphanumeric) {
                last[kind] = Some(index);
            }
        }
    }

    fn kind(&self, index: usize) -> Option<Kind> {
        self.all.get(index).map(|token| token.kind)
    }

    fn is_mark(&self, index: usize, marks: &[u8]) -> bool {
        matches!(self.kind(index), Some(Kind::Mark(mark)) if marks.contains(&mark))
    }

    /// The first token from `index` on that is no line break.
    fn past_breaks(&self, index: usize) -> usize {
        self.all.get(index).map_or(index, |token| token.past_breaks)
    }

    /// The item that starts with token `index`.
    fn item(&self, index: usize) -> Option<Item> {
        let token = self.all.get(index)?;
        match token.kind {
            Kind::Quote { slashes, depth, .. } => {
                if depth > MAX_DEPTH || slashes + 1 != 1 << depth {
                    return None;
                }
                let close = token.close.map(|close| &self.all[close]);
                // The backslashes of the text before the closing quote are its own.
                let end = close.map_or_else(
                    || floor_char_boundary(self.text, token.end + MAX_OPEN_BYTES),
                    |close| close.end - (1 << depth),
                );
                Some(Item {
                    quote: Some(index),
                    content: token.end..end.max(token.end),
                    next: token.close.map(|close| close + 1),
                })
            }
            Kind::Word => Some(Item {
                quote: None,
                content: token.start..token.value_end,
                next: Some(token.next),
            }),
            _ => None,
        }
    }

    /// What the closed string or the word at `index` holds, where it can be a name.
    fn name_text(&self, index: usize) -> Option<&'a str> {
        let item = self.item(index).filter(|item| item.next.is_some())?;
        Some(&self.text[item.content])
    }

    /// The member whose key starts with token `index`.
    fn member(&self, index: usize) -> Option<Member> {
        let token = self.all.get(index)?;
        let (key, separator) = match token.kind {
            Kind::Word => (token.start..token.end, index + 1),
            Kind::Quote { .. } => {
                let item = self.item(index)?;
                (item.content, item.next?)
            }
            _ => return None,
        };
        let is_key = !key.is_empty()
            && self.is_mark(separator, b":=")
            && !self.text[key.clone()].contains(['\n', '\r']);
        is_key.then_some(Member {
            key,
            value: separator + 1,
        })
    }

    /// The token after the value at `index`: a string, a word, or a list, an object
    /// or a call with all in it.
    fn past_value(&self, index: usize) -> Option<usize> {
        match self.kind(index)? {
            Kind::Mark(b'{' | b'[' | b'(') => self.all[index].past,
            _ => self.item(index)?.next,
        }
    }

    /// Whether what follows an item, from token `next` on, is more of its list or
    /// object.
    fn in_collection(&self, next: usize) -> bool {
        self.is_mark(self.past_breaks(next), b",]})")
    }

    /// Whether the item before token `next` ends its line: at a break, a comment, or
    /// the quote that closes a string around it.
    fn ends_line(&self, next: usize) -> bool {
        match self.all.get(next) {
            None => true,
            Some(token) => match token.kind {
                Kind::Break => true,
                Kind::Word => {
                    let rest = &self.text[token.start..];
                    rest.starts_with('#') || rest == TRUNCATED_SUFFIX
                }
                Kind::Quote { .. } => self.closes_around(token),
                Kind::Mark(_) => false,
            },
        }
    }

    /// The first word of the value without quotes at token `index`, on the line of its
    /// name or its `-`: up to a blank, a break, or a quote that closes the string
    /// around it. None where it is longer than `most` bytes.
    fn first_word(&self, index: usize, most: usize) -> Option<Range<usize>> {
        let first = self.all.get(index)?;
        // What YAML starts no such value with.
        let starts = match first.kind {
            Kind::Word => !self.text[first.start..].starts_with('#'),
            Kind::Mark(mark) => !b"{}[](),&|>`".contains(&mark),
            Kind::Quote { .. } | Kind::Break => false,
        };
        if !starts {
            return None;
        }
        let mut end = first.end;
        for token in &self.all[index + 1..] {
            let ends = match token.kind {
                Kind::Break => true,
                Kind::Quote { .. } => self.closes_around(token),
                Kind::Word | Kind::Mark(_) => false,
            };
            if token.start != end || ends {
                break;
            }
            end = token.end;
            if end - first.start > most {
                return None;
            }
        }
        let text = &self.text[first.start..end];
        let text = text.strip_suffix(TRUNCATED_SUFFIX).unwrap_or(text);
        let shows = !is_literal(text) && !starts_url(text) && shows(text, char::is_alphanumeric);
        shows.then(|| first.start..first.start + text.len())
    }

    /// Whether `quote`, behind a word, closes a string around that: no letter or digit
    /// stands behind it (`it's`).
    fn closes_around(&self, quote: &Token) -> bool {
        let next = self.text[quote.end..].chars().next();
        !next.is_some_and(char::is_alphanumeric)
    }

    /// The ranges of the text to cover, in no order. `source` tells those whose name
    /// the passes masked or a cut or a joined line took away; without one, only what
    /// the text itself names is found.
    fn values(&self, source: Option<&Neighbours>) -> Vec<Range<usize>> {
        let mut found = Vec::new();
        // The next string of a list that the passes left without its start.
        let mut listed = None;
        for (index, place) in self.objects().into_iter().enumerate() {
            if let Kind::Quote { slashes, depth, .. } = self.all[index].kind {
                if (listed == Some(index) || self.is_behind_marker(index))
                    && let Some(source) = source
                    && let Some(value) = self.told(index, source)
                {
                    let next = self.item(index).and_then(|item| item.next);
                    listed = next.map(|next| self.next_item(next));
                    found.push(value);
                }
                found.extend(self.after_flag(index, source));
                if slashes == SPLIT_QUOTE_SLASHES
                    && self.text[..self.all[index].start].ends_with(REDACTED_SECRET)
                {
                    // The passes took this quote's first backslashes for a value.
                    let value = self.behind_split_quote(index);
                    if let Some(value) = &value {
                        // Past the quote that closes it, it can be the first of a list.
                        let close = self.all.partition_point(|token| token.start < value.end);
                        listed = Some(self.next_item(close + 1));
                    }
                    found.extend(value);
                } else if depth >= FIRST_UNREAD_DEPTH {
                    found.extend(self.of_deep_name(index, source));
                }
            }
            found.extend(self.of_object(index, place, source));
            found.extend(self.of_list(index, place, source));
            found.extend(self.after_line_flag(index, source));
        }
        // A marker before a separator would read as a secret's name, and what follows
        // as its value.
        let separators = self.before_separators(&found);
        found.retain(|value| !separators.contains(&value.end));
        found
    }

    /// The ends of `values` behind which a separator is the first sign that is no blank,
    /// quote or backslash.
    fn before_separators(&self, values: &[Range<usize>]) -> BTreeSet<usize> {
        let mut ends: Vec<_> = values.iter().map(|value| value.end).collect();
        ends.sort_unstable();
        ends.dedup();
        let mut found = BTreeSet::new();
        // The end after this one, which was read up to its first sign already.
        let mut next = self.text.len();
        for end in ends.into_iter().rev() {
            let between = self.text[end..next]
                .trim_start_matches(|c: char| c.is_whitespace() || is_quote(c) || c == '\\');
            if between.starts_with([':', '=']) || between.is_empty() && found.contains(&next) {
                found.insert(end);
            }
            next = end;
        }
        found
    }

    /// Whether the text was cut off behind `end`, or ends there, but for blanks.
    fn is_cut_behind(&self, end: usize) -> bool {
        let mark = self.text.strip_suffix(TRUNCATED_SUFFIX).map(str::len);
        end == self.text.len() || end >= self.kept_end && mark.is_none_or(|mark| end <= mark)
    }

    /// The token from `index` on that starts the next item of a list, or of one beside or
    /// in it.
    fn next_item(&self, mut index: usize) -> usize {
        while self.is_mark(index, b",[]") || self.kind(index) == Some(Kind::Break) {
            index += 1;
        }
        index
    }

    /// Whether nothing stands between the string at `index` and a marker but a comma or a
    /// break, with what closes or opens a list, or nothing before an escaped quote. After a
    /// quote that is not closed the passes take the name and the bracket of a list for the
    /// value before it.
    fn is_behind_marker(&self, index: usize) -> bool {
        let mut start = index;
        while start > 0
            && (self.is_mark(start - 1, b",[]") || self.kind(start - 1) == Some(Kind::Break))
        {
            start -= 1;
        }
        let before = &self.text[..self.all[start].start];
        if start == index {
            let quote = &self.all[index];
            let is_escaped = matches!(quote.kind, Kind::Quote { depth: 1.., .. });
            return is_escaped && quote.open.is_none() && before.ends_with(REDACTED_SECRET);
        }
        let before = before.strip_suffix(['"', '\'']).unwrap_or(before);
        let before = before.trim_end_matches('\\');
        (start..index).any(|at| !self.is_mark(at, b"[]"))
            && (before.ends_with(REDACTED_SECRET) || before.ends_with(SHORT_MARKER))
    }

    /// What to cover of `item`, if it shows anything. `source` tells one that was cut.
    fn covered(&self, item: &Item, source: Option<&Neighbours>) -> Option<Range<usize>> {
        let text = &self.text[item.content.clone()];
        if starts_url(text) || is_literal(text) {
            return None;
        }
        if let Some(cut) = self.cut_off(item, source) {
            return Some(cut);
        }
        if item.quote.is_none() {
            return shows(text, char::is_alphanumeric).then(|| item.content.clone());
        }
        let after = item
            .next
            .and_then(|next| self.text[self.all[next - 1].end..].chars().next());
        // What a word is glued to closes no string.
        let glued = after.is_some_and(|next| next.is_alphanumeric() || "_$".contains(next));
        let closed = item.next.is_some() && !glued;
        let found = self.covered_text(item.content.start, closed.then_some(text));
        let is_crossed = item.quote.is_some_and(|quote| self.all[quote].crossed);
        found.filter(|found| found.start == item.content.start || !is_crossed)
    }

    /// What to cover of a string that starts at `start`, of which `content` is all
    /// where a quote closes it: the whole of one item, or else its first word, also
    /// behind blanks and signs.
    fn covered_text(&self, start: usize, content: Option<&str>) -> Option<Range<usize>> {
        let rest = &self.text[start..];
        let one_word = content.is_some_and(|content| !content.contains(char::is_whitespace));
        if let Some(content) = content.filter(|content| one_word || is_one_item(content)) {
            return shows(content, |c| !c.is_whitespace()).then(|| start..start + content.len());
        }
        // Behind a marker the first word is covered already.
        if rest.starts_with(REDACTED_SECRET) {
            return None;
        }
        let word = &rest[..rest.find(ends_word).unwrap_or(rest.len())];
        if shows(word, char::is_alphanumeric) {
            return Some(start..start + word.len());
        }
        let content = content?;
        let value = past_signs(content);
        if value.starts_with(REDACTED_SECRET) {
            return None;
        }
        // One word can hold quotes and backslashes, but no other command.
        let one_word = !value.contains(char::is_whitespace);
        let ends = |c| ends_word(c) && !(one_word && "\"'\\".contains(c));
        let command = value.match_indices("$(").map(|(at, _)| at);
        let end = command.chain(value.find(ends)).filter(|at| *at > 0).min();
        let start = start + content.len() - value.len();
        let end = start + end.unwrap_or(value.len());
        shows(&self.text[start..end], char::is_alphanumeric).then_some(start..end)
    }

    /// The item after the flag that the quote at `index` opens (`"--password", "x"`).
    fn after_flag(&self, index: usize, source: Option<&Neighbours>) -> Option<Range<usize>> {
        if !self.text[self.all[index].end..].starts_with("--") {
            return None;
        }
        let flag = self.name_text(index)?;
        if !names_secret(flag) && !is_masked(flag) {
            return None;
        }
        let comma = self.past_breaks(self.item(index)?.next?);
        let value = self.past_breaks(comma + 1);
        let depth = |index| match self.kind(index) {
            Some(Kind::Quote { depth, .. }) => Some(depth),
            _ => None,
        };
        // Another flag is no value.
        let is_value = self.is_mark(comma, b",")
            && depth(value) == depth(index)
            && !self.text[self.all[value].end..].starts_with("--");
        self.list_item(value, source).filter(|_| is_value)
    }

    /// What to cover of the string at `index`, an item of a list.
    fn list_item(&self, index: usize, source: Option<&Neighbours>) -> Option<Range<usize>> {
        let item = self.item(index)?;
        let in_list = item.next.is_none_or(|next| self.in_collection(next));
        in_list.then(|| self.covered(&item, source)).flatten()
    }

    /// The item of the line after that of a YAML list whose item is a secret's flag,
    /// at `index`: `- --password` and below it `- x`. The passes take the second `-`
    /// for the value, also with the break before it; `source` tells whether there was
    /// one.
    fn after_line_flag(&self, index: usize, source: Option<&Neighbours>) -> Option<Range<usize>> {
        let token = &self.all[index];
        let start = if token.kind == Kind::Word {
            token.start
        } else {
            token.end
        };
        if !self.text[start..].starts_with("--") {
            return None;
        }
        let word = |index: usize| {
            let token = self.all.get(index)?;
            (token.kind == Kind::Word).then(|| &self.text[token.start..token.end])
        };
        let flag = self.name_text(index)?;
        let end = self.item(index)?.next?;
        // Behind a secret's name (`token:`) the passes take the `-` or the break before it.
        let is_dash = |word: &str| {
            let rest = word.strip_suffix('-');
            rest == Some("") || rest.unwrap_or(word).ends_with(REDACTED_SECRET)
        };
        let in_list = index.checked_sub(1).and_then(word).is_some_and(is_dash)
            && (self.kind(end) == Some(Kind::Break) || word(end) == Some(REDACTED_SECRET));
        if !in_list || !names_secret(flag) && !is_masked(flag) {
            return None;
        }
        let dash = self.past_breaks(end);
        let is_marker = match word(dash)? {
            "-" => false,
            REDACTED_SECRET => true,
            _ => return None,
        };
        let value = match self.item(dash + 1).filter(|item| item.quote.is_some()) {
            Some(item) => match item.next {
                Some(end) if self.ends_line(end) => self.covered(&item, source),
                Some(_) => None,
                None => self.cut_off(&item, source),
            },
            None => self.first_word(dash + 1, usize::MAX),
        }?;
        // Another flag is no value.
        if self.text[value.start..].starts_with("--") {
            return None;
        }
        let text = &self.text[value.clone()];
        let is_cut = self.is_cut_behind(value.end);
        let told = |told: &Told| told.holds(text) || is_cut && told.holds_start(text);
        (!is_marker || told(source?.told())).then_some(value)
    }

    /// The value at `index` where `source` tells it.
    fn told(&self, index: usize, source: &Neighbours) -> Option<Range<usize>> {
        let is_told = |value: &Range<usize>| source.told().holds(&self.text[value.clone()]);
        let item = self.item(index);
        let quoted = item.as_ref().is_some_and(|item| item.quote.is_some());
        let most = source.told().longest.min(MAX_OPEN_BYTES);
        let word = || self.first_word(index, most).filter(is_told);
        let of_line = if quoted { None } else { word() };
        of_line.or_else(|| {
            let item = item?;
            // Each name in a run holds all of the run behind it, so a long one is not
            // compared. If it starts with markers alone, the last of them has the rest.
            if !quoted && item.content.len() > MAX_OPEN_BYTES {
                let end = floor_char_boundary(self.text, item.content.start + MAX_OPEN_BYTES);
                let start = &self.text[item.content.start..end];
                return shows(start, char::is_alphanumeric).then_some(item.content);
            }
            self.cut_off(&item, Some(source))
                .or_else(|| self.covered(&item, None).filter(is_told))
        })
    }

    /// What `item` holds, where the text was cut off in it and `source` tells it.
    fn cut_off(&self, item: &Item, source: Option<&Neighbours>) -> Option<Range<usize>> {
        if item.next.is_some() || item.content.end < self.text.len() {
            return None;
        }
        let start = item.content.start;
        // Past that, it starts in the blanks at the end or in the mark of the cut.
        let kept = self.text.get(start..self.kept_end).unwrap_or_default();
        let cut = !kept.is_empty() && !starts_url(kept) && source?.told().holds_start(kept);
        cut.then(|| start..start + kept.len())
    }

    /// What each token that starts a member of an object knows of the others.
    fn objects(&self) -> Vec<Place> {
        let mut places = vec![Place::default(); self.all.len()];
        // Whether a tag is open. A `<` can also stand in code, whose signs end that.
        let mut tag = false;
        // Several members can end before the same words without a value.
        let mut bare = 0..0;
        for index in 0..self.all.len() {
            match self.all[index].kind {
                Kind::Mark(b'<') => tag = self.is_glued_word(index + 1),
                Kind::Mark(b'>' | b';' | b'(' | b')' | b'{' | b'}') => tag = false,
                _ => {}
            }
            let Some(member) = self.first_member(index) else {
                continue;
            };
            let is_attribute = self.is_mark(member.value - 1, b"=");
            let in_tag = is_attribute && (tag || places[index].in_tag);
            let Some(end) = self.past_value(self.past_breaks(member.value)) else {
                continue;
            };
            let mut next = self.past_breaks(end);
            // Lines without quotes are no attributes: `cat <a.txt`, then `name=a`.
            let value = self.kind(self.past_breaks(member.value));
            let quoted = matches!(value, Some(Kind::Quote { .. }));
            let form = if self.is_mark(next, b",") {
                next = self.past_breaks(next + 1);
                Form::Commas
            } else if in_tag && (next == end || quoted) {
                // Past the attributes without a value (`required`).
                if next != bare.start {
                    bare = next..next;
                    while self.kind(bare.end) == Some(Kind::Word)
                        && self.first_member(bare.end).is_none()
                    {
                        bare.end = self.past_breaks(bare.end + 1);
                    }
                }
                next = bare.end;
                Form::Tag
            } else if next > end {
                Form::Lines
            } else {
                continue;
            };
            // `- name: a` below `value: b` starts another object.
            if self.first_member(next).is_some() {
                places[index].next = Some((next, form));
                places[next].behind = Some(form);
                places[next].in_tag = in_tag;
                places[next].masked = places[index].masked
                    || is_masked(&self.text[member.key.clone()])
                    || self.is_after_marker(index);
            }
        }
        // What each names, read once.
        let names = (0..self.all.len()).map(|index| {
            let member = self.first_member(index)?;
            let value = self.past_breaks(member.value);
            let quoted = matches!(self.kind(value), Some(Kind::Quote { .. }));
            match self.role(&member)? {
                "value" => Some(None),
                _ => Some(self.name(value).map(|name| (name, quoted))),
            }
        });
        let names: Vec<_> = names.collect();
        for index in 0..self.all.len() {
            let place = places[index];
            let Some((next, form)) = place.next else {
                continue;
            };
            let before = place.before.filter(|_| place.behind == Some(form));
            places[next].before = match names[index] {
                // A value takes the names before it.
                Some(None) => None,
                Some(name) => before.max(name),
                // It can be a part of the name before it: `name: a:b/password`.
                None => before.or(places[next].before),
            };
        }
        for index in (0..self.all.len()).rev() {
            let Some((next, form)) = places[index].next else {
                continue;
            };
            let later = places[next];
            let own = names[next]
                .flatten()
                .filter(|(name, _)| *name != Name::Other);
            let passes = later.next.is_none_or(|(_, other)| other == form);
            places[index].after = own.or(later.after.filter(|_| passes));
        }
        places
    }

    /// Whether nothing but blanks is between token `index` and a marker before it.
    fn is_after_marker(&self, index: usize) -> bool {
        let start = self.all[index].start;
        let next = self
            .behind_markers
            .partition_point(|blanks| blanks.start <= start);
        next.checked_sub(1)
            .is_some_and(|last| start <= self.behind_markers[last].end)
    }

    /// Whether token `index` is a word right behind the one before it.
    fn is_glued_word(&self, index: usize) -> bool {
        self.kind(index) == Some(Kind::Word) && self.all[index].start == self.all[index - 1].end
    }

    /// The member that starts with token `index`. In a run of these (`value:value:x`)
    /// only the first is a key, or a marker: that can stand for more than the value.
    fn first_member(&self, index: usize) -> Option<Member> {
        let before = index.checked_sub(1).map(|before| &self.all[before]);
        let in_run = before.is_some_and(|before| {
            matches!(before.kind, Kind::Mark(b':' | b'=')) && before.next > index
        });
        let is_key = |member: &Member| !in_run || is_masked(&self.text[member.key.clone()]);
        self.member(index).filter(is_key)
    }

    /// What `member` is to a secret, if it is either: its name or its value.
    fn role(&self, member: &Member) -> Option<&'static str> {
        let key = &self.text[member.key.clone()];
        let roles = ["name", "key", "value"];
        roles
            .into_iter()
            .find(|role| key.eq_ignore_ascii_case(role))
    }

    /// What to cover of the value of an object whose `value` starts with token `index`.
    fn of_object(
        &self,
        index: usize,
        place: Place,
        source: Option<&Neighbours>,
    ) -> Option<Range<usize>> {
        let member = self.first_member(index)?;
        if is_masked(&self.text[member.key.clone()]) {
            // Behind a secret's name (`token:`) the passes take a line's first key.
            return self.told(self.past_breaks(member.value), source?);
        }
        if self.role(&member)? != "value" {
            return None;
        }
        // The nearest name: one before it, or else after it.
        match place.before.or(place.after) {
            Some((Name::Other, _)) => None,
            Some((Name::Secret, quoted)) => {
                let next = place.next.map(|(_, form)| form);
                let form = if place.before.is_some() {
                    place.behind.or(next)
                } else {
                    next.or(place.behind)
                }?;
                self.member_value(member.value, form, quoted, source)
            }
            Some((Name::Masked, _)) | None => self.told(self.past_breaks(member.value), source?),
        }
    }

    /// Where the value of the member `value` starts of the object that token `index` opens.
    fn value_in(&self, index: usize) -> Option<usize> {
        let mut at = index + 1;
        loop {
            let member = self.first_member(self.past_breaks(at))?;
            let value = self.past_breaks(member.value);
            if self.role(&member) == Some("value") {
                return Some(value);
            }
            let next = self.past_breaks(self.past_value(value)?);
            at = self.is_mark(next, b",").then_some(next + 1)?;
        }
    }

    /// The strings of the list that a secret's name at `index` holds, or the object there
    /// as its `value`, which can also be one string. The passes take
    /// its bracket and its first string for the value, so the others are those that
    /// `source` tells.
    fn of_list(
        &self,
        index: usize,
        place: Place,
        source: Option<&Neighbours>,
    ) -> Vec<Range<usize>> {
        let mut found = Vec::new();
        let Some(member) = self.first_member(index) else {
            return found;
        };
        // The passes take the bracket of an object for the value (`"token": {"value": […]`),
        // also before another member (`"token": {"id": 1, "value": […]`).
        let is_behind_marker =
            self.role(&member) == Some("value") && (place.masked || self.is_after_marker(index));
        let key = &self.text[member.key.clone()];
        if !is_behind_marker && !names_secret(key) && !is_masked(key) {
            return found;
        }
        let mut start = self.past_breaks(member.value);
        // `{"token": {"value": ["x", "y"]}}`.
        while self.is_mark(start, b"{") {
            let Some(value) = self.value_in(start) else {
                return found;
            };
            start = value;
            if matches!(self.kind(start), Some(Kind::Quote { .. })) {
                let item = self.item(start);
                found.extend(item.and_then(|item| self.covered(&item, source)));
                return found;
            }
        }
        let told = match self.all.get(start) {
            Some(token) if token.kind == Kind::Mark(b'[') => {
                if is_behind_marker {
                    match source {
                        Some(source) => Some(source.told()),
                        None => return found,
                    }
                } else {
                    None
                }
            }
            Some(token) if self.text[token.start..token.end] == *REDACTED_SECRET => match source {
                Some(source) => Some(source.told()),
                None => return found,
            },
            _ => return found,
        };
        // How many lists are open: behind a marker, which took their brackets, not known.
        let mut open = if told.is_some() { usize::MAX } else { 1 };
        let mut at = start + 1;
        loop {
            let item = self.past_breaks(at);
            if self.is_mark(item, b"[") {
                open = open.saturating_add(1);
                at = item + 1;
                continue;
            }
            let next = if self.is_mark(item, b"]") {
                open -= 1;
                Some(item + 1)
            } else {
                self.past_value(item)
            };
            if matches!(self.kind(item), Some(Kind::Quote { .. })) {
                let covered = self.item(item).and_then(|item| self.covered(&item, source));
                let is_told = |value: &Range<usize>| {
                    let value = &self.text[value.clone()];
                    // The last string has no end where the text was cut off in it.
                    let is_start = |told: &Told| next.is_none() && told.holds_start(value);
                    told.is_none_or(|told| told.holds(value) || is_start(told))
                };
                found.extend(covered.filter(is_told));
            }
            let Some(next) = next else {
                break;
            };
            let after = self.past_breaks(next);
            at = match self.kind(after) {
                Some(Kind::Mark(b',')) if open > 0 => after + 1,
                Some(Kind::Mark(b']')) if open > 0 => after,
                _ => break,
            };
        }
        found
    }

    /// What to cover of the value at token `index`, right behind its separator, of an
    /// object of this `form`, whose name is in quotes or not.
    fn member_value(
        &self,
        index: usize,
        form: Form,
        named_in_quotes: bool,
        source: Option<&Neighbours>,
    ) -> Option<Range<usize>> {
        let start = self.past_breaks(index);
        let quoted = matches!(self.kind(start), Some(Kind::Quote { .. }));
        if form == Form::Lines && !quoted {
            return (start == index)
                .then(|| self.first_word(start, usize::MAX))
                .flatten();
        }
        let item = self.item(start)?;
        let Some(next) = item.next else {
            // Of what no quote closes, only the first word is covered.
            return self.covered(&item, source);
        };
        match form {
            // Two bare words are most often variables: `{ key: cacheKey, value: result }`.
            Form::Commas => (quoted || named_in_quotes) && self.in_collection(next),
            Form::Tag => quoted,
            Form::Lines => start == index && self.ends_line(next),
        }
        .then(|| self.covered(&item, source))
        .flatten()
    }

    /// What the value at `index` names.
    fn name(&self, index: usize) -> Option<Name> {
        let item = self.item(index)?;
        Some(if self.name_text(index).is_some_and(names_value) {
            Name::Secret
        } else if markers(&self.text[item.content]).next().is_some() {
            // Also where one covers only a part of the name.
            Name::Masked
        } else {
            Name::Other
        })
    }

    /// The value after the name that the quote at `index` opens, in a string deeper
    /// than the passes decode.
    fn of_deep_name(&self, index: usize, source: Option<&Neighbours>) -> Option<Range<usize>> {
        let name = self.name_text(index).filter(|name| names_secret(name))?;
        let member = self
            .member(index)
            .filter(|member| self.text[..self.all[member.value - 1].end].ends_with(':'))?;
        let value = self.past_breaks(member.value);
        // The `key` of an object can name what its `value` holds.
        if name.eq_ignore_ascii_case("key") && self.name(value) == Some(Name::Secret) {
            return None;
        }
        let item = self.item(value)?;
        let is_value = item.quote.is_some() || item.next.is_some_and(|n| self.in_collection(n));
        self.covered(&item, source).filter(|_| is_value)
    }

    /// The value behind a marker that the passes put over the first backslashes of
    /// its quote, the one at `index`: `[redacted-secret]\\\"x\\\\\\\"`. The quote
    /// that closes it still has all of its own.
    fn behind_split_quote(&self, index: usize) -> Option<Range<usize>> {
        let quote = &self.all[index];
        let Kind::Quote { slashes, mark, .. } = quote.kind else {
            return None;
        };
        let same = |token: &&Token| matches!(token.kind, Kind::Quote { mark: m, .. } if m == mark);
        let close = self.all[index + 1..].iter().find(same)?;
        let end = match close.kind {
            Kind::Quote {
                slashes: more,
                depth,
                ..
            } if more > slashes && (FIRST_UNREAD_DEPTH..=MAX_DEPTH).contains(&depth) => {
                close.end - (1 << depth)
            }
            _ => return None,
        };
        let content = &self.text[quote.end..end.max(quote.end)];
        let starts_value = content
            .chars()
            .next()
            .is_some_and(|next| !",:;|&)]}".contains(next));
        (starts_value && !starts_url(content))
            .then(|| self.covered_text(quote.end, Some(content)))
            .flatten()
    }
}

/// Whether `name`, that of an object with a `value`, says that this is a secret: the last
/// part of a path does (`/prod/db/password`).
pub(super) fn names_value(name: &str) -> bool {
    let last = name.rsplit('/').next();
    last.is_some_and(names_secret) && !name.contains(char::is_whitespace) && !starts_url(name)
}

/// Whether `name`, which can be a flag, ends as the name of a secret does, where the
/// passes read names: from any of its letters on.
pub(super) fn names_secret(name: &str) -> bool {
    let name = name.trim_start_matches(['-', '\\']);
    !name.is_empty()
        && name.bytes().all(is_key_byte)
        && KeySuffixes::new(name, 0, name.len()).is_secret_from_any()
}

/// Whether a name of a secret can stand in `text`: also in letters written as escapes,
/// and as a marker, which stands for one ([`is_masked`]).
pub(super) fn can_name_a_secret(text: &str) -> bool {
    text.contains("\\u00")
        || text.contains("\\x")
        || markers(text).next().is_some()
        || text
            .split(|c: char| !c.is_ascii() || !is_key_byte(c as u8))
            .any(names_secret)
}

/// Whether the passes left nothing of a name but markers.
fn is_masked(name: &str) -> bool {
    markers(name).next().is_some() && !shows(name, char::is_alphanumeric)
}

/// Whether `value`, quoted or not, says that there is none.
fn is_literal(value: &str) -> bool {
    LITERALS.iter().any(|word| value.eq_ignore_ascii_case(word))
}

/// Whether `value` starts with a URL that has a scheme. The passes leave such a value
/// readable, without the credentials in it.
pub(super) fn starts_url(value: &str) -> bool {
    let scheme = value
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || b"+.-".contains(b));
    let scheme = &value[..scheme.count()];
    scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && value[scheme.len()..].starts_with("://")
}

pub(super) fn ends_word(c: char) -> bool {
    c.is_whitespace() || ";|&\"'\\`".contains(c)
}

/// `value` from its first word on that shows anything or has a marker: without the
/// signs and the blanks before it, also those written as an escape (`\n`, `\u0020`).
fn past_signs(mut value: &str) -> &str {
    loop {
        let escape = value.trim_start_matches('\\');
        if escape.len() < value.len() {
            let code = escape.strip_prefix('u').and_then(|code| code.get(..4));
            let code = code.and_then(|code| u32::from_str_radix(code, 16).ok());
            let is_blank = code
                .and_then(char::from_u32)
                .is_some_and(char::is_whitespace);
            let blank = if is_blank {
                5
            } else {
                usize::from(escape.starts_with(['t', 'n', 'r', 'f', 'v']))
            };
            value = &escape[blank..];
            continue;
        }
        let word = value.split(ends_word).next().unwrap_or(value);
        if shows(word, char::is_alphanumeric) || markers(word).next().is_some() {
            return value;
        }
        let Some(next) = value[word.len()..].chars().next() else {
            return "";
        };
        value = &value[word.len() + next.len_utf8()..];
    }
}

/// Whether `content`, of several words, reads as one item: not as a command, nor as
/// the text between two strings where a quote was taken for the opening one. Such
/// text starts with a blank, spans lines, separates commands, or holds the other
/// quotes that close and open around it.
fn is_one_item(content: &str) -> bool {
    let breaks = [
        ";", "|", "&", "`", "$(", "<(", ">(", "\n", "\r", r"\n", r"\r", r"\u00",
    ];
    let quotes = |quote| content.matches(quote).count() < 2;
    !content.starts_with(char::is_whitespace)
        && !breaks.iter().any(|end| content.contains(end))
        && quotes('"')
        && quotes('\'')
}
