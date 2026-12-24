//! The values of secrets that only a neighbour names, which the passes of
//! [`super::run_passes`] do not read as assignments:
//!
//! - the item after a flag in a list: `["--password", "x"]`, also a YAML one;
//! - the `value` of an object, a call or a tag with a `name` or `key`, in either order:
//!   `{"name": "DB_PASSWORD", "value": "x"}`, also with a line for each in YAML;
//! - the strings after the first in a list that a secret's name holds:
//!   `{"token": ["x", "y"]}`;
//! - the value of a secret's name in JSON text inside more strings than the passes
//!   decode (`\\\"password\\\":\\\"x\\\"`), and there also one whose quote the
//!   passes read as a value of its own;
//! - the password after `-p` in a list that starts with a program whose `-p` takes
//!   one: `["sshpass", "-p", "x"]`.
//!
//! [`mask_neighbours`] is the last step of every path. It starts from the finished
//! text of all the others and only puts markers into it, and what it returns is
//! read again by those until nothing changes. Where that does not settle, their
//! text stays as it was. So nothing that they hide shows here, whatever the text.
//!
//! It covers the value alone, never what follows it. Of a value that no quote
//! closes, or that has blanks and reads as a command ([`is_one_item`]), only the
//! first word is covered, so that quotes built to be read the wrong way round hide
//! no command between them.
//!
//! Evidence joins the lines of a text, and an excerpt is cut out of it. What the lines
//! told is therefore found first ([`Neighbours::values`]) and covered in the finished
//! text. A form that shows no difference once joined is left out: `sshpass -p x` as
//! the text of a command, which reads the same as an option at the end of a line and
//! the next line's command.
//!
//! The work is linear in the text: it is split into tokens in one pass, and from
//! one or two more link the members of its objects ([`Tokens::objects`]), so that a
//! name and its value are paired whatever stands between them.

use std::cell::OnceCell;
use std::collections::{BTreeSet, HashSet};
use std::ops::{Bound, Range};

use super::declared_values::{is_quote, merged, shows};
use super::{
    EvidenceExcerpt, KeySuffixes, REDACTED_SECRET, REPLACEMENT_MARKERS, TRUNCATED_SUFFIX,
    floor_char_boundary, is_key_byte,
};

/// The deepest string inside strings that is read: a quote at depth `n` has
/// `2^n - 1` backslashes. A command in five nested shells in a log of JSON text
/// inside JSON text is at 7.
const MAX_DEPTH: usize = 8;
/// The first depth whose quoted names the passes do not decode.
const FIRST_UNREAD_DEPTH: usize = 2;
/// The backslashes the passes leave of a deeper quote whose first ones they took for
/// a value: those they decode as a quote.
const SPLIT_QUOTE_SLASHES: usize = (1 << FIRST_UNREAD_DEPTH) - 1;
/// The most items of a list read for its program's password.
const MAX_ITEMS: usize = 16;
/// How far outside a text cut out of another the name of its value is sought.
const MAX_NAME_DISTANCE_BYTES: usize = 128 * 1024;
/// The most read of a string that no quote closes.
const MAX_OPEN_BYTES: usize = 4096;
/// The longest text that can be a name.
const MAX_NAME_BYTES: usize = 128;
/// The most words of a value without quotes.
const MAX_VALUE_WORDS: usize = 8;
/// The most values that one with markers in it is compared with.
const MAX_VALUES_READ: usize = 4096;
/// The readings of a text before it is left as the other steps made it.
const MAX_ROUNDS: usize = 4;

/// What a text was before the passes, with what stood around it.
pub(super) struct Neighbours<'a> {
    text: &'a str,
    /// Whether more stands before it, and after it.
    cut: [bool; 2],
    told: OnceCell<Told>,
}

/// The values that a neighbour names in a text, each run of whitespace as one blank.
struct Told(BTreeSet<String>);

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
            cut: [start > 0, end < text.len()],
            told: OnceCell::new(),
        }
    }

    /// The ranges to cover in `lines`, which the passes made of the text before its
    /// lines were joined or cut.
    pub(super) fn values(&self, lines: &str) -> Vec<Range<usize>> {
        merged(Tokens::new(lines).values(Some(self)))
    }

    fn told(&self) -> &Told {
        self.told.get_or_init(|| {
            let mut tokens = Tokens::new(self.text);
            tokens.cut = self.cut;
            let values = tokens.values(None).into_iter();
            Told(values.map(|value| blanks(&self.text[value])).collect())
        })
    }
}

impl Told {
    /// Whether `value`, in which the passes can have put markers, is one of them.
    fn holds(&self, value: &str) -> bool {
        let value = blanks(value);
        if self.0.contains(&value) {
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
    fn holds_start(&self, value: &str) -> bool {
        self.from(&blanks(value)).next().is_some()
    }

    fn from<'a>(&'a self, start: &'a str) -> impl Iterator<Item = &'a String> {
        self.0
            .range::<str, _>((Bound::Included(start), Bound::Unbounded))
            .take_while(move |told| told.starts_with(start))
    }
}

/// The markers in `text`, in one pass.
fn markers(text: &str) -> impl Iterator<Item = Range<usize>> + '_ {
    let mut read_to = 0;
    text.match_indices(['[', '<']).filter_map(move |(at, _)| {
        let marker = marker_at(text, at).filter(|_| at >= read_to)?;
        read_to = at + marker;
        Some(at..read_to)
    })
}

/// The length of the marker at `at`, if there is one.
fn marker_at(text: &str, at: usize) -> Option<usize> {
    let mut markers = REPLACEMENT_MARKERS.iter();
    let marker = markers.find(|marker| text[at..].starts_with(**marker));
    marker.map(|marker| marker.len())
}

fn blanks(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// `end`, the finished text of every other step, with a marker over each value that
/// only a neighbour names. `told` are those that its lines told. `source` is what the
/// text was made of. `again` is all of the other steps for such a text, and whether
/// they cut it, and `fit` brings a text back to its size.
pub(super) fn mask_neighbours(
    end: EvidenceExcerpt,
    told: Vec<Range<usize>>,
    source: &Neighbours,
    again: impl Fn(&str) -> (String, bool),
    fit: impl Fn(&mut EvidenceExcerpt),
) -> EvidenceExcerpt {
    let masked = settled(end.clone(), told, source, &again, &fit).or_else(|| {
        // As whoever reads the text again does, with only that to go by.
        let own = Neighbours::new(&end.text);
        settled(end.clone(), Vec::new(), &own, &again, &fit)
    });
    masked.unwrap_or(end)
}

/// [`mask_neighbours`], where that settles.
fn settled(
    mut found: EvidenceExcerpt,
    mut told: Vec<Range<usize>>,
    source: &Neighbours,
    again: impl Fn(&str) -> (String, bool),
    fit: impl Fn(&mut EvidenceExcerpt),
) -> Option<EvidenceExcerpt> {
    for _ in 0..MAX_ROUNDS {
        let mut spans = Tokens::new(&found.text).values(Some(source));
        spans.append(&mut told);
        if spans.is_empty() {
            let own = Neighbours::new(&found.text);
            spans = Tokens::new(&found.text).values(Some(&own));
        }
        if spans.is_empty() {
            return Some(found);
        }
        found.mask(spans, REDACTED_SECRET);
        fit(&mut found);
        for round in 0.. {
            let (text, cut) = again(&found.text);
            if text == found.text {
                break;
            }
            if round == MAX_ROUNDS {
                return None;
            }
            found.change(text);
            found.elided_after |= cut;
        }
    }
    None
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
    /// For a word, the token after the value it starts, and where that ends: `:`
    /// and `=` separate a name, but are part of a value (`a:b=c`).
    next: usize,
    value_end: usize,
    /// For a bracket that opens a list, an object or a call, the token after the one
    /// that closes it.
    past: Option<usize>,
}

/// A text split into tokens.
struct Tokens<'a> {
    text: &'a str,
    all: Vec<Token>,
    /// Whether the text was cut out of another at its start, and at its end.
    cut: [bool; 2],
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
#[derive(Clone, Copy, PartialEq, Eq)]
enum Name {
    Secret,
    /// The passes put a marker over it.
    Masked,
    Other,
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

/// What the members of an object after one of them say, and those before it.
#[derive(Clone, Copy, Default)]
struct Place {
    /// The next member, and what parts the two.
    next: Option<(usize, Form)>,
    /// Whether a member stands before it.
    follows: bool,
    /// Whether the object is a tag.
    in_tag: bool,
    /// Whether the text was cut before the first member, or after the last, so that
    /// a name can be missing.
    open: [bool; 2],
    /// The value of the first later member that names a secret, as `name` or `key`.
    name: Option<usize>,
    /// The token where the value of the first later `value` starts.
    value: Option<usize>,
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
                next: 0,
                value_end: end,
                past: None,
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
        let mut tokens = Self {
            text,
            all,
            cut: [false; 2],
        };
        tokens.link();
        tokens
    }

    /// Find what each quote closes and where the value of each word ends.
    fn link(&mut self) {
        // The next quote of a kind at the same depth closes a string, unless one of
        // the strings around it ends first.
        let mut closes = [[None; MAX_DEPTH + 1]; 2];
        for index in (0..self.all.len()).rev() {
            let token = self.all[index];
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
                Kind::Mark(b'{' | b'[' | b'(') => self.all[index].past = self.past_close(index),
                _ => {}
            }
        }
        // Read from the start, every other quote of those opens a string.
        for index in 0..self.all.len() {
            if self.all[index].open.is_none()
                && let Some(close) = self.all[index].close
            {
                self.all[close].open.get_or_insert(index);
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
    fn past_breaks(&self, mut index: usize) -> usize {
        while self.kind(index) == Some(Kind::Break) {
            index += 1;
        }
        index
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
        (item.content.len() <= MAX_NAME_BYTES).then(|| &self.text[item.content])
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
            && key.len() <= MAX_NAME_BYTES
            && !self.text[key.clone()].contains(['\n', '\r']);
        (is_key && self.is_mark(separator, b":=")).then_some(Member {
            key,
            value: separator + 1,
        })
    }

    /// The token after the bracket that closes the one at `index`, once those after it
    /// have theirs.
    fn past_close(&self, index: usize) -> Option<usize> {
        let mut at = index + 1;
        loop {
            at = match self.kind(at)? {
                Kind::Mark(b'}' | b']' | b')') => return Some(at + 1),
                Kind::Mark(b'{' | b'[' | b'(') => self.all[at].past?,
                Kind::Mark(_) | Kind::Break => at + 1,
                _ => self.item(at)?.next?,
            };
        }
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
    /// the quote that closes a string around it, which token `from` stands in.
    fn ends_line(&self, next: usize, from: usize) -> bool {
        match self.all.get(next) {
            None => true,
            Some(token) => match token.kind {
                Kind::Break => true,
                Kind::Word => self.text[token.start..].starts_with('#'),
                Kind::Quote { .. } => token.open.is_some_and(|open| open < from),
                Kind::Mark(_) => false,
            },
        }
    }

    /// The value without quotes from token `index` to the end of its line, where it
    /// is one or more words but no command.
    fn line_value(&self, index: usize, from: usize) -> Option<Range<usize>> {
        let start = self.all.get(index)?.start;
        let mut next = index;
        for _ in 0..MAX_VALUE_WORDS * 2 {
            let token = self.all.get(next)?;
            let end = match token.kind {
                Kind::Word => {
                    next = token.next;
                    token.value_end
                }
                Kind::Mark(b',') if next > index => {
                    next += 1;
                    token.end
                }
                _ => return None,
            };
            let cut_off = (self.all.get(next))
                .is_some_and(|next| &self.text[next.start..] == TRUNCATED_SUFFIX);
            if cut_off || self.ends_line(next, from) {
                let value = start..end;
                let text = &self.text[value.clone()];
                let one_word = !text.contains(char::is_whitespace);
                let shows = !starts_url(text) && shows(text, char::is_alphanumeric);
                return (shows && (one_word || is_one_item(text))).then_some(value);
            }
        }
        None
    }

    /// The ranges of the text to cover, in no order. `source` tells those whose name
    /// the passes masked or a cut or a joined line took away; without one, only what
    /// the text itself names is found.
    fn values(&self, source: Option<&Neighbours>) -> Vec<Range<usize>> {
        let mut found = Vec::new();
        // The values that a name before them was read for.
        let mut named = HashSet::new();
        let places = self.objects();
        for (index, place) in places.into_iter().enumerate() {
            match self.all[index].kind {
                Kind::Quote { slashes, depth, .. } => {
                    found.extend(self.after_flag(index, source));
                    if slashes == SPLIT_QUOTE_SLASHES
                        && self.text[..self.all[index].start].ends_with(REDACTED_SECRET)
                    {
                        // The passes took this quote's first backslashes for a value.
                        found.extend(self.behind_split_quote(index));
                    } else if depth >= FIRST_UNREAD_DEPTH {
                        found.extend(self.of_deep_name(index, source));
                    }
                    found.extend(self.of_object(index, place, source, &mut named));
                }
                Kind::Word => found.extend(self.of_object(index, place, source, &mut named)),
                Kind::Mark(b'[') => found.extend(self.of_program(index, source)),
                Kind::Mark(_) | Kind::Break => {}
            }
            found.extend(self.of_list(index, source));
            found.extend(self.after_line_flag(index, source));
        }
        // A marker before a separator would read as a secret's name, and what follows
        // as its value.
        found.retain(|value| {
            let after = self.text[value.end..]
                .trim_start_matches(|c: char| c.is_whitespace() || is_quote(c) || c == '\\');
            !after.starts_with([':', '='])
        });
        found
    }

    /// What to cover of `item`, if it shows anything. `source` tells one that was cut.
    fn covered(&self, item: &Item, source: Option<&Neighbours>) -> Option<Range<usize>> {
        let text = &self.text[item.content.clone()];
        if starts_url(text) {
            return None;
        }
        if let Some(cut) = self.cut_off(item, source) {
            return Some(cut);
        }
        if item.quote.is_none() {
            let literal = ["null", "true", "false", "none", "undefined"];
            let is_literal = literal.iter().any(|word| text.eq_ignore_ascii_case(word));
            return (!is_literal && shows(text, char::is_alphanumeric))
                .then(|| item.content.clone());
        }
        let after = item
            .next
            .and_then(|next| self.text[self.all[next - 1].end..].chars().next());
        // What a word is glued to closes no string.
        let glued = after.is_some_and(|next| next.is_alphanumeric() || "_$".contains(next));
        let closed = item.next.is_some() && !glued;
        self.covered_text(item.content.start, closed.then_some(text))
    }

    /// What to cover of a string that starts at `start`, of which `content` is all
    /// where a quote closes it: the whole of one item, or else its first word.
    fn covered_text(&self, start: usize, content: Option<&str>) -> Option<Range<usize>> {
        let rest = &self.text[start..];
        let one_word = content.is_some_and(|content| !content.contains(char::is_whitespace));
        // Behind a marker with blanks after it the first word is covered already.
        if rest.starts_with(REDACTED_SECRET) && !one_word {
            return None;
        }
        if let Some(content) = content.filter(|content| one_word || is_one_item(content)) {
            return shows(content, |c| !c.is_whitespace()).then(|| start..start + content.len());
        }
        let word = rest
            .find(|c: char| c.is_whitespace() || ";|&\"'\\`".contains(c))
            .unwrap_or(rest.len());
        shows(&rest[..word], char::is_alphanumeric).then_some(start..start + word)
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
        let in_list = index.checked_sub(1).and_then(word) == Some("-")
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
        let item = self.item(dash + 1)?;
        let value = if item.quote.is_some() {
            let ends = item.next.is_some_and(|end| self.ends_line(end, index));
            self.covered(&item, source).filter(|_| ends)
        } else {
            self.line_value(dash + 1, index)
        }?;
        let text = &self.text[value.clone()];
        let after = self.text[value.end..].trim_start();
        let is_cut = after.is_empty() || after == TRUNCATED_SUFFIX;
        let told = |told: &Told| told.holds(text) || is_cut && told.holds_start(text);
        (!is_marker || told(source?.told())).then_some(value)
    }

    /// The value at `index` where `source` tells it.
    fn told(&self, index: usize, source: &Neighbours) -> Option<Range<usize>> {
        let item = self.item(index)?;
        self.cut_off(&item, Some(source)).or_else(|| {
            let covered = self.covered(&item, None);
            covered.filter(|value| source.told().holds(&self.text[value.clone()]))
        })
    }

    /// What `item` holds, where the text was cut off in it and `source` tells it.
    fn cut_off(&self, item: &Item, source: Option<&Neighbours>) -> Option<Range<usize>> {
        let text = &self.text[item.content.clone()];
        if item.next.is_some() || item.content.end < self.text.len() {
            return None;
        }
        let kept = text
            .strip_suffix(TRUNCATED_SUFFIX)
            .unwrap_or(text)
            .trim_end();
        let start = item.content.start;
        let cut = !kept.is_empty() && !starts_url(kept) && source?.told().holds_start(kept);
        cut.then(|| start..start + kept.len())
    }

    /// What each token that starts a member of an object knows of the others.
    fn objects(&self) -> Vec<Place> {
        let mut places = vec![Place::default(); self.all.len()];
        for index in 0..self.all.len() {
            let Some(member) = self.first_member(index) else {
                continue;
            };
            // `<add key="…" value="…"/>`.
            let in_tag = places[index].in_tag || index >= 2 && self.is_mark(index - 2, b"<");
            let first = index.checked_sub(1);
            if !places[index].follows {
                let after_comma = first.is_none_or(|first| self.is_mark(first, b","));
                places[index].open[0] = self.cut[0] && after_comma;
            }
            let end = self.past_value(self.past_breaks(member.value));
            let Some(end) = end.filter(|end| *end < self.all.len()) else {
                places[index].open[1] = self.cut[1];
                continue;
            };
            let next = self.past_breaks(end);
            let (next, form) = if self.is_mark(next, b",") {
                (self.past_breaks(next + 1), Form::Commas)
            } else if next > end {
                (next, Form::Lines)
            } else if in_tag {
                (next, Form::Tag)
            } else {
                continue;
            };
            places[index].open[1] = self.cut[1] && next >= self.all.len();
            // `- name: a` below `value: b` starts another object.
            if self.first_member(next).is_some() {
                places[index].next = Some((next, form));
                places[next].follows = true;
                places[next].in_tag = in_tag;
                places[next].open[0] = places[index].open[0];
            }
        }
        for index in (0..self.all.len()).rev() {
            let Some((next, form)) = places[index].next else {
                continue;
            };
            let mut later = places[next];
            if later.next.is_some_and(|(_, other)| other != form) {
                (later.name, later.value) = (None, None);
            }
            if let Some(member) = self.first_member(next) {
                let at = self.past_breaks(member.value);
                match self.role(&member) {
                    Some("value") => later.value = Some(member.value),
                    Some(_) if self.name(at) != Some(Name::Other) => later.name = Some(at),
                    _ => {}
                }
            }
            let place = &mut places[index];
            (place.name, place.value) = (later.name, later.value);
            place.open[1] = later.open[1];
        }
        places
    }

    /// The member that starts with token `index`. In a run of these (`value:value:x`)
    /// only the first is a key.
    fn first_member(&self, index: usize) -> Option<Member> {
        let before = index.checked_sub(1).map(|before| &self.all[before]);
        let in_run = before.is_some_and(|before| {
            matches!(before.kind, Kind::Mark(b':' | b'=')) && before.next > index
        });
        self.member(index).filter(|_| !in_run)
    }

    /// What `member` is to a secret, if it is either: its name or its value.
    fn role(&self, member: &Member) -> Option<&'static str> {
        let key = &self.text[member.key.clone()];
        let roles = ["name", "key", "value"];
        roles
            .into_iter()
            .find(|role| key.eq_ignore_ascii_case(role))
    }

    /// The value of the object with a member at `index` that names it or holds it.
    fn of_object(
        &self,
        index: usize,
        place: Place,
        source: Option<&Neighbours>,
        named: &mut HashSet<usize>,
    ) -> Option<Range<usize>> {
        let first = self.first_member(index)?;
        let first_value = self.past_breaks(first.value);
        let (name, value) = match self.role(&first)? {
            "value" if named.contains(&first_value) => return None,
            "value" => (place.name, first.value),
            _ => (Some(first_value), place.value?),
        };
        let start = self.past_breaks(value);
        named.insert(start);
        let form = place.next.map(|(_, form)| form);
        match name.and_then(|name| self.name(name)) {
            Some(Name::Other) => None,
            Some(Name::Secret) => {
                let written = self.member_value(value, form?, index, source);
                let bare = self.all.get(start)?.kind == Kind::Word;
                let types = bare && name.is_some_and(|name| self.is_type(name));
                written.filter(|_| !types)
            }
            // Where a cut can have taken the name, the value counts as a secret's.
            None if place.open.contains(&true) && form != Some(Form::Lines) => {
                self.covered(&self.item(start)?, source)
            }
            Some(Name::Masked) | None => self.told(start, source?),
        }
    }

    /// The strings of the list that a secret's name at `index` holds. The passes take
    /// its bracket and its first string for the value, so the others are those that
    /// `source` tells.
    fn of_list(&self, index: usize, source: Option<&Neighbours>) -> Vec<Range<usize>> {
        let mut found = Vec::new();
        let named = self.first_member(index).filter(|member| {
            let key = &self.text[member.key.clone()];
            names_secret(key) || is_masked(key)
        });
        let Some(member) = named else {
            return found;
        };
        let start = self.past_breaks(member.value);
        let told = match self.all.get(start) {
            Some(token) if token.kind == Kind::Mark(b'[') => None,
            Some(token) if self.text[token.start..token.end] == *REDACTED_SECRET => match source {
                Some(source) => Some(source.told()),
                None => return found,
            },
            _ => return found,
        };
        let mut at = start + 1;
        loop {
            let item = self.past_breaks(at);
            let Some(next) = self.past_value(item) else {
                break;
            };
            if matches!(self.kind(item), Some(Kind::Quote { .. })) {
                let covered = self.item(item).and_then(|item| self.covered(&item, source));
                let is_told = |value: &Range<usize>| {
                    told.is_none_or(|told| told.holds(&self.text[value.clone()]))
                };
                found.extend(covered.filter(is_told));
            }
            let comma = self.past_breaks(next);
            if !self.is_mark(comma, b",") {
                break;
            }
            at = comma + 1;
        }
        found
    }

    /// What to cover of the value at token `index`, right behind its separator, of an
    /// object of this `form` that starts with token `from`.
    fn member_value(
        &self,
        index: usize,
        form: Form,
        from: usize,
        source: Option<&Neighbours>,
    ) -> Option<Range<usize>> {
        let start = self.past_breaks(index);
        let item = self.item(start)?;
        let Some(next) = item.next else {
            // Of what no quote closes, only the first word is covered.
            return self.covered(&item, source);
        };
        match form {
            Form::Commas if item.quote.is_some() => self.in_collection(next),
            // Not the end of a function's parameters (`key: Key, value: Value)`).
            Form::Commas => {
                let after = self.past_breaks(next);
                let after = after + usize::from(self.is_mark(after, b","));
                self.in_collection(next) && !self.is_mark(self.past_breaks(after), b")")
            }
            Form::Tag => item.quote.is_some(),
            Form::Lines if start != index => false,
            Form::Lines if item.quote.is_none() => {
                let value = self.line_value(start, from)?;
                let one_word = value == item.content;
                return if one_word {
                    self.covered(&item, source)
                } else {
                    Some(value)
                };
            }
            Form::Lines => self.ends_line(next, from),
        }
        .then(|| self.covered(&item, source))
        .flatten()
    }

    /// What the value at `index` names.
    fn name(&self, index: usize) -> Option<Name> {
        let item = self.item(index)?;
        let name = self.name_text(index);
        // The last part of a path (`/prod/db/password`).
        let last = name.map(|name| name.rsplit('/').next().unwrap_or(name));
        let is_path = |name: &str| name.bytes().all(|b| is_key_byte(b) || b == b'/');
        Some(
            if name.is_some_and(is_path) && last.is_some_and(names_secret) {
                Name::Secret
            } else if is_masked(&self.text[item.content]) {
                Name::Masked
            } else {
                Name::Other
            },
        )
    }

    /// Whether the name at `index` is no more than a word that also names a type or a
    /// variable: `{ key: Key, value: Value }`, `set(key=self._key, value=value)`.
    fn is_type(&self, index: usize) -> bool {
        let is_word = self.kind(index) == Some(Kind::Word);
        let name = self.name_text(index).filter(|_| is_word);
        let last = name.and_then(|name| name.rsplit('.').next());
        last.is_some_and(|name| {
            let name = name.trim_matches('_');
            name.eq_ignore_ascii_case("key") || name.eq_ignore_ascii_case("token")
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

    /// The password in the list that starts at `index` and with a program whose `-p`
    /// takes one: `["mysql", "-px"]`, `["docker", "login", "-p", "x"]`.
    fn of_program(&self, index: usize, source: Option<&Neighbours>) -> Option<Range<usize>> {
        let mut at = self.past_breaks(index + 1);
        let program = self.string(at)?.rsplit('/').next()?;
        let registry = matches!(program, "docker" | "podman" | "nerdctl");
        // Whether `-p` takes a password by now, and whether the next item can be it.
        let (mut logs_in, mut apart) = match program {
            "sshpass" => (true, true),
            "mysql" | "mysqldump" | "mysqladmin" | "mariadb" | "mariadb-dump" => (true, false),
            _ if registry => (false, false),
            _ => return None,
        };
        for _ in 0..MAX_ITEMS {
            let comma = self.past_breaks(self.item(at)?.next?);
            at = self.past_breaks(comma + 1);
            let item = self.string(at).filter(|_| self.is_mark(comma, b","))?;
            if registry && item == "login" {
                (logs_in, apart) = (true, true);
            }
            let Some(value) = item.strip_prefix("-p").filter(|_| logs_in) else {
                continue;
            };
            if !value.is_empty() {
                let content = self.item(at)?.content;
                let value = content.start + "-p".len()..content.end;
                return shows(&self.text[value.clone()], char::is_alphanumeric).then_some(value);
            }
            if apart {
                let comma = self.past_breaks(self.item(at)?.next?);
                let is_item = self.is_mark(comma, b",");
                return self
                    .list_item(self.past_breaks(comma + 1), source)
                    .filter(|_| is_item);
            }
        }
        None
    }

    /// What the closed string at `index` holds.
    fn string(&self, index: usize) -> Option<&'a str> {
        let item = self.item(index)?;
        let closed = item.quote.is_some() && item.next.is_some();
        closed.then(|| &self.text[item.content])
    }
}

/// Whether `name`, which can be a flag, ends as the name of a secret does, where the
/// passes read names: from any of its letters on.
fn names_secret(name: &str) -> bool {
    let name = name.trim_start_matches('-');
    !name.is_empty()
        && name.bytes().all(is_key_byte)
        && KeySuffixes::new(name, 0, name.len()).is_secret_from_any()
}

/// Whether the passes left nothing of a name but markers.
fn is_masked(name: &str) -> bool {
    markers(name).next().is_some() && !shows(name, char::is_alphanumeric)
}

/// Whether `value` starts with a URL that has a scheme. The passes leave such a value
/// readable, without the credentials in it.
fn starts_url(value: &str) -> bool {
    let scheme = value
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || b"+.-".contains(b));
    let scheme = &value[..scheme.count()];
    scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && value[scheme.len()..].starts_with("://")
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
