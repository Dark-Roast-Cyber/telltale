//! The values of secrets that only a neighbour names, which the passes of
//! [`super::run_passes`] do not read as assignments:
//!
//! - an item after a flag in a list: `["--password", "x"]`;
//! - the `value` of an object with a `name` or `key`, in either order, also with a
//!   line for each: `{"name": "DB_PASSWORD", "value": "x"}`;
//! - the value of a secret's name in JSON text inside more strings than the passes
//!   decode (`\\\"password\\\":\\\"x\\\"`), and there also one whose quote the
//!   passes read as a value of its own;
//! - the password of a program whose `-p` takes one: `sshpass -p x ssh`,
//!   `mysql -px`, `["docker", "login", "-p", "x"]`.
//!
//! Like [`super::declared_values`], this reads what the passes leave, and
//! [`super::cover()`] puts a marker over what it finds. It covers the value alone,
//! never what follows it: a value ends where its quote closes. Of one that no quote
//! closes, or that has blanks and reads as a command ([`is_one_item`]), only the
//! first word is covered, so that quotes built to be read the wrong way round hide
//! no command between them.
//!
//! Evidence joins the lines of a text, and must read the same joined as before. So
//! what stands after a value has to show that it is one: `"--token",` or
//! `sshpass -p` can end a line, and the word on the next one is a command.
//!
//! Each quote is read once for its place and at most [`MAX_MEMBERS`] times as the
//! start of a member, so the work is linear in the text.

use std::collections::HashSet;
use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use super::declared_values::{Source, holds, is_quote, shows};
use super::{
    MAX_NAME_DISTANCE_BYTES, REDACTED_SECRET, REPLACEMENT_MARKERS, is_key_byte, is_secret_key,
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
/// The most members of an object read for the one that names its value.
const MAX_MEMBERS: usize = 16;
/// The most quotes and brackets read to pass over one nested object or list.
const MAX_NESTED: usize = 64;

/// What `sshpass` runs. In a text with its lines joined, only this after the word
/// behind `sshpass -p` tells that the word is not the next line's command.
const REMOTE_PROGRAMS: [&str; 6] = ["ssh", "scp", "sftp", "rsync", "ssh-copy-id", "autossh"];

/// The start of an object's member that names a value or holds it, up to its
/// value. A quoted key has the same quote at both ends.
static MEMBER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:\\*["'])?\b(?:(?P<name>name|key)|value)\b(?:\\*["'])?\s*[:=]"#)
        .expect("member regex")
});

/// A scheme alone, or one or the marker over one right behind a letter that is not
/// ASCII.
static SCHEME_BESIDE_SCRIPT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:basic|bearer)$|[^\x00-\x7F](?:basic$|bearer$|\[redacted-secret\])")
        .expect("scheme regex")
});

/// A quote with the backslashes before it.
#[derive(Clone, Copy)]
struct Quote {
    /// The offset of the quote itself.
    at: usize,
    slashes: usize,
    /// In how many strings the string it opens or closes stands.
    depth: usize,
    mark: u8,
    /// The index of the quote that closes a string opened here.
    close: Option<usize>,
}

impl Quote {
    /// Where the string that this quote closes ends.
    fn content_end(&self) -> usize {
        self.at - ((1 << self.depth) - 1)
    }
}

/// A text with its quotes, in order.
struct Quoted<'a> {
    text: &'a str,
    quotes: Vec<Quote>,
}

/// What stands in value position.
enum Item {
    /// The string that this quote opens.
    String(usize),
    /// A bare word, such as a number.
    Bare(Range<usize>),
}

/// The ranges of `text` to cover, in no order. `source` tells the values whose
/// names the passes masked or a cut left out.
pub(super) fn neighbour_values(text: &str, source: &Source) -> Vec<Range<usize>> {
    let quoted = Quoted::new(text);
    let mut spans = quoted.after_flags();
    spans.extend(quoted.of_objects(Some(source)));
    spans.extend(quoted.of_deep_names());
    spans.extend(quoted.of_password_options());
    // A marker before a separator would read as a secret's name, and what follows
    // as its value.
    // A letter of another script keeps the passes from reading a scheme and its
    // credential beside it. A marker over the scheme alone would take away what still
    // tells the credential ([`super::cover::beside_script`]).
    spans.retain(|span| {
        let after = text[span.end..]
            .trim_start_matches(|c: char| c.is_whitespace() || is_quote(c) || c == '\\');
        !after.starts_with([':', '=']) && !SCHEME_BESIDE_SCRIPT_RE.is_match(&text[span.clone()])
    });
    spans
}

/// The values of objects in `text` that a secret's name beside them tells, as they
/// are written there, with each run of whitespace as one blank.
pub(super) fn named_values(text: &str) -> HashSet<String> {
    let spans = Quoted::new(text).of_objects(None);
    spans.into_iter().map(|span| blanks(&text[span])).collect()
}

fn blanks(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

impl<'a> Quoted<'a> {
    fn new(text: &'a str) -> Self {
        let bytes = text.as_bytes();
        let mut quotes = Vec::new();
        let mut slashes = 0;
        for (at, byte) in bytes.iter().enumerate() {
            match byte {
                b'\\' => {
                    slashes += 1;
                    continue;
                }
                b'"' | b'\'' => quotes.push(Quote {
                    at,
                    slashes,
                    // The backslashes of the string's own text come before those
                    // of the quote, in pairs at the string's depth.
                    depth: (slashes + 1).trailing_zeros() as usize,
                    mark: *byte,
                    close: None,
                }),
                _ => {}
            }
            slashes = 0;
        }
        // The next quote of a kind at the same depth closes a string, unless one
        // of the strings around it ends first.
        let mut next = [[None; MAX_DEPTH + 1]; 2];
        for index in (0..quotes.len()).rev() {
            let quote = &mut quotes[index];
            if quote.depth > MAX_DEPTH {
                continue;
            }
            let next = &mut next[usize::from(quote.mark == b'\'')];
            quote.close = next[quote.depth].replace(index);
            next[quote.depth + 1..].fill(None);
        }
        Self { text, quotes }
    }

    /// The string that the quote at `index` opens, where one closes it.
    fn content(&self, index: usize) -> Option<&'a str> {
        let quote = &self.quotes[index];
        let close = &self.quotes[quote.close?];
        Some(&self.text[quote.at + 1..close.content_end()])
    }

    /// The quote that opens a string at `at`, its backslashes included.
    fn opens_at(&self, at: usize) -> Option<usize> {
        let index = self.quotes.partition_point(|quote| quote.at < at);
        let quote = self.quotes.get(index)?;
        let opens = quote.depth <= MAX_DEPTH
            && quote.slashes + 1 == 1 << quote.depth
            && quote.at - quote.slashes == at;
        opens.then_some(index)
    }

    /// Whether what follows the value that ends at `at` is more of its list or object.
    fn in_collection(&self, at: usize) -> bool {
        self.text[self.past_blanks(at)..].starts_with([',', ']', '}', ')'])
    }

    /// Whether what follows the value that ends at `at` is more of its object, not the
    /// end of a function's parameters (`key: Key, value: Value)`).
    fn in_object(&self, at: usize) -> bool {
        let next = self.past(at, ",").unwrap_or_else(|| self.past_blanks(at));
        self.in_collection(at) && !self.text[next..].starts_with(')')
    }

    /// Whether the text from `from` to `to` spans lines, also with escaped breaks.
    fn spans_lines(&self, from: usize, to: usize) -> bool {
        let gap = &self.text[from..to];
        gap.contains(['\n', '\r']) || gap.contains("\\n") || gap.contains("\\r")
    }

    /// Whether the value from `start` to `end` is alone behind its separator on a
    /// line of its own, up to a comment.
    fn ends_line(&self, start: usize, end: usize) -> bool {
        let before = self.text[..start].trim_end_matches([' ', '\t']);
        let after = self.text[end..].trim_start_matches([' ', '\t']);
        let slashes = after.len() - after.trim_start_matches('\\').len();
        before.ends_with([':', '='])
            && (after.starts_with(['\n', '\r', '#']) && slashes == 0
                || after.is_empty()
                || slashes > 0 && after[slashes..].starts_with(['n', 'r']))
    }

    /// The offset after `item`, where it ends.
    fn end(&self, item: &Item) -> Option<usize> {
        match item {
            Item::String(index) => Some(self.quotes[self.quotes[*index].close?].at + 1),
            Item::Bare(word) => Some(word.end),
        }
    }

    /// The offset after the blanks at `at`, also ones written as escapes (`\n`).
    fn past_blanks(&self, mut at: usize) -> usize {
        let bytes = self.text.as_bytes();
        loop {
            let rest = &self.text[at..];
            let blank = rest.len() - rest.trim_start().len();
            let slashes = bytes[at..].iter().take_while(|b| **b == b'\\').count();
            at += if blank > 0 {
                blank
            } else if slashes > 0 && matches!(bytes.get(at + slashes), Some(b'n' | b'r' | b't')) {
                slashes + 1
            } else {
                return at;
            };
        }
    }

    /// `at` after blanks and the one of `separators` behind them, if any.
    fn past(&self, at: usize, separators: &str) -> Option<usize> {
        let at = self.past_blanks(at);
        let next = self.text[at..].chars().next()?;
        separators.contains(next).then(|| self.past_blanks(at + 1))
    }

    /// The item at `at`: a string, or a bare word that is a value.
    fn item(&self, at: usize) -> Option<Item> {
        if let Some(index) = self.opens_at(at) {
            return Some(Item::String(index));
        }
        let rest = &self.text[at..];
        let length = rest
            .find(|c: char| c.is_whitespace() || ",;}])\"'\\({[|&".contains(c))
            .unwrap_or(rest.len());
        (length > 0).then_some(Item::Bare(at..at + length))
    }

    /// What to cover of `item`, if it shows anything.
    fn covered(&self, item: Item) -> Option<Range<usize>> {
        let index = match item {
            Item::String(index) => index,
            Item::Bare(word) => {
                let text = &self.text[word.clone()];
                let literal = ["null", "true", "false", "none", "undefined"]
                    .iter()
                    .any(|literal| text.eq_ignore_ascii_case(literal));
                return (!literal && shows(text, char::is_alphanumeric)).then_some(word);
            }
        };
        let quote = &self.quotes[index];
        let after = quote
            .close
            .and_then(|close| self.text[self.quotes[close].at + 1..].chars().next());
        // What a word is glued to closes no value.
        let glued = after.is_some_and(|next| next.is_alphanumeric() || "_$".contains(next));
        let content = self.content(index).filter(|_| !glued);
        self.covered_text(quote.at + 1, content)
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

    /// The items after flags that name a secret (`"--password", "x"`) in a list.
    fn after_flags(&self) -> Vec<Range<usize>> {
        let flags = self.quotes.iter().filter_map(|quote| {
            let flag = &self.text[quote.at + 1..];
            if !flag.starts_with("--") {
                return None;
            }
            let close = &self.quotes[quote.close?];
            let flag = &self.text[quote.at + 1..close.content_end()];
            if !names_secret(flag) && !is_masked(flag) {
                return None;
            }
            let at = close.at + 1;
            let next = self.past(at, ",")?;
            // Another flag is no value.
            let index = self.opens_at(next)?;
            let value = &self.quotes[index];
            let same = value.depth == quote.depth && !self.text[value.at + 1..].starts_with("--");
            let item = Item::String(index);
            let is_item = same && self.end(&item).is_none_or(|end| self.in_collection(end));
            is_item.then(|| self.covered(item)).flatten()
        });
        flags.collect()
    }

    /// The values of objects whose `name` or `key` is a secret's. With `source`,
    /// also those whose name the text does not show, where the source has one.
    fn of_objects(&self, source: Option<&Source>) -> Vec<Range<usize>> {
        let mut spans = Vec::new();
        // The values that a name before them was read for.
        let mut named = HashSet::new();
        for member in MEMBER_RE.captures_iter(self.text) {
            let found = member.get(0).expect("whole match");
            let is_name = member.name("name").is_some();
            let Some(first) = self.member(found.start()) else {
                continue;
            };
            let value = self.past_blanks(found.end());
            if first != value {
                continue;
            }
            let mut name = is_name.then(|| self.name(value)).flatten();
            let mut held = (!is_name).then_some(value);
            if held.is_some_and(|value| named.contains(&value)) {
                continue;
            }
            let mut at = value;
            // Whether a line break, not a comma, parts any two of the members.
            let mut in_lines = false;
            for _ in 0..MAX_MEMBERS {
                if name.is_some() && held.is_some() {
                    break;
                }
                let Some(end) = self.past_item(at) else {
                    break;
                };
                let next = match self.past(end, ",") {
                    Some(next) => next,
                    None => {
                        let next = self.past_blanks(end);
                        if !self.spans_lines(end, next) {
                            break;
                        }
                        in_lines = true;
                        next
                    }
                };
                if next - value > MAX_NAME_DISTANCE_BYTES {
                    break;
                }
                let Some(value) = self.member(next) else {
                    break;
                };
                let quoting = |c: char| is_quote(c) || c == '\\';
                let key = self.text[next..value].trim_start_matches(quoting);
                let key = &key[..key.bytes().take_while(|byte| is_key_byte(*byte)).count()];
                let is = |name: &str| key.eq_ignore_ascii_case(name);
                if !is_name && (is("name") || is("key")) {
                    name = self.name(value).filter(|name| *name != Name::Other);
                } else if is_name && is("value") {
                    held = Some(value);
                }
                at = value;
            }
            let Some(value) = held else {
                continue;
            };
            named.insert(value);
            let Some(item) = self.item(value) else {
                continue;
            };
            // Where no quote closes it, only its first word is covered.
            let is_value = self.end(&item).is_none_or(|end| {
                self.ends_line(value, end) && (in_lines || name.is_none())
                    || !in_lines && self.in_object(end)
            });
            let Some(span) = self.covered(item).filter(|_| is_value) else {
                continue;
            };
            let in_source = || {
                source.is_some_and(|source| {
                    holds(source.named_values(), &blanks(&self.text[span.clone()])).unwrap_or(true)
                })
            };
            let secret = match name {
                Some(Name::Secret) => true,
                Some(Name::Other) => false,
                Some(Name::Masked) | None => in_source(),
            };
            if secret {
                spans.push(span);
            }
        }
        spans
    }

    /// Where the value of the member that starts at `at` starts, if one does.
    fn member(&self, at: usize) -> Option<usize> {
        let key_end = match self.opens_at(at) {
            Some(index) => {
                let key = self.content(index)?;
                let is_key = !key.is_empty() && !key.contains(['\r', '\n']);
                self.quotes[self.quotes[index].close.filter(|_| is_key)?].at + 1
            }
            None => {
                let bytes = &self.text.as_bytes()[at..];
                let length = bytes.iter().take_while(|byte| is_key_byte(**byte)).count();
                (length > 0).then_some(at + length)?
            }
        };
        self.past(key_end, ":=")
    }

    /// What the string at `at` names.
    fn name(&self, at: usize) -> Option<Name> {
        let name = match self.item(at)? {
            Item::String(index) => self.content(index)?,
            Item::Bare(word) => &self.text[word],
        };
        Some(if names_secret(name) {
            Name::Secret
        } else if is_masked(name) {
            Name::Masked
        } else {
            Name::Other
        })
    }

    /// The offset after the value at `at`: a string, a bare word, or a list or an
    /// object with all in it.
    fn past_item(&self, at: usize) -> Option<usize> {
        let mut open = 0usize;
        let mut at = at;
        for _ in 0..MAX_NESTED {
            at = self.past_blanks(at);
            match self.text.as_bytes().get(at)? {
                b'{' | b'[' if !self.text[at..].starts_with(REDACTED_SECRET) => {
                    open += 1;
                    at += 1;
                }
                b'}' | b']' if open > 0 => {
                    open -= 1;
                    at += 1;
                }
                b',' | b':' if open > 0 => at += 1,
                b'[' => at += REDACTED_SECRET.len(),
                _ => match self.item(at)? {
                    Item::String(index) => at = self.quotes[self.quotes[index].close?].at + 1,
                    Item::Bare(word) => at = word.end,
                },
            }
            if open == 0 {
                return Some(at);
            }
        }
        None
    }

    /// The values after names in strings deeper than the passes decode.
    fn of_deep_names(&self) -> Vec<Range<usize>> {
        let mut spans = Vec::new();
        for (index, quote) in self.quotes.iter().enumerate() {
            if quote.slashes == SPLIT_QUOTE_SLASHES {
                let opening = quote.at - quote.slashes;
                // The passes took this quote's first backslashes for a value.
                if self.text[..opening].ends_with(REDACTED_SECRET) {
                    spans.extend(self.behind_split_quote(index));
                    continue;
                }
            }
            if quote.depth < FIRST_UNREAD_DEPTH || quote.slashes + 1 != 1 << quote.depth {
                continue;
            }
            let Some(name) = self.content(index).filter(|name| names_secret(name)) else {
                continue;
            };
            let close = quote.close.expect("content has a close");
            let Some(value) = self.past(self.quotes[close].at + 1, ":") else {
                continue;
            };
            // The `key` of an object can name what its `value` holds.
            let names_other =
                name.eq_ignore_ascii_case("key") && matches!(self.name(value), Some(Name::Secret));
            let is_value = |item: &Item| match item {
                Item::String(_) => true,
                Item::Bare(word) => self.in_collection(word.end),
            };
            if !names_other {
                let item = self.item(value).filter(is_value);
                spans.extend(item.and_then(|item| self.covered(item)));
            }
        }
        spans
    }

    /// The value behind a marker that the passes put over the first backslashes of
    /// its quote, the one at `index`: `[redacted-secret]\\\"x\\\\\\\"`. The quote
    /// that closes it still has all of its own.
    fn behind_split_quote(&self, index: usize) -> Option<Range<usize>> {
        let quote = &self.quotes[index];
        let start = quote.at + 1;
        let close = self.quotes[index + 1..]
            .iter()
            .find(|next| next.mark == quote.mark)
            .filter(|next| next.slashes > quote.slashes)
            .filter(|next| (FIRST_UNREAD_DEPTH..=MAX_DEPTH).contains(&next.depth))?;
        let content = &self.text[start..close.content_end().max(start)];
        let starts_value = content
            .chars()
            .next()
            .is_some_and(|next| !",:;|&)]}".contains(next));
        starts_value
            .then(|| self.covered_text(start, Some(content)))
            .flatten()
    }

    /// The passwords after `-p` of the programs in [`Program`].
    fn of_password_options(&self) -> Vec<Range<usize>> {
        let mut spans = Vec::new();
        let mut program = None;
        let mut at = 0;
        let ends_word = |c: char| c.is_whitespace() || "\"'\\,[]();|&{}<>`".contains(c);
        while let Some(next) = self.text[at..].chars().next() {
            if ends_word(next) {
                if "();|&{}\r\n`".contains(next) {
                    program = None;
                }
                at += next.len_utf8();
                continue;
            }
            let rest = &self.text[at..];
            let word = &rest[..rest.find(ends_word).unwrap_or(rest.len())];
            let start = at;
            at += word.len();
            let base = word.rsplit('/').next().unwrap_or(word);
            if let Some(found) = Program::of(base) {
                program = Some(found);
                continue;
            }
            let Some(current) = &mut program else {
                continue;
            };
            if let Program::Registry { login } = current {
                *login |= word == "login";
            }
            let Some(joined) = word.strip_prefix("-p") else {
                continue;
            };
            // The quote right before the option, which can open a string around it.
            let open = self.quotes.partition_point(|quote| quote.at < start);
            let open = open
                .checked_sub(1)
                .filter(|index| self.quotes[*index].at + 1 == start);
            let value = if joined.is_empty() {
                let closes = open.and_then(|open| self.quotes[open].close);
                let quote = self
                    .opens_at(at)
                    .filter(|quote| current.takes_joined() && Some(*quote) != closes);
                let after = || self.next_word(at, current);
                quote.map(Item::String).or_else(after)
            } else if current.takes_joined() && !joined.starts_with('-') {
                // In a quoted word, up to its quote.
                let quoted = open
                    .and_then(|index| self.content(index))
                    .filter(|content| !content.contains(char::is_whitespace));
                let value = start + "-p".len();
                let end = quoted.map_or_else(
                    || {
                        let rest = &self.text[value..];
                        let end =
                            rest.find(|c: char| c.is_whitespace() || "\"'\\;|&)`".contains(c));
                        value + end.unwrap_or(rest.len())
                    },
                    |content| start + content.len(),
                );
                Some(Item::Bare(value..end))
            } else {
                None
            };
            if let Some(span) = value.and_then(|item| self.covered(item)) {
                at = at.max(span.end);
                spans.push(span);
                if current.ends_with_password() {
                    program = None;
                }
            }
        }
        spans
    }

    /// The password of `program` after the option that ends at `at`: the next item of
    /// a list, or the next word of a command where only a password can stand there.
    fn next_word(&self, at: usize, program: &Program) -> Option<Item> {
        if !program.takes_next() {
            return None;
        }
        let close = self.quotes.partition_point(|quote| quote.at < at);
        let closes = self
            .quotes
            .get(close)
            .filter(|quote| quote.depth <= MAX_DEPTH && quote.content_end() == at);
        if let Some(quote) = closes {
            let next = self.past(quote.at + 1, ",")?;
            let item = Item::String(self.opens_at(next)?);
            let is_item = self.end(&item).is_none_or(|end| self.in_collection(end));
            return is_item.then_some(item);
        }
        let next = self.past_blanks(at);
        let item = self.item(next).filter(|_| next > at)?;
        let end = self.end(&item)?;
        let command = self.text[end..].trim_start();
        let word = command.split(char::is_whitespace).next()?;
        let base = word.rsplit('/').next()?;
        let runs = command.len() < self.text.len() - end
            && matches!(program, Program::Sshpass)
            && REMOTE_PROGRAMS.contains(&base);
        runs.then_some(item)
    }
}

/// What the `name` or `key` of an object says of its value.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Name {
    Secret,
    /// The passes put a marker over it.
    Masked,
    Other,
}

/// Whether `name`, which can be a flag, is a secret's.
fn names_secret(name: &str) -> bool {
    let name = name.trim_start_matches('-');
    !name.is_empty() && name.bytes().all(is_key_byte) && is_secret_key(name)
}

/// Whether `content`, of several words, reads as one item: not as a command, nor as
/// the text between two strings where a quote was taken for the opening one. Such
/// text starts with a blank, spans lines, separates commands, or holds the other
/// quotes that close and open around it.
fn is_one_item(content: &str) -> bool {
    let breaks = [";", "|", "&", "`", "$(", "\n", "\r", r"\n", r"\r"];
    let quotes = |quote| content.matches(quote).count() < 2;
    !content.starts_with(char::is_whitespace)
        && !breaks.iter().any(|end| content.contains(end))
        && quotes('"')
        && quotes('\'')
}

/// Whether the passes left nothing of a name but markers.
fn is_masked(name: &str) -> bool {
    REPLACEMENT_MARKERS
        .iter()
        .any(|marker| name.contains(marker))
        && !shows(name, char::is_alphanumeric)
}

/// A program whose `-p` takes a password. Of others it is a port, a path or a
/// question.
enum Program {
    /// `sshpass -p x` and `sshpass -px`, then one of [`REMOTE_PROGRAMS`].
    Sshpass,
    /// `mysql -px`. After `-p x` the `x` is a database.
    Mysql,
    /// `docker login -p x`.
    Registry { login: bool },
}

impl Program {
    fn of(word: &str) -> Option<Self> {
        let word = word.strip_suffix(".exe").unwrap_or(word);
        Some(match word {
            "sshpass" => Self::Sshpass,
            "mysql" | "mysqldump" | "mysqladmin" | "mysqlimport" | "mysqlcheck" | "mysqlshow"
            | "mariadb" | "mariadb-dump" | "mariadb-admin" => Self::Mysql,
            "docker" | "podman" | "nerdctl" => Self::Registry { login: false },
            _ => return None,
        })
    }

    fn takes_joined(&self) -> bool {
        !matches!(self, Self::Registry { login: false })
    }

    fn takes_next(&self) -> bool {
        matches!(self, Self::Sshpass | Self::Registry { login: true })
    }

    fn ends_with_password(&self) -> bool {
        matches!(self, Self::Sshpass)
    }
}
