//! Values whose name is too far from them: evidence of a long field is redacted from a
//! region around its hit, which need not hold the name of a value in it. Each string of
//! a list can stand any distance behind the secret's name that holds it
//! (`{"token": ["…", "…"]}`).
//!
//! The values that names tell are found once in the whole field, by position. The
//! redaction of a region masks those that the region alone tells at the same place.
//! An excerpt that can show a part of any other is withheld, and so is one of a field
//! that can name a secret and is too long to be read. Every other stays as it is.
//!
//! None of this is charged to a caller's work budget, which decides what a scan reports.

use std::cell::OnceCell;
use std::ops::Range;

use super::curl_passwords::curl_passwords;
use super::declared_values::merged;
use super::neighbour_values::{MAX_DEPTH, can_name_a_secret, named_values};
use super::{MAX_INPUT_BYTES, MAX_MULTILINE_INPUT_BYTES, REDACTED_SECRET, assignment_places};

/// Where a field holds values that names tell, for each of its excerpts: in order, or
/// `None` where that is not known.
#[doc(hidden)]
#[derive(Debug, Default)]
pub struct FarNames(OnceCell<Option<Values>>);

/// Ranges in order of their start, each with the furthest end of those up to it.
#[derive(Debug, Default)]
struct Values(Vec<(Range<usize>, usize)>);

/// The part of a region around its hit that holds no value with a far name.
pub(super) enum ClearPart {
    All,
    /// The hit is in such a value, or nothing tells where they are.
    None,
    Between(Range<usize>),
}

/// How often markers are put over what is found, to find what they name.
const MAX_ROUNDS: usize = 8;

/// An assignment: its key up to its value, and its end.
type Assigned = (Range<usize>, usize);

/// The values that a neighbour names in `text`, and its assignments. Redaction reads its own
/// marker as a secret's name, so a value that stands where a name does is the name of the
/// list behind it: `password: {"value": ["…", "…"]}`.
///
/// `None` where that cannot be told: these go on, a quote is in more strings than are
/// read, or `goes_on` says no.
fn told_values(
    text: &str,
    goes_on: &dyn Fn() -> bool,
) -> Option<(Vec<Range<usize>>, Vec<Assigned>)> {
    if text.contains(&"\\".repeat((1 << (MAX_DEPTH + 1)) - 1)) {
        return None;
    }
    let mut values = named_values(text, goes_on)?;
    let assigned = assignment_places(text, goes_on)?;
    let names = assigned.iter();
    let names = names.flat_map(|(key, end)| names_at(text, key.end..*end));
    let mut names: Vec<_> = names.collect();
    for _ in 0..MAX_ROUNDS {
        names.extend(values.iter().cloned());
        names.sort_unstable_by_key(|name| (name.start, name.end));
        names.dedup_by(|next, name| {
            let is_in = next.start < name.end || next == name;
            name.end = if is_in {
                name.end.max(next.end)
            } else {
                name.end
            };
            is_in
        });
        // The text with the markers, and where each part between them starts in both.
        let mut marked = String::with_capacity(text.len());
        let mut parts = vec![(0, 0)];
        let mut read_to = 0;
        for name in &names {
            marked.push_str(&text[read_to..name.start]);
            parts.push((marked.len(), name.start));
            marked.push_str(REDACTED_SECRET);
            parts.push((marked.len(), name.end));
            read_to = name.end;
        }
        marked.push_str(&text[read_to..]);
        let source = |at: usize| {
            let part = parts.partition_point(|(start, _)| *start <= at) - 1;
            let (start, in_text) = parts[part];
            let end = parts.get(part + 1).map_or(text.len(), |(_, end)| *end);
            (in_text + at - start).min(end)
        };
        let known = |value: &Range<usize>| {
            let name = names.partition_point(|name| name.end < value.end);
            let name = names.get(name);
            name.is_some_and(|name| name.start <= value.start)
        };
        let found = named_values(&marked, goes_on)?.into_iter();
        let found = found.map(|value| source(value.start)..source(value.end));
        let found: Vec<_> = found.filter(|value| !known(value)).collect();
        if found.is_empty() {
            return Some((values, assigned));
        }
        values.extend(found);
    }
    None
}

/// What redaction puts a marker over for a value at `value`, without its quotes, and
/// where that ends in the start of an object or a list, the name or item behind it.
fn names_at(text: &str, value: Range<usize>) -> impl Iterator<Item = Range<usize>> {
    let is_open = |c: char| c.is_whitespace() || "{[(".contains(c);
    let held = &text[value.clone()];
    let own = held.trim_start_matches(is_open);
    let own = (!own.is_empty()).then(|| value.end - own.len());
    let opens = held.trim_end().ends_with(['{', '[', '(']);
    let behind = text[value.end..].trim_start_matches(is_open);
    let behind = opens.then(|| text.len() - behind.len());
    let own = own.map(|start| (start, value.end));
    let behind = behind.map(|start| (start, start));
    let names = own.into_iter().chain(behind);
    names.map(|(start, least)| {
        let end = word_end(text, start);
        if is_quoted(text, start) {
            start + 1..end
        } else {
            start..end.max(least)
        }
    })
}

fn is_quoted(text: &str, at: usize) -> bool {
    text[at..].starts_with(['\'', '"', '`'])
}

/// Where the string or word at `start` ends, without the quote that closes it.
fn word_end(text: &str, start: usize) -> usize {
    let rest = &text[start..];
    let end = if is_quoted(text, start) {
        let mut is_escaped = false;
        let quote = rest.chars().next();
        let end = rest[1..].find(|c| {
            let ends = Some(c) == quote && !is_escaped;
            is_escaped = c == '\\' && !is_escaped;
            ends
        });
        end.map_or(1, |end| end + 1)
    } else {
        let end = rest.find(|c: char| c.is_whitespace() || ":=,]})".contains(c));
        end.unwrap_or(rest.len())
    };
    start + end
}

impl Values {
    fn of(text: &str) -> Option<Self> {
        let (mut values, assigned) = told_values(text, &|| true)?;
        values.extend(assigned.into_iter().map(|(key, end)| key.start..end));
        Some(Self::in_order(values))
    }

    fn in_order(mut values: Vec<Range<usize>>) -> Self {
        values.sort_unstable_by_key(|value| (value.start, value.end));
        values.dedup();
        let mut furthest = 0;
        let values = values.into_iter().map(|value| {
            furthest = furthest.max(value.end);
            (value, furthest)
        });
        Self(values.collect())
    }

    /// Those that `range` holds a part of.
    fn within(&self, range: Range<usize>) -> impl Iterator<Item = &Range<usize>> {
        let first = self.0.partition_point(|(_, end)| *end <= range.start);
        let values = self.0[first..].iter().map(|(value, _)| value);
        values
            .take_while(move |value| value.start < range.end)
            .filter(move |value| value.end > range.start)
    }
}

impl FarNames {
    /// Of `region` in `text`, the field, which was cut around `hit`.
    pub(super) fn clear_part(
        &self,
        text: &str,
        region: Range<usize>,
        hit: Option<&Range<usize>>,
    ) -> ClearPart {
        // Nothing is cut from a shorter field before it is redacted.
        if text.len() <= MAX_INPUT_BYTES || region.is_empty() {
            return ClearPart::All;
        }
        let in_field = self.0.get_or_init(|| match can_name_a_secret(text) {
            true if text.len() > MAX_MULTILINE_INPUT_BYTES => None,
            true => Values::of(text),
            false => Some(Values::in_order(curl_passwords(text))),
        });
        let Some(in_field) = in_field else {
            return ClearPart::None;
        };
        if in_field.within(region.clone()).next().is_none() {
            return ClearPart::All;
        }
        let near = Values::of(&text[region.clone()]).unwrap_or_default();
        let is_near = |value: &Range<usize>| {
            value.start >= region.start && {
                let place = (value.start - region.start, value.end - region.start);
                let first = near.0.partition_point(|(v, _)| v.start < place.0);
                let same = near.0[first..].iter().map(|(v, _)| v);
                let mut same = same.take_while(|v| v.start == place.0);
                let region = &text[region.clone()];
                // One that goes on behind the region is told up to its end.
                same.any(|v| {
                    v.end == place.1 || place.1 > region.len() && region[v.end..].trim().is_empty()
                })
            }
        };
        let hit = hit.cloned().unwrap_or(region.start..region.start);
        let mut clear = region.clone();
        for value in in_field.within(region.clone()).filter(|v| !is_near(v)) {
            if value.end <= hit.start {
                clear.start = clear.start.max(value.end);
            } else if value.start >= hit.end {
                clear.end = clear.end.min(value.start);
            } else {
                return ClearPart::None;
            }
        }
        if clear == region {
            ClearPart::All
        } else if clear.start < clear.end {
            ClearPart::Between(clear)
        } else {
            // A cut left the hit out of the region.
            ClearPart::None
        }
    }
}

/// Where the values that names tell stand in a text of which only parts were read, for
/// what is told of those parts. `None` where that cannot be told.
#[doc(hidden)]
#[derive(Debug)]
pub struct NamedValues(Option<Vec<Range<usize>>>);

/// The same text in a whole and in a part of it.
#[doc(hidden)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SamePlace {
    pub in_whole: Range<usize>,
    /// Where it starts in the part.
    pub in_part: usize,
}

impl NamedValues {
    pub fn of(whole: &str) -> Self {
        Self::of_while(whole, &|| true)
    }

    /// The same where `goes_on` is asked again and again. Once it says no, reading ends and
    /// nothing can be told.
    pub fn of_while(whole: &str, goes_on: &dyn Fn() -> bool) -> Self {
        Self(if !can_name_a_secret(whole) {
            Some(merged(curl_passwords(whole)))
        } else if whole.len() <= MAX_MULTILINE_INPUT_BYTES {
            told_values(whole, goes_on).map(|(mut values, assigned)| {
                values.extend(assigned.into_iter().map(|(key, end)| key.end..end));
                merged(values)
            })
        } else {
            None
        })
    }

    /// Whether `part`, read alone, tells everything of the values that the whole text
    /// holds at `places`.
    pub fn are_told_by(&self, part: &str, places: &[SamePlace]) -> bool {
        self.are_told_while(part, places, &|| true)
    }

    /// The same as [`Self::of_while`] reads.
    pub fn are_told_while(
        &self,
        part: &str,
        places: &[SamePlace],
        goes_on: &dyn Fn() -> bool,
    ) -> bool {
        let Some(values) = &self.0 else {
            return false;
        };
        let held = |place: &SamePlace| {
            let (range, at) = (place.in_whole.clone(), place.in_part);
            let first = values.partition_point(|value| value.end <= range.start);
            let values = values[first..].iter();
            let values = values.take_while(move |value| value.start < range.end);
            let range = place.in_whole.clone();
            values.map(move |value| {
                let start = value.start.max(range.start) - range.start + at;
                start..value.end.min(range.end) - range.start + at
            })
        };
        let mut held = places.iter().flat_map(held).peekable();
        if held.peek().is_none() {
            return true;
        }
        let Self(Some(told)) = Self::of_while(part, goes_on) else {
            return false;
        };
        held.all(|value| {
            let after = told.partition_point(|other| other.start <= value.start);
            after > 0 && told[after - 1].end >= value.end
        })
    }
}
