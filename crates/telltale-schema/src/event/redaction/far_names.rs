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

use super::declared_values::merged;
use super::neighbour_values::{can_name_a_secret, named_values};
use super::{MAX_INPUT_BYTES, MAX_MULTILINE_INPUT_BYTES, assignment_places, assignment_spans};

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

impl Values {
    fn of(text: &str) -> Self {
        let mut values = named_values(text);
        let spans = assignment_spans(text).into_iter();
        values.extend(spans.map(|(start, end)| start..end));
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
            true => (text.len() <= MAX_MULTILINE_INPUT_BYTES).then(|| Values::of(text)),
            false => Some(Values::default()),
        });
        let Some(in_field) = in_field else {
            return ClearPart::None;
        };
        if in_field.within(region.clone()).next().is_none() {
            return ClearPart::All;
        }
        let near = Values::of(&text[region.clone()]);
        let is_near = |value: &Range<usize>| {
            value.start >= region.start && {
                let place = (value.start - region.start, value.end - region.start);
                let found = near
                    .0
                    .binary_search_by_key(&place, |(v, _)| (v.start, v.end));
                found.is_ok()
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
/// what is told of those parts. `None` where the text is too long to be read.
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
        Self(if !can_name_a_secret(whole) {
            Some(Vec::new())
        } else if whole.len() <= MAX_MULTILINE_INPUT_BYTES {
            let mut values = named_values(whole);
            let assigned = assignment_places(whole).into_iter();
            values.extend(assigned.map(|(key, end)| key.end..end));
            Some(merged(values))
        } else {
            None
        })
    }

    /// Whether `part`, read alone, tells everything of the values that the whole text
    /// holds at `places`.
    pub fn are_told_by(&self, part: &str, places: &[SamePlace]) -> bool {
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
        let Self(Some(told)) = Self::of(part) else {
            return false;
        };
        held.all(|value| {
            let after = told.partition_point(|other| other.start <= value.start);
            after > 0 && told[after - 1].end >= value.end
        })
    }
}
