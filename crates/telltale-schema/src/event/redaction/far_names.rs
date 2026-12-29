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

use super::neighbour_values::{can_name_a_secret, named_values};
use super::{MAX_INPUT_BYTES, MAX_MULTILINE_INPUT_BYTES, assignment_spans};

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
