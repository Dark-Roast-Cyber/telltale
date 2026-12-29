//! Which values a name tells in an input that was projected, and whether a piece of it
//! tells them on its own. The offsets of a leaf are held once, however many pieces it was
//! cut into, and so is what was read of it.

use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;
use std::ops::Range;

use serde_json::Value;
use telltale_schema::event::{NamedValues, SamePlace};
use unicode_normalization::UnicodeNormalization;

use super::escaped_len;

/// Where the pieces of every variant, and of the history behind the last, stand.
#[derive(Debug, Default, PartialEq)]
pub struct Places {
    pub(super) leaves: Vec<LeafPlace>,
    pub(super) pieces: Vec<Vec<Piece>>,
}

/// A leaf that is held by pieces.
#[derive(Debug, PartialEq)]
pub(super) struct LeafPlace {
    /// The first scalar of the input that the leaf is, and the escaped bytes of each: an
    /// argv is joined out of several, with a blank between them.
    pub scalar: usize,
    pub lengths: Vec<usize>,
}

/// The piece of a leaf that an item of a variant holds.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Piece {
    /// Its leaf in [`Places::leaves`]. The name of a container has none.
    pub leaf: Option<usize>,
    /// Of the leaf's start, repeated ahead of the piece, and the piece in the leaf.
    pub text: Part,
    /// The same of the leaf's text as JSON holds it, escaped.
    pub escaped: Part,
    /// Its text is not the leaf's any more.
    pub rewritten: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Part {
    pub head: usize,
    pub range: Range<usize>,
}

/// `value` as JSON text, normalized, and where in it each scalar stands, in order: of a
/// string what is between its quotes.
fn written(value: &Value) -> (String, Vec<Range<usize>>) {
    fn string(text: &str, out: &mut String) -> Range<usize> {
        let text: String = text.nfc().collect();
        let start = out.len() + 1;
        out.push_str(&Value::String(text).to_string());
        start..out.len() - 1
    }
    fn write(value: &Value, out: &mut String, places: &mut Vec<Range<usize>>) {
        match value {
            Value::Object(map) => {
                out.push('{');
                for (n, (key, member)) in map.iter().enumerate() {
                    if n > 0 {
                        out.push(',');
                    }
                    string(key, out);
                    out.push(':');
                    write(member, out, places);
                }
                out.push('}');
            }
            Value::Array(items) => {
                out.push('[');
                for (n, item) in items.iter().enumerate() {
                    if n > 0 {
                        out.push(',');
                    }
                    write(item, out, places);
                }
                out.push(']');
            }
            Value::String(text) => places.push(string(text, out)),
            other => {
                let start = out.len();
                out.push_str(&other.to_string());
                places.push(start..out.len());
            }
        }
    }
    let (mut out, mut places) = (String::new(), Vec::new());
    write(value, &mut out, &mut places);
    (out, places)
}

/// The values that names tell in an input that was projected.
pub struct ProjectedNames<'a> {
    places: &'a Places,
    pub(super) input: String,
    pub(super) scalars: Vec<Range<usize>>,
    named: NamedValues,
    leaves: Vec<OnceCell<Leaf>>,
    /// By leaf and start: most pieces are in many variants.
    told: RefCell<HashMap<(usize, usize), bool>>,
    goes_on: &'a dyn Fn() -> bool,
}

/// What is read of a leaf once.
struct Leaf {
    /// Its escaped text, and where each of its scalars starts in that.
    escaped: String,
    starts: Vec<usize>,
    /// Its text and the values that names tell there, as it is read by itself, not as
    /// JSON.
    text: OnceCell<Option<(String, NamedValues)>>,
}

impl Leaf {
    fn text(&self, goes_on: &dyn Fn() -> bool) -> Option<&(String, NamedValues)> {
        let read = || {
            let text = serde_json::from_str::<String>(&format!("\"{}\"", self.escaped)).ok()?;
            let named = NamedValues::of_while(&text, goes_on);
            Some((text, named))
        };
        self.text.get_or_init(read).as_ref()
    }
}

impl Places {
    /// What names tell in `input`, which these are of. Reads all of it, and tells nothing
    /// more once `goes_on` says no.
    pub fn names<'a>(&'a self, input: &Value, goes_on: &'a dyn Fn() -> bool) -> ProjectedNames<'a> {
        let (input, scalars) = written(input);
        ProjectedNames {
            places: self,
            named: NamedValues::of_while(&input, goes_on),
            input,
            scalars,
            leaves: self.leaves.iter().map(|_| OnceCell::new()).collect(),
            told: RefCell::default(),
            goes_on,
        }
    }
}

impl ProjectedNames<'_> {
    /// Whether each piece in variant `index`, or in the history behind the last, tells on
    /// its own every value that a name tells in the input. A name can be a member's, which
    /// the text of a rule does not hold, or more than a piece away in the same value.
    pub fn are_told_by(&self, index: usize) -> bool {
        let pieces = self.places.pieces.get(index);
        pieces.is_some_and(|pieces| {
            pieces
                .iter()
                .all(|piece| (self.goes_on)() && self.are_told_in(piece))
        })
    }

    fn are_told_in(&self, piece: &Piece) -> bool {
        let Some(leaf) = piece.leaf else {
            return true;
        };
        let place = (leaf, piece.escaped.range.start);
        if let Some(told) = self.told.borrow().get(&place) {
            return *told;
        }
        let told = self.is_told(leaf, piece).unwrap_or(false);
        self.told.borrow_mut().insert(place, told);
        told
    }

    fn leaf(&self, index: usize) -> &Leaf {
        self.leaves[index].get_or_init(|| {
            let place = &self.places.leaves[index];
            let mut escaped = String::new();
            let mut starts = Vec::with_capacity(place.lengths.len());
            for scalar in &self.scalars[place.scalar..][..place.lengths.len()] {
                if !starts.is_empty() {
                    escaped.push(' ');
                }
                starts.push(escaped.len());
                escaped.push_str(&self.input[scalar.clone()]);
            }
            Leaf {
                escaped,
                starts,
                text: OnceCell::new(),
            }
        })
    }

    /// `None` where the piece is not in the leaf.
    fn is_told(&self, index: usize, piece: &Piece) -> Option<bool> {
        let (leaf, place) = (self.leaf(index), &self.places.leaves[index]);
        let Part { head, range } = &piece.escaped;
        let own = leaf.escaped.get(range.clone())?;
        let mut places = Vec::new();
        for (range, at) in [(0..*head, 0), (range.clone(), *head)] {
            let first = leaf.starts.partition_point(|start| *start <= range.start);
            for scalar in first.saturating_sub(1)..leaf.starts.len() {
                let start = leaf.starts[scalar];
                if start >= range.end {
                    break;
                }
                let from = range.start.max(start);
                let to = range.end.min(start + place.lengths[scalar]);
                if from < to {
                    let in_input = self.scalars[place.scalar + scalar].start + from - start;
                    places.push(SamePlace {
                        in_whole: in_input..in_input + to - from,
                        in_part: at + from - range.start,
                    });
                }
            }
        }
        let part = if piece.rewritten {
            String::new()
        } else {
            format!("{}{own}", leaf.escaped.get(..*head)?)
        };
        if !self.named.are_told_while(&part, &places, self.goes_on) {
            return Some(false);
        }
        if own.len() == leaf.escaped.len() {
            return Some(true);
        }
        let (text, named) = leaf.text(self.goes_on)?;
        let Part { head, range } = &piece.text;
        let part = if piece.rewritten {
            String::new()
        } else {
            format!("{}{}", text.get(..*head)?, text.get(range.clone())?)
        };
        let places = [(0..*head, 0), (range.clone(), *head)];
        let places = places.map(|(in_whole, in_part)| SamePlace { in_whole, in_part });
        Some(named.are_told_while(&part, &places, self.goes_on))
    }
}

/// The bytes that `text` takes in a JSON string.
pub(super) fn escaped_bytes(text: &str) -> usize {
    escaped_len(text) - 2
}
