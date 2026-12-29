//! What an excerpt shows of a value whose name is too far from it: evidence of a long
//! field is redacted from a region around its hit, which need not hold the name of a
//! value in it. Each string of a list can stand any distance behind the secret's name
//! that holds it (`{"token": ["…", "…"]}`), and so can the last line of a YAML block.
//!
//! [`PrivacySanitizer::command_excerpt`](super::PrivacySanitizer) stays what it is: what
//! it gives is the most that may be shown, and this only hides more of it. The redaction
//! of the whole field, made once for all of its excerpts, tells what is hidden. A word of
//! an excerpt is in doubt where that shows it less often than the field holds it.
//!
//! Which place of such a word is hidden is never told by looking for the word. A place is
//! tried: in a copy of the field its letters and digits are others of their kind, and
//! nothing else differs. It is shown where the excerpt of the copy differs, and hidden if
//! the redaction of the whole copy does not. A place that is both gets a marker. Places
//! are tried together as long as they agree, and what was learned of one holds for every
//! excerpt of its field.
//!
//! An excerpt is withheld where a doubt is left: the whole field cannot be read to its
//! end, a copy is redacted in another way, or it takes too many of them.
//!
//! None of this is charged to a caller's work budget, which decides what a scan reports.
//! A field without a secret's name is not redacted for it.

use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;

use super::declared_values::merged;
use super::neighbour_values::{
    SHORT_MARKER, beside_all_markers, holds_a_secrets_name, marker_at, named_values, put,
};
use super::record_text::{record_text, withheld};
use super::{
    EXCERPT_REGION_BEFORE_BYTES, EvidenceExcerpt, MAX_INPUT_BYTES, REDACTED_SECRET,
    SanitizationContext, evidence_cut, redact_multiline_full, sanitize_again,
};

/// The copies of a field that are redacted whole, for all of its excerpts.
const MAX_FIELD_COPIES: usize = 8;
/// The copies of a field that its excerpts are made of again, all together.
const MAX_EXCERPT_COPIES: usize = 96;
/// The readings of an excerpt with its new markers before it is withheld.
const MAX_ROUNDS: usize = 4;

/// What the redaction of a whole field tells, for each of its excerpts.
#[doc(hidden)]
#[derive(Debug, Default)]
pub struct FarNames {
    whole: OnceCell<Whole>,
    /// Whether the word at a place is hidden, for those that are known.
    known: RefCell<BTreeMap<usize, bool>>,
    copies: RefCell<usize>,
    excerpt_copies: RefCell<usize>,
}

#[derive(Debug)]
enum Whole {
    /// It holds no secret's name.
    Plain,
    /// Redaction does not read it to its end.
    Unread,
    Read {
        redacted: String,
        /// How often the field holds each word, and its redaction shows it.
        words: HashMap<String, (usize, usize)>,
        /// Named values without a letter or a digit, which no copy can tell.
        signs: Vec<Range<usize>>,
    },
}

impl Whole {
    fn of(text: &str) -> Self {
        if !holds_a_secrets_name(text) {
            return Self::Plain;
        }
        let (redacted, is_cut) = redact_multiline_full(text);
        if is_cut {
            return Self::Unread;
        }
        let mut counts: HashMap<String, (usize, usize)> = HashMap::new();
        for (_, word) in words(text) {
            counts.entry(word.to_owned()).or_default().0 += 1;
        }
        for part in beside_all_markers(&redacted) {
            let start = part.as_ptr() as usize - redacted.as_ptr() as usize;
            let after_marker = start > 0;
            let before_marker = start + part.len() < redacted.len();
            for (place, word) in words(part) {
                // Beside a marker can stand a part of a word, which shows no whole one.
                let is_part =
                    place.start == 0 && after_marker || place.end == part.len() && before_marker;
                if !is_part {
                    counts.entry(word.to_owned()).or_default().1 += 1;
                }
            }
        }
        let mut signs = named_values(text);
        signs.retain(|value| !text[value.clone()].contains(char::is_alphanumeric));
        Self::Read {
            redacted,
            words: counts,
            signs,
        }
    }
}

impl FarNames {
    /// `excerpt`, which was made for `hit` of `text`, the field, without what the
    /// redaction of all of `text` hides. `again` makes it of a copy.
    pub(super) fn hide(
        &self,
        text: &str,
        hit: Option<&Range<usize>>,
        excerpt: EvidenceExcerpt,
        again: impl Fn(&str) -> EvidenceExcerpt,
    ) -> EvidenceExcerpt {
        // Nothing is cut from a shorter field before it is redacted.
        if text.len() <= MAX_INPUT_BYTES || excerpt.text.is_empty() {
            return excerpt;
        }
        let (redacted, counts, signs) = match self.whole.get_or_init(|| Whole::of(text)) {
            Whole::Plain => return excerpt,
            Whole::Unread => return withheld(),
            Whole::Read {
                redacted,
                words,
                signs,
            } => (redacted, words, signs),
        };
        // The region, or more than it.
        let start = hit.map_or(0, |hit| hit.start);
        let start = start.saturating_sub(EXCERPT_REGION_BEFORE_BYTES + 4);
        let region = start..start + MAX_INPUT_BYTES + 4;
        let first = signs.partition_point(|value| value.end <= region.start);
        if signs
            .get(first)
            .is_some_and(|value| value.start < region.end)
        {
            return withheld();
        }
        let in_region = || {
            words(text)
                .skip_while(|(place, _)| place.end <= region.start)
                .take_while(|(place, _)| place.start < region.end)
        };
        let is_doubtful = |word: &str| counts.get(word).is_some_and(|(held, shown)| shown < held);
        let mut doubtful = HashSet::new();
        for (_, word) in beside_all_markers(&excerpt.text).flat_map(words) {
            if is_doubtful(word) {
                doubtful.insert(word);
            } else if counts.get(word).is_none_or(|(held, _)| *held == 0) {
                // A part of a word, where the excerpt ends in one.
                let mut whole = in_region()
                    .filter(|(_, whole)| whole.contains(word))
                    .peekable();
                if whole.peek().is_none() {
                    return withheld();
                }
                doubtful.extend(
                    whole
                        .map(|(_, whole)| whole)
                        .filter(|whole| is_doubtful(whole)),
                );
            }
        }
        if doubtful.is_empty() {
            return excerpt;
        }
        // The excerpt shows few of the region's places, and to try it costs little.
        let places = in_region().filter(|(_, word)| doubtful.contains(word));
        let places: Vec<_> = places.map(|(place, _)| place).collect();
        let mut shown = Vec::new();
        let mut copies = self.excerpt_copies.borrow_mut();
        if !shown_places(text, &excerpt, &places, &again, &mut copies, &mut shown) {
            return withheld();
        }
        let mut unknown = Vec::new();
        for (place, _) in &shown {
            let (_, elsewhere) = counts[&text[place.clone()]];
            let mut known = self.known.borrow_mut();
            if elsewhere == 0 {
                known.insert(place.start, true);
            } else if !known.contains_key(&place.start) {
                unknown.push(place.clone());
            }
        }
        if !self.tell(text, redacted, &unknown) {
            return withheld();
        }
        let known = self.known.borrow();
        shown.retain(|(place, _)| known[&place.start]);
        if shown.is_empty() {
            return excerpt;
        }
        let changed = shown.into_iter().flat_map(|(_, changed)| changed);
        let spans = with_signs(&excerpt.text, &changed.collect::<Vec<_>>());
        masked(&excerpt, &merged(spans)).unwrap_or_else(withheld)
    }

    /// Learns whether each of `places` is hidden in `redacted`, the redaction of `text`.
    /// False where that cannot be told.
    fn tell(&self, text: &str, redacted: &str, places: &[Range<usize>]) -> bool {
        if places.is_empty() {
            return true;
        }
        for as_case in [true, false] {
            if *self.copies.borrow() == MAX_FIELD_COPIES {
                return false;
            }
            *self.copies.borrow_mut() += 1;
            let Some(copy) = copy_of(text, places, as_case) else {
                return false;
            };
            let changed = changes(redacted, &redact_multiline_full(&copy).0);
            let is_hidden = match changed {
                Some(changed) if changed.is_empty() => true,
                Some(changed) if changed.len() == letters(text, places) => false,
                _ if places.len() > 1 => break,
                _ => continue,
            };
            let mut known = self.known.borrow_mut();
            known.extend(places.iter().map(|place| (place.start, is_hidden)));
            return true;
        }
        let (first, second) = places.split_at(places.len() / 2);
        places.len() > 1 && self.tell(text, redacted, first) && self.tell(text, redacted, second)
    }
}

/// How many characters `places` of `text` have.
fn letters(text: &str, places: &[Range<usize>]) -> usize {
    let words = places.iter().map(|place| &text[place.clone()]);
    words.map(|word| word.chars().count()).sum()
}

/// Adds to `shown` each of `places` of `text` that `excerpt` shows, with the characters
/// of it there. False where that cannot be told before `copies` are too many.
fn shown_places(
    text: &str,
    excerpt: &EvidenceExcerpt,
    places: &[Range<usize>],
    again: &impl Fn(&str) -> EvidenceExcerpt,
    copies: &mut usize,
    shown: &mut Vec<(Range<usize>, Vec<Range<usize>>)>,
) -> bool {
    if places.is_empty() {
        return true;
    }
    for as_case in [true, false] {
        if *copies == MAX_EXCERPT_COPIES {
            return false;
        }
        *copies += 1;
        let Some(copy) = copy_of(text, places, as_case) else {
            return false;
        };
        let copied = again(&copy);
        let changed = changes(&excerpt.text, &copied.text).filter(|_| {
            copied.highlight == excerpt.highlight
                && copied.elided_before == excerpt.elided_before
                && copied.elided_after == excerpt.elided_after
        });
        match changed {
            Some(changed) if changed.is_empty() => return true,
            Some(changed) if places.len() == 1 => {
                shown.push((places[0].clone(), changed));
                return true;
            }
            Some(changed) if changed.len() == letters(text, places) => {
                let mut changed = changed.into_iter();
                for place in places {
                    let count = text[place.clone()].chars().count();
                    shown.push((place.clone(), changed.by_ref().take(count).collect()));
                }
                return true;
            }
            _ if places.len() > 1 => break,
            _ => {}
        }
    }
    let (first, second) = places.split_at(places.len() / 2);
    places.len() > 1
        && shown_places(text, excerpt, first, again, copies, shown)
        && shown_places(text, excerpt, second, again, copies, shown)
}

/// The words of `text`, of letters and digits, and where they are.
fn words(text: &str) -> impl Iterator<Item = (Range<usize>, &str)> {
    let words = text.split(|c: char| !c.is_alphanumeric());
    words.filter(|word| !word.is_empty()).map(|word| {
        let start = word.as_ptr() as usize - text.as_ptr() as usize;
        (start..start + word.len(), word)
    })
}

/// `text` with other letters and digits at `places`, which are in order. `None` where
/// one of them has no other. With `as_case`, a word of letters in one case is written in
/// the other, so a name stays the name that it is.
fn copy_of(text: &str, places: &[Range<usize>], as_case: bool) -> Option<String> {
    let mut copy = String::with_capacity(text.len());
    for place in places {
        copy.push_str(&text[copy.len()..place.start]);
        let word = &text[place.clone()];
        let in_case = |is: fn(&u8) -> bool| word.bytes().all(|byte| is(&byte));
        if as_case && (in_case(u8::is_ascii_lowercase) || in_case(u8::is_ascii_uppercase)) {
            copy.extend(word.chars().map(in_other_case));
            continue;
        }
        for c in word.chars() {
            copy.push(other(c)?);
        }
    }
    copy.push_str(&text[copy.len()..]);
    Some(copy)
}

fn in_other_case(c: char) -> char {
    if c.is_ascii_lowercase() {
        c.to_ascii_uppercase()
    } else {
        c.to_ascii_lowercase()
    }
}

/// Another character of the same kind and length: a letter for a letter, a digit for a
/// digit, and one of a hexadecimal number for another.
fn other(c: char) -> Option<char> {
    let next = |first: u8, count: u8| char::from(first + (c as u8 - first + 1) % count);
    match c {
        '0'..='9' => Some(next(b'0', 10)),
        'a'..='f' => Some(next(b'a', 6)),
        'g'..='z' => Some(next(b'g', 20)),
        'A'..='F' => Some(next(b'A', 6)),
        'G'..='Z' => Some(next(b'G', 20)),
        _ if c.is_ascii() || !c.is_alphanumeric() => None,
        _ => char::from_u32(c as u32 ^ 1).filter(|other| {
            other.len_utf8() == c.len_utf8()
                && other.is_alphabetic() == c.is_alphabetic()
                && other.is_numeric() == c.is_numeric()
                && other.is_uppercase() == c.is_uppercase()
                && other.is_lowercase() == c.is_lowercase()
        }),
    }
}

/// The characters of `text` that `copy` has others for. `None` where it differs in any
/// other way.
fn changes(text: &str, copy: &str) -> Option<Vec<Range<usize>>> {
    if text.len() != copy.len() {
        return None;
    }
    let mut changed = Vec::new();
    let mut copied = copy.chars();
    for (at, c) in text.char_indices() {
        let own = copied.next()?;
        if own != c {
            if other(c) != Some(own) && in_other_case(c) != own {
                return None;
            }
            changed.push(at..at + c.len_utf8());
        }
    }
    Some(changed)
}

/// `changed` characters of `text` with the signs around and between them, but without
/// the markers there.
fn with_signs(text: &str, changed: &[Range<usize>]) -> Vec<Range<usize>> {
    let mut spans: Vec<Range<usize>> = Vec::new();
    for at in changed {
        match spans.last_mut() {
            Some(last) if text[last.end..at.start].chars().all(is_sign) => last.end = at.end,
            _ => spans.push(at.clone()),
        }
    }
    for span in &mut spans {
        let before = text[..span.start].trim_end_matches(is_sign).len();
        let marker = text[before..span.start].rfind(']');
        span.start = marker.map_or(before, |at| before + at + 1);
        let rest = &text[span.end..];
        let signs = rest.len() - rest.trim_start_matches(is_sign).len();
        let mut places = rest[..signs].char_indices().map(|(at, _)| at);
        span.end += places
            .find(|at| marker_at(rest, *at).is_some())
            .unwrap_or(signs);
    }
    spans
}

/// Whether `c`, beside a character of a value, can be the value's too.
fn is_sign(c: char) -> bool {
    !(c.is_alphanumeric() || c.is_whitespace() || "\"'\\,".contains(c))
}

/// `excerpt` with a marker over each of `spans`, as its readers accept it, if it can be.
fn masked(excerpt: &EvidenceExcerpt, spans: &[Range<usize>]) -> Option<EvidenceExcerpt> {
    let with = |marker| {
        let markers = spans.iter().map(|span| (span.clone(), marker));
        let mut masked = excerpt.clone();
        masked.change(put(&excerpt.text, &markers.collect::<Vec<_>>()));
        masked
    };
    let fits = |masked: &EvidenceExcerpt| {
        let mut cut = masked.clone();
        cut.fit();
        cut.text == masked.text
    };
    let mut masked = with(REDACTED_SECRET);
    if !fits(&masked) {
        masked = with(SHORT_MARKER);
    }
    for _ in 0..MAX_ROUNDS {
        masked.fit();
        let context = SanitizationContext::Evidence;
        let text = sanitize_again(context, &masked.text, evidence_cut(context));
        let text = record_text(text);
        if text.is_empty() {
            return None;
        }
        if text == masked.text {
            return Some(masked);
        }
        masked.change(text);
    }
    None
}
