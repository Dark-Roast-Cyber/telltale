//! The last step of the text of action and hooks records: text their readers
//! accept.
//!
//! A reader refuses a record whose text redaction's passes would still change
//! ([`PrivacySanitizer::passes_leave_unchanged`](super::PrivacySanitizer::passes_leave_unchanged)),
//! and drops it whole. The passes can change their own output when they read it
//! again: a quote left open before a line break runs on into the next words once
//! lines are joined, a cut ends inside a marker or a URL, a quoted key that ends
//! in a masked token reads as a secret's name, a path starts after
//! `[encoded-blob]`. So a record text the readers refuse is corrected, after
//! [`super::cover()`], or else withheld.
//!
//! A corrected record text shows no byte that the record text before it hid, as
//! each correction is that text or its reading, cut back, and no word that the
//! reader's own reading of it masks. The readers' check and the word check run on
//! every corrected text: the readers accept it, and each word it shows outside
//! markers shows as often in that reading. A corrected text is also one that
//! redaction leaves as it is, but for a run beside a letter of another script,
//! which a correction can show (see [`passes`]). Where no correction passes, the
//! text is withheld: an excerpt is empty with both sides elided, any other record
//! text is empty (a rule's withheld explanation then gives way to the default
//! rationale). The record keeps its rules, score and hashes. The corrections, in
//! order:
//!
//! - the reading itself, where it masks only the rest of a quoted value up to its
//!   closing quote, with no `;`, `|`, `&` or line break in between, or no word;
//! - the cut moved back by at most [`MAX_CUT_BACK_BYTES`], to a word or a marker.
//!
//! Where the reading's own cut ends inside a marker, it moves back to the marker's
//! start first.
//!
//! The reading itself is never taken where it may hide the next command, and no
//! correction shows what the reading masks, so a value left open before a command
//! is withheld. Text the readers accept keeps every byte, except a rationale that
//! its markers make longer than the records' 256 bytes: it is cut back the same
//! way to fit ([`record_text_within`]), or else withheld. As with [`super::cover()`],
//! none of this is charged to a work budget: it reads only record text, of at most
//! 512 bytes, once, and at most 11 more times where the readers refuse it and 9
//! more where a rationale is too long, and redacts again each correction the
//! readers accept.

use std::collections::HashMap;

use super::declared_values::is_quote;
use super::{
    EvidenceExcerpt, REDACTED_SECRET, REPLACEMENT_MARKERS, TRUNCATED_SUFFIX, readers_reading,
    redact_rationale_text, truncate_utf8_bytes,
};

/// The most a cut moves back.
const MAX_CUT_BACK_BYTES: usize = 32;
/// The places a cut is tried at.
const MAX_CUTS: usize = 9;
const SEPARATORS: [char; 3] = [';', '|', '&'];

/// `text` as the readers of records accept it: as it is, corrected, or empty.
pub(super) fn record_text(text: String) -> String {
    match settled(&text) {
        Settled::Accepted => text,
        Settled::Corrected(text) => text,
        Settled::Withheld => String::new(),
    }
}

/// [`record_text`] in at most `maximum` bytes: where it is longer, cut back as a
/// text the readers refuse is, or else withheld.
pub(super) fn record_text_within(text: String, maximum: usize) -> String {
    let text = record_text(text);
    if text.len() <= maximum {
        return text;
    }
    let cut = truncate_utf8_bytes(&text, maximum, TRUNCATED_SUFFIX);
    let corrected = cuts_back(&cut).find(|corrected| passes(corrected, &text));
    corrected.unwrap_or_default()
}

/// [`record_text`] for an excerpt. A corrected one has no highlight, and a withheld
/// one is empty with both sides elided.
pub(super) fn record_excerpt(mut excerpt: EvidenceExcerpt) -> EvidenceExcerpt {
    match settled(&excerpt.text) {
        Settled::Accepted => excerpt,
        Settled::Corrected(text) => {
            excerpt.text = text;
            excerpt.highlight = None;
            excerpt
        }
        Settled::Withheld => EvidenceExcerpt {
            text: String::new(),
            highlight: None,
            elided_before: true,
            elided_after: true,
        },
    }
}

enum Settled {
    Accepted,
    Corrected(String),
    Withheld,
}

fn settled(text: &str) -> Settled {
    let reading = readers_reading(text);
    if reading == text {
        return Settled::Accepted;
    }
    // What the reading changes in `text`.
    let start = text
        .bytes()
        .zip(reading.bytes())
        .take_while(|(a, b)| a == b)
        .count();
    let start = (0..=start)
        .rev()
        .find(|at| text.is_char_boundary(*at))
        .unwrap_or(0);
    let same = text[start..]
        .bytes()
        .rev()
        .zip(reading[start..].bytes().rev());
    let end = text.len() - same.take_while(|(a, b)| a == b).count();
    let end = (end..=text.len())
        .find(|at| text.is_char_boundary(*at))
        .unwrap_or(text.len());
    let changed = &text[start..end];
    let in_value = open_value(text, start).is_some_and(|quote| {
        !changed.contains(SEPARATORS) && !changed.contains('\n') && text[end..].starts_with(quote)
    });
    if in_value || shows_only(text, &reading) {
        // Its cut, where it ends inside a marker, moves back to the marker's start.
        let taken = out_of_marker(&reading)
            .into_iter()
            .chain([reading.clone()])
            .find(|corrected| passes(corrected, &reading));
        if let Some(taken) = taken {
            return Settled::Corrected(taken);
        }
    }
    let corrected = cuts_back(text).find(|corrected| passes(corrected, &reading));
    corrected.map_or(Settled::Withheld, Settled::Corrected)
}

/// Whether the readers accept `corrected`, each word it shows outside markers
/// shows as often in `reading`, and redaction leaves it as it is, without the runs
/// beside a letter of another script (see [`redact_rationale_text`]): so a rationale
/// is corrected exactly as before them. A correction still shows no byte that the
/// text before it hid behind any marker.
fn passes(corrected: &str, reading: &str) -> bool {
    readers_reading(corrected) == corrected
        && shows_only(corrected, reading)
        && redact_rationale_text(corrected) == corrected
}

/// The quote before the marker before `before`, if it is still open there.
fn open_value(text: &str, before: usize) -> Option<char> {
    let marker = text[..before].rfind(REDACTED_SECRET)?;
    let quote = text[..marker]
        .chars()
        .next_back()
        .filter(|c| is_quote(*c))?;
    let rest = &text[marker + REDACTED_SECRET.len()..before];
    (!rest.contains(quote)).then_some(quote)
}

/// `text`, cut with the truncation suffix, cut further back: to the start of a
/// marker the cut is inside, and to each word before.
fn cuts_back(text: &str) -> impl Iterator<Item = String> + '_ {
    let body = cut_body(text);
    let least = least_end(body);
    let words = std::iter::successors(Some(body.len()), |end| body[..*end].rfind(' ')).skip(1);
    marker_start(body)
        .into_iter()
        .chain(words.take_while(move |end| *end >= least))
        .take(MAX_CUTS)
        .map(move |end| cut_at(body, end))
}

/// `text`, cut with the truncation suffix inside a marker, cut at the marker's
/// start.
fn out_of_marker(text: &str) -> Option<String> {
    let body = cut_body(text);
    marker_start(body).map(|end| cut_at(body, end))
}

/// What a text cut with the truncation suffix keeps, or nothing.
fn cut_body(text: &str) -> &str {
    text.strip_suffix(TRUNCATED_SUFFIX)
        .map_or("", str::trim_end)
}

/// The furthest a cut of `body` moves back to.
fn least_end(body: &str) -> usize {
    body.len().saturating_sub(MAX_CUT_BACK_BYTES).max(1)
}

/// The start of a marker that `body` ends inside.
fn marker_start(body: &str) -> Option<usize> {
    body.rfind('[')
        .filter(|open| *open >= least_end(body) && !body[*open..].contains(']'))
}

fn cut_at(body: &str, end: usize) -> String {
    format!("{} {TRUNCATED_SUFFIX}", body[..end].trim_end())
}

/// Whether each word `text` shows outside markers shows at least as often in
/// `reading`.
fn shows_only(text: &str, reading: &str) -> bool {
    let mut shown = HashMap::new();
    for word in words(reading) {
        *shown.entry(word).or_insert(0usize) += 1;
    }
    words(text).all(|word| {
        shown
            .get_mut(word)
            .and_then(|count| count.checked_sub(1).map(|left| *count = left))
            .is_some()
    })
}

fn words(text: &str) -> impl Iterator<Item = &str> {
    let mut rest = text;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let next = rest.find(['[', '<']).unwrap_or(rest.len());
        let (before, after) = rest.split_at(next);
        let marker = REPLACEMENT_MARKERS.iter().find(|m| after.starts_with(**m));
        rest = &after[marker.map_or(after.len().min(1), |m| m.len())..];
        Some(before.split(|c: char| !c.is_alphanumeric()))
    })
    .flatten()
    .filter(|word| !word.is_empty())
}
