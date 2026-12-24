//! The last step of every path that redacts a text: a marker over what the
//! passes leave readable of a secret's value (see [`super::declared_values`] and
//! [`super::neighbour_values`]), and in the evidence of a command's words over each
//! word the command does not show (see [`super::shown_words`]).
//!
//! A marker hides what a later reading of the passes would act on: a quote that
//! pairs with another, a name, a line break. So nothing is covered before the
//! passes are done with a text, and a covered text goes only to readings that
//! keep it as it is. Main's passes read their own output in these places:
//!
//! - inside one reading, after escapes are decoded (`mask_after_escapes`). The
//!   step comes after all readings.
//! - Event evidence, diagnostics and context
//!   ([`PrivacySanitizer::try_sanitize`](super::PrivacySanitizer::try_sanitize)):
//!   the lines are joined, the text is cut to its size, and read again until it
//!   settles. The step comes after that.
//! - Excerpts in action and hooks records
//!   ([`PrivacySanitizer::try_sanitize_excerpt`](super::PrivacySanitizer::try_sanitize_excerpt)):
//!   the window around the match is cut out and, if that cut anything, read again.
//!   The step comes after that.
//! - Bounded session text: each cut is read again as it is fitted to its size
//!   (`redact_then_fit`, `fit_multiline`). The step comes after the last.
//! - Full session text: the chunks are joined at cuts that read the same
//!   (`first_unequal_cut`). The step comes after the join. Its readings chunk the
//!   text again and stop at the input bound, so they cut a text that markers
//!   made longer than that, or left a chunk without a safe cut in.
//! - An event is redacted again when it is written (`terminal_evidence`,
//!   `emitted_rationale`), and a reader of action and hooks records refuses a text
//!   that the passes change (`unredacted_text`, `passes_leave_unchanged`), without
//!   this step: it judges a record written before as then. Both read the end of a
//!   path.
//!
//! So [`cover`] reads an event's text until the passes change nothing more, then
//! covers, reads, and covers again until neither changes anything, and the second
//! redaction and the readers of records take the result as it is. An excerpt or
//! session text is covered at once: reading it first would mask more of a
//! command, and nothing reads such a text again but those readers. If the text
//! does not settle, it stays as the passes leave it. A credential after a scheme
//! is covered once no other value is left, before the words an excerpt does not
//! show, in readings of its own, which mask those words again: where they do not
//! settle, it is read for again from where the other values and those words
//! settled, if they did, and where that does not settle either, the text stays as
//! they left it. So no path shows anything, and no reader refuses anything, that
//! it did not without this step.
//!
//! A token beside a letter of another script (`令牌hf_…`), where the passes see no
//! word boundary, comes after all that, in readings of its own (`beside_script`):
//! only into a text that the rest settled, or had nothing to cover in, and that
//! its reading leaves as it is, or only cuts (`cut_reading`): then into the cut
//! text, which the rest also settles on where it covers a value. Where they do not
//! settle, or the rest would cover more in what they leave, the text stays as the
//! rest left it. The rest reads a `//` behind a marker as a value. Where the cut
//! drops the `//`, the token can be masked. So a text the rest leaves as the
//! passes did, or that a reader refuses, stays exactly so, and
//! redaction leaves what this step leaves as it is. A correction of record text
//! that holds such a token is one redaction does not leave as it is, so the record
//! withholds it. The words a command shows come from the rest alone
//! ([`cover_values`]): a marker over a token would split a word into parts that
//! evidence could then show on their own. In the evidence of a command's words,
//! the marker over such a token there can still leave a part of a word that the
//! command shows standing beside it, which a second reading with those words would
//! mask: nothing reads that evidence so, only the readers of records, without
//! them. These markers place a highlight by their own ranges, not by the words
//! that are left, which can stand elsewhere in the text too: a highlight whose
//! first or last character goes behind one, or in a text that a reading then
//! changes, is gone, and none moves.
//!
//! The values are looked up where their lines are still apart, and the ranges
//! follow the text through what the passes do to it later.
//!
//! None of this is charged to a work budget: it reads no text the passes were not
//! charged for, each a bounded number of times (97 readings is a loose upper
//! bound), and only where there is something to cover. Sharing the budget, it
//! could fail an evaluation that passes without it.

use std::ops::Range;

use super::declared_values::{
    Source, covered, is_assignment_syntax, is_quote, merged, shows, uncovered_values, word_end,
};
use super::neighbour_values::neighbour_values;
use super::shown_words::ShownWords;
use super::{
    EvidenceExcerpt, REDACTED_SECRET, REPLACEMENT_MARKERS, SECRET_KEY_WORD_RE,
    credentials_beside_script, ends_with_guard_word, without_cut,
};

/// The readings of a text before it is left as it was. [`cover`] reads a text for
/// the values, then for the credentials after a scheme, and for those again from
/// where the words settled where they do not. Where nothing settles with the ranges
/// told, it starts again without them. The tokens beside a letter of another script
/// get as many rounds of their own after the reading that checks the text. Where
/// nothing settles with the values that a neighbour names, all of it starts again
/// without them. That gives a loose upper bound of twelve times this many readings
/// plus one.
const MAX_ROUNDS: usize = 8;

/// A text at the end of a path's passes.
pub(super) enum End {
    /// It is shown as it is.
    Final(EvidenceExcerpt),
    /// The passes read it again before it is shown.
    ReadAgain(EvidenceExcerpt),
}

/// What the lines of a text told of its values, which the text at the end of its
/// path may not: the ranges to cover in it.
#[derive(Clone, Default)]
pub(super) struct Told {
    /// Of declared values ([`uncovered_values`]).
    pub(super) declared: Vec<Range<usize>>,
    /// Of values that only a neighbour names ([`neighbour_values`]).
    pub(super) neighbours: Vec<Range<usize>>,
}

impl Told {
    /// What `lines`, made from `source`, tell.
    pub(super) fn of(lines: &str, source: &Source) -> Self {
        Self {
            declared: uncovered_values(lines, source, false),
            neighbours: merged(neighbour_values(lines, source)),
        }
    }

    /// The ranges as `place` moves them.
    pub(super) fn map(self, place: impl Fn(Vec<Range<usize>>) -> Vec<Range<usize>>) -> Self {
        Self {
            declared: place(self.declared),
            neighbours: place(self.neighbours),
        }
    }
}

/// The text with a marker over each range `told` and over every other value in it
/// that is declared or that a neighbour names, and over each word that is not among
/// `shown`. `source` is the text that the passes read. `read` is all the passes do to such a text, with its cut,
/// and whether it was cut. `fit` brings a covered text back to its size.
pub(super) fn cover(
    end: End,
    told: Told,
    shown: Option<&ShownWords>,
    source: &Source,
    read: impl Fn(&str, bool) -> (String, bool),
    fit: impl Fn(&mut EvidenceExcerpt),
) -> EvidenceExcerpt {
    let values = cover_values(end, told, shown, source, &read, &fit);
    beside_script(values, source, read, fit)
}

/// [`cover`] without the tokens beside a letter of another script: `Err` with the
/// text as the passes left it where it does not settle.
pub(super) fn cover_values(
    end: End,
    told: Told,
    shown: Option<&ShownWords>,
    source: &Source,
    read: impl Fn(&str, bool) -> (String, bool),
    fit: impl Fn(&mut EvidenceExcerpt),
) -> Result<EvidenceExcerpt, EvidenceExcerpt> {
    let (end, again) = match end {
        End::Final(end) => (end, false),
        End::ReadAgain(end) => (end, true),
    };
    let nothing_to_cover = told.declared.is_empty()
        && told.neighbours.is_empty()
        && uncovered_values(&end.text, source, true).is_empty()
        && neighbour_values(&end.text, source).is_empty()
        && shown.is_none_or(|shown| shown.hidden(&end.text).is_empty());
    if nothing_to_cover {
        return Ok(end);
    }
    let mut readings = Readings {
        shown,
        source,
        read,
        fit,
        neighbours: true,
    };
    // Where nothing settles with the values that a neighbour names, it is read
    // again without them, so that they never cost the others their markers.
    let both = [told.declared.clone(), told.neighbours].concat();
    if let Some(covered) = readings.told_then_untold(&end, merged(both), again) {
        return Ok(covered);
    }
    readings.neighbours = false;
    let covered = readings.told_then_untold(&end, told.declared, again);
    covered.ok_or(end)
}

/// What [`cover_values`] reads a text with, and covers what it finds.
struct Readings<'a, R, F> {
    shown: Option<&'a ShownWords>,
    source: &'a Source<'a>,
    read: R,
    fit: F,
    /// Whether to cover the values that only a neighbour names.
    neighbours: bool,
}

/// What one run of [`Readings::settle`] made of a text.
struct Settled {
    /// The text once a reading leaves it as it is and nothing is left to cover,
    /// or `None` where that takes more than [`MAX_ROUNDS`] readings.
    text: Option<EvidenceExcerpt>,
    /// The text where no value was left, as it was before the first word that
    /// the command does not show was masked, if one was.
    before_words: Option<EvidenceExcerpt>,
}

impl<R, F> Readings<'_, R, F>
where
    R: Fn(&str, bool) -> (String, bool),
    F: Fn(&mut EvidenceExcerpt),
{
    /// [`Self::values_then_credentials`] with the ranges told, or where nothing
    /// settles with them without: a reader of `end` has only its text to go by, so
    /// that has to fail too.
    fn told_then_untold(
        &self,
        end: &EvidenceExcerpt,
        spans: Vec<Range<usize>>,
        again: bool,
    ) -> Option<EvidenceExcerpt> {
        let told = !spans.is_empty();
        self.values_then_credentials(end.clone(), spans, again)
            .or_else(|| {
                told.then(|| self.values_then_credentials(end.clone(), Vec::new(), again))
                    .flatten()
            })
    }

    /// `end` with its values covered, then the credentials after a scheme.
    ///
    /// Credentials after a scheme come in readings of their own, so that they
    /// never leave the other values fewer: after the values, and before words the
    /// command does not show, of which one can be the credential's name. Masking
    /// those again can take the readings the credentials need: then they start
    /// where it settled. Each run reads for its own credentials from where no value
    /// is left, as one run for both would, so they cover all that it would.
    fn values_then_credentials(
        &self,
        end: EvidenceExcerpt,
        spans: Vec<Range<usize>>,
        again: bool,
    ) -> Option<EvidenceExcerpt> {
        let values = self.settle(end, spans, again, false);
        if let Some(before_words) = values.before_words
            && let Some(covered) = self.credentials(before_words)
        {
            return Some(covered);
        }
        let settled = values.text?;
        Some(self.credentials(settled.clone()).unwrap_or(settled))
    }

    /// `from` with the credentials after a scheme covered, once that settles.
    fn credentials(&self, from: EvidenceExcerpt) -> Option<EvidenceExcerpt> {
        self.settle(from, Vec::new(), false, true).text
    }

    /// `found` read, and covered where it holds `spans`, a value of `source`
    /// (with `schemes`, also a credential after a scheme) or a word the command
    /// does not show, until neither changes anything. With `again`, the first
    /// round reads it before it covers anything.
    fn settle(
        &self,
        mut found: EvidenceExcerpt,
        mut spans: Vec<Range<usize>>,
        mut again: bool,
        schemes: bool,
    ) -> Settled {
        let mut before_words = None;
        for _ in 0..MAX_ROUNDS {
            if again {
                let (text, cut) = (self.read)(&found.text, found.elided_after);
                if text != found.text {
                    spans = carried(&found.text, &text, spans);
                    found.change(text);
                    found.elided_after |= cut;
                    continue;
                }
            }
            again = true;
            // Once joined, lines no longer tell where a value ends. So what they
            // told is covered first.
            if spans.is_empty() {
                spans = uncovered_values(&found.text, self.source, schemes);
                if self.neighbours {
                    spans.extend(neighbour_values(&found.text, self.source));
                    spans = merged(spans);
                }
            }
            let mut marker = REDACTED_SECRET;
            if spans.is_empty()
                && let Some(shown) = self.shown
            {
                spans = shown.hidden(&found.text);
                marker = shown.marker;
                if !spans.is_empty() {
                    before_words.get_or_insert_with(|| found.clone());
                }
            }
            if spans.is_empty() {
                return Settled {
                    text: Some(found),
                    before_words,
                };
            }
            found.mask(std::mem::take(&mut spans), marker);
            (self.fit)(&mut found);
        }
        Settled {
            text: None,
            before_words,
        }
    }
}

/// The text [`cover_values`] settled, with a marker over each token beside a letter
/// of another script, read until it settles, where no value of `source` is then
/// left to cover, or else as it is. Only a text that its reading leaves as it is,
/// or only cuts shorter ([`cut_reading`]), gets these readings, from what the
/// reading leaves. A `//` directly behind a token keeps it readable only where
/// the reading leaves the `//` there. A text that did not settle stays as the
/// passes left it.
pub(super) fn beside_script(
    values: Result<EvidenceExcerpt, EvidenceExcerpt>,
    source: &Source,
    read: impl Fn(&str, bool) -> (String, bool),
    fit: impl Fn(&mut EvidenceExcerpt),
) -> EvidenceExcerpt {
    let found = match values {
        Ok(found) => found,
        Err(end) => return end,
    };
    if credentials_beside_script(&found.text).is_empty() {
        return found;
    }
    let Some(mut next) = cut_reading(&found, &read) else {
        return found;
    };
    // The passes can change their own cut output: it is read again before anything
    // is masked in it, as a text a reading changed is in `Readings::settle`.
    let mut again = next.text != found.text;
    for _ in 0..MAX_ROUNDS {
        if again {
            let (text, cut) = read(&next.text, next.elided_after);
            if text != next.text {
                // Nothing tells where the reading put its markers.
                next.highlight = None;
                next.text = text;
                next.elided_after |= cut;
                continue;
            }
        }
        again = true;
        let spans = merged(credentials_beside_script(&next.text));
        if spans.is_empty() {
            // The rest reads on from a marker, as at a `//` behind it.
            let left = uncovered_values(&next.text, source, true).is_empty()
                && neighbour_values(&next.text, source).is_empty();
            return if left { next } else { found };
        }
        next.mask_in_place(spans, REDACTED_SECRET);
        fit(&mut next);
    }
    found
}

/// `found` as its reading leaves it, where that is as it is, or cut, with nothing
/// before the cut changed: else `None`.
///
/// Full session text is read in chunks up to its input bound, and a marker longer
/// than the value under it can take the redacted text past that bound, or leave a
/// chunk without a safe cut, so its reading cuts it there. Where the rest covers a
/// value in such a text, its readings settle on that cut, and so do these: a cut
/// text shows only the start of what it was. A reading that changes more than its
/// end, or does not say that it cut, leaves nothing to start from.
fn cut_reading(
    found: &EvidenceExcerpt,
    read: impl Fn(&str, bool) -> (String, bool),
) -> Option<EvidenceExcerpt> {
    let (text, cut) = read(&found.text, found.elided_after);
    if text == found.text {
        return Some(found.clone());
    }
    if !(cut && found.text.starts_with(without_cut(&text, true))) {
        return None;
    }
    Some(EvidenceExcerpt {
        text,
        // As after every reading here that changes a text.
        highlight: None,
        elided_after: true,
        ..found.clone()
    })
}

impl EvidenceExcerpt {
    /// Put `marker` over each of `spans`.
    fn mask(&mut self, spans: Vec<Range<usize>>, marker: &str) {
        let spans = self.reaching(spans, marker);
        self.change(covered(&self.text, &spans, marker));
    }

    /// [`Self::mask`], with the highlight placed by `spans` themselves rather than
    /// by the text that is left, which can hold the same words elsewhere: one whose
    /// first or last character goes behind a marker is gone, and none moves.
    fn mask_in_place(&mut self, spans: Vec<Range<usize>>, marker: &str) {
        let spans = self.reaching(spans, marker);
        let masked = |offset: usize| spans.iter().any(|span| span.contains(&offset));
        let place = |offset: usize| {
            let before = spans.iter().filter(|span| span.end <= offset);
            before.fold(offset, |offset, span| offset - span.len() + marker.len())
        };
        self.highlight = self
            .highlight
            .take()
            .filter(|at| !at.is_empty() && !masked(at.start) && !masked(at.end - 1))
            .map(|at| place(at.start)..place(at.end));
        self.text = covered(&self.text, &spans, marker);
    }

    /// `spans` merged, each over the marker after it: one marker does for a value
    /// whose rest already has one.
    fn reaching(&self, mut spans: Vec<Range<usize>>, marker: &str) -> Vec<Range<usize>> {
        for span in &mut spans {
            if self.text[span.end..].starts_with(marker) {
                span.end += marker.len();
            }
        }
        merged(spans)
    }

    /// Take `text` for what this one has become. A highlight that started or ended
    /// in what went behind a marker is gone.
    fn change(&mut self, text: String) {
        self.highlight = self.highlight.take().and_then(|at| {
            let kept = Kept::between(&self.text, &text);
            let now = kept.place(at.start).ok()?..kept.place(at.end).ok()?;
            (now.start < now.end).then_some(now)
        });
        self.text = text;
    }
}

/// The parts of a text that the passes left alone, and where they were before. The
/// passes only put markers into a text, so what is in no part went behind one, or
/// was cut off.
struct Kept<'a> {
    to: &'a str,
    /// The offset before, and the range now.
    parts: Vec<(usize, Range<usize>)>,
}

impl<'a> Kept<'a> {
    fn between(from: &str, to: &'a str) -> Self {
        let mut parts = Vec::new();
        // `start` is where the text after the last marker starts.
        let (mut read_to, mut kept_to, mut start) = (0, 0, 0);
        // Where a marker starts or ends since the last part, before `start`.
        let mut edges = Vec::new();
        let markers = to.match_indices(['[', '<']).filter_map(|(at, _)| {
            let mut markers = REPLACEMENT_MARKERS.iter();
            let marker = markers.find(|marker| to[at..].starts_with(**marker))?;
            Some(at..at + marker.len())
        });
        for marker in markers.chain(std::iter::once(to.len()..to.len())) {
            let words = &to[start..marker.start];
            let rest = &from[read_to..];
            let found = if rest.starts_with(&to[kept_to..marker.start]) {
                Some((kept_to, 0))
            } else if words.contains(char::is_alphanumeric) {
                // With the markers before it that were there too.
                rest.find(words).map(|at| {
                    let old = |edge: &&usize| rest[..at].ends_with(&to[**edge..start]);
                    let first = edges.iter().find(old).map_or(start, |edge| *edge);
                    (first, at - (start - first))
                })
            } else {
                None
            };
            if let Some((first, at)) = found {
                parts.push((read_to + at, first..marker.start));
                read_to += at + marker.start - first;
                kept_to = marker.start;
                edges.clear();
            } else {
                edges.push(start);
            }
            edges.push(marker.start);
            start = marker.end;
        }
        Self { to, parts }
    }

    /// Where `offset` is now, or else between which two parts it was.
    fn place(&self, offset: usize) -> Result<usize, Range<usize>> {
        let next = self
            .parts
            .partition_point(|(before, part)| before + part.len() < offset);
        match self.parts.get(next) {
            Some((before, part)) if *before <= offset => Ok(part.start + offset - before),
            next_part => Err(next.checked_sub(1).map_or(0, |last| self.parts[last].1.end)
                ..next_part.map_or(self.to.len(), |(_, part)| part.start)),
        }
    }
}

/// Where `spans` of `from` are in `to`, which the passes made of it, if they still
/// show anything. Nothing tells what is left of a span between two parts, so all of
/// that counts. A span can run past the end of `from`.
pub(super) fn carried(from: &str, to: &str, mut spans: Vec<Range<usize>>) -> Vec<Range<usize>> {
    if spans.is_empty() {
        return spans;
    }
    let kept = Kept::between(from, to);
    let shown = |text: &str| shows(text, |character| !character.is_whitespace());
    let place = |offset: usize, starts: bool| {
        let place = kept.place(offset.min(from.len()));
        place.unwrap_or_else(|between| {
            if starts == shown(&to[between.clone()]) {
                between.start
            } else {
                between.end
            }
        })
    };
    for span in &mut spans {
        *span = place(span.start, true)..place(span.end, false);
    }
    spans.retain(|span| to.get(span.clone()).is_some_and(shown));
    spans
}

/// Where `spans` of `lines` are once its words are joined by single spaces. None
/// starts in whitespace, and one that ends in some ends before a word.
pub(super) fn joined(lines: &str, spans: Vec<Range<usize>>) -> Vec<Range<usize>> {
    let mut words = lines.split_whitespace().peekable();
    let mut length = 0;
    let mut joined_at = |offset: usize, end: bool| {
        while let Some(word) = words.peek() {
            let start = word.as_ptr() as usize - lines.as_ptr() as usize;
            if offset < start + word.len() + usize::from(end) {
                return length + offset.saturating_sub(start);
            }
            length += word.len() + 1;
            words.next();
        }
        length
    };
    merged(spans)
        .into_iter()
        .map(|span| joined_at(span.start, false)..joined_at(span.end, true))
        .collect()
}

/// The first word behind each of `breaks`, with the quote before it, where a shell
/// reader put a line break into `region` behind a quote that opens a secret's value.
/// `lines` is what `read` makes of `region`.
///
/// One more reading finds them all: it has a `\r` in place of these breaks, which
/// the passes take for the same.
pub(super) fn opened_values(
    region: &str,
    breaks: impl Iterator<Item = usize>,
    lines: &str,
    read: impl Fn(&str) -> String,
) -> Vec<Range<usize>> {
    let same_breaks = |text: &str| text.replace('\r', "\n");
    let opened = secret_breaks(region, breaks);
    if opened.is_empty() {
        return Vec::new();
    }
    let mut marked = same_breaks(region);
    for at in opened {
        marked.replace_range(at..=at, "\r");
    }
    let marked = read(&marked);
    if same_breaks(&marked) != same_breaks(lines) {
        return Vec::new();
    }
    let opened = marked.match_indices('\r').filter_map(|(at, _)| {
        let name = marked[..at].strip_suffix(REDACTED_SECRET)?;
        let start = name.trim_end_matches(|c| is_quote(c) || c == '\\').len();
        let word = at + marked[at..].find(|c: char| !c.is_whitespace())?;
        Some(start..word_end(&marked, word))
    });
    opened.collect()
}

/// Those of `breaks`, in order, that a shell reader put into `text` behind a quote
/// that opens a secret's value.
pub(super) fn secret_breaks(text: &str, breaks: impl Iterator<Item = usize>) -> Vec<usize> {
    let mut read_to = 0;
    let mut names_secret = false;
    let mut opened = Vec::new();
    for at in breaks {
        let opens = text.as_bytes().get(at) == Some(&b'\n') && text[..at].ends_with(is_quote);
        if !opens || at < read_to {
            continue;
        }
        // With nothing but quotes since the last break, the name is the same.
        let name = text[read_to..at].trim_end_matches(is_assignment_syntax);
        if !name.is_empty() {
            names_secret = ends_with_guard_word(&text[..read_to + name.len()], &SECRET_KEY_WORD_RE);
        }
        read_to = at;
        if names_secret {
            opened.push(at);
        }
    }
    opened
}
