//! What a call keeps of a result's block text when part of the list is left out,
//! and what it withholds beside the part left out: a kept text can hold the
//! value of a secret whose name went with the text before it.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ops::Range;

use super::JsonValue;
use super::value::{TOOL_RESULT_MAX_TEXT_BYTES, escaped_string_bytes, nfc};
use crate::event::{
    MAX_MULTILINE_INPUT_BYTES, NamedValues, REDACTED_SECRET, REPLACEMENT_MARKERS, SamePlace,
    floor_char_boundary, named_value_ranges, private_key_ranges, redact_multiline_full,
};

/// Texts that do not fit one end of a list passes over before it stops there.
const MAX_PASSED_OVER: usize = 16;
/// Bytes the redactor reads on each side of a cut: as far as it looks from an
/// object's value for the member that names it (4,096), and that member.
const CUT_CONTEXT_BYTES: usize = 5_120;
/// The same where it cannot read that much without leaving text out: both sides
/// and the newline between them are one of its chunks.
const MIN_CUT_CONTEXT_BYTES: usize = 2_000;
/// How much of the end of a text is read for a name without a value.
const NAME_CONTEXT_BYTES: usize = 512;
/// How much is read after a short run for the end of a value it starts with.
const AFTER_RUN_BYTES: usize = 1_024;
/// Texts withheld from one end of a run before the rest of it is.
const MAX_WITHHELD_IN_A_ROW: usize = 16;
/// What the redactor may read for one result, per byte of its texts and besides.
/// A cut in ordinary text needs less than twice the text around it.
const CHECKED_PER_BYTE: usize = 4;
const CHECKED_BESIDE: usize = 8_192;

/// What the redactor may read to decide what is withheld of these blocks.
pub(super) fn check_allowance(blocks: &[serde_json::Value]) -> usize {
    let texts = blocks
        .iter()
        .filter_map(JsonValue::source_content_block_text);
    let bytes = texts.map(str::len).fold(0, usize::saturating_add);
    bytes
        .saturating_mul(CHECKED_PER_BYTE)
        .saturating_add(CHECKED_BESIDE)
}

/// How often what is kept is read again after some of it was withheld.
const MAX_ROUNDS: usize = 4;
/// How much of a list is read for the names of its values: all of it or, of a longer
/// one, its start. Which name a string has can depend on every sign before it, so
/// nothing after that is kept. It is several times what redaction reads of a text.
const NAMED_BYTES: usize = 1024 * 1024;

/// The texts of a list's content blocks that hold any, by block index.
pub(super) fn texts_of(blocks: &[serde_json::Value]) -> BTreeMap<usize, String> {
    let texts = blocks.iter().enumerate().filter_map(|(index, block)| {
        let text = JsonValue::source_content_block_text(block)?;
        (!text.is_empty()).then(|| (index, nfc(text)))
    });
    texts.collect()
}

/// Text of a list's content blocks for a result that is replaced whole, joined
/// by newlines as text rules read a list, within the direct text bound and
/// `room` encoded bytes. See
/// [`ToolObservation::with_result_text_of`](super::ToolObservation::with_result_text_of)
/// for which texts are kept.
pub(super) fn kept_text(
    blocks: &[serde_json::Value],
    room: usize,
) -> Option<(BTreeSet<usize>, JsonValue)> {
    let texts = texts_of(blocks);
    let mut kept = BTreeSet::new();
    let mut room = room;
    let mut bytes = TOOL_RESULT_MAX_TEXT_BYTES;
    let total = texts.values().map(|text| text.len() + 1).sum::<usize>();
    // Half is left to the texts from the end, if they can be kept.
    let half = match total {
        ..=NAMED_BYTES => (room / 2, bytes / 2),
        _ => (0, 0),
    };
    let mut keep = |order: &mut dyn Iterator<Item = (&usize, &String)>, left: (usize, usize)| {
        let mut passed_over = 0;
        for (index, text) in order {
            if kept.contains(index) {
                continue;
            }
            // A text's quotes stand for the encoded newline after it, or the
            // string's own.
            let encoded = escaped_string_bytes(text);
            if text.len() < bytes.saturating_sub(left.1) && encoded <= room.saturating_sub(left.0) {
                bytes -= text.len() + 1;
                room -= encoded;
                kept.insert(*index);
                continue;
            }
            passed_over += 1;
            if passed_over == MAX_PASSED_OVER {
                break;
            }
        }
    };
    keep(&mut texts.iter(), half);
    if total <= NAMED_BYTES {
        keep(&mut texts.iter().rev(), (0, 0));
    }
    for index in beside_a_cut(&texts, &kept, &mut check_allowance(blocks)) {
        kept.remove(&index);
    }
    let held = kept.iter().map(|index| texts[index].as_str());
    let text = held.collect::<Vec<_>>().join("\n");
    (!kept.is_empty()).then_some((kept, JsonValue::String(text)))
}

/// The most stretches of redacted text that may lack something without a marker for it,
/// as a URL lacks its credentials. Each is looked for in all the text that is left.
const MAX_REWRITTEN: usize = 64;

/// Whether the `kept` texts of a list may be shown without the others: whether redaction
/// surely shows of the complete list all that it can show of them alone. It does not know
/// where what it leaves stood, so a letter or digit counts as shown alone wherever it can
/// have been, and as shown in the list only where it must have been. Whatever is not
/// known answers no: a reading that was not finished, and a list longer than redaction
/// reads.
///
/// The rules read the kept texts either way.
pub(super) fn reads_alike(blocks: &[serde_json::Value], kept: &BTreeSet<usize>) -> bool {
    let texts = blocks.iter().map(JsonValue::source_content_block_text);
    let texts = texts.flatten().filter(|text| !text.is_empty());
    let (count, bytes) = texts.fold((0, 0), |(count, bytes), text| {
        (count + 1, bytes + text.len() + 1)
    });
    if kept.is_empty() || kept.len() == count {
        return true;
    }
    if bytes > MAX_MULTILINE_INPUT_BYTES {
        return false;
    }
    let (mut whole, mut part) = (String::new(), String::new());
    let mut places = Vec::with_capacity(kept.len());
    for (index, text) in texts_of(blocks) {
        if kept.contains(&index) {
            let in_whole = whole.len()..whole.len() + text.len();
            let in_part = part.len();
            places.push(SamePlace { in_whole, in_part });
            part.push_str(&text);
            part.push('\n');
        }
        whole.push_str(&text);
        whole.push('\n');
    }
    part.pop();
    whole.pop();
    if !NamedValues::of(&whole).are_told_by(&part, &places) {
        return false;
    }
    let Some([_, shown]) = shown_places(&whole) else {
        return false;
    };
    let Some([can_show, _]) = shown_places(&part) else {
        return false;
    };
    places.iter().all(|SamePlace { in_whole, in_part }| {
        let bytes = whole.as_bytes()[in_whole.clone()].iter().enumerate();
        let mut bytes = bytes.filter(|(_, byte)| byte.is_ascii_alphanumeric() || !byte.is_ascii());
        bytes.all(|(at, _)| shown[in_whole.start + at] || !can_show[in_part + at])
    })
}

/// Which bytes of `text` redaction can have left, and which it must have. `None` where it
/// did not read all of it, or left what cannot be found there.
fn shown_places(text: &str) -> Option<[Vec<bool>; 2]> {
    let (redacted, left_out) = redact_multiline_full(text);
    if left_out {
        return None;
    }
    // Redaction also changes blanks, so they are not compared.
    let is_visible = |c: &char| !c.is_whitespace();
    let mut visible = String::with_capacity(text.len());
    let mut at = Vec::with_capacity(text.len());
    for (start, c) in text.char_indices().filter(|(_, c)| is_visible(c)) {
        visible.push(c);
        at.extend(start..start + c.len_utf8());
    }
    let mut stretches = vec![redacted.as_str()];
    for marker in REPLACEMENT_MARKERS {
        let parts = stretches.into_iter().flat_map(|text| text.split(marker));
        stretches = parts.collect();
    }
    let lines = stretches.into_iter().flat_map(str::lines);
    // Each stretch where it is first found after the one before it.
    let mut first = Vec::new();
    let mut end = 0;
    let mut rewritten = 0;
    for line in lines {
        let line = line.chars().filter(is_visible).collect::<String>();
        if line.is_empty() {
            continue;
        }
        if let Some(found) = visible[end..].find(&line) {
            let start = end + found;
            end = start + line.len();
            first.push((start, line));
            continue;
        }
        rewritten += 1;
        if rewritten > MAX_REWRITTEN {
            return None;
        }
        for piece in line.split_inclusive(|c| "/?=&[]#,".contains(c)) {
            let start = end + visible[end..].find(piece)?;
            end = start + piece.len();
            first.push((start, piece.to_owned()));
        }
    }
    // And where it is last found before the one after it.
    let [mut can, mut must] = [vec![false; text.len()], vec![false; text.len()]];
    let mut before = visible.len();
    let mut open = visible.len();
    for (start, stretch) in first.iter().rev() {
        let last = visible[..before].rfind(stretch.as_str())?;
        let end = last + stretch.len();
        for at in &at[*start..end.min(open).max(*start)] {
            can[*at] = true;
        }
        for at in at.get(last..start + stretch.len()).unwrap_or_default() {
            must[*at] = true;
        }
        open = open.min(*start);
        before = last;
    }
    Some([can, must])
}

/// The blocks of a converted list whose text is to be withheld because the
/// conversion left out a text beside it.
pub(super) fn withheld(converted: &[JsonValue], blocks: &[serde_json::Value]) -> Vec<usize> {
    let holds = |index: &usize| holds_text(converted, *index);
    let texts = blocks.iter().map(JsonValue::source_content_block_text);
    let left_out = texts
        .enumerate()
        .any(|(index, text)| text.is_some_and(|text| !text.is_empty()) && !holds(&index));
    if !left_out {
        return Vec::new();
    }
    let texts = texts_of(blocks);
    let kept = texts.keys().copied().filter(holds).collect();
    beside_a_cut(&texts, &kept, &mut check_allowance(blocks))
}

/// Whether the block of a converted list at `index` still has its text.
fn holds_text(converted: &[JsonValue], index: usize) -> bool {
    let block = converted.get(index);
    block.is_some_and(|block| {
        block
            .content_block_text()
            .is_some_and(|text| !text.is_empty())
    })
}

/// The blocks of a converted list that still have a text.
pub(super) fn held(converted: &[JsonValue]) -> BTreeSet<usize> {
    let indexes = 0..converted.len();
    indexes
        .filter(|index| holds_text(converted, *index))
        .collect()
}

/// The `kept` texts that redaction reads otherwise with the omitted text beside
/// them than without it. That is decided on the complete list, by the redactor,
/// which reads no more for it than `allowance` bytes. Texts it was not read for
/// are among them.
pub(super) fn beside_a_cut(
    texts: &BTreeMap<usize, String>,
    kept: &BTreeSet<usize>,
    allowance: &mut usize,
) -> Vec<usize> {
    if kept.len() == texts.len() {
        return Vec::new();
    }
    let indexes = texts.keys().copied().collect::<Vec<_>>();
    let mut complete = String::new();
    let mut places = Vec::with_capacity(texts.len());
    for text in texts.values() {
        if !places.is_empty() {
            complete.push('\n');
        }
        places.push(complete.len()..complete.len() + text.len());
        complete.push_str(text);
    }
    let mut kept = indexes
        .iter()
        .map(|index| kept.contains(index))
        .collect::<Vec<_>>();
    let shown = kept.clone();
    let read_whole = places.partition_point(|place| place.end <= NAMED_BYTES);
    kept[read_whole..].fill(false);
    // A private key is read as one however long it is.
    for key in private_key_ranges(&complete) {
        let first = places.partition_point(|place| place.end <= key.start);
        let last = places.partition_point(|place| place.start < key.end);
        if kept[first..last].iter().any(|kept| !kept) {
            kept[first..last].fill(false);
        }
    }
    let cut = Cut {
        complete: &complete,
        places: &places,
    };
    let named = cut.named(&kept);
    let mut read = BTreeSet::new();
    let mut joined = BTreeSet::new();
    let mut shown_whole = None;
    // What is withheld in one round can be the name of what is read next.
    for round in 0.. {
        let before = kept.clone();
        if round == MAX_ROUNDS {
            kept.fill(false);
        }
        cut.withhold_nameless(&named, &mut kept);
        let mut runs = Vec::new();
        let mut start = 0;
        for part in kept.chunk_by(|one, next| one == next) {
            let run = start..start + part.len();
            start = run.end;
            if part[0] && !read.contains(&(run.start, run.end)) {
                runs.push(run);
            }
        }
        // The longest first: they hold the most should the allowance not do for all.
        runs.sort_by_key(|run| Reverse(places[run.end - 1].end - places[run.start].start));
        for run in runs {
            let left = cut.unchanged(run.clone(), allowance);
            let left = left.unwrap_or(run.end..run.end);
            kept[run.start..left.start].fill(false);
            kept[left.end..run.end].fill(false);
            read.insert((left.start, left.end));
        }
        cut.withhold_misnamed(&mut joined, &mut kept, allowance);
        if kept == before && kept.contains(&true) {
            let shown_whole = shown_whole.get_or_insert_with(|| cut.shown_whole());
            cut.withhold_shown(shown_whole, &mut kept);
        }
        if kept == before {
            break;
        }
    }
    let withheld = shown.iter().zip(&kept).zip(indexes);
    withheld
        .filter_map(|((shown, kept), index)| (*shown && !kept).then_some(index))
        .collect()
}

/// The texts of a list, `complete` with a newline between them, and the place of
/// each.
struct Cut<'a> {
    complete: &'a str,
    places: &'a [Range<usize>],
}

impl Cut<'_> {
    /// The values of the `kept` texts that only a neighbour names in the complete
    /// list, by text.
    fn named(&self, kept: &[bool]) -> BTreeMap<usize, Vec<Range<usize>>> {
        let mut named = BTreeMap::new();
        if kept.contains(&true) {
            let read = floor_char_boundary(self.complete, NAMED_BYTES);
            let values = named_value_ranges(&self.complete[..read]);
            split(&values, self.places, &mut named);
        }
        named.retain(|text, _| kept[*text]);
        named
    }

    /// Withholds each text with a value of `named` that the kept texts, read alone,
    /// do not name.
    fn withhold_nameless(&self, named: &BTreeMap<usize, Vec<Range<usize>>>, kept: &mut [bool]) {
        if !named.keys().any(|text| kept[*text]) {
            return;
        }
        let texts = (0..kept.len()).filter(|text| kept[*text]);
        let texts = texts.collect::<Vec<_>>();
        let mut alone = String::new();
        let mut places = Vec::new();
        for text in &texts {
            if !places.is_empty() {
                alone.push('\n');
            }
            let start = alone.len();
            alone.push_str(&self.complete[self.places[*text].clone()]);
            places.push(start..alone.len());
        }
        let mut found = BTreeMap::new();
        split(&named_value_ranges(&alone), &places, &mut found);
        for (at, text) in texts.into_iter().enumerate() {
            let found = found.get(&at).map_or(&[][..], Vec::as_slice);
            if let Some(values) = named.get(&text)
                && !all_held(values, found)
            {
                kept[text] = false;
            }
        }
    }

    /// What redaction shows of the complete list, read in parts of as many texts as it
    /// reads at once, and how many texts, from the first, that is known of.
    fn shown_whole(&self) -> (HashSet<String>, usize) {
        let mut shown = HashSet::new();
        let mut first = 0;
        while first < self.places.len() {
            let start = self.places[first].start;
            let end = NAMED_BYTES.min(start + MAX_MULTILINE_INPUT_BYTES);
            let next = self.places.partition_point(|place| place.end <= end);
            if next <= first {
                break;
            }
            let part = &self.complete[start..self.places[next - 1].end];
            let (part, left_out) = redact_multiline_full(part);
            if left_out {
                break;
            }
            shown.extend(words(&part).map(str::to_owned));
            first = next;
        }
        (shown, first)
    }

    /// Withholds each text with a word that redaction shows of the kept texts, but
    /// nowhere of the complete list. This asks for no reason, so it also finds what
    /// the other checks, each of which reads for one, do not.
    fn withhold_shown(&self, whole: &(HashSet<String>, usize), kept: &mut [bool]) {
        let (whole, known) = whole;
        let texts = self.places.iter().zip(&*kept).filter(|(_, kept)| **kept);
        let texts = texts.map(|(place, _)| &self.complete[place.clone()]);
        let alone = redact_multiline_full(&texts.collect::<Vec<_>>().join("\n")).0;
        let more = words(&alone).filter(|word| !whole.contains(*word));
        let more = more.collect::<HashSet<_>>();
        if more.is_empty() {
            return;
        }
        for (place, kept) in self.places.iter().zip(kept).take(*known) {
            *kept &= !words(&self.complete[place.clone()]).any(|word| more.contains(word));
        }
    }

    /// Withholds the texts at the start of a run of which redaction can show more
    /// after the run before it, where that one ends in a name: with the texts between
    /// them gone, the name can take another name for its value, which then hides
    /// nothing. `joined` are the places that were read.
    fn withhold_misnamed(
        &self,
        joined: &mut BTreeSet<(usize, usize, usize)>,
        kept: &mut [bool],
        allowance: &mut usize,
    ) {
        let mut before: Option<Range<usize>> = None;
        let mut start = 0;
        while start < kept.len() {
            let len = kept[start..].iter().take_while(|one| **one == kept[start]);
            let mut run = start..start + len.count();
            start = run.end;
            if !kept[run.start] {
                continue;
            }
            let mut least = 1;
            while let Some(before) = &before
                && !run.is_empty()
                && joined.insert((before.start, before.end, run.start))
                && self.names_next(before, allowance) != Some(false)
                && self.changed_after(before, &run, allowance) != Some(false)
            {
                let end = run.end.min(run.start + least);
                kept[run.start..end].fill(false);
                run.start = end;
                least *= 2;
            }
            if !run.is_empty() {
                before = Some(run);
            }
        }
    }

    /// Whether what follows the end of `run` is taken for a secret's value. `None`
    /// where `allowance` does not do.
    fn names_next(&self, run: &Range<usize>, allowance: &mut usize) -> Option<bool> {
        const VALUE: &str = "Synth.val-9x7Kq2";
        let end = self.places[run.end - 1].end;
        let start = self.places[run.start].start;
        let start = start.max(end.saturating_sub(NAME_CONTEXT_BYTES));
        let start = floor_char_boundary(self.complete, start);
        let text = format!("{}\n{VALUE}", &self.complete[start..end]);
        *allowance = allowance.checked_sub(text.len())?;
        Some(!redact_multiline_full(&text).0.ends_with(VALUE))
    }

    /// Whether the redactor can show something of the start of a run right after the
    /// end of the run `before` that it hides without that. `None` where `allowance` does not do.
    fn changed_after(
        &self,
        before: &Range<usize>,
        run: &Range<usize>,
        allowance: &mut usize,
    ) -> Option<bool> {
        let before = self.places[before.start].start..self.places[before.end - 1].end;
        let run = self.places[run.start].start..self.places[run.end - 1].end;
        let from = before
            .start
            .max(before.end.saturating_sub(CUT_CONTEXT_BYTES));
        let before = &self.complete[floor_char_boundary(self.complete, from)..before.end];
        let to = floor_char_boundary(self.complete, run.end.min(run.start + CUT_CONTEXT_BYTES));
        let joined = format!("{before}\n{}", &self.complete[run.start..to]);
        let cut = before.len() + 1;
        let (kept, beside) = read_beside_a_cut(allowance, |bytes| {
            let from = floor_char_boundary(&joined, cut.saturating_sub(bytes));
            let to = floor_char_boundary(&joined, joined.len().min(cut + bytes));
            (&joined[cut..to], &joined[from..to])
        })?;
        if beside.ends_with(kept.trim_start()) {
            return Some(false);
        }
        let same = kept.bytes().rev().zip(beside.bytes().rev());
        let same = same.take_while(|(kept, beside)| kept == beside).count();
        // Where nothing was hidden, nothing more can show. The part that is the
        // same can start within a marker.
        let marker = REPLACEMENT_MARKERS.iter().map(|marker| marker.len()).max();
        let changed = kept.len() - same + marker.unwrap_or(0);
        let changed = &kept[..floor_char_boundary(&kept, changed)];
        Some(
            REPLACEMENT_MARKERS
                .iter()
                .any(|marker| changed.contains(marker)),
        )
    }

    /// What is left of a run of kept texts without those that redaction reads
    /// otherwise beside the texts left out. `None` where nothing is, or where
    /// `allowance` ends before that is known.
    ///
    /// The part that reads otherwise tells how many texts to withhold at once,
    /// and a run that lost some is read again, as it has a new text beside the
    /// cut. Each time withholds more than the last.
    fn unchanged(&self, run: Range<usize>, allowance: &mut usize) -> Option<Range<usize>> {
        let mut left = run.clone();
        let mut least = 1;
        while left.start > 0
            && let Some(lines) = self.changed_at_the_start(&left, allowance)?
        {
            let start = self.places[left.start].start;
            let hidden = left.clone().take_while(|&text| {
                let before = &self.complete[start..self.places[text].start];
                before.matches('\n').count() <= lines
            });
            left.start += hidden.take(MAX_WITHHELD_IN_A_ROW).count().max(least);
            least *= 2;
            if left.start - run.start >= MAX_WITHHELD_IN_A_ROW || left.is_empty() {
                return None;
            }
        }
        least = 1;
        while left.end < self.places.len()
            && let Some(lines) = self.changed_at_the_end(&left, allowance)?
        {
            let end = self.places[left.end - 1].end;
            let hidden = left.clone().rev().take_while(|&text| {
                let after = &self.complete[self.places[text].end..end];
                after.matches('\n').count() <= lines
            });
            left.end = left
                .end
                .saturating_sub(hidden.take(MAX_WITHHELD_IN_A_ROW).count().max(least));
            least *= 2;
            if run.end - left.end >= MAX_WITHHELD_IN_A_ROW || left.is_empty() {
                return None;
            }
        }
        Some(left)
    }

    /// Whether the redactor reads the start of a run of texts otherwise after
    /// the text before it: the newlines before the last place where it does. A short
    /// run is read with what follows it, as a value can need both to be told.
    fn changed_at_the_start(
        &self,
        run: &Range<usize>,
        allowance: &mut usize,
    ) -> Option<Option<usize>> {
        let complete = self.complete;
        let start = self.places[run.start].start;
        let end = self.places[run.end - 1].end + AFTER_RUN_BYTES;
        let (kept, beside) = read_beside_a_cut(allowance, |bytes| {
            let from = floor_char_boundary(complete, start.saturating_sub(bytes));
            let to = end.min(start + bytes).min(complete.len());
            let to = floor_char_boundary(complete, to);
            (&complete[start..to], &complete[from..to])
        })?;
        if beside.ends_with(kept.trim_start()) {
            return Some(None);
        }
        let same = kept.bytes().rev().zip(beside.bytes().rev());
        let same = same.take_while(|(kept, beside)| kept == beside).count();
        let changed = &kept.as_bytes()[..(kept.len() - same).saturating_sub(1)];
        Some(Some(newlines(changed)))
    }

    /// The same of the end of a run before the text after it: the newlines after
    /// the first such place.
    fn changed_at_the_end(
        &self,
        run: &Range<usize>,
        allowance: &mut usize,
    ) -> Option<Option<usize>> {
        let complete = self.complete;
        let start = self.places[run.start].start;
        let end = self.places[run.end - 1].end;
        let (kept, beside) = read_beside_a_cut(allowance, |bytes| {
            let from = floor_char_boundary(complete, start.max(end.saturating_sub(bytes)));
            let to = floor_char_boundary(complete, complete.len().min(end + bytes));
            (&complete[from..end], &complete[from..to])
        })?;
        // A name at the end has a marker for its empty value when it is read alone.
        let read = kept.trim_end();
        if beside.starts_with(read.strip_suffix(REDACTED_SECRET).unwrap_or(read)) {
            return Some(None);
        }
        let same = kept.bytes().zip(beside.bytes());
        let same = same.take_while(|(kept, beside)| kept == beside).count();
        let changed = kept.as_bytes().get(same + 1..).unwrap_or_default();
        Some(Some(newlines(changed)))
    }
}

/// The parts of `ranges`, which are in order, that are in each of `places`, by its
/// index and from its start.
fn split(
    ranges: &[Range<usize>],
    places: &[Range<usize>],
    parts: &mut BTreeMap<usize, Vec<Range<usize>>>,
) {
    for range in ranges {
        let first = places.partition_point(|place| place.end <= range.start);
        let held = places.iter().enumerate().skip(first);
        for (text, place) in held.take_while(|(_, place)| place.start < range.end) {
            let part = range.start.max(place.start)..range.end.min(place.end);
            if !part.is_empty() {
                let part = part.start - place.start..part.end - place.start;
                parts.entry(text).or_default().push(part);
            }
        }
    }
}

/// Whether each of `values` lies in one of `ranges`. Both are in order, and none of a
/// list overlap, so only the first range that ends no earlier than a value can hold it.
fn all_held(values: &[Range<usize>], ranges: &[Range<usize>]) -> bool {
    let mut ranges = ranges.iter().peekable();
    values.iter().all(|value| {
        let ends_before = |range: &&Range<usize>| {
            compared();
            range.end < value.end
        };
        while ranges.next_if(ends_before).is_some() {}
        ranges
            .peek()
            .is_some_and(|range| range.start <= value.start)
    })
}

/// Counts what [`all_held`] compares.
fn compared() {
    #[cfg(test)]
    tests::COMPARED.with(|compared| compared.set(compared.get() + 1));
}

/// The words of `text`, without the signs of data formats around them.
fn words(text: &str) -> impl Iterator<Item = &str> {
    let words = text.split(|c: char| c.is_whitespace() || "\"'\\,;:=[]{}()<>".contains(c));
    words.filter(|word| word.contains(char::is_alphanumeric))
}

fn newlines(text: &[u8]) -> usize {
    text.iter().filter(|byte| **byte == b'\n').count()
}

/// What redaction leaves of the two texts `sides` gives for a number of bytes on
/// each side of a cut: the kept side, and both. Of a text it cannot divide, the
/// redactor leaves out more than it hides, so less is read then. `None` where
/// `allowance` does not do.
fn read_beside_a_cut<'a>(
    allowance: &mut usize,
    sides: impl Fn(usize) -> (&'a str, &'a str),
) -> Option<(String, String)> {
    let mut read = |text: &str| {
        *allowance = allowance.checked_sub(text.len())?;
        Some(redact_multiline_full(text))
    };
    let mut bytes = CUT_CONTEXT_BYTES;
    loop {
        let (kept, both) = sides(bytes);
        let (both, left_out) = read(both)?;
        if !left_out || bytes == MIN_CUT_CONTEXT_BYTES {
            return Some((read(kept)?.0, both));
        }
        bytes = (bytes - 520).max(MIN_CUT_CONTEXT_BYTES);
    }
}

#[cfg(test)]
mod tests;
