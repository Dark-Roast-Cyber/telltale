//! Experimental, opt-in pre-detection tokenization of sensitive values.
//!
//! **Unstable surface.** Nothing here is part of a public contract; names,
//! classes and behavior may change or be removed. No production path calls
//! it unless a caller opts in.
//!
//! [`tokenize`] recognizes configured classes once, on the raw content
//! strings of each observation, and returns a copy in which every recognized
//! value is replaced by one Unicode noncharacter, its class's slot character
//! (U+FDD0..=U+FDEF, see [`Slot`]). The character only carries position, so
//! it follows the value through every reading derived from the text later.
//! The classification of record is the out-of-band [`TokenizationReport`]:
//! counts per observation, family and slot.
//!
//! Literal input can never create a classification: every content string and
//! object key is first neutralized (each U+FDD0..=U+FDEF character becomes
//! U+FFFD) whether or not its family is selected, and counts are only taken
//! for characters the tokenizer itself writes. Two keys of one object that
//! become equal once neutralized cannot be kept apart, so such a collision
//! withholds that family in the observation as an incomplete string does
//! under [`OnIncomplete::Withhold`], in every mode.
//!
//! A replaced value is never longer than the raw one. A slot character is
//! three bytes, so a recognized span shorter than that makes its string
//! incomplete. [`OnIncomplete::Withhold`] then withholds that string's whole
//! family in the observation: a tool family takes the shape a source gives a
//! call whose value it replaced whole (`null`, one root bounded value, the
//! searchable text omitted and recorded, and for the arguments no command
//! or path facet and no operands), which detection reads as no visibility;
//! message content and part values become `null`, reported by
//! [`ObservationReport::family_withheld`]. When withholding one tool family makes the
//! bounded-value cap replace the other tool field whole, that family is
//! withheld too, so the report and the copy agree. [`OnIncomplete::PassRaw`] keeps the
//! string with every complete span replaced and only the incomplete spans
//! left as text.
//!
//! Recognition work is bounded per string by construction. Each search is
//! accounted by the bytes it covered (to the end of its whole match, or of
//! the text when it found none); once a string's searches cover more than
//! its re-scan allowance (four times its length per class), recognition of
//! that string stops and the string is incomplete, as above:
//! [`OnIncomplete::Withhold`] withholds its family, [`OnIncomplete::PassRaw`]
//! keeps the spans found so far and leaves the rest as text, and
//! [`ObservationReport::bounded`] counts it. Ordinary text, even dense with
//! values, covers each byte about once per class. What this cannot bound is
//! the regex engine's own cost within one search: a pattern whose
//! alternatives make the engine read past the match it reports (`a+b|a`
//! over a long run of `a`) costs more than the bytes accounted for it.
//!
//! Known limit: boundaries are read on the raw text, so a credential glued
//! to the end of a previous span (no boundary character between them) stays
//! as text. In the tokenized text the slot character before it is a
//! boundary, so the rule's own pattern can then match that token where it
//! did not match the raw text: a gained match.
//!
//! Content strings, by family:
//!
//! - [`TokenFamily::Message`]: every string in message content and in each
//!   content part's value.
//! - [`TokenFamily::ToolArguments`]: every string in `tool.arguments` and
//!   `tool.searchable_arguments`; the declared operation's commands, written
//!   and read paths, URLs and authored contents; and the `command.text` and
//!   `resource.path` facets, which sources copy from the call's arguments.
//! - [`TokenFamily::ToolResult`]: every string in `tool.result` and
//!   `tool.searchable_result`.
//!
//! Every other string (ids, provenance, timestamps, names, hashes, closed
//! vocabulary, other facets) is left exactly as it is. With an active
//! configuration ([`TokenizationConfig::is_active`]) the copy carries no
//! local evidence: it exists only for detection, which never reads it, and
//! local evidence can hold raw content. Every output observation passes
//! [`CanonicalObservationV2::validate`] when its input does.
//!
//! # Contract for consumers
//!
//! - Strings outside the three families are returned byte-identical and are
//!   **not** neutralized, so they can hold literal slot characters. Trust a
//!   slot character only inside content of a family whose report count for
//!   that slot is non-zero ([`ObservationReport::count`]).
//! - The report is per observation, indexed by position in the input slice
//!   given to [`tokenize`]; output observation `i` is input `i` tokenized.

mod config;
mod recognize;
mod render;

#[cfg(test)]
mod tests;

use crate::observation::{CanonicalObservationV2, ContentRewriter, rewrite_content};

pub use config::{
    API_KEY_CLASS_ID, ConfigError, MAX_OPERATOR_PATTERN_BYTES, MAX_OPERATOR_PATTERNS, OnIncomplete,
    PatternSpec, TokenizationConfig, TokenizationSpec,
};
pub use render::{REDACTED_MARKER, render};

/// The content a string belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TokenFamily {
    Message,
    ToolArguments,
    ToolResult,
}

impl TokenFamily {
    pub const ALL: [Self; 3] = [Self::Message, Self::ToolArguments, Self::ToolResult];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Message => "message",
            Self::ToolArguments => "tool_arguments",
            Self::ToolResult => "tool_result",
        }
    }

    fn index(self) -> usize {
        match self {
            Self::Message => 0,
            Self::ToolArguments => 1,
            Self::ToolResult => 2,
        }
    }
}

/// The first slot character.
const SLOT_BASE: u32 = 0xFDD0;

/// One of the 32 slots, each written as one noncharacter U+FDD0 + index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Slot(u8);

impl Slot {
    pub const COUNT: usize = 32;
    /// UTF-8 length of every slot character.
    pub const ENCODED_BYTES: usize = 3;
    /// A credential the native action gate would count.
    pub const API_KEY: Self = Self(0);
    /// A credential-shaped value the native gate treats as an example.
    pub const API_KEY_EXAMPLE: Self = Self(1);

    pub fn new(index: u8) -> Option<Self> {
        (usize::from(index) < Self::COUNT).then_some(Self(index))
    }

    pub fn index(self) -> u8 {
        self.0
    }

    pub fn character(self) -> char {
        char::from_u32(SLOT_BASE + u32::from(self.0)).expect("noncharacters are scalar values")
    }

    pub fn from_char(character: char) -> Option<Self> {
        is_slot_char(character).then(|| Self((u32::from(character) - SLOT_BASE) as u8))
    }
}

/// Whether `character` is a slot character (U+FDD0..=U+FDEF).
pub fn is_slot_char(character: char) -> bool {
    ('\u{FDD0}'..='\u{FDEF}').contains(&character)
}

/// A regex character class matching exactly the given slots' characters,
/// for embedding in a larger pattern. An empty set gives a class that
/// matches nothing.
pub fn slot_class_fragment(slots: impl IntoIterator<Item = Slot>) -> String {
    let mut slots: Vec<Slot> = slots.into_iter().collect();
    slots.sort();
    slots.dedup();
    if slots.is_empty() {
        return r"[^\s\S]".to_owned();
    }
    let mut fragment = String::from("[");
    for slot in slots {
        fragment.push_str(&format!(r"\x{{{:X}}}", u32::from(slot.character())));
    }
    fragment.push(']');
    fragment
}

/// Content-free counts for one observation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObservationReport {
    emitted: [[u64; Slot::COUNT]; 3],
    withheld: [u64; 3],
    passed_raw: [u64; 3],
    bounded: [u64; 3],
    family_withheld: [bool; 3],
    neutralized: u64,
    incomplete: bool,
}

impl ObservationReport {
    /// Slot characters written into `family`'s content.
    pub fn count(&self, family: TokenFamily, slot: Slot) -> u64 {
        self.emitted[family.index()][usize::from(slot.index())]
    }

    /// Whether any slot character of `slot` was written.
    pub fn emitted(&self, slot: Slot) -> bool {
        self.emitted
            .iter()
            .any(|counts| counts[usize::from(slot.index())] > 0)
    }

    /// Incomplete strings that withheld `family`, and members or bounded
    /// values withheld because their keys collided once neutralized.
    pub fn withheld(&self, family: TokenFamily) -> u64 {
        self.withheld[family.index()]
    }

    /// Whether every string of `family` in this observation was withheld
    /// ([`OnIncomplete::Withhold`]).
    pub fn family_withheld(&self, family: TokenFamily) -> bool {
        self.family_withheld[family.index()]
    }

    /// Incomplete strings of `family` kept with their complete spans
    /// replaced and their incomplete spans as neutralized text.
    pub fn passed_raw(&self, family: TokenFamily) -> u64 {
        self.passed_raw[family.index()]
    }

    /// Strings of `family` whose recognition stopped at the re-scan
    /// allowance; each is also counted as withheld or passed raw.
    pub fn bounded(&self, family: TokenFamily) -> u64 {
        self.bounded[family.index()]
    }

    /// Input noncharacters replaced by U+FFFD.
    pub fn neutralized(&self) -> u64 {
        self.neutralized
    }

    /// Whether any string was incomplete, or any member was dropped.
    pub fn incomplete(&self) -> bool {
        self.incomplete
    }
}

/// One report per input observation, in input order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TokenizationReport {
    observations: Vec<ObservationReport>,
}

impl TokenizationReport {
    pub fn len(&self) -> usize {
        self.observations.len()
    }

    pub fn is_empty(&self) -> bool {
        self.observations.is_empty()
    }

    pub fn observation(&self, index: usize) -> Option<&ObservationReport> {
        self.observations.get(index)
    }

    /// The classification of record: whether the tokenizer wrote `slot`
    /// into the observation at `index`.
    pub fn emitted(&self, index: usize, slot: Slot) -> bool {
        self.observations
            .get(index)
            .is_some_and(|report| report.emitted(slot))
    }
}

/// Tokenized observations, one per input in order, and their report.
#[derive(Debug, Clone)]
pub struct Tokenized {
    pub observations: Vec<CanonicalObservationV2>,
    pub report: TokenizationReport,
}

/// Tokenize `observations` under `config`. Pure and deterministic.
///
/// `charge` is called before each string's recognition with classes times
/// the string's length, a quarter of the most its searches may cover (see
/// the re-scan allowance above); its error stops the run and is returned,
/// with no partial output.
pub fn tokenize<E>(
    observations: &[CanonicalObservationV2],
    config: &TokenizationConfig,
    charge: &mut impl FnMut(usize) -> Result<(), E>,
) -> Result<Tokenized, E> {
    let mut output = Vec::with_capacity(observations.len());
    let mut reports = Vec::with_capacity(observations.len());
    for observation in observations {
        let mut rewriter = Rewriter {
            config,
            charge: &mut *charge,
            report: ObservationReport::default(),
        };
        let rewritten = rewrite_content(observation, &mut rewriter, config.is_active())?;
        reports.push(rewriter.report);
        output.push(rewritten.unwrap_or_else(|| observation.clone()));
    }
    Ok(Tokenized {
        observations: output,
        report: TokenizationReport {
            observations: reports,
        },
    })
}

struct Rewriter<'a, C> {
    config: &'a TokenizationConfig,
    charge: &'a mut C,
    report: ObservationReport,
}

impl<E, C: FnMut(usize) -> Result<(), E>> ContentRewriter for Rewriter<'_, C> {
    type Error = E;

    fn text(&mut self, family: TokenFamily, text: &str) -> Result<Option<String>, E> {
        let (neutral, count) = recognize::neutralize(text);
        self.report.neutralized = self.report.neutralized.saturating_add(count as u64);
        if !self.config.families.contains(&family) || self.config.recognizers.is_empty() {
            return Ok(Some(neutral));
        }
        (self.charge)(self.config.recognizers.len().saturating_mul(neutral.len()))?;
        let selection = recognize::select_spans(self.config, &neutral);
        let spans = selection.spans;
        if spans.is_empty() && !selection.bounded {
            return Ok(Some(neutral));
        }
        let family_index = family.index();
        if selection.bounded {
            self.report.bounded[family_index] += 1;
        }
        if selection.bounded || spans.iter().any(|span| span.incomplete) {
            self.report.incomplete = true;
            match self.config.on_incomplete {
                OnIncomplete::Withhold => {
                    self.report.withheld[family_index] += 1;
                    return Ok(None);
                }
                OnIncomplete::PassRaw => self.report.passed_raw[family_index] += 1,
            }
        }
        for span in spans.iter().filter(|span| !span.incomplete) {
            self.report.emitted[family_index][usize::from(span.slot.index())] += 1;
        }
        Ok(Some(recognize::apply_spans(&neutral, &spans)))
    }

    fn key(&mut self, key: &str) -> String {
        let (neutral, count) = recognize::neutralize(key);
        self.report.neutralized = self.report.neutralized.saturating_add(count as u64);
        neutral
    }

    fn key_reference(&self, key: &str) -> String {
        recognize::neutralize(key).0
    }

    fn collision(&mut self, family: TokenFamily) {
        self.report.incomplete = true;
        self.report.withheld[family.index()] += 1;
    }

    fn withhold_family(&mut self, family: TokenFamily) {
        self.report.incomplete = true;
        self.report.emitted[family.index()] = [0; Slot::COUNT];
        self.report.family_withheld[family.index()] = true;
    }
}
