//! Recognizers, span selection and the rewrite of one string.

use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use super::config::TokenizationConfig;
use super::{Slot, is_slot_char};

/// Credential token grammar of the built-in `credential.api_key` class.
///
/// This mirrors two places, which must change together with it:
/// - the bundled rule `credential.api_key.pattern`
///   (`crates/telltale-rules/data/tool-call-regex.yaml`), which decides
///   whether a value is recognized at all (slot 0 or 1);
/// - `credential_token` in `crates/telltale-detect/src/v2/actions.rs`, the
///   native action gate, which decides slot 0 (counted) versus slot 1
///   (example-like).
///
/// Each entry is `(rule alternative, native alternative)`. The rule
/// alternatives are compiled under the rule's case-insensitive flag, with
/// the rule's left boundary factored out in front of them; the native ones
/// are compiled case-sensitively, as the gate compiles them.
const API_KEY_GRAMMAR: [(&str, &str); 9] = [
    (r"(?-i:sk-)[A-Za-z0-9_\-]{16,}", r"sk-[A-Za-z0-9_-]{16,}"),
    (
        r"(?-i:gh[pousr]_)[A-Za-z0-9_]{20,}",
        r"gh[pousr]_[A-Za-z0-9_]{20,}",
    ),
    // The trailing run is the native gate's: the rule matches exactly when
    // it does (the run may be empty), and the span then covers the
    // underscore-separated tail of a fine-grained token too.
    (
        r"(?-i:github_pat_)[A-Za-z0-9]{20,}[A-Za-z0-9_]*",
        r"github_pat_[A-Za-z0-9]{20,}[A-Za-z0-9_]*",
    ),
    (
        r"(?-i:gl(?:pat|oas|dt|rtr?|cbt|ptt|ft|imt|agent|wt|soat|ffct)-)[A-Za-z0-9_\-]{20,}",
        r"gl(?:pat|oas|dt|rtr?|cbt|ptt|ft|imt|agent|wt|soat|ffct)-[A-Za-z0-9_-]{20,}",
    ),
    (
        r"(?-i:(?:hf|npm)_)[A-Za-z0-9]{30,}",
        r"(?:hf|npm)_[A-Za-z0-9]{30,}",
    ),
    (
        r"(?-i:xox[abcdeprs]-)[A-Za-z0-9\-]{20,}",
        r"xox[abcdeprs]-[A-Za-z0-9-]{20,}",
    ),
    (r"(?-i:AKIA)[0-9A-Z]{16}", r"AKIA[0-9A-Z]{16}"),
    (
        r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
        r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
    ),
    // Only the credential value is the span; the word and the whitespace
    // stay in the text.
    (
        r"Bearer\s+(?P<bearer>[A-Za-z0-9._~+\/=\-]{20,})",
        r"Bearer\s+[A-Za-z0-9._~+/=-]{20,}",
    ),
];

/// Lowercased words that make the native gate treat a token as an example.
const API_KEY_EXAMPLE_WORDS: [&str; 5] = [
    "example",
    "1234567890abcdef",
    "your_",
    "placeholder",
    "redacted",
];

/// The rule's grammar with its left boundary in front: start of text or a
/// character outside `[A-Za-z0-9_-]` (under the rule's case-insensitive
/// flag). The boundary character is never part of the token group.
static API_KEY_RULE: LazyLock<Regex> = LazyLock::new(|| api_key_rule(r"(?:^|[^A-Za-z0-9_\-])"));

/// The same without the start-of-text alternative, for a search that must
/// find a token after the first character.
static API_KEY_RULE_AFTER_START: LazyLock<Regex> =
    LazyLock::new(|| api_key_rule(r"[^A-Za-z0-9_\-]"));

fn api_key_rule(boundary: &str) -> Regex {
    let alternatives = API_KEY_GRAMMAR
        .iter()
        .map(|(rule, _)| *rule)
        .collect::<Vec<_>>()
        .join("|");
    Regex::new(&format!(r"(?i){boundary}(?P<token>{alternatives})"))
        .expect("built-in grammar compiles")
}

static API_KEY_NATIVE: LazyLock<Regex> = LazyLock::new(|| {
    let alternatives = API_KEY_GRAMMAR
        .iter()
        .map(|(_, native)| *native)
        .collect::<Vec<_>>()
        .join("|");
    Regex::new(&format!(r"\A(?:{alternatives})")).expect("native grammar compiles")
});

/// One compiled operator pattern.
#[derive(Clone)]
pub(super) struct OperatorClass {
    pub(super) id: String,
    pub(super) slot: Slot,
    pub(super) pattern: String,
    regex: Regex,
    value_group: Option<usize>,
}

impl OperatorClass {
    pub(super) fn new(id: String, slot: Slot, pattern: String, regex: Regex) -> Self {
        let value_group = regex.capture_names().position(|name| name == Some("value"));
        Self {
            id,
            slot,
            pattern,
            regex,
            value_group,
        }
    }
}

/// A recognizer of one class. A candidate it returns may be marked
/// incomplete for its own reasons; selection also marks any span too short
/// to hold a slot character.
#[derive(Debug, Clone, Copy)]
pub(super) enum Recognizer {
    ApiKey,
    Operator(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Candidate {
    pub(super) range: Range<usize>,
    pub(super) slot: Slot,
    pub(super) incomplete: bool,
}

impl Recognizer {
    /// The class's first candidate whose span starts at or after `from`:
    /// earliest start, and the pattern's own preferred match there. Adds to
    /// `scanned` the bytes each search covered: up to the end of the whole
    /// match it found, or to the end of the text when it found none.
    fn first_at(
        self,
        config: &TokenizationConfig,
        text: &str,
        from: usize,
        scanned: &mut usize,
    ) -> Option<Candidate> {
        match self {
            Self::ApiKey => api_key_first_at(text, from, scanned),
            Self::Operator(index) => {
                operator_first_at(&config.operators[index], text, from, scanned)
            }
        }
    }
}

fn api_key_first_at(text: &str, from: usize, scanned: &mut usize) -> Option<Candidate> {
    // Start one character early, so the rule's boundary can read the
    // character before `from` (which a previous span may cover).
    let search = text[..from]
        .char_indices()
        .next_back()
        .map_or(0, |(index, _)| index);
    // From the first character on, start of text must not admit a token
    // before `from`.
    let rule = if search == 0 && from > 0 {
        &API_KEY_RULE_AFTER_START
    } else {
        &API_KEY_RULE
    };
    let Some(captures) = rule.captures_at(text, search) else {
        *scanned += text.len() - search;
        return None;
    };
    *scanned += captures.get(0).expect("group 0 always takes part").end() - search;
    let token = captures
        .name("token")
        .expect("token group always takes part");
    let range = captures
        .name("bearer")
        .map_or(token.range(), |value| value.range());
    let slot = if native_counts(text, token.start()) {
        Slot::API_KEY
    } else {
        Slot::API_KEY_EXAMPLE
    };
    Some(Candidate {
        range,
        slot,
        incomplete: false,
    })
}

/// Whether the native gate would count the token that starts at `start`:
/// its case-sensitive grammar matches there, the byte before is no ASCII
/// letter, digit or underscore, and the match holds no example word.
fn native_counts(text: &str, start: usize) -> bool {
    let bounded = start == 0 || {
        let byte = text.as_bytes()[start - 1];
        !(byte.is_ascii_alphanumeric() || byte == b'_')
    };
    if !bounded {
        return false;
    }
    let Some(found) = API_KEY_NATIVE.find(&text[start..]) else {
        return false;
    };
    let lower = found.as_str().to_ascii_lowercase();
    !API_KEY_EXAMPLE_WORDS
        .iter()
        .any(|word| lower.contains(word))
}

fn operator_first_at(
    class: &OperatorClass,
    text: &str,
    from: usize,
    scanned: &mut usize,
) -> Option<Candidate> {
    let mut at = from;
    while at <= text.len() {
        let Some(captures) = class.regex.captures_at(text, at) else {
            *scanned += text.len() - at;
            return None;
        };
        let whole = captures.get(0).expect("group 0 always takes part");
        *scanned += whole.end() - at;
        let span = match class.value_group {
            Some(group) => captures.get(group).map(|value| value.range()),
            None => Some(whole.range()),
        };
        // An empty span, or a `value` group that took no part, is no
        // candidate. Search on after the whole match, so each byte is
        // scanned once; an empty match moves on one character.
        if let Some(range) = span.filter(|range| !range.is_empty()) {
            return Some(Candidate {
                range,
                slot: class.slot,
                incomplete: false,
            });
        }
        at = if whole.is_empty() {
            whole.end() + text[whole.end()..].chars().next().map_or(1, char::len_utf8)
        } else {
            whole.end()
        };
    }
    None
}

/// How many times over its classes a string may be searched: the re-scan
/// allowance of one string is this times the number of classes times its
/// length.
///
/// Searches that do not overlap cover each byte about once per class: a
/// class resumes after its own span, or keeps its cached candidate when
/// another class's span ends before it. Only an overlap re-scans: a span of
/// one class covering the start of another class's candidate, or a `value`
/// group shorter than its match, makes the next search cover the same bytes
/// again. Dense ordinary text stays near one (see the bounds tests), so four
/// leaves room for occasional overlap while a re-scan on every span (which
/// grows with the square of the length) runs out within a few spans.
pub(super) const RESCAN_FACTOR: usize = 4;

/// The bytes a string's searches may cover before its recognition stops.
pub(super) fn rescan_allowance(config: &TokenizationConfig, len: usize) -> usize {
    RESCAN_FACTOR
        .saturating_mul(config.recognizers.len())
        .saturating_mul(len)
}

/// The spans of one string, and what finding them cost.
#[derive(Debug)]
pub(super) struct Selection {
    pub(super) spans: Vec<Candidate>,
    /// Bytes the searches covered.
    pub(super) scanned: usize,
    /// Whether recognition stopped at [`rescan_allowance`]: the text after
    /// the last span was not fully searched.
    pub(super) bounded: bool,
}

/// Non-overlapping spans: repeatedly the candidate with the earliest start,
/// then the longest, then the lowest slot, searching on after its end. A
/// span shorter than a slot character is marked incomplete.
///
/// Boundaries are read on the raw text: a token glued to the end of a
/// previous span (no boundary character between them) is not recognized,
/// as the rule does not match it in the raw text either.
///
/// Progress: every chosen candidate is non-empty and starts at or after the
/// search position, because a capture group lies inside its match (the
/// `regex` crate has no lookaround) and each search starts at that position.
///
/// Work: once the searches have covered more than [`rescan_allowance`]
/// bytes, selection stops and returns the spans chosen so far as bounded.
pub(super) fn select_spans(config: &TokenizationConfig, text: &str) -> Selection {
    let allowance = rescan_allowance(config, text.len());
    let mut selection = Selection {
        spans: Vec::new(),
        scanned: 0,
        bounded: false,
    };
    let mut cached: Vec<Option<Option<Candidate>>> = vec![None; config.recognizers.len()];
    let mut position = 0;
    loop {
        let mut best: Option<Candidate> = None;
        for (recognizer, cache) in config.recognizers.iter().zip(cached.iter_mut()) {
            let stale = match cache {
                None => true,
                Some(Some(candidate)) => candidate.range.start < position,
                Some(None) => false,
            };
            if stale {
                *cache = Some(recognizer.first_at(config, text, position, &mut selection.scanned));
                if selection.scanned > allowance {
                    selection.bounded = true;
                    return selection;
                }
            }
            let Some(Some(candidate)) = cache else {
                continue;
            };
            let better = best.as_ref().is_none_or(|current| {
                (
                    candidate.range.start,
                    std::cmp::Reverse(candidate.range.len()),
                    candidate.slot,
                ) < (
                    current.range.start,
                    std::cmp::Reverse(current.range.len()),
                    current.slot,
                )
            });
            if better {
                best = Some(candidate.clone());
            }
        }
        let Some(mut candidate) = best else {
            return selection;
        };
        position = candidate.range.end;
        if candidate.range.len() < Slot::ENCODED_BYTES {
            candidate.incomplete = true;
        }
        selection.spans.push(candidate);
        if position >= text.len() {
            return selection;
        }
    }
}

/// Replace every noncharacter in U+FDD0..=U+FDEF with U+FFFD (same byte
/// length) and count them.
pub(super) fn neutralize(text: &str) -> (String, usize) {
    let count = text
        .chars()
        .filter(|character| is_slot_char(*character))
        .count();
    if count == 0 {
        return (text.to_owned(), 0);
    }
    let neutral = text
        .chars()
        .map(|character| {
            if is_slot_char(character) {
                char::REPLACEMENT_CHARACTER
            } else {
                character
            }
        })
        .collect();
    (neutral, count)
}

/// `text` with each complete span replaced by its slot character; an
/// incomplete span stays as text.
pub(super) fn apply_spans(text: &str, spans: &[Candidate]) -> String {
    let mut output = String::with_capacity(text.len());
    let mut position = 0;
    for span in spans.iter().filter(|span| !span.incomplete) {
        output.push_str(&text[position..span.range.start]);
        output.push(span.slot.character());
        position = span.range.end;
    }
    output.push_str(&text[position..]);
    output
}
