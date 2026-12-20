//! Detection over tokenized observations. Experimental and opt-in: nothing
//! here runs unless a caller passes a [`TokenizedObservations`].
//!
//! The observations a caller tokenized with
//! [`telltale_schema::tokenization::tokenize`] are evaluated as they are, with
//! three additions, each keyed on the out-of-band report and never on a slot
//! character alone:
//!
//! - a rule bound to a class (the built-in credential class binds its own
//!   rule, an operator pattern names its rules) uses a matcher whose patterns
//!   on content targets also match that class's slot characters, but only in
//!   an observation in whose report one of those slots is counted; a
//!   `tool_name` or `tool_kind` matcher keeps its own pattern, since those
//!   are identity and never tokenized;
//! - the native credential gate counts a counted slot-0 character as a token;
//! - a message whose content was withheld is not visible to message rules.
//!
//! Every text detection writes to output is sanitized as tokenized (a slot
//! character standing as an opaque value character, so the sanitizer covers
//! its context as it would around the value), then rendered (each remaining
//! slot character becomes the redaction marker) and sanitized again, so
//! output is the sanitizer's own over text without a slot character. Hashes
//! and replay identities are taken over the tokenized text.
//!
//! Known limit: a bound rule's exclusion reads the tokenized text, so it
//! cannot match inside a replaced value. Where the exclusion matched only
//! there (a test-fixture marker inside the value), tokenized mode reports a
//! match default mode suppresses: the reporting side of the limit that any
//! other rule needing the replaced bytes no longer sees them.
//!
//! Known residual: the report is checked per observation, not per family. A
//! slot character that detection itself decodes from an escape (encoded JSON
//! arguments) is not neutralized, so in an observation that also holds a
//! real value of that class it can match a bound rule in another field: a
//! spurious detection, as a literal fake token in that field already causes.
//! It never classifies an observation the report does not count. Encoded
//! argument text is rewritten as one string, so two keys inside it that
//! become equal once neutralized are not seen as a collision; they decode as
//! duplicate keys always do (the later one wins), which an input can already
//! send without tokenization.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use sha2::{Digest, Sha256};
use telltale_rules::RuleV1ContentMatcher;
use telltale_schema::event::Event;
use telltale_schema::observation::{CanonicalObservationV2, ObservationFamily};
use telltale_schema::tokenization::{
    self, ObservationReport, Slot, TokenFamily, TokenizationConfig, TokenizationReport,
    is_slot_char,
};

use super::RuleV1CompatibilityPlan;
use super::session::ProcessingError;

/// The bundled rule the built-in credential class binds, with both its slots.
pub const API_KEY_RULE_ID: &str = "credential.api_key.pattern";

/// Rules an operator pattern binds: they also match that pattern's slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenizationBinding {
    pub pattern_id: String,
    pub rule_ids: Vec<String>,
}

/// Why bindings were rejected. Positions only; never pattern text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenizationBindingError {
    /// The binding at this position names no operator pattern.
    UnknownPattern { binding: usize },
    /// The rule at `rule` of the binding at `binding` is not an enabled rule.
    UnknownRule { binding: usize, rule: usize },
    /// A typed matcher did not compile.
    Compile,
}

impl TokenizationBindingError {
    pub fn code(self) -> &'static str {
        match self {
            Self::UnknownPattern { .. } => "unknown_pattern",
            Self::UnknownRule { .. } => "unknown_rule",
            Self::Compile => "compile",
        }
    }
}

impl fmt::Display for TokenizationBindingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownPattern { binding } => write!(
                formatter,
                "tokenization binding rejected (unknown_pattern, pattern {binding})"
            ),
            Self::UnknownRule { binding, rule } => write!(
                formatter,
                "tokenization binding rejected (unknown_rule, pattern {binding}, rule {rule})"
            ),
            Self::Compile => formatter.write_str("tokenization binding rejected (compile)"),
        }
    }
}

impl std::error::Error for TokenizationBindingError {}

#[derive(Debug)]
struct Typed {
    slots: BTreeSet<Slot>,
    matcher: RuleV1ContentMatcher,
}

/// A tokenization configuration and its rule bindings, compiled once for one
/// rule plan.
#[derive(Debug)]
pub struct CompiledTokenization {
    config: TokenizationConfig,
    session: BTreeMap<String, Typed>,
    action: BTreeMap<String, Typed>,
    identity: String,
}

impl CompiledTokenization {
    /// Compile `bindings` against `plan`'s enabled rules. The built-in class,
    /// when on, binds [`API_KEY_RULE_ID`] to slots 0 and 1 if the plan holds
    /// it. Every operator binding must name a configured pattern and enabled
    /// rules.
    pub fn compile(
        plan: &RuleV1CompatibilityPlan,
        config: TokenizationConfig,
        bindings: &[TokenizationBinding],
    ) -> Result<Self, TokenizationBindingError> {
        let rules = plan.action_export().rules();
        let mut regexes = plan.action_export().regex_cache();
        let mut bound: BTreeMap<&str, BTreeSet<Slot>> = BTreeMap::new();
        if config.builtin_api_key() && rules.iter().any(|rule| rule.id == API_KEY_RULE_ID) {
            bound
                .entry(API_KEY_RULE_ID)
                .or_default()
                .extend([Slot::API_KEY, Slot::API_KEY_EXAMPLE]);
        }
        for (index, binding) in bindings.iter().enumerate() {
            let slot = config
                .operator_classes()
                .find(|(id, _)| *id == binding.pattern_id)
                .map(|(_, slot)| slot)
                .ok_or(TokenizationBindingError::UnknownPattern { binding: index })?;
            for (position, rule_id) in binding.rule_ids.iter().enumerate() {
                if !rules.iter().any(|rule| &rule.id == rule_id) {
                    return Err(TokenizationBindingError::UnknownRule {
                        binding: index,
                        rule: position,
                    });
                }
                bound.entry(rule_id.as_str()).or_default().insert(slot);
            }
        }
        let mut session = BTreeMap::new();
        let mut action = BTreeMap::new();
        let mut hash = Sha256::new();
        let mut frame = |bytes: &[u8]| {
            hash.update((bytes.len() as u64).to_le_bytes());
            hash.update(bytes);
        };
        frame(b"telltale:detect-tokenization:v1");
        frame(config.digest().as_bytes());
        for rule in rules {
            let Some(slots) = bound.get(rule.id.as_str()) else {
                continue;
            };
            let fragment = tokenization::slot_class_fragment(slots.iter().copied());
            session.insert(
                rule.id.clone(),
                Typed {
                    slots: slots.clone(),
                    matcher: rule
                        .compile_typed_content_matcher(&fragment, &mut regexes)
                        .map_err(|_| TokenizationBindingError::Compile)?,
                },
            );
            action.insert(
                rule.id.clone(),
                Typed {
                    slots: slots.clone(),
                    matcher: super::actions::compile_typed(
                        rule,
                        &plan.action_rules.bundled,
                        &fragment,
                        &mut regexes,
                    )
                    .map_err(|_| TokenizationBindingError::Compile)?,
                },
            );
            frame(rule.id.as_bytes());
            frame(&slots.iter().map(|slot| slot.index()).collect::<Vec<_>>());
        }
        Ok(Self {
            config,
            session,
            action,
            identity: hex::encode(hash.finalize()),
        })
    }

    pub fn config(&self) -> &TokenizationConfig {
        &self.config
    }

    /// Changes with the configuration's digest and with every binding.
    pub fn identity(&self) -> &str {
        &self.identity
    }
}

/// Observations tokenized under `compiled`'s configuration and their report,
/// for [`super::evaluate_source_tokenized`]. The report must be the one
/// `tokenize` returned for exactly the evaluated observations, in order.
#[derive(Clone, Copy)]
pub struct TokenizedObservations<'a> {
    pub compiled: &'a CompiledTokenization,
    pub report: &'a TokenizationReport,
}

/// The per-source lookup the engine reads.
pub(crate) struct SourceTokens<'a> {
    compiled: &'a CompiledTokenization,
    reports: BTreeMap<&'a str, &'a ObservationReport>,
}

impl<'a> SourceTokens<'a> {
    pub(crate) fn new(
        tokens: TokenizedObservations<'a>,
        observations: &'a [CanonicalObservationV2],
    ) -> Result<Self, ProcessingError> {
        if tokens.report.len() != observations.len() {
            return Err(ProcessingError::Evaluation);
        }
        let reports = observations
            .iter()
            .enumerate()
            .map(|(index, observation)| {
                tokens
                    .report
                    .observation(index)
                    .map(|report| (observation.observation_id(), report))
                    .ok_or(ProcessingError::Evaluation)
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            compiled: tokens.compiled,
            reports,
        })
    }

    fn counted(&self, observation: &CanonicalObservationV2, slots: &BTreeSet<Slot>) -> bool {
        self.reports
            .get(observation.observation_id())
            .is_some_and(|report| {
                TokenFamily::ALL
                    .iter()
                    .any(|family| slots.iter().any(|slot| report.count(*family, *slot) > 0))
            })
    }

    fn typed<'m>(
        &self,
        table: &'m BTreeMap<String, Typed>,
        rule_id: &str,
        observation: &CanonicalObservationV2,
    ) -> Option<&'m RuleV1ContentMatcher>
    where
        'a: 'm,
    {
        table
            .get(rule_id)
            .filter(|typed| self.counted(observation, &typed.slots))
            .map(|typed| &typed.matcher)
    }

    pub(crate) fn identity(&self) -> &str {
        self.compiled.identity()
    }

    /// The typed session matcher of `rule_id`, when its slots are counted here.
    pub(crate) fn session_matcher(
        &self,
        rule_id: &str,
        observation: &CanonicalObservationV2,
    ) -> Option<&'a RuleV1ContentMatcher> {
        self.typed(&self.compiled.session, rule_id, observation)
    }

    /// The typed action matcher of `rule_id`, when its slots are counted here.
    pub(crate) fn action_matcher(
        &self,
        rule_id: &str,
        observation: &CanonicalObservationV2,
    ) -> Option<&'a RuleV1ContentMatcher> {
        self.typed(&self.compiled.action, rule_id, observation)
    }

    /// Whether a slot-0 character in this observation is a counted token.
    pub(crate) fn api_key_counted(&self, observation: &CanonicalObservationV2) -> bool {
        self.compiled.config.builtin_api_key()
            && self.counted(observation, &BTreeSet::from([Slot::API_KEY]))
    }

    /// Whether this is a message whose content was withheld.
    pub(crate) fn message_withheld(&self, observation: &CanonicalObservationV2) -> bool {
        observation.kind() == ObservationFamily::Message
            && self
                .reports
                .get(observation.observation_id())
                .is_some_and(|report| report.family_withheld(TokenFamily::Message))
    }
}

/// `text` sanitized for output by `sanitize`, which charges its own work.
///
/// Default mode sanitizes once. Tokenized mode sanitizes the tokenized text,
/// in which a slot character stands where the value stood, so the sanitizer
/// applies the covers it applies around a value; then renders what is left
/// of each slot as the marker and sanitizes that again, so the output is
/// the sanitizer's own over text without a slot character. When the first
/// pass covered every slot, its output is already that and is final.
pub(crate) fn sanitized<E>(
    tokenized: bool,
    text: &str,
    sanitize: &mut impl FnMut(&str) -> Result<String, E>,
) -> Result<String, E> {
    let first = sanitize(text)?;
    if !tokenized || !first.chars().any(is_slot_char) {
        return Ok(first);
    }
    sanitize(&tokenization::render(&first, &[]).0)
}

/// Whether any event or action finding holds a slot character.
///
/// A verification aid for comparisons over a corpus, where a slot character
/// in tokenized output shows a rendering exit was missed. It is not a runtime
/// gate: strings outside the tokenized families (tool names, ids, model
/// strings) pass through unneutralized, and default mode already emits any
/// literal noncharacter they hold, so failing a source on it would let
/// whoever controls such a string switch detection off.
pub fn output_holds_slot(events: &[Event], actions: &[super::ActionFinding]) -> bool {
    let holds = |bytes: Result<Vec<u8>, serde_json::Error>| {
        bytes.map_or(true, |bytes| {
            String::from_utf8(bytes).map_or(true, |text| text.chars().any(is_slot_char))
        })
    };
    events.iter().any(|event| holds(serde_json::to_vec(event)))
        || actions
            .iter()
            .any(|action| holds(super::actions::encoded_finding(action)))
}
