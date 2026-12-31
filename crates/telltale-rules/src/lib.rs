//! Telltale rule language: Rule v2 parsing and validation ([`rule_v2`]),
//! rule packages, overrides and policy, and in-memory regex evaluation.
//!
//! Rule v2 compiles into the compiled rule form: [`RuleV1CompatibilityExport`]
//! with its rules, matchers and modifiers. The `RuleV1*` and `rule_v1_*` names
//! (here, in [`provenance`] and in Detection v2) name that compiled form, the
//! detector version 1 whose identity fingerprints and semantic provenance hash,
//! not an authoring format: Rule v1 documents no longer load.
//!
//! This crate is deliberately I/O-free: it never touches the filesystem, a
//! watcher, or a database. Callers hand it rule documents as strings and
//! normalized fields as in-memory values, which keeps the engine reusable for
//! batch session scanning and future inline inference-proxy evaluation alike.

// Shared with the detection views, not a supported embedding API.
#[doc(hidden)]
pub mod command_effect;
mod content;
pub mod package;
mod policy_notices;
pub mod process_chain;
pub mod provenance;
pub mod rule_v2;
mod segment;

pub use content::{
    AppliedOverride, CompiledDefinition, DefinitionKind, DefinitionMetadata, LoadedDefinition,
    LoadedRules, MAX_APPLIED_OVERRIDES, RelatedRule, RuleLogSource, RuleOverrideError,
};
pub use segment::{statement_separator, unquoted, unquoted_with_origin};

use std::collections::{BTreeMap, BTreeSet};
use telltale_schema::yaml_limits::{MAX_CONFIG_FILE_BYTES, check_yaml};

use regex::Regex;
use serde::{Deserialize, Serialize};

use telltale_schema::event::{
    Evidence, VALID_ANALYTIC_INTENTS, VALID_DETECTION_CLASSES, VALID_DETECTION_SEVERITIES,
    VALID_SIGNAL_TYPES, evidence_hash, redact_sensitive_text,
};
use telltale_schema::scoring::{
    RiskAccountingError, RiskContribution, RiskContributionType, canonicalize_contributions,
    is_canonical_contribution_id,
};

const DEFAULT_RULE_YAML: &str = include_str!("../data/tool-call-regex.yaml");

// Shared with the published vocabulary catalog, not a supported embedding API.
#[doc(hidden)]
pub const SUPPORTED_RULE_TARGETS: &[&str] = &[
    "arguments",
    "assistant_context",
    "command",
    "file_path",
    "tool_kind",
    "tool_name",
    "tool_result",
    "url",
    "user_context",
    "written_path",
];

/// Targets read from content a caller can tokenize (message text, tool
/// arguments and results, and what is derived from them). The others,
/// `tool_name` and `tool_kind`, are identity: never rewritten or
/// neutralized, so a slot character in them is literal input.
#[doc(hidden)]
pub const TOKENIZED_CONTENT_TARGETS: &[&str] = &[
    "arguments",
    "assistant_context",
    "command",
    "file_path",
    "tool_result",
    "url",
    "user_context",
    "written_path",
];

/// Most bytes one compiled pattern may hold, flag group included. Rule v2
/// rejects a longer pattern at load; Detection v2 rejects it at compile.
pub const MAX_PATTERN_BYTES: usize = 1_024;

/// Targets that carry command-line text, the only ones segment scope accepts.
// Shared with the published vocabulary catalog, not a supported embedding API.
#[doc(hidden)]
pub const SEGMENT_SCOPE_TARGETS: &[&str] = &["arguments", "command", "url"];

/// The text a `detection` selection and its exclusion evaluate together.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum MatchScope {
    /// The whole target text: an exclusion match anywhere vetoes the target.
    #[default]
    Field,
    /// Each command segment of the target text, split outside quotes on `;`,
    /// `|`, `||`, `&&` and newlines. A target matches when one segment matches
    /// the selection and that same segment does not match the exclusion.
    Segment,
    /// The whole target text for the selection, as in field scope. A selection
    /// match is dropped only when the command segment holding it matches the
    /// exclusion; any other match counts, including one that crosses segments.
    /// `arguments` holding exactly one raw JSON shell call are also judged on its
    /// decoded command, which can only drop a match.
    ExclusionSegment,
    /// The whole target text, as in field scope, and for the `command` of a tool
    /// call also the readings of it with its quotes removed. The exclusion is judged
    /// on the recorded text alone: a match in a reading is dropped only when the
    /// recorded text matches the exclusion. Where a quoted string holds a separator
    /// or a quote, a reading shows it bare, so an exclusion written for the
    /// recorded text cannot hold for the reading; a word split by quotes is still
    /// selected, and the recorded text does not match an exclusion that does not
    /// name it. Other targets and other text read as in field scope.
    RecordedExclusion,
}

impl MatchScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Field => "field",
            Self::Segment => "segment",
            Self::ExclusionSegment => "exclusion_segment",
            Self::RecordedExclusion => "recorded_exclusion",
        }
    }
}

/// Most tool calls a modifier link may span.
pub const MAX_MODIFIER_LINK_CALLS: u32 = 10;

/// How a chain modifier's steps must link: within `calls` tool calls of each
/// other (0 means within one call), in declared order unless `order` is `any`,
/// and, with `minutes`, within that many minutes of the step that completes the
/// chain when both have a source time. Rule v2 has no spelling for `minutes`
/// yet, so loaded content never sets it; the compiled form and its fingerprint
/// keep the field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModifierLink {
    pub calls: u32,
    pub order: ModifierLinkOrder,
    pub minutes: Option<u32>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ModifierLinkOrder {
    #[default]
    Declared,
    Any,
}

impl ModifierLinkOrder {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Declared => "declared",
            Self::Any => "any",
        }
    }
}

/// The effective compiled content, with each rule's matcher compiled from it.
#[derive(Debug, Clone)]
pub struct CompiledRuleSet {
    content: RuleV1CompatibilityExport,
    /// One per rule of `content`, in its order; built only by [`Self::new`].
    matchers: Vec<RuleV1ContentMatcher>,
    notices: Vec<RuleLoadNotice>,
}

/// A finding about loaded content that does not stop it from loading, such as
/// a Rule v2 filter whose case mode differs from its selection's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleLoadNotice {
    /// The compiled rule or modifier id (the Rule v2 `name`), or for
    /// [`RuleLoadNotice::OVERRIDE_LEFT_OUT`] the entry's `rule_id`, for a policy
    /// the name it gives, and nothing for [`RuleLoadNotice::NO_ACTIVE_RULES`].
    pub rule_id: String,
    /// A stable machine-readable kind, such as
    /// [`RuleLoadNotice::FILTER_CASE_MISMATCH`].
    pub kind: &'static str,
    pub message: String,
}

impl RuleLoadNotice {
    /// A Rule v2 filter whose case mode differs from its selection's.
    pub const FILTER_CASE_MISMATCH: &'static str = "filter_case_mismatch";
    /// An override entry that names no loaded rule or chain modifier, left
    /// out where the content does not carry every rule its override files
    /// may name.
    pub const OVERRIDE_LEFT_OUT: &'static str = "override_left_out";
    /// A policy names a category that no loaded rule has.
    pub const POLICY_CATEGORY_UNKNOWN: &'static str = "policy_category_unknown";
    /// A policy names a rule or chain that is not loaded.
    pub const POLICY_RULE_UNKNOWN: &'static str = "policy_rule_unknown";
    /// No rule is active, and no policy says that this is meant.
    pub const NO_ACTIVE_RULES: &'static str = "no_active_rules";
}

impl std::fmt::Display for RuleLoadNotice {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "rule '{}': {}", self.rule_id, self.message)
    }
}

/// The effective compiled rule form, read-only, for semantic compatibility
/// consumers. "V1" names the compiled detector version, not an authoring
/// format.
/// Matchers compile from the validated patterns in this export. It reflects
/// defaults and policy without exposing the source YAML.
#[derive(Debug, Clone)]
pub struct RuleV1CompatibilityExport {
    policy_name: Option<String>,
    rules: Vec<RuleV1CompatibilityRule>,
    modifiers: Vec<RuleV1CompatibilityModifier>,
    /// The patterns the rule set already compiled, so plans compiled from
    /// this export reuse them.
    regexes: RegexCache,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleV1CompatibilityRule {
    pub id: String,
    pub title: Option<String>,
    pub description: Option<String>,
    pub category: String,
    pub detection_class: String,
    pub signal_type: String,
    pub analytic_intent: String,
    pub atlas_tags: Vec<String>,
    pub severity: String,
    pub score: u64,
    pub tags: Vec<String>,
    pub explanation: String,
    pub falsepositives: Vec<String>,
    pub matchers: Vec<RuleV1CompatibilityMatcher>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleV1CompatibilityMatcher {
    pub target: String,
    pub regex: String,
    pub exclusion_regex: Option<String>,
    pub scope: MatchScope,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleV1CompatibilityModifier {
    pub id: String,
    pub score: u64,
    pub detection_class: String,
    pub signal_type: String,
    pub analytic_intent: String,
    pub atlas_tags: Vec<String>,
    pub when_all_categories: Vec<String>,
    pub when_all_rule_ids: Vec<String>,
    pub link: Option<ModifierLink>,
    pub falsepositives: Vec<String>,
    pub explanation: String,
}

#[derive(Debug, Clone)]
pub struct MatchResult {
    pub rule_ids: Vec<String>,
    pub categories: Vec<String>,
    pub detection_classes: Vec<String>,
    pub signal_types: Vec<String>,
    pub analytic_intents: Vec<String>,
    pub atlas_tags: Vec<String>,
    pub tags: Vec<String>,
    pub score: u64,
    pub contributions: Vec<RiskContribution>,
    pub evidence: Vec<Evidence>,
}

/// Compiled rule predicates independent of any observation or record type.
#[derive(Debug, Clone)]
pub struct RuleV1ContentMatcher {
    matchers: Vec<CompiledMatcher>,
}

/// A matched field: its name, its text, and the byte range of the counted
/// match in that text.
pub type FieldMatch<'a> = (&'a str, &'a str, std::ops::Range<usize>);

/// A reading of a `command` field with the quotes around its words gone, which a
/// `recorded_exclusion` rule also selects from. Its text is not the field's: it
/// never shows in evidence, and each match in it is placed by where its bytes came
/// from in `raw`, the field's text.
#[derive(Debug, Clone, Copy)]
pub struct QuoteReading<'a> {
    /// The field this reads, as passed to the matcher.
    pub raw: &'a str,
    /// The quote-free text.
    pub text: &'a str,
    /// For each byte of `text`, the offset of the same byte in `raw`.
    pub origin: &'a [u32],
}

impl RuleV1ContentMatcher {
    /// Whether [`Self::try_matching_spans_reading`] reads anything more than
    /// [`Self::try_matching_spans`] does: some matcher has `recorded_exclusion`
    /// scope on `command`.
    pub fn reads_quote_free_text(&self) -> bool {
        self.matchers
            .iter()
            .any(CompiledMatcher::reads_quote_free_text)
    }

    pub fn matching_fields<'a>(&self, fields: &'a [(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
        match self.try_matching_fields(fields, &mut |_| Ok::<_, std::convert::Infallible>(())) {
            Ok(matches) => matches,
            Err(never) => match never {},
        }
    }

    /// Charge each reached scan before execution, preserving the compiled
    /// form's short-circuiting.
    pub fn try_matching_fields<'a, E>(
        &self,
        fields: &'a [(&'a str, &'a str)],
        charge: &mut impl FnMut(usize) -> Result<(), E>,
    ) -> Result<Vec<(&'a str, &'a str)>, E> {
        Ok(self
            .try_matching_spans(fields, charge)?
            .into_iter()
            .map(|(name, value, _)| (name, value))
            .collect())
    }

    /// [`Self::try_matching_fields`] with the byte range of the counted match
    /// in each field: the first match of the first matcher that counts. In
    /// field scope an exclusion vetoes the whole field; in segment scope the
    /// range is the first match in the first segment that counts, relative to
    /// the field. The scan is the one that decides the match; nothing is rerun.
    pub fn try_matching_spans<'a, E>(
        &self,
        fields: &'a [(&'a str, &'a str)],
        charge: &mut impl FnMut(usize) -> Result<(), E>,
    ) -> Result<Vec<FieldMatch<'a>>, E> {
        self.try_matching_spans_reading(fields, &[], charge)
    }

    /// [`Self::try_matching_spans`] where a `command` matcher with
    /// `recorded_exclusion` scope also selects from each reading of the field it
    /// was given, and judges the exclusion on the field alone (see
    /// [`MatchScope::RecordedExclusion`]). A match in a reading is placed at the
    /// span of its bytes in the field.
    pub fn try_matching_spans_reading<'a, E>(
        &self,
        fields: &'a [(&'a str, &'a str)],
        readings: &[QuoteReading<'_>],
        charge: &mut impl FnMut(usize) -> Result<(), E>,
    ) -> Result<Vec<FieldMatch<'a>>, E> {
        let mut matches = Vec::new();
        for &(name, value) in fields {
            for matcher in &self.matchers {
                charge(name.len())?;
                if matcher.target != name {
                    continue;
                }
                let Some(found) = matcher.find_reading(value, readings, charge)? else {
                    continue;
                };
                matches.push((name, value, found));
                break;
            }
        }
        Ok(matches)
    }

    /// The first field, in order, that a matcher matches: the first of
    /// [`Self::matching_fields`], without scanning the fields after it.
    fn first_matching_field<'a>(
        &self,
        fields: &'a [(&'a str, &'a str)],
    ) -> Option<(&'a str, &'a str)> {
        fields.iter().copied().find(|&(name, value)| {
            self.matchers
                .iter()
                .any(|matcher| matcher.matches(name, value))
        })
    }
}

impl RuleV1CompatibilityRule {
    /// Compile the rule's matchers, reusing and extending `cache`.
    pub fn compile_content_matcher(
        &self,
        cache: &mut RegexCache,
    ) -> Result<RuleV1ContentMatcher, regex::Error> {
        self.compile_matcher(None, cache)
    }

    /// [`Self::compile_content_matcher`], except that each matcher's pattern
    /// also matches `fragment`, a regex character class: `(?:<pattern>)|<fragment>`.
    /// For text in which a value the rule would match was replaced by one
    /// such character before detection. Only a matcher whose target is in
    /// [`TOKENIZED_CONTENT_TARGETS`] gets the alternative; an identity target
    /// keeps its own pattern. Exclusions and scope are unchanged, and the
    /// rule's export, fingerprint and pattern text are untouched.
    ///
    /// An exclusion still reads the text as given, so it cannot match inside
    /// a replaced value: a match its exclusion would suppress in the original
    /// text (a fixture marker inside the value, say) is reported here.
    pub fn compile_typed_content_matcher(
        &self,
        fragment: &str,
        cache: &mut RegexCache,
    ) -> Result<RuleV1ContentMatcher, regex::Error> {
        self.compile_matcher(Some(fragment), cache)
    }

    fn compile_matcher(
        &self,
        fragment: Option<&str>,
        cache: &mut RegexCache,
    ) -> Result<RuleV1ContentMatcher, regex::Error> {
        Ok(RuleV1ContentMatcher {
            matchers: self
                .matchers
                .iter()
                .map(|matcher| {
                    let regex = match fragment {
                        Some(fragment)
                            if TOKENIZED_CONTENT_TARGETS.contains(&matcher.target.as_str()) =>
                        {
                            cache.compile(&format!("(?:{})|{fragment}", matcher.regex))?
                        }
                        _ => cache.compile(&matcher.regex)?,
                    };
                    Ok(CompiledMatcher {
                        target: matcher.target.clone(),
                        regex,
                        exclusion_regex: matcher
                            .exclusion_regex
                            .as_deref()
                            .map(|pattern| cache.compile(pattern))
                            .transpose()?,
                        scope: matcher.scope,
                    })
                })
                .collect::<Result<Vec<_>, regex::Error>>()?,
        })
    }
}

/// One loaded rule and the matcher compiled from its export at load, so a
/// rule set compiled from it reuses that work. Rule v2 rules load into this.
#[derive(Debug, Clone)]
struct CompiledRule {
    export: RuleV1CompatibilityRule,
    matcher: RuleV1ContentMatcher,
}

impl CompiledRule {
    fn new(export: RuleV1CompatibilityRule, cache: &mut RegexCache) -> Result<Self, regex::Error> {
        let matcher = export.compile_content_matcher(cache)?;
        Ok(Self { export, matcher })
    }
}

/// `matcher` is a function of `export`'s patterns, so `export` decides.
impl PartialEq for CompiledRule {
    fn eq(&self, other: &Self) -> bool {
        self.export == other.export
    }
}

#[derive(Debug, Clone)]
struct CompiledMatcher {
    target: String,
    regex: Regex,
    exclusion_regex: Option<Regex>,
    scope: MatchScope,
}

impl CompiledMatcher {
    fn reads_quote_free_text(&self) -> bool {
        self.scope == MatchScope::RecordedExclusion && self.target == "command"
    }

    /// [`Self::find`], then the readings of `value` when that finds nothing.
    fn find_reading<E>(
        &self,
        value: &str,
        readings: &[QuoteReading<'_>],
        charge: &mut impl FnMut(usize) -> Result<(), E>,
    ) -> Result<Option<std::ops::Range<usize>>, E> {
        if let Some(found) = self.find(value, charge)? {
            return Ok(Some(found));
        }
        if !self.reads_quote_free_text() {
            return Ok(None);
        }
        for reading in readings {
            let same = std::ptr::eq(reading.raw, value) || reading.raw == value;
            if same && let Some(found) = self.first_in_reading(reading, charge)? {
                // The text the exclusion is judged on is the same for every reading, so it
                // is read once, however many there are.
                if let Some(exclusion) = &self.exclusion_regex {
                    charge(value.len())?;
                    if exclusion.is_match(value) {
                        return Ok(None);
                    }
                }
                return Ok(Some(found));
            }
        }
        Ok(None)
    }

    /// The span in `reading.raw` of the first match in `reading.text`, whether or not
    /// the exclusion counts it. A match that cannot be placed counts as one that spans
    /// the whole text.
    fn first_in_reading<E>(
        &self,
        reading: &QuoteReading<'_>,
        charge: &mut impl FnMut(usize) -> Result<(), E>,
    ) -> Result<Option<std::ops::Range<usize>>, E> {
        let QuoteReading { raw, text, origin } = *reading;
        charge(text.len())?;
        let Some(found) = self.regex.find(text) else {
            return Ok(None);
        };
        let placed = (origin.len() == text.len() && !found.is_empty())
            .then(|| Some(*origin.get(found.start())?..*origin.get(found.end() - 1)? + 1))
            .flatten()
            .filter(|span| span.start < span.end && span.end as usize <= raw.len());
        Ok(Some(placed.map_or(0..raw.len(), |span| {
            span.start as usize..span.end as usize
        })))
    }

    fn matches(&self, name: &str, value: &str) -> bool {
        self.target == name
            && matches!(
                self.find(value, &mut |_| Ok::<_, std::convert::Infallible>(())),
                Ok(Some(_))
            )
    }

    /// The byte range in `value` of the match that counts, charging each scan
    /// before it runs. An exclusion is scanned only after its selection
    /// matches, over the same text: the field, or the segment in segment scope.
    fn find<E>(
        &self,
        value: &str,
        charge: &mut impl FnMut(usize) -> Result<(), E>,
    ) -> Result<Option<std::ops::Range<usize>>, E> {
        match self.scope {
            MatchScope::Field | MatchScope::RecordedExclusion => self.find_in(value, 0, charge),
            MatchScope::Segment => {
                charge(value.len())?;
                for segment in segment::segments(value) {
                    let start = segment.start;
                    // One more byte per segment bounds the per-scan overhead.
                    if let Some(found) = self.find_in(&value[segment], 1, charge)? {
                        return Ok(Some(start + found.start..start + found.end));
                    }
                }
                Ok(None)
            }
            MatchScope::ExclusionSegment => self.find_outside_excluded_segments(value, charge),
        }
    }

    /// The raw text decides, as in field scope. One exact shape can only drop a
    /// match: a raw JSON shell call whose command holds a selection match, where
    /// every such match is excluded and nothing outside the excluded segments
    /// matches the selection (see [`Self::misses_outside_exclusions`]).
    fn find_outside_excluded_segments<E>(
        &self,
        value: &str,
        charge: &mut impl FnMut(usize) -> Result<(), E>,
    ) -> Result<Option<std::ops::Range<usize>>, E> {
        if self.target == "arguments" && segment::may_be_json(value) {
            charge(value.len())?;
            if let Some(call) = segment::json_shell_call(value)
                && let (true, None) = self.first_unexcluded_match(&call.command, charge)?
                && self.misses_outside_exclusions(value, &call, charge)?
            {
                return Ok(None);
            }
        }
        Ok(self.first_unexcluded_match(value, charge)?.1)
    }

    /// Whether the selection misses a raw JSON shell call outside its command's
    /// excluded segments: the rest of the command read as one line, every other
    /// member, and the raw text with the excluded segments' own spelling blanked.
    /// Raw JSON spells a line break as an escape, which a selection can cross, so
    /// a request that decoded text splits across lines still counts. JSON can
    /// spell any character as an escape, so the raw reading also decides
    /// everything outside the excluded segments.
    fn misses_outside_exclusions<E>(
        &self,
        raw: &str,
        call: &segment::JsonShellCall,
        charge: &mut impl FnMut(usize) -> Result<(), E>,
    ) -> Result<bool, E> {
        let text = &call.command;
        charge(text.len())?;
        let mut excluded = Vec::new();
        for range in segment::segments(text) {
            let holding = segment::without_continuation(&text[range.clone()]);
            charge(holding.len() + 1)?;
            if self
                .exclusion_regex
                .as_ref()
                .is_some_and(|exclusion| exclusion.is_match(holding))
            {
                excluded.push(range);
            }
        }
        let mut remainder = String::with_capacity(text.len());
        let mut copied = 0;
        for range in &excluded {
            remainder.push_str(&text[copied..range.start]);
            copied = range.end;
        }
        remainder.push_str(&text[copied..]);
        let one_line = remainder.replace("\\\n", " ").replace('\n', " ");
        charge(one_line.len())?;
        if self.regex.is_match(&one_line) {
            return Ok(false);
        }
        let mut other_match = false;
        for text in &call.other_strings {
            charge(text.len())?;
            other_match |= self.regex.is_match(text);
        }
        if other_match {
            return Ok(false);
        }
        charge(raw.len())?;
        let Some(blanked) = segment::blank_json_spelling(raw, text, &excluded) else {
            return Ok(false);
        };
        charge(blanked.len())?;
        Ok(!self.regex.is_match(&blanked))
    }

    /// Whether the selection matches `text` at all, and its first match that no
    /// excluded segment holds. Matches and segments both run in text order, and a
    /// segment is asked for its exclusion once, so the scans stay linear.
    fn first_unexcluded_match<E>(
        &self,
        text: &str,
        charge: &mut impl FnMut(usize) -> Result<(), E>,
    ) -> Result<(bool, Option<std::ops::Range<usize>>), E> {
        charge(text.len())?;
        charge(text.len())?;
        let mut selected = false;
        let mut segments = segment::segments(text).peekable();
        // Whether the segment last asked is excluded, by where it starts.
        let mut asked = None;
        for found in self.regex.find_iter(text) {
            selected = true;
            while segments
                .peek()
                .is_some_and(|segment| segment.end <= found.start())
            {
                segments.next();
            }
            let holding = segments
                .peek()
                .filter(|segment| segment.start <= found.start() && found.end() <= segment.end);
            let excluded = match (holding, &self.exclusion_regex) {
                (Some(holding), Some(exclusion)) => {
                    let known = asked.filter(|(start, _)| *start == holding.start);
                    if let Some((_, excluded)) = known {
                        excluded
                    } else {
                        let start = holding.start;
                        let holding = segment::without_continuation(&text[holding.clone()]);
                        charge(holding.len() + 1)?;
                        let excluded = exclusion.is_match(holding);
                        asked = Some((start, excluded));
                        excluded
                    }
                }
                _ => false,
            };
            if !excluded {
                return Ok((true, Some(found.range())));
            }
        }
        Ok((selected, None))
    }

    fn find_in<E>(
        &self,
        text: &str,
        overhead: usize,
        charge: &mut impl FnMut(usize) -> Result<(), E>,
    ) -> Result<Option<std::ops::Range<usize>>, E> {
        charge(text.len() + overhead)?;
        let Some(found) = self.regex.find(text) else {
            return Ok(None);
        };
        if let Some(exclusion) = &self.exclusion_regex {
            charge(text.len() + overhead)?;
            if exclusion.is_match(text) {
                return Ok(None);
            }
        }
        Ok(Some(found.range()))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleSummary {
    pub id: String,
    pub category: String,
    pub detection_class: String,
    pub signal_type: String,
    pub analytic_intent: String,
    pub atlas_tags: Vec<String>,
    pub severity: String,
    pub score: u64,
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulePolicy {
    #[serde(default)]
    pub version: Option<u32>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub enabled_categories: Vec<String>,
    #[serde(default)]
    pub disabled_categories: Vec<String>,
    #[serde(default)]
    pub enabled_rules: Vec<String>,
    #[serde(default)]
    pub disabled_rules: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleOverrideDocument {
    version: u32,
    #[serde(default)]
    description: Option<String>,
    overrides: Vec<RuleOverrideEntry>,
}

impl RuleOverrideDocument {
    /// The rule IDs the entries name, in order.
    pub fn rule_ids(&self) -> impl Iterator<Item = &str> {
        self.overrides.iter().map(|entry| entry.rule_id.as_str())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleOverrideEntry {
    rule_id: String,
    reason: String,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    score: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleLoadMode {
    IncludeDefault,
    CustomOnly,
}

pub fn bundled_default_rule_yaml() -> &'static str {
    #[cfg(test)]
    if let Some(defective) = tests::defective_bundle() {
        return defective;
    }
    DEFAULT_RULE_YAML
}

pub fn load_default_rule_set() -> Result<CompiledRuleSet, Box<dyn std::error::Error>> {
    load_rule_set_from_documents(&[bundled_default_rule_yaml()], None)
}

/// The bundled core rules as loaded content.
pub fn bundled_default_rules() -> Result<LoadedRules, Box<dyn std::error::Error>> {
    bundled_default_rules_with(&mut RegexCache::default())
}

/// The names of the bundled core rules and chains, read without compiling
/// their patterns: whether any loaded definition shares a bundled name.
pub fn bundled_default_definition_names() -> Result<BTreeSet<String>, Box<dyn std::error::Error>> {
    serde_yaml::Deserializer::from_str(bundled_default_rule_yaml())
        .map(|document| {
            let value = serde_yaml::Value::deserialize(document)?;
            value
                .get("name")
                .and_then(serde_yaml::Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| "bundled definition has no name".into())
        })
        .collect()
}

/// [`bundled_default_rules`], compiling patterns through `regexes`. A
/// failure is a [`BundledRulesError`].
pub fn bundled_default_rules_with(
    regexes: &mut RegexCache,
) -> Result<LoadedRules, Box<dyn std::error::Error>> {
    LoadedRules::parse_with(bundled_default_rule_yaml(), regexes).map_err(|error| {
        Box::new(BundledRulesError {
            message: error.to_string(),
        }) as Box<dyn std::error::Error>
    })
}

/// The bundled core rules shipped with this build did not load: a defect of
/// the build, never of supplied content. [`bundled_default_rules`] and
/// [`bundled_default_rules_with`] fail with it, and so does a rule package
/// parse, whose namespace is checked against the bundled core rules. Match it
/// with `downcast_ref`; `Display` names the parse failure.
#[derive(Debug)]
pub struct BundledRulesError {
    message: String,
}

impl std::fmt::Display for BundledRulesError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "bundled core rules: {}", self.message)
    }
}

impl std::error::Error for BundledRulesError {}

/// Load and compile rule files with an optional policy document. Each file
/// holds one or more Rule v2 documents (see [`rule_v2`]); a Rule v1 document
/// is an error. Rules and modifiers keep file and document order. A repeated
/// rule or chain name fails, as does a repeated Rule v2 UUID.
pub fn load_rule_set_from_documents(
    rule_documents: &[&str],
    policy_document: Option<&str>,
) -> Result<CompiledRuleSet, Box<dyn std::error::Error>> {
    let loaded = rule_documents
        .iter()
        .map(|raw| LoadedRules::parse(raw))
        .collect::<Result<Vec<_>, _>>()?;
    let policy = parse_policy(policy_document)?;
    LoadedRules::merge(loaded)?.compile(policy.as_ref())
}

/// Parse a rule policy document. Its `version` may be left out; one other than
/// 1 fails.
pub fn parse_rule_policy(raw: &str) -> Result<RulePolicy, Box<dyn std::error::Error>> {
    check_yaml(raw, MAX_CONFIG_FILE_BYTES)?;
    let policy = serde_yaml::from_str::<RulePolicy>(raw)?;
    match policy.version {
        None | Some(1) => Ok(policy),
        Some(version) => Err(Box::new(UnsupportedPolicyVersion(version))),
    }
}

/// The error of [`parse_rule_policy`] for a policy of a version other than 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnsupportedPolicyVersion(pub u32);

impl std::fmt::Display for UnsupportedPolicyVersion {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "unsupported rule policy version {}; only version 1 is supported",
            self.0
        )
    }
}

impl std::error::Error for UnsupportedPolicyVersion {}

fn parse_policy(
    policy_document: Option<&str>,
) -> Result<Option<RulePolicy>, Box<dyn std::error::Error>> {
    policy_document.map(parse_rule_policy).transpose()
}

fn policy_name(policy: Option<&RulePolicy>) -> Option<String> {
    policy.and_then(|policy| {
        policy
            .name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
    })
}

fn validate_rule_override_entry(entry: &RuleOverrideEntry, source: &str) -> Result<(), String> {
    if entry.rule_id.trim().is_empty() {
        return Err(format!("rule override in {source} has empty rule_id"));
    }
    if entry.reason.trim().is_empty() {
        return Err(format!(
            "rule override for '{}' in {source} requires a non-empty reason",
            entry.rule_id
        ));
    }
    // Reasons are reported back to operators, so they follow the rule package
    // text bounds.
    if entry.reason.chars().count() > package::MAX_LABEL_LEN
        || entry.reason.chars().any(package::is_hidden_character)
    {
        return Err(format!(
            "rule override for '{}' in {source} needs a reason of at most {} characters \
             without control or invisible formatting characters",
            entry.rule_id,
            package::MAX_LABEL_LEN
        ));
    }
    if entry.enabled.is_none() && entry.score.is_none() {
        return Err(format!(
            "rule override for '{}' in {source} must set enabled or score",
            entry.rule_id
        ));
    }
    Ok(())
}

fn validate_modifier_link(
    id: &str,
    has_steps: bool,
    link: Option<ModifierLink>,
) -> Result<(), Box<dyn std::error::Error>> {
    let Some(link) = link else {
        return Ok(());
    };
    if !has_steps {
        return Err(format!("modifier '{id}' link has no steps to link").into());
    }
    if link.calls > MAX_MODIFIER_LINK_CALLS {
        return Err(format!(
            "modifier '{id}' link calls must be at most {MAX_MODIFIER_LINK_CALLS}"
        )
        .into());
    }
    Ok(())
}

pub(crate) fn validate_canonical_rule_id(
    id: &str,
    kind: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    if !is_canonical_contribution_id(id) {
        return Err(format!("{kind} id '{id}' is not canonical").into());
    }
    Ok(())
}

impl CompiledRuleSet {
    /// Pair each rule with the matcher compiled from it at load, and seed the
    /// export's cache with those patterns.
    fn new(
        rules: Vec<CompiledRule>,
        modifiers: Vec<RuleV1CompatibilityModifier>,
        policy_name: Option<String>,
        notices: Vec<RuleLoadNotice>,
    ) -> Self {
        let mut regexes = RegexCache::default();
        let (rules, matchers): (Vec<_>, Vec<_>) = rules
            .into_iter()
            .map(|rule| {
                for matcher in &rule.matcher.matchers {
                    regexes.insert(&matcher.regex);
                    if let Some(exclusion) = &matcher.exclusion_regex {
                        regexes.insert(exclusion);
                    }
                }
                (rule.export, rule.matcher)
            })
            .unzip();
        Self {
            content: RuleV1CompatibilityExport {
                policy_name,
                rules,
                modifiers,
                regexes,
            },
            matchers,
            notices,
        }
    }

    pub fn rule_count(&self) -> usize {
        self.content.rules.len()
    }

    pub fn policy_name(&self) -> Option<&str> {
        self.content.policy_name()
    }

    pub fn summaries(&self) -> Vec<RuleSummary> {
        self.content
            .rules
            .iter()
            .map(|rule| RuleSummary {
                id: rule.id.clone(),
                category: rule.category.clone(),
                detection_class: rule.detection_class.clone(),
                signal_type: rule.signal_type.clone(),
                analytic_intent: rule.analytic_intent.clone(),
                atlas_tags: rule.atlas_tags.clone(),
                severity: rule.severity.clone(),
                score: rule.score,
                // Only enabled rules compile.
                enabled: true,
            })
            .collect()
    }

    /// Findings about the loaded content that did not stop it from loading.
    pub fn notices(&self) -> &[RuleLoadNotice] {
        &self.notices
    }

    /// Add a finding the resolution of this set's content made, after the
    /// notices of its definitions.
    pub fn add_notice(&mut self, notice: RuleLoadNotice) {
        self.notices.push(notice);
    }

    /// Exposes only the effective compiled plan.  In particular, this
    /// cannot be used to recover a disabled or replaced source definition.
    pub fn compatibility_export(&self) -> RuleV1CompatibilityExport {
        self.content.clone()
    }

    pub fn evaluate(
        &self,
        fields: &[(&str, &str)],
    ) -> Result<Option<MatchResult>, RiskAccountingError> {
        let mut matched_ids = BTreeSet::new();
        let mut evidence = Vec::new();

        for (rule, matcher) in self.content.rules.iter().zip(&self.matchers) {
            if let Some((name, value)) = matcher.first_matching_field(fields) {
                matched_ids.insert(rule.id.as_str());
                evidence.push(Evidence {
                    field: name.to_string(),
                    redacted_value: redact_sensitive_text(value),
                    hash: Some(evidence_hash(value)),
                    rule_id: Some(rule.id.clone()),
                });
            }
        }

        let mut result = self.content.evaluate_matched(&matched_ids)?;
        if let Some(result) = &mut result {
            result.evidence = evidence;
        }
        Ok(result)
    }
}

impl RuleV1CompatibilityExport {
    /// A cache holding every pattern this export's rules compiled, for a
    /// plan compiled from it.
    pub fn regex_cache(&self) -> RegexCache {
        self.regexes.clone()
    }

    /// Eligible modifiers for the supplied atomic matches, in declaration order.
    pub fn triggered_modifiers(
        &self,
        matched: &BTreeSet<&str>,
    ) -> Vec<&RuleV1CompatibilityModifier> {
        self.triggered_modifiers_without(matched, &BTreeSet::new())
    }

    /// Eligible modifiers, except those the caller withholds because a session
    /// link they require was not established.
    pub fn triggered_modifiers_without(
        &self,
        matched: &BTreeSet<&str>,
        withheld: &BTreeSet<&str>,
    ) -> Vec<&RuleV1CompatibilityModifier> {
        let atomic = self
            .rules
            .iter()
            .filter(|rule| matched.contains(rule.id.as_str()))
            .collect::<Vec<_>>();
        let categories = atomic
            .iter()
            .map(|rule| rule.category.as_str())
            .collect::<BTreeSet<_>>();
        let rule_ids = atomic
            .iter()
            .map(|rule| rule.id.as_str())
            .collect::<BTreeSet<_>>();
        self.modifiers
            .iter()
            .filter(|modifier| {
                (!modifier.when_all_categories.is_empty() || !modifier.when_all_rule_ids.is_empty())
                    && modifier
                        .when_all_categories
                        .iter()
                        .all(|category| categories.contains(category.as_str()))
                    && modifier
                        .when_all_rule_ids
                        .iter()
                        .all(|id| rule_ids.contains(id.as_str()))
                    && !withheld.contains(modifier.id.as_str())
            })
            .collect()
    }

    /// Evaluate compiled session content only. The caller owns input selection,
    /// capability status and evidence; unknown IDs cannot create matches.
    pub fn evaluate_matched(
        &self,
        matched: &BTreeSet<&str>,
    ) -> Result<Option<MatchResult>, RiskAccountingError> {
        self.evaluate_matched_without(matched, &BTreeSet::new())
    }

    /// [`Self::evaluate_matched`] without the withheld modifiers.
    pub fn evaluate_matched_without(
        &self,
        matched: &BTreeSet<&str>,
        withheld: &BTreeSet<&str>,
    ) -> Result<Option<MatchResult>, RiskAccountingError> {
        let atomic = self
            .rules
            .iter()
            .filter(|rule| matched.contains(rule.id.as_str()))
            .collect::<Vec<_>>();
        let mut rule_ids = atomic
            .iter()
            .map(|rule| rule.id.clone())
            .collect::<Vec<_>>();
        let mut categories = BTreeSet::new();
        let mut detection_classes = BTreeSet::new();
        let mut signal_types = BTreeSet::new();
        let mut analytic_intents = BTreeSet::new();
        let mut atlas_tags = BTreeSet::new();
        let mut tags = BTreeSet::new();
        let mut contributions = Vec::new();
        for rule in &atomic {
            categories.insert(rule.category.clone());
            detection_classes.insert(rule.detection_class.clone());
            signal_types.insert(rule.signal_type.clone());
            analytic_intents.insert(rule.analytic_intent.clone());
            atlas_tags.extend(rule.atlas_tags.iter().cloned());
            tags.extend(rule.tags.iter().cloned());
            if rule.score > 0 {
                contributions.push(RiskContribution::new(
                    &rule.id,
                    RiskContributionType::DeterministicRule,
                    rule.score,
                    redact_sensitive_text(&rule.explanation),
                )?);
            }
        }
        for modifier in self.triggered_modifiers_without(matched, withheld) {
            rule_ids.push(modifier.id.clone());
            detection_classes.insert(modifier.detection_class.clone());
            signal_types.insert(modifier.signal_type.clone());
            analytic_intents.insert(modifier.analytic_intent.clone());
            atlas_tags.extend(modifier.atlas_tags.iter().cloned());
            if modifier.score > 0 {
                contributions.push(RiskContribution::new(
                    &modifier.id,
                    RiskContributionType::ChainModifier,
                    modifier.score,
                    redact_sensitive_text(&modifier.explanation),
                )?);
            }
        }

        let contributions = canonicalize_contributions(contributions)?;

        if rule_ids.is_empty() {
            Ok(None)
        } else {
            let score = telltale_schema::scoring::checked_risk_sum(&contributions)?;
            Ok(Some(MatchResult {
                rule_ids,
                categories: categories.into_iter().collect(),
                detection_classes: detection_classes.into_iter().collect(),
                signal_types: signal_types.into_iter().collect(),
                analytic_intents: analytic_intents.into_iter().collect(),
                atlas_tags: atlas_tags.into_iter().collect(),
                tags: tags.into_iter().collect(),
                score,
                contributions,
                evidence: Vec::new(),
            }))
        }
    }
}

impl RuleV1CompatibilityExport {
    pub fn fingerprint(&self) -> String {
        provenance::rule_v1_fingerprint(self)
    }

    pub fn policy_name(&self) -> Option<&str> {
        self.policy_name.as_deref()
    }

    pub fn rules(&self) -> &[RuleV1CompatibilityRule] {
        &self.rules
    }

    pub fn modifiers(&self) -> &[RuleV1CompatibilityModifier] {
        &self.modifiers
    }

    /// Test support for consumers of the compiled form: this export with
    /// `edit` applied to the modifier `modifier_id`. It reaches compiled values
    /// no rule format spells, such as a minutes limit between linked steps or a
    /// score above 100.
    #[doc(hidden)]
    pub fn with_modifier(
        mut self,
        modifier_id: &str,
        edit: impl FnOnce(&mut RuleV1CompatibilityModifier),
    ) -> Self {
        if let Some(modifier) = self
            .modifiers
            .iter_mut()
            .find(|modifier| modifier.id == modifier_id)
        {
            edit(modifier);
        }
        self
    }
}

fn default_enabled() -> bool {
    true
}

fn default_detection_class() -> String {
    "security_detection".to_string()
}

fn default_signal_type() -> String {
    "atomic".to_string()
}

fn default_chain_signal_type() -> String {
    "chain".to_string()
}

fn default_analytic_intent() -> String {
    "alert".to_string()
}

fn validate_rule_metadata(
    rule_id: &str,
    detection_class: &str,
    signal_type: &str,
    analytic_intent: &str,
    atlas_tags: &[String],
) -> Result<(), Box<dyn std::error::Error>> {
    validate_metadata_value(
        rule_id,
        "detection_class",
        detection_class,
        VALID_DETECTION_CLASSES,
    )?;
    validate_metadata_value(rule_id, "signal_type", signal_type, VALID_SIGNAL_TYPES)?;
    validate_metadata_value(
        rule_id,
        "analytic_intent",
        analytic_intent,
        VALID_ANALYTIC_INTENTS,
    )?;
    for tag in atlas_tags {
        if !tag.starts_with("atlas:") {
            return Err(format!(
                "rule {rule_id} uses unsupported atlas tag '{tag}'; atlas_tags must use atlas:<id>"
            )
            .into());
        }
    }
    Ok(())
}

fn validate_metadata_value(
    rule_id: &str,
    field: &str,
    value: &str,
    allowed: &[&str],
) -> Result<(), Box<dyn std::error::Error>> {
    if allowed.contains(&value) {
        Ok(())
    } else {
        Err(format!(
            "rule {rule_id} uses unsupported {field} '{value}'; supported values: {}",
            allowed.join(", ")
        )
        .into())
    }
}

/// Compiled rule patterns, keyed on their exact text, shared within one
/// build. A rule load, the detection plan compiled from it and its tokenized
/// matchers compile each distinct pattern once. A copy shares the compiled
/// program and keeps its own match scratch space, so it behaves as a fresh
/// compile does. Failures are not kept. The cache is a value its owner drops
/// with the build; there is no process-wide pattern store.
#[derive(Clone, Default)]
pub struct RegexCache {
    compiled: BTreeMap<String, Regex>,
}

/// Only the number of patterns: a cache is an optimization, never part of
/// what a rule set means, so it stays out of anything keyed on `Debug`.
impl std::fmt::Debug for RegexCache {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RegexCache")
            .field("patterns", &self.compiled.len())
            .finish()
    }
}

impl RegexCache {
    /// Compiles `pattern`, or returns the copy compiled earlier for the same text.
    pub fn compile(&mut self, pattern: &str) -> Result<Regex, regex::Error> {
        if let Some(regex) = self.compiled.get(pattern) {
            return Ok(regex.clone());
        }
        let regex = Regex::new(pattern)?;
        self.compiled.insert(pattern.to_owned(), regex.clone());
        Ok(regex)
    }

    /// Number of distinct patterns held.
    pub fn len(&self) -> usize {
        self.compiled.len()
    }

    /// Whether no pattern is held.
    pub fn is_empty(&self) -> bool {
        self.compiled.is_empty()
    }

    fn insert(&mut self, regex: &Regex) {
        self.compiled
            .entry(regex.as_str().to_owned())
            .or_insert_with(|| regex.clone());
    }
}

fn policy_allows_rule(id: &str, category: &str, policy: Option<&RulePolicy>) -> bool {
    let Some(policy) = policy else {
        return true;
    };
    if !policy.enabled_categories.is_empty()
        && !policy
            .enabled_categories
            .iter()
            .any(|enabled| enabled == category)
    {
        return false;
    }
    if policy
        .disabled_categories
        .iter()
        .any(|disabled| disabled == category)
    {
        return false;
    }
    if !policy.enabled_rules.is_empty() && !policy.enabled_rules.iter().any(|rule_id| rule_id == id)
    {
        return false;
    }
    !policy.disabled_rules.iter().any(|rule_id| rule_id == id)
}

fn policy_allows_modifier(id: &str, policy: Option<&RulePolicy>) -> bool {
    let Some(policy) = policy else {
        return true;
    };
    if !policy.enabled_rules.is_empty() && !policy.enabled_rules.iter().any(|rule_id| rule_id == id)
    {
        return false;
    }
    !policy.disabled_rules.iter().any(|rule_id| rule_id == id)
}

#[cfg(test)]
mod bundled_http_direction;

#[cfg(test)]
mod bundled_command_effects;

#[cfg(test)]
mod bundled_shell_execution;

#[cfg(test)]
mod bundled_target_lint;

#[cfg(test)]
mod test_rules;

#[cfg(test)]
mod tests;
