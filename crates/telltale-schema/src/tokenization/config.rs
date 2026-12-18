//! The validated, compiled tokenization configuration and its digest.

use std::collections::BTreeSet;
use std::fmt;

use regex::Regex;
use sha2::{Digest, Sha256};

use super::recognize::{OperatorClass, Recognizer};
use super::{Slot, TokenFamily};

/// Most operator patterns: slots 2 to 31.
pub const MAX_OPERATOR_PATTERNS: usize = 30;
/// Most bytes of one operator pattern's text, as for rule patterns.
pub const MAX_OPERATOR_PATTERN_BYTES: usize = 1_024;
/// The class id of the built-in recognizer, which owns slots 0 and 1.
pub const API_KEY_CLASS_ID: &str = "credential.api_key";

/// What happens to a string in which a recognized value cannot be replaced
/// without the text growing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OnIncomplete {
    /// Withhold the string's whole family in the observation and flag it.
    #[default]
    Withhold,
    /// Keep the string, replace its complete spans, leave the incomplete
    /// spans as (neutralized) text, and count it.
    PassRaw,
}

impl OnIncomplete {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Withhold => "withhold",
            Self::PassRaw => "pass_raw",
        }
    }
}

/// One operator pattern as declared.
#[derive(Clone, PartialEq, Eq)]
pub struct PatternSpec {
    pub id: String,
    pub pattern: String,
}

/// Pattern text is operator configuration and can name sensitive shapes, so
/// diagnostics show only the id.
impl fmt::Debug for PatternSpec {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PatternSpec")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// The configuration as declared, before validation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TokenizationSpec {
    pub families: BTreeSet<TokenFamily>,
    pub builtin_api_key: bool,
    /// Take slots 2.. in this order.
    pub patterns: Vec<PatternSpec>,
    pub on_incomplete: OnIncomplete,
}

/// Why a configuration was rejected. Codes and pattern positions only;
/// never pattern text or input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    TooManyPatterns,
    /// The id at this position is not a canonical dotted id.
    InvalidId {
        index: usize,
    },
    /// The id at this position repeats an earlier one.
    DuplicateId {
        index: usize,
    },
    /// The id at this position is the built-in class's.
    ReservedId {
        index: usize,
    },
    PatternTooLong {
        index: usize,
    },
    InvalidPattern {
        index: usize,
    },
    /// The pattern at this position matches the empty string.
    EmptyMatch {
        index: usize,
    },
    /// The pattern at this position holds a text or line anchor (`^`, `$`,
    /// `\A`, `\z`, in any multi-line or CRLF form). Each string is scanned
    /// on its own and a value appears in several strings, so a pattern must
    /// recognize a value by the value's own characters.
    Anchored {
        index: usize,
    },
}

impl ConfigError {
    pub fn code(self) -> &'static str {
        match self {
            Self::TooManyPatterns => "too_many_patterns",
            Self::InvalidId { .. } => "invalid_id",
            Self::DuplicateId { .. } => "duplicate_id",
            Self::ReservedId { .. } => "reserved_id",
            Self::PatternTooLong { .. } => "pattern_too_long",
            Self::InvalidPattern { .. } => "invalid_pattern",
            Self::EmptyMatch { .. } => "empty_match",
            Self::Anchored { .. } => "anchored",
        }
    }

    /// The position of the offending pattern, when one pattern is at fault.
    pub fn index(self) -> Option<usize> {
        match self {
            Self::TooManyPatterns => None,
            Self::InvalidId { index }
            | Self::DuplicateId { index }
            | Self::ReservedId { index }
            | Self::PatternTooLong { index }
            | Self::InvalidPattern { index }
            | Self::EmptyMatch { index }
            | Self::Anchored { index } => Some(index),
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.index() {
            Some(index) => write!(
                formatter,
                "tokenization configuration rejected ({}, pattern {index})",
                self.code()
            ),
            None => write!(
                formatter,
                "tokenization configuration rejected ({})",
                self.code()
            ),
        }
    }
}

impl std::error::Error for ConfigError {}

/// A validated configuration with every pattern compiled once.
#[derive(Clone)]
pub struct TokenizationConfig {
    pub(super) families: BTreeSet<TokenFamily>,
    pub(super) builtin_api_key: bool,
    pub(super) operators: Vec<OperatorClass>,
    pub(super) on_incomplete: OnIncomplete,
    pub(super) recognizers: Vec<Recognizer>,
}

impl fmt::Debug for TokenizationConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TokenizationConfig")
            .field("families", &self.families)
            .field("builtin_api_key", &self.builtin_api_key)
            .field(
                "operators",
                &self
                    .operators
                    .iter()
                    .map(|class| (class.id.as_str(), class.slot))
                    .collect::<Vec<_>>(),
            )
            .field("on_incomplete", &self.on_incomplete)
            .finish()
    }
}

impl TokenizationConfig {
    pub fn new(spec: TokenizationSpec) -> Result<Self, ConfigError> {
        let TokenizationSpec {
            families,
            builtin_api_key,
            patterns,
            on_incomplete,
        } = spec;
        if patterns.len() > MAX_OPERATOR_PATTERNS {
            return Err(ConfigError::TooManyPatterns);
        }
        let mut operators: Vec<OperatorClass> = Vec::with_capacity(patterns.len());
        for (index, PatternSpec { id, pattern }) in patterns.into_iter().enumerate() {
            if id == API_KEY_CLASS_ID {
                return Err(ConfigError::ReservedId { index });
            }
            if !crate::scoring::is_canonical_contribution_id(&id) {
                return Err(ConfigError::InvalidId { index });
            }
            if operators.iter().any(|class| class.id == id) {
                return Err(ConfigError::DuplicateId { index });
            }
            if pattern.len() > MAX_OPERATOR_PATTERN_BYTES {
                return Err(ConfigError::PatternTooLong { index });
            }
            let regex = Regex::new(&pattern).map_err(|_| ConfigError::InvalidPattern { index })?;
            let parsed =
                regex_syntax::parse(&pattern).map_err(|_| ConfigError::InvalidPattern { index })?;
            if parsed.properties().look_set().contains_anchor() {
                return Err(ConfigError::Anchored { index });
            }
            if regex.is_match("") {
                return Err(ConfigError::EmptyMatch { index });
            }
            let slot = Slot::new(u8::try_from(index + 2).expect("at most 32 slots"))
                .expect("at most 30 operator patterns");
            operators.push(OperatorClass::new(id, slot, pattern, regex));
        }
        let mut recognizers = Vec::with_capacity(operators.len() + 1);
        if builtin_api_key {
            recognizers.push(Recognizer::ApiKey);
        }
        recognizers.extend((0..operators.len()).map(Recognizer::Operator));
        Ok(Self {
            families,
            builtin_api_key,
            operators,
            on_incomplete,
            recognizers,
        })
    }

    pub fn families(&self) -> &BTreeSet<TokenFamily> {
        &self.families
    }

    pub fn builtin_api_key(&self) -> bool {
        self.builtin_api_key
    }

    pub fn on_incomplete(&self) -> OnIncomplete {
        self.on_incomplete
    }

    /// The operator classes, in slot order.
    pub fn operator_classes(&self) -> impl Iterator<Item = (&str, Slot)> {
        self.operators
            .iter()
            .map(|class| (class.id.as_str(), class.slot))
    }

    /// The class id a slot carries in this configuration, if any.
    pub fn class_id(&self, slot: Slot) -> Option<&str> {
        match slot.index() {
            0 | 1 => self.builtin_api_key.then_some(API_KEY_CLASS_ID),
            index => self
                .operators
                .get(usize::from(index) - 2)
                .map(|class| class.id.as_str()),
        }
    }

    /// Whether any string can be recognized at all.
    pub fn is_active(&self) -> bool {
        !self.families.is_empty() && !self.recognizers.is_empty()
    }

    /// SHA-256 (lowercase hex) over a length-framed encoding of everything
    /// that affects output: the families, whether the built-in class is on,
    /// each operator's id, slot and pattern text, and the incomplete policy.
    pub fn digest(&self) -> String {
        let mut hasher = Sha256::new();
        let mut frame = |bytes: &[u8]| {
            hasher.update((bytes.len() as u64).to_be_bytes());
            hasher.update(bytes);
        };
        frame(b"telltale.tokenization.config.v1");
        frame(&(self.families.len() as u64).to_be_bytes());
        for family in &self.families {
            frame(family.as_str().as_bytes());
        }
        frame(&[u8::from(self.builtin_api_key)]);
        frame(&(self.operators.len() as u64).to_be_bytes());
        for class in &self.operators {
            frame(class.id.as_bytes());
            frame(&[class.slot.index()]);
            frame(class.pattern.as_bytes());
        }
        frame(self.on_incomplete.as_str().as_bytes());
        hex::encode(hasher.finalize())
    }
}
