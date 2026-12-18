//! The experimental `tokenization:` section: opt-in tokenization of
//! sensitive values before `scan` and `watch` detection. Absent, or with
//! `enabled: false`, nothing changes.
//!
//! Errors and `config show` never carry pattern text: an operator pattern can
//! name a sensitive shape. Patterns appear by id and bound rules only.

use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};
use telltale_detect::v2::tokenization::TokenizationBinding;
use telltale_schema::tokenization::{
    OnIncomplete, PatternSpec, TokenFamily, TokenizationConfig, TokenizationSpec,
};

use super::{Origin, Setting, described, entry};

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TokenizationSection {
    enabled: Option<bool>,
    fields: Option<Vec<Field>>,
    credential_api_key: Option<bool>,
    patterns: Option<Vec<PatternSection>>,
    on_incomplete: Option<Incomplete>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
enum Field {
    Message,
    ToolArguments,
    ToolResult,
}

impl Field {
    fn family(self) -> TokenFamily {
        match self {
            Self::Message => TokenFamily::Message,
            Self::ToolArguments => TokenFamily::ToolArguments,
            Self::ToolResult => TokenFamily::ToolResult,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Incomplete {
    #[default]
    Withhold,
    PassRaw,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct PatternSection {
    id: String,
    pattern: PatternText,
    #[serde(default)]
    rules: Vec<String>,
}

impl std::fmt::Debug for PatternSection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PatternSection")
            .field("id", &self.id)
            .field("rules", &self.rules)
            .finish_non_exhaustive()
    }
}

/// Pattern text. A value of the wrong type fails without being echoed.
#[derive(Clone)]
struct PatternText(String);

impl<'de> Deserialize<'de> for PatternText {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)
            .map(Self)
            .map_err(|_| serde::de::Error::custom("a tokenization pattern must be a string"))
    }
}

/// How `config show` lists a pattern: never its text.
#[derive(Clone, Debug, Serialize)]
struct ShownPattern {
    id: String,
    rules: Vec<String>,
}

/// The merged section. A later file wins per key; `patterns` and `fields`
/// are replaced whole.
#[derive(Debug)]
pub(crate) struct TokenizationSettings {
    declared: bool,
    enabled: Setting<bool>,
    fields: Setting<Vec<Field>>,
    credential_api_key: Setting<bool>,
    patterns: Setting<Vec<PatternSection>>,
    on_incomplete: Setting<Incomplete>,
    validated: Option<TokenizationRequest>,
}

impl Default for TokenizationSettings {
    fn default() -> Self {
        Self {
            declared: false,
            enabled: Setting::new(false),
            fields: Setting::new(vec![
                Field::Message,
                Field::ToolArguments,
                Field::ToolResult,
            ]),
            credential_api_key: Setting::new(true),
            patterns: Setting::new(Vec::new()),
            on_incomplete: Setting::new(Incomplete::Withhold),
            validated: None,
        }
    }
}

/// An enabled, validated configuration and its rule bindings, which a scan
/// checks against its rule plan.
#[derive(Debug, Clone)]
pub(crate) struct TokenizationRequest {
    pub(crate) config: TokenizationConfig,
    pub(crate) bindings: Vec<TokenizationBinding>,
}

impl TokenizationSettings {
    pub(super) fn apply_document(&mut self, section: Option<TokenizationSection>, path: &Path) {
        let Some(section) = section else {
            return;
        };
        self.declared = true;
        let origin = || Origin::File(path.to_path_buf());
        self.enabled.set(section.enabled, origin());
        self.fields.set(section.fields, origin());
        self.credential_api_key
            .set(section.credential_api_key, origin());
        self.patterns.set(section.patterns, origin());
        self.on_incomplete.set(section.on_incomplete, origin());
    }

    /// Validate the merged values. Errors name a code, a pattern position
    /// and the origin of the patterns; never pattern text.
    pub(super) fn check(&mut self) -> Result<(), String> {
        if !self.enabled.value {
            return Ok(());
        }
        if self.fields.value.is_empty() {
            return Err(format!(
                "invalid tokenization.fields ({}); expected at least one of message, tool_arguments, tool_result",
                self.fields.origin.describe()
            ));
        }
        let patterns = &self.patterns.value;
        if !self.credential_api_key.value && patterns.is_empty() {
            return Err(format!(
                "invalid tokenization ({}): enabled, but neither credential_api_key nor a pattern is on",
                self.enabled.origin.describe()
            ));
        }
        let config = TokenizationConfig::new(TokenizationSpec {
            families: self
                .fields
                .value
                .iter()
                .map(|field| field.family())
                .collect(),
            builtin_api_key: self.credential_api_key.value,
            patterns: patterns
                .iter()
                .map(|pattern| PatternSpec {
                    id: pattern.id.clone(),
                    pattern: pattern.pattern.0.clone(),
                })
                .collect(),
            on_incomplete: match self.on_incomplete.value {
                Incomplete::Withhold => OnIncomplete::Withhold,
                Incomplete::PassRaw => OnIncomplete::PassRaw,
            },
        })
        .map_err(|error| {
            format!(
                "invalid tokenization.patterns: {error} ({})",
                self.patterns.origin.describe()
            )
        })?;
        for (index, pattern) in patterns.iter().enumerate() {
            let mut seen = BTreeSet::new();
            if pattern.rules.iter().any(|rule| !seen.insert(rule)) {
                return Err(format!(
                    "invalid tokenization.patterns: pattern {index} names a rule twice ({})",
                    self.patterns.origin.describe()
                ));
            }
        }
        self.validated = Some(TokenizationRequest {
            config,
            // One binding per pattern, empty ones too, so a binding error
            // names the pattern's own position.
            bindings: patterns
                .iter()
                .map(|pattern| TokenizationBinding {
                    pattern_id: pattern.id.clone(),
                    rule_ids: pattern.rules.clone(),
                })
                .collect(),
        });
        Ok(())
    }

    /// The validated configuration when tokenization is enabled.
    pub(crate) fn request(&self) -> Option<&TokenizationRequest> {
        self.validated.as_ref()
    }

    /// `config show` entries, only when a settings file declares the
    /// section, so an unconfigured scan records exactly what it did before.
    pub(super) fn extend_json(&self, map: &mut serde_json::Map<String, serde_json::Value>) {
        if !self.declared {
            return;
        }
        let shown = |patterns: &[PatternSection]| {
            serde_json::json!(
                patterns
                    .iter()
                    .map(|pattern| ShownPattern {
                        id: pattern.id.clone(),
                        rules: pattern.rules.clone(),
                    })
                    .collect::<Vec<_>>()
            )
        };
        map.insert("tokenization.enabled".into(), entry(&self.enabled));
        map.insert("tokenization.fields".into(), entry(&self.fields));
        map.insert(
            "tokenization.credential_api_key".into(),
            entry(&self.credential_api_key),
        );
        map.insert(
            "tokenization.patterns".into(),
            described(
                &self.patterns,
                shown(&self.patterns.value),
                shown(&self.patterns.default),
            ),
        );
        map.insert(
            "tokenization.on_incomplete".into(),
            entry(&self.on_incomplete),
        );
    }
}
