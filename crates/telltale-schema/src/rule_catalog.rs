//! Rule catalog v2: versioned presentation metadata for rules.
//!
//! A host publishes this document to services that render detections (rule
//! titles, explanations, false-positive guidance), and an external rule
//! repository's lint reads it for the content a Telltale build resolves,
//! instead of each parsing rule files. It is display metadata, not executable
//! content. Catalog v1 (`telltale.rule_catalog.v1`, Telltale 0.7) is kept
//! only as `schemas/historical/rule-catalog-v1.schema.json`.

use std::sync::LazyLock;

use jsonschema::{Validator, validator_for};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Value of the `schema` field of every v2 catalog.
pub const RULE_CATALOG_V2_ID: &str = "telltale.rule_catalog.v2";

/// JSON Schema (Draft 2020-12) for rule catalog v2.
pub const RULE_CATALOG_V2_SCHEMA: &str = include_str!("../data/rule-catalog-v2.schema.json");

/// Maximum input accepted by [`RuleCatalogV2::from_json`].
pub const RULE_CATALOG_MAX_INPUT_BYTES: usize = 8 * 1024 * 1024;

static VALIDATOR: LazyLock<Result<Validator, ()>> = LazyLock::new(|| {
    let schema: Value = serde_json::from_str(RULE_CATALOG_V2_SCHEMA).map_err(|_| ())?;
    validator_for(&schema).map_err(|_| ())
});

/// Catalog document. `semantic_identity` identifies the pipeline the
/// `enabled` flags and action scores describe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleCatalogV2 {
    /// Always [`RULE_CATALOG_V2_ID`].
    pub schema: String,
    /// The Telltale version that wrote the catalog.
    pub telltale_version: String,
    /// The pipeline's semantic identity.
    pub semantic_identity: String,
    /// One entry per loaded definition.
    pub entries: Vec<RuleCatalogEntryV2>,
}

/// One rule, modifier (a Rule v2 chain) or process-chain rule. Session scores
/// are frozen Event 3.0 contributions; action scores are individual native
/// contributions, not promotion totals. Every key is always present.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleCatalogEntryV2 {
    /// The compiled id: a Rule v2 `name`, a Rule v1 `id`.
    pub id: String,
    /// `rule`, `modifier`, or `process_chain` for a rule of the bundled
    /// process-chain pack.
    pub kind: String,
    /// The rule title.
    pub title: Option<String>,
    /// What the rule detects.
    pub explanation: String,
    /// Known false positives.
    pub falsepositives: Vec<String>,
    /// The rule category.
    pub category: Option<String>,
    /// The declared severity.
    pub severity: Option<String>,
    /// The Event 3.0 session contribution.
    pub session_score: u64,
    /// The individual action contribution; `None` when the rule does not take
    /// part in action detection.
    pub action_score: Option<u64>,
    /// Whether an action chain must happen in order.
    pub action_ordered: bool,
    /// The action chain's time window, when bounded.
    pub action_within_seconds: Option<u64>,
    /// The link an action chain requires, such as `downloaded_artifact`.
    pub action_link: Option<String>,
    /// MITRE ATLAS context tags.
    pub atlas_tags: Vec<String>,
    /// MITRE ATT&CK technique IDs: from a Rule v2 document's `attack.*` tags,
    /// or a process-chain rule's techniques.
    pub attack_techniques: Vec<String>,
    /// The signal type, such as `atomic` or `chain`.
    pub signal_type: String,
    /// The rule's tags.
    pub tags: Vec<String>,
    /// Whether the rule is in effect, policy and overrides included.
    pub enabled: bool,
    /// Categories a modifier requires.
    pub when_all_categories: Vec<String>,
    /// Rule IDs a modifier requires.
    pub when_all_rule_ids: Vec<String>,
    /// `None` for core rules; the package ID for packaged rules.
    pub package_id: Option<String>,
    /// The Rule v2 `id`; `None` for Rule v1 and process-chain rules.
    pub uuid: Option<String>,
    /// Sigma status: `experimental`, `test`, `stable`, `deprecated` or
    /// `unsupported`.
    pub status: Option<String>,
    /// The rule description.
    pub description: Option<String>,
    /// Reference links.
    pub references: Vec<String>,
    /// The rule author.
    pub author: Option<String>,
    /// The rule license.
    pub license: Option<String>,
    /// `YYYY-MM-DD`.
    pub date: Option<String>,
    /// `YYYY-MM-DD`.
    pub modified: Option<String>,
    /// Related Sigma rules.
    pub related: Vec<RuleCatalogRelatedV2>,
    /// The Rule v2 log source.
    pub logsource: Option<RuleCatalogLogSourceV2>,
    /// `sha256:<hex>` of the rule's one-rule compiled export (its behaviour
    /// revision); `None` for process-chain rules and content that does not
    /// compile.
    pub behavior_fingerprint: Option<String>,
    /// `sha256:<hex>` of the descriptive metadata the behaviour fingerprint
    /// leaves out; `None` for process-chain rules.
    pub metadata_revision: Option<String>,
}

/// A Sigma `related` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleCatalogRelatedV2 {
    /// The related rule's ID.
    pub id: String,
    /// `derived`, `obsolete`, `merged`, `renamed` or `similar`.
    #[serde(rename = "type")]
    pub kind: String,
}

/// A Rule v2 rule's `logsource`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleCatalogLogSourceV2 {
    /// The log source product.
    pub product: String,
    /// The log source category.
    pub category: String,
    /// The log source service, when named.
    pub service: Option<String>,
}

/// Privacy-safe catalog consumer error: a code-owned constant only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleCatalogError(&'static str);

impl RuleCatalogError {
    /// The closed failure code.
    pub const fn code(self) -> &'static str {
        self.0
    }
}

impl std::fmt::Display for RuleCatalogError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "rule catalog error: {}", self.0)
    }
}

impl std::error::Error for RuleCatalogError {}

impl RuleCatalogV2 {
    /// Parse and validate a catalog document; rejects other versions and
    /// unknown fields.
    pub fn from_json(bytes: &[u8]) -> Result<Self, RuleCatalogError> {
        if bytes.len() > RULE_CATALOG_MAX_INPUT_BYTES {
            return Err(RuleCatalogError("input_too_large"));
        }
        let value: Value =
            serde_json::from_slice(bytes).map_err(|_| RuleCatalogError("malformed_json"))?;
        if value.get("schema").and_then(Value::as_str) != Some(RULE_CATALOG_V2_ID) {
            return Err(RuleCatalogError("unsupported_catalog_version"));
        }
        let validator = VALIDATOR
            .as_ref()
            .map_err(|_| RuleCatalogError("schema_unavailable"))?;
        if !validator.is_valid(&value) {
            return Err(RuleCatalogError("schema_mismatch"));
        }
        serde_json::from_value(value).map_err(|_| RuleCatalogError("schema_mismatch"))
    }
}

#[cfg(test)]
mod tests;
