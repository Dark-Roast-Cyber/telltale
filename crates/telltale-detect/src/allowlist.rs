//! Allowlist suppression: loads suppression entries, matches them against
//! projected detections, marks suppressed events, and fingerprints the
//! effective suppressions for producer provenance. Allowlists run once, after
//! detection and Event3 projection.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use telltale_schema::yaml_limits::{MAX_CONFIG_FILE_BYTES, check_yaml, read_yaml_file};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use telltale_schema::event::{
    Event, Evidence, is_canonical_opaque_identifier_for_kind, terminal_session_id,
};
use telltale_schema::provenance::{
    ProducerProvenanceError, ProducerSuppressionProvenance, ProducerSuppressionState,
    SUPPRESSION_V1_CANONICALIZATION,
};
use telltale_schema::source::Source;

const SUPPRESSION_FINGERPRINT_DOMAIN: &[u8] = b"telltale:producer-suppression-v1-fingerprint:v1\0";

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Allowlist {
    #[serde(default)]
    pub version: Option<u32>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    suppressions: Vec<Suppression>,
    #[serde(skip)]
    configured: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Suppression {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    clients: Vec<String>,
    #[serde(default)]
    session_ids: Vec<String>,
    #[serde(default)]
    tool_names: Vec<String>,
    #[serde(default)]
    rule_ids: Vec<String>,
    #[serde(default)]
    categories: Vec<String>,
    #[serde(default)]
    source_path_hashes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuppressionMatch {
    pub name: String,
}

/// The entries that together cover all of a detection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuppressionCoverage {
    pub names: Vec<String>,
}

/// What the allowlist has to know of the active rules.
#[derive(Debug, Clone, Default)]
pub struct RuleCoverage {
    /// The category of each rule; chains have none.
    pub categories: BTreeMap<String, String>,
    /// Rules whose matches are routine activity, such as any shell command. They
    /// alone do not keep a detection that is covered otherwise.
    pub routine: BTreeSet<String>,
}

pub fn load_allowlist(path: Option<&Path>) -> Result<Allowlist, Box<dyn std::error::Error>> {
    let Some(path) = path else {
        return Ok(Allowlist::default());
    };
    let raw = read_yaml_file(path)
        .map_err(|error| format!("could not read allowlist {}: {error}", path.display()))?;
    Allowlist::from_yaml(&raw)
        .map_err(|error| format!("invalid allowlist {}: {error}", path.display()).into())
}

impl Allowlist {
    /// Its `version` may be left out; one other than 1 fails.
    pub fn from_yaml(raw: &str) -> Result<Self, Box<dyn std::error::Error>> {
        check_yaml(raw, MAX_CONFIG_FILE_BYTES)?;
        let mut allowlist = serde_yaml::from_str::<Allowlist>(raw)?;
        if let Some(version) = allowlist.version.filter(|version| *version != 1) {
            return Err(format!(
                "unsupported allowlist version {version}; only version 1 is supported"
            )
            .into());
        }
        allowlist.configured = true;
        Ok(allowlist)
    }

    /// The positions, from 1, of the entries that hide whole sessions by the tool
    /// of their first call: with `tool_names`, and neither rules nor sessions.
    pub fn entries_by_tool_alone(&self) -> Vec<usize> {
        self.suppressions
            .iter()
            .zip(1..)
            .filter(|(entry, _)| {
                !entry.tool_names.is_empty()
                    && !entry.names_rules()
                    && entry.session_ids.is_empty()
                    && entry.source_path_hashes.is_empty()
            })
            .map(|(_, position)| position)
            .collect()
    }

    /// Fails only if the suppression list does not serialize.
    pub fn suppression_provenance(
        &self,
    ) -> Result<ProducerSuppressionProvenance, ProducerProvenanceError> {
        if !self.configured {
            return Ok(ProducerSuppressionProvenance::none());
        }

        let entries = self
            .suppressions
            .iter()
            .map(CanonicalSuppression::from)
            .collect::<Vec<_>>();
        let canonical = serde_json::to_vec(&CanonicalSuppressions { entries })
            .map_err(|_| ProducerProvenanceError::Serialization)?;
        let mut hasher = Sha256::new();
        hasher.update(SUPPRESSION_FINGERPRINT_DOMAIN);
        hasher.update(canonical);
        let fingerprint = format!("sha256:{}", hex::encode(hasher.finalize()));
        Ok(ProducerSuppressionProvenance {
            canonicalization: SUPPRESSION_V1_CANONICALIZATION.to_string(),
            state: ProducerSuppressionState::Configured,
            fingerprint: Some(fingerprint),
            count: self.suppressions.len() as u64,
        })
    }

    /// The first entry that matches any rule of a detection.
    ///
    /// **Deprecated: use [`Self::coverage_of`].** An entry for one rule stands for the
    /// whole session here, so it hides every other finding of that session too. Kept
    /// for hosts that call it; Telltale does not. The attribute is missing because the
    /// API baseline takes it for a change of a minor version.
    pub fn suppression_for(&self, source: &Source, event: &Event) -> Option<SuppressionMatch> {
        if event.event_type != "detection" {
            return None;
        }
        let any_of = |allowed: &[String], values: &[String]| {
            allowed.is_empty() || allowed.iter().any(|allowed| values.contains(allowed))
        };
        self.suppressions
            .iter()
            .find(|entry| {
                entry.matches_session(source, event)
                    && any_of(&entry.rule_ids, &event.rule_ids)
                    && any_of(&entry.categories, &event.categories)
            })
            .map(|entry| SuppressionMatch {
                name: entry.shown_name(),
            })
    }

    /// The entries that together cover all of a detection, if they do. An entry
    /// without `rule_ids` and `categories` covers every detection it matches.
    /// Others cover rules, and each rule and chain of the detection that is not
    /// routine has to be covered: one that is not keeps the detection whole.
    pub fn coverage_of(
        &self,
        source: &Source,
        event: &Event,
        rules: &RuleCoverage,
    ) -> Option<SuppressionCoverage> {
        if event.event_type != "detection" {
            return None;
        }
        let entries = self
            .suppressions
            .iter()
            .filter(|entry| entry.matches_session(source, event))
            .collect::<Vec<_>>();
        if let Some(entry) = entries.iter().find(|entry| !entry.names_rules()) {
            return Some(SuppressionCoverage {
                names: vec![entry.shown_name()],
            });
        }
        let all_covered = event.rule_ids.iter().all(|id| {
            rules.routine.contains(id) || entries.iter().any(|entry| entry.covers(id, rules))
        });
        let names = entries
            .iter()
            .filter(|entry| event.rule_ids.iter().any(|id| entry.covers(id, rules)))
            .map(|entry| entry.shown_name())
            .collect::<Vec<_>>();
        (all_covered && !names.is_empty()).then_some(SuppressionCoverage { names })
    }
}

#[derive(Serialize)]
struct CanonicalSuppressions {
    entries: Vec<CanonicalSuppression>,
}

#[derive(Serialize)]
struct CanonicalSuppression {
    name: String,
    clients: Vec<String>,
    session_ids: Vec<String>,
    tool_names: Vec<String>,
    rule_ids: Vec<String>,
    categories: Vec<String>,
    source_path_hashes: Vec<String>,
}

impl From<&Suppression> for CanonicalSuppression {
    fn from(suppression: &Suppression) -> Self {
        Self {
            name: canonical_suppression_name(suppression),
            clients: sorted_unique(&suppression.clients),
            session_ids: sorted_unique(&suppression.session_ids),
            tool_names: sorted_unique(&suppression.tool_names),
            rule_ids: sorted_unique(&suppression.rule_ids),
            categories: sorted_unique(&suppression.categories),
            source_path_hashes: sorted_unique(&suppression.source_path_hashes),
        }
    }
}

fn canonical_suppression_name(suppression: &Suppression) -> String {
    let name = suppression.name.as_deref().unwrap_or("unnamed_suppression");
    telltale_schema::event::opaque_identifier("suppression", name)
}

fn sorted_unique(values: &[String]) -> Vec<String> {
    let mut values = values.to_vec();
    values.sort_unstable();
    values.dedup();
    values
}

impl Suppression {
    /// Whether the criteria for a session as a whole match. A detection has one
    /// tool name to go by, that of the first call read of its session.
    fn matches_session(&self, source: &Source, event: &Event) -> bool {
        let tool_names = optional_slice(event.tool_name.as_deref());
        let source_path_hashes = optional_slice(event.source_path_hash.as_deref());

        self.has_any_criteria()
            && matches_optional(
                &self.clients,
                &[source.client.as_str(), event.client.as_str()],
            )
            && matches_session(&self.session_ids, &event.session_id)
            && matches_optional(&self.tool_names, &tool_names)
            && matches_optional(&self.source_path_hashes, &source_path_hashes)
    }

    fn names_rules(&self) -> bool {
        !self.rule_ids.is_empty() || !self.categories.is_empty()
    }

    /// Whether the entry names this rule or chain, by each criterion it has.
    fn covers(&self, rule_id: &str, rules: &RuleCoverage) -> bool {
        let category = rules.categories.get(rule_id).map(String::as_str);
        matches_optional(&self.rule_ids, &[rule_id])
            && matches_optional(&self.categories, &optional_slice(category))
    }

    fn shown_name(&self) -> String {
        let name = self.name.as_deref();
        name.unwrap_or("unnamed_suppression").to_string()
    }

    fn has_any_criteria(&self) -> bool {
        !self.clients.is_empty()
            || !self.session_ids.is_empty()
            || !self.tool_names.is_empty()
            || !self.rule_ids.is_empty()
            || !self.categories.is_empty()
            || !self.source_path_hashes.is_empty()
    }
}

/// Marks a detection as suppressed by one entry.
pub fn suppress_detection(event: &mut Event, suppression_match: &SuppressionMatch) {
    suppress(event, std::slice::from_ref(&suppression_match.name));
}

/// Marks a detection as suppressed by the entries that cover it.
pub fn suppress_covered_detection(event: &mut Event, coverage: &SuppressionCoverage) {
    suppress(event, &coverage.names);
}

fn suppress(event: &mut Event, names: &[String]) {
    if event.event_type != "detection" {
        return;
    }
    event.severity = "informational".to_string();
    event.risk_score = 0;
    event.risk_contributions.clear();
    event.timeline_anchors.clear();
    push_tag(&mut event.tags, "suppressed");
    for name in names {
        push_tag(&mut event.tags, &format!("allowlist:{name}"));
        event.evidence.push(Evidence {
            field: "allowlist".to_string(),
            redacted_value: name.clone(),
            hash: None,
            rule_id: None,
        });
    }
    event.response = None;
}

fn push_tag(tags: &mut Vec<String>, tag: &str) {
    if !tags.iter().any(|existing| existing == tag) {
        tags.push(tag.to_string());
    }
}

fn matches_optional(allowed: &[String], values: &[&str]) -> bool {
    allowed.is_empty()
        || allowed
            .iter()
            .any(|allowed| values.iter().any(|value| allowed == value))
}

/// An entry matches the raw session id, or, when it is an exact canonical
/// session marker, only the id the event reports. Marker text never matches a
/// raw id, so a session stored under another session's hash text is not
/// suppressed by an entry for that other session.
fn matches_session(allowed: &[String], session_id: &str) -> bool {
    allowed.is_empty()
        || allowed.iter().any(|entry| {
            if is_canonical_opaque_identifier_for_kind("session", entry) {
                *entry == terminal_session_id(session_id)
            } else {
                entry == session_id
            }
        })
}

fn optional_slice(value: Option<&str>) -> Vec<&str> {
    value.into_iter().collect()
}

#[cfg(test)]
mod tests;
