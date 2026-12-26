//! Rules-only fixture evaluation for `rules test` and `rules coverage`.
//! Neither command uses scan state, MCP inventory, or process-chain rules.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::discovery::discover_sources_best_effort;
use crate::rules::RuleInputs;
use telltale_core::canonical_runtime::{SourceContext, SourceResult, process_source};
use telltale_schema::event::{PrivacySanitizer, SanitizationContext, terminal_identifier};
use telltale_schema::source::Source;

/// The severity bands and the session scoring that settings select.
pub(super) type Scoring = (
    telltale_schema::scoring::RiskThresholds,
    telltale_detect::v2::SessionScoring,
);

/// Evaluates a fixture. One with a damaged record fails: what the rules do not
/// see of it is a mistake in the fixture, not a gap in the rules.
pub(super) fn fixture_evaluator(
    rule_set: &crate::rules::CompiledRuleSet,
    (risk_thresholds, scoring): Scoring,
) -> Result<impl Fn(&Source) -> Result<SourceResult, String>, Box<dyn std::error::Error>> {
    let rules = telltale_detect::v2::compile_rule_v1(&rule_set.compatibility_export())?
        .with_session_scoring(scoring);
    let observed_at = telltale_schema::observation::ObservedAt::new(
        time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339)?,
    )?;
    let prior = crate::baseline::BaselineSnapshotStore::default();
    Ok(move |source: &Source| {
        let result = process_source(
            source,
            observed_at.clone(),
            None,
            SourceContext {
                mcp_servers: &[],
                rules: &rules,
                pre_policy_rules: None,
                process: None,
                prior: &prior,
                baseline_deviation: Default::default(),
                tokenization: None,
                risk_thresholds,
                large_source_bytes: Default::default(),
            },
        )
        .map_err(|error| error.to_string())?;
        match result.quarantined.iter().find(|unit| unit.is_damage()) {
            Some(unit) => Err(format!(
                "record {} is damaged: {}",
                unit.source_sequence, unit.code
            )),
            None => Ok(result),
        }
    })
}

pub(crate) fn run_rules_coverage(
    root: &Path,
    discovery_root: &crate::discovery::DiscoveryRoot,
    rules: &RuleInputs,
    scoring: Scoring,
) -> Result<(), Box<dyn std::error::Error>> {
    let resolution = rules.resolve()?;
    let rule_set = &resolution.rule_set;
    let (all_falsepositives, mut all_rule_categories) = load_rule_metadata(&resolution.content);

    let sources = discover_sources_best_effort(discovery_root);
    if sources.is_empty() {
        println!(
            "No fixture sources found under {}",
            PrivacySanitizer::sanitize(SanitizationContext::Path, &root.to_string_lossy())
        );
        return Ok(());
    }

    let evaluate = fixture_evaluator(rule_set, scoring)?;

    // Build coverage map: rule_id -> (positive session_ids, clients).
    let mut positive_sessions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut rule_clients: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut all_rule_ids: BTreeSet<String> = BTreeSet::new();
    let mut detected_source_paths: BTreeSet<String> = BTreeSet::new();

    for rule_summary in rule_set.summaries() {
        all_rule_categories
            .entry(rule_summary.id.clone())
            .or_insert(rule_summary.category);
        all_rule_ids.insert(rule_summary.id);
    }

    for source in &sources {
        for event in evaluate(source)?.events {
            if event.event_type != "detection" {
                continue;
            }
            detected_source_paths.insert(source.path.to_string_lossy().to_string());
            for rule_id in &event.rule_ids {
                all_rule_ids.insert(rule_id.clone());
                positive_sessions
                    .entry(rule_id.clone())
                    .or_default()
                    .insert(event.session_id.clone());
                rule_clients
                    .entry(rule_id.clone())
                    .or_default()
                    .insert(source.client.as_str().to_string());
            }
        }
    }

    // Count benign fixtures (sources with no detections).
    let total_fixture_sources = sources.len();
    let sources_with_detections = sources
        .iter()
        .filter(|s| detected_source_paths.contains(&s.path.to_string_lossy().to_string()))
        .count();
    let benign_count = total_fixture_sources - sources_with_detections;

    println!(
        "RULE COVERAGE REPORT ({} rules, {} fixture sources, {} benign)\n",
        all_rule_ids.len(),
        total_fixture_sources,
        benign_count
    );

    println!(
        "{:<45} {:<10} {:<10} {:<20} FALSE_POSITIVES",
        "RULE_ID", "POSITIVE", "CLIENTS", "CATEGORIES"
    );
    println!("{}", "-".repeat(120));

    for rule_id in &all_rule_ids {
        let pos_count = positive_sessions.get(rule_id).map_or(0, |s| s.len());
        let client_count = rule_clients.get(rule_id).map_or(0, |s| s.len());
        let fps = all_falsepositives.get(rule_id).map_or(String::new(), |v| {
            PrivacySanitizer::sanitize(SanitizationContext::Metadata, &v.join("; "))
        });

        let category = all_rule_categories.get(rule_id).map_or("", String::as_str);

        println!(
            "{:<45} {:<10} {:<10} {:<20} {}",
            terminal_identifier("rule", rule_id),
            pos_count,
            client_count,
            terminal_identifier("category", category),
            fps
        );
    }

    // Summary of gaps.
    let zero_coverage: Vec<&String> = all_rule_ids
        .iter()
        .filter(|id| !positive_sessions.contains_key(*id))
        .collect();
    if !zero_coverage.is_empty() {
        println!(
            "\nCOVERAGE GAPS ({} rules with no positive fixtures):",
            zero_coverage.len()
        );
        for id in zero_coverage {
            println!("  - {}", terminal_identifier("rule", id));
        }
    }

    Ok(())
}

fn load_rule_metadata(content: &crate::rules::LoadedRules) -> RuleMetadata {
    let mut all_falsepositives: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut all_rule_categories: BTreeMap<String, String> = BTreeMap::new();
    for definition in content.definitions() {
        let id = definition.id().to_owned();
        if let Some(category) = definition.category() {
            all_rule_categories.insert(id.clone(), category.to_owned());
        } else if !definition.when_all_categories().is_empty() {
            all_rule_categories.insert(id.clone(), definition.when_all_categories().join("+"));
        } else if !definition.when_all_rule_ids().is_empty() {
            all_rule_categories.insert(id.clone(), definition.when_all_rule_ids().join("+"));
        }
        let falsepositives = &definition.metadata().falsepositives;
        if !falsepositives.is_empty() {
            all_falsepositives.insert(id, falsepositives.clone());
        }
    }

    (all_falsepositives, all_rule_categories)
}

type RuleMetadata = (BTreeMap<String, Vec<String>>, BTreeMap<String, String>);

#[cfg(test)]
mod tests {
    use super::load_rule_metadata;
    #[test]
    fn coverage_metadata_uses_embedded_default_rules() {
        let default = crate::rules::bundled_default_rules().expect("default rules");
        let (falsepositives, categories) = load_rule_metadata(&default);

        assert_eq!(
            categories.get("secret.env.read").map(String::as_str),
            Some("secret_access")
        );
        assert!(
            falsepositives
                .get("secret.env.read")
                .expect("secret false positives")
                .iter()
                .any(|note| note.contains("env-style files"))
        );
    }
}
