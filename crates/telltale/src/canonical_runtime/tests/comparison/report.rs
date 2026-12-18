//! Totals over every outcome, and the machine-readable report and summary.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};

use super::Input;
use super::checks::{Outcome, output_text};
use super::classify::Category;
use super::run::{Engine, PER_RUN_ACTION_FIELDS, PER_RUN_EVENT_FIELDS};

pub(super) struct Totals {
    pub(super) cases: usize,
    pub(super) violations: Vec<String>,
    summary: Value,
}

const MAIN: &str = "builtin_all";

fn median(values: &mut [u64]) -> u64 {
    values.sort_unstable();
    values.get(values.len() / 2).copied().unwrap_or(0)
}

fn category_details(category: &Category) -> Value {
    match category {
        Category::Lost(rules) => json!(rules),
        Category::Gained(causes) => json!(causes),
        Category::Unclassified(why) => json!(why),
        _ => Value::Null,
    }
}

/// The first evidence text of each record, for a rendered example.
fn example(record: &Value) -> Value {
    let event = record["events"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|event| event["evidence"].as_array().into_iter().flatten())
        .map(|evidence| json!([evidence["field"], evidence["redacted_value"]]))
        .next();
    let action = record["actions"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|action| action["evidence"].as_array().into_iter().flatten())
        .map(|evidence| json!([evidence["field"], evidence["redacted_value"]]))
        .next();
    json!({"event": event, "action": action})
}

/// Category 11 per configuration: count, stand-in values and other words shown.
type Absorbed = (u64, BTreeMap<String, u64>, BTreeMap<String, u64>);

pub(super) fn totals(
    engine: &Engine,
    inputs: &[Input],
    outcomes: &[Outcome],
    nondeterministic: Vec<usize>,
    skipped: Vec<String>,
    elapsed: Duration,
    pinned: &[(&str, u64, u64, u64)],
) -> Totals {
    let mut violations: Vec<String> = outcomes.iter().flat_map(|o| o.violations.clone()).collect();
    for index in &nondeterministic {
        let input = &inputs[*index];
        violations.push(format!(
            "{}/{}/{}: a second run differs",
            input.segment, input.id, input.wrapping
        ));
    }
    let weakened: Vec<String> = outcomes.iter().flat_map(|o| o.weakened.clone()).collect();
    let mut per_config: BTreeMap<&str, BTreeMap<String, u64>> = BTreeMap::new();
    let mut per_segment: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
    let mut per_wrapping: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
    let mut per_rule: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
    let mut lost: BTreeMap<String, Value> = BTreeMap::new();
    let mut gained: BTreeMap<String, Value> = BTreeMap::new();
    let mut not_evaluated: BTreeMap<&str, u64> = BTreeMap::new();
    let mut work: BTreeMap<&str, Vec<u64>> = BTreeMap::new();
    let mut charges: Vec<u64> = Vec::new();
    let mut slash_differ = 0u64;
    let mut slash_after_marker = Vec::new();
    let mut watched: BTreeMap<String, Value> = BTreeMap::new();
    let mut multiline: BTreeMap<String, Value> = BTreeMap::new();
    let mut spoof = json!({"inputs": 0, "gained": 0});
    let mut revealed_words: BTreeMap<&str, BTreeMap<String, u64>> = BTreeMap::new();
    let mut revealed_inputs: BTreeMap<&str, u64> = BTreeMap::new();
    // Categories 10 and 11, per configuration.
    let mut withheld: BTreeMap<&str, (u64, u64, Vec<Value>, u64)> = BTreeMap::new();
    let mut absorbed: BTreeMap<&str, Absorbed> = BTreeMap::new();
    let mut wider: BTreeMap<&str, (u64, BTreeMap<String, u64>)> = BTreeMap::new();
    // Strings whose recognition stopped at the re-scan allowance.
    let mut bounded: BTreeMap<&str, u64> = BTreeMap::new();
    for (input, outcome) in inputs.iter().zip(outcomes) {
        for mode in &outcome.modes {
            if let Some(families) = mode.record["report"]["bounded"].as_object() {
                *bounded.entry(mode.config).or_default() +=
                    families.values().filter_map(Value::as_u64).sum::<u64>();
            }
            let key = format!("{}/{}/{}", input.segment, input.id, input.wrapping);
            match mode.category {
                Category::DefaultWithheld => {
                    let entry = withheld.entry(mode.config).or_default();
                    entry.0 += 1;
                    entry.3 += u64::from(mode.shown.is_empty());
                    if mode.substituted_shows_them == Some(true) {
                        entry.1 += 1;
                    } else {
                        entry.2.push(json!({"input": key, "shown": mode.shown}));
                    }
                }
                Category::KeywordAbsorbed => {
                    let entry = absorbed.entry(mode.config).or_default();
                    entry.0 += 1;
                    for word in &mode.shown {
                        let split = if word.starts_with("FAKE") {
                            &mut entry.1
                        } else {
                            &mut entry.2
                        };
                        *split.entry(word.clone()).or_default() += 1;
                    }
                }
                Category::WiderContext => {
                    let entry = wider.entry(mode.config).or_default();
                    entry.0 += 1;
                    for word in &mode.shown {
                        *entry.1.entry(word.clone()).or_default() += 1;
                    }
                }
                _ => {}
            }
        }
    }
    let configs: std::collections::BTreeSet<&str> = engine.configs.iter().map(|c| c.name).collect();
    for config in configs {
        let pin = pinned
            .iter()
            .find(|(name, ..)| *name == config)
            .map_or((0, 0, 0), |p| (p.1, p.2, p.3));
        let got = (
            withheld.get(config).map_or(0, |entry| entry.0),
            absorbed.get(config).map_or(0, |entry| entry.0),
            wider.get(config).map_or(0, |entry| entry.0),
        );
        if got != pin {
            violations.push(format!(
                "{config}: pinned counts of categories 10, 11 and 12 changed: expected {pin:?}, got {got:?}"
            ));
        }
    }
    let category_10: BTreeMap<&str, Value> = withheld
        .iter()
        .map(|(config, (count, same, others, none))| {
            (
                *config,
                json!({"count": count, "substituted_default_shows_same_words": same,
                "of_which_no_extra_words": none,
                "tokenization_effect": others.len(), "tokenization_effect_inputs": others}),
            )
        })
        .collect();
    let category_11: BTreeMap<&str, Value> = absorbed
        .iter()
        .map(|(config, (count, fake, other))| {
            (
                *config,
                json!({"count": count, "stand_in_values_shown": fake, "other_words_shown": other}),
            )
        })
        .collect();
    let category_12: BTreeMap<&str, Value> = wider
        .iter()
        .map(|(config, (count, words))| (*config, json!({"count": count, "words_shown": words})))
        .collect();
    for (input, outcome) in inputs.iter().zip(outcomes) {
        for (mode, bytes) in &outcome.work {
            work.entry(mode).or_default().push(*bytes);
        }
        for (config, words) in &outcome.revealed {
            *revealed_inputs.entry(config).or_default() += 1;
            for word in words {
                *revealed_words
                    .entry(config)
                    .or_default()
                    .entry(word.clone())
                    .or_default() += 1;
            }
        }
        if input.segment == "spoof" {
            spoof["inputs"] = (spoof["inputs"].as_u64().unwrap() + 1).into();
        }
        for mode in &outcome.modes {
            let name = format!("{}.{}", mode.category.number(), mode.category.name());
            *per_config
                .entry(mode.config)
                .or_default()
                .entry(name.clone())
                .or_default() += 1;
            if matches!(mode.category, Category::NotEvaluated) {
                *not_evaluated.entry(mode.config).or_default() += 1;
            }
            let key = format!(
                "{}/{}/{}/{}",
                mode.config, input.segment, input.id, input.wrapping
            );
            let rendered = json!({
                "input": key,
                "raw": example(&outcome.raw),
                "tokenized": example(&mode.record),
            });
            match &mode.category {
                Category::Lost(rules) => {
                    for rule in rules {
                        *per_rule
                            .entry(rule.clone())
                            .or_default()
                            .entry(format!("{}:lost", mode.config))
                            .or_default() += 1;
                        lost.entry(format!("{}: {rule}", mode.config))
                            .or_insert_with(|| rendered.clone());
                    }
                }
                Category::Gained(causes) => {
                    for (rule, cause) in causes {
                        *per_rule
                            .entry(rule.clone())
                            .or_default()
                            .entry(format!("{}:gained", mode.config))
                            .or_default() += 1;
                        gained
                            .entry(format!("{}: {rule} ({cause})", mode.config))
                            .or_insert_with(|| rendered.clone());
                    }
                }
                _ => {}
            }
            if mode.config != MAIN {
                continue;
            }
            *per_segment
                .entry(input.segment.to_owned())
                .or_default()
                .entry(name.clone())
                .or_default() += 1;
            *per_wrapping
                .entry(input.wrapping.to_owned())
                .or_default()
                .entry(name.clone())
                .or_default() += 1;
            for rule in super::classify::rules(&outcome.raw) {
                *per_rule
                    .entry(rule)
                    .or_default()
                    .entry(format!("{MAIN}:{name}"))
                    .or_default() += 1;
            }
            charges.extend(mode.record["tokenize_charge"].as_u64());
            if input.segment == "slash" {
                if !matches!(mode.category, Category::Identical | Category::CostOnly) {
                    slash_differ += 1;
                }
                let number = input.id.split('.').next().unwrap_or_default();
                let after: Vec<&String> = outcome
                    .token_after_marker
                    .iter()
                    .filter(|entry| entry.contains(&format!("/{MAIN}:")))
                    .collect();
                if !after.is_empty() {
                    slash_after_marker.push(json!({"input": key, "runs": after}));
                }
                if ["1170", "1248", "2281"].contains(&number) {
                    watched.insert(
                        format!("{number}/{}", input.wrapping),
                        json!({"category": name, "token_text_after_marker": !after.is_empty(), "tokenized": example(&mode.record)}),
                    );
                }
            }
            if input.segment == "multiline" {
                let present = |record: &Value| {
                    let text = output_text(record);
                    json!({"FAKEstart": text.contains("FAKEstart"), "FAKEend": text.contains("FAKEend")})
                };
                let entry = multiline
                    .entry(input.wrapping.to_owned())
                    .or_insert_with(|| json!({}));
                let raw = present(&outcome.raw);
                let tokenized = present(&mode.record);
                entry[&input.id] =
                    json!({"raw": raw, "tokenized": tokenized, "unchanged": raw == tokenized});
            }
        }
        if input.segment == "spoof" {
            let gained_here = outcome
                .violations
                .iter()
                .any(|v| v.contains("spoof gained"));
            if gained_here {
                spoof["gained"] = (spoof["gained"].as_u64().unwrap() + 1).into();
            }
        }
    }
    let cost: BTreeMap<&str, Value> = work
        .iter_mut()
        .map(|(mode, values)| {
            let total: u64 = values.iter().sum();
            let count = values.len();
            (
                *mode,
                json!({"measured_inputs": count, "total": total, "median": median(values)}),
            )
        })
        .collect();
    let charge_total: u64 = charges.iter().sum();
    let summary = json!({
        "inputs": inputs.len(),
        "configurations": engine.configs.iter().map(|c| c.name).collect::<Vec<_>>(),
        "skipped_fixtures": skipped,
        "per_configuration": per_config,
        "per_segment_main": per_segment,
        "per_wrapping_main": per_wrapping,
        "per_rule": per_rule,
        "lost": lost,
        "gained": gained,
        "not_evaluated": not_evaluated,
        "spoof": spoof,
        "category_10": category_10,
        "category_11": category_11,
        "category_12": category_12,
        "bounded_strings": bounded,
        "tokenized_shows_words_raw_does_not": {"inputs": revealed_inputs, "words": revealed_words},
        "slash": {
            "main_differs_from_raw": slash_differ,
            "token_text_after_marker": slash_after_marker,
            "watched_cases": watched,
        },
        "multiline": multiline,
        "cost": {
            "work_bytes": cost,
            "tokenize_charge_main": {"inputs": charges.len(), "total": charge_total, "median": median(&mut charges)},
            "wall_clock_seconds_both_runs": elapsed.as_secs_f64(),
        },
        "determinism": {"second_run_differs": nondeterministic.len()},
        "per_run_fields_removed": {"event3": PER_RUN_EVENT_FIELDS, "action_record": PER_RUN_ACTION_FIELDS},
        "violations": violations,
        "weakened": weakened,
    });
    Totals {
        cases: inputs.len(),
        violations,
        summary,
    }
}

/// Whether the report keeps a tokenized record: not where it is identical to
/// raw or differs only in identities or cost.
fn kept(category: &Category) -> bool {
    !matches!(
        category,
        Category::Identical | Category::IdentityOnly | Category::CostOnly
    )
}

/// A record as the report keeps it: without its serialized lines, and with
/// detector aggregates as a digest unless `detectors` asks for them.
fn stored(record: &Value, detectors: bool) -> Value {
    use sha2::{Digest, Sha256};
    let mut record = record.clone();
    if let Value::Object(map) = &mut record {
        map.remove("lines");
        if !detectors {
            let digest = hex::encode(Sha256::digest(map["detectors"].to_string()));
            map.insert("detectors".into(), json!({"sha256": digest}));
        }
    }
    record
}

/// Records stored in full per configuration, category and detail; the rest
/// of that kind are stored as a digest.
const EXAMPLES_PER_KIND: usize = 3;

fn digest(value: &Value) -> Value {
    use sha2::{Digest, Sha256};
    json!({"sha256": hex::encode(Sha256::digest(value.to_string()))})
}

pub(super) fn write(dir: &Path, inputs: &[Input], outcomes: &[Outcome], totals: &Totals) {
    std::fs::create_dir_all(dir).unwrap();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let cases: Vec<Value> = inputs
        .iter()
        .zip(outcomes)
        .map(|(input, outcome)| {
            let modes: BTreeMap<&str, Value> = outcome
                .modes
                .iter()
                .map(|mode| {
                    let kind = format!(
                        "{}/{}/{}",
                        mode.config,
                        mode.category.name(),
                        category_details(&mode.category)
                    );
                    let count = seen.entry(kind).or_default();
                    *count += 1;
                    let example = *count <= EXAMPLES_PER_KIND;
                    let differs = kept(&mode.category);
                    let detectors = mode.record["detectors"] != outcome.raw["detectors"];
                    let mut entry = json!({
                        "category": mode.category.number(),
                        "tokenize_charge": mode.record["tokenize_charge"],
                    });
                    for (key, value) in [
                        ("work", mode.record["work"].clone()),
                        ("details", category_details(&mode.category)),
                        ("shown", json!(mode.shown)),
                        ("substituted_default_shows_them", json!(mode.substituted_shows_them)),
                    ] {
                        if !value.is_null() && value != json!([]) {
                            entry[key] = value;
                        }
                    }
                    if differs {
                        entry["record"] = if example {
                            stored(&mode.record, detectors)
                        } else {
                            digest(&stored(&mode.record, detectors))
                        };
                        if example {
                            entry["report"] = mode.record["report"].clone();
                        }
                    }
                    (mode.config, entry)
                })
                .collect();
            let detectors = outcome
                .modes
                .iter()
                .any(|mode| mode.record["detectors"] != outcome.raw["detectors"]);
            let identical = !modes
                .values()
                .any(|mode| mode.get("record").is_some_and(|record| record.get("sha256").is_none()));
            json!({
                "segment": input.segment,
                "id": input.id,
                "wrapping": input.wrapping,
                "raw": if identical { digest(&outcome.raw) } else { stored(&outcome.raw, detectors) },
                "modes": modes,
            })
        })
        .collect();
    let report = json!({
        "summary": totals.summary,
        "cases": cases,
        "note": "Per mode: the category number (see category names in summary), the tokenizer charge, and where set the work bytes, details, shown words and substitution control. A tokenized record is stored only where its category is not identical, identity-only or cost-only: in full (with the tokenizer report) for the first three of each configuration, category and detail, otherwise as a SHA-256 digest; raw is stored in full only beside a full tokenized record, otherwise as a digest. Detector aggregates appear in full only where they differ from raw. Serialized lines are omitted (each was parsed by its reader).",
    });
    let mut file = std::io::BufWriter::new(std::fs::File::create(dir.join("report.json")).unwrap());
    serde_json::to_writer(&mut file, &report).unwrap();
    std::fs::write(dir.join("summary.md"), summary_markdown(&totals.summary)).unwrap();
}

fn table(out: &mut String, title: &str, rows: &Value) {
    let _ = writeln!(out, "\n### {title}\n");
    let Some(rows) = rows.as_object() else {
        return;
    };
    for (key, counts) in rows {
        let _ = writeln!(out, "- `{key}`: {}", counts);
    }
}

fn summary_markdown(summary: &Value) -> String {
    let mut out = String::from("# Raw versus tokenized comparison (generated)\n");
    let _ = writeln!(
        out,
        "\nInputs: {}. Configurations: {}.",
        summary["inputs"], summary["configurations"]
    );
    table(
        &mut out,
        "Categories per configuration",
        &summary["per_configuration"],
    );
    table(
        &mut out,
        "Categories per segment (builtin_all)",
        &summary["per_segment_main"],
    );
    table(
        &mut out,
        "Categories per wrapping (builtin_all)",
        &summary["per_wrapping_main"],
    );
    table(&mut out, "Per rule", &summary["per_rule"]);
    table(&mut out, "Lost, one example each", &summary["lost"]);
    table(&mut out, "Gained, one example each", &summary["gained"]);
    table(
        &mut out,
        "Not evaluated (family withheld)",
        &summary["not_evaluated"],
    );
    let _ = writeln!(out, "\n### Spoof\n\n{}", summary["spoof"]);
    for (title, key) in [
        (
            "Category 10: default withheld, tokenized emits",
            "category_10",
        ),
        ("Category 11: context keyword absorbed", "category_11"),
        ("Category 12: context visible, no value", "category_12"),
    ] {
        let _ = writeln!(
            out,
            "\n### {title}\n\n{}",
            serde_json::to_string_pretty(&summary[key]).unwrap()
        );
    }
    let _ = writeln!(
        out,
        "\n### Tokenized evidence shows words raw evidence does not\n\n{}",
        serde_json::to_string_pretty(&summary["tokenized_shows_words_raw_does_not"]).unwrap()
    );
    let _ = writeln!(
        out,
        "\n### Slash cases\n\n{}",
        serde_json::to_string_pretty(&summary["slash"]).unwrap()
    );
    table(
        &mut out,
        "Multiline password text in output",
        &summary["multiline"],
    );
    let _ = writeln!(
        out,
        "\n### Cost\n\n{}",
        serde_json::to_string_pretty(&summary["cost"]).unwrap()
    );
    let _ = writeln!(out, "\n### Determinism\n\n{}", summary["determinism"]);
    let _ = writeln!(
        out,
        "\n### Per-run fields removed\n\n{}",
        summary["per_run_fields_removed"]
    );
    let _ = writeln!(
        out,
        "\n### Skipped fixtures\n\n{}",
        summary["skipped_fixtures"]
    );
    let _ = writeln!(out, "\n### Violations\n");
    for violation in summary["violations"].as_array().into_iter().flatten() {
        let _ = writeln!(out, "- {}", violation.as_str().unwrap_or_default());
    }
    let weakened = summary["weakened"].as_array().map_or(0, Vec::len);
    let _ = writeln!(
        out,
        "\n### Weakened assertions\n\n{weakened} entries; see report.json."
    );
    out
}
