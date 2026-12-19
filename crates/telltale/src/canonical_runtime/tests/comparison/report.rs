//! Totals over every outcome, and the machine-readable report and summary.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};

use super::checks::{Outcome, output_text};
use super::classify::{self, Category};
use super::run::{Engine, PER_RUN_ACTION_FIELDS, PER_RUN_EVENT_FIELDS};
use super::{Input, known_limits};

mod markdown;
use markdown::summary_markdown;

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
        Category::SecretValueShown {
            words,
            keyword_absorbed,
        } => json!({"words": words, "keyword_absorbed": keyword_absorbed}),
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

/// Category 11 per configuration: count, secret values shown, inputs whose
/// span took the keyword, and the cases (generator ids) it holds.
#[derive(Default)]
struct Shown {
    count: u64,
    words: BTreeMap<String, u64>,
    keyword_absorbed: u64,
    cases: std::collections::BTreeSet<String>,
}

/// What a run expects: per configuration, the counts of categories 10, 11
/// and 12, and every lost and gained rule.
pub(super) struct Pins<'a> {
    pub(super) categories: &'a [(&'a str, u64, u64, u64)],
    pub(super) rules: &'a [(&'a str, &'a str, &'a str, u64)],
    /// Category 11 per configuration and segment (slash, earlier_pass,
    /// glued).
    pub(super) secret_shown_by_segment: &'a [(&'a str, u64, u64, u64)],
    /// A full run: every pinned known limit must occur.
    pub(super) full: bool,
}

pub(super) fn totals(
    engine: &Engine,
    inputs: &[Input],
    outcomes: &[Outcome],
    nondeterministic: Vec<usize>,
    skipped: Vec<String>,
    elapsed: Duration,
    pins: &Pins,
) -> Totals {
    let (pinned, pinned_rules) = (pins.categories, pins.rules);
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
    // Per configuration, direction and rule: the inputs whose rule set
    // differs from raw's that way.
    let mut rule_differences: BTreeMap<(&str, &str, String), u64> = BTreeMap::new();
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
    let mut secret_shown: BTreeMap<&str, Shown> = BTreeMap::new();
    let mut secret_by_segment: BTreeMap<&str, (u64, u64, u64)> = BTreeMap::new();
    // Category 11 per pinned cause (`known_limits`) and configuration.
    let mut secret_by_cause: BTreeMap<&str, BTreeMap<&str, u64>> = BTreeMap::new();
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
            match &mode.category {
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
                Category::SecretValueShown {
                    words,
                    keyword_absorbed,
                } => {
                    let cause = known_limits::secret_shown_cause(&known_limits::shape(input))
                        .map_or("not pinned", |cause| cause.name);
                    *secret_by_cause
                        .entry(cause)
                        .or_default()
                        .entry(mode.config)
                        .or_default() += 1;
                    let segments = secret_by_segment.entry(mode.config).or_default();
                    match input.segment {
                        "slash" => segments.0 += 1,
                        "earlier_pass" => segments.1 += 1,
                        "glued" => segments.2 += 1,
                        _ => {}
                    }
                    let entry = secret_shown.entry(mode.config).or_default();
                    entry.count += 1;
                    entry.keyword_absorbed += u64::from(*keyword_absorbed);
                    entry
                        .cases
                        .insert(format!("{}/{}", input.segment, input.id));
                    for word in words {
                        *entry.words.entry(word.clone()).or_default() += 1;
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
    // Complete maps, so a pinned configuration that is gone, or one present
    // that the pins do not account for, fails as a changed count does.
    let configs: std::collections::BTreeSet<&str> = engine.configs.iter().map(|c| c.name).collect();
    let expected_configs: std::collections::BTreeSet<&str> =
        super::CONFIGURATIONS.iter().copied().collect();
    if configs != expected_configs {
        violations.push(format!(
            "configurations changed: expected {expected_configs:?}, got {configs:?}"
        ));
    }
    let complete = |pins: &[(&str, u64, u64, u64)]| -> BTreeMap<String, (u64, u64, u64)> {
        let mut map: BTreeMap<String, (u64, u64, u64)> = expected_configs
            .iter()
            .map(|config| ((*config).to_owned(), (0, 0, 0)))
            .collect();
        for (config, a, b, c) in pins {
            map.insert((*config).to_owned(), (*a, *b, *c));
        }
        map
    };
    let observed = |count: &dyn Fn(&str) -> (u64, u64, u64)| -> BTreeMap<String, (u64, u64, u64)> {
        configs
            .iter()
            .map(|config| ((*config).to_owned(), count(config)))
            .collect()
    };
    let categories = observed(&|config| {
        (
            withheld.get(config).map_or(0, |entry| entry.0),
            secret_shown.get(config).map_or(0, |entry| entry.count),
            wider.get(config).map_or(0, |entry| entry.0),
        )
    });
    let segments = observed(&|config| secret_by_segment.get(config).copied().unwrap_or_default());
    for (what, expected, got) in [
        (
            "counts of categories 10, 11 and 12",
            complete(pinned),
            &categories,
        ),
        (
            "category 11 by segment (slash, earlier_pass, glued)",
            complete(pins.secret_shown_by_segment),
            &segments,
        ),
    ] {
        for config in expected
            .keys()
            .chain(got.keys())
            .collect::<std::collections::BTreeSet<_>>()
        {
            let (want, have) = (expected.get(config), got.get(config));
            if want != have {
                violations.push(format!(
                    "{config}: pinned {what} changed: expected {want:?}, got {have:?}"
                ));
            }
        }
    }
    let shapes = |flag: fn(&Outcome) -> bool| -> std::collections::BTreeSet<String> {
        inputs
            .iter()
            .zip(outcomes)
            .filter(|(_, outcome)| flag(outcome))
            .map(|(input, _)| known_limits::shape(input))
            .collect()
    };
    let (shown_shapes, action_shapes) = (
        shapes(|outcome| outcome.secret_shown),
        shapes(|outcome| outcome.action_differs),
    );
    // Per shape, the wrappings in which it shows a value or decides
    // differently.
    let wrappings = |flag: fn(&Outcome) -> bool| {
        let mut map: BTreeMap<String, std::collections::BTreeSet<&str>> = BTreeMap::new();
        for (input, _) in inputs.iter().zip(outcomes).filter(|(_, o)| flag(o)) {
            map.entry(known_limits::shape(input))
                .or_default()
                .insert(input.wrapping);
        }
        map
    };
    let (shown_wrappings, action_wrappings) = (
        wrappings(|outcome| outcome.secret_shown),
        wrappings(|outcome| outcome.action_differs),
    );
    // The pinned limits grouped by cause, with the shapes the run found and
    // the category 11 rows per configuration.
    let mut by_cause: BTreeMap<&str, Value> = BTreeMap::new();
    for shape in &shown_shapes {
        let (name, why) = known_limits::secret_shown_cause(shape)
            .map_or(("not pinned", ""), |cause| (cause.name, cause.why));
        let entry = by_cause.entry(name).or_insert_with(
            || json!({"why": why, "shapes": [], "category_11": secret_by_cause.get(name)}),
        );
        entry["shapes"].as_array_mut().unwrap().push(json!(shape));
    }
    if pins.full {
        for (pinned, got, what) in [
            (
                known_limits::secret_shown_shapes(),
                &shown_shapes,
                "shows no secret value",
            ),
            (
                known_limits::action_decision_shapes(),
                &action_shapes,
                "keeps raw's action decision",
            ),
        ] {
            for shape in pinned.difference(got) {
                violations.push(format!(
                    "{shape}: pinned as a known limit, but now {what}; update known_limits"
                ));
            }
        }
        for (shape, got) in shown_wrappings.iter().chain(&action_wrappings) {
            let pinned = known_limits::pinned_wrappings(shape);
            if *got != pinned {
                violations.push(format!(
                    "{shape}: pinned wrappings changed: expected {pinned:?}, got {got:?}"
                ));
            }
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
    let category_11: BTreeMap<&str, Value> = secret_shown
        .iter()
        .map(|(config, shown)| {
            (
                *config,
                json!({"count": shown.count, "secret_values_shown": shown.words,
                "keyword_absorbed": shown.keyword_absorbed, "cases": shown.cases}),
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
            // Every input whose rule set differs, whatever its category: a
            // shown secret value outranks a lost rule as the category, and
            // must not hide it here.
            let (raw_rules, rules) = (classify::rules(&outcome.raw), classify::rules(&mode.record));
            for (direction, differing) in [
                ("lost", raw_rules.difference(&rules)),
                ("gained", rules.difference(&raw_rules)),
            ] {
                for rule in differing {
                    *per_rule
                        .entry(rule.clone())
                        .or_default()
                        .entry(format!("{}:{direction}", mode.config))
                        .or_default() += 1;
                    *rule_differences
                        .entry((mode.config, direction, rule.clone()))
                        .or_default() += 1;
                    let cause = match &mode.category {
                        Category::Gained(causes) => causes
                            .iter()
                            .find(|(gained, _)| gained == rule)
                            .map_or(String::new(), |(_, cause)| format!(" ({cause})")),
                        Category::Lost(_) | Category::NotEvaluated => String::new(),
                        other => format!(" (category {})", other.number()),
                    };
                    let examples = if direction == "lost" {
                        &mut lost
                    } else {
                        &mut gained
                    };
                    examples
                        .entry(format!("{}: {rule}{cause}", mode.config))
                        .or_insert_with(|| rendered.clone());
                }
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
    let expected: BTreeMap<(&str, &str, String), u64> = pinned_rules
        .iter()
        .map(|(config, direction, rule, inputs)| {
            ((*config, *direction, (*rule).to_owned()), *inputs)
        })
        .collect();
    if rule_differences != expected {
        violations.push(format!(
            "pinned lost and gained rules changed: expected {expected:?}, got {rule_differences:?}"
        ));
    }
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
        "rule_differences": rule_differences
            .iter()
            .map(|((config, direction, rule), inputs)| {
                json!({"configuration": config, "direction": direction, "rule": rule, "inputs": inputs})
            })
            .collect::<Vec<_>>(),
        "not_evaluated": not_evaluated,
        "spoof": spoof,
        "category_10": category_10,
        "category_11": category_11,
        "category_12": category_12,
        "category_11_by_segment": secret_by_segment
            .iter()
            .map(|(config, (slash, earlier, glued))| {
                (*config, json!({"slash": slash, "earlier_pass": earlier, "glued": glued}))
            })
            .collect::<BTreeMap<_, _>>(),
        "category_11_counts": secret_shown
            .iter()
            .map(|(config, shown)| (*config, shown.count))
            .collect::<BTreeMap<_, _>>(),
        "known_limits": {
            "secret_shown_by_cause": by_cause,
            "category_11_by_cause": secret_by_cause,
            "action_decision_differs": known_limits::ACTION_DECISION_DIFFERS
                .iter()
                .map(|(shape, cause)| json!({"shape": shape, "cause": cause.name, "why": cause.why,
                    "wrappings": action_wrappings.get(*shape)}))
                .collect::<Vec<_>>(),
        },
        "secret_shown_shapes": shown_shapes,
        "secret_shown_wrappings": shown_wrappings,
        "action_decision_shapes": action_shapes,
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

/// `record` without what differs between runs of the same build: the
/// serialized lines (they keep event ids and times), the work bytes and
/// every source path hash (each run writes its sources under a new
/// temporary directory).
fn without_per_run(record: &Value) -> Value {
    fn strip(value: &mut Value) {
        match value {
            Value::Object(map) => {
                map.remove("source_path_hash");
                map.values_mut().for_each(strip);
            }
            Value::Array(items) => items.iter_mut().for_each(strip),
            _ => {}
        }
    }
    let mut record = record.clone();
    if let Value::Object(map) = &mut record {
        map.remove("lines");
        map.remove("work");
    }
    strip(&mut record);
    record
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
                "default_sha256": digest(&without_per_run(&outcome.raw))["sha256"],
                "modes": modes,
            })
        })
        .collect();
    let report = json!({
        "summary": totals.summary,
        "cases": cases,
        "note": "Per mode: the category number (see category names in summary), the tokenizer charge, and where set the work bytes, details, shown words and substitution control. A tokenized record is stored only where its category is not identical, identity-only or cost-only: in full (with the tokenizer report) for the first three of each configuration, category and detail, otherwise as a SHA-256 digest; raw is stored in full only beside a full tokenized record, otherwise as a digest; default_sha256 digests the default-mode record without serialized lines, work bytes and source path hashes, which is the same across runs of one build. Detector aggregates appear in full only where they differ from raw. Serialized lines are omitted (each was parsed by its reader).",
    });
    let mut file = std::io::BufWriter::new(std::fs::File::create(dir.join("report.json")).unwrap());
    serde_json::to_writer(&mut file, &report).unwrap();
    std::fs::write(dir.join("summary.md"), summary_markdown(&totals.summary)).unwrap();
}
