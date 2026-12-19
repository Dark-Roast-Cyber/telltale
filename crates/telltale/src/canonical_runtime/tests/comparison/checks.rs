//! One input compared in every mode, with the zero-tolerance assertions
//! that apply to it.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use telltale_schema::event::{Event3Record, PrivacySanitizer, SanitizationContext};
use telltale_schema::tokenization::{REDACTED_MARKER, is_slot_char};

use super::classify::{self, Category, Context};
use super::corpus::{
    PLAIN, PLANTED_SECRET_VALUES, PLANTED_URL_PASSWORD, PRIOR_FRAGMENT, known_token_at_end,
    known_token_at_start,
};
use super::run::{self, EXCLUDED_RULE, Engine};
use super::{Input, known_limits};

/// One configuration's result for one input.
pub(super) struct Mode {
    pub(super) config: &'static str,
    pub(super) record: Value,
    pub(super) category: Category,
    /// Words tokenized evidence shows and raw evidence does not, and for
    /// category 10 whether default mode shows them too once each classified
    /// token is replaced by a neutral word.
    pub(super) shown: Vec<String>,
    pub(super) substituted_shows_them: Option<bool>,
}

pub(super) struct Outcome {
    pub(super) raw: Value,
    pub(super) modes: Vec<Mode>,
    pub(super) violations: Vec<String>,
    /// Assertions that held only in a weaker form, with why.
    pub(super) weakened: Vec<String>,
    pub(super) work: BTreeMap<&'static str, u64>,
    /// Marker followed directly by text of the prior token body.
    pub(super) token_after_marker: Vec<String>,
    /// Per configuration, words the tokenized evidence shows and raw's does
    /// not (see `classify::words_only_in`), whatever the category.
    pub(super) revealed: BTreeMap<&'static str, Vec<String>>,
    /// Whether some configuration showed a planted secret value raw does
    /// not, and whether a built-in one changed the action decision.
    pub(super) secret_shown: bool,
    pub(super) action_differs: bool,
}

/// Every string a record emits, for substring checks.
pub(super) fn output_text(record: &Value) -> String {
    let mut text = String::new();
    for key in ["events", "actions", "action_records", "lines"] {
        text.push_str(&record[key].to_string());
        text.push('\n');
    }
    // Unescape: `to_string` of a JSON value escapes nothing a fragment
    // holds, but the lines are JSON inside JSON.
    text
}

/// A slot character directly followed by a word character, as the
/// observations' debug text shows it.
fn glued(content: &str) -> bool {
    let mut previous_slot = false;
    let mut chars = content.chars().peekable();
    while let Some(c) = chars.next() {
        if previous_slot && c.is_alphanumeric() {
            return true;
        }
        previous_slot = is_slot_char(c);
        if c == '\\' && chars.peek() == Some(&'u') {
            let rest: String = chars.clone().take(9).collect();
            if let Some(hex) = rest.strip_prefix("u{").and_then(|r| r.split('}').next())
                && u32::from_str_radix(hex, 16)
                    .ok()
                    .and_then(char::from_u32)
                    .is_some_and(is_slot_char)
            {
                for _ in 0..hex.len() + 3 {
                    chars.next();
                }
                previous_slot = true;
            }
        }
    }
    false
}

/// Places where a marker is directly followed by four or more characters
/// of the prior token body.
fn after_marker(text: &str) -> Vec<String> {
    text.match_indices(REDACTED_MARKER)
        .filter_map(|(at, _)| {
            let rest = &text[at + REDACTED_MARKER.len()..];
            let run: String = rest
                .chars()
                .take_while(char::is_ascii_alphanumeric)
                .collect();
            (run.len() >= 4 && PLAIN.contains(&run[..run.len().min(8)]))
                .then(|| rest.chars().take(24).collect())
        })
        .collect()
}

fn lines(record: &Value, kind: &str) -> Vec<String> {
    record["lines"][kind]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|line| line.as_str().map(str::to_owned))
        .collect()
}

/// Every emitted line parses with its reader.
fn readers(record: &Value, label: &str, violations: &mut Vec<String>) {
    for line in lines(record, "event3") {
        if let Err(error) = Event3Record::from_json(line.as_bytes()) {
            violations.push(format!("{label}: Event 3 line rejected: {error:?}"));
        }
    }
    for line in lines(record, "action_v1") {
        if let Err(error) =
            telltale_schema::action_record::ActionRecordV1::from_json(line.as_bytes())
        {
            violations.push(format!("{label}: action record v1 rejected: {error:?}"));
        }
    }
    for line in lines(record, "action_v2") {
        if let Err(error) =
            telltale_schema::action_record_v2::ActionRecordV2::from_json(line.as_bytes())
        {
            violations.push(format!("{label}: action record v2 rejected: {error:?}"));
        }
    }
}

/// Emitted evidence strings that sanitizing again would change.
fn unstable_evidence(record: &Value) -> BTreeSet<String> {
    evidence_texts(record)
        .into_iter()
        .filter(|text| PrivacySanitizer::sanitize(SanitizationContext::Evidence, text) != *text)
        .collect()
}

/// Every emitted evidence and context text of a record.
fn evidence_texts(record: &Value) -> Vec<String> {
    let mut texts = Vec::new();
    for event in record["events"].as_array().into_iter().flatten() {
        for evidence in event["evidence"].as_array().into_iter().flatten() {
            texts.extend(evidence["redacted_value"].as_str().map(str::to_owned));
        }
    }
    for action in record["actions"].as_array().into_iter().flatten() {
        for evidence in action["evidence"].as_array().into_iter().flatten() {
            texts.extend(evidence["redacted_value"].as_str().map(str::to_owned));
        }
        for context in action["context"].as_array().into_iter().flatten() {
            texts.extend(context["redacted_text"].as_str().map(str::to_owned));
        }
    }
    texts
}

/// Compares `input` in every mode. Its source is written under `dir`, which
/// stays the same across runs so the path hash does too.
pub(super) fn compare(
    engine: &Engine,
    input: &Input,
    dir: &std::path::Path,
    measure: bool,
) -> Outcome {
    std::fs::create_dir_all(dir).unwrap();
    let source = input.source(dir);
    let label = format!("{}/{}/{}", input.segment, input.id, input.wrapping);
    let (mut raw, _) = run::record(&source, engine, None);
    let mut violations = Vec::new();
    let mut weakened = Vec::new();
    let mut work = BTreeMap::new();
    readers(&raw, &format!("{label}/raw"), &mut violations);
    let raw_output = output_text(&raw);
    let raw_unstable = unstable_evidence(&raw);
    let raw_rules = classify::rules(&raw);
    let mut token_after_marker = Vec::new();
    if measure && let Some(bytes) = run::measure_work(&source, engine, None) {
        raw["work"] = bytes.into();
        work.insert("raw", bytes);
    }
    let mut modes = Vec::new();
    let mut revealed = BTreeMap::new();
    let raw_evidence = evidence_texts(&raw).join("\n");
    let shape = known_limits::shape(input);
    let (mut secret_shown, mut action_differs) = (false, false);
    for config in &engine.configs {
        let at = format!("{label}/{}", config.name);
        let (mut record, tokens) = run::record(&source, engine, Some(&config.compiled));
        if measure
            && config.name == "builtin_all"
            && let Some(bytes) = run::measure_work(&source, engine, Some(&config.compiled))
        {
            record["work"] = bytes.into();
            work.insert("builtin_all", bytes);
        }
        // A source that cannot be read has no tokenized view; both modes
        // then fail alike, which the classifier checks.
        let tokens = tokens.unwrap_or_default();
        if tokens.report.is_null() && raw["ok"] == true {
            violations.push(format!("{at}: raw read the source, tokenizing it failed"));
        }
        readers(&record, &at, &mut violations);
        let output = output_text(&record);
        let operator = config.name == "operator_only";
        // Which fragments this configuration must remove: the operator
        // class's for its own segment, the built-in class's elsewhere.
        let applies =
            (input.segment == "operator") == operator && config.name != "never_matching_class";
        if applies {
            for fragment in &input.fragments {
                if fragment == PRIOR_FRAGMENT {
                    // The prior set shares one body, so a fragment the
                    // classes legitimately leave (an unrecognized shape)
                    // stands for every case: output may only show it where
                    // the tokenized content still holds it.
                    if output.contains(fragment) && !tokens.content.contains(fragment) {
                        violations.push(format!("{at}: prior token text in output only"));
                    }
                    continue;
                }
                // A glued credential's body: the built-in class does not
                // recognize one glued after a word character (its left
                // boundary), so only its exposure is checked, against
                // default output.
                let strict = (config.strict || operator)
                    && !matches!(input.segment, "earlier_pass" | "glued");
                if strict && output.contains(fragment.as_str()) {
                    violations.push(format!("{at}: token fragment {fragment} in output"));
                }
                if strict && tokens.content.contains(fragment.as_str()) {
                    violations.push(format!(
                        "{at}: token fragment {fragment} in tokenized content"
                    ));
                }
                if !strict
                    && output.contains(fragment.as_str())
                    && !raw_output.contains(fragment.as_str())
                {
                    violations.push(format!(
                        "{at}: token fragment {fragment} in output, not in raw"
                    ));
                }
            }
        }
        if escaped_slot(&output) {
            if escaped_slot(&raw_output) {
                weakened.push(format!(
                    "{at}: output holds an escaped slot spelling, as raw does"
                ));
            } else {
                violations.push(format!("{at}: output holds an escaped slot spelling"));
            }
        }
        if record["holds_slot"] == true {
            if raw["holds_slot"] == true {
                weakened.push(format!("{at}: output holds a slot character, as raw does"));
            } else {
                violations.push(format!("{at}: output holds a slot character"));
            }
        }
        let shown = classify::words_only_in(&evidence_texts(&record).join("\n"), &raw_evidence);
        if !shown.is_empty() {
            revealed.insert(config.name, shown.clone());
        }
        // The tokenized content string, where the shown words make it matter.
        // Spans are read from a shell-command argument, so with every family
        // selected: a single-family configuration of the built-in class
        // classifies the same spans in its own family.
        let spans_from = if config.name.starts_with("builtin_") {
            &engine.configs[0].compiled
        } else {
            &config.compiled
        };
        let tokenized_text = || {
            input
                .text
                .as_deref()
                .filter(|_| tokens.classified)
                .and_then(|text| Some((text, super::spans::tokenized_text(text, spans_from)?)))
        };
        let absorbing = if shown.is_empty() {
            None
        } else {
            tokenized_text()
        };
        let rules = classify::rules(&record);
        if input.segment == "spoof" && !rules.is_subset(&raw_rules) {
            violations.push(format!(
                "{at}: spoof gained {:?}",
                rules.difference(&raw_rules).collect::<Vec<_>>()
            ));
        }
        for text in unstable_evidence(&record).difference(&raw_unstable) {
            violations.push(format!("{at}: sanitizing again changes {text:?}"));
        }
        token_after_marker.extend(
            after_marker(&output)
                .into_iter()
                .map(|run| format!("{at}: {run}")),
        );
        let content = [
            tokens.content.as_str(),
            input.text.as_deref().unwrap_or_default(),
        ]
        .join(" ");
        let (password_form, password) = PLANTED_URL_PASSWORD;
        let secret_values: BTreeSet<String> = PLANTED_SECRET_VALUES
            .iter()
            .filter(|value| content.contains(**value))
            .copied()
            .chain(content.contains(password_form).then_some(password))
            .map(str::to_owned)
            .collect();
        let other_text = secret_values.iter().fold(content.clone(), |text, value| {
            text.replace(value.as_str(), " ")
        });
        let context = Context {
            bound: config.bound.clone(),
            bound_with_exclusion: if operator {
                [EXCLUDED_RULE.to_owned()].into()
            } else {
                BTreeSet::new()
            },
            classified: tokens.classified,
            family_withheld: tokens.family_withheld,
            glued: glued(&tokens.content),
            secret_values,
            other_text,
            keyword_absorbed: absorbing
                .as_ref()
                .is_some_and(|(raw_text, tokenized)| absorbs_keyword(raw_text, tokenized)),
        };
        let category = classify::classify(&raw, &record, &context);
        // Glued shapes: the built-in class must not change what the
        // native action gate decides (it counts or excludes the same tokens).
        if matches!(input.segment, "earlier_pass" | "glued") && config.name.starts_with("builtin") {
            let actions = |record: &Value| -> BTreeSet<String> {
                classify::rules(record)
                    .into_iter()
                    .filter(|rule| rule.starts_with("action:"))
                    .collect()
            };
            let (before, after) = (actions(&raw), actions(&record));
            if before != after {
                action_differs = true;
                if !known_limits::action_decision_shapes().contains(&shape) {
                    violations.push(format!(
                        "{at}: action decision differs ({shape}, not pinned): raw {before:?}, tokenized {after:?}"
                    ));
                }
            }
        }
        // Independent of the category: any text leaf the classifier reads
        // showing a planted secret value raw does not.
        let secrets = classify::shown_by_leaf(&record, &raw, &context);
        if !secrets.is_empty() {
            secret_shown = true;
            if !known_limits::secret_shown_shapes().contains(&shape) {
                violations.push(format!(
                    "{at}: tokenized output shows secret values default redacts ({shape}, not pinned): {secrets:?} (category {})",
                    category.number()
                ));
            }
        }
        let substituted_shows_them = match &category {
            Category::DefaultWithheld => match absorbing.or_else(tokenized_text) {
                Some((text, tokenized)) => Some(substituted_shows(text, &tokenized, &shown)),
                None => {
                    violations.push(format!("{at}: category 10 without a substitution control"));
                    None
                }
            },
            _ => None,
        };
        if let Category::Unclassified(why) = &category {
            violations.push(format!("{at}: unclassified difference: {why}"));
        }
        if config.name == "never_matching_class"
            && (rules != raw_rules || record["completion"] != raw["completion"])
        {
            violations.push(format!("{at}: a class that cannot match changed decisions"));
        }
        modes.push(Mode {
            config: config.name,
            record,
            category,
            shown,
            substituted_shows_them,
        });
    }
    Outcome {
        raw,
        modes,
        violations,
        weakened,
        work,
        token_after_marker,
        revealed,
        secret_shown,
        action_differs,
    }
}

/// An escaped spelling of a slot character: `\ufdd0` to `\ufdef` or
/// `\u{fdd0}` to `\u{fdef}`, in any case.
fn escaped_slot(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    ["\\ufd", "\\u{fd"].iter().any(|lead| {
        lower.match_indices(lead).any(|(at, lead)| {
            let rest = &lower[at + lead.len()..];
            rest.len() >= 2
                && u8::from_str_radix(&rest[..2], 16)
                    .is_ok_and(|byte| (0xd0..=0xef).contains(&byte))
        })
    })
}

/// Category 11's rule: in the raw content string, a classified span begins
/// with a generated token and runs on into a glued alphanumeric word, or
/// ends with one and starts inside a glued alphanumeric word before it.
/// Spans are found by matching the literal text between slot characters.
pub(super) fn absorbs_keyword(raw: &str, tokenized: &str) -> bool {
    super::spans::classified_spans(raw, tokenized)
        .into_iter()
        .any(|span| {
            let text = &raw[span];
            let after = known_token_at_start(text)
                .filter(|k| *k < text.len())
                .is_some_and(|k| text[k..].chars().next().is_some_and(char::is_alphanumeric));
            let before = known_token_at_end(text)
                .filter(|k| *k < text.len())
                .is_some_and(|k| {
                    text[..text.len() - k]
                        .chars()
                        .next_back()
                        .is_some_and(char::is_alphanumeric)
                });
            after || before
        })
}

/// The substitution control of category 10: whether the sanitizer, given
/// the content string with each classified token replaced by the neutral
/// word `TOKENX`, shows every word of `shown` that the content string holds
/// (words of the wrapping, such as an argument name, are left out). Read
/// through the two sanitizer functions evidence uses, directly: with the
/// tokens gone no credential rule matches, so a default run emits no
/// evidence for the field to compare.
fn substituted_shows(text: &str, tokenized: &str, shown: &[String]) -> bool {
    let substituted: String = tokenized
        .chars()
        .map(|c| {
            if is_slot_char(c) {
                "TOKENX".to_owned()
            } else {
                c.to_string()
            }
        })
        .collect();
    let mut free = |_| Ok::<_, std::convert::Infallible>(());
    let Ok(excerpt) =
        PrivacySanitizer::try_sanitize_command_excerpt(&substituted, &[], None, None, &mut free);
    let Ok(event) = PrivacySanitizer::try_sanitize_event3_evidence(
        SanitizationContext::Evidence,
        &substituted,
        &mut free,
    );
    let relevant: Vec<&str> = shown
        .iter()
        .map(String::as_str)
        .filter(|word| text.contains(word))
        .collect();
    classify::words_only_in(&relevant.join(" "), &format!("{}\n{event}", excerpt.text)).is_empty()
}

/// Compared records, serialized: equal bytes across two runs.
fn bytes(outcome: &Outcome) -> Vec<u8> {
    let strip = |record: &Value| {
        let mut record = record.clone();
        if let Value::Object(map) = &mut record {
            map.remove("lines");
            map.remove("work");
        }
        serde_json::to_vec(&record).unwrap()
    };
    let mut out = strip(&outcome.raw);
    for mode in &outcome.modes {
        out.extend(strip(&mode.record));
    }
    out
}

/// Inputs whose records differ between two runs.
pub(super) fn determinism(first: &[Outcome], second: &[Outcome]) -> Vec<usize> {
    first
        .iter()
        .zip(second)
        .enumerate()
        .filter(|(_, (a, b))| bytes(a) != bytes(b))
        .map(|(index, _)| index)
        .collect()
}

#[test]
fn glued_reads_raw_and_escaped_slots() {
    assert!(glued("a\u{FDD0}b"));
    assert!(glued("a\\u{fdd0}b"));
    assert!(!glued("a\u{FDD0} b"));
    assert!(!glued("a\\u{fdd0}/b"));
}
