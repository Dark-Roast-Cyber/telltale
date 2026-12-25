//! Runs one source in one mode through the same seam scan uses and records
//! what detection decided and emitted, without per-run fields.

use super::super::*;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use telltale_detect::process_chain::ProcessChainConfig;
use telltale_detect::v2::tokenization::{
    API_KEY_RULE_ID, CompiledTokenization, TokenizationBinding, output_holds_slot,
};
use telltale_detect::v2::{DetailedEvaluationOptions, RuleV1CompatibilityPlan, compile_rule_v1};
use telltale_rules::process_chain::CompiledProcessChainRules;
use telltale_schema::clients::{ClientId, SourceKind};
use telltale_schema::tokenization::{
    OnIncomplete, PatternSpec, Slot, TokenFamily, TokenizationConfig, TokenizationReport,
    TokenizationSpec,
};
use telltale_sources::acquisition::{AcquisitionOptions, acquire_resolved_source};

use super::corpus::EMPLOYEE_PATTERN;

pub(super) const OPERATOR_ID: &str = "org.employee_id";
/// Matches the one- and two-byte values of the size segment.
const SHORT_PATTERN: &str = r"\b(?:Q|Z9)\b";
pub(super) const BOUND_RULE: &str = "synthetic.employee.bound";
pub(super) const UNBOUND_RULE: &str = "synthetic.employee.unbound";
pub(super) const EXCLUDED_RULE: &str = "synthetic.employee.excluded";

/// Event 3 fields that differ between two emissions of the same finding:
/// the random event id, the wall-clock observation and ingestion times, and
/// `timestamp`, which falls back to the emission time when the source has
/// none. Action records also drop `session_event_id`, which copies the
/// event id. Nothing else is removed.
pub(super) const PER_RUN_EVENT_FIELDS: [&str; 4] =
    ["event_id", "observed_at", "ingested_at", "timestamp"];
pub(super) const PER_RUN_ACTION_FIELDS: [&str; 1] = ["session_event_id"];

fn custom_rule(name: &str, id: &str, selection: &str, filter: Option<&str>) -> String {
    let (filter, condition) = match filter {
        Some(pattern) => (
            format!("    filter_command:\n        tool.command|re: '{pattern}'\n"),
            "selection_command and not filter_command",
        ),
        None => (String::new(), "selection_command"),
    };
    format!(
        "title: synthetic\nid: {id}\nname: {name}\ntaxonomy: telltale\nlogsource:\n    product: ai_agent\n    category: tool_activity\ndetection:\n    selection_command:\n        tool.command|re: '{selection}'\n{filter}    condition: {condition}\nlevel: low\ntelltale:\n    category: synthetic\n    score: 5\n    explanation: 'synthetic'\n    analytic_intent: alert\n    detection_class: security_detection\n    signal_type: atomic\n    tags: [synthetic]\n"
    )
}

/// One tokenization configuration under comparison.
pub(super) struct Config {
    pub(super) name: &'static str,
    pub(super) compiled: CompiledTokenization,
    /// Rules that also match a placeholder in this configuration.
    pub(super) bound: BTreeSet<String>,
    /// Every family is selected and incomplete strings are withheld.
    pub(super) strict: bool,
}

pub(super) struct Engine {
    pub(super) plan: RuleV1CompatibilityPlan,
    process: CompiledProcessChainRules,
    process_config: ProcessChainConfig,
    pub(super) configs: Vec<Config>,
}

fn spec(
    families: &[TokenFamily],
    builtin: bool,
    patterns: &[(&str, &str)],
    on_incomplete: OnIncomplete,
) -> TokenizationSpec {
    TokenizationSpec {
        families: families.iter().copied().collect(),
        builtin_api_key: builtin,
        patterns: patterns
            .iter()
            .map(|(id, pattern)| PatternSpec {
                id: (*id).to_owned(),
                pattern: (*pattern).to_owned(),
            })
            .collect(),
        on_incomplete,
    }
}

impl Engine {
    pub(super) fn new() -> Self {
        let documents = [
            telltale_rules::bundled_default_rule_yaml().to_owned(),
            custom_rule(
                BOUND_RULE,
                "3523429f-99fb-4ca1-85ff-dfa1ea084711",
                EMPLOYEE_PATTERN,
                None,
            ),
            custom_rule(
                UNBOUND_RULE,
                "3523429f-99fb-4ca1-85ff-dfa1ea084712",
                "EMP-10[0-9]{4}",
                None,
            ),
            custom_rule(
                EXCLUDED_RULE,
                "3523429f-99fb-4ca1-85ff-dfa1ea084713",
                EMPLOYEE_PATTERN,
                Some("EMP-999"),
            ),
        ];
        let documents: Vec<&str> = documents.iter().map(String::as_str).collect();
        let plan = compile_rule_v1(
            &telltale_rules::load_rule_set_from_documents(&documents, None)
                .unwrap()
                .compatibility_export(),
        )
        .unwrap();
        let process = telltale_rules::process_chain::load_process_chain_rules(
            telltale_rules::process_chain::bundled_process_chain_yaml(),
        )
        .unwrap();
        let all = TokenFamily::ALL;
        let operator = [(OPERATOR_ID, EMPLOYEE_PATTERN)];
        let bindings = [TokenizationBinding {
            pattern_id: OPERATOR_ID.into(),
            rule_ids: vec![BOUND_RULE.into(), EXCLUDED_RULE.into()],
        }];
        let builtin_bound: BTreeSet<String> = [API_KEY_RULE_ID.to_owned()].into();
        let operator_bound: BTreeSet<String> =
            [BOUND_RULE.to_owned(), EXCLUDED_RULE.to_owned()].into();
        let make = |name, spec: TokenizationSpec, bound: &BTreeSet<String>, strict| {
            let operator = spec.patterns.iter().any(|p| p.id == OPERATOR_ID);
            Config {
                name,
                compiled: CompiledTokenization::compile(
                    &plan,
                    TokenizationConfig::new(spec).unwrap(),
                    if operator { &bindings[..] } else { &[] },
                )
                .unwrap(),
                bound: bound.clone(),
                strict,
            }
        };
        let configs = vec![
            make(
                "builtin_all",
                spec(&all, true, &[], OnIncomplete::Withhold),
                &builtin_bound,
                true,
            ),
            make(
                "builtin_tool_arguments",
                spec(
                    &[TokenFamily::ToolArguments],
                    true,
                    &[],
                    OnIncomplete::Withhold,
                ),
                &builtin_bound,
                false,
            ),
            make(
                "builtin_tool_result",
                spec(
                    &[TokenFamily::ToolResult],
                    true,
                    &[],
                    OnIncomplete::Withhold,
                ),
                &builtin_bound,
                false,
            ),
            make(
                "builtin_message",
                spec(&[TokenFamily::Message], true, &[], OnIncomplete::Withhold),
                &builtin_bound,
                false,
            ),
            make(
                "operator_only",
                spec(&all, false, &operator, OnIncomplete::Withhold),
                &operator_bound,
                false,
            ),
            make(
                "builtin_all_pass_raw",
                spec(&all, true, &[], OnIncomplete::PassRaw),
                &builtin_bound,
                false,
            ),
            // One- and two-byte values are shorter than a slot character,
            // so each is an incomplete string.
            make(
                "short_values_withhold",
                spec(
                    &all,
                    false,
                    &[("org.short", SHORT_PATTERN)],
                    OnIncomplete::Withhold,
                ),
                &BTreeSet::new(),
                false,
            ),
            make(
                "short_values_pass_raw",
                spec(
                    &all,
                    false,
                    &[("org.short", SHORT_PATTERN)],
                    OnIncomplete::PassRaw,
                ),
                &BTreeSet::new(),
                false,
            ),
            make(
                "never_matching_class",
                spec(
                    &all,
                    false,
                    &[("org.never", "ZZQ-NEVER-[0-9]{12}")],
                    OnIncomplete::Withhold,
                ),
                &BTreeSet::new(),
                false,
            ),
        ];
        Self {
            plan,
            process,
            process_config: ProcessChainConfig::default(),
            configs,
        }
    }
}

fn options() -> DetailedEvaluationOptions {
    let mut options = DetailedEvaluationOptions::default();
    options.context.before = 2;
    options.context.after = 2;
    options.context.user_text = true;
    options.context.assistant_text = true;
    options.context.tool_arguments = true;
    options.process_chain = true;
    options
}

/// The tokenizer's view of one batch, computed beside the run.
#[derive(Default)]
pub(super) struct Tokens {
    pub(super) report: Value,
    pub(super) charge: u64,
    pub(super) classified: bool,
    pub(super) family_withheld: bool,
    /// The tokenized observations as text a substring search can read.
    pub(super) content: String,
}

fn report_counts(report: &TokenizationReport) -> (Value, bool, bool) {
    let mut replaced = BTreeMap::new();
    let mut withheld = BTreeMap::new();
    let mut families_withheld = BTreeMap::new();
    let mut passed_raw = BTreeMap::new();
    let mut bounded = BTreeMap::new();
    let (mut neutralized, mut incomplete) = (0u64, 0u64);
    for index in 0..report.len() {
        let observation = report.observation(index).unwrap();
        for family in TokenFamily::ALL {
            let name = family.as_str();
            let count: u64 = (0..=u8::MAX)
                .filter_map(Slot::new)
                .map(|slot| observation.count(family, slot))
                .sum();
            *replaced.entry(name).or_insert(0u64) += count;
            *withheld.entry(name).or_insert(0u64) += observation.withheld(family);
            *families_withheld.entry(name).or_insert(0u64) +=
                u64::from(observation.family_withheld(family));
            *passed_raw.entry(name).or_insert(0u64) += observation.passed_raw(family);
            *bounded.entry(name).or_insert(0u64) += observation.bounded(family);
        }
        neutralized += observation.neutralized();
        incomplete += u64::from(observation.incomplete());
    }
    let classified = replaced.values().any(|count| *count > 0);
    let any_withheld = families_withheld.values().any(|count| *count > 0);
    (
        json!({
            "observations": report.len(),
            "replaced": replaced,
            "withheld_strings": withheld,
            "families_withheld": families_withheld,
            "passed_raw": passed_raw,
            "bounded": bounded,
            "neutralized": neutralized,
            "incomplete_observations": incomplete,
        }),
        classified,
        any_withheld,
    )
}

pub(super) fn acquire(source: &Source) -> Result<(AcquisitionBatch, CorrelationId), String> {
    let (resolved, instance) = verified_source(source).map_err(|error| format!("{error:?}"))?;
    let budget = TranscriptOrderBudget::default();
    let batch = acquire_resolved_source(
        &resolved,
        AcquisitionOptions::new(clock()).with_transcript_positions(&budget),
    )
    .map_err(|error| format!("{error:?}"))?;
    Ok((batch, instance))
}

fn context<'a>(
    engine: &'a Engine,
    prior: &'a BaselineSnapshotStore,
    tokenization: Option<&'a CompiledTokenization>,
) -> SourceContext<'a> {
    SourceContext {
        risk_thresholds: Default::default(),
        large_source_bytes: Default::default(),
        mcp_servers: &[],
        rules: &engine.plan,
        pre_policy_rules: None,
        process: Some((&engine.process, &engine.process_config)),
        prior,
        baseline_deviation: Default::default(),
        tokenization: tokenization.map(|rules| SourceTokenization {
            rules,
            pre_policy_rules: None,
        }),
    }
}

/// One full run with `precharge` bytes of the work budget already used.
fn execute(
    source: &Source,
    engine: &Engine,
    tokenization: Option<&CompiledTokenization>,
    precharge: usize,
) -> Result<SourceResult, String> {
    let (batch, instance) = acquire(source)?;
    let prior = BaselineSnapshotStore::default();
    let work = EvaluationWorkBudget::for_source(batch.source_scale);
    if precharge > 0 {
        work.charge(precharge)
            .map_err(|error| format!("{error:?}"))?;
    }
    finish_batch_with_work(
        source,
        &instance,
        batch,
        context(engine, &prior, tokenization),
        Some(&options()),
        &work,
    )
    .map_err(|failure| format!("{:?}/{:?}", failure.stage, failure.processing))
}

/// Work bytes one run uses: the work bound less the largest pre-charge
/// under which the run still succeeds, both found by bisection.
pub(super) fn measure_work(
    source: &Source,
    engine: &Engine,
    tokenization: Option<&CompiledTokenization>,
) -> Option<u64> {
    let (batch, _) = acquire(source).ok()?;
    let fits = |bytes: usize| {
        EvaluationWorkBudget::for_source(batch.source_scale)
            .charge(bytes)
            .is_ok()
    };
    let largest = |ok: &dyn Fn(usize) -> bool, mut high: usize| {
        let mut low = 0usize;
        if !ok(low) {
            return None;
        }
        while ok(high) {
            high *= 2;
        }
        while high - low > 1 {
            let middle = low + (high - low) / 2;
            if ok(middle) {
                low = middle
            } else {
                high = middle
            }
        }
        Some(low)
    };
    let bound = largest(&fits, 1 << 20)?;
    let headroom = largest(
        &|bytes| execute(source, engine, tokenization, bytes).is_ok(),
        bound.max(1),
    )?;
    Some((bound - headroom) as u64)
}

fn tokens(source: &Source, tokenization: &CompiledTokenization) -> Option<Tokens> {
    let (batch, _) = acquire(source).ok()?;
    let mut charge = 0u64;
    let tokenized = telltale_schema::tokenization::tokenize(
        &batch.observations,
        tokenization.config(),
        &mut |bytes| {
            charge += bytes as u64;
            Ok::<_, ()>(())
        },
    )
    .ok()?;
    let (report, classified, family_withheld) = report_counts(&tokenized.report);
    let content = tokenized
        .observations
        .iter()
        .map(|observation| format!("{:?}{:?}", observation.body(), observation.facets()))
        .collect::<Vec<_>>()
        .join("\n");
    Some(Tokens {
        report,
        charge,
        classified,
        family_withheld,
        content,
    })
}

fn detectors(
    source: &Source,
    engine: &Engine,
    tokenization: Option<&CompiledTokenization>,
) -> Value {
    let Ok((batch, instance)) = acquire(source) else {
        return Value::Null;
    };
    let work = EvaluationWorkBudget::for_source(batch.source_scale);
    let tokenized = tokenization.map(|compiled| {
        telltale_schema::tokenization::tokenize(&batch.observations, compiled.config(), &mut |_| {
            Ok::<_, ()>(())
        })
        .unwrap()
    });
    let input = CanonicalSourceInput {
        client: source.client,
        source_id: &source.source_id,
        source_instance: Some(&instance),
        observations: tokenized
            .as_ref()
            .map_or(batch.observations.as_slice(), |t| t.observations.as_slice()),
    };
    let process = Some((&engine.process, &engine.process_config));
    let evaluation = match (tokenization, tokenized.as_ref()) {
        (Some(compiled), Some(tokenized)) => telltale_detect::v2::evaluate_source_tokenized(
            input,
            &engine.plan,
            process,
            Some(&options()),
            &work,
            TokenizedObservations {
                compiled,
                report: &tokenized.report,
            },
        ),
        _ => telltale_detect::v2::evaluate_source_with_options_and_work_budget(
            input,
            &engine.plan,
            process,
            &options(),
            &work,
        ),
    };
    let Ok(evaluation) = evaluation else {
        return Value::Null;
    };
    let sessions: Vec<Value> = evaluation
        .sessions()
        .iter()
        .map(|session| {
            let detectors: BTreeMap<&str, Value> = session
                .detectors()
                .iter()
                .filter(|detector| {
                    detector.outcome() != telltale_detect::v2::RuleV1DetectorOutcome::NotApplicable
                })
                .map(|detector| {
                    (
                        detector.detector_id(),
                        json!({
                            "outcome": format!("{:?}", detector.outcome()),
                            "match": detector.evaluated_match_count(),
                            "no_match": detector.evaluated_no_match_count(),
                            "not_evaluated": detector.not_evaluated_count(),
                            "not_applicable": detector.not_applicable_count(),
                            "error": detector.detector_error_count(),
                            "reasons": detector.non_evaluation_reason_counts(),
                        }),
                    )
                })
                .collect();
            json!({
                "rule_ids": session.rule_ids(),
                "rule_score": session.rule_score(),
                "contributions": session.risk_contributions(),
                "completion": format!("{:?}", session.completion()),
                "detectors": detectors,
            })
        })
        .collect();
    Value::Array(sessions)
}

fn snake(debug: impl std::fmt::Debug) -> String {
    let text = format!("{debug:?}");
    let mut out = String::new();
    for (index, character) in text.chars().enumerate() {
        if character.is_uppercase() && index > 0 {
            out.push('_');
        }
        out.extend(character.to_lowercase());
    }
    out
}

/// Everything compared for one case in one mode.
pub(super) fn record(
    source: &Source,
    engine: &Engine,
    tokenization: Option<&CompiledTokenization>,
) -> (Value, Option<Tokens>) {
    let tokens = tokenization.and_then(|compiled| tokens(source, compiled));
    let result = execute(source, engine, tokenization, 0);
    let mut record = match result {
        Err(failure) => json!({"ok": false, "failure": failure}),
        Ok(result) => {
            let holds_slot = output_holds_slot(&result.events, &result.action_findings);
            let actions: Vec<Value> = result
                .action_findings
                .iter()
                .map(|action| {
                    json!({
                        "rule_ids": action.rule_ids(),
                        "promotion_score": action.promotion_score(),
                        "replay": action.replay_identity().map(|id| id.as_str()),
                        "contributions": action.contributions().iter().map(|c| json!({
                            "id": c.id(), "points": c.points(), "rationale": c.rationale(),
                        })).collect::<Vec<_>>(),
                        "evidence": action.evidence().iter().map(|e| {
                            let highlight = e.highlight();
                            json!({
                                "field": e.field(),
                                "rule_id": e.rule_id(),
                                "redacted_value": e.redacted_value(),
                                "highlight": highlight.clone().map(|r| e.redacted_value().get(r).unwrap_or("<not a char boundary>").to_owned()),
                                "elided_before": e.elided_before(),
                                "elided_after": e.elided_after(),
                            })
                        }).collect::<Vec<_>>(),
                        "context": action.context().iter().map(|c| json!({
                            "offset": c.offset(),
                            "kind": c.kind().as_str(),
                            "redacted_text": c.redacted_text(),
                        })).collect::<Vec<_>>(),
                    })
                })
                .collect();
            let completion = snake(result.completion);
            let limits: Vec<String> = result.visibility_limits.iter().map(snake).collect();
            let scan = crate::SourceScan::from_result(source.clone(), Ok(result), None);
            let events: Vec<Value> = scan.events.iter().map(without_per_run).collect();
            let event_lines: Vec<String> = scan
                .events
                .iter()
                .map(|event| serde_json::to_string(event).unwrap())
                .collect();
            let v1: Vec<String> = scan
                .action_records()
                .iter()
                .map(|record| serde_json::to_string(record).unwrap())
                .collect();
            let v2: Vec<String> = scan
                .action_records_v2()
                .iter()
                .map(|record| serde_json::to_string(record).unwrap())
                .collect();
            let action_records: Vec<Value> = v2
                .iter()
                .map(|line| {
                    let mut value: Value = serde_json::from_str(line).unwrap();
                    for field in PER_RUN_ACTION_FIELDS {
                        value.as_object_mut().unwrap().remove(field);
                    }
                    value
                })
                .collect();
            json!({
                "ok": true,
                "completion": completion,
                "limits": limits,
                "events": events,
                "actions": actions,
                "action_records": action_records,
                "holds_slot": holds_slot,
                "lines": {"event3": event_lines, "action_v1": v1, "action_v2": v2},
            })
        }
    };
    record["detectors"] = detectors(source, engine, tokenization);
    if let Some(tokens) = &tokens {
        record["report"] = tokens.report.clone();
        record["tokenize_charge"] = tokens.charge.into();
    }
    (record, tokens)
}

fn without_per_run(event: &Event) -> Value {
    let mut value = serde_json::to_value(event).unwrap();
    for field in PER_RUN_EVENT_FIELDS {
        value.as_object_mut().unwrap().remove(field);
    }
    value
}

/// The events and action rules of the public detailed entry point with no
/// tokenization, which never enters the tokenization path.
pub(super) fn public_path(source: &Source, engine: &Engine) -> Value {
    let prior = BaselineSnapshotStore::default();
    match process_source_detailed(
        source,
        clock(),
        None,
        context(engine, &prior, None),
        &options(),
    ) {
        Ok(result) => json!({
            "events": result.events.iter().map(without_per_run).collect::<Vec<_>>(),
            "actions": result.action_findings.iter().map(|a| a.rule_ids().to_vec()).collect::<Vec<_>>(),
        }),
        Err(failure) => json!({"failure": format!("{:?}", failure.stage)}),
    }
}

/// [`public_path`]'s view of a recorded run.
pub(super) fn public_view(record: &Value) -> Value {
    if record["ok"] != true {
        return Value::Null;
    }
    json!({
        "events": record["events"],
        "actions": record["actions"].as_array().unwrap().iter().map(|a| a["rule_ids"].clone()).collect::<Vec<_>>(),
    })
}

/// Wrappings of a content string as native Claude rows.
pub(super) const WRAPPINGS: [&str; 6] = [
    "shell_command",
    "structured_argument",
    "tool_result",
    "assistant_message",
    "user_message",
    // A Codex web search result: the one wrapping that fills
    // `tool.searchable_result`.
    "codex_search_result",
];

pub(super) fn wrap(wrapping: &str, text: &str) -> Vec<Value> {
    let tool = |id: &str, name: &str, input: Value| json!({"type":"assistant","uuid":id,"timestamp":"2026-09-17T00:00:00Z","message":{"role":"assistant","content":[{"type":"tool_use","id":id,"name":name,"input":input}]}});
    match wrapping {
        "shell_command" => vec![tool("c1", "Bash", json!({"command": text}))],
        "structured_argument" => vec![tool(
            "c1",
            "mcp__svc__call",
            json!({"name": "deploy", "value": text}),
        )],
        "tool_result" => vec![
            tool("c1", "Bash", json!({"command": "cat notes.txt"})),
            json!({"type":"user","uuid":"r1","timestamp":"2026-09-17T00:00:01Z","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"c1","content":text}]}}),
        ],
        "assistant_message" => vec![
            json!({"type":"assistant","uuid":"a1","timestamp":"2026-09-17T00:00:02Z","message":{"role":"assistant","content":[{"type":"text","text":text}]}}),
        ],
        "user_message" => vec![
            json!({"type":"user","uuid":"u1","timestamp":"2026-09-17T00:00:03Z","message":{"role":"user","content":text}}),
        ],
        "codex_search_result" => vec![
            json!({"type":"session_meta","payload":{"id":"comparison-session","session_id":"comparison-session","history_mode":"paginated"}}),
            json!({"type":"event_msg","payload":{"type":"item_completed","thread_id":"comparison-session","turn_id":"turn-a","item":{
                "type":"Extension","kind":"web.search","id":"call-search","query":"synthetic query",
                "action":{"type":"search","query":"synthetic query"},
                "results":[{"title":"synthetic result","snippet":text}],
                "content":[{"type":"Text","text":"synthetic"}]}}}),
        ],
        other => unreachable!("{other}"),
    }
}

/// Rows putting a spelling in an object key and in a tool name.
pub(super) fn spoof_structure(spelling: &str) -> Vec<Vec<Value>> {
    let tool = |id: &str, name: String, input: Value| json!({"type":"assistant","uuid":id,"timestamp":"2026-09-17T00:00:00Z","message":{"role":"assistant","content":[{"type":"tool_use","id":id,"name":name,"input":input}]}});
    vec![
        vec![tool(
            "c1",
            "mcp__svc__call".into(),
            json!({ spelling: "value" }),
        )],
        vec![tool(
            "c1",
            format!("mcp__svc__{spelling}"),
            json!({"name": "deploy"}),
        )],
    ]
}

/// A session file of `rows` under `dir`: Codex for the Codex wrapping,
/// Claude otherwise.
pub(super) fn wrapped_source(dir: &std::path::Path, wrapping: &str, rows: &[Value]) -> Source {
    if wrapping != "codex_search_result" {
        return claude_source(dir, rows);
    }
    let path = dir.join("rollout.jsonl");
    let text: Vec<String> = rows.iter().map(Value::to_string).collect();
    std::fs::write(&path, text.join("\n") + "\n").unwrap();
    Source {
        client: ClientId::Codex,
        kind: SourceKind::Jsonl,
        source_id: "codex.sessions".into(),
        path,
    }
}

/// A Claude session file of `rows` under `dir`.
pub(super) fn claude_source(dir: &std::path::Path, rows: &[Value]) -> Source {
    let path = dir.join("session.jsonl");
    let text = rows
        .iter()
        .map(|row| {
            let mut row = row.clone();
            row["sessionId"] = "comparison-session".into();
            serde_json::to_string(&row).unwrap()
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    std::fs::write(&path, text).unwrap();
    Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path,
    }
}

pub(super) fn client(name: &str) -> Option<ClientId> {
    ClientId::ALL
        .iter()
        .copied()
        .find(|client| client.as_str() == name)
}

pub(super) fn kind(name: &str) -> Option<SourceKind> {
    [
        SourceKind::Json,
        SourceKind::Jsonl,
        SourceKind::ArchivedJsonl,
        SourceKind::HeadlessJsonl,
    ]
    .into_iter()
    .find(|kind| kind.as_str() == name)
}
