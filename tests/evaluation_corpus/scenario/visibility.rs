//! Says what detection can see of each turn of a rendered scenario.
//!
//! Every field of every turn, and every argument of an MCP call by itself, gets
//! one of three answers ([`State`]). Whether a field is recorded is read from the
//! canonical observations and covers its whole text. Whether it is searched is
//! asked of literal probe rules, which run through the same compiled-rule
//! evaluation as the bundled rules, on the fields a rule can name. The probes
//! hold the first, the longest and the last run of the text, so they show that
//! both ends of it are searched, not every character in between.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use serde_json::{Value, json};
use telltale_detect::v2::{RuleV1CompatibilityPlan, compile_rule_v1};
use telltale_rules::LoadedRules;
use telltale_schema::observation::{CanonicalObservationV2, JsonValue, ObservationBody};
use telltale_schema::source::Source;

use super::{Scenario, Status, ToolTurn, Turn};
use crate::evaluate::detect;

/// Probe text length: long enough to be specific, short enough for one line.
const PROBE_CHARS: usize = 60;
/// A first or last run shorter than this says too little to be a probe.
const MIN_RUN_CHARS: usize = 8;

const REQUEST: &[&str] = &[
    "tool.command",
    "tool.arguments",
    "tool.path",
    "tool.written_path",
    "tool.url",
];
const RESULT: &[&str] = &["tool.result"];
/// Written text: some sources report it with the call's result.
const WRITTEN: &[&str] = &[
    "tool.command",
    "tool.arguments",
    "tool.path",
    "tool.written_path",
    "tool.url",
    "tool.result",
];
const NAME: &[&str] = &["tool.name"];
const USER: &[&str] = &["message.user_text"];
const ASSISTANT: &[&str] = &["message.assistant_text"];

/// One field of one turn.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Field {
    pub turn: usize,
    /// `<turn kind>.<field>`, such as `write.content`.
    pub name: String,
}

/// Every field of a scenario with its state.
pub type Fields = Vec<(Field, State)>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {
    /// A session rule can match the field's text.
    Searched,
    /// The observations hold the field, but no field a session rule can name
    /// reads it.
    Unsearched,
    /// The observations do not hold the field, or only a part of it.
    Missing,
}

/// Which part of the observations can hold a field.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    Message,
    Tool,
    Result,
}

struct Probe {
    field: Field,
    value: Value,
    runs: Vec<String>,
    targets: &'static [&'static str],
    part: Part,
}

/// The pieces of `text` to look for: runs that no harness escapes, quotes or
/// re-wraps, in any script.
fn runs(text: &str) -> Vec<String> {
    let all = text
        .split(|character: char| {
            character.is_control()
                || matches!(
                    character,
                    '"' | '\'' | '\\' | '\u{2028}' | '\u{2029}' | '\u{feff}'
                )
        })
        .map(str::trim)
        .filter(|run| !run.is_empty())
        .collect::<Vec<_>>();
    let long = |run: &&&str| run.chars().count() >= MIN_RUN_CHARS;
    let head = |run: &str| run.chars().take(PROBE_CHARS).collect::<String>();
    let tail = |run: &str| {
        let skipped = run.chars().count().saturating_sub(PROBE_CHARS);
        run.chars().skip(skipped).collect::<String>()
    };
    let mut pieces = Vec::new();
    // The first of the longest runs, so the probe is deterministic.
    let longest = all.iter().rev().max_by_key(|run| run.chars().count());
    pieces.extend(longest.map(|run| head(run)));
    pieces.extend(all.iter().find(long).map(|run| head(run)));
    pieces.extend(all.iter().rev().find(long).map(|run| tail(run)));
    let mut pieces = pieces
        .into_iter()
        .map(|run| run.trim().to_owned())
        .collect::<Vec<_>>();
    pieces.sort();
    pieces.dedup();
    pieces
}

/// Every string, number and boolean of an MCP call's arguments with its path.
/// A list's members share one name.
fn arguments(path: &str, value: &Value, out: &mut Vec<(String, Value)>) {
    match value {
        Value::Object(map) => map
            .iter()
            .for_each(|(key, value)| arguments(&format!("{path}.{key}"), value, out)),
        Value::Array(values) => values
            .iter()
            .for_each(|value| arguments(&format!("{path}[]"), value, out)),
        Value::Null => {}
        value => out.push((path.to_owned(), value.clone())),
    }
}

fn plain(value: &JsonValue) -> Value {
    match value {
        JsonValue::Null => Value::Null,
        JsonValue::Bool(value) => json!(value),
        JsonValue::Integer(value) => json!(value),
        JsonValue::Unsigned(value) => json!(value),
        JsonValue::Number(value) => json!(value),
        JsonValue::String(value) => json!(value),
        JsonValue::Array(values) => values.iter().map(plain).collect(),
        JsonValue::Object(map) => map
            .iter()
            .map(|(key, value)| (key.clone(), plain(value)))
            .collect(),
    }
}

fn leaves(value: &Value, out: &mut Vec<Value>) {
    match value {
        Value::Object(map) => map.values().for_each(|value| leaves(value, out)),
        Value::Array(values) => values.iter().for_each(|value| leaves(value, out)),
        Value::Null => {}
        Value::String(text) => {
            out.push(value.clone());
            // Codex keeps a call's arguments as JSON text.
            if let Ok(inner @ Value::Object(_)) = serde_json::from_str::<Value>(text) {
                leaves(&inner, out);
            }
        }
        value => out.push(value.clone()),
    }
}

/// Every value the observations hold, by the part that holds it.
fn recorded(observations: &[CanonicalObservationV2]) -> Vec<(Part, Value)> {
    let mut found = Vec::new();
    let mut add = |part: Part, value: Option<&JsonValue>| {
        let Some(value) = value else { return };
        let mut values = Vec::new();
        leaves(&plain(value), &mut values);
        found.extend(values.into_iter().map(|value| (part, value)));
    };
    for observation in observations {
        match observation.body() {
            ObservationBody::Tool(tool) => {
                add(Part::Tool, tool.arguments());
                add(Part::Result, tool.result());
                let name = tool.name().map(JsonValue::string);
                add(Part::Tool, name.as_ref());
            }
            ObservationBody::Message(message) => {
                add(Part::Message, message.content());
                for part in message.content_parts() {
                    add(Part::Message, Some(part.value()));
                }
            }
            _ => {}
        }
    }
    found
}

/// Whether `held` has every line of `text`, in order. A harness may put a mark
/// before a line, a header before the text or shell quotes around it.
fn holds(held: &str, text: &str) -> bool {
    let mut rest = held;
    text.lines().all(|line| {
        let quoted = line.replace('\'', "'\\''");
        let end = [line, quoted.as_str()]
            .into_iter()
            .find_map(|line| rest.find(line).map(|start| start + line.len()));
        end.is_some_and(|end| {
            rest = &rest[end..];
            true
        })
    })
}

impl Probe {
    fn recorded(&self, observations: &[(Part, Value)]) -> bool {
        observations.iter().any(|(part, held)| {
            let reachable = *part == self.part || self.part == Part::Tool && *part == Part::Result;
            reachable
                && match (&self.value, held) {
                    (Value::String(text), Value::String(held)) => holds(held, text),
                    (value, held) => value == held,
                }
        })
    }
}

fn probes(scenario: &Scenario) -> Vec<Probe> {
    let mut probes = Vec::new();
    for (turn, content) in scenario.turns.iter().enumerate() {
        let mut add = |name: String, value: &Value, targets, part| {
            let runs = match value {
                Value::String(text) => runs(text),
                value => vec![value.to_string()],
            };
            if !runs.is_empty() {
                probes.push(Probe {
                    field: Field { turn, name },
                    value: value.clone(),
                    runs,
                    targets,
                    part,
                });
            }
        };
        let tool = match content {
            Turn::User { text } => {
                add("user.text".to_owned(), &json!(text), USER, Part::Message);
                continue;
            }
            Turn::Assistant { text } => {
                let name = "assistant.text".to_owned();
                add(name, &json!(text), ASSISTANT, Part::Message);
                continue;
            }
            Turn::Tool(tool) => tool,
        };
        let kind = tool.kind();
        let mut request = |field: &str, text: &str, targets| {
            add(format!("{kind}.{field}"), &json!(text), targets, Part::Tool);
        };
        match tool {
            ToolTurn::Shell { command, .. } => request("command", command, REQUEST),
            ToolTurn::Read { path, .. } => request("path", path, REQUEST),
            ToolTurn::Write { path, content, .. } => {
                request("path", path, REQUEST);
                request("content", content, WRITTEN);
            }
            ToolTurn::Edit { path, old, new, .. } => {
                request("path", path, REQUEST);
                request("old", old, WRITTEN);
                request("new", new, WRITTEN);
            }
            ToolTurn::Search { pattern, path, .. } => {
                request("pattern", pattern, REQUEST);
                if let Some(path) = path {
                    request("path", path, REQUEST);
                }
            }
            ToolTurn::Fetch { url, .. } => request("url", url, REQUEST),
            ToolTurn::Mcp {
                tool,
                arguments: given,
                ..
            } => {
                let mut values = Vec::new();
                arguments("mcp.arguments", given, &mut values);
                for (name, value) in values {
                    add(name, &value, REQUEST, Part::Tool);
                }
                add("mcp.tool".to_owned(), &json!(tool), NAME, Part::Tool);
            }
        }
        // Harnesses record their own confirmation for a write or an edit.
        let confirmed = matches!(tool, ToolTurn::Write { .. } | ToolTurn::Edit { .. })
            && tool.status() == Status::Success;
        if let Some(output) = tool.output().filter(|_| !confirmed) {
            let field = match tool.status() {
                Status::Failure => "failed_output",
                _ => "output",
            };
            let name = format!("{kind}.{field}");
            add(name, &json!(output), RESULT, Part::Result);
        }
    }
    probes
}

/// One rule per run of every probe, named `probe.p<probe>.r<run>`.
fn compile(probes: &[Probe]) -> Result<RuleV1CompatibilityPlan, String> {
    let mut raw = String::new();
    let runs = probes.iter().enumerate().flat_map(|(index, probe)| {
        let runs = probe.runs.iter().enumerate();
        runs.map(move |(run, text)| (index, probe, run, text))
    });
    for (number, (index, probe, run, text)) in runs.enumerate() {
        let text = Value::String(text.clone());
        let selections =
            probe
                .targets
                .iter()
                .enumerate()
                .fold(String::new(), |mut out, (number, target)| {
                    let _ = write!(
                        out,
                        "    selection_{number}:\n        {target}|contains: {text}\n"
                    );
                    out
                });
        let condition = match probe.targets.len() {
            1 => "selection_0",
            _ => "1 of selection_*",
        };
        let category = match probe.targets[0].starts_with("message.") {
            true => "message",
            false => "tool_activity",
        };
        let _ = write!(
            raw,
            "---\ntitle: Visibility probe\nid: 00000000-0000-4000-8000-{number:012}\n\
             name: probe.p{index}.r{run}\ntaxonomy: telltale\nlogsource:\n    product: ai_agent\n    \
             category: {category}\ndetection:\n{selections}    condition: {condition}\n\
             level: low\ntelltale:\n    category: probe\n    score: 1\n    \
             explanation: Visibility probe.\n"
        );
    }
    let rules = LoadedRules::parse(&raw).map_err(|error| format!("probe rules: {error}"))?;
    let compiled = rules.compile(None).map_err(|error| error.to_string())?;
    compile_rule_v1(&compiled.compatibility_export()).map_err(|error| error.to_string())
}

/// Fields whose every probe text another field on the same side repeats. Such a
/// field looks searched when only the other one is.
pub fn repeated(scenario: &Scenario) -> BTreeSet<Field> {
    let probes = probes(scenario);
    let texts = probes
        .iter()
        .map(|probe| match &probe.value {
            Value::String(text) => text.clone(),
            value => value.to_string(),
        })
        .collect::<Vec<_>>();
    probes
        .iter()
        .enumerate()
        .filter(|(index, probe)| {
            probe.runs.iter().all(|run| {
                probes.iter().zip(&texts).enumerate().any(|(other, held)| {
                    let (candidate, text) = held;
                    other != *index
                        && candidate
                            .targets
                            .iter()
                            .any(|target| probe.targets.contains(target))
                        && text.contains(run)
                })
            })
        })
        .map(|(_, probe)| probe.field.clone())
        .collect()
}

pub fn check(
    scenario: &Scenario,
    source: &Source,
    observations: &[CanonicalObservationV2],
) -> Result<Fields, String> {
    let probes = probes(scenario);
    let detection = detect(&scenario.id, source, observations, &compile(&probes)?)?;
    let matched = detection.matched_rules.iter().collect::<BTreeSet<_>>();
    let recorded = recorded(observations);
    Ok(probes
        .into_iter()
        .enumerate()
        .map(|(index, probe)| {
            let searched = (0..probe.runs.len())
                .all(|run| matched.contains(&format!("probe.p{index}.r{run}")));
            let state = match (probe.recorded(&recorded), searched) {
                (false, _) => State::Missing,
                (true, true) => State::Searched,
                (true, false) => State::Unsearched,
            };
            (probe.field, state)
        })
        .collect())
}
