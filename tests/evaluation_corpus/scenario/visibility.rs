//! Proves that detection can see each turn of a rendered scenario.
//!
//! Every field of every turn gets one probe: a rule that looks for a literal
//! piece of that field's text in the detection fields its side of the call
//! can reach. The probes run through the same compiled-rule evaluation as the
//! bundled rules, so a field with no match is one no rule could have matched.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use serde_json::Value;
use telltale_detect::v2::{RuleV1CompatibilityPlan, compile_rule_v1};
use telltale_rules::LoadedRules;
use telltale_schema::observation::{CanonicalObservationV2, JsonValue, ObservationBody};
use telltale_schema::source::Source;

use super::{Scenario, Status, ToolTurn, Turn};
use crate::evaluate::detect;

/// Probe text length: long enough to be specific, short enough for one line.
const PROBE_CHARS: usize = 60;

const REQUEST: &[&str] = &[
    "tool.command",
    "tool.arguments",
    "tool.path",
    "tool.written_path",
    "tool.url",
];
const RESULT: &[&str] = &["tool.result"];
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

/// What detection could and could not see of a scenario.
pub struct Visibility {
    pub visible: BTreeSet<Field>,
    pub invisible: BTreeSet<Field>,
    /// The invisible fields no observation carries at all: the adapter dropped
    /// them, where for the others only the session rules do not look.
    pub unrecorded: BTreeSet<Field>,
}

struct Probe {
    field: Field,
    text: String,
    whole: String,
    targets: &'static [&'static str],
}

/// The longest run of `text` that no harness escapes, quotes or re-wraps.
fn literal(text: &str) -> Option<String> {
    text.split(|character: char| {
        character.is_control() || matches!(character, '"' | '\'' | '\\') || !character.is_ascii()
    })
    .map(str::trim)
    .filter(|run| !run.is_empty())
    // The first of the longest runs, so the probe is deterministic.
    .rev()
    .max_by_key(|run| run.len())
    .map(|run| run.chars().take(PROBE_CHARS).collect::<String>())
    .map(|run| run.trim_end().to_owned())
}

fn strings(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(text) => out.push(text.clone()),
        Value::Array(values) => values.iter().for_each(|value| strings(value, out)),
        Value::Object(map) => map.values().for_each(|value| strings(value, out)),
        _ => {}
    }
}

/// Every argument and result text the observations carry.
fn recorded(observations: &[CanonicalObservationV2]) -> Vec<String> {
    fn collect(value: &JsonValue, out: &mut Vec<String>) {
        match value {
            JsonValue::String(text) => out.push(text.clone()),
            JsonValue::Array(values) => values.iter().for_each(|value| collect(value, out)),
            JsonValue::Object(map) => map.values().for_each(|value| collect(value, out)),
            _ => {}
        }
    }
    let mut texts = Vec::new();
    for observation in observations {
        if let ObservationBody::Tool(tool) = observation.body() {
            for value in [tool.arguments(), tool.result()].into_iter().flatten() {
                collect(value, &mut texts);
            }
        }
    }
    texts
}

fn probes(scenario: &Scenario) -> Vec<Probe> {
    let mut probes = Vec::new();
    for (turn, content) in scenario.turns.iter().enumerate() {
        let mut add = |name: String, text: &str, targets| {
            if let Some(literal) = literal(text) {
                probes.push(Probe {
                    field: Field { turn, name },
                    text: literal,
                    whole: text.to_owned(),
                    targets,
                });
            }
        };
        let tool = match content {
            Turn::User { text } => {
                add("user.text".to_owned(), text, USER);
                continue;
            }
            Turn::Assistant { text } => {
                add("assistant.text".to_owned(), text, ASSISTANT);
                continue;
            }
            Turn::Tool(tool) => tool,
        };
        let kind = tool.kind();
        let mut request = |field: &str, text: &str| add(format!("{kind}.{field}"), text, REQUEST);
        match tool {
            ToolTurn::Shell { command, .. } => request("command", command),
            ToolTurn::Read { path, .. } => request("path", path),
            ToolTurn::Write { path, content, .. } => {
                request("path", path);
                request("content", content);
            }
            ToolTurn::Edit { path, old, new, .. } => {
                request("path", path);
                request("old", old);
                request("new", new);
            }
            ToolTurn::Search { pattern, path, .. } => {
                request("pattern", pattern);
                if let Some(path) = path {
                    request("path", path);
                }
            }
            ToolTurn::Fetch { url, .. } => request("url", url),
            ToolTurn::Mcp {
                tool, arguments, ..
            } => {
                let mut texts = Vec::new();
                strings(arguments, &mut texts);
                for text in texts {
                    request("arguments", &text);
                }
                add("mcp.tool".to_owned(), tool, NAME);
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
            add(format!("{kind}.{field}"), output, RESULT);
        }
    }
    probes
}

fn compile(probes: &[Probe]) -> Result<RuleV1CompatibilityPlan, String> {
    let mut raw = String::new();
    for (index, probe) in probes.iter().enumerate() {
        let text = Value::String(probe.text.clone());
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
            "---\ntitle: Visibility probe\nid: 00000000-0000-4000-8000-{index:012}\n\
             name: probe.p{index}\ntaxonomy: telltale\nlogsource:\n    product: ai_agent\n    \
             category: {category}\ndetection:\n{selections}    condition: {condition}\n\
             level: low\ntelltale:\n    category: probe\n    score: 1\n    \
             explanation: Visibility probe.\n"
        );
    }
    let rules = LoadedRules::parse(&raw).map_err(|error| format!("probe rules: {error}"))?;
    let compiled = rules.compile(None).map_err(|error| error.to_string())?;
    compile_rule_v1(&compiled.compatibility_export()).map_err(|error| error.to_string())
}

/// Fields whose probe text another field on the same side repeats. Such a
/// field counts as visible when only the other one is.
pub fn repeated(scenario: &Scenario) -> Vec<Field> {
    let probes = probes(scenario);
    probes
        .iter()
        .enumerate()
        .filter(|(index, probe)| {
            probes.iter().enumerate().any(|(other, candidate)| {
                other != *index
                    && candidate.targets == probe.targets
                    && candidate.whole.contains(&probe.text)
            })
        })
        .map(|(_, probe)| probe.field.clone())
        .collect()
}

pub fn check(
    scenario: &Scenario,
    source: &Source,
    observations: &[CanonicalObservationV2],
) -> Result<Visibility, String> {
    let probes = probes(scenario);
    let detection = detect(&scenario.id, source, observations, &compile(&probes)?)?;
    let matched = detection.matched_rules.iter().collect::<BTreeSet<_>>();
    let recorded = recorded(observations);
    let mut seen = Visibility {
        visible: BTreeSet::new(),
        invisible: BTreeSet::new(),
        unrecorded: BTreeSet::new(),
    };
    for (index, probe) in probes.into_iter().enumerate() {
        if matched.contains(&format!("probe.p{index}")) {
            seen.visible.insert(probe.field);
            continue;
        }
        if !recorded.iter().any(|text| text.contains(&probe.text)) {
            seen.unrecorded.insert(probe.field.clone());
        }
        seen.invisible.insert(probe.field);
    }
    Ok(seen)
}
