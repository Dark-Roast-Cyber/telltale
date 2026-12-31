//! Crate-private Antigravity transcript steps and their extraction. A known
//! schema failure is terminal; there is no fallback parser.
//!
//! A `PLANNER_RESPONSE` step holds the calls the model made, with no ID, and
//! each call's result is a `GENERIC` step of its own, which names neither the
//! call nor the tool. The harness numbers the results of the `n` calls of step
//! `k` from `k + 1` to `k + n`. A result gets its call's tool name from that
//! position, as a derived fact and never as one the source reports, only while
//! the results follow their planner step without a break: at the first missing
//! number, other step or surplus result the rest are left without one. Nothing
//! else is made of the link, and no call ID is made up for it.

use serde_json::{Value, json};
use std::collections::{HashSet, VecDeque};
use std::path::Path;

use super::tools::reached_tool;

use crate::acquisition::containment::{UNUSABLE_RECORD_ID, add_code};
use crate::acquisition::transcript::InjectedText;
use crate::acquisition::{
    AcquisitionError, Containment, RecordReader, SessionMetadata, stated_session, stated_text,
};
use crate::source_read::{SourceReadError, collect_string_values};
use telltale_schema::record::RecordKind;

/// Step types that are the harness's own context, not a turn: a message to the
/// model (a finished background command, another agent) and a summary of earlier
/// steps. They are counted and never projected.
pub(crate) const METADATA_STEP_TYPES: &[&str] = &["SYSTEM_MESSAGE", "CHECKPOINT"];

#[derive(Debug, Clone)]
pub(crate) struct AntigravityCall {
    pub(crate) name: Option<String>,
    pub(crate) arguments: Option<Value>,
}

#[derive(Debug, Clone)]
pub(crate) struct AntigravityRecord {
    pub(crate) is_object: bool,
    pub(crate) attestation: Result<SessionMetadata, AcquisitionError>,
    pub(crate) source_sequence: u64,
    /// The `step_index` as it is written. It is unique in a transcript only, so it
    /// names a step in diagnostics and is never an observation's native ID.
    pub(crate) native_id: Option<String>,
    /// The `step_index`, if it is a number that no step before it has. Another step
    /// has no number of its own and is known by its line.
    pub(crate) step: Option<u64>,
    /// The code of what the step is evaluated without.
    pub(crate) contained: Option<&'static str>,
    pub(crate) session_id: String,
    pub(crate) timestamp: Option<String>,
    /// The step `type`.
    pub(crate) discriminator: Option<String>,
    pub(crate) content: Option<Value>,
    pub(crate) calls: Vec<AntigravityCall>,
    /// The tool of the call whose result this is, by its position.
    pub(crate) result_tool: Option<String>,
    /// Whether a result's `status` says the call failed. A command that ran and
    /// exited non-zero did not.
    pub(crate) failed: Option<bool>,
    /// A command's exit code (CLI 1.5.30; 1.5.26 has it only in the text).
    pub(crate) exit_code: Option<i64>,
    pub(crate) contribution_strings: Vec<String>,
    /// The harness wrote this input.
    pub(crate) injected: Option<InjectedText>,
}

/// The conversation that owns the transcript at `path`: the name of its
/// directory, where that has the form of a UUID and the rest of the path is
/// exactly the harness's.
pub(crate) fn conversation_id(path: &Path) -> Option<String> {
    let mut parts = path.components().rev().map(|part| part.as_os_str());
    for expected in super::TRANSCRIPT.rsplit('/') {
        parts.next().filter(|part| *part == expected)?;
    }
    let id = parts.next()?.to_str()?;
    parts.next().filter(|part| *part == "brain")?;
    let groups = id.split('-').map(str::len);
    let is_uuid = groups.eq([8, 4, 4, 4, 12])
        && id
            .bytes()
            .all(|b| matches!(b, b'-' | b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F'));
    is_uuid.then(|| id.to_owned())
}

/// The session of the transcript at `path`, and whether it is the harness's. For
/// a transcript that names no conversation it is a marker, as for any unusable
/// session ID: a one-way hash, here of the path, so that no two such files are one
/// session or share an observation ID.
fn session(path: &Path) -> (String, bool) {
    let stated = match conversation_id(path) {
        Some(id) => Value::String(id),
        None => json!({"transcript": format!("{path:?}")}),
    };
    stated_session(&stated).expect("a stated value gives a session")
}

/// The calls of the last planner step whose results are still to come.
#[derive(Debug, Clone)]
struct OpenCalls {
    next_step: u64,
    tools: VecDeque<Option<String>>,
}

#[derive(Clone)]
pub(crate) struct AntigravityReader {
    source_sequence: u64,
    session: (String, bool),
    /// The step numbers so far.
    steps: HashSet<u64>,
    open: Option<OpenCalls>,
}

impl AntigravityReader {
    pub(crate) fn new(path: &Path) -> Self {
        Self {
            source_sequence: 0,
            session: session(path),
            steps: HashSet::new(),
            open: None,
        }
    }

    /// The tool of the call that the result at `step` belongs to.
    fn result_tool(&mut self, step: Option<u64>) -> Option<String> {
        let open = self
            .open
            .as_mut()
            .filter(|open| Some(open.next_step) == step);
        let Some((open, tool)) = open.and_then(|open| {
            let tool = open.tools.pop_front()?;
            Some((open, tool))
        }) else {
            self.open = None;
            return None;
        };
        open.next_step += 1;
        tool
    }
}

impl RecordReader for AntigravityReader {
    type Record = AntigravityRecord;

    fn read(&mut self, value: &Value) -> Result<AntigravityRecord, SourceReadError> {
        let mut record = native_record(value, &self.session, self.source_sequence);
        self.source_sequence += 1;
        let step = value.get("step_index").and_then(Value::as_u64);
        record.step = step.filter(|step| self.steps.insert(*step));
        if record.step.is_none() && record.native_id.is_some() {
            add_code(&mut record.contained, UNUSABLE_RECORD_ID);
        }
        if record.discriminator.as_deref() == Some("GENERIC") {
            record.result_tool = self.result_tool(step);
        } else {
            self.open = step
                .and_then(|step| step.checked_add(1))
                .map(|next_step| OpenCalls {
                    next_step,
                    tools: record.calls.iter().map(|call| call.name.clone()).collect(),
                });
        }
        Ok(record)
    }

    fn rewind(&mut self, _bytes: usize) -> Result<bool, SourceReadError> {
        self.source_sequence = 0;
        self.steps.clear();
        self.open = None;
        Ok(false)
    }
}

fn native_record(
    value: &Value,
    (session_id, is_usable): &(String, bool),
    source_sequence: u64,
) -> AntigravityRecord {
    let mut containment = Containment::default();
    if !is_usable {
        containment.unusable_session();
    }
    let text = |key: &str| value.get(key).and_then(Value::as_str);
    let discriminator = text("type");

    let calls = match value.get("tool_calls") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(calls)) => calls
            .iter()
            .map(|call| {
                if !call.is_object() {
                    containment.unusable_content();
                }
                let mut name = stated_text(call.get("name"));
                let mut arguments = call.get("args").cloned();
                // Taken only once there is a name: a call without one keeps them.
                if let Some(called) = &name
                    && let Some(input) = arguments.take()
                {
                    let (tool, input) = reached_tool(called, input);
                    (name, arguments) = (Some(tool), Some(input));
                }
                containment.optional_tool_name(&mut name);
                containment.names(&mut arguments);
                AntigravityCall { name, arguments }
            })
            .collect(),
        Some(_) => {
            containment.unusable_content();
            Vec::new()
        }
    };
    let is_result = discriminator == Some("GENERIC");
    let content = match value.get("content") {
        None | Some(Value::Null) => None,
        Some(content @ Value::String(_)) => Some(content.clone()),
        Some(other) => {
            containment.unusable_content();
            // What a tool returned is kept in any form.
            let mut other = is_result.then(|| other.clone());
            containment.names(&mut other);
            other
        }
    };
    let exit_code = match value.get("exit_code").filter(|code| !code.is_null()) {
        Some(code) if is_result => {
            let code = code.as_i64();
            if code.is_none() {
                containment.unusable_content();
            }
            code
        }
        _ => None,
    };
    // What the harness always writes, or writes nowhere else. The step is listed, so
    // that nothing it may hold under another name goes unseen.
    let is_planner = discriminator == Some("PLANNER_RESPONSE");
    let holds_no_calls = discriminator.is_some_and(|kind| {
        kind == "USER_INPUT" || is_result || METADATA_STEP_TYPES.contains(&kind)
    });
    let lacks_arguments =
        |call: &AntigravityCall| call.arguments.as_ref().is_none_or(Value::is_null);
    let is_empty = calls.is_empty() && content.is_none() && value.get("thinking").is_none();
    // Such as the calls themselves. No other key of a response holds a structure.
    let hides_structure = calls.is_empty()
        && value.as_object().is_some_and(|step| {
            step.iter().any(|(key, value)| {
                let holds_values = match value {
                    Value::Array(items) => !items.is_empty(),
                    Value::Object(members) => !members.is_empty(),
                    _ => false,
                };
                key != "tool_calls" && holds_values
            })
        });
    // The content of a failed call's result repeats its error.
    let hides_error = text("error").is_some_and(|error| {
        let content = content.as_ref().and_then(Value::as_str);
        !content.is_some_and(|content| content.contains(error))
    });
    if calls.iter().any(lacks_arguments)
        || is_planner && (is_empty || hides_structure)
        || holds_no_calls && !calls.is_empty()
        || hides_error
    {
        containment.unusable_content();
    }
    let mut native_id = match value.get("step_index") {
        Some(Value::Number(step)) => Some(step.to_string()),
        step => stated_text(step),
    };
    containment.record_id(&mut native_id);
    let attestation = containment.metadata(value, &[], &["model"], &[]);
    let contribution_strings = calls
        .iter()
        .flat_map(|call| {
            let arguments = call.arguments.iter().flat_map(collect_string_values);
            call.name.iter().cloned().chain(arguments)
        })
        .collect();

    AntigravityRecord {
        is_object: value.is_object(),
        attestation,
        source_sequence,
        native_id,
        step: None,
        contained: containment.code(),
        session_id: session_id.clone(),
        timestamp: text("created_at").map(ToOwned::to_owned),
        discriminator: discriminator.map(ToOwned::to_owned),
        content,
        calls,
        result_tool: None,
        failed: match text("status").filter(|_| is_result) {
            Some("DONE") => Some(false),
            Some("ERROR" | "INVALID") => Some(true),
            // `RUNNING` in the background, `CANCELED`, or one not known.
            _ => None,
        },
        exit_code,
        contribution_strings,
        injected: (discriminator == Some("USER_INPUT") && text("source") != Some("USER_EXPLICIT"))
            .then_some(InjectedText::Marked),
    }
}

impl AntigravityRecord {
    pub(crate) fn accounting_kind(&self) -> RecordKind {
        match self.discriminator.as_deref() {
            Some("USER_INPUT") => RecordKind::UserMessage,
            Some("GENERIC") => RecordKind::ToolResult,
            Some("PLANNER_RESPONSE") if self.calls.is_empty() => RecordKind::AssistantMessage,
            _ if !self.calls.is_empty() => RecordKind::ToolCall,
            _ => RecordKind::Other,
        }
    }

    /// One name per tool call of this step, in source order.
    pub(crate) fn accounting_tool_names(&self) -> Vec<Option<&str>> {
        self.calls.iter().map(|call| call.name.as_deref()).collect()
    }
}
