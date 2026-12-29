//! Main-agent observations from Copilot CLI's session-state event stream.
//! A session header owns the file; event parent IDs order the native stream,
//! but tool requests and completions associate by `toolCallId`, not `parentId`.

use std::collections::{BTreeSet, HashMap, HashSet};

use serde_json::Value;
use telltale_schema::clients::NativeSource;
use telltale_schema::observation::{
    CanonicalFieldCategory, CanonicalObservationV2, CapabilityAvailability, CapabilityContext,
    CapabilityId, CorrelationId, CorrelationIds, FactMetadata, FactProvenance, Fidelity,
    IngestionMode, JsonValue, LOCAL_MAX_STRING_BYTES, MessageObservation, MessageRole,
    ObservationBody, ObservationBuilder, ObservationError, ObservationStage, ObservedAt,
    SemanticFacet, Sensitivity, SourceProvenance, SourceTimestamp, ToolObservation, ToolStatus,
};
use telltale_schema::record::RecordKind;

use crate::acquisition::containment::{UNBOUNDED_VALUE, UNREADABLE_RECORD, reported_code};
use crate::acquisition::transcript::InjectedText;
use crate::acquisition::{
    AccountingBuilder, AcquisitionError, CanonicalCollector, Containment, QuarantinedUnit,
    Retention, SessionMetadata, SourceRoom, account_activity, largest_within, stated_session,
};
use crate::tool_operation::{
    ResultText, ValueBound, ValueBounds, build_fitted, declare, replaced_arguments,
    with_source_arguments, with_source_result,
};

use super::tools::TOOLS;

#[cfg(test)]
mod tests;

/// A `user.message` autopilot sent to continue by itself. One another agent
/// wrote, or with a `source` tag, is quarantined and never a message.
pub(crate) fn injected(event: &Value) -> Option<InjectedText> {
    (text(event, "type") == Some("user.message")
        && event["data"]["isAutopilotContinuation"].as_bool() == Some(true))
    .then_some(InjectedText::Marked)
}

/// The observations of a session, its accounting and the events left out.
type Projection = (
    Vec<CanonicalObservationV2>,
    (AccountingBuilder, Vec<QuarantinedUnit>),
);

pub(crate) fn project(
    events: &[Value],
    undecoded: &BTreeSet<usize>,
    observed_at: &ObservedAt,
    room: impl Into<SourceRoom>,
) -> Result<Projection, AcquisitionError> {
    CanonicalCollector::retain_source(room, false, |observations| {
        project_into(observations, events, undecoded, observed_at)
    })
}

fn project_into(
    observations: &mut CanonicalCollector,
    events: &[Value],
    undecoded: &BTreeSet<usize>,
    observed_at: &ObservedAt,
) -> Result<(AccountingBuilder, Vec<QuarantinedUnit>), AcquisitionError> {
    let mut accounting = AccountingBuilder::default();
    let mut left_out = Vec::new();
    let quarantined = &mut left_out;
    // Nothing is written yet, or no more than a part of the first line.
    let Some(header) = events.first() else {
        return Ok((accounting, left_out));
    };
    if text(header, "type") != Some("session.start")
        || header["data"]["version"].as_u64() != Some(1)
    {
        return Err(AcquisitionError::UnsupportedSourceSchema);
    }
    let mut owner = Containment::default();
    let session = owner
        .session(header["data"].get("sessionId"))?
        .ok_or(AcquisitionError::InvalidAttestation)?;
    let session = CorrelationId::source_reported(session)
        .map_err(|_| AcquisitionError::InvalidAttestation)?;
    // Check ownership before interpreting any evidence from the file.
    for event in &events[1..] {
        if text(event, "type") == Some("session.start")
            || owner.code().is_none()
                && stated_session(&event["data"]["sessionId"])
                    .is_some_and(|(id, usable)| usable && id != session.value())
        {
            return Err(AcquisitionError::ConflictingSessionOwnership);
        }
    }

    let mut calls = HashMap::new();
    let mut event_ids = HashSet::new();
    for (index, event) in events.iter().enumerate() {
        let data = &event["data"];
        let mut containment = Containment::default();
        let stated_kind = text(event, "type")
            .filter(|kind| !kind.trim().is_empty() && kind.len() <= LOCAL_MAX_STRING_BYTES);
        // What a tool returned holds no call. Any other call is one, whatever the
        // event says it is.
        let returned = data["success"].is_boolean() || data.get("result").is_some();
        let is_result = stated_kind == Some("tool.execution_complete") || returned;
        let has_requests = stated_kind != Some("assistant.message")
            && data["toolRequests"]
                .as_array()
                .is_some_and(|requests| requests.iter().any(Value::is_object));
        let holds_calls = has_requests && !is_result;
        // A result that holds calls, or whose event has no type of Copilot's form, is
        // listed. Copilot writes other events with these fields, and their types have
        // a dot.
        let has_type = stated_kind.is_some_and(|kind| kind.contains('.'));
        let unnamed_result = returned
            && stated_kind != Some("tool.execution_complete")
            && (has_requests || !has_type && data["toolCallId"].is_string());
        // The user's own text stays one.
        let is_message =
            holds_calls && !(stated_kind == Some("user.message") && data["content"].is_string());
        let kind = if is_message {
            "assistant.message"
        } else {
            stated_kind.unwrap_or_default()
        };
        // An agent that cannot be one names no other than this session's.
        let child_agent = stated_session(&event["agentId"]).is_some_and(|(_, usable)| usable);
        if holds_calls || unnamed_result || !child_agent && !event["agentId"].is_null() {
            containment.unusable_content();
        }
        // A kickoff by another agent (including a session without an
        // envelope agent ID) and source-tagged injections use the user role.
        let non_user_origin = kind == "user.message"
            && (data
                .get("agentAuthored")
                .is_some_and(|flag| flag.as_bool() != Some(false))
                || data.get("source").is_some_and(|source| !source.is_null()));
        let mut kinds = vec![if child_agent || non_user_origin {
            RecordKind::Other
        } else {
            record_kind(kind)
        }];
        // An event that states no usable session is one of this file's, as the
        // others are. Where the file names none, one that an event states counts.
        let stated =
            stated_session(&data["sessionId"]).filter(|(id, _)| index > 0 && id != session.value());
        let foreign = stated
            .as_ref()
            .and_then(|(id, usable)| usable.then_some(id));
        if stated.is_some() || owner.code().is_some() {
            containment.unusable_session();
        }
        let foreign = foreign
            .map(CorrelationId::source_reported)
            .transpose()
            .map_err(|_| AcquisitionError::InvalidAttestation)?;
        let session = foreign.as_ref().unwrap_or(&session);
        // An event without an ID of its own is known by its place.
        // Every observation of the event holds it, so one longer than any is none.
        let id = text(event, "id").filter(|id| {
            id.len() <= LOCAL_MAX_STRING_BYTES && CorrelationId::source_reported(id).is_ok()
        });
        let is_bookkeeping_event = is_bookkeeping(kind) || is_hook_record(kind, data);
        let id = id.filter(|id| is_bookkeeping_event || event_ids.insert(*id));
        let mut unit = Unit {
            observed_at,
            session,
            sequence: index as u64,
            id,
            timestamp: text(event, "timestamp"),
            quarantined,
        };
        let metadata = match kind {
            "session.start" | "session.resume" if !child_agent => {
                containment.metadata(data, &[], &["selectedModel"], &[])
            }
            _ => Ok(SessionMetadata::default()),
        };
        let requests = if (kind == "assistant.message" || holds_calls) && !child_agent {
            data["toolRequests"].as_array()
        } else {
            None
        };
        // Like other record sources, an event holding several requests counts
        // once as a tool-call record, and each request counts as a call.
        let tool_calls = requests.map_or(0, Vec::len) as u64;
        if tool_calls > 0 {
            kinds.push(RecordKind::ToolCall);
        }
        accounting.record(Some(session.value()), &metadata, &kinds, tool_calls)?;

        // Bookkeeping can be large, and can contain prompts or tool declarations.
        // It is counted but never interpreted as user, assistant, or tool evidence.
        if is_bookkeeping_event {
            if let Some(code) = containment.code() {
                unit.quarantine(code, None);
            }
            continue;
        }
        if undecoded.contains(&index) {
            unit.quarantine(UNREADABLE_RECORD, None);
            continue;
        }
        if id.is_none() || !data.is_object() {
            unit.quarantine("invalid_copilot_event", None);
        }
        if !data.is_object() {
            continue;
        }
        // Child prompts are authored by the delegating agent and are not user
        // intent. Do not combine their tool IDs or evidence with the main agent.
        if child_agent {
            unit.quarantine("unsupported_copilot_subagent_event", None);
            continue;
        }
        if non_user_origin {
            unit.quarantine("unsupported_copilot_user_origin", None);
            if !holds_calls {
                continue;
            }
        }
        if let Some(code) = containment.code() {
            unit.quarantine(code, None);
        }
        match kind {
            "user.message" | "assistant.message" => {
                let role = if kind == "user.message" {
                    MessageRole::User
                } else {
                    MessageRole::Assistant
                };
                // What Copilot writes for something else is no message.
                let is_other = non_user_origin || stated_kind.is_some_and(is_bookkeeping);
                match text(data, "content") {
                    _ if is_other => {}
                    Some("") if role == MessageRole::Assistant && requests.is_some() => {}
                    Some(content) => unit.retain(unit.message(role, content), observations),
                    None => unit.quarantine("invalid_copilot_message", None),
                }
                if kind == "assistant.message"
                    && data
                        .get("toolRequests")
                        .is_some_and(|value| !value.is_null())
                    && requests.is_none()
                {
                    unit.quarantine("invalid_copilot_tool_request", None);
                }
                for (index, request) in requests.into_iter().flatten().enumerate() {
                    let (mut containment, mut names) = <(Containment, Containment)>::default();
                    let mut usable = text(request, "toolCallId").map(ToOwned::to_owned);
                    containment.call_id(&mut usable);
                    // A request without a usable ID is evaluated, and no result
                    // is joined to it.
                    let call_id = text(request, "toolCallId").filter(|_| usable.is_some());
                    // Never join a result to either of two requests with the same ID.
                    let repeats = call_id.is_some_and(|id| {
                        let known = calls.insert((session.value().to_owned(), id), None);
                        known.is_some()
                    });
                    if repeats {
                        unit.quarantine("duplicate_copilot_tool_call", None);
                    }
                    let call_id = call_id.filter(|_| !repeats);
                    let Some((call, whole)) = Call::from_request(request) else {
                        unit.quarantine("invalid_copilot_tool_request", None);
                        continue;
                    };
                    if !whole {
                        unit.quarantine("invalid_copilot_tool_request", None);
                    }
                    containment.tool_name(&mut text(request, "name").map(ToOwned::to_owned));
                    let mut arguments = request
                        .get("arguments")
                        .filter(|value| !value.is_null())
                        .cloned();
                    names.names(&mut arguments);
                    // A Copilot request without a usable ID or name was always
                    // listed as an invalid one.
                    let request_code = containment.code().map(|code| match code {
                        UNBOUNDED_VALUE => code,
                        _ => "invalid_copilot_tool_request",
                    });
                    if let Some(code) = names.code().or(request_code) {
                        unit.quarantine(code, None);
                    }
                    let arguments = arguments.as_ref();
                    let projection = largest(observations, |retention| {
                        unit.request(call_id, &call, arguments, index as u32 + 1, retention)
                    });
                    if let Ok(observation) = &projection {
                        let ObservationBody::Tool(tool) = observation.body() else {
                            unreachable!("a tool request has a tool body");
                        };
                        let replaced = !tool.bounded_values().is_empty();
                        // Unlike displayed text, contributions come only from
                        // the canonical call's admitted operands.
                        let operands: Vec<_> = tool
                            .operation()
                            .into_iter()
                            .flat_map(|operation| {
                                operation
                                    .commands()
                                    .iter()
                                    .chain(operation.read_paths())
                                    .chain(operation.written_paths())
                                    .chain(operation.urls())
                                    .cloned()
                            })
                            .collect();
                        let timestamp = observation.occurred_at().map(SourceTimestamp::as_str);
                        account_activity(
                            &mut accounting,
                            replaced,
                            Some(session.value()),
                            RecordKind::ToolCall,
                            &[tool.name()],
                            timestamp,
                            &operands,
                        )?;
                        if let Some(call_id) = call_id {
                            calls.insert((session.value().to_owned(), call_id), Some(call));
                        }
                    }
                    unit.retain(projection, observations);
                }
            }
            "tool.execution_start" => {
                let pending = text(data, "toolCallId")
                    .and_then(|id| calls.get_mut(&(session.value().to_owned(), id)));
                match pending {
                    Some(Some(call))
                        if call.reported_name.is_none()
                            || text(data, "toolName") == call.reported_name => {}
                    Some(slot) => {
                        *slot = None;
                        unit.quarantine("unlinked_copilot_tool_start", None);
                    }
                    None => unit.quarantine("unlinked_copilot_tool_start", None),
                }
                // A denied call also has a start event. It is neither a
                // second request nor evidence of execution.
            }
            "tool.execution_complete" => {
                let joined = text(data, "toolCallId").and_then(|id| {
                    let call = calls.get_mut(&(session.value().to_owned(), id))?.take();
                    call.map(|call| (id, call))
                });
                match joined {
                    Some((id, call)) => match data["success"].as_bool() {
                        Some(success) => {
                            if let Some(result) =
                                data.get("result").filter(|value| !value.is_null())
                                && !result["content"].is_string()
                            {
                                unit.quarantine("unsupported_copilot_result_content", None);
                            }
                            let result = largest(observations, |retention| {
                                unit.result(id, &call, data, success, retention)
                            });
                            unit.retain(result, observations);
                        }
                        None => unit.quarantine("invalid_copilot_tool_result", None),
                    },
                    None => unit.quarantine("unlinked_copilot_tool_result", None),
                }
            }
            _ => unit.quarantine("unknown_discriminator", None),
        }
    }
    Ok((accounting, left_out))
}

/// One observation with as much of its call's values as `observations` has room
/// for.
fn largest(
    observations: &CanonicalCollector,
    build: impl Fn(Retention) -> Result<CanonicalObservationV2, ObservationError>,
) -> Result<CanonicalObservationV2, ObservationError> {
    let mut kept = largest_within(observations.room(), |unit| {
        unit.push(build(unit.retention())?)
    })?;
    Ok(kept.remove(0))
}

fn record_kind(kind: &str) -> RecordKind {
    match kind {
        "session.start" | "session.resume" => RecordKind::SessionMeta,
        "user.message" => RecordKind::UserMessage,
        "assistant.message" => RecordKind::AssistantMessage,
        "tool.execution_complete" => RecordKind::ToolResult,
        _ => RecordKind::Other,
    }
}

fn is_bookkeeping(kind: &str) -> bool {
    matches!(
        kind,
        "session.start"
            | "session.resume"
            | "session.shutdown"
            | "session.context_changed"
            | "session.model_change"
            | "session.usage_record"
            | "session.usage_checkpoint"
            | "session.tool_baseline"
            | "instruction.update"
            | "system.message"
            | "assistant.turn_start"
            | "assistant.turn_end"
            | "subagent.started"
            | "subagent.configured"
            | "subagent.selected"
            | "subagent.completed"
    )
}

/// What Copilot notes of a hook it ran, in the shape of its bundled schema. The
/// input and output are the hook's: they can repeat a call or its result, which
/// have events of their own, so nothing of them is read.
fn is_hook_record(kind: &str, data: &Value) -> bool {
    let Some(data) = data.as_object() else {
        return false;
    };
    let is_text = |value: Option<&Value>| {
        value
            .and_then(Value::as_str)
            .is_some_and(|text| text.len() <= LOCAL_MAX_STRING_BYTES)
    };
    let of_shape = |more: &[&str]| {
        let known = ["hookInvocationId", "hookType", "parentToolCallId"];
        data.keys()
            .all(|key| known.contains(&key.as_str()) || more.contains(&key.as_str()))
            && known[..2].iter().all(|key| is_text(data.get(*key)))
            && (!data.contains_key(known[2]) || is_text(data.get(known[2])))
    };
    match kind {
        "hook.start" => of_shape(&["input"]),
        "hook.end" => {
            of_shape(&["output", "success", "error"])
                && data.get("success").is_some_and(Value::is_boolean)
                && data.get("error").is_none_or(|error| {
                    error.as_object().is_some_and(|error| {
                        error.get("message").is_some_and(Value::is_string)
                            && error.iter().all(|(key, value)| {
                                ["message", "stack", "source"].contains(&key.as_str())
                                    && value.is_string()
                            })
                    })
                })
        }
        _ => false,
    }
}

fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key)?.as_str()
}

/// A tool request. One without a usable name has neither.
struct Call<'a> {
    reported_name: Option<&'a str>,
    name: Option<String>,
}

impl<'a> Call<'a> {
    /// The call, unless its arguments cannot be read or it states nothing, and
    /// whether every other field of it can.
    fn from_request(value: &'a Value) -> Option<(Self, bool)> {
        let mut usable = text(value, "name").map(ToOwned::to_owned);
        Containment::default().tool_name(&mut usable);
        let reported_name = text(value, "name").filter(|_| usable.is_some());
        let known_type = value
            .get("type")
            .is_none_or(|kind| matches!(kind.as_str(), Some("function" | "custom")));
        if reported_name.is_none() && value["arguments"].is_null()
            || !matches!(
                value["arguments"],
                Value::Null | Value::Object(_) | Value::String(_)
            )
        {
            return None;
        }
        let mcp = |key| text(value, key).filter(|name: &&str| !name.trim().is_empty());
        let is_mcp = ["mcpServerName", "mcpToolName"]
            .iter()
            .any(|key| value.get(*key).is_some());
        let mut mcp_name = mcp("mcpServerName")
            .zip(mcp("mcpToolName"))
            .map(|(server, tool)| format!("mcp__{server}__{tool}"));
        Containment::default().optional_tool_name(&mut mcp_name);
        let whole = known_type && (mcp_name.is_some() || !is_mcp);
        let call = Self {
            reported_name,
            name: mcp_name.or(usable),
        };
        Some((call, whole))
    }

    fn tool(&self) -> Result<ToolObservation, ObservationError> {
        match &self.name {
            Some(name) => ToolObservation::new().with_name(name),
            None => Ok(ToolObservation::new()),
        }
    }

    fn name_metadata(&self) -> Result<FactMetadata, ObservationError> {
        if self.name.as_deref() == self.reported_name {
            FactMetadata::reported()
        } else {
            FactMetadata::parsed()
        }
    }
}

struct Unit<'a> {
    observed_at: &'a ObservedAt,
    session: &'a CorrelationId,
    sequence: u64,
    /// `None` when it has none of its own.
    id: Option<&'a str>,
    timestamp: Option<&'a str>,
    quarantined: &'a mut Vec<QuarantinedUnit>,
}

impl Unit<'_> {
    fn builder(
        &self,
        body: ObservationBody,
        stage: ObservationStage,
        child: u32,
    ) -> Result<ObservationBuilder, ObservationError> {
        let source = SourceProvenance::new(
            IngestionMode::SessionStore,
            NativeSource::COPILOT_SESSION_EVENTS.adapter_type(),
            NativeSource::COPILOT_SESSION_EVENTS.source_id(),
            Fidelity::PartialStructured,
        )?
        .with_source_sequence(self.sequence);
        let source = match self.id {
            Some(id) => source.with_native_id(id)?,
            None => source.with_identity_source_sequence(self.session.value(), self.sequence)?,
        };
        let mut builder =
            CanonicalObservationV2::builder(body, stage, self.observed_at.clone(), source)
                .session_id(self.session.clone())
                .sequence(self.sequence)
                .child_ordinal(child)
                .capability_context(
                    CapabilityContext::new()
                        .with_override(CapabilityId::ToolCall, CapabilityAvailability::Supported)
                        .with_override(CapabilityId::UserContext, CapabilityAvailability::Supported)
                        .with_override(
                            CapabilityId::ToolExecution,
                            CapabilityAvailability::Unknown,
                        ),
                );
        if let Some(timestamp) = self
            .timestamp
            .and_then(|value| SourceTimestamp::new(value).ok())
        {
            builder = builder.occurred_at(timestamp);
        }
        Ok(builder)
    }

    fn message(
        &self,
        role: MessageRole,
        content: &str,
    ) -> Result<CanonicalObservationV2, ObservationError> {
        let content = JsonValue::try_from_source_message_text(content)
            .map_err(|error| error.with_bound_category(CanonicalFieldCategory::MessageContent))?;
        self.builder(
            ObservationBody::Message(MessageObservation::new(role).with_content(content)),
            ObservationStage::MessageObserved,
            0,
        )?
        .fact_metadata("message.role", FactMetadata::reported()?)
        .fact_metadata("message.content", FactMetadata::reported()?)
        .build()
    }

    fn request(
        &self,
        id: Option<&str>,
        call: &Call<'_>,
        arguments: Option<&Value>,
        child: u32,
        retention: Retention,
    ) -> Result<CanonicalObservationV2, ObservationError> {
        let correlation = id
            .map(CorrelationId::source_reported)
            .transpose()?
            .map(|id| CorrelationIds::new().with_call_id(id));
        build_fitted(ValueBounds::Replace, retention, ValueBound::of, |bounds| {
            let mut tool = call.tool()?;
            if let Some(arguments) = arguments {
                let name = call.name.as_deref();
                tool = with_source_arguments(TOOLS, None, name, tool, arguments, bounds)?;
            }
            let tool = declare(TOOLS, tool);
            let operation = tool.operation();
            let command = operation.and_then(|op| op.commands().first()).cloned();
            // The arguments of a tool that no table lists are not known, so a command
            // is taken by the keys that shell tools take it under.
            let stated = arguments.filter(|_| operation.is_none());
            let command = command.or_else(|| {
                let replaced = replaced_arguments(&tool, &["command", "cmd"]);
                ["command", "cmd"]
                    .into_iter()
                    .filter(|key| !replaced.contains(key))
                    .find_map(|key| text(stated?, key))
                    .map(ToOwned::to_owned)
            });
            let resource = operation
                .and_then(|op| {
                    op.read_paths()
                        .first()
                        .or_else(|| op.written_paths().first())
                })
                .cloned();
            let mut builder = self.builder(
                ObservationBody::Tool(tool),
                ObservationStage::ToolRequested,
                child,
            )?;
            if let Some(correlation) = &correlation {
                builder = builder.correlation(correlation.clone());
            }
            if call.name.is_some() {
                builder = builder.fact_metadata("tool.name", call.name_metadata()?);
            }
            if arguments.is_some() {
                builder = builder.fact_metadata("tool.arguments", FactMetadata::reported()?);
            }
            for (path, value) in [("command.text", command), ("resource.path", resource)] {
                if let Some(value) = value {
                    builder = builder
                        .facet(path, SemanticFacet::new(JsonValue::string(value)))?
                        .fact_metadata(path, FactMetadata::parsed()?);
                }
            }
            builder.build()
        })
    }

    fn result(
        &self,
        id: &str,
        call: &Call<'_>,
        data: &Value,
        success: bool,
        retention: Retention,
    ) -> Result<CanonicalObservationV2, ObservationError> {
        let correlation = CorrelationIds::new().with_call_id(CorrelationId::source_reported(id)?);
        // A failed call's text is its error's message: `result` holds the text
        // of a call that succeeded.
        let result = data["result"]
            .get("content")
            .filter(|content| content.is_string())
            .or_else(|| {
                data["error"]
                    .get("message")
                    .filter(|message| !success && message.is_string())
            });
        let status = if success {
            ToolStatus::Succeeded
        } else if text(&data["error"], "code") == Some("denied") {
            ToolStatus::Denied
        } else {
            ToolStatus::Failed
        };
        build_fitted(ValueBounds::Replace, retention, ValueBound::of, |bounds| {
            let mut tool = call
                .tool()?
                .with_is_error(!success)
                .with_reported_status(status);
            if let Some(result) = result {
                tool = with_source_result(tool, result, ResultText::Direct, bounds)?;
            }
            let mut builder = self
                .builder(
                    ObservationBody::Tool(tool),
                    ObservationStage::ToolResultReturned,
                    0,
                )?
                .correlation(correlation.clone())
                .fact_metadata("tool.is_error", FactMetadata::parsed()?)
                .fact_metadata("tool.reported_status", FactMetadata::parsed()?);
            if call.name.is_some() {
                builder = builder.fact_metadata(
                    "tool.name",
                    FactMetadata::new(FactProvenance::Derived, Sensitivity::Normal)?,
                );
            }
            if result.is_some() {
                builder = builder.fact_metadata("tool.result", FactMetadata::reported()?);
            }
            builder.build()
        })
    }

    fn retain(
        &mut self,
        projection: Result<CanonicalObservationV2, ObservationError>,
        observations: &mut CanonicalCollector,
    ) {
        if let Err(error) = projection.and_then(|observation| observations.push(observation)) {
            self.quarantine(error.code(), error.bound_context());
        }
    }

    fn quarantine(
        &mut self,
        code: &'static str,
        bound: Option<telltale_schema::observation::CanonicalBoundContext>,
    ) {
        // An event is listed once.
        if let Some(unit) = self.quarantined.last_mut()
            && unit.source_sequence == self.sequence
        {
            if reported_code(unit.code, code) != unit.code {
                (unit.code, unit.bound) = (code, bound);
            }
            return;
        }
        self.quarantined.push(QuarantinedUnit {
            session_id: Some(self.session.value().to_owned()),
            native_id: self
                .id
                .and_then(|id| CorrelationId::source_reported(id).ok())
                .map(|id| id.value().to_owned())
                .unwrap_or_default(),
            source_sequence: self.sequence,
            code,
            bound,
        });
    }
}
