//! Main-agent observations from Copilot CLI's session-state event stream.
//! A session header owns the file; event parent IDs order the native stream,
//! but tool requests and completions associate by `toolCallId`, not `parentId`.

use std::collections::{HashMap, HashSet};

use serde_json::Value;
use telltale_schema::clients::NativeSource;
use telltale_schema::observation::{
    CanonicalFieldCategory, CanonicalObservationV2, CapabilityAvailability, CapabilityContext,
    CapabilityId, CorrelationId, CorrelationIds, FactMetadata, FactProvenance, Fidelity,
    IngestionMode, JsonValue, MessageObservation, MessageRole, ObservationBody, ObservationBuilder,
    ObservationError, ObservationStage, ObservedAt, SemanticFacet, Sensitivity, SourceProvenance,
    SourceTimestamp, ToolObservation, ToolStatus,
};
use telltale_schema::record::RecordKind;

use crate::acquisition::transcript::InjectedText;
use crate::acquisition::{
    AccountingBuilder, AcquisitionError, CanonicalCollector, QuarantinedUnit, Retention,
    SessionMetadata, SourceRoom, account_activity, largest_within, session_identity,
};
use crate::tool_operation::{
    ResultText, ValueBound, ValueBounds, build_fitted, declare, with_source_arguments,
    with_source_result,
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
    observed_at: &ObservedAt,
    room: impl Into<SourceRoom>,
) -> Result<Projection, AcquisitionError> {
    CanonicalCollector::retain_source(room, false, |observations| {
        project_into(observations, events, observed_at)
    })
}

fn project_into(
    observations: &mut CanonicalCollector,
    events: &[Value],
    observed_at: &ObservedAt,
) -> Result<(AccountingBuilder, Vec<QuarantinedUnit>), AcquisitionError> {
    let mut accounting = AccountingBuilder::default();
    let mut left_out = Vec::new();
    let quarantined = &mut left_out;
    let header = events
        .first()
        .ok_or(AcquisitionError::UnsupportedSourceSchema)?;
    if text(header, "type") != Some("session.start")
        || header["data"]["version"].as_u64() != Some(1)
    {
        return Err(AcquisitionError::UnsupportedSourceSchema);
    }
    let session = session_identity(header["data"].get("sessionId"))?
        .ok_or(AcquisitionError::InvalidAttestation)?;
    let session = CorrelationId::source_reported(session)
        .map_err(|_| AcquisitionError::InvalidAttestation)?;
    // Check ownership before interpreting any evidence from the file.
    for event in &events[1..] {
        if text(event, "type") == Some("session.start")
            || session_identity(event["data"].get("sessionId"))?
                .is_some_and(|id| id != session.value())
        {
            return Err(AcquisitionError::ConflictingSessionOwnership);
        }
    }

    let mut calls = HashMap::new();
    let mut event_ids = HashSet::new();
    for (index, event) in events.iter().enumerate() {
        let data = &event["data"];
        let kind = text(event, "type").unwrap_or_default();
        let id = text(event, "id").unwrap_or_default();
        let child_agent = event.get("agentId").is_some_and(|id| !id.is_null());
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
        let mut unit = Unit {
            observed_at,
            session: &session,
            sequence: index as u64,
            id,
            timestamp: text(event, "timestamp"),
            quarantined,
        };
        let metadata = match kind {
            "session.start" | "session.resume" if !child_agent => {
                SessionMetadata::from_fields(data, &[], &["selectedModel"], &[])
            }
            _ => Ok(SessionMetadata::default()),
        };
        let requests = if kind == "assistant.message" && !child_agent {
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
        if is_bookkeeping(kind) {
            continue;
        }
        if CorrelationId::source_reported(id).is_err() || !event_ids.insert(id) || !data.is_object()
        {
            unit.quarantine("invalid_copilot_event", None);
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
            continue;
        }
        match kind {
            "user.message" | "assistant.message" => {
                let role = if kind == "user.message" {
                    MessageRole::User
                } else {
                    MessageRole::Assistant
                };
                match text(data, "content") {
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
                    let Some(call_id) = text(request, "toolCallId") else {
                        unit.quarantine("invalid_copilot_tool_request", None);
                        continue;
                    };
                    // Never join a result to either of two requests with the same ID.
                    if calls.insert(call_id, None).is_some() {
                        unit.quarantine("duplicate_copilot_tool_call", None);
                        continue;
                    }
                    let Some(call) = Call::from_request(request) else {
                        unit.quarantine("invalid_copilot_tool_request", None);
                        continue;
                    };
                    let arguments = request.get("arguments").filter(|value| !value.is_null());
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
                        calls.insert(call_id, Some(call));
                    }
                    unit.retain(projection, observations);
                }
            }
            "tool.execution_start" => {
                let pending = text(data, "toolCallId").and_then(|id| calls.get_mut(id));
                match pending {
                    Some(Some(call)) if text(data, "toolName") == Some(call.reported_name) => {}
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
                let joined = text(data, "toolCallId")
                    .and_then(|id| calls.get_mut(id)?.take().map(|call| (id, call)));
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

fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key)?.as_str()
}

struct Call<'a> {
    reported_name: &'a str,
    name: String,
}

impl<'a> Call<'a> {
    fn from_request(value: &'a Value) -> Option<Self> {
        let reported_name = text(value, "name")?;
        if reported_name.trim().is_empty()
            || value
                .get("type")
                .is_some_and(|kind| !matches!(kind.as_str(), Some("function" | "custom")))
            || !matches!(
                value["arguments"],
                Value::Null | Value::Object(_) | Value::String(_)
            )
        {
            return None;
        }
        let name = match (value.get("mcpServerName"), value.get("mcpToolName")) {
            (None, None) => reported_name.to_owned(),
            (Some(server), Some(tool)) => {
                let (server, tool) = (server.as_str()?, tool.as_str()?);
                if server.trim().is_empty() || tool.trim().is_empty() {
                    return None;
                }
                format!("mcp__{server}__{tool}")
            }
            _ => return None,
        };
        Some(Self {
            reported_name,
            name,
        })
    }

    fn name_metadata(&self) -> Result<FactMetadata, ObservationError> {
        if self.name == self.reported_name {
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
    id: &'a str,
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
        .with_source_sequence(self.sequence)
        .with_native_id(self.id)?;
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
        id: &str,
        call: &Call<'_>,
        arguments: Option<&Value>,
        child: u32,
        retention: Retention,
    ) -> Result<CanonicalObservationV2, ObservationError> {
        let correlation = CorrelationIds::new().with_call_id(CorrelationId::source_reported(id)?);
        build_fitted(ValueBounds::Replace, retention, ValueBound::of, |bounds| {
            let mut tool = ToolObservation::new().with_name(&call.name)?;
            if let Some(arguments) = arguments {
                tool =
                    with_source_arguments(TOOLS, None, Some(&call.name), tool, arguments, bounds)?;
            }
            let tool = declare(TOOLS, tool);
            let operation = tool.operation();
            let command = operation.and_then(|op| op.commands().first()).cloned();
            let resource = operation
                .and_then(|op| {
                    op.read_paths()
                        .first()
                        .or_else(|| op.written_paths().first())
                })
                .cloned();
            let mut builder = self
                .builder(
                    ObservationBody::Tool(tool),
                    ObservationStage::ToolRequested,
                    child,
                )?
                .correlation(correlation.clone())
                .fact_metadata("tool.name", call.name_metadata()?);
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
            let mut tool = ToolObservation::new()
                .with_name(&call.name)?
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
                .fact_metadata(
                    "tool.name",
                    FactMetadata::new(FactProvenance::Derived, Sensitivity::Normal)?,
                )
                .fact_metadata("tool.is_error", FactMetadata::parsed()?)
                .fact_metadata("tool.reported_status", FactMetadata::parsed()?);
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
        if self
            .quarantined
            .last()
            .is_some_and(|unit| unit.source_sequence == self.sequence)
        {
            return;
        }
        self.quarantined.push(QuarantinedUnit {
            session_id: Some(self.session.value().to_owned()),
            native_id: CorrelationId::source_reported(self.id)
                .map(|id| id.value().to_owned())
                .unwrap_or_default(),
            source_sequence: self.sequence,
            code,
            bound,
        });
    }
}
