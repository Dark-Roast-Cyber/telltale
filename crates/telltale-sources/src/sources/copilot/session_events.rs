//! Main-agent observations from Copilot CLI's session-state event stream.
//! A session header owns the file; event parent IDs order the native stream,
//! but tool requests and completions associate by `toolCallId`, not `parentId`.

use std::collections::{BTreeSet, HashMap, HashSet};

use serde_json::Value;
use telltale_schema::clients::NativeSource;
use telltale_schema::observation::{
    CanonicalFieldCategory, CanonicalObservationV2, CapabilityAvailability, CapabilityContext,
    CapabilityId, CorrelationId, CorrelationIds, FactMetadata, FactProvenance, Fidelity,
    IngestionMode, JsonValue, MessageObservation, MessageRole, ObservationBody, ObservationBuilder,
    ObservationError, ObservationStage, ObservedAt, SemanticFacet, Sensitivity, SourceProvenance,
    SourceScale, SourceTimestamp, ToolObservation, ToolStatus,
};
use telltale_schema::record::RecordKind;

use crate::acquisition::containment::{UNBOUNDED_VALUE, UNREADABLE_RECORD};
use crate::acquisition::transcript::InjectedText;
use crate::acquisition::{
    AccountingBuilder, AcquisitionError, CanonicalCollector, Containment, QuarantinedUnit,
    SessionMetadata, account_activity, map_observation_error, stated_session,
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

pub(crate) fn project(
    events: &[Value],
    undecoded: &BTreeSet<usize>,
    observed_at: &ObservedAt,
    scale: SourceScale,
    accounting: &mut AccountingBuilder,
    quarantined: &mut Vec<QuarantinedUnit>,
) -> Result<Vec<CanonicalObservationV2>, AcquisitionError> {
    let header = events
        .first()
        .ok_or(AcquisitionError::UnsupportedSourceSchema)?;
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
            || stated_session(&event["data"]["sessionId"])
                .is_some_and(|(id, usable)| usable && id != session.value())
        {
            return Err(AcquisitionError::ConflictingSessionOwnership);
        }
    }

    let mut observations = CanonicalCollector::scaled(scale);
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
        let mut containment = Containment::default();
        // An event that states another session, though not a usable one, has no
        // certain place in this one.
        let foreign = index > 0
            && stated_session(&data["sessionId"]).is_some_and(|(id, _)| id != session.value());
        if foreign || owner.code().is_some() {
            containment.unusable_session();
        }
        let metadata = match kind {
            "session.start" | "session.resume" if !child_agent => {
                containment.metadata(data, &[], &["selectedModel"], &[])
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
        if is_bookkeeping(kind) || foreign {
            if let Some(code) = containment.code() {
                unit.quarantine(code, None);
            }
            continue;
        }
        if undecoded.contains(&index) {
            unit.quarantine(UNREADABLE_RECORD, None);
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
                match text(data, "content") {
                    Some("") if role == MessageRole::Assistant && requests.is_some() => {}
                    Some(content) => unit.retain(unit.message(role, content), &mut observations)?,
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
                    if call_id.is_some_and(|id| calls.insert(id, None).is_some()) {
                        unit.quarantine("duplicate_copilot_tool_call", None);
                        continue;
                    }
                    let Some(call) = Call::from_request(request) else {
                        unit.quarantine("invalid_copilot_tool_request", None);
                        continue;
                    };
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
                    let projection =
                        unit.request(call_id, &call, arguments.as_ref(), index as u32 + 1);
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
                            accounting,
                            replaced,
                            Some(session.value()),
                            RecordKind::ToolCall,
                            &[tool.name()],
                            timestamp,
                            &operands,
                        )?;
                        if let Some(call_id) = call_id {
                            calls.insert(call_id, Some(call));
                        }
                    }
                    unit.retain(projection, &mut observations)?;
                }
            }
            "tool.execution_start" => {
                let pending = text(data, "toolCallId").and_then(|id| calls.get_mut(id));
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
                            unit.retain(unit.result(id, &call, data, success), &mut observations)?;
                        }
                        None => unit.quarantine("invalid_copilot_tool_result", None),
                    },
                    None => unit.quarantine("unlinked_copilot_tool_result", None),
                }
            }
            _ => unit.quarantine("unknown_discriminator", None),
        }
    }
    Ok(observations.finish())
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

/// A tool request. One without a usable name has neither.
struct Call<'a> {
    reported_name: Option<&'a str>,
    name: Option<String>,
}

impl<'a> Call<'a> {
    fn from_request(value: &'a Value) -> Option<Self> {
        let mut usable = text(value, "name").map(ToOwned::to_owned);
        Containment::default().tool_name(&mut usable);
        let reported_name = text(value, "name").filter(|_| usable.is_some());
        if reported_name.is_none() && value["arguments"].is_null()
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
            (None, None) => usable,
            (Some(server), Some(tool)) => {
                let (server, tool) = (server.as_str()?, tool.as_str()?);
                if server.trim().is_empty() || tool.trim().is_empty() {
                    return None;
                }
                Some(format!("mcp__{server}__{tool}"))
            }
            _ => return None,
        };
        Some(Self {
            reported_name,
            name,
        })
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
        id: Option<&str>,
        call: &Call<'_>,
        arguments: Option<&Value>,
        child: u32,
    ) -> Result<CanonicalObservationV2, ObservationError> {
        let correlation = id
            .map(CorrelationId::source_reported)
            .transpose()?
            .map(|id| CorrelationIds::new().with_call_id(id));
        build_fitted(ValueBounds::Replace, ValueBound::of, |bounds| {
            let mut tool = call.tool()?;
            if let Some(arguments) = arguments {
                let name = call.name.as_deref();
                tool = with_source_arguments(TOOLS, name, tool, arguments, bounds)?;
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
    ) -> Result<CanonicalObservationV2, ObservationError> {
        let correlation = CorrelationIds::new().with_call_id(CorrelationId::source_reported(id)?);
        let result = data["result"]
            .get("content")
            .filter(|content| content.is_string());
        let status = if success {
            ToolStatus::Succeeded
        } else if text(&data["error"], "code") == Some("denied") {
            ToolStatus::Denied
        } else {
            ToolStatus::Failed
        };
        build_fitted(ValueBounds::Replace, ValueBound::of, |bounds| {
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
    ) -> Result<(), AcquisitionError> {
        match projection {
            Ok(observation) => observations
                .push(observation)
                .map_err(map_observation_error),
            Err(error) => {
                self.quarantine(error.code(), error.bound_context());
                Ok(())
            }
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
