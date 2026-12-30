//! Maps native Antigravity steps to Canonical Observation v2. Reached only
//! through the acquisition router.

use serde_json::Value;
use telltale_schema::clients::NativeSource;
use telltale_schema::observation::{
    BoundedTarget, CanonicalFieldCategory, CanonicalObservationV2, CapabilityAvailability,
    CapabilityContext, CapabilityId, CorrelationId, FactMetadata, FactProvenance, Fidelity,
    IngestionMode, JsonValue, MessageObservation, MessageRole, ObservationBody, ObservationBuilder,
    ObservationStage, ObservedAt, SemanticFacet, Sensitivity, SourceProvenance, SourceTimestamp,
    ToolObservation,
};

use crate::acquisition::{
    CanonicalCollector, CanonicalError, Reading, RecordProjection, RecordProjector, SourceRoom,
    mapping,
};
use crate::tool_operation::{
    ValueBounds, build_fitted, declare_in, with_joined_result, with_source_arguments,
};

use super::native::{AntigravityCall, AntigravityRecord, METADATA_STEP_TYPES};
use super::tools::TOOLS;

pub(crate) struct AntigravityCanonicalOptions {
    pub(crate) identity: NativeSource,
    pub(crate) observed_at: ObservedAt,
    pub(crate) room: SourceRoom,
}

/// Map each step on its own. A step whose type this adapter does not know, or
/// whose own values exceed a canonical bound, is quarantined so one step cannot
/// blind the conversation; what of it maps by itself is kept.
pub(crate) fn project_antigravity_records(
    records: &[AntigravityRecord],
    options: &AntigravityCanonicalOptions,
) -> Result<RecordProjection, CanonicalError> {
    RecordProjector::project(options.room, quarantine_code, false, |projector| {
        for record in records {
            projector.record(record.source_sequence, |reading, unit| {
                let mut step = Step {
                    record,
                    options,
                    child_ordinal: 0,
                    observations: unit,
                };
                match reading {
                    Reading::Whole => step.project(),
                    Reading::Parts => step.project_parts(),
                }
            })?;
        }
        Ok(())
    })
}

fn quarantine_code(error: &CanonicalError) -> Option<&'static str> {
    match error {
        CanonicalError::Mapping { code, .. } if *code == "unknown_discriminator" => Some(code),
        CanonicalError::Observation(error) if error.code() == "unbounded_value" => {
            Some("unbounded_value")
        }
        _ => None,
    }
}

struct Step<'a> {
    record: &'a AntigravityRecord,
    options: &'a AntigravityCanonicalOptions,
    child_ordinal: u32,
    observations: &'a mut CanonicalCollector,
}

impl Step<'_> {
    fn project(&mut self) -> Result<(), CanonicalError> {
        if !self.record.is_object {
            return Err(mapping("invalid_entry", "Antigravity step is no object"));
        }
        match self.record.discriminator.as_deref() {
            Some("USER_INPUT") => match &self.record.content {
                Some(content) => {
                    self.emit_message(MessageRole::User, content)?;
                    self.emit_calls()
                }
                None => Err(mapping(
                    "invalid_message",
                    "Antigravity user input has no text",
                )),
            },
            Some("PLANNER_RESPONSE") => {
                if let Some(content) = &self.record.content {
                    self.emit_message(MessageRole::Assistant, content)?;
                }
                self.emit_calls()
            }
            Some("GENERIC") => {
                self.emit_result()?;
                self.emit_calls()
            }
            Some(kind) if METADATA_STEP_TYPES.contains(&kind) => self.emit_calls(),
            _ => Err(mapping(
                "unknown_discriminator",
                "Antigravity step type is not supported",
            )),
        }
    }

    /// The text, calls and result of a step that map by themselves. A step of
    /// another type can still hold calls.
    fn project_parts(&mut self) -> Result<(), CanonicalError> {
        let role = match self.record.discriminator.as_deref() {
            Some("USER_INPUT") => Some(MessageRole::User),
            Some("PLANNER_RESPONSE") => Some(MessageRole::Assistant),
            Some("GENERIC") => {
                let _ = self.emit_result();
                None
            }
            _ => None,
        };
        if let (Some(role), Some(content)) = (role, &self.record.content) {
            let _ = self.emit_message(role, content);
        }
        for call in &self.record.calls {
            let _ = self.emit_call(call);
        }
        Ok(())
    }

    fn emit_message(&mut self, role: MessageRole, content: &Value) -> Result<(), CanonicalError> {
        let content = JsonValue::try_from_source_message_content(content)
            .map_err(|error| error.with_bound_category(CanonicalFieldCategory::MessageContent))?;
        let body = MessageObservation::new(role).with_content(content);
        let mut builder = self.builder(
            ObservationBody::Message(body),
            ObservationStage::MessageObserved,
        )?;
        for path in ["message.role", "message.content"] {
            builder = builder.fact_metadata(path, FactMetadata::reported()?);
        }
        self.push(builder.build()?)
    }

    /// Only a planner step has any. Those of another are listed and read as well.
    fn emit_calls(&mut self) -> Result<(), CanonicalError> {
        let calls = &self.record.calls;
        calls.iter().try_for_each(|call| self.emit_call(call))
    }

    fn emit_call(&mut self, call: &AntigravityCall) -> Result<(), CanonicalError> {
        let name = call.name.as_deref();
        let retention = self.observations.retention();
        let observation = build_fitted(
            ValueBounds::Replace,
            retention,
            CanonicalError::value_bound,
            |bounds| {
                let mut body = ToolObservation::new();
                let mut paths = Vec::new();
                if let Some(name) = name {
                    body = body.with_name(name)?;
                    paths.push("tool.name");
                }
                if let Some(arguments) = &call.arguments {
                    body = with_source_arguments(TOOLS, None, name, body, arguments, bounds)?;
                    paths.push("tool.arguments");
                }
                if paths.is_empty() {
                    return Err(mapping(
                        "invalid_tool_request",
                        "Antigravity tool call has no name or arguments",
                    ));
                }
                let body = declare_in(TOOLS, body, None);
                // Facets are never built from an argument that was replaced. A tool that is
                // not built in, an MCP server's for one, has the common keys.
                let facets = [
                    ("command.text", ["CommandLine", "command", "cmd"]),
                    ("resource.path", ["Path", "file_path", "path"]),
                ]
                .into_iter()
                .filter_map(|(facet, keys)| {
                    let arguments = call.arguments.as_ref()?;
                    let text = keys.into_iter().find_map(|key| {
                        let is_whole = !body.bounded_member(BoundedTarget::Arguments, key);
                        arguments.get(key)?.as_str().filter(|_| is_whole)
                    })?;
                    Some((facet, text))
                })
                .collect::<Vec<_>>();
                let mut builder =
                    self.builder(ObservationBody::Tool(body), ObservationStage::ToolRequested)?;
                for path in paths {
                    builder = builder.fact_metadata(path, FactMetadata::reported()?);
                }
                for (facet, text) in facets {
                    builder = builder
                        .facet(facet, SemanticFacet::new(JsonValue::string(text)))?
                        .fact_metadata(facet, FactMetadata::parsed()?);
                }
                Ok(builder.build()?)
            },
        )?;
        self.push(observation)
    }

    fn emit_result(&mut self) -> Result<(), CanonicalError> {
        let record = self.record;
        let Some(content) = &record.content else {
            return Err(mapping(
                "invalid_tool_result",
                "Antigravity tool result has no text",
            ));
        };
        let retention = self.observations.retention();
        let observation = build_fitted(
            ValueBounds::Replace,
            retention,
            CanonicalError::value_bound,
            |bounds| {
                let body = with_joined_result(ToolObservation::new(), None, content, bounds)?;
                let mut body = body;
                let mut paths = vec![("tool.result", FactProvenance::Reported)];
                if let Some(name) = &record.result_tool {
                    body = body.with_name(name)?;
                    paths.push(("tool.name", FactProvenance::Derived));
                }
                if let Some(failed) = record.failed {
                    body = body.with_is_error(failed);
                    paths.push(("tool.is_error", FactProvenance::Parsed));
                }
                if let Some(exit_code) = record.exit_code {
                    body = body.with_exit_code(exit_code);
                    paths.push(("tool.exit_code", FactProvenance::Reported));
                }
                let mut builder = self.builder(
                    ObservationBody::Tool(body),
                    ObservationStage::ToolResultReturned,
                )?;
                for (path, provenance) in paths {
                    let metadata = FactMetadata::new(provenance, Sensitivity::Normal)?;
                    builder = builder.fact_metadata(path, metadata);
                }
                Ok(builder.build()?)
            },
        )?;
        self.push(observation)
    }

    fn push(&mut self, observation: CanonicalObservationV2) -> Result<(), CanonicalError> {
        self.observations.push(observation)?;
        self.child_ordinal += 1;
        Ok(())
    }

    fn builder(
        &self,
        body: ObservationBody,
        stage: ObservationStage,
    ) -> Result<ObservationBuilder, CanonicalError> {
        let Self {
            record, options, ..
        } = self;
        let mut source = SourceProvenance::new(
            IngestionMode::SessionStore,
            options.identity.adapter_type(),
            options.identity.source_id(),
            Fidelity::PartialStructured,
        )?
        .with_source_sequence(record.source_sequence);
        // A step number says which step of its conversation, and no other. The line of
        // a step without one is a coordinate of another kind, so that it is not
        // taken for the step of that number.
        let session_id = &record.session_id;
        source = match record.step {
            Some(step) => source.with_identity_position(session_id, step)?,
            None => source
                .with_identity_offset(session_id, format!("line:{}", record.source_sequence))?,
        };
        let mut builder =
            CanonicalObservationV2::builder(body, stage, options.observed_at.clone(), source)
                .sequence(record.source_sequence)
                .capability_context(capabilities())
                .child_ordinal(self.child_ordinal)
                .session_id(CorrelationId::source_reported(session_id)?);
        if let Some(timestamp) = &record.timestamp
            && let Ok(timestamp) = SourceTimestamp::new(timestamp)
        {
            builder = builder.occurred_at(timestamp);
        }
        Ok(builder)
    }
}

fn capabilities() -> CapabilityContext {
    CapabilityContext::new()
        .with_override(CapabilityId::ToolCall, CapabilityAvailability::Supported)
        .with_override(CapabilityId::ToolExecution, CapabilityAvailability::Unknown)
        .with_override(CapabilityId::UserContext, CapabilityAvailability::Supported)
}
