//! Canonical Observation v2 mapping for OpenCode v2 `session_message` rows.
//!
//! Observation identity is the row's `id` (`source.native_id`) and, inside an
//! assistant message, the entry's `content` index (`child_ordinal`). Neither
//! rowid, `seq`, `time_updated`, path nor content enters identity, so a message
//! and its tool children keep their identities across relocation, vacuum and
//! in-place lifecycle updates.

use std::collections::BTreeSet;

use serde_json::Value;
use telltale_schema::clients::NativeSource;
use telltale_schema::observation::{
    CanonicalBoundContext, CanonicalObservationV2, CapabilityAvailability, CapabilityContext,
    CapabilityId, CorrelationId, CorrelationIds, FactMetadata, FactProvenance, Fidelity,
    IngestionMode, JsonValue, MessageObservation, MessageRole, ObservationBody, ObservationBuilder,
    ObservationError, ObservationStage, ObservedAt, SemanticFacet, Sensitivity, SourceProvenance,
    SourceTimestamp, ToolObservation, ToolStatus,
};

use crate::tool_operation::{
    ResultText, ValueBounds, build_fitted, declare, replaced_arguments, with_joined_result,
    with_source_arguments, with_source_result,
};

use super::session_message::{
    OpenCodeAssistantContent, OpenCodeAssistantTool, OpenCodeSessionMessageBody,
    OpenCodeSessionMessageRecord, OpenCodeShell, OpenCodeShellStatus, OpenCodeToolStatus,
    SHELL_TOOL_NAME,
};
use crate::acquisition::{CanonicalError, Retention, largest_within, mapping};
use telltale_schema::observation::MAX_CANONICAL_RETAINED_BYTES;

/// OpenCode v2 tools whose `path` input names the file read or changed
/// (`packages/core/src/tool/plugin/{read,write,edit}.ts`).
const V2_FILE_TOOLS: &[&str] = &["read", "write", "edit"];

/// The quarantine code of a row whose tool input is neither an object nor, while
/// streaming, text.
const INVALID_TOOL_INPUT: &str = "invalid_tool_input";

/// The mapping of one native row. A row whose own values exceed a canonical
/// size bound, cannot be represented, or are a tool input of a wrong type is
/// quarantined as a unit; integrity
/// failures (missing identity, malformed or unknown variants) still fail the
/// whole source.
pub(crate) enum RowProjection {
    Mapped(Vec<CanonicalObservationV2>),
    /// The code and the bound, when a value was over one.
    Quarantined(&'static str, Option<CanonicalBoundContext>),
    /// The row's `data` cell was too large to read at all.
    OversizedCell,
}

/// Projects rows one at a time so each row is admitted or quarantined whole.
/// Source-wide retention stays with the caller's collector.
pub(crate) struct SessionMessageProjector<'a> {
    identities: BTreeSet<&'a str>,
    observed_at: &'a ObservedAt,
    whole: usize,
}

impl<'a> SessionMessageProjector<'a> {
    pub(crate) fn new(observed_at: &'a ObservedAt) -> Self {
        Self {
            identities: BTreeSet::new(),
            observed_at,
            whole: MAX_CANONICAL_RETAINED_BYTES,
        }
    }

    /// The retained bytes a row may have and keep all its calls' values.
    pub(crate) fn keeping_whole(self, whole: usize) -> Self {
        Self { whole, ..self }
    }

    pub(crate) fn row(
        &mut self,
        record: &'a OpenCodeSessionMessageRecord,
    ) -> Result<RowProjection, CanonicalError> {
        let id = require_source_id(record.source_id.as_deref())?;
        if !self.identities.insert(id) {
            return Err(mapping(
                "ambiguous_source_identity",
                "OpenCode session message identity is not unique",
            ));
        }
        let mut unmapped = None;
        let observations = largest_within(self.whole, |unit| {
            match self.mapped_row(record, id, unit.retention())? {
                RowProjection::Mapped(observations) => Ok(unit.extend(observations)?),
                row => {
                    unmapped = Some(row);
                    Ok(())
                }
            }
        });
        match (unmapped, observations) {
            (Some(row), _) => Ok(row),
            // No window holds this row.
            (None, Err(CanonicalError::Observation(error))) if is_row_value_failure(&error) => Ok(
                RowProjection::Quarantined(error.code(), error.bound_context()),
            ),
            (None, observations) => observations.map(RowProjection::Mapped),
        }
    }

    fn mapped_row(
        &self,
        record: &'a OpenCodeSessionMessageRecord,
        id: &'a str,
        retention: Retention,
    ) -> Result<RowProjection, CanonicalError> {
        let context = Context {
            retention,
            record,
            id,
            session: record.session_id.as_deref().ok_or_else(|| {
                mapping(
                    "missing_session_id",
                    "OpenCode session message has no source session",
                )
            })?,
            observed_at: self.observed_at,
        };
        let mut observations = Vec::new();
        // Every entry is still checked after a value failure, so quarantine can
        // never hide a malformed or unknown entry later in the same row.
        let mut rejected = None;
        let mut admit = |result: Result<(), CanonicalError>| match result {
            Err(CanonicalError::Observation(error)) if is_row_value_failure(&error) => {
                rejected.get_or_insert((error.code(), error.bound_context()));
                Ok(())
            }
            // One call's input is a value of this row, not the store's format.
            Err(CanonicalError::Mapping {
                code: code @ INVALID_TOOL_INPUT,
                ..
            }) => {
                rejected.get_or_insert((code, None));
                Ok(())
            }
            other => other,
        };
        match &record.body {
            OpenCodeSessionMessageBody::User { text } => {
                admit(context.message(MessageRole::User, text.as_deref(), 0, &mut observations))?;
            }
            OpenCodeSessionMessageBody::Assistant { content } => {
                let content = content.as_deref().ok_or_else(|| {
                    mapping(
                        "invalid_assistant_content",
                        "OpenCode assistant content is not an array",
                    )
                })?;
                for (index, entry) in content.iter().enumerate() {
                    let child = u32::try_from(index).map_err(|_| {
                        mapping(
                            "child_ordinal_overflow",
                            "too many observations in OpenCode message",
                        )
                    })?;
                    match entry {
                        OpenCodeAssistantContent::Text(text) => admit(context.message(
                            MessageRole::Assistant,
                            text.as_deref(),
                            child,
                            &mut observations,
                        ))?,
                        OpenCodeAssistantContent::Reasoning => {}
                        OpenCodeAssistantContent::Tool(tool) => {
                            admit(context.tool(tool, child, &mut observations))?;
                        }
                        OpenCodeAssistantContent::Unsupported => {
                            return Err(mapping(
                                "unknown_content_variant",
                                "OpenCode assistant content variant is not supported",
                            ));
                        }
                    }
                }
            }
            OpenCodeSessionMessageBody::Shell(shell) => {
                admit(context.shell(shell, &mut observations))?;
            }
            OpenCodeSessionMessageBody::Auxiliary(_) => {}
            OpenCodeSessionMessageBody::Oversized(_) => return Ok(RowProjection::OversizedCell),
            OpenCodeSessionMessageBody::Unsupported => {
                return Err(mapping(
                    "unknown_message_variant",
                    "OpenCode message variant is not supported",
                ));
            }
        }
        Ok(match rejected {
            Some((code, bound)) => RowProjection::Quarantined(code, bound),
            None => RowProjection::Mapped(observations),
        })
    }
}

/// Rejections of this row's own values, as opposed to integrity or
/// source-wide capacity failures: a value over a size bound, or a model-chosen
/// value the canonical body cannot hold, such as a requested tool name with a
/// line break, which OpenCode stores as requested.
fn is_row_value_failure(error: &ObservationError) -> bool {
    matches!(error.code(), "unbounded_value" | "invalid_body")
}

struct Context<'a> {
    retention: Retention,
    record: &'a OpenCodeSessionMessageRecord,
    id: &'a str,
    session: &'a str,
    observed_at: &'a ObservedAt,
}

impl Context<'_> {
    fn message(
        &self,
        role: MessageRole,
        text: Option<&str>,
        child: u32,
        observations: &mut Vec<CanonicalObservationV2>,
    ) -> Result<(), CanonicalError> {
        let text = text.ok_or_else(|| {
            mapping(
                "invalid_message_text",
                "OpenCode message text is not a string",
            )
        })?;
        let body = MessageObservation::new(role)
            .with_content(JsonValue::try_from_source_message_text(text)?);
        let builder = self
            .builder(
                ObservationBody::Message(body),
                ObservationStage::MessageObserved,
                child,
                self.record.occurrence_time.as_deref(),
                CapabilityAvailability::Unknown,
            )?
            .fact_metadata("message.role", FactMetadata::reported()?)
            .fact_metadata("message.content", FactMetadata::reported()?);
        observations.push(builder.build()?);
        Ok(())
    }

    /// One content entry records the model's tool request and, once terminal,
    /// its outcome. The request is always its own observation; the outcome is
    /// `ToolResultReturned`. Execution stages need source evidence: the entry
    /// reports `executed: true`, or a completed `shell` tool reports how its
    /// command settled. `executed: false` and absence make no claim by
    /// themselves, and error or running entries never gain one from metadata.
    fn tool(
        &self,
        tool: &OpenCodeAssistantTool,
        child: u32,
        observations: &mut Vec<CanonicalObservationV2>,
    ) -> Result<(), CanonicalError> {
        let call_id = tool
            .id
            .as_deref()
            .ok_or_else(|| mapping("missing_tool_id", "OpenCode tool entry has no source id"))?;
        let name = tool
            .name
            .as_deref()
            .ok_or_else(|| mapping("missing_tool_name", "OpenCode tool entry has no name"))?;
        if tool.malformed {
            return Err(mapping(
                "invalid_tool_state",
                "OpenCode tool entry state is malformed",
            ));
        }
        if tool.status == OpenCodeToolStatus::Unsupported {
            return Err(mapping(
                "unknown_tool_status",
                "OpenCode tool lifecycle status is not supported",
            ));
        }
        if tool.invalid_input {
            return Err(mapping(
                INVALID_TOOL_INPUT,
                "OpenCode tool entry input has a type its status does not allow",
            ));
        }
        let mut stages = vec![(ObservationStage::ToolRequested, tool.created.as_deref())];
        let reported_completion =
            tool.executed == Some(true) && tool.status.is_terminal() && tool.ran.is_some();
        if tool.executed == Some(true) && tool.status == OpenCodeToolStatus::Running {
            stages.push((ObservationStage::ToolExecutionStarted, tool.ran.as_deref()));
        } else if reported_completion || tool.shell_settlement.is_some() {
            stages.push((
                ObservationStage::ToolExecutionCompleted,
                tool.completed.as_deref(),
            ));
        }
        if tool.status.is_terminal() {
            stages.push((
                ObservationStage::ToolResultReturned,
                tool.completed.as_deref(),
            ));
        }
        for (stage, occurred_at) in stages {
            let outcome = matches!(
                stage,
                ObservationStage::ToolExecutionCompleted | ObservationStage::ToolResultReturned
            );
            let observation = build_fitted(
                ValueBounds::Replace,
                self.retention,
                CanonicalError::value_bound,
                |bounds| {
                    let mut body = ToolObservation::new().with_name(name)?;
                    let mut metadata = vec![("tool.name", FactProvenance::Reported)];
                    if let Some(input) = &tool.input {
                        body = arguments(body, Some(name), input, bounds)?;
                        metadata.push(("tool.arguments", FactProvenance::Reported));
                    }
                    if outcome && let Some(result) = &tool.result {
                        let blocks = tool.result_texts.as_deref().unwrap_or(result);
                        body = with_joined_result(body, Some(result), blocks, bounds)?;
                        metadata.push(("tool.result", FactProvenance::Reported));
                    }
                    let settlement = tool.shell_settlement.as_ref().filter(|_| outcome);
                    if let Some(exit) = settlement.and_then(|settlement| settlement.exit) {
                        body = body.with_exit_code(exit);
                        metadata.push(("tool.exit_code", FactProvenance::Reported));
                    }
                    // An exit code alone is neither success nor failure; a reported
                    // timeout fails the call like a timed-out user shell command.
                    if outcome
                        && (tool.status == OpenCodeToolStatus::Error
                            || settlement.is_some_and(|settlement| settlement.timeout))
                    {
                        body = body.with_reported_status(ToolStatus::Failed);
                        metadata.push(("tool.reported_status", FactProvenance::Reported));
                    }
                    // No facet is built from an argument that was replaced.
                    let replaced =
                        replaced_arguments(&body, &["command", "cmd", "file_path", "path"]);
                    // A result that is the source's error object carries the
                    // error type as a member: none is reported once it is replaced.
                    let error_type_admitted = !matches!(tool.result, Some(Value::Object(_)))
                        || !body.bounded_member(
                            telltale_schema::observation::BoundedTarget::Result,
                            "type",
                        );
                    let mut builder = self.builder(
                        ObservationBody::Tool(declare(super::tools::TOOLS, body)),
                        stage,
                        child,
                        occurred_at,
                        CapabilityAvailability::Unknown,
                    )?;
                    for (path, provenance) in metadata {
                        builder = builder.fact_metadata(
                            path,
                            FactMetadata::new(provenance, Sensitivity::Normal)?,
                        );
                    }
                    if let Some(Value::Object(input)) = &tool.input {
                        builder = with_argument_facets(
                            builder,
                            tool.input.as_ref().expect("checked"),
                            &replaced,
                        )?;
                        // v2 file tools name the file `path`; other tools' `path` is a
                        // search root or working directory, not the resource acted on.
                        if V2_FILE_TOOLS.contains(&name)
                            && !replaced.contains(&"path")
                            && let Some(Value::String(path)) = input.get("path")
                        {
                            builder = builder
                                .facet(
                                    "resource.path",
                                    SemanticFacet::new(JsonValue::string(path)),
                                )?
                                .fact_metadata("resource.path", FactMetadata::parsed()?);
                        }
                    }
                    if let Some(executed) = tool.executed {
                        builder = builder
                            .facet(
                                "tool.executed",
                                SemanticFacet::new(JsonValue::Bool(executed)),
                            )?
                            .fact_metadata("tool.executed", FactMetadata::reported()?);
                    }
                    let facts = tool.result_facts.as_deref().filter(|_| outcome);
                    if let Some(error_type) = facts
                        .and_then(|facts| facts.error_type.as_deref())
                        .filter(|_| error_type_admitted)
                    {
                        builder = builder
                            .facet(
                                "tool.error_type",
                                SemanticFacet::new(JsonValue::string(error_type)),
                            )?
                            .fact_metadata("tool.error_type", FactMetadata::reported()?);
                    }
                    if let Some(omitted) = facts.and_then(|facts| facts.omitted_bytes) {
                        builder = builder
                            .facet(
                                "tool.result.omitted_bytes",
                                SemanticFacet::new(JsonValue::Integer(
                                    i64::try_from(omitted).unwrap_or(i64::MAX),
                                )),
                            )?
                            .fact_metadata(
                                "tool.result.omitted_bytes",
                                FactMetadata::new(FactProvenance::Derived, Sensitivity::Normal)?,
                            );
                    }
                    if let Some(signal) =
                        settlement.and_then(|settlement| settlement.signal.as_deref())
                    {
                        builder = builder
                            .facet("tool.signal", SemanticFacet::new(JsonValue::string(signal)))?
                            .fact_metadata("tool.signal", FactMetadata::reported()?);
                    }
                    builder = builder.correlation(
                        CorrelationIds::new()
                            .with_call_id(CorrelationId::source_reported(call_id)?),
                    );
                    Ok(builder.build()?)
                },
            )?;
            observations.push(observation);
        }
        Ok(())
    }

    /// A user-initiated harness shell command. OpenCode's shell service reports
    /// its start, status, exit code and output; no process, file or network
    /// observation is derived from them.
    fn shell(
        &self,
        shell: &OpenCodeShell,
        observations: &mut Vec<CanonicalObservationV2>,
    ) -> Result<(), CanonicalError> {
        if shell.malformed {
            return Err(mapping(
                "invalid_shell_state",
                "OpenCode shell message is malformed",
            ));
        }
        let status = match shell.status {
            OpenCodeShellStatus::Running | OpenCodeShellStatus::Exited => None,
            OpenCodeShellStatus::Timeout => Some(ToolStatus::Failed),
            OpenCodeShellStatus::Killed => Some(ToolStatus::Cancelled),
            OpenCodeShellStatus::Unsupported => {
                return Err(mapping(
                    "unknown_shell_status",
                    "OpenCode shell status is not supported",
                ));
            }
        };
        let command = shell.command.as_deref().expect("malformed without command");
        let mut stages = vec![(
            ObservationStage::ToolExecutionStarted,
            shell.created.as_deref(),
        )];
        if shell.is_terminal() {
            stages.push((
                ObservationStage::ToolExecutionCompleted,
                shell.completed.as_deref(),
            ));
            if shell.output.is_some() {
                stages.push((
                    ObservationStage::ToolResultReturned,
                    shell.completed.as_deref(),
                ));
            }
        }
        for (stage, occurred_at) in stages {
            let outcome = stage != ObservationStage::ToolExecutionStarted;
            let observation = build_fitted(
                ValueBounds::Replace,
                self.retention,
                CanonicalError::value_bound,
                |bounds| {
                    let mut body = arguments(
                        ToolObservation::new().with_name(SHELL_TOOL_NAME)?,
                        Some(SHELL_TOOL_NAME),
                        &Value::String(command.to_owned()),
                        bounds,
                    )?;
                    let mut metadata = vec![
                        ("tool.name", FactProvenance::Parsed),
                        ("tool.arguments", FactProvenance::Reported),
                    ];
                    if outcome {
                        if let Some(output) = &shell.output {
                            let output = Value::String(output.clone());
                            body = with_source_result(body, &output, ResultText::Direct, bounds)?;
                            metadata.push(("tool.result", FactProvenance::Reported));
                        }
                        if let Some(exit) = shell.exit {
                            body = body.with_exit_code(exit);
                            metadata.push(("tool.exit_code", FactProvenance::Reported));
                        }
                        if let Some(status) = status {
                            body = body.with_reported_status(status);
                            metadata.push(("tool.reported_status", FactProvenance::Reported));
                        }
                    }
                    // No facet is built from a command that was replaced, the result
                    // conversion included.
                    let replaced = !replaced_arguments(&body, &["command"]).is_empty();
                    let mut builder = self.builder(
                        ObservationBody::Tool(declare(super::tools::TOOLS, body)),
                        stage,
                        0,
                        occurred_at,
                        CapabilityAvailability::Supported,
                    )?;
                    for (path, provenance) in metadata {
                        builder = builder.fact_metadata(
                            path,
                            FactMetadata::new(provenance, Sensitivity::Normal)?,
                        );
                    }
                    if !replaced {
                        builder = builder
                            .facet(
                                "command.text",
                                SemanticFacet::new(JsonValue::string(command)),
                            )?
                            .fact_metadata("command.text", FactMetadata::reported()?);
                    }
                    if let Some(shell_id) = &shell.shell_id {
                        builder = builder.correlation(
                            CorrelationIds::new()
                                .with_call_id(CorrelationId::source_reported(shell_id)?),
                        );
                    }
                    Ok(builder.build()?)
                },
            )?;
            observations.push(observation);
        }
        Ok(())
    }

    fn builder(
        &self,
        body: ObservationBody,
        stage: ObservationStage,
        child: u32,
        occurred_at: Option<&str>,
        tool_execution: CapabilityAvailability,
    ) -> Result<ObservationBuilder, CanonicalError> {
        let source = SourceProvenance::new(
            IngestionMode::SessionStore,
            NativeSource::OPENCODE_SQLITE.adapter_type(),
            NativeSource::OPENCODE_SQLITE.source_id(),
            Fidelity::PartialStructured,
        )?
        .with_source_sequence(self.record.seq)
        .with_native_id(self.id)?;
        let mut builder =
            CanonicalObservationV2::builder(body, stage, self.observed_at.clone(), source)
                .sequence(self.record.seq)
                .capability_context(
                    CapabilityContext::new()
                        .with_override(CapabilityId::ToolCall, CapabilityAvailability::Supported)
                        .with_override(CapabilityId::UserContext, CapabilityAvailability::Supported)
                        .with_override(CapabilityId::ToolExecution, tool_execution),
                )
                .session_id(CorrelationId::source_reported(self.session)?);
        if let Some(timestamp) = occurred_at
            && let Ok(timestamp) = SourceTimestamp::new(timestamp)
        {
            builder = builder.occurred_at(timestamp);
        }
        Ok(builder.child_ordinal(child))
    }
}

fn arguments(
    body: ToolObservation,
    name: Option<&str>,
    value: &Value,
    bounds: ValueBounds,
) -> Result<ToolObservation, CanonicalError> {
    Ok(with_source_arguments(
        super::tools::TOOLS,
        name,
        body,
        value,
        bounds,
    )?)
}

/// Clear command and file-path arguments become Parsed facets; they never
/// produce File, Process, or Network observations.
fn with_argument_facets(
    mut builder: ObservationBuilder,
    arguments: &Value,
    replaced: &[&str],
) -> Result<ObservationBuilder, CanonicalError> {
    let view = arguments.as_object();
    let admitted = |key: &str| !replaced.contains(&key);
    let argument = |key: &str| {
        view?
            .get(key)
            .and_then(Value::as_str)
            .filter(|_| admitted(key))
            .map(ToOwned::to_owned)
    };
    if let Some(command) = argument("command").or_else(|| argument("cmd")) {
        builder = builder
            .facet(
                "command.text",
                SemanticFacet::new(JsonValue::string(command)),
            )?
            .fact_metadata("command.text", FactMetadata::parsed()?);
    }
    if let Some(path) = argument("file_path") {
        builder = builder
            .facet("resource.path", SemanticFacet::new(JsonValue::string(path)))?
            .fact_metadata("resource.path", FactMetadata::parsed()?);
    }
    Ok(builder)
}

fn require_source_id(value: Option<&str>) -> Result<&str, CanonicalError> {
    value.ok_or_else(|| {
        mapping(
            "replay_unverifiable",
            "OpenCode source identity is unavailable",
        )
    })
}
