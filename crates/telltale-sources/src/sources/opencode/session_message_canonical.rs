//! Canonical Observation v2 mapping for OpenCode v2 `session_message` rows.
//!
//! Observation identity is the row's `id` (`source.native_id`) and, inside an
//! assistant message, the entry's `content` index (`child_ordinal`), which is
//! its ordinal once OpenCode stores it as a `session_part` row. Neither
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
    ObservationStage, ObservedAt, SemanticFacet, Sensitivity, SourceProvenance, SourceTimestamp,
    ToolObservation, ToolStatus,
};

use crate::tool_operation::{
    ResultText, ValueBounds, build_fitted, declare, replaced_arguments, with_joined_result,
    with_source_arguments, with_source_result,
};

use super::session_message::{
    OpenCodeAssistantContent, OpenCodeAssistantEntry, OpenCodeAssistantTool,
    OpenCodeSessionMessageBody, OpenCodeSessionMessageRecord, OpenCodeShell, OpenCodeShellStatus,
    OpenCodeToolStatus, SHELL_TOOL_NAME,
};
use crate::acquisition::containment::{
    INVALID_TOOL_INPUT, UNREADABLE_RECORD, UNUSABLE_CONTENT, UNUSABLE_SESSION_METADATA,
};
use crate::acquisition::{
    CanonicalError, INVALID_NATIVE_ROW, Retention, Room, largest_within, mapping,
};
use crate::sources::tool_correlation;
use telltale_schema::observation::MAX_CANONICAL_RETAINED_BYTES;

/// OpenCode v2 tools whose `path` input names the file read or changed
/// (`packages/core/src/tool/plugin/{read,write,edit}.ts`).
const V2_FILE_TOOLS: &[&str] = &["read", "write", "edit"];

/// Something of a row that is not among its observations: a value over a
/// canonical size bound, or one that cannot be represented, is left out with
/// its entry and nothing else. So is an entry that is not what this adapter
/// knows (malformed or of an unknown variant), and the text of a message or a
/// shell row like that. A message of an unknown type fails the source, and so
/// does everything else that cannot be read in a store of an unknown format.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LeftOut {
    /// The entry, or `u32::MAX` for one without a place.
    pub(crate) child: u32,
    pub(crate) code: &'static str,
    pub(crate) bound: Option<CanonicalBoundContext>,
}

impl LeftOut {
    /// What the row says of itself, as opposed to one of its entries.
    fn whole(code: &'static str) -> Self {
        Self {
            child: u32::MAX,
            code,
            bound: None,
        }
    }

    fn new(child: u32, error: &CanonicalError) -> Self {
        Self {
            child,
            code: error.code(),
            bound: match error {
                CanonicalError::Observation(error) => error.bound_context(),
                CanonicalError::Mapping { .. } => None,
            },
        }
    }
}

/// One report for each kind of entry a row was left without.
pub(crate) fn left_out_kinds(
    left_out: &[LeftOut],
) -> Vec<(&'static str, Option<CanonicalBoundContext>)> {
    let mut kinds = Vec::new();
    for left in left_out {
        if !kinds.contains(&(left.code, left.bound)) {
            kinds.push((left.code, left.bound));
        }
    }
    kinds
}

/// Projects rows one at a time.
/// Source-wide retention stays with the caller's collector.
pub(crate) struct SessionMessageProjector<'a> {
    identities: BTreeSet<(&'a str, Option<&'a str>)>,
    observed_at: &'a ObservedAt,
    /// Nothing the store holds last can be read: what cannot is not left out.
    unknown_format: bool,
    room: Room,
}

impl<'a> SessionMessageProjector<'a> {
    pub(crate) fn new(observed_at: &'a ObservedAt) -> Self {
        Self {
            identities: BTreeSet::new(),
            observed_at,
            unknown_format: false,
            room: Room::of(MAX_CANONICAL_RETAINED_BYTES),
        }
    }

    pub(crate) fn of_format(self, unknown_format: bool) -> Self {
        Self {
            unknown_format,
            ..self
        }
    }

    /// What each row has room for.
    pub(crate) fn within(self, room: Room) -> Self {
        Self { room, ..self }
    }

    pub(crate) fn row(
        &mut self,
        record: &'a OpenCodeSessionMessageRecord,
    ) -> Result<(Vec<CanonicalObservationV2>, Vec<LeftOut>), CanonicalError> {
        let id = record.source_id.as_str();
        let part_of = record.orphaned.then_some(record.session_id.as_str());
        if !self.identities.insert((id, part_of)) {
            return Err(mapping(
                "ambiguous_source_identity",
                "OpenCode session message identity is not unique",
            ));
        }
        let mut left_out = Vec::new();
        let observations = largest_within::<CanonicalError>(self.room, |unit| {
            let (observations, left) = self.mapped_row(record, id, unit.retention())?;
            left_out = left;
            Ok(unit.extend(observations)?)
        })?;
        Ok((observations, left_out))
    }

    fn mapped_row(
        &self,
        record: &'a OpenCodeSessionMessageRecord,
        id: &'a str,
        retention: Retention,
    ) -> Result<(Vec<CanonicalObservationV2>, Vec<LeftOut>), CanonicalError> {
        let context = Context {
            retention,
            record,
            id,
            session: &record.session_id,
            observed_at: self.observed_at,
            unknown_format: self.unknown_format,
        };
        let mut observations = Vec::new();
        let mut left_out = Vec::new();
        match &record.body {
            OpenCodeSessionMessageBody::User { text } => {
                let result =
                    context.message(MessageRole::User, text.as_deref(), 0, &mut observations);
                context.whole(result, &mut observations, &mut left_out)?;
            }
            OpenCodeSessionMessageBody::Assistant { content: None } => {
                let error = mapping(
                    "invalid_assistant_content",
                    "OpenCode assistant content is not an array",
                );
                context.whole(Err(error), &mut observations, &mut left_out)?;
            }
            OpenCodeSessionMessageBody::Assistant {
                content: Some(content),
            } => {
                for entry in content {
                    context.entry(entry, &mut observations, &mut left_out)?;
                }
            }
            OpenCodeSessionMessageBody::Shell(shell) => {
                let result = context.shell(shell, &mut observations);
                context.whole(result, &mut observations, &mut left_out)?;
            }
            OpenCodeSessionMessageBody::Auxiliary(_) => {}
            OpenCodeSessionMessageBody::Oversized(_) => {
                left_out.push(LeftOut::whole("oversized_native_cell"));
            }
            OpenCodeSessionMessageBody::Damaged(_) => {}
            OpenCodeSessionMessageBody::Unsupported => {
                return Err(mapping(
                    "unknown_message_variant",
                    "OpenCode message variant is not supported",
                ));
            }
        }
        // A row counts once, by the first thing that is wrong with it.
        let damage = match record.body {
            OpenCodeSessionMessageBody::Damaged(_) => Some(INVALID_NATIVE_ROW),
            _ => record
                .unusable
                .or(record.unusable_content.then_some(UNUSABLE_CONTENT))
                .or(record
                    .unusable_metadata
                    .then_some(UNUSABLE_SESSION_METADATA)),
        };
        left_out.extend(damage.map(LeftOut::whole));
        for entry in &record.beside {
            context.entry(entry, &mut observations, &mut left_out)?;
        }
        Ok((observations, left_out))
    }
}

/// Rejections of an entry's own values, as opposed to integrity or
/// source-wide capacity failures: a value over a size bound, or a model-chosen
/// value the canonical body cannot hold, such as a requested tool name with a
/// line break, which OpenCode stores as requested. One call's input is a value
/// too, not the store's format.
fn is_value_failure(error: &CanonicalError) -> bool {
    match error {
        CanonicalError::Observation(error) => {
            matches!(error.code(), "unbounded_value" | "invalid_body")
        }
        CanonicalError::Mapping { code, .. } => *code == INVALID_TOOL_INPUT,
    }
}

struct Context<'a> {
    retention: Retention,
    record: &'a OpenCodeSessionMessageRecord,
    id: &'a str,
    session: &'a str,
    observed_at: &'a ObservedAt,
    unknown_format: bool,
}

impl Context<'_> {
    /// Admits what a row says as a whole. A row that cannot be read is damage.
    fn whole(
        &self,
        result: Result<(), CanonicalError>,
        observations: &mut Vec<CanonicalObservationV2>,
        left_out: &mut Vec<LeftOut>,
    ) -> Result<(), CanonicalError> {
        match self.admit(result, 0, 0, observations, left_out) {
            Err(_) if !self.unknown_format => {
                observations.clear();
                left_out.push(LeftOut::whole(UNREADABLE_RECORD));
                Ok(())
            }
            result => result,
        }
    }

    /// Leaves an entry out alone when its values cannot be mapped, with the
    /// observations after the first `mapped`, which are its own.
    fn admit(
        &self,
        result: Result<(), CanonicalError>,
        child: u32,
        mapped: usize,
        observations: &mut Vec<CanonicalObservationV2>,
        left_out: &mut Vec<LeftOut>,
    ) -> Result<(), CanonicalError> {
        match result {
            Err(error) if is_value_failure(&error) => {
                observations.truncate(mapped);
                left_out.push(LeftOut::new(child, &error));
                Ok(())
            }
            result => result,
        }
    }

    /// Maps one content entry.
    fn entry(
        &self,
        entry: &OpenCodeAssistantEntry,
        observations: &mut Vec<CanonicalObservationV2>,
        left_out: &mut Vec<LeftOut>,
    ) -> Result<(), CanonicalError> {
        let mapped = observations.len();
        let result = match &entry.content {
            OpenCodeAssistantContent::Text(text) => self.message(
                MessageRole::Assistant,
                text.as_deref(),
                entry.child,
                observations,
            ),
            OpenCodeAssistantContent::Reasoning => Ok(()),
            OpenCodeAssistantContent::Tool(tool) => self.tool(tool, entry.child, observations),
            OpenCodeAssistantContent::Unsupported => Err(mapping(
                "unknown_content_variant",
                "OpenCode assistant content variant is not supported",
            )),
            OpenCodeAssistantContent::Unread(code) => {
                left_out.push(LeftOut {
                    child: entry.child,
                    code,
                    bound: None,
                });
                Ok(())
            }
        };
        if let (Ok(()), OpenCodeAssistantContent::Tool(tool)) = (&result, &entry.content) {
            left_out.extend(tool.contained.map(LeftOut::whole));
        }
        let failed = result.is_err();
        let admitted = match self.admit(result, entry.child, mapped, observations, left_out) {
            Err(error) if self.record.split => {
                observations.truncate(mapped);
                left_out.push(LeftOut::new(entry.child, &error));
                Ok(())
            }
            Err(_) if !self.unknown_format => {
                observations.truncate(mapped);
                left_out.push(LeftOut {
                    child: entry.child,
                    code: UNUSABLE_CONTENT,
                    bound: None,
                });
                Ok(())
            }
            result => result,
        };
        // Whatever is wrong with its state or its outcome, a request is one.
        if failed
            && admitted.is_ok()
            && let OpenCodeAssistantContent::Tool(tool) = &entry.content
            && tool.has_request()
        {
            let request = vec![(ObservationStage::ToolRequested, tool.created.as_deref())];
            if self
                .stages(tool, request, entry.child, observations)
                .is_err()
            {
                observations.truncate(mapped);
            }
        }
        admitted
    }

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
        if let Some((code, detail)) = tool.defect() {
            return Err(mapping(code, detail));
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
        self.stages(tool, stages, child, observations)
    }

    fn stages(
        &self,
        tool: &OpenCodeAssistantTool,
        stages: Vec<(ObservationStage, Option<&str>)>,
        child: u32,
        observations: &mut Vec<CanonicalObservationV2>,
    ) -> Result<(), CanonicalError> {
        let name = tool.name.as_deref();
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
                    let mut body = ToolObservation::new();
                    let mut metadata = Vec::new();
                    if let Some(name) = name {
                        body = body.with_name(name)?;
                        metadata.push(("tool.name", FactProvenance::Reported));
                    }
                    if let Some(input) = &tool.input {
                        body = arguments(body, name, input, bounds)?;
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
                    let body = declare(super::tools::TOOLS, body);
                    // Where the script and its command do not both fit, the script is kept.
                    let script_command = match bounds {
                        ValueBounds::Replace => script_command(&body),
                        _ => None,
                    };
                    let mut builder = self.builder(
                        ObservationBody::Tool(body),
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
                        if name.is_some_and(|name| V2_FILE_TOOLS.contains(&name))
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
                    if let Some(command) = script_command {
                        builder = with_command_facet(builder, command)?;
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
                    if let Some(correlation) = tool_correlation(tool.id.as_deref())? {
                        builder = builder.correlation(correlation);
                    }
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
        let Some(command) = shell.command.as_deref() else {
            return Err(mapping(
                "invalid_shell_state",
                "OpenCode shell message states no command",
            ));
        };
        let status = match shell.status {
            OpenCodeShellStatus::Running | OpenCodeShellStatus::Exited => None,
            OpenCodeShellStatus::Timeout => Some(ToolStatus::Failed),
            OpenCodeShellStatus::Killed => Some(ToolStatus::Cancelled),
            OpenCodeShellStatus::Unsupported if self.unknown_format => {
                return Err(mapping(
                    "unknown_shell_status",
                    "OpenCode shell status is not supported",
                ));
            }
            // It was started, and how it ended is not known.
            OpenCodeShellStatus::Unsupported => None,
        };
        let mut stages = vec![(
            ObservationStage::ToolExecutionStarted,
            shell.created.as_deref(),
        )];
        if shell.has_outcome() {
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
        .with_native_id(self.id)?;
        let source = match self.record.seq {
            Some(seq) => source.with_source_sequence(seq),
            None => source,
        };
        let mut builder =
            CanonicalObservationV2::builder(body, stage, self.observed_at.clone(), source)
                .capability_context(
                    CapabilityContext::new()
                        .with_override(CapabilityId::ToolCall, CapabilityAvailability::Supported)
                        .with_override(CapabilityId::UserContext, CapabilityAvailability::Supported)
                        .with_override(CapabilityId::ToolExecution, tool_execution),
                )
                .session_id(CorrelationId::source_reported(self.session)?);
        if let Some(seq) = self.record.seq {
            builder = builder.sequence(seq);
        }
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
        None,
        name,
        body,
        value,
        bounds,
    )?)
}

/// The command of a script that writes out exactly one. Of several, none is the command
/// of the call.
fn script_command(body: &ToolObservation) -> Option<String> {
    let script = body.operation().filter(|call| call.replaces_command())?;
    match script.commands() {
        [command] => Some(command.clone()),
        _ => None,
    }
}

fn with_command_facet(
    builder: ObservationBuilder,
    command: String,
) -> Result<ObservationBuilder, CanonicalError> {
    let command = SemanticFacet::new(JsonValue::string(command));
    Ok(builder
        .facet("command.text", command)?
        .fact_metadata("command.text", FactMetadata::parsed()?))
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
        builder = with_command_facet(builder, command)?;
    }
    if let Some(path) = argument("file_path") {
        builder = builder
            .facet("resource.path", SemanticFacet::new(JsonValue::string(path)))?
            .fact_metadata("resource.path", FactMetadata::parsed()?);
    }
    Ok(builder)
}
