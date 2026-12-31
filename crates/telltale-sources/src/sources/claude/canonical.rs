//! Maps native Claude Code records to Canonical Observation v2, including
//! per-unit quarantine and replacement of over-bound tool values. Reached only
//! through the acquisition router.

use telltale_schema::clients::NativeSource;
use telltale_schema::observation::{
    CanonicalObservationV2, CapabilityAvailability, CapabilityContext, CapabilityId, ContentPart,
    ContentPartKind, CorrelationId, CorrelationIds, FactMetadata, FactProvenance, Fidelity,
    IngestionMode, JsonValue, MessageObservation, MessageRole, ObservationBody, ObservationBuilder,
    ObservationStage, ObservedAt, SemanticFacet, Sensitivity, SourceProvenance, SourceTimestamp,
    ToolObservation,
};

use telltale_schema::observation::CanonicalFieldCategory;

use crate::acquisition::{
    CanonicalError, Reading, RecordProjection, RecordProjector, SourceRoom, mapping, readable_text,
};
use crate::tool_operation::{
    ToolSpec, ValueBounds, build_fitted, declare, declare_hooked, joined_texts, table,
    with_joined_result, with_saved_result, with_source_arguments,
};
use telltale_schema::observation::BoundedTarget;

use crate::acquisition::containment::INVALID_TOOL_REQUEST;
use crate::acquisition::transcript::user_message_holds_element;
use crate::sources::tool_correlation;

use super::native::{ClaudeContentBlock, ClaudeNativeRecord, is_known_claude_discriminator};

#[derive(Clone)]
pub(crate) struct ClaudeCanonicalOptions {
    pub(crate) observed_at: ObservedAt,
    pub(crate) room: SourceRoom,
    /// The adapter type and source ID stamped on every observation.
    pub(crate) adapter: (&'static str, &'static str),
    /// The tool table that declares each tool call.
    pub(crate) tools: &'static [ToolSpec],
    /// What a tool call's over-bound values do.
    pub(crate) value_bounds: ValueBounds,
}

impl ClaudeCanonicalOptions {
    pub(crate) fn new(observed_at: ObservedAt) -> Self {
        Self {
            observed_at,
            room: telltale_schema::observation::SourceScale::FLOOR.into(),
            adapter: (
                NativeSource::CLAUDE_PROJECTS.adapter_type(),
                NativeSource::CLAUDE_PROJECTS.source_id(),
            ),
            tools: super::tools::TOOLS,
            value_bounds: ValueBounds::Replace,
        }
    }

    /// Quarantines a record whose tool values exceed a bound instead of
    /// replacing them, as every record did before replacement existed.
    pub(crate) fn with_strict_values(self) -> Self {
        Self {
            value_bounds: ValueBounds::Strict,
            ..self
        }
    }

    /// Stamps the identity the source was acquired under: the hook journal
    /// of any client is read here, so it carries its own.
    pub(crate) fn with_adapter(self, adapter_type: &'static str, source_id: &'static str) -> Self {
        Self {
            adapter: (adapter_type, source_id),
            ..self
        }
    }

    /// Declares tool calls with the table of `client`'s harness: a hook journal
    /// holds the calls of the client whose hooks wrote it, in the shape that
    /// harness reported them. A client with no table declares nothing.
    pub(crate) fn with_tool_table(self, client: telltale_schema::clients::ClientId) -> Self {
        Self {
            tools: table(client).unwrap_or(&[]),
            ..self
        }
    }
}

/// Map each record on its own. Of a record that does not map, the calls,
/// results and text that map by themselves are kept, and it is quarantined, so
/// one record cannot blind the whole session. Conflicting owners and the
/// source-wide retained budget still fail the source.
pub(crate) fn project_claude_native_records(
    records: &[ClaudeNativeRecord],
    options: &ClaudeCanonicalOptions,
) -> Result<RecordProjection, CanonicalError> {
    let strict = options.value_bounds == ValueBounds::Strict;
    RecordProjector::project(options.room, quarantine_code, strict, |projector| {
        for record in records {
            projector.record(record.source_sequence, |reading, unit| match reading {
                Reading::Whole => project_record(record, options, unit),
                Reading::Parts => project_parts(record, options, unit),
            })?;
        }
        Ok(())
    })
}

fn quarantine_code(error: &CanonicalError) -> Option<&'static str> {
    match error {
        CanonicalError::Mapping { code, .. }
            if matches!(
                *code,
                "unknown_discriminator" | "unknown_content_block" | "foreign_session_record"
            ) =>
        {
            Some(code)
        }
        CanonicalError::Observation(error) if error.code() == "unbounded_value" => {
            Some("unbounded_value")
        }
        _ => None,
    }
}

/// Elements Claude Code writes when it stores the output of a shell escape, a
/// local command or a background task as a user record.
const HARNESS_OUTPUT_ELEMENTS: [&str; 5] = [
    "bash-stdout",
    "bash-stderr",
    "local-command-stdout",
    "local-command-stderr",
    "task-notification",
];

/// Marks a user message that holds harness output rather than only a prompt: one of
/// [`HARNESS_OUTPUT_ELEMENTS`], by the shared element rule.
fn marked(body: MessageObservation) -> MessageObservation {
    let holds = user_message_holds_element(&body, &HARNESS_OUTPUT_ELEMENTS);
    body.holding_harness_output(holds)
}

fn project_record(
    record: &ClaudeNativeRecord,
    options: &ClaudeCanonicalOptions,
    observations: &mut crate::acquisition::CanonicalCollector,
) -> Result<(), CanonicalError> {
    if record.is_bookkeeping {
        return Ok(());
    }
    if record.foreign {
        return Err(mapping(
            "foreign_session_record",
            "record is a copy of another session's",
        ));
    }
    if record
        .discriminator
        .as_deref()
        .is_some_and(|kind| !is_known_claude_discriminator(kind))
    {
        return Err(mapping(
            "unknown_discriminator",
            "explicit Claude record discriminator is not supported",
        ));
    }

    let role = canonical_role(record)?;
    let mut child_ordinal = 0;
    let Some(blocks) = &record.blocks else {
        if !matches!(role, MessageRole::User | MessageRole::Assistant) {
            return Err(mapping(
                "unsupported_record",
                "record does not describe a conversational message",
            ));
        }
        emit_message(
            record,
            options,
            role,
            None,
            &mut child_ordinal,
            observations,
        )?;
        return Ok(());
    };

    if blocks
        .iter()
        .any(|block| matches!(block, ClaudeContentBlock::Untyped))
    {
        return Err(mapping(
            "invalid_content_block",
            "Claude content block has no type",
        ));
    }
    if blocks
        .iter()
        .any(|block| matches!(block, ClaudeContentBlock::Unknown))
    {
        return Err(mapping(
            "unknown_content_block",
            "Claude content block type is not supported",
        ));
    }
    let kept = blocks
        .iter()
        .filter(|block| !matches!(block, ClaudeContentBlock::Ignored))
        .cloned()
        .collect::<Vec<_>>();
    if kept.is_empty() && !blocks.is_empty() {
        // A turn of reasoning or media only has no text or tool facts.
        return Ok(());
    }
    let blocks = &kept[..];

    let has_tool_result = blocks
        .iter()
        .any(|block| matches!(block, ClaudeContentBlock::ToolResult { .. }));
    let message_required = !(role == MessageRole::User
        && has_tool_result
        && blocks
            .iter()
            .all(|block| matches!(block, ClaudeContentBlock::ToolResult { .. })));

    let message = if message_required {
        Some(build_message_body(record, role, blocks)?)
    } else {
        None
    };

    if role == MessageRole::Assistant {
        if let Some(body) = message {
            emit_message_body(record, options, body, &mut child_ordinal, observations)?;
        }
        for block in blocks {
            if matches!(
                block,
                ClaudeContentBlock::ToolUse { .. } | ClaudeContentBlock::ToolResult { .. }
            ) {
                emit_tool(record, options, block, &mut child_ordinal, observations)?;
            }
        }
    } else {
        let mut message_emitted = false;
        for block in blocks {
            match block {
                ClaudeContentBlock::ToolResult { .. } => {
                    emit_tool(record, options, block, &mut child_ordinal, observations)?;
                }
                ClaudeContentBlock::Text { .. } | ClaudeContentBlock::ToolUse { .. } => {
                    if !message_emitted && let Some(body) = message.clone() {
                        emit_message_body(record, options, body, &mut child_ordinal, observations)?;
                        message_emitted = true;
                    }
                    if let ClaudeContentBlock::ToolUse { .. } = block {
                        emit_tool(record, options, block, &mut child_ordinal, observations)?;
                    }
                }
                ClaudeContentBlock::Ignored
                | ClaudeContentBlock::Untyped
                | ClaudeContentBlock::Unknown => unreachable!(),
            }
        }
        if message_required
            && !message_emitted
            && let Some(body) = message
        {
            emit_message_body(record, options, body, &mut child_ordinal, observations)?;
        }
    }
    Ok(())
}

/// The calls and results of a record that map by themselves, and its readable
/// text where the record tells whose it is.
fn project_parts(
    record: &ClaudeNativeRecord,
    options: &ClaudeCanonicalOptions,
    observations: &mut crate::acquisition::CanonicalCollector,
) -> Result<(), CanonicalError> {
    let blocks = record.blocks.as_deref().unwrap_or_default();
    let mut child_ordinal = 0;
    let text = readable_text(blocks.iter().map(|block| match block {
        ClaudeContentBlock::Text { text } => text.as_deref(),
        _ => None,
    }));
    if let (Ok(role), Some(_)) = (canonical_role(record), &text) {
        let text = [ClaudeContentBlock::Text { text }];
        let _ = emit_message(
            record,
            options,
            role,
            Some(&text),
            &mut child_ordinal,
            observations,
        );
    }
    for block in blocks {
        let mut block = block.clone();
        match &mut block {
            ClaudeContentBlock::ToolUse { .. } => {}
            ClaudeContentBlock::ToolResult {
                is_error,
                is_error_present,
                ..
            } => *is_error_present = is_error.is_some(),
            _ => continue,
        }
        let _ = emit_tool(record, options, &block, &mut child_ordinal, observations);
    }
    Ok(())
}

fn canonical_role(record: &ClaudeNativeRecord) -> Result<MessageRole, CanonicalError> {
    let role = record.role.as_deref().or_else(|| {
        record.discriminator.as_deref().and_then(|kind| match kind {
            "user_message" | "user" => Some("user"),
            "assistant_message" | "assistant" | "gemini" | "model" => Some("assistant"),
            _ => None,
        })
    });
    match role {
        Some("user") => Ok(MessageRole::User),
        Some("assistant" | "model") => Ok(MessageRole::Assistant),
        Some(_) => Err(mapping(
            "unsupported_role",
            "Claude record role is not a user or assistant role",
        )),
        None => Err(mapping(
            "missing_role",
            "Claude conversational record has no role",
        )),
    }
}

fn build_message_body(
    record: &ClaudeNativeRecord,
    role: MessageRole,
    blocks: &[ClaudeContentBlock],
) -> Result<MessageObservation, CanonicalError> {
    let mut body = MessageObservation::new(role);
    if blocks.is_empty() {
        if let Some(content) = &record.message_content {
            body = body.with_content(JsonValue::try_from_source_message_content(content).map_err(
                |error| error.with_bound_category(CanonicalFieldCategory::MessageContent),
            )?);
        }
    } else {
        for block in blocks {
            body = body.with_content_part(content_part(block)?);
        }
    }
    Ok(marked(body))
}

fn content_part(block: &ClaudeContentBlock) -> Result<ContentPart, CanonicalError> {
    match block {
        ClaudeContentBlock::Text { text } => {
            let text = text.as_deref().ok_or_else(|| {
                mapping(
                    "invalid_content_block",
                    "text content block has no text value",
                )
            })?;
            Ok(ContentPart::new(
                ContentPartKind::Text,
                JsonValue::try_from_source_message_text(text).map_err(|error| {
                    error.with_bound_category(CanonicalFieldCategory::MessageContentParts)
                })?,
            ))
        }
        // Tool parts reference their lifecycle by call id. Arguments and
        // results live once, on the linked tool observation, so a message
        // never repeats them under the tighter nested-value bounds.
        ClaudeContentBlock::ToolUse { id, name, .. } => {
            let fields = [("id", id), ("name", name)]
                .into_iter()
                .filter_map(|(key, value)| {
                    Some((key.to_owned(), JsonValue::string(value.as_deref()?)))
                })
                .collect::<Vec<_>>();
            Ok(ContentPart::new(
                ContentPartKind::ToolUse,
                JsonValue::object(fields)?,
            ))
        }
        ClaudeContentBlock::ToolResult {
            tool_use_id,
            is_error,
            is_error_present,
            ..
        } => {
            if *is_error_present && is_error.is_none() {
                return Err(mapping(
                    "invalid_content_block",
                    "tool_result error state is not boolean",
                ));
            }
            let mut fields = Vec::new();
            if let Some(tool_use_id) = tool_use_id {
                fields.push(("tool_use_id".to_owned(), JsonValue::string(tool_use_id)));
            }
            if let Some(is_error) = is_error {
                fields.push(("is_error".to_owned(), JsonValue::Bool(*is_error)));
            }
            Ok(ContentPart::new(
                ContentPartKind::ToolResult,
                JsonValue::object(fields)?,
            ))
        }
        ClaudeContentBlock::Ignored | ClaudeContentBlock::Untyped | ClaudeContentBlock::Unknown => {
            Err(mapping(
                "unknown_content_block",
                "Claude content block type is not supported",
            ))
        }
    }
}

fn emit_message(
    record: &ClaudeNativeRecord,
    options: &ClaudeCanonicalOptions,
    role: MessageRole,
    blocks: Option<&[ClaudeContentBlock]>,
    child_ordinal: &mut usize,
    observations: &mut crate::acquisition::CanonicalCollector,
) -> Result<(), CanonicalError> {
    let empty = [];
    let body = build_message_body(record, role, blocks.unwrap_or(&empty))?;
    emit_message_body(record, options, body, child_ordinal, observations)
}

fn emit_message_body(
    record: &ClaudeNativeRecord,
    options: &ClaudeCanonicalOptions,
    body: MessageObservation,
    child_ordinal: &mut usize,
    observations: &mut crate::acquisition::CanonicalCollector,
) -> Result<(), CanonicalError> {
    let has_content = body.content().is_some();
    let has_content_parts = !body.content_parts().is_empty();
    let mut builder = common_builder(
        record,
        options,
        ObservationBody::Message(body),
        ObservationStage::MessageObserved,
        None,
        *child_ordinal,
    )?;
    for path in [
        Some("message.role"),
        has_content.then_some("message.content"),
        has_content_parts.then_some("message.content_parts"),
    ]
    .into_iter()
    .flatten()
    {
        builder = builder.fact_metadata(path, FactMetadata::reported()?);
    }
    observations.push(builder.build()?)?;
    *child_ordinal += 1;
    Ok(())
}

fn emit_tool(
    record: &ClaudeNativeRecord,
    options: &ClaudeCanonicalOptions,
    block: &ClaudeContentBlock,
    child_ordinal: &mut usize,
    observations: &mut crate::acquisition::CanonicalCollector,
) -> Result<(), CanonicalError> {
    let observation = build_fitted(
        options.value_bounds,
        observations.retention(),
        CanonicalError::value_bound,
        |bounds| tool_observation(record, options, block, *child_ordinal, bounds),
    )?;
    observations.push(observation)?;
    *child_ordinal += 1;
    Ok(())
}

fn tool_observation(
    record: &ClaudeNativeRecord,
    options: &ClaudeCanonicalOptions,
    block: &ClaudeContentBlock,
    child_ordinal: usize,
    bounds: ValueBounds,
) -> Result<CanonicalObservationV2, CanonicalError> {
    let call_id = tool_call_id(block, options)?;
    let ToolBody {
        body,
        facts,
        resource_path,
    } = tool_body(block, options, bounds)?;
    // A command whose argument was replaced is not built from the source.
    let admitted = |key: &str| !body.bounded_member(BoundedTarget::Arguments, key);
    let (command_admitted, cmd_admitted) = (admitted("command"), admitted("cmd"));
    let mut builder = common_builder(
        record,
        options,
        ObservationBody::Tool(body),
        match block {
            ClaudeContentBlock::ToolUse { .. } => ObservationStage::ToolRequested,
            ClaudeContentBlock::ToolResult { .. } => ObservationStage::ToolResultReturned,
            _ => unreachable!(),
        },
        call_id,
        child_ordinal,
    )?;
    for (path, provenance) in facts {
        builder = builder.fact_metadata(path, FactMetadata::new(provenance, Sensitivity::Normal)?);
    }
    if let ClaudeContentBlock::ToolUse {
        input: Some(serde_json::Value::Object(input)),
        ..
    } = block
        && let Some(command) = input
            .get("command")
            .and_then(serde_json::Value::as_str)
            .filter(|_| command_admitted)
            .or_else(|| {
                input
                    .get("cmd")
                    .and_then(serde_json::Value::as_str)
                    .filter(|_| cmd_admitted)
            })
    {
        builder = builder
            .facet(
                "command.text",
                SemanticFacet::new(JsonValue::string(command)),
            )?
            .fact_metadata("command.text", FactMetadata::parsed()?);
    }
    if let Some(path) = resource_path {
        builder = builder
            .facet("resource.path", SemanticFacet::new(JsonValue::string(path)))?
            .fact_metadata("resource.path", FactMetadata::parsed()?);
    }
    Ok(builder.build()?)
}

struct ToolBody {
    body: ToolObservation,
    facts: Vec<(&'static str, FactProvenance)>,
    resource_path: Option<String>,
}

fn tool_body(
    block: &ClaudeContentBlock,
    options: &ClaudeCanonicalOptions,
    bounds: ValueBounds,
) -> Result<ToolBody, CanonicalError> {
    match block {
        ClaudeContentBlock::ToolUse { id: _, name, input } => {
            let mut body = ToolObservation::new();
            let mut paths = Vec::new();
            match name {
                Some(name) => {
                    body = body.with_name(name)?;
                    paths.push(("tool.name", FactProvenance::Reported));
                }
                None if options.value_bounds == ValueBounds::Strict => {
                    return Err(mapping(
                        "missing_tool_name",
                        "tool_use block has no tool name",
                    ));
                }
                None if input.is_none() => {
                    return Err(mapping(
                        INVALID_TOOL_REQUEST,
                        "tool_use block has no tool name or input",
                    ));
                }
                None => {}
            }
            let mut facet = None;
            if let Some(input) = input {
                body = with_source_arguments(
                    options.tools,
                    None,
                    name.as_deref(),
                    body,
                    input,
                    bounds,
                )?;
                facet = body
                    .arguments_or_operands()
                    .and_then(resource_path)
                    .map(ToOwned::to_owned);
                paths.push(("tool.arguments", FactProvenance::Reported));
            }
            let declare = match options.value_bounds {
                ValueBounds::Strict => declare_hooked,
                _ => declare,
            };
            Ok(ToolBody {
                body: declare(options.tools, body),
                facts: paths,
                resource_path: facet,
            })
        }
        ClaudeContentBlock::ToolResult {
            tool_use_id: _,
            content,
            is_error,
            is_error_present,
            saved,
        } => {
            if *is_error_present && is_error.is_none() {
                return Err(mapping(
                    "invalid_content_block",
                    "tool_result error state is not boolean",
                ));
            }
            let mut body = ToolObservation::new();
            let mut paths = Vec::new();
            if let Some(content) = content {
                // Claude Code stores most output as `[{"type":"text","text":...}]`.
                let joined = content
                    .as_array()
                    .and_then(|blocks| joined_texts(blocks, &["text"], "\n"));
                body = match saved {
                    Some(saved) => with_saved_result(body, content, saved, bounds)?,
                    None => with_joined_result(body, joined.as_ref(), content, bounds)?,
                };
                paths.push((
                    "tool.result",
                    if joined.is_some() {
                        FactProvenance::Derived
                    } else {
                        FactProvenance::Reported
                    },
                ));
            }
            if let Some(is_error) = is_error {
                body = body.with_is_error(*is_error);
                paths.push(("tool.is_error", FactProvenance::Reported));
            }
            if paths.is_empty() {
                return Err(mapping(
                    "invalid_tool_result",
                    "tool_result block has no result or error state",
                ));
            }
            Ok(ToolBody {
                body,
                facts: paths,
                resource_path: None,
            })
        }
        _ => Err(mapping(
            "unsupported_tool_block",
            "content block is not a tool lifecycle fact",
        )),
    }
}

/// The block's correlation. One without a usable id is linked to nothing,
/// except in a hook journal, where it fails.
fn tool_call_id(
    block: &ClaudeContentBlock,
    options: &ClaudeCanonicalOptions,
) -> Result<Option<CorrelationIds>, CanonicalError> {
    let value = match block {
        ClaudeContentBlock::ToolUse { id, .. } => id.as_deref(),
        ClaudeContentBlock::ToolResult { tool_use_id, .. } => tool_use_id.as_deref(),
        _ => None,
    };
    if value.is_none() && options.value_bounds == ValueBounds::Strict {
        return Err(mapping(
            "missing_tool_id",
            "tool block has no source call id",
        ));
    }
    tool_correlation(value)
}

fn common_builder(
    record: &ClaudeNativeRecord,
    options: &ClaudeCanonicalOptions,
    body: ObservationBody,
    stage: ObservationStage,
    correlation: Option<CorrelationIds>,
    child_ordinal: usize,
) -> Result<ObservationBuilder, CanonicalError> {
    let mut source_provenance = SourceProvenance::new(
        IngestionMode::SessionStore,
        options.adapter.0,
        options.adapter.1,
        Fidelity::PartialStructured,
    )?
    .with_source_sequence(record.source_sequence);
    if let Some(session_id) = &record.session_id {
        source_provenance =
            source_provenance.with_identity_source_sequence(session_id, record.source_sequence)?;
    }
    if let Some(id) = &record.journal_id {
        source_provenance = source_provenance.with_native_id(id)?;
    }
    let mut builder = CanonicalObservationV2::builder(
        body,
        stage,
        options.observed_at.clone(),
        source_provenance,
    )
    .sequence(record.source_sequence)
    .capability_context(capabilities());
    if let Some(session_id) = &record.session_id {
        builder = builder.session_id(CorrelationId::source_reported(session_id)?);
    }
    if let Some(correlation) = correlation {
        builder = builder.correlation(correlation);
    }
    if let Some(timestamp) = &record.timestamp
        && let Ok(timestamp) = SourceTimestamp::new(timestamp)
    {
        builder = builder.occurred_at(timestamp);
    }
    builder = builder.child_ordinal(
        u32::try_from(child_ordinal)
            .map_err(|_| mapping("child_ordinal_overflow", "too many observations in record"))?,
    );
    Ok(builder)
}

fn capabilities() -> CapabilityContext {
    CapabilityContext::new()
        .with_override(CapabilityId::ToolCall, CapabilityAvailability::Supported)
        .with_override(
            CapabilityId::ToolExecution,
            CapabilityAvailability::Unsupported,
        )
        .with_override(CapabilityId::UserContext, CapabilityAvailability::Supported)
}

fn resource_path(value: &JsonValue) -> Option<&str> {
    match value {
        JsonValue::Object(fields) => match fields.get("file_path") {
            Some(JsonValue::String(path)) => Some(path),
            _ => None,
        },
        _ => None,
    }
}

#[cfg(test)]
mod tests;
