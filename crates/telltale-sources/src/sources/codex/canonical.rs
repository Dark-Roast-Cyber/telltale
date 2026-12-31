//! Maps native Codex records to Canonical Observation v2. Reached only through
//! the acquisition router.

use serde_json::Value;
use telltale_schema::clients::{ClientId, NativeSource};
use telltale_schema::observation::{
    CanonicalFieldCategory, CanonicalObservationV2, CapabilityAvailability, CapabilityContext,
    CapabilityId, ContentPart, ContentPartKind, CorrelationId, CorrelationIds, FactMetadata,
    FactProvenance, Fidelity, IngestionMode, JsonValue, LOCAL_MAX_ARRAY_ITEMS, LOCAL_MAX_KEY_BYTES,
    MessageObservation, MessageRole, ObservationBody, ObservationBuilder, ObservationStage,
    ObservedAt, SemanticFacet, Sensitivity, SourceProvenance, SourceTimestamp, ToolKind,
    ToolObservation, ToolOperation, ToolStatus, shell_quoted_argv,
};

use telltale_schema::observation::BoundedTarget;

use crate::acquisition::containment::UNUSABLE_RECORD_ID;
use crate::acquisition::transcript::user_message_holds_element;
use crate::acquisition::{
    CanonicalError, Reading, RecordProjection, RecordProjector, Retention, SourceRoom, mapping,
    readable_text,
};
use crate::sources::tool_correlation;
use crate::tool_operation::{
    ResultText, ToolParts, ValueBounds, build_fitted, build_message_parts, declare_in,
    joined_texts, with_joined_result, with_searchable_text, with_source_arguments,
    with_source_result,
};

use super::native::{
    CodexContentBlock, CodexNativeRecord, CodexToolFields, is_known_codex_discriminator,
    legacy_message_group,
};

#[derive(Clone)]
pub(crate) struct CodexCanonicalOptions {
    pub(crate) observed_at: ObservedAt,
    pub(crate) room: SourceRoom,
}

impl CodexCanonicalOptions {
    pub(crate) fn new(observed_at: ObservedAt) -> Self {
        Self {
            observed_at,
            room: telltale_schema::observation::SourceScale::FLOOR.into(),
        }
    }
}

/// Map each record on its own. A record whose type, completed item or content
/// part this adapter does not map, or whose own values exceed a canonical
/// bound, is quarantined so one record cannot blind the whole session.
/// What of it maps by itself is kept. A missing owner and the source-wide
/// retained budget still fail the source.
pub(crate) fn project_codex_native_records(
    records: &[CodexNativeRecord],
    options: &CodexCanonicalOptions,
) -> Result<RecordProjection, CanonicalError> {
    let map = |projector: &mut RecordProjector<'_>| {
        projector.owned_by_file();
        let mut index = 0;
        while index < records.len() {
            if let Some((raw, end)) = legacy_message_group(records, index) {
                if !project_unit(&records[raw], options, projector)? {
                    // A quarantined raw message cannot hide usable legacy text.
                    for (offset, record) in records[index..end].iter().enumerate() {
                        if index + offset != raw {
                            project_unit(record, options, projector)?;
                        }
                    }
                }
                index = end;
            } else {
                // An unmatched event run is visited once, not rescanned for every
                // event while looking for an adjacent raw response.
                let end = if records[index].is_legacy_agent_message() {
                    index
                        + records[index..]
                            .iter()
                            .take_while(|record| record.is_legacy_agent_message())
                            .count()
                } else {
                    index + 1
                };
                for record in &records[index..end] {
                    project_unit(record, options, projector)?;
                }
                index = end;
            }
        }
        Ok(())
    };
    let mut projection = RecordProjector::project(options.room, quarantine_code, false, map)?;
    projection
        .quarantined
        .sort_by_key(|record| record.source_sequence);
    projection
        .bounded
        .sort_by_key(|record| record.source_sequence);
    Ok(projection)
}

fn project_unit(
    record: &CodexNativeRecord,
    options: &CodexCanonicalOptions,
    projector: &mut RecordProjector<'_>,
) -> Result<bool, CanonicalError> {
    projector.record(record.source_sequence, |reading, unit| match reading {
        Reading::Whole => project_record(record, options, unit),
        Reading::Parts => project_parts(record, options, unit),
    })
}

fn quarantine_code(error: &CanonicalError) -> Option<&'static str> {
    match error {
        CanonicalError::Mapping { code, .. }
            if matches!(
                *code,
                "unknown_discriminator"
                    | "unknown_content_block"
                    | "unsupported_completed_item"
                    | "foreign_thread_item"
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

fn project_record(
    record: &CodexNativeRecord,
    options: &CodexCanonicalOptions,
    observations: &mut crate::acquisition::CanonicalCollector,
) -> Result<(), CanonicalError> {
    if record.auxiliary || record.mirrored {
        return Ok(());
    }
    // Every item repeats the root session, so one without room goes without.
    let without_root;
    let mut record = record;
    if observations.retention() == Retention::Small && record.root_session_id.is_some() {
        without_root = CodexNativeRecord {
            root_session_id: None,
            ..record.clone()
        };
        record = &without_root;
    }
    if let Some(code) = record.quarantine {
        return Err(mapping(
            code,
            "Codex record is recognized but not mapped by this adapter",
        ));
    }
    if record.discriminator.as_deref().is_some_and(|kind| {
        !(is_known_codex_discriminator(kind)
            || is_known_canonical_discriminator(kind)
            // Only a completed item, one with ids of no use too.
            || kind == "plan"
                && (record.completed.is_some() || record.contained == Some(UNUSABLE_RECORD_ID)))
    }) {
        return Err(mapping(
            "unknown_discriminator",
            "explicit Codex record discriminator is not supported",
        ));
    }

    if record.session_metadata {
        return Ok(());
    }

    let mut child_ordinal = 0;
    if let Some(blocks) = record.blocks.as_deref().filter(|blocks| !blocks.is_empty()) {
        if blocks
            .iter()
            .any(|block| matches!(block, CodexContentBlock::Unknown))
        {
            return Err(mapping(
                "unknown_content_block",
                "Codex content block type is not supported",
            ));
        }

        let has_tool = blocks.iter().any(CodexContentBlock::is_tool);
        let has_text = blocks
            .iter()
            .any(|block| matches!(block, CodexContentBlock::Text { .. }));
        let role = if has_text || is_message_record(record) || has_tool_context_role(record) {
            Some(canonical_role(record)?)
        } else {
            None
        };
        let message_required = role.is_some_and(|role| {
            !(role == MessageRole::User
                && !blocks.is_empty()
                && blocks.iter().all(CodexContentBlock::is_tool_result))
        });

        if message_required {
            emit_message(
                record,
                options,
                role.expect("message role"),
                blocks,
                &mut child_ordinal,
                observations,
            )?;
        }
        for block in blocks {
            if let Some((fields, stage)) = block_tool(block)? {
                emit_tool(
                    record,
                    options,
                    fields,
                    stage,
                    &mut child_ordinal,
                    observations,
                )?;
            }
        }
        if message_required || has_tool {
            return Ok(());
        }
        return Err(mapping(
            "unsupported_record",
            "Codex record does not describe a supported message or tool",
        ));
    }

    match record.discriminator.as_deref() {
        Some(
            "user_message" | "user" | "agent_message" | "assistant_message" | "assistant"
            | "gemini" | "model" | "text" | "message" | "plan",
        ) => emit_message(
            record,
            options,
            canonical_role(record)?,
            &[],
            &mut child_ordinal,
            observations,
        ),
        Some(
            "tool_call" | "custom_tool_call" | "function_call" | "web_search_call"
            | "local_shell_call",
        ) => emit_tool(
            record,
            options,
            record.tool.clone(),
            ObservationStage::ToolRequested,
            &mut child_ordinal,
            observations,
        ),
        Some("tool_result" | "custom_tool_call_output" | "function_call_output") => {
            let tool = &record.tool;
            let retention = observations.retention();
            // The request holds the arguments, so the result does not hold
            // them again.
            let returned = CodexToolFields {
                arguments: tool.arguments.clone().filter(|_| !tool.requested_by_item),
                ..tool.clone()
            };
            if tool.requested_by_item {
                // The request shares the result's ordinal, as the stages of
                // one call do, so the result keeps its identity.
                let request = CodexToolFields {
                    name: tool.name.clone(),
                    arguments: tool.arguments.clone(),
                    call_id: tool.call_id.clone(),
                    requested_by_item: true,
                    completed_mcp: true,
                    ..CodexToolFields::default()
                };
                observations.push(fitted_tool_observation(
                    record,
                    options,
                    &request,
                    ObservationStage::ToolRequested,
                    child_ordinal,
                    retention,
                )?)?;
            }
            let result = fitted_tool_observation(
                record,
                options,
                &returned,
                ObservationStage::ToolResultReturned,
                child_ordinal,
                retention,
            )?;
            let repeated = tool
                .structured_repeated
                .iter()
                .any(|block| reads_result_block(&result, *block));
            observations.push(result)?;
            child_ordinal += 1;

            // A completed MCP call's structured content is a result of its
            // own, under its own budget, unless a text block that repeats it
            // is still read in the content.
            let Some(structured) = &tool.structured_text else {
                return Ok(());
            };
            if repeated {
                return Ok(());
            }
            let fields = CodexToolFields {
                arguments: None,
                result: Some(Value::String(structured.clone())),
                ..tool.clone()
            };
            emit_tool(
                record,
                options,
                fields,
                ObservationStage::ToolResultReturned,
                &mut child_ordinal,
                observations,
            )
        }
        Some("tool") => {
            let is_result = record.tool.result_present
                || record.tool.error_present
                || matches!(record.tool.status.as_deref(), Some("completed" | "error"));
            emit_tool(
                record,
                options,
                record.tool.clone(),
                if is_result {
                    ObservationStage::ToolResultReturned
                } else {
                    ObservationStage::ToolRequested
                },
                &mut child_ordinal,
                observations,
            )
        }
        _ => Err(mapping(
            "unsupported_record",
            "Codex record does not describe a supported message or tool",
        )),
    }
}

/// The calls and results of a record that map by themselves, and its readable
/// text where the record tells whose it is.
fn project_parts(
    record: &CodexNativeRecord,
    options: &CodexCanonicalOptions,
    observations: &mut crate::acquisition::CanonicalCollector,
) -> Result<(), CanonicalError> {
    let Some(blocks) = record.blocks.as_deref().filter(|blocks| !blocks.is_empty()) else {
        let mut record = record.clone();
        record.tool.is_error_present = record.tool.is_error.is_some();
        let projected = project_record(&record, options, observations);
        // The request of an item is kept, whatever is wrong with its result.
        return projected.or_else(|error| match observations.is_empty() {
            true => Err(error),
            false => Ok(()),
        });
    };
    let mut child_ordinal = 0;
    let text = readable_text(blocks.iter().map(|block| match block {
        CodexContentBlock::Text { text } => text.as_deref(),
        _ => None,
    }));
    if let (Ok(role), Some(_)) = (canonical_role(record), &text) {
        let text = [CodexContentBlock::Text { text }];
        let _ = emit_message(
            record,
            options,
            role,
            &text,
            &mut child_ordinal,
            observations,
        );
    }
    for block in blocks {
        if let Ok(Some((mut fields, stage))) = block_tool(block) {
            fields.is_error_present = fields.is_error.is_some();
            let _ = emit_tool(
                record,
                options,
                fields,
                stage,
                &mut child_ordinal,
                observations,
            );
        }
    }
    Ok(())
}

fn is_known_canonical_discriminator(kind: &str) -> bool {
    matches!(kind, "function_call" | "function_call_output")
}

fn is_message_record(record: &CodexNativeRecord) -> bool {
    matches!(
        record.discriminator.as_deref(),
        Some(
            "user_message"
                | "user"
                | "assistant_message"
                | "agent_message"
                | "assistant"
                | "gemini"
                | "model"
                | "text"
                | "message"
                | "plan"
        )
    )
}

fn has_tool_context_role(record: &CodexNativeRecord) -> bool {
    record.role.is_some()
        && record
            .discriminator
            .as_deref()
            .is_some_and(|kind| matches!(kind, "tool_call" | "tool_result"))
}

/// The element Codex wraps a command the user ran from the prompt in, with
/// its output, when it stores the pair as a user message.
const HARNESS_OUTPUT_ELEMENTS: [&str; 1] = ["user_shell_command"];

/// Marks a user message that holds harness output rather than only a prompt: one of
/// [`HARNESS_OUTPUT_ELEMENTS`], by the shared element rule.
fn marked(body: MessageObservation) -> MessageObservation {
    let holds = user_message_holds_element(&body, &HARNESS_OUTPUT_ELEMENTS);
    body.holding_harness_output(holds)
}

fn canonical_role(record: &CodexNativeRecord) -> Result<MessageRole, CanonicalError> {
    let role = record.role.as_deref().or_else(|| {
        record.discriminator.as_deref().and_then(|kind| match kind {
            "user_message" | "user" => Some("user"),
            "agent_message" | "assistant_message" | "assistant" | "gemini" | "model" => {
                Some("assistant")
            }
            _ => None,
        })
    });
    match role {
        Some("system") => Ok(MessageRole::System),
        Some("developer") => Ok(MessageRole::Developer),
        Some("user") => Ok(MessageRole::User),
        Some("assistant" | "model") => Ok(MessageRole::Assistant),
        Some(_) => Err(mapping(
            "unsupported_role",
            "Codex record role is not a supported message role",
        )),
        None => Err(mapping(
            "missing_role",
            "Codex conversational record has no role",
        )),
    }
}

fn build_message_body(
    record: &CodexNativeRecord,
    role: MessageRole,
    blocks: &[CodexContentBlock],
    tools: ToolParts,
) -> Result<MessageObservation, CanonicalError> {
    let mut body = MessageObservation::new(role);
    if blocks.is_empty() {
        if let Some(content) = &record.message_content {
            body = body.with_content(JsonValue::try_from_source_message_content(content).map_err(
                |error| error.with_bound_category(CanonicalFieldCategory::MessageContent),
            )?);
        }
    } else if let Some(text) = joined_text_parts(blocks) {
        body = body.with_content_part(text_part(&text)?);
    } else {
        for block in blocks {
            body = body.with_content_part(content_part(block, tools)?);
        }
    }
    Ok(marked(body))
}

/// Codex writes one text part for each text input of a turn, however many
/// there are. A text-only message with more parts than an observation holds
/// is one text part instead: its parts in order joined by newlines, empty
/// parts included, which is the text the message selectors read from separate
/// parts, within the same text budgets. A message within the part limit keeps
/// its parts. A harness-output tag split across parts (`<user_shell` then
/// `_command>`) is recognized while the parts are separate but not once they
/// are joined, so a transcript lists that message as a user message; detection
/// is unaffected.
fn joined_text_parts(blocks: &[CodexContentBlock]) -> Option<String> {
    if blocks.len() <= LOCAL_MAX_ARRAY_ITEMS {
        return None;
    }
    let texts = blocks
        .iter()
        .map(|block| match block {
            CodexContentBlock::Text { text } => text.as_deref(),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()?;
    Some(texts.join("\n"))
}

fn text_part(text: &str) -> Result<ContentPart, CanonicalError> {
    Ok(ContentPart::new(
        ContentPartKind::Text,
        JsonValue::try_from_source_message_text(text).map_err(|error| {
            error.with_bound_category(CanonicalFieldCategory::MessageContentParts)
        })?,
    ))
}

fn content_part(
    block: &CodexContentBlock,
    tools: ToolParts,
) -> Result<ContentPart, CanonicalError> {
    match block {
        CodexContentBlock::Text { text } => text_part(text.as_deref().ok_or_else(|| {
            mapping(
                "invalid_content_block",
                "text content block has no text value",
            )
        })?),
        CodexContentBlock::ToolUse {
            id,
            name,
            input,
            input_present,
        } => {
            let mut fields = Vec::new();
            if let Some(id) = id {
                fields.push(("id".to_owned(), JsonValue::string(id)));
            }
            if let Some(name) = name {
                fields.push(("name".to_owned(), JsonValue::string(name)));
            }
            if tools == ToolParts::Values
                && *input_present
                && let Some(input) = input
            {
                fields.push((
                    "input".to_owned(),
                    value_to_json(input, CanonicalFieldCategory::MessageContentParts)?,
                ));
            }
            Ok(ContentPart::new(
                ContentPartKind::ToolUse,
                JsonValue::object(fields)?,
            ))
        }
        CodexContentBlock::ToolResult {
            call_id,
            result,
            result_present,
            is_error,
            is_error_present,
        } => {
            if *is_error_present && is_error.is_none() {
                return Err(mapping(
                    "invalid_content_block",
                    "tool result error state is not boolean",
                ));
            }
            let mut fields = Vec::new();
            if let Some(call_id) = call_id {
                fields.push(("tool_use_id".to_owned(), JsonValue::string(call_id)));
            }
            if tools == ToolParts::Values
                && *result_present
                && let Some(result) = result
            {
                fields.push((
                    "content".to_owned(),
                    value_to_json(result, CanonicalFieldCategory::MessageContentParts)?,
                ));
            }
            if let Some(is_error) = is_error {
                fields.push(("is_error".to_owned(), JsonValue::Bool(*is_error)));
            }
            Ok(ContentPart::new(
                ContentPartKind::ToolResult,
                JsonValue::object(fields)?,
            ))
        }
        CodexContentBlock::Unknown => Err(mapping(
            "unknown_content_block",
            "Codex content block type is not supported",
        )),
    }
}

fn block_tool(
    block: &CodexContentBlock,
) -> Result<Option<(CodexToolFields, ObservationStage)>, CanonicalError> {
    match block {
        CodexContentBlock::ToolUse {
            id, name, input, ..
        } => Ok(Some((
            CodexToolFields {
                name: name.clone(),
                arguments: input.clone(),
                call_id: id.clone(),
                ..CodexToolFields::default()
            },
            ObservationStage::ToolRequested,
        ))),
        CodexContentBlock::ToolResult {
            call_id,
            result,
            result_present,
            is_error,
            is_error_present,
        } => Ok(Some((
            CodexToolFields {
                call_id: call_id.clone(),
                result: result.clone(),
                result_present: *result_present,
                is_error: *is_error,
                is_error_present: *is_error_present,
                ..CodexToolFields::default()
            },
            ObservationStage::ToolResultReturned,
        ))),
        CodexContentBlock::Text { .. } => Ok(None),
        CodexContentBlock::Unknown => Err(mapping(
            "unknown_content_block",
            "Codex content block type is not supported",
        )),
    }
}

fn emit_message(
    record: &CodexNativeRecord,
    options: &CodexCanonicalOptions,
    role: MessageRole,
    blocks: &[CodexContentBlock],
    child_ordinal: &mut usize,
    observations: &mut crate::acquisition::CanonicalCollector,
) -> Result<(), CanonicalError> {
    let has_tool_parts = blocks.iter().any(CodexContentBlock::is_tool);
    let observation = build_message_parts(has_tool_parts, observations.retention(), |tools| {
        build_message(record, options, role, blocks, *child_ordinal, tools)
    })?;
    observations.push(observation)?;
    *child_ordinal += 1;
    Ok(())
}

fn build_message(
    record: &CodexNativeRecord,
    options: &CodexCanonicalOptions,
    role: MessageRole,
    blocks: &[CodexContentBlock],
    child_ordinal: usize,
    tools: ToolParts,
) -> Result<CanonicalObservationV2, CanonicalError> {
    let body = build_message_body(record, role, blocks, tools)?;
    let has_content = body.content().is_some();
    let has_content_parts = !body.content_parts().is_empty();
    let mut builder = common_builder(
        record,
        options,
        ObservationBody::Message(body),
        ObservationStage::MessageObserved,
        None,
        child_ordinal,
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
    Ok(builder.build()?)
}

fn emit_tool(
    record: &CodexNativeRecord,
    options: &CodexCanonicalOptions,
    fields: CodexToolFields,
    stage: ObservationStage,
    child_ordinal: &mut usize,
    observations: &mut crate::acquisition::CanonicalCollector,
) -> Result<(), CanonicalError> {
    let observation = fitted_tool_observation(
        record,
        options,
        &fields,
        stage,
        *child_ordinal,
        observations.retention(),
    )?;
    observations.push(observation)?;
    *child_ordinal += 1;
    Ok(())
}

fn fitted_tool_observation(
    record: &CodexNativeRecord,
    options: &CodexCanonicalOptions,
    fields: &CodexToolFields,
    stage: ObservationStage,
    child_ordinal: usize,
    retention: Retention,
) -> Result<CanonicalObservationV2, CanonicalError> {
    build_fitted(
        ValueBounds::Replace,
        retention,
        CanonicalError::value_bound,
        |bounds| {
            let view = CommandView::Quoted;
            tool_observation(record, options, fields, stage, child_ordinal, bounds, view)
        },
    )
}

/// Whether text rules read the content block `block` of the observation's tool
/// result: the result is one string, or a list that still has the block's
/// text. Bounds can replace an oversized result or block, so callers pass the
/// observation as built rather than the native value.
fn reads_result_block(observation: &CanonicalObservationV2, block: usize) -> bool {
    let ObservationBody::Tool(tool) = observation.body() else {
        return false;
    };
    match tool.result() {
        Some(JsonValue::String(_)) => true,
        Some(JsonValue::Array(blocks)) => blocks
            .get(block)
            .is_some_and(|block| block.content_block_text().is_some()),
        _ => false,
    }
}

/// Whether an argv, or the one command of a script, is also given as a command.
#[derive(Clone, Copy, PartialEq)]
enum CommandView {
    Quoted,
    /// It has no room beside what else the record holds.
    Omitted,
    /// It has no room beside the script or the JSON text that holds it.
    InText,
}

fn tool_observation(
    record: &CodexNativeRecord,
    options: &CodexCanonicalOptions,
    fields: &CodexToolFields,
    stage: ObservationStage,
    child_ordinal: usize,
    bounds: ValueBounds,
    view: CommandView,
) -> Result<CanonicalObservationV2, CanonicalError> {
    if fields.is_error_present && fields.is_error.is_none() {
        return Err(mapping(
            "invalid_tool_result",
            "tool error state is not boolean",
        ));
    }

    let generic = record.discriminator.as_deref() == Some("tool");
    let hosted_search = record.discriminator.as_deref() == Some("web_search_call");
    let local_shell = record.discriminator.as_deref() == Some("local_shell_call");
    let requested = stage == ObservationStage::ToolRequested;
    let source_error =
        !hosted_search && (fields.error_present || fields.status.as_deref() == Some("error"));
    let has_result = fields.result_present || fields.error_present;
    let has_explicit_body = fields.name.is_some()
        || fields.arguments.is_some()
        || fields.result.is_some()
        || fields.is_error.is_some();

    if stage == ObservationStage::ToolResultReturned
        && !has_result
        && !generic
        && !fields.completed_command
        && !fields.completed_mcp
        && !fields.completed_search
        && fields.is_error.is_none()
    {
        return Err(mapping(
            "invalid_tool_result",
            "tool result has no returned value or error state",
        ));
    }

    let mut body = ToolObservation::new();
    let mut paths = Vec::new();
    if let Some(name) = &fields.name {
        body = body.with_name(name)?;
        paths.push((
            "tool.name",
            if hosted_search || local_shell || fields.completed_search {
                FactProvenance::Parsed
            } else if fields.completed_mcp {
                FactProvenance::Derived
            } else {
                FactProvenance::Reported
            },
        ));
    }
    let encoded = fields.arguments.as_ref();
    let encoded = encoded.filter(|_| local_shell || fields.completed_command);
    let encoded = encoded.and_then(long_argv_text);
    let arguments = encoded.as_ref().or(fields.arguments.as_ref());
    if let Some(arguments) = arguments {
        body = with_source_arguments(
            super::tools::TOOLS,
            fields.namespace.as_deref(),
            encoded
                .as_ref()
                .map_or(fields.name.as_deref(), |_| Some("shell")),
            body,
            arguments,
            bounds,
        )?;
        paths.push(("tool.arguments", FactProvenance::Reported));
    }
    if let Some(result) = &fields.result {
        body = if fields.completed_search {
            with_source_result(body, result, ResultText::Structured, bounds)?
        } else {
            with_tool_result(body, result, bounds)?
        };
        let searchable = body
            .result()
            .filter(|_| !replaced_in(&body, BoundedTarget::Result))
            .and_then(|result| {
                if fields.completed_file_change {
                    file_change_searchable_result(result)
                } else if fields.completed_search {
                    search_results_searchable_result(result)
                } else {
                    None
                }
            });
        if let Some(text) = searchable {
            body = searchable_or_omitted(body, BoundedTarget::SearchableResult, &text, bounds)?;
            if body.searchable_result().is_some() {
                paths.push(("tool.searchable_result", FactProvenance::Parsed));
            }
        }
        paths.push(("tool.result", FactProvenance::Reported));
    } else if let Some(error) = &fields.error {
        body = with_source_result(body, error, ResultText::Structured, bounds)?;
        paths.push(("tool.result", FactProvenance::Reported));
    }
    // Searchable text is derived from validated values, never from a field
    // with replaced values; fitting the result can replace arguments too. A
    // text over its own bound is omitted and recorded.
    if (hosted_search || fields.completed_search)
        && !replaced_in(&body, BoundedTarget::Arguments)
        && let Some(text) = body.arguments().and_then(web_search_searchable_arguments)
    {
        body = with_searchable_text(body, BoundedTarget::SearchableArguments, &text, bounds)?;
        if body.searchable_arguments().is_some() {
            paths.push(("tool.searchable_arguments", FactProvenance::Parsed));
        }
    }
    // A direct call's arguments are JSON text, which argument text rules read.
    // An item and a local shell call hold them as a value, so such a request
    // carries that text as well: of the members it keeps, so no value hides
    // the others.
    let text = match arguments {
        Some(Value::Object(members)) if fields.requested_by_item && requested || local_shell => {
            let kept = members
                .iter()
                .filter(|(key, _)| {
                    !body.bounded_member(BoundedTarget::Arguments, key) && is_member_name(key)
                })
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect::<serde_json::Map<_, _>>();
            (members.is_empty() || !kept.is_empty()).then(|| Value::Object(kept).to_string())
        }
        Some(arguments) if fields.requested_by_item && requested => {
            (!replaced_in(&body, BoundedTarget::Arguments)).then(|| arguments.to_string())
        }
        _ => None,
    };
    if let Some(text) = text {
        body = searchable_or_omitted(body, BoundedTarget::SearchableArguments, &text, bounds)?;
        if body.searchable_arguments().is_some() {
            paths.push(("tool.searchable_arguments", FactProvenance::Derived));
        }
    }
    if let Some(is_error) = fields.is_error {
        body = body.with_is_error(is_error);
        paths.push(("tool.is_error", FactProvenance::Reported));
    }
    if let Some(exit_code) = fields.exit_code {
        body = body.with_exit_code(exit_code);
        paths.push(("tool.exit_code", FactProvenance::Reported));
    }
    let completed = fields.completed_command
        || fields.completed_mcp && !requested
        || fields.completed_file_change;
    if completed && fields.status.is_some() {
        body = body.with_reported_status(match fields.status.as_deref() {
            Some("completed") => ToolStatus::Succeeded,
            Some("failed") => ToolStatus::Failed,
            Some("declined") => ToolStatus::Denied,
            _ => {
                return Err(mapping(
                    "invalid_command_status",
                    "completed tool requires terminal status",
                ));
            }
        });
        paths.push(("tool.reported_status", FactProvenance::Reported));
    } else if source_error {
        body = body.with_reported_status(ToolStatus::Failed);
        paths.push(("tool.reported_status", FactProvenance::Reported));
    } else if generic && (!has_explicit_body || !has_result && fields.is_error.is_none())
        || (completed || fields.completed_search) && !has_result
    {
        // The source reports a state but not a success/failure fact. Unknown is
        // only a structural minimum for the Tool body; it is not execution
        // telemetry or an inferred completion status. A completed search with
        // no results is one: Codex completes the item for a failed search too.
        // So is another item whose status is none that Codex writes.
        body = body.with_reported_status(ToolStatus::Unknown);
        paths.push(("tool.reported_status", FactProvenance::Parsed));
    }

    if paths.is_empty() {
        return Err(mapping(
            "invalid_tool_request",
            "tool record has no canonical tool fact",
        ));
    }

    // Completed commands and file changes carry no tool name; their records
    // say what they are. Their operands are in the facets and the result.
    let body = if fields.completed_command {
        body.with_operation(ToolOperation::new(ToolKind::Shell))
    } else if fields.completed_file_change {
        body.with_operation(ToolOperation::new(ToolKind::FileWrite))
    } else {
        declare_in(super::tools::TOOLS, body, fields.namespace.as_deref())
    };
    // An argv alone is the arguments of a completed command, and the `command`
    // member of a local shell call's.
    let argv_whole = if local_shell {
        !body.bounded_member(BoundedTarget::Arguments, "command")
    } else {
        fields.completed_command && !replaced_in(&body, BoundedTarget::Arguments)
    };
    let argv = body.arguments_or_operands().filter(|_| argv_whole);
    let long_argv = fields.arguments.as_ref().and_then(Value::as_array);
    let long_argv = long_argv.filter(|_| encoded.is_some()).map(|words| {
        let words = words.iter().filter_map(Value::as_str);
        JsonValue::array(words.map(JsonValue::string).collect::<Vec<_>>())
    });
    let argv = argv.and_then(|arguments| match arguments {
        JsonValue::Object(members) => members.get("command"),
        arguments => long_argv.as_ref().or(Some(arguments)),
    });
    let mut quoted = argv.and_then(shell_quoted_argv);
    // Older versions wrote the argv of a `shell` call as JSON text. Without room
    // for the command, rules read that text.
    let in_text = quoted.is_none();
    if in_text
        && view == CommandView::Quoted
        && body.operation().map(ToolOperation::kind) == Some(ToolKind::Shell)
        && !body.bounded_member(BoundedTarget::Arguments, "command")
        && let Some(arguments) = fields.arguments.as_ref().and_then(parsed_argument_view)
        && let Some(words) = arguments.get("command").and_then(Value::as_array)
        && let Some(words) = words.iter().map(Value::as_str).collect::<Option<Vec<_>>>()
        && !words.is_empty()
    {
        quoted = argv_command(&words);
    }
    let body = match quoted.take_if(|_| view == CommandView::Omitted) {
        Some(command) => {
            body.with_omitted_searchable(BoundedTarget::SearchableArguments, command.len())
        }
        None => body,
    };
    // Facets are never built from an argument that was replaced.
    let admitted = |key: &str| !body.bounded_member(BoundedTarget::Arguments, key);
    let admitted_keys = ["command", "cmd"].map(|key| (key, admitted(key)));
    let path_admitted = admitted("file_path");
    // A script that writes out one command says which one it runs. Of several, none
    // is the command of the call, and the script itself is no shell input.
    let script = body.operation().filter(|script| script.replaces_command());
    let script_command = match script.map(|script| script.commands()) {
        Some([command]) if view != CommandView::InText => Some(command.clone()),
        _ => None,
    };
    let is_script = script.is_some();
    let mut builder = common_builder(
        record,
        options,
        ObservationBody::Tool(body),
        stage,
        tool_correlation(fields.call_id.as_deref())?,
        child_ordinal,
    )?;
    for (path, provenance) in paths {
        if path == "tool.searchable_arguments" && view == CommandView::Omitted {
            continue;
        }
        builder = builder.fact_metadata(path, FactMetadata::new(provenance, Sensitivity::Normal)?);
    }

    if fields.completed_command {
        builder = builder
            .facet(
                "tool.output_fidelity",
                SemanticFacet::new(JsonValue::string(
                    fields.output_fidelity.expect("native output fidelity"),
                )),
            )?
            .fact_metadata("tool.output_fidelity", FactMetadata::parsed()?);
        if let Some(cwd) = &fields.cwd {
            builder = builder
                .facet("resource.path", SemanticFacet::new(JsonValue::string(cwd)))?
                .fact_metadata("resource.path", FactMetadata::reported()?);
        }
    }

    if (fields.completed_command || fields.completed_file_change || hosted_search)
        && let Some(status) = &fields.status
    {
        builder = builder
            .facet(
                "tool.source_status",
                SemanticFacet::new(JsonValue::string(status)),
            )?
            .fact_metadata("tool.source_status", FactMetadata::reported()?);
    }

    let argument_view = fields.arguments.as_ref().and_then(parsed_argument_view);
    let of_script = script_command.is_some();
    let command = fields.command.clone().or(script_command).or_else(|| {
        argument_command(fields.arguments.as_ref(), argument_view.as_ref(), |key| {
            !is_script && admitted_keys.contains(&(key, true))
        })
    });
    let has_command = command.is_some();
    if let Some(command) = command {
        builder = builder
            .facet(
                "command.text",
                SemanticFacet::new(JsonValue::string(command)),
            )?
            .fact_metadata("command.text", FactMetadata::parsed()?);
    }
    if let Some(path) = argument_view
        .as_ref()
        .filter(|_| path_admitted)
        .and_then(|arguments| argument_string(arguments, "file_path"))
    {
        builder = builder
            .facet("resource.path", SemanticFacet::new(JsonValue::string(path)))?
            .fact_metadata("resource.path", FactMetadata::parsed()?);
    }

    // Completed commands and local shell calls report argv only. A shell-quoted
    // rendering gives command selectors a view of it; argv stays structured.
    let Some(command) = quoted.filter(|_| !has_command) else {
        return match builder.build() {
            Err(error) if error.bound_dimension().is_some() && of_script => tool_observation(
                record,
                options,
                fields,
                stage,
                child_ordinal,
                bounds,
                CommandView::InText,
            ),
            built => Ok(built?),
        };
    };
    let built = builder
        .facet(
            "command.text",
            SemanticFacet::new(JsonValue::string(command)),
        )?
        .fact_metadata(
            "command.text",
            FactMetadata::new(FactProvenance::Derived, Sensitivity::Normal)?,
        )
        .build();
    match built {
        // Beside what else the record holds it can be too long: it is then
        // left out and recorded, rather than rejecting the record. The first
        // attempt can fail on the arguments' text alone, which the next one
        // leaves out.
        Err(error)
            if error.bound_dimension().is_some() && (in_text || bounds != ValueBounds::Replace) =>
        {
            tool_observation(
                record,
                options,
                fields,
                stage,
                child_ordinal,
                bounds,
                match in_text {
                    true => CommandView::InText,
                    false => CommandView::Omitted,
                },
            )
        }
        built => Ok(built?),
    }
}

/// The arguments of a shell call as JSON text, as the `shell` tool holds the same
/// argv, where the argv is over the bounds of a value: such a text has the budget
/// of a command. A completed command's arguments are its argv alone, of which the
/// longest words are replaced past that budget.
fn long_argv_text(arguments: &Value) -> Option<Value> {
    let alone = arguments.is_array();
    let argv = if alone {
        arguments
    } else {
        arguments.get("command")?
    };
    let error = JsonValue::try_from_source_value(argv).err()?;
    error.bound_dimension()?;
    if !alone {
        return Some(Value::String(arguments.to_string()));
    }
    let text = Value::String(serde_json::json!({ "command": argv }).to_string());
    JsonValue::try_from_source_tool_result(&text)
        .is_ok()
        .then_some(text)
}

/// Whether a bounded conversion replaced any value of `target`.
fn replaced_in(body: &ToolObservation, target: BoundedTarget) -> bool {
    body.bounded_values()
        .iter()
        .any(|value| value.target() == target)
}

fn web_search_searchable_arguments(action: &JsonValue) -> Option<String> {
    let JsonValue::Object(action) = action else {
        unreachable!("validated web search action")
    };
    let mut text = String::new();
    for key in ["query", "queries", "url", "pattern"] {
        let values: &[JsonValue] = match action.get(key) {
            Some(JsonValue::Array(values)) => values,
            Some(value @ JsonValue::String(_)) => std::slice::from_ref(value),
            _ => continue,
        };
        for value in values {
            let JsonValue::String(value) = value else {
                unreachable!("validated search text")
            };
            text.push_str(key);
            text.push('\n');
            text.push_str(value);
            text.push('\n');
        }
    }
    (!text.is_empty()).then(|| text.replace(['\r', '\n'], " "))
}

/// Searchable text repeats values the call holds, so a call without room for
/// more goes without.
fn searchable_or_omitted(
    body: ToolObservation,
    target: BoundedTarget,
    text: &str,
    bounds: ValueBounds,
) -> Result<ToolObservation, telltale_schema::observation::ObservationError> {
    if bounds == ValueBounds::Small {
        return Ok(body.with_omitted_searchable(target, text.len()));
    }
    with_searchable_text(body, target, text, bounds)
}

/// A standalone search's results are opaque JSON whose members Codex does not
/// define, so the view is every string in them in document order, each under
/// the name of the member holding it. It is content the search service
/// returned, searchable as a result and never read as a request.
fn search_results_searchable_result(results: &JsonValue) -> Option<String> {
    fn strings(label: &str, value: &JsonValue, text: &mut String) {
        match value {
            JsonValue::String(value) => {
                text.push_str(label);
                text.push('\n');
                text.push_str(value);
                text.push('\n');
            }
            JsonValue::Array(items) => items.iter().for_each(|item| strings(label, item, text)),
            JsonValue::Object(members) => members
                .iter()
                .for_each(|(name, member)| strings(name, member, text)),
            _ => {}
        }
    }
    let mut text = String::new();
    strings("result", results, &mut text);
    (!text.is_empty()).then(|| text.replace(['\r', '\n'], " "))
}

/// Only the closed native patch fields become text. Deletion content and both
/// sides of a diff remain reported patch evidence, never newly written content.
/// Changes keyed by path and changes listed with their path read the same.
fn file_change_searchable_result(result: &JsonValue) -> Option<String> {
    let JsonValue::Object(result) = result else {
        unreachable!("validated file change")
    };
    fn object(value: &JsonValue) -> &std::collections::BTreeMap<String, JsonValue> {
        let JsonValue::Object(members) = value else {
            unreachable!("validated change")
        };
        members
    }
    let changes: Vec<_> = match &result["changes"] {
        JsonValue::Object(changes) => changes
            .iter()
            .map(|(path, change)| (path.as_str(), object(change)))
            .collect(),
        JsonValue::Array(changes) => changes
            .iter()
            .map(|change| {
                let change = object(change);
                let JsonValue::String(path) = &change["path"] else {
                    unreachable!("validated path")
                };
                (path.as_str(), change)
            })
            .collect(),
        _ => unreachable!("validated changes"),
    };
    let mut text = String::new();
    for (path, change) in changes {
        let kind = match change.get("type") {
            Some(JsonValue::String(kind)) => kind,
            _ => "change",
        };
        text.push_str("path\n");
        text.push_str(path);
        text.push('\n');
        for key in ["content", "unified_diff", "move_path"] {
            if let Some(JsonValue::String(value)) = change.get(key) {
                text.push_str(kind);
                text.push('.');
                text.push_str(key);
                text.push('\n');
                text.push_str(value);
                text.push('\n');
            }
        }
    }
    for key in ["stdout", "stderr"] {
        if let Some(JsonValue::String(value)) = result.get(key) {
            text.push_str(key);
            text.push('\n');
            text.push_str(value);
            text.push('\n');
        }
    }
    // Searchable Tool fields are single-line by contract. The structured result
    // above retains exact patch text; only this parsed search view folds CR/LF.
    (!text.is_empty()).then(|| text.replace(['\r', '\n'], " "))
}

fn common_builder(
    record: &CodexNativeRecord,
    options: &CodexCanonicalOptions,
    body: ObservationBody,
    stage: ObservationStage,
    correlation: Option<CorrelationIds>,
    child_ordinal: usize,
) -> Result<ObservationBuilder, CanonicalError> {
    // The router reads only Codex's own sources, so the record's acquired
    // source ID is always one of them.
    let identity = NativeSource::lookup(ClientId::Codex, &record.adapter_id).ok_or(
        CanonicalError::Mapping {
            code: "unsupported_source_identity",
            detail: "record source is not a Codex native source",
        },
    )?;
    let mut source_provenance = SourceProvenance::new(
        if record.external_import {
            IngestionMode::Import
        } else {
            IngestionMode::SessionStore
        },
        identity.adapter_type(),
        identity.source_id(),
        Fidelity::PartialStructured,
    )?
    .with_source_sequence(record.source_sequence);
    if let Some(coords) = &record.completed {
        source_provenance = source_provenance.with_native_id(
            serde_json::to_string(&[
                record
                    .effective_session_id
                    .as_deref()
                    .expect("completed owner"),
                &coords.turn_id,
                &coords.item_id,
            ])
            .expect("string coordinates"),
        )?;
    } else if let Some(session_id) = &record.effective_session_id {
        source_provenance =
            source_provenance.with_identity_source_sequence(session_id, record.source_sequence)?;
    }
    let mut builder = CanonicalObservationV2::builder(
        body,
        stage,
        options.observed_at.clone(),
        source_provenance,
    )
    .sequence(record.place)
    .capability_context(capabilities());
    if let Some(session_id) = &record.effective_session_id {
        builder = builder.session_id(CorrelationId::source_reported(session_id)?);
    }
    let mut correlation = correlation.unwrap_or_default();
    if let Some(coords) = &record.completed {
        correlation = correlation.with_turn_id(CorrelationId::source_reported(&coords.turn_id)?);
        // A completed command's, MCP call's or search's item id is its call id.
        if !(record.tool.completed_command
            || record.tool.completed_mcp
            || record.tool.completed_search)
        {
            correlation =
                correlation.with_response_id(CorrelationId::source_reported(&coords.item_id)?);
        }
    } else if record.discriminator.as_deref() == Some("web_search_call")
        && let Some(id) = &record.response_id
    {
        correlation = correlation.with_response_id(CorrelationId::source_reported(id)?);
    }
    builder = builder.correlation(correlation);
    if let Some(root_id) = &record.root_session_id {
        builder = builder
            .facet(
                "session.root_id",
                SemanticFacet::new(JsonValue::string(root_id)),
            )?
            .fact_metadata("session.root_id", FactMetadata::reported()?);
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

fn parsed_argument_view(value: &Value) -> Option<Value> {
    match value {
        Value::String(value) => serde_json::from_str(value).ok(),
        Value::Object(_) => Some(value.clone()),
        _ => None,
    }
}

/// The command that these words of an argv are: the script alone where a shell is
/// given just that, as later versions record it. `None` where sanitizing would not find
/// the end of a secret in a word of many lines, because the word stands in quotes here.
fn argv_command(words: &[&str]) -> Option<String> {
    if let [shell, option, script] = words
        && matches!(
            shell.rsplit('/').next(),
            Some("bash" | "sh" | "zsh" | "dash" | "ksh")
        )
        && matches!(*option, "-c" | "-lc")
    {
        return Some((*script).to_owned());
    }
    let breaks = |word: &&str| word.matches(['\n', '\r']).count();
    if words.iter().map(breaks).max() > Some(MAX_WORD_BREAKS) {
        return None;
    }
    let words = words.iter().map(|word| shell_word(word));
    Some(words.collect::<Option<Vec<_>>>()?.join(" "))
}

/// Line breaks a quoted value may hold for sanitizing to find its end.
const MAX_WORD_BREAKS: usize = 8;

/// A word as a shell reads it. One with a single quote is in double quotes: in single
/// ones, sanitizing would not find where a secret that it quotes ends.
fn shell_word(word: &str) -> Option<String> {
    if !word.contains('\'') {
        return shell_quoted_argv(&JsonValue::array(vec![JsonValue::string(word)]));
    }
    let mut quoted = String::from("\"");
    for character in word.chars() {
        if matches!(character, '"' | '\\' | '$' | '`') {
            quoted.push('\\');
        }
        quoted.push(character);
    }
    Some(quoted + "\"")
}

/// The command among the arguments, `command` before `cmd`, skipping a key
/// whose value was replaced.
fn argument_command(
    arguments: Option<&Value>,
    parsed: Option<&Value>,
    admitted: impl Fn(&str) -> bool,
) -> Option<String> {
    let command = |value: Option<&Value>, key| {
        value
            .filter(|_| admitted(key))
            .and_then(|value| argument_string(value, key))
    };
    command(parsed, "command")
        .or_else(|| command(parsed, "cmd"))
        .or_else(|| command(arguments, "command"))
        .or_else(|| command(arguments, "cmd"))
}

/// Whether a value can have a member of this name, once normalized. A bounded
/// conversion leaves out every other.
fn is_member_name(name: &str) -> bool {
    matches!(JsonValue::string(name), JsonValue::String(name) if name.len() <= LOCAL_MAX_KEY_BYTES)
}

fn argument_string(value: &Value, key: &str) -> Option<String> {
    value
        .as_object()?
        .get(key)
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
}

fn value_to_json(
    value: &Value,
    category: CanonicalFieldCategory,
) -> Result<JsonValue, CanonicalError> {
    Ok(JsonValue::try_from_source_value(value)
        .map_err(|error| error.with_bound_category(category))?)
}

/// Direct output text gets the tool-result text budget. Codex stores custom
/// tool output as `[{"type":"input_text","text":...}]`; an all-text array is
/// joined into one direct string. Any other list keeps its shape, with its
/// blocks' text as direct text.
fn with_tool_result(
    body: ToolObservation,
    result: &Value,
    bounds: ValueBounds,
) -> Result<ToolObservation, CanonicalError> {
    let joined = result
        .as_array()
        .and_then(|blocks| joined_texts(blocks, &["input_text", "output_text", "text"], "\n"));
    Ok(with_joined_result(body, joined.as_ref(), result, bounds)?)
}

impl CodexContentBlock {
    fn is_tool(&self) -> bool {
        matches!(self, Self::ToolUse { .. } | Self::ToolResult { .. })
    }

    fn is_tool_result(&self) -> bool {
        matches!(self, Self::ToolResult { .. })
    }
}

#[cfg(test)]
mod tests;
