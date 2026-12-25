//! Maps envelope records to Canonical Observation v2 under the adapter's
//! identity. Reached only through the acquisition router.

use telltale_schema::observation::{
    CanonicalFieldCategory, CanonicalObservationV2, CapabilityAvailability, CapabilityContext,
    CapabilityId, ContentPart, ContentPartKind, CorrelationId, CorrelationIds, FactMetadata,
    FactProvenance, Fidelity, IngestionMode, JsonValue, MessageObservation, MessageRole,
    ObservationBody, ObservationBuilder, ObservationError, ObservationStage, ObservedAt,
    SemanticFacet, Sensitivity, SourceProvenance, SourceTimestamp, ToolObservation,
};

use crate::acquisition::containment::{UNUSABLE_CONTENT, is_result_kind};
use crate::acquisition::{
    CanonicalError, Reading, RecordProjection, RecordProjector, SourceRoom, mapping, readable_text,
};
use crate::sources::tool_correlation;
use crate::tool_operation::{
    ResultText, ToolParts, ValueBounds, build_fitted, build_message_parts, declare,
    replaced_arguments, with_source_arguments, with_source_result,
};

use super::EnvelopeAdapter;
use super::native::{ContentBlock, EnvelopeRecord, ToolFields, is_known_discriminator};

#[derive(Clone)]
pub(crate) struct EnvelopeCanonicalOptions {
    pub(crate) adapter: &'static EnvelopeAdapter,
    pub(crate) observed_at: ObservedAt,
    pub(crate) room: SourceRoom,
}

impl EnvelopeCanonicalOptions {
    /// Names the message field of a bound failure when the adapter does.
    fn attribute(
        &self,
        error: ObservationError,
        category: CanonicalFieldCategory,
    ) -> ObservationError {
        if self.adapter.attributes_message_bounds {
            error.with_bound_category(category)
        } else {
            error
        }
    }

    pub(crate) fn new(adapter: &'static EnvelopeAdapter, observed_at: ObservedAt) -> Self {
        Self {
            adapter,
            observed_at,
            room: telltale_schema::observation::SourceScale::FLOOR.into(),
        }
    }
}

/// Map each record on its own. A record whose own values exceed a canonical
/// bound, such as an oversized message, is quarantined so one record cannot
/// blind the whole session. What of it maps by itself is kept. Conflicting
/// owners and the source-wide retained budget still fail the source.
pub(crate) fn project_envelope_records(
    records: &[EnvelopeRecord],
    options: &EnvelopeCanonicalOptions,
) -> Result<RecordProjection, CanonicalError> {
    RecordProjector::project(options.room, quarantine_code, false, |projector| {
        for record in records {
            projector.record(record.source_sequence, |reading, unit| match reading {
                Reading::Whole => project_record(record, options, unit),
                Reading::Parts => project_parts(record, options, unit),
            })?;
            if repeats_calls(record.discriminator.as_deref(), record.blocks.as_deref()) {
                projector.replaced_is_lost(record.source_sequence, UNUSABLE_CONTENT);
            }
        }
        Ok(())
    })
}

/// A value over a bound in a message failed the whole source before records were
/// contained, so what is lost to one is reported as damage. In a tool record of
/// its own it was always replaced.
fn quarantine_code(error: &CanonicalError) -> Option<&'static str> {
    match error {
        CanonicalError::Observation(error) if error.code() == "unbounded_value" => {
            Some(UNUSABLE_CONTENT)
        }
        _ => None,
    }
}

fn project_record(
    record: &EnvelopeRecord,
    options: &EnvelopeCanonicalOptions,
    observations: &mut crate::acquisition::CanonicalCollector,
) -> Result<(), CanonicalError> {
    if record
        .discriminator
        .as_deref()
        .is_some_and(|kind| !is_known_discriminator(options.adapter, kind))
    {
        return Err(mapping(
            "unknown_discriminator",
            "explicit record discriminator is not supported",
        ));
    }

    // Session metadata and the adapter's session events are accounted, never
    // projected.
    if record.discriminator.as_deref().is_some_and(|kind| {
        kind == "session_meta" || options.adapter.session_event_types.contains(&kind)
    }) {
        return Ok(());
    }

    if record.payload_discriminator
        && record
            .discriminator
            .as_deref()
            .is_some_and(is_message_discriminator)
        && record.message_content.is_none()
        && record.blocks.is_none()
        && record.tool_calls.is_empty()
    {
        return Err(mapping(
            "missing_payload_evidence",
            "payload message has no supported content or tool fact",
        ));
    }

    let mut child_ordinal = 0;
    if let Some(blocks) = record.blocks.as_deref() {
        if blocks
            .iter()
            .any(|block| matches!(block, ContentBlock::Unknown))
        {
            return Err(mapping(
                "unknown_content_block",
                "content block type is not supported",
            ));
        }

        let message_record = record
            .discriminator
            .as_deref()
            .is_some_and(is_message_discriminator);
        let message_required = message_record && (blocks.is_empty() || has_message_content(blocks));
        let mut message_emitted = false;

        for block in blocks {
            if message_required
                && !message_emitted
                && !matches!(block, ContentBlock::ToolResult { .. })
            {
                emit_message(record, options, blocks, &mut child_ordinal, observations)?;
                message_emitted = true;
            }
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
        if message_required && !message_emitted {
            emit_message(record, options, blocks, &mut child_ordinal, observations)?;
        }
    } else {
        match record.discriminator.as_deref() {
            Some(kind) if is_message_discriminator(kind) => {
                let payload_tool_calls_only = record.payload_discriminator
                    && record.message_content.is_none()
                    && record.blocks.is_none()
                    && !record.tool_calls.is_empty();
                if !payload_tool_calls_only {
                    emit_message(record, options, &[], &mut child_ordinal, observations)?;
                }
            }
            Some("tool_call") => emit_tool(
                record,
                options,
                record.tool.clone(),
                ObservationStage::ToolRequested,
                &mut child_ordinal,
                observations,
            )?,
            Some("tool_result") => emit_tool(
                record,
                options,
                record.tool.clone(),
                ObservationStage::ToolResultReturned,
                &mut child_ordinal,
                observations,
            )?,
            Some("tool") => emit_generic_tool(
                record,
                options,
                &record.tool,
                &mut child_ordinal,
                observations,
            )?,
            _ => {
                return Err(mapping(
                    "unsupported_record",
                    "record does not describe a supported message or tool",
                ));
            }
        }
    }

    for fields in &record.tool_calls {
        emit_tool(
            record,
            options,
            fields.clone(),
            ObservationStage::ToolRequested,
            &mut child_ordinal,
            observations,
        )?;
    }
    Ok(())
}

/// Whether the content blocks make a message, not only the results of calls.
fn has_message_content(blocks: &[ContentBlock]) -> bool {
    blocks.iter().any(|block| {
        matches!(
            block,
            ContentBlock::Text { .. } | ContentBlock::ToolUse { .. }
        )
    })
}

/// Whether a record is a message that holds the ids and values of its calls
/// itself.
pub(super) fn repeats_calls(discriminator: Option<&str>, blocks: Option<&[ContentBlock]>) -> bool {
    discriminator.is_some_and(is_message_discriminator) && blocks.is_some_and(has_message_content)
}

/// The calls and results of a record that map by themselves, and its readable
/// text where the record tells whose it is.
fn project_parts(
    record: &EnvelopeRecord,
    options: &EnvelopeCanonicalOptions,
    observations: &mut crate::acquisition::CanonicalCollector,
) -> Result<(), CanonicalError> {
    let kind = record.discriminator.as_deref().unwrap_or_default();
    let blocks = record.blocks.as_deref().unwrap_or_default();
    let mut child_ordinal = 0;
    let text = readable_text(blocks.iter().map(|block| match block {
        ContentBlock::Text { text } => text.as_deref(),
        _ => None,
    }));
    if is_message_discriminator(kind) {
        let text = text.map(|text| ContentBlock::Text { text: Some(text) });
        // Content that is no list is the text itself.
        if text.is_some() || record.blocks.is_none() && record.message_content.is_some() {
            let _ = emit_message(
                record,
                options,
                text.as_slice(),
                &mut child_ordinal,
                observations,
            );
        }
    }
    let mut tools = Vec::new();
    let is_result = record.role.as_deref().is_some_and(is_result_kind);
    for block in blocks {
        // What a tool returned holds no call.
        if !is_result || !matches!(block, ContentBlock::ToolUse { .. }) {
            tools.extend(block_tool(block).ok().flatten());
        }
    }
    if record.blocks.is_none() {
        match kind {
            "tool_call" => tools.push((record.tool.clone(), ObservationStage::ToolRequested)),
            "tool_result" => {
                tools.push((record.tool.clone(), ObservationStage::ToolResultReturned));
            }
            "tool" => {
                let tool = record.tool.clone().with_readable_state();
                let _ = emit_generic_tool(record, options, &tool, &mut child_ordinal, observations);
            }
            _ => {}
        }
    }
    let calls = record.tool_calls.iter().cloned();
    tools.extend(calls.map(|call| (call, ObservationStage::ToolRequested)));
    for (fields, stage) in tools {
        let _ = emit_tool(
            record,
            options,
            fields.with_readable_state(),
            stage,
            &mut child_ordinal,
            observations,
        );
    }
    Ok(())
}

fn is_message_discriminator(kind: &str) -> bool {
    matches!(
        kind,
        "user_message" | "user" | "assistant_message" | "assistant" | "gemini" | "model" | "text"
    )
}

fn canonical_role(record: &EnvelopeRecord) -> Result<MessageRole, CanonicalError> {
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
            "record role is not a user or assistant role",
        )),
        None => Err(mapping("missing_role", "conversational record has no role")),
    }
}

fn build_message_body(
    record: &EnvelopeRecord,
    options: &EnvelopeCanonicalOptions,
    blocks: &[ContentBlock],
    tools: ToolParts,
) -> Result<MessageObservation, CanonicalError> {
    let mut body = MessageObservation::new(canonical_role(record)?);
    if blocks.is_empty() {
        if let Some(content) = &record.message_content {
            body = body.with_content(JsonValue::try_from_source_message_content(content).map_err(
                |error| options.attribute(error, CanonicalFieldCategory::MessageContent),
            )?);
        }
    } else {
        for block in blocks
            .iter()
            .filter(|block| !matches!(block, ContentBlock::Ignored))
        {
            body = body.with_content_part(content_part(block, options, tools)?);
        }
    }
    Ok(body)
}

fn emit_message(
    record: &EnvelopeRecord,
    options: &EnvelopeCanonicalOptions,
    blocks: &[ContentBlock],
    child_ordinal: &mut usize,
    observations: &mut crate::acquisition::CanonicalCollector,
) -> Result<(), CanonicalError> {
    let has_tool_parts = blocks.iter().any(|block| {
        matches!(
            block,
            ContentBlock::ToolUse { .. } | ContentBlock::ToolResult { .. }
        )
    });
    let observation = build_message_parts(has_tool_parts, observations.retention(), |tools| {
        build_message(record, options, blocks, *child_ordinal, tools)
    })?;
    observations.push(observation)?;
    *child_ordinal += 1;
    Ok(())
}

fn build_message(
    record: &EnvelopeRecord,
    options: &EnvelopeCanonicalOptions,
    blocks: &[ContentBlock],
    child_ordinal: usize,
    tools: ToolParts,
) -> Result<CanonicalObservationV2, CanonicalError> {
    let body = build_message_body(record, options, blocks, tools)?;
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

fn content_part(
    block: &ContentBlock,
    options: &EnvelopeCanonicalOptions,
    tools: ToolParts,
) -> Result<ContentPart, CanonicalError> {
    let attribute = |error| options.attribute(error, CanonicalFieldCategory::MessageContentParts);
    match block {
        ContentBlock::Text { text } => {
            let text = text.as_deref().ok_or_else(|| {
                mapping(
                    "invalid_content_block",
                    "text content block has no text value",
                )
            })?;
            Ok(ContentPart::new(
                ContentPartKind::Text,
                JsonValue::try_from_source_message_text(text).map_err(attribute)?,
            ))
        }
        ContentBlock::ToolUse {
            call_id,
            name,
            input,
            input_present,
        } => {
            let mut fields = Vec::new();
            if let Some(call_id) = call_id {
                fields.push(("id".to_owned(), JsonValue::string(call_id)));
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
                    JsonValue::try_from_source_value(input).map_err(attribute)?,
                ));
            }
            Ok(ContentPart::new(
                ContentPartKind::ToolUse,
                JsonValue::object(fields)?,
            ))
        }
        ContentBlock::ToolResult {
            call_id,
            result,
            result_present,
            is_error,
            is_error_present,
            ..
        } => {
            if *is_error_present && is_error.is_none() {
                return Err(mapping(
                    "invalid_content_block",
                    "tool result error state is not boolean",
                ));
            }
            let mut fields = Vec::new();
            if let Some(call_id) = call_id {
                fields.push((
                    options.adapter.result_part_call_id_key.to_owned(),
                    JsonValue::string(call_id),
                ));
            }
            if tools == ToolParts::Values
                && *result_present
                && let Some(result) = result
            {
                fields.push((
                    "content".to_owned(),
                    JsonValue::try_from_source_value(result).map_err(attribute)?,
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
        ContentBlock::Ignored | ContentBlock::Unknown => Err(mapping(
            "unknown_content_block",
            "content block type is not supported",
        )),
    }
}

fn block_tool(
    block: &ContentBlock,
) -> Result<Option<(ToolFields, ObservationStage)>, CanonicalError> {
    match block {
        ContentBlock::ToolUse {
            call_id,
            name,
            input,
            input_present,
        } => Ok(Some((
            ToolFields {
                name: name.clone(),
                arguments: input.clone(),
                arguments_present: *input_present,
                call_id: call_id.clone(),
                ..ToolFields::default()
            },
            ObservationStage::ToolRequested,
        ))),
        ContentBlock::ToolResult {
            call_id,
            name,
            result,
            result_present,
            direct_text,
            is_error,
            is_error_present,
        } => Ok(Some((
            ToolFields {
                name: name.clone(),
                call_id: call_id.clone(),
                result: result.clone(),
                result_present: *result_present,
                direct_text: *direct_text,
                is_error: *is_error,
                is_error_present: *is_error_present,
                ..ToolFields::default()
            },
            ObservationStage::ToolResultReturned,
        ))),
        ContentBlock::Text { .. } | ContentBlock::Ignored => Ok(None),
        ContentBlock::Unknown => Err(mapping(
            "unknown_content_block",
            "content block type is not supported",
        )),
    }
}

fn emit_generic_tool(
    record: &EnvelopeRecord,
    options: &EnvelopeCanonicalOptions,
    fields: &ToolFields,
    child_ordinal: &mut usize,
    observations: &mut crate::acquisition::CanonicalCollector,
) -> Result<(), CanonicalError> {
    let has_request = fields.name.is_some() || fields.arguments_present;
    let has_result = fields.result_present || fields.error_present || fields.is_error.is_some();
    if !has_request && !has_result {
        return Err(mapping(
            "unsupported_record",
            "tool snapshot has no direct request or result fact",
        ));
    }
    if has_request {
        emit_tool(
            record,
            options,
            fields.clone(),
            ObservationStage::ToolRequested,
            child_ordinal,
            observations,
        )?;
    }
    if has_result {
        emit_tool(
            record,
            options,
            fields.clone(),
            ObservationStage::ToolResultReturned,
            child_ordinal,
            observations,
        )?;
    }
    Ok(())
}

fn emit_tool(
    record: &EnvelopeRecord,
    options: &EnvelopeCanonicalOptions,
    fields: ToolFields,
    stage: ObservationStage,
    child_ordinal: &mut usize,
    observations: &mut crate::acquisition::CanonicalCollector,
) -> Result<(), CanonicalError> {
    if fields.is_error_present && fields.is_error.is_none() {
        return Err(mapping(
            "invalid_tool_result",
            "tool error state is not boolean",
        ));
    }

    let result = fields.result.as_ref().or(fields.error.as_ref());
    let has_result = fields.result_present || fields.error_present;
    if stage == ObservationStage::ToolResultReturned && !has_result && fields.is_error.is_none() {
        return Err(mapping(
            "invalid_tool_result",
            "tool result has no returned value or error state",
        ));
    }

    let observation = build_fitted(
        ValueBounds::Replace,
        observations.retention(),
        CanonicalError::value_bound,
        |bounds| {
            let mut body = ToolObservation::new();
            let mut metadata = Vec::new();
            if let Some(name) = &fields.name {
                body = body.with_name(name)?;
                metadata.push(("tool.name", FactProvenance::Reported));
            }
            if let Some(arguments) = &fields.arguments {
                body = with_source_arguments(
                    options.adapter.tools,
                    None,
                    fields.name.as_deref(),
                    body,
                    arguments,
                    bounds,
                )?;
                metadata.push(("tool.arguments", FactProvenance::Reported));
            }
            if let Some(result) = result {
                let text = if fields.direct_text {
                    ResultText::Direct
                } else {
                    ResultText::Structured
                };
                body = with_source_result(body, result, text, bounds)?;
                metadata.push(("tool.result", FactProvenance::Reported));
            }
            if let Some(is_error) = fields.is_error {
                body = body.with_is_error(is_error);
                metadata.push(("tool.is_error", FactProvenance::Reported));
            }
            if metadata.is_empty() {
                return Err(mapping(
                    "invalid_tool_request",
                    "tool record has no canonical tool fact",
                ));
            }

            // No facet is built from an argument that was replaced.
            let replaced = replaced_arguments(&body, &["command", "cmd", "file_path", "path"]);
            let admitted = |key: &str| !replaced.contains(&key);
            let mut builder = common_builder(
                record,
                options,
                ObservationBody::Tool(declare(options.adapter.tools, body)),
                stage,
                tool_correlation(fields.call_id.as_deref())?,
                *child_ordinal,
            )?;
            for (path, provenance) in metadata {
                builder = builder
                    .fact_metadata(path, FactMetadata::new(provenance, Sensitivity::Normal)?);
            }

            if let Some(arguments) = fields.arguments.as_ref().and_then(parsed_argument_view) {
                if let Some(command) = argument_string(arguments, "command")
                    .filter(|_| admitted("command"))
                    .or_else(|| argument_string(arguments, "cmd").filter(|_| admitted("cmd")))
                {
                    builder = builder
                        .facet(
                            "command.text",
                            SemanticFacet::new(JsonValue::string(command)),
                        )?
                        .fact_metadata("command.text", FactMetadata::parsed()?);
                }
                if let Some(path) = argument_string(arguments, "file_path")
                    .filter(|_| admitted("file_path"))
                    .or_else(|| argument_string(arguments, "path").filter(|_| admitted("path")))
                {
                    builder = builder
                        .facet("resource.path", SemanticFacet::new(JsonValue::string(path)))?
                        .fact_metadata("resource.path", FactMetadata::parsed()?);
                }
            }

            Ok(builder.build()?)
        },
    )?;
    observations.push(observation)?;
    *child_ordinal += 1;
    Ok(())
}

fn common_builder(
    record: &EnvelopeRecord,
    options: &EnvelopeCanonicalOptions,
    body: ObservationBody,
    stage: ObservationStage,
    correlation: Option<CorrelationIds>,
    child_ordinal: usize,
) -> Result<ObservationBuilder, CanonicalError> {
    let mut source = SourceProvenance::new(
        IngestionMode::SessionStore,
        options.adapter.identity.adapter_type(),
        options.adapter.identity.source_id(),
        Fidelity::PartialStructured,
    )?
    .with_source_sequence(record.source_sequence);
    if let Some(native_id) = &record.native_id {
        source = source.with_native_id(native_id)?;
    } else if let Some(session_id) = &record.session_id {
        source = source.with_identity_source_sequence(session_id, record.source_sequence)?;
    }

    let mut builder =
        CanonicalObservationV2::builder(body, stage, options.observed_at.clone(), source)
            .sequence(record.source_sequence)
            .capability_context(capabilities());
    if let Some(session_id) = &record.session_id {
        builder = builder.session_id(CorrelationId::source_reported(session_id)?);
    }
    if let Some(correlation) = correlation {
        builder = builder.correlation(correlation);
    }
    if let Some(timestamp) = &record.source_timestamp
        && let Ok(timestamp) = SourceTimestamp::new(timestamp)
    {
        builder = builder.occurred_at(timestamp);
    }
    Ok(builder.child_ordinal(
        u32::try_from(child_ordinal)
            .map_err(|_| mapping("child_ordinal_overflow", "too many observations in record"))?,
    ))
}

fn capabilities() -> CapabilityContext {
    CapabilityContext::new()
        .with_override(CapabilityId::ToolCall, CapabilityAvailability::Supported)
        .with_override(CapabilityId::ToolExecution, CapabilityAvailability::Unknown)
        .with_override(CapabilityId::UserContext, CapabilityAvailability::Supported)
}

fn parsed_argument_view(
    value: &serde_json::Value,
) -> Option<&serde_json::Map<String, serde_json::Value>> {
    value.as_object()
}

fn argument_string(
    value: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Option<String> {
    value
        .get(key)
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned)
}
