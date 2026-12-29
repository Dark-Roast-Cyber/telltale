//! A content-only rebuild of one observation for the experimental
//! pre-detection tokenizer ([`crate::tokenization`]).
//!
//! Every body type, [`ToolObservation`], [`MessageObservation`],
//! [`ToolOperation`] and the observation itself are destructured without
//! `..`, so a new field fails to compile here until it is classified. A
//! string is either content of one [`TokenFamily`] (handed to the rewriter)
//! or an identifier, provenance value or closed vocabulary that is never
//! rewritten. Object keys and the declarations that name them (declared
//! argument keys, authored and replaced keys, bounded-value pointers) are
//! passed through [`ContentRewriter::key`] so they keep naming the same
//! members.
//!
//! The rebuild keeps the observation id, identity basis, semantic comparison,
//! provenance, timestamps, correlation, capability context and fact metadata;
//! it never re-derives identity. Local evidence is dropped on request. Only
//! the retained byte count is recomputed; it never exceeds the input's
//! except by the bounded-value record of a tool family withheld whole.
//! The result passes [`CanonicalObservationV2::validate`] whenever the input
//! does.

use std::collections::BTreeMap;

use super::super::value::cap_tool_values;
use super::super::value::{ArgumentText, BoundedTarget, BoundedValue};
use super::super::{
    BOUNDED_VALUES_FIELD, BoundDimension, CanonicalObservationV2, FactMetadata, FactProvenance,
    SemanticFacet, Sensitivity, validate_semantic_json_bounds,
};
use super::{
    BrowserObservation, ContentPart, FileObservation, InferenceObservation, JsonValue,
    McpObservation, MessageObservation, NetworkObservation, ObservationBody, OtherObservation,
    ProcessObservation, RuntimeObservation, SessionObservation, ToolDefinitionObservation,
    ToolObservation, ToolOperation,
};
use crate::tokenization::TokenFamily;

/// Facets whose string value is a copy of a tool call's argument text, so
/// they belong to [`TokenFamily::ToolArguments`]. Sources build
/// `command.text` from the command argument (or a shell rendering of argv)
/// and `resource.path` from a path argument or the command's working
/// directory. Every other facet is a status, count, id or closed vocabulary.
pub(crate) const ARGUMENT_FACETS: [&str; 2] = ["command.text", "resource.path"];

/// What the walker asks of a tokenizer.
pub(crate) trait ContentRewriter {
    type Error;
    /// One content string of `family`. `Ok(None)` withholds it.
    fn text(&mut self, family: TokenFamily, text: &str) -> Result<Option<String>, Self::Error>;
    /// An object key inside content.
    fn key(&mut self, key: &str) -> String;
    /// A declaration naming a key (a declared argument key, an authored or
    /// replaced key, a bounded-value pointer): rewritten as [`Self::key`]
    /// rewrites the key it names, without counting it a second time.
    fn key_reference(&self, key: &str) -> String;
    /// A member dropped because its rewritten key collides with another's.
    fn collision(&mut self, family: TokenFamily);
    /// Every string of `family` in this observation is withheld, because
    /// [`Self::text`] withheld one of them: spans already written into the
    /// family's other strings are gone too.
    fn withhold_family(&mut self, family: TokenFamily);
}

/// The observation with its content rewritten, and without local evidence
/// when `drop_local`; `None` when nothing changed (the caller then keeps the
/// input).
pub(crate) fn rewrite_content<R: ContentRewriter>(
    observation: &CanonicalObservationV2,
    rewriter: &mut R,
    drop_local: bool,
) -> Result<Option<CanonicalObservationV2>, R::Error> {
    let CanonicalObservationV2 {
        retained_bytes,
        observation_id,
        body,
        stage,
        occurred_at,
        observed_at,
        sequence,
        session_id,
        workflow_id,
        correlation,
        source,
        capability_context,
        facets,
        fact_metadata,
        local,
        identity_basis,
        semantic_comparison,
    } = observation;
    let mut removed = Vec::new();
    let mut tracker = FamilyTracker {
        inner: &mut *rewriter,
        withheld: [false; 3],
    };
    let rewriter = &mut tracker;
    let mut new_body = rewrite_body(body, rewriter, &mut removed)?;
    let mut new_facets = BTreeMap::new();
    for (name, facet) in facets {
        if !ARGUMENT_FACETS.contains(&name.as_str()) {
            new_facets.insert(name.clone(), facet.clone());
            continue;
        }
        match facet.value() {
            JsonValue::String(text) => match rewriter.text(TokenFamily::ToolArguments, text)? {
                Some(text) => {
                    new_facets.insert(name.clone(), SemanticFacet::new(JsonValue::String(text)));
                }
                None => removed.push(name.clone()),
            },
            value => {
                let value = rewrite_json(value, TokenFamily::ToolArguments, rewriter)?;
                new_facets.insert(name.clone(), SemanticFacet::new(value));
            }
        }
    }
    // A family withheld can make the bounded-value cap replace the other
    // tool field whole; that field's family is then withheld too, so the
    // report and the copy agree.
    let mut pending: Vec<TokenFamily> = TokenFamily::ALL
        .into_iter()
        .rev()
        .filter(|family| tracker.withheld[family_index(*family)])
        .collect();
    let mut done = [false; 3];
    while let Some(family) = pending.pop() {
        if std::mem::replace(&mut done[family_index(family)], true) {
            continue;
        }
        tracker.inner.withhold_family(family);
        if let Some(capped) =
            withhold_family(family, body, &mut new_body, &mut new_facets, &mut removed)
            && !done[family_index(capped)]
        {
            pending.push(capped);
        }
    }
    let new_local = if drop_local { None } else { local.clone() };
    if &new_body == body && &new_facets == facets && &new_local == local {
        return Ok(None);
    }
    // A withheld optional field or facet leaves no value, so its metadata
    // goes with it and metadata coverage still holds.
    let mut new_metadata: BTreeMap<String, FactMetadata> = fact_metadata
        .iter()
        .filter(|(path, _)| !removed.contains(path))
        .map(|(path, item)| (path.clone(), item.clone()))
        .collect();
    // A family replaced whole is recorded as sources record a bounded call,
    // with the metadata the builder fixes for that record.
    if let ObservationBody::Tool(tool) = &new_body
        && !tool.bounded_values.is_empty()
        && !new_metadata.contains_key(BOUNDED_VALUES_FIELD)
        && let Ok(item) = FactMetadata::new(FactProvenance::Derived, Sensitivity::Normal)
    {
        new_metadata.insert(BOUNDED_VALUES_FIELD.to_owned(), item);
    }
    // Content only shrinks, except that a withheld tool family adds its
    // bounded-value record; the count is the copy's own.
    let retained = validate_semantic_json_bounds(&new_body, &new_facets)
        .and_then(|semantic| CanonicalObservationV2::retained_size(semantic, new_local.as_ref()))
        .unwrap_or(*retained_bytes);
    Ok(Some(CanonicalObservationV2 {
        retained_bytes: retained,
        observation_id: observation_id.clone(),
        body: new_body,
        stage: *stage,
        occurred_at: occurred_at.clone(),
        observed_at: observed_at.clone(),
        sequence: *sequence,
        session_id: session_id.clone(),
        workflow_id: workflow_id.clone(),
        correlation: correlation.clone(),
        source: source.clone(),
        capability_context: capability_context.clone(),
        facets: new_facets,
        fact_metadata: new_metadata,
        local: new_local,
        identity_basis: identity_basis.clone(),
        semantic_comparison: semantic_comparison.clone(),
    }))
}

fn rewrite_body<R: ContentRewriter>(
    body: &ObservationBody,
    rewriter: &mut R,
    removed: &mut Vec<String>,
) -> Result<ObservationBody, R::Error> {
    Ok(match body {
        ObservationBody::Message(message) => {
            ObservationBody::Message(rewrite_message(message, rewriter)?)
        }
        ObservationBody::Tool(tool) => {
            ObservationBody::Tool(rewrite_tool(tool, rewriter, removed)?)
        }
        // The remaining bodies hold identifiers, names, hashes, references
        // and closed vocabulary only; each is destructured so a new field
        // must be classified here.
        ObservationBody::Inference(inner) => {
            let InferenceObservation {
                provider: _,
                requested_model: _,
                resolved_model: _,
                streaming: _,
                stop_reason: _,
                metrics: _,
            } = inner;
            body.clone()
        }
        ObservationBody::ToolDefinition(inner) => {
            let ToolDefinitionObservation {
                identity: _,
                name: _,
                definition_ref: _,
                server_ref: _,
                description_hash: _,
                schema_hash: _,
                change: _,
                classifications: _,
            } = inner;
            body.clone()
        }
        ObservationBody::Mcp(inner) => {
            let McpObservation {
                server_id: _,
                tool_name: _,
                transport: _,
                location_class: _,
                change: _,
                inventory_fingerprint: _,
            } = inner;
            body.clone()
        }
        ObservationBody::Process(inner) => {
            let ProcessObservation {
                operation: _,
                state: _,
                name: _,
                pid: _,
                instance_id: _,
                parent_instance_id: _,
                privilege: _,
            } = inner;
            body.clone()
        }
        ObservationBody::File(inner) => {
            let FileObservation {
                operation: _,
                state: _,
                path_class: _,
                path_reference: _,
            } = inner;
            body.clone()
        }
        ObservationBody::Network(inner) => {
            let NetworkObservation {
                operation: _,
                state: _,
                destination_class: _,
                domain: _,
                protocol: _,
                port: _,
            } = inner;
            body.clone()
        }
        ObservationBody::Browser(inner) => {
            let BrowserObservation {
                state_marker: _,
                surface: _,
                origin_class: _,
                page_reference: _,
                navigation_id: _,
            } = inner;
            body.clone()
        }
        ObservationBody::Runtime(inner) => {
            let RuntimeObservation {
                state_marker: _,
                execution_mode: _,
                isolation_state: _,
                workspace_class: _,
                privilege: _,
                state_ref: _,
            } = inner;
            body.clone()
        }
        ObservationBody::Session(inner) => {
            let SessionObservation {
                lifecycle: _,
                context_refs: _,
            } = inner;
            body.clone()
        }
        ObservationBody::Other(inner) => {
            // `summary` is free text; it is left unrewritten pending a
            // decision on whether it can copy source content.
            let OtherObservation {
                registered_kind: _,
                registry_version: _,
                classification: _,
                summary: _,
                local_reference: _,
            } = inner;
            body.clone()
        }
    })
}

fn rewrite_message<R: ContentRewriter>(
    message: &MessageObservation,
    rewriter: &mut R,
) -> Result<MessageObservation, R::Error> {
    let MessageObservation {
        role,
        content,
        content_parts,
        harness_output,
    } = message;
    let family = TokenFamily::Message;
    let content = content
        .as_ref()
        .map(|value| rewrite_json(value, family, rewriter))
        .transpose()?;
    let mut parts = Vec::with_capacity(content_parts.len());
    for part in content_parts {
        let ContentPart { kind, value } = part;
        parts.push(ContentPart {
            kind: *kind,
            value: rewrite_json(value, family, rewriter)?,
        });
    }
    Ok(MessageObservation {
        role: *role,
        content,
        content_parts: parts,
        harness_output: *harness_output,
    })
}

fn rewrite_tool<R: ContentRewriter>(
    tool: &ToolObservation,
    rewriter: &mut R,
    removed: &mut Vec<String>,
) -> Result<ToolObservation, R::Error> {
    let ToolObservation {
        name,
        arguments,
        searchable_arguments,
        result,
        searchable_result,
        reported_status,
        is_error,
        exit_code,
        operation,
        argument_text,
        bounded_values,
        operands,
        result_text,
        withholds_result,
        keeps_ends,
    } = tool;
    let new_arguments = arguments
        .as_ref()
        .map(|value| rewrite_json(value, TokenFamily::ToolArguments, rewriter))
        .transpose()?;
    let searchable_arguments = rewrite_optional_text(
        searchable_arguments.as_deref(),
        TokenFamily::ToolArguments,
        "tool.searchable_arguments",
        rewriter,
        removed,
    )?;
    let result = result
        .as_ref()
        .map(|value| rewrite_json(value, TokenFamily::ToolResult, rewriter))
        .transpose()?;
    let searchable_result = rewrite_optional_text(
        searchable_result.as_deref(),
        TokenFamily::ToolResult,
        "tool.searchable_result",
        rewriter,
        removed,
    )?;
    let operands = operands
        .as_ref()
        .map(|value| rewrite_json(value, TokenFamily::ToolArguments, rewriter).map(Box::new))
        .transpose()?;
    let result_text = result_text
        .as_ref()
        .map(|value| rewrite_json(value, TokenFamily::ToolResult, rewriter).map(Box::new))
        .transpose()?;
    let operation = operation
        .as_ref()
        .map(|operation| rewrite_operation(operation, rewriter))
        .transpose()?;
    let bounded_values = rewrite_bounded_values(bounded_values, rewriter);
    let argument_text = rewrite_argument_text(argument_text, rewriter);
    Ok(ToolObservation {
        name: name.clone(),
        arguments: new_arguments,
        searchable_arguments,
        result,
        searchable_result,
        reported_status: *reported_status,
        is_error: *is_error,
        exit_code: *exit_code,
        operation,
        argument_text: Box::new(argument_text),
        bounded_values,
        operands,
        result_text,
        withholds_result: *withholds_result,
        keeps_ends: *keeps_ends,
    })
}

/// Entries with their pointers rewritten as the keys they name, sorted by
/// target and pointer as validation requires (neutralization can reorder
/// them). Two pointers made equal name colliding keys: a collision, which
/// withholds that family whole, as every collision does.
fn rewrite_bounded_values<R: ContentRewriter>(
    entries: &[BoundedValue],
    rewriter: &mut R,
) -> Vec<BoundedValue> {
    let mut rewritten: Vec<BoundedValue> = entries
        .iter()
        .map(|entry| {
            let pointer = rewriter.key_reference(entry.pointer());
            if pointer == entry.pointer() {
                entry.clone()
            } else {
                BoundedValue::new(
                    entry.target(),
                    &pointer,
                    entry.dimension(),
                    usize::try_from(entry.bytes()).unwrap_or(usize::MAX),
                )
            }
        })
        .collect();
    rewritten.sort_by(|left, right| {
        (left.target(), left.pointer()).cmp(&(right.target(), right.pointer()))
    });
    for pair in rewritten.windows(2) {
        if pair[0].target() == pair[1].target() && pair[0].pointer() == pair[1].pointer() {
            match pair[0].target() {
                BoundedTarget::Arguments | BoundedTarget::SearchableArguments => {
                    rewriter.collision(TokenFamily::ToolArguments)
                }
                BoundedTarget::Result | BoundedTarget::SearchableResult => {
                    rewriter.collision(TokenFamily::ToolResult)
                }
            }
        }
    }
    rewritten
}

/// The declaration with each key rewritten as the arguments' keys are. A
/// withheld string leaves `null` where a strict declaration expects text,
/// so the declaration is then made lenient, as it is for a bounded value.
fn rewrite_argument_text<R: ContentRewriter>(
    declared: &ArgumentText,
    rewriter: &mut R,
) -> ArgumentText {
    let rewrite = |keys: &[String]| -> Vec<String> {
        keys.iter().map(|key| rewriter.key_reference(key)).collect()
    };
    let keys = rewrite(declared.keys());
    let operands = rewrite(declared.operand_keys());
    if keys == declared.keys() && operands == declared.operand_keys() {
        return declared.clone();
    }
    let mut text = ArgumentText::new();
    for (key, declared_key) in keys.into_iter().zip(declared.keys()) {
        text = if declared.strict_keys().contains(declared_key) {
            text.with_strict_key(key)
        } else {
            text.with_key(key)
        };
    }
    for operand in operands {
        text = text.with_operand_key(operand);
    }
    if declared.whole() {
        text = text.with_whole();
    }
    if declared.every_key() {
        text = text.with_every_key();
    }
    text
}

fn rewrite_operation<R: ContentRewriter>(
    operation: &ToolOperation,
    rewriter: &mut R,
) -> Result<ToolOperation, R::Error> {
    let ToolOperation {
        kind,
        commands,
        written_paths,
        read_paths,
        urls,
        authored_contents,
        authored_keys,
        replaced_keys,
        authored_text,
        replaces_command,
    } = operation;
    let family = TokenFamily::ToolArguments;
    Ok(ToolOperation {
        kind: *kind,
        commands: rewrite_list(commands, family, rewriter)?,
        written_paths: rewrite_list(written_paths, family, rewriter)?,
        read_paths: rewrite_list(read_paths, family, rewriter)?,
        urls: rewrite_list(urls, family, rewriter)?,
        authored_contents: rewrite_list(authored_contents, family, rewriter)?,
        authored_keys: authored_keys
            .iter()
            .map(|key| rewriter.key_reference(key))
            .collect(),
        replaced_keys: replaced_keys
            .iter()
            .map(|key| rewriter.key_reference(key))
            .collect(),
        authored_text: *authored_text,
        replaces_command: *replaces_command,
    })
}

/// A withheld entry is dropped; the list keeps the others in order.
fn rewrite_list<R: ContentRewriter>(
    values: &[String],
    family: TokenFamily,
    rewriter: &mut R,
) -> Result<Vec<String>, R::Error> {
    let mut rewritten = Vec::with_capacity(values.len());
    for value in values {
        if let Some(value) = rewriter.text(family, value)? {
            rewritten.push(value);
        }
    }
    Ok(rewritten)
}

fn rewrite_optional_text<R: ContentRewriter>(
    value: Option<&str>,
    family: TokenFamily,
    path: &str,
    rewriter: &mut R,
    removed: &mut Vec<String>,
) -> Result<Option<String>, R::Error> {
    let Some(value) = value else {
        return Ok(None);
    };
    let rewritten = rewriter.text(family, value)?;
    if rewritten.is_none() {
        removed.push(path.to_owned());
    }
    Ok(rewritten)
}

/// Strings become what the rewriter returns, or `null` when withheld; keys
/// are rewritten, and a member whose rewritten key is already present is
/// dropped before its value is read.
fn rewrite_json<R: ContentRewriter>(
    value: &JsonValue,
    family: TokenFamily,
    rewriter: &mut R,
) -> Result<JsonValue, R::Error> {
    Ok(match value {
        JsonValue::String(text) => match rewriter.text(family, text)? {
            Some(text) => JsonValue::String(text),
            None => JsonValue::Null,
        },
        JsonValue::Array(items) => JsonValue::Array(
            items
                .iter()
                .map(|item| rewrite_json(item, family, rewriter))
                .collect::<Result<_, _>>()?,
        ),
        JsonValue::Object(members) => {
            let mut rewritten = BTreeMap::new();
            for (key, item) in members {
                let key = rewriter.key(key);
                if rewritten.contains_key(&key) {
                    rewriter.collision(family);
                    continue;
                }
                let item = rewrite_json(item, family, rewriter)?;
                rewritten.insert(key, item);
            }
            JsonValue::Object(rewritten)
        }
        JsonValue::Null
        | JsonValue::Bool(_)
        | JsonValue::Integer(_)
        | JsonValue::Unsigned(_)
        | JsonValue::Number(_) => value.clone(),
    })
}

fn family_index(family: TokenFamily) -> usize {
    match family {
        TokenFamily::Message => 0,
        TokenFamily::ToolArguments => 1,
        TokenFamily::ToolResult => 2,
    }
}

/// Notes the families in which a string was withheld or keys collided.
struct FamilyTracker<'a, R> {
    inner: &'a mut R,
    withheld: [bool; 3],
}

impl<R: ContentRewriter> ContentRewriter for FamilyTracker<'_, R> {
    type Error = R::Error;
    fn text(&mut self, family: TokenFamily, text: &str) -> Result<Option<String>, Self::Error> {
        let rewritten = self.inner.text(family, text)?;
        self.withheld[family_index(family)] |= rewritten.is_none();
        Ok(rewritten)
    }
    fn key(&mut self, key: &str) -> String {
        self.inner.key(key)
    }
    fn key_reference(&self, key: &str) -> String {
        self.inner.key_reference(key)
    }
    /// Neutralized colliding keys cannot be passed raw, so a collision
    /// withholds its family in every `on_incomplete` mode.
    fn collision(&mut self, family: TokenFamily) {
        self.withheld[family_index(family)] = true;
        self.inner.collision(family);
    }
    fn withhold_family(&mut self, family: TokenFamily) {
        self.inner.withhold_family(family);
    }
}

/// Withhold every string of `family` in the rewritten observation.
///
/// A tool family takes the shape a source gives a call whose value it
/// replaced whole ([`ToolObservation::with_replaced_values`]): the value is
/// `null` with one root [`BoundedValue`] (`encoded_bytes`, the raw value's
/// size), a searchable text is omitted and recorded by its own entry, and,
/// for the arguments, no facet or operand is derived from them (a source
/// builds none from a replaced member, and an operation's operands that
/// exceed the `null` arguments are dropped when it is canonicalized). The
/// engine reads such a call as having no visibility into that field. A
/// message has no such record: its content and part values become `null`,
/// and the report's withheld count says so.
///
/// Returns the other tool family when the bounded-value cap replaced its
/// field whole as a result.
fn withhold_family(
    family: TokenFamily,
    raw: &ObservationBody,
    body: &mut ObservationBody,
    facets: &mut BTreeMap<String, SemanticFacet>,
    removed: &mut Vec<String>,
) -> Option<TokenFamily> {
    match (family, raw, body) {
        (TokenFamily::Message, _, ObservationBody::Message(message)) => {
            if let Some(content) = message.content.as_mut() {
                *content = JsonValue::Null;
            }
            for part in &mut message.content_parts {
                part.value = JsonValue::Null;
            }
            None
        }
        (TokenFamily::ToolArguments, ObservationBody::Tool(raw), ObservationBody::Tool(tool)) => {
            replace_whole(
                BoundedTarget::Arguments,
                raw.arguments.as_ref(),
                &mut tool.arguments,
                &mut tool.bounded_values,
            );
            omit_searchable(
                BoundedTarget::SearchableArguments,
                raw.searchable_arguments.as_deref(),
                &mut tool.searchable_arguments,
                &mut tool.bounded_values,
                "tool.searchable_arguments",
                removed,
            );
            tool.operands = None;
            if let Some(operation) = tool.operation.as_mut() {
                operation.commands.clear();
                operation.written_paths.clear();
                operation.read_paths.clear();
                operation.urls.clear();
                operation.authored_contents.clear();
                operation.replaces_command = false;
            }
            *tool.argument_text = tool.argument_text.lenient();
            for name in ARGUMENT_FACETS {
                if facets.remove(name).is_some() {
                    removed.push(name.to_owned());
                }
            }
            settle_entries(tool)
                .result
                .then_some(TokenFamily::ToolResult)
        }
        (TokenFamily::ToolResult, ObservationBody::Tool(raw), ObservationBody::Tool(tool)) => {
            replace_whole(
                BoundedTarget::Result,
                raw.result.as_ref(),
                &mut tool.result,
                &mut tool.bounded_values,
            );
            tool.result_text = None;
            omit_searchable(
                BoundedTarget::SearchableResult,
                raw.searchable_result.as_deref(),
                &mut tool.searchable_result,
                &mut tool.bounded_values,
                "tool.searchable_result",
                removed,
            );
            settle_entries(tool)
                .arguments
                .then_some(TokenFamily::ToolArguments)
        }
        // A family withheld from a body that holds none of its content
        // (facets of a non-tool body) leaves nothing more to remove.
        (TokenFamily::ToolArguments, _, _) => {
            for name in ARGUMENT_FACETS {
                if facets.remove(name).is_some() {
                    removed.push(name.to_owned());
                }
            }
            None
        }
        _ => None,
    }
}

fn replace_whole(
    target: BoundedTarget,
    raw: Option<&JsonValue>,
    value: &mut Option<JsonValue>,
    entries: &mut Vec<BoundedValue>,
) {
    let Some(value) = value.as_mut() else {
        return;
    };
    let bytes = raw.and_then(|raw| raw.encoded_byte_len().ok()).unwrap_or(0);
    *value = JsonValue::Null;
    entries.retain(|entry| entry.target() != target);
    entries.push(BoundedValue::new(
        target,
        "",
        BoundDimension::EncodedBytes,
        bytes,
    ));
}

fn omit_searchable(
    target: BoundedTarget,
    raw: Option<&str>,
    text: &mut Option<String>,
    entries: &mut Vec<BoundedValue>,
    path: &str,
    removed: &mut Vec<String>,
) {
    let Some(raw) = raw else {
        return;
    };
    text.take();
    if !removed.iter().any(|item| item == path) {
        removed.push(path.to_owned());
    }
    entries.retain(|entry| entry.target() != target);
    entries.push(BoundedValue::new(
        target,
        "",
        BoundDimension::EncodedBytes,
        raw.len(),
    ));
}

/// Sorted and unique, and within the cap. The cap can bind only when the
/// other field already held nearly all of it; it then replaces that field
/// whole, as a source would. Returns which fields it replaced.
fn settle_entries(tool: &mut ToolObservation) -> Capped {
    let held = |value: &Option<JsonValue>| {
        value
            .as_ref()
            .is_some_and(|value| *value != JsonValue::Null)
    };
    let before = (held(&tool.arguments), held(&tool.result));
    cap_tool_values(
        &mut tool.arguments,
        &mut tool.result,
        &mut tool.bounded_values,
        &tool.argument_text,
        &mut tool.operands,
    );
    Capped {
        arguments: before.0 && !held(&tool.arguments),
        result: before.1 && !held(&tool.result),
    }
}

/// Which tool fields the bounded-value cap replaced whole.
struct Capped {
    arguments: bool,
    result: bool,
}
