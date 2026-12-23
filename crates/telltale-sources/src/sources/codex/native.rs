//! Crate-private Codex JSONL envelope, content and tool structures, and their
//! extraction. A known schema failure is terminal; there is no fallback
//! parser.

use crate::acquisition::{AcquisitionError, SessionMetadata, session_identity};
use serde_json::Value;
use std::ops::Range;

use crate::source_read::{SourceReadError, collect_string_values, nested_string_field};
use telltale_schema::record::RecordKind;
use telltale_schema::source::Source;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CodexEnvelope {
    ResponseItem,
    EventMessage,
    Bare,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum CodexContentBlock {
    Text {
        text: Option<String>,
    },
    ToolUse {
        id: Option<String>,
        name: Option<String>,
        input: Option<Value>,
        input_present: bool,
    },
    ToolResult {
        call_id: Option<String>,
        result: Option<Value>,
        result_present: bool,
        is_error: Option<bool>,
        is_error_present: bool,
    },
    Unknown,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct CodexToolFields {
    pub(crate) name: Option<String>,
    /// The namespace a call record gives its tool: an MCP server's or an
    /// extension's tools carry one, and so do some built-in tools.
    pub(crate) namespace: Option<String>,
    pub(crate) arguments: Option<Value>,
    pub(crate) call_id: Option<String>,
    pub(crate) result: Option<Value>,
    pub(crate) result_present: bool,
    pub(crate) status: Option<String>,
    pub(crate) error: Option<Value>,
    pub(crate) error_present: bool,
    pub(crate) is_error: Option<bool>,
    pub(crate) is_error_present: bool,
    pub(crate) command: Option<String>,
    pub(crate) cwd: Option<String>,
    pub(crate) completed_command: bool,
    pub(crate) completed_file_change: bool,
    pub(crate) completed_mcp: bool,
    /// The raw server and tool name of a completed MCP call.
    pub(crate) mcp_tool: Option<(String, String)>,
    /// Whether a completed MCP call is also the only record of its request:
    /// [`resolve_completed_duplicates`] found no record of the same call.
    pub(crate) requested_by_item: bool,
    pub(crate) completed_search: bool,
    /// Whether the record is a `web.run` call: its own `namespace` and `name`
    /// are exactly `web` and `run`, and it has its own `call_id`, not only a
    /// `tool_use_id`.
    pub(crate) web_run_call: bool,
    /// A completed MCP call's serialized structured content beside content:
    /// its second result, unless [`resolve_completed_duplicates`] finds the
    /// call's own record or a block still read in the content repeats it.
    pub(crate) structured_text: Option<String>,
    /// The content blocks whose text repeats the structured content as JSON.
    pub(crate) structured_repeated: Vec<usize>,
    pub(crate) exit_code: Option<i64>,
    pub(crate) output_fidelity: Option<&'static str>,
}

#[derive(Debug, Clone)]
pub(crate) struct CompletedCoordinates {
    pub(crate) turn_id: String,
    pub(crate) item_id: String,
}

#[derive(Debug, Clone)]
pub(crate) struct CodexNativeRecord {
    pub(crate) attestation: Result<SessionMetadata, AcquisitionError>,
    pub(crate) source_sequence: u64,
    pub(crate) adapter_id: String,
    pub(crate) effective_session_id: Option<String>,
    pub(crate) timestamp: Option<String>,
    pub(crate) discriminator: Option<String>,
    pub(crate) envelope: CodexEnvelope,
    pub(crate) message_phase: Option<String>,
    pub(crate) session_metadata: bool,
    pub(crate) auxiliary: bool,
    pub(crate) external_import: bool,
    pub(crate) role: Option<String>,
    pub(crate) message_content: Option<Value>,
    pub(crate) blocks: Option<Vec<CodexContentBlock>>,
    pub(crate) tool: CodexToolFields,
    /// Source strings scanned for tool-call activity contributions.
    pub(crate) contribution_strings: Vec<String>,
    pub(crate) completed: Option<CompletedCoordinates>,
    pub(crate) root_session_id: Option<String>,
    pub(crate) response_id: Option<String>,
    pub(crate) response_turn_id: Option<String>,
    pub(crate) paginated: bool,
    pub(crate) mirrored: bool,
    /// A record this adapter recognizes as a unit but cannot map; projection
    /// quarantines it by itself with this code.
    pub(crate) quarantine: Option<&'static str>,
}

#[cfg(test)]
pub(crate) fn extract_codex_native_records(
    source: &Source,
) -> Result<Vec<CodexNativeRecord>, SourceReadError> {
    extract_codex_native_records_with_limits(source, crate::acquisition::SourceAccess::ByName)
        .map(|(records, _)| records)
}

pub(crate) fn extract_codex_native_records_with_limits(
    source: &Source,
    access: crate::acquisition::SourceAccess<'_>,
) -> Result<(Vec<CodexNativeRecord>, usize), SourceReadError> {
    let (values, bytes) = crate::source_read::read_jsonl_values_with_limits(source, access)?;
    let ordinals =
        validate_native_ordinals(&values).map_err(|detail| SourceReadError::SchemaDrift {
            client: source.client,
            source_id: source.source_id.clone(),
            detail,
        })?;
    let ordinal_mode = ordinals.is_some();
    let inherited = ordinals.unwrap_or_default();
    let mut records = Vec::with_capacity(values.len());
    let mut inherited_session_id = None;
    let mut import_turns = std::collections::BTreeMap::new();
    let mut inherited_root_id = None;
    let mut paginated = false;

    for (position, value) in values.into_iter().enumerate() {
        let source_sequence = if ordinal_mode {
            value
                .get("ordinal")
                .and_then(Value::as_u64)
                .expect("validated native ordinal")
        } else {
            position as u64
        };
        if !value.is_object() {
            return Err(SourceReadError::SchemaDrift {
                client: source.client,
                source_id: source.source_id.clone(),
                detail: "JSONL record envelope must be an object",
            });
        }

        let record_value = codex_record_value(&value);
        let drift = |detail| SourceReadError::SchemaDrift {
            client: source.client,
            source_id: source.source_id.clone(),
            detail,
        };
        if inherited.contains(&source_sequence) {
            // Copied parent model context, never this thread's evidence: it
            // is not interpreted, changes no ownership state, and each unit is
            // quarantined by itself under the file's owner. The parent's own
            // rollout is the one evaluated.
            if !value.get("type").is_some_and(Value::is_string) {
                return Err(drift(
                    "Codex inherited history record requires a typed envelope",
                ));
            }
            records.push(foreign_record(
                source,
                source_sequence,
                inherited_session_id.clone(),
                inherited_root_id.clone(),
                paginated,
                None,
                None,
            ));
            continue;
        }
        let auxiliary = is_codex_auxiliary(&value).map_err(drift)?;
        if !auxiliary && codex_discriminator(&value) == Some("item_completed") {
            records.push(
                completed_record(
                    &value,
                    source,
                    source_sequence,
                    inherited_session_id.as_deref(),
                    inherited_root_id.clone(),
                    paginated,
                )
                .map_err(drift)?,
            );
            continue;
        }
        let envelope = codex_envelope(&value);
        let semantic_value = codex_semantic_value(&value, envelope);
        let response_message = envelope == CodexEnvelope::ResponseItem
            && value
                .get("payload")
                .and_then(|p| p.get("type"))
                .and_then(Value::as_str)
                == Some("message");
        // Inter-agent messages persist as their own response item type, not as
        // a misplaced legacy event. That unmapped unit is quarantined by itself
        // and keeps no content; a nested wrapper still fails the source below.
        let inter_agent = envelope == CodexEnvelope::ResponseItem
            && value.get("payload").is_some_and(|p| {
                p.get("type").and_then(Value::as_str) == Some("agent_message")
                    && p.get("payload").is_none()
            });
        let legacy_message = !inter_agent
            && [&value, record_value]
                .into_iter()
                .any(|value| codex_discriminator(value) == Some("agent_message"));
        let web_search = [&value, record_value]
            .into_iter()
            .any(|value| codex_discriminator(value) == Some("web_search_call"));
        let local_shell = !auxiliary
            && [&value, record_value]
                .into_iter()
                .any(|value| codex_discriminator(value) == Some("local_shell_call"));
        for (selected, kind, wrapper) in [
            (legacy_message, "agent_message", "event_msg"),
            (web_search, "web_search_call", "response_item"),
        ] {
            if selected && !has_direct_wrapper(&value, kind, wrapper) {
                return Err(drift("Codex activity requires its exact direct wrapper"));
            }
        }
        let message_phase = if response_message || legacy_message {
            optional_string(semantic_value, "phase").map_err(drift)?
        } else {
            None
        };
        let metadata_payload = (value.get("type").and_then(Value::as_str) == Some("session_meta"))
            .then(|| value.get("payload"))
            .flatten()
            .filter(|p| p.is_object());
        let public_meta = metadata_payload.filter(|p| p.get("id").is_some());
        // A forked thread's history base or a subagent's inherited-prefix
        // boundary is only valid on the first record of an ordinal source,
        // where validate_native_ordinals checked it.
        if metadata_payload.is_some_and(|p| {
            ["history_base", "subagent_history_start_ordinal"]
                .into_iter()
                .any(|key| p.get(key).is_some_and(|v| !v.is_null()))
                && !(ordinal_mode && position == 0)
        }) {
            return Err(drift("Codex inherited history coordinates are unsupported"));
        }
        let ownership = if let Some(meta) = public_meta {
            let id = required_string(meta, "id").map_err(drift)?;
            if let Some(root) = meta.get("session_id").filter(|v| !v.is_null()) {
                required_string(meta, "session_id").map_err(drift)?;
                session_identity([root])
                    .map_err(|_| drift("Codex root session correlation is invalid"))?;
            }
            let owner = Value::String(id.to_owned());
            session_identity(
                std::iter::once(&owner)
                    .chain(
                        ["session_id", "sessionID", "sessionId", "thread_id"]
                            .into_iter()
                            .filter_map(|key| value.get(key)),
                    )
                    .chain(
                        ["sessionID", "sessionId", "thread_id"]
                            .into_iter()
                            .filter_map(|key| meta.get(key)),
                    ),
            )
        } else {
            session_identity(
                codex_envelopes(&value, semantic_value)
                    .into_iter()
                    .flat_map(|envelope| {
                        ["session_id", "sessionID", "sessionId"]
                            .into_iter()
                            .filter_map(move |key| envelope.get(key))
                    }),
            )
        };
        let session_id = ownership.as_ref().ok().cloned().flatten();
        let discriminator = codex_discriminator(record_value).map(ToOwned::to_owned);
        let session_metadata = !auxiliary
            && (discriminator.as_deref() == Some("session_meta")
                || (discriminator.is_none() && value.get("session_meta").is_some()));
        let effective_session_id = session_id.clone().or(inherited_session_id.clone());
        if value.get("type").and_then(Value::as_str) == Some("event_msg")
            && let Some(payload) = value.get("payload")
            && payload.get("type").and_then(Value::as_str) == Some("task_started")
            && let Some(turn) = payload.get("turn_id").and_then(Value::as_str)
        {
            import_turns.insert(
                effective_session_id.clone(),
                turn.starts_with("external-import-turn-"),
            );
        }
        let external_import = import_turns
            .get(&effective_session_id)
            .copied()
            .unwrap_or(false);
        let other_thread =
            names_other_thread([&value, semantic_value], effective_session_id.as_deref());
        if (response_message || legacy_message || web_search) && other_thread {
            return Err(drift("Codex raw response has conflicting thread ownership"));
        }
        // The same checks, but a call that fails them is left out by itself:
        // it is no evidence or activity of this thread.
        if local_shell {
            let direct = has_direct_wrapper(&value, "local_shell_call", "response_item");
            let code = match (direct, other_thread) {
                (false, _) => Some("unknown_discriminator"),
                (true, true) => Some("foreign_thread_item"),
                (true, false) => None,
            };
            if code.is_some() {
                records.push(CodexNativeRecord {
                    quarantine: code,
                    ..foreign_record(
                        source,
                        source_sequence,
                        inherited_session_id.clone(),
                        inherited_root_id.clone(),
                        paginated,
                        None,
                        semantic_value
                            .get("call_id")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned),
                    )
                });
                continue;
            }
        }
        let response_turn_id = if response_message {
            raw_message_turn_id(&value, semantic_value).map_err(drift)?
        } else {
            None
        };
        let blocks = if legacy_message {
            Some(vec![CodexContentBlock::Text {
                text: Some(
                    semantic_value
                        .get("message")
                        .and_then(Value::as_str)
                        .ok_or_else(|| drift("Codex agent message must contain string text"))?
                        .to_owned(),
                ),
            }])
        } else if web_search || inter_agent {
            None
        } else {
            (!auxiliary)
                .then(|| content_blocks(semantic_value))
                .flatten()
                .map(|blocks| blocks.iter().map(codex_content_block).collect())
        };
        let (tool, quarantine) = if web_search {
            web_search_fields(semantic_value).map_err(drift)?
        } else if local_shell {
            local_shell_fields(semantic_value)
        } else if auxiliary || legacy_message || inter_agent {
            (
                CodexToolFields::default(),
                inter_agent.then_some("unknown_discriminator"),
            )
        } else {
            (codex_tool_fields(semantic_value), None)
        };
        let role = if legacy_message {
            Some("assistant".to_owned())
        } else if auxiliary || web_search || inter_agent {
            None
        } else {
            codex_role(&value, semantic_value)
        };
        let is_tool_call = !auxiliary
            && codex_accounting_kind(discriminator.as_deref(), role.as_deref(), &blocks, &tool)
                == RecordKind::ToolCall;
        let native = CodexNativeRecord {
            attestation: ownership.and_then(|_| codex_attestation(&value, semantic_value)),
            source_sequence,
            adapter_id: source.source_id.clone(),
            effective_session_id,
            timestamp: nested_string_field(&value, "timestamp"),
            discriminator,
            envelope,
            message_phase,
            session_metadata,
            auxiliary,
            external_import,
            role: role.clone(),
            message_content: if auxiliary || legacy_message || web_search || inter_agent {
                None
            } else {
                codex_message_content(semantic_value)
            },
            contribution_strings: if web_search {
                tool.arguments
                    .as_ref()
                    .map(collect_string_values)
                    .unwrap_or_default()
            } else if local_shell {
                argument_contributions(&tool)
            } else if is_tool_call {
                collect_string_values(record_value)
            } else {
                Vec::new()
            },
            blocks,
            tool,
            completed: None,
            root_session_id: None,
            response_id: (response_message || web_search)
                .then(|| {
                    semantic_value
                        .get("id")
                        .and_then(Value::as_str)
                        .filter(|v| !v.is_empty())
                        .map(ToOwned::to_owned)
                })
                .flatten(),
            response_turn_id,
            paginated,
            mirrored: false,
            quarantine,
        };

        if session_metadata
            && value.get("type").and_then(Value::as_str) == Some("session_meta")
            && let Some(session_id) = session_id
        {
            inherited_session_id = Some(session_id);
            inherited_root_id = public_meta
                .and_then(|p| p.get("session_id"))
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .map(ToOwned::to_owned);
            paginated = public_meta.is_some_and(|p| {
                p.get("history_mode").and_then(Value::as_str) == Some("paginated")
            });
        }
        records.push(native);
    }

    resolve_mirrors(&mut records).map_err(|detail| SourceReadError::SchemaDrift {
        client: source.client,
        source_id: source.source_id.clone(),
        detail,
    })?;
    resolve_completed_duplicates(&mut records);
    Ok((records, bytes))
}

fn required_string<'a>(value: &'a Value, key: &str) -> Result<&'a str, &'static str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|v| {
            !v.trim().is_empty()
                && v.len() <= telltale_schema::observation::LOCAL_MAX_STRING_BYTES
                && !v.chars().any(char::is_control)
        })
        .ok_or("Codex source coordinates must be nonempty bounded strings")
}

/// Whether `value` is a `kind` record directly in a `wrapper` envelope.
fn has_direct_wrapper(value: &Value, kind: &str, wrapper: &str) -> bool {
    let is = |value: &Value, kind: &str| value.get("type").and_then(Value::as_str) == Some(kind);
    let payload = value.get("payload");
    is(value, wrapper) && payload.is_some_and(|p| is(p, kind) && p.get("payload").is_none())
}

/// Whether an envelope names a thread other than `owner`, or none that is a
/// thread id.
fn names_other_thread(envelopes: [&Value; 2], owner: Option<&str>) -> bool {
    envelopes
        .iter()
        .filter_map(|envelope| envelope.get("thread_id"))
        .any(|thread| match thread.as_str() {
            Some(thread) if !thread.trim().is_empty() => owner.is_some_and(|owner| thread != owner),
            _ => true,
        })
}

fn optional_string(value: &Value, key: &str) -> Result<Option<String>, &'static str> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        _ => Err("Codex optional activity field must be a string"),
    }
}

fn web_search_fields(
    value: &Value,
) -> Result<(CodexToolFields, Option<&'static str>), &'static str> {
    if value.get("id").is_some_and(|id| !id.is_null()) {
        required_string(value, "id")?;
    }
    let mut tool = CodexToolFields {
        name: Some("web_search".to_owned()),
        status: optional_string(value, "status")?,
        ..CodexToolFields::default()
    };
    let action = match value.get("action") {
        None | Some(Value::Null) => return Ok((tool, None)),
        Some(action) if action.is_object() => action,
        _ => return Err("Codex web search action must be an object"),
    };
    match web_search_action(action, HOSTED_SEARCH_ACTIONS)? {
        Some(action) => {
            tool.arguments = Some(action);
            Ok((tool, None))
        }
        None => Ok((tool, Some("unknown_discriminator"))),
    }
}

/// A call of the Responses API's own shell tool. It names no tool, so it gets
/// the name of the tool's type; its arguments are the reported action, whose
/// `command` is an argv array. Codex writes the output as a
/// `function_call_output` under the same call id. An action that is no command
/// quarantines the record by itself.
fn local_shell_fields(value: &Value) -> (CodexToolFields, Option<&'static str>) {
    let mut tool = CodexToolFields {
        call_id: value
            .get("call_id")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        ..CodexToolFields::default()
    };
    let action = value.get("action").filter(|action| {
        action.get("type").and_then(Value::as_str) == Some("exec")
            && action
                .get("command")
                .and_then(Value::as_array)
                .is_some_and(|argv| !argv.is_empty() && argv.iter().all(Value::is_string))
    });
    let Some(action) = action else {
        return (tool, Some("unknown_discriminator"));
    };
    tool.name = Some("local_shell".to_owned());
    tool.arguments = Some(action.clone());
    (tool, None)
}

/// The actions of a hosted `web_search_call` and the fields each carries.
const HOSTED_SEARCH_ACTIONS: &[(&str, &[&str])] = &[
    ("search", &["query", "queries"]),
    ("open_page", &["url"]),
    ("find_in_page", &["url", "pattern"]),
];

/// The actions of a standalone `web.search` item. Codex writes `other` for a
/// command with no query, URL or pattern to show.
const STANDALONE_SEARCH_ACTIONS: &[(&str, &[&str])] = &[
    ("search", &["query", "queries"]),
    ("openPage", &["url"]),
    ("findInPage", &["url", "pattern"]),
    ("other", &[]),
];

/// The closed fields of a search action of one of `kinds`, or `None` for an
/// action of another kind. No other member of the action is kept.
fn web_search_action(
    action: &Value,
    kinds: &[(&str, &[&str])],
) -> Result<Option<Value>, &'static str> {
    let kind = action
        .get("type")
        .and_then(Value::as_str)
        .ok_or("Codex web search action requires a discriminator")?;
    let Some((_, keys)) = kinds.iter().find(|(name, _)| *name == kind) else {
        return Ok(None);
    };
    let mut fields =
        serde_json::Map::from_iter([("type".to_owned(), Value::String(kind.to_owned()))]);
    for &key in *keys {
        if let Some(value) = action.get(key) {
            if !value.is_null()
                && if key == "queries" {
                    !value
                        .as_array()
                        .is_some_and(|items| items.iter().all(Value::is_string))
                } else {
                    !value.is_string()
                }
            {
                return Err("Codex web search action field has invalid type");
            }
            fields.insert(key.to_owned(), value.clone());
        }
    }
    Ok(Some(Value::Object(fields)))
}

/// `None` without native ordinals; otherwise the ordinals of an inherited
/// subagent prefix, empty when there is none.
fn validate_native_ordinals(values: &[Value]) -> Result<Option<Range<u64>>, &'static str> {
    if !values.iter().any(|value| value.get("ordinal").is_some()) {
        return Ok(None);
    }
    let first = values.first().expect("ordinal mode has a record");
    let metadata = first
        .get("payload")
        .filter(|v| v.is_object())
        .ok_or("Codex native ordinal mode requires public session metadata first")?;
    if first.get("type").and_then(Value::as_str) != Some("session_meta")
        || metadata.get("history_mode").and_then(Value::as_str) != Some("paginated")
        || metadata.get("type").is_some()
        || metadata.get("payload").is_some()
    {
        return Err("Codex native ordinal mode requires exact paginated session metadata first");
    }
    required_string(metadata, "id")?;
    let inherited = subagent_inherited_ordinals(metadata)?;
    let mut expected = Some(history_base_end(metadata)?);
    for value in values {
        let ordinal = value
            .get("ordinal")
            .and_then(Value::as_u64)
            .ok_or("Codex native ordinal mode requires a u64 ordinal on every record")?;
        if expected != Some(ordinal) {
            return Err(
                "Codex native ordinals must start at the history base and remain consecutive",
            );
        }
        expected = ordinal.checked_add(1);
    }
    // The harness writes the whole copied prefix before any child record; a
    // file that ends inside it is an incomplete initialization.
    if expected.is_some_and(|next| next < inherited.end) {
        return Err("Codex subagent inherited history is incomplete");
    }
    Ok(Some(inherited))
}

/// A copied-fork subagent's rollout holds its own metadata at ordinal 0, then
/// copies of its parent's model context, then its own history from
/// `subagent_history_start_ordinal`. Such a rollout never has a history base.
fn subagent_inherited_ordinals(metadata: &Value) -> Result<Range<u64>, &'static str> {
    let invalid = "Codex subagent history boundary is invalid";
    match metadata.get("subagent_history_start_ordinal") {
        None | Some(Value::Null) => Ok(0..0),
        Some(start) => {
            let start = start.as_u64().filter(|start| *start >= 1).ok_or(invalid)?;
            if metadata.get("history_base").is_some_and(|v| !v.is_null()) {
                return Err(invalid);
            }
            Ok(1..start)
        }
    }
}

/// Where a forked thread's own ordinals start. Its `history_base` names the
/// parent thread and the end of the parent history it continues from; that
/// history is the parent's file, not this one. Absent, ordinals start at zero.
fn history_base_end(metadata: &Value) -> Result<u64, &'static str> {
    let base = match metadata.get("history_base") {
        None | Some(Value::Null) => return Ok(0),
        Some(base) => base,
    };
    let invalid = "Codex referenced or inherited ordinal history is unsupported";
    let members = base.as_object().ok_or(invalid)?;
    if members.len() != 3 {
        return Err(invalid);
    }
    required_string(base, "thread_id").map_err(|_| invalid)?;
    base.get("end_byte_offset")
        .and_then(Value::as_u64)
        .ok_or(invalid)?;
    base.get("end_ordinal_exclusive")
        .and_then(Value::as_u64)
        .ok_or(invalid)
}

fn raw_message_turn_id(value: &Value, payload: &Value) -> Result<Option<String>, &'static str> {
    let turn = match payload.get("internal_chat_message_metadata_passthrough") {
        None | Some(Value::Null) => None,
        Some(metadata) if metadata.is_object() => match metadata.get("turn_id") {
            None | Some(Value::Null) => None,
            Some(_) => Some(required_string(metadata, "turn_id")?),
        },
        Some(_) => return Err("Codex raw message passthrough metadata must be an object"),
    };
    let mut consistent_turn = turn;
    for envelope in [value, payload] {
        if envelope.get("turn_id").is_some() {
            let coordinate = required_string(envelope, "turn_id")?;
            if consistent_turn.is_some_and(|previous| previous != coordinate) {
                return Err("Codex raw message has conflicting turn coordinates");
            }
            consistent_turn = Some(coordinate);
        }
    }
    // Harness metadata and stray direct coordinates cannot establish mirror authority.
    Ok(turn.map(ToOwned::to_owned))
}

/// A unit that is another thread's, not this file owner's. It is quarantined
/// by itself under the file's owner and never attributed or projected here.
fn foreign_record(
    source: &Source,
    sequence: u64,
    file_owner: Option<String>,
    root_session_id: Option<String>,
    paginated: bool,
    discriminator: Option<&str>,
    native_id: Option<String>,
) -> CodexNativeRecord {
    CodexNativeRecord {
        attestation: Ok(SessionMetadata::default()),
        source_sequence: sequence,
        adapter_id: source.source_id.clone(),
        effective_session_id: file_owner,
        timestamp: None,
        discriminator: discriminator.map(ToOwned::to_owned),
        envelope: CodexEnvelope::EventMessage,
        message_phase: None,
        session_metadata: false,
        auxiliary: false,
        external_import: false,
        role: None,
        message_content: None,
        blocks: None,
        tool: CodexToolFields {
            call_id: native_id,
            ..CodexToolFields::default()
        },
        contribution_strings: Vec::new(),
        completed: None,
        root_session_id,
        response_id: None,
        response_turn_id: None,
        paginated,
        mirrored: false,
        quarantine: Some("foreign_thread_item"),
    }
}

fn completed_record(
    value: &Value,
    source: &Source,
    sequence: u64,
    inherited_owner: Option<&str>,
    root_session_id: Option<String>,
    paginated: bool,
) -> Result<CodexNativeRecord, &'static str> {
    if value.get("type").and_then(Value::as_str) != Some("event_msg") {
        return Err("Codex completed item requires exact event_msg wrapper");
    }
    let payload = value
        .get("payload")
        .filter(|v| v.is_object())
        .ok_or("Codex completed item payload must be an object")?;
    if payload.get("type").and_then(Value::as_str) != Some("item_completed") {
        return Err("Codex completed item requires direct payload discriminator");
    }
    let item = payload
        .get("item")
        .filter(|v| v.is_object())
        .ok_or("Codex completed item must be an object")?;
    let owner = required_string(payload, "thread_id")?;
    let turn_id = required_string(payload, "turn_id")?.to_owned();
    let item_id = required_string(item, "id")?.to_owned();
    for envelope in [value, payload, item] {
        for key in ["session_id", "sessionID", "sessionId", "thread_id"] {
            if let Some(id) = envelope.get(key)
                && id.as_str() != Some(owner)
            {
                return Err("Codex completed item has conflicting owner coordinates");
            }
        }
        if let Some(turn) = envelope.get("turn_id")
            && turn.as_str() != Some(&turn_id)
        {
            return Err("Codex completed item has conflicting turn coordinates");
        }
    }
    if let Some(file_owner) = inherited_owner.filter(|id| *id != owner) {
        // A parent thread's rollout repeats its subagents' completed items.
        return Ok(foreign_record(
            source,
            sequence,
            Some(file_owner.to_owned()),
            root_session_id,
            paginated,
            Some("item_completed"),
            Some(item_id),
        ));
    }
    let mut tool = CodexToolFields::default();
    let mut blocks = None;
    let mut quarantine = None;
    let (discriminator, role, auxiliary) = match item.get("type").and_then(Value::as_str) {
        Some(kind @ ("AgentMessage" | "UserMessage")) => {
            let content = item
                .get("content")
                .and_then(Value::as_array)
                .ok_or("Codex completed message content must be an array")?;
            let tag = if kind == "AgentMessage" {
                "Text"
            } else {
                "text"
            };
            let mut text = Vec::with_capacity(content.len());
            for part in content {
                if part.get("type").and_then(Value::as_str) != Some(tag) {
                    // An image or other part this adapter cannot map leaves
                    // the message out by itself, not the whole source.
                    quarantine = Some("unknown_content_block");
                    break;
                }
                text.push(CodexContentBlock::Text {
                    text: Some(
                        part.get("text")
                            .and_then(Value::as_str)
                            .ok_or("Codex completed text must be a string")?
                            .to_owned(),
                    ),
                });
            }
            blocks = quarantine.is_none().then_some(text);
            if kind == "AgentMessage" {
                ("assistant_message", Some("assistant"), false)
            } else {
                ("user_message", Some("user"), false)
            }
        }
        Some("Reasoning") => ("reasoning", None, true),
        Some("Plan") => {
            blocks = Some(vec![CodexContentBlock::Text {
                text: Some(
                    item.get("text")
                        .and_then(Value::as_str)
                        .ok_or("Codex completed plan text must be a string")?
                        .to_owned(),
                ),
            }]);
            ("plan", Some("assistant"), false)
        }
        // Lifecycle markers: a compaction point and review-mode boundaries.
        Some("ContextCompaction" | "EnteredReviewMode" | "ExitedReviewMode") => {
            ("lifecycle", None, true)
        }
        Some("McpToolCall") => {
            completed_mcp_tool_call(item, &item_id, &mut tool)?;
            ("tool_result", None, false)
        }
        Some("Extension") if item.get("kind").and_then(Value::as_str) == Some("web.search") => {
            quarantine = completed_web_search(item, &item_id, &mut tool)?;
            ("tool_result", None, false)
        }
        // An extension item of a kind this adapter does not map: a sleep, a
        // generated image, or a kind it does not know. It is quarantined by
        // itself and reported, never silently dropped.
        Some("Extension") => {
            quarantine = Some("unsupported_completed_item");
            ("item_completed", None, false)
        }
        Some("FileChange") => {
            tool.status = match item.get("status") {
                None | Some(Value::Null) => None,
                Some(Value::String(status))
                    if matches!(status.as_str(), "completed" | "failed" | "declined") =>
                {
                    Some(status.clone())
                }
                _ => return Err("Codex completed file change status is invalid"),
            };
            tool.result = completed_file_change_result(item)?;
            if tool.result.is_none() {
                quarantine = Some("unsupported_completed_item");
            }
            tool.result_present = tool.result.is_some();
            tool.completed_file_change = true;
            ("tool_result", None, false)
        }
        Some("CommandExecution") => {
            let argv = item
                .get("command")
                .and_then(Value::as_array)
                .filter(|v| !v.is_empty() && v.iter().all(Value::is_string))
                .ok_or("Codex completed command requires structured argv")?;
            let status = item
                .get("status")
                .and_then(Value::as_str)
                .filter(|s| matches!(*s, "completed" | "failed" | "declined"))
                .ok_or("Codex completed command status is unsupported or nonterminal")?;
            // The output is the direct tool result, so it gets the tool-result
            // text budget; the exit code is its own reported fact.
            let invalid = "Codex completed command result field has invalid type";
            let output = match item.get("aggregated_output") {
                None | Some(Value::Null) => None,
                Some(Value::String(output)) => Some(Value::String(output.clone())),
                Some(_) => return Err(invalid),
            };
            tool.exit_code = match item.get("exit_code") {
                None | Some(Value::Null) => None,
                Some(code) => Some(code.as_i64().ok_or(invalid)?),
            };
            tool.arguments = Some(Value::Array(argv.clone()));
            tool.call_id = Some(item_id.clone());
            tool.status = Some(status.to_owned());
            tool.result_present = output.is_some();
            tool.result = output;
            tool.completed_command = true;
            tool.output_fidelity = Some(
                match item.get("aggregated_output").and_then(Value::as_str) {
                    None => "not_captured",
                    Some(output)
                        if output.contains("... command output truncated for persistence ...") =>
                    {
                        "truncated"
                    }
                    Some(_) if status != "completed" => "diagnostic_or_capture",
                    Some(_) => "capture_completeness_unknown",
                },
            );
            tool.cwd = match item.get("cwd") {
                None | Some(Value::Null) => None,
                Some(Value::String(v)) => Some(v.clone()),
                _ => return Err("Codex completed command cwd must be a string"),
            };
            ("tool_result", None, false)
        }
        _ => {
            quarantine = Some("unknown_discriminator");
            ("item_completed", None, false)
        }
    };
    let attestation = session_identity([&Value::String(owner.to_owned())]).and_then(|_| {
        let mut metadata = SessionMetadata::default();
        for envelope in [value, payload, item] {
            metadata.merge(&SessionMetadata::from_fields(
                envelope,
                &["agent", "agent_nickname"],
                &["model"],
                &["provider", "model_provider"],
            )?);
        }
        Ok(metadata)
    });
    Ok(CodexNativeRecord {
        attestation,
        source_sequence: sequence,
        adapter_id: source.source_id.clone(),
        effective_session_id: Some(owner.to_owned()),
        timestamp: value
            .get("timestamp")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        discriminator: Some(discriminator.to_owned()),
        envelope: CodexEnvelope::EventMessage,
        message_phase: None,
        session_metadata: false,
        auxiliary,
        external_import: false,
        role: role.map(ToOwned::to_owned),
        message_content: None,
        blocks,
        tool,
        contribution_strings: Vec::new(),
        completed: Some(CompletedCoordinates { turn_id, item_id }),
        root_session_id,
        response_id: None,
        response_turn_id: None,
        paginated,
        mirrored: false,
        quarantine,
    })
}

/// A completed MCP tool call (`McpToolCallItem`). A paginated rollout persists
/// it, and it is the only record of a call a code-mode script makes, which is
/// why such an item is projected as the call's request too (see
/// [`resolve_completed_duplicates`]). It maps to the call's reported result
/// under the server-qualified name Codex gives MCP tools in hooks
/// (`mcp__<server>__<tool>`), which is never read as a built-in tool. The
/// result is the content; structured content stands in for
/// empty content. A direct call's output carries the structured content in
/// place of the content, so where content does not repeat it as JSON text it
/// is kept, serialized, as the item's second result, unless the model's own
/// call precedes the item (see [`resolve_completed_duplicates`]).
fn completed_mcp_tool_call(
    item: &Value,
    item_id: &str,
    tool: &mut CodexToolFields,
) -> Result<(), &'static str> {
    let invalid = "Codex completed MCP tool call field has invalid type";
    let server = required_string(item, "server").map_err(|_| invalid)?;
    let name = required_string(item, "tool").map_err(|_| invalid)?;
    tool.mcp_tool = Some((server.to_owned(), name.to_owned()));
    tool.status = match item.get("status").and_then(Value::as_str) {
        Some(status @ ("completed" | "failed")) => Some(status.to_owned()),
        _ => return Err("Codex completed MCP tool call status is unsupported or nonterminal"),
    };
    tool.arguments = match item.get("arguments").ok_or(invalid)? {
        Value::Null => None,
        arguments => Some(arguments.clone()),
    };
    if let Some(result) = item.get("result").filter(|v| !v.is_null()) {
        let content = result
            .get("content")
            .and_then(Value::as_array)
            .ok_or(invalid)?;
        match result.get("isError") {
            None | Some(Value::Null) => {}
            Some(Value::Bool(is_error)) => {
                tool.is_error = Some(*is_error);
                tool.is_error_present = true;
            }
            Some(_) => return Err(invalid),
        }
        let structured = result.get("structuredContent").filter(|v| !v.is_null());
        tool.result = Some(match structured {
            Some(structured) if content.is_empty() => structured.clone(),
            _ => Value::Array(content.clone()),
        });
        let serialized = structured.map(Value::to_string);
        if let (Some(structured), Some(serialized)) = (structured, &serialized) {
            let repeats = |block: &Value| {
                telltale_schema::observation::JsonValue::source_content_block_text(block)
                    .is_some_and(|text| repeats_structured(text, structured, serialized))
            };
            let blocks = content.iter().enumerate();
            tool.structured_repeated = blocks
                .filter_map(|(index, block)| repeats(block).then_some(index))
                .collect();
        }
        tool.structured_text = serialized.filter(|_| !content.is_empty());
        tool.result_present = true;
    }
    if let Some(error) = item.get("error").filter(|v| !v.is_null()) {
        if !error.get("message").is_some_and(Value::is_string) {
            return Err(invalid);
        }
        tool.error = Some(error.clone());
        tool.error_present = true;
    }
    tool.name = Some(format!("mcp__{server}__{name}"));
    tool.call_id = Some(item_id.to_owned());
    tool.completed_mcp = true;
    Ok(())
}

/// Whether a content block's text repeats the structured content as JSON.
///
/// Text that is exactly the serialized value reads as the value, whatever
/// escapes it holds, so that match comes first. Other text with a `\u` or
/// `\/` escape outside escaped backslashes reads differently from the value
/// it parses to, so it is no repeat even when it parses equal.
fn repeats_structured(text: &str, structured: &Value, serialized: &str) -> bool {
    if text == serialized {
        return true;
    }
    let without_escaped_backslashes = text.replace("\\\\", "");
    if without_escaped_backslashes.contains("\\u") || without_escaped_backslashes.contains("\\/") {
        return false;
    }
    serde_json::from_str::<Value>(text).is_ok_and(|parsed| parsed == *structured)
}

/// A completed standalone web search (`Extension` item of kind `web.search`),
/// which the web-search extension emits for a `web.run` call under the id of
/// that call: the model's function call, or a code-mode script's nested call.
/// Its action summarizes the first command of the request, and its results
/// are what the search service returned for display: content from the web,
/// never shown to the model in this form. The item carries no status, and
/// Codex also completes it for a search that failed, so it maps to a returned
/// result with no success claim. Only the action and the results are read;
/// the display `query` repeats the action. An action of another kind
/// quarantines the item by itself. See [`resolve_completed_duplicates`] for an
/// item whose call is also in the source.
fn completed_web_search(
    item: &Value,
    item_id: &str,
    tool: &mut CodexToolFields,
) -> Result<Option<&'static str>, &'static str> {
    let invalid = "Codex completed web search field has invalid type";
    let arguments = match item.get("action") {
        None | Some(Value::Null) => None,
        Some(action) if action.is_object() => {
            match web_search_action(action, STANDALONE_SEARCH_ACTIONS)? {
                Some(action) => Some(action),
                None => return Ok(Some("unknown_discriminator")),
            }
        }
        Some(_) => return Err(invalid),
    };
    let result = match item.get("results") {
        None | Some(Value::Null) => None,
        Some(results) if results.is_array() => Some(results.clone()),
        Some(_) => return Err(invalid),
    };
    tool.name = Some("web_search".to_owned());
    tool.arguments = arguments;
    tool.result_present = result.is_some();
    tool.result = result;
    tool.call_id = Some(item_id.to_owned());
    tool.completed_search = true;
    Ok(None)
}

/// The result keeps Codex's map of changes by path when a canonical object
/// can hold it. Otherwise the changes are listed instead, in the same order,
/// each entry naming its `path`: when any path is too long for a key (as many
/// absolute paths are), two paths are equal once normalized (one key would
/// fail the whole source), or there are more than `LOCAL_MAX_OBJECT_MEMBERS`
/// (32) changes (the map would be replaced). A list holds
/// `LOCAL_MAX_ARRAY_ITEMS` (64) changes; past that it is replaced and reported.
fn completed_file_change_result(item: &Value) -> Result<Option<Value>, &'static str> {
    let invalid = "Codex completed file change field has invalid type";
    let changes = item
        .get("changes")
        .and_then(Value::as_object)
        .ok_or(invalid)?;
    let mut admitted = Vec::new();
    let mut unsupported = false;
    for (path, change) in changes {
        let kind = change.get("type").and_then(Value::as_str).ok_or(invalid)?;
        let text_key = match kind {
            "add" | "delete" => "content",
            "update" => "unified_diff",
            _ => {
                unsupported = true;
                continue;
            }
        };
        let text = change
            .get(text_key)
            .filter(|v| v.is_string())
            .ok_or(invalid)?;
        let mut fields = serde_json::Map::from_iter([
            ("type".to_owned(), Value::String(kind.to_owned())),
            (text_key.to_owned(), text.clone()),
        ]);
        if kind == "update"
            && let Some(path) = change.get("move_path")
        {
            if !path.is_null() && !path.is_string() {
                return Err(invalid);
            }
            fields.insert("move_path".to_owned(), path.clone());
        }
        admitted.push((path, fields));
    }
    let mut keys = std::collections::BTreeSet::new();
    let keyed = admitted.len() <= telltale_schema::observation::LOCAL_MAX_OBJECT_MEMBERS
        && admitted
            .iter()
            .all(|(path, _)| object_key(path).is_some_and(|key| keys.insert(key)));
    let changes = if keyed {
        Value::Object(
            admitted
                .into_iter()
                .map(|(path, fields)| (path.clone(), Value::Object(fields)))
                .collect(),
        )
    } else {
        Value::Array(
            admitted
                .into_iter()
                .map(|(path, mut fields)| {
                    fields.insert("path".to_owned(), Value::String(path.clone()));
                    Value::Object(fields)
                })
                .collect(),
        )
    };
    let mut result = serde_json::Map::from_iter([("changes".to_owned(), changes)]);
    for key in ["status", "auto_approved", "stdout", "stderr"] {
        if let Some(value) = item.get(key) {
            if !value.is_null()
                && if key == "auto_approved" {
                    !value.is_boolean()
                } else {
                    !value.is_string()
                }
            {
                return Err(invalid);
            }
            result.insert(key.to_owned(), value.clone());
        }
    }
    Ok((!unsupported).then_some(Value::Object(result)))
}

/// The canonical object key for `path`, normalized, if it is admitted as a key
/// as written and once normalized (normalization can lengthen it).
fn object_key(path: &str) -> Option<String> {
    use telltale_schema::observation::{JsonValue, LOCAL_MAX_KEY_BYTES};
    match JsonValue::string(path) {
        JsonValue::String(key)
            if path.len() <= LOCAL_MAX_KEY_BYTES && key.len() <= LOCAL_MAX_KEY_BYTES =>
        {
            Some(key)
        }
        _ => None,
    }
}

fn resolve_mirrors(records: &mut [CodexNativeRecord]) -> Result<(), &'static str> {
    use std::collections::{BTreeMap, BTreeSet};
    let mut assistant = BTreeMap::new();
    let mut user_turns = BTreeSet::new();
    for (index, record) in records.iter().enumerate() {
        // A quarantined completed message cannot stand in for its raw mirror.
        let (Some(coords), Some(owner), None) = (
            &record.completed,
            &record.effective_session_id,
            record.quarantine,
        ) else {
            continue;
        };
        if record.role.as_deref() == Some("assistant")
            && record.discriminator.as_deref() == Some("assistant_message")
        {
            let key = (
                owner.clone(),
                coords.turn_id.clone(),
                coords.item_id.clone(),
            );
            if let Some(previous) = assistant.insert(key, index)
                && records[previous].blocks != record.blocks
            {
                return Err("Codex stable-ID completed messages disagree");
            }
        } else if record.role.as_deref() == Some("user") && record.paginated {
            user_turns.insert((owner.clone(), coords.turn_id.clone()));
        }
    }
    let mut mirrored = Vec::new();
    for (index, record) in records.iter().enumerate() {
        let (Some(owner), Some(turn)) = (&record.effective_session_id, &record.response_turn_id)
        else {
            continue;
        };
        if record.discriminator.as_deref() != Some("message")
            || !record.blocks.as_ref().is_some_and(|b| {
                b.iter()
                    .all(|p| matches!(p, CodexContentBlock::Text { text: Some(_) }))
            })
        {
            continue;
        }
        if record.role.as_deref() == Some("assistant") {
            if let Some(id) = &record.response_id
                && let Some(completed) = assistant.get(&(owner.clone(), turn.clone(), id.clone()))
            {
                if records[*completed].blocks != record.blocks {
                    return Err("Codex stable-ID message mirrors disagree");
                }
                mirrored.push(index);
            }
        } else if record.role.as_deref() == Some("user")
            && record.paginated
            && user_turns.contains(&(owner.clone(), turn.clone()))
        {
            mirrored.push(index);
        }
    }
    for index in mirrored {
        records[index].mirrored = true;
    }
    Ok(())
}

/// A completed standalone search that follows its `web.run` call in the
/// same session repeats that call: the call record is the request and the
/// call's output record, when there is one, is its result. Such an item has
/// been checked like any other and is counted but not projected. Codex writes
/// the model's call before the tool runs, so the call precedes its item. Only
/// records before the item decide, matched by the call's own `call_id` and the
/// item's own `id`: appending to the rollout never changes an earlier item's
/// decision, and an item whose call appears only after it stays projected. So
/// does an item that searched for something the call does not hold, since the
/// id alone does not make it that call's. A search made from a code-mode
/// script has no call record (its item id is the script's own nested call id),
/// and its item stays the only record of the search.
///
/// The same rule decides a completed MCP call's structured content: the
/// output of a preceding call of the model carries it, so the item does not;
/// a script's call has no other record, so its item does. Codex gives a
/// script's nested call the id `exec-` and a fresh UUID v4
/// (`core/src/tools/code_mode/delegate.rs` at the pinned commit), which no
/// call of the model shares.
///
/// A completed MCP call is a request as well unless a call record of the same
/// call is in its session, so each call is requested exactly once. This looks
/// past the item, unlike the decisions above: Codex never writes a call after
/// its item, and a source that holds one must still not count the call twice.
/// An id alone does not say it is the same call, since whoever writes the call
/// chooses it: the tool, its server and the arguments must agree as well (see
/// [`CallRecord::is_of`]), each call record stands for one call, and an item
/// that agrees with none is a request of its own. So is the first of several
/// items that agree with each other.
fn resolve_completed_duplicates(records: &mut [CodexNativeRecord]) {
    let mut calls = item_call_records(records);
    let mut requested = std::collections::BTreeSet::new();
    let mut web_runs = std::collections::BTreeMap::<_, Vec<Vec<String>>>::new();
    for (index, record) in records.iter_mut().enumerate() {
        if record.quarantine.is_some() {
            continue;
        }
        let Some(owner) = record.effective_session_id.clone() else {
            continue;
        };
        let item = record
            .completed
            .as_ref()
            .map(|c| (owner.clone(), c.item_id.clone()));
        if let (Some(item), Some((server, tool))) = (&item, record.tool.mcp_tool.clone()) {
            let arguments = call_arguments(record.tool.arguments.as_ref());
            let key = (item.0.clone(), item.1.clone(), arguments);
            let call = calls.get_mut(&key).and_then(|open| {
                let at = open
                    .iter()
                    .take(COMPARED_CALL_RECORDS)
                    .position(|call| call.is_of(&server, &tool))?;
                open.remove(at)
            });
            if requested.insert((key, server, tool)) && call.is_none() {
                record.tool.requested_by_item = true;
                record.contribution_strings = argument_contributions(&record.tool);
            }
            if call.is_some_and(|call| call.function && call.index < index) {
                record.tool.structured_text = None;
            }
        } else if record.tool.web_run_call
            && record.envelope == CodexEnvelope::ResponseItem
            && record.discriminator.as_deref() == Some("function_call")
            && let Some(call) = record.tool.call_id.clone()
        {
            let calls = web_runs.entry((owner, call)).or_default();
            if calls.len() < COMPARED_CALL_RECORDS {
                calls.push(argument_strings(record.tool.arguments.as_ref()));
            }
        } else if record.tool.completed_search
            && let Some(calls) = item.and_then(|item| web_runs.get(&item))
            && let searched = searched_strings(record.tool.arguments.as_ref())
            && calls
                .iter()
                .any(|call| searched.iter().all(|text| call.contains(text)))
        {
            record.auxiliary = true;
            record.tool = CodexToolFields::default();
        }
    }
}

/// Session, call id and arguments ([`call_arguments`]) of a call.
type CallKey = (String, String, String);

/// How many call records an item is compared with. Past it the item counts as
/// another call, which is read twice, never missed.
const COMPARED_CALL_RECORDS: usize = 16;

/// A call record that a completed MCP item may be the result of.
struct CallRecord {
    namespace: Option<String>,
    name: String,
    index: usize,
    /// A `function_call`, whose output carries the item's structured content.
    function: bool,
}

/// Every string in a call's arguments, which may be JSON text.
fn argument_strings(arguments: Option<&Value>) -> Vec<String> {
    match arguments {
        Some(Value::String(text)) => serde_json::from_str::<Value>(text)
            .map(|value| collect_string_values(&value))
            .unwrap_or_default(),
        Some(value) => collect_string_values(value),
        None => Vec::new(),
    }
}

/// The queries, addresses and patterns of a completed search's action.
fn searched_strings(action: Option<&Value>) -> Vec<String> {
    let members = action.and_then(Value::as_object).into_iter().flatten();
    members
        .filter(|(key, _)| *key != "type")
        .flat_map(|(_, value)| collect_string_values(value))
        .collect()
}

/// The call records whose session and id a completed MCP item has.
fn item_call_records(
    records: &[CodexNativeRecord],
) -> std::collections::BTreeMap<CallKey, std::collections::VecDeque<CallRecord>> {
    let items = records
        .iter()
        .filter(|record| record.quarantine.is_none() && record.tool.completed_mcp)
        .filter_map(|record| {
            let item = record.completed.as_ref()?;
            Some((record.effective_session_id.as_deref()?, &*item.item_id))
        })
        .collect::<std::collections::BTreeSet<_>>();
    let mut calls = std::collections::BTreeMap::<_, std::collections::VecDeque<_>>::new();
    for (index, record) in records.iter().enumerate() {
        let Some(owner) = record.effective_session_id.as_deref().filter(|_| {
            record.quarantine.is_none() && record.accounting_kind() == RecordKind::ToolCall
        }) else {
            continue;
        };
        let blocks = record
            .blocks
            .iter()
            .flatten()
            .filter_map(|block| match block {
                CodexContentBlock::ToolUse {
                    id, name, input, ..
                } => Some((id.as_ref()?, None, name.as_ref()?, input.as_ref())),
                _ => None,
            });
        let own = record.tool.call_id.as_ref().zip(record.tool.name.as_ref());
        let own = own.map(|(id, name)| {
            let namespace = record.tool.namespace.clone();
            (id, namespace, name, record.tool.arguments.as_ref())
        });
        for (id, namespace, name, arguments) in blocks.chain(own) {
            if items.contains(&(owner, id.as_str())) {
                let key = (owner.to_owned(), id.clone(), call_arguments(arguments));
                calls.entry(key).or_default().push_back(CallRecord {
                    namespace,
                    name: name.clone(),
                    index,
                    function: record.envelope == CodexEnvelope::ResponseItem
                        && record.discriminator.as_deref() == Some("function_call"),
                });
            }
        }
    }
    calls
}

/// A call's arguments as one text to compare: Codex parses the JSON text of
/// the model's call into the value its item reports, and an empty text, no
/// value and an empty object are all no arguments. Object members are in key
/// order, whichever order a map of this build keeps.
fn call_arguments(arguments: Option<&Value>) -> String {
    fn write(value: &Value, text: &mut String) {
        match value {
            Value::Object(members) => {
                text.push('{');
                let members = members.iter().collect::<std::collections::BTreeMap<_, _>>();
                for (key, value) in members {
                    text.push_str(&Value::from(key.as_str()).to_string());
                    text.push(':');
                    write(value, text);
                    text.push(',');
                }
                text.push('}');
            }
            Value::Array(items) => {
                text.push('[');
                for item in items {
                    write(item, text);
                    text.push(',');
                }
                text.push(']');
            }
            _ => text.push_str(&value.to_string()),
        }
    }
    let mut text = String::new();
    match arguments {
        None | Some(Value::Null) => {}
        Some(Value::String(json)) => match serde_json::from_str::<Value>(json) {
            Ok(value) => write(&value, &mut text),
            Err(_) => text.push_str(json.trim()),
        },
        Some(value) => write(value, &mut text),
    }
    if matches!(text.as_str(), "null" | "{}") {
        text.clear();
    }
    text
}

impl CallRecord {
    /// Whether the record names `tool` of `server`, whose raw names an item
    /// holds, as Codex names them to the model (`codex-mcp/src/tools.rs` and
    /// `codex-mcp/src/codex_apps.rs` at the pinned commit): a namespace of the
    /// server and then the tool, every other character than a letter, digit or
    /// `_` replaced by `_`. Connector tools of the `codex_apps` server have the
    /// connector's name moved from the tool into the namespace. A record with
    /// no namespace may name the tool alone; it states no server. A name Codex
    /// had to shorten or make unique by a hash is not recognized, so that call
    /// is read twice.
    fn is_of(&self, server: &str, tool: &str) -> bool {
        fn plain(name: &str) -> String {
            let plain = |c: char| if c.is_ascii_alphanumeric() { c } else { '_' };
            name.chars().map(plain).collect()
        }
        fn joined(namespace: &str, name: &str) -> String {
            let (namespace, name) = (plain(namespace), plain(name));
            let namespace = namespace.trim_end_matches('_');
            format!("{namespace}__{}", name.trim_start_matches('_'))
        }
        fn letters(name: &str) -> String {
            let letters = name.chars().filter(char::is_ascii_alphanumeric);
            letters.map(|c| c.to_ascii_lowercase()).collect()
        }
        let called = match &self.namespace {
            Some(namespace) => joined(namespace, &self.name),
            None if plain(&self.name) == plain(tool) => return true,
            None => plain(&self.name),
        };
        let called = called.strip_prefix("mcp__").unwrap_or(&called);
        if called == joined(server, tool) {
            return true;
        }
        server == "codex_apps"
            && called.strip_prefix("codex_apps__").is_some_and(|called| {
                let tool = letters(tool);
                !tool.is_empty() && (letters(called) == tool || letters(&self.name) == tool)
            })
    }
}

/// The argument strings of a request whose arguments are a value, not JSON
/// text: one read from its completed item, or a local shell call. One with a
/// control character other than white space is left out: accounting would
/// reject the token holding it, and with it the item's result.
fn argument_contributions(tool: &CodexToolFields) -> Vec<String> {
    let mut strings = tool
        .arguments
        .as_ref()
        .map(collect_string_values)
        .unwrap_or_default();
    strings.retain(|text| !text.chars().any(|c| c.is_control() && !c.is_whitespace()));
    strings
}

/// Legacy events have no shared IDs. Pair only an adjacent, ordered per-text
/// fanout with one raw response, never equal text elsewhere in the session.
/// The canonical owner must validate the raw response before suppressing events.
pub(crate) fn legacy_message_group(
    records: &[CodexNativeRecord],
    start: usize,
) -> Option<(usize, usize)> {
    let raw = if records[start].is_legacy_agent_message() {
        start
            + records[start..]
                .iter()
                .take_while(|record| record.is_legacy_agent_message())
                .count()
    } else {
        start
    };
    let response = records.get(raw)?;
    if response.paginated
        || response.mirrored
        || response.envelope != CodexEnvelope::ResponseItem
        || response.discriminator.as_deref() != Some("message")
        || response.role.as_deref() != Some("assistant")
    {
        return None;
    }
    let parts = response.blocks.as_ref().filter(|parts| !parts.is_empty())?;
    let event_start = if raw == start { raw + 1 } else { start };
    let event_end = event_start.checked_add(parts.len())?;
    if raw != start && event_end != raw {
        return None;
    }
    let events = records.get(event_start..event_end)?;
    let owner = response.effective_session_id.as_ref()?;
    for (part, event) in parts.iter().zip(events) {
        if !matches!(part, CodexContentBlock::Text { text: Some(_) })
            || !event.is_legacy_agent_message()
            || event.effective_session_id.as_ref() != Some(owner)
            || event.message_phase != response.message_phase
            || event.blocks.as_deref() != Some(std::slice::from_ref(part))
        {
            return None;
        }
    }
    Some((raw, if raw == start { event_end } else { raw + 1 }))
}

fn codex_attestation(value: &Value, semantic: &Value) -> Result<SessionMetadata, AcquisitionError> {
    let mut metadata = SessionMetadata::default();
    for envelope in codex_envelopes(value, semantic) {
        metadata.merge(&SessionMetadata::from_fields(
            envelope,
            &["agent", "agent_nickname"],
            &["model"],
            &["provider", "model_provider"],
        )?);
    }
    Ok(metadata)
}

fn codex_envelopes<'a>(value: &'a Value, semantic: &'a Value) -> Vec<&'a Value> {
    if value.get("type").and_then(Value::as_str) == Some("world_state") {
        return vec![
            value,
            value.get("payload").expect("validated world state payload"),
        ];
    }
    let mut envelopes = vec![value, semantic];
    if semantic.get("type").and_then(Value::as_str) != Some("web_search_call")
        && let Some(message) = semantic.get("message").filter(|v| v.is_object())
    {
        envelopes.push(message);
    }
    if matches!(
        value.get("type").and_then(Value::as_str),
        Some("session_meta" | "response_item" | "event_msg" | "turn_context")
    ) && let Some(payload) = value.get("payload").filter(|v| v.is_object())
    {
        envelopes.push(payload);
    }
    envelopes
}

pub(crate) fn codex_record_value(value: &Value) -> &Value {
    if value.get("type").and_then(Value::as_str) == Some("response_item") {
        value
            .get("payload")
            .filter(|payload| payload.is_object())
            .unwrap_or(value)
    } else {
        value
    }
}

impl CodexNativeRecord {
    pub(crate) fn is_legacy_agent_message(&self) -> bool {
        !self.paginated
            && self.envelope == CodexEnvelope::EventMessage
            && self.discriminator.as_deref() == Some("agent_message")
    }

    pub(crate) fn accounting_kind(&self) -> RecordKind {
        if self.auxiliary {
            return RecordKind::Other;
        }
        if self.session_metadata {
            return RecordKind::SessionMeta;
        }
        if self.tool.requested_by_item {
            return RecordKind::ToolCall;
        }
        codex_accounting_kind(
            self.discriminator.as_deref(),
            self.role.as_deref(),
            &self.blocks,
            &self.tool,
        )
    }

    /// One name per tool call of this unit, in source order: each `tool_use`
    /// content block, as projection emits them, or else the record's own
    /// tool.
    pub(crate) fn accounting_tool_names(&self) -> Vec<Option<&str>> {
        let names = self
            .blocks
            .iter()
            .flatten()
            .filter_map(|block| match block {
                CodexContentBlock::ToolUse { name, .. } => Some(name.as_deref()),
                _ => None,
            })
            .collect::<Vec<_>>();
        if names.is_empty() {
            vec![self.tool.name.as_deref()]
        } else {
            names
        }
    }

    pub(crate) fn contribution_strings(&self) -> &[String] {
        &self.contribution_strings
    }

    /// A content-free native coordinate for a quarantined record: the
    /// completed item, response or tool call id, when the record has one.
    pub(crate) fn quarantine_native_id(&self) -> String {
        self.completed
            .as_ref()
            .map(|coords| coords.item_id.clone())
            .or_else(|| self.response_id.clone())
            .or_else(|| self.tool.call_id.clone())
            .unwrap_or_default()
    }
}

fn codex_accounting_kind(
    discriminator: Option<&str>,
    role: Option<&str>,
    blocks: &Option<Vec<CodexContentBlock>>,
    tool: &CodexToolFields,
) -> RecordKind {
    if blocks.as_ref().is_some_and(|blocks| {
        blocks
            .iter()
            .any(|block| matches!(block, CodexContentBlock::ToolUse { .. }))
    }) || matches!(
        discriminator,
        Some(
            "tool_call"
                | "function_call"
                | "custom_tool_call"
                | "web_search_call"
                | "local_shell_call"
        )
    ) {
        return RecordKind::ToolCall;
    }
    if discriminator == Some("tool")
        && (tool.result_present
            || tool.error_present
            || matches!(tool.status.as_deref(), Some("completed" | "error")))
    {
        return RecordKind::ToolResult;
    }
    if blocks.as_ref().is_some_and(|blocks| {
        blocks
            .iter()
            .any(|block| matches!(block, CodexContentBlock::ToolResult { .. }))
    }) || matches!(
        discriminator,
        Some("tool_result" | "function_call_output" | "custom_tool_call_output")
    ) {
        return RecordKind::ToolResult;
    }
    if discriminator == Some("tool") {
        return RecordKind::ToolCall;
    }
    match (discriminator, role) {
        (_, Some("system" | "developer")) => RecordKind::Other,
        (Some("user_message" | "user"), _) | (Some("text" | "message"), Some("user")) => {
            RecordKind::UserMessage
        }
        // Legacy agent_message events carry an assistant role; an inter-agent
        // response item sharing the discriminator stays Other.
        (Some("assistant_message" | "assistant" | "gemini" | "model" | "plan"), _)
        | (Some("text" | "message" | "agent_message"), Some("assistant" | "model")) => {
            RecordKind::AssistantMessage
        }
        (Some("session_meta"), _) => RecordKind::SessionMeta,
        _ => RecordKind::Other,
    }
}

pub(crate) fn codex_discriminator(value: &Value) -> Option<&str> {
    value
        .get("payload")
        .and_then(|payload| payload.get("type"))
        .and_then(Value::as_str)
        .or_else(|| {
            value
                .get("payload")
                .and_then(|payload| payload.get("payload"))
                .and_then(|payload| payload.get("type"))
                .and_then(Value::as_str)
        })
        .or_else(|| value.get("type").and_then(Value::as_str))
        .or_else(|| value.get("role").and_then(Value::as_str))
        .or_else(|| {
            value
                .get("message")
                .and_then(|message| message.get("role"))
                .and_then(Value::as_str)
        })
}

pub(crate) fn is_known_codex_discriminator(kind: &str) -> bool {
    matches!(
        kind,
        "user_message"
            | "user"
            | "assistant_message"
            | "agent_message"
            | "assistant"
            | "gemini"
            | "model"
            | "text"
            | "message"
            | "tool_call"
            | "web_search_call"
            | "local_shell_call"
            | "tool_result"
            | "custom_tool_call"
            | "custom_tool_call_output"
            | "tool"
            | "session_meta"
    )
}

pub(crate) fn content_blocks(value: &Value) -> Option<&Vec<Value>> {
    value
        .get("message")
        .and_then(|message| message.get("content"))
        .or_else(|| value.get("content"))
        .and_then(Value::as_array)
}

fn codex_envelope(value: &Value) -> CodexEnvelope {
    match value.get("type").and_then(Value::as_str) {
        Some("response_item") => CodexEnvelope::ResponseItem,
        Some("event_msg") => CodexEnvelope::EventMessage,
        _ => CodexEnvelope::Bare,
    }
}

fn codex_semantic_value(value: &Value, envelope: CodexEnvelope) -> &Value {
    match envelope {
        CodexEnvelope::ResponseItem | CodexEnvelope::EventMessage => value
            .get("payload")
            .filter(|payload| payload.is_object())
            .map(|payload| {
                if payload.get("type").is_none() {
                    payload
                        .get("payload")
                        .filter(|nested| nested.is_object())
                        .unwrap_or(payload)
                } else {
                    payload
                }
            })
            .unwrap_or(value),
        CodexEnvelope::Bare => value,
    }
}

// Own the exact outer shape here; the permissive conversational discriminator
// lookup must never grant auxiliary support to bare, unknown, or nested wrappers.
fn is_codex_auxiliary(value: &Value) -> Result<bool, &'static str> {
    if value.get("type").and_then(Value::as_str) == Some("world_state") {
        let payload = value
            .get("payload")
            .filter(|payload| payload.is_object())
            .ok_or("Codex world state payload must be an object")?;
        if payload.get("type").is_some() || payload.get("payload").is_some() {
            return Err("Codex world state payload must not contain discriminator or wrapper keys");
        }
        if !payload.get("full").is_some_and(Value::is_boolean)
            || !payload.get("state").is_some_and(Value::is_object)
        {
            return Err("Codex world state requires boolean full and object state");
        }
        return Ok(true);
    }
    let Some(payload) = value.get("payload").filter(|payload| payload.is_object()) else {
        return Ok(false);
    };
    Ok(match value.get("type").and_then(Value::as_str) {
        Some("turn_context") => {
            if payload.get("type").is_some() || payload.get("payload").is_some() {
                return Err(
                    "Codex turn context payload must not contain discriminator or wrapper keys",
                );
            }
            true
        }
        // Per-response token counters, and a compaction checkpoint whose
        // replacement history restates turns already in this file.
        Some("token_usage_record" | "compacted") => {
            if payload.get("type").is_some() || payload.get("payload").is_some() {
                return Err(
                    "Codex bookkeeping payload must not contain discriminator or wrapper keys",
                );
            }
            true
        }
        Some("response_item") => match payload.get("type").and_then(Value::as_str) {
            Some("reasoning") => true,
            Some("additional_tools") => is_tool_declaration_prefix(payload),
            Some("configuration_update") => is_effort_update(payload),
            _ => false,
        },
        Some("event_msg") => match payload.get("type").and_then(Value::as_str) {
            Some("raw_response_completed") => is_guardian_usage(payload),
            kind => matches!(
                kind,
                Some(
                    "task_started"
                        | "task_complete"
                        | "turn_aborted"
                        | "thread_settings_applied"
                        | "token_count"
                        | "agent_reasoning"
                        | "agent_reasoning_raw_content"
                        | "agent_reasoning_section_break"
                        | "reasoning_content_delta"
                        | "reasoning_raw_content_delta"
                )
            ),
        },
        _ => false,
    })
}

/// Whether `value` is an object with no member outside `keys`.
fn has_only(value: &Value, keys: &[&str]) -> bool {
    let known = |key: &String| keys.contains(&key.as_str());
    value.as_object().is_some_and(|m| m.keys().all(known))
}

/// The tool declarations Codex places before a request (`AdditionalTools`):
/// prompt scaffolding rebuilt on every request, not conversation or activity.
/// Any other shape stays unrecognized and is quarantined by itself.
fn is_tool_declaration_prefix(payload: &Value) -> bool {
    has_only(payload, &["type", "id", "role", "tools"])
        && payload.get("role").is_some_and(Value::is_string)
        && payload.get("tools").is_some_and(Value::is_array)
        && payload
            .get("id")
            .is_none_or(|id| id.is_null() || id.is_string())
}

/// The reasoning effort the harness places in history for the backend
/// (`ConfigurationUpdate`), which the turn context also records. Any other
/// shape stays unrecognized and is quarantined by itself.
fn is_effort_update(payload: &Value) -> bool {
    has_only(payload, &["type", "reasoning"])
        && payload.get("reasoning").is_some_and(|reasoning| {
            has_only(reasoning, &["effort"])
                && reasoning.get("effort").is_some_and(Value::is_string)
        })
}

/// A Guardian response's token usage, the only `raw_response_completed` Codex persists.
fn is_guardian_usage(payload: &Value) -> bool {
    has_only(
        payload,
        &[
            "type",
            "response_id",
            "guardian",
            "token_usage",
            "usage_metadata",
        ],
    ) && payload.get("guardian").is_some_and(Value::is_object)
}

fn codex_role(value: &Value, semantic_value: &Value) -> Option<String> {
    nested_string_field(value, "role").or_else(|| {
        semantic_value
            .get("message")
            .and_then(|message| message.get("role"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
    })
}

fn codex_message_content(value: &Value) -> Option<Value> {
    if let Some(message) = value.get("message")
        && !message.is_array()
    {
        if let Some(content) = message.get("content") {
            return Some(content.clone());
        }
        if !message.is_object() {
            return Some(message.clone());
        }
    }
    value
        .get("content")
        .filter(|content| !content.is_array())
        .cloned()
        .or_else(|| value.get("text").cloned())
}

fn codex_content_block(value: &Value) -> CodexContentBlock {
    let Some(object) = value.as_object() else {
        return CodexContentBlock::Unknown;
    };
    match object.get("type").and_then(Value::as_str) {
        Some("text" | "input_text" | "output_text") => CodexContentBlock::Text {
            text: object
                .get("text")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
        },
        Some("tool_use") => CodexContentBlock::ToolUse {
            id: object
                .get("id")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            name: object
                .get("name")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            input: object.get("input").cloned(),
            input_present: object.contains_key("input"),
        },
        Some("tool_result") => {
            let result = object
                .get("content")
                .or_else(|| object.get("output"))
                .or_else(|| object.get("result"))
                .cloned();
            CodexContentBlock::ToolResult {
                call_id: object
                    .get("tool_use_id")
                    .or_else(|| object.get("call_id"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                result_present: result.is_some(),
                result,
                is_error: object.get("is_error").and_then(Value::as_bool),
                is_error_present: object.contains_key("is_error"),
            }
        }
        _ => CodexContentBlock::Unknown,
    }
}

fn codex_tool_fields(value: &Value) -> CodexToolFields {
    let discriminator = value.get("type").and_then(Value::as_str);
    let arguments = value.get("arguments").or_else(|| value.get("input"));
    let is_generic = discriminator == Some("tool");
    let state = value.get("state").and_then(Value::as_object);
    let result = if is_generic {
        state.and_then(|state| state.get("output")).cloned()
    } else if matches!(
        discriminator,
        Some("tool_result" | "custom_tool_call_output" | "function_call_output")
    ) {
        value
            .get("output")
            .or_else(|| value.get("result"))
            .or_else(|| value.get("content"))
            .or_else(|| value.get("message"))
            .cloned()
    } else {
        None
    };
    let error = if is_generic {
        state.and_then(|state| state.get("error")).cloned()
    } else {
        value.get("error").cloned()
    };
    CodexToolFields {
        name: nested_string_field(value, "tool_name")
            .or_else(|| nested_string_field(value, "tool"))
            .or_else(|| nested_string_field(value, "name")),
        namespace: value
            .get("namespace")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        web_run_call: value.get("namespace").and_then(Value::as_str) == Some("web")
            && value.get("name").and_then(Value::as_str) == Some("run")
            && value.get("call_id").is_some_and(Value::is_string),
        arguments: arguments.cloned(),
        call_id: value
            .get("call_id")
            .or_else(|| value.get("tool_use_id"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        result_present: result.is_some(),
        result,
        status: state
            .and_then(|state| state.get("status"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        error_present: error.is_some(),
        error,
        is_error: value.get("is_error").and_then(Value::as_bool),
        is_error_present: value.get("is_error").is_some(),
        command: value
            .get("command")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        ..CodexToolFields::default()
    }
}
