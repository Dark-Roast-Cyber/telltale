//! Crate-private Codex JSONL envelope, content and tool structures, and their
//! extraction. A known schema failure is terminal; there is no fallback
//! parser.

use super::same_call::{SameCalls, argument_contributions};
use crate::acquisition::containment::{
    UNREADABLE_RECORD, UNUSABLE_CONTENT, UNUSABLE_RECORD_ID, add_code, is_result,
    is_session_marker, is_type, restore_calls, restore_type,
};
use crate::acquisition::{
    AcquisitionError, Containment, RecordReader, SessionMetadata, encoded_bound, first_stated_text,
    run_bounds, stated_session, stated_text,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use crate::acquisition::transcript::InjectedText;
use crate::source_read::{
    PRODUCTION_RECORD_BYTES, SourceReadError, collect_request_strings, collect_string_values,
    field_value, nested_string_field, without_halves,
};
use telltale_schema::observation::{JsonValue, LOCAL_MAX_STRING_BYTES};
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
    /// [`super::same_call`] found no record of the same call.
    pub(crate) requested_by_item: bool,
    /// Whether that request is counted with a call record it may be of: they
    /// agree in the tool or in the arguments, not in both.
    pub(crate) counted_with_call: bool,
    pub(crate) completed_search: bool,
    /// Whether the record is a `web.run` call: its own `namespace` and `name`
    /// are exactly `web` and `run`, and it has its own `call_id`, not only a
    /// `tool_use_id`.
    pub(crate) web_run_call: bool,
    /// A completed MCP call's serialized structured content beside content:
    /// its second result, unless [`super::same_call`] finds the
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
    /// What the record is known by: its ordinal, or else a number that no
    /// ordinal can be.
    pub(crate) source_sequence: u64,
    /// Where it stands among the others, for their order.
    pub(crate) place: u64,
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
    /// The code of what the record is evaluated without.
    pub(crate) contained: Option<&'static str>,
    /// Codex wrote this user message.
    pub(crate) injected: Option<InjectedText>,
}

#[cfg(test)]
pub(crate) fn extract_codex_native_records(
    source: &Source,
) -> Result<Vec<CodexNativeRecord>, SourceReadError> {
    crate::acquisition::read_native_records(source, CodexReader::new(source))
}

/// Reads one record from each value of a rollout, with what later records
/// need of earlier ones.
#[derive(Clone)]
pub(crate) struct CodexReader<'a> {
    source: &'a Source,
    position: u64,
    ordinals: Ordinals,
    /// The first session metadata names two sessions, and none after it one: it
    /// is not known whose the records without one are.
    unowned: bool,
    inherited_session_id: Option<String>,
    inherited_root_id: Option<String>,
    paginated: bool,
    import_turns: BTreeMap<Option<String>, bool>,
    owner: Option<OwnerKey>,
    calls: SameCalls,
    completed: CompletedMessages,
    /// Whether `completed` holds the whole rollout: the second pass.
    settled: bool,
    /// The most texts of one raw response that legacy events may repeat.
    most_texts: usize,
    observed: u64,
    /// The records whose types were restored, by position.
    restored: BTreeSet<u64>,
}

impl<'a> CodexReader<'a> {
    pub(crate) fn new(source: &'a Source) -> Self {
        Self {
            source,
            position: 0,
            ordinals: Ordinals::Unread,
            unowned: false,
            inherited_session_id: None,
            inherited_root_id: None,
            paginated: false,
            import_turns: BTreeMap::new(),
            owner: None,
            calls: SameCalls::default(),
            completed: CompletedMessages::default(),
            settled: false,
            most_texts: 0,
            observed: 0,
            restored: BTreeSet::new(),
        }
    }

    fn drift(&self, detail: &'static str) -> SourceReadError {
        SourceReadError::SchemaDrift {
            client: self.source.client,
            source_id: self.source.source_id.clone(),
            detail,
        }
    }
}

impl RecordReader for CodexReader<'_> {
    type Record = CodexNativeRecord;

    fn observe(&mut self, value: &mut Value) {
        repair_arguments(value);
        if restore_types(value) {
            self.restored.insert(self.observed);
        }
        self.observed += 1;
        self.calls.observe(value);
    }

    fn read(&mut self, value: &Value) -> Result<CodexNativeRecord, SourceReadError> {
        let mut record = self.record(value)?;
        if !self.settled && record.joins_run() {
            let texts = record.blocks.as_ref().map_or(0, Vec::len);
            self.most_texts = self.most_texts.max(texts);
        }
        let Some(owner) = record.effective_session_id.as_deref() else {
            return Ok(record);
        };
        if self.owner.as_ref().is_none_or(|last| last.id != owner) {
            self.owner = Some(OwnerKey::new(owner));
        }
        let Some(OwnerKey { key: owner, .. }) = &self.owner else {
            return Ok(record);
        };
        if self.settled {
            record.mirrored = self.completed.mirrors(owner, &record);
            if self.completed.disagree(owner, &record) {
                add_code(&mut record.contained, UNUSABLE_RECORD_ID);
            }
        } else {
            self.completed.observe(owner, &record);
        }
        self.calls.resolve(self.position, owner, &mut record);
        Ok(record)
    }

    fn most_together(&self) -> usize {
        self.most_texts
    }

    fn follows_a_gap(&self) -> bool {
        self.ordinals.follows_a_gap()
    }

    fn ends_in_a_gap(&self) -> bool {
        self.ordinals.ends_in_a_gap()
    }

    /// Every item names the root session, which the start of a rollout tells.
    fn outside(&self, value: &Value) -> usize {
        let root = self.inherited_root_id.as_deref();
        let root = root.filter(|_| codex_discriminator(value) == Some("item_completed"));
        root.map_or(0, encoded_bound)
    }

    /// Only the end of a rollout tells which completed MCP items are the one
    /// record of their request.
    fn rewind(&mut self, _bytes: usize) -> Result<bool, SourceReadError> {
        let assistant = &mut self.completed.assistant;
        assistant.retain(|_, item| item.completed.is_some());
        let mut calls = std::mem::take(&mut self.calls);
        let recount = calls.settle();
        *self = Self {
            calls,
            completed: std::mem::take(&mut self.completed),
            settled: true,
            most_texts: self.most_texts,
            restored: std::mem::take(&mut self.restored),
            ..Self::new(self.source)
        };
        Ok(recount)
    }
}

impl CodexReader<'_> {
    fn record(&mut self, value: &Value) -> Result<CodexNativeRecord, SourceReadError> {
        let position = self.position;
        self.position += 1;
        let place = self
            .ordinals
            .observe(value, position)
            .map_err(|detail| self.drift(detail))?;
        let mut record = match self.own_record(value, position, &place) {
            Ok(record) => record,
            // The first record says how the others are read, and session
            // metadata whose they are, unless a record before it does: then they
            // stay that one's.
            Err(detail)
                if position == 0
                    || value.get("type").and_then(Value::as_str) == Some("session_meta")
                        && !self.has_owner() =>
            {
                return Err(self.drift(detail));
            }
            Err(_) => self.left_out(place.sequence, UNREADABLE_RECORD),
        };
        // One that is left out already keeps its own code.
        let is_read = record.quarantine.is_none();
        if self.unowned && is_read && record.effective_session_id.is_none() {
            record.attestation = Err(AcquisitionError::ConflictingSessionOwnership);
        }
        record.place = place.place;
        if place.stated_wrong {
            add_code(&mut record.contained, UNUSABLE_RECORD_ID);
        }
        if self.restored.contains(&position) && record.quarantine.is_none() {
            add_code(&mut record.contained, UNUSABLE_CONTENT);
        }
        Ok(record)
    }

    /// Whether a record before names the session of those after it.
    fn has_owner(&self) -> bool {
        let owner = self.inherited_session_id.as_deref();
        owner.is_some_and(|owner| !is_session_marker(owner))
    }

    /// A record that is not interpreted, by its place alone.
    fn left_out(&self, sequence: u64, code: &'static str) -> CodexNativeRecord {
        CodexNativeRecord {
            quarantine: Some(code),
            ..foreign_record(
                self.source,
                sequence,
                self.inherited_session_id.clone(),
                self.inherited_root_id.clone(),
                self.paginated,
                None,
                None,
            )
        }
    }

    fn own_record(
        &mut self,
        value: &Value,
        position: u64,
        place: &Place,
    ) -> Result<CodexNativeRecord, &'static str> {
        let source_sequence = place.sequence;
        if place.inherited {
            // Copied parent model context, never this thread's evidence: it
            // is not interpreted, changes no ownership state, and each unit is
            // quarantined by itself under the file's owner. The parent's own
            // rollout is the one evaluated.
            return if value.get("type").is_some_and(Value::is_string) {
                Ok(self.left_out(source_sequence, "foreign_thread_item"))
            } else {
                Err("Codex inherited history record requires a typed envelope")
            };
        }
        if !value.is_object() {
            return Err("JSONL record envelope must be an object");
        }
        let Self {
            source,
            ordinals,
            unowned,
            inherited_session_id,
            inherited_root_id,
            paginated,
            import_turns,
            ..
        } = self;
        let record_value = codex_record_value(value);
        let auxiliary = is_codex_auxiliary(value)?;
        if !auxiliary && codex_discriminator(value) == Some("item_completed") {
            return completed_record(
                value,
                source,
                source_sequence,
                inherited_session_id.as_deref(),
                inherited_root_id.clone(),
                *paginated,
            );
        }
        let mut containment = Containment::default();
        let envelope = codex_envelope(value);
        let semantic_value = codex_semantic_value(value, envelope);
        let response_message = envelope == CodexEnvelope::ResponseItem
            && value
                .get("payload")
                .and_then(|p| p.get("type"))
                .and_then(Value::as_str)
                == Some("message");
        // Inter-agent messages persist as their own response item type, not as
        // a misplaced legacy event. That unmapped unit is quarantined by itself
        // and keeps no content; a nested wrapper is unreadable below.
        let inter_agent = envelope == CodexEnvelope::ResponseItem
            && value.get("payload").is_some_and(|p| {
                p.get("type").and_then(Value::as_str) == Some("agent_message")
                    && p.get("payload").is_none()
            });
        let legacy_message = !inter_agent
            && [value, record_value]
                .into_iter()
                .any(|value| codex_discriminator(value) == Some("agent_message"));
        let web_search = [value, record_value]
            .into_iter()
            .any(|value| codex_discriminator(value) == Some("web_search_call"));
        let local_shell = !auxiliary
            && [value, record_value]
                .into_iter()
                .any(|value| codex_discriminator(value) == Some("local_shell_call"));
        for (selected, kind, wrapper) in [
            (legacy_message, "agent_message", "event_msg"),
            (web_search, "web_search_call", "response_item"),
        ] {
            if selected && !has_direct_wrapper(value, kind, wrapper) {
                return Err("Codex activity requires its exact direct wrapper");
            }
        }
        let message_phase = if response_message || legacy_message {
            containment.field(optional_string(semantic_value, "phase"))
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
        // where native_ordinals checked it.
        if metadata_payload.is_some_and(|p| {
            ["history_base", "subagent_history_start_ordinal"]
                .into_iter()
                .any(|key| p.get(key).is_some_and(|v| !v.is_null()))
                && !(position == 0 && matches!(ordinals, Ordinals::Native { .. }))
        }) {
            return Err("Codex inherited history coordinates are unsupported");
        }
        let mut root = None;
        let ownership = if let Some(meta) = public_meta {
            let owner = if position == 0 {
                header_owner(meta)
            } else {
                &meta["id"]
            };
            if stated_session(owner).is_none() {
                return Err(COORDINATE_REQUIRED);
            }
            if stated_session(&meta["id"]).is_none() {
                containment.unusable_session();
            }
            // A root session that cannot be one is left out: it links a thread
            // to its parent and owns nothing here.
            let mut stated = Containment::default();
            root = stated
                .session(meta.get("session_id"))
                .map_err(|_| COORDINATE_REQUIRED)?
                .filter(|_| stated.code().is_none());
            if root.is_none() && meta.get("session_id").is_some_and(|root| !root.is_null()) {
                containment.unusable_session();
            }
            containment.session(
                std::iter::once(owner)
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
            containment.session(codex_envelopes(value, semantic_value).into_iter().flat_map(
                |envelope| {
                    ["session_id", "sessionID", "sessionId"]
                        .into_iter()
                        .filter_map(move |key| envelope.get(key))
                },
            ))
        };
        // An ID that cannot be one takes no record from the file's owner.
        let replaces = |id: &String| {
            let before = inherited_session_id.as_deref();
            !is_session_marker(id) || before.is_none_or(is_session_marker)
        };
        let session_id = ownership.as_ref().ok().cloned().flatten().filter(replaces);
        let discriminator = codex_discriminator(record_value).map(ToOwned::to_owned);
        let session_metadata = !auxiliary
            && (discriminator.as_deref() == Some("session_meta")
                || (discriminator.is_none() && value.get("session_meta").is_some()));
        // A record that states two sessions is of neither, nor of the file's owner.
        let effective_session_id = ownership
            .is_ok()
            .then(|| session_id.clone().or(inherited_session_id.clone()))
            .flatten();
        if ownership.is_ok()
            && value.get("type").and_then(Value::as_str) == Some("event_msg")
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
        let owner = effective_session_id.as_deref();
        if (response_message || legacy_message || web_search)
            && names_other_thread([value, semantic_value], owner, !web_search)
        {
            return Err("Codex raw response has conflicting thread ownership");
        }
        if web_search && names_other_thread([value, semantic_value], owner, true) {
            containment.unusable_session();
        }
        // The same checks, but a call that fails them is left out by itself:
        // it is no evidence or activity of this thread. One that names no
        // thread is this one's.
        if local_shell {
            let direct = has_direct_wrapper(value, "local_shell_call", "response_item");
            let code = if !direct {
                Some("unknown_discriminator")
            } else if names_other_thread(
                [value, semantic_value],
                owner.filter(|owner| !is_session_marker(owner)),
                false,
            ) {
                Some("foreign_thread_item")
            } else {
                if names_other_thread([value, semantic_value], owner, true) {
                    containment.unusable_session();
                }
                None
            };
            if code.is_some() {
                return Ok(CodexNativeRecord {
                    quarantine: code,
                    ..foreign_record(
                        source,
                        source_sequence,
                        inherited_session_id.clone(),
                        inherited_root_id.clone(),
                        *paginated,
                        None,
                        semantic_value
                            .get("call_id")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned),
                    )
                });
            }
        }
        let response_turn_id = if response_message {
            containment.field(raw_message_turn_id(value, semantic_value))
        } else {
            None
        };
        let mut blocks = if legacy_message {
            Some(vec![CodexContentBlock::Text {
                text: semantic_value
                    .get("message")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
            }])
        } else if web_search || inter_agent {
            None
        } else {
            (!auxiliary)
                .then(|| content_blocks(semantic_value))
                .flatten()
                .map(|blocks| blocks.iter().map(codex_content_block).collect())
        };
        let (mut tool, quarantine) = if web_search {
            web_search_fields(semantic_value, &mut containment)
        } else if local_shell {
            local_shell_fields(semantic_value, &mut containment)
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
            codex_role(value, semantic_value)
        };
        // Only a tool record's own fields are a call or result.
        let own = !blocks.as_ref().is_some_and(|blocks| !blocks.is_empty())
            && matches!(
                codex_accounting_kind(discriminator.as_deref(), role.as_deref(), &blocks, &tool),
                RecordKind::ToolCall | RecordKind::ToolResult
            );
        contain_tools(&mut containment, &mut blocks, own.then_some(&mut tool));
        let mut response_id = if web_search {
            stated_text(semantic_value.get("id"))
        } else if response_message {
            semantic_value
                .get("id")
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .map(ToOwned::to_owned)
        } else {
            None
        };
        containment.record_id(&mut response_id);
        let attestation =
            ownership.and_then(|_| codex_attestation(value, semantic_value, &mut containment));
        let is_tool_call = !auxiliary
            && codex_accounting_kind(discriminator.as_deref(), role.as_deref(), &blocks, &tool)
                == RecordKind::ToolCall;
        let native = CodexNativeRecord {
            attestation,
            contained: containment.code(),
            source_sequence,
            place: source_sequence,
            adapter_id: source.source_id.clone(),
            effective_session_id,
            timestamp: nested_string_field(value, "timestamp"),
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
                collect_request_strings(record_value)
            } else {
                Vec::new()
            },
            blocks,
            tool,
            completed: None,
            root_session_id: None,
            response_id,
            response_turn_id,
            paginated: *paginated,
            mirrored: false,
            quarantine,
            injected: response_message
                .then(|| super::injected::injected(semantic_value, role.as_deref()))
                .flatten(),
        };

        if session_metadata && value.get("type").and_then(Value::as_str) == Some("session_meta") {
            // Until a record names one session, it is open whose the others are.
            *unowned |= inherited_session_id.is_none() && native.attestation.is_err();
            if let Some(session_id) = session_id {
                *unowned = false;
                *inherited_session_id = Some(session_id);
                *inherited_root_id = root;
                *paginated = public_meta.is_some_and(|p| {
                    p.get("history_mode").and_then(Value::as_str) == Some("paginated")
                });
            }
        }
        Ok(native)
    }
}

const COORDINATE_REQUIRED: &str = "Codex source coordinates must be nonempty bounded strings";

fn required_string<'a>(value: &'a Value, key: &str) -> Result<&'a str, &'static str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|v| {
            !v.trim().is_empty()
                && v.len() <= LOCAL_MAX_STRING_BYTES
                && !v.chars().any(char::is_control)
        })
        .ok_or(COORDINATE_REQUIRED)
}

/// Whether `value` is a `kind` record directly in a `wrapper` envelope.
fn has_direct_wrapper(value: &Value, kind: &str, wrapper: &str) -> bool {
    let is = |value: &Value, kind: &str| value.get("type").and_then(Value::as_str) == Some(kind);
    let payload = value.get("payload");
    is(value, wrapper) && payload.is_some_and(|p| is(p, kind) && p.get("payload").is_none())
}

/// Whether an envelope names a thread other than `owner`, or, if that counts too,
/// none that is a thread id.
fn names_other_thread(envelopes: [&Value; 2], owner: Option<&str>, unusable: bool) -> bool {
    envelopes
        .iter()
        .filter_map(|envelope| envelope.get("thread_id"))
        .any(|thread| match stated_session(thread) {
            Some((thread, usable)) => {
                (usable || unusable) && owner.is_some_and(|owner| thread != owner)
            }
            None => unusable,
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
    containment: &mut Containment,
) -> (CodexToolFields, Option<&'static str>) {
    let mut tool = CodexToolFields {
        name: Some("web_search".to_owned()),
        status: containment.field(optional_string(value, "status")),
        ..CodexToolFields::default()
    };
    let action = value.get("action");
    match web_search_action(action, HOSTED_SEARCH_ACTIONS, containment) {
        Ok(action) => {
            tool.arguments = action;
            (tool, None)
        }
        Err(code) => (tool, Some(code)),
    }
}

/// A call of the Responses API's own shell tool. It names no tool, so it gets
/// the name of the tool's type; its arguments are the reported action, whose
/// `command` is an argv array. Codex writes the output as a
/// `function_call_output` under the same call id. An action that is no command
/// quarantines the record by itself.
fn local_shell_fields(
    value: &Value,
    containment: &mut Containment,
) -> (CodexToolFields, Option<&'static str>) {
    let mut tool = CodexToolFields {
        call_id: value
            .get("call_id")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        ..CodexToolFields::default()
    };
    let unknown = Some("unknown_discriminator");
    let Some(action) = value.get("action").filter(|action| action.is_object()) else {
        return (tool, unknown);
    };
    match action.get("type").map(Value::as_str) {
        Some(Some("exec")) => {}
        Some(Some(_)) => return (tool, unknown),
        _ => containment.unusable_content(),
    }
    let command = match completed_argv(action.get("command"), containment) {
        Some(Value::Object(mut command)) => command.remove("command"),
        command => command,
    };
    let Some(command) = command else {
        return (tool, unknown);
    };
    let mut action = action.clone();
    action["command"] = command;
    tool.name = Some("local_shell".to_owned());
    tool.arguments = Some(action);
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

/// The closed fields of a search action of one of `kinds`, or the code of an
/// action of another kind. No other member of the action is kept. One that
/// states no kind has the fields of any.
fn web_search_action(
    action: Option<&Value>,
    kinds: &[(&str, &[&str])],
    containment: &mut Containment,
) -> Result<Option<Value>, &'static str> {
    let action = match action {
        None | Some(Value::Null) => return Ok(None),
        Some(action) if action.is_object() => action,
        Some(_) => {
            containment.unusable_content();
            return Ok(None);
        }
    };
    let mut fields = serde_json::Map::new();
    let keys = match action.get("type").and_then(Value::as_str) {
        Some(kind) => {
            fields.insert("type".to_owned(), Value::String(kind.to_owned()));
            let known = kinds.iter().find(|(name, _)| *name == kind);
            known.ok_or("unknown_discriminator")?.1
        }
        None => {
            containment.unusable_content();
            &["query", "queries", "url", "pattern"]
        }
    };
    for &key in keys {
        let value = match action.get(key) {
            None => continue,
            Some(Value::Array(items)) if key == "queries" => {
                let texts = items.iter().filter(|item| item.is_string());
                Value::Array(texts.cloned().collect())
            }
            Some(value) if value.is_null() || key != "queries" && value.is_string() => {
                value.clone()
            }
            Some(_) => Value::Null,
        };
        if Some(&value) != action.get(key) {
            containment.unusable_content();
        }
        fields.insert(key.to_owned(), value);
    }
    Ok(Some(Value::Object(fields)))
}

/// Whether a rollout numbers its records itself. The first record decides:
/// every record of such a rollout has an ordinal, and no record of another.
#[derive(Clone)]
enum Ordinals {
    Unread,
    /// No native ordinals. A later record with one is damaged, or fails the
    /// source unless the first is session metadata that declares no inherited history.
    Absent {
        refusal: Option<&'static str>,
    },
    Native {
        /// The ordinals of an inherited subagent prefix, empty without one.
        inherited: Range<u64>,
        /// The place of the next record: its ordinal, as long as every one
        /// before it was consecutive.
        next: Option<u64>,
        /// The next number of a record without an ordinal.
        unnumbered: u64,
        /// The ordinal after the last one read.
        expected: Option<u64>,
        stated: LooseOrdinals,
    },
}

/// The ordinals of the records. A damaged record costs only itself, and that others
/// are missing is said.
#[derive(Clone, Default)]
struct LooseOrdinals {
    /// Those read so far: each run by its start, with its end.
    runs: BTreeMap<u64, u64>,
    /// The records without one since the last that was read.
    unread: u64,
    /// Whether records are missing before the one read last.
    after_gap: bool,
}

/// How often the ordinals of a source may break off, which bounds what is
/// held of them.
const MAX_ORDINAL_RUNS: usize = 1 << 20;

impl LooseOrdinals {
    /// Takes the ordinal of a record, which must be another than those before.
    /// `expected` is the one after the last in the source.
    fn take(
        &mut self,
        ordinal: Option<u64>,
        expected: Option<u64>,
        missing: &'static str,
    ) -> Result<u64, &'static str> {
        self.after_gap = false;
        let taken = ordinal
            .ok_or(missing)
            .and_then(|ordinal| self.insert(ordinal).map(|()| ordinal));
        if let Ok(ordinal) = taken {
            // Each record without an ordinal stands for one.
            let between = expected.and_then(|expected| ordinal.checked_sub(expected));
            self.after_gap = between.is_none_or(|between| between > self.unread);
            self.unread = 0;
        } else if ordinal.is_none() {
            self.unread += 1;
        }
        taken
    }

    fn insert(&mut self, ordinal: u64) -> Result<(), &'static str> {
        let full = self.runs.len() >= MAX_ORDINAL_RUNS;
        match self.runs.range_mut(..=ordinal).next_back() {
            Some((_, last)) if *last >= ordinal => {
                return Err("Codex native ordinals must be different on every record");
            }
            Some((_, last)) if *last + 1 == ordinal => *last = ordinal,
            _ if full => return Err("Codex native ordinals break off too often"),
            _ => _ = self.runs.insert(ordinal, ordinal),
        }
        Ok(())
    }

    /// Whether it ends before the `inherited` ordinals do.
    fn ends_within(&self, inherited: &Range<u64>) -> bool {
        let last = self.runs.values().next_back();
        last.is_none_or(|last| last.saturating_add(1) < inherited.end)
    }
}

/// Added to the ordinal that a record should have where it states none that is
/// usable. No ordinal is that high.
pub(crate) const UNNUMBERED: u64 = 1 << 52;

/// Where a record stands in its rollout.
struct Place {
    /// What it is known by, which does not change when a line before it is lost.
    sequence: u64,
    /// The order it is written in.
    place: u64,
    /// It is a unit of the inherited prefix.
    inherited: bool,
    /// It states no usable ordinal, or one that an earlier record has.
    stated_wrong: bool,
}

impl Ordinals {
    /// The place of a record. Its ordinal says whether it is of the inherited
    /// prefix. Where that is wrong its place says so, until a record after the
    /// prefix came.
    fn observe(&mut self, value: &Value, position: u64) -> Result<Place, &'static str> {
        let missing = "Codex native ordinal mode requires a u64 ordinal on every record";
        if matches!(self, Self::Unread) {
            let native = native_ordinals(value);
            *self = if value.get("ordinal").is_some() {
                let (inherited, start) = native?;
                Self::Native {
                    inherited,
                    next: Some(start),
                    unnumbered: UNNUMBERED,
                    expected: Some(start),
                    stated: LooseOrdinals::default(),
                }
            } else {
                Self::Absent {
                    refusal: (!is_own_metadata(value)).then(|| native.err().unwrap_or(missing)),
                }
            };
        }
        match self {
            Self::Native {
                inherited,
                next,
                unnumbered,
                expected,
                stated,
            } => {
                let place = next.ok_or("Codex native ordinals must fit a u64")?;
                *next = place.checked_add(1);
                let ordinal = value.get("ordinal").and_then(Value::as_u64);
                let ordinal = ordinal.filter(|ordinal| *ordinal < UNNUMBERED);
                let taken = stated.take(ordinal, *expected, missing).ok();
                if let Some(ordinal) = taken {
                    *expected = ordinal.checked_add(1);
                }
                let sequence = taken.unwrap_or_else(|| {
                    let lacking = UNNUMBERED.saturating_add(expected.unwrap_or_default());
                    let sequence = lacking.max(*unnumbered);
                    *unnumbered = sequence.saturating_add(1);
                    sequence
                });
                let highest = stated.runs.values().next_back();
                let by_place = inherited.contains(&place);
                // The prefix is over once a record after it came. One in its place
                // that states an ordinal of it is still of it: the other was wrong.
                let is_over = highest.is_some_and(|highest| *highest >= inherited.end);
                let states_prefix = taken.is_some_and(|ordinal| inherited.contains(&ordinal));
                let in_prefix = match taken {
                    Some(_) => states_prefix && (by_place || !is_over),
                    None => by_place && !is_over,
                };
                // The parent's metadata, whatever its ordinal, names no owner of
                // this file. The first record is that of the thread itself.
                let metadata = value["type"] == "session_meta" && by_place;
                Ok(Place {
                    sequence,
                    place,
                    inherited: position > 0 && (in_prefix || metadata),
                    stated_wrong: taken.is_none() || states_prefix && !in_prefix,
                })
            }
            Self::Absent {
                refusal: Some(refusal),
            } if value.get("ordinal").is_some() => Err(refusal),
            Self::Absent { .. } | Self::Unread => Ok(Place {
                sequence: position,
                place: position,
                inherited: false,
                stated_wrong: value.get("ordinal").is_some(),
            }),
        }
    }

    /// Whether records are missing before the one read last.
    fn follows_a_gap(&self) -> bool {
        matches!(self, Self::Native { stated, .. } if stated.after_gap)
    }

    /// The harness writes the whole copied prefix before any child record.
    fn ends_in_a_gap(&self) -> bool {
        matches!(self, Self::Native { stated, inherited, .. } if stated.ends_within(inherited))
    }
}

/// Whether the first record is session metadata of a rollout that holds no
/// history but its own.
fn is_own_metadata(first: &Value) -> bool {
    first.get("type").and_then(Value::as_str) == Some("session_meta")
        && first.get("payload").is_some_and(|payload| {
            payload.is_object()
                && ["history_base", "subagent_history_start_ordinal"]
                    .iter()
                    .all(|key| payload[*key].is_null())
        })
}

/// The ID by which the first record of a rollout names its thread: that of the
/// session where it states none of its own.
fn header_owner(metadata: &Value) -> &Value {
    match &metadata["id"] {
        id if stated_session(id).is_none() => &metadata["session_id"],
        id => id,
    }
}

/// The inherited ordinals and the first ordinal that the first record of a
/// rollout with native ordinals declares.
fn native_ordinals(first: &Value) -> Result<(Range<u64>, u64), &'static str> {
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
    stated_session(header_owner(metadata)).ok_or(COORDINATE_REQUIRED)?;
    Ok((
        subagent_inherited_ordinals(metadata)?,
        history_base_end(metadata)?,
    ))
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

/// Leaves out the call ids and tool names Codex never writes. A call or result
/// may lack either, as older records do.
fn contain_tools(
    containment: &mut Containment,
    blocks: &mut Option<Vec<CodexContentBlock>>,
    tool: Option<&mut CodexToolFields>,
) {
    for block in blocks.iter_mut().flatten() {
        match block {
            CodexContentBlock::ToolUse {
                id, name, input, ..
            } => {
                containment.block_call_id(id);
                containment.optional_tool_name(name);
                containment.names(input);
            }
            CodexContentBlock::ToolResult {
                call_id, result, ..
            } => {
                containment.block_call_id(call_id);
                containment.result_names(result);
            }
            _ => {}
        }
    }
    if let Some(tool) = tool {
        containment.optional_call_id(&mut tool.call_id);
        containment.optional_tool_name(&mut tool.name);
        contain_names(containment, tool);
    }
}

/// An error is read only where no result is.
fn contain_names(containment: &mut Containment, tool: &mut CodexToolFields) {
    containment.names(&mut tool.arguments);
    if tool.result.is_none() {
        containment.names(&mut tool.error);
    } else if tool.completed_search {
        containment.names(&mut tool.result);
    } else {
        containment.result_names(&mut tool.result);
    }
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
        place: sequence,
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
        contained: None,
        injected: None,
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
    let mut containment = Containment::default();
    let thread = payload.get("thread_id").unwrap_or(&Value::Null);
    // One that names no usable thread is the file's own, and so is each when the
    // file's own ID is unknown.
    let (owner, usable_owner) = match (stated_session(thread), inherited_owner) {
        (Some(_), Some(owner)) if is_session_marker(owner) => {
            containment.unusable_session();
            (owner.to_owned(), false)
        }
        (Some((thread, true)), _) => (thread, true),
        (Some(marker), None) => marker,
        (_, Some(owner)) => {
            containment.unusable_session();
            (owner.to_owned(), false)
        }
        (None, None) => return Err(COORDINATE_REQUIRED),
    };
    let mut turn_id = required_string(payload, "turn_id")
        .ok()
        .map(ToOwned::to_owned);
    let mut item_id = required_string(item, "id").ok().map(ToOwned::to_owned);
    for envelope in [value, payload, item] {
        for key in ["session_id", "sessionID", "sessionId", "thread_id"] {
            if envelope.get(key).is_some_and(|id| id != thread) {
                containment.unusable_session();
            }
        }
        turn_id = turn_id.filter(|id| {
            envelope
                .get("turn_id")
                .is_none_or(|turn| turn.as_str() == Some(id))
        });
    }
    containment.record_id(&mut turn_id);
    containment.record_id(&mut item_id);
    if turn_id.is_none() || item_id.is_none() {
        // It repeats no other record then.
        containment.unusable_record();
    }
    if usable_owner && let Some(file_owner) = inherited_owner.filter(|id| **id != owner) {
        // A parent thread's rollout repeats its subagents' completed items.
        return Ok(foreign_record(
            source,
            sequence,
            Some(file_owner.to_owned()),
            root_session_id,
            paginated,
            Some("item_completed"),
            item_id,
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
                    text: part
                        .get("text")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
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
                text: item
                    .get("text")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
            }]);
            // Only a plan item with its ids is told from a raw record.
            let kind = if turn_id.is_some() && item_id.is_some() {
                "plan"
            } else {
                "assistant_message"
            };
            (kind, Some("assistant"), false)
        }
        // Lifecycle markers: a compaction point and review-mode boundaries.
        Some("ContextCompaction" | "EnteredReviewMode" | "ExitedReviewMode") => {
            ("lifecycle", None, true)
        }
        Some("McpToolCall") => {
            completed_mcp_tool_call(item, &mut tool, &mut containment);
            tool.call_id.clone_from(&item_id);
            ("tool_result", None, false)
        }
        Some("Extension") if item.get("kind").and_then(Value::as_str) == Some("web.search") => {
            quarantine = completed_web_search(item, &mut tool, &mut containment);
            tool.call_id.clone_from(&item_id);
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
                _ => {
                    containment.unusable_content();
                    None
                }
            };
            tool.result = completed_file_change_result(item, &mut containment)?;
            if tool.result.is_none() {
                quarantine = Some("unsupported_completed_item");
            }
            tool.result_present = tool.result.is_some();
            tool.completed_file_change = true;
            ("tool_result", None, false)
        }
        Some("CommandExecution") => {
            tool.arguments = completed_argv(item.get("command"), &mut containment);
            tool.status = terminal_status(item, &["completed", "failed", "declined"]);
            if tool.status.is_none() {
                containment.unusable_content();
            }
            // The output is the direct tool result, so it gets the tool-result
            // text budget; the exit code is its own reported fact.
            let output = containment.field(optional_string(item, "aggregated_output"));
            let output = output.map(Value::String);
            tool.exit_code = item.get("exit_code").and_then(Value::as_i64);
            if tool.exit_code.is_none() && !item["exit_code"].is_null() {
                containment.unusable_content();
            }
            tool.call_id.clone_from(&item_id);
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
                    Some(_) if tool.status.as_deref() != Some("completed") => {
                        "diagnostic_or_capture"
                    }
                    Some(_) => "capture_completeness_unknown",
                },
            );
            let cwd = containment.field(optional_string(item, "cwd"));
            tool.cwd = containment.bounded_text(cwd);
            ("tool_result", None, false)
        }
        _ => {
            quarantine = Some("unknown_discriminator");
            ("item_completed", None, false)
        }
    };
    if quarantine.is_none() {
        contain_names(&mut containment, &mut tool);
    }
    let attestation = containment.session([thread]).and_then(|_| {
        let mut metadata = SessionMetadata::default();
        for envelope in [value, payload, item] {
            metadata.merge(&containment.metadata(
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
        place: sequence,
        adapter_id: source.source_id.clone(),
        effective_session_id: Some(owner),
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
        completed: turn_id
            .zip(item_id)
            .map(|(turn_id, item_id)| CompletedCoordinates { turn_id, item_id }),
        root_session_id,
        response_id: None,
        response_turn_id: None,
        paginated,
        mirrored: false,
        quarantine,
        contained: containment.code(),
        // Codex completes a user message item only for a real prompt.
        injected: None,
    })
}

/// The words of a command, without what is no word.
fn completed_argv(argv: Option<&Value>, containment: &mut Containment) -> Option<Value> {
    let words = match argv {
        Some(Value::Array(argv)) => {
            let words: Vec<_> = argv.iter().filter(|word| word.is_string()).collect();
            if words.len() == argv.len() && !words.is_empty() {
                return Some(Value::Array(argv.clone()));
            }
            words
        }
        _ => Vec::new(),
    };
    containment.unusable_content();
    match argv {
        Some(Value::String(command)) => Some(serde_json::json!({ "command": command })),
        _ if words.is_empty() => None,
        _ => Some(words.into_iter().cloned().collect()),
    }
}

fn terminal_status(item: &Value, statuses: &[&str]) -> Option<String> {
    let status = item.get("status").and_then(Value::as_str)?;
    statuses.contains(&status).then(|| status.to_owned())
}

/// A completed MCP tool call (`McpToolCallItem`). A paginated rollout persists
/// it, and it is the only record of a call a code-mode script makes, which is
/// why such an item is projected as the call's request too (see
/// [`super::same_call`]). It maps to the call's reported result
/// under the server-qualified name Codex gives MCP tools in hooks
/// (`mcp__<server>__<tool>`), which is never read as a built-in tool. The
/// result is the content; structured content stands in for
/// empty content. A direct call's output carries the structured content in
/// place of the content, so where content does not repeat it as JSON text it
/// is kept, serialized, as the item's second result, unless the model's own
/// call precedes the item (see [`super::same_call`]).
fn completed_mcp_tool_call(
    item: &Value,
    tool: &mut CodexToolFields,
    containment: &mut Containment,
) {
    let server = required_string(item, "server").ok();
    let name = required_string(item, "tool").ok();
    tool.name = server
        .zip(name)
        .map(|(server, name)| format!("mcp__{server}__{name}"));
    tool.mcp_tool = server
        .zip(name)
        .map(|(server, name)| (server.to_owned(), name.to_owned()));
    if tool.name.is_none() {
        containment.tool_name(&mut None);
    }
    tool.status = terminal_status(item, &["completed", "failed"]);
    if tool.status.is_none() || item.get("arguments").is_none() {
        containment.unusable_content();
    }
    tool.arguments = item.get("arguments").filter(|v| !v.is_null()).cloned();
    tool.completed_mcp = true;
    // A failed call's error is text, as its content is, and is read beside it.
    let error = item.get("error").filter(|v| !v.is_null()).map(|error| {
        error
            .get("message")
            .filter(|v| v.is_string())
            .unwrap_or_else(|| {
                containment.unusable_content();
                error
            })
    });
    if let Some(result) = item.get("result").filter(|v| !v.is_null()) {
        match result.get("isError") {
            None | Some(Value::Null) => {}
            Some(Value::Bool(is_error)) => {
                tool.is_error = Some(*is_error);
                tool.is_error_present = true;
            }
            Some(_) => containment.unusable_content(),
        }
        tool.result_present = true;
        let error = error.map(|error| match error {
            Value::String(text) => serde_json::json!({"type": "text", "text": text}),
            _ => error.clone(),
        });
        let Some(content) = result.get("content").and_then(Value::as_array) else {
            // It is a result, whatever its form.
            containment.unusable_content();
            tool.error_present = error.is_some();
            tool.result = Some(match error {
                Some(error) => Value::Array(vec![result.clone(), error]),
                None => result.clone(),
            });
            return;
        };
        let mut content = content.clone();
        content.extend(error);
        let structured = result.get("structuredContent").filter(|v| !v.is_null());
        tool.result = Some(match structured {
            Some(structured) if content.is_empty() => structured.clone(),
            _ => Value::Array(content.clone()),
        });
        let serialized = structured.map(Value::to_string);
        if let (Some(structured), Some(serialized)) = (structured, &serialized) {
            let repeats = |block: &Value| {
                JsonValue::source_content_block_text(block)
                    .is_some_and(|text| repeats_structured(text, structured, serialized))
            };
            let blocks = content.iter().enumerate();
            tool.structured_repeated = blocks
                .filter_map(|(index, block)| repeats(block).then_some(index))
                .collect();
        }
        tool.structured_text = serialized.filter(|_| !content.is_empty());
    }
    if let Some(error) = error {
        tool.result.get_or_insert_with(|| error.clone());
        tool.result_present = true;
        tool.error_present = true;
    }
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
/// quarantines the item by itself. See [`super::same_call`] for an
/// item whose call is also in the source.
fn completed_web_search(
    item: &Value,
    tool: &mut CodexToolFields,
    containment: &mut Containment,
) -> Option<&'static str> {
    let action = item.get("action");
    let arguments = match web_search_action(action, STANDALONE_SEARCH_ACTIONS, containment) {
        Ok(action) => action,
        Err(code) => return Some(code),
    };
    let result = item.get("results").filter(|v| !v.is_null()).cloned();
    if result.as_ref().is_some_and(|results| !results.is_array()) {
        containment.unusable_content();
    }
    tool.name = Some("web_search".to_owned());
    tool.arguments = arguments;
    tool.result_present = result.is_some();
    tool.result = result;
    tool.completed_search = true;
    None
}

/// The result keeps Codex's map of changes by path when a canonical object
/// can hold it. Otherwise the changes are listed instead, in the same order,
/// each entry naming its `path`: when any path is too long for a key (as many
/// absolute paths are), two paths are equal once normalized (one key would
/// lose a change), or there are more than `LOCAL_MAX_OBJECT_MEMBERS`
/// (32) changes (the map would be replaced). A list holds
/// `LOCAL_MAX_ARRAY_ITEMS` (64) changes; past that it is replaced and reported.
fn completed_file_change_result(
    item: &Value,
    containment: &mut Containment,
) -> Result<Option<Value>, &'static str> {
    let invalid = "Codex completed file change field has invalid type";
    let changes = item
        .get("changes")
        .and_then(Value::as_object)
        .ok_or(invalid)?;
    let mut admitted = Vec::new();
    let mut unsupported = false;
    for (path, change) in changes {
        let kind = change.get("type").and_then(Value::as_str);
        let mut fields = serde_json::Map::new();
        let (keys, required): (&[_], _) = match kind {
            Some("add" | "delete") => (&["content"], 1),
            Some("update") => (&["unified_diff", "move_path"], 1),
            Some(_) => {
                unsupported = true;
                continue;
            }
            None => {
                containment.unusable_content();
                (&["content", "unified_diff", "move_path"], 0)
            }
        };
        fields.extend(kind.map(|kind| ("type".to_owned(), Value::String(kind.to_owned()))));
        for (index, key) in keys.iter().enumerate() {
            match change.get(*key) {
                Some(text @ Value::String(_)) => {
                    fields.insert((*key).to_owned(), text.clone());
                }
                Some(Value::Null) if index >= required => {
                    fields.insert((*key).to_owned(), Value::Null);
                }
                None if index >= required => {}
                _ => containment.unusable_content(),
            }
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
                containment.unusable_content();
                continue;
            }
            result.insert(key.to_owned(), value.clone());
        }
    }
    Ok((!unsupported).then_some(Value::Object(result)))
}

/// The canonical object key for `path`, normalized, if it is admitted as a key
/// as written and once normalized (normalization can lengthen it).
fn object_key(path: &str) -> Option<String> {
    use telltale_schema::observation::LOCAL_MAX_KEY_BYTES;
    match JsonValue::string(path) {
        JsonValue::String(key)
            if path.len() <= LOCAL_MAX_KEY_BYTES && key.len() <= LOCAL_MAX_KEY_BYTES =>
        {
            Some(key)
        }
        _ => None,
    }
}

/// Stands for a session, or for a turn, item or call of one. What is compared
/// across a rollout is held under such a digest and not under the IDs, which
/// the rollout chooses and can make long. No two are known to share one.
pub(super) type Key = [u8; 32];

pub(super) fn key(owner: &Key, ids: &[&str]) -> Key {
    let mut digest = Sha256::new_with_prefix(owner);
    for id in ids {
        digest.update((id.len() as u64).to_le_bytes());
        digest.update(id);
    }
    digest.finalize().into()
}

/// The session of the last record that named one, and its key.
#[derive(Clone)]
struct OwnerKey {
    id: String,
    key: Key,
}

impl OwnerKey {
    fn new(id: &str) -> Self {
        Self {
            id: id.to_owned(),
            key: Sha256::digest(id).into(),
        }
    }
}

/// The completed messages of a rollout, which repeat raw responses. A raw
/// response can precede or follow the completed message it mirrors, so only
/// the whole rollout decides.
#[derive(Clone, Default)]
struct CompletedMessages {
    /// Assistant messages by owner, turn and item.
    assistant: BTreeMap<Key, MirroredTexts>,
    /// Owner and turn of each completed user message of a paginated rollout.
    user_turns: BTreeSet<Key>,
}

/// Digests of the texts that the completed messages and the raw responses of
/// one item hold.
#[derive(Clone, Default)]
struct MirroredTexts {
    completed: Option<Key>,
    raw: Option<Key>,
    raw_differ: bool,
    completed_differ: bool,
}

impl CompletedMessages {
    fn observe(&mut self, owner: &Key, record: &CodexNativeRecord) {
        if let Some(key) = record.mirror_key(owner) {
            let texts = message_texts_digest(record);
            let item = self.assistant.entry(key).or_default();
            item.raw_differ |= item.raw.replace(texts).is_some_and(|raw| raw != texts);
            return;
        }
        // A completed message that is quarantined, or not all of whose text is
        // readable, cannot stand in for its raw mirror.
        let (Some(coords), None) = (&record.completed, record.quarantine) else {
            return;
        };
        if record.has_unreadable_text() {
            return;
        }
        if record.role.as_deref() == Some("assistant")
            && record.discriminator.as_deref() == Some("assistant_message")
        {
            let key = key(owner, &[&coords.turn_id, &coords.item_id]);
            let texts = message_texts_digest(record);
            let item = self.assistant.entry(key).or_default();
            let previous = item.completed.replace(texts);
            item.completed_differ |= previous.is_some_and(|previous| previous != texts);
            return;
        }
        if record.role.as_deref() == Some("user") && record.paginated {
            self.user_turns.insert(key(owner, &[&coords.turn_id]));
        }
    }

    /// Whether the messages of the record's item are not one text. Then none
    /// stands in for another, and each is evaluated.
    fn disagree(&self, owner: &Key, record: &CodexNativeRecord) -> bool {
        let completed = record
            .completed
            .as_ref()
            .filter(|_| record.discriminator.as_deref() == Some("assistant_message"))
            .map(|ids| key(owner, &[&ids.turn_id, &ids.item_id]));
        record
            .mirror_key(owner)
            .or(completed)
            .and_then(|key| self.assistant.get(&key))
            .is_some_and(MirroredTexts::disagree)
    }

    fn mirrors(&self, owner: &Key, record: &CodexNativeRecord) -> bool {
        if self.assistant.is_empty() && self.user_turns.is_empty() {
            return false;
        }
        if let Some(key) = record.mirror_key(owner) {
            let item = self.assistant.get(&key);
            return item.is_some_and(|item| !item.disagree());
        }
        record.may_be_mirrored()
            && record
                .response_turn_id
                .as_deref()
                .is_some_and(|turn| self.user_turns.contains(&key(owner, &[turn])))
    }
}

impl MirroredTexts {
    fn disagree(&self) -> bool {
        self.completed_differ
            || self.completed.is_some()
                && self.raw.is_some()
                && (self.raw_differ || self.raw != self.completed)
    }
}

/// A digest of the texts of a message that holds only text blocks.
fn message_texts_digest(record: &CodexNativeRecord) -> Key {
    let mut digest = Sha256::new();
    for block in record.blocks.iter().flatten() {
        if let CodexContentBlock::Text { text: Some(text) } = block {
            digest.update((text.len() as u64).to_le_bytes());
            digest.update(text);
        }
    }
    digest.finalize().into()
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
    let parts = response.repeatable_parts()?;
    let event_start = if raw == start { raw + 1 } else { start };
    let event_end = event_start.checked_add(parts.len())?;
    if raw != start && event_end != raw {
        return None;
    }
    let events = records.get(event_start..event_end)?;
    if !response.is_repeated_by(parts, events) {
        return None;
    }
    Some((raw, if raw == start { event_end } else { raw + 1 }))
}

/// The parts of a run that are handed over by themselves.
#[derive(Default)]
struct RunParts {
    lengths: Vec<usize>,
    records: usize,
    text: usize,
}

impl RunParts {
    /// Adds records that stay together.
    fn add(&mut self, records: &[CodexNativeRecord]) {
        let bounds = run_bounds();
        self.records += records.len();
        self.text += text_of(records);
        if self.records >= bounds.records || self.text >= bounds.text {
            self.end();
        }
    }

    /// Adds events that no response repeats. The last of them alone could look like
    /// those that the response after them repeats, so where a part would end among them,
    /// or right after them, they are parted from what is before and after them.
    fn add_events(&mut self, events: &[CodexNativeRecord], stays_apart: bool) {
        let bounds = run_bounds();
        let parted = stays_apart
            || self.records + events.len() >= bounds.records
            || self.text + text_of(events) >= bounds.text;
        if parted {
            self.end();
        }
        for event in events {
            self.add(std::slice::from_ref(event));
        }
        if parted {
            self.end();
        }
    }

    fn end(&mut self) {
        if self.records > 0 {
            self.lengths.push(self.records);
        }
        (self.records, self.text) = (0, 0);
    }
}

fn text_of(records: &[CodexNativeRecord]) -> usize {
    records.iter().map(CodexNativeRecord::text_bytes).sum()
}

/// Whether an item that says it is a message has a text of its own.
fn is_message_text(item: &Value) -> bool {
    matches!(
        item["type"].as_str(),
        Some("message" | "agent_message" | "user_message" | "AgentMessage" | "UserMessage")
    ) && ["content", "message", "text"]
        .iter()
        .any(|key| item[*key].is_string() || item[*key].is_array())
}

/// The type of a response item that holds a call, by its other members. One that
/// Codex writes for an item with such members stays. `objects` says whether
/// arguments can be one, and not only their text.
fn call_type(item: &Value, objects: bool) -> Option<&str> {
    if is_result(item, "type") || !is_type(item.get("type")) && item.get("output").is_some() {
        return None;
    }
    let stated = item["type"].as_str().filter(|kind| {
        is_known_codex_discriminator(kind)
            || matches!(
                *kind,
                "function_call" | "function_call_output" | "tool_search_call"
            )
    });
    let named = ["name", "call_id"].iter().any(|key| item[*key].is_string());
    let holds = |key: &str| item[key].is_string() || objects && item[key].is_object();
    let shape = if named && holds("arguments") {
        "function_call"
    } else if named && holds("input") {
        "custom_tool_call"
    } else if matches!(
        item["action"]["command"],
        Value::Array(_) | Value::String(_)
    ) {
        "local_shell_call"
    } else {
        return None;
    };
    Some(stated.unwrap_or(shape))
}

/// Restores the types of a record that holds a call.
fn restore_types(value: &mut Value) -> bool {
    // Arguments that are an object are those of a response item of no other known
    // type. Other records can hold some that are no request.
    let objects = (value["type"] == "response_item"
        || !is_type(value.get("type"))
        || value["type"] == "event_msg" && !is_type(value["payload"].get("type")))
        && is_codex_auxiliary(value) != Ok(true);
    let Some(payload) = value.get_mut("payload").filter(|value| value.is_object()) else {
        let kind = call_type(value, objects).map(str::to_owned);
        return restore_type(value, "type", kind.as_deref(), &[]);
    };
    let mut restored = !is_result(payload, "type")
        && restore_calls(payload.get_mut("content"), "input", "tool_use");
    let mut none = Value::Null;
    let item = payload.get_mut("item").unwrap_or(&mut none);
    let command = matches!(item["command"], Value::Array(_) | Value::String(_));
    let mcp = item.get("server").is_some()
        && item.get("tool").is_some()
        && (item["server"].is_string() || item["tool"].is_string());
    let shape = command
        .then_some("CommandExecution")
        .or(mcp.then_some("McpToolCall"));
    // A text is kept, and the call beside it is only listed.
    if is_message_text(item) {
        restored |= shape.is_some();
    } else {
        restored |= restore_type(item, "type", shape, &[]);
    }
    // An item that is a message or a marker is no reason to read another record.
    let is_other = matches!(
        item["type"].as_str(),
        Some(
            "AgentMessage"
                | "UserMessage"
                | "Reasoning"
                | "Plan"
                | "ContextCompaction"
                | "EnteredReviewMode"
                | "ExitedReviewMode"
        )
    );
    let holds_other = item.is_object() && !is_other;
    let completed = shape.is_some()
        || payload["type"] == "item_completed"
        || holds_other && payload["turn_id"].is_string() && !is_type(payload.get("type"));
    let kind = if completed {
        restored |= restore_type(payload, "type", Some("item_completed"), UNFINISHED_ITEMS);
        "event_msg"
    } else if let Some(kind) = call_type(payload, objects).map(str::to_owned) {
        restored |= is_message_text(payload);
        restored |= restore_type(payload, "type", Some(&kind), &[]);
        "response_item"
    } else {
        return restored;
    };
    let others: &[&str] = match kind {
        "response_item" => &["event_msg"],
        _ => &[],
    };
    restore_type(value, "type", Some(kind), others) | restored
}

/// Events of an item before its last state, which are no record of a call.
const UNFINISHED_ITEMS: &[&str] = &["item_started", "item_updated"];

fn codex_attestation(
    value: &Value,
    semantic: &Value,
    containment: &mut Containment,
) -> Result<SessionMetadata, AcquisitionError> {
    let mut metadata = SessionMetadata::default();
    for envelope in codex_envelopes(value, semantic) {
        metadata.merge(&containment.metadata(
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
    /// Whether the record and its neighbors decide together which of them is
    /// projected: legacy events and the raw response they repeat (see
    /// [`legacy_message_group`]). A raw response of a paginated rollout is
    /// told by its IDs, not by its neighbors.
    pub(crate) fn joins_run(&self) -> bool {
        self.is_legacy_agent_message()
            || !self.paginated
                && !self.mirrored
                && self.envelope == CodexEnvelope::ResponseItem
                && self.role.as_deref() == Some("assistant")
                && self.has_only_message_text()
    }

    /// Whether no legacy event is between this record and the next one of its
    /// run. A group has one raw response, so it ends between two of them.
    pub(crate) fn parts_from(&self, next: &Self) -> bool {
        !self.is_legacy_agent_message() && !next.is_legacy_agent_message()
    }

    /// The parts of a raw response whose texts legacy events may repeat.
    fn repeatable_parts(&self) -> Option<&[CodexContentBlock]> {
        if self.paginated
            || self.mirrored
            || self.envelope != CodexEnvelope::ResponseItem
            || self.discriminator.as_deref() != Some("message")
            || self.role.as_deref() != Some("assistant")
        {
            return None;
        }
        self.blocks.as_deref().filter(|parts| !parts.is_empty())
    }

    /// Whether each of `events` repeats the text of the part in its place.
    fn is_repeated_by(&self, parts: &[CodexContentBlock], events: &[Self]) -> bool {
        self.effective_session_id.is_some()
            && parts.iter().zip(events).all(|(part, event)| {
                matches!(part, CodexContentBlock::Text { text: Some(_) })
                    && event.is_legacy_agent_message()
                    && event.effective_session_id == self.effective_session_id
                    && event.message_phase == self.message_phase
                    && event.blocks.as_deref() == Some(std::slice::from_ref(part))
            })
    }

    /// See [`NativeRecord::run_parts`](crate::acquisition::NativeRecord::run_parts).
    /// Takes the groups that projecting the whole run takes, in the same order. No raw
    /// response repeats more events than `most`, or more text than one record has.
    pub(crate) fn run_parts(run: &[Self], ended: bool, most: usize) -> Vec<usize> {
        let mut parts = RunParts::default();
        let mut at = 0;
        while at < run.len() {
            let events = run[at..].iter();
            let events = events.take_while(|record| record.is_legacy_agent_message());
            let raw = at + events.count();
            if !ended && raw == run.len() {
                // The response may be still to come. So many that it cannot repeat all of
                // them stay, for it not to be taken for one that repeats those.
                let mut text = 0;
                let stay = run[at..]
                    .iter()
                    .rev()
                    .enumerate()
                    .position(|(count, event)| {
                        text += event.text_bytes();
                        count >= most || text > PRODUCTION_RECORD_BYTES
                    });
                if let Some(stay) = stay {
                    parts.add_events(&run[at..raw - stay - 1], true);
                }
                break;
            }
            if !ended
                && raw == at
                && let Some(texts) = run[raw].repeatable_parts()
                && let after = &run[raw + 1..]
                && after.len() < texts.len()
                && run[raw].is_repeated_by(texts, after)
            {
                // The events after it may be still to come.
                break;
            }
            at = match legacy_message_group(run, at) {
                Some((_, end)) => {
                    parts.add(&run[at..end]);
                    end
                }
                None if raw > at => {
                    parts.add_events(&run[at..raw], false);
                    raw
                }
                None => {
                    parts.add(&run[at..=raw]);
                    raw + 1
                }
            };
        }
        parts.end();
        parts.lengths
    }

    /// The bytes of the texts of a message.
    pub(crate) fn text_bytes(&self) -> usize {
        let texts = self.blocks.iter().flatten().map(|block| match block {
            CodexContentBlock::Text { text: Some(text) } => text.len(),
            _ => 0,
        });
        texts.sum()
    }

    /// Whether a completed message may repeat this raw response.
    fn may_be_mirrored(&self) -> bool {
        self.effective_session_id.is_some()
            && self.response_turn_id.is_some()
            && self.has_only_message_text()
            && match self.role.as_deref() {
                Some("assistant") => self.response_id.is_some(),
                Some("user") => self.paginated,
                _ => false,
            }
    }

    /// Owner, turn and item of a raw assistant response that a completed
    /// message may repeat.
    fn mirror_key(&self, owner: &Key) -> Option<Key> {
        if !self.may_be_mirrored() || self.role.as_deref() != Some("assistant") {
            return None;
        }
        let ids = [
            self.response_turn_id.as_deref()?,
            self.response_id.as_deref()?,
        ];
        Some(key(owner, &ids))
    }

    fn has_unreadable_text(&self) -> bool {
        let mut blocks = self.blocks.iter().flatten();
        blocks.any(|part| matches!(part, CodexContentBlock::Text { text: None }))
    }

    fn has_only_message_text(&self) -> bool {
        self.discriminator.as_deref() == Some("message")
            && self.blocks.as_ref().is_some_and(|blocks| {
                blocks
                    .iter()
                    .all(|part| matches!(part, CodexContentBlock::Text { text: Some(_) }))
            })
    }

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
        if self.tool.requested_by_item && !self.tool.counted_with_call {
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
            id: stated_text(object.get("id")),
            name: stated_text(object.get("name")),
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
                call_id: stated_text(object.get("tool_use_id").or_else(|| object.get("call_id"))),
                result_present: result.is_some(),
                result,
                is_error: object.get("is_error").and_then(Value::as_bool),
                is_error_present: object.contains_key("is_error"),
            }
        }
        _ => CodexContentBlock::Unknown,
    }
}

/// Replaces the halves of pairs in the arguments of a call, which are an object
/// as JSON text. A script or a patch is no such text and stays as it is.
fn repair_arguments(record: &mut Value) {
    let payload = record.get("payload").is_some_and(Value::is_object);
    let call = if payload {
        &mut record["payload"]
    } else {
        record
    };
    if let Some(Value::String(arguments)) = call.get_mut("arguments")
        && arguments.trim_start().starts_with('{')
        && let Some(whole) = without_halves(arguments.as_bytes())
        && serde_json::from_slice::<serde_json::Map<String, Value>>(&whole).is_ok()
        && let Ok(whole) = String::from_utf8(whole)
    {
        *arguments = whole;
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
    // A record of an older shape holds its command itself. A long one is read as
    // the argument it is in every later shape, which has room for it.
    let command = value.get("command").and_then(Value::as_str);
    let (arguments, command) = match command {
        Some(text) if text.len() > LOCAL_MAX_STRING_BYTES => {
            let mut members = match arguments {
                None => serde_json::Map::new(),
                Some(Value::Object(members)) if !members.contains_key("command") => members.clone(),
                Some(arguments) => {
                    serde_json::Map::from_iter([("arguments".to_owned(), arguments.clone())])
                }
            };
            members.insert("command".to_owned(), Value::String(text.to_owned()));
            (Some(Value::Object(members)), None)
        }
        _ => (arguments.cloned(), command.map(ToOwned::to_owned)),
    };
    CodexToolFields {
        name: first_stated_text(
            ["tool_name", "tool", "name"].map(|key| stated_text(field_value(value, key))),
        ),
        namespace: value
            .get("namespace")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        web_run_call: value.get("namespace").and_then(Value::as_str) == Some("web")
            && value.get("name").and_then(Value::as_str) == Some("run")
            && value.get("call_id").is_some_and(Value::is_string),
        arguments,
        call_id: stated_text(value.get("call_id").or_else(|| value.get("tool_use_id"))),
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
        command,
        ..CodexToolFields::default()
    }
}
