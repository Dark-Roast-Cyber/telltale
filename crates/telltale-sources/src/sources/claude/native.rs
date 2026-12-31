//! Crate-private Claude Code JSONL record and content-block structures, and
//! their extraction. A known schema failure is terminal; there is no fallback
//! parser.

use crate::acquisition::{
    AcquisitionError, Containment, RecordReader, SessionMetadata, SourceAccess,
};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use crate::acquisition::containment::{
    has_block, is_call_id, is_result, is_session_marker, lacks_session, own_session_marker,
    restore_calls, restore_type,
};
use crate::acquisition::opened::{Reach, Read, note};
use crate::acquisition::transcript::InjectedText;
use crate::source_read::{
    BoundedReadError, PRODUCTION_SOURCE_BYTES, SourceReadError, collect_request_strings,
    file_beside, nested_string_field,
};
use crate::tool_operation::{Excerpt, LongTexts, SavedResult, SavedText, WHOLE_SAVED_BYTES};
use telltale_schema::observation::{
    LOCAL_MAX_ARRAY_ITEMS, LOCAL_MAX_STRING_BYTES, TOOL_RESULT_MAX_TEXT_BYTES,
};
use telltale_schema::record::RecordKind;
use telltale_schema::source::Source;

#[derive(Debug, Clone)]
pub(crate) enum ClaudeContentBlock {
    Text {
        text: Option<String>,
    },
    ToolUse {
        id: Option<String>,
        name: Option<String>,
        input: Option<Value>,
    },
    ToolResult {
        tool_use_id: Option<String>,
        content: Option<Value>,
        is_error: Option<bool>,
        is_error_present: bool,
        /// Of a result that was saved to a file. `content` is its text, if it is short.
        saved: Option<SavedResult>,
    },
    /// Reasoning and media blocks carry no text or tool facts; projection
    /// drops them from the message instead of rejecting the record.
    Ignored,
    /// No object with a type.
    Untyped,
    Unknown,
}

#[derive(Debug, Clone)]
pub(crate) struct ClaudeNativeRecord {
    pub(crate) attestation: Result<SessionMetadata, AcquisitionError>,
    pub(crate) source_sequence: u64,
    /// Source-reported record `uuid`, used only to locate a quarantined record.
    pub(crate) native_id: Option<String>,
    /// What a line of a hook journal is known by, see [`journal_line_id`].
    pub(crate) journal_id: Option<String>,
    pub(crate) session_id: Option<String>,
    pub(crate) timestamp: Option<String>,
    pub(crate) discriminator: Option<String>,
    pub(crate) is_bookkeeping: bool,
    pub(crate) role: Option<String>,
    /// Raw message content for `build_message_body` when `blocks` is `None`
    /// or empty. Nonempty block arrays, including ignored-only arrays, keep
    /// no second raw copy.
    pub(crate) message_content: Option<Value>,
    pub(crate) blocks: Option<Vec<ClaudeContentBlock>>,
    /// Source strings scanned for tool-call activity contributions. Empty unless
    /// this unit is an accounting tool call.
    pub(crate) contribution_strings: Vec<String>,
    /// The code of what the record is evaluated without.
    pub(crate) contained: Option<&'static str>,
    /// Claude Code wrote this user record.
    pub(crate) injected: Option<InjectedText>,
    /// A copy of another session's record. Nothing of it is read but where it is.
    pub(crate) foreign: bool,
}

#[cfg(test)]
pub(crate) fn extract_claude_native_records(
    source: &Source,
) -> Result<Vec<ClaudeNativeRecord>, SourceReadError> {
    crate::acquisition::read_native_records(
        source,
        ClaudeReader::new(source, SourceAccess::ByName, false),
    )
}

/// A line of a hook journal, whichever lines a hook reads it with: its place among
/// them changes from one hook to the next. The `uuid` alone can come back, as the one
/// of a prompt does once the session's state is lost.
fn journal_line_id(session: &str, uuid: &str, timestamp: &str) -> String {
    let mut digest = Sha256::new();
    for part in [session, uuid, timestamp] {
        digest.update((part.len() as u64).to_le_bytes());
        digest.update(part.as_bytes());
    }
    format!("line-{}", hex::encode(digest.finalize()))
}

/// The session Claude Code writes a transcript for: it names the file
/// (`<session>.jsonl`), or the directory a subagent's file is in
/// (`<session>/subagents/**`). `None` where neither is a session ID.
fn file_session(transcript: &Path) -> Option<&str> {
    let session = |name: Option<&'_ std::ffi::OsStr>| {
        name.and_then(std::ffi::OsStr::to_str)
            .is_some_and(is_session_uuid)
    };
    let mut above = transcript.ancestors().skip(1);
    let owner = if session(transcript.file_stem()) {
        transcript.file_stem()
    } else {
        above.find(|directory| directory.ends_with("subagents"))?;
        above.next()?.file_name()
    };
    owner.filter(|_| session(owner))?.to_str()
}

/// Lowercase hexadecimal digits in groups of 8, 4, 4, 4 and 12.
fn is_session_uuid(name: &str) -> bool {
    let groups = name.split('-').map(|group| {
        let hex = |byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f');
        group.bytes().all(hex).then_some(group.len())
    });
    groups.eq([8, 4, 4, 4, 12].map(Some))
}

/// Reads one record from each value; no record depends on another.
#[derive(Clone)]
pub(crate) struct ClaudeReader<'a> {
    source: &'a Source,
    access: SourceAccess<'a>,
    /// Contains nothing, as a hook journal is read.
    strict: bool,
    /// The session the file is of, where the records of others are copies.
    owner: Option<&'a str>,
    /// The bytes that spilled results may take which are read as one text. Only the
    /// second pass reads any: the transcript is then closed, and its size known.
    spill_budget: Option<usize>,
    /// The spilled results that are too long for one text, shared by all clones.
    long_texts: Rc<RefCell<LongTexts>>,
    /// What the first pass found of the spilled results: the bytes of those that
    /// are read as one text, and all that are read of any.
    spilled: (u64, u64),
    source_sequence: u64,
    observed: u64,
    /// Whether a record states a session: then each has to.
    states_session: bool,
    /// The records whose types were restored, by position.
    restored: BTreeSet<u64>,
    /// The calls of assistant records, see [`SessionCalls`].
    calls: HashSet<[u8; 16]>,
}

/// The calls of a source that are told apart. Past them a `call-started` record
/// can be listed though its call is evaluated.
const MAX_CALL_KEYS: usize = 1024 * 1024;

#[cfg(test)]
thread_local! {
    /// How often a session ID was read for the calls beside it.
    pub(crate) static CALL_SESSIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The calls of a session, whose ID is read once for all calls of a record.
struct SessionCalls(Sha256);

impl SessionCalls {
    /// `None` for a session whose ID cannot be used.
    fn of(session: Option<&str>) -> Option<Self> {
        let session = session.filter(|id| !is_session_marker(id))?;
        #[cfg(test)]
        CALL_SESSIONS.set(CALL_SESSIONS.get() + 1);
        let mut digest = Sha256::new();
        digest.update((session.len() as u64).to_le_bytes());
        digest.update(session.as_bytes());
        Some(Self(digest))
    }

    /// The key of the call `id`.
    fn key(&self, id: &str) -> [u8; 16] {
        let digest = self.0.clone().chain_update(id.as_bytes()).finalize();
        std::array::from_fn(|at| digest[at])
    }
}

impl<'a> ClaudeReader<'a> {
    pub(crate) fn new(source: &'a Source, access: SourceAccess<'a>, strict: bool) -> Self {
        Self {
            source,
            access,
            strict,
            owner: None,
            spill_budget: None,
            long_texts: Rc::default(),
            spilled: (0, 0),
            source_sequence: 0,
            observed: 0,
            states_session: false,
            restored: BTreeSet::new(),
            calls: HashSet::new(),
        }
    }

    /// Leaves out the records of every session but the one the file is named for,
    /// see [`file_session`].
    pub(crate) fn without_copies(mut self) -> Self {
        self.owner = file_session(&self.source.path);
        self
    }

    /// Whether a record only announces a call that an assistant record holds,
    /// before or after it. One of a call that was never written has the only
    /// trace of it, so it is no bookkeeping.
    fn announces_known_call(&self, value: &Value, session: Option<&str>) -> bool {
        let id = value["toolUseId"].as_str().filter(|id| is_call_id(id));
        id.is_some_and(|id| {
            let calls = SessionCalls::of(session);
            calls.is_some_and(|calls| self.calls.contains(&calls.key(id)))
        })
    }
}

impl RecordReader for ClaudeReader<'_> {
    type Record = ClaudeNativeRecord;

    /// Claude writes a tool's result twice: in the message, which is mapped,
    /// and in the tool's own form beside it. Only a record that makes a call
    /// contributes all of its strings. The key stays, because some records are
    /// told by their exact keys.
    fn observe(&mut self, value: &mut Value) {
        let calls = content_blocks(value).is_some_and(|blocks| {
            blocks
                .iter()
                .any(|block| block.get("type").and_then(Value::as_str) == Some("tool_use"))
        });
        if !calls && let Some(copy) = value.get_mut("toolUseResult") {
            *copy = Value::Null;
        }
        if !self.strict {
            if restore_types(value) {
                self.restored.insert(self.observed);
            }
            let blocks = content_blocks(value).filter(|_| value["type"] == "assistant");
            let calls = blocks.into_iter().flatten();
            let calls = calls.filter(|block| block["type"] == "tool_use");
            let ids = calls.filter_map(|block| block["id"].as_str());
            let mut ids = ids.filter(|id| is_call_id(id)).peekable();
            if !self.states_session || ids.peek().is_some() {
                let session = claude_session(value, &mut Containment::default());
                let session = session.ok().flatten();
                self.states_session |= session.is_some();
                if ids.peek().is_some()
                    && let Some(calls) = SessionCalls::of(session.as_deref())
                {
                    let room = MAX_CALL_KEYS.saturating_sub(self.calls.len());
                    self.calls.extend(ids.take(room).map(|id| calls.key(id)));
                }
            }
        }
        self.observed += 1;
    }

    fn is_strict(&self) -> bool {
        self.strict
    }

    fn read(&mut self, value: &Value) -> Result<ClaudeNativeRecord, SourceReadError> {
        let source = self.source;
        let source_sequence = self.source_sequence;
        self.source_sequence += 1;
        // A value that is no object holds nothing any of the readings below finds.
        let empty = Map::new();
        let envelope = match value.as_object() {
            None if self.strict => {
                return Err(SourceReadError::SchemaDrift {
                    client: source.client,
                    source_id: source.source_id.clone(),
                    detail: "JSONL record envelope must be an object",
                });
            }
            envelope => envelope.unwrap_or(&empty),
        };

        let mut containment = Containment::new(self.strict);
        let mut ownership = claude_session(value, &mut containment);
        let discriminator = claude_discriminator(value);
        if let (Some(owner), Ok(Some(session))) = (self.owner, &ownership)
            && session != owner
        {
            return Ok(ClaudeNativeRecord {
                attestation: Ok(SessionMetadata::default()),
                source_sequence,
                native_id: value["uuid"].as_str().map(ToOwned::to_owned),
                journal_id: None,
                session_id: Some(owner.to_owned()),
                timestamp: None,
                discriminator: discriminator.map(ToOwned::to_owned),
                is_bookkeeping: false,
                role: None,
                message_content: None,
                blocks: None,
                contribution_strings: Vec::new(),
                contained: None,
                injected: None,
                foreign: true,
            });
        }
        let conversational = discriminator.is_none_or(is_known_claude_discriminator);
        let is_bookkeeping = is_claude_bookkeeping(envelope, discriminator)
            && (discriminator != Some("call-started")
                || self.announces_known_call(
                    value,
                    ownership.as_ref().ok().and_then(Option::as_deref),
                ));
        let says_something = conversational
            && !is_bookkeeping
            && !matches!(discriminator, None | Some("session_meta"));
        let ownerless = self.states_session && says_something && ownership == Ok(None);
        if ownerless {
            ownership = Ok(Some(own_session_marker(value)));
        }
        if self.restored.contains(&source_sequence) {
            containment.unusable_content();
        }
        let session_id = ownership.as_ref().ok().cloned().flatten();
        let source_blocks = conversational.then(|| content_blocks(value)).flatten();
        // Only mapped records interpret these arrays as content-block envelopes.
        // Skipped bookkeeping and unknown record payloads remain opaque.
        if self.strict
            && source_blocks.is_some_and(|blocks| {
                blocks
                    .iter()
                    .any(|block| block.get("type").and_then(Value::as_str).is_none())
            })
        {
            return Err(SourceReadError::SchemaDrift {
                client: source.client,
                source_id: source.source_id.clone(),
                detail: "Claude content block must be an object with a string type",
            });
        }
        let mut blocks =
            source_blocks.map(|blocks| blocks.iter().map(claude_content_block).collect::<Vec<_>>());
        // A marker names no directory of spilled results.
        let usable_session = session_id.as_deref().filter(|id| !is_session_marker(id));
        if let (Some(budget), Some(blocks), Some(session_id)) =
            (self.spill_budget.as_mut(), blocks.as_mut(), usable_session)
        {
            let access = (self.access, self.strict);
            let long = &mut self.long_texts.borrow_mut();
            resolve_spilled_results(source, access, session_id, blocks, budget, long);
        } else if let (Some(blocks), Some(session_id)) = (&blocks, usable_session) {
            let spilled = blocks.iter().filter_map(|block| match block {
                ClaudeContentBlock::ToolResult { content, .. } => {
                    spilled_file(source, session_id, content.as_ref()?)
                }
                _ => None,
            });
            for (path, reach) in spilled {
                let file = match std::fs::symlink_metadata(&path) {
                    Ok(file) => file,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        note(Read::Sized(&path, reach, None));
                        continue;
                    }
                    Err(_) => {
                        note(Read::Missed);
                        continue;
                    }
                };
                note(Read::Sized(&path, reach, Some(file.len())));
                let (short, all) = &mut self.spilled;
                let read = spill_bytes_read(file.len());
                *all = all.saturating_add(read as u64);
                if read <= TOOL_RESULT_MAX_TEXT_BYTES {
                    *short = short.saturating_add(read as u64);
                }
            }
        }
        for block in blocks.iter_mut().flatten() {
            match block {
                ClaudeContentBlock::ToolUse { id, name, input } => {
                    containment.call_id(id);
                    containment.tool_name(name);
                    containment.names(input);
                }
                ClaudeContentBlock::ToolResult {
                    tool_use_id,
                    content,
                    ..
                } => {
                    containment.call_id(tool_use_id);
                    containment.result_names(content);
                }
                _ => {}
            }
        }
        if ownerless && lacks_session(value, holds_tools(blocks.as_deref())) {
            containment.unusable_session();
        }
        let attestation = ownership.and_then(|_| claude_attestation(value, &mut containment));
        let is_tool_call = blocks.as_ref().is_some_and(|blocks| {
            blocks
                .iter()
                .any(|block| matches!(block, ClaudeContentBlock::ToolUse { .. }))
        });
        let timestamp = nested_string_field(value, "timestamp");
        let native_id = value.get("uuid").and_then(Value::as_str);
        let native = ClaudeNativeRecord {
            journal_id: self
                .strict
                .then_some((session_id.as_deref(), native_id, timestamp.as_deref()))
                .and_then(|known| match known {
                    (Some(session), Some(uuid), Some(time)) => {
                        Some(journal_line_id(session, uuid, time))
                    }
                    _ => None,
                }),
            attestation,
            contained: containment.code(),
            source_sequence,
            native_id: native_id.map(ToOwned::to_owned),
            session_id,
            timestamp,
            discriminator: discriminator.map(ToOwned::to_owned),
            is_bookkeeping,
            role: nested_string_field(value, "role"),
            message_content: (conversational && blocks.as_ref().is_none_or(Vec::is_empty))
                .then(|| claude_message_content(value))
                .flatten(),
            contribution_strings: if is_tool_call {
                collect_request_strings(value)
            } else {
                Vec::new()
            },
            blocks,
            injected: super::injected::injected(value),
            foreign: false,
        };
        Ok(native)
    }

    /// Spilled results share the source's byte budget with the transcript.
    fn rewind(&mut self, bytes: usize) -> Result<bool, SourceReadError> {
        let limit = match self.access {
            SourceAccess::Direct(direct) => direct.limits.bytes,
            SourceAccess::Anchored(anchored) => anchored.max_bytes,
            SourceAccess::ByName | SourceAccess::Resolved => PRODUCTION_SOURCE_BYTES,
            SourceAccess::Large(most) => most.bytes(),
        };
        let all = limit.saturating_sub(bytes);
        let short = usize::try_from(self.spilled.0).unwrap_or(usize::MAX);
        let long = match self.strict {
            true => 0,
            false => all.saturating_sub(short).min(SOURCE_SPILL_BYTES),
        };
        self.spill_budget = Some(all - long);
        self.long_texts.borrow_mut().left = long;
        self.spilled.1 = self.spilled.1.min(all as u64);
        self.source_sequence = 0;
        Ok(false)
    }

    /// The results spilled to files of their own. No more is kept of a longer one.
    fn outside(&self, value: &Value) -> usize {
        let blocks = content_blocks(value).into_iter().flatten();
        let spilled = blocks.filter(|block| {
            block
                .get("content")
                .and_then(spill_notice_text)
                .is_some_and(|notice| spill_file_name(notice).is_some())
        });
        spilled.count() * TOOL_RESULT_MAX_TEXT_BYTES
    }

    fn bytes_beside(&self) -> usize {
        if !matches!(self.access, SourceAccess::Large(_)) {
            return 0;
        }
        usize::try_from(self.spilled.1).unwrap_or(usize::MAX)
    }
}

impl ClaudeNativeRecord {
    pub(crate) fn accounting_kind(&self) -> RecordKind {
        if self.blocks.as_ref().is_some_and(|blocks| {
            blocks
                .iter()
                .any(|block| matches!(block, ClaudeContentBlock::ToolUse { .. }))
        }) {
            return RecordKind::ToolCall;
        }
        if self.blocks.as_ref().is_some_and(|blocks| {
            blocks
                .iter()
                .any(|block| matches!(block, ClaudeContentBlock::ToolResult { .. }))
        }) {
            return RecordKind::ToolResult;
        }
        match self.discriminator.as_deref() {
            Some("user_message" | "user") => RecordKind::UserMessage,
            Some("assistant_message" | "assistant" | "gemini" | "model") => {
                RecordKind::AssistantMessage
            }
            Some("text") if self.role.as_deref() == Some("user") => RecordKind::UserMessage,
            Some("text") if matches!(self.role.as_deref(), Some("assistant" | "model")) => {
                RecordKind::AssistantMessage
            }
            Some("tool_call") => RecordKind::ToolCall,
            Some("tool_result") => RecordKind::ToolResult,
            Some("session_meta") => RecordKind::SessionMeta,
            _ => RecordKind::Other,
        }
    }

    /// One name per tool call of this unit, in source order. A unit without
    /// a `tool_use` block reports one unnamed call.
    pub(crate) fn accounting_tool_names(&self) -> Vec<Option<&str>> {
        let names = self
            .blocks
            .iter()
            .flatten()
            .filter_map(|block| match block {
                ClaudeContentBlock::ToolUse { name, .. } => Some(name.as_deref()),
                _ => None,
            })
            .collect::<Vec<_>>();
        if names.is_empty() { vec![None] } else { names }
    }

    pub(crate) fn contribution_strings(&self) -> &[String] {
        &self.contribution_strings
    }
}

fn claude_attestation(
    value: &Value,
    containment: &mut Containment,
) -> Result<SessionMetadata, AcquisitionError> {
    let mut metadata = SessionMetadata::default();
    for envelope in claude_envelopes(value) {
        metadata.merge(&containment.metadata(
            envelope,
            &["agent", "agent_nickname"],
            &["model"],
            &["provider", "model_provider"],
        )?);
    }
    Ok(metadata)
}

/// Restores the type of a record or content block that holds a call. What Claude
/// Code writes for something else stays that.
fn restore_types(value: &mut Value) -> bool {
    if is_result(value, "type") || is_result(&value["message"], "role") {
        return false;
    }
    let of_message = value["message"]["content"].is_array();
    let blocks = if of_message {
        value["message"].get_mut("content")
    } else {
        value.get_mut("content")
    };
    let restored = restore_calls(blocks, "input", "tool_use");
    let blocks = value["message"]
        .get("content")
        .or_else(|| value.get("content"));
    // A record without a type is told by its role.
    let is_told = (value["type"].is_null() || value["type"].is_string())
        && claude_discriminator(value).is_some_and(|kind| {
            is_known_claude_discriminator(kind)
                || (value.as_object())
                    .is_some_and(|envelope| is_claude_bookkeeping(envelope, Some(kind)))
        });
    let calls = !is_told && has_block(blocks, "tool_use");
    restore_type(value, "type", calls.then_some("assistant"), &[]) | restored
}

fn holds_tools(blocks: Option<&[ClaudeContentBlock]>) -> bool {
    use ClaudeContentBlock::{ToolResult, ToolUse};
    let is_tool = |block: &_| matches!(block, ToolUse { .. } | ToolResult { .. });
    blocks.is_some_and(|blocks| blocks.iter().any(is_tool))
}

/// The session a record states. Claude names a transcript by an outer
/// `sessionId`. Current Claude Code also writes an outer `session_id`, which can
/// name a different session that shares the transcript, so beside an outer
/// `sessionId` only `sessionId` claims ownership.
fn claude_session(
    value: &Value,
    containment: &mut Containment,
) -> Result<Option<String>, AcquisitionError> {
    let keys: &[&str] = if value
        .get("sessionId")
        .is_some_and(|value| !value.is_null() && value.as_str() != Some(""))
    {
        &["sessionId"]
    } else {
        &["session_id", "sessionID", "sessionId"]
    };
    containment.session(
        claude_envelopes(value)
            .into_iter()
            .flat_map(|envelope| keys.iter().filter_map(move |key| envelope.get(*key))),
    )
}

fn claude_envelopes(value: &Value) -> Vec<&Value> {
    // Claude conversational records and their message object are native envelopes.
    // A sibling payload/session_meta object on a conversation is not metadata.
    let mut envelopes = vec![value];
    if let Some(message) = value.get("message").filter(|v| v.is_object()) {
        envelopes.push(message);
    }
    if value.get("type").and_then(Value::as_str) == Some("session_meta")
        && let Some(payload) = value.get("payload").filter(|v| v.is_object())
    {
        envelopes.push(payload);
    }
    envelopes
}

pub(crate) fn claude_discriminator(value: &Value) -> Option<&str> {
    value
        .get("type")
        .and_then(Value::as_str)
        .or_else(|| {
            value
                .get("payload")
                .and_then(|payload| payload.get("type"))
                .and_then(Value::as_str)
        })
        .or_else(|| {
            value
                .get("payload")
                .and_then(|payload| payload.get("payload"))
                .and_then(|payload| payload.get("type"))
                .and_then(Value::as_str)
        })
        .or_else(|| value.get("role").and_then(Value::as_str))
        .or_else(|| {
            value
                .get("message")
                .and_then(|message| message.get("role"))
                .and_then(Value::as_str)
        })
}

pub(crate) fn is_known_claude_discriminator(kind: &str) -> bool {
    matches!(
        kind,
        "user_message"
            | "user"
            | "assistant_message"
            | "assistant"
            | "gemini"
            | "model"
            | "text"
            | "tool_call"
            | "tool_result"
            | "tool"
            | "session_meta"
    )
}

/// Claude Code session bookkeeping records (titles, queue state, file
/// snapshots, hook attachments). They are not conversation turns and carry no
/// tool lifecycle, so projection skips them.
fn is_claude_bookkeeping(envelope: &Map<String, Value>, kind: Option<&str>) -> bool {
    let Some(kind) = kind else { return false };
    if kind == "tag" {
        // The local Agent SDK writer persists only {type, tag, sessionId};
        // a fallback role/payload discriminator or a different shape is not a tag entry.
        return envelope.len() == 3
            && envelope.get("type").and_then(Value::as_str) == Some("tag")
            && envelope
                .get("tag")
                .and_then(Value::as_str)
                .is_some_and(|tag| tag.len() <= LOCAL_MAX_STRING_BYTES)
            && envelope
                .get("sessionId")
                .and_then(Value::as_str)
                .is_some_and(|id| !id.is_empty());
    }
    if kind == "bridge-session" {
        // Remote Control bridge bookkeeping: which bridge session mirrors this
        // transcript and how far it has been relayed. No turn or tool content.
        return has_exact_keys(
            envelope,
            &[
                "type",
                "sessionId",
                "bridgeSessionId",
                "lastSequenceNum",
                "ownerAccountUuid",
                "ownerOrganizationUuid",
            ],
        ) && has_session_id(envelope)
            && [
                "bridgeSessionId",
                "ownerAccountUuid",
                "ownerOrganizationUuid",
            ]
            .iter()
            .all(|key| bounded_str(envelope.get(*key)))
            && envelope.get("lastSequenceNum").is_some_and(Value::is_u64);
    }
    if kind == "tools-used" {
        // A per-session list of tool names. The calls themselves are in the
        // conversation records; the names alone are not tool activity.
        return has_exact_keys(envelope, &["type", "sessionId", "tools"])
            && has_session_id(envelope)
            && envelope
                .get("tools")
                .and_then(Value::as_array)
                .is_some_and(|tools| {
                    tools.len() <= LOCAL_MAX_ARRAY_ITEMS
                        && tools.iter().all(|tool| bounded_str(Some(tool)))
                });
    }
    // No published source defines the next four; their shapes come from current
    // transcripts. Their identifiers are never projected.
    if kind == "session-owner" {
        // The account and organization that own the session, and in later releases
        // how they were told.
        let keys = [
            "type",
            "sessionId",
            "accountUuid",
            "organizationUuid",
            "via",
        ];
        let keys = &keys[..if envelope.contains_key("via") { 5 } else { 4 }];
        return has_exact_keys(envelope, keys)
            && has_session_id(envelope)
            && keys[2..]
                .iter()
                .all(|key| bounded_identifier(envelope.get(*key)));
    }
    if kind == "api-request-route" {
        // Which kind of credential and provider a request went to, by name.
        return has_exact_keys(envelope, &["type", "sessionId", "credential", "provider"])
            && has_session_id(envelope)
            && ["credential", "provider"]
                .iter()
                .all(|key| bounded_identifier(envelope.get(*key)));
    }
    if kind == "call-started" {
        // A call that is about to run, with its input. The assistant record that
        // holds the call is the one that is read.
        let keys = [
            "type",
            "sessionId",
            "toolUseId",
            "name",
            "promptUuid",
            "lastRowUuid",
            "timestamp",
            "input",
        ];
        return has_exact_keys(envelope, &keys)
            && has_session_id(envelope)
            && keys[2..7]
                .iter()
                .all(|key| bounded_identifier(envelope.get(*key)))
            && envelope.get("input").is_some_and(Value::is_object);
    }
    if kind == "agent-setting" {
        // The named agent configuration the session runs with.
        return has_exact_keys(envelope, &["type", "sessionId", "agentSetting"])
            && has_session_id(envelope)
            && bounded_identifier(envelope.get("agentSetting"));
    }
    // The next three have no published serializer either. Their shapes follow
    // the reader and fork writer in the Agent SDK bundled with the same
    // release, cross-checked against current transcripts. None of their
    // identifiers, tool names or lineage is projected.
    if kind == "data-flow-records" {
        // Which tool calls, events and API responses fed later turns: call and
        // response identifiers with tool and server names, never arguments,
        // results or message text.
        return is_data_flow_envelope(envelope, kind, &["records"], &["agentId", "snapshot"])
            && envelope
                .get("snapshot")
                .is_none_or(|snapshot| snapshot.is_boolean())
            && envelope
                .get("records")
                .and_then(Value::as_array)
                .is_some_and(|records| {
                    records.len() <= DATA_FLOW_MAX_RECORDS && records.iter().all(is_data_flow_item)
                });
    }
    if kind == "data-flow-incomplete" {
        // Numeric reason codes for data-flow tracking that could not be kept.
        return is_data_flow_envelope(envelope, kind, &[], &["agentId", "codes"])
            && envelope.get("codes").is_none_or(|codes| {
                codes.as_array().is_some_and(|codes| {
                    codes.len() <= LOCAL_MAX_ARRAY_ITEMS
                        && codes
                            .iter()
                            .all(|code| code.as_u64().is_some_and(|code| (1..=255).contains(&code)))
                })
            });
    }
    if kind == "derived-from" {
        // The sessions this one was compacted, forked or resumed from.
        return is_data_flow_envelope(envelope, kind, &["sessions"], &[])
            && envelope
                .get("sessions")
                .and_then(Value::as_array)
                .is_some_and(|sessions| {
                    sessions.len() <= LOCAL_MAX_ARRAY_ITEMS
                        && sessions.iter().all(is_derived_session)
                });
    }
    if kind == "fork-context-ref" {
        // A forked subagent's pointer to the parent context it starts from.
        // The Agent SDK does not read it; its shape comes from transcripts only.
        return has_exact_keys(
            envelope,
            &[
                "type",
                "agentId",
                "parentSessionId",
                "parentLastUuid",
                "contextLength",
            ],
        ) && envelope.get("type").and_then(Value::as_str) == Some(kind)
            && ["agentId", "parentSessionId", "parentLastUuid"]
                .iter()
                .all(|key| is_short_token(envelope.get(*key)))
            && envelope.get("contextLength").is_some_and(Value::is_u64);
    }
    matches!(
        kind,
        "attachment"
            | "queue-operation"
            | "last-prompt"
            | "custom-title"
            | "ai-title"
            | "agent-name"
            | "atis-latch"
            | "file-history-snapshot"
            | "file-history-delta"
            | "summary"
            | "system"
            | "progress"
            | "api-request"
            | "api-request-blob"
            | "api-request-shape"
            | "mode"
            | "permission-mode"
            | "relocated"
            | "worktree-state"
            | "cost-state"
            | "pr-link"
            | "artifact-autoreact-ledger"
            | "artifact-comment-monitor"
            | "continued-in"
    )
}

fn has_exact_keys(envelope: &Map<String, Value>, keys: &[&str]) -> bool {
    envelope.len() == keys.len() && keys.iter().all(|key| envelope.contains_key(*key))
}

fn has_session_id(envelope: &Map<String, Value>) -> bool {
    envelope
        .get("sessionId")
        .and_then(Value::as_str)
        .is_some_and(|id| !id.is_empty())
}

fn bounded_str(value: Option<&Value>) -> bool {
    value
        .and_then(Value::as_str)
        .is_some_and(|text| text.len() <= LOCAL_MAX_STRING_BYTES)
}

fn bounded_identifier(value: Option<&Value>) -> bool {
    bounded_str(value)
        && value
            .and_then(Value::as_str)
            .is_some_and(|text| !text.is_empty())
}

/// A snapshot repeats every record of the session, so it outgrows the
/// generic array bound; each item is still shape-checked and the source read
/// stays byte-bounded.
const DATA_FLOW_MAX_RECORDS: usize = 16_384;

/// The Agent SDK's identifier check: a non-empty string of at most 256
/// characters with no control characters.
fn is_short_token(value: Option<&Value>) -> bool {
    value
        .and_then(Value::as_str)
        .is_some_and(|text| !text.is_empty() && is_short_text(text))
}

fn is_short_text(text: &str) -> bool {
    text.chars().count() <= 256 && !text.chars().any(char::is_control)
}

fn is_token_or_null(value: Option<&Value>) -> bool {
    value.is_some_and(Value::is_null) || is_short_token(value)
}

fn is_one_of(value: Option<&Value>, allowed: &[&str]) -> bool {
    value
        .and_then(Value::as_str)
        .is_some_and(|text| allowed.contains(&text))
}

/// Shared envelope of the versioned data-flow kinds: `type`, `v: 1`, a
/// non-empty `sessionId`, the kind's own keys, an optional subagent `agentId`
/// and nothing else. Another version is a different, unread shape.
fn is_data_flow_envelope(
    envelope: &Map<String, Value>,
    kind: &str,
    required: &[&str],
    optional: &[&str],
) -> bool {
    envelope.get("type").and_then(Value::as_str) == Some(kind)
        && envelope.get("v").and_then(Value::as_u64) == Some(1)
        && has_session_id(envelope)
        && required.iter().all(|key| envelope.contains_key(*key))
        && envelope.keys().all(|key| {
            ["type", "v", "sessionId"].contains(&key.as_str())
                || required.contains(&key.as_str())
                || optional.contains(&key.as_str())
        })
        && envelope
            .get("agentId")
            .is_none_or(|agent| is_short_token(Some(agent)))
}

/// One `data-flow-records` item: an API response with the responses it
/// listed, or a tool call or event with its tool, server and touched-object
/// identifiers.
fn is_data_flow_item(item: &Value) -> bool {
    let Some(item) = item.as_object() else {
        return false;
    };
    if item.contains_key("response_id") {
        return item
            .keys()
            .all(|key| ["response_id", "listed", "mark_sent_by"].contains(&key.as_str()))
            && is_response_id(item.get("response_id"))
            && item.get("listed").is_none_or(|listed| {
                listed.as_array().is_some_and(|listed| {
                    listed.len() <= LOCAL_MAX_ARRAY_ITEMS
                        && listed.iter().all(|id| is_response_id(Some(id)))
                })
            })
            && item
                .get("mark_sent_by")
                .is_none_or(|marker| is_short_token(Some(marker)));
    }
    let optional_token = |key: &str| item.get(key).is_none_or(|v| is_short_token(Some(v)));
    let optional_bool = |key: &str| item.get(key).is_none_or(Value::is_boolean);
    item.keys().all(|key| {
        [
            "tool_use_id",
            "event_id",
            "tool_name",
            "inner_call_index",
            "no_message",
            "no_content",
            "implicit",
            "carried",
            "server",
            "mcp_tool_name",
            "web",
            "plugin_id",
            "source",
            "touched",
        ]
        .contains(&key.as_str())
    }) && (item.contains_key("tool_use_id") || item.contains_key("event_id"))
        && optional_token("tool_use_id")
        && optional_token("event_id")
        && optional_token("mcp_tool_name")
        && optional_token("plugin_id")
        // A call keeps its name even when empty; an event may have none.
        && (!item.contains_key("tool_use_id") || item.contains_key("tool_name"))
        && item
            .get("tool_name")
            .is_none_or(|name| name.as_str().is_some_and(is_short_text))
        && item
            .get("inner_call_index")
            .is_none_or(|index| index.as_u64().is_some_and(|index| index < 1 << 31))
        && ["no_message", "no_content", "implicit", "carried"]
            .iter()
            .all(|key| optional_bool(key))
        && item.get("server").is_none_or(is_data_flow_server)
        && item.get("web").is_none_or(is_data_flow_web)
        && item.get("source").is_none_or(|source| {
            source.as_object().is_some_and(|source| {
                has_exact_keys(source, &["type", "id"])
                    && is_short_token(source.get("type"))
                    && is_token_or_null(source.get("id"))
            })
        })
        && item.get("touched").is_none_or(|touched| {
            touched.as_object().is_some_and(|touched| {
                touched
                    .keys()
                    .all(|key| ["kind", "id", "action", "to"].contains(&key.as_str()))
                    && is_one_of(touched.get("kind"), &["artifact", "memory", "session"])
                    && is_one_of(touched.get("action"), &["read", "write", "copy"])
                    && is_token_or_null(touched.get("id"))
                    && touched.get("to").is_none_or(|to| is_short_token(Some(to)))
            })
        })
}

/// An Anthropic message identifier (`msg_`, optionally `staging_` or `local_`,
/// then 1 to 64 ASCII letters or digits), as the Agent SDK checks it.
fn is_response_id(value: Option<&Value>) -> bool {
    let Some(rest) = value
        .and_then(Value::as_str)
        .and_then(|id| id.strip_prefix("msg_"))
    else {
        return false;
    };
    let rest = rest
        .strip_prefix("staging_")
        .or_else(|| rest.strip_prefix("local_"))
        .unwrap_or(rest);
    (1..=64).contains(&rest.len()) && rest.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

/// The MCP server attribution of a call, in one of the Agent SDK's four forms.
fn is_data_flow_server(server: &Value) -> bool {
    let Some(server) = server.as_object() else {
        return false;
    };
    match server.get("type").and_then(Value::as_str) {
        Some("unknown") => server.len() == 1,
        Some("anthropic") => {
            has_exact_keys(server, &["type", "id"]) && is_short_token(server.get("id"))
        }
        Some("claude_ai_connector") => {
            has_exact_keys(server, &["type", "id", "directory_id"])
                && is_short_token(server.get("id"))
                && is_token_or_null(server.get("directory_id"))
        }
        Some("client_configured") => {
            server.keys().all(|key| {
                ["type", "transport", "plugin_id_hash", "plugin_id"].contains(&key.as_str())
            }) && is_one_of(server.get("transport"), &["stdio", "http", "in_process"])
                && ["plugin_id_hash", "plugin_id"]
                    .iter()
                    .all(|key| server.get(*key).is_none_or(|v| is_short_token(Some(v))))
        }
        _ => false,
    }
}

/// Web-access markers: 1 to 8 small numeric tuples, `[0..=4]` or
/// `[0|1, 0, 1|2]`.
fn is_data_flow_web(web: &Value) -> bool {
    web.as_array().is_some_and(|markers| {
        (1..=8).contains(&markers.len())
            && markers.iter().all(|marker| {
                match marker
                    .as_array()
                    .map(|parts| parts.iter().map(Value::as_u64).collect::<Option<Vec<_>>>())
                {
                    Some(Some(parts)) => match parts.as_slice() {
                        [kind] => *kind <= 4,
                        [kind, 0, mode] => *kind <= 1 && (1..=2).contains(mode),
                        _ => false,
                    },
                    _ => false,
                }
            })
    })
}

/// One `derived-from` source session. Only an `unknown` session may have a
/// null `id`.
fn is_derived_session(session: &Value) -> bool {
    let Some(session) = session.as_object() else {
        return false;
    };
    let id_ok = match session.get("type").and_then(Value::as_str) {
        Some("claude_code_session") => is_short_token(session.get("id")),
        Some("unknown") => session.get("id").is_some_and(Value::is_null),
        _ => false,
    };
    id_ok
        && session
            .keys()
            .all(|key| ["type", "id", "via", "started"].contains(&key.as_str()))
        && is_one_of(
            session.get("via"),
            &[
                "clear",
                "fork",
                "branch",
                "background",
                "cloud",
                "teleport",
                "teammate",
                "launch",
                "subprocess",
                "resume",
                "import",
                "compact",
            ],
        )
        && session
            .get("started")
            .is_none_or(|started| is_short_token(Some(started)))
}

#[cfg(test)]
thread_local! {
    /// Spill files opened on this thread.
    pub(crate) static SPILL_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Counts a spill read, and checks that the transcript is closed by then: a
/// process with one free descriptor must still get the whole result.
#[cfg(test)]
fn note_spill_read(transcript: &Path) {
    SPILL_READS.set(SPILL_READS.get() + 1);
    #[cfg(target_os = "linux")]
    {
        let transcript = transcript.canonicalize().unwrap();
        for descriptor in std::fs::read_dir("/proc/self/fd").unwrap().flatten() {
            assert_ne!(
                std::fs::read_link(descriptor.path()).ok().as_ref(),
                Some(&transcript)
            );
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = transcript;
}

/// What is read of a file that is not read whole.
const LONG_SPILL_BYTES: usize = WHOLE_SAVED_BYTES + 64 * 1024;
/// What the files of one source that are too long for one text may take, of what its
/// others leave, wherever in it they stand. Redaction reads all of each to tell what is
/// safe to keep, at a few megabytes a second.
const SOURCE_SPILL_BYTES: usize = 4 * 1024 * 1024;

/// How much is read of a spilled result of `bytes` bytes.
fn spill_bytes_read(bytes: u64) -> usize {
    match usize::try_from(bytes) {
        Ok(bytes) if bytes <= WHOLE_SAVED_BYTES => bytes,
        _ => LONG_SPILL_BYTES,
    }
}

/// Claude Code writes a tool result over its inline limit to
/// `<session>/tool-results/<name>` and leaves only a `<persisted-output>`
/// notice with a short preview in the transcript. Replace such a notice with
/// the file it names, read from this transcript's own session directory: only
/// the file name is taken from the notice, so a relocated or copied store
/// still resolves and a notice cannot point outside that directory. The file is
/// opened the way the transcript was (never following a final link) and must be
/// UTF-8. Otherwise the notice and its preview stay as the result. The scanner is told
/// of each file that is looked for, and if it is not there ([`Read::Absent`]) or could
/// not be read ([`Read::Missed`]). One that is too long or no text is neither: that is
/// so as long as it is the same file. With the text goes the notice, for a file whose text
/// has no room in the call or that the source's remaining byte budget has none for
/// ([`with_saved_result`](crate::tool_operation::with_saved_result)). A `strict`
/// read takes no file that is too long for one text.
fn resolve_spilled_results(
    source: &Source,
    (access, strict): (SourceAccess<'_>, bool),
    session_id: &str,
    blocks: &mut [ClaudeContentBlock],
    budget: &mut usize,
    long: &mut LongTexts,
) {
    for block in blocks {
        let ClaudeContentBlock::ToolResult {
            content: Some(content),
            saved,
            ..
        } = block
        else {
            continue;
        };
        let Some((path, reach)) = spilled_file(source, session_id, content) else {
            continue;
        };
        let notice = spill_notice_block(content).unwrap_or_default().to_owned();
        let save = |text: String, read| {
            *content = Value::String(text);
            *saved = (!strict).then_some(SavedResult { notice, read });
        };
        if let Some(taken) = long.taken.get(&path) {
            if let Some(read) = taken.clone() {
                save(String::new(), read);
            }
            continue;
        }
        note(Read::Named(&path, reach));
        #[cfg(test)]
        note_spill_read(&source.path);
        let mut is_long = false;
        let mut is_refused = false;
        let read = file_beside(access, &path, |bytes| {
            let read = spill_bytes_read(bytes);
            is_long = read > TOOL_RESULT_MAX_TEXT_BYTES;
            let room = match is_long {
                false => *budget,
                true => long.left,
            };
            is_refused = read > room;
            (!is_refused).then_some(read)
        });
        let (bytes, whole) = match read {
            Ok((bytes, whole)) if whole || !strict => (bytes, whole),
            Err(BoundedReadError::LimitExceeded) if !strict => (Vec::new(), false),
            Err(BoundedReadError::Missing) => {
                note(Read::Absent(&path));
                continue;
            }
            _ => {
                note(Read::Missed);
                continue;
            }
        };
        let read_bytes = bytes.len();
        // One can have become shorter since it was opened.
        is_long &= !whole || read_bytes > TOOL_RESULT_MAX_TEXT_BYTES;
        let left = if is_long {
            &mut long.left
        } else {
            &mut *budget
        };
        *left = left.saturating_sub(read_bytes);
        // One can have grown since it was opened. Whatever else comes of it does as long
        // as it is the same file: that it is no text, too long or without room.
        if !whole && !is_refused && read_bytes <= WHOLE_SAVED_BYTES {
            note(Read::Missed);
        }
        let text = text_of(bytes, whole);
        if !is_long && whole {
            if let Some(text) = text {
                save(text, SavedText::Whole);
            }
            continue;
        }
        let read = text.map(|text| {
            // It has no room.
            if !whole && text.is_empty() {
                return SavedText::Unread;
            }
            let excerpt = Excerpt::of(text, whole);
            excerpt.map_or(SavedText::Unread, |excerpt| SavedText::Long(excerpt.into()))
        });
        if let Some(text) = read.clone() {
            save(String::new(), text);
        }
        long.taken.insert(path, read);
    }
}

/// The text of a file's bytes. Those that are not all of it can end in a character.
fn text_of(mut bytes: Vec<u8>, whole: bool) -> Option<String> {
    if let Err(error) = std::str::from_utf8(&bytes)
        && !whole
        && error.error_len().is_none()
    {
        bytes.truncate(error.valid_up_to());
    }
    String::from_utf8(bytes).ok()
}

/// The file a result names that is one spill notice, and whether it is one of the
/// session that the transcript is called after.
fn spilled_file(source: &Source, session_id: &str, content: &Value) -> Option<(PathBuf, Reach)> {
    let name = spill_file_name(spill_notice_text(content)?)?;
    let directory = spill_directory(&source.path, session_id)?;
    let own = own_session_directory(&source.path);
    let is_own = own.is_some_and(|own| directory == own.join(RESULTS));
    let reach = if is_own { Reach::Own } else { Reach::Any };
    Some((directory.join(name), reach))
}

/// The directory of the session that a transcript is called after.
fn own_session_directory(transcript: &Path) -> Option<PathBuf> {
    let parent = transcript.parent()?;
    if parent.ends_with("subagents") {
        return parent.parent().map(Path::to_path_buf);
    }
    let name = transcript.file_stem()?.to_str()?;
    is_plain_name(name).then(|| parent.join(name))
}

/// The directory of a session's spilled results.
const RESULTS: &str = "tool-results";

/// The notice text of a result that is exactly one spill notice: a string, or
/// an array holding a single text block. A result that merely quotes a notice
/// (a transcript printed by a tool) is not one.
fn spill_notice_text(content: &Value) -> Option<&str> {
    let body = spill_notice_block(content)?.strip_prefix("<persisted-output>\n")?;
    body.trim_end()
        .ends_with("</persisted-output>")
        .then_some(body)
}

/// The one text of a result that has no other.
fn spill_notice_block(content: &Value) -> Option<&str> {
    match content {
        Value::String(text) => Some(text),
        Value::Array(items) if items.len() == 1 => {
            let item = items[0].as_object()?;
            let is_text = item.get("type").and_then(Value::as_str) == Some("text");
            item.get("text").and_then(Value::as_str).filter(|_| is_text)
        }
        _ => None,
    }
}

/// The spill file name from the notice's first line,
/// `Output too large (<size>). Full output saved to: <dir>/tool-results/<name>`.
fn spill_file_name(body: &str) -> Option<&str> {
    let line = body.lines().next()?.strip_prefix("Output too large (")?;
    let (_, path) = line.split_once(". Full output saved to: ")?;
    let mut components = path.rsplit(['/', '\\']);
    let name = components.next()?;
    if components.next() != Some(RESULTS) {
        return None;
    }
    let (stem, extension) = name.rsplit_once('.')?;
    (matches!(extension, "txt" | "json") && is_plain_name(stem)).then_some(name)
}

/// `<project>/<session>/tool-results` for a session transcript
/// (`<project>/<session>.jsonl`) or one of its subagents
/// (`<project>/<session>/subagents/<agent>.jsonl`).
fn spill_directory(transcript: &Path, session_id: &str) -> Option<PathBuf> {
    if !is_plain_name(session_id) {
        return None;
    }
    let parent = transcript.parent()?;
    let session_directory = if parent.file_name()? == "subagents" {
        let session_directory = parent.parent()?;
        (session_directory.file_name()? == session_id).then_some(session_directory)?;
        session_directory.to_path_buf()
    } else {
        parent.join(session_id)
    };
    Some(session_directory.join(RESULTS))
}

/// The directories whose transcripts [`resolve_spilled_results`] may read the
/// file `path` for, if it is a tool result. Records name their session, so any
/// transcript beside it can be one.
pub(crate) fn spilled_result_readers(path: &Path) -> Option<[PathBuf; 2]> {
    let results = path.parent()?;
    if !results.ends_with(RESULTS) || path.is_dir() {
        return None;
    }
    let session = results.parent()?;
    Some([session.parent()?.to_path_buf(), session.join("subagents")])
}

/// The files that [`resolve_spilled_results`] may read for the transcript at a resolved
/// path, if all it names are within `reach`. No link is followed there, so one where a
/// directory could be is an error, and so is one that cannot be read whole.
pub(crate) fn spilled_results(transcript: &Path, reach: Reach) -> std::io::Result<Vec<PathBuf>> {
    let directory = match spilled_results_at(transcript, reach) {
        None => return Ok(Vec::new()),
        Some((session, Reach::Own)) => return results_of(&session),
        Some((project, Reach::Any)) => project,
    };
    let mut results = Vec::new();
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        if can_be_plain_name(&entry.file_name()) {
            results.append(&mut results_of(&entry.path())?);
        }
    }
    Ok(results)
}

/// The directory that [`spilled_results`] are of: that of one session, or that of a project
/// for those of all its sessions.
pub(crate) fn spilled_results_at(transcript: &Path, reach: Reach) -> Option<(PathBuf, Reach)> {
    let directory = transcript.parent().unwrap_or(transcript);
    if reach == Reach::Own || directory.ends_with("subagents") {
        return Some((own_session_directory(transcript)?, Reach::Own));
    }
    Some((directory.to_path_buf(), reach))
}

/// What is in the directory of a session's spilled results.
fn results_of(session: &Path) -> std::io::Result<Vec<PathBuf>> {
    let results = session.join(RESULTS);
    for directory in [session, &results] {
        match std::fs::symlink_metadata(directory) {
            Ok(found) if found.is_symlink() => {
                return Err(std::io::Error::other("a link in place of a directory"));
            }
            Ok(found) if !found.is_dir() => return Ok(Vec::new()),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error),
        }
    }
    let entries = std::fs::read_dir(results)?;
    entries.map(|entry| Ok(entry?.path())).collect()
}

/// Whether some file system could find what has this name by a plain one. It may ignore
/// case, what is not ASCII, and dots and spaces at the end.
fn can_be_plain_name(name: &std::ffi::OsStr) -> bool {
    name.to_str()
        .is_none_or(|name| !name.is_ascii() || is_plain_name(name.trim_end_matches(['.', ' '])))
}

fn is_plain_name(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

pub(crate) fn content_blocks(value: &Value) -> Option<&Vec<Value>> {
    value
        .get("message")
        .and_then(|message| message.get("content"))
        .or_else(|| value.get("content"))
        .and_then(Value::as_array)
}

fn claude_message_content(value: &Value) -> Option<Value> {
    value
        .get("message")
        .and_then(|message| message.get("content"))
        .or_else(|| value.get("content"))
        .cloned()
}

fn claude_content_block(value: &Value) -> ClaudeContentBlock {
    let Some(object) = value.as_object() else {
        return ClaudeContentBlock::Untyped;
    };
    match object.get("type").and_then(Value::as_str) {
        None => ClaudeContentBlock::Untyped,
        Some("text") => ClaudeContentBlock::Text {
            text: object
                .get("text")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
        },
        Some("tool_use") => ClaudeContentBlock::ToolUse {
            id: object
                .get("id")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            name: object
                .get("name")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            input: object.get("input").cloned(),
        },
        Some("tool_result") => ClaudeContentBlock::ToolResult {
            tool_use_id: object
                .get("tool_use_id")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            content: object.get("content").cloned(),
            is_error: object.get("is_error").and_then(Value::as_bool),
            is_error_present: object.contains_key("is_error"),
            saved: None,
        },
        Some("thinking" | "redacted_thinking" | "image" | "document") => {
            ClaudeContentBlock::Ignored
        }
        _ => ClaudeContentBlock::Unknown,
    }
}
