//! What acquisition leaves out of one native record because no harness writes
//! it: an id, a tool name or a session value that is empty, of a wrong type,
//! too long, or not an identifier. The record keeps everything else and is
//! evaluated; the caller reports it once, by the code noted here. A hook journal
//! contains nothing: there such a value fails as it always did, so the hooks
//! runtime judges the call.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use telltale_schema::event::evidence_hash;
use telltale_schema::observation::{
    CorrelationId, JsonValue, LOCAL_MAX_STRING_BYTES, ToolObservation,
};

use super::accounting::{AttestedValue, SessionMetadata, session_identity};
use super::{
    AcquisitionError, CanonicalError, DAMAGED_NOT_NAMED, INVALID_NATIVE_ROW, ORPHANED_PART,
    ORPHANED_PART_NOT_READ, ORPHANS_NOT_NAMED, UNREAD_NOT_NAMED, UNTIMED_NATIVE_ROW,
    UNTIMED_NOT_NAMED, UNTIMED_NOT_READ, UNUSABLE_SEQUENCE,
};

/// The session id a record states is no identifier; the record is evaluated
/// under [`session_marker`].
pub(crate) const UNUSABLE_SESSION_ID: &str = "unusable_session_id";
/// The record states two sessions, and is evaluated under neither. An OpenCode part
/// of another session than its message has a code of its own.
pub(crate) const CONFLICTING_SESSION_IDS: &str = "conflicting_session_ids";
/// The record states no session, so nothing in it can be reported.
pub(crate) const MISSING_SESSION_ID: &str = "missing_session_id";
/// Nothing of the record is evaluated: it does not decode, or it is of a kind,
/// a role or a shape its harness does not write.
pub(crate) const UNREADABLE_RECORD: &str = "unreadable_record";
/// The record is evaluated without the text or the field that is of a shape
/// its harness does not write.
pub(crate) const UNUSABLE_CONTENT: &str = "unusable_content";
/// An OpenCode call whose input is neither an object nor, while streaming, text.
pub(crate) const INVALID_TOOL_INPUT: &str = "invalid_tool_input";
/// A call with neither a tool name nor arguments.
pub(crate) const INVALID_TOOL_REQUEST: &str = "invalid_tool_request";
/// A call or result has no usable call id: it is linked to nothing.
pub(crate) const UNUSABLE_CALL_ID: &str = "unusable_call_id";
/// A call has no usable tool name: it is evaluated without one.
pub(crate) const UNUSABLE_TOOL_NAME: &str = "unusable_tool_name";
/// The record's own id is no identifier; its position locates it instead.
pub(crate) const UNUSABLE_RECORD_ID: &str = "unusable_record_id";
/// Records before this one are not in the source: it numbers its records, and
/// the numbers between two of them are missing.
pub(crate) const MISSING_RECORDS: &str = "missing_records";
/// An agent, model or provider value was left out.
pub(crate) const UNUSABLE_SESSION_METADATA: &str = "unusable_session_metadata";

/// A value over one of Telltale's size bounds.
pub(crate) const UNBOUNDED_VALUE: &str = "unbounded_value";

/// Names in a call's arguments or result are one name once normalized: their
/// values are listed under it.
pub(crate) const COLLIDING_NAMES: &str = "colliding_names";

/// The session that ownership locations name, observed one at a time.
#[derive(Clone, Debug, Default)]
pub(crate) struct SessionClaim {
    usable: Option<String>,
    /// Stands for the first ID that cannot be one.
    marker: Option<String>,
}

impl SessionClaim {
    /// Two usable IDs that differ are a conflict.
    pub(crate) fn observe(&mut self, value: &Value) -> Result<(), AcquisitionError> {
        match stated_session(value) {
            Some((id, true)) => match &self.usable {
                Some(previous) if *previous != id => {
                    return Err(AcquisitionError::ConflictingSessionOwnership);
                }
                _ => self.usable = Some(id),
            },
            Some((id, false)) => {
                self.marker.get_or_insert(id);
            }
            None => {}
        }
        Ok(())
    }

    /// Whether no usable ID was observed, but one that cannot be one.
    pub(crate) fn is_marked(&self) -> bool {
        self.usable.is_none() && self.marker.is_some()
    }

    pub(crate) fn into_id(self) -> Option<String> {
        self.usable.or(self.marker)
    }
}

/// Whether a record under this code holds a value that its harness does not
/// write. Every other code is a bound of Telltale's, or a kind of record or
/// content that it does not know.
pub(crate) fn is_damage(code: &str) -> bool {
    matches!(
        code,
        MISSING_SESSION_ID
            | INVALID_NATIVE_ROW
            | UNTIMED_NATIVE_ROW
            | UNTIMED_NOT_NAMED
            | UNTIMED_NOT_READ
            | ORPHANED_PART
            | ORPHANED_PART_NOT_READ
            | ORPHANS_NOT_NAMED
            | COLLIDING_NAMES
            | INVALID_TOOL_REQUEST
            | INVALID_TOOL_INPUT
            | UNUSABLE_CALL_ID
            | UNUSABLE_TOOL_NAME
            | UNUSABLE_SESSION_METADATA
            | UNUSABLE_RECORD_ID
            | MISSING_RECORDS
            | UNUSABLE_SESSION_ID
            | CONFLICTING_SESSION_IDS
            | UNUSABLE_SEQUENCE
            | UNREADABLE_RECORD
            | UNUSABLE_CONTENT
            | UNREAD_NOT_NAMED
            | DAMAGED_NOT_NAMED
    )
}

/// The code of a record that `code` and `contained` both name: the first one,
/// unless only the other is damage, which a scan counts as a failure.
pub(crate) fn reported_code(code: &'static str, contained: &'static str) -> &'static str {
    if is_damage(contained) && !is_damage(code) {
        contained
    } else {
        code
    }
}

/// Adds a code to the one a record has, as [`reported_code`] says.
pub(crate) fn add_code(code: &mut Option<&'static str>, other: &'static str) {
    *code = Some(code.map_or(other, |first| reported_code(first, other)));
}

/// Collects what is left out of one record. It is reported once, under the
/// [`reported_code`] of what was noted.
#[derive(Debug, Default)]
pub(crate) struct Containment {
    strict: bool,
    sizes_are_damage: bool,
    code: Option<&'static str>,
}

impl Containment {
    /// `strict` contains nothing, as a hook journal is read.
    pub(crate) fn new(strict: bool) -> Self {
        Self {
            strict,
            ..Self::default()
        }
    }

    /// For a reader whose sources failed for a value over a bound before it
    /// contained any: a scan still counts what is lost to one as a failure.
    pub(crate) fn with_sizes_as_damage() -> Self {
        Self {
            sizes_are_damage: true,
            ..Self::default()
        }
    }

    /// The code the record is reported under, if anything was left out.
    pub(crate) fn code(&self) -> Option<&'static str> {
        self.code
    }

    fn note(&mut self, code: &'static str) {
        add_code(&mut self.code, code);
    }

    /// The session the given ownership locations name. An id that cannot be
    /// one is left out beside a usable one, and replaced by its marker
    /// otherwise. Two usable ids that differ are a conflict.
    pub(crate) fn session<'a>(
        &mut self,
        candidates: impl IntoIterator<Item = &'a Value>,
    ) -> Result<Option<String>, AcquisitionError> {
        if self.strict {
            return session_identity(candidates);
        }
        let mut claim = SessionClaim::default();
        for value in candidates {
            claim.observe(value)?;
        }
        if claim.marker.is_some() {
            self.note(UNUSABLE_SESSION_ID);
        }
        Ok(claim.into_id())
    }

    /// The record belongs to a session whose id was replaced by its marker.
    pub(crate) fn unusable_session(&mut self) {
        self.note(UNUSABLE_SESSION_ID);
    }

    /// The agent, model and provider under the given keys, without the values
    /// that cannot be one.
    pub(crate) fn metadata(
        &mut self,
        value: &Value,
        agent: &[&str],
        model: &[&str],
        provider: &[&str],
    ) -> Result<SessionMetadata, AcquisitionError> {
        let mut metadata = SessionMetadata::default();
        for (field, keys) in [
            (&mut metadata.agent, agent),
            (&mut metadata.model, model),
            (&mut metadata.provider, provider),
        ] {
            for value in keys.iter().filter_map(|key| value.get(key)) {
                self.attest(field, value)?;
            }
        }
        Ok(metadata)
    }

    fn attest(&mut self, field: &mut AttestedValue, value: &Value) -> Result<(), AcquisitionError> {
        match field.observe(value) {
            Err(_) if !self.strict => {
                self.note(UNUSABLE_SESSION_METADATA);
                Ok(())
            }
            observed => observed,
        }
    }

    /// The ids of a record are not usable, or say different things.
    pub(crate) fn unusable_record(&mut self) {
        self.note(UNUSABLE_RECORD_ID);
    }

    /// A field is of a shape its harness does not write.
    pub(crate) fn unusable_content(&mut self) {
        self.note(UNUSABLE_CONTENT);
    }

    /// The text of a field that an observation holds only up to a bound.
    pub(crate) fn bounded_text(&mut self, text: Option<String>) -> Option<String> {
        let kept = |text: &String| text.len() <= LOCAL_MAX_STRING_BYTES;
        if !text.as_ref().is_none_or(kept) {
            self.note(UNBOUNDED_VALUE);
        }
        text.filter(kept)
    }

    /// The value of a field, or none where reading it failed.
    pub(crate) fn field<T, E>(&mut self, read: Result<Option<T>, E>) -> Option<T> {
        read.unwrap_or_else(|_| {
            self.unusable_content();
            None
        })
    }

    /// The id of a call or result that its format always writes.
    pub(crate) fn call_id(&mut self, id: &mut Option<String>) {
        self.required(id, identifier, UNUSABLE_CALL_ID);
    }

    /// The id of a call or result that a record may lack.
    pub(crate) fn optional_call_id(&mut self, id: &mut Option<String>) {
        self.optional(id, identifier, UNUSABLE_CALL_ID);
    }

    /// The id of a call or result in a content block, where only one of a
    /// bounded length can be kept.
    pub(crate) fn block_call_id(&mut self, id: &mut Option<String>) {
        self.optional(id, bounded_identifier, UNUSABLE_CALL_ID);
    }

    /// The tool name of a call that its format always writes.
    pub(crate) fn tool_name(&mut self, name: &mut Option<String>) {
        self.required(name, tool_name, UNUSABLE_TOOL_NAME);
    }

    /// A tool name that a record may lack.
    pub(crate) fn optional_tool_name(&mut self, name: &mut Option<String>) {
        self.optional(name, tool_name, UNUSABLE_TOOL_NAME);
    }

    /// A call's arguments or result, in which no two names may be one.
    pub(crate) fn names(&mut self, value: &mut Option<Value>) {
        if !self.strict && value.as_mut().is_some_and(list_colliding_members) {
            self.note(COLLIDING_NAMES);
        }
    }

    /// [`Self::names`] of a result that is read as its text where it is a list
    /// of texts. Then no other name in it is read.
    pub(crate) fn result_names(&mut self, value: &mut Option<Value>) {
        let is_text = |item: &Value| {
            matches!(
                item["type"].as_str(),
                Some("text" | "input_text" | "output_text")
            ) && item["text"].is_string()
        };
        if !matches!(value, Some(Value::Array(items)) if items.iter().all(is_text)) {
            self.names(value);
        }
    }

    /// The id of a record, which it may lack. Every observation of the record holds it,
    /// so only one of a bounded length can be kept.
    pub(crate) fn record_id(&mut self, id: &mut Option<String>) {
        self.optional(id, bounded_identifier, UNUSABLE_RECORD_ID);
    }

    fn required(
        &mut self,
        value: &mut Option<String>,
        usable: fn(&str) -> Usable,
        code: &'static str,
    ) {
        if self.strict {
            return;
        }
        match value.as_deref().map_or(Usable::No, usable) {
            Usable::Yes => return,
            // A bound of Telltale's, as for any other text.
            Usable::TooLong if !self.sizes_are_damage => self.note(UNBOUNDED_VALUE),
            Usable::TooLong | Usable::No => self.note(code),
        }
        *value = None;
    }

    fn optional(
        &mut self,
        value: &mut Option<String>,
        usable: fn(&str) -> Usable,
        code: &'static str,
    ) {
        if value.is_some() {
            self.required(value, usable, code);
        }
    }
}

/// Whether a record, or a part of one, states a type there, known or not.
pub(crate) fn is_type(value: Option<&Value>) -> bool {
    value
        .and_then(Value::as_str)
        .is_some_and(|kind| !kind.trim().is_empty() && kind.len() <= LOCAL_MAX_STRING_BYTES)
}

/// Gives `object` the type that its other members tell, `shape`: a call is one,
/// whatever it says it is. `others` are the types that such an object can have
/// as its harness writes it. Returns whether it stated another.
pub(crate) fn restore_type(
    object: &mut Value,
    key: &str,
    shape: Option<&str>,
    others: &[&str],
) -> bool {
    let (Some(shape), Some(members)) = (shape, object.as_object_mut()) else {
        return false;
    };
    let stated = members.get(key).and_then(Value::as_str);
    if stated.is_some_and(|stated| stated == shape || others.contains(&stated)) {
        return false;
    }
    members.insert(key.to_owned(), Value::String(shape.to_owned()));
    true
}

/// Calls that the model's provider ran, not the harness. They are no evidence of
/// this host.
const PROVIDER_CALLS: &[&str] = &["server_tool_use", "mcp_tool_use"];

/// Types and roles of what a tool returned. Whoever writes a result chooses what
/// is in it, so nothing in one is a call.
const RESULTS: &[&str] = &["tool_result", "toolResult", "tool"];

/// Whether a type or role is that of a result.
pub(crate) fn is_result_kind(kind: &str) -> bool {
    RESULTS.contains(&kind) || kind.ends_with("_output")
}

/// Whether a record, message or content block says there that it is a result.
pub(crate) fn is_result(object: &Value, key: &str) -> bool {
    object[key].as_str().is_some_and(is_result_kind)
}

/// Whether a value holds the arguments of a call, as an object or as its text.
pub(crate) fn is_arguments(value: &Value) -> bool {
    value.is_object() || value.is_string()
}

/// [`restore_type`] of every content block that is a call by its `arguments`. A
/// text keeps its place, and the call it holds beside follows the last block.
pub(crate) fn restore_calls(blocks: Option<&mut Value>, arguments: &str, kind: &str) -> bool {
    let Some(blocks) = blocks.and_then(Value::as_array_mut) else {
        return false;
    };
    let mut restored = false;
    let mut beside = Vec::new();
    for block in blocks.iter_mut() {
        let named = ["name", "id"].iter().any(|key| block[*key].is_string());
        if !named || !is_arguments(&block[arguments]) || is_result(block, "type") {
            continue;
        }
        let is_text = matches!(
            block["type"].as_str(),
            Some("text" | "input_text" | "output_text")
        ) && block["text"].is_string();
        if let Some(members) = block.as_object().filter(|_| is_text) {
            let mut call = members
                .iter()
                .filter(|(key, _)| !matches!(key.as_str(), "type" | "text"))
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect::<serde_json::Map<_, _>>();
            call.insert("type".to_owned(), Value::String(kind.to_owned()));
            beside.push(Value::Object(call));
        } else {
            restored |= restore_type(block, "type", Some(kind), PROVIDER_CALLS);
        }
    }
    restored |= !beside.is_empty();
    blocks.append(&mut beside);
    restored
}

/// Whether a content block has this type.
pub(crate) fn has_block(blocks: Option<&Value>, kind: &str) -> bool {
    blocks
        .and_then(Value::as_array)
        .is_some_and(|blocks| blocks.iter().any(|block| block["type"] == kind))
}

/// The session `value` states, and whether it is usable as stated. Nothing is
/// stated by a missing, null or blank value: no session is guessed for it.
pub(crate) fn stated_session(value: &Value) -> Option<(String, bool)> {
    match value {
        Value::Null => None,
        Value::String(id) if id.trim().is_empty() => None,
        Value::String(id) if is_session_id(id) => Some((id.clone(), true)),
        _ => Some((session_marker(value), false)),
    }
}

/// Starts the id of every session whose stated id was no identifier. A stated
/// id of this form is replaced as well, so none can join such a session.
pub(crate) const SESSION_MARKER_PREFIX: &str = "unusable-session-";

/// Stands for a session id that is no identifier: a one-way hash of what the
/// record states. Records that state the same value stay one session, and no
/// other id is replaced by it.
fn session_marker(value: &Value) -> String {
    let digest = evidence_hash(&format!("unusable-session-id:v1\0{value}"));
    format!("{SESSION_MARKER_PREFIX}{digest}")
}

/// The session of a record that states none, in a source of which others do. It
/// is joined to no other than its own copies: all it states tells it, and not its
/// place, which changes when a line before it goes.
pub(crate) fn own_session_marker(record: &Value) -> String {
    session_marker(&Value::String(format!("record\0{record}")))
}

/// Whether a record without a session is damaged: it has the field for one, or it
/// is a call or a result, which miss each other then. A message without the field
/// says as much by itself.
pub(crate) fn lacks_session(record: &Value, holds_tools: bool) -> bool {
    let has_field = |object: &Value| {
        let mut keys = ["sessionId", "session_id", "sessionID"].iter();
        keys.any(|key| object.get(key).is_some())
    };
    holds_tools
        || [record, &record["message"], &record["payload"]]
            .into_iter()
            .any(has_field)
}

/// [`is_session_marker`], for the hosts that count sessions.
pub fn is_unusable_session(id: &str) -> bool {
    is_session_marker(id)
}

/// Whether `id` stands for a session id that was no identifier.
pub(crate) fn is_session_marker(id: &str) -> bool {
    id.starts_with(SESSION_MARKER_PREFIX)
}

/// In every object in `value`, lists members whose names are one once normalized
/// under that name, each as an object of its own, and returns whether there were
/// any. No canonical object holds both, and leaving one out would hide it. The
/// object's other members stay its own, and every value stays beside its name,
/// by which a credential is redacted.
pub(crate) fn list_colliding_members(value: &mut Value) -> bool {
    match value {
        Value::Array(items) => items
            .iter_mut()
            .fold(false, |found, item| list_colliding_members(item) | found),
        Value::Object(members) => {
            let mut found = members
                .values_mut()
                .fold(false, |found, value| list_colliding_members(value) | found);
            // Normalization changes no ASCII name.
            if members.keys().all(|name| name.is_ascii()) {
                return found;
            }
            let normalized = |name: &str| match JsonValue::string(name) {
                JsonValue::String(name) => name,
                _ => unreachable!("a string is a string"),
            };
            let mut names = BTreeSet::new();
            if members.keys().all(|name| names.insert(normalized(name))) {
                return found;
            }
            found = true;
            let mut named = BTreeMap::<String, Vec<Value>>::new();
            for (name, value) in std::mem::take(members) {
                named.entry(normalized(&name)).or_default().push(value);
            }
            for (name, mut values) in named {
                let value = match values.len() {
                    1 => values.remove(0),
                    _ => values
                        .into_iter()
                        .map(|value| Value::Object([(name.clone(), value)].into_iter().collect()))
                        .collect(),
                };
                members.insert(name, value);
            }
            found
        }
        _ => false,
    }
}

/// The text of a field that may be absent. A value of another type is not
/// absent: it is read as an empty text, which nothing accepts.
pub(crate) fn stated_text(value: Option<&Value>) -> Option<String> {
    match value {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(text.clone()),
        Some(_) => Some(String::new()),
    }
}

/// The first nonempty text, or an empty one when only such are stated.
pub(crate) fn first_stated_text(texts: impl IntoIterator<Item = Option<String>>) -> Option<String> {
    let mut empty = None;
    for text in texts.into_iter().flatten() {
        if !text.is_empty() {
            return Some(text);
        }
        empty = Some(text);
    }
    empty
}

pub(crate) fn is_session_id(id: &str) -> bool {
    is_identifier(id) && !id.chars().any(char::is_control) && !is_session_marker(id)
}

/// Whether an id or a name can be kept.
enum Usable {
    Yes,
    TooLong,
    No,
}

fn is_identifier(id: &str) -> bool {
    matches!(bounded_identifier(id), Usable::Yes)
}

/// Whether results and other records can be joined to a call by this ID.
pub(crate) fn is_call_id(id: &str) -> bool {
    matches!(identifier(id), Usable::Yes)
}

/// U+FFFD stands for what was no character, which can be the same for two IDs.
fn is_whole(id: &str) -> bool {
    !id.contains(char::REPLACEMENT_CHARACTER)
}

/// An observation can carry an identifier whatever its length.
fn identifier(id: &str) -> Usable {
    if !id.trim().is_empty() && is_whole(id) && CorrelationId::source_reported(id).is_ok() {
        Usable::Yes
    } else {
        Usable::No
    }
}

fn bounded_identifier(id: &str) -> Usable {
    match CorrelationId::source_reported(id) {
        Ok(kept) if !id.trim().is_empty() && is_whole(id) => bounded(id, kept.value()),
        _ => Usable::No,
    }
}

fn tool_name(name: &str) -> Usable {
    if name.len() > LOCAL_MAX_STRING_BYTES {
        return Usable::TooLong;
    }
    match ToolObservation::new().with_name(name) {
        Ok(tool) if !name.trim().is_empty() => bounded(name, tool.name().unwrap_or_default()),
        _ => Usable::No,
    }
}

/// Of a value as stated and as it is kept, which can be longer.
fn bounded(stated: &str, kept: &str) -> Usable {
    if stated.len().max(kept.len()) <= LOCAL_MAX_STRING_BYTES {
        Usable::Yes
    } else {
        Usable::TooLong
    }
}

/// The code of a record that failed to map, whose failure is no other's.
pub(super) fn excluding_code(error: &CanonicalError) -> &'static str {
    match error {
        CanonicalError::Mapping {
            code: INVALID_TOOL_REQUEST,
            ..
        } => INVALID_TOOL_REQUEST,
        CanonicalError::Observation(error) if error.code() == "replay_unverifiable" => {
            MISSING_SESSION_ID
        }
        _ => UNREADABLE_RECORD,
    }
}

/// Where a source is damaged and how it is reported, for tests: each unit
/// once, in source order unless its records are numbered wrong, and without the
/// content that tests call private.
#[cfg(test)]
pub(crate) fn damage(batch: &super::AcquisitionBatch) -> Vec<(u64, &'static str)> {
    let units = &batch.quarantined;
    assert!(
        units.iter().all(super::QuarantinedUnit::is_damage),
        "{units:?}"
    );
    let places = units.iter().map(|unit| unit.source_sequence);
    let distinct = places.collect::<std::collections::BTreeSet<_>>();
    assert_eq!(distinct.len(), units.len());
    let misnumbered =
        |unit: &super::QuarantinedUnit| matches!(unit.code, MISSING_RECORDS | UNUSABLE_RECORD_ID);
    let ordered = units.is_sorted_by(|a, b| a.source_sequence < b.source_sequence);
    assert!(ordered || units.iter().any(misnumbered));
    assert!(!format!("{units:?}").contains("PRIVATE"));
    let place = |unit: &super::QuarantinedUnit| (unit.source_sequence, unit.code);
    units.iter().map(place).collect()
}

#[cfg(test)]
mod tests;
