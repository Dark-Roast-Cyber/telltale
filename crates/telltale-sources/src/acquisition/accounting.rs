//! Native acquisition facts for the canonical runtime (Issue #51).
//! No cursor policy, baseline state, transcript retention, or exported event schema.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use serde_json::Value;
use telltale_schema::observation::{CorrelationId, LOCAL_MAX_STRING_BYTES};
use telltale_schema::record::RecordKind;

use super::{AcquisitionError, ActivityContributions};

/// Bounds metadata-only sessions too: these need not emit any observations.
pub const MAX_ATTESTED_SESSIONS: usize = 4096;

#[derive(Clone, Default, Eq, PartialEq)]
pub enum AttestedValue {
    #[default]
    Missing,
    Known(String),
    Ambiguous,
}

impl fmt::Debug for AttestedValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Missing => "Missing",
            Self::Known(_) => "Known([private])",
            Self::Ambiguous => "Ambiguous",
        })
    }
}

impl AttestedValue {
    pub fn known(&self) -> Option<&str> {
        match self {
            Self::Known(value) => Some(value),
            Self::Missing | Self::Ambiguous => None,
        }
    }

    fn observe(&mut self, value: &Value) -> Result<(), AcquisitionError> {
        let value = match value {
            Value::Null => return Ok(()),
            Value::String(value) => value,
            _ => return Err(AcquisitionError::InvalidAttestation),
        };
        if value.len() > LOCAL_MAX_STRING_BYTES || value.chars().any(char::is_control) {
            return Err(AcquisitionError::InvalidAttestation);
        }
        if value.trim().is_empty() {
            return Ok(());
        }
        match self {
            Self::Missing => *self = Self::Known(value.clone()),
            Self::Known(previous) if previous != value => *self = Self::Ambiguous,
            Self::Known(_) | Self::Ambiguous => {}
        }
        Ok(())
    }

    fn merge(&mut self, other: &Self) {
        match (&*self, other) {
            (_, Self::Missing) | (Self::Ambiguous, _) => {}
            (Self::Missing, _) => *self = other.clone(),
            (_, Self::Ambiguous) => *self = Self::Ambiguous,
            (Self::Known(left), Self::Known(right)) if left != right => *self = Self::Ambiguous,
            _ => {}
        }
    }
}

#[derive(Debug, Clone, Default, Eq, PartialEq)]
pub struct SessionMetadata {
    pub agent: AttestedValue,
    pub model: AttestedValue,
    pub provider: AttestedValue,
}

impl SessionMetadata {
    /// Field names and semantic envelope selection belong to the calling adapter.
    pub(crate) fn from_fields(
        value: &Value,
        agent: &[&str],
        model: &[&str],
        provider: &[&str],
    ) -> Result<Self, AcquisitionError> {
        let mut metadata = Self::default();
        for (field, keys) in [
            (&mut metadata.agent, agent),
            (&mut metadata.model, model),
            (&mut metadata.provider, provider),
        ] {
            for key in keys {
                if let Some(value) = value.get(key) {
                    field.observe(value)?;
                }
            }
        }
        Ok(metadata)
    }

    pub(crate) fn merge(&mut self, other: &Self) {
        self.agent.merge(&other.agent);
        self.model.merge(&other.model);
        self.provider.merge(&other.provider);
    }
}

/// Compare only adapter-selected ownership locations, before retaining a candidate.
pub(crate) fn session_identity<'a>(
    candidates: impl IntoIterator<Item = &'a Value>,
) -> Result<Option<String>, AcquisitionError> {
    let mut selected: Option<&str> = None;
    for value in candidates {
        if value.is_null() {
            continue;
        }
        let value = value.as_str().ok_or(AcquisitionError::InvalidAttestation)?;
        if value.is_empty() {
            continue;
        }
        if value.len() > LOCAL_MAX_STRING_BYTES
            || value.chars().any(char::is_control)
            || value.trim().is_empty()
        {
            return Err(AcquisitionError::InvalidAttestation);
        }
        if selected.is_some_and(|previous| previous != value) {
            return Err(AcquisitionError::ConflictingSessionOwnership);
        }
        selected = Some(value);
    }
    Ok(selected.map(str::to_owned))
}

/// Quarantine code of a unit whose session [`ambiguous_sessions`] names.
pub(super) const AMBIGUOUS_SESSION_IDENTITY: &str = "ambiguous_session_identity";

/// Of the session ids one source stores, those that cannot be reported as
/// their own session: a reported id is normalized, so ids that differ only in
/// normalization cannot be told apart downstream. In each such group the id
/// stored exactly as it is reported keeps the session, and no other spelling
/// can displace it. Without one, nothing shows which id is the real one, and
/// every id of the group is named. An id that cannot be reported is not judged
/// here; accounting refuses it.
pub(super) fn ambiguous_sessions<'a>(
    stored: impl IntoIterator<Item = Option<&'a str>>,
) -> BTreeSet<&'a str> {
    let mut groups = BTreeMap::<String, Vec<&str>>::new();
    for id in stored.into_iter().flatten().collect::<BTreeSet<_>>() {
        if let Ok(reported) = CorrelationId::source_reported(id) {
            groups
                .entry(reported.value().to_owned())
                .or_default()
                .push(id);
        }
    }
    groups
        .into_iter()
        .filter(|(_, ids)| ids.len() > 1)
        .flat_map(|(reported, ids)| ids.into_iter().filter(move |id| *id != reported))
        .collect()
}

/// Native-unit classification for accounting. Not a canonical observation count.
/// `tool_call` counts native units that request a tool, so a record holding
/// several calls counts once; `ToolUsage` and contributions name each call.
/// OpenCode session-message rows are classified once per call they hold.
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub struct RecordCounts {
    pub user_message: u64,
    pub assistant_message: u64,
    pub tool_call: u64,
    pub tool_result: u64,
    pub session_meta: u64,
    pub other: u64,
}

impl RecordCounts {
    fn increment(&mut self, kind: RecordKind) -> Result<(), AcquisitionError> {
        let count = match kind {
            RecordKind::UserMessage => &mut self.user_message,
            RecordKind::AssistantMessage => &mut self.assistant_message,
            RecordKind::ToolCall => &mut self.tool_call,
            RecordKind::ToolResult => &mut self.tool_result,
            RecordKind::SessionMeta => &mut self.session_meta,
            _ => &mut self.other,
        };
        *count = count
            .checked_add(1)
            .ok_or(AcquisitionError::AccountingOverflow)?;
        Ok(())
    }
}

#[derive(Clone, Default, Eq, PartialEq)]
pub struct NativeCounts {
    pub native_units: u64,
    pub record_counts: RecordCounts,
    /// Tool calls the counted units request, one per call: a unit holding
    /// several calls adds each, where `record_counts.tool_call` adds the unit
    /// once. Quarantined, replaced and unnamed calls are included, as their
    /// units are in `record_counts`.
    pub tool_calls: u64,
    pub contributions: ActivityContributions,
    pub tool_usage: BTreeMap<String, ToolUsage>,
}

/// Transient native call aggregate. Names remain private; no arguments or content.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct ToolUsage {
    pub count: u64,
    pub first_order: u64,
    pub first_timestamp: Option<(u64, String)>,
}

impl fmt::Debug for ToolUsage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ToolUsage([private])")
    }
}

impl fmt::Debug for NativeCounts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeCounts")
            .field("native_units", &self.native_units)
            .field("record_counts", &self.record_counts)
            .field("tool_calls", &self.tool_calls)
            .field("contributions", &self.contributions)
            .field("tool_usage_keys", &self.tool_usage.len())
            .finish()
    }
}

impl NativeCounts {
    fn add_unit(&mut self, kinds: &[RecordKind], tool_calls: u64) -> Result<(), AcquisitionError> {
        self.native_units = self
            .native_units
            .checked_add(1)
            .ok_or(AcquisitionError::AccountingOverflow)?;
        self.tool_calls = self
            .tool_calls
            .checked_add(tool_calls)
            .ok_or(AcquisitionError::AccountingOverflow)?;
        for &kind in kinds {
            self.record_counts.increment(kind)?;
        }
        Ok(())
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct SessionAccounting {
    pub session_id: CorrelationId,
    pub metadata: SessionMetadata,
    pub counts: NativeCounts,
}

impl fmt::Debug for SessionAccounting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionAccounting")
            .field("session_id", &"[private]")
            .field("metadata", &self.metadata)
            .field("counts", &self.counts)
            .finish()
    }
}

/// Coverage of the caller-owned source instance, not a session or source family.
/// This attests accounting coverage only, not observation visibility or progress.
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub enum AccountingCoverage {
    /// All B3A-countable native units from an exhaustive source read are included.
    /// File reads cover the acquired byte stream, not an atomic filesystem revision.
    CompleteSource,
    /// Whole-source coverage is not established; never eligible for replacement.
    /// A small or empty batch does not upgrade a partial read contract.
    #[default]
    PartialSource,
}

/// How this batch's tool requests met the source's tool table. Counts only:
/// no tool name, argument or path.
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub struct ToolTableCounts {
    /// Requests whose tool name has no table row and is not MCP-shaped.
    pub unclassified_tool_calls: u64,
    /// Declared requests whose row names an operand the call does not carry.
    pub tool_operand_drift: u64,
}

impl ToolTableCounts {
    pub(super) fn add(&mut self, other: Self) {
        self.unclassified_tool_calls = self
            .unclassified_tool_calls
            .saturating_add(other.unclassified_tool_calls);
        self.tool_operand_drift = self
            .tool_operand_drift
            .saturating_add(other.tool_operand_drift);
    }
}

/// Facts about this acquired batch only, never a cumulative session snapshot.
/// Counts outside canonical session scope remain explicitly unscoped.
#[derive(Debug, Clone, Default, Eq, PartialEq)]
pub struct SourceAccounting {
    pub coverage: AccountingCoverage,
    pub sessions: Vec<SessionAccounting>,
    /// What the sessions past [`MAX_ATTESTED_SESSIONS`] say of themselves. They
    /// have no counts of their own.
    pub more_sessions: Vec<(CorrelationId, SessionMetadata)>,
    pub unscoped: NativeCounts,
    pub tool_table: ToolTableCounts,
}

#[derive(Default)]
pub(crate) struct AccountingBuilder {
    // All insertion is SourceReported; no second, origin-less public session key.
    sessions: BTreeMap<String, SessionAccounting>,
    unscoped: NativeCounts,
    contribution_keys: usize,
    tool_usage_keys: usize,
    tool_order: u64,
    /// Whether sessions past [`MAX_ATTESTED_SESSIONS`] were left out. Their
    /// records are counted outside session scope, and evaluated like any other.
    sessions_left_out: bool,
    /// Their metadata, where they have any.
    more_sessions: BTreeMap<String, SessionMetadata>,
    /// Whether their metadata is only held once [`Self::describe`] names them.
    drops_more_metadata: bool,
}

impl AccountingBuilder {
    /// Of a source that can have as many sessions as a large one has records.
    pub(super) fn of_large_source() -> Self {
        Self {
            drops_more_metadata: true,
            ..Self::default()
        }
    }

    /// The outcome of a fact of a session that is not held.
    fn session_not_held(&self) -> Result<(), AcquisitionError> {
        if self.sessions_left_out {
            Ok(())
        } else {
            Err(AcquisitionError::InvalidAttestation)
        }
    }

    /// The checks `tool_usage` makes of a call's name and time, without
    /// counting it: a unit with replaced values takes no part in accounting
    /// but keeps the outcome of its labels.
    pub(super) fn check_tool_usage(
        &self,
        session: Option<&str>,
        kind: RecordKind,
        name: Option<&str>,
        timestamp: Option<&str>,
    ) -> Result<(), AcquisitionError> {
        let (true, Some(session), Some(name)) = (kind == RecordKind::ToolCall, session, name)
        else {
            return Ok(());
        };
        if name.len() > LOCAL_MAX_STRING_BYTES || name.chars().any(char::is_control) {
            return Err(AcquisitionError::InvalidContribution);
        }
        let Some(session) = self.sessions.get(session) else {
            return self.session_not_held();
        };
        let counts = &session.counts;
        let first_unset = counts
            .tool_usage
            .get(name)
            .is_none_or(|usage| usage.first_timestamp.is_none());
        if first_unset
            && let Some(timestamp) = timestamp
            && (timestamp.len() > LOCAL_MAX_STRING_BYTES || timestamp.chars().any(char::is_control))
        {
            return Err(AcquisitionError::InvalidContribution);
        }
        Ok(())
    }

    pub(super) fn tool_usage(
        &mut self,
        session: Option<&str>,
        kind: RecordKind,
        name: Option<&str>,
        timestamp: Option<&str>,
    ) -> Result<(), AcquisitionError> {
        if kind != RecordKind::ToolCall {
            return Ok(());
        }
        self.tool_order = self
            .tool_order
            .checked_add(1)
            .ok_or(AcquisitionError::AccountingOverflow)?;
        let Some(session) = session else {
            return Ok(());
        };
        let Some(name) = name else {
            return Ok(());
        };
        if name.len() > LOCAL_MAX_STRING_BYTES || name.chars().any(char::is_control) {
            return Err(AcquisitionError::InvalidContribution);
        }
        if !self.sessions.contains_key(session) {
            return self.session_not_held();
        }
        let counts = &mut self
            .sessions
            .get_mut(session)
            .ok_or(AcquisitionError::InvalidAttestation)?
            .counts;
        if !counts.tool_usage.contains_key(name) {
            if self.tool_usage_keys >= super::MAX_CONTRIBUTION_KEYS {
                return Err(AcquisitionError::ContributionCapacity);
            }
            self.tool_usage_keys += 1;
        }
        let usage = counts.tool_usage.entry(name.to_owned()).or_default();
        if usage.count == 0 {
            usage.first_order = self.tool_order;
        }
        usage.count = usage
            .count
            .checked_add(1)
            .ok_or(AcquisitionError::AccountingOverflow)?;
        if usage.first_timestamp.is_none()
            && let Some(timestamp) = timestamp
        {
            if timestamp.len() > LOCAL_MAX_STRING_BYTES || timestamp.chars().any(char::is_control) {
                return Err(AcquisitionError::InvalidContribution);
            }
            usage.first_timestamp = Some((self.tool_order, timestamp.to_owned()));
        }
        Ok(())
    }
    /// Counts one native unit of the given kinds, which requests
    /// `tool_calls` calls.
    pub(crate) fn record(
        &mut self,
        session: Option<&str>,
        metadata: &Result<SessionMetadata, AcquisitionError>,
        kinds: &[RecordKind],
        tool_calls: u64,
    ) -> Result<(), AcquisitionError> {
        let metadata = metadata.as_ref().map_err(|error| *error)?;
        let Some(session) = session else {
            return self.unscoped.add_unit(kinds, tool_calls);
        };
        if session.len() > LOCAL_MAX_STRING_BYTES {
            return Err(AcquisitionError::InvalidAttestation);
        }
        if !self.sessions.contains_key(session) {
            if self.sessions.len() >= MAX_ATTESTED_SESSIONS {
                self.sessions_left_out = true;
                if !self.drops_more_metadata && *metadata != SessionMetadata::default() {
                    let more = self.more_sessions.entry(session.to_owned());
                    more.or_default().merge(metadata);
                }
                return self.unscoped.add_unit(kinds, tool_calls);
            }
            let session_id = CorrelationId::source_reported(session)
                .map_err(|_| AcquisitionError::InvalidAttestation)?;
            self.sessions.insert(
                session.to_owned(),
                SessionAccounting {
                    session_id,
                    metadata: SessionMetadata::default(),
                    counts: NativeCounts::default(),
                },
            );
        }
        let entry = self
            .sessions
            .get_mut(session)
            .ok_or(AcquisitionError::InvalidAttestation)?;
        entry.metadata.merge(metadata);
        entry.counts.add_unit(kinds, tool_calls)
    }

    /// Holds what a record says of its session if that is past
    /// [`MAX_ATTESTED_SESSIONS`] and `evaluated`.
    pub(super) fn describe(
        &mut self,
        session: &str,
        metadata: &SessionMetadata,
        evaluated: impl FnOnce() -> bool,
    ) {
        if self.sessions_left_out
            && *metadata != SessionMetadata::default()
            && !self.sessions.contains_key(session)
            && evaluated()
        {
            let more = self.more_sessions.entry(session.to_owned());
            more.or_default().merge(metadata);
        }
    }

    pub(super) fn contribute<'a>(
        &mut self,
        session: Option<&str>,
        kind: RecordKind,
        name: Option<&str>,
        arguments: Option<&str>,
        content: impl IntoIterator<Item = &'a str>,
    ) -> Result<(), AcquisitionError> {
        if kind != RecordKind::ToolCall {
            return Ok(());
        }
        let counts = match session {
            Some(session) if !self.sessions.contains_key(session) => {
                return self.session_not_held();
            }
            Some(session) => {
                &mut self
                    .sessions
                    .get_mut(session)
                    .ok_or(AcquisitionError::InvalidAttestation)?
                    .counts
            }
            None => &mut self.unscoped,
        };
        counts
            .contributions
            .observe(name, arguments, content, &mut self.contribution_keys)
    }

    pub(super) fn finish(self, coverage: AccountingCoverage) -> SourceAccounting {
        SourceAccounting {
            coverage: if self.sessions_left_out {
                AccountingCoverage::PartialSource
            } else {
                coverage
            },
            sessions: self.sessions.into_values().collect(),
            more_sessions: self
                .more_sessions
                .into_iter()
                .filter_map(|(id, metadata)| {
                    Some((CorrelationId::source_reported(id).ok()?, metadata))
                })
                .collect(),
            unscoped: self.unscoped,
            tool_table: ToolTableCounts::default(),
        }
    }
}

#[cfg(test)]
mod tests;
