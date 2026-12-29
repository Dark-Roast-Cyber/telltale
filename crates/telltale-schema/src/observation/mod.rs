//! Canonical Observation v2 domain types and validation.
//!
//! An observation is the unit of evidence, mapped directly from source-native
//! facts; there is no flattened record type to convert to or from. Its rules:
//!
//! - Tool proposed, requested, started, completed and returned are separate
//!   observations; a missing later stage is unknown, not failure.
//! - Parsing a command, path or URL yields a parsed or derived fact, never
//!   observed process, file or network activity.
//! - Unsupported or unknown capability is never a clean, false or empty value.
//!   Omit what a source cannot see; never fill it with empty strings, fallback
//!   timestamps, path-derived sessions or placeholder IDs.
//! - `occurred_at` is source time or absent; `observed_at` is caller-supplied
//!   acceptance time. Neither substitutes for the other.
//!
//! Callers must not log these types. Nested types may retain `Debug`
//! implementations that expose local or sensitive values when logged directly.

pub mod argument_keys;
mod block_text;
mod body;
mod identity;
mod value;

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

pub(crate) use body::rewrite::{ContentRewriter, rewrite_content};
pub use body::{
    BrowserObservation, ContentPart, FileObservation, InferenceMetrics, InferenceObservation,
    McpObservation, MessageObservation, NetworkObservation, ObservationBody, OtherObservation,
    ProcessObservation, RuntimeObservation, SessionObservation, ToolDefinitionObservation,
    ToolKind, ToolObservation, ToolOperation,
};
pub use identity::{
    ASSIGNMENT_COMMITMENT_PREFIX, ASSIGNMENT_COMPARISON_DOMAIN, AssignmentStore, IdentityBasis,
    IdentityBasisKind, IdentityCoordinateKind, IdentityCoordinateValue, InMemoryAssignmentStore,
    KEYED_FINGERPRINT_PREFIX, KeyedFingerprint, OBSERVATION_ID_PREFIX, SEMANTIC_FINGERPRINT_PREFIX,
    SemanticComparison, SemanticReplayVerdict, canonical_identity_json, valid_observation_id,
};
pub use value::{
    ArgumentText, BoundedTarget, BoundedValue, JsonValue, LOCAL_MAX_ARRAY_ITEMS, LOCAL_MAX_DEPTH,
    LOCAL_MAX_ENTRIES, LOCAL_MAX_KEY_BYTES, LOCAL_MAX_OBJECT_MEMBERS, LOCAL_MAX_SEARCHABLE_BYTES,
    LOCAL_MAX_STRING_BYTES, LOCAL_MAX_TOTAL_BYTES, LOCAL_MAX_VALUE_BYTES, LocalEvidence,
    LocalReference, LocalValue, MESSAGE_MAX_TEXT_BYTES, MESSAGE_MAX_TOTAL_BYTES,
    SEMANTIC_MAX_TOTAL_BYTES, SemanticFacet, TOOL_MAX_BOUNDED_VALUES, TOOL_PATCH_MAX_TEXT_BYTES,
    TOOL_RESULT_MAX_TEXT_BYTES, shell_quoted_argv,
};

pub const OTHER_REGISTRY_VERSION: &str = "other-v1";
/// The semantic field listing the values a bounded tool conversion replaced.
pub(crate) const BOUNDED_VALUES_FIELD: &str = "tool.bounded_values";
/// The canonical retention floor for one source; see [`SourceScale`].
pub const MAX_CANONICAL_RETAINED_BYTES: usize = 8 * 1024 * 1024;
/// A per-source bound grows by its floor for each this many bytes read.
pub const SOURCE_SCALE_UNIT_BYTES: usize = 1024 * 1024;
/// The JSONL session source size at which per-source bounds stop growing. A
/// larger source keeps these bounds and fails only if it exceeds them or the
/// reader's own limits.
pub const MAX_SCALED_SOURCE_BYTES: usize = 64 * 1024 * 1024;

/// How far one source's bounds scale with the bytes read from it. Each bound
/// is its floor per MiB read: never below the floor, and at most 64 times it,
/// except for [`Self::apply_to_work`].
/// Sources without a whole-file read, such as OpenCode windows, use the floor.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SourceScale(usize);

impl SourceScale {
    /// Today's bounds, for every source of at most one MiB.
    pub const FLOOR: Self = Self(0);

    pub fn for_source_bytes(bytes: usize) -> Self {
        Self(bytes)
    }

    /// Whether more than `bytes` were read from the source, for a number below
    /// [`MAX_SCALED_SOURCE_BYTES`].
    #[doc(hidden)]
    pub fn is_over(self, bytes: usize) -> bool {
        self.0 > bytes
    }

    /// `floor` times the source's MiB, never below `floor`.
    pub fn apply(self, floor: usize) -> usize {
        let bytes = self
            .0
            .clamp(SOURCE_SCALE_UNIT_BYTES, MAX_SCALED_SOURCE_BYTES) as u128;
        usize::try_from(floor as u128 * bytes / SOURCE_SCALE_UNIT_BYTES as u128)
            .unwrap_or(usize::MAX)
    }

    /// [`Self::apply`] for the work a source may need, which takes time and no
    /// memory. From twice [`MAX_SCALED_SOURCE_BYTES`] on it goes on growing, by
    /// half as much per MiB, so that the last records of a larger source are
    /// evaluated like its first.
    pub fn apply_to_work(self, floor: usize) -> usize {
        let further = (floor / SOURCE_SCALE_UNIT_BYTES / 2).saturating_mul(self.0);
        self.apply(floor).max(further)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObservationId(String);
impl ObservationId {
    pub fn new(value: impl AsRef<str>) -> Result<Self, ObservationError> {
        if !identity::valid_observation_id(value.as_ref()) {
            return Err(ObservationError::new(ValidationCode::InvalidId));
        }
        Ok(Self(value.as_ref().to_owned()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The broad kind of activity an observation records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationFamily {
    /// A conversation message.
    Message,
    /// A model inference.
    Inference,
    /// A tool call or its result.
    Tool,
    /// A tool definition.
    ToolDefinition,
    /// MCP server inventory.
    Mcp,
    /// A process.
    Process,
    /// A file.
    File,
    /// A network connection.
    Network,
    /// Browser activity.
    Browser,
    /// The agent runtime.
    Runtime,
    /// A session.
    Session,
    /// Activity no other family describes.
    Other,
}

impl ObservationFamily {
    /// Every family, in declaration order.
    pub const ALL: [Self; 12] = [
        Self::Message,
        Self::Inference,
        Self::Tool,
        Self::ToolDefinition,
        Self::Mcp,
        Self::Process,
        Self::File,
        Self::Network,
        Self::Browser,
        Self::Runtime,
        Self::Session,
        Self::Other,
    ];

    /// The family's snake_case wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Message => "message",
            Self::Inference => "inference",
            Self::Tool => "tool",
            Self::ToolDefinition => "tool_definition",
            Self::Mcp => "mcp",
            Self::Process => "process",
            Self::File => "file",
            Self::Network => "network",
            Self::Browser => "browser",
            Self::Runtime => "runtime",
            Self::Session => "session",
            Self::Other => "other",
        }
    }
}

/// The point in an activity's life an observation records. Each stage
/// belongs to one [`ObservationFamily`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationStage {
    /// A message was seen.
    MessageObserved,
    /// An inference was requested.
    InferenceRequested,
    /// An inference started.
    InferenceStarted,
    /// An inference completed.
    InferenceCompleted,
    /// An inference failed.
    InferenceFailed,
    /// A model proposed a tool call.
    ToolProposed,
    /// A tool call was requested.
    ToolRequested,
    /// A tool call started running.
    ToolExecutionStarted,
    /// A tool call finished running.
    ToolExecutionCompleted,
    /// A tool result was returned to the model.
    ToolResultReturned,
    /// A tool definition changed.
    DefinitionChanged,
    /// MCP server inventory changed.
    McpInventoryChanged,
    /// A process was seen.
    ProcessObserved,
    /// A file was seen.
    FileObserved,
    /// A network connection was seen.
    NetworkObserved,
    /// Browser activity was seen.
    BrowserObserved,
    /// The runtime was seen.
    RuntimeObserved,
    /// The runtime changed.
    RuntimeChanged,
    /// A session opened.
    SessionOpened,
    /// A session changed.
    SessionUpdated,
    /// A session closed.
    SessionClosed,
    /// Other activity was seen.
    OtherObserved,
}

impl ObservationStage {
    /// The stage's snake_case wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MessageObserved => "observed",
            Self::InferenceRequested => "requested",
            Self::InferenceStarted => "started",
            Self::InferenceCompleted => "completed",
            Self::InferenceFailed => "failed",
            Self::ToolProposed => "proposed",
            Self::ToolRequested => "requested",
            Self::ToolExecutionStarted => "execution_started",
            Self::ToolExecutionCompleted => "execution_completed",
            Self::ToolResultReturned => "result_returned",
            Self::DefinitionChanged => "changed",
            Self::McpInventoryChanged => "inventory_changed",
            Self::ProcessObserved
            | Self::FileObserved
            | Self::NetworkObserved
            | Self::BrowserObserved
            | Self::OtherObserved => "observed",
            Self::RuntimeObserved => "observed",
            Self::RuntimeChanged => "changed",
            Self::SessionOpened => "opened",
            Self::SessionUpdated => "updated",
            Self::SessionClosed => "closed",
        }
    }

    pub(crate) fn is_compatible(self, family: ObservationFamily) -> bool {
        matches!(
            (family, self),
            (ObservationFamily::Message, Self::MessageObserved)
                | (
                    ObservationFamily::Inference,
                    Self::InferenceRequested
                        | Self::InferenceStarted
                        | Self::InferenceCompleted
                        | Self::InferenceFailed
                )
                | (
                    ObservationFamily::Tool,
                    Self::ToolProposed
                        | Self::ToolRequested
                        | Self::ToolExecutionStarted
                        | Self::ToolExecutionCompleted
                        | Self::ToolResultReturned
                )
                | (ObservationFamily::ToolDefinition, Self::DefinitionChanged)
                | (ObservationFamily::Mcp, Self::McpInventoryChanged)
                | (ObservationFamily::Process, Self::ProcessObserved)
                | (ObservationFamily::File, Self::FileObserved)
                | (ObservationFamily::Network, Self::NetworkObserved)
                | (ObservationFamily::Browser, Self::BrowserObserved)
                | (
                    ObservationFamily::Runtime,
                    Self::RuntimeObserved | Self::RuntimeChanged
                )
                | (
                    ObservationFamily::Session,
                    Self::SessionOpened | Self::SessionUpdated | Self::SessionClosed
                )
                | (ObservationFamily::Other, Self::OtherObserved)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageRole {
    System,
    Developer,
    User,
    Assistant,
    Tool,
    Other,
}
impl MessageRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Developer => "developer",
            Self::User => "user",
            Self::Assistant => "assistant",
            Self::Tool => "tool",
            Self::Other => "other",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentPartKind {
    Text,
    ImageReference,
    ToolUse,
    ToolResult,
    Other,
}
impl ContentPartKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::ImageReference => "image_reference",
            Self::ToolUse => "tool_use",
            Self::ToolResult => "tool_result",
            Self::Other => "other",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolStatus {
    Succeeded,
    Failed,
    Cancelled,
    Denied,
    Unknown,
}
impl ToolStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Denied => "denied",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionLifecycle {
    Opened,
    Updated,
    Closed,
}
impl SessionLifecycle {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Opened => "opened",
            Self::Updated => "updated",
            Self::Closed => "closed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IngestionMode {
    SessionStore,
    Harness,
    Gateway,
    Browser,
    OsContext,
    Import,
    Other,
}
impl IngestionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SessionStore => "session_store",
            Self::Harness => "harness",
            Self::Gateway => "gateway",
            Self::Browser => "browser",
            Self::OsContext => "os_context",
            Self::Import => "import",
            Self::Other => "other",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fidelity {
    FullNative,
    PartialStructured,
    FlattenedLossy,
    DerivedOnly,
    Unknown,
}
impl Fidelity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FullNative => "full_native",
            Self::PartialStructured => "partial_structured",
            Self::FlattenedLossy => "flattened_lossy",
            Self::DerivedOnly => "derived_only",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityAvailability {
    Supported,
    Unsupported,
    Unknown,
}
impl CapabilityAvailability {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Supported => "supported",
            Self::Unsupported => "unsupported",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityId {
    ToolCall,
    ToolExecution,
    UserContext,
}
impl CapabilityId {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ToolCall => "tool_call",
            Self::ToolExecution => "tool_execution",
            Self::UserContext => "user_context",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FactProvenance {
    Reported,
    Parsed,
    Derived,
    Inferred,
    Observed,
}
impl FactProvenance {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reported => "reported",
            Self::Parsed => "parsed",
            Self::Derived => "derived",
            Self::Inferred => "inferred",
            Self::Observed => "observed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sensitivity {
    Normal,
    Sensitive,
    Secret,
    ReferenceOnly,
    Prohibited,
}
impl Sensitivity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Sensitive => "sensitive",
            Self::Secret => "secret",
            Self::ReferenceOnly => "reference_only",
            Self::Prohibited => "prohibited",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorrelationOrigin {
    SourceReported,
    TelltaleOriginated,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorrelationId {
    value: String,
    origin: CorrelationOrigin,
}
impl CorrelationId {
    pub fn new(
        value: impl AsRef<str>,
        origin: CorrelationOrigin,
    ) -> Result<Self, ObservationError> {
        Ok(Self {
            value: value::opaque_text(value.as_ref(), ValidationCode::PathDerivedId)?,
            origin,
        })
    }
    pub fn value(&self) -> &str {
        &self.value
    }
    pub fn source_reported(value: impl AsRef<str>) -> Result<Self, ObservationError> {
        Self::new(value, CorrelationOrigin::SourceReported)
    }
    pub fn origin(&self) -> CorrelationOrigin {
        self.origin
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CorrelationIds {
    turn_id: Option<CorrelationId>,
    request_id: Option<CorrelationId>,
    response_id: Option<CorrelationId>,
    call_id: Option<CorrelationId>,
    trace_id: Option<CorrelationId>,
    span_id: Option<CorrelationId>,
    delegation_id: Option<CorrelationId>,
    parent_observation_id: Option<CorrelationId>,
    process_instance_id: Option<CorrelationId>,
}
macro_rules! correlation_setters {
    ($(($field:ident, $method:ident)),+ $(,)?) => { $(
        pub fn $method(mut self, value: CorrelationId) -> Self { self.$field = Some(value); self }
    )+ };
}
impl CorrelationIds {
    pub fn new() -> Self {
        Self::default()
    }
    correlation_setters!(
        (turn_id, with_turn_id),
        (request_id, with_request_id),
        (response_id, with_response_id),
        (call_id, with_call_id),
        (trace_id, with_trace_id),
        (span_id, with_span_id),
        (delegation_id, with_delegation_id),
        (parent_observation_id, with_parent_observation_id),
        (process_instance_id, with_process_instance_id)
    );
    pub fn call_id(&self) -> Option<&CorrelationId> {
        self.call_id.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionedReference {
    id: String,
    version: String,
}
impl VersionedReference {
    pub fn new(id: impl AsRef<str>, version: impl AsRef<str>) -> Result<Self, ObservationError> {
        Ok(Self {
            id: value::opaque_text(id.as_ref(), ValidationCode::InvalidReference)?,
            version: value::non_empty(version.as_ref(), ValidationCode::InvalidReference)?,
        })
    }
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn version(&self) -> &str {
        &self.version
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceTimestamp(String);
impl SourceTimestamp {
    pub fn new(value: impl AsRef<str>) -> Result<Self, ObservationError> {
        validate_time(value.as_ref(), ValidationCode::InvalidTime).map(Self)
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedAt(String);
impl ObservedAt {
    pub fn new(value: impl AsRef<str>) -> Result<Self, ObservationError> {
        validate_time(value.as_ref(), ValidationCode::InvalidTime).map(Self)
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn validate_time(value: &str, code: ValidationCode) -> Result<String, ObservationError> {
    let value = value::non_empty(value, code)?;
    OffsetDateTime::parse(&value, &Rfc3339)
        .map_err(|_| ObservationError::new(ValidationCode::InvalidTime))?;
    Ok(value)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceProvenance {
    ingestion_mode: IngestionMode,
    adapter_type: String,
    adapter_id: String,
    adapter_version: Option<String>,
    native_id: Option<String>,
    source_sequence: Option<u64>,
    offset: Option<String>,
    identity_source_sequence: Option<(String, u64)>,
    identity_offset: Option<(String, String)>,
    source_path_hash: Option<String>,
    profile_refs: Vec<VersionedReference>,
    normalization_refs: Vec<LocalReference>,
    producer_identity_key_ref: Option<LocalReference>,
    fidelity: Fidelity,
}
impl SourceProvenance {
    pub fn new(
        ingestion_mode: IngestionMode,
        adapter_type: impl AsRef<str>,
        adapter_id: impl AsRef<str>,
        fidelity: Fidelity,
    ) -> Result<Self, ObservationError> {
        Ok(Self {
            ingestion_mode,
            adapter_type: value::non_empty(adapter_type.as_ref(), ValidationCode::InvalidSource)?,
            adapter_id: value::non_empty(adapter_id.as_ref(), ValidationCode::InvalidSource)?,
            adapter_version: None,
            native_id: None,
            source_sequence: None,
            offset: None,
            identity_source_sequence: None,
            identity_offset: None,
            source_path_hash: None,
            profile_refs: Vec::new(),
            normalization_refs: Vec::new(),
            producer_identity_key_ref: None,
            fidelity,
        })
    }
    pub fn with_adapter_version(
        mut self,
        value: impl AsRef<str>,
    ) -> Result<Self, ObservationError> {
        self.adapter_version = Some(value::non_empty(
            value.as_ref(),
            ValidationCode::InvalidSource,
        )?);
        Ok(self)
    }
    pub fn with_native_id(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.native_id = Some(value::opaque_text(
            value.as_ref(),
            ValidationCode::PathDerivedId,
        )?);
        Ok(self)
    }
    pub fn with_source_sequence(mut self, value: u64) -> Self {
        self.source_sequence = Some(value);
        self.identity_source_sequence = None;
        self
    }
    pub fn with_identity_source_sequence(
        mut self,
        namespace: impl AsRef<str>,
        ordinal: u64,
    ) -> Result<Self, ObservationError> {
        let namespace = value::opaque_text(namespace.as_ref(), ValidationCode::PathDerivedId)?;
        self.source_sequence = Some(ordinal);
        self.identity_source_sequence = Some((namespace, ordinal));
        Ok(self)
    }
    /// The identity of [`Self::with_identity_source_sequence`] alone, for a source
    /// whose own sequence of a record can change.
    #[doc(hidden)]
    pub fn with_identity_position(
        self,
        namespace: impl AsRef<str>,
        position: u64,
    ) -> Result<Self, ObservationError> {
        let source_sequence = self.source_sequence;
        Ok(Self {
            source_sequence,
            ..self.with_identity_source_sequence(namespace, position)?
        })
    }
    pub fn with_offset(mut self, value: impl AsRef<str>) -> Result<Self, ObservationError> {
        self.offset = Some(value::opaque_text(
            value.as_ref(),
            ValidationCode::PathDerivedId,
        )?);
        self.identity_offset = None;
        Ok(self)
    }
    pub fn with_identity_offset(
        mut self,
        namespace: impl AsRef<str>,
        value: impl AsRef<str>,
    ) -> Result<Self, ObservationError> {
        let namespace = value::opaque_text(namespace.as_ref(), ValidationCode::PathDerivedId)?;
        let value = value::opaque_text(value.as_ref(), ValidationCode::PathDerivedId)?;
        self.offset = Some(value.clone());
        self.identity_offset = Some((namespace, value));
        Ok(self)
    }
    pub fn with_source_path_hash(
        mut self,
        value: impl AsRef<str>,
    ) -> Result<Self, ObservationError> {
        self.source_path_hash = Some(value::non_empty(
            value.as_ref(),
            ValidationCode::InvalidSource,
        )?);
        Ok(self)
    }
    pub fn with_profile_ref(mut self, value: VersionedReference) -> Self {
        self.profile_refs.push(value);
        self
    }
    pub fn with_normalization_ref(mut self, value: LocalReference) -> Self {
        self.normalization_refs.push(value);
        self
    }
    pub fn with_producer_identity_key_ref(
        mut self,
        value: LocalReference,
    ) -> Result<Self, ObservationError> {
        if value.retention_class() != "identity_key" {
            return Err(ObservationError::new(ValidationCode::InvalidSource));
        }
        self.producer_identity_key_ref = Some(value);
        Ok(self)
    }
    pub fn ingestion_mode(&self) -> IngestionMode {
        self.ingestion_mode
    }
    pub fn adapter_type(&self) -> &str {
        &self.adapter_type
    }
    pub fn adapter_id(&self) -> &str {
        &self.adapter_id
    }
    pub fn adapter_version(&self) -> Option<&str> {
        self.adapter_version.as_deref()
    }
    pub fn native_id(&self) -> Option<&str> {
        self.native_id.as_deref()
    }
    pub fn source_sequence(&self) -> Option<u64> {
        self.source_sequence
    }
    pub fn offset(&self) -> Option<&str> {
        self.offset.as_deref()
    }
    pub fn fidelity(&self) -> Fidelity {
        self.fidelity
    }
    pub fn profile_refs(&self) -> &[VersionedReference] {
        &self.profile_refs
    }
    pub fn normalization_refs(&self) -> &[LocalReference] {
        &self.normalization_refs
    }
    pub fn producer_identity_key_ref(&self) -> Option<&LocalReference> {
        self.producer_identity_key_ref.as_ref()
    }
    pub fn source_path_hash(&self) -> Option<&str> {
        self.source_path_hash.as_deref()
    }
    pub(crate) fn selected_coordinate(
        &self,
    ) -> Option<(
        identity::IdentityCoordinateKind,
        identity::IdentityCoordinateValue,
    )> {
        self.native_id
            .as_ref()
            .map(|v| {
                (
                    identity::IdentityCoordinateKind::NativeId,
                    identity::IdentityCoordinateValue::NativeId(v.clone()),
                )
            })
            .or_else(|| {
                self.identity_source_sequence
                    .as_ref()
                    .map(|(namespace, ordinal)| {
                        (
                            identity::IdentityCoordinateKind::SourceSequence,
                            identity::IdentityCoordinateValue::SourceSequence {
                                namespace: namespace.clone(),
                                ordinal: *ordinal,
                            },
                        )
                    })
            })
            .or_else(|| {
                self.identity_offset.as_ref().map(|(namespace, value)| {
                    (
                        identity::IdentityCoordinateKind::Offset,
                        identity::IdentityCoordinateValue::Offset {
                            namespace: namespace.clone(),
                            value: value.clone(),
                        },
                    )
                })
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityContext {
    profile_ref: Option<VersionedReference>,
    overrides: BTreeMap<CapabilityId, CapabilityAvailability>,
}
impl CapabilityContext {
    pub fn new() -> Self {
        Self {
            profile_ref: None,
            overrides: BTreeMap::new(),
        }
    }
    pub fn with_profile_ref(mut self, value: VersionedReference) -> Self {
        self.profile_ref = Some(value);
        self
    }
    pub fn with_override(
        mut self,
        capability: CapabilityId,
        availability: CapabilityAvailability,
    ) -> Self {
        self.overrides.insert(capability, availability);
        self
    }
    pub fn resolve(&self, capability: CapabilityId) -> CapabilityAvailability {
        self.overrides
            .get(&capability)
            .copied()
            .unwrap_or(CapabilityAvailability::Unknown)
    }
    pub fn overrides(&self) -> &BTreeMap<CapabilityId, CapabilityAvailability> {
        &self.overrides
    }
}
impl Default for CapabilityContext {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct FactMetadata {
    provenance: FactProvenance,
    fidelity_override: Option<Fidelity>,
    sensitivity: Sensitivity,
    keyed_fingerprints: Vec<KeyedFingerprint>,
}
impl FactMetadata {
    pub fn reported() -> Result<Self, ObservationError> {
        Self::new(FactProvenance::Reported, Sensitivity::Normal)
    }

    pub fn parsed() -> Result<Self, ObservationError> {
        Self::new(FactProvenance::Parsed, Sensitivity::Normal)
    }

    pub fn new(
        provenance: FactProvenance,
        sensitivity: Sensitivity,
    ) -> Result<Self, ObservationError> {
        if sensitivity == Sensitivity::Prohibited {
            return Err(ObservationError::new(ValidationCode::ProhibitedSensitivity));
        }
        Ok(Self {
            provenance,
            fidelity_override: None,
            sensitivity,
            keyed_fingerprints: Vec::new(),
        })
    }
    pub fn with_fidelity_override(mut self, fidelity: Fidelity) -> Self {
        self.fidelity_override = Some(fidelity);
        self
    }
    pub fn with_keyed_fingerprint(
        mut self,
        value: KeyedFingerprint,
    ) -> Result<Self, ObservationError> {
        if self.sensitivity == Sensitivity::Normal {
            return Err(ObservationError::new(
                ValidationCode::FingerprintSensitivity,
            ));
        }
        self.keyed_fingerprints.push(value);
        Ok(self)
    }
    pub fn provenance(&self) -> FactProvenance {
        self.provenance
    }
    pub fn fidelity_override(&self) -> Option<Fidelity> {
        self.fidelity_override
    }
    pub fn sensitivity(&self) -> Sensitivity {
        self.sensitivity
    }
    pub fn keyed_fingerprints(&self) -> &[KeyedFingerprint] {
        &self.keyed_fingerprints
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct AssignmentRecord {
    domain: String,
    replay_key: String,
    child_ordinal: u32,
    observation_id: String,
    comparison_key_ref: String,
    comparison_domain: String,
    commitment: String,
}
impl fmt::Debug for AssignmentRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AssignmentRecord { .. }")
    }
}
impl AssignmentRecord {
    pub fn new(
        domain: impl AsRef<str>,
        replay_key: impl AsRef<str>,
        child_ordinal: u32,
        observation_id: impl AsRef<str>,
        comparison_key_ref: impl AsRef<str>,
        commitment: impl AsRef<str>,
    ) -> Result<Self, ObservationError> {
        if !identity::valid_observation_id(observation_id.as_ref())
            || !identity::valid_assignment_commitment(commitment.as_ref())
        {
            return Err(ObservationError::new(ValidationCode::InvalidAssignment));
        }
        let domain = value::non_empty(domain.as_ref(), ValidationCode::InvalidAssignment)?;
        let replay_key =
            value::opaque_text(replay_key.as_ref(), ValidationCode::InvalidAssignment)?;
        let comparison_key_ref = value::opaque_text(
            comparison_key_ref.as_ref(),
            ValidationCode::InvalidAssignment,
        )?;
        Ok(Self {
            domain,
            replay_key,
            child_ordinal,
            observation_id: observation_id.as_ref().to_owned(),
            comparison_key_ref,
            comparison_domain: identity::ASSIGNMENT_COMPARISON_DOMAIN.to_owned(),
            commitment: commitment.as_ref().to_owned(),
        })
    }
    pub fn domain(&self) -> &str {
        &self.domain
    }
    pub fn replay_key(&self) -> &str {
        &self.replay_key
    }
    pub fn child_ordinal(&self) -> u32 {
        self.child_ordinal
    }
    pub fn observation_id(&self) -> &str {
        &self.observation_id
    }
    pub fn comparison_key_ref(&self) -> &str {
        &self.comparison_key_ref
    }
    pub fn comparison_domain(&self) -> &str {
        &self.comparison_domain
    }
    pub fn commitment(&self) -> &str {
        &self.commitment
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct AssignmentClaimMaterial {
    adapter_type: String,
    adapter_id: String,
    domain: String,
    child_ordinal: u32,
    fingerprint_key_epoch_ref: String,
    commitment: String,
}

impl fmt::Debug for AssignmentClaimMaterial {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AssignmentClaimMaterial { .. }")
    }
}

impl AssignmentClaimMaterial {
    pub fn adapter_type(&self) -> &str {
        &self.adapter_type
    }

    pub fn adapter_id(&self) -> &str {
        &self.adapter_id
    }

    pub fn domain(&self) -> &str {
        &self.domain
    }

    pub fn child_ordinal(&self) -> u32 {
        self.child_ordinal
    }

    pub fn fingerprint_key_epoch_ref(&self) -> &str {
        &self.fingerprint_key_epoch_ref
    }

    pub fn commitment(&self) -> &str {
        &self.commitment
    }
}

/// Why a canonical observation failed validation. Codes are closed and
/// carry no source content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationCode {
    /// An identifier is empty or malformed.
    InvalidId,
    /// The stage does not belong to the observation's family.
    InvalidStage,
    /// A timestamp is not valid.
    InvalidTime,
    /// The source descriptor is not valid.
    InvalidSource,
    /// The family body is not valid.
    InvalidBody,
    /// A field the family requires is missing.
    FamilyMinimum,
    /// Metadata does not cover exactly the values it describes.
    MetadataCoverage,
    /// Value metadata is not valid.
    InvalidMetadata,
    /// A semantic facet is not valid.
    InvalidFacet,
    /// A correlation ID is not valid.
    InvalidCorrelation,
    /// An identifier looks derived from a filesystem path.
    PathDerivedId,
    /// A value exceeds a canonical bound; see
    /// [`ObservationError::bound_dimension`].
    UnboundedValue,
    /// A number is not finite.
    NonFiniteNumber,
    /// A JSON object repeats a key.
    DuplicateObjectKey,
    /// A local value key is too long or not registered.
    InvalidLocalKey,
    /// A local reference is not valid.
    InvalidReference,
    /// A local reference would be exported.
    ExportableReference,
    /// A raw reference is attached to a value of normal sensitivity.
    ReferenceSensitivity,
    /// A value of prohibited sensitivity is present.
    ProhibitedSensitivity,
    /// A keyed fingerprint is attached to a value of normal sensitivity.
    FingerprintSensitivity,
    /// A keyed fingerprint is not valid.
    InvalidFingerprint,
    /// The identity basis does not match the source coordinate.
    InvalidIdentityBasis,
    /// An `other` classification is not allowed for its kind.
    UnsupportedOther,
    /// An identity commitment cannot be verified without a key.
    ReplayUnverifiable,
    /// A replayed observation ID has a different commitment.
    ReplayCollision,
    /// An observation ID assignment is not valid.
    InvalidAssignment,
}
impl ValidationCode {
    /// The code's snake_case name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidId => "invalid_id",
            Self::InvalidStage => "invalid_stage",
            Self::InvalidTime => "invalid_time",
            Self::InvalidSource => "invalid_source",
            Self::InvalidBody => "invalid_body",
            Self::FamilyMinimum => "family_minimum",
            Self::MetadataCoverage => "metadata_coverage",
            Self::InvalidMetadata => "invalid_metadata",
            Self::InvalidFacet => "invalid_facet",
            Self::InvalidCorrelation => "invalid_correlation",
            Self::PathDerivedId => "path_derived_id",
            Self::UnboundedValue => "unbounded_value",
            Self::NonFiniteNumber => "non_finite_number",
            Self::DuplicateObjectKey => "duplicate_object_key",
            Self::InvalidLocalKey => "invalid_local_key",
            Self::InvalidReference => "invalid_reference",
            Self::ExportableReference => "exportable_reference",
            Self::ReferenceSensitivity => "reference_sensitivity",
            Self::ProhibitedSensitivity => "prohibited_sensitivity",
            Self::FingerprintSensitivity => "fingerprint_sensitivity",
            Self::InvalidFingerprint => "invalid_fingerprint",
            Self::InvalidIdentityBasis => "invalid_identity_basis",
            Self::UnsupportedOther => "unsupported_other",
            Self::ReplayUnverifiable => "replay_unverifiable",
            Self::ReplayCollision => "replay_collision",
            Self::InvalidAssignment => "invalid_assignment",
        }
    }
}

/// The violated canonical JSON limit, never a measured size or source location.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundDimension {
    /// A string's byte length.
    StringBytes,
    /// A value's encoded byte length.
    EncodedBytes,
    /// Nesting depth.
    Depth,
    /// Items in one array.
    ArrayItems,
    /// Members in one object.
    ObjectMembers,
    /// An object key's byte length.
    KeyBytes,
}

impl BoundDimension {
    /// The dimension's snake_case name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StringBytes => "string_bytes",
            Self::EncodedBytes => "encoded_bytes",
            Self::Depth => "depth",
            Self::ArrayItems => "array_items",
            Self::ObjectMembers => "object_members",
            Self::KeyBytes => "key_bytes",
        }
    }
}

/// Closed semantic categories; arbitrary source keys and facet names are excluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonicalFieldCategory {
    /// `message.content`.
    MessageContent,
    /// `message.content_parts`.
    MessageContentParts,
    /// `tool.name`.
    ToolName,
    /// `tool.arguments`.
    ToolArguments,
    /// `tool.result`.
    ToolResult,
    /// The `command.text` facet.
    CommandText,
    /// The `resource.path` facet.
    ResourcePath,
    /// Any other semantic field.
    SemanticField,
    /// Any other semantic facet.
    SemanticFacet,
}

impl CanonicalFieldCategory {
    fn semantic_field(path: &str) -> Self {
        match path {
            "message.content" => Self::MessageContent,
            "message.content_parts" => Self::MessageContentParts,
            "tool.name" => Self::ToolName,
            "tool.arguments" => Self::ToolArguments,
            "tool.result" => Self::ToolResult,
            _ => Self::SemanticField,
        }
    }

    fn facet(name: &str) -> Self {
        match name {
            "command.text" => Self::CommandText,
            "resource.path" => Self::ResourcePath,
            _ => Self::SemanticFacet,
        }
    }
}

/// Which category of field exceeded which bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanonicalBoundContext {
    /// The field category.
    pub category: CanonicalFieldCategory,
    /// The violated bound.
    pub dimension: BoundDimension,
}

/// A canonical observation validation failure: a closed code, plus the
/// violated bound when the code is [`ValidationCode::UnboundedValue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservationError {
    code: ValidationCode,
    bound_dimension: Option<BoundDimension>,
    bound_category: Option<CanonicalFieldCategory>,
    tool_value_room: Option<usize>,
}
impl ObservationError {
    pub(crate) fn new(code: ValidationCode) -> Self {
        Self {
            code,
            bound_dimension: None,
            bound_category: None,
            tool_value_room: None,
        }
    }
    /// An error with `code` and no bound.
    pub fn from_validation_code(code: ValidationCode) -> Self {
        Self::new(code)
    }
    pub(crate) fn bound(dimension: BoundDimension) -> Self {
        Self {
            bound_dimension: Some(dimension),
            ..Self::new(ValidationCode::UnboundedValue)
        }
    }
    /// The violated bound, for a bound failure.
    pub fn bound_dimension(&self) -> Option<BoundDimension> {
        self.bound_dimension
    }
    /// For a tool observation whose fields and facets are over the aggregate
    /// bound together: the encoded bytes that everything but the arguments and
    /// the result leaves for those two.
    pub fn tool_value_room(&self) -> Option<usize> {
        self.tool_value_room
    }
    /// The violated bound and its field category, when both are known.
    pub fn bound_context(&self) -> Option<CanonicalBoundContext> {
        Some(CanonicalBoundContext {
            category: self.bound_category?,
            dimension: self.bound_dimension?,
        })
    }
    /// Attribute an existing bound failure without changing non-bound errors.
    pub fn with_bound_category(mut self, category: CanonicalFieldCategory) -> Self {
        if self.bound_dimension.is_some() {
            self.bound_category = Some(category);
        }
        self
    }
    /// The code's snake_case name.
    pub fn code(&self) -> &'static str {
        self.code.as_str()
    }
    /// The closed validation code.
    pub fn validation_code(&self) -> ValidationCode {
        self.code
    }
}
impl fmt::Display for ObservationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "canonical observation rejected ({})",
            self.code.as_str()
        )
    }
}
impl std::error::Error for ObservationError {}

#[derive(Clone)]
pub struct CanonicalObservationV2 {
    retained_bytes: usize,
    observation_id: ObservationId,
    body: ObservationBody,
    stage: ObservationStage,
    occurred_at: Option<SourceTimestamp>,
    observed_at: ObservedAt,
    sequence: Option<u64>,
    session_id: Option<CorrelationId>,
    workflow_id: Option<CorrelationId>,
    correlation: CorrelationIds,
    source: SourceProvenance,
    capability_context: Option<CapabilityContext>,
    facets: BTreeMap<String, SemanticFacet>,
    fact_metadata: BTreeMap<String, FactMetadata>,
    local: Option<LocalEvidence>,
    identity_basis: IdentityBasis,
    semantic_comparison: SemanticComparison,
}

impl fmt::Debug for CanonicalObservationV2 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CanonicalObservationV2")
            .field("observation_id", &self.observation_id)
            .field("kind", &self.kind())
            .field("stage", &self.stage)
            .field("occurred_at", &self.occurred_at)
            .field("observed_at", &self.observed_at)
            .field("source", &self.source)
            .field("body", &"<redacted>")
            .field("facets", &"<redacted>")
            .field("fact_metadata", &"<redacted>")
            .field("local", &"<redacted>")
            .finish()
    }
}

#[derive(Clone)]
pub struct ObservationBuilder {
    body: ObservationBody,
    stage: ObservationStage,
    occurred_at: Option<SourceTimestamp>,
    observed_at: ObservedAt,
    sequence: Option<u64>,
    session_id: Option<CorrelationId>,
    workflow_id: Option<CorrelationId>,
    correlation: CorrelationIds,
    source: SourceProvenance,
    capability_context: Option<CapabilityContext>,
    facets: BTreeMap<String, SemanticFacet>,
    fact_metadata: BTreeMap<String, FactMetadata>,
    local: Option<LocalEvidence>,
    identity_basis: Option<IdentityBasis>,
    child_ordinal: u32,
}
impl ObservationBuilder {
    pub fn occurred_at(mut self, value: SourceTimestamp) -> Self {
        self.occurred_at = Some(value);
        self
    }
    pub fn sequence(mut self, value: u64) -> Self {
        self.sequence = Some(value);
        self
    }
    pub fn child_ordinal(mut self, value: u32) -> Self {
        self.child_ordinal = value;
        self
    }
    pub fn session_id(mut self, value: CorrelationId) -> Self {
        self.session_id = Some(value);
        self
    }
    pub fn workflow_id(mut self, value: CorrelationId) -> Self {
        self.workflow_id = Some(value);
        self
    }
    pub fn correlation(mut self, value: CorrelationIds) -> Self {
        self.correlation = value;
        self
    }
    pub fn capability_context(mut self, value: CapabilityContext) -> Self {
        self.capability_context = Some(value);
        self
    }
    pub fn facet(
        mut self,
        name: impl AsRef<str>,
        value: SemanticFacet,
    ) -> Result<Self, ObservationError> {
        let name = value::nfc(name.as_ref());
        validate_facet_name(&name)?;
        self.facets.insert(name, value);
        Ok(self)
    }
    pub fn fact_metadata(mut self, path: impl AsRef<str>, value: FactMetadata) -> Self {
        self.fact_metadata.insert(value::nfc(path.as_ref()), value);
        self
    }
    pub fn local(mut self, value: LocalEvidence) -> Self {
        self.local = Some(value);
        self
    }
    pub fn identity_basis(mut self, value: IdentityBasis) -> Self {
        self.identity_basis = Some(value);
        self
    }
    pub fn assignment_commitment(&self, key: &[u8]) -> Result<String, ObservationError> {
        if key.is_empty() {
            return Err(ObservationError::new(ValidationCode::ReplayUnverifiable));
        }
        let mut canonical = self.clone();
        canonical.canonicalize_json()?;
        canonical.validate_shape()?;
        identity::assignment_commitment(
            canonical.body.kind(),
            canonical.stage,
            &canonical.body,
            &canonical.facets,
            &canonical.fact_metadata,
            canonical.local.as_ref(),
            key,
        )
    }
    pub fn prepare_assignment_claim(
        &self,
        comparison_key: &[u8],
    ) -> Result<AssignmentClaimMaterial, ObservationError> {
        if comparison_key.is_empty() {
            return Err(ObservationError::new(ValidationCode::ReplayUnverifiable));
        }
        let mut canonical = self.clone();
        canonical.canonicalize_json()?;
        canonical.validate_shape()?;
        if canonical.identity_basis.is_some() || canonical.source.selected_coordinate().is_some() {
            return Err(ObservationError::new(ValidationCode::InvalidIdentityBasis));
        }
        let fingerprint_state = validate_fingerprints(
            &canonical.body,
            &canonical.facets,
            &canonical.fact_metadata,
            canonical.local.as_ref(),
            &canonical.source,
            FingerprintPolicy::StableCoordinate,
        )?;
        let commitment = identity::assignment_commitment(
            canonical.body.kind(),
            canonical.stage,
            &canonical.body,
            &canonical.facets,
            &canonical.fact_metadata,
            canonical.local.as_ref(),
            comparison_key,
        )?;
        Ok(AssignmentClaimMaterial {
            adapter_type: canonical.source.adapter_type().to_owned(),
            adapter_id: canonical.source.adapter_id().to_owned(),
            domain: format!(
                "{}:{}",
                canonical.source.adapter_type(),
                canonical.source.adapter_id()
            ),
            child_ordinal: canonical.child_ordinal,
            fingerprint_key_epoch_ref: fingerprint_state.epoch,
            commitment,
        })
    }
    pub fn build(self) -> Result<CanonicalObservationV2, ObservationError> {
        self.build_with_store(None)
    }
    pub fn build_with_assignments(
        self,
        store: &impl AssignmentStore,
    ) -> Result<CanonicalObservationV2, ObservationError> {
        self.build_with_store(Some(store))
    }

    fn build_with_store(
        self,
        store: Option<&dyn AssignmentStore>,
    ) -> Result<CanonicalObservationV2, ObservationError> {
        let mut builder = self;
        // The replacement list is Telltale's own record, never a source fact,
        // so its metadata is fixed here rather than by each adapter.
        if let ObservationBody::Tool(tool) = &builder.body
            && !tool.bounded_values().is_empty()
            && !builder.fact_metadata.contains_key(BOUNDED_VALUES_FIELD)
        {
            builder.fact_metadata.insert(
                BOUNDED_VALUES_FIELD.to_owned(),
                FactMetadata::new(FactProvenance::Derived, Sensitivity::Normal)?,
            );
        }
        builder.canonicalize_json()?;
        builder.build_with_store_canonical(store)
    }

    fn build_with_store_canonical(
        self,
        store: Option<&dyn AssignmentStore>,
    ) -> Result<CanonicalObservationV2, ObservationError> {
        let semantic_bytes = self.validate_shape()?;
        let family = self.body.kind();
        let coordinate = self.source.selected_coordinate();
        let fingerprint_policy = match &self.identity_basis {
            Some(IdentityBasis::PersistedAssignment {
                fingerprint_key_epoch_ref,
                ..
            }) => FingerprintPolicy::PersistedAssignment {
                allow_unkeyed: fingerprint_key_epoch_ref == "unavailable",
            },
            _ => FingerprintPolicy::StableCoordinate,
        };
        let fingerprint_state = validate_fingerprints(
            &self.body,
            &self.facets,
            &self.fact_metadata,
            self.local.as_ref(),
            &self.source,
            fingerprint_policy,
        )?;
        let semantic_comparison = if fingerprint_state.comparable {
            SemanticComparison::comparable(
                identity::semantic_fingerprint(
                    family,
                    self.stage,
                    &self.body,
                    &self.facets,
                    self.local.as_ref(),
                    &self.fact_metadata,
                )?,
                fingerprint_state.epoch.clone(),
            )
        } else {
            SemanticComparison::Unavailable
        };
        let expected_domain = format!(
            "{}:{}",
            self.source.adapter_type(),
            self.source.adapter_id()
        );
        let (observation_id, basis) = match (coordinate, self.identity_basis) {
            (
                Some((coordinate_kind, coordinate_value)),
                Some(IdentityBasis::StableSourceCoordinate {
                    domain,
                    coordinate_kind: basis_kind,
                    coordinate_value: basis_value,
                    child_ordinal,
                }),
            ) => {
                if domain != expected_domain
                    || basis_kind != coordinate_kind
                    || basis_value != coordinate_value
                    || child_ordinal != self.child_ordinal
                {
                    return Err(ObservationError::new(ValidationCode::InvalidIdentityBasis));
                }
                let id =
                    identity::derive_stable_id(&self.source, family, self.stage, child_ordinal)?;
                (
                    id,
                    IdentityBasis::StableSourceCoordinate {
                        domain,
                        coordinate_kind,
                        coordinate_value,
                        child_ordinal,
                    },
                )
            }
            (Some((coordinate_kind, coordinate_value)), None) => {
                let id = identity::derive_stable_id(
                    &self.source,
                    family,
                    self.stage,
                    self.child_ordinal,
                )?;
                (
                    id,
                    IdentityBasis::stable(
                        expected_domain,
                        coordinate_kind,
                        coordinate_value,
                        self.child_ordinal,
                    )?,
                )
            }
            (Some(_), Some(IdentityBasis::PersistedAssignment { .. })) => {
                return Err(ObservationError::new(ValidationCode::InvalidIdentityBasis));
            }
            (
                None,
                Some(IdentityBasis::PersistedAssignment {
                    domain,
                    replay_key,
                    assignment_ref,
                    child_ordinal,
                    fingerprint_key_epoch_ref,
                }),
            ) => {
                if domain != expected_domain
                    || child_ordinal != self.child_ordinal
                    || fingerprint_key_epoch_ref != fingerprint_state.epoch
                {
                    return Err(ObservationError::new(ValidationCode::InvalidIdentityBasis));
                }
                let store = store
                    .ok_or_else(|| ObservationError::new(ValidationCode::ReplayUnverifiable))?;
                let record = store
                    .lookup(assignment_ref.handle())?
                    .ok_or_else(|| ObservationError::new(ValidationCode::ReplayUnverifiable))?;
                if record.domain != expected_domain
                    || record.replay_key != replay_key
                    || record.child_ordinal != child_ordinal
                {
                    return Err(ObservationError::new(ValidationCode::ReplayUnverifiable));
                }
                if record.comparison_domain != identity::ASSIGNMENT_COMPARISON_DOMAIN {
                    return Err(ObservationError::new(ValidationCode::ReplayUnverifiable));
                }
                let key = store
                    .comparison_key(&record.comparison_key_ref)?
                    .ok_or_else(|| ObservationError::new(ValidationCode::ReplayUnverifiable))?;
                let commitment = identity::assignment_commitment(
                    family,
                    self.stage,
                    &self.body,
                    &self.facets,
                    &self.fact_metadata,
                    self.local.as_ref(),
                    &key,
                )?;
                if commitment != record.commitment {
                    return Err(ObservationError::new(ValidationCode::ReplayCollision));
                }
                if !identity::valid_observation_id(&record.observation_id) {
                    return Err(ObservationError::new(ValidationCode::InvalidAssignment));
                }
                (
                    record.observation_id,
                    IdentityBasis::PersistedAssignment {
                        domain,
                        replay_key,
                        assignment_ref,
                        child_ordinal,
                        fingerprint_key_epoch_ref,
                    },
                )
            }
            (None, Some(IdentityBasis::StableSourceCoordinate { .. })) | (None, None) => {
                return Err(ObservationError::new(ValidationCode::ReplayUnverifiable));
            }
        };
        let retained_bytes =
            CanonicalObservationV2::retained_size(semantic_bytes, self.local.as_ref())?;
        Ok(CanonicalObservationV2 {
            retained_bytes,
            observation_id: ObservationId::new(observation_id)?,
            body: self.body,
            stage: self.stage,
            occurred_at: self.occurred_at,
            observed_at: self.observed_at,
            sequence: self.sequence,
            session_id: self.session_id,
            workflow_id: self.workflow_id,
            correlation: self.correlation,
            source: self.source,
            capability_context: self.capability_context,
            facets: self.facets,
            fact_metadata: self.fact_metadata,
            local: self.local,
            identity_basis: basis,
            semantic_comparison,
        })
    }

    fn validate_shape(&self) -> Result<usize, ObservationError> {
        let family = self.body.kind();
        if !self.stage.is_compatible(family) {
            return Err(ObservationError::new(ValidationCode::InvalidStage));
        }
        let semantic_bytes = validate_semantic_json_bounds(&self.body, &self.facets)?;
        self.body.validate_minimum(self.stage)?;
        if matches!(
            family,
            ObservationFamily::Process | ObservationFamily::File | ObservationFamily::Network
        ) && !has_observed_activity(&self.body, &self.fact_metadata)
        {
            return Err(ObservationError::new(ValidationCode::FamilyMinimum));
        }
        if family == ObservationFamily::Session && self.session_id.is_none() {
            return Err(ObservationError::new(ValidationCode::FamilyMinimum));
        }
        validate_metadata_coverage(&self.body, &self.facets, &self.fact_metadata)?;
        if matches!(
            self.source.fidelity,
            Fidelity::FlattenedLossy | Fidelity::DerivedOnly
        ) && self
            .fact_metadata
            .values()
            .any(|item| item.fidelity_override() == Some(Fidelity::FullNative))
        {
            return Err(ObservationError::new(ValidationCode::InvalidMetadata));
        }
        if let Some(local) = &self.local {
            local.validate_bounds()?;
        }
        if let Some(id) = &self.session_id {
            validate_correlation_id(id)?;
        }
        if let Some(id) = &self.workflow_id {
            validate_correlation_id(id)?;
        }
        validate_correlation_ids(&self.correlation)?;
        Ok(semantic_bytes)
    }

    fn canonicalize_json(&mut self) -> Result<(), ObservationError> {
        self.body = self.body.clone().canonicalize()?;
        self.facets = self
            .facets
            .clone()
            .into_iter()
            .map(|(name, facet)| Ok((name, facet.canonicalize()?)))
            .collect::<Result<BTreeMap<_, _>, ObservationError>>()?;
        Ok(())
    }
}

impl CanonicalObservationV2 {
    /// Nonallocating canonical semantic/local size, cached at construction.
    pub fn retained_byte_len(&self) -> usize {
        self.retained_bytes
    }

    /// [`Self::retained_byte_len`] without the ends kept of a long result
    /// ([`ToolObservation::with_result_ends_of`]): what counts toward the bound of a
    /// source. The ends are no longer than the text they are of, and cost no other
    /// call its room.
    pub fn bounded_byte_len(&self) -> usize {
        match &self.body {
            ObservationBody::Tool(tool) => self.retained_bytes - tool.result_ends_bytes(),
            _ => self.retained_bytes,
        }
    }

    #[doc(hidden)]
    pub fn holds_result_ends(&self) -> bool {
        self.bounded_byte_len() < self.retained_bytes
    }

    /// This call as it is without the ends of its long result.
    #[doc(hidden)]
    pub fn drop_result_ends(&mut self) {
        self.retained_bytes = self.bounded_byte_len();
        if let ObservationBody::Tool(tool) = &mut self.body {
            tool.drop_result_ends();
        }
    }

    fn retained_size(
        semantic_bytes: usize,
        local: Option<&LocalEvidence>,
    ) -> Result<usize, ObservationError> {
        let mut total = semantic_bytes;
        if let Some(local) = local {
            if let Some(reference) = local.raw_ref() {
                total = total
                    .checked_add(reference.handle().len() + reference.retention_class().len())
                    .ok_or_else(|| ObservationError::bound(BoundDimension::EncodedBytes))?;
            }
            for (key, value) in local.structured_values() {
                total = total
                    .checked_add(
                        value.value().encoded_byte_len()?
                            + key.len()
                            + value.searchable().map_or(0, str::len),
                    )
                    .ok_or_else(|| ObservationError::bound(BoundDimension::EncodedBytes))?;
                if let Some(reference) = value.raw_ref() {
                    total = total
                        .checked_add(reference.handle().len() + reference.retention_class().len())
                        .ok_or_else(|| ObservationError::bound(BoundDimension::EncodedBytes))?;
                }
                if let Some(fingerprint) = value.keyed_fingerprint() {
                    total = total
                        .checked_add(
                            fingerprint.location().len()
                                + fingerprint.key_epoch_ref().len()
                                + fingerprint.algorithm().len()
                                + fingerprint.digest().len(),
                        )
                        .ok_or_else(|| ObservationError::bound(BoundDimension::EncodedBytes))?;
                }
            }
        }
        Ok(total)
    }

    pub fn new(
        body: ObservationBody,
        stage: ObservationStage,
        observed_at: ObservedAt,
        source: SourceProvenance,
    ) -> Result<Self, ObservationError> {
        Self::builder(body, stage, observed_at, source).build()
    }
    pub fn builder(
        body: ObservationBody,
        stage: ObservationStage,
        observed_at: ObservedAt,
        source: SourceProvenance,
    ) -> ObservationBuilder {
        ObservationBuilder {
            body,
            stage,
            occurred_at: None,
            observed_at,
            sequence: None,
            session_id: None,
            workflow_id: None,
            correlation: CorrelationIds::new(),
            source,
            capability_context: None,
            facets: BTreeMap::new(),
            fact_metadata: BTreeMap::new(),
            local: None,
            identity_basis: None,
            child_ordinal: 0,
        }
    }
    pub fn observation_id(&self) -> &str {
        self.observation_id.as_str()
    }
    pub fn kind(&self) -> ObservationFamily {
        self.body.kind()
    }
    pub fn stage(&self) -> ObservationStage {
        self.stage
    }
    pub fn occurred_at(&self) -> Option<&SourceTimestamp> {
        self.occurred_at.as_ref()
    }
    pub fn observed_at(&self) -> &ObservedAt {
        &self.observed_at
    }
    pub fn sequence(&self) -> Option<u64> {
        self.sequence
    }
    pub fn session_id(&self) -> Option<&CorrelationId> {
        self.session_id.as_ref()
    }
    pub fn workflow_id(&self) -> Option<&CorrelationId> {
        self.workflow_id.as_ref()
    }
    pub fn correlation(&self) -> &CorrelationIds {
        &self.correlation
    }
    pub fn source(&self) -> &SourceProvenance {
        &self.source
    }
    pub fn capability_context(&self) -> Option<&CapabilityContext> {
        self.capability_context.as_ref()
    }
    pub fn body(&self) -> &ObservationBody {
        &self.body
    }
    pub fn facets(&self) -> &BTreeMap<String, SemanticFacet> {
        &self.facets
    }
    pub fn fact_metadata(&self) -> &BTreeMap<String, FactMetadata> {
        &self.fact_metadata
    }
    pub fn local(&self) -> Option<&LocalEvidence> {
        self.local.as_ref()
    }
    pub fn identity_basis(&self) -> &IdentityBasis {
        &self.identity_basis
    }
    pub fn semantic_comparison(&self) -> &SemanticComparison {
        &self.semantic_comparison
    }
    pub fn validate(&self) -> Result<(), ObservationError> {
        let policy = match &self.identity_basis {
            IdentityBasis::PersistedAssignment {
                fingerprint_key_epoch_ref,
                ..
            } => FingerprintPolicy::PersistedAssignment {
                allow_unkeyed: fingerprint_key_epoch_ref == "unavailable",
            },
            IdentityBasis::StableSourceCoordinate { .. } => FingerprintPolicy::StableCoordinate,
        };
        Self::builder_from(self).validate_shape().and_then(|_| {
            validate_fingerprints(
                &self.body,
                &self.facets,
                &self.fact_metadata,
                self.local.as_ref(),
                &self.source,
                policy,
            )
            .map(|_| ())
        })
    }
    fn builder_from(value: &Self) -> ObservationBuilder {
        ObservationBuilder {
            body: value.body.clone(),
            stage: value.stage,
            occurred_at: value.occurred_at.clone(),
            observed_at: value.observed_at.clone(),
            sequence: value.sequence,
            session_id: value.session_id.clone(),
            workflow_id: value.workflow_id.clone(),
            correlation: value.correlation.clone(),
            source: value.source.clone(),
            capability_context: value.capability_context.clone(),
            facets: value.facets.clone(),
            fact_metadata: value.fact_metadata.clone(),
            local: value.local.clone(),
            identity_basis: Some(value.identity_basis.clone()),
            child_ordinal: value.identity_basis.child_ordinal(),
        }
    }
}

fn has_observed_activity(
    body: &ObservationBody,
    metadata: &BTreeMap<String, FactMetadata>,
) -> bool {
    let activity_paths = match body {
        ObservationBody::Process(body) => [
            (body.operation().is_some(), "process.operation"),
            (body.state().is_some(), "process.state"),
        ],
        ObservationBody::File(body) => [
            (body.operation().is_some(), "file.operation"),
            (body.state().is_some(), "file.state"),
        ],
        ObservationBody::Network(body) => [
            (body.operation().is_some(), "network.operation"),
            (body.state().is_some(), "network.state"),
        ],
        _ => return false,
    };
    activity_paths.iter().any(|(populated, path)| {
        *populated
            && metadata
                .get(*path)
                .is_some_and(|item| item.provenance() == FactProvenance::Observed)
    })
}

fn validate_metadata_coverage(
    body: &ObservationBody,
    facets: &BTreeMap<String, SemanticFacet>,
    metadata: &BTreeMap<String, FactMetadata>,
) -> Result<(), ObservationError> {
    let mut expected: BTreeMap<String, ()> = body
        .semantic_fields()
        .into_iter()
        .map(|(path, _)| (path, ()))
        .collect();
    for path in facets.keys() {
        validate_facet_name(path)?;
        expected.insert(path.clone(), ());
    }
    if expected.len() != metadata.len() || expected.keys().ne(metadata.keys()) {
        return Err(ObservationError::new(ValidationCode::MetadataCoverage));
    }
    for (path, item) in metadata {
        if item.sensitivity() == Sensitivity::Prohibited
            || (item.sensitivity() == Sensitivity::Normal && !item.keyed_fingerprints().is_empty())
        {
            return Err(ObservationError::new(ValidationCode::InvalidMetadata));
        }
        if path.starts_with("native.") || path.is_empty() {
            return Err(ObservationError::new(ValidationCode::InvalidMetadata));
        }
        if path == BOUNDED_VALUES_FIELD
            && (item.provenance() != FactProvenance::Derived
                || item.sensitivity() != Sensitivity::Normal
                || item.fidelity_override().is_some())
        {
            return Err(ObservationError::new(ValidationCode::InvalidMetadata));
        }
    }
    Ok(())
}

/// Checks every field and facet bound and the observation aggregate, and
/// returns the semantic bytes retained, counting every stored copy.
fn validate_semantic_json_bounds(
    body: &ObservationBody,
    facets: &BTreeMap<String, SemanticFacet>,
) -> Result<usize, ObservationError> {
    let mut total = 0usize;
    let mut retained = 0usize;
    let mut sizes = Vec::new();
    for (path, value) in body.semantic_fields() {
        // The text of arguments held as a value adds no content.
        let mut repeated_text = false;
        let bytes = (|| match (body, path.as_str(), &value) {
            (ObservationBody::Message(_), "message.content", JsonValue::String(text)) => {
                value::bounded_message_text_bytes(text)
            }
            (ObservationBody::Tool(_), "tool.result", value) => {
                value::bounded_tool_result_bytes(value)
            }
            (ObservationBody::Tool(tool), "tool.arguments", value) => {
                // A replaced declared text field is `null`, not a string.
                if tool
                    .bounded_values()
                    .iter()
                    .any(|entry| entry.target() == BoundedTarget::Arguments)
                {
                    value::bounded_tool_arguments_bytes(&tool.argument_text().lenient(), value)
                } else {
                    value::bounded_tool_arguments_bytes(tool.argument_text(), value)
                }
            }
            (ObservationBody::Tool(tool), "tool.searchable_arguments", JsonValue::String(text))
                if text.len() > LOCAL_MAX_STRING_BYTES && value::is_arguments_text(tool, text) =>
            {
                repeated_text = true;
                value::bounded_tool_text_bytes(text)
            }
            (ObservationBody::Message(message), "message.content_parts", _) => {
                if message.content_parts().len() > LOCAL_MAX_ARRAY_ITEMS {
                    return Err(ObservationError::bound(BoundDimension::ArrayItems));
                }
                let mut bytes = 2;
                let mut structured_bytes = 2;
                for (index, part) in message.content_parts().iter().enumerate() {
                    let part_bytes = part.bounded_json_bytes()? + usize::from(index != 0);
                    if !matches!(
                        (part.kind(), part.value()),
                        (ContentPartKind::Text, JsonValue::String(_))
                    ) {
                        structured_bytes += part_bytes;
                    }
                    bytes += part_bytes;
                }
                if structured_bytes > LOCAL_MAX_VALUE_BYTES {
                    return Err(ObservationError::bound(BoundDimension::EncodedBytes));
                }
                Ok(bytes)
            }
            _ => bounded_semantic_value_bytes(&value),
        })()
        .map_err(|error| {
            error.with_bound_category(CanonicalFieldCategory::semantic_field(&path))
        })?;
        let _ = bytes;
        let encoded = value.encoded_byte_len()?;
        if repeated_text {
            retained = retained.saturating_add(encoded);
            continue;
        }
        sizes.push((CanonicalFieldCategory::semantic_field(&path), encoded));
    }
    // What a call keeps of arguments replaced whole is no field of its own, but
    // it is content the observation holds.
    if let ObservationBody::Tool(tool) = body
        && let Some(operands) = tool.operands()
    {
        let category = CanonicalFieldCategory::ToolArguments;
        value::bounded_tool_arguments_bytes(&tool.argument_text().lenient(), operands)
            .map_err(|error| error.with_bound_category(category))?;
        sizes.push((category, operands.encoded_byte_len()?));
    }
    // The same holds of the text kept of a result replaced whole.
    if let ObservationBody::Tool(tool) = body
        && let Some(text) = tool.result_text()
    {
        let category = CanonicalFieldCategory::ToolResult;
        value::bounded_tool_result_bytes(text)
            .map_err(|error| error.with_bound_category(category))?;
        sizes.push((category, text.encoded_byte_len()?));
    }
    for (name, facet) in facets {
        // A command that is an authored-text argument keeps that budget here,
        // so detection sees the whole command it was parsed from.
        let category = CanonicalFieldCategory::facet(name);
        let command = match (category, body) {
            (CanonicalFieldCategory::CommandText, ObservationBody::Tool(tool)) => {
                tool.arguments_or_operands().and_then(|arguments| {
                    value::authored_command(tool.argument_text(), arguments, facet.value())
                })
            }
            _ => None,
        };
        let quoted_argv = |text: &str| {
            text.len() > LOCAL_MAX_STRING_BYTES
                && category == CanonicalFieldCategory::CommandText
                && matches!(body, ObservationBody::Tool(tool)
                    if tool.arguments_or_operands().is_some_and(|arguments| value::is_quoted_argv(arguments, text)))
        };
        let bytes = match (&command, facet.value()) {
            (Some(_), JsonValue::String(text)) => value::bounded_tool_text_bytes(text),
            (None, JsonValue::String(text)) if quoted_argv(text) => {
                value::bounded_tool_text_bytes(text)
            }
            _ => bounded_semantic_value_bytes(facet.value()),
        }
        .map_err(|error| error.with_bound_category(category))?;
        let _ = bytes;
        let encoded = facet.value().encoded_byte_len()?;
        // A command facet that repeats that argument exactly adds no content,
        // so the observation's aggregate counts it once. Retained bytes still
        // count both copies.
        let repeated = matches!(
            (&command, facet.value()),
            (Some(command), JsonValue::String(text)) if command.as_ref() == text.as_str()
        );
        sizes.push((category, if repeated { 0 } else { encoded }));
        retained = retained
            .checked_add(if repeated { encoded } else { 0 })
            .ok_or_else(|| ObservationError::bound(BoundDimension::EncodedBytes))?;
    }
    let limit = match body {
        ObservationBody::Message(_) => MESSAGE_MAX_TOTAL_BYTES,
        _ => SEMANTIC_MAX_TOTAL_BYTES,
    };
    for (category, bytes) in &sizes {
        total = add_semantic_bytes(total, *bytes, limit).map_err(|error| {
            let mut error = error.with_bound_category(*category);
            if matches!(body, ObservationBody::Tool(_)) {
                let rest = sizes
                    .iter()
                    .filter(|(category, _)| {
                        !matches!(
                            category,
                            CanonicalFieldCategory::ToolArguments
                                | CanonicalFieldCategory::ToolResult
                        )
                    })
                    .fold(0usize, |rest, (_, bytes)| rest.saturating_add(*bytes));
                error.tool_value_room = Some(limit.saturating_sub(rest));
            }
            error
        })?;
    }
    total
        .checked_add(retained)
        .ok_or_else(|| ObservationError::bound(BoundDimension::EncodedBytes))
}

fn bounded_semantic_value_bytes(value: &JsonValue) -> Result<usize, ObservationError> {
    let bytes = value::bounded_json_bytes(value, 1)?;
    if bytes > LOCAL_MAX_VALUE_BYTES {
        return Err(ObservationError::bound(BoundDimension::EncodedBytes));
    }
    Ok(bytes)
}

fn add_semantic_bytes(total: usize, bytes: usize, limit: usize) -> Result<usize, ObservationError> {
    let total = total
        .checked_add(bytes)
        .filter(|total| *total <= limit)
        .ok_or_else(|| ObservationError::bound(BoundDimension::EncodedBytes))?;
    Ok(total)
}

fn validate_facet_name(name: &str) -> Result<(), ObservationError> {
    let Some((namespace, suffix)) = name.split_once('.') else {
        return Err(ObservationError::new(ValidationCode::InvalidFacet));
    };
    if !matches!(
        namespace,
        "session"
            | "message"
            | "tool"
            | "command"
            | "resource"
            | "network"
            | "process"
            | "inference"
            | "mcp"
            | "runtime"
            | "browser"
    ) || suffix.is_empty()
        || suffix.split('.').any(|part| {
            part.is_empty()
                || !part
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        })
    {
        return Err(ObservationError::new(ValidationCode::InvalidFacet));
    }
    Ok(())
}

fn validate_correlation_id(value: &CorrelationId) -> Result<(), ObservationError> {
    if value.value.is_empty() {
        Err(ObservationError::new(ValidationCode::InvalidCorrelation))
    } else {
        Ok(())
    }
}
fn validate_correlation_ids(value: &CorrelationIds) -> Result<(), ObservationError> {
    for item in [
        &value.turn_id,
        &value.request_id,
        &value.response_id,
        &value.call_id,
        &value.trace_id,
        &value.span_id,
        &value.delegation_id,
        &value.parent_observation_id,
        &value.process_instance_id,
    ]
    .into_iter()
    .flatten()
    {
        validate_correlation_id(item)?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum FingerprintPolicy {
    StableCoordinate,
    PersistedAssignment { allow_unkeyed: bool },
}

struct FingerprintState {
    epoch: String,
    comparable: bool,
}

fn validate_fingerprints(
    body: &ObservationBody,
    facets: &BTreeMap<String, SemanticFacet>,
    metadata: &BTreeMap<String, FactMetadata>,
    local: Option<&LocalEvidence>,
    source: &SourceProvenance,
    policy: FingerprintPolicy,
) -> Result<FingerprintState, ObservationError> {
    let allow_missing = match policy {
        FingerprintPolicy::StableCoordinate => true,
        FingerprintPolicy::PersistedAssignment { allow_unkeyed } => allow_unkeyed,
    };
    let mut epochs = Vec::new();
    let mut comparable = true;
    for (path, value) in body.semantic_fields() {
        let item = metadata
            .get(&path)
            .ok_or_else(|| ObservationError::new(ValidationCode::MetadataCoverage))?;
        let (value_epochs, value_comparable) =
            validate_value_fingerprints(&value, path.as_str(), item, allow_missing)?;
        epochs.extend(value_epochs);
        comparable &= value_comparable;
    }
    for (path, facet) in facets {
        let item = metadata
            .get(path)
            .ok_or_else(|| ObservationError::new(ValidationCode::MetadataCoverage))?;
        let (value_epochs, value_comparable) =
            validate_value_fingerprints(facet.value(), path, item, allow_missing)?;
        epochs.extend(value_epochs);
        comparable &= value_comparable;
    }
    if let Some(local) = local {
        for (key, value) in local.structured_values() {
            if value.sensitivity() == Sensitivity::Normal && value.keyed_fingerprint().is_some() {
                return Err(ObservationError::new(
                    ValidationCode::FingerprintSensitivity,
                ));
            }
            if value.sensitivity() != Sensitivity::Normal {
                if let Some(fingerprint) = value.keyed_fingerprint() {
                    if fingerprint.location() != format!("local.{key}") {
                        return Err(ObservationError::new(ValidationCode::InvalidFingerprint));
                    }
                    epochs.push(fingerprint.key_epoch_ref().to_owned());
                } else if !allow_missing {
                    return Err(ObservationError::new(ValidationCode::ReplayUnverifiable));
                } else {
                    comparable = false;
                }
            }
        }
    }
    if source.producer_identity_key_ref.is_none() && !epochs.is_empty() {
        return Err(ObservationError::new(ValidationCode::InvalidFingerprint));
    }
    epochs.sort();
    epochs.dedup();
    if epochs.len() > 1 {
        return Err(ObservationError::new(ValidationCode::InvalidFingerprint));
    }
    let epoch = epochs
        .into_iter()
        .next()
        .unwrap_or_else(|| "none".to_owned());
    let assignment_unkeyed = matches!(
        policy,
        FingerprintPolicy::PersistedAssignment {
            allow_unkeyed: true
        }
    );
    if !comparable || (assignment_unkeyed && epoch == "none") {
        Ok(FingerprintState {
            epoch: "unavailable".to_owned(),
            comparable: false,
        })
    } else {
        Ok(FingerprintState {
            epoch,
            comparable: true,
        })
    }
}

fn validate_value_fingerprints(
    value: &JsonValue,
    path: &str,
    metadata: &FactMetadata,
    allow_missing: bool,
) -> Result<(Vec<String>, bool), ObservationError> {
    if metadata.sensitivity() == Sensitivity::Normal {
        return Ok((Vec::new(), true));
    }
    let fingerprints = metadata.keyed_fingerprints();
    if path == "message.content_parts" {
        let JsonValue::Array(parts) = value else {
            return Err(ObservationError::new(ValidationCode::InvalidFingerprint));
        };
        if fingerprints.is_empty() {
            if allow_missing {
                return Ok((Vec::new(), false));
            }
            return Err(ObservationError::new(ValidationCode::ReplayUnverifiable));
        }
        if fingerprints.len() != parts.len() {
            return Err(ObservationError::new(ValidationCode::InvalidFingerprint));
        }
        let mut epochs = Vec::new();
        for index in 0..parts.len() {
            let expected = format!("{path}[{index}]");
            let fingerprint = fingerprints
                .iter()
                .find(|item| item.location() == expected)
                .ok_or_else(|| ObservationError::new(ValidationCode::InvalidFingerprint))?;
            epochs.push(fingerprint.key_epoch_ref().to_owned());
        }
        return Ok((epochs, true));
    }
    if fingerprints.is_empty() {
        if allow_missing {
            return Ok((Vec::new(), false));
        }
        return Err(ObservationError::new(ValidationCode::ReplayUnverifiable));
    }
    if fingerprints.len() != 1 || fingerprints[0].location() != path {
        return Err(ObservationError::new(ValidationCode::InvalidFingerprint));
    }
    Ok((vec![fingerprints[0].key_epoch_ref().to_owned()], true))
}

pub(crate) fn other_classification_allowed(kind: &str, classification: &str) -> bool {
    matches!(
        (kind, classification),
        (
            "adapter_notice",
            "capability_gap" | "schema_drift" | "source_boundary"
        ) | (
            "normalization_notice",
            "lossy_flattening" | "derived_value" | "omitted_source_fact"
        ) | (
            "privacy_notice",
            "redaction" | "local_only" | "reference_only"
        )
    )
}

#[cfg(test)]
mod tests;
