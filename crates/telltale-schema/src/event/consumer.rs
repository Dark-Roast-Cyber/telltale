//! A validated, typed consumer view of terminal Event 3.0 JSON.
//!
//! This module deliberately does not deserialize the native [`super::Event`].
//! Native events are trusted producer values; this API is the lower-level
//! boundary for already terminalized bytes supplied by another process.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;
use std::sync::LazyLock;

use jsonschema::{Validator, validator_for};
use serde::Deserialize;
use serde_json::Value;

use super::{
    NATIVE_SCHEMA_VERSION, VALID_ANALYTIC_INTENTS, VALID_DETECTION_CLASSES, VALID_SIGNAL_TYPES,
    evidence_for_logs, id_for_logs, is_canonical_event_id, is_canonical_opaque_identifier_for_kind,
    parse_event_timestamp, validate_historical_rule_ids, validate_risk_accounting_scope,
};
use crate::scoring::{
    RiskContribution, canonicalize_terminal_contributions, checked_terminal_risk_sum,
};

/// The exact Event 3.0 schema used by the consumer boundary.
pub const EVENT3_SCHEMA: &str = include_str!("../../data/event-3.0.schema.json");

/// SHA-256 of the current and historical Event 3.0 schema artifact.
pub const EVENT3_SCHEMA_SHA256: &str =
    "9014a15c010bc613b4deb7e0195ec56f702e9e950fb13a12c6937a733e38d754";

/// Maximum input accepted by [`Event3Record::from_json`]. This is an API
/// resource bound and is not a limit declared by the Event 3.0 schema.
pub const EVENT3_MAX_INPUT_BYTES: usize = super::redaction::MAX_SERIALIZED_EVENT_BYTES;

static EVENT3_VALIDATOR: LazyLock<Result<Validator, ()>> = LazyLock::new(|| {
    let schema: Value = serde_json::from_str(EVENT3_SCHEMA).map_err(|_| ())?;
    validator_for(&schema).map_err(|_| ())
});

/// Stable error categories exposed by the Event 3.0 consumer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event3ErrorCategory {
    /// The input is not JSON.
    Malformed,
    /// The schema version is not `3.0`.
    Version,
    /// The input is too large or does not match the schema.
    Structure,
    /// An identity field is not valid.
    Identity,
    /// The record is internally inconsistent.
    Semantic,
    /// The fields do not form one known family.
    Family,
}

/// Privacy-safe Event 3.0 consumer error.
///
/// The error stores only code-owned constants. It never stores a payload,
/// serde diagnostic, property value, path, or input-derived text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Event3ConsumerError {
    category: Event3ErrorCategory,
    code: &'static str,
}

impl Event3ConsumerError {
    const fn new(category: Event3ErrorCategory, code: &'static str) -> Self {
        Self { category, code }
    }

    /// The failure category.
    pub const fn category(self) -> Event3ErrorCategory {
        self.category
    }

    /// The closed failure code.
    pub const fn code(self) -> &'static str {
        self.code
    }
}

impl fmt::Display for Event3ConsumerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "event3 consumer error: {}", self.code)
    }
}

impl std::error::Error for Event3ConsumerError {}

/// Closed Event 3.0 timing source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event3TimeSource {
    /// `observed`.
    Observed,
    /// `source`.
    Source,
    /// `override`.
    Override,
}

/// Closed Event 3.0 timing confidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event3TimeConfidence {
    /// `low`.
    Low,
    /// `medium`.
    Medium,
    /// `high`.
    High,
}

/// Event 3.0 severity, including the operational warning value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event3Severity {
    /// `informational`.
    Informational,
    /// `low`.
    Low,
    /// `medium`.
    Medium,
    /// `high`.
    High,
    /// `critical`.
    Critical,
    /// `warning`.
    Warning,
}

/// Event 3.0 detection taxonomy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event3DetectionClass {
    /// `security_detection`.
    SecurityDetection,
    /// `policy_violation`.
    PolicyViolation,
    /// `threat_hunting`.
    ThreatHunting,
    /// `compliance_observation`.
    ComplianceObservation,
    /// `operational_health`.
    OperationalHealth,
    /// `baseline_deviation`.
    BaselineDeviation,
}

/// Event 3.0 signal type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event3SignalType {
    /// `atomic`.
    Atomic,
    /// `chain`.
    Chain,
    /// `correlation`.
    Correlation,
    /// `baseline_deviation`.
    BaselineDeviation,
}

/// Event 3.0 analytic intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event3AnalyticIntent {
    /// `alert`.
    Alert,
    /// `hunt`.
    Hunt,
    /// `enrich`.
    Enrich,
    /// `baseline`.
    Baseline,
    /// `audit`.
    Audit,
}

/// Event 3.0 process-chain confidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event3Confidence {
    /// `low`.
    Low,
    /// `medium`.
    Medium,
    /// `high`.
    High,
}

/// Event 3.0 risk entity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event3RiskEntityType {
    /// `host`.
    Host,
    /// `user`.
    User,
    /// `session`.
    Session,
}

/// Common, family-independent Event 3.0 fields.
///
/// `event_id` identifies this Event 3.0 record only; it is not a session,
/// source, delivery-attempt, host, or device identity. `session_id` is semantic
/// agent-session correlation when present and is not globally unique across
/// machines. Host, device, tenant, and collector metadata are outside Event
/// 3.0. Family projections expose `source_path_hash` where applicable as
/// privacy-safe source correlation, not a path, not reversible, or host
/// identity.
#[derive(Clone, PartialEq, Eq)]
pub struct Event3Common {
    /// Always `3.0`.
    pub schema_version: String,
    /// The record identity.
    pub event_id: String,
    /// The Telltale version that wrote the record.
    pub telltale_version: String,
    /// The event's primary time (RFC 3339).
    pub timestamp: String,
    /// The source-reported or derived event time, when known.
    pub event_time: Option<String>,
    /// When the scan observed the activity.
    pub observed_at: String,
    /// When Telltale built the event.
    pub ingested_at: String,
    /// Where `timestamp` came from.
    pub time_source: Event3TimeSource,
    /// How far `timestamp` can be trusted.
    pub time_confidence: Event3TimeConfidence,
    /// Why `timestamp` was overridden, when it was.
    pub time_override_reason: Option<String>,
    /// The threshold-derived severity.
    pub severity: Event3Severity,
    /// The event's risk points.
    pub risk_score: u64,
    /// The contributions that make up `risk_score`.
    pub risk_contributions: Vec<RiskContribution>,
    /// The agent client name.
    pub client: String,
    /// The agent name, when reported.
    pub agent: Option<String>,
    /// The model name, when reported.
    pub model: Option<String>,
    /// The model provider, when reported.
    pub provider: Option<String>,
    /// The agent session ID.
    pub session_id: String,
    /// Free-form classification tags.
    pub tags: Vec<String>,
    /// Redacted evidence.
    pub evidence: Vec<Event3Evidence>,
}

crate::debug_for_logs!(Event3Common {
    schema_version, event_id, telltale_version, timestamp, event_time, observed_at, ingested_at,
    time_source, time_confidence, time_override_reason, severity, risk_score, risk_contributions,
    client, agent, model, provider, tags, evidence,
} instead {
    session_id: id_for_logs("session", session_id),
});

crate::debug_for_logs!(Event3Evidence { field, hash, rule_id } instead {
    redacted_value: evidence_for_logs(redacted_value),
});

/// Terminal evidence is typed separately from the native producer evidence.
#[derive(Clone, PartialEq, Eq)]
pub struct Event3Evidence {
    /// The evidence field name.
    pub field: String,
    /// The redacted value.
    pub redacted_value: String,
    /// SHA-256 of the unredacted value, when kept.
    pub hash: Option<String>,
    /// The rule the evidence supports.
    pub rule_id: Option<String>,
}

/// A terminal timeline anchor.
///
/// `entry_index` locates the corresponding normalized session timeline entry;
/// it is not a canonical observation ID and does not guarantee immutable
/// source-history storage. If source context later disappears, the containing
/// [`Event3Record`] remains authoritative while the richer session context may
/// be unavailable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event3TimelineAnchor {
    /// The entry's index in the normalized session.
    pub entry_index: usize,
    /// The matched rule IDs.
    pub rule_ids: Vec<String>,
    /// The matched rules' categories.
    pub categories: Vec<String>,
    /// The evidence fields drawn from the entry.
    pub evidence_fields: Vec<String>,
}

/// Typed response guidance.
///
/// These fields describe guidance for a consumer and do not represent an
/// executed action or authorize one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event3Response {
    /// The recommended action.
    pub recommended_action: String,
    /// The response playbook name.
    pub response_playbook: String,
    /// A redaction-safe summary for investigation.
    pub investigation_summary: String,
    /// `routine_review` or `security_review_required`.
    pub escalation: String,
}

/// The standard activity branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event3StandardActivity {
    /// The source-reported or derived event time.
    pub event_time: Option<String>,
    /// The source path hash; see [`path_hash`](crate::event::path_hash).
    pub source_path_hash: String,
    /// The tool name, when the event concerns one tool.
    pub tool_name: Option<String>,
}

/// The metadata-only install inventory branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event3InstallInventoryActivity {
    /// The reporting component.
    pub component: String,
    /// The check name.
    pub check_name: String,
    /// The check status.
    pub status: String,
}

/// The two `activity` branches remain distinct in the typed API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event3Activity {
    /// A session activity event.
    Standard(Event3StandardActivity),
    /// An install inventory event.
    InstallInventory(Event3InstallInventoryActivity),
}

/// A detection projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event3Detection {
    /// The source-reported or derived event time.
    pub event_time: Option<String>,
    /// The source path hash; see [`path_hash`](crate::event::path_hash).
    pub source_path_hash: String,
    /// The tool name, when the event concerns one tool.
    pub tool_name: Option<String>,
    /// The matched rule IDs.
    pub rule_ids: Vec<String>,
    /// The matched rules' categories.
    pub categories: Vec<String>,
    /// The matched rules' detection classes.
    pub detection_classes: Vec<Event3DetectionClass>,
    /// The matched rules' signal types.
    pub signal_types: Vec<Event3SignalType>,
    /// The matched rules' analytic intents.
    pub analytic_intents: Vec<Event3AnalyticIntent>,
    /// MITRE ATLAS context tags.
    pub atlas_tags: Vec<String>,
    /// Session entries the detection points at.
    pub timeline_anchors: Vec<Event3TimelineAnchor>,
    /// Deterministic response guidance.
    pub response: Option<Event3Response>,
}

/// A session risk summary projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event3SessionRiskSummary {
    /// The source-reported or derived event time.
    pub event_time: Option<String>,
    /// The source path hash; see [`path_hash`](crate::event::path_hash).
    pub source_path_hash: Option<String>,
    /// The matched rule IDs.
    pub rule_ids: Vec<String>,
    /// The matched rules' categories.
    pub categories: Vec<String>,
    /// The matched rules' detection classes.
    pub detection_classes: Vec<Event3DetectionClass>,
    /// The matched rules' signal types.
    pub signal_types: Vec<Event3SignalType>,
    /// The matched rules' analytic intents.
    pub analytic_intents: Vec<Event3AnalyticIntent>,
    /// MITRE ATLAS context tags.
    pub atlas_tags: Vec<String>,
}

/// A scanner health projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event3Health {
    /// Sources read per `<client>.<source-kind>`.
    pub source_counts: BTreeMap<String, u32>,
    /// The reporting component.
    pub component: String,
    /// The check name.
    pub check_name: String,
    /// The check status.
    pub status: String,
    /// The scan's duration.
    pub scan_duration_ms: u64,
    /// Rules loaded for the scan.
    pub rule_count: usize,
    /// The thresholds the scan used.
    pub threshold_config: Event3Thresholds,
    /// The active policy name, as an opaque marker.
    pub active_policy_name: Option<String>,
    /// Events the scan emitted.
    pub emitted_count: u64,
    /// Events the scan suppressed.
    pub suppressed_count: u64,
    /// Scanner errors the scan recorded.
    pub scanner_error_count: u64,
}

/// Numeric health thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Event3Thresholds {
    /// Lowest score of `low` severity.
    pub low: u32,
    /// Lowest score of `medium` severity.
    pub medium: u32,
    /// Lowest score of `high` severity.
    pub high: u32,
    /// Lowest score of `critical` severity.
    pub critical: u32,
}

/// A scanner-error projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event3ScannerError {
    /// The source path hash; see [`path_hash`](crate::event::path_hash).
    pub source_path_hash: String,
    /// The reporting component.
    pub component: String,
    /// The check name.
    pub check_name: String,
    /// The check status.
    pub status: String,
}

/// An operational-alert projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event3OperationalAlert {
    /// The matched rules' categories.
    pub categories: Vec<String>,
    /// The matched rules' detection classes.
    pub detection_classes: Vec<Event3DetectionClass>,
    /// The matched rules' signal types.
    pub signal_types: Vec<Event3SignalType>,
    /// The matched rules' analytic intents.
    pub analytic_intents: Vec<Event3AnalyticIntent>,
    /// The reporting component.
    pub component: String,
    /// The check name.
    pub check_name: String,
    /// The check status.
    pub status: String,
    /// The scan's duration.
    pub scan_duration_ms: Option<u64>,
    /// Scanner errors the scan recorded.
    pub scanner_error_count: Option<u64>,
}

/// A terminal process context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event3ProcessContext {
    /// The host, as an opaque marker.
    pub host: Option<String>,
    /// The user, as an opaque marker.
    pub user: Option<String>,
    /// The parent process name.
    pub source_process_name: String,
    /// The parent process path.
    pub source_process_path: Option<String>,
    /// The parent process ID.
    pub source_process_id: Option<u64>,
    /// The parent command line, redacted.
    pub source_process_command_line: Option<String>,
    /// The child process name.
    pub target_process_name: String,
    /// The child process path.
    pub target_process_path: Option<String>,
    /// The child process ID.
    pub target_process_id: Option<u64>,
    /// The child command line, redacted.
    pub target_process_command_line: Option<String>,
    /// The grandparent process name.
    pub parent_process_name: Option<String>,
    /// The grandparent process path.
    pub parent_process_path: Option<String>,
    /// The source's event ID, as an opaque marker.
    pub source_event_id: Option<String>,
    /// Whether the parent was derived from command-line shape rather than
    /// reported by the source.
    pub source_process_inferred: bool,
    /// The process-chain rule's name, as an opaque marker.
    pub rule_name: String,
    /// Rules that described the same behaviour and lost deduplication.
    pub secondary_rule_ids: Vec<String>,
    /// Fields the rule suggests investigating, as opaque markers.
    pub investigation_fields: Vec<String>,
    /// The rule's known false positives, as opaque markers.
    pub falsepositives: Vec<String>,
    /// The deduplication grouping key; not an event identity.
    pub dedup_key: String,
    /// The rule's suppression window.
    pub suppression_window_seconds: u64,
    /// The severity the rule declares.
    pub rule_severity: String,
    /// Set when a false-positive control lowered the score.
    pub risk_adjustment: Option<String>,
}

crate::debug_for_logs!(Event3ProcessChain {
    event_time, source_path_hash, tool_name, rule_ids, categories, detection_classes,
    signal_types, analytic_intents, response, informational, confidence, detection_reason,
    mitre_attack_techniques, risk_entity_type, process,
} instead {
    risk_entity_value: match risk_entity_type {
        Event3RiskEntityType::Session => id_for_logs("session", risk_entity_value),
        _ => risk_entity_value.clone(),
    },
});

/// A process-chain projection.
#[derive(Clone, PartialEq, Eq)]
pub struct Event3ProcessChain {
    /// The source-reported or derived event time.
    pub event_time: Option<String>,
    /// The source path hash; see [`path_hash`](crate::event::path_hash).
    pub source_path_hash: String,
    /// The tool name, when the event concerns one tool.
    pub tool_name: Option<String>,
    /// The matched rule IDs.
    pub rule_ids: Vec<String>,
    /// The matched rules' categories.
    pub categories: Vec<String>,
    /// The matched rules' detection classes.
    pub detection_classes: Vec<Event3DetectionClass>,
    /// The matched rules' signal types.
    pub signal_types: Vec<Event3SignalType>,
    /// The matched rules' analytic intents.
    pub analytic_intents: Vec<Event3AnalyticIntent>,
    /// Deterministic response guidance.
    pub response: Event3Response,
    /// Whether the detection scored zero.
    pub informational: bool,
    /// Fidelity of the match.
    pub confidence: Event3Confidence,
    /// Redaction-safe sentence explaining why the rule fired.
    pub detection_reason: String,
    /// MITRE ATT&CK technique IDs.
    pub mitre_attack_techniques: Vec<String>,
    /// The entity that accumulates the event's risk.
    pub risk_entity_type: Event3RiskEntityType,
    /// The entity named by `risk_entity_type`.
    pub risk_entity_value: String,
    /// Process-chain context.
    pub process: Event3ProcessContext,
}

/// A cross-session correlation projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event3Correlation {
    /// The source-reported or derived event time.
    pub event_time: String,
    /// The matched rule IDs.
    pub rule_ids: Vec<String>,
    /// The matched rules' categories.
    pub categories: Vec<String>,
    /// The matched rules' detection classes.
    pub detection_classes: Vec<Event3DetectionClass>,
    /// The matched rules' signal types.
    pub signal_types: Vec<Event3SignalType>,
    /// The matched rules' analytic intents.
    pub analytic_intents: Vec<Event3AnalyticIntent>,
}

/// The reviewed nine-family Event 3.0 projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event3Family {
    /// A `detection` event.
    Detection(Event3Detection),
    /// An `activity` event.
    Activity(Event3Activity),
    /// A `session_risk_summary` event.
    SessionRiskSummary(Event3SessionRiskSummary),
    /// A `health` event.
    Health(Event3Health),
    /// A `scanner_error` event.
    ScannerError(Event3ScannerError),
    /// An `operational_alert` event.
    OperationalAlert(Event3OperationalAlert),
    /// A `process_chain` event.
    ProcessChain(Box<Event3ProcessChain>),
    /// A `correlation` event.
    Correlation(Event3Correlation),
}

impl Event3Family {
    /// The family's `event_type` wire value.
    pub const fn event_type(&self) -> &'static str {
        match self {
            Self::Detection(_) => "detection",
            Self::Activity(_) => "activity",
            Self::SessionRiskSummary(_) => "session_risk_summary",
            Self::Health(_) => "health",
            Self::ScannerError(_) => "scanner_error",
            Self::OperationalAlert(_) => "operational_alert",
            Self::ProcessChain(_) => "process_chain",
            Self::Correlation(_) => "correlation",
        }
    }
}

/// A complete, validated typed view of one terminal Event 3.0 record.
///
/// Native [`super::Event`] is the trusted producer model; this type consumes
/// already terminal-safe bytes and is not a producer, provenance record,
/// session-store reader, or action executor. `event_id` is the record identity,
/// not a session, source, delivery-attempt, host, or device identity. Event
/// 3.0 has no public scan/run identity, and health counters are not scan IDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event3Record {
    common: Event3Common,
    family: Event3Family,
}

impl Event3Record {
    /// Parse one complete terminal Event 3.0 JSON object.
    pub fn from_json(bytes: &[u8]) -> Result<Self, Event3ConsumerError> {
        if bytes.len() > EVENT3_MAX_INPUT_BYTES {
            return Err(Event3ConsumerError::new(
                Event3ErrorCategory::Structure,
                "input_too_large",
            ));
        }
        let value: Value = serde_json::from_slice(bytes).map_err(|_| {
            Event3ConsumerError::new(Event3ErrorCategory::Malformed, "malformed_json")
        })?;
        Self::from_value(value)
    }

    /// Alias for [`Self::from_json`] for callers that prefer parser language.
    pub fn parse(bytes: &[u8]) -> Result<Self, Event3ConsumerError> {
        Self::from_json(bytes)
    }

    /// Parse a UTF-8 JSON string without exposing a parsing diagnostic.
    pub fn from_json_str(json: &str) -> Result<Self, Event3ConsumerError> {
        Self::from_json(json.as_bytes())
    }

    /// The fields every family shares.
    pub fn common(&self) -> &Event3Common {
        &self.common
    }

    /// The family-specific fields.
    pub fn family(&self) -> &Event3Family {
        &self.family
    }

    /// The record's `event_type` wire value.
    pub fn event_type(&self) -> &'static str {
        self.family.event_type()
    }

    fn from_value(value: Value) -> Result<Self, Event3ConsumerError> {
        let object = value.as_object().ok_or_else(|| {
            Event3ConsumerError::new(Event3ErrorCategory::Structure, "event_not_object")
        })?;
        let version = object.get("schema_version").ok_or_else(|| {
            Event3ConsumerError::new(Event3ErrorCategory::Version, "missing_schema_version")
        })?;
        let version = version.as_str().ok_or_else(|| {
            Event3ConsumerError::new(Event3ErrorCategory::Version, "schema_version_not_string")
        })?;
        if version != NATIVE_SCHEMA_VERSION {
            return Err(Event3ConsumerError::new(
                Event3ErrorCategory::Version,
                "unsupported_schema_version",
            ));
        }

        let validator = EVENT3_VALIDATOR.as_ref().map_err(|_| {
            Event3ConsumerError::new(Event3ErrorCategory::Structure, "schema_unavailable")
        })?;
        if validator.validate(&value).is_err() {
            return Err(classify_schema_failure(object));
        }

        let wire: Event3Wire = serde_json::from_value(value).map_err(|_| {
            Event3ConsumerError::new(Event3ErrorCategory::Structure, "wire_deserialization")
        })?;
        validate_wire(&wire)?;
        project_wire(wire)
    }
}

impl FromStr for Event3Record {
    type Err = Event3ConsumerError;

    fn from_str(json: &str) -> Result<Self, Self::Err> {
        Self::from_json_str(json)
    }
}

fn deserialize_historical_contributions<'de, D>(
    deserializer: D,
) -> Result<Vec<RiskContribution>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let values = Vec::<serde_json::Value>::deserialize(deserializer)?;
    values
        .into_iter()
        .map(|value| {
            crate::scoring::historical_risk_contribution(&value).map_err(serde::de::Error::custom)
        })
        .collect()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Event3Wire {
    schema_version: String,
    event_id: String,
    telltale_version: String,
    timestamp: String,
    #[serde(default)]
    event_time: Option<String>,
    observed_at: String,
    ingested_at: String,
    time_source: String,
    time_confidence: String,
    #[serde(default)]
    time_override_reason: Option<String>,
    event_type: String,
    severity: String,
    risk_score: u64,
    #[serde(deserialize_with = "deserialize_historical_contributions")]
    risk_contributions: Vec<RiskContribution>,
    client: String,
    #[serde(default)]
    agent: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    provider: Option<String>,
    session_id: String,
    #[serde(default)]
    source_path_hash: Option<String>,
    #[serde(default)]
    tool_name: Option<String>,
    #[serde(default)]
    rule_ids: Vec<String>,
    #[serde(default)]
    categories: Vec<String>,
    #[serde(default)]
    detection_classes: Vec<String>,
    #[serde(default)]
    signal_types: Vec<String>,
    #[serde(default)]
    analytic_intents: Vec<String>,
    #[serde(default)]
    atlas_tags: Vec<String>,
    tags: Vec<String>,
    evidence: Vec<WireEvidence>,
    #[serde(default)]
    timeline_anchors: Vec<WireTimelineAnchor>,
    #[serde(default)]
    response: Option<WireResponse>,
    #[serde(default)]
    source_counts: Option<BTreeMap<String, u32>>,
    #[serde(default)]
    component: Option<String>,
    #[serde(default)]
    check_name: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    scan_duration_ms: Option<u64>,
    #[serde(default)]
    rule_count: Option<usize>,
    #[serde(default)]
    threshold_config: Option<WireThresholds>,
    #[serde(default)]
    active_policy_name: Option<String>,
    #[serde(default)]
    emitted_count: Option<u64>,
    #[serde(default)]
    suppressed_count: Option<u64>,
    #[serde(default)]
    scanner_error_count: Option<u64>,
    #[serde(default)]
    informational: Option<bool>,
    #[serde(default)]
    confidence: Option<String>,
    #[serde(default)]
    detection_reason: Option<String>,
    #[serde(default)]
    mitre_attack_techniques: Vec<String>,
    #[serde(default)]
    risk_entity_type: Option<String>,
    #[serde(default)]
    risk_entity_value: Option<String>,
    #[serde(default)]
    process: Option<WireProcessContext>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireEvidence {
    field: String,
    redacted_value: String,
    #[serde(default)]
    hash: Option<String>,
    #[serde(default)]
    rule_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireTimelineAnchor {
    entry_index: usize,
    rule_ids: Vec<String>,
    categories: Vec<String>,
    evidence_fields: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireResponse {
    recommended_action: String,
    response_playbook: String,
    investigation_summary: String,
    escalation: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireThresholds {
    low: u32,
    medium: u32,
    high: u32,
    critical: u32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireProcessContext {
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    user: Option<String>,
    source_process_name: String,
    #[serde(default)]
    source_process_path: Option<String>,
    #[serde(default)]
    source_process_id: Option<u64>,
    #[serde(default)]
    source_process_command_line: Option<String>,
    target_process_name: String,
    #[serde(default)]
    target_process_path: Option<String>,
    #[serde(default)]
    target_process_id: Option<u64>,
    #[serde(default)]
    target_process_command_line: Option<String>,
    #[serde(default)]
    parent_process_name: Option<String>,
    #[serde(default)]
    parent_process_path: Option<String>,
    #[serde(default)]
    source_event_id: Option<String>,
    source_process_inferred: bool,
    rule_name: String,
    #[serde(default)]
    secondary_rule_ids: Vec<String>,
    #[serde(default)]
    investigation_fields: Vec<String>,
    #[serde(default)]
    falsepositives: Vec<String>,
    dedup_key: String,
    suppression_window_seconds: u64,
    rule_severity: String,
    #[serde(default)]
    risk_adjustment: Option<String>,
}

const KNOWN_FIELDS: &[&str] = &[
    "schema_version",
    "event_id",
    "telltale_version",
    "timestamp",
    "event_time",
    "observed_at",
    "ingested_at",
    "time_source",
    "time_confidence",
    "time_override_reason",
    "event_type",
    "severity",
    "risk_score",
    "risk_contributions",
    "client",
    "agent",
    "model",
    "provider",
    "session_id",
    "source_path_hash",
    "tool_name",
    "rule_ids",
    "categories",
    "detection_classes",
    "signal_types",
    "analytic_intents",
    "atlas_tags",
    "tags",
    "evidence",
    "timeline_anchors",
    "response",
    "source_counts",
    "component",
    "check_name",
    "status",
    "scan_duration_ms",
    "rule_count",
    "threshold_config",
    "active_policy_name",
    "emitted_count",
    "suppressed_count",
    "scanner_error_count",
    "informational",
    "confidence",
    "detection_reason",
    "mitre_attack_techniques",
    "risk_entity_type",
    "risk_entity_value",
    "process",
];

fn classify_schema_failure(object: &serde_json::Map<String, Value>) -> Event3ConsumerError {
    if !object
        .keys()
        .all(|field| KNOWN_FIELDS.contains(&field.as_str()))
    {
        return Event3ConsumerError::new(Event3ErrorCategory::Structure, "extra_property");
    }
    let Some(event_type) = object.get("event_type").and_then(Value::as_str) else {
        return Event3ConsumerError::new(Event3ErrorCategory::Family, "missing_event_family");
    };
    if !matches!(
        event_type,
        "activity"
            | "detection"
            | "session_risk_summary"
            | "health"
            | "scanner_error"
            | "operational_alert"
            | "process_chain"
            | "correlation"
    ) {
        return Event3ConsumerError::new(Event3ErrorCategory::Family, "unknown_event_family");
    }
    let string_field = |field: &str| object.get(field).and_then(Value::as_str);
    if string_field("event_id").is_some_and(|id| !is_canonical_event_id(id))
        || ["timestamp", "observed_at", "ingested_at"]
            .iter()
            .any(|field| {
                string_field(field).is_some_and(|value| parse_event_timestamp(value).is_none())
            })
    {
        return Event3ConsumerError::new(Event3ErrorCategory::Identity, "invalid_identity_or_time");
    }
    if has_invalid_taxonomy(object) {
        return Event3ConsumerError::new(Event3ErrorCategory::Semantic, "invalid_taxonomy");
    }
    if has_missing_common_field(object) {
        return Event3ConsumerError::new(Event3ErrorCategory::Structure, "missing_common_field");
    }
    if family_shape_is_incomplete(object, event_type) {
        return Event3ConsumerError::new(Event3ErrorCategory::Family, "incomplete_event_family");
    }
    Event3ConsumerError::new(Event3ErrorCategory::Structure, "schema_violation")
}

fn has_missing_common_field(object: &serde_json::Map<String, Value>) -> bool {
    [
        "schema_version",
        "event_id",
        "telltale_version",
        "timestamp",
        "observed_at",
        "ingested_at",
        "time_source",
        "time_confidence",
        "severity",
        "risk_score",
        "risk_contributions",
        "client",
        "session_id",
        "tags",
        "evidence",
    ]
    .iter()
    .any(|field| !object.contains_key(*field))
}

fn family_shape_is_incomplete(object: &serde_json::Map<String, Value>, event_type: &str) -> bool {
    let required: &[&str] = match event_type {
        "activity" if object.get("client").and_then(Value::as_str) == Some("install_inventory") => {
            &["component", "check_name", "status"]
        }
        "activity" => &["source_path_hash"],
        "detection" => &[
            "source_path_hash",
            "rule_ids",
            "categories",
            "detection_classes",
            "signal_types",
            "analytic_intents",
        ],
        "health" => &[
            "source_counts",
            "component",
            "check_name",
            "status",
            "scan_duration_ms",
            "rule_count",
            "threshold_config",
            "emitted_count",
            "suppressed_count",
            "scanner_error_count",
        ],
        "scanner_error" => &["source_path_hash", "component", "check_name", "status"],
        "operational_alert" => &[
            "categories",
            "detection_classes",
            "signal_types",
            "analytic_intents",
            "component",
            "check_name",
            "status",
        ],
        "process_chain" => &[
            "rule_ids",
            "categories",
            "detection_classes",
            "signal_types",
            "analytic_intents",
            "response",
            "informational",
            "confidence",
            "detection_reason",
            "risk_entity_type",
            "risk_entity_value",
            "process",
        ],
        "correlation" => &[
            "event_time",
            "rule_ids",
            "categories",
            "detection_classes",
            "signal_types",
            "analytic_intents",
        ],
        _ => &[],
    };
    required.iter().any(|field| !object.contains_key(*field))
}

fn has_invalid_taxonomy(object: &serde_json::Map<String, Value>) -> bool {
    let allowed = [
        (
            "time_source",
            &["observed", "source", "override"] as &[&str],
        ),
        ("time_confidence", &["low", "medium", "high"]),
        (
            "severity",
            &[
                "informational",
                "low",
                "medium",
                "high",
                "critical",
                "warning",
            ],
        ),
        ("detection_classes", VALID_DETECTION_CLASSES),
        ("signal_types", VALID_SIGNAL_TYPES),
        ("analytic_intents", VALID_ANALYTIC_INTENTS),
        ("confidence", &["low", "medium", "high"]),
        ("risk_entity_type", &["host", "user", "session"]),
    ];
    allowed.iter().any(|(field, values)| {
        let Some(value) = object.get(*field) else {
            return false;
        };
        match value {
            Value::String(value) => !values.contains(&value.as_str()),
            Value::Array(values) => values.iter().any(|value| {
                value
                    .as_str()
                    .is_none_or(|value| !values_for(field).contains(&value))
            }),
            _ => false,
        }
    })
}

fn values_for(field: &str) -> &'static [&'static str] {
    match field {
        "detection_classes" => VALID_DETECTION_CLASSES,
        "signal_types" => VALID_SIGNAL_TYPES,
        "analytic_intents" => VALID_ANALYTIC_INTENTS,
        _ => &[],
    }
}

fn validate_wire(wire: &Event3Wire) -> Result<(), Event3ConsumerError> {
    if wire.schema_version != NATIVE_SCHEMA_VERSION {
        return Err(Event3ConsumerError::new(
            Event3ErrorCategory::Version,
            "unsupported_schema_version",
        ));
    }
    if !is_canonical_event_id(&wire.event_id)
        || parse_event_timestamp(&wire.timestamp).is_none()
        || parse_event_timestamp(&wire.observed_at).is_none()
        || parse_event_timestamp(&wire.ingested_at).is_none()
    {
        return Err(Event3ConsumerError::new(
            Event3ErrorCategory::Identity,
            "invalid_identity_or_time",
        ));
    }
    validate_timing_relationships(wire)?;
    if wire
        .event_time
        .as_deref()
        .is_some_and(|value| !is_valid_event_time(value))
        || !is_safe_semver(&wire.telltale_version)
    {
        return Err(Event3ConsumerError::new(
            Event3ErrorCategory::Semantic,
            "invalid_time_or_version_metadata",
        ));
    }
    validate_non_empty_strings(&wire.tags)?;
    validate_historical_rule_ids(&wire.rule_ids).map_err(|_| semantic("invalid_rule_id"))?;
    validate_dimensions(wire)?;
    validate_evidence(wire)?;
    validate_anchors(wire)?;
    if let Some(process) = &wire.process {
        validate_historical_rule_ids(&process.secondary_rule_ids)
            .map_err(|_| semantic("invalid_process_rule_id"))?;
    }
    validate_risk(wire)?;

    match wire.event_type.as_str() {
        "activity" => validate_activity(wire),
        "detection" => validate_detection(wire),
        "session_risk_summary" => validate_summary(wire),
        "health" => validate_health(wire),
        "scanner_error" => validate_scanner_error(wire),
        "operational_alert" => validate_operational_alert(wire),
        "process_chain" => validate_process_chain(wire),
        "correlation" => validate_correlation(wire),
        _ => Err(Event3ConsumerError::new(
            Event3ErrorCategory::Family,
            "unknown_event_family",
        )),
    }
}

fn semantic(code: &'static str) -> Event3ConsumerError {
    Event3ConsumerError::new(Event3ErrorCategory::Semantic, code)
}

fn family(code: &'static str) -> Event3ConsumerError {
    Event3ConsumerError::new(Event3ErrorCategory::Family, code)
}

fn validate_timing_relationships(wire: &Event3Wire) -> Result<(), Event3ConsumerError> {
    let timestamp = parse_event_timestamp(&wire.timestamp).ok_or_else(|| {
        Event3ConsumerError::new(Event3ErrorCategory::Identity, "invalid_identity_or_time")
    })?;
    let observed_at = parse_event_timestamp(&wire.observed_at).ok_or_else(|| {
        Event3ConsumerError::new(Event3ErrorCategory::Identity, "invalid_identity_or_time")
    })?;

    let valid = match wire.time_source.as_str() {
        "source" => {
            wire.time_override_reason.is_none()
                && wire
                    .event_time
                    .as_deref()
                    .and_then(parse_event_timestamp)
                    .is_some_and(|event_time| event_time == timestamp)
        }
        "observed" => {
            wire.event_time.is_none()
                && wire.time_override_reason.is_some()
                && timestamp == observed_at
        }
        "override" => {
            wire.event_time.is_some()
                && wire.time_override_reason.is_some()
                && timestamp == observed_at
        }
        _ => true,
    };

    if !valid {
        return Err(semantic("invalid_time_relationship"));
    }
    Ok(())
}

fn validate_non_empty_strings(values: &[String]) -> Result<(), Event3ConsumerError> {
    if values.iter().any(|value| value.is_empty()) {
        return Err(semantic("empty_text"));
    }
    Ok(())
}

fn validate_dimensions(wire: &Event3Wire) -> Result<(), Event3ConsumerError> {
    validate_non_empty_strings(&wire.rule_ids)?;
    validate_non_empty_strings(&wire.categories)?;
    validate_non_empty_strings(&wire.detection_classes)?;
    validate_non_empty_strings(&wire.signal_types)?;
    validate_non_empty_strings(&wire.analytic_intents)?;
    validate_non_empty_strings(&wire.atlas_tags)?;
    if wire
        .detection_classes
        .iter()
        .any(|value| parse_detection_class(value).is_none())
        || wire
            .signal_types
            .iter()
            .any(|value| parse_signal_type(value).is_none())
        || wire
            .analytic_intents
            .iter()
            .any(|value| parse_analytic_intent(value).is_none())
    {
        return Err(semantic("invalid_taxonomy"));
    }
    Ok(())
}

fn validate_evidence(wire: &Event3Wire) -> Result<(), Event3ConsumerError> {
    if wire.evidence.iter().any(|item| item.field.is_empty()) {
        return Err(semantic("invalid_evidence"));
    }
    for item in &wire.evidence {
        if let Some(rule_id) = item.rule_id.as_ref() {
            validate_historical_rule_ids(std::slice::from_ref(rule_id))
                .map_err(|_| semantic("invalid_evidence_rule_id"))?;
        }
    }
    Ok(())
}

fn validate_anchors(wire: &Event3Wire) -> Result<(), Event3ConsumerError> {
    let mut indexes = BTreeSet::new();
    for anchor in &wire.timeline_anchors {
        if !indexes.insert(anchor.entry_index)
            || anchor.rule_ids.is_empty()
            || anchor.categories.is_empty()
            || anchor.evidence_fields.is_empty()
            || validate_historical_rule_ids(&anchor.rule_ids).is_err()
            || anchor
                .categories
                .iter()
                .chain(anchor.evidence_fields.iter())
                .any(|value| value.is_empty())
        {
            return Err(semantic("invalid_timeline_anchor"));
        }
    }
    Ok(())
}

fn validate_risk(wire: &Event3Wire) -> Result<(), Event3ConsumerError> {
    let canonical = canonicalize_terminal_contributions(wire.risk_contributions.clone())
        .map_err(|_| semantic("invalid_risk_contributions"))?;
    if canonical != wire.risk_contributions {
        return Err(semantic("noncanonical_risk_contributions"));
    }
    checked_terminal_risk_sum(&wire.risk_contributions)
        .map_err(|_| semantic("invalid_risk_contributions"))?;
    let accounting_event_type = if wire.event_type == "process_chain" {
        "detection"
    } else {
        wire.event_type.as_str()
    };
    validate_risk_accounting_scope(
        accounting_event_type,
        &wire.rule_ids,
        &wire.risk_contributions,
    )
    .map_err(|_| semantic("invalid_risk_scope"))?;
    Ok(())
}

fn validate_activity(wire: &Event3Wire) -> Result<(), Event3ConsumerError> {
    if wire.client == "install_inventory" {
        if wire.time_source != "observed"
            || wire.time_confidence != "low"
            || wire.severity != "informational"
            || wire.session_id != "scanner"
            || wire.risk_score != 0
            || !wire.risk_contributions.is_empty()
            || wire.source_path_hash.is_some()
            || wire.tags.len() != 3
            || !wire.tags.iter().any(|tag| tag == "scanner")
            || !wire.tags.iter().any(|tag| tag == "install_inventory")
            || !wire.tags.iter().any(|tag| tag == "metadata_only")
            || wire.evidence.is_empty()
            || wire.component.as_deref() != Some("scanner")
            || wire.check_name.as_deref() != Some("install_inventory")
            || wire.status.as_deref() != Some("ok")
            || !no_detection_dimensions(wire)
            || !no_process_fields(wire)
            || wire.response.is_some()
            || wire.source_counts.is_some()
        {
            return Err(family("invalid_install_inventory_activity"));
        }
    } else if wire.severity == "warning"
        || wire.source_path_hash.is_none()
        || !no_detection_dimensions(wire)
        || !no_process_fields(wire)
        || wire.response.is_some()
        || wire.source_counts.is_some()
    {
        return Err(family("invalid_standard_activity"));
    }
    if wire.risk_score != checked_terminal_risk_sum(&wire.risk_contributions).unwrap_or(u64::MAX) {
        return Err(semantic("risk_score_mismatch"));
    }
    Ok(())
}

fn validate_detection(wire: &Event3Wire) -> Result<(), Event3ConsumerError> {
    let suppressed = wire.tags.iter().any(|tag| tag == "suppressed");
    if wire.severity == "warning"
        || wire.rule_ids.is_empty()
        || wire.categories.is_empty()
        || wire.detection_classes.is_empty()
        || wire.signal_types.is_empty()
        || wire.analytic_intents.is_empty()
        || wire.source_path_hash.is_none()
        || wire.component.is_some()
        || wire.check_name.is_some()
        || wire.status.is_some()
        || wire.confidence.is_some()
        || wire.risk_entity_type.is_some()
        || wire.process.is_some()
        || wire.source_counts.is_some()
        || wire.informational.is_some()
        || wire.detection_reason.is_some()
        || !wire.mitre_attack_techniques.is_empty()
    {
        return Err(family("invalid_detection_family"));
    }
    if suppressed {
        if wire.response.is_some()
            || wire.severity != "informational"
            || wire.risk_score != 0
            || !wire.risk_contributions.is_empty()
            || !wire.timeline_anchors.is_empty()
        {
            return Err(semantic("invalid_suppressed_detection"));
        }
    } else {
        if wire.response.is_none() {
            return Err(semantic("missing_response_guidance"));
        }
        if wire.risk_score
            != checked_terminal_risk_sum(&wire.risk_contributions).unwrap_or(u64::MAX)
        {
            return Err(semantic("risk_score_mismatch"));
        }
    }
    Ok(())
}

fn validate_summary(wire: &Event3Wire) -> Result<(), Event3ConsumerError> {
    if wire.severity == "warning"
        || wire.component.is_some()
        || wire.check_name.is_some()
        || wire.status.is_some()
        || !no_process_fields(wire)
        || wire.response.is_some()
        || wire.source_counts.is_some()
        || wire.risk_score
            != checked_terminal_risk_sum(&wire.risk_contributions).unwrap_or(u64::MAX)
    {
        return Err(family("invalid_session_summary"));
    }
    Ok(())
}

fn validate_health(wire: &Event3Wire) -> Result<(), Event3ConsumerError> {
    if wire.severity != "informational"
        || wire.session_id != "scanner"
        || wire.component.as_deref() != Some("scanner")
        || wire.check_name.as_deref() != Some("source_discovery")
        || wire.status.as_deref() != Some("ok")
        || wire.source_counts.is_none()
        || !no_detection_dimensions(wire)
        || !no_process_fields(wire)
        || wire.response.is_some()
        || wire.risk_score != 0
        || !wire.risk_contributions.is_empty()
    {
        return Err(family("invalid_health_family"));
    }
    Ok(())
}

fn validate_scanner_error(wire: &Event3Wire) -> Result<(), Event3ConsumerError> {
    if wire.severity != "informational"
        || wire.session_id != "scanner"
        || wire.source_path_hash.is_none()
        || wire.component.as_deref() != Some("scanner")
        || wire.check_name.as_deref() != Some("source_parse")
        || wire.status.as_deref() != Some("degraded")
        || !no_detection_dimensions(wire)
        || !no_process_fields(wire)
        || wire.response.is_some()
        || wire.source_counts.is_some()
        || wire.risk_score != 0
        || !wire.risk_contributions.is_empty()
    {
        return Err(family("invalid_scanner_error_family"));
    }
    Ok(())
}

fn validate_operational_alert(wire: &Event3Wire) -> Result<(), Event3ConsumerError> {
    if wire.severity != "warning"
        || wire.client != "scanner"
        || wire.session_id != "scanner"
        || wire.categories.is_empty()
        || wire.detection_classes.is_empty()
        || wire
            .detection_classes
            .iter()
            .any(|value| value != "operational_health")
        || wire.signal_types.is_empty()
        || wire.signal_types.iter().any(|value| value != "atomic")
        || wire.analytic_intents.is_empty()
        || wire.analytic_intents.iter().any(|value| value != "alert")
        || wire.component.as_deref() != Some("scanner")
        || !matches!(
            wire.check_name.as_deref(),
            Some(
                "scanner_error_threshold"
                    | "scan_duration_threshold"
                    | "sink_delivery"
                    | "operational_alert"
            )
        )
        || wire.status.as_deref() != Some("degraded")
        || !no_process_fields(wire)
        || wire.response.is_some()
        || wire.source_counts.is_some()
        || wire.risk_score != 0
        || !wire.risk_contributions.is_empty()
    {
        return Err(family("invalid_operational_alert_family"));
    }
    Ok(())
}

fn validate_process_chain(wire: &Event3Wire) -> Result<(), Event3ConsumerError> {
    if wire.severity == "warning"
        || wire.rule_ids.is_empty()
        || wire.categories.is_empty()
        || wire.detection_classes.is_empty()
        || wire.signal_types.is_empty()
        || wire.analytic_intents.is_empty()
        || wire.source_path_hash.is_none()
        || wire.informational.is_none()
        || wire.confidence.is_none()
        || wire.detection_reason.is_none()
        || wire.risk_entity_type.is_none()
        || wire.risk_entity_value.is_none()
        || wire.process.is_none()
        || wire.response.is_none()
        || wire.source_counts.is_some()
        || wire.risk_score
            != checked_terminal_risk_sum(&wire.risk_contributions).unwrap_or(u64::MAX)
        || wire.informational != Some(wire.risk_score == 0)
        || wire
            .confidence
            .as_deref()
            .is_none_or(|value| parse_confidence(value).is_none())
        || wire
            .risk_entity_type
            .as_deref()
            .is_none_or(|value| parse_risk_entity_type(value).is_none())
    {
        return Err(family("invalid_process_chain_family"));
    }
    Ok(())
}

fn validate_correlation(wire: &Event3Wire) -> Result<(), Event3ConsumerError> {
    if wire.severity == "warning"
        || wire.session_id != "correlation"
        || wire.event_time.is_none()
        || wire.rule_ids.is_empty()
        || wire.categories != ["cross_session_correlation"]
        || wire.detection_classes != ["security_detection"]
        || wire.signal_types != ["correlation"]
        || wire.analytic_intents != ["alert"]
        || wire.component.is_some()
        || wire.check_name.is_some()
        || wire.status.is_some()
        || !no_process_fields(wire)
        || wire.response.is_some()
        || wire.source_counts.is_some()
        || !wire.risk_contributions.is_empty()
    {
        return Err(family("invalid_correlation_family"));
    }
    Ok(())
}

fn no_detection_dimensions(wire: &Event3Wire) -> bool {
    wire.rule_ids.is_empty()
        && wire.categories.is_empty()
        && wire.detection_classes.is_empty()
        && wire.signal_types.is_empty()
        && wire.analytic_intents.is_empty()
        && wire.atlas_tags.is_empty()
        && wire.timeline_anchors.is_empty()
}

fn no_process_fields(wire: &Event3Wire) -> bool {
    wire.informational.is_none()
        && wire.confidence.is_none()
        && wire.detection_reason.is_none()
        && wire.mitre_attack_techniques.is_empty()
        && wire.risk_entity_type.is_none()
        && wire.risk_entity_value.is_none()
        && wire.process.is_none()
}

fn is_valid_event_time(value: &str) -> bool {
    parse_event_timestamp(value).is_some()
        || is_canonical_opaque_identifier_for_kind("invalid-event-time", value)
}

fn is_safe_semver(value: &str) -> bool {
    let (version, build) = value
        .split_once('+')
        .map_or((value, None), |(v, b)| (v, Some(b)));
    if build.is_some_and(|build| {
        build.is_empty()
            || !build
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
    }) {
        return false;
    }
    let (core, prerelease) = version
        .split_once('-')
        .map_or((version, None), |(v, p)| (v, Some(p)));
    if prerelease.is_some_and(|part| {
        part.is_empty()
            || !part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
    }) {
        return false;
    }
    let components = core.split('.').collect::<Vec<_>>();
    components.len() == 3
        && components.iter().all(|component| {
            !component.is_empty() && component.bytes().all(|byte| byte.is_ascii_digit())
        })
}

fn parse_time_source(value: &str) -> Option<Event3TimeSource> {
    match value {
        "observed" => Some(Event3TimeSource::Observed),
        "source" => Some(Event3TimeSource::Source),
        "override" => Some(Event3TimeSource::Override),
        _ => None,
    }
}

fn parse_time_confidence(value: &str) -> Option<Event3TimeConfidence> {
    match value {
        "low" => Some(Event3TimeConfidence::Low),
        "medium" => Some(Event3TimeConfidence::Medium),
        "high" => Some(Event3TimeConfidence::High),
        _ => None,
    }
}

fn parse_severity(value: &str) -> Option<Event3Severity> {
    match value {
        "informational" => Some(Event3Severity::Informational),
        "low" => Some(Event3Severity::Low),
        "medium" => Some(Event3Severity::Medium),
        "high" => Some(Event3Severity::High),
        "critical" => Some(Event3Severity::Critical),
        "warning" => Some(Event3Severity::Warning),
        _ => None,
    }
}

fn parse_detection_class(value: &str) -> Option<Event3DetectionClass> {
    match value {
        "security_detection" => Some(Event3DetectionClass::SecurityDetection),
        "policy_violation" => Some(Event3DetectionClass::PolicyViolation),
        "threat_hunting" => Some(Event3DetectionClass::ThreatHunting),
        "compliance_observation" => Some(Event3DetectionClass::ComplianceObservation),
        "operational_health" => Some(Event3DetectionClass::OperationalHealth),
        "baseline_deviation" => Some(Event3DetectionClass::BaselineDeviation),
        _ => None,
    }
}

fn parse_signal_type(value: &str) -> Option<Event3SignalType> {
    match value {
        "atomic" => Some(Event3SignalType::Atomic),
        "chain" => Some(Event3SignalType::Chain),
        "correlation" => Some(Event3SignalType::Correlation),
        "baseline_deviation" => Some(Event3SignalType::BaselineDeviation),
        _ => None,
    }
}

fn parse_analytic_intent(value: &str) -> Option<Event3AnalyticIntent> {
    match value {
        "alert" => Some(Event3AnalyticIntent::Alert),
        "hunt" => Some(Event3AnalyticIntent::Hunt),
        "enrich" => Some(Event3AnalyticIntent::Enrich),
        "baseline" => Some(Event3AnalyticIntent::Baseline),
        "audit" => Some(Event3AnalyticIntent::Audit),
        _ => None,
    }
}

fn parse_confidence(value: &str) -> Option<Event3Confidence> {
    match value {
        "low" => Some(Event3Confidence::Low),
        "medium" => Some(Event3Confidence::Medium),
        "high" => Some(Event3Confidence::High),
        _ => None,
    }
}

fn parse_risk_entity_type(value: &str) -> Option<Event3RiskEntityType> {
    match value {
        "host" => Some(Event3RiskEntityType::Host),
        "user" => Some(Event3RiskEntityType::User),
        "session" => Some(Event3RiskEntityType::Session),
        _ => None,
    }
}

fn project_wire(wire: Event3Wire) -> Result<Event3Record, Event3ConsumerError> {
    let family = project_family(&wire)?;
    let common = Event3Common {
        schema_version: wire.schema_version,
        event_id: wire.event_id,
        telltale_version: wire.telltale_version,
        timestamp: wire.timestamp,
        event_time: wire.event_time,
        observed_at: wire.observed_at,
        ingested_at: wire.ingested_at,
        time_source: parse_time_source(&wire.time_source)
            .ok_or_else(|| semantic("invalid_time_source"))?,
        time_confidence: parse_time_confidence(&wire.time_confidence)
            .ok_or_else(|| semantic("invalid_time_confidence"))?,
        time_override_reason: wire.time_override_reason,
        severity: parse_severity(&wire.severity).ok_or_else(|| semantic("invalid_severity"))?,
        risk_score: wire.risk_score,
        risk_contributions: wire.risk_contributions.clone(),
        client: wire.client.clone(),
        agent: wire.agent.clone(),
        model: wire.model.clone(),
        provider: wire.provider.clone(),
        session_id: wire.session_id.clone(),
        tags: wire.tags.clone(),
        evidence: wire
            .evidence
            .iter()
            .map(|item| Event3Evidence {
                field: item.field.clone(),
                redacted_value: item.redacted_value.clone(),
                hash: item.hash.clone(),
                rule_id: item.rule_id.clone(),
            })
            .collect(),
    };
    Ok(Event3Record { common, family })
}

fn project_family(wire: &Event3Wire) -> Result<Event3Family, Event3ConsumerError> {
    let detection_classes = || {
        wire.detection_classes
            .iter()
            .map(|value| parse_detection_class(value).ok_or_else(|| semantic("invalid_taxonomy")))
            .collect::<Result<Vec<_>, _>>()
    };
    let signal_types = || {
        wire.signal_types
            .iter()
            .map(|value| parse_signal_type(value).ok_or_else(|| semantic("invalid_taxonomy")))
            .collect::<Result<Vec<_>, _>>()
    };
    let analytic_intents = || {
        wire.analytic_intents
            .iter()
            .map(|value| parse_analytic_intent(value).ok_or_else(|| semantic("invalid_taxonomy")))
            .collect::<Result<Vec<_>, _>>()
    };
    let anchors = || {
        wire.timeline_anchors
            .iter()
            .map(|anchor| Event3TimelineAnchor {
                entry_index: anchor.entry_index,
                rule_ids: anchor.rule_ids.clone(),
                categories: anchor.categories.clone(),
                evidence_fields: anchor.evidence_fields.clone(),
            })
            .collect()
    };
    let response = || {
        wire.response.as_ref().map(|response| Event3Response {
            recommended_action: response.recommended_action.clone(),
            response_playbook: response.response_playbook.clone(),
            investigation_summary: response.investigation_summary.clone(),
            escalation: response.escalation.clone(),
        })
    };
    match wire.event_type.as_str() {
        "activity" if wire.client == "install_inventory" => Ok(Event3Family::Activity(
            Event3Activity::InstallInventory(Event3InstallInventoryActivity {
                component: wire
                    .component
                    .clone()
                    .ok_or_else(|| family("missing_family_field"))?,
                check_name: wire
                    .check_name
                    .clone()
                    .ok_or_else(|| family("missing_family_field"))?,
                status: wire
                    .status
                    .clone()
                    .ok_or_else(|| family("missing_family_field"))?,
            }),
        )),
        "activity" => Ok(Event3Family::Activity(Event3Activity::Standard(
            Event3StandardActivity {
                event_time: wire.event_time.clone(),
                source_path_hash: wire
                    .source_path_hash
                    .clone()
                    .ok_or_else(|| family("missing_family_field"))?,
                tool_name: wire.tool_name.clone(),
            },
        ))),
        "detection" => Ok(Event3Family::Detection(Event3Detection {
            event_time: wire.event_time.clone(),
            source_path_hash: wire
                .source_path_hash
                .clone()
                .ok_or_else(|| family("missing_family_field"))?,
            tool_name: wire.tool_name.clone(),
            rule_ids: wire.rule_ids.clone(),
            categories: wire.categories.clone(),
            detection_classes: detection_classes()?,
            signal_types: signal_types()?,
            analytic_intents: analytic_intents()?,
            atlas_tags: wire.atlas_tags.clone(),
            timeline_anchors: anchors(),
            response: response(),
        })),
        "session_risk_summary" => Ok(Event3Family::SessionRiskSummary(Event3SessionRiskSummary {
            event_time: wire.event_time.clone(),
            source_path_hash: wire.source_path_hash.clone(),
            rule_ids: wire.rule_ids.clone(),
            categories: wire.categories.clone(),
            detection_classes: detection_classes()?,
            signal_types: signal_types()?,
            analytic_intents: analytic_intents()?,
            atlas_tags: wire.atlas_tags.clone(),
        })),
        "health" => {
            let thresholds = wire
                .threshold_config
                .as_ref()
                .ok_or_else(|| family("missing_family_field"))?;
            Ok(Event3Family::Health(Event3Health {
                source_counts: wire
                    .source_counts
                    .clone()
                    .ok_or_else(|| family("missing_family_field"))?,
                component: wire
                    .component
                    .clone()
                    .ok_or_else(|| family("missing_family_field"))?,
                check_name: wire
                    .check_name
                    .clone()
                    .ok_or_else(|| family("missing_family_field"))?,
                status: wire
                    .status
                    .clone()
                    .ok_or_else(|| family("missing_family_field"))?,
                scan_duration_ms: wire
                    .scan_duration_ms
                    .ok_or_else(|| family("missing_family_field"))?,
                rule_count: wire
                    .rule_count
                    .ok_or_else(|| family("missing_family_field"))?,
                threshold_config: Event3Thresholds {
                    low: thresholds.low,
                    medium: thresholds.medium,
                    high: thresholds.high,
                    critical: thresholds.critical,
                },
                active_policy_name: wire.active_policy_name.clone(),
                emitted_count: wire
                    .emitted_count
                    .ok_or_else(|| family("missing_family_field"))?,
                suppressed_count: wire
                    .suppressed_count
                    .ok_or_else(|| family("missing_family_field"))?,
                scanner_error_count: wire
                    .scanner_error_count
                    .ok_or_else(|| family("missing_family_field"))?,
            }))
        }
        "scanner_error" => Ok(Event3Family::ScannerError(Event3ScannerError {
            source_path_hash: wire
                .source_path_hash
                .clone()
                .ok_or_else(|| family("missing_family_field"))?,
            component: wire
                .component
                .clone()
                .ok_or_else(|| family("missing_family_field"))?,
            check_name: wire
                .check_name
                .clone()
                .ok_or_else(|| family("missing_family_field"))?,
            status: wire
                .status
                .clone()
                .ok_or_else(|| family("missing_family_field"))?,
        })),
        "operational_alert" => Ok(Event3Family::OperationalAlert(Event3OperationalAlert {
            categories: wire.categories.clone(),
            detection_classes: detection_classes()?,
            signal_types: signal_types()?,
            analytic_intents: analytic_intents()?,
            component: wire
                .component
                .clone()
                .ok_or_else(|| family("missing_family_field"))?,
            check_name: wire
                .check_name
                .clone()
                .ok_or_else(|| family("missing_family_field"))?,
            status: wire
                .status
                .clone()
                .ok_or_else(|| family("missing_family_field"))?,
            scan_duration_ms: wire.scan_duration_ms,
            scanner_error_count: wire.scanner_error_count,
        })),
        "process_chain" => Ok(Event3Family::ProcessChain(Box::new(Event3ProcessChain {
            event_time: wire.event_time.clone(),
            source_path_hash: wire
                .source_path_hash
                .clone()
                .ok_or_else(|| family("missing_family_field"))?,
            tool_name: wire.tool_name.clone(),
            rule_ids: wire.rule_ids.clone(),
            categories: wire.categories.clone(),
            detection_classes: detection_classes()?,
            signal_types: signal_types()?,
            analytic_intents: analytic_intents()?,
            response: response().ok_or_else(|| family("missing_family_field"))?,
            informational: wire
                .informational
                .ok_or_else(|| family("missing_family_field"))?,
            confidence: parse_confidence(wire.confidence.as_deref().unwrap_or(""))
                .ok_or_else(|| semantic("invalid_confidence"))?,
            detection_reason: wire
                .detection_reason
                .clone()
                .ok_or_else(|| family("missing_family_field"))?,
            mitre_attack_techniques: wire.mitre_attack_techniques.clone(),
            risk_entity_type: parse_risk_entity_type(
                wire.risk_entity_type.as_deref().unwrap_or(""),
            )
            .ok_or_else(|| semantic("invalid_risk_entity_type"))?,
            risk_entity_value: wire
                .risk_entity_value
                .clone()
                .ok_or_else(|| family("missing_family_field"))?,
            process: project_process(
                wire.process
                    .as_ref()
                    .ok_or_else(|| family("missing_family_field"))?,
            ),
        }))),
        "correlation" => Ok(Event3Family::Correlation(Event3Correlation {
            event_time: wire
                .event_time
                .clone()
                .ok_or_else(|| family("missing_family_field"))?,
            rule_ids: wire.rule_ids.clone(),
            categories: wire.categories.clone(),
            detection_classes: detection_classes()?,
            signal_types: signal_types()?,
            analytic_intents: analytic_intents()?,
        })),
        _ => Err(family("unknown_event_family")),
    }
}

fn project_process(process: &WireProcessContext) -> Event3ProcessContext {
    Event3ProcessContext {
        host: process.host.clone(),
        user: process.user.clone(),
        source_process_name: process.source_process_name.clone(),
        source_process_path: process.source_process_path.clone(),
        source_process_id: process.source_process_id,
        source_process_command_line: process.source_process_command_line.clone(),
        target_process_name: process.target_process_name.clone(),
        target_process_path: process.target_process_path.clone(),
        target_process_id: process.target_process_id,
        target_process_command_line: process.target_process_command_line.clone(),
        parent_process_name: process.parent_process_name.clone(),
        parent_process_path: process.parent_process_path.clone(),
        source_event_id: process.source_event_id.clone(),
        source_process_inferred: process.source_process_inferred,
        rule_name: process.rule_name.clone(),
        secondary_rule_ids: process.secondary_rule_ids.clone(),
        investigation_fields: process.investigation_fields.clone(),
        falsepositives: process.falsepositives.clone(),
        dedup_key: process.dedup_key.clone(),
        suppression_window_seconds: process.suppression_window_seconds,
        rule_severity: process.rule_severity.clone(),
        risk_adjustment: process.risk_adjustment.clone(),
    }
}

#[cfg(test)]
mod tests;
