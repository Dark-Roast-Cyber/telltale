//! Embedding facade for Telltale: one dependency that exposes the full
//! discover → acquire → detect pipeline to a host Rust application (an EDR
//! agent, a security tool, an inference proxy).
//!
//! The crate root is the supported embedding API. Build a [`Pipeline`] once,
//! reuse it across threads, and call it from a host-owned worker:
//!
//! | Operation | Entry points |
//! | --- | --- |
//! | Configure | [`Pipeline::builder`], [`PipelineBuilder`], [`Pipeline::skipped_overrides`], [`Pipeline::effective_configuration`], [`Pipeline::rule_catalog_document`], [`Pipeline::semantic_provenance`] |
//! | Locate | [`discover_sources`], [`discover_sources_best_effort`], [`discover_watch_roots_for_clients`] |
//! | Inspect | [`collect_install_inventory_with_context`], [`collect_mcp_inventory`], [`discover_mcp_inventory_servers`] |
//! | Scan | [`Pipeline::scan_root_detailed`], [`Pipeline::scan_sources_detailed`], [`Pipeline::scan_source_detailed_resuming`], [`Pipeline::scan_sessions`] (uncontrolled capacity fallback) |
//! | Bound | [`Pipeline::scan_sources_controlled`], [`Pipeline::scan_root_controlled`], [`Pipeline::scan_source_resuming_controlled`] with [`ScanControl`] |
//! | Consume | [`SourceScan`], [`ActionFinding`], [`SourceScan::action_records_v2`], [`Pipeline::read_session_records`], [`Event3Record`], [`HooksRecordV1`] |
//!
//! Pipeline results come back as values. Scans are stateless except for an
//! explicit [`ResumeToken`]; the host owns delivery, persistence, retry and
//! process exit. No library path reads the process environment, prints or
//! exits: hosts pass discovery roots ([`DiscoveryRoot`], [`ProfileRoots`]) and
//! per-pipeline [`RiskThresholds`] explicitly. Replay identity is conditional,
//! so retain coordinate fallbacks bound to exact source identity. The
//! `*_controlled` scans stop cooperatively at a host deadline or cancellation
//! flag and return finished work plus a [`ScanStop`] reason. Scan paths never
//! write to stderr. `docs/embedding.md` indexes each supported item;
//! re-exports are not a lower-level plugin ABI.
//!
//! Optional features add surfaces outside the default API:
//!
//! - `opencode-sqlite`: OpenCode SQLite acquisition.
//! - `local-event-feed`: `LocalEventFeed`, bounded reads of a local Event 3
//!   JSONL file.
//! - `hooks-record-feed` (unstable): `HooksRecordFeed`, incremental Hooks
//!   JSONL polling.
//! - `investigation` (unstable): `investigation`, read-only contextual
//!   lookups for an Event 3 detection.
//! - `hooks` (not an embedding API): `hooks`, the pre-execution engine
//!   behind `telltale hooks`. Like every feature, it is off by default.
//! - `cli-seams` (not an API): implementation seams shared with the
//!   `telltale` executable.
//!
//! ```no_run
//! use telltale_core::{DetailedEvaluationOptions, Pipeline, PipelineError};
//!
//! let pipeline = Pipeline::builder().build()?;
//! let options = DetailedEvaluationOptions::default();
//! for scan in pipeline.scan_root_detailed(std::path::Path::new("tests/fixtures/session_stores"), &options)? {
//!     for action in &scan.action_findings {
//!         println!("{}: {:?}", scan.source.source_id, action.rule_ids());
//!     }
//! }
//! # Ok::<(), PipelineError>(())
//! ```

#![warn(missing_docs)]

use rule_resolution::{
    BundledFailure, ContentFailure, InputName, NoRuleDocuments, RuleContent, RuleTier,
    resolve_rule_content,
};
pub use rule_resolution::{RuleContentError, RuleContentErrorCode, SkippedOverride};
use telltale_rules::package::CommunityRules;
pub use telltale_rules::package::{COMMUNITY_PACKAGE_ID, RulePackageSummary};
use telltale_rules::{CompiledRuleSet, LoadedRules, RuleLoadMode};

/// Not an API: the canonical source runtime shared with the `telltale`
/// executable. Public only with the `cli-seams` feature.
#[cfg(feature = "cli-seams")]
#[allow(missing_docs)]
pub mod canonical_runtime;
#[cfg(not(feature = "cli-seams"))]
#[allow(dead_code)]
mod canonical_runtime;
/// Not an embedding API: the pre-execution engine behind `telltale hooks`.
#[cfg(feature = "hooks")]
#[allow(missing_docs)]
pub mod hooks;
/// Unstable incremental Hooks JSONL polling; see `docs/embedding.md`.
#[cfg(feature = "hooks-record-feed")]
pub mod hooks_record_feed;
#[cfg(not(feature = "hooks-record-feed"))]
#[allow(dead_code)]
mod hooks_record_feed;
/// Not an API: the scan-local MCP inventory composition used by the
/// `telltale` executable. Public only with the `cli-seams` feature.
#[cfg(feature = "cli-seams")]
#[allow(missing_docs)]
pub mod inventory;
#[cfg(not(feature = "cli-seams"))]
#[allow(dead_code)]
mod inventory;
/// Unstable read-only contextual investigation of an Event 3 detection.
#[cfg(feature = "investigation")]
#[allow(missing_docs)]
pub mod investigation;
#[cfg(not(feature = "investigation"))]
#[allow(dead_code)]
mod investigation;
/// Bounded, read-only reads of a local Event 3 JSONL file.
#[cfg(feature = "local-event-feed")]
pub mod local_event_feed;
#[cfg(not(feature = "local-event-feed"))]
#[allow(dead_code)]
mod local_event_feed;
/// Not an API: producer provenance assembly from a CLI-resolved rule set.
/// Public only with the `cli-seams` feature.
#[cfg(feature = "cli-seams")]
#[allow(missing_docs)]
pub mod provenance;
#[cfg(not(feature = "cli-seams"))]
#[allow(dead_code)]
mod provenance;
/// Not an API: the tiered rule content resolution shared with the `telltale`
/// executable. Public only with the `cli-seams` feature.
#[cfg(feature = "cli-seams")]
#[allow(missing_docs)]
pub mod rule_resolution;
#[cfg(not(feature = "cli-seams"))]
#[allow(dead_code)]
mod rule_resolution;
mod session_records;
/// Not an API: owner-only private storage and administrator-only trust
/// checks shared with the `telltale` executable.
#[cfg(all(windows, feature = "cli-seams"))]
#[allow(missing_docs)]
pub mod windows_security;
#[cfg(all(windows, not(feature = "cli-seams")))]
#[allow(dead_code)]
mod windows_security;

pub use session_records::{
    DEFAULT_SESSION_RECORD_MAX_BYTES, DEFAULT_SESSION_RECORD_MAX_RECORDS,
    DEFAULT_SESSION_RECORD_MAX_TOTAL_BYTES, MAX_SESSION_RECORD_BYTES,
    MAX_SESSION_RECORD_MAX_RECORDS, MAX_SESSION_RECORD_MAX_TOTAL_BYTES,
    MAX_SESSION_RECORD_SOURCE_BYTES, MIN_SESSION_RECORD_BYTES, SESSION_RECORD_CURSOR_CHANGED,
    SessionRecord, SessionRecordContent, SessionRecordInjection, SessionRecordKind,
    SessionRecordOptions, SessionRecordPage, SessionRecordReadError, SessionRecordText,
    read_session_records,
};

#[cfg(feature = "hooks-record-feed")]
pub use hooks_record_feed::{
    HooksRecordBatch, HooksRecordCursor, HooksRecordFeed, HooksRecordFeedConfig,
    HooksRecordFeedError, HooksRecordRejection,
};
#[cfg(feature = "local-event-feed")]
pub use local_event_feed::{
    FeedBatch, FeedLimits, LocalEventFeed, LocalEventFeedConfig, LocalEventFeedError,
    LocalEventFeedErrorCode,
};
#[cfg(any(feature = "local-event-feed", feature = "hooks-record-feed"))]
pub use local_event_feed::{FeedNotice, FeedNoticeCode, StartupMode};
#[cfg(feature = "local-event-feed")]
pub use telltale_sources::paths::{PathDefaults, PathProfile};

pub use canonical_runtime::FailureStage as SourceFailureStage;
pub use inventory::{
    AgentInstallObservation, InstallConfidence, InstallInventoryContext, InstallInventorySnapshot,
    InstallSignal, McpConfigInput, McpInventoryInput, McpInventoryObservation, McpInventoryState,
    McpServerInventory, collect_install_inventory_with_context,
    collect_install_inventory_with_sources, collect_mcp_inventory, discover_mcp_inventory_servers,
    snapshot_to_event,
};
pub use provenance::{DEFAULT_INSTALL_INVENTORY_INTERVAL_SECONDS, ProducerProvenanceOptions};
pub use telltale_detect::v2::{ProcessingError, RuleCompileError, SessionScoring};
pub use telltale_schema::clients::{ClientId, SourceKind};
pub use telltale_schema::event::{
    Event, Event3ConsumerError, Event3Record, Evidence, OperationalAlertConfig, ProcessContext,
    ResponseMetadata, TimelineAnchor, path_hash,
};
pub use telltale_schema::observation::{
    BoundDimension, BoundedTarget, CanonicalBoundContext, CanonicalFieldCategory, ObservationError,
    ObservationFamily, ObservationStage, ValidationCode,
};
pub use telltale_schema::provenance::{
    Event3ContractIdentity, ProducerFeatureSwitches, ProducerOperationalAlertThresholds,
    ProducerProvenanceError, ProducerProvenanceManifestV1, ProducerRiskThresholds,
    ProducerRuleProvenance, ProducerSuppressionProvenance, ProducerSuppressionState,
};
pub use telltale_schema::scoring::{
    RiskAccountingError, RiskContribution, RiskContributionType, RiskThresholds,
};
pub use telltale_schema::source::Source;
pub use telltale_sources::acquisition::{
    AcquisitionError, BoundedReadError, BoundedUnit, QuarantinedUnit,
};
pub use telltale_sources::acquisition::{SourceRetry, UnreadableSource};
pub use telltale_sources::discovery::{
    DiscoveryError, DiscoveryRoot, ProfileRoots, discover_sources, discover_sources_best_effort,
    discover_watch_roots_for_clients, profile_setting_names,
};

use sha2::{Digest, Sha256};
use telltale_sources::acquisition::{
    RESUMABLE_SOURCES, ResumeDescriptor, ResumePosition, resume_descriptor,
};

pub use telltale_detect::v2::{
    ActionContextEntry, ActionContextKind, ActionContribution, ActionCoordinate, ActionEvidence,
    ActionFinding, ActionFindingKind, ActionRemainder, CanonicalActionFinding, ContextOptions,
    DEFAULT_ACTION_DOWNLOAD_LINK_SCORE, DetailedEvaluationOptions, EvaluationCompletion,
    OutputOmissions, ReplayIdentity, ScanControl, ScanStop, SemanticProvenance, SessionRecordLink,
    Severity, VisibilityLimit,
};
mod action_record;
mod rule_catalog;
pub use rule_catalog::{
    RuleCatalogEntry, RuleCatalogKind, bundled_rule_catalog, rule_catalog_document,
};
pub use telltale_schema::action_record::{
    ACTION_RECORD_MAX_INPUT_BYTES, ACTION_RECORD_V1_ID, ACTION_RECORD_V1_SCHEMA,
    ActionRecordContext, ActionRecordContribution, ActionRecordError, ActionRecordErrorCategory,
    ActionRecordEvidence, ActionRecordFinding, ActionRecordHighlight, ActionRecordV1,
    DeliveryCheck, DeliveryNews,
};
pub use telltale_schema::action_record_v2::{
    ACTION_RECORD_V2_ID, ACTION_RECORD_V2_SCHEMA, ActionRecordV2,
};
pub use telltale_schema::destination_facts::DestinationFacts;
pub use telltale_schema::effective_configuration::{
    AppliedOverrideV1, DefinitionKindV1, DisabledByV1, DocumentKindV1,
    EFFECTIVE_CONFIGURATION_MAX_INPUT_BYTES, EFFECTIVE_CONFIGURATION_V1_ID,
    EFFECTIVE_CONFIGURATION_V1_SCHEMA, EffectiveConfigurationError, EffectiveConfigurationV1,
    EffectiveDefinitionV1, EffectiveDocumentV1, EffectivePackageV1, PackageOriginV1, RuleTierV1,
};
/// The Hooks record v1 wire vocabulary: the nested types of [`HooksRecordV1`].
pub use telltale_schema::hooks_record;
pub use telltale_schema::hooks_record::{
    HOOKS_RECORD_MAX_INPUT_BYTES, HOOKS_RECORD_V1_ID, HOOKS_RECORD_V1_SCHEMA, HooksRecordError,
    HooksRecordErrorCategory, HooksRecordKind, HooksRecordV1,
};
pub use telltale_schema::rule_catalog::{
    RULE_CATALOG_V2_ID, RULE_CATALOG_V2_SCHEMA, RuleCatalogEntryV2, RuleCatalogError,
    RuleCatalogLogSourceV2, RuleCatalogRelatedV2, RuleCatalogV2,
};

type SourceOutcome = Result<canonical_runtime::SourceResult, canonical_runtime::SourceFailure>;

fn current_rfc3339() -> Result<String, time::error::Format> {
    time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339)
}

/// Returned failures of pipeline construction and batch scanning.
///
/// `Send + Sync`. Display and Debug render closed codes and never include
/// paths, configuration, or source text. Every cause is a typed, closed value:
/// `Error::source()` returns it ([`RuleContentError`] or [`RuleCompileError`]
/// directly for a compilation failure).
/// Source-processing failures instead become per-source `scanner_error` events.
#[non_exhaustive]
pub enum PipelineError {
    /// Checked discovery could not complete; no partial listing is scanned.
    Discovery(DiscoveryError),
    /// The batch UTC clock could not be formatted as an observation time.
    Clock(ClockError),
    /// The batch observation time failed canonical validation, not a source failure.
    Observation(ObservationError),
    /// Rule documents, policy, or canonical compilation were rejected.
    Compilation(CompilationError),
    /// No rule documents were supplied after disabling bundled defaults.
    InvalidConfiguration,
    /// Accepted rule content and policy left no effective rule, so the
    /// pipeline would detect nothing. Never built as an empty rule set.
    EmptyRuleSet,
    /// Detailed-scan options failed their closed bounds.
    InvalidOptions,
    /// A resume token does not belong to the supplied source, or the source is
    /// not resumable. Rejected before any source I/O.
    InvalidResumeToken,
    /// [`Pipeline::read_session_records`] failed; the error is a closed code
    /// that carries no session content or host path.
    SessionRecords(session_records::SessionRecordReadError),
    /// [`PipelineBuilder::risk_thresholds`] bands decrease somewhere: they
    /// must satisfy `low <= medium <= high <= critical`.
    InvalidRiskThresholds,
}

impl std::fmt::Display for PipelineError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Discovery(_) => "pipeline_discovery_failed",
            Self::Clock(_) => "pipeline_clock_failed",
            Self::Observation(_) => "pipeline_observation_failed",
            Self::Compilation(_) => "pipeline_compilation_failed",
            Self::InvalidConfiguration => "pipeline_no_rule_documents",
            Self::EmptyRuleSet => "pipeline_empty_rule_set",
            Self::InvalidOptions => "pipeline_invalid_options",
            Self::InvalidResumeToken => "pipeline_invalid_resume_token",
            Self::SessionRecords(_) => "pipeline_session_records_failed",
            Self::InvalidRiskThresholds => "pipeline_invalid_risk_thresholds",
        })
    }
}

impl std::fmt::Debug for PipelineError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, formatter)
    }
}

impl std::error::Error for PipelineError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Discovery(error) => Some(error),
            Self::Clock(error) => Some(error),
            Self::Compilation(error) => Some(error.cause()),
            Self::SessionRecords(error) => Some(error),
            Self::Observation(error) => Some(error),
            Self::InvalidConfiguration
            | Self::EmptyRuleSet
            | Self::InvalidOptions
            | Self::InvalidResumeToken
            | Self::InvalidRiskThresholds => None,
        }
    }
}

impl From<DiscoveryError> for PipelineError {
    fn from(source: DiscoveryError) -> Self {
        Self::Discovery(source)
    }
}

impl From<ObservationError> for PipelineError {
    fn from(source: ObservationError) -> Self {
        Self::Observation(source)
    }
}

impl From<time::error::Format> for PipelineError {
    fn from(source: time::error::Format) -> Self {
        Self::Clock(ClockError(source))
    }
}

impl From<RuleCompileError> for PipelineError {
    fn from(source: RuleCompileError) -> Self {
        Self::Compilation(CompilationError::RuleCompile(source))
    }
}

impl From<RuleContentError> for PipelineError {
    fn from(source: RuleContentError) -> Self {
        Self::Compilation(CompilationError::RuleContent(source))
    }
}

impl From<EffectiveConfigurationError> for PipelineError {
    fn from(source: EffectiveConfigurationError) -> Self {
        Self::Compilation(CompilationError::EffectiveConfiguration(source))
    }
}

impl From<BundledContentError> for PipelineError {
    fn from(source: BundledContentError) -> Self {
        Self::Compilation(CompilationError::BundledContent(source))
    }
}

/// The batch clock could not be formatted as an RFC 3339 observation time.
/// Displays the closed code `clock_format_failed`; the formatter's error is
/// its `source()`.
pub struct ClockError(time::error::Format);

impl std::fmt::Display for ClockError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("clock_format_failed")
    }
}

impl std::fmt::Debug for ClockError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, formatter)
    }
}

impl std::error::Error for ClockError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// Why compilation was rejected. Closed and content-free: no variant carries
/// host text, rule text or a path beyond the input labels of
/// [`RuleContentError`]. Displays the cause's closed code.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CompilationError {
    /// Supplied rule content, packages, overrides or policy were rejected.
    RuleContent(RuleContentError),
    /// Canonical compilation rejected the loaded rule content.
    RuleCompile(RuleCompileError),
    /// Content shipped with this build failed to load or encode.
    BundledContent(BundledContentError),
    /// The effective configuration document failed its own schema.
    EffectiveConfiguration(EffectiveConfigurationError),
}

impl CompilationError {
    fn cause(&self) -> &(dyn std::error::Error + 'static) {
        match self {
            Self::RuleContent(error) => error,
            Self::RuleCompile(error) => error,
            Self::BundledContent(error) => error,
            Self::EffectiveConfiguration(error) => error,
        }
    }
}

impl std::fmt::Display for CompilationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self.cause(), formatter)
    }
}

impl std::error::Error for CompilationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.cause())
    }
}

/// Content shipped with this build that failed to load or encode. A
/// release defect, never caused by host input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BundledContentError {
    /// The bundled process-chain rules did not load (`bundled_process_chain_invalid`).
    ProcessChainRules,
    /// A rule catalog would exceed its entry bound (`catalog_exceeds_bounds`).
    CatalogExceedsBounds,
    /// The bundled core rules did not load (`bundled_default_rules_invalid`).
    DefaultRules,
    /// The embedded community rule package did not load
    /// (`bundled_community_package_invalid`).
    CommunityPackage,
}

impl BundledContentError {
    /// Stable text for the code, for logs and metrics.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProcessChainRules => "bundled_process_chain_invalid",
            Self::CatalogExceedsBounds => "catalog_exceeds_bounds",
            Self::DefaultRules => "bundled_default_rules_invalid",
            Self::CommunityPackage => "bundled_community_package_invalid",
        }
    }
}

impl std::fmt::Display for BundledContentError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl std::error::Error for BundledContentError {}

/// One source's detailed scan: canonical action findings beside its
/// session-scoped Event 3 events, with a typed outcome.
#[non_exhaustive]
pub struct SourceScan {
    /// The scanned source, exactly as supplied or discovered.
    pub source: Source,
    /// Session-scoped Event 3 events: detections, activity, and on failure a
    /// single `scanner_error`.
    pub events: Vec<Event>,
    /// One canonical finding per matching action, in source order. Empty when
    /// the source failed.
    pub action_findings: Vec<ActionFinding>,
    /// Semantic identity of the evaluation; `None` when the source failed.
    pub semantic_provenance: Option<SemanticProvenance>,
    /// Whether enabled rules could observe their targets; `None` when the
    /// source failed. Reasons are in [`SourceScan::visibility_limits`].
    pub completion: Option<EvaluationCompletion>,
    coverage: Option<SourceCoverage>,
    failure: Option<SourceScanFailure>,
    visibility_limits: Vec<VisibilityLimit>,
    quarantined: Vec<QuarantinedUnit>,
    bounded: Vec<BoundedUnit>,
    resume_token: Option<ResumeToken>,
    interruption: Option<ScanStop>,
    omissions: OutputOmissions,
}

/// The outcome of a batch scanned under [`ScanControl`]: every source either
/// finished, was interrupted, or was not started. A stop is not an error.
#[non_exhaustive]
pub struct ControlledScan {
    /// Scans of the sources processed, in input order. When `stopped` is set,
    /// one may be interrupted ([`SourceScan::interruption`]): the last that was
    /// started, and session files over 128 MiB are started after all others.
    /// Every other one ran to its end, which may be a failure
    /// ([`SourceScan::failure`]); read each outcome. A later scan of an
    /// interrupted source reads its selection again, so its findings,
    /// quarantined and bounded units can repeat:
    /// [`ActionRecordV2::check_delivered`] recognizes the findings.
    pub scans: Vec<SourceScan>,
    /// Why the batch stopped early; `None` when every source was processed.
    pub stopped: Option<ScanStop>,
    /// Sources not started because the batch stopped, in input order. Scan
    /// them later; nothing about them was read or evaluated.
    pub not_started: Vec<Source>,
}

/// Token family and version. The source ID of a resumable source follows,
/// then its adapter's position text and the binding.
const RESUME_TOKEN_VERSION: &str = "resume:v1:";

/// Opaque, versioned position after a successful scan of a resumable source
/// (`opencode.sqlite` today). It is bound to one source, carries a monotone
/// checkpoint and (for unfinished v2 windows) a separate raw cut, and contains
/// no path or content. Persist [`ResumeToken::as_str`] only after durably
/// accepting that scan's findings, and pass the parsed token to
/// [`Pipeline::scan_source_detailed_resuming`].
#[derive(Clone)]
pub struct ResumeToken {
    text: String,
    binding: String,
    source_id: &'static str,
    position: ResumePosition,
    /// What the next window of a backlog begins with. It only saves time: it is no part
    /// of the text, and a token without it means the same.
    window: canonical_runtime::WindowSize,
}

/// The text holds all that a token means.
impl PartialEq for ResumeToken {
    fn eq(&self, other: &Self) -> bool {
        self.text == other.text
    }
}

impl Eq for ResumeToken {}

/// Without the window size, so that equal tokens show the same.
impl std::fmt::Debug for ResumeToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ResumeToken")
            .field("text", &self.text)
            .field("binding", &self.binding)
            .field("source_id", &self.source_id)
            .field("position", &self.position)
            .finish()
    }
}

impl ResumeToken {
    fn new(descriptor: &ResumeDescriptor, binding: String, position: ResumePosition) -> Self {
        Self {
            text: format!(
                "{RESUME_TOKEN_VERSION}{}:{}:{binding}",
                descriptor.source_id(),
                descriptor.encode(position)
            ),
            binding,
            source_id: descriptor.source_id(),
            position,
            window: canonical_runtime::WindowSize::default(),
        }
    }

    /// A token from before the first message of `source`, for a host that has not read
    /// it yet and wants all that it holds. A scan without a token begins with the newest
    /// messages, and later ones do not go back to the older ones.
    ///
    /// Scan with it like with any other token, and go on until a scan was not
    /// interrupted ([`SourceScan::interruption`]) and says that
    /// [`SourceScan::backlog_unfinished`] is `false`: that reads the whole store, one
    /// window for each scan. A scan that was interrupted, or that found no message to go
    /// on from, gives this token back, and `backlog_unfinished` is `false` for it.
    /// `None` for a source that has no tokens.
    pub fn from_earliest(source: &Source) -> Option<Self> {
        let descriptor = resume_descriptor(source)?;
        let position = descriptor.earliest();
        Some(Self::new(descriptor, resume_binding(source), position))
    }

    /// The stable text form for host persistence.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Parse a persisted token. Unknown versions and malformed text are errors.
    pub fn parse(text: &str) -> Result<Self, ResumeTokenError> {
        let rest = text
            .strip_prefix(RESUME_TOKEN_VERSION)
            .ok_or(ResumeTokenError)?;
        let (descriptor, rest) = RESUMABLE_SOURCES
            .iter()
            .find_map(|descriptor| {
                rest.strip_prefix(descriptor.source_id())
                    .and_then(|rest| rest.strip_prefix(':'))
                    .map(|rest| (*descriptor, rest))
            })
            .ok_or(ResumeTokenError)?;
        let (position, binding) = rest.rsplit_once(':').ok_or(ResumeTokenError)?;
        let position = descriptor.decode(position).ok_or(ResumeTokenError)?;
        if binding.len() != 64
            || !binding
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(ResumeTokenError);
        }
        Ok(Self::new(descriptor, binding.to_owned(), position))
    }
}

impl std::fmt::Display for ResumeToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.text)
    }
}

/// A persisted resume token could not be parsed. Renders a closed code only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResumeTokenError;

impl std::fmt::Display for ResumeTokenError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("invalid_resume_token")
    }
}

impl std::error::Error for ResumeTokenError {}

/// The selected stream's high-water, never earlier than a token of the same
/// stream or of one it supersedes. Another token does not bound it; when the
/// selected stream reported nothing yet, the resumed token is returned unchanged.
/// A store read to its end whose newest message is dated before 1970 has none.
fn resume_token(
    source: &Source,
    progress: telltale_sources::acquisition::AcquisitionProgress,
    resumed_from: Option<ResumePosition>,
) -> Option<ResumeToken> {
    let descriptor = resume_descriptor(source)?;
    let stream = progress.stream()?;
    let high_water = progress.high_water();
    let continue_after = if progress.is_cut() {
        Some(high_water?)
    } else {
        None
    };
    // Only the checkpoint is clamped. A cut's raw continuation remains in its
    // position, including when it falls inside unfinished overlap below it.
    let prior = resumed_from
        .filter(|resumed| {
            resumed.stream == stream || descriptor.superseded_by(stream).contains(&resumed.stream)
        })
        .map(|resumed| resumed.checkpoint);
    match high_water.max(prior) {
        // No token can name it, and every later message is after it. The earliest
        // position is before all of them, so it stays.
        Some(..0) if continue_after.is_none() => {
            let earliest = resumed_from.filter(|resumed| *resumed == descriptor.earliest());
            unchanged_resume_token(source, earliest)
        }
        Some(checkpoint) => Some(ResumeToken::new(
            descriptor,
            resume_binding(source),
            ResumePosition {
                stream,
                checkpoint,
                draining: continue_after.is_some(),
                continue_after,
            },
        )),
        None => resumed_from
            .map(|resumed| ResumeToken::new(descriptor, resume_binding(source), resumed)),
    }
}

/// The token a scan resumed from, re-issued unchanged: an interrupted scan
/// must not advance past work it did not finish.
fn unchanged_resume_token(
    source: &Source,
    resumed_from: Option<ResumePosition>,
) -> Option<ResumeToken> {
    let descriptor = resume_descriptor(source)?;
    resumed_from.map(|position| ResumeToken::new(descriptor, resume_binding(source), position))
}

/// Source binding for resume tokens: length-framed client, source identity, and
/// the exact platform-native path. Distinct paths never share a binding, even
/// when their lossy UTF-8 renderings collide. No raw path is retained.
fn resume_binding(source: &Source) -> String {
    use sha2::{Digest, Sha256};
    let path = native_path_bytes(&source.path);
    let mut hasher = Sha256::new();
    for part in [
        b"telltale.resume.v1".as_slice(),
        source.client.as_str().as_bytes(),
        source.source_id.as_bytes(),
        path.0.as_bytes(),
        &path.1,
    ] {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    hex::encode(hasher.finalize())
}

/// Path encoding tag and exact bytes: Unix bytes, or Windows UTF-16LE units.
fn native_path_bytes(path: &std::path::Path) -> (&'static str, Vec<u8>) {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        ("unix-bytes", path.as_os_str().as_bytes().to_vec())
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        (
            "windows-utf16le",
            path.as_os_str()
                .encode_wide()
                .flat_map(u16::to_le_bytes)
                .collect(),
        )
    }
    #[cfg(not(any(unix, windows)))]
    {
        ("utf8", path.to_string_lossy().into_owned().into_bytes())
    }
}

/// How much of one successfully scanned source was evaluated.
///
/// This is acquisition scope, not rule visibility: `completion` separately
/// reports whether enabled rules could observe their targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SourceCoverage {
    /// Every countable native unit of the acquired read was evaluated. File
    /// reads cover the acquired byte stream, not an atomic filesystem revision.
    WholeSource,
    /// A bounded selection or quarantined native units left evidence unevaluated.
    /// No finding is not evidence about excluded units or unselected history;
    /// a later bounded scan may no longer select an earlier action.
    Partial,
}

/// Typed, content-free reason one source produced a `scanner_error` and no
/// successful findings. Debug renders closed codes only, never paths or content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SourceScanFailure {
    stage: SourceFailureStage,
    acquisition: Option<AcquisitionError>,
    processing: Option<telltale_detect::v2::ProcessingError>,
    unreadable: Option<UnreadableSource>,
}

impl SourceScanFailure {
    /// The pipeline stage that failed.
    pub fn stage(&self) -> SourceFailureStage {
        self.stage
    }
    /// Present only for acquisition failures.
    pub fn acquisition_error(&self) -> Option<AcquisitionError> {
        self.acquisition
    }
    /// Closed reason a processing stage failed, such as
    /// `canonical_processing_bounds`; `None` for acquisition failures.
    pub fn processing_code(&self) -> Option<&'static str> {
        self.processing
            .map(telltale_detect::v2::ProcessingError::code)
    }
    /// Why the source could not be read at all, such as a lock or a missing file.
    /// `None` for a source that was read, and refused or not evaluated for what it
    /// holds.
    pub fn unreadable(&self) -> Option<UnreadableSource> {
        self.unreadable
    }
    /// When it can help to scan the source again. Keep the resume token you have
    /// until a scan succeeds.
    pub fn retry(&self) -> SourceRetry {
        let refused = self.stage == SourceFailureStage::SourceScope;
        if refused && self.unreadable.is_none() {
            return SourceRetry::NotAsAsked;
        }
        SourceRetry::of(self.acquisition, self.unreadable)
    }
    /// The closed code carried by the source's Event 3 `scanner_error`.
    pub fn code(&self) -> &'static str {
        self.stage.code()
    }
    /// Whether evaluation or projection exceeded a per-source capacity: the
    /// work budget, retained bytes or projection items. Only such a failure of
    /// a detailed scan may fall back to [`Pipeline::scan_sessions`]. Other
    /// failures do not come from action capacity, so the session scan is no
    /// fallback for them.
    pub fn capacity_exceeded(&self) -> bool {
        matches!(
            self.stage,
            SourceFailureStage::Evaluation | SourceFailureStage::Projection
        ) && self.processing == Some(telltale_detect::v2::ProcessingError::Bounds)
    }
}

impl SourceScan {
    /// Evaluated acquisition scope; `None` exactly when the source failed.
    pub fn coverage(&self) -> Option<SourceCoverage> {
        self.coverage
    }

    /// Closed reasons for `VisibilityLimited` completion, in stable order. Empty
    /// for `Complete` and for failed sources.
    pub fn visibility_limits(&self) -> &[VisibilityLimit] {
        &self.visibility_limits
    }

    /// Native units this successful scan excluded because their own values
    /// exceed a size bound or are invalid, or did not evaluate completely because
    /// the source ran out of evaluation work, by coordinates only. A unit with an
    /// `unusable_…` code was evaluated without the value the code names (see
    /// [`QuarantinedUnit::code`]). Every other unit was evaluated; progress
    /// covers these units, so rescanning will not retry them. Empty for failed
    /// sources. The IDs are as the source wrote them: see [`QuarantinedUnit`]
    /// before you log them.
    pub fn quarantined(&self) -> &[QuarantinedUnit] {
        &self.quarantined
    }

    /// Native units this successful scan evaluated with over-bound tool
    /// values replaced: one entry per unit, field and bound, by coordinates
    /// only. Their other values were evaluated; coverage is `Partial`.
    /// Empty for failed sources.
    pub fn bounded_units(&self) -> &[BoundedUnit] {
        &self.bounded
    }

    /// Typed failure; `Some` exactly when the source failed. Prefer this over
    /// matching Event 3 `event_type` strings or inferring from `completion`.
    pub fn failure(&self) -> Option<&SourceScanFailure> {
        self.failure.as_ref()
    }

    /// Position to resume this source from, after a successful scan of a
    /// resumable source; `None` for other sources, on failure, or when nothing
    /// has been read yet. Never earlier than the token the scan resumed from.
    /// An interrupted scan returns the token it resumed from unchanged (or
    /// `None` after a bootstrap read), so the next scan replays the
    /// interrupted work, including sessions that finished before the stop:
    /// [`ActionRecordV2::check_delivered`] recognizes them. A deadline too short for the source
    /// stops at the same place every time; increase it to make progress.
    pub fn resume_token(&self) -> Option<&ResumeToken> {
        self.resume_token.as_ref()
    }

    /// Whether the source holds messages that are newer than what was read so far:
    /// one scan reads a bounded part of an OpenCode store, the oldest first. The CLI
    /// warns of the same state as `source_backlog_unfinished`.
    ///
    /// Accept the findings, store [`Self::resume_token_to_store`], and scan again with
    /// [`Self::resume_token`] at once, without waiting for a change, until this is
    /// `false`. A scan that was interrupted says what the token it resumed from says, so
    /// `false` after one from [`ResumeToken::from_earliest`]: see [`Self::interruption`].
    /// `false` when there is no token: a scan that failed ([`Self::failure`]) says
    /// nothing of a backlog, so go on with the token you have.
    pub fn backlog_unfinished(&self) -> bool {
        let token = self.resume_token.as_ref();
        token.is_some_and(|token| token.position.draining)
    }

    /// Whether [`Self::resume_token`] is ahead of the host's clock `now`,
    /// because the store holds a message dated in the future. A scan resumed
    /// from such a token succeeds and selects nothing that is written before
    /// that time, so new activity is not evaluated. The CLI warns of the same
    /// state as `source_position_ahead_of_clock`.
    ///
    /// Do not store such a token but what [`Self::resume_token_to_store`] gives, which is
    /// never ahead. `false` when there is no token.
    pub fn resume_position_ahead_of(&self, now: std::time::SystemTime) -> bool {
        let now = now
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| {
                u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
            });
        self.resume_token.as_ref().is_some_and(|token| {
            resume_descriptor(&self.source).is_some_and(|descriptor| {
                descriptor.is_ahead_of(token.position.stream, token.position.checkpoint, now)
            })
        })
    }

    /// The token to store after this scan: [`Self::resume_token`], but at most as far as
    /// a later scan may begin. A message can be written after a scan and be dated before
    /// the last one it read. So a scan from this token reads again what is dated up to
    /// ten minutes before `now`, also in an unfinished backlog, which goes on from
    /// [`Self::resume_token`] without that overlap. `None` when there is no token.
    ///
    /// `now` is the host's clock from before the first of the scans that went on from
    /// each other in memory while [`Self::backlog_unfinished`]. With a later one, what
    /// was written during these scans can be missed.
    pub fn resume_token_to_store(&self, now: std::time::SystemTime) -> Option<ResumeToken> {
        let token = self.resume_token.as_ref()?;
        let since = now.duration_since(std::time::UNIX_EPOCH);
        let millis = since.map_or(0, |since| since.as_millis());
        let now = i64::try_from(millis).unwrap_or(i64::MAX);
        let descriptor = resume_descriptor(&self.source)?;
        let mut position = token.position;
        if position.checkpoint < 0 {
            // No text can name it, so the store is read again from its start.
            position = descriptor.earliest();
        }
        // The next scan takes the overlap from a checkpoint, but not from a cut, and goes
        // on strictly after that one.
        position.checkpoint = position.checkpoint.min(now);
        let overlap = telltale_sources::acquisition::OPENCODE_SQLITE_RESUME_OVERLAP_MS;
        let latest = now.saturating_sub(overlap).saturating_sub(1);
        position.continue_after = position.continue_after.map(|cut| cut.min(latest));
        Some(ResumeToken::new(
            descriptor,
            token.binding.clone(),
            position,
        ))
    }

    /// Set when [`ScanControl`] stopped this source before it finished. Only
    /// finalized work is reported: sessions evaluated before the stop keep
    /// their findings and events, unfinished sessions report nothing,
    /// coverage is [`SourceCoverage::Partial`], completion is
    /// `VisibilityLimited` with [`ScanStop::visibility_limit`], no action
    /// finding keeps a replay identity, and the resume token does not
    /// advance. When the finished sessions cannot be finalized within
    /// capacity, the scan still reports the stop, with no findings. A source
    /// whose failure does not depend on the stop reports that failure instead.
    pub fn interruption(&self) -> Option<ScanStop> {
        self.interruption
    }

    /// What this scan matched but does not show, because the source passed its
    /// bounds, and how many observations it did not read for actions
    /// ([`OutputOmissions::unread_observations`]). Rules, scores and chains come
    /// from every match found, also from those not shown. What the rules themselves did
    /// not read is not here but in [`Self::quarantined`], with the code
    /// `evaluation_capacity_exceeded`. Evidence alone leaves completion
    /// `Complete`; omitted action records make it `VisibilityLimited`
    /// ([`VisibilityLimit::ActionRecordsOmitted`]), and so do omitted process
    /// events ([`VisibilityLimit::ProcessEventsOmitted`]). Empty for failed
    /// sources.
    pub fn omissions(&self) -> OutputOmissions {
        self.omissions
    }

    fn set_next_window(&mut self, window: canonical_runtime::WindowSize) {
        if let Some(token) = &mut self.resume_token {
            token.window = window;
        }
    }

    /// A source stopped before any of it was read.
    fn not_started(
        source: Source,
        stop: ScanStop,
        semantic_provenance: SemanticProvenance,
        resumed_from: Option<ResumePosition>,
    ) -> Self {
        Self {
            events: Vec::new(),
            action_findings: Vec::new(),
            semantic_provenance: Some(semantic_provenance),
            completion: Some(EvaluationCompletion::VisibilityLimited),
            coverage: Some(SourceCoverage::Partial),
            failure: None,
            visibility_limits: vec![stop.visibility_limit()],
            quarantined: Vec::new(),
            bounded: Vec::new(),
            resume_token: unchanged_resume_token(&source, resumed_from),
            interruption: Some(stop),
            omissions: OutputOmissions::default(),
            source,
        }
    }

    fn from_result(
        source: Source,
        result: SourceOutcome,
        resumed_from: Option<ResumePosition>,
    ) -> Self {
        // A projection that links a detection to an invalid observation
        // identity fails the whole source closed.
        let success = result.and_then(|result| {
            if result.occurrences.iter().all(|occurrence| {
                telltale_schema::observation::valid_observation_id(&occurrence.observation_id)
            }) {
                Ok(result)
            } else {
                Err(canonical_runtime::SourceFailure {
                    stage: canonical_runtime::FailureStage::Projection,
                    progress: result.progress,
                    acquisition: None,
                    processing: Some(telltale_detect::v2::ProcessingError::Projection),
                    unreadable: None,
                })
            }
        });
        match success {
            Ok(result) => Self {
                events: result.events,
                action_findings: result.action_findings,
                semantic_provenance: Some(result.semantic_provenance),
                completion: Some(result.completion),
                coverage: Some(match result.accounting.coverage {
                    telltale_sources::acquisition::AccountingCoverage::CompleteSource => {
                        SourceCoverage::WholeSource
                    }
                    telltale_sources::acquisition::AccountingCoverage::PartialSource => {
                        SourceCoverage::Partial
                    }
                }),
                failure: None,
                visibility_limits: result.visibility_limits,
                quarantined: result.quarantined,
                bounded: result.bounded,
                resume_token: if result.interruption.is_some() {
                    unchanged_resume_token(&source, resumed_from)
                } else {
                    resume_token(&source, result.progress, resumed_from)
                },
                interruption: result.interruption,
                omissions: result.omissions,
                source,
            },
            Err(error) => Self {
                events: vec![error.event(&source)],
                source,
                action_findings: Vec::new(),
                semantic_provenance: None,
                completion: None,
                coverage: None,
                failure: Some(SourceScanFailure {
                    stage: error.stage,
                    acquisition: error.acquisition,
                    processing: error.processing,
                    unreadable: error.unreadable,
                }),
                visibility_limits: Vec::new(),
                quarantined: Vec::new(),
                bounded: Vec::new(),
                resume_token: None,
                interruption: None,
                omissions: OutputOmissions::default(),
            },
        }
    }
}

/// The compiled rule plan and optional process pack one scan evaluates.
type Semantics<'a> = (
    &'a telltale_detect::v2::RuleV1CompatibilityPlan,
    Option<&'a telltale_rules::process_chain::CompiledProcessChainRules>,
);

/// A compiled detection pipeline: bundled (and optional custom) rules, ready
/// to evaluate supported session stores through canonical acquisition.
pub struct Pipeline {
    /// Every loaded definition before policy, for the rule catalog.
    content: LoadedRules,
    rule_set: CompiledRuleSet,
    /// Canonical semantics compiled once in `build`; content they reject never
    /// becomes a `Pipeline`.
    canonical: telltale_detect::v2::RuleV1CompatibilityPlan,
    /// The bundled process pack, loaded on first opt-in use and then reused.
    process_rules: std::sync::OnceLock<telltale_rules::process_chain::CompiledProcessChainRules>,
    /// Identity of every rule package in `rule_set`, in load order.
    rule_packages: Vec<RulePackageSummary>,
    /// The tier and source of every definition in `content`.
    provenance: Vec<rule_resolution::RuleProvenance>,
    /// The builder's text inputs, for the effective configuration; empty for
    /// a pipeline over rule files.
    documents: Vec<EffectiveDocumentV1>,
    /// Override entries skipped because `skip_unknown_override_rules(true)`
    /// was set and no loaded rule or chain modifier matched their `rule_id`.
    skipped_overrides: Vec<SkippedOverride>,
    /// Event 3 severity bands for every event this pipeline projects.
    risk_thresholds: RiskThresholds,
    max_source_bytes: Option<u64>,
}

/// Builder for [`Pipeline`]. It includes bundled core rules and the embedded
/// community package, and makes supplied packages and rule documents
/// additive. Organization rule documents may replace a same-ID definition and
/// override documents tune rules, as the CLI's `organization-rules.d` and
/// `overrides.d` do, through the CLI's own tier resolution. Every input is
/// text; the builder reads no configuration directory.
#[derive(Default)]
pub struct PipelineBuilder {
    extra_rule_documents: Vec<String>,
    /// (label, text) in call order.
    organization_documents: Vec<(Option<String>, String)>,
    override_documents: Vec<(Option<String>, String)>,
    rule_packages: Vec<String>,
    policy_document: Option<String>,
    custom_only: bool,
    without_community: bool,
    skip_unknown_overrides: bool,
    risk_thresholds: RiskThresholds,
    max_source_bytes: Option<u64>,
    session_scoring: SessionScoring,
}

impl Pipeline {
    /// A builder with the bundled core rules and the embedded community
    /// package. Build once and share the immutable pipeline across threads.
    pub fn builder() -> PipelineBuilder {
        PipelineBuilder::default()
    }

    /// The Event 3 severity bands this pipeline projects with.
    pub fn risk_thresholds(&self) -> RiskThresholds {
        self.risk_thresholds
    }

    /// Number of enabled, compiled rules in this pipeline.
    pub fn rule_count(&self) -> usize {
        self.rule_set.rule_count()
    }

    /// Identity of each rule package compiled into this pipeline, embedded
    /// community content first, for provenance and inventory reporting.
    pub fn rule_packages(&self) -> &[RulePackageSummary] {
        &self.rule_packages
    }

    /// Override entries skipped during [`PipelineBuilder::build`] when
    /// [`PipelineBuilder::skip_unknown_override_rules`] was enabled, in input
    /// order. Always empty when unknown overrides are rejected (the default).
    pub fn skipped_overrides(&self) -> &[SkippedOverride] {
        &self.skipped_overrides
    }

    /// Resolve the exact detailed-scan semantic identity before acquisition.
    /// Compiles in-memory content and validates switches; performs no source I/O.
    /// Part of the detailed action contract; session-scoped Event 3 is unchanged.
    pub fn semantic_provenance(
        &self,
        options: &DetailedEvaluationOptions,
    ) -> Result<SemanticProvenance, PipelineError> {
        let (rules, _) = self.compile_semantics(Some(options))?;
        Ok(rules.semantic_provenance_with_options(options))
    }

    fn compile_semantics(
        &self,
        options: Option<&DetailedEvaluationOptions>,
    ) -> Result<Semantics<'_>, PipelineError> {
        if let Some(options) = options {
            options
                .validate()
                .map_err(|_| PipelineError::InvalidOptions)?;
        }
        let rules = &self.canonical;
        let process = match options {
            Some(options) if options.process_chain => Some(self.process_rules()?),
            _ => None,
        };
        Ok((rules, process))
    }

    fn process_rules(
        &self,
    ) -> Result<&telltale_rules::process_chain::CompiledProcessChainRules, PipelineError> {
        if let Some(rules) = self.process_rules.get() {
            return Ok(rules);
        }
        // A failed load is not cached; the bundled pack is static content.
        let rules = telltale_rules::process_chain::load_default_process_chain_rules()
            .map_err(|_| BundledContentError::ProcessChainRules)?;
        Ok(self.process_rules.get_or_init(|| rules))
    }

    /// The action contract for exactly the supplied sources: canonical findings,
    /// replay comparison aids, and opt-in same-pass context from one acquired
    /// batch, beside session-scoped Event 3. Uses one UTC observation time per
    /// call. Source processing failures surface per source through
    /// [`SourceScan::failure`] and a `scanner_error` event; invalid options and
    /// batch clock or observation-time failures return [`PipelineError`]. No
    /// discovery, baseline, cursor, or output persistence is performed.
    pub fn scan_sources_detailed(
        &self,
        sources: &[Source],
        options: &DetailedEvaluationOptions,
    ) -> Result<Vec<SourceScan>, PipelineError> {
        self.scan_sources_timed(sources, Some(options), current_rfc3339)
    }

    /// Discover stores under `root` with [`discover_sources`] and apply
    /// [`Self::scan_sources_detailed`]. Checked discovery fails the call with
    /// [`PipelineError::Discovery`]; no partial listing is scanned. Context is
    /// opt-in and same-pass, not an investigation reread.
    pub fn scan_root_detailed(
        &self,
        root: impl Into<DiscoveryRoot>,
        options: &DetailedEvaluationOptions,
    ) -> Result<Vec<SourceScan>, PipelineError> {
        let sources = telltale_sources::discovery::discover_sources(root)?;
        self.scan_sources_detailed(&sources, options)
    }

    /// [`Self::scan_sources_detailed`] under cooperative [`ScanControl`].
    ///
    /// Control is checked before the size of each source is looked at, before
    /// each source is scanned, between evaluated sessions and during evaluation
    /// work. It never preempts: one bounded read (a file up to 128 MiB, or one
    /// OpenCode window) and the projection of finished sessions always complete, and a blocked OS read can outlast a deadline. A larger
    /// file is read no further after a stop, and reports nothing if that comes
    /// before its last record was evaluated. Such files are scanned after all
    /// others, so that they take none of the others' time. A stop is not
    /// an error. The result holds finished scans, at most one interrupted
    /// scan ([`SourceScan::interruption`]), the stop reason and the sources
    /// not started, even when the stop came before the first source.
    /// Genuine source failures are reported as in the uncontrolled scan. An
    /// unset control behaves exactly like [`Self::scan_sources_detailed`].
    /// Option and batch clock errors are returned before control is checked.
    pub fn scan_sources_controlled(
        &self,
        sources: &[Source],
        options: &DetailedEvaluationOptions,
        control: &ScanControl,
    ) -> Result<ControlledScan, PipelineError> {
        options
            .validate()
            .map_err(|_| PipelineError::InvalidOptions)?;
        let observed_at = telltale_schema::observation::ObservedAt::new(current_rfc3339()?)?;
        let (rules, process_rules) = self.compile_semantics(Some(options))?;
        // A large source takes long, so one that a deadline stops costs none of
        // the others.
        let mut order = Vec::with_capacity(sources.len());
        let mut large = Vec::new();
        let mut stopped = None;
        for (index, source) in sources.iter().enumerate() {
            stopped = stopped.or_else(|| control.stop_reason());
            if stopped.is_none() && canonical_runtime::reads_as_it_comes(source) {
                large.push(index);
            } else {
                order.push(index);
            }
        }
        order.append(&mut large);
        let mut order = order.into_iter();
        let mut scans = Vec::with_capacity(sources.len());
        while let Some(&index) = order.as_slice().first() {
            stopped = stopped.or_else(|| control.stop_reason());
            if stopped.is_some() {
                break;
            }
            order.next();
            let source = &sources[index];
            let result = self.process_one(
                source,
                observed_at.clone(),
                Some(options),
                None,
                (rules, process_rules),
                Some(control),
            );
            let scan = SourceScan::from_result(source.clone(), result, None);
            stopped = scan.interruption;
            scans.push((index, scan));
        }
        scans.sort_by_key(|(index, _)| *index);
        let mut not_started = order.collect::<Vec<_>>();
        not_started.sort_unstable();
        Ok(ControlledScan {
            scans: scans.into_iter().map(|(_, scan)| scan).collect(),
            stopped,
            not_started: not_started
                .into_iter()
                .map(|index| sources[index].clone())
                .collect(),
        })
    }

    /// Discover stores under `root`, then [`Self::scan_sources_controlled`].
    /// Discovery itself is not interrupted; its failures return
    /// [`PipelineError::Discovery`] as in [`Self::scan_root_detailed`].
    pub fn scan_root_controlled(
        &self,
        root: impl Into<DiscoveryRoot>,
        options: &DetailedEvaluationOptions,
        control: &ScanControl,
    ) -> Result<ControlledScan, PipelineError> {
        let sources = telltale_sources::discovery::discover_sources(root)?;
        self.scan_sources_controlled(&sources, options, control)
    }

    /// Detailed scan of one source, resuming a resumable source
    /// (`opencode.sqlite`) after a prior [`ResumeToken`]. Without a token it
    /// starts with the bounded bootstrap selection of
    /// [`Self::scan_sources_detailed`]. Where evaluating that costs more than
    /// one scan may spend, it evaluates the oldest part that fits, and its
    /// token continues with the rest; a host that keeps no token calls
    /// [`Self::scan_sources_detailed`] instead, which reports the whole
    /// selection as far as it goes. A resumed
    /// read re-reads a fixed overlap before the token's high-water, so expect
    /// repeated actions ([`ActionRecordV2::check_delivered`]). A resumed
    /// unfinished v2 window instead continues after its raw cut, even below the
    /// checkpoint; older cut tokens without that coordinate replay the overlap.
    /// Regression detection always uses the checkpoint. While
    /// [`SourceScan::backlog_unfinished`] is true, scan again at once with the
    /// returned token: newer messages are not evaluated yet.
    ///
    /// A resumed read fails with
    /// `AcquisitionError::BoundedSourceRead(LimitExceeded)` when messages that
    /// share one timestamp do not fit a window of a store without a
    /// `session_part` table, or when it is over the store's admission bounds. It
    /// fails with `AcquisitionError::ResumeRegressed` when the store has nothing
    /// at or after the token's checkpoint (restored, replaced, or newest rows
    /// deleted). Neither returns a new token: keep the one you have. A scan
    /// without a token is not a retry. It starts over with a bounded selection
    /// that can leave history unevaluated, and can fail in the same way, so do
    /// it only as an explicit decision to accept that gap. After
    /// `ResumeRegressed`, recovering the store comes first. The table in
    /// `docs/embedding.md` ("Resuming OpenCode scans") has each case.
    ///
    /// A token for another source or a non-resumable source returns
    /// [`PipelineError::InvalidResumeToken`] before any source I/O.
    pub fn scan_source_detailed_resuming(
        &self,
        source: &Source,
        resume: Option<&ResumeToken>,
        options: &DetailedEvaluationOptions,
    ) -> Result<SourceScan, PipelineError> {
        self.scan_source_resuming_inner(source, resume, options, None)
    }

    /// [`Self::scan_source_detailed_resuming`] under cooperative
    /// [`ScanControl`]. Control is checked before the source is read, between
    /// evaluated sessions and during evaluation work; one bounded read
    /// always completes, and a blocked OS read can outlast a deadline. A stop
    /// is not an error: the returned scan reports
    /// [`SourceScan::interruption`] and keeps the token it resumed from.
    /// Token and option errors are returned before control is checked.
    pub fn scan_source_resuming_controlled(
        &self,
        source: &Source,
        resume: Option<&ResumeToken>,
        options: &DetailedEvaluationOptions,
        control: &ScanControl,
    ) -> Result<SourceScan, PipelineError> {
        self.scan_source_resuming_inner(source, resume, options, Some(control))
    }

    fn scan_source_resuming_inner(
        &self,
        source: &Source,
        resume: Option<&ResumeToken>,
        options: &DetailedEvaluationOptions,
        control: Option<&ScanControl>,
    ) -> Result<SourceScan, PipelineError> {
        options
            .validate()
            .map_err(|_| PipelineError::InvalidOptions)?;
        let resumed_from = match resume {
            None => None,
            Some(token) => match resume_descriptor(source) {
                Some(descriptor)
                    if token.source_id == descriptor.source_id()
                        && token.binding == resume_binding(source) =>
                {
                    Some((descriptor, token.position))
                }
                _ => return Err(PipelineError::InvalidResumeToken),
            },
        };
        let window = resume.map(|token| token.window).unwrap_or_default();
        let observed_at = telltale_schema::observation::ObservedAt::new(current_rfc3339()?)?;
        let (rules, process_rules) = self.compile_semantics(Some(options))?;
        if let Some(stop) = control.and_then(ScanControl::stop_reason) {
            let mut scan = SourceScan::not_started(
                source.clone(),
                stop,
                rules.semantic_provenance_with_options(options),
                resumed_from.map(|(_, position)| position),
            );
            scan.set_next_window(window);
            return Ok(scan);
        }
        let result = self.process_one(
            source,
            observed_at,
            Some(options),
            // A token resumes only its own stream; the other stream reads its
            // bounded bootstrap selection instead of inheriting this position.
            // Without one the bootstrap read is explicit, so that a selection
            // over the work allowance is cut and its token continues there.
            match resumed_from {
                Some((descriptor, position)) => {
                    let read = descriptor.resume(&[position]);
                    Some(read.with_window_bytes(window.bytes()))
                }
                None => resume_descriptor(source).map(|descriptor| descriptor.bootstrap()),
            },
            (rules, process_rules),
            control,
        );
        // Rows without a time and parts without their message are read again beside each
        // window, in the room it has. They get all of it.
        let beside = |result: &canonical_runtime::SourceResult| {
            result.quarantined.iter().any(|unit| unit.is_damage())
        };
        let next_window = match &result {
            // The same is read again.
            Ok(result) if result.interruption.is_some() => window,
            Ok(result) if result.progress.is_cut() && !beside(result) => {
                window.after(result.window_bytes)
            }
            _ => Default::default(),
        };
        let mut scan = SourceScan::from_result(
            source.clone(),
            result,
            resumed_from.map(|(_, position)| position),
        );
        scan.set_next_window(next_window);
        Ok(scan)
    }

    /// Session-scoped Event 3 for exactly the supplied sources, without action
    /// evaluation. Each [`SourceScan`] keeps `events`, `failure()`,
    /// `coverage()`, `completion`, `quarantined()` and `bounded_units()`, but
    /// `action_findings` is always empty because actions were not requested:
    /// an empty list is not a clean result. `resume_token()` is always `None`,
    /// so a later resumed detailed scan cannot skip actions this call never
    /// evaluated.
    ///
    /// Action evaluation keeps per-action evidence, context and records, so it
    /// has capacity limits the session projection does not. Call this after a
    /// detailed scan only for a source whose
    /// [`SourceScanFailure::capacity_exceeded`] is true. It reads the source
    /// again: the store may have changed between the two reads, and the
    /// session events do not stand in for the actions that were not evaluated.
    /// The session projection has limits of its own, so the source can fail
    /// here too; it never returns a partial session. It takes no
    /// [`ScanControl`]: no deadline or cancellation bounds this read.
    pub fn scan_sessions(&self, sources: &[Source]) -> Result<Vec<SourceScan>, PipelineError> {
        let mut scans = self.scan_sources_timed(sources, None, current_rfc3339)?;
        for scan in &mut scans {
            scan.resume_token = None;
        }
        Ok(scans)
    }

    #[cfg(test)]
    fn scan_sources_with_time(
        &self,
        sources: &[Source],
        now: impl FnOnce() -> Result<String, time::error::Format>,
    ) -> Result<Vec<SourceScan>, PipelineError> {
        self.scan_sources_timed(sources, None, now)
    }

    fn scan_sources_timed(
        &self,
        sources: &[Source],
        detailed: Option<&DetailedEvaluationOptions>,
        now: impl FnOnce() -> Result<String, time::error::Format>,
    ) -> Result<Vec<SourceScan>, PipelineError> {
        if let Some(options) = detailed {
            options
                .validate()
                .map_err(|_| PipelineError::InvalidOptions)?;
        }
        let observed_at = telltale_schema::observation::ObservedAt::new(now()?)?;
        Ok(self
            .scan_canonical_sources_with_options(sources, observed_at, detailed)?
            .into_iter()
            .map(|(source, result)| SourceScan::from_result(source, result, None))
            .collect())
    }

    /// Stateless adapter. One observation time for the entire source batch.
    /// No prior baseline means no deviation history; replacement remains data.
    #[cfg(test)]
    fn scan_canonical_sources(
        &self,
        sources: &[Source],
        observed_at: telltale_schema::observation::ObservedAt,
    ) -> Result<Vec<(Source, SourceOutcome)>, PipelineError> {
        self.scan_canonical_sources_with_options(sources, observed_at, None)
    }

    fn scan_canonical_sources_with_options(
        &self,
        sources: &[Source],
        observed_at: telltale_schema::observation::ObservedAt,
        detailed: Option<&DetailedEvaluationOptions>,
    ) -> Result<Vec<(Source, SourceOutcome)>, PipelineError> {
        let (rules, process_rules) = self.compile_semantics(detailed)?;
        Ok(sources
            .iter()
            .map(|source| {
                let result = self.process_one(
                    source,
                    observed_at.clone(),
                    detailed,
                    None,
                    (rules, process_rules),
                    None,
                );
                (source.clone(), result)
            })
            .collect())
    }

    /// Stateless adapter for one source. `sqlite` selects a resumed OpenCode
    /// read; `None` keeps the bounded bootstrap selection. No prior baseline
    /// means no deviation history; replacement remains data.
    fn process_one(
        &self,
        source: &Source,
        observed_at: telltale_schema::observation::ObservedAt,
        detailed: Option<&DetailedEvaluationOptions>,
        read: Option<telltale_sources::acquisition::SourceRead>,
        (rules, process_rules): Semantics<'_>,
        control: Option<&ScanControl>,
    ) -> SourceOutcome {
        if self.is_over_limit(source) {
            return Err(canonical_runtime::SourceFailure {
                stage: canonical_runtime::FailureStage::Acquisition,
                progress: telltale_sources::acquisition::AcquisitionProgress::None,
                acquisition: Some(AcquisitionError::BoundedSourceRead(
                    BoundedReadError::LimitExceeded,
                )),
                processing: None,
                unreadable: None,
            });
        }
        let prior = telltale_detect::baseline::BaselineSnapshotStore::default();
        let process_config = telltale_detect::process_chain::ProcessChainConfig::default();
        let context = canonical_runtime::SourceContext {
            mcp_servers: &[],
            rules,
            pre_policy_rules: None,
            process: process_rules.map(|rules| (rules, &process_config)),
            prior: &prior,
            baseline_deviation: telltale_detect::baseline::BaselineDeviationConfig::default(),
            tokenization: None,
            risk_thresholds: self.risk_thresholds,
            large_source_bytes: telltale_sources::acquisition::LargeSourceBytes::admitted_by(
                self.max_source_bytes,
            ),
        };
        match (detailed, control) {
            (Some(options), Some(control)) => {
                canonical_runtime::process_source_detailed_controlled(
                    source,
                    observed_at,
                    read,
                    context,
                    options,
                    control,
                )
            }
            (Some(options), None) => canonical_runtime::process_source_detailed(
                source,
                observed_at,
                read,
                context,
                options,
            ),
            (None, _) => canonical_runtime::process_source(source, observed_at, read, context),
        }
    }

    fn is_over_limit(&self, source: &Source) -> bool {
        self.max_source_bytes.is_some_and(|most| {
            source.kind != SourceKind::Sqlite
                && std::fs::metadata(&source.path).is_ok_and(|file| file.len() > most)
        })
    }

    /// Materialize a deterministic, privacy-safe identity for this pipeline's
    /// already effective producer configuration. This method does not resolve
    /// configuration paths or policy files; callers provide resolved values in
    /// `options`. It is not Event 3 telemetry or an attestation of any
    /// individual event.
    pub fn producer_provenance_manifest(
        &self,
        options: &ProducerProvenanceOptions,
    ) -> Result<ProducerProvenanceManifestV1, ProducerProvenanceError> {
        provenance::assemble_producer_provenance_manifest(&self.rule_set, options)
    }
}

impl PipelineBuilder {
    /// Add a YAML rule file: one or more Rule v2 rule and chain documents. A
    /// Rule v1 document fails at [`Self::build`]. Additive to the bundled defaults unless
    /// [`Self::without_bundled_defaults`] is set (mirrors `--rules`).
    pub fn rules_document(mut self, yaml: impl Into<String>) -> Self {
        self.extra_rule_documents.push(yaml.into());
        self
    }

    /// Apply a YAML rule policy (category/rule enablement, mirrors `--policy`).
    pub fn policy_document(mut self, yaml: impl Into<String>) -> Self {
        self.policy_document = Some(yaml.into());
        self
    }

    /// Add a rule package: the whole text of a `telltale-rule-package/v2` YAML
    /// stream. Package definitions are additive; a package with the community ID replaces the
    /// embedded community snapshot (mirrors an installed `rule-packages.d` file).
    pub fn rule_package(mut self, yaml: impl Into<String>) -> Self {
        self.rule_packages.push(yaml.into());
        self
    }

    /// Add a rule document at the organization tier, like a file in
    /// `organization-rules.d`. A rule or chain whose ID bundled core or a
    /// package already defines replaces that definition in place and must
    /// keep its Rule v2 `id`; other IDs are added. An ID repeated among
    /// organization documents fails. A replacing rule whose matchers differ
    /// from the bundled rule's uses its own matchers, not the bundled rule's
    /// native precision profile.
    pub fn organization_rules_document(mut self, yaml: impl Into<String>) -> Self {
        self.organization_documents.push((None, yaml.into()));
        self
    }

    /// [`Self::organization_rules_document`] with a caller-chosen label, which
    /// names the input in [`RuleContentError::document`] and is reported as
    /// the document's `label` in [`Pipeline::effective_configuration`], so
    /// treat it as visible to operators: 1 to 64 characters from
    /// `A-Z a-z 0-9 . _ -`. Do not pass a path. Another label, or a label two
    /// organization documents share, fails `build` with
    /// [`RuleContentErrorCode::InvalidLabel`]. An unlabelled document's label is
    /// its 1-based position among organization documents.
    pub fn labeled_organization_rules_document(
        mut self,
        label: impl Into<String>,
        yaml: impl Into<String>,
    ) -> Self {
        self.organization_documents
            .push((Some(label.into()), yaml.into()));
        self
    }

    /// Add an override v1 document, like a file in `overrides.d`. Documents
    /// apply in call order after all rule content is merged and before the
    /// policy. An entry's `rule_id` names a rule or a chain modifier; by
    /// default one that names neither fails `build` with
    /// [`RuleContentErrorCode::UnknownRuleId`] unless
    /// [`Self::skip_unknown_override_rules`] is enabled.
    pub fn override_document(mut self, yaml: impl Into<String>) -> Self {
        self.override_documents.push((None, yaml.into()));
        self
    }

    /// [`Self::override_document`] with a caller-chosen label, checked as for
    /// [`Self::labeled_organization_rules_document`]. An unlabelled document's
    /// label is its 1-based position among override documents.
    pub fn labeled_override_document(
        mut self,
        label: impl Into<String>,
        yaml: impl Into<String>,
    ) -> Self {
        self.override_documents
            .push((Some(label.into()), yaml.into()));
        self
    }

    /// Drop the bundled core rules and the embedded community package; use
    /// only supplied packages and documents (mirrors `--no-default-rules`).
    pub fn without_bundled_defaults(mut self) -> Self {
        self.custom_only = true;
        self
    }

    /// Omit community rules from every origin, embedded or supplied
    /// (mirrors `--no-community-rules`).
    pub fn without_community_rules(mut self) -> Self {
        self.without_community = true;
        self
    }

    /// When `true`, an override entry whose `rule_id` matches no loaded rule
    /// or chain modifier is skipped instead of failing [`Self::build`] with
    /// [`RuleContentErrorCode::UnknownRuleId`], and is recorded on
    /// [`Pipeline::skipped_overrides`]. Defaults to `false` (strict).
    ///
    /// Invalid override documents, unsupported versions, invalid entries,
    /// bound violations, and empty effective rule sets still fail `build()`.
    pub fn skip_unknown_override_rules(mut self, skip: bool) -> Self {
        self.skip_unknown_overrides = skip;
        self
    }

    /// Event 3 severity bands for every event the pipeline projects, in place
    /// of the default 20/50/70/90. Bands change `severity` and response hints
    /// only, never rule points, findings or replay identity. Pipelines in one
    /// process are independent. Bands that decrease fail [`Self::build`] with
    /// [`PipelineError::InvalidRiskThresholds`]; equal bands are valid.
    pub fn risk_thresholds(mut self, thresholds: RiskThresholds) -> Self {
        self.risk_thresholds = thresholds;
        self
    }

    /// The largest JSONL session file the pipeline's scans read. A file over it
    /// is not read and fails with
    /// [`BoundedReadError::LimitExceeded`](telltale_sources::acquisition::BoundedReadError::LimitExceeded),
    /// as every file over 128 MiB did before such files were scanned: set
    /// 134,217,728 to keep that. Unset, a file of any size is scanned, and of one
    /// over 512 MiB the first 512 MiB. A file is read up to a higher limit set
    /// here, at most 1 GiB, which takes more memory. The size is the file's length just before it is
    /// read. SQLite stores and session record reads are not limited by this.
    pub fn max_source_bytes(mut self, bytes: u64) -> Self {
        self.max_source_bytes = Some(bytes);
        self
    }

    /// How a session event adds up its matches, in place of the default
    /// [`SessionScoring::Additive`]. It changes a session event's score, severity
    /// and contributions only, never its rule IDs or evidence, nor any action.
    pub fn session_scoring(mut self, scoring: SessionScoring) -> Self {
        self.session_scoring = scoring;
        self
    }

    /// Resolve bundled core rules, rule packages, organization and supplied
    /// rule documents by tier, apply override documents, and compile with the
    /// optional policy, as the CLI does.
    /// Missing documents return [`PipelineError::InvalidConfiguration`].
    /// Rejected labels, documents, packages and policies that do not parse,
    /// repeated IDs, override entries and content past a bound return
    /// [`PipelineError::Compilation`] with a [`RuleContentError`] source. Other
    /// rejected packages, and a rule that fails validation when the merged
    /// content compiles, keep an untyped source whose text can name rule IDs
    /// and quote document values.
    /// Canonical semantics are compiled once here and reused by every scan.
    /// Content that rule loading accepts but canonical compilation rejects
    /// returns [`PipelineError::Compilation`] here, not later from a scan.
    /// Content and policy that leave no effective rule return
    /// [`PipelineError::EmptyRuleSet`]. Decreasing risk thresholds return
    /// [`PipelineError::InvalidRiskThresholds`] before any content is read.
    pub fn build(self) -> Result<Pipeline, PipelineError> {
        validate_risk_thresholds(self.risk_thresholds)?;
        let organization =
            labeled_sources(DocumentKindV1::Organization, self.organization_documents)?;
        let overrides = labeled_sources(DocumentKindV1::Override, self.override_documents)?;
        let explicit = self
            .extra_rule_documents
            .into_iter()
            .enumerate()
            .map(|(index, raw)| {
                (
                    input_name(DocumentKindV1::Explicit, (index + 1).to_string()),
                    raw,
                )
            })
            .collect::<Vec<_>>();
        let policy = self
            .policy_document
            .map(|raw| (input_name(DocumentKindV1::Policy, "1".to_owned()), raw));
        let supplied = organization
            .iter()
            .map(|(name, raw)| (DocumentKindV1::Organization, name, raw.as_str()))
            .chain(
                explicit
                    .iter()
                    .map(|(name, raw)| (DocumentKindV1::Explicit, name, raw.as_str())),
            )
            .chain(
                overrides
                    .iter()
                    .map(|(name, raw)| (DocumentKindV1::Override, name, raw.as_str())),
            )
            .chain(
                policy
                    .iter()
                    .map(|(name, raw)| (DocumentKindV1::Policy, name, raw.as_str())),
            )
            .collect::<Vec<_>>();
        // The effective configuration lists every supplied document.
        if let Some((_, name, _)) = supplied.get(MAX_SUPPLIED_DOCUMENTS) {
            return Err(RuleContentError::new(
                RuleContentErrorCode::ExceedsBounds,
                Some(name.source.clone()),
            )
            .into());
        }
        let supplied_documents = supplied
            .into_iter()
            .map(|(kind, name, raw)| EffectiveDocumentV1 {
                kind,
                label: name.label.clone().unwrap_or_default(),
                content_sha256: hex::encode(Sha256::digest(raw.as_bytes())),
            })
            .collect::<Vec<_>>();
        let content = RuleContent {
            mode: if self.custom_only {
                RuleLoadMode::CustomOnly
            } else {
                RuleLoadMode::IncludeDefault
            },
            community: if self.without_community {
                CommunityRules::Disabled
            } else {
                CommunityRules::Embedded
            },
            packages: self
                .rule_packages
                .into_iter()
                .enumerate()
                .map(|(index, raw)| (format!("supplied:{}", index + 1), raw))
                .collect(),
            files: organization
                .into_iter()
                .map(|(name, raw)| (RuleTier::Organization, name, raw))
                .chain(
                    explicit
                        .into_iter()
                        .map(|(name, raw)| (RuleTier::Explicit, name, raw)),
                )
                .collect(),
            documents: Vec::new(),
            host_documents: Vec::new(),
            skip_unknown_overrides: self.skip_unknown_overrides,
            overrides,
            policy,
        };
        let (resolution, skipped_overrides) =
            resolve_rule_content(content, &mut telltale_rules::RegexCache::default())
                .map_err(|error| resolution_error(error.as_ref()))?;
        resolution
            .into_pipeline(self.risk_thresholds)
            .map(|pipeline| Pipeline {
                canonical: pipeline
                    .canonical
                    .with_session_scoring(self.session_scoring),
                documents: supplied_documents,
                max_source_bytes: self.max_source_bytes,
                skipped_overrides: skipped_overrides
                    .into_iter()
                    .map(|entry| entry.into_diagnostic())
                    .collect(),
                ..pipeline
            })
    }
}

/// The builder's closed error for a rule content resolution failure. The
/// failure's message, which can name paths and rule IDs, is not carried.
fn resolution_error(error: &(dyn std::error::Error + 'static)) -> PipelineError {
    if error.is::<NoRuleDocuments>() {
        PipelineError::InvalidConfiguration
    } else if let Some(failure) = error.downcast_ref::<ContentFailure>() {
        failure.without_message().into()
    } else if let Some(failure) = error.downcast_ref::<BundledFailure>() {
        failure.code().into()
    } else {
        // Resolution reports every builder failure as a content or bundled
        // failure; any other cause is not carried, being untyped text.
        RuleContentError::new(RuleContentErrorCode::InvalidDocument, None).into()
    }
}

/// Bands must not decrease; equal bands are valid.
fn validate_risk_thresholds(thresholds: RiskThresholds) -> Result<(), PipelineError> {
    let RiskThresholds {
        low,
        medium,
        high,
        critical,
    } = thresholds;
    if low <= medium && medium <= high && high <= critical {
        Ok(())
    } else {
        Err(PipelineError::InvalidRiskThresholds)
    }
}

/// Most documents a builder takes: the effective configuration lists each.
const MAX_SUPPLIED_DOCUMENTS: usize = 1024;

/// A builder input's name: `<kind>:<label>` as its source, which errors
/// report, and its label, which the effective configuration reports with the
/// same kind.
fn input_name(kind: DocumentKindV1, label: String) -> InputName {
    let kind_name = match kind {
        DocumentKindV1::Organization => "organization",
        DocumentKindV1::Explicit => "explicit",
        DocumentKindV1::Override => "override",
        DocumentKindV1::Policy => "policy",
    };
    InputName {
        source: format!("{kind_name}:{label}"),
        label: Some(label),
    }
}

/// Name each input of one kind with [`input_name`], an unlabelled one by its
/// 1-based position. A label outside the allowed form, or a name two inputs
/// share, fails, so a name in a diagnostic always means one input.
fn labeled_sources(
    kind: DocumentKindV1,
    inputs: Vec<(Option<String>, String)>,
) -> Result<Vec<(InputName, String)>, PipelineError> {
    let invalid = || {
        PipelineError::from(RuleContentError::new(
            RuleContentErrorCode::InvalidLabel,
            None,
        ))
    };
    let mut named = Vec::<(InputName, String)>::with_capacity(inputs.len());
    for (index, (label, raw)) in inputs.into_iter().enumerate() {
        let label = label.unwrap_or_else(|| (index + 1).to_string());
        if !(1..=64).contains(&label.len())
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(invalid());
        }
        if named
            .iter()
            .any(|(existing, _)| existing.label.as_ref() == Some(&label))
        {
            return Err(invalid());
        }
        named.push((input_name(kind, label), raw));
    }
    Ok(named)
}

impl Pipeline {
    /// A pipeline over rule content that is already merged and compiled, such
    /// as a [`rule_resolution`] result.
    pub(crate) fn from_compiled(
        content: LoadedRules,
        rule_set: CompiledRuleSet,
        diagnostics: rule_resolution::RuleResolutionDiagnostics,
        risk_thresholds: RiskThresholds,
    ) -> Result<Self, PipelineError> {
        validate_risk_thresholds(risk_thresholds)?;
        // Modifiers only combine rule matches, so no effective rule leaves no
        // rule detection. Fail closed instead of building an empty pipeline,
        // even though opt-in process-chain detection does not use this rule set:
        // building cannot know whether a later scan enables it.
        if rule_set.rule_count() == 0 {
            return Err(PipelineError::EmptyRuleSet);
        }
        let canonical = telltale_detect::v2::compile_rule_v1(&rule_set.compatibility_export())?;
        Ok(Pipeline {
            content,
            rule_set,
            canonical,
            process_rules: std::sync::OnceLock::new(),
            rule_packages: diagnostics.packages,
            provenance: diagnostics.provenance,
            documents: Vec::new(),
            skipped_overrides: Vec::new(),
            risk_thresholds,
            max_source_bytes: None,
        })
    }
}

#[cfg(test)]
mod test_support;

#[cfg(test)]
mod tests;
