//! Shared source-semantic runtime for scan, watch, and embedding.
//! Scanner policy, state installation, event policy and delivery belong outside.

use crate::{Event, Source};
use sha2::{Digest, Sha256};
use telltale_detect::baseline::{BaselineDeviationConfig, BaselineSnapshotStore};
use telltale_detect::process_chain::ProcessChainConfig;
use telltale_detect::v2::activity::{BaselineReplacement, evaluate_activity};
use telltale_detect::v2::tokenization::TokenizedObservations;
use telltale_detect::v2::{
    CanonicalSourceEvaluation, CanonicalSourceInput, EvaluationCompletion, EvaluationWorkBudget,
    Event3CompatibilityContext, Event3SessionMetadata, PolicyMatchAccounting,
    PolicyMatchAccountingError, ProcessingError, RuleV1CompatibilityPlan,
    evaluate_source_with_work_budget, project_event3,
};
use telltale_rules::process_chain::CompiledProcessChainRules;
use telltale_schema::event::path_hash;
use telltale_schema::observation::{
    CanonicalObservationV2, CorrelationId, CorrelationOrigin, MAX_CANONICAL_RETAINED_BYTES,
    ObservedAt,
};
use telltale_sources::acquisition::{
    AcquisitionBatch, AcquisitionError, AcquisitionOptions, AcquisitionProgress, BoundedUnit,
    QuarantinedUnit, SourceAccounting, SourceRead, TranscriptOrderBudget, UnreadableSource,
    acquire_resolved_source, acquire_resumable, holds_unlisted_text, noting_unreadable,
    reads_large_sources,
};

mod large;
mod look_back;
pub(crate) use large::reads_as_it_comes;
pub use look_back::LookedBack;

pub struct SourceResult {
    pub events: Vec<Event>,
    pub occurrences: Vec<telltale_detect::v2::event3::ProjectedOccurrence>,
    pub action_findings: Vec<telltale_detect::v2::ActionFinding>,
    pub semantic_provenance: telltale_detect::v2::SemanticProvenance,
    pub progress: AcquisitionProgress,
    pub completion: EvaluationCompletion,
    pub visibility_limits: Vec<telltale_detect::v2::VisibilityLimit>,
    pub accounting: SourceAccounting,
    /// See [`AcquisitionBatch::skipped_contributions`].
    pub skipped_contributions: u64,
    pub baseline_replacement: BaselineReplacement,
    pub policy_accounting: Option<Result<PolicyMatchAccounting, PolicyMatchAccountingError>>,
    /// Native units excluded for exceeding a size bound; the rest were evaluated.
    pub quarantined: Vec<QuarantinedUnit>,
    /// Native units evaluated with over-bound tool values replaced, one entry
    /// per replaced field and bound.
    pub bounded: Vec<BoundedUnit>,
    /// The window budget this result fit in, when the read set one or
    /// evaluation had to shrink it; a caller draining further windows starts
    /// from it.
    pub window_bytes: Option<usize>,
    /// Where a next window may start re-reading this cut window;
    /// see [`AcquisitionBatch::message_overlap_from`].
    pub message_overlap_from: Option<i64>,
    /// Set when scan control stopped evaluation: only finished sessions are
    /// reported, coverage is partial, and progress is not a safe resume point.
    pub interruption: Option<telltale_detect::v2::ScanStop>,
    /// What the source matched but its events and action findings do not show.
    pub omissions: telltale_detect::v2::OutputOmissions,
    /// What is said of a source over 128 MiB alone.
    pub large: Option<LargeSourceReport>,
    /// Every match behind each detection event.
    pub detection_matches: Vec<telltale_detect::v2::DetectionMatches>,
    /// The sessions past [`MAX_EVALUATED_SESSIONS`]. None of their units was
    /// evaluated; `quarantined` lists them.
    pub sessions_left_out: SessionsLeftOut,
    /// See [`AcquisitionBatch::session_positions`].
    pub session_positions: Option<Vec<u64>>,
    /// Sessions in which something read now completes a chain that began before.
    /// Empty for a detailed evaluation, whose events and actions have them already.
    pub looked_back: Vec<LookedBack>,
}

/// How a source over 128 MiB was read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LargeSourceReport {
    /// Whether it was not read to its end. What was read is reported as of any
    /// source, damaged records and all.
    pub incomplete: bool,
    /// Whether reading it again, as it is, may give more of it.
    pub may_read_more: bool,
    /// How many units were not evaluated beside those in
    /// [`SourceResult::quarantined`], which has the first 65,536.
    pub unlisted_units: usize,
    /// How many units have replaced values beside those in
    /// [`SourceResult::bounded`].
    pub unlisted_bounded: usize,
}

/// Content-free `scanner_error` marking a session whose detection now shows
/// only some of its evidence, when the detection itself was reported before
/// and is not repeated. The session was evaluated completely.
pub fn omitted_evidence_event(source: &Source, session_id: &str) -> Event {
    let mut event = canonical_scanner_error(source, "canonical_evidence_omitted");
    event.evidence.push(telltale_schema::event::Evidence {
        field: "session_id".to_owned(),
        redacted_value: telltale_schema::event::terminal_session_id(session_id),
        hash: None,
        rule_id: None,
    });
    event
}

/// Content-free `scanner_error` marking a source that was evaluated without
/// its quarantined units. Coordinates stay in the caller's local report.
pub fn quarantine_event(source: &Source) -> Event {
    canonical_scanner_error(source, UNITS_QUARANTINED)
}

/// The code of [`quarantine_event`].
pub const UNITS_QUARANTINED: &str = "canonical_units_quarantined";

/// Content-free `scanner_error` marking a source with more process-chain
/// detections than it reports events of. All were evaluated; the count stays in
/// the caller's local report.
pub fn omitted_process_events_event(source: &Source) -> Event {
    canonical_scanner_error(source, "canonical_process_events_omitted")
}

/// Content-free `scanner_error` marking a source that was evaluated with some
/// over-bound tool values replaced. Coordinates stay in the caller's report.
pub fn bounded_values_event(source: &Source) -> Event {
    canonical_scanner_error(source, VALUES_BOUNDED)
}

/// The code of [`bounded_values_event`].
pub const VALUES_BOUNDED: &str = "canonical_values_bounded";

/// Scanner error for a source reported without its activity and MCP usage events.
pub fn omitted_activity_event(source: &Source) -> Event {
    canonical_scanner_error(source, FailureStage::Activity.code())
}

fn canonical_scanner_error(source: &Source, code: &'static str) -> Event {
    let mut event = telltale_schema::event::scanner_error_event(source, &code);
    for evidence in &mut event.evidence {
        if evidence.field == "source_path" {
            evidence.redacted_value = "canonical source".into();
        }
    }
    event
}

/// Stage at which one source failed; re-exported as `SourceFailureStage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FailureStage {
    /// The source identity or scope was rejected before acquisition.
    SourceScope,
    /// The native store could not be read or interpreted.
    Acquisition,
    /// Canonical detection failed.
    Evaluation,
    /// Event 3 or action projection failed.
    Projection,
    /// Activity projection failed. No scan fails at this stage any more: the
    /// rest of the source is reported, with [`OutputOmissions::activity`].
    ///
    /// [`OutputOmissions::activity`]: telltale_detect::v2::OutputOmissions::activity
    Activity,
}

impl FailureStage {
    /// Closed, content-free code used by the Event 3 `scanner_error` adaptation.
    pub fn code(self) -> &'static str {
        match self {
            Self::SourceScope => "canonical_source_scope_failed",
            Self::Acquisition => "canonical_acquisition_failed",
            Self::Evaluation => "canonical_evaluation_failed",
            Self::Projection => "canonical_projection_failed",
            Self::Activity => "canonical_activity_failed",
        }
    }
}

#[derive(Debug)]
pub struct SourceFailure {
    pub stage: FailureStage,
    pub progress: AcquisitionProgress,
    pub acquisition: Option<AcquisitionError>,
    pub processing: Option<ProcessingError>,
    /// Why there is nothing to read, where that is known.
    pub unreadable: Option<UnreadableSource>,
}

impl std::fmt::Display for SourceFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "canonical source processing failed: {:?}", self.stage)?;
        if let Some(reason) = self.processing {
            write!(f, ": {reason}")?;
        }
        Ok(())
    }
}
impl std::error::Error for SourceFailure {}

impl SourceFailure {
    /// Adapt typed operational failure to the frozen source-scanning Event3 contract.
    pub fn event(&self, source: &Source) -> Event {
        canonical_scanner_error(source, self.stage.code())
    }
}

/// One resolved regular-file coordinate; unchanged canonical correlation domain.
/// The path is canonical, so the read that follows opens exactly it without
/// following a link (`acquire_resolved_source`): a link or replacement made
/// after this point is refused instead of redirecting the read away from the
/// file whose path was hashed into the identity.
fn verified_source(source: &Source) -> Result<(Source, CorrelationId), Option<UnreadableSource>> {
    let path = source.path.canonicalize();
    let path = path.map_err(|error| Some(UnreadableSource::of(&error)))?;
    let kind = path.metadata();
    if !kind
        .map_err(|error| Some(UnreadableSource::of(&error)))?
        .is_file()
    {
        return Err(Some(UnreadableSource::NotRegular));
    }
    let mut hash = Sha256::new();
    hash.update(b"telltale:canonical-source-instance:v1\0");
    for value in [
        source.client.as_str().as_bytes(),
        source.source_id.as_bytes(),
        source.kind.as_str().as_bytes(),
        path.as_os_str().as_encoded_bytes(),
    ] {
        hash.update((value.len() as u64).to_le_bytes());
        hash.update(value);
    }
    let instance = CorrelationId::new(
        hex::encode(hash.finalize()),
        CorrelationOrigin::TelltaleOriginated,
    )
    .map_err(|_| None)?;
    let mut resolved = source.clone();
    resolved.path = path;
    Ok((resolved, instance))
}

#[derive(Clone, Copy)]
pub struct SourceContext<'a> {
    pub mcp_servers: &'a [crate::inventory::McpServerInventory],
    pub rules: &'a RuleV1CompatibilityPlan,
    pub pre_policy_rules: Option<&'a RuleV1CompatibilityPlan>,
    pub process: Option<(&'a CompiledProcessChainRules, &'a ProcessChainConfig)>,
    pub prior: &'a BaselineSnapshotStore,
    pub baseline_deviation: BaselineDeviationConfig,
    /// Experimental, opt-in: detect over tokenized copies of the observations.
    /// `None` everywhere except scan and watch with tokenization enabled.
    pub tokenization: Option<SourceTokenization<'a>>,
    /// Severity bands for every Event 3 this source projects.
    pub risk_thresholds: telltale_schema::scoring::RiskThresholds,
    /// What is read at most of a source over 128 MiB.
    pub large_source_bytes: telltale_sources::acquisition::LargeSourceBytes,
}

/// One tokenization configuration compiled for each plan a source is
/// evaluated with.
#[derive(Clone, Copy)]
pub struct SourceTokenization<'a> {
    pub rules: &'a telltale_detect::v2::tokenization::CompiledTokenization,
    /// Required when [`SourceContext::pre_policy_rules`] is set.
    pub pre_policy_rules: Option<&'a telltale_detect::v2::tokenization::CompiledTokenization>,
}

/// The caller supplies exactly one observation time per acquisition operation.
/// An optional resumable read is an acquisition control, not cursor policy.
pub fn process_source(
    source: &Source,
    observed_at: ObservedAt,
    read: Option<SourceRead>,
    context: SourceContext<'_>,
) -> Result<SourceResult, SourceFailure> {
    process_source_inner(source, observed_at, read, context, None, None)
}

pub fn process_source_detailed(
    source: &Source,
    observed_at: ObservedAt,
    read: Option<SourceRead>,
    context: SourceContext<'_>,
    options: &telltale_detect::v2::DetailedEvaluationOptions,
) -> Result<SourceResult, SourceFailure> {
    process_source_inner(source, observed_at, read, context, Some(options), None)
}

/// [`process_source_detailed`] under cooperative scan control. Control is
/// checked between evaluated sessions and work-budget charges; a bounded read
/// and projection of the finished sessions always complete.
pub(crate) fn process_source_detailed_controlled(
    source: &Source,
    observed_at: ObservedAt,
    read: Option<SourceRead>,
    context: SourceContext<'_>,
    options: &telltale_detect::v2::DetailedEvaluationOptions,
    control: &telltale_detect::v2::ScanControl,
) -> Result<SourceResult, SourceFailure> {
    process_source_inner(
        source,
        observed_at,
        read,
        context,
        Some(options),
        Some(control),
    )
}

fn process_source_inner(
    source: &Source,
    observed_at: ObservedAt,
    read: Option<SourceRead>,
    context: SourceContext<'_>,
    detailed: Option<&telltale_detect::v2::DetailedEvaluationOptions>,
    control: Option<&telltale_detect::v2::ScanControl>,
) -> Result<SourceResult, SourceFailure> {
    let (resolved, instance) = verified_source(source).map_err(|unreadable| SourceFailure {
        stage: FailureStage::SourceScope,
        progress: AcquisitionProgress::None,
        acquisition: None,
        processing: Some(ProcessingError::InvalidSource),
        unreadable,
    })?;
    let (result, unreadable) = noting_unreadable(|| {
        process_verified(
            source,
            &resolved,
            &instance,
            observed_at,
            read,
            context,
            detailed,
            control,
        )
    });
    result.map_err(|mut failure| {
        if failure.acquisition == Some(AcquisitionError::SourceRead) {
            failure.unreadable = unreadable;
        }
        failure
    })
}

/// Windows that fit at a shrunken size before the next one tries twice it.
const WINDOW_GROWTH_AFTER: usize = 4;

/// The size that the windows of one backlog begin with, so that the search for one that
/// fits is not repeated for every window. By default the whole budget.
#[derive(Clone, Copy, Debug, Default)]
pub struct WindowSize {
    bytes: Option<usize>,
    /// How many windows in a row have fit it.
    fitted: usize,
}

impl WindowSize {
    pub fn bytes(self) -> Option<usize> {
        self.bytes
    }

    /// The size for the window after one that fit in `used`
    /// ([`SourceResult::window_bytes`]). A shrunken size that keeps fitting doubles
    /// again, so a dense stretch does not shrink the rest of the backlog.
    pub fn after(self, used: Option<usize>) -> Self {
        if used != self.bytes {
            return Self {
                bytes: used,
                fitted: 0,
            };
        }
        if self.fitted + 1 < WINDOW_GROWTH_AFTER {
            return Self {
                fitted: self.fitted + 1,
                ..self
            };
        }
        let twice = self.bytes.and_then(|bytes| bytes.checked_mul(2));
        Self {
            bytes: twice.filter(|bytes| *bytes < MAX_CANONICAL_RETAINED_BYTES),
            fitted: 0,
        }
    }
}

/// What one reading of a source selects of it.
#[derive(Clone, Copy)]
struct Attempt {
    read: Option<SourceRead>,
    /// The bytes of the last window that was too dense.
    previous_window: Option<usize>,
    /// A window that is too dense is first read in smaller parts, which show
    /// everything. Only the smallest one, like a source read whole, shows less
    /// instead of failing.
    smallest: bool,
    /// Long text of a tool that no table lists costs no other call its
    /// evaluation: where the source has no room for it, nothing of that reading
    /// is kept and the same selection is read without. A window that is too
    /// dense all the same is read in smaller parts, again with it. Each call that
    /// loses text so is a unit with replaced values, like any over a bound.
    without_text: bool,
    /// The same for the ends of long results, which go before any other text does.
    without_ends: bool,
}

impl Attempt {
    fn new(read: Option<SourceRead>) -> Self {
        Self {
            read,
            previous_window: None,
            smallest: false,
            without_text: false,
            without_ends: false,
        }
    }

    /// Goes on to the next selection after one that was over capacity, of
    /// `window` bytes where it is a window, or gives `false` after the last.
    ///
    /// Each step goes down in the order of [`Self::rank`]: from a reading with
    /// ends of long results to one without, from long text to none, from a window to
    /// a smaller one, or from there to the smallest, and none goes back.
    fn read_less(&mut self, holds_ends: bool, holds_text: bool, window: Option<usize>) -> bool {
        if holds_ends && !self.without_ends {
            self.without_ends = true;
            return true;
        }
        if holds_text && !self.without_text {
            self.without_text = true;
            return true;
        }
        let Some((read, bytes)) = self.read.zip(window).filter(|_| !self.smallest) else {
            return false;
        };
        self.without_text = false;
        self.without_ends = false;
        if bytes > 1 && self.previous_window.is_none_or(|previous| bytes < previous) {
            self.previous_window = Some(bytes);
            self.read = Some(read.with_window_bytes(Some(bytes / 2)));
        } else {
            self.smallest = true;
        }
        true
    }

    /// Goes down with every step of [`Self::read_less`].
    #[cfg(test)]
    fn rank(&self) -> (usize, bool, bool, bool) {
        let window = self.previous_window.unwrap_or(usize::MAX);
        let (text, ends) = (!self.without_text, !self.without_ends);
        (window, !self.smallest, text, ends)
    }
}

/// What policy left out of an evaluation that `before` was made without it.
fn account_policy(
    before: &CanonicalSourceEvaluation,
    evaluation: &CanonicalSourceEvaluation,
) -> Result<PolicyMatchAccounting, PolicyMatchAccountingError> {
    let mut total = PolicyMatchAccounting {
        pre_policy_detection_candidate_count: 0,
        fully_filtered_detection_candidate_count: 0,
        filtered_rule_id_count: 0,
    };
    if before.sessions().len() != evaluation.sessions().len() {
        return Err(PolicyMatchAccountingError);
    }
    for (before, after) in before.sessions().iter().zip(evaluation.sessions()) {
        if before.session_id() != after.session_id()
            || after
                .rule_ids()
                .iter()
                .any(|id| !before.rule_ids().contains(id))
        {
            return Err(PolicyMatchAccountingError);
        }
        if !before.rule_ids().is_empty() {
            total.pre_policy_detection_candidate_count = total
                .pre_policy_detection_candidate_count
                .checked_add(1)
                .ok_or(PolicyMatchAccountingError)?;
            if after.rule_ids().is_empty() {
                total.fully_filtered_detection_candidate_count = total
                    .fully_filtered_detection_candidate_count
                    .checked_add(1)
                    .ok_or(PolicyMatchAccountingError)?;
            }
            let filtered = u64::try_from(before.rule_ids().len() - after.rule_ids().len())
                .map_err(|_| PolicyMatchAccountingError)?;
            total.filtered_rule_id_count = total
                .filtered_rule_id_count
                .checked_add(filtered)
                .ok_or(PolicyMatchAccountingError)?;
        }
    }
    Ok(total)
}

/// Everything after `verified_source`, which is a seam for tests that change
/// the filesystem between resolving a coordinate and reading it.
#[allow(
    clippy::too_many_arguments,
    reason = "test seam mirroring process_source_inner's inputs"
)]
fn process_verified(
    source: &Source,
    resolved: &Source,
    instance: &CorrelationId,
    observed_at: ObservedAt,
    read: Option<SourceRead>,
    context: SourceContext<'_>,
    detailed: Option<&telltale_detect::v2::DetailedEvaluationOptions>,
    control: Option<&telltale_detect::v2::ScanControl>,
) -> Result<SourceResult, SourceFailure> {
    if read.is_none() && reads_as_it_comes(resolved) {
        return large::process(
            source,
            resolved,
            instance,
            observed_at,
            context,
            detailed,
            control,
        );
    }
    let mut attempt = Attempt::new(read);
    // The first read's progress, reported if a stop ends the attempts.
    let mut first_progress = None;
    // One allowance for every window this scan tries. A reading that is repeated
    // for the sake of long text costs the next one nothing.
    let mut transcript_order = TranscriptOrderBudget::default();
    loop {
        let Attempt {
            read,
            smallest,
            without_text,
            without_ends,
            ..
        } = attempt;
        let deadline = control.and_then(telltale_detect::v2::ScanControl::deadline);
        let mut options = AcquisitionOptions::new(observed_at.clone()).with_lock_deadline(deadline);
        if without_text {
            options = options.without_unlisted_text();
        }
        if detailed.is_some() {
            options = options.with_transcript_positions(&transcript_order);
        }
        let mut batch = match read {
            Some(read) => acquire_resumable(resolved, options, read),
            None => acquire_resolved_source(resolved, options),
        }
        .map_err(|error| SourceFailure {
            stage: FailureStage::Acquisition,
            progress: AcquisitionProgress::None,
            acquisition: Some(error),
            processing: None,
            unreadable: None,
        })?;
        if without_ends {
            let calls = batch.observations.iter_mut();
            calls.for_each(CanonicalObservationV2::drop_result_ends);
        }
        let mut calls = batch.observations.iter();
        let holds_ends = calls.any(CanonicalObservationV2::holds_result_ends);
        let window = batch.progress.is_window().then(|| {
            batch
                .observations
                .iter()
                .map(CanonicalObservationV2::bounded_byte_len)
                .fold(0usize, usize::saturating_add)
        });
        // This window without its rows, should even its smallest size not fit.
        // It is not read again for that: a second read could select a row
        // that was not evaluated.
        let emptied = window.filter(|_| smallest).map(|_| without_rows(&batch));
        let holds_text = !without_text && batch.observations.iter().any(holds_unlisted_text);
        let mut work = EvaluationWorkBudget::for_source(batch.source_scale);
        if let Some(control) = control {
            work = work.with_control(control.clone());
        }
        let holds_more = holds_ends || holds_text;
        if holds_more {
            work = work.failing_past_allowance();
        }
        if smallest || read.is_none() || window.is_none() {
            work = work.limiting_output();
        }
        let progress = batch.progress;
        let first_progress = *first_progress.get_or_insert(progress);
        let result = finish_batch_with_work(source, instance, batch, context, detailed, &work);
        if let Some(stopped) =
            stopped_on_capacity(&result, &work, first_progress, context, detailed)
        {
            return Ok(stopped);
        }
        // A match in the ends may take the place of another one in what is shown.
        let ends_cost_output = |result: &SourceResult| {
            holds_ends && result.interruption.is_none() && !result.omissions.is_empty()
        };
        let over_capacity =
            over_capacity(&result, &work) || result.as_ref().is_ok_and(ends_cost_output);
        // A genuine capacity failure of a window leads to another read: a
        // smaller window or the quarantine, and so does one of a source with
        // long text of unlisted tools. Once control says stop,
        // read nothing more and report the stop; without a stop the failure
        // keeps its handling.
        if over_capacity && (holds_more || read.is_some() && window.is_some()) {
            #[cfg(test)]
            tests::scan_control::before_reread();
            if let Some(stop) = control.and_then(telltale_detect::v2::ScanControl::stop_reason) {
                return Ok(stopped_without_findings(
                    stop,
                    first_progress,
                    context,
                    detailed,
                ));
            }
        }
        if over_capacity && holds_more {
            transcript_order = TranscriptOrderBudget::default();
        }
        // A window is a selection, not the whole source: when evaluating or
        // projecting it exceeds the work budget or retained capacity,
        // evaluate a smaller one. Every attempt reads less than the one before,
        // so this always ends.
        if over_capacity && attempt.read_less(holds_ends, holds_text, window) {
            continue;
        }
        // The smallest window still exceeds evaluation work or projection
        // capacity: quarantine its rows by coordinates, like rows over a
        // size bound, so one row cannot stop a forensic drain. The position
        // passes exactly the rows that are quarantined.
        if let (true, Some(batch)) = (over_capacity, emptied) {
            return finish_batch_with_work(
                source,
                instance,
                batch,
                context,
                detailed,
                &EvaluationWorkBudget::default(),
            )
            .map(|mut result| {
                result.window_bytes = read.and_then(SourceRead::window_bytes);
                result
            });
        } else {
            return result.map(|mut result| {
                result.window_bytes = read.and_then(SourceRead::window_bytes);
                result
            });
        }
    }
}

/// Whether evaluating or projecting failed on the work budget or retained
/// capacity, rather than on its input.
fn over_capacity(
    result: &Result<SourceResult, SourceFailure>,
    work: &EvaluationWorkBudget,
) -> bool {
    result.as_ref().is_err_and(|failure| {
        matches!(
            failure.stage,
            FailureStage::Evaluation | FailureStage::Projection
        ) && (work.is_exhausted() || failure.processing == Some(ProcessingError::Bounds))
    })
}

/// A stop that meets a capacity failure is a stop, not a failure: the
/// finished sessions could not be finalized, so nothing is reported, no
/// smaller window is read and no unfinished row is quarantined. Every other
/// failure does not depend on the stop and is kept.
fn stopped_on_capacity(
    result: &Result<SourceResult, SourceFailure>,
    work: &EvaluationWorkBudget,
    progress: AcquisitionProgress,
    context: SourceContext<'_>,
    detailed: Option<&telltale_detect::v2::DetailedEvaluationOptions>,
) -> Option<SourceResult> {
    let stop = work.interruption()?;
    over_capacity(result, work).then(|| stopped_without_findings(stop, progress, context, detailed))
}

/// A stopped source with no finalized work. Progress is kept for the record
/// only: an interrupted result never establishes a resume position.
fn stopped_without_findings(
    stop: telltale_detect::v2::ScanStop,
    progress: AcquisitionProgress,
    context: SourceContext<'_>,
    detailed: Option<&telltale_detect::v2::DetailedEvaluationOptions>,
) -> SourceResult {
    SourceResult {
        events: Vec::new(),
        occurrences: Vec::new(),
        action_findings: Vec::new(),
        semantic_provenance: semantic_provenance(context, detailed),
        progress,
        completion: EvaluationCompletion::VisibilityLimited,
        visibility_limits: vec![stop.visibility_limit()],
        accounting: SourceAccounting {
            coverage: telltale_sources::acquisition::AccountingCoverage::PartialSource,
            ..SourceAccounting::default()
        },
        baseline_replacement: BaselineReplacement::NoReplacement,
        policy_accounting: None,
        quarantined: Vec::new(),
        skipped_contributions: 0,
        bounded: Vec::new(),
        window_bytes: None,
        message_overlap_from: None,
        interruption: Some(stop),
        omissions: Default::default(),
        large: None,
        detection_matches: Vec::new(),
        sessions_left_out: Default::default(),
        session_positions: None,
        looked_back: Vec::new(),
    }
}

fn semantic_provenance(
    context: SourceContext<'_>,
    detailed: Option<&telltale_detect::v2::DetailedEvaluationOptions>,
) -> telltale_detect::v2::SemanticProvenance {
    match context.tokenization {
        Some(tokenization) => context
            .rules
            .semantic_provenance_tokenized(detailed, tokenization.rules),
        None => detailed.map_or_else(
            || context.rules.semantic_provenance(),
            |options| context.rules.semantic_provenance_with_options(options),
        ),
    }
}

/// The batch with every row that has observations quarantined instead,
/// including any whose values were replaced.
fn without_rows(batch: &AcquisitionBatch) -> AcquisitionBatch {
    let mut quarantined = batch.quarantined.clone();
    quarantined.extend(window_units(batch.observations.iter()));
    AcquisitionBatch {
        observations: Vec::new(),
        progress: batch.progress,
        accounting: batch.accounting.clone(),
        skipped_contributions: batch.skipped_contributions,
        quarantined,
        bounded: Vec::new(),
        message_overlap_from: batch.message_overlap_from,
        row_times: None,
        session_positions: batch.session_positions.clone(),
        more_sessions: batch.more_sessions.clone(),
        look_back: Vec::new(),
        source_scale: batch.source_scale,
        transcript_positions: Default::default(),
    }
}

/// The coordinates of an observation that was not evaluated.
fn window_unit(
    observation: &telltale_schema::observation::CanonicalObservationV2,
) -> QuarantinedUnit {
    let source = observation.source();
    QuarantinedUnit {
        session_id: observation.session_id().map(|id| id.value().to_owned()),
        native_id: source.native_id().unwrap_or_default().to_owned(),
        source_sequence: source.source_sequence().unwrap_or_default(),
        code: EVALUATION_CAPACITY_EXCEEDED,
        bound: None,
    }
}

/// Coordinates of each native unit among `observations`. A native ID can repeat
/// in another session; a unit without one is known by its place in the source.
fn window_units<'a>(
    observations: impl Iterator<Item = &'a telltale_schema::observation::CanonicalObservationV2>,
) -> Vec<QuarantinedUnit> {
    let mut seen = std::collections::BTreeSet::new();
    observations
        .filter_map(|observation| {
            let source = observation.source();
            let native_id = source.native_id().unwrap_or_default();
            let place = source.source_sequence().filter(|_| native_id.is_empty());
            let session = observation.session_id().map(CorrelationId::value);
            seen.insert((session, native_id, place))
                .then(|| window_unit(observation))
        })
        .collect()
}

pub use telltale_sources::acquisition::MAX_EVALUATED_SESSIONS;

/// The sessions of a source past [`MAX_EVALUATED_SESSIONS`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SessionsLeftOut {
    pub ids: std::collections::BTreeSet<String>,
    /// How many more there are in a source over 128 MiB, of which no unit is
    /// listed any more.
    pub unlisted: usize,
    /// Observations without a session, which count as a session each.
    pub without_id: usize,
    /// The latest place in the source of what was left out: a time, or an index
    /// where the source is read in the order it was written.
    pub latest: i64,
    /// The place of everything read, in order, with a part of its digest.
    pub read: Vec<(i64, u64)>,
}

impl std::fmt::Debug for SessionsLeftOut {
    /// Without the session IDs, which are as the source has them.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SessionsLeftOut")
            .field("count", &self.count())
            .finish_non_exhaustive()
    }
}

impl SessionsLeftOut {
    pub fn count(&self) -> usize {
        self.ids.len() + self.unlisted + self.without_id
    }

    /// Notes the next observation of the source, and whether its session is
    /// `evaluated`. The caller names the session of one that is not.
    fn note(
        &mut self,
        observation: &telltale_schema::observation::CanonicalObservationV2,
        place: i64,
        evaluated: bool,
    ) {
        let digest = observation.observation_id().rsplit(':').next();
        let digest = digest.and_then(|digest| u64::from_str_radix(digest.get(..16)?, 16).ok());
        self.read.push((place, digest.unwrap_or_default()));
        if !evaluated {
            self.latest = self.latest.max(place);
            self.without_id += usize::from(observation.session_id().is_none());
        }
    }

    /// Adds those of the next window of the source.
    pub fn extend(&mut self, next: Self) {
        self.ids.extend(next.ids);
        self.unlisted += next.unlisted;
        self.without_id += next.without_id;
        self.latest = self.latest.max(next.latest);
        self.read.extend(next.read);
        self.read.sort_unstable();
    }

    /// How far the source was read, for [`Self::has_unread_since`] of a later
    /// scan: the last place, what was at it, and what was read in all.
    pub fn mark(&self) -> String {
        let known = self.read.iter().rev().map(|(place, _)| *place);
        let last = known.into_iter().find(|place| *place < i64::MAX);
        let last = last.unwrap_or_default();
        let all = self.read.iter().map(|(_, digest)| *digest);
        let all = all.fold(0, u64::wrapping_add);
        format!("{last}:{:016x}:{all:016x}", self.digest_at(last))
    }

    fn digest_at(&self, place: i64) -> u64 {
        let start = self.read.partition_point(|(at, _)| *at < place);
        let same = self.read[start..].iter().take_while(|(at, _)| *at == place);
        same.fold(0, |sum, (_, digest)| sum.wrapping_add(*digest))
    }

    /// Whether some of what was left out came after the scan that left `mark`,
    /// so that no scan evaluated it. All of it did in another source.
    pub fn has_unread_since(&self, mark: &str) -> bool {
        let mut parts = mark.split(':');
        let last = parts.next().and_then(|last| last.parse::<i64>().ok());
        self.mark() != mark
            && last.is_none_or(|last| {
                let digest = format!("{:016x}", self.digest_at(last));
                self.latest > last || parts.next() != Some(&*digest)
            })
    }
}

/// Where each observation stands in the order the source was written in. What
/// does not tell its time is taken for the newest, so that nothing hides it.
fn places(batch: &AcquisitionBatch) -> Vec<i64> {
    use telltale_schema::observation::CanonicalObservationV2;
    let place = |(index, observation): (usize, &CanonicalObservationV2)| match &batch.row_times {
        None => i64::try_from(index).unwrap_or(i64::MAX),
        Some(times) => {
            let row = observation.source().source_sequence();
            let row = row.and_then(|row| usize::try_from(row).ok());
            let time = row.and_then(|row| times.get(row).copied().flatten());
            time.unwrap_or(i64::MAX)
        }
    };
    batch.observations.iter().enumerate().map(place).collect()
}

/// Whether each observation belongs to one of the sessions to evaluate: those
/// whose last one was written latest, so that what is new always is. `None` when
/// that is every session.
fn latest_sessions(batch: &AcquisitionBatch, places: &[i64]) -> Option<Vec<bool>> {
    let mut last = std::collections::BTreeMap::new();
    // Among equal places, the later one in the source.
    let mut ranks = Vec::new();
    for (index, observation) in batch.observations.iter().enumerate() {
        let rank = (places[index], index);
        match observation.session_id() {
            None => ranks.push(rank),
            Some(session) => {
                let last = last.entry(session.value()).or_insert(rank);
                *last = rank.max(*last);
            }
        }
    }
    ranks.extend(last.values());
    let left_out = ranks.len().checked_sub(MAX_EVALUATED_SESSIONS)?;
    if left_out == 0 {
        return None;
    }
    let (_, &mut first, _) = ranks.select_nth_unstable(left_out);
    let observations = batch.observations.iter().enumerate();
    let evaluated = observations.map(|(index, observation)| match observation.session_id() {
        None => (places[index], index) >= first,
        Some(session) => last[session.value()] >= first,
    });
    Some(evaluated.collect())
}

/// Drops the observations of the other sessions before anything is made of them,
/// and lists their units. Returns those sessions.
fn leave_out(batch: &mut AcquisitionBatch, places: &[i64], evaluated: &[bool]) -> SessionsLeftOut {
    use telltale_sources::acquisition::TranscriptPositions;
    let mut sessions = SessionsLeftOut::default();
    for ((observation, &place), evaluated) in batch.observations.iter().zip(places).zip(evaluated) {
        sessions.note(observation, place, *evaluated);
        if !evaluated
            && let Some(session) = observation.session_id()
            && !sessions.ids.contains(session.value())
        {
            sessions.ids.insert(session.value().to_owned());
        }
    }
    sessions.read.sort_unstable();
    let observations = batch.observations.iter().zip(evaluated);
    let left_out = observations.filter(|(_, evaluated)| !**evaluated);
    let units = window_units(left_out.map(|(observation, _)| observation));
    batch.quarantined.extend(units);
    // The others keep the positions they have among all of them.
    let positions = std::mem::take(&mut batch.transcript_positions);
    if positions != TranscriptPositions::Unknown {
        batch.transcript_positions = TranscriptPositions::Rows {
            positions: (0..evaluated.len())
                .filter(|&place| evaluated[place])
                .map(|place| positions.get(place))
                .collect(),
            unfound: match positions {
                TranscriptPositions::Rows { unfound, .. } => unfound,
                _ => Default::default(),
            },
        };
    }
    let mut evaluated = evaluated.iter();
    batch
        .observations
        .retain(|_| evaluated.next().is_some_and(|evaluated| *evaluated));
    batch.observations.shrink_to_fit();
    sessions
}

/// Quarantine code for rows whose smallest window still exceeds evaluation
/// work or retained projection capacity, for units a source ran out of work for,
/// and for those of sessions past [`MAX_EVALUATED_SESSIONS`]. Except for the
/// last, findings can still show such a unit when some rules read it.
pub const EVALUATION_CAPACITY_EXCEEDED: &str = "evaluation_capacity_exceeded";

/// Source-atomic composition after acquisition by this module.
#[cfg(test)]
fn finish_batch(
    source: &Source,
    instance: &CorrelationId,
    batch: AcquisitionBatch,
    context: SourceContext<'_>,
) -> Result<SourceResult, SourceFailure> {
    finish_batch_with_work(
        source,
        instance,
        batch,
        context,
        None,
        &EvaluationWorkBudget::default(),
    )
}

fn finish_batch_with_work(
    source: &Source,
    instance: &CorrelationId,
    mut batch: AcquisitionBatch,
    context: SourceContext<'_>,
    detailed: Option<&telltale_detect::v2::DetailedEvaluationOptions>,
    work: &EvaluationWorkBudget,
) -> Result<SourceResult, SourceFailure> {
    let progress = batch.progress;
    let fail = |error: ProcessingError, stage| SourceFailure {
        stage,
        progress,
        acquisition: None,
        processing: Some(error),
        unreadable: None,
    };
    let places = places(&batch);
    let sessions_left_out = match latest_sessions(&batch, &places) {
        None => Default::default(),
        // A smaller window may hold no more sessions than are evaluated.
        Some(_) if !work.shows_what_it_scored() => {
            return Err(fail(ProcessingError::Bounds, FailureStage::Evaluation));
        }
        Some(evaluated) => leave_out(&mut batch, &places, &evaluated),
    };
    let accounting = std::mem::take(&mut batch.accounting);
    let quarantined = std::mem::take(&mut batch.quarantined);
    let bounded = std::mem::take(&mut batch.bounded);
    // Detection reads tokenized copies, made once and charged to the shared
    // work budget; session records, investigation context, accounting and
    // cursors keep reading `batch`'s raw observations.
    let tokenized = context
        .tokenization
        .map(|tokenization| {
            telltale_schema::tokenization::tokenize(
                &batch.observations,
                tokenization.rules.config(),
                &mut |bytes| work.charge(bytes),
            )
        })
        .transpose()
        .map_err(|error| fail(error, FailureStage::Evaluation))?;
    let observations = tokenized
        .as_ref()
        .map_or(batch.observations.as_slice(), |tokenized| {
            tokenized.observations.as_slice()
        });
    let input = CanonicalSourceInput {
        client: source.client,
        source_id: &source.source_id,
        source_instance: Some(instance),
        observations,
    };
    let evaluation = evaluate(input, context, tokenized.as_ref(), detailed, work)
        .map_err(|error| fail(error, FailureStage::Evaluation))?;
    let left_out = sessions_left_out.count() > 0;
    let unevaluated = evaluation
        .unevaluated()
        .iter()
        .map(String::as_str)
        .collect::<std::collections::BTreeSet<_>>();
    let unevaluated = window_units(
        batch
            .observations
            .iter()
            .filter(|observation| unevaluated.contains(observation.observation_id())),
    );
    // Diagnostic-only comparison over the same acquisition. No second source read,
    // no legacy record conversion. Its failures remain diagnostic-only, except
    // that work exhaustion leads to a smaller window where one can be read.
    // The diagnostic comparison shares the work allowance but not scan
    // control: a stop there must not mark a finished evaluation, and after a
    // stop there is no complete evaluation to compare.
    let diagnostic_work = work.without_control();
    let compare = |evaluation: &CanonicalSourceEvaluation| {
        let rules = context
            .pre_policy_rules
            .filter(|_| evaluation.interruption().is_none())?;
        // Nothing is left to compare with, or only a part of the source.
        if work.is_exhausted() || !evaluation.unevaluated().is_empty() || left_out {
            return Some(Err(PolicyMatchAccountingError));
        }
        let input = CanonicalSourceInput {
            client: source.client,
            source_id: &source.source_id,
            source_instance: Some(instance),
            observations,
        };
        let before = match (context.tokenization, tokenized.as_ref()) {
            (Some(tokenization), Some(tokenized)) => tokenization
                .pre_policy_rules
                .ok_or(ProcessingError::Evaluation)
                .and_then(|compiled| {
                    telltale_detect::v2::evaluate_source_tokenized(
                        input,
                        rules,
                        None,
                        None,
                        &diagnostic_work,
                        TokenizedObservations {
                            compiled,
                            report: &tokenized.report,
                        },
                    )
                }),
            _ => evaluate_source_with_work_budget(input, rules, None, &diagnostic_work),
        };
        Some(
            before
                .map_err(|_| PolicyMatchAccountingError)
                .and_then(|before| account_policy(&before, evaluation)),
        )
    };
    let evaluated = Evaluated {
        evaluation,
        accounting,
        quarantined,
        bounded,
        unevaluated,
        sessions_left_out,
    };
    let mut result = report(source, &batch, context, detailed, work, evaluated, compare)?;
    // The result stands, whatever comes of the sessions' earlier rows.
    if !batch.look_back.is_empty() && result.interruption.is_none() {
        let found = look_back::sessions(source, instance, &batch, context, detailed, &result, work);
        if detailed.is_some() {
            result = look_back::joined(result, found);
        } else {
            let found = found.into_iter().map(|found| found.looked_back);
            result.looked_back = found.collect();
        }
    }
    Ok(result)
}

/// Evaluates observations, or their `tokenized` copies in `input`.
fn evaluate(
    input: CanonicalSourceInput<'_>,
    context: SourceContext<'_>,
    tokenized: Option<&telltale_schema::tokenization::Tokenized>,
    detailed: Option<&telltale_detect::v2::DetailedEvaluationOptions>,
    work: &EvaluationWorkBudget,
) -> Result<CanonicalSourceEvaluation, ProcessingError> {
    let (rules, process) = (context.rules, context.process);
    match (context.tokenization, tokenized) {
        (Some(tokenization), Some(tokenized)) => telltale_detect::v2::evaluate_source_tokenized(
            input,
            rules,
            process,
            detailed,
            work,
            TokenizedObservations {
                compiled: tokenization.rules,
                report: &tokenized.report,
            },
        ),
        _ => match detailed {
            Some(options) => telltale_detect::v2::evaluate_source_with_options_and_work_budget(
                input, rules, process, options, work,
            ),
            None => evaluate_source_with_work_budget(input, rules, process, work),
        },
    }
}

/// A source's evaluation and accounting, and what of the source they leave out.
struct Evaluated {
    evaluation: CanonicalSourceEvaluation,
    accounting: SourceAccounting,
    quarantined: Vec<QuarantinedUnit>,
    bounded: Vec<BoundedUnit>,
    /// The units some rule did not read.
    unevaluated: Vec<QuarantinedUnit>,
    /// The sessions of which nothing was evaluated.
    sessions_left_out: SessionsLeftOut,
}

/// Reports an evaluated source. `compare` gives what policy left out of it.
fn report(
    source: &Source,
    batch: &AcquisitionBatch,
    context: SourceContext<'_>,
    detailed: Option<&telltale_detect::v2::DetailedEvaluationOptions>,
    work: &EvaluationWorkBudget,
    evaluated: Evaluated,
    compare: impl FnOnce(
        &CanonicalSourceEvaluation,
    ) -> Option<Result<PolicyMatchAccounting, PolicyMatchAccountingError>>,
) -> Result<SourceResult, SourceFailure> {
    let Evaluated {
        evaluation,
        mut accounting,
        mut quarantined,
        bounded,
        mut unevaluated,
        sessions_left_out,
    } = evaluated;
    let progress = batch.progress;
    let fail = |error: ProcessingError, stage| SourceFailure {
        stage,
        progress,
        acquisition: None,
        processing: Some(error),
        unreadable: None,
    };
    let evaluated_sessions = evaluation.sessions_by_id();
    let interruption = evaluation.interruption();
    if interruption.is_some() {
        // Unevaluated sessions leave evidence unevaluated, and an incomplete
        // evaluation must not establish or replace a baseline.
        accounting.coverage = telltale_sources::acquisition::AccountingCoverage::PartialSource;
        // Activity and MCP usage report finished sessions only.
        accounting
            .sessions
            .retain(|attestation| evaluated_sessions.get(&attestation.session_id).is_some());
    }
    if evaluation.omissions().unread_observations > 0 {
        // Their actions can be missing without a record that says so.
        accounting.coverage = telltale_sources::acquisition::AccountingCoverage::PartialSource;
    }
    if !unevaluated.is_empty() || sessions_left_out.count() > 0 {
        // The rest of the source was evaluated. These units are reported like
        // rows no window holds, and what is left establishes no baseline.
        accounting.coverage = telltale_sources::acquisition::AccountingCoverage::PartialSource;
        quarantined.append(&mut unevaluated);
    }
    let accounted = accounting.sessions.iter();
    let accounted = accounted.map(|session| (&session.session_id, &session.metadata));
    let more = batch.more_sessions.iter();
    let sessions = accounted
        .chain(more.map(|(id, metadata)| (id, metadata)))
        .filter(|(id, _)| evaluated_sessions.get(id).is_some())
        .map(|(session_id, metadata)| Event3SessionMetadata {
            session_id,
            agent: metadata.agent.known(),
            model: metadata.model.known(),
            provider: metadata.provider.known(),
        })
        .collect::<Vec<_>>();
    let hash = path_hash(&source.path);
    let mut projected = project_event3(
        &evaluation,
        &Event3CompatibilityContext {
            source_path_hash: &hash,
            sessions: &sessions,
            risk_thresholds: context.risk_thresholds,
        },
    )
    .map_err(|error| fail(error, FailureStage::Projection))?;
    let activity = evaluate_activity(
        &evaluation,
        &accounting,
        &hash,
        context.prior,
        context.baseline_deviation,
        context.risk_thresholds,
    );
    if work.has_failed_past_allowance() {
        return Err(fail(ProcessingError::Bounds, FailureStage::Evaluation));
    }
    let policy_accounting = compare(&evaluation);
    // Only the counts are lost with the comparison, so a finished reading of long
    // text is kept without them.
    let keeps = work.fails_past_allowance() || work.shows_what_it_scored();
    if work.is_exhausted() && !keeps {
        return Err(fail(ProcessingError::Bounds, FailureStage::Evaluation));
    }
    let mcp = telltale_detect::mcp::project_mcp_usage(
        source,
        &accounting,
        context.mcp_servers,
        context.risk_thresholds,
    );
    // Neither decides a detection, so neither may take one with it.
    let baseline_replacement = match (activity, mcp) {
        (Ok(activity), Ok(mcp)) => {
            projected.events.extend(activity.events);
            projected.events.extend(mcp);
            activity.replacement
        }
        _ => {
            projected.omissions.activity = true;
            BaselineReplacement::NoReplacement
        }
    };
    if projected.omissions.activity {
        accounting.coverage = telltale_sources::acquisition::AccountingCoverage::PartialSource;
    }
    if detailed.is_some()
        && crate::session_records::link_actions(batch, &mut projected.action_findings).is_err()
    {
        projected.omissions.unlinked_action_records = projected.action_findings.len();
    }
    let mut visibility_limits = evaluation.visibility_limits().clone();
    if projected.omissions.process_events > 0 {
        visibility_limits.insert(telltale_detect::v2::VisibilityLimit::ProcessEventsOmitted);
    }
    let mut completion = projected.completion;
    if sessions_left_out.count() > 0 {
        visibility_limits.insert(telltale_detect::v2::VisibilityLimit::DetectorNotEvaluated);
        completion = EvaluationCompletion::VisibilityLimited;
    }
    Ok(SourceResult {
        action_findings: projected.action_findings,
        semantic_provenance: semantic_provenance(context, detailed),
        events: projected.events,
        occurrences: projected.occurrences,
        completion,
        visibility_limits: visibility_limits.into_iter().collect(),
        progress,
        accounting,
        skipped_contributions: batch.skipped_contributions,
        baseline_replacement,
        policy_accounting,
        quarantined,
        bounded,
        window_bytes: None,
        message_overlap_from: batch.message_overlap_from,
        interruption,
        omissions: projected.omissions,
        large: None,
        detection_matches: projected.detection_matches,
        sessions_left_out,
        session_positions: batch.session_positions.clone(),
        looked_back: Vec::new(),
    })
}

#[cfg(test)]
pub(crate) mod tests;
