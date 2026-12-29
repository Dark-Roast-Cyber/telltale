//! Scanner adapter for native acquisition -> evaluation -> Event3.
//! Source semantics live in telltale_core::canonical_runtime;
//! this adapter retains scanner policy and compatibility error events only.

use telltale_core::canonical_runtime::{
    SessionsLeftOut, SourceContext, SourceFailure, SourceResult,
};
use telltale_detect::baseline::BaselineDeviationConfig;
use telltale_detect::v2::EvaluationCompletion;
use telltale_detect::v2::RuleV1CompatibilityPlan;
use telltale_detect::v2::activity::BaselineReplacement;
use telltale_rules::process_chain::CompiledProcessChainRules;
#[cfg(test)]
use telltale_schema::event::path_hash;
use telltale_schema::observation::{MAX_CANONICAL_RETAINED_BYTES, ObservedAt};
use telltale_sources::acquisition::{
    AcquisitionError, AcquisitionProgress, BoundedUnit, MISSING_END_CODES, QuarantinedUnit,
    SourceAccounting, resume_descriptor,
};
#[cfg(test)]
use telltale_sources::acquisition::{AcquisitionOptions, acquire_source};

use super::{
    Event, ProcessChainConfig, ScanState, Source, SourceProcessingStatus,
    resumable_read_for_scan_source, should_stage_sqlite_ingestion_cursors,
    sqlite_progress_candidate,
};

pub(super) struct CanonicalProcessingResult {
    pub events: Vec<Event>,
    pub status: SourceProcessingStatus,
    pub progress: AcquisitionProgress,
    /// It went on from a position ahead of the clock, see [`SourceRead::is_ahead`].
    ///
    /// [`SourceRead::is_ahead`]: telltale_sources::acquisition::SourceRead::is_ahead
    pub resumed_ahead: bool,
    pub completion: Option<EvaluationCompletion>,
    pub failure: Option<SourceFailure>,
    /// One accounting per evaluated window, oldest first; empty on failure
    /// before any window was evaluated.
    pub accounting: Vec<SourceAccounting>,
    pub baseline_replacement: BaselineReplacement,
    pub policy_accounting: Option<
        Result<
            telltale_detect::v2::PolicyMatchAccounting,
            telltale_detect::v2::PolicyMatchAccountingError,
        >,
    >,
    /// Source ID and coordinates of units excluded for exceeding a size bound.
    pub quarantined: Vec<(String, QuarantinedUnit)>,
    pub large: Option<telltale_core::canonical_runtime::LargeSourceReport>,
    /// Source ID and coordinates of units evaluated with replaced tool values.
    pub bounded: Vec<(String, BoundedUnit)>,
    /// Activity facts left out of the accounting, over all windows.
    pub skipped_contributions: u64,
    /// Matches whose evidence no detection event shows.
    pub evidence_matches_omitted: usize,
    /// Process-chain detections without an event.
    pub process_events_omitted: usize,
    /// Sessions of which nothing was evaluated, because the source has too many.
    pub sessions_left_out: SessionsLeftOut,
    /// The position of each row in its session, for a source read whole in which
    /// `source_sequence` changes.
    pub session_positions: Option<Vec<u64>>,
    /// Whether the activity and MCP usage events of a window are missing.
    pub activity_omitted: bool,
    pub detection_matches: Vec<telltale_detect::v2::DetectionMatches>,
    /// Detections with what their sessions did before this read.
    pub looked_back: Vec<telltale_core::canonical_runtime::LookedBack>,
    /// The retired format code when the source was skipped as one: not a
    /// failure, not evaluated, and never progress or a baseline.
    pub unsupported_format: Option<&'static str>,
    /// The retired format code a store matched although scanner state shows
    /// it was read in the current format before; the source failed instead.
    pub retired_after_current_read: Option<&'static str>,
}

#[derive(Default)]
pub(super) struct CanonicalProcessingOptions<'a> {
    pub mcp_servers: &'a [telltale_core::inventory::McpServerInventory],
    pub risk_thresholds: telltale_schema::scoring::RiskThresholds,
    pub large_source_bytes: telltale_sources::acquisition::LargeSourceBytes,
    pub backfill: bool,
    /// Forensic history: read windowed streams (OpenCode v2 stores) from their
    /// earliest entry and drain without a window limit. Scan state is neither
    /// read nor kept.
    pub history: bool,
    pub dry_run: bool,
    pub baseline_deviation: BaselineDeviationConfig,
    pub pre_policy_rules: Option<&'a RuleV1CompatibilityPlan>,
    /// Experimental `tokenization:` setting, compiled for both plans.
    pub tokenization: Option<telltale_core::canonical_runtime::SourceTokenization<'a>>,
}

impl CanonicalProcessingResult {
    /// The cursor stream this result's progress belongs to, and its
    /// high-water. Eligible for staging only; this operation never mutates
    /// ScanState. Each stream stages its own cursor. An empty completed window
    /// retains `prior_checkpoint` (that stream's stored checkpoint) but clears
    /// continuation.
    pub(super) fn sqlite_progress_cursor(
        &self,
        dry_run: bool,
        backfill: bool,
        prior_checkpoint: Option<i64>,
    ) -> Option<(&'static str, i64, bool)> {
        if !should_stage_sqlite_ingestion_cursors(dry_run, backfill) {
            return None;
        }
        let stream = self.progress.stream()?;
        let draining = self.progress.is_cut();
        let completed_window = self.progress.is_window() && !draining;
        let high_water = self
            .progress
            .high_water()
            .or(prior_checkpoint.filter(|_| completed_window));
        sqlite_progress_candidate(true, high_water, self.status)
            .map(|value| (stream, value, draining))
    }

    #[cfg(test)]
    pub(super) fn sqlite_progress_candidate(&self, dry_run: bool, backfill: bool) -> Option<i64> {
        self.sqlite_progress_cursor(dry_run, backfill, None)
            .map(|(_, high_water, _)| high_water)
    }
}

/// `observed_at` is supplied once by the scanner acquisition caller (its existing
/// UTC clock boundary), never inferred from records or used as occurred_at.
pub(super) fn process_canonical_source(
    source: &Source,
    state: &ScanState,
    processing: CanonicalProcessingOptions<'_>,
    observed_at: ObservedAt,
    rules: &RuleV1CompatibilityPlan,
    process: Option<(&CompiledProcessChainRules, &ProcessChainConfig)>,
) -> CanonicalProcessingResult {
    let sqlite = resume_descriptor(source).map(|descriptor| {
        if processing.history {
            descriptor.history()
        } else {
            // Reuse scanner-owned cursor/overlap policy, including dry-run/backfill.
            resumable_read_for_scan_source(
                descriptor,
                source,
                state,
                processing.backfill,
                processing.dry_run,
            )
        }
    });
    let context = SourceContext {
        mcp_servers: processing.mcp_servers,
        rules,
        pre_policy_rules: processing.pre_policy_rules,
        process,
        prior: &state.baseline_snapshots,
        baseline_deviation: processing.baseline_deviation,
        tokenization: processing.tokenization,
        risk_thresholds: processing.risk_thresholds,
        large_source_bytes: processing.large_source_bytes,
    };
    let process_window = |sqlite| {
        let read = || {
            telltale_core::canonical_runtime::process_source(
                source,
                observed_at.clone(),
                sqlite,
                context,
            )
        };
        #[cfg(test)]
        let read = || tests::interleaving::during_read(read);
        read()
    };
    #[cfg(test)]
    let sqlite = sqlite.map(tests::interleaving::first_read);
    let first = process_window(sqlite);
    let mut window_bytes = first.as_ref().ok().and_then(|result| result.window_bytes);
    let mut overlap_from = first
        .as_ref()
        .ok()
        .and_then(|result| result.message_overlap_from);
    let mut result = adapt_result(source, first);
    result.resumed_ahead = sqlite.is_some_and(|read| read.is_ahead());
    if let Some(format) = retired_format(&result) {
        // A store already read in the current format (a windowed stream has
        // a cursor; the retired `part` stream does not count) that now
        // looks retired may have been altered to hide its sessions: it fails
        // as an unsupported schema, as before retired formats were reported.
        let read_before = resume_descriptor(source).is_some_and(|descriptor| {
            descriptor.windowed_streams().iter().any(|stream| {
                state
                    .sqlite_ingestion_cursor_time_updated(source, stream)
                    .is_some()
            })
        });
        if !read_before {
            return CanonicalProcessingResult::unsupported(format);
        }
        if let Some(failure) = result.failure.as_mut() {
            failure.acquisition = Some(AcquisitionError::UnsupportedSourceSchema);
        }
        result.retired_after_current_read = Some(format);
    }
    // A backlog larger than one window (OpenCode v2) is drained here, window
    // after window. Each next window re-reads the tail of the last one, at
    // most half of it and at most an hour before its high-water, so a
    // correlation straddling the cut is still evaluated whole; repeated
    // detections are deduplicated like those of the routine overlap. When
    // the tail alone would fill a window, the next window starts strictly
    // after the high-water instead, so draining always advances. A window
    // that fit after shrinking sets the size for the next ones, so the search
    // is not repeated for every window. Events of every window
    // are released together with the final position, so output gating is
    // unchanged; a later window that fails keeps the earlier windows and
    // their position, and reports the failure.
    let mut quarantined = ReportedUnits::default();
    quarantined.add(&result.quarantined, 0, quarantine_key);
    let mut bounded = ReportedUnits::default();
    bounded.add(&result.bounded, 0, bounded_key);
    let mut windows = 1;
    let mut fitted = 0;
    while let (Some(options), true, Some(high_water), None) = (
        sqlite,
        result.progress.is_cut(),
        result.progress.high_water(),
        &result.failure,
    ) {
        if !processing.history && windows >= drain_window_limit() {
            break;
        }
        #[cfg(test)]
        tests::interleaving::between_windows();
        windows += 1;
        // A history pass can take long; report progress, never content.
        if processing.history && windows % HISTORY_PROGRESS_WINDOWS == 0 {
            eprintln!("history: {windows} windows evaluated");
        }
        let strict = options
            .continue_after(high_water)
            .with_window_bytes(window_bytes);
        let next = match overlap_from {
            Some(from) => {
                let overlapped = process_window(Some(
                    strict.reread_from(from.max(high_water.saturating_sub(DRAIN_OVERLAP_MS))),
                ));
                if advances(&overlapped, high_water) {
                    overlapped
                } else {
                    process_window(Some(strict))
                }
            }
            None => process_window(Some(strict)),
        };
        if let Ok(next) = &next {
            // A shrunken size that keeps fitting doubles again, so a dense
            // stretch does not shrink the rest of the drain.
            if next.window_bytes == window_bytes {
                fitted += 1;
            } else {
                fitted = 0;
                window_bytes = next.window_bytes;
            }
            if fitted == WINDOW_GROWTH_AFTER {
                fitted = 0;
                window_bytes = window_bytes
                    .and_then(|bytes| bytes.checked_mul(2))
                    .filter(|bytes| *bytes < MAX_CANONICAL_RETAINED_BYTES);
            }
        }
        overlap_from = next
            .as_ref()
            .ok()
            .and_then(|result| result.message_overlap_from);
        // A quarantined row in the re-read tail is quarantined again; it is
        // still one excluded unit and needs no second scanner error.
        let next = next.map(|mut next| {
            next.quarantined
                .retain(|unit| !quarantined.contains(&result.quarantined, unit, quarantine_key));
            // Likewise a re-read row with replaced values.
            next.bounded
                .retain(|unit| !bounded.contains(&result.bounded, unit, bounded_key));
            next
        });
        let next = adapt_result(source, next);
        result.events.extend(next.events);
        let earlier = (result.quarantined.len(), result.bounded.len());
        result.quarantined.extend(next.quarantined);
        quarantined.add(&result.quarantined, earlier.0, quarantine_key);
        result.bounded.extend(next.bounded);
        bounded.add(&result.bounded, earlier.1, bounded_key);
        result.skipped_contributions = result
            .skipped_contributions
            .saturating_add(next.skipped_contributions);
        result.evidence_matches_omitted += next.evidence_matches_omitted;
        result.process_events_omitted += next.process_events_omitted;
        result.activity_omitted |= next.activity_omitted;
        result.sessions_left_out.extend(next.sessions_left_out);
        result.detection_matches.extend(next.detection_matches);
        result.looked_back.extend(next.looked_back);
        result.accounting.extend(next.accounting);
        match next.failure {
            None => {
                result.progress = next.progress;
                result.completion = match (result.completion, next.completion) {
                    (
                        Some(EvaluationCompletion::Complete),
                        Some(EvaluationCompletion::Complete),
                    ) => Some(EvaluationCompletion::Complete),
                    _ => Some(EvaluationCompletion::VisibilityLimited),
                };
                // Each window replaces the source's contribution, exactly as
                // separate scans of the same windows would.
                result.baseline_replacement = next.baseline_replacement;
                result.policy_accounting = merge_policy_accounting(
                    result.policy_accounting.take(),
                    next.policy_accounting,
                );
            }
            Some(failure) => {
                result.failure = Some(failure);
                break;
            }
        }
    }
    // Scanner mode owns staging eligibility; the semantic operation does not
    // know about dry-run/backfill or installation.
    if processing.dry_run || processing.backfill || processing.history {
        result.baseline_replacement = BaselineReplacement::NoReplacement;
    }
    result
}

/// The units a scan already reported, found by a hash of their coordinates: a
/// long drain can report many, and each window is compared with all of them.
#[derive(Default)]
struct ReportedUnits(std::collections::HashMap<u64, Vec<usize>>);

impl ReportedUnits {
    /// Remember `units` from index `from` on.
    fn add<T>(&mut self, units: &[(String, T)], from: usize, key: fn(&T) -> u64) {
        for (index, (_, unit)) in units.iter().enumerate().skip(from) {
            self.0.entry(key(unit)).or_default().push(index);
        }
    }

    fn contains<T: PartialEq>(&self, units: &[(String, T)], unit: &T, key: fn(&T) -> u64) -> bool {
        self.0
            .get(&key(unit))
            .is_some_and(|places| places.iter().any(|&place| units[place].1 == *unit))
    }
}

fn quarantine_key(unit: &QuarantinedUnit) -> u64 {
    unit_key(&unit.native_id, unit.source_sequence, unit.code)
}

fn bounded_key(unit: &BoundedUnit) -> u64 {
    unit_key(&unit.native_id, unit.source_sequence, "")
}

fn unit_key(native_id: &str, sequence: u64, code: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::hash::DefaultHasher::new();
    (native_id, sequence, code).hash(&mut hasher);
    hasher.finish()
}

/// Cut windows drained by one routine scan; the rest continue
/// next scan. History mode drains without this limit.
const MAX_DRAIN_WINDOWS_PER_SCAN: usize = 64;

fn drain_window_limit() -> usize {
    #[cfg(test)]
    return tests::interleaving::window_limit();
    #[cfg(not(test))]
    MAX_DRAIN_WINDOWS_PER_SCAN
}

/// Windows between history progress lines on stderr.
const HISTORY_PROGRESS_WINDOWS: usize = 50;

/// Windows that fit at a shrunken size before the next one tries twice it.
const WINDOW_GROWTH_AFTER: usize = 4;

/// The most a drain window re-reads before the last high-water: the longest
/// bundled correlation window.
const DRAIN_OVERLAP_MS: i64 = 3_600_000;

/// Whether an overlapped window read after `high_water` moved past it on its
/// own. A failure, or rows quarantined because even the smallest window
/// exceeded capacity, could stem from re-read rows, so the window is then read
/// strictly after the high-water instead.
fn advances(window: &Result<SourceResult, SourceFailure>, high_water: i64) -> bool {
    match window {
        Ok(result)
            if result.quarantined.iter().any(|unit| {
                unit.code == telltale_core::canonical_runtime::EVALUATION_CAPACITY_EXCEEDED
            }) =>
        {
            false
        }
        Ok(result) => {
            !result.progress.is_cut()
                || result
                    .progress
                    .high_water()
                    .is_some_and(|next| next > high_water)
        }
        Err(_) => false,
    }
}

type PolicyAccounting = Option<
    Result<
        telltale_detect::v2::PolicyMatchAccounting,
        telltale_detect::v2::PolicyMatchAccountingError,
    >,
>;

fn merge_policy_accounting(left: PolicyAccounting, right: PolicyAccounting) -> PolicyAccounting {
    let (Some(left), Some(right)) = (left, right) else {
        return None;
    };
    let (Ok(left), Ok(right)) = (left, right) else {
        return Some(Err(telltale_detect::v2::PolicyMatchAccountingError));
    };
    let add = |left: u64, right: u64| {
        left.checked_add(right)
            .ok_or(telltale_detect::v2::PolicyMatchAccountingError)
    };
    Some((|| {
        Ok(telltale_detect::v2::PolicyMatchAccounting {
            pre_policy_detection_candidate_count: add(
                left.pre_policy_detection_candidate_count,
                right.pre_policy_detection_candidate_count,
            )?,
            fully_filtered_detection_candidate_count: add(
                left.fully_filtered_detection_candidate_count,
                right.fully_filtered_detection_candidate_count,
            )?,
            filtered_rule_id_count: add(left.filtered_rule_id_count, right.filtered_rule_id_count)?,
        })
    })())
}

/// The retired format a first read recognized, when an adapter declares it.
/// Any other acquisition failure, including a later drain window that finds
/// the store changed, stays a failure.
fn retired_format(result: &CanonicalProcessingResult) -> Option<&'static str> {
    match result.failure.as_ref()?.acquisition? {
        AcquisitionError::RetiredFormat { format }
            if telltale_sources::retired::retired_source_format(format).is_some() =>
        {
            Some(format)
        }
        _ => None,
    }
}

impl CanonicalProcessingResult {
    pub(super) fn unsupported(format: &'static str) -> Self {
        Self {
            resumed_ahead: false,
            events: Vec::new(),
            status: SourceProcessingStatus::Failed,
            progress: AcquisitionProgress::None,
            completion: None,
            failure: None,
            accounting: Vec::new(),
            baseline_replacement: BaselineReplacement::NoReplacement,
            policy_accounting: None,
            quarantined: Vec::new(),
            bounded: Vec::new(),
            skipped_contributions: 0,
            evidence_matches_omitted: 0,
            large: None,
            process_events_omitted: 0,
            activity_omitted: false,
            sessions_left_out: SessionsLeftOut::default(),
            session_positions: None,
            detection_matches: Vec::new(),
            looked_back: Vec::new(),
            unsupported_format: Some(format),
            retired_after_current_read: None,
        }
    }
}

/// How many records the units are of: one is listed once for each code it has.
pub(super) fn record_count<'a>(units: impl Iterator<Item = &'a QuarantinedUnit>) -> u64 {
    let mut records = std::collections::BTreeSet::new();
    let mut unnamed = 0u64;
    for unit in units {
        match unit.stands_for() {
            Some(count) => unnamed = unnamed.saturating_add(count),
            None => _ = records.insert((&unit.session_id, &unit.native_id, unit.source_sequence)),
        }
    }
    unnamed.saturating_add(records.len() as u64)
}

/// Tells what kinds of damage a source's quarantine event stands for, by code,
/// and in how many records. The kinds, a session that had none so far and the
/// growth of the number decide whether the event is news.
fn describe_damage(event: &mut Event, quarantined: &[QuarantinedUnit]) {
    let damaged = quarantined.iter().filter(|unit| unit.is_damage());
    let codes = damaged.clone().map(|unit| unit.code);
    let count = record_count(damaged);
    if count == 0 {
        return;
    }
    let codes = codes.collect::<std::collections::BTreeSet<_>>();
    let codes = codes
        .into_iter()
        .map(|code| (crate::state::DAMAGE_FIELD, code.to_owned()));
    let count = (crate::state::DAMAGED_UNITS_FIELD, count.to_string());
    describe(event, codes.chain([count]));
}

/// Tells why the end of a source is missing. That is news whatever else was
/// reported of the source.
fn describe_missing_end(event: &mut Event, quarantined: &[QuarantinedUnit]) {
    let has = |code: &&str| quarantined.iter().any(|unit| unit.code == *code);
    let reasons = MISSING_END_CODES.into_iter().filter(has);
    let reasons = reasons.map(|code| (crate::state::MISSING_END_FIELD, code.to_owned()));
    describe(event, reasons);
}

fn describe(event: &mut Event, evidence: impl Iterator<Item = (&'static str, String)>) {
    for (field, redacted_value) in evidence {
        event.evidence.push(telltale_schema::event::Evidence {
            field: field.to_owned(),
            redacted_value,
            hash: None,
            rule_id: None,
        });
    }
}

fn adapt_result(
    source: &Source,
    result: Result<SourceResult, telltale_core::canonical_runtime::SourceFailure>,
) -> CanonicalProcessingResult {
    match result {
        Ok(result) => CanonicalProcessingResult {
            events: {
                let mut events = result.events;
                // One scanner error per evaluated window: quarantine, the
                // stronger condition, takes precedence over process chains
                // without an event, and those over missing activity. Replaced
                // values are reported beside it: another reason hides none.
                if !result.quarantined.is_empty() {
                    let mut event = telltale_core::canonical_runtime::quarantine_event(source);
                    describe_missing_end(&mut event, &result.quarantined);
                    describe_damage(&mut event, &result.quarantined);
                    events.push(event);
                } else if result.omissions.process_events > 0 {
                    events.push(
                        telltale_core::canonical_runtime::omitted_process_events_event(source),
                    );
                } else if result.omissions.activity {
                    events.push(telltale_core::canonical_runtime::omitted_activity_event(
                        source,
                    ));
                }
                if !result.bounded.is_empty() {
                    events.push(telltale_core::canonical_runtime::bounded_values_event(
                        source,
                    ));
                }
                events
            },
            quarantined: result
                .quarantined
                .into_iter()
                .map(|unit| (source.source_id.clone(), unit))
                .collect(),
            bounded: result
                .bounded
                .into_iter()
                .map(|unit| (source.source_id.clone(), unit))
                .collect(),
            evidence_matches_omitted: result.omissions.evidence_matches,
            large: result.large,
            process_events_omitted: result.omissions.process_events,
            activity_omitted: result.omissions.activity,
            sessions_left_out: result.sessions_left_out,
            session_positions: result.session_positions,
            detection_matches: result.detection_matches,
            looked_back: result.looked_back,
            status: SourceProcessingStatus::from_canonical(Ok(result.completion)),
            progress: result.progress,
            resumed_ahead: false,
            completion: Some(result.completion),
            failure: None,
            accounting: vec![result.accounting],
            skipped_contributions: result.skipped_contributions,
            baseline_replacement: result.baseline_replacement,
            policy_accounting: result.policy_accounting,
            unsupported_format: None,
            retired_after_current_read: None,
        },
        Err(error) => CanonicalProcessingResult {
            events: vec![error.event(source)],
            status: SourceProcessingStatus::Failed,
            progress: error.progress,
            resumed_ahead: false,
            completion: None,
            failure: Some(error),
            accounting: Vec::new(),
            baseline_replacement: BaselineReplacement::NoReplacement,
            policy_accounting: None,
            quarantined: Vec::new(),
            bounded: Vec::new(),
            skipped_contributions: 0,
            evidence_matches_omitted: 0,
            large: None,
            process_events_omitted: 0,
            activity_omitted: false,
            sessions_left_out: SessionsLeftOut::default(),
            session_positions: None,
            detection_matches: Vec::new(),
            looked_back: Vec::new(),
            unsupported_format: None,
            retired_after_current_read: None,
        },
    }
}

#[cfg(test)]
pub(super) mod tests;
