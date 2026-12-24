//! The order in which one scan reads its sources. A large one takes long and
//! much memory: a system short of it may end the process. So a scan first reads
//! all others, writes their events and saves the state, and then reads the large
//! ones one after the other, the smallest first, each with its own events and
//! state. What ends the process at one of them costs none of the sources before
//! it, in this scan or any later one. The summary is of the whole scan.

use super::*;
use telltale_sources::acquisition::{MAX_WHOLE_SOURCE_BYTES, reads_large_sources};

/// Whether the source is read after all others.
pub(super) fn is_large(source: &Source) -> bool {
    reads_large_sources(source) && size(source) > MAX_WHOLE_SOURCE_BYTES as u64
}

fn size(source: &Source) -> u64 {
    std::fs::metadata(&source.path).map_or(0, |file| file.len())
}

pub(super) fn run_scan_with_recorder(
    config: ScanConfig<'_>,
    targets: ScanTargets,
    save_policy: StateSavePolicy,
    recorder: &mut ScanRecorder<'_>,
) -> Result<ScanRunResult, Box<dyn std::error::Error>> {
    let mut report = run_scan_part(config, targets, save_policy, recorder, None)?;
    let mut large = std::mem::take(&mut report.large_sources);
    large.sort_by_cached_key(size);
    for source in large {
        // An alert that could not be written fails the scan.
        if report.alert_persistence_error.is_some() {
            break;
        }
        let (began, stamp) = (Instant::now(), watch::Stamp::before_read(&source));
        let targets = ScanTargets::Targeted {
            sources: vec![source.clone()],
            discovery: report.source_discovery.clone(),
        };
        let part = run_scan_part(config, targets, save_policy, recorder, Some(&report))?;
        if let Some(large) = config.large_sources {
            let complete = part.source_processing.parse_error_source_count == 0
                && !part.source_processing.large_source_incomplete;
            let mut large = large.borrow_mut();
            large.note_read(&source, stamp, began, Instant::now(), complete);
        }
        report.add(part)?;
    }
    report_scan(config, recorder, report)
}

/// Totals a health event states.
#[derive(Clone, Copy)]
pub(super) struct ScanTotals {
    pub(super) scan_duration_ms: u64,
    pub(super) emitted_count: u64,
    pub(super) suppressed_count: u64,
    pub(super) scanner_error_count: u64,
}

impl ScanTotals {
    pub(super) fn after(self, earlier: Option<&Self>) -> Self {
        let Some(earlier) = earlier else {
            return self;
        };
        Self {
            scan_duration_ms: self.scan_duration_ms + earlier.scan_duration_ms,
            emitted_count: self.emitted_count + earlier.emitted_count,
            suppressed_count: self.suppressed_count + earlier.suppressed_count,
            scanner_error_count: self.scanner_error_count + earlier.scanner_error_count,
        }
    }
}

/// What the summary says of the parts that have run.
pub(super) struct ScanReport {
    /// Every selected source.
    pub(super) sources: Vec<Source>,
    /// Those among them that are left to later parts.
    pub(super) large_sources: Vec<Source>,
    pub(super) mcp_servers: Vec<telltale_core::inventory::McpServerInventory>,
    pub(super) totals: ScanTotals,
    pub(super) health: Event,
    pub(super) activity_count: usize,
    pub(super) detection_count: usize,
    pub(super) session_risk_summary_count: usize,
    pub(super) rule_count: usize,
    pub(super) active_policy_name: Option<String>,
    pub(super) sink_failures: Vec<SinkFailure>,
    pub(super) alert_persistence_error: Option<Box<dyn std::error::Error>>,
    pub(super) source_processing: SourceProcessingAccounting,
    pub(super) detection_flow: DetectionFlowAccounting,
    pub(super) source_discovery: SourceDiscoveryAccounting,
    pub(super) targeted: bool,
    pub(super) effective_configuration: serde_json::Value,
    pub(super) retired_after_current_read: BTreeSet<&'static str>,
    pub(super) full_scan_discovery: Option<(Vec<Source>, SourceDiscoveryAccounting)>,
    pub(super) last_health_unix_ms: Option<u64>,
}

impl ScanReport {
    /// Adds a later part, whose totals and health include the earlier ones.
    fn add(&mut self, part: Self) -> Result<(), RiskAccountingError> {
        self.totals = part.totals;
        self.health = part.health;
        self.activity_count += part.activity_count;
        self.detection_count += part.detection_count;
        self.session_risk_summary_count += part.session_risk_summary_count;
        self.sink_failures.extend(part.sink_failures);
        self.alert_persistence_error = part.alert_persistence_error;
        self.source_processing.add(part.source_processing)?;
        self.detection_flow.add(part.detection_flow);
        self.last_health_unix_ms = part.last_health_unix_ms.max(self.last_health_unix_ms);
        Ok(())
    }
}

impl SourceProcessingAccounting {
    /// Adds a part that read large sources: none of them is deferred or in a
    /// retired format.
    fn add(&mut self, part: Self) -> Result<(), RiskAccountingError> {
        // Names every field, so that a new one cannot be left out of the summary.
        let Self {
            selected_source_count,
            parse_success_source_count,
            empty_source_count,
            parse_error_source_count,
            parsed_record_count,
            record_kind_counts,
            evaluation_complete_source_count,
            visibility_limited_source_count,
            accounting_complete_source_count,
            accounting_partial_source_count,
            failures,
            large_source_incomplete,
            waiting_large_source_count,
            quarantined_unit_count,
            evaluation_capacity_exceeded,
            activity_omitted,
            unclassified_tool_calls,
            tool_operand_drift,
            incomplete_window_source_count,
            evaluated_window_count,
            quarantined_units,
            bounded_value_unit_count,
            bounded_value_units,
            evidence_match_omitted_count,
            process_event_omitted_count,
            admission: _,
            unsupported_format_source_count: _,
            unsupported_formats: _,
        } = part;
        self.selected_source_count += selected_source_count;
        self.parse_success_source_count += parse_success_source_count;
        self.empty_source_count += empty_source_count;
        self.parse_error_source_count += parse_error_source_count;
        for (kind, count) in record_kind_counts {
            let total = self.record_kind_counts.entry(kind).or_default();
            *total = added(*total, count)?;
        }
        self.parsed_record_count = added(self.parsed_record_count, parsed_record_count)?;
        self.evaluation_complete_source_count += evaluation_complete_source_count;
        self.visibility_limited_source_count += visibility_limited_source_count;
        self.accounting_complete_source_count += accounting_complete_source_count;
        self.accounting_partial_source_count += accounting_partial_source_count;
        for (category, count) in failures {
            *self.failures.entry(category).or_default() += count;
        }
        self.waiting_large_source_count += waiting_large_source_count;
        self.large_source_incomplete |= large_source_incomplete;
        self.evaluation_capacity_exceeded |= evaluation_capacity_exceeded;
        self.activity_omitted |= activity_omitted;
        self.quarantined_unit_count += quarantined_unit_count;
        self.quarantined_units.extend(quarantined_units);
        self.quarantined_units
            .truncate(MAX_REPORTED_QUARANTINED_UNITS);
        self.unclassified_tool_calls =
            added(self.unclassified_tool_calls, unclassified_tool_calls)?;
        self.tool_operand_drift = added(self.tool_operand_drift, tool_operand_drift)?;
        self.incomplete_window_source_count += incomplete_window_source_count;
        self.evaluated_window_count += evaluated_window_count;
        self.bounded_value_unit_count += bounded_value_unit_count;
        self.bounded_value_units.extend(bounded_value_units);
        self.evidence_match_omitted_count += evidence_match_omitted_count;
        self.process_event_omitted_count += process_event_omitted_count;
        Ok(())
    }
}

fn added(total: u64, count: u64) -> Result<u64, RiskAccountingError> {
    total
        .checked_add(count)
        .ok_or(RiskAccountingError::Overflow)
}

impl DetectionFlowAccounting {
    fn add(&mut self, part: Self) {
        self.effective_detection_candidate_count += part.effective_detection_candidate_count;
        self.matched_rule_id_count += part.matched_rule_id_count;
        self.allowlist_marked_detection_count += part.allowlist_marked_detection_count;
        self.state_deduplicated_detection_count += part.state_deduplicated_detection_count;
        self.emitted_detection_count += part.emitted_detection_count;
        use PolicyMatchAccountingState::{Available, NotApplicable, Unavailable};
        let counted = match (
            &mut self.policy_match_accounting,
            part.policy_match_accounting,
        ) {
            (NotApplicable, _) => return,
            (Available(total), Available(part)) => checked_add_policy_match_accounting(total, part),
            _ => None,
        };
        if counted.is_none() {
            self.policy_match_accounting = Unavailable;
        }
    }
}
