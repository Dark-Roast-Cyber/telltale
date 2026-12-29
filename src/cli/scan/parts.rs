//! The order in which one scan reads its sources. A large one takes long and
//! much memory: a system short of it may end the process. So a scan first reads
//! all others, writes their events and saves the state, and then reads the large
//! ones one after the other, the smallest first, each with its own events and
//! state. What ends the process at one of them costs none of the sources before
//! it, in this scan or any later one. The summary is of the whole scan. Watch reads
//! one of them in a scan (`watch::large_sources`).

use super::*;
use crate::file_lock::is_lock_busy;
use telltale_sources::acquisition::{MAX_WHOLE_SOURCE_BYTES, reads_large_sources};

/// Whether the source is read after all others.
pub(super) fn is_large(source: &Source) -> bool {
    is_large_at(source, size(source))
}

/// The same for a source that had this size.
pub(super) fn is_large_at(source: &Source, bytes: u64) -> bool {
    reads_large_sources(source) && bytes > MAX_WHOLE_SOURCE_BYTES as u64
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
    let report = run_parts(config, targets, save_policy, recorder)?;
    report_scan(config, recorder, report)
}

pub(super) fn run_parts(
    config: ScanConfig<'_>,
    targets: ScanTargets,
    save_policy: StateSavePolicy,
    recorder: &mut ScanRecorder<'_>,
) -> Result<ScanReport, Box<dyn std::error::Error>> {
    let budget = match save_policy {
        StateSavePolicy::Always => DeliveryBudget::scan(),
        StateSavePolicy::OnChange => DeliveryBudget::turn(),
    };
    let mut report = run_scan_part(config, targets, save_policy, recorder, None, &budget)?;
    let mut large = std::mem::take(&mut report.large_sources);
    large.sort_by_cached_key(size);
    for (at, source) in large.iter().enumerate() {
        let stops = config
            .large_sources
            .is_some_and(|large| large.borrow().stops());
        // An alert that could not be written fails the scan.
        if report.alert_persistence_error.is_some() || stops {
            report.source_processing.waiting_large_source_count += large.len() - at;
            break;
        }
        let stamp = config
            .large_sources
            .and_then(|large| large.borrow().before_read(source));
        let began = Instant::now();
        let targets = ScanTargets::Targeted {
            sources: vec![source.clone()],
            discovery: report.source_discovery.clone(),
        };
        let so_far = SoFar {
            report: &report,
            later: &large[at + 1..],
        };
        let part = run_scan_part(
            config,
            targets,
            save_policy,
            recorder,
            Some(so_far),
            &budget,
        );
        let part = match part {
            // The others were read and saved, so the scan ends as one that could
            // not read this source.
            Err(error) if is_lock_busy(&*error) => {
                match config.large_sources {
                    Some(large) => {
                        large.borrow_mut().put_off(source, Instant::now());
                        report.source_processing.waiting_large_source_count += 1;
                    }
                    None => {
                        report.source_processing.note_refused_source();
                        eprintln!(
                            "warning: a session over 128 MiB was not scanned, because another Telltale process is using the scanner state, log or outbox"
                        );
                    }
                }
                continue;
            }
            part => part?,
        };
        let processing = &part.source_processing;
        if let Some(large) = config.large_sources
            && processing.admission.deferred_source_count == 0
        {
            let errors = part.totals.scanner_error_count - report.totals.scanner_error_count;
            let failed = processing.parse_error_source_count > 0;
            let result = watch::ReadResult {
                failed,
                incomplete: failed || processing.large_source_incomplete,
                again: failed || processing.large_source_may_read_more,
                holds_back: part.holds_back,
                errors,
            };
            let mut large = large.borrow_mut();
            large.note_read(source, stamp, began, Instant::now(), result);
        }
        report.add(part)?;
    }
    Ok(report)
}

/// The parts of a scan around one that reads a large source.
#[derive(Clone, Copy)]
pub(super) struct SoFar<'a> {
    pub(super) report: &'a ScanReport,
    /// The large sources that are read after it.
    pub(super) later: &'a [Source],
}

/// What is known of a client's sources, to tell whether it lost all of them.
#[derive(Clone, Default)]
pub(super) struct ClientOutcomes {
    /// The client of each source that was read, and whether that failed.
    pub(super) read: Vec<(ClientId, bool)>,
    /// Clients with a source of which nothing is known.
    pub(super) undecided: BTreeSet<ClientId>,
}

impl ClientOutcomes {
    /// The clients of the `own` sources of a part, or all, but those with a source
    /// that is read `later`.
    pub(super) fn decided(
        &self,
        own: Option<&[Source]>,
        later: &[Source],
    ) -> Vec<(ClientId, usize, bool)> {
        let of = |sources: &[Source], client| sources.iter().any(|s| s.client == client);
        client_parse_outcomes(
            self.read.iter().copied().filter(|(client, _)| {
                own.is_none_or(|own| of(own, *client)) && !of(later, *client)
            }),
        )
    }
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
    pub(super) outcomes: ClientOutcomes,
    pub(super) mcp_servers: Vec<telltale_core::inventory::McpServerInventory>,
    /// The project roots that the first part found.
    pub(super) workspace_roots: Vec<PathBuf>,
    pub(super) totals: ScanTotals,
    pub(super) health: Event,
    pub(super) activity_count: usize,
    pub(super) detection_count: usize,
    pub(super) session_risk_summary_count: usize,
    pub(super) rule_count: usize,
    pub(super) rule_notices: Vec<serde_json::Value>,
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
    /// Whether the first part could speak for every source.
    pub(super) whole_inventory: bool,
    /// What the first part read, or left to later ones and to `LargeSources`.
    pub(super) reads: Vec<ReadSource>,
    /// The rules of the first part. Later parts can have others, and then the next
    /// scan finds that these are no longer the same.
    pub(super) basis: ScanBasis,
    /// Whether the first part found that what was held back is news.
    pub(super) held_back_is_new: bool,
    /// Whether this part found a detection that is held back.
    pub(super) holds_back: bool,
    pub(super) last_health_unix_ms: Option<u64>,
    /// The scanner errors that the last health event of the scan states, if it wrote
    /// one.
    pub(super) health_errors: Option<u64>,
    /// The ID of the first event that was logged.
    pub(super) first_event: Option<String>,
}

/// Evidence of the health event of a later part: the ID of the first event its scan
/// logged. What was logged from there on is of this scan, whichever part logged it.
const FIRST_EVENT_FIELD: &str = "scan_first_event";

pub(super) fn first_event_evidence(event_id: &str) -> Evidence {
    Evidence {
        field: FIRST_EVENT_FIELD.to_owned(),
        redacted_value: event_id.to_owned(),
        hash: None,
        rule_id: None,
    }
}

/// What an event log tells of the last scan that wrote a health event.
#[derive(Default)]
pub(super) struct LastScan {
    pub(super) health: Option<serde_json::Value>,
    /// The ID of each event since that scan began, or of those since then that are
    /// still there, and what it is.
    logged: Vec<(String, Logged)>,
}

enum Logged {
    Detection,
    Alert(&'static str),
    Other,
}

impl LastScan {
    pub(super) fn read(&mut self, record: JsonlEventRecord) {
        let id = record.value["event_id"].as_str().unwrap_or_default();
        let id = id.to_owned();
        if event_record_has_type(&record, "health") {
            let evidence = record.value["evidence"].as_array();
            let first = evidence
                .and_then(|items| items.iter().find(|item| item["field"] == FIRST_EVENT_FIELD))
                .map(|item| &item["redacted_value"]);
            match first {
                // Where it is no longer there, all that is came after it.
                Some(first) => {
                    let at = self.logged.iter().position(|(id, _)| *first == **id);
                    self.logged.drain(..at.unwrap_or(0));
                }
                None => self.logged.clear(),
            }
            self.health = Some(record.value);
            self.logged.push((id, Logged::Other));
        } else if event_record_has_type(&record, "detection") {
            self.logged.push((id, Logged::Detection));
        } else if event_record_has_type(&record, "operational_alert") {
            let reason = operational_alert_reason(&record.value);
            self.logged.push((id, Logged::Alert(reason)));
        } else {
            self.logged.push((id, Logged::Other));
        }
    }

    pub(super) fn detection_count(&self) -> usize {
        let logged = self.logged.iter();
        logged
            .filter(|(_, event)| matches!(event, Logged::Detection))
            .count()
    }

    pub(super) fn alert_reasons(&self) -> BTreeSet<&'static str> {
        let logged = self.logged.iter();
        logged
            .filter_map(|(_, event)| match event {
                Logged::Alert(reason) => Some(*reason),
                _ => None,
            })
            .collect()
    }
}

impl ScanReport {
    /// Adds a later part, whose totals and health include the earlier ones.
    fn add(&mut self, part: Self) -> Result<(), RiskAccountingError> {
        self.outcomes = part.outcomes;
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
        self.health_errors = part.health_errors.or(self.health_errors);
        self.first_event = self.first_event.take().or(part.first_event);
        Ok(())
    }
}

impl SourceProcessingAccounting {
    /// Counts a source that another process kept from being read.
    fn note_refused_source(&mut self) {
        self.selected_source_count += 1;
        self.parse_error_source_count += 1;
        let category = SourceFailureCategory {
            stage: "ScannerState".to_owned(),
            acquisition_code: None,
            processing_code: Some("resource_busy".to_owned()),
            bound_category: None,
            bound_dimension: None,
        };
        *self.failures.entry(category).or_default() += 1;
    }

    /// Adds a part that read large sources: none of them is in a retired format.
    pub(super) fn add(&mut self, part: Self) -> Result<(), RiskAccountingError> {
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
            large_source_may_read_more,
            waiting_large_source_count,
            unchanged_source_count,
            quarantined_unit_count,
            evaluation_capacity_exceeded,
            damage_observed,
            mostly_unread,
            activity_omitted,
            unclassified_tool_calls,
            tool_operand_drift,
            skipped_activity_facts,
            incomplete_window_source_count,
            unfinished_backlog_source_count,
            regressed_source_count,
            position_ahead_source_count,
            evaluated_window_count,
            quarantined_units,
            bounded_value_unit_count,
            bounded_value_units,
            evidence_match_omitted_count,
            process_event_omitted_count,
            admission,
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
        self.admission.add(admission);
        self.waiting_large_source_count += waiting_large_source_count;
        self.unchanged_source_count += unchanged_source_count;
        self.large_source_incomplete |= large_source_incomplete;
        self.large_source_may_read_more |= large_source_may_read_more;
        self.evaluation_capacity_exceeded |= evaluation_capacity_exceeded;
        self.damage_observed |= damage_observed;
        self.mostly_unread |= mostly_unread;
        self.activity_omitted |= activity_omitted;
        self.skipped_activity_facts = self
            .skipped_activity_facts
            .saturating_add(skipped_activity_facts);
        self.unfinished_backlog_source_count += unfinished_backlog_source_count;
        self.regressed_source_count += regressed_source_count;
        self.position_ahead_source_count += position_ahead_source_count;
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
        list_units(
            &mut self.bounded_value_units,
            bounded_value_units,
            MAX_REPORTED_QUARANTINED_UNITS,
        );
        self.evidence_match_omitted_count += evidence_match_omitted_count;
        self.process_event_omitted_count += process_event_omitted_count;
        Ok(())
    }
}

/// Adds the entries of a later part to a list of up to `max_units` units. Those of one
/// unit are listed all or not at all.
fn list_units(
    listed: &mut Vec<serde_json::Value>,
    entries: Vec<serde_json::Value>,
    max_units: usize,
) {
    let unit = |entry: &serde_json::Value| {
        ["source", "session_id", "native_id", "source_sequence"]
            .map(|field| entry[field].to_string())
    };
    let mut units = listed.iter().map(unit).collect::<BTreeSet<_>>();
    listed.extend(entries.into_iter().filter(|entry| {
        let unit = unit(entry);
        units.contains(&unit) || (units.len() < max_units && units.insert(unit))
    }));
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
