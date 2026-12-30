//! Scan execution: leaves out the sources that scanner state tells are `unchanged`,
//! runs each other through the shared canonical source runtime, applies allowlists,
//! health and summaries, writes events to the sinks, and then installs the new state.
//!
//! State is installed only after required durable output succeeds. Source
//! processing semantics belong in `telltale-core::canonical_runtime`, not here.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use time::OffsetDateTime;

use crate::allowlist::{RuleCoverage, suppress_covered_detection};
use crate::baseline::BaselineDeviationConfig;
use crate::cli::historical::{JsonlEventRecord, visit_jsonl_records};
use crate::config::load_allowlist;
use crate::event::{
    Event, Evidence, HealthEventInput, OperationalAlertConfig, OperationalAlertInput,
    PrivacySanitizer, SanitizationContext, SessionRiskSummaryEventInput, evidence_hash,
    health_event_with_metadata, opaque_identifier, operational_alert_event,
    sanitize_serialized_event, session_risk_summary_event, terminal_identifier, terminal_listed_id,
};
use crate::file_lock::validate_runtime_paths;
use crate::install_inventory::{
    collect_install_inventory_with_context, install_inventory_due, snapshot_to_event,
};
use crate::process_chain::ProcessChainConfig;
use crate::rules::{CompiledRuleSet, RuleInputs};
use crate::scoring::{RiskAccountingError, RiskContribution, canonicalize_contributions};
use crate::sink::{DeliveryBudget, DeliveryErrorClass, SinkFailure, SinkSet, Undelivered};
use crate::state::{
    ScanSourceFingerprints, ScanState, SqliteIngestionCursor, StateLock, Unevaluated, UnitIdentity,
};
use telltale_core::inventory::discover_mcp_scan_with_workspaces;
use telltale_detect::v2::activity::BaselineReplacement;
use telltale_detect::v2::{DetectionMatches, PolicyMatchAccounting, SessionScoring};
use telltale_rules::process_chain::CompiledProcessChainRules;
use telltale_schema::clients::ClientId;
use telltale_schema::observation::ObservedAt;
use telltale_schema::source::Source;
use telltale_sources::acquisition::{
    LargeSourceBytes, ResumeDescriptor, ResumePosition, SourceRead,
};

mod admission;
mod canonical;
mod diagnostics;
mod discovery;
pub(super) mod fixture_root;
mod parts;
mod processing;
mod stamps;
mod unchanged;
mod unsupported;
pub(super) mod watch;

pub(crate) use diagnostics::{ScanCommand, ScanDiagnosticsOptions};
use diagnostics::{ScanCounts, ScanPhase, ScanRecorder};

use parts::{ScanReport, ScanTotals, run_scan_with_recorder};
use processing::{
    SourceProcessingStatus, should_stage_sqlite_ingestion_cursors, sqlite_progress_candidate,
};
use unchanged::summaries::Shared;
use watch::LargeAdmission;

use discovery::{
    SourceDiscoveryAccounting, discover_operational_sources, load_project_configuration,
};

/// Options that resolve identically for `scan` and `watch`.
///
/// Both commands run the same scan through `run_scan`, so rules, policies,
/// allowlists, outputs, paths, client filters, project roots, and inventory
/// cadence resolve here once rather than being copied between two structs.
#[derive(Clone, Copy)]
pub(crate) struct ScanExecutionConfig<'a> {
    /// `--root` as given: fixture checks, default project roots and MCP
    /// configuration read it literally.
    pub(crate) root: &'a Path,
    /// Where session stores are discovered: `--root`, or for the default `.`
    /// the user's profile resolved from this environment.
    pub(crate) discovery_root: &'a crate::discovery::DiscoveryRoot,
    pub(crate) log_path: &'a Path,
    pub(crate) sinks: &'a SinkSet,
    pub(crate) state_path: &'a Path,
    pub(crate) dry_run: bool,
    pub(crate) emit_activity: bool,
    pub(crate) emit_session_risk_summary: bool,
    pub(crate) allow_fixtures: bool,
    pub(crate) rules: &'a RuleInputs,
    pub(crate) allowlist_path: Option<&'a Path>,
    pub(crate) baseline_deviation_scoring: bool,
    /// The clients to read, or every supported one when empty. An experimental
    /// client is read only when it is named here.
    pub(crate) clients: &'a [ClientId],
    pub(crate) project_config_paths: &'a [PathBuf],
    pub(crate) install_inventory_interval_seconds: Option<u64>,
    /// Opt-in liveness heartbeat; `None` is off.
    pub(crate) health_heartbeat_interval_seconds: Option<u64>,
    /// The compiled bundled pack; `None` when process-chain detection is off.
    pub(crate) process_chain: Option<&'a CompiledProcessChainRules>,
    pub(crate) operational_alerts: OperationalAlertConfig,
    /// `scan.max_source_bytes`: defer whole-file JSONL sources over this
    /// observed size (`admission`). `None` admits every source.
    pub(crate) max_source_bytes: Option<u64>,
    pub(crate) summary: SummaryForm,
    pub(crate) runtime: &'a serde_json::Value,
    pub(crate) effective_configuration: &'a serde_json::Value,
    /// Experimental `tokenization:` setting, when enabled.
    pub(crate) tokenization: Option<&'a crate::settings::TokenizationRequest>,
    /// Event 3 severity bands from the validated settings.
    pub(crate) risk_thresholds: telltale_schema::scoring::RiskThresholds,
    pub(crate) session_scoring: SessionScoring,
}

impl<'a> ScanExecutionConfig<'a> {
    /// The clients the scan is limited to; empty when it reads every supported
    /// client, with or without experimental ones added.
    fn client_filter(&self) -> &'a [ClientId] {
        let supported = telltale_sources::clients::supported_clients();
        let adds_to_all = self.clients.len() > supported.len()
            && supported.iter().all(|def| self.clients.contains(&def.id));
        if adds_to_all { &[] } else { self.clients }
    }
}

/// How much of the JSON scan summary a scan prints to stdout.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum SummaryForm {
    /// The whole summary, including the per-unit coordinate lists.
    #[default]
    Full,
    /// The same summary without its per-unit coordinate lists; every count,
    /// status and diagnostic warning stays.
    Counts,
}

/// `source_processing` lists that name one native unit per entry. Their counts
/// (`quarantined_unit_count`, `bounded_value_unit_count`) stay in every form.
const PER_UNIT_SUMMARY_LISTS: [&str; 2] = ["quarantined_units", "bounded_value_units"];

fn apply_summary_form(summary: &mut serde_json::Value, form: SummaryForm) {
    if form == SummaryForm::Full {
        return;
    }
    if let Some(serde_json::Value::Object(processing)) = summary.get_mut("source_processing") {
        for key in PER_UNIT_SUMMARY_LISTS {
            processing.remove(key);
        }
    }
}

/// The `error` code of the `scanner_error` that marks a source evaluated with
/// over-bound tool values replaced (`canonical_runtime::bounded_values_event`).
const BOUNDED_VALUES_SCANNER_ERROR: &str = telltale_core::canonical_runtime::VALUES_BOUNDED;

/// Whether a candidate event counts toward `scanner_error_count`: the health
/// count that drives status attention and the `max_scanner_errors` alert.
/// Replaced over-bound values are routine and the unit is still evaluated, so
/// that notice keeps its own `scanner_error` event and summary accounting but
/// is not counted here.
fn counts_as_scanner_error(event: &Event) -> bool {
    event.event_type == "scanner_error"
        && !event.evidence.iter().any(|evidence| {
            evidence.field == "error" && evidence.redacted_value == BOUNDED_VALUES_SCANNER_ERROR
        })
}

/// A shared scan plus the options only `scan` accepts.
#[derive(Clone, Copy)]
pub(crate) struct ScanConfig<'a> {
    pub(crate) execution: ScanExecutionConfig<'a>,
    pub(crate) backfill: bool,
    /// Forensic history pass: every OpenCode v2 message from the earliest,
    /// deduplicated within this run only. Scan state is never read or written.
    pub(crate) history: bool,
    pub(crate) rebuild_baselines: bool,
    /// Whether a failure of any source is asked for, so that each is read.
    pub(crate) fail_on_source_errors: bool,
    pub(crate) max_sources: Option<usize>,
    /// Opt-in diagnostics records; `None` when every category is off.
    pub(crate) diagnostics: Option<ScanDiagnosticsOptions<'a>>,
    /// When `watch` reads which large source again. Without it every scan does.
    pub(crate) large_sources: Option<&'a std::cell::RefCell<watch::LargeSources>>,
}

pub(crate) fn run_scan_loop(
    config: ScanConfig<'_>,
    iterations: Option<u32>,
    interval: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut remaining = iterations;
    let mut first_scan = true;
    loop {
        run_recorded_scan(config, first_scan)?;
        first_scan = false;
        if iteration_budget_exhausted(&mut remaining) {
            break;
        }
        thread::sleep(interval);
    }
    Ok(())
}

/// Counts one completed scan against an optional `--iterations` budget and
/// reports whether the budget is now spent. The CLI rejects zero, and a zero
/// budget still counts as spent here, so the counter can never wrap.
pub(super) fn iteration_budget_exhausted(remaining: &mut Option<u32>) -> bool {
    match remaining {
        None => false,
        Some(value) if *value <= 1 => true,
        Some(value) => {
            *value -= 1;
            false
        }
    }
}

/// Which sources a scan should parse and detect against.
enum ScanTargets {
    /// Discover every source under the configured root, and scan them. `scan` leaves
    /// out those that the scanner state tells are unchanged, and watch none.
    Full,
    /// Discover every source and scan all but these, which this watch knows to be
    /// unchanged. Each comes with the scanner errors it is known to give, or
    /// `None` if this process never read it.
    Changed {
        unchanged: BTreeMap<PathBuf, Option<u64>>,
    },
    /// Scan only the given pre-discovered sources (watch-mode targeted scan).
    Targeted {
        sources: Vec<Source>,
        discovery: SourceDiscoveryAccounting,
    },
}

/// When to persist scanner state after a scan.
#[derive(Clone, Copy, Eq, PartialEq)]
enum StateSavePolicy {
    /// Save on every scan (batch mode behavior).
    Always,
    /// Save only when the scan emitted events or advanced durable state
    /// (fingerprints, SQLite cursors, source inventory). Watch mode uses this
    /// to avoid rewriting the state file on every no-op scan.
    OnChange,
}

fn validate_scan_execution_paths(
    execution: ScanExecutionConfig<'_>,
) -> Result<(), Box<dyn std::error::Error>> {
    validate_runtime_paths(
        execution.state_path,
        &execution.sinks.local_persistence_paths(),
        &execution.sinks.local_rotation_namespaces(),
    )?;
    match fixture_refusal(execution) {
        Some(refusal) => Err(refusal.into()),
        None => Ok(()),
    }
}

/// Why this scan or watch may not write what it finds, if its root is test data.
fn fixture_refusal(execution: ScanExecutionConfig<'_>) -> Option<String> {
    if execution.dry_run || execution.allow_fixtures {
        return None;
    }
    fixture_root::refusal(execution.discovery_root, execution.clients)
}

pub(super) fn validate_scan_execution(
    execution: ScanExecutionConfig<'_>,
) -> Result<(), Box<dyn std::error::Error>> {
    validate_scan_execution_paths(execution)?;
    let resolution = execution.rules.resolve()?;
    validate_detection_content(
        &resolution.rule_set,
        execution.session_scoring,
        execution.tokenization,
        execution.allowlist_path,
    )
}

/// Compiles the resolved rules and the tokenization setting, and reads the
/// allowlist, as a scan does. `config validate` uses it too, so it refuses
/// what a scan would.
pub(super) fn validate_detection_content(
    rule_set: &telltale_rules::CompiledRuleSet,
    scoring: SessionScoring,
    tokenization: Option<&crate::settings::TokenizationRequest>,
    allowlist: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let plan = cached_rule_plan(&rule_set.compatibility_export(), scoring)?;
    if let Some(request) = tokenization {
        cached_tokenization(&plan, request)?;
    }
    load_allowlist(allowlist)?;
    Ok(())
}

/// Compiles the tokenization setting for one rule plan, reusing an identical
/// compile: watch mode resolves both on every cycle. The key holds the plan
/// itself, so its address is never reused while cached.
fn cached_tokenization(
    plan: &std::sync::Arc<telltale_detect::v2::RuleV1CompatibilityPlan>,
    request: &crate::settings::TokenizationRequest,
) -> Result<
    std::sync::Arc<telltale_detect::v2::tokenization::CompiledTokenization>,
    telltale_detect::v2::tokenization::TokenizationBindingError,
> {
    type Entry = (
        std::sync::Arc<telltale_detect::v2::RuleV1CompatibilityPlan>,
        String,
        std::sync::Arc<telltale_detect::v2::tokenization::CompiledTokenization>,
    );
    static COMPILED: std::sync::Mutex<Vec<Entry>> = std::sync::Mutex::new(Vec::new());
    let key = format!("{}{:?}", request.config.digest(), request.bindings);
    let mut compiled = COMPILED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((_, _, hit)) = compiled
        .iter()
        .find(|(cached, digest, _)| std::sync::Arc::ptr_eq(cached, plan) && *digest == key)
    {
        return Ok(hit.clone());
    }
    let built = std::sync::Arc::new(
        telltale_detect::v2::tokenization::CompiledTokenization::compile(
            plan,
            request.config.clone(),
            &request.bindings,
        )?,
    );
    if compiled.len() == 2 {
        compiled.remove(0);
    }
    compiled.push((plan.clone(), key, built.clone()));
    Ok(built)
}

/// Compiles a resolved rule set, reusing the plan of an identical one.
///
/// Watch mode resolves the rules on every cycle so that an edited rule file
/// takes effect on the next scan, and most cycles resolve the same rules. The
/// key is the whole compile input, so a hit is always the plan a fresh compile
/// would build. Two entries cover the active rules and their pre-policy peer.
fn cached_rule_plan(
    export: &telltale_rules::RuleV1CompatibilityExport,
    scoring: SessionScoring,
) -> Result<
    std::sync::Arc<telltale_detect::v2::RuleV1CompatibilityPlan>,
    telltale_detect::v2::RuleCompileError,
> {
    type Entry = (
        String,
        std::sync::Arc<telltale_detect::v2::RuleV1CompatibilityPlan>,
    );
    static PLANS: std::sync::Mutex<Vec<Entry>> = std::sync::Mutex::new(Vec::new());
    let key = format!("{scoring:?} {export:?}");
    let mut plans = PLANS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((_, plan)) = plans.iter().find(|(cached, _)| *cached == key) {
        return Ok(plan.clone());
    }
    let plan = telltale_detect::v2::compile_rule_v1(export)?.with_session_scoring(scoring);
    let plan = std::sync::Arc::new(plan);
    if plans.len() == 2 {
        plans.remove(0);
    }
    plans.push((key, plan.clone()));
    Ok(plan)
}

/// Runs one full scan and returns the codes of its `observed_failure`
/// diagnostic warnings, which `--fail-on-source-errors` turns into an exit
/// status after output and state are written.
pub(crate) fn run_scan_once(
    config: ScanConfig<'_>,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    run_recorded_scan(config, true)
}

/// One full `scan`, followed by its diagnostics record when a category is
/// enabled, whether or not the scan succeeded. The record never changes the
/// result.
fn run_recorded_scan(
    config: ScanConfig<'_>,
    first_scan: bool,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut recorder = ScanRecorder::new(config.diagnostics, first_scan);
    let result = run_scan_with_recorder(
        config,
        ScanTargets::Full,
        StateSavePolicy::Always,
        &mut recorder,
    );
    recorder.finish(&config, result.is_ok());
    result.map(|result| result.source_failures)
}

/// A completed scan saw source failures and the operator asked to fail on them.
#[derive(Debug)]
pub(crate) struct SourceFailures(pub(crate) Vec<String>);

impl std::fmt::Display for SourceFailures {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "scan completed with source failures: {}",
            self.0.join(", ")
        )
    }
}

impl std::error::Error for SourceFailures {}

fn run_scan(
    config: ScanConfig<'_>,
    targets: ScanTargets,
    save_policy: StateSavePolicy,
) -> Result<ScanRunResult, Box<dyn std::error::Error>> {
    run_scan_with_recorder(config, targets, save_policy, &mut ScanRecorder::disabled())
}

/// One part of a scan, see [`parts`]: without `so_far` every selected source but
/// the large ones, which it leaves to later parts, and with it the large source
/// it is given. A part writes its events and saves its state by itself. What is
/// said of all sources of a client, or of the scan, the last part concerned says.
fn run_scan_part(
    config: ScanConfig<'_>,
    targets: ScanTargets,
    save_policy: StateSavePolicy,
    recorder: &mut ScanRecorder<'_>,
    so_far: Option<parts::SoFar<'_>>,
    budget: &DeliveryBudget,
) -> Result<ScanReport, Box<dyn std::error::Error>> {
    validate_scan_execution_paths(config.execution)?;
    let scan_started = Instant::now();
    recorder.start(scan_started);
    let mut unchanged = BTreeMap::new();
    let (mut sources, targeted, source_discovery, workspace_roots, retired_artifacts) =
        match targets {
            ScanTargets::Targeted { sources, discovery } => {
                (sources, true, discovery, Vec::new(), Vec::new())
            }
            targets => {
                if let ScanTargets::Changed { unchanged: known } = targets {
                    unchanged = known;
                }
                let (project_configs, project_configuration) = load_project_configuration(
                    config.execution.root,
                    config.execution.project_config_paths,
                );
                let (sources, discovery) = discover_operational_sources(
                    config.execution.discovery_root,
                    config.execution.clients,
                    config.max_sources,
                    &project_configs,
                    &project_configuration,
                );
                // Retired-format files under the same approved project roots,
                // matched by name; none of them is a source or is opened.
                let retired_artifacts =
                    telltale_sources::retired::discover_retired_project_artifacts(
                        &project_configs,
                        config.execution.clients,
                    );
                let workspace_roots = project_configs
                    .into_iter()
                    .map(|project| project.path)
                    .collect::<Vec<_>>();
                (
                    sources,
                    false,
                    discovery,
                    workspace_roots,
                    retired_artifacts,
                )
            }
        };
    if targeted && let Some(max_sources) = config.max_sources {
        sources.truncate(max_sources);
    }
    let full_scan_discovery = if targeted {
        None
    } else {
        Some((sources.clone(), source_discovery.clone()))
    };
    recorder.enter(ScanPhase::Preparation);
    // A history pass never touches scan state, so it needs no lock and can
    // run beside a routine scanner.
    let state_lock = if config.execution.dry_run || config.history {
        None
    } else {
        let lock = StateLock::acquire(config.execution.state_path)?;
        lock.remove_abandoned_temp_files(config.execution.state_path);
        Some(lock)
    };
    if state_lock.is_some() && save_policy == StateSavePolicy::OnChange {
        // Watch tries again, so it finds out before it reads every source.
        config.execution.sinks.refuse_if_held()?;
    }
    let resolution = config.execution.rules.resolve()?;
    let diagnostics = super::rule_diagnostics_value(&resolution.diagnostics);
    let policy_active = config.execution.rules.policy.is_some();
    let rule_set = resolution.rule_set;
    let content = resolution.content;
    let mut effective_configuration = config.execution.effective_configuration.clone();
    effective_configuration["rules"] = {
        let mut rules = effective_configuration["rules"].clone();
        rules["sources"] = diagnostics["sources"].clone();
        rules["provenance"] = diagnostics["provenance"].clone();
        rules["packages"] = diagnostics["packages"].clone();
        rules
    };
    let rule_count = rule_set.rule_count();
    let rule_notices = super::configuration_notices(&rule_set);
    let active_policy_name = rule_set.policy_name().map(str::to_string);
    let allowlist = load_allowlist(config.execution.allowlist_path)?;
    let saved_state = if config.history {
        None
    } else {
        ScanState::load_saved(config.execution.state_path)?
    };
    let first_run = saved_state.is_none();
    let mut state = saved_state.unwrap_or_default();
    state.check_read_sources();
    // Watch may leave out what it never read only once a scan told what there is.
    if !state.has_inventory() && unchanged.values().any(Option::is_none) {
        unchanged.clear();
    }
    let state_probe = match save_policy {
        StateSavePolicy::Always => None,
        StateSavePolicy::OnChange => Some(StateChangeProbe::capture(&state)),
    };
    // Every delivery that was given up shows here, whoever gave it up and whether
    // or not that scan went on to save its state. So does an outbox that is gone.
    // Later parts of a scan do not look: what they would find, the next scan does,
    // which then has all of them read again.
    let mut held_back_is_new = false;
    if let Some(outbox) = config.execution.sinks.durable_outbox_path()
        && !config.history
        && so_far.is_none()
    {
        let given_up = crate::sink::outbox::given_up(outbox);
        // One that is only in use lost nothing. Watch tries again, and nothing is
        // written yet.
        match given_up {
            Err(error)
                if save_policy == StateSavePolicy::OnChange
                    && crate::file_lock::is_lock_busy(&*error) =>
            {
                return Err(error);
            }
            given_up => held_back_is_new = state.forget_what_was_given_up(given_up),
        }
        // A dry run saves nothing, so it would find the same each time.
        held_back_is_new &= !config.execution.dry_run;
        if held_back_is_new && let Some(large) = config.large_sources {
            large.borrow_mut().read_held_back_again();
        }
    }
    let install_inventory_interval_seconds = config.execution.install_inventory_interval_seconds;
    let observed_at_unix_ms = unix_ms_now();
    let mut install_inventory_event = None;
    if config.execution.client_filter().is_empty()
        && !config.history
        && so_far.is_none()
        && let Some(interval_seconds) = install_inventory_interval_seconds
        && install_inventory_due(
            state.install_inventory.as_ref(),
            observed_at_unix_ms,
            interval_seconds,
        )
    {
        let snapshot = collect_install_inventory_with_context(
            &crate::host_environment::install_inventory_context(),
            observed_at_unix_ms,
        );
        install_inventory_event = Some((snapshot_to_event(&snapshot)?, snapshot));
    }
    let rules = cached_rule_plan(
        &rule_set.compatibility_export(),
        config.execution.session_scoring,
    )?;
    let basis = ScanBasis::new(&rules, &allowlist);
    let pre_policy_rules = policy_active.then(|| {
        let compiled = content.compile(None)?;
        cached_rule_plan(
            &compiled.compatibility_export(),
            config.execution.session_scoring,
        )
        .map_err(|error| Box::new(error) as Box<dyn std::error::Error>)
    });
    let tokenization = config
        .execution
        .tokenization
        .map(|request| {
            let rules = cached_tokenization(&rules, request)?;
            let pre_policy = match pre_policy_rules.as_ref() {
                Some(Ok(plan)) => Some(cached_tokenization(plan, request)?),
                _ => None,
            };
            Ok::<_, telltale_detect::v2::tokenization::TokenizationBindingError>((
                rules, pre_policy,
            ))
        })
        .transpose()?;
    let observed_at = ObservedAt::new(
        OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339)?,
    )?;
    let process_config = ProcessChainConfig::default();
    let mcp_scan = if config.execution.emit_activity && !targeted {
        discover_mcp_scan_with_workspaces(
            config.execution.root,
            &workspace_roots,
            config.execution.clients,
            config.execution.risk_thresholds,
        )?
    } else {
        Default::default()
    };
    let mcp_servers = so_far.map_or(&mcp_scan.servers, |so_far| &so_far.report.mcp_servers);
    let applies = unchanged::applies(&config, save_policy);
    let salt = (applies && config.execution.emit_session_risk_summary).then(|| state.unit_salt().0);
    // Taken before anything is read, so that a change meanwhile remains one.
    let own_sources = applies.then(|| {
        let basis = unchanged::Basis {
            config: &config,
            effective_configuration: &effective_configuration,
            rules: &rule_set.compatibility_export(),
            allowlist: &allowlist,
            workspace_roots: so_far
                .map_or(&workspace_roots, |so_far| &so_far.report.workspace_roots),
            mcp_servers,
            baselines: &state.baseline_snapshots,
        };
        unchanged::Sources::before_read(&basis, &state, &sources)
    });
    if let Some(own) = &own_sources
        && !config.rebuild_baselines
        && !config.fail_on_source_errors
        && so_far.is_none()
    {
        unchanged = own.unchanged(&state, observed_at_unix_ms);
    }
    // A part that reads a large source sums it up by itself.
    let mut shared = own_sources
        .as_ref()
        .zip(salt.filter(|_| so_far.is_none()))
        .map(|(own, salt)| Shared::before_read(salt, &state, &sources, own, &unchanged));
    let large_source_bytes = LargeSourceBytes::admitted_by(config.execution.max_source_bytes);
    if let Some(large) = config.large_sources {
        let allowlist = format!("{allowlist:?}");
        large
            .borrow_mut()
            .evaluate_with(&rules, allowlist, large_source_bytes);
    }
    recorder.enter(ScanPhase::SourceProcessing);
    let mut large_sources = Vec::new();
    // Large sources watch does not read now, and whether it will.
    let mut large_left_out = Vec::new();
    let mut source_admission =
        admission::AdmissionAccounting::new(config.execution.max_source_bytes);
    let mut deferred_clients = BTreeSet::new();
    let mut outcomes =
        so_far.map_or_else(Default::default, |so_far| so_far.report.outcomes.clone());
    // Sources in selection order, less any deferred just before acquisition.
    let mut read = Vec::with_capacity(sources.len());
    let mut left_out_so_far = BTreeMap::new();
    let mut read_whole = Vec::new();
    let mut unchanged_source_count = 0;
    // Whether this scan can speak for every source.
    let mut whole_inventory = !targeted;
    let mut unchanged_errors = 0;
    let mut reads = Vec::with_capacity(sources.len());
    let read_source = |source: &Source| {
        let read = || {
            canonical::process_canonical_source(
                source,
                &state,
                canonical::CanonicalProcessingOptions {
                    mcp_servers,
                    risk_thresholds: config.execution.risk_thresholds,
                    large_source_bytes,
                    dry_run: config.execution.dry_run,
                    backfill: config.backfill,
                    history: config.history,
                    baseline_deviation: BaselineDeviationConfig {
                        enabled: config.execution.emit_activity
                            && config.execution.baseline_deviation_scoring,
                        ..BaselineDeviationConfig::default()
                    },
                    pre_policy_rules: pre_policy_rules
                        .as_ref()
                        .and_then(|rules| rules.as_ref().ok())
                        .map(std::sync::Arc::as_ref),
                    tokenization: tokenization.as_ref().map(|(rules, pre_policy)| {
                        telltale_core::canonical_runtime::SourceTokenization {
                            rules,
                            pre_policy_rules: pre_policy.as_deref(),
                        }
                    }),
                },
                observed_at.clone(),
                &rules,
                config
                    .execution
                    .process_chain
                    .map(|rules| (rules, &process_config)),
            )
        };
        match &own_sources {
            Some(own) => {
                let (result, as_known) = own.read(source, read);
                // One that grew or shrank belongs to the other part, whose summaries
                // the state knows it for.
                let is_here = own.is_large(source) == so_far.is_some();
                (result, as_known.filter(|_| is_here))
            }
            None => (read(), None),
        }
    };
    for (place, source) in sources.iter().enumerate() {
        if let Some(bytes) = admission::deferred_size(source, config.execution.max_source_bytes) {
            source_admission.defer(bytes);
            deferred_clients.insert(source.client);
            outcomes.undecided.insert(source.client);
            reads.push(ReadSource {
                path: canonical_path(&source.path),
                errors: 0,
                again: false,
                unreadable: false,
            });
            continue;
        }
        let left_out = match &own_sources {
            Some(own) => own.key(source).and_then(|path| unchanged.get(path)),
            None if unchanged.is_empty() => None,
            None => unchanged.get(&canonical_path(&source.path)),
        };
        // One this watch never asked for is left out as a smaller one. Of any other
        // `LargeSources` knows whether there is more to read, and its errors. A scan
        // without it leaves out only what was read whole.
        let left_out_as_small = match left_out {
            None => false,
            Some(errors) => errors.is_none() || config.large_sources.is_none(),
        };
        if so_far.is_none() && !left_out_as_small && parts::is_large(source) {
            // Not seen by this part, as a deferred one.
            deferred_clients.insert(source.client);
            let admission = config.large_sources.map_or(LargeAdmission::Read, |large| {
                large.borrow_mut().admit(source, scan_started)
            });
            match admission {
                LargeAdmission::Read => large_sources.push(source.clone()),
                LargeAdmission::Waits => large_left_out.push((source.clone(), true)),
                LargeAdmission::Unchanged => {
                    unchanged_source_count += 1;
                    large_left_out.push((source.clone(), false));
                }
            }
            reads.push(ReadSource {
                path: canonical_path(&source.path),
                errors: 0,
                again: false,
                unreadable: false,
            });
            continue;
        }
        if let Some(errors) = left_out {
            left_out_so_far.insert(place, (source, *errors));
            continue;
        }
        let (result, as_known) = read_source(source);
        read_whole.extend(as_known.and_then(|known| unchanged::read_whole(source, known, &result)));
        if let Some(shared) = &mut shared {
            shared.add((place, source), &result, config.execution.emit_activity);
        }
        read.push((place, source, result));
    }
    // What was read tells which others are of the same sessions.
    if let Some((shared, own)) = shared.as_mut().zip(own_sources.as_ref()) {
        // A file can be more than one source, which are left out together or not at all.
        let mut places = BTreeMap::<&Path, Vec<usize>>::new();
        for (place, (source, _)) in &left_out_so_far {
            shared.leave_out((*place, source), &state, own);
            let path = own
                .key(source)
                .expect("a source that was left out is known");
            places.entry(path).or_default().push(*place);
        }
        while let Some(joining) = shared.next() {
            let Some((source, _)) = left_out_so_far.get(&joining) else {
                continue;
            };
            let path = own
                .key(source)
                .expect("a source that was left out is known");
            unchanged.remove(path);
            for place in places.remove(path).unwrap_or_default() {
                let Some((source, _)) = left_out_so_far.remove(&place) else {
                    continue;
                };
                let (result, as_known) = read_source(source);
                read_whole.extend(
                    as_known.and_then(|known| unchanged::read_whole(source, known, &result)),
                );
                shared.touch_earlier(source, &state);
                shared.add((place, source), &result, config.execution.emit_activity);
                read.push((place, source, result));
            }
        }
    }
    // Events are in the order of the sources, whichever was read first.
    read.sort_unstable_by_key(|(place, ..)| *place);
    let (admitted, processed_sources): (Vec<_>, Vec<_>) = read
        .into_iter()
        .map(|(_, source, result)| (source, result))
        .unzip();
    for (source, errors) in left_out_so_far.into_values() {
        whole_inventory &= errors.is_some();
        unchanged_errors += errors.unwrap_or_default();
        unchanged_source_count += 1;
        // One that failed is never left out, so this one is not seen at all,
        // as a deferred one, or was read well.
        if errors.is_some() {
            outcomes.read.push((source.client, false));
        } else {
            deferred_clients.insert(source.client);
            outcomes.undecided.insert(source.client);
        }
    }
    recorder.enter(ScanPhase::DetectionAssembly);
    let mut source_processing = source_processing_accounting(&processed_sources)?;
    source_processing.record_admission(source_admission);
    // The scanner errors that large sources gave which are not read again now.
    let mut known_error_count = 0;
    if let Some(large) = config.large_sources {
        let mut large = large.borrow_mut();
        // While one is read watch sees nothing else, so there is one in a scan.
        let others = large.keep_next(&mut large_sources).into_iter();
        for (source, waits) in others.map(|source| (source, true)).chain(large_left_out) {
            source_processing.waiting_large_source_count += usize::from(waits);
            let Some(last) = large.last_result(&source) else {
                outcomes.undecided.insert(source.client);
                continue;
            };
            source_processing.large_source_incomplete |= last.incomplete;
            outcomes.read.push((source.client, last.failed));
            known_error_count += last.errors;
        }
    }
    source_processing.unchanged_source_count = unchanged_source_count;
    let read = admitted.iter().zip(&processed_sources);
    reads.extend(read.map(|(source, result)| {
        ReadSource {
            path: canonical_path(&source.path),
            errors: result
                .events
                .iter()
                .filter(|event| counts_as_scanner_error(event))
                .count() as u64,
            again: result.failure.is_some()
                || result.unsupported_format.is_some()
                || result.progress.is_cut(),
            unreadable: result
                .failure
                .as_ref()
                .and_then(|failure| failure.acquisition)
                == Some(telltale_sources::acquisition::AcquisitionError::SourceRead),
        }
    }));
    for (source, result) in admitted.iter().zip(&processed_sources) {
        if let Some(format) = result.unsupported_format {
            source_processing
                .unsupported_formats
                .record(format, &source.path);
        }
    }
    // A client whose search could not read part of its path, or with a
    // source that failed, was not fully looked at for retired formats.
    let mut partly_seen_clients = BTreeSet::new();
    let retired_after_current_read: BTreeSet<&'static str> = processed_sources
        .iter()
        .filter_map(|result| result.retired_after_current_read)
        .collect();
    for search in &retired_artifacts {
        for path in &search.paths {
            source_processing
                .unsupported_formats
                .record(search.format.code, path);
        }
        if search.truncated {
            source_processing
                .unsupported_formats
                .mark_truncated(search.format.code);
        }
        if search.incomplete {
            partly_seen_clients.insert(search.format.client);
        }
    }
    for (source, result) in admitted.iter().zip(&processed_sources) {
        if result.failure.is_some() {
            partly_seen_clients.insert(source.client);
        }
    }
    // Targeted scans see only changed sources. Deferral is neither success
    // nor failure, and neither is a retired format; the outage decision also
    // needs the clients with a source nothing is known of. A client with large
    // sources is decided once the last of them was read.
    let full = so_far.map_or(!targeted, |so_far| !so_far.report.targeted);
    let later = so_far.map_or(large_sources.as_slice(), |so_far| so_far.later);
    outcomes.read.extend(
        admitted
            .iter()
            .zip(&processed_sources)
            .filter(|(_, result)| result.unsupported_format.is_none())
            .map(|(source, result)| (source.client, result.accounting.is_empty())),
    );
    let parse_outcomes = if full {
        outcomes.decided(so_far.map(|_| sources.as_slice()), later)
    } else {
        Vec::new()
    };
    let policy_accounting = compute_policy_match_accounting(
        policy_active,
        pre_policy_rules.as_ref().is_some_and(Result::is_ok),
        &processed_sources,
    );
    let mut activities = Vec::new();
    let mut detections = Vec::new();
    let mut rebuild = config.rebuild_baselines;
    let mut source_fingerprints = ScanSourceFingerprints::default();
    let mut detection_matches = BTreeMap::new();
    let mut unevaluated_units = BTreeMap::new();
    let mut unread_records = BTreeMap::new();
    let mut looked_back = Vec::new();
    for (source, result) in admitted.into_iter().zip(processed_sources) {
        if !config.execution.dry_run && !config.backfill {
            store_position(&mut state, source, &result, observed_at_unix_ms);
        }
        if result.progress.is_cut() || state.source_backlog_unfinished(source) {
            source_processing.unfinished_backlog_source_count += 1;
        }
        if result
            .failure
            .as_ref()
            .and_then(|failure| failure.acquisition)
            == Some(telltale_sources::acquisition::AcquisitionError::ResumeRegressed)
        {
            source_processing.regressed_source_count += 1;
        }
        if misses_new_messages(&state, source, &result) {
            source_processing.position_ahead_source_count += 1;
        }
        if let BaselineReplacement::Replace(summaries) = result.baseline_replacement {
            state.record_baseline_source_contribution(
                source,
                source_fingerprints.get(source),
                summaries,
            )?;
            rebuild = true;
        }
        detection_matches.extend(
            result
                .detection_matches
                .into_iter()
                .map(|matches| (matches.event_id.clone(), matches)),
        );
        let earlier = result.looked_back.into_iter();
        looked_back.extend(earlier.map(|earlier| (source.clone(), earlier)));
        let failure = result.failure.as_ref();
        let unread = failure
            .filter(|failure| fails_by_content(failure))
            .map(|_| {
                let since = result.progress.stream();
                let since = since
                    .and_then(|stream| state.sqlite_ingestion_cursor_time_updated(source, stream));
                telltale_sources::acquisition::stored_records(source, since)
            });
        if failure.is_none() && result.unsupported_format.is_none() && !config.backfill {
            state.clear_source_failures(source);
        }
        let (mut unevaluated, mut bounded) = (None, None);
        if !result.quarantined.is_empty() || !result.bounded.is_empty() {
            let units = UnitIdentity {
                salt: state.unit_salt(),
                positions: result.session_positions.as_deref(),
            };
            let large = result.large.unwrap_or_default();
            unevaluated = Unevaluated::of(
                &result.quarantined,
                &result.sessions_left_out,
                &units,
                large.unlisted_units,
            );
            bounded = Unevaluated::bounded(&result.bounded, &units, large.unlisted_bounded);
        }
        for mut event in result.events {
            if let Some(unread) = unread
                && event.event_type == "scanner_error"
            {
                if let Some(unread) = unread {
                    event.evidence.push(telltale_schema::event::Evidence {
                        field: crate::state::UNREAD_FIELD.to_owned(),
                        redacted_value: unread.to_string(),
                        hash: None,
                        rule_id: None,
                    });
                }
                unread_records.insert(event.event_id.clone(), unread.unwrap_or_default());
            }
            if let Some(bounded) = &bounded
                && bounded.describe_bounded(&mut event)
            {
                unevaluated_units.insert(event.event_id.clone(), bounded.clone());
            }
            if let Some(unevaluated) = &unevaluated
                && unevaluated.describe(&mut event)
            {
                unevaluated_units.insert(event.event_id.clone(), unevaluated.clone());
            }
            if event.event_type == "activity" {
                if config.execution.emit_activity {
                    activities.push((source.clone(), event));
                }
            } else {
                detections.push((source.clone(), event));
            }
        }
    }
    if rebuild && !config.execution.dry_run && !config.backfill {
        if config.rebuild_baselines {
            state.drop_retired_baseline_source_contributions(config.execution.client_filter());
        }
        state.rebuild_baseline_snapshots_from_source_contributions()?;
    }
    // MCP discovery walks host-wide config directories; targeted scans only
    // re-examine changed session sources, so leave it to full scans.
    activities.extend(mcp_scan.events);
    let mcp_servers = mcp_scan.servers;
    let routine_rules = routine_evidence_rule_ids(&rule_set);
    let rule_coverage = RuleCoverage {
        categories: rule_set
            .summaries()
            .into_iter()
            .map(|rule| (rule.id, rule.category))
            .collect(),
        routine: routine_rules.clone(),
    };
    let joined = join_looked_back(
        &mut state,
        &mut source_fingerprints,
        &rule_coverage,
        &allowlist,
        &mut detections,
        &mut detection_matches,
        looked_back,
    );
    let mut detection_flow = detection_flow_accounting(&detections);
    let mut suppressed_count = 0_usize;
    for (source, detection) in &mut detections {
        let is_detection = detection.event_type == "detection";
        if is_detection
            && let Some(suppression_match) =
                allowlist.coverage_of(source, detection, &rule_coverage)
        {
            suppress_covered_detection(detection, &suppression_match);
            suppressed_count += 1;
            detection_flow.allowlist_marked_detection_count += 1;
        }
    }
    let activity_count = activities.len();
    let detection_count = detections.len();
    let session_risk_summaries = session_risk_summaries_for_scan(
        config.execution.emit_session_risk_summary,
        &activities,
        &detections,
        config.execution.risk_thresholds,
    )?;
    let session_risk_summary_count = session_risk_summaries.len();
    let assembled = Instant::now();
    let scan_duration_ms = assembled
        .saturating_duration_since(scan_started)
        .as_millis()
        .min(u128::from(u64::MAX)) as u64;
    recorder.enter_at(ScanPhase::EventSelection, assembled);
    recorder.observe_scan_duration(scan_duration_ms);
    // Targeted scans see only a slice of the source inventory; comparing that
    // slice against prior observations would misreport every unscanned source
    // as removed, so inventory-change tracking is left to full scans. One that
    // left out sources whose errors are unknown leaves it to the next, because
    // the health event of a change would hide them. A history scan has no prior
    // state and would report a baseline every run.
    let source_inventory_change = if !whole_inventory || config.history {
        None
    } else {
        Some(state.source_inventory_change_summary(&sources, first_run))
    };

    let op_config = config.execution.operational_alerts;
    let scanner_error_count = detections
        .iter()
        .filter(|(_, event)| counts_as_scanner_error(event))
        .count() as u64
        + unchanged_errors
        + if targeted { 0 } else { known_error_count };
    let scanner_error_total =
        scanner_error_count + so_far.map_or(0, |so_far| so_far.report.totals.scanner_error_count);
    // Durable full scans alert only on the first crossing and stay quiet while
    // the pre-dedup count remains above, including when it rises. History,
    // dry-run, and backfill do not record that suppression; targeted scans
    // neither alert nor touch the latch. Their count is a slice, not the inventory.
    // A part before the last alerts too, once its count is above: what follows can
    // take long and may never end. Only the last one can tell that it stayed below.
    let told = so_far.is_some_and(|so_far| {
        so_far.report.totals.scanner_error_count > u64::from(op_config.max_scanner_errors)
    });
    // Whether the whole scan can speak for every source, also in a later part.
    let all_known = so_far.map_or(whole_inventory, |so_far| so_far.report.whole_inventory);
    let emit_scanner_error_threshold = all_known
        && !told
        && scanner_error_threshold_should_alert(
            &mut state,
            scanner_error_total,
            op_config.max_scanner_errors,
            later.is_empty(),
            !config.history && !config.execution.dry_run && !config.backfill,
        );
    let operational_alerts = scanner_health_alerts(
        &op_config,
        scanner_error_total,
        scan_duration_ms,
        emit_scanner_error_threshold,
    );
    // A suppressed threshold repeat is omitted, so it does not force health.
    let has_operational_alerts = !operational_alerts.is_empty();

    detection_flow.policy_match_accounting = policy_accounting;

    let inventory_health_change = source_inventory_change
        .as_ref()
        .is_some_and(|change| change.baseline || change.added > 0 || change.removed > 0);
    // Build the non-health emitted events first so the health event can report
    // an accurate emitted_count. The health event itself is excluded from this
    // count to match the scan summary's definition of emitted_count.
    let mut emitted_events = Vec::with_capacity(
        activities.len()
            + detections.len()
            + session_risk_summaries.len()
            + operational_alerts.len()
            + usize::from(install_inventory_event.is_some()),
    );
    for alert in operational_alerts {
        emitted_events.push(alert);
    }
    if let Some((event, snapshot)) = install_inventory_event {
        emitted_events.push(event);
        if !config.execution.dry_run {
            state.install_inventory = Some(snapshot);
        }
    }
    let evidence = EvidenceIdentity {
        routine_rules,
        matches: detection_matches,
        unevaluated: unevaluated_units,
        unread: unread_records,
        joined,
    };
    // A sink may not get what is reported here.
    let reported_before = state.reported_entries();
    let selected = select_source_events(
        &mut state,
        &mut source_fingerprints,
        config.backfill,
        activities,
        detections,
        session_risk_summaries,
        &evidence,
    );
    detection_flow.emitted_detection_count += selected.emitted_detection_count;
    detection_flow.state_deduplicated_detection_count += selected.deduplicated_detection_count;
    // An outage alerts when it starts, stays quiet while unchanged, and alerts
    // again if it recurs after a full scan saw one of the client's sources
    // process successfully.
    let mut outage_alerts = Vec::new();
    for &(client, selected_sources, all_failed) in &parse_outcomes {
        if !all_failed {
            state.clear_source_outage(client.as_str());
        } else if !outcomes.undecided.contains(&client)
            && (state.enter_source_outage(client.as_str()) || config.backfill)
        {
            outage_alerts.push(source_parse_outage_alert(client, selected_sources));
        }
    }
    // A retired format alerts once per episode; only a scan that looked at
    // every source of its client, none of which failed, can end it.
    let discovery_complete = !source_discovery.best_effort_fallback_used
        && source_discovery.returned_source_count == source_discovery.operational_source_count;
    outage_alerts.extend(source_processing.unsupported_formats.alerts(
        &mut state,
        |client| {
            !targeted
                && discovery_complete
                && (config.execution.clients.is_empty()
                    || config.execution.clients.contains(&client))
                && !deferred_clients.contains(&client)
                && !partly_seen_clients.contains(&client)
        },
        config.backfill,
    ));
    let outage_alert_emitted = !outage_alerts.is_empty();
    emitted_events.extend(outage_alerts);
    emitted_events.extend(selected.events);

    // The opt-in liveness heartbeat: a full scan emits health when none was
    // emitted for the interval. A history pass has no routine state, and a
    // targeted scan sees only a slice of the inventory.
    let heartbeat_interval_seconds = config
        .execution
        .health_heartbeat_interval_seconds
        .filter(|_| !config.history);
    let last_health_heartbeat =
        heartbeat_interval_seconds.and_then(|_| state.last_health_heartbeat_unix_ms());
    let heartbeat_due = whole_inventory
        && heartbeat_interval_seconds.is_some_and(|interval| {
            health_heartbeat_wait(last_health_heartbeat, observed_at_unix_ms, interval).is_zero()
        });
    // Dry-run, backfill, inventory change, a newly emitted scanner_error, an
    // outage that fires, a duration alert, this threshold alert when it fires,
    // a due heartbeat, and errors that the health of an earlier part left out. A suppressed threshold repeat is not among those
    // triggers.
    let told_errors = so_far.and_then(|so_far| so_far.report.health_errors);
    // An earlier part could not count the known errors of what was still to be read.
    let health_corrected =
        later.is_empty() && told_errors.is_some_and(|told| told != scanner_error_total);
    let health_emitted = (config.execution.dry_run || config.backfill) && so_far.is_none()
        || health_corrected
        || inventory_health_change
        || selected.scanner_error_emitted
        || outage_alert_emitted
        || has_operational_alerts
        || heartbeat_due;
    // Status reads alerts after the latest health event, so a health event
    // is followed by the alert of every retired format still present, even
    // when its episode is latched. Decided after health, these never cause it.
    if health_emitted {
        let repeated = |processing: &SourceProcessingAccounting| {
            processing.unsupported_formats.repeat_alerts()
        };
        emitted_events.extend(repeated(&source_processing));
        // Only the first part looks for them. Where it wrote a health event they
        // follow that one, and status counts from there.
        let earlier = so_far.filter(|_| told_errors.is_none());
        emitted_events.extend(
            earlier
                .into_iter()
                .flat_map(|so_far| repeated(&so_far.report.source_processing)),
        );
    }
    let emitted_count = emitted_events.len() as u64;
    // The health of a later part is that of the scan so far.
    let totals = so_far.map(|so_far| &so_far.report.totals);
    let totals = ScanTotals {
        scan_duration_ms,
        emitted_count,
        suppressed_count: suppressed_count as u64,
        scanner_error_count,
    }
    .after(totals);
    let mut health = health_event_with_metadata(HealthEventInput {
        sources: so_far.map_or(&sources, |so_far| &so_far.report.sources),
        source_inventory_change: source_inventory_change.as_ref(),
        scan_duration_ms: totals.scan_duration_ms,
        rule_count,
        threshold_config: config.execution.risk_thresholds,
        active_policy_name: active_policy_name.as_deref(),
        emitted_count: totals.emitted_count,
        suppressed_count: totals.suppressed_count,
        scanner_error_count: totals.scanner_error_count,
    });
    if let Some(first) = so_far.and_then(|so_far| so_far.report.first_event.as_deref()) {
        health.evidence.push(parts::first_event_evidence(first));
    }
    if health_emitted {
        emitted_events.insert(0, health.clone());
        // While enabled, any health event restarts the interval. The marker is
        // saved with the state after the event's required durable write.
        if heartbeat_interval_seconds.is_some() && !config.execution.dry_run {
            state.record_health_heartbeat(observed_at_unix_ms);
        }
    }

    if full && !all_known {
        // The scan that reports the others as new is still to come.
        let observed = sources.iter().filter(|source| state.has_observed(source));
        let observed = observed.cloned().collect::<Vec<_>>();
        state.observe_sources(&observed, observed_at_unix_ms);
    } else if targeted {
        // The first scan that is not tells what there is.
        if state.has_inventory() {
            state.observe_sources(&sources, observed_at_unix_ms);
        }
    } else {
        state.replace_source_observations(&sources, observed_at_unix_ms);
    }

    let mut first_event = emitted_events.first().map(|event| event.event_id.clone());
    let mut sink_failures: Vec<SinkFailure> = Vec::new();
    let mut alert_persistence_error = None;
    let mut sources_forgotten = false;
    let should_save = if config.execution.dry_run || config.history {
        false
    } else {
        match &state_probe {
            None => true,
            Some(probe) => !emitted_events.is_empty() || probe.changed(&state),
        }
    };
    if let Some(own) = &own_sources {
        own.note(
            &mut state,
            &read_whole,
            so_far.is_none().then_some(&unchanged),
        );
    } else {
        // It can have evaluated what it read with something else. And what it knows of
        // the last scan takes the place of what the entries of all others rest on.
        state.forget_read_sources();
    }
    match (&shared, so_far) {
        (Some(shared), _) => shared.note(&mut state, &sources, |source| {
            let left_out = own_sources.as_ref().and_then(|own| own.key(source));
            left_out.is_some_and(|path| unchanged.contains_key(path))
                || large_sources.contains(source)
        }),
        // They gave nothing to the summaries of the others.
        (None, Some(_)) if applies && config.execution.emit_session_risk_summary => {
            sources
                .iter()
                .for_each(|source| state.note_sessions(source, &BTreeSet::new()));
        }
        // The next scan has to read what this one summed up without noting it.
        _ => state.retain_sessions(&[]),
    }
    state.seal_read_sources();
    let prepared_state = if should_save {
        recorder.enter(ScanPhase::StateSave);
        Some(state.prepare_atomic_save(config.execution.state_path)?)
    } else {
        None
    };
    // Episode suppression is decided after delivery. Dry-run and history do not
    // write or clear the durable latch. The latch save follows the alert so a
    // failed save cannot hide the failure, skip the attempt, or move the
    // JSONL-before-first-state-commit order.
    let persist_episode_latch = !config.execution.dry_run && !config.history;
    if !config.execution.dry_run {
        let verify_lock = || match &state_lock {
            Some(lock) => lock.verify(),
            None if config.history => Ok(()),
            None => Err("state lock missing before durable delivery".into()),
        };
        let persistent_replay = config.execution.sinks.has_persistent_replay();
        recorder.enter(if persistent_replay {
            ScanPhase::DurableAdmission
        } else {
            ScanPhase::CanonicalWrite
        });
        verify_lock()?;
        if persistent_replay {
            sink_failures = config
                .execution
                .sinks
                .persist_within(&emitted_events, budget)?;
            if let Some(prepared_state) = prepared_state {
                recorder.enter(ScanPhase::StateSave);
                verify_lock()?;
                prepared_state.install_replace(config.execution.state_path)?;
            }
            recorder.enter(ScanPhase::RemoteDelivery);
            // What the later parts find is not to wait for the delivery of this one. The
            // last part sends for all.
            let delivered = if later.is_empty() {
                config.execution.sinks.deliver_durable_within(budget)
            } else {
                Ok(Vec::new())
            };
            match delivered {
                Ok(failures) => sink_failures.extend(failures),
                // The events are stored and the state is saved, so a retry of this
                // scan would find nothing for the other sinks. Watch delivers what
                // the outbox holds as soon as it is free.
                Err(error)
                    if save_policy == StateSavePolicy::OnChange
                        && crate::file_lock::is_lock_busy(&*error) => {}
                Err(error) => return Err(crate::sink::after_write(error)),
            }
            let failures = config
                .execution
                .sinks
                .deliver_best_effort(&emitted_events)
                .map_err(crate::sink::after_write)?;
            // The outbox delivers later to the others.
            if let Some(own) = &own_sources
                && !failures.is_empty()
            {
                own.forget(&mut state, &unchanged);
                state.seal_read_sources();
                sources_forgotten = true;
            }
            sink_failures.extend(failures);
        } else {
            // The same order as `SinkSet::deliver`, timed in two parts.
            config
                .execution
                .sinks
                .write_canonical_best_effort(&emitted_events)?;
            recorder.enter(ScanPhase::RemoteDelivery);
            sink_failures = config
                .execution
                .sinks
                .deliver_remote_best_effort(&emitted_events)?;
            if let Some(mut prepared_state) = prepared_state {
                recorder.enter(ScanPhase::StateSave);
                verify_lock()?;
                if !config.execution.sinks.all_received(&sink_failures) {
                    state.forget_reported_since(reported_before);
                    if let Some(own) = &own_sources {
                        own.forget(&mut state, &unchanged);
                        state.seal_read_sources();
                    }
                    prepared_state = state.prepare_atomic_save(config.execution.state_path)?;
                }
                prepared_state.install_replace(config.execution.state_path)?;
                recorder.enter(ScanPhase::RemoteDelivery);
            }
        }
        let observation = if persist_episode_latch {
            observe_sink_failure_episode_success(
                &mut state,
                config.execution.sinks,
                &sink_failures,
                !emitted_events.is_empty(),
            )
        } else {
            EpisodeObservation {
                honor_open_episode: false,
                cleared: false,
                durable_success: BTreeMap::new(),
            }
        };
        if !sink_failures.is_empty() {
            // Sink names are configuration; endpoints and credentials never
            // appear here. Names render as in the `sink_failures` summary.
            let names = sink_failures
                .iter()
                .map(|failure| terminal_identifier("sink", &failure.name))
                .collect::<Vec<_>>()
                .join(", ");
            let counts = sink_failures.iter().filter_map(|failure| {
                let undelivered = failure.undelivered?;
                Some(format!(
                    "; {}: {} of {} events not confirmed as delivered",
                    terminal_identifier("sink", &failure.name),
                    undelivered.events(),
                    undelivered.of
                ))
            });
            let counts = counts.collect::<String>();
            if config.execution.sinks.has_canonical_first_write() {
                eprintln!(
                    "warning: remote delivery failed for sink(s) {names} (retries exhausted or not applicable); local JSONL retains the event record{counts}"
                );
            } else {
                eprintln!(
                    "warning: remote-only delivery failed for sink(s) {names} (retries exhausted or not applicable); the failed batch is not persisted and is not recoverable for replay{counts}"
                );
            }
        }
        let selection =
            select_sink_failure_alerts(&state, &sink_failures, observation.honor_open_episode);
        let first_alert = selection.alerts.first();
        first_event = first_event.or(first_alert.map(|alert| alert.event_id.clone()));
        let mut alerts_accepted = selection.alerts.is_empty();
        if !selection.alerts.is_empty() {
            let failed_names: Vec<&str> = sink_failures.iter().map(|f| f.name.as_str()).collect();
            let delivered = (|| {
                if config.execution.sinks.has_persistent_replay() {
                    config
                        .execution
                        .sinks
                        .persist_within(&selection.alerts, budget)?;
                }
                config
                    .execution
                    .sinks
                    .deliver_alerts(&selection.alerts, &failed_names)
            })();
            match delivered {
                Ok(accepted) => alerts_accepted = accepted,
                Err(error) => {
                    let rendered =
                        format!("warning: could not persist sink-delivery alert: {error}");
                    let rendered =
                        PrivacySanitizer::sanitize(SanitizationContext::Diagnostic, &rendered);
                    eprintln!("{}", rendered.chars().take(200).collect::<String>());
                    // Retain the original failure in stdout, then fail the
                    // command for the required canonical write.
                    alert_persistence_error = Some(error);
                }
            }
        }
        if persist_episode_latch {
            let mut latch_changed = observation.cleared || sources_forgotten;
            for (sink, identity) in &selection.episode_keys {
                let identity = if alerts_accepted {
                    identity.as_deref()
                } else {
                    None
                };
                latch_changed |= record_sink_failure_episode(
                    &mut state,
                    sink,
                    identity,
                    observation.durable_success.get(sink).copied().flatten(),
                );
            }
            if latch_changed {
                state.seal_read_sources();
                save_sink_failure_episode_latch(
                    &state,
                    config.execution.state_path,
                    state_lock.as_ref(),
                );
            }
        }
    }

    recorder.enter(ScanPhase::Report);
    let last_health_unix_ms = if health_emitted {
        Some(observed_at_unix_ms)
    } else {
        last_health_heartbeat
    };
    Ok(ScanReport {
        sources,
        large_sources,
        outcomes,
        mcp_servers,
        workspace_roots,
        totals,
        health,
        activity_count,
        detection_count,
        session_risk_summary_count,
        rule_count,
        rule_notices,
        active_policy_name,
        sink_failures,
        alert_persistence_error,
        source_processing,
        detection_flow,
        source_discovery,
        targeted,
        effective_configuration,
        retired_after_current_read,
        full_scan_discovery,
        whole_inventory,
        reads,
        basis,
        held_back_is_new,
        holds_back: selected.holds_back,
        last_health_unix_ms,
        health_errors: health_emitted.then_some(totals.scanner_error_count),
        first_event,
    })
}

/// Prints the summary of a whole scan.
fn report_scan(
    config: ScanConfig<'_>,
    recorder: &mut ScanRecorder<'_>,
    report: ScanReport,
) -> Result<ScanRunResult, Box<dyn std::error::Error>> {
    let source_processing = &report.source_processing;
    let mut warnings = diagnostic_warnings(
        &report.source_discovery,
        source_processing,
        &report.detection_flow,
        report.rule_count,
    );
    // There are sources, and all are as they were. Watch keeps what it always said.
    if config.large_sources.is_none() && source_processing.unchanged_source_count > 0 {
        warnings.retain(|warning| warning["code"] != "no_sources_selected");
    }
    if session_store_environment_ignored(config.execution.root, config.execution.clients, &|name| {
        std::env::var_os(name)
    }) {
        warnings.push(diagnostic_warning(
            "session_store_environment_ignored",
            "coverage_limitation",
            "source_discovery",
        ));
    }
    if has_no_active_rules(&report.rule_notices) {
        warnings.push(diagnostic_warning(
            NO_ACTIVE_RULES,
            "coverage_limitation",
            "rules",
        ));
    }
    if fixture_root::is_passed_over(config.execution.discovery_root, config.execution.clients) {
        warnings.push(diagnostic_warning(
            "fixture_layout_not_read",
            "coverage_limitation",
            "source_discovery",
        ));
    }
    let source_failures = warnings
        .iter()
        .filter(|warning| warning["classification"] == "observed_failure")
        .filter_map(|warning| warning["code"].as_str().map(str::to_string))
        .collect();
    let summary = scan_summary_json(ScanSummaryInput {
        health_event: &report.health,
        emitted_count: report.totals.emitted_count,
        activity_count: report.activity_count,
        detection_count: report.detection_count,
        session_risk_summary_count: report.session_risk_summary_count,
        suppressed_count: report.totals.suppressed_count,
        rule_count: report.rule_count,
        rule_notices: &report.rule_notices,
        active_policy_name: report.active_policy_name.as_deref(),
        dry_run: config.execution.dry_run,
        log_path: config.execution.log_path,
        delivery_posture: config.execution.sinks.delivery_posture(),
        sink_failures: &report.sink_failures,
        source_processing,
        detection_flow: &report.detection_flow,
        source_discovery: &report.source_discovery,
        diagnostic_warnings: &warnings,
        targeted: report.targeted,
        runtime: config.execution.runtime,
        effective_configuration: &report.effective_configuration,
        durable_health: config.execution.sinks.durable_health_json(),
    });
    let mut summary = summary;
    if config.history {
        summary["history"] = "all".into();
    }
    apply_summary_form(&mut summary, config.execution.summary);
    if source_processing.unfinished_backlog_source_count > 0 {
        eprintln!(
            "warning: {} session store(s) still have older messages to read; newer activity in them is not evaluated yet. Each scan that uses the same state continues ({BACKLOG_UNFINISHED})",
            source_processing.unfinished_backlog_source_count
        );
    }
    if source_processing.regressed_source_count > 0 {
        eprintln!(
            "warning: {} session store(s) hold nothing as new as the position saved for them, as after a restored or replaced store, and are not read (resume_regressed). Scans continue once something newer is written; to accept the gap, discard the position with `telltale cursor list` and `telltale cursor reset`",
            source_processing.regressed_source_count
        );
    }
    if source_processing.position_ahead_source_count > 0 {
        eprintln!(
            "warning: the position saved for {} session store(s) is ahead of this clock; what is written there before that time is not evaluated. Correct the clock, or delete the session with the wrong time and discard the position with `telltale cursor list` and `telltale cursor reset` ({POSITION_AHEAD})",
            source_processing.position_ahead_source_count
        );
    }
    for line in source_processing.unsupported_formats.operator_lines() {
        eprintln!("warning: {line}");
    }
    for format in &report.retired_after_current_read {
        if let Some(line) = unsupported::retired_after_current_read_line(format) {
            eprintln!("warning: {line}");
        }
    }
    recorder.observe_counts(ScanCounts {
        selected_source_count: source_processing.selected_source_count as u64,
        parsed_record_count: source_processing.parsed_record_count,
        evaluated_window_count: source_processing.evaluated_window_count as u64,
        emitted_count: report.totals.emitted_count,
    });
    println!("{}", serde_json::to_string(&summary)?);
    if let Some(error) = report.alert_persistence_error {
        // The sink-failure alert could not be written where events are
        // written first; its time counts toward remote delivery.
        recorder.fail_in(if config.execution.sinks.has_persistent_replay() {
            ScanPhase::DurableAdmission
        } else {
            ScanPhase::CanonicalWrite
        });
        return Err(crate::sink::after_write(error));
    }
    Ok(ScanRunResult {
        full_scan_discovery: report.full_scan_discovery,
        source_failures,
        reads: report.reads,
        basis: report.basis,
        held_back_is_new: report.held_back_is_new,
        last_health_unix_ms: report.last_health_unix_ms,
    })
}

/// Stores how far a scan that began at `observed_at_unix_ms` read a resumable source.
fn store_position(
    state: &mut ScanState,
    source: &Source,
    result: &canonical::CanonicalProcessingResult,
    observed_at_unix_ms: u64,
) {
    let stored = result.progress.stream();
    let stored =
        stored.and_then(|stream| state.sqlite_ingestion_cursor_time_updated(source, stream));
    match result.sqlite_progress_cursor(false, false, stored) {
        Some((table, time, true)) => {
            state.observe_sqlite_ingestion_drain(source, table, time, observed_at_unix_ms);
        }
        Some((table, time, false)) => {
            state.observe_sqlite_ingestion_cursor(source, table, time, observed_at_unix_ms);
        }
        None => {}
    }
}

/// Whether messages can be written that a position ahead of the clock hides: from this
/// scan, by the clock it began with, or from the next one, by the clock of now.
fn misses_new_messages(
    state: &ScanState,
    source: &Source,
    result: &canonical::CanonicalProcessingResult,
) -> bool {
    result.resumed.is_some_and(|read| read.is_ahead())
        || state.source_position_ahead_of(source, unix_ms_now())
}

pub(super) fn unix_ms_now() -> u64 {
    #[cfg(test)]
    if let Some(now) = canonical::tests::interleaving::clock_steps::now() {
        return now;
    }
    u64::try_from(OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000).unwrap_or_default()
}

/// How long until the liveness heartbeat is due; zero when it is due now.
/// It is due when no health time is recorded, when the interval has elapsed,
/// or when the recorded time is in the future (the clock moved back), so a
/// clock change emits early rather than going silent until it catches up.
pub(super) fn health_heartbeat_wait(
    last_health_unix_ms: Option<u64>,
    now_unix_ms: u64,
    interval_seconds: u64,
) -> Duration {
    match last_health_unix_ms {
        Some(last) if last <= now_unix_ms => Duration::from_millis(
            interval_seconds
                .saturating_mul(1000)
                .saturating_sub(now_unix_ms - last),
        ),
        _ => Duration::ZERO,
    }
}

/// Session-store variables that only the default `--root .` reads. Another
/// root is searched as a home directory, so a variable that names a relocated
/// store leaves that store unscanned. Values are never inspected beyond the
/// ones discovery itself treats as unset.
fn session_store_environment_ignored(
    root: &Path,
    clients: &[ClientId],
    env: &dyn Fn(&str) -> Option<std::ffi::OsString>,
) -> bool {
    root != Path::new(".")
        && telltale_sources::discovery::environment_configures_sources(clients, env)
}

/// Whether this scan should emit `scanner_error_threshold_exceeded`.
///
/// A durable full scan emits only when the pre-dedup count first goes above
/// the threshold, and clears that latch only when a later full scan is at or
/// below it. Targeted scans see a slice, so they neither emit nor touch the
/// latch. History, dry-run, and backfill do not persist suppression: history
/// and dry-run still emit when above, and backfill repeats while above.
fn scanner_error_threshold_should_alert(
    state: &mut ScanState,
    scanner_error_count: u64,
    max_scanner_errors: u32,
    counts_all: bool,
    persist_latch: bool,
) -> bool {
    let above = scanner_error_count > u64::from(max_scanner_errors);
    if !persist_latch {
        return above;
    }
    if above {
        return state.enter_scanner_error_threshold();
    }
    if counts_all {
        state.clear_scanner_error_threshold();
    }
    false
}

fn scanner_health_alerts(
    config: &OperationalAlertConfig,
    scanner_error_count: u64,
    scan_duration_ms: u64,
    emit_scanner_error_threshold: bool,
) -> Vec<Event> {
    let mut alerts = Vec::new();
    if emit_scanner_error_threshold && scanner_error_count > u64::from(config.max_scanner_errors) {
        alerts.push(operational_alert_event(OperationalAlertInput {
            alert_type: "scanner_error_threshold_exceeded".to_string(),
            threshold: format!("max_scanner_errors={}", config.max_scanner_errors),
            actual_value: format!("scanner_error_count={scanner_error_count}"),
            scan_duration_ms: Some(scan_duration_ms),
            scanner_error_count: Some(scanner_error_count as u32),
        }));
    }
    if scan_duration_ms > config.max_scan_duration_ms {
        alerts.push(operational_alert_event(OperationalAlertInput {
            alert_type: "scan_duration_threshold_exceeded".to_string(),
            threshold: format!("max_scan_duration_ms={}", config.max_scan_duration_ms),
            actual_value: format!("scan_duration_ms={scan_duration_ms}"),
            scan_duration_ms: Some(scan_duration_ms),
            scanner_error_count: Some(scanner_error_count as u32),
        }));
    }
    alerts
}

/// Per client: the selected source count and whether every selected source
/// failed processing. Per-source `scanner_error` stays `informational` under
/// the frozen Event 3.0 contract; losing every source of a client is a
/// monitoring outage and is raised per client as a `warning` operational alert.
fn client_parse_outcomes(
    results: impl IntoIterator<Item = (ClientId, bool)>,
) -> Vec<(ClientId, usize, bool)> {
    let mut per_client = BTreeMap::<&'static str, (ClientId, usize, bool)>::new();
    for (client, failed) in results {
        let entry = per_client
            .entry(client.as_str())
            .or_insert((client, 0, true));
        entry.1 += 1;
        entry.2 &= failed;
    }
    per_client.into_values().collect()
}

fn source_parse_outage_alert(client: ClientId, selected: usize) -> Event {
    operational_alert_event(OperationalAlertInput {
        alert_type: "source_parse_outage".to_string(),
        threshold: "min_processed_sources_per_client=1".to_string(),
        actual_value: format!(
            "client={}; selected_sources={selected}; processed_sources=0",
            client.as_str()
        ),
        scan_duration_ms: None,
        scanner_error_count: None,
    })
}

struct SelectedSourceEvents {
    events: Vec<Event>,
    emitted_detection_count: usize,
    deduplicated_detection_count: usize,
    /// Whether a detection found is held back.
    holds_back: bool,
    scanner_error_emitted: bool,
}

/// Suppress evidence growth only for rules with a known routine severity.
/// Unknown/native rules are not assumed low-risk. Download evidence always emits.
fn routine_evidence_rule_ids(rule_set: &CompiledRuleSet) -> BTreeSet<String> {
    rule_set
        .summaries()
        .into_iter()
        .filter(|rule| {
            matches!(rule.severity.as_str(), "informational" | "low")
                && rule.id != "network.download"
        })
        .map(|rule| rule.id)
        .collect()
}

/// Which evidence identifies a detection when it is found again.
#[derive(Default)]
struct EvidenceIdentity {
    /// Rules whose new matches alone do not report a session again.
    routine_rules: BTreeSet<String>,
    /// Every match behind each detection, by event ID.
    matches: BTreeMap<String, DetectionMatches>,
    /// The units behind each quarantine event that had no evaluation work left,
    /// and those behind each event for replaced values.
    unevaluated: BTreeMap<String, Unevaluated>,
    /// What the source of each failure event holds.
    unread: BTreeMap<String, u64>,
    /// The detections that complete a chain begun before this read, by event ID.
    joined: BTreeMap<String, Joined>,
}

/// A link that was not reported makes its detection news, whether or not the event
/// can show it.
struct Joined {
    links: Vec<[u8; 16]>,
    /// The detection of the same session that it stands for, as it would have been
    /// reported.
    replaced: Option<Event>,
}

/// Puts each detection with a link that was not reported in the place of the one
/// its session has without its earlier rows. The others tell nothing new, so what
/// was read decides alone.
fn join_looked_back(
    state: &mut ScanState,
    source_fingerprints: &mut ScanSourceFingerprints,
    rules: &RuleCoverage,
    allowlist: &crate::allowlist::Allowlist,
    detections: &mut Vec<(Source, Event)>,
    matches: &mut BTreeMap<String, DetectionMatches>,
    looked_back: Vec<(Source, telltale_core::canonical_runtime::LookedBack)>,
) -> BTreeMap<String, Joined> {
    let mut joined = BTreeMap::new();
    let suppressed = |source: &Source, event: &Event| {
        let mut event = event.clone();
        let found = allowlist.coverage_of(source, &event, rules);
        if let Some(found) = &found {
            suppress_covered_detection(&mut event, found);
        }
        (found.is_some(), event)
    };
    for (source, earlier) in looked_back {
        let fingerprint = source_fingerprints.get(&source);
        let (hides, event) = suppressed(&source, &earlier.event);
        let (matches_now, links) = (&earlier.matches, &earlier.links);
        if !state.links_are_news(&fingerprint, &event, &rules.routine, matches_now, links) {
            continue;
        }
        let id = earlier.event.event_id.clone();
        let place = earlier.replaces.and_then(|replaced| {
            let mut events = detections.iter();
            events.position(|(_, event)| event.event_id == replaced)
        });
        // What the allowlist hides does not stand for what it does not.
        let place = place
            .map(|place| {
                (
                    place,
                    suppressed(&detections[place].0, &detections[place].1),
                )
            })
            .filter(|(_, (hidden, _))| *hidden == hides);
        let replaced = match place {
            Some((place, (_, replaced))) => {
                detections[place].1 = earlier.event;
                Some(replaced)
            }
            None => {
                detections.push((source, earlier.event));
                None
            }
        };
        matches.insert(id.clone(), earlier.matches);
        let links = earlier.links;
        joined.insert(id, Joined { links, replaced });
    }
    joined
}

/// Whether what a source holds is why it failed. Another failure, such as of a store
/// that is locked or a file that may not be read, can come and go all day beside a
/// running harness: it is told once.
fn fails_by_content(failure: &telltale_core::canonical_runtime::SourceFailure) -> bool {
    use telltale_core::canonical_runtime::FailureStage;
    use telltale_sources::acquisition::{AcquisitionError as Error, BoundedReadError};
    match failure.acquisition {
        Some(error) => matches!(
            error,
            Error::UnsupportedSourceSchema
                | Error::BoundedSourceRead(
                    BoundedReadError::LimitExceeded | BoundedReadError::MalformedSource
                )
                | Error::InvalidAttestation
                | Error::ConflictingSessionOwnership
                | Error::InvalidContribution
                | Error::ContributionCapacity
                | Error::AttestationCapacity
                | Error::AccountingOverflow
                | Error::CanonicalMapping { .. }
                | Error::CanonicalValidation { .. }
                | Error::CanonicalBoundValidation { .. }
        ),
        None => matches!(
            failure.stage,
            FailureStage::Evaluation | FailureStage::Projection
        ),
    }
}

/// Select in emission order, recording fingerprints only in the in-memory state.
/// Backfill bypasses deduplication, fingerprint recording and source sampling.
/// A limited detection shows only some of its matches and says so. When it is
/// not repeated, one notice per session says it instead.
fn select_source_events(
    state: &mut ScanState,
    source_fingerprints: &mut ScanSourceFingerprints,
    backfill: bool,
    activities: Vec<(Source, Event)>,
    detections: Vec<(Source, Event)>,
    session_risk_summaries: Vec<(Source, Event)>,
    evidence: &EvidenceIdentity,
) -> SelectedSourceEvents {
    let mut selected = SelectedSourceEvents {
        events: Vec::with_capacity(
            activities.len() + detections.len() + session_risk_summaries.len(),
        ),
        emitted_detection_count: 0,
        deduplicated_detection_count: 0,
        holds_back: false,
        scanner_error_emitted: false,
    };
    for (source, activity) in activities {
        if backfill
            || state.should_emit(
                source_fingerprints.get(&source),
                &activity,
                &evidence.routine_rules,
            )
        {
            selected.events.push(activity);
        }
    }
    // Two windows can find one chain, as the second reads the end of the first again. When
    // they were joined, the state knew of neither. So this holds what the scan told of each
    // session, apart from what the allowlist hides. What is held back is not told.
    let mut told = BTreeMap::<_, BTreeSet<[u8; 16]>>::new();
    for (source, mut detection) in detections {
        let is_detection = detection.event_type == "detection";
        let mut joined = evidence.joined.get(&detection.event_id);
        let hidden = detection.tags.iter().any(|tag| tag == "suppressed");
        let session = (source.path.clone(), detection.session_id.clone(), hidden);
        if let (Some(found), Some(told)) = (joined, told.get(&session))
            && found.links.iter().all(|link| told.contains(link))
        {
            let Some(replaced) = &found.replaced else {
                selected.deduplicated_detection_count += 1;
                continue;
            };
            detection = replaced.clone();
            joined = None;
        }
        let matches = evidence.matches.get(&detection.event_id);
        let joined = joined.zip(matches);
        if let (Some((joined, matches)), false) = (joined, backfill) {
            let source_fingerprint = source_fingerprints.get(&source);
            let rules = &evidence.routine_rules;
            state.report_links(
                source_fingerprint.clone(),
                &detection,
                rules,
                matches,
                &joined.links,
            );
            if let Some(replaced) = &joined.replaced {
                let matches = evidence.matches.get(&replaced.event_id);
                state.should_emit_detection(source_fingerprint, replaced, rules, matches);
            }
        }
        let should_emit = backfill || joined.is_some() || {
            let source_fingerprint = source_fingerprints.get(&source);
            let id = &detection.event_id;
            match (evidence.unevaluated.get(id), evidence.unread.get(id)) {
                (_, Some(unread)) => {
                    state.should_emit_failure(&source, &source_fingerprint, &detection, *unread)
                }
                (Some(units), None) => {
                    state.should_emit_unevaluated(source_fingerprint, &detection, units)
                }
                (None, None) => state.should_emit_detection(
                    source_fingerprint,
                    &detection,
                    &evidence.routine_rules,
                    matches,
                ),
            }
        };
        if matches.is_some_and(|matches| matches.limited) && !backfill {
            let notice = telltale_core::canonical_runtime::omitted_evidence_event(
                &source,
                &detection.session_id,
            );
            let first = state.should_emit(
                source_fingerprints.get(&source),
                &notice,
                &evidence.routine_rules,
            );
            if first && !should_emit {
                selected.events.push(notice);
            }
        }
        if is_detection {
            if should_emit {
                selected.emitted_detection_count += 1;
            } else {
                selected.deduplicated_detection_count += 1;
                selected.holds_back |= state.is_held_back(
                    &source_fingerprints.get(&source),
                    &detection,
                    &evidence.routine_rules,
                );
            }
        }
        if should_emit {
            if let Some(matches) = matches {
                let links = joined.iter().flat_map(|(joined, _)| &joined.links);
                told.entry(session)
                    .or_default()
                    .extend(links.chain(&matches.shown));
            }
            selected.scanner_error_emitted |= detection.event_type == "scanner_error";
            selected.events.push(detection);
        }
    }
    for (source, summary) in session_risk_summaries {
        if backfill
            || state.should_emit_session_risk_summary(source_fingerprints.get(&source), &summary)
        {
            selected.events.push(summary);
        }
    }
    selected
}

fn sink_failure_alert_event(failure: &SinkFailure) -> Event {
    operational_alert_event(OperationalAlertInput {
        alert_type: "sink_delivery_failure".to_string(),
        threshold: format!("attempts_made={}", failure.attempts),
        actual_value: format!(
            "sink={} type={} class={}{} error={}",
            terminal_identifier("sink", &failure.name),
            failure.kind,
            failure.class.as_str(),
            failure.undelivered.map_or_else(String::new, |undelivered| {
                let Undelivered {
                    of,
                    refused,
                    uncertain,
                    not_sent,
                } = undelivered;
                format!(" events={of} refused={refused} uncertain={uncertain} not_sent={not_sent}")
            }),
            failure.error
        ),
        scan_duration_ms: None,
        scanner_error_count: None,
    })
}

struct SinkFailureAlertSelection {
    alerts: Vec<Event>,
    episode_keys: BTreeMap<String, Option<String>>,
}

struct EpisodeObservation {
    honor_open_episode: bool,
    cleared: bool,
    durable_success: BTreeMap<String, Option<i64>>,
}

#[derive(Default)]
struct DurableSuccessSnapshot {
    success: BTreeMap<String, Option<i64>>,
    unordered: BTreeSet<String>,
}

/// Identity is `authentication_blocked` plus status, or `sink_response_blocked`
/// with no status. Other classes are not episode-suppressed.
fn sink_failure_episode_identity(class: DeliveryErrorClass) -> Option<String> {
    match class {
        DeliveryErrorClass::AuthenticationBlocked { status } => {
            Some(format!("authentication_blocked:{status}"))
        }
        DeliveryErrorClass::SinkResponseBlocked => Some("sink_response_blocked".to_string()),
        _ => None,
    }
}

fn is_sink_failure_episode_identity(identity: &str) -> bool {
    identity == "sink_response_blocked"
        || identity
            .strip_prefix("authentication_blocked:")
            .is_some_and(|status| {
                !status.is_empty() && status.bytes().all(|byte| byte.is_ascii_digit())
            })
}

fn sink_failure_episode_latch(sink: &str, identity: &str) -> String {
    format!(
        "telltale:sink_failure_episode_v2:{}:{identity}",
        evidence_hash(sink)
    )
}

fn sink_failure_episode_open(state: &ScanState, sink: &str, identity: &str) -> bool {
    let prefix = format!("{}@", sink_failure_episode_latch(sink, identity));
    state
        .seen_detection_fingerprints
        .range(prefix.clone()..)
        .next()
        .is_some_and(|key| key.starts_with(&prefix))
}

fn clear_sink_failure_episodes(state: &mut ScanState, sink: &str) -> bool {
    record_sink_failure_episode(state, sink, None, None)
}

fn record_sink_failure_episode(
    state: &mut ScanState,
    sink: &str,
    identity: Option<&str>,
    last_success: Option<i64>,
) -> bool {
    let prefix = format!("telltale:sink_failure_episode_v2:{}:", evidence_hash(sink));
    // Remove the pre-hashed markers too, without interpreting delimiters in an
    // operator-supplied name as part of another sink's identity.
    let legacy_prefix = format!("telltale:sink_failure_episode:{sink}:");
    let current = identity.map(|identity| {
        format!(
            "{}@{}",
            sink_failure_episode_latch(sink, identity),
            success_reference(last_success)
        )
    });
    let before = state.seen_detection_fingerprints.len();
    state.seen_detection_fingerprints.retain(|fingerprint| {
        current.as_ref() == Some(fingerprint)
            || ![&prefix, &legacy_prefix].into_iter().any(|prefix| {
                fingerprint
                    .strip_prefix(prefix.as_str())
                    .is_some_and(|suffix| {
                        is_sink_failure_episode_identity(suffix.split('@').next().unwrap_or(suffix))
                    })
            })
    });
    let removed = state.seen_detection_fingerprints.len() != before;
    removed | current.is_some_and(|key| state.seen_detection_fingerprints.insert(key))
}

/// A blocked row released by `release_blocked_for_sink` keeps its attempt count
/// and last structured error, then fails again. That is not a new row in an
/// open episode.
fn released_blocked_row_failed_again(failure: &SinkFailure) -> bool {
    failure.prior_attempts > 0
        && matches!(
            failure.prior_error_class,
            Some(
                DeliveryErrorClass::AuthenticationBlocked { .. }
                    | DeliveryErrorClass::SinkResponseBlocked
            )
        )
}

fn select_sink_failure_alerts(
    state: &ScanState,
    failures: &[SinkFailure],
    honor_open_episode: bool,
) -> SinkFailureAlertSelection {
    let mut alerts = Vec::new();
    let mut episode_keys = BTreeMap::new();
    let mut selected_episodes = BTreeSet::new();
    for failure in failures {
        if let Some(identity) = sink_failure_episode_identity(failure.class) {
            let already_open = episode_keys.get(&failure.name).map_or_else(
                || honor_open_episode && sink_failure_episode_open(state, &failure.name, &identity),
                |current: &Option<String>| current.as_deref() == Some(identity.as_str()),
            );
            episode_keys.insert(failure.name.clone(), Some(identity.clone()));
            let released = failures.iter().any(|other| {
                other.name == failure.name
                    && sink_failure_episode_identity(other.class).as_deref()
                        == Some(identity.as_str())
                    && released_blocked_row_failed_again(other)
            });
            if !released && already_open {
                continue;
            }
            if !selected_episodes.insert((failure.name.clone(), identity)) {
                continue;
            }
        } else {
            episode_keys.insert(failure.name.clone(), None);
        }
        alerts.push(sink_failure_alert_event(failure));
    }
    SinkFailureAlertSelection {
        alerts,
        episode_keys,
    }
}

fn snapshot_durable_sink_success(path: Option<&Path>) -> Result<DurableSuccessSnapshot, ()> {
    let Some(path) = path else {
        return Ok(DurableSuccessSnapshot::default());
    };
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(DurableSuccessSnapshot::default());
        }
        Err(_) => return Err(()),
        Ok(_) => {}
    }
    let outbox = crate::sink::outbox::Outbox::open_read_only(path).map_err(|_| ())?;
    let health = outbox
        .health(&[], crate::sink::outbox::unix_seconds())
        .map_err(|_| ())?;
    let mut snapshot = DurableSuccessSnapshot::default();
    for sink in health.sinks {
        // Equal millisecond timestamps cannot establish success/error order.
        // Fail open for this sink only rather than missing a rapid recovery.
        if sink.last_success_at.is_some() && sink.last_success_at == sink.last_error_at {
            snapshot.unordered.insert(sink.sink_id.clone());
        }
        snapshot.success.insert(sink.sink_id, sink.last_success_at);
    }
    Ok(snapshot)
}

fn clear_sinks_with_new_success(
    state: &mut ScanState,
    after: &BTreeMap<String, Option<i64>>,
) -> bool {
    let mut changed = false;
    for (sink, after_success) in after {
        // Watch may ack while idle. Compare with the success known when the
        // episode was latched, not merely with the beginning of this scan.
        let prefix = format!("telltale:sink_failure_episode_v2:{}:", evidence_hash(sink));
        let expected = format!("@{}", success_reference(*after_success));
        let stale = state
            .seen_detection_fingerprints
            .range(prefix.clone()..)
            .take_while(|key| key.starts_with(&prefix))
            .any(|key| !key.ends_with(&expected));
        if stale {
            changed |= clear_sink_failure_episodes(state, sink);
        }
    }
    changed
}

fn success_reference(success: Option<i64>) -> String {
    success.map_or_else(|| "none".to_string(), |value| value.to_string())
}

fn clear_successful_best_effort_episodes(
    state: &mut ScanState,
    sinks: &SinkSet,
    failures: &[SinkFailure],
    attempted: bool,
) -> bool {
    if !attempted {
        return false;
    }
    let failed = failures
        .iter()
        .map(|failure| failure.name.as_str())
        .collect::<BTreeSet<_>>();
    let durable = sinks
        .durable_sink_ids()
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let mut changed = false;
    for name in sinks.delivery_sink_ids() {
        let best_effort = !sinks.has_persistent_replay() || !durable.contains(name.as_str());
        if best_effort && !failed.contains(name.as_str()) {
            changed |= clear_sink_failure_episodes(state, &name);
        }
    }
    changed
}

fn observe_sink_failure_episode_success(
    state: &mut ScanState,
    sinks: &SinkSet,
    failures: &[SinkFailure],
    attempted_events: bool,
) -> EpisodeObservation {
    let mut cleared = false;
    let (honor_open_episode, durable_success) =
        match snapshot_durable_sink_success(sinks.durable_outbox_path()) {
            Ok(after) => {
                cleared |= clear_sinks_with_new_success(state, &after.success);
                for sink in after.unordered {
                    cleared |= clear_sink_failure_episodes(state, &sink);
                }
                (true, after.success)
            }
            Err(()) => (false, BTreeMap::new()),
        };
    cleared |= clear_successful_best_effort_episodes(state, sinks, failures, attempted_events);
    EpisodeObservation {
        honor_open_episode,
        cleared,
        durable_success,
    }
}

fn save_sink_failure_episode_latch(state: &ScanState, path: &Path, state_lock: Option<&StateLock>) {
    let saved = (|| {
        let Some(lock) = state_lock else {
            return Err("state lock missing before sink-failure episode latch save".into());
        };
        lock.verify_lock()?;
        state.prepare_atomic_save(path)?.install_replace(path)
    })();
    if let Err(error) = saved {
        let rendered =
            format!("warning: could not persist sink-failure alert episode latch: {error}");
        let rendered = PrivacySanitizer::sanitize(SanitizationContext::Diagnostic, &rendered);
        eprintln!("{}", rendered.chars().take(200).collect::<String>());
    }
}

/// Snapshot of the durable parts of scanner state, captured before a scan
/// mutates it, so `StateSavePolicy::OnChange` can skip the state-file write
/// when a scan changed nothing but observation timestamps.
struct StateChangeProbe {
    baseline_snapshots: crate::baseline::BaselineSnapshotStore,
    baseline_source_contributions: BTreeMap<String, crate::state::BaselineSourceContribution>,
    seen_source_fingerprints: u64,
    seen_detection_fingerprints: u64,
    sqlite_ingestion_cursors: BTreeMap<String, SqliteIngestionCursor>,
    source_observation_keys: BTreeSet<String>,
    install_inventory: Option<(u64, String)>,
}

/// Stands for all of `keys`: one can replace another, which leaves as many.
fn digest_of(keys: &BTreeSet<String>) -> u64 {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    keys.hash(&mut hasher);
    hasher.finish()
}

impl StateChangeProbe {
    fn capture(state: &ScanState) -> Self {
        Self {
            baseline_snapshots: state.baseline_snapshots.clone(),
            baseline_source_contributions: state.baseline_source_contributions.clone(),
            seen_source_fingerprints: digest_of(&state.seen_source_fingerprints),
            seen_detection_fingerprints: digest_of(&state.seen_detection_fingerprints),
            sqlite_ingestion_cursors: state.sqlite_ingestion_cursors.clone(),
            source_observation_keys: state.source_observations.keys().cloned().collect(),
            install_inventory: state
                .install_inventory
                .as_ref()
                .map(|snap| (snap.observed_at_unix_ms, snap.hash.clone())),
        }
    }

    fn changed(&self, state: &ScanState) -> bool {
        self.baseline_snapshots != state.baseline_snapshots
            || self.baseline_source_contributions != state.baseline_source_contributions
            || self.seen_source_fingerprints != digest_of(&state.seen_source_fingerprints)
            || self.seen_detection_fingerprints != digest_of(&state.seen_detection_fingerprints)
            || self.sqlite_ingestion_cursors != state.sqlite_ingestion_cursors
            || self.source_observation_keys
                != state
                    .source_observations
                    .keys()
                    .cloned()
                    .collect::<BTreeSet<_>>()
            || self.install_inventory
                != state
                    .install_inventory
                    .as_ref()
                    .map(|snap| (snap.observed_at_unix_ms, snap.hash.clone()))
    }
}

#[derive(Default)]
struct SourceProcessingAccounting {
    /// Sources left out because they are unchanged. They are covered, but not
    /// selected.
    unchanged_source_count: usize,
    selected_source_count: usize,
    parse_success_source_count: usize,
    empty_source_count: usize,
    parse_error_source_count: usize,
    parsed_record_count: u64,
    record_kind_counts: BTreeMap<String, u64>,
    evaluation_complete_source_count: usize,
    visibility_limited_source_count: usize,
    accounting_complete_source_count: usize,
    accounting_partial_source_count: usize,
    failures: BTreeMap<SourceFailureCategory, usize>,
    /// Whether a source over 128 MiB was not read completely.
    large_source_incomplete: bool,
    /// Whether reading such a source again, unchanged, may give more of it.
    large_source_may_read_more: bool,
    /// Sources over 128 MiB that `watch` reads later: they changed, or were not
    /// read completely.
    waiting_large_source_count: usize,
    quarantined_unit_count: usize,
    /// Whether some of them were not evaluated for want of capacity.
    evaluation_capacity_exceeded: bool,
    /// Whether some of them are damage, see [`QuarantinedUnit::is_damage`].
    damage_observed: bool,
    /// Whether they left more than half of a source's records unread, wholly or
    /// in part, see [`QuarantinedUnit::is_unread`].
    mostly_unread: bool,
    /// Whether a source is reported without its activity and MCP usage events.
    activity_omitted: bool,
    /// Tool requests whose name no source tool table lists and that are not
    /// MCP-shaped, and declared requests that lack an operand their table row
    /// names. Counts only, never a name or an argument.
    unclassified_tool_calls: u64,
    tool_operand_drift: u64,
    /// Activity facts left out of the counts baselines are built from. The
    /// records they come from are evaluated.
    skipped_activity_facts: u64,
    /// Sources whose last evaluated window was still cut when the scan
    /// stopped draining, at the per-scan window limit or a failed window;
    /// the next scan continues from the advanced cursor.
    incomplete_window_source_count: usize,
    /// Selected sources whose newest activity is still behind older messages:
    /// those above, and those whose saved drain this scan could not continue.
    /// Drives the warning; not a summary field.
    unfinished_backlog_source_count: usize,
    /// Sources whose store holds nothing as new as their saved position.
    regressed_source_count: usize,
    /// Sources whose saved position is ahead of the scan clock.
    position_ahead_source_count: usize,
    /// Windows evaluated across all sources; above the parsed source count
    /// when a backlog was drained in several windows.
    evaluated_window_count: usize,
    /// Coordinates only, never content; listed up to a fixed bound.
    quarantined_units: Vec<serde_json::Value>,
    /// Distinct native units evaluated with over-bound tool values replaced.
    bounded_value_unit_count: usize,
    /// One entry per unit, field and bound: coordinates only, never content;
    /// every entry of up to the same number of units as quarantined units.
    bounded_value_units: Vec<serde_json::Value>,
    /// Matches whose evidence no detection event shows; every one was
    /// evaluated and scored.
    evidence_match_omitted_count: usize,
    process_event_omitted_count: usize,
    /// Selected sources deferred by `scan.max_source_bytes`; counted in
    /// `selected_source_count` but in none of the parse counts.
    admission: admission::AdmissionAccounting,
    /// Selected sources skipped as a retired format; like deferred sources,
    /// counted in `selected_source_count` but in none of the parse counts.
    unsupported_format_source_count: usize,
    /// Every retired-format artifact this scan found.
    unsupported_formats: unsupported::UnsupportedFormats,
}

/// Quarantined units listed in one summary; the count is always complete.
const MAX_REPORTED_QUARANTINED_UNITS: usize = 1_000;

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct SourceFailureCategory {
    stage: String,
    acquisition_code: Option<&'static str>,
    processing_code: Option<String>,
    bound_category: Option<String>,
    bound_dimension: Option<String>,
}

/// The ids of a listed unit, by which its record can be found, without a
/// credential one of them holds.
fn listed_ids(session_id: &Option<String>, native_id: &str) -> (Option<String>, String) {
    let session_id = session_id.as_deref();
    (
        session_id.map(|id| terminal_listed_id("session", id)),
        terminal_listed_id("source-event", native_id),
    )
}

/// Counts each bounded unit once, however many fields, bounds or drain windows
/// report it, and lists every entry of the first `max_units` units, so a count
/// above the distinct units listed shows the list was cut.
fn bounded_value_units<'a>(
    entries: impl IntoIterator<Item = &'a (String, telltale_sources::acquisition::BoundedUnit)>,
    max_units: usize,
) -> (usize, Vec<serde_json::Value>) {
    let mut units = BTreeSet::new();
    let mut listed = BTreeSet::new();
    let mut reported = Vec::new();
    for (source_id, unit) in entries {
        let key = (
            source_id.as_str(),
            unit.session_id.as_deref(),
            unit.native_id.as_str(),
            unit.source_sequence,
        );
        units.insert(key);
        if listed.contains(&key) || (listed.len() < max_units && listed.insert(key)) {
            let (session_id, native_id) = listed_ids(&unit.session_id, &unit.native_id);
            reported.push(serde_json::json!({
                "source": source_id,
                "session_id": session_id,
                "native_id": native_id,
                "source_sequence": unit.source_sequence,
                "target": unit.target.as_str(),
                "dimension": unit.dimension.as_str(),
            }));
        }
    }
    (units.len(), reported)
}

fn source_processing_accounting(
    results: &[canonical::CanonicalProcessingResult],
) -> Result<SourceProcessingAccounting, RiskAccountingError> {
    let mut accounting = SourceProcessingAccounting {
        selected_source_count: results.len(),
        parse_success_source_count: 0,
        empty_source_count: 0,
        parse_error_source_count: 0,
        parsed_record_count: 0,
        record_kind_counts: [
            "user_message",
            "assistant_message",
            "tool_call",
            "tool_result",
            "session_meta",
            "other",
        ]
        .into_iter()
        .map(|kind| (kind.to_string(), 0))
        .collect(),
        ..Default::default()
    };

    (
        accounting.bounded_value_unit_count,
        accounting.bounded_value_units,
    ) = bounded_value_units(
        results.iter().flat_map(|result| &result.bounded),
        MAX_REPORTED_QUARANTINED_UNITS,
    );
    // A unit that stands for others comes first, where the bound of the list
    // does not reach it.
    accounting.quarantined_units = [true, false]
        .into_iter()
        .flat_map(|stands_for_others| {
            results
                .iter()
                .filter(|result| result.unsupported_format.is_none())
                .flat_map(|result| &result.quarantined)
                .filter(move |(_, unit)| unit.stands_for().is_some() == stands_for_others)
        })
        .take(MAX_REPORTED_QUARANTINED_UNITS)
        .map(|(source_id, unit)| {
            let (session_id, native_id) = listed_ids(&unit.session_id, &unit.native_id);
            serde_json::json!({
                "source": source_id,
                "session_id": session_id,
                "native_id": native_id,
                "source_sequence": unit.source_sequence,
                "code": unit.code,
                "bound_category": unit.bound.map(|bound| format!("{:?}", bound.category)),
                "bound_dimension": unit.bound.map(|bound| format!("{:?}", bound.dimension)),
            })
        })
        .collect();
    for result in results {
        use telltale_detect::v2::EvaluationCompletion;
        if result.unsupported_format.is_some() {
            accounting.unsupported_format_source_count += 1;
            continue;
        }
        use telltale_sources::acquisition::AccountingCoverage;
        match result.completion {
            Some(EvaluationCompletion::Complete) => {
                accounting.evaluation_complete_source_count += 1
            }
            Some(EvaluationCompletion::VisibilityLimited) => {
                accounting.visibility_limited_source_count += 1
            }
            None => {}
        }
        accounting.evidence_match_omitted_count += result.evidence_matches_omitted;
        accounting.process_event_omitted_count += result.process_events_omitted;
        if let Some(large) = result.large {
            accounting.large_source_incomplete |= large.incomplete;
            accounting.large_source_may_read_more |= large.may_read_more;
            accounting.quarantined_unit_count += large.unlisted_units;
            accounting.bounded_value_unit_count += large.unlisted_bounded;
        }
        accounting.activity_omitted |= result.activity_omitted;
        if result.progress.is_cut() {
            accounting.incomplete_window_source_count += 1;
        }
        for (_, unit) in &result.quarantined {
            accounting.damage_observed |= unit.is_damage();
            accounting.evaluation_capacity_exceeded |=
                unit.code == telltale_core::canonical_runtime::EVALUATION_CAPACITY_EXCEEDED;
            accounting.quarantined_unit_count = accounting.quarantined_unit_count.saturating_add(
                usize::try_from(unit.stands_for().unwrap_or(1)).unwrap_or(usize::MAX),
            );
        }
        if let Some(failure) = &result.failure {
            let context = failure.acquisition.and_then(|error| error.bound_context());
            let key = SourceFailureCategory {
                stage: format!("{:?}", failure.stage),
                acquisition_code: failure.acquisition.map(|error| error.code()),
                processing_code: failure.processing.map(|error| error.to_string()),
                bound_category: context.map(|context| format!("{:?}", context.category)),
                bound_dimension: context.map(|context| format!("{:?}", context.dimension)),
            };
            *accounting.failures.entry(key).or_default() += 1;
        }
        for source in &result.accounting {
            accounting.unclassified_tool_calls = accounting
                .unclassified_tool_calls
                .checked_add(source.tool_table.unclassified_tool_calls)
                .ok_or(RiskAccountingError::Overflow)?;
            accounting.tool_operand_drift = accounting
                .tool_operand_drift
                .checked_add(source.tool_table.tool_operand_drift)
                .ok_or(RiskAccountingError::Overflow)?;
        }
        accounting.skipped_activity_facts = accounting
            .skipped_activity_facts
            .saturating_add(result.skipped_contributions);
        accounting.evaluated_window_count += result.accounting.len();
        if result.accounting.is_empty() {
            accounting.parse_error_source_count += 1;
            continue;
        }
        // A drained source is one source however many windows it took; any
        // partial window makes its coverage partial.
        if result
            .accounting
            .iter()
            .all(|source| matches!(source.coverage, AccountingCoverage::CompleteSource))
        {
            accounting.accounting_complete_source_count += 1;
        } else {
            accounting.accounting_partial_source_count += 1;
        }
        accounting.parse_success_source_count += 1;
        let prior_record_count = accounting.parsed_record_count;
        for source in &result.accounting {
            for counts in source
                .sessions
                .iter()
                .map(|session| &session.counts)
                .chain(std::iter::once(&source.unscoped))
            {
                let counts = &counts.record_counts;
                for (kind, count) in [
                    ("user_message", counts.user_message),
                    ("assistant_message", counts.assistant_message),
                    ("tool_call", counts.tool_call),
                    ("tool_result", counts.tool_result),
                    ("session_meta", counts.session_meta),
                    ("other", counts.other),
                ] {
                    accounting.parsed_record_count = accounting
                        .parsed_record_count
                        .checked_add(count)
                        .ok_or(RiskAccountingError::Overflow)?;
                    let total = accounting
                        .record_kind_counts
                        .get_mut(kind)
                        .expect("record kind accounting key");
                    *total = total
                        .checked_add(count)
                        .ok_or(RiskAccountingError::Overflow)?;
                }
            }
        }
        let records = accounting.parsed_record_count - prior_record_count;
        if records == 0 {
            accounting.empty_source_count += 1;
        }
        let unread = result
            .quarantined
            .iter()
            .map(|(_, unit)| unit)
            .filter(|unit| unit.is_unread());
        accounting.mostly_unread |= canonical::record_count(unread) > records / 2;
    }

    Ok(accounting)
}

/// The read resuming a resumable source's stored cursors. Each stream's
/// cursor applies only to that stream; a missing one means a bootstrap read
/// of it. Backfill and dry run read the bounded bootstrap selection.
fn resumable_read_for_scan_source(
    descriptor: &ResumeDescriptor,
    source: &Source,
    state: &ScanState,
    backfill: bool,
    dry_run: bool,
) -> SourceRead {
    if backfill || dry_run {
        return descriptor.bootstrap();
    }
    descriptor.resume_stored(&stored_positions(descriptor, source, state), unix_ms_now())
}

/// The positions that the next read of a resumable source goes on from, each with the
/// clock of the scan that stored it.
fn stored_positions(
    descriptor: &ResumeDescriptor,
    source: &Source,
    state: &ScanState,
) -> Vec<(ResumePosition, u64)> {
    descriptor
        .streams()
        .iter()
        .filter_map(|&stream| {
            let checkpoint = state.sqlite_ingestion_cursor_time_updated(source, stream)?;
            let continue_after = state.sqlite_ingestion_continue_after(source, stream);
            let position = ResumePosition {
                stream,
                checkpoint,
                draining: continue_after.is_some(),
                continue_after,
            };
            Some((
                position,
                state.sqlite_ingestion_observed_at(source, stream)?,
            ))
        })
        .collect()
}

#[derive(Debug)]
struct SessionRiskSummaryAccumulator<'a> {
    source: &'a Source,
    first_event: &'a Event,
    contributions:
        BTreeMap<(telltale_schema::scoring::RiskContributionType, String), RiskContribution>,
    event_time: Option<String>,
    event_counts: BTreeMap<String, u32>,
    tool_call_count: Option<u64>,
    detection_count: u32,
    rule_ids: BTreeSet<String>,
    categories: BTreeSet<String>,
    detection_classes: BTreeSet<String>,
    signal_types: BTreeSet<String>,
    analytic_intents: BTreeSet<String>,
    atlas_tags: BTreeSet<String>,
}

fn session_risk_summaries_for_scan(
    emit_session_risk_summary: bool,
    activities: &[(Source, Event)],
    detections: &[(Source, Event)],
    risk_thresholds: telltale_schema::scoring::RiskThresholds,
) -> Result<Vec<(Source, Event)>, RiskAccountingError> {
    if emit_session_risk_summary {
        summarize_session_risk_events(activities, detections, risk_thresholds)
    } else {
        Ok(Vec::new())
    }
}

fn takes_part_in_summary(event: &Event) -> bool {
    matches!(event.event_type.as_str(), "activity" | "detection") && event.session_id != "scanner"
}

fn summarize_session_risk_events(
    activities: &[(Source, Event)],
    detections: &[(Source, Event)],
    risk_thresholds: telltale_schema::scoring::RiskThresholds,
) -> Result<Vec<(Source, Event)>, RiskAccountingError> {
    let mut summaries: BTreeMap<(&str, &str, &str), SessionRiskSummaryAccumulator<'_>> =
        BTreeMap::new();

    for (source, event) in activities.iter().chain(detections.iter()) {
        if !takes_part_in_summary(event) {
            continue;
        }
        let contribution_score =
            telltale_schema::scoring::checked_risk_sum(&event.risk_contributions)?;
        if !event.risk_contributions.is_empty() && event.risk_score != contribution_score {
            return Err(RiskAccountingError::ScoreMismatch {
                declared: event.risk_score,
                computed: contribution_score,
            });
        }
        let key = (
            event.client.as_str(),
            source.source_id.as_str(),
            event.session_id.as_str(),
        );
        let summary = summaries
            .entry(key)
            .or_insert_with(|| SessionRiskSummaryAccumulator {
                source,
                first_event: event,
                contributions: BTreeMap::new(),
                event_time: None,
                event_counts: BTreeMap::new(),
                tool_call_count: None,
                detection_count: 0,
                rule_ids: BTreeSet::new(),
                categories: BTreeSet::new(),
                detection_classes: BTreeSet::new(),
                signal_types: BTreeSet::new(),
                analytic_intents: BTreeSet::new(),
                atlas_tags: BTreeSet::new(),
            });

        for contribution in &event.risk_contributions {
            let key = (
                contribution.contribution_type(),
                contribution.id().to_string(),
            );
            if let Some(existing) = summary.contributions.get(&key) {
                if existing != contribution {
                    return Err(RiskAccountingError::ConflictingContribution(
                        contribution.id().to_string(),
                    ));
                }
            } else {
                summary.contributions.insert(key, contribution.clone());
            }
        }
        if summary
            .event_time
            .as_deref()
            .is_none_or(|current| event.timestamp.as_str() > current)
        {
            summary.event_time = Some(event.timestamp.clone());
        }
        *summary
            .event_counts
            .entry(event.event_type.clone())
            .or_insert(0) += 1;
        if event.event_type == "activity" && summary.tool_call_count.is_none() {
            summary.tool_call_count = extract_tool_call_count_from_evidence(&event.evidence);
        }
        if event.event_type == "detection" {
            summary.detection_count += 1;
            extend_set(&mut summary.rule_ids, &event.rule_ids);
            extend_set(&mut summary.categories, &event.categories);
            extend_set(&mut summary.detection_classes, &event.detection_classes);
            extend_set(&mut summary.signal_types, &event.signal_types);
            extend_set(&mut summary.analytic_intents, &event.analytic_intents);
            extend_set(&mut summary.atlas_tags, &event.atlas_tags);
        }
    }

    summaries
        .into_values()
        .map(|summary| {
            let source = summary.source.clone();
            let tags = session_risk_summary_tags(&summary);
            let evidence = session_risk_summary_evidence(&summary);
            let risk_contributions = canonicalize_contributions(
                summary.contributions.into_values().collect::<Vec<_>>(),
            )?;
            let event = session_risk_summary_event(SessionRiskSummaryEventInput {
                risk_thresholds,
                client: summary.first_event.client.clone(),
                agent: summary.first_event.agent.clone(),
                model: summary.first_event.model.clone(),
                provider: summary.first_event.provider.clone(),
                session_id: summary.first_event.session_id.clone(),
                source_path_hash: summary.first_event.source_path_hash.clone(),
                rule_ids: summary.rule_ids.into_iter().collect(),
                categories: summary.categories.into_iter().collect(),
                detection_classes: summary.detection_classes.into_iter().collect(),
                signal_types: summary.signal_types.into_iter().collect(),
                analytic_intents: summary.analytic_intents.into_iter().collect(),
                atlas_tags: summary.atlas_tags.into_iter().collect(),
                tags,
                evidence,
                risk_contributions,
                event_time: summary.event_time,
            })?;
            Ok((source, event))
        })
        .collect()
}

fn extend_set(target: &mut BTreeSet<String>, values: &[String]) {
    target.extend(values.iter().cloned());
}

fn extract_tool_call_count_from_evidence(evidence: &[Evidence]) -> Option<u64> {
    let record_counts = evidence
        .iter()
        .find(|item| item.field == "record_counts")?
        .redacted_value
        .as_str();
    let counts = serde_json::from_str::<serde_json::Value>(record_counts).ok()?;
    counts.get("tool_call").and_then(|value| value.as_u64())
}

fn session_risk_summary_tags(summary: &SessionRiskSummaryAccumulator<'_>) -> Vec<String> {
    let mut tags = vec!["risk_summary".to_string(), "session".to_string()];
    if summary.detection_count > 0 {
        tags.push("risky_action".to_string());
    }
    if summary.event_counts.contains_key("activity") {
        tags.push("activity".to_string());
    }
    tags.sort();
    tags.dedup();
    tags
}

fn session_risk_summary_evidence(summary: &SessionRiskSummaryAccumulator<'_>) -> Vec<Evidence> {
    let mut evidence = Vec::new();
    let event_counts = serde_json::to_string(&summary.event_counts).unwrap_or_default();
    evidence.push(Evidence {
        field: "event_counts".to_string(),
        redacted_value: event_counts.clone(),
        hash: Some(evidence_hash(&event_counts)),
        rule_id: None,
    });
    evidence.push(Evidence {
        field: "risky_action_count".to_string(),
        redacted_value: summary.detection_count.to_string(),
        hash: None,
        rule_id: None,
    });
    if let Some(count) = summary.tool_call_count {
        evidence.push(Evidence {
            field: "tool_call_count".to_string(),
            redacted_value: count.to_string(),
            hash: None,
            rule_id: None,
        });
    }
    evidence
}

/// What the next scan would load, as `status` finds it.
pub(crate) enum ConfigurationCheck {
    Loads {
        rule_count: usize,
        notices: Vec<serde_json::Value>,
    },
    /// Why every scan fails until it is fixed, sanitized.
    Fails(String),
}

impl ConfigurationCheck {
    fn attention_reason(&self) -> Option<&'static str> {
        match self {
            Self::Fails(_) => Some("configuration_invalid"),
            Self::Loads { notices, .. } => has_no_active_rules(notices).then_some(NO_ACTIVE_RULES),
        }
    }

    fn json(&self) -> serde_json::Value {
        match self {
            Self::Fails(error) => serde_json::json!({"status": "invalid", "error": error}),
            Self::Loads {
                rule_count,
                notices,
            } => serde_json::json!({
                "status": "ok",
                "rule_count": rule_count,
                "notices": notices,
            }),
        }
    }
}

const NO_ACTIVE_RULES: &str = telltale_rules::RuleLoadNotice::NO_ACTIVE_RULES;

fn has_no_active_rules(notices: &[serde_json::Value]) -> bool {
    notices
        .iter()
        .any(|notice| notice["kind"] == NO_ACTIVE_RULES)
}

/// `home` is the user's home for the user path profile, which scheduled scans name
/// with `--root`.
pub(crate) fn run_status(
    log_path: &Path,
    state_path: &Path,
    durable_health: serde_json::Value,
    home: Option<&Path>,
    configuration: ConfigurationCheck,
) -> Result<(), Box<dyn std::error::Error>> {
    let home = fixture_root::HomeStatus::of(home);
    let mut status = match journal_status_json(log_path, state_path, durable_health.clone()) {
        Ok(status) => status,
        Err((reason, _)) if durable_health["mode"] == "durable" => {
            let mut status =
                status_json("unavailable", None, 0, log_path, state_path, durable_health);
            status["detection_count"] = serde_json::Value::Null;
            // The scanner state and the outbox are known without the journal.
            let mut reasons = state_attention_reasons(state_path);
            reasons.extend(delivery_attention_reasons(&status["durable_queue_health"]));
            if !reasons.is_empty() {
                status["attention_required"] = true.into();
                status["attention_reasons"] = reasons.into_iter().collect();
            }
            status["journal_status"] = serde_json::json!({
                "availability": "unavailable",
                "reason": reason,
            });
            status
        }
        Err((_, error)) => {
            // Without a journal this can be why there is none.
            return Err(match (&configuration, &home) {
                (ConfigurationCheck::Fails(why), _) => {
                    format!("{error}: every scan fails: {why}").into()
                }
                (_, Some(home)) => home.explain(&error.to_string()).into(),
                _ => error,
            });
        }
    };
    let reasons = [
        configuration.attention_reason(),
        home.as_ref().and_then(|home| home.attention_reason()),
    ];
    for reason in reasons.into_iter().flatten() {
        status["attention_required"] = true.into();
        if let Some(reasons) = status["attention_reasons"].as_array_mut() {
            reasons.push(reason.into());
        }
    }
    status["configuration"] = configuration.json();
    // A scan saves its state when it ends, and one that fails does not.
    status["state_saved_time"] = std::fs::metadata(state_path)
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|modified| {
            time::OffsetDateTime::from(modified)
                .format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .into();
    if let Some(home) = home {
        status["fixture_layout"] = home.json();
    }
    println!("{}", serde_json::to_string(&status)?);
    Ok(())
}

/// The attention reasons that the scanner state gives.
fn state_attention_reasons(state_path: &Path) -> BTreeSet<&'static str> {
    let Ok(state) = ScanState::load_snapshot(state_path) else {
        return BTreeSet::new();
    };
    [
        (state.has_unfinished_backlog(), BACKLOG_UNFINISHED),
        (state.has_position_ahead_of(unix_ms_now()), POSITION_AHEAD),
    ]
    .into_iter()
    .filter_map(|(applies, reason)| applies.then_some(reason))
    .collect()
}

/// The attention reasons that the health of the outbox gives, of all its sinks.
fn delivery_attention_reasons(durable_health: &serde_json::Value) -> BTreeSet<&'static str> {
    let sinks = durable_health["sinks"].as_object().into_iter().flatten();
    let given = sinks.filter_map(|(_, sink)| sink["attention_reasons"].as_array());
    let given = given.flatten().collect::<Vec<_>>();
    let reasons = crate::sink::outbox::ATTENTION_REASONS.into_iter();
    reasons
        .filter(|reason| given.iter().any(|given| *given == reason))
        .collect()
}

/// Whether there is an outbox of which nothing is known.
fn durable_health_is_unavailable(durable_health: &serde_json::Value) -> bool {
    durable_health["mode"] == "unavailable"
}

fn journal_status_json(
    log_path: &Path,
    state_path: &Path,
    durable_health: serde_json::Value,
) -> Result<serde_json::Value, (&'static str, Box<dyn std::error::Error>)> {
    if !log_path.exists() {
        return Err(("no_native_health", "no_native_health".into()));
    }
    let mut last = parts::LastScan::default();
    visit_jsonl_records(log_path, |record, _| {
        last.read(record);
        Ok(())
    })
    .map_err(|error| ("journal_read_failed", error))?;
    let Some(health) = &last.health else {
        return Err(("no_native_health", "no_native_health".into()));
    };
    let mut native_alert_reasons = last.alert_reasons();
    let mut status = status_json(
        "ok",
        Some(health),
        last.detection_count(),
        log_path,
        state_path,
        durable_health,
    );
    let scanner_errors = scanner_errors_recorded(health);
    if scanner_errors == Some(true) {
        native_alert_reasons.insert("scanner_errors");
    }
    native_alert_reasons.extend(state_attention_reasons(state_path));
    let delivery = &status["durable_queue_health"];
    native_alert_reasons.extend(delivery_attention_reasons(delivery));
    let is_unknown = scanner_errors.is_none() || durable_health_is_unavailable(delivery);
    status["attention_required"] = if !native_alert_reasons.is_empty() {
        true.into()
    } else if is_unknown {
        serde_json::Value::Null
    } else {
        false.into()
    };
    status["attention_reasons"] = native_alert_reasons.into_iter().collect();
    Ok(status)
}

/// Whether a health record counted any scanner errors, or `None` when the
/// count cannot be read. The schema accepts any non-negative integer, and a
/// count above `u64::MAX` reaches serde as a float, so positivity is checked on
/// whichever representation it has instead of treating it as zero.
fn scanner_errors_recorded(health: &serde_json::Value) -> Option<bool> {
    let count = health.get("scanner_error_count")?;
    count
        .as_u64()
        .map(|count| count > 0)
        .or_else(|| count.as_i64().map(|count| count > 0))
        .or_else(|| count.as_f64().map(|count| count > 0.0))
}

/// The closed status reason for one operational alert. The journal is local
/// input, so an unrecognized alert type is reported generically, never echoed.
fn operational_alert_reason(alert: &serde_json::Value) -> &'static str {
    let alert_type = alert
        .get("evidence")
        .and_then(serde_json::Value::as_array)
        .and_then(|evidence| {
            evidence.iter().find(|item| {
                item.get("field").and_then(serde_json::Value::as_str) == Some("alert_type")
            })
        })
        .and_then(|item| item.get("redacted_value"))
        .and_then(serde_json::Value::as_str);
    match alert_type {
        Some("scanner_error_threshold_exceeded") => "scanner_error_threshold_exceeded",
        Some("scan_duration_threshold_exceeded") => "scan_duration_threshold_exceeded",
        Some("source_parse_outage") => "source_parse_outage",
        Some("unsupported_harness_format") => "unsupported_harness_format",
        Some("sink_delivery_failure") => "sink_delivery_failure",
        _ => "operational_alert",
    }
}

fn event_record_has_type(record: &JsonlEventRecord, expected: &str) -> bool {
    record
        .value
        .get("event_type")
        .and_then(|value| value.as_str())
        == Some(expected)
}

struct ScanSummaryInput<'a> {
    health_event: &'a Event,
    emitted_count: u64,
    activity_count: usize,
    detection_count: usize,
    session_risk_summary_count: usize,
    suppressed_count: u64,
    rule_count: usize,
    rule_notices: &'a [serde_json::Value],
    active_policy_name: Option<&'a str>,
    dry_run: bool,
    log_path: &'a Path,
    delivery_posture: crate::sink::DeliveryPosture,
    sink_failures: &'a [SinkFailure],
    source_processing: &'a SourceProcessingAccounting,
    detection_flow: &'a DetectionFlowAccounting,
    source_discovery: &'a SourceDiscoveryAccounting,
    diagnostic_warnings: &'a [serde_json::Value],
    targeted: bool,
    runtime: &'a serde_json::Value,
    effective_configuration: &'a serde_json::Value,
    durable_health: serde_json::Value,
}

/// What a scan read of one source.
struct ReadSource {
    /// Its canonical path.
    path: PathBuf,
    /// The scanner errors it gave.
    errors: u64,
    /// Whether another read can give more though it stays as it is: it failed,
    /// has more than one scan reads, or its format is reported while it is there.
    again: bool,
    /// Whether it failed by something else than what it holds, such as a lock of
    /// another program, so that it may be readable later as it is.
    unreadable: bool,
}

/// What a scan's findings follow from beside the sources.
struct ScanBasis {
    rules: std::sync::Arc<telltale_detect::v2::RuleV1CompatibilityPlan>,
    allowlist: String,
}

impl ScanBasis {
    fn new(
        rules: &std::sync::Arc<telltale_detect::v2::RuleV1CompatibilityPlan>,
        allowlist: &crate::allowlist::Allowlist,
    ) -> Self {
        Self {
            rules: rules.clone(),
            allowlist: format!("{allowlist:?}"),
        }
    }

    /// As a scan that began now would have it.
    fn now(execution: ScanExecutionConfig<'_>) -> Result<Self, Box<dyn std::error::Error>> {
        let rules = execution.rules.resolve()?.rule_set;
        let rules = cached_rule_plan(&rules.compatibility_export(), execution.session_scoring)?;
        Ok(Self::new(
            &rules,
            &load_allowlist(execution.allowlist_path)?,
        ))
    }

    /// Equal rules have the same plan; see [`cached_rule_plan`].
    fn is(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.rules, &other.rules) && self.allowlist == other.allowlist
    }
}

fn canonical_path(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_owned())
}

struct ScanRunResult {
    reads: Vec<ReadSource>,
    basis: ScanBasis,
    /// Whether what earlier scans held back is news again, so that all that was
    /// not read has to be.
    held_back_is_new: bool,
    full_scan_discovery: Option<(Vec<Source>, SourceDiscoveryAccounting)>,
    source_failures: Vec<String>,
    /// This scan's time when it emitted health, else the recorded heartbeat
    /// time (none while the heartbeat is off). Watch schedules from it.
    last_health_unix_ms: Option<u64>,
}

struct DetectionFlowAccounting {
    effective_detection_candidate_count: usize,
    matched_rule_id_count: usize,
    allowlist_marked_detection_count: usize,
    state_deduplicated_detection_count: usize,
    emitted_detection_count: usize,
    policy_match_accounting: PolicyMatchAccountingState,
}

enum PolicyMatchAccountingState {
    NotApplicable,
    Available(PolicyMatchAccounting),
    Unavailable,
}

/// Compiles the bundled process-chain pack once for a `scan` or `watch`
/// process, or returns `None` without reading it when the operator turned
/// `detections.process_chain` off. A pack that fails to compile stops startup
/// and is reported as the closed code `process_chain_pack_invalid`; the pack's
/// own error is withheld. It is never mistaken for a disabled pack.
pub(super) fn load_process_chain_pack(
    enabled: bool,
) -> Result<Option<CompiledProcessChainRules>, &'static str> {
    if !enabled {
        return Ok(None);
    }
    #[cfg(not(test))]
    let pack = telltale_rules::process_chain::bundled_process_chain_yaml();
    #[cfg(test)]
    let pack = {
        PROCESS_CHAIN_PACK_LOADS.with(|loads| loads.set(loads.get() + 1));
        PROCESS_CHAIN_PACK_OVERRIDE
            .with(|pack| pack.get())
            .unwrap_or_else(telltale_rules::process_chain::bundled_process_chain_yaml)
    };
    telltale_rules::process_chain::load_process_chain_rules(pack)
        .map(Some)
        .map_err(|_| "process_chain_pack_invalid")
}

#[cfg(test)]
thread_local! {
    /// The pack text [`load_process_chain_pack`] compiles in unit tests on
    /// this thread instead of the embedded pack, which the shipped binary
    /// always uses.
    pub(super) static PROCESS_CHAIN_PACK_OVERRIDE: std::cell::Cell<Option<&'static str>> =
        const { std::cell::Cell::new(None) };
    /// How often [`load_process_chain_pack`] read a pack on this thread.
    pub(super) static PROCESS_CHAIN_PACK_LOADS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

fn detection_flow_accounting(detections: &[(Source, Event)]) -> DetectionFlowAccounting {
    let mut accounting = DetectionFlowAccounting {
        effective_detection_candidate_count: 0,
        matched_rule_id_count: 0,
        allowlist_marked_detection_count: 0,
        state_deduplicated_detection_count: 0,
        emitted_detection_count: 0,
        policy_match_accounting: PolicyMatchAccountingState::NotApplicable,
    };
    for (_, event) in detections {
        if event.event_type == "detection" {
            accounting.effective_detection_candidate_count += 1;
            accounting.matched_rule_id_count += event.rule_ids.len();
        }
    }
    accounting
}

fn checked_add_policy_match_accounting(
    total: &mut PolicyMatchAccounting,
    accounting: PolicyMatchAccounting,
) -> Option<()> {
    total.pre_policy_detection_candidate_count = total
        .pre_policy_detection_candidate_count
        .checked_add(accounting.pre_policy_detection_candidate_count)?;
    total.fully_filtered_detection_candidate_count = total
        .fully_filtered_detection_candidate_count
        .checked_add(accounting.fully_filtered_detection_candidate_count)?;
    total.filtered_rule_id_count = total
        .filtered_rule_id_count
        .checked_add(accounting.filtered_rule_id_count)?;
    Some(())
}

fn compute_policy_match_accounting(
    policy_active: bool,
    pre_policy_available: bool,
    results: &[canonical::CanonicalProcessingResult],
) -> PolicyMatchAccountingState {
    if !policy_active {
        return PolicyMatchAccountingState::NotApplicable;
    }
    if !pre_policy_available {
        return PolicyMatchAccountingState::Unavailable;
    }

    let mut total = PolicyMatchAccounting {
        pre_policy_detection_candidate_count: 0,
        fully_filtered_detection_candidate_count: 0,
        filtered_rule_id_count: 0,
    };
    for result in results
        .iter()
        .filter(|result| result.unsupported_format.is_none())
    {
        let Some(Ok(accounting)) = result.policy_accounting else {
            return PolicyMatchAccountingState::Unavailable;
        };
        if checked_add_policy_match_accounting(&mut total, accounting).is_none() {
            return PolicyMatchAccountingState::Unavailable;
        }
    }
    PolicyMatchAccountingState::Available(total)
}

impl SourceProcessingAccounting {
    /// Sources deferred before acquisition were selected but not processed.
    fn record_admission(&mut self, admission: admission::AdmissionAccounting) {
        self.selected_source_count += admission.deferred_source_count;
        self.admission = admission;
    }

    /// Selected sources that were neither deferred nor skipped as a retired
    /// format, and so were processed.
    fn admitted_source_count(&self) -> usize {
        self.selected_source_count
            - self.admission.deferred_source_count
            - self.unsupported_format_source_count
    }

    fn selected_source_coverage(&self) -> &'static str {
        if self.selected_source_count == 0
            && self.waiting_large_source_count == 0
            && !self.large_source_incomplete
        {
            "no_sources"
        } else if self.admission.deferred_source_count > 0
            || self.unsupported_format_source_count > 0
            || self.parse_error_source_count > 0
            || self.quarantined_unit_count > 0
            || self.bounded_value_unit_count > 0
            || self.incomplete_window_source_count > 0
            || self.visibility_limited_source_count > 0
            || self.accounting_partial_source_count > 0
            || self.waiting_large_source_count > 0
            || self.large_source_incomplete
        {
            "partial"
        } else {
            "complete"
        }
    }

    fn json(&self) -> serde_json::Value {
        let failures: Vec<_> = self
            .failures
            .iter()
            .map(|(category, count)| {
                serde_json::json!({
                    "stage": category.stage,
                    "acquisition_code": category.acquisition_code,
                    "processing_code": category.processing_code,
                    "bound_category": category.bound_category,
                    "bound_dimension": category.bound_dimension,
                    "source_count": count,
                })
            })
            .collect();
        let mut json = serde_json::json!({
            "selected_source_count": self.selected_source_count,
            "parse_success_source_count": self.parse_success_source_count,
            "empty_source_count": self.empty_source_count,
            "parse_error_source_count": self.parse_error_source_count,
            "parsed_record_count": self.parsed_record_count,
            "record_kind_counts": self.record_kind_counts,
            "evaluation_complete_source_count": self.evaluation_complete_source_count,
            "visibility_limited_source_count": self.visibility_limited_source_count,
            "accounting_complete_source_count": self.accounting_complete_source_count,
            "accounting_partial_source_count": self.accounting_partial_source_count,
            "selected_source_coverage": self.selected_source_coverage(),
            "failures": failures,
            "incomplete_window_source_count": self.incomplete_window_source_count,
            "evaluated_window_count": self.evaluated_window_count,
            "quarantined_unit_count": self.quarantined_unit_count,
            "quarantined_units": self.quarantined_units,
            "bounded_value_unit_count": self.bounded_value_unit_count,
            "bounded_value_units": self.bounded_value_units,
            "evidence_match_omitted_count": self.evidence_match_omitted_count,
            "process_event_omitted_count": self.process_event_omitted_count,
            "unclassified_tool_calls": self.unclassified_tool_calls,
            "tool_operand_drift": self.tool_operand_drift,
            "skipped_activity_facts": self.skipped_activity_facts,
            "unsupported_formats": self.unsupported_formats.json(),
        });
        if let Some(admission) = self.admission.json() {
            json["admission"] = admission;
        }
        if self.waiting_large_source_count > 0 {
            json["waiting_large_source_count"] = self.waiting_large_source_count.into();
        }
        if self.unchanged_source_count > 0 {
            json["unchanged_source_count"] = self.unchanged_source_count.into();
        }
        json
    }
}

impl DetectionFlowAccounting {
    fn json(&self) -> serde_json::Value {
        let (status, accounting) = match &self.policy_match_accounting {
            PolicyMatchAccountingState::NotApplicable => ("not_applicable", None),
            PolicyMatchAccountingState::Available(accounting) => ("available", Some(accounting)),
            PolicyMatchAccountingState::Unavailable => ("unavailable", None),
        };
        serde_json::json!({
            "effective_detection_candidate_count": self.effective_detection_candidate_count,
            "matched_rule_id_count": self.matched_rule_id_count,
            "allowlist_marked_detection_count": self.allowlist_marked_detection_count,
            "state_deduplicated_detection_count": self.state_deduplicated_detection_count,
            "emitted_detection_count": self.emitted_detection_count,
            "policy_match_accounting": {
                "status": status,
                "pre_policy_detection_candidate_count": accounting.map(|value| value.pre_policy_detection_candidate_count),
                "fully_filtered_detection_candidate_count": accounting.map(|value| value.fully_filtered_detection_candidate_count),
                "filtered_rule_id_count": accounting.map(|value| value.filtered_rule_id_count),
            },
        })
    }
}

/// Summary warning and status reason: a source's backlog was cut before its
/// newest activity.
const BACKLOG_UNFINISHED: &str = "source_backlog_unfinished";
/// Diagnostic code of a store whose saved position is ahead of the scan clock.
const POSITION_AHEAD: &str = "source_position_ahead_of_clock";

fn diagnostic_warnings(
    source_discovery: &SourceDiscoveryAccounting,
    source_processing: &SourceProcessingAccounting,
    detection_flow: &DetectionFlowAccounting,
    rule_count: usize,
) -> Vec<serde_json::Value> {
    let mut warnings = Vec::new();
    if source_discovery
        .project_configuration
        .document_failure_count
        > 0
    {
        warnings.push(diagnostic_warning(
            "project_config_load_failed",
            "observed_failure",
            "project_configuration",
        ));
    }
    if source_discovery.best_effort_fallback_used {
        warnings.push(diagnostic_warning(
            "source_discovery_degraded",
            "observed_failure",
            "source_discovery",
        ));
    }
    // One that failed after a part of it was evaluated is no parse error source.
    if source_processing.parse_error_source_count > 0 || !source_processing.failures.is_empty() {
        warnings.push(diagnostic_warning(
            "source_parse_error_observed",
            "observed_failure",
            "source_processing",
        ));
    }
    if source_processing.damage_observed {
        warnings.push(diagnostic_warning(
            "damaged_records_observed",
            "observed_failure",
            "source_processing",
        ));
    }
    if source_processing.mostly_unread {
        warnings.push(diagnostic_warning(
            "source_mostly_unread",
            "observed_failure",
            "source_processing",
        ));
    }
    if source_processing.large_source_incomplete {
        warnings.push(diagnostic_warning(
            "large_source_incomplete",
            "observed_failure",
            "source_processing",
        ));
    }
    if source_processing.evaluation_capacity_exceeded {
        warnings.push(diagnostic_warning(
            "evaluation_capacity_exceeded",
            "observed_failure",
            "source_processing",
        ));
    }
    if source_processing.activity_omitted {
        warnings.push(diagnostic_warning(
            "source_activity_omitted",
            "observed_failure",
            "source_processing",
        ));
    }
    if source_processing.admission.deferred_source_count > 0 {
        warnings.push(diagnostic_warning(
            "source_admission_deferred",
            "coverage_limitation",
            "source_processing",
        ));
    }
    if source_processing.unsupported_formats.count() > 0 {
        warnings.push(diagnostic_warning(
            "unsupported_harness_format",
            "coverage_limitation",
            "source_processing",
        ));
    }
    if source_processing.position_ahead_source_count > 0 {
        warnings.push(diagnostic_warning(
            POSITION_AHEAD,
            "coverage_limitation",
            "source_processing",
        ));
    }
    if source_processing.unfinished_backlog_source_count > 0 {
        warnings.push(diagnostic_warning(
            BACKLOG_UNFINISHED,
            "coverage_limitation",
            "source_processing",
        ));
    }
    if source_processing.selected_source_coverage() == "partial" {
        warnings.push(diagnostic_warning(
            "source_coverage_partial",
            "coverage_limitation",
            "source_processing",
        ));
    }

    // A deferred source produced no records by policy, not by surprise.
    let admitted = source_processing.admitted_source_count();
    let records = source_processing.parsed_record_count;
    if source_processing.selected_source_coverage() == "no_sources" {
        warnings.push(diagnostic_warning(
            "no_sources_selected",
            "suspicious_zero",
            "source_selection",
        ));
    }
    if admitted > 0 && records == 0 {
        warnings.push(diagnostic_warning(
            "selected_sources_produced_no_records",
            "suspicious_zero",
            "source_processing",
        ));
    }
    if admitted > 0 && source_processing.parse_success_source_count == 0 {
        warnings.push(diagnostic_warning(
            "all_selected_sources_parse_failed_or_empty",
            "suspicious_zero",
            "source_processing",
        ));
    }
    let tool_call_count = source_processing
        .record_kind_counts
        .get("tool_call")
        .copied()
        .unwrap_or_default();
    let tool_result_count = source_processing
        .record_kind_counts
        .get("tool_result")
        .copied()
        .unwrap_or_default();
    if records > 0 && tool_call_count == 0 && tool_result_count == 0 {
        warnings.push(diagnostic_warning(
            "no_tool_records_observed",
            "suspicious_zero",
            "source_processing",
        ));
    }
    if records > 0 && rule_count > 0 && detection_flow.effective_detection_candidate_count == 0 {
        warnings.push(diagnostic_warning(
            "no_effective_detection_candidates",
            "suspicious_zero",
            "detection_flow",
        ));
    }
    warnings
}

fn diagnostic_warning(
    code: &'static str,
    classification: &'static str,
    basis: &'static str,
) -> serde_json::Value {
    serde_json::json!({
        "code": code,
        "classification": classification,
        "basis": basis,
    })
}

/// Whether an event waits for a sink there is, or is blocked.
fn events_wait(durable_health: &serde_json::Value) -> bool {
    let mut sinks = durable_health["sinks"].as_object().into_iter().flatten();
    sinks.any(|(_, sink)| {
        sink["pending_depth"]
            .as_u64()
            .is_some_and(|depth| depth > 0)
    })
}

fn scan_summary_json(summary: ScanSummaryInput<'_>) -> serde_json::Value {
    let delivery_status = if summary.dry_run {
        "not_attempted"
    } else if summary.delivery_posture == crate::sink::DeliveryPosture::NoEnabledSinks {
        "not_delivered"
    } else if !summary.sink_failures.is_empty() {
        "failed"
    } else if durable_health_is_unavailable(&summary.durable_health) {
        "unknown"
    } else if events_wait(&summary.durable_health) {
        "pending"
    } else {
        "delivered"
    };
    let sink_failures: Vec<serde_json::Value> = summary
        .sink_failures
        .iter()
        .map(|failure| {
            let mut value = serde_json::json!({
                "name": terminal_identifier("sink", &failure.name),
                "type": failure.kind,
                "class": failure.class.as_str(),
                "attempts": failure.attempts,
                "error": PrivacySanitizer::sanitize(SanitizationContext::Diagnostic, &failure.error),
            });
            if let Some(undelivered) = failure.undelivered {
                value["event_count"] = undelivered.of.into();
                value["refused_count"] = undelivered.refused.into();
                value["uncertain_count"] = undelivered.uncertain.into();
                value["not_sent_count"] = undelivered.not_sent.into();
            }
            value
        })
        .collect();
    let built_in_persistent_replay = summary
        .durable_health
        .get("mode")
        .and_then(serde_json::Value::as_str)
        == Some("durable");
    serde_json::json!({
        "client": summary.health_event.client,
        "event_type": summary.health_event.event_type,
        "activity_count": summary.activity_count,
        "detection_count": summary.detection_count,
        "session_risk_summary_count": summary.session_risk_summary_count,
        "suppressed_count": summary.suppressed_count,
        "emitted_count": summary.emitted_count,
        "rule_count": summary.rule_count,
        "rule_notices": summary.rule_notices,
        "policy": summary.active_policy_name.map(|value| opaque_identifier("policy", value)),
        "log_path": if summary.dry_run {
            None
        } else {
            Some(PrivacySanitizer::sanitize(
                SanitizationContext::Path,
                &summary.log_path.to_string_lossy(),
            ))
        },
        "delivery": {
            "posture": summary.delivery_posture.as_str(),
            "status": delivery_status,
            "durable_first_write": summary.delivery_posture.has_durable_first_write(),
            "built_in_persistent_replay": built_in_persistent_replay,
            "durable_health": summary.durable_health,
        },
        "source_counts": summary.health_event.source_counts.clone().unwrap_or_default(),
        "sink_failures": sink_failures,
        "source_discovery": summary.source_discovery.json(
            if summary.targeted {
                "watch_source_index_snapshot"
            } else {
                "current_full_scan"
            },
            !summary.targeted,
        ),
        "source_processing": summary.source_processing.json(),
        "detection_flow": summary.detection_flow.json(),
        "diagnostic_warnings": summary.diagnostic_warnings,
        "runtime": summary.runtime,
        "effective_configuration": summary.effective_configuration,
    })
}

fn status_json(
    status: &str,
    health: Option<&serde_json::Value>,
    detection_count: usize,
    log_path: &Path,
    state_path: &Path,
    durable_health: serde_json::Value,
) -> serde_json::Value {
    let mut health_fields = health
        .map(|health| {
            let mut terminal = health.clone();
            sanitize_serialized_event(&mut terminal);
            terminal
        })
        .and_then(|value| match value {
            serde_json::Value::Object(fields) => Some(fields),
            _ => None,
        })
        .unwrap_or_default();
    serde_json::json!({
        "status": status,
        "last_scan_time": health_fields.remove("timestamp"),
        "log_path": PrivacySanitizer::sanitize(SanitizationContext::Path, &log_path.to_string_lossy()),
        "state_path": PrivacySanitizer::sanitize(SanitizationContext::Path, &state_path.to_string_lossy()),
        "health_component": health_fields.remove("component"),
        "health_check_name": health_fields.remove("check_name"),
        "health_check_status": health_fields.remove("status"),
        "active_policy_name": health_fields.remove("active_policy_name"),
        "rule_count": health_fields.remove("rule_count"),
        "detection_count": detection_count,
        "threshold_config": health_fields.remove("threshold_config"),
        "source_counts": health_fields.remove("source_counts").unwrap_or_else(|| serde_json::json!({})),
        "emitted_count": health_fields.remove("emitted_count"),
        "suppressed_count": health_fields.remove("suppressed_count"),
        "scanner_error_count": health_fields.remove("scanner_error_count"),
        "durable_queue_health": durable_health,
        // Only native health can be assessed; anything else is unknown.
        "attention_required": serde_json::Value::Null,
        "attention_reasons": [],
    })
}

#[cfg(test)]
mod tests;
