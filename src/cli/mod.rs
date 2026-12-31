//! Command-line surface: argument parsing, subcommand dispatch, and resolution
//! of flags, environment and local configuration into run settings.
//!
//! Scan/watch and status live in `scan`. Rule commands resolve `RuleInputs`
//! here and share fixture evaluation in `coverage`. See `config` and `settings`
//! at the crate root for file discovery and typed settings.

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use crate::paths::{self, PathProfile};
use crate::rules::{CommunityRules, RuleInputs, RuleLoadMode, RuleResolutionDiagnostics};
use crate::sink::config as sink_config;
use clap::{
    Args as ClapArgs, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum, ValueHint,
};
use sha2::Digest;
use telltale_schema::clients::{ClientId, SourceKind};
use telltale_schema::event::{
    PrivacySanitizer, SanitizationContext, opaque_identifier, path_hash, terminal_identifier,
    terminal_rule_identifier, terminal_session_id,
};
use telltale_schema::source::Source;
use telltale_sources::clients::{ClientDef, experimental_clients, supported_clients};

mod commands;
mod coverage;
mod cursor;
mod discover;
mod export;
pub(crate) mod historical;
#[cfg(feature = "hooks")]
mod hooks;
mod investigate;
mod scan;

#[derive(Parser)]
#[command(
    name = "telltale",
    about = "Telltale detection layer for AI coding agent sessions",
    version = concat!(env!("CARGO_PKG_VERSION"), " (", env!("TELLTALE_GIT_HASH"), ")")
)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Inspect AI-tool data-location metadata without reading sessions or token counts.
    Discover(discover::DiscoverArgs),

    /// Read-only forensic transcript inspection over a supported session store.
    Investigate(investigate::InvestigateArgs),

    /// Discover supported local session sources.
    Scan(ScanCommandArgs),

    /// Watch local session stores and scan when files change.
    ///
    /// Watch prints one "telltale watch: ready" line to stderr once changes
    /// will be seen, then one scan summary per scan on stdout. Settings and
    /// discovered config files are read at startup; restart watch to apply
    /// changes.
    Watch(WatchCommandArgs),

    /// Inspect and validate Telltale detection rules.
    Rules {
        #[command(subcommand)]
        command: RulesCommand,
    },

    /// Validate local Telltale configuration.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },

    /// Print the command catalog (telltale.command_catalog.v1 JSON).
    Commands,

    /// Inspect or explicitly discard one stored OpenCode ingestion cursor.
    Cursor {
        #[command(subcommand)]
        command: cursor::CursorCommand,
    },

    /// Pre-execution hooks for agent harnesses: `telltale hooks help` lists
    /// them.
    #[cfg(feature = "hooks")]
    #[command(disable_help_flag = true)]
    Hooks {
        /// A hooks subcommand and its arguments, handled by `telltale hooks`.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, num_args = 0..)]
        args: Vec<String>,
    },

    /// Manage durable delivery state.
    Delivery {
        #[command(subcommand)]
        command: DeliveryCommand,
    },

    /// Show scanner status from the most recent health event.
    Status {
        /// Default path profile used when --log-path or --state-path is not set.
        #[arg(long, value_enum, default_value = "user")]
        path_profile: CliPathProfile,

        /// Append-only JSONL event path. Defaults to TELLTALE_LOG_PATH or the selected path profile.
        #[arg(long, value_hint = ValueHint::FilePath)]
        log_path: Option<PathBuf>,

        /// JSON state path for duplicate suppression. Defaults to TELLTALE_STATE_PATH or the selected path profile.
        #[arg(long, value_hint = ValueHint::FilePath)]
        state_path: Option<PathBuf>,

        /// Optional SQLite outbox path for payload-independent durable queue health.
        #[arg(long, value_hint = ValueHint::FilePath)]
        outbox_path: Option<PathBuf>,

        /// The config roots a scan is given, if not the default ones: status
        /// checks what the next scan would load.
        #[command(flatten)]
        local_config: LocalConfigCliArgs,
    },

    /// Export filtered events from a Telltale JSONL log.
    Export {
        /// Default path profile used when --log-path is not set.
        #[arg(long, value_enum, default_value = "user")]
        path_profile: CliPathProfile,

        /// Append-only JSONL event path. Defaults to TELLTALE_LOG_PATH or the selected path profile.
        #[arg(long, value_hint = ValueHint::FilePath)]
        log_path: Option<PathBuf>,

        /// Include only events with this severity. Repeat for multiple severities.
        #[arg(long = "severity")]
        severities: Vec<String>,

        /// Include only events for this client. Repeat for multiple clients.
        #[arg(long = "client")]
        clients: Vec<String>,

        /// Include only events for this session id. Repeat for multiple sessions.
        /// Accepts the session's raw id or the id events report (an exact `[session:<sha256>]` marker).
        /// A logged session id that is an exact marker is read as a reported id.
        #[arg(long = "session-id")]
        session_ids: Vec<String>,

        /// Include only detections containing this rule id. Repeat for multiple rules.
        #[arg(long = "rule-id")]
        rule_ids: Vec<String>,

        /// Include only events at or after this RFC3339 timestamp.
        #[arg(long)]
        since: Option<String>,

        /// Include only events at or before this RFC3339 timestamp.
        #[arg(long)]
        until: Option<String>,

        /// Output format.
        #[arg(long, value_enum, default_value_t = ExportFormat::Jsonl)]
        format: ExportFormat,

        /// Emit cross-session correlation events derived from filtered detections.
        #[arg(long)]
        correlate: bool,

        /// Produce a redacted session timeline from the filtered events.
        /// Requires --session-id to select a single session; add --client when a session id is ambiguous across clients.
        /// Outputs a structured timeline with detection anchors and historical triage context.
        #[arg(long)]
        timeline: bool,
    },
}

#[derive(ClapArgs)]
struct ScanCommandArgs {
    #[command(flatten)]
    execution: ScanExecutionArgs,

    /// Run one batch scan and exit.
    #[arg(long)]
    once: bool,

    /// Seconds to wait between periodic scans. Without --iterations, scan runs until stopped.
    #[arg(long)]
    interval_seconds: Option<u64>,

    /// Cap periodic scans after this many iterations (at least 1).
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
    iterations: Option<u32>,

    /// Exit with status 3 when a source failed: a parse error, a damaged
    /// record of any client, degraded discovery such as a missing --root, or a
    /// failed project config. Every source is read, also those unchanged since
    /// the last scan. The scan first completes as usual, so it persists
    /// only what it would have anyway: --dry-run writes nothing, and --history
    /// writes events but never scan state. Without this flag, exit 0 means the
    /// scan completed; check diagnostic_warnings for failures.
    #[arg(long, requires = "once")]
    fail_on_source_errors: bool,

    /// Optional Splunk HEC collector URL. Requires --splunk-hec-token.
    #[arg(long)]
    splunk_hec_endpoint: Option<String>,

    /// Optional Splunk HEC token. Requires --splunk-hec-endpoint.
    #[arg(long)]
    splunk_hec_token: Option<String>,

    /// Skip duplicate suppression for a one-time retroactive backfill.
    /// All events are emitted regardless of state file contents.
    #[arg(long)]
    backfill: bool,

    /// Reparse all discovered sources, also those unchanged since the last scan, to
    /// rebuild precise baseline/source-observation state.
    /// Drops the baseline contributions of the selected clients' source identities that are
    /// no longer supported. Detection duplicate suppression still uses existing state.
    #[arg(long)]
    rebuild_baselines: bool,

    /// Deterministically cap discovered sources after client filtering.
    #[arg(long, value_parser = parse_nonzero_usize)]
    max_sources: Option<usize>,

    /// Forensic pass over each session store's whole history. OpenCode v2
    /// stores are read from their earliest message in overlapping windows,
    /// and detections are deduplicated within this run. Scan state is neither
    /// read nor written. Requires --once and an explicit --log-path.
    #[arg(
        long,
        value_enum,
        requires_all = ["once", "log_path"],
        conflicts_with_all = ["backfill", "rebuild_baselines", "interval_seconds"]
    )]
    history: Option<HistoryScope>,

    /// Write one diagnostics record per scan with these categories, comma
    /// separated or repeated. Turns them on; diagnostics.* in settings.d and
    /// TELLTALE_DIAGNOSTICS_* can also turn them off. Records go to a file of
    /// their own, never to the event log.
    #[arg(long = "diagnostics", value_enum, value_delimiter = ',')]
    diagnostics: Vec<DiagnosticsCategory>,

    /// Diagnostics file. Overrides diagnostics.path (settings.d,
    /// TELLTALE_DIAGNOSTICS_PATH; default
    /// diagnostics/telltale-scan-diagnostics.jsonl beside the state file).
    #[arg(long, value_hint = ValueHint::FilePath)]
    diagnostics_path: Option<PathBuf>,
}

#[derive(Clone, Copy, ValueEnum)]
enum HistoryScope {
    /// Everything the store still holds.
    All,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum DiagnosticsCategory {
    /// Time spent in each scan phase.
    ScanPhases,
    /// Process CPU time and peak memory.
    ProcessResources,
}

fn diagnostics_categories(selected: &[DiagnosticsCategory]) -> crate::diagnostics::Categories {
    crate::diagnostics::Categories {
        scan_phases: selected.contains(&DiagnosticsCategory::ScanPhases),
        process_resources: selected.contains(&DiagnosticsCategory::ProcessResources),
    }
}

#[derive(ClapArgs)]
struct WatchCommandArgs {
    #[command(flatten)]
    execution: ScanExecutionArgs,

    /// Cap watch-triggered scans after this many iterations (at least 1).
    /// The --initial-scan is not counted by --iterations, even when it handles
    /// a due heartbeat. Change-triggered and liveness heartbeat scans count.
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
    iterations: Option<u32>,

    /// Scan every existing session once after the watches are registered.
    /// Without it, watch starts idle until a source changes or an opt-in
    /// liveness heartbeat is due. If no scan has recorded any session in the
    /// scanner state yet, the first change has every existing one scanned.
    #[arg(long)]
    initial_scan: bool,

    /// Milliseconds to wait after a filesystem event before scanning.
    /// Overrides watch.debounce_ms (settings.d; default 500).
    #[arg(long)]
    debounce_ms: Option<u64>,

    /// Minimum milliseconds between watch-triggered scans. Events arriving
    /// sooner are coalesced into the next scan. Overrides
    /// watch.min_scan_interval_ms (settings.d; default 10000).
    #[arg(long)]
    min_scan_interval_ms: Option<u64>,

    /// End as on Ctrl+C when standard input closes. A program that starts
    /// watch and holds its input open then never leaves it running.
    #[arg(long)]
    exit_on_stdin_close: bool,
}

#[derive(ClapArgs)]
struct ScanExecutionArgs {
    /// Root containing supported local session stores. The default "."
    /// resolves the home directory, supported source relocation variables
    /// (such as CODEX_HOME and COPILOT_HOME), XDG_DATA_HOME and OPENCODE_DB.
    /// Any other root is searched as a home directory and ignores those
    /// variables.
    #[arg(long, default_value = ".", value_hint = ValueHint::DirPath)]
    root: PathBuf,

    /// Default path profile used when --log-path or --state-path is not set.
    #[arg(long, value_enum, default_value = "user")]
    path_profile: CliPathProfile,

    /// Append-only JSONL event path. Defaults to TELLTALE_LOG_PATH or the selected path profile.
    #[arg(long, value_hint = ValueHint::FilePath)]
    log_path: Option<PathBuf>,

    /// JSON state path for duplicate suppression. Defaults to TELLTALE_STATE_PATH or the selected path profile.
    #[arg(long, value_hint = ValueHint::FilePath)]
    state_path: Option<PathBuf>,

    /// Print event summaries without writing JSONL.
    #[arg(long)]
    dry_run: bool,

    /// How much of the JSON scan summary to print on stdout. `full` includes
    /// the per-unit lists source_processing.quarantined_units and
    /// bounded_value_units. `counts` omits only those lists and keeps every
    /// count, status and diagnostic warning under the same keys.
    #[arg(long, value_enum, default_value_t = scan::SummaryForm::Full)]
    summary: scan::SummaryForm,

    /// Emit per-session activity summary events in addition to detections.
    /// Same as events.emit_activity: true in settings.d.
    #[arg(long)]
    emit_activity: bool,

    /// Emit per-session risk summary events derived from activity and detection events.
    /// Same as events.emit_session_risk_summary: true in settings.d.
    #[arg(long)]
    emit_session_risk_summary: bool,

    /// Allow scanning fixture/demo roots and writing events to log paths.
    #[arg(long)]
    allow_fixtures: bool,

    #[command(flatten)]
    rules: RuleConfigCliArgs,

    #[command(flatten)]
    allowlist: AllowlistCliArgs,

    /// Opt in to bounded risk-score modifiers for model baseline deviations in activity events.
    /// Has effect only when activity events are emitted. Same as
    /// events.baseline_deviation_scoring: true in settings.d.
    #[arg(long)]
    baseline_deviation_scoring: bool,

    /// Limit discovery to one supported client. Repeat to include multiple clients.
    /// An experimental client also needs --experimental-client.
    #[arg(long = "client", value_parser = parse_client_id)]
    clients: Vec<ClientId>,

    #[command(flatten)]
    experimental: ExperimentalClientArgs,

    /// Project config YAML file listing project roots. Repeat for multiple files.
    #[arg(long = "project-config", value_hint = ValueHint::FilePath)]
    project_config_paths: Vec<PathBuf>,

    /// Maximum size in bytes before the active JSONL file is rotated.
    /// Overrides log_rotation.max_size_bytes (settings.d, TELLTALE_LOG_ROTATE_MAX_SIZE;
    /// default 104857600, 100 MB). 0 disables rotation.
    #[arg(long)]
    log_rotate_max_size: Option<u64>,

    /// Number of rotated files to keep. Overrides log_rotation.keep (settings.d,
    /// TELLTALE_LOG_ROTATE_KEEP; default 5).
    #[arg(long)]
    log_rotate_keep: Option<usize>,

    /// Disable built-in rotation. Use when an external rotator manages the file.
    #[arg(long)]
    log_rotate_disabled: bool,

    /// Seconds between metadata-only installed-agent inventory observations.
    /// Overrides install_inventory.interval_seconds (settings.d,
    /// TELLTALE_INSTALL_INVENTORY_INTERVAL_SECONDS; default 86400). Use 0 to collect every scan.
    #[arg(long)]
    install_inventory_interval_seconds: Option<u64>,

    /// Disable installed-agent inventory observations.
    #[arg(long)]
    install_inventory_disabled: bool,

    /// Emit a liveness health event when a full scan finds that the recorded
    /// enabled-mode health is this many seconds old, or no marker exists. Overrides
    /// events.health_heartbeat_interval_seconds (settings.d,
    /// TELLTALE_HEALTH_HEARTBEAT_INTERVAL_SECONDS; default 0).
    /// 0 turns it off without creating or updating the heartbeat marker.
    #[arg(long)]
    health_heartbeat_interval_seconds: Option<u64>,
}

#[derive(Clone, Debug, Default, ClapArgs)]
struct ExperimentalClientArgs {
    /// Also read this client, whose support is experimental. Repeat for
    /// multiple clients. Replaces scan.experimental_clients in settings.d.
    #[arg(long = "experimental-client", value_name = "CLIENT", value_parser = parse_experimental_client_id)]
    experimental_clients: Vec<ClientId>,
}

#[derive(Debug, Subcommand)]
enum DeliveryCommand {
    /// Make all blocked deliveries for a sink immediately retryable.
    RetryBlocked {
        /// SQLite durable outbox path.
        #[arg(long, value_hint = ValueHint::FilePath)]
        outbox_path: PathBuf,

        /// Stable configured sink identity to release.
        #[arg(long)]
        sink: String,

        /// Release the deliveries that were given up after a temporary failure
        /// instead, with all their attempts. What the sink refused for good stays.
        #[arg(long)]
        given_up: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum CliPathProfile {
    User,
    System,
    Project,
}

impl From<CliPathProfile> for PathProfile {
    fn from(value: CliPathProfile) -> Self {
        match value {
            CliPathProfile::User => PathProfile::User,
            CliPathProfile::System => PathProfile::System,
            CliPathProfile::Project => PathProfile::Project,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum ExportFormat {
    Jsonl,
    Summary,
    TimelineText,
    ElasticBulk,
}

#[derive(Debug, Subcommand)]
enum ConfigCommand {
    /// Validate effective rules, policy, and allowlist configuration.
    Validate {
        #[command(flatten)]
        config: ConfigRuleCliArgs,
    },

    /// Print each effective setting with its default and the file, environment
    /// variable, or default it came from. Command flags still override these.
    Show {
        #[command(flatten)]
        local_config: LocalConfigCliArgs,
    },

    /// Print the deterministic effective producer and detector provenance manifest.
    Provenance {
        #[command(flatten)]
        config: ConfigRuleCliArgs,

        /// Include per-session activity events in the represented producer configuration.
        #[arg(long)]
        emit_activity: bool,

        /// Include per-session risk summary events in the represented producer configuration.
        #[arg(long)]
        emit_session_risk_summary: bool,

        /// Include opt-in baseline deviation scoring in the represented producer configuration.
        #[arg(long)]
        baseline_deviation_scoring: bool,

        /// Seconds between represented installed-agent inventory observations.
        #[arg(long, allow_hyphen_values = true)]
        install_inventory_interval_seconds: Option<String>,

        /// Disable represented installed-agent inventory observations.
        #[arg(long)]
        install_inventory_disabled: bool,
    },
}

#[derive(Debug, Default, ClapArgs)]
struct ConfigRuleCliArgs {
    #[command(flatten)]
    rules: RuleConfigCliArgs,

    #[command(flatten)]
    allowlist: AllowlistCliArgs,
}

#[derive(Debug, Subcommand)]
enum RulesCommand {
    /// List loaded rules.
    List {
        /// Include winner and replaced-source provenance columns.
        #[arg(long)]
        verbose: bool,

        /// Also list disabled rules and chains, and end every line with its
        /// kind (`rule` or `chain`) and what disabled it (`definition`,
        /// `override`, `policy`, or `-` when enabled).
        #[arg(long)]
        include_disabled: bool,

        #[command(flatten)]
        config: RuleConfigCliArgs,
    },

    /// Validate rule and policy YAML.
    Validate {
        #[command(flatten)]
        config: RuleConfigCliArgs,
    },

    /// Print the rule catalog (telltale.rule_catalog.v2 JSON) of the loaded rules.
    Catalog {
        #[command(flatten)]
        config: RuleConfigCliArgs,
    },

    /// Show one loaded rule or chain by name.
    Show {
        /// Rule or chain name (its compiled id).
        name: String,

        #[command(flatten)]
        config: RuleConfigCliArgs,
    },

    /// Evaluate one Codex-shaped JSONL fixture with the loaded rules.
    Test {
        /// Fixture file to evaluate.
        #[arg(value_hint = ValueHint::FilePath)]
        fixture: PathBuf,

        #[command(flatten)]
        config: RuleConfigCliArgs,
    },

    /// Report rule fixture coverage, client coverage, and false-positive notes.
    Coverage {
        /// Root containing session store fixtures for coverage analysis.
        #[arg(long, default_value = "tests/fixtures/session_stores", value_hint = ValueHint::DirPath)]
        root: PathBuf,

        #[command(flatten)]
        config: RuleConfigCliArgs,
    },

    /// Export the bundled default rule YAML for inspection or local forking.
    ExportDefault {
        /// Write the bundled default rule YAML to this path instead of stdout.
        #[arg(long, value_hint = ValueHint::FilePath)]
        output: Option<PathBuf>,

        /// Overwrite --output if it already exists.
        #[arg(long)]
        force: bool,
    },
}

#[derive(Debug, Default, ClapArgs)]
struct RuleConfigCliArgs {
    /// YAML rule file to add. Repeat to load multiple files in addition to bundled rules.
    #[arg(long = "rules", value_hint = ValueHint::FilePath)]
    rule_paths: Vec<PathBuf>,

    #[command(flatten)]
    local_config: LocalConfigCliArgs,

    /// Do not load bundled defaults (core rules and the embedded community package).
    /// Managed packs and installed packages remain active; --rules files stay additive.
    #[arg(long)]
    no_default_rules: bool,

    /// Do not load community rules, embedded or installed, and use bundled core rules.
    /// Overrides rules.community in settings.d and TELLTALE_COMMUNITY_RULES.
    #[arg(long)]
    no_community_rules: bool,

    /// YAML policy file that selects active rule categories and rule ids.
    #[arg(long, value_hint = ValueHint::FilePath)]
    policy: Option<PathBuf>,
}

#[derive(Debug, Default, ClapArgs)]
struct AllowlistCliArgs {
    /// YAML allowlist file that marks matching detections as suppressed.
    #[arg(long, value_hint = ValueHint::FilePath)]
    allowlist: Option<PathBuf>,
}

#[derive(Debug, Clone, Default, ClapArgs)]
struct LocalConfigCliArgs {
    /// Local Telltale config root. Repeat to load multiple roots instead of default local roots.
    #[arg(long = "config-dir", value_hint = ValueHint::DirPath)]
    config_dirs: Vec<PathBuf>,

    /// Disable local config discovery from organization-rules.d, rules.d, ui-rules.d,
    /// rule-packages.d, overrides.d, policies.d, allowlists.d, outputs.d, and settings.d.
    /// TELLTALE_* environment settings and flags still apply.
    #[arg(long)]
    no_local_config: bool,
}

impl LocalConfigCliArgs {
    fn load_settings(
        &self,
        cli: crate::settings::CliSettings,
    ) -> Result<crate::settings::Settings, Box<dyn std::error::Error>> {
        crate::settings::load(&self.config_dirs, self.no_local_config, &cli)
    }
}

struct ResolvedScanConfig {
    rules: RuleInputs,
    /// The managed and `--rules` files, for output.
    rule_paths: Vec<PathBuf>,
    policy_origin: Option<&'static str>,
    allowlist_path: Option<PathBuf>,
    allowlist_origin: Option<&'static str>,
    discovered: crate::config::LocalConfigFiles,
}

#[derive(Clone, Copy, Default)]
struct SplunkCliOverrides<'a> {
    endpoint: Option<&'a str>,
    token: Option<&'a str>,
}

struct PreparedScanExecution {
    root: PathBuf,
    discovery_root: crate::discovery::DiscoveryRoot,
    log_path: PathBuf,
    sink_set: crate::sink::SinkSet,
    state_path: PathBuf,
    dry_run: bool,
    summary: scan::SummaryForm,
    allow_fixtures: bool,
    resolved_config: ResolvedScanConfig,
    clients: Vec<ClientId>,
    project_config_paths: Vec<PathBuf>,
    effective_configuration: serde_json::Value,
    settings: crate::settings::Settings,
    process_chain: Option<telltale_rules::process_chain::CompiledProcessChainRules>,
}

impl ScanExecutionArgs {
    /// `cli` carries flags from outside these arguments, such as watch timing.
    fn prepare(
        self,
        splunk: SplunkCliOverrides<'_>,
        cli: crate::settings::CliSettings,
    ) -> Result<PreparedScanExecution, Box<dyn std::error::Error>> {
        let path_profile = self.path_profile.into();
        let log_origin = path_origin(self.log_path.as_deref(), paths::LOG_PATH_ENV);
        let state_origin = path_origin(self.state_path.as_deref(), paths::STATE_PATH_ENV);
        let path_defaults = crate::host_environment::path_defaults();
        let log_path = paths::resolve_log_path(path_profile, self.log_path, &path_defaults);
        let state_path = paths::resolve_state_path(path_profile, self.state_path, &path_defaults);
        let settings = self.rules.load_settings(crate::settings::CliSettings {
            log_rotate_max_size: self.log_rotate_max_size,
            log_rotate_keep: self.log_rotate_keep,
            log_rotate_disabled: self.log_rotate_disabled,
            install_inventory_interval_seconds: self.install_inventory_interval_seconds,
            install_inventory_disabled: self.install_inventory_disabled,
            health_heartbeat_interval_seconds: self.health_heartbeat_interval_seconds,
            emit_activity: self.emit_activity,
            emit_session_risk_summary: self.emit_session_risk_summary,
            baseline_deviation_scoring: self.baseline_deviation_scoring,
            experimental_clients: self.experimental.experimental_clients,
            ..cli
        })?;
        let clients = select_clients(self.clients, &settings.experimental_clients())?;
        let process_chain = scan::load_process_chain_pack(settings.process_chain.value)?;
        let rotation = settings.rotation();
        let project_config_paths = if self.project_config_paths.is_empty() {
            crate::host_environment::project_config_paths()
        } else {
            self.project_config_paths
        };
        let resolved_config = resolve_scan_config(
            &self.rules,
            self.allowlist.allowlist.as_deref(),
            community_rules(settings.community_rules.value),
        )?;
        let loaded_outputs = crate::config::load_outputs(&resolved_config.discovered.output_paths)?;
        let output_specs = &loaded_outputs.sinks;
        let outputs_config_present = !resolved_config.discovered.output_paths.is_empty();
        let sink_set = sink_config::build_sink_set(
            output_specs,
            outputs_config_present,
            &sink_config::CliSinkOverrides {
                log_path: &log_path,
                rotation,
                splunk_hec_endpoint: splunk.endpoint,
                splunk_hec_token: splunk.token,
            },
            &loaded_outputs.delivery,
            true,
        )?;
        let outputs = output_snapshot_value(
            output_specs,
            &resolved_config.discovered.output_paths,
            outputs_config_present,
            &log_path,
            splunk.endpoint,
            splunk.token,
            &sink_set,
        );
        let mut effective_configuration = effective_configuration_base(
            &self.rules.local_config,
            EffectiveConfigurationPaths {
                profile: path_profile,
                log_path: &log_path,
                state_path: &state_path,
                log_origin,
                state_origin,
            },
            &resolved_config,
            self.rules.no_default_rules,
            &project_config_paths,
            outputs,
        );
        effective_configuration["settings"] = settings.to_json();

        Ok(PreparedScanExecution {
            discovery_root: crate::host_environment::discovery_root(&self.root),
            root: self.root,
            log_path,
            sink_set,
            state_path,
            dry_run: self.dry_run,
            summary: self.summary,
            allow_fixtures: self.allow_fixtures,
            resolved_config,
            clients,
            project_config_paths,
            effective_configuration,
            settings,
            process_chain,
        })
    }
}

impl PreparedScanExecution {
    fn activate(&mut self, runtime: &serde_json::Value) -> Result<(), Box<dyn std::error::Error>> {
        scan::validate_scan_execution(self.config(runtime))?;
        scan::fixture_root::warn_of_ignored_marker(&self.discovery_root, &self.clients);
        if !self.dry_run {
            self.sink_set.activate_persistent_replay()?;
            self.effective_configuration["outputs"]["delivery"]["durable_queue_health"] =
                self.sink_set.durable_health_json();
        }
        Ok(())
    }

    fn config<'a>(&'a self, runtime: &'a serde_json::Value) -> scan::ScanExecutionConfig<'a> {
        scan::ScanExecutionConfig {
            root: &self.root,
            discovery_root: &self.discovery_root,
            log_path: &self.log_path,
            sinks: &self.sink_set,
            state_path: &self.state_path,
            dry_run: self.dry_run,
            emit_activity: self.settings.emit_activity.value,
            emit_session_risk_summary: self.settings.emit_session_risk_summary.value,
            allow_fixtures: self.allow_fixtures,
            rules: &self.resolved_config.rules,
            allowlist_path: self.resolved_config.allowlist_path.as_deref(),
            baseline_deviation_scoring: self.settings.baseline_deviation_scoring.value,
            clients: &self.clients,
            project_config_paths: &self.project_config_paths,
            install_inventory_interval_seconds: self.settings.install_inventory_interval_seconds(),
            health_heartbeat_interval_seconds: self.settings.health_heartbeat_interval_seconds(),
            process_chain: self.process_chain.as_ref(),
            operational_alerts: self.settings.operational_alerts(),
            max_source_bytes: self.settings.scan_max_source_bytes(),
            summary: self.summary,
            runtime,
            effective_configuration: &self.effective_configuration,
            tokenization: self.settings.tokenization.request(),
            risk_thresholds: self.settings.risk_thresholds(),
            session_scoring: self.settings.session_scoring(),
        }
    }
}

#[derive(Debug, Clone)]
struct RuntimeSnapshot {
    value: serde_json::Value,
}

fn observe_runtime() -> RuntimeSnapshot {
    let current_exe = std::env::current_exe();
    let observation = observe_executable(current_exe, |path| {
        File::open(path).map(|file| Box::new(file) as Box<dyn Read>)
    });
    RuntimeSnapshot {
        value: serde_json::json!({
            "package_version": env!("CARGO_PKG_VERSION"),
            "build_git_hash": env!("TELLTALE_GIT_HASH"),
            "executable": {
                "observation_status": observation.status,
                "path_hash": observation.path_hash,
                "sha256": observation.sha256,
            },
        }),
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ExecutableObservation {
    status: &'static str,
    path_hash: Option<String>,
    sha256: Option<String>,
}

fn observe_executable<F>(current_exe: io::Result<PathBuf>, open: F) -> ExecutableObservation
where
    F: FnOnce(&Path) -> io::Result<Box<dyn Read>>,
{
    let Ok(path) = current_exe else {
        return ExecutableObservation {
            status: "current_exe_unavailable",
            path_hash: None,
            sha256: None,
        };
    };
    let hash = path_hash(&path);
    let Ok(mut reader) = open(&path) else {
        return ExecutableObservation {
            status: "executable_read_failed",
            path_hash: Some(hash),
            sha256: None,
        };
    };
    let mut hasher = sha2::Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => hasher.update(&buffer[..read]),
            Err(_) => {
                return ExecutableObservation {
                    status: "executable_read_failed",
                    path_hash: Some(hash),
                    sha256: None,
                };
            }
        }
    }
    ExecutableObservation {
        status: "complete",
        path_hash: Some(hash),
        sha256: Some(hex::encode(hasher.finalize())),
    }
}

fn path_hashes(paths: &[PathBuf]) -> Vec<String> {
    paths.iter().map(|path| path_hash(path)).collect()
}

fn path_origin(explicit: Option<&Path>, environment_name: &str) -> &'static str {
    if explicit.is_some() {
        "cli"
    } else if std::env::var_os(environment_name).is_some_and(|value| !value.is_empty()) {
        "environment"
    } else {
        "path_profile"
    }
}

fn path_profile_name(profile: PathProfile) -> &'static str {
    match profile {
        PathProfile::User => "user",
        PathProfile::System => "system",
        PathProfile::Project => "project",
    }
}

fn config_path_value(path: Option<&Path>, origin: &'static str) -> serde_json::Value {
    serde_json::json!({
        "origin": origin,
        "path_hash": path.map(path_hash),
    })
}

fn source_identity_hash(source: &str) -> String {
    telltale_schema::event::evidence_hash(source)
}

fn terminal_provenance_kind(kind: &str) -> String {
    match kind {
        "rule" | "modifier" => kind.to_string(),
        _ => opaque_identifier("provenance-kind", kind),
    }
}

fn terminal_rule_category(category: &str) -> String {
    terminal_identifier("category", category)
}

fn terminal_rule_severity(severity: &str) -> String {
    match severity {
        "informational" | "low" | "medium" | "high" | "critical" => severity.to_string(),
        _ => opaque_identifier("severity", severity),
    }
}

fn rule_diagnostics_value(diagnostics: &RuleResolutionDiagnostics) -> serde_json::Value {
    serde_json::json!({
        "sources": diagnostics
            .sources
            .iter()
            .map(|source| source_identity_hash(source))
            .collect::<Vec<_>>(),
        "provenance": diagnostics
            .provenance
            .iter()
            .map(|entry| serde_json::json!({
                "id": terminal_rule_identifier(&entry.id),
                "kind": terminal_provenance_kind(&entry.kind),
                "winner": source_identity_hash(&entry.winner),
                "replaced_sources": entry
                    .replaced_sources
                    .iter()
                    .map(|source| source_identity_hash(source))
                    .collect::<Vec<_>>(),
            }))
            .collect::<Vec<_>>(),
        "packages": diagnostics
            .packages
            .iter()
            .map(|package| serde_json::json!({
                "id": terminal_identifier("package", &package.id),
                "version": terminal_identifier("package-version", &package.version),
                "content_sha256": package.content_sha256,
                "origin": if package.embedded { "embedded" } else { "installed" },
                "replaced_embedded_version": package
                    .replaced_embedded_version
                    .as_deref()
                    .map(|version| terminal_identifier("package-version", version)),
            }))
            .collect::<Vec<_>>(),
    })
}

/// A notice about loaded content that did not stop it from loading.
struct RuleNotice {
    rule_id: String,
    kind: &'static str,
    message: String,
}

/// Load notices of the content, then the native-profile notices of the
/// effective set, each in rule order.
fn rule_notices(
    rule_set: &crate::rules::CompiledRuleSet,
) -> Result<Vec<RuleNotice>, telltale_detect::v2::RuleCompileError> {
    let load = rule_set.notices().iter().map(|notice| RuleNotice {
        rule_id: notice.rule_id.clone(),
        kind: notice.kind,
        message: notice.message.clone(),
    });
    let native = telltale_detect::v2::native_profile_notices(&rule_set.compatibility_export())?
        .into_iter()
        .map(|notice| RuleNotice {
            message: notice.to_string(),
            rule_id: notice.rule_id,
            kind: "native_profile_not_applied",
        });
    Ok(load.chain(native).collect())
}

/// The notices of what a policy or override names and nothing has, and of a rule
/// set left empty, which `scan` and `status` report too.
fn configuration_notices(rule_set: &crate::rules::CompiledRuleSet) -> Vec<serde_json::Value> {
    use crate::rules::RuleLoadNotice as Notice;
    rule_set
        .notices()
        .iter()
        .filter(|notice| {
            [
                Notice::OVERRIDE_LEFT_OUT,
                Notice::POLICY_CATEGORY_UNKNOWN,
                Notice::POLICY_RULE_UNKNOWN,
                Notice::NO_ACTIVE_RULES,
            ]
            .contains(&notice.kind)
        })
        .map(|notice| notice_json(&notice.rule_id, notice.kind, &notice.message))
        .collect()
}

const ALLOWLIST_BY_TOOL_ALONE: &str = "allowlist_entry_by_tool_alone";

/// A notice for each allowlist entry that hides whole sessions by their first tool.
/// A file that does not load has none: `config validate` and `scan` refuse it.
fn allowlist_notices(path: &Path) -> Vec<serde_json::Value> {
    let file = crate::config::shown_name(path);
    let entries = crate::config::load_allowlist(Some(path))
        .map(|allowlist| allowlist.entries_by_tool_alone())
        .unwrap_or_default();
    let message = |entry| {
        format!(
            "entry {entry} of the allowlist {file} has tool_names but no rule_ids or categories: \
             it hides every finding, critical ones too, of a session whose first tool is listed"
        )
    };
    entries
        .into_iter()
        .map(|entry| notice_json("", ALLOWLIST_BY_TOOL_ALONE, &message(entry)))
        .collect()
}

fn notice_json(rule_id: &str, kind: &str, message: &str) -> serde_json::Value {
    use crate::rules::RuleLoadNotice as Notice;
    let rule_id = match kind {
        Notice::NO_ACTIVE_RULES | ALLOWLIST_BY_TOOL_ALONE => None,
        Notice::POLICY_CATEGORY_UNKNOWN => Some(terminal_identifier("category", rule_id)),
        _ => Some(terminal_rule_identifier(rule_id)),
    };
    serde_json::json!({
        "rule_id": rule_id,
        "kind": kind,
        "message": PrivacySanitizer::sanitize(SanitizationContext::Diagnostic, message),
    })
}

/// The text of a pipeline error and its cause, since the error alone is a
/// code.
fn pipeline_failure(
    command: &str,
    error: &telltale_core::PipelineError,
) -> Box<dyn std::error::Error> {
    use std::error::Error as _;
    match error.source() {
        Some(source) => format!("{command} failed: {error}: {source}").into(),
        None => format!("{command} failed: {error}").into(),
    }
}

/// What left a definition out of the effective set, as `rules show` and
/// `rules list --include-disabled` name it; `-` when it is enabled.
fn disabled_by_name(
    disabled_by: Option<telltale_core::rule_resolution::DisabledBy>,
) -> &'static str {
    use telltale_core::rule_resolution::DisabledBy;
    match disabled_by {
        Some(DisabledBy::Definition) => "definition",
        Some(DisabledBy::Override) => "override",
        Some(DisabledBy::Policy) => "policy",
        // `DisabledBy` is non-exhaustive.
        Some(_) => "other",
        None => "-",
    }
}

/// `rules show`: one rule or chain as readable text, or an error naming an
/// unknown name.
fn show_rule(
    resolution: &crate::rules::RuleResolution,
    name: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    use std::fmt::Write as _;
    let Some(definition) = resolution.content.get(name) else {
        return Err(format!(
            "unknown rule or chain '{name}'; `telltale rules list` names the loaded rules"
        )
        .into());
    };
    let export = resolution.rule_set.compatibility_export();
    let effective = export.rules().iter().any(|rule| rule.id == name)
        || export
            .modifiers()
            .iter()
            .any(|modifier| modifier.id == name);
    let metadata = definition.metadata();
    let dash = |value: Option<&str>| value.unwrap_or("-").to_owned();
    let mut text = String::new();
    let line = |text: &mut String, key: &str, value: String| {
        let _ = writeln!(text, "{key}: {value}");
    };
    let list = |text: &mut String, key: &str, values: &[String]| {
        if values.is_empty() {
            let _ = writeln!(text, "{key}: -");
        } else {
            let _ = writeln!(text, "{key}:");
            for value in values {
                let _ = writeln!(text, "  - {value}");
            }
        }
    };
    let chain = definition.kind() == crate::rules::DefinitionKind::Modifier;
    line(&mut text, "title", dash(metadata.title.as_deref()));
    line(&mut text, "name", terminal_rule_identifier(definition.id()));
    line(
        &mut text,
        "kind",
        if chain { "chain" } else { "rule" }.to_owned(),
    );
    line(&mut text, "uuid", dash(definition.uuid()));
    line(&mut text, "status", dash(metadata.status.as_deref()));
    line(&mut text, "enabled", effective.to_string());
    line(
        &mut text,
        "enabled before policy",
        definition.enabled().to_string(),
    );
    let disabled_by = resolution
        .effective_definitions()
        .into_iter()
        .find(|effective| effective.definition.id() == name)
        .and_then(|effective| effective.disabled_by);
    line(
        &mut text,
        "disabled by",
        disabled_by_name(disabled_by).to_owned(),
    );
    // Each override entry applied to it, in order: what it set, the
    // operator's reason, and its file as an opaque hash, as rule sources
    // are shown.
    let overrides = definition
        .overrides()
        .iter()
        .map(|applied| {
            let mut sets = Vec::new();
            if let Some(enabled) = applied.enabled {
                sets.push(format!("enabled={enabled}"));
            }
            if let Some(score) = applied.score {
                sets.push(format!("score={score}"));
            }
            let reason = applied
                .reason
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect::<String>();
            format!(
                "{} ({reason}) {}",
                sets.join(" "),
                opaque_identifier("override-source", &applied.source)
            )
        })
        .collect::<Vec<_>>();
    list(&mut text, "overrides", &overrides);
    line(
        &mut text,
        "severity",
        definition
            .severity()
            .map(terminal_rule_severity)
            .unwrap_or_else(|| "-".to_owned()),
    );
    line(&mut text, "score", definition.score().to_string());
    line(
        &mut text,
        "category",
        definition
            .category()
            .map(terminal_rule_category)
            .unwrap_or_else(|| "-".to_owned()),
    );
    line(&mut text, "package", dash(definition.package_id()));
    line(
        &mut text,
        "description",
        dash(metadata.description.as_deref()),
    );
    line(
        &mut text,
        "explanation",
        definition.explanation().to_owned(),
    );
    list(&mut text, "references", &metadata.references);
    list(&mut text, "false positives", &metadata.falsepositives);
    line(
        &mut text,
        "logsource",
        metadata
            .logsource
            .as_ref()
            .map(|logsource| {
                let mut value = format!(
                    "product={} category={}",
                    logsource.product, logsource.category
                );
                if let Some(service) = &logsource.service {
                    let _ = write!(value, " service={service}");
                }
                value
            })
            .unwrap_or_else(|| "-".to_owned()),
    );
    list(&mut text, "tags", &metadata.tags);
    list(&mut text, "telltale tags", definition.tags());
    list(&mut text, "atlas tags", definition.atlas_tags());
    match definition.compile() {
        crate::rules::CompiledDefinition::Rule(rule) => {
            let _ = writeln!(text, "matchers:");
            for matcher in &rule.matchers {
                let _ = write!(
                    text,
                    "  - target={} scope={} pattern_bytes={}",
                    matcher.target,
                    matcher.scope.as_str(),
                    matcher.regex.len()
                );
                if let Some(exclusion) = &matcher.exclusion_regex {
                    let _ = write!(text, " exclusion_bytes={}", exclusion.len());
                }
                text.push('\n');
            }
        }
        crate::rules::CompiledDefinition::Modifier(modifier) => {
            list(&mut text, "chain categories", &modifier.when_all_categories);
            list(&mut text, "chain rules", &modifier.when_all_rule_ids);
            line(
                &mut text,
                "chain link",
                modifier
                    .link
                    .map(|link| {
                        format!("within_calls={} order={}", link.calls, link.order.as_str())
                    })
                    .unwrap_or_else(|| "-".to_owned()),
            );
        }
    }
    let notices = rule_notices(&resolution.rule_set)?
        .into_iter()
        .filter(|notice| notice.rule_id == name)
        .map(|notice| format!("{}: {}", notice.kind, notice.message))
        .collect::<Vec<_>>();
    list(&mut text, "notices", &notices);
    Ok(text)
}

fn community_rules(enabled: bool) -> CommunityRules {
    if enabled {
        CommunityRules::Embedded
    } else {
        CommunityRules::Disabled
    }
}

fn community_rules_name(community: CommunityRules, no_default_rules: bool) -> &'static str {
    match community {
        CommunityRules::Disabled => "disabled",
        CommunityRules::Embedded if !no_default_rules => "enabled",
        CommunityRules::Embedded | CommunityRules::SuppliedOnly => "installed_only",
    }
}

fn output_snapshot_value(
    specs: &[sink_config::SinkSpec],
    output_paths: &[PathBuf],
    outputs_config_present: bool,
    log_path: &Path,
    splunk_hec_endpoint: Option<&str>,
    splunk_hec_token: Option<&str>,
    sink_set: &crate::sink::SinkSet,
) -> serde_json::Value {
    let cli_hec = splunk_hec_endpoint.is_some() && splunk_hec_token.is_some();
    let mut sinks = Vec::new();
    if !outputs_config_present {
        sinks.push(serde_json::json!({
            "name": "jsonl",
            "type": "jsonl",
            "enabled": true,
            "selection": "selected",
            "origin_kind": "legacy_default",
            "winning_path_hash": serde_json::Value::Null,
            "resolved_destination_path_hash": path_hash(log_path),
            "has_inline_secret": false,
            "insecure_skip_verify": false,
        }));
    } else {
        for spec in specs {
            let replaced_by_cli =
                cli_hec && spec.enabled && spec.name == sink_config::CLI_SPLUNK_HEC_SINK_NAME;
            let resolved_destination_path_hash = match &spec.kind {
                sink_config::SinkKind::Jsonl(jsonl) => {
                    Some(path_hash(jsonl.path.as_deref().unwrap_or(log_path)))
                }
                _ => None,
            };
            sinks.push(serde_json::json!({
                "name": terminal_identifier("sink", &spec.name),
                "type": spec.kind.type_name(),
                "enabled": spec.enabled,
                "selection": if replaced_by_cli { "replaced_by_cli" } else if spec.enabled { "selected" } else { "disabled" },
                "origin_kind": "outputs_document",
                "winning_path_hash": spec.origin_path.as_deref().map(path_hash),
                "resolved_destination_path_hash": resolved_destination_path_hash,
                "has_inline_secret": spec.has_inline_secret(),
                "insecure_skip_verify": spec.has_insecure_tls(),
            }));
        }
    }
    if cli_hec {
        sinks.push(serde_json::json!({
            "name": sink_config::CLI_SPLUNK_HEC_SINK_NAME,
            "type": "splunk_hec",
            "enabled": true,
            "selection": "selected",
            "origin_kind": "cli_overlay",
            "winning_path_hash": serde_json::Value::Null,
            "resolved_destination_path_hash": serde_json::Value::Null,
            "has_inline_secret": true,
            "insecure_skip_verify": false,
        }));
    }
    let selected = sinks
        .iter()
        .filter(|sink| sink["selection"] == "selected")
        .collect::<Vec<_>>();
    let durable_sink_count = selected
        .iter()
        .filter(|sink| sink["type"] == "jsonl")
        .count();
    let enabled_sink_count = selected.len();
    serde_json::json!({
        "mode": if outputs_config_present { "outputs_config" } else { "legacy_default" },
        "document_path_hashes": path_hashes(output_paths),
        "sinks": sinks,
        "delivery": {
            "posture": sink_set.delivery_posture().as_str(),
            "durable_first_write": sink_set.delivery_posture().has_durable_first_write(),
            "built_in_persistent_replay": sink_set.has_persistent_replay(),
            "durable_queue_health": sink_set.durable_health_json(),
            "enabled_sink_count": enabled_sink_count,
            "durable_sink_count": durable_sink_count,
            "remote_sink_count": enabled_sink_count.saturating_sub(durable_sink_count),
            "source": if outputs_config_present { "outputs_config" } else { "legacy_default" },
        },
    })
}

struct EffectiveConfigurationPaths<'a> {
    profile: PathProfile,
    log_path: &'a Path,
    state_path: &'a Path,
    log_origin: &'static str,
    state_origin: &'static str,
}

fn effective_configuration_base(
    local_config: &LocalConfigCliArgs,
    paths: EffectiveConfigurationPaths<'_>,
    resolved_config: &ResolvedScanConfig,
    no_default_rules: bool,
    project_config_paths: &[PathBuf],
    outputs: serde_json::Value,
) -> serde_json::Value {
    serde_json::json!({
        "local_config": {
            "mode": if local_config.no_local_config { "disabled" } else if local_config.config_dirs.is_empty() { "default_roots" } else { "explicit_roots" },
            "explicit_root_path_hashes": if local_config.no_local_config { Vec::<String>::new() } else { path_hashes(&local_config.config_dirs) },
        },
        "paths": {
            "profile": path_profile_name(paths.profile),
            "log": config_path_value(Some(paths.log_path), paths.log_origin),
            "state": config_path_value(Some(paths.state_path), paths.state_origin),
        },
        "rules": {
            "default_enabled": !no_default_rules,
            "community": community_rules_name(resolved_config.rules.packs.community, no_default_rules),
            "path_hashes": path_hashes(&resolved_config.rule_paths),
            "package_path_hashes": path_hashes(&resolved_config.rules.packs.packages),
            "sources": Vec::<String>::new(),
            "provenance": Vec::<serde_json::Value>::new(),
            "packages": Vec::<serde_json::Value>::new(),
        },
        "overrides": {
            "path_hashes": path_hashes(&resolved_config.rules.overrides),
        },
        "policy": {
            "configured": resolved_config.rules.policy.is_some(),
            "origin": resolved_config.policy_origin,
            "path_hash": resolved_config.rules.policy.as_deref().map(path_hash),
        },
        "allowlist": {
            "configured": resolved_config.allowlist_path.is_some(),
            "origin": resolved_config.allowlist_origin,
            "path_hash": resolved_config.allowlist_path.as_deref().map(path_hash),
        },
        "project_config_path_hashes": path_hashes(project_config_paths),
        "outputs": outputs,
    })
}

fn client_in(registry: &[ClientDef], value: &str) -> Option<ClientId> {
    let named = registry.iter().find(|client| client.id.as_str() == value);
    named.map(|client| client.id)
}

fn client_names(registry: &[ClientDef]) -> String {
    let names = registry.iter().map(|client| client.id.as_str());
    names.collect::<Vec<_>>().join(", ")
}

/// Accepts an experimental client too: whether it is opted in is known once
/// settings are read ([`select_clients`]).
fn parse_client_id(value: &str) -> Result<ClientId, String> {
    client_in(supported_clients(), value)
        .or_else(|| client_in(experimental_clients(), value))
        .ok_or_else(|| {
            let expected = client_names(supported_clients());
            format!("unsupported client '{value}'; expected one of: {expected}")
        })
}

pub(crate) fn parse_experimental_client_id(value: &str) -> Result<ClientId, String> {
    client_in(experimental_clients(), value).ok_or_else(|| {
        let expected = client_names(experimental_clients());
        format!("unknown experimental client '{value}'; expected one of: {expected}")
    })
}

/// The clients to read: those `--client` names, or without it every supported
/// client and the opted-in experimental ones. Empty stands for every supported
/// client, so a scan without an opt-in selects as it always did.
fn select_clients(named: Vec<ClientId>, opted_in: &[ClientId]) -> Result<Vec<ClientId>, String> {
    if let Some(client) = named.iter().find(|client| {
        client_in(experimental_clients(), client.as_str()).is_some() && !opted_in.contains(client)
    }) {
        let name = client.as_str();
        return Err(format!(
            "client '{name}' is experimental; add --experimental-client {name} to read it"
        ));
    }
    if !named.is_empty() || opted_in.is_empty() {
        return Ok(named);
    }
    let supported = supported_clients().iter().map(|client| client.id);
    Ok(supported.chain(opted_in.iter().copied()).collect())
}

fn rule_load_mode(no_default_rules: bool) -> RuleLoadMode {
    if no_default_rules {
        RuleLoadMode::CustomOnly
    } else {
        RuleLoadMode::IncludeDefault
    }
}

impl RuleConfigCliArgs {
    fn load_settings(
        &self,
        cli: crate::settings::CliSettings,
    ) -> Result<crate::settings::Settings, Box<dyn std::error::Error>> {
        self.local_config
            .load_settings(crate::settings::CliSettings {
                no_community_rules: self.no_community_rules,
                ..cli
            })
    }

    /// Discover the local config of `kind`, and the rule inputs it and these
    /// flags supply.
    fn discover(
        &self,
        kind: crate::config::LocalConfigDiscoveryKind,
        community: CommunityRules,
    ) -> Result<(crate::config::LocalConfigFiles, RuleInputs), Box<dyn std::error::Error>> {
        let discovered = crate::config::discover_local_config_files(
            &self.local_config.config_dirs,
            self.local_config.no_local_config,
            kind,
        )?;
        let rules = RuleInputs {
            explicit: self.rule_paths.clone(),
            mode: rule_load_mode(self.no_default_rules),
            ..discovered.rule_inputs(community, self.policy.as_deref())?
        };
        Ok((discovered, rules))
    }

    /// The rule inputs of a `rules` command, which reads no allowlists or
    /// outputs.
    fn rule_inputs(&self) -> Result<RuleInputs, Box<dyn std::error::Error>> {
        Ok(self.rule_inputs_with_scoring()?.0)
    }

    /// The rule inputs and the settings' Event 3 severity bands, for a
    /// command that projects events.
    fn rule_inputs_with_scoring(
        &self,
    ) -> Result<(RuleInputs, coverage::Scoring), Box<dyn std::error::Error>> {
        let settings = self.load_settings(Default::default())?;
        let community = community_rules(settings.community_rules.value);
        let (_, rules) =
            self.discover(crate::config::LocalConfigDiscoveryKind::Rules, community)?;
        Ok((
            rules,
            (settings.risk_thresholds(), settings.session_scoring()),
        ))
    }

    fn resolve_rule_set(&self) -> Result<crate::rules::RuleResolution, Box<dyn std::error::Error>> {
        self.rule_inputs()?.resolve()
    }
}

fn resolve_scan_config(
    args: &RuleConfigCliArgs,
    allowlist: Option<&Path>,
    community: CommunityRules,
) -> Result<ResolvedScanConfig, Box<dyn std::error::Error>> {
    let (discovered, rules) =
        args.discover(crate::config::LocalConfigDiscoveryKind::Scan, community)?;
    let allowlist_path =
        crate::config::resolve_allowlist_path(allowlist, &discovered.allowlist_paths)?;
    // Without the flag, a path can only be the one discovered file.
    let origin = |flag: bool, path: Option<&PathBuf>| {
        if flag {
            Some("cli")
        } else {
            path.map(|_| "local_config")
        }
    };
    Ok(ResolvedScanConfig {
        rule_paths: crate::config::effective_rule_paths(&discovered.rule_paths, &rules.explicit),
        policy_origin: origin(args.policy.is_some(), rules.policy.as_ref()),
        allowlist_origin: origin(allowlist.is_some(), allowlist_path.as_ref()),
        rules,
        allowlist_path,
        discovered,
    })
}

impl ConfigRuleCliArgs {
    fn load_settings(
        &self,
        cli: crate::settings::CliSettings,
    ) -> Result<crate::settings::Settings, Box<dyn std::error::Error>> {
        self.rules.load_settings(cli)
    }

    fn resolve_rules(
        &self,
        settings: &crate::settings::Settings,
    ) -> Result<(ResolvedScanConfig, crate::rules::RuleResolution), Box<dyn std::error::Error>>
    {
        let resolved_config = resolve_scan_config(
            &self.rules,
            self.allowlist.allowlist.as_deref(),
            community_rules(settings.community_rules.value),
        )?;
        let resolution = resolved_config.rules.resolve()?;
        Ok((resolved_config, resolution))
    }
}

/// Loads what the next scan with these config roots would, for `status`.
fn check_configuration(
    local_config: LocalConfigCliArgs,
    log_path: &Path,
) -> scan::ConfigurationCheck {
    let config = ConfigRuleCliArgs {
        rules: RuleConfigCliArgs {
            local_config,
            ..Default::default()
        },
        ..Default::default()
    };
    let load = || -> Result<_, Box<dyn std::error::Error>> {
        let settings = config.load_settings(Default::default())?;
        let (resolved, resolution) = config.resolve_rules(&settings)?;
        scan::validate_detection_content(
            &resolution.rule_set,
            settings.session_scoring(),
            settings.tokenization.request(),
            resolved.allowlist_path.as_deref(),
        )?;
        let output_paths = &resolved.discovered.output_paths;
        sink_config::check_sink_set(
            &crate::config::load_outputs(output_paths)?,
            !output_paths.is_empty(),
            &sink_config::CliSinkOverrides {
                log_path,
                rotation: settings.rotation(),
                splunk_hec_endpoint: None,
                splunk_hec_token: None,
            },
        )?;
        Ok(scan::ConfigurationCheck::Loads {
            rule_count: resolution.rule_set.rule_count(),
            notices: configuration_notices(&resolution.rule_set),
        })
    };
    load().unwrap_or_else(|error| {
        scan::ConfigurationCheck::Fails(PrivacySanitizer::sanitize(
            SanitizationContext::Diagnostic,
            &error.to_string(),
        ))
    })
}

fn display_paths(paths: &[PathBuf]) -> Vec<String> {
    paths
        .iter()
        .map(|path| PrivacySanitizer::sanitize(SanitizationContext::Path, &path.to_string_lossy()))
        .collect()
}

fn display_path(path: Option<&Path>) -> Option<String> {
    path.map(|path| PrivacySanitizer::sanitize(SanitizationContext::Path, &path.to_string_lossy()))
}

fn run_config_validate(config: &ConfigRuleCliArgs) -> Result<(), Box<dyn std::error::Error>> {
    let settings = config.load_settings(Default::default())?;
    let (resolved_config, resolution) = config.resolve_rules(&settings)?;
    let rule_set = &resolution.rule_set;
    scan::validate_detection_content(
        rule_set,
        settings.session_scoring(),
        settings.tokenization.request(),
        resolved_config.allowlist_path.as_deref(),
    )?;
    let loaded_outputs = crate::config::load_outputs(&resolved_config.discovered.output_paths)?;
    let output_specs = &loaded_outputs.sinks;
    let outputs_config_present = !resolved_config.discovered.output_paths.is_empty();
    let sink_set = sink_config::build_sink_set(
        output_specs,
        outputs_config_present,
        &sink_config::CliSinkOverrides {
            log_path: Path::new("telltale-events.jsonl"),
            rotation: settings.rotation(),
            splunk_hec_endpoint: None,
            splunk_hec_token: None,
        },
        &loaded_outputs.delivery,
        false,
    )?;
    let delivery_posture = sink_set.delivery_posture();
    let (enabled_sink_count, durable_sink_count, remote_sink_count, delivery_source) =
        if !outputs_config_present {
            (1, 1, 0, "legacy_default")
        } else {
            let enabled = output_specs.iter().filter(|spec| spec.enabled);
            let enabled_specs = enabled.collect::<Vec<_>>();
            (
                enabled_specs.len(),
                enabled_specs
                    .iter()
                    .filter(|spec| matches!(spec.kind, sink_config::SinkKind::Jsonl(_)))
                    .count(),
                enabled_specs
                    .iter()
                    .filter(|spec| !matches!(spec.kind, sink_config::SinkKind::Jsonl(_)))
                    .count(),
                "outputs_config",
            )
        };
    let mut output_warnings: Vec<String> = output_specs
        .iter()
        .filter(|spec| spec.has_inline_secret())
        .map(|spec| {
            format!(
                "sink '{}' has an inline secret; prefer {{env: NAME}} or {{file: PATH}} references",
                terminal_identifier("sink", &spec.name)
            )
        })
        .collect();
    output_warnings.extend(
        output_specs
            .iter()
            .filter(|spec| spec.enabled && spec.has_insecure_tls())
            .map(|spec| {
                format!(
                    "sink '{}' disables TLS certificate verification (insecure_skip_verify)",
                    terminal_identifier("sink", &spec.name)
                )
            }),
    );
    output_warnings.extend(output_specs.iter().filter(|spec| spec.allows_insecure_http()).map(|spec| {
        format!("sink '{}' permits remote plaintext HTTP (allow_insecure_http); credentials and telemetry are exposed outside a lab", terminal_identifier("sink", &spec.name))
    }));
    match delivery_posture {
        crate::sink::DeliveryPosture::BestEffortNoReplay => output_warnings.push(
            "remote-only delivery is best-effort with no persistent replay; events may be lost after retry exhaustion, process exit, or restart"
                .to_string(),
        ),
        crate::sink::DeliveryPosture::NoEnabledSinks => output_warnings.push(
            "no enabled sinks are configured; events will not be delivered".to_string(),
        ),
        crate::sink::DeliveryPosture::DurableFirstWrite => {}
    }
    let output_sinks: Vec<serde_json::Value> = output_specs
        .iter()
        .map(|spec| {
            serde_json::json!({
                "name": terminal_identifier("sink", &spec.name),
                "type": spec.kind.type_name(),
                "enabled": spec.enabled,
            })
        })
        .collect();
    let rule_diagnostics = rule_diagnostics_value(&resolution.diagnostics);

    println!(
        "{}",
        serde_json::to_string(&serde_json::json!({
            "status": "ok",
            "rule_count": rule_set.rule_count(),
            "default_rules": !config.rules.no_default_rules,
            "policy_name": rule_set.policy_name().map(|name| opaque_identifier("policy", name)),
            "local_config": {
                "enabled": !config.rules.local_config.no_local_config,
                "explicit_config_dirs": if config.rules.local_config.no_local_config {
                    Vec::<String>::new()
                } else {
                    display_paths(&config.rules.local_config.config_dirs)
                },
                "discovered_rule_count": resolved_config.discovered.rule_paths.len(),
                "discovered_override_count": resolved_config.discovered.override_paths.len(),
                "discovered_policy_count": resolved_config.discovered.policy_paths.len(),
                "discovered_allowlist_count": resolved_config.discovered.allowlist_paths.len(),
                "discovered_output_count": resolved_config.discovered.output_paths.len(),
                "discovered_settings_count": settings.files().len(),
            },
            "outputs": {
                "paths": display_paths(&resolved_config.discovered.output_paths),
                "sinks": output_sinks,
                "delivery": {
                    "posture": delivery_posture.as_str(),
                    "durable_first_write": delivery_posture.has_durable_first_write(),
                    "built_in_persistent_replay": sink_set.has_persistent_replay(),
                    "durable_queue_health": sink_set.durable_health_json(),
                    "enabled_sink_count": enabled_sink_count,
                    "durable_sink_count": durable_sink_count,
                    "remote_sink_count": remote_sink_count,
                    "source": delivery_source,
                },
                "warnings": output_warnings,
            },
            "rules": {
                "paths": display_paths(&resolved_config.rule_paths),
                "explicit_count": config.rules.rule_paths.len(),
                "discovered_count": resolved_config.discovered.rule_paths.len(),
                "community": community_rules_name(resolved_config.rules.packs.community, config.rules.no_default_rules),
                "package_paths": display_paths(&resolved_config.rules.packs.packages),
                "packages": rule_diagnostics["packages"],
                "provenance": rule_diagnostics["provenance"],
                "sources": rule_diagnostics["sources"],
                "notices": configuration_notices(rule_set),
            },
            "overrides": {
                "paths": display_paths(&resolved_config.rules.overrides),
                "discovered_count": resolved_config.discovered.override_paths.len(),
            },
            "policy_path": display_path(resolved_config.rules.policy.as_deref()),
            "allowlist_path": display_path(resolved_config.allowlist_path.as_deref()),
            "allowlist": {
                "notices": resolved_config
                    .allowlist_path
                    .as_deref()
                    .map(allowlist_notices)
                    .unwrap_or_default(),
            },
        }))?
    );

    Ok(())
}

struct ConfigProvenanceArgs<'a> {
    config: &'a ConfigRuleCliArgs,
    emit_activity: bool,
    emit_session_risk_summary: bool,
    baseline_deviation_scoring: bool,
    install_inventory_interval_seconds: Option<String>,
    install_inventory_disabled: bool,
}

fn run_config_provenance(args: ConfigProvenanceArgs<'_>) -> Result<(), Box<dyn std::error::Error>> {
    let requested_inventory_interval = args
        .install_inventory_interval_seconds
        .map(|value| value.parse::<u64>().map_err(|_| private_provenance_error()))
        .transpose()?;
    let settings = args
        .config
        .load_settings(crate::settings::CliSettings {
            install_inventory_interval_seconds: requested_inventory_interval,
            install_inventory_disabled: args.install_inventory_disabled,
            emit_activity: args.emit_activity,
            emit_session_risk_summary: args.emit_session_risk_summary,
            baseline_deviation_scoring: args.baseline_deviation_scoring,
            ..Default::default()
        })
        // An environment error names only the variable, so it can pass.
        .map_err(|error| {
            if error.is::<crate::settings::InvalidEnvironment>() {
                error
            } else {
                private_provenance_error()
            }
        })?;
    let (resolved_config, resolution) = args
        .config
        .resolve_rules(&settings)
        .map_err(|_| private_provenance_error())?;
    let allowlist_document = resolved_config
        .allowlist_path
        .as_deref()
        .map(fs::read_to_string)
        .transpose()
        .map_err(|_| private_provenance_error())?;
    let install_inventory_interval_seconds = settings.install_inventory_interval_seconds();
    let mut options = telltale_core::ProducerProvenanceOptions {
        allowlist_document,
        risk_thresholds: settings.risk_thresholds(),
        operational_alert_thresholds: settings.operational_alerts(),
        ..Default::default()
    };
    options.features.process_chain_detections = settings.process_chain.value;
    options.features.emit_activity = settings.emit_activity.value;
    options.features.emit_session_risk_summary = settings.emit_session_risk_summary.value;
    options.features.baseline_deviation_scoring = settings.baseline_deviation_scoring.value;
    options.features.install_inventory = install_inventory_interval_seconds.is_some();
    options.features.install_inventory_interval_seconds = install_inventory_interval_seconds;

    let manifest = telltale_core::provenance::assemble_producer_provenance_manifest(
        &resolution.rule_set,
        &options,
    )
    .map_err(|_| private_provenance_error())?;
    let bytes = manifest
        .to_json_bytes()
        .map_err(|_| private_provenance_error())?;
    println!(
        "{}",
        String::from_utf8(bytes).map_err(|_| "manifest is not UTF-8")?
    );
    Ok(())
}

fn private_provenance_error() -> Box<dyn std::error::Error> {
    Box::new(telltale_schema::provenance::ProducerProvenanceError::InvalidFormat)
}

fn run_rules_export_default(
    output: Option<&Path>,
    force: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let yaml = crate::rules::bundled_default_rule_yaml();
    if let Some(path) = output {
        if path.exists() && !force {
            return Err(format!(
                "{} already exists; pass --force to overwrite",
                path.display()
            )
            .into());
        }
        fs::write(path, yaml)?;
    } else {
        print!("{yaml}");
    }
    Ok(())
}

/// Exit status for an error from [`run`]: 3 when a completed scan reported
/// source failures under `--fail-on-source-errors`, otherwise 1.
pub(crate) fn exit_status(error: &(dyn std::error::Error + 'static)) -> u8 {
    if error.is::<scan::SourceFailures>() {
        3
    } else {
        1
    }
}

fn parse_nonzero_usize(value: &str) -> Result<usize, String> {
    let parsed = value
        .parse::<usize>()
        .map_err(|_| format!("expected a positive integer, got '{value}'"))?;
    if parsed == 0 {
        return Err("--max-sources must be greater than 0".to_string());
    }
    Ok(parsed)
}

pub(crate) fn read_jsonl_events(
    log_path: &Path,
) -> Result<Vec<serde_json::Value>, Box<dyn std::error::Error>> {
    Ok(historical::read_jsonl_records(log_path)?
        .into_iter()
        .map(|record| record.value)
        .collect())
}

fn command_runtime(
    command: &Command,
    observe: impl FnOnce() -> RuntimeSnapshot,
) -> Option<RuntimeSnapshot> {
    matches!(command, Command::Scan(_) | Command::Watch(_)).then(observe)
}

/// The lock under which a scan reads and sends. A scan can hold it for some seconds.
fn wait_for_outbox(
    path: &Path,
) -> Result<crate::file_lock::SidecarLock, Box<dyn std::error::Error>> {
    let until = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        match crate::sink::outbox::acquire_admission_lock(path) {
            Err(error)
                if crate::file_lock::is_lock_busy(&*error) && std::time::Instant::now() < until =>
            {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            result => return result,
        }
    }
}

pub(crate) fn run() -> Result<(), Box<dyn std::error::Error>> {
    // Diagnostics measure startup from here.
    let command_started = std::time::Instant::now();
    // A hook answers a tool call that is waiting: skip the scanner's startup
    // work (executable hashing, full argument parsing) and use the hooks' own
    // exit codes.
    #[cfg(feature = "hooks")]
    if std::env::args_os().nth(1).is_some_and(|arg| arg == "hooks") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        std::process::exit(hooks::exit_code(&args));
    }
    let command = Args::command();
    let args = Args::from_arg_matches(&command.get_matches())?;
    let runtime = command_runtime(&args.command, observe_runtime);

    match args.command {
        Command::Scan(ScanCommandArgs {
            execution,
            once,
            interval_seconds,
            iterations,
            fail_on_source_errors,
            splunk_hec_endpoint,
            splunk_hec_token,
            backfill,
            rebuild_baselines,
            max_sources,
            history,
            diagnostics,
            diagnostics_path,
        }) => {
            let runtime = runtime.as_ref().expect("scan runtime was selected");
            let mut prepared = execution.prepare(
                SplunkCliOverrides {
                    endpoint: splunk_hec_endpoint.as_deref(),
                    token: splunk_hec_token.as_deref(),
                },
                crate::settings::CliSettings {
                    diagnostics: diagnostics_categories(&diagnostics),
                    diagnostics_path,
                    ..Default::default()
                },
            )?;
            if !once && interval_seconds.is_none() {
                return Err("scan requires --once or --interval-seconds".into());
            }
            prepared.activate(&runtime.value)?;
            let diagnostics_categories = prepared.settings.diagnostics_categories();
            let diagnostics_path = crate::diagnostics::resolve_path(
                prepared.settings.diagnostics_path(),
                &prepared.state_path,
            );
            let scan_config = scan::ScanConfig {
                execution: prepared.config(&runtime.value),
                backfill,
                history: history.is_some(),
                rebuild_baselines,
                fail_on_source_errors,
                max_sources,
                large_sources: None,
                diagnostics: diagnostics_categories
                    .any()
                    .then_some(scan::ScanDiagnosticsOptions {
                        categories: diagnostics_categories,
                        path: &diagnostics_path,
                        command: if once {
                            scan::ScanCommand::ScanOnce
                        } else {
                            scan::ScanCommand::ScanInterval
                        },
                        command_started,
                    }),
            };
            if once {
                let failures = scan::run_scan_once(scan_config)?;
                if fail_on_source_errors && !failures.is_empty() {
                    return Err(Box::new(scan::SourceFailures(failures)));
                }
            } else {
                let interval =
                    interval_seconds.ok_or("scan requires --once or --interval-seconds")?;
                scan::run_scan_loop(
                    scan_config,
                    iterations,
                    std::time::Duration::from_secs(interval),
                )?;
            }
        }
        Command::Commands => commands::run()?,
        Command::Discover(args) => discover::run(args)?,
        Command::Investigate(args) => investigate::run(args)?,
        #[cfg(feature = "hooks")]
        Command::Hooks { args } => std::process::exit(hooks::exit_code(&args)),
        Command::Cursor { command } => cursor::run(command)?,
        Command::Delivery { command } => match command {
            DeliveryCommand::RetryBlocked {
                outbox_path,
                sink,
                given_up,
            } => {
                // No scan sends or takes in events meanwhile.
                let lock = wait_for_outbox(&outbox_path)?;
                let mut outbox = crate::sink::outbox::Outbox::open(&outbox_path)?;
                if !outbox.sends_to(&sink)? {
                    eprintln!(
                        "warning: the last scan had no durable sink of this name, so nothing is released"
                    );
                }
                let now = crate::sink::outbox::unix_millis();
                let told = if given_up {
                    let release = outbox.release_given_up_for_sink(&sink, now)?;
                    format!(
                        "released_given_up={} refused_for_good={}",
                        release.released, release.refused
                    )
                } else {
                    let released = outbox.release_blocked_for_sink(&sink, now)?;
                    format!("released_blocked={released}")
                };
                lock.verify_lock()?;
                println!("{told}");
            }
        },
        Command::Rules { command } => match command {
            RulesCommand::List {
                verbose,
                include_disabled,
                config,
            } => {
                let resolution = config.resolve_rule_set()?;
                let provenance = resolution
                    .diagnostics
                    .provenance
                    .iter()
                    .map(|entry| (entry.id.as_str(), entry))
                    .collect::<std::collections::BTreeMap<_, _>>();
                // The enabled rules in compiled order, from the view the
                // embedding effective configuration also reports; with
                // `--include-disabled`, disabled rules and chains too.
                for effective in resolution.effective_definitions() {
                    let rule = effective.definition;
                    let is_rule = rule.kind() == crate::rules::DefinitionKind::Rule;
                    let listed = if include_disabled {
                        is_rule || !effective.enabled
                    } else {
                        is_rule && effective.enabled
                    };
                    if !listed {
                        continue;
                    }
                    let (category, severity) = (
                        rule.category().unwrap_or_default(),
                        rule.severity().unwrap_or_default(),
                    );
                    let source = provenance
                        .get(rule.id())
                        .map(|entry| opaque_identifier("rule-source", &entry.winner))
                        .unwrap_or_else(|| "-".to_string());
                    let replaced = provenance
                        .get(rule.id())
                        .map(|entry| {
                            entry
                                .replaced_sources
                                .iter()
                                .map(|source| opaque_identifier("rule-source", source))
                                .collect::<Vec<_>>()
                                .join(",")
                        })
                        .unwrap_or_default();
                    // A chain has no category or severity.
                    let (category, severity) = if is_rule {
                        (
                            terminal_rule_category(category),
                            terminal_rule_severity(severity),
                        )
                    } else {
                        ("-".to_owned(), "-".to_owned())
                    };
                    let mut line = format!(
                        "{}\t{category}\t{severity}\t{}\t{}",
                        terminal_rule_identifier(rule.id()),
                        rule.score(),
                        effective.enabled
                    );
                    if verbose {
                        line.push_str(&format!("\t{source}\t{replaced}"));
                    }
                    if include_disabled {
                        line.push_str(&format!(
                            "\t{}\t{}",
                            if is_rule { "rule" } else { "chain" },
                            disabled_by_name(effective.disabled_by)
                        ));
                    }
                    println!("{line}");
                }
            }
            RulesCommand::Validate { config } => {
                let resolution = config.resolve_rule_set()?;
                let diagnostics = rule_diagnostics_value(&resolution.diagnostics);
                let allowlists = crate::config::discover_allowlists(
                    &config.local_config.config_dirs,
                    config.local_config.no_local_config,
                );
                println!(
                    "{}",
                    serde_json::to_string(&serde_json::json!({
                        "status": "ok",
                        "rule_count": resolution.rule_set.rule_count(),
                        "policy": resolution.rule_set.policy_name().map(|name| opaque_identifier("policy", name)),
                        "sources": diagnostics["sources"],
                        "provenance": diagnostics["provenance"],
                        "packages": diagnostics["packages"],
                        "notices": rule_notices(&resolution.rule_set)?
                            .into_iter()
                            .map(|notice| notice_json(&notice.rule_id, notice.kind, &notice.message))
                            .chain(allowlists.iter().flat_map(|path| allowlist_notices(path)))
                            .collect::<Vec<_>>(),
                    }))?
                );
            }
            RulesCommand::Catalog { config } => {
                let (inputs, scoring) = config.rule_inputs_with_scoring()?;
                let document = inputs
                    .resolve()?
                    .into_pipeline(scoring.0)
                    .and_then(|pipeline| {
                        pipeline.rule_catalog_document(
                            &telltale_core::DetailedEvaluationOptions::default(),
                        )
                    })
                    .map_err(|error| pipeline_failure("rules catalog", &error))?;
                println!("{}", serde_json::to_string(&document)?);
            }
            RulesCommand::Show { name, config } => {
                let resolution = config.resolve_rule_set()?;
                print!("{}", show_rule(&resolution, &name)?);
            }
            RulesCommand::Test { fixture, config } => {
                let (inputs, scoring) = config.rule_inputs_with_scoring()?;
                let resolution = inputs.resolve()?;
                let source = Source {
                    client: ClientId::Codex,
                    kind: SourceKind::Jsonl,
                    source_id: "codex.sessions".to_string(),
                    path: fixture,
                };
                let evaluate = coverage::fixture_evaluator(&resolution.rule_set, scoring)?;
                let result =
                    evaluate(&source).map_err(|error| format!("rules test failed: {error}"))?;
                let matches = result.events
                    .iter()
                    .filter(|event| event.event_type == "detection")
                    .map(|event| {
                        serde_json::json!({
                            "session_id": terminal_session_id(&event.session_id),
                            "severity": event.severity,
                            "risk_score": event.risk_score,
                            "rule_ids": event.rule_ids.iter().map(|value| terminal_identifier("rule", value)).collect::<Vec<_>>(),
                            "categories": event.categories.iter().map(|value| terminal_identifier("category", value)).collect::<Vec<_>>(),
                        })
                    })
                    .collect::<Vec<_>>();
                println!(
                    "{}",
                    serde_json::to_string(&serde_json::json!({
                        "match_count": matches.len(),
                        "matches": matches,
                    }))?
                );
            }
            RulesCommand::Coverage { root, config } => {
                let (inputs, scoring) = config.rule_inputs_with_scoring()?;
                coverage::run_rules_coverage(
                    &root,
                    &crate::host_environment::discovery_root(&root),
                    &inputs,
                    scoring,
                )?;
            }
            RulesCommand::ExportDefault { output, force } => {
                run_rules_export_default(output.as_deref(), force)?;
            }
        },
        Command::Config { command } => match command {
            ConfigCommand::Validate { config } => run_config_validate(&config)?,
            ConfigCommand::Show { local_config } => {
                let settings = local_config.load_settings(Default::default())?;
                println!(
                    "{}",
                    serde_json::to_string(&serde_json::json!({
                        // Private roots sanitize to one marker, so each file
                        // carries the path hash that `source` refers to.
                        "files": settings.files().iter().map(|path| serde_json::json!({
                            "path": display_path(Some(path)),
                            "path_hash": path_hash(path),
                        })).collect::<Vec<_>>(),
                        "settings": settings.to_json(),
                    }))?
                );
            }
            ConfigCommand::Provenance {
                config,
                emit_activity,
                emit_session_risk_summary,
                baseline_deviation_scoring,
                install_inventory_interval_seconds,
                install_inventory_disabled,
            } => run_config_provenance(ConfigProvenanceArgs {
                config: &config,
                emit_activity,
                emit_session_risk_summary,
                baseline_deviation_scoring,
                install_inventory_interval_seconds,
                install_inventory_disabled,
            })?,
        },
        Command::Watch(WatchCommandArgs {
            execution,
            iterations,
            initial_scan,
            debounce_ms,
            min_scan_interval_ms,
            exit_on_stdin_close,
        }) => {
            let runtime = runtime.as_ref().expect("watch runtime was selected");
            let mut prepared = execution.prepare(
                SplunkCliOverrides::default(),
                crate::settings::CliSettings {
                    watch_debounce_ms: debounce_ms,
                    watch_min_scan_interval_ms: min_scan_interval_ms,
                    ..Default::default()
                },
            )?;
            let watch_roots = scan::watch::validate_watch_roots(prepared.config(&runtime.value))?;
            prepared.activate(&runtime.value)?;
            let watch_config = scan::watch::WatchConfig {
                execution: prepared.config(&runtime.value),
                trigger: scan::watch::WatchTriggerConfig {
                    iterations,
                    initial_scan,
                    exit_on_stdin_close,
                    debounce: std::time::Duration::from_millis(
                        prepared.settings.watch_debounce_ms.value,
                    ),
                    min_scan_interval: std::time::Duration::from_millis(
                        prepared.settings.watch_min_scan_interval_ms.value,
                    ),
                },
            };
            scan::watch::run_watch(watch_config, watch_roots)?;
        }
        Command::Status {
            path_profile,
            log_path,
            state_path,
            outbox_path,
            local_config,
        } => {
            let home = match path_profile {
                CliPathProfile::User => crate::host_environment::user_home(),
                CliPathProfile::System | CliPathProfile::Project => None,
            };
            let path_profile = path_profile.into();
            let path_defaults = crate::host_environment::path_defaults();
            let log_path = paths::resolve_log_path(path_profile, log_path, &path_defaults);
            let state_path = paths::resolve_state_path(path_profile, state_path, &path_defaults);
            let durable_health = outbox_path
                .as_deref()
                .map(|path| crate::sink::durable_health_json_from_path(path, &[]))
                .unwrap_or_else(|| {
                    serde_json::json!({
                        "mode": "not_configured",
                        "sinks": {},
                    })
                });
            let configuration = check_configuration(local_config, &log_path);
            scan::run_status(
                &log_path,
                &state_path,
                durable_health,
                home.as_deref(),
                configuration,
            )?;
        }
        Command::Export {
            path_profile,
            log_path,
            severities,
            clients,
            session_ids,
            rule_ids,
            since,
            until,
            format,
            correlate,
            timeline,
        } => {
            let log_path = paths::resolve_log_path(
                path_profile.into(),
                log_path,
                &crate::host_environment::path_defaults(),
            );
            // Correlation events carry Event 3 severity bands.
            let risk_thresholds = if correlate {
                LocalConfigCliArgs::default()
                    .load_settings(Default::default())?
                    .risk_thresholds()
            } else {
                Default::default()
            };
            export::run_export(export::ExportConfig {
                log_path: &log_path,
                severities: &severities,
                clients: &clients,
                session_ids: &session_ids,
                rule_ids: &rule_ids,
                since: since.as_deref(),
                until: until.as_deref(),
                format,
                correlate,
                timeline,
                risk_thresholds,
            })?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests;
