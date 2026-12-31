//! Operator settings: each setting is defined once, with its default, its
//! validation, and the file key and any environment variable or flag that set
//! it.
//!
//! Precedence, lowest to highest: compiled defaults, `settings.d/*.yaml` in
//! config-root order (sorted within a root, so a later file wins per key),
//! `TELLTALE_*` environment variables, then explicit CLI flags. Settings are
//! resolved once when a command starts; a service restart applies changes.
//! Values that constrain each other, such as the risk threshold order, are
//! checked after the merge and before anything is activated.

use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use telltale_schema::yaml_limits::check_yaml_nesting;

use serde::Deserialize;
use telltale_detect::v2::SessionScoring;
use telltale_schema::clients::ClientId;
use telltale_schema::event::{OperationalAlertConfig, path_hash};
use telltale_schema::scoring::RiskThresholds;

use crate::config::shown_name;
use crate::sink::RotationConfig;

const SUPPORTED_SETTINGS_VERSION: u32 = 1;
/// Settings files are small; a larger file is rejected before it is parsed.
const MAX_SETTINGS_FILE_BYTES: u64 = 64 * 1024;
/// The largest `scan.max_source_bytes`: what is read at most of a JSONL source.
const MAX_SCAN_SOURCE_BYTES: u64 = telltale_sources::acquisition::MAX_LARGE_SOURCE_BYTES as u64;

/// An environment value that does not parse. The message names only the
/// variable, so it is safe wherever errors must stay bounded.
#[derive(Debug)]
pub(crate) struct InvalidEnvironment {
    name: &'static str,
    expected: &'static str,
}

impl std::fmt::Display for InvalidEnvironment {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "invalid {}: expected {}",
            self.name, self.expected
        )
    }
}

impl std::error::Error for InvalidEnvironment {}

#[derive(Debug)]
pub(crate) enum Origin {
    Default,
    File(PathBuf),
    Environment(&'static str),
    Cli(&'static str),
}

impl Origin {
    /// Where a value came from, for an error message.
    fn describe(&self) -> String {
        match self {
            Origin::Default => "default".to_string(),
            Origin::File(path) => format!("settings file {}", shown_name(path)),
            Origin::Environment(name) | Origin::Cli(name) => name.to_string(),
        }
    }
}

#[derive(Debug)]
pub(crate) struct Setting<T> {
    pub(crate) value: T,
    default: T,
    origin: Origin,
}

impl<T: Clone> Setting<T> {
    fn new(default: T) -> Self {
        Self {
            value: default.clone(),
            default,
            origin: Origin::Default,
        }
    }

    fn set(&mut self, value: Option<T>, origin: Origin) {
        if let Some(value) = value {
            self.value = value;
            self.origin = origin;
        }
    }
}

impl<T: Clone + EnvValue> Setting<T> {
    fn set_env(
        &mut self,
        env: &dyn Fn(&str) -> Option<String>,
        name: &'static str,
    ) -> Result<(), InvalidEnvironment> {
        let value = match env(name) {
            Some(raw) if !raw.trim().is_empty() => {
                Some(T::parse_env(&raw).ok_or(InvalidEnvironment {
                    name,
                    expected: T::EXPECTED,
                })?)
            }
            _ => None,
        };
        self.set(value, Origin::Environment(name));
        Ok(())
    }
}

pub(crate) trait EnvValue: Sized {
    const EXPECTED: &'static str;
    fn parse_env(raw: &str) -> Option<Self>;
}

impl EnvValue for bool {
    const EXPECTED: &'static str = "0, 1, false, true, off, on, no, or yes";
    fn parse_env(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "0" | "false" | "off" | "no" => Some(false),
            "1" | "true" | "on" | "yes" => Some(true),
            _ => None,
        }
    }
}

macro_rules! env_integer {
    ($($ty:ty),*) => {$(
        impl EnvValue for $ty {
            const EXPECTED: &'static str = "a non-negative integer";
            // Not trimmed: a padded value that earlier releases ignored fails
            // instead of silently taking effect.
            fn parse_env(raw: &str) -> Option<Self> {
                raw.parse().ok()
            }
        }
    )*};
}
env_integer!(u32, u64, usize);

/// A path setting: any non-blank value, taken as written (no `~` expansion).
impl EnvValue for Option<PathBuf> {
    const EXPECTED: &'static str = "a path";
    fn parse_env(raw: &str) -> Option<Self> {
        Some(Some(PathBuf::from(raw)))
    }
}

/// Declares each `settings.d` setting once: its field, type and default, its
/// file key (also its `config show` key, after `prefix`), any environment
/// variable, and `show hashed` for a path that `config show` lists only as its
/// hash. It generates the struct with `extra` fields after the settings, its
/// `Default`, and the per-key merge of one document (`apply_keys`), of the
/// environment (`apply_environment_keys`) and the `config show` entries
/// (`extend_json`). `defaults` binds names the default expressions use.
macro_rules! settings {
    (
        $vis:vis struct $name:ident: $section:ty, prefix $prefix:literal {
            defaults { $($binding:tt)* }
            extra {
                $($(#[cfg($cfg:meta)])? $extra_vis:vis $extra:ident: $extra_ty:ty = $extra_default:expr,)*
            }
            $(
                $field_vis:vis $field:ident: $ty:ty = $default:expr,
                    key $first:ident $(. $rest:ident)* $(, env $env:expr)? $(, show $show:ident)?;
            )*
        }
    ) => {
        #[derive(Debug)]
        $vis struct $name {
            $($field_vis $field: Setting<$ty>,)*
            $($(#[cfg($cfg)])? $extra_vis $extra: $extra_ty,)*
        }

        impl Default for $name {
            fn default() -> Self {
                $($binding)*
                Self {
                    $($field: Setting::new($default),)*
                    $($(#[cfg($cfg)])? $extra: $extra_default,)*
                }
            }
        }

        impl $name {
            pub(in crate::settings) fn apply_keys(&mut self, document: &mut $section, path: &Path) {
                $(
                    self.$field.set(
                        document.$first$(.$rest)*.take().map(Into::into),
                        Origin::File(path.to_path_buf()),
                    );
                )*
            }

            fn apply_environment_keys(
                &mut self,
                env: &dyn Fn(&str) -> Option<String>,
            ) -> Result<(), InvalidEnvironment> {
                $($(self.$field.set_env(env, $env)?;)?)*
                Ok(())
            }

            pub(in crate::settings) fn extend_json(&self, map: &mut serde_json::Map<String, serde_json::Value>) {
                $(
                    map.insert(
                        concat!($prefix, stringify!($first) $(, ".", stringify!($rest))*).to_owned(),
                        settings!(@show &self.$field $(, $show)?),
                    );
                )*
            }
        }
    };
    (@show $setting:expr) => { entry($setting) };
    (@show $setting:expr, hashed) => { path_entry($setting) };
}

/// Flags that override settings for one invocation.
#[derive(Clone, Debug, Default)]
pub(crate) struct CliSettings {
    pub(crate) no_community_rules: bool,
    pub(crate) log_rotate_max_size: Option<u64>,
    pub(crate) log_rotate_keep: Option<usize>,
    pub(crate) log_rotate_disabled: bool,
    pub(crate) install_inventory_interval_seconds: Option<u64>,
    pub(crate) install_inventory_disabled: bool,
    pub(crate) health_heartbeat_interval_seconds: Option<u64>,
    pub(crate) emit_activity: bool,
    pub(crate) emit_session_risk_summary: bool,
    pub(crate) baseline_deviation_scoring: bool,
    pub(crate) watch_debounce_ms: Option<u64>,
    pub(crate) watch_min_scan_interval_ms: Option<u64>,
    /// Categories named by `scan --diagnostics`; it can only turn them on.
    pub(crate) diagnostics: crate::diagnostics::Categories,
    pub(crate) diagnostics_path: Option<PathBuf>,
    /// Replaces the settings' list when it names any.
    pub(crate) experimental_clients: Vec<ClientId>,
}

settings! {
    pub(crate) struct Settings: SettingsDocument, prefix "" {
        defaults {
            let thresholds = RiskThresholds::default();
            let alerts = OperationalAlertConfig::default();
            let rotation = RotationConfig::default();
        }
        extra {
            files: Vec<PathBuf> = Vec::new(),
            pub(crate) tokenization: TokenizationSettings = TokenizationSettings::default(),
            #[cfg(feature = "hooks")]
            pub(crate) hooks: HooksSettings = HooksSettings::default(),
        }
        pub(crate) community_rules: bool = true,
            key rules.community, env "TELLTALE_COMMUNITY_RULES";
        pub(crate) process_chain: bool = true,
            key detections.process_chain, env "TELLTALE_PROCESS_CHAIN_DETECTIONS";
        related_session_scoring: bool = false,
            key detections.related_session_scoring,
            env "TELLTALE_RELATED_SESSION_SCORING";
        risk_low: u32 = thresholds.low,
            key risk_thresholds.low, env "TELLTALE_RISK_THRESHOLD_LOW";
        risk_medium: u32 = thresholds.medium,
            key risk_thresholds.medium, env "TELLTALE_RISK_THRESHOLD_MEDIUM";
        risk_high: u32 = thresholds.high,
            key risk_thresholds.high, env "TELLTALE_RISK_THRESHOLD_HIGH";
        risk_critical: u32 = thresholds.critical,
            key risk_thresholds.critical, env "TELLTALE_RISK_THRESHOLD_CRITICAL";
        max_scanner_errors: u32 = alerts.max_scanner_errors,
            key operational_alerts.max_scanner_errors, env "TELLTALE_OP_ALERT_MAX_SCANNER_ERRORS";
        max_scan_duration_ms: u64 = alerts.max_scan_duration_ms,
            key operational_alerts.max_scan_duration_ms, env "TELLTALE_OP_ALERT_MAX_SCAN_DURATION_MS";
        log_rotate_max_size: u64 = rotation.max_size_bytes,
            key log_rotation.max_size_bytes, env "TELLTALE_LOG_ROTATE_MAX_SIZE";
        log_rotate_keep: usize = rotation.keep,
            key log_rotation.keep, env "TELLTALE_LOG_ROTATE_KEEP";
        install_inventory: bool = true,
            key install_inventory.enabled;
        install_inventory_interval_seconds: u64 =
            telltale_core::DEFAULT_INSTALL_INVENTORY_INTERVAL_SECONDS,
            key install_inventory.interval_seconds,
            env "TELLTALE_INSTALL_INVENTORY_INTERVAL_SECONDS";
        health_heartbeat_interval_seconds: u64 = 0,
            key events.health_heartbeat_interval_seconds,
            env "TELLTALE_HEALTH_HEARTBEAT_INTERVAL_SECONDS";
        pub(crate) emit_activity: bool = false,
            key events.emit_activity;
        pub(crate) emit_session_risk_summary: bool = false,
            key events.emit_session_risk_summary;
        pub(crate) baseline_deviation_scoring: bool = false,
            key events.baseline_deviation_scoring;
        pub(crate) watch_debounce_ms: u64 = 500,
            key watch.debounce_ms;
        pub(crate) watch_min_scan_interval_ms: u64 = 10_000,
            key watch.min_scan_interval_ms;
        // Admission is a settings-file choice only; no variable sets it.
        scan_max_source_bytes: Option<u64> = None,
            key scan.max_source_bytes;
        // Checked after the merge (`check_experimental_clients`).
        experimental_clients: Vec<String> = Vec::new(),
            key scan.experimental_clients;
        diagnostics_scan_phases: bool = false,
            key diagnostics.scan_phases, env "TELLTALE_DIAGNOSTICS_SCAN_PHASES";
        diagnostics_process_resources: bool = false,
            key diagnostics.process_resources, env "TELLTALE_DIAGNOSTICS_PROCESS_RESOURCES";
        diagnostics_path: Option<PathBuf> = None,
            key diagnostics.path, env "TELLTALE_DIAGNOSTICS_PATH", show hashed;
    }
}

/// `settings.d` document, version 1. Every key is optional.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsDocument {
    version: u32,
    #[serde(default)]
    rules: RulesSection,
    #[serde(default)]
    detections: DetectionsSection,
    #[serde(default)]
    risk_thresholds: RiskThresholdsSection,
    #[serde(default)]
    operational_alerts: OperationalAlertsSection,
    #[serde(default)]
    log_rotation: LogRotationSection,
    #[serde(default)]
    install_inventory: InstallInventorySection,
    #[serde(default)]
    events: EventsSection,
    #[serde(default)]
    watch: WatchSection,
    #[serde(default)]
    scan: ScanSection,
    #[serde(default)]
    diagnostics: DiagnosticsSection,
    /// Experimental; see `tokenization`.
    #[serde(default)]
    tokenization: Option<tokenization::TokenizationSection>,
    #[cfg(feature = "hooks")]
    #[serde(default)]
    hooks: HooksSection,
    /// A build without hooks accepts and ignores the section, so one
    /// `settings.d` serves both builds.
    #[cfg(not(feature = "hooks"))]
    #[serde(default)]
    #[allow(dead_code)]
    hooks: Option<serde::de::IgnoredAny>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RulesSection {
    community: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct DetectionsSection {
    process_chain: Option<bool>,
    related_session_scoring: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RiskThresholdsSection {
    low: Option<u32>,
    medium: Option<u32>,
    high: Option<u32>,
    critical: Option<u32>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct OperationalAlertsSection {
    max_scanner_errors: Option<u32>,
    max_scan_duration_ms: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct LogRotationSection {
    max_size_bytes: Option<u64>,
    keep: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallInventorySection {
    enabled: Option<bool>,
    interval_seconds: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct EventsSection {
    emit_activity: Option<bool>,
    emit_session_risk_summary: Option<bool>,
    baseline_deviation_scoring: Option<bool>,
    health_heartbeat_interval_seconds: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct WatchSection {
    debounce_ms: Option<u64>,
    min_scan_interval_ms: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanSection {
    max_source_bytes: Option<u64>,
    /// A list replaces the one before it as a whole.
    experimental_clients: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct DiagnosticsSection {
    scan_phases: Option<bool>,
    process_resources: Option<bool>,
    path: Option<PathBuf>,
}

/// Discover and resolve settings for this command. Callers pass the
/// validated Event 3 risk thresholds to each projection explicitly.
pub(crate) fn load(
    config_dirs: &[PathBuf],
    no_local_config: bool,
    cli: &CliSettings,
) -> Result<Settings, Box<dyn std::error::Error>> {
    load_observing_files(config_dirs, no_local_config, cli, |_, _| {})
}

pub(crate) fn load_observing_files(
    config_dirs: &[PathBuf],
    no_local_config: bool,
    cli: &CliSettings,
    observe: impl FnMut(&Path, &[u8]),
) -> Result<Settings, Box<dyn std::error::Error>> {
    let files = crate::config::discover_settings_files(config_dirs, no_local_config)?;
    let settings = resolve_observing_files(
        &files,
        &|name| std::env::var_os(name).map(|value| value.to_string_lossy().into_owned()),
        cli,
        observe,
    )?;
    Ok(settings)
}

/// Open a settings file without waiting on it: discovery checked the type,
/// but the entry can change before the open, and a FIFO would block the
/// command (for a hook, before it can answer). The handle must be a regular
/// file.
fn open_settings_file(path: &Path) -> std::io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(file)
}

#[cfg(test)]
fn resolve(
    files: &[PathBuf],
    env: &dyn Fn(&str) -> Option<String>,
    cli: &CliSettings,
) -> Result<Settings, Box<dyn std::error::Error>> {
    resolve_observing_files(files, env, cli, |_, _| {})
}

fn resolve_observing_files(
    files: &[PathBuf],
    env: &dyn Fn(&str) -> Option<String>,
    cli: &CliSettings,
    mut observe: impl FnMut(&Path, &[u8]),
) -> Result<Settings, Box<dyn std::error::Error>> {
    let mut settings = Settings {
        files: files.to_vec(),
        ..Settings::default()
    };
    for path in files {
        let mut bytes = Vec::new();
        open_settings_file(path)
            .and_then(|file| {
                file.take(MAX_SETTINGS_FILE_BYTES + 1)
                    .read_to_end(&mut bytes)
            })
            .map_err(|err| format!("could not read settings file {}: {err}", shown_name(path)))?;
        if bytes.len() as u64 > MAX_SETTINGS_FILE_BYTES {
            return Err(format!(
                "settings file {} exceeds {MAX_SETTINGS_FILE_BYTES} bytes",
                shown_name(path)
            )
            .into());
        }
        let text = std::str::from_utf8(&bytes)
            .map_err(|err| format!("invalid settings file {}: {err}", shown_name(path)))?;
        check_yaml_nesting(text.as_bytes())
            .map_err(|err| format!("invalid settings file {}: {err}", shown_name(path)))?;
        let document: SettingsDocument = serde_yaml::from_str(text)
            .map_err(|err| format!("invalid settings file {}: {err}", shown_name(path)))?;
        if document.version != SUPPORTED_SETTINGS_VERSION {
            return Err(format!(
                "settings file {}: version {} is not supported by this Telltale build (expected {SUPPORTED_SETTINGS_VERSION})",
                shown_name(path),
                document.version
            )
            .into());
        }
        observe(path, &bytes);
        settings.apply_document(document, path);
    }
    settings.apply_environment(env)?;
    settings.apply_cli(cli);
    settings.check_risk_threshold_order()?;
    settings.check_scan_max_source_bytes()?;
    settings.check_experimental_clients()?;
    settings.tokenization.check()?;
    Ok(settings)
}

impl Settings {
    fn apply_document(&mut self, mut document: SettingsDocument, path: &Path) {
        self.apply_keys(&mut document, path);
        self.tokenization
            .apply_document(document.tokenization, path);
        #[cfg(feature = "hooks")]
        self.hooks.apply_keys(&mut document.hooks, path);
    }

    fn apply_environment(
        &mut self,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<(), InvalidEnvironment> {
        self.apply_environment_keys(env)?;
        #[cfg(feature = "hooks")]
        self.hooks.apply_environment(env)?;
        Ok(())
    }

    fn apply_cli(&mut self, cli: &CliSettings) {
        self.community_rules.set(
            cli.no_community_rules.then_some(false),
            Origin::Cli("--no-community-rules"),
        );
        self.log_rotate_max_size.set(
            cli.log_rotate_max_size,
            Origin::Cli("--log-rotate-max-size"),
        );
        self.log_rotate_keep
            .set(cli.log_rotate_keep, Origin::Cli("--log-rotate-keep"));
        self.log_rotate_max_size.set(
            cli.log_rotate_disabled.then_some(0),
            Origin::Cli("--log-rotate-disabled"),
        );
        self.install_inventory_interval_seconds.set(
            cli.install_inventory_interval_seconds,
            Origin::Cli("--install-inventory-interval-seconds"),
        );
        self.install_inventory.set(
            cli.install_inventory_disabled.then_some(false),
            Origin::Cli("--install-inventory-disabled"),
        );
        self.health_heartbeat_interval_seconds.set(
            cli.health_heartbeat_interval_seconds,
            Origin::Cli("--health-heartbeat-interval-seconds"),
        );
        // These flags can only turn their settings on.
        self.emit_activity.set(
            cli.emit_activity.then_some(true),
            Origin::Cli("--emit-activity"),
        );
        self.emit_session_risk_summary.set(
            cli.emit_session_risk_summary.then_some(true),
            Origin::Cli("--emit-session-risk-summary"),
        );
        self.baseline_deviation_scoring.set(
            cli.baseline_deviation_scoring.then_some(true),
            Origin::Cli("--baseline-deviation-scoring"),
        );
        self.watch_debounce_ms
            .set(cli.watch_debounce_ms, Origin::Cli("--debounce-ms"));
        self.watch_min_scan_interval_ms.set(
            cli.watch_min_scan_interval_ms,
            Origin::Cli("--min-scan-interval-ms"),
        );
        self.diagnostics_scan_phases.set(
            cli.diagnostics.scan_phases.then_some(true),
            Origin::Cli("--diagnostics"),
        );
        self.diagnostics_process_resources.set(
            cli.diagnostics.process_resources.then_some(true),
            Origin::Cli("--diagnostics"),
        );
        self.diagnostics_path.set(
            cli.diagnostics_path.clone().map(Some),
            Origin::Cli("--diagnostics-path"),
        );
        let experimental = cli.experimental_clients.iter();
        self.experimental_clients.set(
            (!cli.experimental_clients.is_empty())
                .then(|| experimental.map(|id| id.as_str().to_owned()).collect()),
            Origin::Cli("--experimental-client"),
        );
    }

    /// Severity bands are checked from critical down, so a lower threshold
    /// above a higher one silently relabels scores. The check runs on the
    /// merged values: each source can be valid alone and still invert them.
    /// Equal thresholds are allowed; they only empty a band.
    ///
    /// The error names the first inverted pair and where each value came
    /// from. It stays short because the binary bounds diagnostics, and it
    /// names a file by its escaped basename because full paths are redacted
    /// there.
    fn check_risk_threshold_order(&self) -> Result<(), String> {
        let thresholds = [
            ("low", &self.risk_low),
            ("medium", &self.risk_medium),
            ("high", &self.risk_high),
            ("critical", &self.risk_critical),
        ];
        let Some(pair) = thresholds
            .windows(2)
            .find(|pair| pair[0].1.value > pair[1].1.value)
        else {
            return Ok(());
        };
        let describe = |(name, setting): (&str, &Setting<u32>)| {
            format!("{name}={} ({})", setting.value, setting.origin.describe())
        };
        Err(format!(
            "invalid risk thresholds: {} is above {}; expected low <= medium <= high <= critical",
            describe(pair[0]),
            describe(pair[1]),
        ))
    }

    /// An admission limit of zero would defer every source, and one above the
    /// read limit would only defer sources that are read in part.
    fn check_scan_max_source_bytes(&self) -> Result<(), String> {
        let setting = &self.scan_max_source_bytes;
        match setting.value {
            Some(bytes) if bytes == 0 || bytes > MAX_SCAN_SOURCE_BYTES => Err(format!(
                "invalid scan.max_source_bytes: {bytes} ({}); expected 1 to {MAX_SCAN_SOURCE_BYTES} bytes, or unset for no admission limit",
                setting.origin.describe()
            )),
            _ => Ok(()),
        }
    }

    fn check_experimental_clients(&self) -> Result<(), String> {
        let setting = &self.experimental_clients;
        for name in &setting.value {
            crate::cli::parse_experimental_client_id(name).map_err(|error| {
                format!(
                    "invalid scan.experimental_clients ({}): {error}",
                    setting.origin.describe()
                )
            })?;
        }
        Ok(())
    }

    /// The experimental clients `scan` and `watch` read, each once.
    pub(crate) fn experimental_clients(&self) -> Vec<ClientId> {
        let names = self.experimental_clients.value.iter();
        let clients = names.filter_map(|name| ClientId::from_name(name));
        clients.collect::<BTreeSet<_>>().into_iter().collect()
    }

    pub(crate) fn files(&self) -> &[PathBuf] {
        &self.files
    }

    pub(crate) fn session_scoring(&self) -> SessionScoring {
        match self.related_session_scoring.value {
            true => SessionScoring::Related,
            false => SessionScoring::Additive,
        }
    }

    pub(crate) fn risk_thresholds(&self) -> RiskThresholds {
        RiskThresholds {
            low: self.risk_low.value,
            medium: self.risk_medium.value,
            high: self.risk_high.value,
            critical: self.risk_critical.value,
        }
    }

    pub(crate) fn operational_alerts(&self) -> OperationalAlertConfig {
        OperationalAlertConfig {
            max_scanner_errors: self.max_scanner_errors.value,
            max_scan_duration_ms: self.max_scan_duration_ms.value,
        }
    }

    pub(crate) fn rotation(&self) -> RotationConfig {
        RotationConfig {
            max_size_bytes: self.log_rotate_max_size.value,
            keep: self.log_rotate_keep.value,
        }
    }

    pub(crate) fn install_inventory_interval_seconds(&self) -> Option<u64> {
        self.install_inventory
            .value
            .then_some(self.install_inventory_interval_seconds.value)
    }

    /// Seconds between liveness `health` events, or `None` when off (0).
    pub(crate) fn health_heartbeat_interval_seconds(&self) -> Option<u64> {
        let seconds = self.health_heartbeat_interval_seconds.value;
        (seconds > 0).then_some(seconds)
    }

    pub(crate) fn diagnostics_categories(&self) -> crate::diagnostics::Categories {
        crate::diagnostics::Categories {
            scan_phases: self.diagnostics_scan_phases.value,
            process_resources: self.diagnostics_process_resources.value,
        }
    }

    /// The size above which `scan` and `watch` defer a whole-file JSONL
    /// source, or `None` for no admission limit (the default).
    pub(crate) fn scan_max_source_bytes(&self) -> Option<u64> {
        self.scan_max_source_bytes.value
    }

    /// The configured diagnostics file, or `None` for the default location.
    pub(crate) fn diagnostics_path(&self) -> Option<&Path> {
        self.diagnostics_path.value.as_deref()
    }

    /// Each effective value with its default and origin, keyed by its
    /// `settings.d` path. A winning file appears only as its path hash.
    pub(crate) fn to_json(&self) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        self.extend_json(&mut map);
        self.tokenization.extend_json(&mut map);
        #[cfg(feature = "hooks")]
        self.hooks.extend_json(&mut map);
        serde_json::Value::Object(map)
    }
}

fn described<T>(
    setting: &Setting<T>,
    value: serde_json::Value,
    default: serde_json::Value,
) -> serde_json::Value {
    let (origin, source) = match &setting.origin {
        Origin::Default => ("default", None),
        Origin::File(path) => ("settings_file", Some(path_hash(path))),
        Origin::Environment(name) => ("environment", Some(name.to_string())),
        Origin::Cli(flag) => ("cli", Some(flag.to_string())),
    };
    serde_json::json!({
        "value": value,
        "default": default,
        "origin": origin,
        "source": source,
    })
}

fn entry<T: Clone + serde::Serialize>(setting: &Setting<T>) -> serde_json::Value {
    described(
        setting,
        serde_json::json!(setting.value),
        serde_json::json!(setting.default),
    )
}

/// A path appears only as its hash, like a settings file.
fn path_entry(setting: &Setting<Option<PathBuf>>) -> serde_json::Value {
    let hashed = |path: &Option<PathBuf>| serde_json::json!(path.as_deref().map(path_hash));
    described(setting, hashed(&setting.value), hashed(&setting.default))
}

mod tokenization;
pub(crate) use tokenization::{TokenizationRequest, TokenizationSettings};

#[cfg(feature = "hooks")]
use hooks_section::HooksSection;
#[cfg(feature = "hooks")]
pub(crate) use hooks_section::{HooksSettings, STATE_DIR_ENV, TELEMETRY_ENV};

/// The `hooks:` section: `telltale hooks` settings (docs/hooks/README.md).
#[cfg(feature = "hooks")]
mod hooks_section {
    use std::path::{Path, PathBuf};

    use serde::Deserialize;
    use telltale_core::hooks::config::{
        AskRoute, CommandWindow, Config, EvaluatorSettings, GrantCover, Grants, HarnessProtection,
        Mode, OnError, ReasonDetail, Thresholds, TimeWindow, Window,
    };

    use super::{
        InvalidEnvironment, LogRotationSection, Origin, RotationConfig, Setting, entry, path_entry,
    };

    /// Paths in the environment, as hooks read them when settings do not load.
    pub(crate) const STATE_DIR_ENV: &str = "TELLTALE_HOOKS_STATE_DIR";
    pub(crate) const TELEMETRY_ENV: &str = "TELLTALE_HOOKS_TELEMETRY";
    const EVALUATOR_ENV: &str = "TELLTALE_HOOKS_EVALUATOR";

    #[derive(Debug, Default, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct HooksSection {
        mode: Option<Mode>,
        on_error: Option<OnError>,
        on_unevaluable: Option<OnError>,
        reason_detail: Option<ReasonDetail>,
        ask: Option<AskRoute>,
        state_dir: Option<PathBuf>,
        telemetry_path: Option<PathBuf>,
        #[serde(default)]
        telemetry: LogRotationSection,
        self_protection_rules: Option<bool>,
        harness_protection: Option<HarnessProtection>,
        #[serde(default)]
        tamper_prevention: TamperPreventionSection,
        #[serde(default)]
        test_signatures: TestSignaturesSection,
        #[serde(default)]
        grants: GrantsSection,
        #[serde(default)]
        thresholds: ThresholdsSection,
        #[serde(default)]
        window: WindowSection,
        #[serde(default)]
        evaluator: EvaluatorSection,
    }

    #[derive(Debug, Default, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct TamperPreventionSection {
        enabled: Option<bool>,
    }

    #[derive(Debug, Default, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct TestSignaturesSection {
        enabled: Option<bool>,
    }

    #[derive(Debug, Default, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct GrantsSection {
        enabled: Option<bool>,
        covers: Option<GrantCover>,
    }

    #[derive(Debug, Default, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ThresholdsSection {
        action_ask: Option<u64>,
        action_deny: Option<u64>,
        session_ask: Option<u64>,
        session_deny: Option<u64>,
        repeated_denials: Option<u32>,
        /// Each list replaces the one before it as a whole; an empty list
        /// turns that kind of window off.
        time_windows: Option<Vec<TimeWindow>>,
        command_windows: Option<Vec<CommandWindow>>,
    }

    #[derive(Debug, Default, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct WindowSection {
        max_records: Option<usize>,
        max_bytes: Option<u64>,
        max_result_bytes: Option<usize>,
    }

    #[derive(Debug, Default, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct EvaluatorSection {
        enabled: Option<bool>,
        autostart: Option<bool>,
        idle_timeout_secs: Option<u64>,
        request_timeout_ms: Option<u64>,
        socket: Option<PathBuf>,
    }

    settings! {
        pub(crate) struct HooksSettings: HooksSection, prefix "hooks." {
            defaults {
                let config = Config::default();
            }
            // `hooks.telemetry_path` as the settings files set it, before the
            // environment: what a hook with a pinned state directory uses.
            extra {
                telemetry_path_in_files: Option<PathBuf> = None,
            }
            mode: Mode = config.mode, key mode;
            on_error: OnError = config.on_error, key on_error;
            on_unevaluable: OnError = config.on_unevaluable, key on_unevaluable;
            reason_detail: ReasonDetail = config.reason_detail, key reason_detail;
            ask: AskRoute = config.ask, key ask;
            state_dir: Option<PathBuf> = config.state_dir,
                key state_dir, env STATE_DIR_ENV, show hashed;
            telemetry_path: Option<PathBuf> = config.telemetry_path,
                key telemetry_path, env TELEMETRY_ENV, show hashed;
            telemetry_max_size_bytes: u64 = config.telemetry_rotation.max_size_bytes,
                key telemetry.max_size_bytes;
            telemetry_keep: usize = config.telemetry_rotation.keep,
                key telemetry.keep;
            pub(crate) self_protection_rules: bool = config.rules.self_protection,
                key self_protection_rules;
            pub(crate) tamper_prevention_enabled: bool = config.rules.tamper_prevention,
                key tamper_prevention.enabled;
            // Unset, it follows tamper prevention: `apply_environment`.
            pub(crate) harness_protection: HarnessProtection =
                config.rules.harness_protection(), key harness_protection;
            pub(crate) test_signatures_enabled: bool = config.rules.test_signatures,
                key test_signatures.enabled;
            grants_enabled: bool = config.grants.enabled, key grants.enabled;
            grants_covers: GrantCover = config.grants.covers, key grants.covers;
            action_ask: u64 = config.thresholds.action_ask, key thresholds.action_ask;
            action_deny: u64 = config.thresholds.action_deny, key thresholds.action_deny;
            session_ask: Option<u64> = config.thresholds.session_ask,
                key thresholds.session_ask;
            session_deny: Option<u64> = config.thresholds.session_deny,
                key thresholds.session_deny;
            repeated_denials: u32 = config.thresholds.repeated_denials,
                key thresholds.repeated_denials;
            time_windows: Vec<TimeWindow> = config.thresholds.time_windows,
                key thresholds.time_windows;
            command_windows: Vec<CommandWindow> = config.thresholds.command_windows,
                key thresholds.command_windows;
            max_records: usize = config.window.max_records, key window.max_records;
            max_bytes: u64 = config.window.max_bytes, key window.max_bytes;
            max_result_bytes: usize = config.window.max_result_bytes,
                key window.max_result_bytes;
            evaluator_enabled: bool = config.evaluator.enabled,
                key evaluator.enabled, env EVALUATOR_ENV;
            evaluator_autostart: bool = config.evaluator.autostart,
                key evaluator.autostart;
            evaluator_idle_timeout_secs: u64 = config.evaluator.idle_timeout_secs,
                key evaluator.idle_timeout_secs;
            evaluator_request_timeout_ms: u64 = config.evaluator.request_timeout_ms,
                key evaluator.request_timeout_ms;
            evaluator_socket: Option<PathBuf> = config.evaluator.socket,
                key evaluator.socket, show hashed;
        }
    }

    impl HooksSettings {
        pub(super) fn apply_environment(
            &mut self,
            env: &dyn Fn(&str) -> Option<String>,
        ) -> Result<(), InvalidEnvironment> {
            self.telemetry_path_in_files = self.telemetry_path.value.clone();
            if self.tamper_prevention_enabled.value
                && matches!(self.harness_protection.origin, Origin::Default)
            {
                self.harness_protection = Setting::new(HarnessProtection::Strict);
            }
            self.apply_environment_keys(env)
        }

        /// The configured state directory and the name of what set it: the
        /// environment variable, or `hooks.state_dir` in a settings file.
        /// `None` when neither did and the default applies.
        pub(crate) fn state_dir_source(&self) -> Option<(&'static str, PathBuf)> {
            let dir = self.state_dir.value.clone()?;
            let name = match self.state_dir.origin {
                Origin::Environment(name) | Origin::Cli(name) => name,
                Origin::Default | Origin::File(_) => "hooks.state_dir",
            };
            Some((name, dir))
        }

        /// The records file the settings files name (`None` for the
        /// default), and the one `TELLTALE_HOOKS_TELEMETRY` names when it
        /// is set.
        pub(crate) fn telemetry_path_in_files(&self) -> (Option<PathBuf>, Option<PathBuf>) {
            let environment = match self.telemetry_path.origin {
                Origin::Environment(_) => self.telemetry_path.value.clone(),
                _ => None,
            };
            (self.telemetry_path_in_files.clone(), environment)
        }

        /// The hooks configuration these settings describe. Rule content and
        /// the configuration's sources are the caller's: they come from the
        /// config folders, not from this section.
        pub(crate) fn config(&self) -> Config {
            Config {
                mode: self.mode.value,
                on_error: self.on_error.value,
                on_unevaluable: self.on_unevaluable.value,
                reason_detail: self.reason_detail.value,
                ask: self.ask.value,
                grants: Grants {
                    enabled: self.grants_enabled.value,
                    covers: self.grants_covers.value,
                    ..Grants::default()
                },
                state_dir: self.state_dir.value.clone(),
                telemetry_path: self.telemetry_path.value.clone(),
                telemetry_rotation: RotationConfig {
                    max_size_bytes: self.telemetry_max_size_bytes.value,
                    keep: self.telemetry_keep.value,
                },
                thresholds: Thresholds {
                    action_ask: self.action_ask.value,
                    action_deny: self.action_deny.value,
                    session_ask: self.session_ask.value,
                    session_deny: self.session_deny.value,
                    repeated_denials: self.repeated_denials.value,
                    time_windows: self.time_windows.value.clone(),
                    command_windows: self.command_windows.value.clone(),
                },
                window: Window {
                    max_records: self.max_records.value,
                    max_bytes: self.max_bytes.value,
                    max_result_bytes: self.max_result_bytes.value,
                },
                evaluator: EvaluatorSettings {
                    enabled: self.evaluator_enabled.value,
                    autostart: self.evaluator_autostart.value,
                    idle_timeout_secs: self.evaluator_idle_timeout_secs.value,
                    request_timeout_ms: self.evaluator_request_timeout_ms.value,
                    socket: self.evaluator_socket.value.clone(),
                },
                ..Config::default()
            }
        }
    }

    #[cfg(test)]
    mod tests;
}

#[cfg(test)]
mod tests;
