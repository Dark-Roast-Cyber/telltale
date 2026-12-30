//! Words for the settings this app knows. A setting that is not listed still
//! appears, with a label made from its key.

use crate::ui;

/// How a setting that has no value yet is entered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Empty {
    Number,
    Path,
}

#[derive(Debug)]
pub struct Known {
    pub key: &'static str,
    pub label: &'static str,
    pub help: &'static str,
    /// Allowed values with their labels, for a setting with a fixed set.
    pub choices: &'static [(&'static str, &'static str)],
    pub empty: Option<Empty>,
    pub advanced: bool,
}

const fn common(key: &'static str, label: &'static str, help: &'static str) -> Known {
    Known {
        key,
        label,
        help,
        choices: &[],
        empty: None,
        advanced: false,
    }
}

const fn advanced(key: &'static str, label: &'static str, help: &'static str) -> Known {
    Known {
        advanced: true,
        ..common(key, label, help)
    }
}

impl Known {
    const fn choices(self, choices: &'static [(&'static str, &'static str)]) -> Self {
        Self { choices, ..self }
    }

    const fn empty(self, empty: Empty) -> Self {
        Self {
            empty: Some(empty),
            ..self
        }
    }
}

/// The first key segments under one title, in page order. A segment that is
/// not listed gets a group of its own at the end.
pub static GROUPS: &[(&str, &[&str])] = &[
    ("Detection", &["rules", "detections"]),
    ("Risk levels", &["risk_thresholds"]),
    ("Events", &["events", "install_inventory"]),
    ("Scanning", &["watch", "scan", "diagnostics"]),
    ("Event log", &["log_rotation"]),
    ("Health alerts", &["operational_alerts"]),
    ("Hooks", &["hooks"]),
    ("Tokenization", &["tokenization"]),
];

const FAILURE: &[(&str, &str)] = &[("allow", "Allow"), ("ask", "Ask"), ("deny", "Deny")];

/// In page order within a group.
#[rustfmt::skip]
pub static KNOWN: &[Known] = &[
    common("rules.community", "Community rules", "Also use the community rules that come with Telltale"),
    common("detections.process_chain", "Process chains", "Detect risky programs started one from another"),
    common("detections.related_session_scoring", "Related-step scoring", "Score a session by its strongest group of related steps. Fewer reviews, and a few attacks are missed"),

    common("risk_thresholds.low", "Low", "The score at which each level starts"),
    common("risk_thresholds.medium", "Medium", ""),
    common("risk_thresholds.high", "High", ""),
    common("risk_thresholds.critical", "Critical", ""),

    common("events.emit_activity", "Activity", "Also record what agents do, not only findings"),
    common("events.emit_session_risk_summary", "Session summaries", "Record the total risk of each session"),
    common("events.health_heartbeat_interval_seconds", "Heartbeat", "Report health this often, even without changes. 0 is off."),
    common("install_inventory.enabled", "Installed agents", "Record which agents are installed"),
    advanced("install_inventory.interval_seconds", "Installed agents, every", "0 records them with every scan"),
    advanced("events.baseline_deviation_scoring", "Unusual activity", "Score what differs from earlier sessions. Needs Activity."),

    common("watch.min_scan_interval_ms", "Time between scans", "Live monitoring waits at least this long"),
    advanced("watch.debounce_ms", "Settle time", "Wait this long after a change before scanning"),
    advanced("scan.max_source_bytes", "Largest session file", "Larger files are not scanned. Empty is no limit.").empty(Empty::Number),
    advanced("diagnostics.scan_phases", "Record scan timings", "Not written by live monitoring"),
    advanced("diagnostics.process_resources", "Record resource use", "Not written by live monitoring"),
    advanced("diagnostics.path", "Diagnostics file", "").empty(Empty::Path),

    common("log_rotation.max_size_bytes", "Start a new file at", "0 keeps one file"),
    common("log_rotation.keep", "Older files kept", ""),

    common("operational_alerts.max_scanner_errors", "Scan errors", "Alert when one scan has more"),
    common("operational_alerts.max_scan_duration_ms", "Scan time", "Alert when one scan takes longer"),

    common("hooks.mode", "Mode", "Observe records risky calls. Enforce asks or denies.").choices(&[("observe", "Observe"), ("enforce", "Enforce")]),
    common("hooks.thresholds.action_ask", "Ask at score", ""),
    common("hooks.thresholds.action_deny", "Deny at score", ""),
    common("hooks.ask", "Ask through", "Who asks you about a call").choices(&[("human", "The agent's prompt"), ("model", "The model")]),
    common("hooks.grants.enabled", "Grants", "You can allow a stopped call from the agent"),
    common("hooks.self_protection_rules", "Self protection", "Notice changes to hooks and to Telltale's own files"),
    common("hooks.harness_protection", "Agent protection", "While enforcing, also stop calls that change an agent's own files or how it is started").choices(&[("monitor", "Only record"), ("standard", "Deny"), ("strict", "Ask and deny")]),
    advanced("hooks.tamper_prevention.enabled", "Tamper prevention", "Policies and overrides cannot weaken self protection"),
    advanced("hooks.grants.covers", "Calls you can allow", "").choices(&[("ask_and_deny", "Asked and denied"), ("ask", "Asked only")]),
    advanced("hooks.on_error", "Hook fails", "When Telltale itself has an error").choices(FAILURE),
    advanced("hooks.on_unevaluable", "Unreadable call", "Too large or damaged to check").choices(FAILURE),
    advanced("hooks.reason_detail", "Reasons given", "").choices(&[("full", "Rules and scores"), ("minimal", "Verdict only")]),
    advanced("hooks.thresholds.repeated_denials", "Denials before a lockout", "After these, every risky call is denied. 0 is off."),
    advanced("hooks.thresholds.session_ask", "Ask at session score", "Empty is off").empty(Empty::Number),
    advanced("hooks.thresholds.session_deny", "Deny at session score", "Empty is off").empty(Empty::Number),
    advanced("hooks.thresholds.time_windows", "Risk over time", ""),
    advanced("hooks.thresholds.command_windows", "Risk over recent calls", ""),
    advanced("hooks.window.max_records", "History records", "How much of a session is judged with a call"),
    advanced("hooks.window.max_bytes", "History size", ""),
    advanced("hooks.window.max_result_bytes", "Largest stored text", "Longer prompts and results are cut"),
    advanced("hooks.telemetry.max_size_bytes", "New records file at", "0 keeps one file"),
    advanced("hooks.telemetry.keep", "Older records files kept", ""),
    advanced("hooks.telemetry_path", "Records file", "").empty(Empty::Path),
    advanced("hooks.state_dir", "State folder", "").empty(Empty::Path),
    advanced("hooks.evaluator.enabled", "Background evaluator", "Answers hooks faster"),
    advanced("hooks.evaluator.autostart", "Start evaluator when needed", ""),
    advanced("hooks.evaluator.idle_timeout_secs", "Stop idle evaluator after", ""),
    advanced("hooks.evaluator.request_timeout_ms", "Wait for evaluator", "Then the hook decides on its own"),
    advanced("hooks.evaluator.socket", "Evaluator socket", "").empty(Empty::Path),
    advanced("hooks.test_signatures.enabled", "Test rules", "Two harmless commands that trigger ask and deny"),

    common("tokenization.enabled", "Tokenization", "Experimental. Can expose secrets that are otherwise hidden."),
    advanced("tokenization.credential_api_key", "API keys", "Replace recognized keys before detection"),
    advanced("tokenization.on_incomplete", "Values too short to replace", "").choices(&[("withhold", "Leave out"), ("pass_raw", "Use as they are")]),
    advanced("tokenization.fields", "Text covered", ""),
    advanced("tokenization.patterns", "Own patterns", ""),
];

pub fn known(key: &str) -> Option<&'static Known> {
    KNOWN.iter().find(|known| known.key == key)
}

/// Where a key goes on the page: its group, then its place in it. Unknown
/// keys come last.
pub fn rank(key: &str) -> (usize, usize) {
    let segment = segment(key);
    let group = GROUPS
        .iter()
        .position(|(_, segments)| segments.contains(&segment));
    let place = KNOWN.iter().position(|known| known.key == key);
    (group.unwrap_or(GROUPS.len()), place.unwrap_or(KNOWN.len()))
}

pub fn group(key: &str) -> String {
    let segment = segment(key);
    GROUPS
        .iter()
        .find(|(_, segments)| segments.contains(&segment))
        .map_or_else(|| ui::words(segment), |(title, _)| (*title).to_owned())
}

pub fn label(key: &str) -> String {
    if let Some(known) = known(key) {
        return known.label.to_owned();
    }
    let rest = key.split_once('.').map_or(key, |(_, rest)| rest);
    let rest = match rest.strip_suffix(".enabled") {
        Some(rest) => rest,
        None => Unit::of(key).map_or(rest, |(_, suffix)| {
            rest.strip_suffix(suffix)
                .filter(|rest| !rest.is_empty())
                .unwrap_or(rest)
        }),
    };
    ui::words(rest)
}

fn segment(key: &str) -> &str {
    key.split('.').next().unwrap_or(key)
}

/// What a number counts, from the end of its key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    Bytes,
    Milliseconds,
    Seconds,
}

impl Unit {
    fn of(key: &str) -> Option<(Self, &'static str)> {
        [
            ("_bytes", Self::Bytes),
            ("_ms", Self::Milliseconds),
            ("_seconds", Self::Seconds),
            ("_secs", Self::Seconds),
        ]
        .into_iter()
        .find(|(suffix, _)| key.ends_with(suffix))
        .map(|(suffix, unit)| (unit, suffix))
    }

    /// Larger units first.
    fn scales(self) -> &'static [(u64, &'static str)] {
        match self {
            Self::Bytes => &[(1 << 20, "MiB"), (1 << 10, "KiB"), (1, "bytes")],
            Self::Milliseconds => &[(60_000, "min"), (1_000, "s"), (1, "ms")],
            Self::Seconds => &[(3_600, "hours"), (60, "min"), (1, "s")],
        }
    }
}

/// The unit a number is shown and typed in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scale {
    pub factor: u64,
    pub suffix: &'static str,
}

/// The largest unit that shows every one of `values` without a fraction.
/// Zero fits any unit, so it does not decide.
pub fn scale(key: &str, values: impl IntoIterator<Item = u64>) -> Option<Scale> {
    let (unit, _) = Unit::of(key)?;
    let values: Vec<u64> = values.into_iter().filter(|value| *value > 0).collect();
    let scales = unit.scales();
    let fits = |factor: u64| values.iter().all(|value| value % factor == 0);
    let found = if values.is_empty() {
        // Nothing to go by: minutes, seconds or MiB.
        scales
            .iter()
            .rev()
            .nth(if unit == Unit::Bytes { 2 } else { 1 })
    } else {
        scales.iter().find(|(factor, _)| fits(*factor))
    };
    found.map(|&(factor, suffix)| Scale { factor, suffix })
}
