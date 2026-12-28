//! The bundled process-chain pack at `scan` and `watch` startup. The shipped
//! binary embeds the pack, so these tests replace its text through the
//! unit-test-only override beside `scan::load_process_chain_pack`.

use std::fs;
use std::path::PathBuf;

use super::super::scan::{PROCESS_CHAIN_PACK_LOADS, PROCESS_CHAIN_PACK_OVERRIDE};
use super::super::*;

const BROKEN_PACK: &str = "version: [synthetic-broken-pack";
const COMMANDS: [&[&str]; 2] = [&["scan", "--once"], &["watch"]];

/// Replaces the pack on this thread and resets its load count.
fn use_pack(pack: Option<&'static str>) {
    PROCESS_CHAIN_PACK_OVERRIDE.with(|cell| cell.set(pack));
    PROCESS_CHAIN_PACK_LOADS.with(|loads| loads.set(0));
}

fn loads() -> usize {
    PROCESS_CHAIN_PACK_LOADS.with(|loads| loads.get())
}

struct Host {
    dir: tempfile::TempDir,
    settings: Option<&'static str>,
}

impl Host {
    fn new(settings: Option<&'static str>) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let session = dir.path().join(".codex/sessions/synthetic.jsonl");
        fs::create_dir_all(session.parent().expect("sessions parent")).expect("sessions dir");
        fs::write(&session, "{\"type\":\"user\",\"session_id\":\"synthetic\",\"model\":\"model\",\"provider\":\"provider\",\"content\":\"hello\"}\n").expect("session");
        fs::create_dir(dir.path().join("output")).expect("output dir");
        if let Some(settings) = settings {
            fs::create_dir_all(dir.path().join("config/settings.d")).expect("settings dir");
            fs::write(dir.path().join("config/settings.d/test.yaml"), settings).expect("settings");
        }
        Self { dir, settings }
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.dir.path().join(relative)
    }

    /// Files under the state and log directory.
    fn written(&self) -> usize {
        fs::read_dir(self.path("output"))
            .expect("output dir")
            .count()
    }

    /// The startup steps `run` takes: `scan --once` through its scan, `watch`
    /// up to registering its watches.
    fn start(&self, command: &[&str]) -> Result<(), Box<dyn std::error::Error>> {
        let mut arguments: Vec<std::ffi::OsString> = vec!["telltale".into()];
        arguments.extend(command.iter().map(Into::into));
        arguments.extend(["--install-inventory-disabled".into(), "--root".into()]);
        arguments.push(self.dir.path().into());
        arguments.extend(["--log-path".into(), self.path("output/events.jsonl").into()]);
        arguments.extend(["--state-path".into(), self.path("output/state.json").into()]);
        match self.settings {
            Some(_) => arguments.extend(["--config-dir".into(), self.path("config").into()]),
            None => arguments.push("--no-local-config".into()),
        }
        let runtime = serde_json::json!({});
        match Args::try_parse_from(arguments)?.command {
            Command::Scan(ScanCommandArgs { execution, .. }) => {
                let mut prepared = execution.prepare(Default::default(), Default::default())?;
                prepared.activate(&runtime)?;
                scan::run_scan_once(scan::ScanConfig {
                    execution: prepared.config(&runtime),
                    backfill: false,
                    history: false,
                    rebuild_baselines: false,
                    fail_on_source_errors: false,
                    max_sources: None,
                    diagnostics: None,
                    large_sources: None,
                })?;
            }
            Command::Watch(WatchCommandArgs { execution, .. }) => {
                let mut prepared = execution.prepare(Default::default(), Default::default())?;
                scan::watch::validate_watch_roots(prepared.config(&runtime))?;
                prepared.activate(&runtime)?;
            }
            _ => unreachable!("scan or watch"),
        }
        Ok(())
    }
}

#[test]
fn enabled_pack_that_fails_to_load_stops_startup_before_state_or_output() {
    for command in COMMANDS {
        let host = Host::new(None);
        use_pack(Some(BROKEN_PACK));
        let error = host
            .start(command)
            .expect_err("a pack that fails to load must stop startup");
        assert_eq!(
            error.to_string(),
            "process_chain_pack_invalid",
            "{command:?}"
        );
        assert_eq!(host.written(), 0, "{command:?} wrote state or output");
    }
}

#[test]
fn disabled_process_chain_never_loads_the_pack() {
    for command in COMMANDS {
        let host = Host::new(Some("version: 1\ndetections: {process_chain: false}\n"));
        use_pack(Some(BROKEN_PACK));
        host.start(command)
            .unwrap_or_else(|error| panic!("{command:?}: {error}"));
        assert_eq!(loads(), 0, "{command:?}");
    }
}

/// `scan --once` compiles the pack at startup and not again in its scan.
/// `watch` is not exercised: [`Host::start`] stops it before any scan. What
/// keeps `run_scan` from loading the pack, for `watch` and
/// `scan --interval-seconds` scans too, is the type of
/// `ScanExecutionConfig.process_chain`, `Option<&CompiledProcessChainRules>`.
#[test]
fn scan_once_compiles_the_enabled_pack_once() {
    let host = Host::new(None);
    use_pack(None);
    host.start(&["scan", "--once"])
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(loads(), 1);
}
