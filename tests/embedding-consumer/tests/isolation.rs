//! Two pipelines in one process share nothing: each keeps its own risk
//! thresholds and discovery roots, whichever is built first, while both scan
//! at once. The work runs in a child process whose ambient paths all point at
//! a poisoned profile, so reading the environment would surface its session.
//! The child must print nothing to stderr, on success or on failure.

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Barrier;
use telltale_core::*;

const CHILD: &str = "TELLTALE_EMBEDDING_ISOLATION_CHILD";
const TIME: &str = "2026-09-17T00:00:00Z";

/// Variables that name ambient paths a library could consult.
const POISONED: [&str; 16] = [
    "HOME",
    "USERPROFILE",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_RUNTIME_DIR",
    "LOCALAPPDATA",
    "APPDATA",
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "OPENCODE_DB",
    "TELLTALE_LOG_PATH",
    "TELLTALE_STATE_PATH",
    "TELLTALE_PROJECT_CONFIG",
    "TELLTALE_HOOKS_STATE_DIR",
    "VSCODE_EXTENSIONS",
];

fn write_session(directory: &Path, session: &str) {
    std::fs::create_dir_all(directory).unwrap();
    let rows = ["one", "two"]
        .iter()
        .map(|id| {
            let row: Value = json!({"type":"assistant","uuid":id,"timestamp":TIME,"sessionId":session,
                "message":{"role":"assistant","content":[{"type":"tool_use","id":id,"name":"Bash","input":{"command":"cat .env"}}]}});
            format!("{row}\n")
        })
        .collect::<String>();
    std::fs::write(directory.join("session.jsonl"), rows).unwrap();
}

fn tight_bands() -> RiskThresholds {
    RiskThresholds {
        low: 1,
        medium: 2,
        high: 3,
        critical: 4,
    }
}

/// Session-scoped events of one scan, as (path, score, band).
fn bands(scans: &[SourceScan]) -> Vec<(PathBuf, u64, String)> {
    scans
        .iter()
        .flat_map(|scan| scan.events.iter().map(move |event| (&scan.source, event)))
        .filter(|(_, event)| event.risk_score > 0)
        .map(|(source, event)| {
            (
                source.path.clone(),
                event.risk_score,
                event.severity.clone(),
            )
        })
        .collect()
}

fn scan(
    pipeline: &Pipeline,
    root: impl Into<DiscoveryRoot>,
) -> Result<Vec<SourceScan>, PipelineError> {
    pipeline.scan_root_detailed(root, &DetailedEvaluationOptions::default())
}

fn child(base: &Path, order: &str) {
    let poison = base.join("poison");
    let directory = base.join("directory");
    let profile_home = base.join("profile");
    let relocated = base.join("relocated");
    // Default bands over a plain directory; tight bands over a profile whose
    // only store is a caller-supplied relocation.
    let profile = ProfileRoots::new(&profile_home).with_setting("CLAUDE_CONFIG_DIR", &relocated);
    let build_default = || Pipeline::builder().build().unwrap();
    let build_tight = || {
        Pipeline::builder()
            .risk_thresholds(tight_bands())
            .build()
            .unwrap()
    };
    let (default, tight) = match order {
        "default_first" => {
            let default = build_default();
            (default, build_tight())
        }
        _ => {
            let tight = build_tight();
            (build_default(), tight)
        }
    };
    assert_eq!(default.risk_thresholds(), RiskThresholds::default());
    assert_eq!(tight.risk_thresholds(), tight_bands());
    let start = Barrier::new(2);
    let (plain, relocated_scan) = std::thread::scope(|scope| {
        let plain = scope.spawn(|| {
            start.wait();
            scan(&default, &directory).unwrap()
        });
        let relocated_scan = scope.spawn(|| {
            start.wait();
            scan(&tight, &profile).unwrap()
        });
        (plain.join().unwrap(), relocated_scan.join().unwrap())
    });
    let (plain, relocated_scan) = (bands(&plain), bands(&relocated_scan));
    assert!(!plain.is_empty() && !relocated_scan.is_empty());
    assert!(plain.iter().all(|(path, ..)| path.starts_with(&directory)));
    assert!(
        relocated_scan
            .iter()
            .all(|(path, ..)| path.starts_with(&relocated))
    );
    for (path, ..) in plain.iter().chain(&relocated_scan) {
        assert!(!path.starts_with(&poison), "read an ambient path");
    }
    // The same session content scores the same; only the bands differ.
    let score = |scan: &[(PathBuf, u64, String)]| scan.iter().map(|e| e.1).max().unwrap();
    assert_eq!(score(&plain), score(&relocated_scan));
    assert!(score(&plain) >= 4);
    assert!(relocated_scan.iter().all(|(.., band)| band == "critical"));
    assert!(plain.iter().all(|(.., band)| band != "critical"));

    // Failures are returned, never printed.
    assert!(scan(&default, base.join("missing")).is_err());
    let inverted = RiskThresholds {
        low: 90,
        medium: 70,
        high: 50,
        critical: 20,
    };
    assert!(
        Pipeline::builder()
            .risk_thresholds(inverted)
            .build()
            .is_err()
    );
    // `.` is the current directory, the poisoned home: it is scanned as a
    // plain directory, and its relocation variables are not followed.
    let current = scan(&default, Path::new(".")).unwrap();
    assert!(
        current
            .iter()
            .all(|scan| !scan.source.path.starts_with(poison.join("relocated")))
    );
    println!("isolation-child-checked");
}

fn run_child(base: &Path, order: &str) {
    let poison = base.join("poison");
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .env_clear()
        .current_dir(&poison)
        .env(CHILD, base)
        .env("TELLTALE_EMBEDDING_ISOLATION_ORDER", order)
        .args([
            "--exact",
            "pipelines_are_isolated_from_each_other_and_the_environment",
            "--nocapture",
            "--test-threads=1",
        ]);
    for name in POISONED {
        command.env(name, &poison);
    }
    command.env("CLAUDE_CONFIG_DIR", poison.join("relocated"));
    for key in ["PATH", "SystemRoot", "windir"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{order}: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("isolation-child-checked"));
    assert!(
        output.stderr.is_empty(),
        "{order}: the library printed to stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn pipelines_are_isolated_from_each_other_and_the_environment() {
    if let Some(base) = std::env::var_os(CHILD) {
        let order = std::env::var("TELLTALE_EMBEDDING_ISOLATION_ORDER").unwrap();
        child(Path::new(&base), &order);
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    // Discovery refuses symlinked path components, and macOS temporary
    // directories sit under the `/var` symlink.
    let base = if cfg!(unix) {
        temp.path().canonicalize().unwrap()
    } else {
        temp.path().to_path_buf()
    };
    let poison = base.join("poison");
    write_session(&poison.join(".claude/projects/synthetic"), "poison");
    write_session(&poison.join("relocated/projects/synthetic"), "poison");
    write_session(&base.join("directory/.claude/projects/synthetic"), "alpha");
    std::fs::create_dir_all(base.join("profile")).unwrap();
    write_session(&base.join("relocated/projects/synthetic"), "beta");
    for order in ["default_first", "tight_first"] {
        run_child(&base, order);
    }
}
