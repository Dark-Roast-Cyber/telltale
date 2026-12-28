//! What a scan leaves out as unchanged, where a command cannot show it. The rest is
//! in `tests/cli/scan_watch/scan_unchanged.rs`.

use super::large_parts::{attack, log_to, session, with_config};
use super::*;
use crate::rules::RuleInputs;
use std::sync::Mutex;

fn scan(config: ScanConfig<'_>) -> parts::ScanReport {
    let mut recorder = ScanRecorder::disabled();
    let policy = StateSavePolicy::Always;
    parts::run_parts(config, ScanTargets::Full, policy, &mut recorder).unwrap()
}

/// How many sources were read, and how many were left out.
fn counts(report: &parts::ScanReport) -> (usize, usize) {
    let processing = &report.source_processing;
    (
        processing.selected_source_count,
        processing.unchanged_source_count,
    )
}

/// The same configuration with another description of the program and its settings.
fn described<'a>(
    mut config: ScanConfig<'a>,
    runtime: &'a serde_json::Value,
    effective_configuration: &'a serde_json::Value,
) -> ScanConfig<'a> {
    config.execution.runtime = runtime;
    config.execution.effective_configuration = effective_configuration;
    config
}

/// Long enough for what was just written to be told from a later write.
fn settle() {
    thread::sleep(Duration::from_millis(60));
}

/// The version, the commit and the hash of the program are part of what a source was
/// evaluated with, and so is how it was built to read.
#[test]
fn another_program_reads_everything_again() {
    let directory = tempfile::tempdir().unwrap();
    let directory = directory.path();
    session(directory, "one.jsonl", false, &attack("one"));
    settle();
    let (sinks, rules) = (log_to(directory, None), RuleInputs::default());
    let run = |version: &str| {
        let runtime = serde_json::json!({"package_version": version});
        with_config(directory, &sinks, &rules, None, |config| {
            let effective = config.execution.effective_configuration;
            counts(&scan(described(config, &runtime, effective)))
        })
    };
    assert_eq!(run("1"), (1, 0));
    assert_eq!(run("1"), (0, 1));
    assert_eq!(run("2"), (1, 0));
    assert_eq!(run("2"), (0, 1));
}

/// How much waits in the outbox is part of what the summary shows, but not of what a
/// source is evaluated with.
#[test]
fn what_waits_for_delivery_has_nothing_read_again() {
    let directory = tempfile::tempdir().unwrap();
    let directory = directory.path();
    session(directory, "one.jsonl", false, &attack("one"));
    settle();
    let (sinks, rules) = (log_to(directory, None), RuleInputs::default());
    let run = |effective: serde_json::Value| {
        with_config(directory, &sinks, &rules, None, |config| {
            let runtime = config.execution.runtime;
            counts(&scan(described(config, runtime, &effective)))
        })
    };
    let queued = |count: u64, sink: &str| {
        serde_json::json!({"rules": {}, "outputs": {
            "sinks": [sink],
            "delivery": {"durable_queue_health": {"pending": count}},
        }})
    };
    assert_eq!(run(queued(1, "a")), (1, 0));
    assert_eq!(run(queued(2, "a")), (0, 1));
    assert_eq!(run(queued(2, "b")), (1, 0));
}

/// A sink that fails while it is told to.
struct Unreliable(Arc<Mutex<bool>>);

impl EventSink for Unreliable {
    fn name(&self) -> &str {
        "unreliable"
    }

    fn emit(&self, _events: &[Event]) -> Result<(), Box<dyn std::error::Error>> {
        if *self.0.lock().unwrap() {
            return Err("synthetic".into());
        }
        Ok(())
    }

    fn emit_canonical_once(&self, _payload: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
        self.emit(&[])
    }
}

/// The sources whose events a sink did not get are read once more. Others are not.
#[test]
fn a_source_is_read_again_while_a_sink_did_not_get_its_events() {
    let directory = tempfile::tempdir().unwrap();
    let directory = directory.path();
    session(directory, "one.jsonl", false, &attack("one"));
    settle();
    let fails = Arc::new(Mutex::new(false));
    let mut sinks = log_to(directory, None);
    sinks.add_best_effort("synthetic", Box::new(Unreliable(Arc::clone(&fails))));
    let rules = RuleInputs::default();
    let run = || {
        with_config(directory, &sinks, &rules, None, |config| {
            let report = scan(config);
            (counts(&report), report.sink_failures.is_empty())
        })
    };
    assert_eq!(run(), ((1, 0), true));
    session(directory, "two.jsonl", false, &attack("two"));
    settle();
    *fails.lock().unwrap() = true;
    assert_eq!(run(), ((1, 1), false));
    assert_eq!(run(), ((1, 1), false), "the health event was not received");
    *fails.lock().unwrap() = false;
    assert_eq!(run(), ((1, 1), true));
    assert_eq!(run(), ((0, 2), true));
}

/// What comes after a source was looked at and before the state is saved is read by
/// the next scan.
#[test]
fn a_change_while_the_scan_runs_is_read_by_the_next() {
    let directory = tempfile::tempdir().unwrap();
    let directory = directory.path();
    let path = session(directory, "one.jsonl", false, &attack("one"));
    settle();
    let rules = RuleInputs::default();
    let write = Box::new(move || std::fs::write(&path, attack("late")).unwrap());
    let sinks = log_to(directory, Some(write));
    let run = |sinks: &SinkSet| {
        with_config(directory, sinks, &rules, None, |config| {
            counts(&scan(config))
        })
    };
    assert_eq!(run(&sinks), (1, 0));
    settle();
    let sinks = log_to(directory, None);
    assert_eq!(run(&sinks), (1, 0));
    let log = std::fs::read_to_string(directory.join("events.jsonl")).unwrap();
    assert!(log.contains("\"late\""));
    assert_eq!(run(&sinks), (0, 1));
}

/// Swaps two directories.
#[cfg(unix)]
fn swap(one: &Path, other: &Path) {
    let aside = one.with_extension("aside");
    std::fs::rename(one, &aside).unwrap();
    std::fs::rename(other, one).unwrap();
    std::fs::rename(&aside, other).unwrap();
}

/// Has the sources in `project` read from `other`, a directory put in its place for
/// that time only, and gives how many sources the next scan reads. Both directories
/// and every file are what they were by then.
#[cfg(unix)]
fn read_next_after_a_swap(directory: &Path, project: &Path, client: ClientId) -> usize {
    let rules = RuleInputs::default();
    let sinks = log_to(directory, None);
    let run = || {
        with_config(directory, &sinks, &rules, None, |config| {
            fn of<'a>(mut config: ScanConfig<'a>, clients: &'a [ClientId]) -> ScanConfig<'a> {
                config.execution.clients = clients;
                config
            }
            counts(&scan(of(config, &[client])))
        })
    };
    settle();
    // A store is read from another position the first time.
    if client != ClientId::Claude {
        assert_eq!(run(), (1, 0));
    }
    let other = directory.join("other");
    let swap_both = {
        let (project, other) = (project.to_owned(), other.clone());
        move || swap(&project, &other)
    };
    let swap_back = swap_both.clone();
    let read = canonical::tests::interleaving::around_read(swap_both, swap_back, run);
    assert_eq!(read, (1, 0));
    run().0
}

/// What was read is the file that was opened, whatever its path led to before and
/// after.
#[cfg(unix)]
#[test]
fn a_file_put_in_place_for_the_read_only_is_not_taken_for_the_one_it_replaced() {
    let directory = tempfile::tempdir().unwrap();
    let directory = directory.path();
    let project = session(directory, "one.jsonl", false, &attack("one"));
    let project = project.parent().unwrap();
    let other = directory.join("other");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("one.jsonl"), attack("other")).unwrap();
    assert_eq!(
        read_next_after_a_swap(directory, project, ClientId::Claude),
        1
    );
}

#[cfg(unix)]
#[test]
fn a_store_put_in_place_for_the_read_only_is_not_taken_for_the_one_it_replaced() {
    let directory = tempfile::tempdir().unwrap();
    let directory = directory.path();
    let project = directory.join(".local/share/opencode");
    let other = directory.join("other");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::create_dir_all(&other).unwrap();
    let store = rusqlite::Connection::open(project.join("opencode.db")).unwrap();
    store
        .execute_batch(
            "CREATE TABLE session_v2 (id TEXT PRIMARY KEY, agent TEXT, model TEXT);
             CREATE TABLE session_message (id TEXT PRIMARY KEY, session_id TEXT, type TEXT,
                 seq INTEGER, time_updated INTEGER, data TEXT);
             INSERT INTO session_v2 VALUES ('s', 'build', NULL);
             INSERT INTO session_message VALUES ('m', 's', 'user', 1, 1791849600001,
                 '{\"time\":{\"created\":1791849600001},\"text\":\"synthetic\",\"files\":[],\"agents\":[]}');",
        )
        .unwrap();
    drop(store);
    std::fs::copy(project.join("opencode.db"), other.join("opencode.db")).unwrap();
    let read = read_next_after_a_swap(directory, &project, ClientId::OpenCode);
    assert_eq!(read, 1);
}

/// A session over 128 MiB is read in a part of its own, which notes it by itself.
#[test]
fn a_large_session_is_left_out_as_any_other() {
    let directory = tempfile::tempdir().unwrap();
    let directory = directory.path();
    session(directory, "small.jsonl", false, &attack("small"));
    let large = session(directory, "large.jsonl", true, &attack("large"));
    settle();
    let (sinks, rules) = (log_to(directory, None), RuleInputs::default());
    let run = || {
        with_config(directory, &sinks, &rules, None, |config| {
            let report = scan(config);
            let coverage = report.source_processing.selected_source_coverage();
            (counts(&report), coverage)
        })
    };
    assert_eq!(run(), ((2, 0), "complete"));
    assert_eq!(run(), ((0, 2), "no_sources"));
    let mut file = std::fs::OpenOptions::new();
    let mut file = file.append(true).open(large).unwrap();
    std::io::Write::write_all(&mut file, attack("more").as_bytes()).unwrap();
    drop(file);
    settle();
    assert_eq!(run(), ((1, 1), "complete"));
    assert_eq!(run(), ((0, 2), "no_sources"));
}

/// Watch keeps what it knows in memory. It reads everything when it has to, whatever
/// a scan noted. What it read counts as unknown once it saved the state.
#[test]
fn watch_reads_what_a_scan_would_leave_out() {
    let directory = tempfile::tempdir().unwrap();
    let directory = directory.path();
    session(directory, "one.jsonl", false, &attack("one"));
    settle();
    let (sinks, rules) = (log_to(directory, None), RuleInputs::default());
    let run = |policy| {
        with_config(directory, &sinks, &rules, None, |config| {
            let mut recorder = ScanRecorder::disabled();
            let report = parts::run_parts(config, ScanTargets::Full, policy, &mut recorder);
            counts(&report.unwrap())
        })
    };
    assert_eq!(run(StateSavePolicy::Always), (1, 0));
    assert_eq!(run(StateSavePolicy::OnChange), (1, 0));
    assert_eq!(run(StateSavePolicy::Always), (0, 1));
    // With a session more, watch saves its state.
    session(directory, "two.jsonl", false, &attack("two"));
    settle();
    assert_eq!(run(StateSavePolicy::OnChange), (2, 0));
    assert_eq!(run(StateSavePolicy::Always), (2, 0));
    assert_eq!(run(StateSavePolicy::Always), (0, 2));
}
