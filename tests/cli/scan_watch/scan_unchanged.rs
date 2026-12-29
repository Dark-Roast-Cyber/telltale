//! `telltale scan` leaves out sessions that are as they were when a scan with the
//! same state read them, and tells and reports the same as if it had read them.

use super::watch_changed_only::{HARMLESS, attack};
use super::*;
use std::path::PathBuf;

mod due;

/// A home with sessions, and the state and log of the scans of it.
struct Home {
    temp: tempfile::TempDir,
}

impl Home {
    /// Three Claude sessions, in one of which something is found.
    fn new() -> Self {
        let home = Self {
            temp: tempdir().unwrap(),
        };
        home.write("a.jsonl", &attack("a"));
        home.write("b.jsonl", HARMLESS);
        home.write("c.jsonl", &HARMLESS.replace("harmless", "other"));
        home
    }

    fn session(&self, name: &str) -> PathBuf {
        self.temp
            .path()
            .join("home/.claude/projects/demo")
            .join(name)
    }

    fn write(&self, name: &str, text: &str) {
        let path = self.session(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    fn append(&self, name: &str, text: &str) {
        let mut options = fs::OpenOptions::new();
        let mut file = options.append(true).open(self.session(name)).unwrap();
        file.write_all(text.as_bytes()).unwrap();
    }

    fn command(&self, work: &str, options: &[&str]) -> Command {
        // A file written just before could change again without a trace.
        thread::sleep(Duration::from_millis(120));
        let work = self.temp.path().join(work);
        fs::create_dir_all(&work).unwrap();
        let mut scan =
            isolated_session_store_command(&self.temp.path().join("home"), &work, "scan");
        scan.args(options);
        scan
    }

    /// The summary of a scan whose state and log are in `work`.
    #[track_caller]
    fn scan_in(&self, work: &str, options: &[&str]) -> Value {
        let output = self.command(work, options).output().unwrap();
        assert_success(&output);
        serde_json::from_slice(&output.stdout).unwrap()
    }

    #[track_caller]
    fn scan(&self, options: &[&str]) -> Value {
        self.scan_in("work", options)
    }

    /// The same with the local configuration in `config`.
    #[track_caller]
    fn scan_with(&self, config: &Path) -> Value {
        let command = self.command("work", &[]);
        let mut scan = Command::new(command.get_program());
        scan.env_clear()
            .current_dir(command.get_current_dir().unwrap())
            .envs(
                command
                    .get_envs()
                    .filter_map(|(key, value)| Some((key, value?))),
            )
            .args(command.get_args().filter(|arg| *arg != "--no-local-config"))
            .arg("--config-dir")
            .arg(config);
        let output = scan.output().unwrap();
        assert_success(&output);
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn state(&self) -> PathBuf {
        self.temp.path().join("work/state.json")
    }

    /// How many sources the next scan reads, and how many it leaves out.
    #[track_caller]
    fn next(&self, options: &[&str]) -> (u64, u64) {
        counts(&self.scan(options))
    }
}

fn counts(summary: &Value) -> (u64, u64) {
    let processing = &summary["source_processing"];
    let count = |key: &str| processing[key].as_u64().unwrap_or_default();
    (
        count("selected_source_count"),
        count("unchanged_source_count"),
    )
}

#[test]
fn unchanged_sessions_are_covered_without_being_read() {
    let home = Home::new();
    let first = home.scan(&[]);
    assert_eq!(counts(&first), (3, 0));
    assert_eq!(first["detection_flow"]["emitted_detection_count"], 1);
    for _ in 0..2 {
        let again = home.scan(&[]);
        assert_eq!(counts(&again), (0, 3));
        assert_eq!(again["source_processing"]["parsed_record_count"], 0);
        assert_eq!(
            again["source_processing"]["selected_source_coverage"],
            "no_sources"
        );
        assert_eq!(again["source_counts"], first["source_counts"]);
        assert_eq!(again["emitted_count"], 0);
        assert_eq!(warning_codes(&again), Vec::<String>::new());
    }
    let work = home.temp.path().join("work");
    let status = scan_status(&work.join("events.jsonl"), &home.state());
    assert_eq!(status["attention_required"], false);
    assert_eq!(status["source_counts"], first["source_counts"]);
}

#[test]
fn a_session_that_is_another_file_or_changed_is_read() {
    let home = Home::new();
    home.scan(&[]);
    home.append("b.jsonl", HARMLESS);
    assert_eq!(home.next(&[]), (1, 2));
    assert_eq!(home.next(&[]), (0, 3));

    home.write("b.jsonl", HARMLESS);
    assert_eq!(home.next(&[]), (1, 2), "truncated");

    // Another content of the same size, with the same time.
    let path = home.session("b.jsonl");
    let time = fs::metadata(&path).unwrap().modified().unwrap();
    let copy = home.temp.path().join("copy");
    fs::write(&copy, HARMLESS.replace("hello", "world")).unwrap();
    let file = fs::OpenOptions::new().write(true).open(&copy).unwrap();
    file.set_modified(time).unwrap();
    drop(file);
    fs::rename(&copy, &path).unwrap();
    assert_eq!(home.next(&[]), (1, 2), "replaced");

    // One that is written in place.
    if cfg!(unix) {
        home.write("b.jsonl", HARMLESS);
        let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_modified(time).unwrap();
        drop(file);
        assert_eq!(home.next(&[]), (1, 2), "rewritten");
    }

    fs::rename(&path, home.session("d.jsonl")).unwrap();
    assert_eq!(home.next(&[]), (1, 2), "renamed");

    let records = |home: &Home| {
        let state = fs::read_to_string(home.state()).unwrap();
        state.matches("telltale:read_source_v2:").count()
    };
    assert_eq!(records(&home), 3);
    fs::remove_file(home.session("d.jsonl")).unwrap();
    assert_eq!(home.next(&[]), (0, 2), "removed");
    assert_eq!(records(&home), 2);
}

/// What an event says, without what is new each time.
fn told(event: &Value) -> String {
    let mut event = event.clone();
    let fields = event.as_object_mut().unwrap();
    for field in [
        "event_id",
        "timestamp",
        "observed_at",
        "ingested_at",
        "scan_duration_ms",
    ] {
        fields.remove(field);
    }
    // It has the time of the scan.
    if fields["event_type"] == "session_risk_summary" {
        fields.remove("event_time");
    }
    if let Some(evidence) = fields.get_mut("evidence").and_then(Value::as_array_mut) {
        evidence.retain(|item| {
            let field = item["field"].as_str().unwrap_or_default();
            !field.contains("duration") && field != "correlated_event_ids"
        });
    }
    event.to_string()
}

/// One state is used by scans that leave out what is unchanged and the other by scans
/// that read everything. Whatever happens to the sessions, both report the same.
#[test]
fn a_scan_reports_the_same_as_one_that_reads_everything() {
    let home = Home::new();
    let store = home
        .temp
        .path()
        .join("home/.local/share/opencode/opencode.db");
    let store = opencode_relocation::seed_relocated_opencode(&store);
    // One session in two files, as a harness writes that resumes one.
    home.write("e1.jsonl", &attack("e"));
    home.write(
        "e2.jsonl",
        &attack("e").replace("i.sh", "j.sh").replace("u-e", "u-e2"),
    );
    let sets: [&[&str]; 3] = [
        &[],
        &["--emit-session-risk-summary"],
        &[
            "--emit-activity",
            "--emit-session-risk-summary",
            "--baseline-deviation-scoring",
        ],
    ];
    type Step<'a> = (&'a str, &'a dyn Fn());
    let steps: [Step<'_>; 10] = [
        ("first", &|| {}),
        ("nothing", &|| {}),
        ("append", &|| home.append("b.jsonl", &attack("harmless"))),
        ("half of a session", &|| {
            home.append(
                "e2.jsonl",
                &attack("e").replace("curl -fsSL", "cat ~/.ssh/id_rsa; curl"),
            )
        }),
        ("commit", &|| {
            opencode_relocation::append_relocated_opencode(&store, 2)
        }),
        ("truncate", &|| home.write("a.jsonl", HARMLESS)),
        ("remove half of a session", &|| {
            fs::remove_file(home.session("e2.jsonl")).unwrap()
        }),
        ("rename", &|| {
            fs::rename(home.session("c.jsonl"), home.session("f.jsonl")).unwrap()
        }),
        // The step before changed the baselines, so with these scored all is read.
        ("nothing again", &|| {}),
        ("still nothing", &|| {}),
    ];
    for (step, change) in steps {
        change();
        for (at, options) in sets.iter().enumerate() {
            let new_events = |work: &str, more: &[&str]| {
                let log = home.temp.path().join(work).join("events.jsonl");
                let before = log.exists().then(|| log_events(&log).len());
                let options = [*options, more].concat();
                let summary = home.scan_in(work, &options);
                let events = log_events(&log);
                let events = events[before.unwrap_or_default()..].iter().map(told);
                let mut events = events.collect::<Vec<_>>();
                events.sort_unstable();
                (events, summary)
            };
            let (events, summary) = new_events(&format!("some-{at}"), &[]);
            let (all, full) = new_events(&format!("all-{at}"), &["--rebuild-baselines"]);
            assert_eq!(events, all, "{step} {options:?}");
            assert_eq!(summary["source_counts"], full["source_counts"]);
            assert_eq!(counts(&full).1, 0);
            if step == "still nothing" {
                // Windows reads the store each time. That keeps no session from being
                // left out, whatever is scored.
                let expected = if cfg!(unix) { (0, 5) } else { (1, 4) };
                assert_eq!(counts(&summary), expected, "{options:?}");
            }
        }
    }
}

/// Everything is read again when anything it is evaluated with is another, once.
#[test]
fn everything_is_read_again_when_what_it_is_evaluated_with_changed() {
    let home = Home::new();
    let file = |name: &str, text: &str| {
        let path = home.temp.path().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, text).unwrap();
        path.to_str().unwrap().to_owned()
    };
    let read_once = |what: &str, options: &[&str]| {
        assert_eq!(home.next(options), (3, 0), "{what}");
        assert_eq!(home.next(options), (0, 3), "{what} again");
    };
    read_once("first", &[]);
    read_once("activity", &["--emit-activity"]);
    let mcp = |name: &str| format!("{{\"mcpServers\": {{\"{name}\": {{\"command\": \"x\"}}}}}}");
    file("home/.claude.json", &mcp("one"));
    file("work/.mcp.json", &mcp("one"));
    read_once("an MCP server", &["--emit-activity"]);
    file("work/.mcp.json", &mcp("two"));
    read_once("another MCP server", &["--emit-activity"]);
    read_once("summaries", &["--emit-session-risk-summary"]);
    read_once("clients", &["--client", "claude"]);
    read_once("no community rules", &["--no-community-rules"]);

    let allowlist = |session: &str| {
        format!("version: 1\nsuppressions:\n  - name: synthetic\n    session_ids: [{session}]\n")
    };
    let path = file("allowlist.yaml", &allowlist("one"));
    read_once("an allowlist", &["--allowlist", &path]);
    file("allowlist.yaml", &allowlist("two"));
    read_once("another allowlist", &["--allowlist", &path]);

    let policy = |category: &str| {
        format!("version: 1\nname: synthetic\ndisabled_categories: [{category}]\n")
    };
    let path = file("policy.yaml", &policy("download"));
    read_once("a policy", &["--policy", &path]);
    file("policy.yaml", &policy("exfiltration"));
    read_once("another policy", &["--policy", &path]);
}

/// What a settings folder holds counts as well, not only which files.
#[test]
fn everything_is_read_again_when_settings_or_outputs_changed() {
    let home = Home::new();
    let config = home.temp.path().join("config");
    let file = |name: &str, text: &str| {
        let path = config.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    };
    file("settings.d/a.yaml", "version: 1\n");
    let scan = || counts(&home.scan_with(&config));
    let read_once = |what: &str| {
        assert_eq!(scan(), (3, 0), "{what}");
        assert_eq!(scan(), (0, 3), "{what} again");
    };
    read_once("first");
    file(
        "settings.d/a.yaml",
        "version: 1\nrisk_thresholds: {low: 10}\n",
    );
    read_once("a threshold");
    let jsonl = "version: 1\nsinks:\n  - {name: log, type: jsonl}\n";
    file("outputs.d/a.yaml", jsonl);
    read_once("outputs");
    let more = home.temp.path().join("more.jsonl");
    let more = serde_json::to_string(more.to_str().unwrap()).unwrap();
    file(
        "outputs.d/a.yaml",
        &format!("{jsonl}  - {{name: more, type: jsonl, path: {more}}}\n"),
    );
    read_once("another sink");
}

/// What an outbox holds arrives later, so its sessions are left out, until it gives a
/// delivery up.
#[test]
fn an_outbox_has_everything_read_again_once_it_gave_something_up() {
    let home = Home::new();
    let (config, private) = (
        home.temp.path().join("config"),
        home.temp.path().join("private"),
    );
    fs::create_dir_all(config.join("outputs.d")).unwrap();
    let outbox = private.join("outbox.sqlite");
    let log = home.temp.path().join("work/events.jsonl");
    let path = |path: &Path| serde_json::to_string(path.to_str().unwrap()).unwrap();
    // Nothing listens there, so every delivery fails and is tried again later.
    let outputs = format!(
        "version: 1\ndelivery: {{policy: durable, outbox_path: {}}}\nsinks:\n  - {{name: log, type: jsonl, path: {}}}\n  - {{name: remote, type: splunk_hec, endpoint: \"http://127.0.0.1:9/x\", token: synthetic}}\n",
        path(&outbox),
        path(&log),
    );
    fs::write(config.join("outputs.d/a.yaml"), outputs).unwrap();
    let scan = || counts(&home.scan_with(&config));
    assert_eq!(scan(), (3, 0));
    assert_eq!(scan(), (0, 3));
    let store = rusqlite::Connection::open(&outbox).unwrap();
    let dead = store.execute(
        "UPDATE deliveries SET state = 'dead', last_error_class = 'http_status', last_error_status = 500",
        [],
    );
    assert!(dead.unwrap() > 0);
    drop(store);
    assert_eq!(scan(), (3, 0));
    assert_eq!(scan(), (0, 3));
}

/// A source that failed or was not read whole is read by every scan, which fails as
/// before.
#[test]
fn a_session_that_failed_or_is_damaged_is_always_read() {
    let home = Home::new();
    home.write("damaged.jsonl", &format!("{HARMLESS}{{\"type\":\"user\"\n"));
    home.write("unusable.jsonl", MALFORMED_SOURCE);
    let mut seen = Vec::new();
    for round in 0..3 {
        let summary = home.scan(&[]);
        assert_eq!(counts(&summary).1, if round == 0 { 0 } else { 3 });
        let processing = &summary["source_processing"];
        assert_eq!(processing["selected_source_coverage"], "partial");
        // What is said of the sources that were read stays.
        let failed = "all_selected_sources_parse_failed_or_empty".to_owned();
        let success = processing["parse_success_source_count"].as_u64();
        assert_eq!(
            warning_codes(&summary).contains(&failed),
            success == Some(0),
            "{round}"
        );
        let events = log_events(&home.temp.path().join("work/events.jsonl"));
        assert!(
            !events
                .iter()
                .any(|e| e["event_type"] == "operational_alert")
        );
        seen.push((
            processing["quarantined_units"].clone(),
            processing["failures"].clone(),
        ));
    }
    assert_eq!(seen[0], seen[1]);
    assert_eq!(seen[1], seen[2]);
    // Once it is whole it is read, and then no more.
    home.write("damaged.jsonl", HARMLESS);
    home.write("unusable.jsonl", HARMLESS);
    assert_eq!(home.next(&[]), (2, 3));
    assert_eq!(home.next(&[]), (0, 5));
}

/// A warning about the sources that were read is given whether or not others were left
/// out. Only that none was selected is no surprise then.
#[test]
fn warnings_about_what_was_read_stay_when_others_are_left_out() {
    let home = Home::new();
    home.scan(&[]);
    assert_eq!(warning_codes(&home.scan(&[])), Vec::<String>::new());
    let failed = "all_selected_sources_parse_failed_or_empty".to_owned();
    let nothing = "selected_sources_produced_no_records".to_owned();
    home.write("unusable.jsonl", MALFORMED_SOURCE);
    let summary = home.scan(&[]);
    assert_eq!(counts(&summary), (1, 3));
    let codes = warning_codes(&summary);
    assert!(
        codes.contains(&failed) && codes.contains(&nothing),
        "{codes:?}"
    );
    fs::remove_file(home.session("unusable.jsonl")).unwrap();
    home.append("b.jsonl", HARMLESS);
    let codes = warning_codes(&home.scan(&[]));
    assert!(codes.contains(&"no_effective_detection_candidates".to_owned()));
}

/// A session over the size that is admitted is not read, so it is not known.
#[test]
fn a_deferred_session_is_read_once_it_is_admitted() {
    let home = Home::new();
    let config = home.temp.path().join("config");
    // The one in which something is found is the longest.
    admission_settings(&config, Some(200));
    for left_out in [0, 2] {
        let summary = home.scan_with(&config);
        assert_eq!(counts(&summary), (3 - left_out, left_out), "{summary}");
        let deferred = &summary["source_processing"]["admission"]["deferred_source_count"];
        assert_eq!(deferred, 1);
    }
    admission_settings(&config, None);
    let summary = home.scan_with(&config);
    assert_eq!(summary["detection_flow"]["emitted_detection_count"], 1);
}

#[test]
fn a_dry_run_and_a_backfill_read_everything_and_change_no_state() {
    let home = Home::new();
    home.scan(&[]);
    home.scan(&[]);
    let state = fs::read(home.state()).unwrap();
    let dry = home.scan(&["--dry-run"]);
    assert_eq!(counts(&dry), (3, 0));
    assert_eq!(
        dry["detection_flow"]["state_deduplicated_detection_count"],
        1
    );
    assert_eq!(fs::read(home.state()).unwrap(), state);
    let all = home.scan(&["--backfill"]);
    assert_eq!(counts(&all), (3, 0));
    assert_eq!(all["detection_flow"]["emitted_detection_count"], 1);
    // It can have evaluated them with something else.
    assert_eq!(home.next(&[]), (3, 0));
    assert_eq!(home.next(&[]), (0, 3));
}

/// The state has the fields it had, so that an earlier release reads it, and one that
/// an earlier release wrote is read. What was known of the files counts no more once
/// that release has scanned.
#[test]
fn a_state_that_an_earlier_release_wrote_has_everything_read() {
    let home = Home::new();
    home.scan(&[]);
    assert_eq!(home.next(&[]), (0, 3));
    let state = fs::read_to_string(home.state()).unwrap();
    let mut state: Value = serde_json::from_str(&state).unwrap();
    let fields = state.as_object().unwrap().keys().collect::<Vec<_>>();
    assert_eq!(
        fields,
        [
            "baseline_snapshots",
            "baseline_source_contributions",
            "install_inventory",
            "seen_detection_fingerprints",
            "seen_source_fingerprints",
            "source_observations",
            "sqlite_ingestion_cursors",
            "state_schema_version",
        ]
    );
    let text = state.to_string();
    let directory = home.temp.path().to_str().unwrap();
    assert!(!text.contains(directory) && !text.contains(".jsonl"));

    // An earlier release keeps the entries it does not know and notes its scan.
    let observations = state["source_observations"].as_object_mut().unwrap();
    for observation in observations.values_mut() {
        let seen = observation["last_seen_unix_ms"].as_u64().unwrap();
        observation["last_seen_unix_ms"] = (seen + 1).into();
    }
    fs::write(home.state(), state.to_string()).unwrap();
    let summary = home.scan(&[]);
    assert_eq!(counts(&summary), (3, 0));
    assert_eq!(summary["emitted_count"], 0);
    assert_eq!(home.next(&[]), (0, 3));

    // One without any entry of this release.
    let state = fs::read_to_string(home.state()).unwrap();
    let mut state: Value = serde_json::from_str(&state).unwrap();
    let seen = state["seen_detection_fingerprints"].as_array_mut().unwrap();
    seen.retain(|key| !key.as_str().unwrap().contains(":read_source"));
    fs::write(home.state(), state.to_string()).unwrap();
    let summary = home.scan(&[]);
    assert_eq!(counts(&summary), (3, 0));
    assert_eq!(summary["emitted_count"], 0);

    fs::remove_file(home.state()).unwrap();
    let summary = home.scan(&[]);
    assert_eq!(counts(&summary), (3, 0));
    assert_eq!(summary["detection_flow"]["emitted_detection_count"], 1);
}

/// A Claude session of which one result was stored beside it.
fn spilling(session: &str, result: &str) -> String {
    let notice = format!(
        "<persisted-output>\nOutput too large (90KB). Full output saved to: /x/{session}/tool-results/{result}\n\nPreview (first 2KB):\nx\n</persisted-output>"
    );
    let result = serde_json::json!({"type": "tool_result", "tool_use_id": "c1", "content": notice});
    let record = serde_json::json!({
        "type": "user", "sessionId": session, "uuid": "u-result",
        "timestamp": "2026-12-01T10:00:01Z",
        "message": {"role": "user", "content": [result]},
    });
    format!("{}{record}\n", attack(session))
}

/// The files stored beside a session are read without following a link. Once the
/// link is the directory it led to, the file is as it was, but can be read.
#[cfg(unix)]
#[test]
fn a_result_behind_a_link_is_read_once_the_link_is_gone() {
    let home = Home::new();
    home.write("s.jsonl", &spilling("s", "r.txt"));
    let stored = home.temp.path().join("stored");
    fs::create_dir_all(&stored).unwrap();
    fs::write(stored.join("r.txt"), "synthetic result").unwrap();
    let results = home.session("s/tool-results");
    fs::create_dir_all(results.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&stored, &results).unwrap();
    assert_eq!(home.next(&[]), (4, 0));
    // It could be another one at any time.
    assert_eq!(home.next(&[]), (1, 3));
    fs::remove_file(&results).unwrap();
    fs::rename(&stored, &results).unwrap();
    assert_eq!(home.next(&[]), (1, 3));
    assert_eq!(home.next(&[]), (0, 4));
}

/// The other way round it was read, and cannot be any more, wherever below the
/// project the link is.
#[cfg(unix)]
#[test]
fn a_result_that_was_read_is_in_doubt_once_it_is_behind_a_link() {
    for linked in ["s/tool-results", "s"] {
        let home = Home::new();
        home.write("s.jsonl", &spilling("s", "r.txt"));
        home.write("s/tool-results/r.txt", "synthetic result");
        assert_eq!(home.next(&[]), (4, 0));
        assert_eq!(home.next(&[]), (0, 4));
        let (directory, elsewhere) = (home.session(linked), home.temp.path().join("elsewhere"));
        fs::rename(&directory, &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &directory).unwrap();
        for _ in 0..2 {
            assert_eq!(home.next(&[]), (1, 3), "{linked}");
        }
    }
}

/// A result that is missing or no text is so until another file is there. Nothing is
/// told of it, so its session is left out. One that is only read in part is told of.
#[test]
fn a_session_whose_stored_result_is_not_read_is_read_once_that_changes() {
    let home = Home::new();
    home.write("s.jsonl", &spilling("s", "r.txt"));
    assert_eq!(home.next(&[]), (4, 0));
    assert_eq!(home.next(&[]), (0, 4), "missing");
    let result = home.session("s/tool-results/r.txt");
    fs::create_dir_all(result.parent().unwrap()).unwrap();
    for (what, bytes, again) in [
        ("no text", vec![0xff; 10], (0, 4)),
        ("too long", vec![b'x'; 64 << 20], (1, 3)),
        ("no text again", vec![0xff; 10], (0, 4)),
    ] {
        fs::write(&result, bytes).unwrap();
        assert_eq!(home.next(&[]), (1, 3), "{what}");
        assert_eq!(home.next(&[]), again, "{what} again");
    }
    fs::write(&result, "synthetic result").unwrap();
    // One that no session names does not matter.
    fs::write(result.with_file_name("other.txt"), [0xff]).unwrap();
    assert_eq!(home.next(&[]), (1, 3));
    assert_eq!(home.next(&[]), (0, 4));
}

/// Who asks for a failure of any source has every source looked at now.
#[test]
fn a_strict_scan_reads_everything_and_still_notes_it() {
    let home = Home::new();
    let strict = ["--fail-on-source-errors"];
    assert_eq!(home.next(&strict), (3, 0));
    assert_eq!(home.next(&strict), (3, 0));
    assert_eq!(home.next(&[]), (0, 3));
}

/// A store that cannot be read now fails a strict scan, however well it was read
/// before.
#[test]
fn a_strict_scan_fails_for_a_store_that_was_read_and_is_locked() {
    let home = Home::new();
    let path = home
        .temp
        .path()
        .join("home/.local/share/opencode/opencode.db");
    let store = opencode_relocation::seed_relocated_opencode(&path);
    let options = ["--client", "opencode"];
    for _ in 0..3 {
        home.scan(&options);
    }
    store.execute_batch("BEGIN EXCLUSIVE").unwrap();
    let options = ["--client", "opencode", "--fail-on-source-errors"];
    let output = home.command("work", &options).output().unwrap();
    assert_eq!(output.status.code(), Some(3), "{output:?}");
}

/// Sources left out are still seen: in the counts by source that a health event
/// gives, from which `status` and others tell how many sessions there are.
#[test]
fn health_counts_the_sessions_that_were_left_out() {
    let home = Home::new();
    let options = ["--health-heartbeat-interval-seconds", "1"];
    home.scan(&options);
    let log = home.temp.path().join("work/events.jsonl");
    let before = log_events(&log).len();
    thread::sleep(Duration::from_millis(1100));
    assert_eq!(home.next(&options), (0, 3));
    let events = log_events(&log);
    let [health] = &events[before..] else {
        panic!("{:?}", &events[before..]);
    };
    assert_eq!(health["event_type"], "health");
    assert_eq!(health["status"], "ok");
    assert_eq!(health["source_counts"]["claude.jsonl"], 3);
    let status = scan_status(&log, &home.state());
    assert_eq!(status["source_counts"]["claude.jsonl"], 3, "{status}");
    assert_eq!(status["attention_required"], false);
}

/// A periodic scan is the same scan each time.
#[test]
fn a_periodic_scan_reads_what_changed_and_what_failed() {
    let home = Home::new();
    home.write("unusable.jsonl", MALFORMED_SOURCE);
    let options = ["--interval-seconds", "6", "--iterations", "3"];
    let command = home.command("work", &options);
    let mut scan = Command::new(command.get_program());
    scan.env_clear()
        .current_dir(command.get_current_dir().unwrap())
        .envs(
            command
                .get_envs()
                .filter_map(|(key, value)| Some((key, value?))),
        )
        .args(command.get_args().filter(|arg| *arg != "--once"))
        .stdout(Stdio::piped());
    let mut scan = scan.spawn().unwrap();
    let output = std::io::BufReader::new(scan.stdout.take().unwrap());
    let mut summaries = serde_json::Deserializer::from_reader(output).into_iter::<Value>();
    let mut next = || summaries.next().unwrap().unwrap();
    assert_eq!(counts(&next()), (4, 0));
    home.append("b.jsonl", &attack("harmless"));
    let changed = next();
    assert_eq!(counts(&changed), (2, 2));
    assert_eq!(changed["detection_flow"]["emitted_detection_count"], 1);
    let last = next();
    assert_eq!(counts(&last), (1, 3));
    assert_eq!(last["source_processing"]["parse_error_source_count"], 1);
    assert!(scan.wait().unwrap().success());
}

/// A commit to an OpenCode store is in the log beside it first, while the store is as
/// it was. A position that was discarded has the store read as well. Windows does not
/// tell which files SQLite opened, so a store is always read there.
#[cfg(unix)]
#[test]
fn an_opencode_store_is_left_out_until_a_commit_or_a_cursor_reset() {
    let home = Home::new();
    let path = home
        .temp
        .path()
        .join("home/.local/share/opencode/opencode.db");
    let store = opencode_relocation::seed_relocated_opencode(&path);
    store.pragma_update(None, "journal_mode", "wal").unwrap();
    opencode_relocation::append_relocated_opencode(&store, 3);
    let options = ["--client", "opencode"];
    // The first read moves the position, and the next one starts there.
    assert_eq!(home.next(&options), (1, 0));
    assert_eq!(home.next(&options), (1, 0));
    assert_eq!(home.next(&options), (0, 1));
    let before = fs::metadata(&path).unwrap();
    opencode_relocation::append_relocated_opencode(&store, 4);
    let after = fs::metadata(&path).unwrap();
    let written = |file: &fs::Metadata| (file.len(), file.modified().unwrap());
    let summary = home.scan(&options);
    assert_eq!(counts(&summary), (1, 0));
    assert_eq!(
        written(&before),
        written(&after),
        "the commit is in the log"
    );
    assert_eq!(home.next(&options), (1, 0), "from the new position");
    assert_eq!(home.next(&options), (0, 1));

    let state = home.state();
    let cursor = |options: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_telltale"));
        command.args(["cursor", options[0], "--state-path"]);
        let output = command.arg(&state).args(&options[1..]).output().unwrap();
        assert_success(&output);
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let list = cursor(&["list"]);
    let known = &list["cursors"][0];
    let text = |key: &str| known[key].as_str().unwrap();
    cursor(&[
        "reset",
        "--source-instance-id",
        text("source_instance_id"),
        "--table",
        text("table"),
        "--expect-cursor",
        text("cursor_digest"),
        "--accept-history-gap",
    ]);
    // The first read moves the position, and the next one starts there.
    assert_eq!(home.next(&options), (1, 0));
    assert_eq!(home.next(&options), (1, 0));
    assert_eq!(home.next(&options), (0, 1));
}
