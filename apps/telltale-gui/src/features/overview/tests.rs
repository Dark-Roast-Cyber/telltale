use telltale_schema::event::Event3Record;

use super::*;
use crate::app::testing::{app, runtime, says, settle, settle_all};
use crate::config::Refusal;
use crate::events::testing::{batch, detection, id, suppress};
use crate::look;

const HOUR: Duration = Duration::hours(1);

#[test]
fn a_count_opens_its_findings() {
    let root = tempfile::tempdir().unwrap();
    let mut app = app(root.path(), Some("/no/such/telltale"));
    app.events.apply(batch(vec![
        detection("one", "medium", HOUR, |_| {}),
        detection("two", "low", HOUR, |_| {}),
    ]));
    let mut runtime = runtime(app);
    let (x, y) = runtime.find("overview-Medium").unwrap();
    runtime.pointer_down(x, y);
    runtime.pointer_up(x, y);
    runtime.frame(0.05);
    settle(&mut runtime, |app| app.events.is_shown_whole());
    for step in 1..5 {
        runtime.frame(f64::from(step) * 0.1);
    }
    assert!(runtime.find(&id("one")).is_some(), "the finding is listed");
    assert!(runtime.find(&id("two")).is_none(), "the filter is applied");
}

#[test]
fn every_state_is_told_apart_and_keeps_to_the_sizes() {
    let health = |hours: i64, errors, sessions| Health {
        at: OffsetDateTime::now_utc() - HOUR * hours as i32,
        ok: errors == 0,
        errors,
        sources: [("codex".to_owned(), sessions)].into(),
    };
    let one = |severity: &'static str| detection(severity, severity, HOUR, |_| {});
    let serious = || vec![one("critical"), one("high"), one("medium"), one("low")];
    let minor = || vec![one("low"), one("informational")];
    let failed = |reason: &str| MonitorState::Failed(reason.into());
    type Change = Box<dyn Fn(&mut App)>;
    let set = |change: fn(&mut App)| -> Change { Box::new(change) };
    let is =
        |state: MonitorState| -> Change { Box::new(move |app| app.monitor.state = state.clone()) };
    /// Its name, what was found, the last scan, the rest, and what it says.
    type Case = (
        &'static str,
        Vec<Event3Record>,
        Option<Health>,
        Change,
        &'static [&'static str],
    );
    let cases: Vec<Case> = vec![
        (
            "many",
            serious(),
            Some(health(3, 0, 9)),
            set(|_| {}),
            &[
                "1 critical and 1 high findings",
                "Also\u{a0} | 1 medium | \u{a0}and\u{a0} | 1 low",
                "Last scan 3h ago, 9 sessions | ",
                "Most serious",
            ],
        ),
        (
            "only low",
            minor(),
            Some(health(3, 0, 9)),
            set(|_| {}),
            &["Nothing urgent | 1 low | \u{a0}and\u{a0} | 1 info | Last scan"],
        ),
        (
            "calm",
            vec![],
            Some(health(3, 0, 9)),
            set(|_| {}),
            &["Nothing found in 7 days | Last scan 3h ago, 9 sessions"],
        ),
        (
            "old",
            vec![],
            Some(health(50, 0, 9)),
            set(|_| {}),
            &["Last scan 2d ago, 9 sessions. Newer activity is not checked"],
        ),
        (
            "no sessions",
            vec![],
            Some(health(3, 0, 0)),
            set(|_| {}),
            &[
                "No agent sessions found | Use an agent that Telltale can check, then scan again.",
                "See which agents | Last scan 3h ago, 0 sessions",
            ],
        ),
        (
            "errors",
            vec![],
            Some(health(3, 2, 9)),
            set(|_| {}),
            &[
                "The last scan is incomplete | Last scan 3h ago, 9 sessions | The last scan had 2 errors, so",
            ],
        ),
        ("never", vec![], None, set(|_| {}), &["No scans yet"]),
        (
            "first scan",
            vec![],
            None,
            set(|app| app.scanning = true),
            &["Checking your agents' sessions", "Scanning\u{2026}"],
        ),
        (
            "scanning",
            serious(),
            Some(health(3, 0, 9)),
            set(|app| app.scanning = true),
            &[
                "1 critical and 1 high findings",
                "Scanning\u{2026} | ",
                "Last scan 3h ago",
            ],
        ),
        (
            "first scan failed",
            vec![],
            None,
            set(|app| app.scan_problem = Some("disk full".into())),
            &["The scan failed | Disk full | Try again"],
        ),
        (
            "scan failed",
            serious(),
            Some(health(3, 0, 9)),
            set(|app| app.scan_problem = Some("disk full".into())),
            &[
                "The scan failed | Disk full",
                "Last scan 3h ago, 9 sessions",
            ],
        ),
        (
            "not sent",
            serious(),
            Some(health(3, 0, 9)),
            set(|app| {
                app.events.sent(&serde_json::json!({
                    "sink_failures": [{"name": "splunk", "error": "HEC request failed: refused"}],
                    "delivery": {"durable_first_write": true},
                }));
            }),
            &[
                "Events may not have reached splunk | HEC request failed: refused. The events are saved on this computer. | Open outputs",
                "1 critical and 1 high findings",
            ],
        ),
        (
            "refused",
            serious(),
            Some(health(3, 0, 9)),
            set(|app| {
                let refusal = "invalid risk thresholds: low=90";
                let ticket = app.events.config.begin();
                app.events
                    .config
                    .finish(ticket, Ok(Some(refused(refusal, false))));
                app.scan_problem = Some(refusal.into());
                app.monitor.state = MonitorState::Failed("invalid risk thresholds: low=90".into());
            }),
            &[
                "The configuration does not load | Invalid risk thresholds: low=90 | Open config files",
            ],
        ),
        (
            "starting",
            vec![],
            Some(health(3, 0, 9)),
            is(MonitorState::Starting),
            &["Nothing found in 7 days | Live monitoring is starting"],
        ),
        (
            "on",
            vec![],
            Some(health(3, 0, 9)),
            is(MonitorState::Watching),
            &["Nothing found in 7 days | Live monitoring is on"],
        ),
        (
            "stopping",
            vec![],
            Some(health(3, 0, 9)),
            is(MonitorState::Stopping),
            &["Nothing found in 7 days | Last scan 3h ago"],
        ),
        (
            "stopped",
            serious(),
            Some(health(3, 0, 9)),
            is(failed("Telltale did not start: x")),
            &[
                "Live monitoring stopped, so new activity is not checked | Telltale did not start: x",
                "Last scan 3h ago, 9 sessions",
            ],
        ),
    ];
    let mut told = std::collections::BTreeSet::new();
    for (name, records, health, change, words) in cases {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = runtime(app(root.path(), Some("/no/such/telltale")));
        runtime.update(|app, tx| {
            app.receive(batch(records), tx);
            app.events.health = health;
            change(app);
        });
        look::check(&mut runtime, "page-overview");
        let says = says(&runtime);
        for words in words {
            assert!(says.contains(words), "{name}: {words:?} not in {says:?}");
        }
        assert!(told.insert(says), "{name} looks like another state");
        assert!(runtime.find("notice").is_none(), "{name}");
        runtime.state.monitor.state = MonitorState::Off;
    }
}

/// Whatever was found, and whether live monitoring is on or not.
#[test]
fn what_went_wrong_in_the_last_scan_is_always_said() {
    let scan = |ok, errors| Health {
        at: OffsetDateTime::now_utc() - HOUR,
        ok,
        errors,
        sources: [("codex".to_owned(), 9)].into(),
    };
    let scans = [
        (scan(true, 0), None, None),
        (scan(true, 2), None, Some("2 errors")),
        (scan(false, 0), None, Some("a problem")),
        (scan(true, 0), Some("disk full"), Some("Disk full")),
    ];
    let states = [
        MonitorState::Off,
        MonitorState::Starting,
        MonitorState::Watching,
        MonitorState::Failed("no monitor".into()),
    ];
    for found in [None, Some("low"), Some("high")] {
        for state in &states {
            for (health, failed, told) in &scans {
                let root = tempfile::tempdir().unwrap();
                let mut runtime = runtime(app(root.path(), Some("/no/such/telltale")));
                runtime.update(|app, tx| {
                    let records = found.map(|severity| detection("a", severity, HOUR, |_| {}));
                    app.receive(batch(records.into_iter().collect()), tx);
                    app.events.health = Some(health.clone());
                    app.scan_problem = failed.map(str::to_owned);
                    app.monitor.state = state.clone();
                });
                look::check(&mut runtime, "page-overview");
                let says = says(&runtime);
                let case = format!("{found:?}, {state:?}, {told:?}: {says}");
                assert_eq!(
                    says.contains("problem"),
                    *told == Some("a problem"),
                    "{case}"
                );
                assert!(told.is_none_or(|told| says.contains(told)), "{case}");
                if health.has_errors() {
                    assert!(!says.contains("Nothing"), "{case}");
                }
                if let MonitorState::Failed(_) = state {
                    assert!(says.contains("No monitor"), "{case}");
                }
                runtime.state.monitor.state = MonitorState::Off;
            }
        }
    }
}

/// `telltale rules catalog` does not read outputs or allowlists.
#[cfg(unix)]
#[test]
fn a_configuration_only_the_check_refuses_is_known_from_the_start() {
    let root = tempfile::tempdir().unwrap();
    let program = root.path().join("telltale");
    let answer = r#"#!/bin/sh
case "$1 $2" in
"config validate") echo 'missing sinks' >&2; exit 1 ;;
"commands "*) echo '{"commands": []}' ;;
*) echo '{"entries": []}' ;;
esac
"#;
    crate::app::testing::script(&program, answer);
    let mut runtime = runtime(app(root.path(), program.to_str()));
    runtime.update(|app, tx| {
        app.receive(batch(vec![]), tx);
        // As when the app starts.
        let program = program.to_string_lossy().into_owned();
        app.prefs.set("telltale_path", &program).unwrap();
        app.reconnect(tx);
    });
    settle_all(&mut runtime);
    let says = says(&runtime);
    assert!(
        says.contains("The configuration does not load | Missing sinks"),
        "{says}"
    );
}

#[test]
fn findings_that_can_no_longer_be_read_are_said() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = runtime(app(root.path(), Some("/no/such/telltale")));
    runtime.update(|app, tx| {
        app.receive(batch(vec![detection("a", "low", HOUR, |_| {})]), tx);
        let blocked = events::Batch {
            blocked: true,
            ..batch(vec![])
        };
        app.receive(blocked, tx);
        app.notify("Something else", tx);
    });
    for page in ["overview", "findings"] {
        runtime.update(|app, tx| app.open(page, tx));
        settle_all(&mut runtime);
        look::check(&mut runtime, "journal-problem");
        assert!(says(&runtime).contains(events::BLOCKED), "{page}");
    }
}

#[cfg(unix)]
#[test]
fn a_failure_is_announced_once() {
    for page in ["overview", "rules"] {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = runtime(app(root.path(), Some("/usr/bin/false")));
        runtime.update(|app, tx| {
            app.receive(batch(vec![]), tx);
            app.open(page, tx);
        });
        settle_all(&mut runtime);
        runtime.update(|app, _| app.start_monitor());
        settle(&mut runtime, |app| !app.monitor.is_on());
        runtime.frame(1.0);
        assert_eq!(runtime.find("problem").is_some(), page == "overview");
        assert_eq!(runtime.find("notice").is_none(), page == "overview");
    }
}

/// `telltale` refuses the configuration until it is mended.
#[cfg(unix)]
#[test]
fn a_broken_configuration_is_known_without_a_scan() {
    let root = tempfile::tempdir().unwrap();
    let program = root.path().join("telltale");
    let answer = r#"#!/bin/sh
[ -e "$(dirname "$0")/mended" ] || [ "$3" = --no-local-config ] || { echo 'invalid x' >&2; exit 1; }
echo '{"entries": []}'
"#;
    crate::app::testing::script(&program, answer);
    let mut runtime = runtime(app(root.path(), program.to_str()));
    runtime.update(|app, tx| {
        app.receive(batch(vec![]), tx);
        app.refresh(tx);
        events::check_config(app);
    });
    settle_all(&mut runtime);
    assert!(runtime.find("config-problem").is_some());
    std::fs::write(root.path().join("mended"), "").unwrap();
    runtime.update(|app, tx| app.refresh(tx));
    settle_all(&mut runtime);
    runtime.frame(1.0);
    assert!(runtime.state.events.refused().is_none());
}

/// The button that started the first scan goes away with the empty page.
#[test]
fn after_the_first_scan_the_focus_is_not_on_the_monitor_switch() {
    let focused = |runtime: &rune::Runtime<App>| {
        let elements = runtime.elements();
        let focused = elements.iter().find(|element| element.focused);
        focused.and_then(|element| element.key.clone())
    };
    let first = id("one");
    for (page, next) in [("overview", "scan-now"), ("findings", first.as_str())] {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = runtime(app(root.path(), Some("/no/such/telltale")));
        runtime.update(|app, tx| {
            app.receive(batch(vec![]), tx);
            app.open(page, tx);
        });
        settle(&mut runtime, |app| app.events.is_shown_whole());
        runtime.update(|_, tx| tx.focus("scan-now", true));
        runtime.frame(0.2);
        runtime.key(rune::Key::Text(" ".into()).into());
        runtime.frame(0.3);
        assert!(runtime.state.scanning);
        assert_eq!(focused(&runtime).as_deref(), Some("scan-now"), "{page}");
        settle(&mut runtime, |app| !app.scanning);
        let one = detection("one", "high", HOUR, |_| {});
        runtime.update(|app, tx| app.receive(batch(vec![one]), tx));
        runtime.frame(0.4);
        runtime.frame(1.0);
        assert_eq!(focused(&runtime).as_deref(), Some(next), "{page}");
        runtime.key(rune::Key::Text(" ".into()).into());
        assert!(!runtime.state.monitor.is_on());
    }
}

#[test]
fn the_list_follows_the_window_with_the_most_severe_findings_first() {
    let mut events = events::Events::default();
    events.apply(batch(vec![
        detection("older", "critical", HOUR * 50, |_| {}),
        detection("urgent", "high", HOUR * 5, |_| {}),
        detection("quiet", "critical", HOUR * 2, suppress),
        detection("newest", "low", HOUR, |_| {}),
    ]));
    let now = OffsetDateTime::now_utc();
    let listed = |window, now| -> Vec<_> {
        let listed = leading(counted(events.findings(), window, now));
        listed
            .iter()
            .map(|finding| finding.id().to_owned())
            .collect()
    };
    assert_eq!(listed(Window::Day, now), ["urgent", "newest"].map(id));
    let week = listed(Window::Week, now);
    assert_eq!(week, ["older", "urgent", "newest"].map(id));
    assert!(listed(Window::Week, now + Duration::days(20)).is_empty());
}

fn refused(reason: &str, only_hooks: bool) -> Refusal {
    let reason = reason.into();
    Refusal { reason, only_hooks }
}

/// Scans do not read what only hooks refuse.
#[test]
fn a_refusal_by_hooks_does_not_hide_why_a_scan_failed() {
    for only_hooks in [true, false] {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = runtime(app(root.path(), Some("/no/such/telltale")));
        runtime.update(|app, tx| {
            app.receive(batch(vec![]), tx);
            let ticket = app.events.config.begin();
            let refusal = refused("ask is above deny", only_hooks);
            app.events.config.finish(ticket, Ok(Some(refusal)));
            app.scan_problem = Some("disk full".into());
            app.monitor.state = MonitorState::Failed("no monitor".into());
        });
        look::check(&mut runtime, "page-overview");
        let says = says(&runtime);
        assert!(says.contains("Ask is above deny"), "{says}");
        assert_eq!(says.contains("Disk full"), only_hooks, "{says}");
        assert_eq!(says.contains("No monitor"), only_hooks, "{says}");
    }
}

#[test]
fn a_check_that_could_not_be_made_is_said() {
    for found in [true, false] {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = runtime(app(root.path(), Some("/no/such/telltale")));
        runtime.update(|app, tx| {
            let records = found.then(|| detection("a", "high", HOUR, |_| {}));
            app.receive(batch(records.into_iter().collect()), tx);
            let ticket = app.events.config.begin();
            app.events.config.finish(ticket, Err("disk full".into()));
        });
        look::check(&mut runtime, "page-overview");
        let says = says(&runtime);
        assert!(
            says.contains("The configuration could not be checked"),
            "{says}"
        );
        assert!(!says.contains("does not load"), "{says}");
    }
}

#[test]
fn a_scan_without_any_report_is_not_called_no_scan() {
    for found in [true, false] {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = runtime(app(root.path(), Some("/no/such/telltale")));
        runtime.update(|app, tx| {
            let records = found.then(|| detection("a", "high", HOUR, |_| {}));
            app.receive(batch(records.into_iter().collect()), tx);
            app.events.scanned("{}");
        });
        look::check(&mut runtime, "page-overview");
        let says = says(&runtime);
        assert!(!says.contains("No scan"), "{says}");
        let told = if found {
            "Last scan"
        } else {
            "The scan finished"
        };
        assert!(says.contains(told), "{says}");
    }
}
