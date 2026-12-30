use super::*;
use crate::app::testing::{app, runtime, settle};
use crate::events::testing::{batch, detection, id, suppress};
use crate::look;

const HOUR: Duration = Duration::hours(1);

#[test]
fn a_tally_counts_the_window_without_suppressed_findings() {
    let root = tempfile::tempdir().unwrap();
    let mut app = app(root.path(), None);
    app.events.apply(batch(vec![
        detection("older", "critical", HOUR * 24 * 8, |_| {}),
        detection("yesterday", "high", HOUR * 30, |_| {}),
        detection("hidden", "high", HOUR, suppress),
        detection("today", "low", HOUR, |_| {}),
    ]));
    let tally = Tally::of(
        app.events.findings(),
        Window::Week,
        OffsetDateTime::now_utc(),
    );
    assert_eq!(tally.severities, [0, 1, 0, 1, 0]);
    assert_eq!(tally.urgent(), 1);
    // 30 hours ago is five bars of six hours before the last.
    let none = [0; 5];
    let last = [[0, 1, 0, 0, 0], none, none, none, none, [0, 0, 0, 1, 0]];
    assert_eq!(tally.bars[22..], last);
}

#[test]
fn a_count_opens_its_findings() {
    let root = tempfile::tempdir().unwrap();
    let mut app = app(root.path(), Some("/no/such/telltale"));
    app.events.apply(batch(vec![
        detection("one", "high", HOUR, |_| {}),
        detection("two", "low", HOUR, |_| {}),
    ]));
    let mut runtime = runtime(app);
    let (x, y) = runtime.find("overview-High").unwrap();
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
fn every_state_keeps_to_the_sizes() {
    let root = tempfile::tempdir().unwrap();
    let mut app = app(root.path(), Some("/no/such/telltale"));
    app.events.apply(batch(vec![]));
    let mut runtime = runtime(app);
    look::check(&mut runtime, "scan-now");
    runtime.update(|app, tx| {
        let one = detection("one", "high", HOUR, |_| {});
        app.receive(batch(vec![one, detection("two", "low", HOUR, |_| {})]), tx);
        app.events.health = Some(Health {
            at: OffsetDateTime::now_utc(),
            ok: false,
            errors: 1,
            rules: 40,
            sources: [("codex".to_owned(), 3)].into(),
        });
    });
    look::check(&mut runtime, "overview-chart");
}

#[test]
fn monitoring_is_on_only_once_it_watches() {
    let root = tempfile::tempdir().unwrap();
    let mut app = app(root.path(), Some("/no/such/telltale"));
    app.events
        .apply(batch(vec![detection("one", "low", HOUR, |_| {})]));
    let mut runtime = runtime(app);
    for (state, is_on) in [
        (MonitorState::Off, false),
        (MonitorState::Starting, false),
        (MonitorState::Watching, true),
        (MonitorState::Stopping, false),
    ] {
        runtime.update(|app, _| app.monitor.state = state.clone());
        runtime.frame(0.1);
        let says = |words: &str| {
            let elements = runtime.elements();
            elements.iter().any(|at| at.text.as_deref() == Some(words))
        };
        assert_eq!(says("Live monitoring is on"), is_on, "{state:?}");
        assert_eq!(says("No scan recorded"), !is_on, "{state:?}");
    }
    runtime.state.monitor.state = MonitorState::Off;
}

#[test]
fn few_findings_look_like_few() {
    assert_eq!(bar_height(1, 1), CHART_HEIGHT / 4.0);
    assert_eq!(bar_height(3, 9), CHART_HEIGHT / 3.0);
    assert_eq!(bar_height(9, 9), CHART_HEIGHT);
    assert_eq!(bar_height(1, 5_000), 2.0);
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
fn the_list_follows_the_window_with_urgent_findings_first() {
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
    assert_eq!(week, ["urgent", "older", "newest"].map(id));
    assert!(listed(Window::Week, now + Duration::days(20)).is_empty());
}
