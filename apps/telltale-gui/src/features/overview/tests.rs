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
