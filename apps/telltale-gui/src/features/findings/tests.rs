use rune::{Key, KeyEvent, Mods};
use serde_json::json;

use super::*;
use crate::app::testing::{app, runtime, settle, settle_all};
use crate::events::testing::{batch, detection, id, suppress};
use crate::look;

const HOUR: time::Duration = time::Duration::hours(1);

fn with_findings() -> (tempfile::TempDir, App) {
    let root = tempfile::tempdir().unwrap();
    let mut app = app(root.path(), Some("/no/such/telltale"));
    app.events.apply(batch(vec![
        detection("old", "critical", HOUR * 24 * 20, |_| {}),
        detection("quiet", "low", HOUR * 3, suppress),
        detection("claude", "high", HOUR * 2, |event| {
            event["client"] = json!("claude");
            event["evidence"][0]["redacted_value"] = json!("curl https://Example.invalid");
        }),
        detection("new", "low", HOUR, |_| {}),
    ]));
    (root, app)
}

fn shown(app: &App) -> Vec<String> {
    let shown = app.page::<Page>().shown(&app.events);
    shown
        .iter()
        .map(|finding| finding.id().to_owned())
        .collect()
}

#[test]
fn filters_narrow_the_list_and_suppressed_findings_have_their_own() {
    let (_root, mut app) = with_findings();
    assert_eq!(shown(&app), ["new", "claude", "old"].map(id));
    app.page_mut::<Page>().filter.severities = Severities::Suppressed;
    assert_eq!(shown(&app), [id("quiet")]);
    app.page_mut::<Page>().filter.severities = Severities::Only(Severity::Info);
    assert!(shown(&app).is_empty());
    app.page_mut::<Page>().filter.severities = Severities::Urgent;
    assert_eq!(shown(&app), ["claude", "old"].map(id));
    app.page_mut::<Page>().filter.window = Some(Window::Week);
    assert_eq!(shown(&app), ["claude"].map(id));
    app.page_mut::<Page>().filter = Filter::default();
    app.page_mut::<Page>().search = TextEdit::new("example.INVALID");
    assert_eq!(shown(&app), ["claude"].map(id));
    // New events reach a list that was already computed.
    app.page_mut::<Page>().search = TextEdit::default();
    let more = detection("newest", "low", HOUR / 2, |_| {});
    app.events.apply(batch(vec![more]));
    assert_eq!(shown(&app)[0], id("newest"));
}

/// Every text on screen, as a screen reader gets it.
fn on_screen(runtime: &rune::Runtime<App>) -> Vec<String> {
    fn walk(node: &rune::rune_json::Value, texts: &mut Vec<String>) {
        let named = ["name", "value", "description"].into_iter();
        texts.extend(named.filter_map(|field| Some(node.get(field)?.as_str()?.to_owned())));
        let children = node
            .get("children")
            .and_then(|children| children.as_array());
        for child in children.into_iter().flatten() {
            walk(child, texts);
        }
    }
    let mut texts = Vec::new();
    walk(&runtime.accessibility_json(), &mut texts);
    texts
}

#[test]
fn hostile_text_from_a_real_log_is_written_out_wherever_it_is_shown() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = runtime(app(root.path(), Some("/no/such/telltale")));
    let mut records = crate::events::testing::growing_sessions();
    // Names from the log, which appear in other places than the evidence.
    records.push(detection("named", "high", HOUR, |event| {
        event["tool_name"] = json!("sh\u{202e}\u{1b}[2Jell");
        event["session_id"] = json!("s\u{200b}\u{e0041}");
    }));
    runtime.update(|app, tx| {
        app.receive(batch(records), tx);
        app.open(FEATURE.id, tx);
        app.page_mut::<Page>().details = true;
    });
    settle(&mut runtime, |app| app.events.is_shown_whole());
    let ids: Vec<_> = runtime
        .state
        .events
        .findings()
        .map(|finding| finding.id().to_owned())
        .collect();
    assert_eq!(ids.len(), 7);
    let mut seen = String::new();
    for id in ids {
        runtime.update(|app, _| select(app, Some(id)));
        runtime.frame(1.0);
        runtime.frame(1.0);
        for text in on_screen(&runtime) {
            assert!(!text.contains(crate::inert::misleads), "{text:?}");
            seen.push_str(&text);
        }
    }
    // It was on screen, not left out.
    for written in [
        r"\u{1b}[31mHidden instruction",
        r"\u{202e}gpj.exe",
        r"sh\u{202e}\u{1b}[2Jell",
    ] {
        assert!(seen.contains(written), "{written}");
    }
}

/// A row tells its finding from others by the first evidence in the detail.
#[test]
fn a_row_shows_what_the_detail_shows_first() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = runtime(app(root.path(), Some("/no/such/telltale")));
    let evidence = |value: &str, rule: &str| json!({"field": "command", "redacted_value": value, "hash": "b".repeat(64), "rule_id": rule});
    runtime.update(|app, tx| {
        let records = vec![
            detection("one", "high", HOUR, |event| {
                event["evidence"][0]["redacted_value"] = json!("curl\u{202e} -T [redacted]\nexit");
                event["evidence"][0]["rule_id"] = json!("execution.shell");
                let others = event["evidence"].as_array_mut().unwrap();
                others.insert(0, evidence("ls", "execution.other"));
            }),
            detection("bare", "low", HOUR * 2, |event| {
                event["evidence"].as_array_mut().unwrap().remove(0);
                event["session_id"] = json!("0123456789abcdef");
            }),
            detection("quiet", "low", HOUR * 3, suppress),
        ];
        app.receive(batch(records), tx);
        app.open(FEATURE.id, tx);
    });
    settle(&mut runtime, |app| app.events.is_shown_whole());
    runtime.frame(1.0);
    let told = |runtime: &rune::Runtime<App>, words: &str| {
        let texts = on_screen(runtime);
        assert!(
            texts.iter().any(|text| text.contains(words)),
            "{words}: {texts:?}"
        );
    };
    told(
        &runtime,
        r"High · Codex CLI · curl\u{202e} -T [redacted]\nexit",
    );
    told(&runtime, "Low · Codex CLI · Session 01234567\u{2026},");
    // Beside the detail, which names the agent, there is room for less.
    runtime.update(|app, _| select(app, Some(id("one"))));
    runtime.frame(1.5);
    told(&runtime, r"High · curl\u{202e} -T [redacted]\nexit");
    told(&runtime, "Low · Session 01234567\u{2026},");
    runtime.update(|app, _| app.page_mut::<Page>().filter.severities = Severities::Suppressed);
    runtime.frame(2.0);
    told(&runtime, "Suppressed · ls -la");
}

#[test]
fn every_state_keeps_to_the_sizes() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = runtime(app(root.path(), Some("/no/such/telltale")));
    runtime.update(|app, tx| {
        app.receive(batch(vec![]), tx);
        app.open(FEATURE.id, tx);
    });
    settle(&mut runtime, |app| app.events.is_shown_whole());
    look::check(&mut runtime, "scan-now");
    let records = crate::events::testing::growing_sessions();
    let last = records[records.len() - 1].common().event_id.clone();
    runtime.update(|app, tx| app.receive(batch(records), tx));
    settle(&mut runtime, |app| app.events.is_shown_whole());
    look::check(&mut runtime, "findings-rows");
    runtime.update(|app, _| {
        app.page_mut::<Page>().details = true;
        select(app, Some(last));
    });
    look::check(&mut runtime, "finding-more");
    runtime.click("findings-severity-trigger");
    runtime.frame(2.0);
    runtime.settle_all();
    runtime.frame(3.0);
    let elements = runtime.elements();
    let mut last = elements
        .iter()
        .filter(|at| at.text.as_deref() == Some("Suppressed"));
    let menu = |at: &rune::ElementInfo| {
        let mut parents = std::iter::successors(at.parent, |&at| elements[at].parent);
        parents.find(|&at| elements[at].role == "listbox")
    };
    let last = last
        .find(|at| menu(at).is_some())
        .expect("it is in the menu");
    let list = &elements[menu(last).unwrap()];
    let bottom = |at: &rune::ElementInfo| at.rect[1] + at.rect[3];
    assert!(bottom(last) <= bottom(list), "the menu cuts its last entry");
    runtime.key(Key::Escape.into());
    runtime.settle_all();
    runtime.set_viewport((720.0, 720.0), 1.0);
    look::check(&mut runtime, "finding-more");
    for (button, dialog) in [
        ("finding-suppress", "suppress-dialog"),
        ("findings-export", "export-dialog"),
    ] {
        runtime.click(button);
        settle_all(&mut runtime);
        look::check(&mut runtime, dialog);
        runtime.key(Key::Escape.into());
    }
    // The dialog before it closes with the next frame.
    runtime.frame(1.0);
    assert!(runtime.find("finding-timeline").is_some());
    runtime.update(|app, _| export::open_timeline(app));
    settle_all(&mut runtime);
    look::check(&mut runtime, "timeline-dialog");
}

/// Where the transcript cannot be read by ID, the recorded timeline is the way.
#[test]
fn a_session_is_read_only_where_telltale_can_find_it() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = runtime(app(root.path(), Some("/no/such/telltale")));
    let hash = format!("[session:{}]", "a".repeat(64));
    let masked = move |event: &mut serde_json::Value| event["session_id"] = json!(hash);
    runtime.update(|app, tx| {
        let records = vec![
            detection("known", "high", HOUR, |_| {}),
            detection("masked", "high", HOUR, masked),
        ];
        app.receive(batch(records), tx);
        app.open(FEATURE.id, tx);
    });
    settle(&mut runtime, |app| app.events.is_shown_whole());
    for (name, readable) in [("known", true), ("masked", false)] {
        runtime.update(|app, _| select(app, Some(id(name))));
        runtime.frame(1.0);
        assert_eq!(runtime.find("finding-read").is_some(), readable, "{name}");
        assert_eq!(runtime.find("finding-timeline").is_some(), !readable);
    }
}

#[test]
fn an_open_finding_stays_open_when_a_later_report_replaces_it() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = runtime(app(root.path(), Some("/no/such/telltale")));
    let mut records = crate::events::testing::growing_sessions();
    let later = records.split_off(6);
    let first = records[0].common().event_id.clone();
    let session = records[0].common().session_id.clone();
    runtime.update(|app, tx| {
        app.receive(batch(records), tx);
        app.open(FEATURE.id, tx);
        app.page_mut::<Page>().details = true;
    });
    settle(&mut runtime, |app| app.events.is_shown_whole());
    runtime.update(|app, _| select(app, Some(first.clone())));
    runtime.frame(1.0);
    runtime.update(|app, tx| app.receive(batch(later), tx));
    runtime.frame(1.0);
    runtime.frame(1.0);
    let finding = runtime.state.events.finding(&first).unwrap();
    assert_ne!(finding.id(), first);
    assert_eq!(finding.record.common().session_id, session);
    let texts = on_screen(&runtime);
    assert!(runtime.find("finding").is_some());
    assert!(texts.iter().any(|text| text.contains("Earlier reports")));
}

#[test]
fn the_badge_counts_urgent_findings_until_the_page_is_opened() {
    let (_root, mut app) = with_findings();
    assert_eq!(badge(&app).as_deref(), Some("2 new"));
    mark_seen(&mut app);
    assert_eq!(badge(&app), None);
}

fn click(runtime: &mut rune::Runtime<App>, key: &str, clock: f64) {
    let (x, y) = runtime
        .find(key)
        .unwrap_or_else(|| panic!("{key} is not on the page"));
    runtime.pointer_down(x, y);
    runtime.pointer_up(x, y);
    runtime.frame(clock);
}

#[test]
fn a_finding_opens_beside_the_list_and_escape_closes_it() {
    let (_root, app) = with_findings();
    let mut runtime = runtime(app);
    runtime.update(|app, tx| show(app, Target::Filter(Severities::Any, None), tx));
    settle(&mut runtime, |app| app.events.is_shown_whole());
    for step in 1..5 {
        runtime.frame(f64::from(step) * 0.1);
    }
    click(&mut runtime, &id("claude"), 1.0);
    assert_eq!(runtime.state.page::<Page>().selected, Some(id("claude")));
    assert!(runtime.find("finding").is_some() && runtime.find("findings-list").is_some());
    runtime.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::default(),
    });
    runtime.frame(2.0);
    assert!(runtime.state.page::<Page>().selected.is_none());
}

#[test]
fn five_thousand_findings_are_filtered_once_per_change() {
    let root = tempfile::tempdir().unwrap();
    let mut app = app(root.path(), None);
    let many = (0..5_000).map(|index| {
        let age = time::Duration::minutes(5_000 - index);
        detection(&format!("finding-{index}"), "high", age, |_| {})
    });
    app.events.apply(batch(many.collect()));
    app.page_mut::<Page>().search = TextEdit::new("no such text");
    let started = std::time::Instant::now();
    assert!(shown(&app).is_empty());
    let first = started.elapsed();
    let kept = app.page::<Page>().shown(&app.events);
    assert!(Rc::ptr_eq(&kept, &app.page::<Page>().shown(&app.events)));
    eprintln!("a search over 5,000 findings took {first:?}");
}

#[test]
fn new_findings_come_into_view_at_the_top_of_the_list() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = runtime(app(root.path(), Some("/no/such/telltale")));
    let add = |runtime: &mut rune::Runtime<App>, index: i64| {
        let age = time::Duration::minutes(100 - index);
        let one = detection(&format!("finding-{index}"), "high", age, |_| {});
        runtime.update(|app, _| drop(app.events.apply(batch(vec![one]))));
        for step in 1..=5 {
            runtime.frame(index as f64 + f64::from(step) * 0.1);
        }
    };
    runtime.update(|app, tx| app.open("findings", tx));
    add(&mut runtime, 1);
    settle(&mut runtime, |app| app.events.is_shown_whole());
    (2..=20).for_each(|index| add(&mut runtime, index));
    let (_, top) = runtime.find("findings-list").unwrap();
    let (_, newest) = runtime.find(&id("finding-20")).expect("it is in view");
    assert!(
        newest < top,
        "the newest is at {newest}, above the middle {top}"
    );
    assert!(newest > 0.0);
}

#[cfg(unix)]
#[test]
fn a_suppression_being_saved_stays_open_and_answers_only_its_own_dialog() {
    use std::os::unix::fs::PermissionsExt;
    let (root, mut app) = with_findings();
    // Refuses the entry, but only once the test says so.
    let program = root.path().join("telltale");
    let go = root.path().join("go");
    let script = format!(
        "#!/bin/sh\n[ \"$1\" = rules ] && exit 1\nwhile [ ! -e '{}' ]; do sleep 0.02; done\necho no >&2; exit 1\n",
        go.display()
    );
    std::fs::write(&program, script).unwrap();
    std::fs::set_permissions(&program, PermissionsExt::from_mode(0o700)).unwrap();
    app.cli = Some(crate::cli::Cli::new(&program));
    app.page_mut::<Page>().selected = Some(id("claude"));
    let mut runtime = runtime(app);
    runtime.update(|app, tx| {
        app.open("findings", tx);
        suppress::open(app, tx);
    });
    settle(&mut runtime, |app| app.events.is_shown_whole());
    for step in 1..=5 {
        runtime.frame(f64::from(step) * 0.2);
    }
    runtime.click("suppress-go");
    runtime.frame(1.2);
    runtime.click("suppress-cancel");
    runtime.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::default(),
    });
    runtime.frame(1.4);
    let first = runtime.state.page_mut::<Page>().suppress.take();
    assert!(first.is_some(), "it closed while it was being saved");

    // Another dialog, should one be there anyway, is left alone.
    runtime.update(suppress::open);
    std::fs::write(go, "").unwrap();
    // The refusal is shown as a notice instead.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while runtime.find("notice").is_none() {
        assert!(std::time::Instant::now() < deadline, "the save never ended");
        let polled = std::cell::Cell::new(false);
        settle(&mut runtime, |_| polled.replace(true));
    }
    let second = runtime.state.page::<Page>().suppress.as_ref();
    assert!(second.is_some_and(|draft| draft.is_untouched()));
}
