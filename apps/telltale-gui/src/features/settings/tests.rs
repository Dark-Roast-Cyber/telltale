use std::collections::BTreeSet;

#[cfg(unix)]
use rune::Runtime;
use serde_json::json;

use super::data::{SettingsFile, Shown, join, outbox_path};
use super::*;
#[cfg(unix)]
use crate::app::testing::{app, runtime};
use crate::config::MANAGED;

/// `telltale config show` of 0.8.6, with a settings file that names
/// `tokenization` so its keys are listed.
const SAMPLE: &str = include_str!("sample.json");

fn sample() -> Shown {
    serde_json::from_str(SAMPLE).unwrap()
}

fn file(name: &str, user: bool, document: Value) -> SettingsFile {
    SettingsFile {
        name: name.into(),
        user,
        hash: format!("hash of {name}"),
        document,
    }
}

/// The sample with `key` won by `source`.
fn joined(key: &str, value: Value, origin: &str, source: &str, files: &[SettingsFile]) -> Setting {
    let mut shown = sample();
    let setting = shown.settings.get_mut(key).unwrap();
    setting.value = value;
    setting.origin = origin.into();
    setting.source = Some(source.into());
    let path = |name: &str| (name == "TELLTALE_DIAGNOSTICS_PATH").then(|| "/from/env".to_owned());
    join(shown, files, &path).remove(key).unwrap()
}

#[test]
fn every_known_setting_is_a_real_one() {
    let shown = sample().settings;
    let missing: Vec<_> = catalog::KNOWN
        .iter()
        .filter(|known| !shown.contains_key(known.key))
        .map(|known| known.key)
        .collect();
    assert!(missing.is_empty(), "no longer in telltale: {missing:?}");
    let keys: BTreeSet<_> = catalog::KNOWN.iter().map(|known| known.key).collect();
    assert_eq!(keys.len(), catalog::KNOWN.len(), "a key is listed twice");
    for known in catalog::KNOWN {
        let default = &shown[known.key].default;
        if !known.choices.is_empty() {
            let is_default = |(id, _): &(&str, &str)| default == id;
            assert!(known.choices.iter().any(is_default), "{}", known.key);
        }
        assert_eq!(known.empty.is_some(), default.is_null(), "{}", known.key);
    }
}

/// A new setting needs nothing here, but one that is gone must leave the
/// catalog. Run by `scripts/gui-contract`.
#[test]
#[ignore = "needs a telltale executable in TELLTALE_BIN"]
fn the_installed_telltale_has_every_setting_the_catalog_describes() {
    let program = std::env::var("TELLTALE_BIN").unwrap();
    let output = std::process::Command::new(program)
        .args(["config", "show"])
        .output()
        .unwrap();
    let live: Shown = serde_json::from_slice(&output.stdout).unwrap();
    // Left out of `config show` until a file mentions them.
    let keys = catalog::KNOWN.iter().map(|known| known.key);
    let gone: Vec<_> = keys
        .filter(|key| !key.starts_with("tokenization.") && !live.settings.contains_key(*key))
        .collect();
    assert!(gone.is_empty(), "{gone:?}");
}

#[test]
fn a_setting_this_app_does_not_know_still_appears() {
    let shown: Shown = serde_json::from_value(json!({"settings": {
        "watch.review.idle_timeout_secs": {"value": 120, "default": 60},
        "sandbox.enabled": {"value": true, "default": false, "origin": "default"},
        "sandbox.profile.enabled": {"value": true, "default": false},
    }}))
    .unwrap();
    let settings = join(shown, &[], &|_| None);
    let groups = view::groups(&settings, &[]);
    let titles: Vec<_> = groups.iter().map(|(title, _)| title.as_str()).collect();
    assert_eq!(titles, ["Timing and limits", "Sandbox"]);
    let labels: Vec<_> = settings.keys().map(|key| catalog::label(key)).collect();
    assert_eq!(labels, ["Enabled", "Profile", "Review idle timeout"]);
    let key = "watch.review.idle_timeout_secs";
    let Control::Number {
        scale: Some(scale),
        optional: false,
    } = control(key, &settings[key])
    else {
        panic!("a number field");
    };
    assert_eq!(scale.suffix, "min");
}

#[test]
fn numbers_are_shown_in_a_unit_that_keeps_them_whole() {
    let shown = |key, value: u64| {
        let scale = catalog::scale(key, [value]);
        let field = to_field(&Value::from(value), scale);
        assert_eq!(from_field(field, scale), Value::from(value));
        (field.unwrap(), scale.map_or("", |scale| scale.suffix))
    };
    assert_eq!(shown("a.max_bytes", 104_857_600), (100.0, "MiB"));
    assert_eq!(shown("a.max_bytes", 1_000), (1_000.0, "bytes"));
    assert_eq!(shown("a.wait_ms", 500), (500.0, "ms"));
    assert_eq!(shown("a.every_seconds", 86_400), (24.0, "hours"));
    assert_eq!(shown("a.every_seconds", 0), (0.0, "min"));
    assert_eq!(shown("a.keep", 5), (5.0, ""));
    let minutes = catalog::scale("a.every_seconds", [60]);
    assert_eq!(from_field(Some(1.5), minutes), json!(90));
    assert_eq!(from_field(None, minutes), Value::Null);
}

#[test]
fn the_winning_source_decides_what_can_be_changed() {
    let key = "log_rotation.keep";
    let set = |keep: u64| json!({"log_rotation": {"keep": keep}});
    let files = [
        file("10-fleet.yaml", false, set(7)),
        file(MANAGED, true, set(9)),
        file("95-mine.yaml", true, set(11)),
    ];

    let own = joined(key, json!(9), "settings_file", &files[1].hash, &files[..2]);
    assert!(own.own && own.lock.is_none() && own.from.is_none());
    assert_eq!(own.base, json!(7), "what applies without the app's file");

    let earlier = joined(key, json!(7), "settings_file", &files[0].hash, &files[..1]);
    assert_eq!(earlier.from.as_deref(), Some("10-fleet.yaml"));
    assert!(earlier.lock.is_none() && earlier.can_reset());

    let later = joined(key, json!(11), "settings_file", &files[2].hash, &files);
    assert!(later.lock.unwrap().contains("95-mine.yaml"));

    let name = "TELLTALE_LOG_ROTATE_KEEP";
    let environment = joined(key, json!(3), "environment", name, &files);
    assert_eq!(environment.lock.unwrap(), format!("Set by {name}"));
}

#[test]
fn a_path_is_shown_instead_of_its_hash() {
    let key = "diagnostics.path";
    let hash = json!("a".repeat(64));
    let files = [file(
        MANAGED,
        true,
        json!({"diagnostics": {"path": "/from/file"}}),
    )];
    let set = joined(key, hash.clone(), "settings_file", &files[0].hash, &files);
    assert_eq!(set.value, json!("/from/file"));
    let set = joined(key, hash, "environment", "TELLTALE_DIAGNOSTICS_PATH", &[]);
    assert_eq!(set.value, json!("/from/env"));
}

#[test]
fn a_search_finds_labels_and_keys() {
    let settings = join(sample(), &[], &|_| None);
    let find = |words: &[&str]| -> Vec<String> {
        let words: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
        let groups = view::groups(&settings, &words);
        groups.into_iter().flat_map(|(_, keys)| keys).collect()
    };
    assert_eq!(
        find(&["heartbeat"]),
        ["events.health_heartbeat_interval_seconds"]
    );
    assert_eq!(find(&["timing", "ms"]).len(), 2);
    // Those have their home on another page.
    assert!(find(&["hooks"]).is_empty() && find(&["community"]).is_empty());
    let elsewhere = settings.keys().filter(|key| is_elsewhere(key)).count();
    assert_eq!(find(&[]).len() + elsewhere, settings.len());
}

#[test]
fn the_queue_is_known_only_from_the_delivery_that_applies() {
    let durable = json!({"delivery": {"policy": "durable", "outbox_path": "/box.sqlite"}});
    let direct = json!({"delivery": {"policy": "best_effort"}});
    let other = json!({"sinks": []});
    let path = |documents: &[&Value]| outbox_path(documents.iter().map(|&value| value.clone()));
    assert_eq!(path(&[&durable, &other]).as_deref(), Some("/box.sqlite"));
    assert_eq!(path(&[&durable, &direct]), None);
    assert_eq!(path(&[&other]), None);
}

/// An earlier release has fewer counts, and a later one may have more.
#[test]
fn the_queue_tells_what_is_not_sent() {
    let words = |queue: Value| view::queue_words(&serde_json::from_value(queue).unwrap());
    let earlier = json!({"pending_depth": 3, "dead_count": 2});
    assert_eq!(words(earlier), "3 waiting, 2 given up");
    let now = json!({"pending_depth": 3, "blocked_count": 1, "dead_count": 5,
        "given_up_count": 2, "resting_count": 4, "attention_reasons": ["new"], "later": {}});
    let told = "3 waiting, 1 of them held back, 2 given up, \
        4 kept until the sink is configured again";
    assert_eq!(words(now), told);
    let removed = json!({"pending_depth": 0, "resting_count": 100});
    assert_eq!(
        words(removed),
        "100 kept until the sink is configured again"
    );
    assert_eq!(words(json!({"pending_depth": 0})), "Nothing waiting");
}

#[test]
fn a_queue_that_cannot_be_read_is_not_an_empty_one() {
    let status = |health: &str| format!(r#"{{"durable_queue_health": {health}}}"#);
    let queues = |health: &str| super::data::queues(&status(health));
    assert_eq!(queues(r#"{"mode": "unavailable", "sinks": {}}"#), None);
    assert!(queues(r#"{"mode": "durable", "sinks": {"a": {}}}"#).is_some());
    assert_eq!(super::data::queues("no_native_health"), None);
}

/// A `telltale` that has the sample's settings, refuses `keep: 13` and sets
/// nothing itself.
#[cfg(unix)]
fn fake(root: &std::path::Path) -> String {
    let shown = root.join("shown.json");
    std::fs::write(&shown, SAMPLE).unwrap();
    let program = root.join("telltale");
    let script = format!(
        "#!/bin/sh\n\
         case \"$1 $2\" in\n\
         'watch '*) echo started >> '{}'; echo 'telltale watch: ready' >&2; exec sleep 60;;\n\
         'config show') cat '{}';;\n\
         'config validate')\n\
         for last; do :; done\n\
         if grep -qs 'keep: 13' \"$last\"/settings.d/*; then echo 'keep is unlucky' >&2; exit 1; fi\n\
         echo '{{\"outputs\": {{}}}}';;\n\
         esac\n",
        root.join("watches").display(),
        shown.display()
    );
    crate::app::testing::script(&program, &script);
    program.to_string_lossy().into_owned()
}

#[cfg(unix)]
fn loaded(root: &std::path::Path) -> Runtime<App> {
    let program = fake(root);
    let mut runtime = runtime(app(root, Some(&program)));
    runtime.update(|app, tx| app.open("settings", tx));
    settle(&mut runtime);
    runtime
}

#[cfg(unix)]
fn settle(runtime: &mut Runtime<App>) {
    crate::app::testing::settle(runtime, |app| {
        let page = app.page::<Page>();
        page.saving.is_none() && page.waiting.is_empty() && !page.settings.is_loading()
    });
}

#[cfg(unix)]
fn managed(root: &std::path::Path) -> String {
    let path = root.join("config/telltale/settings.d").join(MANAGED);
    std::fs::read_to_string(path).unwrap_or_default()
}

#[cfg(unix)]
#[test]
fn every_state_keeps_to_the_sizes() {
    use crate::look;
    let root = tempfile::tempdir().unwrap();
    let mut runtime = loaded(root.path());
    look::check(&mut runtime, "settings-scanning");
    runtime.update(|app, _| {
        change(app, "diagnostics.path", json!("~/file"));
        let page = app.page_mut::<Page>();
        let groups = view::groups(page.settings.value.as_ref().unwrap(), &[]);
        page.expanded = groups.into_iter().map(|(title, _)| title).collect();
    });
    look::check(&mut runtime, "undo-diagnostics.path");
    runtime.update(|app, _| {
        let page = app.page_mut::<Page>();
        let outputs = page.outputs.value.get_or_insert_default();
        outputs.warnings.push("A warning".into());
        page.tab = Tab::Outputs;
    });
    look::check(&mut runtime, "outputs-edit");
    runtime.update(|app, _| app.page_mut::<Page>().tab = Tab::App);
    look::check(&mut runtime, "app-source");
}

#[cfg(unix)]
#[test]
fn every_control_ends_at_one_edge() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = loaded(root.path());
    runtime.frame(1.0);
    let elements = runtime.elements();
    // A field's own box: what is typed in ends before it.
    let is_control = |key: &&str| key.starts_with("control-");
    let controls = elements
        .iter()
        .filter(|element| element.key.as_deref().filter(is_control).is_some());
    let edges: Vec<f32> = controls.map(|e| e.rect[0] + e.rect[2]).collect();
    assert!(edges.len() > 15, "{edges:?}");
    assert!(edges.iter().all(|edge| *edge == edges[0]), "{edges:?}");
}

#[cfg(unix)]
#[test]
fn a_switch_saves_only_its_own_key() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = loaded(root.path());
    let (x, y) = runtime.find("control-detections.process_chain").unwrap();
    runtime.pointer_down(x, y);
    runtime.pointer_up(x, y);
    runtime.frame(0.2);
    settle(&mut runtime);
    let written = managed(root.path());
    assert!(
        written.ends_with("version: 1\ndetections:\n  process_chain: false\n"),
        "{written}"
    );
    // The fake still reports the default: the page must say so.
    let page = runtime.state.page::<Page>();
    assert!(page.errors["detections.process_chain"].starts_with("Saved, but"));
    assert_eq!(
        page.setting("detections.process_chain").unwrap().value,
        json!(true)
    );
}

#[cfg(unix)]
#[test]
fn a_refused_change_keeps_the_draft_and_says_why() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = loaded(root.path());
    let key = "log_rotation.keep";
    runtime.update(|app, _| change(app, key, json!(13)));
    settle(&mut runtime);
    let page = runtime.state.page::<Page>();
    assert_eq!(page.drafts[key], json!(13));
    assert_eq!(page.errors[key], "Not saved: Keep is unlucky");
    assert!(managed(root.path()).is_empty());
    runtime.frame(1.0);
    let elements = runtime.elements();
    let name = |key: &str| {
        let mut all = elements.iter();
        all.find(|at| at.key.as_deref() == Some(key))?.label.clone()
    };
    let label = catalog::label(key);
    let named = [
        name("again-log_rotation.keep"),
        name("undo-log_rotation.keep"),
    ];
    assert_eq!(
        named,
        ["Try again", "Undo"].map(|word| Some(format!("{word}: {label}")))
    );
    runtime.update(|app, _| undo(app, key));
    let page = runtime.state.page::<Page>();
    assert!(page.drafts.is_empty() && page.errors.is_empty());
}

#[cfg(unix)]
#[test]
fn a_value_that_applies_anyway_is_taken_out_of_the_file() {
    let root = tempfile::tempdir().unwrap();
    let program = fake(root.path());
    let app = app(root.path(), Some(&program));
    let cli = app.cli.clone().unwrap();
    let save = |value: Value, base: Value| {
        let key = "hooks.thresholds.session_ask";
        data::save(&cli, &app.environment, key, &value, &base)
    };
    save(json!(120), Value::Null).unwrap();
    assert!(managed(root.path()).contains("session_ask: 120"));
    save(Value::Null, Value::Null).unwrap();
    assert!(!managed(root.path()).contains("hooks"));
    assert!(
        save(Value::Null, json!(80)).is_err(),
        "no file can unset it"
    );
}

#[cfg(unix)]
#[test]
fn a_path_must_be_complete() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = loaded(root.path());
    runtime.update(|app, _| change(app, "diagnostics.path", json!("~/file")));
    let page = runtime.state.page::<Page>();
    assert!(page.errors.contains_key("diagnostics.path") && page.saving.is_none());

    runtime.update(|app, _| retry(app, "diagnostics.path"));
    let page = runtime.state.page::<Page>();
    assert!(page.errors.contains_key("diagnostics.path") && page.saving.is_none());

    // It also replaces a complete path that still waits for its turn.
    runtime.update(|app, _| {
        change(app, "log_rotation.keep", json!(9));
        change(app, "diagnostics.path", json!("/full"));
        change(app, "diagnostics.path", json!("relative"));
    });
    settle(&mut runtime);
    let written = managed(root.path());
    assert!(written.contains("keep: 9") && !written.contains("path: /"));

    runtime.update(|app, _| {
        let page = app.page_mut::<Page>();
        page.tab = Tab::Scanning;
        page.search = TextEdit::new("diagnostics.path");
    });
    runtime.frame(1.0);
    runtime.frame(2.0);
    assert!(runtime.find("undo-diagnostics.path").is_some());
    assert!(runtime.find("again-diagnostics.path").is_none());
}

#[cfg(unix)]
#[test]
fn saved_changes_restart_the_monitor_once() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = loaded(root.path());
    let watching = |app: &App| app.monitor.state == crate::monitor::MonitorState::Watching;
    runtime.update(|app, _| app.start_monitor());
    crate::app::testing::settle(&mut runtime, watching);
    runtime.update(|app, _| {
        change(app, "log_rotation.keep", json!(8));
        change(app, "events.emit_activity", json!(true));
    });
    settle(&mut runtime);
    let starts = || std::fs::read_to_string(root.path().join("watches")).unwrap();
    crate::app::testing::settle(&mut runtime, |app| {
        watching(app) && starts().lines().count() == 2
    });
    let written = managed(root.path());
    assert!(written.contains("keep: 8") && written.contains("emit_activity: true"));
    // Monitoring does not read what is about hooks.
    runtime.update(|app, _| change(app, "hooks.on_error", json!("deny")));
    crate::app::testing::settle(&mut runtime, |app| {
        app.page::<Page>().saving.is_none() && managed(root.path()).contains("on_error")
    });
    assert!(watching(&runtime.state) && starts().lines().count() == 2);
}

/// What is typed counts as entered when the field goes, as when it loses the
/// focus.
#[cfg(unix)]
#[test]
fn what_was_typed_is_not_lost_by_leaving() {
    type Leave = fn(&mut App, &mut Tx);
    let leaves: [(&str, Leave); 3] = [
        ("tab", |app, tx| show(app, Tab::Outputs, tx)),
        ("page", |app, tx| app.open("rules", tx)),
        ("quit", |app, tx| app.leave(tx, |_, _| {})),
    ];
    let fields = [
        ("diagnostics.path", "/typed", "path: /typed"),
        ("log_rotation.keep", "7", "keep: 57"),
    ];
    for ((way, leave), (key, typed, saved)) in leaves
        .into_iter()
        .flat_map(|leave| fields.map(|field| (leave, field)))
    {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = loaded(root.path());
        runtime.update(|app, _| app.page_mut::<Page>().search = TextEdit::new(key));
        runtime.frame(1.0);
        runtime.frame(2.0);
        runtime.click(&format!("control-{key}"));
        runtime.key(rune::Key::End.into());
        runtime.key(rune::Key::Text(typed.into()).into());
        runtime.frame(3.0);
        runtime.update(leave);
        runtime.frame(4.0);
        crate::app::testing::settle_all(&mut runtime);
        let written = managed(root.path());
        assert!(written.contains(saved), "{way}, {key}: {written}");
    }
}

/// Types `text` at the end of the field of `key`.
#[cfg(unix)]
fn type_in(runtime: &mut Runtime<App>, key: &str, text: &str) {
    runtime.update(|app, _| app.page_mut::<Page>().search = TextEdit::new(key));
    runtime.frame(1.0);
    runtime.frame(2.0);
    runtime.click(&format!("control-{key}"));
    runtime.key(rune::Key::End.into());
    runtime.key(rune::Key::Text(text.into()).into());
    runtime.frame(3.0);
}

/// `keep: 13` is refused by the stand-in, `~/x` by the app itself.
#[cfg(unix)]
const REFUSED: [(&str, &str, &str); 2] = [
    ("log_rotation.keep", "13", "Keep is unlucky"),
    ("diagnostics.path", "~/x", "Use a full path"),
];

#[cfg(unix)]
#[test]
fn a_change_refused_after_leaving_its_row_is_told_by_name() {
    type Leave = fn(&mut App, &mut Tx);
    let leaves: [(&str, Leave); 2] = [
        ("tab", |app, tx| show(app, Tab::Outputs, tx)),
        ("page", |app, tx| app.open("rules", tx)),
    ];
    for ((way, leave), (key, typed, reason)) in leaves
        .into_iter()
        .flat_map(|leave| REFUSED.map(|field| (leave, field)))
    {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = loaded(root.path());
        if key == "log_rotation.keep" {
            // The field holds the default 5; without it 13 can be typed.
            runtime.update(|app, _| change(app, key, json!(1)));
            settle(&mut runtime);
            runtime.update(|app, _| {
                let page = app.page_mut::<Page>();
                page.errors.clear();
                page.settings
                    .value
                    .as_mut()
                    .unwrap()
                    .get_mut(key)
                    .unwrap()
                    .value = json!(1);
            });
        }
        type_in(&mut runtime, key, typed.strip_prefix('1').unwrap_or(typed));
        runtime.update(leave);
        crate::app::testing::settle_all(&mut runtime);
        runtime.frame(9.0);
        let says = crate::app::testing::says(&runtime);
        let label = catalog::label(key);
        let told = says
            .split(" | ")
            .any(|text| text.contains(&label) && text.contains(reason));
        assert!(told, "{way}, {key}: {says}");
    }
}

#[cfg(unix)]
#[test]
fn quitting_waits_for_a_typed_value_and_shows_a_refused_one_once() {
    use crate::app::testing::{has_quit, quits, says, settle_all};
    for (key, value, reason) in [
        ("log_rotation.keep", json!(13), "Keep is unlucky"),
        ("diagnostics.path", json!("~/x"), "Use a full path"),
    ] {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = loaded(root.path());
        runtime.update(|app, tx| {
            change(app, key, value);
            app.open("rules", tx);
        });
        assert!(!quits(&mut runtime), "{key}");
        settle_all(&mut runtime);
        assert!(!has_quit(&mut runtime), "{key}, by itself");
        for step in 1..=10 {
            runtime.frame(1.0 + f64::from(step) * 0.2);
        }
        let shown = says(&runtime);
        assert!(shown.contains(&format!("Not saved: {reason}")), "{shown}");
        assert!(runtime.find(&format!("undo-{key}")).is_some());
        assert!(quits(&mut runtime), "{key}, the second time");
    }
    // What is fine only has to be saved.
    let root = tempfile::tempdir().unwrap();
    let mut runtime = loaded(root.path());
    type_in(&mut runtime, "diagnostics.path", "/typed");
    assert!(!quits(&mut runtime));
    settle_all(&mut runtime);
    assert!(managed(root.path()).contains("path: /typed"));
    assert!(has_quit(&mut runtime), "by itself");
    // So is what is typed during the wait.
    let root = tempfile::tempdir().unwrap();
    let mut runtime = loaded(root.path());
    runtime.update(|app, _| change(app, "log_rotation.keep", json!(4)));
    assert!(!quits(&mut runtime));
    type_in(&mut runtime, "diagnostics.path", "~/x");
    settle_all(&mut runtime);
    assert!(!has_quit(&mut runtime));
    assert!(says(&runtime).contains("Not saved: Use a full path"));
    // And what is no number is not dropped without a word.
    let root = tempfile::tempdir().unwrap();
    let mut runtime = loaded(root.path());
    type_in(&mut runtime, "log_rotation.keep", "x");
    assert!(!quits(&mut runtime));
    assert!(says(&runtime).contains("Not saved: "));
    // Other text is told, too.
    type_in(&mut runtime, "log_rotation.keep", "y");
    assert!(!quits(&mut runtime));
    assert!(quits(&mut runtime));
}

/// A field that has the focus but was not typed in follows a newer value.
#[cfg(unix)]
#[test]
fn an_untouched_field_does_not_write_its_old_value_back() {
    for (key, newer) in [
        ("log_rotation.keep", json!(8)),
        ("diagnostics.path", json!("/newer")),
    ] {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = loaded(root.path());
        type_in(&mut runtime, key, "");
        let mut shown: Value = serde_json::from_str(SAMPLE).unwrap();
        shown["settings"][key]["value"] = newer;
        std::fs::write(root.path().join("shown.json"), shown.to_string()).unwrap();
        runtime.update(|app, _| load(app));
        settle(&mut runtime);
        runtime.update(|app, tx| app.open("rules", tx));
        let drafts = &runtime.state.page::<Page>().drafts;
        assert!(drafts.is_empty(), "{key}: {drafts:?}");
    }
}
