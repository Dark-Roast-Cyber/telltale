#![cfg(unix)]
use std::path::Path;

use super::*;
use crate::app::testing;
use crate::look;

const STATUS: &str = r#"{"schema":"telltale_hooks.status.v1","configuration":{"origin":null,"valid":true,"error_code":null,"mode":"observe"},"harnesses":[{"name":"claude-code","installed_scopes":["user"],"settings":[{"scope":"user","path_sha256":"a","state":"present"}]},{"name":"new-agent","installed_scopes":[],"settings":[]}],"evaluator":"not_running","telemetry":{"state":"active","complete":true,"last_decision_at":"2026-11-26T12:35:00Z","error_counts":{"payload_invalid_json":2},"rejected_counts":{}}}"#;
const GRANTS_LIST: &str = r#"{"grants_enabled":true,"root":"/r","grants":[{"id":"g-1","scope":"user","project":null,"harness":"claude-code","tool":"Bash","rule_ids":["a.b"],"created_at":"","from_record":"tth:1"}],"left_out":[]}"#;

/// A stand-in for `telltale` that logs its arguments and reads the mode back
/// from the file the app writes.
fn program(root: &Path) -> String {
    let path = root.join("telltale");
    let script = format!(
        r#"#!/bin/sh
printf '%s\n' "$*" >> '{root}/calls'
grep -qsxF "$*" '{root}/broken' && {{ echo 'it broke' >&2; exit 1; }}
case "$*" in
  "config validate"*)
    while [ -e '{root}/hold' ]; do sleep 0.02; done
    for last; do :; done
    if [ -e '{root}/refuse' ] && grep -qs 'mode: enforce' "$last"/settings.d/*; then
      echo 'not today' >&2; exit 1
    fi ;;
  "hooks status --json") echo '{STATUS}' ;;
  "hooks harnesses") echo 'claude-code   Claude Code' ;;
  "hooks grants --json") echo '{GRANTS_LIST}' ;;
  "config show")
    mode=observe
    grep -qs 'mode: enforce' '{root}/config/telltale/settings.d/90-telltale-gui.yaml' && mode=enforce
    printf '{{"settings":{{"hooks.mode":{{"value":"%s","default":"observe","origin":"default"}},"hooks.grants.enabled":{{"value":true,"default":false,"origin":"default"}},"hooks.self_protection_rules":{{"value":true,"default":true,"origin":"default"}},"hooks.tamper_prevention.enabled":{{"value":false,"default":false,"origin":"default"}}}}}}' "$mode" ;;
esac
"#,
        root = root.display()
    );
    crate::app::testing::script(&path, &script);
    path.to_string_lossy().into_owned()
}

fn opened(root: &Path) -> rune::Runtime<App> {
    let program = program(root);
    let mut runtime = testing::runtime(testing::app(root, Some(&program)));
    runtime.update(|app, tx| app.open("hooks", tx));
    testing::settle(&mut runtime, |app| {
        let page = app.page::<Page>();
        page.names.value.is_some()
            && page.status.value.is_some()
            && page.grants.value.is_some()
            && settings::loaded(app) == Ok(true)
    });
    runtime
}

fn mode(app: &App) -> &str {
    settings::value(app, MODE).unwrap().as_str().unwrap()
}

fn calls(root: &Path) -> String {
    std::fs::read_to_string(root.join("calls")).unwrap()
}

#[test]
fn every_state_keeps_to_the_sizes() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = opened(root.path());
    look::check(&mut runtime, "revoke-g-1");
    runtime.update(|app, _| setup::open(app, "claude-code"));
    look::check(&mut runtime, "setup-dialog");
    testing::settle_all(&mut runtime);
    look::check(&mut runtime, "setup-target");
    runtime.update(|app, _| app.page_mut::<Page>().setup = None);
    reread(&mut runtime, root.path(), "config show\n");
    look::check(&mut runtime, "hooks-retry");
}

#[test]
fn enforcing_is_saved_only_after_a_yes() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = opened(root.path());
    let file = root
        .path()
        .join("config/telltale/settings.d/90-telltale-gui.yaml");
    runtime.click("mode-enforce");
    runtime.frame(0.5);
    runtime.frame(1.0);
    assert!(!file.exists() && mode(&runtime.state) == "observe");
    runtime.click("confirm-go");
    testing::settle_all(&mut runtime);
    let saved = std::fs::read_to_string(file).unwrap();
    assert!(saved.contains("hooks:\n  mode: enforce\n"), "{saved}");
    assert_eq!(mode(&runtime.state), "enforce");
    // The hook's own check ran on the staged copy, before the file changed.
    assert!(calls(root.path()).contains("hooks check --config-dir"));
}

const STOPS: &str = "risky calls are stopped";
const NEVER_STOPS: &str = "never stopped";

/// Chooses Enforce, and says yes.
fn enforce(runtime: &mut rune::Runtime<App>) {
    runtime.click("mode-enforce");
    runtime.frame(0.5);
    runtime.frame(1.0);
    runtime.click("confirm-go");
    for step in 1..=10 {
        runtime.frame(1.0 + f64::from(step) * 0.2);
    }
}

#[test]
fn what_a_save_has_not_done_yet_is_not_said_to_be_in_effect() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = opened(root.path());
    let hold = root.path().join("hold");
    std::fs::write(&hold, "").unwrap();
    enforce(&mut runtime);
    runtime.update(|app, _| settings::change(app, GRANTS, false.into()));
    runtime.frame(4.0);
    let says = testing::says(&runtime);
    std::fs::remove_file(hold).unwrap();
    assert!(
        says.contains(NEVER_STOPS) && !says.contains(STOPS),
        "{says}"
    );
    assert!(!says.contains("Grants are off"), "{says}");
    testing::settle_all(&mut runtime);
    let says = testing::says(&runtime);
    assert!(says.contains(STOPS), "{says}");
}

#[test]
fn a_refused_mode_goes_back_and_is_not_said_to_be_in_effect() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = opened(root.path());
    std::fs::write(root.path().join("refuse"), "").unwrap();
    enforce(&mut runtime);
    testing::settle_all(&mut runtime);
    let says = testing::says(&runtime);
    assert!(says.contains("Not saved: Not today"), "{says}");
    assert!(
        says.contains(NEVER_STOPS) && !says.contains(STOPS),
        "{says}"
    );
    assert_eq!(mode(&runtime.state), "observe");
}

/// Reads everything again while the commands in `broken` fail.
fn reread(runtime: &mut rune::Runtime<App>, root: &Path, broken: &str) {
    std::fs::write(root.join("broken"), broken).unwrap();
    runtime.update(|app, tx| app.refresh(tx));
    testing::settle(runtime, |app| {
        let page = app.page::<Page>();
        !page.status.is_loading() && !page.grants.is_loading()
    });
    testing::settle_all(runtime);
    // Past the fade of what left the page.
    for step in 1..=10 {
        runtime.frame(1.0 + f64::from(step) * 0.2);
    }
}

#[test]
fn a_failed_refresh_takes_back_what_the_page_said_and_offered() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = opened(root.path());
    runtime.frame(0.5);
    let protection = format!("control-{SELF_PROTECTION}");
    let protection = protection.as_str();
    assert!(runtime.find(protection).is_some() && runtime.find("hooks-retry").is_none());

    reread(&mut runtime, root.path(), "config show\n");
    assert!(runtime.find("hooks-retry").is_some());
    assert!(runtime.find(protection).is_none() && runtime.find("revoke-g-1").is_none());
    assert!(runtime.find("mode-enforce").is_none());

    reread(&mut runtime, root.path(), "hooks status --json\n");
    assert!(runtime.find("retry").is_some() && runtime.find("mode-enforce").is_none());

    reread(&mut runtime, root.path(), "");
    for key in [protection, "revoke-g-1", "mode-enforce"] {
        assert!(runtime.find(key).is_some(), "{key} is back");
    }
}

#[test]
fn the_mode_claims_nothing_without_working_hooks() {
    let status = |json: &str| serde_json::from_str::<Status>(json).unwrap();
    assert!(effect(&status(STATUS), true).contains("stopped"));
    for state in ["absent", "altered", "unavailable"] {
        let without = status(&STATUS.replace("present", state));
        for enforce in [true, false] {
            assert!(effect(&without, enforce).starts_with("Takes effect once"));
        }
    }
    let invalid = status(&STATUS.replace(r#""valid":true"#, r#""valid":false"#));
    assert_eq!(effect(&invalid, true), "");
}

#[test]
fn what_hooks_do_while_the_configuration_does_not_load_is_said() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = opened(root.path());
    assert!(!testing::says(&runtime).contains("Until it loads"));
    let refused = |missing: bool| {
        let mut status: Status = serde_json::from_str(STATUS).unwrap();
        status.configuration.valid = false;
        if missing {
            status.harnesses.remove(0);
        }
        status
    };
    for missing in [false, true] {
        runtime.update(|app, _| {
            let ticket = app.page_mut::<Page>().status.begin();
            let status = &mut app.page_mut::<Page>().status;
            status.finish(ticket, Ok(refused(missing)));
        });
        look::check(&mut runtime, "config-problem");
        let words = "hooks stop every tool call if the mode is Enforce, and none if it is Observe";
        assert_eq!(testing::says(&runtime).contains(words), !missing);
    }
}

#[test]
fn a_harness_without_a_name_or_a_guide_is_still_listed() {
    let root = tempfile::tempdir().unwrap();
    let runtime = opened(root.path());
    assert!(runtime.find("setup-new-agent").is_some());
    let page = runtime.state.page::<Page>();
    assert_eq!(page.name("new-agent"), "new-agent");
    assert_eq!(page.name("claude-code"), "Claude Code");
}

#[test]
fn a_grant_is_revoked_by_its_id_after_a_yes() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = opened(root.path());
    runtime.update(|app, _| ask_revoke_for_test(app));
    runtime.frame(0.5);
    runtime.frame(1.0);
    assert!(!calls(root.path()).contains("hooks revoke"));
    runtime.click("confirm-go");
    let log = root.path().join("calls");
    testing::settle(&mut runtime, move |_| {
        std::fs::read_to_string(&log)
            .unwrap()
            .contains("hooks revoke g-1")
    });
}

fn ask_revoke_for_test(app: &mut App) {
    grants::ask_revoke(app, "g-1".into(), "Bash in Claude Code");
}

#[test]
fn set_up_passes_the_absolute_program_to_settings() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = opened(root.path());
    runtime.update(|app, _| setup::open(app, "claude-code"));
    let log = root.path().join("calls");
    let program = root.path().join("telltale");
    let expected = format!(
        "hooks claude-code settings {} hooks claude-code hook",
        program.display()
    );
    testing::settle(&mut runtime, move |_| {
        std::fs::read_to_string(&log).unwrap().contains(&expected)
    });
}

#[test]
fn a_page_opened_during_a_save_is_read_again_after_it() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = opened(root.path());
    runtime.update(|app, tx| {
        app.open(FEATURE.id, tx);
        settings::change(app, GRANTS, false.into());
        app.open("settings", tx);
    });
    // Only the settings page asks for the version, each time it loads.
    let loads = || calls(root.path()).matches("--version").count();
    testing::settle(&mut runtime, |_| loads() == 2);
}

/// A pair that Telltale refuses is not offered, and the row says why.
#[test]
fn what_needs_self_protection_locks_it_and_is_locked_without_it() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = opened(root.path());
    let written = || {
        let file = "config/telltale/settings.d/90-telltale-gui.yaml";
        std::fs::read_to_string(root.path().join(file)).unwrap_or_default()
    };
    let mut change = |key: &'static str, to: bool| {
        runtime.update(|app, _| settings::change(app, key, to.into()));
        runtime.frame(1.0);
        runtime.frame(2.0);
        let texts = runtime.elements();
        let texts: Vec<_> = texts.iter().filter_map(|at| at.text.clone()).collect();
        let is = settings::value(&runtime.state, key).unwrap() == to;
        (is, texts.join("\n"))
    };
    let (changed, says) = change(SELF_PROTECTION, false);
    assert!(!changed && says.contains("Turn off grants first"), "{says}");
    // At once, before the first is saved: they are saved in this order.
    assert!(change(GRANTS, false).0);
    let (changed, says) = change(SELF_PROTECTION, false);
    assert!(changed && says.contains("Needs self protection"), "{says}");
    assert!(!change(GRANTS, true).0 && !change(TAMPER_PREVENTION, true).0);
    testing::settle_all(&mut runtime);
    assert!(
        written().contains("self_protection_rules: false"),
        "{}",
        written()
    );
    assert!(!written().contains("tamper"));
}
