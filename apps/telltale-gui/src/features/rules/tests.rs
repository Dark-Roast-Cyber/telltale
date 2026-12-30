use rune::{Key, Runtime};

use super::data::tests::sample;
use super::*;
use crate::app::testing;
use crate::look;

/// The page over the sample rules. Its `telltale` is missing, so a save fails.
fn page(root: &std::path::Path) -> Runtime<App> {
    let mut runtime = testing::runtime(testing::app(root, Some("/no/such/telltale")));
    runtime.update(|app, tx| {
        app.open(FEATURE.id, tx);
        let page = app.page_mut::<Page>();
        page.rules = Load::default();
        let ticket = page.rules.begin();
        page.rules.finish(ticket, Ok(sample()));
    });
    runtime.frame(0.1);
    runtime
}

fn is_on(app: &App, id: &str) -> bool {
    let page = app.page::<Page>();
    page.setting(page.rule(id).unwrap()).enabled
}

fn is_idle(app: &App) -> bool {
    let page = app.page::<Page>();
    page.changes.saving.is_none() && page.changes.waiting.is_empty()
}

fn turn(enabled: bool) -> Edit {
    Edit {
        enabled: Some(enabled),
        score: None,
    }
}

#[test]
fn every_state_keeps_to_the_sizes() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = page(root.path());
    look::check(&mut runtime, "rules-rows");
    for id in ["a.read", "chain.c"] {
        runtime.update(|app, _| {
            select(app, Some(id.into()));
            let page = app.page_mut::<Page>();
            page.definition_open = true;
            page.definition.value = Some((id.into(), "id: a".into()));
        });
        look::check(&mut runtime, &format!("rule-switch-{id}"));
    }
    runtime.update(|app, _| tools::report_for_test(app));
    look::check(&mut runtime, "rules-report-dialog");
}

#[test]
fn the_whole_address_of_a_reference_is_shown() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = page(root.path());
    runtime.set_viewport((720.0, 720.0), 1.0);
    let hidden_host = format!("https://github.com{}@evil.example/a", "/a".repeat(60));
    let reordered = "https://evil.example/\u{202e}moc.buhtig".to_owned();
    let cut = format!("https://{}@evil.example/", "a".repeat(400));
    runtime.update(|app, _| {
        let page = app.page_mut::<Page>();
        let rules = &mut page.rules.value.as_mut().unwrap();
        let rule = rules.iter_mut().find(|rule| rule.entry.id == "a.read");
        rule.unwrap().entry.references = vec![hidden_host.clone(), reordered, cut];
        select(app, Some("a.read".into()));
    });
    look::check(&mut runtime, "rule-reference-0");
    let elements = runtime.elements();
    let shown = |words: &str| {
        let text = |element: &&rune::ElementInfo| {
            let text = element.text.as_ref();
            text.is_some_and(|text| text.contains(words))
        };
        elements.iter().find(text).unwrap()
    };
    let link = shown("@evil.example/a");
    assert_eq!(link.text.as_deref(), hidden_host.strip_prefix("https://"));
    let detail = elements
        .iter()
        .find(|element| element.key.as_deref() == Some("rule"));
    let right = |element: &rune::ElementInfo| element.rect[0] + element.rect[2];
    assert!(!link.text_cut && right(link) <= right(detail.unwrap()));
    // These cannot be read as they are, so they do not open.
    shown(r"\u{202e}");
    assert!(runtime.find("rule-reference-1").is_none());
    assert!(runtime.find("rule-reference-2").is_none());
}

#[test]
fn a_switch_shows_its_new_state_at_once_and_goes_back_when_saving_fails() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = page(root.path());
    assert!(!is_on(&runtime.state, "a.read"));
    runtime.update(|app, _| select(app, Some("a.read".into())));
    runtime.frame(0.2);
    runtime.click("rule-switch-a.read");
    assert!(is_on(&runtime.state, "a.read"));
    testing::settle(&mut runtime, is_idle);
    assert!(!is_on(&runtime.state, "a.read"));
}

#[test]
fn arrow_keys_go_from_rule_to_rule() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = page(root.path());
    let press = |runtime: &mut Runtime<App>, key: Key| {
        runtime.key(key.into());
        runtime.frame(0.5);
    };
    let shown: Vec<_> = {
        let page = runtime.state.page::<Page>();
        let rules = page.rules.value.as_ref().unwrap().iter();
        rules.map(|rule| rule.entry.id.clone()).collect()
    };
    runtime.click(&view::row_key(&shown[0]));
    press(&mut runtime, Key::Down);
    press(&mut runtime, Key::Enter);
    let page = runtime.state.page::<Page>();
    assert_eq!(page.selected.as_ref(), Some(&shown[1]));
}

#[test]
fn a_rule_a_policy_turned_off_cannot_be_turned_on() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = page(root.path());
    runtime.update(|app, _| select(app, Some("tdx.b".into())));
    runtime.frame(0.2);
    runtime.click("rule-switch-tdx.b");
    runtime.update(|app, _| toggle(app, "tdx.b"));
    assert!(!is_on(&runtime.state, "tdx.b") && is_idle(&runtime.state));
}

#[test]
fn turning_off_a_severe_rule_asks_first() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = page(root.path());
    runtime.update(|app, _| {
        let page = app.page_mut::<Page>();
        page.changes.saved = [("a.read".to_owned(), turn(true))].into();
        toggle(app, "a.read");
    });
    runtime.frame(0.2);
    assert!(is_on(&runtime.state, "a.read"));
    runtime.click("confirm-go");
    assert!(!is_on(&runtime.state, "a.read"));
}

#[test]
fn the_last_of_several_quick_changes_wins() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = page(root.path());
    runtime.update(|app, _| {
        for enabled in [false, true, false] {
            change_rule(app, "chain.c", turn(enabled));
        }
        let changes = &app.page::<Page>().changes;
        let saving = changes.saving.as_ref().unwrap();
        assert_eq!(saving["chain.c"], turn(false));
        assert_eq!(changes.waiting["chain.c"], turn(false));
        assert!(!is_on(app, "chain.c"));
    });
}

#[test]
fn opening_a_rule_from_another_page_clears_a_filter_that_hides_it() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = page(root.path());
    runtime.update(|app, tx| {
        app.page_mut::<Page>().filter.search = TextEdit::new("profile");
        app.open("overview", tx);
        show(app, "a.read", tx);
    });
    runtime.frame(0.2);
    assert!(runtime.find("rule").is_some());
    assert!(runtime.find("rule-a.read").is_some());
}

/// The page with a `telltale` that records its arguments and refuses a
/// configuration without the community rules while there is a file `refuse`.
#[cfg(unix)]
fn answered(root: &std::path::Path) -> Runtime<App> {
    let program = root.join("telltale");
    let script = r#"#!/bin/sh
here="$(dirname "$0")"
echo "$1 $2" >> "$here/calls"
community=true
grep -qs 'community: false' "$here"/config/telltale/settings.d/* && community=false
case "$1 $2" in
"rules catalog") echo '{"entries": [{"id": "chain.c", "title": "C", "category": null,
  "severity": null, "session_score": 30, "enabled": false, "package_id": null}]}' ;;
"rules list") printf 'chain.c\t-\t-\t30\tfalse\t[s]\t\tchain\toverride\n' ;;
"config show")
  origin='"origin": "default"'
  [ -e "$here/locked" ] && origin='"origin": "environment", "source": "TELLTALE_COMMUNITY_RULES"'
  echo '{"settings": {"rules.community": {"value": '$community', "default": true, '$origin'}}}' ;;
"config validate")
  for last; do :; done
  [ -e "$here/refuse" ] && grep -qs 'community: false' "$last"/settings.d/* || exit 0
  echo 'error: not today' >&2; exit 1 ;;
esac
"#;
    testing::script(&program, script);
    let mut runtime = page(root);
    testing::settle_all(&mut runtime);
    runtime.update(|app, tx| {
        app.cli = Some(crate::cli::Cli::new(&program));
        app.refresh(tx);
    });
    testing::settle_all(&mut runtime);
    runtime
}

#[cfg(unix)]
fn written(root: &std::path::Path, folder: &str) -> String {
    let file = root.join("config/telltale").join(folder);
    std::fs::read_to_string(file.join(crate::config::MANAGED)).unwrap_or_default()
}

#[cfg(unix)]
#[test]
fn saving_validates_writes_and_reads_the_rules_again() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = answered(root.path());
    let calls = || std::fs::read_to_string(root.path().join("calls")).unwrap();
    let before = calls().len();
    let edit = Edit {
        enabled: None,
        score: Some(7),
    };
    runtime.update(|app, _| change_rule(app, "chain.c", edit));
    testing::settle_all(&mut runtime);
    assert!(is_idle(&runtime.state));
    let written = written(root.path(), "overrides.d");
    assert!(written.contains("rule_id: chain.c") && written.contains("score: 7"));
    let calls = calls().split_off(before);
    assert!(calls.starts_with("config validate\n") && calls.contains("rules catalog"));
}

#[cfg(unix)]
#[test]
fn community_rules_are_a_setting_and_a_refusal_puts_the_switch_back() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = answered(root.path());
    let is_on = |runtime: &Runtime<App>| settings::value(&runtime.state, COMMUNITY).cloned();
    let refuse = root.path().join("refuse");
    std::fs::write(&refuse, "").unwrap();
    look::check(&mut runtime, "rules-community");
    runtime.click("rules-community");
    assert_eq!(is_on(&runtime), Some(false.into()));
    testing::settle_all(&mut runtime);
    assert_eq!(is_on(&runtime), Some(true.into()));
    assert!(runtime.find("notice").is_some());

    std::fs::remove_file(refuse).unwrap();
    let calls = || std::fs::read_to_string(root.path().join("calls")).unwrap();
    let before = calls().len();
    runtime.click("rules-community");
    testing::settle_all(&mut runtime);
    assert_eq!(is_on(&runtime), Some(false.into()));
    assert!(written(root.path(), "settings.d").contains("community: false"));
    // Which rules there are has changed.
    assert!(calls().split_off(before).contains("rules catalog"));
}

#[cfg(unix)]
#[test]
fn a_locked_community_switch_cannot_be_changed() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("locked"), "").unwrap();
    let mut runtime = answered(root.path());
    look::check(&mut runtime, "rules-community");
    let elements = runtime.elements();
    let is_switch = |at: &&rune::ElementInfo| at.key.as_deref() == Some("rules-community");
    assert!(elements.iter().find(is_switch).unwrap().disabled);
    runtime.click("rules-community");
    runtime.update(|app, _| toggle_community(app));
    testing::settle_all(&mut runtime);
    let community = settings::value(&runtime.state, COMMUNITY);
    assert_eq!(community, Some(&true.into()));
    assert!(written(root.path(), "settings.d").is_empty());
}

/// The switch shows the wish, the list what applies.
#[cfg(unix)]
#[test]
fn the_list_says_what_applies_while_a_change_is_saved() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = answered(root.path());
    // Beside the word for live monitoring.
    let offs = |runtime: &Runtime<App>| testing::says(runtime).matches("| Off").count();
    assert_eq!(offs(&runtime), 2);
    runtime.update(|app, _| change_rule(app, "chain.c", turn(true)));
    runtime.frame(1.0);
    assert!(is_on(&runtime.state, "chain.c"));
    assert_eq!(offs(&runtime), 2, "{}", testing::says(&runtime));
}
