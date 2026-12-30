use super::*;
use crate::app::testing;
use crate::look;

fn inventory(entries: &[(&str, &str, &str)]) -> Inventory {
    let entries: Vec<_> = entries
        .iter()
        .map(|(id, name, outcome)| {
            serde_json::json!({
                "id": id, "display_name": name,
                "candidates": [{"candidate": "upstream_primary", "outcome": outcome}],
            })
        })
        .collect();
    serde_json::from_value(serde_json::json!({ "entries": entries })).unwrap()
}

fn status(harness: &str, state: &str) -> Status {
    serde_json::from_value(serde_json::json!({
        "configuration": {"valid": true},
        "harnesses": [{"name": harness, "settings": [
            {"scope": "user", "path_sha256": "a", "state": state}
        ]}],
        "evaluator": "not_running",
        "telemetry": {"last_decision_at": null},
    }))
    .unwrap()
}

#[test]
fn an_agent_joins_its_sessions_and_hooks() {
    let inventory = inventory(&[
        ("claude", "Claude Code", "indicator_present"),
        ("cursor", "Cursor IDE", "indicator_present"),
        ("gemini", "Gemini CLI", "indicator_present"),
        ("codex", "Codex CLI", "not_found_in_checked_candidate"),
    ]);
    let sessions = BTreeMap::from([("claude".to_owned(), 3), ("codex".to_owned(), 5)]);
    let agents = agents(
        &inventory,
        &sessions,
        Some(&status("claude-code", "present")),
    );
    let ids: Vec<_> = agents.iter().map(|agent| agent.id.as_str()).collect();
    assert_eq!(ids, ["codex", "claude", "cursor", "gemini"]);
    // A session that was read is as good as a folder that was found.
    assert_eq!(agents[0].presence, Presence::Found);
    assert_eq!(agents[1].hooks, Some(Install::Installed));
    assert_eq!(agents[1].about(true), "3 session files");
    // Cursor is read on opt-in only, so none is not what a scan found.
    assert!(agents[2].about(true).starts_with("Experimental"));
    assert_eq!(agents[3].about(true), "Telltale cannot read its sessions");
}

#[test]
fn an_agent_only_one_side_knows_is_still_listed() {
    let sessions = BTreeMap::from([("qwen".to_owned(), 1), ("later".to_owned(), 1)]);
    let agents = agents(
        &inventory(&[("claude", "Claude Code", "permission_denied")]),
        &sessions,
        Some(&status("new-harness", "missing")),
    );
    let find = |id: &str| agents.iter().find(|agent| agent.id == id).unwrap();
    assert_eq!(find("qwen").name, "Qwen CLI");
    assert!(find("later").supported);
    assert_eq!(find("new-harness").presence, Presence::NotFound);
    assert_eq!(find("claude").presence, Presence::Unclear);
}

#[test]
fn every_client_of_telltale_has_a_place_to_look() {
    for client in ClientId::ALL {
        let sources = sources(client.as_str());
        assert!(!sources.is_empty(), "{}", client.as_str());
        assert!(sources.iter().all(|source| !location(source).is_empty()));
    }
}

#[test]
fn every_state_keeps_to_the_sizes() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = testing::runtime(testing::app(root.path(), Some("/no/such/telltale")));
    runtime.update(|app, tx| {
        app.open("agents", tx);
        let page = app.page_mut::<Page>();
        let found = inventory(&[
            ("claude", "Claude Code", "indicator_present"),
            ("codex", "Codex CLI", "indicator_present"),
            ("cursor", "Cursor", "not_found"),
            ("gemini", "Gemini CLI", "not_found"),
        ]);
        (page.inventory, page.hooks) = Default::default();
        let ticket = page.inventory.begin();
        page.inventory.finish(ticket, Ok(found));
        let ticket = page.hooks.begin();
        page.hooks
            .finish(ticket, Ok(status("claude-code", "present")));
        page.others_open = true;
    });
    look::check(&mut runtime, "other-cursor");
    runtime.update(|app, _| app.page_mut::<Page>().selected = Some("claude".into()));
    look::check(&mut runtime, "agent-hooks");
    runtime.update(transcript::start);
    look::check(&mut runtime, "read-dialog");
}

/// Rows that change after they are shown move what the pointer is on.
#[test]
fn the_list_waits_for_the_state_of_the_hooks() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = testing::runtime(testing::app(root.path(), Some("/no/such/telltale")));
    let mut ticket = 0;
    runtime.update(|app, tx| {
        app.open("agents", tx);
        // Newer than those of the page, whose answers are dropped.
        let page = app.page_mut::<Page>();
        ticket = page.hooks.begin();
        let inventory_ticket = page.inventory.begin();
        let found = inventory(&[("codex", "Codex CLI", "indicator_present")]);
        page.inventory.finish(inventory_ticket, Ok(found));
    });
    runtime.frame(0.1);
    assert!(runtime.find("agent-codex").is_none());
    // A telltale without hooks must not hold up the page.
    runtime.update(|app, _| {
        let page = app.page_mut::<Page>();
        page.hooks.finish(ticket, Err("no such command".into()));
    });
    runtime.frame(0.2);
    assert!(runtime.find("agent-codex").is_some());
    // Nor does a later reading.
    runtime.update(|app, _| _ = app.page_mut::<Page>().hooks.begin());
    runtime.frame(0.3);
    assert!(runtime.find("agent-codex").is_some());
}

#[test]
fn enter_opens_an_agent_and_leads_back_to_it() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = testing::runtime(testing::app(root.path(), Some("/no/such/telltale")));
    runtime.update(|app, tx| {
        app.open("agents", tx);
        let page = app.page_mut::<Page>();
        let ticket = page.inventory.begin();
        let found = inventory(&[
            ("claude", "Claude Code", "indicator_present"),
            ("codex", "Codex CLI", "indicator_present"),
        ]);
        page.inventory.finish(ticket, Ok(found));
    });
    testing::settle_all(&mut runtime);
    runtime.frame(0.1);
    let enter = |runtime: &mut rune::Runtime<App>| {
        runtime.key(rune::Key::Enter.into());
        runtime.frame(0.5);
        runtime.frame(1.0);
    };
    runtime.update(|_, tx| tx.focus("agent-codex", true));
    runtime.frame(0.1);
    enter(&mut runtime);
    let selected = |runtime: &rune::Runtime<App>| runtime.state.page::<Page>().selected.clone();
    assert_eq!(selected(&runtime).as_deref(), Some("codex"));
    // The way back has the focus now, then the agent again.
    enter(&mut runtime);
    assert_eq!(selected(&runtime), None);
    enter(&mut runtime);
    assert_eq!(selected(&runtime).as_deref(), Some("codex"));
}

#[test]
fn without_sessions_the_page_says_which_agents_can_be_checked_and_where() {
    let root = tempfile::tempdir().unwrap();
    let mut runtime = testing::runtime(testing::app(root.path(), Some("/no/such/telltale")));
    runtime.update(|app, tx| {
        app.open("agents", tx);
        let page = app.page_mut::<Page>();
        let ticket = page.inventory.begin();
        let known = inventory(&[
            ("codex", "Codex CLI", "not_found"),
            ("cursor", "Cursor", "not_found"),
        ]);
        page.inventory.finish(ticket, Ok(known));
    });
    testing::settle_all(&mut runtime);
    look::check(&mut runtime, "agent-codex");
    let place = location(&sources("codex")[0]);
    let elements = runtime.elements();
    assert!(elements.iter().any(|at| at.text.as_ref() == Some(&place)));
    assert!(runtime.find("agent-cursor").is_none());
}
