use rune::Runtime;

use super::testing::{catalog, command};
use super::*;
use crate::app::testing;
#[cfg(unix)]
use crate::features::commands::form::Value;
use crate::look;

/// The page over the synthetic catalog, with `program` as `telltale`.
fn runtime(program: &str) -> (tempfile::TempDir, Runtime<App>) {
    let root = tempfile::tempdir().unwrap();
    let mut app = testing::app(root.path(), Some(program));
    let ticket = app.catalog.begin();
    app.catalog.finish(ticket, Ok(catalog()));
    let mut runtime = testing::runtime(app);
    runtime.update(|app, tx| app.open("commands", tx));
    runtime.frame(0.1);
    (root, runtime)
}

fn click(runtime: &mut Runtime<App>, key: &str) {
    let (x, y) = runtime
        .find(key)
        .unwrap_or_else(|| panic!("{key} is not shown"));
    runtime.pointer_down(x, y);
    runtime.pointer_up(x, y);
    runtime.frame(0.5);
}

fn run<'a>(app: &'a App, command: &str) -> &'a Run {
    &app.page::<Page>().runs[command]
}

fn fill(runtime: &mut Runtime<App>, command: &str, values: &[(&str, &str)]) {
    runtime.update(|app, _| {
        for (id, value) in values {
            form_mut(app, command).fill(id, 0, (*value).into());
        }
    });
    runtime.frame(0.1);
}

#[test]
fn every_state_keeps_to_the_sizes() {
    let (_root, mut runtime) = runtime("/no/such/telltale");
    look::check(&mut runtime, "command-list");
    let names: Vec<_> = catalog().commands.iter().map(|c| name(&c.path)).collect();
    for name in names.iter().filter(|name| *name != "commands") {
        runtime.update(|app, _| {
            select(app, name);
            let form = app.page_mut::<Page>().forms.get_mut(name).unwrap();
            form.more = true;
        });
        look::check(&mut runtime, &format!("detail {name}"));
    }
}

#[test]
fn no_name_is_cut_in_large_text_with_or_without_an_open_command() {
    let (_root, mut runtime) = runtime("/no/such/telltale");
    runtime.set_system_text_scale(1.5);
    for open in [false, true] {
        if open {
            runtime.update(|app, _| select(app, "scan"));
            // With less room, the open command takes the place of the list.
            runtime.frame(1.0);
            runtime.settle_all();
            assert!(runtime.find("detail scan").is_some());
            assert!(runtime.find("command scan").is_none());
            runtime.set_viewport((1600.0, 900.0), 1.0);
        }
        runtime.frame(1.0);
        runtime.settle_all();
        let elements = runtime.elements();
        for spec in offered(&catalog()) {
            let full = name(&spec.path);
            let row = format!("command {full}");
            let row = elements.iter().position(|e| e.key.as_deref() == Some(&row));
            let row = row.unwrap_or_else(|| panic!("{full} is not listed"));
            let shown = elements.iter().find(|e| e.parent == Some(row)).unwrap();
            assert_eq!(shown.text.as_deref(), Some(&*full));
            let [_, _, width, _] = shown.rect;
            assert!(!shown.text_cut && shown.text_size.unwrap()[0] <= width);
        }
    }
}

#[test]
fn every_command_but_the_catalog_is_listed_and_found() {
    let mut catalog = catalog();
    let mut listing = command("hooks version");
    listing.path = vec!["commands".into()];
    catalog.commands.push(listing);
    let all: usize = groups(&catalog, "").iter().map(|(_, all)| all.len()).sum();
    assert_eq!(all, catalog.commands.len() - 1);

    let titles: Vec<String> = groups(&catalog, "").into_iter().map(|(t, _)| t).collect();
    assert_eq!(titles, ["General", "rules", "cursor", "hooks"]);
    // By name, and by what it says it does.
    let found = |search| {
        let groups = groups(&catalog, search).into_iter();
        let specs = groups.flat_map(|(_, specs)| specs);
        specs.map(|spec| name(&spec.path)).collect::<Vec<_>>()
    };
    assert_eq!(found("Cursor r"), ["cursor reset"]);
    assert!(found("inspect stored").contains(&"cursor list".to_owned()));
}

#[cfg(unix)]
#[test]
fn a_filled_form_runs_and_shows_its_output() {
    let (_root, mut runtime) = runtime("/bin/echo");
    click(&mut runtime, "command rules show");
    click(&mut runtime, "command-run");
    assert!(
        runtime.state.page::<Page>().runs.is_empty(),
        "name is required"
    );

    fill(&mut runtime, "rules show", &[("name", "a b")]);
    click(&mut runtime, "command-run");
    testing::settle(&mut runtime, |app| !run(app, "rules show").is_running());
    let done = run(&runtime.state, "rules show");
    assert_eq!(&*done.shown().unwrap().raw, "rules show a b\n");
    assert!(done.in_view && runtime.find("output-text").is_some());

    // The draft is still there after a look at another command.
    click(&mut runtime, "command scan");
    click(&mut runtime, "command rules show");
    let form = &runtime.state.page::<Page>().forms["rules show"];
    assert_eq!(form.arguments(None), ["rules", "show", "a b"]);

    // Only the options can be cleared, so it is beside them.
    assert!(runtime.find("command-clear").is_none());
    runtime.update(|app, _| {
        let runs = &mut app.page_mut::<Page>().runs;
        runs.get_mut("rules show").unwrap().in_view = false;
    });
    runtime.frame(1.0);
    click(&mut runtime, "command-clear");
    assert!(runtime.state.page::<Page>().forms["rules show"].is_empty());
}

#[cfg(unix)]
#[test]
fn stop_ends_a_command_that_would_not_end() {
    let (_root, mut runtime) = runtime("/bin/sleep");
    let mut spec = command("hooks version");
    spec.path = vec!["30".into()];
    runtime.update(|app, _| {
        let mut catalog = catalog();
        catalog.commands.push(spec);
        let ticket = app.catalog.begin();
        app.catalog.finish(ticket, Ok(catalog));
        select(app, "30");
        press_run(app, "30");
    });
    runtime.frame(0.1);
    click(&mut runtime, "command-stop");
    testing::settle(&mut runtime, |app| !run(app, "30").is_running());
    let state = &run(&runtime.state, "30").state;
    assert!(matches!(state, State::Ended { code: None, .. }));
}

#[test]
fn a_refusal_stays_beside_the_form_and_a_result_opens() {
    let (_root, mut runtime) = runtime("/no/such/telltale");
    runtime.update(|app, _| {
        select(app, "scan");
        press_run(app, "scan");
    });
    testing::settle(&mut runtime, |app| !run(app, "scan").is_running());
    let end = |runtime: &mut Runtime<App>, stdout: &str, stderr: &str| {
        let output = Output {
            stdout: stdout.into(),
            stderr: stderr.into(),
            code: Some(1),
        };
        runtime.update(|app, _| {
            let id = run(app, "scan").id;
            app.page_mut::<Page>().runs.get_mut("scan").unwrap().state =
                State::Running(Cancel::default());
            ended(app, "scan".into(), id, Ok(output));
        });
        testing::settle(runtime, |app| run(app, "scan").shown().is_some());
    };
    end(
        &mut runtime,
        "",
        "scan requires --once or --interval-seconds\n",
    );
    assert!(runtime.find("command-refusal").is_some());
    assert!(runtime.find("command-form").is_some());

    end(&mut runtime, "a note worth reading\n", "and a message\n");
    assert!(runtime.find("command-refusal").is_none());
    assert!(runtime.find("output-text").is_some());
    look::check(&mut runtime, "output-errors");
}

#[test]
fn every_shape_of_output_opens_and_can_be_read_as_text() {
    let (_root, mut runtime) = runtime("/no/such/telltale");
    let json = format!("{{\"list\":[{}1]}}", "{\"a\":\"b\"},".repeat(5_000));
    let text = "a line of text\n".repeat(20_000);
    let samples = [
        (json, "command-output-tree"),
        ("rule\thigh\nother\tlow\n".repeat(5_000), "output-table"),
        (text, "output-text"),
    ];
    for (stdout, key) in samples {
        runtime.update(|app, _| {
            select(app, "export");
            press_run(app, "export");
        });
        testing::settle(&mut runtime, |app| !run(app, "export").is_running());
        runtime.update(|app, _| {
            let run = app.page_mut::<Page>().runs.get_mut("export").unwrap();
            run.state = State::Running(Cancel::default());
            run.as_text = false;
            let (id, code, stderr) = (run.id, Some(0), String::new());
            let output = Output {
                stdout,
                stderr,
                code,
            };
            ended(app, "export".into(), id, Ok(output));
        });
        testing::settle(&mut runtime, |app| run(app, "export").shown().is_some());
        look::check(&mut runtime, key);
        if key != "output-text" {
            click(&mut runtime, "output-as-text");
        }
        assert!(runtime.find("output-text").is_some(), "{key} as text");
    }
}

#[cfg(unix)]
#[test]
fn a_command_that_discards_state_asks_first() {
    let (_root, mut runtime) = runtime("/bin/echo");
    click(&mut runtime, "command cursor reset");
    let form = &runtime.state.page::<Page>().forms["cursor reset"];
    let wanted: Vec<String> = (form.spec.args.iter().enumerate())
        .filter(|(at, arg)| arg.required && matches!(form.value(*at), Value::Text(_)))
        .map(|(_, arg)| arg.id.clone())
        .collect();
    let values: Vec<(&str, &str)> = wanted.iter().map(|id| (id.as_str(), "x")).collect();
    fill(&mut runtime, "cursor reset", &values);
    click(&mut runtime, "command-run");
    assert!(runtime.state.page::<Page>().runs.is_empty());
    click(&mut runtime, "confirm-go");
    assert!(
        runtime
            .state
            .page::<Page>()
            .runs
            .contains_key("cursor reset")
    );
}

#[test]
fn commands_for_a_terminal_and_endless_ones_are_only_copied() {
    let (_root, mut runtime) = runtime("/no/such/telltale");
    for name in ["hooks allow", "watch"] {
        click(&mut runtime, &format!("command {name}"));
        fill(&mut runtime, name, &[("record", "r-1")]);
        assert!(runtime.find("command-preview").is_some());
        assert!(runtime.find("command-run").is_none());
        runtime.update(|app, _| press_run(app, name));
        assert!(runtime.state.page::<Page>().runs.is_empty());
    }
}

#[test]
fn an_answer_to_an_earlier_run_is_dropped() {
    let (_root, mut runtime) = runtime("/no/such/telltale");
    runtime.update(|app, _| {
        select(app, "scan");
        press_run(app, "scan");
        let id = run(app, "scan").id;
        finish(app, "scan", id + 1, State::Failed("late".into()));
        assert!(run(app, "scan").is_running());
    });
}

#[test]
fn an_older_telltale_asks_for_an_update() {
    let root = tempfile::tempdir().unwrap();
    let mut app = testing::app(root.path(), Some("/no/such/telltale"));
    // Pending while the page opens, or it would look for telltale again and
    // find the one this machine really has.
    let ticket = app.catalog.begin();
    let mut runtime = testing::runtime(app);
    runtime.update(|app, tx| {
        app.open("commands", tx);
        let refused = "unrecognized subcommand 'commands'";
        app.catalog.finish(ticket, Err(refused.into()));
    });
    runtime.frame(0.1);
    assert!(runtime.find("commands-retry").is_some());
    assert!(runtime.find("command-list").is_none());
}
