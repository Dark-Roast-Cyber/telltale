//! Commands: a form for everything the installed `telltale` can do, drawn from
//! the catalog it prints. The page is not told about any command or option, so
//! one added to or removed from `telltale` changes it by itself.

use std::collections::HashMap;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::{Duration, Instant};

use rune::{El, ScrollSpec, TextEdit, Tx, col, el, row, text};
use rune_kit::shell::SidebarRow;
use rune_kit::{
    Button, ButtonVariant, Kit, ScrollBar, SegmentedControl, Spinner, TextInput, TreeModel,
};

use super::{Feature, Group, Pages};
use crate::app::{App, Confirm};
use crate::cli::{Cancel, Catalog, CommandSpec, Effect, Output, RunMode};
use crate::ui::{self, icons};

use form::Form;
use output::{Lines, Node, Shown};

mod fields;
mod form;
mod output;
mod viewer;

const LIST_WIDTH: f32 = 196.0;
const TICK: Duration = Duration::from_millis(500);
/// Output above this size is kept for one command at a time.
const LARGE_OUTPUT: usize = 1 << 20;

pub static FEATURE: Feature = Feature {
    id: "commands",
    title: "Commands",
    icon: &icons::COMMANDS,
    group: Group::Manage,
    requires: &[],
    init,
    open,
    view,
    actions: None,
    badge: None,
};

#[derive(Default)]
pub struct Page {
    search: TextEdit,
    /// The open command, by [`name`].
    selected: Option<String>,
    forms: HashMap<String, Form>,
    runs: HashMap<String, Run>,
    last_run: u64,
    no_tree: TreeModel<Node>,
}

/// The latest run of one command.
struct Run {
    id: u64,
    state: State,
    started: Instant,
    took: Duration,
    /// Whether the output is in view, rather than the options.
    in_view: bool,
    /// Whether the output shows as plain text although it has a structure.
    as_text: bool,
}

enum State {
    Running(Cancel),
    Failed(String),
    Ended {
        code: Option<i32>,
        shown: Box<Shown>,
    },
}

/// The command as typed after `telltale`.
fn name(path: &[String]) -> String {
    path.join(" ")
}

fn init(pages: &mut Pages) {
    pages.insert(Page::default());
}

fn open(app: &mut App, tx: &mut Tx) {
    if app.catalog.value.is_none() && !app.catalog.is_loading() {
        // Reads the catalog again, and opens this page once more.
        app.reconnect(tx);
        return;
    }
    if let Some(selected) = app.page::<Page>().selected.clone() {
        select(app, &selected);
    }
}

/// Opens a command with the draft it was left with.
fn select(app: &mut App, command: &str) {
    let found = app.catalog.value.as_ref().and_then(|catalog| {
        let mut commands = catalog.commands.iter();
        commands.find(|spec| name(&spec.path) == command).cloned()
    });
    let page = app.page_mut::<Page>();
    let Some(spec) = found else {
        page.selected = None;
        return;
    };
    page.selected = Some(command.to_owned());
    let current = page.forms.get(command).map(|form| &form.spec);
    if current != Some(&spec) {
        let old = page.forms.remove(command);
        page.forms.insert(command.to_owned(), Form::new(spec, old));
    }
}

fn form_mut<'a>(app: &'a mut App, command: &str) -> &'a mut Form {
    let forms = &mut app.page_mut::<Page>().forms;
    forms.get_mut(command).expect("a drawn form exists")
}

fn home() -> Option<PathBuf> {
    std::env::home_dir().filter(|home| home.is_absolute())
}

/// Runs the open form, after a question when it discards something.
fn press_run(app: &mut App, command: &str) {
    let form = form_mut(app, command);
    if form.problem().is_some() || form.spec.terminal_only || form.spec.run == RunMode::LongRunning
    {
        return;
    }
    let arguments = form.arguments(home().as_deref());
    let command = command.to_owned();
    if form.spec.effect != Effect::Discard {
        start(app, &command, arguments);
        return;
    }
    app.ask(Confirm {
        title: format!("Run {command}?"),
        body: "This deletes stored state and cannot be undone.".into(),
        action: "Run".into(),
        danger: true,
        run: Rc::new(move |app, _| start(app, &command, arguments.clone())),
    });
}

fn start(app: &mut App, command: &str, arguments: Vec<String>) {
    let page = app.page_mut::<Page>();
    if matches!(page.runs.get(command), Some(run) if run.is_running()) {
        return;
    }
    page.last_run += 1;
    let id = page.last_run;
    // What is in view stays there until there is something new to see.
    let before = page.runs.get(command);
    let (in_view, as_text) = before.map_or((false, false), |run| (run.in_view, run.as_text));
    let owner = command.to_owned();
    let cancel = app.run(arguments, move |app, output, _| {
        ended(app, owner, id, output)
    });
    let run = Run {
        id,
        state: State::Running(cancel),
        started: Instant::now(),
        took: Duration::ZERO,
        in_view,
        as_text,
    };
    app.page_mut::<Page>().runs.insert(command.to_owned(), run);
    tick(app, command.to_owned(), id);
}

/// Redraws the elapsed time until run `id` ends.
fn tick(app: &App, command: String, id: u64) {
    app.spawn(
        || std::thread::sleep(TICK),
        move |app, (), _| {
            let run = app.page::<Page>().runs.get(&command);
            if run.is_some_and(|run| run.id == id && run.is_running()) {
                tick(app, command, id);
            }
        },
    );
}

fn ended(app: &mut App, command: String, id: u64, output: Result<Output, String>) {
    match output {
        Err(error) => finish(app, &command, id, State::Failed(error)),
        Ok(Output {
            stdout,
            stderr,
            code,
        }) => app.spawn(
            move || Box::new(Shown::new(stdout, &stderr)),
            move |app, shown, _| finish(app, &command, id, State::Ended { code, shown }),
        ),
    }
}

fn finish(app: &mut App, command: &str, id: u64, state: State) {
    let Page { runs, forms, .. } = app.page_mut::<Page>();
    let Some(run) = runs.get_mut(command).filter(|run| run.id == id) else {
        return;
    };
    let has_form = forms
        .get(command)
        .is_some_and(|form| !form.spec.args.is_empty());
    run.took = run.started.elapsed();
    run.state = state;
    // A refusal is read beside the form it is about.
    run.in_view = !has_form || run.refusal().is_none();
    if run.size() > LARGE_OUTPUT {
        runs.retain(|other, run| other == command || run.size() <= LARGE_OUTPUT);
    }
}

impl Run {
    fn is_running(&self) -> bool {
        matches!(self.state, State::Running(_))
    }

    fn shown(&self) -> Option<&Shown> {
        match &self.state {
            State::Ended { shown, .. } => Some(shown),
            _ => None,
        }
    }

    /// Why the command printed no result, when it failed.
    fn refusal(&self) -> Option<&Lines> {
        match &self.state {
            State::Ended { code, shown } if *code != Some(0) && shown.raw.trim().is_empty() => {
                (shown.errors.len() > 0).then_some(&shown.errors)
            }
            _ => None,
        }
    }

    fn size(&self) -> usize {
        self.shown().map_or(0, |shown| shown.raw.len())
    }
}

fn view(app: &App, k: &Kit, layer: &mut Vec<El>) -> El {
    let Some(catalog) = &app.catalog.value else {
        return match &app.catalog.error {
            _ if app.catalog.is_loading() => ui::loading(k),
            // What clap says of a command this version does not have.
            Some(error) if error.contains("unrecognized subcommand") => ui::empty(
                k,
                "Update Telltale",
                "The installed version cannot list its commands.",
                Some(
                    Button::new("Check again")
                        .on_press(|app: &mut App, tx: &mut Tx| app.refresh(tx))
                        .build(k)
                        .key("commands-retry"),
                ),
            ),
            Some(error) => ui::failed(k, error),
            None => ui::loading(k),
        };
    };
    let page = app.page::<Page>();
    let open = page.selected.as_ref().and_then(|selected| {
        let listed = catalog.commands.iter();
        let mut listed = listed.filter(|spec| name(&spec.path) == *selected);
        listed.next()?;
        Some((selected, page.forms.get(selected)?))
    });
    let detail = match open {
        Some((command, form)) => detail(app, k, layer, command, form),
        None => ui::empty(
            k,
            "Choose a command",
            "Everything Telltale can do from a terminal, as a form.",
            None,
        ),
    };
    row()
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .child(list(k, page, catalog))
        .child(el().w(1.0).h_full().fill(k.c.border_weak).a11y_hidden())
        .child(
            col()
                .key("command-detail")
                .grow(1.0)
                .min_w(0.0)
                .h_full()
                .child(detail),
        )
}

/// The commands under their first word. One that shares it with no other goes
/// under "General".
fn groups<'a>(catalog: &'a Catalog, search: &str) -> Vec<(String, Vec<&'a CommandSpec>)> {
    let wanted = search.trim().to_lowercase();
    let first = |spec: &CommandSpec| spec.path.first().cloned().unwrap_or_default();
    let mut groups = vec![("General".to_owned(), Vec::new())];
    // The catalog command is how this page is made, not something to run.
    let offered = catalog
        .commands
        .iter()
        .filter(|spec| spec.path != ["commands"]);
    for spec in offered {
        let word = first(spec);
        let shared = catalog.commands.iter().filter(|spec| first(spec) == word);
        let title = if shared.count() == 1 {
            "General"
        } else {
            &word
        };
        let found = name(&spec.path).to_lowercase().contains(&wanted)
            || spec.about.to_lowercase().contains(&wanted);
        if !found {
            continue;
        }
        match groups.iter_mut().find(|(group, _)| group == title) {
            Some((_, commands)) => commands.push(spec),
            None => groups.push((word, vec![spec])),
        }
    }
    groups.retain(|(_, commands)| !commands.is_empty());
    groups
}

fn list(k: &Kit, page: &Page, catalog: &Catalog) -> El {
    let search = TextInput::new(&page.search)
        .label("Search commands")
        .placeholder("Search")
        .leading_icon(&rune_kit::glyphs::SEARCH)
        .width(None)
        .on_edit(|app: &mut App| &mut app.page_mut::<Page>().search);
    let search = if page.search.text.is_empty() {
        search
    } else {
        search.clear_button()
    }
    .build(k)
    .key("command-search");
    let groups = groups(catalog, &page.search.text);
    let mut rows = col()
        .role("list")
        .label("Commands")
        .focus_group()
        .w_full()
        .px(8.0)
        .pb(12.0);
    if groups.is_empty() {
        let none = text("No commands match")
            .font(k.ty.ui)
            .color(k.c.text_faint);
        rows = rows.child(none.px(8.0).py(4.0));
    }
    for (title, commands) in groups {
        let general = title == "General";
        rows = rows.child(
            text(form::sentence(&title))
                .font(k.ty.small_medium)
                .color(k.c.text_faint)
                .px(8.0)
                .pt(12.0)
                .pb(4.0),
        );
        for spec in commands {
            let command = name(&spec.path);
            let label = name(&spec.path[usize::from(!general)..]);
            let mut row = SidebarRow::new(label)
                .height(28.0)
                .selected(page.selected.as_ref() == Some(&command));
            if page.runs.get(&command).is_some_and(Run::is_running) {
                row = row.trailing(Spinner::new().size(12.0).color(k.c.icon_muted).build(k));
            }
            let (key, full) = (format!("command {command}"), command.clone());
            rows = rows.child(
                row.on_select(move |app: &mut App, _| select(app, &command))
                    .build(k)
                    .label(full)
                    .key(key),
            );
        }
    }
    col()
        .w(LIST_WIDTH)
        .h_full()
        .child(row().w_full().padding(8.0).child(search))
        .child(
            col()
                .key("command-list")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .child(rows)
                .scroll_bar(k),
        )
}

fn detail(app: &App, k: &Kit, layer: &mut Vec<El>, command: &str, form: &Form) -> El {
    let run = app.page::<Page>().runs.get(command);
    let mut top = col()
        .w_full()
        .max_w(ui::READABLE)
        .padding(ui::GAP + 4.0)
        .gap(12.0)
        .child(
            col()
                .w_full()
                .gap(4.0)
                .child(
                    text(command.to_owned())
                        .role("heading")
                        .font(k.ty.body_medium)
                        .color(k.c.text_base)
                        .truncate(),
                )
                .child(
                    text(form.spec.about.clone())
                        .font(k.ty.ui)
                        .color(k.c.text_muted)
                        .wrap(),
                ),
        )
        .child(ui::code(
            k,
            "command-preview",
            &form.preview(home().as_deref()),
        ))
        .child(controls(k, command, form, run));
    if let Some(run) = run {
        if let Some(refusal) = run.refusal().filter(|_| !run.in_view) {
            top = top.child(viewer::refusal(k, refusal));
        }
        top = top.children(tabs(k, command, form, run));
    }
    let body = match run {
        Some(run) if run.in_view => viewer::view(app, k, command, run),
        _ => fields::view(k, layer, command, form),
    };
    col()
        .key(format!("detail {command}"))
        .w_full()
        .h_full()
        .child(top)
        .child(el().w_full().h(1.0).fill(k.c.border_weak).a11y_hidden())
        .child(body)
}

/// Run or Stop, and one line on what happens or happened.
fn controls(k: &Kit, command: &str, form: &Form, run: Option<&Run>) -> El {
    let line = |words: String| {
        text(words)
            .font(k.ty.small)
            .color(k.c.text_muted)
            .grow(1.0)
            .min_w(0.0)
            .wrap()
    };
    if form.spec.terminal_only {
        return line("Asks for a typed confirmation. Copy it and run it in a terminal.".into());
    }
    if form.spec.run == RunMode::LongRunning {
        return line(
            "Live monitoring in the sidebar does this. Copy it to run it yourself.".into(),
        );
    }
    let row = row().w_full().min_h(28.0).gap(12.0).center_y();
    let command = command.to_owned();
    if let Some(Run {
        state: State::Running(cancel),
        started,
        ..
    }) = run
    {
        let stopping = cancel.is_cancelled();
        let cancel = cancel.clone();
        let stop = Button::new("Stop")
            .disabled(stopping)
            .on_press(move |_: &mut App, _: &mut Tx| cancel.cancel())
            .build(k)
            .key("command-stop");
        let state = if stopping { "Stopping" } else { "Running" };
        return row
            .child(stop)
            .child(Spinner::new().size(14.0).color(k.c.icon_muted).build(k))
            .child(line(format!("{state} {}", elapsed(started.elapsed()))));
    }
    let problem = form.problem();
    let start = Button::new("Run")
        .variant(ButtonVariant::Contrast)
        .disabled(problem.is_some())
        .on_press(move |app: &mut App, _: &mut Tx| press_run(app, &command))
        .build(k)
        .key("command-run");
    let row = row.child(start);
    let (color, words) = match (problem, run) {
        (Some(problem), _) => return row.child(line(problem)),
        (None, None) => return row.child(line(form.spec.effect.caption().into())),
        (None, Some(run)) => match &run.state {
            State::Ended { code: Some(0), .. } => (k.c.success.icon, "Finished".to_owned()),
            State::Ended {
                code: Some(code), ..
            } => (k.c.danger.icon, format!("Exit status {code}")),
            State::Ended { code: None, .. } => (k.c.icon_muted, "Stopped".to_owned()),
            _ => (k.c.danger.icon, "Did not finish".to_owned()),
        },
    };
    let took = run.map(|run| elapsed(run.took)).unwrap_or_default();
    row.child(ui::dot(color))
        .child(line(format!("{words} · {took}")))
}

/// What to look at, and what to do with the output. `None` when there is
/// nothing to choose.
fn tabs(k: &Kit, command: &str, form: &Form, run: &Run) -> Option<El> {
    let mut row = row().w_full().min_h(28.0).gap(8.0).center_y();
    let owner = command.to_owned();
    let tabs = SegmentedControl::new(&["Options", "Output"], Some(usize::from(run.in_view)))
        .key("command-tabs")
        .label("Show")
        .fit()
        .on_pick(move |app: &mut App, picked, _| {
            if let Some(run) = app.page_mut::<Page>().runs.get_mut(&owner) {
                run.in_view = picked == 1;
            }
        })
        .build(k);
    if !form.spec.args.is_empty() {
        row = row.child(tabs);
    }
    row = row.child(el().grow(1.0));
    let printed = run
        .shown()
        .is_some_and(|shown| !shown.raw.trim().is_empty());
    if form.spec.args.is_empty() && !printed {
        return None;
    }
    if run.in_view && printed {
        row = row.child(viewer::actions(k, command, run));
    }
    Some(row)
}

/// "0.4 s", "12 s", "3 min 5 s".
fn elapsed(time: Duration) -> String {
    match time.as_secs() {
        0..10 => format!("{:.1} s", time.as_secs_f64()),
        seconds @ 10..60 => format!("{seconds} s"),
        seconds => format!("{} min {} s", seconds / 60, seconds % 60),
    }
}

#[cfg(test)]
pub mod testing;
#[cfg(test)]
mod tests;
