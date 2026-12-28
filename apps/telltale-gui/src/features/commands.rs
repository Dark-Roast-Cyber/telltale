//! Commands: a form for everything the installed `telltale` can do, drawn from
//! the catalog it prints. The page is not told about any command or option, so
//! one added to or removed from `telltale` changes it by itself.

use std::collections::HashMap;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::{Duration, Instant};

use rune::{El, ScrollSpec, TextEdit, Tx, col, el, row, text};
use rune_kit::{Button, ButtonVariant, Kit, ScrollBar, SegmentedControl, TextInput, TreeModel};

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

const SPLIT: &str = "commands-split";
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
    let names = name_width(k, catalog);
    // What each does, while there is room for more than the names.
    let roomy = rune::memo::layout_with(SPLIT, move |rect| rect[2] > names * 2.2);
    let about = open.is_none() && roomy.unwrap_or(true);
    let list = list(k, page, catalog, names, about);
    let detail = open.map(|(command, form)| {
        col()
            .key("command-detail")
            .grow(1.0)
            .min_w(0.0)
            .h_full()
            .child(detail(app, k, layer, command, form))
    });
    // Beside a name: the list's and the row's sides, and what shows that it runs.
    let around = 2.0 * (ui::NEAR + ui::NEAR) + ui::NEAR + ui::ICON_SMALL;
    ui::beside(k, SPLIT, list, names + around, detail).on_escape(|app: &mut App, _| close(app))
}

/// Wide enough for every command's name.
fn name_width(k: &Kit, catalog: &Catalog) -> f32 {
    let lengths = offered(catalog).map(|spec| name(&spec.path).chars().count());
    let longest = lengths.max().unwrap_or_default();
    (longest as f32 * k.ty.mono.size * viewer::CHARACTER).ceil()
}

/// The catalog command is how this page is made, not something to run.
fn offered(catalog: &Catalog) -> impl Iterator<Item = &CommandSpec> {
    let commands = catalog.commands.iter();
    commands.filter(|spec| spec.path != ["commands"])
}

fn close(app: &mut App) {
    app.page_mut::<Page>().selected = None;
}

/// The commands under their first word. One that shares it with no other goes
/// under "General".
fn groups<'a>(catalog: &'a Catalog, search: &str) -> Vec<(String, Vec<&'a CommandSpec>)> {
    let wanted = search.trim().to_lowercase();
    let first = |spec: &CommandSpec| spec.path.first().cloned().unwrap_or_default();
    let mut groups = vec![("General".to_owned(), Vec::new())];
    for spec in offered(catalog) {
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

fn list(k: &Kit, page: &Page, catalog: &Catalog, names: f32, about: bool) -> El {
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
        .px(ui::NEAR)
        .pb(ui::NEAR);
    if groups.is_empty() {
        let none = text("No commands match")
            .font(k.ty.ui)
            .color(k.c.text_faint);
        rows = rows.child(none.px(ui::NEAR).py(ui::TIGHT));
    }
    for (title, commands) in groups {
        rows = rows.child(
            ui::heading(k, &form::sentence(&title))
                .px(ui::NEAR)
                .pt(ui::GAP)
                .pb(ui::TIGHT),
        );
        for spec in commands {
            rows = rows.child(entry(k, page, spec, names, about));
        }
    }
    col()
        .child(row().w_full().padding(ui::NEAR).child(search))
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

/// The command as it is typed, and in the open list what it does.
fn entry(k: &Kit, page: &Page, spec: &CommandSpec, names: f32, about: bool) -> El {
    let command = name(&spec.path);
    let mut row = row()
        .w_full()
        .h(k.text_size(ui::COMPACT))
        .px(ui::NEAR)
        .gap(if about { ui::GAP } else { ui::NEAR })
        .center_y()
        .child(
            text(command.clone())
                .font(k.ty.mono)
                .color(k.c.text_base)
                .w(names)
                .nowrap(),
        );
    if about {
        let words = ui::small(k, spec.about.clone()).truncate();
        row = row.child(words.grow(1.0).min_w(0.0));
    }
    if page.runs.get(&command).is_some_and(Run::is_running) {
        row = row.child(ui::spinner_small(k));
    }
    ui::selectable(k, row, page.selected.as_ref() == Some(&command))
        .key(format!("command {command}"))
        .role("listitem")
        .label(command.clone())
        .description(spec.about.clone())
        .on_press(move |app: &mut App| select(app, &command))
}

fn detail(app: &App, k: &Kit, layer: &mut Vec<El>, command: &str, form: &Form) -> El {
    let run = app.page::<Page>().runs.get(command);
    let wide = ui::is_wide(k, SPLIT);
    let title = text(command.to_owned())
        .role("heading")
        .font(k.ty.body_medium)
        .color(k.c.text_base)
        .grow(1.0)
        .min_w(0.0)
        .truncate();
    let closing = ui::close_detail(k, wide, close).key("command-close");
    let mut head = row().w_full().gap(ui::NEAR).center_y();
    // Back is where the list was, at the left.
    head = if wide {
        head.child(title).child(closing)
    } else {
        head.child(closing).child(title)
    };
    let mut top = col()
        .w_full()
        .max_w(ui::READABLE)
        .padding(ui::EDGE)
        .gap(ui::INSET)
        .child(
            col().w_full().gap(ui::TIGHT).child(head).child(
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
        .child(
            row()
                .w_full()
                .min_h(28.0)
                .gap(ui::NEAR)
                .center_y()
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .child(controls(k, command, form, run)),
                )
                .children(
                    fields::clear(k, command, form).filter(|_| run.is_none_or(|run| !run.in_view)),
                ),
        );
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
        .child(ui::line_across(k))
        .child(body)
}

/// Run or Stop, and one line on what happens or happened.
fn controls(k: &Kit, command: &str, form: &Form, run: Option<&Run>) -> El {
    let line = |words: String| {
        let words = ui::note(k, words).color(k.c.text_muted);
        words.grow(1.0).min_w(0.0)
    };
    if form.spec.terminal_only {
        return line("Asks for a typed confirmation. Copy it and run it in a terminal.".into());
    }
    if form.spec.run == RunMode::LongRunning {
        return line(
            "Live monitoring in the sidebar does this. Copy it to run it yourself.".into(),
        );
    }
    let row = row().w_full().min_h(28.0).gap(ui::INSET).center_y();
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
            .child(ui::spinner_small(k))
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
    let mut row = row().w_full().min_h(28.0).gap(ui::NEAR).center_y();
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
