//! Reads one session with `telltale investigate transcript`: a page of
//! bounded, redacted records at a time, never the raw file. The text comes
//! from a session, so it is shown as plain text with hidden characters made
//! visible, and nothing in it can be pressed.

use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use rune::{El, FileDialogOptions, GrowthSpec, ScrollSpec, TextEdit, Tx, col, row, text};
use rune_kit::{
    Button, ButtonVariant, Dialog, Field, Kit, ScrollBar, SegmentedControl, Select,
    SelectAppearance, SelectOption, SelectState, Switch, TextInput,
};
use serde::Deserialize;
use telltale_schema::clients::SourceKind;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::{Page, folder, head, location, sources};
use crate::app::App;
use crate::cli::{Cancel, Output};
use crate::events::{inert, inert_line};
use crate::harness::agent_name;
use crate::ui;

/// The longest text `telltale` returns for a record is 4096 bytes.
const MAX_TEXT: usize = 4_096;
const COMMAND: &[&str] = &["investigate", "transcript"];

#[derive(Default)]
pub(super) struct Reader {
    form: Option<Form>,
    session: Option<Session>,
    /// Tells an answer to an earlier session from one to this.
    run: u64,
}

impl Reader {
    pub(super) fn is_open(&self) -> bool {
        self.session.is_some()
    }
}

pub(super) fn is_supported(app: &App) -> bool {
    app.catalog
        .value
        .as_ref()
        .is_none_or(|catalog| catalog.has(COMMAND))
}

/// What the user picked to read.
#[derive(Default)]
struct Form {
    /// Of this form with its agent and source. The answer of a file dialog goes
    /// only to the one that asked.
    id: u64,
    client: String,
    by_id: bool,
    source: String,
    source_select: SelectState,
    path: Option<PathBuf>,
    /// Where to look for a session by its id; `None` is this user's agents.
    root: Option<PathBuf>,
    session: TextEdit,
}

/// One session, by the store that holds it or by its id.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Request {
    client: String,
    place: Place,
    session: Option<String>,
    results: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Place {
    File { path: PathBuf, source: String },
    Below(Option<PathBuf>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Cursor {
    ordinal: u64,
    key: Option<String>,
}

impl Request {
    fn args(&self, after: Option<&Cursor>) -> Vec<OsString> {
        let mut args: Vec<OsString> = COMMAND.iter().map(OsString::from).collect();
        args.extend(["--json".into(), "--client".into(), (&self.client).into()]);
        match &self.place {
            Place::File { path, source } => {
                args.extend(["--source".into(), path.into()]);
                args.extend(["--source-id".into(), source.into()]);
            }
            Place::Below(root) => {
                // "." is this user's home with the agents' own variables.
                let root = root.as_deref().unwrap_or(Path::new("."));
                args.extend(["--root".into(), root.into()]);
            }
        }
        // One argument each: an id or key that starts with a dash stays a value.
        if let Some(session) = &self.session {
            args.push(format!("--session={session}").into());
        }
        if self.results {
            args.push("--include-tool-results".into());
        }
        if let Some(after) = after {
            args.push(format!("--after-ordinal={}", after.ordinal).into());
            if let Some(key) = &after.key {
                args.push(format!("--after-key={key}").into());
            }
        }
        args
    }
}

impl Form {
    fn needs_session(&self) -> bool {
        self.by_id
            || sources(&self.client)
                .iter()
                .any(|source| source.id == self.source && source.kind == SourceKind::Sqlite)
    }

    fn request(&self) -> Option<Request> {
        let session = self.session.text.trim().to_owned();
        let session = (!session.is_empty()).then_some(session);
        if self.needs_session() && session.is_none() {
            return None;
        }
        let place = if self.by_id {
            Place::Below(self.root.clone())
        } else {
            Place::File {
                path: self.path.clone()?,
                source: self.source.clone(),
            }
        };
        Some(Request {
            client: self.client.clone(),
            place,
            session: session.filter(|_| self.needs_session()),
            results: false,
        })
    }
}

/// `telltale investigate transcript --json`.
#[derive(Debug, Deserialize)]
struct Document {
    has_more: bool,
    next_after_ordinal: Option<u64>,
    next_after_record_key: Option<String>,
    #[serde(default)]
    quarantined_units: usize,
    records: Vec<Record>,
}

#[derive(Debug, Deserialize)]
struct Record {
    occurred_at: Option<String>,
    kind: String,
    tool_name: Option<String>,
    text: String,
    #[serde(default)]
    truncated: bool,
}

struct Session {
    /// The page that Back leads to.
    from: &'static str,
    request: Request,
    records: Vec<Record>,
    /// Where the next page starts; `None` at the end.
    next: Option<Cursor>,
    /// Entries of the session Telltale could not read.
    unread: usize,
    state: State,
}

enum State {
    Loading(Cancel),
    Ready,
    Failed(String),
}

/// Opens the form for the agent that is shown.
pub(super) fn start(app: &mut App, _: &mut Tx) {
    let page = app.page_mut::<Page>();
    let Some(client) = page.selected.clone() else {
        return;
    };
    let Some(source) = sources(&client).first() else {
        return;
    };
    page.reader.run += 1;
    page.reader.form = Some(Form {
        id: page.reader.run,
        source: source.id.to_owned(),
        client,
        ..Form::default()
    });
}

fn close_form(app: &mut App) {
    app.page_mut::<Page>().reader.form = None;
}

fn edit(app: &mut App, change: impl FnOnce(&mut Form)) {
    if let Some(form) = &mut app.page_mut::<Page>().reader.form {
        change(form);
    }
}

fn submit(app: &mut App, tx: &mut Tx) {
    let reader = &mut app.page_mut::<Page>().reader;
    let Some(request) = reader.form.as_ref().and_then(Form::request) else {
        return;
    };
    reader.form = None;
    show(app, request, super::FEATURE.id, tx);
}

/// Reads the session `id` of `client`, for another page: Back leads to `from`.
pub(in crate::features) fn read_by_id(
    app: &mut App,
    client: &str,
    id: &str,
    from: &'static str,
    tx: &mut Tx,
) {
    let request = Request {
        client: client.to_owned(),
        place: Place::Below(None),
        session: Some(id.to_owned()),
        results: false,
    };
    app.open(super::FEATURE.id, tx);
    show(app, request, from, tx);
}

fn show(app: &mut App, request: Request, from: &'static str, tx: &mut Tx) {
    app.page_mut::<Page>().reader.session = Some(Session {
        from,
        request,
        records: Vec::new(),
        next: None,
        unread: 0,
        state: State::Ready,
    });
    tx.focus_when_shown("session-back", tx.by_keys());
    restart(app);
}

/// Reads the open session from its start.
fn restart(app: &mut App) {
    let reader = &mut app.page_mut::<Page>().reader;
    reader.run += 1;
    if let Some(session) = &mut reader.session {
        if let State::Loading(cancel) = &session.state {
            cancel.cancel();
        }
        (session.records, session.next, session.unread) = (Vec::new(), None, 0);
        session.state = State::Ready;
    }
    read(app);
}

fn toggle_results(app: &mut App) {
    if let Some(session) = &mut app.page_mut::<Page>().reader.session {
        session.request.results = !session.request.results;
    }
    restart(app);
}

/// Reads the next page of the open session.
fn read(app: &mut App) {
    let reader = &app.page::<Page>().reader;
    let run = reader.run;
    let Some(session) = &reader.session else {
        return;
    };
    if matches!(session.state, State::Loading(_)) {
        return;
    }
    let args = session.request.args(session.next.as_ref());
    let cancel = app.run(args, move |app, output, _| {
        let reader = &mut app.page_mut::<Page>().reader;
        if reader.run == run
            && let Some(session) = &mut reader.session
        {
            session.add(output.and_then(Output::json));
        }
    });
    if let Some(session) = &mut app.page_mut::<Page>().reader.session {
        session.state = State::Loading(cancel);
    }
}

impl Session {
    fn add(&mut self, page: Result<Document, String>) {
        let page = match page {
            Ok(page) => page,
            Err(reason) => {
                self.state = State::Failed(explain(&reason));
                return;
            }
        };
        self.records.extend(page.records);
        self.unread += page.quarantined_units;
        self.next = page
            .next_after_ordinal
            .filter(|_| page.has_more)
            .map(|ordinal| Cursor {
                ordinal,
                key: page.next_after_record_key,
            });
        self.state = State::Ready;
    }
}

/// Telltale's closed error codes as a sentence; anything else as it is.
fn explain(reason: &str) -> String {
    let code = reason
        .strip_prefix("investigate transcript failed: ")
        .unwrap_or(reason);
    match code {
        "source_missing" => "The file is not there.".into(),
        "no discovered source holds records of the session" => {
            "No session with this ID was found.".into()
        }
        "session_record_cursor_changed" => {
            "The session changed while you were reading it. Open it again.".into()
        }
        other => ui::plain(other),
    }
}

fn close(app: &mut App, tx: &mut Tx) {
    let reader = &mut app.page_mut::<Page>().reader;
    reader.run += 1;
    let Some(session) = reader.session.take() else {
        return;
    };
    if let State::Loading(cancel) = &session.state {
        cancel.cancel();
    }
    if session.from == super::FEATURE.id {
        tx.focus_when_shown("agent-read", tx.by_keys());
    } else {
        app.open(session.from, tx);
        tx.focus_when_shown("finding-read", tx.by_keys());
    }
}

/// Changes the form, unless it is gone or about something else by now.
fn answer(app: &mut App, asked: u64, change: impl FnOnce(&mut Form)) {
    edit(app, |form| {
        if form.id == asked {
            change(form);
        }
    });
}

fn choose_file(app: &mut App, _: &mut Tx) {
    let Some(form) = &app.page::<Page>().reader.form else {
        return;
    };
    let (asked, chosen) = (form.id, form.path.clone());
    let source = sources(&form.client)
        .iter()
        .find(|source| source.id == form.source);
    app.spawn(
        move || {
            chosen
                .or_else(|| folder(source?, |name| std::env::var_os(name).map(PathBuf::from)))?
                .ancestors()
                .find(|folder| folder.is_dir())
                .map(Path::to_path_buf)
        },
        move |_, directory, tx| {
            let options = FileDialogOptions {
                title: "Choose a session".into(),
                directory,
                ..FileDialogOptions::default()
            };
            tx.open_file(options, move |app: &mut App, path, tx| {
                if let Some(path) = app.picked(path, tx) {
                    answer(app, asked, |form| form.path = Some(path));
                }
            });
        },
    );
}

fn choose_root(app: &mut App, tx: &mut Tx) {
    let Some(form) = &app.page::<Page>().reader.form else {
        return;
    };
    let asked = form.id;
    let options = FileDialogOptions {
        title: "Choose a home folder".into(),
        ..FileDialogOptions::default()
    };
    tx.open_folder(options, move |app: &mut App, path, tx| {
        if let Some(path) = app.picked(path, tx) {
            answer(app, asked, |form| form.root = Some(path));
        }
    });
}

/// A file belongs to the source it was chosen for.
fn choose_source(app: &mut App, source: &str) {
    let reader = &mut app.page_mut::<Page>().reader;
    reader.run += 1;
    let run = reader.run;
    edit(app, |form| {
        if form.source != source {
            (form.id, form.path) = (run, None);
            form.source = source.to_owned();
        }
    });
}

pub(super) fn form(app: &App, k: &Kit, layer: &mut Vec<El>) {
    let Some(form) = &app.page::<Page>().reader.form else {
        return;
    };
    let mut inner = Vec::new();
    let way = SegmentedControl::new(&["File", "Session ID"], Some(usize::from(form.by_id)))
        .key("read-way")
        .label("Find by")
        .segment_key(0, "read-by-file")
        .segment_key(1, "read-by-id")
        .on_pick(|app: &mut App, index, _| edit(app, |form| form.by_id = index == 1))
        .build(k);
    let mut body = col().w_full().gap(ui::GAP).child(way);
    if form.by_id {
        let place = form.root.as_ref().map_or_else(
            || "This user".to_owned(),
            |root| root.to_string_lossy().into_owned(),
        );
        body = body.child(picked(k, "Look in", &place, "read-root", choose_root));
    } else {
        if sources(&form.client).len() > 1 {
            body = body.child(source_choice(form, k, &mut inner));
        }
        let path = form.path.as_ref().map_or_else(
            || "None chosen".to_owned(),
            |path| path.to_string_lossy().into_owned(),
        );
        body = body.child(picked(k, "File", &path, "read-file", choose_file));
    }
    if form.needs_session() {
        let input = TextInput::new(&form.session)
            .label("Session ID")
            .width(None)
            .on_edit(|app: &mut App| {
                let form = app.page_mut::<Page>().reader.form.as_mut();
                &mut form.expect("the field is only there with a form").session
            })
            .on_submit(|app: &mut App, tx: &mut Tx| submit(app, tx))
            .build(k)
            .key("read-session")
            .w_full();
        body = body.child(Field::new().label("Session ID").control(input).build(k));
    }
    let cancel = Button::new("Cancel")
        .variant(ButtonVariant::Ghost)
        .on_press(close_form)
        .build(k)
        .key("read-cancel");
    let go = Button::new("Read")
        .variant(ButtonVariant::Contrast)
        .disabled(form.request().is_none())
        .on_press(submit)
        .build(k)
        .key("read-go");
    Dialog::new("read", "Read a session")
        .open(true)
        .width(440.0)
        .fit()
        .body_padded(true)
        .child(body)
        .footer(ui::footer([cancel, go]))
        .on_close(close_form)
        .build(k, layer);
    layer.append(&mut inner);
}

fn source_choice(form: &Form, k: &Kit, layer: &mut Vec<El>) -> El {
    let options = sources(&form.client).iter().map(|source| {
        let mut label = location(source);
        if source.kind == SourceKind::Sqlite {
            label.push_str(" (database)");
        }
        SelectOption::new(source.id, label)
    });
    let select = Select::options("read-source", options)
        .label("Folder")
        .current(Some(&form.source))
        .appearance(SelectAppearance::Field)
        .fill()
        .open_state(&form.source_select, |app: &mut App| {
            let form = app.page_mut::<Page>().reader.form.as_mut();
            &mut form
                .expect("the list is only there with a form")
                .source_select
        })
        .on_choose(|app: &mut App, id, _| choose_source(app, id))
        .build(k, layer);
    Field::new().label("Folder").control(select).build(k)
}

/// A path with a button to choose another.
fn picked(k: &Kit, label: &str, value: &str, key: &str, choose: fn(&mut App, &mut Tx)) -> El {
    row()
        .w_full()
        .gap(ui::NEAR)
        .center_y()
        .child(ui::caption(k, label, "").child(ui::small(k, inert_line(value)).truncate_middle()))
        .child(
            Button::new("Choose…")
                .variant(ButtonVariant::Neutral)
                .on_press(choose)
                .build(k)
                .label(format!("Choose {}", label.to_lowercase()))
                .key(key.to_owned()),
        )
}

pub(super) fn view(app: &App, k: &Kit) -> El {
    let Some(session) = &app.page::<Page>().reader.session else {
        return rune::el();
    };
    let results = Switch::new(session.request.results)
        .key("session-results")
        .label("Tool results")
        .on_toggle(toggle_results)
        .build(k);
    let request = &session.request;
    let (what, name) = match (&request.session, &request.place) {
        (Some(id), _) => ("session ID", id.clone()),
        (None, Place::File { path, .. } | Place::Below(Some(path))) => {
            ("path", path.to_string_lossy().into_owned())
        }
        (None, Place::Below(None)) => Default::default(),
    };
    let name = ui::copyable(k, k.ty.small, "session-copy", what, &name);
    let title = format!("{} session", agent_name(&request.client));
    let head = head(k, "session-back", &title, Some(name), close).child(results);
    // Where the head of the agent's page is.
    let bar = ui::column(head).px(ui::EDGE).pt(ui::EDGE).pb(ui::INSET);
    let body = match &session.state {
        State::Loading(_) if session.records.is_empty() => ui::loading(k),
        State::Failed(reason) if session.records.is_empty() => {
            ui::empty(k, "The session could not be read", reason, None)
        }
        State::Ready if session.records.is_empty() && session.next.is_none() => ui::empty(
            k,
            "Nothing to show",
            "No messages or tool calls found.",
            None,
        ),
        _ => records(session, k),
    };
    col().w_full().h_full().child(bar).child(body)
}

fn records(session: &Session, k: &Kit) -> El {
    let (count, kit) = (session.records.len(), k.clone());
    let rows = col()
        .key("session-rows")
        .role("list")
        .label("Records")
        .w_full()
        .selection_group(true)
        .growth(GrowthSpec::default())
        .virtual_rows(
            // The last row says whether there is more.
            count + 1,
            k.text_size(72.0),
            move |_: &App, index| {
                if index == count {
                    "end".into()
                } else {
                    index.to_string().into()
                }
            },
            move |app: &App, index| {
                let Some(session) = &app.page::<Page>().reader.session else {
                    return row();
                };
                let Some(record) = session.records.get(index) else {
                    return end(session, &kit);
                };
                // A time that the record above has too says nothing new.
                let above = index.checked_sub(1).map(|above| &session.records[above]);
                let above = above.and_then(Record::clock);
                record_row(
                    record,
                    record.clock().filter(|at| above.as_ref() != Some(at)),
                    &kit,
                )
            },
        );
    col()
        .key("session")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .child(rows)
        .scroll_bar(k)
}

fn record_row(record: &Record, at: Option<String>, k: &Kit) -> El {
    let who = match record.kind.as_str() {
        "user_message" => "User".to_owned(),
        "assistant_message" => "Assistant".to_owned(),
        "tool_call" => "Tool call".to_owned(),
        "tool_result" => "Tool result".to_owned(),
        other => inert_line(other).replace('_', " "),
    };
    let is_tool = record.kind.starts_with("tool_");
    let mut line = row()
        .w_full()
        .gap(ui::NEAR)
        .center_y()
        .child(text(who).font(k.ty.small_medium).color(k.c.text_muted));
    if let Some(tool) = &record.tool_name {
        line = line.child(ui::small(k, crate::inert::name(tool)).truncate());
    }
    line = line.child(rune::spacer());
    if let Some(at) = at {
        line = line.child(ui::small(k, at));
    }
    let argument = only_argument(record);
    let mut body = inert(argument.as_deref().unwrap_or(&record.text), MAX_TEXT);
    if record.truncated {
        body.push('…');
    }
    let is_blank = body.trim().is_empty();
    if is_blank {
        body = "No text recorded".into();
    }
    let body = text(body)
        .font(if is_blank {
            k.ty.small
        } else if is_tool {
            k.ty.mono
        } else {
            k.ty.ui
        })
        .color(if is_blank {
            k.c.text_faint
        } else {
            k.c.text_base
        })
        .w_full()
        .wrap_anywhere()
        .selectable(true);
    ui::column(col().gap(ui::TIGHT).child(line).child(body))
        .role("listitem")
        .px(ui::EDGE)
        .py(ui::INSET)
}

/// The string of a call that has one argument, a string: easier to read than the
/// JSON around it, which is kept for everything else.
fn only_argument(record: &Record) -> Option<String> {
    let arguments: HashMap<String, String> = serde_json::from_str(&record.text)
        .ok()
        .filter(|arguments: &HashMap<_, _>| record.kind == "tool_call" && arguments.len() == 1)?;
    // Not if that would leave something out, as of a name that is there twice.
    let is_all = serde_json::to_string(&arguments).ok()? == record.text;
    let argument = arguments.into_values().next()?;
    (is_all && !argument.trim().is_empty()).then_some(argument)
}

impl Record {
    /// The date and time on the user's own clock.
    fn clock(&self) -> Option<String> {
        let at = OffsetDateTime::parse(self.occurred_at.as_deref()?, &Rfc3339);
        at.ok().map(ui::local_time)
    }
}

/// The last row: whether there is more.
fn end(session: &Session, k: &Kit) -> El {
    ui::column(end_line(session, k)).px(ui::EDGE)
}

fn end_line(session: &Session, k: &Kit) -> El {
    let mut line = ui::item(k, ui::TWO_LINES).px(0.0).gap(ui::INSET);
    if let State::Failed(reason) = &session.state {
        return line.child(ui::note(k, reason).grow(1.0).min_w(0.0));
    }
    let loading = matches!(session.state, State::Loading(_));
    line = if session.next.is_some() || loading {
        line.child(
            Button::new(if loading { "Loading…" } else { "Load more" })
                .variant(ButtonVariant::Neutral)
                .disabled(loading)
                .on_press(|app: &mut App, _: &mut Tx| read(app))
                .build(k)
                .key("session-more"),
        )
    } else {
        line.child(ui::note(k, "End of the session"))
    };
    if session.unread > 0 {
        let entries = if session.unread == 1 {
            "1 entry".to_owned()
        } else {
            format!("{} entries", session.unread)
        };
        line = line.child(ui::note(k, format!("{entries} could not be read")));
    }
    line
}

#[cfg(test)]
mod tests;
