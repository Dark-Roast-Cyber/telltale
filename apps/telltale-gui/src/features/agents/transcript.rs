//! Reads one session with `telltale investigate transcript`: a page of
//! bounded, redacted records at a time, never the raw file. The text comes
//! from a session, so it is shown as plain text with hidden characters made
//! visible, and nothing in it can be pressed.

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
    client: String,
    by_id: bool,
    source: String,
    source_select: SelectState,
    path: Option<PathBuf>,
    /// Where to look for a session by its id; `None` is this user's agents.
    root: Option<PathBuf>,
    session: TextEdit,
    results: bool,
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
            results: self.results,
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
    title: String,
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
    page.reader.form = Some(Form {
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
    let title = match (&request.session, &request.place) {
        (Some(session), _) => session.clone(),
        (None, Place::File { path, .. }) => path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned(),
        (None, Place::Below(_)) => String::new(),
    };
    reader.session = Some(Session {
        title: inert_line(&title),
        request,
        records: Vec::new(),
        next: None,
        unread: 0,
        state: State::Ready,
    });
    reader.run += 1;
    tx.focus_when_shown("session-back", tx.by_keys());
    read(app);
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
        "session_record_cursor_changed" => {
            "The session changed while you were reading it. Open it again.".into()
        }
        other => ui::plain(other),
    }
}

fn close(app: &mut App, tx: &mut Tx) {
    let reader = &mut app.page_mut::<Page>().reader;
    if let Some(Session {
        state: State::Loading(cancel),
        ..
    }) = &reader.session
    {
        cancel.cancel();
    }
    reader.session = None;
    reader.run += 1;
    tx.focus_when_shown("agent-read", tx.by_keys());
}

fn choose_file(app: &mut App, _: &mut Tx) {
    let Some(form) = &app.page::<Page>().reader.form else {
        return;
    };
    let chosen = form.path.clone();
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
        |_, directory, tx| {
            let options = FileDialogOptions {
                title: "Choose a session".into(),
                directory,
                ..FileDialogOptions::default()
            };
            tx.open_file(options, |app: &mut App, answer, tx| match answer {
                Ok(Some(path)) => edit(app, |form| form.path = Some(path)),
                Ok(None) => {}
                Err(error) => app.fail(error.to_string(), tx),
            });
        },
    );
}

fn choose_root(_: &mut App, tx: &mut Tx) {
    let options = FileDialogOptions {
        title: "Choose a home folder".into(),
        ..FileDialogOptions::default()
    };
    tx.open_folder(options, |app: &mut App, answer, tx| match answer {
        Ok(Some(path)) => edit(app, |form| form.root = Some(path)),
        Ok(None) => {}
        Err(error) => app.fail(error.to_string(), tx),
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
    let results = Switch::new(form.results)
        .key("read-results")
        .label("Include tool results")
        .hide_label()
        .on_toggle(|app: &mut App| edit(app, |form| form.results = !form.results))
        .build(k);
    body = body.child(
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(
                text("Include tool results")
                    .font(k.ty.ui_medium)
                    .color(k.c.text_base)
                    .grow(1.0),
            )
            .child(results),
    );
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
        .footer(
            row()
                .w_full()
                .justify_end()
                .gap(8.0)
                .child(cancel)
                .child(go),
        )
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
        .on_choose(|app: &mut App, id, _| edit(app, |form| form.source = id.to_owned()))
        .build(k, layer);
    Field::new().label("Folder").control(select).build(k)
}

/// A path with a button to choose another.
fn picked(k: &Kit, label: &str, value: &str, key: &str, choose: fn(&mut App, &mut Tx)) -> El {
    row()
        .w_full()
        .gap(8.0)
        .center_y()
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(label.to_owned())
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base),
                )
                .child(
                    text(inert_line(value))
                        .font(k.ty.small)
                        .color(k.c.text_faint)
                        .truncate_middle(),
                ),
        )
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
    let bar = row().w_full().px(ui::GAP + 4.0).py(12.0).child(head(
        k,
        "session-back",
        &session.title,
        close,
    ));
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
            72.0,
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
                match session.records.get(index) {
                    Some(record) => record_row(record, &kit),
                    None => end(session, &kit),
                }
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

fn record_row(record: &Record, k: &Kit) -> El {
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
        .gap(8.0)
        .center_y()
        .child(text(who).font(k.ty.small_medium).color(k.c.text_muted));
    if let Some(tool) = &record.tool_name {
        line = line.child(
            text(crate::inert::name(tool))
                .font(k.ty.small)
                .color(k.c.text_faint)
                .truncate(),
        );
    }
    line = line.child(rune::spacer());
    if let Some(at) = record.occurred_at.as_deref().and_then(clock) {
        line = line.child(text(at).font(k.ty.small).color(k.c.text_faint));
    }
    let mut body = inert(&record.text, MAX_TEXT);
    if record.truncated {
        body.push('…');
    }
    let is_blank = body.trim().is_empty();
    if is_blank {
        body = "No text recorded".into();
    }
    col()
        .role("listitem")
        .w_full()
        .px(ui::GAP + 4.0)
        .py(10.0)
        .gap(4.0)
        .child(line)
        .child(
            text(body)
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
                .max_w(ui::READABLE)
                .wrap_anywhere()
                .selectable(true),
        )
}

/// The date and time on the user's own clock.
fn clock(at: &str) -> Option<String> {
    OffsetDateTime::parse(at, &Rfc3339).ok().map(ui::local_time)
}

fn end(session: &Session, k: &Kit) -> El {
    let note = |words: String| text(words).font(k.ty.small).color(k.c.text_faint).wrap();
    let mut line = row()
        .w_full()
        .min_h(56.0)
        .px(ui::GAP + 4.0)
        .gap(12.0)
        .center_y();
    if let State::Failed(reason) = &session.state {
        return line.child(note(reason.clone()).grow(1.0).min_w(0.0));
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
        line.child(note("End of the session".into()))
    };
    if session.unread > 0 {
        let entries = if session.unread == 1 {
            "1 entry".to_owned()
        } else {
            format!("{} entries", session.unread)
        };
        line = line.child(note(format!("{entries} could not be read")));
    }
    line
}

#[cfg(test)]
mod tests;
