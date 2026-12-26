//! A read-only window onto Telltale's local event log.
//!
//! Everything about the log (reading, grouping, search, making text safe) is in `telltale-reader`.
//! This crate only lays it out.

#![forbid(unsafe_code)]

mod findings;
mod session;
mod state;
mod style;

use std::{path::PathBuf, thread, time::Duration};

use rune::{App, AppHandle, AppSpec, Cx, El, Key, KeyEvent, TextEdit, Tx, WindowHandle, col, el, row, text};
use rune_kit::{Kit, TextInput};
use telltale_reader::{LogReader, Progress};

pub use state::State;

/// How often a log that has been read to its end is checked for more.
const FOLLOW: Duration = Duration::from_secs(1);
/// How long to gather batches before showing them, while a long log loads.
const LOADING: Duration = Duration::from_millis(150);

const SEARCH: &str = "search";
const SIZE: (f32, f32) = (1280.0, 780.0);

/// The window, ready to run. `init` builds the state, so tests and pictures can start from a
/// loaded log.
pub fn app(init: impl FnOnce() -> State + 'static) -> App<State> {
    AppSpec {
        min_size: Some((980.0, 560.0)),
        scenes: SCENES,
        poll: Some(poll),
        ..AppSpec::without_init("Telltale viewer", SIZE, view)
    }
    .with_init(init)
    .app_id("telltale-viewer")
    .on_key_capture(shortcuts)
}

/// The window over the log at `reader`, following it from another thread.
pub fn following(reader: LogReader) -> App<State> {
    let path = reader.path().to_path_buf();
    let app = app(move || State::new(&path));
    let handle = app.handle();
    let mut reader = Some(reader);
    app.on_ready(move |_: &WindowHandle| {
        if let Some(reader) = reader.take() {
            follow(reader, handle.clone());
        }
    })
}

fn follow(mut reader: LogReader, handle: AppHandle<State>) {
    let work = move || {
        let mut shown = None;
        loop {
            let started = std::time::Instant::now();
            let mut batches = Vec::new();
            let progress = loop {
                match reader.poll() {
                    Ok((batch, progress)) => {
                        batches.push(batch);
                        if progress != Progress::Reading || started.elapsed() > LOADING {
                            break progress;
                        }
                    }
                    Err(e) => {
                        let message = e.to_string();
                        handle.update(move |s, _| s.fail(&message));
                        return;
                    }
                }
            };
            let news = batches.iter().any(|b| !b.records.is_empty() || !b.notices.is_empty());
            if news || shown != Some(progress) {
                shown = Some(progress);
                handle.update_if(move |s, tx| {
                    tx.instant();
                    s.receive(&batches, progress)
                });
            }
            if progress != Progress::Reading {
                thread::sleep(FOLLOW);
            }
        }
    };
    if let Err(e) = thread::Builder::new().name("log-reader".into()).spawn(work) {
        eprintln!("telltale-viewer: cannot start the log reader: {e}");
    }
}

type Scene = (&'static str, fn(&mut State));

/// States to render without a window: `--snap out.png --scene session LOG`.
const SCENES: &[Scene] = &[
    ("findings", State::load_now),
    ("session", |s| {
        s.load_now();
        s.select_row(s.results.len().saturating_sub(1));
    }),
    ("search", |s| {
        s.load_now();
        s.set_query("severity:high exfil");
        s.select_row(0);
    }),
    ("nothing", |s| {
        s.load_now();
        s.set_query("no such words");
    }),
    ("hostile", |s| {
        s.load_now();
        s.set_query("session:hostile");
        s.select_row(0);
    }),
];

/// Scrolls the session to the event just chosen, once its row can exist.
fn poll(s: &mut State, _: f64, tx: &mut Tx) -> bool {
    if let Some(id) = s.reveal.take() {
        // Near the top, because an opened event can be taller than the pane, with the event before
        // it still in view.
        tx.scroll_key_to(format!("{}/{id}", session::PANE), 88.0);
    }
    false
}

fn shortcuts(s: &mut State, ev: &KeyEvent, tx: &mut Tx) -> bool {
    let find = (ev.mods.cmd && matches!(&ev.key, Key::Command(c) if c.eq_ignore_ascii_case(&'f')))
        || (!tx.text_focused() && matches!(&ev.key, Key::Text(t) if t.as_str() == "/"));
    if find {
        tx.focus(SEARCH, true);
        return true;
    }
    if ev.key == Key::Escape && !s.query.text.is_empty() {
        s.set_query("");
        return true;
    }
    false
}

fn view(s: &State, cx: &mut Cx<State>) -> El {
    let k = Kit::neutral(cx.system_dark());
    col()
        .w_full()
        .h_full()
        .fill(k.c.page)
        .child(header(s, &k))
        .child(style::rule(&k))
        .child(
            row()
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .child(findings::view(s, &k))
                .child(el().w(1.0).h_full().fill(k.c.border_muted))
                .child(session::view(s, &k)),
        )
        .child(style::rule(&k))
        .child(footer(s, &k))
}

fn header(s: &State, k: &Kit) -> El {
    let (shown, all) = (s.results.len(), s.store.findings().len());
    let count = if s.query.text.trim().is_empty() {
        format!("{} in {}", plural(all, "finding"), plural(s.store.session_count(), "session"))
    } else {
        format!("{shown} of {}", plural(all, "finding"))
    };
    row()
        .w_full()
        .h(52.0)
        .px(16.0)
        .gap(16.0)
        .center_y()
        .child(text("Findings").font(k.ty.body_medium).color(k.c.text_strong).role("heading"))
        .child(el().w(480.0).shrink().child(search_box(s, k)))
        .child(el().grow(1.0))
        .child(text(count).font(k.ty.small).color(k.c.text_muted).role("status"))
}

fn search_box(s: &State, k: &Kit) -> El {
    let mut input = TextInput::new(&s.query)
        .label("Search findings")
        .placeholder("Search, or severity:high client:codex rule:exfil")
        .width(None)
        .on_edit(|s: &mut State| &mut s.query)
        .on_change(|s: &mut State, _| s.search())
        .on_action(|s: &mut State, _| s.set_query(""));
    if !s.query.text.is_empty() {
        input = input.clear_button();
    }
    input.build(k).key(SEARCH).w_full()
}

fn footer(s: &State, k: &Kit) -> El {
    let (dot, status) = s.status(k);
    let mut notes = Vec::new();
    if s.store.rejected() > 0 {
        notes.push(format!("{} skipped: not valid Telltale events", plural(s.store.rejected() as usize, "line")));
    }
    if s.store.dropped() > 0 {
        notes.push(format!("{} not kept", plural(s.store.dropped() as usize, "older event")));
    }
    row()
        .w_full()
        .h(30.0)
        .px(16.0)
        .gap(8.0)
        .center_y()
        .child(style::dot(dot))
        .child(text(status).font(k.ty.small).color(k.c.text_muted))
        .child(text(s.path.to_string()).font(k.ty.small).color(k.c.text_faint).truncate_head().shrink())
        .child(el().grow(1.0))
        .child(text(notes.join(" · ")).font(k.ty.small).color(k.c.warning.fg))
}

fn plural(n: usize, one: &str) -> String {
    let digits = n.to_string();
    let mut grouped = String::new();
    for (i, d) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            grouped.push(',');
        }
        grouped.push(d);
    }
    if n == 1 { format!("1 {one}") } else { format!("{grouped} {one}s") }
}

/// Where the log is: the argument, else where `telltale` writes it for this user.
pub fn open(argument: Option<PathBuf>) -> Result<LogReader, String> {
    let path = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    match argument {
        Some(log) => LogReader::open(log),
        None => {
            let mut places = telltale_reader::PathDefaults::default();
            places.home = path("HOME").or_else(|| path("USERPROFILE"));
            places.xdg_state_home = path("XDG_STATE_HOME");
            places.local_app_data = path("LOCALAPPDATA");
            places.app_data = path("APPDATA");
            places.log_path = path("TELLTALE_LOG_PATH");
            LogReader::open_default(&places)
        }
    }
    .map_err(|e| e.to_string())
}

/// An empty search box.
fn no_query() -> TextEdit {
    TextEdit::new("")
}
