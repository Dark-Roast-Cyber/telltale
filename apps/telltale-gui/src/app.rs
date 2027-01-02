//! App state and the window around the pages.

use std::cell::Cell;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use rune::prefs::Prefs;
use rune::{
    AppSpec, Chrome, CloseResponse, ColorScheme, Cx, El, KeyEvent, QuitCleanup, QuitResponse, Tx,
    col, row, text,
};
use rune_kit::shell::{self, PaneState, Sidebar, SidebarRow, SplitView, Toolbar};
use rune_kit::{Button, ButtonVariant, Dialog, Kit, Link, LinkVariant, Switch, Toast, ToastRegion};

use crate::cli::{Cancel, Catalog, Cli, Output};
use crate::config;
use crate::environment::Environment;
use crate::events::{self, Batch, Events};
use crate::features::{FEATURES, Feature, Group, Pages, enter_typed, show_refused, tell_refused};
use crate::jobs::{Jobs, Load};
use crate::monitor::{Monitor, MonitorState};
use crate::ui;

const APP_ID: &str = "ai.agentarchaeology.telltale-gui";
const NOTICE_SECONDS: f64 = 6.0;
/// The least and the most, before text scaling.
const SIDEBAR_WIDTHS: [f32; 2] = [180.0, 300.0];
/// How long quitting lets changes to the configuration finish. Each can take
/// over a second, and several can wait; the window is already gone.
const SAVE_WAIT: Duration = Duration::from_secs(10);
/// A `telltale` that ignores being stopped is ended after two more seconds.
const QUIT_WAIT: Duration = Duration::from_secs(14);

/// Stops a build without Rune's feature `native-file-dialog`, which is not one
/// of its defaults: no file dialog would open.
const _: fn() -> rune::FileDialogs = rune::FileDialogs::native;

/// What to say when a file dialog fails with Rune's `error`: nothing when the
/// button was pressed twice and the first dialog is still there.
fn no_dialog(error: &str) -> Option<String> {
    if error.contains("already open") {
        return None;
    }
    // On Linux the dialog belongs to the desktop, which can lack one.
    let hint = if error.contains("no XDG desktop portal") {
        ". Install one, such as xdg-desktop-portal-gtk."
    } else {
        ""
    };
    Some(format!("The file dialog failed: {error}{hint}"))
}

/// What a confirmed question does.
pub type Action = Rc<dyn Fn(&mut App, &mut Tx)>;

/// A question before an action that is hard to undo.
#[derive(Clone)]
pub struct Confirm {
    pub title: String,
    pub body: String,
    /// The button that goes ahead, a verb: "Delete".
    pub action: String,
    pub danger: bool,
    pub run: Action,
}

/// One message, for [`App::end_notice`].
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct NoticeId(u64);

struct Notice {
    id: NoticeId,
    text: String,
    error: bool,
    until: f64,
}

pub struct App {
    pub environment: Environment,
    pub prefs: Prefs,
    /// `None` when no `telltale` executable was found.
    pub cli: Option<Cli>,
    pub catalog: Load<Catalog>,
    pub events: Events,
    pub monitor: Monitor,
    pub scanning: bool,
    /// Why the last scan of this app failed.
    pub scan_problem: Option<String>,
    /// The last scan was started with the keyboard.
    scanned_by_keys: bool,
    /// The monitor starts again once it has stopped.
    restarting: bool,
    /// What has changes that leaving would lose, by name. A page sets and
    /// clears it; see [`App::leave`].
    pub unsaved: Option<String>,
    pages: Pages,
    current: &'static str,
    jobs: Jobs,
    sidebar: PaneState,
    confirm: Option<Confirm>,
    notice: Option<Notice>,
    last_notice: NoticeId,
    following: Option<Cancel>,
    /// Jobs whose result has not been applied, and how many of them change
    /// files. Quitting waits for them.
    working: Cell<usize>,
    saving: Cell<usize>,
    /// Ends every `telltale` command.
    stop: Cancel,
    quitting: Option<QuitCleanup>,
    /// The user wants to quit, and changes are still being saved.
    quit_waits: bool,
    /// Something failed during that wait.
    pub quit_failed: bool,
    /// The user was told that quitting waits, or what it would lose, so asking
    /// again quits. Another change unsets it.
    pub quit_told: bool,
}

impl App {
    pub fn new(environment: Environment, prefs: Prefs, cli: Option<Cli>) -> Self {
        let mut pages = Pages::default();
        for feature in FEATURES {
            (feature.init)(&mut pages);
        }
        let stop = Cancel::default();
        Self {
            environment,
            prefs,
            cli: cli.map(|cli| cli.stopped_by(stop.clone())),
            catalog: Load::default(),
            events: Events::default(),
            monitor: Monitor::default(),
            scanning: false,
            scan_problem: None,
            scanned_by_keys: false,
            restarting: false,
            unsaved: None,
            pages,
            current: FEATURES[0].id,
            jobs: Jobs::new(),
            sidebar: scaled(PaneState::new(208.0), 1.0),
            confirm: None,
            notice: None,
            last_notice: NoticeId::default(),
            following: None,
            working: Cell::default(),
            saving: Cell::default(),
            stop,
            quitting: None,
            quit_waits: false,
            quit_failed: false,
            quit_told: false,
        }
    }

    pub fn page<T: 'static>(&self) -> &T {
        self.pages.get()
    }

    pub fn page_mut<T: 'static>(&mut self) -> &mut T {
        self.pages.get_mut()
    }

    /// Sends results from a thread of its own.
    #[cfg(all(test, unix))]
    pub fn ui(&self) -> crate::jobs::UiSender {
        self.jobs.ui()
    }

    /// Runs `work` off the UI thread, then `done` with its result.
    pub fn spawn<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
        done: impl FnOnce(&mut App, T, &mut Tx) + Send + 'static,
    ) {
        let ui = self.jobs.ui();
        let run = move || {
            let result = work();
            ui.send(move |app, tx| {
                app.working.update(|jobs| jobs - 1);
                done(app, result, tx);
            });
        };
        if rune::task::spawn("telltale job", run).is_ok() {
            self.working.update(|jobs| jobs + 1);
        } else {
            eprintln!("telltale-gui: no thread left for a job");
        }
    }

    /// [`Self::spawn`] for work that changes files: quitting lets it finish.
    pub fn save<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
        done: impl FnOnce(&mut App, T, &mut Tx) + Send + 'static,
    ) {
        self.saving.update(|jobs| jobs + 1);
        let page = self.current;
        self.spawn(work, move |app, result, tx| {
            // First, so that a save it starts is counted before this ends.
            done(app, result, tx);
            // A page opened meanwhile may have read the old configuration.
            if app.current != page {
                app.refresh(tx);
            }
            app.saving.update(|jobs| jobs - 1);
            events::check_config(app);
        });
    }

    pub fn is_saving(&self) -> bool {
        self.saving.get() > 0
    }

    /// Runs a `telltale` command, then `done` with its result. Without an
    /// executable `done` gets an error.
    pub fn run(
        &self,
        args: impl IntoIterator<Item = impl Into<OsString>>,
        done: impl FnOnce(&mut App, Result<Output, String>, &mut Tx) + Send + 'static,
    ) -> Cancel {
        self.run_within(None, args, done)
    }

    /// [`Self::run`] for a command that is stopped after `limit`.
    pub fn run_within(
        &self,
        limit: Option<Duration>,
        args: impl IntoIterator<Item = impl Into<OsString>>,
        done: impl FnOnce(&mut App, Result<Output, String>, &mut Tx) + Send + 'static,
    ) -> Cancel {
        let cancel = Cancel::default();
        let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
        let (cli, stop) = (self.cli.clone(), cancel.clone());
        self.spawn(
            move || match cli {
                None => Err("Telltale is not installed.".to_owned()),
                Some(cli) => cli
                    .finish(cli.command(args), &stop, limit)
                    .map_err(|error| error.to_string()),
            },
            done,
        );
        cancel
    }

    /// Shows a short message for a few seconds.
    pub fn notify(&mut self, message: impl Into<String>, tx: &mut Tx) {
        self.show_notice(message.into(), false, tx);
    }

    /// [`Self::notify`] about work whose result ends the message.
    pub fn progress(&mut self, message: impl Into<String>, tx: &mut Tx) -> NoticeId {
        self.notify(message, tx);
        self.last_notice
    }

    /// Takes that message away. Another one that came after it stays.
    pub fn end_notice(&mut self, id: NoticeId) {
        self.notice.take_if(|notice| notice.id == id);
    }

    /// Shows a failure for a few seconds.
    pub fn fail(&mut self, message: impl Into<String>, tx: &mut Tx) {
        self.quit_failed = true;
        self.show_notice(message.into(), true, tx);
    }

    /// The path chosen in a file dialog. Says so when the dialog failed, and
    /// nothing when the user cancelled it.
    pub fn picked(&mut self, answer: rune::FileDialogResult, tx: &mut Tx) -> Option<PathBuf> {
        answer.unwrap_or_else(|error| {
            if let Some(message) = no_dialog(&error.to_string()) {
                self.fail(message, tx);
            }
            None
        })
    }

    /// Opens a web page.
    pub fn browse(&mut self, url: &str, tx: &mut Tx) {
        if tx.open_url(url).is_err() {
            self.fail("The web page could not be opened.", tx);
        }
    }

    /// Shows a file or a folder where it is.
    pub fn reveal(&mut self, path: &Path, tx: &mut Tx) {
        if tx.reveal_path(path).is_err() {
            self.fail("The folder could not be shown.", tx);
        }
    }

    fn show_notice(&mut self, text: String, error: bool, tx: &mut Tx) {
        let until = tx.clock() + NOTICE_SECONDS;
        // It can quote a file name or another program's message.
        let text = text.replace('\n', " ");
        let text = if error {
            ui::plain(&text)
        } else {
            events::inert_line(&text)
        };
        self.last_notice.0 += 1;
        self.notice = Some(Notice {
            id: self.last_notice,
            text,
            error,
            until,
        });
        tx.wake_at(until);
    }

    pub fn ask(&mut self, confirm: Confirm) {
        self.confirm = Some(confirm);
    }

    /// Does `then`, which drops unsaved changes; asks first when there are
    /// some.
    pub fn leave(&mut self, tx: &mut Tx, then: impl Fn(&mut App, &mut Tx) + 'static) {
        let refused = enter_typed(self);
        let Some(name) = &self.unsaved else {
            then(self, tx);
            for key in refused {
                tell_refused(self, &key, tx);
            }
            return;
        };
        self.ask(Confirm {
            title: "Discard changes?".into(),
            body: format!("{name} has changes that are not saved."),
            action: "Discard".into(),
            danger: true,
            run: Rc::new(move |app, tx| {
                app.unsaved = None;
                then(app, tx);
            }),
        });
    }

    /// Whether the page is offered: the installed `telltale` has what it
    /// needs. Until that is known every page is.
    pub fn available(&self, feature: &Feature) -> bool {
        self.catalog
            .value
            .as_ref()
            .is_none_or(|catalog| feature.requires.iter().all(|command| catalog.has(command)))
    }

    fn feature(&self) -> &'static Feature {
        FEATURES
            .iter()
            .find(|feature| feature.id == self.current)
            .unwrap_or(&FEATURES[0])
    }

    /// Opens the page `id`; an unknown or unavailable one is ignored.
    pub fn open(&mut self, id: &str, tx: &mut Tx) {
        let found = FEATURES
            .iter()
            .find(|feature| feature.id == id && self.available(feature));
        match found {
            Some(feature) if feature.id != self.current => self.leave(tx, |app, tx| {
                app.current = feature.id;
                (feature.open)(app, tx);
            }),
            Some(_) => self.refresh(tx),
            None => {}
        }
    }

    /// Loads the current page again.
    pub fn refresh(&mut self, tx: &mut Tx) {
        (self.feature().open)(self, tx);
    }

    /// Finds `telltale` again and reloads everything that came from it.
    pub fn reconnect(&mut self, tx: &mut Tx) {
        let chosen: Option<String> = self.prefs.get("telltale_path");
        self.cli = Cli::locate(chosen.map(PathBuf::from).as_deref())
            .map(|cli| cli.stopped_by(self.stop.clone()));
        self.load_catalog();
        self.refresh(tx);
    }

    fn load_catalog(&mut self) {
        events::check_config(self);
        let ticket = self.catalog.begin();
        self.run(["commands"], move |app, output, tx| {
            let result = output.and_then(Output::json);
            app.catalog.finish(ticket, result);
            // After the catalog, which says how watch can be started.
            if app.prefs.get("monitor") == Some(true) {
                app.start_monitor();
            }
            let feature = app.feature();
            if !app.available(feature) {
                app.open(FEATURES[0].id, tx);
            }
        });
    }

    /// Starts background reads. Called once, when the window opens.
    fn start(&mut self) {
        let cancel = Cancel::default();
        events::follow(
            self.environment.log_path.clone(),
            self.jobs.ui(),
            cancel.clone(),
        );
        self.following = Some(cancel);
        self.spawn(|| config::sweep(&std::env::temp_dir()), |_, (), _| {});
        self.load_catalog();
        self.jobs.ui().send(|app, tx| app.refresh(tx));
    }

    pub fn receive(&mut self, batch: Batch, tx: &mut Tx) {
        if batch.blocked && !self.events.blocked && self.events.ready {
            self.fail(events::BLOCKED, tx);
        }
        // The first results take the place of an empty page and its button. Its
        // focus would go to the next control, the switch for live monitoring.
        if tx.focused() == Some("scan-now") {
            let next = match self.current {
                "findings" => "findings-rows",
                _ => "scan-now",
            };
            tx.focus_when_shown(next, self.scanned_by_keys);
        }
        let fresh = self.events.apply(batch);
        let worst = fresh
            .iter()
            .filter(|finding| finding.is_urgent())
            .max_by_key(|finding| finding.severity)
            .map(Arc::clone);
        if let Some(finding) = worst {
            let title = finding.title(self.events.rules());
            self.notify(format!("{}: {title}", finding.severity.label()), tx);
        }
    }

    pub fn start_monitor(&mut self) {
        // An answer that arrives while quitting must not start a new child.
        if self.quitting.is_some() {
            return;
        }
        // The catalog says how to start watch; its answer starts monitoring.
        if self.catalog.value.is_none() && self.catalog.is_loading() {
            return;
        }
        if let Some(cli) = self.cli.clone() {
            // It scans first, which takes the place of the scan that failed.
            self.scan_problem = None;
            let linked = self
                .catalog
                .value
                .as_ref()
                .is_some_and(|catalog| catalog.accepts(&["watch"], "exit-on-stdin-close"));
            self.monitor.start(cli, linked, self.jobs.ui());
        }
    }

    pub fn toggle_monitor(&mut self) {
        let on = !self.monitor.is_on();
        let _ = self.prefs.set("monitor", &on);
        if on {
            self.start_monitor();
        } else {
            self.monitor.stop();
        }
    }

    /// Restarts a running monitor, which reads its configuration when it
    /// starts. Does nothing when it is off.
    pub fn restart_monitor(&mut self) {
        if self.monitor.is_on() {
            self.monitor.stop();
            self.restarting = true;
        }
    }

    /// Runs one scan now.
    pub fn scan(&mut self, tx: &mut Tx) {
        if self.scanning {
            return;
        }
        self.scanning = true;
        self.scanned_by_keys = tx.by_keys();
        self.run(
            ["scan", "--once", "--summary", "counts"],
            |app, output, tx| {
                app.scanning = false;
                // After a first scan that failed, the button is in another place.
                if tx.focused() == Some("scan-now") {
                    tx.focus_when_shown("scan-now", app.scanned_by_keys);
                }
                let summary = output.and_then(Output::text);
                if let Ok(summary) = &summary {
                    app.events.scanned(summary);
                }
                app.scan_problem = summary.err();
                // The configuration can be what failed, or be mended.
                events::load_rules(app);
                if app.scan_problem.is_some() || app.events.refused().is_some() {
                    events::check_config(app);
                }
                match app.scan_problem.clone() {
                    _ if app.shows_overview() => {}
                    None if app.events.undelivered.is_some() => {
                        let message =
                            "Scan finished. Some events may not have reached every output.";
                        app.fail(message, tx);
                    }
                    None => app.notify("Scan finished.", tx),
                    Some(error) => app.fail(error, tx),
                }
            },
        );
    }

    pub fn is_open(&self, feature: &Feature) -> bool {
        self.current == feature.id
    }

    /// Whether the page is open that says itself how scans and live monitoring
    /// do.
    pub fn shows_overview(&self) -> bool {
        self.is_open(FEATURES[0])
    }
}

impl Drop for App {
    fn drop(&mut self) {
        if let Some(following) = &self.following {
            following.cancel();
        }
    }
}

fn poll(app: &mut App, clock: f64, tx: &mut Tx) -> bool {
    let mut changed = false;
    while let Some(apply) = app.jobs.next() {
        apply(app, tx);
        changed = true;
    }
    let stopped = matches!(
        app.monitor.state,
        MonitorState::Off | MonitorState::Failed(_)
    );
    if app.restarting && stopped {
        app.restarting = false;
        app.start_monitor();
        changed = true;
    }
    if app
        .notice
        .as_ref()
        .is_some_and(|notice| notice.until <= clock)
    {
        app.notice = None;
        changed = true;
    }
    // What a dialog asks may be another change.
    if app.quit_waits && app.saving.get() == 0 && app.confirm.is_none() {
        (app.quit_waits, app.quit_told) = (false, false);
        if show_refused(app, tx) || app.quit_failed {
            app.quit_told = true;
        } else {
            // There may be a draft by now, or a value that is being typed.
            quit(app, tx);
        }
        changed = true;
    }
    if app.quitting.is_some() && app.saving.get() == 0 {
        app.stop.cancel();
    }
    if stopped
        && app.working.get() == 0
        && let Some(quitting) = app.quitting.take()
    {
        quitting.finish();
    }
    changed
}

/// Closing the window quits. Without a window nothing would call [`poll`],
/// which ends the wait for running work.
fn on_close_request(app: &mut App, tx: &mut Tx) -> CloseResponse {
    quit(app, tx);
    CloseResponse::Defer
}

/// Quits unless something would be lost: `Tx::quit` itself does not ask.
fn quit(app: &mut App, tx: &mut Tx) {
    if on_quit_request(app, tx) == QuitResponse::Quit {
        tx.quit();
    }
}

/// A change that is being saved can still be refused, and only a window can say
/// so. Asked a second time, the app quits; [`on_quit`] lets saves finish.
fn on_quit_request(app: &mut App, tx: &mut Tx) -> QuitResponse {
    enter_typed(app);
    if app.unsaved.is_some() {
        // The answer decides, and may be no.
        app.quit_waits = false;
        app.leave(tx, quit);
        return QuitResponse::Defer;
    }
    if app.quit_told {
        return QuitResponse::Quit;
    }
    if app.saving.get() > 0 {
        (app.quit_waits, app.quit_failed, app.quit_told) = (true, false, true);
        app.notify("Saving your changes, then quitting.", tx);
        return QuitResponse::Defer;
    }
    if show_refused(app, tx) {
        app.quit_told = true;
        return QuitResponse::Defer;
    }
    QuitResponse::Quit
}

/// Stops every child; [`poll`] ends the quit once they have ended and the
/// changes under way are saved.
fn on_quit(app: &mut App, cleanup: QuitCleanup, _: &mut Tx) {
    (app.restarting, app.quit_waits) = (false, false);
    let watching = app.monitor.is_on() || app.monitor.state == MonitorState::Stopping;
    app.monitor.stop();
    if app.working.get() == 0 && !watching {
        return;
    }
    app.quitting = Some(cleanup);
    let stop = app.stop.clone();
    std::thread::spawn(move || {
        std::thread::sleep(SAVE_WAIT);
        stop.cancel();
    });
}

fn on_key(app: &mut App, event: &KeyEvent, tx: &mut Tx) -> bool {
    if shell::is_sidebar_toggle(event) {
        app.sidebar.toggle();
        return true;
    }
    if event.is_command('r') {
        app.refresh(tx);
        return true;
    }
    // Command and a digit open the page at that place in the sidebar.
    let shown: Vec<_> = shown(app).map(|feature| feature.id).collect();
    for (digit, id) in ('1'..='9').zip(shown) {
        if event.is_command(digit) {
            app.open(id, tx);
            return true;
        }
    }
    false
}

fn shown(app: &App) -> impl Iterator<Item = &'static Feature> {
    FEATURES
        .iter()
        .copied()
        .filter(|feature| app.available(feature))
}

fn sidebar(app: &App, k: &Kit) -> El {
    let mut sidebar = Sidebar::new().label("Pages").row_gap(ui::HAIR);
    for group in [Group::Monitor, Group::Manage] {
        if group == Group::Manage {
            sidebar = sidebar.child(col().h(ui::INSET));
        }
        for feature in shown(app).filter(|feature| feature.group == group) {
            let mut row = SidebarRow::new(feature.title)
                .icon(feature.icon)
                .height(k.text_size(ui::NAVIGATION))
                .selected(app.current == feature.id)
                .on_select(|app: &mut App, tx| app.open(feature.id, tx));
            if let Some(count) = feature.badge.and_then(|badge| badge(app)) {
                row = row.detail(count);
            }
            sidebar = sidebar.child(ui::focus_mark(k, row.build(k)).key(feature.id));
        }
    }
    sidebar.footer(monitor_switch(app, k)).build(k)
}

fn monitor_switch(app: &App, k: &Kit) -> El {
    let status = match &app.monitor.state {
        _ if app.restarting => "Restarting…",
        MonitorState::Off => "Off",
        MonitorState::Starting => "Starting…",
        MonitorState::Watching => "Watching sessions",
        MonitorState::Stopping => "Stopping…",
        MonitorState::Failed(_) => "Stopped with an error",
    };
    let mut switch = Switch::new(app.monitor.is_on() || app.restarting)
        .key("monitor-switch")
        .label("Live monitoring")
        .hide_label();
    if app.cli.is_some() && app.monitor.state != MonitorState::Stopping {
        switch = switch.on_toggle(App::toggle_monitor);
    }
    // Nothing would happen: the page says what is missing.
    let switch = switch.disabled(app.cli.is_none());
    let mut switch = switch.build(k);
    let status = match &app.monitor.state {
        MonitorState::Failed(reason) if !app.restarting => {
            // Said, not shown: Overview has the reason and what to do.
            switch = switch.description(ui::plain(reason));
            Link::new(status)
                .font(k.ty.small)
                .variant(LinkVariant::Danger)
                .truncate()
                .on_press(|app: &mut App, tx: &mut Tx| app.open(FEATURES[0].id, tx))
                .build(k)
                .key("monitor-problem")
        }
        _ => ui::small(k, status).truncate(),
    };
    let caption = ui::caption(k, "Live monitoring", "").child(status);
    row()
        .key("monitor")
        .w_full()
        .padding(ui::NEAR)
        .gap(ui::NEAR)
        .center_y()
        .child(caption)
        .child(switch)
}

/// The sidebar as it is drawn and dragged: larger text needs a wider one.
fn scaled(sidebar: PaneState, scale: f32) -> PaneState {
    let [least, most] = SIDEBAR_WIDTHS.map(|width| width * scale);
    sidebar.range(least, most).with_width(sidebar.width())
}

/// Shown on every page when there is no `telltale` to run.
fn not_installed(k: &Kit) -> El {
    let choose = ui::primary("Choose telltale…")
        .on_press(|app: &mut App, tx: &mut Tx| app.choose_program(tx))
        .build(k)
        .key("choose-program");
    ui::empty(
        k,
        "Telltale is not installed",
        "This app runs the telltale command. Install it, or choose where it is.",
        Some(choose),
    )
}

impl App {
    /// Asks for the `telltale` executable and uses it from now on.
    pub fn choose_program(&mut self, tx: &mut Tx) {
        tx.open_file(
            rune::FileDialogOptions::default(),
            |app: &mut App, answer, tx| {
                let Some(path) = app.picked(answer, tx) else {
                    return;
                };
                if Cli::locate(Some(&path)).is_none() {
                    app.fail("That file is not a program.", tx);
                    return;
                }
                let _ = app
                    .prefs
                    .set("telltale_path", &path.to_string_lossy().into_owned());
                app.reconnect(tx);
            },
        );
    }
}

fn view(app: &App, cx: &mut Cx<App>) -> El {
    // Enter presses what has the focus, as Space does.
    cx.press_on_return();
    let dark = match saved_scheme(&app.prefs) {
        ColorScheme::Light => false,
        ColorScheme::Dark => true,
        _ => cx.system_dark(),
    };
    let k = &ui::kit(dark).with_text_scale(cx.system_text_scale());
    let mut layer = Vec::new();
    let feature = app.feature();
    let mut toolbar = Toolbar::new().label(feature.title).leading(
        text(feature.title)
            .role("heading")
            .font(k.ty.body_medium)
            .color(k.c.text_base),
    );
    let body = if app.cli.is_none() {
        not_installed(k)
    } else {
        if let Some(actions) = feature.actions {
            toolbar = toolbar.trailing(actions(app, k, &mut layer));
        }
        (feature.view)(app, k, &mut layer)
    };
    let main = col()
        .key(format!("page-{}", feature.id))
        .w_full()
        .h_full()
        .child(body);
    if let Some(confirm) = &app.confirm {
        confirm_dialog(confirm, k, &mut layer);
    }
    if let Some(notice) = &app.notice {
        let icon = if notice.error {
            &rune_kit::glyphs::WARNING
        } else {
            &rune_kit::glyphs::INFO
        };
        let toast = Toast::new("notice", notice.text.clone())
            .wrap_title(true)
            .icon(k, icon)
            .on_close(|app: &mut App| app.notice = None)
            .build(k);
        layer.push(ToastRegion::new().toast(toast).build(k));
    }
    let scale = k.text_size(1.0);
    let pane = scaled(app.sidebar, scale);
    let content = sidebar(app, k);
    let shell = SplitView::new(main)
        .sidebar(
            &pane,
            move |app: &mut App| {
                app.sidebar = scaled(app.sidebar, scale);
                &mut app.sidebar
            },
            content,
        )
        .toolbar(toolbar)
        .titlebar_inset(cx.titlebar_inset())
        .main_min_width(420.0)
        .flat_main(true)
        .reduced_motion(cx.is_reduced_motion())
        .build(k);
    rune_kit::root(shell, layer)
}

fn confirm_dialog(confirm: &Confirm, k: &Kit, layer: &mut Vec<El>) {
    let run = Rc::clone(&confirm.run);
    let action = confirm.action.clone();
    let go = if confirm.danger {
        Button::new(action).variant(ButtonVariant::Danger)
    } else {
        ui::primary(action)
    };
    let go = go
        .on_press(move |app: &mut App, tx: &mut Tx| {
            app.confirm = None;
            run(app, tx);
        })
        .build(k)
        .key("confirm-go");
    let cancel = Button::new("Cancel")
        .variant(ButtonVariant::Ghost)
        .on_press(|app: &mut App| app.confirm = None)
        .build(k)
        .key("confirm-cancel");
    Dialog::alert("confirm", events::inert_line(&confirm.title))
        .open(true)
        .width(400.0)
        .fit()
        .body_padded(true)
        .child(
            text(events::inert(&confirm.body, 1000))
                .font(k.ty.ui)
                .color(k.c.text_muted)
                .wrap(),
        )
        .footer(ui::footer([cancel, go]))
        .on_close(|app: &mut App| app.confirm = None)
        .build(&ui::dialog_kit(k), layer);
}

fn spec() -> AppSpec<App> {
    fn unused() -> App {
        unreachable!("the app is built by `with_init`")
    }
    AppSpec {
        min_size: Some((720.0, 480.0)),
        poll: Some(poll),
        on_key: Some(on_key),
        setup: Some(|app, waker| {
            app.jobs.set_waker(waker);
            app.start();
        }),
        ..AppSpec::new("Telltale", (1080.0, 720.0), unused, view)
    }
}

pub fn run() {
    // Without it the window keeps the platform's default icon.
    let _ = rune::set_app_icon(include_bytes!("../assets/icon-256.png"));
    let page = std::env::var("TELLTALE_GUI_PAGE").ok();
    let scheme = saved_scheme(&Prefs::open(APP_ID));
    spec()
        .with_init(move || {
            let prefs = Prefs::open(APP_ID);
            let chosen: Option<String> = prefs.get("telltale_path");
            let cli = Cli::locate(chosen.map(PathBuf::from).as_deref());
            let mut app = App::new(Environment::from_process(), prefs, cli);
            // Opens on a page: for screenshots and links from other tools.
            if let Some(feature) = FEATURES
                .iter()
                .find(|feature| Some(feature.id) == page.as_deref())
            {
                app.current = feature.id;
            }
            app
        })
        .app_id(APP_ID)
        // A page that comes back just as it starts to fade out is scaled for a
        // moment, and Rune stops a debug build that did not announce scaling.
        .prewarm_effects(rune::PrewarmEffects::AFFINE)
        .color_scheme(scheme)
        .chrome(Chrome {
            full_size_content: true,
            traffic_lights: Some((16.0, 18.0)),
            drag_regions: true,
        })
        .on_close_request(on_close_request)
        .on_quit_request(on_quit_request)
        .on_quit_cleanup(QUIT_WAIT, on_quit)
        .run();
}

/// The light or dark choice that [`apply_scheme`] saved.
pub fn saved_scheme(prefs: &Prefs) -> ColorScheme {
    match prefs.get::<String>("appearance").as_deref() {
        Some("light") => ColorScheme::Light,
        Some("dark") => ColorScheme::Dark,
        _ => ColorScheme::System,
    }
}

/// Saves a light or dark choice and applies it.
pub fn apply_scheme(app: &mut App, scheme: ColorScheme, tx: &mut Tx) {
    let name = match scheme {
        ColorScheme::Light => "light",
        ColorScheme::Dark => "dark",
        _ => "system",
    };
    let _ = app.prefs.set("appearance", name);
    tx.set_color_scheme(scheme);
}

/// A window-less app for tests.
#[cfg(test)]
pub mod testing {
    use rune::Env;

    use super::*;
    use crate::look;

    /// Stands in for a telltale that accepts everything. macOS has it only here.
    #[cfg(unix)]
    pub const ACCEPTS: &str = "/usr/bin/true";

    /// Makes an executable shell script. Another process writes it: a file
    /// this one has open for writing is "busy" to a test that forks meanwhile.
    #[cfg(unix)]
    pub fn script(path: &std::path::Path, contents: &str) {
        let written = std::process::Command::new("/bin/sh")
            .args(["-c", "printf %s \"$2\" > \"$1\" && chmod 700 \"$1\"", "sh"])
            .arg(path)
            .arg(contents)
            .status();
        assert!(written.unwrap().success());
    }

    /// An app over `root` as the user's home, running `program`.
    pub fn app(root: &std::path::Path, program: Option<&str>) -> App {
        let environment = Environment {
            log_path: root.join("events.jsonl"),
            system_config: None,
            user_config: root.join("config/telltale"),
        };
        App::new(environment, Prefs::memory(), program.map(Cli::new))
    }

    pub fn runtime(app: App) -> rune::Runtime<App> {
        let mut runtime = rune::Runtime::new(app, view, (1080.0, 720.0), Env::new(true, 1.0));
        runtime.frame(0.0);
        runtime
    }

    /// Applies finished jobs until `done`, or fails after ten seconds.
    pub fn settle(runtime: &mut rune::Runtime<App>, done: impl Fn(&App) -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !done(&runtime.state) {
            assert!(std::time::Instant::now() < deadline, "the job never ended");
            std::thread::sleep(Duration::from_millis(10));
            runtime.update(|app, tx| {
                poll(app, 0.0, tx);
            });
        }
        runtime.frame(0.1);
    }

    /// The key of what has the focus.
    #[cfg(unix)]
    pub fn focused(runtime: &rune::Runtime<App>) -> Option<String> {
        let elements = runtime.elements();
        elements.iter().find(|at| at.focused)?.key.clone()
    }

    /// Every text of the window, in its order.
    pub fn says(runtime: &rune::Runtime<App>) -> String {
        let elements = runtime.elements();
        let texts = elements.iter().filter(|at| !at.exiting);
        let texts: Vec<_> = texts.filter_map(|at| at.text.clone()).collect();
        texts.join(" | ")
    }

    /// Asks to quit, and whether the app does.
    #[cfg(unix)]
    pub fn quits(runtime: &mut rune::Runtime<App>) -> bool {
        runtime.update(quit);
        runtime.frame(0.1);
        has_quit(runtime)
    }

    /// Whether the app has quit since the last call.
    pub fn has_quit(runtime: &mut rune::Runtime<App>) -> bool {
        runtime.take_shell_request() == Some(rune::Shell::Quit)
    }

    /// [`settle`] until no job is left.
    pub fn settle_all(runtime: &mut rune::Runtime<App>) {
        settle(runtime, |app| app.working.get() == 0);
    }

    /// Rune draws no ring in lists, and its element tree does not have one, so
    /// this looks at what is painted.
    fn shows_focus(runtime: &rune::Runtime<App>) -> bool {
        let ring = crate::ui::kit(true).c.border_focus;
        let ring = [ring.r, ring.g, ring.b].map(rune::theme::srgb_encode);
        let is_ring = |drawn: [f32; 4]| drawn.iter().zip(ring).all(|(a, b)| (a - b).abs() < 1e-3);
        let mut drawn = runtime.instances().iter();
        drawn.any(|instance| is_ring(instance.border))
    }

    #[test]
    fn the_keyboard_focus_is_seen_in_every_list() {
        use crate::events::testing::{batch, detection, id};
        let root = tempfile::tempdir().unwrap();
        // Joined as the app does, whose rows are named by their path.
        let folder = root.path().join("config/telltale").join("settings.d");
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("10-mine.yaml");
        std::fs::write(&file, "{}\n").unwrap();
        let mut runtime = runtime(app(root.path(), Some("/no/such/telltale")));
        runtime.update(|app, tx| {
            let hour = time::Duration::hours(1);
            let found = ["one", "two"].map(|name| detection(name, "high", hour, |_| {}));
            app.receive(batch(found.into()), tx);
        });
        let file = format!("file-{}", file.display());
        for (page, row) in [
            ("findings", id("one")),
            ("files", file),
            ("overview", "findings".to_owned()),
        ] {
            runtime.update(|app, tx| match page {
                "files" => crate::features::show_files(app, None, tx),
                _ => app.open(page, tx),
            });
            settle_all(&mut runtime);
            runtime.frame(1.0);
            assert!(!shows_focus(&runtime), "{page} without focus");
            runtime.update(|_, tx| tx.focus(row.as_str(), true));
            runtime.frame(2.0);
            runtime.frame(3.0);
            assert!(shows_focus(&runtime), "{row} on {page}");
            runtime.update(|_, tx| tx.blur());
            runtime.frame(4.0);
        }
    }

    /// The color around the message that the configuration does not load.
    #[cfg(unix)]
    #[test]
    fn a_broken_configuration_looks_the_same_on_every_page() {
        let root = tempfile::tempdir().unwrap();
        let program = root.path().join("telltale");
        let invalid = r#"{"configuration":{"valid":false},"harnesses":[],"evaluator":"config_invalid","telemetry":{}}"#;
        let answers = format!(
            "#!/bin/sh\n\
             [ \"$*\" = 'hooks status --json' ] && {{ echo '{invalid}'; exit; }}\n\
             echo 'invalid risk thresholds: low=90' >&2; exit 1\n"
        );
        script(&program, &answers);
        let mut runtime = runtime(app(root.path(), program.to_str()));
        let danger = crate::ui::kit(true).c.danger;
        for page in ["rules", "settings", "hooks", "files"] {
            runtime.update(|app, tx| match page {
                "files" => crate::features::show_files(app, None, tx),
                _ => app.open(page, tx),
            });
            settle_all(&mut runtime);
            for step in 1..=10 {
                runtime.frame(1.0 + f64::from(step) * 0.2);
            }
            let elements = runtime.elements();
            let shown = |words: &str| {
                let mut titles = elements.iter();
                titles.find(|at| at.text.as_deref() == Some(words) && !at.exiting)
            };
            let title = shown(crate::ui::CONFIG_PROBLEM).unwrap_or_else(|| panic!("on {page}"));
            assert!(shown("Invalid risk thresholds: low=90").is_some(), "{page}");
            let around = std::iter::successors(title.parent, |&at| elements[at].parent);
            let edge = around.map(|at| elements[at].border_color).find_map(|it| it);
            assert_eq!(edge, Some(danger.border), "{page}");
            look::check(&mut runtime, "config-problem");
        }
    }

    #[test]
    fn large_text_fits_the_sidebar() {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = runtime(app(root.path(), None));
        runtime.set_system_text_scale(1.5);
        runtime.update(|app, _| app.monitor.state = MonitorState::Failed("x".into()));
        runtime.frame(1.0);
        let elements = runtime.elements();
        for words in ["Live monitoring", "Stopped with an error"] {
            let find = |element: &&rune::ElementInfo| element.text.as_deref() == Some(words);
            let element = elements.iter().find(find).unwrap();
            let [_, _, width, height] = element.rect;
            assert!(!element.text_cut && width > 0.0 && height < 40.0);
        }
    }

    #[test]
    fn the_sidebar_can_be_dragged_over_its_whole_range() {
        for scale in [1.0, 1.5] {
            let root = tempfile::tempdir().unwrap();
            let mut runtime = runtime(app(root.path(), None));
            runtime.set_system_text_scale(scale);
            runtime.frame(1.0);
            let width = |runtime: &rune::Runtime<App>| {
                let elements = runtime.elements();
                let key =
                    |element: &&rune::ElementInfo| element.key.as_deref() == Some("sidebar-pane");
                elements.iter().find(key).unwrap().rect[2]
            };
            let [least, most] = SIDEBAR_WIDTHS.map(|width| width * scale);
            let start = width(&runtime);
            let (x, y) = runtime.find("sidebar-grip").unwrap();
            runtime.pointer_move(x, y);
            runtime.pointer_down(x, y);
            for wanted in [least, least + 20.0, most] {
                runtime.pointer_move(x + wanted - start, y);
                runtime.settle_all();
                runtime.frame(1.0);
                assert_eq!(width(&runtime), wanted, "from {start} at {scale}");
            }
            runtime.pointer_up(x + most - start, y);
        }
    }

    #[test]
    fn why_monitoring_stopped_is_said_and_leads_to_the_overview() {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = runtime(app(root.path(), Some("/no/such/telltale")));
        let reason = "Telltale did not start: x";
        runtime.update(|app, _| {
            app.current = "rules";
            app.events.ready = true;
            app.monitor.state = MonitorState::Failed(reason.into());
        });
        runtime.frame(1.0);
        let elements = runtime.elements();
        let mut keys = elements.iter();
        let switch = keys.find(|at| at.key.as_deref() == Some("monitor-switch"));
        let told = switch.unwrap().description.as_deref();
        assert_eq!(told, Some("Telltale did not start: x"));
        runtime.focus_by_role("link", "Stopped with an error");
        runtime.key(rune::Key::Enter.into());
        runtime.frame(2.0);
        assert_eq!(runtime.state.current, "overview");
        settle_all(&mut runtime);
        look::check(&mut runtime, "problem");
        runtime.click("overview-again");
        let again = !matches!(runtime.state.monitor.state, MonitorState::Failed(_));
        assert!(again);
    }

    #[test]
    fn every_page_draws_before_anything_has_loaded() {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = runtime(app(root.path(), Some("/no/such/telltale")));
        for feature in FEATURES {
            runtime.update(|app, _| app.current = feature.id);
            runtime.frame(0.1);
            look::check(&mut runtime, &format!("page-{}", feature.id));
        }
        runtime.update(|app, tx| {
            app.unsaved = Some("a.yaml".into());
            app.open("rules", tx);
            app.fail("It broke.", tx);
        });
        look::check(&mut runtime, "confirm-go");
        runtime.update(|app, _| (app.cli, app.confirm) = (None, None));
        look::check(&mut runtime, "choose-program");
    }

    #[test]
    fn a_file_dialog_that_fails_says_why_and_a_cancelled_or_second_one_does_not() {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = runtime(app(root.path(), None));
        runtime.click("choose-program");
        runtime.resolve_file_dialog(None).unwrap();
        assert!(runtime.state.notice.is_none());

        runtime.click("choose-program");
        runtime.refuse_file_dialog("a file dialog is already open");
        assert!(runtime.state.notice.is_none());

        runtime.click("choose-program");
        runtime.refuse_file_dialog("no XDG desktop portal FileChooser is available");
        look::check(&mut runtime, "notice");
        let elements = runtime.elements();
        let mut texts = elements.iter().filter_map(|e| e.text.as_deref());
        assert!(texts.any(|text| text.ends_with("Install one, such as xdg-desktop-portal-gtk.")));
        assert_eq!(
            no_dialog("file dialog portal timed out").unwrap(),
            "The file dialog failed: file dialog portal timed out"
        );
    }

    /// Every file below `folder` with its contents.
    fn files(folder: &std::path::Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
        let mut found = std::collections::BTreeMap::new();
        for entry in std::fs::read_dir(folder).unwrap().flatten() {
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                found.extend(files(&path));
            } else if let Ok(contents) = std::fs::read(&path) {
                found.insert(path, contents);
            }
        }
        found
    }

    /// Run by `scripts/gui-contract`, in a throwaway home.
    #[test]
    #[ignore = "scans the current user's sessions with a real telltale"]
    fn looking_at_every_page_changes_none_of_telltales_files() {
        let program = PathBuf::from(std::env::var_os("TELLTALE_BIN").unwrap());
        let cli = Cli::new(&program);
        let scan = cli.run(["scan", "--once"]).unwrap();
        assert_eq!(scan.code, Some(0), "{}", scan.stderr);
        let environment = Environment::from_process();
        let log = environment.log_path.clone();
        let home = PathBuf::from(std::env::var_os("HOME").unwrap());
        let before = files(&home);
        assert!(before.contains_key(&log) && before.len() > 1);
        let mut runtime = runtime(App::new(environment, Prefs::memory(), Some(cli)));
        runtime.update(|app, _| app.start());
        settle(&mut runtime, |app| app.events.is_shown_whole());
        assert!(runtime.state.events.findings().len() > 0);
        for feature in FEATURES {
            runtime.update(|app, tx| app.open(feature.id, tx));
            settle(&mut runtime, |app| app.working.get() == 0);
            runtime.frame(0.5);
        }
        assert!(files(&home) == before, "a page changed a file");
        runtime.state.following.take().unwrap().cancel();
    }

    #[test]
    fn a_page_is_hidden_when_telltale_lacks_its_commands() {
        let root = tempfile::tempdir().unwrap();
        let mut app = app(root.path(), None);
        let feature = Feature {
            requires: &[&["not", "there"]],
            ..copy(FEATURES[0])
        };
        assert!(app.available(&feature));
        let ticket = app.catalog.begin();
        app.catalog.finish(ticket, Ok(Catalog::default()));
        assert!(!app.available(&feature));
    }

    #[cfg(unix)]
    #[test]
    fn quitting_stops_every_running_command_but_not_a_save() {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = runtime(app(root.path(), Some("/bin/sleep")));
        runtime.update(|app, _| {
            app.run(["30"], |_, _, _| {});
            let cli = app.cli.clone().unwrap();
            let sleep = move |time| cli.run([time]).unwrap().code;
            let read = sleep.clone();
            app.spawn(move || read("31"), |_, _, _| {});
            app.save(
                move || sleep("0.3"),
                |_, code, _| assert_eq!(code, Some(0), "the save was cut short"),
            );
            on_quit(app, QuitCleanup { inner: None }, &mut Tx::default());
        });
        settle(&mut runtime, |app| app.working.get() == 0);
    }

    #[test]
    fn monitoring_does_not_start_while_quitting() {
        let root = tempfile::tempdir().unwrap();
        let mut app = app(root.path(), Some("/no/such/telltale"));
        app.quitting = Some(QuitCleanup { inner: None });
        app.start_monitor();
        assert_eq!(app.monitor.state, MonitorState::Off);
    }

    #[cfg(unix)]
    #[test]
    fn restarting_the_monitor_stops_it_and_starts_it_again() {
        let root = tempfile::tempdir().unwrap();
        let program = root.path().join("telltale");
        let text = "#!/bin/sh\necho start >> \"$(dirname \"$0\")/starts\"\n\
             echo 'telltale watch: ready, idle' >&2\nexec sleep 60\n";
        script(&program, text);
        let mut runtime = runtime(app(root.path(), program.to_str()));
        let watching = |app: &App| app.monitor.state == MonitorState::Watching;
        // Off stays off.
        runtime.update(|app, _| app.restart_monitor());
        assert!(!runtime.state.restarting);
        runtime.update(|app, _| app.start_monitor());
        settle(&mut runtime, watching);
        runtime.update(|app, _| app.restart_monitor());
        settle(&mut runtime, watching);
        let starts = std::fs::read_to_string(root.path().join("starts")).unwrap();
        assert_eq!(starts, "start\nstart\n");
    }

    #[test]
    fn only_a_finding_that_counts_is_announced() {
        use crate::events::testing::{batch, detection, suppress};
        let root = tempfile::tempdir().unwrap();
        let mut app = app(root.path(), None);
        let tx = &mut Tx::default();
        app.receive(batch(vec![]), tx);
        let hour = time::Duration::hours(1);
        app.receive(
            batch(vec![detection("one", "critical", hour, suppress)]),
            tx,
        );
        assert!(app.notice.is_none());
        app.receive(batch(vec![detection("two", "critical", hour, |_| {})]), tx);
        assert!(app.notice.is_some());
    }

    /// Earlier versions could hide pages, and had two that are gone.
    #[test]
    fn preferences_of_an_earlier_version_hide_nothing() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("prefs.json");
        let saved = r#"{"hidden_pages": ["overview", "findings", "rules", "files", "commands"],
            "page": "commands", "appearance": "dark"}"#;
        std::fs::write(&file, saved).unwrap();
        let mut app = app(root.path(), Some("/no/such/telltale"));
        app.prefs = Prefs::at(file);
        assert!(matches!(saved_scheme(&app.prefs), ColorScheme::Dark));
        assert_eq!(shown(&app).count(), FEATURES.len());
        let mut runtime = runtime(app);
        for gone in ["commands", "files"] {
            runtime.update(|app, tx| app.open(gone, tx));
            assert!(runtime.find("page-overview").is_some());
        }
    }

    #[test]
    fn unsaved_changes_are_left_only_when_the_user_says_so() {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = runtime(app(root.path(), Some("/no/such/telltale")));
        runtime.update(|app, tx| {
            app.unsaved = Some("a.yaml".into());
            app.open("rules", tx);
        });
        assert_eq!(runtime.state.current, "overview");
        runtime.click("confirm-cancel");
        assert!(runtime.state.unsaved.is_some());
        runtime.update(|app, tx| app.open("rules", tx));
        runtime.click("confirm-go");
        assert_eq!(runtime.state.current, "rules");
        assert!(runtime.state.unsaved.is_none());
    }

    #[test]
    fn closing_waits_for_an_answer_about_unsaved_changes() {
        let root = tempfile::tempdir().unwrap();
        let mut app = app(root.path(), None);
        let tx = &mut Tx::default();
        assert_eq!(on_close_request(&mut app, tx), CloseResponse::Defer);
        assert!(app.confirm.is_none());
        app.saving.set(1);
        assert_eq!(on_close_request(&mut app, tx), CloseResponse::Defer);
        assert!(app.quit_waits, "a save can still be refused");
        app.unsaved = Some("a.yaml".into());
        assert_eq!(on_close_request(&mut app, tx), CloseResponse::Defer);
        assert_eq!(on_quit_request(&mut app, tx), QuitResponse::Defer);
        assert!(app.confirm.take().is_some());
        app.saving.set(0);
        app.quit_waits = true;
        poll(&mut app, 0.0, tx);
        assert!(app.confirm.is_some(), "the draft was made during the wait");
    }

    /// Every order of what can happen between asking to quit and quitting.
    #[test]
    fn quitting_loses_nothing_without_a_word() {
        for (steps, ends) in [
            ("quit", "quit"),
            ("save quit", "waits"),
            ("save quit saved", "quit"),
            ("save quit quit", "quit"),
            ("save quit failed saved", "stays"),
            // Another message takes the place of the one about the failure.
            ("save save quit failed note saved saved", "stays"),
            ("save quit failed saved quit", "quit"),
            ("draft quit", "asks"),
            ("draft quit cancel", "stays"),
            ("draft quit discard", "quit"),
            ("draft save quit discard", "waits"),
            ("draft save quit discard saved", "quit"),
            ("draft save quit discard failed saved", "stays"),
            ("save quit draft saved", "asks"),
            ("save quit draft saved cancel", "stays"),
            ("save quit draft saved discard", "quit"),
            ("save quit draft quit", "asks"),
            ("save quit draft quit cancel saved", "stays"),
            ("save quit draft quit discard", "quit"),
            // A dialog that was open already is answered first.
            ("save quit draft ask saved", "asks"),
            ("save quit draft ask saved discard", "quit"),
            ("save quit ask saved cancel", "quit"),
        ] {
            let root = tempfile::tempdir().unwrap();
            let mut runtime = runtime(app(root.path(), None));
            let mut quit_by_itself = false;
            for step in steps.split(' ') {
                assert!(!quit_by_itself, "{steps}: before {step}");
                runtime.update(|app, tx| match step {
                    "save" => app.saving.update(|jobs| jobs + 1),
                    "saved" => app.saving.update(|jobs| jobs - 1),
                    "failed" => app.fail("It failed", tx),
                    "note" => app.notify("Saved.", tx),
                    "draft" => app.unsaved = Some("a.yaml".into()),
                    "ask" => app.leave(tx, |_, _| {}),
                    "cancel" => app.confirm = None,
                    "discard" => {
                        let confirm = app.confirm.take().expect(steps);
                        (confirm.run)(app, tx);
                    }
                    _ => quit(app, tx),
                });
                if step == "ask" && runtime.state.confirm.is_none() {
                    runtime.update(|app, _| ask_something(app));
                }
                runtime.update(|app, tx| {
                    poll(app, 0.0, tx);
                });
                quit_by_itself = has_quit(&mut runtime);
            }
            let app = &runtime.state;
            let state = match (quit_by_itself, app.confirm.is_some(), app.quit_waits) {
                (true, ..) => "quit",
                (_, true, _) => "asks",
                (.., true) => "waits",
                _ => "stays",
            };
            assert_eq!(state, ends, "{steps}");
        }
    }

    fn ask_something(app: &mut App) {
        app.ask(Confirm {
            title: "Turn it off?".into(),
            body: String::new(),
            action: "Turn off".into(),
            danger: false,
            run: Rc::new(|_, _| {}),
        });
    }

    /// In a narrow window the list goes away when one of it opens.
    #[cfg(unix)]
    #[test]
    fn the_focus_goes_to_what_opens_and_back_to_its_row() {
        use crate::events::testing::{batch, detection, id};
        let root = tempfile::tempdir().unwrap();
        let folder = root.path().join("config/telltale/settings.d");
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("10-mine.yaml");
        std::fs::write(&file, "{}\n").unwrap();
        let program = root.path().join("telltale");
        let answers = r#"#!/bin/sh
case "$1 $2" in
"rules catalog") echo '{"entries": [{"id": "a.b", "title": "B", "category": null,
  "severity": null, "session_score": 30, "enabled": true, "package_id": null}]}' ;;
"rules list") printf 'a.b\t-\t-\t30\ttrue\t[s]\t\tatomic\tcore\n' ;;
esac
"#;
        script(&program, answers);
        let mut runtime = runtime(app(root.path(), program.to_str()));
        runtime.set_viewport((720.0, 720.0), 1.0);
        runtime.update(|app, tx| {
            let found = detection("one", "high", time::Duration::hours(1), |_| {});
            app.receive(batch(vec![found]), tx);
        });
        let file = format!("file-{}", file.display());
        for (page, row, close) in [
            ("findings", id("one"), "finding-close"),
            ("rules", "rule-a.b".to_owned(), "rule-close"),
            ("files", file, "file-back"),
        ] {
            runtime.update(|app, tx| match page {
                "files" => crate::features::show_files(app, None, tx),
                _ => app.open(page, tx),
            });
            settle_all(&mut runtime);
            runtime.frame(1.0);
            runtime.click(&row);
            settle_all(&mut runtime);
            for step in 1..=10 {
                runtime.frame(1.0 + f64::from(step) * 0.2);
            }
            assert_eq!(focused(&runtime).as_deref(), Some(close), "{page}");
            runtime.click(close);
            for step in 1..=10 {
                runtime.frame(4.0 + f64::from(step) * 0.2);
            }
            assert_eq!(focused(&runtime), Some(row), "{page}");
        }
    }

    fn copy(feature: &Feature) -> Feature {
        Feature { ..*feature }
    }
}
