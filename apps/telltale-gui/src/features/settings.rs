//! Settings: every Telltale setting, its outputs, and the app's own choices.
//!
//! The settings come from `telltale config show`, so a new one appears without
//! a change here; [`catalog`] only adds words. A change is saved at once, one
//! key at a time, and a refused one stays on the page with Telltale's reason.
//! Those about hooks are shown by the page Hooks, with the same rows.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::rc::Rc;

use rune::{El, TextEdit, Tx};
use rune_kit::{Kit, NumberFieldState, SelectState};
use serde_json::Value;

use super::{Feature, Group, Pages, hooks, rules};
use crate::app::{App, Confirm};
use crate::cli::Output;
use crate::events::inert_line;
use crate::jobs::Load;
use crate::ui::icons;

mod catalog;
mod data;
mod files;
mod rows;
mod view;

use catalog::{Empty, Scale};
use data::{Outputs, Setting, Settings};

pub static FEATURE: Feature = Feature {
    id: "settings",
    title: "Settings",
    icon: &icons::SETTINGS,
    group: Group::Manage,
    requires: &[],
    init,
    open,
    view: view::page,
    actions: None,
    badge: None,
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Tab {
    #[default]
    Scanning,
    Outputs,
    Files,
    App,
}

impl Tab {
    const ALL: [(Self, &'static str); 4] = [
        (Self::Scanning, "Scanning"),
        (Self::Outputs, "Outputs"),
        (Self::Files, "Files"),
        (Self::App, "App"),
    ];
}

#[derive(Default)]
struct Page {
    tab: Tab,
    settings: Load<Settings>,
    outputs: Load<Outputs>,
    /// Of the telltale program in use.
    version: Load<String>,
    search: TextEdit,
    /// Groups that show their advanced settings.
    expanded: BTreeSet<String>,
    /// What is being typed, by key.
    texts: BTreeMap<String, TextEdit>,
    numbers: BTreeMap<String, NumberFieldState>,
    selects: BTreeMap<String, SelectState>,
    /// Changes that are not in effect yet: waiting, being saved, not read back
    /// yet, or typed and refused.
    drafts: BTreeMap<String, Value>,
    /// Why a change is not in effect; [`NOT_SAVED`] and the reason, or that
    /// something else wins over it.
    errors: BTreeMap<String, String>,
    waiting: VecDeque<String>,
    saving: Option<String>,
    /// Saved since the last reload, to compare with what then applies.
    saved: BTreeMap<String, Value>,
}

const NOT_SAVED: &str = "Not saved: ";

fn init(pages: &mut Pages) {
    pages.insert(Page::default());
    pages.insert(files::Page::default());
}

fn open(app: &mut App, _: &mut Tx) {
    load(app);
    load_outputs(app);
    load_version(app);
    if app.page::<Page>().tab == Tab::Files {
        files::open(app);
    }
}

/// Opens another tab, which reads again what the one before it can change.
fn show(app: &mut App, tab: Tab, tx: &mut Tx) {
    if app.page::<Page>().tab == tab {
        return;
    }
    app.leave(tx, move |app, tx| {
        app.page_mut::<Page>().tab = tab;
        open(app, tx);
    });
}

/// Opens the configuration files, and the one a message names as
/// `folder/name`.
pub fn show_files(app: &mut App, named: Option<String>, tx: &mut Tx) {
    app.leave(tx, move |app, tx| {
        app.page_mut::<Page>().tab = Tab::Files;
        files::want(app, named.clone());
        app.open(FEATURE.id, tx);
    });
}

pub(super) fn show_outputs(app: &mut App, tx: &mut Tx) {
    app.leave(tx, |app, tx| {
        app.page_mut::<Page>().tab = Tab::Outputs;
        app.open(FEATURE.id, tx);
    });
}

fn load_version(app: &mut App) {
    let ticket = app.page_mut::<Page>().version.begin();
    app.run(["--version"], move |app, output, _| {
        let version = output.and_then(Output::text).map(|text| {
            let text = text.trim();
            text.strip_prefix("telltale ").unwrap_or(text).to_owned()
        });
        app.page_mut::<Page>().version.finish(ticket, version);
    });
}

pub(super) fn load(app: &mut App) {
    let Some(cli) = app.cli.clone() else { return };
    let environment = app.environment.clone();
    let ticket = app.page_mut::<Page>().settings.begin();
    app.spawn(
        move || data::load(&cli, &environment),
        move |app, result, tx| {
            let page = app.page_mut::<Page>();
            // A save that started meanwhile loads again when it is done.
            if page.saving.is_some() {
                return;
            }
            let before = page.settings.value.clone();
            page.settings.finish(ticket, result);
            if page.settings.is_loading() {
                return;
            }
            let without_effect = page.end_saved();
            page.settle(before.as_ref());
            for key in without_effect {
                tell_refused(app, &key, tx);
            }
        },
    );
}

fn load_outputs(app: &mut App) {
    let Some(cli) = app.cli.clone() else { return };
    let environment = app.environment.clone();
    let ticket = app.page_mut::<Page>().outputs.begin();
    app.spawn(
        move || data::load_outputs(&cli, &environment),
        move |app, result, _| app.page_mut::<Page>().outputs.finish(ticket, result),
    );
}

/// Whether another page shows the setting `key`.
fn is_elsewhere(key: &str) -> bool {
    key == rules::COMMUNITY || key.starts_with(hooks::SETTINGS)
}

/// Whether the settings are read, and why not.
pub(super) fn loaded(app: &App) -> Result<bool, &str> {
    let settings = &app.page::<Page>().settings;
    match &settings.error {
        Some(error) => Err(error),
        None => Ok(settings.value.is_some()),
    }
}

/// What applies now, whatever is being changed.
pub(super) fn applied<'a>(app: &'a App, key: &str) -> Option<&'a Value> {
    Some(&app.page::<Page>().setting(key)?.value)
}

/// What the control of a setting shows: the change being made, else what
/// applies.
pub(super) fn value<'a>(app: &'a App, key: &str) -> Option<&'a Value> {
    app.page::<Page>().current(key)
}

/// Why a setting cannot be changed from here.
pub(super) fn lock(app: &App, key: &str) -> Option<String> {
    app.page::<Page>().setting(key)?.lock.clone()
}

/// The row of one setting for another page, with that page's words about it.
pub(super) fn row(app: &App, key: &str, help: &str, k: &Kit, layer: &mut Vec<El>) -> Option<El> {
    let page = app.page::<Page>();
    Some(rows::row(
        page,
        key,
        page.setting(key)?,
        Some(help),
        k,
        layer,
    ))
}

/// A section of another page with the settings below `prefix`, but for `but`.
pub(super) fn section(
    app: &App,
    title: &str,
    prefix: &str,
    but: &str,
    k: &Kit,
    layer: &mut Vec<El>,
) -> El {
    let page = app.page::<Page>();
    let keys = page
        .settings
        .value
        .iter()
        .flat_map(|settings| settings.keys());
    let keys = keys.filter(|key| key.starts_with(prefix) && *key != but);
    let mut keys: Vec<_> = keys.cloned().collect();
    keys.sort_by_key(|key| catalog::rank(key));
    rows::section(page, title, &keys, true, k, layer)
}

/// How a setting is changed.
#[derive(Clone, Debug, PartialEq)]
enum Control {
    Switch(bool),
    Choice(&'static [(&'static str, &'static str)]),
    Number {
        scale: Option<Scale>,
        optional: bool,
    },
    Text,
    /// A list or a structure, edited as a file.
    File,
}

fn control(key: &str, setting: &Setting) -> Control {
    let known = catalog::known(key);
    if let Some(known) = known.filter(|known| !known.choices.is_empty()) {
        return Control::Choice(known.choices);
    }
    let sample = if setting.value.is_null() {
        &setting.default
    } else {
        &setting.value
    };
    let number = match sample {
        Value::Bool(on) => return Control::Switch(*on),
        Value::Array(_) | Value::Object(_) => return Control::File,
        Value::String(_) => false,
        Value::Number(_) => true,
        Value::Null => known.and_then(|known| known.empty) == Some(Empty::Number),
    };
    if number {
        let values = [&setting.value, &setting.default];
        Control::Number {
            scale: catalog::scale(key, values.into_iter().filter_map(Value::as_u64)),
            optional: setting.default.is_null(),
        }
    } else {
        Control::Text
    }
}

/// A stored number as the field shows it.
fn to_field(value: &Value, scale: Option<Scale>) -> Option<f64> {
    let factor = scale.map_or(1.0, |scale| scale.factor as f64);
    value.as_f64().map(|value| value / factor)
}

/// A typed number as it is stored. Whole numbers stay whole.
fn from_field(typed: Option<f64>, scale: Option<Scale>) -> Value {
    let Some(typed) = typed else {
        return Value::Null;
    };
    match scale {
        Some(scale) => Value::from((typed * scale.factor as f64).round() as u64),
        None if typed.fract() == 0.0 && typed >= 0.0 => Value::from(typed as u64),
        None if typed.fract() == 0.0 => Value::from(typed as i64),
        None => Value::from(typed),
    }
}

fn from_text(text: &str, setting: &Setting) -> Value {
    let text = text.trim();
    if text.is_empty() {
        return setting.default.clone();
    }
    // Without a value or a default the type is unknown; Telltale checks it.
    let untyped = setting.value.is_null() && setting.default.is_null();
    match text.parse::<u64>() {
        Ok(number) if untyped => Value::from(number),
        _ => Value::from(text),
    }
}

impl Page {
    fn setting(&self, key: &str) -> Option<&Setting> {
        self.settings.value.as_ref()?.get(key)
    }

    /// What the page shows: the change being made, else what applies.
    fn value<'a>(&'a self, key: &str, setting: &'a Setting) -> &'a Value {
        self.drafts.get(key).unwrap_or(&setting.value)
    }

    fn current(&self, key: &str) -> Option<&Value> {
        Some(self.value(key, self.setting(key)?))
    }

    /// Why a switch must stay as it is: Telltale takes these only together.
    fn held(&self, key: &str) -> Option<&'static str> {
        let on = |key| self.current(key).and_then(Value::as_bool) == Some(true);
        match key {
            hooks::SELF_PROTECTION if on(key) => {
                match (on(hooks::TAMPER_PREVENTION), on(hooks::GRANTS)) {
                    (true, true) => Some("Turn off tamper prevention and grants first"),
                    (true, false) => Some("Turn off tamper prevention first"),
                    (false, true) => Some("Turn off grants first"),
                    (false, false) => None,
                }
            }
            hooks::TAMPER_PREVENTION | hooks::GRANTS => {
                (!on(key) && !on(hooks::SELF_PROTECTION)).then_some("Needs self protection")
            }
            _ => None,
        }
    }

    fn is_pending(&self, key: &str) -> bool {
        self.saving.as_deref() == Some(key)
            || self.waiting.iter().any(|other| other == key)
            || self.saved.contains_key(key)
    }

    /// Ends the changes that were saved, now that the settings are read again,
    /// and returns those that Telltale does not use.
    fn end_saved(&mut self) -> Vec<String> {
        let Some(settings) = self.settings.current() else {
            return Vec::new();
        };
        let mut without_effect = Vec::new();
        for (key, wanted) in std::mem::take(&mut self.saved) {
            if self.drafts.get(&key) == Some(&wanted) {
                self.drafts.remove(&key);
            }
            let Some(setting) = settings.get(&key) else {
                continue;
            };
            if setting.value != wanted && setting.lock.is_none() {
                let note = "Saved, but Telltale still uses another value.";
                self.errors.insert(key.clone(), note.into());
                without_effect.push(key);
            }
        }
        without_effect
    }

    /// Brings the fields in line with the settings, but for refused changes and
    /// a field that is being typed in: one that has the focus and no longer
    /// says what applied `before`.
    fn settle(&mut self, before: Option<&Settings>) {
        let Some(settings) = &self.settings.value else {
            return;
        };
        for (key, setting) in settings {
            if self.drafts.contains_key(key) {
                continue;
            }
            match control(key, setting) {
                Control::Text => {
                    let text = setting.value.as_str().unwrap_or_default();
                    let edit = self.texts.entry(key.clone()).or_default();
                    let old = before.and_then(|before| before.get(key)?.value.as_str());
                    let is_typed = edit.focused && edit.text != old.unwrap_or_default();
                    if !is_typed && edit.text != text {
                        edit.replace_text(text);
                    }
                }
                Control::Number { scale, .. } => {
                    let new = to_field(&setting.value, scale);
                    let state = self.numbers.entry(key.clone());
                    let state = state.or_insert_with(|| NumberFieldState::new(new));
                    // Without the focus it shows the setting by itself.
                    let old = before.and_then(|before| before.get(key));
                    let is_old = |old: &Setting| match control(key, old) {
                        Control::Number { scale, .. } => {
                            !state.is_invalid() && state.value() == to_field(&old.value, scale)
                        }
                        _ => false,
                    };
                    if state.is_focused() && old.is_some_and(is_old) {
                        state.set_value(new);
                    }
                }
                Control::Choice(_) => {
                    self.selects.entry(key.clone()).or_default();
                }
                Control::Switch(_) | Control::File => {}
            }
        }
    }
}

/// Changes a setting. The value it already has clears a refused change.
pub(super) fn change(app: &mut App, key: &str, value: Value) {
    let page = app.page_mut::<Page>();
    let Some(setting) = page.setting(key) else {
        return;
    };
    let locked = setting.lock.is_some() || page.held(key).is_some();
    if locked || *page.value(key, setting) == value {
        return;
    }
    if setting.value == value && !page.is_pending(key) {
        undo(app, key);
        return;
    }
    if key == hooks::MODE && value == "enforce" {
        hooks::ask_to_enforce(app, |app| save(app, hooks::MODE, "enforce".into()));
        return;
    }
    save(app, key, value);
}

fn save(app: &mut App, key: &str, value: Value) {
    app.page_mut::<Page>().drafts.insert(key.to_owned(), value);
    app.quit_told = false;
    retry(app, key);
}

/// Why the app itself refuses `value`, before Telltale sees it.
fn problem(key: &str, value: &Value) -> Option<&'static str> {
    let is_path = catalog::known(key).is_some_and(|known| known.empty == Some(Empty::Path));
    let path = value.as_str().filter(|_| is_path)?;
    let relative = !std::path::Path::new(path).is_absolute();
    relative.then_some("Use a full path. Telltale does not expand ~.")
}

/// Queues the change that is on the page for `key`, if it can be saved.
fn retry(app: &mut App, key: &str) {
    let page = app.page_mut::<Page>();
    page.errors.remove(key);
    if let Some(problem) = page.drafts.get(key).and_then(|value| problem(key, value)) {
        let error = format!("{NOT_SAVED}{problem}");
        page.errors.insert(key.to_owned(), error);
        // An earlier value may be waiting; this one took its place.
        page.waiting.retain(|other| other != key);
        return;
    }
    if page.drafts.contains_key(key) && !page.waiting.iter().any(|other| other == key) {
        page.waiting.push_back(key.to_owned());
    }
    save_next(app);
}

/// Saves what is being typed. A field does so itself when it loses the focus,
/// but not when it goes away with its page. Returns what was refused at once.
pub fn enter_typed(app: &mut App) -> Vec<String> {
    let page = app.page_mut::<Page>();
    let (mut typed, mut refused, mut is_told) = (Vec::new(), Vec::new(), true);
    for (key, edit) in &mut page.texts {
        if std::mem::take(&mut edit.focused) {
            typed.push((key.clone(), Err(edit.text.clone())));
        }
    }
    for (key, state) in &mut page.numbers {
        if state.is_focused() && state.is_invalid() {
            let error = format!(
                "{NOT_SAVED}“{}” is no number for this.",
                inert_line(state.text())
            );
            // Quitting asks again only for the text that was told already.
            is_told &= page.errors.get(key) == Some(&error);
            page.errors.insert(key.clone(), error);
            refused.push(key.clone());
        } else if state.is_focused() {
            typed.push((key.clone(), Ok(state.value())));
            *state = NumberFieldState::new(state.value());
        }
    }
    app.quit_told &= is_told;
    for (key, typed) in typed {
        let Some(setting) = app.page::<Page>().setting(&key) else {
            continue;
        };
        let value = match (typed, control(&key, setting)) {
            (Err(text), _) => from_text(&text, setting),
            (
                Ok(None),
                Control::Number {
                    optional: false, ..
                },
            ) => continue,
            (Ok(number), Control::Number { scale, .. }) => from_field(number, scale),
            _ => continue,
        };
        change(app, &key, value);
        if app.page::<Page>().errors.contains_key(&key) {
            refused.push(key);
        }
    }
    refused
}

/// Whether the row that says why `key` was refused is on screen.
fn is_in_sight(app: &App, key: &str) -> bool {
    if key.starts_with(hooks::SETTINGS) {
        return app.is_open(&hooks::FEATURE);
    }
    let page = app.page::<Page>();
    let is_listed = page.tab == Tab::Scanning && page.search.text.is_empty();
    app.is_open(&FEATURE) && is_listed && key != rules::COMMUNITY
}

/// Says why a change is not in effect, where its row does not.
pub fn tell_refused(app: &mut App, key: &str, tx: &mut Tx) {
    if is_in_sight(app, key) {
        return;
    }
    let errors = &mut app.page_mut::<Page>().errors;
    let Some(error) = errors.get(key).cloned() else {
        return;
    };
    // It has no row.
    if key == rules::COMMUNITY {
        errors.remove(key);
    }
    let name = format!("“{}: {}”", catalog::group(key), catalog::label(key));
    app.fail(
        match error.strip_prefix(NOT_SAVED) {
            Some(reason) => format!("{name} was not saved: {reason}"),
            None => format!("{name}: {error}"),
        },
        tx,
    );
}

/// Goes to a change that was refused, and tells whether there is one.
pub fn show_refused(app: &mut App, tx: &mut Tx) -> bool {
    let page = app.page_mut::<Page>();
    let mut errors = page.errors.iter();
    let Some((key, _)) = errors.find(|(_, error)| error.starts_with(NOT_SAVED)) else {
        return false;
    };
    let key = key.clone();
    if !is_in_sight(app, &key) {
        if key.starts_with(hooks::SETTINGS) {
            app.open(hooks::FEATURE.id, tx);
        } else {
            let page = app.page_mut::<Page>();
            (page.tab, page.search) = (Tab::Scanning, TextEdit::default());
            app.open(FEATURE.id, tx);
        }
    }
    tx.focus_when_shown_and_reveal(format!("control-{key}"), true);
    true
}

/// Forgets a refused change.
fn undo(app: &mut App, key: &str) {
    let page = app.page_mut::<Page>();
    page.errors.remove(key);
    page.drafts.remove(key);
    page.texts.remove(key);
    page.settle(None);
}

fn reset(app: &mut App, key: &str) {
    if let Some(setting) = app.page::<Page>().setting(key) {
        let default = setting.default.clone();
        if let Some(edit) = app.page_mut::<Page>().texts.get_mut(key) {
            *edit = TextEdit::new(default.as_str().unwrap_or_default());
        }
        change(app, key, default);
    }
}

/// Saves one change after the other, then reads what applies.
fn save_next(app: &mut App) {
    let Some(cli) = app.cli.clone() else { return };
    let environment = app.environment.clone();
    let page = app.page_mut::<Page>();
    if page.saving.is_some() {
        return;
    }
    let Some(key) = page.waiting.pop_front() else {
        let changed = !page.saved.is_empty();
        let is_hook = |key: &&String| key.starts_with(hooks::SETTINGS);
        let hooked = page.saved.keys().filter(is_hook).count();
        let watched = hooked < page.saved.len();
        let ruled = page.saved.contains_key(rules::COMMUNITY);
        // A load that ended during a save was dropped.
        let stale = page.settings.is_loading();
        if watched {
            app.restart_monitor();
        }
        if hooked > 0 {
            hooks::load_state(app);
        }
        if ruled {
            rules::load(app);
        }
        if changed || stale {
            load(app);
        }
        if changed && app.page::<Page>().tab == Tab::Files {
            files::open(app);
        }
        return;
    };
    let (Some(value), Some(setting)) = (page.drafts.get(&key).cloned(), page.setting(&key)) else {
        return save_next(app);
    };
    let base = setting.base.clone();
    page.saving = Some(key.clone());
    let saved = value.clone();
    app.save(
        move || data::save(&cli, &environment, &key, &value, &base).map_err(|error| (key, error)),
        move |app, result, tx| {
            let page = app.page_mut::<Page>();
            let key = page.saving.take().unwrap_or_default();
            match result {
                Ok(()) => {
                    page.saved.insert(key, saved);
                }
                Err((_, error)) if page.drafts.get(&key) == Some(&saved) => {
                    // What was typed stays to be corrected; a switch goes back.
                    let control = page.setting(&key).map(|setting| control(&key, setting));
                    if !matches!(control, Some(Control::Text | Control::Number { .. })) {
                        page.drafts.remove(&key);
                    }
                    let error = format!("{NOT_SAVED}{error}");
                    page.errors.insert(key.clone(), error);
                    tell_refused(app, &key, tx);
                }
                Err(_) => {}
            }
            save_next(app);
        },
    );
}

/// Sends what a server refused before once more.
fn retry_blocked(app: &mut App, sink: &str) {
    let queue = app.page::<Page>().outputs.value.as_ref();
    let Some(path) = queue.and_then(|outputs| Some(outputs.queue.as_ref()?.path.clone())) else {
        return;
    };
    let sink = sink.to_owned();
    app.ask(Confirm {
        title: format!("Send to {sink} again?"),
        body: "Fix the server or its credentials first. Events it already took may arrive twice."
            .into(),
        action: "Send again".into(),
        danger: false,
        run: Rc::new(move |app, _| {
            let args = ["delivery", "retry-blocked", "--outbox-path"];
            let args = args.into_iter().chain([&path as &str, "--sink", &sink]);
            app.run(args, |app, output, tx| {
                match output.and_then(Output::text) {
                    // Events that wait without being blocked are not counted.
                    Ok(text) if text.trim() == "released_blocked=0" => {
                        app.notify("Nothing was held back. Telltale keeps trying.", tx);
                    }
                    Ok(_) => app.notify("The next scan sends them again.", tx),
                    Err(error) => app.fail(error, tx),
                }
                load_outputs(app);
            });
        }),
    });
}

#[cfg(test)]
mod tests;
