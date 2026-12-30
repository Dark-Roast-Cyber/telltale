//! Hooks: checks before an agent's call runs. The mode, where hooks are
//! installed, how they behave, and what the user allowed for good.

use std::collections::BTreeMap;
use std::rc::Rc;

use rune::{El, Tx, col, row, text};
use rune_kit::{
    Button, ButtonVariant, Callout, Kit, SegmentedControl, Select, SelectAppearance, SelectOption,
    SelectState, Switch,
};
use serde::Deserialize;
use serde_yaml::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::settings::catalog::{self, Known};
use super::{FEATURES, Feature, Group, Pages};
use crate::app::{App, Confirm};
use crate::cli::Output;
use crate::config;
use crate::events::inert_line;
use crate::harness::{self, Harness, Install, Name, Status};
use crate::jobs::Load;
use crate::ui::{self, icons};

mod grants;
mod setup;

pub static FEATURE: Feature = Feature {
    id: "hooks",
    title: "Hooks",
    icon: &icons::HOOKS,
    group: Group::Manage,
    requires: &[&["hooks", "status"]],
    init,
    open,
    view,
    actions: Some(actions),
    badge: None,
};

pub(super) const MODE: &str = "hooks.mode";
const ASK: &str = "hooks.ask";
const ON_ERROR: &str = "hooks.on_error";
const ON_UNEVALUABLE: &str = "hooks.on_unevaluable";
const SELF_PROTECTION: &str = "hooks.self_protection_rules";
const TAMPER_PREVENTION: &str = "hooks.tamper_prevention.enabled";
const GRANTS: &str = "hooks.grants.enabled";

/// `telltale config show`: each setting's value, by key.
#[derive(Debug, Default, Deserialize)]
struct Settings {
    settings: BTreeMap<String, Setting>,
}

#[derive(Debug, Deserialize)]
struct Setting {
    value: Value,
}

/// A change on its way to the settings file. Shown as if it were in effect.
struct Saving {
    key: &'static str,
    value: Value,
    /// The file has it; what is in effect is being read back.
    written: bool,
}

#[derive(Default)]
pub struct Page {
    status: Load<Status>,
    names: Load<BTreeMap<String, Name>>,
    settings: Load<Settings>,
    grants: Load<grants::Grants>,
    /// Why the configuration does not load.
    problem: Option<String>,
    saving: Option<Saving>,
    checking: bool,
    setup: Option<setup::Setup>,
    ask: SelectState,
    on_error: SelectState,
    on_unevaluable: SelectState,
}

impl Page {
    fn value(&self, key: &str) -> Option<&Value> {
        if let Some(saving) = &self.saving
            && saving.key == key
        {
            return Some(&saving.value);
        }
        Some(&self.settings.current()?.settings.get(key)?.value)
    }

    fn is_on(&self, key: &str) -> bool {
        self.value(key).and_then(Value::as_bool) == Some(true)
    }

    fn known(&self, harness: &str) -> Option<&Name> {
        self.names.value.as_ref()?.get(harness)
    }

    fn name(&self, harness: &str) -> String {
        match harness::guide(harness) {
            // The same name as on every other page.
            Some(guide) => harness::agent_name(guide.client.as_str()),
            None => inert_line(self.known(harness).map_or(harness, |name| &name.name)),
        }
    }
}

fn init(pages: &mut Pages) {
    pages.insert(Page::default());
}

fn open(app: &mut App, _: &mut Tx) {
    load_status(app);
    load_settings(app);
    grants::load(app);
    let ticket = app.page_mut::<Page>().names.begin();
    app.run(["hooks", "harnesses"], move |app, output, _| {
        let names = output
            .and_then(Output::text)
            .map(|text| harness::names(&text));
        app.page_mut::<Page>().names.finish(ticket, names);
    });
}

fn load_status(app: &mut App) {
    let ticket = app.page_mut::<Page>().status.begin();
    app.run(["hooks", "status", "--json"], move |app, output, _| {
        let status = output.and_then(Output::json::<Status>);
        let invalid = status
            .as_ref()
            .is_ok_and(|status| !status.configuration.valid);
        let page = app.page_mut::<Page>();
        page.status.finish(ticket, status);
        if !invalid {
            page.problem = None;
            return;
        }
        // The status names a class of error; the check says which file.
        let Some(cli) = app.cli.clone() else { return };
        let environment = app.environment.clone();
        app.spawn(
            move || config::check(&cli, &environment).err(),
            |app, reason, _| {
                let reason = reason.map(|reason| ui::plain(&reason));
                let unknown = || "Config files may show the reason.".to_owned();
                app.page_mut::<Page>().problem = Some(reason.unwrap_or_else(unknown));
            },
        );
    });
}

fn load_settings(app: &mut App) {
    let ticket = app.page_mut::<Page>().settings.begin();
    app.run(["config", "show"], move |app, output, tx| {
        let page = app.page_mut::<Page>();
        page.settings.finish(ticket, output.and_then(Output::json));
        if page.settings.is_loading() {
            return;
        }
        // A file that is read later can still decide the setting.
        if let Some(saved) = page.saving.take_if(|saving| saving.written)
            && page.settings.error.is_none()
            && page.value(saved.key) != Some(&saved.value)
        {
            app.fail("Another settings file decides this. See Config files.", tx);
        }
    });
}

/// Saves one setting, then reads back what is in effect.
fn set(app: &mut App, key: &'static str, value: Value) {
    let Some(cli) = app.cli.clone() else { return };
    if app.page::<Page>().saving.is_some() || app.page::<Page>().value(key) == Some(&value) {
        return;
    }
    app.page_mut::<Page>().saving = Some(Saving {
        key,
        value: value.clone(),
        written: false,
    });
    let environment = app.environment.clone();
    app.save(
        move || {
            config::update_managed(&cli, &environment, "settings.d", |document| {
                config::set_path(document, key, Some(value));
            })
        },
        |app, result, tx| match result {
            Ok(()) => {
                if let Some(saving) = &mut app.page_mut::<Page>().saving {
                    saving.written = true;
                }
                load_settings(app);
                load_status(app);
                grants::load(app);
            }
            Err(error) => {
                app.page_mut::<Page>().saving = None;
                app.fail(ui::plain(&error), tx);
            }
        },
    );
}

fn choose_mode(app: &mut App, enforce: bool) {
    if !enforce {
        set(app, MODE, "observe".into());
        return;
    }
    if app.page::<Page>().value(MODE).and_then(Value::as_str) == Some("enforce") {
        return;
    }
    ask_to_enforce(app, |app| set(app, MODE, "enforce".into()));
}

/// Asks before Telltale starts to stop calls; `enforce` runs after a yes.
pub(super) fn ask_to_enforce(app: &mut App, enforce: impl Fn(&mut App) + 'static) {
    app.ask(Confirm {
        title: "Enforce hooks?".into(),
        body:
            "Telltale will stop risky calls, or ask you first, in every agent that has its hooks."
                .into(),
        action: "Enforce".into(),
        danger: false,
        run: Rc::new(move |app, _| enforce(app)),
    });
}

fn check(app: &mut App, _: &mut Tx) {
    if app.page::<Page>().checking {
        return;
    }
    app.page_mut::<Page>().checking = true;
    app.run(["hooks", "check"], |app, output, tx| {
        app.page_mut::<Page>().checking = false;
        match output.and_then(Output::text) {
            Ok(_) => app.notify("Configuration valid.", tx),
            Err(reason) => app.fail(ui::plain(&reason), tx),
        }
        load_status(app);
    });
}

fn is_offered(app: &App, id: &str) -> bool {
    FEATURES
        .iter()
        .any(|feature| feature.id == id && app.available(feature))
}

fn actions(app: &App, k: &Kit, _: &mut Vec<El>) -> El {
    let checking = app.page::<Page>().checking;
    let mut actions = row().gap(ui::TIGHT).center_y();
    if is_offered(app, "agents") {
        actions = actions.child(
            Button::new("Agents")
                .variant(ButtonVariant::Ghost)
                .on_press(|app: &mut App, tx: &mut Tx| app.open("agents", tx))
                .build(k)
                .key("hooks-agents"),
        );
    }
    actions.child(
        Button::new(if checking { "Checking…" } else { "Check" })
            .variant(ButtonVariant::Neutral)
            .disabled(checking)
            .on_press(check)
            .build(k)
            .key("hooks-check"),
    )
}

fn view(app: &App, k: &Kit, layer: &mut Vec<El>) -> El {
    let page = app.page::<Page>();
    setup::dialog(app, k, layer);
    let Some(status) = page.status.current() else {
        return match &page.status.error {
            Some(error) => ui::failed(k, error),
            None => ui::loading(k),
        };
    };
    let mut content = col().gap(ui::SECTION);
    if !status.configuration.valid {
        content = content.child(invalid(app, k));
    } else if let Some(error) = &page.settings.error {
        content = content.child(unread(error, k));
    }
    content = content.child(mode(page, status, k));
    content = content.child(ui::section(
        k,
        "Agents",
        status
            .harnesses
            .iter()
            .map(|harness| harness_row(page, harness, k)),
    ));
    if page.settings.current().is_some() {
        content = content.child(behavior(page, k, layer));
    }
    if let Some(grants) = grants::section(app, k) {
        content = content.child(grants);
    }
    ui::page(k, "hooks-page", content)
}

fn invalid(app: &App, k: &Kit) -> El {
    let reason = app.page::<Page>().problem.clone();
    let mut callout = Callout::danger()
        .title(ui::CONFIG_PROBLEM)
        .description(reason.unwrap_or_else(|| "Looking for the reason…".into()))
        .wrap_anywhere();
    if is_offered(app, "files") {
        callout = callout.action(ui::open_files(k, "hooks-files"));
    }
    callout.build(k)
}

/// Instead of the last known settings, which may no longer apply.
fn unread(error: &str, k: &Kit) -> El {
    let retry = Button::new("Try again")
        .variant(ButtonVariant::Neutral)
        .on_press(|app: &mut App, tx: &mut Tx| app.refresh(tx))
        .build(k)
        .key("hooks-retry");
    Callout::warning()
        .title("The hook settings could not be read")
        .description(ui::plain(error))
        .wrap_anywhere()
        .action(retry)
        .build(k)
}

/// What the mode does now, as far as it is known.
fn effect(status: &Status, enforce: Option<bool>) -> &'static str {
    let installed = |harness: &Harness| harness.install() == Install::Installed;
    match enforce {
        Some(_) if !status.configuration.valid => "",
        Some(_) if !status.harnesses.iter().any(installed) => {
            "Takes effect once an agent has hooks installed"
        }
        Some(true) => "In agents with hooks, risky calls are stopped or you are asked first",
        Some(false) => "In agents with hooks, calls are checked and recorded, never stopped",
        None => "",
    }
}

fn mode(page: &Page, status: &Status, k: &Kit) -> El {
    let enforce = page
        .value(MODE)
        .and_then(Value::as_str)
        .map(|mode| mode == "enforce");
    // Nothing to choose from until it is known what applies.
    let control = enforce.map_or_else(rune::el, |enforce| {
        SegmentedControl::new(&["Observe", "Enforce"], Some(enforce.into()))
            .key("hooks-mode")
            .label("Mode")
            .segment_key(0, "mode-observe")
            .segment_key(1, "mode-enforce")
            .fit()
            .on_pick(|app: &mut App, index, _| choose_mode(app, index == 1))
            .build(k)
    });
    ui::section(
        k,
        "",
        [
            ui::setting(k, "Mode", effect(status, enforce), control),
            state(status, k),
        ],
    )
}

/// Is the evaluator up, is it used, and does the configuration load.
fn state(status: &Status, k: &Kit) -> El {
    let mut words: Vec<String> = evaluator(&status.evaluator).into_iter().collect();
    let last = status.telemetry.last_decision_at.as_deref();
    if let Some(at) = last.and_then(|at| OffsetDateTime::parse(at, &Rfc3339).ok()) {
        words.push(format!("Last call checked {}", ui::ago_words(at)));
    }
    let mut side = row().gap(ui::GAP).center_y();
    let errors: u64 = status.telemetry.error_counts.values().sum();
    if errors > 0 {
        let codes: Vec<_> = status
            .telemetry
            .error_counts
            .iter()
            .map(|(code, count)| format!("{} × {count}", inert_line(code).replace('_', " ")))
            .collect();
        side = side.child(
            text(ui::count(errors as usize, "error"))
                .key("hooks-errors")
                .font(k.ty.small_medium)
                .color(k.c.danger.fg)
                .help(codes.join(", ")),
        );
    }
    let (color, word) = if status.configuration.valid {
        (k.c.success.fg, "Configuration valid")
    } else {
        (k.c.danger.fg, "Configuration not valid")
    };
    let side = side.child(ui::status(k, color, word));
    ui::setting(k, "Status", &words.join(" · "), side)
}

fn evaluator(state: &str) -> Option<String> {
    Some(match state {
        "running" => "Evaluator running".into(),
        // It starts with the first call that needs it.
        "not_running" => "Evaluator idle".into(),
        "not_configured" => "Evaluator off".into(),
        "unreachable" => "Evaluator does not answer".into(),
        "config_invalid" | "unsupported_platform" => return None,
        other => format!("Evaluator {}", inert_line(other).replace('_', " ")),
    })
}

fn harness_row(page: &Page, harness: &Harness, k: &Kit) -> El {
    let install = harness.install();
    let color = match install {
        Install::Installed => Some(k.c.success.fg),
        Install::Altered | Install::Unknown => Some(k.c.warning.fg),
        // Most agents have no hooks, so only the others say what they have.
        Install::Missing => None,
    };
    let id = harness.name.clone();
    let name = page.name(&id);
    let mut about = harness.detail();
    if about.is_empty()
        && let Some(note) = page.known(&id).and_then(|name| name.note.as_deref())
    {
        about = inert_line(note);
    }
    let action = Button::new("Set up")
        .variant(ButtonVariant::GhostMuted)
        .on_press(move |app: &mut App, _: &mut Tx| setup::open(app, &id))
        .build(k)
        .label(format!("Set up {name}, {}", install.label().to_lowercase()))
        .key(format!("setup-{}", harness.name));
    let status = color.map(|color| ui::status(k, color, install.label()));
    let control = row().gap(ui::NEAR).center_y().children(status);
    ui::setting(k, &name, &about, control.child(action))
}

fn behavior(page: &Page, k: &Kit, layer: &mut Vec<El>) -> El {
    let (protected, locked, granting) = (
        page.is_on(SELF_PROTECTION),
        page.is_on(TAMPER_PREVENTION),
        page.is_on(GRANTS),
    );
    let needed = "Turn off tamper prevention and grants first";
    let rows = [
        choice(page, k, layer, ASK, &page.ask, |page| &mut page.ask),
        choice(page, k, layer, ON_ERROR, &page.on_error, |page| {
            &mut page.on_error
        }),
        choice(
            page,
            k,
            layer,
            ON_UNEVALUABLE,
            &page.on_unevaluable,
            |page| &mut page.on_unevaluable,
        ),
        switch(
            page,
            k,
            SELF_PROTECTION,
            (protected && (locked || granting)).then_some(needed),
        ),
        switch(
            page,
            k,
            TAMPER_PREVENTION,
            (!protected && !locked).then_some("Needs self protection"),
        ),
        switch(
            page,
            k,
            GRANTS,
            (!protected && !granting).then_some("Needs self protection"),
        ),
    ];
    ui::section(k, "Behavior", rows)
}

/// The words the settings page has for a setting.
fn known(key: &str) -> &'static Known {
    catalog::known(key).expect("the settings page knows every hook setting shown here")
}

/// A row for a setting with a few fixed values.
fn choice(
    page: &Page,
    k: &Kit,
    layer: &mut Vec<El>,
    key: &'static str,
    state: &SelectState,
    access: fn(&mut Page) -> &mut SelectState,
) -> El {
    let known = known(key);
    let options = known
        .choices
        .iter()
        .map(|(value, label)| SelectOption::new(*value, *label));
    let select = Select::options(key, options)
        .label(known.label)
        .current(page.value(key).and_then(Value::as_str))
        .disabled(page.saving.is_some())
        .open_state(state, move |app: &mut App| access(app.page_mut::<Page>()))
        .on_choose(move |app: &mut App, value, _| set(app, key, value.into()))
        .appearance(SelectAppearance::Field)
        .width(k.text_size(ui::FIELD))
        .build(k, layer);
    ui::setting(k, known.label, known.help, select)
}

/// A row for a yes-or-no setting; `locked` says why it cannot change now.
fn switch(page: &Page, k: &Kit, key: &'static str, locked: Option<&'static str>) -> El {
    let (known, on) = (known(key), page.is_on(key));
    let mut switch = Switch::new(on).key(key).label(known.label).hide_label();
    if locked.is_none() && page.saving.is_none() {
        switch = switch.on_toggle(move |app: &mut App| set(app, key, (!on).into()));
    }
    let switch = switch.build(k);
    let switch = match locked {
        Some(reason) => switch.help(reason),
        None => switch,
    };
    ui::setting(k, known.label, known.help, switch)
}

#[cfg(test)]
mod tests;
