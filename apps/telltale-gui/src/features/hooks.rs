//! Hooks: checks before an agent's call runs. The mode, where hooks are
//! installed, how they behave, and what the user allowed for good.

use std::collections::BTreeMap;
use std::rc::Rc;

use rune::{El, Tx, col, row, text};
use rune_kit::{
    Button, ButtonVariant, Callout, Kit, SegmentedControl, Select, SelectOption, SelectState,
    Switch,
};
use serde::Deserialize;
use serde_yaml::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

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

const MODE: &str = "hooks.mode";
const ASK: &str = "hooks.ask";
const ON_ERROR: &str = "hooks.on_error";
const ON_UNEVALUABLE: &str = "hooks.on_unevaluable";
const SELF_PROTECTION: &str = "hooks.self_protection_rules";
const TAMPER_PREVENTION: &str = "hooks.tamper_prevention.enabled";
const GRANTS: &str = "hooks.grants.enabled";

const FAILURE: [(&str, &str); 3] = [("allow", "Allow"), ("ask", "Ask"), ("deny", "Deny")];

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
        Some(&self.settings.value.as_ref()?.settings.get(key)?.value)
    }

    fn is_on(&self, key: &str) -> bool {
        self.value(key).and_then(Value::as_bool) == Some(true)
    }

    fn known(&self, harness: &str) -> Option<&Name> {
        self.names.value.as_ref()?.get(harness)
    }

    fn name(&self, harness: &str) -> String {
        inert_line(self.known(harness).map_or(harness, |name| &name.name))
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
        app.run(["hooks", "check"], |app, output, _| {
            let problem = output.and_then(Output::text).err();
            app.page_mut::<Page>().problem = problem.map(|reason| plain_reason(&reason));
        });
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
            app.fail("Another settings file decides this. See Files.", tx);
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
    app.spawn(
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
                app.fail(plain_reason(&error), tx);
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
    app.ask(Confirm {
        title: "Enforce hooks?".into(),
        body:
            "Telltale will stop risky calls, or ask you first, in every agent that has its hooks."
                .into(),
        action: "Enforce".into(),
        danger: false,
        run: Rc::new(|app, _| set(app, MODE, "enforce".into())),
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
            Ok(report) => app.notify(check_result(&report), tx),
            Err(reason) => app.fail(plain_reason(&reason), tx),
        }
        load_status(app);
    });
}

fn check_result(report: &str) -> &'static str {
    let enforcing = report.lines().any(|line| line.starts_with("mode: enforce"));
    if enforcing {
        "Hooks are ready. Risky calls are stopped."
    } else {
        "Hooks are ready. Calls are recorded, not stopped."
    }
}

/// An error of `telltale hooks` without the words that repeat where it is from.
fn plain_reason(reason: &str) -> String {
    let mut reason = reason;
    for prefix in ["telltale hooks: ", "config: ", "invalid config: "] {
        reason = reason.strip_prefix(prefix).unwrap_or(reason);
    }
    inert_line(reason)
}

fn is_offered(app: &App, id: &str) -> bool {
    FEATURES
        .iter()
        .any(|feature| feature.id == id && app.available(feature))
}

fn actions(app: &App, k: &Kit, _: &mut Vec<El>) -> El {
    let checking = app.page::<Page>().checking;
    let mut actions = row().gap(4.0).center_y();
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
    let Some(status) = &page.status.value else {
        return match &page.status.error {
            Some(error) => ui::failed(k, error),
            None => ui::loading(k),
        };
    };
    let mut content = col().w_full().max_w(ui::READABLE).gap(ui::GAP + 8.0);
    if !status.configuration.valid {
        content = content.child(invalid(app, k));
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
    if page.settings.value.is_some() {
        content = content.child(behaviour(page, k, layer));
    }
    if let Some(grants) = grants::section(app, k) {
        content = content.child(grants);
    }
    setup::dialog(app, k, layer);
    ui::page(k, "hooks-page", content)
}

fn invalid(app: &App, k: &Kit) -> El {
    let reason = app.page::<Page>().problem.clone();
    let mut callout = Callout::danger()
        .title("The configuration does not load")
        .description(reason.unwrap_or_else(|| "Looking for the reason…".into()))
        .wrap_anywhere();
    if is_offered(app, "files") {
        callout = callout.action(
            Button::new("Open files")
                .variant(ButtonVariant::Neutral)
                .on_press(|app: &mut App, tx: &mut Tx| app.open("files", tx))
                .build(k)
                .key("hooks-files"),
        );
    }
    callout.build(k)
}

fn mode(page: &Page, status: &Status, k: &Kit) -> El {
    let enforce = page
        .value(MODE)
        .and_then(Value::as_str)
        .map(|mode| mode == "enforce");
    let about = match enforce {
        Some(true) => "Risky calls are stopped, or you are asked first",
        Some(false) => "Calls are checked and recorded, never stopped",
        None => "",
    };
    let control = SegmentedControl::new(&["Observe", "Enforce"], enforce.map(usize::from))
        .key("hooks-mode")
        .label("Mode")
        .segment_key(0, "mode-observe")
        .segment_key(1, "mode-enforce")
        .fit()
        .on_pick(|app: &mut App, index, _| choose_mode(app, index == 1))
        .build(k);
    ui::section(
        k,
        "",
        [ui::setting(k, "Mode", about, control), state(status, k)],
    )
}

/// One line: does the configuration load, is the evaluator up, is it used.
fn state(status: &Status, k: &Kit) -> El {
    let valid = status.configuration.valid;
    let mut words = vec![if valid {
        "Configuration valid".to_owned()
    } else {
        "Configuration not valid".to_owned()
    }];
    words.extend(evaluator(&status.evaluator));
    let last = status.telemetry.last_decision_at.as_deref();
    if let Some(at) = last.and_then(|at| OffsetDateTime::parse(at, &Rfc3339).ok()) {
        words.push(format!("Last call checked {}", ui::ago_words(at)));
    }
    let mut line = row()
        .w_full()
        .min_h(40.0)
        .px(14.0)
        .py(8.0)
        .gap(8.0)
        .center_y()
        .child(ui::dot(if valid { k.c.success.fg } else { k.c.danger.fg }))
        .child(
            text(words.join("  ·  "))
                .font(k.ty.small)
                .color(k.c.text_muted)
                .grow(1.0)
                .min_w(0.0)
                .wrap(),
        );
    let errors: u64 = status.telemetry.error_counts.values().sum();
    if errors > 0 {
        let codes: Vec<_> = status
            .telemetry
            .error_counts
            .iter()
            .map(|(code, count)| format!("{} × {count}", inert_line(code).replace('_', " ")))
            .collect();
        line = line.child(
            text(ui::count(errors as usize, "error"))
                .key("hooks-errors")
                .font(k.ty.small_medium)
                .color(k.c.danger.fg)
                .help(codes.join(", ")),
        );
    }
    line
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
        Install::Installed => k.c.success.fg,
        Install::Altered | Install::Unknown => k.c.warning.fg,
        Install::Missing => k.c.icon_muted,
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
        .variant(ButtonVariant::Neutral)
        .on_press(move |app: &mut App, _: &mut Tx| setup::open(app, &id))
        .build(k)
        .label(format!("Set up {name}"))
        .key(format!("setup-{}", harness.name));
    let control = row()
        .gap(8.0)
        .center_y()
        .child(ui::dot(color))
        .child(
            text(install.label())
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        )
        .child(rune::el().w(4.0))
        .child(action);
    ui::setting(k, &name, &about, control)
}

fn behaviour(page: &Page, k: &Kit, layer: &mut Vec<El>) -> El {
    let (protected, locked, granting) = (
        page.is_on(SELF_PROTECTION),
        page.is_on(TAMPER_PREVENTION),
        page.is_on(GRANTS),
    );
    let ask = choice(
        page,
        k,
        layer,
        ("Ask through", ASK, &page.ask, |page| &mut page.ask),
        &[("human", "The agent's prompt"), ("model", "The model")],
    );
    let on_error = choice(
        page,
        k,
        layer,
        ("Hook fails", ON_ERROR, &page.on_error, |page| {
            &mut page.on_error
        }),
        &FAILURE,
    );
    let on_unevaluable = choice(
        page,
        k,
        layer,
        (
            "Unreadable call",
            ON_UNEVALUABLE,
            &page.on_unevaluable,
            |page| &mut page.on_unevaluable,
        ),
        &FAILURE,
    );
    let needed = "Turn off tamper prevention and grants first";
    ui::section(
        k,
        "Behavior",
        [
            ui::setting(k, "Ask through", "Who asks you about a call", ask),
            ui::setting(
                k,
                "Hook fails",
                "When Telltale itself has an error",
                on_error,
            ),
            ui::setting(
                k,
                "Unreadable call",
                "Too large or damaged to check",
                on_unevaluable,
            ),
            ui::setting(
                k,
                "Self protection",
                "Notice changes to hooks and to Telltale's own files",
                switch(
                    page,
                    k,
                    "Self protection",
                    SELF_PROTECTION,
                    (protected && (locked || granting)).then_some(needed),
                ),
            ),
            ui::setting(
                k,
                "Tamper prevention",
                "Policies and overrides cannot weaken self protection",
                switch(
                    page,
                    k,
                    "Tamper prevention",
                    TAMPER_PREVENTION,
                    (!protected && !locked).then_some("Needs self protection"),
                ),
            ),
            ui::setting(
                k,
                "Grants",
                "You can allow a stopped call from the agent",
                switch(
                    page,
                    k,
                    "Grants",
                    GRANTS,
                    (!protected && !granting).then_some("Needs self protection"),
                ),
            ),
        ],
    )
}

type Choice<'a> = (
    &'static str,
    &'static str,
    &'a SelectState,
    fn(&mut Page) -> &mut SelectState,
);

fn choice(
    page: &Page,
    k: &Kit,
    layer: &mut Vec<El>,
    (label, key, state, access): Choice<'_>,
    options: &[(&str, &str)],
) -> El {
    let options = options
        .iter()
        .map(|(value, label)| SelectOption::new(*value, *label));
    Select::options(key, options)
        .label(label)
        .current(page.value(key).and_then(Value::as_str))
        .disabled(page.saving.is_some())
        .open_state(state, move |app: &mut App| access(app.page_mut::<Page>()))
        .on_choose(move |app: &mut App, value, _| set(app, key, value.into()))
        .build(k, layer)
}

/// A switch for a yes-or-no setting; `locked` says why it cannot change now.
fn switch(
    page: &Page,
    k: &Kit,
    label: &str,
    key: &'static str,
    locked: Option<&'static str>,
) -> El {
    let on = page.is_on(key);
    let mut switch = Switch::new(on).key(key).label(label).hide_label();
    if locked.is_none() && page.saving.is_none() {
        switch = switch.on_toggle(move |app: &mut App| set(app, key, (!on).into()));
    }
    let switch = switch.build(k);
    match locked {
        Some(reason) => switch.help(reason),
        None => switch,
    }
}

#[cfg(test)]
mod tests;
