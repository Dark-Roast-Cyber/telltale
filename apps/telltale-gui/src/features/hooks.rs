//! Hooks: checks before an agent's call runs. The mode, where hooks are
//! installed, how they behave, and what the user allowed for good.

use std::collections::BTreeMap;
use std::rc::Rc;

use rune::{El, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, Kit};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::{Feature, Group, Pages, settings};
use crate::app::{App, Confirm};
use crate::cli::Output;
use crate::events::{self, inert_line};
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
    actions: None,
    badge: None,
};

/// What the names of all hook settings start with.
pub(super) const SETTINGS: &str = "hooks.";
pub(super) const MODE: &str = "hooks.mode";
pub(super) const SELF_PROTECTION: &str = "hooks.self_protection_rules";
pub(super) const TAMPER_PREVENTION: &str = "hooks.tamper_prevention.enabled";
pub(super) const GRANTS: &str = "hooks.grants.enabled";

#[derive(Default)]
pub struct Page {
    status: Load<Status>,
    names: Load<BTreeMap<String, Name>>,
    grants: Load<grants::Grants>,
    setup: Option<setup::Setup>,
}

impl Page {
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
    load_state(app);
    settings::load(app);
    let ticket = app.page_mut::<Page>().names.begin();
    app.run(["hooks", "harnesses"], move |app, output, _| {
        let names = output
            .and_then(Output::text)
            .map(|text| harness::names(&text));
        app.page_mut::<Page>().names.finish(ticket, names);
    });
}

/// What a change of the settings can change.
pub(super) fn load_state(app: &mut App) {
    load_status(app);
    grants::load(app);
}

fn load_status(app: &mut App) {
    let ticket = app.page_mut::<Page>().status.begin();
    app.run(["hooks", "status", "--json"], move |app, output, _| {
        let status = output.and_then(Output::json::<Status>);
        let invalid = status
            .as_ref()
            .is_ok_and(|status| !status.configuration.valid);
        app.page_mut::<Page>().status.finish(ticket, status);
        let known = app.events.config.is_loading() || app.events.refused().is_some();
        if invalid && !known {
            // The status names a class of error; the check says which file.
            events::check_config(app);
        }
    });
}

/// Opens the page with the steps for the agent `harness`.
pub(super) fn set_up(app: &mut App, harness: &str, tx: &mut Tx) {
    app.open(FEATURE.id, tx);
    setup::open(app, harness);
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

fn view(app: &App, k: &Kit, layer: &mut Vec<El>) -> El {
    let page = app.page::<Page>();
    setup::dialog(app, k, layer);
    let settings = settings::loaded(app);
    let status = match (page.status.current(), &page.status.error) {
        (Some(status), _) if settings != Ok(false) => status,
        (None, Some(error)) => return ui::failed(k, "The hooks", error),
        _ => return ui::loading(k),
    };
    let mut content = col().gap(ui::SECTION);
    if !status.configuration.valid {
        let reason = app.events.refused().unwrap_or({
            if app.events.config.is_loading() {
                "Looking for the reason\u{2026}"
            } else {
                "Config files may show the reason."
            }
        });
        let problem = ui::config_problem(k, "hooks-files", reason, None);
        let problem = col().w_full().gap(ui::NEAR).child(problem);
        content = content.child(problem.children(meanwhile(status, k)));
    } else if let Err(error) = settings {
        // Instead of the last known settings, which may no longer apply.
        let title = "The hook settings could not be loaded";
        let retry = ui::try_again(k).key("hooks-retry");
        content = content.child(ui::problem(k, title, &ui::plain(error), [retry]));
    }
    let mode = settings.is_ok().then(|| mode(app, status, k, layer));
    let state: Vec<El> = mode
        .flatten()
        .into_iter()
        .chain(troubles(status, k))
        .collect();
    if !state.is_empty() {
        content = content.child(ui::section(k, "", state));
    }
    let agents = status.harnesses.iter();
    let agents = agents.map(|harness| harness_row(page, harness, k));
    content = content.child(ui::section(k, "Agents", agents));
    if settings.is_ok() {
        content = content
            .child(settings::section(app, "Behavior", SETTINGS, MODE, k, layer))
            .children(grants::section(app, k));
    }
    ui::page(k, "hooks-page", content)
}

/// What the hooks do until the configuration loads again. Telltale does not say
/// which of the two modes it asks for.
fn meanwhile(status: &Status, k: &Kit) -> Option<El> {
    let has_hooks = |harness: &Harness| harness.install() != Install::Missing;
    status.harnesses.iter().any(has_hooks).then(|| {
        let words = "Until it loads, hooks stop every tool call if the mode is Enforce, and none if it is Observe.";
        let words = text(words).font(k.ty.ui).color(k.c.warning.fg).wrap();
        words.key("hooks-meanwhile")
    })
}

/// What the mode does now, as far as it is known.
fn effect(status: &Status, enforce: bool) -> &'static str {
    let installed = |harness: &Harness| harness.install() == Install::Installed;
    match enforce {
        _ if !status.configuration.valid => "",
        _ if !status.harnesses.iter().any(installed) => {
            "Takes effect once an agent has hooks installed"
        }
        true => "In agents with hooks, risky calls are stopped or you are asked first",
        false => "In agents with hooks, calls are checked and recorded, never stopped",
    }
}

fn mode(app: &App, status: &Status, k: &Kit, layer: &mut Vec<El>) -> Option<El> {
    let applied = settings::applied(app, MODE)?;
    let mut about = effect(status, applied == "enforce").to_owned();
    let last = status.telemetry.last_decision_at.as_deref();
    if let Some(at) = last.and_then(|at| OffsetDateTime::parse(at, &Rfc3339).ok())
        && !about.is_empty()
    {
        about.push_str(&format!(". Last call checked {}", ui::ago_words(at)));
    }
    settings::row(app, MODE, &about, k, layer)
}

/// What does not work as it should; nothing when all does.
fn troubles(status: &Status, k: &Kit) -> Vec<El> {
    let mut rows = Vec::new();
    if status.evaluator == "unreachable" {
        let about = "Hooks still check every call, but slower";
        let title = "The background evaluator does not answer";
        rows.push(ui::setting(k, title, about, rune::el()).key("hooks-evaluator"));
    }
    let counts = &status.telemetry.error_counts;
    let errors: u64 = counts.values().sum();
    if errors > 0 {
        let codes = counts.iter();
        let codes =
            codes.map(|(code, count)| format!("{} \u{d7} {count}", ui::words(&inert_line(code))));
        let codes = codes.collect::<Vec<_>>().join(", ");
        let count = text(ui::count(errors as usize, "error"));
        let count = count.font(k.ty.small_medium).color(k.c.danger.fg);
        rows.push(ui::setting(k, "Calls with an error", &codes, count).key("hooks-errors"));
    }
    rows
}

fn harness_row(page: &Page, harness: &Harness, k: &Kit) -> El {
    let install = harness.install();
    let id = harness.name.clone();
    let name = page.name(&id);
    let mut about = harness.detail();
    if about.is_empty()
        && let Some(note) = page.known(&id).and_then(|name| name.note.as_deref())
    {
        about = harness::remark(note);
    }
    // Most agents have no hooks, so only the others say what they have.
    let (state, action) = match install {
        Install::Missing => (None, "Set up\u{2026}"),
        _ => (Some(ui::status(k, install)), "Setup instructions\u{2026}"),
    };
    let action = Button::new(action)
        .variant(ButtonVariant::Neutral)
        .on_press(move |app: &mut App, _: &mut Tx| setup::open(app, &id))
        .build(k)
        .label(format!("Set up {name}, {}", install.label().to_lowercase()))
        .key(format!("setup-{}", harness.name));
    let control = row().gap(ui::INSET).center_y().children(state);
    ui::setting(k, &name, &about, control.child(action))
}

#[cfg(test)]
mod tests;
