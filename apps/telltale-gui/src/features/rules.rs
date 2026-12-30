//! Rules: see what Telltale detects, and turn detections on, off, up or down.
//!
//! Changes go to the app's own override file. They show at once, are saved one
//! batch at a time, and a failed save puts the old state back.

use std::rc::Rc;

use rune::{TextEdit, Tx};
use rune_kit::{MenuState, NumberFieldState, SelectState};

use super::{Feature, Group, Pages};
use crate::app::{App, Confirm};
use crate::events::inert;
use crate::jobs::Load;
use crate::ui::icons;

mod data;
mod tools;
mod view;

use data::{Edit, Edits, Rule, Setting, Snapshot};

pub static FEATURE: Feature = Feature {
    id: "rules",
    title: "Rules",
    icon: &icons::RULES,
    group: Group::Manage,
    requires: &[
        &["rules", "catalog"],
        &["rules", "list"],
        &["rules", "show"],
    ],
    init,
    open,
    view: view::page,
    actions: Some(view::actions),
    badge: None,
};

pub struct Page {
    rules: Load<Snapshot>,
    selected: Option<String>,
    filter: Filter,
    score: NumberFieldState,
    /// `rules show` of one rule, by its id.
    definition: Load<(String, String)>,
    definition_open: bool,
    all_false_positives: bool,
    changes: Changes,
    tools: MenuState,
    report: Option<tools::Report>,
}

/// What the list shows. Empty text and choices show everything.
#[derive(Default)]
struct Filter {
    search: TextEdit,
    choices: [Choice; 3],
}

/// One filter select: the chosen option's id, empty for all.
#[derive(Default)]
struct Choice {
    id: String,
    select: SelectState,
}

const MAX_DEFINITION: usize = 64 * 1024;

const STATE: usize = 0;
const SEVERITY: usize = 1;
const CATEGORY: usize = 2;

/// Edits on their way to the files, oldest first.
#[derive(Default)]
struct Changes {
    /// In the files, not yet in the loaded rules.
    saved: Edits,
    /// Being written.
    saving: Option<Edits>,
    /// Made since that write began.
    waiting: Edits,
}

impl Changes {
    fn all(&self) -> impl Iterator<Item = &Edits> {
        [&self.saved]
            .into_iter()
            .chain(&self.saving)
            .chain([&self.waiting])
    }
}

impl Page {
    fn rule(&self, id: &str) -> Option<&Rule> {
        self.rules.value.as_ref()?.rule(id)
    }

    /// The rule's setting with the edits still being saved.
    fn setting(&self, rule: &Rule) -> Setting {
        self.changes.all().fold(rule.now, |setting, edits| {
            edits.rule(&rule.entry.id).on(setting)
        })
    }

    /// Whether the app's own file changes the rule, or is about to.
    fn is_changed(&self, rule: &Rule) -> bool {
        let pending = self
            .changes
            .all()
            .any(|edits| edits.rules.contains_key(&rule.entry.id));
        if pending {
            self.setting(rule) != rule.base
        } else {
            rule.changed
        }
    }

    fn community(&self) -> Option<bool> {
        let loaded = self.rules.value.as_ref()?.community.on;
        let pending = self.changes.all().filter_map(|edits| edits.community);
        Some(pending.last().unwrap_or(loaded))
    }

    fn is_shown(&self, rule: &Rule) -> bool {
        let [state, severity, category] = &self.filter.choices;
        let state = match state.id.as_str() {
            view::ON => self.setting(rule).enabled,
            view::OFF => !self.setting(rule).enabled,
            view::CHANGED => self.is_changed(rule),
            _ => true,
        };
        let is = |choice: &Choice, value: &str| choice.id.is_empty() || choice.id == value;
        state
            && is(
                severity,
                rule.severity.map_or("", |severity| severity.label()),
            )
            && is(category, view::category_id(rule))
            && rule.matches(&self.filter.search.text.to_lowercase())
    }
}

fn init(pages: &mut Pages) {
    pages.insert(Page {
        rules: Load::default(),
        selected: None,
        filter: Filter::default(),
        score: NumberFieldState::empty(),
        definition: Load::default(),
        definition_open: false,
        all_false_positives: false,
        changes: Changes::default(),
        tools: MenuState::new(),
        report: None,
    });
}

fn open(app: &mut App, _: &mut Tx) {
    load(app);
}

fn load(app: &mut App) {
    let Some(cli) = app.cli.clone() else { return };
    let environment = app.environment.clone();
    let ticket = app.page_mut::<Page>().rules.begin();
    app.spawn(
        move || data::load(&cli, &environment),
        move |app, result, tx| loaded(app, ticket, result, tx),
    );
}

fn loaded(app: &mut App, ticket: u64, result: Result<Snapshot, String>, tx: &mut Tx) {
    let page = app.page_mut::<Page>();
    let error = result.as_ref().err().cloned();
    page.rules.finish(ticket, result);
    if page.rules.is_loading() {
        return;
    }
    if let Some(error) = error {
        if page.rules.value.is_some() {
            app.fail(error, tx);
        }
        return;
    }
    // Edits saved after this load began start another one when they are done.
    if page.changes.saving.is_some() {
        return;
    }
    let saved = std::mem::take(&mut page.changes.saved);
    let refused = saved.rules.iter().find_map(|(id, edit)| {
        let rule = page.rule(id)?;
        let refused = edit.enabled == Some(true) && !rule.now.enabled;
        refused.then(|| rule.enabled_lock.clone())
    });
    if page.definition_open {
        load_definition(app);
    }
    if let Some(reason) = refused {
        app.fail(
            reason.unwrap_or_else(|| "The rule is still off.".to_owned()),
            tx,
        );
    }
}

/// Opens the page on one rule.
pub(super) fn show(app: &mut App, id: &str, tx: &mut Tx) {
    let page = app.page_mut::<Page>();
    if page.rule(id).is_none_or(|rule| !page.is_shown(rule)) {
        page.filter = Filter::default();
    }
    select(app, Some(id.to_owned()));
    app.open(FEATURE.id, tx);
    tx.scroll_into_view(view::row_key(id));
}

fn select(app: &mut App, id: Option<String>) {
    let page = app.page_mut::<Page>();
    if page.selected == id {
        return;
    }
    let score = id
        .as_deref()
        .and_then(|id| page.rule(id))
        .map(|rule| page.setting(rule).score as f64);
    page.score = NumberFieldState::new(score);
    page.definition_open = false;
    page.all_false_positives = false;
    page.selected = id;
}

fn toggle_definition(app: &mut App) {
    let page = app.page_mut::<Page>();
    page.definition_open = !page.definition_open;
    if page.definition_open {
        load_definition(app);
    }
}

fn load_definition(app: &mut App) {
    let page = app.page_mut::<Page>();
    let Some(id) = page.selected.clone() else {
        return;
    };
    let ticket = page.definition.begin();
    app.run(["rules", "show", &id.clone()], move |app, output, _| {
        let result = output.and_then(|output| output.text());
        app.page_mut::<Page>().definition.finish(
            ticket,
            result.map(|text| (id, inert(&text, MAX_DEFINITION))),
        );
    });
}

/// Turns a rule on or off, asking first when that hides something severe.
fn toggle(app: &mut App, id: &str) {
    let page = app.page::<Page>();
    let Some(rule) = page.rule(id).filter(|rule| rule.enabled_lock.is_none()) else {
        return;
    };
    let enabled = !page.setting(rule).enabled;
    let edit = Edit {
        enabled: Some(enabled),
        score: None,
    };
    if enabled || !rule.is_severe() {
        change_rule(app, id, edit);
        return;
    }
    let confirm = Confirm {
        title: "Turn off this rule?".into(),
        body: format!("Telltale will stop reporting “{}”.", rule.title()),
        action: "Turn off".into(),
        danger: true,
        run: {
            let id = id.to_owned();
            Rc::new(move |app, _| change_rule(app, &id, edit))
        },
    };
    app.ask(confirm);
}

fn set_score(app: &mut App, id: &str, score: u64) {
    let page = app.page::<Page>();
    let differs = |rule: &Rule| rule.score_lock.is_none() && page.setting(rule).score != score;
    if page.rule(id).is_some_and(differs) {
        let edit = Edit {
            enabled: None,
            score: Some(score),
        };
        change_rule(app, id, edit);
    }
}

/// Removes the app's own change to a rule.
fn reset(app: &mut App, id: &str) {
    let Some(base) = app.page::<Page>().rule(id).map(|rule| rule.base) else {
        return;
    };
    let edit = Edit {
        enabled: Some(base.enabled),
        score: Some(base.score),
    };
    change_rule(app, id, edit);
}

fn change_rule(app: &mut App, id: &str, edit: Edit) {
    let edits = Edits {
        rules: [(id.to_owned(), edit)].into(),
        community: None,
    };
    change(app, edits);
}

fn toggle_community(app: &mut App) {
    let page = app.page::<Page>();
    let (Some(on), Some(snapshot)) = (page.community(), &page.rules.value) else {
        return;
    };
    if snapshot.community.lock.is_some() {
        return;
    }
    let edits = Edits {
        community: Some(!on),
        ..Edits::default()
    };
    let hides_severe = snapshot
        .rules
        .iter()
        .any(|rule| rule.source == data::Source::Community && rule.is_severe());
    if on && hides_severe {
        app.ask(Confirm {
            title: "Turn off community rules?".into(),
            body: "Telltale will use only its core rules and your own.".into(),
            action: "Turn off".into(),
            danger: true,
            run: Rc::new(move |app, _| change(app, edits.clone())),
        });
    } else {
        change(app, edits);
    }
}

fn change(app: &mut App, edits: Edits) {
    app.page_mut::<Page>().changes.waiting.then(edits);
    save(app);
}

/// Saves what is waiting, one batch at a time, so the last change wins.
fn save(app: &mut App) {
    let Some(cli) = app.cli.clone() else { return };
    let environment = app.environment.clone();
    let page = app.page_mut::<Page>();
    if page.changes.saving.is_some() || page.changes.waiting.is_empty() {
        return;
    }
    let Some(snapshot) = &page.rules.value else {
        return;
    };
    let edits = std::mem::take(&mut page.changes.waiting);
    let own = data::own_of(snapshot, &edits);
    page.changes.saving = Some(edits.clone());
    app.save(
        move || data::save(&cli, &environment, &edits, &own),
        |app, result, tx| {
            let changes = &mut app.page_mut::<Page>().changes;
            let edits = changes.saving.take().unwrap_or_default();
            if result.is_ok() {
                changes.saved.then(edits);
            }
            if changes.waiting.is_empty() {
                if !changes.saved.is_empty() {
                    app.restart_monitor();
                }
                load(app);
            } else {
                save(app);
            }
            if let Err(error) = result {
                app.fail(error, tx);
            }
        },
    );
}

#[cfg(test)]
mod tests;
