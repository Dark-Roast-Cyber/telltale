//! The list, the details beside it, and the title bar's controls.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::rc::Rc;

use rune::{El, GrowthSpec, ScrollSpec, Tx, col, icon, row, text};
use rune_kit::{
    Button, ButtonVariant, Collapsible, Kit, Menu, MenuItem, NumberField, ScrollBar, Select,
    SelectOption, Switch, glyphs,
};

use super::data::{Rule, Snapshot, Source};
use super::{CATEGORY, Page, SEVERITY, STATE, tools};
use crate::app::App;
use crate::events::{Severity, inert_line};
use crate::ui::{self, GAP};

pub const ON: &str = "on";
pub const OFF: &str = "off";
pub const CHANGED: &str = "changed";
/// The category filter's id for chains, which have none.
const CHAIN: &str = "-";
const MAX_SCORE: u64 = 100;

pub fn row_key(id: &str) -> String {
    format!("rule-{id}")
}

pub fn category_id(rule: &Rule) -> &str {
    rule.entry.category.as_deref().unwrap_or(CHAIN)
}

/// "secret_access" as "Secret access".
fn category_name(id: &str) -> String {
    if id == CHAIN {
        return "Chain".into();
    }
    ui::words(id)
}

pub fn page(app: &App, k: &Kit, layer: &mut Vec<El>) -> El {
    let page = app.page::<Page>();
    if let Some(report) = &page.report {
        tools::dialog(report, k, layer);
    }
    let snapshot = match (&page.rules.value, &page.rules.error) {
        (Some(snapshot), _) => snapshot,
        (None, Some(error)) if !page.rules.is_loading() => return ui::failed(k, error),
        (None, _) => return ui::loading(k),
    };
    let shown: Rc<[String]> = snapshot
        .rules
        .iter()
        .filter(|rule| page.is_shown(rule))
        .map(|rule| rule.entry.id.clone())
        .collect();
    let narrow = is_narrow(page, k);
    let list = col()
        .child(filters(page, snapshot, k, layer, narrow))
        .child(list(k, shown));
    let detail = page.selected.as_deref();
    let detail = detail.map(|id| details(page, id, k, ui::is_wide(k, "rules-body")));
    ui::split(k, "rules-body", list, detail, |app| {
        super::select(app, None)
    })
}

fn is_narrow(page: &Page, k: &Kit) -> bool {
    page.selected.is_some() || !ui::is_wide(k, "rules-body")
}

fn filters(page: &Page, snapshot: &Snapshot, k: &Kit, layer: &mut Vec<El>, narrow: bool) -> El {
    let search = ui::search("Search rules", &page.filter.search)
        .on_edit(|app: &mut App| &mut app.page_mut::<Page>().filter.search)
        .build(k)
        .key("rules-search");
    let states = [(ON, "On"), (OFF, "Off"), (CHANGED, "Changed")];
    let states = states.map(|(id, label)| (id.to_owned(), label.to_owned()));
    let severities = Severity::ALL
        .into_iter()
        .filter(|severity| {
            let mut rules = snapshot.rules.iter();
            rules.any(|rule| rule.severity == Some(*severity))
        })
        .map(|severity| (severity.label().to_owned(), severity.label().to_owned()));
    let categories: BTreeSet<_> = snapshot
        .rules
        .iter()
        .map(|rule| {
            (
                category_name(category_id(rule)),
                category_id(rule).to_owned(),
            )
        })
        .collect();
    let categories = categories.into_iter().map(|(label, id)| (id, label));
    let menus = [
        filter(page, STATE, "Any state", states, k, layer),
        filter(page, SEVERITY, "Any severity", severities, k, layer),
        filter(page, CATEGORY, "Any category", categories, k, layer),
    ];
    ui::filters(search, menus, narrow)
}

fn filter(
    page: &Page,
    index: usize,
    any: &str,
    options: impl IntoIterator<Item = (String, String)>,
    k: &Kit,
    layer: &mut Vec<El>,
) -> El {
    let choice = &page.filter.choices[index];
    let options = [(String::new(), any.to_owned())]
        .into_iter()
        .chain(options)
        .map(|(id, label)| SelectOption::new(id, label));
    Select::options(format!("rules-filter-{index}"), options)
        .label(any)
        .current(Some(&choice.id))
        .open_state(&choice.select, move |app: &mut App| {
            &mut app.page_mut::<Page>().filter.choices[index].select
        })
        .on_choose(move |app: &mut App, id: &str, _: &mut Tx| {
            app.page_mut::<Page>().filter.choices[index].id = id.to_owned();
        })
        .build(k, layer)
}

fn list(k: &Kit, shown: Rc<[String]>) -> El {
    if shown.is_empty() {
        let clear = Button::new("Clear filters")
            .variant(ButtonVariant::Neutral)
            .on_press(|app: &mut App| app.page_mut::<Page>().filter = Default::default())
            .build(k)
            .key("rules-clear");
        return ui::empty(
            k,
            "No rules match",
            "Try another word or filter.",
            Some(clear),
        );
    }
    let (ids, kit) = (Rc::clone(&shown), k.clone());
    let rows = col()
        .key("rules-rows")
        .role("list")
        .label("Rules")
        .w_full()
        .focus_group()
        .growth(GrowthSpec::default())
        .virtual_rows(
            shown.len(),
            k.text_size(ui::TWO_LINES),
            move |_: &App, index| Cow::Owned(row_key(&ids[index])),
            move |app: &App, index| rule_row(app.page::<Page>(), &shown[index], &kit),
        );
    col()
        .key("rules-scroll")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .px(ui::NEAR)
        .pb(ui::NEAR)
        .scroll(ScrollSpec::default())
        .child(rows)
        .scroll_bar(k)
}

fn rule_row(page: &Page, id: &str, k: &Kit) -> El {
    let Some(rule) = page.rule(id) else {
        return col().key(row_key(id));
    };
    let on = page.setting(rule).enabled;
    let end = match on {
        false => "Off",
        true if page.is_changed(rule) => "Changed",
        true => "",
    };
    let entry = ui::Entry {
        title: rule.title().to_owned(),
        ink: if on { k.c.text_base } else { k.c.text_faint },
        severity: rule.severity,
        about: category_name(category_id(rule)),
        code: None,
        end,
    };
    let row = entry.build(k, is_narrow(page, k));
    let open = id.to_owned();
    ui::selectable(k, row, page.selected.as_deref() == Some(id))
        .key(row_key(id))
        .role("listitem")
        .on_press(move |app: &mut App| super::select(app, Some(open.clone())))
}

/// The rule's switch, or a locked one that says what decides instead.
fn rule_switch(page: &Page, rule: &Rule, k: &Kit) -> El {
    let id = rule.entry.id.clone();
    let switch = Switch::new(page.setting(rule).enabled)
        .key(format!("rule-switch-{id}"))
        .label(rule.title())
        .hide_label();
    match &rule.enabled_lock {
        Some(reason) => switch.disabled(true).build(k).help(reason.clone()),
        None => switch
            .on_toggle(move |app: &mut App| super::toggle(app, &id))
            .build(k),
    }
}

fn details(page: &Page, id: &str, k: &Kit, wide: bool) -> El {
    let close = ui::close_detail(k, wide, |app| super::select(app, None)).key("rule-close");
    let Some(rule) = page.rule(id) else {
        return col()
            .key("rule-details")
            .grow(1.0)
            .min_w(0.0)
            .h_full()
            .child(row().w_full().justify_end().padding(ui::NEAR).child(close))
            .child(ui::empty(k, "This rule is not loaded", id, None));
    };
    let entry = &rule.entry;
    let mut kind = row().gap(ui::NEAR).center_y();
    if let Some(severity) = rule.severity {
        kind = kind.child(ui::severity(k, severity));
    }
    let category = category_name(category_id(rule));
    let kind = kind.child(ui::small(k, category));
    let title = rule.title().to_owned();
    let mut body = col()
        .w_full()
        .gap(GAP)
        .child(ui::detail_head(k, title, kind, close, wide))
        .child(ui::field(k, "What it looks for", &entry.explanation));
    if !entry.when_all_categories.is_empty() {
        let names = entry.when_all_categories.iter();
        let names: Vec<_> = names.map(|id| category_name(id)).collect();
        body = body.child(ui::field(k, "Needs all of", &names.join("\n")));
    }
    if !entry.when_all_rule_ids.is_empty() {
        let links = entry.when_all_rule_ids.iter().map(|id| {
            let label = page.rule(id).map_or(id.as_str(), Rule::title);
            let target = id.clone();
            ui::link(label)
                .wrap()
                .on_press(move |app: &mut App, tx: &mut Tx| super::show(app, &target, tx))
                .build(k)
                .key(format!("rule-part-{id}"))
        });
        body = body.child(links_field(k, "Needs all of", links));
    }
    if let Some((first, more)) = entry.falsepositives.split_first() {
        body = body.child(false_positives(page, k, first, more));
    }
    body = body.child(controls(page, rule, k));
    let techniques: Vec<_> = entry
        .attack_techniques
        .iter()
        .chain(&entry.atlas_tags)
        .map(|id| id.strip_prefix("atlas:").unwrap_or(id))
        .collect();
    let mut facts = ui::facts("rule-facts");
    if !techniques.is_empty() {
        facts = facts.item_el("Techniques", ui::value(k, techniques.join(", ")));
    }
    let source = match &rule.source {
        Source::Core => "Core rules",
        Source::Community => "Community rules",
        Source::Package(name) | Source::File(name) => name,
    };
    let facts = facts
        .item_el("Source", ui::value(k, source))
        .item_el("Rule ID", ui::value(k, id));
    body = body.child(facts.build(k));
    if !entry.references.is_empty() {
        let links = entry.references.iter().enumerate();
        let links = links.map(|(index, url)| reference(k, index, url));
        body = body.child(links_field(k, "References", links));
    }
    // A new rule starts at its top.
    let body = body.max_w(ui::READABLE).child(definition(page, id, k));
    col()
        .key("rule")
        .role("region")
        .label("Rule")
        .grow(1.0)
        .min_w(0.0)
        .h_full()
        .child(ui::pane(k, &format!("rule-details-{id}"), body))
}

/// They can be long, and one is enough to see what they are about.
fn false_positives(page: &Page, k: &Kit, first: &str, more: &[String]) -> El {
    let known = if page.all_false_positives {
        [&[first.to_owned()], more].concat().join("\n\n")
    } else {
        first.to_owned()
    };
    let field = ui::field(k, "Known false positives", &known);
    if more.is_empty() || page.all_false_positives {
        return field;
    }
    let show = ui::link(format!("Show {} more", more.len()))
        .on_press(|app: &mut App| app.page_mut::<Page>().all_false_positives = true)
        .build(k)
        .key("rule-more");
    field.items_start().child(show)
}

fn controls(page: &Page, rule: &Rule, k: &Kit) -> El {
    let id = &rule.entry.id;
    let setting = page.setting(rule);
    let state = rule.enabled_lock.as_deref().unwrap_or_default();
    let switch = rule_switch(page, rule, k);
    let target = id.clone();
    let score = NumberField::new(&page.score)
        .label("Score")
        .controlled_value(Some(setting.score as f64))
        .range(0.0..=MAX_SCORE.max(setting.score).max(rule.base.score) as f64)
        .step(5.0)
        .integer()
        .allow_empty(false)
        .stepper(true)
        .width(Some(k.text_size(112.0)))
        .disabled(rule.score_lock.is_some())
        .on_edit(|app: &mut App| &mut app.page_mut::<Page>().score)
        .on_commit(move |app: &mut App, value| {
            if let Some(value) = value {
                super::set_score(app, &target, value as u64);
            }
        })
        .build(k)
        .key("rule-score");
    let about = match &rule.score_lock {
        Some(reason) => reason.clone(),
        None if setting.score != rule.base.score => format!("Default {}", rule.base.score),
        None => "Added to a session's risk".into(),
    };
    let mut rows = vec![
        ui::setting(k, "Use this rule", state, switch),
        ui::setting(k, "Score", &about, score),
    ];
    if page.is_changed(rule) {
        let id = id.clone();
        let reset = Button::new("Reset to default")
            .variant(ButtonVariant::Neutral)
            .on_press(move |app: &mut App| super::reset(app, &id))
            .build(k)
            .key("rule-reset");
        rows.push(ui::setting(k, "Changed here", "", reset));
    }
    ui::section(k, "", rows)
}

fn links_field(k: &Kit, label: &str, links: impl Iterator<Item = El>) -> El {
    col()
        .w_full()
        .gap(ui::HAIR)
        .items_start()
        .child(ui::small(k, label))
        .children(links)
}

/// Rules can come from others, so only a web page opens, and only when its whole
/// address can be read as it is: a short form could hide whose page it is.
fn reference(k: &Kit, index: usize, url: &str) -> El {
    let shown = inert_line(url);
    let Some(shown) = shown.strip_prefix("https://").filter(|_| shown == url) else {
        return text(shown)
            .font(k.ty.ui)
            .color(k.c.text_muted)
            .wrap_anywhere()
            .selectable(true);
    };
    let target = url.to_owned();
    ui::link(shown)
        .wrap_anywhere()
        .on_press(move |app: &mut App, tx: &mut Tx| {
            if tx.open_url(&target).is_err() {
                app.fail("This link could not be opened.", tx);
            }
        })
        .build(k)
        .key(format!("rule-reference-{index}"))
}

fn definition(page: &Page, id: &str, k: &Kit) -> El {
    let load = &page.definition;
    let shown = load.value.as_ref().filter(|(shown, _)| shown == id);
    let content = match (shown, &load.error) {
        (Some((_, definition)), _) => ui::code(k, "rule-definition-text", definition.trim_end()),
        (None, Some(error)) if !load.is_loading() => ui::field(k, "Not available", error),
        _ => ui::loading(k),
    };
    let mut disclosure = Collapsible::new("Definition", page.definition_open)
        .key("rule-definition")
        .ghost()
        .arrow_always()
        .on_toggle(super::toggle_definition);
    if page.definition_open {
        disclosure = disclosure.child(content);
    }
    disclosure.build(k)
}

/// Community rules and the tools, in the title bar.
pub fn actions(app: &App, k: &Kit, layer: &mut Vec<El>) -> El {
    let page = app.page::<Page>();
    let mut bar = row().gap(ui::INSET).center_y();
    // Where the switch would be cut off it is in the menu.
    let least = k.text_size(440.0);
    let fits = rune::memo::layout_with("rules-body", move |rect| rect[2] >= least).unwrap_or(true);
    let snapshot = page.rules.value.as_ref();
    let community = page
        .community()
        .zip(snapshot.map(|snapshot| &snapshot.community.lock));
    if let (true, Some((on, lock))) = (fits, community) {
        let switch = Switch::new(on)
            .key("rules-community")
            .label("Community rules");
        bar = bar.child(match lock {
            Some(reason) => switch.disabled(true).build(k).help(reason.clone()),
            None => switch.on_toggle(super::toggle_community).build(k),
        });
    }
    let trigger = Button::new("Tools")
        .variant(ButtonVariant::Ghost)
        .trailing(icon(&glyphs::CHEVRON_DOWN, k.text_size(ui::ICON_SMALL)).color(k.c.icon_muted))
        .expanded(page.tools.is_open())
        .build(k)
        .key("rules-tools");
    let mut menu = Menu::new("rules-tools-menu")
        .label("Tools")
        .trigger(trigger)
        .open_state(&page.tools, |app: &mut App| {
            &mut app.page_mut::<Page>().tools
        })
        .item(
            MenuItem::new("Check rules")
                .key("rules-check")
                .on_select_tx(tools::check),
        )
        .item(
            MenuItem::new("Test a Codex session…")
                .key("rules-test")
                .on_select_tx(|_: &mut App, tx| tools::test_file(tx)),
        )
        .item(
            MenuItem::new("Export defaults…")
                .key("rules-export")
                .on_select_tx(|_: &mut App, tx| tools::export(tx)),
        );
    if let (false, Some((on, lock))) = (fits, community) {
        let item = MenuItem::new("Community rules")
            .key("rules-community")
            .checked(on)
            .disabled(lock.is_some())
            .on_select_tx(|app: &mut App, _: &mut Tx| super::toggle_community(app));
        menu = menu.item(item);
    }
    bar.child(menu.build(k, layer))
}
