//! The list, the details beside it, and the title bar's controls.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::rc::Rc;

use rune::{El, GrowthSpec, ScrollSpec, Tx, col, icon, row, text};
use rune_kit::shell::SplitPane;
use rune_kit::{
    Button, ButtonVariant, Collapsible, IconButton, IconButtonVariant, Kit, Link, ListRow, Menu,
    MenuItem, NumberField, ScrollBar, Select, SelectOption, Switch, TextInput, glyphs,
};

use super::data::{Rule, Snapshot, Source};
use super::{CATEGORY, Page, SEVERITY, STATE, tools};
use crate::app::App;
use crate::events::Severity;
use crate::ui::{self, GAP};

pub const ON: &str = "on";
pub const OFF: &str = "off";
pub const CHANGED: &str = "changed";
/// The category filter's id for chains, which have none.
const CHAIN: &str = "-";
const ROW: f32 = 52.0;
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
    let words = id.replace('_', " ").replace("mcp", "MCP");
    let mut letters = words.chars();
    letters
        .next()
        .map(|first| first.to_uppercase().chain(letters).collect())
        .unwrap_or_default()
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
    let list = list(k, shown);
    let content = match &page.selected {
        None => list,
        Some(id) => SplitPane::horizontal(page.split, list, details(page, id, k))
            .key("rules-split")
            .label("Resize details")
            .min_sizes(320.0, 340.0)
            .overlay_below(680.0)
            .overlay_scrim(k.c.scrim)
            .on_overlay_dismiss(|app: &mut App| super::select(app, None))
            .on_change(|app: &mut App, split| app.page_mut::<Page>().split = split)
            .build(k),
    };
    col()
        .key("rules")
        .w_full()
        .h_full()
        .child(filters(page, snapshot, k, layer))
        .child(col().w_full().grow(1.0).min_h(0.0).child(content))
}

fn filters(page: &Page, snapshot: &Snapshot, k: &Kit, layer: &mut Vec<El>) -> El {
    let mut search = TextInput::new(&page.filter.search)
        .label("Search rules")
        .placeholder("Search")
        .leading_icon(&glyphs::SEARCH)
        .width(None)
        .on_edit(|app: &mut App| &mut app.page_mut::<Page>().filter.search);
    if !page.filter.search.text.is_empty() {
        search = search.clear_button();
    }
    let search = search.build(k).key("rules-search");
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
    row()
        .w_full()
        .flex_wrap()
        .center_y()
        .px(GAP)
        .py(12.0)
        .gap(8.0)
        .child(col().grow(1.0).min_w(120.0).max_w(360.0).child(search))
        .child(filter(page, STATE, "Any state", states, k, layer))
        .child(filter(page, SEVERITY, "Any severity", severities, k, layer))
        .child(filter(page, CATEGORY, "Any category", categories, k, layer))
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
        .w_full()
        .growth(GrowthSpec::default())
        .virtual_rows(
            shown.len(),
            ROW,
            move |_: &App, index| Cow::Owned(row_key(&ids[index])),
            move |app: &App, index| rule_row(app.page::<Page>(), &shown[index], &kit),
        );
    col()
        .key("rules-list")
        .w_full()
        .h_full()
        .min_h(0.0)
        .px(8.0)
        .pb(8.0)
        .scroll(ScrollSpec::default())
        .child(rows)
        .scroll_bar(k)
}

fn rule_row(page: &Page, id: &str, k: &Kit) -> El {
    let Some(rule) = page.rule(id) else {
        return col().key(row_key(id));
    };
    let category = category_name(category_id(rule));
    let about = match rule.severity {
        Some(severity) => format!("{} · {category}", severity.label()),
        None => category,
    };
    let on = page.setting(rule).enabled;
    let dot = rule
        .severity
        .map_or(k.c.border_base, |severity| ui::severity_color(k, severity));
    let (title, faint) = (rule.title().to_owned(), k.c.text_faint);
    let open = id.to_owned();
    ListRow::new(rule.title())
        .key(row_key(id))
        .leading(ui::dot(dot))
        .title_with(move |font, ink| {
            text(title)
                .font(font)
                .color(if on { ink } else { faint })
                .truncate()
        })
        .description(about)
        .selected(page.selected.as_deref() == Some(id))
        .trailing(rule_switch(page, rule, "rule-switch", k))
        .on_press(move |app: &mut App| super::select(app, Some(open.clone())))
        .build(k)
}

/// The rule's switch, or a locked one that says what decides instead.
fn rule_switch(page: &Page, rule: &Rule, key: &str, k: &Kit) -> El {
    let id = rule.entry.id.clone();
    let switch = Switch::new(page.setting(rule).enabled)
        .key(format!("{key}-{id}"))
        .label(rule.title())
        .hide_label();
    match &rule.enabled_lock {
        Some(reason) => switch.disabled(true).build(k).help(reason.clone()),
        None => switch
            .on_toggle(move |app: &mut App| super::toggle(app, &id))
            .build(k),
    }
}

fn details(page: &Page, id: &str, k: &Kit) -> El {
    let close = IconButton::new(&glyphs::CLOSE)
        .variant(IconButtonVariant::Ghost)
        .help("Close details")
        .on_press(|app: &mut App| super::select(app, None))
        .build(k)
        .key("rule-close");
    let Some(rule) = page.rule(id) else {
        return col()
            .key("rule-details")
            .w_full()
            .h_full()
            .fill(k.c.page)
            .child(row().w_full().justify_end().padding(8.0).child(close))
            .child(ui::empty(k, "This rule is not loaded", id, None));
    };
    let entry = &rule.entry;
    let mut kind = row().gap(8.0).center_y();
    if let Some(severity) = rule.severity {
        kind = kind.child(ui::severity(k, severity));
    }
    let category = category_name(category_id(rule));
    let kind = kind.child(text(category).font(k.ty.small).color(k.c.text_faint));
    let title = col()
        .grow(1.0)
        .min_w(0.0)
        .gap(4.0)
        .child(
            text(rule.title().to_owned())
                .role("heading")
                .font(k.ty.body_medium)
                .color(k.c.text_base)
                .wrap(),
        )
        .child(kind);
    let mut body = col()
        .w_full()
        .gap(GAP)
        .child(row().w_full().gap(8.0).child(title).child(close))
        .child(controls(page, rule, k))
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
            Link::new(label)
                .wrap()
                .on_press(move |app: &mut App, tx: &mut Tx| super::show(app, &target, tx))
                .build(k)
                .key(format!("rule-part-{id}"))
        });
        body = body.child(links_field(k, "Needs all of", links));
    }
    if !entry.falsepositives.is_empty() {
        let known = entry.falsepositives.join("\n");
        body = body.child(ui::field(k, "Known false positives", &known));
    }
    let techniques: Vec<_> = entry
        .attack_techniques
        .iter()
        .chain(&entry.atlas_tags)
        .map(|id| id.strip_prefix("atlas:").unwrap_or(id))
        .collect();
    if !techniques.is_empty() {
        body = body.child(ui::field(k, "Techniques", &techniques.join(", ")));
    }
    let source = match &rule.source {
        Source::Core => "Core rules",
        Source::Community => "Community rules",
        Source::Package(name) | Source::File(name) => name,
    };
    body = body
        .child(ui::field(k, "Source", source))
        .child(ui::field(k, "Rule ID", id));
    if !entry.references.is_empty() {
        let links = entry.references.iter().enumerate();
        let links = links.map(|(index, url)| reference(k, index, url));
        body = body.child(links_field(k, "References", links));
    }
    ui::page(k, "rule-details", body.child(definition(page, id, k))).fill(k.c.page)
}

fn controls(page: &Page, rule: &Rule, k: &Kit) -> El {
    let id = &rule.entry.id;
    let setting = page.setting(rule);
    let state = rule.enabled_lock.as_deref().unwrap_or_default();
    let switch = rule_switch(page, rule, "rule-detail-switch", k);
    let target = id.clone();
    let score = NumberField::new(&page.score)
        .label("Score")
        .controlled_value(Some(setting.score as f64))
        .range(0.0..=MAX_SCORE.max(setting.score).max(rule.base.score) as f64)
        .step(5.0)
        .integer()
        .allow_empty(false)
        .stepper(true)
        .width(Some(112.0))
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
        None => "Added to a session’s risk".into(),
    };
    let mut rows = vec![
        ui::setting(k, "Report this", state, switch),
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
    let label = text(label.to_owned())
        .font(k.ty.small)
        .color(k.c.text_faint);
    col()
        .w_full()
        .gap(4.0)
        .items_start()
        .child(label)
        .children(links)
}

/// Rules can come from others, so only web pages open.
fn reference(k: &Kit, index: usize, url: &str) -> El {
    let Some(shown) = url.strip_prefix("https://") else {
        return text(url.to_owned())
            .font(k.ty.ui)
            .color(k.c.text_muted)
            .wrap_anywhere()
            .selectable(true);
    };
    let target = url.to_owned();
    Link::new(shown)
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
    let mut bar = row().gap(12.0).center_y();
    if let (Some(on), Some(snapshot)) = (page.community(), &page.rules.value) {
        let switch = Switch::new(on)
            .key("rules-community")
            .label("Community rules");
        bar = bar.child(match &snapshot.community.lock {
            Some(reason) => switch.disabled(true).build(k).help(reason.clone()),
            None => switch.on_toggle(super::toggle_community).build(k),
        });
    }
    let trigger = Button::new("Tools")
        .variant(ButtonVariant::Ghost)
        .trailing(icon(&glyphs::CHEVRON_DOWN, 14.0).color(k.c.icon_muted))
        .expanded(page.tools.is_open())
        .build(k)
        .key("rules-tools");
    let menu = Menu::new("rules-tools-menu")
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
            MenuItem::new("Test a file…")
                .key("rules-test")
                .on_select_tx(|_: &mut App, tx| tools::test_file(tx)),
        )
        .item(
            MenuItem::new("Export defaults…")
                .key("rules-export")
                .on_select_tx(|_: &mut App, tx| tools::export(tx)),
        );
    bar.child(menu.build(k, layer))
}
