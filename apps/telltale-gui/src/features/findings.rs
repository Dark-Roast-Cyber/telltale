//! Findings: what Telltale recorded, newest first, with one finding open
//! beside the list.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;
use std::sync::Arc;

use rune::prefs::Prefs;
use rune::{El, GrowthSpec, ScrollSpec, TextEdit, Tx, col, row};
use rune_kit::{
    Button, ButtonVariant, IconButton, IconButtonVariant, Kit, ScrollBar, Select, SelectOption,
    SelectState, TextInput, glyphs,
};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::{Feature, Group, Pages};
use crate::app::App;
use crate::events::{self, Events, Finding, Rules, Severity, Window};
use crate::ui::{self, icons};

mod detail;
mod export;
mod suppress;

pub static FEATURE: Feature = Feature {
    id: "findings",
    title: "Findings",
    icon: &icons::FINDINGS,
    group: Group::Monitor,
    requires: &[],
    init,
    open,
    view,
    actions: Some(export::action),
    badge: Some(badge),
};

/// The preference that holds when the user last looked at the findings.
const SEEN: &str = "findings_seen";
/// Below this width the open finding replaces the list.
const SPLIT_WIDTH: f32 = 720.0;
const LIST_WIDTH: f32 = 340.0;
const ROW_HEIGHT: f32 = 52.0;

/// Which severities the list shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(super) enum Severities {
    #[default]
    Any,
    /// High and critical.
    Urgent,
    Only(Severity),
}

impl Severities {
    fn all() -> impl Iterator<Item = Self> {
        [Self::Any, Self::Urgent]
            .into_iter()
            .chain(Severity::ALL.map(Self::Only))
    }

    fn label(self) -> &'static str {
        match self {
            Self::Any => "Any severity",
            Self::Urgent => "High and critical",
            Self::Only(severity) => severity.label(),
        }
    }

    fn admits(self, severity: Severity) -> bool {
        match self {
            Self::Any => true,
            Self::Urgent => severity >= Severity::High,
            Self::Only(only) => severity == only,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
struct Filter {
    severities: Severities,
    client: Option<String>,
    /// `None` for all time.
    window: Option<Window>,
    suppressed: bool,
}

/// What another page can ask this one to show.
pub(super) enum Target {
    Finding(String),
    Filter(Severities, Option<Window>),
}

/// Opens the page on `target`.
pub(super) fn show(app: &mut App, target: Target, tx: &mut Tx) {
    let page = app.page_mut::<Page>();
    page.search = TextEdit::default();
    match target {
        Target::Finding(id) => {
            page.filter = Filter::default();
            page.selected = Some(id);
        }
        Target::Filter(severities, window) => {
            page.filter = Filter {
                severities,
                window,
                ..Filter::default()
            };
            page.selected = None;
        }
    }
    app.open(FEATURE.id, tx);
}

type Shown = Rc<[Arc<Finding>]>;

#[derive(PartialEq, Eq)]
struct CacheKey {
    revision: u64,
    search: String,
    filter: Filter,
    /// A relative window moves with the clock.
    minute: i64,
}

#[derive(Default)]
pub struct Page {
    filter: Filter,
    search: TextEdit,
    severity_select: SelectState,
    client_select: SelectState,
    window_select: SelectState,
    selected: Option<String>,
    /// The "Details" part of an open finding.
    details: bool,
    cache: RefCell<Option<(CacheKey, Shown)>>,
    export: export::State,
    suppress: Option<suppress::Draft>,
}

impl Page {
    /// The findings the filter admits; kept until the events or the filter
    /// change.
    fn shown(&self, events: &Events) -> Shown {
        let key = CacheKey {
            revision: events.revision,
            search: self.search.text.trim().to_owned(),
            filter: self.filter.clone(),
            minute: self
                .filter
                .window
                .map_or(0, |_| OffsetDateTime::now_utc().unix_timestamp() / 60),
        };
        let mut cache = self.cache.borrow_mut();
        if let Some((cached, shown)) = &*cache
            && *cached == key
        {
            return Rc::clone(shown);
        }
        let start = self.filter.window.map(Window::start);
        let shown: Shown = events
            .findings()
            .take_while(|finding| start.is_none_or(|start| finding.at >= start))
            .filter(|finding| {
                (self.filter.suppressed || !finding.suppressed)
                    && self.filter.severities.admits(finding.severity)
                    && self
                        .filter
                        .client
                        .as_ref()
                        .is_none_or(|client| *client == finding.record.common().client)
                    && matches(finding, events.rules(), &key.search)
            })
            .map(Arc::clone)
            .collect();
        *cache = Some((key, Rc::clone(&shown)));
        shown
    }

    fn is_filtered(&self) -> bool {
        self.filter != Filter::default() || !self.search.text.trim().is_empty()
    }
}

/// Whether any text a person can see on the finding contains `search`.
fn matches(finding: &Finding, rules: &Rules, search: &str) -> bool {
    if search.is_empty() {
        return true;
    }
    let common = finding.record.common();
    let fold = rune_kit::search::Fold::default();
    let ids = finding.rule_ids.iter();
    let titles = ids.clone().filter_map(|id| rules.title(id));
    let evidence = common.evidence.iter();
    [common.client.as_str(), &common.session_id, &common.event_id]
        .into_iter()
        .chain(finding.tool())
        .chain(common.model.as_deref())
        .chain(titles)
        .chain(ids.chain(&finding.categories).map(String::as_str))
        .chain(evidence.map(|evidence| evidence.redacted_value.as_str()))
        .any(|text| fold.contains(text, search))
}

fn init(pages: &mut Pages) {
    pages.insert(Page::default());
}

fn open(app: &mut App, _: &mut Tx) {
    mark_seen(app);
    events::load_rules(app);
}

fn mark_seen(app: &mut App) {
    if let Ok(now) = OffsetDateTime::now_utc().format(&Rfc3339) {
        let _ = app.prefs.set(SEEN, &now);
    }
}

fn seen(prefs: &Prefs) -> Option<OffsetDateTime> {
    let saved: String = prefs.get(SEEN)?;
    OffsetDateTime::parse(&saved, &Rfc3339).ok()
}

/// High and critical findings reported since the user last looked.
fn badge(app: &App) -> Option<String> {
    let seen = seen(&app.prefs);
    let unseen = app
        .events
        .findings()
        .filter(|finding| finding.is_urgent() && seen.is_none_or(|seen| finding.observed > seen))
        .count();
    match unseen {
        0 => None,
        1..100 => Some(unseen.to_string()),
        _ => Some("99+".into()),
    }
}

fn select(app: &mut App, id: Option<String>) {
    mark_seen(app);
    app.page_mut::<Page>().selected = id;
}

fn view(app: &App, k: &Kit, layer: &mut Vec<El>) -> El {
    let page = app.page::<Page>();
    export::dialogs(app, k, layer);
    if let Some(draft) = &page.suppress {
        suppress::dialog(draft, k, layer);
    }
    if !app.events.ready {
        return ui::reading_events(app, k);
    }
    if app.events.findings().len() == 0 {
        return ui::empty(
            k,
            "No findings",
            "Risky agent activity shows up here.",
            Some(scan_button(app, k)),
        );
    }
    let selected = page
        .selected
        .as_deref()
        .and_then(|id| app.events.finding(id));
    let wide =
        rune::memo::layout_with("findings-body", |rect| rect[2] >= SPLIT_WIDTH).unwrap_or(true);
    let mut body = row().key("findings-body").w_full().grow(1.0).min_h(0.0);
    if selected.is_some() {
        body = body.on_escape(|app: &mut App, _| select(app, None));
    }
    if wide || selected.is_none() {
        let list = col()
            .key("findings-list-pane")
            .h_full()
            .min_w(0.0)
            .child(filters(app, k, layer))
            .child(list(app, k));
        body = body.child(if selected.is_some() {
            list.w(LIST_WIDTH)
        } else {
            list.grow(1.0)
        });
    }
    if let Some(finding) = selected {
        if wide {
            body = body.child(
                rune::el()
                    .w(1.0)
                    .h_full()
                    .fill(k.c.border_weak)
                    .a11y_hidden(),
            );
        }
        body = body.child(detail::pane(app, k, finding, wide));
    }
    body
}

fn scan_button(app: &App, k: &Kit) -> El {
    Button::new(if app.scanning {
        "Scanning\u{2026}"
    } else {
        "Scan now"
    })
    .disabled(app.scanning)
    .on_press(|app: &mut App, tx: &mut Tx| app.scan(tx))
    .build(k)
    .key("scan-now")
}

fn filters(app: &App, k: &Kit, layer: &mut Vec<El>) -> El {
    let page = app.page::<Page>();
    let filter = &page.filter;
    let search = TextInput::new(&page.search)
        .label("Search findings")
        .placeholder("Search")
        .leading_icon(&glyphs::SEARCH)
        .width(None)
        .on_edit(|app: &mut App| &mut app.page_mut::<Page>().search)
        .build(k)
        .key("findings-search")
        .w_full();

    let severity = Severities::all()
        .zip(0..)
        .map(|(severities, index): (_, usize)| {
            SelectOption::new(index.to_string(), severities.label())
        });
    let current = Severities::all().position(|other| other == filter.severities);
    let severity = Select::options("findings-severity", severity)
        .label("Severity")
        .current(current.map(|index| index.to_string()).as_deref())
        .open_state(&page.severity_select, |app: &mut App| {
            &mut app.page_mut::<Page>().severity_select
        })
        .on_choose(|app: &mut App, id, _| {
            let chosen = id
                .parse()
                .ok()
                .and_then(|index| Severities::all().nth(index));
            app.page_mut::<Page>().filter.severities = chosen.unwrap_or_default();
        })
        .build(k, layer);

    let mut clients: BTreeSet<&str> = app
        .events
        .findings()
        .map(|finding| finding.record.common().client.as_str())
        .collect();
    clients.extend(filter.client.as_deref());
    let client = std::iter::once(SelectOption::new("", "Any agent")).chain(
        clients
            .into_iter()
            .map(|client| SelectOption::new(client, events::inert_line(client))),
    );
    let client = Select::options("findings-client", client)
        .label("Agent")
        .current(Some(filter.client.as_deref().unwrap_or_default()))
        .open_state(&page.client_select, |app: &mut App| {
            &mut app.page_mut::<Page>().client_select
        })
        .on_choose(|app: &mut App, id, _| {
            app.page_mut::<Page>().filter.client = (!id.is_empty()).then(|| id.to_owned());
        })
        .build(k, layer);

    let windows = std::iter::once(SelectOption::new("", "All time"))
        .chain(Window::ALL.map(|window| SelectOption::new(window.label(), window.label())));
    let window = Select::options("findings-window", windows)
        .label("Time")
        .current(Some(filter.window.map_or("", Window::label)))
        .open_state(&page.window_select, |app: &mut App| {
            &mut app.page_mut::<Page>().window_select
        })
        .on_choose(|app: &mut App, id, _| {
            app.page_mut::<Page>().filter.window =
                Window::ALL.into_iter().find(|window| window.label() == id);
        })
        .build(k, layer);

    let mut choices = row()
        .gap(4.0)
        .center_y()
        .child(severity)
        .child(client)
        .child(window);
    if filter.suppressed || app.events.findings().any(|finding| finding.suppressed) {
        let (icon, label) = if filter.suppressed {
            (&glyphs::EYE, "Hide suppressed")
        } else {
            (&glyphs::EYE_OFF, "Show suppressed")
        };
        choices = choices.child(
            IconButton::new(icon)
                .variant(IconButtonVariant::Ghost)
                .label(label)
                .help(label)
                .on_press(|app: &mut App| {
                    let filter = &mut app.page_mut::<Page>().filter;
                    filter.suppressed = !filter.suppressed;
                })
                .build(k)
                .key("findings-suppressed"),
        );
    }
    row()
        .key("findings-filters")
        .w_full()
        .flex_wrap()
        .px(12.0)
        .py(8.0)
        .gap(8.0)
        .center_y()
        .child(rune::el().grow(1.0).min_w(160.0).child(search))
        .child(choices)
}

fn list(app: &App, k: &Kit) -> El {
    let page = app.page::<Page>();
    let shown = page.shown(&app.events);
    if shown.is_empty() {
        let clear = page.is_filtered().then(|| {
            Button::new("Clear filters")
                .variant(ButtonVariant::Neutral)
                .on_press(|app: &mut App| {
                    let page = app.page_mut::<Page>();
                    page.filter = Filter::default();
                    page.search = TextEdit::default();
                })
                .build(k)
                .key("findings-clear")
        });
        return ui::empty(k, "No matches", "No finding fits these filters.", clear);
    }
    let (keys, rows, kit) = (Rc::clone(&shown), Rc::clone(&shown), k.clone());
    let rows = col()
        .key("findings-rows")
        .role("listbox")
        .label("Findings")
        .w_full()
        .px(8.0)
        .pb(8.0)
        .focus_group()
        .reveal_selected(true)
        .growth(GrowthSpec::default())
        .virtual_rows_key_with(
            shown.len(),
            ROW_HEIGHT,
            move |_: &App, index, key| key(keys[index].id()),
            move |app: &App, index| finding_row(app, &kit, &rows[index]),
        )
        .virtual_selected_row(page.selected.as_deref())
        // At the top, new findings come into view; further down nothing moves.
        .scroll_anchor_off_top();
    col()
        .key("findings-list")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .child(rows)
        .scroll_bar(k)
}

fn finding_row(app: &App, k: &Kit, finding: &Arc<Finding>) -> El {
    let selected = app.page::<Page>().selected.as_deref() == Some(finding.id());
    let id = finding.id().to_owned();
    ui::finding(k, finding, app.events.rules())
        .key(finding.id().to_owned())
        .role("option")
        .focusable(true)
        .focus_selected(selected)
        .min_h(ROW_HEIGHT)
        .px(10.0)
        .radius(k.radius.md)
        .fill(if selected {
            k.c.layer_02
        } else {
            rune::Color::TRANSPARENT
        })
        .hover(k.c.hover)
        .on_press(move |app: &mut App| select(app, Some(id.clone())))
}

#[cfg(test)]
mod tests;
