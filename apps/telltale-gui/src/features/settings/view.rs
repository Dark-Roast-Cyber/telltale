//! What the settings page looks like.

use rune::{ColorScheme, El, Tx, col, row, text};
use rune_kit::{
    Button, ButtonVariant, ControlSize, Kit, Link, NumberField, SegmentedControl, Select,
    SelectAppearance, SelectOption, Switch, TextInput, glyphs,
};
use serde_json::Value;

use super::data::{Outputs, Queue, Setting, Settings, Sink, SinkQueue};
use super::{Control, Page, Tab, catalog, control};
use crate::app::{self, App};
use crate::features::FEATURES;
use crate::ui;

const REPOSITORY: &str = env!("CARGO_PKG_REPOSITORY");
/// Pages that always show in the sidebar.
const FIXED: [&str; 2] = ["overview", "settings"];

pub fn page(app: &App, k: &Kit, layer: &mut Vec<El>) -> El {
    let page = app.page::<Page>();
    let body = match page.tab {
        Tab::Telltale => telltale(page, k, layer),
        Tab::Outputs => outputs(app, page, k),
        Tab::App => scroll(k, "settings-app", app_sections(app, k)),
    };
    col().w_full().h_full().child(header(page, k)).child(body)
}

fn scroll(k: &Kit, key: &str, sections: Vec<El>) -> El {
    ui::page(k, key, col().gap(ui::SECTION).children(sections))
}

fn header(page: &Page, k: &Kit) -> El {
    let labels = Tab::ALL.map(|(_, label)| label);
    let current = Tab::ALL.iter().position(|(tab, _)| *tab == page.tab);
    let tabs = SegmentedControl::new(&labels, current)
        .key("settings-tabs")
        .label("Kind of setting")
        .fit()
        .on_pick(|app: &mut App, index, _: &mut Tx| {
            app.page_mut::<Page>().tab = Tab::ALL[index].0;
        })
        .build(k);
    let mut bar = row()
        .min_h(28.0)
        .gap(ui::INSET)
        .flex_wrap()
        .center_y()
        .justify_between()
        .child(tabs);
    if page.tab == Tab::Telltale {
        let search = TextInput::new(&page.search)
            .label("Search settings")
            .placeholder("Search")
            .leading_icon(&glyphs::SEARCH)
            .width(None)
            .on_edit(|app: &mut App| &mut app.page_mut::<Page>().search);
        let search = if page.search.text.is_empty() {
            search
        } else {
            search.clear_button()
        };
        let search = search.build(k).key("settings-search");
        // Below the tabs when what it says would not fit beside them.
        let least = k.text_size(120.0);
        bar = bar.child(col().grow(1.0).min_w(least).max_w(260.0).child(search));
    }
    // With the page's own edge below, as far from the first section as sections
    // are from each other.
    col()
        .w_full()
        .px(ui::EDGE)
        .pt(ui::EDGE)
        .pb(ui::SECTION - ui::EDGE)
        .child(ui::column(bar))
}

fn telltale(page: &Page, k: &Kit, layer: &mut Vec<El>) -> El {
    let settings = match (&page.settings.value, &page.settings.error) {
        (_, Some(error)) if !page.settings.is_loading() => return ui::failed(k, error),
        (Some(settings), _) => settings,
        _ => return ui::loading(k),
    };
    let words: Vec<String> = page
        .search
        .text
        .split_whitespace()
        .map(str::to_lowercase)
        .collect();
    let sections: Vec<El> = groups(settings, &words)
        .into_iter()
        .map(|(title, keys)| section(page, settings, &title, &keys, words.is_empty(), k, layer))
        .collect();
    if sections.is_empty() {
        let clear = Button::new("Clear search")
            .variant(ButtonVariant::Neutral)
            .on_press(|app: &mut App| app.page_mut::<Page>().search = Default::default())
            .build(k)
            .key("settings-clear");
        return ui::empty(k, "No settings match", "Try another word.", Some(clear));
    }
    scroll(k, "settings-telltale", sections)
}

/// The settings that match every word, in page order.
pub fn groups(settings: &Settings, words: &[String]) -> Vec<(String, Vec<String>)> {
    let mut keys: Vec<&String> = settings
        .keys()
        .filter(|key| {
            let help = catalog::known(key).map_or("", |known| known.help);
            let label = catalog::label(key);
            let group = catalog::group(key);
            let all = format!("{key} {label} {help} {group}").to_lowercase();
            words.iter().all(|word| all.contains(word.as_str()))
        })
        .collect();
    keys.sort_by_key(|key| catalog::rank(key));
    let mut groups: Vec<(String, Vec<String>)> = Vec::new();
    for key in keys {
        let title = catalog::group(key);
        match groups.last_mut() {
            Some((last, keys)) if *last == title => keys.push(key.clone()),
            _ => groups.push((title, vec![key.clone()])),
        }
    }
    groups
}

fn section(
    page: &Page,
    settings: &Settings,
    title: &str,
    keys: &[String],
    fold: bool,
    k: &Kit,
    layer: &mut Vec<El>,
) -> El {
    let is_advanced = |key: &&String| catalog::known(key).is_some_and(|known| known.advanced);
    let expanded = !fold || page.expanded.contains(title);
    let (advanced, common): (Vec<_>, Vec<_>) = keys.iter().partition(is_advanced);
    let shown = common
        .into_iter()
        .chain(advanced.iter().copied().filter(|key| {
            // A refused change is never out of sight.
            expanded || page.errors.contains_key(*key)
        }));
    let rows: Vec<El> = shown
        .map(|key| setting_row(page, key, &settings[key], k, layer))
        .collect();
    let mut content = col()
        .key(format!("group-{title}"))
        .w_full()
        .gap(ui::TIGHT)
        .items_start()
        .child(ui::section(k, title, rows));
    if fold && !advanced.is_empty() {
        let changed = advanced
            .iter()
            .filter(|key| settings[**key].is_changed())
            .count();
        let label = match (expanded, changed) {
            (true, _) => "Hide advanced".to_owned(),
            (false, 0) => "Show advanced".to_owned(),
            (false, changed) => format!("Show advanced ({changed} changed)"),
        };
        let group = title.to_owned();
        let toggle = Button::new(label)
            .variant(ButtonVariant::GhostMuted)
            .control_size(ControlSize::Small)
            .expanded(expanded)
            .on_press(move |app: &mut App| {
                let open = &mut app.page_mut::<Page>().expanded;
                if !open.remove(&group) {
                    open.insert(group.clone());
                }
            })
            .build(k)
            .key(format!("advanced-{title}"));
        // Its words start where those in the card do.
        content = content.child(row().pl(ui::HAIR).child(toggle));
    }
    content
}

fn setting_row(page: &Page, key: &str, setting: &Setting, k: &Kit, layer: &mut Vec<El>) -> El {
    let label = catalog::label(key);
    let help = catalog::known(key).map_or("", |known| known.help);
    let about = match (&setting.lock, &setting.from) {
        (Some(lock), _) => lock.clone(),
        (None, Some(file)) if !setting.own && help.is_empty() => format!("Set in {file}"),
        (None, Some(file)) if !setting.own => {
            format!("{}. Set in {file}", help.trim_end_matches('.'))
        }
        _ => help.to_owned(),
    };
    let mut side = row().gap(ui::NEAR).center_y();
    if setting.is_changed() {
        if setting.can_reset() {
            let target = key.to_owned();
            let reset = Button::new("Reset")
                .variant(ButtonVariant::GhostMuted)
                .control_size(ControlSize::Small)
                .on_press(move |app: &mut App| super::reset(app, &target))
                .build(k)
                .key(format!("reset-{key}"))
                .label(format!("Reset {label}"));
            side = side.child(reset.group_opacity(0.0, 1.0));
        }
        side = side.child(ui::dot(k.c.icon_accent).help("Changed"));
    }
    let side = side.child(editor(page, key, setting, &label, k, layer));
    let mut content = col()
        .key(format!("setting-{key}"))
        .w_full()
        .hover_group()
        .child(ui::setting(k, &label, &about, side));
    if let Some(error) = page.errors.get(key) {
        content = content.child(refused(page, key, error, k));
    }
    content
}

fn refused(page: &Page, key: &str, error: &str, k: &Kit) -> El {
    let button = |label: &str, name: &str, act: fn(&mut App, &str)| {
        let target = key.to_owned();
        Button::new(label)
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press(move |app: &mut App| act(app, &target))
            .build(k)
            .key(format!("{name}-{key}"))
    };
    let mut line = row()
        .key(format!("error-{key}"))
        .w_full()
        .px(ui::INSET)
        .pb(ui::NEAR)
        .gap(ui::NEAR)
        .center_y()
        .child(
            ui::note(k, error)
                .role("alert")
                .color(k.c.danger.fg)
                .grow(1.0)
                .min_w(0.0),
        );
    let draft = page.drafts.get(key);
    if draft.is_some_and(|value| super::problem(key, value).is_none()) {
        line = line.child(button("Try again", "again", super::retry));
    }
    line.child(button("Undo", "undo", super::undo))
}

fn editor(
    page: &Page,
    key: &str,
    setting: &Setting,
    label: &str,
    k: &Kit,
    layer: &mut Vec<El>,
) -> El {
    let value = page.value(key, setting);
    let locked = setting.lock.is_some();
    let invalid = page.errors.contains_key(key);
    let id = format!("control-{key}");
    let target = key.to_owned();
    match control(key, setting) {
        Control::Switch(_) => {
            let on = value.as_bool().unwrap_or_default();
            Switch::new(on)
                .key(id)
                .label(label)
                .hide_label()
                .disabled(locked)
                .on_toggle(move |app: &mut App| super::change(app, &target, Value::from(!on)))
                .build(k)
        }
        Control::Choice(choices) => {
            let current = value.as_str().unwrap_or_default();
            let mut options: Vec<_> = choices
                .iter()
                .map(|(id, label)| SelectOption::new(*id, *label))
                .collect();
            // A value from a later Telltale is shown as it is.
            if !choices.iter().any(|(id, _)| *id == current) {
                options.push(SelectOption::new(current, ui::words(current)));
            }
            let access = target.clone();
            let closed = Default::default();
            Select::options(id, options)
                .label(label)
                .current(Some(current))
                .disabled(locked)
                .invalid(invalid)
                .open_state(page.selects.get(key).unwrap_or(&closed), {
                    move |app: &mut App| {
                        let selects = &mut app.page_mut::<Page>().selects;
                        selects.entry(access.clone()).or_default()
                    }
                })
                .on_choose(move |app: &mut App, choice: &str, _: &mut Tx| {
                    super::change(app, &target, Value::from(choice));
                })
                .appearance(SelectAppearance::Field)
                .width(k.text_size(ui::FIELD))
                .build(k, layer)
        }
        Control::Number { scale, optional } => {
            let Some(state) = page.numbers.get(key) else {
                return col();
            };
            let access = target.clone();
            let mut field = NumberField::new(state)
                .label(label)
                .controlled_value(super::to_field(value, scale))
                .allow_empty(optional)
                .width(Some(k.text_size(ui::FIELD)))
                .disabled(locked)
                .invalid(invalid)
                .on_edit_opt(move |app: &mut App| app.page_mut::<Page>().numbers.get_mut(&access))
                .on_commit(move |app: &mut App, typed| {
                    super::change(app, &target, super::from_field(typed, scale));
                });
            if !value.as_f64().is_some_and(|value| value < 0.0) {
                field = field.min(0.0);
            }
            field = match scale {
                Some(scale) if scale.factor > 1 => field.decimals(3).suffix(scale.suffix),
                Some(scale) => field.integer().suffix(scale.suffix),
                None if value.is_f64() => field.decimals(3),
                None => field.integer(),
            };
            if optional {
                field = field.placeholder("Not set");
            }
            field.build(k).key(id)
        }
        Control::Text => {
            let Some(edit) = page.texts.get(key) else {
                return col();
            };
            let access = target.clone();
            let blurred = target.clone();
            TextInput::new(edit)
                .label(label)
                .placeholder("Automatic")
                .width(Some(k.text_size(ui::FIELD)))
                .disabled(locked)
                .invalid(invalid)
                .on_edit(move |app: &mut App| {
                    let texts = &mut app.page_mut::<Page>().texts;
                    texts.entry(access.clone()).or_default()
                })
                .on_submit(move |app: &mut App, _: &mut Tx| commit_text(app, &target))
                .on_blur(move |app: &mut App, _: &mut Tx| commit_text(app, &blurred))
                .build(k)
                .key(id)
        }
        Control::File => row()
            .gap(ui::NEAR)
            .center_y()
            .child(
                text(summary(value))
                    .font(k.ty.ui)
                    .color(k.c.text_muted)
                    .help(details(value)),
            )
            .child(ui::open_files(k, &id).label(format!("Edit {label} in config files"))),
    }
}

fn commit_text(app: &mut App, key: &str) {
    let page = app.page::<Page>();
    if let (Some(edit), Some(setting)) = (page.texts.get(key), page.setting(key)) {
        let value = super::from_text(&edit.text, setting);
        super::change(app, key, value);
    }
}

pub fn summary(value: &Value) -> String {
    let entries = match value {
        Value::Array(entries) => entries.len(),
        Value::Object(entries) => entries.len(),
        _ => 0,
    };
    match entries {
        0 => "None".into(),
        1 => "1 entry".into(),
        many => format!("{many} entries"),
    }
}

/// One line for each entry: "seconds 60, ask 100, deny 200".
fn details(value: &Value) -> String {
    let plain = |value: &Value| match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    };
    let pairs = |value: &Value| match value {
        Value::Object(fields) => {
            let fields = fields
                .iter()
                .map(|(name, value)| format!("{} {}", name.replace('_', " "), plain(value)));
            fields.collect::<Vec<_>>().join(", ")
        }
        other => plain(other),
    };
    match value {
        Value::Array(entries) if entries.is_empty() => "None".into(),
        Value::Array(entries) => entries.iter().map(pairs).collect::<Vec<_>>().join("\n"),
        other => pairs(other),
    }
}

fn outputs(app: &App, page: &Page, k: &Kit) -> El {
    let outputs = match (&page.outputs.value, &page.outputs.error) {
        (_, Some(error)) if !page.outputs.is_loading() => return ui::failed(k, error),
        (Some(outputs), _) => outputs,
        _ => return ui::loading(k),
    };
    let mut rows: Vec<El> = outputs
        .sinks
        .iter()
        .map(|sink| sink_row(sink, outputs.queue.as_ref(), k))
        .collect();
    let queues = outputs.queue.iter().flat_map(|queue| &queue.sinks);
    let gone = queues.filter(|(name, health)| {
        health.resting_count > 0 && !outputs.sinks.iter().any(|sink| sink.name == **name)
    });
    rows.extend(gone.map(|(name, health)| {
        ui::setting(k, name, &queue_words(health), state(k, "Not configured"))
            .key(format!("sink-gone-{name}"))
    }));
    if rows.is_empty() {
        let path = app.environment.log_path.to_string_lossy();
        rows.push(ui::setting(k, "Event log", &path, state(k, "On")));
    }
    rows.push(ui::setting(
        k,
        "Delivery",
        &posture(outputs),
        ui::open_files(k, "outputs-edit"),
    ));
    let mut sections = vec![ui::section(k, "Where events go", rows)];
    if !outputs.warnings.is_empty() {
        let warnings = outputs.warnings.iter().map(|warning| {
            let words = text(ui::plain(warning))
                .font(k.ty.ui)
                .color(k.c.text_base)
                .wrap();
            ui::item(k, ui::SETTING).child(words.grow(1.0).min_w(0.0))
        });
        sections.push(ui::section(k, "Warnings", warnings));
    }
    scroll(k, "settings-outputs", sections)
}

fn state(k: &Kit, word: &str) -> El {
    text(word.to_owned()).font(k.ty.ui).color(k.c.text_muted)
}

fn sink_row(sink: &Sink, queue: Option<&Queue>, k: &Kit) -> El {
    let mut about = match sink.kind.as_str() {
        "jsonl" => "File on this computer".to_owned(),
        "splunk_hec" => "Splunk".to_owned(),
        "elastic_bulk" => "Elasticsearch".to_owned(),
        other => ui::words(other),
    };
    let mut side = row().gap(ui::INSET).center_y();
    if let Some(health) = queue.and_then(|queue| queue.sinks.get(&sink.name)) {
        about = format!("{about} · {}", queue_words(health));
        if health.pending_depth > 0 && health.last_error.is_some() {
            let name = sink.name.clone();
            let retry = Button::new("Send again…")
                .variant(ButtonVariant::Neutral)
                .on_press(move |app: &mut App| super::retry_blocked(app, &name))
                .build(k)
                .key(format!("sink-retry-{}", sink.name));
            side = side.child(retry);
        }
    }
    let side = side.child(state(k, if sink.enabled { "On" } else { "Off" }));
    ui::setting(k, &sink.name, &about, side).key(format!("sink-{}", sink.name))
}

pub fn queue_words(health: &SinkQueue) -> String {
    let given_up = health.given_up_count.unwrap_or(health.dead_count);
    let mut words = Vec::new();
    for (count, what) in [
        (health.pending_depth, "waiting"),
        (health.blocked_count, "of them held back"),
        (given_up, "given up"),
        (
            health.resting_count,
            "kept until the sink is configured again",
        ),
    ] {
        if count > 0 {
            words.push(format!("{count} {what}"));
        }
    }
    if health.pending_depth + health.resting_count == 0 {
        words.insert(0, "Nothing waiting".to_owned());
    }
    let mut words = words.join(", ");
    if let Some(error) = &health.last_error {
        let class = error.class.replace('_', " ");
        words = match error.status {
            Some(status) => format!("{words}, last error: {class} ({status})"),
            None => format!("{words}, last error: {class}"),
        };
    }
    words
}

fn posture(outputs: &Outputs) -> String {
    match outputs.delivery.posture.as_str() {
        "durable_first_write" if outputs.queue.is_some() => {
            "Saved here first, then sent until each server has it".into()
        }
        "durable_first_write" => "Saved on this computer first".into(),
        "best_effort_no_replay" => "Not saved here. Events are lost if a server is down.".into(),
        "no_enabled_sinks" => "Nothing is on. Events are not kept.".into(),
        other => ui::words(other),
    }
}

fn app_sections(app: &App, k: &Kit) -> Vec<El> {
    vec![
        general(app, k),
        ui::section(k, "Pages in the sidebar", pages(app, k)),
        about(app, k),
    ]
}

fn general(app: &App, k: &Kit) -> El {
    const SCHEMES: [ColorScheme; 3] = [ColorScheme::System, ColorScheme::Light, ColorScheme::Dark];
    let scheme = app::saved_scheme(&app.prefs);
    let appearance = SegmentedControl::new(
        &["System", "Light", "Dark"],
        SCHEMES.iter().position(|other| *other == scheme),
    )
    .key("app-appearance")
    .label("Appearance")
    .fit()
    .on_pick(|app: &mut App, index, tx: &mut Tx| app::apply_scheme(app, SCHEMES[index], tx))
    .build(k);

    let monitor = app.prefs.get("monitor") == Some(true);
    let monitor = Switch::new(monitor)
        .key("app-monitor")
        .label("Monitor when the app opens")
        .hide_label()
        .on_toggle(move |app: &mut App| {
            let _ = app.prefs.set("monitor", &!monitor);
        })
        .build(k);

    let chosen = app.prefs.get::<String>("telltale_path").is_some();
    let program = app.cli.as_ref().map(|cli| cli.program().to_string_lossy());
    let choose = Button::new("Choose…")
        .variant(ButtonVariant::Neutral)
        .on_press(|app: &mut App, tx: &mut Tx| app.choose_program(tx))
        .build(k)
        .key("app-choose-program")
        .label("Choose the telltale program");
    let mut program_side = row().gap(ui::NEAR).center_y();
    if chosen {
        let automatic = Button::new("Use automatic")
            .variant(ButtonVariant::Ghost)
            .on_press(|app: &mut App, tx: &mut Tx| {
                let _ = app.prefs.remove("telltale_path");
                app.reconnect(tx);
            })
            .build(k)
            .key("app-automatic-program");
        program_side = program_side.child(automatic);
    }
    ui::section(
        k,
        "General",
        [
            ui::setting(k, "Appearance", "", appearance),
            ui::setting(
                k,
                "Monitor when the app opens",
                "Follows the Live monitoring switch",
                monitor,
            ),
            ui::setting(
                k,
                "Telltale program",
                &program.unwrap_or_default(),
                program_side.child(choose),
            ),
        ],
    )
}

fn pages(app: &App, k: &Kit) -> Vec<El> {
    FEATURES
        .iter()
        .filter(|feature| !FIXED.contains(&feature.id) && app.available(feature))
        .map(|feature| {
            let shown = !app.is_hidden(feature.id);
            let switch = Switch::new(shown)
                .key(format!("app-page-{}", feature.id))
                .label(feature.title)
                .hide_label()
                .on_toggle(move |app: &mut App| app.set_hidden(feature.id, shown))
                .build(k);
            ui::setting(k, feature.title, "", switch)
        })
        .collect()
}

fn about(app: &App, k: &Kit) -> El {
    let version = &app.page::<Page>().version;
    let telltale = version.value.as_deref().unwrap_or("Unknown");
    let link = Link::new(REPOSITORY.trim_start_matches("https://"))
        .on_press(|app: &mut App, tx: &mut Tx| {
            if tx.open_url(REPOSITORY).is_err() {
                app.fail("This link could not be opened.", tx);
            }
        })
        .build(k)
        .key("app-source");
    let fact = |label: &str, value: &str| {
        let value = state(k, value).selectable(true);
        ui::setting(k, label, "", value)
    };
    ui::section(
        k,
        "About",
        [
            fact("App", env!("CARGO_PKG_VERSION")),
            fact("Telltale", telltale),
            fact("License", env!("CARGO_PKG_LICENSE")),
            ui::setting(k, "Source", "", link),
        ],
    )
}
