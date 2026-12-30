//! What the settings page looks like.

use rune::{ColorScheme, El, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, Kit, SegmentedControl, Switch, TextInput, glyphs};

use super::data::{Outputs, Queue, Settings, Sink, SinkQueue};
use super::{Page, Tab, catalog, files, is_elsewhere, rows};
use crate::app::{self, App};
use crate::features::FEATURES;
use crate::ui;

const REPOSITORY: &str = env!("CARGO_PKG_REPOSITORY");
/// Pages that always show in the sidebar.
const FIXED: [&str; 2] = ["overview", "settings"];

pub fn page(app: &App, k: &Kit, layer: &mut Vec<El>) -> El {
    let page = app.page::<Page>();
    let body = match page.tab {
        Tab::Scanning => scanning(page, k, layer),
        Tab::Outputs => outputs(app, page, k),
        Tab::Files => files::view(app, k, layer),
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
        .on_pick(|app: &mut App, index, tx: &mut Tx| super::show(app, Tab::ALL[index].0, tx))
        .build(k);
    let mut bar = row()
        .min_h(28.0)
        .gap(ui::INSET)
        .flex_wrap()
        .center_y()
        .justify_between()
        .child(tabs);
    if page.tab == Tab::Files {
        bar = bar.child(files::new_button(k));
    }
    if page.tab == Tab::Scanning {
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
    let header = col().w_full().px(ui::EDGE).pt(ui::EDGE);
    let header = header.child(ui::column(bar));
    if page.tab == Tab::Files {
        let line = ui::line_across(k);
        return col().w_full().child(header.pb(ui::INSET)).child(line);
    }
    // With the page's own edge below, as far from the first section as sections
    // are from each other.
    header.pb(ui::SECTION - ui::EDGE)
}

fn scanning(page: &Page, k: &Kit, layer: &mut Vec<El>) -> El {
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
        .map(|(title, keys)| rows::section(page, &title, &keys, words.is_empty(), k, layer))
        .collect();
    if sections.is_empty() {
        let clear = Button::new("Clear search")
            .variant(ButtonVariant::Neutral)
            .on_press(|app: &mut App| app.page_mut::<Page>().search = Default::default())
            .build(k)
            .key("settings-clear");
        let elsewhere = "Hook settings are on Hooks, community rules on Rules.";
        return ui::empty(k, "No settings match", elsewhere, Some(clear));
    }
    scroll(k, "settings-scanning", sections)
}

/// The settings of this page that match every word, in page order.
pub fn groups(settings: &Settings, words: &[String]) -> Vec<(String, Vec<String>)> {
    let mut keys: Vec<&String> = settings
        .keys()
        .filter(|key| !is_elsewhere(key))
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
        ui::open_files(k, "outputs-edit", None),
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
    let link = ui::link(REPOSITORY.trim_start_matches("https://"))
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
