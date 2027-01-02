//! A setting as a row: its words, its editor, Reset, where it is set, why it
//! cannot be changed, and a change that Telltale refused.

use rune::{El, Tx, col, text};
use rune_kit::{
    Button, ButtonVariant, ControlSize, Kit, NumberField, SegmentedControl, Select,
    SelectAppearance, SelectOption, Switch, TextInput,
};
use serde_json::Value;

use super::data::Setting;
use super::{Control, Page, catalog, control};
use crate::app::App;
use crate::features::hooks;
use crate::ui;

/// The settings `keys` under a title, the advanced ones behind a button when
/// `fold` is set.
pub fn section(
    page: &Page,
    title: &str,
    keys: &[String],
    fold: bool,
    k: &Kit,
    layer: &mut Vec<El>,
) -> El {
    let Some(settings) = &page.settings.value else {
        return col();
    };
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
        .map(|key| row(page, key, &settings[key], None, k, layer))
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
        content = content.child(rune::row().pl(ui::HAIR).child(toggle));
    }
    content
}

/// One setting: what it is, its editor, and what became of a change. `help`
/// takes the place of the words the catalog has.
pub fn row(
    page: &Page,
    key: &str,
    setting: &Setting,
    help: Option<&str>,
    k: &Kit,
    layer: &mut Vec<El>,
) -> El {
    let label = catalog::label(key);
    let help = help.or_else(|| catalog::known(key).map(|known| known.help));
    let help = help.unwrap_or_default();
    let held = page.held(key);
    let note = match (&setting.lock, held, &setting.from) {
        (Some(lock), ..) => Some(lock.clone()),
        (None, Some(reason), _) => Some(reason.to_owned()),
        (None, None, Some(file)) if !setting.own => Some(format!("Set in {file}")),
        _ => None,
    };
    let about = match note {
        Some(note) if help.is_empty() || setting.lock.is_some() => note,
        Some(note) => format!("{}. {note}", help.trim_end_matches('.')),
        None => help.to_owned(),
    };
    let mut side = rune::row().gap(ui::NEAR).center_y();
    if setting.is_changed() {
        if setting.can_reset() && held.is_none() {
            let target = key.to_owned();
            let reset = Button::new("Reset")
                .variant(ButtonVariant::GhostMuted)
                .control_size(ControlSize::Small)
                .on_press(move |app: &mut App| super::reset(app, &target))
                .build(k)
                .key(format!("reset-{key}"))
                .label(format!("Reset {label}"));
            side = side.child(reset.help("Changed. Goes back to the default"));
        } else {
            side = side.child(ui::small(k, "Changed"));
        }
    }
    let side = side.child(editor(page, key, setting, &label, k, layer));
    let mut content = col()
        .key(format!("setting-{key}"))
        .w_full()
        .child(ui::setting(k, &label, &about, side));
    if let Some(error) = page.errors.get(key) {
        content = content.child(refused(page, key, error, k));
    }
    content
}

fn refused(page: &Page, key: &str, error: &str, k: &Kit) -> El {
    let setting = catalog::label(key);
    let button = |label: &str, name: &str, act: fn(&mut App, &str)| {
        let target = key.to_owned();
        Button::new(label)
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press(move |app: &mut App| act(app, &target))
            .build(k)
            .key(format!("{name}-{key}"))
            .label(format!("{label}: {setting}"))
    };
    let mut line = rune::row()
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
    // A switch went back by itself, so there is only the message to take away.
    let undo = if draft.is_some() { "Undo" } else { "Dismiss" };
    line.child(button(undo, "undo", super::undo))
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
    let locked = setting.lock.is_some() || page.held(key).is_some();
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
        // It decides what the others do, so both ways are in sight.
        Control::Choice(choices) if key == hooks::MODE => {
            let current = choices.iter().position(|(id, _)| value == id);
            SegmentedControl::new(
                &choices.iter().map(|(_, label)| *label).collect::<Vec<_>>(),
                current,
            )
            .key(id)
            .label(label)
            .segment_key(0, "mode-observe")
            .segment_key(1, "mode-enforce")
            .fit()
            .aria_disabled(locked)
            .on_pick(move |app: &mut App, index, _: &mut Tx| {
                super::change(app, &target, Value::from(choices[index].0));
            })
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
        Control::File => rune::row()
            .gap(ui::NEAR)
            .center_y()
            .child(
                text(summary(value))
                    .font(k.ty.ui)
                    .color(k.c.text_muted)
                    .help(details(value)),
            )
            .child(ui::open_files(k, &id, None).label(format!("Edit {label} in config files"))),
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
        some => ui::count(some, "entry"),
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
