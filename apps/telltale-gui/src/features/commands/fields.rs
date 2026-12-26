//! A form's controls, one kind for each kind of argument.

use rune::{El, FileDialogOptions, TextEdit, Tx, col, row, text};
use rune_kit::{
    Button, ButtonVariant, Checkbox, IconButton, IconButtonVariant, Kit, Select, SelectAppearance,
    SelectOption, Switch, TextInput, glyphs,
};

use super::form::{Form, Value};
use super::form_mut;
use crate::app::App;
use crate::cli::{ArgSpec, ValueHint};
use crate::ui;

/// Options are searched, not only read, from this many on.
const MANY: usize = 9;
/// The id of the choice that leaves an argument out; no real choice is empty.
const UNSET: &str = "";

pub fn view(k: &Kit, layer: &mut Vec<El>, command: &str, form: &Form) -> El {
    let (first, rest) = form.split();
    let mut content = col().w_full().max_w(ui::READABLE).gap(ui::GAP);
    if form.spec.args.is_empty() {
        let none = text("No options").font(k.ty.ui).color(k.c.text_faint);
        return ui::pane(k, "command-form", content.child(none));
    }
    for &arg in &first {
        content = content.child(field(k, layer, command, form, arg));
    }
    let folds = !first.is_empty();
    if !rest.is_empty() {
        content = content.child(more(k, command, form, folds, rest.len()));
    }
    if form.more || !folds {
        let mut any = rest.is_empty();
        for arg in rest.into_iter().filter(|&arg| form.matches(arg)) {
            any = true;
            content = content.child(field(k, layer, command, form, arg));
        }
        if !any {
            let none = text("No match").font(k.ty.ui).color(k.c.text_faint);
            content = content.child(none);
        }
    }
    ui::pane(k, "command-form", content)
}

/// Folds the other options, filters them, and clears the form.
fn more(k: &Kit, command: &str, form: &Form, folds: bool, count: usize) -> El {
    let mut head = row().w_full().gap(8.0).center_y();
    if folds {
        let owner = command.to_owned();
        let toggle = Button::new(format!("More options ({count})"))
            .variant(ButtonVariant::Ghost)
            .icon(if form.more {
                &glyphs::CHEVRON_DOWN
            } else {
                &glyphs::CHEVRON_RIGHT
            })
            .expanded(form.more)
            .on_press(move |app: &mut App, _: &mut Tx| form_mut(app, &owner).toggle_more())
            .build(k)
            .key("command-more");
        head = head.child(toggle);
    }
    let mut filter = None;
    if count >= MANY && (form.more || !folds) {
        let owner = command.to_owned();
        let mut input = TextInput::new(&form.filter)
            .label("Filter options")
            .placeholder("Filter options")
            .leading_icon(&glyphs::SEARCH)
            .width(None)
            .on_edit(move |app: &mut App| &mut form_mut(app, &owner).filter);
        if !form.filter.text.is_empty() {
            input = input.clear_button();
        }
        filter = Some(input.build(k).key("command-filter"));
    }
    // Beside the filter when that is all there is, else under the toggle.
    let (beside, under) = if folds {
        (None, filter)
    } else {
        (filter, None)
    };
    head = head.child(row().grow(1.0).min_w(0.0).children(beside));
    if !form.is_empty() {
        let owner = command.to_owned();
        let clear = Button::new("Clear")
            .variant(ButtonVariant::GhostMuted)
            .on_press(move |app: &mut App, _: &mut Tx| form_mut(app, &owner).clear())
            .build(k)
            .key("command-clear");
        head = head.child(clear);
    }
    col().w_full().gap(8.0).child(head).children(under)
}

fn field(k: &Kit, layer: &mut Vec<El>, command: &str, form: &Form, arg: usize) -> El {
    let spec = &form.spec.args[arg];
    let key = format!("option {}", spec.id);
    let note = if matches!(form.value(arg), Value::Withheld) {
        Some("Not available here. Set it in an output file under Config files.".to_owned())
    } else if form.value(arg).is_set() {
        None
    } else {
        form.blocked_by(arg)
            .map(|other| format!("Not together with {}.", other.label()))
    };
    if let Some(note) = note {
        return col()
            .key(format!("{key} row"))
            .w_full()
            .gap(2.0)
            .disabled(true)
            .child(
                text(spec.label())
                    .font(k.ty.ui_medium)
                    .color(k.c.text_faint)
                    .truncate(),
            )
            .child(text(note).font(k.ty.small).color(k.c.text_faint).wrap());
    }
    let control = match form.value(arg) {
        Value::Flag(on) => {
            let owner = command.to_owned();
            let switch = Switch::new(*on)
                .key(key.clone())
                .label(spec.label())
                .hide_label()
                .on_toggle(move |app: &mut App| {
                    if let Value::Flag(on) = form_mut(app, &owner).value_mut(arg) {
                        *on = !*on;
                    }
                })
                .build(k);
            return row()
                .key(format!("{key} row"))
                .w_full()
                .gap(ui::GAP)
                .center_y()
                .child(caption(k, spec).grow(1.0).min_w(0.0))
                .child(switch);
        }
        Value::Choice { picked, menu } => {
            let unset = match &spec.default {
                Some(default) => format!("Default ({default})"),
                None => "Not set".to_owned(),
            };
            let options: Vec<SelectOption> = std::iter::once(SelectOption::new(UNSET, unset))
                .chain(
                    spec.choices
                        .iter()
                        .map(|choice| SelectOption::new(choice.as_str(), choice.as_str())),
                )
                .collect();
            let (menu_owner, owner) = (command.to_owned(), command.to_owned());
            Select::options(key.clone(), &options)
                .label(spec.label())
                .current(Some(picked.as_deref().unwrap_or(UNSET)))
                .open_state(menu, move |app: &mut App| {
                    let Value::Choice { menu, .. } = form_mut(app, &menu_owner).value_mut(arg)
                    else {
                        unreachable!("only a choice draws a select")
                    };
                    menu
                })
                .on_choose(move |app: &mut App, choice: &str, _: &mut Tx| {
                    if let Value::Choice { picked, .. } = form_mut(app, &owner).value_mut(arg) {
                        *picked = (choice != UNSET).then(|| choice.to_owned());
                    }
                })
                .appearance(SelectAppearance::Field)
                .fill()
                .build(k, layer)
        }
        Value::Choices(chosen) => {
            let mut boxes = col().w_full().gap(8.0);
            for choice in &spec.choices {
                let (owner, picked) = (command.to_owned(), choice.clone());
                let checkbox = Checkbox::new(chosen.contains(choice))
                    .label(choice.clone())
                    .on_toggle(move |app: &mut App| {
                        if let Value::Choices(chosen) = form_mut(app, &owner).value_mut(arg) {
                            match chosen.iter().position(|other| *other == picked) {
                                Some(at) => drop(chosen.remove(at)),
                                None => chosen.push(picked.clone()),
                            }
                        }
                    })
                    .build(k)
                    .key(format!("{key} {choice}"));
                boxes = boxes.child(checkbox);
            }
            boxes
        }
        Value::Text(rows) => inputs(k, command, spec, arg, rows),
        Value::Withheld => rune::el(),
    };
    col()
        .key(format!("{key} row"))
        .w_full()
        .gap(6.0)
        .child(caption(k, spec))
        .child(control)
}

/// The argument's name, and one line of its help. The whole help, and the
/// flag as typed, show on hover.
fn caption(k: &Kit, spec: &ArgSpec) -> El {
    let mut name = row().gap(6.0).center_y().child(
        text(spec.label())
            .font(k.ty.ui_medium)
            .color(k.c.text_base)
            .truncate()
            .help(spec.name()),
    );
    if spec.required {
        name = name.child(text("Required").font(k.ty.small).color(k.c.text_faint));
    }
    let mut caption = col().gap(2.0).child(name);
    if !spec.help.is_empty() {
        caption = caption.child(
            text(spec.help.clone())
                .font(k.ty.small)
                .color(k.c.text_faint)
                .truncate()
                .help_when_truncated(spec.help.clone()),
        );
    }
    caption
}

/// One field, or a field for each repetition with a way to add and remove.
fn inputs(k: &Kit, command: &str, spec: &ArgSpec, arg: usize, rows: &[TextEdit]) -> El {
    let mut fields = col().w_full().gap(8.0);
    for (at, edit) in rows.iter().enumerate() {
        let label = match rows.len() {
            1 => spec.label(),
            _ => format!("{} {}", spec.label(), at + 1),
        };
        let owner = command.to_owned();
        let input = TextInput::new(edit)
            .label(label.clone())
            .description(spec.help.clone())
            .placeholder(spec.default.clone().unwrap_or_default())
            .width(None)
            .on_edit(move |app: &mut App| form_mut(app, &owner).edit_mut(arg, at));
        let mut line = row().w_full().gap(4.0).center_y().child(
            row()
                .grow(1.0)
                .min_w(0.0)
                .child(input.build(k).key(format!("option {} {at}", spec.id))),
        );
        if let Some(hint) = spec.value_hint {
            line = line.child(browse(k, command, spec, at, hint));
        }
        if rows.len() > 1 {
            let owner = command.to_owned();
            line = line.child(
                IconButton::new(&glyphs::CLOSE)
                    .variant(IconButtonVariant::GhostMuted)
                    .help(format!("Remove {}", label.to_lowercase()))
                    .on_press(move |app: &mut App, _: &mut Tx| {
                        if let Value::Text(rows) = form_mut(app, &owner).value_mut(arg)
                            && rows.len() > 1
                            && at < rows.len()
                        {
                            rows.remove(at);
                        }
                    })
                    .build(k)
                    .key(format!("remove {} {at}", spec.id)),
            );
        }
        if spec.repeatable && at + 1 == rows.len() {
            line = line.child(add(k, command, spec, arg));
        }
        fields = fields.child(line);
    }
    fields
}

fn add(k: &Kit, command: &str, spec: &ArgSpec, arg: usize) -> El {
    let (owner, id) = (command.to_owned(), spec.id.clone());
    IconButton::new(&glyphs::PLUS)
        .variant(IconButtonVariant::GhostMuted)
        .help(format!("Add another {}", spec.label().to_lowercase()))
        .on_press(move |app: &mut App, tx: &mut Tx| {
            if let Value::Text(rows) = form_mut(app, &owner).value_mut(arg) {
                rows.push(TextEdit::new(""));
                tx.focus_when_shown(format!("option {id} {}", rows.len() - 1), false);
            }
        })
        .build(k)
        .key(format!("add {}", spec.id))
}

fn browse(k: &Kit, command: &str, spec: &ArgSpec, at: usize, hint: ValueHint) -> El {
    let (owner, id, title) = (command.to_owned(), spec.id.clone(), spec.label());
    IconButton::new(&glyphs::FOLDER)
        .variant(IconButtonVariant::GhostMuted)
        .help(format!("Browse for {}", spec.label().to_lowercase()))
        .on_press(move |_: &mut App, tx: &mut Tx| {
            let options = FileDialogOptions {
                title: title.clone(),
                ..FileDialogOptions::default()
            };
            let (owner, id) = (owner.clone(), id.clone());
            let done = move |app: &mut App, answer: rune::FileDialogResult, tx: &mut Tx| {
                let path = match answer {
                    Ok(Some(path)) => path,
                    Ok(None) => return,
                    Err(error) => return app.fail(error.to_string(), tx),
                };
                let Ok(path) = path.into_os_string().into_string() else {
                    app.fail("That path has characters this app cannot pass on.", tx);
                    return;
                };
                form_mut(app, &owner).fill(&id, at, path);
            };
            match hint {
                ValueHint::File => tx.open_file(options, done),
                ValueHint::Directory => tx.open_folder(options, done),
            }
        })
        .build(k)
        .key(format!("browse {} {at}", spec.id))
}
