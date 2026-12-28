//! Shows a run's output. Only the rows in view are laid out.

use std::sync::Arc;

use rune::{El, FileDialogOptions, GrowthSpec, ScrollSpec, Tx, col, row, text};
use rune_kit::{
    CopyButton, IconButton, IconButtonVariant, Kit, ScrollBar, Tree, TreeItem, TreeModel, glyphs,
};

use super::output::{Lines, Node, Shown, Structure, Table};
use super::{Page, Run, State};
use crate::app::App;
use crate::ui;

/// A line of output, and a row of a table, before text scaling.
const ROW: f32 = 20.0;
const TABLE_ROW: f32 = 24.0;
/// A monospaced character is a little over half as wide as it is tall.
pub const CHARACTER: f32 = 0.62;
/// Characters a column shows at most.
const MAX_COLUMN: usize = 60;
/// How much room messages get beside the output.
const MESSAGES: f32 = 96.0;

/// Copy, save, and the switch between structure and plain text.
pub fn actions(k: &Kit, command: &str, run: &Run) -> El {
    let mut row = row().gap(ui::TIGHT).center_y();
    if run.shown().is_some_and(|shown| shown.structure.is_some()) {
        let owner = command.to_owned();
        row = row.child(
            IconButton::new(&glyphs::FILE_TEXT)
                .variant(IconButtonVariant::GhostMuted)
                .pressed(run.as_text)
                .help("Show as text")
                .on_press(move |app: &mut App, _: &mut Tx| {
                    if let Some(run) = app.page_mut::<Page>().runs.get_mut(&owner) {
                        run.as_text = !run.as_text;
                    }
                })
                .build(k)
                .key("output-as-text"),
        );
    }
    let owner = command.to_owned();
    let copy = CopyButton::lazy(move |app: &mut App| {
        let run = app.page::<Page>().runs.get(&owner)?;
        Some(run.shown()?.raw.to_string())
    })
    .help("Copy output")
    .build(k)
    .key("output-copy");
    let owner = command.to_owned();
    let save = IconButton::new(&icons::SAVE)
        .variant(IconButtonVariant::GhostMuted)
        .help("Save output…")
        .on_press(move |app: &mut App, tx: &mut Tx| save(app, &owner, tx))
        .build(k)
        .key("output-save");
    row.child(copy).child(save)
}

fn save(app: &mut App, command: &str, tx: &mut Tx) {
    let Some(shown) = app.page::<Page>().runs.get(command).and_then(Run::shown) else {
        return;
    };
    let raw = Arc::clone(&shown.raw);
    let name = command.replace(' ', "-");
    let options = FileDialogOptions {
        title: "Save output".into(),
        file_name: Some(format!("telltale-{name}.{}", shown.format.extension())),
        ..FileDialogOptions::default()
    };
    tx.save_file(options, move |app: &mut App, answer, tx| match answer {
        Ok(None) => {}
        Err(error) => app.fail(error.to_string(), tx),
        Ok(Some(path)) => app.spawn(
            move || std::fs::write(path, raw.as_bytes()),
            |app, result, tx| match result {
                Ok(()) => app.notify("Output saved.", tx),
                Err(error) => app.fail(format!("The output was not saved: {error}"), tx),
            },
        ),
    });
}

pub fn view(app: &App, k: &Kit, command: &str, run: &Run) -> El {
    let shown = match &run.state {
        State::Running(_) => return ui::loading(k),
        State::Failed(error) => return ui::empty(k, "The command did not finish", error, None),
        State::Ended { shown, .. } => shown,
    };
    let owner = command.to_owned();
    let errors = |height: Option<f32>| {
        let list = lines(k, "output-errors", &owner, &shown.errors, |shown| {
            &shown.errors
        });
        match height {
            Some(height) => list.h(height),
            None => list.grow(1.0).min_h(0.0),
        }
    };
    if shown.raw.trim().is_empty() {
        return if shown.errors.len() == 0 {
            ui::empty(k, "No output", "The command printed nothing.", None)
        } else {
            errors(None)
        };
    }
    let body = match &shown.structure {
        Some(Structure::Tree(_)) if !run.as_text => tree(app, k, command),
        Some(Structure::Table(shown)) if !run.as_text => table(k, command, shown),
        _ => lines(k, "output-text", command, &shown.text, |shown| &shown.text),
    };
    let mut content = col()
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .child(body.grow(1.0).min_h(0.0));
    let as_text = run.as_text || shown.structure.is_none();
    if shown.text.cut && as_text {
        content = content.child(
            ui::note(
                k,
                "The rest is not shown. Copy or save it to see all of it.",
            )
            .color(k.c.text_muted)
            .px(ui::EDGE)
            .py(ui::NEAR),
        );
    }
    if shown.errors.len() > 0 {
        let rows = shown.errors.len().min(4) as f32;
        let height = k.text_size(rows * ROW) + 2.0 * ui::GAP;
        let label = text("Messages")
            .font(k.ty.small_medium)
            .color(k.c.text_faint)
            .px(ui::EDGE)
            .pt(ui::NEAR);
        content = content
            .child(ui::line_across(k))
            .child(label)
            .child(errors(Some(height.min(k.text_size(MESSAGES)))));
    }
    content
}

/// The start of what a command said when it refused to run. The rest is in
/// the output.
pub fn refusal(k: &Kit, errors: &Lines) -> El {
    let said: Vec<&str> = (0..errors.len())
        .map(|at| errors.row(at).trim())
        .take_while(|line| !line.starts_with("Usage:"))
        .filter(|line| !line.is_empty())
        .take(4)
        .collect();
    let said = said.join("\n");
    let said = said.strip_prefix("error: ").unwrap_or(&said);
    let said = if said.contains('\n') {
        said.to_owned()
    } else {
        ui::plain(said)
    };
    text(said)
        .key("command-refusal")
        .role("alert")
        .font(k.ty.ui)
        .color(k.c.text_base)
        .w_full()
        .wrap()
        .selectable(true)
}

fn shown<'a>(app: &'a App, command: &str) -> Option<&'a Shown> {
    app.page::<Page>().runs.get(command)?.shown()
}

/// Selectable monospaced rows that wrap.
fn lines(
    k: &Kit,
    key: &'static str,
    command: &str,
    lines: &Lines,
    pick: impl Fn(&Shown) -> &Lines + 'static,
) -> El {
    let (font, color, height) = (k.ty.mono, k.c.text_base, k.text_size(ROW));
    let owner = command.to_owned();
    let rows = col()
        .w_full()
        .selection_group(true)
        .growth(GrowthSpec::default())
        .virtual_rows(
            lines.len(),
            height,
            |_: &App, at| at.to_string().into(),
            move |app: &App, at| {
                let line = shown(app, &owner).map_or("", |shown| pick(shown).row(at));
                text(line.to_owned())
                    .font(font)
                    .color(color)
                    .w_full()
                    .min_h(height)
                    .px(ui::EDGE)
                    .wrap_anywhere()
                    .selectable(true)
            },
        );
    scroller(k, key, rows)
}

fn scroller(k: &Kit, key: &'static str, rows: El) -> El {
    col()
        .key(key)
        .w_full()
        .scroll(ScrollSpec::default())
        .child(col().w_full().py(ui::INSET).child(rows))
        .scroll_bar(k)
}

fn tree(app: &App, k: &Kit, command: &str) -> El {
    let (owner, owner_mut) = (command.to_owned(), command.to_owned());
    let (count_font, count_color) = (k.ty.small, k.c.text_faint);
    let tree = Tree::new(
        move |app: &App| model(app, &owner).unwrap_or(&app.page::<Page>().no_tree),
        move |app: &mut App| {
            // An event can arrive just after a new run replaced the tree.
            if model(app, &owner_mut).is_none() {
                return &mut app.page_mut::<Page>().no_tree;
            }
            model_mut(app, &owner_mut).expect("found above")
        },
        |node: &Node| &node.label,
    )
    .name("Output")
    .row(move |node, _| {
        let item = TreeItem::new(node.label.clone());
        match node.count {
            Some(count) => {
                item.trailing(text(count.to_string()).font(count_font).color(count_color))
            }
            None => item,
        }
    })
    .row_el(|_, node, _, row| row.help_when_truncated(node.label.clone()))
    .scroll_bar(true)
    .build(app, k);
    col()
        .w_full()
        .px(ui::INSET)
        .py(ui::NEAR)
        .child(tree.grow(1.0).min_h(0.0))
}

fn model<'a>(app: &'a App, command: &str) -> Option<&'a TreeModel<Node>> {
    match &shown(app, command)?.structure {
        Some(Structure::Tree(model)) => Some(model),
        _ => None,
    }
}

fn model_mut<'a>(app: &'a mut App, command: &str) -> Option<&'a mut TreeModel<Node>> {
    match &mut app.page_mut::<Page>().runs.get_mut(command)?.state {
        State::Ended { shown, .. } => match &mut shown.structure {
            Some(Structure::Tree(model)) => Some(model),
            _ => None,
        },
        _ => None,
    }
}

/// Columns as wide as their longest value, scrolled sideways when they do not
/// fit.
fn table(k: &Kit, command: &str, table: &Table) -> El {
    let character = k.ty.mono.size * CHARACTER;
    let widths: Vec<f32> = table
        .widths
        .iter()
        .map(|&width| (width.clamp(1, MAX_COLUMN) as f32 * character).ceil())
        .collect();
    let gaps = ui::GAP * widths.len().saturating_sub(1) as f32;
    let whole = widths.iter().sum::<f32>() + gaps + 2.0 * ui::EDGE;
    let (font, color, height) = (k.ty.mono, k.c.text_base, k.text_size(TABLE_ROW));
    let owner = command.to_owned();
    let rows = col().w_full().growth(GrowthSpec::default()).virtual_rows(
        table.rows.len(),
        height,
        |_: &App, at| at.to_string().into(),
        move |app: &App, at| {
            let mut line = row()
                .w_full()
                .h(height)
                .px(ui::EDGE)
                .gap(ui::GAP)
                .center_y();
            let shown = shown(app, &owner).and_then(|shown| shown.structure.as_ref());
            let Some(Structure::Table(table)) = shown else {
                return line;
            };
            for (value, &width) in table.rows[at].iter().zip(&widths) {
                line = line.child(
                    text(value.clone())
                        .font(font)
                        .color(color)
                        .w(width)
                        .truncate()
                        .selectable(true)
                        .help_when_truncated(value.clone()),
                );
            }
            line
        },
    );
    col()
        .key("output-table")
        .w_full()
        .scroll_xy()
        .child(col().w_full().min_w(whole).py(ui::INSET).child(rows))
        .scroll_bars_xy(k)
}

mod icons {
    use rune::Icon;

    pub static SAVE: Icon = Icon {
        name: "telltale-save",
        view: 16.0,
        body: r#"<g stroke="currentColor" stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round" fill="none"><path d="M8 2.5V10M5 7.25L8 10.25L11 7.25M3 13.25H13"/></g>"#,
    };
}
