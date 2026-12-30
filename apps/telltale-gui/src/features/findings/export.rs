//! What `telltale export` makes of the journal: the filtered events as a
//! file, and one session's timeline.

use std::path::Path;

use rune::{El, FileDialogOptions, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, Dialog, Kit, Select, SelectOption, SelectState};
use time::format_description::well_known::Rfc3339;

use super::{Filter, Page, Severities};
use crate::app::App;
use crate::cli::{Cancel, Catalog, Output};
use crate::events::{Severity, inert};
use crate::harness::agent_name;
use crate::jobs::Load;
use crate::ui;

/// Longest timeline shown in the window.
const MAX_TIMELINE: usize = 60_000;
/// Used until the installed version has said what it offers.
const FORMATS: [&str; 2] = ["jsonl", "summary"];

#[derive(Default)]
pub(super) struct State {
    /// The export dialog is open.
    open: bool,
    format: Option<String>,
    format_select: SelectState,
    /// The timeline dialog is open.
    timeline_open: bool,
    timeline: Load<String>,
    timeline_run: Option<Cancel>,
}

pub(super) fn action(app: &App, k: &Kit, _: &mut Vec<El>) -> El {
    Button::new("Export\u{2026}")
        .variant(ButtonVariant::Ghost)
        .disabled(app.events.findings().len() == 0)
        .on_press(|app: &mut App| app.page_mut::<Page>().export.open = true)
        .build(k)
        .key("findings-export")
}

pub(super) fn dialogs(app: &App, k: &Kit, layer: &mut Vec<El>) {
    let state = &app.page::<Page>().export;
    if state.open {
        export_dialog(app, k, layer);
    }
    if state.timeline_open {
        timeline_dialog(&state.timeline, k, layer);
    }
}

fn close(app: &mut App) {
    app.page_mut::<Page>().export.open = false;
}

/// The formats a file can have. The timeline is one session's, not a file of
/// events.
fn formats(catalog: Option<&Catalog>) -> Vec<String> {
    let offered = catalog
        .and_then(|catalog| {
            let export = catalog
                .commands
                .iter()
                .find(|spec| spec.path == ["export"])?;
            export.args.iter().find(|arg| arg.id == "format")
        })
        .map(|format| format.choices.clone())
        .unwrap_or_default();
    let formats: Vec<String> = offered
        .into_iter()
        .filter(|format| format != "timeline-text")
        .collect();
    if formats.is_empty() {
        FORMATS.map(str::to_owned).into()
    } else {
        formats
    }
}

fn format_label(format: &str) -> String {
    match format {
        "jsonl" => "JSON lines".into(),
        "summary" => "Summary".into(),
        "elastic-bulk" => "Elastic bulk".into(),
        other => other.to_owned(),
    }
}

fn chosen_format(app: &App) -> String {
    let formats = formats(app.catalog.value.as_ref());
    let chosen = app.page::<Page>().export.format.clone();
    chosen
        .filter(|chosen| formats.contains(chosen))
        .unwrap_or_else(|| formats[0].clone())
}

fn export_dialog(app: &App, k: &Kit, layer: &mut Vec<El>) {
    let page = app.page::<Page>();
    let format = chosen_format(app);
    let mut inner = Vec::new();
    let options = formats(app.catalog.value.as_ref())
        .into_iter()
        .map(|format| SelectOption::new(format.clone(), format_label(&format)));
    let select = Select::options("export-format", options)
        .label("Format")
        .current(Some(&format))
        .open_state(&page.export.format_select, |app: &mut App| {
            &mut app.page_mut::<Page>().export.format_select
        })
        .on_choose(|app: &mut App, id, _| {
            app.page_mut::<Page>().export.format = Some(id.to_owned());
        })
        .build(k, &mut inner);
    let mut body = col().w_full().gap(ui::NEAR).child(
        row()
            .w_full()
            .center_y()
            .child(ui::caption(k, "Format", ""))
            .child(select),
    );
    let is_searched = !page.search.text.trim().is_empty();
    let about = about(&page.filter, is_searched).into_iter();
    let about = about.map(|line| text(line).font(k.ty.ui).color(k.c.text_muted).wrap());
    body = body.child(col().w_full().gap(ui::TIGHT).children(about));
    let cancel = Button::new("Cancel")
        .variant(ButtonVariant::Ghost)
        .on_press(close)
        .build(k)
        .key("export-cancel");
    let save = Button::new("Save\u{2026}")
        .variant(ButtonVariant::Contrast)
        .on_press(choose_file)
        .build(k)
        .key("export-save");
    Dialog::new("export", "Export events")
        .open(true)
        .width(400.0)
        .fit()
        .body_padded(true)
        .body_scrollable(true)
        .child(body)
        .footer(ui::footer([cancel, save]))
        .on_close(close)
        .build(k, layer);
    layer.append(&mut inner);
}

/// What an export holds, and where that differs from the page, line by line.
fn about(filter: &Filter, is_searched: bool) -> Vec<String> {
    let differs = match filter.severities {
        // `telltale export` cannot tell them apart.
        Severities::Suppressed => "Includes findings that are not suppressed",
        _ => "Includes suppressed findings",
    };
    let mut about = vec![scope(filter), differs.into()];
    if is_searched {
        about.push("Ignores the search".into());
    }
    about
}

/// The filter in words: "High and critical, codex, 7 days".
fn scope(filter: &Filter) -> String {
    let severities = match filter.severities {
        Severities::Suppressed => Severities::Any,
        other => other,
    };
    let mut parts = vec![severities.label().to_owned()];
    parts.push(
        filter
            .client
            .as_deref()
            .map_or_else(|| "any agent".into(), agent_name),
    );
    parts.push(
        filter
            .window
            .map_or("all time", |window| window.label())
            .to_owned(),
    );
    parts.join(", ")
}

fn choose_file(app: &mut App, tx: &mut Tx) {
    close(app);
    let format = chosen_format(app);
    let args = export_args(&app.page::<Page>().filter, &format);
    let name = match format.as_str() {
        "summary" => "telltale-events.txt",
        _ => "telltale-events.jsonl",
    };
    let options = FileDialogOptions {
        file_name: Some(name.into()),
        ..FileDialogOptions::default()
    };
    tx.save_file(options, move |app: &mut App, answer, tx| {
        if let Some(path) = app.picked(answer, tx) {
            app.notify("Exporting\u{2026}", tx);
            app.run(args, move |app, output, tx| {
                match output.and_then(Output::text) {
                    Err(error) => app.fail(error, tx),
                    Ok(events) => app.spawn(
                        move || write(&path, &events),
                        |app, result, tx| match result {
                            Ok(()) => app.notify("Exported.", tx),
                            Err(error) => app.fail(error, tx),
                        },
                    ),
                }
            });
        }
    });
}

fn write(path: &Path, events: &str) -> Result<(), String> {
    std::fs::write(path, events).map_err(|error| format!("The file was not saved: {error}"))
}

fn export_args(filter: &Filter, format: &str) -> Vec<String> {
    let mut args = vec!["export".to_owned(), "--format".into(), format.into()];
    let severities: &[&str] = match filter.severities {
        Severities::Any | Severities::Suppressed => &[],
        Severities::Urgent => &["high", "critical"],
        Severities::Only(Severity::Critical) => &["critical"],
        Severities::Only(Severity::High) => &["high"],
        Severities::Only(Severity::Medium) => &["medium", "warning"],
        Severities::Only(Severity::Low) => &["low"],
        Severities::Only(Severity::Info) => &["informational"],
    };
    for severity in severities {
        args.extend(["--severity".into(), (*severity).into()]);
    }
    // One argument, so a value that starts with a dash stays a value.
    if let Some(client) = &filter.client {
        args.push(format!("--client={client}"));
    }
    if let Some(since) = filter
        .window
        .and_then(|window| window.start().format(&Rfc3339).ok())
    {
        args.push(format!("--since={since}"));
    }
    args
}

fn timeline_args(client: &str, session: &str) -> Vec<String> {
    vec![
        "export".into(),
        "--timeline".into(),
        "--format".into(),
        "timeline-text".into(),
        format!("--session-id={session}"),
        format!("--client={client}"),
    ]
}

/// Loads and shows the timeline of the open finding's session.
pub(super) fn open_timeline(app: &mut App) {
    let page = app.page::<Page>();
    let finding = page
        .selected
        .as_deref()
        .and_then(|id| app.events.finding(id));
    let Some(finding) = finding else { return };
    let common = finding.record.common();
    let args = timeline_args(&common.client, &common.session_id);
    close_timeline(app);
    let state = &mut app.page_mut::<Page>().export;
    state.timeline.value = None;
    state.timeline.error = None;
    state.timeline_open = true;
    let ticket = state.timeline.begin();
    let run = app.run(args, move |app, output, _| {
        let text = output.and_then(Output::text);
        let shown = text.map(|text| inert(text.trim_end(), MAX_TIMELINE));
        app.page_mut::<Page>().export.timeline.finish(ticket, shown);
    });
    app.page_mut::<Page>().export.timeline_run = Some(run);
}

fn close_timeline(app: &mut App) {
    let state = &mut app.page_mut::<Page>().export;
    state.timeline_open = false;
    if let Some(run) = state.timeline_run.take() {
        run.cancel();
    }
}

fn timeline_dialog(timeline: &Load<String>, k: &Kit, layer: &mut Vec<El>) {
    // In the middle of the dialog, as on a page.
    let waiting = || col().w_full().h(400.0);
    let body = match (&timeline.value, &timeline.error) {
        (Some(lines), _) => ui::code(k, "timeline-text", lines),
        (None, Some(error)) => {
            let title = "The timeline could not be loaded";
            waiting().child(ui::empty(k, title, &ui::plain(error), None))
        }
        (None, None) => waiting().child(ui::loading(k)),
    };
    Dialog::new("timeline", "Session timeline")
        .open(true)
        .width(720.0)
        .height(520.0)
        .body_padded(true)
        .body_scrollable(true)
        .child(body)
        .on_close(close_timeline)
        .build(k, layer);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::Window;

    #[test]
    fn an_export_repeats_the_filter() {
        let filter = Filter {
            severities: Severities::Urgent,
            client: Some("--codex".into()),
            window: Some(Window::Day),
        };
        let args = export_args(&filter, "summary");
        assert_eq!(
            args[..8],
            [
                "export",
                "--format",
                "summary",
                "--severity",
                "high",
                "--severity",
                "critical",
                "--client=--codex"
            ]
        );
        assert!(args[8].starts_with("--since=20") && args.len() == 9);
        assert_eq!(export_args(&Filter::default(), "jsonl").len(), 3);
    }

    #[test]
    fn the_dialog_says_where_an_export_differs_from_the_page() {
        let mut filter = Filter::default();
        let all = "Any severity, any agent, all time";
        assert_eq!(about(&filter, false), [all, "Includes suppressed findings"]);
        filter.severities = Severities::Suppressed;
        let but = "Includes findings that are not suppressed";
        assert_eq!(about(&filter, true), [all, but, "Ignores the search"]);
    }

    #[test]
    fn formats_come_from_the_installed_version() {
        let catalog: Catalog = serde_json::from_str(
            r#"{"telltale_version": "1", "commands": [{"path": ["export"], "about": "",
                "effect": "read", "run": "once", "args": [{"id": "format", "kind": "value",
                "choices": ["jsonl", "timeline-text", "parquet"]}]}]}"#,
        )
        .unwrap();
        assert_eq!(formats(Some(&catalog)), ["jsonl", "parquet"]);
        assert_eq!(formats(None), FORMATS);
    }
}
