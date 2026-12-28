//! Checking the rules, trying them on a file, and exporting the defaults.

use std::ffi::OsString;
use std::path::Path;

use rune::{El, FileDialogOptions, Tx, col, text};
use rune_kit::{Button, ButtonVariant, Dialog, Kit};
use serde::Deserialize;

use super::Page;
use crate::app::{App, NoticeId};
use crate::cli::{Cancel, Output};
use crate::ui;

/// What a tool found, shown in a dialog.
#[derive(Debug, PartialEq, Eq)]
pub struct Report {
    title: String,
    summary: String,
    details: Vec<Detail>,
}

#[derive(Debug, PartialEq, Eq)]
struct Detail {
    name: String,
    about: String,
}

#[derive(Deserialize)]
struct Checked {
    rule_count: usize,
    #[serde(default)]
    notices: Vec<Notice>,
}

#[derive(Deserialize)]
struct Notice {
    rule_id: String,
    message: String,
}

#[derive(Deserialize)]
struct Tested {
    matches: Vec<Match>,
}

#[derive(Deserialize)]
struct Match {
    severity: String,
    risk_score: u64,
    rule_ids: Vec<String>,
}

/// Shows `report` in place of the notice that said it was on its way.
fn report(app: &mut App, progress: NoticeId, report: Report) {
    app.end_notice(progress);
    app.page_mut::<Page>().report = Some(report);
}

pub fn check(app: &mut App, tx: &mut Tx) {
    let progress = app.progress("Checking rules…", tx);
    app.run(["rules", "validate"], move |app, output, _| {
        report(app, progress, checked(output.and_then(Output::json)));
    });
}

fn checked(result: Result<Checked, String>) -> Report {
    let (title, summary, notices) = match result {
        Err(error) => ("The rules have a problem", error, Vec::new()),
        Ok(Checked {
            rule_count,
            notices,
        }) => {
            let on = format!("{} on.", ui::count(rule_count, "rule"));
            if notices.is_empty() {
                ("The rules are valid", on, notices)
            } else {
                let found = ui::count(notices.len(), "notice");
                ("The rules are valid", format!("{on} {found}:"), notices)
            }
        }
    };
    let detail = |notice: Notice| Detail {
        name: notice.rule_id,
        about: notice.message,
    };
    Report {
        title: title.into(),
        summary,
        details: notices.into_iter().map(detail).collect(),
    }
}

/// `telltale rules test` reads every file as a Codex session.
pub fn test_file(tx: &mut Tx) {
    let options = FileDialogOptions {
        title: "Test the rules on a Codex session".into(),
        filters: vec![("Codex sessions".into(), vec!["jsonl".into()])],
        ..FileDialogOptions::default()
    };
    tx.open_file(options, |app: &mut App, answer, tx| match answer {
        Ok(Some(path)) => test(app, &path, tx),
        Ok(None) => {}
        Err(error) => app.fail(error.to_string(), tx),
    });
}

fn test(app: &mut App, path: &Path, tx: &mut Tx) {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let name = name.into_owned();
    let progress = app.progress(format!("Testing {name}…"), tx);
    let args: [OsString; 3] = ["rules".into(), "test".into(), path.into()];
    app.run(args, move |app, output, _| {
        let result = output.and_then(Output::json);
        report(app, progress, tested(&name, result));
    });
}

fn tested(name: &str, result: Result<Tested, String>) -> Report {
    let matches = match result {
        Ok(tested) => tested.matches,
        Err(error) => {
            return Report {
                title: format!("{name} could not be tested"),
                summary: error,
                details: Vec::new(),
            };
        }
    };
    let detail = |found: Match| Detail {
        name: format!(
            "{}, score {}",
            super::data::severity(&found.severity)
                .map_or(found.severity.as_str(), |severity| severity.label()),
            found.risk_score
        ),
        about: found.rule_ids.join("\n"),
    };
    Report {
        title: name.into(),
        summary: match matches.len() {
            0 => "No rule matched.".into(),
            found => format!("{}:", ui::count(found, "finding")),
        },
        details: matches.into_iter().map(detail).collect(),
    }
}

pub fn export(tx: &mut Tx) {
    let options = FileDialogOptions {
        title: "Export the default rules".into(),
        file_name: Some("telltale-default-rules.yaml".into()),
        filters: vec![("YAML".into(), vec!["yaml".into(), "yml".into()])],
        ..FileDialogOptions::default()
    };
    tx.save_file(options, |app: &mut App, answer, tx| match answer {
        Ok(Some(path)) => export_to(app, &path),
        Ok(None) => {}
        Err(error) => app.fail(error.to_string(), tx),
    });
}

fn export_to(app: &mut App, path: &Path) {
    let Some(cli) = app.cli.clone() else { return };
    let mut args: Vec<OsString> = ["rules", "export-default", "--output"]
        .map(Into::into)
        .into();
    args.push(path.into());
    let path = path.to_owned();
    app.spawn(
        move || {
            // The dialog asked before it returned a file that exists.
            if path.exists() {
                args.push("--force".into());
            }
            cli.run(args, &Cancel::default())
                .map_err(|error| error.to_string())
                .and_then(Output::text)
        },
        |app, result, tx| match result {
            Ok(_) => app.notify("Default rules exported.", tx),
            Err(error) => app.fail(error, tx),
        },
    );
}

pub fn dialog(report: &Report, k: &Kit, layer: &mut Vec<El>) {
    let close = |app: &mut App| app.page_mut::<Page>().report = None;
    let mut body = col().w_full().gap(ui::INSET).child(
        text(report.summary.clone())
            .font(k.ty.ui)
            .color(k.c.text_muted)
            .wrap(),
    );
    for detail in &report.details {
        body = body.child(ui::field(k, &detail.name, &detail.about));
    }
    let done = Button::new("Done")
        .variant(ButtonVariant::Contrast)
        .on_press(close)
        .build(k)
        .key("rules-report-done");
    Dialog::new("rules-report", report.title.clone())
        .open(true)
        .width(440.0)
        .fit()
        .body_padded(true)
        .child(body)
        .footer(ui::footer([done]))
        .on_close(close)
        .build(k, layer);
}

#[cfg(test)]
pub fn report_for_test(app: &mut App) {
    let output = r#"{"rule_count": 3, "notices": [{"rule_id": "a", "message": "Left out"}]}"#;
    let checked = checked(Ok(serde_json::from_str(output).unwrap()));
    report(app, NoticeId::default(), checked);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_result_ends_its_own_notice_and_no_other() {
        use crate::app::testing;
        for fails_meanwhile in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let app = testing::app(root.path(), Some("/no/such/telltale"));
            let mut runtime = testing::runtime(app);
            runtime.update(|app, tx| {
                check(app, tx);
                if fails_meanwhile {
                    app.fail("It broke.", tx);
                }
            });
            testing::settle(&mut runtime, |app| app.page::<Page>().report.is_some());
            let notice = runtime.find("notice").is_some();
            assert_eq!(notice, fails_meanwhile);
        }
    }

    #[test]
    fn a_check_reports_the_count_and_each_notice() {
        let output = r#"{"status": "ok", "rule_count": 37, "notices": [
            {"kind": "override_left_out", "rule_id": "no.such", "message": "It was left out"}]}"#;
        let report = checked(serde_json::from_str(output).map_err(|_| String::new()));
        assert_eq!(report.summary, "37 rules on. 1 notice:");
        assert_eq!(report.details[0].name, "no.such");
        assert_eq!(checked(Err("bad file".into())).summary, "bad file");
    }

    #[test]
    fn a_test_lists_what_each_finding_matched() {
        let output = r#"{"match_count": 1, "matches": [{"categories": ["execution"],
            "risk_score": 70, "rule_ids": ["a.b", "c.d"], "session_id": "s", "severity": "high"}]}"#;
        let report = tested(
            "s.jsonl",
            serde_json::from_str(output).map_err(|_| String::new()),
        );
        assert_eq!(report.summary, "1 finding:");
        assert_eq!(report.details[0].name, "High, score 70");
        assert_eq!(report.details[0].about, "a.b\nc.d");
        let none = tested("s.jsonl", Ok(Tested { matches: vec![] }));
        assert_eq!(none.summary, "No rule matched.");
    }
}
