//! "Suppress": one more entry in the user's allowlist file.
//!
//! Telltale accepts exactly one allowlist file across all configuration
//! roots, so an entry goes into the file the user has, as added text. The
//! user's other entries and comments stay as they are; a file where that
//! cannot be shown to hold is not touched.

use std::sync::Arc;

use rune::{El, Tx, col, row, text};
use rune_kit::{
    Button, ButtonVariant, Dialog, Kit, RadioGroup, RadioItem, Select, SelectOption, SelectState,
};
use serde_yaml::Value;
use time::OffsetDateTime;

use super::Page;
use crate::app::App;
use crate::cli::Cli;
use crate::config::{self, MANAGED, Rejection};
use crate::environment::Environment;
use crate::events::inert_line;
use crate::features::show_files;
use crate::harness::agent_name;
use crate::ui;

const FOLDER: &str = "allowlists.d";

/// An entry the user is about to add.
pub(super) struct Draft {
    /// Tells this draft from a later one when a job ends.
    id: Arc<()>,
    client: String,
    session: String,
    /// The finding's rules with their titles, the leading one first.
    rules: Vec<(String, String)>,
    rule: String,
    rule_select: SelectState,
    /// This session only, or every session of this agent.
    session_only: bool,
    saving: bool,
    /// Why the entry cannot be added.
    problem: Option<String>,
}

#[cfg(all(test, unix))]
impl Draft {
    pub(super) fn is_untouched(&self) -> bool {
        !self.saving && self.problem.is_none()
    }
}

/// Opens the dialog for the open finding.
pub(super) fn open(app: &mut App, _: &mut Tx) {
    let page = app.page::<Page>();
    if page.suppress.as_ref().is_some_and(|draft| draft.saving) {
        return;
    }
    let finding = page
        .selected
        .as_deref()
        .and_then(|id| app.events.finding(id));
    let Some(finding) = finding else { return };
    let titles = app.events.rules();
    let Some(lead) = finding.lead_rule(titles).map(str::to_owned) else {
        return;
    };
    let mut rules: Vec<(String, String)> = finding
        .rule_ids
        .iter()
        .map(|id| (id.clone(), inert_line(titles.title(id).unwrap_or(id))))
        .collect();
    rules.sort_by_key(|(id, _)| *id != lead);
    let common = finding.record.common();
    let id = Arc::new(());
    let draft = Draft {
        id: Arc::clone(&id),
        client: common.client.clone(),
        session: common.session_id.clone(),
        rules,
        rule: lead,
        rule_select: SelectState::default(),
        session_only: true,
        saving: false,
        problem: None,
    };
    app.page_mut::<Page>().suppress = Some(draft);
    let environment = app.environment.clone();
    app.spawn(
        move || target(&environment).err(),
        move |app, problem, _| {
            if let (Some(draft), Some(problem)) = (own(app, &id), problem) {
                draft.problem = Some(problem);
            }
        },
    );
}

/// The open draft, if it is the one a job was started for.
fn own<'a>(app: &'a mut App, id: &Arc<()>) -> Option<&'a mut Draft> {
    let draft = app.page_mut::<Page>().suppress.as_mut();
    draft.filter(|draft| Arc::ptr_eq(&draft.id, id))
}

/// Closes the dialog, but not while its entry is being written.
fn close(app: &mut App) {
    let suppress = &mut app.page_mut::<Page>().suppress;
    suppress.take_if(|draft| !draft.saving);
}

fn edit(app: &mut App, change: impl FnOnce(&mut Draft)) {
    if let Some(draft) = &mut app.page_mut::<Page>().suppress
        && !draft.saving
    {
        change(draft);
    }
}

pub(super) fn dialog(draft: &Draft, k: &Kit, layer: &mut Vec<El>) {
    let mut inner = Vec::new();
    let note = |value: &str| {
        text(value.to_owned())
            .font(k.ty.ui)
            .color(k.c.text_muted)
            .wrap()
    };
    let mut body = col().w_full().gap(ui::GAP);
    let cancel = Button::new("Cancel")
        .variant(ButtonVariant::Ghost)
        .disabled(draft.saving)
        .on_press(close)
        .build(k)
        .key("suppress-cancel");
    let go;
    if let Some(problem) = &draft.problem {
        body = body.child(note(problem));
        go = Button::new("Open config files")
            .variant(ButtonVariant::Contrast)
            .on_press(|app: &mut App, tx: &mut Tx| {
                close(app);
                show_files(app, None, tx);
            })
            .build(k)
            .key("suppress-files");
    } else {
        body = body.child(rule_choice(draft, k, &mut inner)).child(
            RadioGroup::new()
                .key("suppress-scope")
                .label("Where")
                .hide_label()
                .disabled(draft.saving)
                .item(
                    RadioItem::new("In this session", draft.session_only)
                        .key("suppress-session")
                        .on_select(|app: &mut App| edit(app, |draft| draft.session_only = true)),
                )
                .item(
                    RadioItem::new(
                        format!("In every {} session", agent_name(&draft.client)),
                        !draft.session_only,
                    )
                    .key("suppress-everywhere")
                    .on_select(|app: &mut App| edit(app, |draft| draft.session_only = false)),
                )
                .build(k),
        );
        body = body.child(note(
            "Findings with only this rule and routine activity no longer count as a risk. If another rule matches too, the whole finding still counts.",
        ));
        go = Button::new("Suppress")
            .variant(ButtonVariant::Contrast)
            .disabled(draft.saving)
            .on_press(submit)
            .build(k)
            .key("suppress-go");
    }
    Dialog::new("suppress", "Suppress findings")
        .open(true)
        .width(440.0)
        .fit()
        .body_padded(true)
        .body_scrollable(true)
        .child(body)
        .footer(ui::footer([cancel, go]))
        .on_close(close)
        .build(k, layer);
    layer.append(&mut inner);
}

fn rule_choice(draft: &Draft, k: &Kit, layer: &mut Vec<El>) -> El {
    if let [(_, title)] = draft.rules.as_slice() {
        return text(title.clone())
            .font(k.ty.ui_medium)
            .color(k.c.text_base)
            .wrap();
    }
    let options = draft
        .rules
        .iter()
        .map(|(id, title)| SelectOption::new(id.clone(), title.clone()));
    let select = Select::options("suppress-rule", options)
        .label("Rule")
        .current(Some(&draft.rule))
        .disabled(draft.saving)
        .appearance(rune_kit::SelectAppearance::Field)
        .fill()
        .open_state(&draft.rule_select, |app: &mut App| {
            // The dialog, and with it the list, is only there with a draft.
            let draft = app.page_mut::<Page>().suppress.as_mut();
            &mut draft.expect("an open dialog has a draft").rule_select
        })
        .on_choose(|app: &mut App, id, _| edit(app, |draft| draft.rule = id.to_owned()))
        .build(k, layer);
    row().w_full().child(select)
}

fn submit(app: &mut App, _: &mut Tx) {
    let Some(cli) = app.cli.clone() else { return };
    let environment = app.environment.clone();
    let Some(draft) = &mut app.page_mut::<Page>().suppress else {
        return;
    };
    if draft.saving {
        return;
    }
    draft.saving = true;
    let id = Arc::clone(&draft.id);
    let entry = Entry {
        client: draft.client.clone(),
        session: draft.session_only.then(|| draft.session.clone()),
        rule: draft.rule.clone(),
    };
    app.quit_told = false;
    app.save(
        move || add(&cli, &environment, &entry),
        move |app, result, tx| match result {
            Ok(added) => {
                if own(app, &id).is_some() {
                    app.page_mut::<Page>().suppress = None;
                }
                if added == Added::NewFile {
                    // `telltale watch` looks for new files when it starts.
                    app.restart_monitor();
                }
                let done = if added == Added::Already {
                    "This is suppressed already."
                } else {
                    "Suppressed from the next scan on."
                };
                app.notify(done, tx);
            }
            Err(problem) => match own(app, &id) {
                Some(draft) => {
                    draft.saving = false;
                    draft.problem = Some(problem);
                    app.quit_failed = true;
                }
                None => app.fail(problem, tx),
            },
        },
    );
}

struct Entry {
    client: String,
    session: Option<String>,
    rule: String,
}

#[derive(Debug, PartialEq, Eq)]
enum Added {
    Already,
    NewFile,
    Entry,
}

/// The name of the user's allowlist file, `None` when there is no allowlist.
fn target(environment: &Environment) -> Result<Option<String>, String> {
    let files: Vec<_> = config::list(environment)
        .into_iter()
        .filter(|file| file.folder == FOLDER)
        .collect();
    match files.as_slice() {
        [] => Ok(None),
        [file] if file.editable => Ok(Some(file.name())),
        [_] => Err("The allowlist of this computer is managed by its administrator.".into()),
        _ => Err(format!(
            "Telltale accepts one allowlist file and there are {}. Merge them first.",
            files.len()
        )),
    }
}

/// Adds `entry`, again when another program changed the file meanwhile.
fn add(cli: &Cli, environment: &Environment, entry: &Entry) -> Result<Added, String> {
    for _ in 0..5 {
        match add_once(cli, environment, entry) {
            Err(Rejection::Changed) => {}
            Err(Rejection::Refused(reason)) => return Err(reason),
            Ok(added) => return Ok(added),
        }
    }
    Err("The allowlist keeps changing. Try again.".into())
}

fn add_once(cli: &Cli, environment: &Environment, entry: &Entry) -> Result<Added, Rejection> {
    let name = target(environment)?;
    let (name, opened, added) = match name {
        None => (MANAGED.to_owned(), None, Added::NewFile),
        Some(name) => {
            let path = environment.user_config.join(FOLDER).join(&name);
            (name, Some(config::read(&path)?), Added::Entry)
        }
    };
    let new = "# Written by the Telltale app.\nversion: 1\n";
    match append(opened.as_deref().unwrap_or(new), entry) {
        Ok(None) => Ok(Added::Already),
        Ok(Some(contents)) => {
            let (opened, contents) = (opened.as_deref(), Some(contents.as_str()));
            config::save_over(cli, environment, FOLDER, &name, opened, contents)?;
            Ok(added)
        }
        Err(()) => Err(format!(
            "{} is written in a way this app cannot extend safely. Add the entry there.",
            inert_line(&name)
        )
        .into()),
    }
}

impl Entry {
    /// The entry as YAML lines, the first one starting with "- ". JSON
    /// strings are YAML strings, so any value stays a value.
    fn lines(&self) -> Vec<String> {
        let quoted = |value: &str| serde_json::Value::from(value).to_string();
        let day = OffsetDateTime::now_utc().date();
        let name = format!("{} (Telltale app, {day})", self.rule);
        let mut lines = vec![
            format!("- name: {}", quoted(&name)),
            format!("  clients: [{}]", quoted(&self.client)),
        ];
        if let Some(session) = &self.session {
            lines.push(format!("  session_ids: [{}]", quoted(session)));
        }
        lines.push(format!("  rule_ids: [{}]", quoted(&self.rule)));
        lines
    }
}

/// `contents` with `entry` added to `suppressions` and nothing else changed:
/// `None` when an equal entry is there already, an error when the result
/// does not read back as exactly that.
fn append(contents: &str, entry: &Entry) -> Result<Option<String>, ()> {
    let entry_lines = entry.lines();
    let added: Value = serde_yaml::from_str::<Value>(&entry_lines.join("\n"))
        .ok()
        .and_then(|list| list.as_sequence()?.first().cloned())
        .ok_or(())?;
    let before: Value = serde_yaml::from_str(contents).map_err(drop)?;
    let mut expected = before.as_mapping().cloned().ok_or(())?;
    let key = Value::from("suppressions");
    let mut entries = match expected.get(&key) {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Sequence(entries)) => entries.clone(),
        Some(_) => return Err(()),
    };
    if entries.iter().any(|other| same_criteria(other, &added)) {
        return Ok(None);
    }
    entries.push(added);
    expected.insert(key, Value::Sequence(entries));

    let written = insert(contents, &entry_lines);
    let after: Value = serde_yaml::from_str(&written).map_err(drop)?;
    if after == Value::Mapping(expected) {
        Ok(Some(written))
    } else {
        Err(())
    }
}

/// Whether two entries match the same findings; their names do not matter,
/// and an absent list means the same as an empty one.
fn same_criteria(one: &Value, other: &Value) -> bool {
    let criteria = |entry: &Value| {
        let entry = entry.as_mapping()?;
        let mut criteria: Vec<(String, Value)> = entry
            .iter()
            .filter(|(key, value)| {
                key.as_str() != Some("name")
                    && !value.is_null()
                    && value.as_sequence().is_none_or(|list| !list.is_empty())
            })
            .map(|(key, value)| (key.as_str().unwrap_or_default().to_owned(), value.clone()))
            .collect();
        criteria.sort_by(|one, other| one.0.cmp(&other.0));
        Some(criteria)
    };
    criteria(one) == criteria(other)
}

/// Puts the entry after the last one of the `suppressions` block, in the
/// file's own indentation and line ends. The caller checks the result.
fn insert(contents: &str, entry: &[String]) -> String {
    let end = if contents.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    // Each line keeps its own end; only a last line without one gets it.
    let mut lines: Vec<String> = contents
        .split_inclusive('\n')
        .map(|line| match line.ends_with('\n') {
            true => line.to_owned(),
            false => format!("{line}{end}"),
        })
        .collect();
    let start = lines
        .iter()
        .position(|line| line.starts_with("suppressions:"));
    let (at, indent) = match start {
        None => {
            lines.push(format!("suppressions:{end}"));
            (lines.len(), "  ".to_owned())
        }
        Some(start) => {
            // "[]" cannot be followed by entries; a comment after it stays.
            if let Some(rest) = lines[start]
                .strip_prefix("suppressions:")
                .and_then(|rest| rest.trim_start().strip_prefix("[]"))
            {
                lines[start] = format!("suppressions:{rest}");
            }
            let block = lines[start + 1..]
                .iter()
                .take_while(|line| line.starts_with([' ', '\t', '#', '-', '\r', '\n']))
                .count();
            let block = start + 1..start + 1 + block;
            let is_content = |line: &String| {
                let line = line.trim_start();
                !line.is_empty() && !line.starts_with('#')
            };
            let last = block.clone().rev().find(|index| is_content(&lines[*index]));
            let first = block.clone().find(|index| is_content(&lines[*index]));
            let indent = first.map_or("  ".to_owned(), |first| {
                let line = &lines[first];
                line[..line.len() - line.trim_start().len()].to_owned()
            });
            (last.unwrap_or(start) + 1, indent)
        }
    };
    let entry = entry.iter().map(|line| format!("{indent}{line}{end}"));
    lines.splice(at..at, entry);
    lines.concat()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::app::testing;

    fn entry() -> Entry {
        Entry {
            client: "codex".into(),
            session: Some("[session:ab]\": x".into()),
            rule: "execution.shell".into(),
        }
    }

    fn entries(contents: &str) -> Vec<Value> {
        let document: Value = serde_yaml::from_str(contents).unwrap();
        document["suppressions"].as_sequence().unwrap().clone()
    }

    #[test]
    fn an_entry_is_added_and_everything_else_stays() {
        let files = [
            // The entries are not the last key, and comments sit everywhere.
            "# mine\nversion: 1\nsuppressions:\n    # why\n    - name: a # keep\n      rule_ids:\n        - x\n    # end\ndescription: last\n",
            "suppressions:\n- name: a\n  rule_ids: [x]\n",
            "version: 1\r\nsuppressions:\r\n  - name: a\r\n    rule_ids: [x]\r\n",
            "suppressions:\n  - name: a\n    rule_ids: [x]",
            "version: 1\r\nsuppressions:\n  - name: a\r\n    rule_ids: [x]\n",
        ];
        for file in files {
            let written = append(file, &entry()).unwrap().unwrap();
            let entries = entries(&written);
            assert_eq!(entries.len(), 2, "{written}");
            assert_eq!(entries[1]["session_ids"][0], "[session:ab]\": x");
            for line in file.split_inclusive('\n') {
                assert!(written.contains(line), "lost {line:?} in {written}");
            }
            assert_eq!(append(&written, &entry()), Ok(None), "added twice");
        }
    }

    #[test]
    fn an_empty_or_missing_list_takes_the_first_entry() {
        for file in [
            "version: 1\n",
            "version: 1\nsuppressions: []  # none yet\n",
            "suppressions:\nversion: 1\n",
        ] {
            let written = append(file, &entry()).unwrap().unwrap();
            assert_eq!(entries(&written).len(), 1, "{written}");
        }
    }

    #[test]
    fn a_file_that_cannot_be_extended_as_text_is_refused() {
        for file in [
            "suppressions: [{name: a, rule_ids: [x]}]\n",
            "{version: 1, suppressions: []}\n",
            "suppressions: text\n",
            "- a list\n",
            "not: [closed\n",
            "\"suppressions\":\n  - name: a\n",
        ] {
            assert_eq!(append(file, &entry()), Err(()), "{file}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn exactly_one_file_is_edited_and_two_are_refused() {
        let root = tempfile::tempdir().unwrap();
        let environment = Environment {
            log_path: root.path().join("events.jsonl"),
            system_config: Some(root.path().join("system")),
            user_config: root.path().join("user"),
        };
        let cli = Cli::new(testing::ACCEPTS);
        let user = environment.user_config.join(FOLDER);
        assert_eq!(add(&cli, &environment, &entry()), Ok(Added::NewFile));
        assert_eq!(add(&cli, &environment, &entry()), Ok(Added::Already));
        let wider = Entry {
            session: None,
            ..entry()
        };
        assert_eq!(add(&cli, &environment, &wider), Ok(Added::Entry));
        let written = config::read(&user.join(MANAGED)).unwrap();
        assert_eq!(entries(&written).len(), 2);

        let system = root.path().join("system").join(FOLDER);
        std::fs::create_dir_all(&system).unwrap();
        std::fs::write(system.join("site.yaml"), "version: 1\n").unwrap();
        assert!(add(&cli, &environment, &wider).unwrap_err().contains("2"));
        std::fs::remove_file(user.join(MANAGED)).unwrap();
        let managed = add(&cli, &environment, &wider).unwrap_err();
        assert!(managed.contains("administrator"));
        assert!(!user.join(MANAGED).exists());
    }

    #[cfg(unix)]
    #[test]
    fn entries_added_at_the_same_time_are_all_kept() {
        let root = tempfile::tempdir().unwrap();
        let environment = Environment {
            log_path: root.path().join("events.jsonl"),
            system_config: None,
            user_config: root.path().join("user"),
        };
        std::thread::scope(|scope| {
            for index in 0..4 {
                let environment = &environment;
                scope.spawn(move || {
                    let session = Some(format!("session-{index}"));
                    let entry = Entry { session, ..entry() };
                    add(&Cli::new(testing::ACCEPTS), environment, &entry).unwrap();
                });
            }
        });
        let path = environment.user_config.join(FOLDER).join(MANAGED);
        assert_eq!(entries(&config::read(&path).unwrap()).len(), 4);
    }
}
