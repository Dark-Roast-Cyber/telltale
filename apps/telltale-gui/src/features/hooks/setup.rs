//! "Set up": the hooks Telltale prints for one harness and where they go.
//! Merging them into a harness's settings is the user's decision, so the app
//! copies, saves where the user says, and shows the folder. It never edits a
//! harness file.

use std::fs::File;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use rune::{El, FileDialogOptions, ScrollSpec, Tx, col, row, text};
use rune_kit::{
    Button, ButtonVariant, Collapsible, CopyButton, Dialog, Kit, LinkVariant, ScrollBar,
};

use super::Page;
use crate::app::App;
use crate::cli::Cli;
use crate::events::inert;
use crate::harness::{self, Guide, Install};
use crate::jobs::Load;
use crate::ui;

/// The harness pages of Telltale's documentation, one per harness name.
const DOCS: &str = "https://github.com/Dark-Roast-Cyber/telltale/blob/main/docs/hooks/harnesses";
const MAX_NOTES: usize = 8_000;

pub(super) struct Setup {
    harness: String,
    printed: Load<Printed>,
    notes_open: bool,
}

/// What `telltale hooks <harness> settings` answered.
#[derive(Debug, PartialEq, Eq)]
struct Printed {
    /// `None` for a harness whose hooks Telltale cannot print.
    document: Option<String>,
    notes: String,
    target: Option<Target>,
}

/// The harness's own file for one user.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Target {
    path: PathBuf,
    exists: bool,
    /// The file, or the nearest folder above it that exists.
    reveal: Option<PathBuf>,
}

impl Target {
    fn find(guide: &Guide) -> Option<Self> {
        let path = guide.target(|name| std::env::var_os(name).map(PathBuf::from))?;
        let reveal = path.ancestors().find(|path| path.exists());
        Some(Self {
            exists: path.exists(),
            reveal: reveal.map(Path::to_path_buf),
            path,
        })
    }
}

pub(super) fn open(app: &mut App, harness: &str) {
    let Some(cli) = app.cli.clone() else { return };
    let mut printed = Load::default();
    let ticket = printed.begin();
    app.page_mut::<Page>().setup = Some(Setup {
        harness: harness.to_owned(),
        printed,
        notes_open: false,
    });
    let (name, owner) = (harness.to_owned(), harness.to_owned());
    app.spawn(
        move || print(&cli, &name),
        move |app, result, _| {
            if let Some(setup) = &mut app.page_mut::<Page>().setup
                && setup.harness == owner
            {
                setup.printed.finish(ticket, result);
            }
        },
    );
}

fn print(cli: &Cli, harness: &str) -> Result<Printed, String> {
    let command = harness::hook_command(&cli.program().to_string_lossy(), harness, cfg!(windows))
        .ok_or("The path to Telltale has a character that is not safe in a hook. Move Telltale to another folder.")?;
    let output = cli.run(["hooks", harness, "settings", &command])?;
    let notes: Vec<_> = output
        .stderr
        .lines()
        .map(|line| line.strip_prefix("telltale hooks: ").unwrap_or(line))
        .collect();
    let printed = output.success() && !output.stdout.trim().is_empty();
    Ok(Printed {
        document: printed.then_some(output.stdout),
        notes: inert(notes.join("\n").trim(), MAX_NOTES),
        target: harness::guide(harness).and_then(Target::find),
    })
}

fn close(app: &mut App) {
    app.page_mut::<Page>().setup = None;
    // The steps may have been done.
    super::load_status(app);
}

fn save(app: &mut App, tx: &mut Tx) {
    let Some(setup) = &app.page::<Page>().setup else {
        return;
    };
    let Some(printed) = &setup.printed.value else {
        return;
    };
    let Some(document) = printed.document.clone() else {
        return;
    };
    let own_file = harness::guide(&setup.harness).is_some_and(|guide| guide.own_file);
    // A file with other settings in it is to be merged with, not replaced,
    // also when the agent makes it while this dialog is open.
    let shared = printed.target.as_ref().filter(|_| !own_file);
    let shared = shared.map(|target| target.path.clone());
    let place = printed.target.as_ref();
    let place = place.filter(|target| own_file || !target.exists);
    let options = FileDialogOptions {
        title: "Save hooks".into(),
        // Only a folder that is there: `reveal` is then the file or its folder.
        directory: place
            .and_then(|target| {
                let folder = target.path.parent()?;
                target
                    .reveal
                    .as_ref()?
                    .starts_with(folder)
                    .then_some(folder)
            })
            .map(Path::to_path_buf),
        file_name: Some(
            place
                .and_then(|target| target.path.file_name())
                .map_or_else(
                    || format!("telltale-{}.json", setup.harness),
                    |name| name.to_string_lossy().into_owned(),
                ),
        ),
        ..FileDialogOptions::default()
    };
    tx.save_file(options, move |app: &mut App, answer, tx| {
        let Some(path) = app.picked(answer, tx) else {
            return;
        };
        app.spawn(
            move || write(&path, &document, shared.as_deref()),
            |app, result, tx| match result {
                Ok(()) => app.notify("Hooks saved.", tx),
                Err(error) => app.fail(error, tx),
            },
        );
    });
}

/// Writes the document where the user said. `shared` holds more than hooks, so
/// it is only ever created.
fn write(path: &Path, document: &str, shared: Option<&Path>) -> Result<(), String> {
    let result = if shared.is_some_and(|shared| is_same_file(path, shared)) {
        File::create_new(path).and_then(|mut file| file.write_all(document.as_bytes()))
    } else {
        std::fs::write(path, document)
    };
    result.map_err(|error| match error.kind() {
        ErrorKind::AlreadyExists => {
            "That file has other settings. Merge the hooks into it instead.".into()
        }
        _ => format!("The hooks were not saved: {error}"),
    })
}

/// Whether both name one file, which need not exist yet.
fn is_same_file(a: &Path, b: &Path) -> bool {
    let resolved = |path: &Path| {
        path.canonicalize().ok().or_else(|| {
            let folder = path.parent()?.canonicalize().ok()?;
            Some(folder.join(path.file_name()?))
        })
    };
    a == b || resolved(a).is_some_and(|a| resolved(b) == Some(a))
}

pub(super) fn dialog(app: &App, k: &Kit, layer: &mut Vec<El>) {
    let page = app.page::<Page>();
    let Some(setup) = &page.setup else { return };
    let body = match (&setup.printed.value, &setup.printed.error) {
        (Some(printed), _) => steps(page, setup, printed, k),
        (None, Some(error)) => note(k, error),
        (None, None) => col().w_full().h(160.0).child(ui::loading(k)),
    };
    let docs = format!("{DOCS}/{}.md", setup.harness);
    // A link starts where the text above it does.
    let guide = ui::link("Read the guide")
        .variant(LinkVariant::Muted)
        .on_press(move |app: &mut App, tx: &mut Tx| {
            app.browse(&docs, tx);
        })
        .build(k)
        .key("setup-guide");
    let done = ui::primary("Done")
        .on_press(close)
        .build(k)
        .key("setup-done");
    Dialog::new("setup", format!("Set up {}", page.name(&setup.harness)))
        .open(true)
        .width(560.0)
        .fit()
        .body_padded(true)
        .body_scrollable(true)
        .child(body)
        .footer(
            row()
                .w_full()
                .gap(ui::NEAR)
                .center_y()
                .child(guide)
                .child(rune::spacer())
                .child(done),
        )
        .on_close(close)
        .build(&ui::dialog_kit(k), layer);
}

fn steps(page: &Page, setup: &Setup, printed: &Printed, k: &Kit) -> El {
    let mut body = col().w_full().gap(ui::GAP);
    let Some(document) = &printed.document else {
        body = body.child(note(
            k,
            "Telltale has no hooks to print for this agent. The guide shows how to install them by hand.",
        ));
        if let Some(target) = &printed.target {
            body = body.child(place(k, target));
        }
        return body.children(notes(setup, printed, k));
    };
    let guide = harness::guide(&setup.harness);
    let merge = guide.is_none_or(|guide| !guide.own_file)
        && printed.target.as_ref().is_none_or(|target| target.exists);
    // Otherwise the file has other settings, or its place is not known.
    let is_file = printed.target.is_some() && !merge;
    let mut number = 0;
    let mut step = |words: &str| {
        number += 1;
        heading(k, number, words)
    };
    body = body.child(
        col()
            .w_full()
            .gap(ui::NEAR)
            .child(step("Copy the hooks"))
            .child(indented(preview(k, document, !is_file))),
    );
    let words = match (&printed.target, merge) {
        (None, _) => "Add them to the agent's own settings",
        (Some(_), true) => "Merge them into this file and keep what it has",
        (Some(_), false) => "Save them as this file",
    };
    let mut second = col().w_full().gap(ui::NEAR).child(step(words));
    if let Some(target) = &printed.target {
        second = second.child(indented(place(k, target)));
        if is_file {
            second = second.child(indented(row().child(save_as(k))));
        }
    }
    body = body.child(second);
    if let Some(guide) = guide {
        // One sentence is a step like the others; two need their full stops.
        let then = guide.then;
        let single = then.strip_suffix('.').filter(|then| !then.contains(". "));
        body = body.child(step(single.unwrap_or(then)));
    }
    let harnesses = page
        .status
        .current()
        .into_iter()
        .flat_map(|status| &status.harnesses);
    let installed = harnesses
        .filter(|harness| harness.name == setup.harness)
        .any(|harness| harness.install() == Install::Installed);
    if installed {
        body = body.child(note(k, "Already installed. Repeat this if Telltale moved."));
    }
    body.children(notes(setup, printed, k))
}

/// Below a step's words, past its number.
fn indented(content: El) -> El {
    col().w_full().pl(NUMBER + ui::NEAR).child(content)
}

/// The room a step's number takes.
const NUMBER: f32 = 12.0;

fn heading(k: &Kit, number: usize, words: &str) -> El {
    row()
        .w_full()
        .gap(ui::NEAR)
        .child(
            ui::label(k, number.to_string())
                .color(k.c.text_faint)
                .w(NUMBER),
        )
        .child(
            text(words.to_owned())
                .font(k.ty.ui_medium)
                .color(k.c.text_base)
                .grow(1.0)
                .min_w(0.0)
                .wrap(),
        )
}

fn note(k: &Kit, words: &str) -> El {
    text(words.to_owned())
        .font(k.ty.ui)
        .color(k.c.text_muted)
        .wrap()
}

/// `saves`: the hooks can be saved from here, and not in a step of its own.
fn preview(k: &Kit, document: &str, saves: bool) -> El {
    let code = col()
        .key("setup-document")
        .w_full()
        .h(152.0)
        .radius(k.radius.md)
        .fill(k.c.bg_deep)
        .border(1.0, k.c.border_weak)
        .scroll(ScrollSpec::default())
        .child(
            text(document.to_owned())
                .font(k.ty.mono)
                .color(k.c.text_base)
                .padding(ui::INSET)
                .w_full()
                .wrap_anywhere()
                .selectable(true),
        )
        .scroll_bar(k);
    let copy = CopyButton::new(document)
        .label("Copy hooks")
        .variant(ButtonVariant::Neutral)
        .show_label(true)
        .build(k)
        .key("setup-copy");
    let save = saves.then(|| save_as(k));
    col()
        .w_full()
        .gap(ui::NEAR)
        .child(code)
        .child(row().gap(ui::NEAR).child(copy).children(save))
}

fn save_as(k: &Kit) -> El {
    Button::new("Save as…")
        .variant(ButtonVariant::Neutral)
        .on_press(save)
        .build(k)
        .key("setup-save")
}

/// The harness's file, with a way to its folder.
fn place(k: &Kit, target: &Target) -> El {
    let path = target.path.to_string_lossy().into_owned();
    let mut line = row()
        .w_full()
        .gap(ui::NEAR)
        .center_y()
        .child(
            text(path.clone())
                .key("setup-target")
                .font(k.ty.mono)
                .color(k.c.text_muted)
                .grow(1.0)
                .truncate_middle()
                .help_when_truncated(path.clone()),
        )
        .child(
            CopyButton::new(path)
                .label("Copy path")
                .help("Copy path")
                .build(k)
                .key("setup-copy-path"),
        );
    if let Some(reveal) = target.reveal.clone() {
        line = line.child(
            Button::new("Show folder")
                .variant(ButtonVariant::Neutral)
                .on_press(move |app: &mut App, tx: &mut Tx| {
                    app.reveal(&reveal, tx);
                })
                .build(k)
                .key("setup-reveal"),
        );
    }
    line
}

fn notes(setup: &Setup, printed: &Printed, k: &Kit) -> Option<El> {
    if printed.notes.is_empty() {
        return None;
    }
    let mut notes = Collapsible::new("Notes", setup.notes_open)
        .key("setup-notes")
        .ghost()
        .arrow_always()
        .on_toggle(|app: &mut App| {
            if let Some(setup) = &mut app.page_mut::<Page>().setup {
                setup.notes_open = !setup.notes_open;
            }
        });
    if setup.notes_open {
        // Each line is a sentence of its own.
        let lines = printed.notes.lines().map(|line| {
            let line = ui::note(k, ui::capitalized(line));
            line.color(k.c.text_muted).selectable(true)
        });
        notes = notes.child(col().w_full().pt(ui::TIGHT).gap(ui::NEAR).children(lines));
    }
    Some(notes.build(k))
}

#[cfg(test)]
mod tests {
    use super::write;

    #[test]
    fn settings_that_hold_more_than_hooks_are_never_replaced() {
        let root = tempfile::tempdir().unwrap();
        let settings = root.path().join("settings.json");
        std::fs::write(&settings, "{\"model\":\"x\"}").unwrap();
        // The same file by another spelling.
        let spelled = root.path().join(".").join("settings.json");
        assert!(write(&spelled, "{}", Some(&settings)).is_err());
        assert_eq!(
            std::fs::read_to_string(&settings).unwrap(),
            "{\"model\":\"x\"}"
        );
        let other = root.path().join("telltale-claude-code.json");
        write(&other, "{}", Some(&settings)).unwrap();
        assert_eq!(std::fs::read_to_string(other).unwrap(), "{}");
    }

    #[test]
    fn shared_settings_are_created_once_and_never_over_a_newer_file() {
        let root = tempfile::tempdir().unwrap();
        let settings = root.path().join("settings.json");
        // It is not there when the dialog opens.
        let spelled = root.path().join(".").join("settings.json");
        assert!(super::is_same_file(&spelled, &settings));
        write(&spelled, "{}", Some(&settings)).unwrap();
        // The agent has written it since.
        std::fs::write(&settings, "{\"model\":\"x\"}").unwrap();
        let refused = write(&spelled, "{}", Some(&settings)).unwrap_err();
        assert!(refused.contains("Merge"), "{refused}");
        assert_eq!(
            std::fs::read_to_string(&settings).unwrap(),
            "{\"model\":\"x\"}"
        );
    }
}
