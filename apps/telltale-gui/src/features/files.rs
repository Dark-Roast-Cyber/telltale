//! Config files: every file Telltale reads, as text.

use std::path::Path;

use rune::{El, KeyEvent, ScrollSpec, TextEdit, Tx, col, el, row};
use rune_kit::code_editor::gutter_width_for_lines;
use rune_kit::shell::{Sidebar, SidebarRow, SidebarSection};
use rune_kit::{
    Button, ButtonVariant, Callout, CodeEditor, Dialog, IconButton, IconButtonVariant, Kit,
    ScrollBar, TextInput, glyphs,
};

use super::{Feature, Group, Pages};
use crate::app::{App, Confirm};
use crate::cli::Cli;
use crate::config::{self, ConfigFile, FOLDERS, Folder, Rejection};
use crate::environment::Environment;
use crate::events::inert_line;
use crate::jobs::Load;
use crate::ui::{self, icons};

pub static FEATURE: Feature = Feature {
    id: "files",
    title: "Config files",
    icon: &icons::FILES,
    group: Group::Manage,
    requires: &[&["config", "validate"]],
    init,
    open,
    view,
    actions: None,
    badge: None,
};

const LIST_WIDTH: f32 = 224.0;

#[derive(Default)]
pub struct Page {
    files: Load<Vec<ConfigFile>>,
    /// Its error is why Telltale refuses the configuration on disk.
    check: Load<()>,
    selected: Option<ConfigFile>,
    content: Content,
    new: Option<NewFile>,
}

#[derive(Default)]
enum Content {
    #[default]
    Loading,
    Unreadable(String),
    Open(Box<Draft>),
}

impl Content {
    fn open(draft: Draft) -> Self {
        Self::Open(Box::new(draft))
    }
}

struct Draft {
    /// The file as it was read or last saved; `None` until it exists.
    opened: Option<String>,
    /// The file ends its lines as Windows does. The editor does not.
    crlf: bool,
    edit: TextEdit,
    saving: bool,
    problem: Option<Rejection>,
}

struct NewFile {
    folder: &'static Folder,
    name: TextEdit,
    problem: Option<&'static str>,
}

impl Draft {
    fn new(opened: Option<String>, contents: &str) -> Self {
        let crlf = contents.contains("\r\n") && !contents.replace("\r\n", "").contains('\n');
        let mut edit = TextEdit::new(if crlf {
            contents.replace("\r\n", "\n")
        } else {
            contents.to_owned()
        });
        edit.set_caret(0);
        Self {
            opened,
            crlf,
            edit,
            saving: false,
            problem: None,
        }
    }

    fn contents(&self) -> String {
        if self.crlf {
            self.edit.text.replace('\n', "\r\n")
        } else {
            self.edit.text.clone()
        }
    }

    fn is_changed(&self) -> bool {
        self.opened.as_ref() != Some(&self.contents())
    }
}

impl Page {
    fn draft(&self) -> Option<&Draft> {
        match &self.content {
            Content::Open(draft) => Some(draft),
            _ => None,
        }
    }

    fn draft_mut(&mut self) -> Option<&mut Draft> {
        match &mut self.content {
            Content::Open(draft) => Some(draft),
            _ => None,
        }
    }
}

fn init(pages: &mut Pages) {
    pages.insert(Page::default());
}

fn open(app: &mut App, _: &mut Tx) {
    if app.unsaved.is_none() {
        // The user may have left and discarded a draft.
        let page = app.page::<Page>();
        let never_saved = page.draft().is_some_and(|draft| draft.opened.is_none());
        match page.selected.clone() {
            Some(_) if never_saved => close(app),
            Some(file) => load(app, file),
            None => {}
        }
    }
    reload(app);
}

/// Lists the files and checks them again.
fn reload(app: &mut App) {
    let environment = app.environment.clone();
    let ticket = app.page_mut::<Page>().files.begin();
    app.spawn(
        move || config::list(&environment),
        move |app, files, _| app.page_mut::<Page>().files.finish(ticket, Ok(files)),
    );
    let Some(cli) = app.cli.clone() else { return };
    let environment = app.environment.clone();
    let ticket = app.page_mut::<Page>().check.begin();
    app.spawn(
        move || config::check(&cli, &environment),
        move |app, result, _| {
            let check = &mut app.page_mut::<Page>().check;
            check.finish(ticket, result);
        },
    );
}

fn close(app: &mut App) {
    let page = app.page_mut::<Page>();
    page.selected = None;
    page.content = Content::default();
    app.unsaved = None;
}

fn select(app: &mut App, file: ConfigFile, tx: &mut Tx) {
    if app.page::<Page>().selected.as_ref() == Some(&file) {
        return;
    }
    app.leave(tx, move |app, _| {
        app.page_mut::<Page>().content = Content::Loading;
        load(app, file.clone());
    });
}

fn load(app: &mut App, file: ConfigFile) {
    let path = file.path.clone();
    app.page_mut::<Page>().selected = Some(file.clone());
    app.spawn(
        move || config::read(&path),
        move |app, result, _| {
            let unsaved = app.unsaved.is_some();
            let page = app.page_mut::<Page>();
            if unsaved || page.selected.as_ref() != Some(&file) {
                return;
            }
            page.content = match (result, &page.content) {
                (Err(reason), _) => Content::Unreadable(reason),
                // Keep the caret and the undo steps.
                (Ok(text), Content::Open(draft))
                    if draft.opened.as_ref() == Some(&text) && !draft.is_changed() =>
                {
                    return;
                }
                (Ok(text), _) => Content::open(Draft::new(Some(text.clone()), &text)),
            };
        },
    );
}

/// Tells the app whether leaving would lose something.
fn mark(app: &mut App) {
    let page = app.page::<Page>();
    let changed = page.draft().is_some_and(Draft::is_changed);
    app.unsaved = page
        .selected
        .as_ref()
        .filter(|_| changed)
        .map(ConfigFile::name);
}

fn create(app: &mut App, tx: &mut Tx) {
    let user_config = app.environment.user_config.clone();
    let page = app.page_mut::<Page>();
    let Some(new) = &mut page.new else { return };
    let mut name = new.name.text.trim().to_owned();
    if !name.ends_with(".yaml") && !name.ends_with(".yml") {
        name.push_str(".yaml");
    }
    let taken = page.files.value.iter().flatten().any(|file| {
        file.editable && file.folder == new.folder.name && file.name().eq_ignore_ascii_case(&name)
    });
    new.problem = match config::check_name(new.folder.name, &name, false) {
        _ if name == ".yaml" => Some("Enter a name."),
        Err(_) => Some("Use letters, digits, dots and dashes."),
        Ok(()) if taken => Some("This file already exists."),
        Ok(()) => None,
    };
    if new.problem.is_some() {
        return;
    }
    let folder = new.folder;
    page.new = None;
    page.selected = Some(ConfigFile {
        folder: folder.name,
        path: user_config.join(folder.name).join(name),
        editable: true,
    });
    page.content = Content::open(Draft::new(None, folder.template));
    mark(app);
    tx.focus_when_shown("file-editor", false);
}

type Write = fn(&Cli, &Environment, &ConfigFile, Option<&str>, Option<&str>) -> Outcome;
type Outcome = Result<(), Rejection>;

fn if_unchanged(
    cli: &Cli,
    environment: &Environment,
    file: &ConfigFile,
    opened: Option<&str>,
    contents: Option<&str>,
) -> Outcome {
    config::save_over(
        cli,
        environment,
        file.folder,
        &file.name(),
        opened,
        contents,
    )
}

fn always(
    cli: &Cli,
    environment: &Environment,
    file: &ConfigFile,
    _: Option<&str>,
    contents: Option<&str>,
) -> Outcome {
    Ok(config::save(
        cli,
        environment,
        file.folder,
        &file.name(),
        contents,
    )?)
}

fn save(app: &mut App) {
    if app.unsaved.is_some() {
        let contents = app.page::<Page>().draft().map(Draft::contents);
        write(app, contents, if_unchanged);
    }
}

/// Writes the open file, or deletes it for `None`.
fn write(app: &mut App, contents: Option<String>, with: Write) {
    let (Some(cli), environment) = (app.cli.clone(), app.environment.clone()) else {
        return;
    };
    let page = app.page_mut::<Page>();
    let Some(file) = page.selected.clone().filter(|file| file.editable) else {
        return;
    };
    let Some(draft) = page.draft_mut().filter(|draft| !draft.saving) else {
        return;
    };
    draft.saving = true;
    let opened = draft.opened.clone();
    app.save(
        move || {
            let result = with(
                &cli,
                &environment,
                &file,
                opened.as_deref(),
                contents.as_deref(),
            );
            (file, contents, result)
        },
        |app, (file, contents, result), tx| written(app, &file, contents, result, tx),
    );
}

fn written(
    app: &mut App,
    file: &ConfigFile,
    contents: Option<String>,
    result: Outcome,
    tx: &mut Tx,
) {
    let page = app.page_mut::<Page>();
    let shown = page.selected.as_ref() == Some(file);
    let draft = page.draft_mut().filter(|_| shown);
    let deleted = contents.is_none();
    let message = match (&contents, &result) {
        (None, _) => "Deleted.",
        (Some(contents), _)
            if file.folder == "outputs.d" && !config::unset_variables(contents).is_empty() =>
        {
            "Saved. It reads a variable that is not set here."
        }
        _ => "Saved.",
    };
    if let Some(draft) = draft {
        draft.saving = false;
        draft.problem = result.as_ref().err().cloned();
        if result.is_ok() {
            draft.opened = contents;
        }
    }
    match result {
        Ok(()) => {
            if shown && deleted {
                close(app);
            }
            app.restart_monitor();
            app.notify(message, tx);
            reload(app);
        }
        Err(_) if !shown => app.fail(format!("{} was not saved.", file.name()), tx),
        Err(_) => {}
    }
    if shown {
        mark(app);
    }
}

fn revert(app: &mut App, tx: &mut Tx) {
    app.leave(tx, |app, _| {
        let opened = app.page::<Page>().draft().and_then(|d| d.opened.clone());
        match opened {
            None => close(app),
            Some(text) => {
                app.page_mut::<Page>().content =
                    Content::open(Draft::new(Some(text.clone()), &text));
            }
        }
    });
}

/// Drops the draft for what is on disk now.
fn read_again(app: &mut App, tx: &mut Tx) {
    app.leave(tx, |app, _| {
        app.page_mut::<Page>().content = Content::Loading;
        if let Some(file) = app.page::<Page>().selected.clone() {
            load(app, file);
        }
        reload(app);
    });
}

fn ask_delete(app: &mut App, name: String) {
    app.ask(Confirm {
        title: "Delete file?".into(),
        body: format!("{name} is removed from your configuration."),
        action: "Delete".into(),
        danger: true,
        run: std::rc::Rc::new(|app, _| write(app, None, if_unchanged)),
    });
}

fn on_key(app: &mut App, event: &KeyEvent, _: &mut Tx) -> bool {
    let is_save = event.is_command('s');
    if is_save {
        save(app);
    }
    is_save
}

fn view(app: &App, k: &Kit, layer: &mut Vec<El>) -> El {
    let page = app.page::<Page>();
    if page.files.value.is_none() {
        return ui::loading(k).key("files-loading");
    }
    if let Some(new) = &page.new {
        new_file_dialog(new, k, layer);
    }
    row()
        .key("files")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        // `on_key` would not hear keys typed in the editor.
        .on_key_preview(on_key)
        .child(file_list(app, page, k))
        .child(ui::line_down(k))
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .h_full()
                .child(file_pane(app, page, k)),
        )
}

fn file_list(app: &App, page: &Page, k: &Kit) -> El {
    let mut files: Vec<&ConfigFile> = page.files.value.iter().flatten().collect();
    // A new file is not on disk yet.
    if let Some(file) = page.selected.as_ref().filter(|file| !files.contains(file)) {
        files.push(file);
    }
    let mut list = Sidebar::new().label("Files").row_gap(ui::HAIR);
    for folder in FOLDERS {
        let add = IconButton::new(&glyphs::PLUS)
            .variant(IconButtonVariant::Ghost)
            .label(format!("New file in {}", folder.title))
            .help("New file")
            .on_press(move |app: &mut App, tx: &mut Tx| {
                app.leave(tx, move |app, tx| {
                    if app.page::<Page>().draft().is_some_and(Draft::is_changed) {
                        close(app);
                    }
                    app.page_mut::<Page>().new = Some(NewFile {
                        folder,
                        name: TextEdit::new(""),
                        problem: None,
                    });
                    tx.focus_when_shown("new-file-name", false);
                });
            })
            .build(k)
            .key(format!("add-{}", folder.name))
            // Arrow keys go through the files; they open what they reach.
            .focus_group_item(false);
        let rows = files
            .iter()
            .filter(|file| file.folder == folder.name)
            .map(|file| file_row(app, page, file, k));
        let section = SidebarSection::new(folder.title).action(add).rows(rows);
        list = list.section(section);
    }
    let list = list.build(k);
    el().w(LIST_WIDTH).h_full().pt(ui::NEAR).child(list)
}

fn file_row(app: &App, page: &Page, file: &ConfigFile, k: &Kit) -> El {
    let selected = page.selected.as_ref() == Some(file);
    let mut row = SidebarRow::new(inert_line(&file.name()))
        .height(k.text_size(ui::COMPACT))
        .selected(selected);
    if !file.editable {
        row = row.trailing(
            rune::icon(&glyphs::LOCK, k.text_size(ui::ICON_SMALL))
                .color(k.c.icon_muted)
                .help("Read-only")
                .label("Read-only"),
        );
    } else if selected && app.unsaved.is_some() {
        row = row.trailing(
            ui::dot(k.c.icon_accent)
                .help("Not saved")
                .label("Not saved"),
        );
    }
    let open = file.clone();
    row.on_select(move |app: &mut App, tx| select(app, open.clone(), tx))
        .build(k)
        .key(format!("file-{}", file.path.display()))
}

fn file_pane(app: &App, page: &Page, k: &Kit) -> El {
    let check = page.check.error.as_ref().map(|reason| {
        Callout::warning()
            .banner()
            .title(ui::CONFIG_PROBLEM)
            .description(reason.clone())
            .wrap_anywhere()
            .role("alert")
            .build(k)
            .key("check-failed")
    });
    let mut pane = col().w_full().h_full();
    let Some(file) = &page.selected else {
        let empty = ui::empty(k, "No file open", "Choose a file, or add one.", None).key("no-file");
        return pane.children(check).child(empty);
    };
    pane = pane.child(header(app, page, file, k));
    match &page.content {
        Content::Loading => pane.child(ui::loading(k).key("file-loading")),
        Content::Unreadable(reason) => {
            pane.children(check)
                .child(ui::empty(k, "This file cannot be opened", reason, None))
        }
        Content::Open(draft) => pane
            .children(match &draft.problem {
                Some(problem) => Some(problem_callout(problem, k)),
                None => check,
            })
            .child(editor(file, draft, k)),
    }
}

fn header(app: &App, page: &Page, file: &ConfigFile, k: &Kit) -> El {
    let on_disk = page.draft().is_none_or(|draft| draft.opened.is_some());
    let name = file.name();
    let path = file.path.clone();
    let title = ui::caption(k, &name, "")
        .min_w(160.0)
        .child(ui::small(k, place(&file.path)).truncate());
    let mut bar = ui::item(k, ui::TWO_LINES)
        .key("file-header")
        .flex_wrap()
        .px(ui::EDGE)
        .child(title);
    if on_disk {
        bar = bar.child(
            IconButton::new(&glyphs::FOLDER)
                .variant(IconButtonVariant::Ghost)
                .label("Show in folder")
                .help("Show in folder")
                .on_press(move |app: &mut App, tx: &mut Tx| {
                    if tx.reveal_path(&path).is_err() {
                        app.fail("The folder could not be shown.", tx);
                    }
                })
                .build(k)
                .key("file-reveal"),
        );
    }
    let saving = page.draft().is_some_and(|draft| draft.saving);
    if file.editable && on_disk {
        bar = bar.child(
            IconButton::new(&icons::DELETE)
                .variant(IconButtonVariant::GhostDanger)
                .label("Delete")
                .help("Delete")
                .disabled(saving || page.draft().is_none())
                .on_press(move |app: &mut App| ask_delete(app, name.clone()))
                .build(k)
                .key("file-delete"),
        );
    }
    if !file.editable {
        return bar.child(ui::small(k, "Read-only").nowrap());
    }
    let idle = app.unsaved.is_none() || saving;
    bar.child(
        Button::new("Revert")
            .variant(ButtonVariant::Ghost)
            .disabled(idle)
            .on_press(revert)
            .build(k)
            .key("file-revert"),
    )
    .child(
        Button::new(if saving { "Saving…" } else { "Save" })
            .variant(ButtonVariant::Contrast)
            .shortcut("cmd+s")
            .disabled(idle)
            .on_press(save)
            .build(k)
            .key("file-save"),
    )
}

/// The folder a file is in, with the home folder shortened.
fn place(path: &Path) -> String {
    let folder = path.parent().unwrap_or(path);
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
    let below = home
        .filter(|home| !home.is_empty())
        .and_then(|home| folder.strip_prefix(home).ok().map(Path::to_path_buf));
    match below {
        Some(below) => Path::new("~").join(below).display().to_string(),
        None => folder.display().to_string(),
    }
}

fn problem_callout(problem: &Rejection, k: &Kit) -> El {
    let callout = match problem {
        Rejection::Refused(reason) => Callout::danger()
            .title("Not saved")
            .description(reason.clone())
            .wrap_anywhere(),
        Rejection::Changed => Callout::warning()
            .title("This file changed on disk")
            .action(
                Button::new("Reload")
                    .on_press(read_again)
                    .build(k)
                    .key("file-reload"),
            )
            .action(
                Button::new("Overwrite")
                    .variant(ButtonVariant::Danger)
                    .on_press(|app: &mut App| {
                        let contents = app.page::<Page>().draft().map(Draft::contents);
                        write(app, contents, always);
                    })
                    .build(k)
                    .key("file-overwrite"),
            ),
    };
    callout.banner().role("alert").build(k).key("file-problem")
}

fn editor(file: &ConfigFile, draft: &Draft, k: &Kit) -> El {
    let lines = draft.edit.text.split('\n').count();
    let numbers = gutter_width_for_lines(lines.max(100), k.ty.mono);
    let editor = CodeEditor::new(&draft.edit)
        .gutter_width(numbers)
        .label(file.name())
        .tab_width(2)
        .wrap(true)
        .wrap_anywhere(true)
        .plain()
        .read_only(!file.editable)
        .on_edit_opt(|app: &mut App| {
            app.page_mut::<Page>()
                .draft_mut()
                .map(|draft| &mut draft.edit)
        })
        .on_change(|app: &mut App, _| mark(app))
        .key("file-editor")
        .build(k);
    // The editor is as tall as its text; its number column goes on below.
    let below = el()
        .pin(Some(0.0), Some(0.0), None, Some(0.0))
        .w(numbers)
        .fill(k.c.layer_01)
        .border_sides([0.0, 1.0, 0.0, 0.0], k.c.border_muted)
        .a11y_hidden();
    let text = col()
        .key(format!("text-{}", file.path.display()))
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .child(editor)
        .scroll_bar(k);
    col().w_full().grow(1.0).min_h(0.0).child(below).child(text)
}

fn new_file_dialog(new: &NewFile, k: &Kit, layer: &mut Vec<El>) {
    let mut name = TextInput::new(&new.name)
        .label("Name")
        .placeholder("50-name.yaml")
        .invalid(new.problem.is_some())
        .width(None)
        .on_edit_opt(|app: &mut App| app.page_mut::<Page>().new.as_mut().map(|new| &mut new.name))
        .on_submit(create);
    if let Some(problem) = new.problem {
        name = name.description(problem);
    }
    let mut body = col()
        .w_full()
        .gap(ui::NEAR)
        .child(name.build(k).key("new-file-name").autofocus());
    if let Some(problem) = new.problem {
        body = body.child(ui::small(k, problem).color(k.c.danger.fg));
    }
    let cancel = Button::new("Cancel")
        .variant(ButtonVariant::Ghost)
        .on_press(|app: &mut App| app.page_mut::<Page>().new = None)
        .build(k)
        .key("new-file-cancel");
    let go = Button::new("Create")
        .variant(ButtonVariant::Contrast)
        .on_press(create)
        .build(k)
        .key("new-file-create");
    Dialog::new("new-file", format!("New file in {}", new.folder.title))
        .open(true)
        .width(400.0)
        .fit()
        .body_padded(true)
        .child(body)
        .footer(ui::footer([cancel, go]))
        .on_close(|app: &mut App| app.page_mut::<Page>().new = None)
        .build(k, layer);
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;

    use rune::{Key, Mods, Runtime};

    use super::*;
    use crate::app::testing;
    use crate::look;

    const FAKE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fake-telltale");

    /// The page with `rules.d/a.yaml` open.
    fn opened(root: &Path, contents: &str) -> Runtime<App> {
        let folder = root.join("config/telltale/rules.d");
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("a.yaml"), contents).unwrap();
        fs::write(folder.join("b.yaml"), "other").unwrap();
        let mut runtime = testing::runtime(testing::app(root, Some(FAKE)));
        runtime.update(|app, tx| app.open("files", tx));
        settle(&mut runtime);
        runtime.click(&row_key(root, "a.yaml"));
        testing::settle(&mut runtime, |app| app.page::<Page>().draft().is_some());
        runtime
    }

    fn settle(runtime: &mut Runtime<App>) {
        testing::settle(runtime, |app| {
            let page = app.page::<Page>();
            !page.files.is_loading()
                && !page.check.is_loading()
                && page.draft().is_none_or(|draft| !draft.saving)
        });
    }

    fn row_key(root: &Path, name: &str) -> String {
        let path = root.join("config/telltale/rules.d").join(name);
        format!("file-{}", path.display())
    }

    fn press_save(runtime: &mut Runtime<App>) {
        let mods = Mods {
            cmd: true,
            ..Mods::default()
        };
        runtime.key(KeyEvent {
            key: Key::Command('s'),
            mods,
        });
        runtime.frame(0.1);
        assert!(runtime.state.page::<Page>().draft().unwrap().saving);
        settle(runtime);
    }

    fn type_text(runtime: &mut Runtime<App>, text: &str) {
        runtime.click("file-editor");
        runtime.key(Key::Text(text.into()).into());
        runtime.frame(0.1);
    }

    #[test]
    fn every_state_keeps_to_the_sizes() {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = opened(root.path(), "a: 1\n");
        look::check(&mut runtime, "file-editor");
        type_text(&mut runtime, "REFUSED");
        press_save(&mut runtime);
        look::check(&mut runtime, "file-problem");
        runtime.update(|app, _| {
            app.page_mut::<Page>().new = Some(NewFile {
                folder: &FOLDERS[0],
                name: TextEdit::new("a"),
                problem: Some("No"),
            });
        });
        look::check(&mut runtime, "new-file-dialog");
    }

    fn problem(runtime: &Runtime<App>) -> Option<Rejection> {
        let draft = runtime.state.page::<Page>().draft().unwrap();
        draft.problem.clone()
    }

    #[test]
    fn typing_then_the_shortcut_saves_the_file() {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = opened(root.path(), "one\r\ntwo\r\n");
        assert_eq!(runtime.state.unsaved, None);
        type_text(&mut runtime, "x");
        assert_eq!(runtime.state.unsaved.as_deref(), Some("a.yaml"));
        press_save(&mut runtime);
        assert_eq!(runtime.state.unsaved, None);
        let text = fs::read_to_string(root.path().join("config/telltale/rules.d/a.yaml")).unwrap();
        assert_eq!(text.replace('x', ""), "one\r\ntwo\r\n");
        assert!(text.contains('x'));
    }

    #[test]
    fn a_refused_draft_stays_open_with_the_reason() {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = opened(root.path(), "fine");
        type_text(&mut runtime, "REFUSED");
        press_save(&mut runtime);
        assert!(matches!(problem(&runtime), Some(Rejection::Refused(_))));
        assert!(runtime.find("file-problem").is_some());
        assert!(runtime.state.unsaved.is_some());
    }

    #[test]
    fn a_file_changed_on_disk_is_overwritten_only_on_request() {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = opened(root.path(), "mine");
        let path = root.path().join("config/telltale/rules.d/a.yaml");
        type_text(&mut runtime, "x");
        fs::write(&path, "theirs").unwrap();
        press_save(&mut runtime);
        assert_eq!(problem(&runtime), Some(Rejection::Changed));
        assert_eq!(fs::read_to_string(&path).unwrap(), "theirs");
        runtime.click("file-overwrite");
        settle(&mut runtime);
        assert_eq!(problem(&runtime), None);
        assert!(fs::read_to_string(&path).unwrap().contains('x'));
    }

    #[test]
    fn another_file_opens_only_after_the_draft_is_given_up() {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = opened(root.path(), "mine");
        type_text(&mut runtime, "x");
        runtime.click(&row_key(root.path(), "b.yaml"));
        let name = |runtime: &Runtime<App>| {
            let page = runtime.state.page::<Page>();
            page.selected.as_ref().map(ConfigFile::name)
        };
        assert_eq!(name(&runtime).as_deref(), Some("a.yaml"));
        runtime.click("confirm-go");
        assert_eq!(name(&runtime).as_deref(), Some("b.yaml"));
        assert_eq!(runtime.state.unsaved, None);
    }

    #[test]
    fn arrow_keys_stop_at_the_last_file() {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = opened(root.path(), "mine");
        runtime.click(&row_key(root.path(), "b.yaml"));
        for step in 1..4 {
            runtime.key(Key::Down.into());
            runtime.frame(f64::from(step));
        }
        // Past it is a button that asks for a new file.
        assert!(runtime.state.page::<Page>().new.is_none());
    }

    #[test]
    fn a_draft_given_up_by_leaving_the_page_is_gone_on_return() {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = opened(root.path(), "mine");
        type_text(&mut runtime, "x");
        runtime.update(|app, tx| app.open("rules", tx));
        runtime.click("confirm-go");
        runtime.update(|app, tx| app.open("files", tx));
        testing::settle(&mut runtime, |app| {
            let page = app.page::<Page>();
            page.draft().is_some_and(|draft| !draft.is_changed())
        });
    }

    #[test]
    fn a_machine_wide_file_can_only_be_read() {
        let root = tempfile::tempdir().unwrap();
        let system = root.path().join("etc");
        fs::create_dir_all(system.join("rules.d")).unwrap();
        fs::write(system.join("rules.d/a.yaml"), "theirs").unwrap();
        let mut app = testing::app(root.path(), Some(FAKE));
        app.environment.system_config = Some(system.clone());
        let mut runtime = testing::runtime(app);
        runtime.update(|app, tx| app.open("files", tx));
        settle(&mut runtime);
        runtime.click(&format!("file-{}", system.join("rules.d/a.yaml").display()));
        testing::settle(&mut runtime, |app| app.page::<Page>().draft().is_some());
        type_text(&mut runtime, "x");
        assert_eq!(runtime.state.unsaved, None);
        assert!(runtime.find("file-save").is_none() && runtime.find("file-delete").is_none());
    }

    #[test]
    fn a_new_file_exists_only_once_saved_and_can_be_deleted() {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = opened(root.path(), "mine");
        let path = root.path().join("config/telltale/policies.d/50-team.yaml");
        runtime.click("add-policies.d");
        runtime.click("new-file-create");
        assert!(runtime.state.page::<Page>().new.is_some());
        runtime.click("new-file-name");
        runtime.key(Key::Text("50-team".into()).into());
        runtime.click("new-file-create");
        assert_eq!(runtime.state.unsaved.as_deref(), Some("50-team.yaml"));
        assert!(!path.exists());
        runtime.click("file-save");
        settle(&mut runtime);
        assert!(path.exists());
        runtime.click("file-delete");
        runtime.click("confirm-go");
        settle(&mut runtime);
        assert!(!path.exists() && runtime.state.page::<Page>().selected.is_none());
    }
}
