//! Files: every file Telltale reads, as text.

use std::path::{Path, PathBuf};

use rune::{El, KeyEvent, ScrollSpec, TextEdit, Tx, col, el, row};
use rune_kit::code_editor::gutter_width_for_lines;
use rune_kit::shell::{Sidebar, SidebarRow, SidebarSection};
use rune_kit::{
    Button, ButtonVariant, Callout, CodeEditor, Dialog, IconButton, IconButtonVariant, Kit,
    ScrollBar, Select, SelectAppearance, SelectOption, SelectState, TextInput, glyphs,
};

use super::{FEATURE, Page as Settings, Tab, load as load_settings, load_outputs};
use crate::app::{App, Confirm};
use crate::config::{self, ConfigFile, FOLDERS, Folder, Rejection};
use crate::events::{self, inert_line};
use crate::jobs::Load;
use crate::ui::{self, icons};

const SPLIT: &str = "files-split";
/// For [`Kit::text_size`].
const LIST_WIDTH: f32 = 208.0;

#[derive(Default)]
pub struct Page {
    files: Load<Vec<ConfigFile>>,
    /// A folder whose files are missing from `files`.
    unreadable: Option<PathBuf>,
    selected: Option<ConfigFile>,
    content: Content,
    new: Option<NewFile>,
    /// To open once the files are listed, as `folder/name`.
    wanted: Option<String>,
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
    folders: SelectState,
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

/// Reads the files again, but for one that has changes.
pub fn open(app: &mut App) {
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

/// Opens the file a message names, as `folder/name`.
pub fn want(app: &mut App, named: Option<String>) {
    app.page_mut::<Page>().wanted = named;
}

/// Lists the files and checks them again.
fn reload(app: &mut App) {
    let environment = app.environment.clone();
    let ticket = app.page_mut::<Page>().files.begin();
    app.spawn(
        move || (config::list(&environment), config::unreadable(&environment)),
        move |app, (files, unreadable), tx| {
            let page = app.page_mut::<Page>();
            let is_wanted = |file: &&ConfigFile, wanted: &str| {
                let wanted = Path::new(wanted);
                wanted.starts_with(file.folder) && wanted.file_name() == file.path.file_name()
            };
            let wanted = page.wanted.take().and_then(|wanted| {
                // The user's own comes last, and is the one that can be mended.
                let mut files = files.iter().rev();
                files.find(|file| is_wanted(file, &wanted)).cloned()
            });
            page.files.finish(ticket, Ok(files));
            page.unreadable = unreadable;
            if let Some(file) = wanted {
                select(app, file, tx);
            }
        },
    );
    events::check_config(app);
}

fn close(app: &mut App) {
    let page = app.page_mut::<Page>();
    page.selected = None;
    page.content = Content::default();
    app.unsaved = None;
}

/// Back to the list, on the file that was open.
fn go_back(app: &mut App, tx: &mut Tx) {
    if let Some(file) = &app.page::<Page>().selected {
        tx.focus_when_shown(row_key(file), tx.by_keys());
    }
    close(app);
}

fn row_key(file: &ConfigFile) -> String {
    format!("file-{}", file.path.display())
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

fn save(app: &mut App) {
    if app.unsaved.is_some() {
        let contents = app.page::<Page>().draft().map(Draft::contents);
        write(app, contents, false);
    }
}

/// Writes the open file, or deletes it for `None`. Only with `overwrite` also
/// when someone else changed it meanwhile.
fn write(app: &mut App, contents: Option<String>, overwrite: bool) {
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
    app.quit_told = false;
    app.save(
        move || {
            let (folder, name, new) = (file.folder, file.name(), contents.as_deref());
            let result = if overwrite {
                config::save(&cli, &environment, folder, &name, new).map_err(Rejection::Refused)
            } else {
                let opened = opened.as_deref();
                config::save_over(&cli, &environment, folder, &name, opened, new)
            };
            (file, contents, result)
        },
        |app, (file, contents, result), tx| written(app, &file, contents, result, tx),
    );
}

fn written(
    app: &mut App,
    file: &ConfigFile,
    contents: Option<String>,
    result: Result<(), Rejection>,
    tx: &mut Tx,
) {
    let here = app.is_open(&FEATURE) && app.page::<Settings>().tab == Tab::Files;
    let is_clean = app.unsaved.is_none();
    let page = app.page_mut::<Page>();
    let selected = page.selected.as_ref() == Some(file);
    // Another draft of the file may be open by now.
    let draft = page.draft_mut().filter(|draft| selected && draft.saving);
    let shown = draft.is_some();
    let mut given_up = false;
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
        // Discarded by leaving, not just typed back to what it was.
        given_up = is_clean && (!here || draft.is_changed());
        draft.saving = false;
        draft.problem = result.as_ref().err().cloned();
        if result.is_ok() {
            draft.opened = contents;
        }
    }
    match result {
        Ok(()) => {
            if deleted && (shown || selected && is_clean) {
                close(app);
            } else if selected && !shown && is_clean {
                // It may have been read before it was written.
                load(app, file.clone());
            }
            app.restart_monitor();
            app.notify(message, tx);
            reload(app);
            // Their tabs show what the files say.
            load_settings(app);
            load_outputs(app);
        }
        Err(_) if !shown || given_up => {
            let what = if deleted { "deleted" } else { "saved" };
            app.fail(format!("{} was not {what}.", file.name()), tx);
        }
        Err(_) => {}
    }
    if shown && !given_up {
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
        run: std::rc::Rc::new(|app, _| write(app, None, false)),
    });
}

fn on_key(app: &mut App, event: &KeyEvent, _: &mut Tx) -> bool {
    let is_save = event.is_command('s');
    if is_save {
        save(app);
    }
    is_save
}

pub fn view(app: &App, k: &Kit, layer: &mut Vec<El>) -> El {
    let page = app.page::<Page>();
    if page.files.value.is_none() {
        return ui::loading(k).key("files-loading");
    }
    if let Some(new) = &page.new {
        new_file_dialog(new, k, layer);
    }
    let no_files = page.files.value.iter().flatten().next().is_none();
    let body = if no_files && page.selected.is_none() {
        let (title, about) = match &page.unreadable {
            Some(folder) => (
                "A folder cannot be read",
                format!("What {} has is not known.", tilde(folder)),
            ),
            // Telltale found something that is not listed here.
            None if app.events.config.current() != Some(&None) => (
                "No config files",
                "Add a file to change what Telltale does.".into(),
            ),
            None => (
                "No config files",
                "Telltale uses its defaults. Add a file to change them.".into(),
            ),
        };
        ui::empty(k, title, &about, None).key("no-file")
    } else {
        let open = page.selected.as_ref().map(|file| {
            col()
                .grow(1.0)
                .min_w(0.0)
                .h_full()
                .child(file_pane(app, page, file, k))
        });
        let width = k.text_size(LIST_WIDTH);
        ui::beside(k, SPLIT, file_list(app, page, k), width, open)
    };
    // What is wrong with the open draft comes first, beside its text.
    let refused = page.draft().is_some_and(|draft| draft.problem.is_some());
    let check = app.events.refused().filter(|_| !refused);
    let unknown = app.events.config.error.as_ref();
    col()
        .key("files")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        // `on_key` would not hear keys typed in the editor.
        .on_key_preview(on_key)
        .children(unknown.map(|error| {
            let title = "The configuration could not be checked";
            let problem = ui::problem(k, title, &ui::plain(error), []);
            el().w_full().padding(ui::INSET).child(problem)
        }))
        .children(check.map(|error| {
            // Leads to the file, unless that is open.
            let named = config::named_file(error).filter(|named| {
                let open = page.selected.as_ref().map(ConfigFile::name);
                open.is_none_or(|open| !named.ends_with(&open))
            });
            let file = named.map(|named| ui::open_files(k, "files-named", Some(named)));
            let problem = ui::problem(k, ui::CONFIG_PROBLEM, &ui::plain(error), file);
            let problem = problem.key("config-problem");
            el().w_full().padding(ui::INSET).child(problem)
        }))
        .child(body)
}

pub fn new_button(k: &Kit) -> El {
    Button::new("New file")
        .variant(ButtonVariant::Neutral)
        .on_press(|app: &mut App, tx: &mut Tx| app.leave(tx, ask_new))
        .build(k)
        .key("new-file-open")
}

/// Asks what the new file is for and what it is called.
fn ask_new(app: &mut App, tx: &mut Tx) {
    if app.page::<Page>().draft().is_some_and(Draft::is_changed) {
        close(app);
    }
    let page = app.page_mut::<Page>();
    let open = page.selected.as_ref().map(|file| file.folder);
    let folder = FOLDERS.iter().find(|folder| Some(folder.name) == open);
    page.new = Some(NewFile {
        folder: folder.unwrap_or(&FOLDERS[0]),
        folders: SelectState::new(),
        name: TextEdit::new(""),
        problem: None,
    });
    tx.focus_when_shown("new-file-name", false);
}

fn file_list(app: &App, page: &Page, k: &Kit) -> El {
    let mut files: Vec<&ConfigFile> = page.files.value.iter().flatten().collect();
    // A new file is not on disk yet.
    if let Some(file) = page.selected.as_ref().filter(|file| !files.contains(file)) {
        files.push(file);
    }
    let mut list = Sidebar::new().label("Files").row_gap(ui::HAIR);
    // Folders without a file are offered where a new one is made.
    for folder in FOLDERS {
        let rows: Vec<El> = files
            .iter()
            .filter(|file| file.folder == folder.name)
            .map(|file| file_row(app, page, file, k))
            .collect();
        if !rows.is_empty() {
            list = list.section(SidebarSection::new(folder.title).rows(rows));
        }
    }
    let list = col().w_full().pt(ui::NEAR).child(list.build(k));
    // Alone it is a page like the other tabs.
    if page.selected.is_none() {
        // Its words start and end where the tabs and the button above do.
        let list = list.grow(1.0).min_h(0.0).px(ui::TIGHT);
        let list = list.max_w(ui::READABLE + 2.0 * ui::EDGE);
        return col().items_center().child(list);
    }
    list
}

fn file_row(app: &App, page: &Page, file: &ConfigFile, k: &Kit) -> El {
    let selected = page.selected.as_ref() == Some(file);
    let mut row = SidebarRow::new(inert_line(&file.name()))
        .height(k.text_size(ui::COMPACT))
        .selected(selected);
    // An open file says it above its text.
    if page.selected.is_none() && ui::is_wide(k, SPLIT) {
        row = row.detail(place(&file.path));
    }
    if !file.editable {
        row = row.trailing(
            rune::icon(&glyphs::LOCK, k.text_size(ui::ICON_SMALL))
                .color(k.c.icon_muted)
                .help("Read-only")
                .label("Read-only"),
        );
    } else if selected && app.unsaved.is_some() {
        let dot = el().size(8.0, 8.0).radius(4.0).fill(k.c.icon_muted);
        row = row.trailing(dot.help("Not saved").label("Not saved"));
    }
    let open = file.clone();
    let wide = ui::is_wide(k, SPLIT);
    let row = row.on_select(move |app: &mut App, tx| {
        if !wide {
            tx.focus_when_shown("file-back", tx.by_keys());
        }
        select(app, open.clone(), tx);
    });
    ui::focus_mark(k, row.build(k)).key(row_key(file))
}

fn file_pane(app: &App, page: &Page, file: &ConfigFile, k: &Kit) -> El {
    let pane = col()
        .w_full()
        .h_full()
        .child(header(app, page, file, k))
        .child(ui::line_across(k));
    match &page.content {
        Content::Loading => pane.child(ui::loading(k).key("file-loading")),
        Content::Unreadable(reason) => {
            pane.child(ui::empty(k, "This file cannot be opened", reason, None))
        }
        Content::Open(draft) => {
            let problem = draft.problem.as_ref();
            pane.children(problem.map(|problem| problem_callout(problem, k)))
                .child(editor(file, draft, k))
        }
    }
}

fn header(app: &App, page: &Page, file: &ConfigFile, k: &Kit) -> El {
    let on_disk = page.draft().is_none_or(|draft| draft.opened.is_some());
    let name = file.name();
    let path = file.path.clone();
    let title = ui::caption(k, &name, "").child(ui::small(k, place(&file.path)).truncate());
    let mut lead = row().grow(1.0).min_w(160.0).gap(ui::NEAR).center_y();
    if !ui::is_wide(k, SPLIT) {
        lead = lead.child(
            IconButton::new(&glyphs::CHEVRON_LEFT)
                .variant(IconButtonVariant::Ghost)
                .label("Back to the list")
                .help("Back")
                .on_press(|app: &mut App, tx: &mut Tx| app.leave(tx, go_back))
                .build(k)
                .key("file-back"),
        );
    }
    // Without room beside the name, what can be done goes below it as one.
    let bar = ui::item(k, ui::TWO_LINES)
        .key("file-header")
        .flex_wrap()
        .justify_end()
        .px(ui::EDGE)
        .child(lead.child(title));
    let mut side = row().gap(ui::NEAR).center_y();
    if on_disk {
        side = side.child(
            IconButton::new(&glyphs::FOLDER)
                .variant(IconButtonVariant::GhostMuted)
                .label("Show in folder")
                .help("Show in folder")
                .on_press(move |app: &mut App, tx: &mut Tx| {
                    app.reveal(&path, tx);
                })
                .build(k)
                .key("file-reveal"),
        );
    }
    let saving = page.draft().is_some_and(|draft| draft.saving);
    if file.editable && on_disk {
        side = side.child(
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
        return bar.child(side.child(ui::small(k, "Read-only").nowrap()));
    }
    let idle = app.unsaved.is_none() || saving;
    let side = side.child(
        Button::new("Revert")
            .variant(ButtonVariant::Ghost)
            .disabled(idle)
            .on_press(revert)
            .build(k)
            .key("file-revert"),
    );
    let save = ui::primary(if saving { "Saving…" } else { "Save" })
        .shortcut("cmd+s")
        .disabled(idle)
        .on_press(save)
        .build(k)
        .key("file-save");
    bar.child(side.child(save))
}

/// The folder a file is in, with the home folder shortened.
fn place(path: &Path) -> String {
    tilde(path.parent().unwrap_or(path))
}

/// `folder`, short when it is below the home folder.
fn tilde(folder: &Path) -> String {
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
            .description(ui::plain(reason))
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
                        write(app, contents, true);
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
    // Its menu opens above the dialog.
    let mut menu = Vec::new();
    let folders = FOLDERS
        .iter()
        .map(|folder| SelectOption::new(folder.name, folder.title));
    let folder = Select::options("new-file-folder", folders)
        .label("Kind")
        .current(Some(new.folder.name))
        .open_state(&new.folders, |app: &mut App| {
            let new = &mut app.page_mut::<Page>().new;
            &mut new.as_mut().expect("its dialog is open").folders
        })
        .on_choose(|app: &mut App, name: &str, _: &mut Tx| {
            let picked = FOLDERS.iter().find(|folder| folder.name == name);
            if let (Some(new), Some(picked)) = (&mut app.page_mut::<Page>().new, picked) {
                new.folder = picked;
                new.problem = None;
            }
        })
        .appearance(SelectAppearance::Field)
        .match_trigger_width()
        .fill()
        .build(k, &mut menu);
    let field = |label: &str, control: El| {
        let label = ui::label(k, label);
        col().w_full().gap(ui::NEAR).child(label).child(control)
    };
    let name = name.build(k).key("new-file-name").autofocus();
    let mut name = field("Name", name);
    if let Some(problem) = new.problem {
        name = name.child(ui::small(k, problem).color(k.c.danger.fg));
    }
    let body = col()
        .w_full()
        .gap(ui::GAP)
        .child(field("Kind", folder))
        .child(name);
    let cancel = Button::new("Cancel")
        .variant(ButtonVariant::Ghost)
        .on_press(|app: &mut App| app.page_mut::<Page>().new = None)
        .build(k)
        .key("new-file-cancel");
    let go = ui::primary("Create")
        .on_press(create)
        .build(k)
        .key("new-file-create");
    Dialog::new("new-file", "New file")
        .open(true)
        .width(400.0)
        .fit()
        .body_padded(true)
        .child(body)
        .footer(ui::footer([cancel, go]))
        .on_close(|app: &mut App| app.page_mut::<Page>().new = None)
        .build(&ui::dialog_kit(k), layer);
    layer.append(&mut menu);
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;

    use rune::{Key, Mods, Runtime};

    use super::super::{show, show_files};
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
        runtime.update(|app, tx| show_files(app, None, tx));
        settle(&mut runtime);
        runtime.click(&key_of(root, "a.yaml"));
        testing::settle(&mut runtime, |app| app.page::<Page>().draft().is_some());
        runtime
    }

    fn settle(runtime: &mut Runtime<App>) {
        testing::settle(runtime, |app| {
            let page = app.page::<Page>();
            !page.files.is_loading()
                && !app.events.config.is_loading()
                && page.draft().is_none_or(|draft| !draft.saving)
        });
    }

    fn key_of(root: &Path, name: &str) -> String {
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
                folders: SelectState::new(),
                name: TextEdit::new("a"),
                problem: Some("No"),
            });
        });
        look::check(&mut runtime, "new-file-dialog");
    }

    #[test]
    fn without_files_the_page_says_what_applies() {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = testing::runtime(testing::app(root.path(), Some(FAKE)));
        runtime.update(|app, tx| show_files(app, None, tx));
        settle(&mut runtime);
        look::check(&mut runtime, "no-file");
        assert!(runtime.find("new-file-open").is_some());
        assert!(shows(&runtime, "its defaults"));
        // A link to nothing is an error for Telltale, not an empty folder.
        let folder = root.path().join("config/telltale/rules.d");
        fs::create_dir_all(folder.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink("/no/such/folder", folder).unwrap();
        runtime.update(|app, _| reload(app));
        settle(&mut runtime);
        look::check(&mut runtime, "no-file");
        assert!(shows(&runtime, "A folder cannot be read"));
        assert!(!shows(&runtime, "its defaults"));
    }

    #[test]
    fn a_refused_configuration_without_files_is_not_called_the_defaults() {
        let root = tempfile::tempdir().unwrap();
        let app = testing::app(root.path(), Some("/bin/false"));
        let mut runtime = testing::runtime(app);
        runtime.update(|app, tx| show_files(app, None, tx));
        settle(&mut runtime);
        assert!(runtime.find("no-file").is_some() && !shows(&runtime, "its defaults"));
    }

    fn shows(runtime: &Runtime<App>, words: &str) -> bool {
        let elements = runtime.elements();
        let mut texts = elements.iter().filter_map(|element| element.text.as_ref());
        texts.any(|text| text.contains(words))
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
        runtime.click(&key_of(root.path(), "b.yaml"));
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
        runtime.click(&key_of(root.path(), "b.yaml"));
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
        runtime.update(|app, tx| show_files(app, None, tx));
        testing::settle(&mut runtime, |app| {
            let page = app.page::<Page>();
            page.draft().is_some_and(|draft| !draft.is_changed())
        });
    }

    #[test]
    fn a_draft_given_up_during_its_save_is_not_unsaved_when_that_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = opened(root.path(), "mine");
        type_text(&mut runtime, "REFUSED");
        runtime.update(|app, tx| {
            save(app);
            app.open("rules", tx);
        });
        runtime.click("confirm-go");
        testing::settle_all(&mut runtime);
        assert_eq!(runtime.state.unsaved, None);
        assert!(shows(&runtime, "a.yaml was not saved"));
    }

    #[test]
    fn a_draft_typed_back_during_its_save_is_compared_with_what_was_saved() {
        for (typed, saved) in [("new ", true), ("REFUSED", false)] {
            let root = tempfile::tempdir().unwrap();
            let mut runtime = opened(root.path(), "mine");
            type_text(&mut runtime, typed);
            runtime.update(|app, _| {
                save(app);
                let page = app.page_mut::<Page>();
                page.draft_mut().unwrap().edit.replace_text("mine");
                mark(app);
                assert_eq!(app.unsaved, None);
            });
            testing::settle_all(&mut runtime);
            let draft = runtime.state.page::<Page>().draft().unwrap();
            assert!(!draft.saving, "{typed}");
            assert_eq!(draft.contents(), "mine");
            // After the save the file has other text than the editor.
            assert_eq!(draft.is_changed(), saved, "{typed}");
            assert_eq!(runtime.state.unsaved.is_some(), saved, "{typed}");
        }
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
        runtime.update(|app, tx| show_files(app, None, tx));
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
        runtime.click("new-file-open");
        let kind = |runtime: &Runtime<App>| {
            let page = runtime.state.page::<Page>();
            page.new.as_ref().unwrap().folder.name
        };
        // As in the file that is open.
        assert_eq!(kind(&runtime), "rules.d");
        runtime.click_by_role("combobox", "Kind");
        runtime.frame(0.5);
        runtime.click_by_role("option", "Policies");
        runtime.frame(1.0);
        assert_eq!(kind(&runtime), "policies.d");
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

    #[test]
    fn another_tab_opens_only_after_the_draft_is_given_up() {
        let root = tempfile::tempdir().unwrap();
        let mut runtime = opened(root.path(), "mine");
        type_text(&mut runtime, "x");
        let changed = |runtime: &Runtime<App>| {
            let page = runtime.state.page::<Page>();
            page.draft().is_some_and(Draft::is_changed)
        };
        runtime.update(|app, tx| show(app, Tab::Scanning, tx));
        runtime.frame(0.5);
        assert!(runtime.find("file-editor").is_some());
        runtime.click("confirm-cancel");
        assert!(changed(&runtime) && runtime.state.unsaved.is_some());
        // Nor does a link to the files, or reading them again, lose it.
        runtime.update(|app, tx| app.refresh(tx));
        settle(&mut runtime);
        assert!(changed(&runtime));
        runtime.update(|app, tx| show(app, Tab::Scanning, tx));
        runtime.frame(1.0);
        runtime.click("confirm-go");
        runtime.frame(2.0);
        assert!(runtime.find("file-editor").is_none() && runtime.state.unsaved.is_none());
        runtime.update(|app, tx| show(app, Tab::Files, tx));
        testing::settle_all(&mut runtime);
        assert!(!changed(&runtime));
    }

    #[test]
    fn a_broken_configuration_leads_to_the_file_it_names() {
        let root = tempfile::tempdir().unwrap();
        let folder = root.path().join("config/telltale/settings.d");
        fs::create_dir_all(&folder).unwrap();
        for name in ["10-mine.yaml", "20-team.yaml"] {
            fs::write(folder.join(name), "{}").unwrap();
        }
        let program = root.path().join("telltale");
        let refusal = "invalid risk thresholds: low=90 (settings file settings.d/20-team.yaml)";
        let script = format!("#!/bin/sh\necho '{refusal}' >&2; exit 1\n");
        testing::script(&program, &script);
        let mut runtime = testing::runtime(testing::app(root.path(), program.to_str()));
        runtime.update(|app, tx| app.open("rules", tx));
        testing::settle_all(&mut runtime);
        runtime.frame(1.0);
        assert!(shows(&runtime, "Open 20-team.yaml"));
        runtime.click("failed-files");
        testing::settle_all(&mut runtime);
        runtime.frame(2.0);
        let page = runtime.state.page::<Page>();
        let open = page.selected.as_ref().map(ConfigFile::name);
        assert_eq!(open.as_deref(), Some("20-team.yaml"));
        assert!(runtime.find("file-editor").is_some());
        // The message stays, without a button to where one is.
        assert!(runtime.find("config-problem").is_some());
        assert!(runtime.find("files-named").is_none());
    }
}
