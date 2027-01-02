//! The look the pages share. Use these before building anything new, so pages
//! stay alike.

use std::path::Path;

use rune::time::LocalTime;
use rune::{Color, El, ScrollSpec, Shadow, Span, TextEdit, TextStyle, Tx, col, el, hex, row, text};
use rune_kit::{
    Button, ButtonVariant, Callout, CopyButton, DescriptionList, IconButton, IconButtonVariant,
    Kit, Link, LinkUnderline, PaletteSeed, RadioLook, ScrollBar, Spinner, SwitchLook, TextInput,
    glyphs,
};
use time::OffsetDateTime;

use crate::app::App;
use crate::config::{MANAGED, named_file};
use crate::events::{Finding, Rules, Severity, inert_line};
use crate::features::show_files;
use crate::harness::Install;

// The only spaces. `look.rs` fails a page that uses another one.
/// Between a line and the smaller one about it.
pub const HAIR: f32 = 2.0;
/// Between things that are read as one.
pub const TIGHT: f32 = 4.0;
/// Between neighbours: buttons, a dot and its word, a heading and its card.
pub const NEAR: f32 = 8.0;
/// Inside a card, a tile or a row of a list, at the sides.
pub const INSET: f32 = 12.0;
/// Between the parts of a detail, a form or a dialog.
pub const GAP: f32 = 16.0;
/// Around a page's content.
pub const EDGE: f32 = 20.0;
/// Between the sections of a page.
pub const SECTION: f32 = 24.0;

// The lowest a row gets, for [`Kit::text_size`]: it grows with the text.
/// A line in a long or minor list.
pub const COMPACT: f32 = 28.0;
/// An entry of the sidebar.
pub const NAVIGATION: f32 = 32.0;
/// A row of a card with one line.
pub const SETTING: f32 = 48.0;
/// A row with a line and a smaller one about it.
pub const TWO_LINES: f32 = 52.0;

/// An icon that only supports a text. Rune's controls draw the others at 16.
pub const ICON_SMALL: f32 = 14.0;

/// The widest a column of settings or prose gets.
pub const READABLE: f32 = 760.0;
/// Characters of a session ID that tell it from others.
const SHORT_ID: usize = 8;
/// The least room for the words of a [`setting`], for [`Kit::text_size`].
const WORDS: f32 = 168.0;
/// A field at the end of a [`setting`], for [`Kit::text_size`].
pub const FIELD: f32 = 168.0;

pub fn kit(dark: bool) -> Kit {
    let color = |value| hex(value).expect("a literal colour");
    let mut kit = Kit::from_palette(if dark {
        PaletteSeed {
            bg: color("#161617"),
            fg: color("#ececec"),
            accent: color("#7c7c80"),
        }
    } else {
        PaletteSeed {
            bg: color("#ffffff"),
            fg: color("#1c1c1e"),
            accent: color("#5c5c61"),
        }
    });
    // The seed derives the knob from the text colour, which is black on white.
    kit.c.knob = kit.c.white;
    kit.c.knob_on = kit.c.white;
    // The derived ones are hard to read at small sizes, or too much alike.
    if dark {
        kit.c.text_faint = kit.c.text_faint.mix(kit.c.text_base, 0.12);
    } else {
        kit.c.text_muted = color("#5c5c61");
        kit.c.text_faint = color("#6e6e73");
    }
    // Links are underlined instead of coloured, see [`link`].
    kit.c.text_accent = kit.c.text_base;
    // Around a field, a switch that is off and a choice that is not taken, which
    // are hard to see without.
    let edge = color(if dark { "#77777c" } else { "#88888d" });
    kit.metrics.switch_look = Some(SwitchLook {
        track_border: 1.0,
        track_border_off: edge,
        ..SwitchLook::flat(&kit)
    });
    kit.metrics.radio_look = Some(RadioLook {
        border_width: 1.0,
        unchecked_border: Some(edge),
        ..RadioLook::flat(&kit)
    });
    // Without a blur, the kit would draw it in `border_base`.
    let around = Shadow {
        spread: 1.0,
        blur: 0.01,
        color: edge,
        ..Shadow::default()
    };
    kit.elevation = kit.elevation.with_input([around]);
    kit.glyph.triangle_right = &glyphs::CHEVRON_RIGHT;
    kit.c.icon_weaker = kit.c.icon_muted;
    if dark {
        // Half a point wide around buttons; the derived one cannot be seen.
        kit.c.border_base = kit.c.text_base.alpha(0.3);
    }
    kit.c.depth_top = Color::TRANSPARENT;
    kit.c.depth_bottom = Color::TRANSPARENT;
    kit
}

/// A scrolling page: one centered column. `key` names the scroll position.
pub fn page(k: &Kit, key: &str, content: El) -> El {
    pane(k, key, column(content))
}

/// `content` in the middle, no wider than is good to read.
pub fn column(content: El) -> El {
    col()
        .w_full()
        .items_center()
        .child(content.w_full().max_w(READABLE))
}

/// A scrolling pane beside a list. `key` names the scroll position.
pub fn pane(k: &Kit, key: &str, content: El) -> El {
    col()
        .key(key.to_owned())
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .child(content.padding(EDGE))
        .scroll_bar(k)
}

/// A line between what is above and below it.
pub fn line_across(k: &Kit) -> El {
    el().w_full().h(1.0).fill(k.c.border_weak).a11y_hidden()
}

/// A line between what is left and right of it.
pub fn line_down(k: &Kit) -> El {
    el().w(1.0).h_full().fill(k.c.border_weak).a11y_hidden()
}

/// Titled rows in one rounded card.
pub fn section(k: &Kit, title: &str, rows: impl IntoIterator<Item = El>) -> El {
    let mut card = col()
        .w_full()
        .radius(k.radius.lg)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_weak);
    for (index, row) in rows.into_iter().enumerate() {
        if index > 0 {
            card = card.child(line_across(k));
        }
        card = card.child(row);
    }
    let mut section = col().w_full().gap(NEAR);
    if !title.is_empty() {
        section = section.child(heading(k, title));
    }
    section.child(card)
}

pub fn heading(k: &Kit, title: &str) -> El {
    text(title.to_owned())
        .role("heading")
        .font(k.ty.ui_medium)
        .color(k.c.text_muted)
}

/// The name of something that can be set or chosen.
pub fn label(k: &Kit, label: impl Into<String>) -> El {
    text(label.into())
        .font(k.ty.ui_medium)
        .color(k.c.text_base)
        .truncate()
}

/// Small words about what is above or beside them.
pub fn small(k: &Kit, words: impl Into<String>) -> El {
    text(words.into()).font(k.ty.small).color(k.c.text_faint)
}

/// [`small`] words that can take several lines, which the kit sets too close.
pub fn note(k: &Kit, words: impl Into<String>) -> El {
    let font = TextStyle {
        line_height: k.text_size(14.0),
        ..k.ty.small
    };
    small(k, words).font(font).wrap()
}

/// A [`label`] and, unless it is empty, a [`note`] below. It takes the room
/// that what is beside it leaves.
pub fn caption(k: &Kit, name: &str, about: &str) -> El {
    let caption = col().grow(1.0).min_w(0.0).gap(HAIR).child(label(k, name));
    if about.is_empty() {
        return caption;
    }
    caption.child(note(k, about))
}

/// An empty row of a [`section`], at least `height` before text scaling.
pub fn item(k: &Kit, height: f32) -> El {
    row()
        .w_full()
        .min_h(k.text_size(height))
        .px(INSET)
        .py(NEAR)
        .gap(NEAR)
        .center_y()
}

/// One row of a [`section`]: a label, one line about it, and a control. The
/// control moves below the words when it leaves them too little room.
pub fn setting(k: &Kit, label: &str, about: &str, control: El) -> El {
    item(k, if about.is_empty() { SETTING } else { TWO_LINES })
        .flex_wrap()
        .gaps(NEAR, GAP)
        .child(caption(k, label, about).min_w(k.text_size(WORDS)))
        .child(control)
}

/// The button a view leads to, and the only one of its kind there. Flat, as
/// everything else is.
pub fn primary(label: impl Into<String>) -> Button {
    Button::new(label)
        .variant(ButtonVariant::Contrast)
        .skin_with(|skin| skin.sheen(None))
}

/// For what builds a dialog: the line above its buttons is that of the pages.
pub fn dialog_kit(k: &Kit) -> Kit {
    let mut kit = k.clone();
    kit.c.border_base = k.c.border_weak;
    kit
}

/// The buttons at the foot of a dialog.
pub fn footer(buttons: impl IntoIterator<Item = El>) -> El {
    row().w_full().justify_end().gap(NEAR).children(buttons)
}

/// A page or pane with nothing to show, and what to do about it.
pub fn empty(k: &Kit, title: &str, body: &str, action: Option<El>) -> El {
    let mut content = col()
        .max_w(360.0)
        .gap(NEAR)
        .items_center()
        .child(
            text(title.to_owned())
                .font(k.ty.body_medium)
                .color(k.c.text_base),
        )
        .child(
            text(body.to_owned())
                .font(k.ty.ui)
                .color(k.c.text_muted)
                .align(rune::Align::Center)
                .wrap(),
        );
    if let Some(action) = action {
        content = content.child(el().pt(NEAR).child(action));
    }
    centered(content)
}

pub fn loading(k: &Kit) -> El {
    centered(Spinner::new().size(18.0).color(k.c.icon_muted).build(k))
}

/// Loads what the page shows again.
pub fn try_again(k: &Kit) -> El {
    Button::new("Try again")
        .variant(ButtonVariant::Neutral)
        .on_press(|app: &mut App, tx: &mut Tx| app.refresh(tx))
        .build(k)
}

/// A load of `what` that failed, with a way to try again: "The rules".
pub fn failed(k: &Kit, what: &str, reason: &str) -> El {
    let retry = try_again(k).key("retry");
    if !is_about_config(reason) {
        let title = format!("{what} could not be loaded");
        return empty(k, &title, &plain(reason), Some(retry));
    }
    let problem = config_problem(k, "failed-files", reason, Some(retry));
    col().w_full().padding(EDGE).child(column(problem))
}

/// Says that the configuration does not load, in the same way on every page.
/// Its button, `key`, leads to the file that the `reason` names.
pub fn config_problem(k: &Kit, key: &str, reason: &str, more: Option<El>) -> El {
    let files = open_files(k, key, named_file(reason));
    let actions = [files].into_iter().chain(more);
    problem(k, CONFIG_PROBLEM, &plain(reason), actions).key("config-problem")
}

/// Something that keeps Telltale from working, why, and what to do about it.
pub fn problem(k: &Kit, title: &str, reason: &str, actions: impl IntoIterator<Item = El>) -> El {
    let callout = Callout::danger()
        .title(title)
        .description(reason)
        .wrap_anywhere()
        .role("alert");
    let callout = actions.into_iter().fold(callout, Callout::action);
    callout.build(k).key("problem")
}

/// What every page calls a configuration Telltale refuses.
pub const CONFIG_PROBLEM: &str = "The configuration does not load";

pub fn is_about_config(reason: &str) -> bool {
    ["invalid ", "config: ", "unknown field "]
        .iter()
        .any(|start| reason.starts_with(start))
}

/// Words that lead somewhere, told from others by their line. The caller adds
/// where to.
pub fn link(words: impl Into<String>) -> Link {
    Link::new(words).underline(LinkUnderline::Always)
}

/// Leads to the files where any configuration can be mended, and to the one
/// that is `named`, as `folder/name`.
pub fn open_files(k: &Kit, key: &str, named: Option<String>) -> El {
    let file = named
        .as_deref()
        .and_then(|named| Path::new(named).file_name());
    let label = file.map_or_else(
        || "Open config files".to_owned(),
        |file| format!("Open {}", inert_line(&file.to_string_lossy())),
    );
    Button::new(label)
        .variant(ButtonVariant::Neutral)
        .on_press(move |app: &mut App, tx: &mut Tx| show_files(app, named.clone(), tx))
        .build(k)
        .key(key.to_owned())
}

/// Telltale's own message as a sentence, without what only says where it came
/// from.
pub fn plain(error: &str) -> String {
    let error = error.rsplit("caused by: ").next().unwrap_or(error).trim();
    // Telltale 0.8 leaves out the folder.
    let folder = format!("settings.d{}", std::path::MAIN_SEPARATOR);
    let staged = [&*folder, ""].map(|folder| format!(" (settings file {folder}{MANAGED})"));
    // Without the file's name, the line says nothing.
    let nameless = error.contains("<path>") || staged.iter().any(|staged| error.contains(staged));
    let mut text = error
        .replace(&staged[0], "")
        .replace(&staged[1], "")
        .replace(" '<path>'", "")
        .replace(" 'deployment:<path>:0'", "")
        .replace(" <path>", "")
        // The usual one; a later document is worth its number.
        .replace(": rule document 1: ", ": ");
    // A named file goes first: "rules.d/a.yaml: ...".
    if let Some((_, named)) = text.split_once("'deployment:")
        && let Some((place, message)) = named.split_once("': ")
    {
        let file = place.rsplit_once(':').map_or(place, |(file, _)| file);
        text = format!("{file}: {message}");
    }
    for prefix in [
        "telltale hooks: ",
        "config: ",
        "invalid config: ",
        "invalid settings file: ",
    ] {
        if let Some(rest) = text.strip_prefix(prefix) {
            text = rest.to_owned();
        }
    }
    if nameless
        && let Some((message, place)) = text.rsplit_once(" at line ")
        && place
            .chars()
            .all(|c| c.is_ascii_digit() || " column".contains(c))
    {
        text = message.to_owned();
    }
    // Its documentation is not on this computer.
    if let Some((message, _)) = text.rsplit_once("; see docs/") {
        text = message.to_owned();
    }
    let text = inert_line(&text.replace('`', ""));
    // A setting's key keeps its spelling.
    let first_word = text.split_whitespace().next().unwrap_or_default();
    if first_word.contains(['.', '_']) {
        return text;
    }
    capitalized(&text)
}

pub fn capitalized(text: &str) -> String {
    let mut letters = text.chars();
    letters
        .next()
        .map(|first| first.to_uppercase().chain(letters).collect())
        .unwrap_or_default()
}

/// A name from Telltale's data as words: "tool_result" as "Tool result".
pub fn words(name: &str) -> String {
    let name = inert_line(name).replace(['_', '.'], " ");
    capitalized(&name.replace("mcp", "MCP"))
}

/// Until the event journal has been read.
pub fn reading_events(app: &App, k: &Kit) -> El {
    if app.events.blocked {
        failed(k, "The findings", crate::events::BLOCKED).key("journal-blocked")
    } else {
        loading(k)
    }
}

fn centered(content: El) -> El {
    col()
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .padding(GAP)
        .center()
        .child(content)
}

/// What a severity looks like everywhere.
pub fn severity_color(k: &Kit, severity: Severity) -> Color {
    let color = |dark, light| hex(if k.dark { dark } else { light }).expect("a literal colour");
    match severity {
        Severity::Critical => color("#ff5c5c", "#c62828"),
        Severity::High => color("#ff9447", "#bc5009"),
        Severity::Medium => color("#e6c04a", "#8f6b00"),
        Severity::Low => color("#6aa9f7", "#2563b8"),
        Severity::Info => k.c.icon_muted,
    }
}

/// The severity's name in its color.
pub fn severity(k: &Kit, severity: Severity) -> El {
    text(severity.label())
        .font(k.ty.small_medium)
        .color(severity_color(k, severity))
}

/// Whether an agent has its hooks, in the colour of a warning if that is in
/// doubt.
pub fn status(k: &Kit, install: Install) -> El {
    let color = match install {
        Install::Installed | Install::Missing => k.c.text_muted,
        Install::Altered | Install::Unknown => k.c.warning.fg,
    };
    text(install.label()).font(k.ty.small_medium).color(color)
}

/// A row of a list: a title, and below it what tells it from its neighbors.
/// The caller adds the key, the role and the press.
pub struct Entry<'a> {
    pub title: String,
    pub ink: Color,
    /// The first of the words below the title, in its color.
    pub severity: Option<Severity>,
    pub about: String,
    /// After those words, as code.
    pub code: Option<String>,
    /// At the right: a time or a state.
    pub end: &'a str,
}

impl Entry<'_> {
    /// In a `narrow` list the title has its line to itself.
    pub fn build(self, k: &Kit, narrow: bool) -> El {
        let word = self.severity.map_or("", Severity::label);
        let code = self.code.unwrap_or_default();
        let words = [word, &self.about, &code];
        let words = words.into_iter().filter(|words| !words.is_empty());
        let about = words.collect::<Vec<_>>().join(" \u{b7} ");
        let spoken = format!("{}, {about}, {}", self.title, self.end);
        // One text, so that all of it stands on one line.
        let mut spans = Vec::new();
        if let Some(severity) = self.severity {
            let color = severity_color(k, severity);
            let weight = k.ty.small_medium.weight;
            spans.push(Span::new(0, word.len()).color(color).weight(weight));
        }
        if !code.is_empty() {
            let code = Span::new(about.len() - code.len(), about.len());
            spans.push(code.mono().color(k.c.text_muted));
        }
        let about = small(k, about).spans(spans);
        let about = about.grow(1.0).min_w(0.0).truncate();
        let title = label(k, self.title).color(self.ink);
        let title = title.grow(1.0).min_w(0.0);
        // Digits of one width, so that times stand below each other.
        let end = small(k, self.end).font_features([(*b"tnum", 1)]);
        let line = |words: El| row().w_full().gap(INSET).center_y().child(words);
        let [title, about] = if narrow {
            [line(title), line(about).child(end)]
        } else {
            [line(title).child(end), line(about)]
        };
        let lines = col().grow(1.0).min_w(0.0).gap(HAIR);
        let lines = lines.child(title).child(about);
        item(k, TWO_LINES).child(lines).label(spoken)
    }
}

/// Shows where the keyboard is on a `row` of a list, inside its edge: Rune
/// marks the focus everywhere but there.
pub fn focus_mark(k: &Kit, row: El) -> El {
    k.focus_ring(row, 2.0, -2.0)
}

/// An [`Entry`] that opens beside its list, reached with the arrow keys.
pub fn selectable(k: &Kit, entry: El, selected: bool) -> El {
    focus_mark(k, entry)
        .focusable(true)
        .focus_selected(selected)
        .radius(k.radius.md)
        .fill(if selected {
            k.c.layer_02
        } else {
            Color::TRANSPARENT
        })
        .hover(k.c.hover)
}

/// An [`Entry`] that opens in its place.
pub fn opens(k: &Kit, entry: El) -> El {
    entry
        .role("button")
        .focusable(true)
        .radius(k.radius.md)
        .hover(k.c.hover)
}

/// Rows under a title, without a frame. Their words start where it does.
pub fn listed(k: &Kit, title: &str, rows: impl IntoIterator<Item = El>) -> El {
    let rows = col().mx(-INSET).children(rows);
    col()
        .w_full()
        .gap(TIGHT)
        .child(heading(k, title))
        .child(rows)
}

// For [`Kit::text_size`], too.
/// Below this width an open detail replaces its list.
const SPLIT_WIDTH: f32 = 720.0;
/// A list beside its detail gets this share, within these widths.
const LIST_SHARE: f32 = 0.4;
const LIST_WIDTHS: [f32; 2] = [340.0, 440.0];

/// Whether the [`split`] named `key` has room for a list and its detail.
pub fn is_wide(k: &Kit, key: &'static str) -> bool {
    let least = k.text_size(SPLIT_WIDTH);
    rune::memo::layout_with(key, move |rect| rect[2] >= least).unwrap_or(true)
}

/// A list, and beside it what is open. Escape closes that. The list keeps its
/// place in the tree, and with it the scroll position and the focus.
pub fn split(
    k: &Kit,
    key: &'static str,
    list: El,
    detail: Option<El>,
    close: fn(&mut App, &mut Tx),
) -> El {
    let is_open = detail.is_some();
    let [least, most] = LIST_WIDTHS.map(|width| k.text_size(width));
    let share = |list: El| list.w_frac(LIST_SHARE).min_w(least).max_w(most);
    let body = panes(k, key, list, share, detail);
    if is_open { body.on_escape(close) } else { body }
}

/// A [`split`] with a list of another `width`, which Escape leaves alone.
pub fn beside(k: &Kit, key: &'static str, list: El, width: f32, detail: Option<El>) -> El {
    panes(k, key, list, |list| list.w(width), detail)
}

fn panes(
    k: &Kit,
    key: &'static str,
    list: El,
    sized: impl FnOnce(El) -> El,
    detail: Option<El>,
) -> El {
    let mut body = row().key(key).w_full().grow(1.0).min_h(0.0);
    let list = list.key(format!("{key}-list")).h_full().min_w(0.0);
    let Some(detail) = detail else {
        return body.child(list.grow(1.0));
    };
    if is_wide(k, key) {
        body = body.child(sized(list)).child(line_down(k));
    }
    body.child(detail)
}

/// The top of a [`split`]'s detail: its title, a line about it, and the button
/// from [`close_detail`].
pub fn detail_head(k: &Kit, title: String, about: El, close: El, wide: bool) -> El {
    let title = text(title)
        .role("heading")
        .font(k.ty.body_medium)
        .color(k.c.text_base)
        .wrap_anywhere()
        .selectable(true);
    let words = col().grow(1.0).min_w(0.0).gap(TIGHT);
    let words = words.child(title).child(about);
    let head = row().w_full().gap(NEAR);
    if wide {
        head.child(words).child(close)
    } else {
        head.child(close).child(words)
    }
}

/// The button of a [`split`]'s detail that goes back to the list.
pub fn close_detail(k: &Kit, wide: bool, close: fn(&mut App, &mut Tx)) -> El {
    let button = if wide {
        IconButton::new(&glyphs::CLOSE).label("Close").help("Close")
    } else {
        IconButton::new(&glyphs::CHEVRON_LEFT)
            .label("Back to the list")
            .help("Back")
    };
    button
        .variant(IconButtonVariant::Ghost)
        .on_press(close)
        .build(k)
}

/// What a finding looks like in any list. A `narrow` one keeps its room for the
/// command and leaves the agent to the detail.
pub fn finding(k: &Kit, finding: &Finding, rules: &Rules, narrow: bool) -> El {
    let common = finding.record.common();
    let agent = crate::harness::agent_name(&common.client);
    let evidence = finding.evidence(rules);
    let code = evidence.first().map(|at| inert_line(&at.redacted_value));
    let mut about = Vec::new();
    if finding.suppressed {
        about.push("Suppressed".to_owned());
    }
    if !narrow {
        about.push(agent);
    }
    if code.is_none() {
        let id = &common.session_id;
        let short: String = id.chars().take(SHORT_ID).collect();
        let more = if short.len() < id.len() {
            "\u{2026}"
        } else {
            ""
        };
        about.push(format!("Session {}{more}", inert_line(&short)));
    }
    let entry = Entry {
        title: finding.title(rules),
        // Routine activity is most of a list, and not what it is read for.
        ink: if finding.suppressed || finding.severity == Severity::Info {
            k.c.text_muted
        } else {
            k.c.text_base
        },
        severity: (!finding.suppressed).then_some(finding.severity),
        about: about.join(" \u{b7} "),
        code,
        end: &clock(finding.at),
    };
    entry.build(k, narrow)
}

/// The search over a list. `what` is what it looks for: "Search rules".
pub fn search(what: &str, typed: &TextEdit) -> TextInput {
    let search = TextInput::new(typed)
        .label(what)
        .placeholder(what)
        .leading_icon(&glyphs::SEARCH)
        .width(None);
    if typed.text.is_empty() {
        search
    } else {
        search.clear_button()
    }
}

/// A [`search`] and the menus that narrow its list. The menus stay together:
/// beside the search, or in a `narrow` list below it. The search starts where
/// the mark of a chosen row does, and the menus end where its words do.
pub fn filters(search: El, menus: [El; 3], narrow: bool) -> El {
    let search = col().w_full().min_w(0.0).ml(NEAR - INSET).child(search);
    let menus = row().gap(TIGHT).children(menus);
    let bar = if narrow {
        col().child(search.mr(NEAR - INSET))
    } else {
        row().center_y().child(search.grow(1.0))
    };
    bar.w_full().px(INSET).py(NEAR).gap(TIGHT).child(menus)
}

/// Short facts in a detail, each after its label.
pub fn facts(key: &str) -> DescriptionList {
    DescriptionList::new()
        .key(key)
        .label_width(96.0)
        .selectable(true)
}

/// A value of [`facts`], which may be one long word.
pub fn value(k: &Kit, value: impl Into<String>) -> El {
    text(value.into())
        .font(k.ty.ui)
        .color(k.c.text_base)
        .min_w(0.0)
        .wrap_anywhere()
        .selectable(true)
}

/// A control level with the first line of a text in `font`, which it does not
/// make higher.
pub fn on_line(font: TextStyle, control: El) -> El {
    row().h(font.line_height).center_y().child(control)
}

/// A long value on one line, with a button that copies all of it: `what`.
pub fn copyable(k: &Kit, font: TextStyle, key: &str, what: &str, value: &str) -> El {
    let copy = CopyButton::new(value)
        .label(format!("Copy {what}"))
        .help(format!("Copy {what}"))
        .build(k)
        .key(key.to_owned());
    let value = text(inert_line(value)).font(font).color(k.c.text_base);
    row()
        .w_full()
        .min_w(0.0)
        .gap(TIGHT)
        .center_y()
        .child(value.truncate_middle())
        .child(on_line(font, copy))
}

/// A label over a value that can be selected and copied.
pub fn field(k: &Kit, label: &str, value: &str) -> El {
    col().w_full().gap(HAIR).child(note(k, label)).child(
        text(value.to_owned())
            .font(k.ty.ui)
            .color(k.c.text_base)
            .wrap()
            .selectable(true),
    )
}

/// Selectable code or output with a copy button.
pub fn code(k: &Kit, key: &str, value: &str) -> El {
    row()
        .key(key.to_owned())
        .w_full()
        .padding(INSET)
        .gap(NEAR)
        .radius(k.radius.md)
        .fill(k.c.bg_deep)
        .border(1.0, k.c.border_weak)
        .child(
            text(value.to_owned())
                .font(k.ty.mono)
                .color(k.c.text_base)
                .grow(1.0)
                .min_w(0.0)
                .wrap_anywhere()
                .selectable(true),
        )
        .child(on_line(
            k.ty.mono,
            CopyButton::new(value).help("Copy").build(k),
        ))
}

/// How long ago, in one short word: "now", "5m", "3h", "2d", "5w".
pub fn ago(at: OffsetDateTime) -> String {
    since(at, OffsetDateTime::now_utc())
}

/// [`ago`] in a sentence: "just now", "5m ago".
pub fn ago_words(at: OffsetDateTime) -> String {
    match ago(at).as_str() {
        "now" => "just now".into(),
        word => format!("{word} ago"),
    }
}

fn since(at: OffsetDateTime, now: OffsetDateTime) -> String {
    let passed = now - at;
    match passed.whole_minutes() {
        ..1 => "now".into(),
        minutes @ 1..60 => format!("{minutes}m"),
        minutes @ 60..1440 => format!("{}h", minutes / 60),
        minutes @ 1440..43200 => format!("{}d", minutes / 1440),
        minutes => format!("{}w", minutes / 10080),
    }
}

/// A moment on the user's own clock, as short as its age allows: "21:14",
/// "Mon 21:14", "12 Dec".
pub fn clock(at: OffsetDateTime) -> String {
    clock_at(at, OffsetDateTime::now_utc(), |at| local(at).offset)
}

/// `offset` has the seconds between UTC and the user's clock at a moment.
fn clock_at(
    at: OffsetDateTime,
    now: OffsetDateTime,
    offset: impl Fn(OffsetDateTime) -> i32,
) -> String {
    let [at, now] = [at, now].map(|at| at + time::Duration::seconds(offset(at).into()));
    let time = format!("{:02}:{:02}", at.hour(), at.minute());
    let short = |name: String| name.chars().take(3).collect::<String>();
    match (now.date() - at.date()).whole_days() {
        0 => time,
        1..7 => format!("{} {time}", short(at.weekday().to_string())),
        _ => {
            let day = format!("{} {}", at.day(), short(at.month().to_string()));
            if at.year() == now.year() {
                day
            } else {
                format!("{day} {}", at.year())
            }
        }
    }
}

fn local(at: OffsetDateTime) -> LocalTime {
    LocalTime::at(at.unix_timestamp() * 1000)
}

/// The date and time on the user's own clock: "2026-12-25 08:06".
pub fn local_time(at: OffsetDateTime) -> String {
    let at = local(at);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        at.year, at.month, at.day, at.hour, at.minute
    )
}

/// "1 rule", "3 rules", "2 entries".
pub fn count(number: usize, noun: &str) -> String {
    match noun.strip_suffix('y') {
        _ if number == 1 => format!("1 {noun}"),
        Some(stem) => format!("{number} {stem}ies"),
        None => format!("{number} {noun}s"),
    }
}

/// Icons drawn on a 16 point grid with a 1.2 point line.
pub mod icons {
    use rune::Icon;

    macro_rules! icons {
        ($($name:ident $id:literal $body:literal;)*) => {$(
            pub static $name: Icon = Icon {
                name: $id,
                view: 16.0,
                body: concat!(
                    r#"<g stroke="currentColor" stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round" fill="none">"#,
                    $body,
                    "</g>"
                ),
            };
        )*};
    }

    icons! {
        OVERVIEW "telltale-overview" r#"<path d="M2.5 8.5H5L6.5 4L9.5 12L11 8.5H13.5"/>"#;
        FINDINGS "telltale-findings" r#"<path d="M8 2.5L14 13H2Z"/><path d="M8 6.5V9.2M8 11.2V11.3"/>"#;
        AGENTS "telltale-agents" r#"<rect x="2.5" y="3" width="11" height="10" rx="2"/><path d="M5 6.5L6.75 8.25L5 10M8.5 10H11"/>"#;
        RULES "telltale-rules" r#"<path d="M3 4.5L4 5.5L5.75 3.5M8 4.5H13M3 8H5M8 8H13M3 11.5H5M8 11.5H13"/>"#;
        HOOKS "telltale-hooks" r#"<path d="M8 2.5L13 4.25V8C13 10.75 11 12.75 8 13.75C5 12.75 3 10.75 3 8V4.25Z"/><path d="M6 8L7.5 9.5L10.25 6.5"/>"#;
        SETTINGS "telltale-settings" r#"<path d="M3 5H8M11.5 5H13M3 11H4.5M8 11H13"/><circle cx="9.75" cy="5" r="1.75"/><circle cx="6.25" cy="11" r="1.75"/>"#;
        DELETE "telltale-delete" r#"<path d="M3 4.5H13M6 4.5V3H10V4.5M4.5 4.5L5 13H11L11.5 4.5M7 7V10.5M9 7V10.5"/>"#;
    }
}

#[cfg(test)]
mod tests {
    use super::{clock_at, count, plain, since, words};
    use crate::config::MANAGED;
    use time::{Duration, OffsetDateTime};

    #[test]
    fn times_read_as_one_word() {
        let now = OffsetDateTime::UNIX_EPOCH + Duration::days(400);
        let words = [-30, 20, 90, 3 * 3600, 50 * 3600]
            .map(|seconds| since(now - Duration::seconds(seconds), now));
        assert_eq!(words, ["now", "now", "1m", "3h", "2d"]);
        assert_eq!(since(OffsetDateTime::UNIX_EPOCH, now), "57w");
    }

    #[test]
    fn a_time_is_that_of_the_users_clock() {
        use time::macros::datetime;
        // Berlin, where summer time ended on 25 October 2026 at 01:00 UTC.
        let berlin = |at| match at < datetime!(2026-10-25 01:00 UTC) {
            true => 2 * 3600,
            false => 3600,
        };
        let now = datetime!(2026-10-26 08:00 UTC);
        for (at, told) in [
            (datetime!(2026-10-26 07:05 UTC), "08:05"),
            // Midnight there is not midnight in UTC.
            (datetime!(2026-10-25 23:00 UTC), "00:00"),
            (datetime!(2026-10-25 22:59 UTC), "Sun 23:59"),
            // The same hour twice, each on the clock of its moment.
            (datetime!(2026-10-25 00:30 UTC), "Sun 02:30"),
            (datetime!(2026-10-25 01:30 UTC), "Sun 02:30"),
            (datetime!(2026-10-19 21:59 UTC), "19 Oct"),
            (datetime!(2026-10-20 08:00 UTC), "Tue 10:00"),
            (datetime!(2025-12-31 23:30 UTC), "1 Jan"),
            (datetime!(2025-12-31 21:30 UTC), "31 Dec 2025"),
            // The clock was set back since.
            (datetime!(2026-10-26 09:30 UTC), "10:30"),
            (datetime!(2026-10-28 09:30 UTC), "28 Oct"),
        ] {
            assert_eq!(clock_at(at, now, berlin), told, "{at}");
        }
        let auckland = |_| 13 * 3600;
        let at = datetime!(2026-10-26 02:00 UTC);
        assert_eq!(clock_at(at, now, auckland), "15:00");
        let at = datetime!(2026-10-25 10:00 UTC);
        assert_eq!(clock_at(at, now, auckland), "Sun 23:00");
    }

    #[test]
    fn messages_are_sentences_without_their_origin() {
        let staged = format!(
            "invalid risk thresholds: low=99 (settings file {MANAGED}) is above medium=50 (default)"
        );
        let folder = format!("(settings file settings.d{}", std::path::MAIN_SEPARATOR);
        let in_folder = staged.replace("(settings file ", &folder);
        let cases = [
            (
                staged.as_str(),
                "Invalid risk thresholds: low=99 is above medium=50 (default)",
            ),
            (
                in_folder.as_str(),
                "Invalid risk thresholds: low=99 is above medium=50 (default)",
            ),
            (
                "invalid settings file settings.d/a.yaml: unknown field `nope` at line 2 column 1",
                "Invalid settings file settings.d/a.yaml: unknown field nope at line 2 column 1",
            ),
            (
                "invalid settings file <path>: log_rotation.keep: expected usize at line 2 column 22",
                "log_rotation.keep: expected usize",
            ),
            (
                "config: invalid config: hooks.thresholds.action_ask exceeds action_deny",
                "hooks.thresholds.action_ask exceeds action_deny",
            ),
            (
                "invalid rule override file '<path>': overrides: expected a sequence at line 2 column 12",
                "Invalid rule override file: overrides: expected a sequence",
            ),
            (
                "telltale: pipeline_build_failed: x\n  caused by: unknown field `a` at line 2 column 1",
                "Unknown field a at line 2 column 1",
            ),
            (
                "invalid rule document 'deployment:rules.d/a.yaml:0': rule document 1: expected a chain (`correlation`); see docs/rule-format.md",
                "rules.d/a.yaml: expected a chain (correlation)",
            ),
            (
                "invalid rule document 'deployment:<path>:0': rule document 2: not a rule",
                "Invalid rule document: rule document 2: not a rule",
            ),
        ];
        for (message, told) in cases {
            assert_eq!(plain(message), told);
        }
    }

    #[test]
    fn names_read_as_words() {
        assert_eq!(words("mcp_prompt_injection"), "MCP prompt injection");
        assert_eq!(words("tool_result"), "Tool result");
    }

    #[test]
    fn counts_agree_with_their_noun() {
        assert_eq!(
            (count(1, "rule"), count(2, "rule")),
            ("1 rule".into(), "2 rules".into())
        );
        assert_eq!(count(0, "entry"), "0 entries");
    }
}
