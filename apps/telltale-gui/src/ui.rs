//! The look the pages share. Use these before building anything new, so pages
//! stay alike.

use rune::{Color, El, ScrollSpec, Shadow, TextStyle, Tx, col, el, hex, row, text};
use rune_kit::{
    Button, ButtonVariant, Callout, CopyButton, DescriptionList, IconButton, IconButtonVariant,
    Kit, Link, LinkUnderline, PaletteSeed, ScrollBar, Spinner, SwitchLook, glyphs,
};
use time::OffsetDateTime;

use crate::app::App;
use crate::config::MANAGED;
use crate::events::{Finding, Rules, Severity, inert_line};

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
    // Around a field and a switch that is off, which are hard to see without.
    let edge = color(if dark { "#77777c" } else { "#88888d" });
    kit.metrics.switch_look = Some(SwitchLook {
        track_border: 1.0,
        track_border_off: edge,
        ..SwitchLook::kit(&kit)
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

/// [`small`] words that can take several lines.
pub fn note(k: &Kit, words: impl Into<String>) -> El {
    small(k, words).wrap()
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

/// One row of a [`section`]: a label, one line about it, and a control.
pub fn setting(k: &Kit, label: &str, about: &str, control: El) -> El {
    item(k, if about.is_empty() { SETTING } else { TWO_LINES })
        .gap(GAP)
        .child(caption(k, label, about))
        .child(control)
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
    centered(spinner(k, 18.0))
}

/// Beside a text; [`loading`] stands alone.
pub fn spinner_small(k: &Kit) -> El {
    spinner(k, 14.0)
}

fn spinner(k: &Kit, size: f32) -> El {
    Spinner::new().size(size).color(k.c.icon_muted).build(k)
}

/// A load that failed, with a way to try again.
pub fn failed(k: &Kit, reason: &str) -> El {
    let retry = Button::new("Try again")
        .variant(ButtonVariant::Neutral)
        .on_press(|app: &mut App, tx: &mut Tx| app.refresh(tx))
        .build(k)
        .key("retry");
    if !is_about_config(reason) {
        return empty(k, "This could not be loaded", &plain(reason), Some(retry));
    }
    let problem = config_problem(k, &plain(reason), [open_files(k, "failed-files"), retry]);
    col().w_full().padding(EDGE).child(column(problem))
}

/// Says that the configuration does not load, in the same way on every page.
pub fn config_problem(k: &Kit, reason: &str, actions: impl IntoIterator<Item = El>) -> El {
    let callout = Callout::danger()
        .title(CONFIG_PROBLEM)
        .description(reason)
        .wrap_anywhere()
        .role("alert");
    let callout = actions.into_iter().fold(callout, Callout::action);
    callout.build(k).key("config-problem")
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

/// Leads to the page where any configuration can be mended.
pub fn open_files(k: &Kit, key: &str) -> El {
    Button::new("Open config files")
        .variant(ButtonVariant::Neutral)
        .on_press(|app: &mut App, tx: &mut Tx| app.open("files", tx))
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
        failed(k, crate::events::BLOCKED).key("journal-blocked")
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

/// A dot and the severity's name.
pub fn severity(k: &Kit, severity: Severity) -> El {
    status(k, severity_color(k, severity), severity.label())
}

/// A dot and what its colour means.
pub fn status(k: &Kit, color: Color, word: &'static str) -> El {
    let word = text(word).font(k.ty.small_medium).color(k.c.text_muted);
    row().gap(NEAR).center_y().child(dot(color)).child(word)
}

pub fn dot(color: Color) -> El {
    el().size(8.0, 8.0).radius(4.0).fill(color).a11y_hidden()
}

/// Two lines after a dot: a row of any list. The caller adds the key, the
/// press and what is at the end.
pub fn entry(k: &Kit, mark: Color, title: String, ink: Color, about: El) -> El {
    let words = col().grow(1.0).min_w(0.0).gap(HAIR);
    item(k, TWO_LINES)
        .child(dot(mark))
        .child(words.child(label(k, title).color(ink)).child(about))
}

/// Shows where the keyboard is on a `row` of a list, inside its edge: Rune
/// marks the focus everywhere but there.
pub fn focus_mark(k: &Kit, row: El) -> El {
    k.focus_ring(row, 2.0, -2.0)
}

/// An [`entry`] that opens beside its list, reached with the arrow keys.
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
pub fn split(k: &Kit, key: &'static str, list: El, detail: Option<El>, close: fn(&mut App)) -> El {
    let is_open = detail.is_some();
    let [least, most] = LIST_WIDTHS.map(|width| k.text_size(width));
    let share = |list: El| list.w_frac(LIST_SHARE).min_w(least).max_w(most);
    let body = panes(k, key, list, share, detail);
    if is_open {
        body.on_escape(move |app: &mut App, _| close(app))
    } else {
        body
    }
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
pub fn close_detail(k: &Kit, wide: bool, close: fn(&mut App)) -> El {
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

/// What a finding looks like in any list. The caller adds the key, the role
/// and the press.
pub fn finding(k: &Kit, finding: &Finding, rules: &Rules) -> El {
    let (title, about, when) = (finding.title(rules), finding.about(), ago(finding.at));
    let label = format!("{title}, {about}, {when}");
    let mark = severity_color(k, finding.severity);
    // Below the title, which needs the width.
    let about = row()
        .w_full()
        .gap(NEAR)
        .child(small(k, about).grow(1.0).min_w(0.0).truncate())
        .child(small(k, when));
    entry(k, mark, title, k.c.text_base, about).label(label)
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

/// The date and time on the user's own clock: "2026-12-25 08:06".
pub fn local_time(at: OffsetDateTime) -> String {
    let at = rune::time::LocalTime::at(at.unix_timestamp() * 1000);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        at.year, at.month, at.day, at.hour, at.minute
    )
}

/// "1 rule", "3 rules".
pub fn count(number: usize, noun: &str) -> String {
    let plural = if number == 1 { "" } else { "s" };
    format!("{number} {noun}{plural}")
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
        FILES "telltale-files" r#"<path d="M4 2.5H9L12 5.5V13.5H4Z"/><path d="M9 2.5V5.5H12M6 8.5H10M6 11H10"/>"#;
        COMMANDS "telltale-commands" r#"<path d="M3 4.5L6.5 8L3 11.5M8.5 11.5H13"/>"#;
        DELETE "telltale-delete" r#"<path d="M3 4.5H13M6 4.5V3H10V4.5M4.5 4.5L5 13H11L11.5 4.5M7 7V10.5M9 7V10.5"/>"#;
    }
}

#[cfg(test)]
mod tests {
    use super::{count, plain, since, words};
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
    }
}
