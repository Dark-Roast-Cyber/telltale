//! The look the pages share. Use these before building anything new, so pages
//! stay alike.

use rune::{Color, El, ScrollSpec, Tx, col, el, hex, row, text};
use rune_kit::{Button, ButtonVariant, CopyButton, Kit, PaletteSeed, ScrollBar, Spinner};
use time::OffsetDateTime;

use crate::app::App;
use crate::events::{Finding, Rules, Severity};

/// Space around and between page content.
pub const GAP: f32 = 16.0;
/// The widest a column of settings or prose gets.
pub const READABLE: f32 = 760.0;

pub fn kit(dark: bool) -> Kit {
    let color = |value| hex(value).expect("a literal colour");
    let mut kit = Kit::from_palette(if dark {
        PaletteSeed {
            bg: color("#161617"),
            fg: color("#ececec"),
            accent: color("#e3a92b"),
        }
    } else {
        PaletteSeed {
            bg: color("#ffffff"),
            fg: color("#1c1c1e"),
            accent: color("#9a6700"),
        }
    });
    // The seed derives the knob from the text colour, which is black on white.
    kit.c.knob = kit.c.white;
    kit.c.knob_on = kit.c.white;
    kit.c.depth_top = Color::TRANSPARENT;
    kit.c.depth_bottom = Color::TRANSPARENT;
    kit
}

/// A scrolling page body. `key` names the scroll position.
pub fn page(k: &Kit, key: &str, content: El) -> El {
    col()
        .key(key.to_owned())
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .child(content.padding(GAP + 4.0))
        .scroll_bar(k)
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
            card = card.child(el().w_full().h(1.0).fill(k.c.border_weak).a11y_hidden());
        }
        card = card.child(row);
    }
    let mut section = col().w_full().gap(8.0);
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
        .px(4.0)
}

/// One row of a [`section`]: a label, one line about it, and a control.
pub fn setting(k: &Kit, label: &str, about: &str, control: El) -> El {
    let mut caption = col().grow(1.0).min_w(0.0).gap(2.0).child(
        text(label.to_owned())
            .font(k.ty.ui_medium)
            .color(k.c.text_base)
            .truncate(),
    );
    if !about.is_empty() {
        caption = caption.child(
            text(about.to_owned())
                .font(k.ty.small)
                .color(k.c.text_faint)
                .wrap(),
        );
    }
    row()
        .w_full()
        .min_h(48.0)
        .px(14.0)
        .py(8.0)
        .gap(GAP)
        .center_y()
        .child(caption)
        .child(control)
}

/// A page or pane with nothing to show, and what to do about it.
pub fn empty(k: &Kit, title: &str, body: &str, action: Option<El>) -> El {
    let mut content = col()
        .max_w(360.0)
        .gap(6.0)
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
        content = content.child(el().pt(10.0).child(action));
    }
    centered(content)
}

pub fn loading(k: &Kit) -> El {
    centered(Spinner::new().size(18.0).color(k.c.icon_muted).build(k))
}

/// A load that failed, with a way to try again.
pub fn failed(k: &Kit, reason: &str) -> El {
    let retry = Button::new("Try again")
        .variant(ButtonVariant::Neutral)
        .on_press(|app: &mut App, tx: &mut Tx| app.refresh(tx))
        .build(k)
        .key("retry");
    empty(k, "This could not be loaded", reason, Some(retry))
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
        Severity::High => color("#ff9447", "#c2570c"),
        Severity::Medium => color("#e6c04a", "#8f6b00"),
        Severity::Low => color("#6aa9f7", "#2563b8"),
        Severity::Info => k.c.icon_muted,
    }
}

/// A dot and the severity's name.
pub fn severity(k: &Kit, severity: Severity) -> El {
    row()
        .gap(6.0)
        .center_y()
        .child(dot(severity_color(k, severity)))
        .child(
            text(severity.label())
                .font(k.ty.small_medium)
                .color(k.c.text_muted),
        )
}

pub fn dot(color: Color) -> El {
    el().size(8.0, 8.0).radius(4.0).fill(color).a11y_hidden()
}

/// What a finding looks like in any list. The caller adds the key, the role
/// and the press.
pub fn finding(k: &Kit, finding: &Finding, rules: &Rules) -> El {
    let (title, about, when) = (finding.title(rules), finding.about(), ago(finding.at));
    row()
        .label(format!("{title}, {about}, {when}"))
        .w_full()
        .py(8.0)
        .gap(10.0)
        .center_y()
        .child(dot(severity_color(k, finding.severity)))
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(title)
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base)
                        .truncate(),
                )
                .child(
                    text(about)
                        .font(k.ty.small)
                        .color(k.c.text_faint)
                        .truncate(),
                ),
        )
        .child(text(when).font(k.ty.small).color(k.c.text_faint))
}

/// A label over a value that can be selected and copied.
pub fn field(k: &Kit, label: &str, value: &str) -> El {
    col()
        .w_full()
        .gap(2.0)
        .child(
            text(label.to_owned())
                .font(k.ty.small)
                .color(k.c.text_faint),
        )
        .child(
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
        .padding(10.0)
        .gap(8.0)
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
        .child(CopyButton::new(value).help("Copy").build(k))
}

/// How long ago, in one short word: "now", "5m", "3h", "2d", or a date.
pub fn ago(at: OffsetDateTime) -> String {
    since(at, OffsetDateTime::now_utc())
}

/// [`ago`] in a sentence: "just now", "5m ago", "on 1970-01-01".
pub fn ago_words(at: OffsetDateTime) -> String {
    let word = ago(at);
    match word.as_str() {
        "now" => "just now".into(),
        date if date.contains('-') => format!("on {date}"),
        _ => format!("{word} ago"),
    }
}

fn since(at: OffsetDateTime, now: OffsetDateTime) -> String {
    let passed = now - at;
    match passed.whole_minutes() {
        ..1 => "now".into(),
        minutes @ 1..60 => format!("{minutes}m"),
        minutes @ 60..1440 => format!("{}h", minutes / 60),
        minutes @ 1440..43200 => format!("{}d", minutes / 1440),
        _ => at.date().to_string(),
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
    use super::{count, since};
    use time::{Duration, OffsetDateTime};

    #[test]
    fn times_read_as_one_word() {
        let now = OffsetDateTime::UNIX_EPOCH + Duration::days(400);
        let words = [-30, 20, 90, 3 * 3600, 50 * 3600]
            .map(|seconds| since(now - Duration::seconds(seconds), now));
        assert_eq!(words, ["now", "now", "1m", "3h", "2d"]);
        assert_eq!(since(OffsetDateTime::UNIX_EPOCH, now), "1970-01-01");
    }

    #[test]
    fn counts_agree_with_their_noun() {
        assert_eq!(
            (count(1, "rule"), count(2, "rule")),
            ("1 rule".into(), "2 rules".into())
        );
    }
}
