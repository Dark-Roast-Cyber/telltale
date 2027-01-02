//! Holds what a page draws to the sizes and colours in [`crate::ui`].
//!
//! Page tests call [`check`] on every state they reach. It reads the elements
//! as Rune laid them out, so it does not matter how a size got there. The
//! insides of Rune's own controls are left out.

use rune::{ElementInfo, Runtime};
use rune_kit::Kit;

use crate::events::Severity;
use crate::ui::{self, COMPACT, EDGE, GAP, HAIR, INSET, NEAR, SECTION, TIGHT};
use crate::ui::{ICON_SMALL, NAVIGATION, SETTING, TWO_LINES};

const SPACES: [f32; 8] = [0.0, HAIR, TIGHT, NEAR, INSET, GAP, EDGE, SECTION];
/// Small, code, normal, titles, and the overview's headline.
const FONTS: [f32; 5] = [11.0, 12.0, 13.0, 14.0, 20.0];
/// None, a dot, a list row or a box in the page, a card.
const RADII: [f32; 4] = [0.0, 4.0, 6.0, 8.0];
const ICONS: [f32; 2] = [ICON_SMALL, 16.0];
const SPINNER: [f32; 1] = [18.0];
const ROWS: [f32; 4] = [COMPACT, NAVIGATION, SETTING, TWO_LINES];

/// Fails with every size and colour in the window that is not one of ours. `key` is of
/// something that only the state to check shows.
pub fn check<S: 'static>(runtime: &mut Runtime<S>, key: &str) {
    let found = offences(runtime);
    assert!(runtime.find(key).is_some(), "{key} is not shown");
    assert!(found.is_empty(), "with {key}:\n  {}", found.join("\n  "));
}

fn offences<S: 'static>(runtime: &mut Runtime<S>) -> Vec<String> {
    runtime.frame(1.0);
    runtime.settle_all();
    runtime.frame(1.0);
    let elements = runtime.elements();
    let kits = [false, true].map(ui::kit);
    let mut found = Vec::new();
    // Rune's buttons and sidebar rows name their parts, which a page never does.
    let mut has_named_part = vec![false; elements.len()];
    for part in &elements {
        if let (Some(parent), Some("icon" | "label")) = (part.parent, part.key.as_deref()) {
            has_named_part[parent] = true;
        }
    }
    let controls: Vec<bool> = elements
        .iter()
        .zip(has_named_part)
        .map(|(element, has_named_part)| is_control(element, has_named_part))
        .collect();
    // By the parent's place.
    let mut children = vec![Vec::new(); elements.len()];
    let mut ours = Vec::with_capacity(elements.len());
    for (at, element) in elements.iter().enumerate() {
        let inside = |parent: usize| ours[parent] && !controls[parent];
        let is_ours = !element.exiting && element.parent.is_none_or(inside);
        ours.push(is_ours);
        if !is_ours {
            continue;
        }
        if let Some(parent) = element.parent {
            children[parent].push(at);
        }
        if !controls[at] {
            sizes(element, &mut found);
            colors(element, &kits, &mut found);
        }
    }
    let tree = Tree {
        elements,
        controls,
        children,
    };
    for at in (0..tree.elements.len()).filter(|&at| ours[at]) {
        tree.headings(at, &mut found);
        tree.rows(at, &mut found);
        tree.pressed_row(at, &mut found);
    }
    found
}

/// Whether Rune decides what is inside.
fn is_control(element: &ElementInfo, has_named_part: bool) -> bool {
    let key = element.key.as_deref().unwrap_or_default();
    match element.role {
        // The trigger is a disclosure's.
        "button" => has_named_part || key.ends_with("-trigger"),
        "listitem" => has_named_part,
        "checkbox" | "combobox" | "link" | "radiogroup" | "spinbutton" | "switch" | "textbox"
        | "tree" => true,
        // A callout or a toast. A page's own is a text.
        "alert" | "note" | "status" => element.text_style.is_none(),
        _ => key == "thumb-slot",
    }
}

fn sizes(element: &ElementInfo, found: &mut Vec<String>) {
    let mut allow = |what: &str, value: f32, allowed: &[f32]| {
        if !allowed.contains(&value) {
            found.push(format!("{}: {what} {value}", name(element)));
        }
    };
    for (side, padding) in element.inset.into_iter().enumerate() {
        // A long list keeps room above and below for the rows it leaves out.
        if !(element.virtual_extent && side % 2 == 1) {
            allow("padding", padding, &SPACES);
        }
    }
    if let Some(layout) = &element.layout {
        allow("gap", layout.gap[0], &SPACES);
    }
    if let Some(style) = &element.text_style {
        allow("font size", style.size, &FONTS);
    }
    allow("radius", element.radius, &RADII);
    match element.role {
        "icon" => allow("icon size", element.rect[2], &ICONS),
        "progressbar" => allow("spinner size", element.rect[2], &SPINNER),
        _ => {}
    }
}

/// All is grey but the word of a severity, and what is wrong.
fn colors(element: &ElementInfo, kits: &[Kit], found: &mut Vec<String>) {
    let text = element.text.as_deref();
    let drawn = [element.text_color, Some(element.fill), element.border_color];
    for color in drawn.into_iter().flatten() {
        let [_, a, b, _] = color.to_oklab();
        let is_allowed = |k: &Kit| {
            let mut severities = Severity::ALL.into_iter();
            [k.c.danger.fg, k.c.warning.fg].contains(&color)
                || severities.any(|severity| {
                    text == Some(severity.label()) && color == ui::severity_color(k, severity)
                })
        };
        if color.a > 0.0 && a.hypot(b) >= 0.02 && !kits.iter().any(is_allowed) {
            found.push(format!("{}: colour {color:?}", name(element)));
        }
    }
}

/// How a message points at an element: its text or key, and where it is.
fn name(element: &ElementInfo) -> String {
    let [x, y, width, height] = element.rect;
    let name = match (&element.text, &element.key) {
        (Some(text), _) => format!("\"{}\"", text.chars().take(40).collect::<String>()),
        (None, Some(key)) => key.clone(),
        (None, None) => element.role.to_owned(),
    };
    format!("{name} at {x},{y} size {width}x{height}")
}

/// The pane that holds the page has the border of a card, too.
fn is_card(element: &ElementInfo) -> bool {
    element.border_color.is_some() && element.radius == 8.0 && element.role != "main"
}

fn left(element: &ElementInfo) -> f32 {
    element.rect[0] + element.inset[0]
}

struct Tree {
    elements: Vec<ElementInfo>,
    controls: Vec<bool>,
    children: Vec<Vec<usize>>,
}

impl Tree {
    fn children(&self, at: usize) -> impl Iterator<Item = &ElementInfo> {
        self.children[at].iter().map(|&at| &self.elements[at])
    }

    /// A heading starts where the card below it does.
    fn headings(&self, at: usize, found: &mut Vec<String>) {
        for (heading, card) in self.children(at).zip(self.children(at).skip(1)) {
            let card_left = card.rect[0];
            if heading.role == "heading" && is_card(card) && left(heading) != card_left {
                found.push(format!("{}: its card is at {card_left}", name(heading)));
            }
        }
    }

    /// In a card or a list, the texts of all rows start at one place, and rows
    /// with the same lines of text are equally high.
    fn rows(&self, at: usize, found: &mut Vec<String>) {
        let parent = &self.elements[at];
        let is_list = matches!(parent.role, "list" | "listbox");
        if !is_list && !is_card(parent) {
            return;
        }
        let mut start = None;
        let mut heights: Vec<(Vec<f32>, f32)> = Vec::new();
        for &at in &self.children[at] {
            let row = &self.elements[at];
            let mut leaves = Vec::new();
            self.leaves(at, &mut leaves);
            // What only stands in a card, such as a note, is not a row. Nor
            // does a row that starts with a control have to line up.
            let Some(first) = leaves.first().filter(|first| first.text_style.is_some()) else {
                continue;
            };
            if row.rect[2] < parent.rect[2] && !is_list {
                continue;
            }
            let start = *start.get_or_insert(left(first));
            if left(first) != start {
                found.push(format!("{}: other rows start at {start}", name(first)));
            }
            let Some(lines) = lines(&leaves, first) else {
                continue;
            };
            if is_list && !matches!(row.role, "listitem" | "option") {
                continue;
            }
            let height = row.rect[3];
            if !is_list && !ROWS.contains(&height) {
                found.push(format!("{}: row height {height}", name(first)));
            }
            match heights.iter().find(|(alike, _)| *alike == lines) {
                Some((_, other)) if *other != height => {
                    let first = name(first);
                    found.push(format!("{first}: row height {height}, another has {other}"));
                }
                Some(_) => {}
                None => heights.push((lines, height)),
            }
        }
    }

    /// A row of a list that can be chosen has one of the heights, also when
    /// Rune draws it: the page says how high it is. Other rows hold prose.
    fn pressed_row(&self, at: usize, found: &mut Vec<String>) {
        let row = &self.elements[at];
        if !matches!(row.role, "listitem" | "option") || !row.focusable {
            return;
        }
        let mut leaves = Vec::new();
        self.leaves(at, &mut leaves);
        let first = leaves.first().copied().unwrap_or(row);
        let height = row.rect[3];
        if lines(&leaves, first).is_some() && !ROWS.contains(&height) {
            found.push(format!("{}: row height {height}", name(first)));
        }
    }

    /// The texts and controls in `at`, in the order they are drawn.
    fn leaves<'a>(&'a self, at: usize, leaves: &mut Vec<&'a ElementInfo>) {
        let element = &self.elements[at];
        if element.text_style.is_some() || self.controls[at] {
            leaves.push(element);
        }
        for &child in &self.children[at] {
            self.leaves(child, leaves);
        }
    }
}

/// The line heights of the texts below `first`, or `None` when one is wrapped
/// or says what is wrong, which makes a row higher than others.
fn lines(leaves: &[&ElementInfo], first: &ElementInfo) -> Option<Vec<f32>> {
    if leaves.iter().any(|leaf| leaf.role == "alert") {
        return None;
    }
    let below = leaves.iter().filter(|leaf| leaf.rect[0] == first.rect[0]);
    below
        .filter_map(|leaf| Some((leaf.text_style.as_ref()?.line_height, leaf.text_size?[1])))
        .map(|(line, height)| (height < line * 1.5).then_some(line))
        .collect()
}

mod tests {
    use rune::{Cx, El, Env, TextStyle, col, el, icon, row, text};
    use rune_kit::shell::{Sidebar, SidebarRow};
    use rune_kit::{Spinner, glyphs};

    use super::*;

    type Draw = fn(&Kit) -> El;

    fn found(draw: Draw) -> Vec<String> {
        let view = |draw: &Draw, _: &mut Cx<Draw>| {
            let content = draw(&ui::kit(true));
            col().w_full().items_start().child(content)
        };
        offences(&mut Runtime::new(
            draw,
            view,
            (800.0, 600.0),
            Env::new(true, 1.0),
        ))
    }

    fn setting(k: &Kit, label: &str) -> El {
        ui::setting(k, label, "", el())
    }

    /// A list with one row like those of the agents that were not found.
    fn listed(k: &Kit, height: f32, change: fn(El) -> El) -> El {
        let name = text("scan").font(k.ty.mono);
        let entry = row().w_full().h(height).px(NEAR).gap(NEAR).center_y();
        let entry = ui::selectable(k, change(entry.child(name)), false);
        col().w_full().role("list").child(entry.role("listitem"))
    }

    /// Words need 4.5 to 1, and what tells one state of a control from another
    /// 3 to 1, on a page and on a card.
    #[test]
    fn words_and_controls_stand_out_in_both_themes() {
        let mut low = Vec::new();
        for dark in [false, true] {
            let k = &ui::kit(dark);
            let severities = Severity::ALL.map(|severity| ui::severity_color(k, severity));
            let words = severities.into_iter().chain([
                k.c.text_base,
                k.c.text_muted,
                k.c.text_faint,
                k.c.text_accent,
                k.c.danger.fg,
                k.c.warning.fg,
            ]);
            let look = k
                .metrics
                .switch_look
                .unwrap_or(rune_kit::SwitchLook::kit(k));
            let field = k.elevation.input()[0].color;
            let radio = k.metrics.radio_look.and_then(|look| look.unchecked_border);
            let radio = radio.expect("its own edge");
            let controls = [look.track_border_off, k.c.bg_accent, field, radio];
            let least = words.map(|color| (color, 4.5));
            for (color, least) in least.chain(controls.map(|color| (color, 3.0))) {
                for ground in [k.c.bg_base, k.c.layer_01] {
                    let contrast = color.contrast(ground);
                    if color.a < 1.0 || contrast < least {
                        low.push(format!("dark {dark}, {color:?}: {contrast} of {least}"));
                    }
                }
            }
            let [base, muted, faint] = [k.c.text_base, k.c.text_muted, k.c.text_faint]
                .map(|color| color.contrast(k.c.bg_base));
            if !(base > muted + 1.0 && muted > faint + 1.0) {
                low.push(format!("dark {dark}, not in order: {base} {muted} {faint}"));
            }
        }
        assert!(low.is_empty(), "{}", low.join("\n"));
    }

    /// Yellow, orange and red are for severities and for what is wrong.
    #[test]
    fn what_is_on_or_leads_somewhere_is_grey() {
        for dark in [false, true] {
            let c = ui::kit(dark).c;
            for color in [c.bg_accent, c.icon_accent, c.text_accent] {
                let [_, a, b, _] = color.to_oklab();
                assert!(a.hypot(b) < 0.02, "dark {dark}: {color:?}");
            }
        }
    }

    #[test]
    fn a_low_row_of_a_list_is_looked_into() {
        assert_eq!(found(|k| listed(k, COMPACT, |row| row)), [""; 0]);
        let cases: [(&str, Draw); 4] = [
            ("row height 30", |k| listed(k, 30.0, |row| row)),
            ("gap 6", |k| listed(k, COMPACT, |row| row.gap(6.0))),
            ("padding 10", |k| listed(k, COMPACT, |row| row.px(10.0))),
            ("row height 30", |k| {
                let row = SidebarRow::new("a").height(30.0);
                Sidebar::new().child(row.build(k)).build(k)
            }),
        ];
        for (offence, draw) in cases {
            let found = found(draw);
            let all = found.iter().all(|found| found.contains(offence));
            assert!(all && !found.is_empty(), "{offence}: {found:?}");
        }
    }

    /// Beside them it would leave room for a word or two on each line.
    #[test]
    fn a_wide_control_moves_below_the_words_of_its_row() {
        let places = |width: f32| {
            let view = |width: &f32, _: &mut Cx<f32>| {
                let control = el().key("control").size(200.0, 28.0);
                let row = ui::setting(&ui::kit(true), "Mode", "What it does", control);
                col().items_start().child(row.key("row").w(*width))
            };
            let mut runtime = Runtime::new(width, view, (800.0, 600.0), Env::new(true, 1.0));
            runtime.frame(1.0);
            ["row", "control"].map(|key| {
                let elements = runtime.elements();
                let element = |it: &&ElementInfo| it.key.as_deref() == Some(key);
                elements.iter().find(element).unwrap().rect
            })
        };
        let [row, control] = places(600.0);
        assert_eq!(row[3], TWO_LINES);
        assert_eq!(control[0] + control[2], row[0] + row[2] - INSET);
        let [row, control] = places(340.0);
        assert!(row[3] > TWO_LINES + 28.0);
        assert_eq!(control[0], row[0] + INSET);
    }

    #[test]
    fn a_section_as_the_pages_draw_it_passes() {
        let section = |k: &Kit| {
            let rows = [setting(k, "one"), ui::setting(k, "two", "about", el())];
            ui::section(k, "Title", rows)
        };
        assert_eq!(found(section), Vec::<String>::new());
        let word = |k: &Kit| ui::severity(k, Severity::High);
        assert_eq!(found(word), Vec::<String>::new());
    }

    #[test]
    fn each_kind_of_offence_is_found() {
        let cases: [(&str, Draw); 13] = [
            ("gap 6", |_| row().gap(6.0)),
            ("padding 14", |_| row().px(14.0)),
            ("font size 15", |k| {
                text("a").font(TextStyle {
                    size: 15.0,
                    ..k.ty.ui
                })
            }),
            ("radius 5", |_| el().size(20.0, 20.0).radius(5.0)),
            ("colour", |k| {
                text("7 days").color(ui::severity_color(k, Severity::High))
            }),
            ("colour", |k| {
                el().size(8.0, 8.0)
                    .fill(ui::severity_color(k, Severity::Low))
            }),
            ("icon size 12", |_| icon(&glyphs::LOCK, 12.0)),
            ("spinner size 12", |k| Spinner::new().size(12.0).build(k)),
            ("other rows start at 12", |k| {
                let moved = row().w_full().pl(TIGHT).child(setting(k, "two"));
                ui::section(k, "", [setting(k, "one"), moved])
            }),
            ("its card is at 0", |k| {
                let card = el().size(90.0, 90.0).radius(8.0);
                let title = ui::heading(k, "Title").pl(TIGHT);
                col().child(title).child(card.border(1.0, k.c.border_weak))
            }),
            ("row height 40", |k| {
                let low = row().w_full().h(40.0).px(INSET);
                ui::section(k, "", [low.child(ui::heading(k, "a"))])
            }),
            ("row height 52, another has 48", |k| {
                let tall = setting(k, "two").min_h(TWO_LINES);
                ui::section(k, "", [setting(k, "one"), tall])
            }),
            ("row height 32, another has 28", |k| {
                let item = |height| row().role("option").h(height).child(ui::label(k, "a"));
                col()
                    .role("listbox")
                    .child(item(COMPACT))
                    .child(item(NAVIGATION))
            }),
        ];
        for (offence, draw) in cases {
            let found = found(draw);
            assert!(
                found.len() == found.iter().filter(|found| found.contains(offence)).count()
                    && !found.is_empty(),
                "{offence}: {found:?}"
            );
        }
    }
}
