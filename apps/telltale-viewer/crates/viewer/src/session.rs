//! One session: everything the log says about it, oldest first, with the chosen event opened.

use std::borrow::Cow;

use rune::{El, GrowthSpec, ScrollSpec, Tx, col, el, row, text};
use rune_kit::{Badge, BadgeVariant, Kit};
use telltale_reader::{Event, Evidence, Kind, Shown, Step};

use crate::{State, plural, style};

pub const PANE: &str = "session-pane";
const WIDTH: f32 = 460.0;

/// The `i`th event of the chosen session.
fn at(s: &State, i: usize) -> Option<&Event> {
    s.store.event(*s.timeline().get(i)?)
}

pub fn view(s: &State, k: &Kit) -> El {
    let pane = col().key(PANE).w(WIDTH).h_full().fill(k.c.page);
    let Some((chosen, session)) = s.chosen() else {
        return pane.child(
            col()
                .grow(1.0)
                .w_full()
                .center()
                .child(text("Choose a finding to see its session").font(k.ty.text_small).color(k.c.text_muted)),
        );
    };
    let mut about = vec![session.key.client.to_string()];
    about.push(plural(session.findings, "finding"));
    about.push(span(session.first, session.last));
    // Telltale replaces a model name it does not know with a marker, which says nothing here.
    about.extend(chosen.model.as_ref().map(Shown::to_string).filter(|m| !m.starts_with("[model:")));

    let kit = k.clone();
    let events = s.timeline().len();
    let timeline = col().w_full().growth(GrowthSpec::default()).virtual_rows(
        events,
        72.0,
        |s: &State, i| Cow::Borrowed(at(s, i).map_or("", |e| e.id.as_str())),
        move |s: &State, i| {
            let Some(e) = at(s, i) else { return el() };
            let look = Look {
                open: s.selected.as_ref() == Some(&e.id),
                replaced: e.kind.is_finding() && !s.store.is_current(s.timeline()[i]),
                last: i + 1 == events,
            };
            entry(e, look, &kit)
        },
    );
    pane.child(
        col()
            .w_full()
            .px(16.0)
            .py(12.0)
            .gap(2.0)
            .child(
                text(session.key.id.to_string())
                    .font(k.ty.body_medium)
                    .color(k.c.text_strong)
                    .truncate_middle()
                    .selectable(true)
                    .role("heading"),
            )
            .child(text(about.join(" · ")).font(k.ty.small).color(k.c.text_muted).truncate()),
    )
    .child(style::rule(k))
    .child(
        // A new session starts at its top instead of where the last one was scrolled to.
        col()
            .key(format!("timeline {} {}", session.key.client, session.key.id))
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .py(8.0)
            .scroll(ScrollSpec { stick_bottom: false })
            .scroll_margin(8.0)
            .child(timeline),
    )
}

fn span(first: telltale_reader::When, last: telltale_reader::When) -> String {
    if first == last {
        format!("{} {}", first.date(), first.clock())
    } else if first.date() == last.date() {
        format!("{} {}–{}", first.date(), first.clock(), last.clock())
    } else {
        format!("{} – {}", first.date(), last.date())
    }
}

#[derive(Clone, Copy)]
struct Look {
    open: bool,
    /// A later report of the same finding says all of this and more.
    replaced: bool,
    last: bool,
}

/// One event: a marker on the line, then what happened.
fn entry(e: &Event, Look { open, replaced, last }: Look, k: &Kit) -> El {
    let finding = e.kind.is_finding();
    let marker = if finding { style::severity_color(e.severity, k) } else { k.c.border_strong };
    let rail = col().w(8.0).items_center().child(el().h(14.0)).child(style::dot(marker)).child(if last {
        el()
    } else {
        el().w(1.0).grow(1.0).mt(4.0).fill(k.c.border_muted)
    });

    let mut head =
        row().w_full().gap(8.0).center_y().child(text(e.when.clock()).font(k.ty.mono).color(k.c.text_muted)).child(
            text(if replaced { "Earlier report" } else { e.kind.name() })
                .font(k.ty.text_small_medium)
                .color(if finding && !replaced { k.c.text_strong } else { k.c.text_muted }),
        );
    if finding {
        head = head
            .child(Badge::new(style::severity_name(e.severity)).variant(badge(e)).build(k))
            .child(el().grow(1.0))
            .child(text(format!("{} points", e.score)).font(k.ty.small).color(k.c.text_muted));
    }

    let id = e.id.clone();
    let mut card = col().key("card").grow(1.0).min_w(0.0).px(12.0).py(8.0).gap(6.0).radius(k.radius.md).child(head);
    card = if open {
        details(e, k, card.fill(k.c.bg_base).border(1.0, k.c.border_base))
    } else {
        card.child(summary(e, k))
    };
    if finding && !open {
        card = card
            .role("button")
            .label(format!("Open {} finding from {}", style::severity_name(e.severity), e.when.clock()))
            .focusable(true)
            .hover_fill(k.c.hover)
            .on_press(move |s: &mut State, _: &mut Tx| s.select(id.clone()));
    }
    row().w_full().px(16.0).gap(8.0).child(rail).child(card.mb(4.0))
}

fn badge(e: &Event) -> BadgeVariant {
    use telltale_reader::Severity::{Critical, High};
    match e.severity {
        Critical => BadgeVariant::Danger,
        High => BadgeVariant::Warning,
        _ => BadgeVariant::Neutral,
    }
}

fn summary(e: &Event, k: &Kit) -> El {
    let line = match e.kind {
        Kind::Activity => {
            e.evidence.iter().map(|x| format!("{} {}", label(&x.field), x.value)).collect::<Vec<_>>().join(" · ")
        }
        _ => e.headline().to_owned(),
    };
    let lines = if e.kind.is_finding() { 2 } else { 1 };
    text(line.replace('\n', " ")).font(k.ty.text_small).color(k.c.text_muted).wrap_anywhere().max_lines(lines).w_full()
}

fn details(e: &Event, k: &Kit, mut card: El) -> El {
    if let Some(advice) = &e.advice {
        card = card.child(
            text(format!("Telltale suggests: {advice}")).font(k.ty.text_small).color(k.c.text_base).wrap().w_full(),
        );
    }
    if !e.reasons.is_empty() {
        card = card.child(title("Why it counted", k));
        for (reason, points) in &e.reasons {
            card = card.child(
                row()
                    .w_full()
                    .gap(8.0)
                    .items_start()
                    .child(
                        text(if *points > 0 { format!("+{points}") } else { String::new() })
                            .font(k.ty.mono)
                            .color(k.c.text_muted)
                            .w(36.0),
                    )
                    .child(quoted(reason.as_str(), k).font(k.ty.text_small)),
            );
        }
    }
    if !e.evidence.is_empty() {
        card = card.child(title("Evidence", k));
        for x in &e.evidence {
            card = card.child(evidence(x, k));
        }
    }
    if !e.steps.is_empty() {
        card = card.child(title("Where in the session", k));
        for step in &e.steps {
            card = card.child(where_in(step, k));
        }
    }
    card
}

fn title(t: &'static str, k: &Kit) -> El {
    text(t).font(k.ty.small_medium).color(k.c.text_muted).mt(6.0).role("heading")
}

/// Text from the log. Wraps inside long words, so nothing runs out of the pane.
fn quoted(t: &str, k: &Kit) -> El {
    text(t.to_owned()).color(k.c.text_base).wrap_anywhere().selectable(true).grow(1.0).min_w(0.0)
}

fn where_in(step: &Step, k: &Kit) -> El {
    let rules = step.rules.iter().map(Shown::as_str).collect::<Vec<_>>().join(", ");
    let fields = step.fields.iter().map(label).collect::<Vec<_>>().join(", ");
    row()
        .w_full()
        .gap(8.0)
        .items_start()
        .child(text(format!("#{}", step.index)).font(k.ty.mono).color(k.c.text_muted).w(36.0))
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .child(quoted(&fields, k).font(k.ty.text_small).w_full())
                .child(quoted(&rules, k).font(k.ty.small).color(k.c.text_muted).w_full()),
        )
}

fn evidence(x: &Evidence, k: &Kit) -> El {
    let rules = x.rules.iter().map(Shown::as_str).collect::<Vec<_>>().join(", ");
    col()
        .w_full()
        .gap(4.0)
        .px(10.0)
        .py(8.0)
        .radius(k.radius.sm)
        .fill(k.c.layer_01)
        .child(text(label(&x.field)).font(k.ty.small_medium).color(k.c.text_muted))
        .child(quoted(x.value.as_str(), k).font(k.ty.mono).w_full())
        .child(if rules.is_empty() { el() } else { quoted(&rules, k).font(k.ty.small).color(k.c.text_faint).w_full() })
}

/// `tool_result` reads as "tool result".
fn label(field: &Shown) -> String {
    field.as_str().replace('_', " ")
}
