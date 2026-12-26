//! The list of findings.

use std::borrow::Cow;

use rune::{Align, El, col, row, text};
use rune_kit::{Cell, Kit, Table, TableColumn};
use telltale_reader::{Event, Shown};

use crate::{State, style};

fn at(s: &State, i: usize) -> Option<&Event> {
    s.store.event(*s.results.get(i)?)
}

pub fn view(s: &State, k: &Kit) -> El {
    let pane = col().key("findings-pane").grow(1.0).min_w(0.0).h_full().fill(k.c.bg_base);
    if s.results.is_empty() {
        return pane.child(empty(s, k));
    }
    let kit = k.clone();
    let table = Table::new(
        |s: &State| &s.table,
        |s: &mut State| &mut s.table,
        |s: &State| s.results.len(),
        |s: &State, i| Cow::Borrowed(at(s, i).map_or("", |e| e.id.as_str())),
    )
    .name("Findings")
    .column(TableColumn::new("severity", "Severity").width(96.0).min(84.0).sortable())
    .column(TableColumn::new("time", "Time (UTC)").width(160.0).min(84.0).sortable())
    .column(TableColumn::new("finding", "Finding").flex(3.0).min(160.0).sortable())
    .column(TableColumn::new("session", "Session").flex(1.6).min(90.0).sortable())
    .column(TableColumn::new("score", "Score").width(70.0).min(56.0).align(Align::End).sortable())
    .cell(move |s: &State, i, column| {
        let Some(e) = at(s, i) else { return Cell::text("") };
        match column {
            "severity" => Cell::el(style::severity(e.severity, &kit)).label(style::severity_name(e.severity)),
            "time" => Cell::text(format!("{} {}", e.when.date(), e.when.clock())).muted(),
            "finding" => Cell::text(e.headline()),
            "session" => Cell::text(format!("{} · {}", e.session.client, e.session.id)).muted(),
            _ => Cell::text(e.score.to_string()).mono(),
        }
    })
    .on_sort(|s: &mut State, _, _, _| s.search())
    .on_select(|s: &mut State, id, _| s.select(Shown::line(id)))
    .build(s, k)
    .grow(1.0)
    .min_h(0.0);
    pane.child(table)
}

fn empty(s: &State, k: &Kit) -> El {
    let (title, detail) = if !s.query.text.trim().is_empty() {
        ("No finding matches", "Press Escape to clear the search.")
    } else if s.is_waiting() {
        ("No log yet", "It appears here once telltale scan or telltale watch has written one.")
    } else {
        ("No findings", "Telltale has reported nothing in this log.")
    };
    col()
        .grow(1.0)
        .w_full()
        .center()
        .gap(4.0)
        .child(text(title).font(k.ty.body_medium).color(k.c.text_base))
        .child(row().child(text(detail).font(k.ty.text_small).color(k.c.text_muted)))
}
