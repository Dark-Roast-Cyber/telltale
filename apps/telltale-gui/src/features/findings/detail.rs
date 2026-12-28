//! One finding: why it was raised and the evidence first, the rest behind
//! "Details".

use std::collections::HashSet;

use rune::{El, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, Collapsible, CopyButton, DescriptionList, Kit};
use telltale_schema::event::{Event3Evidence, Event3Family};

use super::super::rules;
use super::{Page, export, select, suppress};
use crate::app::App;
use crate::events::{Finding, Report, inert, inert_line};
use crate::harness::agent_name;
use crate::ui;

/// Longest evidence value shown; `telltale export` has the rest.
const MAX_VALUE: usize = 4_000;
/// Longest evidence value shown before "Details" is opened, so that one value
/// cannot fill the pane.
const MAX_EXCERPT: usize = 400;
const EARLIER_SHOWN: usize = 20;
/// Evidence shown before "Details" is opened.
const LEADING_EVIDENCE: usize = 2;
/// Evidence about Telltale's own record keeping, not about the activity.
const BOOKKEEPING: [&str; 3] = ["canonical_observation_id", "allowlist", "tool_kind"];

/// The open finding. `beside` is false when it replaces the list.
pub(super) fn pane(app: &App, k: &Kit, finding: &Finding, beside: bool) -> El {
    let close = ui::close_detail(k, beside, |app| select(app, None)).key("finding-close");
    let mut head = row().w_full().gap(8.0).center_y();
    let state = if finding.suppressed {
        text("Suppressed")
            .font(k.ty.small_medium)
            .color(k.c.text_muted)
    } else {
        ui::severity(k, finding.severity)
    };
    let when = text(ui::local_time(finding.at))
        .font(k.ty.small)
        .color(k.c.text_faint);
    head = if beside {
        head.child(state)
            .child(when)
            .child(rune::spacer())
            .child(close)
    } else {
        head.child(close).child(state).child(when)
    };
    let title = text(finding.title(app.events.rules()))
        .role("heading")
        .font(k.ty.body_medium)
        .color(k.c.text_base)
        .wrap_anywhere()
        .selectable(true);
    let mut content = col().w_full().max_w(ui::READABLE).gap(ui::GAP).child(
        col().w_full().gap(6.0).child(head).child(title).child(
            text(reason(finding))
                .font(k.ty.ui)
                .color(k.c.text_muted)
                .wrap_anywhere()
                .selectable(true),
        ),
    );
    content = content.child(actions(app, k, finding));
    let (leading, more) = evidence(finding, app);
    if !leading.is_empty() {
        content = content.child(shown_evidence(k, "evidence", &leading, MAX_EXCERPT));
    }
    content = content
        .child(facts(k, finding))
        .child(details(app, k, finding, &more));
    col()
        .key("finding")
        .role("region")
        .label("Finding")
        .grow(1.0)
        .min_w(0.0)
        .h_full()
        // A new finding starts at its top.
        .child(ui::pane(k, &format!("finding-{}", finding.id()), content))
}

/// Why, in a sentence.
fn reason(finding: &Finding) -> String {
    if finding.suppressed {
        return "An allowlist entry matched, so this does not count as a risk.".into();
    }
    if let Event3Family::ProcessChain(chain) = finding.record.family() {
        return inert(&chain.detection_reason, MAX_VALUE);
    }
    match finding.reasons().first() {
        Some(reason) => sentence(&inert_line(reason.rationale())),
        None => summary(finding).unwrap_or_else(|| "The rule carries no score.".into()),
    }
}

fn sentence(text: &str) -> String {
    if text.ends_with(['.', '!', '?']) {
        text.to_owned()
    } else {
        format!("{text}.")
    }
}

fn summary(finding: &Finding) -> Option<String> {
    let response = match finding.record.family() {
        Event3Family::Detection(detection) => detection.response.as_ref()?,
        Event3Family::ProcessChain(chain) => &chain.response,
        _ => return None,
    };
    Some(inert(&response.investigation_summary, MAX_VALUE))
}

/// The evidence without repeats: what the leading rule matched, and the rest.
fn evidence<'a>(
    finding: &'a Finding,
    app: &App,
) -> (Vec<&'a Event3Evidence>, Vec<&'a Event3Evidence>) {
    let lead = finding.lead_rule(app.events.rules());
    let mut known = HashSet::new();
    let mut unique: Vec<&Event3Evidence> = finding
        .record
        .common()
        .evidence
        .iter()
        .filter(|evidence| {
            !BOOKKEEPING.contains(&evidence.field.as_str())
                && known.insert((&evidence.field, &evidence.redacted_value))
        })
        .collect();
    unique.sort_by_key(|evidence| evidence.rule_id.as_deref() != lead);
    let mut more = unique.split_off(LEADING_EVIDENCE.min(unique.len()));
    // "Details" repeats in full what is only an excerpt above it.
    let is_cut = |evidence: &&&Event3Evidence| {
        let shown = |max_chars| inert(&evidence.redacted_value, max_chars);
        shown(MAX_EXCERPT) != shown(MAX_VALUE)
    };
    more.splice(0..0, unique.iter().filter(is_cut).copied());
    (unique, more)
}

fn shown_evidence(k: &Kit, key: &str, evidence: &[&Event3Evidence], max_chars: usize) -> El {
    let blocks = evidence.iter().enumerate().map(|(index, evidence)| {
        col()
            .w_full()
            .gap(4.0)
            .child(
                text(ui::words(&evidence.field))
                    .font(k.ty.small)
                    .color(k.c.text_faint),
            )
            .child(ui::code(
                k,
                &format!("{key}-{index}"),
                &inert(&evidence.redacted_value, max_chars),
            ))
    });
    col().w_full().gap(10.0).children(blocks)
}

fn facts(k: &Kit, finding: &Finding) -> El {
    let common = finding.record.common();
    let mut facts = DescriptionList::new()
        .key("finding-facts")
        .label_width(96.0)
        .selectable(true)
        .item_el("Agent", value(k, agent_name(&common.client)));
    if let Some(tool) = finding.tool() {
        facts = facts.item_el("Tool", named(k, tool));
    }
    if let Some(model) = &common.model {
        facts = facts.item_el("Model", named(k, model));
    }
    if !finding.suppressed {
        facts = facts.item("Risk score", common.risk_score.to_string());
    }
    facts
        .item_el(
            "Session",
            copyable(k, "copy-session", "session ID", &common.session_id),
        )
        .build(k)
}

/// A name from the session. For a hidden one the pointer shows its hash, which
/// is the same wherever that name occurs.
fn named(k: &Kit, name: &str) -> El {
    let shown = value(k, crate::inert::name(name));
    if crate::inert::hidden(name).is_some() {
        return shown.help(name.to_owned());
    }
    shown
}

/// A value from the session, which may be one long word.
fn value(k: &Kit, value: String) -> El {
    text(value)
        .font(k.ty.ui)
        .color(k.c.text_base)
        .min_w(0.0)
        .wrap_anywhere()
        .selectable(true)
}

/// A long id on one line, with a button that copies all of it.
fn copyable(k: &Kit, key: &str, what: &str, value: &str) -> El {
    row()
        .w_full()
        .min_w(0.0)
        .gap(4.0)
        .center_y()
        .child(
            text(inert_line(value))
                .font(k.ty.ui)
                .color(k.c.text_base)
                .truncate_middle(),
        )
        .child(
            CopyButton::new(value)
                .label(format!("Copy {what}"))
                .help(format!("Copy {what}"))
                .build(k)
                .key(key.to_owned()),
        )
}

fn actions(app: &App, k: &Kit, finding: &Finding) -> El {
    let timeline = Button::new("Session timeline")
        .variant(ButtonVariant::Neutral)
        .disabled(app.cli.is_none())
        .on_press(export::open_timeline)
        .build(k)
        .key("finding-timeline");
    let mut actions = row().w_full().flex_wrap().gap(8.0).child(timeline);
    if !finding.suppressed {
        // Telltale checks its allowlist for single detections only.
        let possible = matches!(finding.record.family(), Event3Family::Detection(_));
        let mut button = Button::new("Suppress\u{2026}")
            .variant(ButtonVariant::Neutral)
            .disabled(!possible || app.cli.is_none())
            .on_press(suppress::open);
        if !possible {
            button = button.help("Telltale cannot suppress this kind of finding");
        }
        actions = actions.child(button.build(k).key("finding-suppress"));
    }
    let rule = finding.lead_rule(app.events.rules()).map(str::to_owned);
    actions.children(rule.map(|rule| {
        Button::new("Open rule")
            .variant(ButtonVariant::Ghost)
            .on_press(move |app: &mut App, tx: &mut Tx| rules::show(app, &rule, tx))
            .build(k)
            .key("finding-rule")
    }))
}

fn details(app: &App, k: &Kit, finding: &Finding, more: &[&Event3Evidence]) -> El {
    let open = app.page::<Page>().details;
    let mut details = Collapsible::new("Details", open)
        .key("finding-details")
        .ghost()
        .arrow_always()
        .on_toggle(|app: &mut App| {
            let page = app.page_mut::<Page>();
            page.details = !page.details;
        });
    if open {
        details = details.child(detail_rows(app, k, finding, more));
    }
    details.build(k)
}

fn detail_rows(app: &App, k: &Kit, finding: &Finding, more: &[&Event3Evidence]) -> El {
    let rules = app.events.rules();
    let points = |id: &str| {
        finding
            .reasons()
            .into_iter()
            .find(|reason| reason.id() == id)
            .map(|reason| format!("+{}", reason.points()))
    };
    let matched = finding.rule_ids.iter().map(|id| {
        let mut line = row().w_full().px(14.0).py(8.0).gap(8.0).center_y().child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(inert_line(rules.title(id).unwrap_or(id)))
                        .font(k.ty.ui)
                        .color(k.c.text_base)
                        .wrap(),
                )
                .child(
                    text(inert_line(id))
                        .font(k.ty.small)
                        .color(k.c.text_faint)
                        .wrap_anywhere()
                        .selectable(true),
                ),
        );
        if let Some(points) = points(id) {
            line = line.child(text(points).font(k.ty.small_medium).color(k.c.text_muted));
        }
        line
    });
    let mut content = col()
        .w_full()
        .pt(8.0)
        .gap(ui::GAP)
        .child(ui::section(k, "Rules", matched));
    if !more.is_empty() {
        content = content.child(
            col()
                .w_full()
                .gap(8.0)
                .child(ui::heading(k, "More evidence"))
                .child(shown_evidence(k, "more-evidence", more, MAX_VALUE)),
        );
    }
    if !finding.earlier.is_empty() {
        let title = match finding.earlier.len() {
            count if count > EARLIER_SHOWN => format!("Earlier reports, last {EARLIER_SHOWN}"),
            _ => "Earlier reports".to_owned(),
        };
        let latest = finding.earlier.iter().rev().take(EARLIER_SHOWN);
        let reports = latest.map(|report| earlier(k, report));
        content = content.child(ui::section(k, &title, reports));
    }
    let mut list = DescriptionList::new()
        .key("finding-more")
        .label_width(96.0)
        .selectable(true);
    let (attack, atlas) = techniques(finding);
    let categories: Vec<_> = finding
        .categories
        .iter()
        .map(|name| ui::words(name))
        .collect();
    for (label, values) in [
        ("Categories", categories),
        ("ATT&CK", attack),
        ("ATLAS", atlas),
    ] {
        if !values.is_empty() {
            list = list.item_el(label, value(k, values.join(", ")));
        }
    }
    let list = list
        .item("Reported", ui::local_time(finding.observed))
        .item_el(
            "Finding ID",
            copyable(k, "copy-finding", "finding ID", finding.id()),
        );
    content.child(list.build(k))
}

/// What Telltale said when the session was shorter: "High · 2 rules".
fn earlier(k: &Kit, report: &Report) -> El {
    let standing = if report.suppressed {
        "Suppressed"
    } else {
        report.severity.label()
    };
    let rules = match report.rules {
        1 => "1 rule".to_owned(),
        count => format!("{count} rules"),
    };
    let line = |words: String| text(words).font(k.ty.small).color(k.c.text_muted);
    row()
        .w_full()
        .px(14.0)
        .py(8.0)
        .gap(8.0)
        .child(line(format!("{standing} \u{b7} {rules}")).grow(1.0))
        .child(line(ui::local_time(report.observed)))
}

/// MITRE ATT&CK and ATLAS technique ids.
fn techniques(finding: &Finding) -> (Vec<String>, Vec<String>) {
    let clean = |values: &[String]| {
        let id = |value: &String| inert_line(value.strip_prefix("atlas:").unwrap_or(value));
        values.iter().map(id).collect::<Vec<_>>()
    };
    match finding.record.family() {
        Event3Family::Detection(detection) => (Vec::new(), clean(&detection.atlas_tags)),
        Event3Family::ProcessChain(chain) => (clean(&chain.mitre_attack_techniques), Vec::new()),
        _ => (Vec::new(), Vec::new()),
    }
}
