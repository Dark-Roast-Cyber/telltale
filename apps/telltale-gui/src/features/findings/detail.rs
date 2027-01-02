//! One finding: why it was raised, then the evidence, the rest behind
//! "Details".

use rune::{El, Tx, col, row, text};
use rune_kit::{Button, ButtonVariant, Collapsible, Kit};
use telltale_schema::event::{Event3Evidence, Event3Family};

use super::super::{agents, rules};
use super::{Page, close, export, suppress};
use crate::app::App;
use crate::events::{Finding, Report, inert, inert_line};
use crate::harness::agent_name;
use crate::inert::hidden;
use crate::ui;

/// Longest evidence value shown; `telltale export` has the rest.
const MAX_VALUE: usize = 4_000;
/// Longest evidence value shown before "Details" is opened, so that one value
/// cannot fill the pane.
const MAX_EXCERPT: usize = 400;
const EARLIER_SHOWN: usize = 20;
/// Evidence shown before "Details" is opened.
const LEADING_EVIDENCE: usize = 2;

/// The open finding. `beside` is false when it replaces the list.
pub(super) fn pane(app: &App, k: &Kit, finding: &Finding, beside: bool) -> El {
    let close = ui::close_detail(k, beside, close).key("finding-close");
    let state = if finding.suppressed {
        text("Suppressed")
            .font(k.ty.small_medium)
            .color(k.c.text_muted)
    } else {
        ui::severity(k, finding.severity)
    };
    let agent = agent_name(&finding.record.common().client);
    let about = row()
        .gap(ui::INSET)
        .center_y()
        .child(state)
        .child(ui::small(k, agent).truncate())
        .child(ui::small(k, ui::local_time(finding.at)));
    let title = finding.title(app.events.rules());
    let reason = Some(reason(finding)).filter(|reason| !says_the_same(&title, reason));
    let mut content = col()
        .w_full()
        .max_w(ui::READABLE)
        .gap(ui::GAP)
        .child(ui::detail_head(k, title, about, close, beside))
        .children(reason.map(|reason| ui::value(k, reason).key("finding-reason")));
    let (leading, more) = evidence(finding, app);
    if !leading.is_empty() {
        content = content.child(shown_evidence(k, "evidence", &leading, MAX_EXCERPT));
    }
    content = content
        .child(actions(app, k, finding))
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

/// Whether two texts have the same words but for articles: a rule's rationale is
/// often its title as a sentence.
fn says_the_same(one: &str, other: &str) -> bool {
    let words = |text: &str| {
        let text = text.to_lowercase();
        let words = text.split(|c: char| !c.is_alphanumeric());
        let words = words.filter(|word| !matches!(*word, "" | "a" | "an" | "the"));
        words.map(str::to_owned).collect::<Vec<_>>()
    };
    words(one) == words(other)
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

/// The first pieces of evidence, and the rest.
fn evidence<'a>(
    finding: &'a Finding,
    app: &App,
) -> (Vec<&'a Event3Evidence>, Vec<&'a Event3Evidence>) {
    let mut leading = finding.evidence(app.events.rules());
    let mut more = leading.split_off(LEADING_EVIDENCE.min(leading.len()));
    // "Details" repeats in full what is only an excerpt above it.
    let is_cut = |evidence: &&&Event3Evidence| {
        let shown = |max_chars| inert(&evidence.redacted_value, max_chars);
        shown(MAX_EXCERPT) != shown(MAX_VALUE)
    };
    more.splice(0..0, leading.iter().filter(is_cut).copied());
    (leading, more)
}

/// Values of one kind that follow each other share their label.
fn shown_evidence(k: &Kit, key: &str, evidence: &[&Event3Evidence], max_chars: usize) -> El {
    let mut numbers = 0..;
    let kinds = evidence.chunk_by(|one, next| one.field == next.field);
    let kinds = kinds.map(|alike| {
        let values = alike.iter().zip(&mut numbers).map(|(evidence, number)| {
            let value = inert(&evidence.redacted_value, max_chars);
            ui::code(k, &format!("{key}-{number}"), &value)
        });
        let values = col().w_full().gap(ui::NEAR).children(values);
        // Not in the order they ran, which the finding does not say.
        let label = match (alike[0].field.as_str(), alike.len()) {
            ("command", 2..) => "Commands that matched".to_owned(),
            (field, _) => ui::words(field),
        };
        col()
            .w_full()
            .gap(ui::TIGHT)
            .child(ui::small(k, label))
            .child(values)
    });
    let kinds: Vec<El> = kinds.collect();
    col().w_full().gap(ui::INSET).children(kinds)
}

fn facts(k: &Kit, finding: &Finding) -> El {
    let common = finding.record.common();
    let mut facts = ui::facts("finding-facts");
    if let Some(tool) = finding.tool().filter(|tool| hidden(tool).is_none()) {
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
            ui::copyable(k, k.ty.ui, "copy-session", "session ID", &common.session_id),
        )
        .build(k)
}

/// A name from the session. For a hidden one the pointer shows its hash, which
/// is the same wherever that name occurs.
fn named(k: &Kit, name: &str) -> El {
    let shown = ui::value(k, crate::inert::name(name));
    if hidden(name).is_some() {
        return shown.help(name.to_owned());
    }
    shown
}

/// What Telltale recorded about the session, as it wrote it down.
fn timeline(app: &App, k: &Kit) -> El {
    Button::new("Session timeline")
        .variant(ButtonVariant::Neutral)
        .disabled(app.cli.is_none())
        .on_press(export::open_timeline)
        .build(k)
        .key("finding-timeline")
}

fn actions(app: &App, k: &Kit, finding: &Finding) -> El {
    let common = finding.record.common();
    let (client, id) = (common.client.clone(), common.session_id.clone());
    let session = if agents::can_read(app, &client, &id) {
        Button::new("Read session")
            .variant(ButtonVariant::Neutral)
            .disabled(app.cli.is_none())
            .on_press(move |app: &mut App, tx: &mut Tx| {
                agents::read_session(app, &client, &id, super::FEATURE.id, tx);
            })
            .build(k)
            .key("finding-read")
    } else {
        timeline(app, k)
    };
    let rule = finding.lead_rule(app.events.rules()).map(str::to_owned);
    let rule = rule.map(|rule| {
        Button::new("Open rule")
            .variant(ButtonVariant::Neutral)
            .on_press(move |app: &mut App, tx: &mut Tx| rules::show(app, &rule, tx))
            .build(k)
            .key("finding-rule")
    });
    let looking = row().gap(ui::NEAR).child(session).children(rule);
    let mut actions = row()
        .w_full()
        .flex_wrap()
        .gap(ui::NEAR)
        .justify_between()
        .child(looking);
    // Telltale checks its allowlist for single detections only.
    let possible = matches!(finding.record.family(), Event3Family::Detection(_));
    if !finding.suppressed && possible {
        let suppress = Button::new("Suppress\u{2026}")
            .variant(ButtonVariant::GhostMuted)
            .disabled(app.cli.is_none())
            .on_press(suppress::open)
            .build(k)
            .key("finding-suppress")
            // Its word ends where the evidence does.
            .mr(-ui::INSET);
        actions = actions.child(suppress);
    }
    actions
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
        let mut line = ui::item(k, ui::TWO_LINES).child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(ui::HAIR)
                .child(
                    text(inert_line(rules.title(id).unwrap_or(id)))
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base)
                        .wrap(),
                )
                .child(
                    ui::small(k, inert_line(id))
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
        .pt(ui::NEAR)
        .gap(ui::GAP)
        .child(ui::section(k, "Rules", matched));
    if !more.is_empty() {
        content = content.child(
            col()
                .w_full()
                .gap(ui::NEAR)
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
    let mut list = ui::facts("finding-more");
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
            list = list.item_el(label, ui::value(k, values.join(", ")));
        }
    }
    if let Some(tool) = finding.tool().filter(|tool| hidden(tool).is_some()) {
        list = list.item_el("Tool", named(k, tool));
    }
    let list = list
        .item("Reported", ui::local_time(finding.observed))
        .item_el(
            "Finding ID",
            ui::copyable(k, k.ty.ui, "copy-finding", "finding ID", finding.id()),
        );
    content = content.child(list.build(k));
    let common = finding.record.common();
    if agents::can_read(app, &common.client, &common.session_id) {
        content = content.child(row().child(timeline(app, k)));
    }
    content
}

/// What Telltale said when the session was shorter: "High · 2 rules".
fn earlier(k: &Kit, report: &Report) -> El {
    let standing = if report.suppressed {
        "Suppressed"
    } else {
        report.severity.label()
    };
    let rules = ui::count(report.rules, "rule");
    let line = |words: String| ui::small(k, words).color(k.c.text_muted);
    ui::item(k, ui::COMPACT)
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

#[cfg(test)]
mod tests {
    #[test]
    fn a_reason_that_only_repeats_the_title_is_told() {
        let title = "Command can delete a home directory, filesystem root or disk";
        let same = "A command can delete a home directory, a filesystem root or a disk.";
        assert!(super::says_the_same(title, same));
        let more = "A command can delete a home directory, a filesystem root or a disk at once.";
        assert!(!super::says_the_same(title, more));
    }
}
