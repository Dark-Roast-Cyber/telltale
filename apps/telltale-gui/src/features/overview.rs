//! Overview: is something wrong, and is Telltale looking?

use std::sync::Arc;

use rune::{El, TextStyle, Tx, col, el, icon, row, text};
use rune_kit::{Button, ButtonVariant, Kit, SegmentedControl, glyphs};
use time::{Duration, OffsetDateTime};

use super::findings::{self, Severities, Target};
use super::{Feature, Group, Pages};
use crate::app::App;
use crate::events::{self, Finding, Health, Severity, Window};
use crate::harness::agent_name;
use crate::monitor::MonitorState;
use crate::ui::{self, icons};

pub static FEATURE: Feature = Feature {
    id: "overview",
    title: "Overview",
    icon: &icons::OVERVIEW,
    group: Group::Monitor,
    requires: &[],
    init,
    open,
    view,
    actions: Some(actions),
    badge: None,
};

const RECENT: usize = 5;
const CHART_HEIGHT: f32 = 88.0;
/// Without live monitoring, a scan older than this leaves a gap.
const STALE: Duration = Duration::days(1);

pub struct Page {
    window: Window,
}

fn init(pages: &mut Pages) {
    pages.insert(Page {
        window: Window::Week,
    });
}

fn open(app: &mut App, _: &mut Tx) {
    events::load_rules(app);
}

fn actions(app: &App, k: &Kit, _: &mut Vec<El>) -> El {
    // The first run has its own button in the middle of the page.
    if is_first_run(app) {
        return el();
    }
    scan_button(app, k, ButtonVariant::Neutral)
}

fn scan_button(app: &App, k: &Kit, variant: ButtonVariant) -> El {
    let label = if app.scanning {
        "Scanning\u{2026}"
    } else {
        "Scan now"
    };
    Button::new(label)
        .variant(variant)
        .disabled(app.scanning)
        .on_press(|app: &mut App, tx: &mut Tx| app.scan(tx))
        .build(k)
        .key("scan-now")
}

fn is_first_run(app: &App) -> bool {
    app.events.ready && app.events.health.is_none() && app.events.findings().len() == 0
}

/// One bar of the chart.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Bar {
    urgent: usize,
    other: usize,
}

/// The findings that count in a window, newest first: not the suppressed ones.
fn counted<'a>(
    findings: impl Iterator<Item = &'a Arc<Finding>>,
    window: Window,
    now: OffsetDateTime,
) -> impl Iterator<Item = &'a Arc<Finding>> {
    findings
        .take_while(move |finding| now - finding.at < window.duration())
        .filter(|finding| !finding.suppressed)
}

/// The few to list under the counts: urgent ones first, then the newest.
fn leading<'a>(findings: impl Iterator<Item = &'a Arc<Finding>>) -> Vec<&'a Arc<Finding>> {
    let (mut leading, others): (Vec<_>, Vec<_>) = findings.partition(|finding| finding.is_urgent());
    leading.extend(others);
    leading.truncate(RECENT);
    leading
}

/// The findings of a window, counted.
#[derive(Debug, PartialEq, Eq)]
struct Tally {
    /// In the order of [`Severity::ALL`].
    severities: [usize; Severity::ALL.len()],
    /// Oldest first.
    bars: Vec<Bar>,
}

impl Tally {
    fn of<'a>(
        findings: impl Iterator<Item = &'a Arc<Finding>>,
        window: Window,
        now: OffsetDateTime,
    ) -> Self {
        let bars = match window {
            Window::Day => 24,
            Window::Week => 7,
            Window::Month => 30,
        };
        let mut tally = Self {
            severities: Default::default(),
            bars: vec![Bar::default(); bars],
        };
        let length = window.duration().whole_seconds() / bars as i64;
        for finding in counted(findings, window, now) {
            // A clock that ran ahead still counts as now.
            let age = (now - finding.at).whole_seconds().max(0);
            let severity = Severity::ALL
                .iter()
                .position(|severity| *severity == finding.severity);
            tally.severities[severity.unwrap_or_default()] += 1;
            let bar = &mut tally.bars[bars - 1 - (age / length) as usize];
            if finding.is_urgent() {
                bar.urgent += 1;
            } else {
                bar.other += 1;
            }
        }
        tally
    }

    fn urgent(&self) -> usize {
        self.bars.iter().map(|bar| bar.urgent).sum()
    }
}

fn view(app: &App, k: &Kit, _: &mut Vec<El>) -> El {
    if !app.events.is_shown_whole() {
        return ui::reading_events(app, k);
    }
    if is_first_run(app) {
        return ui::empty(
            k,
            "No scans yet",
            "Telltale reads your agents' sessions on this computer and reports risky activity.",
            Some(scan_button(app, k, ButtonVariant::Contrast)),
        );
    }
    let window = app.page::<Page>().window;
    let now = OffsetDateTime::now_utc();
    let tally = Tally::of(app.events.findings(), window, now);
    let mut content = col()
        .gap(ui::GAP + 8.0)
        .child(headline(app, k, &tally))
        .child(
            col()
                .w_full()
                .gap(8.0)
                .child(counts(k, &tally, window))
                .child(chart(k, &tally, window)),
        );
    let recent = leading(counted(app.events.findings(), window, now));
    if !recent.is_empty() {
        let rows = recent
            .into_iter()
            .map(|finding| recent_row(app, k, finding));
        content = content.child(ui::section(k, "Recent findings", rows));
    }
    if let Some(health) = &app.events.health {
        content = content.child(coverage(k, health));
    }
    ui::page(k, "overview-page", content)
}

/// The size of the one thing on the page to read first.
fn large(k: &Kit) -> TextStyle {
    TextStyle {
        size: k.text_size(20.0),
        line_height: k.text_size(28.0),
        ..k.ty.body_medium
    }
}

fn headline(app: &App, k: &Kit, tally: &Tally) -> El {
    let window = app.page::<Page>().window;
    let urgent = tally.urgent();
    let health = app.events.health.as_ref();
    let (glyph, color, title) = if urgent > 0 {
        let worst = if tally.severities[0] > 0 {
            Severity::Critical
        } else {
            Severity::High
        };
        let verb = if urgent == 1 { "needs" } else { "need" };
        (
            &glyphs::WARNING,
            ui::severity_color(k, worst),
            format!("{} {verb} attention", ui::count(urgent, "finding")),
        )
    } else if health.is_some_and(|health| !health.ok || health.errors > 0) {
        (
            &glyphs::WARNING,
            ui::severity_color(k, Severity::Medium),
            "The last scan had errors".to_owned(),
        )
    } else {
        (
            &glyphs::CIRCLE_CHECK,
            k.c.icon_muted,
            "Nothing urgent".to_owned(),
        )
    };
    let coverage = if app.monitor.is_on() {
        "Live monitoring is on".to_owned()
    } else if matches!(app.monitor.state, MonitorState::Failed(_)) {
        "Live monitoring stopped with an error".to_owned()
    } else {
        match health {
            Some(health) if OffsetDateTime::now_utc() - health.at > STALE => {
                format!(
                    "Last scan {}, so newer activity is missing",
                    ui::ago_words(health.at)
                )
            }
            Some(health) => format!("Last scan {}", ui::ago_words(health.at)),
            None => "No scan recorded".to_owned(),
        }
    };
    let labels = Window::ALL.map(Window::label);
    let current = Window::ALL.iter().position(|other| *other == window);
    let windows = SegmentedControl::new(&labels, current)
        .key("overview-window")
        .label("Time")
        .fit()
        .on_pick(|app: &mut App, index, _| {
            app.page_mut::<Page>().window = Window::ALL[index];
        })
        .build(k);
    let mut state = row()
        .key("overview-headline")
        .grow(1.0)
        .min_w(240.0)
        .gap(12.0)
        .center_y()
        .child(icon(glyph, k.text_size(24.0)).color(color))
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .child(
                    text(title)
                        .role("heading")
                        .font(large(k))
                        .color(k.c.text_base)
                        .wrap(),
                )
                .child(text(coverage).font(k.ty.ui).color(k.c.text_muted).wrap()),
        );
    if urgent > 0 {
        state = state
            .role("button")
            .focusable(true)
            .radius(k.radius.md)
            .on_press(move |app: &mut App, tx: &mut Tx| {
                findings::show(app, Target::Filter(Severities::Urgent, Some(window)), tx);
            });
    }
    row()
        .w_full()
        .flex_wrap()
        .gap(12.0)
        .center_y()
        .child(state)
        .child(windows)
}

/// The number of findings by severity; each opens its findings.
fn counts(k: &Kit, tally: &Tally, window: Window) -> El {
    let tiles = Severity::ALL
        .into_iter()
        .zip(tally.severities)
        .map(|(severity, count)| {
            let ink = if count > 0 {
                k.c.text_base
            } else {
                k.c.text_faint
            };
            col()
                .key(format!("overview-{}", severity.label()))
                .role("button")
                .label(format!(
                    "{}: {}",
                    severity.label(),
                    ui::count(count, "finding")
                ))
                .focusable(true)
                .grow(1.0)
                .min_w(0.0)
                .px(12.0)
                .py(10.0)
                .gap(2.0)
                .radius(k.radius.lg)
                .fill(k.c.layer_01)
                .border(1.0, k.c.border_weak)
                .hover(k.c.hover)
                .on_press(move |app: &mut App, tx: &mut Tx| {
                    let only = Severities::Only(severity);
                    findings::show(app, Target::Filter(only, Some(window)), tx);
                })
                .child(text(count.to_string()).font(large(k)).color(ink))
                .child(ui::severity(k, severity))
        });
    // Without room for all five in a line: three, and two below.
    let mut tiles: Vec<El> = tiles.collect();
    let rest = tiles.split_off(3);
    let line = |tiles: Vec<El>| {
        let count = tiles.len() as f32;
        row()
            .min_w(count * k.text_size(84.0) + (count - 1.0) * 8.0)
            .grow(count)
            .gap(8.0)
            .children(tiles)
    };
    row()
        .w_full()
        .flex_wrap()
        .gap(8.0)
        .child(line(tiles))
        .child(line(rest))
}

/// Findings over time, high and critical ones at the foot of each bar.
fn chart(k: &Kit, tally: &Tally, window: Window) -> El {
    let most = tally
        .bars
        .iter()
        .map(|bar| bar.urgent + bar.other)
        .max()
        .unwrap_or_default()
        .max(1);
    let height = |count: usize| match count {
        0 => 0.0,
        _ => (CHART_HEIGHT * count as f32 / most as f32).max(3.0),
    };
    let unit = if window == Window::Day { "h" } else { "d" };
    let bars = tally
        .bars
        .iter()
        .rev()
        .zip(0..)
        .map(|(bar, age): (_, usize)| {
            let total = bar.urgent + bar.other;
            let when = if age == 0 {
                format!("Last 1{unit}")
            } else {
                format!("{age}{unit} ago")
            };
            let mut about = format!("{when}: {}", ui::count(total, "finding"));
            if bar.urgent > 0 {
                about.push_str(&format!(", {} high or critical", bar.urgent));
            }
            // The full height takes the pointer, so an empty bar explains itself.
            col()
                .grow(1.0)
                .min_w(0.0)
                .h_full()
                .justify_end()
                .help(about)
                .child(
                    col()
                        .w_full()
                        .radius(2.0)
                        .child(el().w_full().h(height(bar.other)).fill(k.c.layer_04))
                        .child(
                            el().w_full()
                                .h(height(bar.urgent))
                                .fill(ui::severity_color(k, Severity::High)),
                        ),
                )
        });
    let mut bars: Vec<El> = bars.collect();
    bars.reverse();
    let edge = |value: &str| {
        text(value.to_owned())
            .font(k.ty.small)
            .color(k.c.text_faint)
    };
    let total: usize = tally.severities.iter().sum();
    col()
        .key("overview-chart")
        .role("img")
        .label(format!(
            "{} in {}, {} high or critical",
            ui::count(total, "finding"),
            window.label(),
            tally.urgent()
        ))
        .w_full()
        .padding(12.0)
        .gap(6.0)
        .radius(k.radius.lg)
        .fill(k.c.layer_01)
        .border(1.0, k.c.border_weak)
        .child(row().w_full().h(CHART_HEIGHT).gap(3.0).children(bars))
        .child(el().w_full().h(1.0).fill(k.c.border_muted))
        .child(
            row()
                .w_full()
                .justify_between()
                .child(edge(&format!("{} ago", window.label())))
                .child(edge("Now")),
        )
}

fn recent_row(app: &App, k: &Kit, finding: &Arc<Finding>) -> El {
    let id = finding.id().to_owned();
    ui::finding(k, finding, app.events.rules())
        .key(format!("recent-{id}"))
        .role("button")
        .focusable(true)
        .px(14.0)
        .hover(k.c.hover)
        .on_press(move |app: &mut App, tx: &mut Tx| {
            findings::show(app, Target::Finding(id.clone()), tx);
        })
}

fn coverage(k: &Kit, health: &Health) -> El {
    let value = |value: String| text(value).font(k.ty.ui).color(k.c.text_muted);
    let sources = health
        .sources
        .iter()
        .filter(|(_, count)| **count > 0)
        .map(|(client, count)| format!("{} {count}", agent_name(client)));
    let sources: Vec<_> = sources.collect();
    let total: u32 = health.sources.values().sum();
    let mut errors = value(health.errors.to_string());
    if health.errors > 0 {
        errors = errors.color(k.c.danger.fg);
    }
    let rows = [
        ui::setting(k, "Finished", "", value(ui::local_time(health.at))),
        ui::setting(k, "Sessions", &sources.join(", "), value(total.to_string())),
        ui::setting(k, "Rules", "", value(health.rules.to_string())),
        ui::setting(k, "Errors", "", errors),
    ];
    ui::section(k, "Last scan", rows)
}

#[cfg(test)]
mod tests;
