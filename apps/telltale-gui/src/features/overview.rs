//! Overview: is something wrong, and is Telltale looking?

use std::sync::Arc;

use rune::{El, TextStyle, Tx, col, el, row, text};
use rune_kit::{Button, ButtonVariant, Kit, LinkVariant, SegmentedControl};
use time::{Duration, OffsetDateTime};

use super::findings::{self, Severities, Target};
use super::{Feature, Group, Pages, agents, settings};
use crate::app::App;
use crate::events::{self, Finding, Health, Severity, Undelivered, Window};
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
const NO_SESSIONS: &str = "No agent sessions found";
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
    // It may have been mended outside this app.
    if app.events.refused().is_some() {
        events::check_config(app);
    }
}

fn actions(app: &App, k: &Kit, _: &mut Vec<El>) -> El {
    // The first run has its own button in the middle of the page.
    if is_first_run(app) && problems(app, k).is_empty() {
        return el();
    }
    scan_button(app, k, Button::new)
}

/// `button` is [`Button::new`] or [`ui::primary`].
pub(super) fn scan_button(app: &App, k: &Kit, button: fn(&'static str) -> Button) -> El {
    let label = if app.scanning {
        "Scanning\u{2026}"
    } else {
        "Scan now"
    };
    button(label)
        // Not `disabled`, which would hand the focus to another control.
        .aria_disabled(app.scanning)
        .on_press(|app: &mut App, tx: &mut Tx| app.scan(tx))
        .build(k)
        .key("scan-now")
}

fn is_first_run(app: &App) -> bool {
    let events = &app.events;
    events.ready && events.health.is_none() && events.findings().len() == 0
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

/// The few to list under the counts: the most severe first, and the newest of
/// those.
fn leading<'a>(findings: impl Iterator<Item = &'a Arc<Finding>>) -> Vec<&'a Arc<Finding>> {
    let mut leading: Vec<_> = findings.collect();
    leading.sort_by_key(|finding| std::cmp::Reverse(finding.severity));
    leading.truncate(RECENT);
    leading
}

/// How many findings there are of each severity, in the order of
/// [`Severity::ALL`].
type Tally = [usize; Severity::ALL.len()];

fn tally<'a>(findings: impl Iterator<Item = &'a Arc<Finding>>) -> Tally {
    let mut tally = Tally::default();
    for finding in findings {
        let mut severities = Severity::ALL.iter();
        let severity = severities.position(|severity| *severity == finding.severity);
        tally[severity.unwrap_or_default()] += 1;
    }
    tally
}

fn view(app: &App, k: &Kit, _: &mut Vec<El>) -> El {
    if !app.events.is_shown_whole() {
        return ui::reading_events(app, k);
    }
    let problems = problems(app, k);
    if is_first_run(app) {
        return first_run(app, k, problems);
    }
    let window = app.page::<Page>().window;
    let now = OffsetDateTime::now_utc();
    let findings = || counted(app.events.findings(), window, now);
    let mut content = col().gap(ui::SECTION).children(problems).child(headline(
        app,
        k,
        tally(findings()),
        window,
    ));
    let leading = leading(findings().filter(|finding| finding.severity >= Severity::Medium));
    if let Some(first) = leading.first() {
        let title = if first.is_urgent() {
            "Most serious"
        } else {
            "Latest"
        };
        let all = ui::link("All findings")
            .variant(LinkVariant::Muted)
            .on_press(move |app: &mut App, tx: &mut Tx| {
                findings::show(app, Target::Filter(Severities::Any, Some(window)), tx);
            })
            .build(k)
            .key("overview-all");
        let head = row().w_full().center_y().justify_between();
        let head = head.child(ui::heading(k, title)).child(all);
        let rows = leading
            .into_iter()
            .map(|finding| leading_row(app, k, finding));
        // The words of a row start and end where the others do.
        let rows = col().mx(-ui::INSET).children(rows);
        content = content.child(col().w_full().gap(ui::TIGHT).child(head).child(rows));
    }
    ui::page(k, "overview-page", content)
}

/// Before anything was ever scanned.
fn first_run(app: &App, k: &Kit, problems: Vec<El>) -> El {
    if !problems.is_empty() {
        return ui::page(
            k,
            "overview-page",
            col().gap(ui::SECTION).children(problems),
        );
    }
    let scan = scan_button(app, k, ui::primary);
    if app.scanning || app.monitor.is_on() {
        return ui::empty(
            k,
            "Checking your agents' sessions",
            "Risky activity shows up here.",
            app.scanning.then_some(scan),
        );
    }
    let (title, about) = match app.events.scanned {
        Some(_) => ("The scan finished", "It has no report here."),
        None => (
            "No scans yet",
            "Telltale reads your agents' sessions on this computer and reports risky activity. Only hooks can stop it.",
        ),
    };
    let about = match unchecked(app) {
        Some(unchecked) => &format!("{about} {unchecked}."),
        None => about,
    };
    ui::empty(k, title, about, Some(scan))
}

/// What keeps Telltale from checking, or this app from knowing it.
fn problems(app: &App, k: &Kit) -> Vec<El> {
    let mut problems = Vec::new();
    if app.events.blocked {
        problems.push(blocked(k));
    }
    if let Some(Some(refusal)) = app.events.config.current() {
        let reason = &refusal.reason;
        problems.push(ui::config_problem(k, "overview-files", reason, None));
        // Then it is why the others failed, too.
        if !refusal.only_hooks {
            return problems;
        }
    }
    let again = || Button::new("Try again").variant(ButtonVariant::Neutral);
    let stopped = match &app.monitor.state {
        MonitorState::Failed(reason) => Some(reason),
        _ => None,
    };
    if let Some(reason) = stopped {
        let title = "Live monitoring stopped, so new activity is not checked";
        let again = again().on_press(App::start_monitor);
        let again = again.build(k).key("overview-again");
        problems.push(ui::problem(k, title, &ui::plain(reason), [again]));
    }
    if let Some(reason) = app.scan_problem.as_ref().filter(|it| stopped != Some(it)) {
        let again = again().on_press(App::scan).build(k).key("scan-again");
        let problem = ui::problem(k, "The scan failed", &ui::plain(reason), [again]);
        problems.push(problem.key("scan-problem"));
    }
    if let Some(undelivered) = &app.events.undelivered {
        problems.push(not_sent(app, k, undelivered));
    }
    problems
}

/// A SIEM that gets nothing looks like one with nothing to report.
fn not_sent(app: &App, k: &Kit, undelivered: &Undelivered) -> El {
    let outputs = undelivered.outputs.join(", ");
    let title = format!("Events may not have reached {outputs}");
    let now = match (undelivered.is_saved, undelivered.is_repeated) {
        (_, true) => "The events wait on this computer to be sent again.",
        (true, false) => "The events are saved on this computer.",
        (false, false) => "The events are not saved on this computer.",
    };
    let reason = ui::plain(&undelivered.reason);
    let reason = format!("{}. {now}", reason.trim_end_matches('.'));
    let open = app.available(&settings::FEATURE).then(|| {
        Button::new("Open outputs")
            .variant(ButtonVariant::Neutral)
            .on_press(settings::show_outputs)
            .build(k)
            .key("overview-outputs")
    });
    ui::problem(k, &title, reason.trim_start_matches(". "), open).key("not-sent")
}

/// Says that whether the configuration loads is not known.
fn unchecked(app: &App) -> Option<&'static str> {
    let is_unknown = app.events.config.error.is_some();
    is_unknown.then_some("The configuration could not be checked")
}

/// Says that what this app shows of the findings can be old.
pub(super) fn blocked(k: &Kit) -> El {
    let title = "New findings cannot be read";
    ui::problem(k, title, events::BLOCKED, []).key("journal-problem")
}

/// The size of the one thing on the page to read first.
fn large(k: &Kit) -> TextStyle {
    TextStyle {
        size: k.text_size(20.0),
        line_height: k.text_size(28.0),
        ..k.ty.body_medium
    }
}

fn headline(app: &App, k: &Kit, tally: Tally, window: Window) -> El {
    let title = text(title(app.events.health.as_ref(), tally, window))
        .role("heading")
        .font(large(k))
        .color(k.c.text_base)
        .wrap();
    let words = col()
        .key("overview-headline")
        .grow(1.0)
        .min_w(240.0)
        .gap(ui::HAIR)
        .child(title)
        .children(others(k, tally, window))
        .children(nothing_to_check(app, k, tally))
        .child(quiet(k, freshness(app)).wrap())
        .children(incomplete(app, k));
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
    row()
        .w_full()
        .flex_wrap()
        .gap(ui::INSET)
        .child(words)
        .child(windows)
}

fn quiet(k: &Kit, words: impl Into<String>) -> El {
    text(words.into()).font(k.ty.ui).color(k.c.text_muted)
}

/// The answer in one line.
fn title(health: Option<&Health>, tally: Tally, window: Window) -> String {
    let [critical, high, ..] = tally;
    match (critical, high) {
        (0, 0) => match health {
            // What it missed may be urgent.
            Some(health) if health.has_errors() => "The last scan is incomplete".into(),
            _ if tally.iter().any(|count| *count > 0) => "Nothing urgent".into(),
            Some(health) if health.sessions() == 0 => NO_SESSIONS.into(),
            _ => format!("Nothing found in {}", window.label()),
        },
        (critical, 0) => ui::count(critical, "critical finding"),
        (0, high) => ui::count(high, "high finding"),
        (critical, high) => format!("{critical} critical and {high} high findings"),
    }
}

/// The counts the title leaves out: "Also 37 medium and 3 low".
fn others(k: &Kit, tally: Tally, window: Window) -> Option<El> {
    let counts = Severity::ALL.into_iter().zip(tally).skip(2);
    let counts: Vec<_> = counts.filter(|(_, count)| *count > 0).collect();
    let last = counts.len().checked_sub(1)?;
    let is_first = tally[..2] == [0, 0];
    let mut line = row().flex_wrap();
    for (index, (severity, count)) in counts.into_iter().enumerate() {
        let before = match index {
            0 if is_first => "",
            0 => "Also\u{a0}",
            _ if index == last => "\u{a0}and\u{a0}",
            _ => ",\u{a0}",
        };
        let words = format!("{count} {}", severity.label().to_lowercase());
        let link = ui::link(words)
            .variant(LinkVariant::Muted)
            .on_press(move |app: &mut App, tx: &mut Tx| {
                let only = Severities::Only(severity);
                findings::show(app, Target::Filter(only, Some(window)), tx);
            })
            .build(k)
            .key(format!("overview-{}", severity.label()));
        let before = (!before.is_empty()).then(|| quiet(k, before));
        line = line.children(before).child(link);
    }
    Some(line)
}

/// What to do about [`NO_SESSIONS`].
fn nothing_to_check(app: &App, k: &Kit, tally: Tally) -> Option<El> {
    let health = app.events.health.as_ref()?;
    if health.has_errors() || health.sessions() > 0 || tally != Tally::default() {
        return None;
    }
    let words = quiet(
        k,
        "Use an agent that Telltale can check, then scan again.\u{a0}",
    );
    let agents = app.available(&agents::FEATURE).then(|| {
        ui::link("See which agents")
            .variant(LinkVariant::Muted)
            .on_press(|app: &mut App, tx: &mut Tx| app.open(agents::FEATURE.id, tx))
            .build(k)
            .key("overview-agents")
    });
    Some(row().flex_wrap().child(words).children(agents))
}

/// Says that the last scan missed something, which the rest of the page cannot
/// show.
fn incomplete(app: &App, k: &Kit) -> Option<El> {
    let health = app.events.health.as_ref();
    let health = health.filter(|health| health.has_errors())?;
    let what = match health.errors {
        0 => "a problem".to_owned(),
        errors => ui::count(errors as usize, "error"),
    };
    let words = format!("The last scan had {what}, so some activity can be missing");
    Some(quiet(k, words).color(k.c.warning.fg).wrap())
}

/// How new the answer is.
fn freshness(app: &App) -> String {
    let mut words = scanned(app);
    if let Some(unchecked) = unchecked(app) {
        words.push_str(&format!(". {unchecked}"));
    }
    words
}

fn scanned(app: &App) -> String {
    let health = app.events.health.as_ref();
    let mut words = match (&app.monitor.state, health) {
        (MonitorState::Watching, _) => "Live monitoring is on".to_owned(),
        (MonitorState::Starting, _) => "Live monitoring is starting".to_owned(),
        (_, None) => match app.events.scanned {
            Some(at) => format!("Last scan {}", ui::ago_words(at)),
            None => "No scan recorded".into(),
        },
        (_, Some(health)) => {
            let sessions = ui::count(health.sessions(), "session");
            format!("Last scan {}, {sessions}", ui::ago_words(health.at))
        }
    };
    let Some(health) = health else { return words };
    if !app.monitor.is_on() && OffsetDateTime::now_utc() - health.at > STALE {
        words.push_str(". Newer activity is not checked");
    }
    words
}

fn leading_row(app: &App, k: &Kit, finding: &Arc<Finding>) -> El {
    let id = finding.id().to_owned();
    ui::opens(k, ui::finding(k, finding, app.events.rules(), false))
        .key(format!("leading-{id}"))
        .on_press(move |app: &mut App, tx: &mut Tx| {
            findings::show(app, Target::Finding(id.clone()), tx);
        })
}

#[cfg(test)]
mod tests;
