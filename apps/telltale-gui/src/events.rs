//! Findings and scanner health from the event journal, through the public
//! read-only feed. Reading runs on its own thread; the app holds a bounded
//! window of what it saw.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::RecvTimeoutError;
use std::time::Duration;

use serde::Deserialize;
use telltale_core::local_event_feed::{
    FeedLimits, FeedNoticeCode, LocalEventFeed, LocalEventFeedConfig, StartupMode,
};
use telltale_schema::event::{Event3Evidence, Event3Family, Event3Record, Event3Severity};
use telltale_schema::scoring::{RiskContribution, RiskContributionType};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::app::App;
use crate::cli::{Cancel, Output};
use crate::config::Refusal;
use crate::jobs::{Load, UiSender};

pub use crate::inert::{inert, inert_line};

/// Most findings kept in memory; older ones stay in the journal.
pub const MAX_FINDINGS: usize = 5_000;
/// Shown while [`Events::blocked`].
pub const BLOCKED: &str = "Telltale's findings are in a file that this app cannot read.";
const HISTORY_EVENTS: usize = 20_000;
const HISTORY_BYTES: usize = 32 * 1024 * 1024;
const BATCH_EVENTS: usize = 500;
const POLL: Duration = Duration::from_secs(1);
/// Longest that `telltale` may take to list its rules.
const RULES_ANSWER: Duration = Duration::from_secs(20);
/// Newest findings of its session that a report is compared with.
const RECENT_REPORTS: usize = 64;
/// Replaced reports a finding remembers. An open finding is followed by their
/// ids, so this is more than one stays open for.
const MAX_EARLIER: usize = 1_000;

/// Severity in rising order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const ALL: [Self; 5] = [
        Self::Critical,
        Self::High,
        Self::Medium,
        Self::Low,
        Self::Info,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }
}

impl From<Event3Severity> for Severity {
    fn from(value: Event3Severity) -> Self {
        match value {
            Event3Severity::Informational => Self::Info,
            Event3Severity::Low => Self::Low,
            Event3Severity::Medium | Event3Severity::Warning => Self::Medium,
            Event3Severity::High => Self::High,
            Event3Severity::Critical => Self::Critical,
        }
    }
}

/// A stretch of recent time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Window {
    Day,
    Week,
    Month,
}

impl Window {
    pub const ALL: [Self; 3] = [Self::Day, Self::Week, Self::Month];

    pub fn label(self) -> &'static str {
        match self {
            Self::Day => "24 hours",
            Self::Week => "7 days",
            Self::Month => "30 days",
        }
    }

    pub fn duration(self) -> time::Duration {
        time::Duration::days(match self {
            Self::Day => 1,
            Self::Week => 7,
            Self::Month => 30,
        })
    }

    pub fn start(self) -> OffsetDateTime {
        OffsetDateTime::now_utc() - self.duration()
    }
}

/// One detection, process chain or correlation.
#[derive(Debug)]
pub struct Finding {
    /// When the agent acted.
    pub at: OffsetDateTime,
    /// When a scan reported it.
    pub observed: OffsetDateTime,
    /// An allowlist entry matched; Telltale then drops the score.
    pub suppressed: bool,
    pub severity: Severity,
    pub rule_ids: Vec<String>,
    pub categories: Vec<String>,
    pub record: Event3Record,
    /// The reports this one took the place of, oldest first.
    pub earlier: Vec<Report>,
}

/// The evidence field that names a session step.
const STEP: &str = "canonical_observation_id";

/// Evidence about Telltale's own record keeping, not about the activity.
const BOOKKEEPING: [&str; 3] = [STEP, "allowlist", "tool_kind"];

/// A piece of evidence, for the rule and the session step it belongs to.
#[derive(PartialEq, Eq)]
struct Cited<'a> {
    rule: Option<&'a str>,
    field: &'a str,
    value: &'a str,
    step: Option<&'a str>,
}

/// An earlier report of a finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub id: String,
    pub observed: OffsetDateTime,
    pub suppressed: bool,
    pub severity: Severity,
    pub rules: usize,
}

impl Finding {
    pub fn id(&self) -> &str {
        &self.record.common().event_id
    }

    /// High or critical, and not suppressed.
    pub fn is_urgent(&self) -> bool {
        !self.suppressed && self.severity >= Severity::High
    }

    pub fn tool(&self) -> Option<&str> {
        match self.record.family() {
            Event3Family::Detection(detection) => detection.tool_name.as_deref(),
            Event3Family::ProcessChain(chain) => chain.tool_name.as_deref(),
            _ => None,
        }
    }

    /// What raised the score, the most telling first: a chain says more than
    /// the steps in it.
    pub fn reasons(&self) -> Vec<&RiskContribution> {
        let mut reasons: Vec<_> = self.record.common().risk_contributions.iter().collect();
        reasons.sort_by_key(|reason| {
            let chain = reason.contribution_type() == RiskContributionType::ChainModifier;
            std::cmp::Reverse((chain, reason.points()))
        });
        reasons
    }

    /// The rule that says most about the finding.
    pub fn lead_rule(&self, rules: &Rules) -> Option<&str> {
        let scored = self.reasons().into_iter().map(RiskContribution::id);
        scored
            .into_iter()
            .find(|id| self.rule_ids.iter().any(|rule| rule == id))
            .or_else(|| {
                // A suppressed finding has no scores left.
                let weight = |id: &&String| {
                    let rule = rules.0.get(*id);
                    rule.map(|rule| (rule.kind == "modifier", rule.session_score))
                };
                self.rule_ids
                    .iter()
                    .rev()
                    .max_by_key(weight)
                    .map(String::as_str)
            })
    }

    /// One readable line: the leading rule's title, else its id.
    pub fn title(&self, rules: &Rules) -> String {
        match self.lead_rule(rules) {
            Some(id) => inert_line(rules.title(id).unwrap_or(id)),
            None => "Finding".into(),
        }
    }

    /// The evidence without repeats, the most telling first: what the leading
    /// rule matched, and commands before their raw form.
    pub fn evidence(&self, rules: &Rules) -> Vec<&Event3Evidence> {
        let lead = self.lead_rule(rules);
        let mut known = HashSet::new();
        let evidence = self.record.common().evidence.iter();
        let mut evidence: Vec<_> = evidence
            .filter(|at| !BOOKKEEPING.contains(&at.field.as_str()))
            .filter(|at| known.insert((&at.field, &at.redacted_value)))
            .collect();
        evidence.sort_by_key(|at| (at.rule_id.as_deref() != lead, at.field != "command"));
        evidence
    }

    /// Whether `id` is this finding's, or that of a report it replaced.
    pub fn is(&self, id: &str) -> bool {
        self.id() == id || self.earlier.iter().any(|report| report.id == id)
    }

    fn report(&self) -> Report {
        Report {
            id: self.id().to_owned(),
            observed: self.observed,
            suppressed: self.suppressed,
            severity: self.severity,
            rules: self.rule_ids.len(),
        }
    }

    /// A hash of the session it is about.
    fn session(&self) -> u64 {
        let common = self.record.common();
        hash(&(&common.client, &common.session_id))
    }

    /// Whether this later report says all that `older` did, so that only this
    /// one is worth a row. While a session goes on, Telltale reports its
    /// detection again with everything matched so far.
    ///
    /// In doubt both stay: a report that cites no session step, that left out
    /// any evidence of the older one or that is less severe replaces nothing.
    /// Of two reports with one time, the one read last is later: the journal
    /// only grows at its end.
    fn replaces(&self, older: &Self) -> bool {
        let (common, other) = (self.record.common(), older.record.common());
        let cited = older.cited();
        if older.observed > self.observed
            || common.client != other.client
            || common.session_id != other.session_id
            || cited.iter().all(|evidence| evidence.step.is_none())
        {
            return false;
        }
        // The same activity is judged again only after someone changed the
        // allowlist, a score or a threshold, so the latest verdict stands.
        if self.is_same_activity(older) {
            return true;
        }
        let detections = [self, older]
            .iter()
            .all(|one| matches!(one.record.family(), Event3Family::Detection(_)));
        // An entry can suppress a whole session, and before 0.9.0 one rule did.
        // What a session did since must not hide a finding that nobody allowed.
        if !detections || (self.suppressed && !older.suppressed) || self.severity < older.severity {
            return false;
        }
        let own = self.cited();
        older.rule_ids.iter().all(|id| self.rule_ids.contains(id))
            && cited.iter().all(|evidence| own.contains(evidence))
    }

    /// What the finding cites. Telltale writes each piece of evidence and
    /// after it the session step it is from, whose hash never changes.
    fn cited(&self) -> Vec<Cited<'_>> {
        let mut cited: Vec<Cited<'_>> = Vec::new();
        let mut waiting = false;
        for evidence in &self.record.common().evidence {
            let value = evidence.hash.as_deref();
            let value = value.unwrap_or(&evidence.redacted_value);
            let rule = evidence.rule_id.as_deref();
            match (evidence.field.as_str(), cited.last_mut()) {
                ("allowlist" | "evidence_omitted", _) => {}
                (STEP, Some(last)) if waiting && last.rule == rule => {
                    last.step = Some(value);
                    waiting = false;
                }
                (STEP, _) => cited.push(Cited {
                    rule,
                    field: STEP,
                    value,
                    step: Some(value),
                }),
                (field, _) => {
                    cited.push(Cited {
                        rule,
                        field,
                        value,
                        step: None,
                    });
                    waiting = true;
                }
            }
        }
        cited
    }

    /// Whether both are about exactly the same activity: the same rules and
    /// evidence, item by item. A suppressed report adds one item to it.
    fn is_same_activity(&self, other: &Self) -> bool {
        let evidence = |finding: &'_ Self| -> Vec<_> {
            let evidence = finding.record.common().evidence.iter();
            evidence
                .filter(|evidence| evidence.field != "allowlist")
                .cloned()
                .collect()
        };
        self.rule_ids == other.rule_ids && evidence(self) == evidence(other)
    }
}

fn hash(value: &impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

/// Rule titles, from `telltale rules catalog`.
#[derive(Debug, Default)]
pub struct Rules(BTreeMap<String, Rule>);

#[derive(Debug, Deserialize)]
struct Rule {
    id: String,
    title: String,
    /// "modifier" for a chain of other rules.
    #[serde(default)]
    kind: String,
    #[serde(default)]
    session_score: i64,
}

impl Rules {
    fn read(output: Output) -> Result<Self, String> {
        #[derive(Deserialize)]
        struct Listed {
            entries: Vec<Rule>,
        }
        let listed: Listed = output.json()?;
        let by_id = listed
            .entries
            .into_iter()
            .map(|rule| (rule.id.clone(), rule));
        Ok(Self(by_id.collect()))
    }

    pub fn title(&self, id: &str) -> Option<&str> {
        self.0.get(id).map(|rule| rule.title.as_str())
    }
}

/// Loads the rule titles again. Without them findings show rule ids, so with a
/// configuration that does not load, the titles are those of Telltale's own rules.
pub fn load_rules(app: &mut App) {
    load_rules_within(app, RULES_ANSWER);
}

/// Both attempts have `limit`: until they end, no other load starts.
fn load_rules_within(app: &mut App, limit: Duration) {
    if app.events.rules.is_loading() {
        return;
    }
    let ticket = app.events.rules.begin();
    let done = move |app: &mut App, rules| {
        app.events.rules.finish(ticket, rules);
        app.events.revision += 1;
    };
    app.run_within(Some(limit), ["rules", "catalog"], move |app, output, _| {
        let error = match output.and_then(Rules::read) {
            Ok(rules) => return done(app, Ok(rules)),
            Err(error) => error,
        };
        let own = ["rules", "catalog", "--no-local-config"];
        app.run_within(Some(limit), own, move |app, output, _| {
            done(app, output.and_then(Rules::read).map_err(|_| error));
        });
    });
}

/// Asks Telltale about the whole configuration, which takes it a second or
/// two: when the app starts, and after what can break or mend it. The last save
/// that is under way asks when it ends.
pub fn check_config(app: &mut App) {
    if app.is_saving() {
        return;
    }
    let Some(cli) = app.cli.clone() else { return };
    let environment = app.environment.clone();
    let cancel = Cancel::default();
    std::mem::replace(&mut app.events.checking, cancel.clone()).cancel();
    let ticket = app.events.config.begin();
    app.spawn(
        move || crate::config::check(&cli, &environment, &cancel),
        move |app, result, _| app.events.config.finish(ticket, result),
    );
}

/// The scanner's last report about itself.
#[derive(Clone, Debug)]
pub struct Health {
    pub at: OffsetDateTime,
    pub ok: bool,
    pub errors: u64,
    /// Sessions read, by client.
    pub sources: BTreeMap<String, u32>,
}

impl Health {
    pub fn has_errors(&self) -> bool {
        !self.ok || self.errors > 0
    }

    pub fn sessions(&self) -> usize {
        self.sources.values().sum::<u32>() as usize
    }
}

/// Outputs that did not confirm the last events they were sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Undelivered {
    pub outputs: Vec<String>,
    /// Why, in Telltale's words.
    pub reason: String,
    /// This computer has the events.
    pub is_saved: bool,
    /// Telltale sends them again.
    pub is_repeated: bool,
}

#[derive(Default)]
pub struct Events {
    findings: VecDeque<Arc<Finding>>,
    /// Of every finding and of the reports they replaced.
    ids: HashSet<String>,
    /// The findings of each session, in the order they were read.
    sessions: HashMap<u64, Vec<Arc<Finding>>>,
    pub rules: Load<Rules>,
    pub health: Option<Health>,
    /// Why Telltale refuses the configuration, as of the last
    /// [`check_config`]; the error is why it could not be asked.
    pub config: Load<Option<Refusal>>,
    /// Ends the check that runs.
    pub checking: Cancel,
    /// When a scan ended of which there is no report.
    pub scanned: Option<OffsetDateTime>,
    /// Known only of scans that this app runs.
    pub undelivered: Option<Undelivered>,
    /// History has been read; what follows is live.
    pub ready: bool,
    /// There is a journal, but this app cannot read it.
    pub blocked: bool,
    /// Changes with every update; a key for derived views.
    pub revision: u64,
}

pub struct Batch {
    pub records: Vec<Event3Record>,
    pub caught_up: bool,
    pub blocked: bool,
}

impl Events {
    /// Newest first.
    pub fn findings(&self) -> impl ExactSizeIterator<Item = &Arc<Finding>> {
        self.findings.iter()
    }

    /// History has been read, and the first answer about rule titles is in, so
    /// ids do not turn into titles before the user's eyes.
    pub fn is_shown_whole(&self) -> bool {
        let titles = &self.rules;
        self.ready && !(titles.is_loading() && titles.value.is_none() && titles.error.is_none())
    }

    pub fn rules(&self) -> &Rules {
        static NONE: Rules = Rules(BTreeMap::new());
        self.rules.value.as_ref().unwrap_or(&NONE)
    }

    /// The finding with that id, or the one that replaced it.
    pub fn finding(&self, id: &str) -> Option<&Arc<Finding>> {
        self.findings.iter().find(|finding| finding.is(id))
    }

    /// Why Telltale refuses the configuration, if it is known to.
    pub fn refused(&self) -> Option<&str> {
        Some(&self.config.current()?.as_ref()?.reason)
    }

    /// Takes the summary of a scan that ended just now. Telltale reports its
    /// health only when something changed since the scan before.
    pub fn scanned(&mut self, summary: &str) {
        let now = OffsetDateTime::now_utc();
        let summary = serde_json::from_str(summary).unwrap_or(serde_json::Value::Null);
        self.sent(&summary);
        let Some(health) = &mut self.health else {
            self.scanned = Some(now);
            return;
        };
        health.at = now;
        let coverage = summary.pointer("/source_processing/selected_source_coverage");
        if coverage.is_some_and(|coverage| coverage == "complete") {
            (health.ok, health.errors) = (true, 0);
        }
    }

    /// Takes what the summary of a scan says about the outputs.
    pub fn sent(&mut self, summary: &serde_json::Value) {
        let failures = summary["sink_failures"].as_array();
        let failures = failures.map(Vec::as_slice).unwrap_or_default();
        let text = |value: &serde_json::Value| value.as_str().map(inert_line);
        let outputs: Vec<_> = failures.iter().filter_map(|it| text(&it["name"])).collect();
        if outputs.is_empty() {
            // Without events there was nothing to send, which proves nothing.
            if summary["emitted_count"].as_u64() > Some(0) {
                self.undelivered = None;
            }
            return;
        }
        let is = |what: &str| summary["delivery"][what] == true;
        // Only of an output without a queue does it count what did not arrive.
        let is_queued = failures.iter().all(|it| it["event_count"].is_null());
        self.undelivered = Some(Undelivered {
            outputs,
            reason: text(&failures[0]["error"]).unwrap_or_default(),
            is_saved: is("durable_first_write"),
            is_repeated: is_queued && is("built_in_persistent_replay"),
        });
    }

    /// Adds a batch and returns the findings that are news since history was
    /// read: not those that are only reported again.
    pub fn apply(&mut self, batch: Batch) -> Vec<Arc<Finding>> {
        let mut fresh = Vec::new();
        for record in batch.records {
            let Some(at) = parse_time(&record.common().timestamp) else {
                continue;
            };
            match record.family() {
                Event3Family::Health(health) => {
                    let mut sources = BTreeMap::new();
                    for (source, count) in &health.source_counts {
                        let client = source.split('.').next().unwrap_or(source);
                        *sources.entry(client.to_owned()).or_default() += count;
                    }
                    // Other checks say nothing about the last scan.
                    if health.check_name == "source_discovery" {
                        self.health = Some(Health {
                            at,
                            ok: health.status == "ok",
                            errors: health.scanner_error_count,
                            sources,
                        });
                    }
                }
                Event3Family::Detection(detection) => {
                    let (rules, categories) =
                        (detection.rule_ids.clone(), detection.categories.clone());
                    fresh.extend(self.insert(at, rules, categories, record));
                }
                Event3Family::ProcessChain(chain) => {
                    let (rules, categories) = (chain.rule_ids.clone(), chain.categories.clone());
                    fresh.extend(self.insert(at, rules, categories, record));
                }
                Event3Family::Correlation(correlation) => {
                    let (rules, categories) =
                        (correlation.rule_ids.clone(), correlation.categories.clone());
                    fresh.extend(self.insert(at, rules, categories, record));
                }
                Event3Family::Activity(_)
                | Event3Family::SessionRiskSummary(_)
                | Event3Family::ScannerError(_)
                | Event3Family::OperationalAlert(_) => {}
            }
        }
        if !self.ready {
            fresh.clear();
        }
        self.ready |= batch.caught_up;
        self.blocked = batch.blocked;
        self.revision += 1;
        fresh
    }

    fn insert(
        &mut self,
        at: OffsetDateTime,
        rule_ids: Vec<String>,
        categories: Vec<String>,
        record: Event3Record,
    ) -> Option<Arc<Finding>> {
        let common = record.common();
        if self.ids.contains(&common.event_id) {
            return None;
        }
        let mut finding = Finding {
            at,
            observed: parse_time(&common.observed_at).unwrap_or(at),
            suppressed: common.tags.iter().any(|tag| tag == "suppressed"),
            severity: common.severity.into(),
            rule_ids,
            categories,
            record,
            earlier: Vec::new(),
        };
        let siblings = self.sessions.entry(finding.session()).or_default();
        let recent = || siblings.iter().rev().take(RECENT_REPORTS);
        let is_older = |other: &Arc<Finding>| other.observed > finding.observed;
        if recent().any(|other| is_older(other) && other.replaces(&finding)) {
            return None;
        }
        let replaced: Vec<_> = recent()
            .filter(|other| finding.replaces(other))
            .map(Arc::clone)
            .collect();
        // A report that adds no rule and is no worse is not news.
        let known = !replaced.is_empty()
            && replaced
                .iter()
                .all(|older| older.is_urgent() && older.severity >= finding.severity)
            && finding
                .rule_ids
                .iter()
                .all(|rule| replaced.iter().any(|older| older.rule_ids.contains(rule)));
        if !replaced.is_empty() {
            let stays =
                |other: &Arc<Finding>| !replaced.iter().any(|gone| Arc::ptr_eq(gone, other));
            siblings.retain(stays);
            self.findings.retain(stays);
        }
        for older in &replaced {
            finding.earlier.extend(older.earlier.iter().cloned());
            finding.earlier.push(older.report());
        }
        finding.earlier.sort_by_key(|report| report.observed);
        let extra = finding.earlier.len().saturating_sub(MAX_EARLIER);
        for report in finding.earlier.drain(..extra) {
            self.ids.remove(&report.id);
        }
        let finding = Arc::new(finding);
        siblings.push(Arc::clone(&finding));
        self.ids.insert(finding.id().to_owned());
        // Mostly in order: search from the newest end.
        let index = self
            .findings
            .iter()
            .position(|other| other.at <= at)
            .unwrap_or(self.findings.len());
        self.findings.insert(index, Arc::clone(&finding));
        if self.findings.len() > MAX_FINDINGS
            && let Some(oldest) = self.findings.pop_back()
        {
            self.forget(&oldest);
        }
        (!known).then_some(finding)
    }

    fn forget(&mut self, finding: &Arc<Finding>) {
        self.ids.remove(finding.id());
        for report in &finding.earlier {
            self.ids.remove(&report.id);
        }
        let session = finding.session();
        if let Some(siblings) = self.sessions.get_mut(&session) {
            siblings.retain(|other| !Arc::ptr_eq(other, finding));
            if siblings.is_empty() {
                self.sessions.remove(&session);
            }
        }
    }
}

fn parse_time(value: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(value, &Rfc3339).ok()
}

/// Follows the journal until `cancel`, or until the app is gone.
pub fn follow(path: PathBuf, ui: UiSender, cancel: Cancel) {
    std::thread::spawn(move || {
        let limits = FeedLimits {
            max_events_per_poll: BATCH_EVENTS,
            max_bytes_per_poll: 4 * 1024 * 1024,
            max_dedup_entries: HISTORY_EVENTS,
            ..FeedLimits::default()
        };
        let startup = StartupMode::Recent {
            max_events: HISTORY_EVENTS,
            max_bytes: HISTORY_BYTES,
        };
        let config = LocalEventFeedConfig::new(path.clone(), startup).with_limits(limits);
        let Ok(mut feed) = LocalEventFeed::new(config) else {
            return;
        };
        let mut last = (false, false);
        while !cancel.is_cancelled() {
            let Ok(polled) = feed.poll() else { return };
            let refused = polled.notices.iter().any(|notice| {
                use FeedNoticeCode::{JournalUnavailable, UnsafeFile};
                matches!(notice.code, JournalUnavailable | UnsafeFile)
            });
            // Nothing there yet is fine; the first scan makes it.
            let there = || !matches!(path.symlink_metadata(), Err(error) if error.kind() == ErrorKind::NotFound);
            let blocked = refused && there();
            // A line that is still being written, or a journal that cannot be
            // read, leaves nothing to do until the file changes.
            let idle = polled.records.is_empty() && polled.bytes_read == 0;
            let caught_up = polled.caught_up || (idle && !blocked);
            let now = (caught_up, blocked);
            if !polled.records.is_empty() || now != last {
                last = now;
                let batch = Batch {
                    records: polled.records,
                    caught_up,
                    blocked,
                };
                // One batch at a time: a journal that grows faster than the
                // window draws must not pile up in memory.
                let (taken, wait) = std::sync::mpsc::channel();
                let sent = ui.send(move |app, tx| {
                    app.receive(batch, tx);
                    let _ = taken.send(());
                });
                while sent && !cancel.is_cancelled() {
                    match wait.recv_timeout(POLL) {
                        Err(RecvTimeoutError::Timeout) => {}
                        Err(RecvTimeoutError::Disconnected) => return,
                        Ok(()) => break,
                    }
                }
                if !sent {
                    return;
                }
            }
            if caught_up || idle {
                std::thread::sleep(POLL);
            }
        }
    });
}

/// Synthetic journal records.
#[cfg(test)]
pub mod testing {
    use serde_json::{Value, json};

    use super::*;

    /// The event id of the record made as `name`.
    pub fn id(name: &str) -> String {
        format!(
            "telltale-00000000-0000-4000-8000-{:012x}",
            hash(&name) >> 16
        )
    }

    /// A detection by `execution.shell`, `age` ago. `change` edits the JSON.
    pub fn detection(
        name: &str,
        severity: &str,
        age: time::Duration,
        change: impl FnOnce(&mut Value),
    ) -> Event3Record {
        let at = (OffsetDateTime::now_utc() - age)
            .replace_nanosecond(0)
            .unwrap()
            .format(&Rfc3339)
            .unwrap();
        let mut event = json!({
            "timestamp": at, "event_time": at, "observed_at": at, "ingested_at": at,
            "time_source": "source", "time_confidence": "high",
            "schema_version": "3.0", "event_id": id(name), "telltale_version": "0.8.6",
            "event_type": "detection", "severity": severity, "risk_score": 15,
            "risk_contributions": [{"id": "execution.shell", "type": "deterministic_rule",
                "points": 15, "rationale": "Shell activity was recorded"}],
            "client": "codex", "session_id": "session-a", "source_path_hash": "0".repeat(64),
            "tool_name": "shell", "rule_ids": ["execution.shell"], "categories": ["execution"],
            "detection_classes": ["threat_hunting"], "signal_types": ["atomic"],
            "analytic_intents": ["hunt"], "tags": ["execution"],
            "response": {"recommended_action": "monitor", "response_playbook": "telltale-playbook-execution",
                "investigation_summary": "Review the session.", "escalation": "routine_review"},
            "evidence": [
                {"field": "command", "redacted_value": "ls -la", "hash": "a".repeat(64),
                 "rule_id": "execution.shell"},
                {"field": "canonical_observation_id", "redacted_value": "obs", "rule_id": "execution.shell",
                 "hash": format!("{:064x}", hash(&name))}
            ],
        });
        change(&mut event);
        Event3Record::from_json_str(&event.to_string()).expect("a valid synthetic event")
    }

    /// Makes a detection what an allowlist entry leaves of it.
    pub fn suppress(event: &mut Value) {
        event["severity"] = json!("informational");
        event["risk_score"] = json!(0);
        event["risk_contributions"] = json!([]);
        event["tags"] = json!(["execution", "suppressed"]);
        event.as_object_mut().unwrap().remove("response");
        let evidence = event["evidence"].as_array_mut().unwrap();
        evidence.push(json!({"field": "allowlist", "redacted_value": "entry"}));
    }

    /// The detections of a log that a real telltale wrote. One session holds
    /// terminal escapes and hidden characters.
    pub fn growing_sessions() -> Vec<Event3Record> {
        include_str!("../tests/growing-sessions.jsonl")
            .lines()
            .map(|line| Event3Record::from_json_str(line).unwrap())
            .collect()
    }

    pub fn batch(records: Vec<Event3Record>) -> Batch {
        Batch {
            records,
            caught_up: true,
            blocked: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::testing::{batch, detection, id};
    use super::*;

    const HOUR: time::Duration = time::Duration::hours(1);

    #[test]
    fn a_later_verdict_replaces_the_earlier_one() {
        let suppressed = |event: &mut serde_json::Value| {
            testing::suppress(event);
            event["event_id"] = json!(id("again"));
        };
        let first = || detection("one", "high", HOUR, |_| {});
        let later = || detection("one", "high", HOUR, suppressed);
        let mut events = Events::default();
        events.apply(batch(vec![first(), detection("two", "high", HOUR, |_| {})]));
        assert_eq!(events.findings().filter(|one| one.is_urgent()).count(), 2);
        events.apply(batch(vec![later()]));
        assert_eq!(events.findings().len(), 2);
        assert!(events.finding(&id("again")).unwrap().suppressed);
        assert!(events.finding(&id("two")).unwrap().is_urgent());
    }

    #[test]
    fn the_same_rule_on_other_activity_stays() {
        let mut events = Events::default();
        let bare = |event: &mut serde_json::Value| event["evidence"] = json!([]);
        events.apply(batch(vec![
            detection("one", "low", HOUR, |_| {}),
            detection("two", "low", HOUR, |_| {}),
            // Without an observation there is nothing to tell them apart by.
            detection("three", "low", HOUR, bare),
            detection("four", "low", HOUR, bare),
        ]));
        assert_eq!(events.findings().len(), 4);
    }

    /// Telltale reports its health only when something changed.
    #[test]
    fn an_output_that_failed_is_known_until_it_takes_events() {
        let mut events = Events::default();
        let failed = r#"{"emitted_count": 2, "sink_failures": [{"name": "splunk", "error": "no\u202e"}],
            "delivery": {"durable_first_write": true, "built_in_persistent_replay": true}}"#;
        events.scanned(failed);
        let undelivered = events.undelivered.clone().unwrap();
        assert_eq!(undelivered.outputs, ["splunk"]);
        assert_eq!(undelivered.reason, "no\\u{202e}");
        assert!(undelivered.is_saved && undelivered.is_repeated);
        // Beside an output with a queue, one without.
        events.scanned(&failed.replace("splunk\"", "splunk\", \"event_count\": 2"));
        assert!(!events.undelivered.as_ref().unwrap().is_repeated);
        // Nothing was sent, or it is not known what was.
        for nothing in [r#"{"emitted_count": 0, "sink_failures": []}"#, "{}", ""] {
            events.scanned(nothing);
            assert!(events.undelivered.is_some(), "{nothing}");
        }
        events.scanned(r#"{"emitted_count": 1, "sink_failures": []}"#);
        assert_eq!(events.undelivered, None);
    }

    #[test]
    fn a_scan_without_a_report_of_its_own_still_counts() {
        let old = OffsetDateTime::now_utc() - HOUR * 9;
        let health = Health {
            at: old,
            ok: true,
            errors: 2,
            sources: BTreeMap::new(),
        };
        let mut events = Events {
            health: Some(health),
            ..Events::default()
        };
        let ended = |coverage: &str| {
            json!({"source_processing": {"selected_source_coverage": coverage}}).to_string()
        };
        events.scanned(&ended("partial"));
        let health = events.health.as_ref().unwrap();
        assert!(health.at > old && health.errors == 2);
        events.scanned(&ended("complete"));
        assert!(!events.health.unwrap().has_errors());
    }

    #[cfg(unix)]
    #[test]
    fn a_configuration_that_does_not_load_leaves_telltales_own_titles() {
        use crate::app::testing::{app, runtime, settle_all};
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let program = root.path().join("telltale");
        let script = r#"#!/bin/sh
if [ "$3" = --no-local-config ]; then
  echo '{"entries": [{"id": "a.read", "title": "Reads a"}]}'
else
  echo 'error: invalid rule' >&2; exit 1
fi"#;
        std::fs::write(&program, script).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut runtime = runtime(app(root.path(), program.to_str()));
        runtime.update(|app, _| load_rules(app));
        settle_all(&mut runtime);
        assert_eq!(
            runtime.state.events.rules().title("a.read"),
            Some("Reads a")
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_telltale_that_hangs_does_not_end_loading_rules_for_good() {
        use crate::app::testing::{app, runtime, script, settle};
        let root = tempfile::tempdir().unwrap();
        let program = root.path().join("telltale");
        script(&program, "#!/bin/sh\nexec sleep 60\n");
        let mut runtime = runtime(app(root.path(), program.to_str()));
        for _ in 0..2 {
            runtime.update(|app, _| load_rules_within(app, Duration::from_millis(200)));
            assert!(runtime.state.events.rules.is_loading());
            settle(&mut runtime, |app| !app.events.rules.is_loading());
            assert!(runtime.state.events.rules.error.is_some());
        }
    }

    #[test]
    fn a_chain_names_the_finding_before_a_heavier_step() {
        let record = detection("one", "critical", HOUR, |event| {
            event["rule_ids"] = json!(["chain.upload", "execution.shell"]);
            event["risk_score"] = json!(20);
            event["risk_contributions"]
                .as_array_mut()
                .unwrap()
                .push(json!({
                "id": "chain.upload", "type": "chain_modifier", "points": 5,
                "rationale": "A download ran"}));
        });
        let mut events = Events::default();
        events.apply(batch(vec![record]));
        let finding = events.finding(&id("one")).unwrap();
        assert_eq!(finding.title(&Rules::default()), "chain.upload");
        let catalog = Output {
            stdout: json!({"schema": "x", "entries": [
                {"id": "chain.upload", "title": "Download, then run", "kind": "modifier",
                 "session_score": 5},
                {"id": "execution.shell", "title": "Shell", "kind": "rule", "session_score": 15}]})
            .to_string(),
            code: Some(0),
            ..Output::default()
        };
        let rules = Rules::read(catalog).unwrap();
        assert_eq!(finding.title(&rules), "Download, then run");
        // Suppressed, it keeps its name though the scores are gone.
        let record = detection("two", "high", HOUR, |event| {
            event["rule_ids"] = json!(["chain.upload", "execution.shell"]);
            testing::suppress(event);
        });
        events.apply(batch(vec![record]));
        let suppressed = events.finding(&id("two")).unwrap();
        assert_eq!(suppressed.title(&rules), "Download, then run");
    }

    const SHELL: (&str, &str) = ("execution.shell", "step 1");
    const DOWNLOAD: (&str, &str) = ("network.download", "step 2");
    const UPLOAD: (&str, &str) = ("exfil.outbound_upload", "step 3");

    /// A detection in `session-a`, by the rules and steps in `cited`.
    fn report(name: &str, minutes_ago: i64, cited: &[(&str, &str)]) -> Event3Record {
        report_as(name, minutes_ago, cited, |_| {})
    }

    fn report_as(
        name: &str,
        minutes_ago: i64,
        cited: &[(&str, &str)],
        change: impl FnOnce(&mut serde_json::Value),
    ) -> Event3Record {
        let age = time::Duration::minutes(minutes_ago);
        detection(name, "high", age, |event| {
            let rules: std::collections::BTreeSet<_> = cited.iter().map(|(rule, _)| rule).collect();
            event["risk_contributions"][0]["id"] = json!(rules.first().unwrap());
            event["rule_ids"] = json!(rules);
            event["evidence"] = cited
                .iter()
                .map(|(rule, step)| {
                    json!({"field": "canonical_observation_id", "redacted_value": "obs",
                           "rule_id": rule, "hash": format!("{:064x}", hash(step))})
                })
                .collect();
            change(event);
        })
    }

    fn ids(events: &Events) -> Vec<&str> {
        events.findings().map(|finding| finding.id()).collect()
    }

    #[test]
    fn a_session_reported_again_as_it_grows_is_one_finding() {
        let mut events = Events::default();
        events.apply(batch(vec![
            report("first", 30, &[SHELL]),
            report("second", 20, &[SHELL, DOWNLOAD]),
            report("third", 10, &[SHELL, DOWNLOAD, UPLOAD]),
        ]));
        assert_eq!(ids(&events), [id("third")]);
        // The first id still leads to it, so an open finding stays open.
        let finding = events.finding(&id("first")).unwrap();
        assert_eq!(finding.id(), id("third"));
        let earlier = finding
            .earlier
            .iter()
            .map(|one| (one.id.clone(), one.rules));
        assert_eq!(
            earlier.collect::<Vec<_>>(),
            [(id("first"), 1), (id("second"), 2)]
        );
        // A replaced report that is read again does not come back.
        events.apply(batch(vec![report("first", 30, &[SHELL])]));
        assert_eq!(ids(&events), [id("third")]);
    }

    #[test]
    fn one_report_can_replace_several() {
        let mut events = Events::default();
        events.apply(batch(vec![
            report("one", 30, &[SHELL]),
            report("two", 20, &[DOWNLOAD]),
            report("both", 10, &[SHELL, DOWNLOAD]),
        ]));
        assert_eq!(ids(&events), [id("both")]);
        assert_eq!(events.findings().next().unwrap().earlier.len(), 2);
    }

    #[test]
    fn a_report_replaces_nothing_that_it_does_not_repeat() {
        let mut events = Events::default();
        events.apply(batch(vec![
            report("another step", 60, &[("execution.shell", "step 9")]),
            report("another rule", 50, &[UPLOAD]),
            report_as("no step", 40, &[SHELL], |event| {
                event["evidence"] = json!([])
            }),
            report_as("another session", 30, &[SHELL], |event| {
                event["session_id"] = json!("session-b");
            }),
            report_as("another agent", 20, &[SHELL], |event| {
                event["client"] = json!("claude");
            }),
            report("latest", 10, &[SHELL, DOWNLOAD]),
        ]));
        assert_eq!(events.findings().len(), 6);
    }

    #[test]
    fn a_grown_report_that_is_suppressed_does_not_hide_an_urgent_one() {
        let mut events = Events::default();
        events.apply(batch(vec![
            report("urgent", 30, &[UPLOAD]),
            report_as("allowed", 20, &[SHELL, UPLOAD], testing::suppress),
        ]));
        assert_eq!(ids(&events), [id("allowed"), id("urgent")]);
        assert!(events.finding(&id("urgent")).unwrap().is_urgent());
    }

    #[test]
    fn a_report_that_left_out_evidence_replaces_nothing() {
        // Both steps and both rules are still there, but not this pair.
        let pair = ("network.download", "step 1");
        let mut events = Events::default();
        events.apply(batch(vec![
            report("all", 30, &[SHELL, pair, DOWNLOAD]),
            report("less", 20, &[SHELL, DOWNLOAD, UPLOAD]),
        ]));
        assert_eq!(ids(&events), [id("less"), id("all")]);
    }

    /// With the evidence and steps in pairs, as Telltale writes them.
    #[test]
    fn evidence_belongs_to_its_rule_and_step() {
        let paired = |name: &str, minutes_ago, pairs: [(&str, &str); 2]| {
            report_as(name, minutes_ago, &[SHELL, DOWNLOAD], |event| {
                let item = |rule: &str, field, value: &str| {
                    json!({"field": field, "redacted_value": value, "rule_id": rule,
                           "hash": format!("{:064x}", hash(&value))})
                };
                let evidence = pairs.iter().flat_map(|(rule, step)| {
                    let step = item(rule, STEP, step);
                    [item(rule, "command", "curl a.example"), step]
                });
                event["evidence"] = evidence.collect();
            })
        };
        let mut events = Events::default();
        // The same values in the same order, but the other rule's.
        events.apply(batch(vec![
            paired("one", 30, [SHELL, DOWNLOAD]),
            paired("other", 20, [(DOWNLOAD.0, SHELL.1), (SHELL.0, DOWNLOAD.1)]),
        ]));
        assert_eq!(ids(&events), [id("other"), id("one")]);
        events.apply(batch(vec![paired("again", 10, [SHELL, DOWNLOAD])]));
        assert_eq!(ids(&events), [id("again"), id("other")]);
    }

    #[test]
    fn a_new_score_for_the_same_activity_is_the_one_that_counts() {
        let mut events = Events::default();
        events.apply(batch(vec![
            report("high", 30, &[SHELL]),
            report_as("medium", 20, &[SHELL], |event| {
                event["severity"] = json!("medium");
            }),
        ]));
        assert_eq!(ids(&events), [id("medium")]);
    }

    #[test]
    fn a_less_severe_report_does_not_replace_an_urgent_one() {
        let mut events = Events::default();
        events.apply(batch(vec![
            report("high", 30, &[SHELL]),
            report_as("medium", 20, &[SHELL, DOWNLOAD], |event| {
                event["severity"] = json!("medium");
            }),
        ]));
        assert_eq!(ids(&events), [id("medium"), id("high")]);
    }

    #[test]
    fn an_older_report_that_arrives_late_replaces_nothing() {
        let mut events = Events::default();
        events.apply(batch(vec![
            report_as("newer", 10, &[SHELL], testing::suppress),
            report("older", 20, &[SHELL, DOWNLOAD]),
        ]));
        assert_eq!(ids(&events), [id("newer"), id("older")]);
    }

    #[test]
    fn a_report_is_news_when_part_of_it_was_suppressed_before() {
        let other = ("execution.shell", "step 4");
        let mut events = Events::default();
        events.apply(batch(vec![
            report("urgent", 30, &[SHELL]),
            report_as("allowed", 20, &[other], testing::suppress),
        ]));
        let both = report("both", 10, &[SHELL, other]);
        assert_eq!(events.apply(batch(vec![both])).len(), 1);
        assert_eq!(ids(&events), [id("both")]);
    }

    #[test]
    fn only_a_report_that_says_more_is_news() {
        let more = ("execution.shell", "step 4");
        let mut events = Events::default();
        events.apply(batch(vec![report("first", 30, &[SHELL])]));
        let same = report("same rule", 20, &[SHELL, more]);
        assert!(events.apply(batch(vec![same])).is_empty());
        let news = report("new rule", 10, &[SHELL, more, UPLOAD]);
        assert_eq!(events.apply(batch(vec![news])).len(), 1);
        assert_eq!(events.findings().len(), 1);
    }

    #[test]
    fn what_is_remembered_of_replaced_reports_is_bounded() {
        let count = MAX_EARLIER as i64 + 20;
        let mut events = Events::default();
        events.apply(batch(
            (0..count)
                .map(|index| report(&index.to_string(), count - index, &[SHELL]))
                .collect(),
        ));
        assert_eq!(events.findings().len(), 1);
        assert_eq!(events.ids.len(), MAX_EARLIER + 1);
        let last = events.findings.pop_back().unwrap();
        assert_eq!(last.earlier.len(), MAX_EARLIER);
        events.forget(&last);
        assert!(events.ids.is_empty() && events.sessions.is_empty());
    }

    /// What a real telltale wrote about made-up sessions, scanned three times
    /// while they grew.
    #[test]
    fn a_real_log_of_growing_sessions_has_one_finding_for_each() {
        let mut events = Events::default();
        events.apply(batch(testing::growing_sessions()));
        let sessions: std::collections::BTreeSet<_> = events
            .findings()
            .map(|finding| finding.record.common().session_id.as_str())
            .collect();
        assert_eq!((events.findings().len(), sessions.len()), (6, 6));
        let replaced: usize = events.findings().map(|one| one.earlier.len()).sum();
        assert_eq!(replaced, testing::growing_sessions().len() - 6);
    }

    /// The reader waits instead of spinning, and the pages stop loading.
    #[cfg(unix)]
    #[test]
    fn a_journal_that_cannot_be_read_or_ends_in_half_a_line_does_not_hold_up_the_app() {
        use crate::app::testing::{app, runtime, settle};
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("events.jsonl");
        let mut line = String::new();
        detection("one", "high", HOUR, |event| line = event.to_string());
        std::fs::create_dir(&path).unwrap();
        let mut runtime = runtime(app(root.path(), Some("/no/such/telltale")));
        let cancel = Cancel::default();
        runtime.update(|app, _| follow(path.clone(), app.ui(), cancel.clone()));
        settle(&mut runtime, |app| app.events.blocked);
        assert!(!runtime.state.events.ready);
        assert!(runtime.find("journal-blocked").is_some());
        std::fs::remove_dir(&path).unwrap();
        std::fs::write(&path, format!("{line}\n{{\"half")).unwrap();
        settle(&mut runtime, |app| app.events.ready);
        assert!(!runtime.state.events.blocked);
        assert_eq!(runtime.state.events.findings().len(), 1);
        cancel.cancel();
    }
}
