//! Findings and scanner health from the event journal, through the public
//! read-only feed. Reading runs on its own thread; the app holds a bounded
//! window of what it saw.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use telltale_core::local_event_feed::{
    FeedLimits, LocalEventFeed, LocalEventFeedConfig, StartupMode,
};
use telltale_schema::event::{Event3Family, Event3Record, Event3Severity};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::cli::Cancel;
use crate::jobs::UiSender;

/// Most findings kept in memory; older ones stay in the journal.
pub const MAX_FINDINGS: usize = 5_000;
const HISTORY_EVENTS: usize = 20_000;
const HISTORY_BYTES: usize = 32 * 1024 * 1024;
const BATCH_EVENTS: usize = 500;
const POLL: Duration = Duration::from_secs(1);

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

/// One detection, process chain or correlation.
#[derive(Debug)]
pub struct Finding {
    pub at: OffsetDateTime,
    pub severity: Severity,
    pub rule_ids: Vec<String>,
    pub categories: Vec<String>,
    pub record: Event3Record,
}

impl Finding {
    pub fn id(&self) -> &str {
        &self.record.common().event_id
    }
}

/// Text from a session, made safe to show: a control, invisible or
/// direction-changing character becomes its visible code, and a very long
/// value is cut.
pub fn inert(value: &str, max_chars: usize) -> String {
    let mut shown = String::with_capacity(value.len().min(max_chars * 4));
    let mut chars = value.chars();
    for character in chars.by_ref().take(max_chars) {
        if character == '\t' {
            shown.push_str("    ");
        } else if character != '\n' && (character.is_control() || is_invisible(character)) {
            shown.push_str(&format!("\u{27e8}{:04X}\u{27e9}", u32::from(character)));
        } else {
            shown.push(character);
        }
    }
    let rest = chars.count();
    if rest > 0 {
        shown.push_str(&format!("\u{2026} ({rest} more characters)"));
    }
    shown
}

/// [`inert`] for a label: one line, of moderate length.
pub fn inert_line(value: &str) -> String {
    inert(value, 300).replace('\n', " ")
}

fn is_invisible(character: char) -> bool {
    matches!(
        u32::from(character),
        0xAD | 0x34F
            | 0x61C
            | 0x115F..=0x1160
            | 0x17B4..=0x17B5
            | 0x180B..=0x180F
            | 0x200B..=0x200F
            | 0x2028..=0x202E
            | 0x2060..=0x206F
            | 0x3164
            | 0xFE00..=0xFE0F
            | 0xFEFF
            | 0xFFA0
            | 0xFFF0..=0xFFFB
            | 0xE0000..=0xE0FFF
    )
}

/// The scanner's last report about itself.
#[derive(Clone, Debug)]
pub struct Health {
    pub at: OffsetDateTime,
    pub ok: bool,
    pub errors: u64,
    pub rules: usize,
    /// Sessions read, by client.
    pub sources: BTreeMap<String, u32>,
}

#[derive(Default)]
pub struct Events {
    findings: VecDeque<Arc<Finding>>,
    ids: HashSet<String>,
    pub health: Option<Health>,
    /// History has been read; what follows is live.
    pub ready: bool,
    /// The journal does not exist yet.
    pub missing: bool,
    /// Lines the feed could not read as events.
    pub unreadable: u64,
    /// Changes with every update; a key for derived views.
    pub revision: u64,
}

pub struct Batch {
    pub records: Vec<Event3Record>,
    pub caught_up: bool,
    pub missing: bool,
    pub unreadable: u64,
}

impl Events {
    /// Newest first.
    pub fn findings(&self) -> impl ExactSizeIterator<Item = &Arc<Finding>> {
        self.findings.iter()
    }

    pub fn finding(&self, id: &str) -> Option<&Arc<Finding>> {
        self.findings.iter().find(|finding| finding.id() == id)
    }

    /// Adds a batch and returns the findings that are new since history was
    /// read.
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
                    // Other checks report no sources; keep the scan's.
                    if !sources.is_empty() || self.health.is_none() {
                        self.health = Some(Health {
                            at,
                            ok: health.status == "ok",
                            errors: health.scanner_error_count,
                            rules: health.rule_count,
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
        self.missing = batch.missing;
        self.unreadable += batch.unreadable;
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
        if !self.ids.insert(record.common().event_id.clone()) {
            return None;
        }
        let finding = Arc::new(Finding {
            at,
            severity: record.common().severity.into(),
            rule_ids,
            categories,
            record,
        });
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
            self.ids.remove(oldest.id());
        }
        Some(finding)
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
        let mut last = (false, true);
        while !cancel.is_cancelled() {
            let Ok(polled) = feed.poll() else { return };
            let unreadable = polled
                .notices
                .iter()
                .filter(|notice| notice.code.to_string().starts_with("parser_"))
                .map(|notice| notice.count)
                .sum();
            let batch = Batch {
                caught_up: polled.caught_up,
                missing: !path.exists(),
                unreadable,
                records: polled.records,
            };
            let caught_up = batch.caught_up || batch.missing;
            let now = (caught_up, batch.missing);
            if !batch.records.is_empty() || unreadable > 0 || now != last {
                last = now;
                let batch = Batch { caught_up, ..batch };
                if !ui.send(move |app, tx| app.receive(batch, tx)) {
                    return;
                }
            }
            if caught_up {
                std::thread::sleep(POLL);
            }
        }
    });
}
