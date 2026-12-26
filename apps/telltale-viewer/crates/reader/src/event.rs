//! One log record, reduced to what a person reads.

use telltale_schema::event::{
    Event3Activity, Event3Evidence, Event3Family, Event3Record, Event3Response, Event3Severity,
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::{SessionKey, Shown};

/// Severity, lowest first, so it can be compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Informational,
    Low,
    /// The scanner's own warnings. Findings never carry it.
    Warning,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Informational => "informational",
            Self::Low => "low",
            Self::Warning => "warning",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl From<Event3Severity> for Severity {
    fn from(s: Event3Severity) -> Self {
        match s {
            Event3Severity::Informational => Self::Informational,
            Event3Severity::Low => Self::Low,
            Event3Severity::Medium => Self::Medium,
            Event3Severity::High => Self::High,
            Event3Severity::Critical => Self::Critical,
            Event3Severity::Warning => Self::Warning,
        }
    }
}

/// What the record reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Detection,
    ProcessChain,
    Correlation,
    Activity,
    SessionSummary,
    /// Health, scanner errors, install inventory and operational alerts.
    Scanner,
}

impl Kind {
    /// Whether the record is a finding, as opposed to context around one.
    pub const fn is_finding(self) -> bool {
        matches!(self, Self::Detection | Self::ProcessChain | Self::Correlation)
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Detection => "Detection",
            Self::ProcessChain => "Process chain",
            Self::Correlation => "Correlation",
            Self::Activity => "Activity",
            Self::SessionSummary => "Session summary",
            Self::Scanner => "Scanner",
        }
    }
}

/// A time from the log: sortable, and formatted in UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct When {
    /// Milliseconds since 1970 in UTC.
    pub unix_ms: i64,
}

impl When {
    fn parse(raw: &str) -> Self {
        let ms = OffsetDateTime::parse(raw, &Rfc3339).map_or(0, |t| t.unix_timestamp_nanos() / 1_000_000);
        Self { unix_ms: i64::try_from(ms).unwrap_or(0) }
    }

    fn parts(self) -> Option<OffsetDateTime> {
        OffsetDateTime::from_unix_timestamp(self.unix_ms.div_euclid(1000)).ok()
    }

    /// `2026-04-27`
    pub fn date(self) -> String {
        self.parts().map_or_else(String::new, |t| format!("{:04}-{:02}-{:02}", t.year(), u8::from(t.month()), t.day()))
    }

    /// `12:20:03`
    pub fn clock(self) -> String {
        self.parts().map_or_else(String::new, |t| format!("{:02}:{:02}:{:02}", t.hour(), t.minute(), t.second()))
    }
}

/// One quoted value, with every rule it supports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    pub field: Shown,
    pub value: Shown,
    pub rules: Vec<Shown>,
}

/// A step of the agent's session that a detection points at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// The entry's index in the normalized session.
    pub index: usize,
    pub fields: Vec<Shown>,
    pub rules: Vec<Shown>,
}

/// One log record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// The event's own ID, for selection and for copying. IDs are unique within a [`crate::Store`].
    pub id: Shown,
    /// Position in the log, which breaks ties between equal times.
    pub seq: u64,
    pub when: When,
    /// False when the log gives the scan's time because the source had none.
    pub when_is_from_source: bool,
    pub kind: Kind,
    pub severity: Severity,
    pub score: u64,
    pub session: SessionKey,
    pub model: Option<Shown>,
    pub tool: Option<Shown>,
    pub categories: Vec<Shown>,
    pub rules: Vec<Shown>,
    /// Why each rule counted, with its points, highest first.
    pub reasons: Vec<(Shown, u64)>,
    pub evidence: Vec<Evidence>,
    pub steps: Vec<Step>,
    /// What Telltale suggests doing, such as `investigate_immediately`.
    pub advice: Option<Shown>,
}

/// Internal link IDs that say nothing to a reader; the log redacts them anyway.
const LINK_FIELDS: [&str; 1] = ["canonical_observation_id"];

impl Event {
    pub(crate) fn from_record(record: &Event3Record, seq: u64) -> Self {
        let c = record.common();
        let mut e = Self {
            id: Shown::line(&c.event_id),
            seq,
            when: When::parse(&c.timestamp),
            when_is_from_source: c.event_time.is_some(),
            kind: Kind::Scanner,
            severity: c.severity.into(),
            score: c.risk_score,
            session: SessionKey { client: Shown::line(&c.client), id: Shown::line(&c.session_id) },
            model: c.model.as_deref().map(Shown::line),
            tool: None,
            categories: Vec::new(),
            rules: Vec::new(),
            reasons: Vec::new(),
            evidence: merge_evidence(&c.evidence),
            steps: Vec::new(),
            advice: None,
        };
        let mut reasons: Vec<_> =
            c.risk_contributions.iter().map(|r| (Shown::line(r.rationale()), r.points())).collect();
        reasons.sort_by_key(|r| std::cmp::Reverse(r.1));
        e.reasons = reasons;

        match record.family() {
            Event3Family::Detection(d) => {
                e.kind = Kind::Detection;
                e.tool = d.tool_name.as_deref().map(Shown::line);
                e.categories = lines(&d.categories);
                e.rules = lines(&d.rule_ids);
                e.steps = d
                    .timeline_anchors
                    .iter()
                    .map(|a| Step {
                        index: a.entry_index,
                        fields: lines(&a.evidence_fields),
                        rules: lines(&a.rule_ids),
                    })
                    .collect();
                e.steps.sort_by_key(|s| s.index);
                e.advice = d.response.as_ref().map(advice);
            }
            Event3Family::ProcessChain(p) => {
                e.kind = Kind::ProcessChain;
                e.tool = p.tool_name.as_deref().map(Shown::line);
                e.categories = lines(&p.categories);
                e.rules = lines(&p.rule_ids);
                e.advice = Some(advice(&p.response));
                e.reasons.insert(0, (Shown::line(&p.detection_reason), 0));
                for (field, value) in [
                    ("parent_command", &p.process.source_process_command_line),
                    ("child_command", &p.process.target_process_command_line),
                ] {
                    if let Some(value) = value {
                        e.evidence.push(Evidence {
                            field: Shown::line(field),
                            value: Shown::block(value),
                            rules: Vec::new(),
                        });
                    }
                }
            }
            Event3Family::Correlation(k) => {
                e.kind = Kind::Correlation;
                e.categories = lines(&k.categories);
                e.rules = lines(&k.rule_ids);
            }
            Event3Family::Activity(Event3Activity::Standard(a)) => {
                e.kind = Kind::Activity;
                e.tool = a.tool_name.as_deref().map(Shown::line);
            }
            Event3Family::SessionRiskSummary(s) => {
                e.kind = Kind::SessionSummary;
                e.categories = lines(&s.categories);
                e.rules = lines(&s.rule_ids);
            }
            Event3Family::OperationalAlert(a) => {
                e.categories = lines(&a.categories);
            }
            Event3Family::Activity(Event3Activity::InstallInventory(_))
            | Event3Family::Health(_)
            | Event3Family::ScannerError(_) => {}
        }
        e
    }

    /// The strongest reason in one line, for a list row.
    pub fn headline(&self) -> &str {
        self.reasons
            .first()
            .map(|r| r.0.as_str())
            .or_else(|| self.rules.first().map(Shown::as_str))
            .unwrap_or(self.kind.name())
    }
}

fn lines(raw: &[String]) -> Vec<Shown> {
    raw.iter().map(|s| Shown::line(s)).collect()
}

fn advice(r: &Event3Response) -> Shown {
    Shown::line(&r.recommended_action.replace('_', " "))
}

/// The log repeats a value once for each rule it supports. Shows it once, with its rules.
fn merge_evidence(raw: &[Event3Evidence]) -> Vec<Evidence> {
    let mut out: Vec<Evidence> = Vec::new();
    for e in raw {
        if LINK_FIELDS.contains(&e.field.as_str()) {
            continue;
        }
        let (field, value) = (Shown::line(&e.field), Shown::block(&e.redacted_value));
        let at = out.iter().position(|o| o.field == field && o.value == value).unwrap_or_else(|| {
            out.push(Evidence { field, value, rules: Vec::new() });
            out.len() - 1
        });
        if let Some(rule) = e.rule_id.as_deref().map(Shown::line)
            && !out[at].rules.contains(&rule)
        {
            out[at].rules.push(rule);
        }
    }
    out
}
