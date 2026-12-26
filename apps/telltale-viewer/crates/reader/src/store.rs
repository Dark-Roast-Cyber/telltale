//! Events in memory, grouped by session.

use std::collections::HashMap;

use telltale_core::FeedBatch;

use crate::{Event, Kind, Query, Severity, Shown, When};

/// A session as the log names it. The same ID under two clients is two sessions.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionKey {
    pub client: Shown,
    pub id: Shown,
}

/// Everything the log says about one agent session.
#[derive(Debug, Clone)]
pub struct Session {
    pub key: SessionKey,
    /// Positions in [`Store::events`], oldest first.
    pub events: Vec<usize>,
    pub findings: usize,
    pub worst: Severity,
    pub first: When,
    pub last: When,
}

/// Bounds on what is kept.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Most events kept. Past this, the oldest in the log are dropped and counted.
    pub max_events: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self { max_events: 100_000 }
    }
}

/// How many newer findings of a session are checked for having replaced an older one.
const RECENT_REPORTS: usize = 16;

/// Whether `newer` says everything `older` did about the same session.
fn replaces(newer: &Event, older: &Event) -> bool {
    newer.kind == Kind::Detection
        && older.kind == Kind::Detection
        && older.rules.iter().all(|r| newer.rules.contains(r))
        && older.steps.iter().all(|s| newer.steps.iter().any(|n| n.index == s.index))
}

/// Events, findings and sessions.
#[derive(Debug, Default)]
pub struct Store {
    limits: Limits,
    events: Vec<Event>,
    findings: Vec<usize>,
    /// For a finding that replaced earlier ones: how many.
    earlier: HashMap<usize, usize>,
    sessions: HashMap<SessionKey, Session>,
    next_seq: u64,
    dropped: u64,
    rejected: u64,
}

impl Store {
    pub fn new(limits: Limits) -> Self {
        Self { limits, ..Self::default() }
    }

    /// Adds batches, in the order they were read. Returns whether anything a reader could see
    /// changed. Grouping costs one pass over the store, so hand over several batches at once
    /// while a long log loads.
    pub fn apply(&mut self, batches: &[FeedBatch]) -> bool {
        use telltale_core::FeedNoticeCode as N;
        let rejected: u64 = batches
            .iter()
            .flat_map(|b| &b.notices)
            .filter(|n| {
                matches!(
                    n.code,
                    N::OversizedFrame
                        | N::ParserMalformed
                        | N::ParserVersion
                        | N::ParserStructure
                        | N::ParserIdentity
                        | N::ParserSemantic
                        | N::ParserFamily
                        | N::EventIdCollision
                )
            })
            .map(|n| n.count)
            .sum();
        self.rejected += rejected;
        let before = self.next_seq;
        for record in batches.iter().flat_map(|b| &b.records) {
            self.events.push(Event::from_record(record, self.next_seq));
            self.next_seq += 1;
        }
        let added = self.next_seq > before;
        if added {
            self.trim();
            self.regroup();
        }
        added || rejected > 0
    }

    fn trim(&mut self) {
        let max = self.limits.max_events.max(1);
        if self.events.len() > max {
            // Drop a tenth more than needed, so a busy log does not trim on every batch.
            let cut = (self.events.len() - max + max / 10).min(self.events.len() - 1);
            self.events.drain(..cut);
            self.dropped += cut as u64;
        }
    }

    fn regroup(&mut self) {
        self.sessions.clear();
        self.findings.clear();
        self.earlier.clear();
        for (i, e) in self.events.iter().enumerate() {
            if e.kind == Kind::Scanner {
                continue;
            }
            let s = self.sessions.entry(e.session.clone()).or_insert_with(|| Session {
                key: e.session.clone(),
                events: Vec::new(),
                findings: 0,
                worst: e.severity,
                first: e.when,
                last: e.when,
            });
            s.events.push(i);
            s.worst = s.worst.max(e.severity);
            s.first = s.first.min(e.when);
            s.last = s.last.max(e.when);
        }
        let events = &self.events;
        for s in self.sessions.values_mut() {
            s.events.sort_by_key(|&i| (events[i].when, events[i].seq));
            let mut current: Vec<usize> = Vec::new();
            for &i in s.events.iter().rev().filter(|&&i| events[i].kind.is_finding()) {
                // The newest few are enough: a report is replaced by the ones just after it.
                match current.iter().rev().take(RECENT_REPORTS).find(|&&newer| replaces(&events[newer], &events[i])) {
                    Some(&newer) => *self.earlier.entry(newer).or_default() += 1,
                    None => current.push(i),
                }
            }
            s.findings = current.len();
            self.findings.append(&mut current);
        }
        self.findings.sort_by_key(|&i| std::cmp::Reverse((events[i].when, events[i].seq)));
    }

    pub fn events(&self) -> &[Event] {
        &self.events
    }

    pub fn event(&self, at: usize) -> Option<&Event> {
        self.events.get(at)
    }

    /// Positions of the current findings, newest first.
    ///
    /// While a session goes on, Telltale reports its detection again with everything matched so
    /// far. Only the newest of such a series is here; [`Store::earlier_reports`] counts the rest,
    /// and they all stay in the session.
    pub fn findings(&self) -> &[usize] {
        &self.findings
    }

    /// Whether the event at `at` is a finding that no later report replaced.
    pub fn is_current(&self, at: usize) -> bool {
        self.event(at).is_some_and(|e| e.kind.is_finding())
            && self.findings.binary_search_by_key(&self.order(at), |&i| self.order(i)).is_ok()
    }

    /// Newest first.
    fn order(&self, at: usize) -> std::cmp::Reverse<(When, u64)> {
        let e = &self.events[at];
        std::cmp::Reverse((e.when, e.seq))
    }

    /// How many earlier reports the finding at `at` replaced.
    pub fn earlier_reports(&self, at: usize) -> usize {
        self.earlier.get(&at).copied().unwrap_or(0)
    }

    /// Positions of the findings that match, newest first.
    pub fn search(&self, query: &Query) -> Vec<usize> {
        self.findings.iter().copied().filter(|&i| query.matches(&self.events[i])).collect()
    }

    pub fn session(&self, key: &SessionKey) -> Option<&Session> {
        self.sessions.get(key)
    }

    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// The scanner's newest health, error or alert record.
    pub fn last_scan(&self) -> Option<&Event> {
        self.events.iter().rev().find(|e| e.kind == Kind::Scanner)
    }

    /// Events dropped to stay within [`Limits::max_events`].
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Log lines that were not valid Event 3 records.
    pub fn rejected(&self) -> u64 {
        self.rejected
    }
}
