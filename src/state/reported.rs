//! What was already reported of a session, so that a detection which only lost
//! evidence is not news.
//!
//! A detection of a session that is read in windows, or whose file is rewritten,
//! can come back with less than it showed before. Its content is then new, but
//! nothing in it is. This check comes after the one by content
//! ([`ScanState::should_emit_detection`]) and can only silence a detection, never
//! report one: without an entry that covers the detection, the content decides.
//!
//! An entry holds one hash per match and per other value, and the highest
//! severity and score. Entries live among the detection fingerprints, so the
//! state schema does not change and earlier releases keep them unread.

use std::collections::{BTreeSet, HashSet};

use sha2::{Digest, Sha256};
use telltale_detect::v2::DetectionMatches;
use telltale_schema::event::EVIDENCE_OMITTED_FIELD;

use super::{ScanState, rule_reemits};
use crate::event::Event;

/// Followed by the session's key, the entry's age, its severity, its score and
/// its hashes, all but the hashes of fixed width.
const PREFIX: &str = "telltale:reported_v1:";
const KEY: usize = 32;
const HEADER: usize = PREFIX.len() + KEY + 1 + 16 + 1 + 1 + 1 + 16 + 1;
const HASH: usize = 32;

/// Hashes one session keeps, and all of them together: about 1 MiB of state.
/// Past the first the oldest hashes go, past the second the sessions that were
/// reported longest ago.
pub(super) const SESSION_HASHES: usize = 1_024;
pub(super) const ALL_HASHES: usize = 32_768;

const SEVERITIES: [&str; 5] = ["informational", "low", "medium", "high", "critical"];

/// What one detection says.
pub(super) struct Said {
    key: String,
    /// Matches in session order, then every other value.
    hashes: Vec<String>,
    /// Whether nothing was left out of `hashes`.
    all: bool,
    severity: usize,
    score: u64,
}

struct Entry<'a> {
    age: u64,
    severity: usize,
    score: u64,
    hashes: &'a str,
}

fn hash<'a>(parts: impl IntoIterator<Item = &'a str>) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part.as_bytes());
    }
    hex::encode(&hasher.finalize()[..HASH / 2])
}

impl Said {
    /// `None` for an event cut to its size, which says nothing about the matches
    /// it does not show. The tool name is left out: it is that of the session's
    /// first call, whether or not a rule matched it, and changes when that call
    /// is no longer read.
    pub(super) fn of(
        event: &Event,
        source_fingerprint: &str,
        routine_evidence_rules: &BTreeSet<String>,
        matches: &DetectionMatches,
    ) -> Option<Self> {
        let hides = event.evidence.iter().any(|item| {
            item.field == EVIDENCE_OMITTED_FIELD
                && rule_reemits(item.rule_id.as_deref(), routine_evidence_rules)
        });
        if hides && !matches.limited {
            return None;
        }
        // A match that was only reported as suppressed was not reported.
        let suppressed = event.tags.iter().any(|tag| tag == "suppressed");
        let key = hash([
            event.client.as_str(),
            event
                .source_path_hash
                .as_deref()
                .unwrap_or(source_fingerprint),
            &event.session_id,
            if suppressed { "suppressed" } else { "" },
        ]);
        let counted = matches
            .rule_matches
            .iter()
            .filter(|(rule, _)| rule_reemits(Some(rule), routine_evidence_rules));
        let mut ids = Vec::new();
        let mut all = true;
        for (_, rule) in counted {
            ids.extend(&rule.ids);
            all &= rule.all;
        }
        ids.sort_by_key(|(place, _)| *place);
        let mut hashes = ids
            .into_iter()
            .map(|(_, id)| hex::encode(id))
            .collect::<Vec<_>>();
        for item in &event.evidence {
            let rule = item.rule_id.as_deref();
            let is_match = rule.is_some_and(|rule| matches.rule_matches.contains_key(rule));
            if !is_match
                && item.field != EVIDENCE_OMITTED_FIELD
                && rule_reemits(rule, routine_evidence_rules)
            {
                let value = item.hash.as_deref().unwrap_or(&item.redacted_value);
                hashes.push(hash(["evidence", &item.field, value]));
            }
        }
        for (kind, values) in [
            ("rule", &event.rule_ids),
            ("category", &event.categories),
            ("tag", &event.tags),
            ("class", &event.detection_classes),
            ("signal", &event.signal_types),
            ("intent", &event.analytic_intents),
            ("atlas", &event.atlas_tags),
        ] {
            hashes.extend(values.iter().map(|value| hash([kind, value])));
        }
        for (kind, value) in [
            ("agent", &event.agent),
            ("model", &event.model),
            ("provider", &event.provider),
        ] {
            hashes.extend(value.as_ref().map(|value| hash([kind, value])));
        }
        let severity = SEVERITIES.iter().position(|name| *name == event.severity);
        Some(Self {
            key,
            hashes,
            all: all && severity.is_some(),
            severity: severity.unwrap_or_default(),
            score: event.risk_score,
        })
    }
}

impl<'a> Entry<'a> {
    /// `None` for one this release did not write.
    fn parse(entry: &'a str) -> Option<Self> {
        let rest = entry.strip_prefix(PREFIX)?.get(KEY + 1..)?;
        let mut fields = rest.splitn(4, ':');
        let mut number = || u64::from_str_radix(fields.next()?, 16).ok();
        let (age, severity, score) = (number()?, number()?, number()?);
        let hashes = fields.next()?;
        (hashes.is_ascii() && hashes.len().is_multiple_of(HASH)).then_some(Self {
            age,
            severity: usize::try_from(severity).ok()?,
            score,
            hashes,
        })
    }

    fn hashes(&self) -> impl Iterator<Item = &'a str> + use<'a> {
        let hashes = self.hashes;
        (0..hashes.len() / HASH).map(move |at| &hashes[at * HASH..(at + 1) * HASH])
    }
}

/// How many hashes an entry holds, from its length alone.
fn held(entry: &str) -> usize {
    entry.len().saturating_sub(HEADER) / HASH
}

impl ScanState {
    fn reported(&self) -> impl Iterator<Item = &String> {
        self.seen_detection_fingerprints
            .range(PREFIX.to_owned()..)
            .take_while(|entry| entry.starts_with(PREFIX))
    }

    fn reported_of(&self, key: &str) -> Option<&String> {
        let start = format!("{PREFIX}{key}:");
        let entry = self
            .seen_detection_fingerprints
            .range(start.clone()..)
            .next()?;
        entry.starts_with(&start).then_some(entry)
    }

    /// How many detection fingerprints there are, and how many of them are
    /// entries of this module: every change of an entry adds to one of the two.
    pub(crate) fn fingerprint_counts(&self) -> (usize, usize) {
        let reported = self.reported().count();
        (self.seen_detection_fingerprints.len() - reported, reported)
    }

    /// Whether everything a detection says was reported for its session.
    pub(super) fn was_reported(&self, said: &Said) -> bool {
        let entry = self.reported_of(&said.key);
        let Some(entry) = entry.and_then(|entry| Entry::parse(entry)) else {
            return false;
        };
        let known = entry.hashes().collect::<HashSet<_>>();
        said.all
            && said.severity <= entry.severity
            && said.score <= entry.score
            && said.hashes.iter().all(|hash| known.contains(hash.as_str()))
    }

    /// Records what a detection of known content says, if nothing is recorded
    /// for its session and there is room. An earlier release reported it, or its
    /// entry was dropped: dropping another one for it would go round in circles.
    pub(super) fn learn_reported(&mut self, said: &Said) {
        if self.reported_of(&said.key).is_none() {
            let held = self.reported().map(|entry| held(entry)).sum::<usize>();
            if held + said.hashes.len().min(SESSION_HASHES) <= ALL_HASHES {
                self.record_reported(said);
            }
        }
    }

    /// Records what a detection says as reported.
    pub(super) fn record_reported(&mut self, said: &Said) {
        let old = self.reported_of(&said.key).cloned();
        let mut severity = said.severity;
        let mut score = said.score;
        let mut hashes = Vec::new();
        if let Some(entry) = old.as_deref().and_then(Entry::parse) {
            let now = said.hashes.iter().map(String::as_str);
            let now = now.collect::<HashSet<_>>();
            hashes.extend(entry.hashes().filter(|hash| !now.contains(hash)));
            severity = severity.max(entry.severity);
            score = score.max(entry.score);
        }
        hashes.extend(said.hashes.iter().map(String::as_str));
        let hashes = &hashes[hashes.len().saturating_sub(SESSION_HASHES)..];
        if let Some(old) = &old {
            self.seen_detection_fingerprints.remove(old);
        }
        // The age counts the entries written: the newest has the highest.
        let mut others = self
            .reported()
            .map(|entry| {
                let age = Entry::parse(entry).map_or(0, |entry| entry.age);
                (age, held(entry))
            })
            .collect::<Vec<_>>();
        others.sort_unstable();
        let age = others.last().map_or(0, |(age, _)| age.saturating_add(1));
        let mut total = hashes.len() + others.iter().map(|(_, held)| held).sum::<usize>();
        let mut oldest_kept = 0;
        for (age, held) in others {
            if total <= ALL_HASHES {
                break;
            }
            total -= held;
            oldest_kept = age.saturating_add(1);
        }
        if oldest_kept > 0 {
            let dropped = self
                .reported()
                .filter(|entry| Entry::parse(entry).is_none_or(|entry| entry.age < oldest_kept))
                .cloned()
                .collect::<Vec<_>>();
            for entry in dropped {
                self.seen_detection_fingerprints.remove(&entry);
            }
        }
        self.seen_detection_fingerprints.insert(format!(
            "{PREFIX}{}:{age:016x}:{severity:x}:{score:016x}:{}",
            said.key,
            hashes.concat()
        ));
    }
}
