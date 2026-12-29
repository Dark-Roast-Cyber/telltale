//! What was already reported of a session, so that a detection which only lost
//! evidence is not news.
//!
//! A detection of a session that is read in windows, or whose file is rewritten,
//! can come back with less than it showed before. Its content is then new, but
//! nothing in it is. This check comes after the one by content
//! ([`ScanState::should_emit_detection`]) and mostly silences: without an entry that
//! covers the detection, the content decides.
//!
//! It reports a detection of known content in one case. A call that took the place of
//! another in a rewritten file says the same at another time. So the matches last seen
//! with each content are kept as well, as one hash. Where they are the same, or were
//! not kept yet as by an earlier release, there is no news, whatever the entry of the
//! session holds. Matches of rules that alone report nothing again do not count, and
//! nor does a detection that rests on something else.
//!
//! What it silences shows nothing that no earlier event showed. So an entry takes
//! only what an event showed when it was sent: not a match or link the event left
//! out, nor what known content is found to hold in a later scan. That a shell ran,
//! which the shell rule says of every command, is nothing shown.
//!
//! A chain that began before a read can be news without showing it, so there a link
//! that was not reported decides ([`ScanState::links_are_news`]). This holds only
//! while the state is sure to have every hash of the session. From [`SESSION_HASHES`]
//! on, or once its entry was dropped, a new link with known content is not told from a
//! reported one, and nothing is repeated. Where a sink did not get such a link, the
//! entry goes back to what it was and has the link as sent alone: for that one the
//! content decides, as it does for any detection a sink did not get.
//!
//! An entry holds one hash per match and per other value, and the highest
//! severity and score. When an outbox gives a delivery up, all entries go, since
//! any of them may be of what was lost. Entries live among the detection
//! fingerprints, so the state schema does not change and earlier releases keep them
//! unread.

use std::collections::{BTreeSet, HashSet};

use sha2::{Digest, Sha256};
use telltale_detect::v2::DetectionMatches;
use telltale_schema::event::EVIDENCE_OMITTED_FIELD;

use super::ScanState;
use crate::event::Event;

/// Followed by the session's key, the entry's age, its severity, its score and
/// its hashes, all but the hashes of fixed width.
const PREFIX: &str = "telltale:reported_v1:";
/// Followed by the fingerprint of content that was held back.
const HELD_BACK: &str = "telltale:held_back_v1:";
/// Followed by the hash of a content and of the matches it was last seen with.
const LAST_MATCHES: &str = "telltale:last_matches_v1:";
/// Followed by the name of the outbox and of the deliveries it gave up.
const GIVEN_UP: &str = "telltale:given_up_v1:";
/// Followed by the key of a session whose entry was dropped, so that a later one does
/// not have all that was reported.
const FORGOTTEN: &str = "telltale:forgotten_v1:";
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
#[derive(Debug)]
pub(super) struct Said {
    key: String,
    /// The matches and links it shows, in session order, then every other value.
    hashes: Vec<String>,
    /// Whether it says nothing beside `hashes`.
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

/// The matches a detection shows, but those of rules that alone report nothing
/// again. With the same content they can only differ in their time.
fn counted(matches: &DetectionMatches, routine_rules: &BTreeSet<String>) -> Vec<String> {
    let shown = matches.shown_by.iter();
    let shown = shown.filter(|(rule, _)| super::rule_reemits(Some(rule), routine_rules));
    shown.flat_map(|(_, ids)| ids).map(hex::encode).collect()
}

/// What an entry has of a link that was sent, and that not every sink got.
fn sent(link: &str) -> String {
    hash(["sent", link])
}

impl Said {
    /// The tool name is left out: it is that of the session's first call, whether
    /// or not a rule matched it, and changes when that call is no longer read.
    pub(super) fn of(event: &Event, source_fingerprint: &str, matches: &DetectionMatches) -> Self {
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
        let mut hashes = matches.shown.iter().map(hex::encode).collect::<Vec<_>>();
        for item in &event.evidence {
            let rule = item.rule_id.as_deref();
            let is_match = rule.is_some_and(|rule| matches.rule_digests.contains_key(rule));
            if !is_match && item.field != EVIDENCE_OMITTED_FIELD {
                let value = item.hash.as_deref().unwrap_or(&item.redacted_value);
                let rule = rule.unwrap_or_default();
                hashes.push(hash(["evidence", rule, &item.field, value]));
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
        Self {
            key,
            hashes,
            all: matches.shows_all && severity.is_some(),
            severity: severity.unwrap_or_default(),
            score: event.risk_score,
        }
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

    /// Keeps which matches this content shows. Whether it was last seen with others.
    pub(super) fn shows_other_matches(
        &mut self,
        content: &str,
        matches: &DetectionMatches,
        routine_rules: &BTreeSet<String>,
    ) -> bool {
        let shown = counted(matches, routine_rules);
        if !matches.shows_all || shown.is_empty() {
            return false;
        }
        let prefix = format!("{LAST_MATCHES}{}:", hash([content]));
        let now = format!("{prefix}{}", hash(shown.iter().map(String::as_str)));
        let seen = &mut self.seen_detection_fingerprints;
        let before = super::key_from(seen, &prefix);
        if before.as_ref() == Some(&now) {
            return false;
        }
        before.as_ref().inspect(|before| _ = seen.remove(*before));
        seen.insert(now);
        before.is_some()
    }

    /// Whether one of the matches was not reported for the session.
    pub(super) fn shows_unreported(
        &self,
        said: &Said,
        matches: &DetectionMatches,
        routine_rules: &BTreeSet<String>,
    ) -> bool {
        let entry = self.reported_of(&said.key);
        let entry = entry.and_then(|entry| Entry::parse(entry));
        let known = entry.iter().flat_map(Entry::hashes).collect::<HashSet<_>>();
        let mut shown = counted(matches, routine_rules).into_iter();
        shown.any(|hash| !known.contains(hash.as_str()))
    }

    /// Whether a detection is news for these links: one was not reported for its
    /// session. Where the state no longer has all that were, a link it does not have
    /// says nothing, and the content decides as for any detection.
    pub(crate) fn links_are_news(
        &mut self,
        source_fingerprint: &str,
        event: &Event,
        routine_evidence_rules: &BTreeSet<String>,
        matches: &DetectionMatches,
        links: &[[u8; 16]],
    ) -> bool {
        let said = Said::of(event, source_fingerprint, matches);
        let forgotten = format!("{FORGOTTEN}{}", said.key);
        let entry = self.reported_of(&said.key);
        let entry = entry.and_then(|entry| Entry::parse(entry));
        // A full entry may have dropped some.
        let has_all = entry.as_ref().is_some_and(|entry| {
            entry.hashes().count() < SESSION_HASHES
                && !self.seen_detection_fingerprints.contains(&forgotten)
        });
        let no_entry = entry.is_none();
        let known = entry.iter().flat_map(Entry::hashes).collect::<HashSet<_>>();
        let links = links.iter().map(hex::encode);
        let unknown = links.filter(|link| !known.contains(link.as_str()));
        let unknown = unknown.collect::<Vec<_>>();
        if unknown.is_empty() {
            return false;
        }
        let was_sent = |link: &String| known.contains(sent(link).as_str());
        if has_all && !unknown.iter().all(was_sent) {
            return true;
        }
        let new = self.is_new_detection(
            source_fingerprint.to_owned(),
            event,
            routine_evidence_rules,
            Some(matches),
        );
        if !new {
            // An entry made from now on does not have them either.
            if no_entry {
                self.seen_detection_fingerprints.insert(forgotten);
            }
            return false;
        }
        let known = self.was_reported(&said);
        if known {
            let content =
                super::detection_content(event, source_fingerprint, routine_evidence_rules);
            self.record_held_back(&content);
        }
        !known
    }

    /// Records a detection that is reported for these links, whether or not it shows
    /// them.
    pub(crate) fn report_links(
        &mut self,
        source_fingerprint: String,
        event: &Event,
        routine_evidence_rules: &BTreeSet<String>,
        matches: &DetectionMatches,
        links: &[[u8; 16]],
    ) {
        let mut said = Said::of(event, &source_fingerprint, matches);
        for link in links.iter().map(hex::encode) {
            if !said.hashes.contains(&link) {
                said.hashes.push(link);
            }
        }
        let rules = routine_evidence_rules;
        self.should_emit_detection(source_fingerprint, event, rules, Some(matches));
        self.record_reported(&said);
        self.links_sent.push(Said {
            hashes: links.iter().map(|link| sent(&hex::encode(link))).collect(),
            severity: 0,
            score: 0,
            ..said
        });
    }

    /// Every entry, for [`Self::forget_reported_since`].
    pub(crate) fn reported_entries(&self) -> BTreeSet<String> {
        self.reported().cloned().collect()
    }

    /// Goes back to earlier entries: not every sink got what was reported since. The
    /// links that were sent for themselves are kept as that.
    pub(crate) fn forget_reported_since(&mut self, entries: BTreeSet<String>) {
        self.seen_detection_fingerprints
            .retain(|key| !key.starts_with(PREFIX));
        self.seen_detection_fingerprints.extend(entries);
        for links in std::mem::take(&mut self.links_sent) {
            self.record_reported(&links);
        }
    }

    /// Marks known content as held back, so not as sent.
    pub(super) fn record_held_back(&mut self, fingerprint: &str) {
        self.seen_detection_fingerprints
            .insert(format!("{HELD_BACK}{fingerprint}"));
    }

    pub(super) fn was_held_back(&self, fingerprint: &str) -> bool {
        self.seen_detection_fingerprints
            .contains(&format!("{HELD_BACK}{fingerprint}"))
    }

    /// Once an outbox gave another delivery up, or is not the one of the last scan,
    /// anything reported may be what its sink never got. So nothing is known as
    /// reported any more, and content held back until then is new again. The same
    /// goes when the outbox cannot be read. One that is seen for the first time and
    /// gave nothing up lost nothing. Says whether there was content held back, which
    /// is found only by reading every session.
    pub(crate) fn forget_what_was_given_up<E>(
        &mut self,
        given_up: Result<Option<String>, E>,
    ) -> bool {
        let seen = &mut self.seen_detection_fingerprints;
        if let Ok(given_up) = given_up {
            let now = given_up.map(|name| format!("{GIVEN_UP}{name}"));
            let known = seen.range(GIVEN_UP.to_owned()..).next();
            let known = known.filter(|key| key.starts_with(GIVEN_UP)).cloned();
            let nothing = format!("{GIVEN_UP}0@");
            let first =
                known.is_none() && now.as_ref().is_some_and(|now| now.starts_with(&nothing));
            let same = known.is_some() && known == now;
            seen.retain(|key| !key.starts_with(GIVEN_UP));
            seen.extend(now);
            if first || same {
                return false;
            }
        }
        // What was held back is found only by reading.
        self.forget_read_sources();
        let seen = &mut self.seen_detection_fingerprints;
        let held_back = seen
            .iter()
            .filter_map(|key| key.strip_prefix(HELD_BACK).map(str::to_owned))
            .collect::<HashSet<_>>();
        seen.retain(|key| {
            !key.starts_with(PREFIX) && !key.starts_with(HELD_BACK) && !held_back.contains(key)
        });
        !held_back.is_empty()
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
                let key = entry[PREFIX.len()..].split(':').next();
                let forgotten = key.map(|key| format!("{FORGOTTEN}{key}"));
                self.seen_detection_fingerprints.extend(forgotten);
            }
        }
        self.seen_detection_fingerprints.insert(format!(
            "{PREFIX}{}:{age:016x}:{severity:x}:{score:016x}:{}",
            said.key,
            hashes.concat()
        ));
    }
}
