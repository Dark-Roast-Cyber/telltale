//! Scanner state: per-source observations for change detection, OpenCode
//! ingestion cursors, baseline contributions, and the versioned on-disk format
//! with its validation and atomic save.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

#[cfg(test)]
use crate::baseline::BaselineKey;
use crate::baseline::{
    BASELINE_STATE_VERSION, BaselineSnapshotStore, BaselineSummary, baseline_snapshot_id,
};
use crate::event::{
    Event, Evidence, PrivacySanitizer, SanitizationContext, is_canonical_sha256_hex,
};
use crate::file_lock::{
    FileInfo, SidecarLock, TempFile, atomic_replace, read_snapshot, remove_abandoned_temp_files,
    safe_path_info, validate_target,
};
use crate::install_inventory::InstallInventorySnapshot;
use telltale_core::canonical_runtime::{
    EVALUATION_CAPACITY_EXCEEDED, SessionsLeftOut, UNITS_QUARANTINED, VALUES_BOUNDED,
};
use telltale_detect::v2::DetectionMatches;
use telltale_schema::clients::{ClientId, NativeSource, SourceKind};
use telltale_schema::event::EVIDENCE_OMITTED_FIELD;
use telltale_schema::source::Source;
use telltale_sources::acquisition::{
    BoundedUnit, MISSING_END_CODES, QuarantinedUnit, is_unusable_session,
};

mod read_sources;
#[cfg(test)]
pub(crate) use read_sources::SESSION_LOOKUPS;
pub(crate) use read_sources::{EarlierSessions, is_told_apart};
mod reported;

pub(crate) const STATE_SCHEMA_VERSION: &str = "1.0";
const INVALID_STATE: &str = "scanner state is invalid and was not changed";
const OLDER_STATE: &str = "scanner state may use an older format or be invalid and was not changed; published v0.7.0 and v0.7.1 migrate supported older state only, not invalid data; migration eligibility has not been validated";

/// The evidence of a `canonical_units_quarantined` event that names a kind of
/// damage, and that counts the damaged records. Neither identifies the event:
/// what is news of them is decided by itself (see [`ScanState::is_new_damage`]),
/// because a store that is read in windows does not show all of them each time.
pub(crate) const DAMAGE_FIELD: &str = "damage";
pub(crate) const DAMAGED_UNITS_FIELD: &str = "damaged_units";
/// The evidence of such an event that says why the end of the source is missing. It
/// does not identify the event either ([`ScanState::should_emit_unevaluated`]).
pub(crate) const MISSING_END_FIELD: &str = "reason";
/// The evidence of a failed source's event that counts what it holds. It does not
/// identify the event ([`ScanState::should_emit_failure`]).
pub(crate) const UNREAD_FIELD: &str = "unread_records";

/// What a source's `canonical_units_quarantined` event says about the units it
/// had no evaluation work left for, and what decides whether that is news. The
/// same of the units that are damaged, of a missing end, and of its
/// `canonical_values_bounded` event and the units that were evaluated with values
/// replaced ([`Self::bounded`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Unevaluated {
    /// The sessions of those units; `None` for units without one.
    pub(crate) sessions: BTreeSet<Option<String>>,
    /// Further sessions, left out whole. Which ones changes as the source grows,
    /// so they are not told apart.
    pub(crate) sessions_left_out: SessionsLeftOut,
    pub(crate) units: usize,
    /// Which units those are.
    pub(crate) seen: DistinctUnits,
    /// The damaged ones, and their sessions.
    pub(crate) damaged: DistinctUnits,
    pub(crate) damaged_sessions: BTreeSet<Option<String>>,
    /// Whether the event stands for other quarantined units as well.
    pub(crate) others: bool,
}

impl Unevaluated {
    /// The evidence that counts them. It does not identify the event.
    const FIELDS: [&'static str; 4] = [
        "unevaluated_sessions",
        "unevaluated_units",
        "bounded_sessions",
        "bounded_units",
    ];
    /// Damaged units without a name that are told apart by their number.
    const MAX_UNNAMED: u64 = 1 << 20;

    /// `None` when every quarantined unit was left out for itself, none is damaged
    /// and the end of the source is not missing. `unlisted` is how many more
    /// unevaluated units there are.
    pub(crate) fn of(
        quarantined: &[(String, QuarantinedUnit)],
        sessions_left_out: &SessionsLeftOut,
        identity: &UnitIdentity<'_>,
        unlisted: usize,
    ) -> Option<Self> {
        let mut unevaluated = Self {
            sessions_left_out: sessions_left_out.clone(),
            units: unlisted,
            ..Self::default()
        };
        let unlisted = u64::try_from(unlisted).unwrap_or(u64::MAX);
        let seen = &mut unevaluated.seen;
        identity.add_unnamed(seen, EVALUATION_CAPACITY_EXCEEDED, unlisted);
        let mut end_is_missing = false;
        for (_, unit) in quarantined {
            end_is_missing |= MISSING_END_CODES.contains(&unit.code);
            if let Some(units) = unit.stands_for().filter(|_| unit.is_damage()) {
                identity.add_unnamed(&mut unevaluated.damaged, unit.code, units);
            } else if unit.is_damage() {
                let session = unit.session_id.as_deref();
                let hash = identity.of(session, &unit.native_id, unit.source_sequence);
                unevaluated.damaged.insert(hash);
                unevaluated.damaged_sessions.insert(unit.session_id.clone());
            }
            if unit.code == EVALUATION_CAPACITY_EXCEEDED {
                let left_out = match &unit.session_id {
                    Some(id) => sessions_left_out.ids.contains(id),
                    None => sessions_left_out.without_id > 0,
                };
                if !left_out {
                    unevaluated.sessions.insert(unit.session_id.clone());
                }
                unevaluated.units += 1;
                let session = unit.session_id.as_deref();
                let hash = identity.of(session, &unit.native_id, unit.source_sequence);
                unevaluated.seen.insert(hash);
            } else {
                unevaluated.others = true;
            }
        }
        let is_damaged = unevaluated.damaged != DistinctUnits::default();
        let any = unevaluated.units > 0 || is_damaged || end_is_missing;
        any.then_some(unevaluated)
    }

    /// The units evaluated with values replaced; `None` without any. `unlisted` is
    /// how many more there are.
    pub(crate) fn bounded(
        units: &[(String, BoundedUnit)],
        identity: &UnitIdentity<'_>,
        unlisted: usize,
    ) -> Option<Self> {
        // A unit is listed for each field and bound.
        let units = units
            .iter()
            .map(|(_, unit)| (&unit.session_id, &unit.native_id, unit.source_sequence))
            .collect::<BTreeSet<_>>();
        let mut seen = DistinctUnits::default();
        for (session, native_id, sequence) in &units {
            seen.insert(identity.of(session.as_deref(), native_id, *sequence));
        }
        let more = u64::try_from(unlisted).unwrap_or(u64::MAX);
        identity.add_unnamed(&mut seen, VALUES_BOUNDED, more);
        (!units.is_empty()).then(|| Self {
            units: units.len() + unlisted,
            seen,
            sessions: units.into_iter().map(|(id, ..)| id.clone()).collect(),
            ..Self::default()
        })
    }

    /// Adds the counts of [`Self::bounded`] to `event` when it is the source's
    /// event for such units.
    pub(crate) fn describe_bounded(&self, event: &mut Event) -> bool {
        let bounded = event.event_type == "scanner_error"
            && event.evidence.iter().any(|evidence| {
                evidence.field == "error" && evidence.redacted_value == VALUES_BOUNDED
            });
        if bounded {
            let counts = [self.sessions.len(), self.units];
            for (field, count) in Self::FIELDS.into_iter().skip(2).zip(counts) {
                event.evidence.push(Evidence {
                    field: field.to_owned(),
                    redacted_value: count.to_string(),
                    hash: None,
                    rule_id: None,
                });
            }
        }
        bounded
    }

    /// Adds the counts of unevaluated units, if there are any, to `event` when it is
    /// the source's quarantine event.
    pub(crate) fn describe(&self, event: &mut Event) -> bool {
        let quarantine = event.event_type == "scanner_error"
            && event.evidence.iter().any(|evidence| {
                evidence.field == "error" && evidence.redacted_value == UNITS_QUARANTINED
            });
        if quarantine && self.units > 0 {
            let sessions = self.sessions.len() + self.sessions_left_out.count();
            let counts = [sessions, self.units];
            for (field, count) in Self::FIELDS.into_iter().zip(counts) {
                event.evidence.push(Evidence {
                    field: field.to_owned(),
                    redacted_value: count.to_string(),
                    hash: None,
                    rule_id: None,
                });
            }
        }
        quarantine
    }
}

/// The session of a unit, if it states one. Ids that only stand for a session that
/// cannot be told are all one here: a new one of them is no new session.
fn known_session(session: Option<&str>) -> Option<&str> {
    session.filter(|id| !is_unusable_session(id))
}

/// What a unit is known by over all scans of its source.
pub(crate) struct UnitIdentity<'a> {
    pub(crate) salt: UnitSalt,
    /// The position of each row in its session, where `source_sequence` is not
    /// always the same for a row.
    pub(crate) positions: Option<&'a [u64]>,
}

impl UnitIdentity<'_> {
    /// The hash of a unit. A native ID alone is not enough: it can be missing, or be
    /// that of several units.
    pub(crate) fn of(&self, session: Option<&str>, native_id: &str, sequence: u64) -> u64 {
        let position = self.positions.and_then(|positions| {
            let row = usize::try_from(sequence).ok()?;
            positions.get(row).copied()
        });
        let mut hasher = Sha256::new();
        for part in [Some(self.salt.0.as_str()), session, Some(native_id)] {
            // One byte tells units without a session from an empty ID.
            hasher.update([u8::from(part.is_some())]);
            hasher.update((part.unwrap_or_default().len() as u64).to_be_bytes());
            hasher.update(part.unwrap_or_default());
        }
        hasher.update(position.unwrap_or(sequence).to_be_bytes());
        let digest = hasher.finalize();
        u64::from_be_bytes(std::array::from_fn(|at| digest[at]))
    }

    /// Adds `count` units of which only the `kind` is known, told apart by number.
    fn add_unnamed(&self, units: &mut DistinctUnits, kind: &str, count: u64) {
        let unnamed = UnitIdentity {
            salt: self.salt.clone(),
            positions: None,
        };
        for number in 0..count.min(Unevaluated::MAX_UNNAMED) {
            units.insert(unnamed.of(None, kind, number));
        }
    }
}

/// A random text of each state. A source writes the IDs of its units, and without it
/// could choose some whose hashes are low and so look like very many.
#[derive(Clone)]
pub(crate) struct UnitSalt(pub(crate) String);

/// How many units of one kind a source had over all scans, in little room: the lowest
/// hashes of them ([`UnitIdentity::of`]). A unit that is read again, in the overlap of
/// two windows or in a full scan, counts once. Up to [`Self::KEPT`] the count is exact,
/// and above an estimate.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DistinctUnits(BTreeSet<u64>);

impl DistinctUnits {
    const KEPT: usize = 64;

    pub(crate) fn insert(&mut self, hash: u64) {
        self.0.insert(hash);
        if self.0.len() > Self::KEPT {
            self.0.pop_last();
        }
    }

    /// It never falls as units are added.
    fn count(&self) -> u64 {
        match self.0.last() {
            // As many as leave so little room below the highest.
            Some(highest) if self.0.len() == Self::KEPT => {
                let others = (Self::KEPT as u128 - 1) << u64::BITS;
                let count = others / (u128::from(*highest) + 1);
                u64::try_from(count)
                    .unwrap_or(u64::MAX)
                    .max(Self::KEPT as u64)
            }
            _ => self.0.len() as u64,
        }
    }

    fn written(&self) -> String {
        self.0.iter().map(|hash| format!("{hash:016x}")).collect()
    }

    /// Those of `written` as well.
    fn add_written(&mut self, written: &str) {
        for hash in written.as_bytes().chunks(16) {
            let hash = std::str::from_utf8(hash).ok();
            if let Some(hash) = hash.and_then(|hash| u64::from_str_radix(hash, 16).ok()) {
                self.insert(hash);
            }
        }
    }
}

/// The first of the keys that start with `prefix`.
fn key_from(seen: &BTreeSet<String>, prefix: &str) -> Option<String> {
    let key = seen.range(prefix.to_owned()..).next();
    key.filter(|key| key.starts_with(prefix)).cloned()
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub(crate) struct ScanState {
    pub seen_source_fingerprints: BTreeSet<String>,
    pub seen_detection_fingerprints: BTreeSet<String>,
    #[serde(default)]
    pub baseline_snapshots: BaselineSnapshotStore,
    #[serde(default)]
    pub baseline_source_contributions: BTreeMap<String, BaselineSourceContribution>,
    #[serde(default)]
    pub source_observations: BTreeMap<String, SourceObservation>,
    #[serde(default)]
    pub sqlite_ingestion_cursors: BTreeMap<String, SqliteIngestionCursor>,
    #[serde(default)]
    pub install_inventory: Option<InstallInventorySnapshot>,
    /// What this scan reported for its links alone, by session.
    #[serde(skip)]
    links_sent: Vec<reported::Said>,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct SourceObservation {
    pub client: String,
    pub source_id: String,
    #[serde(default)]
    pub source_instance_id: String,
    pub last_seen_unix_ms: u64,
}

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct SqliteIngestionCursor {
    pub client: String,
    pub source_id: String,
    #[serde(default)]
    pub source_instance_id: String,
    pub table: String,
    pub last_time_updated: i64,
    pub observed_at_unix_ms: u64,
    /// An unfinished OpenCode v2 window. Older writers stored only the
    /// monotone checkpoint, so an absent raw cut requires overlap replay.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub draining: bool,
    /// Raw cut, independent of the monotone `last_time_updated` checkpoint.
    /// Older readers reject this unknown field rather than skip unfinished rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continue_after_time_updated: Option<i64>,
}

pub(crate) use telltale_schema::source::SourceInventoryChangeSummary;

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct BaselineSourceContribution {
    pub client: String,
    pub source_id: String,
    #[serde(default)]
    pub source_instance_id: String,
    pub source_fingerprint: String,
    pub snapshots: BTreeMap<String, BaselineSummary>,
}

impl ScanState {
    #[cfg(test)]
    pub fn load(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let _lock = StateLock::acquire(path)?;
        Self::load_snapshot(path)
    }

    #[cfg(test)]
    pub fn save(&self, path: &Path) -> Result<(), Box<dyn std::error::Error>> {
        let _lock = StateLock::acquire(path)?;
        self.save_unlocked(path)
    }

    pub(crate) fn load_snapshot(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self::load_saved(path)?.unwrap_or_default())
    }

    /// The saved state, or `None` when no scan has saved any.
    pub(crate) fn load_saved(path: &Path) -> Result<Option<Self>, Box<dyn std::error::Error>> {
        if is_missing(path)? {
            Ok(None)
        } else {
            parse_native_state(&read_snapshot(path)?).map(Some)
        }
    }

    #[cfg(test)]
    pub(crate) fn save_unlocked(&self, path: &Path) -> Result<(), Box<dyn std::error::Error>> {
        let prepared = self.prepare_atomic_save(path)?;
        prepared.install_replace(path)
    }

    pub(crate) fn prepare_atomic_save(
        &self,
        path: &Path,
    ) -> Result<PreparedAtomicState, Box<dyn std::error::Error>> {
        let bytes = native_state_bytes(self)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let expected = safe_path_info(path)?;
        validate_target(path)?;
        Ok(PreparedAtomicState {
            temp: Some(TempFile::write_and_sync(path, &bytes, 0o600)?),
            expected,
        })
    }

    #[cfg(test)]
    pub(crate) fn canonical_bytes(&self) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        native_state_bytes(self)
    }

    #[cfg(test)]
    pub(crate) fn validate_native_bytes(bytes: &[u8]) -> Result<Self, Box<dyn std::error::Error>> {
        parse_native_state(bytes)
    }

    /// `source_fingerprint` is the event source's fingerprint for this scan
    /// (see [`ScanSourceFingerprints`]).
    pub(crate) fn should_emit(
        &mut self,
        source_fingerprint: String,
        event: &Event,
        routine_evidence_rules: &BTreeSet<String>,
    ) -> bool {
        self.should_emit_detection(source_fingerprint, event, routine_evidence_rules, None)
    }

    /// [`Self::should_emit`] for an event that may be a detection; `matches`
    /// then identifies every match behind it, shown or not.
    pub(crate) fn should_emit_detection(
        &mut self,
        source_fingerprint: String,
        event: &Event,
        routine_evidence_rules: &BTreeSet<String>,
        matches: Option<&DetectionMatches>,
    ) -> bool {
        // Summaries must not re-emit when only evidence or event time changed.
        // Activities and other non-detection events still hash every evidence
        // item through `detection_fingerprint`, except that canonical process
        // correlations omit their regenerated supporting Event3 links.
        // Detections use a posture fingerprint plus evidence not known to be
        // routine low-severity activity.
        if event.event_type == "session_risk_summary" {
            return self.should_emit_session_risk_summary(source_fingerprint, event);
        }
        if event.event_type == "detection" {
            let new = self.is_new_detection(
                source_fingerprint.clone(),
                event,
                routine_evidence_rules,
                matches,
            );
            let Some(matches) = matches else {
                return new;
            };
            let content = detection_content(event, &source_fingerprint, routine_evidence_rules);
            let other_matches = self.shows_other_matches(&content, matches, routine_evidence_rules);
            let said = reported::Said::of(event, &source_fingerprint, matches);
            if !new {
                // The same command can have run again in the place of the first.
                let again =
                    other_matches && self.shows_unreported(&said, matches, routine_evidence_rules);
                if again {
                    self.record_reported(&said);
                }
                return again;
            }
            let known = self.was_reported(&said);
            if known {
                self.record_held_back(&content);
            } else {
                self.record_reported(&said);
            }
            return !known;
        }
        if let Some(posture) = process_correlation_emission_fingerprint(event, &source_fingerprint)
        {
            return self.should_emit_posture(
                source_fingerprint,
                event,
                "process_correlation_emission",
                &posture,
            );
        }
        let fingerprint = detection_fingerprint(event, &source_fingerprint);
        if self.seen_detection_fingerprints.contains(&fingerprint) {
            return false;
        }
        self.seen_source_fingerprints.insert(source_fingerprint);
        self.seen_detection_fingerprints.insert(fingerprint);
        true
    }

    /// Records the damage the event names, and whether it is news for its source:
    /// a kind it did not have, or as [`Self::units_are_news`] says. `notice`
    /// identifies the event without them.
    fn is_new_damage(&mut self, event: &Event, notice: &str, unevaluated: &Unevaluated) -> bool {
        if unevaluated.damaged == DistinctUnits::default() {
            return false;
        }
        let mut news = false;
        for evidence in &event.evidence {
            if evidence.field == DAMAGE_FIELD {
                let kind = &evidence.redacted_value;
                let key = format!("telltale:damage_v1\0{notice}\0{kind}");
                news |= self
                    .seen_detection_fingerprints
                    .insert(hex::encode(Sha256::digest(key)));
            }
        }
        let (sessions, units) = (&unevaluated.damaged_sessions, &unevaluated.damaged);
        self.units_are_news(&format!("damage:{notice}"), sessions, units) | news
    }

    /// Whether it is news that a source failed by what it holds: it did not before,
    /// or it was read since ([`Self::clear_source_failures`]), or what stays unread
    /// grew as [`Self::units_are_news`] says. Another failure of the source, such as
    /// by a lock, or one that an older release told, does not count as one before.
    pub(crate) fn should_emit_failure(
        &mut self,
        source: &Source,
        source_fingerprint: &str,
        event: &Event,
        unread: u64,
    ) -> bool {
        let mut uncounted = event.clone();
        uncounted
            .evidence
            .retain(|evidence| evidence.field != UNREAD_FIELD);
        let notice = detection_fingerprint(&uncounted, source_fingerprint);
        let mark = format!("{}{notice}", source_failure_prefix(source));
        let new = self.seen_detection_fingerprints.insert(mark);
        let identity = UnitIdentity {
            salt: self.unit_salt(),
            positions: None,
        };
        let mut records = DistinctUnits::default();
        for record in 0..unread.min(Unevaluated::MAX_UNNAMED) {
            records.insert(identity.of(None, "", record));
        }
        let notice = format!("failure:{notice}");
        self.units_are_news(&notice, &BTreeSet::new(), &records) | new
    }

    /// The source was read: that it fails is news again.
    pub(crate) fn clear_source_failures(&mut self, source: &Source) {
        let prefix = source_failure_prefix(source);
        while let Some(mark) = key_from(&self.seen_detection_fingerprints, &prefix) {
            self.seen_detection_fingerprints.remove(&mark);
            self.forget_units(&format!("failure:{}", &mark[prefix.len()..]));
        }
    }

    /// Whether a detection that is not to be emitted is one that was held back, in
    /// this scan or before. It is news once a delivery is given up.
    pub(crate) fn is_held_back(
        &self,
        source_fingerprint: &str,
        event: &Event,
        routine_evidence_rules: &BTreeSet<String>,
    ) -> bool {
        let content = detection_content(event, source_fingerprint, routine_evidence_rules);
        self.was_held_back(&content)
    }

    /// Whether no detection of the same content was seen.
    fn is_new_detection(
        &mut self,
        source_fingerprint: String,
        event: &Event,
        routine_evidence_rules: &BTreeSet<String>,
        matches: Option<&DetectionMatches>,
    ) -> bool {
        // What it shows identifies a detection. One that lost evidence which
        // is not routine is identified by all of its matches instead: a new
        // match emits it again whether shown or not, and showing others does
        // not. Both kinds record their matches, so that a detection which
        // starts or stops showing all of them is not a new one. An event cut
        // to its size records nothing about the matches it does not show.
        let every_match = matches.and_then(|matches| {
            detection_matches_fingerprint(
                event,
                &source_fingerprint,
                routine_evidence_rules,
                matches,
            )
        });
        let hides = event.evidence.iter().any(|evidence| {
            evidence.field == EVIDENCE_OMITTED_FIELD
                && rule_reemits(evidence.rule_id.as_deref(), routine_evidence_rules)
        });
        let (hidden, shown) = ("detection_matches_limited", "detection_matches_shown");
        if let Some(every_match) = &every_match
            && hides
            && matches.is_some_and(|matches| matches.limited)
        {
            let known = self.has_posture(&source_fingerprint, event, shown, every_match);
            return self.should_emit_posture(source_fingerprint, event, hidden, every_match)
                && !known;
        }
        let posture =
            detection_emission_fingerprint(event, &source_fingerprint, routine_evidence_rules);
        let known = every_match.is_some_and(|every_match| {
            if !hides {
                self.should_emit_posture(source_fingerprint.clone(), event, shown, &every_match);
            }
            self.has_posture(&source_fingerprint, event, hidden, &every_match)
        });
        self.should_emit_posture(source_fingerprint, event, "detection_emission", &posture)
            && !known
    }

    /// Records a `session_risk_summary` fingerprint that ignores evidence and
    /// event time. Backfill callers must skip this, as they do for
    /// [`Self::should_emit`].
    pub(crate) fn should_emit_session_risk_summary(
        &mut self,
        source_fingerprint: String,
        event: &Event,
    ) -> bool {
        debug_assert_eq!(event.event_type, "session_risk_summary");
        let posture = session_risk_summary_fingerprint(event, &source_fingerprint);
        self.should_emit_posture(source_fingerprint, event, "session_risk_summary", &posture)
    }

    /// The salt of the units of this state, which gets one with its first unit.
    pub(crate) fn unit_salt(&mut self) -> UnitSalt {
        const PREFIX: &str = "telltale:unit_salt_v1:";
        let seen = &mut self.seen_detection_fingerprints;
        let key = key_from(seen, PREFIX).unwrap_or_else(|| {
            let key = format!("{PREFIX}{}", uuid::Uuid::new_v4().simple());
            seen.insert(key.clone());
            key
        });
        UnitSalt(key[PREFIX.len()..].to_owned())
    }

    /// The sessions of one notice that [`Self::units_are_news`] tells apart.
    const MAX_REPORTED_SESSIONS: usize = 256;

    /// Whether units that a scan reports in one event are news: in a session that had
    /// none so far, or with those of the scans before as many as the next power of
    /// two. A source that goes on growing is then reported again, but not each time.
    /// Of very many sessions only the first are told apart, and for the others the
    /// number of units decides.
    ///
    /// `notice` is any text that tells what is reported, and of which source, without
    /// a count. The state holds one entry for its units and a limited number for its
    /// sessions, however many scans there are. Without units there is no news.
    pub(crate) fn units_are_news(
        &mut self,
        notice: &str,
        sessions: &BTreeSet<Option<String>>,
        units: &DistinctUnits,
    ) -> bool {
        if units.0.is_empty() {
            return false;
        }
        // Keys are found by what they start with, so no notice may start another.
        let notice = hex::encode(Sha256::digest(notice));
        let seen = &mut self.seen_detection_fingerprints;
        let mut news = false;
        let prefix = format!("telltale:reported_session_v1:{notice}:");
        let known = seen.range(prefix.clone()..);
        let mut known = known.take_while(|key| key.starts_with(&prefix)).count();
        for session in sessions {
            let session = known_session(session.as_deref());
            if known >= Self::MAX_REPORTED_SESSIONS {
                break;
            }
            let mut hasher = Sha256::new();
            // One byte tells units without a session from an empty ID.
            hasher.update([u8::from(session.is_some())]);
            hasher.update(session.unwrap_or_default());
            if seen.insert(format!("{prefix}{}", hex::encode(hasher.finalize()))) {
                known += 1;
                news = true;
            }
        }
        // One key, for the units of all scans.
        let prefix = format!("telltale:reported_units_v1:{notice}:");
        let known = key_from(seen, &prefix);
        let mut before = DistinctUnits::default();
        if let Some(known) = &known {
            before.add_written(&known[prefix.len()..]);
        }
        let mut all = units.clone();
        all.add_written(&before.written());
        news |= known.is_none() || all.count().max(1).ilog2() > before.count().max(1).ilog2();
        if all != before || known.is_none() {
            known.inspect(|known| _ = seen.remove(known));
            seen.insert(format!("{prefix}{}", all.written()));
        }
        news
    }

    /// Units of `notice` are news again as if there had been none.
    fn forget_units(&mut self, notice: &str) {
        let notice = hex::encode(Sha256::digest(notice));
        let prefix = format!("telltale:reported_units_v1:{notice}:");
        let seen = &mut self.seen_detection_fingerprints;
        key_from(seen, &prefix).inspect(|key| _ = seen.remove(key));
    }

    /// Whether the units a source had no evaluation work left for, or that were
    /// evaluated with values replaced, are news ([`Self::units_are_news`]).
    /// Sessions left out whole are news when no scan before has read all of them.
    /// Damaged units are news as [`Self::is_new_damage`] says. That the end of the
    /// source is missing is news once for each reason, and so are, together, other
    /// units the event stands for.
    pub(crate) fn should_emit_unevaluated(
        &mut self,
        source_fingerprint: String,
        event: &Event,
        unevaluated: &Unevaluated,
    ) -> bool {
        let mut uncounted = event.clone();
        uncounted.evidence.retain(|evidence| {
            let field = evidence.field.as_str();
            !Unevaluated::FIELDS.contains(&field) && field != MISSING_END_FIELD
        });
        let notice = detection_fingerprint(&uncounted, &source_fingerprint);
        let mut news = self.is_new_damage(event, &notice, unevaluated);
        news |= self.units_are_news(&notice, &unevaluated.sessions, &unevaluated.seen);
        let seen = &mut self.seen_detection_fingerprints;
        for evidence in &event.evidence {
            if evidence.field == MISSING_END_FIELD {
                let reason = &evidence.redacted_value;
                let key = format!("telltale:missing_end_v1\0{notice}\0{reason}");
                news |= seen.insert(hex::encode(Sha256::digest(key)));
            }
        }
        if unevaluated.sessions_left_out.count() > 0 {
            // One key, for how far the source was read by the last such scan.
            let read = format!("telltale:unevaluated_sessions_read_v1:{notice}:");
            let known = key_from(seen, &read);
            news |= known.as_ref().is_none_or(|known| {
                let mark = &known[read.len()..];
                unevaluated.sessions_left_out.has_unread_since(mark)
            });
            known.inspect(|known| _ = seen.remove(known));
            seen.insert(format!("{read}{}", unevaluated.sessions_left_out.mark()));
        }
        if unevaluated.others {
            news |= seen.insert(notice);
        }
        news
    }

    fn has_posture(
        &self,
        source_fingerprint: &str,
        event: &Event,
        kind: &str,
        posture: &str,
    ) -> bool {
        let (_, classified) = posture_prefixes(source_fingerprint, event, kind);
        self.seen_detection_fingerprints
            .contains(&format!("{classified}{posture}"))
    }

    fn should_emit_posture(
        &mut self,
        source_fingerprint: String,
        event: &Event,
        kind: &str,
        posture: &str,
    ) -> bool {
        // Legacy keys omitted classification. Learn exact historical events
        // only while all learned classifications for this posture agree. Once
        // classification changes, legacy evidence can never hide that change.
        let (prefix, classified) = posture_prefixes(&source_fingerprint, event, kind);
        let fingerprint = format!("{classified}{posture}");
        if self.seen_detection_fingerprints.contains(&fingerprint) {
            return false;
        }
        let classification_changed = self
            .seen_detection_fingerprints
            .range(prefix.clone()..)
            .take_while(|key| key.starts_with(&prefix))
            .any(|key| !key.starts_with(&classified));
        let legacy_seen = !classification_changed
            && self
                .seen_detection_fingerprints
                .contains(&detection_fingerprint(event, &source_fingerprint));
        self.seen_source_fingerprints.insert(source_fingerprint);
        self.seen_detection_fingerprints.insert(fingerprint);
        !legacy_seen
    }

    /// Records that a full scan saw `client` lose every source. True when the
    /// outage is new: it stays recorded, and quiet, until a full scan sees the
    /// client process a source successfully, so a recurrence after recovery
    /// alerts again.
    pub(crate) fn enter_source_outage(&mut self, client: &str) -> bool {
        self.seen_detection_fingerprints
            .insert(source_outage_fingerprint(client))
    }

    pub(crate) fn clear_source_outage(&mut self, client: &str) {
        self.seen_detection_fingerprints
            .remove(&source_outage_fingerprint(client));
    }

    /// Records that a scan found an artifact of a retired harness format.
    /// True when that episode is new: it stays recorded, and quiet, until a
    /// scan that looked at every source of the client finds none.
    pub(crate) fn enter_unsupported_format(&mut self, client: &str, format: &str) -> bool {
        self.seen_detection_fingerprints
            .insert(unsupported_format_fingerprint(client, format))
    }

    pub(crate) fn clear_unsupported_format(&mut self, client: &str, format: &str) {
        self.seen_detection_fingerprints
            .remove(&unsupported_format_fingerprint(client, format));
    }

    /// Records that a durable full scan saw the pre-dedup `scanner_error` count
    /// above the threshold. True when that crossing is new: it stays recorded,
    /// and quiet, until a durable full scan is at or below the threshold, so a
    /// later rise while still above does not alert again.
    pub(crate) fn enter_scanner_error_threshold(&mut self) -> bool {
        self.seen_detection_fingerprints
            .insert(scanner_error_threshold_fingerprint())
    }

    pub(crate) fn clear_scanner_error_threshold(&mut self) {
        self.seen_detection_fingerprints
            .remove(&scanner_error_threshold_fingerprint());
    }

    #[cfg(test)]
    pub(crate) fn scanner_error_threshold_latched(&self) -> bool {
        self.seen_detection_fingerprints
            .contains(&scanner_error_threshold_fingerprint())
    }

    /// When a scan with the liveness heartbeat enabled last emitted a health
    /// event, in Unix milliseconds. A marker that does not parse reads as none,
    /// so a damaged value makes the heartbeat due rather than silent.
    pub(crate) fn last_health_heartbeat_unix_ms(&self) -> Option<u64> {
        self.seen_detection_fingerprints
            .range(HEALTH_HEARTBEAT_PREFIX.to_string()..)
            .take_while(|key| key.starts_with(HEALTH_HEARTBEAT_PREFIX))
            .filter_map(|key| key.strip_prefix(HEALTH_HEARTBEAT_PREFIX)?.parse().ok())
            .max()
    }

    /// Replaces the heartbeat marker with `unix_ms`.
    pub(crate) fn record_health_heartbeat(&mut self, unix_ms: u64) {
        self.seen_detection_fingerprints
            .retain(|key| !key.starts_with(HEALTH_HEARTBEAT_PREFIX));
        self.seen_detection_fingerprints
            .insert(format!("{HEALTH_HEARTBEAT_PREFIX}{unix_ms}"));
    }

    #[cfg(test)]
    fn replace_baseline_snapshots(&mut self, snapshots: Vec<BaselineSummary>) {
        self.baseline_snapshots = BaselineSnapshotStore {
            schema_version: BASELINE_STATE_VERSION,
            snapshots: snapshots
                .into_iter()
                .map(|mut snapshot| {
                    snapshot
                        .hash_network_hosts_for_state()
                        .expect("test baseline");
                    (baseline_snapshot_id(&snapshot.key), snapshot)
                })
                .collect(),
        };
    }

    pub(crate) fn record_baseline_source_contribution(
        &mut self,
        source: &Source,
        source_fingerprint: String,
        snapshots: Vec<BaselineSummary>,
    ) -> Result<(), crate::scoring::RiskAccountingError> {
        let snapshots = snapshots
            .into_iter()
            .map(|mut snapshot| {
                snapshot.hash_network_hosts_for_state()?;
                Ok((baseline_snapshot_id(&snapshot.key), snapshot))
            })
            .collect::<Result<BTreeMap<_, _>, crate::scoring::RiskAccountingError>>()?;
        self.baseline_source_contributions.insert(
            source_observation_key(source),
            BaselineSourceContribution {
                client: source.client.as_str().to_string(),
                source_id: source.source_id.clone(),
                source_instance_id: source_instance_id(source),
                source_fingerprint,
                snapshots,
            },
        );
        Ok(())
    }

    /// Drops the contributions of source identities the registry no longer
    /// has, for `clients` (every client when empty). Only an explicit baseline
    /// rebuild calls this: loading and ordinary scans never prune state.
    pub(crate) fn drop_retired_baseline_source_contributions(&mut self, clients: &[ClientId]) {
        self.baseline_source_contributions
            .retain(|_, contribution| {
                let client = ClientId::from_name(&contribution.client);
                let in_scope = clients.is_empty() || client.is_some_and(|id| clients.contains(&id));
                !in_scope
                    || client
                        .and_then(|id| NativeSource::lookup(id, &contribution.source_id))
                        .is_some()
            });
    }

    pub(crate) fn rebuild_baseline_snapshots_from_source_contributions(
        &mut self,
    ) -> Result<(), crate::scoring::RiskAccountingError> {
        let mut staged = BaselineSnapshotStore::default();
        let snapshots = self
            .baseline_source_contributions
            .values()
            .flat_map(|contribution| contribution.snapshots.values().cloned());
        for snapshot in snapshots {
            let id = baseline_snapshot_id(&snapshot.key);
            if let Some(existing) = staged.snapshots.get_mut(&id) {
                existing.checked_merge_from(snapshot)?;
            } else {
                staged.snapshots.insert(id, snapshot);
            }
        }
        self.baseline_snapshots = staged;
        Ok(())
    }

    #[cfg(test)]
    fn baseline_snapshot(&self, key: &BaselineKey) -> Option<&BaselineSummary> {
        self.baseline_snapshots
            .snapshots
            .get(&baseline_snapshot_id(key))
            .filter(|snapshot| &snapshot.key == key)
    }

    /// `first_run` means no scan has saved state yet. Empty observations do
    /// not show that: an earlier scan may have found no sources.
    pub(crate) fn source_inventory_change_summary(
        &self,
        current_sources: &[Source],
        first_run: bool,
    ) -> SourceInventoryChangeSummary {
        let previous_keys = self
            .source_observations
            .keys()
            .cloned()
            .collect::<BTreeSet<_>>();
        let current_keys = current_sources
            .iter()
            .map(source_observation_key)
            .collect::<BTreeSet<_>>();
        let added = current_keys
            .difference(&previous_keys)
            .cloned()
            .collect::<Vec<_>>();
        let removed = previous_keys
            .difference(&current_keys)
            .cloned()
            .collect::<Vec<_>>();
        let unchanged = current_keys.intersection(&previous_keys).count();
        let mut hasher = Sha256::new();
        for key in &added {
            hasher.update(b"added:");
            hasher.update(key.as_bytes());
            hasher.update(b"\n");
        }
        for key in &removed {
            hasher.update(b"removed:");
            hasher.update(key.as_bytes());
            hasher.update(b"\n");
        }

        SourceInventoryChangeSummary {
            baseline: first_run,
            added: added.len() as u32,
            removed: removed.len() as u32,
            unchanged: unchanged as u32,
            hash: hex::encode(hasher.finalize()),
        }
    }

    pub(crate) fn observe_sources(&mut self, sources: &[Source], observed_at_unix_ms: u64) {
        for source in sources {
            self.source_observations.insert(
                source_observation_key(source),
                SourceObservation {
                    client: source.client.as_str().to_string(),
                    source_id: source.source_id.clone(),
                    source_instance_id: source_instance_id(source),
                    last_seen_unix_ms: observed_at_unix_ms,
                },
            );
        }
    }

    /// Whether a scan of every source told which there are, and found any.
    pub(crate) fn has_inventory(&self) -> bool {
        !self.source_observations.is_empty()
    }

    pub(crate) fn has_observed(&self, source: &Source) -> bool {
        self.source_observations
            .contains_key(&source_observation_key(source))
    }

    pub(crate) fn replace_source_observations(
        &mut self,
        sources: &[Source],
        observed_at_unix_ms: u64,
    ) {
        self.source_observations.clear();
        self.observe_sources(sources, observed_at_unix_ms);
    }

    pub(crate) fn sqlite_ingestion_cursor_time_updated(
        &self,
        source: &Source,
        table: &str,
    ) -> Option<i64> {
        self.sqlite_ingestion_cursors
            .get(&sqlite_ingestion_cursor_key(source, table))
            .map(|cursor| cursor.last_time_updated)
    }

    /// Whether some source was left in the middle of its backlog. Backlogs
    /// are read oldest first, so its newest activity is not evaluated yet.
    pub(crate) fn has_unfinished_backlog(&self) -> bool {
        self.sqlite_ingestion_cursors
            .values()
            .any(|cursor| cursor.draining)
    }

    /// [`Self::has_unfinished_backlog`] for one source.
    pub(crate) fn source_backlog_unfinished(&self, source: &Source) -> bool {
        telltale_sources::acquisition::resume_descriptor(source).is_some_and(|descriptor| {
            descriptor.streams().iter().any(|stream| {
                self.sqlite_ingestion_cursors
                    .get(&sqlite_ingestion_cursor_key(source, stream))
                    .is_some_and(|cursor| cursor.draining)
            })
        })
    }

    /// Whether a saved position of `source` is ahead of `now_unix_ms`, by
    /// `ResumeDescriptor::is_ahead_of`.
    pub(crate) fn source_position_ahead_of(&self, source: &Source, now_unix_ms: u64) -> bool {
        telltale_sources::acquisition::resume_descriptor(source).is_some_and(|descriptor| {
            descriptor.windowed_streams().iter().any(|stream| {
                self.sqlite_ingestion_cursor_time_updated(source, stream)
                    .is_some_and(|checkpoint| {
                        descriptor.is_ahead_of(stream, checkpoint, now_unix_ms)
                    })
            })
        })
    }

    /// [`Self::source_position_ahead_of`] for any source.
    pub(crate) fn has_position_ahead_of(&self, now_unix_ms: u64) -> bool {
        use telltale_sources::acquisition::RESUMABLE_SOURCES;
        self.sqlite_ingestion_cursors.values().any(|cursor| {
            RESUMABLE_SOURCES.iter().any(|descriptor| {
                cursor.client == descriptor.client().as_str()
                    && cursor.source_id == descriptor.source_id()
                    && descriptor.is_ahead_of(&cursor.table, cursor.last_time_updated, now_unix_ms)
            })
        })
    }

    pub(crate) fn sqlite_ingestion_continue_after(
        &self,
        source: &Source,
        table: &str,
    ) -> Option<i64> {
        self.sqlite_ingestion_cursors
            .get(&sqlite_ingestion_cursor_key(source, table))
            .and_then(|cursor| cursor.continue_after_time_updated)
    }

    /// The clock of the scan that stored this position, from before it read.
    pub(crate) fn sqlite_ingestion_observed_at(&self, source: &Source, table: &str) -> Option<u64> {
        self.sqlite_ingestion_cursors
            .get(&sqlite_ingestion_cursor_key(source, table))
            .map(|cursor| cursor.observed_at_unix_ms)
    }

    pub(crate) fn observe_sqlite_ingestion_cursor(
        &mut self,
        source: &Source,
        table: &str,
        last_time_updated: i64,
        observed_at_unix_ms: u64,
    ) {
        let last_time_updated =
            self.take_over_checkpoint(source, table, last_time_updated, |prior| {
                prior.last_time_updated
            });
        self.insert_sqlite_ingestion_cursor(
            source,
            table,
            last_time_updated,
            observed_at_unix_ms,
            None,
        );
    }

    /// Record both the raw cut for strict continuation and a monotone checkpoint. One
    /// that was ahead of the scan that stored it goes back to that scan: below its
    /// overlap the next scan leaves out messages without parts, and those written since
    /// may lie after the cut.
    pub(crate) fn observe_sqlite_ingestion_drain(
        &mut self,
        source: &Source,
        table: &str,
        last_time_updated: i64,
        observed_at_unix_ms: u64,
    ) {
        let cut = last_time_updated;
        let last_time_updated =
            self.take_over_checkpoint(source, table, last_time_updated, |prior| {
                let scanned = i64::try_from(prior.observed_at_unix_ms).unwrap_or(i64::MAX);
                prior.last_time_updated.min(scanned)
            });
        self.insert_sqlite_ingestion_cursor(
            source,
            table,
            last_time_updated,
            observed_at_unix_ms,
            Some(cut),
        );
    }

    /// The monotone checkpoint of a stream that moves to `last_time_updated`, where
    /// `checkpoint_of` gives that of a stored position.
    /// A stream that supersedes others starts from their checkpoint, and
    /// their cursors end with it. One that already has a checkpoint keeps to
    /// it: a release that does not know the stream moved the others since, and
    /// may have skipped what this stream has yet to read.
    fn take_over_checkpoint(
        &mut self,
        source: &Source,
        table: &str,
        last_time_updated: i64,
        checkpoint_of: impl Fn(&SqliteIngestionCursor) -> i64,
    ) -> i64 {
        let superseded = telltale_sources::acquisition::resume_descriptor(source)
            .map_or(&[][..], |descriptor| descriptor.superseded_by(table));
        let own = self
            .sqlite_ingestion_cursors
            .get(&sqlite_ingestion_cursor_key(source, table));
        let own = own.map(&checkpoint_of);
        let mut checkpoint = own.map_or(last_time_updated, |prior| prior.max(last_time_updated));
        for stream in superseded {
            let key = sqlite_ingestion_cursor_key(source, stream);
            if let Some(prior) = self.sqlite_ingestion_cursors.remove(&key)
                && own.is_none()
            {
                checkpoint = checkpoint.max(checkpoint_of(&prior));
            }
        }
        checkpoint
    }

    fn insert_sqlite_ingestion_cursor(
        &mut self,
        source: &Source,
        table: &str,
        last_time_updated: i64,
        observed_at_unix_ms: u64,
        continue_after_time_updated: Option<i64>,
    ) {
        self.sqlite_ingestion_cursors.insert(
            sqlite_ingestion_cursor_key(source, table),
            SqliteIngestionCursor {
                client: source.client.as_str().to_string(),
                source_id: source.source_id.clone(),
                source_instance_id: source_instance_id(source),
                table: table.to_string(),
                last_time_updated,
                observed_at_unix_ms,
                draining: continue_after_time_updated.is_some(),
                continue_after_time_updated,
            },
        );
    }
}

pub(crate) struct PreparedAtomicState {
    temp: Option<TempFile>,
    expected: Option<FileInfo>,
}

impl PreparedAtomicState {
    pub(crate) fn install_replace(
        mut self,
        destination: &Path,
    ) -> Result<(), Box<dyn std::error::Error>> {
        atomic_replace(
            self.temp.take().ok_or("state temporary already consumed")?,
            destination,
            self.expected,
        )
    }
}

pub(crate) struct StateLock {
    _lock: SidecarLock,
}

impl StateLock {
    pub(crate) fn acquire(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self {
            _lock: SidecarLock::acquire(path)?,
        })
    }

    /// Remove the temporary files that a killed writer of this state left. No other
    /// writer has one now. What cannot be removed is only told: the scan goes on.
    pub(crate) fn remove_abandoned_temp_files(&self, path: &Path) {
        static TOLD: std::sync::Once = std::sync::Once::new();
        let removed = self
            .verify_lock()
            .and_then(|()| remove_abandoned_temp_files(path));
        if let Err(error) = removed {
            TOLD.call_once(|| {
                let warning =
                    format!("warning: could not remove old temporary state files: {error}");
                eprintln!(
                    "{}",
                    PrivacySanitizer::sanitize(SanitizationContext::Diagnostic, &warning)
                );
            });
        }
    }

    pub(crate) fn verify(&self) -> Result<(), Box<dyn std::error::Error>> {
        self._lock.verify()
    }

    pub(crate) fn verify_lock(&self) -> Result<(), Box<dyn std::error::Error>> {
        self._lock.verify_lock()
    }
}

#[derive(Serialize)]
struct NativeState<'a> {
    state_schema_version: &'static str,
    #[serde(flatten)]
    state: &'a ScanState,
}

fn native_state_bytes(state: &ScanState) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut bytes = serde_json::to_vec_pretty(&NativeState {
        state_schema_version: STATE_SCHEMA_VERSION,
        state,
    })?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn is_missing(path: &Path) -> Result<bool, Box<dyn std::error::Error>> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error.into()),
    }
}

fn parse_native_state(bytes: &[u8]) -> Result<ScanState, Box<dyn std::error::Error>> {
    let value = parse_json(bytes)?;
    let object = value.as_object().ok_or(INVALID_STATE)?;
    let mut native_fields = vec!["state_schema_version"];
    native_fields.extend_from_slice(state_field_names());
    validate_fields(object, &native_fields)?;
    if object.get("state_schema_version").is_none() {
        if state_field_names()
            .iter()
            .any(|field| object.contains_key(*field))
        {
            return Err(OLDER_STATE.into());
        }
        return Err(INVALID_STATE.into());
    }
    if object.get("state_schema_version") != Some(&Value::String(STATE_SCHEMA_VERSION.into())) {
        return Err(INVALID_STATE.into());
    }
    for field in state_field_names() {
        if !object.contains_key(*field) {
            return Err(INVALID_STATE.into());
        }
    }
    if matches!(
        value["baseline_snapshots"]["schema_version"].as_u64(),
        Some(1 | 2)
    ) {
        return Err(OLDER_STATE.into());
    }
    validate_state_families(&value)?;
    let mut state_object = object.clone();
    state_object.remove("state_schema_version");
    let state: ScanState =
        serde_json::from_value(Value::Object(state_object)).map_err(|_| INVALID_STATE)?;
    if has_raw_network_hosts(&state)
        || state.baseline_snapshots.schema_version != BASELINE_STATE_VERSION
    {
        return Err(INVALID_STATE.into());
    }
    Ok(state)
}

fn state_field_names() -> &'static [&'static str] {
    &[
        "seen_source_fingerprints",
        "seen_detection_fingerprints",
        "baseline_snapshots",
        "baseline_source_contributions",
        "source_observations",
        "sqlite_ingestion_cursors",
        "install_inventory",
    ]
}

fn validate_state_families(value: &Value) -> Result<(), Box<dyn std::error::Error>> {
    let object = value.as_object().ok_or(INVALID_STATE)?;
    if let Some(value) = object.get("baseline_snapshots") {
        validate_object(value, &["schema_version", "snapshots"])?;
        require_fields(value, &["schema_version", "snapshots"])?;
        let baseline = value.as_object().ok_or(INVALID_STATE)?;
        if let Some(version) = baseline.get("schema_version")
            && !matches!(
                version,
                Value::Number(number) if number.as_u64() == Some(u64::from(BASELINE_STATE_VERSION))
            )
        {
            return Err(INVALID_STATE.into());
        }
        if let Some(snapshots) = baseline.get("snapshots") {
            validate_map_values(snapshots, validate_baseline_summary)?;
        }
    }
    if let Some(value) = object.get("baseline_source_contributions") {
        validate_map_values(value, validate_baseline_contribution)?;
    }
    if let Some(value) = object.get("source_observations") {
        validate_map_values(value, |value| {
            validate_object(
                value,
                &[
                    "client",
                    "source_id",
                    "source_instance_id",
                    "last_seen_unix_ms",
                ],
            )?;
            require_fields(
                value,
                &[
                    "client",
                    "source_id",
                    "source_instance_id",
                    "last_seen_unix_ms",
                ],
            )?;
            Ok(())
        })?;
    }
    if let Some(value) = object.get("sqlite_ingestion_cursors") {
        validate_map_values(value, |value| {
            validate_object(
                value,
                &[
                    "client",
                    "source_id",
                    "source_instance_id",
                    "table",
                    "last_time_updated",
                    "observed_at_unix_ms",
                    "draining",
                    "continue_after_time_updated",
                ],
            )?;
            if let Some(cut) = value.get("continue_after_time_updated") {
                let valid = cut
                    .as_i64()
                    .zip(value["last_time_updated"].as_i64())
                    .is_some_and(|(cut, checkpoint)| cut <= checkpoint);
                // Only a resumable source's windowed stream continues after a cut.
                let windowed =
                    telltale_sources::acquisition::RESUMABLE_SOURCES
                        .iter()
                        .any(|source| {
                            value["client"] == source.client().as_str()
                                && value["source_id"] == source.source_id()
                                && source
                                    .windowed_streams()
                                    .iter()
                                    .any(|stream| value["table"] == *stream)
                        });
                if !valid || value["draining"] != true || !windowed {
                    return Err(INVALID_STATE.into());
                }
            }
            require_fields(
                value,
                &[
                    "client",
                    "source_id",
                    "source_instance_id",
                    "table",
                    "last_time_updated",
                    "observed_at_unix_ms",
                ],
            )?;
            Ok(())
        })?;
    }
    if let Some(value) = object.get("install_inventory")
        && !value.is_null()
    {
        validate_object(value, &["observed_at_unix_ms", "hash", "agents"])?;
        require_fields(value, &["observed_at_unix_ms", "hash", "agents"])?;
        let inventory = value.as_object().ok_or(INVALID_STATE)?;
        if let Some(agents) = inventory.get("agents") {
            let agents = agents.as_array().ok_or(INVALID_STATE)?;
            for agent in agents {
                validate_object(agent, &["agent", "installed", "confidence", "signals"])?;
                require_fields(agent, &["agent", "installed", "confidence", "signals"])?;
                let agent = agent.as_object().ok_or(INVALID_STATE)?;
                let signals = agent.get("signals").ok_or(INVALID_STATE)?;
                let signals = signals.as_array().ok_or(INVALID_STATE)?;
                for signal in signals {
                    validate_object(signal, &["kind", "name", "present", "path_hash"])?;
                    require_fields(signal, &["kind", "name", "present", "path_hash"])?;
                }
            }
        }
    }
    Ok(())
}

fn validate_baseline_contribution(value: &Value) -> Result<(), Box<dyn std::error::Error>> {
    validate_object(
        value,
        &[
            "client",
            "source_id",
            "source_instance_id",
            "source_fingerprint",
            "snapshots",
        ],
    )?;
    require_fields(
        value,
        &[
            "client",
            "source_id",
            "source_instance_id",
            "source_fingerprint",
            "snapshots",
        ],
    )?;
    let object = value.as_object().ok_or(INVALID_STATE)?;
    if let Some(snapshots) = object.get("snapshots") {
        validate_map_values(snapshots, validate_baseline_summary)?;
    }
    Ok(())
}

fn validate_baseline_summary(value: &Value) -> Result<(), Box<dyn std::error::Error>> {
    validate_object(
        value,
        &[
            "key",
            "observations",
            "tool_call_counts",
            "path_class_counts",
            "network_host_counts",
        ],
    )?;
    require_fields(
        value,
        &[
            "key",
            "observations",
            "tool_call_counts",
            "path_class_counts",
            "network_host_counts",
        ],
    )?;
    let object = value.as_object().ok_or(INVALID_STATE)?;
    validate_object(
        object.get("key").ok_or(INVALID_STATE)?,
        &["client", "agent", "model", "provider"],
    )?;
    require_fields(
        object.get("key").ok_or(INVALID_STATE)?,
        &["client", "agent", "model", "provider"],
    )?;
    validate_object(
        object.get("observations").ok_or(INVALID_STATE)?,
        &[
            "records",
            "user_messages",
            "assistant_messages",
            "tool_calls",
            "tool_results",
            "session_meta",
            "other",
        ],
    )?;
    require_fields(
        object.get("observations").ok_or(INVALID_STATE)?,
        &[
            "records",
            "user_messages",
            "assistant_messages",
            "tool_calls",
            "tool_results",
            "session_meta",
            "other",
        ],
    )?;
    for field in [
        "tool_call_counts",
        "path_class_counts",
        "network_host_counts",
    ] {
        if !object.get(field).is_some_and(Value::is_object) {
            return Err(INVALID_STATE.into());
        }
    }
    let hosts = object
        .get("network_host_counts")
        .and_then(Value::as_object)
        .ok_or(INVALID_STATE)?;
    if hosts.keys().any(|host| !valid_host_hash(host)) {
        return Err(INVALID_STATE.into());
    }
    Ok(())
}

fn validate_map_values(
    value: &Value,
    validate: impl Fn(&Value) -> Result<(), Box<dyn std::error::Error>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let map = value.as_object().ok_or(INVALID_STATE)?;
    for value in map.values() {
        validate(value)?;
    }
    Ok(())
}

fn validate_object(value: &Value, fields: &[&str]) -> Result<(), Box<dyn std::error::Error>> {
    let object = value.as_object().ok_or(INVALID_STATE)?;
    validate_fields(object, fields)
}

fn require_fields(value: &Value, fields: &[&str]) -> Result<(), Box<dyn std::error::Error>> {
    let object = value.as_object().ok_or(INVALID_STATE)?;
    if fields.iter().all(|field| object.contains_key(*field)) {
        Ok(())
    } else {
        Err(INVALID_STATE.into())
    }
}

fn valid_host_hash(value: &str) -> bool {
    value
        .strip_prefix(crate::baseline::BASELINE_HOST_HASH_PREFIX)
        .is_some_and(is_canonical_sha256_hex)
}

fn validate_fields(
    object: &serde_json::Map<String, Value>,
    fields: &[&str],
) -> Result<(), Box<dyn std::error::Error>> {
    if object.keys().all(|key| fields.contains(&key.as_str())) {
        Ok(())
    } else {
        Err(INVALID_STATE.into())
    }
}

fn has_raw_network_hosts(state: &ScanState) -> bool {
    state
        .baseline_snapshots
        .snapshots
        .values()
        .chain(
            state
                .baseline_source_contributions
                .values()
                .flat_map(|contribution| contribution.snapshots.values()),
        )
        .any(|snapshot| {
            snapshot
                .network_host_counts
                .keys()
                .any(|host| !valid_host_hash(host))
        })
}

fn parse_json(bytes: &[u8]) -> Result<Value, Box<dyn std::error::Error>> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value = serde::de::DeserializeSeed::deserialize(ValueSeed, &mut deserializer)
        .map_err(|_| INVALID_STATE)?;
    deserializer.end().map_err(|_| INVALID_STATE)?;
    Ok(value)
}

struct ValueSeed;

impl<'de> serde::de::DeserializeSeed<'de> for ValueSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(ValueVisitor)
    }
}

struct ValueVisitor;

impl<'de> serde::de::Visitor<'de> for ValueVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        serde_json::Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("invalid JSON number"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Ok(Value::String(value.to_string()))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(Value::String(value))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut access: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(value) = access.next_element_seed(ValueSeed)? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        let mut object = serde_json::Map::new();
        while let Some(key) = access.next_key::<String>()? {
            if object.contains_key(&key) {
                return Err(serde::de::Error::custom("duplicate JSON object key"));
            }
            object.insert(key, access.next_value_seed(ValueSeed)?);
        }
        Ok(Value::Object(object))
    }
}

fn source_observation_key(source: &Source) -> String {
    format!(
        "{}\u{1f}{}\u{1f}{}",
        source.client.as_str(),
        source.source_id,
        source_instance_id(source)
    )
}

fn sqlite_ingestion_cursor_key(source: &Source, table: &str) -> String {
    sqlite_ingestion_cursor_key_for_instance(
        source.client.as_str(),
        &source.source_id,
        &source_instance_id(source),
        table,
    )
}

pub(crate) fn sqlite_ingestion_cursor_key_for_instance(
    client: &str,
    source_id: &str,
    source_instance_id: &str,
    table: &str,
) -> String {
    format!(
        "{}\u{1f}{}\u{1f}{}\u{1f}{}",
        client, source_id, source_instance_id, table
    )
}

fn source_instance_id(source: &Source) -> String {
    let mut hasher = Sha256::new();
    hasher.update(source.path.to_string_lossy().as_bytes());
    hex::encode(hasher.finalize())
}

/// Source fingerprints sampled for one scan, so every use of a source in that
/// scan (baseline accounting and each candidate event) shares one content read
/// instead of rehashing up to 1 GiB per use.
///
/// The sample is an independent post-acquisition read, not a digest of the
/// bytes acquisition parsed. Under a concurrent append or replacement, the
/// scan's later uses keep its first complete sample and the next scan takes a
/// fresh one; create one value per scan and never persist it. Only a content
/// hash read to end of file is reused. A path-only fallback (unreadable,
/// non-regular, oversized, or outgrown file) is recomputed on every use, and
/// SQLite metadata fingerprints stay per use.
///
/// Reuse is keyed by kind and the exact path spelling, which the digest
/// hashes. `Path` equality ignores `.` components and repeated separators.
#[derive(Debug, Default)]
pub(crate) struct ScanSourceFingerprints {
    content: BTreeMap<(SourceKind, OsString), String>,
}

impl ScanSourceFingerprints {
    pub(crate) fn get(&mut self, source: &Source) -> String {
        if source.kind == SourceKind::Sqlite {
            return sqlite_source_fingerprint(source);
        }
        let key = (source.kind, source.path.as_os_str().to_owned());
        if let Some(fingerprint) = self.content.get(&key) {
            return fingerprint.clone();
        }
        match content_source_fingerprint(source) {
            Some(fingerprint) => {
                self.content.insert(key, fingerprint.clone());
                fingerprint
            }
            None => hex::encode(source_path_hasher(source).finalize()),
        }
    }

    /// How many sources were read for their fingerprint.
    #[cfg(test)]
    pub(crate) fn sampled(&self) -> usize {
        self.content.len()
    }
}

/// A single unshared sample, as one scan's first use would take it.
#[cfg(test)]
pub fn source_fingerprint(source: &Source) -> String {
    ScanSourceFingerprints::default().get(source)
}

fn source_path_hasher(source: &Source) -> Sha256 {
    let mut hasher = Sha256::new();
    hasher.update(source.path.to_string_lossy().as_bytes());
    hasher
}

fn sqlite_source_fingerprint(source: &Source) -> String {
    let mut hasher = source_path_hasher(source);
    if let Ok(metadata) = fs::metadata(&source.path) {
        hasher.update(metadata.len().to_le_bytes());
        if let Ok(modified) = metadata.modified()
            && let Ok(duration) = modified.duration_since(std::time::UNIX_EPOCH)
        {
            hasher.update(duration.as_secs().to_le_bytes());
            hasher.update(duration.subsec_nanos().to_le_bytes());
        }
    }
    hex::encode(hasher.finalize())
}

/// The path and content digest, or `None` when the source is not a readable
/// regular file within the bound acquisition reads through end of file. Of a
/// larger source that is still read in part, the digest covers that part.
fn content_source_fingerprint(source: &Source) -> Option<String> {
    use std::io::Read;
    use telltale_sources::acquisition::{
        MAX_LARGE_SOURCE_BYTES, MAX_WHOLE_SOURCE_BYTES, reads_large_sources,
    };
    let in_part = reads_large_sources(source);
    let most = if in_part {
        MAX_LARGE_SOURCE_BYTES
    } else {
        MAX_WHOLE_SOURCE_BYTES
    };
    // Acquisition owns validity and progress. Fingerprinting must not reread a
    // rejected source into an unbounded allocation (including scanner errors).
    let (mut file, length) = crate::file_lock::open_regular_input(&source.path).ok()?;
    if length > most as u64 && !in_part {
        return None;
    }
    let mut hasher = source_path_hasher(source);
    let mut buffer = [0; 8192];
    let mut total = 0usize;
    loop {
        match file.read(&mut buffer) {
            Ok(0) => return Some(hex::encode(hasher.finalize())),
            Ok(count) => {
                let count = count.min(most - total);
                if count == 0 {
                    return in_part.then(|| hex::encode(hasher.finalize()));
                }
                total += count;
                hasher.update(&buffer[..count]);
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
}

/// Kept among the detection fingerprints, so outage tracking needs no state
/// schema change; the prefix keeps it apart from any event fingerprint.
fn source_outage_fingerprint(client: &str) -> String {
    hex::encode(Sha256::digest(
        format!("telltale:source_parse_outage:{client}").as_bytes(),
    ))
}

/// What the keys of a source's failures start with, kept there as well.
fn source_failure_prefix(source: &Source) -> String {
    let source = Sha256::digest(source_observation_key(source));
    format!("telltale:source_failed_v1:{}:", hex::encode(source))
}

/// Kept among the detection fingerprints like the outage latch, so state
/// written before retired formats were reported loads unchanged.
fn unsupported_format_fingerprint(client: &str, format: &str) -> String {
    hex::encode(Sha256::digest(
        format!("telltale:unsupported_harness_format:{client}:{format}").as_bytes(),
    ))
}

/// Kept among the detection fingerprints, like the alert latches, so the
/// heartbeat needs no state schema change and older readers accept it. Event
/// fingerprints are hex digests and `telltale:<kind>:` keys, never this prefix.
const HEALTH_HEARTBEAT_PREFIX: &str = "telltale:health_heartbeat_v1@";

/// Kept among the detection fingerprints, so threshold suppression needs no
/// state schema change; the prefix keeps it apart from event fingerprints and
/// from `source_parse_outage`.
fn scanner_error_threshold_fingerprint() -> String {
    hex::encode(Sha256::digest(b"telltale:scanner_error_threshold_exceeded"))
}

pub(crate) fn detection_fingerprint(event: &Event, source_fingerprint: &str) -> String {
    let mut hasher = Sha256::new();
    hash_event_posture(&mut hasher, event, source_fingerprint);
    let damage = |evidence: &&Evidence| {
        event.event_type == "scanner_error"
            && [DAMAGE_FIELD, DAMAGED_UNITS_FIELD].contains(&evidence.field.as_str())
    };
    for evidence in event.evidence.iter().filter(|item| !damage(item)) {
        hash_evidence_item(&mut hasher, evidence);
    }
    hex::encode(hasher.finalize())
}

/// Dedup identity for canonical process-chain correlations. Their supporting
/// Event3 IDs (`correlated_event_ids`) are regenerated on every projection, so
/// they are not new evidence. Only links attributed to one of the event's rules
/// that also carries that rule's `canonical_observation_id` and
/// `correlation_process_step` evidence are omitted; every other item is
/// hashed. `None` keeps full-evidence [`detection_fingerprint`] dedup.
fn process_correlation_emission_fingerprint(
    event: &Event,
    source_fingerprint: &str,
) -> Option<String> {
    if event.event_type != "process_chain"
        || !event.signal_types.iter().any(|kind| kind == "correlation")
    {
        return None;
    }
    let generated_link = |item: &Evidence| {
        item.field == "correlated_event_ids"
            && item.rule_id.as_ref().is_some_and(|rule_id| {
                event.rule_ids.contains(rule_id)
                    && ["canonical_observation_id", "correlation_process_step"]
                        .iter()
                        .all(|field| {
                            event.evidence.iter().any(|support| {
                                support.field == *field && support.rule_id.as_ref() == Some(rule_id)
                            })
                        })
            })
    };
    if !event.evidence.iter().any(generated_link) {
        return None;
    }
    let mut hasher = Sha256::new();
    hash_event_posture(&mut hasher, event, source_fingerprint);
    for item in &event.evidence {
        if !generated_link(item) {
            hash_evidence_item(&mut hasher, item);
        }
    }
    Some(hex::encode(hasher.finalize()))
}

/// Dedup identity for `detection` emission only. Posture is always included:
/// identity, tool name, severity, score, rule ids, categories, and tags.
/// Only evidence explicitly classified as routine low-severity activity is
/// omitted. Unknown rules and unattributed evidence stay visible rather than
/// inheriting an aggregate event severity. Activities keep [`detection_fingerprint`].
fn detection_emission_fingerprint(
    event: &Event,
    source_fingerprint: &str,
    routine_evidence_rules: &BTreeSet<String>,
) -> String {
    let mut hasher = Sha256::new();
    hash_event_posture(&mut hasher, event, source_fingerprint);
    for evidence in &event.evidence {
        if rule_reemits(evidence.rule_id.as_deref(), routine_evidence_rules) {
            hash_evidence_item(&mut hasher, evidence);
        }
    }
    hex::encode(hasher.finalize())
}

/// Identifies a detection by its posture and every match that is not routine,
/// shown or not. `None` when all of them are routine.
fn detection_matches_fingerprint(
    event: &Event,
    source_fingerprint: &str,
    routine_evidence_rules: &BTreeSet<String>,
    matches: &DetectionMatches,
) -> Option<String> {
    let mut hasher = Sha256::new();
    hash_event_posture(&mut hasher, event, source_fingerprint);
    for evidence in &event.evidence {
        let counted = evidence
            .rule_id
            .as_ref()
            .is_some_and(|id| matches.rule_digests.contains_key(id));
        if !counted && rule_reemits(evidence.rule_id.as_deref(), routine_evidence_rules) {
            hash_evidence_item(&mut hasher, evidence);
        }
    }
    let mut any = false;
    for (rule_id, digest) in &matches.rule_digests {
        if rule_reemits(Some(rule_id), routine_evidence_rules) {
            any = true;
            hasher.update((rule_id.len() as u64).to_le_bytes());
            hasher.update(rule_id.as_bytes());
            hasher.update(digest.as_bytes());
        }
    }
    any.then(|| hex::encode(hasher.finalize()))
}

/// The fingerprint under which a detection's content is known.
fn detection_content(
    event: &Event,
    source_fingerprint: &str,
    routine_evidence_rules: &BTreeSet<String>,
) -> String {
    let posture = detection_emission_fingerprint(event, source_fingerprint, routine_evidence_rules);
    let (_, classified) = posture_prefixes(source_fingerprint, event, "detection_emission");
    format!("{classified}{posture}")
}

/// The key prefix of a posture's emissions, without and with the event's
/// classification.
fn posture_prefixes(source_fingerprint: &str, event: &Event, kind: &str) -> (String, String) {
    let mut hasher = Sha256::new();
    hash_event_posture(&mut hasher, event, source_fingerprint);
    let prefix = format!("telltale:{kind}:{}:", hex::encode(hasher.finalize()));
    let classified = format!("{prefix}{}:", classification_fingerprint(event));
    (prefix, classified)
}

fn hash_event_posture(hasher: &mut Sha256, event: &Event, source_fingerprint: &str) {
    hash_posture_fields(
        hasher,
        event,
        source_fingerprint,
        event.tool_name.as_deref(),
    );
}

/// The persisted summary key omits the tool, even though its outer prefix includes it.
fn hash_posture_fields(
    hasher: &mut Sha256,
    event: &Event,
    source_fingerprint: &str,
    tool_name: Option<&str>,
) {
    hasher.update(event.client.as_bytes());
    if let Some(source_path_hash) = &event.source_path_hash {
        hasher.update(source_path_hash.as_bytes());
    } else {
        hasher.update(source_fingerprint.as_bytes());
    }
    hasher.update(event.session_id.as_bytes());
    hasher.update(event.event_type.as_bytes());
    hasher.update(event.severity.as_bytes());
    if let Ok(score) = u32::try_from(event.risk_score) {
        hasher.update(score.to_le_bytes());
    } else {
        hasher.update(b"risk_score:u64:");
        hasher.update(event.risk_score.to_le_bytes());
    }
    if let Some(agent) = &event.agent {
        hasher.update(agent.as_bytes());
    }
    if let Some(model) = &event.model {
        hasher.update(model.as_bytes());
    }
    if let Some(provider) = &event.provider {
        hasher.update(provider.as_bytes());
    }
    if let Some(tool_name) = tool_name {
        hasher.update(tool_name.as_bytes());
    }
    for rule_id in &event.rule_ids {
        hasher.update(rule_id.as_bytes());
    }
    for category in &event.categories {
        hasher.update(category.as_bytes());
    }
    for tag in &event.tags {
        hasher.update(tag.as_bytes());
    }
}

fn hash_evidence_item(hasher: &mut Sha256, evidence: &Evidence) {
    hasher.update(evidence.field.as_bytes());
    hasher.update(evidence.redacted_value.as_bytes());
    if let Some(hash) = &evidence.hash {
        hasher.update(hash.as_bytes());
    }
}

fn rule_reemits(rule_id: Option<&str>, routine_evidence_rules: &BTreeSet<String>) -> bool {
    rule_id.is_none_or(|rule_id| {
        rule_id == "network.download" || !routine_evidence_rules.contains(rule_id)
    })
}

fn classification_fingerprint(event: &Event) -> String {
    let mut hasher = Sha256::new();
    for values in [
        &event.detection_classes,
        &event.signal_types,
        &event.analytic_intents,
        &event.atlas_tags,
    ] {
        hasher.update((values.len() as u64).to_le_bytes());
        for value in values {
            hasher.update((value.len() as u64).to_le_bytes());
            hasher.update(value.as_bytes());
        }
    }
    hex::encode(hasher.finalize())
}

/// Dedup identity for `session_risk_summary` only. Evidence, including event
/// and tool-call counts, and event time are omitted so a growing session does
/// not re-emit while severity, score, and rule ids stay the same. Kept among
/// the detection fingerprints; the prefix keeps it apart from
/// [`detection_fingerprint`] and from latch markers.
fn session_risk_summary_fingerprint(event: &Event, source_fingerprint: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"telltale:session_risk_summary\0");
    hash_posture_fields(&mut hasher, event, source_fingerprint, None);
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests;
