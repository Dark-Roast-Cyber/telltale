//! Which sources a scan reads together because of session risk summaries. A summary adds
//! up what the sources of a session gave. So where one of them gives something else, all
//! others of that session are read as well, and no others.
//!
//! What a source gives is known once it was read, and what it gave from the hashes of
//! sessions that the state has (`state::read_sources`). A changed source can go on with
//! another session, and one that is read for it holds more, so this goes on until no
//! source is added ([`Shared::joining`]). Hashes only choose what is read. Where they are
//! not known, the source counts as one of every session of its source ID.
//!
//! A large source is read in a part of the scan that has its own summaries, so it gives
//! nothing to those of the others.

use super::super::canonical::CanonicalProcessingResult;
use super::super::parts::is_large;
use super::super::{ScanState, Source, takes_part_in_summary};
use super::{Sources, hash_parts, short};
use crate::state::EarlierSessions;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The sessions of a source ID that may be summed up otherwise than by the last scan.
#[derive(Default)]
struct Touched {
    sessions: BTreeSet<String>,
    /// Whether it can be any session.
    any: bool,
}

impl Touched {
    fn add(&mut self, earlier: EarlierSessions) {
        match earlier {
            EarlierSessions::New => {}
            EarlierSessions::Known(sessions) => self.sessions.extend(sessions),
            EarlierSessions::Unknown => self.any = true,
        }
    }

    fn has_one_of(&self, earlier: &EarlierSessions) -> bool {
        match earlier {
            EarlierSessions::Known(sessions) if sessions.is_empty() => false,
            EarlierSessions::Known(sessions) => self.any || !self.sessions.is_disjoint(sessions),
            _ => self.any || !self.sessions.is_empty(),
        }
    }
}

/// What a source gave in this scan.
struct Given {
    sessions: BTreeSet<String>,
    /// Whether it could be read.
    whole: bool,
}

pub(in crate::cli::scan) struct Shared {
    salt: String,
    touched: BTreeMap<String, Touched>,
    /// By the place of the source in the scan.
    given: BTreeMap<usize, Given>,
}

impl Shared {
    /// Before anything is read but `left_out`. `salt` is that of the state.
    pub(in crate::cli::scan) fn before_read(
        salt: String,
        state: &ScanState,
        sources: &[Source],
        own: &Sources,
        left_out: &BTreeMap<PathBuf, Option<u64>>,
    ) -> Self {
        let mut touched = BTreeMap::<String, Touched>::new();
        let is_left_out = |source: &Source| {
            let path = own.key(source);
            path.is_some_and(|path| left_out.contains_key(path))
        };
        for source in sources.iter().filter(|source| !is_left_out(source)) {
            let earlier = state.earlier_sessions(source);
            let sessions = touched.entry(source.source_id.clone());
            sessions.or_default().add(earlier);
        }
        for (source_id, earlier) in state.sessions_of_gone(sources) {
            touched.entry(source_id).or_default().add(earlier);
        }
        Self {
            salt,
            touched,
            given: BTreeMap::new(),
        }
    }

    /// The source at `place` was read with this result.
    pub(in crate::cli::scan) fn add(
        &mut self,
        (place, source): (usize, &Source),
        state: &ScanState,
        result: &CanonicalProcessingResult,
        emit_activity: bool,
    ) {
        let events = result.events.iter();
        let taken = events
            .filter(|event| takes_part_in_summary(event))
            .filter(|event| emit_activity || event.event_type != "activity");
        // As `summarize_session_risk_events` tells sessions apart.
        let sessions = taken.map(|event| {
            let mut hasher = Sha256::new();
            let parts = [
                "telltale:summarized_session",
                &self.salt,
                &event.client,
                &source.source_id,
                &event.session_id,
            ];
            hash_parts(&mut hasher, parts.map(str::as_bytes));
            short(hasher)
        });
        let sessions = sessions.collect::<BTreeSet<_>>();
        let touched = self.touched.entry(source.source_id.clone());
        let touched = touched.or_default();
        // One that is added to the others can be of further sessions.
        touched.add(state.earlier_sessions(source));
        touched.sessions.extend(sessions.iter().cloned());
        let whole = result.failure.is_none();
        self.given.insert(place, Given { sessions, whole });
    }

    /// The paths of those of `left_out` that are of a session that has to be summed up
    /// again.
    pub(in crate::cli::scan) fn joining(
        &self,
        state: &ScanState,
        own: &Sources,
        left_out: &[(usize, &Source, Option<u64>)],
    ) -> BTreeSet<PathBuf> {
        let joins = |source: &Source| {
            let touched = self.touched.get(&source.source_id);
            touched.is_some_and(|touched| touched.has_one_of(&state.earlier_sessions(source)))
                && !is_large(source)
        };
        let joining = left_out.iter().filter(|(_, source, _)| joins(source));
        let paths = joining.filter_map(|(_, source, _)| own.key(source));
        paths.map(Path::to_path_buf).collect()
    }

    /// Notes what the sources gave to the summaries of this scan. `keeps` tells which
    /// keep what is known of them: those left out, and those that a later part reads.
    pub(in crate::cli::scan) fn note(
        &self,
        state: &mut ScanState,
        sources: &[Source],
        keeps: impl Fn(&Source) -> bool,
    ) {
        for (place, source) in sources.iter().enumerate() {
            if keeps(source) {
                continue;
            }
            let given = self.given.get(&place);
            let mut sessions = given.map_or_else(BTreeSet::new, |given| given.sessions.clone());
            // One that could not be read gave nothing now, and may again.
            if given.is_none_or(|given| !given.whole)
                && let EarlierSessions::Known(earlier) = state.earlier_sessions(source)
            {
                sessions.extend(earlier);
            }
            state.note_sessions(source, &sessions);
        }
        state.retain_sessions(sources);
    }
}

#[cfg(test)]
mod tests;
