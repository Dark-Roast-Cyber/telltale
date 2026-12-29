//! Which sources a scan reads together because of session risk summaries. A summary adds
//! up what the sources of a session gave. So where one of them gives something else, all
//! others of that session are read as well, and no others.
//!
//! What a source gives is known once it was read, and what it gave from the hashes of
//! sessions that the state has (`state::read_sources`). A changed source can go on with
//! another session, and one that is read for it holds more, so this goes on until no
//! source is added ([`Closure`]). Hashes only choose what is read. Where they are not
//! known, the source counts as one of every session of its source ID.
//!
//! A large source is read in a part of the scan that has its own summaries, so it gives
//! nothing to those of the others.

use super::super::canonical::CanonicalProcessingResult;
use super::super::{ScanState, Source, takes_part_in_summary};
use super::{Sources, hash_parts, short};
use crate::state::EarlierSessions;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// Finds the sources of each session that may be summed up otherwise than by the last
/// scan. A session is looked at once, and so is each source for each of its sessions.
#[derive(Default)]
struct Closure {
    /// The sessions by source ID, and the source IDs of which it can be any session.
    touched: BTreeSet<(String, String)>,
    any: BTreeSet<String>,
    /// What was added to them and not looked at; `None` stands for any session.
    added: Vec<(String, Option<String>)>,
    /// The sources that were left out, by the place they have in the scan: those of a
    /// session, those of which nothing is known, and all that gave anything.
    of_session: BTreeMap<(String, String), Vec<usize>>,
    unknown: BTreeMap<String, Vec<usize>>,
    giving: BTreeMap<String, Vec<usize>>,
    /// Those that were found and not given out, each perhaps more than once.
    found: Vec<usize>,
}

impl Closure {
    fn touch(&mut self, source_id: &str, earlier: EarlierSessions) {
        match earlier {
            EarlierSessions::New => {}
            EarlierSessions::Known(sessions) => {
                for session in sessions {
                    let session = (source_id.to_owned(), session);
                    if self.touched.insert(session.clone()) {
                        self.added.push((session.0, Some(session.1)));
                    }
                }
            }
            EarlierSessions::Unknown => {
                if self.any.insert(source_id.to_owned()) {
                    self.added.push((source_id.to_owned(), None));
                }
            }
        }
    }

    /// Has the source at `place` found once one of its sessions is touched. Call this
    /// before [`Self::next`].
    fn leave_out(&mut self, place: usize, source_id: &str, earlier: EarlierSessions) {
        let source_id = || source_id.to_owned();
        match earlier {
            EarlierSessions::Known(sessions) => {
                if !sessions.is_empty() {
                    self.giving.entry(source_id()).or_default().push(place);
                }
                for session in sessions {
                    let places = self.of_session.entry((source_id(), session));
                    places.or_default().push(place);
                }
            }
            _ => {
                self.giving.entry(source_id()).or_default().push(place);
                self.unknown.entry(source_id()).or_default().push(place);
            }
        }
    }

    /// The place of a source to read; it may have been given before.
    fn next(&mut self) -> Option<usize> {
        while self.found.is_empty() {
            let (source_id, session) = self.added.pop()?;
            let found = &mut self.found;
            if let Some(session) = session {
                found.extend(self.unknown.remove(&source_id).unwrap_or_default());
                let places = self.of_session.remove(&(source_id, session));
                found.extend(places.unwrap_or_default());
            } else {
                found.extend(self.giving.remove(&source_id).unwrap_or_default());
            }
        }
        self.found.pop()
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
    closure: Closure,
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
        let mut closure = Closure::default();
        let is_left_out = |source: &Source| {
            let path = own.key(source);
            path.is_some_and(|path| left_out.contains_key(path))
        };
        for source in sources.iter().filter(|source| !is_left_out(source)) {
            closure.touch(&source.source_id, state.earlier_sessions(source));
        }
        for (source_id, earlier) in state.sessions_of_gone(sources) {
            closure.touch(&source_id, earlier);
        }
        Self {
            salt,
            closure,
            given: BTreeMap::new(),
        }
    }

    /// The source at `place` was read with this result.
    pub(in crate::cli::scan) fn add(
        &mut self,
        (place, source): (usize, &Source),
        result: &CanonicalProcessingResult,
        emit_activity: bool,
    ) {
        // What is found with the earlier rows of a store may take the place of an event.
        let looked_back = result.looked_back.iter().map(|earlier| &earlier.event);
        let taken = result
            .events
            .iter()
            .chain(looked_back)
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
        let known = EarlierSessions::Known(sessions.clone());
        self.closure.touch(&source.source_id, known);
        let whole = result.failure.is_none();
        self.given.insert(place, Given { sessions, whole });
    }

    /// Has [`Self::next`] give the source at `place` once it has to be read. A large one
    /// gave nothing.
    pub(in crate::cli::scan) fn leave_out(
        &mut self,
        (place, source): (usize, &Source),
        state: &ScanState,
        own: &Sources,
    ) {
        if !own.is_large(source) {
            let earlier = state.earlier_sessions(source);
            self.closure.leave_out(place, &source.source_id, earlier);
        }
    }

    /// One that is read after all can have given something to further sessions.
    pub(in crate::cli::scan) fn touch_earlier(&mut self, source: &Source, state: &ScanState) {
        let earlier = state.earlier_sessions(source);
        self.closure.touch(&source.source_id, earlier);
    }

    /// The place of a source that was left out so far and is of a session that has to be
    /// summed up again; it may have been given before. [`Self::add`] what it gives before
    /// the next.
    pub(in crate::cli::scan) fn next(&mut self) -> Option<usize> {
        self.closure.next()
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
