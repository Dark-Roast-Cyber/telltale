//! What the first pass over a source's records tells of its sessions: which IDs
//! cannot be told apart, and which sessions were written last. A source can hold
//! as many sessions as records, so neither keeps every ID.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::rc::Rc;

use telltale_schema::observation::{CanonicalObservationV2, CorrelationId};
use telltale_schema::record::RecordKind;

/// Sessions of one source that are evaluated. What each one holds until the
/// source is reported does not depend on its size, so a file of tiny sessions
/// would need more than a hundred times its own size.
pub const MAX_EVALUATED_SESSIONS: usize = 4096;

/// The distinct session IDs of a source's records, each by its hash.
#[derive(Default)]
pub(super) struct Sessions {
    hasher: RandomState,
    stored: HashSet<u64>,
    /// The IDs that are not stored as they are reported, each with the hash of
    /// how it is.
    respelled: Vec<(u64, u64)>,
    last: String,
}

impl Sessions {
    pub(super) fn add(&mut self, id: Option<&str>) {
        // Records of one session mostly follow each other.
        let Some(id) = id.filter(|id| self.stored.is_empty() || *id != self.last) else {
            return;
        };
        self.last.clear();
        self.last.push_str(id);
        let stored = self.hasher.hash_one(id);
        // An ID in ASCII is reported as it is.
        if self.stored.insert(stored)
            && !id.is_ascii()
            && let Ok(reported) = CorrelationId::source_reported(id)
            && reported.value() != id
        {
            let reported = self.hasher.hash_one(reported.value());
            self.respelled.push((stored, reported));
        }
    }

    /// See [`super::ambiguous_sessions`].
    pub(super) fn ambiguous(self) -> AmbiguousSessions {
        let mut spellings = HashMap::<u64, usize>::new();
        for (_, reported) in &self.respelled {
            *spellings.entry(*reported).or_default() += 1;
        }
        let respelled = self.respelled.iter();
        let ambiguous = respelled
            .filter(|(_, reported)| self.stored.contains(reported) || spellings[reported] > 1);
        AmbiguousSessions {
            ids: ambiguous.map(|(stored, _)| *stored).collect(),
            hasher: self.hasher,
        }
    }
}

/// The session IDs of a source that cannot be told apart once they are reported.
#[derive(Default)]
pub(super) struct AmbiguousSessions {
    hasher: RandomState,
    ids: HashSet<u64>,
}

impl AmbiguousSessions {
    pub(super) fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    pub(super) fn contains(&self, id: &str) -> bool {
        !self.is_empty() && self.ids.contains(&self.hasher.hash_one(id))
    }
}

/// The sessions of a source that are evaluated, when nobody holds all of its
/// observations to tell: the [`MAX_EVALUATED_SESSIONS`] whose last record comes
/// last. All sessions, by default.
#[doc(hidden)]
#[derive(Clone, Debug, Default)]
pub struct LatestSessions {
    ids: HashSet<String>,
    /// The first record without a session among them; each counts as one.
    without_id: Option<u64>,
    leaves_out: bool,
}

impl LatestSessions {
    /// Whether the source has more sessions than these.
    pub fn leaves_out(&self) -> bool {
        self.leaves_out
    }

    pub fn holds(&self, observation: &CanonicalObservationV2) -> bool {
        !self.leaves_out
            || match observation.session_id() {
                Some(id) => self.ids.contains(id.value()),
                None => {
                    let source = observation.source();
                    let place = observation.sequence().or(source.source_sequence());
                    self.without_id.is_some_and(|first| place >= Some(first))
                }
            }
    }

    /// Whether the session a record names is one of them.
    pub(super) fn names(&self, id: &str) -> bool {
        self.ids.contains(id)
            || !id.is_ascii()
                && CorrelationId::source_reported(id).is_ok_and(|id| self.ids.contains(id.value()))
    }
}

/// Finds the [`LatestSessions`] of records that come in source order, and holds
/// no more sessions than those.
#[derive(Default)]
pub(super) struct SessionOrder {
    /// The last record of each, and which session it is; none for a record that
    /// has no session.
    last: BTreeMap<u64, Option<Rc<str>>>,
    places: HashMap<Rc<str>, u64>,
    /// The session of the last record, as it is stored.
    newest: Option<String>,
    leaves_out: bool,
}

impl SessionOrder {
    pub(super) fn add(&mut self, id: Option<&str>, kind: RecordKind, place: u64) {
        // Nothing is evaluated of the others.
        if matches!(kind, RecordKind::SessionMeta | RecordKind::Other) {
            return;
        }
        if id.is_some() && self.newest.as_deref() == id {
            return;
        }
        let session = match id.map(CorrelationId::source_reported) {
            Some(Err(_)) => return,
            Some(Ok(session)) => {
                let (session, before) = match self.places.get_key_value(session.value()) {
                    Some((session, before)) => (Rc::clone(session), Some(*before)),
                    None => (Rc::from(session.value()), None),
                };
                if let Some(before) = before {
                    self.last.remove(&before);
                }
                self.places.insert(Rc::clone(&session), place);
                Some(session)
            }
            None => None,
        };
        self.newest = id.map(str::to_owned);
        self.last.insert(place, session);
        if self.last.len() > MAX_EVALUATED_SESSIONS {
            self.leaves_out = true;
            if let Some((_, Some(first))) = self.last.pop_first() {
                self.places.remove(&first);
            }
        }
    }

    pub(super) fn latest(self) -> LatestSessions {
        let mut without_id = self.last.iter().filter(|(_, session)| session.is_none());
        LatestSessions {
            without_id: without_id.next().map(|(place, _)| *place),
            ids: self.places.keys().map(|id| id.to_string()).collect(),
            leaves_out: self.leaves_out,
        }
    }
}

#[cfg(test)]
mod tests;
