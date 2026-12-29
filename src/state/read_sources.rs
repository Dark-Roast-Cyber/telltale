//! Which sources a scan read whole, and as what, so that the next one leaves out
//! those that are as they were (`cli::scan::unchanged`).
//!
//! An entry holds the hash of a path and the hash of all that reading it followed
//! from: the files, what they were evaluated with, and the position it was read from.
//! It says that this state has everything such a read gives. So the entries go when
//! something is taken out of the state that only reading gives again
//! ([`ScanState::forget_what_was_given_up`]). And they hold only for the state that
//! was saved with them, of which a seal keeps a hash: whatever another release or
//! command changes in it, everything is read again. There is one for each source of the
//! last scan. One that is there twice, or not in this form, is none.
//!
//! While session risk summaries are emitted, another entry of each source holds the
//! salted hashes of the sessions to which it gave something in the last scan, up to
//! [`MOST_SESSIONS`]. None at all is an entry too, and a source without one may have
//! given something to any session.
//!
//! Entries live among the detection fingerprints, so the state schema does not change
//! and earlier releases keep them unread.

use std::collections::BTreeSet;
use std::path::Path;

use sha2::{Digest, Sha256};

use super::{ScanState, source_observation_key};
use telltale_schema::source::Source;

/// What all keys of this module start with, also those of another version.
const ANY: &str = "telltale:read_source";
/// Followed by the hash of the path and that of what its read followed from.
const PREFIX: &str = "telltale:read_source_v2:";
/// Followed by the hash of what tells the source apart, the number of its sessions in two
/// digits and their hashes.
const SESSIONS: &str = "telltale:read_source_sessions_v2:";
/// The most sessions of one source that are kept.
const MOST_SESSIONS: usize = 64;
/// Followed by the hash of the state without this key.
const SEAL: &str = "telltale:read_sources_seal_v2:";

/// Takes in what is written to it.
struct Hashing(Sha256);

impl std::io::Write for Hashing {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Whether `text` is a hash as entries have them.
fn is_hash(text: &str) -> bool {
    text.len() == 32
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Whether the state can tell the source at `path` from every other. It keeps a readable
/// form of the path, in which U+FFFD stands for whatever is no text.
pub(crate) fn is_told_apart(path: &Path) -> bool {
    let path = path.to_str();
    path.is_some_and(|path| !path.contains(char::REPLACEMENT_CHARACTER))
}

fn sessions_prefix(source_key: &str) -> String {
    let hash = Sha256::digest(source_key);
    format!("{SESSIONS}{}:", hex::encode(&hash[..16]))
}

fn parse_sessions(entry: &str) -> Option<BTreeSet<String>> {
    let (count, hashes) = entry.split_once(':')?;
    let hashes = hashes.split_terminator(',');
    let sessions = hashes.map(|hash| is_hash(hash).then(|| hash.to_owned()));
    let sessions = sessions.collect::<Option<BTreeSet<_>>>()?;
    // Neither cut short nor added to.
    (sessions.len() <= MOST_SESSIONS && entry == written(&sessions) && count.len() == 2)
        .then_some(sessions)
}

fn written(sessions: &BTreeSet<String>) -> String {
    let hashes = sessions.iter().map(|hash| format!("{hash},"));
    format!("{:02}:{}", sessions.len(), hashes.collect::<String>())
}

#[cfg(test)]
thread_local! {
    /// How often the sessions of a source were looked for.
    pub(crate) static SESSION_LOOKUPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// To which sessions a source gave something in the last scan.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum EarlierSessions {
    /// To none: that scan did not find it.
    New,
    Known(BTreeSet<String>),
    Unknown,
}

impl ScanState {
    /// The one entry with this prefix, without it; `None` if there are more.
    fn only_entry(&self, prefix: &str) -> Option<&str> {
        let seen = self.seen_detection_fingerprints.range(prefix.to_owned()..);
        let mut entries = seen.map_while(|key| key.strip_prefix(prefix));
        entries.next().filter(|_| entries.next().is_none())
    }

    fn known_sessions(&self, source_key: &str) -> EarlierSessions {
        #[cfg(test)]
        SESSION_LOOKUPS.set(SESSION_LOOKUPS.get() + 1);
        let entry = self.only_entry(&sessions_prefix(source_key));
        let sessions = entry.and_then(parse_sessions);
        sessions.map_or(EarlierSessions::Unknown, EarlierSessions::Known)
    }

    pub(crate) fn earlier_sessions(&self, source: &Source) -> EarlierSessions {
        if !is_told_apart(&source.path) {
            return EarlierSessions::Unknown;
        }
        match self.known_sessions(&source_observation_key(source)) {
            EarlierSessions::Unknown if self.has_inventory() && !self.has_observed(source) => {
                EarlierSessions::New
            }
            earlier => earlier,
        }
    }

    /// The same for each source of the last scan that is not one of `sources`, with its
    /// source ID.
    pub(crate) fn sessions_of_gone(&self, sources: &[Source]) -> Vec<(String, EarlierSessions)> {
        let there = sources.iter().map(source_observation_key);
        let there = there.collect::<BTreeSet<_>>();
        let seen = self.source_observations.iter();
        let gone = seen.filter(|(key, _)| !there.contains(*key));
        gone.map(|(key, seen)| (seen.source_id.clone(), self.known_sessions(key)))
            .collect()
    }

    /// Too many are not kept, so that they are unknown, and so are those of a source that
    /// is not told apart.
    pub(crate) fn note_sessions(&mut self, source: &Source, sessions: &BTreeSet<String>) {
        self.forget_sessions(source);
        if sessions.len() <= MOST_SESSIONS && is_told_apart(&source.path) {
            let prefix = sessions_prefix(&source_observation_key(source));
            let entry = format!("{prefix}{}", written(sessions));
            self.seen_detection_fingerprints.insert(entry);
        }
    }

    pub(crate) fn forget_sessions(&mut self, source: &Source) {
        let prefix = sessions_prefix(&source_observation_key(source));
        while let Some(key) = super::key_from(&self.seen_detection_fingerprints, &prefix) {
            self.seen_detection_fingerprints.remove(&key);
        }
    }

    /// Forgets the sessions of all but `sources`.
    pub(crate) fn retain_sessions(&mut self, sources: &[Source]) {
        let keys = sources.iter().map(source_observation_key);
        let kept = keys.map(|key| sessions_prefix(&key));
        let kept = kept.collect::<BTreeSet<_>>();
        let seen = &mut self.seen_detection_fingerprints;
        let entries = seen.range(SESSIONS.to_owned()..);
        let entries = entries.take_while(|key| key.starts_with(SESSIONS));
        let is_kept = |key: &str| {
            let prefix = key.get(..SESSIONS.len() + 33);
            prefix.is_some_and(|prefix| kept.contains(prefix))
        };
        let others = entries.filter(|key| !is_kept(key)).cloned();
        for key in others.collect::<Vec<_>>() {
            seen.remove(&key);
        }
    }

    /// Takes the seals out.
    fn unseal(&mut self) -> Vec<String> {
        let seen = &mut self.seen_detection_fingerprints;
        let seals = seen.range(SEAL.to_owned()..);
        let seals = seals.take_while(|key| key.starts_with(SEAL));
        let seals = seals.cloned().collect::<Vec<_>>();
        seals.iter().for_each(|seal| _ = seen.remove(seal));
        seals
    }

    /// The seal of the state, which has none.
    fn seal(&self) -> Option<String> {
        let mut hashing = Hashing(Sha256::new());
        serde_json::to_writer(&mut hashing, self).ok()?;
        Some(format!("{SEAL}{}", hex::encode(hashing.0.finalize())))
    }

    /// Forgets all entries unless the state is the one that was saved with them. Call
    /// this once it is loaded, before [`Self::seal_read_sources`] vouches for them.
    pub(crate) fn check_read_sources(&mut self) {
        let seals = self.unseal();
        let holds = matches!(&seals[..], [seal] if self.seal().as_ref() == Some(seal));
        if !holds {
            self.forget_read_sources();
        }
    }

    /// Vouches for the entries, just before the state is saved.
    pub(crate) fn seal_read_sources(&mut self) {
        self.unseal();
        let seen = &self.seen_detection_fingerprints;
        if [PREFIX, SESSIONS].map(|prefix| super::key_from(seen, prefix)) != [None, None] {
            let seal = self.seal();
            self.seen_detection_fingerprints.extend(seal);
        }
    }

    /// What reading the source at a path whole followed from.
    pub(crate) fn read_source(&self, path: &str) -> Option<&str> {
        let mark = self.only_entry(&format!("{PREFIX}{path}:"));
        mark.filter(|mark| is_hash(mark))
    }

    pub(crate) fn note_read_source(&mut self, path: &str, mark: &str) {
        self.forget_read_source(path);
        self.seen_detection_fingerprints
            .insert(format!("{PREFIX}{path}:{mark}"));
    }

    pub(crate) fn forget_read_source(&mut self, path: &str) {
        let prefix = format!("{PREFIX}{path}:");
        while let Some(key) = super::key_from(&self.seen_detection_fingerprints, &prefix) {
            self.seen_detection_fingerprints.remove(&key);
        }
    }

    /// Forgets all entries but those of the paths that `keeps` names.
    pub(crate) fn retain_read_sources(&mut self, keeps: impl Fn(&str) -> bool) {
        self.seen_detection_fingerprints.retain(|key| {
            let entry = key.strip_prefix(PREFIX);
            entry.is_none_or(|entry| entry.split_once(':').is_some_and(|(path, _)| keeps(path)))
        });
    }

    /// Forgets all entries, so that the next scan reads everything.
    pub(crate) fn forget_read_sources(&mut self) {
        self.seen_detection_fingerprints
            .retain(|key| !key.starts_with(ANY));
    }
}
