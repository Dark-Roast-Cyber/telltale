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
//! Entries live among the detection fingerprints, so the state schema does not change
//! and earlier releases keep them unread.

use sha2::{Digest, Sha256};

use super::ScanState;

/// What all keys of this module start with, also those of another version.
const ANY: &str = "telltale:read_source";
/// Followed by the hash of the path and that of what its read followed from.
const PREFIX: &str = "telltale:read_source_v2:";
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

impl ScanState {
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
        if super::key_from(&self.seen_detection_fingerprints, PREFIX).is_some() {
            let seal = self.seal();
            self.seen_detection_fingerprints.extend(seal);
        }
    }

    /// What reading the source at a path whole followed from.
    pub(crate) fn read_source(&self, path: &str) -> Option<&str> {
        let prefix = format!("{PREFIX}{path}:");
        let seen = self.seen_detection_fingerprints.range(prefix.clone()..);
        let mut marks = seen.map_while(|key| key.strip_prefix(&prefix));
        let mark = marks.next().filter(|mark| is_hash(mark));
        mark.filter(|_| marks.next().is_none())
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

    pub(super) fn forget_read_sources(&mut self) {
        self.seen_detection_fingerprints
            .retain(|key| !key.starts_with(ANY));
    }
}
