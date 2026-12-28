//! Which sources a scan read whole, and as what, so that the next one leaves out
//! those that are as they were (`cli::scan::unchanged`).
//!
//! An entry holds the hash of a path and the hash of all that reading it followed
//! from: the files, what they were evaluated with, and the position it was read from.
//! It says that this state has everything such a read gives. So the entries go when
//! something is taken out of the state that only reading gives again
//! ([`ScanState::forget_what_was_given_up`]), and when a release scanned with the
//! state that does not know them. There is one for each source of the last scan.
//!
//! Entries live among the detection fingerprints, so the state schema does not change
//! and earlier releases keep them unread.

use super::ScanState;

/// Followed by the hash of the path and that of what its read followed from.
const PREFIX: &str = "telltale:read_source_v1:";
/// Followed by the time of the last scan that knew the entries. Every release notes
/// the time of a scan with the sources it found.
const AS_OF: &str = "telltale:read_sources_as_of_v1@";

impl ScanState {
    fn last_scan(&self) -> Option<u64> {
        let observations = self.source_observations.values();
        observations.map(|seen| seen.last_seen_unix_ms).max()
    }

    /// Forgets all entries if the last scan did not know them. Call this once the
    /// state is loaded, before [`Self::seal_read_sources`] vouches for them.
    pub(crate) fn check_read_sources(&mut self) {
        let sealed = super::key_from(&self.seen_detection_fingerprints, AS_OF);
        let known = self.last_scan().map(|at| format!("{AS_OF}{at}"));
        if sealed.is_none() || sealed != known {
            self.forget_read_sources();
        }
    }

    /// Notes that the scan that is about to save this state knew the entries.
    pub(crate) fn seal_read_sources(&mut self) {
        let any = super::key_from(&self.seen_detection_fingerprints, PREFIX).is_some();
        let sealed = self.last_scan().filter(|_| any);
        let seen = &mut self.seen_detection_fingerprints;
        seen.retain(|key| !key.starts_with(AS_OF));
        seen.extend(sealed.map(|at| format!("{AS_OF}{at}")));
    }

    /// Whether the source at a path was read whole as `mark` says.
    pub(crate) fn has_read_source(&self, path: &str, mark: &str) -> bool {
        self.seen_detection_fingerprints
            .contains(&format!("{PREFIX}{path}:{mark}"))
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
            .retain(|key| !key.starts_with(PREFIX) && !key.starts_with(AS_OF));
    }
}
