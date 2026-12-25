//! Operator source admission (`scan.max_source_bytes`): `scan` and `watch`
//! defer a whole-file JSONL session source whose observed size is over the
//! configured limit instead of reading it. Without a limit every source is
//! admitted, as before.
//!
//! The size is the regular file's length when it is checked, immediately
//! before that source is acquired, at the coordinate acquisition resolves. A
//! writer can grow, truncate or replace the file between the check and the
//! read, so the limit schedules work; it is not a strict byte bound on what is
//! read, and file size is not a memory ceiling. The reader's own limits apply
//! to every admitted source unchanged. A source whose size cannot be observed
//! is admitted, so acquisition reports its failure rather than this policy
//! hiding it as a deferral.
//!
//! A deferred source is not read: it adds no events, baseline contribution or
//! detection state, and is neither a parse failure nor a parse outage. It stays
//! in discovery and the source inventory, and a later scan reads it whole once
//! it fits. The limit applies to whole-file JSONL session sources, including
//! archived and headless Codex sessions. SQLite stores and process logs are
//! outside this policy.

use telltale_schema::clients::SourceKind;
use telltale_schema::source::Source;

/// The one reason a source is deferred today.
const DEFERRED_REASON: &str = "source_size_over_limit";

/// The observed size of `source` when `limit` defers it, else `None`.
pub(super) fn deferred_size(source: &Source, limit: Option<u64>) -> Option<u64> {
    let limit = limit?;
    if !matches!(
        source.kind,
        SourceKind::Jsonl | SourceKind::ArchivedJsonl | SourceKind::HeadlessJsonl
    ) {
        return None;
    }
    // The coordinate acquisition reads: the canonical path, whose final
    // component is then not followed.
    let path = source.path.canonicalize().ok()?;
    let metadata = std::fs::symlink_metadata(path).ok()?;
    (metadata.is_file() && metadata.len() > limit).then_some(metadata.len())
}

/// Deferred sources of one scan: counts and sizes only, never a path or
/// identity.
#[derive(Default)]
pub(super) struct AdmissionAccounting {
    limit: Option<u64>,
    pub(super) deferred_source_count: usize,
    deferred_bytes: u64,
    largest_deferred_bytes: u64,
}

impl AdmissionAccounting {
    pub(super) fn new(limit: Option<u64>) -> Self {
        Self {
            limit,
            ..Self::default()
        }
    }

    pub(super) fn defer(&mut self, bytes: u64) {
        self.deferred_source_count += 1;
        self.deferred_bytes = self.deferred_bytes.saturating_add(bytes);
        self.largest_deferred_bytes = self.largest_deferred_bytes.max(bytes);
    }

    pub(super) fn add(&mut self, part: Self) {
        self.deferred_source_count += part.deferred_source_count;
        self.deferred_bytes = self.deferred_bytes.saturating_add(part.deferred_bytes);
        self.largest_deferred_bytes = self.largest_deferred_bytes.max(part.largest_deferred_bytes);
    }

    /// `None` without a limit, so the default summary is unchanged.
    pub(super) fn json(&self) -> Option<serde_json::Value> {
        let limit = self.limit?;
        let deferred = self.deferred_source_count > 0;
        Some(serde_json::json!({
            "max_source_bytes": limit,
            "deferred_source_count": self.deferred_source_count,
            "deferred_reason": deferred.then_some(DEFERRED_REASON),
            "deferred_bytes": self.deferred_bytes,
            "largest_deferred_bytes": deferred.then_some(self.largest_deferred_bytes),
        }))
    }
}
