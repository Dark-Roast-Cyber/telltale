//! The local JSONL sink: the canonical first write, with append, tail repair
//! and date-based rotation.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::event::{Event, PrivacySanitizer, SanitizationContext, serialize_event_for_emission};
use crate::file_lock::{RotationNamespace, SidecarLock, atomic_rename_no_replace, sync_parent};
use crate::sink::EventSink;
use telltale_sources::journal;

mod tail;
#[cfg(test)]
pub(crate) use tail::faults;
pub(crate) use tail::{Tail, repair_tail};

pub(crate) fn serialize_jsonl_events(
    events: &[Event],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    for event in events {
        let mut serializer = serde_json::Serializer::new(&mut bytes);
        serialize_event_for_emission(event, &mut serializer)?;
        bytes.push(b'\n');
    }
    Ok(bytes)
}

#[cfg(test)]
pub(crate) fn append_jsonl_events(
    path: &Path,
    events: &[Event],
) -> Result<(), Box<dyn std::error::Error>> {
    let bytes = serialize_jsonl_events(events)?;
    if bytes.is_empty() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let lock = SidecarLock::acquire_lock_only(path)?;
    let created = tail::append(path, &bytes, &lock)?;
    if created {
        sync_parent(path)?;
    }
    Ok(())
}

pub(crate) use journal::RotationConfig;

pub(crate) struct LocalJsonlSink {
    name: String,
    path: PathBuf,
    rotation: RotationConfig,
    preserve_rotated: bool,
}

impl LocalJsonlSink {
    #[cfg(test)]
    fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            name: "local".to_string(),
            path: path.into(),
            rotation: RotationConfig::default(),
            preserve_rotated: false,
        }
    }

    pub(crate) fn with_rotation(path: impl Into<PathBuf>, rotation: RotationConfig) -> Self {
        Self {
            name: "local".to_string(),
            path: path.into(),
            rotation,
            preserve_rotated: false,
        }
    }

    pub(crate) fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Keep rotated generations for durable cursor coordination. Ordinary
    /// rotation keeps its existing keep-based cleanup behavior.
    pub(crate) fn with_durable_rotation(mut self) -> Self {
        self.preserve_rotated = true;
        self
    }

    pub(crate) fn rotation_namespace(
        &self,
    ) -> Result<Option<RotationNamespace>, Box<dyn std::error::Error>> {
        if !self.rotation.is_enabled() {
            return Ok(None);
        }
        let (stem, extension) = rotation_components(&self.path)?;
        Ok(Some(RotationNamespace::from_active_path(
            &self.path, &stem, &extension,
        )))
    }
}

impl EventSink for LocalJsonlSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn emit(&self, events: &[Event]) -> Result<(), Box<dyn std::error::Error>> {
        let bytes = serialize_jsonl_events(events)?;
        self.emit_jsonl_bytes(&bytes, false)
    }

    fn emit_canonical_jsonl_bytes(
        &self,
        bytes: &[u8],
        is_told: bool,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.emit_jsonl_bytes(bytes, is_told)
    }
}

impl LocalJsonlSink {
    fn emit_jsonl_bytes(
        &self,
        bytes: &[u8],
        is_told: bool,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if bytes.is_empty() {
            return Ok(());
        }
        if self.rotation.is_enabled() {
            rotation_components(&self.path)?;
        }
        let lock = SidecarLock::acquire_lock_only(&self.path)?;
        // With an outbox, reconciliation has done this, and has seen to it that
        // nothing it read is touched.
        if let Tail::Refused(reason) = repair_tail(&self.path, &lock, 0)? {
            return Err(reason.into());
        }
        let rotated = if self.rotation.is_enabled() {
            maybe_rotate_with_mode(&self.path, &self.rotation, self.preserve_rotated)?
        } else {
            false
        };
        if !rotated && !is_told && active_log_is_gone(&self.path, &self.rotation)? {
            super::warn(
                "the local JSONL was gone while rotated ones are there. Unless a scan was killed while it rotated the log, it was deleted or moved, and events only in it are lost or not sent",
            );
        }
        let created = tail::append(&self.path, bytes, &lock)?;
        if rotated || created {
            sync_parent(&self.path)?;
        }
        lock.verify_lock()?;
        Ok(())
    }
}

/// A JSONL generation in oldest-to-newest journal order. The identity is
/// derived from the platform file identity and therefore survives a rename.
#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) struct JsonlGeneration {
    pub(crate) path: PathBuf,
    pub(crate) identity: String,
    pub(crate) is_active: bool,
}

/// Discover the active file and exact built-in rotated generations. Matching
/// names that are not regular files fail closed rather than being ignored, so
/// a symlink cannot hide a replay source from durable ingest.
pub(crate) fn discover_jsonl_generations(
    active: &Path,
) -> Result<Vec<JsonlGeneration>, Box<dyn std::error::Error>> {
    Ok(journal::discover_generations(active, usize::MAX)?
        .generations
        .into_iter()
        .map(|generation| JsonlGeneration {
            path: generation.path,
            identity: generation.identity,
            is_active: generation.is_active,
        })
        .collect())
}

/// Whether there is no active log although there was one: only its rotation leaves
/// rotated logs, and makes the next active one at once.
fn active_log_is_gone(
    path: &Path,
    rotation: &RotationConfig,
) -> Result<bool, Box<dyn std::error::Error>> {
    Ok(rotation.is_enabled()
        && !path.try_exists()?
        && rotated_entries(path)?.iter().any(|entry| entry.is_file))
}

/// Check if the active file exceeds the rotation threshold and rotate if so.
fn maybe_rotate_with_mode(
    path: &Path,
    config: &RotationConfig,
    preserve_rotated: bool,
) -> Result<bool, Box<dyn std::error::Error>> {
    let size = match fs::metadata(path) {
        Ok(meta) => meta.len(),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err.into()),
    };

    if size < config.max_size_bytes {
        return Ok(false);
    }

    rotate_file(path, config, preserve_rotated)
}

/// Rename the active file to a date-stamped rotated file and clean up old rotations.
fn rotate_file(
    path: &Path,
    config: &RotationConfig,
    preserve_rotated: bool,
) -> Result<bool, Box<dyn std::error::Error>> {
    // Whatever has a name of the pattern takes it, also what is never cleaned up.
    let newest = rotated_entries(path)?.pop();
    let newest = newest.map(|entry| (entry.date, entry.counter));
    let (date, counter) = match journal::next_rotation(newest, &current_date_utc()) {
        Ok(next) => next,
        // Only a file that Telltale did not name has such a counter. Events matter more
        // than the size of the log.
        Err(error) => {
            eprintln!("warning: the local JSONL is not rotated: {error}");
            return Ok(false);
        }
    };
    atomic_rename_no_replace(path, &journal::rotated_path(path, &date, counter)?)?;
    #[cfg(test)]
    faults::check(faults::Fault::Rotated)?;

    if !preserve_rotated {
        cleanup_rotated_files(path, config.keep)?;
    }
    sync_parent(path)?;
    Ok(true)
}

fn rotation_components(active: &Path) -> Result<(String, String), Box<dyn std::error::Error>> {
    Ok(journal::rotation_components(active)?)
}

/// A parsed rotated file name, e.g. `telltale-events-2026-06-21.3.jsonl` → (date, counter).
/// The base date-stamped file (`telltale-events-2026-06-21.jsonl`) has counter 0.
#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd)]
struct RotatedFileEntry {
    date: String,
    counter: usize,
    path: PathBuf,
    is_file: bool,
}

/// Parse a rotated file name into its date and counter components.
/// Returns None if the name does not match the exact built-in rotation pattern:
/// `<stem>-YYYY-MM-DD.<ext>` or `<stem>-YYYY-MM-DD.<counter>.<ext>`
fn parse_rotated_name(name: &str, stem: &str, ext: &str) -> Option<(String, usize)> {
    journal::parse_rotated_name(name, stem, ext)
}

/// Everything with a name of the exact built-in rotation pattern, oldest first:
/// by date, and within a day by the number of the counter.
fn rotated_entries(active: &Path) -> Result<Vec<RotatedFileEntry>, Box<dyn std::error::Error>> {
    let parent = active
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let (stem, ext) = rotation_components(active)?;

    let mut rotated = Vec::new();
    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some((date, counter)) = name
            .to_str()
            .and_then(|name| parse_rotated_name(name, &stem, &ext))
        else {
            continue;
        };
        rotated.push(RotatedFileEntry {
            date,
            counter,
            path: entry.path(),
            is_file: entry.file_type().is_ok_and(|kind| kind.is_file()),
        });
    }
    rotated.sort();
    Ok(rotated)
}

/// Delete rotated files beyond `keep`, oldest-first.
/// Only matches the exact built-in rotation pattern to avoid deleting
/// externally-managed files (e.g., logrotate's `telltale-events-20260621.jsonl`).
fn cleanup_rotated_files(active: &Path, keep: usize) -> Result<(), Box<dyn std::error::Error>> {
    let mut rotated = rotated_entries(active)?;
    // Skip directories and symlinks — only manage regular files.
    rotated.retain(|entry| entry.is_file);

    let to_delete = if keep == 0 {
        &rotated[..]
    } else if rotated.len() > keep {
        &rotated[..rotated.len() - keep]
    } else {
        &[][..]
    };

    for file in to_delete {
        // Best-effort cleanup: don't abort the scan if one file can't be deleted.
        if let Err(err) = fs::remove_file(&file.path) {
            let rendered = format!(
                "warning: could not delete rotated log {}: {err}",
                file.path.display()
            );
            eprintln!(
                "{}",
                PrivacySanitizer::sanitize(SanitizationContext::Diagnostic, &rendered)
            );
        }
    }

    Ok(())
}

/// Current UTC date as `YYYY-MM-DD`.
fn current_date_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = secs / 86_400;
    // Days since 1970-01-01 → convert to Y-M-D using a simple algorithm.
    date_from_days_since_epoch(days as i64)
}

/// Convert days since Unix epoch (1970-01-01) to `YYYY-MM-DD`.
fn date_from_days_since_epoch(days: i64) -> String {
    // Civil date algorithm from Howard Hinnant (https://howardhinnant.github.io/date_algorithms.html)
    let z = days + 719_468; // days since 0000-03-01
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests;
