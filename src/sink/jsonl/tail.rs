//! Adding to the local JSONL, and what is done about a last line without a line
//! end. The caller holds the sidecar lock of the log, so no other Telltale process
//! is in the middle of a write.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use telltale_schema::event::{EVENT3_MAX_INPUT_BYTES, parse_event_timestamp};

use crate::event::{PrivacySanitizer, SanitizationContext};
use crate::file_lock::{FileInfo, SidecarLock, log_file_info, open_log, safe_path_info};
use crate::sink::outbox::is_canonical_record;

/// The members that every release starts a record with, in this order, and what it
/// writes there. What follows the schema version is not compared: any unfinished text
/// that starts like this at the end of our own log is taken for a record of ours.
const RECORD_START: [(&str, Value); 8] = [
    ("timestamp", Value::Time),
    ("event_time", Value::Optional(&[])),
    ("observed_at", Value::Time),
    ("ingested_at", Value::Time),
    (
        "time_source",
        Value::Of(&["observed", "source", "override"]),
    ),
    ("time_confidence", Value::Of(&["low", "medium", "high"])),
    (
        "time_override_reason",
        Value::Optional(&[
            "missing_source_timestamp",
            "unparseable_source_timestamp",
            "source_timestamp_future_skew",
        ]),
    ),
    ("schema_version", Value::Of(&["3.0"])),
];

enum Value {
    Time,
    Of(&'static [&'static str]),
    /// The member can be missing. Without a list, any text can be there.
    Optional(&'static [&'static str]),
}

impl Value {
    /// Whether `text` is such a value, or the start of one if it is not `whole`.
    fn allows(&self, text: &[u8], whole: bool) -> bool {
        match self {
            Self::Optional([]) => true,
            Self::Of(known) | Self::Optional(known) => known.iter().any(|known| {
                known.as_bytes().starts_with(text) && (!whole || known.len() == text.len())
            }),
            // One of these completes every start of a time.
            Self::Time => [b"2001-10-10T00:00:00.000Z", b"2001-11-11T00:00:00.000Z"]
                .iter()
                .any(|rest| {
                    let missing = rest.get(text.len()..).unwrap_or_default();
                    let time = [text, missing].concat();
                    (!whole || missing.is_empty())
                        && time.len() == rest.len()
                        && time[10] == b'T'
                        && time.ends_with(b"Z")
                        && std::str::from_utf8(&time)
                            .is_ok_and(|time| parse_event_timestamp(time).is_some())
                }),
        }
    }
}

/// Whether nothing in the start of `line` contradicts a record of Telltale. `line`
/// is JSON that ends early. One that ends before anything could contradict counts
/// too: this is Telltale's own log, and refusing would stop it after a full disk.
fn starts_as_a_record(line: &[u8]) -> bool {
    let mut rest = line;
    for (index, (name, value)) in RECORD_START.iter().enumerate() {
        let before = if index == 0 { '{' } else { ',' };
        let member = format!("{before}\"{name}\":\"");
        let compared = rest.len().min(member.len());
        if rest[..compared] != member.as_bytes()[..compared] {
            if matches!(value, Value::Optional(_)) {
                continue;
            }
            return false;
        }
        rest = &rest[compared..];
        let mut escaped = false;
        let end = rest.iter().position(|byte| {
            let ends = *byte == b'"' && !escaped;
            escaped = *byte == b'\\' && !escaped;
            ends
        });
        if !value.allows(&rest[..end.unwrap_or(rest.len())], end.is_some()) {
            return false;
        }
        let Some(end) = end else {
            return true;
        };
        rest = &rest[end + 1..];
    }
    true
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Tail {
    /// The log is missing, empty or ends with a line end.
    Whole,
    /// It does now.
    Repaired,
    /// It does not, and what is there is neither part of a record nor a record. It
    /// is left as it is. Holds what to tell the user, which has to fit a diagnostic.
    Refused(String),
}

/// Look at what follows the last line end of a log and put it right in the same
/// handle: remove a record whose write did not end, or end a line that lacks only
/// its line end. `confirmed` is how much of the file was already read as records.
pub(crate) fn repair_tail(
    path: &Path,
    lock: &SidecarLock,
    confirmed: u64,
) -> Result<Tail, Box<dyn std::error::Error>> {
    if safe_path_info(path)?.is_none_or(|info| info.length == 0) {
        return Ok(Tail::Whole);
    }
    let (mut file, _, info) = open_log(path)?;
    // No record is longer, so nothing before this has to be looked at.
    let start = info
        .length
        .saturating_sub(EVENT3_MAX_INPUT_BYTES as u64 + 1);
    let mut end = read_range(&mut file, start, info.length)?;
    let line = end.iter().rposition(|byte| *byte == b'\n');
    end.drain(..line.map_or(0, |line| line + 1));
    if end.is_empty() {
        return Ok(Tail::Whole);
    }
    let start = info.length - end.len() as u64;
    if line.is_none() && start > 0 {
        return Ok(Tail::Refused(
            "the last line of the local JSONL has no end and is too long for a Telltale record. Stop Telltale, copy the log, then remove that line".into(),
        ));
    }
    let action = if start < confirmed { None } else { judge(&end) };
    let Some(action) = action else {
        let what = if end.iter().all(|byte| *byte == 0) {
            "zero bytes, as after a power loss"
        } else {
            "bytes that are no Telltale record"
        };
        return Ok(Tail::Refused(format!(
            "the local JSONL ends with {} {what}. Stop Telltale, copy the log, then cut the original to its first {start} bytes",
            end.len()
        )));
    };
    verify_unchanged(&file, path, info, info.length..=info.length)?;
    lock.verify_lock()?;
    let told = match action {
        Action::Cut => {
            truncate(&file, start)?;
            format!(
                "removed {} bytes of a record whose write had not ended",
                end.len()
            )
        }
        Action::End => {
            write(&mut file, b"\n")?;
            "added the missing line end of the last record".to_owned()
        }
    };
    sync(&file)?;
    warn(&format!(
        "the local JSONL did not end with a whole line: {told}"
    ));
    Ok(Tail::Repaired)
}

#[derive(Debug, Eq, PartialEq)]
enum Action {
    Cut,
    End,
}

/// What to do about a last line without a line end, if that is certain.
fn judge(line: &[u8]) -> Option<Action> {
    // A character may be cut in two, but nothing else may be wrong with the text.
    if std::str::from_utf8(line).is_err_and(|error| error.error_len().is_some()) {
        return None;
    }
    match serde_json::from_slice::<serde::de::IgnoredAny>(line) {
        Ok(_) => (line.ends_with(b"}") && is_canonical_record(line)).then_some(Action::End),
        Err(error) if error.is_eof() => starts_as_a_record(line).then_some(Action::Cut),
        Err(_) => None,
    }
}

/// Append a batch and sync it. After a write that failed halfway, such as on a full
/// disk, the log is cut back to what it was. After a failed sync it is not: the
/// bytes can already be stored or read. Returns whether the file is new.
pub(super) fn append(
    path: &Path,
    bytes: &[u8],
    lock: &SidecarLock,
) -> Result<bool, Box<dyn std::error::Error>> {
    let (mut file, created, info) = open_log(path)?;
    if info.length > 0 && read_range(&mut file, info.length - 1, info.length)? != b"\n" {
        return Err("the local JSONL does not end with a line end".into());
    }
    if let Err(error) = write(&mut file, bytes) {
        if let Err(undo) = undo_write(&mut file, path, info, bytes, lock) {
            warn(&format!(
                "part of a batch may be left at the end of the local JSONL: {undo}"
            ));
        }
        return Err(error.into());
    }
    if let Err(error) = sync(&file) {
        warn(
            "events were added to the local JSONL but may not be stored safely; what the next scan finds again is there twice",
        );
        return Err(error.into());
    }
    let current = safe_path_info(path)?.ok_or("log target disappeared during append")?;
    if current.identity != info.identity || current.links != info.links {
        return Err("log target changed during append".into());
    }
    Ok(created)
}

/// Remove what a failed write of `bytes` left, if it is certain that nothing else is
/// after `before`.
fn undo_write(
    file: &mut File,
    path: &Path,
    before: FileInfo,
    bytes: &[u8],
    lock: &SidecarLock,
) -> Result<(), Box<dyn std::error::Error>> {
    let longest = before.length + bytes.len() as u64;
    let length = verify_unchanged(file, path, before, before.length..=longest)?;
    if length == before.length {
        return Ok(());
    }
    let written = read_range(file, before.length, length)?;
    if !bytes.starts_with(&written) {
        return Err("it holds something else".into());
    }
    lock.verify_lock()?;
    truncate(file, before.length)?;
    sync(file)?;
    Ok(())
}

/// The length of the open file, once it is certain that it is still the log and has
/// one of the `lengths`.
fn verify_unchanged(
    file: &File,
    path: &Path,
    before: FileInfo,
    lengths: std::ops::RangeInclusive<u64>,
) -> Result<u64, Box<dyn std::error::Error>> {
    let now = log_file_info(file)?;
    let at_path = safe_path_info(path)?;
    let same = |info: FileInfo| info.identity == before.identity && info.links == before.links;
    if !same(now) || !at_path.is_some_and(same) || !lengths.contains(&now.length) {
        return Err("log target changed during append".into());
    }
    Ok(now.length)
}

fn read_range(file: &mut File, start: u64, end: u64) -> io::Result<Vec<u8>> {
    file.seek(SeekFrom::Start(start))?;
    let mut bytes = Vec::new();
    file.take(end - start).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != end - start {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(bytes)
}

fn write(file: &mut File, bytes: &[u8]) -> io::Result<()> {
    #[cfg(test)]
    if let Some(written) = faults::next_write() {
        file.seek(SeekFrom::End(0))?;
        file.write_all(&bytes[..written.min(bytes.len())])?;
        return Err(io::ErrorKind::StorageFull.into());
    }
    file.seek(SeekFrom::End(0))?;
    file.write_all(bytes)
}

fn truncate(file: &File, length: u64) -> io::Result<()> {
    #[cfg(test)]
    faults::check(faults::Fault::Truncate)?;
    file.set_len(length)
}

fn sync(file: &File) -> io::Result<()> {
    #[cfg(test)]
    faults::check(faults::Fault::Sync)?;
    file.sync_all()
}

fn warn(text: &str) {
    let text = format!("warning: {text}");
    eprintln!(
        "{}",
        PrivacySanitizer::sanitize(SanitizationContext::Diagnostic, &text)
    );
}

#[cfg(test)]
pub(crate) mod faults;
