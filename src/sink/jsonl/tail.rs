//! Adding to the local JSONL, and what is done about a last line without a line
//! end. The caller holds the sidecar lock of the log, so no other Telltale process
//! is in the middle of a write.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

use telltale_schema::event::EVENT3_MAX_INPUT_BYTES;

use crate::event::{PrivacySanitizer, SanitizationContext};
use crate::file_lock::{FileInfo, SidecarLock, log_file_info, open_log, safe_path_info};
use crate::sink::outbox::is_canonical_record;

/// How every record starts that any release wrote.
const RECORD_START: &[u8] = br#"{"timestamp":""#;

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Tail {
    /// The log is missing, empty or ends with a line end.
    Whole,
    /// It does now.
    Repaired,
    /// It does not, and what is there is neither part of a record nor a record. It
    /// is left as it is. Holds what to tell the user.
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
        return Ok(Tail::Refused(format!(
            "the last line of the local JSONL {} has no line end and is longer than any Telltale record; it is kept. Remove that line to go on",
            path.display()
        )));
    }
    let action = if start < confirmed { None } else { judge(&end) };
    let Some(action) = action else {
        return Ok(Tail::Refused(format!(
            "the local JSONL {} ends, from byte {start} on, with something that is not an unfinished Telltale record; it is kept. Remove what follows that byte to go on",
            path.display()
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
    warn(&format!("{told} from {}", path.display()));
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
        Err(error) if error.is_eof() => {
            let compared = line.len().min(RECORD_START.len());
            (line[..compared] == RECORD_START[..compared]).then_some(Action::Cut)
        }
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
                "part of a batch may be left at the end of {}: {undo}",
                path.display()
            ));
        }
        return Err(error.into());
    }
    if let Err(error) = sync(&file) {
        warn(&format!(
            "events were added to {} but may not be stored safely; what the next scan finds again is there twice",
            path.display()
        ));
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

/// Failures of the file system, for the calling thread.
#[cfg(test)]
pub(crate) mod faults {
    use std::cell::RefCell;
    use std::io;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) enum Fault {
        /// Write this much of the next batch, then fail.
        Write(usize),
        Truncate,
        Sync,
    }

    thread_local!(static NEXT: RefCell<Vec<Fault>> = const { RefCell::new(Vec::new()) });

    /// Let each of these happen once.
    pub(crate) fn set(faults: &[Fault]) {
        NEXT.set(faults.to_vec());
    }

    fn take(matches: impl Fn(&Fault) -> bool) -> Option<Fault> {
        NEXT.with_borrow_mut(|next| {
            let index = next.iter().position(matches)?;
            Some(next.remove(index))
        })
    }

    pub(super) fn next_write() -> Option<usize> {
        match take(|fault| matches!(fault, Fault::Write(_)))? {
            Fault::Write(written) => Some(written),
            _ => None,
        }
    }

    pub(super) fn check(fault: Fault) -> io::Result<()> {
        match take(|next| *next == fault) {
            Some(_) => Err(io::Error::other("synthetic failure")),
            None => Ok(()),
        }
    }
}
