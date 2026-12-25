//! Source-native read errors and shared JSONL reading.
//!
//! This module is not a parser, projection, registry, or record model. Adapters
//! own their native structures and map them directly to canonical acquisition.

use serde_json::Value;
use std::fmt;
use std::fs;
use std::io::Read;

use telltale_schema::clients::ClientId;
use telltale_schema::observation::SourceScale;
use telltale_schema::source::Source;

mod held;
pub(crate) use held::HeldValues;

/// Bounded failure while reading a supported source. Display and Debug stay
/// privacy-safe: they do not include the source path or payload.
#[derive(Debug)]
#[non_exhaustive]
pub(crate) enum SourceReadError {
    Bounded(BoundedReadError),
    Io(std::io::Error),
    Json(serde_json::Error),
    // Keep the error shape identical when SQLite acquisition is compiled out.
    #[cfg_attr(not(feature = "opencode-sqlite"), allow(dead_code))]
    Sqlite,
    #[cfg_attr(not(feature = "opencode-sqlite"), allow(dead_code))]
    Locked,
    #[cfg_attr(not(feature = "opencode-sqlite"), allow(dead_code))]
    ResumeRegressed,
    /// A store has only part of a supported native schema, or lacks its
    /// required columns. Never falls back to another schema.
    #[cfg_attr(not(feature = "opencode-sqlite"), allow(dead_code))]
    UnsupportedSchema,
    /// The store is a retired format the adapter recognized from schema
    /// metadata alone (a [`crate::retired::RetiredSourceFormat`] code).
    #[cfg_attr(not(feature = "opencode-sqlite"), allow(dead_code))]
    RetiredFormat(&'static str),
    SchemaDrift {
        client: ClientId,
        source_id: String,
        detail: &'static str,
    },
}

impl fmt::Display for SourceReadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bounded(error) => formatter.write_str(error.code()),
            Self::Io(error) => write!(formatter, "io error: {error}"),
            Self::Json(error) => write!(formatter, "json parse error: {error}"),
            Self::Sqlite => formatter.write_str("sqlite error"),
            Self::Locked => formatter.write_str("sqlite locked"),
            Self::ResumeRegressed => formatter.write_str("resume_regressed"),
            Self::UnsupportedSchema => formatter.write_str("unsupported_source_schema"),
            Self::RetiredFormat(_) => formatter.write_str("retired_source_format"),
            Self::SchemaDrift {
                client,
                source_id,
                detail,
            } => write!(
                formatter,
                "schema drift for ({}, {source_id}): {detail}",
                client.as_str()
            ),
        }
    }
}

/// Closed, content-free classifications of a failed source read. Bounded and
/// transcript reads report every reason; production reads report only
/// `LimitExceeded` and fail otherwise as `source_read`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundedReadError {
    /// The source does not exist.
    Missing,
    /// Reading the source was denied.
    PermissionDenied,
    /// The source could not be read.
    Unreadable,
    /// The source is not a regular file.
    NonRegularSource,
    /// The source exceeds its read limit.
    LimitExceeded,
    /// The source is malformed.
    MalformedSource,
}

impl BoundedReadError {
    /// The closed failure code.
    pub fn code(self) -> &'static str {
        match self {
            Self::Missing => "source_missing",
            Self::PermissionDenied => "source_permission_denied",
            Self::Unreadable => "source_unreadable",
            Self::NonRegularSource => "non_regular_source",
            Self::LimitExceeded => "source_limit_exceeded",
            Self::MalformedSource => "malformed_source",
        }
    }

    pub(crate) fn from_io(error: std::io::Error) -> Self {
        match error.kind() {
            std::io::ErrorKind::NotFound => Self::Missing,
            std::io::ErrorKind::PermissionDenied => Self::PermissionDenied,
            _ => Self::Unreadable,
        }
    }
}

impl From<std::io::Error> for SourceReadError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<serde_json::Error> for SourceReadError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

#[cfg(feature = "opencode-sqlite")]
impl From<rusqlite::Error> for SourceReadError {
    fn from(error: rusqlite::Error) -> Self {
        Self::from_sqlite(error)
    }
}

#[cfg(feature = "opencode-sqlite")]
impl SourceReadError {
    pub(crate) fn from_sqlite(error: rusqlite::Error) -> Self {
        match error.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DatabaseBusy) | Some(rusqlite::ErrorCode::DatabaseLocked) => {
                Self::Locked
            }
            _ => Self::Sqlite,
        }
    }
}

#[cfg(test)]
pub(crate) fn read_jsonl_values(source: &Source) -> Result<Vec<Value>, SourceReadError> {
    read_jsonl_values_with_limits(source, crate::acquisition::SourceAccess::ByName)
        .map(|(values, _)| values)
}

/// The values and the number of bytes read, which scale the source's bounds.
pub(crate) fn read_jsonl_values_with_limits(
    source: &Source,
    access: crate::acquisition::SourceAccess<'_>,
) -> Result<(Vec<Value>, usize), SourceReadError> {
    let mut values = Vec::new();
    let bytes = each_jsonl_value(source, access, |value| values.push(value))?;
    Ok((values, bytes))
}

/// Reads a source to its end, passes on each value, and returns the number of
/// bytes read. The source is closed when this returns. A failure ends the
/// read: the caller discards what it was passed.
pub(crate) fn each_jsonl_value(
    source: &Source,
    access: crate::acquisition::SourceAccess<'_>,
    mut visit: impl FnMut(Value),
) -> Result<usize, SourceReadError> {
    use crate::acquisition::{AnchoredRead, DirectRead, SourceAccess};
    let (file, max_bytes) = match access {
        SourceAccess::Direct(DirectRead { root, limits }) => {
            let bytes = confined_file_bytes(root, &source.path, limits.bytes)
                .map_err(SourceReadError::Bounded)?;
            check_json_depth(&bytes, limits.json_depth).map_err(|_| limit_error())?;
            let lines = bytes
                .split(|b| *b == b'\n')
                .filter(|line| !line.iter().all(u8::is_ascii_whitespace));
            for (index, line) in lines.enumerate() {
                if index == limits.records {
                    return Err(limit_error());
                }
                visit(serde_json::from_slice(line)?);
            }
            return Ok(bytes.len());
        }
        SourceAccess::Anchored(AnchoredRead { root, max_bytes }) => (
            open_anchored(root, &source.path).map_err(SourceReadError::Bounded)?,
            max_bytes,
        ),
        SourceAccess::Resolved | SourceAccess::Large(_) => (
            open_resolved(&source.path).map_err(SourceReadError::Bounded)?,
            PRODUCTION_SOURCE_BYTES,
        ),
        SourceAccess::ByName => (fs::File::open(&source.path)?, PRODUCTION_SOURCE_BYTES),
    };
    read_production_jsonl(file, max_bytes, visit)
}

pub(crate) const PRODUCTION_RECORD_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const PRODUCTION_SOURCE_BYTES: usize = 128 * 1024 * 1024;
/// What can be read at most of a source over [`PRODUCTION_SOURCE_BYTES`].
pub(crate) const LARGE_SOURCE_BYTES: usize = 1024 * 1024 * 1024;
/// The native units read at most of such a source.
const LARGE_NATIVE_UNITS: usize = 8 * 1024 * 1024;
/// The line buffer kept from one line to the next.
const KEPT_LINE_BYTES: usize = 1024 * 1024;
/// The native unit floor; JSONL session sources scale it by bytes read.
pub(crate) const PRODUCTION_NATIVE_UNITS: usize = 100_000;

/// A read that would exceed one of its bounds.
pub(crate) fn limit_error() -> SourceReadError {
    SourceReadError::Bounded(BoundedReadError::LimitExceeded)
}

// Bound physical bytes before UTF-8/JSON decoding. Limits apply to actual reads,
// including blank records and terminators, not a potentially stale file length.
// The native unit limit scales with the bytes read so far. A transcript read
// may lower the source byte bound; every other bound is the production one.
// One value is parsed at a time; what the caller keeps of it is its own budget.
fn read_production_jsonl(
    mut reader: impl Read,
    source_bytes: usize,
    mut visit: impl FnMut(Value),
) -> Result<usize, SourceReadError> {
    let mut chunk = [0u8; 8192];
    let mut record = Vec::new();
    let mut total = 0usize;
    let mut units = PRODUCTION_NATIVE_UNITS;
    let mut count = 0usize;
    loop {
        let read = match reader.read(&mut chunk) {
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if read == 0 {
            if let Some(value) = decode_production_record(&record, &mut count, units)? {
                drop(record);
                visit(value);
            }
            return Ok(total);
        }
        total = total
            .checked_add(read)
            .filter(|bytes| *bytes <= source_bytes)
            .ok_or_else(limit_error)?;
        units = SourceScale::for_source_bytes(total).apply(PRODUCTION_NATIVE_UNITS);
        #[cfg(test)]
        tests::during_read::after(total);
        for part in chunk[..read].split_inclusive(|byte| *byte == b'\n') {
            record
                .len()
                .checked_add(part.len())
                .filter(|bytes| *bytes <= PRODUCTION_RECORD_BYTES)
                .ok_or_else(limit_error)?;
            record.extend_from_slice(part);
            if part.last() == Some(&b'\n') {
                let value = decode_production_record(&record, &mut count, units)?;
                record.clear();
                // The value of a large line stands for it from here.
                record.shrink_to(KEPT_LINE_BYTES);
                if let Some(value) = value {
                    visit(value);
                }
            }
        }
    }
}

fn decode_production_record(
    record: &[u8],
    count: &mut usize,
    units: usize,
) -> Result<Option<Value>, SourceReadError> {
    let line = std::str::from_utf8(record)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid JSONL UTF-8"))?;
    if line.trim().is_empty() {
        return Ok(None);
    }
    *count = count
        .checked_add(1)
        .filter(|count| *count <= units)
        .ok_or_else(limit_error)?;
    Ok(Some(serde_json::from_str(line)?))
}

/// How the read of a large source ended.
pub(crate) struct LargeRead {
    pub(crate) bytes: usize,
    /// Why the source was not read to its end.
    pub(crate) cut: Option<Cut>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Cut {
    /// It holds more bytes or records than are read.
    Ceiling,
    /// Reading it failed.
    Interrupted,
    /// Its last line is the start of a value. A program may be writing it.
    Unfinished,
    /// The caller wants no more of it.
    Stopped,
}

/// Reads a source over [`PRODUCTION_SOURCE_BYTES`] as far as possible, and at
/// most `most` bytes of it. Passes on
/// the object each line holds, or `None` for a line that holds none or is over
/// the record limit, until `visit` gives `false`. A last line that is still being written is not passed on:
/// it is read once it is whole. The source is closed when this returns.
pub(crate) fn each_large_jsonl_value(
    source: &Source,
    most: usize,
    visit: impl FnMut(Option<Value>) -> bool,
) -> Result<LargeRead, SourceReadError> {
    let file = open_resolved(&source.path).map_err(SourceReadError::Bounded)?;
    Ok(read_large_jsonl(file, most, LARGE_NATIVE_UNITS, visit))
}

/// Whether a line that no line feed ends is the start of a value.
fn is_unfinished(line: &[u8]) -> bool {
    !line.iter().all(u8::is_ascii_whitespace)
        && serde_json::from_slice::<Value>(line).is_err_and(|e| e.is_eof())
}

fn read_large_jsonl(
    mut reader: impl Read,
    source_bytes: usize,
    units: usize,
    mut visit: impl FnMut(Option<Value>) -> bool,
) -> LargeRead {
    let mut chunk = [0u8; 64 * 1024];
    let mut record = Vec::new();
    let mut bytes = 0;
    let mut count = 0;
    // Whether the open line is over the limit, and only its end is looked for.
    let mut too_long = false;
    // Gives why no other record is read.
    let mut line = |record: &[u8], too_long: bool| {
        if !too_long && record.iter().all(u8::is_ascii_whitespace) {
            return None;
        }
        if count == units {
            return Some(Cut::Ceiling);
        }
        count += 1;
        let value = if too_long {
            None
        } else {
            serde_json::from_slice::<Value>(record).ok()
        };
        (!visit(value.filter(Value::is_object))).then_some(Cut::Stopped)
    };
    loop {
        let read = match reader.read(&mut chunk) {
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            // A part of a line says nothing.
            Err(_) => {
                return LargeRead {
                    bytes,
                    cut: Some(Cut::Interrupted),
                };
            }
        };
        if read == 0 {
            let cut = if !too_long && is_unfinished(&record) {
                Some(Cut::Unfinished)
            } else {
                line(&record, too_long)
            };
            return LargeRead { bytes, cut };
        }
        let room = source_bytes - bytes;
        for part in chunk[..read.min(room)].split_inclusive(|byte| *byte == b'\n') {
            too_long |= record.len() + part.len() > PRODUCTION_RECORD_BYTES;
            if too_long {
                record.clear();
            } else {
                record.extend_from_slice(part);
            }
            if part.last() == Some(&b'\n') {
                let cut = line(&record, too_long);
                if cut.is_some() {
                    return LargeRead { bytes, cut };
                }
                too_long = false;
                record.clear();
                record.shrink_to(KEPT_LINE_BYTES);
            }
        }
        bytes += read.min(room);
        if read > room {
            return LargeRead {
                bytes,
                cut: Some(Cut::Ceiling),
            };
        }
    }
}

// Validate the opened object, not a pathname precheck. Nonblocking open avoids
// hanging on a replacement FIFO; no-follow rejects symlinks at the final component.
// On Windows that open bypasses the filter that owns any other reparse point
// (such as a cloud placeholder), so its raw bytes are not the file's content:
// every reparse point is refused here. The confined and resolved readers reopen
// such a file through its filter instead (see `telltale-discover`'s walk).
pub(crate) fn bounded_file_bytes(
    path: &std::path::Path,
    cap: usize,
) -> Result<Vec<u8>, BoundedReadError> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(path).map_err(BoundedReadError::from_io)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if file
            .metadata()
            .map_err(BoundedReadError::from_io)?
            .file_attributes()
            & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
            != 0
        {
            return Err(BoundedReadError::NonRegularSource);
        }
    }
    bounded_bytes(file, cap)
}

/// `bounded_file_bytes` for a source coordinate opened under the trust anchors
/// of the discovery `root` it belongs to (`telltale-discover`'s
/// `open_source_file`): the anchor is resolved once, and no link below it is
/// followed, at the file or any ancestor, even if a pathname is replaced during
/// the open. A path under no anchor is walked strictly from the filesystem root.
/// A refused link is not a regular source.
pub(crate) fn confined_file_bytes(
    root: &telltale_discover::discovery::DiscoveryRoot,
    path: &std::path::Path,
    cap: usize,
) -> Result<Vec<u8>, BoundedReadError> {
    bounded_bytes(open_confined(root, path)?, cap)
}

fn open_confined(
    root: &telltale_discover::discovery::DiscoveryRoot,
    path: &std::path::Path,
) -> Result<fs::File, BoundedReadError> {
    use telltale_discover::discovery::{BoundedDiscoveryError, open_source_file};
    match open_source_file(root, path) {
        Ok(Some(file)) => Ok(file),
        Ok(None) => Err(BoundedReadError::Missing),
        Err(BoundedDiscoveryError::SymlinkRoot) => Err(BoundedReadError::NonRegularSource),
        Err(BoundedDiscoveryError::PermissionDenied) => Err(BoundedReadError::PermissionDenied),
        Err(_) => Err(BoundedReadError::Unreadable),
    }
}

/// A transcript coordinate opened without following links: under the trust
/// anchors of `root` when given, otherwise as an already-resolved path.
/// The opened object must be a regular file.
fn open_anchored(
    root: Option<&telltale_discover::discovery::DiscoveryRoot>,
    path: &std::path::Path,
) -> Result<fs::File, BoundedReadError> {
    let Some(root) = root else {
        return open_resolved(path);
    };
    let file = open_confined(root, path)?;
    if !file
        .metadata()
        .map_err(BoundedReadError::from_io)?
        .is_file()
    {
        return Err(BoundedReadError::NonRegularSource);
    }
    Ok(file)
}

/// `bounded_file_bytes` for a transcript coordinate (see `open_anchored`).
pub(crate) fn anchored_file_bytes(
    root: Option<&telltale_discover::discovery::DiscoveryRoot>,
    path: &std::path::Path,
    cap: usize,
) -> Result<Vec<u8>, BoundedReadError> {
    bounded_bytes(open_anchored(root, path)?, cap)
}

/// An already-resolved (canonical) path opened without following any link or
/// blocking (`telltale-discover`'s `open_resolved_file`), checked to be a
/// regular file. A link anywhere in the path, including one swapped in after
/// resolution, is not a regular source.
fn open_resolved(path: &std::path::Path) -> Result<fs::File, BoundedReadError> {
    use telltale_discover::discovery::{BoundedDiscoveryError, open_resolved_file};
    let file = match open_resolved_file(path) {
        Ok(Some(file)) => file,
        Ok(None) => return Err(BoundedReadError::Missing),
        Err(BoundedDiscoveryError::SymlinkRoot) => return Err(BoundedReadError::NonRegularSource),
        Err(BoundedDiscoveryError::PermissionDenied) => {
            return Err(BoundedReadError::PermissionDenied);
        }
        Err(_) => return Err(BoundedReadError::Unreadable),
    };
    let metadata = file.metadata().map_err(BoundedReadError::from_io)?;
    if !metadata.is_file() {
        return Err(BoundedReadError::NonRegularSource);
    }
    Ok(file)
}

/// `bounded_file_bytes` for an already-resolved path (see `open_resolved`).
pub(crate) fn resolved_file_bytes(
    path: &std::path::Path,
    cap: usize,
) -> Result<Vec<u8>, BoundedReadError> {
    bounded_bytes(open_resolved(path)?, cap)
}

fn bounded_bytes(file: fs::File, cap: usize) -> Result<Vec<u8>, BoundedReadError> {
    let metadata = file.metadata().map_err(BoundedReadError::from_io)?;
    if !metadata.is_file() {
        return Err(BoundedReadError::NonRegularSource);
    }
    if metadata.len() > cap as u64 {
        return Err(BoundedReadError::LimitExceeded);
    }
    let mut bytes = Vec::new();
    file.take(cap as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(BoundedReadError::from_io)?;
    if bytes.len() > cap {
        return Err(BoundedReadError::LimitExceeded);
    }
    Ok(bytes)
}

pub(crate) fn check_json_depth(bytes: &[u8], cap: usize) -> Result<(), ()> {
    let (mut depth, mut string, mut escape) = (0usize, false, false);
    for &b in bytes {
        if string {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                string = false;
            }
        } else {
            match b {
                b'"' => string = true,
                b'{' | b'[' => {
                    depth += 1;
                    if depth > cap {
                        return Err(());
                    }
                }
                b'}' | b']' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
    }
    Ok(())
}

/// Nested string lookup used by adapters that store timestamps and labels inside
/// source envelopes. This does not invent a session id or flatten a record.
pub(crate) fn nested_string_field(value: &Value, key: &str) -> Option<String> {
    field_value(value, key)
        .and_then(Value::as_str)
        .map(ToString::to_string)
}

fn field_value<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    value
        .get(key)
        .or_else(|| value.get("message").and_then(|message| message.get(key)))
        .or_else(|| value.get("payload").and_then(|payload| payload.get(key)))
        .or_else(|| {
            value
                .get("payload")
                .and_then(|payload| payload.get("payload"))
                .and_then(|payload| payload.get(key))
        })
        .or_else(|| {
            value
                .get("session_meta")
                .and_then(|session_meta| session_meta.get(key))
        })
}

/// String values in a source unit, for activity contribution classification.
/// Object keys are not facts. The caller decides which units are tool calls.
pub(crate) fn collect_string_values(value: &Value) -> Vec<String> {
    let mut output = Vec::new();
    collect_string_values_into(value, &mut output);
    output
}

fn collect_string_values_into(value: &Value, output: &mut Vec<String>) {
    match value {
        Value::String(item) => output.push(item.clone()),
        Value::Array(items) => {
            for item in items {
                collect_string_values_into(item, output);
            }
        }
        Value::Object(items) => {
            for item in items.values() {
                collect_string_values_into(item, output);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

#[cfg(test)]
pub(crate) mod tests;
