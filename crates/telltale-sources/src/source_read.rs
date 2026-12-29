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

mod characters;
mod held;
pub(crate) use characters::{decode, without_halves};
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
/// `LimitExceeded` and `MalformedSource`, and fail otherwise as `source_read`.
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
            Some(rusqlite::ErrorCode::DatabaseCorrupt)
            | Some(rusqlite::ErrorCode::NotADatabase) => {
                Self::Bounded(BoundedReadError::MalformedSource)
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

/// The values of a source of which every line decodes, and the number of bytes
/// read.
#[cfg(test)]
pub(crate) fn read_jsonl_values_with_limits(
    source: &Source,
    access: crate::acquisition::SourceAccess<'_>,
) -> Result<(Vec<Value>, usize), SourceReadError> {
    let mut values = Vec::new();
    let read = each_jsonl_value(source, access, true, |value| {
        values.extend(value);
        true
    })?;
    Ok((values, read.bytes))
}

/// How the read of a JSONL source ended.
#[derive(Debug)]
pub(crate) struct JsonlRead {
    pub(crate) bytes: usize,
    /// Whether a line was over the record limit.
    pub(crate) too_long: bool,
    /// Why the source was not read to its end.
    pub(crate) cut: Option<Cut>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Cut {
    /// It holds more bytes or records than are read.
    Ceiling,
    /// Reading it failed.
    Interrupted,
    /// The caller wants no more of it.
    Stopped,
}

/// Reads a source and passes on each value, until `visit` gives `false`. The
/// source is closed when this returns. A failure ends the read: the caller
/// discards what it was passed. A line that does not decode, or is over the
/// record limit, is a failure if the read is `strict`, and is passed on as
/// `None` otherwise, except a last line that is still being written: a later
/// read has it whole. Only a [`SourceAccess::Large`] read ends before the source
/// does, at its bounds or where reading it fails, which fails any other.
///
/// [`SourceAccess::Large`]: crate::acquisition::SourceAccess::Large
pub(crate) fn each_jsonl_value(
    source: &Source,
    access: crate::acquisition::SourceAccess<'_>,
    strict: bool,
    mut visit: impl FnMut(Option<Value>) -> bool,
) -> Result<JsonlRead, SourceReadError> {
    use crate::acquisition::{AnchoredRead, DirectRead, LargeSourceBytes, SourceAccess};
    let (file, bounds) = match access {
        SourceAccess::Direct(DirectRead { root, limits }) => {
            let bytes = confined_file_bytes(root, &source.path, limits.bytes)
                .map_err(SourceReadError::Bounded)?;
            check_json_depth(&bytes, limits.json_depth).map_err(|_| limit_error())?;
            let whole = match bytes.iter().rposition(|byte| *byte == b'\n') {
                Some(end) if !strict && is_unfinished(&bytes[end + 1..]) => &bytes[..end],
                None if !strict && is_unfinished(&bytes) => &[],
                _ => &bytes[..],
            };
            let lines = whole
                .split(|b| *b == b'\n')
                .filter(|line| !line.iter().all(u8::is_ascii_whitespace));
            for (index, line) in lines.enumerate() {
                if index == limits.records {
                    return Err(limit_error());
                }
                visit(value_of(line, strict)?);
            }
            return Ok(JsonlRead {
                bytes: bytes.len(),
                too_long: false,
                cut: None,
            });
        }
        SourceAccess::Anchored(AnchoredRead { root, max_bytes }) => (
            open_anchored(root, &source.path).map_err(SourceReadError::Bounded)?,
            ReadBounds::whole(max_bytes),
        ),
        SourceAccess::Resolved => (
            open_resolved(&source.path).map_err(SourceReadError::Bounded)?,
            ReadBounds::whole(PRODUCTION_SOURCE_BYTES),
        ),
        SourceAccess::Large(LargeSourceBytes(most)) => (
            open_resolved(&source.path).map_err(SourceReadError::Bounded)?,
            ReadBounds {
                bytes: most,
                units: |_| LARGE_NATIVE_UNITS,
                in_part: true,
            },
        ),
        SourceAccess::ByName => (
            fs::File::open(&source.path)?,
            ReadBounds::whole(PRODUCTION_SOURCE_BYTES),
        ),
    };
    read_jsonl(file, bounds, strict, visit)
}

/// Whether a line that no line feed ends is the start of a value.
fn is_unfinished(line: &[u8]) -> bool {
    !line.iter().all(u8::is_ascii_whitespace) && decode::<Value>(line).is_err_and(|e| e.is_eof())
}

/// The value of a line, `None` for one that does not decode. That is a failure if
/// the read is `strict`, which also decodes no line that JSON does not allow.
fn value_of(line: &[u8], strict: bool) -> Result<Option<Value>, SourceReadError> {
    if strict {
        return Ok(Some(serde_json::from_slice(line)?));
    }
    Ok(decode(line).ok())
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

/// What is read at most of a source.
#[derive(Clone, Copy)]
struct ReadBounds {
    bytes: usize,
    /// The records, by the bytes read so far.
    units: fn(usize) -> usize,
    /// Whether what was read before a bound or a failed read counts. Either
    /// fails the source otherwise.
    in_part: bool,
}

impl ReadBounds {
    /// A transcript read may lower the byte bound; the others are the production
    /// ones.
    fn whole(bytes: usize) -> Self {
        Self {
            bytes,
            units: |bytes| SourceScale::for_source_bytes(bytes).apply(PRODUCTION_NATIVE_UNITS),
            in_part: false,
        }
    }
}

// Bound physical bytes before UTF-8/JSON decoding. Limits apply to actual reads,
// including blank records and terminators, not a potentially stale file length.
// One value is parsed at a time; what the caller keeps of it is its own budget.
// Of a line over the record limit nothing is held.
fn read_jsonl(
    mut reader: impl Read,
    bounds: ReadBounds,
    strict: bool,
    mut visit: impl FnMut(Option<Value>) -> bool,
) -> Result<JsonlRead, SourceReadError> {
    let mut chunk = [0u8; 8192];
    let mut record = Vec::new();
    // Whether the open line is over the limit, and only its end is looked for.
    let mut too_long = false;
    let mut count = 0;
    let mut end = JsonlRead {
        bytes: 0,
        too_long: false,
        cut: None,
    };
    let cut = |end, cut, error| {
        let cut = Some(cut);
        bounds
            .in_part
            .then_some(JsonlRead { cut, ..end })
            .ok_or(error)
    };
    loop {
        let read = match reader.read(&mut chunk) {
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            // A part of a line says nothing.
            Err(error) => return cut(end, Cut::Interrupted, error.into()),
        };
        // The value of a last line that no line feed ends.
        let mut unended = None;
        if read == 0 && !strict && !too_long && !record.is_empty() {
            match decode(&record) {
                Err(error) if error.is_eof() && !record.iter().all(u8::is_ascii_whitespace) => {
                    return Ok(end);
                }
                value => unended = Some(value.ok()),
            }
        }
        let room = bounds.bytes - end.bytes;
        if read > room && !bounds.in_part {
            return Err(limit_error());
        }
        end.bytes += read.min(room);
        #[cfg(test)]
        if read > 0 {
            tests::during_read::after(end.bytes);
        }
        let mut parts = chunk[..read.min(room)].split_inclusive(|byte| *byte == b'\n');
        // The end of the source ends its last line.
        let mut last = (read == 0).then_some(&[][..]);
        while let Some(part) = parts.next().or_else(|| last.take()) {
            too_long |= record.len() + part.len() > PRODUCTION_RECORD_BYTES;
            if too_long && strict {
                return Err(limit_error());
            }
            if too_long {
                end.too_long = true;
                record.clear();
            } else {
                record.extend_from_slice(part);
            }
            if read > 0 && part.last() != Some(&b'\n') {
                continue;
            }
            let line = std::str::from_utf8(&record);
            if too_long || !line.is_ok_and(|line| line.trim().is_empty()) {
                if count == (bounds.units)(end.bytes) {
                    return cut(end, Cut::Ceiling, limit_error());
                }
                count += 1;
                let value = match line {
                    _ if too_long => None,
                    Ok(line) => match unended.take() {
                        Some(value) => value,
                        None => value_of(line.as_bytes(), strict)?,
                    },
                    Err(_) if strict => {
                        let invalid = std::io::ErrorKind::InvalidData;
                        return Err(std::io::Error::new(invalid, "invalid JSONL UTF-8").into());
                    }
                    Err(_) => None,
                };
                record.clear();
                // The value of a large line stands for it from here.
                record.shrink_to(KEPT_LINE_BYTES);
                if !visit(value) {
                    end.cut = Some(Cut::Stopped);
                    return Ok(end);
                }
            }
            record.clear();
            too_long = false;
        }
        if read == 0 {
            return Ok(end);
        }
        if read > room {
            return cut(end, Cut::Ceiling, limit_error());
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
    bounded_bytes(open_by_name(path)?, cap)
}

fn open_by_name(path: &std::path::Path) -> Result<fs::File, BoundedReadError> {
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
    Ok(file)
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
    crate::acquisition::opened::note(crate::acquisition::opened::Read::File(path, &file));
    Ok(file)
}

/// Reads the start of a regular file that a source names, opened as the source
/// was but without following a final link. `most` says by the length of the file
/// how many bytes are read; `None` reads none of it and is over the limit. Also
/// returned is whether that was all of the file.
pub(crate) fn file_beside(
    access: crate::acquisition::SourceAccess<'_>,
    path: &std::path::Path,
    most: impl FnOnce(u64) -> Option<usize>,
) -> Result<(Vec<u8>, bool), BoundedReadError> {
    use crate::acquisition::SourceAccess;
    let file = match access {
        SourceAccess::Direct(direct) => open_confined(direct.root, path),
        SourceAccess::Anchored(anchored) => open_anchored(anchored.root, path),
        SourceAccess::Resolved | SourceAccess::Large(_) => open_resolved(path),
        SourceAccess::ByName => open_by_name(path),
    }?;
    let metadata = file.metadata().map_err(BoundedReadError::from_io)?;
    if !metadata.is_file() {
        return Err(BoundedReadError::NonRegularSource);
    }
    let most = most(metadata.len()).ok_or(BoundedReadError::LimitExceeded)?;
    let mut bytes = Vec::new();
    file.take(most as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(BoundedReadError::from_io)?;
    let whole = bytes.len() <= most;
    bytes.truncate(most);
    Ok((bytes, whole))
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

pub(crate) fn field_value<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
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

/// The strings of a record that requests a tool, without what a call
/// returned: tool output is no activity of the request. Left out are the
/// output of its result blocks or parts and the harness's own copy of it.
pub(crate) fn collect_request_strings(record: &Value) -> Vec<String> {
    const COPIES: [&str; 2] = ["toolUseResult", "toolCallResult"];
    const BLOCKS: [&str; 4] = ["/message/content", "/content", "/message/parts", "/parts"];
    let is_result = |block: &Value| {
        block.get("type").and_then(Value::as_str) == Some("tool_result")
            || block.get("functionResponse").is_some()
    };
    let blocks = |path: &&str| record.pointer(path).and_then(Value::as_array);
    if !COPIES.iter().any(|copy| record.get(copy).is_some())
        && !BLOCKS.iter().filter_map(blocks).flatten().any(is_result)
    {
        return collect_string_values(record);
    }
    let mut request = record.clone();
    if let Some(members) = request.as_object_mut() {
        members.retain(|key, _| !COPIES.contains(&key.as_str()));
    }
    for path in BLOCKS {
        let blocks = request.pointer_mut(path).and_then(Value::as_array_mut);
        for block in blocks
            .into_iter()
            .flatten()
            .filter(|block| is_result(block))
        {
            if let Some(response) = block
                .get_mut("functionResponse")
                .and_then(Value::as_object_mut)
            {
                response.remove("response");
            } else if let Some(members) = block.as_object_mut() {
                members.retain(|key, _| !matches!(key.as_str(), "content" | "output" | "result"));
            }
        }
    }
    collect_string_values(&request)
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
