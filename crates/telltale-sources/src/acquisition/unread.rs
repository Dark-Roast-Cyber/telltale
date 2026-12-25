//! How much a source that failed holds. It is counted without being understood:
//! what stays unread is news as it grows, not only that something does.

use std::fs::File;
use std::io::{BufRead, BufReader, Read};

use telltale_schema::clients::SourceKind;
use telltale_schema::source::Source;

use super::{MAX_LARGE_SOURCE_BYTES, reads_large_sources};
use crate::source_read::PRODUCTION_SOURCE_BYTES;

/// The lines or rows of `source`; `None` where they cannot be counted. Of an
/// OpenCode store those written after `since`, the position up to which it was read.
#[doc(hidden)]
pub fn stored_records(source: &Source, since: Option<i64>) -> Option<u64> {
    match source.kind {
        SourceKind::Sqlite => rows(source, since),
        SourceKind::Jsonl | SourceKind::ArchivedJsonl | SourceKind::HeadlessJsonl => {
            lines(source).ok()?
        }
        _ => None,
    }
}

/// The lines that are not blank, within the bytes that a source may have.
fn lines(source: &Source) -> std::io::Result<Option<u64>> {
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A pipe put in its place would keep the scan waiting for a writer.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(&source.path)?;
    if !file.metadata()?.is_file() {
        return Ok(None);
    }
    let most = if reads_large_sources(source) {
        MAX_LARGE_SOURCE_BYTES
    } else {
        PRODUCTION_SOURCE_BYTES
    };
    let mut reader = BufReader::new(file.take(most as u64));
    let (mut lines, mut blank) = (0, true);
    loop {
        let bytes = reader.fill_buf()?;
        if bytes.is_empty() {
            return Ok(Some(lines + u64::from(!blank)));
        }
        for byte in bytes {
            if *byte == b'\n' {
                lines += u64::from(!blank);
                blank = true;
            } else {
                blank &= byte.is_ascii_whitespace();
            }
        }
        let read = bytes.len();
        reader.consume(read);
    }
}

#[cfg(not(feature = "opencode-sqlite"))]
fn rows(_: &Source, _: Option<i64>) -> Option<u64> {
    None
}

/// Rows that are looked at in one table, those stored last. They are counted
/// again in every scan until the store can be read.
#[cfg(feature = "opencode-sqlite")]
const COUNTED_ROWS: i64 = 1 << 16;

#[cfg(feature = "opencode-sqlite")]
fn rows(source: &Source, since: Option<i64>) -> Option<u64> {
    use rusqlite::{Connection, OpenFlags};

    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY;
    let connection = Connection::open_with_flags(&source.path, flags).ok()?;
    connection
        .busy_timeout(std::time::Duration::from_millis(500))
        .ok()?;
    let count = |sql: &str, since: i64| {
        let count = connection.query_row(sql, [since, COUNTED_ROWS], |row| row.get::<_, i64>(0));
        count.ok().and_then(|count| u64::try_from(count).ok())
    };
    let since = since.unwrap_or(i64::MIN);
    match source.source_id.as_str() {
        "openclaw.sqlite" => count(
            "select count(*) from (select 1 from transcript_events where ?1 is not null limit ?2)",
            since,
        ),
        // Its messages, and parts, which an older store has none of. A time that
        // is no number is no reason not to count a row.
        "opencode.sqlite" => {
            let written = |table: &str| {
                let sql = format!(
                    "select count(*) from (select time_updated from {table} \
                     order by rowid desc limit ?2) \
                     where typeof(time_updated) is not 'integer' or time_updated > ?1"
                );
                count(&sql, since)
            };
            let parts = written("session_part").unwrap_or_default();
            written("session_message").map(|messages| messages + parts)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use telltale_schema::clients::ClientId;

    #[test]
    fn lines_are_counted_whatever_they_hold() {
        let directory = tempfile::tempdir().unwrap();
        let source = Source {
            client: ClientId::Codex,
            kind: SourceKind::Jsonl,
            source_id: "codex.sessions".to_owned(),
            path: directory.path().join("rollout.jsonl"),
        };
        assert_eq!(stored_records(&source, None), None);
        for (text, lines) in [("", 0), ("\n \n", 0), ("{}", 1), ("{}\n\r\nnot JSON\n[", 3)] {
            std::fs::write(&source.path, text).unwrap();
            assert_eq!(stored_records(&source, None), Some(lines), "{text:?}");
        }
    }
}
