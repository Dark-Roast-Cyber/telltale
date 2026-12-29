use std::fs;

use rusqlite::Connection;
use tempfile::tempdir;

use crate::source_read::SourceReadError;
use telltale_schema::clients::{ClientId, SourceKind};
use telltale_schema::source::Source;

use super::native::extract_opencode_native_source;
use crate::acquisition::{OpenCodeSqliteReadOptions, SourceRead};

/// The v2 tables and columns the reader requires, and nothing else.
const V2_TABLES: &str = "create table session_v2 (id text primary key, agent text, model text);
    create table session_message (id text primary key, session_id text, type text, seq integer,
        time_created integer, time_updated integer, data text);";

fn read(path: std::path::PathBuf) -> Result<usize, SourceReadError> {
    let read = SourceRead::new(OpenCodeSqliteReadOptions::default());
    extract_opencode_native_source(&source(path), read, None, None)
        .map(|extraction| extraction.records.len())
}

#[test]
fn sqlite_errors_keep_locked_distinction_without_raw_diagnostics() {
    use crate::acquisition::map_store_read;
    use rusqlite::ffi;

    let (read, malformed) = ("source_read", "malformed_source");
    for (code, locked, expected) in [
        (ffi::SQLITE_BUSY, true, read),
        (ffi::SQLITE_LOCKED, true, read),
        (ffi::SQLITE_ERROR, false, read),
        (ffi::SQLITE_CANTOPEN, false, read),
        (ffi::SQLITE_PERM, false, read),
        (ffi::SQLITE_IOERR, false, read),
        (ffi::SQLITE_PROTOCOL, false, read),
        (ffi::SQLITE_CORRUPT, false, malformed),
        (ffi::SQLITE_NOTADB, false, malformed),
    ] {
        let error = SourceReadError::from_sqlite(rusqlite::Error::SqliteFailure(
            ffi::Error::new(code),
            Some("private-path-marker private-SQL-marker".into()),
        ));
        assert_eq!(matches!(error, SourceReadError::Locked), locked);
        assert!(!format!("{error} {error:?}").contains("private-"));
        assert_eq!(map_store_read(error).code(), expected, "{code}");
    }
}

fn source(path: std::path::PathBuf) -> Source {
    Source {
        client: ClientId::OpenCode,
        kind: SourceKind::Sqlite,
        source_id: "opencode.sqlite".to_string(),
        path,
    }
}

#[test]
fn sqlite_identity_does_not_accept_json_bytes() {
    let temp = tempdir().expect("tempdir");
    let path = temp.path().join("not-a-database.db");
    fs::write(&path, b"{\"role\":\"assistant\",\"content\":\"synthetic\"}").expect("fixture");
    let error = read(path).expect_err("json bytes are not sqlite");
    let malformed = crate::source_read::BoundedReadError::MalformedSource;
    assert!(matches!(error, SourceReadError::Bounded(reason) if reason == malformed));
    assert!(!error.to_string().contains("synthetic"));
}

/// OpenCode's older `message`/`part` store is recognized as the retired
/// format, and a store with neither those nor the v2 tables is refused as an
/// unsupported schema: neither is read as empty, and no row reaches the error.
#[test]
fn stores_without_v2_tables_fail_as_retired_or_unsupported_instead_of_empty() {
    let temp = tempdir().expect("tempdir");
    for (name, schema, retired) in [
        (
            "legacy.db",
            "create table message (id text, session_id text, data text);
             create table part (id text, message_id text, session_id text, time_updated integer, data text);
             insert into message values ('m', 's', '{\"role\":\"user\"}');
             insert into part values ('p', 'm', 's', 1, '{\"type\":\"text\",\"text\":\"private-legacy-text\"}');",
            true,
        ),
        ("message-only.db", "create table message (id text, session_id text, data text);", false),
        ("unrelated.db", "create table unrelated (id text);", false),
        ("empty.db", "", false),
    ] {
        let path = temp.path().join(name);
        Connection::open(&path)
            .unwrap()
            .execute_batch(schema)
            .unwrap();
        let error = read(path).expect_err(name);
        if retired {
            assert!(
                matches!(error, SourceReadError::RetiredFormat("opencode_message_part")),
                "{name}"
            );
        } else {
            assert!(matches!(error, SourceReadError::UnsupportedSchema), "{name}");
        }
        assert!(!format!("{error} {error:?}").contains("private-"));
    }
}

#[test]
fn readonly_acquisition_reads_wal_and_preserves_five_second_busy_timeout() {
    let temp = tempdir().unwrap();
    let wal_path = temp.path().join("wal.db");
    let writer = Connection::open(&wal_path).unwrap();
    let row = |id: &str, seq: i64| {
        format!("insert into session_message values ('{id}', 's', 'user', {seq}, 1, 1, '{{}}');")
    };
    writer
        .execute_batch(&format!(
            "pragma journal_mode=WAL; {V2_TABLES} {}",
            row("m", 1)
        ))
        .unwrap();
    writer
        .execute_batch(&format!("begin immediate; {}", row("n", 2)))
        .unwrap();
    assert_eq!(read(wal_path).unwrap(), 1);
    writer.execute_batch("rollback").unwrap();

    let locked_path = temp.path().join("locked.db");
    let exclusive = Connection::open(&locked_path).unwrap();
    exclusive
        .execute_batch(&format!("{V2_TABLES} begin exclusive;"))
        .unwrap();
    let started = std::time::Instant::now();
    let err = read(locked_path).expect_err("locked read must fail");
    assert!(matches!(err, SourceReadError::Locked));
    assert!(started.elapsed() >= std::time::Duration::from_millis(4_800));
    exclusive.execute_batch("rollback").unwrap();
}

mod v2;
