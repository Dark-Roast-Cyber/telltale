//! Private-path validation and SQLite opening for the outbox database.

use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[cfg(test)]
use super::MAX_CAPACITY_SCAN_BYTES;
use super::{OUTBOX_OPEN_PROFILE, Outbox};
use crate::event::{PrivacySanitizer, SanitizationContext};
use crate::file_lock::{SidecarLock, paths_identity_equivalent};
use crate::sink::{DeliveryError, DeliveryErrorClass};

const OUTBOX_SCHEMA_VERSION: i64 = 6;
#[cfg(unix)]
const OUTBOX_DIRECTORY_MODE: u32 = 0o700;
#[cfg(unix)]
const OUTBOX_DATABASE_MODE: u32 = 0o600;

/// Acquire the per-outbox admission and dispatch owner. Durable writers hold
/// this sidecar from recovery and capacity inspection through canonical append and
/// follow-up reconciliation. Standalone dispatch holds it from before opening
/// the outbox through all selections, transport attempts, and result commits.
/// It coordinates local Telltale writers without making the outbox a distributed
/// lock service.
pub(crate) fn acquire_admission_lock(
    path: &Path,
) -> Result<SidecarLock, Box<dyn std::error::Error>> {
    ensure_private_parent(path_parent(path))?;
    SidecarLock::acquire_lock_only(path)
}

/// Refuses while another process writes to the database, which it can do without
/// the lock beside it. Creates nothing and does not wait. Anything else that is
/// wrong with the outbox is left to its user to find.
pub(crate) fn refuse_if_database_held(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    if validate_private_database(path).is_err() {
        return Ok(());
    }
    let held = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
        .and_then(|connection| {
            connection.busy_timeout(std::time::Duration::ZERO)?;
            connection.execute_batch("BEGIN IMMEDIATE; ROLLBACK")
        })
        .map_err(|error| storage_error("look for another writer", error));
    match held {
        Err(error) if crate::file_lock::is_lock_busy(&*error) => Err(error),
        _ => Ok(()),
    }
}

/// Reject a durable outbox path that can resolve to the canonical JSONL
/// journal. This runs before the outbox parent, database, or admission sidecar
/// is created. The rollback-journal name is checked as well because the
/// selected DELETE journal mode can create it during SQLite transactions.
pub(crate) fn validate_outbox_jsonl_paths(
    outbox_path: &Path,
    jsonl_path: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let jsonl_lock_path = path_with_suffix(jsonl_path, ".lock");
    let jsonl_candidates = [
        (jsonl_path, "canonical JSONL path"),
        (&jsonl_lock_path, "canonical JSONL coordination sidecar"),
    ];
    let mut sqlite_candidates = vec![(outbox_path, "durable outbox path")];
    let journal_path = OUTBOX_OPEN_PROFILE
        .journal_mode
        .eq_ignore_ascii_case("delete")
        .then(|| path_with_suffix(outbox_path, "-journal"));
    if let Some(journal_path) = journal_path.as_ref() {
        sqlite_candidates.push((journal_path, "durable outbox rollback journal path"));
    }

    for (sqlite_path, sqlite_name) in &sqlite_candidates {
        for (jsonl_path, jsonl_name) in &jsonl_candidates {
            if paths_identity_equivalent(sqlite_path, jsonl_path)
                .map_err(|error| storage_error("validate JSONL/outbox paths", error))?
            {
                return Err(storage_message(format!(
                    "{sqlite_name} collides with {jsonl_name}"
                )));
            }
        }
    }
    Ok(())
}

/// Validate the private outbox path without creating a missing parent or
/// opening the database. Missing path components remain valid prospective
/// storage; existing components and an existing database retain the same
/// private ownership/mode checks used during activation.
pub(crate) fn validate_outbox_path_without_activation(
    outbox_path: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let parent = path_parent(outbox_path);
    match fs::symlink_metadata(parent) {
        // It will be made private when it is used.
        #[cfg(unix)]
        Ok(_) if empty_unprivate_directory(parent).is_some() => {}
        Ok(_) => validate_private_directory(parent)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    match fs::symlink_metadata(outbox_path) {
        Ok(_) => validate_private_database(outbox_path)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

/// The outbox database and every name kept beside it: the admission lock and
/// SQLite's rollback, write-ahead and shared-memory files. No other writer,
/// such as the diagnostics file, may use any of them.
pub(crate) fn reserved_outbox_paths(outbox_path: &Path) -> [PathBuf; 5] {
    [
        outbox_path.to_path_buf(),
        path_with_suffix(outbox_path, ".lock"),
        path_with_suffix(outbox_path, "-journal"),
        path_with_suffix(outbox_path, "-wal"),
        path_with_suffix(outbox_path, "-shm"),
    ]
}

fn path_with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(suffix);
    PathBuf::from(value)
}

impl Outbox {
    pub(crate) fn open(path: impl AsRef<Path>) -> Result<Self, Box<dyn std::error::Error>> {
        let path = path.as_ref();
        let parent = path_parent(path);
        ensure_private_parent(parent).map_err(|error| storage_error("private path", error))?;

        let exists = match fs::symlink_metadata(path) {
            Ok(_) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(storage_error("inspect database", error)),
        };
        if !exists {
            create_private_database(path)
                .map_err(|error| storage_error("create database", error))?;
        }
        validate_private_database(path)
            .map_err(|error| storage_error("validate database", error))?;

        let mut connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
            .map_err(|error| storage_error("open database", error))?;
        configure_connection(&connection)?;
        migrate_schema(&mut connection)?;
        Ok(Self {
            connection,
            #[cfg(test)]
            fail_next_prune_deletion: false,
            #[cfg(test)]
            capacity_scan_limit: MAX_CAPACITY_SCAN_BYTES,
        })
    }

    /// Open an existing outbox without migration or any write-capable SQLite
    /// operation. Health reporting uses this path so a locked or damaged
    /// database is reported rather than repaired or changed as a side effect.
    pub(crate) fn open_read_only(
        path: impl AsRef<Path>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let path = path.as_ref();
        validate_private_database(path)
            .map_err(|error| storage_error("validate database for health", error))?;
        let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|error| storage_error("open database for health", error))?;
        configure_read_only_connection(&connection)?;
        Ok(Self {
            connection,
            #[cfg(test)]
            fail_next_prune_deletion: false,
            #[cfg(test)]
            capacity_scan_limit: MAX_CAPACITY_SCAN_BYTES,
        })
    }
}

fn configure_connection(connection: &Connection) -> Result<(), Box<dyn std::error::Error>> {
    connection
        .busy_timeout(OUTBOX_OPEN_PROFILE.busy_timeout)
        .map_err(|error| storage_error("configure busy timeout", error))?;
    connection
        .pragma_update(None, "foreign_keys", "ON")
        .map_err(|error| storage_error("enable foreign keys", error))?;
    connection
        .pragma_update(None, "journal_mode", OUTBOX_OPEN_PROFILE.journal_mode)
        .map_err(|error| storage_error("configure journal mode", error))?;
    let journal_mode: String = connection
        .pragma_query_value(None, "journal_mode", |row| row.get(0))
        .map_err(|error| storage_error("verify journal mode", error))?;
    if !journal_mode.eq_ignore_ascii_case(OUTBOX_OPEN_PROFILE.journal_mode) {
        return Err(storage_message(
            "SQLite did not select the required journal mode",
        ));
    }
    connection
        .pragma_update(None, "synchronous", OUTBOX_OPEN_PROFILE.synchronous)
        .map_err(|error| storage_error("configure synchronous mode", error))?;
    Ok(())
}

fn configure_read_only_connection(
    connection: &Connection,
) -> Result<(), Box<dyn std::error::Error>> {
    connection
        .busy_timeout(OUTBOX_OPEN_PROFILE.busy_timeout)
        .map_err(|error| storage_error("configure health busy timeout", error))?;
    connection
        .pragma_update(None, "foreign_keys", "ON")
        .map_err(|error| storage_error("enable health foreign keys", error))?;
    Ok(())
}

fn migrate_schema(connection: &mut Connection) -> Result<(), Box<dyn std::error::Error>> {
    connection
        .execute_batch(
            "CREATE TABLE IF NOT EXISTS meta (
                 key TEXT PRIMARY KEY NOT NULL,
                 value TEXT NOT NULL
             )",
        )
        .map_err(|error| storage_error("create metadata table", error))?;

    let transaction = connection
        .transaction()
        .map_err(|error| storage_error("begin schema migration", error))?;
    let version = transaction
        .query_row(
            "SELECT value FROM meta WHERE key = 'schema_version'",
            [],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(|error| storage_error("read schema version", error))?;
    let version = match version {
        None => 0,
        Some(value) => value
            .parse::<i64>()
            .map_err(|_| storage_message("outbox schema version is invalid"))?,
    };
    if !(0..=OUTBOX_SCHEMA_VERSION).contains(&version) {
        if version > OUTBOX_SCHEMA_VERSION {
            return Err(storage_message("outbox schema is newer than this build"));
        }
        return Err(storage_message("outbox schema version is invalid"));
    }

    let mut migrated_version = version;
    if migrated_version < 1 {
        transaction
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS events (
                     event_id TEXT PRIMARY KEY NOT NULL,
                     payload BLOB NOT NULL,
                     payload_hash BLOB NOT NULL,
                     created_at INTEGER NOT NULL,
                     CHECK(length(event_id) > 0),
                     CHECK(length(payload) > 0),
                     CHECK(length(payload_hash) = 32)
                 );
                 CREATE TABLE IF NOT EXISTS deliveries (
                     event_id TEXT NOT NULL,
                     sink_id TEXT NOT NULL,
                     state TEXT NOT NULL CHECK(state IN ('pending', 'acked', 'blocked', 'dead')),
                     attempt_count INTEGER NOT NULL CHECK(attempt_count >= 0),
                     next_attempt_at INTEGER,
                     last_error_class TEXT,
                     last_error_status INTEGER,
                     updated_at INTEGER NOT NULL,
                     PRIMARY KEY(event_id, sink_id),
                     FOREIGN KEY(event_id) REFERENCES events(event_id) ON DELETE CASCADE
                 );
                 CREATE INDEX IF NOT EXISTS deliveries_ready_idx
                     ON deliveries(sink_id, state, next_attempt_at);
                ",
            )
            .map_err(|error| storage_error("migrate schema", error))?;
        transaction
            .execute(
                "INSERT INTO meta (key, value) VALUES ('schema_version', '1')
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                [],
            )
            .map_err(|error| storage_error("write schema version", error))?;
        transaction
            .execute(
                "INSERT INTO meta (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO NOTHING",
                params!["journal_namespace", Uuid::new_v4().to_string()],
            )
            .map_err(|error| storage_error("write journal namespace", error))?;
        migrated_version = 1;
    }
    if migrated_version < 2 {
        transaction
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS ingest_cursor (
                     id INTEGER PRIMARY KEY CHECK(id = 1),
                     journal_namespace TEXT NOT NULL,
                     journal_path_hash TEXT NOT NULL,
                     generation_id TEXT NOT NULL,
                     byte_offset INTEGER NOT NULL CHECK(byte_offset >= 0),
                     observed_length INTEGER NOT NULL CHECK(observed_length >= 0),
                     window_start INTEGER NOT NULL CHECK(window_start >= 0),
                     prefix_hash BLOB NOT NULL CHECK(length(prefix_hash) = 32),
                     window_hash BLOB NOT NULL CHECK(length(window_hash) = 32),
                     updated_at INTEGER NOT NULL
                 )",
            )
            .map_err(|error| storage_error("migrate ingest cursor", error))?;
        migrated_version = 2;
    }
    if migrated_version < 3 {
        transaction
            .execute_batch(
                "DROP INDEX IF EXISTS deliveries_ready_idx;
                 ALTER TABLE deliveries RENAME TO deliveries_v2;
                 CREATE TABLE deliveries (
                     event_id TEXT NOT NULL,
                     sink_id TEXT NOT NULL,
                     state TEXT NOT NULL CHECK(state IN ('pending', 'acked', 'blocked', 'dead')),
                     attempt_count INTEGER NOT NULL CHECK(attempt_count >= 0),
                     next_attempt_at INTEGER,
                     last_error_class TEXT,
                     last_error_status INTEGER,
                     updated_at INTEGER NOT NULL,
                     PRIMARY KEY(event_id, sink_id),
                     FOREIGN KEY(event_id) REFERENCES events(event_id) ON DELETE CASCADE
                 );
                 INSERT INTO deliveries
                     (event_id, sink_id, state, attempt_count, next_attempt_at,
                      last_error_class, last_error_status, updated_at)
                 SELECT event_id, sink_id, state, attempt_count, next_attempt_at,
                        last_error_class, last_error_status, updated_at
                 FROM deliveries_v2;
                 DROP TABLE deliveries_v2;
                 CREATE INDEX deliveries_ready_idx
                     ON deliveries(sink_id, state, next_attempt_at);",
            )
            .map_err(|error| storage_error("migrate delivery states", error))?;
        migrated_version = 3;
    }
    if migrated_version < 4 {
        transaction
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS event_origins (
                     event_id TEXT NOT NULL,
                     generation_id TEXT NOT NULL,
                     byte_offset INTEGER NOT NULL CHECK(byte_offset >= 0),
                     PRIMARY KEY(event_id, generation_id, byte_offset),
                     FOREIGN KEY(event_id) REFERENCES events(event_id) ON DELETE CASCADE
                 );
                 CREATE INDEX IF NOT EXISTS event_origins_generation_idx
                     ON event_origins(generation_id, event_id);
                 CREATE TABLE IF NOT EXISTS journal_generations (
                     generation_id TEXT PRIMARY KEY NOT NULL,
                     journal_path_hash TEXT NOT NULL,
                     observed_at INTEGER NOT NULL
                 );
                 CREATE INDEX IF NOT EXISTS journal_generations_path_idx
                     ON journal_generations(journal_path_hash);",
            )
            .map_err(|error| storage_error("migrate generation metadata", error))?;
        migrated_version = 4;
    }
    if migrated_version < 5 {
        transaction
            .execute_batch(
                "DROP INDEX IF EXISTS journal_generations_path_idx;
                 ALTER TABLE journal_generations RENAME TO journal_generations_v4;
                 CREATE TABLE journal_generations (
                     generation_id TEXT PRIMARY KEY NOT NULL,
                     journal_path_hash TEXT NOT NULL,
                     observed_at INTEGER NOT NULL,
                     lifecycle TEXT NOT NULL DEFAULT 'present'
                         CHECK(lifecycle IN ('present', 'prune_pending', 'pruned')),
                     pruned_at INTEGER,
                     CHECK(
                         (lifecycle = 'pruned' AND pruned_at IS NOT NULL)
                         OR
                         (lifecycle IN ('present', 'prune_pending') AND pruned_at IS NULL)
                     ),
                     CHECK(pruned_at IS NULL OR pruned_at >= 0)
                 );
                 INSERT INTO journal_generations
                     (generation_id, journal_path_hash, observed_at, lifecycle, pruned_at)
                 SELECT generation_id, journal_path_hash, observed_at, 'present', NULL
                 FROM journal_generations_v4;
                 DROP TABLE journal_generations_v4;
                 CREATE INDEX journal_generations_path_idx
                     ON journal_generations(journal_path_hash);",
            )
            .map_err(|error| storage_error("migrate generation lifecycle", error))?;
        migrated_version = 5;
    }
    if migrated_version < 6 {
        transaction
            .execute_batch(
                "CREATE TABLE sink_health (
                     sink_id TEXT PRIMARY KEY NOT NULL,
                     last_success_at INTEGER,
                     last_error_at INTEGER,
                     last_error_class TEXT,
                     last_error_status INTEGER,
                     CHECK(last_success_at IS NULL OR last_success_at >= 0),
                     CHECK(last_error_at IS NULL OR last_error_at >= 0)
                 );
                 INSERT INTO sink_health (sink_id)
                 SELECT DISTINCT sink_id FROM deliveries;
                 UPDATE sink_health
                 SET last_success_at = (
                     SELECT MAX(updated_at) FROM deliveries
                     WHERE deliveries.sink_id = sink_health.sink_id
                       AND deliveries.state = 'acked'
                 );
                 UPDATE sink_health
                 SET last_error_at = (
                         SELECT updated_at FROM deliveries
                         WHERE deliveries.sink_id = sink_health.sink_id
                           AND last_error_class IS NOT NULL
                         ORDER BY updated_at DESC, event_id DESC LIMIT 1
                     ),
                     last_error_class = (
                         SELECT last_error_class FROM deliveries
                         WHERE deliveries.sink_id = sink_health.sink_id
                           AND last_error_class IS NOT NULL
                         ORDER BY updated_at DESC, event_id DESC LIMIT 1
                     ),
                     last_error_status = (
                         SELECT last_error_status FROM deliveries
                         WHERE deliveries.sink_id = sink_health.sink_id
                           AND last_error_class IS NOT NULL
                         ORDER BY updated_at DESC, event_id DESC LIMIT 1
                     );",
            )
            .map_err(|error| storage_error("migrate sink health", error))?;
        migrated_version = 6;
    }
    if migrated_version != version {
        transaction
            .execute(
                "UPDATE meta SET value = ?1 WHERE key = 'schema_version'",
                params![migrated_version.to_string()],
            )
            .map_err(|error| storage_error("update schema version", error))?;
    }

    transaction
        .commit()
        .map_err(|error| storage_error("commit schema migration", error))?;
    Ok(())
}

fn path_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// Create a missing outbox parent private to the user (`0700` on Unix; on
/// Windows owned by the user with a protected ACL granting full control to
/// the user, `SYSTEM` and `Administrators`, which SQLite's journal and the
/// admission sidecar inherit), then verify it whether or not it was just
/// created. On Unix an existing one that is empty is made private.
fn ensure_private_parent(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            create_private_directory(path)?;
        }
        Err(error) => return Err(error.into()),
    }
    #[cfg(unix)]
    if let Some(directory) = empty_unprivate_directory(path) {
        use std::os::unix::fs::PermissionsExt;
        directory.set_permissions(fs::Permissions::from_mode(OUTBOX_DIRECTORY_MODE))?;
    }
    validate_private_directory(path)
}

/// Private from the start, so a kill leaves no directory that is refused later. Missing
/// parents of it get the usual mode, since others may use them.
#[cfg(unix)]
fn create_private_directory(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::DirBuilderExt;
    fs::create_dir_all(path_parent(path))?;
    let created = fs::DirBuilder::new()
        .mode(OUTBOX_DIRECTORY_MODE)
        .create(path);
    match created {
        // Another scan was faster.
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        created => Ok(created?),
    }
}

/// The user's own directory if it is not private and holds nothing, as a kill left it when
/// it was created first and made private after. Never a link, nor what one leads to.
#[cfg(unix)]
fn empty_unprivate_directory(path: &Path) -> Option<fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let directory = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .ok()?;
    let metadata = directory.metadata().ok()?;
    let is_own = metadata.uid() == unsafe { libc::geteuid() };
    let is_empty = || fs::read_dir(path).is_ok_and(|mut held| held.next().is_none());
    (is_own && !is_private_mode(metadata.mode()) && is_empty()).then_some(directory)
}

#[cfg(unix)]
fn is_private_mode(mode: u32) -> bool {
    mode & 0o077 == 0 && mode & 0o700 == 0o700
}

/// A path as one word of a shell command.
#[cfg(unix)]
fn shell_word(path: &Path) -> String {
    format!("'{}'", path.display().to_string().replace('\'', r"'\''"))
}

#[cfg(windows)]
fn create_private_directory(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    Ok(telltale_core::windows_security::create_owner_only_dir_all(
        path,
    )?)
}

fn validate_private_directory(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let metadata = fs::symlink_metadata(path)?;
    #[cfg(unix)]
    if metadata.file_type().is_symlink() {
        return Err(format!(
            "outbox parent is not a private directory but a link. Set delivery.outbox_path to \
             a file in the folder that this shows: readlink -f {}",
            shell_word(path)
        )
        .into());
    }
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err("outbox parent is not a private directory".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        let user = unsafe { libc::geteuid() };
        if metadata.uid() != user {
            return Err(format!(
                "outbox parent is not owned by the effective user. Run Telltale as its owner, \
                 or set another delivery.outbox_path, or if only Telltale uses the folder: \
                 sudo chown -R {user} {}",
                shell_word(path)
            )
            .into());
        }
        if !is_private_mode(metadata.mode()) {
            return Err(format!(
                "outbox parent permissions are too broad or not writable. Set another \
                 delivery.outbox_path, or if only Telltale uses the folder: chmod 700 {}",
                shell_word(path)
            )
            .into());
        }
    }
    #[cfg(windows)]
    validate_windows_owner_only(path, "outbox parent")?;
    #[cfg(not(any(unix, windows)))]
    return Err(UNSUPPORTED_PLATFORM.into());
    #[cfg(any(unix, windows))]
    Ok(())
}

#[cfg(unix)]
fn create_private_database(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    use crate::file_lock::set_file_mode;
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = fs::OpenOptions::new();
    options
        .create_new(true)
        .read(true)
        .write(true)
        .mode(OUTBOX_DATABASE_MODE);
    match options.open(path) {
        Ok(file) => {
            set_file_mode(&file, OUTBOX_DATABASE_MODE)?;
            file.sync_all()?;
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[cfg(windows)]
fn create_private_database(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    match telltale_core::windows_security::create_owner_only_file(path) {
        Ok(file) => {
            file.sync_all()?;
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn validate_private_database(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err("outbox database is not a regular file".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        if metadata.uid() != unsafe { libc::geteuid() } {
            return Err("outbox database is not owned by the effective user".into());
        }
        if metadata.nlink() > 1 {
            return Err("outbox database hard links are not allowed".into());
        }
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err("outbox database permissions are too broad".into());
        }
    }
    #[cfg(windows)]
    validate_windows_owner_only(path, "outbox database")?;
    #[cfg(not(any(unix, windows)))]
    return Err(UNSUPPORTED_PLATFORM.into());
    #[cfg(any(unix, windows))]
    Ok(())
}

/// No private-storage profile: durable storage fails closed.
#[cfg(not(any(unix, windows)))]
fn create_private_directory(_path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    Err(UNSUPPORTED_PLATFORM.into())
}

#[cfg(not(any(unix, windows)))]
fn create_private_database(_path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    Err(UNSUPPORTED_PLATFORM.into())
}

#[cfg(not(any(unix, windows)))]
const UNSUPPORTED_PLATFORM: &str = "outbox private storage is not supported on this platform";

/// The Windows form of the Unix owner, mode and link checks above, with the
/// same messages: a parent the user cannot list, add to and traverse is "not
/// writable", as a parent without `0700` is on Unix. A database the user
/// cannot read and write is refused too (Unix leaves that to SQLite). A
/// principal's SID is never put in the message.
#[cfg(windows)]
fn validate_windows_owner_only(path: &Path, name: &str) -> Result<(), Box<dyn std::error::Error>> {
    use telltale_core::windows_security::{Untrusted, owner_only};
    let parent = name == "outbox parent";
    let reason = match owner_only(path)? {
        Ok(()) => return Ok(()),
        Err(Untrusted::Link) if parent => "is not a private directory",
        Err(Untrusted::Link) => "is not a regular file",
        Err(Untrusted::Owner) => "is not owned by the effective user",
        Err(Untrusted::HardLinked) => "hard links are not allowed",
        Err(
            Untrusted::Granted(_)
            | Untrusted::NullDacl
            | Untrusted::UnknownAce(_)
            | Untrusted::NotWritable,
        ) if parent => "permissions are too broad or not writable",
        Err(Untrusted::NotWritable) => "is not writable by the effective user",
        Err(Untrusted::Granted(_) | Untrusted::NullDacl | Untrusted::UnknownAce(_)) => {
            "permissions are too broad"
        }
    };
    Err(format!("{name} {reason}").into())
}

/// Keeps whether another process only held the lock or the database.
pub(super) fn storage_error(
    context: &str,
    error: impl fmt::Display + 'static,
) -> Box<dyn std::error::Error> {
    use crate::file_lock::{LockBusy, is_lock_busy};
    let any: &dyn std::any::Any = &error;
    let locked = any
        .downcast_ref::<Box<dyn std::error::Error>>()
        .is_some_and(|error| is_lock_busy(&**error));
    let busy = any
        .downcast_ref::<rusqlite::Error>()
        .is_some_and(|error| error.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy));
    let message = PrivacySanitizer::sanitize(
        SanitizationContext::Diagnostic,
        &format!("outbox {context}: {error}"),
    );
    let failure = DeliveryError::new(DeliveryErrorClass::DurableStorage, 0, message);
    Box::new(if locked || busy {
        failure.caused_by(&LockBusy)
    } else {
        failure
    })
}

pub(super) fn storage_delivery_error(context: &str, error: impl fmt::Display) -> DeliveryError {
    DeliveryError::new(
        DeliveryErrorClass::DurableStorage,
        0,
        format!("outbox {context}: {error}"),
    )
}

pub(super) fn storage_message(message: impl Into<String>) -> Box<dyn std::error::Error> {
    Box::new(DeliveryError::new(
        DeliveryErrorClass::DurableStorage,
        0,
        PrivacySanitizer::sanitize(SanitizationContext::Diagnostic, &message.into()),
    ))
}

#[cfg(test)]
mod tests;
