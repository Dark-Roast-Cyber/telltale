use super::*;

#[test]
fn a_lock_is_waited_for_at_most_half_of_the_time_left() {
    let now = Instant::now();
    let wait = |left| lock_wait_at(now, Some(now + Duration::from_millis(left)));
    assert_eq!(wait(200), Duration::from_millis(100));
    assert_eq!(wait(9_000), Duration::from_millis(4_500));
    assert_eq!(wait(60_000), Duration::from_secs(5));
    assert_eq!(lock_wait_at(now, None), Duration::from_secs(5));
    let later = now + Duration::from_secs(1);
    assert_eq!(lock_wait_at(later, Some(now)), Duration::ZERO);
}

/// With no time left there is no wait. A reader that did not pass the deadline on to
/// SQLite would wait for five seconds.
#[cfg(feature = "opencode-sqlite")]
#[test]
fn the_deadline_reaches_the_wait_of_each_store() {
    use crate::acquisition::{AcquisitionError, AcquisitionOptions, acquire_source};
    use telltale_schema::clients::{ClientId, SourceKind};
    use telltale_schema::observation::ObservedAt;
    use telltale_schema::source::Source;
    for (client, source_id) in [
        (ClientId::OpenCode, "opencode.sqlite"),
        (ClientId::OpenClaw, "openclaw.sqlite"),
    ] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("sessions.db");
        let writer = rusqlite::Connection::open(&path).unwrap();
        writer
            .execute_batch("CREATE TABLE other (id TEXT); BEGIN EXCLUSIVE;")
            .unwrap();
        let source = Source {
            client,
            kind: SourceKind::Sqlite,
            source_id: source_id.into(),
            path,
        };
        let observed_at = ObservedAt::new("2026-12-30T00:00:00Z").unwrap();
        let started = Instant::now();
        let options = AcquisitionOptions::new(observed_at).with_lock_deadline(Some(started));
        let error = acquire_source(&source, options).err();
        let took = started.elapsed();
        assert_eq!(error, Some(AcquisitionError::SourceRead), "{source_id}");
        assert!(took < Duration::from_secs(4), "{source_id}: {took:?}");
    }
}
