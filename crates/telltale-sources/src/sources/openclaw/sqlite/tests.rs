//! OpenClaw agent-store acquisition, on synthetic stores with the
//! `transcript_events` columns of openclaw/openclaw v2026.10.2 (b8952d47).

mod positions;

use serde_json::{Value, json};
use telltale_schema::observation::{ObservationBody, ObservationStage, ObservedAt, ToolKind};

use super::{fixture, insert_frame};
use crate::acquisition::{
    AccountingCoverage, AcquisitionBatch, AcquisitionError, AcquisitionOptions, acquire_source,
};
use crate::compression::test_frames::{self, compress};

const SESSION: &str = "0b5d6c1e-0000-7000-8000-000000000001";

fn options() -> AcquisitionOptions {
    AcquisitionOptions::new(ObservedAt::new("2026-11-29T00:00:00Z").unwrap())
}

fn header(id: &str) -> Value {
    json!({"type":"session","version":3,"id":id,
        "timestamp":"2026-11-29T10:00:00.000Z","cwd":"/synthetic/project"})
}

fn entry(id: &str, message: Value) -> Value {
    json!({"type":"message","id":id,"parentId":null,
        "timestamp":"2026-11-29T10:00:01.000Z","message":message})
}

fn rows(session: &str, entries: Vec<Value>) -> Vec<(&str, i64, Value)> {
    entries
        .into_iter()
        .enumerate()
        .map(|(seq, entry)| (session, seq as i64, entry))
        .collect()
}

#[test]
fn agent_store_rows_map_as_pi_entries_under_the_openclaw_identity() {
    let (_directory, source) = fixture(&rows(
        SESSION,
        vec![
            header(SESSION),
            json!({"type":"leaf","id":"e0","parentId":null,"timestamp":"2026-11-29T10:00:00.500Z"}),
            entry(
                "e1",
                json!({"role":"user","content":"List the files.","timestamp":1}),
            ),
            entry(
                "e2",
                json!({"role":"assistant","content":[
                    {"type":"toolCall","id":"call-1","name":"exec","arguments":{"command":"ls -la"}}],
                    "provider":"synthetic-provider","model":"synthetic-model","timestamp":2}),
            ),
            entry(
                "e3",
                json!({"role":"toolResult","toolCallId":"call-1","toolName":"exec",
                    "content":[{"type":"text","text":"total 0"}],"isError":false,"timestamp":3}),
            ),
            json!({"type":"reset","id":"e4","parentId":"e3","timestamp":"2026-11-29T10:00:04.000Z"}),
        ],
    ));
    let batch = acquire_source(&source, options()).unwrap();
    assert!(batch.quarantined.is_empty(), "{:?}", batch.quarantined);
    assert_eq!(
        batch.accounting.coverage,
        AccountingCoverage::CompleteSource
    );
    let stages = batch
        .observations
        .iter()
        .map(|observation| observation.stage())
        .collect::<Vec<_>>();
    assert_eq!(
        stages,
        [
            ObservationStage::MessageObserved,
            ObservationStage::MessageObserved,
            ObservationStage::ToolRequested,
            ObservationStage::ToolResultReturned,
        ]
    );
    for observation in &batch.observations {
        assert_eq!(observation.source().adapter_type(), "openclaw");
        assert_eq!(observation.source().adapter_id(), "openclaw.sqlite");
        assert_eq!(observation.session_id().unwrap().value(), SESSION);
    }
    let ObservationBody::Tool(call) = batch.observations[2].body() else {
        panic!("tool call");
    };
    let operation = call.operation().expect("OpenClaw's exec is declared");
    assert_eq!(operation.kind(), ToolKind::Shell);
    assert_eq!(operation.commands(), ["ls -la"]);
}

#[test]
fn a_row_with_two_calls_counts_once_and_names_each_call() {
    let (_directory, source) = fixture(&rows(
        SESSION,
        vec![
            header(SESSION),
            entry(
                "e1",
                json!({"role":"assistant","content":[
                    {"type":"toolCall","id":"call-1","name":"ls",
                        "arguments":{"path":"/tmp/synthetic"}},
                    {"type":"toolCall","id":"call-2","name":"read",
                        "arguments":{"path":"https://synthetic.example/notes"}}],
                    "timestamp":2}),
            ),
        ],
    ));
    let batch = acquire_source(&source, options()).unwrap();
    assert!(batch.quarantined.is_empty(), "{:?}", batch.quarantined);
    let counts = &batch.accounting.sessions[0].counts;
    assert_eq!(counts.record_counts.tool_call, 1);
    let usage = counts
        .tool_usage
        .iter()
        .map(|(name, usage)| (name.as_str(), usage.count))
        .collect::<Vec<_>>();
    assert_eq!(usage, [("ls", 1), ("read", 1)]);
    let contributed = counts
        .contributions
        .tool_calls
        .iter()
        .map(|(name, count)| (name.as_str(), *count))
        .collect::<Vec<_>>();
    assert_eq!(contributed, [("ls", 1), ("read", 1)]);
    // The row's path and host are counted once, not once per call.
    assert_eq!(
        counts
            .contributions
            .path_classes
            .iter()
            .map(|(class, count)| (*class, *count))
            .collect::<Vec<_>>(),
        [(telltale_schema::activity_facts::PathClass::Temp, 1)]
    );
    let hosts = counts
        .contributions
        .network_hosts
        .iter()
        .map(|(host, count)| (host.as_str(), *count))
        .collect::<Vec<_>>();
    assert_eq!(hosts, [("synthetic.example", 1)]);
}

/// A name accounting cannot hold on a row's later call is skipped alone; every
/// row is still read.
#[test]
fn a_later_call_name_accounting_cannot_hold_leaves_every_row() {
    let (_directory, source) = fixture(&rows(
        SESSION,
        vec![
            header(SESSION),
            entry(
                "e1",
                json!({"role":"assistant","content":[
                    {"type":"toolCall","id":"call-1","name":"ls","arguments":{}},
                    {"type":"toolCall","id":"call-2","name":"read\u{7}","arguments":{}}],
                    "timestamp":2}),
            ),
            entry(
                "e2",
                json!({"role":"assistant","content":[
                    {"type":"toolCall","id":"call-3","name":"exec","arguments":{"command":"true"}}],
                    "timestamp":3}),
            ),
        ],
    ));
    let batch = acquire_source(&source, options()).unwrap();
    assert!(batch.quarantined.is_empty());
    assert_eq!(batch.skipped_contributions, 2);
    assert_eq!(
        batch
            .observations
            .iter()
            .filter(|observation| observation.stage() == ObservationStage::ToolRequested)
            .map(|observation| observation.source().source_sequence().unwrap())
            .collect::<Vec<_>>(),
        [1, 1, 2]
    );
    let counts = &batch.accounting.sessions[0].counts;
    assert_eq!(counts.record_counts.tool_call, 2);
    assert_eq!(counts.tool_calls, 3);
    assert_eq!(
        counts
            .tool_usage
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["exec", "ls"]
    );
}

#[test]
fn sessions_in_one_store_keep_their_own_ownership() {
    let other = "0b5d6c1e-0000-7000-8000-000000000002";
    let mut store = rows(
        SESSION,
        vec![
            header(SESSION),
            entry("a1", json!({"role":"user","content":"first","timestamp":1})),
        ],
    );
    store.extend(rows(
        other,
        vec![
            header(other),
            entry(
                "b1",
                json!({"role":"user","content":"second","timestamp":1}),
            ),
        ],
    ));
    let (_directory, source) = fixture(&store);
    let batch = acquire_source(&source, options()).unwrap();
    let sessions = batch
        .observations
        .iter()
        .map(|observation| observation.session_id().unwrap().value().to_owned())
        .collect::<Vec<_>>();
    assert_eq!(sessions, [SESSION, other]);
    assert_eq!(batch.accounting.sessions.len(), 2);
}

/// An assistant tool call of more than 1 KiB, the size OpenClaw compresses.
fn large_tool_call() -> Value {
    entry(
        "e2",
        json!({"role":"assistant","content":[
            {"type":"text","text":"synthetic explanation ".repeat(60)},
            {"type":"toolCall","id":"call-1","name":"exec",
             "arguments":{"command":"cat /synthetic/project/README.md"}}],
            "provider":"synthetic-provider","model":"synthetic-model","timestamp":2}),
    )
}

#[test]
fn compressed_rows_are_decoded_and_read_like_event_json() {
    let call = large_tool_call();
    let text = call.to_string();
    assert!(text.len() > 1024);
    let plain_rows = rows(
        SESSION,
        vec![
            header(SESSION),
            entry(
                "e1",
                json!({"role":"user","content":"before","timestamp":1}),
            ),
            call,
        ],
    );
    let (_plain_directory, plain) = fixture(&plain_rows);
    let (_directory, source) = fixture(&plain_rows[..2]);
    insert_frame(&source, SESSION, 2, &compress(text.as_bytes()));

    let batch = acquire_source(&source, options()).unwrap();
    assert!(batch.quarantined.is_empty(), "{:?}", batch.quarantined);
    assert_eq!(
        batch.accounting.coverage,
        AccountingCoverage::CompleteSource
    );
    let ObservationBody::Tool(call) = batch.observations.last().unwrap().body() else {
        panic!("tool call");
    };
    assert_eq!(
        call.operation().unwrap().commands(),
        ["cat /synthetic/project/README.md"]
    );
    // Observation ids derive from the observation's content.
    assert_eq!(
        format!("{:?}", batch.observations),
        format!(
            "{:?}",
            acquire_source(&plain, options()).unwrap().observations
        ),
        "the same observations as the row stored as event_json"
    );
}

#[test]
fn compressed_rows_that_are_not_decoded_are_quarantined_by_reason() {
    let mut corrupt = compress(large_tool_call().to_string().as_bytes());
    let last = corrupt.len() - 1;
    corrupt[last] ^= 0x01;
    let mut wide = test_frames::header(16 * 1024 * 1024);
    test_frames::rle_blocks(&mut wide, 1, 16);

    let (_directory, source) = fixture(&rows(
        SESSION,
        vec![
            header(SESSION),
            entry(
                "e1",
                json!({"role":"user","content":"before","timestamp":1}),
            ),
            // Stored in event_zstd as these bytes, which are no zstd frame.
            Value::String("PRIVATE-COMPRESSED-PAYLOAD".into()),
        ],
    ));
    insert_frame(&source, SESSION, 3, &corrupt);
    insert_frame(&source, SESSION, 4, &test_frames::bomb());
    insert_frame(&source, SESSION, 5, &wide);
    insert_frame(&source, SESSION, 6, &test_frames::dictionary_frame(7));
    let after = entry("e7", json!({"role":"user","content":"after","timestamp":7}));
    insert_frame(&source, SESSION, 7, &compress(after.to_string().as_bytes()));

    let batch = acquire_source(&source, options()).unwrap();
    let units = batch
        .quarantined
        .iter()
        .map(|unit| (unit.session_id.as_deref(), unit.source_sequence, unit.code))
        .collect::<Vec<_>>();
    assert_eq!(
        units,
        [
            (Some(SESSION), 2, "invalid_compressed_cell"),
            (Some(SESSION), 3, "invalid_compressed_cell"),
            (Some(SESSION), 4, "oversized_native_cell"),
            (Some(SESSION), 5, "oversized_native_cell"),
            (Some(SESSION), 6, "compressed_native_cell"),
        ]
    );
    assert!(!format!("{:?}", batch.quarantined).contains("PRIVATE"));
    assert_eq!(batch.observations.len(), 2, "before and after");
}

#[test]
fn failed_decodes_are_charged_to_the_source_bound() {
    // Each bomb decodes past the record bound before it fails; enough of them
    // exceed the source bound, which then fails the store.
    let rows_over = crate::source_read::PRODUCTION_SOURCE_BYTES / super::DECODED_EVENT_BYTES + 1;
    let (_directory, source) = fixture(&rows(SESSION, vec![header(SESSION)]));
    let bomb = test_frames::bomb();
    for seq in 1..=rows_over {
        insert_frame(&source, SESSION, seq as i64, &bomb);
    }

    assert_eq!(
        acquire_source(&source, options()).map(|batch| batch.quarantined.len()),
        Err(AcquisitionError::BoundedSourceRead(
            crate::source_read::BoundedReadError::LimitExceeded
        ))
    );
}

/// The store's entry byte and native unit limits fail it whole as a limit
/// on a by-name and a resolved read, and admit it at each limit. Other read
/// failures keep their classes.
#[test]
fn admission_limits_fail_the_store_as_a_limit() {
    use crate::acquisition::acquire_resolved_source;
    use crate::source_read::{
        PRODUCTION_NATIVE_UNITS, PRODUCTION_RECORD_BYTES, PRODUCTION_SOURCE_BYTES,
    };
    fn outcome<T>(result: Result<T, AcquisitionError>) -> &'static str {
        result.map_or_else(AcquisitionError::code, |_| "ok")
    }
    let (_directory, source) = fixture(&[]);
    let reads = || {
        [
            outcome(acquire_source(&source, options())),
            outcome(acquire_resolved_source(&source, options())),
        ]
    };
    let connection = rusqlite::Connection::open(&source.path).unwrap();
    let insert = |seq: usize, event: Option<&str>| {
        connection
            .execute(
                "INSERT INTO transcript_events (session_id, seq, event_json, created_at) \
                 VALUES (?1, ?2, ?3, 0)",
                rusqlite::params![SESSION, seq as i64, event],
            )
            .unwrap();
    };
    let clear = || {
        connection
            .execute("DELETE FROM transcript_events", [])
            .unwrap();
    };
    let mut table = Vec::new();

    // `{}` is an entry Pi quarantines by itself, so each row is one admitted
    // two-byte unit.
    connection
        .execute(
            "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < ?2) \
             INSERT INTO transcript_events (session_id, seq, event_json, created_at) \
             SELECT ?1, i, '{}', 0 FROM n",
            rusqlite::params![SESSION, PRODUCTION_NATIVE_UNITS as i64],
        )
        .unwrap();
    table.push(("native units at the limit", reads()));
    insert(PRODUCTION_NATIVE_UNITS, Some("{}"));
    table.push(("native units one over", reads()));

    clear();
    insert(0, Some("{malformed"));
    table.push(("malformed entry", reads()));
    clear();
    insert(0, None);
    table.push(("row with neither column", reads()));

    // The entry byte limit takes a 128 MiB store, so it is read only as a
    // scan reads it (resolved).
    clear();
    let record = format!("{{}}{}", " ".repeat(PRODUCTION_RECORD_BYTES - 2));
    for seq in 0..PRODUCTION_SOURCE_BYTES / PRODUCTION_RECORD_BYTES {
        insert(seq, Some(&record));
    }
    let resolved = || outcome(acquire_resolved_source(&source, options()));
    let at_limit = resolved();
    insert(PRODUCTION_SOURCE_BYTES / PRODUCTION_RECORD_BYTES, Some("0"));
    assert_eq!(
        [at_limit, resolved()],
        ["ok", "source_limit_exceeded"],
        "entries at the source byte limit and one byte over"
    );

    drop(connection);
    std::fs::remove_file(&source.path).unwrap();
    table.push(("missing store", reads()));

    assert_eq!(
        table,
        [
            ("native units at the limit", ["ok"; 2]),
            ("native units one over", ["source_limit_exceeded"; 2]),
            ("malformed entry", ["malformed_source"; 2]),
            ("row with neither column", ["malformed_source"; 2]),
            ("missing store", ["source_read"; 2]),
        ]
    );
}

#[test]
fn a_stored_frame_over_the_record_bound_is_not_loaded() {
    let (_directory, source) = fixture(&rows(SESSION, vec![header(SESSION)]));
    let mut frame = test_frames::header(test_frames::WINDOW);
    frame.resize(super::DECODED_EVENT_BYTES + 1, 0);
    insert_frame(&source, SESSION, 1, &frame);

    let batch = acquire_source(&source, options()).unwrap();
    let units = batch
        .quarantined
        .iter()
        .map(|unit| (unit.source_sequence, unit.code))
        .collect::<Vec<_>>();
    assert_eq!(units, [(1, "oversized_native_cell")]);
}

#[test]
fn a_header_naming_another_session_is_conflicting_ownership() {
    let (_directory, source) = fixture(&rows(
        SESSION,
        vec![
            header("0b5d6c1e-0000-7000-8000-00000000ffff"),
            entry("e1", json!({"role":"user","content":"x","timestamp":1})),
        ],
    ));
    assert_eq!(
        acquire_source(&source, options()).map(|_| ()),
        Err(AcquisitionError::ConflictingSessionOwnership)
    );
}

/// Its rows are listed and evaluated under neither session, also when the store
/// holds the other one, and every other session is read as without it.
#[test]
fn a_session_whose_header_names_another_costs_only_itself() {
    const OTHER: &str = "0b5d6c1e-0000-7000-8000-00000000ffff";
    let turn = |id: &str| entry(id, json!({"role":"user","content":id,"timestamp":1}));
    let healthy = rows(SESSION, vec![header(SESSION), turn("mine")]);
    let mut store = healthy.clone();
    store.extend(rows(OTHER, vec![header(SESSION), turn("whose")]));

    let (_directory, source) = fixture(&store);
    let batch = acquire_source(&source, options()).unwrap();
    let (_alone, alone) = fixture(&healthy);
    let alone = acquire_source(&alone, options()).unwrap();
    let ids = |batch: &AcquisitionBatch| {
        let observations = batch.observations.iter();
        observations
            .map(|observation| {
                let session = observation.session_id().map(|id| id.value().to_owned());
                let native_id = observation.source().native_id().map(str::to_owned);
                (session, native_id)
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        ids(&batch),
        [(Some(SESSION.to_owned()), Some("mine".to_owned()))]
    );
    assert_eq!(ids(&batch), ids(&alone));
    assert_eq!(
        batch.accounting.sessions.len(),
        alone.accounting.sessions.len()
    );
    assert_eq!(batch.accounting.coverage, AccountingCoverage::PartialSource);
    let units = batch.quarantined.iter();
    let units = units.map(|unit| (unit.code, unit.session_id.as_deref(), &*unit.native_id));
    assert_eq!(
        units.collect::<Vec<_>>(),
        [
            ("conflicting_session_ids", None, SESSION),
            ("conflicting_session_ids", None, "whose"),
        ]
    );
    assert!(
        batch
            .quarantined
            .iter()
            .all(|unit| unit.is_damage() && unit.is_unread())
    );
}

#[test]
fn a_store_without_the_transcript_columns_is_an_unsupported_schema() {
    let (_directory, source) = fixture(&[]);
    let connection = rusqlite::Connection::open(&source.path).unwrap();
    connection
        .execute_batch("DROP TABLE transcript_events; CREATE TABLE transcript_events (id TEXT);")
        .unwrap();
    drop(connection);
    assert_eq!(
        acquire_source(&source, options()).map(|_| ()),
        Err(AcquisitionError::UnsupportedSourceSchema)
    );
}

#[test]
fn a_transcript_read_of_a_store_without_the_transcript_columns_is_an_unsupported_schema() {
    let (_directory, source) = fixture(&[]);
    let connection = rusqlite::Connection::open(&source.path).unwrap();
    connection
        .execute_batch("DROP TABLE transcript_events; CREATE TABLE transcript_events (id TEXT);")
        .unwrap();
    drop(connection);
    assert_eq!(
        transcript_read(&source, None, crate::source_read::PRODUCTION_SOURCE_BYTES).map(|_| ()),
        Err(AcquisitionError::UnsupportedSourceSchema)
    );
}

/// A rootless transcript read, given the resolved path its one caller
/// passes (a temporary directory may sit behind a link, such as macOS `/var`).
fn transcript_read(
    source: &telltale_schema::source::Source,
    from_position: Option<u64>,
    max_source_bytes: usize,
) -> Result<crate::acquisition::TranscriptBatch, AcquisitionError> {
    let resolved = telltale_schema::source::Source {
        path: source.path.canonicalize().unwrap(),
        ..source.clone()
    };
    crate::acquisition::acquire_transcript(
        &resolved,
        options(),
        crate::acquisition::TranscriptReadOptions {
            root: None,
            max_source_bytes,
            session_id: Some(SESSION),
            from_position,
        },
    )
}

const ROW: u32 = 20;

#[test]
fn transcript_positions_follow_seq_across_unread_rows() {
    let oversized = "x".repeat(crate::source_read::PRODUCTION_RECORD_BYTES + 1);
    let (_directory, source) = fixture(&[
        (SESSION, 0, header(SESSION)),
        (
            SESSION,
            1,
            entry(
                "e1",
                json!({"role":"assistant","content":[{"type":"text","text":"answer"},
                {"type":"toolCall","id":"call-1","name":"exec","arguments":{"command":"ls"}}],
                "timestamp":1}),
            ),
        ),
        (
            SESSION,
            2,
            Value::String("PRIVATE-COMPRESSED-PAYLOAD".into()),
        ),
        (
            SESSION,
            3,
            entry(
                "e3",
                json!({"role":"user","content":oversized,"timestamp":3}),
            ),
        ),
        (
            SESSION,
            4,
            entry("e4", json!({"role":"user","content":"after","timestamp":4})),
        ),
    ]);
    let compressed = large_tool_call().to_string();
    insert_frame(&source, SESSION, 5, &compress(compressed.as_bytes()));
    insert_frame(&source, SESSION, 6, &test_frames::bomb());
    let batch =
        transcript_read(&source, None, crate::source_read::PRODUCTION_SOURCE_BYTES).unwrap();
    let positions = batch
        .entries
        .iter()
        .map(|entry| (entry.position >> ROW, entry.position & ((1 << ROW) - 1)))
        .collect::<Vec<_>>();
    assert_eq!(positions, [(1, 0), (1, 1), (4, 0), (5, 0), (5, 1)]);
    let units = batch
        .quarantined
        .iter()
        .map(|unit| (unit.source_sequence, unit.code))
        .collect::<Vec<_>>();
    assert_eq!(
        units,
        [
            (2, "invalid_compressed_cell"),
            (3, "oversized_native_cell"),
            (6, "oversized_native_cell")
        ]
    );
    assert!(batch.continue_from.is_none());
    assert!(
        batch.bytes_read > compressed.len() && batch.bytes_read < compressed.len() + 1024,
        "decoded rows count their entry bytes; unread rows load nothing"
    );
    assert!(!format!("{:?}", batch.quarantined).contains("PRIVATE"));

    // A read from a later position starts at its row.
    let tail = transcript_read(&source, Some(4 << ROW), 512).unwrap();
    assert_eq!(tail.entries.len(), 1);
    assert_eq!(tail.entries[0].position, 4 << ROW);
    assert_eq!(
        tail.continue_from,
        Some(5 << ROW),
        "the decoded row is over"
    );
    // A decoded first row over the whole budget cannot be read.
    assert_eq!(
        transcript_read(&source, Some(5 << ROW), 1024).map(|_| ()),
        Err(AcquisitionError::BoundedSourceRead(
            crate::source_read::BoundedReadError::LimitExceeded
        ))
    );
}

#[test]
fn transcript_windows_end_once_decode_work_passes_the_window_budget() {
    let (_directory, source) = fixture(&rows(SESSION, vec![header(SESSION)]));
    let bomb = test_frames::bomb();
    for seq in 1..=6 {
        insert_frame(&source, SESSION, seq, &bomb);
    }
    // Each bomb costs a little over 8 MiB of work; the window holds 32 MiB.
    let first =
        transcript_read(&source, None, crate::source_read::PRODUCTION_SOURCE_BYTES).unwrap();
    assert_eq!(first.quarantined.len(), 4);
    assert_eq!(first.continue_from, Some(5 << ROW));
    let second = transcript_read(
        &source,
        first.continue_from,
        crate::source_read::PRODUCTION_SOURCE_BYTES,
    )
    .unwrap();
    let rest = second
        .quarantined
        .iter()
        .map(|unit| (unit.source_sequence, unit.code))
        .collect::<Vec<_>>();
    assert_eq!(
        rest,
        [(5, "oversized_native_cell"), (6, "oversized_native_cell")]
    );
}

#[test]
fn transcript_windows_continue_after_the_last_row_read() {
    let mut store = vec![(SESSION, 0, header(SESSION))];
    for seq in 1..=300 {
        store.push((
            SESSION,
            seq,
            entry(
                &format!("e{seq}"),
                json!({"role":"user","content":format!("prompt {seq}"),"timestamp":seq}),
            ),
        ));
    }
    let (_directory, source) = fixture(&store);
    let first =
        transcript_read(&source, None, crate::source_read::PRODUCTION_SOURCE_BYTES).unwrap();
    assert_eq!(first.entries.len(), 255, "256 rows, one a header");
    assert_eq!(first.continue_from, Some(256 << ROW));
    let second = transcript_read(
        &source,
        first.continue_from,
        crate::source_read::PRODUCTION_SOURCE_BYTES,
    )
    .unwrap();
    assert_eq!(second.entries.len(), 45);
    assert_eq!(second.entries[0].position, 256 << ROW);
    assert!(second.continue_from.is_none());

    assert_eq!(
        transcript_read(&source, None, 16).map(|_| ()),
        Err(AcquisitionError::BoundedSourceRead(
            crate::source_read::BoundedReadError::LimitExceeded
        ))
    );
}

#[test]
fn session_lookups_use_the_key_index_without_a_temporary_sort() {
    let (_directory, source) = fixture(&[]);
    let connection = rusqlite::Connection::open(&source.path).unwrap();
    let exact: &[&dyn rusqlite::ToSql] = &[&SESSION];
    let scan: &[&dyn rusqlite::ToSql] = &[&4_096, &100_000];
    for (query, params) in [(super::SESSION_EXACT, exact), (super::SESSION_SCAN, scan)] {
        let plan = connection
            .prepare(&format!("EXPLAIN QUERY PLAN {query}"))
            .unwrap()
            .query_map(params, |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
            .join("; ");
        assert!(plan.contains("COVERING INDEX"), "{plan}");
        assert!(!plan.contains("TEMP B-TREE"), "{plan}");
    }
}

#[test]
fn the_store_is_read_without_writing_it() {
    let (_directory, source) = fixture(&rows(SESSION, vec![header(SESSION)]));
    let mut permissions = std::fs::metadata(&source.path).unwrap().permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(&source.path, permissions.clone()).unwrap();
    let before = std::fs::read(&source.path).unwrap();
    acquire_source(&source, options()).unwrap();
    assert_eq!(std::fs::read(&source.path).unwrap(), before);
    let directory = source.path.parent().unwrap();
    let entries = std::fs::read_dir(directory).unwrap().count();
    assert_eq!(entries, 1, "no journal or WAL sidecar was created");
    // Windows cannot remove a read-only file with the temporary directory.
    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(false);
    std::fs::set_permissions(&source.path, permissions).unwrap();
}

/// As in an OpenCode store: two stored ids that are equal once normalized are
/// one reported session, so the rows of only one of them are evaluated,
/// whichever is stored first.
#[test]
fn rows_of_a_session_id_equal_to_another_once_normalized_are_quarantined() {
    for (colliding, owner) in [("cafe\u{301}", "caf\u{e9}"), ("\u{212a}", "K")] {
        for owner_first in [false, true] {
            let mut sessions = vec![
                (colliding, "colliding"),
                (owner, "owner"),
                (SESSION, "other"),
            ];
            if owner_first {
                sessions.swap(0, 1);
            }
            let mut stored = Vec::new();
            for (session, id) in sessions {
                stored.push((session, 0, header(session)));
                stored.push((
                    session,
                    1,
                    entry(id, json!({"role":"user","content":"x","timestamp":1})),
                ));
            }
            let (_directory, source) = fixture(&stored);
            let batch = acquire_source(&source, options()).unwrap();
            let units = batch
                .quarantined
                .iter()
                .map(|unit| {
                    (
                        unit.session_id.as_deref().unwrap(),
                        unit.native_id.as_str(),
                        unit.code,
                    )
                })
                .collect::<Vec<_>>();
            assert_eq!(
                units,
                [
                    (colliding, colliding, "ambiguous_session_identity"),
                    (colliding, "colliding", "ambiguous_session_identity"),
                ]
            );
            let ids = batch
                .observations
                .iter()
                .map(|observation| observation.source().native_id().unwrap())
                .collect::<std::collections::BTreeSet<_>>();
            assert_eq!(ids, ["other", "owner"].into());
            assert_eq!(batch.accounting.coverage, AccountingCoverage::PartialSource);
            assert_eq!(batch.accounting.sessions.len(), 2);
            assert_eq!(batch.accounting.unscoped.native_units, 2);
        }
    }
}

/// The store is read by session, so each row's time says which is newer. A time
/// after the scan, or none, says nothing.
#[test]
fn rows_carry_the_time_they_were_created() {
    let quiet = |id: &str| entry(id, json!({"role":"user","content":"hello"}));
    let mut stored = rows("a", vec![header("a"), quiet("first")]);
    stored.extend(rows("b", vec![header("b"), quiet("second")]));
    let (_directory, source) = fixture(&stored);
    let connection = rusqlite::Connection::open(&source.path).unwrap();
    let scanned = 1_795_910_400_000_i64;
    let set = "UPDATE transcript_events SET created_at = ?1 WHERE session_id = 'a' AND seq = ?2";
    for (created, seq) in [(scanned - 5, 0), (scanned + 3_600_000, 1)] {
        let changed = connection.execute(set, rusqlite::params![created, seq]);
        assert_eq!(changed.unwrap(), 1);
    }
    let times = || {
        acquire_source(&source, options())
            .unwrap()
            .row_times
            .unwrap()
    };
    assert_eq!(times(), [Some(scanned - 5), None, Some(0), Some(0)]);
    connection
        .execute_batch("ALTER TABLE transcript_events DROP COLUMN created_at")
        .unwrap();
    assert_eq!(times(), [None; 4]);
}
