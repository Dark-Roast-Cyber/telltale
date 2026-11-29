//! OpenClaw agent-store acquisition, on synthetic stores with the
//! `transcript_events` columns of openclaw/openclaw v2026.10.2 (b8952d47).

use serde_json::{Value, json};
use telltale_schema::observation::{ObservationBody, ObservationStage, ObservedAt, ToolKind};

use super::fixture;
use crate::acquisition::{
    AccountingCoverage, AcquisitionError, AcquisitionOptions, acquire_source,
};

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

#[test]
fn compressed_rows_are_quarantined_by_coordinates_and_the_rest_is_read() {
    let (_directory, source) = fixture(&rows(
        SESSION,
        vec![
            header(SESSION),
            entry(
                "e1",
                json!({"role":"user","content":"before","timestamp":1}),
            ),
            // Stored as an event_zstd blob, which this build does not decode.
            Value::String("PRIVATE-COMPRESSED-PAYLOAD".into()),
            entry("e3", json!({"role":"user","content":"after","timestamp":3})),
        ],
    ));
    let batch = acquire_source(&source, options()).unwrap();
    assert_eq!(batch.quarantined.len(), 1);
    let unit = &batch.quarantined[0];
    assert_eq!(unit.code, "compressed_native_cell");
    assert_eq!(unit.session_id.as_deref(), Some(SESSION));
    assert_eq!(unit.source_sequence, 2);
    assert!(!format!("{:?}", batch.quarantined).contains("PRIVATE"));
    assert_eq!(batch.observations.len(), 2);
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
