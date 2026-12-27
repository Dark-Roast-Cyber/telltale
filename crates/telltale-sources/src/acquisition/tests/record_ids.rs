//! The id of a record, which every observation of it holds.

use super::super::{AcquisitionBatch, BoundedUnit, QuarantinedUnit, acquire_source};
use super::*;
use serde_json::{Value, json};
use telltale_schema::observation::{BoundDimension, BoundedTarget};
use tempfile::tempdir;

/// The lines of a source with one record that has `id` and many calls, for each reader
/// whose observations hold that id.
fn sources(id: &str) -> Vec<(ClientId, &'static str, Vec<Value>)> {
    let calls = |call: fn(usize) -> Value| (0..50).map(call).collect::<Vec<_>>();
    let block = |at: usize| {
        json!({"type":"tool_use","id":format!("c{at}"),"name":"exec",
            "input":{"command":format!("ls {at}")}})
    };
    let envelope = |session: &str| {
        vec![
            json!({"type":"user",session:"s","id":"u","content":"a"}),
            json!({"type":"assistant",session:"s","id":id,"content":calls(block)}),
        ]
    };
    vec![
        (
            ClientId::OpenClaw,
            "openclaw.agents",
            envelope("session_id"),
        ),
        (ClientId::Qwen, "qwen.projects", envelope("sessionId")),
        (
            ClientId::Pi,
            "pi.sessions",
            vec![
                json!({"type":"session","id":"s"}),
                json!({"type":"message","id":id,"message":{"role":"assistant","content":calls(
                    |at| json!({"type":"toolCall","id":format!("c{at}"),"name":"bash",
                        "arguments":{"command":format!("ls {at}")}}))}}),
            ],
        ),
        (
            ClientId::Copilot,
            "copilot.session_events",
            vec![
                json!({"id":"start","type":"session.start","timestamp":"2026-09-04T10:00:00Z",
                    "data":{"sessionId":"s","version":1}}),
                json!({"id":id,"type":"assistant.message","timestamp":"2026-09-04T10:00:01Z",
                    "data":{"content":"a","toolRequests":calls(
                        |at| json!({"toolCallId":format!("c{at}"),"name":"bash",
                            "arguments":{"command":format!("ls {at}")}}))}}),
            ],
        ),
    ]
}

/// An id longer than any is left out, and the record and its calls are read as with
/// another. Up to that length the id stays the record's own.
#[test]
fn a_very_long_record_id_is_not_copied_into_every_observation() {
    let read = |id: &str| {
        let sources = sources(id).into_iter();
        let batches = sources.map(|(client, source_id, lines)| {
            let directory = tempdir().unwrap();
            let path = directory.path().canonicalize().unwrap().join("s.jsonl");
            let lines = lines.iter().map(|line| format!("{line}\n"));
            std::fs::write(&path, lines.collect::<String>()).unwrap();
            let source = Source {
                client,
                kind: SourceKind::Jsonl,
                source_id: source_id.to_owned(),
                path,
            };
            (client, acquire_source(&source, options()).unwrap())
        });
        batches.collect::<Vec<_>>()
    };
    let bodies = |batch: &AcquisitionBatch| {
        let rows = batch.observations.iter();
        let rows = rows.map(|o| format!("{:?} {:?}", o.session_id(), o.body()));
        rows.collect::<Vec<_>>()
    };
    let with = |batch: &AcquisitionBatch, id: &str| {
        let ids = batch.observations.iter();
        ids.filter(|o| o.source().native_id() == Some(id)).count()
    };
    let longest = "x".repeat(4_096);
    let ordinary = read(&longest);
    for (client, batch) in &ordinary {
        assert!(batch.quarantined.is_empty(), "{client:?}");
        assert!(with(batch, &longest) >= 50, "{client:?}");
    }
    let long = "x".repeat(4_097);
    for ((client, batch), (_, ordinary)) in read(&long).iter().zip(&ordinary) {
        assert_eq!(with(batch, &long), 0, "{client:?}");
        assert_eq!(bodies(batch), bodies(ordinary), "{client:?}");
        let ids = batch.observations.iter().map(|o| o.observation_id());
        let ids = ids.collect::<std::collections::BTreeSet<_>>();
        assert_eq!(ids.len(), batch.observations.len(), "{client:?}");
        let codes = batch.quarantined.iter().map(|unit| unit.code);
        let code = match client {
            ClientId::Pi => "unbounded_value",
            ClientId::Copilot => "invalid_copilot_event",
            _ => "unusable_record_id",
        };
        assert_eq!(codes.collect::<Vec<_>>(), [code], "{client:?}");
    }
}

/// A source can write anything into its IDs. `Debug` of a listed unit shows one that
/// looks like a credential as the marker the scan summary has for it, and the fields
/// hold it as written.
#[test]
fn debug_of_a_listed_unit_shows_no_credential() {
    let secret = format!("ghp_{}", "A1b2C3d4".repeat(5));
    for id in [secret.clone(), format!("msg {secret}"), "msg_1".to_owned()] {
        let quarantined = QuarantinedUnit {
            session_id: Some(id.clone()),
            native_id: id.clone(),
            source_sequence: 7,
            code: "unreadable_record",
            bound: None,
        };
        let bounded = BoundedUnit {
            session_id: Some(id.clone()),
            native_id: id.clone(),
            source_sequence: 7,
            target: BoundedTarget::Arguments,
            dimension: BoundDimension::StringBytes,
        };
        let is_plain = id == "msg_1";
        for (shown, detail) in [
            (format!("{quarantined:?}"), "unreadable_record"),
            (format!("{bounded:#?}"), "Arguments"),
        ] {
            assert!(!shown.contains(&secret), "{shown}");
            assert_eq!(shown.matches("msg_1").count(), 2 * usize::from(is_plain));
            assert_eq!(shown.contains("[session:"), !is_plain, "{shown}");
            assert_eq!(shown.contains("[source-event:"), !is_plain, "{shown}");
            assert!(shown.contains(detail) && shown.contains('7'));
        }
        assert_eq!((&quarantined.native_id, &bounded.native_id), (&id, &id));
    }
}
