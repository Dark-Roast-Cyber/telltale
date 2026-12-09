//! What the acquisition router reports for an envelope source beyond its
//! observations: unit and tool accounting, contributions, replaced values and
//! quarantined units. One synthetic source is read as each identity. The
//! pinned values are those the separate per-harness readers reported for the
//! same source before they shared an interpreter.

use std::collections::BTreeMap;

use serde_json::json;
use telltale_schema::activity_facts::PathClass;
use telltale_schema::clients::{ClientId, SourceKind};
use telltale_schema::observation::{BoundDimension, BoundedTarget, ObservationStage, ObservedAt};
use telltale_schema::source::Source;

use crate::acquisition::{
    AccountingCoverage, AcquisitionBatch, AcquisitionOptions, AcquisitionProgress, NativeCounts,
    RecordCounts, acquire_source,
};

fn acquire(client: ClientId, source_id: &str) -> AcquisitionBatch {
    let records = [
        json!({"type":"session_meta","sessionId":"s","agent":"synthetic-agent","model":"synthetic-model","provider":"synthetic-provider"}),
        json!({"type":"user","sessionId":"s","timestamp":"2026-09-04T10:00:00Z","content":"Synthetic request."}),
        // One unit that requests two tools.
        json!({"type":"assistant","sessionId":"s","timestamp":"2026-09-04T10:00:01Z","content":"Synthetic plan.","tool_calls":[
            {"call_id":"call-read","name":"read_file","arguments":{"path":"/synthetic/project/notes.txt"}},
            {"call_id":"call-fetch","name":"web_fetch","arguments":{"url":"https://example.invalid/synthetic"}},
        ]}),
        // An argument over the string bound: kept, with the value replaced.
        json!({"type":"tool_call","sessionId":"s","timestamp":"2026-09-04T10:00:02Z","call_id":"call-shell","name":"exec","arguments":{"command":"z ".repeat(40_000)}}),
        json!({"type":"tool_result","sessionId":"s","timestamp":"2026-09-04T10:00:03Z","call_id":"call-shell","content":"Synthetic result."}),
        // A tool name that is not a valid contribution label: quarantined.
        json!({"type":"tool_call","sessionId":"s","timestamp":"2026-09-04T10:00:04Z","call_id":"call-label","name":"exec\u{1}tool","arguments":{"note":"synthetic"}}),
        json!({"type":"tool","sessionId":"s","timestamp":"2026-09-04T10:00:05Z","call_id":"call-state","tool":"web_fetch","state":{"input":{"url":"https://example.invalid/state"},"output":"Synthetic output."}}),
    ];
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("records.jsonl");
    let lines: Vec<String> = records.iter().map(ToString::to_string).collect();
    std::fs::write(&path, lines.join("\n")).unwrap();
    let source = Source {
        client,
        kind: SourceKind::Jsonl,
        source_id: source_id.to_owned(),
        path,
    };
    let options = AcquisitionOptions::new(ObservedAt::new("2026-09-04T12:00:00Z").unwrap());
    acquire_source(&source, options).expect("acquired batch")
}

#[test]
fn acquisition_accounts_bounds_and_quarantines_an_envelope_source() {
    // `read_file` has a row in one tool table only.
    for (client, source_id, unclassified_tool_calls) in [
        (ClientId::Qwen, "qwen.projects", 0),
        (ClientId::OpenClaw, "openclaw.agents", 1),
    ] {
        let batch = acquire(client, source_id);
        assert_eq!(batch.progress, AcquisitionProgress::None, "{source_id}");

        let accounting = &batch.accounting;
        assert_eq!(accounting.coverage, AccountingCoverage::PartialSource);
        assert_eq!(accounting.unscoped, NativeCounts::default(), "{source_id}");
        assert_eq!(
            accounting.tool_table.unclassified_tool_calls, unclassified_tool_calls,
            "{source_id}"
        );
        assert_eq!(accounting.tool_table.tool_operand_drift, 0, "{source_id}");

        assert_eq!(accounting.sessions.len(), 1, "{source_id}");
        let session = &accounting.sessions[0];
        assert_eq!(session.session_id.value(), "s");
        assert_eq!(session.metadata.agent.known(), Some("synthetic-agent"));
        assert_eq!(session.metadata.model.known(), Some("synthetic-model"));
        assert_eq!(
            session.metadata.provider.known(),
            Some("synthetic-provider")
        );

        // The quarantined and the replaced call stay in the unit counts.
        let counts = &session.counts;
        assert_eq!(counts.native_units, 7, "{source_id}");
        assert_eq!(
            counts.record_counts,
            RecordCounts {
                user_message: 1,
                assistant_message: 0,
                tool_call: 3,
                tool_result: 2,
                session_meta: 1,
                other: 0,
            },
            "{source_id}"
        );
        assert_eq!(counts.tool_calls, 4, "{source_id}");

        // Neither of them is usage or a contribution.
        let usage: Vec<_> = counts
            .tool_usage
            .iter()
            .map(|(name, usage)| {
                (
                    name.as_str(),
                    usage.count,
                    usage.first_order,
                    usage.first_timestamp.clone(),
                )
            })
            .collect();
        assert_eq!(
            usage,
            [
                (
                    "read_file",
                    1,
                    1,
                    Some((1, "2026-09-04T10:00:01Z".to_owned()))
                ),
                (
                    "web_fetch",
                    1,
                    2,
                    Some((2, "2026-09-04T10:00:01Z".to_owned()))
                ),
            ],
            "{source_id}"
        );
        assert_eq!(
            counts.contributions.tool_calls,
            BTreeMap::from([("read_file".to_owned(), 1), ("web_fetch".to_owned(), 1)]),
            "{source_id}"
        );
        assert_eq!(
            counts.contributions.path_classes,
            BTreeMap::from([(PathClass::Other, 2)]),
            "{source_id}"
        );
        assert_eq!(
            counts.contributions.network_hosts,
            BTreeMap::from([("example.invalid".to_owned(), 1)]),
            "{source_id}"
        );

        let bounded: Vec<_> = batch
            .bounded
            .iter()
            .map(|unit| {
                (
                    unit.session_id.as_deref(),
                    unit.native_id.as_str(),
                    unit.source_sequence,
                    unit.target,
                    unit.dimension,
                )
            })
            .collect();
        assert_eq!(
            bounded,
            [(
                Some("s"),
                "",
                3,
                BoundedTarget::Arguments,
                BoundDimension::StringBytes
            )],
            "{source_id}"
        );

        let quarantined: Vec<_> = batch
            .quarantined
            .iter()
            .map(|unit| {
                (
                    unit.session_id.as_deref(),
                    unit.native_id.as_str(),
                    unit.source_sequence,
                    unit.code,
                    unit.bound,
                )
            })
            .collect();
        assert_eq!(
            quarantined,
            [(Some("s"), "", 5, "invalid_native_contribution", None)],
            "{source_id}"
        );

        // The quarantined unit is not evaluated; the replaced one is.
        let observations: Vec<_> = batch
            .observations
            .iter()
            .map(|observation| {
                (
                    observation.source().source_sequence().unwrap(),
                    observation.stage(),
                )
            })
            .collect();
        assert_eq!(
            observations,
            [
                (1, ObservationStage::MessageObserved),
                (2, ObservationStage::MessageObserved),
                (2, ObservationStage::ToolRequested),
                (2, ObservationStage::ToolRequested),
                (3, ObservationStage::ToolRequested),
                (4, ObservationStage::ToolResultReturned),
                (6, ObservationStage::ToolRequested),
                (6, ObservationStage::ToolResultReturned),
            ],
            "{source_id}"
        );
    }
}
