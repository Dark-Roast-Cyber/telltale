use super::*;
use telltale_schema::observation::ObservedAt;
use telltale_sources::acquisition::{AcquisitionOptions, TranscriptOrderBudget, acquire_source};

use crate::{ClientId, DetailedEvaluationOptions, Pipeline, Source, SourceKind};

const RULE: &str = "
title: Synthetic
id: 00000000-0000-4000-8000-000000000001
name: synthetic.link
taxonomy: telltale
logsource:
    product: ai_agent
    category: tool_activity
detection:
    call:
        - tool.name|contains: 'Bash'
    condition: call
level: low
telltale:
    category: synthetic
    score: 1
    explanation: 'Synthetic test.'
";

/// Three flagged calls of one session, the last without arguments, with the
/// batch the same source acquires.
fn scanned() -> (AcquisitionBatch, Vec<ActionFinding>) {
    let row = |id: &str, role: &str, content: serde_json::Value| {
        serde_json::json!({"type":role,"sessionId":"s","uuid":id,
            "timestamp":"2026-11-20T10:00:01Z","message":{"role":role,"content":[content]}})
    };
    let call = |id: &str| {
        serde_json::json!({"type":"tool_use","id":id,"name":"Bash",
            "input":{"command":"echo needle"}})
    };
    let text = [
        row("a1", "assistant", call("c1")),
        row("a2", "assistant", call("c2")),
        row(
            "a3",
            "assistant",
            serde_json::json!({"type":"tool_use","id":"c3","name":"Bash"}),
        ),
    ]
    .map(|row| format!("{row}\n"))
    .concat();
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("session.jsonl");
    std::fs::write(&path, text).unwrap();
    scan(Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path,
    })
}

/// The batch a detailed scan of `source` reads, and its findings.
fn scan(source: Source) -> (AcquisitionBatch, Vec<ActionFinding>) {
    let options = AcquisitionOptions::new(ObservedAt::new("2026-12-01T00:00:00Z").unwrap());
    let batch = acquire_source(
        &source,
        options.with_transcript_positions(&TranscriptOrderBudget::default()),
    )
    .unwrap();
    let findings = Pipeline::builder()
        .without_bundled_defaults()
        .rules_document(RULE)
        .build()
        .unwrap()
        .scan_sources_detailed(&[source], &DetailedEvaluationOptions::default())
        .unwrap()
        .remove(0)
        .action_findings;
    (batch, findings)
}

#[test]
fn the_text_bound_takes_only_keys_and_counts_a_call_once() {
    let (batch, mut findings) = scanned();
    findings.push(findings[0].clone());
    // Each action's ordinal, and whether its link has a key.
    let linked = |text_bytes| {
        links(&batch, &findings, text_bytes)
            .unwrap()
            .iter()
            .map(|link| {
                let link = link.as_ref()?;
                Some((link.ordinal(), link.record_key().is_some()))
            })
            .collect::<Vec<_>>()
    };
    let all = linked(usize::MAX);
    // Each call is record 1 of its row, after the row's message.
    let (first, second, no_arguments) = (1, 3, 5);
    let keyed = |keyed: &[u64]| {
        [first, second, no_arguments, first]
            .map(|ordinal| Some((ordinal, keyed.contains(&ordinal))))
            .to_vec()
    };
    assert_eq!(all, keyed(&[first, second, no_arguments]));
    let text = batch
        .observations
        .iter()
        .filter(|observation| observation.stage() == ObservationStage::ToolRequested)
        .find_map(|request| record_parts(request, false).unwrap())
        .unwrap()
        .text
        .len();
    assert_eq!(
        linked(2 * text - 1),
        keyed(&[first, no_arguments]),
        "text for one call, which two actions name"
    );
    assert_eq!(linked(0), keyed(&[no_arguments]), "no text");
}

/// The reader shows the long text a scan without room for it left out, so the
/// key of that call would not be the reader's.
#[test]
fn a_call_read_with_less_text_is_linked_by_its_ordinal_alone() {
    let long = "true; ".repeat(1_000);
    let row = |id: &str, name: &str, command: &str| {
        serde_json::json!({"type":"assistant","sessionId":"s","uuid":id,
            "timestamp":"2026-11-20T10:00:01Z","message":{"role":"assistant","content":[
                {"type":"tool_use","id":id,"name":name,"input":{"command":command}}]}})
    };
    let rows = [
        row("a1", "mcp__synthetic__Bash", &long),
        row("a2", "mcp__synthetic__Bash", "true"),
        row("a3", "Bash", &long),
    ];
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("session.jsonl");
    std::fs::write(&path, rows.map(|row| format!("{row}\n")).concat()).unwrap();
    let source = Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path,
    };
    let (whole, findings) = scan(source.clone());
    let options = AcquisitionOptions::new(ObservedAt::new("2026-12-01T00:00:00Z").unwrap())
        .with_transcript_positions(&TranscriptOrderBudget::default())
        .without_unlisted_text();
    let less = acquire_source(&source, options).unwrap();
    let keyed = |batch: &AcquisitionBatch| {
        let links = links(batch, &findings, usize::MAX).unwrap();
        let links = links.iter().map(|link| link.as_ref().unwrap());
        links
            .map(|link| (link.ordinal(), link.record_key().is_some()))
            .collect::<Vec<_>>()
    };
    assert_eq!(keyed(&whole), [(1, true), (3, true), (5, true)]);
    assert_eq!(keyed(&less), [(1, false), (3, true), (5, true)]);
}

#[test]
fn positions_not_asked_for_link_nothing() {
    let (mut batch, findings) = scanned();
    let linked = |batch: &AcquisitionBatch| {
        let links = links(batch, &findings, MAX_KEY_TEXT_BYTES).unwrap();
        links.iter().filter(|link| link.is_some()).count()
    };
    assert_eq!(linked(&batch), 3, "positions asked for");
    batch.transcript_positions = TranscriptPositions::default();
    assert_eq!(linked(&batch), 0);
}

/// The stages of a call are found by coordinates, which another row's can
/// equal once normalized: one without a position is linked to nothing.
#[cfg(feature = "opencode-sqlite")]
#[test]
fn a_stage_without_a_position_is_not_linked() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("opencode.db");
    let data = serde_json::json!({"agent":"build","model":{"id":"m","providerID":"p"},
        "time":{"created":1},"content":[{"type":"tool","id":"c1","name":"Bash","executed":true,
            "time":{"created":1,"ran":2,"completed":3},
            "state":{"status":"completed","input":{"command":"echo needle"},
                "content":[{"type":"text","text":"done"}]}}]});
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch(&format!(
            "create table session_v2 (id text primary key, agent text, model text);
             create table session_message (id text primary key, session_id text, type text,
               seq integer, time_updated integer, data text);
             create unique index by_seq on session_message (session_id, seq);
             insert into session_message values ('m1', 'ses_a', 'assistant', 7, 1, '{data}');"
        ))
        .unwrap();
    let (mut batch, findings) = scan(Source {
        client: ClientId::OpenCode,
        kind: SourceKind::Sqlite,
        source_id: "opencode.sqlite".into(),
        path,
    });
    let linked = |batch: &AcquisitionBatch| {
        let links = links(batch, &findings, MAX_KEY_TEXT_BYTES).unwrap();
        links.iter().map(Option::is_some).collect::<Vec<_>>()
    };
    let requested = findings
        .iter()
        .map(|finding| finding.stage() == ObservationStage::ToolRequested)
        .collect::<Vec<_>>();
    assert!(requested.contains(&true) && requested.contains(&false));
    assert!(!linked(&batch).contains(&false));
    let request = batch.transcript_positions.get(0);
    batch.transcript_positions = TranscriptPositions::Rows {
        positions: vec![request, None, None],
        unfound: Default::default(),
    };
    assert_eq!(linked(&batch), requested);
}
