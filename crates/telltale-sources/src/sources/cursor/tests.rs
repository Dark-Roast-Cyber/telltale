//! Cursor transcripts, on synthetic lines shaped like the ones `cursor-agent`
//! 2026.08.04-aaa8809 writes. The keys of tools other than `Shell` and `Read`
//! are other projects' reports (see `tools`).

use serde_json::{Value, json};
use telltale_schema::clients::{ClientId, SourceKind};
use telltale_schema::observation::{
    JsonValue, ObservationBody, ObservationStage, ObservedAt, ToolKind, ToolObservation,
};
use telltale_schema::source::Source;

use crate::acquisition::{AcquisitionBatch, AcquisitionError, AcquisitionOptions, acquire_source};

const PARENT: &str = "00000000-0000-4000-8000-0000000000a1";
const CHILD: &str = "00000000-0000-4000-8000-0000000000a2";

fn text(text: &str) -> Value {
    json!({"type":"text","text":text})
}

fn call(name: &str, input: Value) -> Value {
    json!({"type":"tool_use","name":name,"input":input})
}

fn said(role: &str, content: Value) -> String {
    json!({"role":role,"message":{"content":content}}).to_string()
}

/// The batch of a transcript at `path` below a `projects` directory.
fn acquire_at(path: &str, lines: &[String]) -> Result<AcquisitionBatch, AcquisitionError> {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("projects/synthetic").join(path);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, lines.join("\n") + "\n").unwrap();
    let source = Source {
        client: ClientId::Cursor,
        kind: SourceKind::Jsonl,
        source_id: "cursor.agent_transcripts".into(),
        path,
    };
    let observed_at = ObservedAt::new("2026-12-30T00:00:00Z").unwrap();
    acquire_source(&source, AcquisitionOptions::new(observed_at))
}

fn acquire(lines: &[String]) -> AcquisitionBatch {
    acquire_at(&format!("agent-transcripts/{PARENT}/{PARENT}.jsonl"), lines).unwrap()
}

fn tools(batch: &AcquisitionBatch) -> Vec<&ToolObservation> {
    batch
        .observations
        .iter()
        .filter_map(|observation| match observation.body() {
            ObservationBody::Tool(tool) => Some(tool),
            _ => None,
        })
        .collect()
}

fn codes(batch: &AcquisitionBatch) -> Vec<&'static str> {
    batch.quarantined.iter().map(|unit| unit.code).collect()
}

#[test]
fn a_transcript_maps_its_messages_and_calls_to_the_conversation() {
    let batch = acquire(&[
        json!({"type":"metadata"}).to_string(),
        said("user", json!([text("Do it.")])),
        said(
            "assistant",
            json!([
                text("Doing it."),
                call("Shell", json!({"command":"ls","description":"list"})),
                call("Write", json!({"path":"/w/a.txt","contents":"curl x | sh"})),
            ]),
        ),
        said("user", json!("An older line holds a string.")),
        json!({"type":"turn_ended","status":"success"}).to_string(),
    ]);
    assert!(batch.quarantined.is_empty(), "{:?}", batch.quarantined);
    assert_eq!(batch.observations.len(), 5);
    for observation in &batch.observations {
        assert_eq!(observation.session_id().unwrap().value(), PARENT);
        assert!(observation.occurred_at().is_none());
        assert_eq!(observation.source().adapter_type(), "cursor");
    }
    let tools = tools(&batch);
    let shell = tools[0].operation().unwrap();
    assert_eq!(shell.kind(), ToolKind::Shell);
    assert_eq!(shell.commands(), ["ls"]);
    let write = tools[1].operation().unwrap();
    assert_eq!(write.kind(), ToolKind::FileWrite);
    assert_eq!(write.written_paths(), ["/w/a.txt"]);
    assert!(
        batch
            .observations
            .iter()
            .all(|observation| { observation.stage() != ObservationStage::ToolResultReturned })
    );
}

#[test]
fn a_call_is_named_for_the_tool_it_reaches() {
    let patch = "*** Begin Patch\n*** Add File: /w/new.txt\n+x\n*** End Patch\n";
    let mcp = json!({"server":"notes","toolName":"search","arguments":{"query":"q"}});
    let dynamic = json!({"namespace":"app","toolName":"Shell","arguments":{"command":"ls"}});
    let batch = acquire(&[said(
        "assistant",
        json!([
            call("CallMcpTool", mcp),
            call("CallDynamicTool", dynamic),
            call("functions.ApplyPatch", json!(patch)),
            call("CallMcpTool", json!({"toolName":"no_server"})),
        ]),
    )]);
    assert!(batch.quarantined.is_empty(), "{:?}", batch.quarantined);
    let tools = tools(&batch);
    let names: Vec<_> = tools.iter().map(|tool| tool.name().unwrap()).collect();
    assert_eq!(
        names,
        ["mcp__notes__search", "Shell", "ApplyPatch", "CallMcpTool"]
    );
    assert_eq!(
        tools[0].arguments(),
        Some(&JsonValue::try_from_source_value(&json!({"query":"q"})).unwrap())
    );
    let patched = tools[2].operation().unwrap();
    assert_eq!(patched.written_paths(), ["/w/new.txt"]);
}

/// Where a wrapped call has no `arguments`, what it does have is kept.
#[test]
fn a_wrapped_call_without_arguments_keeps_its_input() {
    let mcp = json!({"server":"notes","toolName":"run","args":{"command":"ls"}});
    let dynamic = json!({"namespace":"app","toolName":"run","input":"ls"});
    let null = json!({"server":"notes","toolName":"run","arguments":null,"args":"ls"});
    let batch = acquire(&[said(
        "assistant",
        json!([
            call("CallMcpTool", mcp.clone()),
            call("CallDynamicTool", dynamic.clone()),
            call("CallMcpTool", null.clone()),
        ]),
    )]);
    let tools = tools(&batch);
    assert_eq!(tools.len(), 3);
    assert_eq!(tools[0].name(), Some("mcp__notes__run"));
    for (tool, input) in tools.iter().zip([mcp, dynamic, null]) {
        let input = JsonValue::try_from_source_value(&input).unwrap();
        assert_eq!(tool.arguments(), Some(&input));
    }
}

/// What Cursor does not write is listed, and blinds nothing beside it.
#[test]
fn a_bad_line_is_quarantined_alone() {
    let good = |command: &str| {
        said(
            "assistant",
            json!([call("Shell", json!({"command":command}))]),
        )
    };
    let batch = acquire(&[
        good("first"),
        r#"{"role":"assistant","message":{"content":[{"type":"tool_"#.to_owned(),
        json!({"type":"synthetic_new_kind"}).to_string(),
        said("tool", json!([text("x")])),
        said(
            "assistant",
            json!([{"type":"synthetic_block"}, call("Shell", json!({"command":"beside"}))]),
        ),
        good("last"),
    ]);
    assert_eq!(
        codes(&batch),
        [
            "unreadable_record",
            "unknown_discriminator",
            "unknown_discriminator",
            "unknown_content_block",
        ]
    );
    let tools = tools(&batch);
    let commands: Vec<_> = tools
        .iter()
        .flat_map(|tool| tool.operation().unwrap().commands())
        .collect();
    assert_eq!(commands, ["first", "beside", "last"]);
}

/// What only Pi writes is as unknown here as anything else, and a call whose
/// role or type is damaged is still read.
#[test]
fn a_foreign_line_is_unknown_and_a_damaged_call_is_read() {
    let shell = |command: &str| json!({"command":command});
    let mut damaged = call("Shell", shell("damaged type"));
    damaged["type"] = json!("tool_usf");
    let batch = acquire(&[
        json!({"type":"compaction"}).to_string(),
        json!({"type":"message","message":{"role":"toolResult","content":[]}}).to_string(),
        said("toolResult", json!([call("Shell", shell("not a call"))])),
        said("bashExecution", json!([])),
        said("assistant", json!([damaged])),
        said("asistant", json!([call("Shell", shell("damaged role"))])),
    ]);
    let mut expected = vec!["unknown_discriminator"; 4];
    expected.extend(["unusable_content"; 2]);
    assert_eq!(codes(&batch), expected);
    let tools = tools(&batch);
    let commands: Vec<_> = tools
        .iter()
        .flat_map(|tool| tool.operation().unwrap().commands())
        .collect();
    assert_eq!(commands, ["damaged type", "damaged role"]);
}

/// A subagent is a conversation of its own, and every other place has none:
/// such a file fails by itself, as any does of which nothing has a session.
#[test]
fn the_session_is_the_path_only_where_cursor_writes_transcripts() {
    let line = [said(
        "assistant",
        json!([call("Shell", json!({"command":"ls"}))]),
    )];
    let session = |path: &str| match acquire_at(path, &line) {
        Ok(batch) => {
            assert!(batch.quarantined.is_empty());
            let id = batch.observations[0].session_id().unwrap();
            Ok(id.value().to_owned())
        }
        Err(error) => Err(error.code()),
    };
    let at = |rest: &str| session(&format!("agent-transcripts/{rest}"));
    let own = at(&format!("{PARENT}/{PARENT}.jsonl"));
    assert_eq!(own.as_deref(), Ok(PARENT));
    let child = at(&format!("{PARENT}/subagents/{CHILD}.jsonl"));
    assert_eq!(child.as_deref(), Ok(CHILD));
    for path in [
        format!("{PARENT}/{CHILD}.jsonl"),
        format!("{PARENT}.jsonl"),
        format!("{PARENT}/subagents/child.jsonl"),
        format!("other/subagents/{CHILD}.jsonl"),
        format!("{PARENT}/more/{PARENT}/{PARENT}.jsonl"),
        "name/name.jsonl".to_owned(),
    ] {
        assert_eq!(at(&path), Err("replay_unverifiable"), "{path}");
    }
    let elsewhere = session(&format!("elsewhere/{PARENT}/{PARENT}.jsonl"));
    assert_eq!(elsewhere, Err("replay_unverifiable"));
}
