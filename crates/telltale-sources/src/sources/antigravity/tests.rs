//! Antigravity transcript acquisition, on synthetic steps shaped like the ones
//! scripted runs of CLI 1.5.26 and 1.5.30 wrote.

use super::native::conversation_id;
use crate::acquisition::{AcquisitionBatch, AcquisitionOptions, acquire_source};
use serde_json::{Value, json};
use std::path::Path;
use telltale_schema::clients::{ClientId, SourceKind};
use telltale_schema::observation::{
    CanonicalObservationV2, FactProvenance, IdentityCoordinateValue, JsonValue, MessageRole,
    ObservationBody, ObservationStage, ObservedAt, ToolKind, ToolObservation,
};
use telltale_schema::source::Source;

const CONVERSATION: &str = "00000000-0000-4000-8000-000000000001";

fn step(index: u64, kind: &str, rest: Value) -> Value {
    let source = match kind {
        "USER_INPUT" => "USER_EXPLICIT",
        "SYSTEM_MESSAGE" | "CHECKPOINT" => "SYSTEM",
        _ => "MODEL",
    };
    let mut step = json!({"step_index": index, "source": source, "type": kind,
        "status": "DONE", "created_at": "2026-12-30T08:00:00Z"});
    let step_object = step.as_object_mut().unwrap();
    step_object.extend(rest.as_object().unwrap().clone());
    step
}

fn command(command: &str) -> Value {
    json!({"name": "run_command", "args": {"CommandLine": command,
        "WaitMsBeforeAsync": 5000, "toolSummary": "Synthetic step"}})
}

fn calls(index: u64, calls: &[Value]) -> Value {
    let rest = json!({"model": "synthetic-model", "input_tokens": 1, "output_tokens": 1,
        "cache_read_tokens": 0, "thinking": "Synthetic reasoning.", "tool_calls": calls});
    step(index, "PLANNER_RESPONSE", rest)
}

fn result(index: u64, text: &str) -> Value {
    step(index, "GENERIC", json!({"content": text}))
}

fn acquire_text(text: &str, source_id: &str, conversation: &str) -> AcquisitionBatch {
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("brain").join(conversation);
    let path = path.join(super::TRANSCRIPT);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, text).unwrap();
    let source = Source {
        client: ClientId::Antigravity,
        kind: SourceKind::Jsonl,
        source_id: source_id.into(),
        path,
    };
    let observed_at = ObservedAt::new("2026-12-30T09:00:00Z").unwrap();
    acquire_source(&source, AcquisitionOptions::new(observed_at)).unwrap()
}

fn text(steps: &[Value]) -> String {
    steps.iter().map(|step| format!("{step}\n")).collect()
}

fn acquire(steps: &[Value]) -> AcquisitionBatch {
    acquire_text(&text(steps), "antigravity.cli_transcripts", CONVERSATION)
}

fn tool(observation: &CanonicalObservationV2) -> &ToolObservation {
    match observation.body() {
        ObservationBody::Tool(tool) => tool,
        other => panic!("expected a tool observation, got {other:?}"),
    }
}

/// The step number an observation is known by, or the line of a step without one.
fn step_of(observation: &CanonicalObservationV2) -> u64 {
    let source = observation.source();
    assert!(source.native_id().is_none());
    match observation.identity_basis().coordinate().unwrap().1 {
        IdentityCoordinateValue::SourceSequence { ordinal, .. } => *ordinal,
        IdentityCoordinateValue::Offset { value, .. } => {
            value.strip_prefix("line:").unwrap().parse().unwrap()
        }
        other => panic!("known by a native ID: {other:?}"),
    }
}

/// The step number and tool name of every result.
fn result_tools(batch: &AcquisitionBatch) -> Vec<(u64, Option<&str>)> {
    batch
        .observations
        .iter()
        .filter(|observation| observation.stage() == ObservationStage::ToolResultReturned)
        .map(|observation| (step_of(observation), tool(observation).name()))
        .collect()
}

fn codes(batch: &AcquisitionBatch) -> Vec<&str> {
    batch.quarantined.iter().map(|unit| unit.code).collect()
}

#[test]
fn a_transcript_maps_its_turns_calls_and_results() {
    let steps = [
        step(
            0,
            "USER_INPUT",
            json!({"content": "<USER_REQUEST>\nList.\n</USER_REQUEST>"}),
        ),
        calls(
            1,
            &[
                command("ls"),
                json!({"name": "write_file",
            "args": {"Path": "/synthetic/work/a.txt", "Content": "x"}}),
            ],
        ),
        step(
            2,
            "GENERIC",
            json!({"content": "Command exited with code 2.", "exit_code": 2}),
        ),
        step(
            3,
            "GENERIC",
            json!({"content": "Encountered error: denied", "error": "denied",
            "status": "ERROR"}),
        ),
        step(
            4,
            "SYSTEM_MESSAGE",
            json!({"content": "Synthetic context."}),
        ),
        step(5, "CHECKPOINT", json!({"content": "Synthetic summary."})),
        step(
            6,
            "PLANNER_RESPONSE",
            json!({"content": "Done.", "model": "synthetic-model"}),
        ),
    ];
    for source_id in ["antigravity.cli_transcripts", "antigravity.app_transcripts"] {
        let batch = acquire_text(&text(&steps), source_id, CONVERSATION);
        assert_eq!(codes(&batch), [""; 0]);
        let observations = &batch.observations;
        assert_eq!(
            observations.iter().map(|o| o.stage()).collect::<Vec<_>>(),
            [
                ObservationStage::MessageObserved,
                ObservationStage::ToolRequested,
                ObservationStage::ToolRequested,
                ObservationStage::ToolResultReturned,
                ObservationStage::ToolResultReturned,
                ObservationStage::MessageObserved,
            ]
        );
        for observation in observations {
            assert_eq!(observation.source().adapter_id(), source_id);
            assert_eq!(observation.source().adapter_type(), "antigravity");
            assert_eq!(observation.session_id().unwrap().value(), CONVERSATION);
            // No call ID exists, and none is made up.
            assert!(observation.correlation().call_id().is_none());
            assert!(!format!("{observation:?}").contains("Synthetic reasoning"));
        }
        for (at, expected) in [(0, MessageRole::User), (5, MessageRole::Assistant)] {
            let ObservationBody::Message(message) = observations[at].body() else {
                panic!("not a message");
            };
            assert_eq!(message.role(), Some(expected));
        }
        let kind = |at: usize| tool(&observations[at]).operation().unwrap().kind();
        assert_eq!((kind(1), kind(2)), (ToolKind::Shell, ToolKind::FileWrite));
        assert_eq!(
            observations[1].facets()["command.text"].value(),
            &JsonValue::string("ls")
        );
        let outcome = |at: usize| {
            let result = tool(&observations[at]);
            (result.is_error(), result.exit_code())
        };
        // A command that ran and exited non-zero is no failed call.
        assert_eq!(outcome(3), (Some(false), Some(2)));
        assert_eq!(outcome(4), (Some(true), None));
        // The tool's name on a result is not something the source reports.
        assert_eq!(tool(&observations[3]).name(), Some("run_command"));
        let facts = observations[3].fact_metadata();
        assert_eq!(facts["tool.name"].provenance(), FactProvenance::Derived);
        assert_eq!(facts["tool.result"].provenance(), FactProvenance::Reported);
    }
}

#[test]
fn results_are_known_by_position_only_in_an_unbroken_run() {
    let two = [
        command("a"),
        json!({"name": "read_file", "args": {"Path": "/synthetic/a"}}),
    ];
    let (shell, read) = (Some("run_command"), Some("read_file"));
    // Parallel calls, in their order.
    let batch = acquire(&[calls(1, &two), result(2, "a"), result(3, "b")]);
    assert_eq!(result_tools(&batch), [(2, shell), (3, read)]);
    // The first result is missing: its number is, too, so the second has no name.
    let batch = acquire(&[calls(1, &two), result(3, "b")]);
    assert_eq!(result_tools(&batch), [(3, None)]);
    // More results than calls.
    let batch = acquire(&[
        calls(1, &two[..1]),
        result(2, "a"),
        result(3, "b"),
        result(4, "c"),
    ]);
    assert_eq!(result_tools(&batch), [(2, shell), (3, None), (4, None)]);
    // Another step in between.
    let other = step(2, "SYSTEM_MESSAGE", json!({"content": "x"}));
    let batch = acquire(&[calls(1, &two), other, result(3, "b")]);
    assert_eq!(result_tools(&batch), [(3, None)]);
    // A planner step out of order.
    let batch = acquire(&[
        calls(9, &two),
        result(2, "a"),
        calls(1, &two),
        result(3, "b"),
    ]);
    assert_eq!(result_tools(&batch), [(2, None), (3, None)]);
    // A line that cannot be read is listed, and costs only its own link and later ones.
    let broken = format!(
        "{}{{\"step_index\": 2, \"type\": \"GENE\n{}{}",
        text(&[calls(1, &two)]),
        text(&[result(3, "b")]),
        text(&[calls(4, &two), result(5, "c")]),
    );
    let batch = acquire_text(&broken, "antigravity.cli_transcripts", CONVERSATION);
    assert_eq!(result_tools(&batch), [(3, None), (5, shell)]);
    assert_eq!(batch.quarantined.len(), 1);
}

#[test]
fn a_result_without_an_outcome_claims_none() {
    for status in ["RUNNING", "CANCELED", "SYNTHETIC_LATER_STATUS"] {
        let steps = [
            calls(1, &[command("sleep 9")]),
            step(2, "GENERIC", json!({"content": "x", "status": status})),
        ];
        let batch = acquire(&steps);
        let result = tool(&batch.observations[1]);
        assert_eq!(
            (result.is_error(), result.exit_code()),
            (None, None),
            "{status}"
        );
    }
}

/// One step of an unknown type or with damaged fields is listed, keeps what of it
/// can be read, and does not hide its neighbours.
#[test]
fn damage_is_listed_and_contained_to_its_step() {
    let steps = [
        json!({"step_index": 1, "type": "SYNTHETIC_LATER_TYPE", "source": "MODEL",
            "tool_calls": [command("kept")]}),
        step(
            2,
            "PLANNER_RESPONSE",
            json!({"tool_calls": "not a list", "content": "kept"}),
        ),
        step(3, "GENERIC", json!({"content": {"not": "text"}})),
        step(
            4,
            "PLANNER_RESPONSE",
            json!({"tool_calls": [command("whole"), 7]}),
        ),
        step(5, "PLANNER_RESPONSE", json!({"content": "whole"})),
    ];
    let batch = acquire(&steps);
    let listed: Vec<_> = batch
        .quarantined
        .iter()
        .map(|unit| (unit.source_sequence, unit.code))
        .collect();
    assert_eq!(
        listed,
        [
            (0, "unknown_discriminator"),
            (1, "unusable_content"),
            (2, "unusable_content"),
            (3, "invalid_tool_request"),
        ]
    );
    let kept: Vec<_> = batch.observations.iter().map(step_of).collect();
    assert_eq!(kept, [1, 2, 3, 4, 5]);
}

/// What the reader does not know is not taken for a step that says nothing.
#[test]
fn what_is_not_read_of_a_step_is_listed() {
    let error = |error: &str| {
        let rest =
            json!({"content": "Encountered error: denied", "error": error, "status": "ERROR"});
        step(6, "GENERIC", rest)
    };
    let nameless = json!([{"name": "run_command", "arguments": {"CommandLine": "a"}}]);
    let held = json!({"content": "x", "tool_calls": [command("held")]});
    for (step, is_listed, observations) in [
        (
            step(1, "PLANNER_RESPONSE", json!({"tool_calls": nameless})),
            true,
            1,
        ),
        (
            step(
                2,
                "PLANNER_RESPONSE",
                json!({"text": "Under another name."}),
            ),
            true,
            0,
        ),
        (
            step(3, "PLANNER_RESPONSE", json!({"thinking": "Synthetic."})),
            false,
            0,
        ),
        (step(4, "USER_INPUT", held.clone()), true, 2),
        (step(4, "GENERIC", held.clone()), true, 2),
        (step(5, "SYSTEM_MESSAGE", held), true, 1),
        (error("denied"), false, 1),
        (error("something else"), true, 1),
    ] {
        // Beside one that is read, because a source of nothing else is refused.
        let batch = acquire(&[step.clone(), calls(9, &[command("ls")])]);
        let expected = if is_listed {
            &["unusable_content"][..]
        } else {
            &[]
        };
        assert_eq!(codes(&batch), expected, "{step}");
        assert_eq!(batch.observations.len(), observations + 1, "{step}");
    }
}

/// A subagent's transcript is its own conversation. Its task reaches it as a
/// message of the harness, which is not taken for the user's.
#[test]
fn a_subagent_transcript_has_no_user_turn() {
    const CHILD: &str = "00000000-0000-4000-8000-000000000002";
    let steps = [
        step(0, "SYSTEM_MESSAGE", json!({"content": "Synthetic task."})),
        calls(1, &[command("echo subagent")]),
        result(2, "subagent"),
    ];
    let batch = acquire_text(&text(&steps), "antigravity.cli_transcripts", CHILD);
    assert_eq!(result_tools(&batch), [(2, Some("run_command"))]);
    assert_eq!(batch.observations.len(), 2);
    for observation in &batch.observations {
        assert_eq!(observation.session_id().unwrap().value(), CHILD);
    }
}

#[test]
fn only_the_directory_of_a_conversation_names_a_session() {
    let id = |path: &str| conversation_id(Path::new(path));
    let logs = ".system_generated/logs/transcript_full.jsonl";
    assert_eq!(
        id(&format!("/h/brain/{CONVERSATION}/{logs}")).as_deref(),
        Some(CONVERSATION)
    );
    for path in [
        format!("/h/brain/synthetic-name/{logs}"),
        format!("/h/brain/0000000-00000-4000-8000-000000000001/{logs}"),
        format!("/h/brain/0000000g-0000-4000-8000-000000000001/{logs}"),
        format!("/h/other/{CONVERSATION}/{logs}"),
        format!("/h/brain/{CONVERSATION}/copy/{logs}"),
        format!("/h/brain/{CONVERSATION}/logs/transcript_full.jsonl"),
        format!("/h/brain/{CONVERSATION}/.system_generated/logs/transcript.jsonl"),
    ] {
        assert_eq!(id(&path), None, "{path}");
    }
    // Its steps are still read, under a marker for a session, and each is listed.
    let steps = [calls(1, &[command("ls")]), result(2, "x")];
    let batch = acquire_text(
        &text(&steps),
        "antigravity.cli_transcripts",
        "synthetic-name",
    );
    assert_eq!(codes(&batch), ["unusable_session_id"; 2]);
    assert_eq!(batch.observations.len(), 2);
    let sessions = batch.observations.iter().map(|o| o.session_id().unwrap());
    for session in sessions {
        assert!(crate::acquisition::is_unusable_session(session.value()));
        assert!(!session.value().contains("synthetic-name"));
    }
}

fn ids(batch: &AcquisitionBatch) -> Vec<&str> {
    let ids = batch.observations.iter().map(|o| o.observation_id());
    ids.collect()
}

/// A message, two calls of one step and a result, which are the same steps in every
/// conversation that repeats them.
fn same_steps() -> String {
    text(&[
        step(0, "USER_INPUT", json!({"content": "List."})),
        calls(1, &[command("ls"), command("ls")]),
        result(2, "a"),
        result(3, "b"),
    ])
}

fn assert_disjoint(batches: &[&AcquisitionBatch]) {
    let all: Vec<_> = batches.iter().flat_map(|batch| ids(batch)).collect();
    let distinct: std::collections::BTreeSet<_> = all.iter().collect();
    assert_eq!(distinct.len(), all.len(), "{all:#?}");
}

#[test]
fn the_same_steps_of_two_conversations_have_ids_of_their_own() {
    const OTHER: &str = "00000000-0000-4000-8000-000000000002";
    let read =
        |conversation| acquire_text(&same_steps(), "antigravity.cli_transcripts", conversation);
    let (one, other) = (read(CONVERSATION), read(OTHER));
    assert_eq!(one.observations.len(), 5);
    assert_disjoint(&[&one, &other]);
    assert_eq!(ids(&one), ids(&read(CONVERSATION)));
}

/// So do those of two transcripts that name no conversation, wherever they are.
#[test]
fn transcripts_without_a_conversation_share_no_ids() {
    let read = |name| acquire_text(&same_steps(), "antigravity.cli_transcripts", name);
    let batches = [
        read("synthetic-name"),
        read("other-name"),
        read("other-name"),
    ];
    assert_disjoint(&batches.iter().collect::<Vec<_>>());
    for batch in &batches {
        assert_eq!(codes(batch), ["unusable_session_id"; 4]);
    }
}

/// A step whose number is no number, or is that of an earlier step, is known by its
/// line, which is not taken for the step of that number.
#[test]
fn a_step_without_a_place_of_its_own_is_known_by_its_line() {
    let mut unnumbered = calls(0, &[command("d")]);
    unnumbered.as_object_mut().unwrap().remove("step_index");
    let mut misnumbered = calls(0, &[command("e")]);
    misnumbered["step_index"] = json!("6");
    let steps = [
        calls(1, &[command("a")]),
        calls(1, &[command("b")]),
        calls(2, &[command("c")]),
        unnumbered,
        misnumbered,
        calls(3, &[command("f")]),
        calls(4, &[command("g")]),
    ];
    let batch = acquire(&steps);
    assert_eq!(batch.observations.len(), steps.len());
    assert_disjoint(&[&batch]);
    assert_eq!(ids(&batch), ids(&acquire(&steps)));
    let listed: Vec<_> = batch
        .quarantined
        .iter()
        .map(|unit| (unit.source_sequence, unit.code))
        .collect();
    assert_eq!(
        listed,
        [(1, "unusable_record_id"), (4, "unusable_record_id")]
    );
}

/// An MCP call is the tool it reaches, with that tool's own arguments, as a call to
/// a server that loads eagerly is. What the wrapper holds beside them is kept.
#[test]
fn a_wrapped_mcp_call_is_the_tool_it_reaches() {
    let wrapped = |args: Value| json!({"name": "call_mcp_tool", "args": args});
    let steps = [
        calls(
            1,
            &[
                wrapped(json!({"ServerName": "notes", "ToolName": "run",
                    "Arguments": {"command": "ls"}, "toolSummary": "Synthetic step"})),
                wrapped(json!({"ServerName": "notes", "ToolName": "run"})),
                wrapped(json!({"ServerName": 7, "Arguments": {"command": "ls"}})),
            ],
        ),
        result(2, "synthetic"),
    ];
    let batch = acquire(&steps);
    assert_eq!(codes(&batch), [] as [&str; 0]);
    let requests: Vec<_> = batch
        .observations
        .iter()
        .filter(|observation| observation.stage() == ObservationStage::ToolRequested)
        .map(|observation| {
            let tool = tool(observation);
            let arguments = tool.arguments().unwrap().clone();
            (tool.name().unwrap().to_owned(), arguments)
        })
        .collect();
    let expected = [
        (
            "mcp_notes_run",
            json!({"command": "ls", "toolSummary": "Synthetic step"}),
        ),
        (
            "mcp_notes_run",
            json!({"ServerName": "notes", "ToolName": "run"}),
        ),
        ("call_mcp_tool", json!({"ServerName": 7, "command": "ls"})),
    ];
    assert_eq!(
        requests,
        expected.map(|(name, arguments)| {
            let arguments = JsonValue::try_from_source_value(&arguments).unwrap();
            (name.to_owned(), arguments)
        })
    );
    assert_eq!(result_tools(&batch), [(2, Some("mcp_notes_run"))]);
}

/// The shapes of a wrapped call; none loses a value.
#[test]
fn a_wrapped_call_keeps_all_of_its_input() {
    let named = json!({"ServerName": "s", "ToolName": "t"});
    let with = |more: Value| {
        let mut input = named.clone();
        let more = more.as_object().unwrap().clone();
        input.as_object_mut().unwrap().extend(more);
        input
    };
    let whole = |input: Value| (input.clone(), "mcp_s_t", input);
    for (input, name, expected) in [
        (
            with(json!({"Arguments": {"a": 1}})),
            "mcp_s_t",
            json!({"a": 1}),
        ),
        // Text that holds an object is read as one.
        (
            with(json!({"Arguments": "{\"a\": 1}"})),
            "mcp_s_t",
            json!({"a": 1}),
        ),
        // A key beside them is kept, under another name if the tool has it too.
        (
            with(json!({"Arguments": {"a": 1}, "a": 2, "b": 3})),
            "mcp_s_t",
            json!({"a": 1, "call_mcp_tool.a": 2, "b": 3}),
        ),
        whole(with(json!({"Arguments": ["a"]}))),
        whole(with(json!({"Arguments": "a"}))),
        whole(with(json!({"Arguments": null, "command": "ls"}))),
        whole(named.clone()),
        (json!("text"), "call_mcp_tool", json!("text")),
        (
            json!({"ServerName": " ", "ToolName": "t", "Arguments": {"a": 1}}),
            "call_mcp_tool",
            json!({"ServerName": " ", "ToolName": "t", "a": 1}),
        ),
    ] {
        let (tool, read) = super::tools::reached_tool("call_mcp_tool", input.clone());
        assert_eq!((tool.as_str(), read), (name, expected), "{input}");
        let other = super::tools::reached_tool("run_command", input.clone());
        assert_eq!(other, ("run_command".to_owned(), input));
    }
}

/// A model response without calls is listed where it holds a structure under a key
/// that is not known, which may be its calls. A new scalar, an empty structure or one
/// beside calls that were read lists nothing.
#[test]
fn a_response_with_an_unknown_structure_and_no_calls_is_listed() {
    let response = |more: Value| {
        let mut rest = json!({"content": "Done.", "thinking": "Synthetic reasoning."});
        let more = more.as_object().unwrap().clone();
        rest.as_object_mut().unwrap().extend(more);
        step(1, "PLANNER_RESPONSE", rest)
    };
    for (more, listed) in [
        (json!({"toolCalls": [command("ls")]}), true),
        (
            json!({"tool_calls": [], "calls": {"0": command("ls")}}),
            true,
        ),
        (json!({"toolCalls": [], "usage": {}}), false),
        (
            json!({"finish_reason": "stop", "latency_ms": 4, "cached": true}),
            false,
        ),
        (
            json!({"tool_calls": [command("ls")], "usage": {"a": 1}}),
            false,
        ),
    ] {
        let expected: &[&str] = if listed { &["unusable_content"] } else { &[] };
        assert_eq!(
            codes(&acquire(&[response(more.clone())])),
            expected,
            "{more}"
        );
    }
}

/// A call the reader cannot name keeps its arguments, which are evaluated without the
/// name as another source's are.
#[test]
fn a_call_without_a_usable_name_keeps_its_arguments() {
    let arguments = json!({"CommandLine": "ls"});
    for (call, code) in [
        (json!({"args": arguments}), None),
        (
            json!({"name": 7, "args": arguments}),
            Some("unusable_tool_name"),
        ),
    ] {
        let batch = acquire(&[calls(1, &[call.clone(), command("pwd")]), result(2, "a")]);
        assert_eq!(codes(&batch), Vec::from_iter(code), "{call}");
        let requests: Vec<_> = batch
            .observations
            .iter()
            .filter(|observation| observation.stage() == ObservationStage::ToolRequested)
            .map(tool)
            .collect();
        assert_eq!(requests.len(), 2, "{call}");
        let kept = JsonValue::try_from_source_value(&arguments).unwrap();
        assert_eq!(requests[0].arguments(), Some(&kept), "{call}");
        assert_eq!(requests[1].name(), Some("run_command"));
    }
}

/// A call with neither is listed, and costs neither the rest of its step nor the place
/// by which the results after it are known.
#[test]
fn a_call_with_nothing_in_it_is_listed_and_costs_nothing_else() {
    for (empty, code) in [
        (json!({}), "invalid_tool_request"),
        (json!(7), "invalid_tool_request"),
        (json!({"name": null, "args": null}), "unusable_content"),
    ] {
        let step = calls(1, &[command("ls"), empty.clone(), command("pwd")]);
        let steps = [
            step,
            result(2, "a"),
            result(3, "b"),
            result(4, "c"),
            calls(5, &[command("id")]),
        ];
        let batch = acquire(&steps);
        assert_eq!(codes(&batch), [code], "{empty}");
        let named = |stage| {
            let of_stage = batch
                .observations
                .iter()
                .filter(move |o| o.stage() == stage);
            of_stage.filter(|o| tool(o).name().is_some()).count()
        };
        assert_eq!(named(ObservationStage::ToolRequested), 3, "{empty}");
        assert_eq!(
            result_tools(&batch),
            [
                (2, Some("run_command")),
                (3, None),
                (4, Some("run_command"))
            ],
            "{empty}"
        );
    }
}
