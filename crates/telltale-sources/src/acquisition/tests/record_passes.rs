//! A per-record source is read, mapped, counted, projected and accounted in
//! passes over one read of the file, with one record at a time in memory.

use super::super::containment::{MISSING_RECORDS, UNUSABLE_RECORD_ID, damage};
use super::super::records::acquire_native_records;
use super::super::{
    CanonicalError, RecordProjection, Room, SourceRoom, acquire_source, map_canonical_error,
};
use super::*;
use crate::source_read::PRODUCTION_RECORD_BYTES;
use crate::sources::codex::canonical::{CodexCanonicalOptions, project_codex_native_records};
use crate::sources::codex::native::{UNNUMBERED, extract_codex_native_records};
use serde_json::{Value, json};
use telltale_schema::observation::{CanonicalObservationV2, JsonValue};

fn jsonl_source(client: ClientId, source_id: &str, path: PathBuf) -> Source {
    Source {
        client,
        kind: SourceKind::Jsonl,
        source_id: source_id.to_owned(),
        path,
    }
}

/// An adapter's source, and input that fails counting and, where one record can
/// fail the source later, projection and accounting, with the code of each
/// failure.
type PassFailures = (ClientId, &'static str, Vec<(String, &'static str)>);

fn pass_failures() -> Vec<PassFailures> {
    #[cfg(feature = "hook-journal")]
    let calls = |call: fn(String) -> Value| {
        (0..=crate::acquisition::MAX_CONTRIBUTION_KEYS)
            .map(|index| call(format!("tool-{index}")).to_string())
            .collect::<Vec<_>>()
            .join("\n")
    };
    #[cfg(feature = "hook-journal")]
    let capacity = "native_contribution_capacity";
    vec![
        (
            ClientId::Claude,
            "claude.projects",
            vec![
                (
                    json!({"type":"user","sessionId":"a","message":{"sessionId":"b","role":"user","content":"x"}}).to_string(),
                    "conflicting_session_ownership",
                ),
            ],
        ),
        (
            ClientId::Codex,
            "codex.sessions",
            vec![
                (
                    json!({"type":"response_item","session_id":"a","payload":{"type":"message","session_id":"b",
                        "role":"user","content":"x"}}).to_string(),
                    "conflicting_session_ownership",
                ),
            ],
        ),
        (
            ClientId::OpenClaw,
            "openclaw.agents",
            vec![
                (
                    json!({"type":"user","session_id":"a","message":{"session_id":"b"},"content":"x"}).to_string(),
                    "conflicting_session_ownership",
                ),
            ],
        ),
        (
            ClientId::Pi,
            "pi.sessions",
            vec![
                (
                    [json!({"type":"session","id":"a"}).to_string(), json!({"type":"session","id":"b"}).to_string()]
                        .join("\n"),
                    "conflicting_session_ownership",
                ),
            ],
        ),
        // Only a hook journal fails on calls that accounting has no room for.
        #[cfg(feature = "hook-journal")]
        (
            ClientId::Claude,
            ClientId::Claude.hook_journal_source_id(),
            vec![
                (
                    json!({"type":"user","sessionId":"a","message":{"sessionId":"b","role":"user","content":"x"}}).to_string(),
                    "conflicting_session_ownership",
                ),
                (
                    json!({"type":"user","sessionId":"s","message":{"role":"other","content":"x"}}).to_string(),
                    "unsupported_role",
                ),
                (
                    calls(|name| json!({"type":"assistant","sessionId":"s","message":{"role":"assistant","content":[
                        {"type":"tool_use","id":name,"name":name,"input":{}}]}})),
                    capacity,
                ),
            ],
        ),
    ]
}

/// The failure of the earliest pass is reported wherever it is in the file:
/// a later line still decides over an earlier one. Only a hook journal fails for
/// one line that cannot be read; elsewhere it stands beside what is wrong with
/// the others.
#[test]
fn the_earliest_pass_that_fails_is_reported_wherever_its_failure_is() {
    let directory = tempdir().unwrap();
    let mut long_line = "{\"p\":\"".to_owned();
    long_line.push_str(&"x".repeat(PRODUCTION_RECORD_BYTES));
    for (client, source_id, failures) in pass_failures() {
        let source = jsonl_source(client, source_id, directory.path().join("synthetic.jsonl"));
        // Reading, then the mapping to native records, come first.
        let mut passes = Vec::new();
        if failures.len() > 1 {
            passes.push((long_line.clone(), "source_limit_exceeded"));
            passes.push(("[]".to_owned(), "malformed_source"));
        }
        passes.extend(failures);
        for (index, (_, code)) in passes.iter().enumerate() {
            // The failures of this pass and every later one, latest first.
            let text = passes[index..]
                .iter()
                .rev()
                .map(|(lines, _)| format!("{lines}\n"))
                .collect::<String>();
            std::fs::write(&source.path, text).unwrap();
            assert_eq!(
                acquisition_error(acquire_source(&source, options())).code(),
                *code,
                "{client:?} pass {index}"
            );
        }
    }
}

fn codex_message(id: &str, turn: Option<&str>, texts: &[&str]) -> Value {
    let mut message = json!({"type":"response_item","payload":{"type":"message","role":"assistant","id":id,
        "content":texts.iter().map(|text| json!({"type":"output_text","text":text})).collect::<Vec<_>>()}});
    if let Some(turn) = turn {
        message["payload"]["internal_chat_message_metadata_passthrough"] = json!({"turn_id":turn});
    }
    message
}

fn codex_event(text: &str) -> Value {
    json!({"type":"event_msg","payload":{"type":"agent_message","message":text}})
}

fn codex_completed(id: &str, text: &str) -> Value {
    json!({"type":"event_msg","payload":{"type":"item_completed","thread_id":"s","turn_id":"t",
        "item":{"type":"AgentMessage","id":id,"content":[{"type":"Text","text":text}]}}})
}

fn codex_call(id: &str) -> Value {
    json!({"type":"response_item","payload":{"type":"function_call","name":"exec","call_id":id,
        "arguments":"{}"}})
}

fn codex_long_call(id: &str, name: &str, namespace: Option<&str>, bytes: usize) -> Value {
    let arguments = json!({"command": "x".repeat(bytes), "note": "n".repeat(900)}).to_string();
    json!({"type":"response_item","payload":{"type":"function_call","name":name,
        "namespace":namespace,"call_id":id,"arguments":arguments}})
}

/// With every retained limit that decides, a run of single records keeps, leaves
/// out and fails exactly what one projection of the whole rollout does, with
/// records that wait for its end on both sides of the failure and calls whose
/// values go first.
#[test]
fn a_run_of_records_equals_one_projection_of_the_source_at_any_limit() {
    let directory = tempdir().unwrap();
    let source = jsonl_source(
        ClientId::Codex,
        "codex.sessions",
        directory.path().join("synthetic.jsonl"),
    );
    let lines = [
        json!({"type":"session_meta","payload":{"id":"s"}}),
        codex_event("one"),
        codex_event("two"),
        codex_message("grouped", None, &["one", "two"]),
        codex_call("first"),
        codex_message("mirrored", Some("t"), &["three"]),
        codex_event("three"),
        codex_message("unmirrored", Some("t"), &["four"]),
        codex_event("four"),
        json!({"type":"response_item","payload":{"type":"unknown_item"}}),
        codex_call("second"),
        codex_long_call("listed", "shell", None, 3_000),
        codex_long_call("unlisted", "run", Some("mcp__synthetic"), 6_000),
        codex_event("alone"),
        codex_completed("mirrored", "three"),
        codex_message("last", Some("t"), &["five"]),
    ];
    // Fails projection by itself, unlike the retained budget.
    let fatal = json!({"type":"response_item","payload":{"type":"message","role":"other",
        "content":[{"type":"input_text","text":"x"}]}});
    let mut outcomes = std::collections::BTreeSet::new();
    // Every limit at which one more observation fits, and its neighbors.
    let mut limits = std::collections::BTreeSet::new();
    for position in std::iter::once(None).chain((1..=lines.len()).map(Some)) {
        let mut lines = lines.to_vec();
        if let Some(position) = position {
            lines.insert(position, fatal.clone());
        }
        let text = lines.iter().map(|line| format!("{line}\n"));
        std::fs::write(&source.path, text.collect::<String>()).unwrap();
        let records = extract_codex_native_records(&source).unwrap();
        let canonical = CodexCanonicalOptions::new(options().observed_at);
        let project = |limit: usize| {
            let mut canonical = canonical.clone();
            canonical.room = SourceRoom {
                limit,
                room: Room::first(true),
                settled: false,
            };
            project_codex_native_records(&records, &canonical).map_err(map_canonical_error)
        };
        if position.is_none() {
            let whole = project(usize::MAX).unwrap();
            assert_eq!(whole.quarantined.len(), 1);
            let mut total = 0;
            limits.extend([0, 1]);
            for observation in &whole.observations {
                total += observation.retained_byte_len();
                limits.extend([total - 1, total, total + 1]);
            }
        }
        for &limit in &limits {
            let mut canonical = canonical.clone();
            // An ID tells what an observation holds.
            let ids = |observations: &[CanonicalObservationV2]| {
                observations
                    .iter()
                    .map(|observation| observation.observation_id().to_owned())
                    .collect::<Vec<_>>()
            };
            let expected = project(limit)
                .map(|whole| {
                    let left_out = whole.quarantined.iter();
                    let left_out = left_out.map(|unit| (unit.source_sequence, unit.code));
                    let shorter = whole.bounded.iter().map(|unit| unit.source_sequence);
                    (
                        ids(&whole.observations),
                        left_out.collect::<Vec<_>>(),
                        shorter.collect::<Vec<_>>(),
                    )
                })
                .map_err(AcquisitionError::code);
            let room = Room::first(true);
            let mut observations = Vec::new();
            let actual = acquire_native_records(
                records.clone(),
                limit,
                usize::MAX,
                room,
                &mut observations,
                |records, room| {
                    canonical.room = room;
                    project_codex_native_records(records, &canonical)
                },
            )
            .map(|acquired| {
                let left_out = acquired.quarantined.iter();
                let left_out = left_out.map(|unit| (unit.source_sequence, unit.code));
                let shorter = acquired.bounded.iter().map(|unit| unit.source_sequence);
                (
                    ids(&observations),
                    left_out.collect::<Vec<_>>(),
                    shorter.collect::<Vec<_>>(),
                )
            })
            .map_err(AcquisitionError::code);
            assert_eq!(actual, expected, "fatal at {position:?}, limit {limit}");
            outcomes.insert(expected.map_or_else(
                |code| code,
                |(_, left_out, shorter)| match (left_out.len(), shorter.len()) {
                    (1, 0) => "whole",
                    (1, _) => "shorter values",
                    _ => "records left out",
                },
            ));
        }
    }
    assert_eq!(
        outcomes.into_iter().collect::<Vec<_>>(),
        ["records left out", "shorter values", "whole"]
    );
}

fn message_texts(batch: &super::super::AcquisitionBatch) -> Vec<(u64, String)> {
    batch
        .observations
        .iter()
        .map(|observation| {
            let ObservationBody::Message(message) = observation.body() else {
                return (
                    observation.source().source_sequence().unwrap(),
                    "call".into(),
                );
            };
            let parts = message
                .content_parts()
                .iter()
                .map(|part| match part.value() {
                    JsonValue::String(text) => text.clone(),
                    other => panic!("expected a text part, got {other:?}"),
                });
            (
                observation.source().source_sequence().unwrap(),
                parts.collect::<Vec<_>>().join("+"),
            )
        })
        .collect()
}

/// Only the end of a rollout tells which raw messages a completed one
/// repeats. The rest keep their place, and a raw message with a mirror far
/// behind it gives its neighboring events back.
#[test]
fn codex_mirrors_are_found_across_the_whole_rollout_in_source_order() {
    let directory = tempdir().unwrap();
    let source = jsonl_source(
        ClientId::Codex,
        "codex.sessions",
        directory.path().join("synthetic.jsonl"),
    );
    let mut lines = vec![
        json!({"type":"session_meta","payload":{"id":"s"}}),
        codex_event("answer"),
        codex_message("mirrored", Some("t"), &["answer"]),
        codex_message("raw", Some("t"), &["kept"]),
    ];
    lines.extend((0..300).map(|index| codex_call(&format!("call-{index}"))));
    lines.push(codex_event("tail"));
    lines.push(codex_completed("mirrored", "answer"));
    let write = |lines: &[Value]| {
        let text = lines.iter().map(|line| format!("{line}\n"));
        std::fs::write(&source.path, text.collect::<String>()).unwrap();
        acquire_source(&source, options())
    };
    let texts = message_texts(&write(&lines).unwrap());
    assert_eq!(texts.len(), 304);
    assert_eq!(texts[0], (1, "answer".into()));
    assert_eq!(texts[1], (3, "kept".into()));
    assert!(texts[2..302].iter().all(|(_, text)| text == "call"));
    assert_eq!(texts[302], (304, "tail".into()));
    assert_eq!(texts[303], (305, "answer".into()));
    assert!(texts.is_sorted_by_key(|(sequence, _)| *sequence));

    // Without the completed message the raw one stands for its event, and one
    // that disagrees on the last line stands for neither.
    lines.pop();
    let texts = message_texts(&write(&lines).unwrap());
    assert_eq!(texts[0], (2, "answer".into()));
    lines.push(codex_completed("mirrored", "another answer"));
    let batch = write(&lines).unwrap();
    let texts = message_texts(&batch);
    assert_eq!(texts[0], (2, "answer".into()));
    assert_eq!(texts.last().unwrap(), &(305, "another answer".into()));
    assert_eq!(
        damage(&batch),
        [(2, UNUSABLE_RECORD_ID), (305, UNUSABLE_RECORD_ID)]
    );
}

/// State a rollout carries from line to line, each decided or broken by a
/// line far from the one it is about.
#[test]
fn codex_ordinals_and_import_turns_hold_across_the_whole_rollout() {
    let directory = tempdir().unwrap();
    let source = jsonl_source(
        ClientId::Codex,
        "codex.sessions",
        directory.path().join("synthetic.jsonl"),
    );
    let write = |lines: &[Value]| {
        let text = lines.iter().map(|line| format!("{line}\n"));
        std::fs::write(&source.path, text.collect::<String>()).unwrap();
        acquire_source(&source, options())
    };
    let numbered = |meta: Value, count: u64| {
        std::iter::once(meta)
            .chain((1..count).map(|index| codex_call(&format!("call-{index}"))))
            .zip(0u64..)
            .map(|(mut line, ordinal)| {
                line["ordinal"] = json!(ordinal);
                line
            })
            .collect::<Vec<_>>()
    };
    let meta = |inherited: Value| {
        json!({"type":"session_meta","payload":{"id":"s","history_mode":"paginated",
            "subagent_history_start_ordinal":inherited}})
    };
    let lines = numbered(meta(Value::Null), 200);
    assert_eq!(write(&lines).unwrap().observations.len(), 199);
    // The last line alone repeats an ordinal, or has none: it keeps its place,
    // and is known by a number that is no ordinal.
    for last in [json!(198), Value::Null] {
        let mut lines = lines.clone();
        lines[199]["ordinal"] = last;
        let batch = write(&lines).unwrap();
        let known = UNNUMBERED + 199;
        assert_eq!(damage(&batch), [(known, UNUSABLE_RECORD_ID)]);
        assert_eq!(batch.observations[198].sequence(), Some(199));
    }
    // Only the last line has one.
    let mut lines = lines;
    for line in &mut lines[..199] {
        line.as_object_mut().unwrap().remove("ordinal");
    }
    let batch = write(&lines).unwrap();
    assert_eq!(damage(&batch), [(199, UNUSABLE_RECORD_ID)]);
    assert_eq!(batch.observations.len(), 199);
    // An inherited prefix up to its last ordinal, and one the file ends inside.
    let batch = write(&numbered(meta(json!(150)), 200)).unwrap();
    assert_eq!(
        (batch.quarantined.len(), batch.observations.len()),
        (149, 50)
    );
    let batch = write(&numbered(meta(json!(200)), 200)).unwrap();
    assert_eq!(
        (batch.quarantined.len(), batch.observations.len()),
        (199, 0)
    );
    let batch = write(&numbered(meta(json!(201)), 200)).unwrap();
    assert!(batch.observations.is_empty());
    let last = batch.quarantined.last().unwrap();
    assert_eq!((last.source_sequence, last.code), (200, MISSING_RECORDS));

    // An import turn covers every record until the session's next turn.
    let turn =
        |id: &str| json!({"type":"event_msg","payload":{"type":"task_started","turn_id":id}});
    let mut lines = vec![
        json!({"type":"session_meta","payload":{"id":"s"}}),
        codex_call("before"),
        turn("external-import-turn-1"),
    ];
    lines.extend((0..100).map(|index| codex_call(&format!("imported-{index}"))));
    lines.push(turn("turn-2"));
    lines.push(codex_call("after"));
    write(&lines).unwrap();
    let imported = extract_codex_native_records(&source)
        .unwrap()
        .iter()
        .map(|record| record.external_import)
        .collect::<Vec<_>>();
    assert_eq!(imported.len(), 105);
    assert_eq!(imported.iter().filter(|imported| **imported).count(), 101);
    assert!(imported[2..103].iter().all(|imported| *imported));
}

/// The session header names the session of every entry, before it too, and a
/// second header on the last line still fails the file.
#[test]
fn a_pi_header_decides_for_the_entries_before_it() {
    let directory = tempdir().unwrap();
    let source = jsonl_source(
        ClientId::Pi,
        "pi.sessions",
        directory.path().join("synthetic.jsonl"),
    );
    let header = |id: &str| json!({"type":"session","id":id}).to_string();
    let entry =
        |text: &str| json!({"type":"message","message":{"role":"user","content":text}}).to_string();
    let invalid = json!({"type":"message","message":{"role":"assistant","model":5,"content":"x"}});
    let mut lines = vec![entry("a"), header(""), entry("b"), header("s"), entry("c")];
    std::fs::write(&source.path, lines.join("\n")).unwrap();
    let batch = acquire_source(&source, options()).unwrap();
    assert_eq!(
        batch
            .observations
            .iter()
            .map(|observation| (
                observation.source().source_sequence().unwrap(),
                observation.session_id().unwrap().value(),
            ))
            .collect::<Vec<_>>(),
        [(0, "s"), (2, "s"), (4, "s")]
    );
    assert_eq!(batch.accounting.sessions[0].counts.native_units, 5);
    // The conflict is the file's own, before any one entry's failure.
    lines.insert(1, invalid.to_string());
    lines.push(header("other"));
    std::fs::write(&source.path, lines.join("\n")).unwrap();
    assert_eq!(
        acquisition_error(acquire_source(&source, options())).code(),
        "conflicting_session_ownership"
    );
}

/// Acquires `lines`, failing the projection numbered `fails_at`, and returns
/// the outcome with the number of records of each projection.
fn projections(
    client: ClientId,
    source_id: &str,
    lines: &[String],
    fails_at: Option<usize>,
) -> (Result<(), AcquisitionError>, Vec<usize>) {
    use super::super::SourceAccess::ByName;
    use super::super::records::{NativeRecord, RecordReader, SourceReading, acquire_jsonl_records};
    use crate::sources::{claude, codex, envelope, openclaw, pi, qwen};
    fn run<T: RecordReader>(
        source: &Source,
        reader: T,
        fails_at: Option<usize>,
    ) -> (Result<(), AcquisitionError>, Vec<usize>)
    where
        T::Record: NativeRecord,
    {
        let mut runs = Vec::new();
        let reading = SourceReading {
            access: ByName,
            new_accounting: super::super::AccountingBuilder::default,
            room: Room::first(true),
            strict: reader.is_strict(),
        };
        let mut taken = Vec::new();
        let result = acquire_jsonl_records(source, reading, reader, &mut taken, |records, _| {
            runs.push(records.len());
            if fails_at == Some(runs.len()) {
                return Err(CanonicalError::Mapping {
                    code: "synthetic_failure",
                    detail: "synthetic",
                });
            }
            Ok(RecordProjection {
                observations: Vec::new(),
                quarantined: Vec::new(),
                bounded: Vec::new(),
                contained: None,
            })
        });
        (result.map(|_| ()), runs)
    }
    let directory = tempdir().unwrap();
    let source = jsonl_source(client, source_id, directory.path().join("synthetic.jsonl"));
    std::fs::write(&source.path, lines.join("\n")).unwrap();
    match client {
        ClientId::Claude => run(
            &source,
            claude::native::ClaudeReader::new(&source, ByName, source_id != "claude.projects"),
            fails_at,
        ),
        ClientId::Codex => run(&source, codex::native::CodexReader::new(&source), fails_at),
        ClientId::Pi => run(&source, pi::native::PiReader::new(), fails_at),
        ClientId::Qwen => run(
            &source,
            envelope::native::EnvelopeReader::new(&qwen::native::ADAPTER),
            fails_at,
        ),
        _ => run(
            &source,
            envelope::native::EnvelopeReader::new(&openclaw::native::ADAPTER),
            fails_at,
        ),
    }
}

/// A source that fails to read, map or count is never projected, so it costs
/// no observation however many records precede the failure, and a failed
/// projection ends the source without being repeated.
#[test]
fn nothing_is_projected_before_the_whole_source_is_counted() {
    for (client, source_id, mut failures) in pass_failures() {
        let counting = failures.remove(0);
        let valid = match client {
            ClientId::Pi => r#"{"type":"message","message":{"role":"user","content":"x"}}"#,
            ClientId::Codex => {
                r#"{"type":"response_item","session_id":"s","payload":{"type":"message","role":"user","content":"x"}}"#
            }
            _ => r#"{"type":"user","sessionId":"s","message":{"role":"user","content":"x"}}"#,
        };
        let mut lines = vec![valid.to_owned(); 20];
        assert_eq!(
            projections(client, source_id, &lines, None),
            (Ok(()), vec![1; 20]),
            "{client:?}"
        );
        let (result, runs) = projections(client, source_id, &lines, Some(3));
        assert_eq!(result.unwrap_err().code(), "synthetic_failure");
        assert_eq!(runs, [1; 3], "{client:?}");
        // Only a hook journal fails to be read for one bad line. A second Pi
        // header leaves open whose every entry is; elsewhere the record that
        // states two sessions is not projected, and the others are.
        let journal = source_id != "claude.projects" && client == ClientId::Claude;
        if !journal && client != ClientId::Pi {
            lines.push(counting.0);
            let (_, runs) = projections(client, source_id, &lines, None);
            assert_eq!(runs, [1; 20], "{client:?}");
            continue;
        }
        let unread = ["{malformed", "[]"].iter().filter(|_| journal);
        for last in unread.copied().chain([&*counting.0]) {
            lines.push(last.to_owned());
            let (result, runs) = projections(client, source_id, &lines, None);
            assert!(result.is_err());
            assert_eq!(runs, [0; 0], "{client:?} {last}");
            lines.pop();
        }
    }
}

/// Records are projected one at a time, but whether a source can be read at all
/// is decided for all of them: one readable record, wherever it is, keeps the
/// source, and without any the first failure is the source's.
#[test]
fn a_source_fails_only_when_none_of_its_records_can_be_read() {
    let directory = tempdir().unwrap();
    let source = jsonl_source(
        ClientId::Claude,
        "claude.projects",
        directory.path().join("window.jsonl"),
    );
    let unreadable = r#"{"type":"assistant","sessionId":"s","message":{"role":"assistant","content":[{"type":"tool_use","id":"c"}]}}"#;
    let readable = r#"{"type":"user","sessionId":"s","message":{"role":"user","content":"x"}}"#;
    for at in 0..=3 {
        let mut lines = vec![unreadable; 3];
        lines.insert(at, readable);
        std::fs::write(&source.path, lines.join("\n")).unwrap();
        let batch = acquire_source(&source, options()).unwrap();
        assert_eq!(batch.observations.len(), 1, "{at}");
        assert_eq!(batch.quarantined.len(), 3, "{at}");
        assert!(
            batch
                .quarantined
                .iter()
                .all(super::super::QuarantinedUnit::is_damage)
        );
    }
    std::fs::write(&source.path, [unreadable; 3].join("\n")).unwrap();
    let error = acquisition_error(acquire_source(&source, options()));
    assert_eq!(error.code(), "invalid_tool_request");
}

/// Only a legacy event and the raw response it repeats decide together, so
/// raw responses without events between them are never held together.
#[test]
fn codex_messages_are_held_together_only_around_legacy_events() {
    let raw = |index: usize| codex_message(&format!("m{index}"), None, &["text"]).to_string();
    let event = || codex_event("text").to_string();
    let runs = |mode: &str, messages: Vec<String>| {
        let meta = json!({"type":"session_meta","payload":{"id":"s","history_mode":mode}});
        let lines = [vec![meta.to_string()], messages].concat();
        let (result, runs) = projections(ClientId::Codex, "codex.sessions", &lines, None);
        result.unwrap();
        runs
    };
    for mode in ["paginated", "legacy"] {
        assert_eq!(runs(mode, (0..50).map(raw).collect()), [1; 51], "{mode}");
    }
    assert_eq!(
        runs(
            "legacy",
            vec![event(), event(), raw(0), raw(1), event(), raw(2), raw(3)]
        ),
        [1, 3, 3, 1]
    );
}

/// The second pass sees a Claude record without the copy of its tool result
/// that is not mapped, and must not take it for another record.
#[test]
fn a_claude_record_is_the_same_without_its_unmapped_tool_result() {
    let directory = tempdir().unwrap();
    let source = jsonl_source(
        ClientId::Claude,
        "claude.projects",
        directory.path().join("synthetic.jsonl"),
    );
    let mut lines = vec![
        // A tag is told by its exact keys, so this is not one.
        json!({"type":"tag","tag":"t","sessionId":"s"}),
        json!({"type":"user","sessionId":"s","message":{"role":"user","content":[
            {"type":"tool_result","tool_use_id":"c","content":"mapped"}]}}),
        json!({"type":"assistant","sessionId":"s","message":{"role":"assistant","content":[
            {"type":"tool_use","id":"c","name":"Bash",
             "input":{"command":"curl https://asked.example.test/"}}]}}),
    ];
    let outcome = |lines: &[Value]| {
        let text = lines.iter().map(|line| format!("{line}\n"));
        std::fs::write(&source.path, text.collect::<String>()).unwrap();
        let batch = acquire_source(&source, options()).unwrap();
        (batch.observations.len(), batch.quarantined.len())
    };
    assert_eq!(outcome(&lines), (3, 0));
    for line in &mut lines {
        line["toolUseResult"] = json!({"stdout":"https://copy.example.test/"});
    }
    assert_eq!(outcome(&lines), (3, 1));
    let batch = acquire_source(&source, options()).unwrap();
    let hosts = &batch.accounting.sessions[0]
        .counts
        .contributions
        .network_hosts;
    assert_eq!(
        hosts.keys().map(|host| &**host).collect::<Vec<_>>(),
        ["asked.example.test"],
        "a call contributes what it asks for, not what a tool returned"
    );
}

/// Which sessions share a reported ID is known only once every record is
/// mapped, so the records are then counted again. Only the session stored as
/// reported is kept, whichever the source names first.
#[test]
fn records_of_a_look_alike_session_are_counted_and_left_out_in_any_order() {
    const OTHER: &str = "\u{212a}";
    type Line = fn(&str, &str) -> Value;
    let claude: Line = |session, text| {
        json!({"type":"user","sessionId":session,"uuid":text,
        "message":{"role":"user","content":text}})
    };
    let envelope: Line =
        |session, text| json!({"type":"user","session_id":session,"id":text,"content":text});
    for (client, source_id, line) in [
        (ClientId::Claude, "claude.projects", claude),
        (ClientId::OpenClaw, "openclaw.agents", envelope),
        (ClientId::Qwen, "qwen.projects", envelope),
    ] {
        for order in [["K", OTHER, "K"], [OTHER, "K", OTHER]] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("s.jsonl");
            let lines = order
                .iter()
                .enumerate()
                .map(|(at, session)| line(session, &format!("text {at}")).to_string())
                .collect::<Vec<_>>();
            std::fs::write(&path, lines.join("\n")).unwrap();
            let source = jsonl_source(client, source_id, path);
            let batch = acquire_source(&source, options()).unwrap();
            let at = |wanted: &str| {
                (0..3u64)
                    .filter(|at| order[*at as usize] == wanted)
                    .collect::<Vec<_>>()
            };
            let left_out = batch
                .quarantined
                .iter()
                .map(|unit| {
                    assert_eq!(unit.code, "ambiguous_session_identity");
                    assert_eq!(unit.session_id.as_deref(), Some(OTHER));
                    unit.source_sequence
                })
                .collect::<Vec<_>>();
            assert_eq!(left_out, at(OTHER), "{client:?}");
            let evaluated = batch
                .observations
                .iter()
                .map(|observation| observation.source().source_sequence().unwrap())
                .collect::<Vec<_>>();
            assert_eq!(evaluated, at("K"), "{client:?}");
            let accounting = &batch.accounting;
            assert_eq!(accounting.sessions.len(), 1);
            assert_eq!(
                (
                    accounting.sessions[0].counts.native_units,
                    accounting.unscoped.native_units
                ),
                (at("K").len() as u64, left_out.len() as u64)
            );
        }
    }
}

mod runs;
mod sink;
