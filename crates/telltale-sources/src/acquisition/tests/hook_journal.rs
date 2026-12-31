use super::*;

/// The rule covers every client, including one with no registered source.
#[test]
fn every_clients_hook_journal_is_outside_the_registry() {
    let registered = &crate::clients::selected_registry(ClientId::ALL);
    for client in ClientId::ALL {
        let id = client.hook_journal_source_id();
        assert!(id.ends_with(".hooks"));
        assert!(
            registered
                .iter()
                .flat_map(|client| client.sources)
                .all(|source| source.id != id)
        );
    }
}

#[test]
#[cfg(feature = "hook-journal")]
fn hook_journal_pairs_acquire_and_carry_their_own_identity() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("window.jsonl");
    std::fs::write(&path, JOURNAL_WINDOW).unwrap();
    let session = super::super::acquire_source(
        &journal_source(ClientId::Claude, "claude.projects", &path),
        options(),
    )
    .unwrap();
    assert!(!session.observations.is_empty());
    for &client in ClientId::ALL {
        let source_id = client.hook_journal_source_id();
        let source = journal_source(client, source_id, &path);
        let acquired = super::super::acquire_source(&source, options()).unwrap();
        assert_eq!(acquired.observations.len(), session.observations.len());
        for observation in &acquired.observations {
            assert_eq!(observation.source().adapter_id(), source_id);
            assert_eq!(
                observation.source().adapter_type(),
                ClientId::HOOK_JOURNAL_ADAPTER_TYPE
            );
        }
        // Only identity differs from the session reading of the same window.
        for (hook, reference) in acquired.observations.iter().zip(&session.observations) {
            // A tool call is declared by its own client's table, not Claude's.
            match reference.body() {
                ObservationBody::Tool(tool) if tool.operation().is_some() => {
                    let mut undeclared = telltale_schema::observation::ToolObservation::new();
                    if let Some(name) = tool.name() {
                        undeclared = undeclared.with_name(name).unwrap();
                    }
                    if let Some(arguments) = tool.arguments() {
                        undeclared = undeclared.with_arguments(arguments.clone());
                    }
                    // A name's argument text holds whichever table reads it.
                    let table = crate::tool_operation::table(client).unwrap_or(&[]);
                    let declared = crate::tool_operation::argument_text(
                        table,
                        tool.name(),
                        crate::tool_operation::ValueBounds::Strict,
                    );
                    assert_eq!(declared.keys(), tool.argument_text().keys());
                    undeclared = undeclared.with_argument_text(declared);
                    let expected = crate::tool_operation::declare(table, undeclared);
                    assert_eq!(hook.body(), &ObservationBody::Tool(expected));
                }
                body => assert_eq!(hook.body(), body),
            }
            assert_eq!(hook.kind(), reference.kind());
            assert_eq!(hook.stage(), reference.stage());
            assert_eq!(hook.occurred_at(), reference.occurred_at());
            assert_eq!(hook.sequence(), reference.sequence());
            assert_eq!(hook.session_id(), reference.session_id());
            assert_eq!(hook.correlation(), reference.correlation());
            assert_eq!(hook.facets(), reference.facets());
            assert_eq!(hook.fact_metadata(), reference.fact_metadata());
            assert_eq!(hook.retained_byte_len(), reference.retained_byte_len());
        }
        // The same window under another identity is another source: no
        // observation is shared.
        for other in &session.observations {
            assert!(
                acquired
                    .observations
                    .iter()
                    .all(|o| o.observation_id() != other.observation_id())
            );
        }
    }
}

/// A hook journal converts strictly: a call over a value bound is
/// quarantined, never admitted with the value replaced, while the session
/// reading of the same window admits it.
#[test]
#[cfg(feature = "hook-journal")]
fn hook_journal_quarantines_a_call_over_a_value_bound() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("window.jsonl");
    let write = |query: serde_json::Value| {
        let call = serde_json::json!({"type":"assistant","sessionId":"synthetic-window","uuid":"a1","timestamp":"2026-11-04T00:00:00.002Z","message":{"role":"assistant","content":[{"type":"tool_use","id":"call_1","name":"mcp__synthetic__run","input":{"query":query,"file_path":"/synthetic/project/notes.txt"}}]}});
        std::fs::write(&path, format!("{call}\n")).unwrap();
    };
    let long = "z ".repeat(2_500);
    let tool_calls = |batch: &super::super::AcquisitionBatch| {
        batch
            .observations
            .iter()
            .filter(|observation| matches!(observation.body(), ObservationBody::Tool(_)))
            .count()
    };
    // A session read keeps a long text of an undeclared tool, a journal does not.
    for (query, bounded) in [(serde_json::json!(long), 0), (serde_json::json!([long]), 1)] {
        write(query);
        let session = super::super::acquire_source(
            &journal_source(ClientId::Claude, "claude.projects", &path),
            options(),
        )
        .unwrap();
        assert_eq!(
            (session.bounded.len(), session.quarantined.len()),
            (bounded, 0)
        );
        assert_eq!(tool_calls(&session), 1);
        for &client in ClientId::ALL {
            let source = journal_source(client, client.hook_journal_source_id(), &path);
            let journal = super::super::acquire_source(&source, options()).unwrap();
            assert_eq!(
                (journal.bounded.len(), journal.quarantined.len()),
                (0, 1),
                "{client:?}"
            );
            assert_eq!(tool_calls(&journal), 0, "{client:?}");
        }
    }
}

/// Two session IDs of a journal that are reported alike are known only after its
/// records were counted, so they are counted again. That too refuses a call with a
/// fact that cannot be counted, and a journal with too many of them.
#[test]
#[cfg(feature = "hook-journal")]
fn a_hook_journal_counted_again_still_needs_every_fact() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("window.jsonl");
    let call = |session: &str, name: &str, url: &str| {
        serde_json::json!({"type":"assistant","sessionId":session,"uuid":name,
            "timestamp":"2026-11-04T00:00:00.002Z","message":{"role":"assistant","content":[
                {"type":"tool_use","id":name,"name":name,"input":{"url":url}}]}})
        .to_string()
    };
    let url = "https://h.example.invalid/a";
    // The same letter as one character and as two.
    let alike = [
        call("caf\u{e9}", "one", url),
        call("cafe\u{301}", "two", url),
    ];
    let source = |client: ClientId, id: &str| journal_source(client, id, &path);
    let journal = source(ClientId::Claude, ClientId::Claude.hook_journal_source_id());
    let codes = |batch: &super::super::AcquisitionBatch| {
        let codes = batch.quarantined.iter().map(|unit| unit.code);
        codes.collect::<Vec<_>>()
    };

    let uncountable = call("s", "three", "https://h\u{1}.example.invalid/a");
    std::fs::write(&path, [&alike[..], &[uncountable]].concat().join("\n")).unwrap();
    let batch = super::super::acquire_source(&journal, options()).unwrap();
    assert_eq!(
        codes(&batch),
        ["ambiguous_session_identity", "invalid_native_contribution"]
    );
    // A session file only leaves the fact out.
    let session = source(ClientId::Claude, "claude.projects");
    let batch = super::super::acquire_source(&session, options()).unwrap();
    assert_eq!(codes(&batch), ["ambiguous_session_identity"]);
    assert!(batch.skipped_contributions > 0);

    let many = (0..=crate::acquisition::MAX_CONTRIBUTION_KEYS)
        .map(|index| call("s", &format!("tool-{index}"), url));
    let many = alike.iter().cloned().chain(many).collect::<Vec<_>>();
    std::fs::write(&path, many.join("\n")).unwrap();
    let error = acquisition_error(super::super::acquire_source(&journal, options()));
    assert_eq!(error, AcquisitionError::ContributionCapacity);
    assert!(super::super::acquire_source(&session, options()).is_ok());
}

#[test]
fn hook_journal_pairs_refuse_other_clients_kinds_and_bounded_reads() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("window.jsonl");
    std::fs::write(&path, JOURNAL_WINDOW).unwrap();
    let compiled = cfg!(feature = "hook-journal");
    for &client in ClientId::ALL {
        let source_id = client.hook_journal_source_id();
        for &other in ClientId::ALL.iter().filter(|other| **other != client) {
            let cross = journal_source(other, source_id, &path);
            assert_eq!(
                acquisition_error(super::super::acquire_source(&cross, options())),
                AcquisitionError::UnsupportedSourceIdentity
            );
        }
        let mut source = journal_source(client, source_id, &path);
        let bounded = super::super::acquire_source_bounded(
            directory.path(),
            &source,
            options(),
            super::super::DirectReadLimits::default(),
        );
        assert_eq!(
            acquisition_error(bounded),
            AcquisitionError::UnsupportedSourceIdentity
        );
        if !compiled {
            // An uncompiled capability: refused before any source I/O.
            assert_eq!(
                acquisition_error(super::super::acquire_source(&source, options())),
                AcquisitionError::CapabilityNotCompiled
            );
            continue;
        }
        for kind in [
            SourceKind::Json,
            SourceKind::ArchivedJsonl,
            SourceKind::HeadlessJsonl,
            SourceKind::Sqlite,
            SourceKind::CopilotProcessLog,
        ] {
            source.kind = kind;
            assert_eq!(
                acquisition_error(super::super::acquire_source(&source, options())),
                AcquisitionError::SourceKindMismatch
            );
        }
    }
}

/// A journal is read in one way only: none of its calls holds text that a scan
/// without room for it would read the journal again without.
#[test]
#[cfg(feature = "hook-journal")]
fn no_hook_journal_is_read_with_long_text_of_unlisted_tools() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("window.jsonl");
    let row = |id: &str, command: &str| {
        serde_json::json!({"type": "assistant", "uuid": id, "sessionId": "s",
            "timestamp": "2026-11-20T10:00:01Z", "message": {"role": "assistant", "content": [
                {"type": "tool_use", "id": id, "name": "mcp__synthetic__shell",
                    "input": {"command": command}}]}})
    };
    let rows = [row("a1", &"true; ".repeat(1_000)), row("a2", "true")];
    std::fs::write(&path, rows.map(|row| format!("{row}\n")).concat()).unwrap();
    let held = |client, source_id| {
        let source = journal_source(client, source_id, &path);
        let acquired = super::super::acquire_source(&source, options()).unwrap();
        assert!(!acquired.observations.is_empty());
        let held = acquired.observations.iter();
        held.filter(|call| super::super::holds_unlisted_text(call))
            .count()
    };
    assert_eq!(held(ClientId::Claude, "claude.projects"), 1);
    for &client in ClientId::ALL {
        assert_eq!(held(client, client.hook_journal_source_id()), 0);
    }
}

/// A hook reads the end of its journal, so the place of a line changes. The line stays
/// the same one, two lines never do, and one that repeats another costs no other line.
#[test]
#[cfg(feature = "hook-journal")]
fn a_hook_journal_line_keeps_its_identity_wherever_it_is_read() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("window.jsonl");
    let line = |uuid: &str, second: u32, text: &str| {
        serde_json::json!({"type": "user", "sessionId": "synthetic-window", "uuid": uuid,
            "timestamp": format!("2026-11-04T00:00:{second:02}.000Z"),
            "message": {"role": "user", "content": text}})
    };
    let read = |lines: &[serde_json::Value]| {
        let text = lines.iter().map(|line| format!("{line}\n"));
        std::fs::write(&path, text.collect::<String>()).unwrap();
        let client = ClientId::Codex;
        let source = journal_source(client, client.hook_journal_source_id(), &path);
        let batch = super::super::acquire_source(&source, options()).unwrap();
        assert!(batch.quarantined.is_empty(), "{:?}", batch.quarantined);
        let ids = batch.observations.iter();
        ids.map(|observation| observation.observation_id().to_owned())
            .collect::<Vec<_>>()
    };
    // The prompt numbers start again once the session's state is lost.
    let lines = [
        line("tth-prompt-0", 1, "one"),
        line("tth-prompt-1", 2, "two"),
        line("tth-prompt-0", 3, "three"),
        line("tth-prompt-1", 4, "four"),
    ];
    let whole = read(&lines);
    assert_eq!(
        whole
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        4
    );
    assert_eq!(read(&lines[1..]), whole[1..]);
    assert_eq!(read(&lines[3..]), whole[3..]);
    assert_eq!(read(&[lines[0].clone(), lines[3].clone()])[1], whole[3]);

    let twice = [lines[0].clone(), lines[1].clone(), lines[1].clone()];
    let twice = read(&twice);
    assert_eq!(twice[..2], whole[..2]);
    assert_eq!(
        twice
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        3
    );
}
