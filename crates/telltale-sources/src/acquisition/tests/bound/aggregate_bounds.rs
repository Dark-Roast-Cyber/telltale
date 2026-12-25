use super::*;

#[test]
fn values_over_the_observation_aggregate_are_replaced_and_reported() {
    // One value with the tool name and its record's other fields.
    assert_fitted_band(
        65_480..=65_536,
        "Bash",
        ("", Some(0), BoundedTarget::Arguments),
        |size| {
            let batch = acquire_input(
                ClientId::Claude,
                "claude.projects",
                SourceKind::Jsonl,
                &claude_bash_call(size),
            );
            // A replaced call contributes no activity.
            let counts = &batch.accounting.sessions[0].counts;
            if !batch.bounded.is_empty() {
                assert!(counts.contributions.tool_calls.is_empty());
                assert!(counts.tool_usage.is_empty());
            }
            batch
        },
    );
    assert_fitted_band(
        65_480..=65_536,
        "mcp__synthetic__probe",
        ("", Some(1), BoundedTarget::Result),
        |size| {
            let input = format!(
                "{}\n{}\n",
                json!({"type":"tool_call","session_id":"synthetic","name":"mcp__synthetic__probe","arguments":{}}),
                json!({"type":"tool_result","session_id":"synthetic","name":"mcp__synthetic__probe","output":"x".repeat(size)}),
            );
            acquire_input(ClientId::Codex, "codex.sessions", SourceKind::Jsonl, &input)
        },
    );
    // Arguments and result together: the larger is replaced first.
    assert_fitted_band(
        (31_000..=34_000).step_by(50),
        "exec",
        ("", Some(0), BoundedTarget::Result),
        |size| {
            let input = format!(
                "{}\n",
                json!({"type":"tool_result","session_id":"synthetic","name":"exec","arguments":"x".repeat(32_000),"output":"y".repeat(size + 1_000)})
            );
            acquire_input(ClientId::Codex, "codex.sessions", SourceKind::Jsonl, &input)
        },
    );
}

/// A hook journal keeps strict values: where a session source replaces a
/// value over the observation aggregate, the journal quarantines the call,
/// and nothing is reported as replaced.
#[cfg(feature = "hook-journal")]
#[test]
fn a_hook_journal_keeps_quarantining_values_over_the_aggregate() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("journal.jsonl");
    let mut quarantined = 0;
    for size in 65_480..=65_536 {
        let input = claude_bash_call(size);
        std::fs::write(&path, &input).unwrap();
        let journal = Source {
            client: ClientId::Claude,
            source_id: ClientId::Claude.hook_journal_source_id().to_owned(),
            kind: SourceKind::Jsonl,
            path: path.clone(),
        };
        let batch = acquire_source(&journal, options()).unwrap();
        assert!(batch.bounded.is_empty(), "{size}");
        let session = acquire_input(
            ClientId::Claude,
            "claude.projects",
            SourceKind::Jsonl,
            &input,
        );
        assert_eq!(batch.quarantined.len(), session.bounded.len(), "{size}");
        quarantined += batch.quarantined.len();
    }
    assert!(quarantined > 0);
}

/// A string within its bound whose normalized form is over it is replaced,
/// in sources that read a record at a time and in those that read a source
/// as one unit.
#[test]
fn values_over_their_bound_once_normalized_are_replaced_and_reported() {
    // Each character normalizes to two, of twice its length.
    let expanding = "\u{958}".repeat(1_300);
    let decomposed = "\u{915}\u{93c}";
    for (arguments, result, sequence, target) in [
        (
            json!({"q": [expanding]}),
            json!({"structured":"ok"}),
            0,
            BoundedTarget::Arguments,
        ),
        (json!({}), json!({"q": expanding}), 1, BoundedTarget::Result),
    ] {
        for (client, source_id, kind, input) in
            tool_call_corpus("mcp__synthetic__probe", &arguments, &result)
        {
            let batch = acquire_input(client, source_id, kind, &input);
            assert!(batch.quarantined.is_empty(), "{client:?}");
            let units = batch
                .bounded
                .iter()
                .map(|unit| (unit.source_sequence, unit.target, unit.dimension))
                .collect::<Vec<_>>();
            assert_eq!(
                units,
                [(sequence, target, BoundDimension::StringBytes)],
                "{client:?}"
            );
            let debug = format!("{:?}{:?}", batch.bounded, batch.observations);
            assert!(
                !debug.contains(decomposed) && !debug.contains("\u{958}"),
                "{client:?}"
            );
            assert!(batch.observations.iter().any(|observation| matches!(
                observation.body(),
                ObservationBody::Tool(tool) if tool.name() == Some("mcp__synthetic__probe")
            )));
        }
    }
}
