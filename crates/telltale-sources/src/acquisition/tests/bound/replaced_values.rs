use super::*;

/// Exactly-at-bound tool values keep their observation ids and semantic
/// content byte for byte in every adapter with tool calls. The pin is a
/// digest, so the corpus outcome stays reviewable without listing it.
#[test]
fn in_bound_tool_calls_keep_identity_and_semantic_content() {
    use sha2::{Digest, Sha256};
    use telltale_schema::observation::{CanonicalObservationV2, canonical_identity_json};
    let nested = |count| (0..count).fold(Value::Null, |value, _| json!([value]));
    let members = |count| {
        Value::Object(
            (0..count)
                .map(|index| (format!("k{index}"), json!(index)))
                .collect(),
        )
    };
    let mut cases = [
        json!({"note":"s".repeat(4096), "path":"/synthetic/project/file.txt"}),
        json!({"tree":nested(4)}),
        json!({"items":vec![json!(1); 64]}),
        members(32),
        json!({"k".repeat(64): "v"}),
        json!(["\u{1}".repeat(2730)]),
    ]
    .map(|arguments| (arguments, json!({"structured":"ok"})))
    .to_vec();
    cases.push((json!({"command":"x".repeat(64)}), json!("x".repeat(4096))));
    let mut lines: Vec<Vec<u8>> = Vec::new();
    let mut tools = 0;
    let absorb = |observation: &CanonicalObservationV2| {
        let mut line = observation.observation_id().as_bytes().to_vec();
        line.extend(format!("|{:?}|{:?}|", observation.kind(), observation.stage()).bytes());
        if let ObservationBody::Tool(tool) = observation.body() {
            line.extend(tool.name().unwrap_or("").bytes());
            for value in [tool.arguments(), tool.result()].into_iter().flatten() {
                line.extend(canonical_identity_json(value).unwrap());
                line.push(b'|');
            }
        }
        for (name, facet) in observation.facets() {
            line.extend(name.bytes());
            line.extend(canonical_identity_json(facet.value()).unwrap());
        }
        for (path, metadata) in observation.fact_metadata() {
            line.extend(
                format!(
                    "{path}:{:?}:{:?}",
                    metadata.provenance(),
                    metadata.sensitivity()
                )
                .bytes(),
            );
        }
        line.extend(observation.semantic_comparison().to_string().bytes());
        line
    };
    // The accounting a batch carries for its units: an in-bound call wrongly
    // treated as replaced would drop out of these counts.
    let accounting = |batch: &AcquisitionBatch| {
        let counts = |counts: &NativeCounts| {
            format!(
                "{}|{:?}|{:?}|{:?}|{:?}|{:?}",
                counts.native_units,
                counts.record_counts,
                counts.contributions.tool_calls,
                counts.contributions.path_classes,
                counts.contributions.network_hosts,
                counts
                    .tool_usage
                    .iter()
                    .map(|(name, usage)| (
                        name,
                        usage.count,
                        usage.first_order,
                        &usage.first_timestamp
                    ))
                    .collect::<Vec<_>>()
            )
        };
        let mut text = format!(
            "{:?}|{:?}|{}",
            batch.accounting.coverage,
            batch.accounting.tool_table,
            counts(&batch.accounting.unscoped)
        );
        for session in &batch.accounting.sessions {
            text.push('|');
            text.push_str(&counts(&session.counts));
        }
        text
    };
    let mut absorb_batch = |batch: &AcquisitionBatch, lines: &mut Vec<Vec<u8>>| {
        lines.push(format!("{:?}|{}", batch.bounded, accounting(batch)).into_bytes());
        for observation in &batch.observations {
            tools += usize::from(matches!(observation.body(), ObservationBody::Tool(_)));
            lines.push(absorb(observation));
        }
    };
    for (case, (arguments, result)) in cases.iter().enumerate() {
        for (client, source_id, kind, input) in
            tool_call_corpus("mcp__synthetic__probe", arguments, result)
        {
            let directory = tempfile::tempdir().unwrap();
            let source = Source {
                client,
                source_id: source_id.into(),
                kind,
                path: directory.path().join("synthetic-input.log"),
            };
            std::fs::write(&source.path, input).unwrap();
            // Pin what each adapter does, a refusal included.
            match acquire_source(&source, options()) {
                Ok(batch) => {
                    // In bounds nothing is replaced, so no unit is reported as
                    // bounded.
                    assert!(
                        batch.bounded.is_empty(),
                        "{client:?} {case}: {:?}",
                        batch.bounded
                    );
                    lines.push(format!("{client:?}:{:?}", batch.quarantined).into_bytes());
                    absorb_batch(&batch, &mut lines);
                }
                Err(error) => lines.push(format!("{client:?}:{error}").into_bytes()),
            }
        }
    }
    // A Claude command over the structured string bound keeps the
    // authored-text budget.
    let input = format!(
        "{}\n",
        json!({"type":"assistant","sessionId":"synthetic","message":{"role":"assistant","content":[{"type":"tool_use","id":"toolu_authored","name":"Bash","input":{"command":"x".repeat(65_000),"description":"synthetic"}}]}})
    );
    let batch = acquire_input(
        ClientId::Claude,
        "claude.projects",
        SourceKind::Jsonl,
        &input,
    );
    assert!(batch.quarantined.is_empty());
    assert!(batch.bounded.is_empty(), "{:?}", batch.bounded);
    absorb_batch(&batch, &mut lines);
    assert!(tools >= 45, "corpus produced {tools} tool observations");
    let mut digest = Sha256::new();
    for line in &lines {
        digest.update(Sha256::digest(line));
    }
    let digest: String = digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(
        digest, "e8bf0e1e98f82d6c9e0718ec1a34640641cfb75e748e947365e436dc1746bc4b",
        "in-bound projection changed"
    );
}

/// The router admits a call whose over-bound value was replaced. Nothing is
/// derived from a value the observation does not carry: like a quarantined
/// unit, the call takes no part in contribution accounting, so a long
/// path-like token in the replaced value can no longer quarantine it. A
/// neighbouring call with whole values is still counted.
#[test]
fn replaced_tool_values_admit_the_unit_and_contribute_nothing() {
    let call = |id: &str, value: String| {
        format!(
            "{}\n",
            json!({"type":"assistant","sessionId":"synthetic","message":{"role":"assistant","content":[{"type":"tool_use","id":id,"name":"mcp__synthetic__run","input":{"query":[value],"file_path":"/synthetic/project/notes.txt"}}]}})
        )
    };
    let neighbour = call(
        "toolu_neighbour",
        "ok https://neighbour.example.test/".into(),
    );
    for value in ["z ".repeat(2_500), "synthetic/".repeat(500)] {
        let batch = acquire_input(
            ClientId::Claude,
            "claude.projects",
            SourceKind::Jsonl,
            &format!("{}{neighbour}", call("toolu_synthetic", value)),
        );
        assert!(batch.quarantined.is_empty());
        assert_eq!(batch.accounting.coverage, AccountingCoverage::PartialSource);
        let [unit] = batch.bounded.as_slice() else {
            panic!("expected one bounded unit: {:?}", batch.bounded)
        };
        assert_eq!(
            (unit.source_sequence, unit.target, unit.dimension),
            (0, BoundedTarget::Arguments, BoundDimension::StringBytes)
        );
        let (observation, tool) = batch
            .observations
            .iter()
            .find_map(|observation| match observation.body() {
                ObservationBody::Tool(tool) if !tool.bounded_values().is_empty() => {
                    Some((observation, tool))
                }
                _ => None,
            })
            .expect("the call is projected");
        assert_eq!(tool.name(), Some("mcp__synthetic__run"));
        assert!(observation.facets().contains_key("resource.path"));
        // Only the neighbour contributes: one call, its host, no path of the
        // replaced value.
        let counts = &batch.accounting.sessions[0].counts;
        assert_eq!(
            counts.contributions.tool_calls.values().sum::<u64>(),
            1,
            "{:?}",
            counts.contributions
        );
        assert_eq!(counts.contributions.network_hosts.len(), 1);
        assert_eq!(
            counts
                .tool_usage
                .values()
                .map(|usage| usage.count)
                .sum::<u64>(),
            1
        );
        assert_eq!(counts.native_units, 2);
    }
}

#[test]
fn a_name_accounting_cannot_hold_leaves_a_call_with_or_without_replaced_values() {
    let name = "exec\u{1}tool";
    let outcome = |client: ClientId, source_id: &str, input: String| {
        let directory = tempfile::tempdir().unwrap();
        let source = Source {
            client,
            source_id: source_id.into(),
            kind: SourceKind::Jsonl,
            path: directory.path().join("synthetic-label.jsonl"),
        };
        std::fs::write(&source.path, input).unwrap();
        match acquire_source(&source, options()) {
            Ok(batch) => format!(
                "ok requests={} quarantined={:?} bounded={}",
                batch
                    .observations
                    .iter()
                    .filter(|unit| unit.stage()
                        == telltale_schema::observation::ObservationStage::ToolRequested)
                    .count(),
                batch
                    .quarantined
                    .iter()
                    .map(|unit| unit.code)
                    .collect::<Vec<_>>(),
                batch.bounded.len()
            ),
            Err(error) => format!("error {}", error.code()),
        }
    };
    for value in ["small".to_owned(), "z".repeat(5_000)] {
        let claude = format!(
            "{}\n",
            json!({"type":"assistant","sessionId":"synthetic","message":{"role":"assistant","content":[{"type":"tool_use","id":"toolu_synthetic","name":name,"input":{"note":[value]}}]}})
        );
        let qwen = format!(
            "{}\n",
            json!({"type":"tool_call","sessionId":"synthetic","tool_name":name,"arguments":{"note":[value]}})
        );
        // Per-record and whole-source adapters alike evaluate the call, and
        // report a replaced value.
        for (client, source_id, input) in [
            (ClientId::Claude, "claude.projects", claude),
            (ClientId::Qwen, "qwen.projects", qwen),
        ] {
            assert_eq!(
                outcome(client, source_id, input),
                format!(
                    "ok requests=1 quarantined=[] bounded={}",
                    usize::from(value.len() > 4_096)
                ),
                "{client:?} {}",
                value.len()
            );
        }
    }
}

/// A call whose operand was replaced for its size is counted as replaced,
/// not as a call whose table row lost its operand.
#[test]
fn a_replaced_operand_is_not_tool_table_drift() {
    let call = |input: Value| {
        format!(
            "{}\n",
            json!({"type":"assistant","sessionId":"synthetic","message":{"role":"assistant","content":[{"type":"tool_use","id":"toolu_synthetic","name":"Bash","input":input}]}})
        )
    };
    let drift = |input: Value| {
        let batch = acquire_input(
            ClientId::Claude,
            "claude.projects",
            SourceKind::Jsonl,
            &call(input),
        );
        (
            batch.bounded.len(),
            batch.accounting.tool_table.tool_operand_drift,
        )
    };
    // Without its command the row has drifted; a replaced command has not.
    assert_eq!(drift(json!({"description": "synthetic"})), (0, 1));
    assert_eq!(drift(json!({"command": "z ".repeat(40_000)})), (1, 0));
}

/// The command facet is decided per argument key: a replaced `command` does
/// not hide an in-bound `cmd`, and `command` stays preferred when admitted.
#[test]
fn codex_command_facet_is_decided_per_argument_key() {
    let command_text = |arguments: Value| {
        let input = format!(
            "{}\n",
            json!({"type":"tool_call","session_id":"synthetic","name":"exec_command","arguments":arguments})
        );
        let batch = acquire_input(ClientId::Codex, "codex.sessions", SourceKind::Jsonl, &input);
        let observation = &batch.observations[0];
        (
            batch.bounded.len(),
            observation
                .facets()
                .get("command.text")
                .map(|facet| format!("{:?}", facet.value())),
        )
    };
    let over = "z ".repeat(40_000);
    assert_eq!(
        command_text(json!({"command": over, "cmd": "synthetic fallback"})),
        (
            1,
            Some(format!("{:?}", JsonValue::string("synthetic fallback")))
        )
    );
    assert_eq!(
        command_text(json!({"command": "printf synthetic", "cmd": over})),
        (
            1,
            Some(format!("{:?}", JsonValue::string("printf synthetic")))
        )
    );
    assert_eq!(
        command_text(json!({"command": "printf synthetic", "cmd": "synthetic fallback"})),
        (
            0,
            Some(format!("{:?}", JsonValue::string("printf synthetic")))
        )
    );
    assert_eq!(command_text(json!({"command": over})), (1, None));
}
