use super::*;

#[test]
fn codex_generic_tool_accounting_distinguishes_requests_from_results() {
    let directory = tempdir().unwrap();
    let source = Source {
        client: ClientId::Codex,
        source_id: "codex.sessions".into(),
        kind: SourceKind::Jsonl,
        path: directory.path().join("synthetic.jsonl"),
    };
    for (label, value, expected, tool_name, request_host) in [
        (
            "arguments only",
            serde_json::json!({"type":"tool","session_id":"s","arguments":{"url":"https://request.example.test/"}}),
            RecordCounts {
                tool_call: 1,
                ..Default::default()
            },
            "unknown",
            true,
        ),
        (
            "named request",
            serde_json::json!({"type":"tool","session_id":"s","name":"shell","arguments":{"command":"true"}}),
            RecordCounts {
                tool_call: 1,
                ..Default::default()
            },
            "shell",
            false,
        ),
        (
            "reported error",
            serde_json::json!({"type":"tool","session_id":"s","name":"shell","state":{"status":"error","error":"https://error.example.test/"}}),
            RecordCounts {
                tool_result: 1,
                ..Default::default()
            },
            "shell",
            false,
        ),
        (
            "completed output",
            serde_json::json!({"type":"tool","session_id":"s","name":"shell","state":{"status":"completed","output":"https://output.example.test/"}}),
            RecordCounts {
                tool_result: 1,
                ..Default::default()
            },
            "shell",
            false,
        ),
    ] {
        std::fs::write(&source.path, value.to_string()).unwrap();
        let batch = acquire_source(&source, options()).unwrap();
        let counts = &batch.accounting.sessions[0].counts;
        assert_eq!(counts.record_counts, expected, "{label}");
        assert_eq!(counts.native_units, 1, "{label}");
        let is_call = expected.tool_call == 1;
        assert_eq!(
            counts.contributions.tool_calls.get(tool_name),
            is_call.then_some(&1),
            "{label}"
        );
        assert_eq!(
            counts.tool_usage.get("shell").map(|usage| usage.count),
            (is_call && tool_name == "shell").then_some(1),
            "{label}"
        );
        assert_eq!(
            counts
                .contributions
                .network_hosts
                .get("request.example.test"),
            request_host.then_some(&1),
            "{label}"
        );
        if !is_call {
            assert!(counts.contributions.network_hosts.is_empty(), "{label}");
            assert!(counts.contributions.tool_calls.is_empty(), "{label}");
            assert!(counts.tool_usage.is_empty(), "{label}");
        }
    }
}

/// One native record holding two calls counts once as a tool call, each call
/// counts under its own name, and the record's path and host count once.
#[test]
fn a_record_with_two_calls_counts_each_call_by_name() {
    use serde_json::json;
    use telltale_schema::activity_facts::PathClass;
    let blocks = json!([
        {"type":"tool_use","id":"call-1","name":"ls","input":{"path":"/tmp/synthetic"}},
        {"type":"tool_use","id":"call-2","name":"read","input":{"url":"https://synthetic.example/notes"}}
    ]);
    for (client, source_id, record) in [
        (
            ClientId::Claude,
            "claude.projects",
            json!({"type":"assistant","session_id":"s","content":blocks}),
        ),
        // Codex rollouts write one call per item, but the reader also takes
        // content blocks, and projects each block as a call.
        (
            ClientId::Codex,
            "codex.sessions",
            json!({"type":"assistant","session_id":"s","content":blocks}),
        ),
        (
            ClientId::OpenClaw,
            "openclaw.agents",
            json!({"type":"assistant","session_id":"s","content":blocks}),
        ),
        (
            ClientId::OpenClaw,
            "openclaw.agents",
            json!({"type":"assistant","session_id":"s","tool_calls":[
                {"id":"call-1","name":"ls","arguments":{"path":"/tmp/synthetic"}},
                {"id":"call-2","name":"read","arguments":{"url":"https://synthetic.example/notes"}}]}),
        ),
        (
            ClientId::Qwen,
            "qwen.projects",
            json!({"type":"assistant","sessionId":"s","content":blocks}),
        ),
    ] {
        let label = format!("{client:?} {record}");
        let directory = tempdir().unwrap();
        let source = Source {
            client,
            source_id: source_id.into(),
            kind: SourceKind::Jsonl,
            path: directory.path().join("synthetic.jsonl"),
        };
        std::fs::write(&source.path, record.to_string()).unwrap();
        let batch = acquire_source(&source, options()).unwrap();
        assert!(batch.quarantined.is_empty(), "{label}");
        let counts = &batch.accounting.sessions[0].counts;
        assert_eq!(counts.record_counts.tool_call, 1, "{label}");
        assert_eq!(counts.tool_calls, 2, "{label}");
        let usage = counts
            .tool_usage
            .iter()
            .map(|(name, usage)| (name.as_str(), usage.count))
            .collect::<Vec<_>>();
        assert_eq!(usage, [("ls", 1), ("read", 1)], "{label}");
        let contributed = counts
            .contributions
            .tool_calls
            .iter()
            .map(|(name, count)| (name.as_str(), *count))
            .collect::<Vec<_>>();
        assert_eq!(contributed, [("ls", 1), ("read", 1)], "{label}");
        let paths = counts
            .contributions
            .path_classes
            .iter()
            .map(|(class, count)| (*class, *count))
            .collect::<Vec<_>>();
        assert_eq!(paths, [(PathClass::Temp, 1)], "{label}");
        let hosts = counts
            .contributions
            .network_hosts
            .iter()
            .map(|(host, count)| (host.as_str(), *count))
            .collect::<Vec<_>>();
        assert_eq!(hosts, [("synthetic.example", 1)], "{label}");
    }
}

/// A name accounting cannot hold is left out of the counts and counted as
/// skipped, by usage and by contributions; the record and its other call stay.
#[test]
fn a_call_name_accounting_cannot_hold_leaves_the_record() {
    let directory = tempdir().unwrap();
    let source = Source {
        client: ClientId::Claude,
        source_id: "claude.projects".into(),
        kind: SourceKind::Jsonl,
        path: directory.path().join("synthetic.jsonl"),
    };
    let record = serde_json::json!({"type":"assistant","session_id":"s","content":[
        {"type":"tool_use","id":"call-1","name":"ls","input":{}},
        {"type":"tool_use","id":"call-2","name":"read\u{7}","input":{}}]});
    std::fs::write(&source.path, record.to_string()).unwrap();
    let batch = acquire_source(&source, options()).unwrap();
    assert!(batch.quarantined.is_empty());
    assert_eq!(
        batch
            .observations
            .iter()
            .filter(|observation| observation.stage()
                == telltale_schema::observation::ObservationStage::ToolRequested)
            .count(),
        2
    );
    assert_eq!(batch.skipped_contributions, 2);
    assert_eq!(batch.accounting.coverage, AccountingCoverage::PartialSource);
    let counts = &batch.accounting.sessions[0].counts;
    assert_eq!(counts.tool_usage.keys().collect::<Vec<_>>(), ["ls"]);
    assert_eq!(counts.contributions.tool_calls.len(), 1);
}

/// A synthetic JSONL source of `client` whose records hold the given calls
/// (each `(name, timestamp)` list is one record), with the record's
/// source-reported time. Pi sessions open with a header record.
fn calls_source(client: ClientId, records: &[(&[&str], &str)]) -> (tempfile::TempDir, Source, u64) {
    use serde_json::json;
    let (source_id, session_key) = match client {
        ClientId::Claude => ("claude.projects", "sessionId"),
        ClientId::Codex => ("codex.sessions", "session_id"),
        ClientId::OpenClaw => ("openclaw.agents", "session_id"),
        ClientId::Qwen => ("qwen.projects", "sessionId"),
        ClientId::Pi => ("pi.sessions", ""),
        _ => unreachable!("synthetic client"),
    };
    let mut lines = Vec::new();
    if client == ClientId::Pi {
        lines.push(json!({"type":"session","version":3,"id":"s",
            "timestamp":"2026-12-02T00:00:00.000Z","cwd":"/synthetic"}));
    }
    let first = lines.len() as u64;
    for (index, (names, timestamp)) in records.iter().enumerate() {
        let line = if client == ClientId::Pi {
            let blocks = names
                .iter()
                .map(|name| {
                    json!({"type":"toolCall","id":format!("call-{index}-{name}"),
                    "name":name,"arguments":{}})
                })
                .collect::<Vec<_>>();
            json!({"type":"message","id":format!("e{index}"),"parentId":null,
                "timestamp":timestamp,"message":{"role":"assistant","content":blocks}})
        } else {
            let blocks = names
                .iter()
                .map(|name| {
                    json!({"type":"tool_use","id":format!("call-{index}-{name}"),
                    "name":name,"input":{}})
                })
                .collect::<Vec<_>>();
            let mut line = json!({"type":"assistant","timestamp":timestamp,"content":blocks});
            line[session_key] = json!("s");
            line
        };
        lines.push(line);
    }
    let directory = tempdir().unwrap();
    let source = Source {
        client,
        source_id: source_id.into(),
        kind: SourceKind::Jsonl,
        path: directory.path().join("synthetic.jsonl"),
    };
    let text = lines
        .iter()
        .map(|line| line.to_string())
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(&source.path, text + "\n").unwrap();
    (directory, source, first)
}

const VALID_TIME: &str = "2026-12-02T00:00:01.000Z";

/// A name on any call of a record, or a record time, that accounting cannot
/// hold is skipped by itself, in per-record and whole-source adapters alike:
/// every record is still evaluated, and what can be counted is.
#[test]
fn a_call_label_or_time_accounting_cannot_hold_leaves_every_record() {
    for client in [
        ClientId::Claude,
        ClientId::Codex,
        ClientId::OpenClaw,
        ClientId::Qwen,
        ClientId::Pi,
    ] {
        // The name is skipped in usage and in contributions; the time once
        // for each call, whose counts stay.
        for (names, time, counted) in [
            (["ls", "read\u{7}"], VALID_TIME, &["ls", "write"][..]),
            (["read\u{7}", "ls"], VALID_TIME, &["ls", "write"]),
            (
                ["ls", "read"],
                "2026-12-02T00:00:01.000Z\u{7}",
                &["ls", "read", "write"],
            ),
        ] {
            let label = format!("{client:?} {names:?} {time:?}");
            let (_directory, source, first) =
                calls_source(client, &[(&names, time), (&["write"], VALID_TIME)]);
            let batch = acquire_source(&source, options()).unwrap();
            assert!(batch.quarantined.is_empty(), "{label}");
            assert_eq!(batch.skipped_contributions, 2, "{label}");
            assert_eq!(
                batch.accounting.coverage,
                AccountingCoverage::PartialSource,
                "{label}"
            );
            let requests = batch
                .observations
                .iter()
                .filter(|observation| {
                    observation.stage()
                        == telltale_schema::observation::ObservationStage::ToolRequested
                })
                .map(|observation| observation.source().source_sequence().unwrap())
                .collect::<Vec<_>>();
            assert_eq!(requests, [first, first, first + 1], "{label}");
            let counts = &batch.accounting.sessions[0].counts;
            assert_eq!(counts.record_counts.tool_call, 2, "{label}");
            assert_eq!(counts.tool_calls, 3, "{label}");
            let usage = counts
                .tool_usage
                .iter()
                .map(|(name, usage)| {
                    assert_eq!(usage.count, 1, "{label}");
                    name.as_str()
                })
                .collect::<Vec<_>>();
            assert_eq!(usage, counted, "{label}");
            let contributed = counts
                .contributions
                .tool_calls
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>();
            assert_eq!(contributed, counted, "{label}");
        }
    }
}

/// Calls without a name each count as `unknown`, and take no tool usage.
#[test]
fn nameless_calls_each_count_as_unknown() {
    use serde_json::json;
    for (client, record) in [
        (
            ClientId::OpenClaw,
            json!({"type":"assistant","session_id":"s","content":[
                {"type":"tool_use","id":"call-1","input":{}},
                {"type":"tool_use","id":"call-2","input":{}}]}),
        ),
        (
            ClientId::Qwen,
            json!({"type":"assistant","sessionId":"s","content":[
                {"type":"tool_use","id":"call-1","input":{}},
                {"type":"tool_use","id":"call-2","input":{}}]}),
        ),
        (
            ClientId::Pi,
            json!({"type":"message","id":"e1","parentId":null,"timestamp":VALID_TIME,
                "message":{"role":"assistant","content":[
                    {"type":"toolCall","id":"call-1","arguments":{}},
                    {"type":"toolCall","id":"call-2","arguments":{}}]}}),
        ),
    ] {
        let (_directory, source, _) = calls_source(client, &[]);
        let mut text = std::fs::read_to_string(&source.path).unwrap();
        if text.trim().is_empty() {
            text.clear();
        }
        std::fs::write(&source.path, format!("{text}{record}\n")).unwrap();
        let batch = acquire_source(&source, options()).unwrap();
        let label = format!("{client:?} {:?}", batch.quarantined);
        let counts = &batch.accounting.sessions[0].counts;
        assert_eq!(counts.record_counts.tool_call, 1, "{label}");
        assert_eq!(counts.tool_calls, 2, "{label}");
        assert!(counts.tool_usage.is_empty(), "{label}");
        let contributed = counts
            .contributions
            .tool_calls
            .iter()
            .map(|(name, count)| (name.as_str(), *count))
            .collect::<Vec<_>>();
        assert_eq!(contributed, [("unknown", 2)], "{label}");
    }
}

/// The tool a record names follows what projection emits: its blocks before
/// its own envelope name, its blocks before its `tool_calls` entries, and
/// without blocks a `tool_call` record's own tool before its entries.
#[test]
fn record_tool_names_follow_projection_order() {
    use serde_json::json;
    let block = json!([{"type":"tool_use","id":"call-1","name":"zeta_block","input":{}}]);
    let listed = json!([{"id":"call-2","name":"alpha_listed","arguments":{}}]);
    for (client, session_key, record, expected) in [
        (
            ClientId::Codex,
            "session_id",
            json!({"type":"tool_call","name":"envelope_tool","content":block}),
            &["zeta_block"][..],
        ),
        (
            ClientId::OpenClaw,
            "session_id",
            json!({"type":"tool_call","name":"envelope_tool","content":block}),
            &["zeta_block"][..],
        ),
        (
            ClientId::Qwen,
            "sessionId",
            json!({"type":"tool_call","name":"envelope_tool","content":block}),
            &["zeta_block"][..],
        ),
        (
            ClientId::OpenClaw,
            "session_id",
            json!({"type":"assistant","content":block,"tool_calls":listed}),
            &["zeta_block", "alpha_listed"][..],
        ),
        (
            ClientId::Qwen,
            "sessionId",
            json!({"type":"assistant","content":block,"tool_calls":listed}),
            &["zeta_block", "alpha_listed"][..],
        ),
        (
            ClientId::OpenClaw,
            "session_id",
            json!({"type":"tool_call","name":"envelope_tool","arguments":{},"tool_calls":listed}),
            &["envelope_tool", "alpha_listed"][..],
        ),
        (
            ClientId::Qwen,
            "sessionId",
            json!({"type":"tool_call","name":"envelope_tool","arguments":{},"tool_calls":listed}),
            &["envelope_tool", "alpha_listed"][..],
        ),
        (
            ClientId::OpenClaw,
            "session_id",
            json!({"type":"tool","output":"done","tool_calls":listed}),
            &["alpha_listed"][..],
        ),
        (
            ClientId::Qwen,
            "sessionId",
            json!({"type":"tool","output":"done","tool_calls":listed}),
            &["alpha_listed"][..],
        ),
    ] {
        let mut record = record;
        record[session_key] = json!("s");
        let label = format!("{client:?} {record}");
        let (_directory, source, _) = calls_source(client, &[]);
        std::fs::write(&source.path, format!("{record}\n")).unwrap();
        let batch = acquire_source(&source, options()).unwrap();
        assert!(batch.quarantined.is_empty(), "{label}");
        let requested = batch
            .observations
            .iter()
            .filter_map(|observation| match observation.body() {
                telltale_schema::observation::ObservationBody::Tool(tool)
                    if observation.stage()
                        == telltale_schema::observation::ObservationStage::ToolRequested =>
                {
                    tool.name()
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(requested, expected, "projection {label}");
        let counts = &batch.accounting.sessions[0].counts;
        let mut usage = counts.tool_usage.iter().collect::<Vec<_>>();
        usage.sort_by_key(|(_, usage)| usage.first_order);
        let usage = usage
            .into_iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(usage, expected, "accounting {label}");
        assert_eq!(counts.tool_calls, expected.len() as u64, "{label}");
    }
}

#[test]
fn discarded_native_sibling_retains_semantic_contributions() {
    use telltale_schema::activity_facts::PathClass;
    let directory = tempdir().unwrap();
    let source = Source {
        client: ClientId::Claude,
        source_id: "claude.projects".into(),
        kind: SourceKind::Jsonl,
        path: directory.path().join("synthetic.jsonl"),
    };
    let mut value = serde_json::json!({"type":"assistant","session_id":"s","content":[{"type":"tool_use","id":"call-a","name":"shell","input":{"command":"true"}}]});
    std::fs::write(&source.path, value.to_string()).unwrap();
    let before = acquire_source(&source, options()).unwrap();
    value["sibling_context"] = serde_json::json!("https://internal.example.test/x /home/u/.env");
    std::fs::write(&source.path, value.to_string()).unwrap();
    let after = acquire_source(&source, options()).unwrap();
    assert_eq!(before.observations.len(), after.observations.len());
    for (left, right) in before.observations.iter().zip(&after.observations) {
        assert_eq!(left.body(), right.body());
        assert_eq!(left.facets(), right.facets());
        assert_eq!(left.fact_metadata(), right.fact_metadata());
        assert_eq!(left.stage(), right.stage());
        assert_eq!(left.session_id(), right.session_id());
    }
    let before = &before.accounting.sessions[0];
    let after = &after.accounting.sessions[0];
    assert_eq!(before.metadata, after.metadata);
    assert_eq!(before.counts.native_units, after.counts.native_units);
    assert_eq!(before.counts.record_counts, after.counts.record_counts);
    assert_eq!(after.counts.contributions.tool_calls.get("shell"), Some(&1));
    assert_eq!(
        after
            .counts
            .contributions
            .path_classes
            .get(&PathClass::SecretStore),
        Some(&1)
    );
    assert_eq!(
        after
            .counts
            .contributions
            .network_hosts
            .get("internal.example.test"),
        Some(&1)
    );
    assert_ne!(before.counts.contributions, after.counts.contributions);
    assert!(!format!("{:?}", after.counts.contributions).contains("internal.example"));
}

#[test]
fn native_contribution_failures_stay_private() {
    let directory = tempdir().unwrap();
    let source = Source {
        client: ClientId::Claude,
        source_id: "claude.projects".into(),
        kind: SourceKind::Jsonl,
        path: directory.path().join("PRIVATE-path"),
    };
    let text = format!("https://PRIVATE{}", "x".repeat(4096));
    let value = serde_json::json!({"type":"assistant","session_id":"s","content":[{"type":"tool_use","id":"call-a","name":"shell","input":{}}],"sibling_context":text});
    std::fs::write(&source.path, value.to_string()).unwrap();
    // The long host is skipped alone: the call is evaluated and counted, and
    // nothing private is reported.
    let batch = acquire_source(&source, options()).unwrap();
    assert!(!batch.observations.is_empty());
    assert!(batch.quarantined.is_empty());
    assert_eq!(batch.skipped_contributions, 1);
    let counts = &batch.accounting.sessions[0].counts;
    assert_eq!(counts.native_units, 1);
    assert_eq!(counts.contributions.tool_calls["shell"], 1);
    assert!(counts.contributions.network_hosts.is_empty());
    assert!(!format!("{:?}", batch.accounting).contains("PRIVATE"));
}

#[test]
fn multi_record_contribution_budget_is_acquisition_wide() {
    let directory = tempdir().unwrap();
    let source = Source {
        client: ClientId::Claude,
        source_id: "claude.projects".into(),
        kind: SourceKind::Jsonl,
        path: directory.path().join("synthetic.jsonl"),
    };
    let unit = |session: &str, start: usize, end: usize| {
        let hosts = (start..end)
            .map(|i| format!("https://synthetic-{i}.example/x"))
            .collect::<Vec<_>>()
            .join(" ");
        serde_json::json!({"type":"assistant","session_id":session,
            "content":[{"type":"tool_use","id":"call-a","name":"shell","input":{}}],
            "sibling_context":hosts})
        .to_string()
    };
    // Two tool keys plus 4,092 host keys across two sessions. Repeated facts
    // increment counts without reserving more keys.
    let first = unit("a", 0, 2046);
    let second = unit("b", 2046, 4092);
    let below = format!("{first}\n{second}\n{first}\n");
    std::fs::write(&source.path, &below).unwrap();
    let batch = acquire_source(&source, options()).unwrap();
    assert_eq!(batch.accounting.sessions.len(), 2);
    assert_eq!(
        batch.accounting.sessions[0].counts.contributions.tool_calls["shell"],
        2
    );
    assert_eq!(
        batch.accounting.sessions[0]
            .counts
            .contributions
            .network_hosts["synthetic-0.example"],
        2
    );
    assert_eq!(
        batch.accounting.sessions[1]
            .counts
            .contributions
            .network_hosts
            .len(),
        2046
    );

    assert_eq!(batch.skipped_contributions, 0);
    assert_eq!(
        batch.accounting.coverage,
        AccountingCoverage::CompleteSource
    );

    // Past the shared budget no new key is counted: two of the third session's
    // facts have room, the other two are skipped. Every record is evaluated,
    // and a known fact still counts.
    let over = format!("{below}{}\n{first}\n", unit("c", 4092, 4095));
    std::fs::write(&source.path, &over).unwrap();
    let batch = acquire_source(&source, options()).unwrap();
    assert!(batch.quarantined.is_empty());
    assert_eq!(batch.observations.len(), 2 * 5);
    assert_eq!(batch.skipped_contributions, 2);
    assert_eq!(batch.accounting.coverage, AccountingCoverage::PartialSource);
    let counted = |index: usize| &batch.accounting.sessions[index].counts.contributions;
    assert_eq!(counted(0).tool_calls["shell"], 3);
    assert_eq!(counted(2).tool_calls["shell"], 1);
    assert_eq!(counted(2).network_hosts.len(), 1);
    let keys: usize = (0..3)
        .map(|index| counted(index).tool_calls.len() + counted(index).network_hosts.len())
        .sum();
    assert_eq!(keys, crate::acquisition::MAX_CONTRIBUTION_KEYS);
}

#[test]
fn a_codex_tool_result_contributes_no_activity_fact() {
    // Only tool calls contribute, so nothing of this result is skipped.
    let directory = tempdir().unwrap();
    let source = Source {
        client: ClientId::Codex,
        source_id: "codex.sessions".into(),
        kind: SourceKind::Jsonl,
        path: directory.path().join("synthetic.jsonl"),
    };
    let message = serde_json::json!({"type":"tool","name":"shell\u{7}","state":{"status":"completed","output":"synthetic"}});
    std::fs::write(
        &source.path,
        format!("{{\"type\":\"session_meta\",\"payload\":{{\"session_id\":\"s\"}}}}\n{message}\n"),
    )
    .unwrap();
    let batch = acquire_source(&source, options()).unwrap();
    assert_eq!(batch.quarantined.len(), 0);
    assert_eq!(batch.skipped_contributions, 0);
    assert_eq!(batch.observations.len(), 1);
}

/// A tool request whose name no table row lists, and a declared request whose
/// row names an operand the call lacks, are counted. Counting reads the
/// observations only, so the same read without the counts differs in nothing
/// else, and the counts hold numbers, never a name.
#[test]
fn tool_table_counts_unclassified_and_operand_drift_without_changing_the_read() {
    let directory = tempdir().unwrap();
    let source = Source {
        client: ClientId::Qwen,
        source_id: "qwen.projects".into(),
        kind: SourceKind::Jsonl,
        path: directory.path().join("synthetic.jsonl"),
    };
    let calls = [
        (
            "read_file",
            serde_json::json!({"file_path": "/synthetic/a"}),
        ),
        // Declared, but the call names no file.
        ("read_file", serde_json::json!({"offset": 1})),
        ("list_directory", serde_json::json!({"ignore": ["x"]})),
        // A search root is optional.
        ("glob", serde_json::json!({"pattern": "*.txt"})),
        ("web_search", serde_json::json!({"query": "synthetic"})),
        // No row, and not MCP-shaped.
        ("synthetic_unlisted_tool", serde_json::json!({})),
        // MCP-shaped names belong to MCP servers, not to the table.
        ("mcp__synthetic__tool", serde_json::json!({})),
    ];
    let lines: Vec<String> = calls
        .iter()
        .enumerate()
        .map(|(index, (name, arguments))| {
            serde_json::json!({"type":"tool_call","sessionId":"counted",
                "call_id":format!("call-{index}"),"name":name,"arguments":arguments})
            .to_string()
        })
        .collect();
    std::fs::write(&source.path, lines.join("\n")).unwrap();
    let batch = acquire_source(&source, options()).unwrap();
    assert_eq!(
        batch.accounting.tool_table,
        ToolTableCounts {
            unclassified_tool_calls: 1,
            tool_operand_drift: 2,
        }
    );
    let rendered = format!("{:?}", batch.accounting.tool_table);
    assert!(!rendered.contains("synthetic") && !rendered.contains("read_file"));
    // Every call is still read, declared or not.
    assert_eq!(
        batch.accounting.sessions[0].counts.record_counts.tool_call,
        7
    );
    assert!(batch.quarantined.is_empty());
}

/// What a tool returned is no activity of a call in the same record, and never
/// costs the record: only the request's own text is counted, and its label is
/// still checked.
#[test]
fn a_records_returned_text_is_not_counted_with_its_call() {
    use serde_json::json;
    let long = format!("/{}", "x".repeat(5_000));
    let returned = format!("https://returned.example/a /tmp/returned {long}");
    let blocks = |name: &str, content: serde_json::Value| {
        json!([
            {"type":"tool_use","id":"call-1","name":name,
                "input":{"url":"https://request.example/a"}},
            {"type":"tool_result","tool_use_id":"call-1","content":content},
        ])
    };
    let parts = |name: &str| {
        json!([
            {"functionCall":{"id":"call-1","name":name,
                "args":{"url":"https://request.example/a"}}},
            {"functionResponse":{"id":"call-1","name":name,"response":{"output":returned}}},
        ])
    };
    let list = json!([{"type":"text","text":returned},
        {"type":"image","data":"AAAA","mimeType":"image/png"}]);
    for (client, source_id) in [
        (ClientId::Claude, "claude.projects"),
        (ClientId::Codex, "codex.sessions"),
        (ClientId::OpenClaw, "openclaw.agents"),
        (ClientId::Qwen, "qwen.projects"),
    ] {
        let directory = tempdir().unwrap();
        let source = Source {
            client,
            source_id: source_id.into(),
            kind: SourceKind::Jsonl,
            path: directory.path().join("synthetic.jsonl"),
        };
        let acquire = |record: &serde_json::Value| {
            let mut record = record.clone();
            record["sessionId"] = json!("s");
            if client == ClientId::Codex {
                record["session_id"] = record["sessionId"].take();
                record.as_object_mut().unwrap().remove("sessionId");
            }
            std::fs::write(&source.path, record.to_string()).unwrap();
            acquire_source(&source, options()).unwrap()
        };
        let mut records = Vec::new();
        for content in [json!(returned), list.clone()] {
            // These keep a bare string only within the structured bound, and a
            // record with a replaced value counts nothing.
            if content.is_string() && matches!(client, ClientId::OpenClaw | ClientId::Qwen) {
                continue;
            }
            let content = blocks("fetch", content);
            records.push(json!({"type":"assistant","content":content}));
            if client == ClientId::Claude {
                records.push(
                    json!({"type":"assistant","toolUseResult":{"stdout":returned},
                    "message":{"role":"assistant","content":content}}),
                );
            }
        }
        if client == ClientId::Qwen {
            records.push(
                json!({"type":"assistant","toolCallResult":{"resultDisplay":returned},
                "message":{"role":"model","parts":parts("fetch")}}),
            );
        }
        for record in records {
            let batch = acquire(&record);
            assert!(batch.quarantined.is_empty(), "{client:?}");
            assert_eq!(batch.observations.len(), 3, "{client:?}");
            let counts = &batch.accounting.sessions[0].counts;
            let hosts = counts.contributions.network_hosts.iter();
            assert_eq!(
                hosts
                    .map(|(host, count)| (&**host, *count))
                    .collect::<Vec<_>>(),
                [("request.example", 1)],
                "{client:?}"
            );
            assert!(counts.contributions.path_classes.is_empty(), "{client:?}");
        }
        // The request itself keeps every check.
        let mut over = blocks("fetch", json!("ok"));
        over[0]["input"]["url"] = json!(long);
        for blocks in [over, blocks("fetch\u{7}", json!("ok"))] {
            let record = json!({"type":"assistant","content":blocks});
            let batch = acquire(&record);
            // An argument over the bound is replaced, so it contributes nothing;
            // a name the counts cannot hold is skipped.
            let label = record["content"][0]["name"] != json!("fetch");
            assert!(batch.quarantined.is_empty());
            assert_eq!(batch.skipped_contributions > 0, label);
        }
    }
}
