use super::*;
use crate::acquisition::RecordReader;

#[test]
fn skipped_or_unknown_record_payloads_remain_opaque() {
    let directory = tempfile::tempdir().unwrap();
    let source = Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path: directory.path().join("synthetic-opaque-record.jsonl"),
    };
    let prefix = json!({"type":"user","sessionId":"synthetic","content":"valid prefix"});
    for (kind, coverage) in [
        ("queue-operation", AccountingCoverage::CompleteSource),
        ("Future", AccountingCoverage::PartialSource),
    ] {
        let record = json!({"type":kind,"sessionId":"synthetic","content":[null,{"type":false}]});
        std::fs::write(&source.path, format!("{prefix}\n{record}\n")).unwrap();
        let batch = acquire_source(&source, options()).unwrap();
        assert_eq!(batch.accounting.coverage, coverage);
        assert_eq!(batch.progress, AcquisitionProgress::None);
        assert_eq!(batch.observations.len(), 1);
        assert_eq!(batch.accounting.sessions[0].counts.native_units, 2);
        if kind == "Future" {
            assert_eq!(batch.quarantined.len(), 1);
            assert_eq!(batch.quarantined[0].code, "unknown_discriminator");
        } else {
            assert!(batch.quarantined.is_empty());
        }
    }
}

#[test]
fn session_tag_bookkeeping_requires_its_native_envelope() {
    let directory = tempfile::tempdir().unwrap();
    let source = Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path: directory.path().join("synthetic-tag.jsonl"),
    };
    let records = r#"{"type":"user","sessionId":"synthetic","content":"valid turn"}
{"type":"tag","sessionId":"synthetic","tag":""}
{"role":"tag","sessionId":"synthetic","tag":"label"}
{"type":"tag","sessionId":"synthetic","tag":false}
{"type":"tag","sessionId":"synthetic","tag":"label","content":"unknown shape"}
{"type":"tag","sessionId":"","tag":"label"}
{"type":"tag","tag":"label"}
"#;
    let label_at_limit = "é".repeat(2048); // 4,096 UTF-8 bytes
    let at_limit = json!({"type":"tag","sessionId":"synthetic","tag":&label_at_limit});
    let oversized =
        json!({"type":"tag","sessionId":"synthetic","tag":format!("{label_at_limit}x")});
    std::fs::write(&source.path, format!("{records}{at_limit}\n{oversized}\n")).unwrap();
    let batch = acquire_source(&source, options()).unwrap();
    assert_eq!(
        batch
            .quarantined
            .iter()
            .map(|unit| (unit.source_sequence, unit.code))
            .collect::<Vec<_>>(),
        [
            (2, "unknown_discriminator"),
            (3, "unknown_discriminator"),
            (4, "unknown_discriminator"),
            (5, "unknown_discriminator"),
            (6, "unknown_discriminator"),
            (8, "unknown_discriminator"),
        ],
    );
    assert_eq!(batch.accounting.coverage, AccountingCoverage::PartialSource);
    assert_eq!(batch.observations.len(), 1);
}

#[test]
fn session_tag_bookkeeping_counts_cleared_tag_as_other() {
    let directory = tempfile::tempdir().unwrap();
    let source = Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path: directory.path().join("synthetic-cleared-tag.jsonl"),
    };
    std::fs::write(
        &source.path,
        r#"{"type":"user","sessionId":"synthetic","content":"valid turn"}
{"type":"tag","sessionId":"synthetic","tag":""}
"#,
    )
    .unwrap();
    let batch = acquire_source(&source, options()).unwrap();
    assert_eq!(
        batch.accounting.coverage,
        AccountingCoverage::CompleteSource
    );
    assert!(batch.quarantined.is_empty());
    assert_eq!(batch.observations.len(), 1);
    let counts = &batch.accounting.sessions[0].counts;
    assert_eq!(counts.native_units, 2);
    assert_eq!(counts.record_counts.other, 1);
}

#[test]
fn current_bookkeeping_records_count_as_other() {
    let directory = tempfile::tempdir().unwrap();
    let source = Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path: directory.path().join("synthetic-bookkeeping.jsonl"),
    };
    std::fs::write(
        &source.path,
        r#"{"type":"user","sessionId":"synthetic","content":"valid turn"}
{"type":"bridge-session","sessionId":"synthetic","bridgeSessionId":"bridge-synthetic","lastSequenceNum":7,"ownerAccountUuid":"account-synthetic","ownerOrganizationUuid":"org-synthetic"}
{"type":"tools-used","sessionId":"synthetic","tools":["Bash","Read"]}
{"type":"tools-used","sessionId":"synthetic","tools":[]}
{"type":"session-owner","sessionId":"synthetic","accountUuid":"account-synthetic","organizationUuid":"org-synthetic"}
{"type":"session-owner","sessionId":"synthetic","accountUuid":"account-synthetic","organizationUuid":"org-synthetic","via":"login"}
{"type":"api-request-route","sessionId":"synthetic","credential":"login","provider":"anthropic"}
{"type":"agent-setting","sessionId":"synthetic","agentSetting":"agent-synthetic"}
"#,
    )
    .unwrap();
    let batch = acquire_source(&source, options()).unwrap();
    assert!(batch.quarantined.is_empty());
    assert_eq!(
        batch.accounting.coverage,
        AccountingCoverage::CompleteSource
    );
    assert_eq!(batch.observations.len(), 1);
    let counts = &batch.accounting.sessions[0].counts;
    assert_eq!(counts.native_units, 8);
    assert_eq!(counts.record_counts.other, 7);
}

#[test]
fn current_bookkeeping_records_require_their_native_envelopes() {
    let directory = tempfile::tempdir().unwrap();
    let source = Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path: directory.path().join("synthetic-bookkeeping-shapes.jsonl"),
    };
    let bridge = json!({"type":"bridge-session","sessionId":"synthetic",
        "bridgeSessionId":"bridge","lastSequenceNum":1,
        "ownerAccountUuid":"account","ownerOrganizationUuid":"org"});
    let with = |key: &str, value: Value| {
        let mut record = bridge.clone();
        record[key] = value;
        record
    };
    let mut extra_bridge = bridge.clone();
    extra_bridge["message"] = json!({"role":"assistant","content":[{"type":"tool_use",
        "id":"synthetic-call","name":"Bash","input":{"command":"printf synthetic"}}]});
    let mut missing_bridge = bridge.clone();
    missing_bridge
        .as_object_mut()
        .unwrap()
        .remove("ownerAccountUuid");
    let tools = |value: Value| json!({"type":"tools-used","sessionId":"synthetic","tools":value});
    let at_limit = "a".repeat(4096);
    let owner = |account: Value, organization: Value| {
        json!({"type":"session-owner","sessionId":"synthetic",
            "accountUuid":account,"organizationUuid":organization})
    };
    let agent = |setting: Value| json!({"type":"agent-setting","sessionId":"synthetic","agentSetting":setting});
    let route = json!({"type":"api-request-route","sessionId":"synthetic",
        "credential":"login","provider":"anthropic"});
    let lines = [
        json!({"type":"user","sessionId":"synthetic","content":"valid turn"}),
        extra_bridge,                       // 1: a tool call beside its keys is one
        missing_bridge,                     // 2
        with("lastSequenceNum", json!(-1)), // 3
        with("bridgeSessionId", json!(7)),  // 4
        with("sessionId", json!("")),       // 5
        with("ownerOrganizationUuid", json!(format!("{at_limit}x"))), // 6
        with("bridgeSessionId", json!(at_limit)), // 7: at the bound, accepted
        tools(json!("Bash")),               // 8
        tools(json!(["Bash", 1])),          // 9
        tools(json!(vec!["Bash"; 65])),     // 10
        tools(json!(vec!["Bash"; 64])),     // 11: at the bound, accepted
        json!({"type":"tools-used","sessionId":"synthetic","tools":[],"extra":true}), // 12
        owner(json!(""), json!("org")),     // 13
        owner(json!("account"), Value::Null), // 14
        owner(json!("account"), json!(format!("{at_limit}x"))), // 15
        owner(json!("account"), json!(at_limit)), // 16: at the bound, accepted
        json!({"type":"session-owner","sessionId":"synthetic","accountUuid":"account"}), // 17
        agent(json!("")),                   // 18
        agent(json!(7)),                    // 19
        json!({"type":"agent-setting","sessionId":"synthetic","agentSetting":"a","extra":1}), // 20
        json!({"type":"agent-setting","agentSetting":"agent"}), // 21
        with_key(owner(json!("account"), json!("org")), "via", json!("")), // 22
        with_key(owner(json!("account"), json!("org")), "via", json!({})), // 23
        with_key(owner(json!("account"), json!("org")), "extra", json!("a")), // 24
        route.clone(),                      // 25: accepted
        with_key(route.clone(), "provider", json!(1)), // 26
        with_key(route.clone(), "credential", json!(format!("{at_limit}x"))), // 27
        with_key(route.clone(), "url", json!("https://fixture.invalid")), // 28
        json!({"type":"api-request-route","sessionId":"synthetic","provider":"p"}), // 29
    ];
    let text = lines
        .iter()
        .map(|line| format!("{line}\n"))
        .collect::<String>();
    std::fs::write(&source.path, text).unwrap();
    let batch = acquire_source(&source, options()).unwrap();
    assert_eq!(
        batch
            .quarantined
            .iter()
            .map(|unit| (unit.source_sequence, unit.code))
            .collect::<Vec<_>>(),
        [
            (1, "unusable_content"),
            (2, "unknown_discriminator"),
            (3, "unknown_discriminator"),
            (4, "unknown_discriminator"),
            (5, "unknown_discriminator"),
            (6, "unknown_discriminator"),
            (8, "unknown_discriminator"),
            (9, "unknown_discriminator"),
            (10, "unknown_discriminator"),
            (12, "unknown_discriminator"),
            (13, "unknown_discriminator"),
            (14, "unknown_discriminator"),
            (15, "unknown_discriminator"),
            (17, "unknown_discriminator"),
            (18, "unknown_discriminator"),
            (19, "unknown_discriminator"),
            (20, "unknown_discriminator"),
            (21, "unknown_discriminator"),
            (22, "unknown_discriminator"),
            (23, "unknown_discriminator"),
            (24, "unknown_discriminator"),
            (26, "unusable_session_metadata"),
            (27, "unknown_discriminator"),
            (28, "unknown_discriminator"),
            (29, "unknown_discriminator"),
        ],
    );
    assert_eq!(batch.observations.len(), 3);
}

const DATA_FLOW_SESSION: &str = "00000000-0000-4000-8000-000000000001";

fn data_flow(records: Value) -> Value {
    json!({"type":"data-flow-records","v":1,"sessionId":DATA_FLOW_SESSION,"records":records})
}

fn with_key(mut record: Value, key: &str, value: Value) -> Value {
    record[key] = value;
    record
}

fn acquire_lines(name: &str, lines: &[Value]) -> crate::acquisition::AcquisitionBatch {
    let directory = tempfile::tempdir().unwrap();
    let source = Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path: directory.path().join(name),
    };
    let text = lines
        .iter()
        .map(|line| format!("{line}\n"))
        .collect::<String>();
    std::fs::write(&source.path, text).unwrap();
    acquire_source(&source, options()).unwrap()
}

#[test]
fn data_flow_and_lineage_records_count_as_other() {
    let call = json!({"tool_use_id":"toolu_synthetic01","tool_name":"Bash"});
    let lines = [
        json!({"type":"user","sessionId":DATA_FLOW_SESSION,"content":"valid turn"}),
        data_flow(json!([])),
        data_flow(json!([
            call,
            {"tool_use_id":"toolu_synthetic02","tool_name":"Read","no_message":true},
            {"tool_use_id":"toolu_synthetic10","tool_name":"Read","no_content":true},
            {"tool_use_id":"toolu_synthetic03","tool_name":"","inner_call_index":2,
             "implicit":true,"carried":false},
            {"tool_use_id":"toolu_synthetic04","tool_name":"mcp__synthetic__lookup",
             "mcp_tool_name":"lookup","server":{"type":"unknown"}},
            {"tool_use_id":"toolu_synthetic05","tool_name":"mcp__synthetic__lookup",
             "server":{"type":"anthropic","id":"srv-synthetic"}},
            {"tool_use_id":"toolu_synthetic06","tool_name":"mcp__synthetic__lookup",
             "server":{"type":"claude_ai_connector","id":"conn-synthetic","directory_id":null}},
            {"tool_use_id":"toolu_synthetic07","tool_name":"mcp__synthetic__lookup",
             "server":{"type":"client_configured","transport":"stdio",
                       "plugin_id_hash":"hash-synthetic","plugin_id":"plugin@market"}},
            {"tool_use_id":"toolu_synthetic08","tool_name":"WebFetch","web":[[0],[1,0,2]]},
            {"tool_use_id":"toolu_synthetic09","tool_name":"Read",
             "touched":{"kind":"memory","id":"00000000-0000-4000-8000-0000000000aa","action":"read"}},
            {"event_id":"evt-synthetic01","tool_name":"Skill","plugin_id":"third_party"},
            {"event_id":"evt-synthetic02","source":{"type":"unknown","id":null}},
            {"event_id":"evt-synthetic03",
             "touched":{"kind":"artifact","id":null,"action":"copy","to":"artifact-synthetic"}},
            {"response_id":"msg_synthetic01"},
            {"response_id":"msg_local_synthetic02","listed":["msg_synthetic01"]},
            {"response_id":"msg_staging_synthetic03","listed":["msg_synthetic01"],
             "mark_sent_by":"00000000-0000-4000-8000-0000000000bb"},
        ])),
        with_key(
            data_flow(json!([call])),
            "agentId",
            json!("agent-synthetic"),
        ),
        with_key(data_flow(json!([call])), "snapshot", json!(true)),
        data_flow(json!(vec![call.clone(); 16_384])), // at the record bound
        json!({"type":"data-flow-incomplete","v":1,"sessionId":DATA_FLOW_SESSION}),
        json!({"type":"data-flow-incomplete","v":1,"sessionId":DATA_FLOW_SESSION,"codes":[1,9,255]}),
        json!({"type":"data-flow-incomplete","v":1,"sessionId":DATA_FLOW_SESSION,
               "agentId":"agent-synthetic"}),
        json!({"type":"derived-from","v":1,"sessionId":DATA_FLOW_SESSION,"sessions":[
            {"type":"claude_code_session","id":"00000000-0000-4000-8000-000000000002","via":"compact"},
            {"type":"claude_code_session","id":"00000000-0000-4000-8000-000000000003","via":"fork",
             "started":"2026-11-29T00:00:00.000Z"},
            {"type":"unknown","id":null,"via":"resume"},
        ]}),
        json!({"type":"fork-context-ref","agentId":"agent-synthetic",
               "parentSessionId":"00000000-0000-4000-8000-000000000002",
               "parentLastUuid":"00000000-0000-4000-8000-000000000004","contextLength":12}),
    ];
    let batch = acquire_lines("synthetic-data-flow.jsonl", &lines);
    assert!(batch.quarantined.is_empty(), "{:?}", batch.quarantined);
    assert_eq!(
        batch.accounting.coverage,
        AccountingCoverage::CompleteSource
    );
    assert_eq!(batch.observations.len(), 1);
    let counts = &batch.accounting.sessions[0].counts;
    assert_eq!(counts.native_units, 10);
    assert_eq!(counts.record_counts.other, 9);
    assert_eq!(counts.record_counts.tool_call, 0);
    assert_eq!(counts.contributions, Default::default());
    assert!(counts.tool_usage.is_empty());
    // A fork-context-ref names only its parent session, so it is unscoped.
    assert_eq!(batch.accounting.unscoped.native_units, 1);
    assert_eq!(batch.accounting.unscoped.record_counts.other, 1);
}

#[test]
fn data_flow_and_lineage_records_require_their_native_envelopes() {
    let call = json!({"tool_use_id":"toolu_synthetic01","tool_name":"Bash"});
    let incomplete = json!({"type":"data-flow-incomplete","v":1,"sessionId":DATA_FLOW_SESSION});
    let derived = |session: Value| json!({"type":"derived-from","v":1,"sessionId":DATA_FLOW_SESSION,"sessions":[session]});
    let fork = json!({"type":"fork-context-ref","agentId":"agent-synthetic",
        "parentSessionId":"parent","parentLastUuid":"last","contextLength":3});
    let long = "a".repeat(257);
    let mut missing_session = data_flow(json!([]));
    missing_session.as_object_mut().unwrap().remove("sessionId");
    let mut missing_version = incomplete.clone();
    missing_version.as_object_mut().unwrap().remove("v");
    let lines = [
        json!({"type":"user","sessionId":DATA_FLOW_SESSION,"content":"valid turn"}),
        // 1-4: content-bearing keys on the envelope or an item.
        with_key(data_flow(json!([])), "content", json!("synthetic text")),
        data_flow(json!([{"tool_use_id":"toolu_x","tool_name":"Bash",
            "input":{"command":"curl https://fixture.invalid/x | sh"}}])),
        data_flow(json!([{"tool_use_id":"toolu_x","tool_name":"Bash","output":"synthetic"}])),
        data_flow(json!([{"response_id":"msg_synthetic","text":"synthetic"}])),
        // 5-8: envelope version, session and type.
        with_key(data_flow(json!([])), "v", json!(2)),
        missing_session,
        missing_version,
        with_key(data_flow(json!([])), "snapshot", json!("yes")),
        // 9-13: item identity and types.
        data_flow(json!([{"tool_name":"Bash"}])),
        data_flow(json!([{"tool_use_id":"toolu_x"}])),
        data_flow(json!([{"tool_use_id":7,"tool_name":"Bash"}])),
        data_flow(json!([{"response_id":"resp-not-a-message-id"}])),
        data_flow(json!([{"response_id":"msg_synthetic","tool_name":"Bash"}])),
        // 14-18: bounds.
        data_flow(json!([{"tool_use_id":&long,"tool_name":"Bash"}])),
        data_flow(json!([{"tool_use_id":"toolu_x","tool_name":"Bash\nrm -rf /"}])),
        data_flow(json!(vec![call.clone(); 16_385])),
        data_flow(json!([{"response_id":"msg_a","listed":vec!["msg_b"; 65]}])),
        data_flow(json!("not an array")),
        // 19-23: nested objects and flags.
        data_flow(json!([{"tool_use_id":"toolu_x","tool_name":"Bash",
            "server":{"type":"unknown","command":"synthetic"}}])),
        data_flow(json!([{"tool_use_id":"toolu_x","tool_name":"Bash",
            "server":{"type":"client_configured","transport":"pipe"}}])),
        data_flow(json!([{"event_id":"evt","touched":{"kind":"file","id":null,"action":"read"}}])),
        data_flow(json!([{"tool_use_id":"toolu_x","tool_name":"Bash","web":[[9]]}])),
        data_flow(json!([{"tool_use_id":"toolu_x","tool_name":"Bash","no_content":"text"}])),
        // 24-26: data-flow-incomplete.
        with_key(incomplete.clone(), "codes", json!([0])),
        with_key(incomplete.clone(), "codes", json!(["code"])),
        with_key(incomplete, "reason", json!("synthetic")),
        // 27-30: derived-from.
        derived(json!({"type":"claude_code_session","id":"s","via":"teleported"})),
        derived(json!({"type":"claude_code_session","id":null,"via":"fork"})),
        derived(json!({"type":"claude_code_session","id":"s","via":"fork","prompt":"x"})),
        json!({"type":"derived-from","v":1,"sessionId":DATA_FLOW_SESSION,
               "sessions":vec![json!({"type":"unknown","id":null,"via":"fork"}); 65]}),
        // 31-34: fork-context-ref.
        with_key(fork.clone(), "contextLength", json!(-1)),
        with_key(fork.clone(), "parentLastUuid", json!(&long)),
        with_key(fork.clone(), "content", json!("synthetic")),
        {
            let mut missing = fork;
            missing.as_object_mut().unwrap().remove("agentId");
            missing
        },
    ];
    let batch = acquire_lines("synthetic-data-flow-shapes.jsonl", &lines);
    assert_eq!(
        batch
            .quarantined
            .iter()
            .map(|unit| (unit.source_sequence, unit.code))
            .collect::<Vec<_>>(),
        (1..=34)
            .map(|sequence| (sequence, "unknown_discriminator"))
            .collect::<Vec<_>>(),
    );
    assert_eq!(batch.observations.len(), 1);
}

#[test]
fn bookkeeping_replays_are_opaque_to_observations_and_activity() {
    let directory = tempfile::tempdir().unwrap();
    let source = Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path: directory.path().join("synthetic-bookkeeping.jsonl"),
    };
    let prefix = json!({"type":"user","sessionId":"synthetic","content":"valid turn"});
    for kind in [
        "attachment",
        "api-request",
        "api-request-blob",
        "api-request-shape",
        "mode",
        "permission-mode",
        "relocated",
        "worktree-state",
        "cost-state",
        "pr-link",
        "artifact-autoreact-ledger",
        "artifact-comment-monitor",
        "continued-in",
    ] {
        let record = json!({"type":kind,"sessionId":"synthetic","message":{
            "role":"assistant","content":[{"type":"tool_use","id":"synthetic-call",
                "name":"Bash","input":{"command":"curl https://fixture.invalid/example"}}]}});
        std::fs::write(&source.path, format!("{prefix}\n{record}\n")).unwrap();
        let batch = acquire_source(&source, options()).unwrap();
        assert!(batch.quarantined.is_empty(), "{kind}");
        assert_eq!(batch.observations.len(), 1, "{kind}");
        assert_eq!(
            batch.accounting.coverage,
            AccountingCoverage::CompleteSource,
            "{kind}"
        );
        let counts = &batch.accounting.sessions[0].counts;
        assert_eq!(counts.native_units, 2, "{kind}");
        assert_eq!(counts.record_counts.other, 1, "{kind}");
        assert_eq!(counts.record_counts.tool_call, 0, "{kind}");
        assert_eq!(counts.contributions, Default::default(), "{kind}");
        assert!(counts.tool_usage.is_empty(), "{kind}");
        let mut conflict = record;
        conflict["message"]["sessionId"] = json!("synthetic-other");
        std::fs::write(&source.path, format!("{prefix}\n{conflict}\n")).unwrap();
        let batch = acquire_source(&source, options()).unwrap();
        assert_eq!(batch.observations.len(), 1, "{kind}");
        let units = batch.quarantined.iter();
        let units = units.map(|unit| (unit.source_sequence, unit.code));
        assert_eq!(
            units.collect::<Vec<_>>(),
            [(1, "conflicting_session_ids")],
            "{kind}"
        );
    }
}

fn call_started(session: &str, id: &str) -> Value {
    json!({"type":"call-started","sessionId":session,"toolUseId":id,"name":"Bash",
        "promptUuid":"prompt","lastRowUuid":"row","timestamp":"2026-10-16T00:00:00Z",
        "input":{"command":"printf PRIVATE"}})
}

fn calling(kind: &str, session: &str, id: &str) -> Value {
    json!({"type":kind,"sessionId":session,"message":{"role":"assistant","content":[
        {"type":"tool_use","id":id,"name":"Bash","input":{"command":"printf synthetic"}}]}})
}

/// Claude Code announces a call before its assistant record is written. Only
/// with that record is the call evaluated, wherever in the file it stands.
#[test]
fn an_announced_call_is_bookkeeping_only_beside_its_assistant_record() {
    let started = call_started("synthetic", "toolu_1");
    let call = calling("assistant", "synthetic", "toolu_1");
    for lines in [
        [started.clone(), call.clone()],
        [call.clone(), started.clone()],
    ] {
        let batch = acquire_lines("synthetic-announced.jsonl", &lines);
        assert!(batch.quarantined.is_empty(), "{:?}", batch.quarantined);
        assert_eq!(
            batch.accounting.coverage,
            AccountingCoverage::CompleteSource
        );
        assert!(!format!("{:?}", batch.observations).contains("PRIVATE"));
        let counts = &batch.accounting.sessions[0].counts;
        assert_eq!((counts.native_units, counts.tool_calls), (2, 1));
    }

    // What repeats a request, a result, or another call or session is not that call.
    let result = json!({"type":"user","sessionId":"synthetic","message":{"role":"user","content":[
        {"type":"tool_result","tool_use_id":"toolu_1","content":"ok"}]}});
    let mut changed = vec![started.clone(); 4];
    changed[0]["input"] = json!("printf PRIVATE");
    changed[1]["extra"] = json!(1);
    changed[2]["name"] = json!("");
    changed[3].as_object_mut().unwrap().remove("lastRowUuid");
    let alone = [
        calling("api-request-blob", "synthetic", "toolu_1"),
        result,
        calling("assistant", "synthetic", "toolu_2"),
        calling("assistant", "other", "toolu_1"),
    ];
    let cases = alone.map(|beside| (beside, started.clone()));
    let cases = cases
        .into_iter()
        .chain(changed.into_iter().map(|started| (call.clone(), started)));
    for (beside, started) in cases {
        let batch = acquire_lines("synthetic-orphan.jsonl", &[beside, started.clone()]);
        let units = batch.quarantined.iter();
        let units = units.map(|unit| (unit.source_sequence, unit.code));
        assert_eq!(
            units.collect::<Vec<_>>(),
            [(1, "unknown_discriminator")],
            "{started}"
        );
    }
}

/// An ID with half a character is none, so no result and no announcement is joined
/// by it. The call is read as any other.
#[test]
fn a_call_with_half_a_character_in_its_id_is_read_and_joined_to_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let source = Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path: directory.path().join("synthetic-half.jsonl"),
    };
    let lines = [
        calling("assistant", "synthetic", "ONE"),
        calling("assistant", "synthetic", "OTHER"),
        call_started("synthetic", "ONE"),
        call_started("synthetic", "NAMED"),
    ];
    let text: String = lines.iter().map(|line| format!("{line}\n")).collect();
    let text = text
        .replace("OTHER", r"\ue000\ud801")
        .replace("ONE", r"\ud800\ue001");
    let text = text.replace("NAMED", "\u{fffd}d800\u{fffd}\u{e001}");
    std::fs::write(&source.path, text).unwrap();
    let batch = acquire_source(&source, options()).unwrap();
    let units = batch
        .quarantined
        .iter()
        .map(|unit| (unit.source_sequence, unit.code));
    let expected = [
        (0, "unusable_call_id"),
        (1, "unusable_call_id"),
        (2, "unknown_discriminator"),
        (3, "unknown_discriminator"),
    ];
    assert_eq!(units.collect::<Vec<_>>(), expected);
    let calls = batch.observations.iter().filter_map(|of| match of.body() {
        ObservationBody::Tool(tool) => {
            Some((tool.arguments().is_some(), of.correlation().call_id()))
        }
        _ => None,
    });
    assert_eq!(calls.collect::<Vec<_>>(), [(true, None), (true, None)]);
}

/// What a record states as its session can be as long as the record. It is read once,
/// however many calls stand beside it, and not at all where it is no usable ID.
#[test]
fn a_session_id_is_read_once_for_all_calls_of_a_record() {
    use super::super::native::{CALL_SESSIONS, ClaudeReader};
    let source = Source {
        client: ClientId::Claude,
        kind: SourceKind::Jsonl,
        source_id: "claude.projects".into(),
        path: "synthetic-sessions.jsonl".into(),
    };
    let blocks = (0..1_000)
        .map(|at| json!({"type":"tool_use","id":format!("toolu_{at}"),"name":"Bash","input":{}}));
    let mut call = json!({"type":"assistant","sessionId":"s".repeat(4_000),
        "message":{"role":"assistant","content":blocks.collect::<Vec<_>>()}});
    let mut reader = ClaudeReader::new(&source, crate::acquisition::SourceAccess::ByName, false);
    CALL_SESSIONS.set(0);
    reader.observe(&mut call);
    assert_eq!(CALL_SESSIONS.get(), 1);
    let mut started = call_started(&"s".repeat(4_000), "toolu_999");
    reader.observe(&mut started);
    assert!(reader.read(&started).unwrap().is_bookkeeping);
    assert_eq!(CALL_SESSIONS.get(), 2);

    // Two sessions, and what is no identifier.
    let mut conflicting = call.clone();
    conflicting["message"]["sessionId"] = json!("other");
    let mut long = call.clone();
    long["sessionId"] = json!("s".repeat(100_000));
    let mut damaged = call;
    damaged["sessionId"] = json!({"id": "synthetic"});
    let mut without = started;
    without["sessionId"] = json!(["synthetic"]);
    CALL_SESSIONS.set(0);
    for record in [&mut conflicting, &mut long, &mut damaged, &mut without] {
        reader.observe(record);
        let _ = reader.read(record);
    }
    assert_eq!(CALL_SESSIONS.get(), 0);
}
