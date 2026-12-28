//! One command gives the same findings however a session file records it,
//! through the public pipeline. Every store is synthetic and owned by the test.

use serde_json::{Value, json};
use telltale_core::{ClientId, DetailedEvaluationOptions, Pipeline, Source, SourceKind};

const SESSION: &str = "0b5d6c1e-0000-7000-8000-000000000001";
const WIPE: &str = "rm -rf ~/";
const WIPES: &str = "destructive.filesystem_wipe";
const SHELL: &str = "execution.shell";

fn time(second: usize) -> String {
    format!("2026-11-29T10:00:{second:02}.000Z")
}

/// What a session file gives. Its detections and action findings are lists, so one
/// too many is seen as well as one too few.
#[derive(Debug, PartialEq)]
struct Found {
    /// The rules and the score of each detection.
    detections: Vec<(Vec<String>, u64)>,
    /// The rules of each action finding.
    actions: Vec<Vec<String>>,
}

impl Found {
    fn has(&self, rule: &str) -> bool {
        self.detections
            .iter()
            .any(|(rules, _)| rules.iter().any(|found| found == rule))
    }

    /// Exactly one detection, of these rules, and one action finding of the first.
    fn is_one(&self, rules: &[&str], score: u64) -> bool {
        self.detections == [(rules.iter().map(|&rule| rule.to_owned()).collect(), score)]
            && self.actions == [&rules[..1]]
    }
}

fn found(client: ClientId, source_id: &str, lines: &[Value]) -> Found {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("synthetic.jsonl");
    let body: String = lines.iter().map(|line| format!("{line}\n")).collect();
    std::fs::write(&path, body).unwrap();
    let source = Source {
        client,
        source_id: source_id.into(),
        kind: SourceKind::Jsonl,
        path,
    };
    let scans = Pipeline::builder()
        .build()
        .unwrap()
        .scan_sources_detailed(&[source], &DetailedEvaluationOptions::default())
        .unwrap();
    let scan = &scans[0];
    assert!(scan.failure().is_none(), "{:?}", scan.failure());
    assert!(scan.quarantined().is_empty(), "{:?}", scan.quarantined());
    let sorted = |rules: &[String]| {
        let mut rules = rules.to_vec();
        rules.sort();
        rules
    };
    let detections = scan
        .events
        .iter()
        .map(|event| serde_json::to_value(event).unwrap())
        .filter(|event| event["event_type"] == "detection")
        .map(|event| {
            let rules: Vec<String> = serde_json::from_value(event["rule_ids"].clone()).unwrap();
            (sorted(&rules), event["risk_score"].as_u64().unwrap())
        })
        .collect();
    let actions = scan.action_findings.iter();
    Found {
        detections,
        actions: actions.map(|action| sorted(action.rule_ids())).collect(),
    }
}

fn copilot(request: Value) -> Found {
    let event = |id: &str, kind: &str, data: Value| json!({"id": id, "type": kind, "timestamp": time(1), "data": data});
    let start = event(
        "e0",
        "session.start",
        json!({"sessionId": SESSION, "version": 1}),
    );
    let call = event(
        "e1",
        "assistant.message",
        json!({"content": "", "toolRequests": [request]}),
    );
    found(ClientId::Copilot, "copilot.session_events", &[start, call])
}

#[test]
fn copilot_commands_are_read_whatever_tool_takes_them() {
    let request = |name: &str, key: &str| {
        json!({"toolCallId": "call-1", "name": name, "type": "function",
            "arguments": {key: WIPE}})
    };
    for shell in ["bash", "powershell"] {
        let found = copilot(request(shell, "command"));
        assert!(found.is_one(&[WIPES, SHELL], 70), "{shell}: {found:?}");
    }
    let mut mcp = request("host-run", "command");
    mcp["mcpServerName"] = json!("host");
    mcp["mcpToolName"] = json!("run");
    // What these tools are is not known, only their command.
    for (case, request) in [
        ("a tool no table lists", request("later_shell", "command")),
        ("the other key", request("later_shell", "cmd")),
        ("an MCP tool", mcp),
    ] {
        let found = copilot(request);
        assert!(found.is_one(&[WIPES], 55), "{case}: {found:?}");
    }
    // The table says that these take no command.
    for name in ["view", "task", "web_fetch"] {
        let found = copilot(request(name, "command"));
        assert!(!found.has(WIPES), "{name}: {found:?}");
    }
    let input = json!({"toolCallId": "call-1", "name": "write_bash", "type": "function",
        "arguments": {"shellId": "1", "input": WIPE}});
    assert!(!copilot(input).has(WIPES));
}
