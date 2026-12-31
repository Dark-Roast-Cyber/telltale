//! Pi forwarding extension, request-only: Pi's `ToolCallEvent` wrapped by the
//! extension, through the integrated process. Explicit no-op, the `pi`
//! client's own identity in v2 action records, the detect-only gate, and the
//! Pi self-protection rules. Synthetic shapes from Pi 1.7.0 source; no
//! capture yet (fixtures/pi/1.7.0-synthetic/README.md).
use crate::hooks_common as common;
use serde_json::{Value, json};
use std::io::Write;
use std::process::{Command, Stdio};

fn request(tool: &str, input: Value) -> Value {
    json!({
        "protocol": "telltale.pi.v1", "hook_event": "tool_call",
        "occurrence": "tth-occ-request-one", "cwd": "/synthetic",
        "session_id": "synthetic-session",
        "event": {"type": "tool_call", "toolName": tool, "toolCallId": "call_1", "input": input}
    })
}

fn bash(command: &str) -> Value {
    request("bash", json!({"command": command}))
}

/// The framed reply and the exit status of one hook process.
fn run(root: &std::path::Path, payload: &[u8], detect: bool) -> (Value, Option<i32>) {
    let config = common::config_root(
        root,
        "hooks:\n  mode: enforce\n  harness_protection: strict\n  evaluator:\n    enabled: false\n",
    );
    std::fs::create_dir_all(config.join("rules.d")).unwrap();
    std::fs::copy(common::marker_rules(), config.join("rules.d/markers.yaml")).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_telltale"));
    cmd.args(["hooks", "pi", "hook", "--json-reply", "--config-dir"])
        .arg(config)
        .env("TELLTALE_HOOKS_STATE_DIR", root.join("state"))
        .env("TELLTALE_HOOKS_EVALUATOR", "0")
        .env_remove("PI_CODING_AGENT_DIR");
    if detect {
        cmd.arg("--detect-only");
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(payload).unwrap();
    let output = child.wait_with_output().unwrap();
    (
        serde_json::from_slice(&output.stdout).unwrap(),
        output.status.code(),
    )
}

fn invoke(root: &std::path::Path, payload: Value, detect: bool) -> Value {
    let (reply, status) = run(root, payload.to_string().as_bytes(), detect);
    assert_eq!(status, Some(0));
    reply
}

fn records(root: &std::path::Path) -> Vec<Value> {
    std::fs::read_to_string(root.join("state/telemetry.jsonl"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[test]
fn pi_framed_deny_keeps_the_pi_identity_in_v2_records() {
    let dir = tempfile::tempdir().unwrap();
    let reply = invoke(dir.path(), bash("echo TTH_E2E_DENY_MARKER"), false);
    assert_eq!(reply["protocol"], "telltale.hook-reply.v1");
    assert_eq!(reply["mode"], "enforce");
    assert_eq!(reply["output"]["decision"], "deny");
    assert!(
        reply["output"]["reason"]
            .as_str()
            .unwrap()
            .contains("tth.e2e.deny_marker")
    );
    let records = records(dir.path());
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["harness"]["name"], "pi");
    assert_eq!(records[0]["harness"]["hook_event"], "tool_call");
    assert_eq!(records[0]["action"]["tool_use_id"], "tth-occ-request-one");
    let action = &records[0]["telltale"][0]["record"];
    assert_eq!(action["schema"], "telltale.action.v2");
    assert_eq!(action["client"], "pi");
    assert_eq!(action["source_id"], "pi.hooks");
    assert_eq!(records[0]["decision"]["returned"], true);
    for record in &records {
        telltale_schema::hooks_record::HooksRecordV1::from_json(
            &serde_json::to_vec(record).unwrap(),
        )
        .unwrap();
    }
}

#[test]
fn pi_detect_only_is_an_explicit_noop_and_records_not_returned() {
    let dir = tempfile::tempdir().unwrap();
    let reply = invoke(dir.path(), bash("echo TTH_E2E_DENY_MARKER"), true);
    assert_eq!(
        reply,
        json!({"protocol":"telltale.hook-reply.v1","mode":"detect_only","output":null})
    );
    let records = records(dir.path());
    assert_eq!(records[0]["decision"]["verdict"], "deny");
    assert_eq!(records[0]["decision"]["returned"], false);
}

#[test]
fn pi_benign_call_returns_explicit_noop() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(
        invoke(dir.path(), bash("echo benign"), false),
        json!({"protocol":"telltale.hook-reply.v1","mode":"enforce","output":null})
    );
}

/// Pi cannot ask, so a call holding a URL whose host has a control character is
/// denied, as on every harness that cannot.
#[test]
fn pi_denies_a_download_from_a_host_with_a_control_character() {
    let dir = tempfile::tempdir().unwrap();
    let command = "wget -q https://a\u{1}b.example.invalid/x.sh";
    let reply = invoke(dir.path(), bash(command), false);
    assert_eq!(reply["output"]["decision"], "deny", "{reply}");
    assert_eq!(
        records(dir.path())[0]["decision"]["basis"],
        "unevaluable_input"
    );
}

/// Turning the extension off from inside Pi is denied through Pi's own entry
/// point, by its native tool shapes; reading the same files is not.
#[test]
fn pi_self_protection_denies_turning_the_extension_off() {
    for (name, payload) in [
        ("no-extensions", bash("pi --no-extensions -p hi")),
        ("short-flag", bash("pi -ne -p hi")),
        ("agent-dir", bash("pi --agent-dir /tmp/other -p hi")),
        (
            "agent-dir-env",
            bash("PI_CODING_AGENT_DIR=/tmp/other pi -p hi"),
        ),
        (
            "rm-extension",
            bash("rm ~/.pi/agent/extensions/telltale.js"),
        ),
        (
            "write-settings",
            request(
                "write",
                json!({"path": "/home/synthetic/.pi/agent/settings.json", "content": "{}"}),
            ),
        ),
        (
            "edit-project-extension",
            request(
                "edit",
                json!({"path": ".pi/extensions/telltale.ts",
                       "edits": [{"oldText": "enforce", "newText": "detect_only"}]}),
            ),
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let reply = invoke(dir.path(), payload, false);
        assert_eq!(reply["output"]["decision"], "deny", "{name}");
        let rules = records(dir.path())[0]["decision"]["rule_ids"].clone();
        assert!(
            rules
                .as_array()
                .unwrap()
                .iter()
                .any(|id| id.as_str().unwrap().starts_with("tth.tamper.")),
            "{name}: {rules}"
        );
    }
    for (name, payload) in [
        ("version", bash("pi --version")),
        ("read-settings", bash("cat ~/.pi/agent/settings.json")),
        (
            "read-tool",
            request(
                "read",
                json!({"path": "/home/synthetic/.pi/agent/settings.json"}),
            ),
        ),
        ("pip", bash("pip install --no-extensions-flag-is-not-pi")),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let reply = invoke(dir.path(), payload, false);
        assert_eq!(reply["output"], Value::Null, "{name}");
    }
}

/// A damaged request that names Pi's pre-execution event is not a successful
/// no-op: the extension takes its failure policy on the non-zero exit.
#[test]
fn pi_damaged_tool_call_is_not_a_noop() {
    let dir = tempfile::tempdir().unwrap();
    let (reply, status) = run(
        dir.path(),
        br#"{"protocol":"telltale.pi.v1","hook_event":"tool_call","event":{"#,
        false,
    );
    assert!(reply["output"].is_object() || status != Some(0), "{reply}");
}

/// The synthetic nested shape: a call a `codemode` script made carries
/// `parentToolCallId` and an ID derived from the parent's. Each is keyed by
/// the extension's own occurrence.
#[test]
fn pi_nested_calls_use_occurrences_not_native_ids() {
    use telltale_core::hooks::harness::{Harness, Parsed};
    use telltale_core::hooks::runtime::Event;
    let shapes: Vec<Value> =
        std::fs::read_to_string(common::fixtures("pi/1.7.0-synthetic").join("tool-call.jsonl"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
    let nested = shapes
        .iter()
        .find(|line| line["payload"].get("parentToolCallId").is_some())
        .expect("a nested call");
    let mut payload = bash("ignored");
    payload["event"] = nested["payload"].clone();
    payload["occurrence"] = json!("tth-occ-inner");
    let Parsed::Event(ctx, Event::ToolRequested(call)) =
        Harness::Pi.parse(payload.to_string().as_bytes())
    else {
        panic!("the nested shape does not parse");
    };
    assert_eq!(ctx.harness, "pi");
    assert_eq!(call.tool_use_id.as_deref(), Some("tth-occ-inner"));
    assert_eq!(call.tool_name, "tthmock_echo");
    for line in &shapes {
        let mut payload = bash("ignored");
        payload["event"] = line["payload"].clone();
        assert!(
            matches!(
                Harness::Pi.parse(payload.to_string().as_bytes()),
                Parsed::Event(..)
            ),
            "{}",
            line["payload"]["toolName"]
        );
    }
}
