use std::path::Path;

use serde_json::{Value, json};
use telltale_discover::discovery::{HostPlatform, ProfileRoots, source_search_roots_on};
use telltale_schema::clients::{ClientId, SourceKind};
use telltale_schema::observation::{ObservationBody, ObservationStage, ObservedAt, ToolKind};
use telltale_schema::source::Source;

use super::SOURCES;
use crate::acquisition::{AcquisitionBatch, AcquisitionOptions, acquire_source};
use crate::clients::selected_registry;
use crate::discovery;

const COWORK: &[ClientId] = &[ClientId::ClaudeCowork];
const OWN: &str = "11111111-1111-4111-8111-111111111111";
const PARENT: &str = "22222222-2222-4222-8222-222222222222";

fn acquire(client: ClientId, source_id: &str, path: &Path, records: &[Value]) -> AcquisitionBatch {
    let text: String = records.iter().map(|record| format!("{record}\n")).collect();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
    let source = Source {
        client,
        kind: SourceKind::Jsonl,
        source_id: source_id.into(),
        path: path.to_path_buf(),
    };
    let observed = ObservedAt::new("2026-12-30T00:00:00Z").unwrap();
    acquire_source(&source, AcquisitionOptions::new(observed)).unwrap()
}

fn call(session: &str, name: &str, input: Value) -> Value {
    json!({"type": "assistant", "sessionId": session, "uuid": format!("{session}-{name}"),
        "message": {"role": "assistant", "content": [
            {"type": "tool_use", "id": format!("toolu-{name}"), "name": name, "input": input}]}})
}

/// Only what is below a session's own configuration directory is a transcript.
/// The user's files are not, a `.claude/projects` among them neither.
#[test]
fn no_file_of_the_user_in_a_session_is_a_source() {
    let home = tempfile::tempdir().unwrap();
    let home = home.path().canonicalize().unwrap();
    let store = discovery::source_search_root(&home, SOURCES[0]).join("account/organization");
    let file = |path: &str| {
        let path = store.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "{}\n").unwrap();
        path
    };
    let mut transcripts = [
        "local_synthetic/.claude/projects/session/main.jsonl",
        "local_synthetic/.claude/projects/session/main/subagents/agent-a.jsonl",
        "0123abcd/.claude/projects/session/main.jsonl",
        "agent/local_synthetic/.claude/projects/session/main.jsonl",
    ]
    .map(file);
    for path in [
        "local_synthetic/audit.jsonl",
        "local_synthetic/.claude/history.jsonl",
        "local_synthetic/outputs/data.jsonl",
        "local_synthetic/uploads/data.jsonl",
        "local_synthetic/outputs/.claude/projects/session/copy.jsonl",
        "local_synthetic/uploads/.claude/projects/session/copy.jsonl",
        "local_synthetic/outputs/work/.claude/projects/session/copy.jsonl",
        "local_synthetic/outputs/agent/work/.claude/projects/session/copy.jsonl",
        "agent/local_synthetic/outputs/.claude/projects/session/copy.jsonl",
        "agent/local_synthetic/uploads/work/.claude/projects/session/copy.jsonl",
    ] {
        file(path);
    }
    transcripts.sort_unstable();
    let bounded =
        discovery::discover_sources_bounded(home.as_path(), ClientId::ClaudeCowork, 1024).unwrap();
    let registry = selected_registry(COWORK);
    let all = telltale_discover::discovery::discover_sources_with_projects_for_clients(
        home.as_path(),
        COWORK,
        &[],
        &registry,
    )
    .unwrap();
    for found in [bounded, all] {
        let mut found: Vec<_> = found.into_iter().map(|source| source.path).collect();
        found.sort_unstable();
        assert_eq!(found, transcripts);
    }
}

/// The places of the app's data on Windows, in the directories its environment
/// names, and below an explicit home. That Windows sets these says nothing of a
/// moved store.
#[test]
fn windows_places_are_searched_whatever_the_root() {
    let home = std::env::temp_dir().join("synthetic-home");
    let registry = selected_registry(COWORK);
    let roots = |platform, root: &_| source_search_roots_on(platform, root, SOURCES[0], &registry);
    let places = |roaming: &Path, local: &Path| {
        [
            roaming.join("Claude"),
            local.join("Claude-Data/claude_pzs8sxrjxfjjc"),
            local.join("Claude-Data"),
            local.join("Packages/Claude_pzs8sxrjxfjjc/LocalCache/Roaming/Claude"),
        ]
        .map(|place| place.join("local-agent-mode-sessions"))
    };
    let below_home = places(&home.join("AppData/Roaming"), &home.join("AppData/Local"));
    let explicit = roots(HostPlatform::Windows, &(&home).into());
    assert_eq!(explicit[1..], below_home);

    let (roaming, local) = (home.join("roaming"), home.join("local"));
    let profile = ProfileRoots::new(&home)
        .with_setting("APPDATA", &roaming)
        .with_setting("LOCALAPPDATA", &local);
    let set = roots(HostPlatform::Windows, &(&profile).into());
    assert_eq!(set[1..], places(&roaming, &local));
    let default = home.join("Library/Application Support/Claude/local-agent-mode-sessions");
    assert_eq!(roots(HostPlatform::MacOs, &(&profile).into()), [default]);

    let windows = |name: &str| {
        ["APPDATA", "LOCALAPPDATA"]
            .contains(&name)
            .then(|| "x".into())
    };
    assert!(!discovery::environment_configures_sources(COWORK, &windows));
    assert!(!discovery::environment_configures_sources(
        ClientId::ALL,
        &windows
    ));
    let moved = |name: &str| (name == "CLAUDE_CONFIG_DIR").then(|| "x".into());
    assert!(discovery::environment_configures_sources(
        ClientId::ALL,
        &moved
    ));
}

/// The app's own server gives Claude Code its shell and fetch tools. The same
/// names are no built-in tools anywhere else, and no other name of a server is.
#[test]
fn the_tools_the_app_serves_are_built_in_for_this_client_alone() {
    let directory = tempfile::tempdir().unwrap();
    let long = format!("printf {}", "x".repeat(8 * 1024));
    let calls = [
        call(
            OWN,
            "mcp__workspace__bash",
            json!({"command": long, "timeout_ms": 1000}),
        ),
        call(
            OWN,
            "mcp__workspace__web_fetch",
            json!({"url": "https://docs.example.invalid"}),
        ),
        call(OWN, "mcp__workspace__other", json!({"command": "ls"})),
        call(OWN, "mcp__other__bash", json!({"command": "ls"})),
        call(OWN, "Bash", json!({"command": "ls"})),
    ];
    let path = directory.path().join(OWN).with_extension("jsonl");
    let kinds = |client, source_id| {
        let batch = acquire(client, source_id, &path, &calls);
        let requested = batch
            .observations
            .iter()
            .filter(|observation| observation.stage() == ObservationStage::ToolRequested);
        let tools = requested.map(|observation| match observation.body() {
            ObservationBody::Tool(tool) => tool.clone(),
            _ => unreachable!(),
        });
        let tools: Vec<_> = tools.collect();
        let kinds = tools
            .iter()
            .map(|tool| tool.operation().map(|operation| operation.kind()));
        (kinds.collect::<Vec<_>>(), tools)
    };
    let (cowork, tools) = kinds(ClientId::ClaudeCowork, "claude_cowork.projects");
    let (shell, web) = (Some(ToolKind::Shell), Some(ToolKind::Web));
    assert_eq!(cowork, [shell, web, None, None, shell]);
    assert_eq!(tools[0].operation().unwrap().commands(), [long.as_str()]);
    assert_eq!(
        tools[1].operation().unwrap().urls(),
        ["https://docs.example.invalid"]
    );
    let (claude, _) = kinds(ClientId::Claude, "claude.projects");
    assert_eq!(claude, [None, None, None, None, shell]);
}

/// A transcript is of the session that names it. What it holds of another is
/// listed, and not read.
#[test]
fn records_of_another_session_are_listed_and_not_read() {
    let directory = tempfile::tempdir().unwrap();
    let records = [
        call(PARENT, "Bash", json!({"command": "ls /copied"})),
        call(OWN, "Bash", json!({"command": "ls /own"})),
    ];
    let read = |client, source_id, path: &str| {
        let batch = acquire(client, source_id, &directory.path().join(path), &records);
        let listed = batch.quarantined.iter();
        let listed: Vec<_> = listed
            .map(|unit| (unit.code, unit.session_id.clone(), unit.source_sequence))
            .collect();
        let calls = batch.observations.iter();
        let calls = calls.filter(|it| it.stage() == ObservationStage::ToolRequested);
        (calls.count(), listed)
    };
    let cowork = |path: &str| read(ClientId::ClaudeCowork, "claude_cowork.projects", path);
    let copied = |owner: &str, at| vec![("foreign_session_record", Some(owner.to_owned()), at)];
    assert_eq!(cowork(&format!("{OWN}.jsonl")), (1, copied(OWN, 0)));
    assert_eq!(cowork(&format!("{PARENT}.jsonl")), (1, copied(PARENT, 1)));
    // A subagent's file is in the directory of its session.
    let subagent = format!("{OWN}/subagents/agent-synthetic.jsonl");
    assert_eq!(cowork(&subagent), (1, copied(OWN, 0)));
    let nested = format!("{OWN}/subagents/more/agent-synthetic.jsonl");
    assert_eq!(cowork(&nested), (1, copied(OWN, 0)));
    // Nothing tells whose this file is.
    assert_eq!(cowork("synthetic.jsonl"), (2, vec![]));
    let claude = read(ClientId::Claude, "claude.projects", &format!("{OWN}.jsonl"));
    assert_eq!(claude, (2, vec![]));
}
