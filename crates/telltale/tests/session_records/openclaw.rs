//! The OpenClaw agent store (`openclaw.sqlite`): synthetic stores with the
//! `transcript_events` columns of openclaw/openclaw v2026.10.2, read one
//! session at a time in `seq` order.

use super::*;
use rusqlite::Connection;

pub(super) const SESSION: &str = "0b5d6c1e-0000-7000-8000-000000000001";
pub(super) const OTHER: &str = "0b5d6c1e-0000-7000-8000-000000000002";
pub(super) const SCHEMA: &str = "CREATE TABLE transcript_events (session_id TEXT NOT NULL, \
    seq INTEGER NOT NULL, event_json TEXT, created_at INTEGER NOT NULL, event_zstd BLOB, \
    event_utf8_bytes INTEGER, navigation_json TEXT, PRIMARY KEY (session_id, seq)) STRICT;";
/// The same columns without the key, so a session can repeat a `seq`.
pub(super) const UNKEYED: &str = "CREATE TABLE transcript_events (session_id TEXT NOT NULL, \
    seq, event_json TEXT, created_at INTEGER NOT NULL, event_zstd BLOB);";

pub(super) struct Store {
    _directory: tempfile::TempDir,
    pub(super) connection: Connection,
    pub(super) source: Source,
}

impl Store {
    /// A store with `schema` and the header of [`SESSION`].
    pub(super) fn new(schema: &str) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("openclaw-agent.sqlite");
        let connection = Connection::open(&path).unwrap();
        connection.execute_batch(schema).unwrap();
        let store = Self {
            source: super::source(
                ClientId::OpenClaw,
                "openclaw.sqlite",
                SourceKind::Sqlite,
                path,
            ),
            _directory: directory,
            connection,
        };
        store.event(SESSION, 0, &header(SESSION));
        store
    }

    pub(super) fn event(&self, session: &str, seq: i64, event: &Value) {
        self.connection
            .execute(
                "INSERT INTO transcript_events (session_id, seq, event_json, created_at) \
                 VALUES (?1, ?2, ?3, 0)",
                rusqlite::params![session, seq, event.to_string()],
            )
            .unwrap();
    }

    /// A row whose zstd frame ends after its header, so it is not decoded.
    pub(super) fn compressed(&self, seq: i64) {
        self.connection
            .execute(
                "INSERT INTO transcript_events (session_id, seq, created_at, event_zstd) \
                 VALUES (?1, ?2, 0, x'28b52ffd00')",
                rusqlite::params![SESSION, seq],
            )
            .unwrap();
    }

    fn user(&self, seq: i64, text: &str) {
        self.event(
            SESSION,
            seq,
            &entry(seq, json!({"role":"user","content":text,"timestamp":seq})),
        );
    }

    fn tool(&self, seq: i64) {
        self.event(
            SESSION,
            seq,
            &entry(
                seq,
                json!({"role":"assistant","content":[
                    {"type":"text","text":"synthetic answer"},
                    {"type":"toolCall","id":format!("call-{seq}"),"name":"exec",
                     "arguments":{"command":"echo synthetic"}}],
                    "provider":"synthetic-provider","model":"synthetic-model","timestamp":seq}),
            ),
        );
        self.event(
            SESSION,
            seq + 1,
            &entry(
                seq + 1,
                json!({"role":"toolResult","toolCallId":format!("call-{seq}"),"toolName":"exec",
                    "content":[{"type":"text","text":RESULT_MARKER}],"isError":false,
                    "timestamp":seq + 1}),
            ),
        );
    }
}

pub(super) fn header(session: &str) -> Value {
    json!({"type":"session","version":3,"id":session,
        "timestamp":"2026-11-29T10:00:00.000Z","cwd":"/synthetic/project"})
}

fn entry(seq: i64, message: Value) -> Value {
    json!({"type":"message","id":format!("e{seq}"),"parentId":null,
        "timestamp":"2026-11-29T10:00:01.000Z","message":message})
}

fn options() -> SessionRecordOptions {
    let mut value = transcript(None);
    value.session_id = Some(SESSION.to_owned());
    value
}

fn texts(page: &SessionRecordPage) -> Vec<&str> {
    page.records().iter().map(|record| record.text()).collect()
}

fn after(options: &SessionRecordOptions, page: &SessionRecordPage) -> SessionRecordOptions {
    let mut value = options.clone();
    value.after_ordinal = page.next_after_ordinal();
    value.after_record_key = page.next_after_record_key().map(str::to_owned);
    value
}

#[test]
fn openclaw_reads_a_session_in_seq_order_with_redaction_and_opt_in_results() {
    let store = Store::new(SCHEMA);
    store.user(1, &format!("deploy with token {}", secret()));
    store.tool(2);
    let page = read(&store.source, &options()).unwrap();
    assert!(!page.has_more());
    assert_eq!(
        kinds(&page),
        [
            SessionRecordKind::UserMessage,
            SessionRecordKind::AssistantMessage,
            SessionRecordKind::ToolCall
        ]
    );
    assert!(!page.records()[0].text().contains(SECRET_TAIL), "secret");
    assert_eq!(page.records()[2].tool_name(), Some("exec"));
    assert!(
        page.records()
            .iter()
            .all(|r| r.session_id() == Some(SESSION) && !r.text().contains(RESULT_MARKER))
    );
    assert_eq!(page.quarantined_units(), 0);

    let mut all = options();
    all.content = SessionRecordContent::all();
    let page = read(&store.source, &all).unwrap();
    assert_eq!(
        kinds(&page).last(),
        Some(&SessionRecordKind::ToolResult),
        "results"
    );
    assert!(
        page.records()
            .last()
            .unwrap()
            .text()
            .contains(RESULT_MARKER)
    );

    let unnamed = transcript(None);
    assert_eq!(
        read(&store.source, &unnamed).err(),
        Some("transcript_session_required")
    );
}

/// The text form of [`tool_call_text`]: the JSON of the call's arguments.
#[test]
fn openclaw_tool_call_text_is_the_reported_arguments() {
    let store = Store::new(SCHEMA);
    store.tool(1);
    let changed = store
        .connection
        .execute(
            "UPDATE transcript_events SET event_json = replace(event_json, ?1, ?2) \
             WHERE instr(event_json, ?1)",
            [tool_call_text::CASE_ARGUMENTS, &tool_call_text::reported()],
        )
        .unwrap();
    assert_eq!(changed, 1, "arguments in row");
    let page = read(&store.source, &options()).unwrap();
    tool_call_text::check_calls(&page, &[tool_call_text::CANONICAL], "openclaw.sqlite");
}

#[test]
fn openclaw_pages_across_windows_with_stable_cursors() {
    let store = Store::new(SCHEMA);
    for seq in 1..=600 {
        store.user(seq, &format!("synthetic prompt {seq}"));
    }
    let mut cursor = options();
    cursor.max_records = 100;
    let mut seen = Vec::new();
    let mut ordinals = Vec::new();
    loop {
        let page = read(&store.source, &cursor).unwrap();
        for record in page.records() {
            ordinals.push(record.ordinal());
            seen.push(record.text().to_owned());
        }
        let more = page.has_more();
        cursor = after(&cursor, &page);
        if !more {
            break;
        }
    }
    let expected: Vec<String> = (1..=600)
        .map(|seq| format!("synthetic prompt {seq}"))
        .collect();
    assert_eq!(seen, expected);
    assert!(ordinals.windows(2).all(|pair| pair[0] < pair[1]), "order");

    // Appending keeps ordinals and keys; the last cursor resumes.
    let before = read(&store.source, &options()).unwrap();
    store.user(601, "synthetic appended");
    assert_eq!(before, read(&store.source, &options()).unwrap());
    let tail = read(&store.source, &cursor).unwrap();
    assert_eq!(texts(&tail).last(), Some(&"synthetic appended"));

    // Rewriting or removing the cursor row fails closed.
    let mut first = options();
    first.max_records = 1;
    let page = read(&store.source, &first).unwrap();
    let keyed = after(&first, &page);
    assert_eq!(
        texts(&read(&store.source, &keyed).unwrap()),
        ["synthetic prompt 2"]
    );
    store
        .connection
        .execute(
            "UPDATE transcript_events SET event_json = ?1 WHERE seq = 1",
            [entry(
                1,
                json!({"role":"user","content":"rewritten","timestamp":1}),
            )
            .to_string()],
        )
        .unwrap();
    assert_eq!(
        read(&store.source, &keyed).err(),
        Some(SESSION_RECORD_CURSOR_CHANGED)
    );
    store
        .connection
        .execute("DELETE FROM transcript_events WHERE seq = 1", [])
        .unwrap();
    assert_eq!(
        read(&store.source, &keyed).err(),
        Some(SESSION_RECORD_CURSOR_CHANGED)
    );
}

#[test]
fn openclaw_compressed_rows_are_counted_and_shift_no_ordinal() {
    let store = Store::new(SCHEMA);
    store.user(1, "before");
    store.compressed(2);
    store.user(3, "after");
    let page = read(&store.source, &options()).unwrap();
    assert_eq!(texts(&page), ["before", "after"]);
    assert_eq!(page.quarantined_units(), 1);

    // Ordinals match a store where that row was never written.
    let plain = Store::new(SCHEMA);
    plain.user(1, "before");
    plain.user(3, "after");
    assert_eq!(
        page.records(),
        read(&plain.source, &options()).unwrap().records()
    );

    // A cursor before the compressed row resumes across it.
    let mut first = options();
    first.max_records = 1;
    let head = read(&store.source, &first).unwrap();
    let tail = read(&store.source, &after(&first, &head)).unwrap();
    assert_eq!(texts(&tail), ["after"]);
    assert_eq!(tail.quarantined_units(), 1);
}

#[test]
fn openclaw_session_filter_and_missing_session() {
    let store = Store::new(SCHEMA);
    store.user(1, "mine");
    store.event(OTHER, 0, &header(OTHER));
    store.event(
        OTHER,
        1,
        &entry(1, json!({"role":"user","content":"theirs","timestamp":1})),
    );
    assert_eq!(texts(&read(&store.source, &options()).unwrap()), ["mine"]);
    let mut other = options();
    other.session_id = Some(OTHER.to_owned());
    let page = read(&store.source, &other).unwrap();
    assert_eq!(texts(&page), ["theirs"]);
    assert_eq!(page.records()[0].session_id(), Some(OTHER));

    let mut missing = options();
    missing.session_id = Some("0b5d6c1e-0000-7000-8000-00000000ffff".to_owned());
    let page = read(&store.source, &missing).unwrap();
    assert!(page.records().is_empty() && !page.has_more());
}

#[test]
fn an_openclaw_session_is_found_by_its_raw_and_its_reported_id() {
    let store = Store::new(SCHEMA);
    check_a_session_stored_under_a_reported_id(&store.source, |session, text| {
        store.event(session, 0, &header(session));
        let prompt = json!({"role":"user","content":text,"timestamp":1});
        store.event(session, 1, &entry(1, prompt));
    });
}

#[test]
fn openclaw_without_a_stable_order_fails_closed() {
    let store = Store::new(UNKEYED);
    store.user(1, "synthetic prompt");
    store.user(1, "synthetic repeat");
    assert_eq!(
        read(&store.source, &options()).err(),
        Some("transcript_order_unavailable")
    );

    let store = Store::new(UNKEYED);
    store.user(1, "synthetic prompt");
    store
        .connection
        .execute("UPDATE transcript_events SET seq = 'x' WHERE seq = 1", [])
        .unwrap();
    assert_eq!(
        read(&store.source, &options()).err(),
        Some("transcript_order_unavailable")
    );
}

#[test]
fn openclaw_rows_are_read_within_the_source_budget() {
    let store = Store::new(SCHEMA);
    for seq in 1..=3 {
        store.user(
            seq,
            &format!("synthetic prompt {seq} {}", "word ".repeat(120)),
        );
    }
    // Each row fits the budget alone; every read moves on.
    let mut cursor = options();
    cursor.max_source_bytes = 1_000;
    let mut seen = Vec::new();
    for _ in 0..8 {
        let page = read(&store.source, &cursor).unwrap();
        seen.extend(page.records().iter().map(|record| record.ordinal()));
        if !page.has_more() {
            break;
        }
        let next = page.next_after_ordinal().expect("continuation");
        assert!(
            cursor.after_ordinal.is_none_or(|previous| next > previous),
            "progress"
        );
        cursor.after_ordinal = Some(next);
        cursor.after_record_key = None;
    }
    assert_eq!(seen.len(), 3, "each row read once");

    // A row larger than the whole budget cannot be read.
    let mut tight = options();
    tight.max_source_bytes = 64;
    assert_eq!(
        read(&store.source, &tight).err(),
        Some("source_limit_exceeded")
    );
}

#[test]
fn openclaw_full_transcript_reads_whole_text_with_the_same_keys() {
    let store = Store::new(SCHEMA);
    store.user(1, &long_text("openclaw"));
    store.tool(2);
    let mut full = SessionRecordOptions::full_transcript();
    full.session_id = Some(SESSION.to_owned());
    let page = read(&store.source, &full).unwrap();
    assert_eq!(
        kinds(&page),
        [
            SessionRecordKind::UserMessage,
            SessionRecordKind::AssistantMessage,
            SessionRecordKind::ToolCall
        ]
    );
    super::opencode::check_long_record(&page.records()[0], "openclaw");
    let bounded = read(&store.source, &options()).unwrap();
    assert!(bounded.records()[0].truncated(), "bounded cut");
    assert_eq!(
        bounded.records()[0].record_key(),
        page.records()[0].record_key(),
        "key independent of the text mode"
    );

    store.user(4, "synthetic appended");
    let tail = read(&store.source, &after(&full, &page)).unwrap();
    assert_eq!(texts(&tail), ["synthetic appended"]);
}

#[cfg(unix)]
#[test]
fn openclaw_store_under_a_root_is_checked_and_a_linked_root_is_read() {
    let store = Store::new(SCHEMA);
    store.user(1, "synthetic prompt");
    let (_alias, root) = linked_root(&store.source.path);
    let mut under_root = options();
    under_root.root = Some(root.clone().into());
    let source = Source {
        path: root.join("openclaw-agent.sqlite"),
        ..store.source.clone()
    };
    assert_eq!(
        texts(&read(&source, &under_root).unwrap()),
        ["synthetic prompt"]
    );

    // A store that is a link below the root is refused.
    let link = root.join("linked-agent.sqlite");
    std::os::unix::fs::symlink(&store.source.path, &link).unwrap();
    let linked = Source {
        path: link,
        ..store.source.clone()
    };
    assert_eq!(read(&linked, &under_root).err(), Some("non_regular_source"));

    // So is a store reached through a directory link below the root.
    let directory = root.join("linked-directory");
    std::os::unix::fs::symlink(store.source.path.parent().unwrap(), &directory).unwrap();
    let through = Source {
        path: directory.join("openclaw-agent.sqlite"),
        ..store.source.clone()
    };
    assert_eq!(
        read(&through, &under_root).err(),
        Some("non_regular_source")
    );
}

/// OpenClaw stores who a user-role message came from.
#[test]
fn openclaw_provenance_marks_messages_the_user_did_not_write() {
    use telltale_core::SessionRecordInjection::Marked;
    let store = Store::new(SCHEMA);
    let kinds = [
        ("external_user", None),
        ("inter_session", Some(Marked)),
        ("internal_system", Some(Marked)),
        ("synthetic_unknown", None),
    ];
    for (seq, (kind, _)) in (1..).zip(kinds) {
        let message = json!({"role":"user","content":"Synthetic text.","timestamp":seq,
            "provenance":{"kind":kind}});
        store.event(SESSION, seq, &entry(seq, message));
    }
    store.user(5, "[Inter-session message] typed by the user");
    let page = read(&store.source, &options()).unwrap();
    let labels: Vec<_> = page.records().iter().map(|r| r.injected()).collect();
    let expected = kinds.iter().map(|(_, label)| *label).chain([None]);
    assert_eq!(labels, expected.collect::<Vec<_>>());
}
