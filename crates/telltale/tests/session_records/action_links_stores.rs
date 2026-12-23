//! Links into the stores read one session at a time. A record's ordinal there
//! is `seq << 20` plus its place in the row: for OpenCode the content index
//! times 16 plus the stage, for OpenClaw the entry's index.

use super::*;
use crate::openclaw::{self, OTHER as SECOND, SCHEMA, SESSION as FIRST, UNKEYED};
use rusqlite::Connection;
use telltale_core::ResumeToken;
use telltale_schema::event::terminal_session_id;
use telltale_sources::acquisition::TranscriptOrderBudget;

const T0: i64 = 1_775_000_000_000;
const HOUR: i64 = 3_600_000;

/// An OpenCode store; OpenClaw's is [`openclaw::Store`].
struct Store {
    _directory: tempfile::TempDir,
    connection: Connection,
    source: Source,
}

impl Store {
    fn new(schema: &str) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("opencode.db");
        let connection = Connection::open(&path).unwrap();
        connection.execute_batch(schema).unwrap();
        let (client, kind) = (ClientId::OpenCode, SourceKind::Sqlite);
        let source = source(client, "opencode.sqlite", kind, path);
        Self {
            _directory: directory,
            connection,
            source,
        }
    }
}

/// The tool calls of `session`, read two records a page.
fn calls_in(source: &Source, session: &str) -> Vec<(u64, String, String)> {
    let mut options = transcript(None);
    options.session_id = Some(session.to_owned());
    options.max_records = 2;
    calls(source, &options)
}

/// Every action's session, linked call text and rule, in finding order.
fn joined_texts(source: &Source, scan: &SourceScan) -> Vec<(String, Option<String>, String)> {
    scan.action_findings
        .iter()
        .map(|action| {
            let session = action.session_id().unwrap().to_owned();
            let text = action
                .session_record_link()
                .map(|_| joined(action, &calls_in(source, &session)).to_owned());
            (session, text, action.rule_ids().join(","))
        })
        .collect()
}

fn unlinked(scan: &SourceScan, session: &str) -> bool {
    let mut actions = scan
        .action_findings
        .iter()
        .filter(|action| action.session_id() == Some(session))
        .peekable();
    assert!(actions.peek().is_some(), "the session has actions");
    actions.all(|action| action.session_record_link().is_none())
}

const TABLES: &str = "
    create table session_v2 (id text primary key, agent text, model text);
    create table session_message (id text primary key, session_id text not null, type text not null,
      seq integer not null, time_created integer not null, time_updated integer not null,
      data text not null);";

/// The store's own tables and unique index.
fn opencode() -> Store {
    let index =
        "create unique index session_message_session_seq_idx on session_message (session_id, seq);";
    Store::new(&format!("{TABLES}{index}"))
}

impl Store {
    fn message(&self, session: &str, seq: i64, updated: i64, kind: &str, data: &Value) {
        self.connection
            .execute(
                "insert or ignore into session_v2 values (?1, null, null)",
                [session],
            )
            .unwrap();
        self.connection
            .execute(
                "insert or replace into session_message (id, session_id, type, seq, time_created, time_updated, data)
                 values (?1, ?2, ?3, ?4, 0, ?5, ?6)",
                rusqlite::params![format!("msg_{session}_{seq}"), session, kind, seq, updated, data.to_string()],
            )
            .unwrap();
    }

    fn prompt(&self, session: &str, seq: i64) {
        let data = json!({"text":"synthetic prompt","time":{"created":T0}});
        self.message(session, seq, T0, "user", &data);
    }

    fn assistant(&self, session: &str, seq: i64, updated: i64, tools: &[Value]) {
        let mut content = vec![json!({"type":"text","text":"synthetic answer"})];
        content.extend(tools.iter().cloned());
        let data = json!({"agent":"build","model":{"id":"m","providerID":"p"},
            "content":content,"time":{"created":T0}});
        self.message(session, seq, updated, "assistant", &data);
    }
}

/// A requested call, every one created at the same time.
fn running(id: &str, command: &str) -> Value {
    json!({"type":"tool","id":id,"name":"shell","executed":false,"time":{"created":T0},
        "state":{"status":"running","input":{"command":command}}})
}

/// A command the user ran, which has no request.
fn shell(id: &str) -> Value {
    json!({"shellID":id,"command":"echo needle","status":"exited","exit":0,
        "output":{"output":RESULT_MARKER},"time":{"created":T0,"completed":T0 + 1}})
}

/// A call that also reports its execution and its result.
fn settled(id: &str, command: &str) -> Value {
    json!({"type":"tool","id":id,"name":"shell","executed":true,
        "time":{"created":T0,"ran":T0 + 1,"completed":T0 + 2},
        "state":{"status":"completed","input":{"command":command},
            "metadata":{"status":"completed","exit":0},
            "content":[{"type":"text","text":RESULT_MARKER}]}})
}

/// The linked call texts of one rule's actions in one session.
fn texts_of(joins: &[(String, Option<String>, String)], session: &str, rule: &str) -> Vec<String> {
    joins
        .iter()
        .filter(|(found, _, rules)| found == session && rules.contains(rule))
        .map(|(_, text, _)| text.clone().expect("linked"))
        .collect()
}

fn resume(store: &Store, token: &ResumeToken) -> SourceScan {
    let scan = pipeline()
        .scan_source_detailed_resuming(
            &store.source,
            Some(token),
            &DetailedEvaluationOptions::default(),
        )
        .unwrap();
    assert!(scan.failure().is_none());
    scan
}

#[test]
fn opencode_bootstrap_and_resumed_scans_link_the_request_of_every_stage() {
    let store = opencode();
    let old = running("c0", "echo needle old");
    store.assistant("ses_a", 1, T0 - 24 * HOUR, &[old]);
    store.prompt("ses_a", 3);
    let calls = [
        settled("c1", "echo needle one"),
        running("c2", "echo needle twin"),
    ];
    store.assistant("ses_a", 7, T0 + 1, &calls);
    store.assistant("ses_a", 900, T0 + 2, &[running("c3", "echo needle twin")]);
    // Another session reuses both the `seq` and the call id. Its id is
    // reported as a hash, by which the reader finds it.
    store.assistant(MIXED_CASE, 7, T0 + 3, &[running("c1", "echo needle other")]);
    let hashed = terminal_session_id(MIXED_CASE);

    let bootstrap = scan(&store.source);
    let [c0, c1, c2, c3] = [
        ("ses_a", "c0", 1_048_592),
        ("ses_a", "c1", 7_340_048),
        ("ses_a", "c2", 7_340_064),
        ("ses_a", "c3", 943_718_416),
    ];
    let other = (hashed.as_str(), "c1", 7_340_048);
    assert_eq!(
        placed(&store.source, &bootstrap),
        places(&[c0, c1, c2, c3, other])
    );
    let read = |session: &str| {
        let calls = calls_in(&store.source, session);
        calls.iter().map(|call| call.0).collect::<Vec<_>>()
    };
    assert_eq!(read("ses_a"), [c0.2, c1.2, c2.2, c3.2]);
    assert_eq!(read(&hashed), [other.2]);

    // `placed` holds one ordinal per call, so the settled call's execution and
    // result name its request.
    let joins = joined_texts(&store.source, &bootstrap);
    assert!(texts_of(&joins, &hashed, COMMAND)[0].contains("other"));
    let stages = bootstrap
        .action_findings
        .iter()
        .filter(|action| action.session_id() == Some("ses_a") && link(action).ordinal() == c1.2)
        .map(|action| action.stage().as_str())
        .collect::<BTreeSet<_>>();
    assert_eq!(stages.len(), 3, "{stages:?}");
    let twins = actions(&bootstrap, COMMAND)
        .iter()
        .map(|action| link(action))
        .filter(|link| [c2.2, c3.2].contains(&link.ordinal()))
        .map(|link| link.record_key().expect("keyed").to_owned())
        .collect::<BTreeSet<_>>();
    assert_eq!(twins.len(), 1, "equal calls share a key");

    // A persisted token starts inside the session: the oldest call, whose row
    // is as valid as the others, is not read again. A call updated in place
    // keeps its record, and a new row joins.
    let token = bootstrap.resume_token().unwrap().as_str().to_owned();
    let position = format!("resume:v1:opencode.sqlite:session_message:{}:", T0 + 3);
    assert!(token.starts_with(&position));
    let settled_twin = [settled("c3", "echo needle twin")];
    store.assistant("ses_a", 900, T0 + HOUR, &settled_twin);
    store.assistant("ses_a", 901, T0 + HOUR, &[running("c4", "echo needle new")]);
    let resumed = resume(&store, &ResumeToken::parse(&token).unwrap());
    assert_eq!(
        placed(&store.source, &resumed),
        places(&[c1, c2, c3, ("ses_a", "c4", 944_766_992), other])
    );
    let joins = joined_texts(&store.source, &resumed);
    let commands = texts_of(&joins, "ses_a", COMMAND);
    for word in ["one", "twin", "new"] {
        assert!(commands.iter().any(|text| text.contains(word)), "{word}");
    }
    assert!(!commands.iter().any(|text| text.contains("old")));
    assert!(texts_of(&joins, "ses_a", RESULT).len() >= 2, "both results");
}

#[test]
fn an_opencode_call_without_a_request_or_a_proved_order_is_not_linked() {
    // A command the user ran has no request, and so no tool-call record.
    let store = opencode();
    store.message("ses_a", 1, T0, "shell", &shell("c1"));
    store.assistant("ses_b", 1, T0, &[running("c1", "echo needle")]);
    let found = scan(&store.source);
    assert!(unlinked(&found, "ses_a"));
    assert!(!unlinked(&found, "ses_b"));
    let token = found.resume_token().cloned().unwrap();

    // A row with no usable `seq`, older than the resumed selection: only the
    // whole session shows it, and its transcript read fails.
    store.assistant("ses_c", 5, T0 + HOUR, &[running("c1", "echo needle")]);
    store.assistant("ses_b", 5, T0 + HOUR, &[running("c2", "echo needle")]);
    let resume = || resume(&store, &token);
    assert!(!unlinked(&resume(), "ses_c"));
    for seq in ["'x'", "-1", "2.5"] {
        let old = format!(
            "insert into session_message values ('old', 'ses_c', 'user', {seq}, 0, {}, '{{\"text\":\"old\"}}')",
            T0 - HOUR
        );
        store.connection.execute(&old, []).unwrap();
        let resumed = resume();
        assert!(resumed.failure().is_none(), "{seq}");
        assert!(unlinked(&resumed, "ses_c"), "{seq}");
        assert!(!unlinked(&resumed, "ses_b"), "{seq}: other session");
        let delete = "delete from session_message where id = 'old'";
        store.connection.execute(delete, []).unwrap();
    }

    // Without the store's unique index no order is proved, whatever the rows.
    for index in [
        "",
        "create index plain on session_message (session_id, seq);",
        "create unique index other on session_message (session_id, seq, type);",
        "create unique index partial on session_message (session_id, seq) where type = 'assistant';",
    ] {
        let store = Store::new(TABLES);
        store.connection.execute_batch(index).unwrap();
        store.assistant("ses_a", 1, T0, &[running("c1", "echo needle")]);
        assert!(unlinked(&scan(&store.source), "ses_a"), "{index}");
    }
}

/// The reader compares session ids as the column declares, so an index that
/// compares them another way proves nothing about what it reads.
#[test]
fn a_store_that_compares_ids_by_another_collation_is_not_linked() {
    for (column, index, other_seq, linked) in [
        ("", "session_id, seq", 7, true),
        ("", "session_id collate binary, seq", 7, true),
        ("collate nocase", "session_id collate binary, seq", 7, false),
        ("collate rtrim", "session_id collate binary, seq", 7, false),
        ("collate nocase", "session_id, seq", 8, false),
        ("", "session_id collate nocase, seq", 8, false),
    ] {
        let label = format!("{column} ({index})");
        let tables = TABLES.replace("session_id text", &format!("session_id text {column}"));
        let store = Store::new(&tables);
        store
            .connection
            .execute_batch(&format!(
                "create unique index by_seq on session_message ({index});"
            ))
            .unwrap();
        store.assistant("ses_a", 7, T0, &[running("c1", "echo needle one")]);
        store.assistant("ses_A", other_seq, T0, &[running("c1", "echo needle two")]);
        let found = scan(&store.source);
        assert_eq!(found.action_findings.len(), 2, "{label}");
        for action in &found.action_findings {
            assert_eq!(action.session_record_link().is_some(), linked, "{label}");
        }
        if column == "collate nocase" && other_seq == 7 {
            assert!(unnumbered(&store.source, "ses_a"));
        }
    }
    for (column, linked) in [("", true), ("COLLATE NOCASE", false)] {
        let schema = UNKEYED.replacen("NOT NULL", &format!("NOT NULL {column}"), 1);
        let found = scan(&openclaw_call(&schema, 3).source);
        assert_eq!(!unlinked(&found, FIRST), linked, "OpenClaw {column}");
    }
}

/// The reader refuses a row with an entry past the positions it can number,
/// so no call of that row is linked.
#[test]
fn an_opencode_row_with_an_unrepresentable_position_is_not_linked() {
    let store = opencode();
    let mut tools = vec![json!({"type":"reasoning"}); 65_536];
    tools[0] = running("c1", "echo needle one");
    tools.push(running("c2", "echo needle two"));
    store.assistant("ses_a", 7, T0, &tools);
    for (session, seq, id) in [("ses_a", 6, "c0"), ("ses_a", 8, "c3"), ("ses_b", 7, "c1")] {
        store.assistant(session, seq, T0, &[running(id, "echo needle")]);
    }
    let found = scan(&store.source);
    assert_eq!(found.action_findings.len(), 5);
    assert_eq!(
        placed(&store.source, &found),
        places(&[
            ("ses_a", "c0", 6_291_472),
            ("ses_a", "c3", 8_388_624),
            ("ses_b", "c1", 7_340_048),
        ])
    );
    assert!(unnumbered(&store.source, "ses_a"));
}

/// Whether the reader refuses the session because it cannot number a row.
fn unnumbered(source: &Source, session: &str) -> bool {
    let mut options = transcript(None);
    options.session_id = Some(session.to_owned());
    read(source, &options).err() == Some("transcript_order_unavailable")
}

/// An ordinal has room for a `seq` below 2^44.
#[test]
fn a_row_whose_seq_no_ordinal_can_hold_is_not_linked() {
    const LAST: i64 = (1 << 44) - 1;
    for (seq, linked) in [(LAST, true), (LAST + 1, false)] {
        let store = opencode();
        store.assistant("ses_a", seq, T0, &[running("c1", "echo needle")]);
        assert_eq!(!unlinked(&scan(&store.source), "ses_a"), linked, "OpenCode");
        assert_eq!(!unnumbered(&store.source, "ses_a"), linked, "OpenCode");

        // Without the key, with the column's type.
        let store = openclaw_call(&UNKEYED.replace("seq,", "seq INTEGER NOT NULL,"), seq);
        assert_eq!(!unlinked(&scan(&store.source), FIRST), linked, "OpenClaw");
        assert_eq!(!unnumbered(&store.source, FIRST), linked, "OpenClaw");
    }
}

/// Reads that share a budget prove orders only while it lasts; a session
/// whose rows it does not cover to the end has no position.
#[test]
fn reads_of_one_scan_share_the_rows_spent_on_order() {
    let store = opencode();
    for (session, rows) in [("ses_a", 3), ("ses_b", 2)] {
        for seq in 1..=rows {
            store.assistant(session, seq, T0, &[running(&format!("c{seq}"), "echo")]);
        }
    }
    let order = TranscriptOrderBudget::new(9);
    let proved = || {
        let options = acquisition().with_transcript_positions(&order);
        let batch = acquire_source(&store.source, options).unwrap();
        assert!(batch.quarantined.is_empty());
        let sessions = batch.observations.iter().enumerate();
        sessions
            .filter(|(index, _)| batch.transcript_positions.get(*index).is_some())
            .map(|(_, observation)| observation.session_id().unwrap().value().to_owned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
    };
    assert_eq!(proved(), ["ses_a", "ses_b"]);
    assert_eq!(proved(), ["ses_a"], "four rows left");
    assert!(proved().is_empty(), "nothing left");
}

/// A scan that reads a smaller window again has no new row budget: a session
/// its first attempt could prove, but not a second time, has no links.
#[test]
fn a_scan_that_retries_a_smaller_window_keeps_its_row_budget() {
    for (rows, linked) in [(1_000, true), (260_000, false)] {
        let store = opencode();
        store.prompt("ses_a", 1_000_000);
        let token = scan(&store.source).resume_token().cloned().unwrap();
        // Rows older than the resumed selection, so only the proof reads them.
        store
            .connection
            .execute(
                "with recursive row(seq) as (select 0 union all select seq + 1 from row where seq < ?1 - 1)
                 insert into session_message select 'old_' || seq, 'ses_a', 'system', seq, 0, ?2, '{}' from row",
                [rows, T0 - 24 * HOUR],
            )
            .unwrap();
        store.connection.execute_batch("begin").unwrap();
        for call in 0..1_500 {
            let tool = running(&format!("c{call}"), "echo needle");
            store.assistant("ses_a", 2_000_000 + call, T0 + 1 + call, &[tool]);
        }
        store.connection.execute_batch("commit").unwrap();
        let found = resume(&store, &token);
        let cut = found.resume_token().unwrap().as_str().to_owned();
        assert!(cut.contains(":session_message_window:"), "a smaller window");
        assert_eq!(!unlinked(&found, "ses_a"), linked, "{rows}");
    }
}

/// An OpenClaw entry with text and one call per `(id, command)`. Without
/// `entry` the row has no native id.
fn request(entry: Option<&str>, tools: &[(&str, &str)]) -> Value {
    let mut content = vec![json!({"type":"text","text":"synthetic answer"})];
    content.extend(tools.iter().map(|(id, command)| {
        json!({"type":"toolCall","id":id,"name":"exec","arguments":{"command":command}})
    }));
    let mut event = json!({"type":"message","timestamp":"2026-11-29T10:00:01.000Z",
        "message":{"role":"assistant","content":content}});
    if let Some(entry) = entry {
        event["id"] = json!(entry);
    }
    event
}

/// An OpenClaw store with `schema` whose first session has one call at `seq`.
fn openclaw_call(schema: &str, seq: i64) -> openclaw::Store {
    let store = openclaw::Store::new(schema);
    store.event(FIRST, seq, &request(Some("e3"), &[("c1", "echo needle")]));
    store
}

/// The actions below as scanned before links existed. The last two are of rows
/// without a native id, whose identity holds the store-wide row count.
const COORDINATES: [&str; 4] = [
    "obs:v2:sha256:9d76675099b459f91dcfb6befb2ff77537d5ad572d7d38769dc32da12c200150",
    "obs:v2:sha256:6480fe996984252f88dd2f997c8ec833597dd971cab12ec30280c617371b1fbe",
    "obs:v2:sha256:e05df268e88d44896dc7f29cb7aba4398a0dbac6cf73cf5ecd32e5ad7052f605",
    "obs:v2:sha256:f1233282fc0f9369fffaa3bcaa6f26bde28aa480ce908b6093e4803e0c22c144",
];

#[test]
fn openclaw_links_use_the_stored_seq_and_keep_action_identity() {
    let store = openclaw::Store::new(SCHEMA);
    let calls = [("c1", "echo needle one"), ("c2", "echo needle twin")];
    store.event(FIRST, 9, &request(Some("e9"), &calls));
    // A frame that ends after its header: quarantined, not read.
    store.compressed(12);
    store.event(
        FIRST,
        40,
        &json!({"type":"message","id":"e40","timestamp":"2026-11-29T10:00:01.000Z",
            "message":{"role":"toolResult","toolCallId":"c1","toolName":"exec","isError":false,
                "content":[{"type":"text","text":RESULT_MARKER}]}}),
    );
    let twin = [("c3", "echo needle twin")];
    store.event(FIRST, 4_000_000, &request(None, &twin));
    store.event(SECOND, 0, &openclaw::header(SECOND));
    store.event(SECOND, 9, &request(None, &[("c1", "echo needle other")]));

    let scan = scan(&store.source);
    assert_eq!(scan.quarantined().len(), 1);
    // The text entry of a row is its index 0.
    let [one, twin, other_twin, other] = [9_437_185, 9_437_186, 4_194_304_000_001, 9_437_185];
    assert_eq!(
        placed(&store.source, &scan),
        places(&[
            (FIRST, "c1", one),
            (FIRST, "c2", twin),
            (FIRST, "c3", other_twin),
            (SECOND, "c1", other),
        ])
    );
    let first = calls_in(&store.source, FIRST);
    let ordinals = first.iter().map(|call| call.0).collect::<Vec<_>>();
    assert_eq!(ordinals, [one, twin, other_twin]);
    for ((_, _, text), word) in first.iter().zip(["one", "twin", "twin"]) {
        assert!(text.contains(word), "{word}");
    }
    assert_eq!(calls_in(&store.source, SECOND)[0].0, other);
    for action in actions(&scan, COMMAND) {
        let session = action.session_id().unwrap();
        joined(action, &calls_in(&store.source, session));
    }
    // A result is a row of its own.
    let results = actions(&scan, RESULT);
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].session_record_link(), None);

    let coordinates = actions(&scan, COMMAND)
        .iter()
        .map(|action| action.coordinate().as_str())
        .collect::<Vec<_>>();
    assert_eq!(coordinates, COORDINATES);
}

#[test]
fn an_openclaw_session_without_distinct_seqs_is_not_linked() {
    for conflicting in ["9", "'x'", "-1", "2.5", "NULL"] {
        let store = openclaw::Store::new(UNKEYED);
        store.event(SECOND, 0, &openclaw::header(SECOND));
        for session in [FIRST, SECOND] {
            let entry = format!("{session}-e3");
            store.event(session, 3, &request(Some(&entry), &[("c1", "echo needle")]));
        }
        store.event(FIRST, 9, &request(Some("e9"), &[]));
        store.event(FIRST, 10, &request(Some("e10"), &[]));
        let update = format!("UPDATE transcript_events SET seq = {conflicting} WHERE seq = 10");
        store.connection.execute(&update, []).unwrap();
        let scan = scan(&store.source);
        assert!(unlinked(&scan, FIRST), "{conflicting}");
        assert!(!unlinked(&scan, SECOND), "{conflicting}: other session");
    }
}

/// Makes SQLite fail a query as it does when memory runs out, which also ends
/// the read transaction.
mod out_of_memory {
    use std::cell::Cell;
    use std::ffi::{CStr, c_char, c_int};

    use rusqlite::ffi;

    thread_local! {
        static ARGUMENT: Cell<Option<&'static CStr>> = const { Cell::new(None) };
    }

    /// Runs `scan` while SQL `lower(argument)` fails on this thread.
    pub(super) fn in_lower<T>(argument: &'static CStr, scan: impl FnOnce() -> T) -> T {
        static INSTALL: std::sync::Once = std::sync::Once::new();
        // SAFETY: `install` is an extension entry point and is never unloaded.
        INSTALL.call_once(|| unsafe {
            assert_eq!(ffi::sqlite3_auto_extension(Some(install)), ffi::SQLITE_OK);
        });
        ARGUMENT.set(Some(argument));
        let result = scan();
        ARGUMENT.set(None);
        result
    }

    unsafe extern "C" fn install(
        connection: *mut ffi::sqlite3,
        _: *mut *mut c_char,
        _: *const ffi::sqlite3_api_routines,
    ) -> c_int {
        let flags = ffi::SQLITE_UTF8 | ffi::SQLITE_DETERMINISTIC;
        let data = std::ptr::null_mut();
        let name = c"lower".as_ptr();
        // SAFETY: SQLite passes a live connection; the name and the function
        // are static.
        unsafe {
            ffi::sqlite3_create_function_v2(
                connection,
                name,
                1,
                flags,
                data,
                Some(lower),
                None,
                None,
                None,
            )
        }
    }

    unsafe extern "C" fn lower(
        context: *mut ffi::sqlite3_context,
        _: c_int,
        values: *mut *mut ffi::sqlite3_value,
    ) {
        // SAFETY: SQLite passes one value, whose text it ends with a NUL and
        // keeps for this call, and copies the answer.
        unsafe {
            let text = ffi::sqlite3_value_text(*values);
            if text.is_null() {
                return;
            }
            let text = CStr::from_ptr(text.cast());
            if ARGUMENT.get() == Some(text) {
                return ffi::sqlite3_result_error_nomem(context);
            }
            let lower = text.to_bytes().to_ascii_lowercase();
            let length = c_int::try_from(lower.len()).unwrap();
            let copied = ffi::SQLITE_TRANSIENT();
            ffi::sqlite3_result_text(context, lower.as_ptr().cast(), length, copied);
        }
    }
}

/// What a scan delivers besides links: its event kinds, its quarantine and
/// each action's identity.
fn delivered(scan: &SourceScan) -> (Vec<String>, usize, Vec<String>) {
    let events = scan.events.iter().map(|event| event.event_type.clone());
    let actions = scan.action_findings.iter();
    (
        events.collect(),
        scan.quarantined().len(),
        actions
            .map(|action| action.coordinate().as_str().to_owned())
            .collect(),
    )
}

/// `found` lacks the links that `whole` has for `session`, and nothing else.
/// The messages leave the session id out: it names a stored session.
fn assert_only_links_lost(whole: &SourceScan, found: &SourceScan, session: &str) {
    assert!(
        !unlinked(whole, session),
        "the whole scan links the session"
    );
    assert!(unlinked(found, session), "the session is not linked");
    assert_eq!(delivered(found), delivered(whole), "only links differ");
    assert_eq!(
        found.resume_token().map(ResumeToken::as_str),
        whole.resume_token().map(ResumeToken::as_str),
        "the resume token is unchanged"
    );
}

/// SQLite ends the read transaction on some errors. One in the order proof
/// costs the links and not the scan.
#[test]
fn an_error_in_the_order_proof_costs_only_the_links() {
    let opencode = opencode();
    opencode.assistant("ses_a", 7, T0, &[running("c1", "echo needle")]);
    let openclaw = openclaw_call(UNKEYED, 3);
    for (source, session, table) in [
        (&opencode.source, "ses_a", c"session_message"),
        (&openclaw.source, FIRST, c"transcript_events"),
    ] {
        let whole = scan(source);
        let found = out_of_memory::in_lower(table, || scan(source));
        assert_only_links_lost(&whole, &found, session);
    }
}

/// Gives the root page of the index `name` a type that no page has.
fn damage(source: &Source, name: &str) {
    use std::io::{Seek, SeekFrom, Write};
    let offset = "select (rootpage - 1) * page_size from sqlite_master, pragma_page_size \
                  where name = ?1";
    let offset = Connection::open(&source.path)
        .unwrap()
        .query_row(offset, [name], |row| row.get::<_, i64>(0))
        .unwrap();
    let mut file = fs::OpenOptions::new()
        .write(true)
        .open(&source.path)
        .unwrap();
    file.seek(SeekFrom::Start(offset.try_into().unwrap()))
        .unwrap();
    file.write_all(&[0xff]).unwrap();
}

/// SQLite does not end the transaction for a damaged page, but refuses to
/// commit it. Only the order proof reads the index of an OpenCode store.
/// OpenClaw's rows are read through theirs, so there the scan fails, as it
/// does without links.
#[test]
fn a_damaged_index_costs_a_scan_only_what_was_read_through_it() {
    let store = opencode();
    store.assistant("ses_a", 7, T0, &[running("c1", "echo needle")]);
    let whole = scan(&store.source);
    damage(&store.source, "session_message_session_seq_idx");
    assert_only_links_lost(&whole, &scan(&store.source), "ses_a");

    let store = openclaw_call(SCHEMA, 3);
    damage(&store.source, "sqlite_autoindex_transcript_events_1");
    let source = std::slice::from_ref(&store.source);
    let options = DetailedEvaluationOptions::default();
    let scans = pipeline().scan_sources_detailed(source, &options);
    assert!(scans.unwrap()[0].failure().is_some());
}

/// The reader looks for an id that is reported as a hash among the ids of
/// `session_v2`, and for any other in the message rows.
#[test]
fn an_opencode_session_the_reader_does_not_find_is_not_linked() {
    for (session, listed, linked) in [
        (MIXED_CASE, true, true),
        (MIXED_CASE, false, false),
        ("ses_a", false, true),
    ] {
        let store = opencode();
        store.assistant(session, 7, T0, &[running("c1", "echo needle")]);
        if !listed {
            let delete = "delete from session_v2";
            store.connection.execute(delete, []).unwrap();
        }
        let found = scan(&store.source);
        let reported = terminal_session_id(session);
        assert_eq!(!unlinked(&found, &reported), linked, "{session} {listed}");
        let calls = calls_in(&store.source, &reported);
        assert_eq!(calls.len(), usize::from(linked));
    }
}

/// SQLite finds an id by its bytes only through an index that compares bytes.
/// Through any other it would read all of `session_v2` for each session.
#[test]
fn an_opencode_session_is_not_looked_up_under_another_collation() {
    let store = opencode();
    store
        .connection
        .execute_batch(
            "drop table session_v2;
             create table session_v2 (id text collate nocase primary key, agent text, model text);",
        )
        .unwrap();
    store.assistant(MIXED_CASE, 7, T0, &[running("c1", "echo needle")]);
    store.assistant("ses_a", 7, T0, &[running("c1", "echo needle")]);
    let found = scan(&store.source);
    assert!(unlinked(&found, &terminal_session_id(MIXED_CASE)));
    assert!(!unlinked(&found, "ses_a"));
}

/// The reader finds a session that is reported as a hash by walking the
/// stored ids, which stops at the first one over 4 KiB. A session behind such
/// an id has no link, and loses nothing else: its scan is the one with an id
/// of 4 KiB there, whose link the reader returns. That id stands before the
/// session in the order of rows and of ids. It is only listed in OpenCode's
/// `session_v2`; OpenClaw does not read its row, and a scan fails on a row it
/// reads under such an id.
#[test]
fn a_session_the_bounded_lookup_does_not_reach_is_not_linked() {
    let reported = terminal_session_id(MIXED_CASE);
    let mut options = transcript(None);
    options.session_id = Some(reported.clone());
    let within = format!("ses_{}", "a".repeat(4_092));
    let (opencode, openclaw) = behind_an_oversized_id();
    opencode.assistant(MIXED_CASE, 7, T0, &[running("c1", "echo needle")]);
    let call = request(Some("e3"), &[("c1", "echo needle")]);
    openclaw.event(MIXED_CASE, 3, &call);
    for (connection, source, table, column) in [
        (&opencode.connection, &opencode.source, "session_v2", "id"),
        (
            &openclaw.connection,
            &openclaw.source,
            "transcript_events",
            "session_id",
        ),
    ] {
        let found = scan(source);
        let failed = read(source, &options).err();
        assert_eq!(failed, Some("source_limit_exceeded"), "{table}");
        let shorten = format!("update {table} set {column} = ?2 where {column} = ?1");
        connection
            .execute(&shorten, [&oversized_id(), &within])
            .unwrap();
        let whole = scan(source);
        for action in actions(&whole, COMMAND) {
            joined(action, &calls_in(source, &reported));
        }
        assert_only_links_lost(&whole, &found, &reported);
    }
}

/// An id of 4,097 bytes, over the bound of the reader's walk, before
/// [`MIXED_CASE`] in the order of rows and of ids.
fn oversized_id() -> String {
    format!("ses_{}", "a".repeat(4_093))
}

/// A store of each SQLite adapter whose walk stops at [`oversized_id`]: listed
/// in OpenCode's `session_v2`, and a row OpenClaw does not read.
fn behind_an_oversized_id() -> (Store, openclaw::Store) {
    let opencode = opencode();
    let listed = "insert into session_v2 values (?1, null, null)";
    opencode
        .connection
        .execute(listed, [oversized_id()])
        .unwrap();
    let openclaw = openclaw::Store::new(SCHEMA);
    let unread = "INSERT INTO transcript_events (session_id, seq, created_at, event_zstd) \
                  VALUES (?1, 0, 0, x'28b52ffd00')";
    openclaw
        .connection
        .execute(unread, [oversized_id()])
        .unwrap();
    (opencode, openclaw)
}

/// Keys share 64 KiB of argument text, spent in finding order. A session the
/// reader does not reach spends its share as every session with a proved
/// order does, and loses its links only after that, so no later call gains or
/// loses a key by it.
#[test]
fn an_unreached_session_spends_the_key_budget_as_before() {
    // Arguments `bytes` long as canonical JSON, the text a key is taken of.
    let arguments = |id: &str, bytes: usize| {
        let command = format!("echo needle {id}");
        let empty = json!({"command":command,"description":""});
        let filler = "word ".repeat(bytes / 5)[..bytes - empty.to_string().len()].to_owned();
        json!({"command":command,"description":filler})
    };
    let opencode_call = |id: &str, bytes| {
        json!({"type":"tool","id":id,"name":"shell","executed":false,"time":{"created":T0},
            "state":{"status":"running","input":arguments(id, bytes)}})
    };
    let openclaw_call = |id: &str, bytes| {
        let arguments = arguments(id, bytes);
        let call = json!({"type":"toolCall","id":id,"name":"exec","arguments":arguments});
        json!({"type":"message","id":id,"timestamp":"2026-11-29T10:00:01.000Z",
            "message":{"role":"assistant","content":[call]}})
    };
    // 2,000 bytes unreached and 16 x 3,875 reached leave 1,536: too little
    // for 3,000 bytes, enough for the 1,000 after them.
    let reached = || {
        std::iter::repeat_n(3_875, 16)
            .chain([3_000, 1_000])
            .zip(1..)
    };
    let (opencode, openclaw) = behind_an_oversized_id();
    opencode.assistant(MIXED_CASE, 1, T0, &[opencode_call("u1", 2_000)]);
    openclaw.event(MIXED_CASE, 1, &openclaw_call("u1", 2_000));
    for (bytes, seq) in reached() {
        let id = format!("c{seq}");
        opencode.assistant("ses_z", seq, T0, &[opencode_call(&id, bytes)]);
        openclaw.event("ses_z", seq, &openclaw_call(&id, bytes));
    }
    let mut expected = vec![true; 16];
    expected.extend([false, true]);
    for source in [&opencode.source, &openclaw.source] {
        let found = scan(source);
        assert!(unlinked(&found, &terminal_session_id(MIXED_CASE)));
        let reachable = actions(&found, COMMAND)
            .into_iter()
            .filter(|action| action.session_id() == Some("ses_z"))
            .collect::<Vec<_>>();
        let keyed = reachable
            .iter()
            .map(|action| link(action).record_key().is_some())
            .collect::<Vec<_>>();
        assert_eq!(keyed, expected, "{}", source.source_id);
        let calls = calls_in(source, "ses_z");
        for action in reachable
            .iter()
            .filter(|action| link(action).record_key().is_some())
        {
            joined(action, &calls);
        }
    }
}

/// The rows a scan may check for order are spent as before on a session the
/// reader does not reach, so a later session is proved exactly when it was.
/// OpenClaw proves its order without such a budget.
#[test]
fn an_unreached_session_spends_the_order_budget_as_before() {
    let (store, _) = behind_an_oversized_id();
    for seq in 1..=2 {
        let call = running(&format!("u{seq}"), "echo needle");
        store.assistant(MIXED_CASE, seq, T0, &[call]);
    }
    store.assistant("ses_z", 1, T0, &[running("c1", "echo needle")]);
    // Two rows of the unreached session, then one of `ses_z`.
    for (rows, proved) in [(3, false), (4, true)] {
        let order = TranscriptOrderBudget::new(rows);
        let options = acquisition().with_transcript_positions(&order);
        let batch = acquire_source(&store.source, options).unwrap();
        let positioned = batch
            .observations
            .iter()
            .enumerate()
            .any(|(index, observation)| {
                observation.session_id().unwrap().value() == "ses_z"
                    && batch.transcript_positions.get(index).is_some()
            });
        assert_eq!(positioned, proved, "{rows} rows");
    }
}

/// Only the entry that holds a request has its later stages: not the first
/// entry of the next row, even where the two ids are equal once normalized or
/// the next row is another session's with the same `seq`.
#[test]
fn an_opencode_stage_is_not_linked_to_the_request_of_another_row() {
    for [call_row, shell_row] in [
        [("ses_a", "m1", 7), ("ses_a", "m2", 8)],
        [("ses_a", "m\u{e9}", 7), ("ses_a", "me\u{301}", 8)],
        [("ses_a", "m1", 7), ("ses_b", "m2", 7)],
    ] {
        let store = opencode();
        let call = json!({"agent":"build","model":{"id":"m","providerID":"p"},
            "content":[running("c1", "echo needle")],"time":{"created":T0}});
        for ((session, id, seq), kind, data) in [
            (call_row, "assistant", call),
            (shell_row, "shell", shell("c1")),
        ] {
            let sql = "insert into session_message values (?1, ?2, ?3, ?4, 0, ?5, ?6)";
            let row = rusqlite::params![id, session, kind, seq, T0, data.to_string()];
            store.connection.execute(sql, row).unwrap();
        }
        let found = scan(&store.source);
        assert!(found.action_findings.len() > 1);
        for action in &found.action_findings {
            let request = action.stage().as_str() == "requested";
            assert_eq!(
                action.session_record_link().is_some(),
                request,
                "{shell_row:?}: {}",
                action.stage().as_str()
            );
        }
    }
}

/// The reader finds a session by the id an action reports, which is
/// normalized. A stored id that is not has no records under it.
#[test]
fn a_session_stored_under_another_form_of_its_id_is_not_linked() {
    let links = |source: &Source| {
        let found = scan(source).action_findings.into_iter();
        found
            .map(|action| action.session_record_link().is_some())
            .collect::<Vec<_>>()
    };
    let store = opencode();
    for (session, linked) in [("ses_\u{e9}", true), ("ses_e\u{301}", false)] {
        store.assistant(session, 7, T0, &[running("c1", "echo needle")]);
        assert_eq!(links(&store.source), [linked], "OpenCode");
        let delete = "delete from session_message";
        store.connection.execute(delete, []).unwrap();

        let store = openclaw::Store::new(UNKEYED);
        store.event(session, 0, &openclaw::header(session));
        store.event(session, 3, &request(Some("e3"), &[("c1", "echo needle")]));
        assert_eq!(links(&store.source), [linked], "OpenClaw");
    }
}

/// Moves every assistant message's inline content to `session_part` rows, the
/// shape OpenCode writes from v2.4.0.
fn move_to_parts(store: &Store) {
    store
        .connection
        .execute_batch(
            "create table session_part (message_id text not null, session_id text not null,
               ordinal integer not null, type text not null, call_id text, time_created integer not null,
               time_updated integer not null, data text not null, primary key (message_id, ordinal));
             insert into session_part select m.id, m.session_id, e.key, json_extract(e.value, '$.type'),
               json_extract(e.value, '$.id'), m.time_updated, m.time_updated, e.value
               from session_message m, json_each(m.data, '$.content') e where m.type = 'assistant';
             update session_message set data = json_set(data, '$.content', json('[]'))
               where type = 'assistant';",
        )
        .unwrap();
}

/// Transcripts, record keys, cursors and action links do not depend on which
/// shape holds the content.
#[test]
fn opencode_parts_give_the_same_records_and_links_as_inline_content() {
    let store = opencode();
    store.prompt("ses_a", 1);
    store.assistant(
        "ses_a",
        2,
        T0 + 2,
        &[
            settled("c1", "echo needle one"),
            running("c2", "echo needle two"),
        ],
    );
    store.assistant("ses_b", 1, T0 + 3, &[running("c1", "echo needle other")]);
    let records = || {
        let mut options = transcript(None);
        options.session_id = Some("ses_a".to_owned());
        options.content = SessionRecordContent::all();
        let page = read(&store.source, &options).unwrap();
        assert!(page.records().len() >= 5);
        format!("{:?}", page.records())
    };
    let links = |found: &SourceScan| {
        found
            .action_findings
            .iter()
            .map(|action| (action.stage().as_str(), format!("{:?}", link(action))))
            .collect::<Vec<_>>()
    };
    let inline = (records(), scan(&store.source));
    move_to_parts(&store);
    let parts = (records(), scan(&store.source));
    assert_eq!(parts.0, inline.0);
    assert!(!links(&inline.1).is_empty());
    assert_eq!(links(&parts.1), links(&inline.1));
    assert_eq!(
        joined_texts(&store.source, &parts.1),
        joined_texts(&store.source, &inline.1)
    );
}
