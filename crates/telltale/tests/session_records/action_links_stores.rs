//! Links into the stores read one session at a time. A record's ordinal there
//! is `seq << 20` plus its place in the row: for OpenCode the content index
//! times 16 plus the stage, for OpenClaw the entry's index.

use super::*;
use rusqlite::Connection;
use telltale_core::ResumeToken;
use telltale_schema::event::terminal_session_id;
use telltale_sources::acquisition::TranscriptOrderBudget;

const T0: i64 = 1_775_000_000_000;
const HOUR: i64 = 3_600_000;

struct Store {
    _directory: tempfile::TempDir,
    connection: Connection,
    source: Source,
}

impl Store {
    fn new(client: ClientId, schema: &str) -> Self {
        let (source_id, file) = match client {
            ClientId::OpenCode => ("opencode.sqlite", "opencode.db"),
            _ => ("openclaw.sqlite", "openclaw-agent.sqlite"),
        };
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(file);
        let connection = Connection::open(&path).unwrap();
        connection.execute_batch(schema).unwrap();
        Self {
            source: source(client, source_id, SourceKind::Sqlite, path),
            _directory: directory,
            connection,
        }
    }

    fn calls(&self, session: &str) -> Vec<(u64, String, String)> {
        let mut options = transcript(None);
        options.session_id = Some(session.to_owned());
        options.max_records = 2;
        calls(&self.source, &options)
    }

    /// Every action's session, linked call text and rule, in finding order.
    fn joins(&self, scan: &SourceScan) -> Vec<(String, Option<String>, String)> {
        scan.action_findings
            .iter()
            .map(|action| {
                let session = action.session_id().unwrap().to_owned();
                let text = action
                    .session_record_link()
                    .map(|_| joined(action, &self.calls(&session)).to_owned());
                (session, text, action.rule_ids().join(","))
            })
            .collect()
    }
}

fn unlinked(scan: &SourceScan, session: &str) -> bool {
    let mut actions = scan
        .action_findings
        .iter()
        .filter(|action| action.session_id() == Some(session))
        .peekable();
    assert!(actions.peek().is_some(), "{session}: actions");
    actions.all(|action| action.session_record_link().is_none())
}

const TABLES: &str = "
    create table session_v2 (id text primary key, agent text, model text);
    create table session_message (id text primary key, session_id text not null, type text not null,
      seq integer not null, time_created integer not null, time_updated integer not null,
      data text not null);";

/// The store's own tables and unique index.
fn opencode() -> Store {
    let store = Store::new(ClientId::OpenCode, TABLES);
    store
        .connection
        .execute_batch(
            "create unique index session_message_session_seq_idx on session_message (session_id, seq);",
        )
        .unwrap();
    store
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
    store.assistant(
        "ses_a",
        7,
        T0 + 1,
        &[
            settled("c1", "echo needle one"),
            running("c2", "echo needle twin"),
        ],
    );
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
        let calls = store.calls(session);
        calls.iter().map(|call| call.0).collect::<Vec<_>>()
    };
    assert_eq!(read("ses_a"), [c0.2, c1.2, c2.2, c3.2]);
    assert_eq!(read(&hashed), [other.2]);

    // `placed` holds one ordinal per call, so the settled call's execution and
    // result name its request.
    let joins = store.joins(&bootstrap);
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
    store.assistant(
        "ses_a",
        900,
        T0 + HOUR,
        &[settled("c3", "echo needle twin")],
    );
    store.assistant("ses_a", 901, T0 + HOUR, &[running("c4", "echo needle new")]);
    let resumed = resume(&store, &ResumeToken::parse(&token).unwrap());
    assert_eq!(
        placed(&store.source, &resumed),
        places(&[c1, c2, c3, ("ses_a", "c4", 944_766_992), other])
    );
    let joins = store.joins(&resumed);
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
    store.message(
        "ses_a",
        1,
        T0,
        "shell",
        &json!({"shellID":"c1","command":"echo needle","status":"exited","exit":0,
            "output":{"output":RESULT_MARKER},"time":{"created":T0,"completed":T0 + 1}}),
    );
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
        store
            .connection
            .execute(
                &format!(
                    "insert into session_message values ('old', 'ses_c', 'user', {seq}, 0, {}, '{{\"text\":\"old\"}}')",
                    T0 - HOUR
                ),
                [],
            )
            .unwrap();
        let resumed = resume();
        assert!(resumed.failure().is_none(), "{seq}");
        assert!(unlinked(&resumed, "ses_c"), "{seq}");
        assert!(!unlinked(&resumed, "ses_b"), "{seq}: other session");
        store
            .connection
            .execute("delete from session_message where id = 'old'", [])
            .unwrap();
    }

    // Without the store's unique index no order is proved, whatever the rows.
    for index in [
        "",
        "create index plain on session_message (session_id, seq);",
        "create unique index other on session_message (session_id, seq, type);",
        "create unique index partial on session_message (session_id, seq) where type = 'assistant';",
    ] {
        let store = Store::new(ClientId::OpenCode, TABLES);
        store.connection.execute_batch(index).unwrap();
        store.assistant("ses_a", 1, T0, &[running("c1", "echo needle")]);
        assert!(unlinked(&scan(&store.source), "ses_a"), "{index}");
    }
}

/// The reader compares session ids as the column declares, so an index that
/// compares them another way proves nothing about what it reads.
#[test]
fn an_opencode_store_that_compares_ids_by_another_collation_is_not_linked() {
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
        let store = Store::new(ClientId::OpenCode, &tables);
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
            let mut options = transcript(None);
            options.session_id = Some("ses_a".to_owned());
            assert_eq!(
                read(&store.source, &options).err(),
                Some("transcript_order_unavailable")
            );
        }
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
    store.assistant("ses_b", 7, T0, &[running("c1", "echo needle")]);
    let found = scan(&store.source);
    assert_eq!(found.action_findings.len(), 3);
    assert!(unlinked(&found, "ses_a"));
    assert!(!unlinked(&found, "ses_b"));
    let mut options = transcript(None);
    options.session_id = Some("ses_a".to_owned());
    assert_eq!(
        read(&store.source, &options).err(),
        Some("transcript_order_unavailable")
    );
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

#[test]
fn a_legacy_opencode_store_is_not_linked() {
    let store = Store::new(
        ClientId::OpenCode,
        r#"create table message (id text, session_id text, data text);
        create table part (id text, message_id text, session_id text, time_updated integer, data text);
        insert into message values ('a', 'ses_a', '{"role":"assistant","time":{"created":1775000000000}}');
        insert into part values ('p', 'a', 'ses_a', 1000, '{"type":"tool","tool":"bash","callID":"c1",
            "state":{"status":"running","input":{"command":"echo needle"},"time":{"start":1775000000000}}}');"#,
    );
    assert!(unlinked(&scan(&store.source), "ses_a"));
}

const FIRST: &str = "0b5d6c1e-0000-7000-8000-000000000001";
const SECOND: &str = "0b5d6c1e-0000-7000-8000-000000000002";

impl Store {
    fn event(&self, session: &str, seq: &str, event: &Value) {
        self.connection
            .execute(
                &format!(
                    "insert into transcript_events (session_id, seq, event_json, created_at) \
                     values (?1, {seq}, ?2, 0)"
                ),
                rusqlite::params![session, event.to_string()],
            )
            .unwrap();
    }

    fn header(&self, session: &str) {
        self.event(
            session,
            "0",
            &json!({"type":"session","version":3,"id":session,
                "timestamp":"2026-11-29T10:00:00.000Z","cwd":"/synthetic/project"}),
        );
    }

    /// An assistant entry with text and one call per `(id, command)`.
    /// Without `entry` the row has no native id.
    fn entry(&self, session: &str, seq: &str, entry: Option<&str>, tools: &[(&str, &str)]) {
        let mut content = vec![json!({"type":"text","text":"synthetic answer"})];
        content.extend(tools.iter().map(|(id, command)| {
            json!({"type":"toolCall","id":id,"name":"exec","arguments":{"command":command}})
        }));
        let mut event = json!({"type":"message","timestamp":"2026-11-29T10:00:01.000Z",
            "message":{"role":"assistant","content":content}});
        if let Some(entry) = entry {
            event["id"] = json!(entry);
        }
        self.event(session, seq, &event);
    }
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
    let store = Store::new(
        ClientId::OpenClaw,
        "CREATE TABLE transcript_events (session_id TEXT NOT NULL, seq INTEGER NOT NULL, \
         event_json TEXT, created_at INTEGER NOT NULL, event_zstd BLOB, \
         event_utf8_bytes INTEGER, navigation_json TEXT, PRIMARY KEY (session_id, seq)) STRICT;",
    );
    store.header(FIRST);
    store.entry(
        FIRST,
        "9",
        Some("e9"),
        &[("c1", "echo needle one"), ("c2", "echo needle twin")],
    );
    // A frame that ends after its header: quarantined, not read.
    store
        .connection
        .execute(
            "INSERT INTO transcript_events (session_id, seq, created_at, event_zstd) \
             VALUES (?1, 12, 0, x'28b52ffd00')",
            [FIRST],
        )
        .unwrap();
    store.event(
        FIRST,
        "40",
        &json!({"type":"message","id":"e40","timestamp":"2026-11-29T10:00:01.000Z",
            "message":{"role":"toolResult","toolCallId":"c1","toolName":"exec","isError":false,
                "content":[{"type":"text","text":RESULT_MARKER}]}}),
    );
    store.entry(FIRST, "4000000", None, &[("c3", "echo needle twin")]);
    store.header(SECOND);
    store.entry(SECOND, "9", None, &[("c1", "echo needle other")]);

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
    let read = |session: &str| {
        let calls = store.calls(session);
        calls
            .into_iter()
            .map(|call| (call.0, call.2))
            .collect::<Vec<_>>()
    };
    let first = read(FIRST);
    assert_eq!(
        first.iter().map(|call| call.0).collect::<Vec<_>>(),
        [one, twin, other_twin]
    );
    for ((_, text), word) in first.iter().zip(["one", "twin", "twin"]) {
        assert!(text.contains(word), "{word}");
    }
    assert_eq!(read(SECOND)[0].0, other);
    for action in actions(&scan, COMMAND) {
        joined(action, &store.calls(action.session_id().unwrap()));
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
        // The same columns without the key, so a session can repeat a `seq`.
        let store = Store::new(
            ClientId::OpenClaw,
            "CREATE TABLE transcript_events (session_id TEXT NOT NULL, seq, event_json TEXT, \
             created_at INTEGER NOT NULL, event_zstd BLOB);",
        );
        for session in [FIRST, SECOND] {
            store.header(session);
            let entry = format!("{session}-e3");
            store.entry(session, "3", Some(&entry), &[("c1", "echo needle")]);
        }
        store.entry(FIRST, "9", Some("e9"), &[]);
        store.entry(FIRST, conflicting, Some("e10"), &[]);
        let scan = scan(&store.source);
        assert!(unlinked(&scan, FIRST), "{conflicting}");
        assert!(!unlinked(&scan, SECOND), "{conflicting}: other session");
    }
}

#[test]
fn an_openclaw_store_that_compares_ids_by_another_collation_is_not_linked() {
    for (column, linked) in [("", true), ("COLLATE NOCASE", false)] {
        let store = Store::new(
            ClientId::OpenClaw,
            &format!(
                "CREATE TABLE transcript_events (session_id TEXT NOT NULL {column}, \
                 seq INTEGER NOT NULL, event_json TEXT, created_at INTEGER NOT NULL, \
                 event_zstd BLOB);"
            ),
        );
        store.header(FIRST);
        store.entry(FIRST, "3", Some("e3"), &[("c1", "echo needle")]);
        assert_eq!(!unlinked(&scan(&store.source), FIRST), linked, "{column}");
    }
}
