//! Random interleavings of OpenCode's writes with the windows of a drain,
//! failed windows and lost state. Whatever the store holds at the end was
//! evaluated, or was reported as left out.
//!
//! The writer follows OpenCode v2.6.6 (`packages/core/src/session/projector.ts`):
//! writing a message row refreshes its `time_updated`, writing a part refreshes
//! only the part's, and inline content moves to parts behind the existing ones
//! in one transaction that also writes the row. Every version of a call has a
//! tool name of its own, so accounting shows which versions were read.

use super::*;
use rusqlite::{Connection, params};
use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::rc::Rc;
use telltale_sources::acquisition::SourceRead;

type Hook = Box<dyn FnMut()>;

thread_local! {
    static BETWEEN: RefCell<Option<Hook>> = const { RefCell::new(None) };
    /// Window budget and windows of one scan; `None` leaves both as they are.
    static LIMITS: Cell<Option<(usize, usize)>> = const { Cell::new(None) };
}

pub(in crate::cli::scan::canonical) fn between_windows() {
    // The hook is taken while it runs, so it may not nest.
    let hook = BETWEEN.with(|slot| slot.borrow_mut().take());
    if let Some(mut hook) = hook {
        hook();
        BETWEEN.with(|slot| *slot.borrow_mut() = Some(hook));
    }
}

pub(in crate::cli::scan::canonical) fn first_read(read: SourceRead) -> SourceRead {
    LIMITS
        .get()
        .map_or(read, |(bytes, _)| read.with_window_bytes(Some(bytes)))
}

pub(in crate::cli::scan::canonical) fn window_limit() -> usize {
    LIMITS
        .get()
        .map_or(MAX_DRAIN_WINDOWS_PER_SCAN, |(_, windows)| windows)
}

const START: i64 = 1_700_000_000_000;
const PART_TABLE: &str = "CREATE TABLE session_part (message_id TEXT NOT NULL, session_id TEXT NOT NULL,
    ordinal INTEGER NOT NULL, type TEXT NOT NULL, call_id TEXT, time_created INTEGER NOT NULL,
    time_updated INTEGER NOT NULL, data TEXT NOT NULL, PRIMARY KEY (message_id, ordinal));
    CREATE INDEX session_part_session_message_idx ON session_part (session_id, message_id, ordinal);";

/// xorshift64*, so a failing seed replays anywhere.
struct Random(u64);

impl Random {
    fn new(seed: u64) -> Self {
        let mut random = Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        for _ in 0..8 {
            random.below(1);
        }
        random
    }

    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as usize % bound
    }

    fn one_in(&mut self, bound: usize) -> bool {
        self.below(bound) == 0
    }

    fn pick<T: Clone>(&mut self, items: &[T]) -> Option<T> {
        (!items.is_empty()).then(|| items[self.below(items.len())].clone())
    }
}

struct Writer {
    store: Connection,
    random: Random,
    now: i64,
    next: usize,
    /// Rows that make every window with them fail, until they are removed.
    broken: Vec<String>,
}

fn tool(name: &str, id: &str, completed: bool) -> serde_json::Value {
    let state = if completed {
        serde_json::json!({"status": "completed", "input": {"n": id}, "content": [{"type": "text", "text": "ok"}]})
    } else {
        serde_json::json!({"status": "running", "input": {"n": id}, "metadata": {}})
    };
    serde_json::json!({"type": "tool", "id": id, "name": name, "executed": false, "state": state,
                       "time": {"created": START}})
}

impl Writer {
    fn new(seed: u64, store: Connection) -> Self {
        Self {
            store,
            random: Random::new(seed),
            now: START,
            next: 0,
            broken: Vec::new(),
        }
    }

    fn unique(&mut self, prefix: &str) -> String {
        self.next += 1;
        format!("{prefix}_{:05}", self.next)
    }

    fn has_parts(&self) -> bool {
        self.store
            .query_row(
                "select exists(select 1 from sqlite_master where name = 'session_part')",
                [],
                |row| row.get(0),
            )
            .unwrap()
    }

    fn strings(&self, sql: &str) -> Vec<String> {
        self.store
            .prepare(sql)
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    /// The newest assistant message of a random session.
    fn step(&mut self) -> Option<String> {
        let steps = self.strings(
            "select id from session_message m where type = 'assistant' and seq = \
             (select max(seq) from session_message where session_id = m.session_id and type = 'assistant')",
        );
        self.random.pick(&steps)
    }

    fn message(&mut self, session: &str, kind: &str, data: &serde_json::Value) -> String {
        let id = self.unique("msg");
        self.store
            .execute(
                "insert into session_message select ?1, ?2, ?3, \
                   (select ifnull(max(seq), 0) + 1 from session_message where session_id = ?2), ?4, ?4, ?5",
                params![id, session, kind, self.now, data.to_string()],
            )
            .unwrap();
        id
    }

    fn part(&self, message: &str, data: &serde_json::Value) {
        self.store
            .execute(
                "insert into session_part select id, session_id, \
                   (select ifnull(max(ordinal), -1) + 1 from session_part where message_id = ?1), \
                   ?2, ?3, ?4, ?4, ?5 from session_message where id = ?1",
                params![
                    message,
                    data["type"].as_str(),
                    data["id"].as_str(),
                    self.now,
                    data.to_string()
                ],
            )
            .unwrap();
    }

    fn inline(&self, message: &str) -> Vec<serde_json::Value> {
        let content: String = self
            .store
            .query_row(
                "select ifnull(json_extract(data, '$.content'), '[]') from session_message where id = ?1",
                [message],
                |row| row.get(0),
            )
            .unwrap();
        serde_json::from_str(&content).unwrap()
    }

    fn set_inline(&self, message: &str, content: &[serde_json::Value]) {
        self.store
            .execute(
                "update session_message set time_updated = ?2, \
                   data = json_set(data, '$.content', json(?3)) where id = ?1",
                params![message, self.now, serde_json::json!(content).to_string()],
            )
            .unwrap();
    }

    /// Inline entries go behind the existing parts, and the row is written.
    fn split(&self, message: &str) {
        let inline = self.inline(message);
        if !inline.is_empty() {
            for entry in &inline {
                self.part(message, entry);
            }
            self.set_inline(message, &[]);
        }
    }

    /// One commit at the current time.
    fn write(&mut self) {
        self.store.execute_batch("begin").unwrap();
        self.change();
        self.store.execute_batch("commit").unwrap();
    }

    fn change(&mut self) {
        let parts = self.has_parts();
        match self.random.below(if parts { 17 } else { 6 }) {
            0..=2 => {
                let sessions = self.strings("select id from session_v2");
                let session = match self.random.pick(&sessions) {
                    Some(session) if !self.random.one_in(3) => session,
                    _ => {
                        let session = self.unique("ses");
                        self.store
                            .execute("insert into session_v2 values (?1, null, null)", [&session])
                            .unwrap();
                        session
                    }
                };
                let empty = serde_json::json!({"content": []});
                let message = self.message(&session, "assistant", &empty);
                for _ in 0..=self.random.below(3) {
                    self.append(&message, parts);
                }
            }
            3 => {
                if let Some(message) = self.step() {
                    self.append(&message, parts);
                }
            }
            4 => {
                // A step's end writes the row and nothing else.
                if let Some(message) = self.step() {
                    let content = self.inline(&message);
                    self.set_inline(&message, &content);
                }
            }
            5 => {
                let sql = match self.random.below(4) {
                    0 => "select id from session_v2",
                    _ => "select id from session_message",
                };
                let ids = self.strings(sql);
                if let Some(id) = self.random.pick(&ids) {
                    self.delete(&id);
                }
            }
            6..=9 => {
                // A running call settles: its part alone is written.
                if let Some(message) = self.step() {
                    self.settle(&message);
                }
            }
            10 => {
                // One that a restart settles can be in any earlier step.
                let messages = self.strings("select message_id from session_part");
                if let Some(message) = self.random.pick(&messages) {
                    self.settle(&message);
                }
            }
            11 | 12 => {
                // An older build writes inline what also is a part, and more.
                if let Some(message) = self.step() {
                    let known = self.strings(&format!(
                        "select data from session_part where message_id = '{message}' and session_id = \
                         (select session_id from session_message where id = '{message}')"
                    ));
                    let mut content = self.inline(&message);
                    content.extend(
                        self.random
                            .pick(&known)
                            .map(|data| serde_json::from_str(&data).unwrap()),
                    );
                    content.push(self.call());
                    self.set_inline(&message, &content);
                }
            }
            13 => {
                if let Some(message) = self.step() {
                    self.split(&message);
                }
            }
            14 => {
                if let Some(message) = self.step() {
                    let mut call = self.call();
                    call["name"] = serde_json::json!("line\nbreak");
                    self.part(&message, &call);
                }
            }
            15 => {
                // A part of another session, from the future.
                if let Some(message) = self.step() {
                    let call = self.call();
                    self.part(&message, &call);
                    self.store
                        .execute(
                            "update session_part set session_id = 'ses_foreign', time_updated = ?2 \
                             where message_id = ?1 and ordinal = \
                               (select max(ordinal) from session_part where message_id = ?1)",
                            params![message, self.now + 864_000_000],
                        )
                        .unwrap();
                }
            }
            _ => {
                let users = self.strings("select id from session_message where type = 'user'");
                if let Some(message) = self.random.pick(&users) {
                    let call = self.call();
                    self.part(&message, &call);
                }
            }
        }
        if self.random.one_in(5) {
            let sessions = self.strings("select id from session_v2");
            if let Some(session) = self.random.pick(&sessions) {
                self.message(&session, "user", &serde_json::json!({"text": "next"}));
            }
        }
    }

    fn call(&mut self) -> serde_json::Value {
        let id = self.unique("call");
        let completed = self.random.one_in(2);
        tool(&id, &id, completed)
    }

    fn append(&mut self, message: &str, parts: bool) {
        let call = self.call();
        // A build that still writes inline, as one that has no table does.
        if !parts || self.random.one_in(4) && self.parts_of(message) == 0 {
            let mut content = self.inline(message);
            content.push(call);
            self.set_inline(message, &content);
        } else {
            self.split(message);
            self.part(message, &call);
        }
    }

    fn parts_of(&self, message: &str) -> i64 {
        self.store
            .query_row(
                "select count(*) from session_part where message_id = ?1",
                [message],
                |row| row.get(0),
            )
            .unwrap()
    }

    fn settle(&mut self, message: &str) {
        let ordinals = self.strings(&format!(
            "select cast(ordinal as text) from session_part where message_id = '{message}' \
             and session_id != 'ses_foreign'"
        ));
        if let Some(ordinal) = self.random.pick(&ordinals) {
            let name = self.unique("call");
            self.store
                .execute(
                    "update session_part set time_updated = ?3, data = ?4 \
                     where message_id = ?1 and ordinal = cast(?2 as integer)",
                    params![
                        message,
                        ordinal,
                        self.now,
                        tool(&name, &name, true).to_string()
                    ],
                )
                .unwrap();
        }
    }

    fn delete(&self, id: &str) {
        if self.has_parts() {
            self.store
                .execute(
                    "delete from session_part where message_id in \
                     (select id from session_message where ?1 in (id, session_id))",
                    [id],
                )
                .unwrap();
        }
        for sql in [
            "delete from session_message where ?1 in (id, session_id)",
            "delete from session_v2 where id = ?1",
        ] {
            self.store.execute(sql, [id]).unwrap();
        }
    }

    /// Some commits, later than everything a scan has seen.
    fn work(&mut self, commits: usize) {
        for _ in 0..commits {
            let pause = self
                .random
                .pick(&[0, 1, 1, 50, 5_000, 700_000, 4_000_000])
                .unwrap();
            self.now += pause;
            self.write();
        }
        self.now += 1;
        if !self.has_parts() && self.random.one_in(4) {
            self.store.execute_batch(PART_TABLE).unwrap();
        }
    }

    fn break_store(&mut self) {
        self.store
            .execute(
                "insert or ignore into session_v2 values ('ses_broken', null, null)",
                [],
            )
            .unwrap();
        let id = self.message("ses_broken", "synthetic-unknown", &serde_json::json!({}));
        self.now += 1;
        self.broken.push(id);
    }

    fn repair(&mut self) {
        for id in std::mem::take(&mut self.broken) {
            self.delete(&id);
        }
    }

    /// Every call in the store as `(message, tool name)`, by SQL alone.
    fn calls(&self) -> BTreeSet<(String, String)> {
        let mut sql = "select m.id, json_extract(e.value, '$.name') \
             from session_message m, json_each(m.data, '$.content') e"
            .to_owned();
        if self.has_parts() {
            sql += " union select message_id, \
                 case when session_id = 'ses_foreign' then 'foreign' else json_extract(data, '$.name') end \
                 from session_part";
        }
        self.store
            .prepare(&sql)
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }
}

/// What scans put out, which outlives any state.
#[derive(Default)]
struct Output {
    evaluated: BTreeSet<String>,
    reported: BTreeSet<String>,
}

struct Scanner {
    source: Source,
    state: std::path::PathBuf,
    plan: RuleV1CompatibilityPlan,
    output: Output,
}

enum Crash {
    None,
    /// Nothing of the scan reached the output.
    BeforeOutput,
    /// Events are written before the state is.
    BeforeSave,
}

impl Scanner {
    /// One routine scan and whether it finished the store.
    fn scan(&mut self, crash: &Crash) -> bool {
        let mut state = ScanState::load_snapshot(&self.state).unwrap();
        let result = process_canonical_source(
            &self.source,
            &state,
            CanonicalProcessingOptions::default(),
            clock(),
            &self.plan,
            None,
        );
        if matches!(crash, Crash::BeforeOutput) {
            return false;
        }
        for session in result.accounting.iter().flat_map(|window| &window.sessions) {
            self.output
                .evaluated
                .extend(session.counts.tool_usage.keys().cloned());
        }
        self.output.reported.extend(
            result
                .quarantined
                .iter()
                .map(|(_, unit)| unit.native_id.clone()),
        );
        if matches!(crash, Crash::BeforeSave) {
            return false;
        }
        let prior = result
            .progress
            .stream()
            .and_then(|stream| state.sqlite_ingestion_cursor_time_updated(&self.source, stream));
        match result.sqlite_progress_cursor(false, false, prior) {
            Some((table, time, true)) => {
                state.observe_sqlite_ingestion_drain(&self.source, table, time, 1);
            }
            Some((table, time, false)) => {
                state.observe_sqlite_ingestion_cursor(&self.source, table, time, 1);
            }
            None => {}
        }
        let unfinished = state.source_backlog_unfinished(&self.source);
        state.save_unlocked(&self.state).unwrap();
        result.failure.is_none() && !unfinished
    }

    /// A scan by a release that does not know parts: it reads what is inline
    /// and moves its own position past everything. After this release it has no
    /// position and bootstraps, which skips all but the newest messages. It
    /// refuses the state of an unfinished drain that is not its own.
    fn old_release(&mut self, writer: &Writer) {
        let mut state = ScanState::load_snapshot(&self.state).unwrap();
        if state.has_unfinished_backlog() {
            return;
        }
        let newest: Option<i64> = writer
            .store
            .query_row("select max(time_updated) from session_message", [], |row| {
                row.get(0)
            })
            .unwrap();
        let Some(newest) = newest else { return };
        let downgrade = state
            .sqlite_ingestion_cursor_time_updated(&self.source, "session_part")
            .is_some();
        let bootstrap = if downgrade { 3 } else { -1 };
        self.output.evaluated.extend(writer.strings(&format!(
            "select json_extract(e.value, '$.name') from \
               (select data from session_message order by time_updated desc limit {bootstrap}) m, \
               json_each(m.data, '$.content') e",
        )));
        state.observe_sqlite_ingestion_cursor(&self.source, "session_message", newest, 1);
        state.save_unlocked(&self.state).unwrap();
    }
}

fn run(seed: u64) -> Result<usize, String> {
    let dir = tempdir().unwrap();
    let source = database(&dir.path().join("synthetic.db"));
    let store = Connection::open(&source.path).unwrap();
    store
        .execute_batch("pragma journal_mode = wal; pragma synchronous = off; delete from session_message; delete from session_v2")
        .unwrap();
    let writer = Rc::new(RefCell::new(Writer::new(seed, store)));
    let mut scanner = Scanner {
        source,
        state: dir.path().join("state.json"),
        plan: plan("url"),
        output: Output::default(),
    };
    let mut random = Random::new(!seed);
    if !random.one_in(4) {
        writer.borrow().store.execute_batch(PART_TABLE).unwrap();
    }
    let hook = Rc::clone(&writer);
    BETWEEN.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(move || {
            let mut writer = hook.borrow_mut();
            let commits = writer.random.below(3);
            writer.work(commits);
            if writer.random.one_in(12) {
                writer.break_store();
            }
        }));
    });
    if random.one_in(2) {
        // An upgrade: parts are written before a release that reads them runs.
        writer.borrow_mut().work(50);
        scanner.old_release(&writer.borrow());
    }
    for _ in 0..12 {
        let commits = random.below(10);
        writer.borrow_mut().work(commits);
        if random.one_in(5) {
            writer.borrow_mut().work(10);
            scanner.old_release(&writer.borrow());
        }
        LIMITS.set(Some((random.below(1_500) + 1, random.below(6) + 1)));
        let crash = match random.below(8) {
            0 => Crash::BeforeOutput,
            1 => Crash::BeforeSave,
            _ => Crash::None,
        };
        scanner.scan(&crash);
        writer.borrow_mut().repair();
    }
    BETWEEN.with(|slot| slot.borrow_mut().take());
    LIMITS.set(None);
    // A deleted newest message fails scans until something newer is written.
    {
        let mut writer = writer.borrow_mut();
        writer
            .store
            .execute("insert into session_v2 values ('ses_last', null, null)", [])
            .unwrap();
        writer.message("ses_last", "user", &serde_json::json!({"text": "last"}));
    }
    let mut scans = 0;
    while !scanner.scan(&Crash::None) {
        scans += 1;
        if scans > 20 {
            return Err(format!("seed {seed}: the backlog never ends"));
        }
    }
    let calls = writer.borrow().calls();
    for (message, name) in &calls {
        let seen = if name == "foreign" || name.contains('\n') {
            scanner.output.reported.contains(message)
        } else {
            scanner.output.evaluated.contains(name)
        };
        if !seen {
            return Err(format!("seed {seed}: {name:?} of {message} was lost"));
        }
    }
    Ok(calls.len())
}

/// `TELLTALE_INTERLEAVING_SEEDS` runs more than the routine number.
#[test]
fn nothing_in_the_store_is_lost_whatever_is_written_between_windows() {
    let seeds = std::env::var("TELLTALE_INTERLEAVING_SEEDS")
        .map_or(16, |seeds| seeds.parse::<u64>().unwrap());
    let mut calls = 0;
    let mut lost = Vec::new();
    for seed in 1..=seeds {
        match run(seed) {
            Ok(count) => calls += count,
            Err(error) => lost.push(error),
        }
    }
    let first = &lost[..lost.len().min(5)];
    assert!(lost.is_empty(), "{} of {seeds}: {first:#?}", lost.len());
    assert!(calls > 0, "the stores were empty");
}
