//! Random interleavings of OpenCode's writes with the windows of a drain,
//! failed windows and lost state. Whatever the store holds at the end was
//! evaluated, or was reported as left out.
//!
//! The writer here does only what a drain and its saved position can get wrong.
//! What a single read can miss is up to the test of the same name in
//! `telltale-sources`, whose writer does more.
//!
//! Rules match every text and command of the writer, so findings, and not
//! accounting, show what was evaluated.

use super::*;
use crate::cli::scan::{store_position, unix_ms_now};
use rusqlite::{Connection, params};
use serde_json::json;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, VecDeque};
use std::rc::Rc;
use telltale_sources::acquisition::{OPENCODE_SQLITE_RESUME_OVERLAP_MS, SourceRead};

pub(in crate::cli::scan) mod clock_steps;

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

type Once = Box<dyn FnOnce()>;

thread_local! {
    /// What happens before and after each of the next reads of a source.
    static AROUND: RefCell<VecDeque<[Once; 2]>> = const { RefCell::new(VecDeque::new()) };
}

/// Runs `test`, with the steps before and after each of the first reads in it.
#[cfg(unix)]
pub(in crate::cli::scan) fn around_reads<T, const N: usize>(
    steps: [[Once; 2]; N],
    test: impl FnOnce() -> T,
) -> T {
    AROUND.set(steps.into_iter().collect());
    let result = test();
    assert!(AROUND.take().is_empty(), "too few sources were read");
    result
}

pub(in crate::cli::scan) fn during_read<T>(read: impl FnOnce() -> T) -> T {
    let Some([before, after]) = AROUND.with_borrow_mut(VecDeque::pop_front) else {
        return read();
    };
    before();
    let result = read();
    after();
    result
}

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
}

/// The markers in `text`.
fn markers(text: &str) -> impl Iterator<Item = String> + '_ {
    text.match_indices("needle_")
        .filter_map(|(at, _)| text.get(at..at + 12).map(ToOwned::to_owned))
}

/// The newest step of session `?1`, whose parts OpenCode still writes.
const STEP: &str = "(select id from session_message where session_id = ?1 and type = 'assistant' \
     order by seq desc limit 1)";

/// Writes an OpenCode store. Every text and command is a marker of its own.
struct Writer {
    store: Connection,
    random: Random,
    now: i64,
    next: i64,
}

impl Writer {
    fn new(seed: u64, path: &std::path::Path) -> Self {
        let store = Connection::open(path).unwrap();
        store
            .execute_batch(
                "pragma journal_mode = wal; pragma synchronous = off;
                create table session_v2 (id text primary key, agent text, model text);
                insert into session_v2 values ('ses_0', null, null), ('ses_1', null, null);
                create table session_message (id text primary key, session_id text, type text,
                    seq integer, time_created integer, time_updated integer, data text);
                create unique index session_message_seq on session_message (session_id, seq);
                create table session_part (message_id text, session_id text, ordinal integer,
                    type text, call_id text, time_created integer, time_updated integer, data text,
                    primary key (message_id, ordinal));",
            )
            .unwrap();
        Self {
            store,
            random: Random::new(seed),
            now: 1_700_000_000_000,
            next: 0,
        }
    }

    fn marker(&mut self) -> String {
        self.next += 1;
        format!("needle_{:05}", self.next)
    }

    fn call(&mut self, name: &str) -> serde_json::Value {
        let marker = self.marker();
        json!({"type": "tool", "id": format!("call_{}", self.next), "name": name,
               "time": {"created": self.now, "ran": self.now, "completed": self.now},
               "state": {"status": "completed", "input": {"command": marker},
                         "content": [{"type": "text", "text": "ok"}]}})
    }

    fn message(&mut self, session: &str, kind: &str, data: &serde_json::Value) {
        self.next += 1;
        let id = format!("msg_{:05}", self.next);
        let mut data = data.clone();
        data["time"] = json!({"created": self.now});
        self.store
            .execute(
                "insert into session_message values (?1, ?2, ?3, ?4, ?5, ?5, ?6)",
                params![id, session, kind, self.next, self.now, data.to_string()],
            )
            .unwrap();
    }

    /// Runs `sql` with the session, the time and `data`.
    fn change(&self, sql: &str, session: &str, data: &str) {
        let sql = sql.replace("STEP", STEP);
        // Not every change uses all of them.
        let sql = format!("with given as (select ?1, ?2, ?3) {sql}");
        self.store
            .execute(&sql, params![session, self.now, data])
            .unwrap();
    }

    /// A part of the newest step. Its row keeps its time. Some calls have a name
    /// that cannot be used, so they are listed.
    fn part(&mut self, session: &str) {
        let name = if self.random.one_in(3) {
            "line\nbreak"
        } else {
            "bash"
        };
        let call = self.call(name).to_string();
        self.insert_part(session, &call);
    }

    fn insert_part(&self, session: &str, call: &str) {
        self.change(
            "insert into session_part select id, session_id, (select ifnull(max(ordinal), -1) + 1 \
               from session_part where message_id = m.id), 'tool', null, ?2, ?2, ?3 \
             from session_message m where id = STEP",
            session,
            call,
        );
    }

    /// Some commits, later than everything a scan has seen.
    fn work(&mut self, commits: usize) {
        const TOUCH: &str = "update session_message set time_updated = ?2 where id = STEP";
        for _ in 0..commits {
            self.now += [0, 1, 1, 50, 5_000, 700_000, 4_000_000][self.random.below(7)];
            let session = format!("ses_{}", self.random.below(2));
            match self.random.below(10) {
                0 | 1 => {
                    let text = json!({"text": self.marker()});
                    self.message(&session, "user", &text);
                }
                2 | 3 => {
                    // The step before it ends, and that writes its row.
                    self.change(TOUCH, &session, "");
                    let call = self.call("bash");
                    self.message(&session, "assistant", &json!({"content": [call]}));
                }
                4..=6 => {
                    for _ in 0..=self.random.below(5) {
                        self.part(&session);
                    }
                }
                7 => {
                    // A running call settles: its part alone is written.
                    let call = self.call("bash").to_string();
                    self.change(
                        "update session_part set time_updated = ?2, data = ?3 where message_id = STEP \
                           and ordinal = 0",
                        &session,
                        &call,
                    );
                }
                _ => {
                    for table in [("session_part", "message_id"), ("session_message", "id")] {
                        let sql = format!("delete from {} where {} = STEP", table.0, table.1);
                        self.change(&sql, &session, "");
                    }
                }
            }
        }
        self.now += 1;
    }

    /// Makes reads fail until [`Self::repair`].
    fn break_store(&mut self) {
        self.message("ses_broken", "synthetic-unknown", &json!({}));
        self.now += 1;
    }

    fn repair(&self) {
        self.change(
            "delete from session_message where session_id = ?1",
            "ses_broken",
            "",
        );
    }

    /// Every marker in the store with its message, and whether it can be read.
    fn items(&self) -> Vec<(String, String, bool)> {
        self.rows(
            "select id, data from session_message union all \
             select message_id, data from session_part",
        )
    }

    /// What a release that does not know parts reads from `from` on, or of the
    /// newest `limit` messages.
    fn inline_markers(&self, from: i64, limit: i64) -> impl Iterator<Item = String> {
        let rows = self.rows(&format!(
            "select id, data from session_message where time_updated >= {from} \
             order by time_updated desc limit {limit}"
        ));
        rows.into_iter().map(|(_, marker, _)| marker)
    }

    fn rows(&self, sql: &str) -> Vec<(String, String, bool)> {
        let mut statement = self.store.prepare(sql).unwrap();
        let rows = statement
            .query_map([], |row| {
                let (id, data): (String, String) = (row.get(0)?, row.get(1)?);
                let marker = markers(&data).next().unwrap_or_default();
                Ok((id, marker, !data.contains("line\\nbreak")))
            })
            .unwrap();
        rows.collect::<Result<_, _>>().unwrap()
    }

    fn newest(&self) -> Option<i64> {
        let sql = "select max(time_updated) from session_message";
        self.store.query_row(sql, [], |row| row.get(0)).unwrap()
    }
}

/// What scans put out, which outlives any state.
#[derive(Default)]
struct Output {
    /// Markers in findings.
    evaluated: BTreeSet<String>,
    /// Links of chains, as detections show them.
    chains: BTreeSet<[u8; 16]>,
    /// Message and code.
    reported: BTreeSet<(String, String)>,
}

struct Scanner {
    source: Source,
    state: std::path::PathBuf,
    plan: RuleV1CompatibilityPlan,
    output: Output,
}

/// The links of the chains that detections show.
fn chains(result: &CanonicalProcessingResult) -> impl Iterator<Item = [u8; 16]> + '_ {
    let earlier = result.looked_back.iter().map(|found| &found.matches);
    let all = result.detection_matches.iter().chain(earlier);
    all.flat_map(|matches| {
        let steps = matches.shown_by.values().flatten().collect::<BTreeSet<_>>();
        let links = matches.shown.iter();
        links.filter(move |hash| !steps.contains(hash)).copied()
    })
    .chain(
        result
            .looked_back
            .iter()
            .flat_map(|found| found.links.iter().copied()),
    )
}

enum Crash {
    None,
    /// Nothing of the scan reached the output.
    BeforeOutput,
    /// Events are written before the state is.
    BeforeSave,
}

impl Scanner {
    fn new(path: std::path::PathBuf, state: std::path::PathBuf) -> Self {
        Self {
            source: Source {
                client: ClientId::OpenCode,
                kind: SourceKind::Sqlite,
                source_id: "opencode.sqlite".into(),
                path,
            },
            state,
            plan: marker_plan(),
            output: Output::default(),
        }
    }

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
        for event in &result.events {
            for evidence in &event.evidence {
                self.output
                    .evaluated
                    .extend(markers(&evidence.redacted_value));
            }
        }
        self.output.reported.extend(
            result
                .quarantined
                .iter()
                .map(|(_, unit)| (unit.native_id.clone(), unit.code.to_owned())),
        );
        if matches!(crash, Crash::BeforeSave) {
            return false;
        }
        store_position(&mut state, &self.source, &result, unix_ms_now());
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
        let Some(newest) = writer.newest() else {
            return;
        };
        let saved = |stream| state.sqlite_ingestion_cursor_time_updated(&self.source, stream);
        self.output
            .evaluated
            .extend(match saved("session_message") {
                Some(old) => {
                    writer.inline_markers(old - OPENCODE_SQLITE_RESUME_OVERLAP_MS, i64::MAX)
                }
                None if saved("session_part").is_some() => writer.inline_markers(i64::MIN, 3),
                None => writer.inline_markers(i64::MIN, i64::MAX),
            });
        state.observe_sqlite_ingestion_cursor(
            &self.source,
            "session_message",
            newest,
            unix_ms_now(),
        );
        state.save_unlocked(&self.state).unwrap();
    }
}

fn run(seed: u64) -> Result<usize, String> {
    let dir = tempdir().unwrap();
    let path = dir.path().join("synthetic.db");
    let mut random = Random::new(!seed);
    let writer = Writer::new(seed, &path);
    let writer = Rc::new(RefCell::new(writer));
    let mut scanner = Scanner::new(path, dir.path().join("state.json"));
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
    // A deleted newest message fails scans until there is a newer one.
    let last = json!({"text": writer.borrow_mut().marker()});
    writer.borrow_mut().message("ses_0", "user", &last);
    let mut scans = 0;
    while !scanner.scan(&Crash::None) {
        scans += 1;
        if scans > 20 {
            return Err(format!("seed {seed}: the backlog never ends"));
        }
    }
    let items = writer.borrow().items();
    for (message, marker, usable) in &items {
        let seen = if *usable {
            scanner.output.evaluated.contains(marker)
        } else {
            let told = (message.clone(), "invalid_body".to_owned());
            scanner.output.reported.contains(&told)
        };
        if !seen {
            return Err(format!("seed {seed}: {marker} of {message} was lost"));
        }
    }
    Ok(items.len())
}

/// Rules that show every marker the writer stores.
fn marker_plan() -> RuleV1CompatibilityPlan {
    let rules = [
        ("message.user_text", "message", "a"),
        ("message.assistant_text", "message", "b"),
        ("tool.command", "tool_activity", "c"),
        // The input of a call that still streams is text, not a command yet.
        ("tool.arguments", "tool_activity", "d"),
    ]
    .map(|(field, category, id)| {
        format!(
            "title: synthetic {id}\nid: 1523429f-99fb-4ca1-85ff-dfa1ea08477{id}\nname: synthetic.marker_{id}\ntaxonomy: telltale\nlogsource:\n    product: ai_agent\n    category: {category}\ndetection:\n    selection:\n        - {field}|re: 'needle_[0-9]{{5}}'\n    condition: selection\nlevel: low\ntelltale:\n    category: synthetic\n    score: 1\n    explanation: 'synthetic'\n    analytic_intent: alert\n    detection_class: security_detection\n    signal_type: atomic\n    tags: [synthetic]\n"
        )
    });
    // Some commands are the first or the last step of a chain.
    let steps = [("01", "first", "e"), ("56", "last", "f")].map(|(digits, category, id)| {
        rules[2]
            .replace("{5}'", &format!("{{4}}[{digits}]'"))
            .replace("marker_c", &format!("marker_{id}"))
            .replace("08477c", &format!("08477{id}"))
            .replace("category: synthetic", &format!("category: {category}"))
    });
    let chain = "title: synthetic chain\nid: 1523429f-99fb-4ca1-85ff-dfa1ea084770\nname: synthetic.chain\ntaxonomy: telltale\ncorrelation:\n    type: telltale_chain\n    categories: [first, last]\n    within_calls: 10\ntelltale:\n    score: 1\n    explanation: 'synthetic'\n";
    let documents = rules.iter().chain(&steps).map(String::as_str);
    let documents = documents.chain([chain]).collect::<Vec<_>>();
    compile_rule_v1(
        &telltale_rules::load_rule_set_from_documents(&documents, None)
            .unwrap()
            .compatibility_export(),
    )
    .unwrap()
}

/// `TELLTALE_INTERLEAVING_SEEDS` runs more than the routine number.
#[test]
fn nothing_in_the_store_is_lost_whatever_is_written_between_windows() {
    let seeds = std::env::var("TELLTALE_INTERLEAVING_SEEDS")
        .map_or(16, |seeds| seeds.parse::<u64>().unwrap());
    let mut items = 0;
    let mut lost = Vec::new();
    for seed in 1..=seeds {
        match run(seed) {
            Ok(count) => items += count,
            Err(error) => lost.push(error),
        }
    }
    let first = &lost[..lost.len().min(12)];
    assert!(lost.is_empty(), "{} of {seeds}: {first:#?}", lost.len());
    assert!(items > 0, "the stores were empty");
}

/// A window also reads the end of the one before it again. Where the next message
/// has no room beside that, it starts after it, and no window is spent on nothing.
#[test]
fn every_window_of_a_drain_moves_on() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("synthetic.db");
    let mut writer = Writer::new(1, &path);
    // Two messages fit a window, but not the second and the third.
    for size in [500, 400, 700, 500, 400, 700] {
        let text = json!({"text": writer.marker() + &" ".repeat(size)});
        writer.now += 60_000;
        writer.message("ses_0", "user", &text);
    }
    let mut scanner = Scanner::new(path, dir.path().join("state.json"));
    LIMITS.set(Some((1_000, 4)));
    let finished = scanner.scan(&Crash::None);
    LIMITS.set(None);
    assert!(finished);
    assert_eq!(scanner.output.evaluated.len(), 6);
}

/// A message that a window reads again is listed for what is new in it.
#[test]
fn a_message_damaged_again_between_two_windows_is_listed_again() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("synthetic.db");
    let mut writer = Writer::new(1, &path);
    writer.message("ses_0", "assistant", &json!({"content": []}));
    let damaged = writer.call("line\nbreak").to_string();
    writer.insert_part("ses_0", &damaged);
    for _ in 0..6 {
        writer.now += 1_000;
        let text = json!({"text": writer.marker()});
        writer.message("ses_1", "user", &text);
    }
    let mut scanner = Scanner::new(path, dir.path().join("state.json"));
    let part = writer.call("bash").to_string();
    BETWEEN.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(move || {
            // The last part is a good one, and makes the next window read the message.
            writer.insert_part("ses_0", &part);
            let foreign = "update session_part set session_id = 'ses_1' where ordinal > 0";
            writer.change(foreign, "", "");
            writer.now += 1_000;
            writer.insert_part("ses_0", &part);
        }));
    });
    LIMITS.set(Some((150, 64)));
    scanner.scan(&Crash::None);
    LIMITS.set(None);
    BETWEEN.with(|slot| slot.borrow_mut().take());
    let codes = scanner.output.reported.iter();
    let codes = codes
        .filter(|(id, _)| id == "msg_00001")
        .map(|(_, code)| code);
    assert_eq!(
        codes.collect::<Vec<_>>(),
        ["conflicting_session_ownership", "invalid_body"]
    );
}
