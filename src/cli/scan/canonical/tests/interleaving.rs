//! Random interleavings of OpenCode's writes with the windows of a drain,
//! failed windows and lost state. Whatever the store holds at the end was
//! evaluated, or was reported as left out.
//!
//! Rules match every text and command of the writer, so findings, and not
//! accounting, show what was evaluated.

#[path = "../../../../../crates/telltale-sources/src/sources/opencode/tests/v2/interleaving/writer.rs"]
#[allow(dead_code)] // The other test uses more of it.
mod writer;

use super::*;
use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::rc::Rc;
use telltale_sources::acquisition::{OPENCODE_SQLITE_RESUME_OVERLAP_MS, SourceRead};
use writer::{Random, Writer, markers};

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

/// What scans put out, which outlives any state.
#[derive(Default)]
struct Output {
    /// Markers in findings.
    evaluated: BTreeSet<String>,
    /// Message and code.
    reported: BTreeSet<(String, String)>,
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
        let Some(newest) = writer.newest().filter(|_| !writer.is_damaged()) else {
            // That one fails on a damaged row.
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
        state.observe_sqlite_ingestion_cursor(&self.source, "session_message", newest, 1);
        state.save_unlocked(&self.state).unwrap();
    }
}

fn run(seed: u64) -> Result<usize, String> {
    let dir = tempdir().unwrap();
    let path = dir.path().join("synthetic.db");
    let mut random = Random::new(!seed);
    let writer = Writer::new(seed, &path, !random.one_in(4));
    let writer = Rc::new(RefCell::new(writer));
    let mut scanner = Scanner {
        source: Source {
            client: ClientId::OpenCode,
            kind: SourceKind::Sqlite,
            source_id: "opencode.sqlite".into(),
            path,
        },
        state: dir.path().join("state.json"),
        plan: marker_plan(),
        output: Output::default(),
    };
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
    writer.borrow_mut().damages = random.one_in(2);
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
    writer.borrow_mut().finish();
    let mut scans = 0;
    while !scanner.scan(&Crash::None) {
        scans += 1;
        if scans > 20 {
            return Err(format!("seed {seed}: the backlog never ends"));
        }
    }
    let items = writer.borrow().items();
    for item in &items {
        let seen = match &item.reported_as {
            Some(_) => item.is_told(&scanner.output.reported),
            None => scanner.output.evaluated.contains(&item.marker),
        };
        if !seen {
            return Err(format!("seed {seed}: {item:?} was lost"));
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
    let documents = rules.each_ref().map(String::as_str);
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
