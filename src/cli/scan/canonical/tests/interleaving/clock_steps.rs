//! Random sequences of writes, clock steps, sleep, small and failed windows and lost
//! scans over one store. A message that is written at most ten minutes after its own
//! date is evaluated by the time the backlog is finished, or a scan warned of a position
//! ahead of the clock. Every sequence comes to an end.
//!
//! The sequence is drawn before the first scan, so that it is the same however the scans
//! cut it.

use super::*;
use crate::cli::scan::{
    EvidenceIdentity, RuleCoverage, join_looked_back, misses_new_messages, select_source_events,
};
use crate::state::ScanSourceFingerprints;

const MINUTE: i64 = 60_000;
const HOUR: i64 = 60 * MINUTE;
const START: i64 = 1_700_000_000_000;

thread_local! {
    static NOW: Cell<Option<i64>> = const { Cell::new(None) };
}

/// The clock of a test that sets it.
pub(in crate::cli::scan) fn now() -> Option<u64> {
    NOW.get().and_then(|now| u64::try_from(now).ok())
}

/// Sets the clock of this thread.
pub(in crate::cli::scan) fn set(at: Option<i64>) {
    NOW.set(at);
}

fn clock_ms() -> i64 {
    NOW.get().unwrap()
}

fn move_clock(by: i64) {
    NOW.set(Some(clock_ms() + by));
}

#[derive(Clone, Copy, Debug)]
enum Shape {
    Text,
    Call,
    /// A new step that holds its call beside it, in the table of parts.
    Step,
    /// Another part of the newest step.
    Part,
}

#[derive(Clone, Debug)]
enum Act {
    /// Dated `after` the clock.
    Write {
        session: usize,
        shape: Shape,
        after: i64,
    },
    /// Time that passes, or a step of the clock.
    Clock(i64),
    /// Reads fail from here on.
    Break,
    Scan {
        limits: (usize, usize),
        /// What happens between two windows; what is left, after the scan.
        between: Vec<Act>,
        /// Neither its findings nor its position are kept.
        killed: bool,
    },
    Repair,
}

/// What a sequence may hold beside messages and steps of at most ten minutes.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Small,
    DatedHoursAhead,
    StepsOfHours,
}

const KINDS: [Kind; 3] = [Kind::Small, Kind::DatedHoursAhead, Kind::StepsOfHours];

fn write(random: &mut Random, kind: Kind, parts: bool) -> Act {
    let minutes =
        |random: &mut Random, most: i64| random.below((most * MINUTE) as usize + 1) as i64;
    let after = match random.below(20) {
        0..=8 => 0,
        9..=14 => -minutes(random, 10),
        15 => -10 * MINUTE,
        16..=18 => minutes(random, 12),
        _ if kind == Kind::DatedHoursAhead => minutes(random, 300),
        _ => 0,
    };
    let shapes = [Shape::Text, Shape::Call, Shape::Step, Shape::Part];
    Act::Write {
        session: random.below(3),
        shape: shapes[random.below(if parts { 4 } else { 2 })],
        after,
    }
}

fn clock_act(random: &mut Random, kind: Kind) -> Act {
    let minutes = |random: &mut Random, most: i64| random.below((most * MINUTE) as usize) as i64;
    Act::Clock(match random.below(12) {
        0..=4 => minutes(random, 2),
        5..=7 => minutes(random, 20),
        // The computer sleeps.
        8 => minutes(random, 600),
        9 | 10 => -minutes(random, 10),
        _ if kind == Kind::StepsOfHours => minutes(random, 480) - 4 * HOUR,
        _ => minutes(random, 10),
    })
}

fn sequence(random: &mut Random, kind: Kind, parts: bool) -> Vec<Act> {
    let mut acts = Vec::new();
    for _ in 0..random.below(14) + 4 {
        for _ in 0..random.below(6) {
            acts.push(match random.below(4) {
                0 => clock_act(random, kind),
                _ => write(random, kind, parts),
            });
        }
        let between = (0..random.below(5)).map(|_| match random.below(9) {
            0 => Act::Break,
            1..=3 => clock_act(random, kind),
            _ => write(random, kind, parts),
        });
        let between = between.collect();
        acts.push(Act::Scan {
            limits: (random.below(1_200) + 1, random.below(4) + 1),
            between,
            killed: random.one_in(10),
        });
        if random.one_in(2) {
            acts.push(Act::Repair);
        }
    }
    acts
}

struct Written {
    marker: String,
    /// The number of scans that had begun.
    scans: usize,
    /// More than ten minutes before the latest time that the clock had shown.
    late: bool,
}

struct World {
    writer: Writer,
    written: Vec<Written>,
    latest: i64,
    scans: usize,
    between: VecDeque<Act>,
}

impl World {
    fn act(&mut self, act: &Act) {
        match act {
            Act::Clock(by) => move_clock(*by),
            Act::Break => self.writer.break_store(),
            Act::Repair => self.writer.repair(),
            Act::Write {
                session,
                shape,
                after,
            } => {
                self.latest = self.latest.max(clock_ms());
                self.writer.now = clock_ms() + after;
                self.write(&format!("ses_{session}"), *shape);
                self.written.push(Written {
                    marker: format!("needle_{:05}", self.writer.next),
                    scans: self.scans,
                    late: self.writer.now < self.latest - 10 * MINUTE,
                });
            }
            Act::Scan { .. } => unreachable!("no scan runs in another"),
        }
        self.latest = self.latest.max(clock_ms());
        self.writer.now = clock_ms();
    }

    fn write(&mut self, session: &str, shape: Shape) {
        let step = "select exists(select 1 from session_message where session_id = ?1 and type = 'assistant')";
        let has_step = self
            .writer
            .store
            .query_row(step, [session], |row| row.get(0));
        // The marker is numbered last, so that it is `next`.
        match shape {
            Shape::Part if has_step.unwrap() => {
                let call = self.writer.call("bash").to_string();
                self.writer.insert_part(session, &call);
            }
            Shape::Step | Shape::Part => {
                let step = json!({"content": []});
                self.writer.message(session, "assistant", &step);
                let call = self.writer.call("bash").to_string();
                self.writer.insert_part(session, &call);
            }
            Shape::Text | Shape::Call => {
                self.writer.next += 1;
                let marker = format!("needle_{:05}", self.writer.next);
                let (kind, data) = match shape {
                    Shape::Text => ("user", json!({"text": marker})),
                    _ => (
                        "assistant",
                        json!({"content": [{"type": "tool", "id": format!("call_{marker}"),
                            "time": {"created": self.writer.now, "ran": self.writer.now, "completed": self.writer.now},
                            "name": "bash", "state": {"status": "completed",
                            "input": {"command": marker},
                            "content": [{"type": "text", "text": "ok"}]}}]}),
                    ),
                };
                self.writer.next -= 1;
                self.writer.message(session, kind, &data);
            }
        }
    }
}

struct Loss {
    marker: String,
    late: bool,
    warned: bool,
}

struct Outcome {
    messages: usize,
    losses: Vec<Loss>,
    /// Links of chains that the scans reported, and those of one read of the store.
    chains: [BTreeSet<[u8; 16]>; 2],
    chains_twice: usize,
    chains_untold: usize,
    /// It was read to the end within the scans that it may take.
    ended: bool,
}

struct Run {
    world: Rc<RefCell<World>>,
    scanner: Scanner,
    /// Rules of which a new match does not report a session again.
    routine: BTreeSet<String>,
    /// Whether each scan warned of a position ahead of the clock.
    warned: Vec<bool>,
}

impl Run {
    /// What the scan tells of chains, after what earlier ones told.
    fn report(&mut self, state: &mut ScanState, result: &CanonicalProcessingResult) {
        let source = &self.scanner.source;
        let of_source = result.events.iter().cloned();
        let mut detections = of_source
            .map(|event| (source.clone(), event))
            .collect::<Vec<_>>();
        let matches = result.detection_matches.iter().cloned();
        let mut matches = matches
            .map(|matches| (matches.event_id.clone(), matches))
            .collect();
        let looked_back = result.looked_back.iter().cloned();
        let mut fingerprints = ScanSourceFingerprints::default();
        let rules = RuleCoverage {
            routine: self.routine.clone(),
            ..Default::default()
        };
        // What is news to the state of the last scan, whichever window tells it.
        let mut before = ScanState::load_snapshot(&self.scanner.state).unwrap();
        let mut news = result.looked_back.clone();
        news.retain(|found| {
            let fingerprint = fingerprints.get(source);
            let (event, matches) = (&found.event, &found.matches);
            before.links_are_news(&fingerprint, event, &self.routine, matches, &found.links)
        });
        let joined = join_looked_back(
            state,
            &mut fingerprints,
            &rules,
            &Default::default(),
            &mut detections,
            &mut matches,
            looked_back.map(|found| (source.clone(), found)).collect(),
        );
        let evidence = EvidenceIdentity {
            routine_rules: self.routine.clone(),
            matches,
            joined,
            ..Default::default()
        };
        let selected = select_source_events(
            state,
            &mut fingerprints,
            false,
            Vec::new(),
            detections,
            Vec::new(),
            &evidence,
        );
        let output = &mut self.scanner.output;
        let mut told = BTreeSet::new();
        for event in &selected.events {
            if let Some(joined) = evidence.joined.get(&event.event_id) {
                let known = joined.links.iter().all(|link| told.contains(link));
                output.chains_twice += usize::from(known);
                told.extend(joined.links.iter().copied());
            }
            let matches = evidence.matches.get(&event.event_id);
            told.extend(matches.into_iter().flat_map(chains));
        }
        let mut news = news.iter().flat_map(|found| &found.links);
        output.chains_untold += usize::from(news.any(|link| !told.contains(link)));
        output.chains.extend(told);
    }

    /// Whether the store was read to its end.
    fn scan(&mut self, limits: (usize, usize), between: &[Act], killed: bool) -> bool {
        self.world.borrow_mut().scans += 1;
        self.world.borrow_mut().between = between.iter().cloned().collect();
        let began = now().unwrap();
        let mut state = ScanState::load_snapshot(&self.scanner.state).unwrap();
        LIMITS.set(Some(limits));
        let result = process_canonical_source(
            &self.scanner.source,
            &state,
            CanonicalProcessingOptions::default(),
            clock(),
            &self.scanner.plan,
            None,
        );
        LIMITS.set(None);
        let source = &self.scanner.source;
        if !killed {
            store_position(&mut state, source, &result, began);
        }
        let warned = !killed && misses_new_messages(&state, source, &result);
        self.warned.push(warned);
        let unfinished = state.source_backlog_unfinished(source);
        if !killed {
            let evidence = result.events.iter().flat_map(|event| &event.evidence);
            let found = evidence.flat_map(|evidence| markers(&evidence.redacted_value));
            self.scanner.output.evaluated.extend(found);
            self.report(&mut state, &result);
            state.save_unlocked(&self.scanner.state).unwrap();
        }
        let left = std::mem::take(&mut self.world.borrow_mut().between);
        for act in &left {
            self.world.borrow_mut().act(act);
        }
        result.failure.is_none() && !unfinished && !killed
    }
}

/// Each message has the time at which it is written, and the clock is never set back.
fn put_in_order(acts: &mut [Act]) {
    for act in acts {
        match act {
            Act::Write { after, .. } => *after = 0,
            Act::Clock(by) => *by = by.abs().max(1_000),
            Act::Scan { between, .. } => put_in_order(between),
            Act::Break | Act::Repair => {}
        }
    }
}

fn play(seed: u64, in_order: bool) -> Outcome {
    let mut random = Random::new(seed);
    let kind = KINDS[(seed % 3) as usize];
    let parts = !random.one_in(4);
    let mut acts = sequence(&mut random, kind, parts);
    if in_order {
        put_in_order(&mut acts);
    }
    let dir = tempdir().unwrap();
    let path = dir.path().join("synthetic.db");
    NOW.set(Some(START));
    let writer = Writer::new(seed, &path);
    let more = "insert into session_v2 values ('ses_2', null, null)";
    writer.store.execute(more, []).unwrap();
    if !parts {
        writer.store.execute("drop table session_part", []).unwrap();
    }
    let world = Rc::new(RefCell::new(World {
        writer,
        written: Vec::new(),
        latest: START,
        scans: 0,
        between: VecDeque::new(),
    }));
    let hook = Rc::clone(&world);
    BETWEEN.set(Some(Box::new(move || {
        let mut world = hook.borrow_mut();
        if let Some(act) = world.between.pop_front() {
            world.act(&act);
        }
    })));
    let mut run = Run {
        world: Rc::clone(&world),
        scanner: Scanner::new(path, dir.path().join("state.json")),
        routine: "abcdef"
            .chars()
            .map(|id| format!("synthetic.marker_{id}"))
            .filter(|_| !in_order)
            .collect(),
        warned: Vec::new(),
    };
    for act in &acts {
        match act {
            Act::Scan {
                limits,
                between,
                killed,
            } => {
                run.scan(*limits, between, *killed);
            }
            act => world.borrow_mut().act(act),
        }
    }
    // The clock passes every date, and then only scans go on.
    world.borrow().writer.repair();
    let newest = "select max(newest) from (select max(time_updated) as newest from session_message";
    let of_parts = "union all select max(time_updated) from session_part";
    let newest = format!("{newest} {})", if parts { of_parts } else { "" });
    let newest = world
        .borrow()
        .writer
        .store
        .query_row(&newest, [], |row| row.get::<_, Option<i64>>(0));
    NOW.set(Some(
        clock_ms().max(newest.unwrap().unwrap_or(START)) + MINUTE,
    ));
    let last = Act::Write {
        session: 0,
        shape: Shape::Text,
        after: 0,
    };
    world.borrow_mut().act(&last);
    let messages = world.borrow().written.len();
    let limits = (random.below(1_200) + 1, random.below(4) + 1);
    let mut finished = 0;
    for _ in 0..2 * messages + 30 {
        finished += usize::from(run.scan(limits, &[], false));
        if finished == 2 {
            break;
        }
        move_clock(MINUTE);
    }
    BETWEEN.take();
    let whole = process_canonical_source(
        &run.scanner.source,
        &ScanState::default(),
        CanonicalProcessingOptions::default(),
        clock(),
        &run.scanner.plan,
        None,
    );
    assert_eq!(whole.accounting.len(), 1);
    NOW.set(None);
    let world = world.borrow();
    let lost = world.written.iter();
    let lost = lost.filter(|written| !run.scanner.output.evaluated.contains(&written.marker));
    let losses = lost.map(|written| Loss {
        marker: written.marker.clone(),
        late: written.late,
        // From the scan before it was written on.
        warned: run.warned[written.scans.saturating_sub(1)..].contains(&true),
    });
    Outcome {
        messages,
        losses: losses.collect(),
        chains: [
            run.scanner.output.chains.clone(),
            whole.detection_matches.iter().flat_map(chains).collect(),
        ],
        chains_twice: run.scanner.output.chains_twice,
        chains_untold: run.scanner.output.chains_untold,
        ended: finished == 2,
    }
}

/// `TELLTALE_CLOCK_SEEDS` runs more than the routine number. `TELLTALE_CLOCK_REPORT`
/// names a file for every loss, also of what is known to be missed.
#[test]
fn nothing_written_in_time_is_lost_without_a_warning_whatever_the_clock_does() {
    // Each of these lost a message to an earlier rule for where a scan goes on.
    const KNOWN: &[u64] = &[172, 295, 296, 510, 732, 831];
    let seeds = std::env::var("TELLTALE_CLOCK_SEEDS").map_or_else(
        |_| (0..12).chain(KNOWN.iter().copied()).collect::<Vec<_>>(),
        |seeds| (0..seeds.parse().unwrap()).collect(),
    );
    let mut messages = 0;
    let mut wrong = Vec::new();
    let mut report = String::new();
    for &seed in &seeds {
        let kind = KINDS[(seed % 3) as usize];
        let outcome = play(seed, false);
        messages += outcome.messages;
        if !outcome.ended {
            wrong.push(format!("seed {seed}: never read to the end"));
            report += &format!("{seed} {kind:?} no_end -\n");
        }
        for loss in outcome.losses {
            let class = match (loss.warned, loss.late) {
                (true, _) => "warned",
                // The clock was set back, and the date lies before the overlap.
                (false, true) => "late",
                (false, false) => {
                    wrong.push(format!("seed {seed}: {} was lost", loss.marker));
                    "lost"
                }
            };
            report += &format!("{seed} {kind:?} {class} {}\n", loss.marker);
        }
    }
    if let Ok(path) = std::env::var("TELLTALE_CLOCK_REPORT") {
        std::fs::write(path, format!("{messages} messages\n{report}")).unwrap();
        return;
    }
    let first = &wrong[..wrong.len().min(12)];
    let (failed, all) = (wrong.len(), seeds.len());
    assert!(wrong.is_empty(), "{failed} in {all} sequences: {first:#?}");
    assert!(messages > 0, "the stores were empty");
}

/// Whatever ends a window or a scan between two steps, the scans report each chain that one
/// read of the whole store has. Where messages are dated in another order than they are
/// written, the two can differ. No scan reports one again that two of its windows have.
///
/// In the second run of a sequence no step alone is news, so the detection of a window
/// that holds a second chain whole is held back. A window that finds this chain by
/// looking back then reports it.
#[test]
fn a_chain_is_reported_wherever_windows_and_scans_end() {
    // In the last of these a detection for one chain shows another.
    let seeds = std::env::var("TELLTALE_CLOCK_SEEDS").map_or_else(
        |_| (0..12).chain([42]).collect::<Vec<_>>(),
        |seeds| (0..seeds.parse().unwrap()).collect(),
    );
    let mut chains = 0;
    for seed in seeds {
        let outcome = play(seed, true);
        let [found, whole] = &outcome.chains;
        assert!(outcome.ended && outcome.losses.is_empty(), "seed {seed}");
        let missed = whole.difference(found).count();
        assert_eq!(missed, 0, "seed {seed}: of {} chains", whole.len());
        assert_eq!(outcome.chains_twice, 0, "seed {seed}");
        let outcome = play(seed, false);
        assert_eq!(outcome.chains_twice, 0, "seed {seed}");
        assert_eq!(outcome.chains_untold, 0, "seed {seed}");
        chains += whole.len();
    }
    assert!(chains > 0, "the stores had none");
}
