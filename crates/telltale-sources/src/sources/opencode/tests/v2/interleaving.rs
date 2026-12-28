//! Random interleavings of OpenCode's writes with the reads of a host that
//! keeps its positions itself, with an older library in between and with lost
//! state. Whatever the store holds at the end was handed over, or was reported
//! as left out. Lowered bounds let small stores reach them.

mod writer;

use super::*;
use crate::acquisition::{
    OPENCODE_SQLITE_RESUME_OVERLAP_MS, ResumePosition, acquire_opencode_read, resume_descriptor,
};
use crate::sources::opencode::bounds::{Bounds, PRODUCTION, with_bounds};
use std::collections::BTreeSet;
use telltale_schema::observation::canonical_identity_json;
use writer::{Random, Writer, markers};

struct Host {
    source: Source,
    saved: Vec<ResumePosition>,
    /// Follows the migration guide: the first new position starts from the
    /// old one's checkpoint, and the old one is dropped.
    takes_over: bool,
    /// Markers in observations it got.
    seen: BTreeSet<String>,
    /// Messages it was told are incomplete, by code.
    reported: BTreeSet<(String, String)>,
    /// Markers it was told were left out: of messages older than a sample that
    /// was reported as shortened, and of a message as it was when its read had
    /// no room for it.
    left_out: BTreeSet<String>,
}

const OLD: &str = "session_message";
const NEW: &str = "session_part";

impl Host {
    fn position(&self, stream: &str) -> Option<ResumePosition> {
        self.saved
            .iter()
            .copied()
            .find(|saved| saved.stream == stream)
    }

    fn save(&mut self, position: ResumePosition) {
        self.saved.retain(|saved| saved.stream != position.stream);
        self.saved.push(position);
    }

    /// One window. Whether it was the last one of the store.
    fn window(&mut self, writer: &Writer, limits: (usize, i64), lost: bool) -> bool {
        let descriptor = resume_descriptor(&self.source).unwrap();
        let mut read = descriptor
            .resume(&self.saved)
            .with_window_bytes(Some(limits.0));
        if !self.saved.is_empty() {
            read.options.message_limit = limits.1;
        }
        let options = AcquisitionOptions::new(ObservedAt::new(OBSERVED_AT).unwrap());
        let Ok(batch) = acquire_opencode_read(&self.source, options, read) else {
            return false;
        };
        for observation in &batch.observations {
            let value = match observation.body() {
                ObservationBody::Message(message) => message.content(),
                ObservationBody::Tool(tool) => tool.arguments(),
                _ => None,
            };
            if let Some(value) = value {
                let text = String::from_utf8(canonical_identity_json(value).unwrap()).unwrap();
                self.seen.extend(markers(&text));
            }
        }
        for unit in &batch.quarantined {
            self.reported
                .insert((unit.native_id.clone(), unit.code.to_owned()));
            match unit.code {
                "older_messages_not_sampled" => {
                    self.left_out.extend(writer.up_to(&unit.native_id));
                }
                "oversized_native_cell"
                | "session_capacity_exceeded"
                | "timestamp_capacity_exceeded" => {
                    self.left_out.extend(writer.held_by(&unit.native_id));
                }
                _ => {}
            }
        }
        if lost {
            return false;
        }
        let cut = batch.progress.is_cut();
        if let Some(high_water) = batch.progress.high_water() {
            let old = self
                .position(OLD)
                .filter(|_| self.takes_over && self.position(NEW).is_none());
            let checkpoint = [self.position(NEW), old]
                .into_iter()
                .flatten()
                .map(|saved| saved.checkpoint)
                .fold(high_water, i64::max);
            self.save(ResumePosition {
                stream: batch.progress.stream().unwrap(),
                checkpoint,
                draining: cut,
                continue_after: cut.then_some(high_water),
            });
            if self.takes_over {
                self.saved.retain(|saved| saved.stream != OLD);
            }
        }
        !cut
    }

    /// The host goes back to a library that does not know parts. That one
    /// ignores the position it does not know, and without one of its own it
    /// takes a sample of the newest messages.
    fn old_library(&mut self, writer: &Writer) {
        let Some(newest) = writer.newest().filter(|_| !writer.is_damaged()) else {
            // That one fails on a damaged row.
            return;
        };
        let read = match self.position(OLD) {
            Some(old) => {
                writer.inline_markers(old.checkpoint - OPENCODE_SQLITE_RESUME_OVERLAP_MS, i64::MAX)
            }
            None if self.saved.is_empty() => writer.inline_markers(i64::MIN, i64::MAX),
            None => writer.inline_markers(i64::MIN, 3),
        };
        self.seen.extend(read);
        self.save(ResumePosition {
            stream: OLD,
            checkpoint: newest,
            draining: false,
            continue_after: None,
        });
    }
}

fn run(seed: u64) -> Result<usize, String> {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("opencode.db");
    let mut random = Random::new(!seed);
    let mut writer = Writer::new(seed, &path, !random.one_in(4));
    let mut host = Host {
        source: source(path),
        saved: Vec::new(),
        takes_over: random.one_in(2),
        seen: BTreeSet::new(),
        reported: BTreeSet::new(),
        left_out: BTreeSet::new(),
    };
    writer.work(40);
    if random.one_in(2) {
        // An upgrade: parts were written before a release that reads them.
        host.old_library(&writer);
        writer.restart();
    }
    writer.damages = random.one_in(2);
    for _ in 0..30 {
        let commits = random.below(5);
        writer.work(commits);
        if random.one_in(8) {
            writer.work(8);
            host.old_library(&writer);
            writer.restart();
        }
        let broken = random.one_in(12);
        if broken {
            writer.break_store();
        }
        let limits = (random.below(3_000) + 1, [1, 3, 10, 40][random.below(4)]);
        let lost = random.one_in(8);
        host.window(&writer, limits, lost);
        if broken {
            writer.repair();
        }
    }
    writer.finish();
    let mut windows = 0;
    while !host.window(&writer, (random.below(100_000) + 1, 40), false) {
        windows += 1;
        if windows > 400 {
            return Err(format!("seed {seed}: the backlog never ends"));
        }
    }
    let items = writer.items();
    for item in &items {
        let accounted = match &item.reported_as {
            Some(_) => item.is_told(&host.reported),
            None => host.seen.contains(&item.marker),
        } || host.left_out.contains(&item.marker);
        if !accounted {
            return Err(format!("seed {seed}: {item:?} was lost"));
        }
    }
    Ok(items.len())
}

/// `TELLTALE_INTERLEAVING_SEEDS` runs more than the routine number.
#[test]
fn a_host_loses_nothing_whatever_is_written_between_its_windows() {
    let bounds = Bounds {
        message_parts: 6,
        message_bytes: 2_000,
        read_entries: 14,
        read_reasoning: PRODUCTION.read_reasoning,
        sample_bytes: 12_000,
        recent_parts: 6,
        lost: 6,
        group_rows: 6,
        named: 200,
        untimed: 1_000,
        sessions: 3,
        look_back_rows: (256, 10_000),
        look_back_bytes: (1 << 20, 16 << 20),
    };
    let seeds = std::env::var("TELLTALE_INTERLEAVING_SEEDS")
        .map_or(40, |seeds| seeds.parse::<u64>().unwrap());
    let mut items = 0;
    let mut lost = Vec::new();
    for seed in 1..=seeds {
        match with_bounds(bounds, || run(seed)) {
            Ok(count) => items += count,
            Err(error) => lost.push(error),
        }
    }
    let first = &lost[..lost.len().min(12)];
    assert!(lost.is_empty(), "{} of {seeds}: {first:#?}", lost.len());
    assert!(items > 0, "the stores were empty");
}
