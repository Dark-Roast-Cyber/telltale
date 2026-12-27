//! Codex messages that decide together, in a source whose observations nobody holds.

use super::super::super::acquire_large_source;
use super::sink::{Told, large};
use super::*;
use crate::acquisition::LargeSourceBytes;

const CODEX: (ClientId, &str) = (ClientId::Codex, "codex.sessions");

fn session() -> String {
    json!({"type":"session_meta","payload":{"id":"s"}}).to_string()
}

/// However many events follow each other, they are handed over a few at a time, and none
/// after the sink stopped.
#[test]
fn a_long_run_of_events_is_handed_over_in_parts() {
    let events = 20_000;
    let mut lines = vec![session()];
    lines.extend((0..events).map(|at| codex_event(&format!("text {at}")).to_string()));
    // It repeats the last of them, and not the whole run.
    let last = format!("text {}", events - 1);
    lines.push(codex_message("m", None, &[&last]).to_string());
    let (told, _) = large(CODEX.0, CODEX.1, &lines);
    assert_eq!(told.observations.len(), events + 1);
    assert!(told.most <= 1_024, "{}", told.most);

    let directory = tempdir().unwrap();
    let path = directory.path().canonicalize().unwrap().join("s.jsonl");
    std::fs::write(&path, lines.join("\n")).unwrap();
    let source = jsonl_source(CODEX.0, CODEX.1, path);
    let mut told = Told::default();
    told.holds = Some(1);
    let read = acquire_large_source(&source, options(), LargeSourceBytes::default(), &mut told);
    assert!(read.is_err());
    assert_eq!(told.observations.len(), told.most);
    assert!(told.most <= 1_024, "{}", told.most);
}

/// Whatever order events and responses have, each event is dropped or kept as in a source
/// that is held whole, though a few records are looked at a time. [`large`] compares.
#[test]
fn a_run_in_parts_gives_what_the_whole_run_gives() {
    use crate::acquisition::records::{RUN_BOUNDS, RunBounds, run_bounds};
    let production = run_bounds();
    // The same numbers in every run.
    let mut state = 7u64;
    let mut below = |most: usize| {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (state >> 33) as usize % most
    };
    let mut repeated = 0;
    // One to a few events before a response that repeats only the last of them, or all,
    // after so many records that the part before is as full as it can be, or nearly.
    for bound in 2..7 {
        for held in 0..bound {
            for (events, texts) in [(2, 1), (3, 1), (3, 2), (2, 2), (4, 3)] {
                for by_text in [false, true] {
                    RUN_BOUNDS.set(RunBounds {
                        open: usize::MAX,
                        records: if by_text { 1_000 } else { bound },
                        text: if by_text { bound } else { 1_000 },
                    });
                    let mut lines = vec![session()];
                    // Pairs, as responses alone are in no run together.
                    lines.extend((0..held).map(|at| match at % 2 {
                        1 => codex_event("h").to_string(),
                        _ => codex_message(&format!("h{at}"), None, &["h"]).to_string(),
                    }));
                    let event = |at: usize| ["w", "x", "y", "z"][at];
                    lines.extend((0..events).map(|at| codex_event(event(at)).to_string()));
                    let last = (events - texts..events).map(event).collect::<Vec<_>>();
                    lines.push(codex_message("m", None, &last).to_string());
                    let (told, _) = large(CODEX.0, CODEX.1, &lines);
                    let dropped = held / 2 + if texts == events { events } else { 0 };
                    assert_eq!(told.observations.len(), lines.len() - 1 - dropped);
                }
            }
        }
    }
    for case in 0..600 {
        let texts = ["a", "b"];
        let mut lines = vec![session()];
        for at in 0..40 {
            let events = 1 + below(4);
            let parts = (0..events).map(|_| texts[below(2)]).collect::<Vec<_>>();
            let raw = codex_message(&format!("m{at}"), None, &parts).to_string();
            let events = parts.iter().map(|text| codex_event(text).to_string());
            match below(8) {
                0..3 => lines.extend(events.chain([raw])),
                3..5 => lines.extend([raw].into_iter().chain(events)),
                5 => lines.push(raw),
                6 => lines.extend(events),
                _ if case % 2 == 0 => lines.push(codex_call(&format!("c{at}")).to_string()),
                _ => {}
            }
        }
        RUN_BOUNDS.set(RunBounds {
            open: 1 + below(6) * 1_024,
            records: 1 + below(5),
            text: 1 + below(9),
        });
        let (told, _) = large(CODEX.0, CODEX.1, &lines);
        repeated += lines.len() - 1 - told.observations.len();
    }
    RUN_BOUNDS.set(production);
    assert!(repeated > 1_000, "{repeated}");
}
