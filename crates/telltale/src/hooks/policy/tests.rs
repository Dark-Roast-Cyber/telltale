use super::*;
use serde_json::json;

use crate::hooks::config::{
    CommandWindow, MAX_RISK_WINDOWS, MAX_WINDOW_COMMANDS, MAX_WINDOW_SECONDS, TimeWindow,
};

fn run(action_score: u64, session_score: u64, denied_attempts: u32) -> (Verdict, Basis) {
    let outcome = decide(
        Inputs {
            action_score,
            session_score,
            denied_attempts,
        },
        &Thresholds {
            session_ask: Some(150),
            session_deny: Some(300),
            ..Thresholds::default()
        },
    );
    (outcome.verdict, outcome.basis)
}

/// A call scoring `action` in a session whose lifetime score is `session`.
fn call(action: u64, session: u64) -> Inputs {
    Inputs {
        action_score: action,
        session_score: session,
        denied_attempts: 0,
    }
}

/// A decision in a session where no chain was repeated.
fn decide_counting_all(
    inputs: Inputs,
    thresholds: &Thresholds,
    history: &RiskHistory,
    now_second: i64,
) -> Outcome {
    let counted = Counted {
        action: inputs.action_score,
        session: inputs.session_score,
    };
    decide_with_history(inputs, counted, thresholds, history, now_second)
}

fn time_only() -> Thresholds {
    Thresholds {
        command_windows: Vec::new(),
        ..Thresholds::default()
    }
}

fn window(unit: HooksWindowUnit, size: u32, score: u64, threshold: u64) -> Basis {
    Basis::Window(HooksRiskWindow {
        unit,
        size,
        score,
        threshold,
    })
}

#[test]
fn rollback_does_not_revive_risk_after_a_benign_request_or_clean_result() {
    let t = time_only();
    let advances: [&dyn Fn(&mut RiskHistory); 2] = [
        &|history| history.request(1060, "benign", 0, &t),
        &|history| history.result(1060, Some("first"), 0, &t),
    ];
    for advance in advances {
        let mut history = RiskHistory::default();
        history.request(1000, "first", 180, &t);
        // Without the advance, second 1059 is still inside the 60-second
        // window: 180 + 20 is a deny.
        assert_eq!(
            decide_counting_all(call(20, 180), &t, &history, 1059).verdict,
            Verdict::Deny
        );
        advance(&mut history);
        assert_eq!(
            decide_counting_all(call(20, 180), &t, &history, 1059).verdict,
            Verdict::Ask
        );
    }
}

/// A clock that steps back holds the windows at the latest second
/// recorded: what is recorded meanwhile joins that second, and nothing
/// expires until the clock is past it again.
#[test]
fn a_clock_that_steps_back_holds_the_windows_until_it_catches_up() {
    let t = time_only();
    let mut history = RiskHistory::default();
    history.request(1000, "first", 100, &t);
    history.request(400, "stepped_back", 60, &t);
    let at = |history: &RiskHistory, now| decide_counting_all(call(20, 160), &t, history, now);
    assert_eq!(
        at(&history, 500).basis,
        window(HooksWindowUnit::Seconds, 60, 180, 100)
    );
    assert_eq!(at(&history, 1059).verdict, Verdict::Ask);
    // Both counted at second 1000, so both leave the 60-second window
    // together, and the 300-second window still holds them.
    assert_eq!(
        at(&history, 1060).basis,
        window(HooksWindowUnit::Seconds, 300, 180, 150)
    );
    assert_eq!(at(&history, 1300).verdict, Verdict::Allow);
}

/// One reading far ahead expires everything older than the longest window,
/// then holds the time windows at that second: later points stay in them
/// until the wall clock gets there.
#[test]
fn a_reading_far_ahead_expires_the_windows_then_holds_them() {
    let t = time_only();
    let mut history = RiskHistory::default();
    history.request(1000, "first", 180, &t);
    history.request(1_000_000, "far_ahead", 0, &t);
    assert_eq!(
        decide_counting_all(call(20, 180), &t, &history, 1001).verdict,
        Verdict::Allow
    );
    history.request(1001, "second", 90, &t);
    assert_eq!(
        decide_counting_all(call(20, 270), &t, &history, 500_000).basis,
        window(HooksWindowUnit::Seconds, 60, 110, 100)
    );
    assert_eq!(
        decide_counting_all(call(20, 270), &t, &history, 1_000_300).verdict,
        Verdict::Allow
    );
}

/// One reading behind, then the right time again, forgets nothing: a clock
/// held at the latest second does not take the reading behind as time that
/// passed. Moving what was recorded back to that reading instead would let
/// the next correct reading, two seconds later, expire it from the
/// 60-second window: an ask where this is a deny.
#[test]
fn a_reading_behind_then_a_correct_one_forgets_nothing() {
    let t = time_only();
    let mut history = RiskHistory::default();
    history.request(1000, "first", 180, &t);
    history.request(939, "behind", 0, &t);
    assert_eq!(
        decide_counting_all(call(60, 180), &t, &history, 1002).basis,
        window(HooksWindowUnit::Seconds, 60, 240, 200)
    );
}

#[test]
fn explicit_zero_lifetime_thresholds_still_cover_all_scored_requests() {
    let inputs = call(1, 0);
    let mut t = Thresholds::default();
    assert_eq!(decide(inputs, &t).verdict, Verdict::Allow);
    t.session_ask = Some(0);
    assert_eq!(decide(inputs, &t).verdict, Verdict::Ask);
    t.session_deny = Some(0);
    assert_eq!(decide(inputs, &t).verdict, Verdict::Deny);
}

#[test]
fn time_windows_expire_independently_at_the_boundary() {
    let t = time_only();
    let mut history = RiskHistory::default();
    history.request(1000, "first", 100, &t);
    history.request(1000, "second", 80, &t);
    let check = |now| decide_counting_all(call(20, 5000), &t, &history, now);
    assert_eq!(check(1059).verdict, Verdict::Deny);
    assert_eq!(
        check(1060).basis,
        window(HooksWindowUnit::Seconds, 300, 200, 150)
    );
    assert_eq!(check(1299).verdict, Verdict::Ask);
    assert_eq!(check(1300).verdict, Verdict::Allow);
}

#[test]
fn command_risk_tracks_the_original_request_across_late_results_and_idle_time() {
    let mut t = Thresholds::default();
    t.command_windows.truncate(1);
    let mut history = RiskHistory::default();
    history.request(10, "original", 70, &t);
    for id in ["a", "b", "c"] {
        history.request(20, id, 0, &t);
    }
    history.result(1000, Some("original"), 110, &t);
    // Time says ask (130); the last five requests say deny (200).
    let hit = decide_counting_all(call(20, 180), &t, &history, 1001);
    assert_eq!(hit.verdict, Verdict::Deny);
    assert_eq!(hit.basis, window(HooksWindowUnit::Commands, 5, 200, 200));
    history.request(1001, "benign", 0, &t);
    assert_eq!(
        decide_counting_all(call(20, 180), &t, &history, 1002).verdict,
        Verdict::Ask
    );
    assert_eq!(
        decide_counting_all(call(20, 180), &t, &history, 1300).verdict,
        Verdict::Allow
    );
}

/// A five-command window, deny at 200, and no time windows.
fn five_commands() -> Thresholds {
    Thresholds {
        time_windows: Vec::new(),
        command_windows: vec![CommandWindow {
            commands: 5,
            ask: 100,
            deny: 200,
        }],
        ..Thresholds::default()
    }
}

/// No rolling windows at all.
fn no_windows() -> Thresholds {
    Thresholds {
        time_windows: Vec::new(),
        command_windows: Vec::new(),
        ..Thresholds::default()
    }
}

/// A result that arrives while the command windows are off finds no slot
/// to add to: nothing was kept for them. Once they are back, a 55-point
/// call is judged on its own score, not on 55 + 100 + 55 = 210.
#[test]
fn a_result_while_the_command_windows_are_off_finds_no_slot() {
    let mut history = RiskHistory::default();
    history.request(1000, "first", 55, &five_commands());
    history.result(1001, Some("first"), 100, &no_windows());
    let next = decide_counting_all(call(55, 155), &five_commands(), &history, 1002);
    assert_eq!(
        (next.verdict, next.basis),
        (Verdict::Ask, Basis::ActionScore)
    );
}

/// A call that counts nowhere while the command windows are off drops the
/// slots kept for them too, its request's result included.
#[test]
fn a_call_that_counts_nowhere_while_the_command_windows_are_off_drops_the_slots() {
    let mut history = RiskHistory::default();
    history.request(1000, "first", 55, &five_commands());
    history.result(1001, Some("first"), 100, &five_commands());
    history.advance(1002, &no_windows());
    let next = decide_counting_all(call(55, 155), &five_commands(), &history, 1003);
    assert_eq!(
        (next.verdict, next.basis),
        (Verdict::Ask, Basis::ActionScore)
    );
}

/// A window of N commands is the call and the N - 1 requests before it,
/// whichever window keeps the history.
#[test]
fn a_command_window_counts_the_call_and_the_requests_before_it() {
    let t = Thresholds {
        time_windows: Vec::new(),
        command_windows: vec![
            CommandWindow {
                commands: 2,
                ask: 50,
                deny: 1000,
            },
            CommandWindow {
                commands: 3,
                ask: 60,
                deny: 1000,
            },
        ],
        ..Thresholds::default()
    };
    let mut history = RiskHistory::default();
    history.request(1000, "older", 40, &t);
    history.request(1000, "newer", 0, &t);
    assert_eq!(
        decide_counting_all(call(20, 40), &t, &history, 1000).basis,
        window(HooksWindowUnit::Commands, 3, 60, 60)
    );
}

/// The strictest verdict wins whatever reached it, and among the bases
/// that reach it the action's own score, the lifetime score and the
/// windows are named in that order. History never touches an unscored call.
#[test]
fn the_strictest_verdict_wins_across_windows_and_thresholds() {
    let mut t = Thresholds {
        time_windows: vec![TimeWindow {
            seconds: 60,
            ask: 50,
            deny: 1000,
        }],
        command_windows: vec![
            CommandWindow {
                commands: 3,
                ask: 60,
                deny: 60,
            },
            CommandWindow {
                commands: 2,
                ask: 60,
                deny: 60,
            },
        ],
        ..Thresholds::default()
    };
    let mut history = RiskHistory::default();
    history.request(1000, "earlier", 40, &t);
    let commands = window(HooksWindowUnit::Commands, 3, 60, 60);
    let basis =
        |t: &Thresholds, action| decide_counting_all(call(action, 40), t, &history, 1000).basis;
    // The time window asks, both command windows deny: the first denies.
    assert_eq!(basis(&t, 20), commands);
    assert_eq!(basis(&t, 0), Basis::NoFinding);
    t.action_ask = 20;
    t.session_ask = Some(0);
    assert_eq!(basis(&t, 20), commands);
    t.session_deny = Some(60);
    assert_eq!(basis(&t, 20), Basis::SessionScore);
    t.action_deny = 20;
    assert_eq!(basis(&t, 20), Basis::ActionScore);
}

/// The windows hold a share of the lifetime score's points, so one never
/// counts more than the lifetime score with the call's; a ledger edited
/// to say otherwise is read as the lifetime score allows.
#[test]
fn a_window_never_counts_more_than_the_lifetime_score() {
    let t = time_only();
    let mut history = RiskHistory::default();
    history.request(1000, "first", 180, &t);
    assert_eq!(
        decide_counting_all(call(20, 0), &t, &history, 1000).basis,
        Basis::BelowThreshold
    );
    assert_eq!(
        decide_counting_all(call(20, 100), &t, &history, 1000).basis,
        window(HooksWindowUnit::Seconds, 60, 120, 100)
    );
    assert_eq!(
        decide_counting_all(call(20, u64::MAX - 10), &t, &history, 1000).basis,
        window(HooksWindowUnit::Seconds, 60, 200, 200)
    );
}

/// What a shorter configuration stopped keeping stays gone when a longer
/// one returns, and with no windows nothing is kept at all.
#[test]
fn history_kept_follows_the_longest_window_configured() {
    let long = Thresholds::default();
    let short = Thresholds {
        time_windows: vec![TimeWindow {
            seconds: 60,
            ask: 100,
            deny: 200,
        }],
        command_windows: vec![CommandWindow {
            commands: 2,
            ask: 100,
            deny: 200,
        }],
        ..Thresholds::default()
    };
    let mut history = RiskHistory::default();
    history.request(1000, "first", 140, &long);
    history.request(1000, "second", 0, &long);
    history.request(1100, "third", 0, &short);
    assert_eq!(
        decide_counting_all(call(20, 140), &long, &history, 1100).basis,
        Basis::BelowThreshold
    );
    let mut history = RiskHistory::default();
    history.request(1000, "first", 140, &long);
    let off = Thresholds {
        time_windows: Vec::new(),
        command_windows: Vec::new(),
        ..Thresholds::default()
    };
    history.request(1000, "second", 0, &off);
    assert!(history.seconds.is_empty() && history.commands.is_empty());
}

/// At the configuration's limits the history holds at most one total per
/// second of the longest time window and one slot per command before the
/// call in the longest command window, whatever the session did. A window
/// past the limits, which only an unvalidated configuration has, is
/// ignored.
#[test]
fn history_is_bounded_by_the_configuration_limits() {
    let mut t = Thresholds {
        time_windows: (0..MAX_RISK_WINDOWS)
            .map(|n| TimeWindow {
                seconds: MAX_WINDOW_SECONDS - n as u32,
                ask: u64::MAX,
                deny: u64::MAX,
            })
            .collect(),
        command_windows: (0..MAX_RISK_WINDOWS)
            .map(|n| CommandWindow {
                commands: MAX_WINDOW_COMMANDS - n as u32,
                ask: u64::MAX,
                deny: u64::MAX,
            })
            .collect(),
        ..Thresholds::default()
    };
    t.time_windows[MAX_RISK_WINDOWS - 1].seconds = u32::MAX;
    t.command_windows[MAX_RISK_WINDOWS - 1].commands = u32::MAX;
    let start = 1_800_000_000;
    let mut history = RiskHistory::default();
    for second in start..start + 2 * i64::from(MAX_WINDOW_SECONDS) {
        let record_id = crate::hooks::telemetry::new_record_id();
        history.request(second, &record_id, u64::MAX / 2, &t);
        history.result(second, Some(&record_id), u64::MAX / 2, &t);
    }
    assert_eq!(history.seconds.len(), MAX_WINDOW_SECONDS as usize);
    assert_eq!(history.commands.len(), MAX_WINDOW_COMMANDS as usize - 1);
    // About 186 KB of JSON, saturated scores included; the ledger has no
    // size cap of its own to stay under.
    let json = serde_json::to_vec(&history).unwrap();
    assert!(json.len() < 200_000, "{}", json.len());
    // What this code keeps at the limits is what a ledger may hold.
    let read: RiskHistory = serde_json::from_slice(&json).unwrap();
    assert_eq!(serde_json::to_vec(&read).unwrap(), json);
}

/// A stored history is read only as this code could have written it: a
/// ledger edited past the limits, with seconds out of order or ahead of the
/// clock, or with an overlong record ID, does not load.
#[test]
fn a_stored_history_past_the_limits_or_out_of_order_does_not_load() {
    let t = Thresholds::default();
    let mut history = RiskHistory::default();
    history.request(1000, "tth:00000000000000000000000000000001", 40, &t);
    history.request(1010, "tth:00000000000000000000000000000002", 60, &t);
    let written = serde_json::to_value(&history).unwrap();
    // `count` consecutive seconds up to the clock, 1010.
    let seconds = |count: i64| {
        (1011 - count..1011)
            .map(|second| json!([second, 1]))
            .collect::<Vec<_>>()
    };
    let slots = |count: usize| {
        (0..count)
            .map(|n| json!([format!("tth:{n:032x}"), 0]))
            .collect::<Vec<_>>()
    };
    let cases = [
        (
            "the totals of a whole longest window",
            "seconds",
            json!(seconds(i64::from(MAX_WINDOW_SECONDS))),
            true,
        ),
        (
            "a total past the longest window",
            "seconds",
            json!(seconds(i64::from(MAX_WINDOW_SECONDS) + 1)),
            false,
        ),
        (
            "a second counted twice",
            "seconds",
            json!([[1000, 40], [1000, 60]]),
            false,
        ),
        (
            "seconds out of order",
            "seconds",
            json!([[1010, 60], [1000, 40]]),
            false,
        ),
        (
            "a second past the clock",
            "seconds",
            json!([[1000, 40], [1011, 60]]),
            false,
        ),
        (
            "the slots of the longest command window",
            "commands",
            json!(slots(MAX_WINDOW_COMMANDS as usize - 1)),
            true,
        ),
        (
            "a slot past the longest command window",
            "commands",
            json!(slots(MAX_WINDOW_COMMANDS as usize)),
            false,
        ),
        (
            "an overlong record ID",
            "commands",
            json!([[format!("tth:{:033x}", 1), 0]]),
            false,
        ),
    ];
    for (case, field, value, loads) in cases {
        let mut stored = written.clone();
        stored[field] = value;
        let read = serde_json::from_value::<RiskHistory>(stored);
        assert_eq!(read.is_ok(), loads, "{case}: {read:?}");
    }
    let read: RiskHistory = serde_json::from_value(written.clone()).unwrap();
    assert_eq!(serde_json::to_value(&read).unwrap(), written);
}

#[test]
fn unscored_calls_are_allowed_even_in_hot_sessions() {
    assert_eq!(run(0, 10_000, 99), (Verdict::Allow, Basis::NoFinding));
}

#[test]
fn action_thresholds() {
    assert_eq!(run(20, 0, 0), (Verdict::Allow, Basis::BelowThreshold));
    assert_eq!(run(50, 0, 0), (Verdict::Ask, Basis::ActionScore));
    assert_eq!(run(90, 0, 0), (Verdict::Deny, Basis::ActionScore));
    assert_eq!(run(115, 0, 0), (Verdict::Deny, Basis::ActionScore));
}

#[test]
fn cumulative_session_risk_escalates_low_actions() {
    // Individually low (20) actions: ask once the session reaches 150, deny at 300.
    assert_eq!(run(20, 120, 0), (Verdict::Allow, Basis::BelowThreshold));
    assert_eq!(run(20, 130, 0), (Verdict::Ask, Basis::SessionScore));
    assert_eq!(run(20, 280, 0), (Verdict::Deny, Basis::SessionScore));
}

#[test]
fn repeated_denials_harden_the_session() {
    assert_eq!(run(20, 0, 2), (Verdict::Allow, Basis::BelowThreshold));
    assert_eq!(run(20, 0, 3), (Verdict::Deny, Basis::RepeatedDenials));
}

/// A call that repeats a chain is decided on its full score, adds only the rest to
/// the windows and the lifetime score, and never counts for less than its score.
#[test]
fn a_repeated_chain_counts_once_in_every_total() {
    let t = Thresholds {
        session_ask: Some(150),
        session_deny: Some(300),
        ..time_only()
    };
    let mut history = RiskHistory::default();
    history.request(1000, "first", 65, &t);
    // The session's 260 points hold three repeats of 50.
    let decide = |action: u64, counted: u64, session: u64, t: &Thresholds| {
        let counted = Counted {
            action: counted,
            session,
        };
        decide_with_history(call(action, 260), counted, t, &history, 1001)
    };
    let repeated = decide(65, 15, 110, &t);
    assert_eq!(repeated.basis, Basis::ActionScore);
    assert_eq!(repeated.verdict, Verdict::Ask);
    assert_eq!(repeated.session_score_after, 325, "the record adds it all");
    assert_eq!(decide(20, 20, 110, &t).basis, Basis::BelowThreshold);
    assert_eq!(decide(20, 20, 130, &t).basis, Basis::SessionScore);
    let strict = Thresholds {
        time_windows: vec![TimeWindow {
            seconds: 60,
            ask: 30,
            deny: 85,
        }],
        ..t
    };
    let hit = decide(
        90,
        15,
        110,
        &Thresholds {
            action_deny: 95,
            ..strict
        },
    );
    assert_eq!(hit.basis, window(HooksWindowUnit::Seconds, 60, 90, 85));
}
