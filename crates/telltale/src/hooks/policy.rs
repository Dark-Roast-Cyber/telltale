//! Host promotion policy: turns Telltale action scores plus session history
//! into a verdict. Telltale decides what was detected; this decides what to do.
//!
//! Session history is the lifetime ledger (scores and denied attempts) and
//! [`RiskHistory`], the rolling risk the time and command windows read.

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};
use telltale_schema::hooks_record::{HooksRiskWindow, HooksWindowUnit};

use crate::hooks::config::{MAX_WINDOW_COMMANDS, MAX_WINDOW_SECONDS, Thresholds};
use crate::hooks::state::{MAX_TIME_MS, Verdict};
use crate::hooks::telemetry::RECORD_ID_BYTES;

/// Why a verdict was reached. Stable snake_case labels for telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Basis {
    /// No Telltale action was anchored at this call.
    NoFinding,
    /// Scored, but below every threshold.
    BelowThreshold,
    ActionScore,
    /// The session's lifetime score reached a threshold.
    SessionScore,
    /// A rolling window reached a threshold. Recorded as `session_score`,
    /// with the window beside it.
    Window(HooksRiskWindow),
    RepeatedDenials,
    /// The hook could not evaluate (infrastructure failure); `on_error` applied.
    EvaluationGap,
    /// The tool input could not be fully evaluated; `on_unevaluable` applied.
    UnevaluableInput,
}

impl Basis {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoFinding => "no_finding",
            Self::BelowThreshold => "below_threshold",
            Self::ActionScore => "action_score",
            Self::SessionScore | Self::Window(_) => "session_score",
            Self::RepeatedDenials => "repeated_denials",
            Self::EvaluationGap => "evaluation_gap",
            Self::UnevaluableInput => "unevaluable_input",
        }
    }
}

/// The session's rolling risk, which [`Thresholds::time_windows`] and
/// [`Thresholds::command_windows`] read: one total per Unix second that
/// scored, and one slot per tool request. Each is kept only as far back as
/// the longest configured window of its kind reaches, so the limits
/// validation sets bound it: at most 3600 totals and 1023 slots. A window
/// validation would refuse, in a configuration handed over unvalidated, is
/// ignored, here and when deciding. A window made longer later starts from
/// what was kept. A slot is keyed by its request's decision record ID, so a
/// result that comes back later adds to its own request instead of taking a
/// slot.
///
/// The session's lifetime score counts every point recorded here, saturating
/// at `u64::MAX`, so no window holds more than that score.
///
/// On read, too many totals or slots, seconds out of order or ahead of the
/// clock, a clock past the year 9998, or an overlong record ID reset the ledger. These are structural
/// checks: the agent's OS user can still change the points, times or IDs.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(try_from = "StoredRiskHistory")]
pub struct RiskHistory {
    /// The latest second recorded ([`Self::clock`]).
    last_second: i64,
    /// `(second, points)`, oldest first, one entry per second that scored.
    seconds: VecDeque<(i64, u64)>,
    /// `(decision record ID, points)` per request, oldest first.
    commands: VecDeque<(String, u64)>,
}

impl RiskHistory {
    /// The windows' clock: the wall clock in whole seconds, never earlier
    /// than the latest second recorded. Hooks run as separate processes, so
    /// no monotonic clock spans a session; holding the clock is what keeps
    /// the windows in order instead.
    ///
    /// - A clock that steps back holds the windows where they were until it
    ///   catches up: nothing expires meanwhile, and nothing that had expired
    ///   comes back.
    /// - A clock that steps forward expires what that much real time would.
    /// - One reading far ahead does both: it expires what the step would,
    ///   then holds the time windows at that second until the wall clock
    ///   reaches it, which can be the rest of the session. Until then every
    ///   point the time windows record stays in them. Command windows do not
    ///   read the clock.
    fn clock(&self, now_second: i64) -> i64 {
        now_second.max(self.last_second)
    }

    /// Move the clock to `now_second` and drop the seconds and slots no
    /// window reaches any more, adding nothing: for a call that counts
    /// nowhere. A call a grant covered was decided on the windows at that
    /// second, so a clock that steps back later must not show points that
    /// had expired for it.
    pub(super) fn advance(&mut self, now_second: i64, thresholds: &Thresholds) {
        self.add_time(now_second, 0, thresholds);
        self.trim_commands(thresholds);
    }

    /// Move the clock to `now_second`, drop seconds no time window reaches
    /// any more, and add `points` to the current second.
    fn add_time(&mut self, now_second: i64, points: u64, thresholds: &Thresholds) {
        let now = self.clock(now_second);
        self.last_second = now;
        let longest = thresholds
            .time_windows
            .iter()
            .filter(|window| window.check().is_ok())
            .map(|window| window.seconds)
            .max()
            .unwrap_or(0);
        let since = now.saturating_sub(i64::from(longest));
        while self
            .seconds
            .front()
            .is_some_and(|&(second, _)| second <= since)
        {
            self.seconds.pop_front();
        }
        if longest == 0 || points == 0 {
            return;
        }
        match self.seconds.back_mut() {
            Some((second, total)) if *second == now => *total = total.saturating_add(points),
            _ => self.seconds.push_back((now, points)),
        }
    }

    /// Count a tool request: its `points` ([`Counted::action`]) at
    /// `now_second`, and a slot of its own under its decision record ID. A
    /// request with no points still takes a slot, so benign calls move the
    /// command windows on.
    pub(super) fn request(
        &mut self,
        now_second: i64,
        record_id: &str,
        points: u64,
        thresholds: &Thresholds,
    ) {
        self.add_time(now_second, points, thresholds);
        self.commands.push_back((record_id.to_owned(), points));
        self.trim_commands(thresholds);
    }

    /// Drop the slots no command window reaches any more, oldest first, as
    /// [`Self::add_time`] drops seconds: every path that records anything
    /// trims, so the slots never outlive the configuration that keeps them.
    fn trim_commands(&mut self, thresholds: &Thresholds) {
        let longest = thresholds
            .command_windows
            .iter()
            .filter(|window| window.check().is_ok())
            .map(|window| window.commands)
            .max()
            .unwrap_or(0);
        // A decision counts its own call beside the history, so a window of
        // N commands needs only the N - 1 requests before it.
        let kept = (longest as usize).saturating_sub(1);
        let expired = self.commands.len().saturating_sub(kept);
        self.commands.drain(..expired);
    }

    /// Count a tool result: its `points` at `now_second`, and in its
    /// request's slot while that request (`record_id`, the request's
    /// decision record) is still in the command windows. A result takes no
    /// slot of its own, and a slot no configured window reaches any more is
    /// dropped before the result looks for it.
    pub(super) fn result(
        &mut self,
        now_second: i64,
        record_id: Option<&str>,
        points: u64,
        thresholds: &Thresholds,
    ) {
        self.add_time(now_second, points, thresholds);
        self.trim_commands(thresholds);
        let Some(record_id) = record_id else {
            return;
        };
        if let Some((_, total)) = self
            .commands
            .iter_mut()
            .find(|(request, _)| request == record_id)
        {
            *total = total.saturating_add(points);
        }
    }

    /// The points recorded in the `seconds` seconds up to `now`, `now`
    /// included.
    fn in_last_seconds(&self, now: i64, seconds: u32) -> u64 {
        let since = now.saturating_sub(i64::from(seconds));
        self.seconds
            .iter()
            .rev()
            .take_while(|(second, _)| *second > since)
            .fold(0, |sum, (_, points)| sum.saturating_add(*points))
    }

    /// The points of the `requests` most recent requests.
    fn in_last_requests(&self, requests: usize) -> u64 {
        self.commands
            .iter()
            .rev()
            .take(requests)
            .fold(0, |sum, (_, points)| sum.saturating_add(*points))
    }

    /// The strictest verdict any window reaches for a call scoring `action`
    /// at `now_second`, and the first window that reaches it: time windows,
    /// then command windows, each in configuration order. The call adds
    /// `counted` to a window, which holds no less than `action` with it.
    ///
    /// A window's score is capped at `lifetime`, the session's lifetime
    /// score with the call's. The history holds a share of the same points,
    /// so only a ledger edited by hand holds more, and a record must not
    /// name a window score its own session scores cannot explain.
    fn strictest(
        &self,
        now_second: i64,
        (action, counted): (u64, u64),
        lifetime: u64,
        thresholds: &Thresholds,
    ) -> Option<(Verdict, HooksRiskWindow)> {
        let now = self.clock(now_second);
        let score = |history: u64| {
            let score = counted.saturating_add(history).max(action);
            score.min(lifetime)
        };
        let time = thresholds
            .time_windows
            .iter()
            .filter(|window| window.check().is_ok())
            .map(|window| {
                let score = score(self.in_last_seconds(now, window.seconds));
                window_verdict(
                    HooksWindowUnit::Seconds,
                    window.seconds,
                    score,
                    window.ask,
                    window.deny,
                )
            });
        let commands = thresholds
            .command_windows
            .iter()
            .filter(|window| window.check().is_ok())
            .map(|window| {
                // The call itself is the window's last command.
                let earlier = (window.commands as usize).saturating_sub(1);
                let score = score(self.in_last_requests(earlier));
                window_verdict(
                    HooksWindowUnit::Commands,
                    window.commands,
                    score,
                    window.ask,
                    window.deny,
                )
            });
        let mut first_ask = None;
        for (verdict, window) in time.chain(commands).flatten() {
            if verdict == Verdict::Deny {
                return Some((verdict, window));
            }
            first_ask.get_or_insert((verdict, window));
        }
        first_ask
    }
}

/// What one window says about a call whose score in it is `score`.
fn window_verdict(
    unit: HooksWindowUnit,
    size: u32,
    score: u64,
    ask: u64,
    deny: u64,
) -> Option<(Verdict, HooksRiskWindow)> {
    let (verdict, threshold) = if score >= deny {
        (Verdict::Deny, deny)
    } else if score >= ask {
        (Verdict::Ask, ask)
    } else {
        return None;
    };
    let window = HooksRiskWindow {
        unit,
        size,
        score,
        threshold,
    };
    Some((verdict, window))
}

/// A [`RiskHistory`] as a ledger holds it, before it is checked.
#[derive(Default, Deserialize)]
#[serde(default)]
struct StoredRiskHistory {
    last_second: i64,
    seconds: Vec<(i64, u64)>,
    commands: Vec<(String, u64)>,
}

impl TryFrom<StoredRiskHistory> for RiskHistory {
    type Error = &'static str;

    /// Check the shape of the history: no more totals and slots than the
    /// longest windows validation allows, seconds in strictly increasing
    /// order and none past the clock, a clock at a time that a ledger can
    /// hold, and record IDs no longer than those it writes. Trimming reads the seconds from the front and the windows
    /// from the back, so anything else could keep points no window should
    /// see, or more than any window holds.
    fn try_from(stored: StoredRiskHistory) -> Result<Self, Self::Error> {
        if stored.seconds.len() > MAX_WINDOW_SECONDS as usize {
            return Err("more second totals than the longest time window has seconds");
        }
        let increasing = stored.seconds.windows(2).all(|pair| pair[0].0 < pair[1].0);
        let within_clock = stored
            .seconds
            .last()
            .is_none_or(|&(second, _)| second <= stored.last_second);
        if !increasing || !within_clock {
            return Err("second totals out of order or past the clock");
        }
        if stored.last_second > MAX_TIME_MS / 1000 {
            return Err("a clock past the times a ledger can hold");
        }
        if stored.commands.len() >= MAX_WINDOW_COMMANDS as usize {
            return Err("more command slots than the longest command window keeps");
        }
        if stored
            .commands
            .iter()
            .any(|(record_id, _)| record_id.len() > RECORD_ID_BYTES)
        {
            return Err("a command slot's record ID is longer than a record ID");
        }
        Ok(Self {
            last_second: stored.last_second,
            seconds: stored.seconds.into(),
            commands: stored.commands.into(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Inputs {
    /// Highest Telltale promotion score among actions anchored at this call.
    pub action_score: u64,
    /// Cumulative session score before this call.
    pub session_score: u64,
    /// Denied attempts earlier in this session.
    pub denied_attempts: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outcome {
    pub verdict: Verdict,
    pub basis: Basis,
    /// Session score including this call.
    pub session_score_after: u64,
}

/// The decision for a call in a session with no rolling history: a fresh
/// session's, or a call decided on its own score.
pub fn decide(inputs: Inputs, thresholds: &Thresholds) -> Outcome {
    let counted = Counted {
        action: inputs.action_score,
        session: inputs.session_score,
    };
    decide_with_history(inputs, counted, thresholds, &RiskHistory::default(), 0)
}

/// What the thresholds on more than one call add up. A stopped call completes its
/// chain again on the next try, and each try is decided on its full score. Added up,
/// the chain counts once, so that repeating one call stops unrelated ones no sooner
/// than its own points do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Counted {
    /// The call's points: its score without a chain an earlier call completed.
    pub(super) action: u64,
    /// The session's points before the call.
    pub(super) session: u64,
}

impl Counted {
    /// The session's points with a call scoring `action`, and never fewer than that
    /// score.
    pub(super) fn lifetime(self, action: u64) -> u64 {
        self.session.saturating_add(self.action).max(action)
    }
}

/// Escalation ladder. Unscored calls are always allowed: session history
/// raises scrutiny of risky calls, it never blocks benign ones. The strictest
/// verdict wins; the basis named for it is the first that reaches it of the
/// action's own score, repeated denials, the lifetime score and the rolling
/// windows of `history` at `now_second`.
pub(super) fn decide_with_history(
    inputs: Inputs,
    counted: Counted,
    thresholds: &Thresholds,
    history: &RiskHistory,
    now_second: i64,
) -> Outcome {
    let lifetime = counted.lifetime(inputs.action_score);
    let after = inputs.session_score.saturating_add(inputs.action_score);
    let outcome = |verdict, basis| Outcome {
        verdict,
        basis,
        session_score_after: after,
    };
    if inputs.action_score == 0 {
        return outcome(Verdict::Allow, Basis::NoFinding);
    }
    if inputs.action_score >= thresholds.action_deny {
        return outcome(Verdict::Deny, Basis::ActionScore);
    }
    if thresholds.repeated_denials > 0 && inputs.denied_attempts >= thresholds.repeated_denials {
        return outcome(Verdict::Deny, Basis::RepeatedDenials);
    }
    if thresholds.session_deny.is_some_and(|deny| lifetime >= deny) {
        return outcome(Verdict::Deny, Basis::SessionScore);
    }
    let scores = (inputs.action_score, counted.action);
    let window = history.strictest(now_second, scores, after, thresholds);
    if let Some((Verdict::Deny, window)) = window {
        return outcome(Verdict::Deny, Basis::Window(window));
    }
    if inputs.action_score >= thresholds.action_ask {
        return outcome(Verdict::Ask, Basis::ActionScore);
    }
    if thresholds.session_ask.is_some_and(|ask| lifetime >= ask) {
        return outcome(Verdict::Ask, Basis::SessionScore);
    }
    if let Some((verdict, window)) = window {
        return outcome(verdict, Basis::Window(window));
    }
    outcome(Verdict::Allow, Basis::BelowThreshold)
}

#[cfg(test)]
mod tests;
