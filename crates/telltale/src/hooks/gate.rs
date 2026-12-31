//! The one place a hook's answer is released to the harness.
//!
//! A harness hook can stop a tool call in three ways: a decision on stdout, a
//! non-zero exit status, or by not returning in time when the harness is set
//! to block on a failed hook. In detect-only mode none of them may happen,
//! whatever the rest of the hook did: a rule matched, the payload was
//! unreadable, the configuration is broken, or the code panicked. So nothing
//! in the hook writes to stdout or picks the exit status on its own. It
//! builds an [`Answer`], and the [`Gate`] decides what leaves the process.
//!
//! The gate is closed unless the configuration was read and says
//! `mode: enforce`. Every other state is detect-only, including "no
//! configuration" and "a configuration that could not be loaded and never
//! asked for enforcement".

use std::time::Duration;

use serde_json::Value;

use crate::hooks::config::{Config, Mode};
use crate::hooks::engine::{HOOK_DEADLINE, Limits, PIECE_SCAN_LIMIT};

/// What a hook would give the harness: stdout JSON and an exit status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub output: Option<Value>,
    pub exit_code: i32,
}

impl Answer {
    /// No opinion: nothing on stdout, success.
    pub const NONE: Self = Self {
        output: None,
        exit_code: 0,
    };

    /// `output` on stdout (if any) and success.
    pub fn output(output: Option<Value>) -> Self {
        Self {
            output,
            exit_code: 0,
        }
    }

    /// Nothing on stdout and a failure status. What that means is the
    /// harness's business: Copilot CLI blocks the call, others carry on.
    pub fn exit(exit_code: i32) -> Self {
        Self {
            output: None,
            exit_code,
        }
    }
}

/// Whether this hook invocation may influence the harness at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    /// Nothing reaches the harness: empty stdout, exit status 0, on time.
    DetectOnly,
    /// The answer is released as built.
    Enforce,
}

/// How long a detect-only hook may run before it gives up and exits 0. The
/// harness holds the call until then, for an answer that never comes, so this
/// is as short as ordinary calls allow: only waiting (a lock another process
/// holds, an evaluator that does not answer, input that never ends) was
/// measured to take longer. It is also below the 30 s the generated settings
/// give a pre-execution hook, so a stalled hook is never a block where the
/// harness is set to block on a hook that times out; an operator who sets a
/// shorter timeout together with a block-on-failure option has asked for
/// blocking by other means.
pub const DETECT_ONLY_DEADLINE: Duration = Duration::from_secs(10);

/// What a detect-only hook keeps of [`DETECT_ONLY_DEADLINE`] for the scan that
/// follows its last wait, and for the record of a call it does not evaluate.
const DETECT_ONLY_SCAN_TIME: Duration = Duration::from_secs(1);

/// The longest a detect-only hook waits for the evaluator. It leaves 3 s to
/// build the pipeline here when no answer came. How the evaluator divides the
/// wait is beside its own margin (`evaluator::protocol`).
pub const DETECT_ONLY_EVALUATOR_WAIT: Duration = Duration::from_secs(6);
const _: () = assert!(
    DETECT_ONLY_EVALUATOR_WAIT.as_secs() + 3 + DETECT_ONLY_SCAN_TIME.as_secs()
        <= DETECT_ONLY_DEADLINE.as_secs()
);

impl Gate {
    /// The gate for a configuration as the host loaded it. `declares_enforce`
    /// is asked only when the configuration did not load: whether what could
    /// not be loaded still asks for enforcement.
    pub fn for_config<E>(
        loaded: &Result<Config, E>,
        declares_enforce: impl FnOnce() -> bool,
    ) -> Self {
        match loaded {
            Ok(config) => Self::for_mode(config.mode),
            Err(_) if declares_enforce() => Self::Enforce,
            Err(_) => Self::DetectOnly,
        }
    }

    pub fn for_mode(mode: Mode) -> Self {
        match mode {
            Mode::Enforce => Self::Enforce,
            Mode::Observe => Self::DetectOnly,
        }
    }

    /// The time limits of a hook behind this gate.
    pub fn limits(self) -> Limits {
        let limits = Limits::default();
        match self {
            Self::DetectOnly => limits.within(DETECT_ONLY_DEADLINE - DETECT_ONLY_SCAN_TIME),
            Self::Enforce => limits,
        }
    }

    /// The longest a hook behind this gate waits for the evaluator, from the
    /// hook's start. What is left is for evaluating in-process.
    pub fn evaluator_wait(self) -> Duration {
        match self {
            Self::DetectOnly => DETECT_ONLY_EVALUATOR_WAIT,
            Self::Enforce => HOOK_DEADLINE - PIECE_SCAN_LIMIT,
        }
    }

    /// What the harness is given for `answer`.
    pub fn release(self, answer: Answer) -> Answer {
        match self {
            Self::DetectOnly => Answer::NONE,
            Self::Enforce => answer,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::DetectOnly => "detect_only",
            Self::Enforce => "enforce",
        }
    }
}

#[cfg(test)]
mod tests;
