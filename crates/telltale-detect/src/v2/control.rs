//! Caller-owned, cooperative scan control: an optional monotonic deadline and
//! an optional cancellation flag, checked at bounded unit boundaries.
//!
//! Control never preempts work. Evaluation checks it between sessions and while
//! charging its work budget, and the caller's runtime checks it between
//! sources. A unit in progress (one bounded read, one projection) finishes
//! first; a blocked OS read can outlast a deadline.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::Instant;

/// Why a controlled scan stopped before finishing its work.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[non_exhaustive]
pub enum ScanStop {
    /// The caller's cancellation flag was set.
    Cancelled,
    /// The caller's monotonic deadline passed.
    DeadlineExceeded,
}

impl ScanStop {
    /// Closed, content-free code.
    pub fn code(self) -> &'static str {
        match self {
            Self::Cancelled => "scan_cancelled",
            Self::DeadlineExceeded => "scan_deadline_exceeded",
        }
    }

    /// The visibility limit an interrupted source reports.
    pub fn visibility_limit(self) -> super::VisibilityLimit {
        match self {
            Self::Cancelled => super::VisibilityLimit::Cancelled,
            Self::DeadlineExceeded => super::VisibilityLimit::DeadlineExceeded,
        }
    }

    fn encode(self) -> u8 {
        match self {
            Self::Cancelled => 1,
            Self::DeadlineExceeded => 2,
        }
    }

    fn decode(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Cancelled),
            2 => Some(Self::DeadlineExceeded),
            _ => None,
        }
    }
}

impl std::fmt::Display for ScanStop {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code())
    }
}

/// Per-call scan control. The default sets neither a deadline nor a
/// cancellation flag and never stops a scan.
///
/// ```
/// use std::sync::Arc;
/// use std::sync::atomic::{AtomicBool, Ordering};
/// use std::time::{Duration, Instant};
/// use telltale_detect::v2::ScanControl;
///
/// let cancel = Arc::new(AtomicBool::new(false));
/// let control = ScanControl::new()
///     .with_deadline(Instant::now() + Duration::from_secs(30))
///     .with_cancellation(Arc::clone(&cancel));
/// assert_eq!(control.stop_reason(), None);
/// cancel.store(true, Ordering::Release);
/// assert!(control.stop_reason().is_some());
/// ```
#[derive(Clone, Debug, Default)]
pub struct ScanControl {
    deadline: Option<Instant>,
    cancel: Option<Arc<AtomicBool>>,
    fails_out_of_work: bool,
    /// See [`Self::stopping_at_check`].
    #[cfg(debug_assertions)]
    counted: Option<(u32, Arc<std::sync::atomic::AtomicU32>, ScanStop)>,
}

impl ScanControl {
    /// No deadline and no cancellation flag.
    pub fn new() -> Self {
        Self::default()
    }

    /// Stop at the first check at or after `deadline`.
    pub fn with_deadline(mut self, deadline: Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }

    /// The deadline, for a wait that no check can end.
    #[doc(hidden)]
    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// Stop at the first check after the caller stores `true` in `flag`. The
    /// caller keeps its own handle and may share it across scans and threads.
    pub fn with_cancellation(mut self, flag: Arc<AtomicBool>) -> Self {
        self.cancel = Some(flag);
        self
    }

    /// Fail a source that needs more than its work allowance, or has more
    /// process chains than it can show, instead of spending more to report a
    /// part. For a caller that has a smaller scan to make instead, such as the
    /// hooks.
    #[doc(hidden)]
    pub fn failing_out_of_work(mut self) -> Self {
        self.fails_out_of_work = true;
        self
    }

    pub(crate) fn fails_out_of_work(&self) -> bool {
        self.fails_out_of_work
    }

    /// Stop with `stop` at the `at`-th check that this control and its clones
    /// make, instead of by a clock or a flag. For tests, which stop a scan at
    /// every check in turn; a release build does not have it.
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn stopping_at_check(mut self, at: u32, stop: ScanStop) -> Self {
        self.counted = Some((at, Arc::default(), stop));
        self
    }

    /// Whether every charge is a check to count.
    fn counts_checks(&self) -> bool {
        #[cfg(debug_assertions)]
        return self.counted.is_some();
        #[cfg(not(debug_assertions))]
        false
    }

    /// Whether either control is set; an unset control never stops.
    pub fn is_set(&self) -> bool {
        self.deadline.is_some() || self.cancel.is_some() || self.counts_checks()
    }

    /// The reason to stop now, if any. Cancellation takes precedence over the
    /// deadline. Reads the monotonic clock only when a deadline is set.
    pub fn stop_reason(&self) -> Option<ScanStop> {
        #[cfg(debug_assertions)]
        if let Some((at, checks, stop)) = &self.counted {
            let check = checks.fetch_add(1, Ordering::AcqRel) + 1;
            return (check >= *at).then_some(*stop);
        }
        if self
            .cancel
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
        {
            return Some(ScanStop::Cancelled);
        }
        self.deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
            .then_some(ScanStop::DeadlineExceeded)
    }
}

/// How many budget charges pass between clock reads; cancellation flags are
/// checked on every charge.
const DEADLINE_CHECK_STRIDE: u32 = 64;

/// One source evaluation's view of a [`ScanControl`]: the first observed stop
/// is sticky, so work that swallowed the interrupting charge is still
/// recognized as interrupted.
#[derive(Clone, Debug, Default)]
pub(crate) struct ControlProbe {
    control: Option<ScanControl>,
    stopped: Arc<AtomicU8>,
    /// Tests only: set the cancellation flag at this many charges of a budget.
    #[cfg(test)]
    trip: Option<(u32, Arc<AtomicBool>)>,
}

impl ControlProbe {
    pub(crate) fn new(control: ScanControl) -> Self {
        Self {
            control: control.is_set().then_some(control),
            stopped: Arc::default(),
            #[cfg(test)]
            trip: None,
        }
    }

    /// A probe whose cancellation flag is set at the `at`-th charge of a
    /// budget, so tests can stop evaluation at every position in turn.
    #[cfg(test)]
    pub(crate) fn tripping_at(at: u32) -> Self {
        let flag = Arc::new(AtomicBool::new(false));
        Self {
            trip: Some((at, Arc::clone(&flag))),
            ..Self::new(ScanControl::new().with_cancellation(flag))
        }
    }

    /// The sticky stop, if one was observed.
    pub(crate) fn stopped(&self) -> Option<ScanStop> {
        ScanStop::decode(self.stopped.load(Ordering::Acquire))
    }

    /// Check now and remember a stop.
    pub(crate) fn check(&self) -> Option<ScanStop> {
        if let Some(stop) = self.stopped() {
            return Some(stop);
        }
        let stop = self.control.as_ref()?.stop_reason()?;
        // The first observed reason wins; later reasons do not replace it.
        let _ =
            self.stopped
                .compare_exchange(0, stop.encode(), Ordering::AcqRel, Ordering::Acquire);
        self.stopped()
    }

    /// The per-charge check: the flag every call, the clock every
    /// [`DEADLINE_CHECK_STRIDE`] calls of one budget.
    pub(crate) fn check_charge(&self, charges: &mut u32) -> Option<ScanStop> {
        let control = self.control.as_ref()?;
        if let Some(stop) = self.stopped() {
            return Some(stop);
        }
        *charges = charges.wrapping_add(1);
        #[cfg(test)]
        if let Some((at, flag)) = &self.trip
            && *charges >= *at
        {
            flag.store(true, Ordering::Release);
        }
        let cancelled = control
            .cancel
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire));
        if cancelled
            || control.counts_checks()
            || (control.deadline.is_some() && charges.is_multiple_of(DEADLINE_CHECK_STRIDE))
        {
            self.check()
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests;
