//! Waiting for another Telltale process, such as a scheduled scan, that holds the
//! scanner state, an event log or the durable outbox. It holds them for as long as
//! its scan takes, so watch goes on, keeps what changed, and tries again. What
//! waits is not seen by anyone, so watch gives up after [`LIMIT`].
use super::*;

const FIRST_WAIT: Duration = Duration::from_secs(1);
const LONGEST_WAIT: Duration = Duration::from_secs(10);
/// How long to go without one success.
const LIMIT: Duration = Duration::from_secs(60 * 60);
/// How often a wait that goes on is reported.
const REPORT_INTERVAL: Duration = Duration::from_secs(10 * 60);

/// The current wait for one of the two, if any.
pub(super) struct Busy {
    /// What waits.
    what: &'static str,
    /// How long it is busy before that is reported.
    quiet: Duration,
    since: Option<Instant>,
    next_report: Option<Instant>,
    wait: Duration,
}

impl Busy {
    pub(super) fn new(what: &'static str, quiet: Duration) -> Self {
        Self {
            what,
            quiet,
            since: None,
            next_report: None,
            wait: FIRST_WAIT,
        }
    }

    /// The result of an attempt, or `None` if another process holds what it
    /// needs. Any other failure stays one.
    pub(super) fn attempt<T>(
        &mut self,
        result: Result<T, Box<dyn std::error::Error>>,
        now: Instant,
    ) -> Result<Option<T>, Box<dyn std::error::Error>> {
        match result {
            Err(error) if crate::file_lock::is_lock_busy(&*error) => {
                if now.duration_since(*self.since.get_or_insert(now)) >= LIMIT {
                    return Err(format!(
                        "another Telltale process has kept the scanner state, log or outbox busy for an hour, so nothing new was reported; watch ends: {error}"
                    )
                    .into());
                }
                if let Some(message) = self.message(now) {
                    eprintln!("{message}");
                }
                Ok(None)
            }
            result => {
                self.over();
                result.map(Some)
            }
        }
    }

    /// Nothing waits any more.
    pub(super) fn over(&mut self) {
        *self = Self::new(self.what, self.quiet);
    }

    /// What to say about a failed attempt: once, and again if it lasts.
    fn message(&mut self, now: Instant) -> Option<String> {
        let since = *self.since.get_or_insert(now);
        let next = self.next_report.get_or_insert(since + self.quiet);
        if now < *next {
            return None;
        }
        *next = now + REPORT_INTERVAL;
        let minutes = now.duration_since(since).as_secs() / 60;
        let lasting = if minutes == 0 {
            String::new()
        } else {
            format!(" for {minutes} minutes")
        };
        Some(format!(
            "telltale watch: another Telltale process is using the scanner state, log or outbox{lasting}; {} until it is done",
            self.what
        ))
    }

    /// How long to wait before the next attempt, longer each time; `None` when
    /// the last one was not refused.
    pub(super) fn next_wait(&mut self) -> Option<Duration> {
        self.since?;
        let wait = self.wait;
        self.wait = (wait * 2).min(LONGEST_WAIT);
        Some(wait)
    }
}

#[cfg(test)]
mod tests;
