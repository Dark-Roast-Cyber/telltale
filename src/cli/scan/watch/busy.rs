//! Waiting for another Telltale process, such as a scheduled scan, that holds the
//! scanner state or the durable outbox. It holds them for as long as its scan
//! takes, so watch goes on, keeps what changed, and tries again.
use super::*;

const FIRST_WAIT: Duration = Duration::from_secs(1);
const LONGEST_WAIT: Duration = Duration::from_secs(10);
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
                if let Some(message) = self.message(now) {
                    eprintln!("{message}");
                }
                Ok(None)
            }
            result => {
                (self.since, self.next_report, self.wait) = (None, None, FIRST_WAIT);
                result.map(Some)
            }
        }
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
            "telltale watch: another Telltale process is using the scanner state or outbox{lasting}; {} until it is done",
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
mod tests {
    use super::*;
    use crate::file_lock::LockBusy;

    #[test]
    fn a_long_wait_is_reported_at_intervals_and_tried_ever_less_often() {
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let mut busy = Busy::new("changes are kept", Duration::ZERO);
        assert_eq!(busy.next_wait(), None);
        let first = busy.message(at(0)).unwrap();
        assert!(first.ends_with("scanner state or outbox; changes are kept until it is done"));
        let waits = [(); 6].map(|()| busy.next_wait().unwrap().as_secs());
        assert_eq!(waits, [1, 2, 4, 8, 10, 10]);
        assert_eq!(busy.message(at(599)), None);
        assert!(busy.message(at(600)).unwrap().contains("for 10 minutes;"));
        assert_eq!(busy.message(at(1199)), None);
        assert!(busy.message(at(1205)).unwrap().contains("for 20 minutes;"));

        // One that ends before the quiet time is not reported.
        let mut quiet = Busy::new("delivery waits", Duration::from_secs(60));
        assert_eq!(quiet.message(at(0)), None);
        assert_eq!(quiet.message(at(59)), None);
        assert!(quiet.message(at(60)).is_some());
    }

    #[test]
    fn only_a_busy_lock_is_waited_for() {
        let mut busy = Busy::new("changes are kept", Duration::ZERO);
        let now = Instant::now();
        assert_eq!(busy.attempt::<()>(Err(LockBusy.into()), now).unwrap(), None);
        assert!(busy.next_wait().is_some());
        assert!(busy.attempt::<()>(Err("other".into()), now).is_err());
        assert_eq!(busy.next_wait(), None);
        assert_eq!(busy.attempt(Ok(1), now).unwrap(), Some(1));
    }
}
