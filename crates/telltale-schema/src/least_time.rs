//! Times for tests that compare what work costs, on a machine that has other work too.
use std::time::Duration;

/// The least of the times that up to three runs of `work` give. Another run follows only
/// where all before it reached `limit`: load slows some runs, but work that grows faster
/// than its text slows each.
pub fn least_time(limit: Duration, mut work: impl FnMut() -> Duration) -> Duration {
    let mut least = work();
    for _ in 0..2 {
        if least < limit {
            break;
        }
        least = least.min(work());
    }
    least
}
