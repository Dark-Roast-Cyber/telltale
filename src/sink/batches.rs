//! The batches of one best-effort delivery: which ones are sent after a failure, and
//! how many events the receiver did not get.

use std::time::Duration;

use super::http::{RetryBudget, chunk_segment_ranges};
use super::{DeliveryError, DeliveryErrorClass};

/// Events of a delivery that the receiver is not known to have, by what is known.
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub(crate) struct Undelivered {
    /// All events of the delivery.
    pub(crate) of: usize,
    /// It answered that it did not take them.
    pub(crate) refused: usize,
    /// It may have them: an attempt got no answer, or none that says it.
    pub(crate) uncertain: usize,
    /// They were not sent, because an earlier batch failed.
    pub(crate) not_sent: usize,
}

impl Undelivered {
    pub(crate) fn events(&self) -> usize {
        self.refused + self.uncertain + self.not_sent
    }
}

/// What became of one batch.
#[derive(Debug, Default)]
pub(super) struct BatchOutcome {
    pub(super) error: Option<DeliveryError>,
    pub(super) refused: usize,
    pub(super) uncertain: usize,
    pub(super) next: NextBatch,
}

/// Whether the receiver can still take the next batch.
#[derive(Debug, Default)]
pub(super) enum NextBatch {
    #[default]
    Now,
    /// It took a part of this one and asked to come back later for the rest.
    After(Duration),
    /// The next one would fail for the same reason.
    Never,
}

impl BatchOutcome {
    /// Of a request that failed as a whole, with `events` in it.
    pub(super) fn failed(error: DeliveryError, budget: &RetryBudget, events: usize) -> Self {
        let next = if error.class.is_payload_rejection() {
            NextBatch::Now
        } else {
            NextBatch::Never
        };
        let mut outcome = Self {
            refused: events,
            next,
            ..Self::default()
        };
        if budget.met_uncertainty() {
            outcome.nothing_is_certain();
        }
        outcome.error = Some(error);
        outcome
    }

    pub(super) fn nothing_is_certain(&mut self) {
        self.uncertain += std::mem::take(&mut self.refused);
    }
}

/// Whether the receiver may have taken a request that failed like this: there was no
/// answer, not a whole one, one that says nothing, or one of a gateway before it.
pub(super) fn leaves_it_open(class: DeliveryErrorClass) -> bool {
    match class {
        DeliveryErrorClass::TransportNoResponse
        | DeliveryErrorClass::Timeout
        | DeliveryErrorClass::SinkResponseBlocked
        | DeliveryErrorClass::UnknownInternal => true,
        DeliveryErrorClass::HttpStatus { status } => status == 408 || (500..600).contains(&status),
        _ => false,
    }
}

/// Sends the batches in order until one fails in a way that the next would too. Gives
/// the failure that ended it, or else the first one, with the counts.
pub(super) fn send_batches(
    segments: &[Vec<u8>],
    max_bytes: usize,
    mut send: impl FnMut(&[Vec<u8>]) -> BatchOutcome,
) -> Result<(), DeliveryError> {
    let mut undelivered = Undelivered {
        of: segments.len(),
        ..Undelivered::default()
    };
    let mut told = None;
    let mut next = NextBatch::Now;
    for range in chunk_segment_ranges(segments, max_bytes) {
        match next {
            NextBatch::Now => {}
            NextBatch::After(wait) => std::thread::sleep(wait),
            NextBatch::Never => {
                undelivered.not_sent += range.len();
                continue;
            }
        }
        let outcome = send(&segments[range]);
        undelivered.refused += outcome.refused;
        undelivered.uncertain += outcome.uncertain;
        next = outcome.next;
        if matches!(next, NextBatch::Never) {
            told = outcome.error;
        } else {
            told = told.or(outcome.error);
        }
    }
    match told {
        None => Ok(()),
        Some(mut error) => {
            error.undelivered = Some(undelivered);
            Err(error)
        }
    }
}
