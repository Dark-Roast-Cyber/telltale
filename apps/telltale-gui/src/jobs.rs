//! Work off the UI thread. A finished job is a closure over the app state that
//! the next `poll` applies, so results arrive in order and only on the UI
//! thread.

use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, PoisonError};

use rune::{Tx, Waker};

use crate::app::App;

type Apply = Box<dyn FnOnce(&mut App, &mut Tx) + Send>;

/// Sends closures to the UI thread. Cheap to clone into any thread.
#[derive(Clone)]
pub struct UiSender {
    sender: Sender<Apply>,
    waker: Arc<Mutex<Option<Waker>>>,
}

impl UiSender {
    /// Queues `apply`; false once the app is gone.
    pub fn send(&self, apply: impl FnOnce(&mut App, &mut Tx) + Send + 'static) -> bool {
        let sent = self.sender.send(Box::new(apply)).is_ok();
        if let Some(waker) = &*self.waker.lock().unwrap_or_else(PoisonError::into_inner) {
            waker();
        }
        sent
    }
}

pub struct Jobs {
    ui: UiSender,
    receiver: Receiver<Apply>,
}

impl Jobs {
    pub fn new() -> Self {
        let (sender, receiver) = channel();
        Self {
            ui: UiSender {
                sender,
                waker: Arc::default(),
            },
            receiver,
        }
    }

    pub fn set_waker(&self, waker: Waker) {
        *self.ui.waker.lock().unwrap_or_else(PoisonError::into_inner) = Some(waker);
    }

    pub fn ui(&self) -> UiSender {
        self.ui.clone()
    }

    pub fn next(&self) -> Option<Apply> {
        self.receiver.try_recv().ok()
    }
}

/// A value loaded in the background. A reload keeps showing the last value,
/// and an answer to an older request is dropped.
#[derive(Debug)]
pub struct Load<T> {
    pub value: Option<T>,
    pub error: Option<String>,
    request: u64,
    pending: bool,
}

impl<T> Default for Load<T> {
    fn default() -> Self {
        Self {
            value: None,
            error: None,
            request: 0,
            pending: false,
        }
    }
}

impl<T> Load<T> {
    /// Starts a request; pass the ticket back to [`Self::finish`].
    pub fn begin(&mut self) -> u64 {
        self.request += 1;
        self.pending = true;
        self.request
    }

    pub fn finish(&mut self, ticket: u64, result: Result<T, String>) {
        if ticket != self.request {
            return;
        }
        self.pending = false;
        match result {
            Ok(value) => {
                self.value = Some(value);
                self.error = None;
            }
            Err(error) => self.error = Some(error),
        }
    }

    /// The value, unless the last answer was an error and it may be outdated.
    pub fn current(&self) -> Option<&T> {
        self.value.as_ref().filter(|_| self.error.is_none())
    }

    pub fn is_loading(&self) -> bool {
        self.pending
    }
}

#[cfg(test)]
mod tests {
    use super::Load;

    #[test]
    fn an_older_answer_never_replaces_a_newer_request() {
        let mut load = Load::default();
        let first = load.begin();
        let second = load.begin();
        load.finish(first, Ok("old"));
        assert!(load.is_loading() && load.value.is_none());
        load.finish(second, Ok("new"));
        assert_eq!(load.value, Some("new"));
    }

    #[test]
    fn a_failed_reload_keeps_the_last_value() {
        let mut load = Load::default();
        let ticket = load.begin();
        load.finish(ticket, Ok(1));
        let ticket = load.begin();
        assert_eq!(load.current(), Some(&1));
        load.finish(ticket, Err("offline".into()));
        assert_eq!(load.current(), None);
        assert_eq!(
            (load.value, load.error.as_deref()),
            (Some(1), Some("offline"))
        );
    }
}
