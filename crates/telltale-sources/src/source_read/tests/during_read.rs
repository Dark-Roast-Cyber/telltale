//! Lets a test change files at an exact point of a production read.

use std::cell::RefCell;

type Change = Box<dyn FnMut(usize)>;

thread_local! {
    static CHANGE: RefCell<Option<Change>> = const { RefCell::new(None) };
}

/// Calls `change` after every chunk of a production read on this thread,
/// with the number of bytes read, while `read` runs.
pub(crate) fn with<T>(change: impl FnMut(usize) + 'static, read: impl FnOnce() -> T) -> T {
    CHANGE.set(Some(Box::new(change)));
    let result = read();
    CHANGE.set(None);
    result
}

pub(in crate::source_read) fn after(total: usize) {
    if let Some(mut change) = CHANGE.take() {
        change(total);
        CHANGE.set(Some(change));
    }
}
