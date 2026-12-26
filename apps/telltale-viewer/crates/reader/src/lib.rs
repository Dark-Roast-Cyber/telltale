//! Reads Telltale's local Event 3 log and groups it into findings and sessions.
//!
//! This crate has no UI code and no UI dependency. A window, a terminal view or a test drives it
//! the same way:
//!
//! 1. [`LogReader::poll`] reads the next bounded batch of the log.
//! 2. [`Store::apply`] adds the batch.
//! 3. [`Store::findings`], [`Store::session`] and [`Query`] answer questions about it.
//!
//! The log quotes text that agents and tools wrote, and anything running as the user can edit the
//! file. So text leaves this crate only as [`Shown`], which has no control, bidirectional or
//! invisible characters and a bounded length.

#![forbid(unsafe_code)]

mod event;
mod reader;
mod search;
mod shown;
mod store;

pub use event::{Event, Evidence, Kind, Severity, Step, When};
pub use reader::{LogReader, Progress};
pub use search::Query;
pub use shown::Shown;
pub use store::{Limits, Session, SessionKey, Store};
pub use telltale_core::{FeedBatch, PathDefaults};
