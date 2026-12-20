//! The `telltale` command-line application: scan and watch orchestration,
//! settings, scanner state, and delivery to JSONL and SIEM sinks.
//!
//! This crate owns process lifecycle, scanner state, and delivery. Filesystem
//! discovery lives in `telltale-discover`; the supported-source registry and
//! native acquisition live in `telltale-sources`. `telltale-core` coordinates
//! source processing with `telltale-detect` and `telltale-rules`.
//! `telltale-schema` owns event types, privacy, and scoring types.

mod cli;
mod config;
mod diagnostics;
mod file_lock;
mod host_environment;
mod rules;
mod settings;
mod sink;
mod state;

use telltale_detect::{allowlist, baseline, correlation, process_chain};
use telltale_schema::{event, scoring};
use telltale_sources::{discovery, install_inventory, paths, projects};

pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    cli::run()
}

/// The process exit status for an error returned by [`run`].
pub fn exit_status(error: &(dyn std::error::Error + 'static)) -> u8 {
    cli::exit_status(error)
}
