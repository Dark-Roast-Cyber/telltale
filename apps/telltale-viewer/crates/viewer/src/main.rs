//! `telltale-viewer [LOG]` shows a Telltale event log. It only reads.

#![forbid(unsafe_code)]
// No console window behind the app on Windows.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use std::process::ExitCode;

const HELP: &str = "\
Shows Telltale's findings and sessions. Reads the event log and never writes.

Usage: telltale-viewer [LOG]

  LOG   An Event 3 JSONL log. Without it, the log that telltale writes for this user.";

fn main() -> ExitCode {
    // Rune takes its own development flags out first.
    let args = rune::extra_args();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{HELP}");
        return ExitCode::SUCCESS;
    }
    if args.len() > 1 || args.first().is_some_and(|a| a.starts_with('-')) {
        eprintln!("{HELP}");
        return ExitCode::from(2);
    }
    match telltale_viewer::open(args.first().map(Into::into)) {
        Ok(reader) => {
            telltale_viewer::following(reader).run();
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("telltale-viewer: {e}");
            ExitCode::FAILURE
        }
    }
}
