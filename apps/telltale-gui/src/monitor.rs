//! Live monitoring: one `telltale watch` child that lives as long as the app.

use std::io::{BufRead, BufReader, Read};
use std::process::Stdio;
use std::time::Duration;

use serde_json::Value;

use crate::cli::{Cancel, Cli, ends_soon, start, stop};
use crate::events::inert;
use crate::jobs::UiSender;

const TICK: Duration = Duration::from_millis(100);
const MAX_LINE: usize = 400;
/// A longer line is read in parts.
const MAX_LINE_BYTES: u64 = 8 * 1024;
/// A longer summary is passed over.
const MAX_SUMMARY_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum MonitorState {
    #[default]
    Off,
    Starting,
    Watching,
    Stopping,
    Failed(String),
}

#[derive(Default)]
pub struct Monitor {
    pub state: MonitorState,
    run: u64,
    cancel: Option<Cancel>,
}

impl Monitor {
    pub fn is_on(&self) -> bool {
        matches!(self.state, MonitorState::Starting | MonitorState::Watching)
    }

    /// `linked`: this telltale can end watch when its input closes, so it
    /// cannot outlive the app, even after a crash.
    pub fn start(&mut self, cli: Cli, linked: bool, ui: UiSender) {
        if self.is_on() || self.state == MonitorState::Stopping {
            return;
        }
        self.run += 1;
        self.state = MonitorState::Starting;
        let cancel = Cancel::default();
        self.cancel = Some(cancel.clone());
        let run = self.run;
        std::thread::spawn(move || {
            let [ready, scanned] = [ui.clone(), ui.clone()];
            let on_ready = move || {
                ready.send(move |app, _| app.monitor.advance(run, MonitorState::Watching));
            };
            let on_summary = move |summary| {
                scanned.send(move |app, _| app.events.sent(&summary));
            };
            let end = watch(&cli, linked, &cancel, on_ready, on_summary);
            ui.send(move |app, tx| {
                app.monitor.advance(run, end);
                if !matches!(app.monitor.state, MonitorState::Failed(_)) {
                    return;
                }
                // The configuration can be why.
                crate::events::check_config(app);
                // Overview has the reason, and there it is enough.
                if !app.shows_overview() {
                    app.fail("Live monitoring stopped with an error.", tx);
                }
            });
        });
    }

    pub fn stop(&mut self) {
        if let Some(cancel) = self.cancel.take() {
            cancel.cancel();
            self.state = MonitorState::Stopping;
        }
    }

    /// Applies a report from run `run`; one from an earlier run is dropped,
    /// and a late "ready" does not undo a stop.
    fn advance(&mut self, run: u64, state: MonitorState) {
        let late = state == MonitorState::Watching && self.state != MonitorState::Starting;
        if run != self.run || late {
            return;
        }
        if state != MonitorState::Watching {
            self.cancel = None;
        }
        self.state = state;
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Reads the summaries of the scans, one on each line, to the end.
fn summaries(stdout: impl Read, on_summary: impl Fn(Value)) {
    let mut stdout = BufReader::new(stdout);
    let mut line = Vec::new();
    while let Ok(1..) = (&mut stdout)
        .take(MAX_SUMMARY_BYTES)
        .read_until(b'\n', &mut line)
    {
        if let Ok(summary) = serde_json::from_slice(&line) {
            on_summary(summary);
        }
        line.clear();
    }
}

/// Runs `telltale watch` until `cancel` or its own end.
fn watch(
    cli: &Cli,
    linked: bool,
    cancel: &Cancel,
    on_ready: impl Fn() + Send + 'static,
    on_summary: impl Fn(Value) + Send + 'static,
) -> MonitorState {
    let mut command = cli.command(["watch", "--initial-scan", "--summary", "counts"]);
    if linked {
        command.arg("--exit-on-stdin-close").stdin(Stdio::piped());
    }
    let mut child = match start(&mut command) {
        Ok(child) => child,
        Err(error) => return MonitorState::Failed(format!("Telltale did not start: {error}")),
    };
    // `try_wait` leaves the input open; it closes here or with the app.
    let mut input = child.stdin.take();
    // An unread pipe would block the child.
    if let Some(stdout) = child.stdout.take() {
        std::thread::spawn(move || summaries(stdout, on_summary));
    }
    let stderr = child.stderr.take();
    let errors = std::thread::spawn(move || {
        let mut last = String::new();
        let Some(mut stderr) = stderr.map(BufReader::new) else {
            return last;
        };
        let mut bytes = Vec::new();
        while let Ok(1..) = (&mut stderr)
            .take(MAX_LINE_BYTES)
            .read_until(b'\n', &mut bytes)
        {
            let line = String::from_utf8_lossy(&bytes).trim_end().to_owned();
            bytes.clear();
            if line.starts_with("telltale watch: ready") {
                on_ready();
            } else if !line.trim().is_empty() {
                last = inert(&line, MAX_LINE);
            }
        }
        last
    });
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let last = errors.join().unwrap_or_default();
                return MonitorState::Failed(if last.is_empty() {
                    format!("Telltale ended ({status})")
                } else {
                    last
                });
            }
            Ok(None) if cancel.is_cancelled() => {
                if input.take().is_none() {
                    stop(&mut child);
                } else if !ends_soon(&mut child) {
                    // It is in a scan, where a signal would not end it sooner.
                    // Its writes are atomic, and the next scan reads the rest.
                    let _ = child.kill();
                }
                let _ = child.wait();
                return MonitorState::Off;
            }
            Ok(None) => std::thread::sleep(TICK),
            Err(error) => return MonitorState::Failed(error.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Monitor, MonitorState};
    use crate::app::App;

    #[test]
    fn a_late_ready_does_not_undo_a_stop() {
        let mut monitor = Monitor {
            state: MonitorState::Stopping,
            run: 2,
            cancel: None,
        };
        monitor.advance(2, MonitorState::Watching);
        assert_eq!(monitor.state, MonitorState::Stopping);
        monitor.advance(1, MonitorState::Off);
        assert_eq!(monitor.state, MonitorState::Stopping);
        monitor.advance(2, MonitorState::Off);
        assert_eq!(monitor.state, MonitorState::Off);
    }

    /// Starts monitoring with `program`, waits until it watches and for what
    /// `until` asks, stops it and waits until it is off.
    fn watch_then_stop(program: &str, until: fn(&App) -> bool) {
        use crate::app::testing::{app, runtime, settle};
        let root = tempfile::tempdir().unwrap();
        let mut runtime = runtime(app(root.path(), Some(program)));
        runtime.update(|app, _| app.start_monitor());
        settle(&mut runtime, |app| {
            app.monitor.state != MonitorState::Starting
        });
        assert_eq!(runtime.state.monitor.state, MonitorState::Watching);
        settle(&mut runtime, until);
        runtime.update(|app, _| app.monitor.stop());
        settle(&mut runtime, |app| {
            app.monitor.state != MonitorState::Stopping
        });
        assert_eq!(runtime.state.monitor.state, MonitorState::Off);
    }

    #[cfg(unix)]
    #[test]
    fn monitoring_follows_the_child_from_ready_to_stopped() {
        let root = tempfile::tempdir().unwrap();
        let program = root.path().join("telltale");
        let script = r#"#!/bin/sh
echo 'telltale watch: ready, idle' >&2
echo '{"sink_failures": [{"name": "splunk", "error": "refused"}]}'
exec sleep 60
"#;
        crate::app::testing::script(&program, script);
        watch_then_stop(program.to_str().unwrap(), |app| {
            app.events.undelivered.is_some()
        });
    }

    #[test]
    fn each_summary_is_read_and_what_is_none_is_passed_over() {
        let read = std::cell::RefCell::new(Vec::new());
        let printed = "{\"a\": 1}\nnot one\n\n{\"a\": 2}".as_bytes();
        super::summaries(printed, |summary| {
            read.borrow_mut().push(summary["a"].clone())
        });
        assert_eq!(read.into_inner(), [1, 2]);
    }

    /// Run in a throwaway home: `TELLTALE_BIN=... cargo test -- --ignored`.
    #[test]
    #[ignore = "scans the current user's sessions with a real telltale"]
    fn monitoring_runs_the_real_telltale() {
        watch_then_stop(&std::env::var("TELLTALE_BIN").unwrap(), |_| true);
    }
}
