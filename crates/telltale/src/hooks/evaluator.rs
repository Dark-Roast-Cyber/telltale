//! Long-lived local evaluator (ADR 0003).
//!
//! The evaluator is a daemon that keeps one built `Runtime` and answers hook
//! payloads over a local transport only this user can reach: a user-private
//! Unix socket (`unix`), or on Windows a named pipe whose ACL admits only this
//! user (`windows`). Both speak the same protocol (`protocol`) and serve
//! through the same code (`daemon`). Other platforms have no evaluator: the
//! client reports `evaluator_unsupported_platform` without connecting
//! anywhere, nothing is autostarted, and the hook evaluates in-process.
//! Correctness never depends on the evaluator, so none of this fails open.

use std::path::PathBuf;

use serde_json::Value;

#[cfg(any(unix, windows))]
mod daemon;
#[cfg(any(unix, windows))]
mod protocol;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(any(unix, windows))]
pub use protocol::PROTOCOL_VERSION;

/// What the executable running the long-lived evaluator ([`serve`]) owns.
pub struct ServeHost {
    /// Ends the process once the evaluator has retired or gone idle with no
    /// connection in flight; its endpoint is already released. The library
    /// never exits the process itself.
    pub exit: fn() -> !,
    /// Where the evaluator's runtime reports telemetry failures.
    pub diagnostics: Option<super::telemetry::Diagnostics>,
    /// Ends the process at once when serving on could break a security
    /// property: on Windows, a thread that cannot stop impersonating a
    /// client. The CLI aborts.
    pub fatal: fn() -> !,
    /// Called once with what a stopped evaluator should remove, before it
    /// serves. On Unix the CLI removes them on `SIGTERM` and `SIGINT`; the
    /// library installs no signal handler. Never called on Windows, where
    /// the pipe goes with the process.
    pub on_termination: fn(&TerminationTargets),
}

/// The evaluator's own files to remove when it is stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminationTargets {
    /// The socket, removed only while it is still the one bound here.
    pub socket: PathBuf,
    /// The bound socket's inode, which identifies it; `None` when it could
    /// not be read, and then the socket is left in place.
    pub socket_inode: Option<u64>,
    /// The pid file.
    pub pid_file: PathBuf,
}
#[cfg(unix)]
pub use unix::{peer_uid, request, serve, spawn_detached, trusted};
#[cfg(not(any(unix, windows)))]
pub use unsupported::{UNSUPPORTED_PLATFORM, request, serve, spawn_detached};
#[cfg(windows)]
pub use windows::{pipe_name, request, serve, spawn_detached};

/// Test-only fault injection: with debug assertions, a hook or evaluator
/// process whose environment names `site` in this variable (comma-separated)
/// panics there, so the binary tests can drive the panic handling of the hook
/// and of the evaluator through the real executable. Release builds compile
/// the check out. The CLI captures the variable in [`crate::hooks::config::HooksEnvironment`].
pub const FORCE_PANIC_ENV: &str = "TELLTALE_HOOKS_TEST_PANIC";

/// Read-only reachability of the configured local evaluator transport.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Probe {
    NotConfigured,
    NotRunning,
    Running,
    Unreachable,
    UnsupportedPlatform,
    ConfigInvalid,
}

/// Never starts the evaluator or sends a hook request.
pub fn probe(config: &crate::hooks::config::Config) -> Probe {
    if !config.evaluator.enabled {
        return Probe::NotConfigured;
    }
    #[cfg(unix)]
    {
        config
            .resolved_socket_path()
            .map_or(Probe::Unreachable, |path| unix::probe(&path))
    }
    #[cfg(windows)]
    {
        config
            .resolved_socket_path()
            .map_or(Probe::Unreachable, |path| windows::probe(&path))
    }
    #[cfg(not(any(unix, windows)))]
    {
        Probe::UnsupportedPlatform
    }
}

/// What a hook learned from trying the evaluator.
#[derive(Debug, PartialEq)]
pub enum ClientOutcome {
    /// The evaluator handled the event; print `output` (if any) and exit.
    Answered(Option<Value>),
    /// The evaluator did not record the event; evaluate in-process.
    NotDelivered(&'static str),
    /// The request was sent but no valid answer came back in time. The
    /// evaluator may have recorded it, under `request_id`: see
    /// `Runtime::handle_unanswered`.
    DeliveredNoAnswer {
        code: &'static str,
        request_id: String,
    },
}

#[derive(Debug)]
pub enum ServeError {
    Config(crate::hooks::config::ConfigError),
    Engine(crate::hooks::engine::EngineError),
    AlreadyRunning(PathBuf),
    Bind(std::io::Error),
    UnstableRules,
    /// This platform has no evaluator transport; hooks evaluate in-process.
    UnsupportedPlatform,
}

impl std::fmt::Display for ServeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(error) => write!(f, "{error}"),
            Self::Engine(error) => write!(f, "{error}"),
            Self::AlreadyRunning(path) => {
                write!(f, "an evaluator already answers on {}", path.display())
            }
            Self::Bind(error) => {
                let endpoint = if cfg!(windows) { "pipe" } else { "socket" };
                write!(f, "cannot bind evaluator {endpoint}: {error}")
            }
            Self::UnstableRules => f.write_str("rule files kept changing during startup"),
            Self::UnsupportedPlatform => f.write_str(
                "the long-lived evaluator is not supported on this platform; hooks evaluate in-process",
            ),
        }
    }
}

impl std::error::Error for ServeError {}

/// No evaluator transport on this platform: every request is "not
/// delivered", so the hook evaluates in-process and records why.
#[cfg(not(any(unix, windows)))]
mod unsupported {
    use std::path::Path;
    use std::time::Duration;

    use super::{ClientOutcome, ServeError};
    use crate::hooks::config::Config;
    use crate::hooks::gate::Gate;
    use crate::hooks::harness::Harness;

    /// Fallback code recorded as `evaluation.evaluator_fallback`.
    pub const UNSUPPORTED_PLATFORM: &str = "evaluator_unsupported_platform";

    pub fn request(
        _socket: &Path,
        _harness: Harness,
        _fingerprint: &str,
        _payload: &[u8],
        _gate: Gate,
        _timeout: Duration,
    ) -> ClientOutcome {
        ClientOutcome::NotDelivered(UNSUPPORTED_PLATFORM)
    }

    /// Never starts anything; `false` means no attempt was made.
    pub fn spawn_detached(
        _state_dir: &Path,
        _serve_args: &[std::ffi::OsString],
    ) -> std::io::Result<bool> {
        Ok(false)
    }

    pub fn serve(_config: Config, _host: super::ServeHost) -> Result<(), ServeError> {
        Err(ServeError::UnsupportedPlatform)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn requests_are_never_delivered_and_nothing_starts() {
            let dir = tempfile::tempdir().unwrap();
            assert_eq!(
                request(
                    &dir.path().join("evaluator.sock"),
                    Harness::ClaudeCode,
                    "fp",
                    b"{}",
                    Gate::Enforce,
                    Duration::from_secs(1)
                ),
                ClientOutcome::NotDelivered(UNSUPPORTED_PLATFORM)
            );
            let state = dir.path().join("state");
            assert!(!spawn_detached(&state, &[]).unwrap());
            assert!(!state.exists(), "nothing created");
            assert!(matches!(
                serve(
                    Config::default(),
                    ServeHost {
                        exit: || std::process::abort(),
                        diagnostics: None,
                        fatal: || std::process::abort(),
                        on_termination: |_| {},
                    }
                ),
                Err(ServeError::UnsupportedPlatform)
            ));
        }
    }
}
