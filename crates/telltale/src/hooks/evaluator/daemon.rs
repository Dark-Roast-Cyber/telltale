//! The evaluator process, whatever its transport: building the one `Runtime`,
//! serving connections on it, and retiring.
//!
//! Hardening from an independent review: reads have a total deadline on a
//! thread per connection (a trickling client cannot stall other hooks),
//! connections are capped, and every connection's peer must run as this user.
//!
//! A panic while serving a connection leaves that connection unanswered and
//! retires the evaluator (`Connection::serve`): it never serves again from a
//! runtime the panic may have left inconsistent.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;

use super::ServeError;
use super::protocol::{
    Channel, MAX_CONNECTIONS, PROTOCOL_VERSION, REFUSAL_WRITE_DEADLINE, REPLY_TIME, Request,
    Response, SERVER_READ_DEADLINE, SERVER_WRITE_DEADLINE, SESSION_LOCK_WAIT, deadline_margin,
    now_ms, read_frame_by, reply,
};
#[cfg(unix)]
use super::unix::Endpoint;
#[cfg(windows)]
use super::windows::Endpoint;
use crate::hooks::config::Config;
use crate::hooks::engine::Engine;
use crate::hooks::gate::Gate;
use crate::hooks::harness::{Harness, Parsed};
use crate::hooks::runtime::Runtime;
use crate::hooks::state::create_private_dir;

/// Seconds between autostart attempts, so a daemon that cannot start (for
/// example an unusable endpoint) does not cost every hook a pipeline build.
const SPAWN_BACKOFF_SECS: u64 = 30;

/// Whether a hook should start an evaluator now: false while a recent attempt
/// makes another one pointless. Claiming the attempt creates the state dir.
pub(super) fn claim_autostart(state_dir: &Path) -> std::io::Result<bool> {
    let marker = state_dir.join("evaluator.spawned");
    let recent = std::fs::symlink_metadata(&marker)
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|at| at.elapsed().ok())
        .is_some_and(|age| age.as_secs() < SPAWN_BACKOFF_SECS);
    if recent {
        return Ok(false);
    }
    create_private_dir(state_dir)?;
    // Fresh regular file: never written through a planted symlink or FIFO.
    crate::hooks::state::create_fresh(&marker)?;
    Ok(true)
}

/// What a retiring evaluator keeps beside its pid file, in the owner-only
/// state dir, until it exits. A starting evaluator that finds its endpoint
/// busy cannot look inside a busy pipe, so this file, which a sandboxed
/// process of the same user cannot write there, is its evidence that the
/// holder is this user's evaluator on its way out and not a squatter.
#[cfg(windows)]
const RETIRING_MARKER: &str = "evaluator.retiring";

/// Withdraw the attempt [`claim_autostart`] recorded, so the next hook may
/// start an evaluator at once, but only while an evaluator here is retiring
/// ([`RETIRING_MARKER`] is a fresh regular file). Anything else keeps the
/// backoff, so a name that stays unusable, a squatter's included, costs a
/// pipeline build at most once per backoff period.
#[cfg(windows)]
pub(super) fn release_autostart_if_retiring(state_dir: &Path) -> bool {
    let fresh = std::fs::symlink_metadata(state_dir.join(RETIRING_MARKER)).is_ok_and(|meta| {
        meta.file_type().is_file()
            && meta
                .modified()
                .ok()
                .and_then(|at| at.elapsed().ok())
                .is_some_and(|age| age.as_secs() < SPAWN_BACKOFF_SECS)
    });
    if fresh {
        let _ = std::fs::remove_file(state_dir.join("evaluator.spawned"));
    }
    fresh
}

/// What `serve` resolved and built before it binds its endpoint.
pub(super) struct Prepared {
    pub config: Config,
    pub socket: PathBuf,
    pub state_dir: PathBuf,
    engine: Engine,
    fingerprint: String,
}

/// Resolve the endpoint and the state dir, and build the engine for a
/// fingerprint that describes the rules actually compiled.
pub(super) fn prepare(config: Config) -> Result<Prepared, ServeError> {
    let socket = config.resolved_socket_path().map_err(ServeError::Config)?;
    // Create the state dir now; binding then requires that it still exists
    // after the pipeline build, so a dir deleted meanwhile is not recreated.
    let state_dir = config.resolved_state_dir().map_err(ServeError::Config)?;
    create_private_dir(&state_dir).map_err(ServeError::Bind)?;
    // If a rule file changes during the build, build again.
    for _ in 0..3 {
        let before = config.fingerprint();
        let engine = Engine::new(
            &config.rules,
            &config.grants,
            &config.protected_paths(),
            &config.environment,
        )
        .map_err(ServeError::Engine)?;
        if config.fingerprint() == before {
            return Ok(Prepared {
                config,
                socket,
                state_dir,
                engine,
                fingerprint: before,
            });
        }
    }
    Err(ServeError::UnstableRules)
}

/// Start serving on a bound `endpoint`: write the pid file, keep the runtime
/// and start the watchdog. The transport's accept loop then hands each
/// connection to [`dispatch`].
pub(super) fn start(prepared: Prepared, endpoint: Endpoint, host: super::ServeHost) -> Arc<Shared> {
    let Prepared {
        config,
        state_dir,
        engine,
        fingerprint,
        ..
    } = prepared;
    let idle = config.evaluator.idle_timeout_secs.max(1);
    let pid_file = state_dir.join("evaluator.pid");
    let _ = crate::hooks::state::create_fresh(&pid_file)
        .and_then(|mut file| file.write_all(std::process::id().to_string().as_bytes()));
    if let Some(targets) = endpoint.termination_targets(&pid_file) {
        (host.on_termination)(&targets);
    }
    let mut runtime = Runtime::with_engine(config, engine);
    if let Some(diagnostics) = host.diagnostics {
        runtime = runtime.with_diagnostics(diagnostics);
    }
    runtime.set_evaluator("daemon", None);
    let shared = Arc::new(Shared {
        runtime: Mutex::new(runtime),
        fingerprint,
        endpoint,
        pid_file,
        last_activity: AtomicU64::new(now_secs()),
        active: AtomicUsize::new(0),
        retiring: AtomicBool::new(false),
    });
    {
        let shared = Arc::clone(&shared);
        let exit = host.exit;
        std::thread::spawn(move || watchdog(&shared, &state_dir, idle, exit));
    }
    shared
}

/// Serve one accepted connection on its own thread, or refuse it at once:
/// `fingerprint_mismatch` while retiring, `busy` past the connection cap.
pub(super) fn dispatch<S: Channel + Send + 'static>(shared: &Arc<Shared>, mut stream: S) {
    if shared.retiring.load(Ordering::SeqCst) {
        reply(
            &mut stream,
            &Response::status("fingerprint_mismatch"),
            REFUSAL_WRITE_DEADLINE,
        );
        return;
    }
    let Some(connection) = Connection::open(shared) else {
        reply(
            &mut stream,
            &Response::status("busy"),
            REFUSAL_WRITE_DEADLINE,
        );
        return;
    };
    // A thread that cannot start drops the connection unanswered; its
    // client then evaluates in-process.
    let _ = std::thread::Builder::new().spawn(move || connection.serve(stream, serve_connection));
}

fn now_secs() -> u64 {
    now_ms() / 1000
}

/// State shared by the accept loop, connection threads and the watchdog.
pub(super) struct Shared {
    pub(super) runtime: Mutex<Runtime>,
    pub(super) fingerprint: String,
    pub(super) endpoint: Endpoint,
    pub(super) pid_file: PathBuf,
    pub(super) last_activity: AtomicU64,
    pub(super) active: AtomicUsize,
    pub(super) retiring: AtomicBool,
}

impl Shared {
    /// Give up the endpoint (only if it is still this process's) and the pid file.
    fn release(&self) {
        self.endpoint.release();
        let _ = std::fs::remove_file(&self.pid_file);
    }

    /// Stop accepting and let in-flight requests finish.
    pub(super) fn retire(&self) {
        let first = !self.retiring.swap(true, Ordering::SeqCst);
        #[cfg(windows)]
        if first {
            // Replaces a stale one a terminated evaluator left.
            let _ = crate::hooks::state::create_fresh(&self.retiring_marker());
        }
        #[cfg(not(windows))]
        let _ = first;
        self.release();
    }

    /// Done retiring: about to exit.
    fn retired(&self) {
        #[cfg(windows)]
        let _ = std::fs::remove_file(self.retiring_marker());
    }

    #[cfg(windows)]
    pub(super) fn retiring_marker(&self) -> PathBuf {
        self.pid_file.with_file_name(RETIRING_MARKER)
    }

    pub(super) fn is_retiring(&self) -> bool {
        self.retiring.load(Ordering::SeqCst)
    }
}

/// One connection being served. It counts in `Shared::active` until it is
/// dropped, however it ends, a panic included, so the watchdog still sees
/// the evaluator go idle or finish retiring.
pub(super) struct Connection(Arc<Shared>);

impl Connection {
    /// Count a new connection, or `None` when the evaluator already serves
    /// as many as it may.
    pub(super) fn open(shared: &Arc<Shared>) -> Option<Self> {
        let served = shared.active.fetch_add(1, Ordering::SeqCst);
        let connection = Self(Arc::clone(shared));
        (served < MAX_CONNECTIONS).then_some(connection)
    }

    /// Serve `stream` with `serve`. A panic leaves the connection unanswered:
    /// its client reads that as a request delivered without an answer and
    /// evaluates in-process, after checking what was recorded. The runtime
    /// may be left inconsistent and its lock is poisoned, so the evaluator
    /// retires, as on a configuration change: the endpoint goes, connections
    /// still waiting for the runtime are told `busy` and evaluate in-process,
    /// the watchdog exits once none is left, and the next hook starts a
    /// fresh evaluator.
    pub(super) fn serve<S>(self, mut stream: S, serve: impl FnOnce(&Shared, &mut S)) {
        let served =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| serve(&self.0, &mut stream)));
        if served.is_err() {
            drop(stream);
            self.0.retire();
        }
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::SeqCst);
    }
}

fn watchdog(shared: &Shared, state_dir: &Path, idle: u64, exit: fn() -> !) {
    loop {
        std::thread::sleep(Duration::from_millis(500));
        let active = shared.active.load(Ordering::SeqCst);
        if shared.is_retiring() {
            if active == 0 {
                shared.retired();
                exit();
            }
            continue;
        }
        // Orphaned: the endpoint was taken away, or the state dir is gone.
        // Nobody can reach this process any more.
        let orphaned = shared.endpoint.orphaned() || !state_dir.is_dir();
        let idle_for = now_secs().saturating_sub(shared.last_activity.load(Ordering::Relaxed));
        if orphaned || (active == 0 && idle_for >= idle) {
            shared.release();
            exit();
        }
    }
}

pub(super) fn serve_connection(shared: &Shared, stream: &mut impl Channel) {
    let read_deadline = Instant::now() + SERVER_READ_DEADLINE;
    // Same-user clients only, whatever the endpoint's permissions say.
    if !stream.peer_is_this_user(read_deadline) {
        return;
    }
    let Some(request) = read_frame_by(stream, read_deadline)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Request>(&bytes).ok())
    else {
        reply(
            stream,
            &Response::status("bad_request"),
            SERVER_WRITE_DEADLINE,
        );
        return;
    };
    // An unknown harness is rejected before anything is recorded; the client
    // then evaluates in-process.
    let harness = match Harness::from_name(&request.harness) {
        Some(harness) if request.v == PROTOCOL_VERSION => harness,
        _ => {
            reply(
                stream,
                &Response::status("bad_request"),
                SERVER_WRITE_DEADLINE,
            );
            return;
        }
    };
    if request.fingerprint != shared.fingerprint {
        reply(
            stream,
            &Response::status("fingerprint_mismatch"),
            SERVER_WRITE_DEADLINE,
        );
        shared.retire();
        return;
    }
    // A connection-only status probe does not keep an idle evaluator alive.
    struct RequestActivity<'a>(&'a AtomicU64);
    impl Drop for RequestActivity<'_> {
        fn drop(&mut self) {
            self.0.store(now_secs(), Ordering::Relaxed);
        }
    }
    let _activity = RequestActivity(&shared.last_activity);
    // Evaluation is serial: one session-consistent Runtime. A client queued
    // behind slow evaluations is told so by its deadline, not left to give up:
    // it evaluates in-process, and another session's calls keep their verdicts.
    let mut runtime = match runtime_by(shared, request.deadline_ms) {
        Ok(runtime) => runtime,
        Err(status) => {
            reply(stream, &Response::status(status), SERVER_WRITE_DEADLINE);
            return;
        }
    };
    let margin = deadline_margin(Gate::for_mode(runtime.config().mode));
    let answer_by = request
        .deadline_ms
        .saturating_add((margin - REPLY_TIME).as_millis() as u64);
    let response = match handle(
        &mut runtime,
        harness,
        request.payload.as_bytes(),
        answer_by,
        &request.request_id,
    ) {
        Ok(output) => Response {
            v: PROTOCOL_VERSION,
            status: "ok".into(),
            output,
        },
        Err(status) => Response::status(status),
    };
    drop(runtime);
    reply(stream, &response, SERVER_WRITE_DEADLINE);
}

/// Wait for the one runtime until `deadline_ms`, or say why not. Checked after
/// the wait too: never record an event whose client may already have stopped
/// waiting.
fn runtime_by(
    shared: &Shared,
    deadline_ms: u64,
) -> Result<std::sync::MutexGuard<'_, Runtime>, &'static str> {
    let mut pause = Duration::from_millis(1);
    loop {
        let expired = now_ms() > deadline_ms;
        match shared.runtime.try_lock() {
            Ok(_) if expired => return Err("expired"),
            Ok(runtime) => return Ok(runtime),
            Err(std::sync::TryLockError::Poisoned(_)) => return Err("busy"),
            Err(std::sync::TryLockError::WouldBlock) if expired => return Err("expired"),
            Err(std::sync::TryLockError::WouldBlock) => {}
        }
        std::thread::sleep(pause);
        pause = (pause * 2).min(Duration::from_millis(20));
    }
}

/// The same adapter path the in-process hook runs. A status when the event
/// should go to the in-process path instead, with nothing recorded: an unusable
/// payload (on_unevaluable, exit codes), a session locked by a hook running
/// in-process, or an answer that would come too late.
pub(super) fn handle(
    runtime: &mut Runtime,
    harness: Harness,
    payload: &[u8],
    answer_by: u64,
    request_id: &str,
) -> Result<Option<Value>, &'static str> {
    runtime.config().environment.panic_if_forced("daemon");
    let Parsed::Event(ctx, event) = harness.parse(payload) else {
        return Err("bad_request");
    };
    let answer = runtime.handle_until(&ctx, event, answer_by as i64, SESSION_LOCK_WAIT, request_id);
    match answer {
        Ok(response) => Ok(harness.render_event(&ctx, &response)),
        Err(crate::hooks::runtime::STATE_LOCK_TIMEOUT) => Err("busy"),
        Err(_) => Err("expired"),
    }
}

#[cfg(test)]
mod tests;
