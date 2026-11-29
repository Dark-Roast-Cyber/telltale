//! Long-lived local evaluator over a named pipe (ADR 0003, Windows).
//!
//! The same protocol ([`super::protocol`]) and serving code
//! ([`super::daemon`]) as the Unix socket; this module is only the transport.
//! Correctness never depends on it: a hook that cannot deliver its request
//! evaluates in-process exactly as before.
//!
//! Security, each the counterpart of a Unix check:
//!
//! - **Name.** `\\.\pipe\telltale-hooks-<digest>`, a digest of the user's SID
//!   and the configured endpoint path ([`pipe_name`]), so two users or two
//!   state directories never share a pipe. The name is not a secret: the
//!   checks below, not its spelling, keep another user's pipe out.
//! - **Squatting.** The evaluator creates its first instance with
//!   `FILE_FLAG_FIRST_PIPE_INSTANCE`, so it never joins a pipe someone else
//!   created; when the name is taken it reports an evaluator already running
//!   (if this user's evaluator answers there) or fails to bind. Every later
//!   instance is checked like a client checks the pipe, so one created after
//!   the name was lost to another process is refused too.
//! - **Pipe ACL.** A protected DACL granting read and write to the current
//!   user only, with that user as owner
//!   ([`crate::windows_security::SecurityDescriptor::user_only_pipe`]). No
//!   `SYSTEM` or `Administrators` entry, unlike owner-only storage: a pipe
//!   holds nothing to read, and an entry would only let another identity hand
//!   the evaluator payloads it refuses anyway. `PIPE_REJECT_REMOTE_CLIENTS`
//!   refuses connections over the network.
//! - **Client identity** (the server's `peer_uid`). Per connection, the
//!   server impersonates the client at identification level and compares the
//!   token's user with its own; Windows allows that only once data was read,
//!   so the first request byte is read first and kept. Not the client's
//!   process id: a client can set the one the pipe reports.
//! - **Server identity** (the client's `trusted` and `peer_uid`). Before
//!   sending anything the client requires the pipe to be owned by this user
//!   and grant no one else access (an owner cannot be set to another user
//!   without a privilege), and the server process to run as this user. It
//!   opens the pipe with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`, so
//!   even a server it should not have reached can identify the hook but not
//!   act as it.
//! - **Deadlines.** Every read, write and wait for a client is overlapped
//!   and bounded; on a deadline the operation is cancelled with `CancelIoEx`
//!   and waited for before its buffer goes. Connecting waits at most the
//!   connect timeout for a free instance.
//! - **Autostart.** `CreateProcessW` without handle inheritance, detached from
//!   the console, in a new process group, broken away from the hook's job
//!   when the job allows it, and in the executable's directory, so it holds
//!   neither the harness's pipes nor its project directory open.
//!
//! Like the Unix socket, none of this stops the same user, whose processes
//! can open the pipe, create instances of it, or end the evaluator.

use std::ffi::{OsStr, OsString};
use std::io;
use std::mem::zeroed;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA,
    ERROR_OPERATION_ABORTED, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE,
    HANDLE, INVALID_HANDLE_VALUE, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::RevertToSelf;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, WriteFile,
};
use windows_sys::Win32::System::IO::{
    CancelIoEx, GetOverlappedResult, GetOverlappedResultEx, OVERLAPPED,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeServerProcessId, ImpersonateNamedPipeClient,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
    PIPE_WAIT, WaitNamedPipeW,
};
use windows_sys::Win32::System::Threading::{
    CREATE_BREAKAWAY_FROM_JOB, CREATE_NEW_PROCESS_GROUP, CreateEventW, CreateProcessW,
    DETACHED_PROCESS, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW,
};

use super::protocol::{CONNECT_TIMEOUT, Channel, PROBE_TIMEOUT, exchange, remaining, timed_out};
use super::{ClientOutcome, Probe, ServeError, daemon};
use crate::hooks::config::Config;
use crate::hooks::harness::Harness;
use crate::windows_security::{SecurityDescriptor, Sid, user_only_object};

/// Bytes each direction of a pipe instance buffers.
const PIPE_BUFFER_BYTES: u32 = 64 * 1024;
/// How often the accept loop looks up from a pending wait for a client to
/// see whether the evaluator retired.
const ACCEPT_POLL: Duration = Duration::from_millis(250);

/// The pipe the evaluator for `endpoint` listens on, for the current user:
/// `\\.\pipe\telltale-hooks-` and 32 hex digits of a SHA-256 over the user's
/// SID and `endpoint` as configured (`hooks.evaluator.socket`, by default
/// `<state_dir>\evaluator.sock`). No file is created at `endpoint`; it only
/// keys the name, as the socket path keys the evaluator on Unix.
pub fn pipe_name(endpoint: &Path) -> io::Result<PathBuf> {
    Ok(PathBuf::from(name_for(&Sid::current_user()?, endpoint)))
}

fn name_for(user: &Sid, endpoint: &Path) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    let user = user.to_string();
    for part in [
        b"telltale-hooks evaluator pipe v1".as_slice(),
        user.as_bytes(),
        endpoint.as_os_str().as_encoded_bytes(),
    ] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    format!(
        r"\\.\pipe\telltale-hooks-{}",
        &hex::encode(hasher.finalize())[..32]
    )
}

fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain([0]).collect()
}

/// Milliseconds left until `deadline` for a wait call: at least 1, and never
/// `INFINITE`.
fn wait_ms(deadline: Instant) -> io::Result<u32> {
    let left = remaining(deadline)?;
    let ms = left.as_millis().max(1).min(u128::from(u32::MAX - 1));
    Ok(ms as u32)
}

fn last_error_is(error: &io::Error, code: u32) -> bool {
    error.raw_os_error() == Some(code as i32)
}

/// A manual-reset event for one handle's overlapped operations, which run
/// one at a time.
fn new_event() -> io::Result<OwnedHandle> {
    // SAFETY: no attributes (not inheritable), unnamed.
    let event = unsafe { CreateEventW(null(), 1, 0, null()) };
    if event.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new handle this process owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(event) })
}

/// One end of a connected (or, for the server, listening) pipe instance,
/// opened for overlapped I/O.
pub(super) struct Pipe {
    handle: OwnedHandle,
    event: OwnedHandle,
    server: bool,
    /// Bytes read to identify the client, still to be returned by `read_by`.
    pending: Vec<u8>,
}

impl Pipe {
    fn new(handle: HANDLE, server: bool) -> io::Result<Self> {
        // SAFETY: a new handle this process owns, closed on drop.
        let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
        Ok(Self {
            handle,
            event: new_event()?,
            server,
            pending: Vec::new(),
        })
    }

    fn raw(&self) -> HANDLE {
        self.handle.as_raw_handle()
    }

    /// Run the overlapped operation `start` begins and wait for it until
    /// `deadline`. On the deadline it is cancelled, and waited for until the
    /// cancellation (or its completion) lands, so the `OVERLAPPED` and the
    /// buffer it uses outlive it. The number of bytes transferred.
    fn overlapped(
        &self,
        deadline: Instant,
        start: impl FnOnce(*mut OVERLAPPED) -> i32,
    ) -> io::Result<u32> {
        let wait = wait_ms(deadline)?;
        // SAFETY: plain data; zeroed is its documented initial state.
        let mut overlapped: OVERLAPPED = unsafe { zeroed() };
        overlapped.hEvent = self.event.as_raw_handle();
        if start(&mut overlapped) == 0 {
            let error = io::Error::last_os_error();
            if !last_error_is(&error, ERROR_IO_PENDING) {
                return Err(error);
            }
        }
        let mut transferred = 0_u32;
        // SAFETY: the operation above uses `overlapped`, which lives until it ends.
        if unsafe { GetOverlappedResultEx(self.raw(), &overlapped, &mut transferred, wait, 0) } != 0
        {
            return Ok(transferred);
        }
        let error = io::Error::last_os_error();
        if !last_error_is(&error, WAIT_TIMEOUT) {
            return Err(error);
        }
        self.cancel(&overlapped).map(|_| transferred)
    }

    /// Cancel the operation using `overlapped` and wait for it to end: the
    /// bytes it moved if it completed meanwhile, `TimedOut` if it was cancelled.
    fn cancel(&self, overlapped: &OVERLAPPED) -> io::Result<u32> {
        let mut transferred = 0_u32;
        // SAFETY: `overlapped` names an operation started on this handle.
        unsafe { CancelIoEx(self.raw(), overlapped) };
        // SAFETY: waits (bWait) until the operation has ended either way.
        if unsafe { GetOverlappedResult(self.raw(), overlapped, &mut transferred, 1) } != 0 {
            return Ok(transferred);
        }
        let error = io::Error::last_os_error();
        if last_error_is(&error, ERROR_OPERATION_ABORTED) {
            Err(timed_out())
        } else {
            Err(error)
        }
    }

    /// The user the client runs as, from its token. A named pipe can be
    /// impersonated only once data was read from it, so the first byte is
    /// read here (before `deadline`) and kept for `read_by`.
    fn client_user(&mut self, deadline: Instant) -> io::Result<Sid> {
        if self.pending.is_empty() {
            let mut first = [0_u8; 1];
            if self.read_by(&mut first, deadline)? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.pending.push(first[0]);
        }
        // SAFETY: a connected server end from which data was read.
        if unsafe { ImpersonateNamedPipeClient(self.raw()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let user = Sid::of_impersonation();
        // SAFETY: ends this thread's impersonation.
        if unsafe { RevertToSelf() } == 0 {
            // Serving on under the client's token is never acceptable.
            std::process::abort();
        }
        user
    }

    /// The user the server process runs as.
    fn server_user(&self) -> io::Result<Sid> {
        let mut pid = 0_u32;
        // SAFETY: a connected client end and a writable output.
        if unsafe { GetNamedPipeServerProcessId(self.raw(), &mut pid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Sid::of_process(pid)
    }

    /// The pipe is this user's and nobody else's (owner and DACL).
    fn private(&self) -> bool {
        matches!(user_only_object(self.handle.as_handle()), Ok(Ok(())))
    }
}

impl Channel for Pipe {
    fn peer_is_this_user(&mut self, deadline: Instant) -> bool {
        let Ok(me) = Sid::current_user() else {
            return false;
        };
        let peer = if self.server {
            self.client_user(deadline)
        } else {
            self.server_user()
        };
        peer.is_ok_and(|peer| peer == me)
    }

    fn read_by(&mut self, buf: &mut [u8], deadline: Instant) -> io::Result<usize> {
        if !self.pending.is_empty() {
            let n = self.pending.len().min(buf.len());
            buf[..n].copy_from_slice(&self.pending[..n]);
            self.pending.drain(..n);
            return Ok(n);
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        let (handle, data) = (self.raw(), buf.as_mut_ptr());
        // SAFETY: `buf` outlives the operation, which `overlapped` waits out.
        match self.overlapped(deadline, |overlapped| unsafe {
            ReadFile(handle, data, len, null_mut(), overlapped)
        }) {
            Ok(n) => Ok(n as usize),
            // The other end closed: the end of the stream.
            Err(error) if last_error_is(&error, ERROR_BROKEN_PIPE) => Ok(0),
            Err(error) => Err(error),
        }
    }

    fn write_all_by(&mut self, bytes: &[u8], deadline: Instant) -> io::Result<()> {
        let mut written = 0;
        while written < bytes.len() {
            let rest = &bytes[written..];
            let len = u32::try_from(rest.len()).unwrap_or(u32::MAX);
            let (handle, data) = (self.raw(), rest.as_ptr());
            // SAFETY: `bytes` outlives the operation, which `overlapped` waits out.
            let n = self.overlapped(deadline, |overlapped| unsafe {
                WriteFile(handle, data, len, null_mut(), overlapped)
            })?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            written += n as usize;
        }
        Ok(())
    }
}

/// Open the pipe `name` as a client, waiting up to `timeout` for a free
/// instance. `NotFound` when no evaluator listens there.
fn connect(name: &Path, timeout: Duration) -> io::Result<Pipe> {
    let name = wide(name.as_os_str());
    let deadline = Instant::now() + timeout;
    loop {
        // SAFETY: a NUL-terminated name; no attributes, so not inheritable.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE {
            return Pipe::new(handle, false);
        }
        let error = io::Error::last_os_error();
        if !last_error_is(&error, ERROR_PIPE_BUSY) {
            return Err(error);
        }
        // Every instance is serving: wait for one to listen again, or for the
        // pipe to go (then the next open reports `NotFound`).
        let wait = wait_ms(deadline)?;
        // SAFETY: a NUL-terminated name.
        unsafe { WaitNamedPipeW(name.as_ptr(), wait) };
    }
}

pub(super) fn probe(socket: &Path) -> Probe {
    let Ok(name) = pipe_name(socket) else {
        return Probe::Unreachable;
    };
    probe_name(&name)
}

fn probe_name(name: &Path) -> Probe {
    match connect(name, PROBE_TIMEOUT) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Probe::NotRunning,
        Err(_) => Probe::Unreachable,
        Ok(mut pipe) => {
            if pipe.private() && pipe.peer_is_this_user(Instant::now() + PROBE_TIMEOUT) {
                Probe::Running
            } else {
                Probe::Unreachable
            }
        }
    }
}

pub fn request(
    socket: &Path,
    harness: Harness,
    fingerprint: &str,
    payload: &[u8],
    timeout: Duration,
) -> ClientOutcome {
    let Ok(name) = pipe_name(socket) else {
        return ClientOutcome::NotDelivered("evaluator_unreachable");
    };
    let mut pipe = match connect(&name, CONNECT_TIMEOUT) {
        Ok(pipe) => pipe,
        // A pipe this user may not open is another's: starting an evaluator
        // could not take its name either.
        Err(error) if last_error_is(&error, ERROR_ACCESS_DENIED) => {
            return ClientOutcome::NotDelivered("evaluator_socket_untrusted");
        }
        Err(_) => return ClientOutcome::NotDelivered("evaluator_unreachable"),
    };
    // A pipe another user created could answer "no opinion" (allow).
    if !pipe.private() {
        return ClientOutcome::NotDelivered("evaluator_socket_untrusted");
    }
    exchange(&mut pipe, harness, fingerprint, payload, timeout)
}

/// The command line `CreateProcessW` parses back into `args`, each quoted
/// as the Microsoft C runtime reads quotes and backslashes.
fn command_line(args: &[&OsStr]) -> Vec<u16> {
    let (quote, backslash, space) = (u16::from(b'"'), u16::from(b'\\'), u16::from(b' '));
    let mut line = Vec::new();
    for (index, arg) in args.iter().enumerate() {
        if index > 0 {
            line.push(space);
        }
        let units: Vec<u16> = arg.encode_wide().collect();
        let plain = !units.is_empty()
            && !units
                .iter()
                .any(|&unit| matches!(unit, 0x20 | 0x09 | 0x0A | 0x0B | 0x22));
        if plain {
            line.extend(units);
            continue;
        }
        line.push(quote);
        let mut backslashes = 0;
        for unit in units {
            if unit == backslash {
                backslashes += 1;
                continue;
            }
            // Backslashes before a quote are escaped, and so is the quote.
            let doubled = if unit == quote {
                2 * backslashes + 1
            } else {
                backslashes
            };
            line.extend(std::iter::repeat_n(backslash, doubled));
            line.push(unit);
            backslashes = 0;
        }
        // ...and so are those before the closing quote.
        line.extend(std::iter::repeat_n(backslash, 2 * backslashes));
        line.push(quote);
    }
    line
}

/// Start `serve` detached from the hook, inheriting no handle (a harness
/// waits for the hook's pipes to close). Returns false when a recent attempt
/// makes another one pointless.
pub fn spawn_detached(state_dir: &Path, serve_args: &[OsString]) -> io::Result<bool> {
    if !daemon::claim_autostart(state_dir)? {
        return Ok(false);
    }
    let exe = std::env::current_exe()?;
    let args: Vec<&OsStr> = std::iter::once(exe.as_os_str())
        .chain(serve_args.iter().map(OsString::as_os_str))
        .collect();
    let mut line = command_line(&args);
    line.push(0);
    let application = wide(exe.as_os_str());
    // Not the hook's working directory: a running process keeps its working
    // directory from being removed, and that is usually a project.
    let directory = exe.parent().map(|dir| wide(dir.as_os_str()));
    // SAFETY: plain data; every field the call reads is set below.
    let mut startup: STARTUPINFOW = unsafe { zeroed() };
    startup.cb = size_of::<STARTUPINFOW>() as u32;
    // No standard handles: the child writes nowhere and holds none of the hook's.
    startup.dwFlags = STARTF_USESTDHANDLES;
    let detached = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP;
    // A job that ends with the hook would end the evaluator too; leave it
    // when the job allows that.
    for flags in [detached | CREATE_BREAKAWAY_FROM_JOB, detached] {
        // SAFETY: plain data the call writes.
        let mut info: PROCESS_INFORMATION = unsafe { zeroed() };
        // SAFETY: NUL-terminated strings that outlive the call, a mutable
        // command line as the call requires, and no handle inheritance.
        let created = unsafe {
            CreateProcessW(
                application.as_ptr(),
                line.as_mut_ptr(),
                null(),
                null(),
                0,
                flags,
                null(),
                directory.as_ref().map_or(null(), |dir| dir.as_ptr()),
                &startup,
                &mut info,
            )
        };
        if created != 0 {
            // SAFETY: handles the call returned, each closed once.
            unsafe {
                CloseHandle(info.hThread);
                CloseHandle(info.hProcess);
            }
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        if !last_error_is(&error, ERROR_ACCESS_DENIED) || flags == detached {
            return Err(error);
        }
    }
    Ok(false)
}

/// The evaluator's pipe: one instance waiting for a client at a time.
pub(super) struct Listener {
    name: Vec<u16>,
    descriptor: SecurityDescriptor,
    listening: Option<Pipe>,
}

impl Listener {
    /// A new server instance of the pipe. The first must create the pipe;
    /// every instance must turn out to be this user's alone, so a later one
    /// never joins a pipe another process created after this one lost it.
    fn instance(&self, first: bool) -> io::Result<Pipe> {
        let first_flag = if first {
            FILE_FLAG_FIRST_PIPE_INSTANCE
        } else {
            0
        };
        // SAFETY: a NUL-terminated name and attributes that outlive the call.
        let handle = unsafe {
            CreateNamedPipeW(
                self.name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | first_flag,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                PIPE_BUFFER_BYTES,
                PIPE_BUFFER_BYTES,
                0,
                &self.descriptor.attributes(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let pipe = Pipe::new(handle, true)?;
        if !pipe.private() {
            return Err(io::Error::other(
                "the evaluator pipe is not private to this user",
            ));
        }
        Ok(pipe)
    }

    /// The next connected client, or `None` once `retiring` says so; then no
    /// instance of this process listens any more.
    fn accept(&mut self, retiring: impl Fn() -> bool) -> Option<Pipe> {
        loop {
            if retiring() {
                self.listening = None;
                return None;
            }
            let pipe = match self.listening.take() {
                Some(pipe) => pipe,
                None => match self.instance(false) {
                    Ok(pipe) => pipe,
                    Err(_) => {
                        std::thread::sleep(ACCEPT_POLL);
                        continue;
                    }
                },
            };
            match wait_for_client(&pipe, &retiring) {
                Ok(true) => {
                    // The next instance exists before this one is handed on,
                    // so the name never lapses while the evaluator runs.
                    self.listening = self.instance(false).ok();
                    return Some(pipe);
                }
                Ok(false) => {}
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
    }
}

/// Wait on `pipe` for a client: `Ok(false)` once `retiring` says so.
fn wait_for_client(pipe: &Pipe, retiring: &impl Fn() -> bool) -> io::Result<bool> {
    // SAFETY: plain data; zeroed is its documented initial state.
    let mut overlapped: OVERLAPPED = unsafe { zeroed() };
    overlapped.hEvent = pipe.event.as_raw_handle();
    // SAFETY: `overlapped` lives until the wait below ends.
    if unsafe { ConnectNamedPipe(pipe.raw(), &mut overlapped) } == 0 {
        let error = io::Error::last_os_error();
        // A client that connected (or connected and left) before the call.
        if last_error_is(&error, ERROR_PIPE_CONNECTED) || last_error_is(&error, ERROR_NO_DATA) {
            return Ok(true);
        }
        if !last_error_is(&error, ERROR_IO_PENDING) {
            return Err(error);
        }
    }
    let poll = ACCEPT_POLL.as_millis() as u32;
    loop {
        let mut transferred = 0_u32;
        // SAFETY: the pending connect uses `overlapped`.
        if unsafe { GetOverlappedResultEx(pipe.raw(), &overlapped, &mut transferred, poll, 0) } != 0
        {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        if !last_error_is(&error, WAIT_TIMEOUT) {
            return Err(error);
        }
        if retiring() {
            // A client that connected meanwhile is still handed on; it is
            // refused like any other while retiring.
            return Ok(pipe.cancel(&overlapped).is_ok());
        }
    }
}

/// Create the pipe, never joining one that exists: a live evaluator of this
/// user is reported as running; a name held by anything else fails.
fn bind(socket: &Path, state_dir: &Path) -> Result<Listener, ServeError> {
    // A vanished state dir means nobody needs this evaluator.
    if !state_dir.is_dir() {
        return Err(ServeError::Bind(io::Error::other(
            "state directory is missing",
        )));
    }
    let name = pipe_name(socket).map_err(ServeError::Bind)?;
    let mut listener = Listener {
        name: wide(name.as_os_str()),
        descriptor: SecurityDescriptor::user_only_pipe().map_err(ServeError::Bind)?,
        listening: None,
    };
    match listener.instance(true) {
        Ok(first) => {
            listener.listening = Some(first);
            Ok(listener)
        }
        Err(_) if probe_name(&name) == Probe::Running => Err(ServeError::AlreadyRunning(name)),
        Err(error) => Err(ServeError::Bind(error)),
    }
}

/// The pipe goes with this process's last handle to it. Nothing else can
/// remove or replace it, so it is never orphaned, and there is nothing to
/// clean up on termination; a terminated evaluator leaves its pid file.
pub(super) struct Endpoint;

impl Endpoint {
    /// For serving tests, like the Unix endpoint that bound nothing.
    #[cfg(test)]
    pub(super) fn unbound(_dir: &Path) -> Self {
        Self
    }

    pub(super) fn release(&self) {}

    pub(super) fn orphaned(&self) -> bool {
        false
    }

    pub(super) fn on_termination(&self, _pid_file: &Path) {}
}

/// Run the evaluator until it has been idle for `idle_timeout_secs`, a client
/// with a different fingerprint asks (it retires so the next hook starts an
/// evaluator with the new configuration or build), or its state dir goes.
pub fn serve(config: Config) -> Result<(), ServeError> {
    let prepared = daemon::prepare(config)?;
    let mut listener = bind(&prepared.socket, &prepared.state_dir)?;
    let shared = daemon::start(prepared, Endpoint);
    while let Some(pipe) = listener.accept(|| shared.is_retiring()) {
        daemon::dispatch(&shared, pipe);
    }
    // Retiring: nothing listens any more, and the watchdog ends the process
    // once the connections in flight are done.
    loop {
        std::thread::park();
    }
}

#[cfg(test)]
mod tests;
