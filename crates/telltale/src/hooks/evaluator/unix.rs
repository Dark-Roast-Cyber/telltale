//! Long-lived local evaluator over a Unix socket (ADR 0003).
//!
//! A hook process pays ~550-650 ms to build Telltale's pipeline. The evaluator
//! keeps one built `Runtime` and answers hook payloads over a Unix socket in
//! the user-private state directory. Correctness never depends on it: a hook
//! that cannot deliver its request evaluates in-process exactly as before.
//! The protocol is [`super::protocol`]; serving is [`super::daemon`].
//!
//! Transport hardening: connect has a timeout, both ends check the peer's
//! UID, and the socket is removed only by the process that created it.

use std::io::Read;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use super::protocol::{CONNECT_TIMEOUT, Channel, PROBE_TIMEOUT, exchange, remaining};
use super::{ClientOutcome, ServeError, daemon};
use crate::hooks::config::Config;
use crate::hooks::harness::Harness;
use crate::hooks::state::create_private_dir;

/// macOS rejects SO_RCVTIMEO with EINVAL once the peer has closed, even with
/// its reply still buffered (seen in CI: every answered request became
/// evaluator_no_answer). Only that OS error, only on macOS, is tolerated: a
/// closed peer never blocks a read (it returns the buffered bytes or EOF),
/// any earlier timeout stays in force, and the caller rechecks the deadline
/// before each read. Every other error, including std's own rejection of a
/// zero timeout, still fails the read.
fn peer_closed_timeout_error(error: &std::io::Error) -> bool {
    cfg!(target_os = "macos") && error.raw_os_error() == Some(libc::EINVAL)
}

/// Flags for every send: never block, and where the platform has it, return
/// `EPIPE` to a peer that closed instead of raising `SIGPIPE`, which would
/// end a host that embeds the client and has not ignored the signal.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
const SEND_FLAGS: libc::c_int = libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL;
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
)))]
const SEND_FLAGS: libc::c_int = libc::MSG_DONTWAIT;

/// Apple platforms have no `MSG_NOSIGNAL`; the socket carries `SO_NOSIGPIPE`
/// instead, set once on every stream this module creates or accepts.
fn without_sigpipe(stream: UnixStream) -> UnixStream {
    #[cfg(target_vendor = "apple")]
    {
        use std::os::fd::AsRawFd;
        let on: libc::c_int = 1;
        // SAFETY: a valid descriptor and an int option of its size.
        unsafe {
            libc::setsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                (&raw const on).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
    }
    stream
}

impl Channel for UnixStream {
    fn peer_is_this_user(&mut self, _deadline: Instant) -> bool {
        peer_uid(self) == Some(crate::hooks::config::current_uid())
    }

    fn read_by(&mut self, buf: &mut [u8], deadline: Instant) -> std::io::Result<usize> {
        if let Err(error) = self.set_read_timeout(Some(remaining(deadline)?))
            && !peer_closed_timeout_error(&error)
        {
            return Err(error);
        }
        self.read(buf)
    }

    /// Waits for room with `poll` until `deadline`, then sends only what fits
    /// without blocking. A send timeout would not do: the kernel applies it
    /// to each wait for buffer space, so a peer that drains a little at a
    /// time keeps one large send going past any deadline.
    ///
    /// The socket is non-blocking for the duration ([`NonBlocking`]): Darwin
    /// does not honour `MSG_DONTWAIT` on a send, so a blocking socket keeps
    /// sending a large buffer past `POLLOUT` until all of it is copied.
    fn write_all_by(&mut self, bytes: &[u8], deadline: Instant) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;
        let fd = self.as_raw_fd();
        let non_blocking = NonBlocking::enter(fd)?;
        let written = write_all_non_blocking(fd, bytes, deadline);
        let restored = non_blocking.leave();
        written.and(restored)
    }
}

/// `O_NONBLOCK` set on a descriptor until [`NonBlocking::leave`] or drop,
/// which restore its earlier status flags, so reads and any other user of
/// the stream see the mode they had. Each connection is used by one thread
/// at a time, and no handle to it is cloned, so nothing else observes the
/// change.
struct NonBlocking {
    fd: std::os::fd::RawFd,
    flags: libc::c_int,
    left: bool,
}

impl NonBlocking {
    fn enter(fd: std::os::fd::RawFd) -> std::io::Result<Self> {
        // SAFETY: reads the status flags of a descriptor the caller owns.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: as above; adds O_NONBLOCK.
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self {
            fd,
            flags,
            left: false,
        })
    }

    /// Restore the earlier flags, and say if that failed.
    fn leave(mut self) -> std::io::Result<()> {
        self.left = true;
        // SAFETY: restores the flags read in `enter` on the same descriptor.
        if unsafe { libc::fcntl(self.fd, libc::F_SETFL, self.flags) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for NonBlocking {
    fn drop(&mut self) {
        if !self.left {
            // SAFETY: as in `leave`; for an unwinding caller.
            unsafe { libc::fcntl(self.fd, libc::F_SETFL, self.flags) };
        }
    }
}

/// The loop of [`Channel::write_all_by`] for a descriptor in non-blocking
/// mode: wait for room with `poll`, send what fits, until `deadline`.
fn write_all_non_blocking(
    fd: std::os::fd::RawFd,
    mut bytes: &[u8],
    deadline: Instant,
) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    while !bytes.is_empty() {
        let left = remaining(deadline)?;
        let mut poll = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let ms = left.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
        // SAFETY: one valid pollfd for a descriptor this stream owns.
        let ready = unsafe { libc::poll(&mut poll, 1, ms) };
        if ready < 0 {
            let error = Error::last_os_error();
            if error.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if ready == 0 {
            // The deadline passed: `remaining` reports it.
            continue;
        }
        // SAFETY: `bytes` is readable for its length. The descriptor is
        // non-blocking, so this sends what fits now (MSG_DONTWAIT says the
        // same where it is honoured), and SEND_FLAGS keeps a closed peer
        // from raising SIGPIPE.
        let sent = unsafe { libc::send(fd, bytes.as_ptr().cast(), bytes.len(), SEND_FLAGS) };
        match sent {
            0 => return Err(ErrorKind::WriteZero.into()),
            n if n > 0 => bytes = &bytes[n as usize..],
            _ => {
                let error = Error::last_os_error();
                if !matches!(error.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock) {
                    return Err(error);
                }
            }
        }
    }
    Ok(())
}

/// UID of the process on the other end of a connected Unix socket.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn peer_uid(stream: &UnixStream) -> Option<u32> {
    use std::os::fd::AsRawFd;
    // SAFETY: ucred is plain data; getsockopt writes at most `len` bytes.
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    (rc == 0).then_some(cred.uid)
}

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
pub fn peer_uid(stream: &UnixStream) -> Option<u32> {
    use std::os::fd::AsRawFd;
    let (mut uid, mut gid) = (0, 0);
    // SAFETY: getpeereid writes two integers.
    let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
    (rc == 0).then_some(uid)
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
)))]
pub fn peer_uid(_stream: &UnixStream) -> Option<u32> {
    None
}

/// Connect with a timeout: a stalled evaluator with a full backlog must not
/// hold the hook until the harness's own timeout (which fails open).
fn connect_within(socket: &Path, timeout: Duration) -> Option<UnixStream> {
    let (tx, rx) = std::sync::mpsc::channel();
    let path = socket.to_owned();
    std::thread::Builder::new()
        .spawn(move || {
            let _ = tx.send(UnixStream::connect(path).map(without_sigpipe));
        })
        .ok()?;
    rx.recv_timeout(timeout).ok()?.ok()
}

pub(super) fn probe(socket: &Path) -> super::Probe {
    use super::Probe;
    if let Err(error) = std::fs::symlink_metadata(socket) {
        return if error.kind() == std::io::ErrorKind::NotFound {
            Probe::NotRunning
        } else {
            Probe::Unreachable
        };
    }
    if !trusted(socket) {
        return Probe::Unreachable;
    }
    if connect_within(socket, PROBE_TIMEOUT)
        .is_some_and(|stream| peer_uid(&stream) == Some(crate::hooks::config::current_uid()))
    {
        Probe::Running
    } else {
        Probe::Unreachable
    }
}

pub fn request(
    socket: &Path,
    harness: Harness,
    fingerprint: &str,
    payload: &[u8],
    timeout: Duration,
) -> ClientOutcome {
    if !socket.exists() {
        return ClientOutcome::NotDelivered("evaluator_unreachable");
    }
    // A socket another user can plant could answer "no opinion" (allow).
    if !trusted(socket) {
        return ClientOutcome::NotDelivered("evaluator_socket_untrusted");
    }
    let Some(mut stream) = connect_within(socket, CONNECT_TIMEOUT) else {
        return ClientOutcome::NotDelivered("evaluator_unreachable");
    };
    exchange(&mut stream, harness, fingerprint, payload, timeout)
}

/// The socket and its directory belong to this user and are not writable
/// by group or others, and neither is a symlink.
pub fn trusted(socket: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let uid = crate::hooks::config::current_uid();
    let owned_private = |path: &Path, is_dir: bool| {
        std::fs::symlink_metadata(path).is_ok_and(|meta| {
            !meta.file_type().is_symlink()
                && meta.is_dir() == is_dir
                && meta.uid() == uid
                && meta.mode() & 0o022 == 0
        })
    };
    owned_private(socket, false) && socket.parent().is_some_and(|dir| owned_private(dir, true))
}

/// Start `serve` detached from the hook: new process group, no inherited
/// stdio (Claude Code waits for the hook's pipes to close). Returns false
/// when a recent attempt makes another one pointless.
pub fn spawn_detached(
    state_dir: &Path,
    serve_args: &[std::ffi::OsString],
) -> std::io::Result<bool> {
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    if !daemon::claim_autostart(state_dir)? {
        return Ok(false);
    }
    let exe = std::env::current_exe()?;
    // The running executable must dispatch `serve_args` (`hooks serve` and
    // its config roots), as `telltale` does.
    Command::new(exe)
        .args(serve_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map(|_| true)
}

fn inode(path: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path).ok().map(|meta| meta.ino())
}

/// Bind the socket, replacing a stale file but never a live evaluator.
fn bind(socket: &Path, state_dir: &Path) -> Result<UnixListener, ServeError> {
    // A vanished state dir means nobody needs this evaluator: never recreate
    // it. Only a short socket directory outside the state dir is created.
    if !state_dir.is_dir() {
        return Err(ServeError::Bind(std::io::Error::other(
            "state directory is missing",
        )));
    }
    if let Some(parent) = socket.parent()
        && !parent.starts_with(state_dir)
    {
        create_private_dir(parent).map_err(ServeError::Bind)?;
    }
    if socket.exists() {
        if connect_within(socket, CONNECT_TIMEOUT).is_some() {
            return Err(ServeError::AlreadyRunning(socket.to_owned()));
        }
        std::fs::remove_file(socket).map_err(ServeError::Bind)?;
    }
    let listener = UnixListener::bind(socket).map_err(ServeError::Bind)?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))
            .map_err(ServeError::Bind)?;
    }
    // A directory pre-created by another user (e.g. under /tmp) is refused.
    if !trusted(socket) {
        let _ = std::fs::remove_file(socket);
        return Err(ServeError::Bind(std::io::Error::other(
            "socket directory is not private to this user",
        )));
    }
    Ok(listener)
}

/// The socket this process bound, identified by its inode.
pub(super) struct Endpoint {
    socket: PathBuf,
    ino: Option<u64>,
}

impl Endpoint {
    /// No socket bound, for serving tests.
    #[cfg(test)]
    pub(super) fn unbound(dir: &Path) -> Self {
        Self {
            socket: dir.join("evaluator.sock"),
            ino: None,
        }
    }

    /// Remove the socket only if it is still the one this process bound.
    pub(super) fn release(&self) {
        if self.ino.is_some() && inode(&self.socket) == self.ino {
            let _ = std::fs::remove_file(&self.socket);
        }
    }

    /// The socket was removed or replaced.
    pub(super) fn orphaned(&self) -> bool {
        inode(&self.socket) != self.ino
    }

    /// Remove the socket (if still ours) and `pid_file` on SIGTERM/SIGINT,
    /// so a stopped evaluator leaves no stale socket and never removes a
    /// newer one.
    pub(super) fn on_termination(&self, pid_file: &Path) {
        install_termination_cleanup(&self.socket, self.ino, pid_file);
    }
}

/// Run the evaluator until it has been idle for `idle_timeout_secs`, a client
/// with a different fingerprint asks (it retires so the next hook starts an
/// evaluator with the new configuration or build), or it is orphaned.
pub fn serve(config: Config, host: super::ServeHost) -> Result<(), ServeError> {
    let prepared = daemon::prepare(config)?;
    let listener = bind(&prepared.socket, &prepared.state_dir)?;
    let endpoint = Endpoint {
        ino: inode(&prepared.socket),
        socket: prepared.socket.clone(),
    };
    let shared = daemon::start(prepared, endpoint, host);
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        daemon::dispatch(&shared, without_sigpipe(stream));
    }
    Ok(())
}

static CLEANUP_SOCKET: std::sync::OnceLock<std::ffi::CString> = std::sync::OnceLock::new();
static CLEANUP_SOCKET_INO: AtomicU64 = AtomicU64::new(0);
static CLEANUP_PID: std::sync::OnceLock<std::ffi::CString> = std::sync::OnceLock::new();

extern "C" fn on_termination(_signal: libc::c_int) {
    // Only async-signal-safe calls: lstat(2), unlink(2), _exit(2).
    if let Some(path) = CLEANUP_SOCKET.get() {
        // SAFETY: stat is plain data written by lstat; the CString lives forever.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let same = unsafe { libc::lstat(path.as_ptr(), &mut st) } == 0
            && st.st_ino as u64 == CLEANUP_SOCKET_INO.load(Ordering::SeqCst);
        if same {
            // SAFETY: unlink is async-signal-safe.
            unsafe { libc::unlink(path.as_ptr()) };
        }
    }
    if let Some(path) = CLEANUP_PID.get() {
        // SAFETY: unlink is async-signal-safe.
        unsafe { libc::unlink(path.as_ptr()) };
    }
    // SAFETY: _exit is async-signal-safe and does not return.
    unsafe { libc::_exit(0) };
}

fn install_termination_cleanup(socket: &Path, socket_ino: Option<u64>, pid_file: &Path) {
    use std::os::unix::ffi::OsStrExt;
    let to_c = |path: &Path| std::ffi::CString::new(path.as_os_str().as_bytes()).ok();
    if let (Some(path), Some(ino)) = (to_c(socket), socket_ino) {
        CLEANUP_SOCKET_INO.store(ino, Ordering::SeqCst);
        let _ = CLEANUP_SOCKET.set(path);
    }
    if let Some(path) = to_c(pid_file) {
        let _ = CLEANUP_PID.set(path);
    }
    let handler = on_termination as extern "C" fn(libc::c_int) as libc::sighandler_t;
    // SAFETY: installing a handler that only calls async-signal-safe functions.
    unsafe {
        libc::signal(libc::SIGTERM, handler);
        libc::signal(libc::SIGINT, handler);
    }
}

#[cfg(test)]
mod tests;
