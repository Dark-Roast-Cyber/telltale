//! The evaluator's termination cleanup on Unix. The executable owns signal
//! handling: the library only names what to remove
//! ([`TerminationTargets`]).

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use telltale_core::hooks::evaluator::TerminationTargets;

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

/// The evaluator's `ServeHost::on_termination`: remove its socket (if still
/// the one it bound) and pid file on SIGTERM/SIGINT, then exit.
pub(super) fn install(targets: &TerminationTargets) {
    use std::os::unix::ffi::OsStrExt;
    let to_c = |path: &Path| std::ffi::CString::new(path.as_os_str().as_bytes()).ok();
    if let (Some(path), Some(ino)) = (to_c(&targets.socket), targets.socket_inode) {
        CLEANUP_SOCKET_INO.store(ino, Ordering::SeqCst);
        let _ = CLEANUP_SOCKET.set(path);
    }
    if let Some(path) = to_c(&targets.pid_file) {
        let _ = CLEANUP_PID.set(path);
    }
    let handler = on_termination as extern "C" fn(libc::c_int) as libc::sighandler_t;
    // SAFETY: installing a handler that only calls async-signal-safe functions.
    unsafe {
        libc::signal(libc::SIGTERM, handler);
        libc::signal(libc::SIGINT, handler);
    }
}
