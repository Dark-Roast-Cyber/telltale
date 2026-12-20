//! A sandboxed process of the same user, here a thread impersonating this
//! process's token lowered to Low integrity: it shares the user, so it can
//! create a pipe with the user as owner and a user-only DACL, but the pipe
//! carries its Low label. Neither a hook nor the evaluator may trust it.

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::{
    DuplicateTokenEx, GetLengthSid, SecurityImpersonation, SetTokenInformation,
    TOKEN_ADJUST_DEFAULT, TOKEN_DUPLICATE, TOKEN_IMPERSONATE, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
    TokenImpersonation, TokenIntegrityLevel,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken, SetThreadToken};

use super::*;
use crate::windows_security::{LOW_INTEGRITY, MEDIUM_INTEGRITY, PIPE_READ_WRITE};

/// `SE_GROUP_INTEGRITY`: the attribute of an integrity level SID.
const SE_GROUP_INTEGRITY: u32 = 0x20;

/// An impersonation token of this process's user at Low integrity. Lowering
/// one's own token needs no privilege.
fn low_integrity_token() -> OwnedHandle {
    let mut token = null_mut();
    // SAFETY: the current-process pseudo-handle and a writable output.
    let opened = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_QUERY,
            &mut token,
        )
    };
    assert_ne!(opened, 0, "{}", io::Error::last_os_error());
    // SAFETY: a token handle opened above, owned from here.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut low = null_mut();
    // SAFETY: a token opened with TOKEN_DUPLICATE and a writable output.
    let duplicated = unsafe {
        DuplicateTokenEx(
            token.as_raw_handle(),
            TOKEN_ADJUST_DEFAULT | TOKEN_IMPERSONATE | TOKEN_QUERY,
            null(),
            SecurityImpersonation,
            TokenImpersonation,
            &mut low,
        )
    };
    assert_ne!(duplicated, 0, "{}", io::Error::last_os_error());
    // SAFETY: a new token handle, owned from here.
    let low = unsafe { OwnedHandle::from_raw_handle(low) };
    let sddl = wide(OsStr::new("S-1-16-4096"));
    let mut sid = null_mut();
    // SAFETY: a NUL-terminated string and a writable output, freed below.
    assert_ne!(
        unsafe { ConvertStringSidToSidW(sddl.as_ptr(), &mut sid) },
        0
    );
    // SAFETY: plain data; every field is set below.
    let mut label: TOKEN_MANDATORY_LABEL = unsafe { zeroed() };
    label.Label.Sid = sid;
    label.Label.Attributes = SE_GROUP_INTEGRITY;
    // SAFETY: a valid SID from the conversion.
    let length = size_of::<TOKEN_MANDATORY_LABEL>() as u32 + unsafe { GetLengthSid(sid) };
    // SAFETY: a token with TOKEN_ADJUST_DEFAULT and a label that outlives the call.
    let set = unsafe {
        SetTokenInformation(
            low.as_raw_handle(),
            TokenIntegrityLevel,
            (&raw const label).cast(),
            length,
        )
    };
    let error = io::Error::last_os_error();
    // SAFETY: allocated by the conversion, freed once.
    unsafe { LocalFree(sid) };
    assert_ne!(set, 0, "{error}");
    low
}

/// Run `act` on a new thread impersonating [`low_integrity_token`]; the
/// impersonation ends with the thread.
fn as_low_integrity<T: Send + 'static>(act: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::spawn(move || {
        let token = low_integrity_token();
        // SAFETY: null means this thread; a token with TOKEN_IMPERSONATE.
        let set = unsafe { SetThreadToken(null(), token.as_raw_handle()) };
        assert_ne!(set, 0, "{}", io::Error::last_os_error());
        assert_eq!(
            TokenIdentity::of_impersonation().unwrap().integrity,
            LOW_INTEGRITY
        );
        let result = act();
        // SAFETY: ends this thread's impersonation.
        assert_ne!(unsafe { RevertToSelf() }, 0);
        result
    })
    .join()
    .unwrap()
}

/// The test's pipe name taken by a Low-integrity process of this user, with
/// the descriptor the evaluator uses minus its label: what it can make.
fn low_integrity_squatter(dir: &Path) -> Pipe {
    let dir = dir.to_owned();
    let user = Sid::current_user().unwrap();
    let pipe = as_low_integrity(move || {
        foreign_pipe(
            &dir,
            &format!("O:{user}D:P(A;;{PIPE_READ_WRITE:#010x};;;{user})"),
        )
    });
    // The owner and DACL alone would pass for the evaluator's.
    assert_eq!(user_only_object(pipe.handle.as_handle()).unwrap(), Ok(()));
    assert_eq!(
        object_integrity(pipe.handle.as_handle()).unwrap(),
        LOW_INTEGRITY
    );
    pipe
}

/// A hook refuses the pipe before sending anything: the squatter, which
/// could answer "no opinion" (allow), reads nothing.
#[test]
fn a_client_refuses_a_low_integrity_pipe_and_sends_nothing() {
    let me = TokenIdentity::current().unwrap();
    assert!(me.integrity >= MEDIUM_INTEGRITY, "{me:?}");
    let dir = tempfile::tempdir().unwrap();
    let mut squatter = low_integrity_squatter(dir.path());
    assert_eq!(
        ask(dir.path(), "fp", &pre(EXFIL)),
        ClientOutcome::NotDelivered("evaluator_socket_untrusted")
    );
    let mut buf = [0_u8; 1];
    let read = squatter.read_by(&mut buf, Instant::now() + Duration::from_millis(500));
    assert!(matches!(read, Ok(0)) || read.is_err(), "{read:?}");
}

/// The evaluator neither joins the squatted name nor reports it as an
/// evaluator already running, and the probe does not see one either.
#[test]
fn an_evaluator_does_not_bind_over_or_probe_a_low_integrity_pipe_as_running() {
    let dir = tempfile::tempdir().unwrap();
    let _squatter = low_integrity_squatter(dir.path());
    match bind(&endpoint(dir.path()), dir.path(), abort) {
        Err(ServeError::Bind(error)) => {
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}");
        }
        other => panic!("{:?}", other.err()),
    }
    assert_eq!(probe(&endpoint(dir.path())), Probe::Unreachable);
    assert!(!dir.path().join("state").exists(), "nothing recorded");
}

/// The other way round: the evaluator's no-write-up label keeps a
/// Low-integrity process of the same user from opening its pipe to write.
#[test]
fn a_low_integrity_client_cannot_open_the_evaluator_pipe() {
    let dir = tempfile::tempdir().unwrap();
    let _server = Server::start(dir.path(), "fp");
    let name = pipe_name(&endpoint(dir.path())).unwrap();
    let opened = as_low_integrity(move || connect(&name, Duration::from_secs(10)).map(drop));
    let error = opened.unwrap_err();
    assert!(last_error_is(&error, ERROR_ACCESS_DENIED), "{error}");
    assert_eq!(
        ask(dir.path(), "fp", &pre("ls")),
        ClientOutcome::Answered(None)
    );
}
