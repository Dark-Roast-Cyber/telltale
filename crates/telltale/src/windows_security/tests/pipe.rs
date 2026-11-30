//! The user-only descriptor of the Hooks evaluator's named pipe, on real
//! pipes.

use super::*;

/// A server instance of a new, uniquely named pipe created with `descriptor`.
fn new_pipe(descriptor: &SecurityDescriptor) -> std::os::windows::io::OwnedHandle {
    use std::os::windows::io::OwnedHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        CreateNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS, PIPE_UNLIMITED_INSTANCES,
    };
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = format!(
        r"\\.\pipe\telltale-security-test-{}-{unique}",
        std::process::id()
    );
    let name = wide(OsStr::new(&name));
    // SAFETY: a NUL-terminated name and attributes that outlive the call.
    let handle = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            4096,
            4096,
            0,
            &descriptor.attributes(),
        )
    };
    assert_ne!(
        handle,
        INVALID_HANDLE_VALUE,
        "{}",
        io::Error::last_os_error()
    );
    // SAFETY: a new handle this test owns.
    unsafe { OwnedHandle::from_raw_handle(handle) }
}

/// The evaluator's pipe as created: the user as owner and a protected DACL
/// with one entry, read and write data for that user; not SYSTEM or
/// Administrators, as owner-only storage grants.
#[test]
fn a_user_only_pipe_grants_the_user_alone_read_and_write() {
    use windows_sys::Win32::Security::{GetSecurityDescriptorControl, SE_DACL_PROTECTED};
    let pipe = new_pipe(&SecurityDescriptor::user_only_pipe().unwrap());
    let descriptor = Descriptor::of(pipe.as_handle(), SE_KERNEL_OBJECT).unwrap();
    let user = Sid::current_user().unwrap();
    // SAFETY: the owner points into the descriptor `descriptor` keeps alive.
    let owner = unsafe { sid_slice(descriptor.owner) };
    assert_eq!(Sid(owner.to_vec()), user);
    assert_eq!(
        entries(&descriptor),
        vec![(true, 0, PIPE_READ_WRITE, user.to_string())]
    );
    let (mut control, mut revision) = (0, 0);
    // SAFETY: a descriptor from GetSecurityInfo and writable outputs.
    assert_ne!(
        unsafe { GetSecurityDescriptorControl(descriptor.descriptor, &mut control, &mut revision) },
        0
    );
    assert_ne!(control & SE_DACL_PROTECTED, 0, "protected from inheritance");
    assert_eq!(user_only_object(pipe.as_handle()).unwrap(), Ok(()));
}

/// The evaluator's pipe is labelled at the creating process's own integrity
/// level; a pipe without a label reads as Medium, and a lower label as is.
#[test]
fn a_pipe_reports_its_mandatory_label() {
    let me = TokenIdentity::current().unwrap();
    let pipe = new_pipe(&SecurityDescriptor::user_only_pipe().unwrap());
    assert_eq!(object_integrity(pipe.as_handle()).unwrap(), me.integrity);
    let user = &me.user;
    let unlabelled =
        SecurityDescriptor::from_sddl(&format!("O:{user}D:P(A;;GRGW;;;{user})")).unwrap();
    assert_eq!(
        object_integrity(new_pipe(&unlabelled).as_handle()).unwrap(),
        MEDIUM_INTEGRITY
    );
    let low =
        SecurityDescriptor::from_sddl(&format!("O:{user}D:P(A;;GRGW;;;{user})S:(ML;;NW;;;LW)"))
            .unwrap();
    assert_eq!(
        object_integrity(new_pipe(&low).as_handle()).unwrap(),
        LOW_INTEGRITY
    );
}

/// This process's own token: a plain one, which trusts itself.
#[test]
fn this_process_is_neither_sandboxed_nor_below_low_integrity() {
    let me = TokenIdentity::current().unwrap();
    assert_eq!(me.user, Sid::current_user().unwrap());
    assert!(me.integrity >= LOW_INTEGRITY, "{me:?}");
    assert!(!me.app_container && !me.restricted, "{me:?}");
    assert!(me.trusted_by(&me));
}

/// A peer stands in for this process only as the same user, at no lower an
/// integrity level, and neither an AppContainer nor a restricted token.
#[test]
fn a_peer_is_trusted_only_at_no_lower_integrity_and_unsandboxed() {
    let user = Sid::parse("S-1-5-21-1-2-3-1001").unwrap();
    let token = |integrity| TokenIdentity {
        user: user.clone(),
        integrity,
        app_container: false,
        restricted: false,
    };
    let me = token(MEDIUM_INTEGRITY);
    assert!(token(MEDIUM_INTEGRITY).trusted_by(&me));
    assert!(token(HIGH_INTEGRITY).trusted_by(&me));
    assert!(!token(LOW_INTEGRITY).trusted_by(&me));
    assert!(!token(MEDIUM_INTEGRITY).trusted_by(&token(HIGH_INTEGRITY)));
    let other_user = TokenIdentity {
        user: Sid::parse("S-1-5-21-1-2-3-1002").unwrap(),
        ..token(MEDIUM_INTEGRITY)
    };
    assert!(!other_user.trusted_by(&me));
    let app_container = TokenIdentity {
        app_container: true,
        ..token(HIGH_INTEGRITY)
    };
    assert!(!app_container.trusted_by(&me));
    let restricted = TokenIdentity {
        restricted: true,
        ..token(HIGH_INTEGRITY)
    };
    assert!(!restricted.trusted_by(&me));
}

/// The integrity level is the last sub-authority of the label's SID.
#[test]
fn an_integrity_level_is_read_from_its_sid() {
    for (sid, level) in [
        ("S-1-16-4096", LOW_INTEGRITY),
        ("S-1-16-8192", MEDIUM_INTEGRITY),
        ("S-1-16-12288", HIGH_INTEGRITY),
        ("S-1-16-16384", 0x4000),
    ] {
        assert_eq!(Sid::parse(sid).unwrap().last_rid(), level, "{sid}");
    }
}

/// Any entry for someone else fails the user-only check, SYSTEM included;
/// so does an object owned by the owner-only storage policy's other owners.
#[test]
fn a_pipe_open_to_anyone_else_is_not_user_only() {
    let user = Sid::current_user().unwrap();
    for (other, granted) in [
        ("SY", "S-1-5-18"),
        ("BA", "S-1-5-32-544"),
        ("WD", "S-1-1-0"),
    ] {
        let descriptor = SecurityDescriptor::from_sddl(&format!(
            "O:{user}D:P(A;;GRGW;;;{user})(A;;GR;;;{other})"
        ))
        .unwrap();
        let pipe = new_pipe(&descriptor);
        assert_eq!(
            user_only_object(pipe.as_handle()).unwrap(),
            Err(Untrusted::Granted(granted.into())),
            "{other}"
        );
    }
}
