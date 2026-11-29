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
