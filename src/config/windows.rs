//! The Windows system config root and the check that only administrators can
//! change what is read from it.
//!
//! Unix keeps the system root in `/etc`, which only root can write. On Windows
//! the root is `%ProgramData%\telltale`, resolved through the known folder, and
//! any user can create a folder in `%ProgramData%` and own it, or inherit its
//! `Users` create-files grant. So every object read from the system root must
//! be owned by, and writable only by, Administrators, SYSTEM or
//! TrustedInstaller, and must not be a link. The check itself belongs to
//! `telltale_core::windows_security`, with Telltale's other ACL checks.

use std::ffi::OsString;
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use telltale_core::windows_security::Untrusted;
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramData, KF_FLAG_DEFAULT, SHGetKnownFolderPath};

/// `%ProgramData%`, from the known folder rather than the environment or a
/// literal drive, so a system drive other than `C:` and a relocated folder
/// both resolve.
pub(super) fn program_data() -> Option<PathBuf> {
    known_folder(&FOLDERID_ProgramData)
}

#[cfg(feature = "hooks")]
pub(super) fn program_files() -> Option<PathBuf> {
    known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_ProgramFiles)
}

fn known_folder(id: &windows_sys::core::GUID) -> Option<PathBuf> {
    let mut path = null_mut();
    // SAFETY: a valid known-folder ID and output pointer; no token (current user).
    let result = unsafe { SHGetKnownFolderPath(id, KF_FLAG_DEFAULT as u32, null_mut(), &mut path) };
    let resolved = (result >= 0 && !path.is_null()).then(|| {
        // SAFETY: success returns a NUL-terminated wide string.
        let length = (0..).take_while(|&i| unsafe { *path.add(i) } != 0).count();
        // SAFETY: `length` units precede the terminator.
        PathBuf::from(OsString::from_wide(unsafe {
            std::slice::from_raw_parts(path, length)
        }))
    });
    // SAFETY: the shell allocates the string with CoTaskMemAlloc, even on failure.
    unsafe { CoTaskMemFree(path.cast()) };
    resolved
}

/// `Ok(Err(why))` when `path` exists but may be changed by someone other than
/// Administrators, SYSTEM or TrustedInstaller, or is a link.
pub(super) fn administrator_only(path: &Path) -> io::Result<Result<(), String>> {
    Ok(
        telltale_core::windows_security::administrator_only(path)?.map_err(|why| match why {
            Untrusted::Owner => {
                "is not owned by Administrators, SYSTEM or TrustedInstaller".to_owned()
            }
            Untrusted::Granted(sid) => format!("can be changed by {sid}"),
            other => other.to_string(),
        }),
    )
}

#[cfg(test)]
mod tests;
