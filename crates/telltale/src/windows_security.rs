//! Windows object security: the one owner of how Telltale creates and checks
//! the security descriptors of the files and directories it trusts.
//!
//! Two policies share one reader of owners and access control lists:
//!
//! - **Owner-only** private storage, the Windows form of a `0700` directory
//!   or `0600` file as experienced on Unix, where root can always read.
//!   Objects are created with the current user as owner and a protected DACL
//!   granting full control to that user, `SYSTEM` and `Administrators`
//!   (inherited by everything later created in a directory). They verify only
//!   while the owner is an identity this process creates objects as (the
//!   user, or the token's default owner, which is `Administrators` when
//!   elevated under Admin Approval Mode, as a Unix check accepts the
//!   effective UID), that identity's own entries grant read and write (list,
//!   add and traverse on a directory), no principal other than the user,
//!   `SYSTEM` and `Administrators` is granted any access, directly or through
//!   an inheritable entry, and a file has no other hard link. Used by the
//!   durable outbox and Hooks state.
//! - **Administrator-only**: owned by, and writable only by, Administrators,
//!   SYSTEM or TrustedInstaller, as for the system config root.
//! - **User-only**, for the Hooks evaluator's named pipe: the current user as
//!   owner and a protected DACL that grants read and write to that user and
//!   no one else, not `SYSTEM` or `Administrators` either. A pipe holds no
//!   data a forwarder needs; whoever can open it can hand the evaluator a hook
//!   payload, and the server refuses every other identity anyway. The owner
//!   and DACL cannot tell the user's own processes from a sandboxed process of
//!   the same user (Low integrity, AppContainer, restricted token), so pipe
//!   peers are also compared by [`TokenIdentity`] and the pipe's mandatory
//!   label by [`object_integrity`].
//!
//! Every check opens the object itself, never a link's target, and refuses a
//! symbolic link or junction. Deny entries never make an object trusted: they
//! are ignored when looking for other principals, and only count against the
//! current user's own read and write rights. An object whose protection cannot
//! be read is an error, never a pass. Messages name SIDs, never account names.
//!
//! Like Unix modes, these checks do not stop the same user, or an
//! administrator who takes ownership.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::mem::MaybeUninit;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_SUCCESS, GENERIC_READ, GENERIC_WRITE, HANDLE, HLOCAL,
    INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT, SE_KERNEL_OBJECT, SE_OBJECT_TYPE,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce, GetLengthSid,
    GetTokenInformation, INHERIT_ONLY_ACE, IsTokenRestricted, LABEL_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    SYSTEM_MANDATORY_LABEL_ACE, TOKEN_INFORMATION_CLASS, TOKEN_MANDATORY_LABEL, TOKEN_OWNER,
    TOKEN_QUERY, TOKEN_USER, TokenIntegrityLevel, TokenIsAppContainer, TokenOwner, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_NORMAL,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle, READ_CONTROL,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcess, OpenProcessToken, OpenThreadToken,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

/// `BUILTIN\Administrators`. Owner-only storage grants it, as root can read
/// a `0700` directory on Unix; an administrator can take ownership anyway.
const ADMINISTRATORS: &str = "S-1-5-32-544";
/// `NT AUTHORITY\SYSTEM`, granted by owner-only storage so a service such as
/// a log forwarder running as `SYSTEM` can read it.
const SYSTEM: &str = "S-1-5-18";
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
/// Groups every authenticated token holds, the current user's included.
const EVERYONE: &str = "S-1-1-0";
const AUTHENTICATED_USERS: &str = "S-1-5-11";
/// Stands for the object's owner, which every policy verifies first.
const OWNER_RIGHTS: &str = "S-1-3-4";
/// On an entry that applies to the object it matches no one; inherited, it
/// becomes an entry for whoever creates the child.
const CREATOR_OWNER: &str = "S-1-3-0";

/// Rights that change an object's content, name, existence, owner or ACL, or
/// a directory's entries. Attribute writes count because they can set a
/// reparse point; extended-attribute writes are not read and do not.
const WRITE_RIGHTS: u32 = 0x0000_0002 // FILE_WRITE_DATA, FILE_ADD_FILE
    | 0x0000_0004 // FILE_APPEND_DATA, FILE_ADD_SUBDIRECTORY
    | 0x0000_0040 // FILE_DELETE_CHILD
    | 0x0000_0100 // FILE_WRITE_ATTRIBUTES
    | 0x0001_0000 // DELETE
    | 0x0004_0000 // WRITE_DAC
    | 0x0008_0000 // WRITE_OWNER
    | 0x1000_0000 // GENERIC_ALL
    | 0x4000_0000; // GENERIC_WRITE

/// What the current user's own entries must grant on a directory (as `rwx`):
/// list, add files, add subdirectories and traverse.
const OWNER_DIRECTORY_RIGHTS: u32 = 0x0000_0001 | 0x0000_0002 | 0x0000_0004 | 0x0000_0020;
/// ...and on a file (as `rw`): read, write and append data.
const OWNER_FILE_RIGHTS: u32 = 0x0000_0001 | 0x0000_0002 | 0x0000_0004;

const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
const ACCESS_DENIED_OBJECT_ACE_TYPE: u8 = 6;
const ACCESS_ALLOWED_CALLBACK_ACE_TYPE: u8 = 9;
const ACCESS_DENIED_CALLBACK_ACE_TYPE: u8 = 10;
const ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE: u8 = 12;

/// A security identifier in its binary form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sid(Vec<u8>);

impl Sid {
    /// The user of this process's token: the owner of everything it creates
    /// owner-only, as the effective UID is on Unix. Elevation does not change
    /// it.
    pub fn current_user() -> io::Result<Self> {
        process_token_sid(TokenUser)
    }

    /// The default owner of what this process creates without naming an
    /// owner: the user, or `Administrators` in an elevated process. With
    /// [`Self::current_user`], the Windows counterpart of the effective UID a
    /// Unix process creates files as.
    pub fn current_default_owner() -> io::Result<Self> {
        process_token_sid(TokenOwner)
    }

    /// The last sub-authority, the relative ID (0 when there is none).
    fn last_rid(&self) -> u32 {
        let count = usize::from(self.0.get(1).copied().unwrap_or(0));
        self.0
            .get(8..8 + 4 * count)
            .and_then(|subs| subs.as_chunks::<4>().0.last().copied())
            .map_or(0, u32::from_le_bytes)
    }

    /// Parse the `S-1-…` string form.
    pub fn parse(string: &str) -> io::Result<Self> {
        let wide = wide(OsStr::new(string));
        let mut sid: PSID = null_mut();
        // SAFETY: NUL-terminated input and a writable output pointer.
        if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut sid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a valid SID from the call above, freed exactly once.
        let bytes = unsafe { sid_slice(sid) }.to_vec();
        unsafe { LocalFree(sid as HLOCAL) };
        Ok(Self(bytes))
    }
}

impl std::fmt::Display for Sid {
    /// `S-<revision>-<authority>-<sub authorities>`, as `ConvertSidToStringSid`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let sid = &self.0;
        let authority = sid[2..8]
            .iter()
            .fold(0_u64, |value, byte| (value << 8) | u64::from(*byte));
        write!(f, "S-{}-{authority}", sid[0])?;
        for chunk in sid[8..].as_chunks::<4>().0.iter().take(usize::from(sid[1])) {
            write!(f, "-{}", u32::from_le_bytes(*chunk))?;
        }
        Ok(())
    }
}

/// The SID `class` (`TokenUser` or `TokenOwner`) names in this process's token.
fn process_token_sid(class: TOKEN_INFORMATION_CLASS) -> io::Result<Sid> {
    let mut token: HANDLE = null_mut();
    // SAFETY: the current-process pseudo-handle and a writable output.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let result = token_sid(token, class);
    // SAFETY: a token handle opened above, closed exactly once.
    unsafe { CloseHandle(token) };
    result
}

/// `S-1-16-4096`, the Low mandatory level.
pub const LOW_INTEGRITY: u32 = 0x1000;
/// `S-1-16-8192`, the Medium mandatory level: a standard user's processes,
/// and the level of an object that carries no label.
pub const MEDIUM_INTEGRITY: u32 = 0x2000;
/// `S-1-16-12288`, the High mandatory level of an elevated process.
pub const HIGH_INTEGRITY: u32 = 0x3000;

const SYSTEM_MANDATORY_LABEL_ACE_TYPE: u8 = 0x11;

/// What a process's token says about who it can act as: the user, the
/// mandatory integrity level, and whether it is an AppContainer or a
/// restricted token. A sandboxed process of the same user shares the user,
/// so the user alone cannot tell it from the user's own processes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenIdentity {
    pub user: Sid,
    /// The relative ID of the integrity level SID (`S-1-16-<level>`).
    pub integrity: u32,
    pub app_container: bool,
    pub restricted: bool,
}

impl TokenIdentity {
    /// This process's token.
    pub fn current() -> io::Result<Self> {
        let mut token: HANDLE = null_mut();
        // SAFETY: the current-process pseudo-handle and a writable output.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        close_after(token, Self::of_token)
    }

    /// The token of the process `pid`. Fails when the process is gone or its
    /// token cannot be queried (for example an elevated process seen from
    /// one that is not).
    pub fn of_process(pid: u32) -> io::Result<Self> {
        // SAFETY: no inheritance; the handle is closed below.
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if process.is_null() {
            return Err(io::Error::last_os_error());
        }
        close_after(process, |process| {
            let mut token: HANDLE = null_mut();
            // SAFETY: a live process handle and a writable output.
            if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
                return Err(io::Error::last_os_error());
            }
            close_after(token, Self::of_token)
        })
    }

    /// The token this thread is impersonating, opened as the process itself
    /// so an identification-level token can be read.
    pub fn of_impersonation() -> io::Result<Self> {
        let mut token: HANDLE = null_mut();
        // SAFETY: the current-thread pseudo-handle and a writable output.
        if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        close_after(token, Self::of_token)
    }

    fn of_token(token: HANDLE) -> io::Result<Self> {
        let label = token_information(token, TokenIntegrityLevel)?;
        // SAFETY: the buffer starts with a TOKEN_MANDATORY_LABEL whose SID
        // points into the same buffer.
        let level =
            unsafe { sid_slice((*label.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid) };
        let app_container = token_information(token, TokenIsAppContainer)?;
        Ok(Self {
            user: token_sid(token, TokenUser)?,
            integrity: Sid(level.to_vec()).last_rid(),
            // SAFETY: TokenIsAppContainer writes one DWORD.
            app_container: unsafe { *app_container.as_ptr().cast::<u32>() } != 0,
            // SAFETY: a live token handle with TOKEN_QUERY.
            restricted: unsafe { IsTokenRestricted(token) } != 0,
        })
    }

    /// Whether a peer with this token may stand in for `me`, the process
    /// checking it: the same user, an integrity level no lower than `me`'s,
    /// and neither an AppContainer nor a restricted token. A sandboxed
    /// process of the same user fails it.
    pub fn trusted_by(&self, me: &Self) -> bool {
        self.user == me.user
            && self.integrity >= me.integrity
            && !self.app_container
            && !self.restricted
    }
}

/// `use_handle(handle)`, then close `handle` whatever it returned.
fn close_after<T>(handle: HANDLE, use_handle: impl FnOnce(HANDLE) -> T) -> T {
    let result = use_handle(handle);
    // SAFETY: a handle the caller opened and passes on, closed exactly once.
    unsafe { CloseHandle(handle) };
    result
}

/// The integrity level of the object behind `handle`, from its mandatory
/// label; an object without one is at Medium. The handle needs `READ_CONTROL`.
pub fn object_integrity(handle: BorrowedHandle<'_>) -> io::Result<u32> {
    let mut sacl = MaybeUninit::<*mut ACL>::uninit();
    let mut descriptor = MaybeUninit::<PSECURITY_DESCRIPTOR>::uninit();
    // SAFETY: a live handle with READ_CONTROL and writable outputs.
    let result = unsafe {
        GetSecurityInfo(
            handle.as_raw_handle(),
            SE_KERNEL_OBJECT,
            LABEL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            sacl.as_mut_ptr(),
            descriptor.as_mut_ptr(),
        )
    };
    if result != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    // SAFETY: written on success; the descriptor holds the SACL and is freed below.
    let (sacl, descriptor) = unsafe { (sacl.assume_init(), descriptor.assume_init()) };
    let level = (|| {
        if sacl.is_null() {
            return Ok(MEDIUM_INTEGRITY);
        }
        // SAFETY: a non-null SACL inside `descriptor`.
        let count = unsafe { (*sacl).AceCount };
        for index in 0..u32::from(count) {
            let mut ace = MaybeUninit::uninit();
            // SAFETY: index is below the ACL's own count.
            if unsafe { GetAce(sacl, index, ace.as_mut_ptr()) } == 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: GetAce wrote the address of an entry, which starts with a header.
            let ace = unsafe { ace.assume_init() };
            let header = unsafe { &*ace.cast::<ACE_HEADER>() };
            if header.AceType != SYSTEM_MANDATORY_LABEL_ACE_TYPE
                || u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0
            {
                continue;
            }
            // SAFETY: a mandatory label entry: header, mask, SID.
            let entry = unsafe { &*ace.cast::<SYSTEM_MANDATORY_LABEL_ACE>() };
            // SAFETY: SidStart begins the entry's SID, inside the descriptor.
            let sid = unsafe { sid_slice((&raw const entry.SidStart).cast_mut().cast()) };
            return Ok(Sid(sid.to_vec()).last_rid());
        }
        Ok(MEDIUM_INTEGRITY)
    })();
    // SAFETY: allocated by GetSecurityInfo with LocalAlloc, freed once.
    unsafe { LocalFree(descriptor as HLOCAL) };
    level
}

/// The `class` information of `token`, in a buffer aligned for its structure.
fn token_information(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> io::Result<Vec<u64>> {
    let mut length = 0_u32;
    // SAFETY: a size query; the call fails with the needed length.
    unsafe { GetTokenInformation(token, class, null_mut(), 0, &mut length) };
    if length == 0 {
        return Err(io::Error::last_os_error());
    }
    // u64 elements keep the structures' pointer fields aligned.
    let mut buffer = vec![0_u64; (length as usize).div_ceil(8)];
    // SAFETY: a writable buffer of at least `length` bytes.
    if unsafe {
        GetTokenInformation(
            token,
            class,
            buffer.as_mut_ptr().cast(),
            length,
            &mut length,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(buffer)
}

fn token_sid(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> io::Result<Sid> {
    let buffer = token_information(token, class)?;
    // SAFETY: the buffer starts with the class's structure, whose SID points
    // into the same buffer, which outlives the copy.
    let sid = unsafe {
        if class == TokenOwner {
            (*buffer.as_ptr().cast::<TOKEN_OWNER>()).Owner
        } else {
            (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid
        }
    };
    // SAFETY: a valid SID inside `buffer`.
    Ok(Sid(unsafe { sid_slice(sid) }.to_vec()))
}

/// Why an object is not trusted. Payload-free apart from a principal, which
/// is a SID, never a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Untrusted {
    Link,
    /// The owner is not one the policy accepts.
    Owner,
    NullDacl,
    /// An allow entry gives a principal outside the policy a right it checks.
    Granted(String),
    UnknownAce(u8),
    /// A file with more than one name.
    HardLinked,
    /// The current user's own entries do not grant it read and write.
    NotWritable,
}

impl std::fmt::Display for Untrusted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Link => f.write_str("is a link"),
            Self::Owner => f.write_str("has an owner that is not allowed"),
            Self::NullDacl => f.write_str("has no access control list"),
            Self::Granted(sid) => write!(f, "grants access to {sid}"),
            Self::UnknownAce(kind) => write!(f, "has an access entry of unsupported type {kind}"),
            Self::HardLinked => f.write_str("has more than one hard link"),
            Self::NotWritable => f.write_str("is not readable and writable by its owner"),
        }
    }
}

/// Who may own an object and which allow entries it may carry.
struct Policy {
    owners: Vec<Sid>,
    /// Principals an allow entry may name.
    grantees: Vec<Sid>,
    /// Rights an entry for anyone else must not carry.
    rights: u32,
    /// Whether inherit-only entries count: they apply to what a directory
    /// will hold, not to the directory.
    inherit_only_counts: bool,
    /// Whether a file must have exactly one name.
    single_link: bool,
    /// Principals whose own entries must grant read and write; empty when
    /// the policy does not ask.
    writers: Vec<Sid>,
    /// Principals whose deny entries take those rights away: the writers and
    /// the groups every authenticated token holds.
    deniable: Vec<Sid>,
}

impl Policy {
    fn owner_only() -> io::Result<Self> {
        let user = Sid::current_user()?;
        let default_owner = Sid::current_default_owner()?;
        let owner_rights = Sid::parse(OWNER_RIGHTS)?;
        // The identities this process creates objects as: the user, and when
        // elevated `Administrators` (a duplicate of the user otherwise).
        let identities = vec![user.clone(), default_owner];
        Ok(Self {
            grantees: vec![
                user.clone(),
                owner_rights.clone(),
                Sid::parse(CREATOR_OWNER)?,
                Sid::parse(SYSTEM)?,
                Sid::parse(ADMINISTRATORS)?,
            ],
            deniable: identities
                .iter()
                .cloned()
                .chain([
                    owner_rights.clone(),
                    Sid::parse(EVERYONE)?,
                    Sid::parse(AUTHENTICATED_USERS)?,
                ])
                .collect(),
            writers: identities.iter().cloned().chain([owner_rights]).collect(),
            owners: identities,
            rights: u32::MAX,
            inherit_only_counts: true,
            single_link: true,
        })
    }

    /// Owned by the user, and any right granted only to the user.
    fn user_only() -> io::Result<Self> {
        let user = Sid::current_user()?;
        Ok(Self {
            owners: vec![user.clone()],
            grantees: vec![user],
            rights: u32::MAX,
            inherit_only_counts: true,
            single_link: false,
            writers: Vec::new(),
            deniable: Vec::new(),
        })
    }

    fn administrator_only() -> io::Result<Self> {
        let owners = [ADMINISTRATORS, SYSTEM, TRUSTED_INSTALLER]
            .into_iter()
            .map(Sid::parse)
            .collect::<io::Result<Vec<_>>>()?;
        let mut grantees = owners.clone();
        grantees.push(Sid::parse(OWNER_RIGHTS)?);
        grantees.push(Sid::parse(CREATOR_OWNER)?);
        Ok(Self {
            owners,
            grantees,
            rights: WRITE_RIGHTS,
            inherit_only_counts: false,
            single_link: false,
            writers: Vec::new(),
            deniable: Vec::new(),
        })
    }
}

/// `Ok(Err(_))` when `path` exists but may be changed by someone other than
/// Administrators, SYSTEM or TrustedInstaller, or is a link.
pub fn administrator_only(path: &Path) -> io::Result<Result<(), Untrusted>> {
    check(path, &Policy::administrator_only()?)
}

/// `Ok(Err(_))` when `path` exists but is not private to the current user:
/// another owner, any access for a principal other than the user, `SYSTEM`
/// and `Administrators` (inheritable entries on a directory included), no
/// read and write for this process's identities, a link, or a file with
/// another hard link.
///
/// The owner must be one this process creates objects as, as Unix requires
/// the effective UID (a root process accepts a root-owned directory): the
/// token's user, or its default owner, which is the user when not elevated
/// and usually `Administrators` when elevated (the built-in Administrator
/// account keeps itself). Any other owner is refused, so a process whose
/// default owner is the user refuses an `Administrators`-owned object. The same
/// identities' own entries decide read and write, as the owner bits of a
/// root-owned `0700` directory do for root. Telltale still names the user as
/// owner of everything it creates.
pub fn owner_only(path: &Path) -> io::Result<Result<(), Untrusted>> {
    check(path, &Policy::owner_only()?)
}

/// `Ok(Err(_))` when the kernel object behind `handle` (a named pipe) is not
/// owned by the current user, or grants any right to anyone else, `SYSTEM`
/// and `Administrators` included. The handle needs `READ_CONTROL`.
pub fn user_only_object(handle: BorrowedHandle<'_>) -> io::Result<Result<(), Untrusted>> {
    let descriptor = Descriptor::of(handle, SE_KERNEL_OBJECT)?;
    check_descriptor(&descriptor, &Policy::user_only()?, false)
}

/// Create one directory, owner-only from the start. Fails if anything exists
/// at `path`, a link included.
pub fn create_owner_only_dir(path: &Path) -> io::Result<()> {
    let descriptor = SecurityDescriptor::owner_only(true)?;
    let name = wide(long_path(path)?.as_os_str());
    // SAFETY: a NUL-terminated path and attributes that outlive the call.
    if unsafe { CreateDirectoryW(name.as_ptr(), &descriptor.attributes()) } == 0 {
        return Err(creation_error(path));
    }
    Ok(())
}

/// Create `path` and any missing parents, each owner-only, as a recursive
/// `mkdir` with mode `0700` does on Unix. Directories that already exist are
/// left as they are.
pub fn create_owner_only_dir_all(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty() || path.is_dir() {
        return Ok(());
    }
    match create_owner_only_dir(path) {
        Ok(()) => return Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) if path.is_dir() => return Ok(()),
        Err(error) => return Err(error),
    }
    match path.parent() {
        Some(parent) => create_owner_only_dir_all(parent)?,
        None => {
            return Err(io::Error::other(
                "failed to create the whole directory tree",
            ));
        }
    }
    match create_owner_only_dir(path) {
        Ok(()) => Ok(()),
        Err(_) if path.is_dir() => Ok(()),
        Err(error) => Err(error),
    }
}

/// Create a new file, owner-only from the start, open for reading and
/// writing. Fails if anything exists at `path`, a link included.
pub fn create_owner_only_file(path: &Path) -> io::Result<File> {
    let descriptor = SecurityDescriptor::owner_only(false)?;
    let name = wide(long_path(path)?.as_os_str());
    // SAFETY: a NUL-terminated path and attributes that outlive the call.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &descriptor.attributes(),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(creation_error(path));
    }
    // SAFETY: a new, owned file handle.
    Ok(unsafe { File::from_raw_handle(handle) })
}

/// The last error of an exclusive creation at `path`. Windows refuses to
/// create a file over an existing directory (a junction included), or over an
/// entry pending deletion, with "access denied" rather than "already exists";
/// when an entry is visible at `path` that is reported as `AlreadyExists`, as
/// `O_EXCL` and `mkdir` report it on Unix. Either way nothing is created.
fn creation_error(path: &Path) -> io::Error {
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32)
        && std::fs::symlink_metadata(path).is_ok()
    {
        return io::Error::new(io::ErrorKind::AlreadyExists, "an entry exists at the path");
    }
    error
}

/// Read and write data on a pipe, as `GENERIC_READ | GENERIC_WRITE` map for
/// files and pipes (`FILE_GENERIC_READ | FILE_GENERIC_WRITE`), so the stored
/// entry carries no generic bits.
pub const PIPE_READ_WRITE: u32 = 0x0012_019F;

/// A self-relative security descriptor to create an object with.
pub struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

// SAFETY: the descriptor is a buffer this value alone owns and never changes
// after creation; Windows only reads it.
unsafe impl Send for SecurityDescriptor {}

impl SecurityDescriptor {
    /// The owner-only descriptor: the current user as owner and a protected
    /// DACL granting full control to that user, `SYSTEM` and `Administrators`,
    /// inherited by a directory's children when `directory`.
    fn owner_only(directory: bool) -> io::Result<Self> {
        let user = Sid::current_user()?;
        let inherit = if directory { "OICI" } else { "" };
        Self::from_sddl(&format!(
            "O:{user}D:P(A;{inherit};FA;;;{user})(A;{inherit};FA;;;{SYSTEM})(A;{inherit};FA;;;{ADMINISTRATORS})"
        ))
    }

    /// The user-only descriptor of the Hooks evaluator's pipe: the current
    /// user as owner and a protected DACL with one entry, read and write for
    /// that user. No `SYSTEM` or `Administrators` entry: nothing needs to
    /// read a pipe, and an entry would only let another identity hand the
    /// evaluator a payload it then refuses.
    ///
    /// Its mandatory label is this process's own integrity level, no write
    /// up: a lower-integrity process of the same user cannot open it to
    /// write, and a client can tell it from a pipe such a process created.
    pub fn user_only_pipe() -> io::Result<Self> {
        let me = TokenIdentity::current()?;
        let user = &me.user;
        let level = me.integrity;
        Self::from_sddl(&format!(
            "O:{user}D:P(A;;{PIPE_READ_WRITE:#010x};;;{user})S:(ML;;NW;;;S-1-16-{level})"
        ))
    }

    fn from_sddl(sddl: &str) -> io::Result<Self> {
        let sddl = wide(OsStr::new(sddl));
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: NUL-terminated SDDL and a writable output; freed in Drop.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(descriptor))
    }

    /// Attributes naming this descriptor, for a handle no child inherits.
    pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: allocated with LocalAlloc by the conversion, freed once.
        unsafe { LocalFree(self.0 as HLOCAL) };
    }
}

fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain([0]).collect()
}

/// The path the wide-string calls above can take: unchanged when short, and
/// past the 248-unit directory limit the verbatim form of its absolute path,
/// as the standard library's own file calls do.
fn long_path(path: &Path) -> io::Result<PathBuf> {
    const LIMIT: usize = 247;
    if path.as_os_str().encode_wide().count() <= LIMIT {
        return Ok(path.to_path_buf());
    }
    let absolute: Vec<u16> = std::path::absolute(path)?
        .as_os_str()
        .encode_wide()
        .collect();
    let units = |text: &str| text.encode_utf16().collect::<Vec<u16>>();
    let verbatim = if absolute.starts_with(&units(r"\\?\")) || absolute.starts_with(&units(r"\\.\"))
    {
        absolute
    } else if let Some(unc) = absolute.strip_prefix(units(r"\\").as_slice()) {
        units(r"\\?\UNC\")
            .into_iter()
            .chain(unc.iter().copied())
            .collect()
    } else {
        units(r"\\?\").into_iter().chain(absolute).collect()
    };
    Ok(PathBuf::from(OsString::from_wide(&verbatim)))
}

/// # Safety
/// `sid` points to a valid SID that outlives the returned slice.
unsafe fn sid_slice<'a>(sid: PSID) -> &'a [u8] {
    // SAFETY: per the contract, `GetLengthSid` bytes are readable.
    unsafe { std::slice::from_raw_parts(sid.cast::<u8>(), GetLengthSid(sid) as usize) }
}

fn check(path: &Path, policy: &Policy) -> io::Result<Result<(), Untrusted>> {
    // The object itself, never a link's target.
    let file = File::options()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let metadata = file.metadata()?;
    if metadata.file_type().is_symlink() {
        return Ok(Err(Untrusted::Link));
    }
    let descriptor = Descriptor::of(file.as_handle(), SE_FILE_OBJECT)?;
    if let Err(untrusted) = check_descriptor(&descriptor, policy, metadata.is_dir())? {
        return Ok(Err(untrusted));
    }
    if policy.single_link && !metadata.is_dir() && link_count(&file)? != 1 {
        return Ok(Err(Untrusted::HardLinked));
    }
    Ok(Ok(()))
}

/// The owner and DACL of `descriptor` against `policy`; `is_dir` selects the
/// rights the policy's writers need.
fn check_descriptor(
    descriptor: &Descriptor,
    policy: &Policy,
    is_dir: bool,
) -> io::Result<Result<(), Untrusted>> {
    if descriptor.owner.is_null() {
        return Ok(Err(Untrusted::Owner));
    }
    // SAFETY: owner and DACL point into the descriptor, which `descriptor` keeps alive.
    let owner = unsafe { sid_slice(descriptor.owner) };
    if !policy.owners.iter().any(|sid| sid.0 == owner) {
        return Ok(Err(Untrusted::Owner));
    }
    if descriptor.dacl.is_null() {
        return Ok(Err(Untrusted::NullDacl));
    }
    let (mut owner_granted, mut owner_denied) = (0_u32, 0_u32);
    // SAFETY: a non-null DACL from GetSecurityInfo.
    let count = unsafe { (*descriptor.dacl).AceCount };
    for index in 0..u32::from(count) {
        let mut ace = MaybeUninit::uninit();
        // SAFETY: index is below the ACL's own count.
        if unsafe { GetAce(descriptor.dacl, index, ace.as_mut_ptr()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: GetAce succeeded and wrote the ACE's address.
        let ace = unsafe { ace.assume_init() };
        // SAFETY: every ACE starts with a header.
        let header = unsafe { &*ace.cast::<ACE_HEADER>() };
        let inherit_only = u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0;
        if !policy.inherit_only_counts && inherit_only {
            continue;
        }
        let allow = match header.AceType {
            // Object deny entries carry GUIDs before the SID; like any deny
            // entry they only ever remove access.
            ACCESS_DENIED_OBJECT_ACE_TYPE | ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE => continue,
            ACCESS_DENIED_ACE_TYPE | ACCESS_DENIED_CALLBACK_ACE_TYPE => false,
            // A callback ACE has the allowed layout, with its condition after the SID.
            ACCESS_ALLOWED_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_ACE_TYPE => true,
            other => return Ok(Err(Untrusted::UnknownAce(other))),
        };
        // SAFETY: the allowed and denied types above share ACCESS_ALLOWED_ACE's
        // layout (header, mask, SID).
        let entry = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
        // SAFETY: SidStart begins the ACE's SID, inside the descriptor.
        let sid = unsafe { sid_slice((&raw const entry.SidStart).cast_mut().cast()) };
        let writer = policy.writers.iter().any(|writer| writer.0 == sid);
        if !allow {
            if !inherit_only && policy.deniable.iter().any(|denied| denied.0 == sid) {
                owner_denied |= generic_file_rights(entry.Mask);
            }
            continue;
        }
        if writer && !inherit_only {
            owner_granted |= generic_file_rights(entry.Mask);
        }
        if entry.Mask & policy.rights == 0 {
            continue;
        }
        if !policy.grantees.iter().any(|grantee| grantee.0 == sid) {
            return Ok(Err(Untrusted::Granted(Sid(sid.to_vec()).to_string())));
        }
    }
    if !policy.writers.is_empty() {
        let needed = if is_dir {
            OWNER_DIRECTORY_RIGHTS
        } else {
            OWNER_FILE_RIGHTS
        };
        if owner_granted & !owner_denied & needed != needed {
            return Ok(Err(Untrusted::NotWritable));
        }
    }
    Ok(Ok(()))
}

/// The specific file rights an access mask grants, with the generic rights
/// mapped as the file system maps them.
fn generic_file_rights(mask: u32) -> u32 {
    const GENERIC_ALL: u32 = 0x1000_0000;
    const GENERIC_EXECUTE: u32 = 0x2000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const GENERIC_READ: u32 = 0x8000_0000;
    let mut rights = mask & 0x01FF_FFFF;
    if mask & GENERIC_ALL != 0 {
        rights |= 0x001F_01FF; // FILE_ALL_ACCESS
    }
    if mask & GENERIC_READ != 0 {
        rights |= 0x0012_0089; // FILE_GENERIC_READ
    }
    if mask & GENERIC_WRITE != 0 {
        rights |= 0x0012_0116; // FILE_GENERIC_WRITE
    }
    if mask & GENERIC_EXECUTE != 0 {
        rights |= 0x0012_00A0; // FILE_GENERIC_EXECUTE
    }
    rights
}

fn link_count(file: &File) -> io::Result<u32> {
    let mut info = MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
    // SAFETY: a live handle with FILE_READ_ATTRIBUTES and a writable output.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: written on success.
    Ok(unsafe { info.assume_init() }.nNumberOfLinks)
}

struct Descriptor {
    owner: PSID,
    dacl: *mut ACL,
    descriptor: PSECURITY_DESCRIPTOR,
}

impl Descriptor {
    fn of(handle: BorrowedHandle<'_>, kind: SE_OBJECT_TYPE) -> io::Result<Self> {
        let mut owner = MaybeUninit::uninit();
        let mut dacl = MaybeUninit::uninit();
        let mut descriptor = MaybeUninit::uninit();
        // SAFETY: a live handle with READ_CONTROL and writable outputs; the
        // descriptor is freed in Drop.
        let result = unsafe {
            GetSecurityInfo(
                handle.as_raw_handle(),
                kind,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                owner.as_mut_ptr(),
                null_mut(),
                dacl.as_mut_ptr(),
                null_mut(),
                descriptor.as_mut_ptr(),
            )
        };
        if result != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(result as i32));
        }
        // SAFETY: on success GetSecurityInfo wrote all three outputs; the
        // owner and DACL may still be null, which `check` tests.
        Ok(unsafe {
            Self {
                owner: owner.assume_init(),
                dacl: dacl.assume_init(),
                descriptor: descriptor.assume_init(),
            }
        })
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by GetSecurityInfo with LocalAlloc, freed once.
        unsafe { LocalFree(self.descriptor as HLOCAL) };
    }
}

#[cfg(test)]
mod tests;
