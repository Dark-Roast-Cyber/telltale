//! Real Windows ACLs, created and changed with `icacls`; run on the Windows
//! CI lanes.

use super::*;
use std::process::Command;

fn current_user() -> String {
    let output = Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    text.trim()
        .rsplit(',')
        .next()
        .unwrap()
        .trim_matches('"')
        .to_owned()
}

fn elevated() -> bool {
    let groups = Command::new("whoami").arg("/groups").output().unwrap();
    String::from_utf8_lossy(&groups.stdout).contains("S-1-16-12288")
}

fn icacls(path: &Path, args: &[&str]) {
    let output = Command::new("icacls")
        .arg(path)
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

/// The ACL as icacls prints it, for assertion messages.
fn acl(path: &Path) -> String {
    let output = Command::new("icacls").arg(path).output().unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Replace `path`'s DACL with the protected one `aces` describe (SDDL ACE
/// strings), which can name any SID, an account that does not exist included.
fn set_dacl(path: &Path, aces: &str) {
    if let Err(error) = try_set_dacl(path, aces) {
        panic!("{aces}: {error}");
    }
}

fn try_set_dacl(path: &Path, aces: &str) -> io::Result<()> {
    use windows_sys::Win32::Security::{PROTECTED_DACL_SECURITY_INFORMATION, SetFileSecurityW};
    let sddl = wide(OsStr::new(&format!("D:P{aces}")));
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: NUL-terminated SDDL and a writable output, freed below.
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    };
    if converted == 0 {
        return Err(io::Error::last_os_error());
    }
    let name = wide(path.as_os_str());
    // SAFETY: a NUL-terminated path and the descriptor converted above.
    let set = unsafe {
        SetFileSecurityW(
            name.as_ptr(),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            descriptor,
        )
    };
    let error = io::Error::last_os_error();
    // SAFETY: allocated by the conversion, freed once.
    unsafe { LocalFree(descriptor as HLOCAL) };
    if set == 0 { Err(error) } else { Ok(()) }
}

fn junction(link: &Path, target: &Path) {
    let made = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
}

#[test]
fn sid_strings_round_trip() {
    for sid in [
        ADMINISTRATORS,
        SYSTEM,
        TRUSTED_INSTALLER,
        OWNER_RIGHTS,
        CREATOR_OWNER,
    ] {
        assert_eq!(Sid::parse(sid).unwrap().to_string(), sid);
    }
}

/// The token's user, elevated or not, is the account `whoami` reports.
#[test]
fn the_current_user_is_the_token_user() {
    assert_eq!(Sid::current_user().unwrap().to_string(), current_user());
}

// ---- Owner-only private storage

/// New directories, every missing parent included, are owned by the user and
/// grant no one else anything; files later created in them inherit that.
#[test]
fn created_directories_and_their_new_files_are_owner_only() {
    let temp = tempfile::tempdir().unwrap();
    let leaf = temp.path().join("a").join("b").join("c");
    create_owner_only_dir_all(&leaf).unwrap();
    for dir in [
        temp.path().join("a"),
        temp.path().join("a").join("b"),
        leaf.clone(),
    ] {
        assert_eq!(owner_only(&dir).unwrap(), Ok(()), "{}", acl(&dir));
    }
    // An existing tree is left as it is.
    create_owner_only_dir_all(&leaf).unwrap();
    let file = leaf.join("state.json");
    std::fs::write(&file, b"{}").unwrap();
    assert_inherits_owner_only(&file);
    assert_eq!(std::fs::read(&file).unwrap(), b"{}");
    let nested = leaf.join("sessions");
    std::fs::create_dir(&nested).unwrap();
    assert_inherits_owner_only(&nested);
}

/// An object created the usual way inside an owner-only directory grants only
/// the user, SYSTEM and Administrators. Its owner is the token's default
/// owner (the user, or Administrators when elevated under Admin Approval
/// Mode), which is accepted.
fn assert_inherits_owner_only(path: &Path) {
    assert_eq!(owner_only(path).unwrap(), Ok(()), "{}", acl(path));
}

/// Each DACL entry of `path` as (allow, flags, mask, SID).
fn dacl_entries(path: &Path) -> Vec<(bool, u8, u32, String)> {
    let file = File::options()
        .access_mode(READ_CONTROL)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .unwrap();
    entries(&Descriptor::of(file.as_handle(), SE_FILE_OBJECT).unwrap())
}

/// Each DACL entry of `descriptor` as (allow, flags, mask, SID).
fn entries(descriptor: &Descriptor) -> Vec<(bool, u8, u32, String)> {
    assert!(!descriptor.dacl.is_null());
    // SAFETY: a non-null DACL kept alive by `descriptor`.
    let count = unsafe { (*descriptor.dacl).AceCount };
    (0..u32::from(count))
        .map(|index| {
            let mut ace = MaybeUninit::uninit();
            // SAFETY: index is below the ACL's own count.
            assert_ne!(
                unsafe { GetAce(descriptor.dacl, index, ace.as_mut_ptr()) },
                0
            );
            // SAFETY: GetAce wrote the address of a plain allow or deny entry.
            let entry = unsafe { &*ace.assume_init().cast::<ACCESS_ALLOWED_ACE>() };
            // SAFETY: SidStart begins the entry's SID.
            let sid = unsafe { sid_slice((&raw const entry.SidStart).cast_mut().cast()) };
            (
                entry.Header.AceType == ACCESS_ALLOWED_ACE_TYPE,
                entry.Header.AceFlags,
                entry.Mask,
                Sid(sid.to_vec()).to_string(),
            )
        })
        .collect()
}

/// What Telltale creates grants exactly the user, SYSTEM and Administrators
/// full control, inherited by a directory's children, as root can read a
/// `0700` directory on Unix.
#[test]
fn created_objects_grant_the_user_system_and_administrators() {
    const FILE_ALL_ACCESS: u32 = 0x001F_01FF;
    const OBJECT_AND_CONTAINER_INHERIT: u8 = 0x3;
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("private");
    create_owner_only_dir(&dir).unwrap();
    let file = dir.join("outbox.db");
    drop(create_owner_only_file(&file).unwrap());
    let user = Sid::current_user().unwrap().to_string();
    for (path, flags) in [(&dir, OBJECT_AND_CONTAINER_INHERIT), (&file, 0)] {
        let mut sids: Vec<String> = Vec::new();
        for (allow, ace_flags, mask, sid) in dacl_entries(path) {
            assert!(allow, "{}", acl(path));
            assert_eq!(ace_flags, flags, "{sid}: {}", acl(path));
            assert_eq!(mask, FILE_ALL_ACCESS, "{sid}: {}", acl(path));
            sids.push(sid);
        }
        sids.sort();
        let mut expected = vec![user.clone(), SYSTEM.to_owned(), ADMINISTRATORS.to_owned()];
        expected.sort();
        assert_eq!(sids, expected, "{}", acl(path));
        assert_eq!(owner_only(path).unwrap(), Ok(()), "{}", acl(path));
    }
    // A child created the usual way inherits the same three entries.
    let child = dir.join("journal");
    std::fs::write(&child, b"x").unwrap();
    let mut sids: Vec<String> = dacl_entries(&child)
        .into_iter()
        .map(|(_, _, _, sid)| sid)
        .collect();
    sids.sort();
    let mut expected = vec![user, SYSTEM.to_owned(), ADMINISTRATORS.to_owned()];
    expected.sort();
    assert_eq!(sids, expected, "{}", acl(&child));
}

/// SYSTEM and Administrators are accepted on their own entries; any other
/// principal, a well-known group or another user, is refused, whatever the
/// right and whether or not the entry is inheritable.
#[test]
fn only_the_user_system_and_administrators_may_be_granted() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("private");
    create_owner_only_dir(&dir).unwrap();
    let file = dir.join("outbox.db");
    drop(create_owner_only_file(&file).unwrap());
    let user = Sid::current_user().unwrap();
    let base = format!("(A;OICI;FA;;;{user})");
    set_dacl(&dir, &format!("{base}(A;OICI;FR;;;SY)(A;OICI;FA;;;BA)"));
    assert_eq!(owner_only(&dir).unwrap(), Ok(()), "{}", acl(&dir));
    set_dacl(&file, &format!("(A;;FA;;;{user})(A;;FR;;;SY)(A;;FA;;;BA)"));
    assert_eq!(owner_only(&file).unwrap(), Ok(()), "{}", acl(&file));
    for other in [
        "S-1-5-32-545",        // Users
        "S-1-1-0",             // Everyone
        "S-1-5-11",            // Authenticated Users
        "S-1-5-21-1-2-3-1001", // another user
        "S-1-5-32-547",        // Power Users
    ] {
        for (flags, rights) in [("", "FR"), ("OICI", "FA"), ("OICIIO", "FR")] {
            set_dacl(&dir, &format!("{base}(A;{flags};{rights};;;{other})"));
            assert_eq!(
                owner_only(&dir).unwrap(),
                Err(Untrusted::Granted(other.into())),
                "{other} {flags} {rights}: {}",
                acl(&dir)
            );
        }
        set_dacl(&file, &format!("(A;;FA;;;{user})(A;;0x1;;;{other})"));
        assert_eq!(
            owner_only(&file).unwrap(),
            Err(Untrusted::Granted(other.into())),
            "{other}"
        );
    }
    assert_eq!(
        owner_only(&temp.path().join("missing")).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
}

/// Like `mode & 0o700 == 0o700` on Unix: this process's own identities (the
/// user, and the token's default owner) must be granted read and write,
/// and list, add and traverse on a directory. A grant to SYSTEM does not
/// stand in for them, and a deny entry for the user takes it away.
#[test]
fn the_user_must_be_able_to_read_and_write() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("private");
    create_owner_only_dir(&dir).unwrap();
    let file = dir.join("outbox.db");
    drop(create_owner_only_file(&file).unwrap());
    let user = Sid::current_user().unwrap();
    // SYSTEM may read and write, but is not one of this process's
    // identities, so its grant never stands in for the user's.
    let admins = "(A;OICI;FA;;;SY)";
    // Every open, the check's included, asks for SYNCHRONIZE and
    // FILE_READ_ATTRIBUTES; the owner has READ_CONTROL implicitly. This entry
    // lets the check read the ACL while granting the user no read or write.
    let openable = format!("(A;;0x100080;;;{user})");
    for (aces, expected) in [
        (
            format!("(A;OICI;FR;;;{user}){admins}"),
            Err(Untrusted::NotWritable),
        ),
        (
            format!("{openable}(A;OICIIO;FA;;;{user}){admins}"),
            Err(Untrusted::NotWritable),
        ),
        (format!("{openable}{admins}"), Err(Untrusted::NotWritable)),
        (
            format!("(D;;0x2;;;{user})(A;OICI;FA;;;{user}){admins}"),
            Err(Untrusted::NotWritable),
        ),
        (format!("(A;OICI;GA;;;{user}){admins}"), Ok(())),
        (format!("(A;OICI;GRGWGX;;;{user}){admins}"), Ok(())),
        (format!("(A;OICI;FA;;;OW){admins}"), Ok(())),
        // Everyone and Authenticated Users include the user...
        (
            format!("(D;;0x2;;;WD)(A;OICI;FA;;;{user}){admins}"),
            Err(Untrusted::NotWritable),
        ),
        (
            format!("(D;;0x2;;;AU)(A;OICI;FA;;;{user}){admins}"),
            Err(Untrusted::NotWritable),
        ),
        // ...a deny entry for a principal that is not the user does not count,
        (
            format!("(D;;FA;;;S-1-5-21-1-2-3-1001)(A;OICI;FA;;;{user}){admins}"),
            Ok(()),
        ),
        // ...and neither does one that only reaches children.
        (
            format!("(D;OICIIO;FA;;;{user})(A;OICI;FA;;;{user}){admins}"),
            Ok(()),
        ),
    ] {
        set_dacl(&dir, &aces);
        assert_eq!(owner_only(&dir).unwrap(), expected, "{aces}: {}", acl(&dir));
    }
    // When the token's default owner is Administrators (elevated under
    // Admin Approval Mode), it is an identity of this process and its entries
    // count, as root's owner bits do for root. Otherwise they do not, even
    // elevated (the built-in Administrator account owns what it creates).
    let read_only_user = format!("(A;OICI;FR;;;{user})(A;OICI;FA;;;BA)");
    set_dacl(&dir, &read_only_user);
    let expected = if default_owner_is_administrators() {
        Ok(())
    } else {
        Err(Untrusted::NotWritable)
    };
    assert_eq!(owner_only(&dir).unwrap(), expected, "{}", acl(&dir));
    // A deny entry for the user still takes write away from every identity.
    set_dacl(
        &dir,
        &format!("(D;;0x2;;;{user})(A;OICI;FA;;;{user})(A;OICI;FA;;;BA)"),
    );
    assert_eq!(owner_only(&dir).unwrap(), Err(Untrusted::NotWritable));
    set_dacl(&dir, &format!("(A;OICI;FA;;;{user}){admins}"));
    for (aces, expected) in [
        (format!("(A;;FR;;;{user})"), Err(Untrusted::NotWritable)),
        (format!("(A;;FRFW;;;{user})"), Ok(())),
        (
            format!("(D;;0x4;;;{user})(A;;FA;;;{user})"),
            Err(Untrusted::NotWritable),
        ),
    ] {
        set_dacl(&file, &aces);
        assert_eq!(owner_only(&file).unwrap(), expected, "{aces}");
    }
    set_dacl(&file, &format!("(A;;FA;;;{user})"));

    // A directory the user cannot even open cannot be verified: an error,
    // never a pass, which every caller refuses. (A token with the backup
    // privilege enabled can open it, and then sees it is not writable.)
    let closed = temp.path().join("closed");
    create_owner_only_dir(&closed).unwrap();
    set_dacl(&closed, &format!("(A;OICIIO;FA;;;{user}){admins}"));
    match owner_only(&closed) {
        Err(error) => assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{error}"),
        Ok(result) => assert_eq!(result, Err(Untrusted::NotWritable)),
    }
    // Best effort, so the temporary directory can be removed.
    let _ = try_set_dacl(&closed, &format!("(A;OICI;FA;;;{user})"));
}

#[test]
fn exclusive_creation_refuses_any_existing_entry() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("scratch");
    create_owner_only_dir(&dir).unwrap();
    assert_eq!(
        create_owner_only_dir(&dir).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    let linked = temp.path().join("linked");
    junction(&linked, temp.path());
    assert_eq!(
        create_owner_only_dir(&linked).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(
        create_owner_only_file(&linked).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert!(std::fs::read_dir(temp.path()).unwrap().count() == 2);
}

/// A file created owner-only stays so; a second name, a grant to anyone else
/// (read included) or another owner makes it untrusted.
#[test]
fn owner_only_files_refuse_links_grants_and_owners() {
    use std::io::{Read, Seek, Write};
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("outbox.db");
    let mut file = create_owner_only_file(&path).unwrap();
    file.write_all(b"data").unwrap();
    file.rewind().unwrap();
    let mut read = String::new();
    file.read_to_string(&mut read).unwrap();
    assert_eq!(read, "data");
    drop(file);
    assert_eq!(owner_only(&path).unwrap(), Ok(()), "{}", acl(&path));
    assert_eq!(
        create_owner_only_file(&path).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );

    let second = temp.path().join("second-name.db");
    std::fs::hard_link(&path, &second).unwrap();
    assert_eq!(owner_only(&path).unwrap(), Err(Untrusted::HardLinked));
    std::fs::remove_file(&second).unwrap();
    assert_eq!(owner_only(&path).unwrap(), Ok(()));

    icacls(&path, &["/grant", "*S-1-5-32-545:(R)"]);
    assert_eq!(
        owner_only(&path).unwrap(),
        Err(Untrusted::Granted("S-1-5-32-545".into()))
    );
    icacls(&path, &["/remove:g", "*S-1-5-32-545"]);
    assert_eq!(owner_only(&path).unwrap(), Ok(()), "{}", acl(&path));
    // A deny entry never makes an object trusted; one for Everyone, which
    // includes the user, takes away its write access. Write data only: the
    // generic (W) also denies READ_CONTROL and SYNCHRONIZE, so the check could
    // not open the file at all.
    icacls(&path, &["/deny", "*S-1-1-0:(WD)"]);
    assert_eq!(
        owner_only(&path).unwrap(),
        Err(Untrusted::NotWritable),
        "{}",
        acl(&path)
    );
    icacls(&path, &["/remove:d", "*S-1-1-0"]);
    assert_eq!(owner_only(&path).unwrap(), Ok(()), "{}", acl(&path));

    if elevated() {
        // SYSTEM may read, but it is not an identity this process creates
        // objects as.
        icacls(&path, &["/setowner", &format!("*{SYSTEM}")]);
        assert_eq!(owner_only(&path).unwrap(), Err(Untrusted::Owner));
    } else {
        eprintln!("not elevated: owner change not checked");
    }
}

/// Whether the token's default owner is Administrators: elevated under Admin
/// Approval Mode. Elevated as the built-in Administrator account, or not
/// elevated, it is the user.
fn default_owner_is_administrators() -> bool {
    Sid::current_default_owner().unwrap() == Sid::parse(ADMINISTRATORS).unwrap()
}

/// The owner identities follow the token, as `euid` does on Unix: the user,
/// and its default owner. Not elevated, the default owner is the user;
/// elevated, it is Administrators or, for the built-in Administrator account,
/// the user.
#[test]
fn the_default_owner_follows_elevation() {
    let user = Sid::current_user().unwrap();
    let default_owner = Sid::current_default_owner().unwrap();
    if elevated() {
        assert!(
            default_owner == user || default_owner_is_administrators(),
            "default owner {default_owner}"
        );
    } else {
        assert_eq!(default_owner, user);
    }
    let policy = Policy::owner_only().unwrap();
    assert_eq!(policy.owners, vec![user, default_owner]);
}

/// Elevated, a directory created the ordinary way is owned by the token's
/// default owner and is accepted, as a root process accepts a root-owned
/// directory; one owned by another principal is refused. Not elevated, the
/// owner cannot be changed here, and the owner rule is the policy's
/// identities, checked above.
#[test]
fn owners_other_than_this_process_identities_are_refused() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("private");
    create_owner_only_dir(&dir).unwrap();
    assert_eq!(owner_only(&dir).unwrap(), Ok(()));
    if !elevated() {
        eprintln!("not elevated: owner changes not checked");
        return;
    }
    let ordinary = dir.join("ordinary");
    std::fs::create_dir(&ordinary).unwrap();
    assert_eq!(
        dacl_owner(&ordinary),
        Sid::current_default_owner().unwrap().to_string(),
        "{}",
        acl(&ordinary)
    );
    assert_eq!(owner_only(&ordinary).unwrap(), Ok(()), "{}", acl(&ordinary));
    for other in ["S-1-5-18", "S-1-5-19"] {
        icacls(&ordinary, &["/setowner", &format!("*{other}")]);
        assert_eq!(dacl_owner(&ordinary), other, "{}", acl(&ordinary));
        assert_eq!(
            owner_only(&ordinary).unwrap(),
            Err(Untrusted::Owner),
            "{other}"
        );
    }
}

/// The owner SID of `path`.
fn dacl_owner(path: &Path) -> String {
    let file = File::options()
        .access_mode(READ_CONTROL)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .unwrap();
    let descriptor = Descriptor::of(file.as_handle(), SE_FILE_OBJECT).unwrap();
    assert!(!descriptor.owner.is_null());
    // SAFETY: the owner points into the descriptor, alive here.
    Sid(unsafe { sid_slice(descriptor.owner) }.to_vec()).to_string()
}

/// On a directory an inherit-only grant counts: what is created there later
/// would carry it.
#[test]
fn owner_only_directories_count_inheritable_grants() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("private");
    create_owner_only_dir(&dir).unwrap();
    icacls(&dir, &["/grant", "*S-1-1-0:(OI)(CI)(IO)R"]);
    assert_eq!(
        owner_only(&dir).unwrap(),
        Err(Untrusted::Granted("S-1-1-0".into())),
        "{}",
        acl(&dir)
    );
    icacls(&dir, &["/remove:g", "*S-1-1-0"]);
    // An inheritable entry for the creator of each child is the user's own.
    icacls(&dir, &["/grant", "*S-1-3-0:(OI)(CI)(IO)F"]);
    assert_eq!(owner_only(&dir).unwrap(), Ok(()), "{}", acl(&dir));

    let linked = temp.path().join("linked");
    junction(&linked, &dir);
    assert_eq!(owner_only(&linked).unwrap(), Err(Untrusted::Link));
}

/// Past the 248-unit limit of the plain wide-string calls, creation still
/// works and the result is still private.
#[test]
fn long_paths_are_created_owner_only() {
    let temp = tempfile::tempdir().unwrap();
    let mut leaf = temp.path().to_path_buf();
    while leaf.as_os_str().len() < 300 {
        leaf.push("dddddddddddddddddddddddddddddd");
    }
    create_owner_only_dir_all(&leaf).unwrap();
    assert_eq!(owner_only(&leaf).unwrap(), Ok(()));
    let file = leaf.join("records.jsonl");
    drop(create_owner_only_file(&file).unwrap());
    assert_eq!(owner_only(&file).unwrap(), Ok(()));
}

// ---- Administrator-only

/// Real system folders pass with the production principals; a folder the
/// test creates is owned by its user and refused.
#[test]
fn administrator_only_reads_real_acls() {
    let windows = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
    for path in [
        windows.join("System32"),
        windows.join("System32\\kernel32.dll"),
    ] {
        assert_eq!(administrator_only(&path).unwrap(), Ok(()), "{path:?}");
    }
    let temp = tempfile::tempdir().unwrap();
    // Run elevated, the creator may be Administrators: owner or write.
    assert!(matches!(
        administrator_only(temp.path()).unwrap(),
        Err(Untrusted::Owner | Untrusted::Granted(_))
    ));
    assert_eq!(
        administrator_only(&temp.path().join("missing"))
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );
    // Owner-only storage is not administrator-only, and the reverse.
    let private = temp.path().join("private");
    create_owner_only_dir(&private).unwrap();
    assert_eq!(administrator_only(&private).unwrap(), Err(Untrusted::Owner));
    assert_eq!(
        owner_only(&windows.join("System32")).unwrap(),
        Err(Untrusted::Owner)
    );
}

/// The root that docs/install.md tells operators to create passes, with a
/// file an administrator adds. Setting the owner to Administrators needs
/// elevation, which Windows CI runners have.
#[test]
fn documented_root_passes_when_elevated() {
    if !elevated() {
        eprintln!("not elevated: documented root not checked");
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("telltale");
    std::fs::create_dir(&root).unwrap();
    icacls(&root, &["/setowner", "*S-1-5-32-544"]);
    icacls(&root, &["/reset"]);
    icacls(
        &root,
        &[
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-32-544:(OI)(CI)F",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-545:(OI)(CI)RX",
        ],
    );
    let file = root.join("settings.yaml");
    std::fs::write(&file, b"version: 1\n").unwrap();
    icacls(&file, &["/setowner", "*S-1-5-32-544"]);
    assert_eq!(administrator_only(&root).unwrap(), Ok(()), "{}", acl(&root));
    assert_eq!(administrator_only(&file).unwrap(), Ok(()), "{}", acl(&file));
    // A user-writable file in it is still refused.
    icacls(&file, &["/grant", "*S-1-5-32-545:(M)"]);
    assert_eq!(
        administrator_only(&file).unwrap(),
        Err(Untrusted::Granted("S-1-5-32-545".into()))
    );
}

/// The administrator-only rules with the test's own user standing in for the
/// trusted principals, so pass and fail cases run without elevation.
#[test]
fn write_grants_owner_and_links_decide() {
    let user = Sid::current_user().unwrap();
    let system = Sid::parse(SYSTEM).unwrap();
    let policy = |owners: Vec<Sid>| Policy {
        owners,
        grantees: vec![user.clone(), system.clone()],
        rights: WRITE_RIGHTS,
        inherit_only_counts: false,
        single_link: false,
        writers: Vec::new(),
        deniable: Vec::new(),
    };
    let trusted = policy(vec![user.clone()]);
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("root");
    std::fs::create_dir(&root).unwrap();
    let file = root.join("settings.yaml");
    std::fs::write(&file, b"version: 1\n").unwrap();
    // Elevated, new objects may be owned by Administrators instead.
    let owner = format!("*{user}");
    let grant = format!("*{user}:(OI)(CI)F");
    icacls(&root, &["/setowner", &owner]);
    icacls(&root, &["/reset"]);
    icacls(
        &root,
        &[
            "/inheritance:r",
            "/grant:r",
            &grant,
            "/grant:r",
            "*S-1-5-32-545:(OI)(CI)RX",
        ],
    );
    icacls(&file, &["/setowner", &owner]);
    icacls(&file, &["/reset"]);
    let check = |path: &Path| check(path, &trusted).unwrap();
    assert_eq!(check(&root), Ok(()), "{}", acl(&root));
    assert_eq!(check(&file), Ok(()), "{}", acl(&file));

    // Users may add files: the folder's content can change.
    icacls(&root, &["/grant", "*S-1-5-32-545:(AD,WD)"]);
    assert_eq!(check(&root), Err(Untrusted::Granted("S-1-5-32-545".into())));
    // An inherit-only grant does not apply to the folder itself.
    icacls(
        &root,
        &[
            "/remove:g",
            "*S-1-5-32-545",
            "/grant",
            "*S-1-5-32-545:(OI)(CI)(IO)RX",
        ],
    );
    icacls(&root, &["/grant", "*S-1-1-0:(OI)(IO)M"]);
    assert_eq!(check(&root), Ok(()));
    // ...but it does apply to a file that inherits it.
    icacls(&file, &["/reset"]);
    assert_eq!(check(&file), Err(Untrusted::Granted("S-1-1-0".into())));
    // Deny entries never make an object trusted.
    icacls(&file, &["/deny", "*S-1-1-0:(WD,AD)"]);
    assert_eq!(check(&file), Err(Untrusted::Granted("S-1-1-0".into())));
    // Extended-attribute writes do not change what is read...
    icacls(&file, &["/reset"]);
    icacls(&root, &["/remove:g", "*S-1-1-0"]);
    icacls(&file, &["/reset"]);
    icacls(&file, &["/grant", "*S-1-5-32-545:(WEA)"]);
    assert_eq!(check(&file), Ok(()));
    // ...but attribute writes can turn the file into a link.
    icacls(&file, &["/grant", "*S-1-5-32-545:(WA)"]);
    assert_eq!(check(&file), Err(Untrusted::Granted("S-1-5-32-545".into())));
    icacls(&file, &["/reset"]);
    // The owner must be trusted: SYSTEM alone is not an owner here.
    assert_eq!(
        super::check(&file, &policy(vec![system.clone()])).unwrap(),
        Err(Untrusted::Owner)
    );

    // A junction is refused as a link, whatever its ACL.
    let linked = root.join("linked");
    junction(&linked, temp.path());
    assert_eq!(check(&linked), Err(Untrusted::Link));
}

mod pipe;
