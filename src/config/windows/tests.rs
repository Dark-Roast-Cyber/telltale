//! The ACL checks themselves are tested with `telltale_core::windows_security`.

use super::*;

#[test]
fn program_data_is_the_known_folder() {
    let path = program_data().unwrap();
    assert!(path.is_absolute());
    assert!(path.is_dir());
    assert!(path.ends_with("ProgramData"));
}

/// The system root's own wording: who may own it and who may change it.
#[test]
fn a_user_folder_is_refused_in_the_system_root_wording() {
    let temp = tempfile::tempdir().unwrap();
    let why = administrator_only(temp.path()).unwrap().unwrap_err();
    assert!(
        why == "is not owned by Administrators, SYSTEM or TrustedInstaller"
            || why.starts_with("can be changed by S-1-"),
        "{why}"
    );
    let windows = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
    assert_eq!(
        administrator_only(&windows.join("System32")).unwrap(),
        Ok(())
    );
}
