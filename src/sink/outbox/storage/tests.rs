//! Windows owner-only outbox storage against real ACLs. The Unix owner, mode
//! and link checks are tested in `outbox/tests/storage_safety.rs`.

#[cfg(windows)]
mod windows {
    use std::fs;
    use std::path::Path;
    use std::process::Command;

    use telltale_core::windows_security::{
        create_owner_only_dir_all, create_owner_only_file, owner_only,
    };
    use tempfile::tempdir;

    use super::super::{Outbox, acquire_admission_lock, validate_outbox_path_without_activation};
    use crate::sink::{DeliveryError, DeliveryErrorClass};

    fn icacls(path: &Path, args: &[&str]) {
        let output = Command::new("icacls")
            .arg(path)
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }

    fn storage_message(error: &(dyn std::error::Error + 'static)) -> String {
        let delivery = error
            .downcast_ref::<DeliveryError>()
            .expect("structured storage error");
        assert_eq!(delivery.class, DeliveryErrorClass::DurableStorage);
        assert!(!delivery.message.contains("S-1-"), "{delivery:?}");
        delivery.message.clone()
    }

    /// A missing parent and the database are created owner-only and verify on
    /// every later open, for writing, for health and for admission.
    #[test]
    fn outbox_parent_and_database_are_owner_only() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("private-outbox").join("outbox.sqlite");
        drop(Outbox::open(&path).expect("open outbox"));
        let parent = path.parent().unwrap();
        assert_eq!(owner_only(parent).unwrap(), Ok(()));
        assert_eq!(owner_only(&path).unwrap(), Ok(()));
        drop(Outbox::open(&path).expect("reopen outbox"));
        drop(Outbox::open_read_only(&path).expect("health open"));
        drop(acquire_admission_lock(&path).expect("admission lock"));
        validate_outbox_path_without_activation(&path).expect("validate");
    }

    /// A parent that grants another principal access (here `Users`, which a
    /// folder outside the user profile typically inherits) is refused by every
    /// entry point and nothing is created in it.
    #[test]
    fn a_shared_outbox_parent_is_refused_before_any_artifact() {
        let temp = tempdir().unwrap();
        let parent = temp.path().join("shared-outbox");
        fs::create_dir(&parent).unwrap();
        icacls(&parent, &["/grant", "*S-1-5-32-545:(OI)(CI)(RX)"]);
        let path = parent.join("outbox.sqlite");

        let error = Outbox::open(&path).expect_err("shared parent");
        let message = storage_message(error.as_ref());
        assert!(
            message.contains("outbox parent permissions are too broad or not writable")
                || message.contains("outbox parent is not owned by the effective user"),
            "{message}"
        );
        assert!(acquire_admission_lock(&path).is_err());
        assert!(validate_outbox_path_without_activation(&path).is_err());
        assert_eq!(fs::read_dir(&parent).unwrap().count(), 0);
    }

    /// A private parent the user cannot add files to is "not writable", with
    /// the Unix message, before SQLite is reached.
    #[test]
    fn an_unwritable_outbox_parent_is_refused_with_the_unix_message() {
        let temp = tempdir().unwrap();
        let parent = temp.path().join("private-outbox");
        create_owner_only_dir_all(&parent).unwrap();
        let user = telltale_core::windows_security::Sid::current_user().unwrap();
        icacls(&parent, &["/deny", &format!("*{user}:(AD,WD)")]);
        let path = parent.join("outbox.sqlite");

        let error = Outbox::open(&path).expect_err("unwritable parent");
        let message = storage_message(error.as_ref());
        assert!(
            message.contains("outbox parent permissions are too broad or not writable"),
            "{message}"
        );
        assert!(validate_outbox_path_without_activation(&path).is_err());
        icacls(&parent, &["/remove:d", &format!("*{user}")]);
        drop(Outbox::open(&path).expect("writable again"));
    }

    /// A database that is a second name of another file, readable by others,
    /// or reached through a junction is refused, and its bytes are untouched.
    #[test]
    fn unsafe_outbox_databases_are_refused_without_changing_them() {
        for case in ["hardlink", "granted", "junction"] {
            let temp = tempdir().unwrap();
            let parent = temp.path().join("private-outbox");
            create_owner_only_dir_all(&parent).unwrap();
            let path = parent.join("outbox.sqlite");
            let target = parent.join("synthetic-target");
            {
                use std::io::Write;
                let mut file = create_owner_only_file(&target).unwrap();
                file.write_all(b"synthetic database bytes").unwrap();
            }
            let (opened, expected) = match case {
                "hardlink" => {
                    fs::hard_link(&target, &path).unwrap();
                    (path.clone(), "outbox database hard links are not allowed")
                }
                "granted" => {
                    fs::rename(&target, &path).unwrap();
                    icacls(&path, &["/grant", "*S-1-5-32-545:(R)"]);
                    (path.clone(), "outbox database permissions are too broad")
                }
                _ => {
                    fs::rename(&target, &path).unwrap();
                    let linked = temp.path().join("linked-outbox");
                    let made = Command::new("cmd")
                        .args(["/C", "mklink", "/J"])
                        .arg(&linked)
                        .arg(&parent)
                        .output()
                        .unwrap();
                    assert!(made.status.success(), "{made:?}");
                    (
                        linked.join("outbox.sqlite"),
                        "outbox parent is not a private directory",
                    )
                }
            };

            let error = Outbox::open(&opened).expect_err("unsafe database");
            let message = storage_message(error.as_ref());
            assert!(message.contains(expected), "{case}: {message}");
            if case != "junction" {
                let error = Outbox::open_read_only(&opened).expect_err("unsafe database");
                assert!(storage_message(error.as_ref()).contains(expected), "{case}");
            }
            assert_eq!(
                fs::read(&path).unwrap(),
                b"synthetic database bytes",
                "{case}"
            );
        }
    }
}
