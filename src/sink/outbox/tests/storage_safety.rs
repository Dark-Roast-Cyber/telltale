use super::*;
#[cfg(unix)]
use crate::sink::outbox::{acquire_admission_lock, validate_outbox_path_without_activation};

#[cfg(unix)]
#[test]
fn journal_path_hash_is_stable_across_missing_to_created_symlinked_ancestor() {
    use std::os::unix::fs::symlink;

    let temp = tempdir().expect("tempdir");
    let real_parent = temp.path().join("real");
    let alias_parent = temp.path().join("alias");
    fs::create_dir(&real_parent).expect("real parent");
    symlink(&real_parent, &alias_parent).expect("symlink parent");

    let journal_path = alias_parent.join("events.jsonl");
    let before = journal_path_hash(&journal_path);
    fs::write(&journal_path, b"synthetic journal\n").expect("journal leaf");
    let after = journal_path_hash(&journal_path);

    assert_eq!(before, after);
}

#[cfg(unix)]
#[test]
fn journal_path_hash_distinguishes_symlink_then_parent_alias() {
    use std::os::unix::fs::symlink;

    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("root");
    let target_nested = temp.path().join("target").join("nested");
    fs::create_dir_all(&root).expect("root");
    fs::create_dir_all(&target_nested).expect("target nested");
    symlink(&target_nested, root.join("alias")).expect("alias symlink");

    let root_journal = root.join("events.jsonl");
    let aliased_parent_journal = root.join("alias").join("..").join("events.jsonl");
    fs::write(&root_journal, b"synthetic-root-journal\n").expect("root journal");
    fs::write(&aliased_parent_journal, b"synthetic-target-journal\n")
        .expect("aliased parent journal");

    assert_eq!(
        fs::read(&root_journal).expect("read root journal"),
        b"synthetic-root-journal\n"
    );
    assert_eq!(
        fs::read(&aliased_parent_journal).expect("read aliased parent journal"),
        b"synthetic-target-journal\n"
    );
    assert_ne!(
        journal_path_hash(&root_journal),
        journal_path_hash(&aliased_parent_journal)
    );
}

#[cfg(unix)]
#[test]
fn outbox_parent_and_database_are_private() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let temp = tempdir().expect("temporary directory");
    let path = private_outbox_path(&temp);
    let _outbox = Outbox::open(&path).expect("open outbox");
    let parent_mode = fs::metadata(path.parent().expect("outbox parent"))
        .expect("parent metadata")
        .permissions()
        .mode()
        & 0o777;
    let database = fs::metadata(&path).expect("database metadata");
    assert_eq!(parent_mode, 0o700);
    assert_eq!(database.permissions().mode() & 0o777, 0o600);
    assert_eq!(database.nlink(), 1);
}

#[cfg(unix)]
#[test]
fn unsafe_outbox_database_is_rejected_without_changing_target() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    for case in ["symlink", "hardlink", "broad-mode"] {
        let temp = tempdir().expect("temporary directory");
        let path = private_outbox_path(&temp);
        let target = path.with_file_name("synthetic-target");
        fs::write(&target, b"synthetic database bytes").expect("target");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).expect("private target");
        let expected = match case {
            "symlink" => {
                symlink(&target, &path).expect("symlink");
                "outbox database is not a regular file"
            }
            "hardlink" => {
                fs::hard_link(&target, &path).expect("hardlink");
                "outbox database hard links are not allowed"
            }
            _ => {
                fs::rename(&target, &path).expect("database");
                fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).expect("broad mode");
                "outbox database permissions are too broad"
            }
        };

        let error = Outbox::open(&path).expect_err("unsafe database");
        let delivery = error
            .downcast_ref::<DeliveryError>()
            .expect("storage error");
        assert_eq!(delivery.class, DeliveryErrorClass::DurableStorage, "{case}");
        assert!(delivery.message.contains(expected), "{case}: {delivery:?}");
        assert_eq!(
            fs::read(&path).unwrap(),
            b"synthetic database bytes",
            "{case}"
        );
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
            if case == "broad-mode" { 0o640 } else { 0o600 },
            "{case}"
        );
    }
}

/// The outbox parent with this mode, in a folder whose name a shell has to have quoted.
#[cfg(unix)]
fn parent_with_mode(temp: &tempfile::TempDir, mode: u32) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;

    let parent = temp.path().join("it's $HOME").join("outbox");
    fs::create_dir_all(&parent).expect("parent");
    fs::set_permissions(&parent, fs::Permissions::from_mode(mode)).expect("permissions");
    parent
}

#[cfg(unix)]
fn mode_of(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).expect("metadata").permissions().mode() & 0o7777
}

/// Earlier releases made the folder and then set its mode, so a kill in between left it
/// empty and too open, and every later scan refused.
#[cfg(unix)]
#[test]
fn an_empty_parent_that_is_too_open_is_made_private() {
    for mode in [0o755, 0o775, 0o777, 0o2755, 0o500] {
        let temp = tempdir().expect("temporary directory");
        let parent = parent_with_mode(&temp, mode);
        let path = parent.join("outbox.sqlite");
        validate_outbox_path_without_activation(&path).expect("will be made private");
        assert_eq!(mode_of(&parent), mode, "a look changes nothing");
        drop(acquire_admission_lock(&path).expect("lock"));
        assert_eq!(mode_of(&parent), 0o700, "{mode:o}");
        drop(Outbox::open(&path).expect("open outbox"));
    }
}

#[cfg(unix)]
#[test]
fn a_parent_that_holds_anything_is_refused_with_the_command_that_helps() {
    for held in ["file", ".hidden", "folder/"] {
        let temp = tempdir().expect("temporary directory");
        let parent = parent_with_mode(&temp, 0o755);
        let path = parent.join("outbox.sqlite");
        if held.ends_with('/') {
            fs::create_dir(parent.join(held)).expect("folder");
        } else {
            fs::write(parent.join(held), b"").expect("file");
        }
        let error = validate_outbox_path_without_activation(&path).expect_err("too broad");
        assert!(Outbox::open(&path).is_err(), "{held}");
        assert_eq!(mode_of(&parent), 0o755, "{held}");

        let error = error.to_string();
        assert!(error.contains("permissions are too broad"), "{error}");
        let command = &error[error.find("chmod 700 ").expect("a command")..];
        let done = std::process::Command::new("sh")
            .args(["-c", command])
            .status();
        assert!(done.expect("shell").success(), "{command}");
        Outbox::open(&path).expect("open outbox");
    }
}

#[cfg(unix)]
#[test]
fn a_link_to_an_empty_parent_is_refused_and_its_target_left_alone() {
    let temp = tempdir().expect("temporary directory");
    let parent = parent_with_mode(&temp, 0o755);
    let link = temp.path().join("link");
    std::os::unix::fs::symlink(&parent, &link).expect("link");
    let path = link.join("outbox.sqlite");
    assert!(Outbox::open(&path).is_err());
    let error = validate_outbox_path_without_activation(&path).expect_err("a link");
    let error = error.to_string();
    assert!(error.contains("not a private directory"), "{error}");
    assert!(error.contains("readlink -f '"), "{error}");
    assert_eq!(mode_of(&parent), 0o755);
    assert_eq!(fs::read_dir(&parent).expect("parent").count(), 0);
}

#[test]
fn corrupt_outbox_is_a_bounded_durable_storage_error() {
    let temp = tempdir().expect("temporary directory");
    let path = private_outbox_path(&temp);
    fs::write(&path, b"synthetic-not-a-sqlite-database").expect("corrupt database");
    make_database_private(&path);

    let error = Outbox::open(&path).expect_err("corrupt database must fail closed");
    let delivery = error
        .downcast_ref::<DeliveryError>()
        .expect("structured corrupt database error");
    assert_eq!(delivery.class, DeliveryErrorClass::DurableStorage);
    assert!(delivery.message.len() <= 200);
    assert!(!delivery.message.contains("TT_PRIVACY"));
}

#[test]
fn locked_outbox_fails_closed_without_losing_an_accepted_event() {
    use std::time::{Duration, Instant};

    let temp = tempdir().expect("temporary directory");
    let path = private_outbox_path(&temp);
    let accepted = marked_event("TT_OUTBOX_LOCK_ACCEPTED_26");
    let blocked = marked_event("TT_OUTBOX_LOCK_BLOCKED_26");
    let mut holder = Outbox::open(&path).expect("open holding outbox");
    holder
        .insert_event(&accepted, &["sink-a"])
        .expect("accepted event");
    let mut contender = Outbox::open(&path).expect("open second outbox");
    contender
        .connection
        .busy_timeout(Duration::from_millis(25))
        .expect("bounded contender busy timeout");

    holder
        .connection
        .execute_batch("BEGIN EXCLUSIVE")
        .expect("hold an exclusive lock");
    let started = Instant::now();
    let error = contender
        .insert_event(&blocked, &["sink-a"])
        .expect_err("locked outbox must reject the new event");
    let elapsed = started.elapsed();
    holder
        .connection
        .execute_batch("ROLLBACK")
        .expect("release exclusive lock");

    let delivery = error
        .downcast_ref::<DeliveryError>()
        .expect("structured lock error");
    assert_eq!(delivery.class, DeliveryErrorClass::DurableStorage);
    assert!(
        elapsed < Duration::from_secs(1),
        "lock failure was not bounded"
    );
    assert!(delivery.message.len() <= 200);
    assert!(!delivery.message.contains("TT_OUTBOX_LOCK"));
    assert!(
        holder
            .get_event(&accepted.event_id)
            .expect("accepted event lookup")
            .is_some()
    );
    assert!(
        contender
            .get_event(&blocked.event_id)
            .expect("blocked event lookup")
            .is_none()
    );
}
