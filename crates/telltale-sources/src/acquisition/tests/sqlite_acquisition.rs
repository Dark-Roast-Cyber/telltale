use super::*;

#[test]
fn validates_exact_identity_and_kind_before_source_io() {
    let directory = tempdir().unwrap();
    let missing = directory.path().join("must-not-be-created.db");
    for invalid in [
        Source {
            client: ClientId::Claude,
            kind: SourceKind::Sqlite,
            source_id: "opencode.sqlite".to_owned(),
            path: missing.clone(),
        },
        Source {
            client: ClientId::OpenCode,
            kind: SourceKind::Sqlite,
            source_id: "OpenCode.sqlite".to_owned(),
            path: missing.clone(),
        },
    ] {
        assert_eq!(
            acquisition_error(acquire_opencode_sqlite(
                &invalid,
                options(),
                OpenCodeSqliteReadOptions::default()
            )),
            AcquisitionError::UnsupportedSourceIdentity
        );
        assert!(!missing.exists());
    }

    let wrong_kind = Source {
        client: ClientId::OpenCode,
        kind: SourceKind::Json,
        source_id: "opencode.sqlite".to_owned(),
        path: missing.clone(),
    };
    assert_eq!(
        acquisition_error(acquire_opencode_sqlite(
            &wrong_kind,
            options(),
            OpenCodeSqliteReadOptions::default()
        )),
        AcquisitionError::SourceKindMismatch
    );
    assert!(!missing.exists());
}

#[test]
fn missing_opencode_database_is_not_created_by_either_acquisition_entry() {
    let directory = tempdir().unwrap();
    let source = source(directory.path().join("missing.db"));
    for error in [
        acquisition_error(super::super::acquire_source(&source, options())),
        acquisition_error(acquire_opencode_sqlite(
            &source,
            options(),
            OpenCodeSqliteReadOptions::default(),
        )),
    ] {
        let expected = if cfg!(feature = "opencode-sqlite") {
            AcquisitionError::SourceRead
        } else {
            AcquisitionError::CapabilityNotCompiled
        };
        assert_eq!(error, expected);
        assert!(!source.path.exists());
    }
}

#[cfg(not(feature = "opencode-sqlite"))]
#[test]
fn disabled_opencode_acquisition_does_not_touch_present_database() {
    let (directory, connection, source) = database();
    drop(connection);
    let bytes = std::fs::read(&source.path).unwrap();
    let modified = std::fs::metadata(&source.path).unwrap().modified().unwrap();
    for result in [
        super::super::acquire_source(&source, options()),
        acquire_opencode_sqlite(&source, options(), OpenCodeSqliteReadOptions::default()),
    ] {
        assert_eq!(
            acquisition_error(result),
            AcquisitionError::CapabilityNotCompiled
        );
    }
    assert_eq!(std::fs::read(&source.path).unwrap(), bytes);
    assert_eq!(
        std::fs::metadata(&source.path).unwrap().modified().unwrap(),
        modified
    );
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
}

#[test]
#[cfg(feature = "opencode-sqlite")]
fn acquisition_errors_do_not_expose_source_details() {
    let private_directory = tempdir().unwrap();
    let private_path = private_directory
        .path()
        .join("private-source-path-marker.db");
    std::fs::create_dir(&private_path).unwrap();
    let unreadable = source(private_path.clone());
    let error = acquisition_error(super::super::acquire_source(&unreadable, options()));
    assert_eq!(error, AcquisitionError::SourceRead);
    assert_eq!(error.to_string(), "source_read");
    assert!(!format!("{error:?}").contains(private_path.to_string_lossy().as_ref()));

    // OpenCode's older `message`/`part` store is refused as a whole: a typed,
    // content-free retired-format result, never a clean empty read.
    let (directory, connection, source) = database();
    drop(connection);
    let error = acquisition_error(super::super::acquire_source(&source, options()));
    assert_eq!(
        error,
        AcquisitionError::RetiredFormat {
            format: "opencode_message_part"
        }
    );
    assert_eq!(error.code(), "retired_source_format");
    let rendered = format!("{error:?} {error}");
    let directory_marker = directory.path().to_string_lossy().into_owned();
    for marker in [
        directory_marker.as_str(),
        "private-part-id-marker",
        "private-message-id-marker",
        "private-session-id-marker",
        "private-tool-marker",
        "private-call-marker",
        "private-status-marker",
        "private-argument-marker",
        "private-result-marker",
    ] {
        assert!(!rendered.contains(marker));
    }
}
