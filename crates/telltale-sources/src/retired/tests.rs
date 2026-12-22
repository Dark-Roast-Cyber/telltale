use super::*;

#[test]
fn codes_are_unique_and_resolve() {
    for format in RETIRED_SOURCE_FORMATS {
        assert_eq!(retired_source_format(format.code), Some(format));
        assert!(
            format
                .code
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'_'),
            "{}",
            format.code
        );
    }
    let mut codes: Vec<_> = RETIRED_SOURCE_FORMATS.iter().map(|f| f.code).collect();
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), RETIRED_SOURCE_FORMATS.len());
    assert_eq!(retired_source_format("opencode_sqlite"), None);
}

/// Copilot process logs below an approved project root are found by name
/// only, at the project and up to two workspace levels down, and only for a
/// selection that includes Copilot. Hidden directories and other names are
/// not matched.
#[test]
fn copilot_process_logs_are_matched_by_name_below_project_roots() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("workspace");
    for path in [
        "logs/copilot/direct.log",
        "repo/logs/copilot/nested.log",
        "org/repo/logs/copilot/deep.log",
        "a/b/c/logs/copilot/too-deep.log",
        ".hidden/logs/copilot/hidden.log",
        "logs/copilot/notes.txt",
        "logs/other/other.log",
    ] {
        let path = project.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b"synthetic").unwrap();
    }
    let projects = [ProjectDef {
        name: "workspace".into(),
        path: project.clone(),
    }];
    let found = discover_retired_project_artifacts(&projects, &[]);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].format.code, "copilot_process_log");
    assert!(!found[0].truncated && !found[0].incomplete);
    assert_eq!(
        found[0]
            .paths
            .iter()
            .map(|path| path.strip_prefix(&project).unwrap())
            .collect::<Vec<_>>(),
        [
            std::path::Path::new("logs/copilot/direct.log"),
            std::path::Path::new("org/repo/logs/copilot/deep.log"),
            std::path::Path::new("repo/logs/copilot/nested.log"),
        ]
    );
    assert_eq!(
        discover_retired_project_artifacts(&projects, &[ClientId::Copilot])[0]
            .paths
            .len(),
        3
    );
    assert!(discover_retired_project_artifacts(&projects, &[ClientId::OpenCode]).is_empty());
    assert!(
        discover_retired_project_artifacts(&[], &[])[0]
            .paths
            .is_empty()
    );
}

/// The search stops at its bound and says so; a directory it cannot read
/// marks the result incomplete rather than empty.
#[test]
fn copilot_process_log_search_is_bounded_and_reports_unreadable_directories() {
    let temp = tempfile::tempdir().unwrap();
    let logs = temp.path().join("logs/copilot");
    std::fs::create_dir_all(&logs).unwrap();
    for index in 0..MAX_PROJECT_ARTIFACTS + 3 {
        std::fs::write(logs.join(format!("{index}.log")), b"synthetic").unwrap();
    }
    let projects = [ProjectDef {
        name: "workspace".into(),
        path: temp.path().to_path_buf(),
    }];
    let found = &discover_retired_project_artifacts(&projects, &[])[0];
    assert_eq!(found.paths.len(), MAX_PROJECT_ARTIFACTS);
    assert!(found.truncated && !found.incomplete);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&logs, std::fs::Permissions::from_mode(0o000)).unwrap();
        let found = discover_retired_project_artifacts(&projects, &[]).remove(0);
        std::fs::set_permissions(&logs, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(found.paths.is_empty());
        assert!(found.incomplete);
    }
}
