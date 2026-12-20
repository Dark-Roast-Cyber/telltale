use std::fs;

use super::*;
use tempfile::tempdir;

#[test]
fn bulk_loader_counts_failures_best_effort_without_printing() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("PRIVATE_PROJECT_PATH_CANARY");
    fs::create_dir(&root).expect("synthetic root");
    let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
        .args([
            "--exact",
            "projects::tests::bulk_loader_diagnostic_worker",
            "--ignored",
            "--nocapture",
        ])
        .env("TELLTALE_PROJECT_LOADER_TEST_ROOT", &root)
        .output()
        .expect("diagnostic worker");
    assert!(output.status.success(), "diagnostic worker failed");
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
    assert!(
        output.stderr.is_empty(),
        "the project configuration loader must not print"
    );
}

#[test]
#[ignore = "invoked in a subprocess to capture public loader stderr"]
fn bulk_loader_diagnostic_worker() {
    let root = PathBuf::from(
        std::env::var_os("TELLTALE_PROJECT_LOADER_TEST_ROOT").expect("synthetic root"),
    );
    let project = root.join("project");
    fs::create_dir(&project).expect("project directory");
    let good = root.join("good.yaml");
    fs::write(
        &good,
        format!(
            "projects:\n  - name: good\n    path: '{}'\n",
            project.display()
        ),
    )
    .expect("valid config");
    let scalar = root.join("scalar.yaml");
    fs::write(&scalar, "projects: ORDINARY_PROSE_SECRET_CANARY\n").expect("invalid scalar config");
    let missing_project = root.join("missing-project.yaml");
    fs::write(
        &missing_project,
        format!(
            "projects:\n  - name: good\n    path: '{}'\n  - name: missing\n    path: '{}'\n",
            project.display(),
            root.join("MISSING_PROJECT_PATH_CANARY").display()
        ),
    )
    .expect("missing project config");
    let non_directory = root.join("non-directory.yaml");
    fs::write(
        &non_directory,
        format!(
            "projects:\n  - name: file\n    path: '{}'\n",
            good.display()
        ),
    )
    .expect("non-directory config");
    let expected = load_project_config(&good, None).expect("valid project");
    assert_eq!(load_project_configs(&[], None), ProjectConfigs::default());
    let one = load_project_configs(std::slice::from_ref(&good), None);
    assert_eq!((one.projects, one.failed_documents), (expected.clone(), 0));
    let loaded = load_project_configs(
        &[
            good.clone(),
            scalar,
            root.join("MISSING_CONFIG_PATH_CANARY.yaml"),
            missing_project,
            non_directory,
            good,
        ],
        None,
    );
    assert_eq!(loaded.projects, [expected.clone(), expected].concat());
    assert_eq!(loaded.failed_documents, 4);
}

#[test]
fn loads_valid_yaml() {
    let temp = tempdir().expect("tempdir");
    let path = temp.path().join("projects.yaml");
    let project_path = temp.path().join("project");
    fs::create_dir_all(&project_path).expect("project dir");
    fs::write(
        &path,
        format!(
            "projects:\n  - name: test\n    path: '{}'\n",
            project_path.display()
        ),
    )
    .expect("write");
    let projects = load_project_config(&path, None).expect("load");
    assert_eq!(projects.len(), 1);
    assert_eq!(projects[0].name, "test");
    assert_eq!(
        projects[0].path,
        project_path.canonicalize().expect("canonical project path")
    );
}

#[test]
fn expands_tilde() {
    let temp = tempdir().expect("tempdir");
    let home = temp.path().join("home");
    fs::create_dir_all(&home).expect("home dir");
    fs::create_dir_all(home.join("docs")).expect("docs dir");
    let expanded = expand_tilde_with_home(&PathBuf::from("~/docs"), Some(&home));
    assert_eq!(expanded, home.join("docs"));
}

#[test]
fn rejects_missing_path() {
    let temp = tempdir().expect("tempdir");
    let path = temp.path().join("projects.yaml");
    fs::write(&path, "projects:\n  - name: test\n    path: /nonexistent\n").expect("write");
    assert!(load_project_config(&path, None).is_err());
}

#[test]
fn rejects_empty_file() {
    let temp = tempdir().expect("tempdir");
    let path = temp.path().join("projects.yaml");
    fs::write(&path, "").expect("write");
    assert!(load_project_config(&path, None).is_err());
}

#[test]
fn parses_platform_native_path_list() {
    let joined = std::env::join_paths([PathBuf::from("a.yaml"), PathBuf::from("b.yaml")])
        .expect("join paths");
    let paths = split_project_config_paths(Some(&joined));
    assert_eq!(
        paths,
        vec![PathBuf::from("a.yaml"), PathBuf::from("b.yaml")]
    );
    assert!(split_project_config_paths(None).is_empty());
    assert!(split_project_config_paths(Some(OsStr::new(""))).is_empty());
}

#[test]
fn load_default_projects_filters_nonexistent() {
    let temp = tempdir().expect("tempdir");
    let home = temp.path().join("home");
    fs::create_dir_all(&home).expect("home dir");
    // Create only ~/github, not ~/projects
    fs::create_dir_all(home.join("github")).expect("github dir");
    let projects = load_default_projects(Some(&home));
    assert_eq!(projects.len(), 1);
    assert_eq!(projects[0].name, "github");
}

#[cfg(windows)]
#[test]
fn windows_projects_use_userprofile_without_home() {
    let temp = tempdir().expect("tempdir");
    let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
        .args([
            "--exact",
            "projects::tests::windows_project_profile_worker",
            "--ignored",
        ])
        .env_remove("HOME")
        .env("USERPROFILE", temp.path())
        .output()
        .expect("project profile worker");
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
}

#[cfg(windows)]
#[test]
#[ignore = "invoked with an isolated Windows profile"]
fn windows_project_profile_worker() {
    let profile = PathBuf::from(std::env::var_os("USERPROFILE").expect("profile"));
    let project = profile.join("github");
    fs::create_dir(&project).expect("github dir");
    let project = project.canonicalize().expect("canonical project path");
    let defaults = load_default_projects(Some(&profile));
    assert_eq!(defaults.len(), 1);
    assert_eq!(defaults[0].path, project);

    let config = profile.join("projects.yaml");
    fs::write(&config, "projects:\n  - name: custom\n    path: ~/github\n").expect("write config");
    let projects =
        load_project_config(&config, Some(&profile)).expect("expand configured project path");
    assert_eq!(projects[0].path, project);
}

#[test]
fn load_default_projects_returns_every_default_that_exists() {
    let temp = tempdir().expect("tempdir");
    let home = temp
        .path()
        .canonicalize()
        .expect("canonical tempdir")
        .join("home");
    fs::create_dir_all(&home).expect("home dir");
    fs::create_dir_all(home.join("github")).expect("github dir");
    fs::create_dir_all(home.join("projects")).expect("projects dir");
    let projects = load_default_projects(Some(&home));
    assert_eq!(
        projects,
        vec![
            ProjectDef {
                name: "github".to_string(),
                path: home.join("github"),
            },
            ProjectDef {
                name: "projects".to_string(),
                path: home.join("projects"),
            },
        ]
    );
}
