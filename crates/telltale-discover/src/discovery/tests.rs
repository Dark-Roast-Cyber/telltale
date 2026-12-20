use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use telltale_schema::clients::{ClientId, SourceKind};
fn tempdir() -> std::io::Result<tempfile::TempDir> {
    tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)
}

use crate::clients::{ClientSourceDef, PathRoot, Relocation};

use super::{
    DiscoveryError, DiscoveryMode, HostPlatform, RootResolutionContext, collect_walk_entries,
    current_host_platform, default_data_home, discover_source_from_context, discover_sources,
    discover_sources_best_effort, discover_sources_with_projects, discover_watch_roots,
    discover_watch_roots_for_clients, discover_watch_roots_with_projects,
    resolve_path_root_from_context, source_search_root_from_context,
};
use crate::test_registry::supported_clients;

/// The profile the CLI resolves from this process's environment: the first
/// set of `HOME` and `USERPROFILE`, and every setting profile discovery reads.
pub(super) fn env_profile() -> super::ProfileRoots {
    let home = ["HOME", "USERPROFILE"]
        .into_iter()
        .filter_map(|name| std::env::var_os(name).filter(|value| !value.is_empty()))
        .map(PathBuf::from)
        .next()
        .unwrap_or_else(|| PathBuf::from("."));
    super::ProfileRoots::setting_names(supported_clients())
        .into_iter()
        .fold(
            super::ProfileRoots::new(home),
            |profile, name| match std::env::var_os(name) {
                Some(value) => profile.with_setting(name, value),
                None => profile,
            },
        )
}

fn lookup_source(id: &str) -> (ClientId, ClientSourceDef) {
    supported_clients()
        .iter()
        .flat_map(|client| {
            client
                .sources
                .iter()
                .map(move |source| (client.id, *source))
        })
        .find(|(_, source)| source.id == id)
        .expect("source definition")
}

#[test]
fn windows_opencode_candidates_include_appdata_xdg_and_home_fallback() {
    let temp = tempdir().unwrap();
    let context = RootResolutionContext {
        home: temp.path().join("home"),
        replaced_roots: Vec::new(),
        data_home: Some(temp.path().join("local-app-data")),
    };
    let xdg = temp.path().join("xdg-data");
    let source_def = lookup_source("opencode.sqlite").1;
    let store = &crate::layout::opencode::STORE_FILES;
    let roots = super::store_search_roots(
        &context,
        HostPlatform::Windows,
        source_def,
        store,
        Some(&xdg),
    );
    assert_eq!(roots.len(), 3);
    for data_home in [
        context.data_home.clone().unwrap(),
        xdg,
        context.home.join(".local/share"),
    ] {
        assert!(roots.contains(&data_home.join("opencode/opencode.db")));
    }
    let roots = super::store_search_roots(
        &context,
        HostPlatform::Windows,
        source_def,
        store,
        context.data_home.as_deref(),
    );
    assert_eq!(
        roots.len(),
        2,
        "duplicate candidates must not consume bounded discovery budget"
    );
}

#[test]
fn opencode_bounded_environment_discovery_preserves_scope_and_failures() {
    const CHILD: &str = "TELLTALE_RELOCATION_DISCOVERY_CHILD";
    if let Some(mode) = std::env::var_os(CHILD) {
        let bounded = super::discover_sources_bounded(
            env_profile(),
            ClientId::OpenCode,
            16384,
            supported_clients(),
        );
        if mode == "symlink" || mode == "directory" {
            let expected = if mode == "symlink" {
                super::BoundedDiscoveryError::SymlinkRoot
            } else {
                super::BoundedDiscoveryError::Traversal
            };
            assert_eq!(bounded, Err(expected));
            assert_eq!(
                super::opencode_database_override(env_profile()),
                Err(expected)
            );
            assert!(discover_sources(env_profile(), supported_clients()).is_err());
            assert_eq!(
                discover_sources_best_effort(env_profile(), supported_clients()).len(),
                2
            );
        } else {
            let checked = discover_sources(env_profile(), supported_clients()).unwrap();
            assert_eq!(checked.len(), if mode == "duplicate" { 2 } else { 3 });
            assert_eq!(bounded.unwrap(), checked);
            assert_eq!(
                discover_sources_best_effort(env_profile(), supported_clients()),
                checked
            );
            assert!(
                checked
                    .iter()
                    .all(|source| source.client == ClientId::OpenCode
                        && source.source_id == "opencode.sqlite")
            );
            assert_eq!(
                super::discover_sources_bounded(
                    env_profile(),
                    ClientId::OpenCode,
                    1,
                    supported_clients()
                ),
                Err(super::BoundedDiscoveryError::LimitExceeded)
            );
            let override_path = super::opencode_database_override(env_profile())
                .unwrap()
                .unwrap();
            assert_eq!(
                super::inspect_path(&override_path, &[], &mut 1, false),
                Err(super::BoundedDiscoveryError::LimitExceeded)
            );
            assert!(
                super::discover_sources_bounded(
                    env_profile(),
                    ClientId::Qwen,
                    16384,
                    supported_clients()
                )
                .unwrap()
                .is_empty()
            );
        }
        return;
    }
    let temp = tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let home = root.join("home");
    let work = root.join("work");
    let data = home.join("data/opencode");
    let outside = root.join("PRIVATE-OVERRIDE");
    fs::create_dir_all(data.join("nested")).unwrap();
    fs::create_dir_all(&work).unwrap();
    fs::create_dir_all(&outside).unwrap();
    for name in [
        "opencode.db",
        "opencode-stable.db",
        "unrelated.db",
        "opencode-stable.db-wal",
        "nested/opencode-other.db",
    ] {
        fs::write(data.join(name), b"synthetic metadata only").unwrap();
    }
    let database = outside.join("custom.sqlite");
    fs::write(&database, b"synthetic metadata only").unwrap();
    fs::write(
        outside.join("opencode-neighbor.db"),
        b"synthetic metadata only",
    )
    .unwrap();
    let run = |mode: &str, path: &Path| {
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command.env_clear().current_dir(&work)
                .env("HOME", &home).env("USERPROFILE", &home).env("XDG_DATA_HOME", home.join("data"))
                .env("OPENCODE_DB", path).env(CHILD, mode)
                .args(["--exact", "discovery::tests::opencode_bounded_environment_discovery_preserves_scope_and_failures", "--nocapture"]);
        if mode == "duplicate" {
            command.env("XDG_DATA_HOME", home.join("data/../data"));
        }
        for key in ["PATH", "SystemRoot", "windir"] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        let output = command.output().unwrap();
        assert!(output.status.success(), "{output:?}");
    };
    run("normal", &database);
    run(
        "normal",
        Path::new("../../../PRIVATE-OVERRIDE/custom.sqlite"),
    );
    run("duplicate", Path::new("opencode.db"));
    fs::create_dir_all(data.join("~")).unwrap();
    fs::write(data.join("~/custom.sqlite"), b"synthetic metadata only").unwrap();
    run("normal", Path::new("~/custom.sqlite"));
    #[cfg(windows)]
    {
        fs::rename(data.join("opencode.db"), data.join("Opencode.db")).unwrap();
        run("normal", &database);
    }
    run("directory", &outside);
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&database, outside.join("leaf-link")).unwrap();
        run("symlink", &outside.join("leaf-link"));
        std::os::unix::fs::symlink(&outside, root.join("directory-link")).unwrap();
        run("symlink", &root.join("directory-link/custom.sqlite"));
    }
}

#[cfg(unix)]
#[test]
fn opencode_environment_default_links_preserve_discovery_boundaries() {
    const CHILD: &str = "TELLTALE_OPENCODE_DEFAULT_LINK_CHILD";
    if let Some(mode) = std::env::var_os(CHILD) {
        let home = PathBuf::from(std::env::var_os("HOME").unwrap());
        let root = home.parent().unwrap();
        let data = home.join("data/opencode");
        let bounded = super::discover_sources_bounded(
            env_profile(),
            ClientId::OpenCode,
            16384,
            supported_clients(),
        );
        let checked = discover_sources(env_profile(), supported_clients());
        assert_eq!(bounded, Err(super::BoundedDiscoveryError::SymlinkRoot));
        assert!(
            matches!(&checked, Err(DiscoveryError::Traversal { source_id, .. }) if source_id == "opencode.sqlite"),
            "bounded={bounded:?}; checked={checked:?}"
        );
        let mut expected = vec![root.join("allowed.sqlite")];
        let mut expected_roots = vec![root.to_path_buf()];
        // A linked HOME is a trust anchor resolved once, so "home" behaves
        // like "file". A linked XDG_DATA_HOME inside HOME ("ancestor")
        // gets no anchor of its own and stays refused.
        if mode != "directory" && mode != "ancestor" {
            expected.push(data.join("opencode-preview.db"));
            expected_roots.push(data);
        }
        expected.sort();
        expected_roots.sort();
        let sources = discover_sources_best_effort(env_profile(), supported_clients());
        let mut actual = sources
            .iter()
            .map(|source| source.path.clone())
            .collect::<Vec<_>>();
        actual.sort();
        assert_eq!(actual, expected);
        assert_eq!(
            discover_watch_roots_for_clients(
                env_profile(),
                &[ClientId::OpenCode],
                supported_clients()
            ),
            expected_roots
        );
        return;
    }
    let mut failures = Vec::new();
    for mode in [
        "file",
        "dangling",
        "leaf-directory",
        "directory",
        "ancestor",
        "home",
    ] {
        let temp = tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let home = root.join("home");
        let work = root.join("work");
        let outside = root.join("PRIVATE-DEFAULT/opencode");
        if mode == "home" {
            let real_home = root.join("real-home");
            fs::create_dir_all(&real_home).unwrap();
            std::os::unix::fs::symlink(real_home, &home).unwrap();
        } else {
            fs::create_dir_all(&home).unwrap();
        }
        fs::create_dir_all(&work).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(root.join("allowed.sqlite"), b"synthetic metadata only").unwrap();
        fs::write(outside.join("opencode.db"), b"synthetic metadata only").unwrap();
        let data = home.join("data/opencode");
        match mode {
            "ancestor" => {
                std::os::unix::fs::symlink(outside.parent().unwrap(), home.join("data")).unwrap()
            }
            "directory" => {
                fs::create_dir_all(home.join("data")).unwrap();
                std::os::unix::fs::symlink(&outside, &data).unwrap();
            }
            _ => {
                fs::create_dir_all(&data).unwrap();
                fs::write(data.join("opencode-preview.db"), b"synthetic metadata only").unwrap();
                let target = match mode {
                    "dangling" => outside.join("missing.sqlite"),
                    "leaf-directory" => outside.clone(),
                    _ => outside.join("opencode.db"),
                };
                std::os::unix::fs::symlink(target, data.join("opencode.db")).unwrap();
            }
        }
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command.env_clear().current_dir(&work)
                .env("HOME", &home).env("USERPROFILE", &home)
                .env("XDG_DATA_HOME", home.join("data"))
                .env("OPENCODE_DB", root.join("allowed.sqlite")).env(CHILD, mode)
                .args(["--exact", "discovery::tests::opencode_environment_default_links_preserve_discovery_boundaries", "--nocapture"]);
        for key in ["PATH", "SystemRoot", "windir"] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        let output = command.output().unwrap();
        if !output.status.success() {
            failures.push(format!("{mode}: {output:?}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn only_an_absolute_profile_home_is_a_trust_anchor() {
    use super::{DiscoveryRoot, ProfileRoots, trust_anchors};
    let temp = tempdir().unwrap();
    let absolute = temp.path().join("home");
    let profile = |home: &Path| DiscoveryRoot::Profile(ProfileRoots::new(home));
    assert_eq!(trust_anchors(&profile(&absolute)), [absolute]);
    for untrusted in ["", ".", "relative/home"] {
        assert!(
            trust_anchors(&profile(Path::new(untrusted))).is_empty(),
            "{untrusted:?}"
        );
    }
    // A directory root is the caller's explicit choice, relative or not.
    assert_eq!(
        trust_anchors(&DiscoveryRoot::Directory("relative".into())),
        [PathBuf::from("relative")]
    );
}

/// In a child whose working directory holds `alias -> real`: a relative
/// profile home naming the alias is no anchor, so the linked component is
/// refused, while the same relative directory root is the caller's anchor.
#[cfg(unix)]
#[test]
fn a_relative_profile_home_does_not_accept_a_linked_store() {
    use super::{DiscoveryRoot, ProfileRoots, open_source_file};
    const CHILD: &str = "TELLTALE_DISCOVER_RELATIVE_HOME_CHILD";
    let linked = Path::new("alias/store/source.jsonl");
    if std::env::var_os(CHILD).is_some() {
        assert!(
            open_source_file(ProfileRoots::new("alias"), linked).is_err(),
            "a relative home must not anchor"
        );
        assert!(
            open_source_file(DiscoveryRoot::Directory("alias".into()), linked)
                .unwrap()
                .is_some(),
            "a relative directory root is the caller's anchor"
        );
        return;
    }
    let temp = tempdir().unwrap();
    let real = temp.path().join("real");
    fs::create_dir_all(real.join("store")).unwrap();
    fs::write(real.join("store/source.jsonl"), b"{}\n").unwrap();
    std::os::unix::fs::symlink(&real, temp.path().join("alias")).unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .current_dir(temp.path())
        .env(CHILD, "1")
        .args([
            "--exact",
            "discovery::tests::a_relative_profile_home_does_not_accept_a_linked_store",
            "--test-threads=1",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "{output:?}"
    );
}

mod dedup;
mod failure_reporting;
mod opencode_roots;
mod source_roots;
