//! The desktop app is a separate, optional install. Telltale, its crates, its
//! installers and its releases never contain or need it.

use std::fs;
use std::path::{Path, PathBuf};

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// The entries of `folder` whose name `wanted` accepts; never none.
fn entries(folder: &Path, wanted: impl Fn(&str) -> bool) -> Vec<PathBuf> {
    let entries = fs::read_dir(folder).unwrap().map(|entry| entry.unwrap());
    let found: Vec<_> = entries
        .filter(|entry| wanted(&entry.file_name().to_string_lossy()))
        .map(|entry| entry.path())
        .collect();
    assert!(!found.is_empty(), "nothing found in {}", folder.display());
    found
}

#[test]
fn telltale_builds_without_the_desktop_app() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace = read(&root.join("Cargo.toml"));
    assert!(workspace.contains(r#"exclude = ["apps/telltale-gui"]"#));
    for package in read(&root.join("Cargo.lock")).split("[[package]]") {
        let name = package
            .lines()
            .find_map(|line| line.strip_prefix("name = "));
        let name = name.unwrap_or_default().trim_matches('"');
        assert!(
            name != "rune" && !name.starts_with("rune-") && name != "telltale-gui",
            "{name} is in Telltale's lock file"
        );
    }
    // `crates/telltale-cli` holds only the readme of the package at the root.
    for folder in entries(&root.join("crates"), |name| name != "telltale-cli") {
        let manifest = folder.join("Cargo.toml");
        assert!(!read(&manifest).contains("apps/"), "{}", manifest.display());
    }
}

#[test]
fn installers_and_releases_leave_the_desktop_app_out() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let ships = |name: &str| name.contains("install") || name.contains("release");
    let mut files = entries(&root.join("scripts"), ships);
    files.extend(entries(&root.join(".github/workflows"), ships));
    for file in files {
        let text = read(&file);
        for app in ["telltale-gui", "package-gui", "gui-package"] {
            assert!(!text.contains(app), "{} has {app}", file.display());
        }
    }
}
