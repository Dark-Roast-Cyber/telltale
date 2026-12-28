//! The desktop app is a separate, optional install. Telltale, its crates, its
//! installers and its releases never contain or need it.

use std::fs;
use std::path::{Path, PathBuf};

fn read(path: &Path) -> String {
    let text = fs::read_to_string(path);
    let text = text.unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    // As Git checks it out on Windows.
    text.replace("\r\n", "\n")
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

/// Adds every target that `make <name>` runs to `reached`, and returns the
/// first command among them that does more to the desktop app than audit it.
fn app_command(makefile: &str, name: &str, reached: &mut Vec<String>) -> Option<String> {
    if reached.iter().any(|other| other == name) {
        return None;
    }
    reached.push(name.to_owned());
    let mut lines = makefile.lines();
    let mut next = Vec::new();
    while let Some(line) = lines.next() {
        let Some((names, needs)) = line.split_once(':') else {
            continue;
        };
        if line.starts_with('\t') || !names.split_whitespace().any(|other| other == name) {
            continue;
        }
        next.extend(needs.split_whitespace());
        for command in lines.clone().map_while(|line| line.strip_prefix('\t')) {
            let audits = ["cargo audit ", "cargo deny "];
            let is_app = [
                "telltale-gui",
                "GUI_MANIFEST",
                "package-gui",
                "gui-contract",
            ];
            if is_app.iter().any(|app| command.contains(app))
                && !audits.iter().any(|audit| command.starts_with(audit))
            {
                return Some(format!("{name}: {command}"));
            }
            if command.contains("$(MAKE)") {
                next.extend(command.split_whitespace());
            }
        }
    }
    next.into_iter()
        .find_map(|name| app_command(makefile, name, reached))
}

#[test]
fn building_installing_and_releasing_leave_the_desktop_app_out() {
    let makefile = read(&Path::new(env!("CARGO_MANIFEST_DIR")).join("Makefile"));
    let makefile = makefile.replace("\\\n", " ");
    let targets = || {
        let names = makefile.lines().filter_map(|line| line.split_once(':'));
        names
            .map(|(name, _)| name)
            .filter(|name| !name.contains(char::is_whitespace) && !name.starts_with(['.', '#']))
    };
    // Without a name, make runs the first one.
    let ships = ["all", "build", "install", "package-", "release"];
    let shipping = targets().filter(|name| ships.iter().any(|start| name.starts_with(start)));
    let shipping: Vec<_> = targets().take(1).chain(shipping).collect();
    assert!(shipping.contains(&"install") && shipping.contains(&"release-preflight"));
    for name in shipping {
        assert_eq!(app_command(&makefile, name, &mut Vec::new()), None);
    }
    // It is found behind a prerequisite and behind another make; an audit is
    // not one.
    let found = |change: &str| {
        let changed = makefile.replace("\ninstall: build\n", change);
        assert_ne!(changed, makefile);
        app_command(&changed, "install", &mut Vec::new()).is_some()
    };
    assert!(found(
        "\ninstall: build more\nmore: gui-package\ninstall:\n"
    ));
    assert!(found("\ninstall: build\n\t@$(MAKE) gui-check\n"));
    assert!(!found("\ninstall: build gui-security\n"));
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
