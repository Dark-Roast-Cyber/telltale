//! The library crates leave the process to their caller: production code
//! reads no environment variable, prints nothing and never exits. The CLI
//! executable owns those (`src/host_environment.rs`, `src/cli/`). Tests
//! may do any of them.

use std::fs;
use std::path::{Path, PathBuf};

const FORBIDDEN: [&str; 9] = [
    "env::var",
    "var_os(",
    "set_var(",
    "remove_var(",
    "println!",
    "eprintln!",
    "print!(",
    "eprint!(",
    "process::exit",
];

fn production_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("source directory") {
        let path = entry.expect("source entry").path();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if path.is_dir() {
            if name != "tests" {
                production_sources(&path, out);
            }
        } else if name.ends_with(".rs") && name != "tests.rs" && !name.ends_with("_tests.rs") {
            out.push(path);
        }
    }
}

#[test]
fn library_crates_read_no_environment_print_or_exit() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("crates");
    let mut files = Vec::new();
    for entry in fs::read_dir(&crates).expect("crates directory") {
        let src = entry.expect("crate entry").path().join("src");
        if src.is_dir() {
            production_sources(&src, &mut files);
        }
    }
    assert!(
        files.len() > 100,
        "too few library sources: {}",
        files.len()
    );
    let mut found = Vec::new();
    for file in files {
        let text = fs::read_to_string(&file).expect("library source");
        for (index, line) in text.lines().enumerate() {
            let code = line.trim_start();
            if code.starts_with("//") {
                continue;
            }
            for pattern in FORBIDDEN {
                if code.contains(pattern) {
                    found.push(format!(
                        "{}:{}: {pattern}",
                        file.strip_prefix(&crates).unwrap_or(&file).display(),
                        index + 1
                    ));
                }
            }
        }
    }
    assert!(
        found.is_empty(),
        "library process access:\n{}",
        found.join("\n")
    );
}
