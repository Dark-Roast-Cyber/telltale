//! The library crates leave the process to their caller. A text scan of
//! production lines (outside comments and inline `#[cfg(test)]` items) in
//! `crates/*/src` rejects every [`FORBIDDEN`] pattern: environment variable
//! and temporary-directory reads, working-directory changes, printing,
//! standard streams, `libc::signal`, and process exit or abort. It also
//! rejects reading the current directory or executable path outside the
//! sites [`PROCESS_PATH_READS`] lists. The scan is a guard against
//! regressions, not proof: it does not follow aliases or macros. The CLI
//! executable owns process state (`src/host_environment.rs`, `src/cli/`).
//! Tests may do any of it.

use std::fs;
use std::path::{Path, PathBuf};

const FORBIDDEN: [&str; 21] = [
    "env::var",
    "var_os(",
    "set_var(",
    "remove_var(",
    "env::temp_dir",
    "set_current_dir(",
    "println!",
    "eprintln!",
    "print!(",
    "eprint!(",
    "dbg!(",
    "io::stdout",
    "io::stderr",
    "io::stdin",
    "stdout()",
    "stderr()",
    "stdin()",
    "process::exit",
    "process::abort",
    "_exit(",
    "libc::signal",
];

/// Reads of the process's current directory or executable path, by line.
const PROCESS_PATHS: [&str; 2] = ["current_dir", "current_exe"];

/// The production sites allowed to read a [`PROCESS_PATHS`] value: file under
/// `crates/`, pattern, how many production lines use it, and why. A new use
/// or a changed count fails, so an entry cannot go stale.
const PROCESS_PATH_READS: [(&str, &str, usize, &str); 6] = [
    (
        "telltale-discover/src/anchored.rs",
        "current_dir",
        1,
        "a relative path a host passes resolves against the current directory, as documented",
    ),
    (
        "telltale/src/hooks/config.rs",
        "current_dir",
        1,
        "opt-in hooks: a relative configured path is made absolute for the evaluator",
    ),
    (
        "telltale/src/hooks/engine.rs",
        "current_exe",
        1,
        "opt-in hooks: self-protection rules cover the running executable",
    ),
    (
        "telltale/src/hooks/evaluator/unix.rs",
        "current_exe",
        1,
        "opt-in hooks: the evaluator is started from the running executable",
    ),
    (
        "telltale/src/hooks/evaluator/windows.rs",
        "current_exe",
        1,
        "opt-in hooks: the evaluator is started from the running executable",
    ),
    (
        "telltale/src/hooks/identity.rs",
        "current_exe",
        2,
        "opt-in hooks: the build identity is the running executable's file",
    ),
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

/// Lines outside comments and inline `#[cfg(test)]` items (modules,
/// functions), numbered from 1.
fn production_lines(text: &str) -> Vec<(usize, &str)> {
    let mut lines = Vec::new();
    let mut test_attribute = false;
    // Brace depth inside a skipped test module.
    let mut skipping: Option<i64> = None;
    for (index, line) in text.lines().enumerate() {
        let code = line.trim_start();
        if let Some(depth) = skipping.as_mut() {
            *depth += code.matches('{').count() as i64 - code.matches('}').count() as i64;
            if *depth <= 0 {
                skipping = None;
            }
            continue;
        }
        if code.starts_with("//") {
            continue;
        }
        if code.starts_with("#[cfg(test)]") || code.starts_with("#[cfg(all(test") {
            test_attribute = true;
            continue;
        }
        if test_attribute && code.starts_with('#') {
            continue;
        }
        if test_attribute && code.ends_with('{') {
            skipping = Some(1);
            test_attribute = false;
            continue;
        }
        test_attribute = false;
        lines.push((index + 1, code));
    }
    lines
}

#[test]
fn production_lines_skip_inline_test_modules() {
    let text = "fn a() {}\n#[cfg(test)]\nmod tests {\n    fn b() { dbg!(1); }\n}\nfn c() {}\n\
                #[cfg(test)]\n#[allow(dead_code)]\nfn d() {\n    dbg!(2);\n}\nfn e() { dbg!(3); }\n";
    let lines: Vec<_> = production_lines(text).into_iter().map(|(n, _)| n).collect();
    assert_eq!(lines, [1, 6, 12]);
}

/// Production library sources and their path under `crates/`, with `/`
/// separators on every platform.
fn library_sources() -> Vec<(String, String)> {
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
    files
        .into_iter()
        .map(|file| {
            let relative = file
                .strip_prefix(&crates)
                .expect("under crates/")
                .components()
                .map(|component| component.as_os_str().to_str().expect("UTF-8 source path"))
                .collect::<Vec<_>>()
                .join("/");
            (relative, fs::read_to_string(&file).expect("library source"))
        })
        .collect()
}

#[test]
fn library_crates_take_no_process_state() {
    let mut found = Vec::new();
    for (file, text) in library_sources() {
        for (number, code) in production_lines(&text) {
            for pattern in FORBIDDEN {
                if code.contains(pattern) {
                    found.push(format!("{file}:{number}: {pattern}"));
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

/// Every production read of the current directory or executable is a listed
/// site, and every listed site still has exactly its count.
#[test]
fn process_path_reads_are_exactly_the_listed_sites() {
    let mut counts = std::collections::BTreeMap::<(String, &str), usize>::new();
    for (file, text) in library_sources() {
        for (_, code) in production_lines(&text) {
            for pattern in PROCESS_PATHS {
                if code.contains(pattern) {
                    *counts.entry((file.clone(), pattern)).or_default() += 1;
                }
            }
        }
    }
    let listed = PROCESS_PATH_READS
        .iter()
        .map(|(file, pattern, count, _)| (((*file).to_owned(), *pattern), *count))
        .collect::<std::collections::BTreeMap<_, _>>();
    assert_eq!(
        listed.len(),
        PROCESS_PATH_READS.len(),
        "a site is listed twice"
    );
    assert_eq!(
        counts, listed,
        "current directory or executable reads differ from PROCESS_PATH_READS \
         (left: found, right: listed)"
    );
}
