//! The library crates leave the process to their caller: production code
//! reads no environment variable or temporary directory, changes no working
//! directory, prints nothing, touches no standard stream, installs no signal
//! handler and never exits or aborts. The CLI executable owns those
//! (`src/host_environment.rs`, `src/cli/`). Tests may do any of them.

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

#[test]
fn library_crates_take_no_process_state() {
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
        for (number, code) in production_lines(&text) {
            for pattern in FORBIDDEN {
                if code.contains(pattern) {
                    found.push(format!(
                        "{}:{number}: {pattern}",
                        file.strip_prefix(&crates).unwrap_or(&file).display(),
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
