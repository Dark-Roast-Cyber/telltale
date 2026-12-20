#![cfg(unix)]

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use tempfile::{TempDir, tempdir};

const SCRIPTS: [&str; 3] = [
    "event3-contract-check",
    "producer-provenance-check",
    "local-event-feed-check",
];

const PROVENANCE: &str = r#"{"schema":"producer_provenance_manifest","version":1,"producer_manifest_id":"sha256:0000000000000000000000000000000000000000000000000000000000000000","telltale_version":"synthetic","event3":{"schema_version":"3.0","schema_sha256":"9014a15c010bc613b4deb7e0195ec56f702e9e950fb13a12c6937a733e38d754"},"rules":{},"risk_thresholds":{},"operational_alert_thresholds":{},"suppression":{"canonicalization":"suppression-v1-effective-v1","state":"none","fingerprint":null,"count":0},"features":{"emit_activity":false,"emit_session_risk_summary":false,"baseline_deviation_scoring":false,"process_chain_detections":false,"install_inventory":false,"install_inventory_interval_seconds":0}}"#;

/// Installs an executable through a child process, so this process never holds
/// a writable descriptor for it. A child forked by another test thread would
/// inherit such a descriptor and keep it until its own exec, and running the
/// file in that window fails with `ETXTBSY`.
fn write_executable(path: &Path, contents: &[u8]) {
    let mut writer = Command::new("/bin/sh")
        .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .expect("start executable writer");
    writer
        .stdin
        .take()
        .expect("executable writer stdin")
        .write_all(contents)
        .expect("send executable contents");
    assert!(
        writer.wait().expect("wait for executable writer").success(),
        "install {}",
        path.display()
    );
}

fn fixture() -> TempDir {
    let dir = tempdir().unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for path in [
        "Makefile",
        "scripts/event3-contract-check",
        "scripts/producer-provenance-check",
        "scripts/local-event-feed-check",
        "scripts/embedding-contract-check",
        "crates/telltale/Cargo.toml",
        "schemas/event.schema.json",
        "schemas/historical/event-3.0.schema.json",
        "crates/telltale-schema/README.md",
        "docs/telemetry-output.md",
    ] {
        let dest = dir.path().join(path);
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        if path.starts_with("scripts/") {
            write_executable(&dest, &fs::read(root.join(path)).unwrap());
        } else {
            fs::copy(root.join(path), dest).unwrap();
        }
    }
    fs::create_dir(dir.path().join("bin")).unwrap();
    fs::create_dir(dir.path().join("tmp")).unwrap();
    fs::write(dir.path().join("provenance.json"), PROVENANCE).unwrap();
    fs::write(
        dir.path().join("metadata.mk"),
        "ci-version-consistency-check:\n\t@:\n",
    )
    .unwrap();
    for (name, script) in [
        (
            "cargo",
            r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$RECORD"
if test "$1" = run; then
    case "${FAULT:-}" in
        write) touch unexpected ;;
        nondeterministic) printf '%*s' "$(grep -c '^run ' "$RECORD")" '' ;;
        invalid) printf '{}'; exit 0 ;;
    esac
    cat "$FIXTURE/provenance.json"
fi
"#,
        ),
        (
            "git",
            "#!/bin/sh\nset -eu\nprintf '%s\\n' \"git $*\" >> \"$RECORD\"\n",
        ),
    ] {
        let path = dir.path().join("bin").join(name);
        write_executable(&path, script.as_bytes());
    }
    dir
}

fn run(dir: &TempDir, program: &str, args: &[&str], fault: &str) -> (Output, Vec<String>) {
    let record = dir.path().join("record");
    fs::write(&record, "").unwrap();
    let output = Command::new(program)
        .args(args)
        .current_dir(dir.path())
        .env(
            "PATH",
            format!(
                "{}:{}",
                dir.path().join("bin").display(),
                std::env::var("PATH").unwrap()
            ),
        )
        .env("MAKEFLAGS", "")
        .env("RECORD", &record)
        .env("FIXTURE", dir.path())
        .env("TMPDIR", dir.path().join("tmp"))
        .env("FAULT", fault)
        .output()
        .unwrap();
    let calls = fs::read_to_string(record)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    (output, calls)
}

fn success(output: &Output) {
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn embedding_gate_preserves_platform_or_explicit_temporary_storage() {
    let dir = fixture();
    write_executable(
        &dir.path().join("bin/cargo"),
        r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$RECORD"
printf '%s\n' "${TMPDIR-platform-default}" >> "$TEMP_RECORD"
if test "$1" = tree; then
    case "$*" in
        *"--features hooks "* | *"--features hooks,"*)
            printf 'telltale-core v0.0.0 features=default,hooks\n'
            ;;
        *"--features local-event-feed "*) printf 'telltale-core v0.0.0 features=local-event-feed\n' ;;
        *"--features hooks-record-feed,investigation "*)
            printf 'telltale-core v0.0.0 features=hooks-record-feed,investigation\n'
            ;;
        *) printf 'telltale-core v0.0.0 features=\n' ;;
    esac
    case "$*" in
        *opencode-sqlite*) printf 'telltale-sources v0.0.0 features=opencode-sqlite\n' ;;
        *) printf 'telltale-sources v0.0.0 features=\n' ;;
    esac
    case "$*" in
        *"--features hooks "* | *"--features hooks,"*)
            printf 'telltale-sources v0.0.0 features=hook-journal\n'
            printf 'telltale-detect v0.0.0 features=hook-journal\n'
            ;;
        *) printf 'telltale-detect v0.0.0 features=\n' ;;
    esac
    case "$*" in
        *opencode-sqlite*) printf 'rusqlite v0.32.1\nlibsqlite3-sys v0.30.1\n' ;;
        *--prune*) : ;;
        *sqlx-sqlite*) printf 'libsqlite3-sys v0.30.1\n' ;;
    esac
    case "$*" in
        *opencode-sqlite*) printf 'ruzstd v0.9.1\n' ;;
    esac
fi
"#
        .as_bytes(),
    );
    for explicit in [false, true] {
        let record = dir.path().join("embedding-record");
        let temp_record = dir.path().join("temp-record");
        fs::write(&record, "").unwrap();
        fs::write(&temp_record, "").unwrap();
        let target = dir.path().join("warm-target");
        let selected_temp = dir.path().join("caller-selected-temp");
        fs::create_dir_all(&selected_temp).unwrap();
        let mut command = Command::new("sh");
        command
            .arg("scripts/embedding-contract-check")
            .current_dir(dir.path())
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    dir.path().join("bin").display(),
                    std::env::var("PATH").unwrap()
                ),
            )
            .env("RECORD", &record)
            .env("TEMP_RECORD", &temp_record)
            .env("CARGO_TARGET_DIR", &target)
            .env_remove("TMPDIR");
        if explicit {
            command.env("TMPDIR", &selected_temp);
        }
        success(&command.output().unwrap());
        let expected = if explicit {
            selected_temp.to_str().unwrap()
        } else {
            "platform-default"
        };
        let calls = fs::read_to_string(&record).unwrap();
        let temporary_storage = fs::read_to_string(&temp_record).unwrap();
        assert_eq!(temporary_storage.lines().count(), calls.lines().count());
        assert!(temporary_storage.lines().all(|line| line == expected));
        assert!(
            !target.exists(),
            "gate created target-local temporary storage"
        );
        assert_eq!(
            calls
                .lines()
                .filter(|line| line.starts_with("test "))
                .count(),
            8
        );
    }
}

#[test]
fn embedding_msrv_gate_runs_every_combination_on_the_declared_toolchain() {
    let dir = fixture();
    let consumer = dir.path().join("tests/embedding-consumer");
    fs::create_dir_all(&consumer).unwrap();
    fs::write(
        consumer.join("Cargo.toml"),
        "[package]\nname = \"consumer\"\nrust-version = \"1.85\"\n",
    )
    .unwrap();
    for (name, script) in [
        (
            "cargo",
            r#"#!/bin/sh
set -eu
printf '%s %s\n' "${RUSTUP_TOOLCHAIN-unset}" "$1" >> "$RECORD"
if test "$1" = tree; then
    case "$*" in
        *"--features hooks "* | *"--features hooks,"*)
            printf 'telltale-core v0.0.0 features=default,hooks\n'
            ;;
        *"--features local-event-feed "*) printf 'telltale-core v0.0.0 features=local-event-feed\n' ;;
        *"--features hooks-record-feed,investigation "*)
            printf 'telltale-core v0.0.0 features=hooks-record-feed,investigation\n'
            ;;
        *) printf 'telltale-core v0.0.0 features=\n' ;;
    esac
    case "$*" in
        *opencode-sqlite*) printf 'telltale-sources v0.0.0 features=opencode-sqlite\n' ;;
        *) printf 'telltale-sources v0.0.0 features=\n' ;;
    esac
    case "$*" in
        *"--features hooks "* | *"--features hooks,"*)
            printf 'telltale-sources v0.0.0 features=hook-journal\n'
            printf 'telltale-detect v0.0.0 features=hook-journal\n'
            ;;
        *) printf 'telltale-detect v0.0.0 features=\n' ;;
    esac
    case "$*" in
        *opencode-sqlite*) printf 'rusqlite v0.32.1\nlibsqlite3-sys v0.30.1\n' ;;
        *--prune*) : ;;
        *sqlx-sqlite*) printf 'libsqlite3-sys v0.30.1\n' ;;
    esac
    case "$*" in
        *opencode-sqlite*) printf 'ruzstd v0.9.1\n' ;;
    esac
fi
"#,
        ),
        (
            "rustup",
            "#!/bin/sh\nset -eu\nprintf '%s\\n' \"rustup $*\" >> \"$RECORD\"\ntest \"$FAULT\" != missing\n",
        ),
    ] {
        let path = dir.path().join("bin").join(name);
        write_executable(&path, script.as_bytes());
    }
    let script = "scripts/embedding-contract-check";

    let (output, calls) = run(&dir, "sh", &[script, "--print-msrv"], "");
    success(&output);
    assert_eq!(String::from_utf8_lossy(&output.stdout), "1.85.0\n");
    assert!(calls.is_empty());

    let (output, calls) = run(&dir, "sh", &[script, "--msrv"], "");
    success(&output);
    assert_eq!(calls[0], "rustup run 1.85.0 cargo --version");
    let cargo = &calls[1..];
    assert!(cargo.iter().all(|call| call.starts_with("1.85.0 ")));
    assert_eq!(
        cargo.iter().filter(|call| call.ends_with(" test")).count(),
        8
    );

    let (output, calls) = run(&dir, "sh", &[script, "--msrv"], "missing");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Install Rust 1.85.0"));
    assert_eq!(calls, ["rustup run 1.85.0 cargo --version"]);

    let (output, calls) = run(&dir, "sh", &[script, "--msrv", "extra"], "");
    assert_eq!(output.status.code(), Some(2));
    assert!(calls.is_empty());
}

#[test]
fn linux_aggregate_runs_full_tests_once_and_retains_independent_checks() {
    let dir = fixture();
    let (output, calls) = run(
        &dir,
        "make",
        &[
            "--silent",
            "-f",
            "Makefile",
            "-f",
            "metadata.mk",
            "CARGO_LOCKED=--locked",
            "ci-linux-test",
        ],
        "",
    );
    success(&output);
    assert_eq!(
        calls
            .iter()
            .filter(|s| s.starts_with("test "))
            .collect::<Vec<_>>(),
        vec![
            "test --locked --quiet",
            "test --locked -p telltale-discover --quiet",
            "test --locked -p telltale-core --features hooks --lib --quiet",
            "test --locked -p telltale-sources --lib --quiet",
            "test --locked -p telltale-sources --features opencode-sqlite,hook-journal --lib --quiet",
            "test --locked --quiet --no-default-features --lib --test cli --test ci_gates",
            "test --locked -p telltale-core --no-default-features --lib --quiet",
        ]
    );
    assert_eq!(calls.iter().filter(|s| s.starts_with("run ")).count(), 2);
    for call in calls.iter().filter(|s| s.starts_with("run ")) {
        assert!(call.starts_with("run --locked --quiet --manifest-path "));
        assert!(call.ends_with("--bin telltale -- config provenance --no-local-config"));
    }
    assert!(calls.contains(&"git diff --check".to_owned()));
    assert_eq!(fs::read_dir(dir.path().join("tmp")).unwrap().count(), 0);
    let local =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/ci-local")).unwrap();
    assert!(!local.contains("run_make release-public-docs-check"));
    for stage in [
        "release-fixture-smoke",
        "package-verify",
        "embedding-contract-check",
    ] {
        assert!(local.contains(&format!("run_make {stage}")));
    }
}

#[test]
fn standalone_scripts_and_make_gates_keep_exact_focused_tests() {
    let expected: [&[&str]; 3] = [
        &[
            "test --locked -p telltale-schema consumer",
            "test --locked -p telltale-schema event_constructor_family_registry",
            "test --locked --test cli native_constructor_family_registry_covers_the_reviewed_current_corpus",
            "test --locked --test cli every_native_event_constructor_emits_schema_valid_json",
            "test --locked -p telltale-schema privacy",
            "test --locked -p telltale-cli historical_schema_hashes_match_tagged_source_blobs",
            "test --locked --quiet public_docs_",
        ],
        &[
            "test --locked -p telltale-schema provenance",
            "test --locked -p telltale-rules provenance",
            "test --locked -p telltale-detect allowlist",
            "test --locked -p telltale-core provenance",
            "test --locked --test cli provenance",
        ],
        &[
            "test --locked -p telltale-sources journal",
            "test --locked -p telltale-core local_event_feed",
            "test --locked --test cli rotation",
            "test --locked -p telltale-schema consumer",
        ],
    ];
    let dir = fixture();
    for (script, expected) in SCRIPTS.iter().zip(expected) {
        for make in [false, true] {
            let path = format!("scripts/{script}");
            let (output, calls) = if make {
                run(&dir, "make", &["--silent", script], "")
            } else {
                run(&dir, "sh", &[&path], "")
            };
            success(&output);
            assert_eq!(
                calls
                    .iter()
                    .filter(|s| s.starts_with("test "))
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
                expected
            );
        }
    }
    let (output, calls) = run(
        &dir,
        "make",
        &[
            "--silent",
            "CARGO_LOCKED=--locked",
            "release-public-docs-check",
        ],
        "",
    );
    success(&output);
    assert_eq!(
        calls,
        ["test --locked --quiet --test cli release_public_boundary::"]
    );
}

#[test]
fn checks_only_rejects_unknown_arguments_before_work_and_keeps_fail_closed_checks() {
    let dir = fixture();
    for script in SCRIPTS {
        let path = format!("scripts/{script}");
        for args in [
            vec![path.as_str(), "--unknown"],
            vec![path.as_str(), "--checks-only", "extra"],
        ] {
            let (output, calls) = run(&dir, "sh", &args, "");
            assert_eq!(output.status.code(), Some(2));
            assert!(calls.is_empty());
            assert!(output.stdout.is_empty());
        }
        let (output, calls) = run(&dir, "sh", &[&path, "--checks-only"], "");
        success(&output);
        assert!(!calls.iter().any(|s| s.starts_with("test ")));
    }
    for fault in ["write", "nondeterministic", "invalid"] {
        let (output, _) = run(
            &dir,
            "sh",
            &["scripts/producer-provenance-check", "--checks-only"],
            fault,
        );
        assert!(!output.status.success(), "fault accepted: {fault}");
        assert_eq!(fs::read_dir(dir.path().join("tmp")).unwrap().count(), 0);
    }
    fs::write(dir.path().join("schemas/event.schema.json"), "{}").unwrap();
    let (output, calls) = run(
        &dir,
        "sh",
        &["scripts/event3-contract-check", "--checks-only"],
        "",
    );
    assert!(!output.status.success());
    assert!(calls.is_empty());
}
