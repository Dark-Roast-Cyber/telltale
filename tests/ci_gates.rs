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

const SEMVER_PROBE: &str = "    pub fn scan_sources_detailed(";
const SEMVER_BASELINE: &str = "0123456789abcdef0123456789abcdef01234567";
/// A synthetic baseline `docs/embedding.md`: the supported item index and the
/// `local-event-feed` row are read; a later section is not.
const SEMVER_EMBEDDING: &str = "\
| Supported | `local-event-feed` feature (opt-in): `LocalEventFeed`, `FeedBatch`, `DestinationFacts` | Polling. |

## Supported item index

### Configure

| Item | Use |
| --- | --- |
| `Pipeline` | The pipeline. |
| `DestinationFacts` | Destination facts. |

### Locate

| Item | Use |
| --- | --- |
| `discover_sources` | Discovery. |

## Quick reference

| `NotARootName` | Outside the index. |
";
/// The names the generated external crate must import, in `LC_ALL=C` order:
/// the index unconditionally, and feed names the index does not list only
/// with `local-event-feed`.
const SEMVER_INDEX_NAMES: &str = "DestinationFacts\nPipeline\ndiscover_sources\n";
const SEMVER_FEED_ONLY_NAMES: &str = "FeedBatch\nLocalEventFeed\n";
const SEMVER_REVIEW_PACKAGES: [&str; 5] = [
    "telltale-schema",
    "telltale-discover",
    "telltale-rules",
    "telltale-sources",
    "telltale-detect",
];

/// The fake `cargo semver-checks` reports the removed method only when the
/// current tree lost it and the baseline still has it, so the self-test must
/// really make the change it claims to detect.
fn semver_fixture() -> TempDir {
    let dir = fixture();
    write_executable(
        &dir.path().join("scripts/semver-check"),
        &fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/semver-check")).unwrap(),
    );
    write_semver_baseline(&dir, &format!("rev={SEMVER_BASELINE}\n"));
    write_semver_manifest(&dir, "0.8.5", "0.9.0");
    fs::write(dir.path().join("Cargo.lock"), "# synthetic lock\n").unwrap();
    fs::write(dir.path().join("baseline-embedding.md"), SEMVER_EMBEDDING).unwrap();
    fs::write(dir.path().join("expected-index"), SEMVER_INDEX_NAMES).unwrap();
    fs::write(dir.path().join("expected-feed"), SEMVER_FEED_ONLY_NAMES).unwrap();
    let source = dir.path().join("tree/crates/telltale/src");
    fs::create_dir_all(&source).unwrap();
    fs::write(
        source.join("lib.rs"),
        format!("impl Pipeline {{\n{SEMVER_PROBE}\n        &self,\n    ) {{}}\n}}\n"),
    )
    .unwrap();
    for (name, script) in [
        (
            "cargo",
            r##"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$RECORD"
if test "$1" = check; then
    test "${FAULT:-}" != root-missing || { echo 'error[E0432]: unresolved import'; exit 101; }
    # A default re-export moved behind a feature resolves only with features.
    if test "${FAULT:-}" = default-gated && test $# = 4; then
        echo 'error[E0432]: unresolved import `telltale_core::DestinationFacts`'
        exit 101
    fi
    test "$2 $3" = "--quiet --manifest-path"
    crate=$(dirname "$4")
    grep -q -F "/crates/telltale' }" "$crate/Cargo.toml"
    grep -q -x -F 'opencode-sqlite = ["telltale-core/opencode-sqlite"]' "$crate/Cargo.toml"
    grep -q -x -F 'local-event-feed = ["telltale-core/local-event-feed"]' "$crate/Cargo.toml"
    cmp -s "$crate/Cargo.lock" "$FIXTURE/Cargo.lock"
    test "$(head -n 1 "$crate/src/lib.rs")" = '#![allow(unused_imports)]'
    awk '
        $0 == "#[cfg(feature = \"local-event-feed\")]" { gated = 1; next }
        /^use telltale_core::[A-Za-z_]+;$/ {
            name = substr($0, 20, length($0) - 20)
            print (gated ? "feed " : "index ") name
            gated = 0
            next
        }
        NR > 1 { exit 1 }
    ' "$crate/src/lib.rs" > "$crate/imports"
    sed -n 's/^index //p' "$crate/imports" | LC_ALL=C sort | cmp -s - "$FIXTURE/expected-index"
    sed -n 's/^feed //p' "$crate/imports" | LC_ALL=C sort | cmp -s - "$FIXTURE/expected-feed"
    exit 0
fi
test "$1" = semver-checks
if test "$2" = --version; then
    if test "${FAULT:-}" = old-tool; then
        echo 'cargo-semver-checks 0.1.0'
    else
        echo 'cargo-semver-checks 0.52.0'
    fi
    exit 0
fi
case "${FAULT:-}" in
    inert) exit 0 ;;
    build) echo 'error: could not compile'; exit 1 ;;
    break) echo '--- failure enum_variant_added ---'; exit 1 ;;
esac
manifest=
baseline=
while test $# -gt 0; do
    case $1 in
        --manifest-path) manifest=$2; shift ;;
        --baseline-root) baseline=$2; shift ;;
    esac
    shift
done
if test -n "$baseline"; then
    current=$(dirname "$manifest")
    grep -q -F 'pub(crate) fn scan_sources_detailed(' "$current/crates/telltale/src/lib.rs" || exit 0
    cmp -s "$current/Cargo.toml" "$FIXTURE/expected-manifest" || exit 0
    grep -q -F '    pub fn scan_sources_detailed(' "$baseline/crates/telltale/src/lib.rs" || exit 0
    echo '--- failure inherent_method_missing ---'
    echo '  telltale_core::Pipeline::scan_sources_detailed'
    exit 1
fi
"##,
        ),
        (
            "git",
            r#"#!/bin/sh
set -eu
printf '%s\n' "git $*" >> "$RECORD"
case "$*" in
    *" archive "*) tar -cf - -C "$FIXTURE/tree" . ;;
    *" show "*":docs/embedding.md") cat "$FIXTURE/baseline-embedding.md" ;;
    *" rev-parse "*) test "${FAULT:-}" != missing-rev ;;
    *" merge-base --is-ancestor "*) test "${FAULT:-}" != not-on-main ;;
esac
"#,
        ),
    ] {
        write_executable(&dir.path().join("bin").join(name), script.as_bytes());
    }
    dir
}

/// Writes the archived workspace manifest at `version` and the manifest the
/// self-test must produce: only the workspace version and the workspace's own
/// exact path requirements move to `next`; look-alike values stay.
fn write_semver_manifest(dir: &TempDir, version: &str, next: &str) {
    let manifest = |package: &str, internal: &str| {
        format!(
            "[workspace.package]\nversion = \"{package}\"\n\n[workspace.dependencies]\n\
             regex-syntax = \"{version}\"\npinned = {{ version = \"={version}\" }}\n\
             telltale-schema = {{ path = \"crates/telltale-schema\", version = \"={internal}\" }}\n\
             telltale-core = {{ path = \"crates/telltale\", version = \"={internal}\", default-features = false }}\n\n\
             [dependencies]\nother = \"={version}\"\n"
        )
    };
    fs::create_dir_all(dir.path().join("tree")).unwrap();
    fs::write(
        dir.path().join("tree/Cargo.toml"),
        manifest(version, version),
    )
    .unwrap();
    fs::write(dir.path().join("expected-manifest"), manifest(next, next)).unwrap();
}

fn write_semver_baseline(dir: &TempDir, contents: &str) {
    fs::write(
        dir.path().join("scripts/semver-baseline"),
        format!("# synthetic\n{contents}"),
    )
    .unwrap();
}

fn semver_comparisons(calls: &[String]) -> Vec<&str> {
    calls
        .iter()
        .map(String::as_str)
        .filter(|call| call.starts_with("semver-checks ") && *call != "semver-checks --version")
        .collect()
}

#[test]
fn semver_gate_checks_supported_feature_sets_under_patch_rules_and_fails_closed() {
    let dir = semver_fixture();
    let (output, calls) = run(&dir, "make", &["--silent", "semver-check"], "");
    success(&output);
    let comparisons = semver_comparisons(&calls);
    let mut expected = [
        "",
        " --features opencode-sqlite",
        " --features local-event-feed",
    ]
    .map(|features| ("telltale-core".to_owned(), features))
    .to_vec();
    expected.extend(
        SEMVER_REVIEW_PACKAGES
            .iter()
            .map(|package| ((*package).to_owned(), "")),
    );
    assert_eq!(comparisons.len(), expected.len(), "{comparisons:?}");
    for (comparison, (package, features)) in comparisons.iter().zip(&expected) {
        assert_eq!(
            *comparison,
            format!(
                "semver-checks --release-type patch --package {package} \
                 --baseline-rev {SEMVER_BASELINE} --default-features{features}"
            )
        );
    }
    assert!(calls.iter().any(|call| call.ends_with(&format!(
        " merge-base --is-ancestor {SEMVER_BASELINE}^{{commit}} refs/remotes/origin/main"
    ))));
    // The external root-name crate compiles with default features, with
    // opencode-sqlite and with local-event-feed, in one target, before any
    // comparison.
    let checks = calls
        .iter()
        .filter(|call| call.starts_with("check "))
        .collect::<Vec<_>>();
    assert_eq!(checks.len(), 3, "{calls:?}");
    let manifest = checks[0]
        .strip_prefix("check --quiet --manifest-path ")
        .unwrap();
    assert!(manifest.ends_with("/root-names/Cargo.toml"));
    assert_eq!(
        *checks[1],
        format!("{} --features opencode-sqlite", checks[0])
    );
    assert_eq!(
        *checks[2],
        format!("{} --features local-event-feed", checks[0])
    );
    let last_check = calls
        .iter()
        .rposition(|call| call.starts_with("check "))
        .unwrap();
    assert!(
        calls[..last_check]
            .iter()
            .all(|call| !call.starts_with("semver-checks --release-type"))
    );
    assert_eq!(fs::read_dir(dir.path().join("tmp")).unwrap().count(), 0);

    // A documented root name that no longer resolves fails before comparing,
    // including a default re-export moved behind a feature.
    for fault in ["root-missing", "default-gated"] {
        let (output, calls) = run(&dir, "make", &["--silent", "semver-check"], fault);
        assert!(!output.status.success(), "accepted {fault}");
        assert_eq!(
            calls
                .iter()
                .filter(|call| call.starts_with("check "))
                .count(),
            1,
            "{fault}"
        );
        assert!(semver_comparisons(&calls).is_empty(), "{fault}");
        assert_eq!(fs::read_dir(dir.path().join("tmp")).unwrap().count(), 0);
    }

    // An empty or incomplete index or feed row is not a pass.
    for (from, to) in [
        ("## Supported item index", "## Item index"),
        // After the required names, so only the extraction itself rejects them.
        (
            "| `DestinationFacts` | Destination facts. |",
            "| `DestinationFacts`, `Other` | Two. |",
        ),
        (
            "| `DestinationFacts` | Destination facts. |",
            "| DestinationFacts | No code span. |",
        ),
        ("| `Pipeline` | The pipeline. |", ""),
        (
            "`LocalEventFeed`, `FeedBatch`",
            "`LocalEventFeed` and `FeedBatch`",
        ),
        (
            "| Supported | `local-event-feed`",
            "| Supported | `local-feed`",
        ),
        (
            "| `Pipeline` | The pipeline. |\n| `DestinationFacts` | Destination facts. |\n",
            "",
        ),
    ] {
        assert_eq!(SEMVER_EMBEDDING.matches(from).count(), 1, "{from}");
        fs::write(
            dir.path().join("baseline-embedding.md"),
            SEMVER_EMBEDDING.replace(from, to),
        )
        .unwrap();
        let (output, calls) = run(&dir, "make", &["--silent", "semver-check"], "");
        assert!(!output.status.success(), "accepted {from:?} -> {to:?}");
        assert!(
            !calls.iter().any(|call| call.starts_with("check ")
                || call.starts_with("semver-checks --release-type")),
            "{from:?}"
        );
        assert_eq!(fs::read_dir(dir.path().join("tmp")).unwrap().count(), 0);
    }
    fs::write(dir.path().join("baseline-embedding.md"), SEMVER_EMBEDDING).unwrap();

    for fault in ["break", "missing-rev", "not-on-main", "old-tool"] {
        let (output, calls) = run(&dir, "make", &["--silent", "semver-check"], fault);
        assert!(!output.status.success(), "gate accepted {fault}");
        if fault != "break" {
            assert!(semver_comparisons(&calls).is_empty(), "{fault}");
        }
    }

    for baseline in [
        "",
        "rev=\n",
        "rev=main\n",
        "rev=v0.9.0-rc.1\n",
        "rev=abc123\n",
        &format!("rev={SEMVER_BASELINE}\nrev={SEMVER_BASELINE}\n"),
    ] {
        write_semver_baseline(&dir, baseline);
        let (output, calls) = run(&dir, "make", &["--silent", "semver-check"], "");
        assert!(!output.status.success(), "accepted baseline {baseline:?}");
        assert_eq!(calls, ["semver-checks --version"], "{baseline:?}");
    }
}

#[test]
fn semver_self_test_fails_closed_unless_the_removed_method_is_reported() {
    let dir = semver_fixture();
    let (output, calls) = run(&dir, "make", &["--silent", "semver-self-test"], "");
    success(&output);
    let comparisons = semver_comparisons(&calls);
    assert_eq!(comparisons.len(), 1);
    assert!(comparisons[0].contains(" --release-type patch "));
    assert_eq!(fs::read_dir(dir.path().join("tmp")).unwrap().count(), 0);

    for fault in ["inert", "build", "break"] {
        let (output, _) = run(&dir, "make", &["--silent", "semver-self-test"], fault);
        assert!(!output.status.success(), "self-test accepted {fault}");
        assert_eq!(fs::read_dir(dir.path().join("tmp")).unwrap().count(), 0);
    }

    // A release candidate still moves to the next minor line.
    write_semver_manifest(&dir, "0.9.0-rc.1", "0.10.0");
    let (output, _) = run(&dir, "make", &["--silent", "semver-self-test"], "");
    success(&output);

    // An internal requirement off the workspace version cannot be moved.
    write_semver_manifest(&dir, "0.8.5", "0.9.0");
    let manifest = dir.path().join("tree/Cargo.toml");
    let text = fs::read_to_string(&manifest).unwrap();
    fs::write(
        &manifest,
        text.replace(
            "\"crates/telltale-schema\", version = \"=0.8.5\"",
            "\"crates/telltale-schema\", version = \"=0.8.4\"",
        ),
    )
    .unwrap();
    let (output, calls) = run(&dir, "make", &["--silent", "semver-self-test"], "");
    assert!(
        !output.status.success(),
        "self-test moved a stale requirement"
    );
    assert!(semver_comparisons(&calls).is_empty());

    write_semver_manifest(&dir, "0.8.5", "0.9.0");
    fs::write(
        dir.path().join("tree/crates/telltale/src/lib.rs"),
        "impl Pipeline {}\n",
    )
    .unwrap();
    let (output, calls) = run(&dir, "make", &["--silent", "semver-self-test"], "");
    assert!(
        !output.status.success(),
        "self-test ran without its probe method"
    );
    assert!(semver_comparisons(&calls).is_empty());

    for args in [
        ["scripts/semver-check", "--unknown"].as_slice(),
        ["scripts/semver-check", "--self-test", "extra"].as_slice(),
    ] {
        let (output, calls) = run(&dir, "sh", args, "");
        assert_eq!(output.status.code(), Some(2));
        assert!(calls.is_empty());
    }
}

const PUBLICATION_ORDER: &str = "telltale-schema telltale-rules telltale-discover telltale-sources telltale-detect telltale-core telltale-cli";

/// The fake `cargo package` fails if its target already holds a staged build,
/// as a reused same-version target would, and `cargo publish` requires the
/// staged build from the same run.
fn publish_dry_run_fixture() -> TempDir {
    let dir = fixture();
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    write_executable(
        &dir.path().join("scripts/publish-dry-run"),
        &fs::read(root.join("scripts/publish-dry-run")).unwrap(),
    );
    fs::write(
        dir.path().join("scripts/version-consistency-check"),
        "import os, sys\nwith open(os.environ['RECORD'], 'a') as record:\n    \
         record.write('order ' + ' '.join(sys.argv[1:]) + '\\n')\n",
    )
    .unwrap();
    write_executable(
        &dir.path().join("bin/cargo"),
        br#"#!/bin/sh
set -eu
printf '%s\n' "$* target=${CARGO_TARGET_DIR-unset} build=${CARGO_BUILD_BUILD_DIR-unset}" >> "$RECORD"
staged="$CARGO_TARGET_DIR/package/staged"
built="$CARGO_BUILD_BUILD_DIR/staged"
case $1 in
    package)
        if test -e "$staged" || test -e "$built"; then echo 'reused a staged build' >&2; exit 1; fi
        mkdir -p "$CARGO_TARGET_DIR/package" "$CARGO_BUILD_BUILD_DIR"
        touch "$staged" "$built"
        case ${FAULT:-} in
            package) exit 1 ;;
            term) kill -TERM "$PPID" ;;
        esac
        ;;
    publish) test -e "$staged" && test -e "$built" ;;
    *) exit 1 ;;
esac
"#,
    );
    for warm in ["warm/package", "warm-build"] {
        let warm = dir.path().join(warm);
        fs::create_dir_all(&warm).unwrap();
        fs::write(warm.join("staged"), "").unwrap();
    }
    dir
}

fn publish_dry_run(dir: &TempDir, fault: &str) -> (Output, Vec<String>) {
    let record = dir.path().join("record");
    fs::write(&record, "").unwrap();
    let output = Command::new("make")
        .args([
            "--silent",
            "CARGO_LOCKED=--locked",
            "package-publish-dry-run",
        ])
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
        .env("TMPDIR", dir.path().join("tmp"))
        // A caller's warm target and build directory hold a staged build and
        // must not be used.
        .env("CARGO_TARGET_DIR", dir.path().join("warm"))
        .env("CARGO_BUILD_BUILD_DIR", dir.path().join("warm-build"))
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

/// The `(target, build)` directories a fake cargo call recorded.
fn cargo_dirs(call: &str) -> (&str, &str) {
    let (_, dirs) = call.rsplit_once(" target=").unwrap();
    dirs.split_once(" build=").unwrap()
}

#[test]
fn publish_dry_run_uses_a_fresh_target_per_run_and_never_uploads() {
    let dir = publish_dry_run_fixture();
    let packages = PUBLICATION_ORDER
        .split(' ')
        .map(|package| format!("-p {package}"))
        .collect::<Vec<_>>()
        .join(" ");
    let tmp = dir.path().join("tmp").canonicalize().unwrap();
    let mut targets = Vec::new();
    for _ in 0..2 {
        let (output, calls) = publish_dry_run(&dir, "");
        success(&output);
        assert_eq!(calls.len(), 3, "{calls:?}");
        assert_eq!(
            calls[0],
            format!("order --check-publication-order {PUBLICATION_ORDER}")
        );
        let (target, build) = cargo_dirs(&calls[1]);
        assert_eq!(
            calls[1],
            format!("package --locked {packages} target={target} build={build}")
        );
        assert_eq!(
            calls[2],
            format!(
                "publish --locked --dry-run --no-verify {packages} target={target} build={build}"
            )
        );
        let work = Path::new(target).parent().unwrap();
        assert_eq!(work.parent().unwrap(), tmp);
        assert_eq!(Path::new(build).parent().unwrap(), work);
        assert!(!work.exists());
        targets.push(target.to_owned());
    }
    assert_ne!(targets[0], targets[1]);
    assert_eq!(fs::read_dir(&tmp).unwrap().count(), 0);

    // A relative TMPDIR outside the repository still names an absolute,
    // removed directory although the script runs from the repository.
    let outside = dir.path().join("outside");
    fs::create_dir_all(outside.join("relative-tmp")).unwrap();
    fs::write(dir.path().join("record"), "").unwrap();
    let output = Command::new("sh")
        .args(["../scripts/publish-dry-run", "--locked", "telltale-core"])
        .current_dir(&outside)
        .env(
            "PATH",
            format!(
                "{}:{}",
                dir.path().join("bin").display(),
                std::env::var("PATH").unwrap()
            ),
        )
        .env("RECORD", dir.path().join("record"))
        .env("TMPDIR", "relative-tmp")
        .output()
        .unwrap();
    success(&output);
    let record = fs::read_to_string(dir.path().join("record")).unwrap();
    let calls = record.lines().collect::<Vec<_>>();
    assert_eq!(calls.len(), 2, "{calls:?}");
    let (target, build) = cargo_dirs(calls[0]);
    assert_eq!(cargo_dirs(calls[1]), (target, build));
    let relative = outside.join("relative-tmp").canonicalize().unwrap();
    assert!(Path::new(target).is_absolute() && Path::new(target).starts_with(&relative));
    assert!(Path::new(build).starts_with(&relative));
    assert_eq!(fs::read_dir(&relative).unwrap().count(), 0);
    assert!(!dir.path().join("relative-tmp").exists());

    for fault in ["package", "term"] {
        let (output, calls) = publish_dry_run(&dir, fault);
        assert!(!output.status.success(), "accepted {fault}");
        assert!(
            !calls.iter().any(|call| call.starts_with("publish ")),
            "{fault}: published after a failed package step"
        );
        assert_eq!(fs::read_dir(dir.path().join("tmp")).unwrap().count(), 0);
    }

    for args in [
        vec![],
        vec!["--locked"],
        vec!["telltale-core", "--all"],
        vec!["telltale-core;true"],
        vec!["telltale-core\ntelltale-x"],
        vec!["telltale-core\n"],
        vec!["telltale-"],
        vec!["telltale-Core"],
    ] {
        let mut argv = vec!["scripts/publish-dry-run"];
        argv.extend(args);
        let (output, calls) = run(&dir, "sh", &argv, "");
        assert_eq!(output.status.code(), Some(2), "{argv:?}");
        assert!(calls.is_empty(), "{argv:?}");
    }
}
