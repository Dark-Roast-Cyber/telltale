use super::*;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::fs::symlink;

/// Installs an executable stand-in through a child process, so this process
/// never holds a writable descriptor for it. A child forked by another test
/// thread would inherit such a descriptor and keep it until its own exec, and
/// running the stand-in in that window fails with `ETXTBSY`.
#[cfg(unix)]
fn write_executable(path: &Path, body: &str) {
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
        .write_all(body.as_bytes())
        .expect("send executable body");
    assert!(
        writer.wait().expect("wait for executable writer").success(),
        "install {}",
        path.display()
    );
}

const HOST_ONLY_REPO_PATHS: &[&str] = &[
    "AGENTS.md",
    "CLAUDE.md",
    ".agents/",
    ".claude/",
    "PLAN.md",
    "VISION.md",
    "IDEAS.md",
    "DETECTION-IDEAS.md",
    "docs/internal/",
    "docs/CHANGELOG.md",
    "docs/research-urls.md",
    "docs/siem-logging.md",
    "docs/splunk-content.md",
    "skills/",
    ".ai/",
    "tasks/",
    ".opencode/",
    "logs/",
    "state/",
    "artifacts/",
    "scripts/ralph",
    "scripts/inspiration/",
    "runtime/ralph/",
    "config/examples/splunk-",
    "openspec/",
];

#[cfg(unix)]
fn release_fixture_make_command() -> Command {
    let mut command = Command::new("make");
    for name in [
        "PUBLIC_RELEASE_BRANCH",
        "PUBLIC_RELEASE_TAG",
        "PUBLIC_RELEASE_UPSTREAM",
        "PUBLIC_RELEASE_REMOTE",
        "RELEASE_ARTIFACT_DIR",
        "CARGO_LOCKED",
    ] {
        command.env_remove(name);
    }
    command
}

#[cfg(unix)]
fn configure_git_user(repo: &Path) {
    git_expect(
        repo,
        &["config", "user.email", "telltale-test@example.invalid"],
    );
    git_expect(repo, &["config", "user.name", "Telltale Test"]);
}

#[cfg(unix)]
fn git_expect(repo: &Path, args: &[&str]) {
    let output = Command::new("git")
        .args(args)
        .current_dir(repo)
        .output()
        .expect("git command");
    assert!(
        output.status.success(),
        "git {args:?} failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(unix)]
const RELEASE_COMPANION_MEMBERS: &[&str] = &[
    "LICENSE",
    "README.md",
    "config/examples/telltale-outputs.yaml",
    "config/examples/telltale-scan.service",
    "config/examples/telltale-scan.timer",
    "config/examples/telltale-scan-task.xml",
    "config/examples/elastic-telltale-index-template.json",
    "config/examples/elastic-telltale-role.json",
];

#[cfg(unix)]
fn write_release_payload(payload: &Path, readme: &str) {
    fs::create_dir_all(payload.join("config/examples")).expect("create release payload");
    for (path, body) in [
        ("telltale", "binary\n"),
        ("LICENSE", "Apache-2.0\n"),
        ("README.md", readme),
        ("config/examples/telltale-outputs.yaml", "outputs: {}\n"),
        ("config/examples/telltale-scan.service", "[Service]\n"),
        ("config/examples/telltale-scan.timer", "[Timer]\n"),
        ("config/examples/telltale-scan-task.xml", "<Task/>\n"),
        (
            "config/examples/elastic-telltale-index-template.json",
            "{}\n",
        ),
        ("config/examples/elastic-telltale-role.json", "{}\n"),
    ] {
        fs::write(payload.join(path), body).expect("write release payload member");
    }
    fs::set_permissions(
        payload.join("telltale"),
        std::fs::Permissions::from_mode(0o755),
    )
    .expect("canonical binary mode");
}

// These release-tooling tests invoke the Unix-only Makefile and shell tools.
#[cfg(unix)]
#[test]
fn release_context_check_rejects_empty_public_config() {
    let temp = tempdir().expect("tempdir");
    let repo = temp.path();

    let init = Command::new("git")
        .args(["init", "--quiet", "--initial-branch=main"])
        .current_dir(repo)
        .output()
        .expect("git init");
    assert!(
        init.status.success(),
        "git init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let remote = "git@github.com:Dark-Roast-Cyber/telltale.git";
    let remote_add = Command::new("git")
        .args(["remote", "add", "origin", remote])
        .current_dir(repo)
        .output()
        .expect("git remote add");
    assert!(
        remote_add.status.success(),
        "git remote add failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let makefile = Path::new(env!("CARGO_MANIFEST_DIR")).join("Makefile");
    let output = release_fixture_make_command()
        .arg("--silent")
        .arg("-f")
        .arg(makefile)
        .args([
            "release-context-check",
            "PUBLIC_RELEASE_BRANCH=",
            "PUBLIC_RELEASE_REMOTE=git@github.com:Dark-Roast-Cyber/telltale.git",
        ])
        .current_dir(repo)
        .env("MAKEFLAGS", "")
        .output()
        .expect("make release-context-check");

    assert!(
        !output.status.success(),
        "release-context-check should fail when PUBLIC_RELEASE_BRANCH is empty"
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("PUBLIC_RELEASE_BRANCH must be set."),
        "unexpected output: {combined}"
    );

    let output = release_fixture_make_command()
        .arg("--silent")
        .arg("-f")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("Makefile"))
        .args([
            "release-context-check",
            "PUBLIC_RELEASE_BRANCH=main",
            "PUBLIC_RELEASE_REMOTE=",
        ])
        .current_dir(repo)
        .env("MAKEFLAGS", "")
        .output()
        .expect("make release-context-check");

    assert!(
        !output.status.success(),
        "release-context-check should fail when PUBLIC_RELEASE_REMOTE is empty"
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("PUBLIC_RELEASE_REMOTE must be set."),
        "unexpected output: {combined}"
    );
}

#[cfg(unix)]
#[test]
fn public_push_review_summarizes_repo_and_staged_context() {
    let temp = tempdir().expect("tempdir");
    let repo = temp.path();

    let init = Command::new("git")
        .args(["init", "--quiet", "--initial-branch=main"])
        .current_dir(repo)
        .output()
        .expect("git init");
    assert!(
        init.status.success(),
        "git init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    configure_git_user(repo);
    git_expect(
        repo,
        &[
            "remote",
            "add",
            "origin",
            "git@github.com:Dark-Roast-Cyber/telltale.git",
        ],
    );

    fs::write(repo.join("tracked.txt"), "initial\n").expect("write tracked file");
    git_expect(repo, &["add", "tracked.txt"]);
    git_expect(repo, &["commit", "--quiet", "-m", "Initial commit"]);

    fs::write(repo.join("tracked.txt"), "modified\n").expect("modify tracked file");
    fs::write(repo.join("staged.txt"), "public\n").expect("write staged file");
    git_expect(repo, &["add", "staged.txt"]);

    let makefile = Path::new(env!("CARGO_MANIFEST_DIR")).join("Makefile");
    let output = release_fixture_make_command()
        .arg("--silent")
        .arg("-f")
        .arg(makefile)
        .arg("public-push-review")
        .current_dir(repo)
        .env("MAKEFLAGS", "")
        .output()
        .expect("make public-push-review");

    assert!(
        output.status.success(),
        "public-push-review failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("stdout must be UTF-8");
    assert!(
        stdout.contains("Public branch: main"),
        "missing branch summary: {stdout}"
    );
    assert!(
        stdout.contains("Origin fetch: git@github.com:Dark-Roast-Cyber/telltale.git"),
        "missing fetch remote: {stdout}"
    );
    assert!(
        stdout.contains("Origin push: git@github.com:Dark-Roast-Cyber/telltale.git"),
        "missing push remote: {stdout}"
    );
    assert!(
        stdout.contains("Working tree status:") && stdout.contains(" M tracked.txt"),
        "missing dirty status: {stdout}"
    );
    assert!(
        stdout.contains("Staged paths:") && stdout.contains("staged.txt"),
        "missing staged path summary: {stdout}"
    );
    assert!(
        stdout.contains("make release-preflight"),
        "missing public push reminder: {stdout}"
    );
}

#[cfg(unix)]
#[test]
fn release_context_check_reports_sync_and_rejects_staged_paths_and_behind_head() {
    let temp = tempdir().expect("tempdir");
    let bare = temp.path().join("origin.git");
    let repo = temp.path().join("work");
    let peer = temp.path().join("peer");

    let init_bare = Command::new("git")
        .args(["init", "--bare", "--quiet", "--initial-branch=main"])
        .arg(&bare)
        .output()
        .expect("git init bare");
    assert!(
        init_bare.status.success(),
        "git init bare failed: {}",
        String::from_utf8_lossy(&init_bare.stderr)
    );

    let clone = Command::new("git")
        .args(["clone", "--quiet"])
        .arg(&bare)
        .arg(&repo)
        .output()
        .expect("git clone");
    assert!(
        clone.status.success(),
        "git clone failed: {}",
        String::from_utf8_lossy(&clone.stderr)
    );
    configure_git_user(&repo);
    fs::write(repo.join("public.txt"), "initial public content\n").expect("write initial");
    git_expect(&repo, &["add", "public.txt"]);
    git_expect(
        &repo,
        &["commit", "--quiet", "-m", "Initial public content"],
    );
    git_expect(&repo, &["push", "--quiet", "-u", "origin", "main"]);

    let makefile = Path::new(env!("CARGO_MANIFEST_DIR")).join("Makefile");
    let output = release_fixture_make_command()
        .arg("--silent")
        .arg("-f")
        .arg(&makefile)
        .arg("release-context-check")
        .arg(format!("PUBLIC_RELEASE_REMOTE={}", bare.to_string_lossy()))
        .current_dir(&repo)
        .env("MAKEFLAGS", "")
        .output()
        .expect("make release-context-check");
    assert!(
        output.status.success(),
        "release-context-check failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("origin/main matches HEAD"),
        "unexpected output: {stdout}"
    );
    assert!(
        stdout.contains("Staged paths: none"),
        "missing staged paths summary: {stdout}"
    );

    fs::write(repo.join("staged.txt"), "public release note\n").expect("write staged fixture");
    git_expect(&repo, &["add", "staged.txt"]);
    let output = release_fixture_make_command()
        .arg("--silent")
        .arg("-f")
        .arg(&makefile)
        .arg("release-context-check")
        .arg(format!("PUBLIC_RELEASE_REMOTE={}", bare.to_string_lossy()))
        .current_dir(&repo)
        .env("MAKEFLAGS", "")
        .output()
        .expect("make release-context-check");
    assert!(
        !output.status.success(),
        "release-context-check should fail when working tree has staged files"
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("staged.txt"),
        "missing staged path in output: {combined}"
    );
    git_expect(&repo, &["rm", "--quiet", "--cached", "staged.txt"]);
    fs::remove_file(repo.join("staged.txt")).expect("remove staged fixture");

    let clone_peer = Command::new("git")
        .args(["clone", "--quiet"])
        .arg(&bare)
        .arg(&peer)
        .output()
        .expect("git clone peer");
    assert!(
        clone_peer.status.success(),
        "git clone peer failed: {}",
        String::from_utf8_lossy(&clone_peer.stderr)
    );
    configure_git_user(&peer);
    fs::write(peer.join("public.txt"), "remote public content\n").expect("write peer");
    git_expect(&peer, &["commit", "--quiet", "-am", "Remote public update"]);
    git_expect(&peer, &["push", "--quiet"]);
    git_expect(&repo, &["fetch", "--quiet", "origin", "main"]);

    let output = release_fixture_make_command()
        .arg("--silent")
        .arg("-f")
        .arg(&makefile)
        .arg("release-context-check")
        .arg(format!("PUBLIC_RELEASE_REMOTE={}", bare.to_string_lossy()))
        .current_dir(&repo)
        .env("MAKEFLAGS", "")
        .output()
        .expect("make release-context-check");
    assert!(
        !output.status.success(),
        "release-context-check should fail when HEAD is behind"
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("HEAD is behind origin/main by 1 commit(s)"),
        "unexpected output: {combined}"
    );
}

#[cfg(unix)]
#[test]
fn release_tag_review_matches_package_version_and_rejects_mismatch() {
    let temp = tempdir().expect("tempdir");
    let repo = temp.path();
    fs::create_dir(repo.join("src")).expect("create src");
    fs::write(
        repo.join("Cargo.toml"),
        r#"[workspace.package]
version = "1.2.3"

[package]
name = "tag-review-fixture"
version.workspace = true
edition = "2021"
"#,
    )
    .expect("write Cargo.toml");
    fs::write(repo.join("src").join("lib.rs"), "pub fn fixture() {}\n").expect("write lib.rs");
    fs::create_dir(repo.join("scripts")).expect("scripts directory");
    fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/version-consistency-check"),
        repo.join("scripts/version-consistency-check"),
    )
    .expect("copy authoritative version gate");
    let lock = Command::new(env!("CARGO"))
        .args(["generate-lockfile", "--offline"])
        .current_dir(repo)
        .output()
        .expect("generate fixture lockfile");
    assert!(
        lock.status.success(),
        "{}",
        String::from_utf8_lossy(&lock.stderr)
    );

    let init = Command::new("git")
        .args(["init", "--quiet", "--initial-branch=main"])
        .current_dir(repo)
        .output()
        .expect("git init");
    assert!(
        init.status.success(),
        "git init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    configure_git_user(repo);
    git_expect(repo, &["add", "Cargo.toml", "src/lib.rs"]);
    git_expect(repo, &["commit", "--quiet", "-m", "Initial fixture"]);

    git_expect(repo, &["tag", "-m", "prior stable fixture", "v1.2.2"]);

    let makefile = Path::new(env!("CARGO_MANIFEST_DIR")).join("Makefile");
    let output = release_fixture_make_command()
        .arg("--silent")
        .arg("-f")
        .arg(&makefile)
        .arg("release-tag-review")
        .current_dir(repo)
        .env("MAKEFLAGS", "")
        .output()
        .expect("make release-tag-review");
    assert!(
        output.status.success(),
        "release-tag-review failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("Public release tag: v1.2.3"),
        "unexpected output: {}",
        String::from_utf8_lossy(&output.stdout)
    );

    let output = release_fixture_make_command()
        .arg("--silent")
        .arg("-f")
        .arg(&makefile)
        .arg("release-tag-review")
        .arg("PUBLIC_RELEASE_TAG=v1.2.4")
        .current_dir(repo)
        .env("MAKEFLAGS", "")
        .output()
        .expect("make release-tag-review mismatch");
    assert!(
        !output.status.success(),
        "release-tag-review should fail when PUBLIC_RELEASE_TAG mismatches package version"
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("tag v1.2.4 does not match package 1.2.3"),
        "unexpected output: {combined}"
    );

    git_expect(repo, &["tag", "-m", "v1.2.3", "v1.2.3"]);
    let output = release_fixture_make_command()
        .arg("--silent")
        .arg("-f")
        .arg(&makefile)
        .arg("release-tag-review")
        .current_dir(repo)
        .env("MAKEFLAGS", "")
        .output()
        .expect("make release-tag-review existing tag");
    assert!(
        !output.status.success(),
        "release-tag-review should fail when the release tag already exists"
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("Public release tag v1.2.3 already exists locally."),
        "unexpected output: {combined}"
    );
}

#[cfg(unix)]
#[test]
fn release_crate_manifest_excludes_host_only_release_material() {
    let makefile = Path::new(env!("CARGO_MANIFEST_DIR")).join("Makefile");
    let output = release_fixture_make_command()
        .arg("--silent")
        .arg("-f")
        .arg(&makefile)
        .arg("CARGO_LOCKED=--locked")
        .arg("release-crate-manifest")
        .env("MAKEFLAGS", "")
        .output()
        .expect("make release-crate-manifest");

    assert!(
        output.status.success(),
        "release-crate-manifest failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let package_paths = stdout.lines().collect::<Vec<_>>();
    assert!(
        package_paths.contains(&"README.md"),
        "package manifest should list public source content"
    );

    let host_only = package_paths
        .iter()
        .filter(|path| is_host_only_repo_path(Path::new(path)))
        .collect::<Vec<_>>();
    assert!(
        host_only.is_empty(),
        "Cargo package must not include host-only release material: {host_only:?}"
    );

    let preflight = release_fixture_make_command()
        .arg("--dry-run")
        .arg("--no-print-directory")
        .arg("-f")
        .arg(&makefile)
        .arg("CARGO_LOCKED=--locked")
        .arg("release-preflight")
        .env("MAKEFLAGS", "")
        .output()
        .expect("make release-preflight dry run");
    assert!(
        preflight.status.success(),
        "release-preflight dry run failed: {}",
        String::from_utf8_lossy(&preflight.stderr)
    );
    let preflight_stdout = String::from_utf8_lossy(&preflight.stdout);
    let manifest_pos = preflight_stdout
        .find("cargo package --locked --list --allow-dirty")
        .expect("release-preflight should review Cargo package contents");
    let tag_pos = preflight_stdout
        .find("python3 scripts/version-consistency-check --pre-tag")
        .expect("release-preflight should review the public release tag");
    let fmt_pos = preflight_stdout
        .find("cargo fmt --all --check")
        .expect("release-preflight should still run format checks");
    let public_docs_pos = preflight_stdout
        .find("cargo test --locked --quiet --test cli release_public_boundary::")
        .expect("release-preflight should run focused public boundary checks");
    let package_verify_pos = preflight_stdout
        .find("scripts/package-verify")
        .expect("release-preflight should run normalized package verification");
    let artifact_manifest_pos = preflight_stdout
        .find("python3 scripts/release-artifact-manifest")
        .expect("release-preflight should include optional downloaded artifact validation");
    assert!(
        tag_pos < manifest_pos,
        "release-preflight should review the public release tag before package contents: {preflight_stdout}"
    );
    assert!(
        manifest_pos < fmt_pos,
        "release-preflight should review Cargo package contents before expensive checks: {preflight_stdout}"
    );
    assert!(
        manifest_pos < package_verify_pos,
        "release-preflight should run package verification after the manifest check: {preflight_stdout}"
    );
    assert!(
        package_verify_pos < artifact_manifest_pos,
        "release-preflight should validate downloaded artifacts after package verification: {preflight_stdout}"
    );
    assert!(
        public_docs_pos < fmt_pos,
        "release-preflight should run focused public boundary checks before expensive checks: {preflight_stdout}"
    );
}

#[cfg(unix)]
#[test]
fn release_artifact_manifest_accepts_workflow_shaped_bundles_and_rejects_extra_entries() {
    let temp = tempdir().expect("tempdir");
    let artifacts = temp.path().join("artifacts");
    let good_payload = temp.path().join("good-payload");
    let bad_payload = temp.path().join("bad-payload");
    fs::create_dir_all(&artifacts).expect("create artifacts");
    write_release_payload(&good_payload, "# quick start\n");
    fs::create_dir_all(bad_payload.join("logs")).expect("create bad payload logs");
    fs::write(bad_payload.join("telltale.exe"), "binary\n").expect("write bad telltale.exe");
    fs::write(bad_payload.join("unexpected.exe"), "binary\n").expect("write unexpected executable");
    fs::write(
        bad_payload.join("logs").join("unexpected-events.jsonl"),
        "{\"event_type\":\"activity\"}\n",
    )
    .expect("write bad log");

    // The old recursive bundle glob shape creates directory entries. Keep a
    // regression for that rejected shape beside the explicit-file ZIP below.
    fs::write(good_payload.join("telltale.exe"), "binary\n").expect("write Windows binary");
    fs::set_permissions(
        good_payload.join("telltale.exe"),
        std::fs::Permissions::from_mode(0o755),
    )
    .expect("canonical Windows binary mode");
    let directory_artifacts = temp.path().join("directory-artifacts");
    fs::create_dir_all(&directory_artifacts).expect("create directory-entry artifacts");
    let directory_zip = directory_artifacts.join("telltale-v0.1.0-x86_64-pc-windows-msvc.zip");
    let recursive_zip = Command::new("zip")
        .args(["-q", "-r"])
        .arg(&directory_zip)
        .args(["telltale.exe", "LICENSE", "README.md", "config"])
        .current_dir(&good_payload)
        .output()
        .expect("recursive workflow-shaped zip");
    assert!(recursive_zip.status.success());
    let directory_sums = Command::new("sha256sum")
        .arg(directory_zip.file_name().unwrap())
        .current_dir(&directory_artifacts)
        .output()
        .expect("directory-entry checksum");
    assert!(directory_sums.status.success());
    fs::write(
        directory_artifacts.join("SHA256SUMS"),
        directory_sums.stdout,
    )
    .expect("directory-entry sums");
    let rejected = Command::new("python3")
        .arg("scripts/release-artifact-manifest")
        .env("RELEASE_ARTIFACT_DIR", &directory_artifacts)
        .output()
        .expect("directory-entry manifest check");
    assert!(!rejected.status.success());
    assert!(
        format!(
            "{}{}",
            String::from_utf8_lossy(&rejected.stdout),
            String::from_utf8_lossy(&rejected.stderr)
        )
        .contains("non-regular or link member")
    );

    let good_archive = artifacts.join("telltale-v0.1.0-x86_64-unknown-linux-gnu.tar.gz");
    let tar = Command::new("tar")
        .arg("-czf")
        .arg(&good_archive)
        .arg("-C")
        .arg(&good_payload)
        .arg("telltale")
        .args(RELEASE_COMPANION_MEMBERS)
        .output()
        .expect("tar good archive");
    assert!(
        tar.status.success(),
        "tar good archive failed: {}",
        String::from_utf8_lossy(&tar.stderr)
    );
    let initial_checksums = Command::new("sha256sum")
        .arg(good_archive.file_name().unwrap())
        .current_dir(&artifacts)
        .output()
        .expect("initial checksum");
    assert!(initial_checksums.status.success());
    fs::write(artifacts.join("SHA256SUMS"), initial_checksums.stdout).expect("initial sums");
    let makefile = Path::new(env!("CARGO_MANIFEST_DIR")).join("Makefile");
    let output = release_fixture_make_command()
        .arg("--silent")
        .arg("-f")
        .arg(&makefile)
        .arg("release-artifact-manifest")
        .arg(format!(
            "RELEASE_ARTIFACT_DIR={}",
            artifacts.to_string_lossy()
        ))
        .env("MAKEFLAGS", "")
        .output()
        .expect("make release-artifact-manifest");
    assert!(
        output.status.success(),
        "release-artifact-manifest failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Archive:"),
        "missing archive header: {stdout}"
    );
    assert!(
        stdout.contains("  telltale"),
        "missing primary binary entry: {stdout}"
    );
    fs::write(good_payload.join("telltale.exe"), "binary\n").expect("write telltale.exe");
    let good_zip = artifacts.join("telltale-v0.1.0-x86_64-pc-windows-msvc.zip");
    let zip = Command::new("zip")
        .arg("-q")
        .arg(&good_zip)
        .arg("telltale.exe")
        .args(RELEASE_COMPANION_MEMBERS)
        .current_dir(&good_payload)
        .output()
        .expect("zip good archive");
    assert!(
        zip.status.success(),
        "zip good archive failed: {}",
        String::from_utf8_lossy(&zip.stderr)
    );
    let checksums = Command::new("sha256sum")
        .arg(good_archive.file_name().expect("tar archive file name"))
        .arg(good_zip.file_name().expect("zip archive file name"))
        .current_dir(&artifacts)
        .output()
        .expect("sha256sum release archives");
    assert!(
        checksums.status.success(),
        "sha256sum failed: {}",
        String::from_utf8_lossy(&checksums.stderr)
    );
    fs::write(artifacts.join("SHA256SUMS"), &checksums.stdout).expect("write SHA256SUMS");

    let output = release_fixture_make_command()
        .arg("--silent")
        .arg("-f")
        .arg(&makefile)
        .arg("release-artifact-manifest")
        .arg(format!(
            "RELEASE_ARTIFACT_DIR={}",
            artifacts.to_string_lossy()
        ))
        .env("MAKEFLAGS", "")
        .output()
        .expect("make release-artifact-manifest");
    assert!(
        output.status.success(),
        "release-artifact-manifest failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(good_archive.to_string_lossy().as_ref()),
        "missing tar archive header: {stdout}"
    );
    assert!(
        stdout.contains(good_zip.to_string_lossy().as_ref()),
        "missing zip archive header: {stdout}"
    );
    assert!(
        stdout.contains("  telltale.exe"),
        "missing primary Windows binary entry: {stdout}"
    );
    assert!(
        stdout.contains("telltale-v0.1.0-x86_64-unknown-linux-gnu.tar.gz: OK"),
        "missing tar checksum verification: {stdout}"
    );
    assert!(
        stdout.contains("telltale-v0.1.0-x86_64-pc-windows-msvc.zip: OK"),
        "missing zip checksum verification: {stdout}"
    );

    let missing_sbom = release_fixture_make_command()
        .args(["--silent", "-f"])
        .arg(&makefile)
        .arg("release-artifact-manifest")
        .arg(format!("RELEASE_ARTIFACT_DIR={}", artifacts.display()))
        .env("REQUIRE_SBOM", "1")
        .env("MAKEFLAGS", "")
        .output()
        .expect("manifest without required SBOM");
    assert!(!missing_sbom.status.success());
    assert!(
        String::from_utf8_lossy(&missing_sbom.stderr)
            .contains("telltale-sbom.cdx.json is required when REQUIRE_SBOM is enabled")
    );

    fs::write(
        artifacts.join("telltale-sbom.cdx.json"),
        r#"{
  "bomFormat": "CycloneDX",
  "components": [{"bom-ref": "pkg:cargo/synthetic@1.0.0"}],
  "dependencies": [],
  "metadata": {},
  "serialNumber": "urn:uuid:00000000-0000-0000-0000-000000000001",
  "specVersion": "1.6",
  "version": 1
}
"#,
    )
    .expect("write synthetic SBOM");
    let sbom_checksums = Command::new("sha256sum")
        .args([
            good_archive.file_name().unwrap().to_str().unwrap(),
            good_zip.file_name().unwrap().to_str().unwrap(),
            "telltale-sbom.cdx.json",
        ])
        .current_dir(&artifacts)
        .output()
        .expect("SBOM checksum");
    assert!(sbom_checksums.status.success());
    fs::write(artifacts.join("SHA256SUMS"), sbom_checksums.stdout).expect("write SBOM checksums");
    let output = release_fixture_make_command()
        .arg("--silent")
        .arg("-f")
        .arg(&makefile)
        .arg("release-artifact-manifest")
        .arg(format!(
            "RELEASE_ARTIFACT_DIR={}",
            artifacts.to_string_lossy()
        ))
        .env("REQUIRE_SBOM", "1")
        .env("MAKEFLAGS", "")
        .output()
        .expect("make release-artifact-manifest with SBOM");
    assert!(
        output.status.success(),
        "release-artifact-manifest should accept a canonical SBOM: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("SBOM:"),
        "manifest output should report the SBOM: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    fs::remove_file(artifacts.join("telltale-sbom.cdx.json")).expect("remove synthetic SBOM");

    fs::write(
        artifacts.join("SHA256SUMS"),
        "0000000000000000000000000000000000000000000000000000000000000000  stale.zip\n",
    )
    .expect("write stale SHA256SUMS");
    let output = release_fixture_make_command()
        .arg("--silent")
        .arg("-f")
        .arg(&makefile)
        .arg("release-artifact-manifest")
        .arg(format!(
            "RELEASE_ARTIFACT_DIR={}",
            artifacts.to_string_lossy()
        ))
        .env("MAKEFLAGS", "")
        .output()
        .expect("make release-artifact-manifest");
    assert!(
        !output.status.success(),
        "release-artifact-manifest should reject stale checksum manifests"
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("SHA256SUMS entries must match release archives"),
        "unexpected output: {combined}"
    );

    fs::remove_file(&good_archive).expect("remove good archive");
    fs::remove_file(&good_zip).expect("remove good zip");
    fs::remove_file(artifacts.join("SHA256SUMS")).expect("remove stale SHA256SUMS");
    let bad_archive = artifacts.join("telltale-v0.1.0-with-log.zip");
    let zip = Command::new("zip")
        .arg("-q")
        .arg(&bad_archive)
        .arg("telltale.exe")
        .arg("unexpected.exe")
        .arg("logs/unexpected-events.jsonl")
        .current_dir(&bad_payload)
        .output()
        .expect("zip bad archive");
    assert!(
        zip.status.success(),
        "zip bad archive failed: {}",
        String::from_utf8_lossy(&zip.stderr)
    );
    let bad_checksum = Command::new("sha256sum")
        .arg(bad_archive.file_name().unwrap())
        .current_dir(&artifacts)
        .output()
        .expect("bad archive checksum");
    assert!(bad_checksum.status.success());
    fs::write(artifacts.join("SHA256SUMS"), bad_checksum.stdout).expect("bad sums");
    let output = release_fixture_make_command()
        .arg("--silent")
        .arg("-f")
        .arg(&makefile)
        .arg("release-artifact-manifest")
        .arg(format!(
            "RELEASE_ARTIFACT_DIR={}",
            artifacts.to_string_lossy()
        ))
        .env("MAKEFLAGS", "")
        .output()
        .expect("make release-artifact-manifest");
    assert!(
        !output.status.success(),
        "release-artifact-manifest should reject archives with extra entries"
    );
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("does not match the exact canonical bundle"),
        "unexpected output: {combined}"
    );
}

#[cfg(unix)]
#[test]
fn release_artifact_manifest_accepts_only_canonical_bundle() {
    let temp = tempdir().expect("tempdir");
    let artifacts = temp.path().join("artifacts");
    let payload = temp.path().join("payload");
    write_release_payload(&payload, "# release\n");
    fs::create_dir_all(&artifacts).expect("artifacts");
    let archive = artifacts.join("telltale-v0.5.0-x86_64-unknown-linux-gnu.tar.gz");
    let output = Command::new("tar")
        .args(["-czf"])
        .arg(&archive)
        .arg("-C")
        .arg(&payload)
        .arg("telltale")
        .args(RELEASE_COMPANION_MEMBERS)
        .output()
        .expect("archive");
    assert!(output.status.success());
    let sums = Command::new("sha256sum")
        .arg(archive.file_name().unwrap())
        .current_dir(&artifacts)
        .output()
        .expect("checksum");
    fs::write(artifacts.join("SHA256SUMS"), sums.stdout).expect("sums");
    let makefile = Path::new(env!("CARGO_MANIFEST_DIR")).join("Makefile");
    let output = release_fixture_make_command()
        .args(["--silent", "-f"])
        .arg(&makefile)
        .arg("release-artifact-manifest")
        .arg(format!("RELEASE_ARTIFACT_DIR={}", artifacts.display()))
        .env("MAKEFLAGS", "")
        .output()
        .expect("manifest check");
    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("telltale"));

    fs::copy(
        &archive,
        artifacts.join("unexpected-v0.5.0-x86_64-unknown-linux-gnu.tar.gz"),
    )
    .expect("unexpected archive");
    let output = release_fixture_make_command()
        .args(["--silent", "-f"])
        .arg(&makefile)
        .arg("release-artifact-manifest")
        .arg(format!("RELEASE_ARTIFACT_DIR={}", artifacts.display()))
        .env("MAKEFLAGS", "")
        .output()
        .expect("unexpected manifest check");
    assert!(!output.status.success());
    assert!(
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
        .contains("telltale-* filename")
    );
}

#[cfg(unix)]
#[test]
fn release_artifact_manifest_rejects_link_and_traversal_members() {
    let temp = tempdir().expect("tempdir");
    let artifacts = temp.path().join("artifacts");
    let payload = temp.path().join("payload");
    let link_payload = temp.path().join("link-payload");
    let traversal_payload = temp.path().join("traversal-payload");
    write_release_payload(&payload, "# release\n");
    fs::create_dir_all(&artifacts).expect("artifacts");
    fs::create_dir_all(link_payload.join("config/examples")).expect("link payload");
    fs::create_dir_all(traversal_payload.join("config/examples")).expect("traversal payload");
    for path in RELEASE_COMPANION_MEMBERS {
        fs::copy(payload.join(path), link_payload.join(path)).expect("copy link member");
        fs::copy(payload.join(path), traversal_payload.join(path)).expect("copy traversal member");
    }
    symlink("LICENSE", link_payload.join("telltale.exe")).expect("canonical link");
    fs::write(traversal_payload.join("telltale.exe"), "binary\n").expect("canonical binary");
    fs::write(temp.path().join("escape.txt"), "outside\n").expect("escape member");

    let link_archive = artifacts.join("telltale-v0.5.0-x86_64-pc-windows-msvc.zip");
    let zip = Command::new("zip")
        .args(["-q", "-y"])
        .arg(&link_archive)
        .arg("telltale.exe")
        .args(RELEASE_COMPANION_MEMBERS)
        .current_dir(&link_payload)
        .output()
        .expect("link archive");
    assert!(zip.status.success());
    let sums = Command::new("sha256sum")
        .arg(link_archive.file_name().unwrap())
        .current_dir(&artifacts)
        .output()
        .expect("link checksum");
    fs::write(artifacts.join("SHA256SUMS"), sums.stdout).expect("link sums");
    let makefile = Path::new(env!("CARGO_MANIFEST_DIR")).join("Makefile");
    let output = release_fixture_make_command()
        .args(["--silent", "-f"])
        .arg(&makefile)
        .arg("release-artifact-manifest")
        .arg(format!("RELEASE_ARTIFACT_DIR={}", artifacts.display()))
        .env("MAKEFLAGS", "")
        .output()
        .expect("link manifest check");
    assert!(!output.status.success());
    assert!(
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
        .contains("non-regular or link")
    );

    fs::remove_file(&link_archive).expect("remove link archive");
    fs::remove_file(artifacts.join("SHA256SUMS")).expect("remove link sums");
    let traversal_archive = artifacts.join("telltale-v0.5.0-x86_64-pc-windows-msvc.zip");
    let zip = Command::new("zip")
        .arg("-q")
        .arg(&traversal_archive)
        .arg("telltale.exe")
        .args(RELEASE_COMPANION_MEMBERS)
        .arg("../escape.txt")
        .current_dir(&traversal_payload)
        .output()
        .expect("traversal archive");
    assert!(zip.status.success());
    let sums = Command::new("sha256sum")
        .arg(traversal_archive.file_name().unwrap())
        .current_dir(&artifacts)
        .output()
        .expect("traversal checksum");
    fs::write(artifacts.join("SHA256SUMS"), sums.stdout).expect("traversal sums");
    let output = release_fixture_make_command()
        .args(["--silent", "-f"])
        .arg(&makefile)
        .arg("release-artifact-manifest")
        .arg(format!("RELEASE_ARTIFACT_DIR={}", artifacts.display()))
        .env("MAKEFLAGS", "")
        .output()
        .expect("traversal manifest check");
    assert!(!output.status.success());
    assert!(
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
        .contains("absolute or traversal")
    );

    fs::remove_file(&traversal_archive).expect("remove traversal archive");
    fs::remove_file(artifacts.join("SHA256SUMS")).expect("remove traversal sums");
    let dos_directory_archive = artifacts.join("telltale-v0.5.0-dos-directory-attribute.zip");
    let dos_zip = Command::new("python3")
        .args([
            "-c",
            r#"
import sys
import zipfile

members = [
    "telltale.exe",
    "LICENSE",
    "README.md",
    "config/examples/telltale-outputs.yaml",
    "config/examples/telltale-scan.service",
    "config/examples/telltale-scan.timer",
    "config/examples/telltale-scan-task.xml",
    "config/examples/elastic-telltale-index-template.json",
    "config/examples/elastic-telltale-role.json",
]
with zipfile.ZipFile(sys.argv[1], "w") as bundle:
    for name in members:
        info = zipfile.ZipInfo(name)
        info.create_system = 0
        if name == "LICENSE":
            info.external_attr = 0x10
        bundle.writestr(info, b"fixture\n")
"#,
            dos_directory_archive.to_str().unwrap(),
        ])
        .output()
        .expect("DOS-directory-attribute ZIP");
    assert!(
        dos_zip.status.success(),
        "DOS-directory-attribute ZIP failed: {}",
        String::from_utf8_lossy(&dos_zip.stderr)
    );
    let dos_checksum = Command::new("sha256sum")
        .arg(dos_directory_archive.file_name().unwrap())
        .current_dir(&artifacts)
        .output()
        .expect("DOS-directory-attribute checksum");
    assert!(dos_checksum.status.success());
    fs::write(artifacts.join("SHA256SUMS"), dos_checksum.stdout)
        .expect("write DOS-directory-attribute sums");
    let output = release_fixture_make_command()
        .args(["--silent", "-f"])
        .arg(&makefile)
        .arg("release-artifact-manifest")
        .arg(format!(
            "RELEASE_ARTIFACT_DIR={}",
            artifacts.to_string_lossy()
        ))
        .env("MAKEFLAGS", "")
        .output()
        .expect("DOS-directory-attribute manifest check");
    assert!(!output.status.success());
    assert!(
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
        .contains("non-regular or link")
    );
}

#[cfg(unix)]
#[test]
fn release_fixture_smoke_uses_fixture_safe_commands() {
    let makefile = Path::new(env!("CARGO_MANIFEST_DIR")).join("Makefile");
    let output = release_fixture_make_command()
        .arg("--dry-run")
        .arg("--no-print-directory")
        .arg("-f")
        .arg(&makefile)
        .arg("CARGO_LOCKED=--locked")
        .arg("release-fixture-smoke")
        .env("MAKEFLAGS", "")
        .output()
        .expect("make release-fixture-smoke dry run");

    assert!(
        output.status.success(),
        "release-fixture-smoke dry run failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(
            "cargo run --locked --bin telltale -- scan --once --dry-run --no-local-config --emit-activity --emit-session-risk-summary --root tests/fixtures/session_stores --state-path \"$smoke_dir/state.json\" --log-path \"$smoke_dir/events.jsonl\""
        ),
        "fixture scan must stay dry-run, fixture-rooted, summary-enabled, and isolated: {stdout}"
    );
    assert!(
        stdout.contains("cargo run --locked --bin telltale -- rules validate --no-local-config"),
        "bundled rule validation missing from fixture smoke target: {stdout}"
    );
}

#[cfg(unix)]
#[test]
fn makefile_build_install_and_scan_targets_use_primary_binary() {
    let makefile = Path::new(env!("CARGO_MANIFEST_DIR")).join("Makefile");
    let output = release_fixture_make_command()
        .args(["--dry-run", "--no-print-directory", "-f"])
        .arg(&makefile)
        .args(["build", "install", "scan-dry", "scan"])
        .env("MAKEFLAGS", "")
        .output()
        .expect("make primary binary targets");

    assert!(
        output.status.success(),
        "primary binary targets failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_text(
        "make build install scan-dry scan",
        &String::from_utf8_lossy(&output.stdout),
        &[
            "target/release/telltale",
            "install -m 0755 target/release/telltale",
            "does not install or activate a user schedule",
            "/telltale scan --once",
        ],
        &["systemctl --user enable telltale-scan.timer"],
    );
}

#[cfg(unix)]
#[test]
fn release_artifact_manifest_requires_archives_only_in_strict_mode() {
    let temp = tempdir().expect("tempdir");
    let absent = temp.path().join("no-downloaded-artifacts");
    let empty = temp.path().join("empty-artifacts");
    fs::create_dir(&empty).expect("create empty artifacts directory");
    let sbom_only = temp.path().join("sbom-only-artifacts");
    fs::create_dir(&sbom_only).expect("create SBOM-only artifacts directory");
    fs::write(
        sbom_only.join("telltale-sbom.cdx.json"),
        r#"{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"serialNumber":"urn:uuid:00000000-0000-0000-0000-000000000001","metadata":{},"components":[{"bom-ref":"pkg:cargo/synthetic@1.0.0"}],"dependencies":[]}"#,
    )
    .expect("write synthetic SBOM without archives");
    let makefile = Path::new(env!("CARGO_MANIFEST_DIR")).join("Makefile");
    for (directory, reason) in [
        (&absent, "does not exist"),
        (&empty, "no archives"),
        (&sbom_only, "no archives"),
    ] {
        let run = |require_sbom: Option<&str>| {
            let mut command = release_fixture_make_command();
            command
                .args(["--silent", "-f"])
                .arg(&makefile)
                .arg("release-artifact-manifest")
                .arg(format!("RELEASE_ARTIFACT_DIR={}", directory.display()))
                .env_remove("REQUIRE_SBOM")
                .env("MAKEFLAGS", "");
            if let Some(value) = require_sbom {
                command.env("REQUIRE_SBOM", value);
            }
            command.output().expect("manifest directory check")
        };

        for value in [None, Some("0")] {
            let output = run(value);
            assert!(
                output.status.success(),
                "non-strict {directory:?}: {output:?}"
            );
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(stdout.contains("Skipping release artifact manifest"));
            assert!(stdout.contains(reason), "unexpected skip: {stdout}");
        }
        for value in ["1", "TrUe", "YES"] {
            let output = run(Some(value));
            assert!(
                !output.status.success(),
                "strict REQUIRE_SBOM={value} must reject {directory:?}: {output:?}"
            );
            let diagnostic = String::from_utf8_lossy(&output.stderr);
            assert!(
                diagnostic.contains("REQUIRE_SBOM") && diagnostic.contains(reason),
                "unexpected strict diagnostic: {diagnostic}"
            );
        }
    }
}

#[test]
fn release_workflow_packages_only_canonical_identity() {
    let workflow: serde_yaml::Value = workflow_yaml(".github/workflows/release.yml");
    let triggers = workflow["on"].as_mapping().expect("workflow triggers");
    assert_eq!(triggers.len(), 1, "publication must be tag-push only");
    let push = workflow["on"]["push"].as_mapping().expect("push trigger");
    assert_eq!(push.len(), 1, "no branch or path publication triggers");
    assert_eq!(
        workflow["on"]["push"]["tags"],
        serde_yaml::to_value(["v*"]).unwrap()
    );
    assert_eq!(
        workflow["concurrency"]["group"],
        "release-${{ github.ref }}"
    );
    assert_eq!(workflow["concurrency"]["cancel-in-progress"], false);

    let steps = workflow["jobs"]["build"]["steps"].as_sequence().unwrap();
    let unix = &steps[workflow_step_index(steps, "run", "--members")];
    assert_eq!(unix["if"], "matrix.archive == 'tar.gz'");
    let script = unix["run"].as_str().unwrap();
    for required in [
        "scripts/release-artifact-manifest",
        "--stage",
        "--members",
        "telltale-${{ github.ref_name }}-${{ matrix.target }}.tar.gz",
    ] {
        assert!(
            script.contains(required),
            "missing canonical packaging input: {required}"
        );
    }
    assert!(script.contains("-T") || script.contains("--files-from"));
    assert!(script.contains("$RUNNER_TEMP/telltale-members"));
    let windows = &steps[workflow_step_index(steps, "run", "release-windows-zip.ps1")];
    let script = windows["run"].as_str().unwrap();
    let tokens = script.split_whitespace().collect::<Vec<_>>();
    for required in [
        "$bundleDir = Join-Path $env:RUNNER_TEMP 'telltale-bundle'",
        "$archive = \"telltale-${{ github.ref_name }}-${{ matrix.target }}.zip\"",
        "$archivePath = Join-Path (Get-Location) $archive",
        "& .\\scripts\\release-windows-zip.ps1",
        "-BundleDirectory $bundleDir",
        "-OutputArchive $archivePath",
    ] {
        let required_tokens = required.split_whitespace().collect::<Vec<_>>();
        assert!(
            tokens
                .windows(required_tokens.len())
                .any(|window| window == required_tokens),
            "missing Windows packaging wiring: {required}"
        );
    }
    assert!(!steps.iter().any(|step| {
        step["run"]
            .as_str()
            .is_some_and(|run| run.contains("Compress-Archive"))
    }));
    let attest = &steps[workflow_step_index(steps, "uses", "actions/attest@")];
    assert_eq!(
        attest["with"]["subject-path"],
        "telltale-${{ github.ref_name }}-${{ matrix.target }}.${{ matrix.archive }}"
    );
}

fn workflow_step_index(steps: &[serde_yaml::Value], field: &str, marker: &str) -> usize {
    let matches = steps
        .iter()
        .enumerate()
        .filter_map(|(index, step)| {
            step[field]
                .as_str()
                .filter(|value| {
                    if field == "uses" {
                        value.split_once('@').map(|(action, _)| action)
                            == Some(marker.trim_end_matches('@'))
                    } else {
                        value.contains(marker)
                    }
                })
                .map(|_| index)
        })
        .collect::<Vec<_>>();
    assert_eq!(
        matches.len(),
        1,
        "expected one {field} step matching {marker:?}"
    );
    matches[0]
}

fn workflow_steps<'a>(workflow: &'a serde_yaml::Value, job: &str) -> &'a [serde_yaml::Value] {
    workflow["jobs"][job]["steps"]
        .as_sequence()
        .unwrap_or_else(|| panic!("missing steps for job {job}"))
}

fn workflow_run(steps: &[serde_yaml::Value], index: usize) -> &str {
    steps[index]["run"].as_str().expect("workflow run script")
}

fn assert_not_ignored(step: &serde_yaml::Value) {
    assert!(
        step["continue-on-error"].is_null() || step["continue-on-error"] == false,
        "step failure must not be ignored: {:?}",
        step["run"].as_str().or(step["uses"].as_str())
    );
}

fn assert_default_success_gate(step: &serde_yaml::Value) {
    assert_not_ignored(step);
    assert!(
        step["if"].is_null(),
        "gate must use the default success condition"
    );
}

/// Whether a line of a shell script fetches and installs a package from a registry.
fn installs_packages(line: &str) -> bool {
    let line = line.trim_start();
    !line.starts_with('#')
        && line.split([';', '&', '|', '(', ')', '`']).any(|command| {
            let words = command.split_whitespace().map(|word| {
                let word = word.trim_matches(['"', '\'', '@', '$', '{', '}', ',']);
                word.rsplit(['/', '\\']).next().unwrap_or(word)
            });
            let mut words = words.skip_while(|word| {
                !["pip", "pip3", "pipx", "cargo", "uv", "npm", "pnpm"].contains(word)
            });
            words.any(|word| ["install", "binstall"].contains(&word))
        })
}

/// All that a workflow step's script runs of this repository: itself, the recipes
/// of its Make targets with their prerequisites, and the scripts they name.
fn everything_run(script: &str) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let makefile = fs::read_to_string(root.join("Makefile")).unwrap();
    let mut text = script.to_owned();
    let mut seen = std::collections::BTreeSet::new();
    let mut unread = vec![script.to_owned()];
    while let Some(part) = unread.pop() {
        let makes = part.contains("make ") || part.contains("$(MAKE)");
        for word in part.split_whitespace() {
            let word = word
                .trim_matches(['"', '\'', '@'])
                .trim_start_matches(".\\");
            let word = word.trim_start_matches("./").replace('\\', "/");
            if !seen.insert(word.clone()) {
                continue;
            }
            let found = if word.starts_with("scripts/") {
                fs::read_to_string(root.join(&word)).ok()
            } else if makes {
                let rule = format!("\n{word}:");
                makefile.split_once(&rule).map(|(_, rest)| {
                    let mut lines = rest.lines();
                    let needs = format!("make {}\n", lines.next().unwrap_or_default());
                    let recipe = lines.take_while(|line| line.starts_with('\t'));
                    needs + &recipe.collect::<Vec<_>>().join("\n")
                })
            } else {
                None
            };
            if let Some(found) = found {
                text.push('\n');
                text.push_str(&found);
                unread.push(found);
            }
        }
    }
    text
}

/// A job that can get an identity token can sign for this repository, so it runs
/// no package that is fetched from a registry.
fn assert_signing_jobs_install_nothing(workflow: &serde_yaml::Value) {
    let may_sign = |permissions: &serde_yaml::Value| {
        permissions == "write-all" || permissions["id-token"] == "write"
    };
    for (name, job) in workflow["jobs"].as_mapping().unwrap() {
        let permissions = match &job["permissions"] {
            serde_yaml::Value::Null => &workflow["permissions"],
            own => own,
        };
        if !may_sign(permissions) {
            continue;
        }
        for step in job["steps"].as_sequence().unwrap() {
            let run = everything_run(step["run"].as_str().unwrap_or_default());
            let install = run.lines().find(|line| installs_packages(line));
            assert_eq!(install, None, "{name:?} can sign and installs packages");
        }
    }
}

/// Preflight could upload anything under the name of the SBOM, so the job that
/// signs it first compares it with what the tagged lockfile gives.
fn assert_sbom_attestation(workflow: &serde_yaml::Value) {
    const NAME: &str = "telltale-sbom.cdx.json";
    let preflight = workflow_steps(workflow, "preflight");
    let upload = &preflight[workflow_step_index(preflight, "uses", "actions/upload-artifact@")];
    assert_eq!(upload["with"]["path"], format!("target/release/{NAME}"));
    let job = &workflow["jobs"]["attest-sbom"];
    assert_eq!(job["needs"], "preflight");
    assert!(job["if"].is_null() && job["continue-on-error"].is_null());
    let steps = workflow_steps(workflow, "attest-sbom");
    let download = workflow_step_index(steps, "uses", "actions/download-artifact@");
    assert_eq!(steps[download]["with"]["name"], upload["with"]["name"]);
    let path = format!(
        "{}/{NAME}",
        steps[download]["with"]["path"].as_str().unwrap()
    );
    let check = workflow_step_index(steps, "run", "scripts/generate-sbom.py");
    let command = format!("python3 scripts/generate-sbom.py --check {path}");
    assert_eq!(workflow_run(steps, check).trim(), command);
    let attest = workflow_step_index(steps, "uses", "actions/attest@");
    assert_eq!(steps[attest]["with"]["subject-path"], path);
    assert!(download < check && check + 1 == attest && attest + 1 == steps.len());
    for index in [download, check, attest] {
        assert_default_success_gate(&steps[index]);
    }
}

#[test]
fn no_workflow_job_that_can_sign_installs_packages() {
    for entry in fs::read_dir(".github/workflows").unwrap() {
        let path = entry.unwrap().path();
        assert_signing_jobs_install_nothing(&workflow_yaml(path.to_str().unwrap()));
    }
    let release = workflow_yaml(".github/workflows/release.yml");
    for run in [
        "python3 -m pip install jsonschema",
        "set -e; \"$venv/bin/pip\" --quiet install -r requirements.txt",
        "true && cargo +stable install cargo-audit --locked",
        "make --silent security-tools",
        "make security-check semver-tools",
    ] {
        let mut bad = release.clone();
        let step = BTreeMap::from([("run", run)]);
        let steps = bad["jobs"]["build"]["steps"].as_sequence_mut().unwrap();
        steps.push(serde_yaml::to_value(step).unwrap());
        assert!(
            std::panic::catch_unwind(|| assert_signing_jobs_install_nothing(&bad)).is_err(),
            "accepted {run:?}"
        );
    }
}

fn assert_release_publication_gates(workflow: &serde_yaml::Value) {
    assert_eq!(
        workflow["permissions"],
        serde_yaml::to_value(BTreeMap::<String, String>::new()).unwrap()
    );
    assert_eq!(
        workflow["jobs"]["build"]["needs"],
        serde_yaml::to_value(["preflight", "semver"]).unwrap()
    );
    assert_eq!(
        workflow["jobs"]["release"]["needs"],
        serde_yaml::to_value(["preflight", "attest-sbom", "semver", "build"]).unwrap()
    );
    assert_eq!(
        workflow["jobs"]["release"]["permissions"],
        serde_yaml::to_value(BTreeMap::from([("contents", "write")])).unwrap()
    );
    let steps = workflow_steps(workflow, "release");
    let manifest = workflow_step_index(steps, "run", "REQUIRE_SBOM=1");
    let guard = workflow_step_index(steps, "run", "releases?per_page=100");
    let reserve = workflow_step_index(steps, "run", "gh api --method POST");
    let publish = workflow_step_index(steps, "uses", "softprops/action-gh-release");
    assert!(manifest < guard && guard < reserve && reserve < publish);
    assert!(workflow_run(steps, manifest).contains(
        "make --silent RELEASE_ARTIFACT_DIR=release-downloads release-artifact-manifest"
    ));
    for index in [manifest, guard, reserve, publish] {
        assert_default_success_gate(&steps[index]);
    }
    for index in [guard, reserve] {
        assert_eq!(steps[index]["shell"], "bash");
        assert_eq!(steps[index]["env"]["GH_TOKEN"], "${{ github.token }}");
    }
    assert_eq!(steps[publish]["with"]["tag_name"], "${{ github.ref_name }}");
    assert_eq!(
        steps[publish]["with"]["prerelease"],
        "${{ contains(github.ref_name, '-') }}"
    );
    assert_eq!(steps[publish]["with"]["overwrite_files"], false);
}

fn assert_windows_ci_gates(workflow: &serde_yaml::Value) {
    let steps = workflow_steps(workflow, "windows-tests");
    let clippy = workflow_step_index(steps, "run", "cargo clippy");
    let clippy_args = workflow_run(steps, clippy)
        .split_whitespace()
        .collect::<Vec<_>>();
    assert!(
        clippy_args.contains(&"--all-targets"),
        "Windows Clippy must cover every target"
    );
    assert!(
        clippy_args
            .windows(3)
            .any(|args| args == ["--", "-D", "warnings"]),
        "Windows Clippy must deny warnings"
    );
    assert_eq!(
        steps
            .iter()
            .filter(|step| step["run"] == "cargo test --locked -- --skip self_protection_corpus::")
            .count(),
        1,
        "one Rust suite step outside the separately required corpus lane"
    );
    let tests = steps
        .iter()
        .position(|step| step["run"] == "cargo test --locked -- --skip self_protection_corpus::")
        .expect("Rust suite outside corpus");
    assert!(clippy < tests);
    for index in [clippy, tests] {
        assert_default_success_gate(&steps[index]);
    }
    let corpus = workflow_steps(workflow, "windows-corpus");
    let corpus_test = workflow_step_index(corpus, "run", "cargo test");
    assert_eq!(
        corpus[corpus_test]["run"],
        "cargo test --locked -p telltale-core --features hooks,opencode-sqlite --test hooks self_protection_corpus::"
    );
    assert_default_success_gate(&corpus[corpus_test]);

    let steps = workflow_steps(workflow, "windows-release");
    let helper = workflow_step_index(steps, "run", "tests\\release_windows_zip.ps1");
    let verifier_tests = workflow_step_index(steps, "run", "tests\\verify_windows_runtime.ps1");
    let build = workflow_step_index(
        steps,
        "run",
        "cargo build --locked --release --target x86_64-pc-windows-msvc",
    );
    let runtime = workflow_step_index(steps, "run", "scripts\\verify-windows-runtime.ps1");
    let host = workflow_step_index(steps, "run", "windows_host_verification.ps1");
    let smoke = workflow_step_index(steps, "run", "telltale.exe --version");
    let lifecycle = workflow_step_index(steps, "run", "windows_lifecycle.ps1");
    assert!(helper < build && verifier_tests < build);
    assert!(build < runtime && runtime < host && host < smoke && smoke < lifecycle);
    for index in [
        helper,
        verifier_tests,
        build,
        runtime,
        host,
        smoke,
        lifecycle,
    ] {
        assert_default_success_gate(&steps[index]);
    }
    for index in [
        helper,
        verifier_tests,
        build,
        runtime,
        host,
        smoke,
        lifecycle,
    ] {
        assert_eq!(steps[index]["shell"], "pwsh");
    }
    assert_eq!(
        workflow["jobs"]["windows-release"]["env"]["RUSTFLAGS"],
        "-C target-feature=+crt-static"
    );
    for flag_var in [
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS",
    ] {
        assert!(
            workflow["jobs"]["windows-release"]["env"][flag_var].is_null(),
            "job env must not shadow RUSTFLAGS with {flag_var}"
        );
    }
    for flag_var in [
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS",
    ] {
        assert!(
            steps[build]["env"][flag_var].is_null(),
            "release build step must inherit job RUSTFLAGS without overriding {flag_var}"
        );
        assert!(
            !workflow_run(steps, build).contains(flag_var),
            "release build step must not reassign {flag_var} inline"
        );
    }
    assert!(
        workflow_run(steps, runtime)
            .contains("-BinaryPath .\\target\\x86_64-pc-windows-msvc\\release\\telltale.exe")
    );
    let host_run = workflow_run(steps, host);
    for required in [
        ".\\tests\\build_windows_development.ps1",
        "powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\\tests\\build_windows_development.ps1",
        ".\\tests\\windows_host_verification.ps1 -BinaryPath .\\target\\x86_64-pc-windows-msvc\\release\\telltale.exe",
        "powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\\tests\\windows_host_verification.ps1 -BinaryPath .\\target\\x86_64-pc-windows-msvc\\release\\telltale.exe",
    ] {
        assert!(
            host_run.contains(required),
            "missing PowerShell host verification command: {required}"
        );
    }
    assert_eq!(host_run.matches("build_windows_development.ps1").count(), 2);
    assert_eq!(host_run.matches("windows_host_verification.ps1").count(), 2);
    assert!(workflow_run(steps, smoke).contains("$LASTEXITCODE -ne 0"));
    assert!(workflow_run(steps, smoke).contains("throw"));
    let lifecycle_run = workflow_run(steps, lifecycle);
    assert!(
        lifecycle_run
            .contains("-BinaryPath .\\target\\x86_64-pc-windows-msvc\\release\\telltale.exe")
    );
    assert!(lifecycle_run.contains("-TestScheduledTask"));
}

fn assert_release_archive_gates(workflow: &serde_yaml::Value) {
    let steps = workflow_steps(workflow, "release");
    let archives = workflow_step_index(
        steps,
        "run",
        "telltale-${GITHUB_REF_NAME}-x86_64-unknown-linux-gnu.tar.gz",
    );
    let rust = workflow_step_index(steps, "uses", "dtolnay/rust-toolchain");
    let graph = workflow_step_index(
        steps,
        "run",
        "scripts/generate-sbom.py --check release-downloads/telltale-sbom.cdx.json",
    );
    let checksum = workflow_step_index(steps, "run", "xargs -0 sha256sum");
    let required_sbom = workflow_step_index(
        steps,
        "run",
        "test -f release-downloads/telltale-sbom.cdx.json",
    );
    let manifest = workflow_step_index(steps, "run", "REQUIRE_SBOM=1");
    assert!(archives < rust && rust < graph && graph < checksum);
    assert!(checksum < required_sbom && required_sbom < manifest);
    assert_eq!(steps[rust]["with"]["toolchain"], "1.99.1");
    for index in [archives, rust, graph, checksum, required_sbom, manifest] {
        assert_default_success_gate(&steps[index]);
        if index != rust {
            assert_eq!(steps[index]["shell"], "bash");
        }
    }
    assert!(
        workflow_run(steps, required_sbom)
            .contains("test ! -L release-downloads/telltale-sbom.cdx.json")
    );
    assert!(!steps.iter().any(|step| {
        step["run"]
            .as_str()
            .is_some_and(|run| run.contains("security-tools"))
    }));
}

fn assert_ci_metadata_gate(workflow: &serde_yaml::Value) {
    // Together the two jobs run everything `make ci-linux-test` does.
    for (job, target) in [
        ("test", "ci-linux-test-default"),
        ("test-features", "ci-linux-test-features"),
    ] {
        let steps = workflow_steps(workflow, job);
        let command = format!("make --silent CARGO_LOCKED=--locked {target}");
        let gate = workflow_step_index(steps, "run", &command);
        assert_eq!(workflow_run(steps, gate).trim(), command);
        assert_default_success_gate(&steps[gate]);
        assert!(
            !steps.iter().any(|step| step["run"]
                .as_str()
                .is_some_and(|run| run.contains("make --silent version-consistency-check"))),
            "CI must use publication-safe metadata checks, not release-tag preflight"
        );
    }
}

/// The API check job: full history without persisted credentials, main fetched
/// for the baseline ancestry check, then install, check and self-test as
/// unconditional gates in that order.
fn assert_semver_job(workflow: &serde_yaml::Value, job: &str) {
    let steps = workflow_steps(workflow, job);
    let checkout = workflow_step_index(steps, "uses", "actions/checkout");
    assert_eq!(steps[checkout]["with"]["fetch-depth"], 0, "{job}");
    assert_eq!(
        steps[checkout]["with"]["persist-credentials"], false,
        "{job}"
    );
    let gates = [
        "git fetch --no-tags --force origin main:refs/remotes/origin/main",
        "make --silent semver-tools",
        "make --silent semver-check",
        "make --silent semver-self-test",
    ]
    .map(|command| {
        let index = workflow_step_index(steps, "run", command);
        assert_eq!(workflow_run(steps, index).trim(), command, "{job}");
        assert_default_success_gate(&steps[index]);
        index
    });
    assert!(checkout < gates[0], "{job}");
    assert!(gates.windows(2).all(|pair| pair[0] < pair[1]), "{job}");
}

fn assert_ci_publication_gates(workflow: &serde_yaml::Value) {
    assert_eq!(
        workflow["permissions"],
        serde_yaml::to_value(BTreeMap::from([("contents", "read")])).unwrap()
    );
    for job in ["publish-dry-run", "semver"] {
        assert_eq!(workflow["jobs"][job]["needs"], "scope", "{job}");
        assert_eq!(
            workflow["jobs"][job]["if"], "needs.scope.outputs.full == 'true'",
            "{job}"
        );
        assert!(workflow["jobs"][job]["permissions"].is_null(), "{job}");
        assert!(
            workflow["jobs"][job]["continue-on-error"].is_null(),
            "{job}"
        );
    }
    let steps = workflow_steps(workflow, "publish-dry-run");
    let dry_run = workflow_step_index(
        steps,
        "run",
        "make --silent CARGO_LOCKED=--locked package-publish-dry-run",
    );
    assert_default_success_gate(&steps[dry_run]);
    assert_semver_job(workflow, "semver");

    // The complete preflight on prospective pushes runs the API check, so the
    // tool is installed under exactly that condition, before it.
    let steps = workflow_steps(workflow, "source-preflight");
    let install = workflow_step_index(steps, "run", "make --silent semver-tools");
    let preflight = workflow_step_index(steps, "run", "release-preflight");
    assert!(install < preflight);
    assert_eq!(
        steps[install]["if"],
        "steps.identity.outputs.prospective == 'true' && github.event_name != 'pull_request'"
    );
    assert_not_ignored(&steps[install]);
}

fn assert_release_preflight_gates(workflow: &serde_yaml::Value) {
    assert_release_publication_gates(workflow);
    let steps = workflow_steps(workflow, "preflight");
    let checkout = workflow_step_index(steps, "uses", "actions/checkout");
    assert_eq!(steps[checkout]["with"]["fetch-depth"], 0);
    for required in [
        "git fetch --no-tags --force origin main:refs/remotes/origin/main",
        "git merge-base --is-ancestor",
        "python3 scripts/version-consistency-check --tag \"${GITHUB_REF_NAME}\"",
        "python3 tests/version_consistency_test.py",
        "cargo fmt --all --check",
        "cargo clippy --locked --all-targets -- -D warnings",
        "cargo test --locked --quiet",
        "make --silent CARGO_LOCKED=--locked release-public-docs-check",
        "make --silent CARGO_LOCKED=--locked release-canonical-identity-check",
        "make --silent CARGO_LOCKED=--locked release-crate-manifest",
        "make --silent CARGO_LOCKED=--locked package-verify",
        "make --silent CARGO_LOCKED=--locked package-publish-dry-run",
        "make --silent CARGO_LOCKED=--locked release-fixture-smoke",
        "installer_path=scripts/install-telltale",
        "git hash-object \"${installer_path}\"",
        "git rev-parse \"${GITHUB_SHA}:${installer_path}\"",
        "git ls-tree \"${GITHUB_SHA}\" -- \"${installer_path}\"",
    ] {
        let index = workflow_step_index(steps, "run", required);
        assert_default_success_gate(&steps[index]);
    }
    assert_semver_job(workflow, "semver");
    for job in ["preflight", "semver"] {
        assert_eq!(
            workflow["jobs"][job]["permissions"],
            serde_yaml::to_value(BTreeMap::from([("contents", "read")])).unwrap(),
            "{job} must not run registry tools with attestation or write permissions"
        );
    }
    assert_signing_jobs_install_nothing(workflow);
    assert_sbom_attestation(workflow);
    for job in ["preflight", "build", "release"] {
        assert!(
            !workflow_steps(workflow, job).iter().any(|step| step["run"]
                .as_str()
                .is_some_and(|run| run.contains("semver-"))),
            "{job} must not install or run the API tool"
        );
    }
    for job in ["preflight", "semver", "build", "release"] {
        for step in workflow_steps(workflow, job) {
            if let Some(run) = step["run"].as_str() {
                for forbidden in [
                    "release-preflight",
                    "release-context-check",
                    "release-tag-review",
                    "git branch --show-current",
                    "git status --short",
                ] {
                    assert!(
                        !run.contains(forbidden),
                        "CI must not invoke local-only check {forbidden:?}"
                    );
                }
            }
        }
    }
    let build = workflow_steps(workflow, "build");
    for (marker, condition, shell) in [
        (
            "telltale-bundle/telltale\" --version",
            "runner.os == 'macOS'",
            "bash",
        ),
        ("telltale-bundle/$binary", "matrix.archive == 'zip'", "pwsh"),
    ] {
        let index = workflow_step_index(build, "run", marker);
        assert_eq!(build[index]["if"], condition);
        assert_eq!(build[index]["shell"], shell);
        assert_not_ignored(&build[index]);
        assert!(workflow_run(build, index).contains("--version"));
    }
}

#[test]
#[cfg(unix)]
fn release_bundle_inventory_behavior() {
    let output = Command::new("python3")
        .arg("tests/release_bundle_inventory.py")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("release inventory regressions");
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn release_windows_zip_helper_is_the_fail_closed_gate_before_evidence() {
    let workflow: serde_yaml::Value = workflow_yaml(".github/workflows/release.yml");
    let steps = workflow["jobs"]["build"]["steps"].as_sequence().unwrap();
    let stage = workflow_step_index(steps, "run", "--platform windows");
    let runtime = workflow_step_index(steps, "run", "verify-windows-runtime.ps1");
    let package = workflow_step_index(steps, "run", "release-windows-zip.ps1");
    let smoke = workflow_step_index(steps, "run", "telltale-bundle/$binary");
    let attestation = workflow_step_index(steps, "uses", "actions/attest@");
    let upload = workflow_step_index(steps, "uses", "actions/upload-artifact@");
    assert!(stage < runtime && runtime < package && package < smoke);
    assert!(smoke < attestation && attestation < upload);

    for index in [stage, runtime, package, smoke, attestation, upload] {
        let step = &steps[index];
        assert_not_ignored(step);
        if index < attestation {
            assert_eq!(step["if"], "matrix.archive == 'zip'");
            assert_eq!(step["shell"], "pwsh");
        } else {
            assert!(
                step["if"].is_null(),
                "evidence must use the default success gate"
            );
        }
    }
    let package_block = steps[package]["run"].as_str().unwrap();
    for forbidden in [
        "[System.IO.Compression.ZipFile]::Open",
        "[System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile",
        "catch",
    ] {
        assert!(
            !package_block.contains(forbidden),
            "Windows package block must not bypass helper failure: {forbidden}"
        );
    }
    let runtime_block = steps[runtime]["run"].as_str().unwrap();
    assert!(runtime_block.contains("telltale-bundle\\telltale.exe"));
    let stage_block = steps[stage]["run"].as_str().unwrap();
    let stage_tokens = stage_block.split_whitespace().collect::<Vec<_>>();
    assert!(stage_tokens.windows(5).any(|window| window
        == [
            "$bundleDir",
            "=",
            "Join-Path",
            "$env:RUNNER_TEMP",
            "'telltale-bundle'"
        ]));
    for required in [
        "scripts/release-artifact-manifest",
        "--stage",
        "target/${{ matrix.target }}/release/telltale.exe",
        "$LASTEXITCODE",
        "throw",
    ] {
        assert!(
            stage_block.contains(required),
            "missing fail-closed Windows staging input: {required}"
        );
    }
    assert!(package_block.contains("$ErrorActionPreference = 'Stop'"));
}

#[test]
fn windows_ci_runs_release_zip_helper_runtime_gate_and_rust_suite() {
    let workflow = workflow_yaml(".github/workflows/ci.yml");
    assert_windows_ci_gates(&workflow);
    let verifier_tests =
        fs::read_to_string("tests/verify_windows_runtime.ps1").expect("runtime verifier tests");
    assert!(
        verifier_tests.trim_end().ends_with("exit 0"),
        "expected native-tool failures must not leak through PowerShell LASTEXITCODE after all assertions pass"
    );
}

#[cfg(unix)]
#[test]
fn windows_aggregate_requires_every_lane_to_succeed() {
    let workflow: serde_yaml::Value = workflow_yaml(".github/workflows/ci.yml");
    let aggregate = &workflow["jobs"]["windows"];
    assert_eq!(aggregate["name"], "Windows (x86_64-pc-windows-msvc)");
    assert_eq!(
        aggregate["needs"],
        serde_yaml::to_value([
            "scope",
            "windows-tests",
            "windows-features",
            "windows-corpus",
            "windows-release",
        ])
        .unwrap()
    );
    assert_eq!(
        aggregate["if"],
        "always() && (needs.scope.result != 'success' || needs.scope.outputs.full == 'true')"
    );
    let steps = workflow_steps(&workflow, "windows");
    let index = workflow_step_index(steps, "run", "SCOPE_RESULT");
    assert_default_success_gate(&steps[index]);
    assert_eq!(steps[index]["shell"], "bash");
    let names = [
        "SCOPE_RESULT",
        "TEST_RESULT",
        "FEATURES_RESULT",
        "CORPUS_RESULT",
        "RELEASE_RESULT",
    ];
    for (name, job) in names.iter().zip([
        "scope",
        "windows-tests",
        "windows-features",
        "windows-corpus",
        "windows-release",
    ]) {
        assert_eq!(
            steps[index]["env"][*name],
            format!("${{{{ needs.{job}.result }}}}")
        );
    }
    let script = workflow_run(steps, index);
    for failed in 0..=names.len() {
        for result in ["failure", "cancelled", "skipped", ""] {
            let mut command = Command::new("bash");
            command.args(["-euo", "pipefail", "-c", script]);
            for (i, name) in names.iter().enumerate() {
                command.env(name, if i == failed { result } else { "success" });
            }
            let output = command.output().unwrap();
            assert_eq!(
                output.status.success(),
                failed == names.len(),
                "lane {failed}: {result}"
            );
        }
    }
    assert_eq!(workflow["concurrency"]["cancel-in-progress"], true);
    assert_eq!(
        workflow["concurrency"]["group"],
        "ci-${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}"
    );
}

#[test]
fn ci_centralizes_rust_formatting_in_the_linux_format_job() {
    let makefile = normalize_line_endings(fs::read_to_string("Makefile").expect("Makefile"));
    assert!(makefile.contains("fmt:\n\tcargo fmt --all --check"));
    // A separately staged Git consumer has its own manifest and formatting
    // check. Native repository jobs must use the centralized format result.
    let yaml = workflow_yaml(".github/workflows/ci.yml");
    let fmt = workflow_steps(&yaml, "fmt");
    let index = workflow_step_index(fmt, "run", "make --silent fmt");
    assert_default_success_gate(&fmt[index]);
    for platform in [
        "windows-tests",
        "windows-features",
        "windows-corpus",
        "windows-release",
        "macos",
    ] {
        for step in yaml["jobs"][platform]["steps"]
            .as_sequence()
            .expect("native platform steps")
        {
            if let Some(command) = step["run"].as_str() {
                assert!(
                    !command.contains("cargo fmt"),
                    "{platform} must not duplicate the centralized format command"
                );
            }
        }
    }
}

#[test]
fn macos_ci_runs_on_main_and_by_hand_but_not_on_pull_requests() {
    let workflow = workflow_yaml(".github/workflows/ci.yml");
    assert_eq!(workflow["on"]["push"]["branches"][0], "main");
    assert!(workflow["on"].get("workflow_dispatch").is_some());
    assert_eq!(
        workflow["jobs"]["macos"]["if"],
        "needs.scope.outputs.full == 'true' && github.event_name != 'pull_request'"
    );
    assert_eq!(
        workflow["jobs"]["embedding-msrv"]["strategy"]["matrix"]["os"],
        "${{ fromJSON(github.event_name != 'pull_request' \
         && '[\"ubuntu-latest\", \"macos-latest\", \"windows-latest\"]' \
         || '[\"ubuntu-latest\", \"windows-latest\"]') }}"
    );
}

/// The desktop app depends on a Git-only framework. It stays out of the root
/// lock, policy and release workflow, and its own workflow cannot publish.
#[test]
fn desktop_app_stays_outside_the_cli_supply_chain_and_release() {
    let read = |path: &str| fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    assert!(!read("Cargo.lock").contains("git+"));
    assert!(read("deny.toml").contains("allow-git = []"));
    let release = read_release_workflow();
    assert!(!release.contains("gui"));

    let workflow = workflow_yaml(".github/workflows/gui.yml");
    let read_only: serde_yaml::Value = serde_yaml::from_str("contents: read").unwrap();
    assert_eq!(workflow["permissions"], read_only);
    let jobs = workflow["jobs"].as_mapping().unwrap();
    assert!(jobs.values().all(|job| job.get("permissions").is_none()));
    assert_eq!(
        workflow["jobs"]["gui"]["strategy"]["matrix"]["os"],
        workflow_yaml(".github/workflows/ci.yml")["jobs"]["embedding-msrv"]["strategy"]["matrix"]["os"],
        "macOS follows the same policy as ci.yml"
    );
}

#[test]
fn ci_dependency_caches_keep_configuration_identity_and_one_writer() {
    let workflow: serde_yaml::Value = workflow_yaml(".github/workflows/ci.yml");
    let groups = [
        ("clippy", "linux-engine", false),
        ("test", "linux-engine", true),
        ("test-features", "linux-features", true),
        ("package-verify", "linux-engine", false),
        ("source-preflight", "linux-engine", false),
        ("windows-tests", "windows-engine", true),
        ("windows-features", "windows-features", true),
        ("windows-corpus", "windows-engine", false),
        ("windows-release", "windows-release", true),
        ("macos", "macos-engine", true),
    ];
    let mut writers = BTreeMap::new();
    for (job, group, saves) in groups {
        let steps = workflow_steps(&workflow, job);
        let toolchain = workflow_step_index(steps, "uses", "dtolnay/rust-toolchain");
        let cache = workflow_step_index(steps, "uses", "Swatinem/rust-cache");
        assert!(toolchain < cache);
        let config = &steps[cache]["with"];
        let feature_key = if job == "windows-release" {
            "hooks-opencode-sqlite-crt-static"
        } else {
            "hooks-opencode-sqlite"
        };
        assert_eq!(config["shared-key"], format!("{group}-{feature_key}"));
        // This action ignores `key` when `shared-key` is set.
        assert!(config["key"].is_null());
        assert_eq!(config["cache-bin"], false);
        assert_ne!(config["add-rust-environment-hash-key"], false);
        assert_ne!(config["cache-workspace-crates"], true);
        assert_ne!(config["cache-on-failure"], true);
        assert_eq!(config["save-if"] != false, saves);
        if saves {
            *writers.entry(group).or_insert(0) += 1;
        }
    }
    assert!(writers.values().all(|count| *count == 1));
    let msrv_steps = workflow_steps(&workflow, "embedding-msrv");
    let msrv_install = workflow_step_index(msrv_steps, "run", "rustup toolchain install");
    let msrv_cache = workflow_step_index(msrv_steps, "uses", "Swatinem/rust-cache");
    let msrv_check =
        workflow_step_index(msrv_steps, "run", "scripts/embedding-contract-check --msrv");
    assert!(msrv_install < msrv_cache && msrv_cache < msrv_check);
    assert!(workflow_run(msrv_steps, msrv_install).contains("RUSTUP_TOOLCHAIN="));
    assert_eq!(
        msrv_steps[msrv_cache]["with"]["workspaces"],
        "tests/embedding-consumer -> ../../target/embedding-msrv-check"
    );
    assert_eq!(msrv_steps[msrv_cache]["with"]["cache-bin"], false);
    // Unpruned `actions/cache` over `target/` previously saved ~8 GB per branch
    // across `embedding-msrv`, `package-verify`, and `source-preflight`,
    // evicting every platform's test cache from GitHub's 10 GB pool.
    for (job, def) in workflow["jobs"].as_mapping().unwrap() {
        for step in def["steps"].as_sequence().unwrap() {
            if step["uses"]
                .as_str()
                .is_some_and(|uses| uses.starts_with("actions/cache@"))
            {
                let path = step["with"]["path"].as_str().unwrap_or_default();
                assert!(
                    !path.lines().any(|line| line.trim() == "target"),
                    "{}: raw actions/cache must not archive unpruned target/",
                    job.as_str().unwrap()
                );
            }
        }
    }
    for (a, b) in [("clippy", "test"), ("windows-tests", "windows-corpus")] {
        let config = |job| {
            let steps = workflow_steps(&workflow, job);
            &steps[workflow_step_index(steps, "uses", "Swatinem/rust-cache")]["with"]["shared-key"]
        };
        assert_eq!(config(a), config(b));
    }
}

#[test]
fn release_static_crt_is_scoped_to_windows_and_pe_check_fails_closed() {
    let workflow = read_release_workflow();
    assert_eq!(workflow.matches("target-feature=+crt-static").count(), 1);
    let yaml = serde_yaml::from_str(&workflow).expect("release YAML");
    let steps = workflow_steps(&yaml, "build");
    let unix = workflow_step_index(
        steps,
        "run",
        "cargo build --locked --release --target ${{ matrix.target }}",
    );
    let windows = workflow_step_index(steps, "run", "target-feature=+crt-static");
    let unix_build = workflow_run(steps, unix);
    assert!(!unix_build.contains("crt-static"));
    assert_eq!(steps[unix]["if"], "runner.os == 'macOS'");
    assert_eq!(
        steps[windows]["if"],
        "matrix.target == 'x86_64-pc-windows-msvc'"
    );
    assert_eq!(steps[windows]["shell"], "pwsh");
    for index in [unix, windows] {
        assert_not_ignored(&steps[index]);
    }
    assert_text(
        "release Windows build step",
        workflow_run(steps, windows),
        &[
            "$env:RUSTFLAGS = '-C target-feature=+crt-static'",
            "cargo build --locked --release --target x86_64-pc-windows-msvc",
        ],
        &[],
    );
    assert_text(
        "scripts/verify-windows-runtime.ps1",
        &fs::read_to_string("scripts/verify-windows-runtime.ps1")
            .expect("Windows runtime verifier"),
        &[
            // Forbidden DLL families the PE check rejects.
            "VCRUNTIME",
            "MSVCP",
            "MSVCR",
            "CONCRT",
            "dumpbin.exe",
            "Image has the following dependencies:",
            "$global:LASTEXITCODE = 0",
            "$LASTEXITCODE -ne 0",
        ],
        &["Get-Command dumpbin.exe", "continue-on-error"],
    );
    // The release workflow must not bundle or install the VC++ runtime.
    assert_text(
        ".github/workflows/release.yml",
        &workflow,
        &[],
        &[
            "vc_redist",
            "VCRUNTIME140.dll",
            "MSVCP140.dll",
            "-DumpbinPath",
        ],
    );
}

#[test]
fn public_docs_distinguish_published_static_crt_policy_from_clean_host_proof() {
    let flat = |path: &str| {
        normalize_line_endings(fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}")))
            .replace('\n', " ")
    };
    assert_text(
        "docs/install.md",
        &flat("docs/install.md"),
        &[
            "statically link the applicable MSVC CRT",
            "do not require a separately installed Microsoft Visual C++ Redistributable",
            "does not apply retroactively",
        ],
        &[],
    );
    assert_doc_links_to(
        "docs/install.md",
        &["docs/versioning.md", "docs/source-validation-matrix.md"],
    );
    assert_text(
        "release/README.md",
        &flat("release/README.md"),
        &[
            // Windows artifact identity.
            "`telltale.exe`",
            "`x86_64-pc-windows-msvc`",
            "does not require a separately installed Microsoft",
            "Microsoft runtime DLLs are not bundled",
        ],
        &[],
    );
}

#[cfg(unix)]
#[test]
fn release_workflow_requires_exact_current_tag_target_archive_set() {
    let workflow = workflow_yaml(".github/workflows/release.yml");
    assert_release_publication_gates(&workflow);
    assert_release_archive_gates(&workflow);
    let steps = workflow_steps(&workflow, "release");
    let script = workflow_run(
        steps,
        workflow_step_index(
            steps,
            "run",
            "telltale-${GITHUB_REF_NAME}-x86_64-unknown-linux-gnu.tar.gz",
        ),
    );

    let targets = [
        "x86_64-unknown-linux-gnu.tar.gz",
        "aarch64-unknown-linux-gnu.tar.gz",
        "x86_64-unknown-linux-musl.tar.gz",
        "aarch64-unknown-linux-musl.tar.gz",
        "x86_64-apple-darwin.tar.gz",
        "aarch64-apple-darwin.tar.gz",
        "x86_64-pc-windows-msvc.zip",
    ];
    for target in targets {
        assert!(
            script.contains(&format!("telltale-${{GITHUB_REF_NAME}}-{target}")),
            "workflow is missing canonical target {target}"
        );
    }
    let built = workflow["jobs"]["build"]["strategy"]["matrix"]["include"]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|row| {
            let field = |name: &str| row[name].as_str().unwrap();
            format!("{}.{}", field("target"), field("archive"))
        })
        .collect::<Vec<_>>();
    assert_eq!(built, targets, "every built archive must be published");
    let checksums = workflow_run(steps, workflow_step_index(steps, "run", "sha256sum"));
    assert!(
        checksums.contains(&format!("-eq {}", targets.len() + 1)),
        "SHA256SUMS must cover every archive and the SBOM"
    );
    let temp = tempdir().expect("tempdir");
    let downloads = temp.path().join("release-downloads");
    fs::create_dir(&downloads).expect("release downloads");
    for target in targets {
        fs::write(
            downloads.join(format!("telltale-v0.5.0-rc.1-{target}")),
            b"synthetic archive",
        )
        .expect("synthetic archive");
    }

    let run = |expected_success: bool| {
        let output = Command::new("bash")
            .args(["-euo", "pipefail", "-c", script])
            .env_remove("BASH_ENV")
            .env("GITHUB_REF_NAME", "v0.5.0-rc.1")
            .current_dir(temp.path())
            .output()
            .expect("run archive validation");
        assert_eq!(
            output.status.success(),
            expected_success,
            "archive validation output: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    };

    let windows_target = downloads.join("telltale-v0.5.0-rc.1-x86_64-pc-windows-msvc.zip");
    let restore_windows_target = || {
        fs::write(&windows_target, b"synthetic archive").expect("restore canonical archive");
    };

    run(true);
    fs::remove_file(&windows_target).expect("remove canonical archive");
    run(false);
    restore_windows_target();

    fs::remove_file(&windows_target).expect("remove canonical archive");
    fs::create_dir(&windows_target).expect("same-count directory archive");
    run(false);
    fs::remove_dir(&windows_target).expect("remove same-count directory archive");
    restore_windows_target();

    fs::remove_file(&windows_target).expect("remove canonical archive");
    fs::write(
        downloads.join("telltale-v0.5.0-rc.1-x86_64-pc-windows-msvc.tar.gz"),
        b"wrong extension",
    )
    .expect("wrong-extension archive");
    run(false);
    fs::remove_file(downloads.join("telltale-v0.5.0-rc.1-x86_64-pc-windows-msvc.tar.gz"))
        .expect("remove wrong-extension archive");
    restore_windows_target();

    fs::remove_file(&windows_target).expect("remove canonical archive");
    fs::write(
        downloads.join("telltale-v0.5.0-x86_64-pc-windows-msvc.zip"),
        b"wrong tag",
    )
    .expect("wrong-tag archive");
    run(false);
    fs::remove_file(downloads.join("telltale-v0.5.0-x86_64-pc-windows-msvc.zip"))
        .expect("remove wrong-tag archive");
    restore_windows_target();

    fs::remove_file(&windows_target).expect("remove canonical archive");
    fs::write(
        downloads.join("telltale-v0.5.0-rc.1-x86_64-pc-windows-msvc-copy.zip"),
        b"alternate target",
    )
    .expect("alternate target archive");
    run(false);

    fs::remove_file(downloads.join("telltale-v0.5.0-rc.1-x86_64-pc-windows-msvc-copy.zip"))
        .expect("remove alternate target archive");
    restore_windows_target();

    fs::remove_file(&windows_target).expect("remove canonical archive");
    let symlink_target = temp.path().join("symlink-target");
    fs::write(&symlink_target, b"symlink target").expect("symlink target");
    symlink(&symlink_target, &windows_target).expect("canonical archive symlink");
    run(false);
    fs::remove_file(&windows_target).expect("remove canonical archive symlink");
    restore_windows_target();

    fs::write(
        downloads.join("telltale-v0.5.0-rc.1-x86_64-pc-windows-msvc-copy.zip"),
        b"extra target",
    )
    .expect("extra target archive");
    run(false);
    fs::remove_file(downloads.join("telltale-v0.5.0-rc.1-x86_64-pc-windows-msvc-copy.zip"))
        .unwrap();

    for extra in [".unexpected", "notes.txt"] {
        fs::write(downloads.join(extra), b"unexpected artifact").unwrap();
        run(false);
        fs::remove_file(downloads.join(extra)).unwrap();
    }
    let sbom = downloads.join("telltale-sbom.cdx.json");
    fs::write(&sbom, b"synthetic SBOM").unwrap();
    run(true);
    fs::remove_file(&sbom).unwrap();
    symlink(&symlink_target, &sbom).unwrap();
    run(false);
}

#[test]
fn release_workflow_has_ci_safe_preflight_and_native_smoke_gates() {
    let workflow = workflow_yaml(".github/workflows/release.yml");
    assert_release_preflight_gates(&workflow);
    let installer = fs::read_to_string("scripts/install-telltale").expect("installer script");
    assert!(installer.contains("INSTALLER_PROVENANCE=\"git-blob\""));
    assert!(!installer.contains("INSTALLER_COMMIT="));
}

#[cfg(unix)]
#[test]
fn ci_scope_reduces_only_draft_and_documentation_only_pull_requests() {
    let workflow: serde_yaml::Value = workflow_yaml(".github/workflows/ci.yml");
    // Without ready_for_review, a draft marked ready would never get full CI.
    let types = workflow["on"]["pull_request"]["types"]
        .as_sequence()
        .expect("pull request event types");
    for event in ["opened", "synchronize", "reopened", "ready_for_review"] {
        assert!(types.iter().any(|t| t == event), "missing {event}");
    }
    let always = [
        "scope",
        "fmt",
        "clippy",
        "test",
        "test-features",
        "security",
    ];
    for (id, job) in workflow["jobs"].as_mapping().expect("CI jobs") {
        let id = id.as_str().expect("job id");
        if always.contains(&id) {
            assert!(job["if"].is_null(), "{id} must run for every event");
        } else if id == "windows" {
            // The aggregate's needs and condition are pinned exactly by
            // windows_aggregate_requires_every_lane_to_succeed.
        } else if id == "macos" {
            // macos_ci_runs_on_main_and_by_hand_but_not_on_pull_requests.
            assert_eq!(job["needs"], "scope", "{id}");
        } else if id == "linux-release" {
            assert_eq!(job["needs"], "scope", "{id}");
            assert_eq!(
                job["if"], "needs.scope.outputs.linux_release == 'true'",
                "{id}"
            );
        } else {
            assert_eq!(job["needs"], "scope", "{id}");
            assert_eq!(job["if"], "needs.scope.outputs.full == 'true'", "{id}");
        }
    }

    let steps = workflow_steps(&workflow, "scope");
    let script = workflow_run(steps, workflow_step_index(steps, "run", "GITHUB_OUTPUT"));
    let scope = |event: &str, draft: &str, changed: Option<&str>| {
        let temp = tempdir().unwrap();
        let git = temp.path().join("git");
        write_executable(
            &git,
            "#!/bin/sh\nset -eu\n[ -z \"${GIT_FAIL-}\" ] || exit 128\n[ \"$*\" = 'diff --name-only HEAD^1 HEAD' ] || exit 97\nprintf '%s' \"$CHANGED\"\n",
        );
        let output_file = temp.path().join("github-output");
        let mut command = Command::new("/bin/bash");
        command
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", temp.path().display()))
            .env("GITHUB_OUTPUT", &output_file)
            .env("EVENT_NAME", event)
            .env("DRAFT", draft)
            .args(["-e", "-c", script]);
        match changed {
            Some(files) => command.env("CHANGED", files),
            None => command.env("GIT_FAIL", "1"),
        };
        let output = command.output().unwrap();
        output
            .status
            .success()
            .then(|| fs::read_to_string(&output_file).unwrap())
    };
    let full = Some("full=true\nlinux_release=false\n".to_owned());
    let full_and_linux_release = Some("full=true\nlinux_release=true\n".to_owned());
    let reduced = Some("full=false\nlinux_release=false\n".to_owned());
    // Pushes and drafts never read the diff: a failing git proves it.
    assert_eq!(scope("push", "", None), full);
    assert_eq!(scope("pull_request", "true", None), reduced);
    assert_eq!(
        scope(
            "pull_request",
            "false",
            Some("docs/install.md\nREADME.md\nCHANGELOG.md\n")
        ),
        reduced
    );
    assert_eq!(scope("workflow_dispatch", "", None), full_and_linux_release);
    for changed in [
        "docs/install.md\nCargo.lock\n",
        "README.md\n.github/workflows/ci.yml\n",
        ".github/workflows/release.yml\n",
        "rust-toolchain.toml\n",
        ".cargo/config.toml\n",
        "Cargo.toml\n",
        "build.rs\n",
        "src/main.rs\ncrates/telltale-detect/Cargo.toml\n",
        "scripts/build-linux-release\n",
        "scripts/verify-linux-runtime\n",
    ] {
        assert_eq!(
            scope("pull_request", "false", Some(changed)),
            full_and_linux_release,
            "{changed:?}"
        );
    }
    for changed in [
        "crates/telltale-cli/README.md\n",
        "tests/embedding-consumer/Cargo.lock\n",
        "tests/embedding-consumer/Cargo.toml\n",
        "src/main.rs\ncrates/telltale-detect/src/lib.rs\n",
        ".github/workflows/release-native-verify.yml\n",
        "docs-old/notes.md\n",
        "src/docs/README.md\n",
        "",
    ] {
        assert_eq!(
            scope("pull_request", "false", Some(changed)),
            full,
            "{changed:?}"
        );
    }
    assert_eq!(
        scope("pull_request", "false", None),
        None,
        "git failure must fail"
    );
}

/// How the release workflow installs the validator, and the CI job that tries it before
/// a tag.
const PINNED_VALIDATOR: &str =
    "--require-hashes --only-binary :all: -r scripts/event-validator-requirements.txt";

#[test]
fn release_validator_requirements_are_pinned_by_hash() {
    let text = fs::read_to_string("scripts/event-validator-requirements.txt").unwrap();
    let lines = text.lines().filter(|line| !line.starts_with('#'));
    let text = lines.collect::<Vec<_>>().join("\n").replace("\\\n", " ");
    let mut names = Vec::new();
    for requirement in text.lines() {
        let (package, hashes) = requirement.split_once("--hash=").expect(requirement);
        let (name, _) = package.split_once("==").expect(requirement);
        names.push(name);
        for hash in hashes.split("--hash=") {
            let digest = hash.trim().strip_prefix("sha256:").expect(requirement);
            assert!(digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
        }
    }
    // The second checks date-time values.
    assert!(names.contains(&"jsonschema") && names.contains(&"rfc3339-validator"));
}

fn assert_validator_bootstrap_jobs(workflow: &serde_yaml::Value, jobs: &[(&str, &[&str])]) {
    for &(job, consumers) in jobs {
        let steps = workflow_steps(workflow, job);
        let setup = workflow_step_index(steps, "run", "-m pip install");
        assert_eq!(steps[setup]["shell"], "bash", "{job}");
        assert!(
            steps[setup]["continue-on-error"].is_null()
                || steps[setup]["continue-on-error"] == false,
            "{job}"
        );
        let condition = if job == "source-preflight" {
            serde_yaml::to_value("steps.identity.outputs.prospective == 'true'").unwrap()
        } else {
            serde_yaml::Value::Null
        };
        assert_eq!(steps[setup]["if"], condition, "{job}");
        let script = workflow_run(steps, setup);
        let python = if job.starts_with("windows-") {
            "python3"
        } else {
            "\"${RUNNER_TEMP}/telltale-schema-venv/bin/python\""
        };
        let packages = if matches!(job, "preflight" | "source-preflight") {
            PINNED_VALIDATOR
        } else {
            "'jsonschema[format-nongpl]>=4.18,<5'"
        };
        assert!(
            script.contains(&format!("{python} -m pip install {packages}\n")),
            "{job}: install into the test interpreter"
        );
        assert!(
            script.contains(&format!("{python} scripts/validate-event-jsonl --help")),
            "{job}: probe the actual driver"
        );
        if !job.starts_with("windows-") {
            assert!(
                script.contains("python3 -m venv \"${RUNNER_TEMP}/telltale-schema-venv\""),
                "{job}: isolate from externally managed Python"
            );
            assert!(script.contains("printf '%s\\n' \"${RUNNER_TEMP}/telltale-schema-venv/bin\" >> \"${GITHUB_PATH}\""), "{job}: tests must use the provisioned interpreter");
        }
        for consumer in consumers {
            let matches = steps
                .iter()
                .enumerate()
                .filter(|(_, step)| {
                    step["run"]
                        .as_str()
                        .is_some_and(|run| run.contains(consumer))
                })
                .collect::<Vec<_>>();
            assert!(!matches.is_empty(), "{job}: missing consumer {consumer}");
            for (index, step) in matches {
                assert!(setup < index, "{job}: bootstrap must precede {consumer}");
                assert_eq!(
                    step["if"], condition,
                    "{job}: consumer must share the prerequisite condition"
                );
            }
        }
    }
}

fn assert_ci_validator_bootstrap(workflow: &serde_yaml::Value) {
    assert_validator_bootstrap_jobs(
        workflow,
        &[
            ("test", &["ci-linux-test-default"]),
            ("test-features", &["ci-linux-test-features"]),
            ("windows-tests", &["cargo test"]),
            ("windows-features", &["cargo test"]),
            ("windows-release", &["windows_lifecycle.ps1"]),
            ("macos", &["cargo test"]),
            ("source-preflight", &["release-preflight"]),
        ],
    );
    let windows = workflow_steps(workflow, "windows-release");
    let lifecycle = workflow_step_index(windows, "run", "windows_lifecycle.ps1");
    assert!(
        workflow_run(windows, lifecycle).contains("-Python python3"),
        "lifecycle validation must reuse the same interpreter"
    );
}

#[test]
fn windows_lifecycle_diagnostics_are_command_and_exact_file_scoped() {
    let script = fs::read_to_string("tests/windows_lifecycle.ps1").unwrap();
    assert_text(
        "tests/windows_lifecycle.ps1",
        &script,
        &[
            // The controlled-lock characterization needs command-scoped
            // original error capture.
            "function Get-TestSharingError",
            "-ErrorVariable uninstallErrors",
            "command-scoped errors retain original sharing violation",
            "function Assert-TestDiagnosticTarget",
            "function Get-TestLockUsers",
            "RmRegisterResources(session, 1, new[] { path }, 0, null, 0, null)",
            "ProcessInfo[16]",
            "count > 8",
            "[Math]::Min(32, $Records.Count)",
            "[Math]::Min(4096,",
            "RmEndSession(session)",
            // Selected installer operations must retain command-scoped
            // original errors.
            "function Invoke-TestDiagnosticInstall",
            "$record.InvocationInfo.ScriptName, $installer,",
            "'uninstall-telltale.ps1', 'install-telltale.ps1'",
            "function Get-TestFileDiagnostic",
            "Get-TestLockUsers $path $probeFailure",
            "staged-file query requires an observed sharing refusal",
            "stage diagnostics preserve open lock and all protected bytes",
            "stage diagnostics do not release or remediate the lock",
        ],
        // Broad or mutating probes.
        &[
            "Get-Process",
            "Get-CimInstance",
            "Get-WmiObject",
            "Process.GetProcesses",
            "RmShutdown",
            "RmRestart(",
            "$global:Error",
            ".Exception.Message",
            ".InvocationInfo.Line",
            ".PositionMessage",
            ".TargetObject",
            ".AppName",
            ".ServiceName",
        ],
    );
    let target_guard = script
        .split("function Assert-TestDiagnosticTarget")
        .nth(1)
        .unwrap()
        .split("function Get-TestLockUsers")
        .next()
        .unwrap();
    let lexical_scope = target_guard
        .find("$full.StartsWith($diagnosticRoot +")
        .unwrap();
    let file_probe = target_guard.find("Get-TTPath $full").unwrap();
    assert!(lexical_scope < file_probe);
    assert_text(
        "Assert-TestDiagnosticTarget",
        target_guard,
        &[
            "[IO.Path]::GetFileName($diagnosticRoot) -cnotmatch",
            "$diagnosticRoot = $script:temp",
            "$diagnosticLayout = $script:testLayout",
            "Assert-TTFile $full -Owned",
            "$leaf -cnotin $allowed",
            "Assert-TTOwner $directory",
        ],
        &[],
    );
    assert_eq!(
        script
            .matches("Invoke-TestDiagnosticInstall $layout")
            .count(),
        6
    );
    let file_diagnostic = script
        .split("function Get-TestFileDiagnostic")
        .nth(1)
        .unwrap()
        .split("function Invoke-TestDiagnosticInstall")
        .next()
        .unwrap();
    assert!(
        file_diagnostic
            .find("$entry.exclusive_probe = 'refused'")
            .unwrap()
            < file_diagnostic
                .find("Get-TestLockUsers $path $probeFailure")
                .unwrap()
    );
    let attribution = script
        .split("function Get-TestLockUsers")
        .nth(1)
        .unwrap()
        .split("function Get-TestFileDiagnostic")
        .next()
        .unwrap();
    assert_text(
        "Get-TestLockUsers",
        attribution,
        &["$null -eq $Refusal", "$_.hresult -eq -2147024864"],
        &[],
    );
    assert!(
        attribution
            .find("$checked = Assert-TestDiagnosticTarget $Path")
            .unwrap()
            < attribution.find("::Query($checked)").unwrap()
    );
}

#[test]
fn windows_lifecycle_recovery_false_diagnostics_remain_narrow() {
    let lf = normalize_line_endings(fs::read_to_string("tests/windows_lifecycle.ps1").unwrap());
    let crlf = lf.replace('\n', "\r\n");
    for script in [&lf, &crlf] {
        assert_windows_recovery_diagnostics(script);
    }
}

fn assert_windows_recovery_diagnostics(script: &str) {
    let script = normalize_line_endings(script.to_owned());
    let install = script
        .split("function Invoke-TestDiagnosticInstall")
        .nth(1)
        .unwrap()
        .split("function Write-TestFailure")
        .next()
        .unwrap();
    assert!(
        install.contains(
            "$script:testScenario -cnotin @('fresh', 'partial-rollback', 'recovery-False')"
        ),
        "command-local installer capture must select recovery-False, not every recovery scenario"
    );
    assert!(install.contains("$installErrors = @()"));
    assert!(install.contains("-ErrorVariable installErrors"));
    assert!(install.contains("Write-TestFailure $failure (Get-TestSharingError $installErrors)"));
    assert!(install.contains("\n        throw\n"));

    let recovery = script
        .split("foreach ($replace in @($false, $true))")
        .nth(1)
        .unwrap()
        .split("foreach ($freshActivation")
        .next()
        .unwrap();
    assert!(recovery.contains("New-TestLayout \"recovery-$replace\""));
    assert!(recovery.contains(
        "if (-not $replace) { Invoke-TestDiagnosticInstall $layout $binary }\n        else { & $installer @layout -DevelopmentBinary $binary }"
    ));
    assert_eq!(recovery.matches("Invoke-TestDiagnosticInstall").count(), 1);
    assert_eq!(
        recovery
            .matches("& $installer @layout -DevelopmentBinary $binary")
            .count(),
        2,
        "initial installs and recovery-True must retain their original invocation"
    );
    assert!(
        recovery.find("Set-TTCreatedOwner $stage").unwrap()
            < recovery.find("Invoke-TestDiagnosticInstall").unwrap(),
        "capture must cover the invocation after the interrupted transaction is seeded"
    );

    let attribution = script
        .split("function Get-TestLockUsers")
        .nth(1)
        .unwrap()
        .split("function Get-TestFileDiagnostic")
        .next()
        .unwrap();
    assert!(attribution.contains(
        "$leaf -ceq 'staged.exe' -and ($script:testScenario -cnotin @('fresh', 'partial-rollback', 'controlled-stage-lock', 'recovery-False')"
    ));
    let file_diagnostic = script
        .split("function Get-TestFileDiagnostic")
        .nth(1)
        .unwrap()
        .split("function Invoke-TestDiagnosticInstall")
        .next()
        .unwrap();
    assert!(file_diagnostic.contains(
        "$Name -ceq 'staged.exe' -and $script:testScenario -cin @('fresh', 'partial-rollback', 'controlled-stage-lock', 'recovery-False')"
    ));
    assert_eq!(
        file_diagnostic
            .matches("Get-TestLockUsers $path $probeFailure")
            .count(),
        1
    );
}

#[test]
fn windows_rollback_keeps_its_original_error_and_installer_has_no_test_hooks() {
    let script = normalize_line_endings(fs::read_to_string("tests/windows_lifecycle.ps1").unwrap());
    // The #147 pre-rollback breakpoint capture was temporary and is removed;
    // the shared-stage-reader scenario keeps the real swap refusal under test.
    assert!(!std::path::Path::new("tests/windows_lifecycle_pre_rollback.ps1").exists());
    assert!(!std::path::Path::new("tests/windows_lifecycle_breakpoints.ps1").exists());
    assert_text(
        "tests/windows_lifecycle.ps1",
        &script,
        &[
            "'refused swap retains its original native sharing error at the installer swap'",
            "public class InjectedRegistrationInterruption : IOException",
            "-ExpectedExceptionType 'TelltaleLifecycleTests.InjectedRegistrationInterruption'",
            "unrelated failure cannot satisfy the registration interruption assertion",
        ],
        &["PreRollback"],
    );
    assert_text(
        "scripts/install-telltale.ps1",
        &normalize_line_endings(fs::read_to_string("scripts/install-telltale.ps1").unwrap()),
        &["$failure = $_\n        try { Restore-TTTransaction $install $data | Out-Null }"],
        &["Set-PSBreakpoint", "PreRollback"],
    );
}

#[test]
fn ci_validator_bootstrap_precedes_consumers_and_rejects_bypasses() {
    let workflow: serde_yaml::Value = workflow_yaml(".github/workflows/ci.yml");
    assert_ci_validator_bootstrap(&workflow);
    for job in [
        "test",
        "test-features",
        "windows-tests",
        "windows-features",
        "windows-release",
        "macos",
        "source-preflight",
    ] {
        for fault in [
            "missing",
            "late",
            "wrong-interpreter",
            "ignore-failure",
            "wrong-condition",
            "missing-format-extra",
        ] {
            let mut bad = workflow.clone();
            let steps = bad["jobs"][job]["steps"].as_sequence_mut().unwrap();
            let setup = workflow_step_index(steps, "run", "-m pip install");
            match fault {
                "missing" => {
                    steps.remove(setup);
                }
                "late" => {
                    let step = steps.remove(setup);
                    steps.push(step);
                }
                "wrong-interpreter" => {
                    steps[setup]["run"] = serde_yaml::to_value(
                        workflow_run(steps, setup).replace("python3", "python"),
                    )
                    .unwrap()
                }
                "ignore-failure" => {
                    steps[setup]["continue-on-error"] = serde_yaml::to_value(true).unwrap()
                }
                "wrong-condition" => steps[setup]["if"] = serde_yaml::to_value("always()").unwrap(),
                "missing-format-extra" => {
                    steps[setup]["run"] = serde_yaml::to_value(
                        workflow_run(steps, setup)
                            .replace("[format-nongpl]", "")
                            .replace("--require-hashes ", ""),
                    )
                    .unwrap()
                }
                _ => unreachable!(),
            }
            assert!(
                std::panic::catch_unwind(|| assert_ci_validator_bootstrap(&bad)).is_err(),
                "accepted {job}/{fault}"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn ci_validator_bootstrap_propagates_install_and_probe_failures() {
    let ci = workflow_yaml(".github/workflows/ci.yml");
    let release = workflow_yaml(".github/workflows/release.yml");
    for (workflow, job) in [
        (&ci, "test"),
        (&ci, "test-features"),
        (&ci, "windows-tests"),
        (&ci, "windows-features"),
        (&ci, "windows-release"),
        (&ci, "macos"),
        (&ci, "source-preflight"),
        (&release, "preflight"),
    ] {
        let steps = workflow_steps(workflow, job);
        let script = workflow_run(steps, workflow_step_index(steps, "run", "-m pip install"));
        for (install, probe) in [(0, 0), (17, 0), (0, 19)] {
            let temp = tempdir().unwrap();
            let python = temp.path().join("python3");
            let stand_in = "#!/bin/sh\nset -eu\nprintf '%s\\n' \"$*\" >> \"$CALLS\"\ncase \"$1:$2\" in\n-m:venv) exit 0;;\n-m:pip) exit \"$INSTALL_EXIT\";;\nscripts/validate-event-jsonl:--help) exit \"$PROBE_EXIT\";;\n*) exit 93;;\nesac\n";
            write_executable(&python, stand_in);
            let bin = temp.path().join("telltale-schema-venv/bin");
            fs::create_dir_all(&bin).unwrap();
            write_executable(&bin.join("python"), stand_in);
            let calls = temp.path().join("calls.txt");
            let after = temp.path().join("after-setup");
            let output = Command::new("/bin/bash")
                .env_clear()
                .env("PATH", temp.path())
                .env("CALLS", &calls)
                .env("INSTALL_EXIT", install.to_string())
                .env("PROBE_EXIT", probe.to_string())
                .env("AFTER", &after)
                .env("RUNNER_TEMP", temp.path())
                .env("GITHUB_PATH", temp.path().join("github-path"))
                .current_dir(temp.path())
                .args(["-euo", "pipefail", "-c"])
                .arg(format!("{script}\nprintf reached > \"$AFTER\""))
                .output()
                .unwrap();
            assert_eq!(
                output.status.code(),
                Some(if install != 0 { install } else { probe }),
                "{job}: {}",
                native_output(&output)
            );
            assert_eq!(after.exists(), install == 0 && probe == 0, "{job}");
            let mut expected = Vec::new();
            if !job.starts_with("windows-") {
                expected.push(format!(
                    "-m venv {}",
                    temp.path().join("telltale-schema-venv").display()
                ));
            }
            let packages = if matches!(job, "preflight" | "source-preflight") {
                PINNED_VALIDATOR
            } else {
                "jsonschema[format-nongpl]>=4.18,<5"
            };
            expected.push(format!("-m pip install {packages}"));
            if install == 0 {
                expected.push("scripts/validate-event-jsonl --help".to_owned());
            }
            assert_eq!(
                fs::read_to_string(calls)
                    .unwrap()
                    .lines()
                    .collect::<Vec<_>>(),
                expected,
                "{job}"
            );
            if !job.starts_with("windows-") && install == 0 && probe == 0 {
                assert_eq!(
                    fs::read_to_string(temp.path().join("github-path"))
                        .unwrap()
                        .trim(),
                    bin.to_str().unwrap()
                );
            }
        }
    }
}

#[test]
fn release_workflow_validator_bootstrap_precedes_consumers() {
    let workflow: serde_yaml::Value = workflow_yaml(".github/workflows/release.yml");
    let consumers = [(
        "preflight",
        &["cargo test", "release-public-docs-check"][..],
    )];
    assert_validator_bootstrap_jobs(&workflow, &consumers);
    for fault in [
        "missing",
        "late",
        "ignored",
        "conditional",
        "without-hashes",
    ] {
        let mut bad = workflow.clone();
        let steps = bad["jobs"]["preflight"]["steps"].as_sequence_mut().unwrap();
        let setup = workflow_step_index(steps, "run", "-m pip install");
        match fault {
            "missing" => {
                steps.remove(setup);
            }
            "late" => {
                let step = steps.remove(setup);
                steps.push(step);
            }
            "ignored" => steps[setup]["continue-on-error"] = serde_yaml::to_value(true).unwrap(),
            "conditional" => steps[setup]["if"] = serde_yaml::to_value("always()").unwrap(),
            "without-hashes" => {
                steps[setup]["run"] = serde_yaml::to_value(
                    workflow_run(steps, setup).replace("--require-hashes ", ""),
                )
                .unwrap()
            }
            _ => unreachable!(),
        }
        assert!(
            std::panic::catch_unwind(|| assert_validator_bootstrap_jobs(&bad, &consumers)).is_err(),
            "accepted {fault}"
        );
    }
}

#[test]
fn release_native_validator_bootstrap_includes_format_dependency() {
    let workflow = workflow_yaml(".github/workflows/release-native-verify.yml");
    let steps = workflow_steps(&workflow, "verify");
    for (condition, python) in [
        ("runner.os == 'Windows'", "python"),
        (
            "runner.os != 'Windows'",
            "\"${RUNNER_TEMP}/telltale-schema-venv/bin/python\"",
        ),
    ] {
        let setup = steps
            .iter()
            .position(|step| {
                step["if"] == condition
                    && step["run"]
                        .as_str()
                        .is_some_and(|run| run.contains("-m pip install"))
            })
            .unwrap();
        let execute = steps
            .iter()
            .position(|step| {
                step["if"] == condition
                    && step["run"]
                        .as_str()
                        .is_some_and(|run| run.contains("--event-validator"))
            })
            .unwrap();
        assert!(setup < execute);
        assert!(steps[setup]["continue-on-error"].is_null());
        let script = workflow_run(steps, setup);
        assert!(script.contains("'jsonschema[format-nongpl]>=4.18,<5'"));
        assert!(script.contains(&format!("{python} scripts/validate-event-jsonl --help")));
        if python == "python" {
            assert_eq!(
                script.matches("if ($LASTEXITCODE -ne 0)").count(),
                2,
                "both native commands must fail closed"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn ci_validator_bootstrap_local_gate_uses_uv_before_execution() {
    let temp = tempdir().unwrap();
    let uv = temp.path().join("uv");
    write_executable(
        &uv,
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$CALLS\"\nexit 17\n",
    );
    let calls = temp.path().join("calls.txt");
    // The fake uv never starts scripts/ci-local (and never installs anything).
    let output = Command::new("make")
        .env_clear()
        .env(
            "PATH",
            format!(
                "{}:{}",
                temp.path().display(),
                std::env::var("PATH").unwrap()
            ),
        )
        .env("CALLS", &calls)
        .current_dir(temp.path())
        .args(["--no-print-directory", "--silent", "-f"])
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("Makefile"))
        .arg("ci-local")
        .output()
        .unwrap();
    assert!(
        !output.status.success(),
        "local gate must propagate bootstrap failure"
    );
    assert_eq!(
        fs::read_to_string(calls)
            .unwrap()
            .lines()
            .collect::<Vec<_>>(),
        [
            "run",
            "--no-project",
            "--no-config",
            "--with",
            "jsonschema[format-nongpl]>=4.18,<5",
            "--",
            "scripts/ci-local"
        ]
    );
}

#[test]
fn release_workflow_existing_release_guard_is_fail_closed_without_live_calls() {
    let workflow: serde_yaml::Value = workflow_yaml(".github/workflows/release.yml");
    let steps = workflow_steps(&workflow, "release");
    let guard = workflow_step_index(steps, "run", "releases?per_page=100");
    let reserve = workflow_step_index(steps, "run", "gh api --method POST");
    let publish = workflow_step_index(steps, "uses", "softprops/action-gh-release");
    let manifest = workflow_step_index(steps, "run", "REQUIRE_SBOM=1");
    for fault in [
        "missing-guard",
        "duplicate-guard",
        "late-guard",
        "ignore-failure",
        "always",
        "wrong-shell",
        "missing-token",
        "overwrite",
        "wrong-tag",
        "wrong-prerelease",
        "permissions",
        "missing-preflight",
        "manifest-bypass",
        "manifest-noop",
    ] {
        let mut bad = workflow.clone();
        let steps = bad["jobs"]["release"]["steps"].as_sequence_mut().unwrap();
        match fault {
            "missing-guard" => {
                steps.remove(guard);
            }
            "duplicate-guard" => steps.push(steps[guard].clone()),
            "late-guard" => steps.swap(guard, reserve),
            "ignore-failure" => {
                steps[reserve]["continue-on-error"] = serde_yaml::to_value(true).unwrap()
            }
            "always" => steps[guard]["if"] = serde_yaml::to_value("always()").unwrap(),
            "wrong-shell" => steps[reserve]["shell"] = serde_yaml::to_value("sh").unwrap(),
            "missing-token" => steps[guard]["env"] = serde_yaml::Value::Null,
            "overwrite" => {
                steps[publish]["with"]["overwrite_files"] = serde_yaml::to_value(true).unwrap()
            }
            "wrong-tag" => {
                steps[publish]["with"]["tag_name"] = serde_yaml::to_value("latest").unwrap()
            }
            "wrong-prerelease" => {
                steps[publish]["with"]["prerelease"] = serde_yaml::to_value(false).unwrap()
            }
            "manifest-bypass" => {
                steps[manifest]["continue-on-error"] = serde_yaml::to_value(true).unwrap()
            }
            "manifest-noop" => {
                steps[manifest]["run"] = serde_yaml::to_value("REQUIRE_SBOM=1 true").unwrap()
            }
            "permissions" => {
                bad["jobs"]["release"]["permissions"]["id-token"] =
                    serde_yaml::to_value("write").unwrap()
            }
            "missing-preflight" => {
                bad["jobs"]["release"]["needs"] = serde_yaml::to_value(["build"]).unwrap()
            }
            _ => unreachable!(),
        }
        assert!(
            std::panic::catch_unwind(|| assert_release_publication_gates(&bad)).is_err(),
            "accepted {fault}"
        );
    }
}

#[test]
fn release_workflow_selectors_tolerate_presentation_and_pin_changes() {
    let mut workflow: serde_yaml::Value = workflow_yaml(".github/workflows/release.yml");
    let mut ci: serde_yaml::Value = workflow_yaml(".github/workflows/ci.yml");
    for yaml in [&mut workflow, &mut ci] {
        let jobs = yaml["jobs"].as_mapping_mut().unwrap();
        let reordered = jobs
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect::<Vec<_>>();
        *jobs = reordered.into_iter().rev().collect();
        for job in jobs.values_mut() {
            job["name"] = serde_yaml::to_value("Renamed display label").unwrap();
            for step in job["steps"].as_sequence_mut().unwrap() {
                step["name"] = serde_yaml::to_value("Different step wording").unwrap();
                if let Some(action) = step["uses"].as_str() {
                    let (family, _) = action.split_once('@').unwrap();
                    step["uses"] =
                        serde_yaml::to_value(format!("{family}@{}", "a".repeat(40))).unwrap();
                }
            }
        }
        // YAML indentation, mapping order, comments and CRLF do not locate steps.
        let text = format!(
            "# presentation-only change\n{}",
            serde_yaml::to_string(yaml).unwrap()
        )
        .replace('\n', "\r\n");
        *yaml = serde_yaml::from_str(&text).unwrap();
    }
    assert_release_preflight_gates(&workflow);
    assert_release_archive_gates(&workflow);
    assert_windows_ci_gates(&ci);
    assert_ci_metadata_gate(&ci);
    assert_ci_publication_gates(&ci);
    let steps = workflow_steps(&workflow, "release");
    let mut impostor = steps.to_vec();
    let action = workflow_step_index(steps, "uses", "softprops/action-gh-release");
    impostor[action]["uses"] = serde_yaml::to_value(format!(
        "other/softprops/action-gh-release@{}",
        "a".repeat(40)
    ))
    .unwrap();
    assert!(
        std::panic::catch_unwind(|| workflow_step_index(
            &impostor,
            "uses",
            "softprops/action-gh-release"
        ))
        .is_err()
    );
}

#[test]
fn release_workflow_archive_and_preflight_gates_reject_bypass_mutations() {
    let workflow: serde_yaml::Value = workflow_yaml(".github/workflows/release.yml");
    let steps = workflow_steps(&workflow, "release");
    let graph = workflow_step_index(steps, "run", "scripts/generate-sbom.py --check");
    let checksum = workflow_step_index(steps, "run", "xargs -0 sha256sum");
    let sbom = workflow_step_index(
        steps,
        "run",
        "test -f release-downloads/telltale-sbom.cdx.json",
    );
    for fault in [
        "late-graph",
        "ignore-graph-failure",
        "conditional-sbom",
        "sbom-link",
        "missing-archive-gate",
    ] {
        let mut bad = workflow.clone();
        let steps = bad["jobs"]["release"]["steps"].as_sequence_mut().unwrap();
        match fault {
            "late-graph" => steps.swap(graph, checksum),
            "ignore-graph-failure" => {
                steps[graph]["continue-on-error"] = serde_yaml::to_value(true).unwrap()
            }
            "conditional-sbom" => steps[sbom]["if"] = serde_yaml::to_value("false").unwrap(),
            "sbom-link" => {
                steps[sbom]["run"] =
                    serde_yaml::to_value("test -f release-downloads/telltale-sbom.cdx.json")
                        .unwrap()
            }
            "missing-archive-gate" => {
                steps.remove(workflow_step_index(
                    workflow_steps(&workflow, "release"),
                    "run",
                    "telltale-${GITHUB_REF_NAME}-x86_64-unknown-linux-gnu.tar.gz",
                ));
            }
            _ => unreachable!(),
        }
        assert!(
            std::panic::catch_unwind(|| assert_release_archive_gates(&bad)).is_err(),
            "accepted {fault}"
        );
    }
    let mut bad = workflow.clone();
    let steps = bad["jobs"]["preflight"]["steps"].as_sequence_mut().unwrap();
    let fmt = workflow_step_index(steps, "run", "cargo fmt --all --check");
    let removed = steps.remove(fmt);
    // A command in the wrong job must not satisfy a preflight requirement.
    bad["jobs"]["build"]["steps"]
        .as_sequence_mut()
        .unwrap()
        .push(removed);
    assert!(std::panic::catch_unwind(|| assert_release_preflight_gates(&bad)).is_err());
}

#[test]
fn publication_and_semver_gates_are_required_and_reject_bypass_mutations() {
    let release: serde_yaml::Value = workflow_yaml(".github/workflows/release.yml");
    let ci: serde_yaml::Value = workflow_yaml(".github/workflows/ci.yml");
    assert_release_preflight_gates(&release);
    assert_ci_publication_gates(&ci);

    type Change<'a> = &'a dyn Fn(&mut Vec<serde_yaml::Value>, usize);
    let mutate = |workflow: &serde_yaml::Value, job: &str, command: &str, change: Change| {
        let mut bad = workflow.clone();
        let index = workflow_step_index(workflow_steps(workflow, job), "run", command);
        change(bad["jobs"][job]["steps"].as_sequence_mut().unwrap(), index);
        bad
    };
    let remove = |steps: &mut Vec<serde_yaml::Value>, index: usize| {
        steps.remove(index);
    };
    let ignore = |steps: &mut Vec<serde_yaml::Value>, index: usize| {
        steps[index]["continue-on-error"] = serde_yaml::to_value(true).unwrap();
    };
    let conditional = |steps: &mut Vec<serde_yaml::Value>, index: usize| {
        steps[index]["if"] = serde_yaml::to_value("github.event_name == 'never'").unwrap();
    };
    let late = |steps: &mut Vec<serde_yaml::Value>, index: usize| {
        let step = steps.remove(index);
        steps.push(step);
    };
    let noop = |steps: &mut Vec<serde_yaml::Value>, index: usize| {
        steps[index]["run"] = serde_yaml::to_value(format!(
            "{} || true",
            steps[index]["run"].as_str().unwrap().trim()
        ))
        .unwrap();
    };

    let mut release_faults = Vec::new();
    for command in [
        "make --silent semver-tools",
        "make --silent semver-check",
        "make --silent semver-self-test",
        "git fetch --no-tags --force origin main:refs/remotes/origin/main",
    ] {
        for change in [&remove as Change, &ignore, &conditional, &noop] {
            release_faults.push(mutate(&release, "semver", command, change));
        }
    }
    release_faults.push(mutate(
        &release,
        "semver",
        "make --silent semver-tools",
        &late,
    ));
    release_faults.push(mutate(
        &release,
        "preflight",
        "package-publish-dry-run",
        &remove,
    ));
    release_faults.push(mutate(
        &release,
        "preflight",
        "package-publish-dry-run",
        &ignore,
    ));
    for (job, needs) in [
        ("build", serde_yaml::to_value("preflight").unwrap()),
        (
            "release",
            serde_yaml::to_value(["preflight", "build"]).unwrap(),
        ),
    ] {
        let mut bad = release.clone();
        bad["jobs"][job]["needs"] = needs;
        release_faults.push(bad);
    }
    for (key, value) in [
        ("id-token", "write"),
        ("attestations", "write"),
        ("contents", "write"),
    ] {
        let mut bad = release.clone();
        bad["jobs"]["semver"]["permissions"][key] = serde_yaml::to_value(value).unwrap();
        release_faults.push(bad);
    }
    let mut bad = release.clone();
    let checkout = workflow_step_index(
        workflow_steps(&release, "semver"),
        "uses",
        "actions/checkout",
    );
    bad["jobs"]["semver"]["steps"][checkout]["with"]["persist-credentials"] =
        serde_yaml::to_value(true).unwrap();
    release_faults.push(bad);
    // So is signing whatever preflight uploaded, or publishing without a signature.
    type Edit<'a> = &'a dyn Fn(&mut serde_yaml::Value);
    let edits: [Edit; 5] = [
        &|jobs| jobs["preflight"]["permissions"]["id-token"] = "write".into(),
        &|jobs| {
            let steps = jobs["attest-sbom"]["steps"].as_sequence_mut().unwrap();
            steps.remove(workflow_step_index(steps, "run", "--check"));
        },
        &|jobs| {
            let steps = jobs["attest-sbom"]["steps"].as_sequence_mut().unwrap();
            let check = workflow_step_index(steps, "run", "--check");
            steps.swap(check, check + 1);
        },
        &|jobs| {
            let steps = jobs["attest-sbom"]["steps"].as_sequence_mut().unwrap();
            let attest = workflow_step_index(steps, "uses", "actions/attest@");
            steps[attest]["with"]["subject-path"] = "sbom/*".into();
        },
        &|jobs| {
            let needs = ["preflight", "semver", "build"];
            jobs["release"]["needs"] = serde_yaml::to_value(needs).unwrap();
        },
    ];
    for edit in edits {
        let mut bad = release.clone();
        edit(&mut bad["jobs"]);
        release_faults.push(bad);
    }
    // Moving the API tool into the preflight job is rejected.
    let mut bad = release.clone();
    let check = workflow_steps(&release, "semver")
        [workflow_step_index(workflow_steps(&release, "semver"), "run", "semver-check")]
    .clone();
    bad["jobs"]["preflight"]["steps"]
        .as_sequence_mut()
        .unwrap()
        .push(check);
    release_faults.push(bad);
    for (index, bad) in release_faults.iter().enumerate() {
        assert!(
            std::panic::catch_unwind(|| assert_release_preflight_gates(bad)).is_err(),
            "release fault {index} accepted"
        );
    }

    let mut ci_faults = Vec::new();
    for command in [
        "make --silent semver-tools",
        "make --silent semver-check",
        "make --silent semver-self-test",
        "git fetch --no-tags --force origin main:refs/remotes/origin/main",
    ] {
        for change in [&remove as Change, &ignore, &conditional, &noop] {
            ci_faults.push(mutate(&ci, "semver", command, change));
        }
    }
    for change in [&remove as Change, &ignore, &conditional] {
        ci_faults.push(mutate(
            &ci,
            "publish-dry-run",
            "package-publish-dry-run",
            change,
        ));
    }
    for change in [&remove as Change, &late, &ignore] {
        ci_faults.push(mutate(
            &ci,
            "source-preflight",
            "make --silent semver-tools",
            change,
        ));
    }
    ci_faults.push(mutate(
        &ci,
        "source-preflight",
        "make --silent semver-tools",
        &|steps, index| {
            steps[index]["if"] =
                serde_yaml::to_value("steps.identity.outputs.prospective == 'true' && github.event_name == 'pull_request'")
                    .unwrap();
        },
    ));
    for job in ["publish-dry-run", "semver"] {
        let mut bad = ci.clone();
        bad["jobs"][job]["continue-on-error"] = serde_yaml::to_value(true).unwrap();
        ci_faults.push(bad);
        let mut bad = ci.clone();
        bad["jobs"][job]["if"] = serde_yaml::to_value("false").unwrap();
        ci_faults.push(bad);
    }
    let mut bad = ci.clone();
    bad["jobs"]["semver"]["permissions"] =
        serde_yaml::to_value(BTreeMap::from([("contents", "write")])).unwrap();
    ci_faults.push(bad);
    for (index, bad) in ci_faults.iter().enumerate() {
        assert!(
            std::panic::catch_unwind(|| assert_ci_publication_gates(bad)).is_err(),
            "CI fault {index} accepted"
        );
    }
}

#[test]
fn windows_ci_and_metadata_gates_reject_bypass_mutations() {
    let ci: serde_yaml::Value = workflow_yaml(".github/workflows/ci.yml");
    let steps = workflow_steps(&ci, "windows-release");
    let helper = workflow_step_index(steps, "run", "tests\\release_windows_zip.ps1");
    let build = workflow_step_index(steps, "run", "cargo build");
    let rust = workflow_steps(&ci, "windows-tests");
    let clippy = workflow_step_index(rust, "run", "cargo clippy");
    let runtime = workflow_step_index(steps, "run", "scripts\\verify-windows-runtime.ps1");
    let host = workflow_step_index(steps, "run", "windows_host_verification.ps1");
    let lifecycle = workflow_step_index(steps, "run", "windows_lifecycle.ps1");
    for fault in [
        "missing-helper",
        "late-helper",
        "wrong-shell",
        "ignored-runtime",
        "conditional-runtime",
        "step-rustflags-override",
        "inline-rustflags-override",
        "single-powershell-host",
        "ignored-host",
        "ignored-lifecycle",
        "conditional-lifecycle",
        "missing-all-targets",
        "missing-deny-warnings",
    ] {
        let mut bad = ci.clone();
        let job = if fault == "missing-all-targets" || fault == "missing-deny-warnings" {
            "windows-tests"
        } else {
            "windows-release"
        };
        let steps = bad["jobs"][job]["steps"].as_sequence_mut().unwrap();
        match fault {
            "missing-helper" => {
                steps.remove(helper);
            }
            "late-helper" => steps.swap(helper, build),
            "wrong-shell" => steps[helper]["shell"] = serde_yaml::to_value("bash").unwrap(),
            "ignored-runtime" => {
                steps[runtime]["continue-on-error"] = serde_yaml::to_value(true).unwrap()
            }
            "conditional-runtime" => {
                steps[runtime]["if"] = serde_yaml::to_value("always()").unwrap()
            }
            "step-rustflags-override" => {
                steps[build]["env"] =
                    serde_yaml::to_value(BTreeMap::from([("RUSTFLAGS", "")])).unwrap()
            }
            "inline-rustflags-override" => {
                steps[build]["run"] = serde_yaml::to_value(
                    "$env:RUSTFLAGS = ''\ncargo build --locked --release --target x86_64-pc-windows-msvc",
                )
                .unwrap()
            }
            "single-powershell-host" => {
                steps[host]["run"] = serde_yaml::to_value(
                    ".\\tests\\build_windows_development.ps1\npowershell.exe -NoProfile -ExecutionPolicy Bypass -File .\\tests\\build_windows_development.ps1\n.\\tests\\windows_host_verification.ps1 -BinaryPath .\\target\\x86_64-pc-windows-msvc\\release\\telltale.exe",
                )
                .unwrap()
            }
            "ignored-host" => {
                steps[host]["continue-on-error"] = serde_yaml::to_value(true).unwrap()
            }
            "ignored-lifecycle" => {
                steps[lifecycle]["continue-on-error"] = serde_yaml::to_value(true).unwrap()
            }
            "conditional-lifecycle" => {
                steps[lifecycle]["if"] = serde_yaml::to_value("always()").unwrap()
            }
            "missing-all-targets" => {
                steps[clippy]["run"] = serde_yaml::to_value("cargo clippy -- -D warnings").unwrap()
            }
            "missing-deny-warnings" => {
                steps[clippy]["run"] = serde_yaml::to_value("cargo clippy --all-targets").unwrap()
            }
            _ => unreachable!(),
        }
        assert!(
            std::panic::catch_unwind(|| assert_windows_ci_gates(&bad)).is_err(),
            "accepted {fault}"
        );
    }
    for job in ["test", "test-features"] {
        let mut bad = ci.clone();
        let steps = bad["jobs"][job]["steps"].as_sequence_mut().unwrap();
        let gate = workflow_step_index(steps, "run", "ci-linux-test");
        steps[gate]["run"] =
            serde_yaml::to_value("make --silent version-consistency-check").unwrap();
        assert!(
            std::panic::catch_unwind(|| assert_ci_metadata_gate(&bad)).is_err(),
            "{job}"
        );
    }
}

#[cfg(unix)]
fn assert_manifest_failure_propagates(script: &str) {
    for exit_code in [0, 17] {
        let temp = tempdir().expect("manifest invocation fixture");
        let fake_make = temp.path().join("make");
        write_executable(
            &fake_make,
            "#!/bin/sh\nset -eu\nprintf '%s\\n' \"${REQUIRE_SBOM-unset}\" \"$@\" > \"$FAKE_MANIFEST_CALL\"\nexit \"$FAKE_MANIFEST_EXIT\"\n",
        );
        let call = temp.path().join("call.txt");
        let after = temp.path().join("after-gate");
        let output = Command::new("/bin/bash")
            .env_clear()
            .env("PATH", temp.path())
            .env("FAKE_MANIFEST_EXIT", exit_code.to_string())
            .env("FAKE_MANIFEST_CALL", &call)
            .env("AFTER_GATE", &after)
            .current_dir(temp.path())
            .args(["-euo", "pipefail", "-c"])
            .arg(format!("{script}\nprintf 'reached' > \"$AFTER_GATE\""))
            .output()
            .expect("run manifest invocation");
        assert_eq!(
            fs::read_to_string(call)
                .unwrap()
                .lines()
                .collect::<Vec<_>>(),
            [
                "1",
                "--silent",
                "RELEASE_ARTIFACT_DIR=release-downloads",
                "release-artifact-manifest"
            ]
        );
        assert_eq!(
            output.status.code(),
            Some(exit_code),
            "manifest failure was swallowed: {}",
            native_output(&output)
        );
        assert_eq!(
            after.exists(),
            exit_code == 0,
            "a failed gate must stop subsequent commands"
        );
    }
}

#[cfg(unix)]
#[test]
fn release_workflow_manifest_invocation_propagates_actual_failure() {
    let workflow = workflow_yaml(".github/workflows/release.yml");
    let steps = workflow_steps(&workflow, "release");
    let script = workflow_run(steps, workflow_step_index(steps, "run", "REQUIRE_SBOM=1"));
    assert_manifest_failure_propagates(script);
    assert_manifest_failure_propagates(&format!("if ! {script}; then exit 17; fi"));
    for swallowed in [
        format!("{script} || true"),
        format!("set +e\n{script}\ntrue"),
    ] {
        assert!(
            std::panic::catch_unwind(|| assert_manifest_failure_propagates(&swallowed)).is_err(),
            "failure-propagation test accepted a swallowed helper failure"
        );
    }
}

#[cfg(unix)]
#[test]
fn release_workflow_existing_release_guard_handles_representative_gh_responses() {
    let workflow = workflow_yaml(".github/workflows/release.yml");
    let steps = workflow_steps(&workflow, "release");
    let script = workflow_run(
        steps,
        workflow_step_index(steps, "run", "releases?per_page=100"),
    );
    for (case, response, api_exit, expected_success) in [
        (
            "published",
            r#"[[{"tag_name":"v0.5.0","draft":false,"prerelease":false}]]"#,
            0,
            false,
        ),
        (
            "draft",
            r#"[[{"tag_name":"v0.5.0","draft":true,"prerelease":false}]]"#,
            0,
            false,
        ),
        ("empty", "[]", 0, true),
        (
            "other-releases",
            r#"[[{"tag_name":"v0.4.0"}],[{"tag_name":"v0.6.0"}]]"#,
            0,
            true,
        ),
        (
            "later-page-match",
            r#"[[{"tag_name":"v0.4.0"}],[{"tag_name":"v0.5.0"}]]"#,
            0,
            false,
        ),
        ("api-error", "API failure", 1, false),
        ("invalid-json", "{invalid", 0, false),
        ("wrong-top-level", r#"{"unexpected":[]}"#, 0, false),
        ("non-list-page", r#"[[],{"tag_name":"v0.5.0"}]"#, 0, false),
        ("scalar-release", "[[42]]", 0, false),
        (
            "match-then-malformed",
            r#"[[{"tag_name":"v0.5.0"},{"draft":false}]]"#,
            0,
            false,
        ),
        (
            "missing-tag",
            r#"[[{"draft":false,"prerelease":false}]]"#,
            0,
            false,
        ),
        (
            "empty-tag",
            r#"[[{"tag_name":"","draft":false,"prerelease":false}]]"#,
            0,
            false,
        ),
        (
            "non-string-tag",
            r#"[[{"tag_name":123,"draft":false,"prerelease":false}]]"#,
            0,
            false,
        ),
    ] {
        let temp = tempdir().expect("guard fixture");
        let output = release_gh_command(temp.path(), response, api_exit)
            .arg(script)
            .env("GITHUB_REF_NAME", "v0.5.0")
            .output()
            .expect("run release guard");
        assert_eq!(
            output.status.success(),
            expected_success,
            "{case}: {}",
            native_output(&output)
        );
        assert_eq!(
            release_gh_calls(temp.path()),
            vec![vec![
                "api",
                "--paginate",
                "--slurp",
                "repos/example/telltale/releases?per_page=100"
            ]],
            "{case}: only the paginated GET is permitted"
        );
        assert!(
            !temp.path().join("gh-payload.json").exists(),
            "{case}: guard must not publish"
        );
    }
}

#[cfg(unix)]
#[test]
fn release_workflow_reservation_uses_exact_draft_rc_inputs_without_live_calls() {
    let workflow = workflow_yaml(".github/workflows/release.yml");
    let steps = workflow_steps(&workflow, "release");
    let script = workflow_run(
        steps,
        workflow_step_index(steps, "run", "gh api --method POST"),
    );
    for (tag, prerelease) in [("v0.5.0-rc.1", true), ("v0.5.0", false)] {
        let valid =
            serde_json::json!({"id":123,"tag_name":tag,"draft":true,"prerelease":prerelease});
        let mut cases = vec![
            ("valid", 201, valid.to_string(), 0, true),
            ("api-error", 201, valid.to_string(), 1, false),
            ("wrong-http-status", 200, valid.to_string(), 0, false),
            ("conflict", 409, valid.to_string(), 0, false),
            ("invalid-json", 201, "{invalid".into(), 0, false),
            ("empty-body", 201, String::new(), 0, false),
            ("non-object", 201, "[]".into(), 0, false),
        ];
        for (field, value) in [
            ("id", serde_json::json!("123")),
            ("id", serde_json::json!(true)),
            ("tag_name", serde_json::json!("v0.4.0")),
            ("draft", serde_json::json!(false)),
            ("prerelease", serde_json::json!(!prerelease)),
        ] {
            let mut bad = valid.clone();
            bad[field] = value;
            cases.push((field, 201, bad.to_string(), 0, false));
        }
        let mut missing = valid.clone();
        missing.as_object_mut().unwrap().remove("id");
        cases.push(("missing-id", 201, missing.to_string(), 0, false));
        for (case, status, body, api_exit, expected_success) in cases {
            let temp = tempdir().expect("reservation fixture");
            let response = format!("HTTP/2 {status} Synthetic\n\n{body}\n");
            let output = release_gh_command(temp.path(), &response, api_exit)
                .arg(script)
                .env("GITHUB_REF_NAME", tag)
                .output()
                .expect("run release reservation");
            assert_eq!(
                output.status.success(),
                expected_success,
                "{tag}/{case}: {}",
                native_output(&output)
            );
            assert_eq!(
                release_gh_calls(temp.path()),
                vec![vec![
                    "api",
                    "--method",
                    "POST",
                    "--include",
                    "--input",
                    "-",
                    "repos/example/telltale/releases"
                ]],
                "{tag}/{case}"
            );
            let payload: Value =
                serde_json::from_slice(&fs::read(temp.path().join("gh-payload.json")).unwrap())
                    .unwrap();
            assert_eq!(
                payload,
                serde_json::json!({"tag_name":tag,"name":tag,"draft":true,"prerelease":prerelease}),
                "{tag}/{case}"
            );
        }
    }
}

#[cfg(unix)]
fn release_gh_command(root: &Path, response: &str, exit_code: i32) -> Command {
    let bin = root.join("bin");
    fs::create_dir(&bin).unwrap();
    let gh = bin.join("gh");
    write_executable(
        &gh,
        r#"#!/bin/sh
set -eu
python3 -c 'import json, sys; print(json.dumps(sys.argv[1:]))' "$@" >> "$FAKE_GH_ARGS"
case "$*" in
  *"--method POST"*) cat > "$FAKE_GH_PAYLOAD";;
esac
cat "$FAKE_GH_RESPONSE"
exit "$FAKE_GH_EXIT"
"#,
    );
    fs::write(root.join("gh-response.txt"), response).unwrap();
    let mut command = Command::new("bash");
    command
        .env_clear()
        .env(
            "PATH",
            format!("{}:{}", bin.display(), std::env::var("PATH").expect("PATH")),
        )
        .env("GH_TOKEN", "synthetic-token")
        .env("GITHUB_REPOSITORY", "example/telltale")
        .env("FAKE_GH_ARGS", root.join("gh-args.jsonl"))
        .env("FAKE_GH_PAYLOAD", root.join("gh-payload.json"))
        .env("FAKE_GH_RESPONSE", root.join("gh-response.txt"))
        .env("FAKE_GH_EXIT", exit_code.to_string())
        .current_dir(root)
        .args(["-euo", "pipefail", "-c"]);
    command
}

#[cfg(unix)]
fn release_gh_calls(root: &Path) -> Vec<Vec<String>> {
    fs::read_to_string(root.join("gh-args.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).expect("captured gh argv"))
        .collect()
}

#[cfg(unix)]
#[test]
fn release_public_docs_check_runs_entire_boundary_module() {
    let stdout = release_public_docs_check_dry_run_stdout();
    assert_eq!(
        stdout.lines().collect::<Vec<_>>(),
        ["cargo test --locked --quiet --test cli release_public_boundary::"],
        "release-public-docs-check must run the whole release_public_boundary module, \
         not a test-name prefix that can miss boundary tests"
    );
    assert!(
        module_path!().ends_with("::release_public_boundary"),
        "the Makefile filter must name this module: {}",
        module_path!()
    );
}

#[test]
fn public_docs_github_release_is_independent_of_crates_io_publication() {
    let versioning = fs::read_to_string("docs/versioning.md").expect("versioning docs");
    assert_doc_links_to(
        "docs/README.md",
        &["docs/versioning.md", "docs/license-and-packaging.md"],
    );
    assert!(
        versioning.contains(&format!("`={}`", env!("CARGO_PKG_VERSION"))),
        "versioning must retain the current registry pin"
    );

    assert!(versioning.contains("scripts/version-consistency-check --publication-order"));
    let workflow = workflow_yaml(".github/workflows/release.yml");
    assert_release_publication_gates(&workflow);
    for job in ["preflight", "build", "release"] {
        for step in workflow_steps(&workflow, job) {
            if let Some(run) = step["run"].as_str() {
                assert!(
                    !run.lines()
                        .any(|line| line.split_whitespace().take(2).eq(["cargo", "publish"])),
                    "binary release workflow must not invoke cargo publish"
                );
            }
        }
    }
}

#[test]
fn release_native_verify_workflow_covers_pinned_targets() {
    let workflow: serde_yaml::Value = workflow_yaml(".github/workflows/release-native-verify.yml");
    assert_eq!(
        workflow["on"]["workflow_dispatch"]["inputs"]["release_tag"]["type"],
        "string"
    );
    assert_eq!(
        workflow["permissions"],
        serde_yaml::to_value(BTreeMap::<String, String>::new()).unwrap()
    );
    assert_eq!(
        workflow["jobs"]["verify"]["permissions"],
        serde_yaml::to_value(BTreeMap::from([
            ("contents", "read"),
            ("attestations", "read")
        ]))
        .unwrap()
    );
    assert_eq!(workflow["jobs"]["verify"]["strategy"]["fail-fast"], false);
    // The matrix is exactly what the release's pin lists.
    assert_eq!(workflow["jobs"]["verify"]["needs"], "targets");
    assert_eq!(
        workflow["jobs"]["verify"]["strategy"]["matrix"]["include"],
        "${{ fromJSON(needs.targets.outputs.include) }}"
    );
    assert_eq!(
        workflow["jobs"]["targets"]["permissions"],
        serde_yaml::to_value(BTreeMap::from([("contents", "read")])).unwrap()
    );
    let steps = workflow_steps(&workflow, "targets");
    let list = workflow_step_index(steps, "run", "--list-targets");
    assert_default_success_gate(&steps[list]);
    assert_eq!(
        workflow["jobs"]["targets"]["outputs"]["include"],
        "${{ steps.pin.outputs.include }}"
    );
    assert_eq!(steps[list]["id"], "pin");
}

/// Targets a release publishes: runner, by Rust target.
#[cfg(unix)]
const RELEASE_TARGETS: [(&str, &str); 7] = [
    ("aarch64-apple-darwin", "macos-latest"),
    ("aarch64-unknown-linux-gnu", "ubuntu-24.04-arm"),
    ("aarch64-unknown-linux-musl", "ubuntu-24.04-arm"),
    ("x86_64-apple-darwin", "macos-15-intel"),
    ("x86_64-pc-windows-msvc", "windows-latest"),
    ("x86_64-unknown-linux-gnu", "ubuntu-latest"),
    ("x86_64-unknown-linux-musl", "ubuntu-latest"),
];

#[cfg(unix)]
#[test]
fn release_native_verify_lists_each_pins_own_targets() {
    let list = |dir: &Path, tag: &str| {
        Command::new("python3")
            .args(["scripts/release-native-verify", "--list-targets"])
            .arg("--pins-dir")
            .arg(dir)
            .args(["--release-tag", tag])
            .output()
            .expect("list native targets")
    };
    let rows = |targets: &[(&str, &str)]| {
        Value::from(
            targets
                .iter()
                .map(|(target, os)| serde_json::json!({"target": target, "os": os}))
                .collect::<Vec<_>>(),
        )
    };
    let parse = |output: &std::process::Output| -> Value {
        assert!(output.status.success(), "{}", native_output(output));
        serde_json::from_slice(&output.stdout).expect("job matrix JSON")
    };

    // v0.8.6 is the last release without musl archives.
    let before_musl = RELEASE_TARGETS
        .into_iter()
        .filter(|(target, _)| !target.ends_with("-musl"))
        .collect::<Vec<_>>();
    let output = list(Path::new("scripts"), "v0.8.6");
    assert_eq!(parse(&output), rows(&before_musl));

    // v0.5.0-rc.7 also predates the aarch64 Linux archive.
    let rc7 = before_musl
        .iter()
        .copied()
        .filter(|(target, _)| *target != "aarch64-unknown-linux-gnu")
        .collect::<Vec<_>>();
    let output = list(Path::new("scripts"), "v0.5.0-rc.7");
    assert_eq!(parse(&output), rows(&rc7));

    // Later releases also publish musl archives.
    let all = RELEASE_TARGETS.map(|(target, _)| target);
    let temp = tempdir().unwrap();
    fs::write(
        temp.path().join("release-native-verify-test.json"),
        native_pin_as("0.9.0", &all).to_string(),
    )
    .unwrap();
    assert_eq!(parse(&list(temp.path(), "v0.9.0")), rows(&RELEASE_TARGETS));

    let output = list(Path::new("scripts"), "v0.0.0");
    assert!(!output.status.success());
    assert!(native_output(&output).contains("found 0"));

    // Every checked-in pin lists what its release published.
    let mut pins = 0;
    for entry in fs::read_dir("scripts").unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap();
        if name.starts_with("release-native-verify-") && name.ends_with(".json") {
            let pin: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            parse(&list(
                Path::new("scripts"),
                pin["release_tag"].as_str().unwrap(),
            ));
            pins += 1;
        }
    }
    assert!(pins >= 22, "found only {pins} pins");
}

/// The v0.8.6 pin rewritten as `version` with the given targets.
#[cfg(unix)]
fn native_pin_as(version: &str, targets: &[&str]) -> Value {
    let mut pin: Value =
        serde_json::from_slice(&fs::read("scripts/release-native-verify-0.8.6.json").unwrap())
            .unwrap();
    let published = pin["targets"].take();
    pin["targets"] = targets
        .iter()
        .map(|target| {
            // The musl archives share the glibc runners and platforms.
            let mut entry = published[target.replace("-musl", "-gnu")].clone();
            let extension = if target.contains("windows") {
                "zip"
            } else {
                "tar.gz"
            };
            entry["archive"] = format!("telltale-v{version}-{target}.{extension}").into();
            ((*target).to_owned(), entry)
        })
        .collect::<serde_json::Map<_, _>>()
        .into();
    pin["release_tag"] = format!("v{version}").into();
    pin["package_version"] = version.into();
    pin["version_prefix"] = format!(
        "telltale {version} ({}",
        &pin["source_sha"].as_str().unwrap()[..12]
    )
    .into();
    pin
}

#[cfg(unix)]
#[test]
fn release_native_pins_must_list_exactly_the_published_targets() {
    let temp = tempdir().unwrap();
    let path = temp.path().join("release-native-verify-test.json");
    let run = |version: &str, targets: &[&str], mode: &[&str]| {
        fs::write(&path, native_pin_as(version, targets).to_string()).unwrap();
        Command::new("python3")
            .arg("scripts/release-native-verify")
            .args(mode)
            .arg("--pins-dir")
            .arg(temp.path())
            .args(["--release-tag", &format!("v{version}")])
            .output()
            .expect("validate native pin")
    };
    let select = ["--select-pin", "--target", "x86_64-apple-darwin"];
    let list = ["--list-targets"];
    let all = RELEASE_TARGETS.map(|(target, _)| target).to_vec();
    let without = |targets: &[&'static str], dropped: &str| {
        targets
            .iter()
            .copied()
            .filter(|target| !target.ends_with(dropped))
            .collect::<Vec<_>>()
    };
    let before_musl = without(&all, "-musl");
    let before_arm_linux = without(&before_musl, "aarch64-unknown-linux-gnu");
    for (version, published) in [
        ("0.5.0-rc.7", &before_arm_linux),
        ("0.6.0-rc.1", &before_musl),
        ("0.8.6", &before_musl),
        ("0.8.7", &all),
        ("0.9.0-rc.1", &all),
        ("0.9.0", &all),
        ("1.0.0", &all),
    ] {
        for mode in [&select[..], &list[..]] {
            let output = run(version, published, mode);
            assert!(
                output.status.success(),
                "{version}: {}",
                native_output(&output)
            );
            // Dropping any platform fails, also when another one is selected.
            for dropped in published {
                let output = run(version, &without(published, dropped), mode);
                assert!(
                    !output.status.success()
                        && native_output(&output).contains(&format!("missing=['{dropped}']")),
                    "{version} without {dropped}: {}",
                    native_output(&output)
                );
            }
        }
        if published.len() < all.len() {
            let output = run(version, &all, &list);
            assert!(!output.status.success(), "{version} accepted extra targets");
        }
    }
}

#[test]
fn linux_archives_are_built_and_checked_by_the_same_scripts_in_ci_and_release() {
    let release = workflow_yaml(".github/workflows/release.yml");
    let steps = workflow_steps(&release, "build");
    let checkout = workflow_step_index(steps, "uses", "actions/checkout");
    let build = workflow_step_index(steps, "run", "scripts/build-linux-release \"");
    let package = workflow_step_index(steps, "run", "--members");
    let check = workflow_step_index(steps, "run", "scripts/verify-linux-runtime");
    let attest = workflow_step_index(steps, "uses", "actions/attest");
    assert!(build < package && package < check && check < attest);
    // The build container can read .git, so no token may be stored there.
    assert_eq!(steps[checkout]["with"]["persist-credentials"], false);
    for index in [build, check] {
        assert_not_ignored(&steps[index]);
        assert_eq!(steps[index]["if"], "runner.os == 'Linux'");
    }
    assert_eq!(
        workflow_run(steps, build),
        "scripts/build-linux-release \"${{ matrix.target }}\""
    );
    assert!(workflow_run(steps, package).contains("target_dir=target/linux-release"));
    // The binary checked and run is the one inside the archive.
    let positions = [
        "tar -xzf \"telltale-${{ github.ref_name }}-${{ matrix.target }}.tar.gz\" -C \"$packaged\" telltale",
        "scripts/verify-linux-runtime \"${{ matrix.target }}\" \"$packaged/telltale\"",
        "scripts/build-linux-release --smoke \"${{ matrix.target }}\" \"$packaged/telltale\"",
    ]
    .map(|command| {
        workflow_run(steps, check)
            .find(command)
            .unwrap_or_else(|| panic!("missing {command}"))
    });
    assert!(positions.is_sorted());
    // No other step runs for Linux between packaging and attestation, so
    // nothing can change the archive and the runner never runs the binary.
    for (index, step) in steps.iter().enumerate().take(attest).skip(package + 1) {
        let condition = step["if"].as_str().unwrap_or_default();
        assert!(
            index == check
                || ["runner.os == 'macOS'", "matrix.archive == 'zip'"].contains(&condition),
            "step {index} runs for Linux after packaging: {condition:?}"
        );
    }
    // Objects cached from a runner build could need a newer glibc.
    let cache = workflow_step_index(steps, "uses", "actions/cache");
    assert_eq!(steps[cache]["if"], "runner.os != 'Linux'");

    let ci = workflow_yaml(".github/workflows/ci.yml");
    let ci_steps = workflow_steps(&ci, "linux-release");
    let ci_build = workflow_step_index(ci_steps, "run", "scripts/build-linux-release \"");
    assert_eq!(workflow_run(ci_steps, ci_build), workflow_run(steps, build));
    let ci_verify = workflow_step_index(ci_steps, "run", "scripts/verify-linux-runtime");
    let ci_smoke = workflow_step_index(ci_steps, "run", "scripts/build-linux-release --smoke");
    for index in [ci_build, ci_verify, ci_smoke] {
        assert_default_success_gate(&ci_steps[index]);
    }
    let linux = |workflow: &serde_yaml::Value, job: &str| {
        workflow["jobs"][job]["strategy"]["matrix"]["include"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|row| {
                (
                    row["target"].as_str().unwrap().to_owned(),
                    row["os"].as_str().unwrap().to_owned(),
                )
            })
            .filter(|(target, _)| target.contains("-linux-"))
            .collect::<Vec<_>>()
    };
    let targets = linux(&release, "build");
    assert_eq!(targets.len(), 4);
    assert_eq!(targets, linux(&ci, "linux-release"));

    let script = fs::read_to_string("scripts/build-linux-release").unwrap();
    for (target, _) in targets {
        assert!(script.contains(&format!("    {target}) #")), "{target}");
    }
    for required in [
        "--network none",
        ":/src:ro",
        ":/cargo/registry:ro",
        "--frozen",
    ] {
        assert!(script.contains(required), "missing {required}");
    }
}

/// A scan that finds no session, or nothing in one, succeeds. So the smoke check of an
/// archive asks for a known detection, and every archive gets one.
#[cfg(unix)]
#[test]
fn the_smoke_check_of_an_archive_requires_a_known_detection() {
    let temp = tempfile::tempdir().unwrap();
    let sessions = temp.path().join("harmless/.codex/sessions");
    fs::create_dir_all(&sessions).unwrap();
    fs::create_dir(temp.path().join("empty")).unwrap();
    let session = [
        serde_json::json!({"type": "session_meta", "session_id": "harmless",
            "timestamp": "2026-04-03T05:30:00Z", "payload": {"source": "cli"}}),
        serde_json::json!({"type": "event_msg", "timestamp": "2026-04-03T05:30:01Z",
            "payload": {"type": "user_message", "message": "Hello."}}),
    ];
    let session = session.map(|record| format!("{record}\n")).concat();
    fs::write(sessions.join("harmless.jsonl"), session).unwrap();
    let telltale = env!("CARGO_BIN_EXE_telltale");
    let check = |root: &Path| {
        let output = Command::new("/bin/sh")
            .arg("scripts/smoke-detection")
            .args([root, Path::new(telltale)])
            .env("TMPDIR", temp.path())
            // A setting of the caller has no say in where the events go.
            .env("TELLTALE_LOG_PATH", temp.path().join("other.jsonl"))
            .output()
            .unwrap();
        (output.status.code(), native_output(&output))
    };
    let (code, output) = check(Path::new("tests/fixtures/session_stores"));
    assert_eq!(code, Some(0), "{output}");
    for (root, records) in [("empty", 0), ("harmless", 2)] {
        let root = temp.path().join(root);
        let scan = Command::new(telltale)
            .args(["scan", "--once", "--dry-run", "--no-local-config", "--root"])
            .arg(&root)
            .output()
            .unwrap();
        assert!(scan.status.success(), "{}", native_output(&scan));
        let summary: serde_json::Value = serde_json::from_slice(&scan.stdout).unwrap();
        let processing = &summary["source_processing"];
        assert_eq!(processing["parsed_record_count"], records, "{summary}");
        assert_eq!(summary["detection_count"], 0, "{summary}");
        let (code, output) = check(&root);
        assert_eq!(code, Some(1), "{output}");
        assert!(output.contains("no chain.download_then_execute detection"));
    }
    // Nothing is left behind.
    assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 2);

    let smoke = "scripts/smoke-detection tests/fixtures/session_stores ";
    let script = fs::read_to_string("scripts/build-linux-release").unwrap();
    assert!(script.contains(&format!("{smoke}/smoke/telltale\n")));
    let release = workflow_yaml(".github/workflows/release.yml");
    let steps = workflow_steps(&release, "build");
    let attest = workflow_step_index(steps, "uses", "actions/attest");
    for (binary, condition) in [
        ("telltale\"", "runner.os == 'macOS'"),
        ("telltale.exe\"", "matrix.archive == 'zip'"),
    ] {
        let run = format!("{smoke}\"$RUNNER_TEMP/telltale-bundle/{binary}");
        let step = workflow_step_index(steps, "run", &run);
        assert!(step < attest);
        assert_eq!(steps[step]["if"], condition);
        assert_not_ignored(&steps[step]);
    }
    let ci = workflow_yaml(".github/workflows/ci.yml");
    let steps = workflow_steps(&ci, "windows-release");
    assert_default_success_gate(&steps[workflow_step_index(steps, "run", smoke)]);
}

#[cfg(unix)]
#[test]
fn linux_release_scripts_fail_closed() {
    let output = Command::new("python3")
        .arg("tests/linux_release_scripts_test.py")
        .output()
        .expect("Linux release script tests");
    assert!(output.status.success(), "{}", native_output(&output));
}

#[test]
fn release_native_verify_pin_and_workflow_are_fail_closed() {
    let pin_bytes = fs::read("scripts/release-native-verify-rc7.json").expect("release pin");
    assert_eq!(
        hex::encode(sha2::Sha256::digest(&pin_bytes)),
        "9220cff11541ddd01db3b5b74d5bd3afbd9512c4992928e81e90874a34e11dd5"
    );
    let pin: Value = serde_json::from_slice(&pin_bytes).expect("release pin JSON");
    assert_eq!(pin["release_tag"], "v0.5.0-rc.7");
    assert_eq!(pin["package_version"], "0.5.0-rc.7");
    assert_eq!(
        pin["source_sha"],
        "6696888cd5d559fa47b8252e3495524da9fbd1eb"
    );
    assert_eq!(pin["version_prefix"], "telltale 0.5.0-rc.7 (6696888cd5d5");
    assert_eq!(pin["release_id"], 372636498);
    for (target, archive_hash, binary_hash) in [
        (
            "x86_64-pc-windows-msvc",
            "ad6711ae0e19c5e934b35f7ba4806ce5500536c2a911be5c778438c5ad311ce0",
            "8672a011e962371cc307fcbbba2c7c598cbef440be17ef5104fa8261e4894ee1",
        ),
        (
            "x86_64-apple-darwin",
            "9438bc60d231c4fa80299ea5166c659664ee4fccfea94d669c2abf369d609867",
            "26f57eb06b390deb0f50ab9cb8dabd8ad7e9e30679b3789fad5aafc56156453c",
        ),
        (
            "aarch64-apple-darwin",
            "a87c3cf5aa01dc0c32a474df729771b695613c849ec42219f78f2d064ec44121",
            "6923120967cefc405f3824088480fe51b00294a481da097a88df970445056212",
        ),
        (
            "x86_64-unknown-linux-gnu",
            "6285aa291d826bebcc03f357bdffb6500934fab05fcbe96a3f5d1a4b78d3e398",
            "cc86b537551a41b44799b9f2814dcfec3afd84006ceaac17160d85205c2dd3cc",
        ),
    ] {
        assert_eq!(pin["targets"][target]["archive_sha256"], archive_hash);
        assert_eq!(pin["targets"][target]["binary_sha256"], binary_hash);
    }

    let workflow = fs::read_to_string(".github/workflows/release-native-verify.yml")
        .expect("native verification workflow")
        .replace("\r\n", "\n");
    serde_yaml::from_str::<serde_yaml::Value>(&workflow).expect("native workflow YAML");
    let required = [
        "workflow_dispatch:",
        "type: string",
        "permissions: {}",
        "fail-fast: false",
        "contents: read",
        "attestations: read",
        "gh release download",
        "--select-pin --pins-dir scripts --release-tag \"${RELEASE_TAG}\" --target \"${TARGET}\"",
        "release_tag is not a supported tag",
        "selection_output=\"${selection_output//$'\\r'/}\"",
        "printf '%s\\n' \"${selection_output}\" | sed -n '1p'",
        "macOS /bin/bash is 3.2, so parse the two selection lines with sed.",
        "tag_commit != pin.get(\"source_sha\")",
        "target.get(\"archive\") != archive_name",
        "release.get(\"id\") != pin[\"release_id\"]",
        "release.get(\"tag_name\") != pin[\"release_tag\"]",
        "release.get(\"draft\") is not False",
        "release.get(\"prerelease\") is not (\"-rc.\" in tag)",
        "\"sha256:\" + target[\"archive_sha256\"]",
        "test \"$(git rev-parse HEAD^{commit})\" = \"${GITHUB_SHA}\"",
        "fetch-depth: 0",
        "scripts/validate-event-jsonl",
        "scripts/release-artifact-manifest",
        "gh attestation verify",
        "ref: ${{ github.sha }}",
        "test \"${GITHUB_REF}\" = \"refs/heads/main\"",
        "tag != \"v\" + str(pin.get(\"package_version\", \"\"))",
        "printf 'verification_workflow_sha=%s\\n' \"${GITHUB_SHA}\"",
        "printf 'candidate_source_sha=%s\\n' \"${tag_commit}\"",
        "RUNNER_TEMP",
        "telltale-schema-venv",
    ];
    let forbidden = [
        "v0.6.0-rc.2",
        "v0.6.0-rc.1",
        "v0.5.0-rc.7",
        "            archive:",
        "contents: write",
        "attestations: write",
        "id-token: write",
        "secrets.",
        "actions/download-artifact",
        "cargo build",
        "rust-toolchain",
        "dtolnay/rust-toolchain",
        "HEC",
        "Splunk",
        "runner.temp",
        "v0.6.0-rc.3",
        "db9cf63434a6e1fdf1373e82d96d709f6fbabc58",
        "386482697",
        "telltale-v0.6.0-rc.3-",
        "type: choice",
        "options:",
        "inputs.release_tag ==",
        "mapfile",
    ];
    assert_text(
        ".github/workflows/release-native-verify.yml",
        &workflow,
        &required,
        &forbidden,
    );
    assert_text(
        ".github/workflows/release.yml",
        &read_release_workflow(),
        &[],
        &["workflow_dispatch:"],
    );
    assert_text(
        "scripts/release-native-verify",
        &fs::read_to_string("scripts/release-native-verify").expect("native verify driver"),
        &[
            // Isolated fixture JSONL.
            "\"--allow-fixtures\"",
            // No probe of runner-installed agent inventory.
            "\"--install-inventory-disabled\"",
            // Deterministic per-target evidence summary.
            "NATIVE_RELEASE_EVIDENCE",
            // Select the target line from the published multi-entry SHA256SUMS.
            "Published SHA256SUMS must contain exactly one entry for",
            // POSIX pin path so Windows runners accept the pin.
            "path.as_posix()",
        ],
        // Dry-run does not write Event 3.0 JSONL.
        &["\"--dry-run\""],
    );
}

/// Runner, OS and accepted `uname -m` values each pin records for a target.
const NATIVE_PIN_PLATFORMS: [(&str, &str, &str, &[&str]); 5] = [
    (
        "x86_64-unknown-linux-gnu",
        "ubuntu-latest",
        "Linux",
        &["x86_64"],
    ),
    (
        "aarch64-unknown-linux-gnu",
        "ubuntu-24.04-arm",
        "Linux",
        &["aarch64", "arm64"],
    ),
    (
        "x86_64-apple-darwin",
        "macos-15-intel",
        "macOS",
        &["x86_64"],
    ),
    (
        "aarch64-apple-darwin",
        "macos-latest",
        "macOS",
        &["arm64", "aarch64"],
    ),
    (
        "x86_64-pc-windows-msvc",
        "windows-latest",
        "Windows",
        &["AMD64", "x86_64"],
    ),
];

#[test]
fn release_native_verify_historical_pins_remain_exact() {
    // (pin file, package version, source SHA, release ID,
    //  [(target, archive SHA-256, binary SHA-256)])
    let pins = [
        (
            "release-native-verify-rc1.json",
            "0.6.0-rc.1",
            "ed6c6946656132c0fe9af6aef5fdb3efec29dc68",
            385669047_u64,
            [
                (
                    "x86_64-unknown-linux-gnu",
                    "bae801f54e1bb6c4d1ebce99e44d2da3aa26658a3ad99ba13f18f80d33194897",
                    "e124d1072addffdef33fc90d51bba3d6b8faa244272246f5120a07aec87a48b5",
                ),
                (
                    "aarch64-unknown-linux-gnu",
                    "b38a0be748f4753ea0b5c2a07a6d0e414dc59ae4817b7fff5154db77fde92a66",
                    "749bb85b70a3bb965baa1d07d38dce429c794eec0b02bbf1689ec28c53c4050c",
                ),
                (
                    "x86_64-apple-darwin",
                    "bea8cfc86f4c2cfc09985efa6e9b9fddbac62a757fd85efca199c4dfe2762279",
                    "523ffc20025c685bb340ca3611c3f50dc2ec6374334cff60fd72a5f472c7e6df",
                ),
                (
                    "aarch64-apple-darwin",
                    "08a26e889a63ca5b7f1e8f3bce5ee361b6cb9e924abb0fa30274534319f4a0cc",
                    "9010a1958cd830e86a8445f0462e058d3c60d58c52ef8567ca32ef5a34bd71ca",
                ),
                (
                    "x86_64-pc-windows-msvc",
                    "9bf524bf0c7fcab2d017b45fa4fd1ff61daeee23be90823eaf192fc30183b302",
                    "0a4734619ae9dac332fd832ef921a209477f662598da81635de5c5ccdf50491f",
                ),
            ],
        ),
        (
            "release-native-verify-rc2.json",
            "0.6.0-rc.2",
            "158b18ce78c6f503c38619e816790035f88b09db",
            385903701,
            [
                (
                    "x86_64-unknown-linux-gnu",
                    "e87d5e27cfdd8dc048e4cf929b5d5fd1a0c8d922c72c2b0789c4516e9cffd331",
                    "0f6262077f955a9d8c079385e73bbbe76c571d8a9f03d36b177826d7a8ad144a",
                ),
                (
                    "aarch64-unknown-linux-gnu",
                    "38c541353339bb7bab098297a696c2a21ad6bdf8e45fb1cf84b2d18536344423",
                    "2a7132f2d4eb6da0bbe3a729a4677c5ffe7a61e376b0ca3d28332eee9c65c52b",
                ),
                (
                    "x86_64-apple-darwin",
                    "b86077b75876ae67f390d85e4aa2262cd75577a0f798c8292bb167560c34777c",
                    "d34fad8b3e57f2e18e59e39b084ce3fbaff7a17fcedc7c2413c653c0cd2bb03f",
                ),
                (
                    "aarch64-apple-darwin",
                    "86b0ac1b1f3060e69d9183992605d858791829a65ea1e73229e37ba309ae6bf6",
                    "58fea2a521ab1748c243526a14d9197935a6508aed7b78e355f043ef35a3a98d",
                ),
                (
                    "x86_64-pc-windows-msvc",
                    "614c1ec3d1e77814e16f7d88872c671221fe97784bc63ace1ea178108c010907",
                    "fdb79ebcb131e1b3b232cbcd8a77d3feb92bda1e45efd783fff17ca6de647498",
                ),
            ],
        ),
        (
            "release-native-verify-rc3.json",
            "0.6.0-rc.3",
            "db9cf63434a6e1fdf1373e82d96d709f6fbabc58",
            386482697,
            [
                (
                    "x86_64-unknown-linux-gnu",
                    "14052d57f1d211de3143b2d8024bf45dbc675ca9bfdd0fd1ca3e5b78cb5d8934",
                    "bfcb1e39bc872288bdb85b6aec7b92d54a8a1376d97938aa64bb43012f05c245",
                ),
                (
                    "aarch64-unknown-linux-gnu",
                    "2d9ae072dda027ababaad470895c5f7f634ab328c25d7188e6baa65af1dc75ed",
                    "90b72beb8704f2a6c94260c9e0f5008a2e44f7ece03885905dca01b87166dfc8",
                ),
                (
                    "x86_64-apple-darwin",
                    "7005355fbd4233313dd06905ec500eea924555f5f1f300372ada680b71d673cd",
                    "da8b0351f97d3322361dda7d8f7bbfc820f226522b015469a1137ce322c477b5",
                ),
                (
                    "aarch64-apple-darwin",
                    "8b912c1250a6a00dff990237b20b0ac993a7754907d54a0780a55c1e9aeadb29",
                    "2e069f7f01759147a83c19235aef71cc38a34f38aba5c40575a555f8f6867a6e",
                ),
                (
                    "x86_64-pc-windows-msvc",
                    "1e8d763474d961ef68846e51dbd7e19bb1f4ebb4f8a47c3e6a9a892a6d80a805",
                    "8effd7c1301a16e2590f62b8e26e16628015bddd9fa8ae7defdd458309544356",
                ),
            ],
        ),
        (
            "release-native-verify-0.7.0-rc.1.json",
            "0.7.0-rc.1",
            "e2386cb53454a8384449ea0729f0e3b71072006c",
            397543935,
            [
                (
                    "x86_64-pc-windows-msvc",
                    "50c143ae8dc4b5753affe61ad517a40a2c0cbaddbe9ec7eab032fa89e41eaeda",
                    "132d89d010d3bc493aeac8c189cbb3f8e5debd240bb5cda3d6a1ea4a36516629",
                ),
                (
                    "x86_64-apple-darwin",
                    "7a541ad5d7f8a53b8ce97e25ace240aafcc254c0783deef1610c4f7bd9590b42",
                    "465580625eb15876d83b2bca5abfea30899395391fed39d7b10393dcd59ab9a2",
                ),
                (
                    "aarch64-apple-darwin",
                    "e45c6bf1a349ea92b13951d6df017131224becf7e9350f5d866f9a55ecde67b3",
                    "d383d0b00b9a14e6105a8bcca18fce230125b2305e17e2b874526d892efd0a2c",
                ),
                (
                    "x86_64-unknown-linux-gnu",
                    "0da936ff86dbafbf3d2f9260a3579bb44535977de188912c31da0bc87d1ccfaa",
                    "0fffed5248f6d46f42e97e3107c131b3e2d6525b449327ffc9ab775827fdf1fe",
                ),
                (
                    "aarch64-unknown-linux-gnu",
                    "dc8905841954bc7ced9f66e8b7ce585cb2fdd790c5f5b88d4ff7916fc42069ea",
                    "4e3fbb683bcc6ffeb0c8def846f2b43b9551efa4f952006216f07f278e980af3",
                ),
            ],
        ),
        (
            "release-native-verify-0.7.0-rc.2.json",
            "0.7.0-rc.2",
            "c3132f22f0758912fbcbc7451f5fefee514c5bdb",
            409281155,
            [
                (
                    "x86_64-pc-windows-msvc",
                    "1cce360d9170c3300039c813ef8291b7f6f0abd1b39ecbe9b09ef2b2978e72d9",
                    "3df1a25da5a3173f3561bd7a26ad938f6d9c0e84b077d697763aa9fb72df1171",
                ),
                (
                    "x86_64-apple-darwin",
                    "61771e95d4de279cfd89bc99e77bdf1a87ed261267a62134de75850009e1d268",
                    "078658a59f6f999cd649567f52ba9d40a8a3a3e9ed928660e9e64f21712a49bc",
                ),
                (
                    "aarch64-apple-darwin",
                    "acb693f1d055ad19df4a147f494abc09a657f4d55a02bd6277aa2dd1a60a6658",
                    "6e8fb3069daf732c0a4b0411b1bf4b99c774b704aeefcc7e41f0ebec7322caa9",
                ),
                (
                    "x86_64-unknown-linux-gnu",
                    "3cb772acd93a26381e3ef79c7990db51a2a42800bbc40e9fe1d32f6695b75c2a",
                    "f950bed1534bc8fb9740a517c8d089a80b095f883830bc4ddac639aac0af5f22",
                ),
                (
                    "aarch64-unknown-linux-gnu",
                    "a3d72537985ec33c0c0b243d4fefddda572d1e1b011b9c611fe17f101649f4a5",
                    "d3eedc2f87648d2eb84c853a5a70e9dcd56a0bbbf6f4e40ac834664393afc122",
                ),
            ],
        ),
    ];
    for (file, version, source_sha, release_id, hashes) in pins {
        let pin: Value = serde_json::from_slice(
            &fs::read(format!("scripts/{file}")).unwrap_or_else(|error| panic!("{file}: {error}")),
        )
        .unwrap_or_else(|error| panic!("{file}: {error}"));
        assert_eq!(pin["release_tag"], format!("v{version}"), "{file}");
        assert_eq!(pin["package_version"], version, "{file}");
        assert_eq!(pin["source_sha"], source_sha, "{file}");
        assert_eq!(
            pin["version_prefix"],
            format!("telltale {version} ({}", &source_sha[..12]),
            "{file}"
        );
        assert_eq!(pin["release_id"], release_id, "{file}");
        assert_eq!(
            pin["targets"].as_object().expect("target map").len(),
            hashes.len(),
            "{file}"
        );
        for (target, archive_hash, binary_hash) in hashes {
            let (_, runner, os, unames) = NATIVE_PIN_PLATFORMS
                .into_iter()
                .find(|(name, ..)| *name == target)
                .unwrap_or_else(|| panic!("{file}: unknown target {target}"));
            let (binary, extension) = if os == "Windows" {
                ("telltale.exe", "zip")
            } else {
                ("telltale", "tar.gz")
            };
            let entry = &pin["targets"][target];
            assert_eq!(
                entry["archive"],
                format!("telltale-v{version}-{target}.{extension}"),
                "{file} {target}"
            );
            assert_eq!(entry["archive_sha256"], archive_hash, "{file} {target}");
            assert_eq!(entry["binary"], binary, "{file} {target}");
            assert_eq!(entry["binary_sha256"], binary_hash, "{file} {target}");
            assert_eq!(entry["runner"], runner, "{file} {target}");
            assert_eq!(entry["expected_os"], os, "{file} {target}");
            assert_eq!(
                entry["expected_unames"],
                serde_json::json!(unames),
                "{file} {target}"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn release_native_verify_script_rejects_malformed_pin_and_target_mismatches() {
    let pin: Value = serde_json::from_str(
        &fs::read_to_string("scripts/release-native-verify-rc3.json").expect("rc.3 release pin"),
    )
    .expect("rc.3 release pin JSON");
    let target = "x86_64-unknown-linux-gnu";
    let runner = pin["targets"][target]["runner"].as_str().unwrap();

    let rc1: Value = serde_json::from_str(
        &fs::read_to_string("scripts/release-native-verify-rc1.json")
            .expect("historical rc.1 release pin"),
    )
    .expect("historical rc.1 release pin JSON");
    let output = run_native_verify_pin_probe(&rc1, target, runner);
    assert!(!output.status.success());
    assert!(native_output(&output).contains("Downloaded archive is not a regular file"));

    let rc7: Value = serde_json::from_str(
        &fs::read_to_string("scripts/release-native-verify-rc7.json")
            .expect("historical rc.7 release pin"),
    )
    .expect("historical rc.7 release pin JSON");
    let rc7_target = "x86_64-unknown-linux-gnu";
    let rc7_runner = rc7["targets"][rc7_target]["runner"]
        .as_str()
        .expect("historical rc.7 runner");
    let output = run_native_verify_pin_probe(&rc7, rc7_target, rc7_runner);
    assert!(!output.status.success());
    assert!(native_output(&output).contains("Downloaded archive is not a regular file"));

    for (field, value, message) in [
        (
            "release_tag",
            Value::String("v0.6.0".into()),
            "tag and package",
        ),
        (
            "package_version",
            Value::String("0.6.0".into()),
            "tag and package",
        ),
        (
            "source_sha",
            Value::String("000000000000000000000000000000000000000g".into()),
            "source_sha",
        ),
        (
            "version_prefix",
            Value::String("wrong".into()),
            "version_prefix",
        ),
        ("release_id", Value::Number(0.into()), "release_id"),
    ] {
        let mut changed = pin.clone();
        changed[field] = value;
        let output = run_native_verify_pin_probe(&changed, target, runner);
        assert!(!output.status.success(), "accepted mismatched {field}");
        assert!(
            native_output(&output).contains(message),
            "mismatched {field} had unexpected output: {}",
            native_output(&output)
        );
    }

    for (field, value, message) in [
        (
            "archive",
            Value::String("wrong.tar.gz".into()),
            "archive does not match",
        ),
        (
            "archive_sha256",
            Value::String(format!("g{}", "0".repeat(63))),
            "archive_sha256",
        ),
        (
            "binary",
            Value::String("wrong".into()),
            "binary does not match",
        ),
        (
            "binary_sha256",
            Value::String(format!("g{}", "0".repeat(63))),
            "binary_sha256",
        ),
        (
            "runner",
            Value::String("windows-latest".into()),
            "runner does not match",
        ),
    ] {
        let mut changed = pin.clone();
        changed["targets"][target][field] = value;
        let output = run_native_verify_pin_probe(&changed, target, runner);
        assert!(
            !output.status.success(),
            "accepted mismatched target {field}"
        );
        assert!(
            native_output(&output).contains(message),
            "mismatched target {field} had unexpected output: {}",
            native_output(&output)
        );
    }

    let mut absent = pin.clone();
    absent["targets"]
        .as_object_mut()
        .expect("target map")
        .remove(target);
    let output = run_native_verify_pin_probe(&absent, target, runner);
    assert!(!output.status.success());
    assert!(
        native_output(&output).contains("does not list exactly the published targets"),
        "{}",
        native_output(&output)
    );
}

#[cfg(unix)]
fn select_native_pin(dir: &Path, tag: &str, target: &str) -> std::process::Output {
    Command::new("python3")
        .args([
            "scripts/release-native-verify",
            "--select-pin",
            "--pins-dir",
        ])
        .arg(dir)
        .args(["--release-tag", tag, "--target", target])
        .output()
        .expect("select native release pin")
}

#[cfg(unix)]
#[test]
fn release_native_verify_select_pin_fails_closed() {
    let temp = tempdir().expect("tempdir");
    let dir = temp.path();
    let pin = fs::read("scripts/release-native-verify-rc3.json").expect("historical pin");
    let target = "x86_64-unknown-linux-gnu";
    let output = select_native_pin(dir, "v0.6.0-rc.3", target);
    assert!(!output.status.success());
    assert!(native_output(&output).contains("found 0"));

    fs::write(dir.join("release-native-verify-one.json"), &pin).expect("pin");
    let output = select_native_pin(dir, "v0.6.0-rc.3", target);
    assert!(output.status.success(), "{}", native_output(&output));
    assert!(
        native_output(&output).contains("telltale-v0.6.0-rc.3-x86_64-unknown-linux-gnu.tar.gz")
    );
    for (tag, architecture, message) in [
        ("v0.6.0-rc.3", "unknown", "Unsupported native target"),
        ("v0.6.0-rc.3/../../other", target, "v-prefixed SemVer"),
    ] {
        let output = select_native_pin(dir, tag, architecture);
        assert!(!output.status.success());
        assert!(native_output(&output).contains(message));
    }

    fs::write(dir.join("release-native-verify-two.json"), &pin).expect("duplicate pin");
    let output = select_native_pin(dir, "v0.6.0-rc.3", target);
    assert!(!output.status.success());
    assert!(native_output(&output).contains("found 2"));
    fs::remove_file(dir.join("release-native-verify-two.json")).expect("remove duplicate");
    fs::write(dir.join("release-native-verify-bad.json"), "{invalid").expect("bad JSON");
    let output = select_native_pin(dir, "v0.6.0-rc.3", target);
    assert!(!output.status.success());
    assert!(native_output(&output).contains("Could not load release pin"));
    fs::write(dir.join("release-native-verify-bad.json"), "[]").expect("non-object");
    let output = select_native_pin(dir, "v0.6.0-rc.3", target);
    assert!(!output.status.success());
    assert!(native_output(&output).contains("not a JSON object"));
    fs::remove_file(dir.join("release-native-verify-bad.json")).expect("remove bad pin");
    symlink(
        dir.join("release-native-verify-one.json"),
        dir.join("release-native-verify-link.json"),
    )
    .expect("symlink pin");
    let output = select_native_pin(dir, "v0.6.0-rc.3", target);
    assert!(!output.status.success());
    assert!(native_output(&output).contains("not a regular file"));
}

#[cfg(unix)]
#[test]
fn release_native_verify_requires_matching_stable_and_rc_metadata() {
    let temp = tempdir().expect("metadata probe tempdir");
    let pin_path = temp.path().join("pin.json");
    let metadata_path = temp.path().join("release.json");
    let mut pin: Value =
        serde_json::from_slice(&fs::read("scripts/release-native-verify-0.7.0-rc.4.json").unwrap())
            .unwrap();
    let target_name = "x86_64-unknown-linux-gnu";
    let probe = |pin: &Value, prerelease: bool| {
        fs::write(&pin_path, serde_json::to_vec(pin).unwrap()).unwrap();
        fs::write(
            &metadata_path,
            serde_json::json!({
                "id": pin["release_id"], "tag_name": pin["release_tag"],
                "draft": false, "prerelease": prerelease,
                "assets": [{
                    "name": pin["targets"][target_name]["archive"],
                    "digest": format!("sha256:{}", pin["targets"][target_name]["archive_sha256"].as_str().unwrap())
                }]
            })
            .to_string(),
        )
        .unwrap();
        Command::new("python3")
            .args([
                "-c",
                "import json, runpy, sys; from pathlib import Path; verifier = runpy.run_path('scripts/release-native-verify'); pin = verifier['validate_pin'](json.loads(Path(sys.argv[1]).read_text())); target = pin['targets'][sys.argv[3]]; verifier['validate_release_metadata'](Path(sys.argv[2]), pin, target['archive'], target['archive_sha256'])",
            ])
            .arg(&pin_path)
            .arg(&metadata_path)
            .arg(target_name)
            .output()
            .expect("native release metadata probe")
    };
    let output = probe(&pin, true);
    assert!(output.status.success(), "{}", native_output(&output));
    let output = probe(&pin, false);
    assert!(!output.status.success());
    assert!(native_output(&output).contains("metadata does not match"));

    pin["release_tag"] = Value::String("v0.7.0".into());
    pin["package_version"] = Value::String("0.7.0".into());
    pin["version_prefix"] = Value::String(format!(
        "telltale 0.7.0 ({}",
        &pin["source_sha"].as_str().unwrap()[..12]
    ));
    for target in pin["targets"].as_object_mut().unwrap().values_mut() {
        target["archive"] = Value::String(
            target["archive"]
                .as_str()
                .unwrap()
                .replace("v0.7.0-rc.4", "v0.7.0"),
        );
    }
    let output = probe(&pin, false);
    assert!(output.status.success(), "{}", native_output(&output));
    let output = probe(&pin, true);
    assert!(!output.status.success());
    assert!(native_output(&output).contains("metadata does not match"));
}

#[cfg(unix)]
#[test]
fn release_native_verify_checks_archive_binary_and_release_id_against_real_fixture_bytes() {
    let temp = tempdir().expect("tempdir");
    let payload = temp.path().join("payload");
    let downloads = temp.path().join("downloads");
    let pin_path = temp.path().join("pin.json");
    let metadata_path = temp.path().join("release.json");
    fs::create_dir(&downloads).expect("downloads");
    write_release_payload(&payload, "# synthetic release\n");
    let target_name = "x86_64-unknown-linux-gnu";
    let mut pin: Value =
        serde_json::from_slice(&fs::read("scripts/release-native-verify-rc3.json").unwrap())
            .unwrap();
    let archive_name = pin["targets"][target_name]["archive"].as_str().unwrap();
    let archive = downloads.join(archive_name);
    let tar = Command::new("tar")
        .arg("-czf")
        .arg(&archive)
        .arg("-C")
        .arg(&payload)
        .arg("telltale")
        .args(RELEASE_COMPANION_MEMBERS)
        .output()
        .expect("tar synthetic bundle");
    assert!(tar.status.success(), "{}", native_output(&tar));
    let digest = hex::encode(sha2::Sha256::digest(fs::read(&archive).unwrap()));
    let binary_digest = hex::encode(sha2::Sha256::digest(
        fs::read(payload.join("telltale")).unwrap(),
    ));
    fs::write(
        downloads.join("SHA256SUMS"),
        format!("{digest}  {archive_name}\n"),
    )
    .unwrap();
    fs::write(
        &metadata_path,
        serde_json::json!({
            "id": pin["release_id"], "tag_name": pin["release_tag"],
            "draft": false, "prerelease": true,
            "assets": [{"name": archive_name, "digest": format!("sha256:{digest}")}]
        })
        .to_string(),
    )
    .unwrap();
    let probe = |pin: &Value| {
        fs::write(&pin_path, serde_json::to_vec(pin).unwrap()).unwrap();
        Command::new("python3")
            .arg("scripts/release-native-verify")
            .arg("--repo-root")
            .arg(env!("CARGO_MANIFEST_DIR"))
            .arg("--pin")
            .arg(&pin_path)
            .arg("--target")
            .arg(target_name)
            .arg("--release-metadata")
            .arg(&metadata_path)
            .arg("--download-dir")
            .arg(&downloads)
            .args([
                "--manifest-helper",
                "scripts/release-artifact-manifest",
                "--event-validator",
                "scripts/validate-event-jsonl",
            ])
            .env("RUNNER_LABEL", "ubuntu-latest")
            .output()
            .expect("native fixture probe")
    };
    let output = probe(&pin);
    assert!(!output.status.success());
    assert!(native_output(&output).contains("Archive hash does not match"));
    pin["targets"][target_name]["archive_sha256"] = Value::String(digest);
    let output = probe(&pin);
    assert!(!output.status.success());
    assert!(
        native_output(&output).contains("Extracted binary hash does not match"),
        "{}",
        native_output(&output)
    );
    pin["targets"][target_name]["binary_sha256"] = Value::String(binary_digest);
    pin["release_id"] = Value::Number(123.into());
    let output = probe(&pin);
    assert!(!output.status.success());
    assert!(
        native_output(&output).contains("metadata does not match"),
        "{}",
        native_output(&output)
    );
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn release_native_verify_fixture_environment_isolated() {
    let output = Command::new("python3")
        .arg("tests/test_release_native_fixture_env.py")
        .output()
        .expect("run synthetic native verifier fixture test");
    assert!(
        output.status.success(),
        "native fixture environment regression failed: {}",
        native_output(&output)
    );
    assert!(
        native_output(&output).contains("Ran 1 test"),
        "native fixture environment regression was not executed: {}",
        native_output(&output)
    );
}

#[cfg(unix)]
fn run_native_verify_pin_probe(pin: &Value, target: &str, runner: &str) -> std::process::Output {
    let temp = tempdir().expect("native pin probe tempdir");
    let pin_path = temp.path().join("pin.json");
    fs::write(&pin_path, serde_json::to_vec(pin).expect("serialize pin")).expect("write pin");
    Command::new("python3")
        .args(["scripts/release-native-verify", "--repo-root"])
        .arg(env!("CARGO_MANIFEST_DIR"))
        .args(["--pin"])
        .arg(&pin_path)
        .args([
            "--target",
            target,
            "--release-metadata",
            "missing-release.json",
            "--download-dir",
            "missing-download",
            "--manifest-helper",
            "scripts/release-artifact-manifest",
            "--event-validator",
            "scripts/validate-event-jsonl",
        ])
        .env("RUNNER_LABEL", runner)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("run native pin probe")
}

fn native_output(output: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn event_jsonl_validator_rejects_invalid_and_non_event_objects() {
    let temp = tempdir().expect("tempdir");
    let events = temp.path().join("events.jsonl");
    let schema = Path::new("schemas/event.schema.json");
    for (body, diagnostic) in [
        ("", "Event 3.0 JSONL must not be empty"),
        ("{not-json}\n", "Invalid JSON on line 1:"),
        ("null\n", "Line 1 is not a JSON object"),
        ("{}\n", "Schema validation failed on line 1 at"),
    ] {
        fs::write(&events, body).expect("write invalid events");
        let output = event_validator_command(schema, &events);
        assert!(!output.status.success(), "validator accepted {body:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(diagnostic),
            "wrong rejection reason for {body:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn event_jsonl_validator_accepts_a_native_constructor_event() {
    let temp = tempdir().expect("tempdir");
    let events = temp.path().join("events.jsonl");
    let event = native_test_event(
        "activity",
        "telltale-00000000-0000-4000-8000-000000000001",
        "2026-05-01T00:00:00Z",
        "informational",
        "codex",
        "synthetic-session",
        &[],
    );
    fs::write(
        &events,
        format!(
            "{}\n",
            serde_json::to_string(&event).expect("serialize event")
        ),
    )
    .expect("write valid events");
    let output = event_validator_command(Path::new("schemas/event.schema.json"), &events);
    assert!(
        output.status.success(),
        "validator rejected a native constructor event: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    for field in ["event_id", "timestamp"] {
        let mut invalid = event.clone();
        invalid[field] = serde_json::json!("invalid-native-value");
        fs::write(&events, format!("{invalid}\n")).unwrap();
        let output = event_validator_command(Path::new("schemas/event.schema.json"), &events);
        assert!(
            !output.status.success(),
            "validator accepted invalid {field}"
        );
        // The frozen schema's top-level anyOf reports at $, not the child field.
        // The passing baseline above differs only in this one mutated field.
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("Schema validation failed on line 1 at $:"),
            "{field}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn event_jsonl_validator_reports_missing_required_dependency_before_input() {
    // Isolated Python without site-packages deterministically omits jsonschema;
    // this tests the real driver's prerequisite failure, not schema conformance.
    let output = Command::new("python3")
        .args([
            "-I",
            "-S",
            "scripts/validate-event-jsonl",
            "--schema",
            "missing-schema.json",
            "--events",
            "missing-events.jsonl",
        ])
        .output()
        .expect("Python 3 is required for Event 3.0 validator tests");
    assert!(!output.status.success());
    let diagnostic = String::from_utf8_lossy(&output.stderr);
    assert!(
        diagnostic.contains("jsonschema is required to validate Event 3.0 JSONL"),
        "{diagnostic}"
    );
    assert!(
        !diagnostic.contains("Could not load Event 3.0 schema or JSONL"),
        "dependency preflight must precede input I/O"
    );
}

#[test]
fn event_jsonl_validator_tests_fail_preflight_without_required_dependency() {
    let temp = tempdir().expect("missing-dependency fixture");
    fs::write(
        temp.path().join("jsonschema.py"),
        "raise ImportError('synthetic missing required dependency')\n",
    )
    .unwrap();
    for test in [
        "release_public_boundary::event_jsonl_validator_rejects_invalid_and_non_event_objects",
        "release_public_boundary::event_jsonl_validator_accepts_a_native_constructor_event",
    ] {
        let output = Command::new(std::env::current_exe().expect("test executable"))
            .args([test, "--exact", "--nocapture"])
            .env("PYTHONPATH", temp.path())
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .output()
            .expect("run validator test with missing jsonschema");
        assert!(
            !output.status.success(),
            "{test} silently passed without jsonschema"
        );
        let diagnostic = native_output(&output);
        assert!(
            diagnostic.contains(
                "Event 3.0 validator prerequisite failed (not schema-validation evidence)"
            ),
            "{test}: {diagnostic}"
        );
        assert!(
            diagnostic.contains("synthetic missing required dependency"),
            "{test}: {diagnostic}"
        );
    }
}

#[test]
fn event_jsonl_validator_rejects_missing_date_time_checker() {
    // Use the real installed jsonschema, hiding ONLY its optional RFC 3339 backend.
    // First demonstrate the library's permissive fallback, then require the real
    // driver to reject readiness despite --help not reading any input files.
    let output = Command::new("python3")
        .args([
            "-c",
            r#"
import importlib.abc
import runpy
import sys

class MissingRFC3339(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname == "rfc3339_validator":
            raise ModuleNotFoundError("synthetic missing RFC 3339 backend")

sys.meta_path.insert(0, MissingRFC3339())
from jsonschema import FormatChecker
assert FormatChecker().conforms("not-a-timestamp", "date-time")
sys.argv = ["scripts/validate-event-jsonl", "--help"]
runpy.run_path(sys.argv[0], run_name="__main__")
"#,
        ])
        .output()
        .expect("run actual validator without RFC 3339 backend");
    assert!(
        !output.status.success(),
        "missing date-time checker appeared ready"
    );
    let diagnostic = native_output(&output);
    assert!(
        diagnostic.contains(
            "Event 3.0 date-time validation requires 'jsonschema[format-nongpl]>=4.18,<5'"
        ),
        "{diagnostic}"
    );
    assert!(
        !diagnostic.contains("usage:"),
        "must fail before argparse reports readiness"
    );
}

#[test]
fn public_docs_runtime_identity_guidance_is_canonical() {
    assert_text(
        "README.md",
        &fs::read_to_string("README.md").expect("read README"),
        &["./scripts/install-telltale"],
        &["https://agentarchaeology.ai/telltale_install.sh"],
    );
    let install = fs::read_to_string("docs/install.md").expect("read install guide");
    let windows = text_between(
        &install,
        "### Windows",
        "### Windows Scheduled Task example",
    );
    let published_tags = fs::read_dir("scripts")
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name().unwrap().to_str().is_some_and(|name| {
                name.starts_with("release-native-verify-") && name.ends_with(".json")
            })
        })
        .map(|path| {
            serde_json::from_slice::<Value>(&fs::read(path).unwrap()).unwrap()["release_tag"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect::<std::collections::BTreeSet<_>>();
    let mut tag_examples = 0;
    for block in markdown_code_blocks(windows) {
        let words = block.split_whitespace().collect::<Vec<_>>();
        for arguments in words
            .windows(2)
            .filter(|arguments| arguments[0] == "-ReleaseTag")
        {
            let tag = arguments[1].trim_matches(['\'', '"']);
            assert!(
                published_tags.contains(tag),
                "documented release selection needs a checked-in immutable pin: {tag}"
            );
            tag_examples += 1;
        }
    }
    assert!(
        tag_examples > 0,
        "document an exact published candidate selection"
    );
    assert_text(
        "docs/install.md Windows section",
        windows,
        &[
            "scripts\\install-telltale.ps1",
            "-DevelopmentBinary",
            "Programs\\Telltale",
            "telltale-events.jsonl",
            "telltale-state.json",
        ],
        &[],
    );

    assert_doc_links_to(
        "docs/install.md",
        &["docs/controlled-deployment.md", "docs/versioning.md"],
    );
    assert_doc_links_to(
        "docs/controlled-deployment.md",
        &["docs/install.md", "docs/versioning.md"],
    );
}

#[test]
fn install_guide_names_the_current_stable_release_from_versioning() {
    let versioning = fs::read_to_string("docs/versioning.md").expect("read versioning");
    let stable = versioning
        .lines()
        .find_map(|line| {
            line.strip_prefix("- `")?
                .split_once("` is the current stable GitHub Release")
                .map(|(tag, _)| tag)
        })
        .expect("versioning names the current stable release");
    let install =
        normalize_line_endings(fs::read_to_string("docs/install.md").expect("read install guide"))
            .replace('\n', " ");
    assert!(
        install.contains(&format!("Official stable is `{stable}`.")),
        "install guide must name {stable} as official stable"
    );
    assert!(
        install.contains(&format!("(`{stable}` currently)")),
        "Windows install guidance must name {stable} as current"
    );
}

#[test]
fn output_example_keeps_remote_sinks_opt_in_and_jsonl_enabled() {
    let outputs: serde_yaml::Value = serde_yaml::from_str(
        &fs::read_to_string("config/examples/telltale-outputs.yaml").expect("read output example"),
    )
    .expect("output YAML");
    let sinks = outputs["sinks"].as_sequence().unwrap();
    let remote = sinks
        .iter()
        .filter(|sink| sink["type"] != "jsonl")
        .collect::<Vec<_>>();
    assert!(!remote.is_empty());
    assert!(
        remote.iter().all(|sink| sink["enabled"] == false),
        "reviewed remote examples must be opt-in"
    );
    assert!(
        sinks.iter().any(|sink| sink["type"] == "jsonl"
            && (sink["enabled"].is_null() || sink["enabled"] == true)),
        "local JSONL remains enabled"
    );
}

fn markdown_code_blocks(markdown: &str) -> impl Iterator<Item = &str> {
    markdown
        .split("```")
        .skip(1)
        .step_by(2)
        .filter_map(|block| block.split_once('\n').map(|(_, body)| body))
}

fn assert_doc_links_to(path: &str, expected: &[&str]) {
    let targets = repo_local_markdown_links(Path::new(path))
        .into_iter()
        .map(|(_, target)| normalize_repo_path(&target))
        .collect::<std::collections::BTreeSet<_>>();
    for target in expected {
        assert!(
            targets.contains(*target),
            "{path} must route readers to its owning contract {target}"
        );
    }
}

/// Checks pinned text on one surface and reports every failing row by
/// surface, polarity and needle.
fn assert_text(surface: &str, text: &str, required: &[&str], forbidden: &[&str]) {
    let failures = required
        .iter()
        .filter(|needle| !text.contains(**needle))
        .map(|needle| format!("{surface}: missing required {needle:?}"))
        .chain(
            forbidden
                .iter()
                .filter(|needle| text.contains(**needle))
                .map(|needle| format!("{surface}: contains forbidden {needle:?}")),
        )
        .collect::<Vec<_>>();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn text_between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let start = text
        .find(start)
        .unwrap_or_else(|| panic!("missing section marker {start:?}"))
        + start.len();
    let end = text[start..]
        .find(end)
        .unwrap_or_else(|| panic!("missing section marker {end:?}"))
        + start;
    &text[start..end]
}

#[cfg(unix)]
fn release_public_docs_check_dry_run_stdout() -> String {
    let makefile = Path::new(env!("CARGO_MANIFEST_DIR")).join("Makefile");
    let output = release_fixture_make_command()
        .arg("--dry-run")
        .arg("--no-print-directory")
        .arg("-f")
        .arg(&makefile)
        .arg("CARGO_LOCKED=--locked")
        .arg("release-public-docs-check")
        .env("MAKEFLAGS", "")
        .output()
        .expect("make release-public-docs-check dry run");

    assert!(
        output.status.success(),
        "release-public-docs-check dry run failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    String::from_utf8(output.stdout).expect("release-public-docs-check stdout must be UTF-8")
}

#[test]
fn public_docs_links_and_paths_are_safe() {
    // README local links resolve
    let readme_links = repo_local_markdown_links(Path::new("README.md"));
    assert!(!readme_links.is_empty(), "expected README local links");
    let missing = readme_links
        .iter()
        .filter(|(_, target)| !target.exists())
        .map(|(link, _)| link.clone())
        .collect::<Vec<_>>();
    assert!(
        missing.is_empty(),
        "README local links must point at tracked files or directories: {missing:?}"
    );

    // Public docs local links resolve
    let docs = fs::read_dir("docs")
        .expect("docs directory")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "md"))
        .collect::<Vec<_>>();
    assert!(!docs.is_empty(), "expected public docs");
    let missing = docs
        .iter()
        .flat_map(|path| {
            repo_local_markdown_links(path)
                .into_iter()
                .filter(|(_, target)| !target.exists())
                .map(|(link, target)| {
                    format!("{} -> {} ({})", path.display(), link, target.display())
                })
        })
        .collect::<Vec<_>>();
    assert!(
        missing.is_empty(),
        "public docs local links must point at existing files or directories: {missing:?}"
    );

    // Public docs local links target tracked content
    let mut public_docs = vec![Path::new("README.md").to_path_buf()];
    public_docs.extend(
        public_markdown_docs()
            .into_iter()
            .filter(|path| !is_host_only_repo_path(path)),
    );
    let untracked = public_docs
        .iter()
        .flat_map(|path| {
            repo_local_markdown_links(path)
                .into_iter()
                .filter(|(_, target)| !is_host_only_repo_path(target))
                .filter(|(_, target)| !git_tracks_path(target))
                .map(|(link, target)| {
                    format!("{} -> {} ({})", path.display(), link, target.display())
                })
        })
        .collect::<Vec<_>>();
    assert!(
        untracked.is_empty(),
        "public docs local links must target tracked repository content: {untracked:?}"
    );

    // Public docs do not contain host-absolute home paths
    let home_path_matches = public_docs
        .iter()
        .flat_map(|path| host_absolute_home_path_matches(path))
        .collect::<Vec<_>>();
    assert!(
        home_path_matches.is_empty(),
        "public docs must not contain host-absolute home paths: {home_path_matches:?}"
    );

    // Public docs do not link to host-only paths. With the tracked-content
    // check above, this also keeps every linked example config tracked.
    let host_only_links = public_docs
        .iter()
        .flat_map(|path| {
            repo_local_markdown_links(path)
                .into_iter()
                .filter(|(_, target)| is_host_only_repo_path(target))
                .map(|(link, target)| {
                    format!("{} -> {} ({})", path.display(), link, target.display())
                })
        })
        .collect::<Vec<_>>();
    assert!(
        host_only_links.is_empty(),
        "public docs must not link to ignored host-only release paths: {host_only_links:?}"
    );

    // Host-only release material is never tracked in the public repository.
    // Some paths are excluded by the tracked `.gitignore`; the internal
    // planning and workflow ones may be excluded per-clone via
    // `.git/info/exclude`. The invariant that matters either way is that git
    // does not track them.
    let tracked_host_only = public_tip_tracked_repo_paths()
        .into_iter()
        .filter(|path| is_host_only_repo_path(Path::new(path)))
        .collect::<Vec<_>>();
    assert!(
        tracked_host_only.is_empty(),
        "host-only release material must not be tracked: {tracked_host_only:?}"
    );
}

#[test]
fn public_docs_classify_local_agent_and_planning_paths() {
    for path in [
        "openspec/specs/rule-packages/spec.md",
        "openspec/changes/active/proposal.md",
        "openspec/config.yaml",
        ".agents/skills/example/SKILL.md",
        ".claude/settings.json",
        "CLAUDE.md",
    ] {
        assert!(
            is_host_only_repo_path(Path::new(path)),
            "local agent and planning path must be host-only: {path}"
        );
    }
}

#[test]
fn public_docs_wording_and_config_are_safe() {
    // Public surfaces do not reintroduce split-checkout guidance
    let stale_terms = stale_split_checkout_terms();
    let surfaces = public_text_surfaces();
    assert!(!surfaces.is_empty(), "expected public text surfaces");
    let matches = surfaces
        .iter()
        .flat_map(|path| stale_public_guidance_matches(path, &stale_terms))
        .collect::<Vec<_>>();
    assert!(
        matches.is_empty(),
        "public surfaces must not reintroduce retired split-checkout guidance: {matches:?}"
    );

    // Public release workflows do not reference host-only paths
    let release_workflows = [
        ".github/workflows/ci.yml",
        ".github/workflows/gui.yml",
        ".github/workflows/release.yml",
        ".github/workflows/release-native-verify.yml",
    ];
    let workflow_matches = release_workflows
        .iter()
        .flat_map(|path| {
            let workflow =
                fs::read_to_string(path).unwrap_or_else(|error| panic!("{path}: {error}"));
            HOST_ONLY_REPO_PATHS
                .iter()
                .filter(move |host_only_path| workflow.contains(**host_only_path))
                .map(move |host_only_path| format!("{path} references {host_only_path:?}"))
        })
        .collect::<Vec<_>>();
    assert!(
        workflow_matches.is_empty(),
        "public release workflow YAML must not reference host-only paths: {workflow_matches:?}"
    );
}
fn public_markdown_docs() -> Vec<std::path::PathBuf> {
    top_level_markdown_docs()
        .into_iter()
        .filter(|path| path.file_name().is_none_or(|name| name != "CHANGELOG.md"))
        .collect()
}

fn read_release_workflow() -> String {
    fs::read_to_string(".github/workflows/release.yml")
        .expect("release workflow")
        .replace("\r\n", "\n")
}

fn workflow_yaml(path: &str) -> serde_yaml::Value {
    let text =
        normalize_line_endings(fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}")));
    serde_yaml::from_str(&text).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn normalize_line_endings(text: String) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

fn public_text_surfaces() -> Vec<std::path::PathBuf> {
    let mut surfaces = vec![Path::new("README.md").to_path_buf()];
    surfaces.extend(public_markdown_docs());
    surfaces.extend(
        [
            ".github/workflows/ci.yml",
            ".github/workflows/gui.yml",
            ".github/workflows/release.yml",
            ".github/workflows/release-native-verify.yml",
        ]
        .into_iter()
        .map(Path::new)
        .filter(|path| path.exists())
        .map(Path::to_path_buf),
    );

    surfaces
}

fn event_validator_command(schema: &Path, events: &Path) -> std::process::Output {
    static PREREQUISITE: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    PREREQUISITE.get_or_init(|| {
        let output = Command::new("python3")
            .args(["scripts/validate-event-jsonl", "--help"])
            .output().expect("Python 3 is required for Event 3.0 validator tests");
        assert!(output.status.success(),
            "Event 3.0 validator prerequisite failed (not schema-validation evidence). Run with: uv run --no-project --with 'jsonschema[format-nongpl]>=4.18,<5' -- cargo test --locked --test cli event_jsonl_validator\n{}",
            String::from_utf8_lossy(&output.stderr));
    });
    Command::new("python3")
        .args(["scripts/validate-event-jsonl", "--schema"])
        .arg(schema)
        .args(["--events"])
        .arg(events)
        .output()
        .expect("run Event 3.0 validator")
}

fn top_level_markdown_docs() -> Vec<std::path::PathBuf> {
    fs::read_dir("docs")
        .expect("docs directory")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "md"))
        .collect()
}

fn git_tracked_repo_paths() -> Vec<String> {
    let output = Command::new("git")
        .arg("ls-files")
        .output()
        .expect("git ls-files");

    assert!(
        output.status.success(),
        "git ls-files failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::to_string)
        .collect()
}

fn public_tip_tracked_repo_paths() -> Vec<String> {
    let deleted = Command::new("git")
        .args(["diff", "--name-only", "--diff-filter=D", "HEAD", "--"])
        .output()
        .expect("git diff");
    assert!(
        deleted.status.success(),
        "git diff failed: {}",
        String::from_utf8_lossy(&deleted.stderr)
    );
    let deleted_output = String::from_utf8_lossy(&deleted.stdout);
    let deleted = deleted_output
        .lines()
        .map(str::to_string)
        .collect::<std::collections::HashSet<_>>();

    git_tracked_repo_paths()
        .into_iter()
        .filter(|path| !deleted.contains(path.as_str()))
        .collect()
}

fn git_tracks_repo_path(path: &str) -> bool {
    let output = Command::new("git")
        .args(["ls-files", "--", path])
        .output()
        .expect("git ls-files");

    assert!(
        output.status.success(),
        "git ls-files failed for {path}: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    !output.stdout.is_empty()
}

fn git_tracks_path(path: &Path) -> bool {
    let path = normalize_repo_path(path);
    if path.is_empty() {
        return false;
    }

    git_tracks_repo_path(&path)
}

fn stale_split_checkout_terms() -> [&'static str; 9] {
    [
        "runewatch-public",
        "split-checkout",
        "split checkout",
        "second local checkout",
        "separate checkout",
        "export tree",
        "exported tree",
        "export-tree",
        "paired private/public",
    ]
}

fn is_host_only_repo_path(path: &Path) -> bool {
    let path = normalize_repo_path(path);

    HOST_ONLY_REPO_PATHS.iter().any(|host_only_path| {
        if host_only_path.ends_with('/') || host_only_path.ends_with('-') {
            path.starts_with(host_only_path)
        } else {
            path == *host_only_path
        }
    })
}

fn normalize_repo_path(path: &Path) -> String {
    let mut components = Vec::new();

    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                components.pop();
            }
            std::path::Component::Normal(value) => {
                components.push(value.to_string_lossy().to_string());
            }
            _ => {}
        }
    }

    components.join("/")
}

fn stale_public_guidance_matches(path: &Path, stale_terms: &[&str]) -> Vec<String> {
    let markdown =
        fs::read_to_string(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let lowercase = markdown.to_lowercase();

    stale_terms
        .iter()
        .filter(|term| lowercase.contains(**term))
        .map(|term| format!("{} contains {term:?}", path.display()))
        .collect()
}

fn host_absolute_home_path_matches(path: &Path) -> Vec<String> {
    let markdown =
        fs::read_to_string(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let host_home_path_markers = [
        "/home/christian/",
        "/Users/christian/",
        "C:/Users/christian/",
        "C:\\Users\\christian\\",
    ];

    markdown
        .lines()
        .enumerate()
        .flat_map(|(index, line)| {
            host_home_path_markers
                .iter()
                .filter(move |marker| line.contains(**marker))
                .map(move |marker| format!("{}:{} contains {marker:?}", path.display(), index + 1))
        })
        .collect()
}

fn repo_local_markdown_links(markdown_path: &Path) -> Vec<(String, std::path::PathBuf)> {
    let markdown = fs::read_to_string(markdown_path)
        .unwrap_or_else(|error| panic!("{}: {error}", markdown_path.display()));
    let base = markdown_path.parent().unwrap_or_else(|| Path::new(""));

    extract_markdown_links(&markdown)
        .into_iter()
        .filter(|link| is_repo_local_link(link))
        .map(|link| {
            let target = link.split_once('#').map_or(link, |(path, _)| path);
            (link.to_string(), base.join(target))
        })
        .collect()
}

fn extract_markdown_links(markdown: &str) -> Vec<&str> {
    let mut links = Vec::new();
    let mut rest = markdown;

    while let Some(start) = rest.find("](") {
        rest = &rest[start + 2..];
        let Some(end) = rest.find(')') else {
            break;
        };
        links.push(&rest[..end]);
        rest = &rest[end + 1..];
    }

    links
}

fn is_repo_local_link(link: &str) -> bool {
    !link.is_empty()
        && !link.starts_with('#')
        && !link.starts_with("http://")
        && !link.starts_with("https://")
        && !link.starts_with("mailto:")
}

#[test]
fn shipper_examples_target_default_jsonl_path() {
    assert_text(
        "config/examples/filebeat-filestream.yml",
        include_str!("../../config/examples/filebeat-filestream.yml"),
        &[
            "/var/log/telltale/telltale-events.jsonl",
            "filestream",
            "ndjson",
        ],
        &[],
    );
    assert_text(
        "config/examples/telltale-logrotate",
        include_str!("../../config/examples/telltale-logrotate"),
        &[
            "/var/log/telltale/telltale-events.jsonl",
            "daily",
            "rotate 14",
            "extension .jsonl",
            "create 0640 telltale telltale-logs",
            "su telltale telltale-logs",
        ],
        // JSONL rotation avoids copytruncate by default.
        &["copytruncate"],
    );
    // The Splunk UF helper ships as a tracked, portable example. Its defaults
    // must target the Linux `system` path profile used by managed/Splunk-forwarded
    // deployments, not stale repo-local or host-absolute paths.
    assert_text(
        "scripts/slunk_uf_set_up",
        include_str!("../../scripts/slunk_uf_set_up"),
        &[
            "TELLTALE_LOG_PATH:-/var/log/telltale/telltale-events.jsonl",
            "TELLTALE_INDEX:-telltale",
            "TELLTALE_SOURCETYPE:-telltale:json",
            "[telltale:json]",
            "source = telltale",
            "COPILOT_LOG_DIR:-/var/log/telltale/copilot",
        ],
        &[],
    );
}

#[cfg(unix)]
#[test]
fn splunk_uf_helper_renders_canonical_stanzas() {
    let temp = tempdir().expect("tempdir");
    let uf_home = temp.path().join("splunkforwarder");
    fs::create_dir_all(&uf_home).expect("UF home");
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/slunk_uf_set_up");
    let output = Command::new("bash")
        .arg(script)
        .env("UF_HOME", &uf_home)
        .env("INDEXER_IPS", "127.0.0.1:9997")
        .env("RESTART_FORWARDER", "0")
        .env("ENABLE_COPILOT_MONITOR", "1")
        .output()
        .expect("run Splunk UF helper");
    assert!(
        output.status.success(),
        "UF helper failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let local = uf_home.join("etc/system/local");
    let inputs = fs::read_to_string(local.join("inputs.conf")).expect("rendered inputs");
    assert_eq!(
        inputs,
        "[monitor:///var/log/telltale/telltale-events.jsonl]\n\
disabled = false\n\
sourcetype = telltale:json\n\
index = telltale\n\
source = telltale\n\
crcSalt = <SOURCE>\n\
\n\
[monitor:///var/log/telltale/copilot]\n\
disabled = false\n\
sourcetype = copilot:json\n\
index = main\n\
source = telltale\n\
whitelist = \\.log$\n\
crcSalt = <SOURCE>\n",
        "rendered inputs.conf must contain the canonical scoped stanzas"
    );
    let props = fs::read_to_string(local.join("props.conf")).expect("rendered props");
    assert_eq!(
        props,
        "[telltale:json]\n\
SHOULD_LINEMERGE = false\n\
LINE_BREAKER = ([\\r\\n]+)\n\
TIME_PREFIX = ^\\{\"timestamp\":\"\n\
TIME_FORMAT = %Y-%m-%dT%H:%M:%S.%3NZ\n\
MAX_TIMESTAMP_LOOKAHEAD = 30\n\
TZ = UTC\n\
INDEXED_EXTRACTIONS = json\n\
KV_MODE = none\n\
TRUNCATE = 0\n\
\n\
[copilot:json]\n\
SHOULD_LINEMERGE = false\n\
LINE_BREAKER = ([\\r\\n]+)\n\
TIME_PREFIX = \"timestamp\":\"\n\
TIME_FORMAT = %Y-%m-%dT%H:%M:%S.%3NZ\n\
MAX_TIMESTAMP_LOOKAHEAD = 30\n\
KV_MODE = json\n\
TRUNCATE = 0\n",
        "rendered props.conf must contain the canonical scoped stanzas"
    );
    assert_eq!(
        fs::read_to_string(local.join("outputs.conf")).expect("rendered outputs"),
        "[tcpout]\ndefaultGroup = telltale_indexers\n\n[tcpout:telltale_indexers]\nserver = 127.0.0.1:9997\nforceTimebasedAutoLB = true\nautoLBFrequency = 30\n"
    );
}

#[test]
fn elastic_template_preserves_native_u64_risk_fields() {
    let template: Value = serde_json::from_str(include_str!(
        "../../config/examples/elastic-telltale-index-template.json"
    ))
    .expect("elastic template json");
    let patterns = template["index_patterns"]
        .as_array()
        .expect("elastic index patterns");
    assert_eq!(
        patterns
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>(),
        ["telltale-events", "telltale-events-*"]
    );
    let role: Value = serde_json::from_str(include_str!(
        "../../config/examples/elastic-telltale-role.json"
    ))
    .expect("elastic role json");
    assert_eq!(
        role["indices"][0]["names"],
        serde_json::json!(["telltale-events", "telltale-events-*"])
    );
    assert_eq!(role["cluster"], serde_json::json!([]));
    assert_eq!(
        role["indices"][0]["privileges"],
        serde_json::json!(["auto_configure", "index"])
    );
    let properties = &template["template"]["mappings"]["properties"];
    assert_eq!(properties["risk_score"]["type"], "unsigned_long");
    assert_eq!(properties["risk_contributions"]["type"], "nested");
    assert_eq!(
        properties["risk_contributions"]["properties"]["points"]["type"],
        "unsigned_long"
    );
}

#[test]
fn install_telltale_script_is_user_first_and_sudo_free() {
    assert_text(
        "scripts/install-telltale",
        include_str!("../../scripts/install-telltale"),
        &[
            // User-writable default install directory.
            "${HOME:-}/.local/bin",
            // Runs as the invoking user with user-level scheduling.
            "systemctl --user",
            "timers.target",
            // Architecture detection for Linux release assets.
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
        ],
        &[
            // No sudo, system users or groups in the user-first path.
            "sudo ",
            "useradd",
            "groupadd",
            // No SIEM/shipper configuration (product names in comments are
            // fine; the script must not configure them).
            "outputs.conf",
            "inputs.conf",
            "filebeat.yml",
            // The user-first installer does not default to the system profile.
            "--path-profile system",
            // Hosted-site cutover is outside this repository's installer boundary.
            "agentarchaeology.ai/telltale_install.sh",
        ],
    );
}

#[test]
fn systemd_examples_run_periodic_scan_with_env_defaults() {
    let service = include_str!("../../config/examples/telltale-scan.service");
    assert_text(
        "config/examples/telltale-scan.service",
        service,
        &[
            "User=telltale",
            "Group=telltale",
            "WorkingDirectory=/var/lib/telltale",
            "TELLTALE_LOG_PATH=/var/log/telltale/telltale-events.jsonl",
            "TELLTALE_STATE_PATH=/var/lib/telltale/telltale-state.json",
            "TELLTALE_SCAN_ROOT=/home/telltale",
            "EnvironmentFile=-/etc/telltale/telltale.env",
            "ExecStart=/usr/bin/env -- \"/usr/local/bin/telltale\"",
            "--root \"${TELLTALE_SCAN_ROOT}\"",
            "--emit-activity",
            "--summary counts",
            "--path-profile system",
            // The system profile disables built-in rotation when OS-native
            // logrotate is used.
            "--log-rotate-disabled",
            "ReadWritePaths=/var/log/telltale /var/lib/telltale",
        ],
        &["ExecStart=:"],
    );
    assert!(
        service
            .find("TELLTALE_SCAN_ROOT=/home/telltale")
            .expect("scan root default")
            < service
                .find("EnvironmentFile=-/etc/telltale/telltale.env")
                .expect("env file")
    );
    // The installed timer and its template carry the same schedule.
    for (surface, timer) in [
        (
            "config/examples/telltale-scan.timer",
            include_str!("../../config/examples/telltale-scan.timer"),
        ),
        (
            "config/examples/telltale-scan.timer.in",
            include_str!("../../config/examples/telltale-scan.timer.in"),
        ),
    ] {
        assert_text(
            surface,
            timer,
            &[
                "OnActiveSec=1min",
                "OnUnitActiveSec=5min",
                "Unit=telltale-scan.service",
                "WantedBy=timers.target",
            ],
            &["OnBootSec="],
        );
    }
    assert_text(
        "config/examples/telltale-scan.service.in",
        include_str!("../../config/examples/telltale-scan.service.in"),
        &[
            "Environment=\"TELLTALE_SCAN_ROOT=%h\"",
            "EnvironmentFile=-__TELLTALE_ENV_PATH__",
            "ExecStart=/usr/bin/env -- \"__BINDIR__/telltale\"",
            "--root \"${TELLTALE_SCAN_ROOT}\"",
            "--summary counts",
        ],
        &[
            "EnvironmentFile=-\"__TELLTALE_ENV_PATH__\"",
            "EnvironmentFile=\"-__TELLTALE_ENV_PATH__\"",
            "ExecStart=:",
        ],
    );
    assert_text(
        "config/examples/telltale-scan-task.xml",
        include_str!("../../config/examples/telltale-scan-task.xml"),
        &[
            r#"<URI>\TelltaleScan</URI>"#,
            r#"<Command>%LOCALAPPDATA%\Telltale\telltale.exe</Command>"#,
            r#"<Arguments>scan --once --emit-activity --summary counts "#,
        ],
        &[],
    );
}

/// Fails when any source of `telltale-core` exports a macro: a
/// `#[macro_export]` macro lands at the crate root from any module, and the
/// root reader below does not follow macros.
fn exported_macros<'a>(sources: impl IntoIterator<Item = (String, &'a str)>) -> Result<(), String> {
    for (path, text) in sources {
        for (number, line) in normalize_line_endings(text.to_owned()).lines().enumerate() {
            let code = line.trim_start();
            if code.starts_with("#[") && code.contains("macro_export") {
                return Err(format!("{path}:{}: #[macro_export]", number + 1));
            }
        }
    }
    Ok(())
}

/// Whether a `cfg` predicate holds with no feature enabled: `Some(false)` for
/// `feature = "…"`, `None` for any platform or other predicate, combined
/// through `any`, `all` and `not`. `Err` when the text is not a predicate
/// this reader knows.
fn cfg_without_features(predicate: &str) -> Result<Option<bool>, String> {
    fn parse(text: &str) -> Result<(Option<bool>, &str), String> {
        let text = text.trim_start();
        let name_end = text
            .find(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
            .unwrap_or(text.len());
        let (name, rest) = text.split_at(name_end);
        let rest = rest.trim_start();
        if name.is_empty() {
            return Err(format!("cannot read cfg predicate at `{text}`"));
        }
        if let Some(value) = rest.strip_prefix('=') {
            let value = value
                .trim_start()
                .strip_prefix('"')
                .ok_or("unquoted cfg value")?;
            let close = value.find('"').ok_or("unterminated cfg value")?;
            let holds = (name == "feature").then_some(false);
            return Ok((holds, &value[close + 1..]));
        }
        let Some(mut rest) = rest.strip_prefix('(') else {
            return Ok((None, rest));
        };
        let mut parts = Vec::new();
        loop {
            rest = rest.trim_start();
            if let Some(after) = rest.strip_prefix(')') {
                rest = after;
                break;
            }
            let (part, after) = parse(rest)?;
            parts.push(part);
            rest = after.trim_start();
            rest = rest.strip_prefix(',').unwrap_or(rest);
        }
        let holds = match name {
            "all" if parts.contains(&Some(false)) => Some(false),
            "all" if parts.iter().all(|part| *part == Some(true)) => Some(true),
            "all" => None,
            "any" if parts.contains(&Some(true)) => Some(true),
            "any" if parts.iter().all(|part| *part == Some(false)) => Some(false),
            "any" => None,
            "not" if parts.len() == 1 => parts[0].map(|part| !part),
            _ => return Err(format!("unknown cfg operator `{name}`")),
        };
        Ok((holds, rest))
    }
    let (holds, rest) = parse(predicate)?;
    if !rest.trim().is_empty() {
        return Err(format!("trailing cfg text `{rest}`"));
    }
    Ok(holds)
}

/// Names the default `telltale_core` build exports at its root, read from
/// `crates/telltale/src/lib.rs`: `pub use` names (after any `as`) and
/// top-level `pub` definitions whose `cfg` holds with no feature enabled; an
/// item whose `cfg` cannot hold without a feature is left out. Anything the
/// reader cannot classify is an error, never a silent omission: a glob, a
/// `cfg` that depends on the platform, a multi-line attribute, a comment or
/// blank line between a `cfg` and its item, a root macro invocation, or an
/// unknown top-level `pub` form.
fn default_root_exports(lib: &str) -> Result<std::collections::BTreeSet<String>, String> {
    let lib = normalize_line_endings(lib.to_owned());
    let lines = lib.lines().collect::<Vec<_>>();
    let mut names = std::collections::BTreeSet::new();
    // Whether the pending `cfg` attributes hold with no feature enabled.
    let mut pending: Option<Option<bool>> = None;
    let mut index = 0;
    while index < lines.len() {
        let line = lines[index];
        index += 1;
        let number = index;
        if line.starts_with("#[") || line.starts_with("#![") {
            if !line.trim_end().ends_with(']') {
                return Err(format!("line {number}: multi-line attribute `{line}`"));
            }
            if let Some(predicate) = line
                .strip_prefix("#[cfg(")
                .and_then(|rest| rest.trim_end().strip_suffix(")]"))
            {
                let holds = cfg_without_features(predicate)
                    .map_err(|error| format!("line {number}: {error}"))?;
                // Several cfg attributes all apply.
                pending = Some(match (pending.unwrap_or(Some(true)), holds) {
                    (Some(false), _) | (_, Some(false)) => Some(false),
                    (Some(true), Some(true)) => Some(true),
                    _ => None,
                });
            }
            continue;
        }
        let code = line.trim();
        if pending.is_some()
            && (code.is_empty() || code.starts_with("//") || code.starts_with("/*"))
        {
            return Err(format!("line {number}: comment or blank line after a cfg"));
        }
        if line.starts_with(char::is_whitespace) || code.is_empty() || code.starts_with("//") {
            continue;
        }
        let holds = pending.take().unwrap_or(Some(true));
        let head = code.split(['(', '{', '[', ' ', ';']).next().unwrap_or("");
        if head.ends_with('!') && head != "macro_rules!" {
            return Err(format!("line {number}: root macro invocation `{code}`"));
        }
        if !code.starts_with("pub ") {
            continue;
        }
        let included = match holds {
            Some(holds) => holds,
            None => return Err(format!("line {number}: cfg depends on more than features")),
        };
        if let Some(rest) = code.strip_prefix("pub use ") {
            let mut statement = rest.to_owned();
            while !statement.trim_end().ends_with(';') {
                let next = lines
                    .get(index)
                    .ok_or_else(|| format!("line {number}: unterminated `pub use`"))?;
                statement.push(' ');
                statement.push_str(next.trim());
                index += 1;
            }
            let body = statement.trim_end().trim_end_matches(';').trim();
            let items = match (body.find('{'), body.rfind('}')) {
                (Some(open), Some(close)) if open < close => {
                    if body[..open].contains('{') || body[open + 1..close].contains('{') {
                        return Err(format!("line {number}: nested `pub use {body}`"));
                    }
                    body[open + 1..close].split(',').collect::<Vec<_>>()
                }
                (None, None) => vec![body],
                _ => return Err(format!("line {number}: cannot read `pub use {body}`")),
            };
            for item in items
                .into_iter()
                .map(str::trim)
                .filter(|item| !item.is_empty())
            {
                if item.contains('*') {
                    return Err(format!("line {number}: glob re-export `{item}`"));
                }
                let name = match item.rsplit_once(" as ") {
                    Some((_, alias)) => alias.trim(),
                    None => item.rsplit("::").next().unwrap_or(item),
                };
                if !is_identifier(name) {
                    return Err(format!("line {number}: cannot read re-export `{item}`"));
                }
                if included {
                    names.insert(name.to_owned());
                }
            }
            continue;
        }
        let mut words = code["pub ".len()..].split_whitespace().peekable();
        let mut kind = "";
        while let Some(word) = words.next() {
            match word {
                "async" | "unsafe" => {}
                "const"
                    if words
                        .peek()
                        .is_some_and(|next| ["fn", "async", "unsafe", "extern"].contains(next)) => {
                }
                "extern" => {
                    if words.peek().is_some_and(|next| next.starts_with('"')) {
                        words.next();
                    }
                }
                _ => {
                    kind = word;
                    break;
                }
            }
        }
        if ![
            "struct", "enum", "fn", "type", "const", "static", "trait", "mod", "union",
        ]
        .contains(&kind)
        {
            return Err(format!("line {number}: unknown root item form `{code}`"));
        }
        let name = words
            .next()
            .and_then(|word| {
                word.split(|character: char| {
                    !(character.is_ascii_alphanumeric() || character == '_')
                })
                .next()
            })
            .filter(|name| is_identifier(name))
            .ok_or_else(|| format!("line {number}: cannot read `{code}`"))?;
        if included {
            names.insert(name.to_owned());
        }
    }
    if pending.is_some() {
        return Err("a cfg at the end of the file has no item".into());
    }
    Ok(names)
}

fn is_identifier(name: &str) -> bool {
    name.starts_with(|character: char| character.is_ascii_alphabetic() || character == '_')
        && name
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '_')
}

/// The names in the supported item index of `docs/embedding.md`, in the
/// `| `Name` | text |` row form `scripts/semver-check` reads.
fn supported_item_index(embedding: &str) -> Result<std::collections::BTreeSet<String>, String> {
    let embedding = normalize_line_endings(embedding.to_owned());
    let section = embedding
        .split_once("\n## Supported item index\n")
        .ok_or("no supported item index")?
        .1;
    let section = section.split("\n## ").next().unwrap_or(section);
    let mut names = std::collections::BTreeSet::new();
    for row in section.lines().filter(|line| line.starts_with('|')) {
        if row == "| Item | Use |" || row == "| --- | --- |" {
            continue;
        }
        let name = row
            .strip_prefix("| `")
            .and_then(|rest| rest.split_once("` |"))
            .map(|(name, _)| name)
            .filter(|name| is_identifier(name))
            .ok_or_else(|| format!("cannot read index row `{row}`"))?;
        if !names.insert(name.to_owned()) {
            return Err(format!("`{name}` is indexed twice"));
        }
    }
    Ok(names)
}

/// Every Rust source under `dir`, with its path relative to `dir`.
fn rust_sources(dir: &Path, out: &mut Vec<(String, String)>) {
    let mut entries = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect::<Vec<_>>();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            out.push((
                path.display().to_string(),
                std::fs::read_to_string(&path).unwrap(),
            ));
        }
    }
}

/// `scripts/semver-check` protects only the root names the baseline's index
/// lists, so every default-build root item needs an index row, and every row
/// must name a root item.
#[test]
fn every_default_root_item_is_in_the_supported_item_index() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut sources = Vec::new();
    rust_sources(&root.join("crates/telltale/src"), &mut sources);
    assert!(sources.len() > 20, "too few telltale-core sources");
    exported_macros(
        sources
            .iter()
            .map(|(path, text)| (path.clone(), text.as_str())),
    )
    .unwrap();
    let exports = default_root_exports(
        &std::fs::read_to_string(root.join("crates/telltale/src/lib.rs")).unwrap(),
    )
    .unwrap();
    let index =
        supported_item_index(&std::fs::read_to_string(root.join("docs/embedding.md")).unwrap())
            .unwrap();
    assert!(exports.len() > 100, "too few root items: {}", exports.len());
    let unindexed = exports.difference(&index).collect::<Vec<_>>();
    let not_exported = index.difference(&exports).collect::<Vec<_>>();
    assert!(
        unindexed.is_empty() && not_exported.is_empty(),
        "root items missing from the index: {unindexed:?}; index rows naming no root item: \
         {not_exported:?}"
    );
}

#[test]
fn root_export_reader_reads_default_items_and_fails_closed() {
    let lib = "#![warn(missing_docs)]\nuse private::Hidden;\npub use a::{B, c::D as E,\n    f};\n\
               #[cfg(feature = \"x\")]\npub use g::H;\n/// Docs.\n#[non_exhaustive]\n\
               pub enum I {}\nimpl I {\n    pub fn j() {}\n}\npub(crate) fn k() {}\n\
               #[cfg(all(windows, feature = \"x\"))]\npub mod l;\n\
               #[cfg(any(feature = \"x\", feature = \"y\"))]\npub fn m() {}\n\
               #[cfg(not(feature = \"x\"))]\npub fn n() {}\n\
               #[cfg_attr(feature = \"x\", derive(Debug))]\npub struct O;\n\
               pub const fn p() {}\npub async fn q() {}\npub unsafe fn r() {}\n\
               pub extern \"C\" fn s() {}\npub const T: u8 = 0;\n\
               macro_rules! local { () => {} }\n";
    let expected = ["B", "E", "I", "O", "T", "f", "n", "p", "q", "r", "s"].map(String::from);
    assert_eq!(default_root_exports(lib).unwrap(), expected.clone().into());
    // A CRLF checkout reads the same.
    assert_eq!(
        default_root_exports(&lib.replace('\n', "\r\n")).unwrap(),
        expected.into()
    );
    for unreadable in [
        "pub use a::*;\n",
        "#[cfg(unix)]\npub fn f() {}\n",
        "#[cfg(any(feature = \"x\", windows))]\npub fn f() {}\n",
        "#[cfg(any(\n    feature = \"x\",\n))]\npub fn f() {}\n",
        "#[cfg(feature = \"x\")]\n// note\npub fn f() {}\n",
        "#[cfg(feature = \"x\")]\n\npub fn f() {}\n",
        "include!(\"generated.rs\");\n",
        "items! { pub struct A; }\n",
        "pub use a::{b::{C, D}};\n",
        "pub impl X {}\n",
        "pub extern crate alloc;\n",
    ] {
        assert!(default_root_exports(unreadable).is_err(), "{unreadable}");
    }
    let export = "mod a {\n    #[macro_export]\n    macro_rules! m { () => {} }\n}\n";
    assert!(exported_macros([("lib.rs".to_owned(), "fn f() {}\n")]).is_ok());
    assert!(exported_macros([("a.rs".to_owned(), export)]).is_err());
    let conditional = "#[cfg_attr(feature = \"x\", macro_export)]\nmacro_rules! m { () => {} }\n";
    assert!(exported_macros([("a.rs".to_owned(), conditional)]).is_err());
}

#[test]
fn supported_item_index_reads_a_crlf_checkout() {
    let doc = "# Guide\n\n## Supported item index\n\n| Item | Use |\n| --- | --- |\n\
               | `Pipeline` | The pipeline. |\n| `Source` | A store. |\n\n## Next\n\n| `Other` | x |\n";
    let expected = ["Pipeline", "Source"].map(String::from).into();
    assert_eq!(supported_item_index(doc).unwrap(), expected);
    assert_eq!(
        supported_item_index(&doc.replace('\n', "\r\n")).unwrap(),
        expected
    );
}
