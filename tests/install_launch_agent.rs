//! `scripts/telltale-launch-agent`: the macOS user LaunchAgent schedule.
//!
//! Contract tests substitute `launchctl` on PATH and run the real script,
//! `plutil` and filesystem. One test bootstraps a uniquely labelled job into
//! the real `gui/<uid>` domain; it needs a GUI login session and is required
//! when `TELLTALE_REQUIRE_LAUNCHD=1` (set by CI).
#![cfg(target_os = "macos")]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use tempfile::{TempDir, tempdir};

const SCRIPT: &str = "scripts/telltale-launch-agent";
const LABEL: &str = "ai.agentarchaeology.telltale";

fn executable(path: &Path, contents: &str) {
    fs::write(path, contents).expect("write executable");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod");
}

fn uid() -> String {
    let output = Command::new("id").arg("-u").output().expect("id -u");
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

/// A scratch HOME, a synthetic telltale binary and a recording `launchctl`.
struct Fixture {
    _root: TempDir,
    home: PathBuf,
    tools: PathBuf,
    binary: PathBuf,
    launchctl_log: PathBuf,
    loaded: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        Self::with_binary_dir("bin")
    }

    fn with_binary_dir(binary_dir: &str) -> Self {
        let root = tempdir().expect("tempdir");
        let base = fs::canonicalize(root.path()).expect("canonical tempdir");
        let home = base.join("home");
        let tools = base.join("tools");
        let bin = base.join(binary_dir);
        for dir in [&home, &tools, &bin] {
            fs::create_dir_all(dir).expect("fixture dir");
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).expect("chmod dir");
        }
        let binary = bin.join("telltale");
        executable(
            &binary,
            "#!/bin/sh\ncase \"$1\" in\n--version) echo 'telltale 0.0.0 (synthetic)' ;;\n\
             rules) exit \"${FAKE_RULES_STATUS:-0}\" ;;\nesac\nexit 0\n",
        );
        let launchctl_log = base.join("launchctl.log");
        let loaded = base.join("loaded");
        fs::write(&loaded, "").unwrap();
        executable(
            &tools.join("launchctl"),
            &format!(
                r#"#!/bin/sh
log='{log}'
loaded='{loaded}'
printf '%s\n' "$*" >> "$log"
case "$1" in
print) grep -qxF "$2" "$loaded" || exit 113 ;;
bootout) grep -vxF "$2" "$loaded" > "$loaded.tmp" || true; mv "$loaded.tmp" "$loaded" ;;
enable) ;;
bootstrap)
    [ "${{FAKE_BOOTSTRAP_FAIL:-0}}" = 1 ] && exit 5
    label=$(/usr/bin/plutil -extract Label raw -o - "$3") || exit 5
    printf '%s/%s\n' "$2" "$label" >> "$loaded" ;;
*) exit 64 ;;
esac
"#,
                log = launchctl_log.display(),
                loaded = loaded.display(),
            ),
        );
        Self {
            _root: root,
            home,
            tools,
            binary,
            launchctl_log,
            loaded,
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(Path::new(env!("CARGO_MANIFEST_DIR")).join(SCRIPT));
        command
            .args(args)
            .env_clear()
            .env("HOME", &self.home)
            .env("PATH", format!("{}:/usr/bin:/bin", self.tools.display()));
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args)
            .output()
            .expect("run launch agent script")
    }

    fn install(&self) -> Output {
        self.run(&["install", "--binary", self.binary.to_str().unwrap()])
    }

    fn plist(&self) -> PathBuf {
        self.home
            .join("Library/LaunchAgents")
            .join(format!("{LABEL}.plist"))
    }

    fn launchctl_calls(&self) -> Vec<String> {
        fs::read_to_string(&self.launchctl_log)
            .unwrap_or_default()
            .lines()
            .filter(|line| !line.starts_with("print "))
            .map(str::to_owned)
            .collect()
    }

    fn loaded(&self) -> String {
        fs::read_to_string(&self.loaded).unwrap()
    }
}

fn text(output: &Output) -> String {
    format!(
        "status {:?}\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn assert_success(output: &Output) {
    assert!(output.status.success(), "{}", text(output));
}

fn assert_failure(output: &Output, message: &str) {
    assert!(!output.status.success(), "{}", text(output));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(message),
        "expected {message:?}\n{}",
        text(output)
    );
}

fn extract(plist: &Path, key: &str) -> String {
    let output = Command::new("/usr/bin/plutil")
        .args(["-extract", key, "raw", "-o", "-"])
        .arg(plist)
        .output()
        .expect("plutil -extract");
    assert!(output.status.success(), "{key}: {}", text(&output));
    String::from_utf8(output.stdout)
        .unwrap()
        .trim_end_matches('\n')
        .to_owned()
}

#[test]
fn script_is_executable_and_documents_commands() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(SCRIPT);
    let mode = fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o111, 0o111, "script must be executable");
    let fixture = Fixture::new();
    let help = fixture.run(&["--help"]);
    assert_success(&help);
    let help = String::from_utf8(help.stdout).unwrap();
    for command in ["install", "uninstall", "status", "plist"] {
        assert!(help.contains(command), "help omits {command}");
    }
}

#[test]
fn rendered_plist_matches_the_linux_timer_scan_contract() {
    let fixture = Fixture::with_binary_dir("tools & <bin> dir");
    let output = fixture.run(&["plist", "--binary", fixture.binary.to_str().unwrap()]);
    assert_success(&output);
    let plist = fixture.home.join("rendered.plist");
    fs::write(&plist, &output.stdout).unwrap();
    let lint = Command::new("/usr/bin/plutil")
        .arg("-lint")
        .arg(&plist)
        .output()
        .unwrap();
    assert_success(&lint);

    let home = fixture.home.to_str().unwrap();
    assert_eq!(extract(&plist, "Label"), LABEL);
    let arguments: Vec<String> = (0..10)
        .map(|index| extract(&plist, &format!("ProgramArguments.{index}")))
        .collect();
    assert_eq!(
        arguments,
        [
            fixture.binary.to_str().unwrap(),
            "scan",
            "--once",
            "--emit-activity",
            "--summary",
            "counts",
            "--root",
            home,
            "--path-profile",
            "user",
        ]
    );
    assert_eq!(
        extract(&plist, "EnvironmentVariables.TELLTALE_LOG_PATH"),
        format!("{home}/Library/Logs/Telltale/telltale-events.jsonl")
    );
    assert_eq!(
        extract(&plist, "EnvironmentVariables.TELLTALE_STATE_PATH"),
        format!("{home}/Library/Application Support/Telltale/telltale-state.json")
    );
    assert_eq!(extract(&plist, "WorkingDirectory"), home);
    assert_eq!(extract(&plist, "StartInterval"), "300");
    assert_eq!(extract(&plist, "RunAtLoad"), "true");
    assert!(
        !fixture.home.join("Library").exists(),
        "plist must not change anything"
    );
}

#[test]
fn install_writes_a_private_plist_and_bootstraps_the_gui_domain() {
    let fixture = Fixture::new();
    assert_success(&fixture.install());
    let uid = uid();
    let service = format!("gui/{uid}/{LABEL}");
    let plist = fixture.plist();
    let mode = fs::metadata(&plist).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o644);
    assert_eq!(
        fixture.launchctl_calls(),
        [
            format!("enable {service}"),
            format!("bootstrap gui/{uid} {}", plist.display()),
        ]
    );
    assert_eq!(fixture.loaded(), format!("{service}\n"));
    let leftovers: Vec<_> = fs::read_dir(plist.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(leftovers, [format!("{LABEL}.plist")]);

    let status = fixture.run(&["status"]);
    assert_success(&status);
    assert!(String::from_utf8_lossy(&status.stdout).contains("loaded: yes"));

    // Reinstalling boots the loaded job out before replacing its plist.
    fs::write(&fixture.launchctl_log, "").unwrap();
    assert_success(&fixture.install());
    assert_eq!(
        fixture.launchctl_calls(),
        [
            format!("bootout {service}"),
            format!("enable {service}"),
            format!("bootstrap gui/{uid} {}", plist.display()),
        ]
    );
    assert_eq!(fixture.loaded(), format!("{service}\n"));
}

#[test]
fn failed_bootstrap_restores_the_previous_plist() {
    let fixture = Fixture::new();
    assert_success(&fixture.install());
    let plist = fixture.plist();
    let previous = fs::read(&plist).unwrap();

    let other = fixture.binary.with_file_name("telltale-other");
    fs::copy(&fixture.binary, &other).unwrap();
    let output = fixture
        .command(&["install", "--binary", other.to_str().unwrap()])
        .env("FAKE_BOOTSTRAP_FAIL", "1")
        .output()
        .unwrap();
    assert_failure(&output, "restored the previous plist");
    assert_eq!(fs::read(&plist).unwrap(), previous);
    assert_eq!(
        fixture.loaded(),
        "",
        "a failed bootstrap leaves the job unloaded"
    );
    assert_eq!(fs::read_dir(plist.parent().unwrap()).unwrap().count(), 1);

    let fresh = Fixture::new();
    let output = fresh
        .command(&["install", "--binary", fresh.binary.to_str().unwrap()])
        .env("FAKE_BOOTSTRAP_FAIL", "1")
        .output()
        .unwrap();
    assert_failure(&output, "could not bootstrap");
    assert!(!fresh.plist().exists());
}

#[test]
fn install_refuses_foreign_or_symlinked_plists_without_touching_them() {
    let fixture = Fixture::new();
    let agents = fixture.home.join("Library/LaunchAgents");
    fs::create_dir_all(&agents).unwrap();
    let plist = fixture.plist();
    let foreign = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\
                   <key>Label</key><string>com.example.other</string></dict></plist>\n";
    fs::write(&plist, foreign).unwrap();
    assert_failure(&fixture.install(), "Label is not");
    assert_failure(&fixture.run(&["uninstall"]), "Label is not");
    assert_eq!(fs::read_to_string(&plist).unwrap(), foreign);

    fs::remove_file(&plist).unwrap();
    let target = fixture.home.join("target.plist");
    fs::write(&target, foreign).unwrap();
    symlink(&target, &plist).unwrap();
    assert_failure(&fixture.install(), "symlink plist");
    assert!(
        fs::symlink_metadata(&plist)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(fixture.launchctl_calls().is_empty());
}

#[test]
fn install_validates_the_binary_and_label_before_any_change() {
    let fixture = Fixture::new();
    let output = fixture
        .command(&["install", "--binary", fixture.binary.to_str().unwrap()])
        .env("FAKE_RULES_STATUS", "1")
        .output()
        .unwrap();
    assert_failure(&output, "bundled rule validation failed");

    assert_failure(
        &fixture.run(&["install", "--binary", "relative/telltale"]),
        "absolute path",
    );
    fs::set_permissions(&fixture.binary, fs::Permissions::from_mode(0o775)).unwrap();
    assert_failure(&fixture.install(), "group- or world-writable");
    fs::set_permissions(&fixture.binary, fs::Permissions::from_mode(0o755)).unwrap();

    for label in [
        "com.example.telltale",
        "ai.agentarchaeology.telltale.UPPER",
        "ai.agentarchaeology.telltale.",
    ] {
        assert_failure(
            &fixture.run(&[
                "install",
                "--label",
                label,
                "--binary",
                fixture.binary.to_str().unwrap(),
            ]),
            "--label must be",
        );
    }
    assert!(!fixture.home.join("Library").exists());
    assert!(fixture.launchctl_calls().is_empty());
}

#[test]
fn uninstall_boots_out_and_removes_only_its_plist() {
    let fixture = Fixture::new();
    let absent = fixture.run(&["uninstall"]);
    assert_success(&absent);
    assert!(String::from_utf8_lossy(&absent.stdout).contains("was not installed"));

    assert_success(&fixture.install());
    let unrelated = fixture
        .home
        .join("Library/LaunchAgents/com.example.other.plist");
    fs::write(&unrelated, "unrelated").unwrap();
    fs::write(&fixture.launchctl_log, "").unwrap();
    assert_success(&fixture.run(&["uninstall"]));
    assert_eq!(
        fixture.launchctl_calls(),
        [format!("bootout gui/{}/{LABEL}", uid())]
    );
    assert!(!fixture.plist().exists());
    assert_eq!(fs::read_to_string(&unrelated).unwrap(), "unrelated");
    assert_eq!(fixture.loaded(), "");

    let status = fixture.run(&["status"]);
    assert_eq!(status.status.code(), Some(3), "{}", text(&status));
    assert!(String::from_utf8_lossy(&status.stdout).contains("loaded: no"));
}

/// Boots the test job out even when an assertion fails.
struct BootoutGuard(String);

impl Drop for BootoutGuard {
    fn drop(&mut self) {
        let _ = Command::new("/bin/launchctl")
            .args(["bootout", &self.0])
            .output();
    }
}

#[test]
fn real_launchd_runs_the_scheduled_scan_in_a_scratch_home() {
    let uid = uid();
    let domain = Command::new("/bin/launchctl")
        .args(["print", &format!("gui/{uid}")])
        .output()
        .expect("launchctl print");
    if !domain.status.success() {
        assert_ne!(
            std::env::var("TELLTALE_REQUIRE_LAUNCHD").as_deref(),
            Ok("1"),
            "the gui/{uid} launchd domain is required but unavailable"
        );
        eprintln!("skipping: no gui/{uid} launchd domain (no GUI login session)");
        return;
    }

    let root = tempdir().unwrap();
    let base = fs::canonicalize(root.path()).unwrap();
    let home = base.join("home");
    let bin = base.join("bin");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&bin).unwrap();
    let marker = base.join("scan-ran");
    let binary = bin.join("telltale");
    executable(
        &binary,
        &format!(
            "#!/bin/sh\ncase \"$1\" in\n--version) echo 'telltale 0.0.0 (synthetic)' ;;\n\
             rules) ;;\nscan) printf '%s\\n' \"$*\" \"$TELLTALE_LOG_PATH\" \"$TELLTALE_STATE_PATH\" \"$PWD\" \
             > '{}' ;;\nesac\nexit 0\n",
            marker.display()
        ),
    );
    let label = format!("{LABEL}.test-{}", std::process::id());
    let _guard = BootoutGuard(format!("gui/{uid}/{label}"));
    let run = |args: &[&str]| {
        Command::new(Path::new(env!("CARGO_MANIFEST_DIR")).join(SCRIPT))
            .args(args)
            .env_clear()
            .env("HOME", &home)
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .output()
            .unwrap()
    };

    assert_success(&run(&[
        "install",
        "--label",
        &label,
        "--binary",
        binary.to_str().unwrap(),
    ]));
    let deadline = Instant::now() + Duration::from_secs(30);
    while !marker.exists() {
        assert!(
            Instant::now() < deadline,
            "launchd did not run the job at load"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    let home_text = home.to_str().unwrap();
    assert_eq!(
        fs::read_to_string(&marker).unwrap(),
        format!(
            "scan --once --emit-activity --summary counts --root {home_text} --path-profile user\n\
             {home_text}/Library/Logs/Telltale/telltale-events.jsonl\n\
             {home_text}/Library/Application Support/Telltale/telltale-state.json\n\
             {home_text}\n"
        )
    );
    let status = run(&["status", "--label", &label]);
    assert_success(&status);
    assert!(String::from_utf8_lossy(&status.stdout).contains("run interval = 300"));

    assert_success(&run(&["uninstall", "--label", &label]));
    let status = run(&["status", "--label", &label]);
    assert_eq!(status.status.code(), Some(3), "{}", text(&status));
    assert!(
        !home
            .join(format!("Library/LaunchAgents/{label}.plist"))
            .exists()
    );
}
