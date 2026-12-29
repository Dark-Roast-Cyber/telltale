//! A home or project that looks like Telltale's test data hides no session store.

use super::*;

const FOLDER: &str = "codex/sessions";
const MARKER: &str = ".telltale-fixtures";

fn make_sign(root: &Path, sign: &str) {
    if sign == MARKER {
        fs::write(root.join(MARKER), b"").unwrap();
    } else {
        fs::create_dir_all(root.join(sign)).unwrap();
    }
}

fn store_attack(home: &Path) {
    let sessions = home.join(".codex/sessions/2026/04");
    fs::create_dir_all(&sessions).unwrap();
    fs::write(sessions.join("uc001-positive.jsonl"), UC001_POSITIVE).unwrap();
}

struct Place {
    temp: tempfile::TempDir,
    home: std::path::PathBuf,
}

impl Place {
    fn new() -> Self {
        let temp = tempdir().unwrap();
        let home = temp.path().canonicalize().unwrap().join("home");
        fs::create_dir(&home).unwrap();
        Self { temp, home }
    }

    fn log(&self) -> std::path::PathBuf {
        self.temp.path().join("events.jsonl")
    }

    fn command(&self, name: &str, directory: &Path) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_telltale"));
        command
            .env_clear()
            .env("HOME", &self.home)
            .current_dir(directory)
            .arg(name)
            .arg("--log-path")
            .arg(self.log())
            .arg("--state-path")
            .arg(self.temp.path().join("state.json"));
        command
    }

    fn status(&self) -> std::process::Output {
        self.command("status", &self.home).output().unwrap()
    }
}

#[test]
fn neither_a_folder_name_nor_a_marker_hides_a_real_store() {
    for sign in [FOLDER, MARKER] {
        for named in [false, true] {
            let place = Place::new();
            store_attack(&place.home);
            make_sign(&place.home, sign);
            let mut scan = place.command("scan", &place.home);
            scan.args(["--once", "--no-local-config"]);
            if named {
                scan.arg("--root").arg(&place.home);
            }
            let output = scan.output().unwrap();
            assert_success(&output);
            let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(summary["detection_count"], 1, "{sign}, {named}: {summary}");
            let told = summary["diagnostic_warnings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|warning| warning["code"] == "fixture_layout_not_read");
            assert_eq!(told, named, "{summary}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(
                stderr.contains(".telltale-fixtures in the scan root is ignored"),
                named && sign == MARKER,
                "{stderr}"
            );

            let status: Value = serde_json::from_slice(&place.status().stdout).unwrap();
            assert_eq!(status["fixture_layout"]["found_in_home"], sign, "{status}");
            assert_eq!(status["fixture_layout"]["effect"], "not_read");
            assert_eq!(status["attention_required"], false, "{status}");
        }
    }
}

/// The default root is the user's profile, whatever a cloned repository holds.
#[test]
fn the_current_directory_never_replaces_the_profile() {
    let place = Place::new();
    store_attack(&place.home);
    let project = place.temp.path().join("project");
    fs::create_dir(&project).unwrap();
    make_sign(&project, FOLDER);
    make_sign(&project, MARKER);
    let output = place
        .command("scan", &project)
        .args(["--once", "--no-local-config"])
        .output()
        .unwrap();
    assert_success(&output);
    let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(summary["detection_count"], 1, "{summary}");
}

/// Without a real store the root is still taken for test data. The refusal and
/// `status` name what is there and how to go on, before and after a first scan.
#[test]
fn a_refused_root_is_explained_by_scan_and_status() {
    for (sign, advice) in [(FOLDER, "rename it"), (MARKER, "remove it")] {
        let place = Place::new();
        make_sign(&place.home, sign);
        let scan = || {
            place
                .command("scan", &place.home)
                .args(["--once", "--no-local-config", "--root"])
                .arg(&place.home)
                .output()
                .unwrap()
        };
        let (scanned, status) = (scan(), place.status());
        for output in [&scanned, &status] {
            assert_eq!(output.status.code(), Some(1));
            let stderr = String::from_utf8_lossy(&output.stderr);
            for text in [sign, advice, "--root", "--allow-fixtures"] {
                assert!(stderr.contains(text), "{text}: {stderr}");
            }
        }

        // A store that exists ends it, and one that goes brings it back.
        store_attack(&place.home);
        assert_success(&scan());
        fs::remove_dir_all(place.home.join(".codex")).unwrap();
        assert_eq!(scan().status.code(), Some(1));
        let status: Value = serde_json::from_slice(&place.status().stdout).unwrap();
        assert_eq!(status["attention_required"], true);
        assert_eq!(
            status["attention_reasons"],
            serde_json::json!(["scan_root_taken_for_fixtures"])
        );
        assert_eq!(status["fixture_layout"]["found_in_home"], sign);
        let next_step = status["fixture_layout"]["next_step"].as_str().unwrap();
        assert!(next_step.contains(advice), "{next_step}");
    }
}

/// A running watch goes on reading real stores when the folder appears. When the
/// last store goes, it says that nothing is scanned, and goes on when one is back.
#[cfg(target_os = "linux")]
#[test]
fn a_running_watch_says_when_its_root_is_taken_for_test_data() {
    let place = Place::new();
    let sessions = place.home.join(".codex/sessions");
    fs::create_dir_all(&sessions).unwrap();
    let stderr = place.temp.path().join("watch.stderr");
    let mut child = WatchChildGuard::new(
        place
            .command("watch", &place.home)
            .args(["--no-local-config", "--root"])
            .arg(&place.home)
            .stdout(std::process::Stdio::null())
            .stderr(fs::File::create(&stderr).unwrap())
            .spawn()
            .unwrap(),
    );
    wait_for_watch_ready(child.child_mut(), &sessions);
    let wait = |what: &str, done: &dyn Fn() -> bool| {
        let deadline = Instant::now() + Duration::from_secs(60);
        while !done() {
            let said = fs::read_to_string(&stderr).unwrap();
            assert!(Instant::now() < deadline, "{what}: {said}");
            thread::sleep(Duration::from_millis(50));
        }
    };
    let detections = || {
        fs::read_to_string(place.log())
            .unwrap_or_default()
            .matches("\"event_type\":\"detection\"")
            .count()
    };
    let says = |text: &str| fs::read_to_string(&stderr).unwrap().matches(text).count();

    make_sign(&place.home, FOLDER);
    store_attack(&place.home);
    wait("detection beside the folder", &|| detections() == 1);
    assert_eq!(says("nothing is scanned"), 0);

    fs::remove_dir_all(place.home.join(".codex")).unwrap();
    wait("refusal", &|| says("nothing is scanned") == 1);
    assert_eq!(says(FOLDER), 1);

    let again = place.home.join(".codex/sessions/2026/05");
    fs::create_dir_all(&again).unwrap();
    fs::write(
        again.join("again.jsonl"),
        UC001_POSITIVE.replace("uc001-positive", "uc001-again"),
    )
    .unwrap();
    wait("detection after the store is back", &|| detections() == 2);
    assert_eq!(says("a session store is there again"), 1);
}
