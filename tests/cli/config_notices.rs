//! Configuration that loads but weakens detection, or does not load: what `scan`,
//! `config validate`, `rules validate` and `status` say of it.

use super::*;

struct Host {
    temp: tempfile::TempDir,
}

impl Host {
    fn new() -> Self {
        let temp = tempdir().unwrap();
        let sessions = temp.path().join(".codex/sessions/2026/04");
        fs::create_dir_all(&sessions).unwrap();
        fs::write(
            sessions.join("uc001-positive.jsonl"),
            include_str!("../fixtures/session_stores/codex/sessions/2026/04/uc001-positive.jsonl"),
        )
        .unwrap();
        Self { temp }
    }

    fn config(&self, file: &str, text: &str) -> &Self {
        let path = self.temp.path().join(".config/telltale").join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
        self
    }

    fn run(&self, args: &[&str]) -> std::process::Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_telltale"));
        command
            .env_clear()
            .env("HOME", self.temp.path())
            .current_dir(self.temp.path())
            .args(args);
        if ["scan", "status"].contains(&args[0]) {
            command
                .arg("--log-path")
                .arg(self.temp.path().join("events.jsonl"))
                .arg("--state-path")
                .arg(self.temp.path().join("state.json"));
        }
        command.output().unwrap()
    }

    fn json(&self, args: &[&str]) -> Value {
        let output = self.run(args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }

    /// What the four commands say, each as its list of `(kind, rule_id)`.
    fn notices(&self) -> [Vec<(String, String)>; 4] {
        [
            self.json(&["scan", "--once"])["rule_notices"].clone(),
            self.json(&["config", "validate"])["rules"]["notices"].clone(),
            self.json(&["rules", "validate"])["notices"].clone(),
            self.json(&["status"])["configuration"]["notices"].clone(),
        ]
        .map(|notices| {
            let notices = notices.as_array().cloned().unwrap_or_default();
            notices
                .iter()
                .map(|notice| {
                    let text = |key: &str| notice[key].as_str().unwrap_or_default().to_owned();
                    assert!(text("message").contains("site.yaml"), "{notice}");
                    (text("kind"), text("rule_id"))
                })
                .collect()
        })
    }

    fn warns_of_no_rules(&self) -> bool {
        self.json(&["scan", "--once"])["diagnostic_warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|warning| warning["code"] == "no_active_rules")
    }
}

fn pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
    let owned = |(kind, id): &(&str, &str)| (kind.to_string(), id.to_string());
    expected.iter().map(owned).collect()
}

#[test]
fn a_misspelt_name_in_a_policy_is_reported_by_every_command() {
    let host = Host::new();
    host.config(
        "policies.d/site.yaml",
        "disabled_categories: [exfiltrations]\ndisabled_rules: [network.downlod, execution.shell, chain.harvest_then_exfil, tth.tamper.synthetic]\n",
    );
    let expected = pairs(&[
        ("policy_category_unknown", "exfiltrations"),
        ("policy_rule_unknown", "network.downlod"),
    ]);
    for notices in host.notices() {
        assert_eq!(notices, expected);
    }
    assert!(!host.warns_of_no_rules());
    let status = host.json(&["status"]);
    assert_eq!(status["attention_required"], false, "{status}");
}

#[test]
fn a_policy_that_keeps_nothing_by_mistake_needs_attention() {
    for policy in [
        "enabled_categories: [secret-access]\n",
        "enabled_rules: [execution.shells]\n",
        "enabled_rules: [execution.shell]\ndisabled_rules: [execution.shell]\n",
    ] {
        let host = Host::new();
        host.config("policies.d/site.yaml", policy);
        for notices in host.notices() {
            assert_eq!(
                notices.last(),
                pairs(&[("no_active_rules", "")]).last(),
                "{policy}"
            );
        }
        assert!(host.warns_of_no_rules(), "{policy}");
        let status = host.json(&["status"]);
        assert_eq!(status["attention_required"], true, "{policy}");
        assert_eq!(
            status["attention_reasons"],
            serde_json::json!(["no_active_rules"])
        );
    }
}

/// The policy that docs/policy-modes.md shows under this first line.
fn documented(first_line: &str) -> &'static str {
    let modes = include_str!("../../docs/policy-modes.md");
    let policy = &modes[modes.find(first_line).unwrap()..];
    &policy[..policy.find("```").unwrap()]
}

/// The documented `observe` setup only turns categories off, so an empty rule set
/// is what it asks for.
#[test]
fn the_documented_observe_policy_is_no_mistake() {
    let host = Host::new();
    host.config("policies.d/site.yaml", documented("# config/policy.yaml"));
    for notices in host.notices() {
        assert_eq!(notices, []);
    }
    let policy = documented("# observe-policy.yaml");
    host.config("policies.d/site.yaml", policy);
    for notices in host.notices() {
        assert_eq!(notices, []);
    }
    assert_eq!(host.json(&["config", "validate"])["rule_count"], 0);
    assert!(!host.warns_of_no_rules());
    assert_eq!(host.json(&["status"])["attention_required"], false);
}

/// An allowlist entry that hides whole sessions by their first tool still loads. Both
/// commands name its file, its place and its reach.
#[test]
fn an_allowlist_entry_by_tool_alone_is_reported_with_its_place() {
    let host = Host::new();
    host.config(
        "allowlists.d/site.yaml",
        "suppressions:\n\
         - {name: a, tool_names: [Bash], rule_ids: [network.download]}\n\
         - {name: private-name, tool_names: [Bash]}\n\
         - {name: c, tool_names: [Bash], categories: [download]}\n\
         - {name: d, tool_names: [Bash], session_ids: [one]}\n\
         - {name: e, clients: [codex]}\n\
         - {name: f, tool_names: [Bash], clients: [codex]}\n",
    );
    for notices in [
        &host.json(&["config", "validate"])["allowlist"]["notices"],
        &host.json(&["rules", "validate"])["notices"],
    ] {
        let notices = notices.as_array().unwrap();
        assert_eq!(notices.len(), 2, "{notices:?}");
        for (notice, entry) in notices.iter().zip([2, 6]) {
            assert_eq!(notice["kind"], "allowlist_entry_by_tool_alone");
            assert_eq!(notice["rule_id"], Value::Null);
            let message = notice["message"].as_str().unwrap();
            let start = format!(
                "entry {entry} of the allowlist allowlists.d{}site.yaml has tool_names",
                std::path::MAIN_SEPARATOR
            );
            assert!(message.starts_with(&start), "{message}");
            assert!(message.ends_with("whose first tool is listed"), "{message}");
            assert!(!message.contains("private-name"), "{message}");
        }
    }

    // `rules validate` reads no allowlist otherwise, so a broken one is not its error.
    host.config("allowlists.d/site.yaml", "suppressions: [\n");
    assert_eq!(
        host.json(&["rules", "validate"])["notices"],
        serde_json::json!([])
    );
}

/// Settings and overrides refuse a version of another format, and so do policies
/// and allowlists. Without a version they load as before.
#[test]
fn an_unsupported_version_of_a_policy_or_allowlist_is_refused() {
    for (file, text) in [
        ("policies.d/site.yaml", "disabled_rules: [execution.shell]"),
        ("allowlists.d/site.yaml", "suppressions: []"),
    ] {
        let host = Host::new();
        for version in ["", "version: 1\n"] {
            host.config(file, &format!("{version}{text}\n"));
            host.json(&["config", "validate"]);
        }
        host.config(file, &format!("version: 2\n{text}\n"));
        for args in [["config", "validate"], ["scan", "--once"]] {
            let output = host.run(&args);
            assert_eq!(output.status.code(), Some(1), "{file}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains("version 2"), "{file}: {stderr}");
        }
    }
}

/// A scan that fails on a file of its configuration names the kind of file and its
/// name, though a whole path is redacted, and `status` says that every scan fails.
#[test]
fn an_error_in_a_configuration_file_names_the_file() {
    let broken = "version: 1\nunclosed: [\n";
    let score =
        "version: 1\noverrides:\n  - {rule_id: execution.shell, reason: test, score: 500}\n";
    for (file, text, kind) in [
        ("settings.d/bad-one.yaml", broken, "settings file"),
        ("policies.d/bad-one.yaml", broken, "policy"),
        ("allowlists.d/bad-one.yaml", broken, "allowlist"),
        ("overrides.d/bad-one.yaml", broken, "rule override file"),
        ("overrides.d/bad-one.yaml", score, "rule override"),
        ("organization-rules.d/bad-one.yaml", broken, "rule document"),
        ("rules.d/bad-one.yaml", broken, "rule document"),
        ("rule-packages.d/bad-one.yaml", broken, "rule package"),
        ("outputs.d/bad-one.yaml", broken, "outputs config"),
    ] {
        let host = Host::new();
        host.json(&["scan", "--once"]);
        host.config(file, text);
        let status = host.json(&["status"]);
        assert_eq!(status["attention_required"], true, "{file}");
        assert_eq!(
            status["attention_reasons"],
            serde_json::json!(["configuration_invalid"])
        );
        let error = status["configuration"]["error"].as_str().unwrap();
        let failed = |args: &[&str]| {
            let output = host.run(args);
            assert_eq!(output.status.code(), Some(1), "{file}, {args:?}");
            String::from_utf8(output.stderr).unwrap()
        };
        for error in [
            error,
            &failed(&["scan", "--once"]),
            &failed(&["config", "validate"]),
        ] {
            assert!(error.contains(kind), "{file}: {error}");
            // The folder too: other folders can have a file of that name.
            assert!(error.replace('\\', "/").contains(file), "{file}: {error}");
            assert!(!error.contains(".config"), "{file}: {error}");
        }
    }
}

#[test]
fn a_configuration_file_that_cannot_be_read_is_named() {
    let host = Host::new();
    let gone = host.temp.path().join("gone.yaml");
    let gone = gone.to_str().unwrap();
    for (flag, kind) in [
        ("--rules", "rule file"),
        ("--policy", "policy"),
        ("--allowlist", "allowlist"),
    ] {
        let output = host.run(&["scan", "--once", flag, gone]);
        assert_eq!(output.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(&format!("could not read {kind} gone.yaml")),
            "{stderr}"
        );
    }
    // A folder with the name of a file.
    fs::create_dir_all(host.temp.path().join(".config/telltale/rules.d/dir.yaml")).unwrap();
    let output = host.run(&["config", "validate"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("dir.yaml is not a regular file"),
        "{stderr}"
    );
}

/// Outputs that every scan refuses are no working configuration. A credential that
/// only the scans have is not missed.
#[test]
fn status_reports_outputs_that_every_scan_refuses() {
    let host = Host::new();
    host.json(&["scan", "--once"]);
    let folder = serde_json::to_string(host.temp.path().to_str().unwrap()).unwrap();
    let durable = format!(
        "delivery: {{policy: durable, outbox_path: {}/private/outbox.sqlite}}\n",
        folder.trim_end_matches('"')
    )
    .replace("sqlite}", "sqlite\"}");
    let elastic = "sinks:\n  - {name: far, type: elastic_bulk, endpoint: ";
    for (outputs, error) in [
        (
            format!("{durable}sinks: []\n"),
            Some("requires canonical JSONL"),
        ),
        (format!("{elastic}\"ftp://localhost\"}}\n"), Some("far")),
        (
            format!(
                "{elastic}\"https://localhost\", api_key: {{env: NONE}}, username: a, password: {{env: NONE}}}}\n"
            ),
            Some("not both"),
        ),
        (
            format!("{elastic}\"https://localhost\", api_key: {{env: NONE}}}}\n"),
            None,
        ),
    ] {
        host.config("outputs.d/site.yaml", &format!("version: 1\n{outputs}"));
        let status = host.json(&["status"]);
        let said = status["configuration"]["error"].as_str();
        assert_eq!(said.is_some(), error.is_some(), "{outputs}: {status}");
        if let (Some(said), Some(error)) = (said, error) {
            assert!(said.contains(error), "{said}");
            assert_eq!(status["attention_reasons"][0], "configuration_invalid");
            assert_eq!(host.run(&["scan", "--once"]).status.code(), Some(1));
        }
        assert!(!host.temp.path().join("private").exists());
    }
}

/// The scanner state is saved at the end of a scan, so its age is that of the last
/// scan that succeeded.
#[test]
fn status_tells_when_the_last_scan_succeeded() {
    let host = Host::new();
    host.json(&["scan", "--once"]);
    let last = || host.json(&["status"])["state_saved_time"].clone();
    let first = last();
    assert!(first.is_string(), "{first}");
    host.config("policies.d/site.yaml", "unclosed: [\n");
    thread::sleep(Duration::from_millis(1100));
    assert_eq!(host.run(&["scan", "--once"]).status.code(), Some(1));
    assert_eq!(last(), first);
    host.config("policies.d/site.yaml", "version: 1\n");
    host.json(&["scan", "--once"]);
    assert!(last().as_str().unwrap() > first.as_str().unwrap());
}

/// The YAML scanner took a minute for 200 KB of nested brackets, so a hook that
/// enforces answered after its harness had gone on. Every kind of file is checked
/// before it is parsed.
#[test]
fn a_nested_or_oversized_configuration_file_is_refused_at_once() {
    let nested = format!("name: {}\n", "[".repeat(1_000_000));
    let large = format!("name: a\n{}", "# text\n".repeat(150_000));
    for (folder, limit) in [
        ("policies.d", Some("larger than 1048576 bytes")),
        ("allowlists.d", Some("larger than 1048576 bytes")),
        ("overrides.d", Some("larger than 1048576 bytes")),
        ("outputs.d", Some("larger than 1048576 bytes")),
        ("rules.d", None),
        ("rule-packages.d", None),
    ] {
        let host = Host::new();
        let file = format!("{folder}/site.yaml");
        for (text, reason) in [
            (&nested, Some("nested more than 128 levels deep")),
            (&large, limit),
        ] {
            let Some(reason) = reason else { continue };
            host.config(&file, text);
            let started = Instant::now();
            let output = host.run(&["config", "validate"]);
            assert!(started.elapsed() < Duration::from_secs(20), "{folder}");
            assert_eq!(output.status.code(), Some(1));
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains("site.yaml"), "{folder}: {stderr}");
            assert!(stderr.contains(reason), "{folder}: {stderr}");
        }
    }
    // A settings file holds at most 64 KiB, which took seconds.
    let host = Host::new();
    host.config("settings.d/site.yaml", &nested[..60_000]);
    let output = host.run(&["config", "validate"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("nested more than 128"), "{stderr}");
}
