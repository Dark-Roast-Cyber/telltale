//! What `scan`, `watch`, the `rules` commands and `config validate` build
//! from local config and their rule flags. Hooks reads the same folders:
//! see `hooks/tests.rs`.

use std::fs;
use std::path::{Path, PathBuf};

use super::super::*;

fn write(path: &Path, text: &str) -> PathBuf {
    fs::create_dir_all(path.parent().expect("parent")).expect("parent");
    fs::write(path, text).expect("write");
    path.to_path_buf()
}

fn rule(name: &str, uuid: &str) -> String {
    format!(
        "title: Synthetic rule\nid: {uuid}\nname: {name}\ntaxonomy: telltale\n\
         logsource:\n    product: ai_agent\n    category: tool_activity\n\
         detection:\n    selection:\n        - tool.command|re: '{name}-marker'\n    condition: selection\n\
         level: low\ntelltale:\n    category: test\n    score: 10\n    explanation: Synthetic.\n"
    )
}

/// One file in each rule folder, a community opt-out in `settings.d`, and an
/// explicit `--rules` file outside the root.
struct Root {
    _dir: tempfile::TempDir,
    root: PathBuf,
    explicit: PathBuf,
    organization: PathBuf,
    deployment: PathBuf,
    local: PathBuf,
    package: PathBuf,
    override_file: PathBuf,
    policy: PathBuf,
}

impl Root {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("config");
        let package = format!(
            "format: telltale-rule-package/v2\nid: acme.rules\ntitle: Synthetic package\n\
             version: \"1.0.0\"\npublisher: Synthetic\nlicense: Apache-2.0\n\
             rule_namespace: acme\n---\n{}",
            rule("acme.synthetic", "5d0f6c4e-8a1b-4c2d-9e3f-0a1b2c3d4e5f")
        );
        write(
            &root.join("settings.d").join("rules.yaml"),
            "version: 1\nrules:\n  community: false\n",
        );
        Self {
            explicit: write(
                &dir.path().join("explicit.yaml"),
                &rule("pack.explicit", "0b6f1c3e-2a4d-4e5f-8a6b-7c8d9e0f1a2b"),
            ),
            organization: write(
                &root.join("organization-rules.d").join("org.yaml"),
                &rule("pack.organization", "9a04a9f7-ed35-4eb6-af76-195901bbeebd"),
            ),
            deployment: write(
                &root.join("rules.d").join("deployment.yaml"),
                &rule("pack.deployment", "52a80838-036a-496c-9b5a-3c98e100b064"),
            ),
            local: write(
                &root.join("ui-rules.d").join("local.yml"),
                &rule("pack.local", "2434a7c2-b9a5-4521-afe1-3a36ec3346ce"),
            ),
            package: write(&root.join("rule-packages.d").join("acme.yaml"), &package),
            override_file: write(
                &root.join("overrides.d").join("tune.yaml"),
                "version: 1\noverrides:\n  - rule_id: pack.local\n    reason: Synthetic.\n    score: 5\n",
            ),
            policy: write(
                &root.join("policies.d").join("policy.yaml"),
                "name: local-policy\ndisabled_categories: [network]\n",
            ),
            root,
            _dir: dir,
        }
    }

    /// `command` with this root and the explicit rule file, plus `extra`.
    fn args(&self, command: &str, extra: &[String]) -> Vec<String> {
        let mut args = vec!["telltale".to_owned()];
        args.extend(command.split(' ').map(str::to_owned));
        args.extend(path_arg("--config-dir", &self.root));
        args.extend(path_arg("--rules", &self.explicit));
        args.extend_from_slice(extra);
        args
    }
}

fn path_arg(flag: &str, path: &Path) -> [String; 2] {
    [flag.to_owned(), path.display().to_string()]
}

fn parse(args: &[String]) -> Command {
    Args::try_parse_from(args).expect("arguments").command
}

fn rules_validate(args: &[String]) -> Result<crate::rules::RuleResolution, String> {
    let Command::Rules {
        command: RulesCommand::Validate { config },
    } = parse(args)
    else {
        panic!("not rules validate");
    };
    config.resolve_rule_set().map_err(|error| error.to_string())
}

fn config_validate(args: &[String]) -> Result<crate::rules::RuleResolution, String> {
    let Command::Config {
        command: ConfigCommand::Validate { config },
    } = parse(args)
    else {
        panic!("not config validate");
    };
    config
        .load_settings(Default::default())
        .and_then(|settings| config.resolve_rules(&settings))
        .map(|(_, resolution)| resolution)
        .map_err(|error| error.to_string())
}

fn scan_prepare(args: &[String]) -> Result<PreparedScanExecution, String> {
    let Command::Scan(scan) = parse(args) else {
        panic!("not scan");
    };
    scan.execution
        .prepare(SplunkCliOverrides::default(), Default::default())
        .map_err(|error| error.to_string())
}

/// `scan --once --dry-run` options that keep every path inside `temp`.
fn scan_args(temp: &Path, extra: &[String]) -> Vec<String> {
    let mut args = ["--once", "--dry-run", "--install-inventory-disabled"]
        .map(str::to_owned)
        .to_vec();
    args.extend(path_arg("--root", temp));
    args.extend(path_arg("--log-path", &temp.join("events.jsonl")));
    args.extend(path_arg("--state-path", &temp.join("state.json")));
    args.extend_from_slice(extra);
    args
}

fn source(tier: &str, path: &Path) -> String {
    format!("{tier}:{}#document:0", label(path))
}

/// The canonical path as a rule source names it: without the `\\?\` that
/// canonicalizing a Windows drive path adds.
fn label(path: &Path) -> String {
    let path = path.canonicalize().expect("canonical path");
    let path = path.display().to_string();
    match path.strip_prefix(r"\\?\") {
        Some(plain) if plain.as_bytes().get(1) == Some(&b':') => plain.to_owned(),
        _ => path,
    }
}

/// Every command maps each rule folder to its tier, reads the overrides and
/// the one discovered policy, takes the community choice from `settings.d`,
/// and adds `--rules` files at the explicit tier.
#[test]
fn scan_rules_and_config_commands_assemble_the_same_rule_inputs() {
    let root = Root::new();
    let rules = rules_validate(&root.args("rules validate", &[])).expect("rules validate");
    let config = config_validate(&root.args("config validate", &[])).expect("config validate");

    let expected_sources = vec![
        "builtin:telltale.default".to_owned(),
        format!(
            "package:acme.rules@1.0.0:{}#document:0",
            label(&root.package)
        ),
        source("organization", &root.organization),
        source("deployment", &root.deployment),
        source("local-ui", &root.local),
        source("explicit", &root.explicit),
    ];
    for resolution in [&rules, &config] {
        assert_eq!(resolution.diagnostics.sources, expected_sources);
        let packages = &resolution.diagnostics.packages;
        assert_eq!(packages.len(), 1, "community rules are off: {packages:?}");
        assert_eq!(resolution.rule_set.policy_name(), Some("local-policy"));
        let local = resolution
            .content
            .definitions()
            .iter()
            .find(|definition| definition.id() == "pack.local")
            .expect("local rule");
        assert_eq!(local.score(), 5, "the override applies");
    }

    let temp = tempfile::tempdir().expect("tempdir");
    let prepared =
        scan_prepare(&root.args("scan", &scan_args(temp.path(), &[]))).expect("scan prepare");
    let effective = &prepared.effective_configuration;
    let hashes = |paths: &[&PathBuf]| {
        paths
            .iter()
            .map(|path| serde_json::Value::from(path_hash(path)))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        effective["rules"]["path_hashes"]
            .as_array()
            .expect("hashes"),
        &hashes(&[
            &root.organization,
            &root.deployment,
            &root.local,
            &root.explicit
        ])
    );
    assert_eq!(
        effective["rules"]["package_path_hashes"]
            .as_array()
            .expect("hashes"),
        &hashes(&[&root.package])
    );
    assert_eq!(effective["rules"]["community"], "disabled");
    assert_eq!(
        effective["overrides"]["path_hashes"]
            .as_array()
            .expect("hashes"),
        &hashes(&[&root.override_file])
    );
    assert_eq!(effective["policy"]["origin"], "local_config");
    assert_eq!(effective["policy"]["path_hash"], path_hash(&root.policy));
    let runtime = serde_json::json!({});
    scan::validate_scan_execution(prepared.config(&runtime)).expect("scan rules resolve");
}

/// Only `scan` and `config validate` read `outputs.d`; the `rules` commands
/// do not.
#[test]
fn rule_commands_ignore_outputs_that_scan_and_config_validate_read() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = Root::new();
    write(&root.root.join("outputs.d"), "not a folder\n");
    rules_validate(&root.args("rules validate", &[])).expect("rules ignore outputs.d");
    let scan = scan_args(temp.path(), &[]);
    for error in [
        config_validate(&root.args("config validate", &[])).map(|_| ()),
        scan_prepare(&root.args("scan", &scan)).map(|_| ()),
    ] {
        assert_eq!(
            error.expect_err("outputs.d is a file"),
            "local config folder outputs.d is not a directory"
        );
    }
}

/// Each scan reads the rule files discovered at startup again, so `watch`
/// applies an edit to one on its next cycle.
#[test]
fn every_scan_rereads_the_rule_files_discovered_at_startup() {
    let root = Root::new();
    let temp = tempfile::tempdir().expect("tempdir");
    let prepared =
        scan_prepare(&root.args("scan", &scan_args(temp.path(), &[]))).expect("scan prepare");
    let runtime = serde_json::json!({});
    let scan = || {
        scan::run_scan_once(scan::ScanConfig {
            execution: prepared.config(&runtime),
            backfill: false,
            history: false,
            rebuild_baselines: false,
            fail_on_source_errors: false,
            max_sources: None,
            diagnostics: None,
            large_sources: None,
        })
        .map_err(|error| error.to_string())
    };
    scan().expect("first scan");

    write(&root.deployment, "rules: [\n");
    let error = scan().expect_err("the edited rule file is read again");
    assert!(
        error.starts_with(&format!(
            "invalid rule document 'deployment:rules.d{}deployment.yaml'",
            std::path::MAIN_SEPARATOR
        )),
        "{error}"
    );
}
