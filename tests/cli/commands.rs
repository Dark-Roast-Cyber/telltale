use super::*;

/// `telltale commands` in an empty home, which must stay empty.
fn catalog() -> Value {
    let home = tempdir().expect("home");
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .arg("commands")
        .env_clear()
        .env("HOME", home.path())
        .current_dir(home.path())
        .output()
        .expect("telltale commands");
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(fs::read_dir(home.path()).expect("home").count(), 0);
    let stdout = String::from_utf8(output.stdout).expect("UTF-8");
    assert_eq!(stdout.lines().count(), 1);
    serde_json::from_str(&stdout).expect("catalog JSON")
}

fn commands(catalog: &Value) -> &Vec<Value> {
    catalog["commands"].as_array().expect("commands")
}

fn command<'a>(catalog: &'a Value, path: &[&str]) -> &'a Value {
    commands(catalog)
        .iter()
        .find(|command| command["path"] == serde_json::json!(path))
        .unwrap_or_else(|| panic!("no command {path:?}"))
}

fn argument<'a>(command: &'a Value, id: &str) -> &'a Value {
    command["args"]
        .as_array()
        .expect("args")
        .iter()
        .find(|arg| arg["id"] == id)
        .unwrap_or_else(|| panic!("no argument {id}"))
}

#[test]
fn the_command_catalog_describes_commands_and_arguments() {
    let catalog = catalog();
    assert_eq!(catalog["schema"], "telltale.command_catalog.v1");
    assert_eq!(catalog["telltale_version"], env!("CARGO_PKG_VERSION"));

    let list = command(&catalog, &["rules", "list"]);
    assert_eq!(list["about"], "List loaded rules");
    assert_eq!(list["effect"], "read");
    assert_eq!(list["run"], "once");
    assert_eq!(list["terminal_only"], false);
    assert_eq!(
        *argument(list, "verbose"),
        serde_json::json!({
            "id": "verbose", "long": "verbose", "kind": "flag", "positional": false,
            "required": false, "repeatable": false, "value_name": null,
            "value_hint": null, "default": null, "choices": [], "sensitive": false,
            "help": "Include winner and replaced-source provenance columns",
            "conflicts_with": [],
        })
    );
    let config_dir = argument(list, "config_dirs");
    assert_eq!(config_dir["long"], "config-dir");
    assert_eq!(config_dir["value_hint"], "directory");
    assert_eq!(config_dir["repeatable"], true);

    let name = argument(command(&catalog, &["rules", "show"]), "name");
    assert_eq!(name["long"], Value::Null);
    assert_eq!(name["positional"], true);
    assert_eq!(name["required"], true);

    let scan = command(&catalog, &["scan"]);
    assert_eq!(scan["effect"], "write");
    assert_eq!(scan["run"], "once");
    assert_eq!(argument(scan, "splunk_hec_token")["sensitive"], true);
    assert_eq!(argument(scan, "splunk_hec_endpoint")["sensitive"], false);
    assert_eq!(argument(scan, "log_path")["value_hint"], "file");
    assert_eq!(argument(scan, "path_profile")["default"], "user");
    assert_eq!(
        argument(scan, "path_profile")["choices"],
        serde_json::json!(["user", "system", "project"])
    );
    // A conflict shows on both arguments, whichever declares it.
    assert_eq!(
        argument(scan, "history")["conflicts_with"],
        serde_json::json!(["interval_seconds", "backfill", "rebuild_baselines"])
    );
    assert_eq!(
        argument(scan, "backfill")["conflicts_with"],
        serde_json::json!(["history"])
    );

    assert_eq!(command(&catalog, &["watch"])["run"], "long_running");
    assert_eq!(command(&catalog, &["cursor", "reset"])["effect"], "discard");
}

#[test]
fn the_command_catalog_lists_only_leaf_commands_a_person_runs() {
    let catalog = catalog();
    let paths: Vec<Vec<&str>> = commands(&catalog)
        .iter()
        .map(|command| {
            command["path"]
                .as_array()
                .expect("path")
                .iter()
                .map(|name| name.as_str().expect("name"))
                .collect()
        })
        .collect();
    for path in &paths {
        assert!(!path.contains(&"help"), "{path:?}");
        assert!(
            !paths
                .iter()
                .any(|other| other.len() > path.len() && other.starts_with(path)),
            "{path:?} has subcommands"
        );
    }
    // `hooks allow` asks for a typed confirmation; nothing else does.
    let terminal_only: Vec<_> = commands(&catalog)
        .iter()
        .filter(|command| command["terminal_only"] == true)
        .map(|command| command["path"].clone())
        .collect();
    let hooks: Vec<_> = paths.iter().filter(|path| path[0] == "hooks").collect();
    if cfg!(feature = "hooks") {
        assert_eq!(terminal_only, [serde_json::json!(["hooks", "allow"])]);
        assert!(hooks.contains(&&vec!["hooks", "codex-cli", "execpolicy"]));
        assert!(hooks.contains(&&vec!["hooks", "claude-code", "settings"]));
        for machine_only in ["hook", "serve"] {
            assert!(!hooks.iter().any(|path| path.contains(&machine_only)));
        }
    } else {
        assert!(terminal_only.is_empty(), "{terminal_only:?}");
        assert!(hooks.is_empty(), "{hooks:?}");
    }
}
