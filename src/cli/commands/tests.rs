use clap::ValueHint;

use super::{SENSITIVE, declared, leaves};

#[test]
fn every_command_declares_its_effect() {
    let undeclared: Vec<_> = leaves()
        .into_iter()
        .map(|(path, _)| path)
        .filter(|path| {
            let names: Vec<&str> = path.iter().map(String::as_str).collect();
            declared(&names).is_none()
        })
        .collect();
    assert!(
        undeclared.is_empty(),
        "add these commands to `declared` in src/cli/commands.rs: {undeclared:?}"
    );
}

/// clap reports a path argument without a hint of its own as `AnyPath`.
#[test]
fn every_path_argument_says_file_or_directory() {
    for (path, command) in leaves() {
        for arg in command.get_arguments() {
            assert_ne!(
                arg.get_value_hint(),
                ValueHint::AnyPath,
                "{path:?} {}: set value_hint to FilePath or DirPath",
                arg.get_id()
            );
        }
    }
}

#[test]
fn every_secret_argument_is_marked_sensitive() {
    let arguments: Vec<String> = leaves()
        .iter()
        .flat_map(|(_, command)| command.get_arguments())
        .map(|arg| arg.get_id().to_string())
        .collect();
    for id in &arguments {
        if ["token", "secret", "password", "api_key"]
            .iter()
            .any(|word| id.contains(word))
        {
            assert!(SENSITIVE.contains(&id.as_str()), "{id}");
        }
    }
    // A renamed argument must not leave its old name behind.
    for id in SENSITIVE {
        assert!(arguments.iter().any(|argument| argument == id), "{id}");
    }
}
