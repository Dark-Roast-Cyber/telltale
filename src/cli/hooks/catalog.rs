//! The `telltale hooks` commands a person runs, described for
//! `telltale commands`. `exit_code` parses hooks arguments, not clap, so this
//! tree is only read; the tests hold it to the usage text and the parsers.
//! `hook` and `serve` are left out: a harness and the hook run them.

use clap::{Arg, ArgAction, Command, ValueHint};
use telltale_core::hooks::harness::Harness;
use telltale_core::hooks::harnesses::codex_cli;

pub(in crate::cli) fn command() -> Command {
    let harnesses = Harness::ALL.iter().map(|harness| {
        let adapter = harness.adapter();
        // The adapter's usage line says which arguments its settings take.
        let usage = adapter.install.usage;
        let mut settings = Command::new("settings").about(format!(
            "Print the {} hook settings or installation notes",
            adapter.display_name
        ));
        if usage.contains("[--fail-closed]") {
            settings = settings.arg(flag(
                "fail_closed",
                "fail-closed",
                "Block tool calls if the hook fails, where the harness has that option",
            ));
        }
        if usage.contains("[COMMAND]") {
            settings = settings.arg(value(
                "command",
                "COMMAND",
                "Hook command to install instead of the default one",
            ));
        }
        let command = Command::new(adapter.name).subcommand(settings);
        if adapter.name == codex_cli::HARNESS {
            command.subcommand(
                Command::new("execpolicy")
                    .about("Print Codex exec-policy rules that refuse nested Codex launches"),
            )
        } else {
            command
        }
    });
    Command::new("hooks").subcommands(harnesses).subcommands([
        Command::new("harnesses").about("List the harnesses this build has an adapter for"),
        with_roots(Command::new("status"))
            .about("Report configuration, installation, evaluator and recent telemetry")
            .arg(flag("json", "json", "Print telltale_hooks.status.v1 JSON")),
        with_roots(Command::new("check"))
            .about("Validate the hooks configuration and build the detection pipeline")
            .arg(flag(
                "rules",
                "rules",
                "List every rule as it takes effect; with --json, print only those",
            ))
            .arg(flag(
                "json",
                "json",
                "Print the status configuration view as JSON",
            )),
        with_roots(Command::new("allow"))
            .about("Allow what a hook stopped, from now on; needs --project or --user")
            .arg(value("record", "RECORD", "Decision record ID of the stopped call").required(true))
            .arg(
                directory("project", "project", "Allow in this directory and below")
                    .conflicts_with("user"),
            )
            .arg(flag("user", "user", "Allow in every directory")),
        with_roots(Command::new("grants"))
            .about("List the project and user grants and the files left out")
            .arg(flag("json", "json", "Print the grants as JSON")),
        with_roots(Command::new("revoke"))
            .about("Remove a project or user grant")
            .arg(value("grant", "GRANT", "Grant ID from hooks grants").required(true)),
        Command::new("version").about("Print the version, Git hash and build revision"),
    ])
}

/// `command` with the switches that choose its config roots and state.
fn with_roots(command: Command) -> Command {
    command
        .arg(
            directory(
                "config_dir",
                "config-dir",
                "Config root to read instead of the default ones. Repeat for more",
            )
            .action(ArgAction::Append),
        )
        .arg(
            directory(
                "user_config_dir",
                "user-config-dir",
                "Existing directory to read instead of the user config root",
            )
            .conflicts_with("config_dir"),
        )
        .arg(directory(
            "state_dir",
            "state-dir",
            "Hooks state directory, whatever the environment names",
        ))
}

fn flag(id: &'static str, long: &'static str, help: &'static str) -> Arg {
    Arg::new(id)
        .long(long)
        .action(ArgAction::SetTrue)
        .help(help)
}

fn directory(id: &'static str, long: &'static str, help: &'static str) -> Arg {
    value(id, "DIR", help)
        .long(long)
        .value_hint(ValueHint::DirPath)
}

fn value(id: &'static str, name: &'static str, help: &'static str) -> Arg {
    Arg::new(id).value_name(name).help(help)
}

#[cfg(test)]
mod tests;
