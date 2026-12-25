//! `telltale commands`: the command catalog (`telltale.command_catalog.v1`),
//! for a program that offers the CLI's commands without knowing them.
//!
//! Commands and arguments come from the clap tree. [`declared`] adds what clap
//! cannot say about a command, and [`SENSITIVE`] names the secret values. The
//! `hooks` commands, which clap does not parse, come from
//! `hooks::catalog::command`.

use clap::{Arg, ArgAction, Command, CommandFactory, ValueHint};
use serde::Serialize;

#[derive(Serialize)]
struct Catalog {
    schema: &'static str,
    telltale_version: &'static str,
    commands: Vec<Entry>,
}

#[derive(Serialize)]
struct Entry {
    path: Vec<String>,
    about: String,
    #[serde(flatten)]
    declared: Declared,
    args: Vec<Argument>,
}

#[derive(Clone, Copy, Serialize)]
struct Declared {
    effect: Effect,
    run: Run,
    terminal_only: bool,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Effect {
    Read,
    /// Creates or changes files or stored state.
    Write,
    /// Drops state that cannot be recovered.
    Discard,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Run {
    /// Ends by itself, unless an argument such as `scan --interval-seconds`
    /// makes it repeat.
    Once,
    LongRunning,
}

#[derive(Serialize)]
struct Argument {
    id: String,
    long: Option<String>,
    kind: &'static str,
    positional: bool,
    required: bool,
    repeatable: bool,
    value_name: Option<String>,
    value_hint: Option<&'static str>,
    default: Option<String>,
    choices: Vec<String>,
    sensitive: bool,
    help: String,
    conflicts_with: Vec<String>,
}

/// Argument ids whose value is a secret.
const SENSITIVE: &[&str] = &["splunk_hec_token"];

/// What clap cannot say about the command at `path`; `None` for a command
/// without a declaration. A command that writes only with some flags is a
/// write.
fn declared(path: &[&str]) -> Option<Declared> {
    let once = |effect| Declared {
        effect,
        run: Run::Once,
        terminal_only: false,
    };
    Some(match path {
        ["commands" | "discover" | "status" | "export"]
        | ["investigate", "transcript"]
        | [
            "rules",
            "list" | "validate" | "catalog" | "show" | "test" | "coverage",
        ]
        | ["config", "validate" | "show" | "provenance"]
        | ["cursor", "list"]
        | [
            "hooks",
            "status" | "check" | "harnesses" | "grants" | "version",
        ]
        | ["hooks", _, "settings" | "execpolicy"] => once(Effect::Read),
        ["scan"]
        | ["rules", "export-default"]
        | ["delivery", "retry-blocked"]
        | ["hooks", "revoke"] => once(Effect::Write),
        ["cursor", "reset"] => once(Effect::Discard),
        ["watch"] => Declared {
            run: Run::LongRunning,
            ..once(Effect::Write)
        },
        // It asks the person to type the confirmation.
        ["hooks", "allow"] => Declared {
            terminal_only: true,
            ..once(Effect::Write)
        },
        _ => return None,
    })
}

pub(super) fn run() -> Result<(), Box<dyn std::error::Error>> {
    println!("{}", serde_json::to_string(&catalog()?)?);
    Ok(())
}

fn catalog() -> Result<Catalog, String> {
    let commands = leaves()
        .into_iter()
        .map(|(path, command)| entry(path, &command))
        .collect::<Result<_, _>>()?;
    Ok(Catalog {
        schema: "telltale.command_catalog.v1",
        telltale_version: env!("CARGO_PKG_VERSION"),
        commands,
    })
}

/// Every command without subcommands, with its path. The tree is not built,
/// so clap has not added its `help` command or its help and version flags.
fn leaves() -> Vec<(Vec<String>, Command)> {
    fn walk(command: &Command, path: &[String], leaves: &mut Vec<(Vec<String>, Command)>) {
        for sub in command.get_subcommands() {
            let mut path = path.to_vec();
            path.push(sub.get_name().to_owned());
            if sub.has_subcommands() {
                walk(sub, &path, leaves);
            } else {
                leaves.push((path, sub.clone()));
            }
        }
    }
    let root = super::Args::command();
    #[cfg(feature = "hooks")]
    let root = root.mut_subcommand("hooks", |_| super::hooks::catalog::command());
    let mut leaves = Vec::new();
    walk(&root, &[], &mut leaves);
    leaves
}

fn entry(path: Vec<String>, command: &Command) -> Result<Entry, String> {
    let names: Vec<&str> = path.iter().map(String::as_str).collect();
    let declared =
        declared(&names).ok_or_else(|| format!("no declared effect for {}", names.join(" ")))?;
    Ok(Entry {
        about: command
            .get_about()
            .map(ToString::to_string)
            .unwrap_or_default(),
        declared,
        args: command
            .get_arguments()
            .map(|arg| argument(command, arg))
            .collect(),
        path,
    })
}

fn argument(command: &Command, arg: &Arg) -> Argument {
    let takes_value = arg.get_action().takes_values();
    let declares = |from: &Arg, to: &Arg| {
        command
            .get_arg_conflicts_with(from)
            .iter()
            .any(|conflict| conflict.get_id() == to.get_id())
    };
    Argument {
        id: arg.get_id().to_string(),
        long: arg.get_long().map(str::to_owned),
        kind: if takes_value { "value" } else { "flag" },
        positional: arg.is_positional(),
        required: arg.is_required_set(),
        repeatable: matches!(arg.get_action(), ArgAction::Append | ArgAction::Count),
        value_name: arg
            .get_value_names()
            .filter(|_| takes_value)
            .and_then(|names| names.first())
            .map(ToString::to_string),
        value_hint: match arg.get_value_hint() {
            ValueHint::FilePath => Some("file"),
            ValueHint::DirPath => Some("directory"),
            _ => None,
        },
        default: arg
            .get_default_values()
            .first()
            .map(|value| value.to_string_lossy().into_owned()),
        // A flag's boolean parser has the values `true` and `false`.
        choices: if takes_value {
            arg.get_possible_values()
                .iter()
                .map(|value| value.get_name().to_owned())
                .collect()
        } else {
            Vec::new()
        },
        sensitive: SENSITIVE.contains(&arg.get_id().as_str()),
        help: arg.get_help().map(ToString::to_string).unwrap_or_default(),
        // clap keeps a conflict only on the argument that declares it.
        conflicts_with: command
            .get_arguments()
            .filter(|other| declares(arg, other) || declares(other, arg))
            .map(|other| other.get_id().to_string())
            .collect(),
    }
}

#[cfg(test)]
mod tests;
