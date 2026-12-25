use std::collections::{BTreeMap, BTreeSet};

use clap::Command;

use super::super::{STATE_DIR, USER_CONFIG_DIR, check_flags, grants, split_pin, usage};
use super::command;

/// The config root and state switches, which usage states in sentences.
const ROOTS: [&str; 3] = ["--config-dir", USER_CONFIG_DIR, STATE_DIR];

fn leaves() -> BTreeMap<String, Command> {
    let mut leaves = BTreeMap::new();
    for sub in command().get_subcommands() {
        if sub.has_subcommands() {
            for leaf in sub.get_subcommands() {
                leaves.insert(
                    format!("{} {}", sub.get_name(), leaf.get_name()),
                    leaf.clone(),
                );
            }
        } else {
            leaves.insert(sub.get_name().to_owned(), sub.clone());
        }
    }
    leaves
}

/// The switches and the positional value names of `command`.
fn arguments(command: &Command) -> BTreeSet<String> {
    command
        .get_arguments()
        .map(|arg| match arg.get_long() {
            Some(long) => format!("--{long}"),
            None => arg.get_value_names().unwrap()[0].to_string(),
        })
        .collect()
}

/// The arguments on the usage line of each command, without the `DIR` of a
/// switch.
fn usage_lines() -> BTreeMap<String, BTreeSet<String>> {
    usage()
        .lines()
        .filter_map(|line| line.strip_prefix("  telltale hooks "))
        .map(|line| {
            let synopsis = line.split("  ").next().unwrap();
            let words: Vec<&str> = synopsis.split_whitespace().collect();
            let named = words
                .iter()
                .take_while(|word| word.starts_with(|c: char| c.is_ascii_lowercase()))
                .count();
            let arguments = words[named..]
                .iter()
                .map(|word| word.trim_matches(['[', ']', '(', ')', '|']))
                .filter(|word| !word.is_empty() && *word != "DIR")
                .map(str::to_owned)
                .collect();
            (words[..named].join(" "), arguments)
        })
        .collect()
}

#[test]
fn the_catalog_has_the_commands_and_arguments_of_the_usage_text() {
    let mut documented = usage_lines();
    documented.retain(|name, _| name != "serve" && !name.ends_with(" hook"));
    let leaves = leaves();
    let catalog: BTreeMap<_, _> = leaves
        .iter()
        .map(|(name, command)| {
            let mut arguments = arguments(command);
            arguments.retain(|argument| !ROOTS.contains(&argument.as_str()));
            (name.clone(), arguments)
        })
        .collect();
    assert_eq!(catalog, documented);

    let usage = usage();
    let (sentence, _) = usage
        .lines()
        .find_map(|line| line.split_once(" accept --config-dir"))
        .expect("usage names the commands that take config roots");
    let documented: BTreeSet<&str> = sentence
        .split([',', ' '])
        .filter(|word| !["", "and", "hook", "serve"].contains(word))
        .collect();
    let catalog: BTreeSet<&str> = leaves
        .iter()
        .filter(|(_, command)| arguments(command).contains("--config-dir"))
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(catalog, documented);
}

/// Whether the parser `exit_code` gives the arguments of `name` to accepts
/// them. The pins are split off as in `pinned`, without pinning this process.
fn parses(name: &str, args: &[&str]) -> bool {
    let Some((args, _)) = split_pin(args, USER_CONFIG_DIR) else {
        return false;
    };
    let Some((args, _)) = split_pin(&args, STATE_DIR) else {
        return false;
    };
    match name {
        "status" | "check" => check_flags(&args).is_some(),
        "allow" => grants::allow_flags(&args).is_some(),
        "grants" => grants::list_flags(&args).is_some(),
        "revoke" => grants::revoke_flags(&args).is_some(),
        _ => panic!("name the parser of `hooks {name}` here"),
    }
}

#[test]
fn the_parsers_accept_each_cataloged_argument() {
    for (name, command) in leaves() {
        // `settings` has no separate parser; the usage text covers it.
        if arguments(&command).is_empty() || name.ends_with(" settings") {
            continue;
        }
        let base: &[&str] = match name.as_str() {
            "allow" => &["record", "--user"],
            "revoke" => &["grant"],
            _ => &[],
        };
        assert!(parses(&name, base), "{name}");
        assert!(
            !parses(&name, &[base, &["--not-a-switch"]].concat()),
            "{name}"
        );
        for arg in command.get_arguments().filter(|arg| !arg.is_positional()) {
            let long = format!("--{}", arg.get_long().unwrap());
            let mut args = base.to_vec();
            // `allow` takes one scope.
            if ["--project", "--user"].contains(&long.as_str()) {
                args.retain(|arg| *arg != "--user");
            }
            args.push(&long);
            if arg.get_action().takes_values() {
                args.push("/dir");
            }
            assert!(parses(&name, &args), "{name} {args:?}");
        }
    }
}
