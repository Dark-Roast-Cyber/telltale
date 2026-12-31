//! `telltale hooks`: pre-execution hooks for agent harnesses.
//!
//! The runtime, adapters and evaluator live in `telltale_core::hooks`; this
//! module is the process boundary: it reads one hook payload from stdin and
//! answers on stdout and with its exit code. A hook invocation is dispatched
//! before the rest of the CLI starts (`run` checks for it first), so a tool
//! call never waits for the scanner's startup work, and the exit codes below
//! are the hooks' own rather than the CLI's.
//!
//! A panic on the way to an answer is caught here and answered like a tool
//! call the hook could not read. That needs unwinding, so a build that
//! aborts on panic does not compile.

// A profile, `RUSTFLAGS` or target that sets `panic = "abort"` would turn
// every caught panic into a crash that most harnesses read as "run the call".
#[cfg(not(panic = "unwind"))]
compile_error!(
    "telltale hooks needs panic = \"unwind\": it answers a panic with the strict failure policy"
);

#[cfg(any(unix, windows))]
use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use telltale_core::hooks::config::{AskRoute, Config, GrantCover, OnError, RuleContent};
use telltale_core::hooks::engine::Engine;
use telltale_core::hooks::evaluator;
#[cfg(any(unix, windows))]
use telltale_core::hooks::evaluator::ClientOutcome;
use telltale_core::hooks::gate::{Answer, DETECT_ONLY_DEADLINE, Gate};
use telltale_core::hooks::harness::{Harness, NamelessBlock, Parsed, names_event};
use telltale_core::hooks::harnesses::codex_cli;
use telltale_core::hooks::identity;
use telltale_core::hooks::runtime::{Context, Event, HOOK_DEADLINE_PASSED, Runtime};

use declared::Declared;

pub(super) mod catalog;
mod declared;
mod grants;
mod status;
#[cfg(unix)]
mod termination;

/// Hook payloads larger than this are refused rather than buffered.
const MAX_PAYLOAD_BYTES: u64 = 32 * 1024 * 1024;

/// The usage text: each registered harness's `hook` and `settings` lines
/// (`Adapter::install`), then the commands that belong to no adapter.
fn usage() -> String {
    let mut text = String::from("usage:\n");
    for harness in Harness::ALL {
        let adapter = harness.adapter();
        let hook = format!("  telltale hooks {} hook", adapter.name);
        text.push_str(&format!(
            "{hook:<50}handle one {} hook (stdin -> stdout)\n{}\n",
            adapter.display_name, adapter.install.usage
        ));
    }
    text.push_str(COMMON_USAGE);
    text
}

const COMMON_USAGE: &str = "  telltale hooks codex-cli execpolicy             print Codex exec-policy rules that refuse nested Codex
                                                  launches natively, even if the hook fails
  telltale hooks harnesses                        list the harnesses this build has an adapter for
  telltale hooks serve                            run the long-lived evaluator (normally autostarted;
                                                  Linux, macOS and Windows; elsewhere hooks evaluate in-process)
  telltale hooks status [--json]                 report configuration, installation, evaluator and recent telemetry
                                                  as text or telltale_hooks.status.v1
  telltale hooks check [--rules] [--json]         validate config and build the Telltale pipeline; --json alone
                                                  prints the status configuration view; with --rules it prints
                                                  telltale.effective_configuration.v1
  telltale hooks allow RECORD (--project [DIR] | --user)
                                                  allow, from now on, the detections of the call a hook
                                                  stopped (its decision record ID) on its tool and harness,
                                                  in DIR (default: the current directory) and below, or
                                                  everywhere; asks you to type allow in a terminal
  telltale hooks grants [--json]                  list the project and user grants and the files left out
  telltale hooks revoke GRANT                     remove a project or user grant
  telltale hooks version                          print the version, Git hash and build revision

hook, serve, status, check, allow, grants and revoke accept --config-dir DIR (repeatable): read these Telltale
config roots instead of the default ones (/etc/telltale, on Windows %ProgramData%\\telltale,
then $XDG_CONFIG_HOME/telltale or ~/.config/telltale). Settings are the hooks: section of settings.d/*.yaml; rule
content is the same rules.d, rule-packages.d, overrides.d and policies.d as scan.
--user-config-dir DIR replaces only the user root, which must then exist; settings
adds it to the hook command when the user root exists, so the environment a harness
is launched with cannot move it.
--state-dir DIR sets the state directory, and the environment decides neither it nor
the records file (hooks.telemetry_path from settings files applies);
settings adds it to the hook command with the state directory in use, which a hook
creates owner-only when it is missing.
hook also accepts --json-reply: frame the gated native output (including null)
as telltale.hook-reply.v1 for subprocess adapters, not native command hooks.
--detect-only can only restrict the loaded mode, never enable enforcement.
--expect-enforce (added by settings when the configuration enforces) treats a
configuration that does not load as one that enforces; it never changes the mode
of a configuration that loads, and is refused beside --detect-only.

environment:
  TELLTALE_HOOKS_STATE_DIR  per-session journals and state (hooks.state_dir), default:
                              Linux, macOS: $XDG_STATE_HOME/telltale/hooks or ~/.local/state/telltale/hooks
                              Windows:      %LOCALAPPDATA%\\telltale\\hooks
  TELLTALE_HOOKS_TELEMETRY  telemetry JSONL (hooks.telemetry_path, default <state dir>/telemetry.jsonl)
  TELLTALE_HOOKS_EVALUATOR  0 or 1: use the long-lived evaluator (hooks.evaluator.enabled)";

/// Run `telltale hooks <args>` and return the process exit status.
pub(crate) fn exit_code(args: &[String]) -> i32 {
    // Before anything reads the build identity: the CLI's Git hash.
    identity::set_host_build(env!("TELLTALE_GIT_HASH"));
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["-h"] | ["--help"] | ["help"] => {
            println!("{}", usage());
            0
        }
        ["harnesses"] => {
            for harness in Harness::ALL {
                let adapter = harness.adapter();
                println!("{:<14}{}", adapter.name, adapter.display_name);
            }
            0
        }
        [name, "execpolicy"] if *name == codex_cli::HARNESS => {
            print!("{}", codex_cli::execpolicy_rules());
            0
        }
        [name, "settings", rest @ ..] => match Harness::from_name(name) {
            Some(harness) => print_settings(harness, rest),
            None => {
                eprintln!("{}", usage());
                64
            }
        },
        [name, "hook", flags @ ..] => match (Harness::from_name(name), pinned(flags, hook_flags)) {
            (Some(harness), Some((dirs, json_reply, detect_only, expect_enforce))) => {
                hook(harness, &dirs, json_reply, detect_only, expect_enforce)
            }
            _ => {
                eprintln!("{}", usage());
                64
            }
        },
        ["check", flags @ ..] => match pinned(flags, check_flags) {
            Some((dirs, CheckOutput::Text { list_rules })) => check(&dirs, list_rules),
            Some((dirs, CheckOutput::Json)) => status::check_json(&dirs),
            Some((dirs, CheckOutput::RulesJson)) => check_rules_json(&dirs),
            None => {
                eprintln!("{}", usage());
                64
            }
        },
        ["status", flags @ ..] => match pinned(flags, check_flags) {
            Some((dirs, CheckOutput::Text { list_rules: false })) => status::run(&dirs, false),
            Some((dirs, CheckOutput::Json)) => status::run(&dirs, true),
            _ => {
                eprintln!("{}", usage());
                64
            }
        },
        ["allow", flags @ ..] => match pinned(flags, grants::allow_flags) {
            Some((dirs, record_id, scope)) => grants::run_allow(&dirs, &record_id, scope),
            None => {
                eprintln!("{}", usage());
                64
            }
        },
        ["grants", flags @ ..] => match pinned(flags, grants::list_flags) {
            Some((dirs, json)) => grants::run_list(&dirs, json),
            None => {
                eprintln!("{}", usage());
                64
            }
        },
        ["revoke", flags @ ..] => match pinned(flags, grants::revoke_flags) {
            Some((dirs, id)) => grants::run_revoke(&dirs, &id),
            None => {
                eprintln!("{}", usage());
                64
            }
        },
        ["serve", flags @ ..] => match pinned(flags, config_dirs) {
            Some(dirs) => serve(&dirs),
            None => {
                eprintln!("{}", usage());
                64
            }
        },
        ["version"] | ["--version"] => {
            println!(
                "telltale hooks {} ({}), build revision {}",
                identity::PACKAGE_VERSION,
                identity::host_build(),
                identity::revision()
            );
            0
        }
        _ => {
            eprintln!("{}", usage());
            64
        }
    }
}

fn print_settings(harness: Harness, args: &[&str]) -> i32 {
    let (flags, positional): (Vec<&str>, Vec<&str>) =
        args.iter().copied().partition(|a| a.starts_with('-'));
    // A mistyped flag must not silently print a hook with weaker enforcement, or
    // become a hook command that can never run.
    if flags.iter().any(|flag| *flag != "--fail-closed") {
        eprintln!("{}", usage());
        return 64;
    }
    let fail_closed = !flags.is_empty();
    let default = format!("telltale hooks {} hook", harness.name());
    let command = match positional.as_slice() {
        [] => default.as_str(),
        [command] => command,
        _ => {
            eprintln!("{}", usage());
            return 64;
        }
    };
    // A user-level install is found through HOME or XDG_CONFIG_HOME, which a
    // harness can be launched without; pin the root the hook reads now. A
    // command that names its own roots is the operator's.
    let own_roots = command.contains("--config-dir") || command.contains(USER_CONFIG_DIR);
    let loaded = (!own_roots).then(|| load_config(&[]));
    let (pinned, pin_note) = if own_roots {
        (None, None)
    } else {
        match user_root_to_pin() {
                Some(root) => match pin_command(command, USER_CONFIG_DIR, &root, cfg!(windows)) {
                    Some(pinned) => (
                        Some(pinned),
                        Some(format!(
                            "telltale hooks: the hook reads the user config root {} whatever HOME or XDG_CONFIG_HOME is when the harness starts; run settings again if it moves",
                            root.display()
                        )),
                    ),
                    None => (
                        None,
                        Some(format!(
                            "telltale hooks: the user config root {} cannot be quoted for the hook command; it is not pinned, so the hook follows HOME and XDG_CONFIG_HOME",
                            root.display()
                        )),
                    ),
                },
                None => (
                    None,
                    Some("telltale hooks: no user config root exists, so the hook command is not pinned and the hook follows HOME and XDG_CONFIG_HOME; run settings again after creating one".to_owned()),
                ),
            }
    };
    // An enforcing configuration that later does not load must not fall to
    // detect-only: the command says enforcement was expected.
    let (expect_enforce, enforce_note) = match &loaded {
        None => (false, None),
        Some(_) if command.contains(EXPECT_ENFORCE) => (false, None),
        Some(loaded) => match loaded {
            Ok(config) if Gate::for_mode(config.mode) == Gate::Enforce => (
                true,
                Some(
                    "telltale hooks: the configuration says hooks.mode: enforce, so the hook command carries --expect-enforce: if the configuration later does not load, tool calls are denied (config_invalid) rather than run detect-only",
                ),
            ),
            Ok(_) => (
                false,
                Some(
                    "telltale hooks: the configuration does not say hooks.mode: enforce, so the hook command carries no --expect-enforce; run settings again after enabling enforcement",
                ),
            ),
            Err(_) => (
                false,
                Some(
                    "telltale hooks: the configuration does not load, so the hook command carries no --expect-enforce; fix it (telltale hooks check) and run settings again",
                ),
            ),
        },
    };
    let mut generated = pinned.unwrap_or_else(|| command.to_owned());
    // Session history and records follow the state-locating variables, which
    // a harness can be launched with moved; pin the directory the hook uses
    // now, so the environment never decides it. A command that names its own
    // roots pins the directory the configuration in those roots resolves.
    let own_loaded = (own_roots && !command.contains(STATE_DIR))
        .then(|| command_roots(command))
        .map(|roots| {
            roots.map(|(dirs, user)| {
                if let Some(user) = user {
                    crate::config::pin_user_config_root(user);
                }
                load_config(&dirs)
            })
        });
    let state_loaded = match (&loaded, &own_loaded) {
        (Some(loaded), _) | (_, Some(Some(loaded))) => Some(loaded),
        _ => None,
    };
    let state_note = match state_loaded {
        _ if command.contains(STATE_DIR) => None,
        None => Some(format!(
            "telltale hooks: the config roots this command names cannot be read plainly, so its state directory is not pinned and the hook follows {STATE_LOCATING}; add --state-dir DIR to the command"
        )),
        Some(loaded) => Some(match state_dir_to_pin(loaded) {
            Some(dir) => match pin_command(&generated, STATE_DIR, &dir, cfg!(windows)) {
                Some(with_state) => {
                    generated = with_state;
                    format!(
                        "telltale hooks: the hook keeps session state in {} whatever {STATE_LOCATING} is when the harness starts; run settings again to move it",
                        dir.display()
                    )
                }
                None => format!(
                    "telltale hooks: the state directory {} cannot be quoted for the hook command; it is not pinned, so the hook follows {STATE_LOCATING}",
                    dir.display()
                ),
            },
            None => format!(
                "telltale hooks: no state directory resolves, so the hook command is not pinned and the hook follows {STATE_LOCATING}; run settings again after setting one"
            ),
        }),
    };
    if expect_enforce {
        generated.push(' ');
        generated.push_str(EXPECT_ENFORCE);
    }
    let command = generated.as_str();
    // An adapter that cannot honor the request prints nothing and fails rather
    // than pretending. Install and trust notes go to stderr.
    let fragment = match (harness.adapter().install.output)(command, fail_closed) {
        Ok(output) => {
            if let Some(notes) = output.notes {
                eprintln!("{notes}");
            }
            for note in pin_note
                .iter()
                .chain(&state_note)
                .map(String::as_str)
                .chain(enforce_note)
            {
                eprintln!("{note}");
            }
            output.document
        }
        Err(refusal) => {
            eprintln!("{refusal}");
            return 1;
        }
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&fragment).unwrap_or_default()
    );
    0
}

/// The hook switch `settings` adds when the configuration enforces.
const EXPECT_ENFORCE: &str = "--expect-enforce";

/// The switch that pins the user config root.
const USER_CONFIG_DIR: &str = "--user-config-dir";

/// The switch that pins the hooks state directory.
const STATE_DIR: &str = "--state-dir";

/// What a state directory that is not pinned follows.
#[cfg(not(windows))]
const STATE_LOCATING: &str = "TELLTALE_HOOKS_STATE_DIR, XDG_STATE_HOME and HOME";
#[cfg(windows)]
const STATE_LOCATING: &str = "TELLTALE_HOOKS_STATE_DIR and LOCALAPPDATA";

/// The hooks state directory `--state-dir` pinned for this process. It
/// replaces every other source of the state directory: the environment never
/// decides it.
static PINNED_STATE_DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// `parse` of `flags` without one `--user-config-dir DIR` and one
/// `--state-dir DIR` (or `=DIR`), which pin the user config root and the state
/// directory for this process. `None` for a repeated or empty pin, or a user
/// root pin beside `--config-dir`, which replaces every root.
fn pinned<T>(flags: &[&str], parse: impl Fn(&[&str]) -> Option<T>) -> Option<T> {
    let (rest, user) = split_pin(flags, USER_CONFIG_DIR)?;
    let (rest, state) = split_pin(&rest, STATE_DIR)?;
    let explicit = rest.iter().any(|flag| flag.starts_with("--config-dir"));
    let parsed = parse(&rest)?;
    if let Some(user) = user {
        if explicit {
            return None;
        }
        crate::config::pin_user_config_root(user);
    }
    if let Some(state) = state {
        let _ = PINNED_STATE_DIR.set(std::path::absolute(&state).unwrap_or(state));
    }
    Some(parsed)
}

/// `flags` without its `switch DIR` (or `switch=DIR`), and that directory. The
/// value of another switch that takes a directory is passed over, so a
/// directory named like the switch is not one.
fn split_pin<'a>(flags: &[&'a str], switch: &str) -> Option<(Vec<&'a str>, Option<PathBuf>)> {
    let (mut rest, mut pin) = (Vec::new(), None);
    let mut flags = flags.iter().copied();
    while let Some(flag) = flags.next() {
        let value = match flag.strip_prefix(switch) {
            Some("") => flags.next()?,
            Some(value) => value.strip_prefix('=')?,
            None => {
                rest.push(flag);
                if ["--config-dir", USER_CONFIG_DIR, STATE_DIR].contains(&flag) {
                    rest.push(flags.next()?);
                }
                continue;
            }
        };
        if value.is_empty() || pin.replace(PathBuf::from(value)).is_some() {
            return None;
        }
    }
    Some((rest, pin))
}

fn hook_flags_for_installation(flags: &[&str]) -> bool {
    let Some((flags, user)) = split_pin(flags, USER_CONFIG_DIR) else {
        return false;
    };
    split_pin(&flags, STATE_DIR)
        .and_then(|(flags, _)| hook_flags(&flags))
        .is_some_and(|(dirs, _, _, _)| user.is_none() || dirs.is_empty())
}

/// The state directory the hook uses now, to pin in a generated hook
/// command: the configured one, else the one the environment names. One
/// that does not exist yet is pinned too; the hook creates it owner-only.
fn state_dir_to_pin(loaded: &Result<Config, String>) -> Option<PathBuf> {
    let dir = match loaded {
        Ok(config) => config.resolved_state_dir(),
        // What a hook whose configuration did not load uses.
        Err(_) => Config::detect_only_fallback(
            env_path(crate::settings::STATE_DIR_ENV),
            None,
            crate::host_environment::hooks_environment(),
        )
        .resolved_state_dir(),
    };
    std::path::absolute(dir.ok()?).ok()
}

/// The `--config-dir` roots and the `--user-config-dir` root a hook command
/// names. `None` when a word of the command is not plainly readable
/// ([`plain_words`]), or when the roots are not ones a hook would accept.
fn command_roots(command: &str) -> Option<(Vec<PathBuf>, Option<PathBuf>)> {
    let words = plain_words(command)?;
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let (rest, user) = split_pin(&words, USER_CONFIG_DIR)?;
    let mut dirs = Vec::new();
    let mut rest = rest.into_iter();
    while let Some(word) = rest.next() {
        let dir = match word.strip_prefix("--config-dir") {
            Some("") => rest.next()?,
            Some(value) => value.strip_prefix('=')?,
            None => continue,
        };
        if dir.is_empty() {
            return None;
        }
        dirs.push(PathBuf::from(dir));
    }
    if user.is_some() && !dirs.is_empty() {
        return None;
    }
    Some((dirs, user))
}

/// The words of `command` as every shell a harness runs it with reads them
/// alike (POSIX sh, PowerShell, Git Bash): plain characters and
/// single-quoted strings. `None` for anything those shells read differently
/// or expand (other quotes, escapes, variables, globs, operators).
fn plain_words(command: &str) -> Option<Vec<String>> {
    // Not `@` or `,`, which PowerShell reads as splatting and arrays.
    const PLAIN: &[char] = &['/', '.', '_', '-', '=', ':'];
    const QUOTES: &[char] = &['\u{2018}', '\u{2019}', '\u{201a}', '\u{201b}'];
    let (mut words, mut word, mut started) = (Vec::new(), String::new(), false);
    let mut chars = command.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\'' {
            started = true;
            loop {
                match chars.next()? {
                    '\'' => break,
                    c if QUOTES.contains(&c) => return None,
                    c => word.push(c),
                }
            }
            // `''` is a quote inside PowerShell's single quotes, nothing in sh.
            if chars.peek() == Some(&'\'') {
                return None;
            }
        } else if c == ' ' || c == '\t' {
            if started {
                words.push(std::mem::take(&mut word));
                started = false;
            }
        } else if c.is_alphanumeric() || PLAIN.contains(&c) {
            started = true;
            word.push(c);
        } else {
            return None;
        }
    }
    if started {
        words.push(word);
    }
    Some(words)
}

/// The pinned state directory, if `--state-dir` pinned one.
fn pinned_state_dir() -> Option<PathBuf> {
    PINNED_STATE_DIR.get().cloned()
}

/// The user config root to pin in a generated hook command: the one the
/// environment names now, if it exists. One that does not exist is not pinned,
/// because most installs have no config and a pinned root that is missing does
/// not load.
fn user_root_to_pin() -> Option<PathBuf> {
    crate::config::user_config_root().filter(|root| std::fs::symlink_metadata(root).is_ok())
}

/// `command` with `switch root` appended, quoted for the shell the harness
/// runs it with: POSIX sh, or on Windows PowerShell or Git Bash, where single
/// quotes are literal in both (`None` when `root` holds a quote there, or is
/// not UTF-8).
fn pin_command(
    command: &str,
    switch: &str,
    root: &std::path::Path,
    windows: bool,
) -> Option<String> {
    let root = root.to_str()?;
    let quoted = if windows {
        if root.contains(['\'', '‘', '’', '‚', '‛']) {
            return None;
        }
        format!("'{root}'")
    } else {
        format!("'{}'", root.replace('\'', r"'\''"))
    };
    Some(format!("{command} {switch} {quoted}"))
}

/// `--config-dir DIR` or `--config-dir=DIR`, repeated; `None` for anything else.
fn config_dirs(flags: &[&str]) -> Option<Vec<PathBuf>> {
    let mut dirs = Vec::new();
    let mut flags = flags.iter();
    while let Some(flag) = flags.next() {
        let dir = match flag.strip_prefix("--config-dir") {
            Some("") => *flags.next()?,
            Some(value) => value.strip_prefix('=')?,
            None => return None,
        };
        if dir.is_empty() {
            return None;
        }
        dirs.push(PathBuf::from(dir));
    }
    Some(dirs)
}

/// What `check` prints.
#[derive(Debug, PartialEq, Eq)]
enum CheckOutput {
    /// The report, with every rule as it takes effect if `list_rules`.
    Text { list_rules: bool },
    /// The privacy-safe status configuration view.
    Json,
    /// Only the effective configuration document (`--rules --json`).
    RulesJson,
}

/// `check` switches: the config roots, `--rules` and `--json`. A switch given
/// twice means what it means once, as for the hook's switches.
fn check_flags(flags: &[&str]) -> Option<(Vec<PathBuf>, CheckOutput)> {
    let mut roots = Vec::new();
    let (mut list_rules, mut json) = (false, false);
    let mut flags = flags.iter().copied();
    while let Some(flag) = flags.next() {
        match flag {
            "--rules" => list_rules = true,
            "--json" => json = true,
            "--config-dir" => {
                roots.push(flag);
                roots.push(flags.next()?);
            }
            _ => roots.push(flag),
        }
    }
    let output = match (list_rules, json) {
        (true, true) => CheckOutput::RulesJson,
        (false, true) => CheckOutput::Json,
        (list_rules, false) => CheckOutput::Text { list_rules },
    };
    Some((config_dirs(&roots)?, output))
}

/// Hook-only switches, without mistaking a config directory's spelling for
/// a switch. The common parser still owns config-root validation.
fn hook_flags(flags: &[&str]) -> Option<(Vec<PathBuf>, bool, bool, bool)> {
    let mut roots = Vec::new();
    let (mut json_reply, mut detect_only, mut expect_enforce) = (false, false, false);
    let mut flags = flags.iter().copied();
    while let Some(flag) = flags.next() {
        match flag {
            "--json-reply" => json_reply = true,
            "--detect-only" => detect_only = true,
            EXPECT_ENFORCE => expect_enforce = true,
            "--config-dir" => {
                roots.push(flag);
                roots.push(flags.next()?);
            }
            _ => roots.push(flag),
        }
    }
    // One asks for less than the configuration says, the other for more.
    if detect_only && expect_enforce {
        return None;
    }
    Some((
        config_dirs(&roots)?,
        json_reply,
        detect_only,
        expect_enforce,
    ))
}

/// The hooks configuration in `config_dirs` (or the default config roots):
/// the `hooks:` section of `settings.d` and the environment, and the same
/// rule content and rule settings as `scan`. An error is described for stderr
/// only, because it can name a path.
fn load_config(config_dirs: &[PathBuf]) -> Result<Config, String> {
    load_config_observing_files(config_dirs, |_, _| {})
}

fn load_config_observing_files(
    config_dirs: &[PathBuf],
    observe: impl FnMut(&std::path::Path, &[u8]),
) -> Result<Config, String> {
    crate::host_environment::hooks_environment().panic_if_forced("config");
    let settings = crate::settings::load_observing_files(
        config_dirs,
        false,
        &crate::settings::CliSettings::default(),
        observe,
    )
    .map_err(|error| error.to_string())?;
    let community = super::community_rules(settings.community_rules.value);
    let rules = crate::config::discover_local_config_files(
        config_dirs,
        false,
        crate::config::LocalConfigDiscoveryKind::Rules,
    )
    .and_then(|discovered| discovered.rule_inputs(community, None))
    .map_err(|error| error.to_string())?;
    let mut config = settings.hooks.config();
    config.environment = crate::host_environment::hooks_environment();
    config.rules = RuleContent {
        packs: rules.packs,
        overrides: rules.overrides,
        policy: rules.policy,
        process_chain: settings.process_chain.value,
        self_protection: settings.hooks.self_protection_rules.value,
        tamper_prevention: settings.hooks.tamper_prevention_enabled.value,
        harness_protection: Some(settings.hooks.harness_protection.value),
        test_signatures: settings.hooks.test_signatures_enabled.value,
    };
    // Always grants are read only from the user's own root: the last
    // `--config-dir` when the hook is pinned to roots, else the user root
    // (pinned by `--user-config-dir`, or the one the environment names).
    if config.grants.enabled
        && let Some(root) = grants_root(config_dirs)
    {
        let (always, left_out) = telltale_core::hooks::grants::load_dir(
            &root.join(telltale_core::hooks::grants::GRANTS_DIR),
        );
        config.grants.always = always;
        config.grants.left_out = left_out;
    }
    let roots = crate::config::config_roots(config_dirs);
    // Discovery follows symlinks (dotfile managers link a root, a folder or a
    // file), so a link's target is protected too, including files added to a
    // linked folder later: the folders of the rule commands, and grants.
    let folders = std::iter::once(crate::config::SETTINGS_FOLDER)
        .chain(crate::config::RULE_FOLDERS)
        .chain([telltale_core::hooks::grants::GRANTS_DIR]);
    let targets = roots
        .iter()
        .flat_map(|root| {
            std::iter::once(root.clone()).chain(folders.clone().map(|folder| root.join(folder)))
        })
        .chain(settings.files().iter().cloned())
        .chain(config.rules.files().cloned())
        .filter_map(|path| {
            telltale_core::hooks::config::plain_canonical(&path).filter(|target| {
                *target != path && telltale_core::hooks::config::names_below_root(target)
            })
        })
        .collect::<Vec<_>>();
    config.sources = roots;
    config.sources.extend(settings.files().iter().cloned());
    config.sources.extend(targets);
    config.pinned_over = pinned_over(&settings.hooks);
    if let Some(state) = pinned_state_dir() {
        // A pinned state directory holds the records file, unless the
        // settings files name one.
        config.telemetry_path = settings.hooks.telemetry_path_in_files().0;
        config.state_dir = Some(state);
    }
    config.validate().map_err(|error| error.to_string())?;
    config.make_paths_absolute();
    Ok(config)
}

/// The configuration root whose `grants.d` holds the always grants: the
/// last of `config_dirs` (the most specific, as roots are read in order),
/// else the user root, pinned or from the environment. No other root's
/// `grants.d` is read.
fn grants_root(config_dirs: &[PathBuf]) -> Option<PathBuf> {
    match config_dirs.last() {
        Some(root) => Some(root.clone()),
        None => crate::config::pinned_user_config_root()
            .map(std::path::Path::to_path_buf)
            .or_else(crate::config::user_config_root),
    }
}

/// The sources whose value a pin on this hook command replaced, by name,
/// sorted: a source counts when it is set and its value differs from what
/// the pin put in its place. `--state-dir` replaces the source that would
/// have decided the state directory (its variable, `hooks.state_dir`, or the
/// variable the default follows), and the records file variable: the records
/// file of a hook with `--state-dir` is the one its state directory and
/// settings files give. `--user-config-dir` replaces the variable that names
/// the user root. `--config-dir` names nothing.
fn pinned_over(hooks: &crate::settings::HooksSettings) -> Vec<String> {
    let absolute = |path: &std::path::Path| std::path::absolute(path).unwrap_or(path.to_owned());
    let mut names = std::collections::BTreeSet::new();
    if let Some(state) = pinned_state_dir()
        && let Some((name, dir)) = hooks
            .state_dir_source()
            .or_else(|| crate::host_environment::hooks_environment().default_state_dir_source())
        && absolute(&dir) != state
    {
        names.insert(name);
    }
    if let Some(state) = pinned_state_dir()
        && let (in_files, Some(environment)) = hooks.telemetry_path_in_files()
        && absolute(&environment) != absolute(&in_files.unwrap_or(state.join("telemetry.jsonl")))
    {
        names.insert(crate::settings::TELEMETRY_ENV);
    }
    if let Some(pinned) = crate::config::pinned_user_config_root()
        && let Some((name, root)) = crate::config::user_config_root_source()
        && absolute(&root) != absolute(pinned)
    {
        names.insert(name);
    }
    // Three sources at most: far below the record reader's array bound, so
    // the writer does not check `pinned_over`.
    debug_assert!(names.len() <= 3);
    names.into_iter().map(str::to_owned).collect()
}

/// A non-empty environment variable as a path.
fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// The config roots `check` read, in precedence order, and where each comes
/// from. A user root that is not pinned follows the environment, so a hook
/// launched in another one can read another root.
fn print_config_roots(config_dirs: &[PathBuf]) {
    let pinned = crate::config::pinned_user_config_root();
    for root in crate::config::config_roots(config_dirs) {
        let origin = if !config_dirs.is_empty() {
            "--config-dir"
        } else if pinned == Some(root.as_path()) {
            "user, pinned"
        } else if crate::config::user_config_root().as_ref() == Some(&root) {
            "user, from XDG_CONFIG_HOME or HOME: not pinned"
        } else {
            "system"
        };
        let missing = if root.exists() { "" } else { ", absent" };
        println!("config root: {} ({origin}{missing})", root.display());
    }
}

/// How an ask reaches the user under `route`, per harness: the `asks` line of
/// `check`. A harness is listed under its approval prompt only when a human
/// answers that prompt in every run mode (`Adapter::can_ask`).
fn ask_route_line(route: AskRoute) -> String {
    let named = |prompts: bool| -> String {
        let names: Vec<_> = Harness::ALL
            .iter()
            .filter(|harness| harness.can_ask() == prompts)
            .map(|harness| harness.adapter().name)
            .collect();
        names.join(", ")
    };
    match route {
        AskRoute::Human => format!(
            "asks: human (hooks.ask: human): the harness's approval prompt on {}; through the model on {} (a deny that tells the model to ask the user)",
            named(true),
            named(false)
        ),
        AskRoute::Model => "asks: model (hooks.ask: model): through the model on every harness (a deny that tells the model to ask the user); no harness approval prompt is used".to_owned(),
    }
}

/// Whether and how the user can allow a stopped call, per harness: the
/// `grants` line of `check`. A harness is listed as taking the grant line
/// only when it raises an event for the prompt of the person using it
/// (`Adapter::can_grant`).
fn grants_line(config: &Config) -> String {
    let grants = &config.grants;
    if !grants.enabled {
        return "grants: off (hooks.grants.enabled: false): a stopped call cannot be allowed from the harness".to_owned();
    }
    let named = |can_grant: bool| -> String {
        let names: Vec<_> = Harness::ALL
            .iter()
            .filter(|harness| harness.adapter().can_grant == can_grant)
            .map(|harness| harness.adapter().name)
            .collect();
        names.join(", ")
    };
    let (what, covers) = match grants.covers {
        GrantCover::AskAndDeny => ("a stopped ask or deny", "ask_and_deny"),
        GrantCover::Ask => ("a stopped ask", "ask"),
    };
    let not_on = match named(false) {
        none if none.is_empty() => String::new(),
        names => format!("; not on {names}"),
    };
    let (stopped, observe) = match Gate::for_mode(config.mode) {
        Gate::DetectOnly => (
            "detected",
            "; nothing is stopped in observe mode, so nothing is offered",
        ),
        Gate::Enforce => ("stopped", ""),
    };
    format!(
        "grants: on (hooks.grants.enabled: true): the user can allow {what} (hooks.grants.covers: {covers}) by typing `telltale allow` or `telltale allow session` as a prompt of its own on {}{not_on}; rules under {} are never covered; a tool call that runs the hook command, runs `telltale hooks allow` or resumes a harness session is {stopped} (tth.tamper.hook_entry_run, tth.tamper.grant_command_run, tth.tamper.harness_session_resume){observe}; {} always grants ({})",
        named(true),
        telltale_core::hooks::config::HOST_RULE_ID_PREFIX,
        grants.always.len(),
        telltale_core::hooks::grants::GRANTS_DIR,
    )
}

/// What each enforcement test signature gets under the configuration in
/// effect, one line per rule under `tth.test.`: its command, score and the
/// verdict a hook reaches for it, or what turned it off.
fn test_signature_lines(
    effective: &telltale_core::EffectiveConfigurationV1,
    signatures: &[String],
    config: &Config,
) -> Vec<String> {
    use telltale_core::hooks::config::TEST_RULE_ID_PREFIX;
    use telltale_core::hooks::policy::{self, Inputs};
    use telltale_core::hooks::state::Verdict;
    use telltale_core::{DefinitionKindV1, DisabledByV1};
    effective
        .definitions
        .iter()
        .filter(|definition| {
            definition.kind == DefinitionKindV1::Rule && signatures.contains(&definition.id)
        })
        .map(|definition| {
            let id: String = definition
                .id
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect();
            let off = match definition.disabled_by {
                None => None,
                Some(DisabledByV1::Definition) => Some("its definition"),
                Some(DisabledByV1::Override) => Some("an override"),
                Some(DisabledByV1::Policy) => Some("the policy"),
            };
            if let Some(by) = off {
                return format!("  {id}: off (disabled by {by})");
            }
            // A replacement may be a rule that scores no single call.
            let Some(score) = definition.action_score else {
                return format!(
                    "  {id}: replaced by a rule from a config root that scores no single call"
                );
            };
            let verdict = match policy::decide(
                Inputs {
                    action_score: score,
                    session_score: 0,
                    denied_attempts: 0,
                },
                &config.thresholds,
            )
            .verdict
            {
                Verdict::Deny => "deny",
                Verdict::Ask => "ask",
                Verdict::Allow => "no opinion (below the ask threshold)",
            };
            // The bundled rule's command is its marker; a replacement from a
            // config root may match something else.
            let command = match (
                definition.replaced_tier,
                id.strip_prefix(TEST_RULE_ID_PREFIX),
            ) {
                (None, Some(marker)) => {
                    format!("`echo TELLTALE_TEST_{}` ", marker.to_ascii_uppercase())
                }
                _ => "replaced by a rule from a config root, ".to_owned(),
            };
            format!("  {id}: {command}scores {score}: {verdict}")
        })
        .collect()
}

/// One line of `check --rules`: a rule or chain as it takes effect.
/// Tab-separated: name, kind, `enabled` or what turned it off, score, tier
/// (and the tier it replaced), then each override applied to it in order.
fn effective_rule_line(definition: &telltale_core::EffectiveDefinitionV1) -> String {
    use telltale_core::{DefinitionKindV1, DisabledByV1};
    // Rule names and override reasons are operator text.
    let plain = |text: &str| -> String {
        text.chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect()
    };
    // The tier's name as the effective configuration spells it.
    fn label(tier: telltale_core::RuleTierV1) -> String {
        serde_json::to_value(tier)
            .ok()
            .and_then(|value| value.as_str().map(str::to_owned))
            .unwrap_or_default()
    }
    let kind = match definition.kind {
        DefinitionKindV1::Rule => "rule",
        DefinitionKindV1::Modifier => "chain",
        DefinitionKindV1::ProcessChain => "process-chain",
    };
    let state = match definition.disabled_by {
        None => "enabled",
        Some(DisabledByV1::Definition) => "disabled by its definition",
        Some(DisabledByV1::Override) => "disabled by override",
        Some(DisabledByV1::Policy) => "disabled by policy",
    };
    let tier = match definition.replaced_tier {
        Some(replaced) => format!("{} (replaces {})", label(definition.tier), label(replaced)),
        None => label(definition.tier),
    };
    // Hooks decide on action scores, which for some bundled rules and chains
    // differ from the score a session event carries.
    let score = match definition.action_score {
        Some(action) if action != definition.session_score => {
            format!("score {} (action {action})", definition.session_score)
        }
        _ => format!("score {}", definition.session_score),
    };
    let overrides = if definition.overrides.is_empty() {
        "-".to_owned()
    } else {
        definition
            .overrides
            .iter()
            .map(|applied| {
                let mut sets = Vec::new();
                if let Some(enabled) = applied.enabled {
                    sets.push(format!("enabled={enabled}"));
                }
                if let Some(score) = applied.score {
                    sets.push(format!("score={score}"));
                }
                format!("override {} ({})", sets.join(" "), plain(&applied.reason))
            })
            .collect::<Vec<_>>()
            .join("; ")
    };
    format!(
        "{}\t{kind}\t{state}\t{score}\t{tier}\t{overrides}",
        plain(&definition.id)
    )
}

/// The level of `hooks.harness_protection` and what it means for this configuration.
fn harness_protection_line(config: &Config) -> String {
    use telltale_core::hooks::config::{HarnessProtection, Mode};
    let level = config.rules.harness_protection();
    let meaning = match level {
        HarnessProtection::Monitor => {
            "rules about a harness's own files, directory and launch are recorded and never returned"
        }
        HarnessProtection::Standard => {
            "rules about a harness's own files, directory and launch are returned if they deny, and recorded if they only ask"
        }
        HarnessProtection::Strict => {
            "rules about a harness's own files, directory and launch are returned like any other"
        }
    };
    let idle = match config.mode {
        Mode::Enforce => "",
        Mode::Observe => "; no effect while hooks.mode is not enforce",
    };
    format!(
        "{} (hooks.harness_protection): {meaning}{idle}",
        level.as_str()
    )
}

/// `check --rules --json`: the rules the hook evaluates as the effective
/// configuration document, one JSON line on stdout and nothing else. A
/// configuration that does not load or build fails as in [`check`].
fn check_rules_json(config_dirs: &[PathBuf]) -> i32 {
    let config = match load_config(config_dirs) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("config: {error}");
            return 1;
        }
    };
    let effective = Engine::for_config(&config).and_then(|engine| engine.effective_configuration());
    match effective.map(|effective| serde_json::to_string(&effective)) {
        Ok(Ok(document)) => {
            println!("{document}");
            0
        }
        Ok(Err(error)) => {
            eprintln!("telltale: {error}");
            1
        }
        Err(error) => {
            eprintln!("telltale: {error}");
            let mut cause = std::error::Error::source(&error);
            while let Some(source) = cause {
                eprintln!("  caused by: {source}");
                cause = source.source();
            }
            1
        }
    }
}

/// What `check` says about when a hook asks or denies: the single-call
/// thresholds, the session's lifetime score and each rolling window. An absent
/// lifetime threshold and an empty window list read as `off`.
fn threshold_lines(thresholds: &telltale_core::hooks::config::Thresholds) -> Vec<String> {
    let lifetime = match (thresholds.session_ask, thresholds.session_deny) {
        (None, None) => "off".to_owned(),
        (ask, deny) => format!(
            "ask {}, deny {}",
            lifetime_threshold(ask),
            lifetime_threshold(deny)
        ),
    };
    let time: Vec<String> = thresholds
        .time_windows
        .iter()
        .map(|window| {
            format!(
                "last {}s: ask at {}, deny at {}",
                window.seconds, window.ask, window.deny
            )
        })
        .collect();
    let commands: Vec<String> = thresholds
        .command_windows
        .iter()
        .map(|window| {
            format!(
                "last {} commands: ask at {}, deny at {}",
                window.commands, window.ask, window.deny
            )
        })
        .collect();
    vec![
        format!(
            "thresholds: ask at action score {}, deny at action score {}, repeated denials: {}",
            thresholds.action_ask, thresholds.action_deny, thresholds.repeated_denials
        ),
        format!("session lifetime score: {lifetime}"),
        format!("time windows: {}", listed_or_off(&time)),
        format!("command windows: {}", listed_or_off(&commands)),
    ]
}

fn lifetime_threshold(threshold: Option<u64>) -> String {
    match threshold {
        Some(score) => format!("at {score}"),
        None => "off".to_owned(),
    }
}

fn listed_or_off(windows: &[String]) -> String {
    if windows.is_empty() {
        "off".to_owned()
    } else {
        windows.join("; ")
    }
}

fn check(config_dirs: &[PathBuf], list_rules: bool) -> i32 {
    let (config, checked) = match status::checked(config_dirs, |_, _| {}) {
        Err(error) => {
            eprintln!("config: {error}");
            return 1;
        }
        Ok(checked) => checked,
    };
    match checked {
        Ok(status::CheckedEngine { engine, effective }) => {
            print_config_roots(config_dirs);
            println!("build revision: {}", identity::revision());
            println!("semantic identity: {}", engine.semantic_identity());
            println!("pipeline build: {} ms", engine.build_ms);
            println!(
                "mode: {} ({}), on_error: {:?}, on_unevaluable: {:?}",
                Gate::for_mode(config.mode).as_str(),
                match Gate::for_mode(config.mode) {
                    Gate::DetectOnly =>
                        "verdicts are recorded and never returned; set hooks.mode: enforce to block",
                    Gate::Enforce => "ask and deny verdicts are returned to the harness",
                },
                config.on_error,
                config.on_unevaluable
            );
            for line in threshold_lines(&config.thresholds) {
                println!("{line}");
            }
            println!("{}", ask_route_line(config.ask));
            println!("{}", grants_line(&config));
            for left_out in &config.grants.left_out {
                let path: String = left_out
                    .path
                    .display()
                    .to_string()
                    .chars()
                    .map(|c| if c.is_control() { ' ' } else { c })
                    .collect();
                println!("grant left out: {path}: {}", left_out.cause);
            }
            let effective = match effective {
                Ok(effective) => effective,
                Err(error) => {
                    eprintln!("telltale: {error}");
                    return 1;
                }
            };
            let generated = engine.generated_coverage();
            if config.rules.self_protection {
                println!(
                    "self-protection: {} paths in {} generated rules",
                    generated.paths, generated.rules
                );
                // Without tamper prevention an override, a policy or a
                // replacement can turn these rules off; say how many run.
                let (enabled, all) = effective
                    .definitions
                    .iter()
                    .filter(|definition| {
                        definition
                            .id
                            .starts_with(telltale_core::hooks::config::HOST_RULE_ID_PREFIX)
                    })
                    .fold((0, 0), |(enabled, all), definition| {
                        (
                            enabled + usize::from(definition.disabled_by.is_none()),
                            all + 1,
                        )
                    });
                println!(
                    "self-protection rules: {enabled} of {all} enabled{}",
                    if enabled == all {
                        ""
                    } else {
                        " (an override or the policy turned the others off: check --rules lists them)"
                    }
                );
            } else {
                println!("self-protection: off (hooks.self_protection_rules: false)");
            }
            for id in engine.skipped_overrides() {
                let id: String = id
                    .chars()
                    .map(|c| if c.is_control() { ' ' } else { c })
                    .collect();
                println!("override left out: {id} names no rule or chain that is loaded");
            }
            println!(
                "tamper prevention: {}",
                if config.rules.tamper_prevention {
                    "on (hooks.tamper_prevention.enabled: true): rule content that names a tth.tamper.* rule, or a policy that turns one off, is invalid configuration"
                } else {
                    "off (hooks.tamper_prevention.enabled: false): overrides, policies and replacement rules can tune or turn off the tth.tamper.* rules"
                }
            );
            if config.rules.self_protection {
                println!("harness protection: {}", harness_protection_line(&config));
            }
            if config.rules.test_signatures {
                println!(
                    "test signatures: on (hooks.test_signatures.enabled: true), {}",
                    match config.mode {
                        telltale_core::hooks::config::Mode::Enforce =>
                            "verdicts are returned to the harness (an ask as the asks line says)",
                        telltale_core::hooks::config::Mode::Observe =>
                            "verdicts are recorded and nothing is returned (detect-only)",
                    }
                );
                for line in test_signature_lines(&effective, engine.test_signatures(), &config) {
                    println!("{line}");
                }
            } else {
                println!("test signatures: off (hooks.test_signatures.enabled: false)");
            }
            for path in &generated.reduced {
                println!(
                    "self-protection: too long for one rule, matched by its last bytes: {path:?}"
                );
            }
            for path in &generated.unrepresentable {
                println!("self-protection: not UTF-8, no generated rule: {path:?}");
            }
            match (
                config.resolved_state_dir(),
                config.resolved_telemetry_path(),
            ) {
                (Ok(state), Ok(telemetry)) => {
                    let origin = if pinned_state_dir().is_some() {
                        "pinned".to_owned()
                    } else {
                        format!("from hooks.state_dir or {STATE_LOCATING}: not pinned")
                    };
                    println!("state dir: {} ({origin})", state.display());
                    println!("telemetry: {}", telemetry.display());
                    for name in &config.pinned_over {
                        println!("pinned over: {name}");
                    }
                }
                (Err(error), _) | (_, Err(error)) => {
                    eprintln!("paths: {error}");
                    return 1;
                }
            }
            println!(
                "harness protections (what a harness does on its own, where no Telltale setting turns it on or off; check does not read harness files):"
            );
            for harness in Harness::ALL {
                let adapter = harness.adapter();
                for protection in adapter.harness_protections {
                    println!("  {}: {protection}", adapter.name);
                }
            }
            if list_rules {
                for definition in &effective.definitions {
                    println!("rule: {}", effective_rule_line(definition));
                }
            }
            0
        }
        Err(error) => {
            eprintln!("telltale: {error}");
            // The cause names the file and the rule ID an operator must fix;
            // like every configuration detail it goes to stderr only.
            let mut cause = std::error::Error::source(&error);
            while let Some(source) = cause {
                eprintln!("  caused by: {source}");
                cause = source.source();
            }
            1
        }
    }
}

fn time_now() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

/// Write a released answer and return its exit status. The only writer of a
/// hook's stdout: everything a hook does ends in [`Gate::release`] and then
/// here.
fn deliver(answer: Answer) -> i32 {
    if let Some(output) = &answer.output {
        let mut stdout = std::io::stdout().lock();
        // A closed stdout leaves the harness without our answer; nothing more to do.
        let _ = writeln!(stdout, "{output}");
        let _ = stdout.flush();
    }
    answer.exit_code
}

/// The policy for a tool call the hook could not read: the stricter of
/// `on_error` and `on_unevaluable`, the runtime's rule for a failure an agent
/// can bring about. It is answered on stdout because no exit code is an answer
/// on every harness: Copilot blocks on exit 1, Codex runs the call, and Claude
/// Code treats it as a non-blocking error.
fn unreadable_call_policy(config: &Config) -> OnError {
    config.on_error.max(config.on_unevaluable)
}

/// Handle one hook event for `harness`: stdin payload, stdout answer.
///
/// The gate is settled first, from the configuration alone, and everything
/// else only builds an [`Answer`] for it. Detect-only (the default) therefore
/// holds whatever happens below: nothing is written to stdout, the exit
/// status is 0, and the process ends at most [`LAST_WAIT`] after
/// [`DETECT_ONLY_DEADLINE`], including when the payload is unreadable, the
/// configuration is broken or the code
/// panics. Only `hooks.mode: enforce` in a configuration that was read lets
/// an answer through.
///
/// While enforcing, a panic gets the answer of a payload the hook could not
/// read, with an `error` record (`hook_panicked`): during evaluation, the
/// stricter of `on_error` and `on_unevaluable` for a tool call; while reading
/// the payload, the block for one that names no event; while loading the
/// configuration, the answer of a configuration that did not load.
fn hook(
    harness: Harness,
    config_dirs: &[PathBuf],
    json_reply: bool,
    detect_only: bool,
    expect_enforce: bool,
) -> i32 {
    // The hook's one deadline counts from here (`Limits::hook_deadline`).
    let started = Instant::now();
    // A panic anywhere before the answer is caught, since most harnesses read
    // a crash as "run the call". A configuration whose loading panicked did
    // not load.
    let loaded = caught(|| load_config(config_dirs))
        .unwrap_or_else(|| {
            Err(format!(
                "loading the configuration panicked ({HOOK_PANICKED})"
            ))
        })
        .map(|mut config| {
            if detect_only {
                config.mode = telltale_core::hooks::config::Mode::Observe;
            }
            config
        });
    let mut unreadable = false;
    let gate = if detect_only {
        Gate::DetectOnly
    } else {
        // A panic while asking whether a configuration that did not load
        // asks for enforcement is no answer of "no": as with a broken file
        // next to one that enforces, breakage cannot turn enforcement off.
        // `--expect-enforce` counts only for a configuration that did not
        // load, like a settings file that says `hooks.mode: enforce`.
        caught(|| {
            Gate::for_config(&loaded, || {
                expect_enforce
                    || match declared::by_settings(config_dirs) {
                        Declared::Enforce => true,
                        Declared::Nothing => false,
                        Declared::Unreadable => {
                            unreadable = true;
                            fallback_config()
                                .resolved_state_dir()
                                .is_ok_and(|dir| declared::was_enforcing(&dir, harness))
                        }
                    }
            })
        })
        .unwrap_or(Gate::Enforce)
    };
    let (finished, own_record) = std::sync::mpsc::channel();
    if gate == Gate::DetectOnly {
        let config = loaded
            .as_ref()
            .map_or_else(|_| fallback_config(), Config::clone);
        // Detached: the process exits when `hook` returns. A thread that
        // cannot start leaves the harness's own timeout.
        let _ = std::thread::Builder::new().spawn(move || {
            std::thread::sleep(DETECT_ONLY_DEADLINE.saturating_sub(started.elapsed()));
            give_up(harness, config, json_reply, own_record);
        });
    }
    // Kept where a hook looks for it that cannot read the settings.
    if !detect_only
        && loaded.is_ok()
        && let Ok(dir) = fallback_config().resolved_state_dir()
    {
        declared::remember_enforcing(&dir, harness, gate == Gate::Enforce);
    }
    let payload = caught(read_payload);
    // From here on the hook is the one of the harness that sent the payload,
    // also for a payload or a configuration that cannot be used. What was
    // declared above stays with the entry point, which is what is installed.
    let harness = match &payload {
        Some(Some(bytes)) => caught(|| harness.sender(bytes)).unwrap_or(harness),
        _ => harness,
    };
    let config = caught(|| resolve_config(harness, loaded, gate, unreadable)).unwrap_or(Err(()));
    let answer = match payload {
        Some(None) => unreadable_answer(harness, &config, "payload_read_failed", &[]),
        Some(Some(bytes)) => caught(|| evaluate(harness, &config, &bytes, config_dirs, started))
            .unwrap_or_else(|| unreadable_answer(harness, &config, HOOK_PANICKED, &bytes)),
        // The payload is lost with the panic: it names no event.
        None => unreadable_answer(harness, &config, HOOK_PANICKED, &[]),
    };
    if let Some(status) = release(harness, gate, answer, json_reply) {
        return status;
    }
    // Given up on. What became of the call is recorded by now, so the thread
    // that gave up need not record it; that thread ends the process.
    let _ = finished.send(());
    loop {
        std::thread::park();
    }
}

/// How long a hook that gives up may still take to answer and record it: what
/// held the hook up may be the disk or the pipe these go to. It has to hold
/// [`OWN_RECORD_WAIT`] and the wait for the record file's lock with room for a busy
/// host, and the plugins' `DETECT_ONLY_CHILD_MS` has to hold it. A hook that is done
/// earlier ends then.
const LAST_WAIT: Duration = Duration::from_millis(1500);

/// The part of [`LAST_WAIT`] left to a call that is being recorded just then.
const OWN_RECORD_WAIT: Duration = Duration::from_millis(250);

/// End a detect-only hook that has not finished by [`DETECT_ONLY_DEADLINE`]:
/// no opinion, an `error` record (`hook_deadline`) unless the call gets its own
/// (`own_record`), and exit status 0, whatever of this can still be done.
fn give_up(
    harness: Harness,
    config: Config,
    json_reply: bool,
    own_record: std::sync::mpsc::Receiver<()>,
) -> ! {
    let answering = std::thread::Builder::new().spawn(move || {
        if release(harness, Gate::DetectOnly, Answer::NONE, json_reply).is_none() {
            // The hook is answering, and ends the process when it has.
            return;
        }
        if own_record.recv_timeout(OWN_RECORD_WAIT).is_err() {
            record_unhandled(&config, harness, "", HOOK_DEADLINE_PASSED);
        }
        diagnose(format_args!(
            "telltale hooks: detect-only hook gave up after {} s without an answer",
            DETECT_ONLY_DEADLINE.as_secs()
        ));
        std::process::exit(0);
    });
    if answering.is_ok() {
        std::thread::sleep(LAST_WAIT);
    }
    std::process::exit(0);
}

/// Whether the harness has its answer. The hook and the thread that gives up
/// on it can both come to answer, and two answers are not valid output.
static ANSWERED: AtomicBool = AtomicBool::new(false);

/// Hand the harness what `gate` releases of `answer`, and return the exit
/// status; `None`, and nothing is written, when it has its answer already.
fn release(harness: Harness, gate: Gate, answer: Answer, json_reply: bool) -> Option<i32> {
    if ANSWERED.swap(true, Ordering::Relaxed) {
        return None;
    }
    let answer = gate.release(answer);
    Some(if json_reply {
        // Optional subprocess framing, AFTER the gate. A no-op is explicit;
        // empty/truncated stdout is never a successful reply. Native command
        // hooks keep their original stdout and exit semantics.
        deliver(Answer {
            output: Some(serde_json::json!({
                "protocol": "telltale.hook-reply.v1",
                "mode": gate.as_str(),
                "output": answer.output,
            })),
            exit_code: answer.exit_code,
        })
    } else {
        if answer == Answer::NONE {
            no_opinion(harness);
        }
        deliver(answer)
    })
}

/// What the harness reads as "no opinion", where that is not empty stdout
/// (`Adapter::no_opinion`).
fn no_opinion(harness: Harness) {
    let text = harness.adapter().no_opinion;
    if !text.is_empty() {
        let mut stdout = std::io::stdout().lock();
        let _ = writeln!(stdout, "{text}");
        let _ = stdout.flush();
    }
}

/// One hook payload from stdin, bounded: at most one byte past
/// [`MAX_PAYLOAD_BYTES`], which marks it as oversized.
fn read_payload() -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut stdin = std::io::stdin().lock();
    if let Err(error) = (&mut stdin)
        .take(MAX_PAYLOAD_BYTES + 1)
        .read_to_end(&mut bytes)
    {
        diagnose(format_args!(
            "telltale hooks: cannot read hook payload: {error}"
        ));
        return None;
    }
    // Keep memory bounded but drain the rest, so the harness never sees a
    // broken pipe while writing a large payload (its handling is unknown).
    if bytes.len() as u64 > MAX_PAYLOAD_BYTES {
        let _ = std::io::copy(&mut stdin, &mut std::io::sink());
    }
    crate::host_environment::hooks_environment().panic_if_forced("read");
    Some(bytes)
}

/// The error code of a hook that panicked, recorded and named in its answer.
const HOOK_PANICKED: &str = "hook_panicked";

/// `f`'s value, or `None` if it panicked. Release builds unwind (the
/// `compile_error!` above), so a panic reaches this rather than ending the
/// process with a status the harness may read as "run the call".
fn caught<T>(f: impl FnOnce() -> T) -> Option<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).ok()
}

/// [`Runtime::record_unhandled`] under `config`. A panic while recording is
/// caught here, so it cannot change an answer already decided.
fn record_unhandled(config: &Config, harness: Harness, hook_event: &str, code: &str) {
    let recorded = caught(|| {
        crate::host_environment::hooks_environment().panic_if_forced("record");
        Runtime::new(config.clone())
            .with_diagnostics(stderr_diagnostics())
            .record_unhandled(harness.name(), hook_event, code);
    });
    if recorded.is_none() {
        diagnose(format_args!("telltale hooks: recording {code} panicked"));
    }
}

/// Build the answer for one payload under `config` (`Err` when it did not
/// load and the gate is enforcing). Tries the long-lived evaluator, then
/// evaluates in-process; an unanswered pre-execution event never turns into
/// an allow. Writes nothing to stdout and exits nothing: the caller's gate
/// releases the answer or does not.
fn evaluate(
    harness: Harness,
    config: &Result<Config, ()>,
    bytes: &[u8],
    config_dirs: &[PathBuf],
    started: Instant,
) -> Answer {
    let oversized = bytes.len() as u64 > MAX_PAYLOAD_BYTES;
    let parsed = if oversized {
        Parsed::Invalid("payload_oversized")
    } else {
        harness.parse(bytes)
    };
    // Split into the hook event name and either the runtime event or the
    // reason it is unusable; an unreadable payload is answered right here.
    let (hook_event, usable) = match parsed {
        Parsed::Event(ctx, event) => (ctx.hook_event.clone(), Ok((ctx, event))),
        Parsed::Unusable { hook_event, code } => (hook_event, Err(code)),
        Parsed::Invalid(code) => return unreadable_answer(harness, config, code, bytes),
    };
    let Ok(config) = config else {
        if harness.is_pre_tool_use(&hook_event) {
            return Answer::output(harness.render_event_verdict(
                &hook_event,
                OnError::Deny,
                "Telltale is misconfigured (config_invalid), so the hook fails closed; `telltale hooks check` and the hook's stderr show why.",
                AskRoute::Human,
            ));
        }
        return Answer::exit(1);
    };
    let (ctx, event) = match usable {
        Ok(pair) => pair,
        Err(code) => return unusable_event_answer(harness, config, &hook_event, code),
    };
    answer_from_runtime(
        harness,
        config.clone(),
        ctx,
        event,
        bytes,
        config_dirs,
        started,
    )
}

/// The configuration an event is evaluated under, or `Err(())` when it did not
/// load and the gate is enforcing. `unreadable`: no settings file that was read
/// asks for enforcement, and one cannot be read, so the last settings that loaded set
/// the gate.
fn resolve_config(
    harness: Harness,
    loaded: Result<Config, String>,
    gate: Gate,
    unreadable: bool,
) -> Result<Config, ()> {
    // A configuration that does not load and asks for enforcement fails closed
    // for tool calls: an operator error should be visible at once, not
    // silently disable enforcement. One that never asked for it is detect-only
    // (the gate is already closed): detection carries on with the defaults.
    // Either way the failure is recorded where records go without a
    // configuration (best effort: it never changes the answer).
    match loaded {
        Ok(config) => Ok(config),
        Err(error) => {
            // Details (which may include a path) go to stderr only.
            diagnose(format_args!("telltale hooks: {error}"));
            let config = fallback_config();
            record_unhandled(&config, harness, "", "config_invalid");
            if unreadable {
                record_unhandled(&config, harness, "", "settings_unreadable");
                diagnose(format_args!(
                    "telltale hooks: a settings file or folder cannot be read, so whether it sets hooks.mode: enforce is unknown: {}",
                    if gate == Gate::Enforce {
                        "the last settings that loaded enforced, so tool calls are denied"
                    } else {
                        "no settings that enforced loaded last, so NOTHING IS ENFORCED"
                    }
                ));
            }
            if gate == Gate::Enforce {
                Err(())
            } else {
                diagnose(format_args!(
                    "telltale hooks: the configuration did not load and does not set hooks.mode: enforce: detect-only with the defaults"
                ));
                Ok(config)
            }
        }
    }
}

/// The configuration of a hook whose configuration did not load: the
/// defaults, with the state directory and records file it can determine. A
/// pinned state directory holds the records file.
fn fallback_config() -> Config {
    match pinned_state_dir() {
        Some(state) => Config::detect_only_fallback(
            Some(state),
            None,
            crate::host_environment::hooks_environment(),
        ),
        None => Config::detect_only_fallback(
            env_path(crate::settings::STATE_DIR_ENV),
            env_path(crate::settings::TELEMETRY_ENV),
            crate::host_environment::hooks_environment(),
        ),
    }
}

/// The answer for a payload that could not be parsed at all (oversized or
/// malformed), could not be read from stdin (`payload_read_failed`), or whose
/// handling panicked (`hook_panicked`), under
/// `config` (`Err` when it did not load and the gate is enforcing). Either is
/// agent-influenced (a huge or damaged tool input, or one that makes the hook
/// panic), so it gets the policy for a call the hook could not read rather
/// than a non-blocking exit that the harness treats as allow.
fn unreadable_answer(
    harness: Harness,
    config: &Result<Config, ()>,
    code: &'static str,
    bytes: &[u8],
) -> Answer {
    let (call_reason, payload_reason) = if code == HOOK_PANICKED {
        diagnose(format_args!("telltale hooks: the hook panicked ({code})"));
        let reason = "Telltale failed while evaluating it (hook_panicked).";
        (reason, reason)
    } else {
        diagnose(format_args!(
            "telltale hooks: unusable hook payload ({code})"
        ));
        (
            "Telltale could not read it (payload too large or malformed).",
            "Telltale could not read this hook payload and fails closed.",
        )
    };
    let (policy, ask) = match config {
        Ok(config) => (unreadable_call_policy(config), config.ask),
        Err(()) => (OnError::Deny, AskRoute::Human),
    };
    let answer = if harness.looks_like_pre_tool_use(bytes) {
        Answer::output(harness.render_verdict(policy, call_reason, ask))
    } else if policy == OnError::Allow || names_event(bytes) {
        // A named event is not pre-execution by now, and exit 2 there is
        // not a block: on a Stop it is a prompt to continue, so a damaged
        // Stop would re-prompt the model without limit (Codex: E2E
        // `damaged-stop-*`).
        Answer::exit(1)
    } else {
        // No event name: this could be a tool call. Without its event it
        // cannot be asked about, so `ask` blocks as `deny` does, with the
        // harness's block that makes no prompt of anything else.
        match harness.adapter().nameless_block {
            NamelessBlock::DenyOnStdout => {
                Answer::output(harness.render_verdict(OnError::Deny, payload_reason, ask))
            }
            NamelessBlock::Exit(status) => Answer::exit(status),
        }
    };
    if let Ok(config) = config {
        record_unhandled(config, harness, "", code);
    }
    answer
}

/// The answer for a payload that parsed but lacks what the event needs.
fn unusable_event_answer(
    harness: Harness,
    config: &Config,
    hook_event: &str,
    code: &'static str,
) -> Answer {
    diagnose(format_args!(
        "telltale hooks: unusable hook payload ({code})"
    ));
    record_unhandled(config, harness, hook_event, code);
    if harness.is_pre_tool_use(hook_event) {
        return Answer::output(harness.render_event_verdict(
            hook_event,
            unreadable_call_policy(config),
            "Telltale could not read it (required fields are missing).",
            config.ask,
        ));
    }
    Answer::exit(1)
}

/// Evaluate a readable event: the long-lived evaluator first, then in-process.
fn answer_from_runtime(
    harness: Harness,
    config: Config,
    ctx: Context,
    event: Event,
    bytes: &[u8],
    config_dirs: &[PathBuf],
    started: Instant,
) -> Answer {
    // The runtime's waits are cut to what is left of the hook's deadline, and
    // so is the wait for the evaluator.
    let gate = Gate::for_mode(config.mode);
    let runtime = |config: Config| {
        Runtime::new(config)
            .with_diagnostics(stderr_diagnostics())
            .with_limits(gate.limits())
            .started_at(started)
    };
    // No evaluator transport here: skip the endpoint and the fingerprint
    // (which hashes rule files) and record why.
    #[cfg(not(any(unix, windows)))]
    let fallback = config
        .evaluator
        .enabled
        .then_some(evaluator::UNSUPPORTED_PLATFORM);
    // Only the evaluator transport sends the raw payload and starts an
    // evaluator with these config roots.
    #[cfg(not(any(unix, windows)))]
    let _ = (bytes, config_dirs);
    #[cfg(any(unix, windows))]
    let mut fallback = None;
    // A session start is recorded in-process, with the sources this
    // invocation's pins replaced (`Config::pinned_over`). It builds no
    // pipeline, so the evaluator would save nothing; the next evaluated
    // event starts the evaluator when none is running.
    #[cfg(any(unix, windows))]
    if config.evaluator.enabled
        && !matches!(event, Event::SessionStart { .. })
        && let Ok(socket) = config.resolved_socket_path()
    {
        // An evaluator that does not answer leaves time to evaluate here.
        let fingerprint = config.fingerprint();
        let longest = gate.evaluator_wait().saturating_sub(started.elapsed());
        let timeout = Duration::from_millis(config.evaluator.request_timeout_ms).min(longest);
        match evaluator::request(&socket, harness, &fingerprint, bytes, gate, timeout) {
            ClientOutcome::Answered(output) => return Answer::output(output),
            ClientOutcome::DeliveredNoAnswer { code, request_id } => {
                let mut runtime = runtime(config);
                let response = runtime.handle_unanswered(&ctx, event, code, &request_id);
                return Answer::output(harness.render_event(&ctx, &response));
            }
            ClientOutcome::NotDelivered(code) => {
                if code == "evaluator_unreachable"
                    && config.evaluator.autostart
                    && let Ok(state_dir) = config.resolved_state_dir()
                {
                    // Best effort; this hook still evaluates in-process below.
                    let _ = evaluator::spawn_detached(&state_dir, &serve_args(config_dirs));
                }
                fallback = Some(code);
            }
        }
    }
    let mut runtime = runtime(config);
    runtime.set_evaluator("in_process", fallback);
    crate::host_environment::hooks_environment().panic_if_forced("evaluate");
    let response = runtime.handle(&ctx, event);
    Answer::output(harness.render_event(&ctx, &response))
}

/// `hooks serve` arguments for an evaluator that reads the configuration this
/// hook read.
#[cfg(any(unix, windows))]
fn serve_args(config_dirs: &[PathBuf]) -> Vec<OsString> {
    let mut args = vec![OsString::from("hooks"), OsString::from("serve")];
    for dir in config_dirs {
        args.push(OsString::from("--config-dir"));
        args.push(
            std::path::absolute(dir)
                .unwrap_or_else(|_| dir.clone())
                .into_os_string(),
        );
    }
    if let Some(root) = crate::config::pinned_user_config_root() {
        args.push(OsString::from(USER_CONFIG_DIR));
        args.push(
            std::path::absolute(root)
                .unwrap_or_else(|_| root.to_path_buf())
                .into_os_string(),
        );
    }
    if let Some(state) = pinned_state_dir() {
        args.push(OsString::from(STATE_DIR));
        args.push(state.into_os_string());
    }
    args
}

fn serve(config_dirs: &[PathBuf]) -> i32 {
    let config = match load_config(config_dirs) {
        // The evaluator's own launch is no hook's: it names nothing.
        Ok(config) => Config {
            pinned_over: Vec::new(),
            ..config
        },
        Err(error) => {
            eprintln!("config: {error}");
            return 1;
        }
    };
    let log = config
        .resolved_state_dir()
        .ok()
        .map(|dir| dir.join("evaluator.log"));
    // Every configured path is absolute (`load_config`): leave the hook's
    // working directory (usually a project), which a running Windows process
    // keeps from being removed.
    #[cfg(windows)]
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(std::path::Path::to_path_buf))
    {
        let _ = std::env::set_current_dir(dir);
    }
    let host = evaluator::ServeHost {
        exit: || std::process::exit(0),
        diagnostics: Some(stderr_diagnostics()),
        fatal: || std::process::abort(),
        #[cfg(unix)]
        on_termination: termination::install,
        #[cfg(not(unix))]
        on_termination: |_| {},
    };
    match evaluator::serve(config, host) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("telltale hooks serve: {error}");
            // An autostarted evaluator has no stderr; leave a trace (bounded).
            if let Some(log) = log
                && std::fs::symlink_metadata(&log)
                    .map(|m| m.len())
                    .unwrap_or(0)
                    < 1024 * 1024
                && let Ok(mut file) = telltale_core::hooks::state::open_regular(
                    std::fs::OpenOptions::new().create(true).append(true),
                    &log,
                )
            {
                let _ = writeln!(file, "{} serve failed: {error}", time_now());
            }
            1
        }
    }
}

/// One line on stderr. A hook says everything this way: `eprintln!` panics on
/// a stderr that the harness closed, and the exit status would then be a crash's,
/// which some harnesses block on.
fn diagnose(message: std::fmt::Arguments<'_>) {
    let _ = writeln!(std::io::stderr().lock(), "{message}");
}

/// Hooks diagnostics go to this process's stderr, as one line each.
pub(crate) fn stderr_diagnostics() -> telltale_core::hooks::telemetry::Diagnostics {
    std::sync::Arc::new(|message: &str| diagnose(format_args!("{message}")))
}

#[cfg(test)]
mod tests;
