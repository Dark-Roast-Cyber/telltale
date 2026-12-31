//! Agent harnesses: what `telltale hooks status` says about each, and where a
//! harness keeps its hooks. A harness this module does not know is still
//! listed; only its file and its extra step are missing.

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

use serde::Deserialize;
use telltale_discover::catalog::catalog;
use telltale_schema::clients::ClientId;

use crate::cli;
use crate::events::inert_line;
use crate::ui::capitalized;

/// `telltale hooks status --json`, as far as the app shows it.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct Status {
    pub configuration: Configuration,
    pub harnesses: Vec<Harness>,
    pub evaluator: String,
    pub telemetry: Telemetry,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct Configuration {
    pub valid: bool,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct Telemetry {
    pub last_decision_at: Option<String>,
    #[serde(default)]
    pub error_counts: BTreeMap<String, u64>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct Harness {
    pub name: String,
    settings: Vec<SettingsFile>,
}

#[derive(Clone, Debug, Deserialize)]
struct SettingsFile {
    scope: String,
    path_sha256: Option<String>,
    state: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Install {
    Installed,
    /// Telltale's hooks are there, but not as Telltale prints them.
    Altered,
    Missing,
    /// No file has them, and at least one could not be read.
    Unknown,
}

impl Install {
    pub fn label(self) -> &'static str {
        match self {
            Self::Installed => "Installed",
            Self::Altered => "Altered",
            Self::Missing => "Not installed",
            Self::Unknown => "Unknown",
        }
    }
}

impl Harness {
    pub fn install(&self) -> Install {
        let any = |state: &str| self.settings.iter().any(|file| file.state == state);
        if any("present") {
            Install::Installed
        } else if any("altered") {
            Install::Altered
        } else if any("unavailable") {
            Install::Unknown
        } else {
            Install::Missing
        }
    }

    /// Where the hooks are, or what is wrong with them; empty when there is
    /// nothing to say.
    pub fn detail(&self) -> String {
        match self.install() {
            Install::Installed => {
                // For whom is said only where it is not simply the user.
                let present = self.scopes("present");
                let altered = self.scopes("altered");
                if present == ["for you"] && altered.is_empty() {
                    return String::new();
                }
                let mut detail = capitalized(&present.join(", "));
                if !altered.is_empty() {
                    detail.push_str(&format!("; altered {}", altered.join(", ")));
                }
                detail
            }
            Install::Altered => "Not the hooks Telltale prints. Set up again".into(),
            Install::Unknown => "Its settings could not be read".into(),
            Install::Missing
                if self
                    .settings
                    .iter()
                    .any(|file| file.state == "not_inspected") =>
            {
                "One of its settings files is not checked".into()
            }
            Install::Missing => String::new(),
        }
    }

    /// Scopes with a file in `state`. The project's file can be the user's own,
    /// when the app runs in the home folder: it counts once.
    fn scopes(&self, state: &str) -> Vec<&str> {
        let mut paths = HashSet::new();
        let mut scopes: Vec<&str> = Vec::new();
        for file in self.settings.iter().filter(|file| file.state == state) {
            let first = file
                .path_sha256
                .as_ref()
                .is_none_or(|path| paths.insert(path));
            let scope = match file.scope.as_str() {
                "user" => "for you",
                "project" => "in this project",
                "system" => "for this computer",
                "managed" => "by your organization",
                other => other,
            };
            if first && !scopes.contains(&scope) {
                scopes.push(scope);
            }
        }
        scopes
    }
}

/// What people call the agent behind a client id: the name `telltale discover`
/// gives it, or the id when it has none.
pub fn agent_name(client: &str) -> String {
    catalog()
        .iter()
        .find(|known| known.id == client)
        .map_or_else(|| inert_line(client), |known| known.display_name.to_owned())
}

/// What people call a harness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Name {
    pub name: String,
    /// What the CLI adds in parentheses, such as "Request-only pilot".
    pub note: Option<String>,
}

/// The CLI's remark in plain words.
pub fn remark(note: &str) -> String {
    if note.starts_with("Request-only") {
        return "Checks calls, not their results".into();
    }
    inert_line(note)
}

/// `telltale hooks harnesses`: a name and a display name on each line.
pub fn names(output: &str) -> BTreeMap<String, Name> {
    output
        .lines()
        .filter_map(|line| line.trim().split_once(char::is_whitespace))
        .map(|(id, display)| {
            let display = display.trim();
            let split = display
                .strip_suffix(')')
                .and_then(|display| display.split_once(" ("));
            let (name, note) = match split {
                Some((name, note)) => (name, Some(capitalized(note))),
                None => (display, None),
            };
            let name = name.to_owned();
            (id.to_owned(), Name { name, note })
        })
        .collect()
}

/// How a harness takes Telltale's hooks for one user. The facts are those of
/// the CLI's adapters; a test compares them.
#[derive(Debug)]
pub struct Guide {
    pub harness: &'static str,
    /// The client whose sessions this harness writes.
    pub client: ClientId,
    /// The variable that moves the harness's folder.
    variable: Option<&'static str>,
    home: &'static str,
    file: &'static str,
    /// The file is Telltale's alone, so there is nothing to merge.
    pub own_file: bool,
    /// What to do in the harness once the file is in place.
    pub then: &'static str,
}

const GUIDES: &[Guide] = &[
    Guide {
        harness: "claude-code",
        client: ClientId::Claude,
        variable: Some("CLAUDE_CONFIG_DIR"),
        home: ".claude",
        file: "settings.json",
        own_file: false,
        then: "Start a new Claude Code session.",
    },
    Guide {
        harness: "copilot-cli",
        client: ClientId::Copilot,
        variable: Some("COPILOT_HOME"),
        home: ".copilot",
        file: "hooks/telltale-hooks.json",
        own_file: true,
        then: "Start a new Copilot session.",
    },
    Guide {
        harness: "codex-cli",
        client: ClientId::Codex,
        variable: Some("CODEX_HOME"),
        home: ".codex",
        file: "hooks.json",
        own_file: false,
        then: "Start codex, type /hooks and trust them. Codex skips hooks you have not trusted.",
    },
    Guide {
        harness: "opencode",
        client: ClientId::OpenCode,
        variable: None,
        home: ".config/opencode",
        file: "plugins/telltale.js",
        own_file: true,
        then: "Restart OpenCode.",
    },
    Guide {
        harness: "pi",
        client: ClientId::Pi,
        variable: Some("PI_CODING_AGENT_DIR"),
        home: ".pi/agent",
        file: "extensions/telltale.js",
        own_file: true,
        then: "Start a new Pi session.",
    },
    Guide {
        harness: "cursor",
        client: ClientId::Cursor,
        variable: None,
        home: ".cursor",
        file: "hooks.json",
        own_file: false,
        then: "Restart Cursor. It also runs Claude Code's hooks: keep Telltale in one of the two.",
    },
    Guide {
        harness: "antigravity",
        client: ClientId::Antigravity,
        variable: None,
        home: ".gemini/config",
        file: "hooks.json",
        own_file: false,
        then: "Start a new Antigravity session.",
    },
];

pub fn guide(harness: &str) -> Option<&'static Guide> {
    GUIDES.iter().find(|guide| guide.harness == harness)
}

impl Guide {
    /// The user's own file, resolved as `telltale hooks status` does.
    pub fn target(&self, variable: impl Fn(&str) -> Option<PathBuf>) -> Option<PathBuf> {
        let absolute = |name: &str| variable(name).filter(|path| path.is_absolute());
        let folder = self
            .variable
            .and_then(absolute)
            .or_else(|| {
                let below = self.home.strip_prefix(".config/")?;
                Some(absolute("XDG_CONFIG_HOME")?.join(below))
            })
            .or_else(|| {
                let home = absolute("HOME").or_else(|| absolute("USERPROFILE"))?;
                Some(home.join(self.home))
            })?;
        // Collected again for one kind of separator on Windows.
        Some(folder.join(self.file).components().collect())
    }
}

/// The hook command for `settings`, quoted for the shell the harness runs it
/// with. `None` when no quoting is safe there.
pub fn hook_command(program: &str, harness: &str, windows: bool) -> Option<String> {
    let program = if !windows {
        quoted_for_sh(program)
    } else if harness == "copilot-cli" {
        // PowerShell, which runs a quoted path only with its call operator.
        quoted_for_powershell(program)
    } else {
        // Git Bash or cmd: forward slashes survive both, but either expands
        // some characters between double quotes.
        let program = program.replace('\\', "/");
        if is_plain(&program) {
            program
        } else if program.contains(['$', '`', '%', '!', '"']) {
            return None;
        } else {
            format!("\"{program}\"")
        }
    };
    Some(format!("{program} hooks {harness} hook"))
}

/// `program` as the user types it in a terminal.
pub fn in_terminal(program: &str, windows: bool) -> String {
    if windows {
        quoted_for_powershell(program)
    } else {
        quoted_for_sh(program)
    }
}

fn quoted_for_powershell(program: &str) -> String {
    format!("& {}", cli::quote(program, true))
}

fn quoted_for_sh(program: &str) -> String {
    cli::quote(program, false)
}

fn is_plain(path: &str) -> bool {
    path.chars()
        .all(|c| c.is_ascii_alphanumeric() || "/._-+:".contains(c))
}

#[cfg(test)]
mod tests {
    use telltale_core::hooks::harness::Harness as Adapter;

    use super::*;

    fn harness(files: &[(&str, &str, &str)]) -> Harness {
        let settings: Vec<_> = files
            .iter()
            .map(|(scope, path, state)| {
                serde_json::json!({"scope": scope, "path_sha256": path, "state": state})
            })
            .collect();
        serde_json::from_value(serde_json::json!({"name": "x", "settings": settings})).unwrap()
    }

    #[test]
    fn the_guides_match_the_adapters_of_the_cli() {
        for adapter in Adapter::ALL.iter().map(|harness| harness.adapter()) {
            let guide = guide(adapter.name).expect("each harness has a guide");
            assert_eq!(guide.client, adapter.client);
            assert_eq!(guide.home, adapter.install.user_home);
            assert_eq!(guide.file, adapter.install.user_files[0]);
            let variable = adapter
                .install
                .user_config_override
                .or(adapter.home.map(|home| home.variable));
            assert_eq!(guide.variable, variable, "{}", adapter.name);
        }
    }

    #[test]
    fn a_remark_about_a_harness_is_not_its_name() {
        let names =
            names("pi            Pi (request-only extension)\ncodex-cli     OpenAI Codex CLI\n");
        assert_eq!(names["pi"].name, "Pi");
        let note = names["pi"].note.as_deref();
        assert_eq!(note.map(remark).unwrap(), "Checks calls, not their results");
        assert_eq!(names["codex-cli"].name, "OpenAI Codex CLI");
    }

    #[test]
    fn one_file_in_two_scopes_counts_once() {
        let both = harness(&[("user", "a", "present"), ("project", "a", "present")]);
        assert_eq!(both.detail(), "");
        let mixed = harness(&[("user", "a", "present"), ("project", "b", "altered")]);
        assert_eq!(mixed.install(), Install::Installed);
        assert_eq!(mixed.detail(), "For you; altered in this project");
    }

    #[test]
    fn an_unreadable_file_is_not_reported_as_missing_hooks() {
        let files = [("user", "a", "missing"), ("managed", "b", "unavailable")];
        assert_eq!(harness(&files).install(), Install::Unknown);
    }

    #[test]
    fn a_moved_harness_folder_is_followed_only_when_absolute() {
        let root = std::env::temp_dir();
        let target = |codex: &str| {
            let (home, codex) = (root.join("home"), PathBuf::from(codex));
            guide("codex-cli").unwrap().target(|name| match name {
                "HOME" => Some(home.clone()),
                "CODEX_HOME" => Some(codex.clone()),
                _ => None,
            })
        };
        let moved = root.join("moved");
        assert_eq!(
            target(moved.to_str().unwrap()),
            Some(moved.join("hooks.json"))
        );
        assert_eq!(
            target("relative"),
            Some(root.join("home/.codex/hooks.json"))
        );
    }

    #[test]
    fn a_program_path_survives_the_shell_of_the_harness() {
        assert_eq!(
            hook_command("/opt/telltale", "codex-cli", false).as_deref(),
            Some("/opt/telltale hooks codex-cli hook")
        );
        assert_eq!(
            hook_command("/a b/o'c/telltale", "claude-code", false).as_deref(),
            Some(r"'/a b/o'\''c/telltale' hooks claude-code hook")
        );
        let windows = r"C:\Program Files\telltale.exe";
        assert_eq!(
            hook_command(windows, "copilot-cli", true).as_deref(),
            Some(r"& 'C:\Program Files\telltale.exe' hooks copilot-cli hook")
        );
        assert_eq!(
            hook_command(windows, "claude-code", true).as_deref(),
            Some(r#""C:/Program Files/telltale.exe" hooks claude-code hook"#)
        );
        // No shell runs what is in the path.
        let odd = r"C:\$(calc)\o'c\telltale.exe";
        assert_eq!(
            hook_command(odd, "copilot-cli", true).as_deref(),
            Some(r"& 'C:\$(calc)\o''c\telltale.exe' hooks copilot-cli hook")
        );
        assert_eq!(hook_command(odd, "claude-code", true), None);
        assert_eq!(
            hook_command("/opt/$(id)/telltale", "claude-code", false).as_deref(),
            Some("'/opt/$(id)/telltale' hooks claude-code hook")
        );
    }
}
