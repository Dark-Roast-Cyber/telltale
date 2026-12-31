//! Operator configuration files. A change is validated by `telltale` in a
//! private copy first, so an invalid file never reaches a running scanner.

use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde_yaml::{Mapping, Value};
use tempfile::TempDir;

use crate::cli::{Cancel, Cli};
use crate::environment::Environment;

/// The file the app writes in `settings.d` and `overrides.d`. It sorts late,
/// so it wins over the user's earlier files.
pub const MANAGED: &str = "90-telltale-gui.yaml";
/// A larger file is listed but not opened.
pub const MAX_FILE_BYTES: u64 = 1024 * 1024;

const OUTPUTS: &str = "outputs.d";
const ALLOWLISTS: &str = "allowlists.d";

/// Longest that `telltale` may take to check a configuration. Others wait
/// for the lock meanwhile.
const ANSWER: Duration = Duration::from_secs(60);

/// How the name of a copy of the configuration starts.
const STAGE: &str = "telltale-gui-stage-";
const STAGE_AGE: Duration = Duration::from_secs(60 * 60);

/// Held by the app while it changes files, so that another one waits.
const LOCK: &str = ".telltale-gui.lock";

static SAVING: Mutex<()> = Mutex::new(());

/// Waits for every other change this app makes, here or in another process.
fn exclusive(environment: &Environment) -> Result<(fs::File, MutexGuard<'static, ()>), String> {
    if !environment.user_config.is_absolute() {
        return Err("Your configuration folder could not be found.".into());
    }
    let here = SAVING.lock().unwrap_or_else(PoisonError::into_inner);
    create_private_dir(&environment.user_config).map_err(describe)?;
    // Windows locks only a file that is open for reading or writing.
    let file = fs::File::options()
        .create(true)
        .read(true)
        .append(true)
        .open(environment.user_config.join(LOCK))
        .map_err(describe)?;
    file.lock().map_err(describe)?;
    Ok((file, here))
}

/// One kind of configuration, a `*.d` folder of a config root.
#[derive(Debug, PartialEq, Eq)]
pub struct Folder {
    pub name: &'static str,
    pub title: &'static str,
    /// What a new file starts with. `telltale` accepts it as it is.
    pub template: &'static str,
}

/// A rule that matches one harmless word.
macro_rules! example_rule {
    ($name:literal, $id:literal) => {
        concat!(
            "title: Example command\nid: ",
            $id,
            "\nname: ",
            $name,
            r"
taxonomy: telltale
status: test
logsource:
  product: ai_agent
  category: tool_activity
detection:
  selection:
    tool.command|contains: example-command
  condition: selection
level: low
telltale:
  category: local
  score: 10
  explanation: An agent ran example-command.
"
        )
    };
}

const RULE: &str = example_rule!(
    "local.example_command",
    "7f1c9a52-3d0e-4b86-9a1f-5c2e8d4b6a70"
);

pub static FOLDERS: &[Folder] = &[
    Folder {
        name: "settings.d",
        title: "Settings",
        template: "version: 1\n# events:\n#   emit_activity: true\n",
    },
    Folder {
        name: OUTPUTS,
        title: "Outputs",
        template: r"version: 1
sinks:
  - name: local
    type: jsonl
  # - name: splunk
  #   type: splunk_hec
  #   endpoint: https://splunk.example.com:8088/services/collector
  #   token: { env: SPLUNK_HEC_TOKEN }
",
    },
    Folder {
        name: ALLOWLISTS,
        title: "Allowlists",
        template: r"version: 1
suppressions: []
#  - name: known-session
#    session_ids: [SESSION]
#    rule_ids: [RULE]
",
    },
    Folder {
        name: "policies.d",
        title: "Policies",
        template: "version: 1\nname: local\ndisabled_categories: []\ndisabled_rules: []\n",
    },
    Folder {
        name: "overrides.d",
        title: "Rule overrides",
        template: r"version: 1
overrides: []
#  - rule_id: RULE
#    enabled: false
#    reason: WHY
",
    },
    Folder {
        name: "rules.d",
        title: "Custom rules",
        template: RULE,
    },
    Folder {
        name: "ui-rules.d",
        title: "Local rules",
        template: RULE,
    },
    Folder {
        name: "organization-rules.d",
        title: "Organization rules",
        template: RULE,
    },
    Folder {
        name: "rule-packages.d",
        title: "Rule packages",
        template: concat!(
            r"format: telltale-rule-package/v2
id: example.agent-rules
title: Example agent rules
version: '1.0.0'
publisher: Example
license: Apache-2.0
rule_namespace: example
---
",
            example_rule!("example.command", "0c5d7e94-62ab-4f13-8d27-b1e6a3f09c58")
        ),
    },
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigFile {
    pub folder: &'static str,
    pub path: PathBuf,
    /// In the user's root. Machine-wide files are shown, never written.
    pub editable: bool,
}

impl ConfigFile {
    pub fn name(&self) -> String {
        file_name(&self.path)
    }
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

/// Every configuration file, machine-wide first, in the order Telltale reads
/// them. A folder that cannot be read is left out here; [`unreadable`] and
/// [`check`] report it.
pub fn list(environment: &Environment) -> Vec<ConfigFile> {
    folders(environment)
        .flat_map(|(folder, path, editable)| {
            yaml_files(&path)
                .unwrap_or_default()
                .into_iter()
                .filter(|path| path.is_file() || path.is_symlink())
                .map(move |path| ConfigFile {
                    folder,
                    path,
                    editable,
                })
        })
        .collect()
}

/// The first folder that is there but cannot be read.
pub fn unreadable(environment: &Environment) -> Option<PathBuf> {
    folders(environment)
        .map(|(_, path, _)| path)
        .find(|path| yaml_files(path).is_err())
}

/// The name and place of each folder, and whether its files can be changed.
fn folders(environment: &Environment) -> impl Iterator<Item = (&'static str, PathBuf, bool)> {
    let system = environment.system_config.as_deref();
    let roots = move || {
        let system = system.map(|root| (root, false));
        system
            .into_iter()
            .chain([(&*environment.user_config, true)])
    };
    FOLDERS.iter().flat_map(move |folder| {
        roots().map(|(root, editable)| (folder.name, root.join(folder.name), editable))
    })
}

/// The entries Telltale would load from `directory`. As in Telltale, only a
/// folder that is not there at all is empty: a dangling link is an error.
fn yaml_files(directory: &Path) -> io::Result<Vec<PathBuf>> {
    let entries = match fs::read_dir(directory) {
        Err(error) if error.kind() == io::ErrorKind::NotFound && !directory.is_symlink() => {
            return Ok(Vec::new());
        }
        entries => entries?,
    };
    let mut files = entries
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<Vec<_>>>()?;
    files.retain(|path| is_yaml(path));
    files.sort();
    Ok(files)
}

fn is_yaml(path: &Path) -> bool {
    path.extension()
        .is_some_and(|extension| extension == "yaml" || extension == "yml")
}

/// Reads one configuration file as text.
pub fn read(path: &Path) -> Result<String, String> {
    String::from_utf8(read_bytes(path)?).map_err(|_| "This file is not text.".into())
}

fn read_bytes(path: &Path) -> Result<Vec<u8>, String> {
    if !fs::metadata(path).map_err(describe)?.is_file() {
        return Err("This is not a regular file.".into());
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .and_then(|file| file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes))
        .map_err(describe)?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err("This file is too large to open here.".into());
    }
    Ok(bytes)
}

/// Why a file was not saved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rejection {
    /// Someone else changed, created or deleted it since it was opened.
    Changed,
    Refused(String),
}

impl From<String> for Rejection {
    fn from(reason: String) -> Self {
        Self::Refused(reason)
    }
}

/// Writes `contents` to `<user root>/<folder>/<name>`, or deletes the file for
/// `None`, once `telltale` accepts the resulting configuration. Blocking.
pub fn save(
    cli: &Cli,
    environment: &Environment,
    folder: &str,
    name: &str,
    contents: Option<&str>,
) -> Result<(), String> {
    let _lock = exclusive(environment)?;
    validate(cli, environment, folder, name, contents)?;
    write(environment, folder, name, contents)
}

/// [`save`], unless the file no longer holds what it did when it was opened:
/// `opened`, or `None` for a file that is new.
pub fn save_over(
    cli: &Cli,
    environment: &Environment,
    folder: &str,
    name: &str,
    opened: Option<&str>,
    contents: Option<&str>,
) -> Result<(), Rejection> {
    let _lock = exclusive(environment)?;
    validate(cli, environment, folder, name, contents)?;
    let path = environment.user_config.join(folder).join(name);
    if !is_still(&path, opened)? {
        return Err(Rejection::Changed);
    }
    Ok(write(environment, folder, name, contents)?)
}

fn write(
    environment: &Environment,
    folder: &str,
    name: &str,
    contents: Option<&str>,
) -> Result<(), String> {
    let directory = environment.user_config.join(folder);
    let target = directory.join(name);
    match contents {
        None => fs::remove_file(target).map_err(describe),
        Some(contents) => {
            create_private_dir(&directory).map_err(describe)?;
            // Follow a link to the real file instead of replacing the link.
            let target = target.canonicalize().unwrap_or(target);
            replace(&target, contents).map_err(describe)
        }
    }
}

/// Changes the app's own file in `folder`. `change` edits the document in
/// place; an unchanged document is not written.
pub fn update_managed(
    cli: &Cli,
    environment: &Environment,
    folder: &str,
    change: impl FnOnce(&mut Mapping),
) -> Result<(), String> {
    let _lock = exclusive(environment)?;
    let path = environment.user_config.join(folder).join(MANAGED);
    let opened = match fs::metadata(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        _ => Some(read(&path)?),
    };
    // A file with only comments holds no document.
    let mut document =
        serde_yaml::from_str::<Option<Mapping>>(opened.as_deref().unwrap_or_default())
            .map_err(|_| format!("{folder}/{MANAGED} is not valid YAML. Fix or delete it."))?
            .unwrap_or_default();
    document
        .entry(Value::from("version"))
        .or_insert(Value::from(1));
    let before = document.clone();
    change(&mut document);
    if document == before {
        return Ok(());
    }
    let yaml = serde_yaml::to_string(&document).map_err(|error| error.to_string())?;
    let contents = Some(format!("# Written by the Telltale app.\n{yaml}"));
    validate(cli, environment, folder, MANAGED, contents.as_deref())?;
    if !is_still(&path, opened.as_deref())? {
        return Err(format!("{folder}/{MANAGED} just changed. Try again."));
    }
    write(environment, folder, MANAGED, contents.as_deref())
}

/// Whether the file holds `opened`, or is not there for `None`.
fn is_still(path: &Path, opened: Option<&str>) -> Result<bool, String> {
    let now = match fs::metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        _ => Some(read_bytes(path)?),
    };
    Ok(now.as_deref() == opened.map(str::as_bytes))
}

/// Why Telltale refuses the configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub reason: String,
    /// Scans and live monitoring still work.
    pub only_hooks: bool,
}

/// Why `telltale` refuses the configuration as it is now, or `None` when it
/// loads. The error is why that could not be asked. Blocking.
pub fn check(
    cli: &Cli,
    environment: &Environment,
    cancel: &Cancel,
) -> Result<Option<Refusal>, String> {
    let refused = |reason, only_hooks| Ok(Some(Refusal { reason, only_hooks }));
    // What cannot be read from here Telltale cannot read either.
    let stage = match Stage::copy(stage(), environment, None)? {
        Ok(stage) => Stage {
            cancel: cancel.clone(),
            ..stage
        },
        Err(reason) => return refused(reason, false),
    };
    let Err(refusal) = stage.verdict(cli, environment)? else {
        return Ok(None);
    };
    if !refusal.contains(PRIVATE_PATH) {
        let config = stage.ask(cli, environment, &["config", "validate"])?;
        return refused(refusal, config.code == 0);
    }
    // Hooks do not read these folders, so nothing named the file. It is the
    // one without which the answer changes.
    for folder in [OUTPUTS, ALLOWLISTS] {
        for file in yaml_files(&stage.root.path().join(folder)).map_err(describe)? {
            let contents = fs::read(&file).map_err(describe)?;
            fs::remove_file(&file).map_err(describe)?;
            if stage.verdict(cli, environment)? != Err(refusal.clone()) {
                let name = format!("{folder}/{}", file_name(&file));
                return refused(refusal.replacen(PRIVATE_PATH, &name, 1), false);
            }
            fs::write(&file, contents).map_err(describe)?;
        }
    }
    refused(refusal, false)
}

/// Whether a file of that name can be written, new or not.
pub fn check_name(folder: &str, name: &str, exists: bool) -> Result<(), String> {
    let path = Path::new(name);
    let plain = path.file_name().is_some_and(|only| only == name);
    if !plain || !is_yaml(path) || !FOLDERS.iter().any(|known| known.name == folder) {
        return Err("Use a file name that ends in .yaml.".into());
    }
    // A new name has to work on every system the folder may be copied to.
    let odd = |letter: char| letter.is_control() || r#"<>:"/\|?*"#.contains(letter);
    if !exists && name.contains(odd) {
        return Err("Use a file name without special characters.".into());
    }
    Ok(())
}

/// Asks `telltale` about the configuration with the change in it.
///
/// A configuration that Telltale already refuses because of another file can
/// still be changed; otherwise two broken files could never be repaired. The
/// other file may hide what is wrong with this one, which is then also asked
/// about by itself.
fn validate(
    cli: &Cli,
    environment: &Environment,
    folder: &str,
    name: &str,
    contents: Option<&str>,
) -> Result<(), String> {
    let path = environment.user_config.join(folder).join(name);
    check_name(folder, name, path.symlink_metadata().is_ok())?;
    let stage = Stage::copy(stage(), environment, Some((folder, name)))??;
    let staged = stage.root.path().join(folder).join(name);
    if let Some(contents) = contents {
        fs::write(&staged, contents).map_err(describe)?;
    }
    let Err(refusal) = stage.verdict(cli, environment)? else {
        return Ok(());
    };
    if contents.is_some() {
        fs::remove_file(&staged).map_err(describe)?;
        if stage.verdict(cli, environment)? != Err(refusal.clone()) {
            return Err(refusal.replacen(PRIVATE_PATH, &format!("{folder}/{name}"), 1));
        }
    }
    if let Ok(current) = fs::read(&path) {
        fs::write(&staged, current).map_err(describe)?;
    }
    match stage.verdict(cli, environment)? {
        Ok(()) => return Err(refusal),
        Err(_) if contents.is_none() => return Ok(()),
        Err(_) => {}
    }
    for folder in FOLDERS {
        for file in yaml_files(&stage.root.path().join(folder.name)).map_err(describe)? {
            fs::remove_file(file).map_err(describe)?;
        }
    }
    let without = stage.verdict(cli, environment)?;
    fs::write(&staged, contents.unwrap_or_default()).map_err(describe)?;
    match stage.verdict(cli, environment)? {
        Err(refusal) if without != Err(refusal.clone()) => {
            Err(refusal.replacen(PRIVATE_PATH, &format!("{folder}/{name}"), 1))
        }
        _ => Ok(()),
    }
}

/// A folder for a copy of the configuration, deleted when dropped.
pub fn stage() -> io::Result<TempDir> {
    tempfile::Builder::new().prefix(STAGE).tempdir()
}

/// Deletes the copies that an app which was killed left in `folder`.
pub fn sweep(folder: &Path) {
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        let ours = entry.file_name().to_string_lossy().starts_with(STAGE)
            && entry.file_type().is_ok_and(|kind| kind.is_dir());
        // Another running app may be using a recent one.
        let age = entry.metadata().and_then(|folder| folder.modified());
        let old = age.is_ok_and(|at| at.elapsed().is_ok_and(|age| age > STAGE_AGE));
        if ours && old {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

/// A private copy of the user's configuration, deleted when dropped.
struct Stage {
    root: TempDir,
    outputs: bool,
    hooks: bool,
    cancel: Cancel,
}

impl Stage {
    /// Copies every folder that matters to `changed`, without that file.
    /// Nothing else depends on the outputs, which name secrets this app may
    /// not have, so they are left out unless one of them changes.
    ///
    /// The inner error is a file of the user that cannot be read, the outer one
    /// a copy that cannot be written.
    fn copy(
        root: io::Result<TempDir>,
        environment: &Environment,
        changed: Option<(&str, &str)>,
    ) -> Result<Result<Self, String>, String> {
        let unwritten = |error: io::Error| format!("The temporary folder cannot be used: {error}");
        let stage = Self {
            root: root.map_err(unwritten)?,
            outputs: changed.is_none_or(|(folder, _)| folder == OUTPUTS),
            hooks: changed.is_none_or(|(folder, _)| folder != OUTPUTS && folder != ALLOWLISTS),
            cancel: Cancel::default(),
        };
        for folder in FOLDERS {
            let copy = stage.root.path().join(folder.name);
            fs::create_dir(&copy).map_err(unwritten)?;
            if folder.name == OUTPUTS && !stage.outputs {
                continue;
            }
            let files = match yaml_files(&environment.user_config.join(folder.name)) {
                Ok(files) => files,
                Err(error) => return Ok(Err(format!("{}: {}", folder.name, describe(error)))),
            };
            for file in files {
                let name = file.file_name().unwrap_or_default();
                if changed.is_some_and(|changed| changed == (folder.name, &name.to_string_lossy()))
                {
                    continue;
                }
                // Deleted since the folder was read.
                if file.symlink_metadata().is_err() {
                    continue;
                }
                // Not `fs::copy`: a read-only copy is hard to delete on Windows.
                let contents = match read_bytes(&file) {
                    Ok(contents) => contents,
                    Err(reason) => {
                        let name = file_name(&file);
                        return Ok(Err(format!("{}/{name}: {reason}", folder.name)));
                    }
                };
                fs::write(copy.join(name), contents).map_err(unwritten)?;
            }
        }
        Ok(Ok(stage))
    }

    /// What `telltale` says about the copy; the outer error is a `telltale`
    /// that could not answer.
    fn verdict(&self, cli: &Cli, environment: &Environment) -> Result<Result<(), String>, String> {
        let config = self.ask(cli, environment, &["config", "validate"])?;
        // `config validate` reads the hooks section but not what its values
        // mean, and a hook that cannot load its rules may block every call.
        let hooks = if self.hooks && (config.code == 0 || config.reason.contains(PRIVATE_PATH)) {
            Some(self.ask(cli, environment, &["hooks", "check"])?)
        } else {
            None
        };
        match (config.code, hooks) {
            (0, None) => Ok(Ok(())),
            (0, Some(hooks)) => match hooks.code {
                // Without hooks there is nothing to check.
                0 | 2 | 64 => Ok(Ok(())),
                1 => Ok(Err(hooks.reason)),
                _ => Err(hooks.reason),
            },
            (1, hooks) => {
                let file = hooks.and_then(|hooks| named_file(&hooks.reason));
                Ok(Err(match file {
                    Some(file) => config.reason.replacen(PRIVATE_PATH, &file, 1),
                    None => config.reason,
                }))
            }
            _ => Err(config.reason),
        }
    }

    fn ask(
        &self,
        cli: &Cli,
        environment: &Environment,
        command: &[&str],
    ) -> Result<Answer, String> {
        let mut args: Vec<OsString> = command.iter().map(Into::into).collect();
        // Telltale skips a default root only when nothing at all is there.
        let system = environment
            .system_config
            .as_deref()
            .filter(|root| root.symlink_metadata().is_ok());
        for root in system.into_iter().chain([self.root.path()]) {
            args.push("--config-dir".into());
            args.push(root.into());
        }
        let mut command = cli.command(args);
        if self.outputs {
            for file in yaml_files(&self.root.path().join(OUTPUTS)).map_err(describe)? {
                let text = fs::read_to_string(file).unwrap_or_default();
                // The scanner may run with variables this app does not have.
                command.envs(
                    unset_variables(&text)
                        .into_iter()
                        .map(|name| (name, "unset")),
                );
            }
        }
        let output = cli
            .finish(command, &self.cancel, Some(ANSWER))
            .map_err(describe)?;
        let here = format!(
            "{}{}",
            self.root.path().display(),
            std::path::MAIN_SEPARATOR
        );
        let Some(code) = output.code else {
            return Err("Telltale was stopped".into());
        };
        let reason = reason(&output.stderr).replace(&here, "");
        if code != 0 && reason.is_empty() {
            return Err(format!("Telltale stopped with status {code}"));
        }
        Ok(Answer { code, reason })
    }
}

struct Answer {
    code: i32,
    /// Why it failed, in one line.
    reason: String,
}

/// What `config validate` prints in place of a path.
const PRIVATE_PATH: &str = "<path>";

fn reason(stderr: &str) -> String {
    let lines = || {
        stderr
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
    };
    let line = lines()
        .find_map(|line| line.strip_prefix("caused by: "))
        .or_else(|| lines().next())
        .unwrap_or_default();
    ["error: ", "config: "]
        .iter()
        .find_map(|prefix| line.strip_prefix(prefix))
        .unwrap_or(line)
        .to_owned()
}

/// The one configuration file a reason names, as `folder/name`.
pub fn named_file(reason: &str) -> Option<String> {
    let start = FOLDERS.iter().find_map(|folder| {
        let start = reason.find(folder.name)?;
        let after = reason[start + folder.name.len()..].chars().next();
        (after == Some(std::path::MAIN_SEPARATOR)).then_some(start)
    })?;
    let rest = &reason[start..];
    let end = [".yaml", ".yml"]
        .iter()
        .filter_map(|extension| Some(rest.find(extension)? + extension.len()))
        .min()?;
    Some(rest[..end].to_owned())
}

/// Environment variables an outputs file reads (`{env: NAME}`) that this app
/// does not have.
pub fn unset_variables(outputs: &str) -> Vec<String> {
    fn collect(value: &Value, names: &mut Vec<String>) {
        match value {
            Value::Mapping(mapping) => {
                if let (1, Some(Value::String(name))) = (mapping.len(), mapping.get("env")) {
                    names.push(name.clone());
                }
                mapping.values().for_each(|value| collect(value, names));
            }
            Value::Sequence(values) => values.iter().for_each(|value| collect(value, names)),
            _ => {}
        }
    }
    let mut names = Vec::new();
    collect(
        &serde_yaml::from_str(outputs).unwrap_or_default(),
        &mut names,
    );
    names.retain(|name| {
        !name.is_empty()
            && !name.contains(['=', '\0'])
            && std::env::var_os(name).is_none_or(|value| value.is_empty())
    });
    names
}

fn create_private_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)
}

/// Replaces `path` in one step, keeping its permissions. A new file is
/// readable only by the user.
fn replace(path: &Path, contents: &str) -> io::Result<()> {
    let permissions = fs::metadata(path).ok().map(|file| file.permissions());
    // Replacing a file needs no right to write to it, so ask.
    if permissions.as_ref().is_some_and(fs::Permissions::readonly) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let directory = path.parent().unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    file.write_all(contents.as_bytes())?;
    if let Some(permissions) = permissions {
        file.as_file().set_permissions(permissions)?;
    }
    file.as_file().sync_all()?;
    file.persist(path)?;
    Ok(())
}

fn describe(error: impl Into<io::Error>) -> String {
    let error = error.into();
    match error.kind() {
        io::ErrorKind::NotFound => "The file or folder is no longer there.".into(),
        io::ErrorKind::PermissionDenied => "This file cannot be changed by your account.".into(),
        _ => error.to_string(),
    }
}

/// Sets `a.b.c` in a YAML document, or removes it and the sections it leaves
/// empty for `None`.
pub fn set_path(document: &mut Mapping, path: &str, value: Option<Value>) {
    let (first, rest) = match path.split_once('.') {
        Some((first, rest)) => (first, Some(rest)),
        None => (path, None),
    };
    let key = Value::from(first);
    match (rest, value) {
        (None, Some(value)) => {
            document.insert(key, value);
        }
        (None, None) => {
            document.remove(&key);
        }
        (Some(rest), value) => {
            if value.is_none() && !document.contains_key(&key) {
                return;
            }
            let section = document
                .entry(key.clone())
                .or_insert_with(|| Value::Mapping(Mapping::new()));
            if !section.is_mapping() {
                *section = Value::Mapping(Mapping::new());
            }
            if let Value::Mapping(section) = section {
                set_path(section, rest, value);
                if section.is_empty() {
                    document.remove(&key);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn environment(root: &Path) -> Environment {
        Environment {
            log_path: root.join("events.jsonl"),
            system_config: None,
            user_config: root.join("telltale"),
        }
    }

    #[test]
    fn set_path_creates_and_prunes_sections() {
        let mut document = Mapping::new();
        set_path(
            &mut document,
            "hooks.thresholds.action_ask",
            Some(40.into()),
        );
        set_path(&mut document, "hooks.mode", Some("enforce".into()));
        assert_eq!(
            serde_yaml::to_string(&document).unwrap(),
            "hooks:\n  thresholds:\n    action_ask: 40\n  mode: enforce\n"
        );
        set_path(&mut document, "hooks.thresholds.action_ask", None);
        set_path(&mut document, "hooks.mode", None);
        set_path(&mut document, "absent.key", None);
        assert!(document.is_empty());
    }

    /// Refuses files with REFUSED in them; see the script.
    #[cfg(unix)]
    fn fake() -> Cli {
        Cli::new(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fake-telltale"))
    }

    fn put(environment: &Environment, path: &str, contents: &str) -> PathBuf {
        let path = environment.user_config.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, contents).unwrap();
        path
    }

    #[cfg(unix)]
    #[test]
    fn a_rejected_change_leaves_the_file_alone() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let environment = environment(root.path());
        let save = |contents| {
            save(
                &fake(),
                &environment,
                "settings.d",
                "a.yaml",
                Some(contents),
            )
        };
        save("version: 1\n").unwrap();
        for refused in ["REFUSED", "NO_HOOK"] {
            let reason = save(refused).unwrap_err();
            assert!(
                reason.starts_with("invalid file settings.d/a.yaml:"),
                "{reason}"
            );
        }
        let path = environment.user_config.join("settings.d/a.yaml");
        assert_eq!(read(&path).unwrap(), "version: 1\n");
        for path in [
            path.as_path(),
            path.parent().unwrap(),
            &environment.user_config,
        ] {
            assert_eq!(fs::metadata(path).unwrap().permissions().mode() & 0o077, 0);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_broken_file_does_not_hide_what_is_wrong_with_another() {
        let root = tempfile::tempdir().unwrap();
        let environment = environment(root.path());
        put(&environment, "settings.d/a.yaml", "REFUSED: old\n");
        let save = |contents| {
            save(
                &fake(),
                &environment,
                "settings.d",
                "b.yaml",
                Some(contents),
            )
        };
        let reason = save("REFUSED: new\n").unwrap_err();
        assert!(
            reason.contains("settings.d/b.yaml: REFUSED: new"),
            "{reason}"
        );
        assert!(!environment.user_config.join("settings.d/b.yaml").exists());
        save("version: 1\n").unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_telltale_that_cannot_answer_approves_nothing() {
        let root = tempfile::tempdir().unwrap();
        let environment = environment(root.path());
        for program in ["/usr/bin/false", "/no/such/telltale"] {
            let cli = Cli::new(program);
            assert!(save(&cli, &environment, "settings.d", "a.yaml", Some("a: 1")).is_err());
        }
        assert!(list(&environment).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn two_broken_files_can_be_repaired_one_by_one() {
        let root = tempfile::tempdir().unwrap();
        let environment = environment(root.path());
        let save = |name, contents| save(&fake(), &environment, "rules.d", name, contents);
        put(&environment, "rules.d/a.yaml", "REFUSED a");
        put(&environment, "rules.d/b.yaml", "REFUSED b");
        assert!(
            check(&fake(), &environment, &Cancel::default())
                .unwrap()
                .is_some()
        );
        assert!(save("a.yaml", Some("REFUSED again")).is_err());
        save("b.yaml", Some("fine")).unwrap();
        save("a.yaml", None).unwrap();
        assert_eq!(check(&fake(), &environment, &Cancel::default()), Ok(None));
        assert!(save("b.yaml", Some("REFUSED b")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_file_changed_by_someone_else_is_not_overwritten() {
        let root = tempfile::tempdir().unwrap();
        let environment = environment(root.path());
        let save = |opened, contents| {
            save_over(&fake(), &environment, "rules.d", "a.yaml", opened, contents)
        };
        save(None, Some("mine")).unwrap();
        assert_eq!(save(None, Some("new")), Err(Rejection::Changed));
        let path = put(&environment, "rules.d/a.yaml", "theirs");
        assert_eq!(save(Some("mine"), Some("mine 2")), Err(Rejection::Changed));
        assert_eq!(save(Some("mine"), None), Err(Rejection::Changed));
        assert_eq!(read(&path).unwrap(), "theirs");
        save(Some("theirs"), None).unwrap();
        assert_eq!(save(Some("theirs"), Some("back")), Err(Rejection::Changed));
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_change_waits_for_another_process() {
        let root = tempfile::tempdir().unwrap();
        let environment = environment(root.path());
        fs::create_dir_all(&environment.user_config).unwrap();
        // As another process would hold it: opened on its own.
        let other = fs::File::create(environment.user_config.join(LOCK)).unwrap();
        other.lock().unwrap();
        std::thread::scope(|scope| {
            let change = scope.spawn(|| {
                update_managed(&fake(), &environment, "settings.d", |document| {
                    set_path(document, "a", Some(1.into()));
                })
            });
            std::thread::sleep(std::time::Duration::from_millis(200));
            assert!(!change.is_finished());
            other.unlock().unwrap();
            change.join().unwrap().unwrap();
        });
    }

    #[cfg(unix)]
    #[test]
    fn links_are_followed_and_kept() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let environment = environment(root.path());
        let dotfiles = root.path().join("dotfiles");
        fs::create_dir_all(&dotfiles).unwrap();
        fs::write(dotfiles.join("a.yaml"), "old").unwrap();
        fs::create_dir_all(&environment.user_config).unwrap();
        symlink(&dotfiles, environment.user_config.join("rules.d")).unwrap();
        let settings = environment.user_config.join("settings.d");
        fs::create_dir_all(&settings).unwrap();
        symlink(dotfiles.join("a.yaml"), settings.join("a.yaml")).unwrap();
        assert_eq!(list(&environment).len(), 2);
        save(&fake(), &environment, "settings.d", "a.yaml", Some("new")).unwrap();
        assert_eq!(fs::read_to_string(dotfiles.join("a.yaml")).unwrap(), "new");
        save(&fake(), &environment, "settings.d", "a.yaml", None).unwrap();
        assert!(dotfiles.join("a.yaml").exists());
    }

    #[cfg(unix)]
    #[test]
    fn what_a_scan_would_refuse_to_load_is_not_skipped() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let environment = environment(root.path());
        let save = || save(&fake(), &environment, "rules.d", "a.yaml", Some("fine"));
        put(&environment, "settings.d/b.yaml/inside", "");
        assert!(save().unwrap_err().starts_with("settings.d/b.yaml: "));
        fs::remove_dir_all(environment.user_config.join("settings.d")).unwrap();
        symlink("nowhere", environment.user_config.join("settings.d")).unwrap();
        assert!(save().unwrap_err().starts_with("settings.d: "));
        fs::remove_file(environment.user_config.join("settings.d")).unwrap();
        save().unwrap();
        // A link to nothing is shown, so it can be deleted.
        symlink("nowhere", environment.user_config.join("rules.d/c.yaml")).unwrap();
        assert!(save().is_err());
        super::save(&fake(), &environment, "rules.d", "c.yaml", None).unwrap();
        save().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_read_only_file_stays_as_it_is() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let environment = environment(root.path());
        let path = put(&environment, "rules.d/a.yaml", "old");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
        assert!(save(&fake(), &environment, "rules.d", "a.yaml", Some("new")).is_err());
        assert_eq!(read(&path).unwrap(), "old");
    }

    #[cfg(unix)]
    #[test]
    fn the_apps_own_file_is_written_only_for_a_change() {
        let root = tempfile::tempdir().unwrap();
        let environment = environment(root.path());
        let update = |value: Option<Value>| {
            update_managed(&fake(), &environment, "settings.d", |document| {
                set_path(document, "hooks.mode", value);
            })
        };
        let path = environment.user_config.join("settings.d").join(MANAGED);
        update(None).unwrap();
        assert!(!path.exists());
        put(
            &environment,
            &format!("settings.d/{MANAGED}"),
            "# only a note\n",
        );
        update(Some("observe".into())).unwrap();
        let text = read(&path).unwrap();
        assert!(
            text.ends_with("version: 1\nhooks:\n  mode: observe\n"),
            "{text}"
        );
    }

    /// Only the user's own files are a configuration that does not load.
    #[test]
    fn a_copy_that_cannot_be_made_refuses_nothing() {
        let root = tempfile::tempdir().unwrap();
        let environment = environment(root.path());
        // A folder with the name of a file cannot be read.
        fs::create_dir_all(environment.user_config.join("rules.d/a.yaml")).unwrap();
        let folder = tempfile::tempdir().unwrap();
        let copy = |parent: &Path| {
            let root = tempfile::Builder::new().tempdir_in(parent);
            Stage::copy(root, &environment, None)
        };
        assert!(copy(&folder.path().join("gone")).is_err());
        let reason = copy(folder.path()).unwrap().err().unwrap();
        assert!(reason.starts_with("rules.d/a.yaml: "), "{reason}");
    }

    #[cfg(unix)]
    #[test]
    fn a_newer_check_ends_the_older_one() {
        use crate::app::testing::script;
        let root = tempfile::tempdir().unwrap();
        let program = root.path().join("program");
        script(&program, "#!/bin/sh\nexec sleep 60\n");
        let started = std::time::Instant::now();
        let mut app = crate::app::testing::app(root.path(), program.to_str());
        crate::events::check_config(&mut app);
        let first = app.events.checking.clone();
        crate::events::check_config(&mut app);
        assert!(first.is_cancelled() && !app.events.checking.is_cancelled());
        assert!(check(&Cli::new(program), &environment(root.path()), &first).is_err());
        assert!(started.elapsed().as_secs() < 5);
    }

    #[cfg(unix)]
    #[test]
    fn a_telltale_that_never_stops_printing_ends_the_check() {
        use crate::app::testing::script;
        let root = tempfile::tempdir().unwrap();
        let program = root.path().join("program");
        script(&program, "#!/bin/sh\nexec yes 'more and more'\n");
        let reason = check(
            &Cli::new(program),
            &environment(root.path()),
            &Cancel::default(),
        )
        .unwrap_err();
        assert!(reason.contains("too much output"), "{reason}");
    }

    #[cfg(unix)]
    #[test]
    fn a_change_made_during_the_check_is_not_overwritten() {
        use crate::app::testing::script;
        let root = tempfile::tempdir().unwrap();
        let environment = environment(root.path());
        let path = put(
            &environment,
            &format!("settings.d/{MANAGED}"),
            "version: 1\n",
        );
        let program = root.path().join("program");
        let text = format!("#!/bin/sh\necho 'theirs: 1' > '{}'\n", path.display());
        script(&program, &text);
        let result = update_managed(&Cli::new(program), &environment, "settings.d", |document| {
            set_path(document, "hooks.mode", Some("observe".into()));
        });
        let reason = result.unwrap_err();
        assert!(reason.contains("just changed"), "{reason}");
        assert_eq!(read(&path).unwrap(), "theirs: 1\n");
    }

    #[cfg(unix)]
    #[test]
    fn only_old_copies_of_the_configuration_are_swept() {
        let root = tempfile::tempdir().unwrap();
        let make = |name: &str, hours: u64| {
            let path = root.path().join(name);
            fs::create_dir(&path).unwrap();
            fs::write(path.join("a.yaml"), "x").unwrap();
            let then = std::time::SystemTime::now() - Duration::from_secs(hours * 3600);
            fs::File::open(&path).unwrap().set_modified(then).unwrap();
            path
        };
        let old = make("telltale-gui-stage-old", 2);
        let kept = [make("telltale-gui-stage-new", 0), make("other", 2)];
        let link = root.path().join("telltale-gui-stage-link");
        std::os::unix::fs::symlink(&kept[1], &link).unwrap();
        sweep(root.path());
        assert!(!old.exists());
        assert!(link.is_symlink() && kept.iter().all(|path| path.join("a.yaml").exists()));
    }

    #[test]
    fn a_name_cannot_leave_its_folder() {
        let root = tempfile::tempdir().unwrap();
        let environment = environment(root.path());
        let refused = |folder, name| {
            let result = save(&Cli::new("x"), &environment, folder, name, Some(""));
            result.is_err_and(|reason| reason.starts_with("Use a file name"))
        };
        for name in [
            "../a.yaml",
            "/tmp/a.yaml",
            "a.yaml/",
            "a.txt",
            "",
            "a:b.yaml",
            "a\n.yaml",
        ] {
            assert!(refused("settings.d", name), "{name:?}");
        }
        assert!(refused("secrets", "a.yaml"));
    }

    #[test]
    fn a_file_too_large_or_not_text_is_not_opened() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("a.yaml");
        fs::write(&path, vec![b'a'; MAX_FILE_BYTES as usize]).unwrap();
        assert!(read(&path).is_ok());
        fs::write(&path, vec![b'a'; MAX_FILE_BYTES as usize + 1]).unwrap();
        assert!(read(&path).unwrap_err().contains("too large"));
        fs::write(&path, [0xff, 0xfe]).unwrap();
        assert!(read(&path).unwrap_err().contains("not text"));
        assert!(read(root.path()).is_err());
    }

    #[test]
    fn variables_the_app_lacks_are_found_wherever_a_secret_can_be() {
        let outputs =
            "sinks:\n  - token: {env: TELLTALE_GUI_NO_SUCH}\n    path: {env: PATH}\n  - env: a=b\n";
        assert_eq!(unset_variables(outputs), ["TELLTALE_GUI_NO_SUCH"]);
        assert!(unset_variables(": not yaml [").is_empty());
    }

    /// Run with `TELLTALE_BIN=/path/to/telltale cargo test -- --ignored`.
    #[test]
    #[ignore = "needs a telltale executable"]
    fn the_real_telltale_agrees() {
        let cli = Cli::new(std::env::var_os("TELLTALE_BIN").expect("TELLTALE_BIN"));
        for folder in FOLDERS {
            let root = tempfile::tempdir().unwrap();
            let environment = environment(root.path());
            let saved = save(
                &cli,
                &environment,
                folder.name,
                "a.yaml",
                Some(folder.template),
            );
            assert_eq!(saved, Ok(()), "{}", folder.name);
        }
        let root = tempfile::tempdir().unwrap();
        let environment = environment(root.path());
        let save = |folder, name, contents| save(&cli, &environment, folder, name, Some(contents));
        // Only `hooks check` knows that asking above denying makes no sense.
        let hooks = "version: 1\nhooks:\n  thresholds:\n    action_ask: 90\n    action_deny: 10\n";
        let reason = save("settings.d", "a.yaml", hooks).unwrap_err();
        assert!(reason.contains("action_ask"), "{reason}");
        // On Windows some reasons have the system's separator.
        let names = |reason: &str, file| reason.replace('\\', "/").contains(file);
        let path = put(&environment, "settings.d/a.yaml", hooks);
        let refusal = check(&cli, &environment, &Cancel::default()).unwrap();
        assert!(refusal.unwrap().only_hooks);
        fs::remove_file(path).unwrap();
        let reason = save("settings.d", "a.yaml", "version: 1\nnope: 1\n").unwrap_err();
        assert!(
            names(&reason, "settings.d/a.yaml") && reason.contains("nope"),
            "{reason}"
        );
        // The variable is the scanner's to have.
        let output = "version: 1\nsinks:\n  - name: s\n    type: splunk_hec\n    endpoint: https://splunk.invalid:8088\n    token: {env: TELLTALE_GUI_NO_SUCH}\n";
        save("outputs.d", "a.yaml", output).unwrap();
        assert_eq!(check(&cli, &environment, &Cancel::default()), Ok(None));
        // A secret file only the scanner can read does not block other files.
        let output = output.replace("{env: TELLTALE_GUI_NO_SUCH}", "{file: /no/such}");
        assert!(save("outputs.d", "a.yaml", &output).is_err());
        fs::write(environment.user_config.join("outputs.d/a.yaml"), &output).unwrap();
        save("settings.d", "a.yaml", "version: 1\n").unwrap();
        assert!(
            check(&cli, &environment, &Cancel::default())
                .unwrap()
                .is_some()
        );
        put(&environment, "outputs.d/a.yaml", "version: 1\nsinks: []\n");
        put(&environment, "outputs.d/b.yaml", "version: 1\nsinks: no\n");
        let reason = check(&cli, &environment, &Cancel::default())
            .unwrap()
            .unwrap()
            .reason;
        assert!(names(&reason, "outputs.d/b.yaml"), "{reason}");
    }
}
