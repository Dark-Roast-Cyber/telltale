//! Operator configuration files. A change is validated by `telltale` in a
//! private copy first, so an invalid file never reaches a running scanner.

use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use serde_yaml::{Mapping, Value};

use crate::cli::{Cancel, Cli};
use crate::environment::Environment;

/// The file the app writes in `settings.d` and `overrides.d`. It sorts late,
/// so it wins over the user's earlier files.
pub const MANAGED: &str = "90-telltale-gui.yaml";
/// A larger file is listed but not opened.
pub const MAX_FILE_BYTES: u64 = 1024 * 1024;

static SAVING: Mutex<()> = Mutex::new(());

/// One kind of configuration, a `*.d` folder of a config root.
#[derive(Debug, PartialEq, Eq)]
pub struct Folder {
    pub name: &'static str,
    pub title: &'static str,
}

pub static FOLDERS: &[Folder] = &[
    Folder {
        name: "settings.d",
        title: "Settings",
    },
    Folder {
        name: "outputs.d",
        title: "Outputs",
    },
    Folder {
        name: "allowlists.d",
        title: "Allowlists",
    },
    Folder {
        name: "policies.d",
        title: "Policies",
    },
    Folder {
        name: "overrides.d",
        title: "Rule overrides",
    },
    Folder {
        name: "rules.d",
        title: "Custom rules",
    },
    Folder {
        name: "ui-rules.d",
        title: "Local rules",
    },
    Folder {
        name: "organization-rules.d",
        title: "Organization rules",
    },
    Folder {
        name: "rule-packages.d",
        title: "Rule packages",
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
/// them.
pub fn list(environment: &Environment) -> Vec<ConfigFile> {
    FOLDERS
        .iter()
        .flat_map(|folder| {
            let system = environment
                .system_config
                .as_deref()
                .map(|root| (root, false));
            system
                .into_iter()
                .chain([(environment.user_config.as_path(), true)])
                .flat_map(move |(root, editable)| {
                    yaml_files(&root.join(folder.name))
                        .into_iter()
                        .map(move |path| ConfigFile {
                            folder: folder.name,
                            path,
                            editable,
                        })
                })
        })
        .collect()
}

fn yaml_files(directory: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(directory)
        .into_iter()
        .flatten()
        .filter_map(|entry| Some(entry.ok()?.path()))
        .filter(|path| is_yaml(path) && path.is_file())
        .collect();
    files.sort();
    files
}

fn is_yaml(path: &Path) -> bool {
    path.extension()
        .is_some_and(|extension| extension == "yaml" || extension == "yml")
}

/// Reads one configuration file as text.
pub fn read(path: &Path) -> Result<String, String> {
    let size = fs::metadata(path).map_err(describe)?.len();
    if size > MAX_FILE_BYTES {
        return Err("This file is too large to open here.".into());
    }
    fs::read_to_string(path).map_err(describe)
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
    let _one_at_a_time = SAVING.lock().unwrap_or_else(PoisonError::into_inner);
    save_unlocked(cli, environment, folder, name, contents)
}

fn save_unlocked(
    cli: &Cli,
    environment: &Environment,
    folder: &str,
    name: &str,
    contents: Option<&str>,
) -> Result<(), String> {
    let plain = Path::new(name).file_name().is_some_and(|only| only == name);
    if !plain || !is_yaml(Path::new(name)) || !FOLDERS.iter().any(|known| known.name == folder) {
        return Err("Use a file name that ends in .yaml.".into());
    }
    validate(cli, environment, folder, name, contents)?;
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
    let _one_at_a_time = SAVING.lock().unwrap_or_else(PoisonError::into_inner);
    let path = environment.user_config.join(folder).join(MANAGED);
    let mut document = match fs::metadata(&path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Mapping::new(),
        _ => serde_yaml::from_str(&read(&path)?)
            .map_err(|_| format!("{folder}/{MANAGED} is not valid YAML. Fix or delete it."))?,
    };
    let before = document.clone();
    document
        .entry(Value::from("version"))
        .or_insert(Value::from(1));
    change(&mut document);
    if document == before {
        return Ok(());
    }
    let yaml = serde_yaml::to_string(&document).map_err(|error| error.to_string())?;
    let contents = format!("# Written by the Telltale app.\n{yaml}");
    save_unlocked(cli, environment, folder, MANAGED, Some(&contents))
}

/// Runs `telltale config validate` on a private copy of the user's
/// configuration that has the change.
fn validate(
    cli: &Cli,
    environment: &Environment,
    folder: &str,
    name: &str,
    contents: Option<&str>,
) -> Result<(), String> {
    let stage = tempfile::Builder::new()
        .prefix("telltale-gui-")
        .tempdir()
        .map_err(describe)?;
    for known in FOLDERS {
        let directory = stage.path().join(known.name);
        fs::create_dir(&directory).map_err(describe)?;
        for file in yaml_files(&environment.user_config.join(known.name)) {
            let copy = directory.join(file.file_name().unwrap_or_default());
            fs::copy(&file, copy).map_err(describe)?;
        }
    }
    let changed = stage.path().join(folder).join(name);
    match contents {
        Some(contents) => fs::write(&changed, contents).map_err(describe)?,
        None => fs::remove_file(&changed).map_err(describe)?,
    }
    let mut args: Vec<OsString> = vec!["config".into(), "validate".into()];
    let system = environment
        .system_config
        .as_deref()
        .filter(|root| root.is_dir());
    for root in system.into_iter().chain([stage.path()]) {
        args.push("--config-dir".into());
        args.push(root.as_os_str().to_owned());
    }
    cli.run(&args, &Cancel::default())
        .map_err(describe)?
        .text()?;
    if folder == "settings.d" {
        check_hooks(cli, &args[2..])?;
    }
    Ok(())
}

/// `telltale config validate` passes combinations of hook settings that the
/// hook itself refuses, and an enforcing hook then denies every call. A
/// `telltale` without hooks has nothing to check.
fn check_hooks(cli: &Cli, roots: &[OsString]) -> Result<(), String> {
    let args = ["hooks".into(), "check".into()]
        .into_iter()
        .chain(roots.iter().cloned());
    let output = cli.run(args, &Cancel::default()).map_err(describe)?;
    if output.code != Some(1) {
        return Ok(());
    }
    output.text().map(drop).map_err(|reason| {
        let reason = reason.strip_prefix("config: ").unwrap_or(&reason);
        let reason = reason.strip_prefix("invalid config: ").unwrap_or(reason);
        reason.to_owned()
    })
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
    let directory = path.parent().unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    file.write_all(contents.as_bytes())?;
    if let Ok(metadata) = fs::metadata(path) {
        file.as_file().set_permissions(metadata.permissions())?;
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
        io::ErrorKind::InvalidData => "This file is not text.".into(),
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
            state_path: root.join("state.json"),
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

    /// A stand-in for `telltale` that ends with `code`.
    fn ends_with(root: &Path, code: u8) -> Cli {
        if cfg!(windows) {
            let script = root.join(format!("ends-with-{code}.cmd"));
            fs::write(&script, format!("@exit /b {code}\r\n")).unwrap();
            Cli::new(script)
        } else {
            Cli::new(["/usr/bin/true", "/usr/bin/false"][usize::from(code)])
        }
    }

    #[test]
    fn a_rejected_change_leaves_the_file_alone() {
        let root = tempfile::tempdir().unwrap();
        let environment = environment(root.path());
        save(
            &ends_with(root.path(), 0),
            &environment,
            "settings.d",
            "a.yaml",
            Some("version: 1\n"),
        )
        .unwrap();
        let rejected = save(
            &ends_with(root.path(), 1),
            &environment,
            "settings.d",
            "a.yaml",
            Some("bad"),
        );
        assert!(rejected.is_err());
        let path = environment.user_config.join("settings.d/a.yaml");
        assert_eq!(read(&path).unwrap(), "version: 1\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(path).unwrap().permissions().mode() & 0o077, 0);
        }
    }

    #[cfg(unix)]
    #[test]
    fn settings_that_only_the_hooks_refuse_are_not_saved() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let environment = environment(root.path());
        let program = root.path().join("program");
        let save_with = |hooks_status: u8| {
            let script = format!(
                "#!/bin/sh\n[ \"$1\" = hooks ] && {{ echo 'config: no' >&2; exit {hooks_status}; }}\nexit 0\n"
            );
            fs::write(&program, script).unwrap();
            fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
            let (cli, text) = (Cli::new(&program), Some("version: 1\n"));
            save(&cli, &environment, "settings.d", "a.yaml", text)
        };
        assert_eq!(save_with(1), Err("no".into()));
        assert!(!environment.user_config.join("settings.d/a.yaml").exists());
        // Status 2: this telltale has no hooks.
        assert_eq!(save_with(2), Ok(()));
    }

    #[test]
    fn a_name_cannot_leave_its_folder() {
        let root = tempfile::tempdir().unwrap();
        let environment = environment(root.path());
        for name in ["../a.yaml", "/tmp/a.yaml", "a.txt", ""] {
            assert!(save(&Cli::new("x"), &environment, "settings.d", name, Some("")).is_err());
        }
        assert!(save(&Cli::new("x"), &environment, "secrets", "a.yaml", Some("")).is_err());
    }
}
