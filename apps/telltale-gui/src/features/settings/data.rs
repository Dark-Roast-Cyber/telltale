//! What `telltale` says about its settings and outputs, joined with the files
//! that set them. Everything here blocks: call it from a job.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::Value;
use telltale_schema::event::path_hash;

use crate::cli::{Cancel, Cli, Output};
use crate::config::{self, MANAGED};
use crate::environment::Environment;

const FOLDER: &str = "settings.d";
const CLEAR_ERROR: &str =
    "Another settings file sets this, and Telltale cannot clear it from here.";

/// `telltale config show`.
#[derive(Debug, Deserialize)]
pub struct Shown {
    pub settings: BTreeMap<String, ShownSetting>,
}

#[derive(Debug, Deserialize)]
pub struct ShownSetting {
    #[serde(default)]
    pub value: Value,
    #[serde(default)]
    pub default: Value,
    #[serde(default)]
    pub origin: String,
    /// The winning file's path hash, or the variable's name.
    #[serde(default)]
    pub source: Option<String>,
}

/// One `settings.d` file, in the order Telltale reads them.
#[derive(Debug)]
pub struct SettingsFile {
    pub name: String,
    /// In the user's root, which is read after the machine-wide one.
    pub user: bool,
    pub hash: String,
    pub document: Value,
}

impl SettingsFile {
    fn is_managed(&self) -> bool {
        self.user && self.name == MANAGED
    }

    /// Read after the app's own file, so it wins over it.
    fn is_later(&self) -> bool {
        self.user && self.name.as_str() > MANAGED
    }

    fn get(&self, key: &str) -> Option<&Value> {
        key.split('.')
            .try_fold(&self.document, |value, part| value.get(part))
            .filter(|value| !value.is_null())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Setting {
    pub value: Value,
    pub default: Value,
    /// What applies without the app's own file.
    pub base: Value,
    /// The app's own file sets it.
    pub own: bool,
    /// Why the app cannot change it.
    pub lock: Option<String>,
    /// The other file that sets it.
    pub from: Option<String>,
}

impl Setting {
    pub fn is_changed(&self) -> bool {
        self.value != self.default
    }

    /// Whether the default can be brought back from here.
    pub fn can_reset(&self) -> bool {
        self.lock.is_none() && self.is_changed() && (!self.default.is_null() || self.base.is_null())
    }
}

pub type Settings = BTreeMap<String, Setting>;

pub fn load(cli: &Cli, environment: &Environment) -> Result<Settings, String> {
    let shown: Shown = run(cli, ["config", "show"])?.json()?;
    let variable = |name: &str| std::env::var(name).ok();
    Ok(join(shown, &files(environment), &variable))
}

fn run<const N: usize>(cli: &Cli, args: [&str; N]) -> Result<Output, String> {
    cli.run(args, &Cancel::default())
        .map_err(|error| error.to_string())
}

fn files(environment: &Environment) -> Vec<SettingsFile> {
    config::list(environment)
        .into_iter()
        .filter(|file| file.folder == FOLDER)
        .map(|file| SettingsFile {
            name: file.name(),
            user: file.editable,
            hash: path_hash(&file.path),
            document: config::read(&file.path)
                .ok()
                .and_then(|text| serde_yaml::from_str(&text).ok())
                .unwrap_or_default(),
        })
        .collect()
}

pub fn join(
    shown: Shown,
    files: &[SettingsFile],
    variable: &dyn Fn(&str) -> Option<String>,
) -> Settings {
    shown
        .settings
        .into_iter()
        .map(|(key, shown)| {
            let setting = join_one(&key, shown, files, variable);
            (key, setting)
        })
        .collect()
}

fn join_one(
    key: &str,
    shown: ShownSetting,
    files: &[SettingsFile],
    variable: &dyn Fn(&str) -> Option<String>,
) -> Setting {
    let source = shown.source.as_deref().unwrap_or_default();
    let mut value = shown.value;
    let (mut lock, mut from) = (None, None);
    match shown.origin.as_str() {
        "default" => {}
        "settings_file" => match files.iter().find(|file| file.hash == source) {
            Some(file) => {
                // A path is shown only as its hash; the file has the path.
                if is_hash(&value) {
                    value = file.get(key).cloned().unwrap_or(value);
                }
                if file.is_later() {
                    lock = Some(format!("Set in {}, which is read last", file.name));
                } else if !file.is_managed() {
                    from = Some(file.name.clone());
                }
            }
            None => from = Some("another file".into()),
        },
        _ => {
            if is_hash(&value) {
                value = variable(source).map_or(value, Value::from);
            }
            lock = Some(format!("Set by {source}"));
        }
    }
    let base = files
        .iter()
        .rev()
        .filter(|file| !file.is_managed())
        .find_map(|file| file.get(key))
        .unwrap_or(&shown.default);
    Setting {
        value,
        base: base.clone(),
        default: shown.default,
        own: files
            .iter()
            .any(|file| file.is_managed() && file.get(key).is_some()),
        lock,
        from,
    }
}

fn is_hash(value: &Value) -> bool {
    value
        .as_str()
        .is_some_and(|text| text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// Saves one setting to the app's own file, or takes it out of that file when
/// `value` is what applies without it.
pub fn save(
    cli: &Cli,
    environment: &Environment,
    key: &str,
    value: &Value,
    base: &Value,
) -> Result<(), String> {
    if value.is_null() && !base.is_null() {
        return Err(CLEAR_ERROR.into());
    }
    let value = if value == base {
        None
    } else {
        Some(serde_yaml::to_value(value).map_err(|error| error.to_string())?)
    };
    config::update_managed(cli, environment, FOLDER, |document| {
        config::set_path(document, key, value);
    })
    .map_err(|error| plain(&error))
}

/// Telltale's own message without the parts that only name the staged file.
pub fn plain(error: &str) -> String {
    let mut text = error.replace(&format!(" (settings file {MANAGED})"), "");
    for prefix in ["config: ", "invalid config: ", "invalid settings file "] {
        if let Some(rest) = text.strip_prefix(prefix) {
            text = rest.to_owned();
        }
    }
    if let Some(rest) = text.strip_prefix("<path>: ") {
        text = rest.to_owned();
    }
    if let Some((message, place)) = text.rsplit_once(" at line ")
        && place
            .chars()
            .all(|c| c.is_ascii_digit() || " column".contains(c))
    {
        text = message.to_owned();
    }
    // A setting's key keeps its spelling.
    let first_word = text.split_whitespace().next().unwrap_or_default();
    if first_word.contains(['.', '_']) {
        return text;
    }
    let mut letters = text.chars();
    letters
        .next()
        .map(|first| first.to_uppercase().chain(letters).collect())
        .unwrap_or_default()
}

/// The `outputs` part of `telltale config validate`.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct Outputs {
    #[serde(default)]
    pub sinks: Vec<Sink>,
    #[serde(default)]
    pub delivery: Delivery,
    #[serde(default)]
    pub warnings: Vec<String>,
    /// The queue on disk for events a server has not taken yet.
    #[serde(skip)]
    pub queue: Option<Queue>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Sink {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct Delivery {
    #[serde(default)]
    pub posture: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Queue {
    pub path: String,
    /// By sink; empty until the queue exists.
    pub sinks: BTreeMap<String, SinkQueue>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
pub struct SinkQueue {
    #[serde(default)]
    pub pending_depth: u64,
    #[serde(default)]
    pub dead_count: u64,
    #[serde(default)]
    pub last_error: Option<QueueError>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct QueueError {
    pub class: String,
    #[serde(default)]
    pub status: Option<u16>,
}

pub fn load_outputs(cli: &Cli, environment: &Environment) -> Result<Outputs, String> {
    #[derive(Deserialize)]
    struct Report {
        outputs: Outputs,
    }
    let report: Report = run(cli, ["config", "validate"])?.json()?;
    let mut outputs = report.outputs;
    let documents = config::list(environment)
        .into_iter()
        .filter(|file| file.folder == "outputs.d")
        .filter_map(|file| serde_yaml::from_str::<Value>(&config::read(&file.path).ok()?).ok());
    if let Some(path) = outbox_path(documents) {
        let status = run(cli, ["status", "--outbox-path", &path]);
        let sinks = status.map(|output| queues(&output.stdout));
        outputs.queue = Some(Queue {
            sinks: sinks.unwrap_or_default(),
            path,
        });
    }
    Ok(outputs)
}

/// The last file with a `delivery` section decides, as in Telltale.
pub fn outbox_path(documents: impl Iterator<Item = Value>) -> Option<String> {
    let delivery = documents
        .filter_map(|document| document.get("delivery").cloned())
        .filter(|delivery| !delivery.is_null())
        .last()?;
    if delivery.get("policy")? != "durable" {
        return None;
    }
    Some(delivery.get("outbox_path")?.as_str()?.to_owned())
}

fn queues(status: &str) -> BTreeMap<String, SinkQueue> {
    #[derive(Deserialize)]
    struct Status {
        durable_queue_health: Health,
    }
    #[derive(Deserialize)]
    struct Health {
        #[serde(default)]
        sinks: BTreeMap<String, SinkQueue>,
    }
    serde_json::from_str::<Status>(status)
        .map(|status| status.durable_queue_health.sinks)
        .unwrap_or_default()
}
