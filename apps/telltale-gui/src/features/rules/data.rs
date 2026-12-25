//! The rules as `telltale` loads them, what the user's files change about
//! them, and the app's own changes. Blocking: call it from a job.

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::fs;
use std::path::Path;

use serde::Deserialize;
use serde_yaml::{Mapping, Value};

use crate::cli::{Cancel, Cli, Output};
use crate::config::{self, ConfigFile, MANAGED};
use crate::environment::Environment;
use crate::events::{Severity, inert, inert_line};

const OVERRIDES: &str = "overrides.d";
const POLICIES: &str = "policies.d";
const SETTINGS: &str = "settings.d";
/// Folders whose files define rules of the user's own.
const LOCAL_RULES: [&str; 3] = ["organization-rules.d", "rules.d", "ui-rules.d"];
const PACKAGES: &str = "rule-packages.d";
const COMMUNITY_PACKAGE: &str = "telltale.community";
const COMMUNITY_SETTING: &str = "rules.community";
/// An override needs a reason; `telltale rules show` prints it.
const REASON: &str = "Set in the Telltale app";

const MAX_PROSE: usize = 4_000;

/// The two things an override can set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Setting {
    pub enabled: bool,
    pub score: u64,
}

/// A change to some of a [`Setting`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Edit {
    pub enabled: Option<bool>,
    pub score: Option<u64>,
}

impl Edit {
    pub fn on(self, setting: Setting) -> Setting {
        Setting {
            enabled: self.enabled.unwrap_or(setting.enabled),
            score: self.score.unwrap_or(setting.score),
        }
    }

    /// Adds a later edit, which wins.
    pub fn then(&mut self, later: Self) {
        self.enabled = later.enabled.or(self.enabled);
        self.score = later.score.or(self.score);
    }
}

/// Changes to save together.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Edits {
    pub rules: BTreeMap<String, Edit>,
    pub community: Option<bool>,
}

impl Edits {
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty() && self.community.is_none()
    }

    pub fn then(&mut self, later: Self) {
        for (id, edit) in later.rules {
            self.rules.entry(id).or_default().then(edit);
        }
        self.community = later.community.or(self.community);
    }

    pub fn rule(&self, id: &str) -> Edit {
        self.rules.get(id).copied().unwrap_or_default()
    }
}

/// One entry of `telltale rules catalog`.
#[derive(Clone, Debug, Deserialize)]
pub struct Entry {
    pub id: String,
    pub title: Option<String>,
    #[serde(default)]
    pub explanation: String,
    #[serde(default)]
    pub falsepositives: Vec<String>,
    pub category: Option<String>,
    pub severity: Option<String>,
    session_score: u64,
    enabled: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub attack_techniques: Vec<String>,
    #[serde(default)]
    pub atlas_tags: Vec<String>,
    #[serde(default)]
    pub references: Vec<String>,
    package_id: Option<String>,
    /// What a chain needs to see in one session.
    #[serde(default)]
    pub when_all_categories: Vec<String>,
    #[serde(default)]
    pub when_all_rule_ids: Vec<String>,
}

impl Entry {
    /// A package's author can be anyone, so its prose is shown as plain text.
    fn make_inert(&mut self) {
        self.title = self.title.as_deref().map(inert_line);
        self.explanation = inert(&self.explanation, MAX_PROSE);
        for text in &mut self.falsepositives {
            *text = inert(text, MAX_PROSE);
        }
    }

    fn setting(&self) -> Setting {
        Setting {
            enabled: self.enabled,
            score: self.session_score,
        }
    }
}

#[derive(Deserialize)]
struct RuleCatalog {
    entries: Vec<Entry>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    Core,
    Community,
    /// An installed package, by its id.
    Package(String),
    /// A file of the user's own, by its name.
    File(String),
}

#[derive(Clone, Debug)]
pub struct Rule {
    pub entry: Entry,
    pub severity: Option<Severity>,
    pub source: Source,
    /// As its author wrote it.
    own: Setting,
    /// Without the app's own change.
    pub base: Setting,
    /// In effect.
    pub now: Setting,
    /// The app's own file changes it.
    pub changed: bool,
    /// What decides the state or the score over the app's file.
    pub enabled_lock: Option<String>,
    pub score_lock: Option<String>,
}

impl Rule {
    pub fn title(&self) -> &str {
        self.entry.title.as_deref().unwrap_or(&self.entry.id)
    }

    pub fn is_severe(&self) -> bool {
        self.severity >= Some(Severity::High)
    }

    /// Whether each word of a lowercase query is somewhere in the rule.
    pub fn matches(&self, query: &str) -> bool {
        let entry = &self.entry;
        let has = |word: &str| {
            [&entry.id, &entry.explanation]
                .into_iter()
                .chain(&entry.title)
                .chain(&entry.category)
                .chain(&entry.tags)
                .chain(&entry.attack_techniques)
                .chain(&entry.atlas_tags)
                .any(|text| text.to_lowercase().contains(word))
        };
        query.split_whitespace().all(has)
    }
}

#[derive(Clone, Debug)]
pub struct Community {
    pub on: bool,
    pub lock: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Snapshot {
    pub rules: Vec<Rule>,
    pub community: Community,
}

impl Snapshot {
    pub fn rule(&self, id: &str) -> Option<&Rule> {
        self.rules.iter().find(|rule| rule.entry.id == id)
    }
}

/// One `overrides.d` file.
struct Layer {
    name: String,
    ours: bool,
    later: bool,
    entries: Vec<Override>,
}

#[derive(Deserialize)]
struct OverrideFile {
    #[serde(default)]
    overrides: Vec<Override>,
}

#[derive(Deserialize)]
struct Override {
    rule_id: String,
    enabled: Option<bool>,
    score: Option<u64>,
}

/// What the override files do to one rule.
struct Tuning {
    base: Setting,
    changed: bool,
    enabled_lock: Option<String>,
    score_lock: Option<String>,
}

fn is_ours(file: &ConfigFile) -> bool {
    file.editable && file.name() == MANAGED
}

/// Read after the app's own file, so it wins: user files follow machine-wide
/// ones, each folder in name order.
fn is_later(file: &ConfigFile) -> bool {
    file.editable && file.name().as_str() > MANAGED
}

fn in_folder<'a>(
    files: &'a [ConfigFile],
    folder: &'a str,
) -> impl Iterator<Item = &'a ConfigFile> + 'a {
    files.iter().filter(move |file| file.folder == folder)
}

fn layers(files: &[ConfigFile]) -> Result<Vec<Layer>, String> {
    in_folder(files, OVERRIDES)
        .map(|file| {
            let parsed: OverrideFile = serde_yaml::from_str(&config::read(&file.path)?)
                .map_err(|_| format!("{OVERRIDES}/{} is not valid.", file.name()))?;
            Ok(Layer {
                name: file.name(),
                ours: is_ours(file),
                later: is_later(file),
                entries: parsed.overrides,
            })
        })
        .collect()
}

/// Files apply in order and the last one to set something wins.
fn tune(own: Setting, id: &str, layers: &[Layer]) -> Tuning {
    let mut tuning = Tuning {
        base: own,
        changed: false,
        enabled_lock: None,
        score_lock: None,
    };
    for layer in layers {
        for entry in layer.entries.iter().filter(|entry| entry.rule_id == id) {
            if layer.ours {
                tuning.changed = true;
            } else {
                let edit = Edit {
                    enabled: entry.enabled,
                    score: entry.score,
                };
                tuning.base = edit.on(tuning.base);
                if layer.later {
                    let reason = format!("Set by {}", layer.name);
                    tuning.enabled_lock = entry
                        .enabled
                        .map(|_| reason.clone())
                        .or(tuning.enabled_lock);
                    tuning.score_lock = entry.score.map(|_| reason).or(tuning.score_lock);
                }
            }
        }
    }
    tuning
}

/// Reads every rule and what decides its state.
pub fn load(cli: &Cli, environment: &Environment) -> Result<Snapshot, String> {
    let files = config::list(environment);
    let run = |args: Vec<OsString>| {
        cli.run(args, &Cancel::default())
            .map_err(|error| error.to_string())
    };
    let words = |words: &[&str]| words.iter().map(OsString::from).collect::<Vec<_>>();
    // Each call loads every rule, so they run side by side.
    let (catalog, list, settings, own) = std::thread::scope(|scope| {
        let list = scope.spawn(|| {
            run(words(&["rules", "list", "--include-disabled", "--verbose"])).and_then(Output::text)
        });
        let settings =
            scope.spawn(|| run(words(&["config", "show"])).and_then(Output::json::<Value>));
        let own = scope.spawn(|| own_settings(&files, run));
        let catalog = run(words(&["rules", "catalog"])).and_then(Output::json::<RuleCatalog>);
        let ended = || "Reading the rules stopped early.".to_owned();
        (
            catalog,
            list.join().unwrap_or_else(|_| Err(ended())),
            settings.join().unwrap_or_else(|_| Err(ended())),
            own.join().unwrap_or_else(|_| Err(ended())),
        )
    });
    let community = community(&files, &settings?);
    snapshot(catalog?, &list?, own?, &files, community)
}

fn snapshot(
    catalog: RuleCatalog,
    list: &str,
    own: Option<HashMap<String, Setting>>,
    files: &[ConfigFile],
    community: Community,
) -> Result<Snapshot, String> {
    let layers = layers(files)?;
    let policy = in_folder(files, POLICIES).next().map(ConfigFile::name);
    let local = local_rules(files);
    let disabled = disabled_by(list);
    let mut rules: Vec<Rule> = catalog
        .entries
        .into_iter()
        .map(|mut entry| {
            entry.make_inert();
            let now = entry.setting();
            let own = own
                .as_ref()
                .and_then(|own| own.get(&entry.id))
                .copied()
                .unwrap_or(now);
            let tuning = tune(own, &entry.id, &layers);
            let by_policy = disabled.get(entry.id.as_str()) == Some(&"policy");
            let policy_lock = by_policy.then(|| match &policy {
                Some(name) => format!("Turned off by policy {name}"),
                None => "Turned off by a policy".to_owned(),
            });
            let source = match (&entry.package_id, local.get(&entry.id)) {
                (Some(id), _) if id == COMMUNITY_PACKAGE => Source::Community,
                (Some(id), _) => Source::Package(id.clone()),
                (None, Some(file)) => Source::File(file.clone()),
                (None, None) => Source::Core,
            };
            Rule {
                severity: entry.severity.as_deref().and_then(severity),
                source,
                own,
                base: tuning.base,
                now,
                changed: tuning.changed,
                enabled_lock: policy_lock.or(tuning.enabled_lock),
                score_lock: tuning.score_lock,
                entry,
            }
        })
        .collect();
    rules.sort_by(|a, b| {
        let by_severity = b.severity.cmp(&a.severity);
        by_severity.then_with(|| a.title().cmp(b.title()))
    });
    Ok(Snapshot { rules, community })
}

pub fn severity(name: &str) -> Option<Severity> {
    match name {
        "informational" => Some(Severity::Info),
        "low" => Some(Severity::Low),
        "medium" => Some(Severity::Medium),
        "high" => Some(Severity::High),
        "critical" => Some(Severity::Critical),
        _ => None,
    }
}

/// What turned each rule off, from `rules list --include-disabled`: the id is
/// the first column and the reason the last.
fn disabled_by(list: &str) -> HashMap<&str, &str> {
    list.lines()
        .filter_map(|line| Some((line.split('\t').next()?, line.rsplit('\t').next()?)))
        .filter(|(_, reason)| *reason != "-")
        .collect()
}

/// The state and score each rule's author gave it, read from a copy of the
/// configuration without overrides and policies. `None` when there are none.
fn own_settings(
    files: &[ConfigFile],
    run: impl Fn(Vec<OsString>) -> Result<Output, String>,
) -> Result<Option<HashMap<String, Setting>>, String> {
    let is_tuning = |file: &ConfigFile| [OVERRIDES, POLICIES].contains(&file.folder);
    if !files.iter().any(is_tuning) {
        return Ok(None);
    }
    let failed = |error: std::io::Error| format!("The rules could not be copied: {error}");
    let stage = tempfile::Builder::new()
        .prefix("telltale-gui-")
        .tempdir()
        .map_err(failed)?;
    let roots = [stage.path().join("system"), stage.path().join("user")];
    for root in &roots {
        fs::create_dir(root).map_err(failed)?;
    }
    for file in files {
        let defines_rules = LOCAL_RULES.contains(&file.folder)
            || file.folder == PACKAGES
            || file.folder == SETTINGS;
        if defines_rules {
            let folder = roots[usize::from(file.editable)].join(file.folder);
            fs::create_dir_all(&folder).map_err(failed)?;
            fs::copy(&file.path, folder.join(file.name())).map_err(failed)?;
        }
    }
    let mut args = vec!["rules".into(), "catalog".into()];
    for root in roots {
        args.push("--config-dir".into());
        args.push(root.into_os_string());
    }
    let catalog: RuleCatalog = run(args)?.json()?;
    let settings = catalog.entries.into_iter().map(|entry| {
        let setting = entry.setting();
        (entry.id, setting)
    });
    Ok(Some(settings.collect()))
}

/// The user's own rules, by name, with the file each is in.
fn local_rules(files: &[ConfigFile]) -> HashMap<String, String> {
    let mut found = HashMap::new();
    for folder in LOCAL_RULES {
        for file in in_folder(files, folder) {
            let text = config::read(&file.path).unwrap_or_default();
            for document in serde_yaml::Deserializer::from_str(&text) {
                let Ok(rule) = Value::deserialize(document) else {
                    break;
                };
                if let Some(name) = rule.get("name").and_then(Value::as_str) {
                    found.insert(name.to_owned(), file.name());
                }
            }
        }
    }
    found
}

/// `rules.community` in one settings file.
fn community_in(path: &Path) -> Option<bool> {
    let document: Value = serde_yaml::from_str(&config::read(path).ok()?).ok()?;
    document.get("rules")?.get("community")?.as_bool()
}

/// `rules.community` without the app's own file.
fn community_base(files: &[ConfigFile]) -> bool {
    in_folder(files, SETTINGS)
        .filter(|file| !is_ours(file))
        .filter_map(|file| community_in(&file.path))
        .last()
        .unwrap_or(true)
}

fn community(files: &[ConfigFile], shown: &Value) -> Community {
    let setting = shown
        .get("settings")
        .and_then(|settings| settings.get(COMMUNITY_SETTING));
    let part = |name: &str| setting.and_then(|setting| setting.get(name));
    let later = in_folder(files, SETTINGS)
        .filter(|file| is_later(file))
        .filter(|file| community_in(&file.path).is_some())
        .last()
        .map(ConfigFile::name);
    let environment = part("origin").and_then(Value::as_str) == Some("environment");
    let lock = if environment {
        part("source").and_then(Value::as_str).map(str::to_owned)
    } else {
        later
    };
    Community {
        on: part("value").and_then(Value::as_bool).unwrap_or(true),
        lock: lock.map(|name| format!("Set by {name}")),
    }
}

/// Writes `edits` to the app's own files.
pub fn save(
    cli: &Cli,
    environment: &Environment,
    edits: &Edits,
    own: &BTreeMap<String, Setting>,
) -> Result<(), String> {
    let files = config::list(environment);
    if !edits.rules.is_empty() {
        let layers = layers(&files)?;
        let changes: Vec<_> = edits
            .rules
            .iter()
            .filter_map(|(id, edit)| Some((id, *edit, tune(*own.get(id)?, id, &layers).base)))
            .collect();
        config::update_managed(cli, environment, OVERRIDES, |document| {
            for (id, edit, base) in changes {
                override_rule(document, id, edit, base);
            }
        })?;
    }
    if let Some(on) = edits.community {
        let value = (on != community_base(&files)).then(|| Value::from(on));
        config::update_managed(cli, environment, SETTINGS, |document| {
            config::set_path(document, COMMUNITY_SETTING, value);
        })?;
    }
    Ok(())
}

/// Applies `edit` to a rule's entry in an override document. What equals
/// `base` is left out, and an entry that then sets nothing is removed.
fn override_rule(document: &mut Mapping, id: &str, edit: Edit, base: Setting) {
    let entries = document
        .entry(Value::from("overrides"))
        .or_insert_with(|| Value::Sequence(Vec::new()));
    if !entries.is_sequence() {
        *entries = Value::Sequence(Vec::new());
    }
    let Value::Sequence(entries) = entries else {
        return;
    };
    let is_rule = |entry: &Value| entry.get("rule_id").and_then(Value::as_str) == Some(id);
    let mut wanted = Edit::default();
    let mut kept = None;
    for (index, entry) in entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| is_rule(entry))
    {
        wanted.then(Edit {
            enabled: entry.get("enabled").and_then(Value::as_bool),
            score: entry.get("score").and_then(Value::as_u64),
        });
        kept.get_or_insert((index, entry.clone()));
    }
    wanted.then(edit);
    let enabled = wanted.enabled.filter(|enabled| *enabled != base.enabled);
    let score = wanted.score.filter(|score| *score != base.score);
    let (index, entry) = kept.unwrap_or((entries.len(), Value::Null));
    entries.retain(|entry| !is_rule(entry));
    if enabled.is_none() && score.is_none() {
        return;
    }
    let mut entry = match entry {
        Value::Mapping(entry) => entry,
        _ => Mapping::from_iter([
            (Value::from("rule_id"), Value::from(id)),
            (Value::from("reason"), Value::from(REASON)),
        ]),
    };
    config::set_path(&mut entry, "enabled", enabled.map(Value::from));
    config::set_path(&mut entry, "score", score.map(Value::from));
    entries.insert(index.min(entries.len()), Value::Mapping(entry));
}

/// What a save needs to know about the rules it changes.
pub fn own_of(snapshot: &Snapshot, edits: &Edits) -> BTreeMap<String, Setting> {
    let own = |id: &String| Some((id.clone(), snapshot.rule(id)?.own));
    edits.rules.keys().filter_map(own).collect()
}

#[cfg(test)]
pub mod tests {
    use super::*;

    const CATALOG: &str = r#"{"schema": "telltale.rule_catalog.v2", "entries": [
        {"id": "a.read", "kind": "rule", "title": "Reads a secret", "explanation": "Why.",
         "category": "secret_access", "severity": "high", "session_score": 20, "enabled": false,
         "package_id": null, "atlas_tags": ["atlas:AML.T0055"], "new_field": 1},
        {"id": "tdx.b", "kind": "rule", "title": "Changes a profile", "explanation": "Why.",
         "category": "persistence", "severity": "low", "session_score": 40, "enabled": false,
         "package_id": "telltale.community"},
        {"id": "chain.c", "kind": "modifier", "title": "One then the other",
         "explanation": "Why.", "category": null, "severity": null, "session_score": 30,
         "enabled": true, "package_id": null, "when_all_rule_ids": ["a.read", "tdx.b"]}]}"#;
    const LIST: &str = "a.read\tsecret_access\thigh\t20\tfalse\t[s]\t\trule\toverride\n\
         tdx.b\tpersistence\tlow\t40\tfalse\t[s]\t\trule\tpolicy\n";

    const OWN: Setting = Setting {
        enabled: true,
        score: 40,
    };

    /// Three rules: one the app turned off, one off by policy, one chain.
    pub fn sample() -> Snapshot {
        let root = tempfile::tempdir().unwrap();
        let write = |folder: &str, name: &str, text: &str| {
            let path = root.path().join(folder).join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        };
        let ours =
            "version: 1\noverrides:\n- {rule_id: a.read, enabled: false, score: 20, reason: x}\n";
        write(OVERRIDES, MANAGED, ours);
        write(POLICIES, "team.yaml", "name: team\n");
        let own = ["a.read", "tdx.b"].map(|id| (id.to_owned(), OWN));
        snapshot(
            serde_json::from_str(CATALOG).unwrap(),
            LIST,
            Some(own.into()),
            &config::list(&environment(root.path())),
            Community {
                on: true,
                lock: None,
            },
        )
        .unwrap()
    }

    fn environment(root: &Path) -> Environment {
        Environment {
            log_path: root.join("events.jsonl"),
            state_path: root.join("state.json"),
            system_config: None,
            user_config: root.to_owned(),
        }
    }

    fn layer(name: &str, entries: &str) -> Layer {
        Layer {
            name: name.into(),
            ours: name == MANAGED,
            later: name > MANAGED,
            entries: serde_yaml::from_str(entries).unwrap(),
        }
    }

    fn edited(before: &str, edit: Edit) -> String {
        let mut document = serde_yaml::from_str(before).unwrap();
        override_rule(&mut document, "a.read", edit, OWN);
        serde_yaml::to_string(&document).unwrap()
    }

    #[test]
    fn the_catalog_the_list_and_the_files_join_by_rule() {
        let snapshot = sample();
        let [read, profile, chain] = &snapshot.rules[..] else {
            panic!("three rules");
        };
        assert!(read.changed && read.enabled_lock.is_none() && read.is_severe());
        assert_eq!((read.base, read.now.score), (OWN, 20));
        assert_eq!(
            profile.enabled_lock.as_deref(),
            Some("Turned off by policy team.yaml")
        );
        assert_eq!(profile.source, Source::Community);
        assert!(chain.severity.is_none() && !chain.is_severe());
        assert!(read.matches("t0055 secret") && !read.matches("secret profile"));
    }

    #[test]
    fn a_later_file_decides_over_the_apps_own() {
        let layers = [
            layer("50-team.yaml", "[{rule_id: a.read, score: 10}]"),
            layer(MANAGED, "[{rule_id: a.read, score: 5}]"),
            layer("95-late.yaml", "[{rule_id: a.read, enabled: false}]"),
        ];
        let tuning = tune(OWN, "a.read", &layers);
        assert!(tuning.changed && tuning.score_lock.is_none());
        assert_eq!(tuning.base.score, 10);
        assert_eq!(tuning.enabled_lock.as_deref(), Some("Set by 95-late.yaml"));
    }

    #[test]
    fn an_override_keeps_what_others_set_and_goes_when_it_changes_nothing() {
        let before = "version: 1\ndescription: mine\noverrides:\n\
             - rule_id: other\n  enabled: false\n  reason: noisy\n\
             - rule_id: a.read\n  score: 5\n  reason: tuned\n";
        let off = edited(
            before,
            Edit {
                enabled: Some(false),
                score: None,
            },
        );
        assert_eq!(off, format!("{before}  enabled: false\n"));
        let reset = Edit {
            enabled: Some(true),
            score: Some(40),
        };
        assert_eq!(
            edited(&off, reset),
            "version: 1\ndescription: mine\noverrides:\n\
             - rule_id: other\n  enabled: false\n  reason: noisy\n"
        );
    }

    #[test]
    fn a_new_override_has_the_reason_telltale_requires() {
        let edit = Edit {
            enabled: None,
            score: Some(7),
        };
        assert_eq!(
            edited("version: 1", edit),
            format!("version: 1\noverrides:\n- rule_id: a.read\n  reason: {REASON}\n  score: 7\n")
        );
    }

    #[test]
    fn the_environment_or_a_later_file_locks_community_rules() {
        let root = tempfile::tempdir().unwrap();
        let settings = root.path().join(SETTINGS);
        fs::create_dir(&settings).unwrap();
        let shown = |origin: &str| {
            let text = format!(
                "settings: {{rules.community: {{value: false, origin: {origin}, source: NAME}}}}"
            );
            serde_yaml::from_str::<Value>(&text).unwrap()
        };
        let lock =
            |origin: &str| community(&config::list(&environment(root.path())), &shown(origin)).lock;
        fs::write(settings.join("50-a.yaml"), "rules: {community: false}").unwrap();
        assert_eq!(lock("settings_file"), None);
        assert_eq!(lock("environment").as_deref(), Some("Set by NAME"));
        fs::write(settings.join("99-z.yaml"), "rules: {community: false}").unwrap();
        assert_eq!(lock("settings_file").as_deref(), Some("Set by 99-z.yaml"));
    }
}
