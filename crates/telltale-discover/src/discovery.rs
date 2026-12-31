//! Session-store discovery: walks OS-aware roots and project-local paths for
//! the registered source definitions and returns sorted, deduplicated `Source`
//! values and watch roots. The caller supplies its supported-source registry;
//! no broad inventory entry can become a source implicitly. No files are parsed.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use walkdir::WalkDir;

use crate::clients::{
    ClientDef, ClientSourceDef, PathRoot, Relocation, SourcePattern, has_hex32_after,
};
use crate::layout::{self, StoreFiles};
use telltale_schema::clients::ClientId;
use telltale_schema::source::Source;

/// Why discovery under a root failed. `Display` and `Debug` do not name the root, as
/// they can end in a log. Read it from the field to tell your operator.
#[derive(Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum DiscoveryError {
    /// The root is not a readable directory.
    InvalidRoot { root: PathBuf },
    /// A source's directory under the root could not be traversed.
    Traversal { root: PathBuf, source_id: String },
}

impl fmt::Display for DiscoveryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRoot { .. } => {
                formatter.write_str("discovery root is not a readable directory")
            }
            Self::Traversal { source_id, .. } => write!(
                formatter,
                "could not traverse the discovery root for source {source_id}"
            ),
        }
    }
}

impl fmt::Debug for DiscoveryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRoot { .. } => formatter
                .debug_struct("InvalidRoot")
                .finish_non_exhaustive(),
            Self::Traversal { source_id, .. } => formatter
                .debug_struct("Traversal")
                .field("source_id", source_id)
                .finish_non_exhaustive(),
        }
    }
}

impl std::error::Error for DiscoveryError {}

/// A user profile the caller resolved, for discovering that user's own stores.
///
/// The library reads no environment: the caller supplies the profile
/// directory and the values of the settings named by
/// [`ProfileRoots::setting_names`] (relocations, root replacements, data-home
/// and store-file overrides). A setting left out is unset. The home directory
/// is the only trust anchor; a relocated or overridden location never becomes
/// one.
///
/// `Debug` shows the names of the settings, not their values or the home directory.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ProfileRoots {
    home: PathBuf,
    settings: BTreeMap<String, OsString>,
}

impl fmt::Debug for ProfileRoots {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProfileRoots")
            .field("settings", &self.settings.keys())
            .finish_non_exhaustive()
    }
}

/// Platform data-home settings profile discovery reads besides the registry's.
const PLATFORM_DATA_HOME_SETTINGS: [&str; 3] = ["XDG_DATA_HOME", "LOCALAPPDATA", "APPDATA"];

impl ProfileRoots {
    /// A profile rooted at `home`, with every setting unset.
    pub fn new(home: impl Into<PathBuf>) -> Self {
        Self {
            home: home.into(),
            settings: BTreeMap::new(),
        }
    }

    /// Set one named setting. Names outside [`Self::setting_names`] are kept
    /// but never read.
    pub fn with_setting(mut self, name: impl Into<String>, value: impl Into<OsString>) -> Self {
        self.settings.insert(name.into(), value.into());
        self
    }

    /// The profile directory.
    pub fn home(&self) -> &Path {
        &self.home
    }

    /// Every setting name profile discovery of `registry` can read, so a
    /// caller can resolve exactly those values.
    pub fn setting_names(registry: &[ClientDef]) -> BTreeSet<&'static str> {
        let mut names = BTreeSet::from(PLATFORM_DATA_HOME_SETTINGS);
        names.extend(
            layout::HOME_REPLACEMENTS
                .iter()
                .map(|(_, replacement)| replacement.variable),
        );
        for source in registry.iter().flat_map(|client| client.sources) {
            names.extend(
                source
                    .relocations
                    .iter()
                    .map(|relocation| relocation.variable),
            );
            if let Some(store) = layout::store_files(source) {
                names.insert(store.data_home_variable);
                names.insert(store.override_variable);
            }
        }
        names
    }

    /// Every setting given, by name.
    #[doc(hidden)]
    pub fn settings(&self) -> &BTreeMap<String, OsString> {
        &self.settings
    }

    fn setting(&self, name: &str) -> Option<OsString> {
        self.settings.get(name).cloned()
    }
}

/// Where discovery looks. `Debug` shows no path.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DiscoveryRoot {
    /// Stores laid out below this directory, which is also the only trust
    /// anchor. `.` is the current directory like any other relative path;
    /// no relocation or override applies. A directory holding the synthetic
    /// fixture layout and no real store is read as fixtures ([`fixture_sign`]).
    Directory(PathBuf),
    /// A user profile with the caller's resolved settings.
    Profile(ProfileRoots),
}

impl fmt::Debug for DiscoveryRoot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Directory(_) => formatter.debug_struct("Directory").finish_non_exhaustive(),
            Self::Profile(profile) => formatter.debug_tuple("Profile").field(profile).finish(),
        }
    }
}

impl From<&Path> for DiscoveryRoot {
    fn from(path: &Path) -> Self {
        Self::Directory(path.to_path_buf())
    }
}

impl From<&PathBuf> for DiscoveryRoot {
    fn from(path: &PathBuf) -> Self {
        Self::Directory(path.clone())
    }
}

impl From<PathBuf> for DiscoveryRoot {
    fn from(path: PathBuf) -> Self {
        Self::Directory(path)
    }
}

impl From<ProfileRoots> for DiscoveryRoot {
    fn from(profile: ProfileRoots) -> Self {
        Self::Profile(profile)
    }
}

impl From<&ProfileRoots> for DiscoveryRoot {
    fn from(profile: &ProfileRoots) -> Self {
        Self::Profile(profile.clone())
    }
}

impl From<&DiscoveryRoot> for DiscoveryRoot {
    fn from(root: &DiscoveryRoot) -> Self {
        root.clone()
    }
}

impl DiscoveryRoot {
    /// The directory itself, or the profile's home.
    pub fn path(&self) -> &Path {
        match self {
            Self::Directory(path) => path,
            Self::Profile(profile) => &profile.home,
        }
    }

    /// The profile, when this is one.
    pub fn profile(&self) -> Option<&ProfileRoots> {
        match self {
            Self::Directory(_) => None,
            Self::Profile(profile) => Some(profile),
        }
    }

    fn is_profile(&self) -> bool {
        self.profile().is_some()
    }

    /// A directory with the fixture layout; a profile never is one.
    fn is_fixture(&self, registry: &[ClientDef]) -> bool {
        match self {
            Self::Directory(path) => is_fixture_root(path, registry),
            Self::Profile(_) => false,
        }
    }
}

struct DiscoveryContext<'a> {
    root: &'a Path,
    source_id: &'static str,
}

#[derive(Clone, Copy)]
enum DiscoveryMode {
    Checked,
    BestEffort,
}

impl DiscoveryMode {
    fn is_checked(self) -> bool {
        matches!(self, Self::Checked)
    }
}

impl DiscoveryContext<'_> {
    fn traversal_error(&self) -> DiscoveryError {
        DiscoveryError::Traversal {
            root: self.root.to_path_buf(),
            source_id: self.source_id.to_string(),
        }
    }
}

fn new_source(client: ClientId, source_def: ClientSourceDef, path: PathBuf) -> Source {
    Source {
        client,
        kind: source_def.kind,
        source_id: source_def.id.to_string(),
        path,
    }
}

pub fn discover_sources(
    root: impl Into<DiscoveryRoot>,
    registry: &[ClientDef],
) -> Result<Vec<Source>, DiscoveryError> {
    discover_sources_with_projects(root, &[], registry)
}

/// Payload-free failure for finite on-demand discovery. An incomplete traversal
/// cannot prove unique ownership and never returns a successful partial listing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundedDiscoveryError {
    InvalidLimit,
    LimitExceeded,
    SymlinkRoot,
    PermissionDenied,
    Traversal,
}

impl BoundedDiscoveryError {
    pub(crate) fn from_io(error: std::io::Error) -> Self {
        match error.kind() {
            std::io::ErrorKind::PermissionDenied => Self::PermissionDenied,
            _ => Self::Traversal,
        }
    }
}

/// Discover one client's home/data sources using the existing registry and root
/// resolution. Project-local process logs are outside session investigation.
/// Limits count all visited entries, not merely matched files. The approved
/// starting directory is resolved once (see `trust_anchors`); no link below it
/// is followed. Unix leaf files are not opened; Windows uses
/// attribute-only handles. No session or database contents are read. Root
/// establishment is separately limited to 256 components per candidate.
pub fn discover_sources_bounded(
    root: impl Into<DiscoveryRoot>,
    client: ClientId,
    max_entries: usize,
    registry: &[ClientDef],
) -> Result<Vec<Source>, BoundedDiscoveryError> {
    const MAX_DEPTH: usize = 32;
    if max_entries == 0 || max_entries > 16384 {
        return Err(BoundedDiscoveryError::InvalidLimit);
    }
    let root = &root.into();
    let anchors = trust_anchors(root);
    let mut remaining = max_entries;
    let mut sources = Vec::new();
    for def in registry.iter().filter(|def| def.id == client) {
        for source_def in def
            .sources
            .iter()
            .filter(|def| def.root != PathRoot::ProjectLocal)
        {
            if let Some(store) = environment_store(root, *source_def) {
                bounded_store_paths(
                    root,
                    client,
                    *source_def,
                    store,
                    &mut remaining,
                    &mut sources,
                    registry,
                )?;
                continue;
            }
            for search in source_search_roots(root, *source_def, registry) {
                bounded_paths(
                    &search,
                    &anchors,
                    client,
                    *source_def,
                    &mut remaining,
                    MAX_DEPTH,
                    None,
                    &mut sources,
                )?;
            }
            if let Some((store, directory)) = explicit_store_directory(root, *source_def, registry)
            {
                bounded_paths(
                    &directory,
                    &anchors,
                    client,
                    *source_def,
                    &mut remaining,
                    1,
                    Some(store),
                    &mut sources,
                )?;
            }
        }
    }
    sources.sort_by(|a, b| (&a.source_id, &a.path).cmp(&(&b.source_id, &b.path)));
    sources.dedup();
    Ok(sources)
}

#[allow(clippy::too_many_arguments)]
fn bounded_paths(
    path: &Path,
    anchors: &[PathBuf],
    client: ClientId,
    def: ClientSourceDef,
    remaining: &mut usize,
    depth: usize,
    channels: Option<&StoreFiles>,
    sources: &mut Vec<Source>,
) -> Result<(), BoundedDiscoveryError> {
    let Some(node) = crate::anchored::Node::open(path, anchors)? else {
        return Ok(());
    };
    if let SourcePattern::NestedPath(relative) = def.pattern {
        return bounded_nested_paths(&node, path, client, def, relative, remaining, sources);
    }
    if let SourcePattern::ExtensionBelow { directories, .. } = def.pattern {
        for directory in directories {
            let parts: Vec<_> = directory.split('/').collect();
            bounded_below(&node, path, client, def, &parts, remaining, depth, sources)?;
        }
        return Ok(());
    }
    let depth = if matches!(def.pattern, SourcePattern::NestedFile(_)) {
        2
    } else {
        depth
    };
    bounded_node(
        &node, path, client, def, remaining, depth, channels, sources,
    )
}

/// The files of [`SourcePattern::ExtensionBelow`] below the directories that the
/// path `parts` leads to from `node`. Every name looked up on the way counts.
#[allow(clippy::too_many_arguments)]
fn bounded_below(
    node: &crate::anchored::Node,
    path: &Path,
    client: ClientId,
    def: ClientSourceDef,
    parts: &[&str],
    remaining: &mut usize,
    depth: usize,
    sources: &mut Vec<Source>,
) -> Result<(), BoundedDiscoveryError> {
    use crate::anchored::Kind;
    if node.kind != Kind::Directory {
        return Ok(());
    }
    let Some((part, rest)) = parts.split_first() else {
        return bounded_node(node, path, client, def, remaining, depth, None, sources);
    };
    let mut enter = |name: &OsStr| {
        *remaining = remaining
            .checked_sub(1)
            .ok_or(BoundedDiscoveryError::LimitExceeded)?;
        let Some(child) = node.child(name)? else {
            return Ok(());
        };
        let path = path.join(name);
        bounded_below(&child, &path, client, def, rest, remaining, depth, sources)
    };
    if *part != "*" {
        return enter(OsStr::new(part));
    }
    for name in node.entries()? {
        enter(&name?)?;
    }
    Ok(())
}

/// The files of [`SourcePattern::NestedPath`] below `node`. Every name on the way
/// is looked up relative to its opened parent, and counts.
fn bounded_nested_paths(
    node: &crate::anchored::Node,
    root: &Path,
    client: ClientId,
    def: ClientSourceDef,
    relative: &str,
    remaining: &mut usize,
    sources: &mut Vec<Source>,
) -> Result<(), BoundedDiscoveryError> {
    use crate::anchored::Kind;
    if node.kind != Kind::Directory {
        return Ok(());
    }
    for name in node.entries()? {
        let name = name?;
        let mut path = root.join(&name);
        let mut found = node.child(&name)?;
        for part in relative.split('/') {
            *remaining = remaining
                .checked_sub(1)
                .ok_or(BoundedDiscoveryError::LimitExceeded)?;
            let Some(directory) = found.filter(|found| found.kind == Kind::Directory) else {
                found = None;
                break;
            };
            path.push(part);
            found = directory.child(std::ffi::OsStr::new(part))?;
        }
        if found.is_some_and(|found| found.kind == Kind::File) {
            sources.push(new_source(client, def, path));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn bounded_node(
    node: &crate::anchored::Node,
    path: &Path,
    client: ClientId,
    def: ClientSourceDef,
    remaining: &mut usize,
    depth: usize,
    channels: Option<&StoreFiles>,
    sources: &mut Vec<Source>,
) -> Result<(), BoundedDiscoveryError> {
    use crate::anchored::Kind;
    if *remaining == 0 {
        return Err(BoundedDiscoveryError::LimitExceeded);
    }
    *remaining -= 1;
    if node.kind == Kind::Link {
        if let Some(store) = channels
            && path
                .file_name()
                .is_some_and(|name| name == store.default_file)
        {
            return Err(BoundedDiscoveryError::SymlinkRoot);
        }
        return Ok(());
    }
    if node.kind == Kind::File {
        let matched = if let Some(store) = channels {
            path.file_name()
                .is_some_and(|name| name != store.default_file)
                && store_file_name(store, path)
        } else {
            match def.pattern {
                SourcePattern::Extension(extension)
                | SourcePattern::ExtensionBelow { extension, .. } => {
                    path.extension().is_some_and(|v| v == extension)
                }
                SourcePattern::ExactFile(name) => path.file_name().is_some_and(|v| v == name),
                // Found by `bounded_nested_paths`.
                SourcePattern::NestedPath(_) => false,
                SourcePattern::NestedFile(name) => {
                    depth == 0 && path.file_name().is_some_and(|v| v == name)
                }
                SourcePattern::FileNameContains(needle) => path
                    .file_name()
                    .and_then(|v| v.to_str())
                    .is_some_and(|v| v.contains(needle)),
                SourcePattern::FileNameContainsExcept {
                    contains,
                    excluded_suffix,
                    excluded_hex32_after,
                } => path.file_name().and_then(|v| v.to_str()).is_some_and(|v| {
                    v.contains(contains)
                        && !v.ends_with(excluded_suffix)
                        && !has_hex32_after(v, excluded_hex32_after)
                }),
            }
        };
        if matched {
            sources.push(new_source(client, def, path.to_path_buf()));
        }
    } else if node.kind == Kind::Directory {
        if depth == 0 {
            if matches!(def.pattern, SourcePattern::NestedFile(_)) {
                return Ok(());
            }
            return Err(BoundedDiscoveryError::LimitExceeded);
        }
        // Enumeration and every child lookup remain relative to the opened
        // parent, even if its original pathname is replaced during the walk.
        for name in node.entries()? {
            let name = name?;
            if *remaining == 0 {
                return Err(BoundedDiscoveryError::LimitExceeded);
            }
            let Some(child) = node.child_for_walk(&name, def.recursive)? else {
                // SQLite removes its sidecars at any time, so in a store
                // directory a listed name can be gone. It still counts.
                if channels.is_none() {
                    return Err(BoundedDiscoveryError::Traversal);
                }
                *remaining -= 1;
                continue;
            };
            if !def.recursive && child.kind == Kind::Directory {
                *remaining -= 1;
                continue;
            }
            bounded_node(
                &child,
                &path.join(name),
                client,
                def,
                remaining,
                depth - 1,
                channels,
                sources,
            )?;
        }
    }
    Ok(())
}

pub fn discover_sources_best_effort(
    root: impl Into<DiscoveryRoot>,
    registry: &[ClientDef],
) -> Vec<Source> {
    discover_sources_with_projects_best_effort(root, &[], registry)
}

pub fn discover_sources_with_projects(
    root: impl Into<DiscoveryRoot>,
    projects: &[crate::projects::ProjectDef],
    registry: &[ClientDef],
) -> Result<Vec<Source>, DiscoveryError> {
    discover_sources_with_projects_for_clients(root, &[], projects, registry)
}

pub fn discover_sources_with_projects_best_effort(
    root: impl Into<DiscoveryRoot>,
    projects: &[crate::projects::ProjectDef],
    registry: &[ClientDef],
) -> Vec<Source> {
    discover_sources_with_projects_for_clients_best_effort(root, &[], projects, registry)
}

/// Discover only the requested clients. An empty selection includes all clients.
pub fn discover_sources_with_projects_for_clients(
    root: impl Into<DiscoveryRoot>,
    clients: &[ClientId],
    projects: &[crate::projects::ProjectDef],
    registry: &[ClientDef],
) -> Result<Vec<Source>, DiscoveryError> {
    discover_sources_with_projects_impl(
        &root.into(),
        clients,
        projects,
        DiscoveryMode::Checked,
        registry,
    )
}

/// Collect readable sources for the same client selection after checked discovery fails.
pub fn discover_sources_with_projects_for_clients_best_effort(
    root: impl Into<DiscoveryRoot>,
    clients: &[ClientId],
    projects: &[crate::projects::ProjectDef],
    registry: &[ClientDef],
) -> Vec<Source> {
    discover_sources_with_projects_impl(
        &root.into(),
        clients,
        projects,
        DiscoveryMode::BestEffort,
        registry,
    )
    .unwrap_or_default()
}

fn discover_sources_with_projects_impl(
    root: &DiscoveryRoot,
    clients: &[ClientId],
    projects: &[crate::projects::ProjectDef],
    mode: DiscoveryMode,
    registry: &[ClientDef],
) -> Result<Vec<Source>, DiscoveryError> {
    let selected_clients = || {
        registry
            .iter()
            .filter(|client| clients.is_empty() || clients.contains(&client.id))
    };
    let projects = if clients.is_empty()
        || selected_clients()
            .flat_map(|client| client.sources)
            .any(|source| source.root == PathRoot::ProjectLocal)
    {
        projects
    } else {
        &[]
    };
    // A profile's directories need not exist; an explicit directory must.
    if mode.is_checked() && !root.is_profile() {
        validate_root(root.path())?;
    }
    if mode.is_checked() {
        for project in projects {
            validate_root(&project.path)?;
        }
    }

    let mut sources = Vec::new();
    let fixture_root = root.is_fixture(registry);

    for client in selected_clients() {
        for source_def in client.sources {
            if source_def.root != PathRoot::ProjectLocal || fixture_root {
                let context = DiscoveryContext {
                    root: root.path(),
                    source_id: source_def.id,
                };
                match discover_source(root, client.id, *source_def, &context, mode, registry) {
                    Ok(found) => sources.extend(found),
                    Err(error) if mode.is_checked() => return Err(error),
                    Err(_) => {}
                }
            }
        }
    }

    for project in projects {
        for client in selected_clients() {
            for source_def in client.sources {
                if source_def.root == PathRoot::ProjectLocal {
                    let context = DiscoveryContext {
                        root: &project.path,
                        source_id: source_def.id,
                    };
                    match discover_source(
                        &DiscoveryRoot::Directory(project.path.clone()),
                        client.id,
                        *source_def,
                        &context,
                        mode,
                        registry,
                    ) {
                        Ok(found) => sources.extend(found),
                        Err(error) if mode.is_checked() => return Err(error),
                        Err(_) => {}
                    }
                }
            }
        }
    }

    sort_and_dedup_sources(&mut sources);
    Ok(sources)
}

fn sort_and_dedup_sources(sources: &mut Vec<Source>) {
    sources.sort_by(|left, right| {
        (
            left.client.as_str(),
            left.kind.as_str(),
            left.source_id.as_str(),
            left.path.to_string_lossy(),
            left.path.as_os_str().as_encoded_bytes(),
        )
            .cmp(&(
                right.client.as_str(),
                right.kind.as_str(),
                right.source_id.as_str(),
                right.path.to_string_lossy(),
                right.path.as_os_str().as_encoded_bytes(),
            ))
    });
    sources.dedup();
}

fn validate_root(root: &Path) -> Result<(), DiscoveryError> {
    match fs::metadata(root) {
        Ok(metadata) if metadata.is_dir() => Ok(()),
        _ => Err(DiscoveryError::InvalidRoot {
            root: root.to_path_buf(),
        }),
    }
}

pub fn discover_watch_roots(
    root: impl Into<DiscoveryRoot>,
    registry: &[ClientDef],
) -> Vec<PathBuf> {
    discover_watch_roots_for_clients(root, &[], registry)
}

pub fn discover_watch_roots_for_clients(
    root: impl Into<DiscoveryRoot>,
    clients: &[ClientId],
    registry: &[ClientDef],
) -> Vec<PathBuf> {
    discover_watch_roots_with_projects(root, clients, &[], registry)
}

pub fn discover_watch_roots_with_projects(
    root: impl Into<DiscoveryRoot>,
    clients: &[ClientId],
    projects: &[crate::projects::ProjectDef],
    registry: &[ClientDef],
) -> Vec<PathBuf> {
    let root = &root.into();
    let mut roots = registry
        .iter()
        .filter(|client| clients.is_empty() || clients.contains(&client.id))
        .flat_map(|client| client.sources.iter())
        .filter(|source_def| source_def.root != PathRoot::ProjectLocal)
        .flat_map(|source_def| source_watch_roots(root, *source_def, registry))
        .collect::<Vec<_>>();

    for project in projects {
        for client in registry {
            if !clients.is_empty() && !clients.contains(&client.id) {
                continue;
            }
            for source_def in client.sources {
                if source_def.root == PathRoot::ProjectLocal {
                    roots.extend(source_watch_roots(
                        &DiscoveryRoot::Directory(project.path.clone()),
                        *source_def,
                        registry,
                    ));
                }
            }
        }
    }

    roots.sort_unstable();
    roots.dedup();
    roots
}

fn source_watch_roots(
    root: &DiscoveryRoot,
    source_def: ClientSourceDef,
    registry: &[ClientDef],
) -> Vec<PathBuf> {
    if source_def.root == PathRoot::ProjectLocal && !root.is_fixture(registry) {
        let subpath = source_def
            .project_relative_path
            .unwrap_or(source_def.relative_path);
        let context = DiscoveryContext {
            root: root.path(),
            source_id: source_def.id,
        };
        return discover_project_local_search_roots(
            root.path(),
            subpath,
            &context,
            DiscoveryMode::BestEffort,
        )
        .unwrap_or_default()
        .into_iter()
        .filter_map(|p| {
            if p.is_dir() {
                Some(p)
            } else {
                p.parent()
                    .filter(|parent| parent.is_dir())
                    .map(Path::to_path_buf)
            }
        })
        .collect();
    }

    if let Some(store) = environment_store(root, source_def) {
        let mut directories = store_data_directories(root, source_def, registry);
        if let Ok(Some(path)) = store_file_override(root, store)
            && let Some(parent) = path.parent()
        {
            directories.push(parent.to_path_buf());
        }
        let anchors = trust_anchors(root);
        return directories
            .into_iter()
            .filter(|directory| {
                let mut remaining = usize::MAX;
                inspect_path(directory, &anchors, &mut remaining, true) == Ok(true)
            })
            .collect();
    }
    source_search_roots(root, source_def, registry)
        .into_iter()
        .filter_map(|search_root| {
            if search_root.is_dir() {
                Some(search_root)
            } else if search_root.is_file()
                || matches!(
                    source_def.pattern,
                    SourcePattern::ExactFile(_) | SourcePattern::NestedFile(_)
                )
            {
                search_root
                    .parent()
                    .filter(|parent| parent.is_dir())
                    .map(Path::to_path_buf)
            } else {
                None
            }
        })
        .collect()
}

fn discover_source(
    root: &DiscoveryRoot,
    client: ClientId,
    source_def: ClientSourceDef,
    context: &DiscoveryContext<'_>,
    mode: DiscoveryMode,
    registry: &[ClientDef],
) -> Result<Vec<Source>, DiscoveryError> {
    if let Some(store) = environment_store(root, source_def) {
        let mut sources = Vec::new();
        let anchors = trust_anchors(root);
        for directory in store_data_directories(root, source_def, registry) {
            let mut remaining = usize::MAX;
            match inspect_path(&directory, &anchors, &mut remaining, true) {
                Ok(true) => {}
                Err(_) if mode.is_checked() => return Err(context.traversal_error()),
                _ => continue,
            }
            // Preserve the default's source coordinate without following a linked target.
            let default = directory.join(store.default_file);
            match fs::symlink_metadata(&default) {
                Ok(metadata) if metadata.is_file() => {
                    sources.push(new_source(client, source_def, default))
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                _ if mode.is_checked() => return Err(context.traversal_error()),
                _ => {}
            }
            sources.extend(
                channel_stores(&directory, store, context, mode)?
                    .map(|path| new_source(client, source_def, path)),
            );
        }
        match store_file_override(root, store) {
            Ok(Some(path)) if path.is_file() => {
                add_store_override(&mut sources, client, source_def, path)
            }
            Err(_) if mode.is_checked() => return Err(context.traversal_error()),
            _ => {}
        }
        return Ok(sources);
    }
    // For project-local sources, recursively search for the subpath under the project root
    if source_def.root == PathRoot::ProjectLocal && !root.is_fixture(registry) {
        let subpath = source_def
            .project_relative_path
            .unwrap_or(source_def.relative_path);
        return discover_project_local_paths(
            root.path(),
            subpath,
            source_def.pattern,
            source_def.recursive,
            context,
            mode,
        )
        .map(|paths| {
            paths
                .into_iter()
                .map(|path| new_source(client, source_def, path))
                .collect()
        });
    }

    if !root.is_fixture(registry)
        && let Some(store) = layout::store_files(&source_def)
    {
        return explicit_store_sources(
            current_host_platform(),
            root,
            client,
            source_def,
            store,
            context,
            mode,
        );
    }

    let mut sources = Vec::new();
    for search_root in source_search_roots(root, source_def, registry) {
        let paths = discover_matching_paths(
            &search_root,
            source_def.pattern,
            source_def.recursive,
            context,
            mode,
        )?;
        sources.extend(
            paths
                .into_iter()
                .map(|path| new_source(client, source_def, path)),
        );
    }
    Ok(sources)
}

/// The stores below an explicit root. Every location searched before the
/// harness's own directory was, on every platform, keeps its source: scanner
/// state and a caller may know a store by any of those names, links included.
/// What that directory adds is left out when one of them already names the same
/// file. Hard links are not recognized.
fn explicit_store_sources(
    platform: HostPlatform,
    root: &DiscoveryRoot,
    client: ClientId,
    source_def: ClientSourceDef,
    store: &'static StoreFiles,
    context: &DiscoveryContext<'_>,
    mode: DiscoveryMode,
) -> Result<Vec<Source>, DiscoveryError> {
    let matching = |path: &Path| {
        discover_matching_paths(
            path,
            source_def.pattern,
            source_def.recursive,
            context,
            mode,
        )
    };
    let known = known_store_roots(platform, root.path(), source_def, store);
    let mut paths = Vec::new();
    for location in &known {
        paths.extend(matching(location)?);
    }
    let directory = store_data_directory(store, root.path(), None);
    let default = directory.join(store.default_file);
    let mut added = Vec::new();
    if !known.contains(&default) {
        added.extend(matching(&default)?);
    }
    // Channel names count only in the directory itself. A link to it, or above
    // it below the root, still leads to the default store but is not listed.
    let mut remaining = usize::MAX;
    match inspect_path(&directory, &trust_anchors(root), &mut remaining, true) {
        Ok(true) => added.extend(channel_stores(&directory, store, context, mode)?),
        Ok(false) | Err(BoundedDiscoveryError::SymlinkRoot) => {}
        Err(_) if mode.is_checked() => return Err(context.traversal_error()),
        Err(_) => {}
    }
    let mut named = paths
        .iter()
        .filter_map(|path| fs::canonicalize(path).ok())
        .collect::<BTreeSet<_>>();
    added.retain(|path| fs::canonicalize(path).map_or(true, |path| named.insert(path)));
    paths.append(&mut added);
    Ok(paths
        .into_iter()
        .map(|path| new_source(client, source_def, path))
        .collect())
}

/// The files [`discover_project_local_files`] found, and whether that search
/// was cut short or could not read part of its path.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProjectLocalFiles {
    /// Matching files, sorted.
    pub paths: Vec<PathBuf>,
    /// The search stopped at `max_files` matches or at its entry bound, so
    /// more files may exist.
    pub truncated: bool,
    /// A directory on the search path could not be read, so files may be
    /// missing.
    pub incomplete: bool,
}

/// Directory entries one [`discover_project_local_files`] call examines
/// before it stops.
const MAX_PROJECT_LOCAL_ENTRIES: usize = 4096;

/// Files whose extension is `extension` directly in `subpath` below each
/// project root, found by the bounded project-local search: `<root>/<subpath>`
/// and the same path up to two workspace levels down, skipping hidden and
/// linked directories. At most `max_files` files and a fixed number of
/// directory entries are examined; which files are found first then depends
/// on directory order. Metadata only: no file is opened.
pub fn discover_project_local_files(
    projects: &[crate::projects::ProjectDef],
    subpath: &str,
    extension: &'static str,
    max_files: usize,
) -> ProjectLocalFiles {
    let mut found = ProjectLocalFiles::default();
    let mut visited = 0usize;
    'projects: for project in projects {
        let context = DiscoveryContext {
            root: &project.path,
            source_id: "project_local_files",
        };
        let roots = match discover_project_local_search_roots(
            &project.path,
            subpath,
            &context,
            DiscoveryMode::Checked,
        ) {
            Ok(roots) => roots,
            Err(_) => {
                found.incomplete = true;
                discover_project_local_search_roots(
                    &project.path,
                    subpath,
                    &context,
                    DiscoveryMode::BestEffort,
                )
                .unwrap_or_default()
            }
        };
        for root in roots {
            let Ok(entries) = fs::read_dir(&root) else {
                found.incomplete = true;
                continue;
            };
            for entry in entries {
                visited += 1;
                if visited > MAX_PROJECT_LOCAL_ENTRIES {
                    found.truncated = true;
                    break 'projects;
                }
                let Ok(entry) = entry else {
                    found.incomplete = true;
                    continue;
                };
                let path = entry.path();
                let matched = entry.file_type().is_ok_and(|kind| kind.is_file())
                    && path.extension().is_some_and(|value| value == extension);
                if !matched {
                    continue;
                }
                if found.paths.len() == max_files {
                    found.truncated = true;
                    break 'projects;
                }
                found.paths.push(path);
            }
        }
    }
    found.paths.sort();
    found.paths.dedup();
    found
}

/// Search for project-local subdirectories under a project or workspace root.
/// For example, if root is ~/github and subpath is "logs/copilot", this checks
/// both ~/github/logs/copilot and common nested checkout layouts such as
/// ~/github/<repo>/logs/copilot and ~/github/<org>/<repo>/logs/copilot.
fn discover_project_local_paths(
    root: &Path,
    subpath: &str,
    pattern: SourcePattern,
    recursive: bool,
    context: &DiscoveryContext<'_>,
    mode: DiscoveryMode,
) -> Result<Vec<PathBuf>, DiscoveryError> {
    const MAX_WORKSPACE_DEPTH: usize = 2;

    discover_project_local_paths_with_depth(
        root,
        subpath,
        pattern,
        recursive,
        MAX_WORKSPACE_DEPTH,
        context,
        mode,
    )
}

fn discover_project_local_paths_with_depth(
    root: &Path,
    subpath: &str,
    pattern: SourcePattern,
    recursive: bool,
    remaining_depth: usize,
    context: &DiscoveryContext<'_>,
    mode: DiscoveryMode,
) -> Result<Vec<PathBuf>, DiscoveryError> {
    let search_roots = discover_project_local_search_roots_with_depth(
        root,
        subpath,
        remaining_depth,
        context,
        mode,
    )?;
    let mut paths = Vec::new();
    for search_root in search_roots {
        match discover_matching_paths(&search_root, pattern, recursive, context, mode) {
            Ok(found) => paths.extend(found),
            Err(error) if mode.is_checked() => return Err(error),
            Err(_) => {}
        }
    }
    Ok(paths)
}

fn discover_project_local_search_roots(
    root: &Path,
    subpath: &str,
    context: &DiscoveryContext<'_>,
    mode: DiscoveryMode,
) -> Result<Vec<PathBuf>, DiscoveryError> {
    const MAX_WORKSPACE_DEPTH: usize = 2;

    discover_project_local_search_roots_with_depth(
        root,
        subpath,
        MAX_WORKSPACE_DEPTH,
        context,
        mode,
    )
}

fn discover_project_local_search_roots_with_depth(
    root: &Path,
    subpath: &str,
    remaining_depth: usize,
    context: &DiscoveryContext<'_>,
    mode: DiscoveryMode,
) -> Result<Vec<PathBuf>, DiscoveryError> {
    let mut results = Vec::new();

    // First, check if the subpath exists directly under the root.
    let direct_path = root.join(subpath);
    if path_exists(&direct_path, context, mode)? {
        results.push(direct_path);
    }

    if remaining_depth == 0 {
        return Ok(results);
    }

    // Then search bounded nested workspace directories without following symlinked dirs.
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(results),
        Err(_) if mode.is_checked() => return Err(context.traversal_error()),
        Err(_) => return Ok(results),
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) if mode.is_checked() => return Err(context.traversal_error()),
            Err(_) => continue,
        };
        let path = entry.path();
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(_) if mode.is_checked() => return Err(context.traversal_error()),
            Err(_) => continue,
        };
        if file_type.is_dir() && !is_hidden_path(&path) {
            match discover_project_local_search_roots_with_depth(
                &path,
                subpath,
                remaining_depth - 1,
                context,
                mode,
            ) {
                Ok(found) => results.extend(found),
                Err(error) if mode.is_checked() => return Err(error),
                Err(_) => {}
            }
        }
    }

    Ok(results)
}

fn is_hidden_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with('.'))
}

/// Resolves a registry source definition using the same roots as source discovery.
pub fn source_search_root(
    root: impl Into<DiscoveryRoot>,
    source_def: ClientSourceDef,
    registry: &[ClientDef],
) -> PathBuf {
    source_search_root_on(current_host_platform(), &root.into(), source_def, registry)
}

fn source_search_root_on(
    platform: HostPlatform,
    root: &DiscoveryRoot,
    source_def: ClientSourceDef,
    registry: &[ClientDef],
) -> PathBuf {
    if root.is_fixture(registry) {
        return source_def.fixture_path(root.path());
    }
    real_search_root_on(platform, root, source_def)
}

fn real_search_root_on(
    platform: HostPlatform,
    root: &DiscoveryRoot,
    source_def: ClientSourceDef,
) -> PathBuf {
    match source_def.root {
        PathRoot::ProjectLocal => root.path().join(
            source_def
                .project_relative_path
                .unwrap_or(source_def.relative_path),
        ),
        _ => resolve_path_root(platform, root, source_def.root).join(source_def.relative_path),
    }
}

/// What makes a root look like a tree of test data.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct FixtureSign {
    /// The marker file or the first folder of the flat fixture layout, below
    /// the root.
    pub path: PathBuf,
    /// The root holds a session store of a harness too, so it is read as a home
    /// and what is in the fixture layout is not read.
    pub beside_real_store: bool,
}

impl FixtureSign {
    /// Whether it is the marker file, which someone put there for this purpose.
    pub fn is_marker(&self) -> bool {
        self.path == Path::new(FIXTURE_MARKER)
    }
}

/// The marker `.telltale-fixtures` or the flat fixture layout in `root`.
///
/// Folder names such as `codex/sessions` are plausible in anyone's home, and an
/// agent can create them and the marker. Neither may hide a store that exists.
pub fn fixture_sign(root: &Path, registry: &[ClientDef]) -> Option<FixtureSign> {
    // A store-file source's fixture layout is also its real data-home layout.
    // It cannot identify synthetic data by itself; single-client fixtures can
    // opt in with an explicit marker. Other flattened fixture paths differ
    // from host paths.
    let marker = PathBuf::from(FIXTURE_MARKER);
    let path = if root.join(&marker).is_file() {
        marker
    } else {
        registry
            .iter()
            .flat_map(|client| client.sources.iter())
            .filter(|source_def| layout::store_files(source_def).is_none())
            .map(|source_def| source_def.fixture_path(Path::new("")))
            .find(|path| root.join(path).exists())?
    };
    Some(FixtureSign {
        path,
        beside_real_store: holds_real_store(root, registry),
    })
}

const FIXTURE_MARKER: &str = ".telltale-fixtures";

/// Whether `root` is read in the fixture layout: it has a [`FixtureSign`] and
/// no session store where discovery of a home looks for one.
pub fn is_fixture_root(root: &Path, registry: &[ClientDef]) -> bool {
    fixture_sign(root, registry).is_some_and(|sign| !sign.beside_real_store)
}

fn holds_real_store(root: &Path, registry: &[ClientDef]) -> bool {
    let directory = DiscoveryRoot::Directory(root.to_path_buf());
    registry
        .iter()
        .flat_map(|client| client.sources.iter())
        .filter(|source_def| source_def.root != PathRoot::ProjectLocal)
        .any(|source_def| {
            let fixture = source_def.fixture_path(root);
            let own = layout::store_files(source_def)
                .map(|store| store_data_directory(store, root, None));
            // Only the kind that a harness makes: a file in the place of its folder
            // holds no session.
            let is_store = |path: PathBuf| match source_def.pattern {
                SourcePattern::ExactFile(name)
                    if path.file_name().is_some_and(|file| file == name) =>
                {
                    path.is_file()
                }
                _ => path.is_dir(),
            };
            real_search_roots_on(current_host_platform(), &directory, *source_def)
                .into_iter()
                .filter(|path| *path != fixture)
                .chain(own)
                .any(is_store)
        })
}

fn source_search_roots(
    root: &DiscoveryRoot,
    source_def: ClientSourceDef,
    registry: &[ClientDef],
) -> Vec<PathBuf> {
    source_search_roots_on(current_host_platform(), root, source_def, registry)
}

/// The locations discovery searches for one source on `platform`, so the
/// registry's owner can compare platforms from any of them. Not a supported
/// interface.
#[doc(hidden)]
pub fn source_search_roots_on(
    platform: HostPlatform,
    root: &DiscoveryRoot,
    source_def: ClientSourceDef,
    registry: &[ClientDef],
) -> Vec<PathBuf> {
    if root.is_fixture(registry) {
        return vec![source_def.fixture_path(root.path())];
    }
    real_search_roots_on(platform, root, source_def)
}

fn real_search_roots_on(
    platform: HostPlatform,
    root: &DiscoveryRoot,
    source_def: ClientSourceDef,
) -> Vec<PathBuf> {
    let Some(store) = layout::store_files(&source_def) else {
        let default = real_search_root_on(platform, root, source_def);
        let profile = root.profile();
        let home = profile.map_or_else(|| root.path(), |profile| &profile.home);
        let mut roots = relocated_search_roots(default, source_def.relocations, home, |name| {
            profile
                .filter(|_| windows_directory(name).is_none())
                .and_then(|profile| profile.setting(name))
        });
        if platform == HostPlatform::Windows {
            for place in source_def.relocations {
                let Some(below_home) = windows_directory(place.variable) else {
                    continue;
                };
                let set = profile
                    .and_then(|profile| profile.setting(place.variable))
                    .map(PathBuf::from)
                    .filter(|directory| directory.is_absolute());
                roots.push(
                    set.unwrap_or_else(|| home.join(below_home))
                        .join(place.relative_path),
                );
            }
        }
        return roots;
    };
    let Some(profile) = root.profile() else {
        let mut roots = known_store_roots(platform, root.path(), source_def, store);
        let own = store_data_directory(store, root.path(), None).join(store.default_file);
        if !roots.contains(&own) {
            roots.push(own);
        }
        return roots;
    };
    let mut context = profile_root_context(platform, profile);
    let xdg_data_home = profile
        .setting(store.data_home_variable)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    if platform == HostPlatform::Linux {
        context.data_home = Some(
            xdg_data_home
                .clone()
                .unwrap_or_else(|| context.home.join(store.data_home_default)),
        );
    }
    let mut roots = store_search_roots(
        &context,
        platform,
        source_def,
        store,
        xdg_data_home.as_deref(),
    );
    roots.push(
        store_data_directory(store, &context.home, xdg_data_home.as_deref())
            .join(store.default_file),
    );
    roots.sort_unstable();
    roots.dedup();
    roots
}

/// Where an explicit root is searched for the default store besides the
/// harness's own directory: the platform data home below it, on Windows the
/// harness's directory too, and the root as a data home itself, which does not
/// classify it as fixtures.
fn known_store_roots(
    platform: HostPlatform,
    root: &Path,
    source_def: ClientSourceDef,
    store: &StoreFiles,
) -> Vec<PathBuf> {
    let context = rooted_path_context(platform, root);
    let mut roots = store_search_roots(&context, platform, source_def, store, None);
    roots.push(root.join(source_def.relative_path));
    roots.sort_unstable();
    roots.dedup();
    roots
}

/// The harness's own directory below an explicit root, the only one there
/// searched for channel stores. Fixtures and profiles have none: a profile's
/// directories are all searched for them (see [`environment_store`]).
fn explicit_store_directory(
    root: &DiscoveryRoot,
    source_def: ClientSourceDef,
    registry: &[ClientDef],
) -> Option<(&'static StoreFiles, PathBuf)> {
    if root.is_profile() || root.is_fixture(registry) {
        return None;
    }
    let store = layout::store_files(&source_def)?;
    Some((store, store_data_directory(store, root.path(), None)))
}

/// The channel stores directly in `directory`; links are not followed.
fn channel_stores<'a>(
    directory: &Path,
    store: &'a StoreFiles,
    context: &DiscoveryContext<'_>,
    mode: DiscoveryMode,
) -> Result<impl Iterator<Item = PathBuf> + use<'a>, DiscoveryError> {
    Ok(walk_files(directory, 1, context, mode)?
        .into_iter()
        .filter(|entry| entry.file_type().is_file())
        .map(|entry| entry.into_path())
        .filter(|path| {
            path.file_name()
                .is_some_and(|name| name != store.default_file)
                && store_file_name(store, path)
        }))
}

/// The store-file layout profile discovery applies to this source, if any.
fn environment_store(
    root: &DiscoveryRoot,
    source_def: ClientSourceDef,
) -> Option<&'static StoreFiles> {
    if !root.is_profile() {
        return None;
    }
    layout::store_files(&source_def)
}

fn store_data_directory(store: &StoreFiles, home: &Path, data_home: Option<&Path>) -> PathBuf {
    data_home
        .filter(|path| !path.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| home.join(store.data_home_default))
        .join(store.directory)
}

fn store_data_directories(
    root: &DiscoveryRoot,
    def: ClientSourceDef,
    registry: &[ClientDef],
) -> Vec<PathBuf> {
    let mut directories = source_search_roots(root, def, registry)
        .into_iter()
        .filter_map(|path| path.parent().map(Path::to_path_buf))
        .collect::<Vec<_>>();
    directories.sort_unstable();
    directories.dedup();
    directories
}

/// Fixed OpenCode directory candidates, excluding the arbitrary override's parent.
/// This namespace list does not enumerate directories or read source bytes. It
/// distinguishes channel directories from an arbitrary configured file's parent.
pub fn opencode_data_directories(
    root: impl Into<DiscoveryRoot>,
    registry: &[ClientDef],
) -> Vec<PathBuf> {
    let root = &root.into();
    registry
        .iter()
        .filter(|client| client.id == ClientId::OpenCode)
        .flat_map(|client| client.sources)
        .flat_map(|def| store_data_directories(root, *def, registry))
        .collect()
}

/// Whether `path` names the default store or a channel store.
fn store_file_name(store: &StoreFiles, path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    name == store.default_file
        || name
            .strip_prefix(store.channel_prefix)
            .and_then(|name| name.strip_suffix(store.channel_suffix))
            .is_some_and(|channel| {
                !channel.is_empty()
                    && channel
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
            })
}

fn resolved_store_override(
    root: &DiscoveryRoot,
    store: &StoreFiles,
) -> Result<Option<PathBuf>, BoundedDiscoveryError> {
    let Some(profile) = root.profile() else {
        return Ok(None);
    };
    let Some(value) = profile
        .setting(store.override_variable)
        .filter(|value| names_value(value, store.override_unset_values))
    else {
        return Ok(None);
    };
    let data_home = profile.setting(store.data_home_variable).map(PathBuf::from);
    let path = store_data_directory(store, &profile.home, data_home.as_deref()).join(value);
    normalized_store_path(&path).map(Some)
}

fn normalized_store_path(path: &Path) -> Result<PathBuf, BoundedDiscoveryError> {
    let absolute = std::path::absolute(path).map_err(BoundedDiscoveryError::from_io)?;
    // Node path.resolve normalizes '..' lexically, without following links or expanding '~'.
    let mut resolved = PathBuf::new();
    for component in absolute.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                resolved.pop();
            }
            component => resolved.push(component.as_os_str()),
        }
    }
    Ok(resolved)
}

fn add_store_override(
    sources: &mut Vec<Source>,
    client: ClientId,
    def: ClientSourceDef,
    path: PathBuf,
) {
    // Retain the old default/channel coordinate when the override is its lexical alias.
    if !sources
        .iter()
        .any(|source| normalized_store_path(&source.path).is_ok_and(|existing| existing == path))
    {
        sources.push(new_source(client, def, path));
    }
}

fn inspect_path(
    path: &Path,
    anchors: &[PathBuf],
    remaining: &mut usize,
    directory: bool,
) -> Result<bool, BoundedDiscoveryError> {
    for component in path.components() {
        if matches!(component, std::path::Component::Prefix(_)) {
            continue;
        }
        if *remaining == 0 {
            return Err(BoundedDiscoveryError::LimitExceeded);
        }
        *remaining -= 1;
    }
    let Some(node) = crate::anchored::Node::open(path, anchors)? else {
        return Ok(false);
    };
    if (directory && node.kind == crate::anchored::Kind::Directory)
        || (!directory && node.kind == crate::anchored::Kind::File)
    {
        Ok(true)
    } else {
        Err(BoundedDiscoveryError::Traversal)
    }
}

/// The exact environment-configured OpenCode file, including a not-yet-created file.
/// Explicit/fixture roots ignore it. No directory contents or source bytes are read;
/// existing components must not be symlinks and the target must not be a directory.
/// The override has no trust anchor of its own: only an alias of the home
/// directory that contains it is resolved. Watch uses this same coordinate to
/// distinguish arbitrary names from their sidecars.
pub fn opencode_database_override(
    root: impl Into<DiscoveryRoot>,
) -> Result<Option<PathBuf>, BoundedDiscoveryError> {
    store_file_override(&root.into(), &layout::opencode::STORE_FILES)
}

fn store_file_override(
    root: &DiscoveryRoot,
    store: &StoreFiles,
) -> Result<Option<PathBuf>, BoundedDiscoveryError> {
    let path = resolved_store_override(root, store)?;
    if let Some(path) = &path {
        let mut remaining = usize::MAX;
        inspect_path(path, &trust_anchors(root), &mut remaining, false)?;
    }
    Ok(path)
}

/// The store-file policy watch applies for the selected clients (every client
/// when `clients` is empty).
#[derive(Debug, Clone, Default, Eq, PartialEq)]
pub struct StoreFileWatch {
    /// Selected clients with a store-file source. Watch admits their stores
    /// as direct children and never watches these clients' roots recursively.
    pub clients: Vec<ClientId>,
    /// The environment-configured store file of a selected client, as
    /// [`opencode_database_override`] resolves it.
    pub override_path: Option<PathBuf>,
    /// The fixed store directories, excluding an override's parent; computed
    /// only when an override is set.
    pub data_directories: Vec<PathBuf>,
}

/// A selected client's store-file override failed its path checks.
#[derive(Debug)]
pub struct InvalidStoreOverride {
    pub label: &'static str,
    pub error: BoundedDiscoveryError,
}

impl fmt::Display for InvalidStoreOverride {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid {} override", self.label)
    }
}

impl std::error::Error for InvalidStoreOverride {}

fn selected_store_sources<'a>(
    clients: &'a [ClientId],
    registry: &'a [ClientDef],
) -> impl Iterator<Item = (ClientId, ClientSourceDef, &'static StoreFiles)> + 'a {
    registry
        .iter()
        .filter(move |client| clients.is_empty() || clients.contains(&client.id))
        .flat_map(|client| client.sources.iter().map(move |def| (client.id, *def)))
        .filter_map(|(client, def)| layout::store_files(&def).map(|store| (client, def, store)))
}

/// The environment-configured store file of the selected clients, checked as
/// [`opencode_database_override`] checks it.
pub fn store_file_override_for_clients(
    root: impl Into<DiscoveryRoot>,
    clients: &[ClientId],
    registry: &[ClientDef],
) -> Result<Option<PathBuf>, InvalidStoreOverride> {
    let root = &root.into();
    for (_, _, store) in selected_store_sources(clients, registry) {
        if let Some(path) =
            store_file_override(root, store).map_err(|error| InvalidStoreOverride {
                label: store.label,
                error,
            })?
        {
            return Ok(Some(path));
        }
    }
    Ok(None)
}

pub fn store_file_watch(
    root: impl Into<DiscoveryRoot>,
    clients: &[ClientId],
    registry: &[ClientDef],
) -> Result<StoreFileWatch, InvalidStoreOverride> {
    let root = &root.into();
    let mut store_clients = selected_store_sources(clients, registry)
        .map(|(client, _, _)| client)
        .collect::<Vec<_>>();
    store_clients.dedup();
    let override_path = store_file_override_for_clients(root, clients, registry)?;
    let data_directories = if override_path.is_some() {
        selected_store_sources(clients, registry)
            .flat_map(|(_, def, _)| store_data_directories(root, def, registry))
            .collect()
    } else {
        Vec::new()
    };
    Ok(StoreFileWatch {
        clients: store_clients,
        override_path,
        data_directories,
    })
}

/// Whether `source` is exactly a native source with a store-file layout.
pub fn is_store_file_source(source: &Source) -> bool {
    layout::is_store_file_source(source.client, &source.source_id)
}

/// Check an SQLite store and its journal sidecars (`-wal`, `-shm`,
/// `-journal`) under the trust anchors bounded discovery of `root` uses: the
/// store must be a regular file and each present sidecar too, every one
/// reached without following a link (a link is `SymlinkRoot`, another kind of
/// node `Traversal`). `false` when the store is absent. SQLite opens these
/// files by name afterwards, so a replacement made between this check and
/// that open is not refused.
#[doc(hidden)]
pub fn check_sqlite_store(
    root: impl Into<DiscoveryRoot>,
    path: &Path,
) -> Result<bool, BoundedDiscoveryError> {
    let anchors = trust_anchors(&root.into());
    let mut remaining = usize::MAX;
    if !inspect_path(path, &anchors, &mut remaining, false)? {
        return Ok(false);
    }
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar = path.as_os_str().to_owned();
        sidecar.push(suffix);
        let mut remaining = usize::MAX;
        inspect_path(Path::new(&sidecar), &anchors, &mut remaining, false)?;
    }
    Ok(true)
}

/// Caller-approved starting directory for no-follow traversal: an explicit
/// root, or a profile's home directory. It is resolved to its real location
/// once, so administrator aliases at or above it (a linked `/home`, macOS
/// `/var`, a linked profile) are accepted; nothing below it is followed.
/// Relocation settings (`CODEX_HOME`, `XDG_DATA_HOME`, ...) are not anchors: a
/// link at or above a relocated store stays refused, inside home or outside it.
/// A profile home that is empty or relative (an unset or relative `HOME`) is
/// no anchor, so every path is walked strictly: only an absolute home the
/// caller resolved is trusted.
fn trust_anchors(root: &DiscoveryRoot) -> Vec<PathBuf> {
    let path = root.path();
    if root.is_profile() && !path.is_absolute() {
        return Vec::new();
    }
    vec![path.to_path_buf()]
}

/// Open a source coordinate for reading under the trust anchors that bounded
/// discovery of `root` uses: the anchor is resolved once (aliases at or above
/// it are accepted), and no link below it (or anywhere, for a path under no
/// anchor) is followed, including the file itself. The open walks directory handles, so replacing an ancestor
/// pathname with a link while it runs cannot redirect it. `path` keeps the
/// caller's spelling and may be any coordinate, discovered or caller-supplied.
/// Returns `None` when a component is absent. The caller checks that the
/// opened object is a regular file; a FIFO opens without blocking.
pub fn open_source_file(
    root: impl Into<DiscoveryRoot>,
    path: &Path,
) -> Result<Option<fs::File>, BoundedDiscoveryError> {
    crate::anchored::open_file(path, &trust_anchors(&root.into()))
}

/// Open an already-resolved file (a canonical path, as from
/// `std::fs::canonicalize`) for reading. The path is walked strictly from the
/// filesystem root through directory handles, so a link or replacement made
/// after the path was resolved is refused rather than followed, even while the
/// open runs. The leaf opens without blocking; the caller checks that it is a
/// regular file. `None` when a component is absent.
pub fn open_resolved_file(path: &Path) -> Result<Option<fs::File>, BoundedDiscoveryError> {
    crate::anchored::open_file(path, &[])
}

fn bounded_store_paths(
    root: &DiscoveryRoot,
    client: ClientId,
    def: ClientSourceDef,
    store: &StoreFiles,
    remaining: &mut usize,
    sources: &mut Vec<Source>,
    registry: &[ClientDef],
) -> Result<(), BoundedDiscoveryError> {
    let anchors = trust_anchors(root);
    for directory in store_data_directories(root, def, registry) {
        let Some(node) = crate::anchored::Node::open(&directory, &anchors)? else {
            continue;
        };
        if node.kind != crate::anchored::Kind::Directory {
            return Err(BoundedDiscoveryError::Traversal);
        }
        // Preserve the default's exact spelling, including native Windows case aliases.
        let default = directory.join(store.default_file);
        if let Some(default_node) = node.child(std::ffi::OsStr::new(store.default_file))? {
            if default_node.kind == crate::anchored::Kind::Link {
                return Err(BoundedDiscoveryError::SymlinkRoot);
            }
            if default_node.kind != crate::anchored::Kind::File {
                return Err(BoundedDiscoveryError::Traversal);
            }
            bounded_node(
                &default_node,
                &default,
                client,
                def,
                remaining,
                0,
                None,
                sources,
            )?;
        }
        bounded_node(
            &node,
            &directory,
            client,
            def,
            remaining,
            1,
            Some(store),
            sources,
        )?;
    }
    if let Some(path) = resolved_store_override(root, store)?
        && let Some(node) = crate::anchored::Node::open(&path, &anchors)?
    {
        if node.kind != crate::anchored::Kind::File {
            return Err(BoundedDiscoveryError::Traversal);
        }
        if *remaining == 0 {
            return Err(BoundedDiscoveryError::LimitExceeded);
        }
        *remaining -= 1;
        add_store_override(sources, client, def, path);
    }
    Ok(())
}

/// Whether `env` sets a variable that only environment-resolved discovery
/// (root `.`) reads for a source of a selected client (every client when
/// `clients` is empty): a relocation, the variable that replaces the source's
/// root, or a store-file override. A value discovery treats as unset does not
/// count; no other value is inspected.
pub fn environment_configures_sources(
    registry: &[ClientDef],
    clients: &[ClientId],
    env: &dyn Fn(&str) -> Option<std::ffi::OsString>,
) -> bool {
    let set =
        |name: &str, unset: &[&str]| env(name).is_some_and(|value| names_value(&value, unset));
    registry
        .iter()
        .filter(|client| clients.is_empty() || clients.contains(&client.id))
        .flat_map(|client| client.sources)
        .any(|source| {
            source
                .relocations
                .iter()
                .filter(|relocation| windows_directory(relocation.variable).is_none())
                .any(|relocation| set(relocation.variable, &[]))
                || layout::home_replacement(source.root).is_some_and(|home| set(home.variable, &[]))
                || layout::store_files(source)
                    .is_some_and(|store| set(store.override_variable, store.override_unset_values))
        })
}

/// Where Windows has the directory that `variable` names, below the home directory.
/// The variable is always set there, so that it is set says nothing of a store.
fn windows_directory(variable: &str) -> Option<&'static str> {
    match variable {
        "APPDATA" => Some("AppData/Roaming"),
        "LOCALAPPDATA" => Some("AppData/Local"),
        _ => None,
    }
}

/// A variable value names something: it is neither empty nor one of the
/// values the harness treats as unset.
fn names_value(value: &OsStr, unset: &[&str]) -> bool {
    !value.is_empty() && !unset.iter().any(|unset| value == OsStr::new(unset))
}

/// The default search root plus one root per set relocation variable, in
/// registry order. The default stays a root: a scanner service may not share
/// the user's environment, and sessions written before a relocation remain
/// there. A set variable is honored even when the harness would let another
/// one take precedence, since sessions written under either remain. A root
/// that names one already listed, spelled differently, is listed once.
fn relocated_search_roots(
    default: PathBuf,
    relocations: &[Relocation],
    home: &Path,
    lookup: impl Fn(&str) -> Option<OsString>,
) -> Vec<PathBuf> {
    let same = |left: &Path, right: &Path| {
        left == right
            || matches!(
                (fs::canonicalize(left), fs::canonicalize(right)),
                (Ok(left), Ok(right)) if left == right
            )
    };
    let mut roots = vec![default];
    for relocation in relocations {
        let Some(directory) = lookup(relocation.variable)
            .filter(|value| !value.is_empty())
            .and_then(|value| relocation_directory(value, relocation.expands_home, home))
        else {
            continue;
        };
        let relocated = if relocation.relative_path.is_empty() {
            directory
        } else {
            directory.join(relocation.relative_path)
        };
        if !roots.iter().any(|root| same(root, &relocated)) {
            roots.push(relocated);
        }
    }
    roots
}

/// The absolute directory a relocation value names, or `None` for a value
/// that stays relative. `~`, `~/` and `~\` expand to `home` when the harness
/// expands them.
fn relocation_directory(value: OsString, expands_home: bool, home: &Path) -> Option<PathBuf> {
    let path = match value.to_str() {
        Some("~") if expands_home => home.to_path_buf(),
        Some(text) if expands_home && (text.starts_with("~/") || text.starts_with("~\\")) => {
            home.join(text[2..].trim_start_matches(['/', '\\']))
        }
        _ => PathBuf::from(value),
    };
    path.is_absolute().then_some(path)
}

fn store_search_roots(
    context: &RootResolutionContext,
    platform: HostPlatform,
    source_def: ClientSourceDef,
    store: &StoreFiles,
    xdg_data_home: Option<&Path>,
) -> Vec<PathBuf> {
    let mut roots = vec![
        resolve_path_root_from_context(context, source_def.root).join(source_def.relative_path),
    ];
    if platform == HostPlatform::Windows {
        if let Some(data_home) = xdg_data_home {
            roots.push(data_home.join(source_def.relative_path));
        }
        roots.push(
            context
                .home
                .join(store.data_home_default)
                .join(source_def.relative_path),
        );
    }
    roots.sort_unstable();
    roots.dedup();
    roots
}

#[doc(hidden)]
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum HostPlatform {
    Linux,
    MacOs,
    Windows,
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct RootResolutionContext {
    home: PathBuf,
    /// The value of each set root replacement variable, as given, by the
    /// root it replaces (see `layout::home_replacement`). Only
    /// environment-resolved discovery reads them, so an explicit root has
    /// none and each replaceable root is `<root>/<home_relative>`.
    replaced_roots: Vec<(PathRoot, PathBuf)>,
    data_home: Option<PathBuf>,
}

fn resolve_path_root(platform: HostPlatform, root: &DiscoveryRoot, path_root: PathRoot) -> PathBuf {
    let context = match root.profile() {
        Some(profile) => profile_root_context(platform, profile),
        None => rooted_path_context(platform, root.path()),
    };

    resolve_path_root_from_context(&context, path_root)
}

#[cfg(test)]
fn source_search_root_from_context(
    context: &RootResolutionContext,
    source_def: ClientSourceDef,
) -> PathBuf {
    resolve_path_root_from_context(context, source_def.root).join(source_def.relative_path)
}

#[cfg(test)]
fn discover_source_from_context(
    context: &RootResolutionContext,
    client: ClientId,
    source_def: ClientSourceDef,
) -> Vec<Source> {
    let search_root = source_search_root_from_context(context, source_def);
    let discovery_context = DiscoveryContext {
        root: &search_root,
        source_id: source_def.id,
    };

    discover_matching_paths(
        &search_root,
        source_def.pattern,
        source_def.recursive,
        &discovery_context,
        DiscoveryMode::Checked,
    )
    .expect("discover source paths")
    .into_iter()
    .map(|path| new_source(client, source_def, path))
    .collect()
}

fn discover_matching_paths(
    root: &Path,
    pattern: SourcePattern,
    recursive: bool,
    context: &DiscoveryContext<'_>,
    mode: DiscoveryMode,
) -> Result<Vec<PathBuf>, DiscoveryError> {
    match pattern {
        SourcePattern::Extension(extension) => {
            files_with_extension(root, extension, recursive, context, mode)
        }
        SourcePattern::ExactFile(file_name) => {
            files_named(root, file_name, recursive, context, mode)
        }
        SourcePattern::NestedFile(file_name) => {
            let mut paths: Vec<_> = walk_files(root, 2, context, mode)?
                .into_iter()
                .filter(|entry| {
                    entry.depth() == 2
                        && entry.file_type().is_file()
                        && entry.file_name() == file_name
                })
                .map(walkdir::DirEntry::into_path)
                .collect();
            paths.sort_unstable();
            Ok(paths)
        }
        SourcePattern::NestedPath(relative) => {
            let mut paths = Vec::new();
            for child in walk_files(root, 1, context, mode)? {
                if child.depth() != 1 || !child.file_type().is_dir() {
                    continue;
                }
                match nested_path(child.path(), relative) {
                    Ok(path) => paths.extend(path),
                    Err(_) if mode.is_checked() => return Err(context.traversal_error()),
                    Err(_) => {}
                }
            }
            paths.sort_unstable();
            Ok(paths)
        }
        SourcePattern::ExtensionBelow {
            directories,
            extension,
        } => {
            let mut paths = Vec::new();
            for directory in directories {
                for below in directories_at(root, directory, context, mode)? {
                    paths.extend(files_with_extension(
                        &below, extension, recursive, context, mode,
                    )?);
                }
            }
            paths.sort_unstable();
            paths.dedup();
            Ok(paths)
        }
        SourcePattern::FileNameContains(needle) => {
            files_with_name_containing(root, needle, recursive, context, mode)
        }
        SourcePattern::FileNameContainsExcept {
            contains,
            excluded_suffix,
            excluded_hex32_after,
        } => {
            let mut paths = files_with_name_containing(root, contains, recursive, context, mode)?;
            paths.retain(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| {
                        !name.ends_with(excluded_suffix)
                            && !has_hex32_after(name, excluded_hex32_after)
                    })
            });
            Ok(paths)
        }
    }
}

fn resolve_path_root_from_context(context: &RootResolutionContext, path_root: PathRoot) -> PathBuf {
    if let Some(replacement) = layout::home_replacement(path_root) {
        return context
            .replaced_roots
            .iter()
            .find(|(replaced, _)| *replaced == path_root)
            .map(|(_, value)| value.clone())
            .unwrap_or_else(|| context.home.join(replacement.home_relative));
    }
    match path_root {
        PathRoot::Home => context.home.clone(),
        // A replaceable root resolves only through its layout, never as
        // another root.
        PathRoot::CodexHome => unreachable!("{path_root:?} has a home replacement layout"),
        PathRoot::DataHome => context
            .data_home
            .clone()
            .unwrap_or_else(|| default_data_home(current_host_platform(), &context.home)),
        PathRoot::ProjectLocal => context.home.clone(),
    }
}

fn current_host_platform() -> HostPlatform {
    if cfg!(target_os = "windows") {
        HostPlatform::Windows
    } else if cfg!(target_os = "macos") {
        HostPlatform::MacOs
    } else {
        HostPlatform::Linux
    }
}

fn profile_root_context(platform: HostPlatform, profile: &ProfileRoots) -> RootResolutionContext {
    let home = profile.home.clone();
    RootResolutionContext {
        home: home.clone(),
        // An empty replacement value is unset; any other is used as given,
        // even when relative.
        replaced_roots: layout::HOME_REPLACEMENTS
            .iter()
            .filter_map(|(root, replacement)| {
                profile
                    .setting(replacement.variable)
                    .filter(|value| !value.is_empty())
                    .map(|value| (*root, PathBuf::from(value)))
            })
            .collect(),
        data_home: profile_data_home(platform, profile, &home),
    }
}

fn rooted_path_context(platform: HostPlatform, root: &Path) -> RootResolutionContext {
    let home = root.to_path_buf();
    RootResolutionContext {
        home: home.clone(),
        replaced_roots: Vec::new(),
        data_home: Some(default_data_home(platform, &home)),
    }
}

fn profile_data_home(
    platform: HostPlatform,
    profile: &ProfileRoots,
    home: &Path,
) -> Option<PathBuf> {
    match platform {
        HostPlatform::Linux => profile
            .setting("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| Some(default_data_home(platform, home))),
        HostPlatform::MacOs => Some(default_data_home(platform, home)),
        HostPlatform::Windows => profile
            .setting("LOCALAPPDATA")
            .or_else(|| profile.setting("APPDATA"))
            .map(PathBuf::from)
            .or_else(|| Some(default_data_home(platform, home))),
    }
}

fn default_data_home(platform: HostPlatform, home: &Path) -> PathBuf {
    match platform {
        HostPlatform::Linux => home.join(".local/share"),
        HostPlatform::MacOs => home.join("Library/Application Support"),
        HostPlatform::Windows => home.join("AppData/Local"),
    }
}

fn files_with_extension(
    root: &Path,
    extension: &str,
    recursive: bool,
    context: &DiscoveryContext<'_>,
    mode: DiscoveryMode,
) -> Result<Vec<PathBuf>, DiscoveryError> {
    let mut paths: Vec<PathBuf> = walk_files(root, walk_depth(recursive), context, mode)?
        .into_iter()
        .filter(|entry| entry.file_type().is_file())
        .map(|entry| entry.path().to_path_buf())
        .filter(|path| path.extension().is_some_and(|value| value == extension))
        .collect();
    paths.sort_unstable();
    Ok(paths)
}

fn files_named(
    root: &Path,
    file_name: &str,
    recursive: bool,
    context: &DiscoveryContext<'_>,
    mode: DiscoveryMode,
) -> Result<Vec<PathBuf>, DiscoveryError> {
    match fs::metadata(root) {
        Ok(metadata) if metadata.is_file() => {
            return Ok(root
                .file_name()
                .and_then(|name| name.to_str())
                .filter(|name| *name == file_name)
                .map(|_| vec![root.to_path_buf()])
                .unwrap_or_default());
        }
        Ok(metadata) if !metadata.is_dir() => return Ok(Vec::new()),
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) if mode.is_checked() => return Err(context.traversal_error()),
        Err(_) => return Ok(Vec::new()),
    }

    let mut paths: Vec<PathBuf> = walk_files(root, walk_depth(recursive), context, mode)?
        .into_iter()
        .filter(|entry| entry.file_type().is_file())
        .map(|entry| entry.path().to_path_buf())
        .filter(|path| path.file_name().and_then(|name| name.to_str()) == Some(file_name))
        .collect();
    paths.sort_unstable();
    Ok(paths)
}

fn files_with_name_containing(
    root: &Path,
    needle: &str,
    recursive: bool,
    context: &DiscoveryContext<'_>,
    mode: DiscoveryMode,
) -> Result<Vec<PathBuf>, DiscoveryError> {
    let mut paths: Vec<PathBuf> = walk_files(root, walk_depth(recursive), context, mode)?
        .into_iter()
        .filter(|entry| entry.file_type().is_file())
        .map(|entry| entry.path().to_path_buf())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.contains(needle))
        })
        .collect();
    paths.sort_unstable();
    Ok(paths)
}

/// The directories at the `/`-separated `relative` path below `root`, where a `*`
/// part is any one name and no part of that path is a link.
fn directories_at(
    root: &Path,
    relative: &str,
    context: &DiscoveryContext<'_>,
    mode: DiscoveryMode,
) -> Result<Vec<PathBuf>, DiscoveryError> {
    let mut found = vec![root.to_path_buf()];
    for part in relative.split('/') {
        let mut next = Vec::new();
        for directory in found {
            if part == "*" {
                let children = walk_files(&directory, 1, context, mode)?.into_iter();
                let children = children
                    .filter(|child| child.depth() == 1 && child.file_type().is_dir())
                    .map(walkdir::DirEntry::into_path);
                next.extend(children);
                continue;
            }
            let child = directory.join(part);
            match fs::symlink_metadata(&child) {
                Ok(metadata) if metadata.is_dir() => next.push(child),
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) if mode.is_checked() => return Err(context.traversal_error()),
                Err(_) => {}
            }
        }
        found = next;
    }
    Ok(found)
}

/// The file at the `/`-separated `relative` path below `directory`, where no part
/// of that path is a link.
fn nested_path(directory: &Path, relative: &str) -> std::io::Result<Option<PathBuf>> {
    let mut path = directory.to_path_buf();
    let mut parts = relative.split('/').peekable();
    while let Some(part) = parts.next() {
        path.push(part);
        let kind = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata.file_type(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if !(if parts.peek().is_some() {
            kind.is_dir()
        } else {
            kind.is_file()
        }) {
            return Ok(None);
        }
    }
    Ok(Some(path))
}

fn walk_depth(recursive: bool) -> usize {
    if recursive { usize::MAX } else { 1 }
}

fn walk_files(
    root: &Path,
    max_depth: usize,
    context: &DiscoveryContext<'_>,
    mode: DiscoveryMode,
) -> Result<Vec<walkdir::DirEntry>, DiscoveryError> {
    match fs::metadata(root) {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => return Ok(Vec::new()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) if mode.is_checked() => return Err(context.traversal_error()),
        Err(_) => return Ok(Vec::new()),
    }

    collect_walk_entries(WalkDir::new(root).max_depth(max_depth), mode, || {
        context.traversal_error()
    })
}

fn path_exists(
    path: &Path,
    context: &DiscoveryContext<'_>,
    mode: DiscoveryMode,
) -> Result<bool, DiscoveryError> {
    match fs::metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) if mode.is_checked() => Err(context.traversal_error()),
        Err(_) => Ok(false),
    }
}

fn collect_walk_entries<I, T, E, F>(
    entries: I,
    mode: DiscoveryMode,
    error: F,
) -> Result<Vec<T>, DiscoveryError>
where
    I: IntoIterator<Item = Result<T, E>>,
    F: Fn() -> DiscoveryError,
{
    let mut found = Vec::new();
    for entry in entries {
        match entry {
            Ok(entry) => found.push(entry),
            Err(_) if mode.is_checked() => return Err(error()),
            Err(_) => {}
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests;
