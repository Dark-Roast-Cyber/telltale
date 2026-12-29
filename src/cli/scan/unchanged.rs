//! Which sources a scan leaves out, because the last scan with this state read them
//! whole and reading them again would give the same.
//!
//! A scan keeps one hash for each source it read without any failure or loss
//! (`state::read_sources`). It is of the files as they were before they were read
//! (`stamps`), of all they were evaluated with ([`Basis`]), and of the position a
//! store was read from. It is kept only if these files are the ones that were opened,
//! and none that the source names is missing ([`Sources::read`]). A source is left out
//! if its hash is the same now. Whatever is in doubt is read.
//!
//! One source is evaluated by itself, with two exceptions. A baseline deviation
//! compares it with the baselines of all, so these are part of the basis while that
//! is scored. A session risk summary adds up the files that share a session, so while
//! summaries are emitted the sources of one client and ID are left out all or none.
//!
//! `watch` neither uses nor adds entries: it knows more of its own run. It and a
//! backfill can evaluate with something else, so the entries of what they read go
//! once they save the state.

use super::canonical::CanonicalProcessingResult;
use super::stamps::{AlongHashes, SourceIndex, Stamps, hash_parts, reads_as_stamped, stamps};
use super::*;
use sha2::{Digest, Sha256};
use telltale_sources::acquisition::{AccountingCoverage, resume_descriptor};

/// Whether a scan keeps and uses what was read. A dry run and a history pass save no
/// state, and a backfill has everything reported again.
pub(super) fn applies(config: &ScanConfig<'_>, save_policy: StateSavePolicy) -> bool {
    save_policy == StateSavePolicy::Always
        && !config.execution.dry_run
        && !config.history
        && !config.backfill
}

/// What the result of reading a source follows from beside the source.
pub(super) struct Basis<'a> {
    pub(super) config: &'a ScanConfig<'a>,
    /// What the summary shows: every setting, the outputs, and which release and file
    /// of it provides each rule.
    pub(super) effective_configuration: &'a serde_json::Value,
    pub(super) rules: &'a telltale_rules::RuleV1CompatibilityExport,
    pub(super) allowlist: &'a crate::allowlist::Allowlist,
    pub(super) workspace_roots: &'a [PathBuf],
    pub(super) mcp_servers: &'a [telltale_core::inventory::McpServerInventory],
    pub(super) baselines: &'a crate::baseline::BaselineSnapshotStore,
}

impl Basis<'_> {
    /// Takes in more than can change a result: one read too many costs little.
    fn hash(&self) -> [u8; 32] {
        // Names every option, so that a new one cannot be left out unnoticed.
        let ScanExecutionConfig {
            root,
            discovery_root,
            log_path,
            sinks,
            // The state that holds the hash.
            state_path: _,
            dry_run: _,
            emit_activity,
            emit_session_risk_summary,
            allow_fixtures: _,
            // Resolved to `self.rules` and `self.allowlist`.
            rules: _,
            allowlist_path: _,
            baseline_deviation_scoring,
            clients,
            project_config_paths,
            install_inventory_interval_seconds: _,
            health_heartbeat_interval_seconds: _,
            process_chain,
            operational_alerts,
            max_source_bytes,
            summary: _,
            runtime,
            effective_configuration: _,
            tokenization,
            risk_thresholds,
            session_scoring,
        } = self.config.execution;
        let mut effective = self.effective_configuration.clone();
        if let Some(delivery) = effective.pointer_mut("/outputs/delivery")
            && let Some(delivery) = delivery.as_object_mut()
        {
            // How much is queued, which changes with each delivery.
            delivery.remove("durable_queue_health");
        }
        let baselines = emit_activity && baseline_deviation_scoring;
        let parts = [
            // The version, the commit and the hash of the program.
            runtime.to_string(),
            effective.to_string(),
            format!("{:?}", self.rules),
            format!("{:?}", self.allowlist),
            // The pack is part of the program.
            format!("{:?}", process_chain.is_some()),
            format!(
                "{:?}",
                tokenization.map(|request| (request.config.digest(), &request.bindings))
            ),
            format!("{risk_thresholds:?} {session_scoring:?} {operational_alerts:?}"),
            format!("{emit_activity} {emit_session_risk_summary} {baselines}"),
            format!("{max_source_bytes:?} {clients:?}"),
            format!("{root:?} {project_config_paths:?}"),
            root_text(discovery_root),
            format!("{:?}", self.workspace_roots),
            servers_text(self.mcp_servers),
            format!("{log_path:?} {}", sinks.destinations()),
            format!("{:?}", baselines.then_some(self.baselines)),
        ];
        let mut hasher = Sha256::new();
        hash_parts(&mut hasher, parts.iter().map(String::as_bytes));
        hasher.finalize().into()
    }
}

/// Where discovery looks, with its paths: the `Debug` text of this type is for logs and
/// leaves them out.
pub(super) fn root_text(root: &crate::discovery::DiscoveryRoot) -> String {
    use crate::discovery::DiscoveryRoot;
    match root {
        DiscoveryRoot::Directory(path) => format!("directory {path:?}"),
        DiscoveryRoot::Profile(profile) => {
            format!("profile {:?} {:?}", profile.home(), profile.settings())
        }
        _ => unreachable!("a root of another kind needs a text of its own"),
    }
}

/// The MCP servers with all that their `Debug` text leaves out. It names every field, so
/// that a new one cannot be left out unnoticed.
pub(super) fn servers_text(servers: &[telltale_core::inventory::McpServerInventory]) -> String {
    let texts = servers.iter().map(|server| {
        let telltale_core::inventory::McpServerInventory {
            client,
            source_id,
            path,
            server_name,
            transport,
            command,
            package,
            url_host,
            arg_count,
            env_keys,
            declared_tools,
            supported,
            unsupported_reason,
        } = server;
        let place = (client, source_id, path, server_name, transport);
        let start = (command, package, url_host, arg_count, env_keys);
        format!("{place:?} {start:?} {declared_tools:?} {supported} {unsupported_reason:?}")
    });
    format!("{:?}", texts.collect::<Vec<_>>())
}

/// The sources of a scan or a part of one, as they are before any is read.
pub(super) struct Sources {
    /// Which file each source is, by the path it was found at. A path can lead
    /// elsewhere later, so this is asked only once.
    keys: BTreeMap<PathBuf, PathBuf>,
    index: SourceIndex,
    stamps: Stamps,
    /// The hash of each that is settled, without its position.
    marks: BTreeMap<PathBuf, [u8; 32]>,
    /// The entry of each with the position it is read from.
    before: BTreeMap<PathBuf, String>,
    /// Whether sources of one client and ID are left out all or none.
    together: bool,
}

type Group = (ClientId, String);

fn group(source: &Source) -> Group {
    (source.client, source.source_id.clone())
}

fn short(hasher: Sha256) -> String {
    hex::encode(&hasher.finalize()[..16])
}

fn path_key(path: &Path) -> String {
    let mut hasher = Sha256::new();
    let path = path.as_os_str().as_encoded_bytes();
    hash_parts(&mut hasher, [b"telltale:read_source".as_slice(), path]);
    short(hasher)
}

impl Sources {
    /// `all` are the sources of the whole scan, `own` those that this part can read.
    pub(super) fn before_read(
        basis: &Basis<'_>,
        state: &ScanState,
        all: &[Source],
        own: &[Source],
    ) -> Self {
        let together = basis.config.execution.emit_session_risk_summary;
        let basis = basis.hash();
        // One that came or went can hold a part of a session that others hold too.
        let mut members = BTreeMap::<Group, Vec<&Source>>::new();
        for source in all.iter().filter(|_| together) {
            members.entry(group(source)).or_default().push(source);
        }
        let members = members.into_iter().map(|(group, mut sources)| {
            sources.sort_unstable_by(|one, other| one.path.cmp(&other.path));
            let mut hasher = Sha256::new();
            let paths = sources.iter().map(|source| source.path.as_os_str());
            hash_parts(&mut hasher, paths.map(|path| path.as_encoded_bytes()));
            (group, <[u8; 32]>::from(hasher.finalize()))
        });
        let members = members.collect::<BTreeMap<_, _>>();
        let mut keys = BTreeMap::<PathBuf, PathBuf>::new();
        let mut index = SourceIndex::new();
        for source in own {
            let key = keys.entry(source.path.clone());
            let key = key.or_insert_with(|| canonical_path(&source.path));
            index.entry(key.clone()).or_default().push(source.clone());
        }
        let mut along = AlongHashes::default();
        let stamps = stamps(&index);
        let marks = stamps.iter().filter_map(|(path, stamp)| {
            let stamp = stamp.as_ref()?.lasting(&mut along)?;
            let mut hasher = Sha256::new();
            hash_parts(&mut hasher, [&basis[..], &stamp]);
            for source in &index[path] {
                // Events name the path as it was found.
                let found = source.path.as_os_str().as_encoded_bytes();
                let members = members.get(&group(source));
                hash_parts(&mut hasher, [found, members.map_or(&[], |hash| &hash[..])]);
            }
            Some((path.clone(), hasher.finalize().into()))
        });
        let mut sources = Self {
            marks: marks.collect(),
            keys,
            index,
            stamps,
            before: BTreeMap::new(),
            together,
        };
        let paths = sources.index.keys();
        let before = paths.filter_map(|path| Some((path.clone(), sources.mark(path, state)?)));
        sources.before = before.collect();
        sources
    }

    /// The file that `source` was before anything was read.
    pub(super) fn key(&self, source: &Source) -> Option<&Path> {
        self.keys.get(&source.path).map(PathBuf::as_path)
    }

    /// Runs `read`, which reads `source`, and gives its [`Self::key`] if it can be
    /// noted: if all it was read from was opened, and is what was looked at before.
    pub(super) fn read<T>(&self, source: &Source, read: impl FnOnce() -> T) -> (T, Option<&Path>) {
        let key = self.key(source);
        let stamp = key.and_then(|key| self.stamps.get(key)?.as_ref());
        let (result, as_stamped) = reads_as_stamped(stamp, read);
        (result, key.filter(|_| as_stamped))
    }

    /// The entry of a source, with the position that the state has now; `None` if it
    /// is in doubt.
    fn mark(&self, path: &Path, state: &ScanState) -> Option<String> {
        let mut hasher = Sha256::new();
        hash_parts(&mut hasher, [&self.marks.get(path)?[..]]);
        for source in &self.index[path] {
            let streams = resume_descriptor(source).map_or(&[][..], |known| known.streams());
            for stream in streams {
                let position = (
                    state.sqlite_ingestion_cursor_time_updated(source, stream),
                    state.sqlite_ingestion_continue_after(source, stream),
                );
                hash_parts(
                    &mut hasher,
                    [stream.as_bytes(), format!("{position:?}").as_bytes()],
                );
            }
        }
        Some(short(hasher))
    }

    /// Those to leave out, each with the scanner errors it gives: one that gave any
    /// is read each time.
    pub(super) fn unchanged(
        &self,
        state: &ScanState,
        now_unix_ms: u64,
    ) -> BTreeMap<PathBuf, Option<u64>> {
        let is_unchanged = |path: &Path| {
            let sources = &self.index[path];
            self.before
                .get(path)
                .is_some_and(|mark| state.has_read_source(&path_key(path), mark))
                // The clock can have changed.
                && !sources.iter().any(|source| {
                    state.source_backlog_unfinished(source)
                        || state.source_position_ahead_of(source, now_unix_ms)
                })
        };
        let paths = self.index.keys().filter(|path| is_unchanged(path));
        let mut unchanged = paths
            .map(|path| (path.clone(), Some(0)))
            .collect::<BTreeMap<_, _>>();
        if !self.together {
            return unchanged;
        }
        // A file can be of two groups, so that one group has another read.
        loop {
            let read = self.index.iter();
            let read = read.filter(|(path, _)| !unchanged.contains_key(*path));
            let read = read.flat_map(|(_, sources)| sources.iter().map(group));
            let read = read.collect::<BTreeSet<_>>();
            let before = unchanged.len();
            unchanged.retain(|path, _| {
                let mut groups = self.index[path].iter().map(group);
                !groups.any(|group| read.contains(&group))
            });
            if unchanged.len() == before {
                return unchanged;
            }
        }
    }

    /// Notes in `state` what was read, after the state took everything else in.
    /// `whole` has what [`Self::read`] gave for each source that was [`read_whole`], and
    /// `rest` those that the first part of a scan left out: of any other nothing is
    /// known any more.
    pub(super) fn note(
        &self,
        state: &mut ScanState,
        whole: &[&Path],
        rest: Option<&BTreeMap<PathBuf, Option<u64>>>,
    ) {
        if let Some(rest) = rest {
            let rest = rest.keys().map(|path| path_key(path));
            let rest = rest.collect::<BTreeSet<_>>();
            state.retain_read_sources(|path| rest.contains(path));
        }
        let mut read = BTreeMap::<&Path, usize>::new();
        for path in whole {
            *read.entry(path).or_default() += 1;
        }
        for (path, sources) in &self.index {
            if rest.is_some_and(|rest| rest.contains_key(path)) {
                continue;
            }
            // Each of the sources that share a file.
            let whole = read.get(path.as_path()) == Some(&sources.len());
            // Once a read moved the position, the next one starts at another record and
            // can count what it finds of a session anew.
            let after = self.mark(path, state);
            match after.filter(|after| whole && self.before.get(path) == Some(after)) {
                Some(mark) => state.note_read_source(&path_key(path), &mark),
                None => state.forget_read_source(&path_key(path)),
            }
        }
    }

    /// Has all sources read again that this part read: a sink did not get their
    /// events.
    pub(super) fn forget(&self, state: &mut ScanState, rest: &BTreeMap<PathBuf, Option<u64>>) {
        for path in self.index.keys().filter(|path| !rest.contains_key(*path)) {
            state.forget_read_source(&path_key(path));
        }
    }
}

/// Has the next scan read `sources`, which watch or a backfill read.
pub(super) fn forget<'a>(state: &mut ScanState, sources: impl IntoIterator<Item = &'a Source>) {
    for source in sources {
        state.forget_read_source(&path_key(&canonical_path(&source.path)));
    }
}

/// Whether all of a source was read and evaluated, and another scan has nothing to
/// tell of it.
pub(super) fn read_whole(source: &Source, result: &CanonicalProcessingResult) -> bool {
    use telltale_detect::v2::EvaluationCompletion;
    // A store that is read in windows never counts as a complete source.
    let is_covered = !result.accounting.is_empty()
        && (resume_descriptor(source).is_some()
            || result
                .accounting
                .iter()
                .all(|window| window.coverage == AccountingCoverage::CompleteSource));
    let is_complete = result.completion == Some(EvaluationCompletion::Complete);
    is_covered
        && is_complete
        && result.failure.is_none()
        && result.unsupported_format.is_none()
        && !result.progress.is_cut()
        && result.quarantined.is_empty()
        && result.bounded.is_empty()
        && result.sessions_left_out.count() == 0
        && !result.activity_omitted
        && result.process_events_omitted == 0
        && result.large.is_none_or(|large| {
            !large.incomplete
                && !large.may_read_more
                && large.unlisted_units == 0
                && large.unlisted_bounded == 0
        })
        && !result
            .events
            .iter()
            .any(|event| event.event_type == "scanner_error")
}
