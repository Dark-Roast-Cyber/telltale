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
//! summaries are emitted these are read together ([`summaries`]).
//!
//! `watch` neither uses nor adds entries: it knows more of its own run. It and a
//! backfill can evaluate with something else and look at some sources only, so all
//! entries go once they save the state.

use super::canonical::CanonicalProcessingResult;
use super::stamps::{SourceIndex, Stamps, hash_parts, reads_as_stamped, stamps};
use super::*;
use sha2::{Digest, Sha256};
use telltale_sources::acquisition::opened::Reach;
use telltale_sources::acquisition::{AccountingCoverage, SourceRead, resume_descriptor};

pub(super) mod summaries;

/// Whether a scan keeps and uses what was read. A dry run and a history pass save no
/// state, and a backfill has everything reported again. A program that cannot tell what
/// it is, as one that was replaced while it runs, may be another than the last.
pub(super) fn applies(config: &ScanConfig<'_>, save_policy: StateSavePolicy) -> bool {
    save_policy == StateSavePolicy::Always
        && !config.execution.dry_run
        && !config.history
        && !config.backfill
        && knows_itself(config.execution.runtime)
}

fn knows_itself(runtime: &serde_json::Value) -> bool {
    let program = runtime.pointer("/executable/sha256");
    program.is_some_and(serde_json::Value::is_string)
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
    /// The hash of each that is settled, without its position, if the files it names
    /// reach that far.
    marks: BTreeMap<(PathBuf, Named), [u8; 32]>,
    /// The entry of each with the position it is read from.
    before: BTreeMap<(PathBuf, Named), String>,
}

/// How far the files reach that a source names beside it, `None` if it names none. It
/// follows from its content. So an entry that holds for a source as it is now was noted
/// with what the source names now.
type Named = Option<Reach>;

/// A source that was read whole.
pub(super) struct Whole<'a> {
    path: &'a Path,
    named: Named,
    /// From where, if it is resumable.
    resumed: Option<SourceRead>,
}

/// Whether the next read of `source` starts no earlier than `last`, from whatever is
/// stored of its position and whatever the clock is, unless that is set back to before
/// the scan that stored it. An earlier one could find what the last one passed over.
fn covers_next(last: SourceRead, source: &Source, state: &ScanState) -> bool {
    resume_descriptor(source).is_none_or(|known| {
        last.covers(known.earliest_from(&stored_positions(known, source, state)))
    })
}

/// Whether a read of `source` at `now_unix_ms` starts where [`covers_next`] took it to.
fn starts_as_expected(source: &Source, state: &ScanState, now_unix_ms: u64) -> bool {
    resume_descriptor(source).is_none_or(|known| {
        let stored = stored_positions(known, source, state);
        let next = known.resume_stored(&stored, now_unix_ms);
        known.earliest_from(&stored).covers(next)
    })
}

const NAMED: [Named; 3] = [None, Some(Reach::Own), Some(Reach::Any)];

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
    /// `own` are the sources that this part of a scan can read.
    pub(super) fn before_read(basis: &Basis<'_>, state: &ScanState, own: &[Source]) -> Self {
        let basis = basis.hash();
        let mut keys = BTreeMap::<PathBuf, PathBuf>::new();
        let mut index = SourceIndex::new();
        for source in own {
            let key = keys.entry(source.path.clone());
            let key = key.or_insert_with(|| canonical_path(&source.path));
            index.entry(key.clone()).or_default().push(source.clone());
        }
        let stamps = stamps(&index);
        // A file that the state cannot tell from another is read each time.
        let told_apart = |path: &Path| {
            let mut found = index[path].iter().map(|source| &*source.path);
            crate::state::is_told_apart(path) && found.all(crate::state::is_told_apart)
        };
        let known = stamps
            .iter()
            .filter(|(path, _)| told_apart(path))
            .filter_map(|(path, stamp)| Some((path, stamp.as_ref()?)));
        let each = known.flat_map(|(path, stamp)| NAMED.map(|named| (path, stamp, named)));
        let marks = each.filter_map(|(path, stamp, named)| {
            let stamp = stamp.lasting(named)?;
            let mut hasher = Sha256::new();
            hash_parts(&mut hasher, [&basis[..], &stamp]);
            for source in &index[path] {
                // Events name the path as it was found.
                let found = source.path.as_os_str().as_encoded_bytes();
                hash_parts(&mut hasher, [found]);
            }
            Some(((path.clone(), named), hasher.finalize().into()))
        });
        let mut sources = Self {
            marks: marks.collect(),
            keys,
            index,
            stamps,
            before: BTreeMap::new(),
        };
        let keys = sources.marks.keys();
        let before = keys.filter_map(|key| Some((key.clone(), sources.mark(key, state)?)));
        sources.before = before.collect();
        sources
    }

    /// The file that `source` was before anything was read.
    pub(super) fn key(&self, source: &Source) -> Option<&Path> {
        self.keys.get(&source.path).map(PathBuf::as_path)
    }

    /// Whether `source` was one that is read after all others, before anything was read.
    pub(super) fn is_large(&self, source: &Source) -> bool {
        let stamp = self
            .key(source)
            .and_then(|key| self.stamps.get(key)?.as_ref());
        stamp.is_some_and(|stamp| parts::is_large_at(source, stamp.bytes()))
    }

    /// Runs `read`, which reads `source`, and gives its [`Self::key`] and how far what
    /// it names reaches if it can be noted: if all it was read from is what was looked
    /// at before.
    pub(super) fn read<T>(
        &self,
        source: &Source,
        read: impl FnOnce() -> T,
    ) -> (T, Option<(&Path, Named)>) {
        let key = self.key(source);
        let stamp = key.and_then(|key| self.stamps.get(key)?.as_ref());
        let (result, named) = reads_as_stamped(stamp, read);
        (result, key.zip(named.ok()))
    }

    /// The entry of a source, with the position that the state has now; `None` if it
    /// is in doubt.
    fn mark(&self, key: &(PathBuf, Named), state: &ScanState) -> Option<String> {
        let mut hasher = Sha256::new();
        hash_parts(&mut hasher, [&self.marks.get(key)?[..]]);
        for source in &self.index[&key.0] {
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
            let marks = NAMED.map(|named| self.before.get(&(path.to_path_buf(), named)));
            let known = state.read_source(&path_key(path));
            known.is_some_and(|known| marks.into_iter().flatten().any(|mark| mark == known))
                // The clock can have changed.
                && !sources.iter().any(|source| {
                    state.source_backlog_unfinished(source)
                        || state.source_position_ahead_of(source, now_unix_ms)
                        || !starts_as_expected(source, state, now_unix_ms)
                })
        };
        let paths = self.index.keys().filter(|path| is_unchanged(path));
        paths.map(|path| (path.clone(), Some(0))).collect()
    }

    /// Notes in `state` what was read, after the state took everything else in.
    /// `whole` has what [`Self::read`] gave for each source that was [`read_whole`], and
    /// `rest` those that the first part of a scan left out: of any other nothing is
    /// known any more.
    pub(super) fn note(
        &self,
        state: &mut ScanState,
        whole: &[Whole<'_>],
        rest: Option<&BTreeMap<PathBuf, Option<u64>>>,
    ) {
        if let Some(rest) = rest {
            let rest = rest.keys().map(|path| path_key(path));
            let rest = rest.collect::<BTreeSet<_>>();
            state.retain_read_sources(|path| rest.contains(path));
        }
        let mut read = BTreeMap::<&Path, (usize, Named)>::new();
        for Whole {
            path,
            named,
            resumed,
        } in whole
        {
            let mut sources = self.index[*path].iter();
            let covers = |read| sources.all(|source| covers_next(read, source, state));
            if resumed.is_none_or(covers) {
                let (count, furthest) = read.entry(path).or_default();
                *count += 1;
                *furthest = (*furthest).max(*named);
            }
        }
        for (path, sources) in &self.index {
            if rest.is_some_and(|rest| rest.contains_key(path)) {
                continue;
            }
            // Each of the sources that share a file.
            let read = read.get(path.as_path());
            let read = read.filter(|(count, _)| *count == sources.len());
            let key = read.map(|(_, named)| (path.clone(), *named));
            // Once a read moved the position, the next one starts at another record and
            // can count what it finds of a session anew.
            let after = key.and_then(|key| {
                let after = self.mark(&key, state)?;
                (self.before.get(&key) == Some(&after)).then_some(after)
            });
            match after {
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

/// `known` as what is noted of a source, if all of it was read and evaluated, and another
/// scan has nothing to tell of it.
pub(super) fn read_whole<'a>(
    source: &Source,
    (path, named): (&'a Path, Named),
    result: &CanonicalProcessingResult,
) -> Option<Whole<'a>> {
    let whole = Whole {
        path,
        named,
        resumed: result.resumed,
    };
    is_whole(source, result).then_some(whole)
}

fn is_whole(source: &Source, result: &CanonicalProcessingResult) -> bool {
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
