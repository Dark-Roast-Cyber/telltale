//! `telltale watch`: filesystem notifications, bounded change coalescing and
//! scan scheduling on top of the one-shot scan path. Overflowing the pending
//! set forces a full reconciliation rather than dropping changes. Any other
//! change is scanned without the sources that are unchanged (`known_sources`).
//! While another process holds the scanner state, changes are kept (`busy`).
//! Watch starts idle unless `--initial-scan` asks for one uncounted full scan
//! after every watch is registered; either way it reports readiness once on
//! stderr. With a state that holds no source inventory, the first scan reads all.
//!
//! With the opt-in liveness heartbeat, a due heartbeat makes the next scan a
//! full scan, idle or not. That scan emits health and, except in dry-run, saves
//! state through the ordinary scan path; idle delivery wakeups still never scan
//! or save state. The initial scan stays uncounted even if a heartbeat is due.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use notify::{
    Config as NotifyConfig, Event as NotifyEvent, EventKind, RecommendedWatcher, RecursiveMode,
    Watcher,
};

use crate::discovery::discover_watch_roots_with_projects;
use crate::event::{PrivacySanitizer, SanitizationContext};
use crate::file_lock::normalized_path;
use telltale_schema::clients::SourceKind;
use telltale_schema::source::Source;

use super::discovery::{
    ProjectConfigurationAccounting, SourceDiscoveryAccounting, discover_operational_sources,
    load_project_configuration,
};
use super::{
    ScanBasis, ScanConfig, ScanExecutionConfig, ScanTargets, StateSavePolicy,
    health_heartbeat_wait, iteration_budget_exhausted, run_scan, unix_ms_now,
};
use crate::state::ScanState;

mod busy;
mod known_sources;
mod large_sources;
pub(crate) use large_sources::LargeSources;
pub(super) use large_sources::{Admission as LargeAdmission, ReadResult};
#[cfg(any(target_os = "macos", windows, test))]
mod source_metadata;

use super::stamps::{
    SQLITE_COMMIT_SAMPLE_LEN, SourceIndex, index_of, sqlite_commit_sample, sqlite_sidecar_path,
    stamps_with_all_along as stamps,
};
use busy::Busy;
use known_sources::KnownSources;

/// When `watch` decides to run a scan.
#[derive(Clone, Copy)]
pub(crate) struct WatchTriggerConfig {
    pub(crate) iterations: Option<u32>,
    /// Run one uncounted full scan once every watch is registered.
    pub(crate) initial_scan: bool,
    pub(crate) exit_on_stdin_close: bool,
    pub(crate) debounce: Duration,
    pub(crate) min_scan_interval: Duration,
}

/// A shared scan plus the triggering behavior only `watch` accepts.
#[derive(Clone, Copy)]
pub(crate) struct WatchConfig<'a> {
    pub(crate) execution: ScanExecutionConfig<'a>,
    pub(crate) trigger: WatchTriggerConfig,
}

const WATCH_SHUTDOWN_POLL: Duration = Duration::from_millis(200);
const WATCH_DELIVERY_INTERVAL: Duration = Duration::from_secs(1);
/// How often to try a lost root again.
const WATCH_ROOT_RETRY_INTERVAL: Duration = Duration::from_secs(5);
const WATCH_NOTIFICATION_CAPACITY: usize = 256;
const WATCH_EVENT_PATH_CAPACITY: usize = 64;
const WATCH_PENDING_PATH_CAPACITY: usize = 4096;
/// Delays after a scan of a SQLite store at which its commit sample is re-read.
/// SQLite writes a commit's WAL frames, which notify, before it publishes the
/// commit to readers in `-shm`, which does not; a scan woken by the write can
/// still read the previous snapshot. A bounded window catches that late
/// publication without rescanning an unchanged store.
const SQLITE_COMMIT_RECHECK_DELAYS: [Duration; 4] = [
    Duration::from_millis(250),
    Duration::from_secs(1),
    Duration::from_secs(3),
    Duration::from_secs(10),
];

/// The startup snapshot and subsequent scan results, never reread on idle wakeups.
struct WatchHeartbeat {
    interval_seconds: u64,
    last_health_unix_ms: Option<u64>,
    retry_started: Option<Instant>,
}

impl WatchHeartbeat {
    fn is_due(&self, now_unix_ms: u64, now: Instant) -> bool {
        // Only the anti-loop delay is monotonic. Recheck wall time so forward
        // jumps and a marker now in the future both schedule a full scan.
        self.retry_started.is_none_or(|started| {
            now.saturating_duration_since(started) >= Duration::from_secs(self.interval_seconds)
        }) && health_heartbeat_wait(self.last_health_unix_ms, now_unix_ms, self.interval_seconds)
            .is_zero()
    }

    fn after_scan(
        &mut self,
        last_health_unix_ms: Option<u64>,
        heartbeat_scan: bool,
        now_unix_ms: u64,
        now: Instant,
    ) {
        self.last_health_unix_ms = last_health_unix_ms;
        // A scan that leaves the heartbeat due must not cause a tight loop,
        // even if the wall clock changes again. Elapsed time avoids overflow
        // when the configured interval cannot fit in an Instant deadline.
        self.retry_started = (heartbeat_scan
            && health_heartbeat_wait(last_health_unix_ms, now_unix_ms, self.interval_seconds)
                .is_zero())
        .then_some(now);
    }
}

#[derive(Clone, Default)]
struct WatchPathFilter {
    sqlite_override: Option<PathBuf>,
    exclusive_parent: Option<PathBuf>,
}

enum WatchPath<'a> {
    Configured(&'a Path),
    Ignore,
    Other,
}

impl WatchPathFilter {
    fn classify(&self, path: &Path) -> WatchPath<'_> {
        if let Some(database) = self.sqlite_override.as_deref() {
            // A configured main file can itself have a sidecar-looking name.
            if watch_paths_equal(path, database)
                || watch_paths_equal(path, &sqlite_sidecar_path(database, "-wal"))
            {
                return WatchPath::Configured(database);
            }
            if ["-shm", "-journal"]
                .iter()
                .any(|suffix| watch_paths_equal(path, &sqlite_sidecar_path(database, suffix)))
            {
                return WatchPath::Ignore;
            }
        }
        if self.exclusive_parent.as_deref().is_some_and(|parent| {
            path.parent()
                .is_some_and(|actual| watch_paths_equal(actual, parent))
        }) {
            return WatchPath::Ignore;
        }
        WatchPath::Other
    }

    fn ignores(&self, path: &Path) -> bool {
        matches!(self.classify(path), WatchPath::Ignore)
    }

    fn normalize(&self, path: &Path) -> Option<PathBuf> {
        match self.classify(path) {
            WatchPath::Configured(database) => Some(database.to_path_buf()),
            WatchPath::Ignore => None,
            WatchPath::Other => normalize_watch_event_path(path),
        }
    }
}

struct WatchInbox {
    rx: Receiver<NotifyEvent>,
    errors: Receiver<notify::Error>,
    overflow: Arc<AtomicBool>,
    filter: WatchPathFilter,
}

impl WatchInbox {
    fn check_error(&self) -> Result<(), Box<dyn std::error::Error>> {
        if let Ok(error) = self.errors.try_recv() {
            return Err(Box::new(error));
        }
        Ok(())
    }

    /// Takes the next notification, if one comes in time; `false` once there are
    /// no more. With changes still waiting that is an error: they would never be
    /// scanned, or watch would look for more without a pause.
    fn receive(
        &self,
        pending: &mut PendingWatchChanges,
        wait: Duration,
    ) -> Result<bool, Box<dyn std::error::Error>> {
        match self.rx.recv_timeout(wait) {
            Ok(event) => pending.absorb_with_filter(&event, &self.filter),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                self.take_signals(pending)?;
                if pending.is_empty() {
                    return Ok(false);
                }
                return Err("file system notifications ended while changes were waiting".into());
            }
        }
        Ok(true)
    }

    fn take_signals(
        &self,
        pending: &mut PendingWatchChanges,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.check_error()?;
        // A concurrent store after this swap remains set for the next pass.
        if self.overflow.swap(false, Ordering::SeqCst) {
            pending.lose_track();
        }
        Ok(())
    }
}

#[cfg(test)]
fn admit_watch_event(
    tx: &SyncSender<NotifyEvent>,
    errors: &SyncSender<notify::Error>,
    overflow: &AtomicBool,
    result: notify::Result<NotifyEvent>,
) {
    admit_filtered_watch_event(tx, errors, overflow, result, &WatchPathFilter::default());
}

fn admit_filtered_watch_event(
    tx: &SyncSender<NotifyEvent>,
    errors: &SyncSender<notify::Error>,
    overflow: &AtomicBool,
    result: notify::Result<NotifyEvent>,
    filter: &WatchPathFilter,
) {
    let mut event = match result {
        Ok(event) => event,
        Err(error) => {
            // Retain the first real error independently of notification saturation.
            let _ = errors.try_send(error);
            return;
        }
    };
    if !watch_event_is_relevant(&event, filter) {
        return;
    }
    // A removal is still one when only such files are gone.
    if !matches!(event.kind, EventKind::Remove(_))
        || event
            .paths
            .iter()
            .any(|path| filter.normalize(path).is_some())
    {
        event.paths.retain(|path| filter.normalize(path).is_some());
    }
    if event.paths.len() > WATCH_EVENT_PATH_CAPACITY
        || matches!(tx.try_send(event), Err(TrySendError::Full(_)))
    {
        overflow.store(true, Ordering::SeqCst);
    }
}

/// Roots whose watch ended after startup, shared with the notification handler.
type LostRoots = Arc<Mutex<BTreeSet<PathBuf>>>;

/// What a notification says about coverage once every root is registered.
#[derive(Debug, PartialEq, Eq)]
enum WatchCoverage {
    /// Nothing below is lost, or the result keeps its ordinary handling.
    Unchanged,
    /// Something below a root cannot be watched, such as an unreadable new
    /// directory. The rest of the root still is.
    Partial,
    /// These roots failed or were deleted; watch them again when possible.
    Lost(Vec<PathBuf>),
}

/// One unreadable or missing store must not end monitoring of the others. An
/// exhausted watch limit and an error that names no watched path stay fatal.
fn watch_coverage(result: &notify::Result<NotifyEvent>, roots: &[PathBuf]) -> WatchCoverage {
    let paths = match result {
        Ok(event) if matches!(event.kind, EventKind::Remove(_)) => &event.paths,
        Err(error) if !matches!(error.kind, notify::ErrorKind::MaxFilesWatch) => &error.paths,
        _ => return WatchCoverage::Unchanged,
    };
    let lost: Vec<_> = roots
        .iter()
        .filter(|root| paths.iter().any(|path| watch_paths_equal(path, root)))
        .cloned()
        .collect();
    if !lost.is_empty() {
        WatchCoverage::Lost(lost)
    } else if result.is_err()
        && !paths.is_empty()
        && paths
            .iter()
            .all(|path| roots.iter().any(|root| path.starts_with(root)))
    {
        WatchCoverage::Partial
    } else {
        WatchCoverage::Unchanged
    }
}

fn lock_lost_roots(lost: &LostRoots) -> MutexGuard<'_, BTreeSet<PathBuf>> {
    lost.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) struct WatchRoots {
    roots: Vec<PathBuf>,
    projects: Vec<crate::projects::ProjectDef>,
    accounting: ProjectConfigurationAccounting,
    non_recursive: BTreeSet<PathBuf>,
    filter: WatchPathFilter,
}

pub(crate) fn validate_watch_roots(
    execution: ScanExecutionConfig<'_>,
) -> Result<WatchRoots, Box<dyn std::error::Error>> {
    let (project_configs, project_configuration) =
        load_project_configuration(execution.root, execution.project_config_paths);
    let watch_roots = discover_watch_roots_with_projects(
        execution.discovery_root,
        execution.clients,
        &project_configs,
    );
    if watch_roots.is_empty() {
        return Err("no existing Telltale session-store roots found".into());
    }
    let store_files =
        telltale_sources::discovery::store_file_watch(execution.discovery_root, execution.clients)
            .map_err(|error| error.to_string())?;
    let sqlite_override = store_files
        .override_path
        .as_deref()
        .map(normalized_path)
        .transpose()?;
    let other_clients = telltale_sources::clients::selected_registry(execution.clients)
        .iter()
        .filter(|client| {
            !store_files.clients.contains(&client.id)
                && (execution.clients.is_empty() || execution.clients.contains(&client.id))
        })
        .map(|client| client.id)
        .collect::<Vec<_>>();
    let recursive_roots = if other_clients.is_empty() {
        Vec::new()
    } else {
        discover_watch_roots_with_projects(
            execution.discovery_root,
            &other_clients,
            &project_configs,
        )
        .iter()
        .map(|path| normalized_path(path))
        .collect::<Result<Vec<_>, _>>()?
    };
    // SQLite candidates are direct children. In particular, an arbitrary override
    // authorizes its file and sidecars, not recursively watching its parent's tree.
    let mut roots = watch_roots
        .iter()
        .map(|path| normalized_path(path))
        .collect::<Result<Vec<_>, _>>()?;
    roots.sort_unstable();
    roots.dedup();
    let non_recursive = roots
        .iter()
        .filter(|path| !recursive_roots.contains(path))
        .cloned()
        .collect();
    let data_directories = store_files
        .data_directories
        .iter()
        .map(|path| normalized_path(path))
        .collect::<Result<Vec<_>, _>>()?;
    let exclusive_parent = sqlite_override
        .as_ref()
        .and_then(|path| path.parent())
        .filter(|parent| {
            !data_directories.iter().any(|data| data == parent)
                && !recursive_roots.iter().any(|root| parent.starts_with(root))
        })
        .map(Path::to_path_buf);
    let filter = WatchPathFilter {
        sqlite_override,
        exclusive_parent,
    };
    let mut storage = execution.sinks.local_persistence_paths();
    storage.push(execution.state_path.to_path_buf());
    if let Some(outbox) = execution.sinks.durable_outbox_path() {
        storage.push(outbox.to_path_buf());
    }
    for path in storage {
        // Sidecars, temporary files and rotations share the target's parent.
        // Reject placement rather than suppressing potentially real source events.
        let path = normalized_path(&path)?;
        if roots.iter().any(|root| path.starts_with(root)) {
            return Err("runtime storage must be outside watched session-store roots; relocate state, JSONL, and durable outbox paths".into());
        }
    }
    Ok(WatchRoots {
        roots,
        projects: project_configs,
        accounting: project_configuration,
        non_recursive,
        filter,
    })
}

pub(crate) fn run_watch(
    config: WatchConfig<'_>,
    watch_roots: WatchRoots,
) -> Result<(), Box<dyn std::error::Error>> {
    // Structural project changes require a restart; registered roots stay fixed.
    let WatchRoots {
        roots: watch_roots,
        projects: project_configs,
        accounting: project_configuration,
        non_recursive,
        filter,
    } = watch_roots;

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_handler = Arc::clone(&shutdown);
    ctrlc::set_handler(move || shutdown_handler.store(true, Ordering::SeqCst))?;
    if config.trigger.exit_on_stdin_close {
        let closed = Arc::clone(&shutdown);
        std::thread::spawn(move || {
            // An unreadable input counts as closed.
            let _ = std::io::copy(&mut std::io::stdin().lock(), &mut std::io::sink());
            closed.store(true, Ordering::SeqCst);
        });
    }

    let (tx, rx) = mpsc::sync_channel(WATCH_NOTIFICATION_CAPACITY);
    let (error_tx, errors) = mpsc::sync_channel(1);
    let overflow = Arc::new(AtomicBool::new(false));
    let inbox = WatchInbox {
        rx,
        errors,
        overflow: Arc::clone(&overflow),
        filter: filter.clone(),
    };
    // Errors while registering stay fatal: watch never starts partly covered.
    let registered = Arc::new(AtomicBool::new(false));
    let handler_registered = Arc::clone(&registered);
    let handler_roots = watch_roots.clone();
    let lost_roots = LostRoots::default();
    let handler_lost = Arc::clone(&lost_roots);
    let mut warned = false;
    let mut watcher = RecommendedWatcher::new(
        move |result: notify::Result<NotifyEvent>| {
            if handler_registered.load(Ordering::SeqCst) {
                match watch_coverage(&result, &handler_roots) {
                    WatchCoverage::Unchanged => {}
                    WatchCoverage::Partial => {
                        if !warned {
                            eprintln!(
                                "warning: telltale watch: part of a session-store root cannot be watched; changes there will not trigger scans"
                            );
                            warned = true;
                        }
                        return;
                    }
                    WatchCoverage::Lost(roots) => {
                        lock_lost_roots(&handler_lost).extend(roots);
                        if result.is_err() {
                            return;
                        }
                    }
                }
            }
            admit_filtered_watch_event(&tx, &error_tx, &overflow, result, &filter);
        },
        NotifyConfig::default(),
    )?;
    let discover = || {
        let (sources, discovery) = discover_operational_sources(
            config.execution.discovery_root,
            config.execution.clients,
            None,
            &project_configs,
            &project_configuration,
        );
        watch_index_from_sources(sources, discovery)
    };
    // A search that failed in part shows in the summary of a scan, but not every
    // look at the sources ends in one.
    let mut told_failure = None;
    let mut tell_failure = |discovery: &SourceDiscoveryAccounting| {
        let failure = discovery
            .best_effort_fallback_used
            .then_some(discovery.first_error_category.unwrap_or("other"));
        if let Some(failure) = failure
            && told_failure != Some(failure)
        {
            eprintln!(
                "warning: telltale watch: could not look everywhere for session files ({failure}); what was found stays watched"
            );
        }
        told_failure = failure;
    };
    // Without any real store left, the layout of test data would be read instead.
    let mut told_refusal = false;
    let mut is_refused = || {
        let refusal = super::fixture_refusal(config.execution);
        match &refusal {
            Some(refusal) if !told_refusal => {
                eprintln!("warning: telltale watch: nothing is scanned for now: {refusal}");
            }
            None if told_refusal => {
                eprintln!("telltale watch: a session store is there again; scanning goes on");
            }
            _ => {}
        }
        told_refusal = refusal.is_some();
        told_refusal
    };
    let before_watching = stamps(&discover().0);
    let mode = |root: &PathBuf| {
        if non_recursive.contains(root) {
            RecursiveMode::NonRecursive
        } else {
            RecursiveMode::Recursive
        }
    };
    for root in &watch_roots {
        watcher.watch(root, mode(root))?;
    }
    registered.store(true, Ordering::SeqCst);

    let (mut source_index, mut watch_discovery) = discover();
    tell_failure(&watch_discovery);
    let mut known = KnownSources::at_start(&before_watching, stamps(&source_index));
    #[cfg(any(target_os = "macos", windows))]
    let mut source_metadata =
        source_metadata::SourceMetadataWatch::new(&source_index, Instant::now());
    let large_sources = std::cell::RefCell::new(LargeSources::new(shutdown.clone()));
    let scan_config = ScanConfig {
        execution: config.execution,
        history: false,
        backfill: false,
        rebuild_baselines: false,
        fail_on_source_errors: false,
        max_sources: None,
        // Diagnostics records cover `scan` only.
        diagnostics: None,
        large_sources: Some(&large_sources),
    };
    let mut remaining = config.trigger.iterations;
    let mut last_scan_completed: Option<Instant> = None;
    let mut sqlite_rechecks = BTreeMap::new();
    let idle_delivery = !config.execution.dry_run && config.execution.sinks.has_persistent_replay();
    let mut scan_lock = Busy::new("changes are kept", Duration::ZERO);
    // Without a change a short wait delays nothing that is new.
    let mut delivery_lock = Busy::new("delivery waits", Duration::from_secs(60));
    // What an earlier process left undelivered is taken up first.
    let mut take_up = idle_delivery;
    // Whether a delivery failed.
    let mut deliver = |lock: &mut Busy| -> Result<bool, Box<dyn std::error::Error>> {
        let sinks = config.execution.sinks;
        let taken_up = if take_up {
            sinks.persist_for_durable_replay(&[])
        } else {
            Ok(())
        };
        let result = taken_up.and_then(|()| sinks.deliver_durable());
        let Some(failures) = lock.attempt(result, Instant::now())? else {
            return Ok(false);
        };
        take_up = false;
        let failed = !failures.is_empty();
        report_idle_delivery_failures(failures);
        Ok(failed)
    };
    if idle_delivery {
        deliver(&mut delivery_lock)?;
    }
    let mut last_delivery_completed = Instant::now();
    // Read the recorded heartbeat once; later checks use this scan-owned cache.
    let heartbeat_interval = config.execution.health_heartbeat_interval_seconds;
    let mut heartbeat = match heartbeat_interval {
        Some(interval_seconds) => Some(WatchHeartbeat {
            interval_seconds,
            last_health_unix_ms: load_state(config.execution.state_path)?
                .last_health_heartbeat_unix_ms(),
            retry_started: None,
        }),
        None => None,
    };
    // Watches are registered before this scan reads anything, so a write
    // during it stays queued and triggers a later scan.
    let mut initial_scan = config.trigger.initial_scan;
    if !initial_scan {
        report_watch_ready(watch_roots.len(), false, heartbeat_interval.is_some());
    }

    let mut missing_roots = BTreeSet::new();
    let mut next_root_retry = Instant::now();
    // A failure ends watch at the first scan, which fails in the same way.
    let mut basis = ScanBasis::now(config.execution).ok();
    let mut read_all = false;
    // Whether to look if the outbox gave something up: it did so before watch
    // started, in a scan, or while watch was idle.
    let mut look = idle_delivery;
    // The changes of a scan that another process did not let run.
    let mut kept = PendingWatchChanges::default();

    'watch: loop {
        // Delivery wakeups do not scan sources, save scanner state, or consume iterations.
        let mut pending = std::mem::take(&mut kept);
        if initial_scan || read_all {
            pending.require_full_scan();
        }
        // While another process holds what a scan needs, all but scans goes on.
        let retry = scan_lock.next_wait().map(|wait| Instant::now() + wait);
        let waits = || retry.is_some_and(|retry| Instant::now() < retry);
        while pending.is_empty() || waits() {
            inbox.take_signals(&mut pending)?;
            if shutdown.load(Ordering::SeqCst) {
                break 'watch;
            }
            // What waited is gone, but not what it waited for: the time goes on
            // until that is free.
            if pending.is_empty() && retry.is_some() && !waits() {
                let free = crate::file_lock::refuse_if_held(config.execution.state_path)
                    .and_then(|()| config.execution.sinks.refuse_if_held());
                scan_lock.note_saved(config.execution.state_path, Instant::now());
                scan_lock.attempt(free, Instant::now())?;
                continue 'watch;
            }
            let newly_lost = std::mem::take(&mut *lock_lost_roots(&lost_roots));
            if !newly_lost.is_empty() {
                if missing_roots.is_empty() {
                    eprintln!(
                        "warning: telltale watch: a session-store root can no longer be watched; retrying while other roots stay watched"
                    );
                }
                missing_roots.extend(newly_lost);
                next_root_retry = Instant::now() + WATCH_ROOT_RETRY_INTERVAL;
            }
            if !missing_roots.is_empty() && Instant::now() >= next_root_retry {
                let before = missing_roots.len();
                missing_roots.retain(|root| watcher.watch(root, mode(root)).is_err());
                next_root_retry = Instant::now() + WATCH_ROOT_RETRY_INTERVAL;
                is_refused();
                if missing_roots.len() < before {
                    // Changes made while the root was unwatched were not seen.
                    pending.require_full_scan();
                    if missing_roots.is_empty() {
                        eprintln!("telltale watch: every session-store root is watched again");
                    }
                }
            }
            if !pending.is_empty() && !waits() {
                break;
            }
            #[cfg(any(target_os = "macos", windows))]
            {
                pending.paths.extend(source_metadata.poll(Instant::now));
                if !pending.is_empty() && !waits() {
                    break;
                }
            }
            if pending.is_empty()
                && heartbeat
                    .as_ref()
                    .is_some_and(|heartbeat| heartbeat.is_due(unix_ms_now(), Instant::now()))
            {
                pending.require_full_scan();
                break;
            }
            if idle_delivery && last_delivery_completed.elapsed() >= WATCH_DELIVERY_INTERVAL {
                look |= deliver(&mut delivery_lock)?;
                last_delivery_completed = Instant::now();
                // Go on to the notifications: where each turn takes long enough for
                // the next delivery to be due, they would never be read.
            }
            if look && let Some(is_new) = held_back_is_new(config.execution) {
                look = false;
                if is_new {
                    pending.require_full_scan();
                    continue;
                }
            }
            let now = Instant::now();
            take_due_sqlite_rechecks(&mut sqlite_rechecks, &mut pending, now);
            large_sources.borrow_mut().take_due(&mut pending, now);
            known.take_due(&mut pending, now);
            if !pending.is_empty() && !waits() {
                break;
            }
            let due = next_sqlite_recheck(&sqlite_rechecks)
                .into_iter()
                .chain(large_sources.borrow().next_due())
                .chain(known.next_due())
                .min();
            let wait = due.map_or(WATCH_SHUTDOWN_POLL, |due| {
                due.saturating_duration_since(now).min(WATCH_SHUTDOWN_POLL)
            });
            if !inbox.receive(&mut pending, wait)? {
                break 'watch;
            }
        }

        // Debounce window: coalesce rapid writes into one scan.
        if !initial_scan {
            collect_watch_events_for(&inbox, &mut pending, config.trigger.debounce, &shutdown)?;
        }
        // Rate limit: keep coalescing until the minimum scan interval has passed.
        if let Some(completed) = last_scan_completed {
            let elapsed = completed.elapsed();
            if elapsed < config.trigger.min_scan_interval {
                collect_watch_events_for(
                    &inbox,
                    &mut pending,
                    config.trigger.min_scan_interval - elapsed,
                    &shutdown,
                )?;
            }
        }
        // What changed meanwhile without a notification is read by this scan too.
        #[cfg(any(target_os = "macos", windows))]
        pending.paths.extend(source_metadata.poll(Instant::now));
        if shutdown.load(Ordering::SeqCst) {
            break;
        }
        inbox.take_signals(&mut pending)?;
        // A due heartbeat widens a targeted scan, so a busy host reports too.
        let heartbeat_scan = heartbeat
            .as_ref()
            .is_some_and(|heartbeat| heartbeat.is_due(unix_ms_now(), Instant::now()));
        settle_changes(
            &mut pending,
            &mut sqlite_rechecks,
            &mut large_sources.borrow_mut(),
            &mut known,
            Instant::now(),
        );
        if is_refused() {
            // A heartbeat that stays due, or changes that go on, would otherwise
            // keep the loop from what waits for delivery.
            if idle_delivery && last_delivery_completed.elapsed() >= WATCH_DELIVERY_INTERVAL {
                look |= deliver(&mut delivery_lock)?;
                last_delivery_completed = Instant::now();
            }
            // A store that comes back is a root watched again, which has all read.
            std::thread::sleep(WATCH_SHUTDOWN_POLL);
            continue;
        }
        let mut action = pending.scan_action(&source_index);
        if heartbeat_scan {
            action = WatchScanAction::Full;
        }
        // Look for the sources before they are read, never after: a change that
        // comes meanwhile must remain one.
        let mut before = None;
        let mut found_changed = BTreeSet::new();
        let targets = match action {
            WatchScanAction::Skip => continue,
            WatchScanAction::Targeted(sources) => ScanTargets::Targeted {
                sources,
                discovery: watch_discovery.clone(),
            },
            WatchScanAction::Find | WatchScanAction::Full => {
                let (index, discovery) = discover();
                tell_failure(&discovery);
                let found = stamps(&index);
                // What is new gets its sample before it is read, below.
                #[cfg(any(target_os = "macos", windows))]
                source_metadata.reconcile(&index);
                if matches!(action, WatchScanAction::Full) {
                    // Once, however often the scan is tried.
                    if std::mem::take(&mut pending.lost_track) {
                        eprintln!(
                            "telltale watch: some changes could not be tied to a session store file; scanning every session"
                        );
                    }
                    before = Some(found);
                    ScanTargets::Full
                } else {
                    let mut unchanged = known.unchanged(&found);
                    pending.take_named(&index, &mut unchanged);
                    found_changed = index
                        .keys()
                        .filter(|path| !unchanged.contains_key(*path))
                        .cloned()
                        .collect();
                    // A large one that is not due makes no scan here either.
                    large_sources
                        .borrow_mut()
                        .hold(&mut found_changed, Instant::now());
                    if found_changed.is_empty() {
                        // Something else changed, or a source is gone.
                        known.retain(&index);
                        (source_index, watch_discovery) = (index, discovery);
                        last_scan_completed = Some(Instant::now());
                        continue;
                    }
                    before = Some(found);
                    ScanTargets::Changed { unchanged }
                }
            }
        };
        let before = before.unwrap_or_else(|| match &targets {
            ScanTargets::Targeted { sources, .. } => {
                stamps(&watch_index_from_sources(sources.clone(), watch_discovery.clone()).0)
            }
            _ => BTreeMap::new(),
        });
        let samples = sample_sqlite_sources(
            &pending.paths | &found_changed,
            matches!(targets, ScanTargets::Full),
            &source_index,
            &mut sqlite_rechecks,
        );
        if inbox.filter.sqlite_override.is_some() {
            telltale_sources::discovery::store_file_override_for_clients(
                config.execution.discovery_root,
                config.execution.clients,
            )
            .map_err(|error| error.to_string())?;
        }
        // Capture before acquisition, never after: a later writer commit must
        // remain a change even if it arrives while this scan is finishing.
        #[cfg(any(target_os = "macos", windows))]
        source_metadata.before_scan(&targets);
        let scanned_all = matches!(targets, ScanTargets::Full);
        let result = run_scan(scan_config, targets, StateSavePolicy::OnChange);
        scan_lock.note_saved(config.execution.state_path, Instant::now());
        let Some(result) = scan_lock.attempt(result, Instant::now())? else {
            inbox.check_error()?;
            kept = pending;
            continue;
        };
        let scanned = Instant::now();
        // It looked at the outbox too, and may have taken longer than the other one
        // is waited for.
        delivery_lock.attempt(Ok(()), scanned)?;
        sqlite_rechecks.extend(samples.into_iter().map(|(path, sample)| {
            (
                path,
                SqliteCommitRecheck {
                    sample,
                    scanned,
                    next: 0,
                },
            )
        }));
        inbox.check_error()?;
        last_delivery_completed = Instant::now();
        if let Some(heartbeat) = &mut heartbeat {
            heartbeat.after_scan(
                result.last_health_unix_ms,
                heartbeat_scan,
                unix_ms_now(),
                Instant::now(),
            );
        }
        if let Some((sources, discovery)) = result.full_scan_discovery {
            (source_index, watch_discovery) = watch_index_from_sources(sources, discovery);
            sqlite_rechecks.retain(|path, _| is_sqlite(&source_index, path) == Some(true));
            #[cfg(any(target_os = "macos", windows))]
            source_metadata.reconcile(&source_index);
        }
        known.note(result.reads, &before, scanned);
        known.retain(&source_index);
        // Rules are read for every scan. Others than before may find something in
        // the sources this one left out, and what was held back may be in them.
        let other_rules = basis.as_ref().is_some_and(|basis| !basis.is(&result.basis));
        read_all = (other_rules || result.held_back_is_new) && !scanned_all;
        look = idle_delivery;
        basis = Some(result.basis);
        last_scan_completed = Some(Instant::now());
        if initial_scan {
            initial_scan = false;
            report_watch_ready(watch_roots.len(), true, heartbeat_interval.is_some());
            continue;
        }

        if iteration_budget_exhausted(&mut remaining) {
            break;
        }
    }
    Ok(())
}

/// One constant stderr line, without paths: every later change will be seen.
fn report_watch_ready(roots: usize, initial_scan: bool, heartbeat: bool) {
    if heartbeat {
        let initial = if initial_scan {
            ", initial scan complete"
        } else {
            ""
        };
        eprintln!(
            "telltale watch: ready{initial}; watching {roots} session-store root(s); changes and liveness heartbeats trigger scans"
        );
    } else if initial_scan {
        eprintln!(
            "telltale watch: ready, initial scan complete; watching {roots} session-store root(s); changes trigger scans"
        );
    } else {
        eprintln!(
            "telltale watch: ready; watching {roots} session-store root(s); existing sessions are scanned only after they change, or all with the first change if no scan has recorded any yet (use --initial-scan to scan them at startup)"
        );
    }
}

/// The saved state. Another process can replace it while it is read.
fn load_state(path: &Path) -> Result<ScanState, Box<dyn std::error::Error>> {
    for _ in 0..3 {
        if let Ok(state) = ScanState::load_snapshot(path) {
            return Ok(state);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    ScanState::load_snapshot(path)
}

/// Whether the next scan will find that the outbox gave something up, and that
/// what was held back meanwhile is news. Its session files may never change again,
/// so nothing else would make watch read them. `None` while the outbox is in use.
fn held_back_is_new(execution: ScanExecutionConfig<'_>) -> Option<bool> {
    let Some(outbox) = execution.sinks.durable_outbox_path() else {
        return Some(false);
    };
    let given_up = crate::sink::outbox::given_up(outbox);
    if matches!(&given_up, Err(error) if crate::file_lock::is_lock_busy(&**error)) {
        return None;
    }
    // A state that cannot be read ends watch at the scan.
    Some(
        load_state(execution.state_path)
            .map_or(true, |mut state| state.forget_what_was_given_up(given_up)),
    )
}

fn report_idle_delivery_failures(failures: Vec<crate::sink::SinkFailure>) {
    for failure in failures {
        eprintln!(
            "warning: idle durable delivery: {}",
            PrivacySanitizer::sanitize(SanitizationContext::Diagnostic, &failure.error)
        );
    }
}

fn collect_watch_events_for(
    inbox: &WatchInbox,
    pending: &mut PendingWatchChanges,
    window: Duration,
    shutdown: &AtomicBool,
) -> Result<(), Box<dyn std::error::Error>> {
    let deadline = Instant::now() + window;
    loop {
        inbox.take_signals(pending)?;
        if shutdown.load(Ordering::SeqCst) {
            return Ok(());
        }
        let now = Instant::now();
        if now >= deadline {
            return Ok(());
        }
        let timeout = (deadline - now).min(WATCH_SHUTDOWN_POLL);
        match inbox.rx.recv_timeout(timeout) {
            Ok(event) => pending.absorb_with_filter(&event, &inbox.filter),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                inbox.take_signals(pending)?;
                return Ok(());
            }
        }
    }
}

/// A changed SQLite store's commit sample from before its last scan.
struct SqliteCommitRecheck {
    sample: [u8; SQLITE_COMMIT_SAMPLE_LEN],
    scanned: Instant,
    next: usize,
}

/// Whether an indexed file is a SQLite store.
fn is_sqlite(index: &SourceIndex, path: &Path) -> Option<bool> {
    let sqlite = |source: &Source| source.kind == SourceKind::Sqlite;
    index.get(path).map(|sources| sources.iter().any(sqlite))
}

/// Sample the SQLite stores a scan is about to read, ending their earlier
/// windows; the scan restarts them. A full scan, including one a heartbeat
/// widens, samples every indexed store, because rescans and overflow clear
/// the changed paths. A changed path not yet indexed is sampled when a `-shm`
/// sits beside it, so a new store's first commit is covered too.
fn sample_sqlite_sources(
    changed: BTreeSet<PathBuf>,
    full_scan: bool,
    source_index: &SourceIndex,
    rechecks: &mut BTreeMap<PathBuf, SqliteCommitRecheck>,
) -> Vec<(PathBuf, [u8; SQLITE_COMMIT_SAMPLE_LEN])> {
    let indexed = source_index
        .keys()
        .filter(|key| full_scan && is_sqlite(source_index, key) == Some(true))
        .cloned();
    let changed = changed
        .into_iter()
        .map(|path| path.canonicalize().unwrap_or(path))
        .filter(|key| is_sqlite(source_index, key) != Some(false));
    let keys = indexed.chain(changed).collect::<BTreeSet<_>>();
    keys.into_iter()
        .filter_map(|key| {
            rechecks.remove(&key);
            // Re-checks read the same canonical path that the scan reads.
            let sample = sqlite_commit_sample(&key)?;
            Some((key, sample))
        })
        .collect()
}

/// Queue a scan of each store whose sample changed since its scan; drop a
/// window after its last delay.
fn take_due_sqlite_rechecks(
    rechecks: &mut BTreeMap<PathBuf, SqliteCommitRecheck>,
    pending: &mut PendingWatchChanges,
    now: Instant,
) {
    rechecks.retain(|path, recheck| {
        let Some(delay) = SQLITE_COMMIT_RECHECK_DELAYS.get(recheck.next) else {
            return false;
        };
        if now < recheck.scanned + *delay {
            return true;
        }
        recheck.next += 1;
        // SQLite truncates and rebuilds `-shm` when a first connection
        // reopens, so an unreadable sample waits for the next delay.
        match sqlite_commit_sample(path) {
            Some(sample) if sample != recheck.sample => {
                pending.paths.insert(path.clone());
                false
            }
            _ => recheck.next < SQLITE_COMMIT_RECHECK_DELAYS.len(),
        }
    });
}

/// Settles what the next scan is for: what changed and what is due by now, less the
/// large sources that still wait. The wait for changes can end before it looks at
/// what is due, each time where a session is written all the time.
fn settle_changes(
    pending: &mut PendingWatchChanges,
    rechecks: &mut BTreeMap<PathBuf, SqliteCommitRecheck>,
    large: &mut LargeSources,
    known: &mut KnownSources,
    now: Instant,
) {
    take_due_sqlite_rechecks(rechecks, pending, now);
    large.take_due(pending, now);
    known.take_due(pending, now);
    large.hold(&mut pending.paths, now);
}

fn next_sqlite_recheck(rechecks: &BTreeMap<PathBuf, SqliteCommitRecheck>) -> Option<Instant> {
    rechecks
        .values()
        .filter_map(|recheck| {
            SQLITE_COMMIT_RECHECK_DELAYS
                .get(recheck.next)
                .map(|delay| recheck.scanned + *delay)
        })
        .min()
}

#[derive(Debug, Eq, PartialEq)]
enum WatchScanAction {
    /// Nothing changed; do not scan.
    Skip,
    /// Every changed path is a known source; scan only those sources.
    Targeted(Vec<Source>),
    /// A path was removed or is not a known source; rediscover, and scan what is
    /// new or changed.
    Find,
    /// Changes went unseen; rediscover and scan everything.
    Full,
}

#[derive(Default)]
struct PendingWatchChanges {
    paths: BTreeSet<PathBuf>,
    saw_remove: bool,
    saw_rescan: bool,
    /// Whether that is because it is not known what changed.
    lost_track: bool,
}

impl PendingWatchChanges {
    fn require_full_scan(&mut self) {
        self.saw_rescan = true;
        self.paths.clear();
    }

    fn lose_track(&mut self) {
        self.lost_track = true;
        self.require_full_scan();
    }

    /// Takes the sources that a changed path is, or is read along with, out of
    /// `unchanged`.
    fn take_named(&self, index: &SourceIndex, unchanged: &mut BTreeMap<PathBuf, Option<u64>>) {
        let mut along = BTreeSet::new();
        for changed in &self.paths {
            let changed = changed.canonicalize().unwrap_or_else(|_| changed.clone());
            unchanged.remove(&changed);
            if !index.contains_key(&changed) {
                along.extend(telltale_sources::acquisition::read_along_for(&changed));
            }
        }
        if !along.is_empty() {
            unchanged.retain(|path, _| {
                let directory = path.parent().unwrap_or(path);
                let mut clients = index[path].iter().map(|source| source.client);
                !clients.any(|client| along.contains(&(client, directory.to_path_buf())))
            });
        }
    }

    #[cfg(test)]
    fn absorb(&mut self, event: &NotifyEvent) {
        self.absorb_with_filter(event, &WatchPathFilter::default());
    }

    fn absorb_with_filter(&mut self, event: &NotifyEvent, filter: &WatchPathFilter) {
        if !watch_event_is_relevant(event, filter) {
            return;
        }
        // A removal without a path does not say what to look for.
        let removed = matches!(event.kind, EventKind::Remove(_));
        if event.need_rescan() || removed && event.paths.is_empty() {
            self.lose_track();
        }
        if self.saw_rescan {
            return;
        }
        self.saw_remove |= removed;
        for path in &event.paths {
            if let Some(path) = filter.normalize(path) {
                if self.paths.len() == WATCH_PENDING_PATH_CAPACITY && !self.paths.contains(&path) {
                    self.lose_track();
                    return;
                }
                self.paths.insert(path);
            }
        }
    }

    fn is_empty(&self) -> bool {
        self.paths.is_empty() && !self.saw_remove && !self.saw_rescan
    }

    fn scan_action(&self, source_index: &SourceIndex) -> WatchScanAction {
        if self.saw_rescan {
            return WatchScanAction::Full;
        }
        if self.saw_remove {
            return WatchScanAction::Find;
        }
        let mut targets = Vec::new();
        let mut seen_paths = BTreeSet::new();
        for path in &self.paths {
            // One that is gone, as after a rename, has nothing to read.
            let known = path.canonicalize().ok();
            let Some(sources) = known.as_ref().and_then(|path| source_index.get(path)) else {
                return WatchScanAction::Find;
            };
            if seen_paths.insert(known) {
                targets.extend(sources.iter().cloned());
            }
        }
        if targets.is_empty() {
            WatchScanAction::Skip
        } else {
            WatchScanAction::Targeted(targets)
        }
    }
}

fn watch_event_is_relevant(event: &NotifyEvent, filter: &WatchPathFilter) -> bool {
    event.need_rescan()
        || (matches!(event.kind, EventKind::Remove(_))
            && (event.paths.is_empty() || event.paths.iter().any(|path| !filter.ignores(path))))
        || (matches!(event.kind, EventKind::Create(_) | EventKind::Modify(_))
            && event
                .paths
                .iter()
                .any(|path| filter.normalize(path).is_some()))
}

fn watch_paths_equal(left: &Path, right: &Path) -> bool {
    if left == right {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let left = left.as_os_str().encode_wide().collect::<Vec<_>>();
        let right = right.as_os_str().encode_wide().collect::<Vec<_>>();
        let (Ok(left_len), Ok(right_len)) = (i32::try_from(left.len()), i32::try_from(right.len()))
        else {
            return false;
        };
        // SAFETY: both buffers remain live for the supplied UTF-16 unit lengths;
        // ordinal comparison reads only those buffers and performs no path I/O.
        let result = unsafe {
            windows_sys::Win32::Globalization::CompareStringOrdinal(
                left.as_ptr(),
                left_len,
                right.as_ptr(),
                right_len,
                1,
            )
        };
        result == 2
    }
    #[cfg(not(windows))]
    false
}

/// Main-file extensions of the discovered SQLite stores: OpenCode's `.db` and
/// the OpenClaw agent store's `.sqlite`.
fn is_sqlite_store_name(name: &str) -> bool {
    name.ends_with(".db") || name.ends_with(".sqlite")
}

fn watch_event_path_is_relevant(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return true;
    };
    !["-shm", "-journal"]
        .iter()
        .any(|suffix| name.strip_suffix(suffix).is_some_and(is_sqlite_store_name))
}

/// Map SQLite WAL sidecar events onto the main database file and drop `-shm` /
/// `-journal` sidecar events, which fire on reader activity without new
/// persisted data. A configured store's exact names are [`WatchPathFilter`]'s.
fn normalize_watch_event_path(path: &Path) -> Option<PathBuf> {
    if !watch_event_path_is_relevant(path) {
        return None;
    }
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return Some(path.to_path_buf());
    };
    if let Some(base) = name.strip_suffix("-wal")
        && is_sqlite_store_name(base)
    {
        return Some(path.with_file_name(base));
    }
    Some(path.to_path_buf())
}

/// Index already-selected sources by canonical path and count them.
fn watch_index_from_sources(
    sources: Vec<Source>,
    mut discovery: SourceDiscoveryAccounting,
) -> (SourceIndex, SourceDiscoveryAccounting) {
    discovery.operational_source_count = sources.len();
    (index_of(sources), discovery)
}

#[cfg(test)]
mod tests;
