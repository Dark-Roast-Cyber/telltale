//! An embedding host in one file: it finds the session stores of a root, scans them, and
//! keeps each finding once in a SQLite database, also when it is killed at any point.
//! `docs/embedding.md` ("A host's loop") explains each step, and lists there what this
//! host leaves out.
//!
//! Run with: `cargo run -p telltale-core --features opencode-sqlite --example
//! reference_host -- <session-root> <database>`. Each run is one cycle.

use std::collections::BTreeSet;
use std::error::Error;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use telltale_core::{
    AcquisitionError, ActionRecordV2, DeliveryNews, DetailedEvaluationOptions, DiscoveryRoot,
    Pipeline, PipelineError, ResumeToken, ScanControl, Source, SourceScan, discover_sources,
    discover_sources_best_effort, path_hash,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// A source that is not read in this time is only reported.
const LONGEST: Duration = Duration::from_secs(3600);
const SEVERITIES: [&str; 5] = ["informational", "low", "medium", "high", "critical"];

/// Where the host is. A test ends the process at each of these.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Listed,
    Scanned,
    Compared,
    FindingStored,
    EntriesStored,
    PositionStored,
    Committed,
}

/// What one cycle did.
#[derive(Debug, Default)]
pub struct Cycle {
    /// Whether every directory could be listed. If not, a source that is not there may
    /// still exist.
    pub complete_listing: bool,
    /// Records to tell somebody about.
    pub alerts: usize,
    /// Sources that were not read as they should be, in each cycle in which that is so:
    /// source ID, code, and what follows.
    pub notes: Vec<(String, String, &'static str)>,
}

impl Cycle {
    fn note(&mut self, source: &Source, code: &str, follows: &'static str) {
        let id = source.source_id.clone();
        self.notes.push((id, code.to_owned(), follows));
    }
}

/// Why a store is read. Each has a position of its own.
#[derive(Clone, Copy)]
enum Reading {
    /// What is new.
    New,
    /// What earlier rules have read, once more.
    History,
}

impl Reading {
    fn name(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::History => "history",
        }
    }
}

pub struct Host {
    pipeline: Arc<Pipeline>,
    options: DetailedEvaluationOptions,
    store: Connection,
    /// The wall clock.
    pub now: fn() -> SystemTime,
    /// How long one scan may take, until a source needs more.
    pub limit: Duration,
}

impl Host {
    pub fn open(pipeline: Arc<Pipeline>, database: &std::path::Path) -> Result<Self> {
        let store = Connection::open(database)?;
        store.busy_timeout(Duration::from_secs(10))?;
        // A finding is all records of one action. Each record stays as it was, so an
        // alert can show what was found together.
        store.execute_batch(
            "PRAGMA journal_mode = WAL;
            CREATE TABLE IF NOT EXISTS record (id INTEGER PRIMARY KEY, finding TEXT NOT NULL,
                session TEXT, replay TEXT, severity INTEGER NOT NULL, text TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS record_finding ON record (finding);
            CREATE INDEX IF NOT EXISTS record_replay ON record (replay);
            CREATE TABLE IF NOT EXISTS record_rule (record INTEGER, rule TEXT,
                PRIMARY KEY (record, rule));
            CREATE VIEW IF NOT EXISTS finding AS SELECT finding AS id, max(session) AS session,
                max(severity) AS severity FROM record GROUP BY finding;
            CREATE VIEW IF NOT EXISTS finding_rule AS SELECT DISTINCT finding, rule
                FROM record JOIN record_rule ON record = id;
            CREATE TABLE IF NOT EXISTS alert (record INTEGER PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS delivered (key TEXT PRIMARY KEY, value TEXT NOT NULL,
                finding TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS position (source TEXT, reading TEXT, token TEXT,
                rules TEXT NOT NULL, stored_at INTEGER NOT NULL, PRIMARY KEY (source, reading));
            CREATE TABLE IF NOT EXISTS slow (source TEXT PRIMARY KEY, micros INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS session_event (source TEXT, session TEXT, type TEXT,
                rules TEXT, event TEXT NOT NULL, PRIMARY KEY (source, session, type, rules));",
        )?;
        let mut options = DetailedEvaluationOptions::default();
        // As the CLI does by default.
        options.process_chain = true;
        Ok(Self {
            pipeline,
            options,
            store,
            now: SystemTime::now,
            limit: Duration::from_secs(60),
        })
    }

    /// Reads everything once. Call it on a timer, or when a watched directory changes.
    pub fn cycle(&mut self, root: &DiscoveryRoot, at: &mut dyn FnMut(Step)) -> Result<Cycle> {
        let mut cycle = Cycle::default();
        let sources = match discover_sources(root) {
            Ok(sources) => {
                cycle.complete_listing = true;
                sources
            }
            Err(_) => discover_sources_best_effort(root),
        };
        at(Step::Listed);
        let rules = self.pipeline.semantic_provenance(&self.options)?;
        let rules = rules.identity().to_owned();
        let mut waiting = Vec::new();
        for source in sources {
            waiting.push((self.limit_of(&source)?, source));
        }
        // The slow ones last, so that the others do not wait for them.
        waiting.sort_by_key(|(limit, _)| *limit);
        for (limit, source) in &waiting {
            self.note_rules(source, &rules)?;
            for reading in [Reading::New, Reading::History] {
                self.read(source, reading, *limit, &rules, &mut cycle, at)?;
            }
        }
        Ok(cycle)
    }

    fn limit_of(&self, source: &Source) -> Result<Duration> {
        let slow = self.store.query_row(
            "SELECT micros FROM slow WHERE source = ?1",
            params![source_key(source)],
            |row| row.get::<_, u32>(0),
        );
        let slow = slow.optional()?;
        Ok(slow.map_or(self.limit, |micros| Duration::from_micros(micros.into())))
    }

    /// Where the stored position was reached with other rules, what lies before it is to
    /// be read again. The position itself stays valid.
    fn note_rules(&mut self, source: &Source, rules: &str) -> Result<()> {
        let work = self.store.transaction()?;
        let changed = work.execute(
            "UPDATE position SET rules = ?2 WHERE source = ?1 AND reading = 'new'
             AND rules <> ?2",
            params![source_key(source), rules],
        )?;
        if changed > 0 {
            work.execute(
                "INSERT OR REPLACE INTO position VALUES (?1, 'history', NULL, ?2, 0)",
                params![source_key(source), rules],
            )?;
        }
        Ok(work.commit()?)
    }

    fn read(
        &mut self,
        source: &Source,
        reading: Reading,
        limit: Duration,
        rules: &str,
        cycle: &mut Cycle,
        at: &mut dyn FnMut(Step),
    ) -> Result<()> {
        let stored = self.store.query_row(
            "SELECT token, stored_at FROM position WHERE source = ?1 AND reading = ?2",
            params![source_key(source), reading.name()],
            |row| Ok((row.get::<_, Option<String>>(0)?, row.get::<_, i64>(1)?)),
        );
        let stored = stored.optional()?;
        if stored.is_none() && matches!(reading, Reading::History) {
            return Ok(());
        }
        let (text, stored_at) = stored.unwrap_or_default();
        let mut token = text
            .as_deref()
            .and_then(|text| ResumeToken::parse(text).ok());
        // Whether the stored position is left as it is, for later or for a person. Until
        // then the newest part of the store is read in each cycle, without a position.
        let mut keep = text.is_some() && token.is_none();
        if keep {
            cycle.note(source, "position_unreadable", "position_kept");
        } else if token.is_some() && millis((self.now)()) < stored_at {
            // New messages can have a time before this position, where it does not look.
            cycle.note(source, "clock_set_back", "position_kept");
            (token, keep) = (None, true);
        } else if token.is_none() {
            // Not read yet: all that the store holds, not only its newest messages.
            token = ResumeToken::from_earliest(source);
        }
        // One time for all windows that this reads: what is written meanwhile can be dated
        // before a window that was read already. The next cycle reads that part again.
        let began = Some((self.now)());
        loop {
            let control = ScanControl::new().with_deadline(Instant::now() + limit);
            let scan = self.pipeline.scan_source_resuming_controlled(
                source,
                token.as_ref(),
                &self.options,
                &control,
            );
            if matches!(scan, Err(PipelineError::InvalidResumeToken)) && token.is_some() {
                cycle.note(source, "position_unreadable", "position_kept");
                (token, keep) = (None, true);
                continue;
            }
            let scan = scan?;
            at(Step::Scanned);
            if let Some(failure) = scan.failure() {
                let regressed = AcquisitionError::ResumeRegressed;
                if failure.acquisition_error() == Some(regressed) && token.is_some() {
                    // The newest messages were deleted, or the store was replaced.
                    cycle.note(source, "resume_regressed", "history_gap");
                    token = None;
                    continue;
                }
                // The position stays, so the next cycle asks for the same again.
                let code = failure.unreadable().map(|reason| reason.code());
                let code = code.unwrap_or(failure.code());
                cycle.note(source, code, failure.retry().code());
                return Ok(());
            }
            let began = began.filter(|_| !keep);
            self.accept(&scan, reading, rules, began, cycle, at)?;
            if let Some(stop) = scan.interruption() {
                // It would stop at the same place again.
                let more = (limit * 2).min(LONGEST);
                self.store.execute(
                    "INSERT OR REPLACE INTO slow VALUES (?1, ?2)",
                    params![source_key(source), u32::try_from(more.as_micros())?],
                )?;
                let last = limit >= LONGEST;
                let follows = if last {
                    "never_read_whole"
                } else {
                    "more_time"
                };
                cycle.note(source, stop.code(), follows);
                return Ok(());
            }
            if !scan.backlog_unfinished() {
                return Ok(());
            }
            token = scan.resume_token().cloned();
        }
    }

    /// Stores what a scan found and the position after it, all or nothing. `began` is
    /// when the reading did, or `None` where the stored position is to be kept.
    fn accept(
        &mut self,
        scan: &SourceScan,
        reading: Reading,
        rules: &str,
        began: Option<SystemTime>,
        cycle: &mut Cycle,
        at: &mut dyn FnMut(Step),
    ) -> Result<()> {
        // Another process with this database waits here, so that both do not find the
        // same action new.
        let behavior = TransactionBehavior::Immediate;
        let work = self.store.transaction_with_behavior(behavior)?;
        let mut alerts = 0;
        for record in scan.action_records_v2() {
            alerts += usize::from(store_action(&work, &record, at)?);
        }
        store_session_events(&work, scan)?;

        let source = source_key(&scan.source);
        let to_the_end = scan.interruption().is_none() && !scan.backlog_unfinished();
        let read_all = to_the_end && matches!(reading, Reading::History);
        if began.is_some() && read_all {
            work.execute(
                "DELETE FROM position WHERE source = ?1 AND reading = 'history'",
                params![source],
            )?;
        } else if let Some(began) = began
            // It goes back far enough for what is written late.
            && let Some(token) = scan.resume_token_to_store(began)
        {
            let token = token.as_str();
            work.execute(
                "INSERT OR REPLACE INTO position VALUES (?1, ?2, ?3, ?4, ?5)",
                params![source, reading.name(), token, rules, millis(began)],
            )?;
        }
        at(Step::PositionStored);
        work.commit()?;
        cycle.alerts += alerts;
        at(Step::Committed);
        Ok(())
    }
}

/// Stores one action, and returns whether it is news.
pub fn store_action(
    work: &Transaction<'_>,
    record: &ActionRecordV2,
    at: &mut dyn FnMut(Step),
) -> Result<bool> {
    // What is stored of the same action, under any of its keys.
    let mut findings = Vec::new();
    let check = record.check_delivered(|key| {
        let stored = work.query_row(
            "SELECT value, finding FROM delivered WHERE key = ?1",
            params![key],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        );
        stored.optional().map(|stored| {
            let (value, finding) = stored?;
            findings.push(finding);
            Some(value)
        })
    })?;
    at(Step::Compared);
    // New rules give each action new keys, but not a new replay identity.
    if let Some(replay) = &record.replay_identity {
        let mut same = work.prepare_cached("SELECT finding FROM record WHERE replay = ?1")?;
        for finding in same.query_map(params![replay], |row| row.get(0))? {
            findings.push(finding?);
        }
    }
    let finding = findings.first().cloned();
    let finding = finding.unwrap_or_else(|| record.delivery_key());
    let severity = SEVERITIES.iter().position(|name| *name == record.severity);
    let severity = i64::try_from(severity.ok_or("unknown severity")?)?;
    let news = *check.news() != DeliveryNews::Known
        && says_more(work, &findings, &record.rule_ids, severity)?;
    if news {
        let text = serde_json::to_string(record)?;
        work.execute(
            "INSERT INTO record (finding, session, replay, severity, text)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                finding,
                record.session_id,
                record.replay_identity,
                severity,
                text
            ],
        )?;
        let id = work.last_insert_rowid();
        for rule in &record.rule_ids {
            let insert = "INSERT OR IGNORE INTO record_rule VALUES (?1, ?2)";
            work.execute(insert, params![id, rule])?;
        }
        work.execute("INSERT INTO alert VALUES (?1)", params![id])?;
    }
    // An interrupted scan does not give the replay identity, a later one does.
    work.execute(
        "UPDATE record SET replay = ?2 WHERE finding = ?1 AND replay IS NULL",
        params![finding, record.replay_identity],
    )?;
    at(Step::FindingStored);
    for (key, value) in check.entries() {
        work.execute(
            "INSERT OR REPLACE INTO delivered VALUES (?1, ?2, ?3)",
            params![key, value, finding],
        )?;
    }
    at(Step::EntriesStored);
    Ok(news)
}

/// Whether a rule or the severity goes beyond all records of these findings together.
fn says_more(
    work: &Transaction<'_>,
    findings: &[String],
    rules: &[String],
    severity: i64,
) -> Result<bool> {
    let mut said = BTreeSet::new();
    let mut highest = -1;
    for finding in findings.iter().collect::<BTreeSet<_>>() {
        let mut stored = work.prepare_cached(
            "SELECT rule, severity FROM record JOIN record_rule ON record = id
             WHERE finding = ?1",
        )?;
        let mut stored = stored.query(params![finding])?;
        while let Some(row) = stored.next()? {
            said.insert(row.get::<_, String>(0)?);
            highest = highest.max(row.get(1)?);
        }
    }
    Ok(severity > highest || rules.iter().any(|rule| !said.contains(rule)))
}

/// Session events have a new ID in each scan and describe the session as that scan saw
/// it. So the latest replaces the one before, and none is an alert.
fn store_session_events(work: &Transaction<'_>, scan: &SourceScan) -> Result<()> {
    for event in &scan.events {
        work.execute(
            "INSERT OR REPLACE INTO session_event VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                source_key(&scan.source),
                event.session_id,
                event.event_type,
                event.rule_ids.join(" "),
                serde_json::to_string(event)?
            ],
        )?;
    }
    Ok(())
}

fn source_key(source: &Source) -> String {
    format!("{} {}", source.source_id, path_hash(&source.path))
}

fn millis(time: SystemTime) -> i64 {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    i64::try_from(since.as_millis()).unwrap_or(i64::MAX)
}

fn main() -> Result<()> {
    let mut arguments = std::env::args_os().skip(1);
    let (Some(root), Some(database)) = (arguments.next(), arguments.next()) else {
        return Err("usage: reference_host <session-root> <database>".into());
    };
    let pipeline = Pipeline::builder().build()?;
    let mut host = Host::open(Arc::new(pipeline), database.as_ref())?;
    let root = DiscoveryRoot::Directory(root.into());
    let cycle = host.cycle(&root, &mut |_| {})?;
    println!("{cycle:?}");
    Ok(())
}
