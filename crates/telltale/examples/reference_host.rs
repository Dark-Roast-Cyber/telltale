//! A complete embedding host in one file: it finds the session stores of a root, scans
//! them, and keeps each finding once in a SQLite database, also when it is killed at any
//! point. `docs/embedding.md` ("A host's loop") explains each step.
//!
//! Run with: `cargo run -p telltale-core --features opencode-sqlite --example
//! reference_host -- <session-root> <database>`. Each run is one cycle.

use std::error::Error;
use std::time::{Duration, Instant, SystemTime};

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use telltale_core::{
    AcquisitionError, ActionRecordV2, DeliveryNews, DetailedEvaluationOptions, DiscoveryRoot,
    Pipeline, ResumeToken, ScanControl, Source, SourceScan, discover_sources,
    discover_sources_best_effort, path_hash,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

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
    /// Findings to tell somebody about: new ones, and known ones with more.
    pub alerts: usize,
    /// The sources that failed: source ID, code, and when to try again.
    pub failed: Vec<(String, String, &'static str)>,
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
    pipeline: Pipeline,
    options: DetailedEvaluationOptions,
    store: Connection,
}

impl Host {
    pub fn open(pipeline: Pipeline, database: &std::path::Path) -> Result<Self> {
        let store = Connection::open(database)?;
        store.busy_timeout(Duration::from_secs(10))?;
        store.execute_batch(
            "PRAGMA journal_mode = WAL;
            CREATE TABLE IF NOT EXISTS finding (id TEXT PRIMARY KEY, session TEXT,
                replay TEXT, record TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS finding_replay ON finding (replay);
            CREATE TABLE IF NOT EXISTS finding_rule (finding TEXT, rule TEXT,
                PRIMARY KEY (finding, rule));
            CREATE TABLE IF NOT EXISTS delivered (key TEXT PRIMARY KEY, value TEXT NOT NULL,
                finding TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS position (source TEXT, reading TEXT, token TEXT,
                rules TEXT NOT NULL, PRIMARY KEY (source, reading));
            CREATE TABLE IF NOT EXISTS session_event (source TEXT, session TEXT, type TEXT,
                rules TEXT, event TEXT NOT NULL, PRIMARY KEY (source, session, type, rules));
            CREATE TABLE IF NOT EXISTS alert (finding TEXT, rules TEXT);",
        )?;
        let mut options = DetailedEvaluationOptions::default();
        // As the CLI does by default.
        options.process_chain = true;
        Ok(Self {
            pipeline,
            options,
            store,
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
        for source in &sources {
            self.note_rules(source, &rules)?;
            self.read(source, Reading::New, &rules, &mut cycle, at)?;
            if self.position(source, Reading::History)?.is_some() {
                self.read(source, Reading::History, &rules, &mut cycle, at)?;
            }
        }
        Ok(cycle)
    }

    /// Where the stored position was reached with other rules, what lies before it is to
    /// be read again. The position itself stays valid.
    fn note_rules(&mut self, source: &Source, rules: &str) -> Result<()> {
        let work = self.store.transaction()?;
        let changed = work.execute(
            "UPDATE position SET rules = ?2 WHERE source = ?1 AND reading = 'new'
             AND rules <> ?2 AND token IS NOT NULL",
            params![source_key(source), rules],
        )?;
        if changed > 0 {
            work.execute(
                "INSERT OR REPLACE INTO position VALUES (?1, 'history', NULL, ?2)",
                params![source_key(source), rules],
            )?;
        }
        Ok(work.commit()?)
    }

    /// The stored position: `None` if there is none, `Some(None)` if it is the beginning.
    fn position(&self, source: &Source, reading: Reading) -> Result<Option<Option<String>>> {
        let stored = self.store.query_row(
            "SELECT token FROM position WHERE source = ?1 AND reading = ?2",
            params![source_key(source), reading.name()],
            |row| row.get(0),
        );
        Ok(stored.optional()?)
    }

    fn read(
        &mut self,
        source: &Source,
        reading: Reading,
        rules: &str,
        cycle: &mut Cycle,
        at: &mut dyn FnMut(Step),
    ) -> Result<()> {
        let stored = self.position(source, reading)?.flatten();
        let mut token = stored.as_deref().map(ResumeToken::parse).transpose()?;
        loop {
            let deadline = Instant::now() + Duration::from_secs(60);
            let control = ScanControl::new().with_deadline(deadline);
            let scan = self.pipeline.scan_source_resuming_controlled(
                source,
                token.as_ref(),
                &self.options,
                &control,
            )?;
            at(Step::Scanned);
            if let Some(failure) = scan.failure() {
                let regressed = AcquisitionError::ResumeRegressed;
                if failure.acquisition_error() == Some(regressed) && token.is_some() {
                    // The store was replaced. Begin again, with a gap in its history.
                    token = None;
                    continue;
                }
                // The position stays, so the next cycle asks for the same again. A host
                // with many sources waits as long as `retry()` advises.
                let code = failure.unreadable().map(|reason| reason.code());
                let code = code.unwrap_or(failure.code()).to_owned();
                let retry = failure.retry().code();
                cycle.failed.push((source.source_id.clone(), code, retry));
                return Ok(());
            }
            if !self.accept(&scan, reading, rules, cycle, at)? {
                return Ok(());
            }
            token = scan.resume_token().cloned();
        }
    }

    /// Stores what a scan found and the position after it, all or nothing. Returns
    /// whether to scan the source again at once.
    fn accept(
        &mut self,
        scan: &SourceScan,
        reading: Reading,
        rules: &str,
        cycle: &mut Cycle,
        at: &mut dyn FnMut(Step),
    ) -> Result<bool> {
        // Another process with this database waits here, so that both do not find the
        // same action new.
        let behavior = TransactionBehavior::Immediate;
        let work = self.store.transaction_with_behavior(behavior)?;
        for record in scan.action_records_v2() {
            cycle.alerts += usize::from(store_action(&work, &record, at)?);
        }
        store_session_events(&work, scan)?;

        let source = source_key(&scan.source);
        let finished = scan.interruption().is_none();
        // A message dated in the future would hide all that is written before then.
        let ahead = scan.resume_position_ahead_of(SystemTime::now());
        let more = scan.backlog_unfinished() && !ahead && finished;
        match (reading, scan.resume_token()) {
            (Reading::History, _) if finished && !more => {
                work.execute(
                    "DELETE FROM position WHERE source = ?1 AND reading = 'history'",
                    params![source],
                )?;
            }
            (_, Some(token)) if !ahead => {
                work.execute(
                    "INSERT OR REPLACE INTO position VALUES (?1, ?2, ?3, ?4)",
                    params![source, reading.name(), token.as_str(), rules],
                )?;
            }
            _ => {}
        }
        at(Step::PositionStored);
        work.commit()?;
        at(Step::Committed);
        Ok(more)
    }
}

/// Stores one action, and returns whether it is news.
fn store_action(
    work: &Transaction<'_>,
    record: &ActionRecordV2,
    at: &mut dyn FnMut(Step),
) -> Result<bool> {
    let mut known = None;
    let check = record.check_delivered(|key| {
        let stored = work.query_row(
            "SELECT value, finding FROM delivered WHERE key = ?1",
            params![key],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        );
        stored.optional().map(|stored| {
            let (value, finding) = stored?;
            known.get_or_insert(finding);
            Some(value)
        })
    })?;
    at(Step::Compared);
    let news = match check.news() {
        DeliveryNews::Known => false,
        // New rules give each action new keys. What was said of it under the old ones is
        // no news.
        DeliveryNews::New => !said_with_other_rules(work, record)?,
        _ => true,
    };
    // A known action is updated, so it stays one finding.
    let finding = known.unwrap_or_else(|| record.delivery_key());
    if *check.news() != DeliveryNews::Known {
        work.execute(
            "INSERT OR REPLACE INTO finding VALUES (?1, ?2, ?3, ?4)",
            params![
                finding,
                record.session_id,
                record.replay_identity,
                serde_json::to_string(record)?
            ],
        )?;
        for rule in &record.rule_ids {
            work.execute(
                "INSERT OR IGNORE INTO finding_rule VALUES (?1, ?2)",
                params![finding, rule],
            )?;
        }
    }
    if news {
        work.execute(
            "INSERT INTO alert VALUES (?1, ?2)",
            params![finding, record.rule_ids.join(" ")],
        )?;
    }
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

/// Whether the same call is stored with all these rules, whatever its keys are. Calls
/// without a replay identity cannot be told, and count as new.
fn said_with_other_rules(work: &Transaction<'_>, record: &ActionRecordV2) -> Result<bool> {
    let Some(replay) = &record.replay_identity else {
        return Ok(false);
    };
    for rule in &record.rule_ids {
        let said: bool = work.query_row(
            "SELECT EXISTS (SELECT 1 FROM finding JOIN finding_rule ON finding = id
             WHERE replay = ?1 AND rule = ?2)",
            params![replay, rule],
            |row| row.get(0),
        )?;
        if !said {
            return Ok(false);
        }
    }
    Ok(true)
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

fn main() -> Result<()> {
    let mut arguments = std::env::args_os().skip(1);
    let (Some(root), Some(database)) = (arguments.next(), arguments.next()) else {
        return Err("usage: reference_host <session-root> <database>".into());
    };
    let pipeline = Pipeline::builder().build()?;
    let mut host = Host::open(pipeline, database.as_ref())?;
    let root = DiscoveryRoot::Directory(root.into());
    let cycle = host.cycle(&root, &mut |_| {})?;
    println!("{cycle:?}");
    Ok(())
}
