//! What the window shows, and how it changes.

use std::path::Path;

use rune::{Color, TextEdit};
use rune_kit::{Kit, SortDir, TableState};
use telltale_reader::{Event, FeedBatch, Kind, LogReader, Progress, Query, Session, Shown, Store};

pub struct State {
    pub(crate) store: Store,
    /// Positions of the findings the list shows, in its order.
    pub(crate) results: Vec<usize>,
    pub(crate) query: TextEdit,
    pub(crate) table: TableState,
    /// The chosen event's ID. An ID stays right when old events are dropped; a position would not.
    pub(crate) selected: Option<Shown>,
    /// Where that event is now. Kept, because every visible row asks.
    selected_at: Option<usize>,
    timeline: Vec<usize>,
    /// An event to scroll to.
    pub(crate) reveal: Option<Shown>,
    pub(crate) path: Shown,
    log: std::path::PathBuf,
    progress: Progress,
    failure: Option<Shown>,
}

impl State {
    pub fn new(log: &Path) -> Self {
        let mut table = TableState::new().key("findings");
        table.set_sort("time", SortDir::Descending);
        Self {
            store: Store::default(),
            results: Vec::new(),
            query: crate::no_query(),
            table,
            selected: None,
            selected_at: None,
            timeline: Vec::new(),
            reveal: None,
            path: Shown::line(&log.to_string_lossy()),
            log: log.to_path_buf(),
            progress: Progress::Reading,
            failure: None,
        }
    }

    /// Reads the whole log before returning, for tests and pictures.
    pub fn load_now(&mut self) {
        let mut reader = match LogReader::open(&self.log) {
            Ok(reader) => reader,
            Err(e) => return self.fail(&e.to_string()),
        };
        loop {
            match reader.poll() {
                Ok((batch, progress)) => {
                    self.receive(&[batch], progress);
                    if progress != Progress::Reading {
                        return;
                    }
                }
                Err(e) => return self.fail(&e.to_string()),
            }
        }
    }

    pub(crate) fn receive(&mut self, batches: &[FeedBatch], progress: Progress) -> bool {
        let moved = std::mem::replace(&mut self.progress, progress) != progress;
        let changed = self.store.apply(batches);
        if changed {
            self.search();
            self.locate();
        }
        moved || changed
    }

    pub(crate) fn fail(&mut self, message: &str) {
        self.failure = Some(Shown::line(message));
    }

    pub(crate) fn status(&self, k: &Kit) -> (Color, String) {
        match (&self.failure, self.progress) {
            (Some(e), _) => (k.c.danger.icon, format!("Stopped reading: {e}")),
            (None, Progress::Waiting) => (k.c.icon_faint, "Waiting for a log at".into()),
            (None, Progress::Reading) => (k.c.info.icon, "Reading".into()),
            (None, Progress::CaughtUp) => (k.c.success.icon, "Following".into()),
        }
    }

    pub(crate) fn is_waiting(&self) -> bool {
        self.progress == Progress::Waiting
    }

    pub(crate) fn set_query(&mut self, q: &str) {
        self.query = TextEdit::new(q);
        self.search();
    }

    /// Runs the search box over the store and puts the results in the chosen order.
    pub(crate) fn search(&mut self) {
        self.results = self.store.search(&Query::parse(&self.query.text));
        let events = self.store.events();
        if let Some((column, dir)) = self.table.sort() {
            // Results arrive newest first and the sort is stable, so equal rows stay that way.
            self.results.sort_by(|&a, &b| {
                let (a, b) = (&events[a], &events[b]);
                dir.apply(match column {
                    "severity" => (a.severity, a.score).cmp(&(b.severity, b.score)),
                    "finding" => a.headline().cmp(b.headline()),
                    "session" => a.session.cmp(&b.session),
                    "score" => a.score.cmp(&b.score),
                    _ => (a.when, a.seq).cmp(&(b.when, b.seq)),
                })
            });
        }
    }

    pub(crate) fn select(&mut self, id: Shown) {
        self.selected = Some(id.clone());
        self.reveal = Some(id);
        self.locate();
    }

    fn locate(&mut self) {
        let id = self.selected.as_ref();
        self.selected_at = id.and_then(|id| self.store.events().iter().rposition(|e| e.id == *id));
        let events = self.store.events();
        self.timeline = self.chosen().map_or_else(Vec::new, |(_, session)| {
            session.events.iter().copied().filter(|&i| events[i].kind != Kind::SessionSummary).collect()
        });
    }

    /// Chooses row `i` of the list, as a click on it would.
    pub(crate) fn select_row(&mut self, i: usize) {
        if let Some(e) = self.results.get(i).and_then(|&i| self.store.event(i)) {
            let id = e.id.clone();
            self.table.select(id.as_str());
            self.select(id);
        }
    }

    /// The chosen event and its session, while the store still has them.
    pub(crate) fn chosen(&self) -> Option<(&Event, &Session)> {
        let e = self.store.event(self.selected_at?)?;
        Some((e, self.store.session(&e.session)?))
    }

    /// Positions of the chosen session's events that the timeline shows. Telltale's running
    /// summaries only repeat the rows around them.
    pub(crate) fn timeline(&self) -> &[usize] {
        &self.timeline
    }
}
