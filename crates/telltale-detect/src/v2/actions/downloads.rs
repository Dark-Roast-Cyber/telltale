//! Downloaded files waiting to be run, found by name.
use super::run_forms::{Names, Runs};
use super::{ACTION_CHAIN_WINDOW_SECONDS, ActionView, NO_FILE, fed_files, saved_files};
use crate::v2::session::{ProcessingError, RetentionBudget};
use std::collections::{BTreeMap, BTreeSet};
use time::{Duration, OffsetDateTime};

/// A download, by its place in [`Downloads::saved`], under each of its names.
type ByName = BTreeMap<String, BTreeSet<usize>>;

/// The downloads of one session, added and looked up in session order.
#[derive(Default)]
pub(super) struct Downloads {
    saved: Vec<Download>,
    /// The last one with a plain name, unless a save to no file came after it.
    last_plain: Option<usize>,
    /// By the name one plain option gives.
    plain: ByName,
    /// By what else a file is found by, see [`Names::saved`].
    keys: ByName,
    latest: Option<OffsetDateTime>,
    /// `plain` as it would be if every plain run took its download, where runs may
    /// leave one, and the places of the downloads some run linked to. See
    /// [`Self::first_time`].
    once: Option<ByName>,
    ran: BTreeSet<usize>,
}

struct Download {
    plain: Option<String>,
    keys: Vec<String>,
    time: OffsetDateTime,
    observation: usize,
    stage: usize,
}

/// A download whose file a later command stage runs.
pub(super) struct ExecutedDownload {
    place: usize,
    plain: bool,
    pub(super) observation: usize,
    /// The stage that runs the file.
    pub(super) stage: usize,
}

impl Downloads {
    /// Downloads that count which runs repeat one, if some runs do not take theirs.
    pub(super) fn counting(repeats: bool) -> Self {
        Self {
            once: repeats.then(ByName::new),
            ..Self::default()
        }
    }

    /// Notes what the observation `at` saves, if it `fetches`, and returns what it
    /// runs: nothing where no download is within the chain window.
    pub(super) fn read(
        &mut self,
        view: &ActionView,
        at: (usize, OffsetDateTime),
        fetches: bool,
        budget: &mut RetentionBudget,
    ) -> Result<Runs, ProcessingError> {
        let (observation, time) = at;
        let saves = match fetches {
            true => saved_files(view, budget)?,
            false => BTreeMap::new(),
        };
        if saves.is_empty() && self.latest.is_none_or(|latest| expired(latest, time)) {
            return Ok(Runs::default());
        }
        let command = view.text("command");
        let spans = &view.stage_spans;
        let mut names = Names::read(&view.commands, command, spans, observation, budget)?;
        for (stage, mut save) in saves {
            // Nothing is kept of it, but the save before it is not repeated after it.
            if save.plain.as_deref() == Some(NO_FILE) {
                self.last_plain = None;
                save.plain = None;
            }
            let keys = names.saved(stage, &save.names, save.below.as_deref(), budget)?;
            if save.plain.is_some() || !keys.is_empty() {
                self.add(save.plain, keys, (observation, stage), time);
            }
        }
        names.runs(&fed_files(view, budget)?, budget)
    }

    /// Adds a file the download stage `at` of an observation writes. Two readings of
    /// one stage are one download; what a later stage adds to one of the same plain
    /// name is found from that stage on.
    fn add(
        &mut self,
        plain: Option<String>,
        mut keys: Vec<String>,
        at: (usize, usize),
        time: OffsetDateTime,
    ) {
        let (observation, stage) = at;
        let last = match plain {
            Some(_) => self.last_plain.map(|last| &self.saved[last]),
            None => self.saved.last(),
        };
        let last = last.filter(|last| {
            last.observation == observation
                && last.plain == plain
                && (plain.is_some() || last.keys == keys)
        });
        let plain = plain.filter(|_| last.is_none());
        if let Some(last) = last {
            keys.retain(|key| !last.keys.contains(key));
        }
        if plain.is_none() && keys.is_empty() {
            return;
        }
        let place = self.saved.len();
        if let Some(name) = &plain {
            for names in [Some(&mut self.plain), self.once.as_mut()] {
                let places = names.map(|names| names.entry(name.clone()).or_default());
                places.map(|places| places.insert(place));
            }
            self.last_plain = Some(place);
        }
        for key in &keys {
            self.keys.entry(key.clone()).or_default().insert(place);
        }
        self.saved.push(Download {
            plain,
            keys,
            time,
            observation,
            stage,
        });
        self.latest = self.latest.max(Some(time));
    }

    /// The earliest download in the chain window whose file the observation `at`
    /// runs, with the first stage that runs it. Plain runs come first. A file
    /// downloaded by the same observation counts only from the stage after its
    /// download.
    pub(super) fn executed(
        &mut self,
        runs: &Runs,
        at: (usize, OffsetDateTime),
        budget: &mut RetentionBudget,
    ) -> Result<Option<ExecutedDownload>, ProcessingError> {
        let plain = first_run(&self.saved, &mut self.plain, &runs.plain, at, budget)?;
        let found = match plain {
            Some(_) => plain,
            None => first_run(&self.saved, &mut self.keys, &runs.files, at, budget)?,
        };
        Ok(found.map(|(place, stage)| ExecutedDownload {
            place,
            plain: plain.is_some(),
            observation: self.saved[place].observation,
            stage,
        }))
    }

    /// Whether the run that [`Self::executed`] just linked is the first of its
    /// download, or would link plainly if every plain run took what it runs. Always
    /// so unless runs that repeat one are counted.
    pub(super) fn first_time(
        &mut self,
        executed: &ExecutedDownload,
        runs: &Runs,
        at: (usize, OffsetDateTime),
        budget: &mut RetentionBudget,
    ) -> Result<bool, ProcessingError> {
        let Some(once) = &mut self.once else {
            return Ok(true);
        };
        let plain = first_run(&self.saved, once, &runs.plain, at, budget)?;
        let name = plain.and_then(|(place, _)| self.saved[place].plain.as_ref());
        if let (Some((place, _)), Some(places)) = (plain, name.and_then(|name| once.get_mut(name)))
        {
            places.remove(&place);
        }
        let place = plain.map_or(executed.place, |(place, _)| place);
        Ok(self.ran.insert(place) || plain.is_some())
    }

    /// Takes a download [`Self::executed`] just returned, so a plain run links once.
    /// Another run leaves it, so that it takes no link from a later plain one.
    pub(super) fn take(&mut self, executed: &ExecutedDownload) {
        if !executed.plain {
            return;
        }
        let Download { plain, keys, .. } = &self.saved[executed.place];
        if let Some(places) = plain.as_ref().and_then(|name| self.plain.get_mut(name)) {
            places.remove(&executed.place);
        }
        for key in keys {
            if let Some(places) = self.keys.get_mut(key) {
                places.remove(&executed.place);
            }
        }
    }
}

fn expired(saved: OffsetDateTime, time: OffsetDateTime) -> bool {
    time - saved > Duration::seconds(ACTION_CHAIN_WINDOW_SECONDS as i64)
}

/// The place in `saved` of the earliest download that one of `runs` runs by its
/// name, with the first stage that does.
fn first_run(
    saved: &[Download],
    names: &mut ByName,
    runs: &BTreeSet<(String, usize)>,
    at: (usize, OffsetDateTime),
    budget: &mut RetentionBudget,
) -> Result<Option<(usize, usize)>, ProcessingError> {
    let (observation, time) = at;
    let mut earliest: Option<(usize, usize)> = None;
    for (name, stage) in runs {
        budget.charge(name.len())?;
        let Some(places) = names.get_mut(name) else {
            continue;
        };
        while let Some(first) = places.first().copied() {
            if !expired(saved[first].time, time) {
                break;
            }
            places.pop_first();
        }
        // Downloads of one file are in session and stage order, so when the first
        // is not before this stage, none is.
        let first = places.first().copied().filter(|first| {
            let first = &saved[*first];
            first.time <= time && (first.observation != observation || first.stage < *stage)
        });
        if let Some(first) = first {
            let found = (first, *stage);
            earliest = Some(earliest.map_or(found, |earliest| earliest.min(found)));
        }
    }
    Ok(earliest)
}

#[cfg(test)]
mod tests;
