//! Downloaded files waiting to be run, found by name.
use super::run_forms::{Names, Runs};
use super::{ACTION_CHAIN_WINDOW_SECONDS, ActionView, NO_FILE, fed_files, saved_files};
use crate::v2::session::{ProcessingError, RetentionBudget};
use std::collections::{BTreeMap, BTreeSet};
use time::{Duration, OffsetDateTime};

/// A download, by its place in [`Downloads::saved`], under each of its names.
type ByName<F> = BTreeMap<F, BTreeSet<usize>>;

/// What tells files apart: the names themselves, or a digest of each.
pub(super) trait Name: Ord + Clone + AsRef<[u8]> {}

impl<F: Ord + Clone + AsRef<[u8]>> Name for F {}

/// What the commands of one observation do with files.
#[derive(Default)]
pub(super) struct CallFiles<F> {
    /// The files they save a download to, in stage order.
    pub(super) saves: Vec<Save<F>>,
    pub(super) runs: Runs<F>,
}

/// The file a stage saves a download to.
#[derive(Clone)]
pub(super) struct Save<F> {
    pub(super) stage: usize,
    /// Its name where one plain option gives it.
    pub(super) plain: Option<F>,
    /// Whether that option names no file. Nothing is kept of it, but the save
    /// before it is not repeated after it.
    pub(super) nowhere: bool,
    pub(super) keys: Vec<F>,
}

impl CallFiles<String> {
    /// See [`super::links::Commands::files`].
    pub(super) fn read(
        view: &ActionView,
        call: usize,
        fetches: bool,
        waits: bool,
        budget: &mut RetentionBudget,
    ) -> Result<Self, ProcessingError> {
        let saved = match fetches {
            true => saved_files(view, budget)?,
            false => BTreeMap::new(),
        };
        if saved.is_empty() && !waits {
            return Ok(Self::default());
        }
        let command = view.text("command");
        let mut names = Names::read(&view.commands, command, &view.stage_spans, call, budget)?;
        let mut saves = Vec::new();
        names.apart(|names| {
            for (stage, save) in saved {
                let nowhere = save.plain.as_deref() == Some(NO_FILE);
                saves.push(Save {
                    stage,
                    plain: save.plain.filter(|_| !nowhere),
                    nowhere,
                    keys: names.saved(stage, &save.names, save.below.as_deref(), budget)?,
                });
            }
            Ok(())
        })?;
        let runs = names.runs(&fed_files(view, budget)?, budget)?;
        Ok(Self { saves, runs })
    }
}

/// The downloads of one session, added and looked up in session order.
#[derive(Clone)]
pub(super) struct Downloads<F> {
    saved: Vec<Download<F>>,
    /// The last one with a plain name, unless a save to no file came after it.
    last_plain: Option<usize>,
    /// By the name one plain option gives.
    plain: ByName<F>,
    /// By what else a file is found by, see [`Names::saved`].
    keys: ByName<F>,
    latest: Option<OffsetDateTime>,
    /// `plain` as it would be if every plain run took its download, where runs may
    /// leave one, and the places of the downloads some run linked to. See
    /// [`Self::first_time`].
    once: Option<ByName<F>>,
    ran: BTreeSet<usize>,
}

impl<F> Default for Downloads<F> {
    fn default() -> Self {
        Self {
            saved: Vec::new(),
            last_plain: None,
            plain: ByName::new(),
            keys: ByName::new(),
            latest: None,
            once: None,
            ran: BTreeSet::new(),
        }
    }
}

#[derive(Clone)]
struct Download<F> {
    plain: Option<F>,
    keys: Vec<F>,
    time: OffsetDateTime,
    observation: usize,
    stage: usize,
}

/// A download whose file a later command stage runs.
#[derive(Clone)]
pub(super) struct ExecutedDownload {
    place: usize,
    /// By its plain name, which uses the download up.
    pub(super) plain: bool,
    pub(super) observation: usize,
    /// The stage that runs the file.
    pub(super) stage: usize,
}

impl<F: Name> Downloads<F> {
    /// Downloads that count which runs repeat one, if some runs do not take theirs.
    pub(super) fn counting(repeats: bool) -> Self {
        Self {
            once: repeats.then(ByName::new),
            ..Self::default()
        }
    }

    /// Whether a download is within the chain window of `time`.
    pub(super) fn wait(&self, time: OffsetDateTime) -> bool {
        self.latest.is_some_and(|latest| !expired(latest, time))
    }

    /// Notes what the observation `at` saves.
    pub(super) fn save(&mut self, files: &CallFiles<F>, at: (usize, OffsetDateTime)) {
        let (observation, time) = at;
        for save in &files.saves {
            if save.nowhere {
                self.last_plain = None;
            }
            if save.plain.is_some() || !save.keys.is_empty() {
                let (plain, keys) = (save.plain.clone(), save.keys.clone());
                self.add(plain, keys, (observation, save.stage), time);
            }
        }
    }

    /// Adds a file the download stage `at` of an observation writes. Two readings of
    /// one stage are one download; what a later stage adds to one of the same plain
    /// name is found from that stage on.
    fn add(
        &mut self,
        plain: Option<F>,
        mut keys: Vec<F>,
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
        runs: &Runs<F>,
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
        runs: &Runs<F>,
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

    /// Takes a download [`Self::executed`] returned, so a plain run links once.
    /// Another run leaves it, so that it takes no link from a later plain one. Says
    /// whether it was still there.
    pub(super) fn take(&mut self, executed: &ExecutedDownload) -> bool {
        self.set(executed, false)
    }

    /// Puts back what [`Self::take`] took.
    pub(super) fn put_back(&mut self, executed: &ExecutedDownload) {
        self.set(executed, true);
    }

    /// Whether this changed anything.
    fn set(&mut self, executed: &ExecutedDownload, there: bool) -> bool {
        if !executed.plain {
            return false;
        }
        let Download { plain, keys, .. } = &self.saved[executed.place];
        let plain = plain.as_ref().and_then(|name| self.plain.get_mut(name));
        let set = |places: &mut BTreeSet<usize>| match there {
            true => places.insert(executed.place),
            false => places.remove(&executed.place),
        };
        let changed = plain.is_some_and(set);
        for key in keys {
            self.keys.get_mut(key).map(set);
        }
        changed
    }
}

fn expired(saved: OffsetDateTime, time: OffsetDateTime) -> bool {
    time - saved > Duration::seconds(ACTION_CHAIN_WINDOW_SECONDS as i64)
}

/// The place in `saved` of the earliest download that one of `runs` runs by its
/// name, with the first stage that does.
fn first_run<F: Name>(
    saved: &[Download<F>],
    names: &mut ByName<F>,
    runs: &BTreeSet<(F, usize)>,
    at: (usize, OffsetDateTime),
    budget: &mut RetentionBudget,
) -> Result<Option<(usize, usize)>, ProcessingError> {
    let (observation, time) = at;
    let mut earliest: Option<(usize, usize)> = None;
    for (name, stage) in runs {
        budget.charge(name.as_ref().len())?;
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
