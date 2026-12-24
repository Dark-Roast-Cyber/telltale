//! Downloaded files waiting to be run, found by name.
use super::{ACTION_CHAIN_WINDOW_SECONDS, charge_tokens};
use crate::v2::session::{ProcessingError, RetentionBudget};
use std::collections::{BTreeMap, VecDeque};
use time::{Duration, OffsetDateTime};

/// The downloads of one session, added and looked up in session order.
pub(super) struct Downloads<F> {
    files: BTreeMap<F, VecDeque<Download>>,
    added: usize,
    last: Option<(F, usize)>,
}

impl<F> Default for Downloads<F> {
    fn default() -> Self {
        Self {
            files: BTreeMap::new(),
            added: 0,
            last: None,
        }
    }
}

struct Download {
    order: usize,
    time: OffsetDateTime,
    observation: usize,
    stage: usize,
}

/// A download whose file a later command stage runs.
pub(super) struct ExecutedDownload<F> {
    file: F,
    pub(super) observation: usize,
    /// The stage that runs the file.
    pub(super) stage: usize,
}

impl<F: Ord + Clone> Downloads<F> {
    /// Adds a file the download stage `stage` of `observation` writes.
    pub(super) fn add(&mut self, file: F, time: OffsetDateTime, observation: usize, stage: usize) {
        self.last = Some((file.clone(), observation));
        self.files.entry(file).or_default().push_back(Download {
            order: self.added,
            time,
            observation,
            stage,
        });
        self.added += 1;
    }

    /// Whether the last file added was this one, by the same observation.
    pub(super) fn just_added(&self, file: &F, observation: usize) -> bool {
        self.last
            .as_ref()
            .is_some_and(|(last, at)| last == file && *at == observation)
    }

    /// The earliest download in the chain window among `files`, which command
    /// stages run, with the first stage that runs it. A file downloaded by the
    /// same observation counts only from the stage after its download.
    pub(super) fn executed(
        &mut self,
        files: &[(usize, F)],
        observation: usize,
        time: OffsetDateTime,
    ) -> Option<ExecutedDownload<F>> {
        let mut earliest: Option<(usize, ExecutedDownload<F>)> = None;
        for &(stage, ref file) in files {
            let Some(downloads) = self.files.get_mut(file) else {
                continue;
            };
            while downloads.front().is_some_and(|download| {
                time - download.time > Duration::seconds(ACTION_CHAIN_WINDOW_SECONDS as i64)
            }) {
                downloads.pop_front();
            }
            // Downloads of one file are in session and stage order, so when
            // the first is not before this stage, none is.
            if let Some(first) = downloads.front().filter(|download| {
                download.time <= time
                    && (download.observation != observation || download.stage < stage)
            }) && earliest
                .as_ref()
                .is_none_or(|(order, _)| first.order < *order)
            {
                let executed = ExecutedDownload {
                    file: file.clone(),
                    observation: first.observation,
                    stage,
                };
                earliest = Some((first.order, executed));
            }
        }
        earliest.map(|(_, executed)| executed)
    }

    /// Takes a download [`Self::executed`] just returned, so it links once.
    pub(super) fn take(&mut self, executed: &ExecutedDownload<F>) {
        if let Some(downloads) = self.files.get_mut(&executed.file) {
            downloads.pop_front();
        }
    }
}

/// The files command stages run, each with its stage, by the names downloads are
/// kept under.
pub(super) fn executed_files(
    commands: &[Vec<String>],
    budget: &mut RetentionBudget,
) -> Result<Vec<(usize, String)>, ProcessingError> {
    let mut files = Vec::new();
    for (stage, tokens) in commands.iter().enumerate() {
        for file in stage_files(tokens, budget)? {
            budget.charge(file.len())?;
            files.push((stage, file.to_owned()));
        }
    }
    Ok(files)
}

/// The files one command stage runs, by the names downloads are kept under.
fn stage_files<'a>(
    tokens: &'a [String],
    budget: &mut RetentionBudget,
) -> Result<Vec<&'a str>, ProcessingError> {
    let mut files = Vec::new();
    let Some(first) = tokens.first() else {
        return Ok(files);
    };
    budget.charge(first.len())?;
    if first.contains('/') || first.contains('\\') {
        files.push(first.trim_start_matches("./"));
    }
    if matches!(
        first.as_str(),
        "bash" | "sh" | "zsh" | "python" | "python3" | "node" | "perl" | "ruby"
    ) {
        budget.charge(tokens.get(1).map_or(0, String::len))?;
        files.extend(
            tokens
                .get(1)
                .filter(|script| !script.starts_with('-'))
                .map(|script| script.trim_start_matches("./")),
        );
    } else if matches!(first.to_ascii_lowercase().as_str(), "powershell" | "pwsh") {
        charge_tokens(tokens, budget)?;
        files.extend(
            tokens
                .windows(2)
                .filter(|pair| pair[0].eq_ignore_ascii_case("-File"))
                .map(|pair| pair[1].trim_start_matches("./")),
        );
    }
    Ok(files)
}

#[cfg(test)]
mod tests;
