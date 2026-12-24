//! Which actions keep their record when a source has more than it retains.
use super::{Action, weights};
use crate::v2::retention::{Group, Level, highest, mark_best, whole};
use std::collections::BTreeMap;

/// One session's candidates ranked by its rules and chains.
struct Ranked {
    /// The level each candidate is first kept at, by any of them.
    levels: Vec<Level>,
    groups: Vec<Group>,
}

fn rank<'a, A: Action<'a>>(candidates: &[A]) -> Ranked {
    let mut rules = BTreeMap::<&str, Group>::new();
    for (id, weight) in candidates.iter().flat_map(|c| weights(c, candidates)) {
        let group = rules.entry(id).or_insert_with(|| Group {
            width: 1,
            ..Group::default()
        });
        group.weight = weight.max(group.weight);
        group.matches += 1;
    }
    mark_best(rules.values_mut());
    let mut places = BTreeMap::<&str, usize>::new();
    let levels = candidates
        .iter()
        .map(|candidate| {
            weights(candidate, candidates)
                .map(|(id, _)| {
                    let place = places.entry(id).or_default();
                    let level = rules[id].level_of(*place);
                    *place += 1;
                    level
                })
                .min()
                .unwrap_or(Level::LOWEST)
        })
        .collect::<Vec<_>>();
    Ranked {
        levels,
        groups: rules.into_values().collect(),
    }
}

fn top(sessions: &[Ranked]) -> Level {
    let groups = sessions.iter().flat_map(|session| &session.groups);
    whole(&groups.collect::<Vec<_>>())
}

/// The level each session's candidates are first kept at, by any of their
/// rules, and which of them are kept: all, or the highest level that fits
/// `limit`. A kept action keeps the records of the actions that support it.
pub(super) fn select<'a, A: Action<'a>>(
    sessions: &[&[A]],
    limit: usize,
) -> Vec<Vec<(Level, bool)>> {
    let ranked = sessions
        .iter()
        .map(|session| rank(session))
        .collect::<Vec<_>>();
    let keep = |level| {
        sessions
            .iter()
            .zip(&ranked)
            .map(|(candidates, ranked)| kept(candidates, &ranked.levels, level))
            .collect::<Vec<_>>()
    };
    let level = if sessions.iter().map(|session| session.len()).sum::<usize>() <= limit {
        top(&ranked)
    } else {
        highest(top(&ranked), |level| {
            keep(level).iter().flatten().filter(|kept| **kept).count() <= limit
        })
    };
    ranked
        .iter()
        .zip(keep(level))
        .map(|(ranked, kept)| ranked.levels.iter().copied().zip(kept).collect())
        .collect()
}

/// Which of the candidates read so far [`select`] may still keep once more are
/// read, given that those come after them. The level it chooses can rise with a
/// new match, when one action then takes the places of two rules. So this keeps
/// what the highest level keeps at which each session's rule or chain that
/// keeps most would fit: more matches never make that one keep fewer.
pub(super) fn may_keep<'a, A: Action<'a>>(sessions: &[&[A]], limit: usize) -> Vec<Vec<bool>> {
    let ranked = sessions
        .iter()
        .map(|session| rank(session))
        .collect::<Vec<_>>();
    let level = highest(top(&ranked), |level| {
        let most = |session: &Ranked| session.groups.iter().map(|group| group.kept(level)).max();
        ranked.iter().filter_map(most).sum::<usize>() <= limit
    });
    sessions
        .iter()
        .zip(&ranked)
        .map(|(candidates, ranked)| kept(candidates, &ranked.levels, level))
        .collect()
}

/// The candidates kept at `level`, with every one that supports another kept.
fn kept<'a, A: Action<'a>>(candidates: &[A], levels: &[Level], level: Level) -> Vec<bool> {
    let mut kept = levels.iter().map(|at| *at <= level).collect::<Vec<_>>();
    // Support is never later than what it supports.
    for at in (0..candidates.len()).rev() {
        if !kept[at] {
            continue;
        }
        let completed = candidates[at].completed().iter();
        for index in completed.flat_map(|done| done.support.iter().copied()) {
            if let Ok(support) = candidates.binary_search_by_key(&index, A::index) {
                kept[support] = true;
            }
        }
    }
    kept
}

#[cfg(test)]
mod tests;
