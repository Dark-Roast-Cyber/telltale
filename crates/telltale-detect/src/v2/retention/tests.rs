use super::*;
use std::collections::{BTreeMap, BTreeSet};

fn group(matches: usize, chain: &[usize]) -> Group {
    Group {
        ordinal: 0,
        matches,
        width: 1,
        chain: chain.to_vec(),
    }
}

fn kept(group: &Group, level: Level) -> Vec<usize> {
    (0..group.matches)
        .filter(|place| group.keeps(level, *place))
        .collect()
}

#[test]
fn levels_add_the_first_match_then_chains_then_the_last_then_both_ends() {
    let group = group(10, &[4, 5]);
    let levels = (CHAIN - 1..=whole(&[&group]).0)
        .map(|level| kept(&group, Level(level)))
        .collect::<Vec<_>>();
    assert_eq!(
        levels,
        [
            vec![0],
            vec![0, 4, 5],
            vec![0, 4, 5, 9],
            vec![0, 1, 4, 5, 8, 9],
            vec![0, 1, 2, 4, 5, 7, 8, 9],
            vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
            vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        ]
    );
}

/// Only a source with more rules and sessions than it can show gets here.
#[test]
fn every_session_shows_a_match_before_any_shows_a_second_rule() {
    let groups = (0..3)
        .flat_map(|_| {
            (0..4).map(|ordinal| Group {
                ordinal,
                ..group(5, &[2])
            })
        })
        .collect::<Vec<_>>();
    let groups = groups.iter().collect::<Vec<_>>();
    for (limit, rules) in [(0, 1), (3, 1), (5, 1), (6, 2), (11, 3), (12, 4), (23, 4)] {
        let level = fit(&groups, limit);
        let shown = groups
            .iter()
            .map(|group| kept(group, level))
            .collect::<Vec<_>>();
        for (group, shown) in groups.iter().zip(shown) {
            let expected = if group.ordinal < rules {
                vec![0]
            } else {
                vec![]
            };
            assert_eq!(shown, expected, "{limit}");
        }
    }
    let level = fit(&groups, 24);
    assert!(groups.iter().all(|group| kept(group, level) == [0, 2]));
}

#[test]
fn the_counted_cost_of_a_level_is_what_it_keeps() {
    for matches in 0..9 {
        for chain in [vec![], vec![0], vec![1, 2], vec![3], vec![0, 3, 7]] {
            let chain = chain
                .into_iter()
                .filter(|place| *place < matches)
                .collect::<Vec<_>>();
            let group = group(matches, &chain);
            for level in (0..3).chain(CHAIN - 1..CHAIN + 8) {
                assert_eq!(
                    group.kept(Level(level)),
                    kept(&group, Level(level)).len(),
                    "{matches} {chain:?} {level}"
                );
            }
        }
    }
}

#[test]
fn the_level_is_the_highest_that_fits_and_never_below_the_first_match() {
    let groups = [group(1_000, &[500]), group(3, &[]), group(1, &[])];
    let groups = groups.iter().collect::<Vec<_>>();
    let cost = |level| {
        groups
            .iter()
            .map(|group| kept(group, level).len())
            .sum::<usize>()
    };
    for limit in [0, 1, 3, 4, 5, 6, 7, 8, 100, 1_003, 1_004, 5_000] {
        let level = fit(&groups, limit);
        assert!(cost(level) <= limit || level == Level::LOWEST, "{limit}");
        if level < whole(&groups) {
            assert!(cost(Level(level.0 + 1)) > limit, "{limit}");
        }
    }
    // A noisy rule cannot push out another one's evidence.
    let level = fit(&groups, 10);
    assert_eq!(kept(groups[1], level), [0, 1, 2]);
    assert_eq!(kept(groups[2], level), [0]);
}

#[test]
fn a_wide_match_costs_its_width() {
    let mut wide = group(100, &[]);
    wide.width = 3;
    assert_eq!(kept(&wide, fit(&[&wide], 6)).len(), 2);
    assert_eq!(kept(&wide, fit(&[&wide], 11)).len(), 2);
    assert_eq!(kept(&wide, fit(&[&wide], 12)).len(), 4);
}

/// Matches as (rule, order key), where a key is a time, or none, and a
/// sequence. Keeping only what each arrival so far may still need gives the
/// same choice as ranking everything at the end, whatever the arrival order.
#[test]
fn selection_does_not_depend_on_arrival_order() {
    type Key = (bool, Option<u32>, u32);
    let mut state = 7u64;
    let mut next = |bound: u64| {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        (state >> 33) % bound
    };
    for _ in 0..200 {
        let mut matches = (0..next(60) as u32)
            .map(|sequence| {
                let time = (next(5) > 0).then(|| next(6) as u32);
                (next(3) as usize, (time.is_none(), time, sequence))
            })
            .collect::<Vec<(usize, Key)>>();
        let limit = 6 + next(30) as usize;

        // The reference ranks every match once all are known.
        let mut ranked = BTreeMap::<usize, Vec<Key>>::new();
        for (rule, key) in &matches {
            ranked.entry(*rule).or_default().push(*key);
        }
        ranked.values_mut().for_each(|keys| keys.sort_unstable());
        let groups = ranked
            .values()
            .map(|keys| group(keys.len(), &[]))
            .collect::<Vec<_>>();
        let level = fit(&groups.iter().collect::<Vec<_>>(), limit);
        let reference = ranked
            .iter()
            .zip(&groups)
            .map(|((rule, keys), group)| {
                let kept = keys
                    .iter()
                    .enumerate()
                    .filter(|(place, _)| group.keeps(level, *place))
                    .map(|(_, key)| *key)
                    .collect::<BTreeSet<_>>();
                (*rule, kept)
            })
            .collect::<BTreeMap<_, _>>();

        // Arrival in another order, holding only the ends the level so far
        // keeps: the level never rises, so nothing dropped is needed again.
        for index in (1..matches.len()).rev() {
            matches.swap(index, next(index as u64 + 1) as usize);
        }
        let mut counts = BTreeMap::<usize, usize>::new();
        let mut held = BTreeMap::<usize, BTreeSet<Key>>::new();
        let mut level = None;
        for (rule, key) in matches {
            *counts.entry(rule).or_default() += 1;
            held.entry(rule).or_default().insert(key);
            let groups = counts
                .values()
                .map(|count| group(*count, &[]))
                .collect::<Vec<_>>();
            let groups = groups.iter().collect::<Vec<_>>();
            let now = fit(&groups, limit);
            let whole = now == super::whole(&groups);
            assert!(level.is_none_or(|before| whole || now <= before));
            level = (!whole).then_some(now);
            for (keys, group) in held.values_mut().zip(&groups) {
                let (front, back) = now.ends(group);
                while keys.len() > front + back && keys.len() > group.kept(now) {
                    let middle = *keys.iter().nth(front).unwrap();
                    keys.remove(&middle);
                }
            }
        }
        assert_eq!(held, reference);
    }
}
