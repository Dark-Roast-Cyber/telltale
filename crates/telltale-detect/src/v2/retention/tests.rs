use super::*;
use std::collections::{BTreeMap, BTreeSet};

fn group(matches: usize, chain: &[usize]) -> Group {
    Group {
        weight: LIGHT,
        matches,
        width: 1,
        chain: chain
            .iter()
            .map(|place| (*place, Link::new(HEAVY, 0, 1)))
            .collect(),
        best: None,
    }
}

const LIGHT: Weight = Weight(1);
const HEAVY: Weight = Weight(900);

fn kept(group: &Group, level: Level) -> Vec<usize> {
    (0..group.matches)
        .filter(|place| group.keeps(level, *place))
        .collect()
}

#[test]
fn levels_add_the_best_match_then_by_weight_then_from_both_ends() {
    let mut group = group(10, &[4, 5]);
    assert_eq!(
        mark_best([&mut group].into_iter()),
        Some(Link::new(HEAVY, 0, 1))
    );
    let levels = [Level::LOWEST, Level::of(HEAVY), Level::of(LIGHT)]
        .into_iter()
        .chain((DEPTH + 1..=whole(&[&group]).0).map(Level))
        .map(|level| kept(&group, level))
        .collect::<Vec<_>>();
    assert_eq!(
        levels,
        [
            vec![4, 5],
            vec![4, 5],
            vec![0, 4, 5],
            vec![0, 4, 5, 9],
            vec![0, 1, 4, 5, 8, 9],
            vec![0, 1, 2, 4, 5, 7, 8, 9],
            vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
            vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        ]
    );
}

/// The matches behind a link are kept together, and of many links the ones at
/// both ends come before those between them.
#[test]
fn links_are_kept_whole_and_from_both_ends() {
    let mut group = group(100, &[]);
    group.chain = (0..5)
        .flat_map(|link| [0, 3].map(|step| (20 + 10 * link + step, Link::new(HEAVY, link, 5))))
        .collect();
    mark_best([&mut group].into_iter());
    let shown = |level| {
        let mut places = kept(&group, level);
        places.retain(|place| (20..64).contains(place));
        places
    };
    assert_eq!(shown(Level::LOWEST), [20, 23]);
    assert_eq!(shown(Level::FIRST), [20, 23]);
    assert_eq!(shown(Level(DEPTH + 1)), [20, 23, 60, 63]);
    assert_eq!(shown(Level(DEPTH + 2)), [20, 23, 30, 33, 50, 53, 60, 63]);
    assert_eq!(shown(Level(DEPTH + 3)).len(), 10);
}

/// Only a source with more rules and sessions than it can show gets here.
#[test]
fn every_session_shows_its_best_match_then_all_show_the_next_weight() {
    // Three sessions with four rules each, the heaviest last.
    let sessions = (0..3)
        .map(|_| {
            let mut session = (1..=4)
                .map(|weight| Group {
                    weight: Weight(weight * 10),
                    ..group(5, &[])
                })
                .collect::<Vec<_>>();
            mark_best(session.iter_mut());
            session
        })
        .collect::<Vec<_>>();
    let groups = sessions.iter().flatten().collect::<Vec<_>>();
    for (limit, rules) in [(0, 1), (3, 1), (5, 1), (6, 2), (11, 3), (12, 4), (23, 4)] {
        let level = fit(&groups, limit);
        for (at, group) in groups.iter().enumerate() {
            let expected = if at % 4 >= 4 - rules { vec![0] } else { vec![] };
            assert_eq!(kept(group, level), expected, "{limit} {at}");
        }
    }
    let level = fit(&groups, 24);
    assert!(groups.iter().all(|group| kept(group, level) == [0, 4]));
}

#[test]
fn a_weight_is_the_severity_then_the_score() {
    let ascending = [
        Weight::new(Severity::Informational, 0),
        Weight::new(Severity::Informational, u64::MAX),
        Weight::new(Severity::Low, 0),
        Weight::new(Severity::Low, 90),
        Weight::new(Severity::High, 1),
        Weight::new(Severity::High, 999),
        Weight::of_chain(5, []),
        Weight::of_chain(5, [(Severity::Low, 10), (Severity::High, 30)]),
        Weight::of_chain(50, []),
        Weight::new(Severity::Critical, 999),
        Weight::of_chain(5, [(Severity::Critical, 60)]),
        Weight::of_chain(5, [(Severity::Critical, u64::MAX)]),
    ];
    assert!(ascending.is_sorted_by(|a, b| a < b));
    assert_eq!(ascending[ascending.len() - 1], Weight(Weight::MOST));
    // A chain that adds nothing is no reason to show its steps.
    let nothing = Weight::of_chain(0, [(Severity::Critical, 60)]);
    assert_eq!(nothing, Weight::default());
    assert!(Level::of(Weight(Weight::MOST)) > Level::LOWEST);
    assert_eq!(Level::of(Weight::default()), Level(DEPTH));
}

#[test]
fn the_counted_cost_of_a_level_is_what_it_keeps() {
    for matches in 0..9 {
        for chain in [vec![], vec![0], vec![1, 2], vec![3], vec![0, 3, 7]] {
            let chain = chain
                .into_iter()
                .filter(|place| *place < matches)
                .collect::<Vec<_>>();
            for best in [false, true] {
                let mut group = group(matches, &chain);
                if best {
                    mark_best([&mut group].into_iter());
                }
                let weights = [HEAVY, LIGHT].map(|weight| Level::of(weight).0);
                for level in (0..3).chain(weights).chain(DEPTH - 1..DEPTH + 8) {
                    assert_eq!(
                        group.kept(Level(level)),
                        kept(&group, Level(level)).len(),
                        "{matches} {chain:?} {level}"
                    );
                }
            }
        }
    }
}

#[test]
fn the_level_is_the_highest_that_fits_and_never_below_the_first_match() {
    let mut groups = [group(1_000, &[500]), group(3, &[]), group(1, &[])];
    groups
        .iter_mut()
        .for_each(|group| _ = mark_best([group].into_iter()));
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
                let front = now.ends().max(1);
                while keys.len() > group.kept(now) {
                    let middle = *keys.iter().nth(front).unwrap();
                    keys.remove(&middle);
                }
            }
        }
        assert_eq!(held, reference);
    }
}

#[test]
fn a_level_for_things_that_rank_alone_keeps_at_most_the_limit() {
    let level = |values: &[usize], limit| {
        super::fit_levels(values.iter().copied().map(Level).collect(), limit).0
    };
    assert_eq!(level(&[], 3), 0);
    assert_eq!(level(&[7, 2, 9], 3), 9);
    assert_eq!(level(&[7, 2, 9], 2), 8);
    // Equal ones are kept or left out together.
    assert_eq!(level(&[7, 2, 7, 9], 2), 6);
    // The lowest is never refused.
    assert_eq!(level(&[0, 0, 0, 4], 2), 0);
}
