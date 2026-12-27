//! How the values that the kept texts name are compared with those of the whole list.
use super::*;

thread_local! {
    pub(super) static COMPARED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Ranges in order, none of which overlap, though some touch.
fn ranges(next: &mut impl FnMut(usize) -> usize) -> Vec<Range<usize>> {
    let mut at = 0;
    let ranges = (0..next(7)).map(|_| {
        let start = at + next(4);
        at = start + 1 + next(5);
        start..at
    });
    ranges.collect()
}

#[test]
fn values_are_held_where_a_comparison_of_each_with_all_says_so() {
    let mut state = 7_u64;
    let mut next = |below: usize| {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        (state >> 33) as usize % below
    };
    let mut held = 0;
    for _ in 0..100_000 {
        let found = ranges(&mut next);
        // Half of the time parts of what was found, else any.
        let mut values = ranges(&mut next);
        if next(2) == 0 {
            values = found.clone();
            values.retain(|_| next(3) > 0);
            for value in &mut values {
                value.start += next(value.len());
            }
        }
        let of_all = values.iter().all(|value| {
            let holds = |found: &Range<usize>| found.start <= value.start && value.end <= found.end;
            found.iter().any(holds)
        });
        assert_eq!(all_held(&values, &found), of_all, "{values:?} {found:?}");
        held += usize::from(of_all);
    }
    assert!((20_000..80_000).contains(&held), "{held}");
}

/// A text with many values costs in proportion to them.
#[test]
fn many_values_in_one_text_are_compared_in_one_pass() {
    let compared = |count: usize| {
        let values = (0..count).map(|at| format!("\"synthetic{at}\""));
        let list = values.collect::<Vec<_>>().join(",");
        let texts = [format!("{{\"token\":[{list}]}}"), "left out".to_owned()];
        let texts = texts.into_iter().enumerate().collect::<BTreeMap<_, _>>();
        let before = COMPARED.get();
        let withheld = beside_a_cut(&texts, &BTreeSet::from([0]), &mut usize::MAX.clone());
        assert!(withheld.is_empty());
        COMPARED.get() - before
    };
    let [few, many] = [500, 5_000].map(compared);
    assert!(few >= 500, "{few}");
    assert!(many <= 12 * few, "{few} {many}");
}
