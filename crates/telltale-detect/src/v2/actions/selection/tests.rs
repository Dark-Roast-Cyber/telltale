use super::super::{Candidate, Completed, Hit};
use super::*;
use telltale_rules::{RuleV1CompatibilityModifier, RuleV1CompatibilityRule};

fn rule(id: &str) -> RuleV1CompatibilityRule {
    scored(id, 1)
}

fn scored(id: &str, score: u64) -> RuleV1CompatibilityRule {
    RuleV1CompatibilityRule {
        id: id.to_owned(),
        title: None,
        description: None,
        category: "synthetic".to_owned(),
        detection_class: "security_detection".to_owned(),
        signal_type: "atomic".to_owned(),
        analytic_intent: "synthetic".to_owned(),
        atlas_tags: Vec::new(),
        severity: "low".to_owned(),
        score,
        tags: Vec::new(),
        explanation: "synthetic".to_owned(),
        falsepositives: Vec::new(),
        matchers: Vec::new(),
    }
}

fn modifier() -> RuleV1CompatibilityModifier {
    RuleV1CompatibilityModifier {
        id: "chain.synthetic".to_owned(),
        score: 1,
        detection_class: "correlation".to_owned(),
        signal_type: "correlation".to_owned(),
        analytic_intent: "synthetic".to_owned(),
        atlas_tags: Vec::new(),
        when_all_categories: Vec::new(),
        when_all_rule_ids: Vec::new(),
        link: None,
        falsepositives: Vec::new(),
        explanation: "synthetic".to_owned(),
    }
}

fn candidate<'a>(
    index: usize,
    rules: &[&'a RuleV1CompatibilityRule],
    completed: Option<(&'a RuleV1CompatibilityModifier, usize)>,
) -> Candidate<'a> {
    Candidate {
        index,
        hits: rules
            .iter()
            .map(|rule| Hit {
                rule,
                field: "command",
                range: None,
            })
            .collect(),
        completed: completed
            .into_iter()
            .map(|(modifier, support)| Completed {
                modifier,
                score: 1,
                support: vec![support, index],
            })
            .collect(),
        link: None,
        repeated: 0,
        remainder: None,
    }
}

fn kept_indexes(selected: &[(Level, bool)], candidates: &[Candidate<'_>]) -> Vec<usize> {
    let kept = candidates.iter().zip(selected);
    kept.filter(|(_, (_, kept))| *kept)
        .map(|(candidate, _)| candidate.index)
        .collect()
}

#[test]
fn a_noisy_rule_displaces_no_other_rule_session_or_support() {
    let (noisy, rare, chain) = (rule("synthetic.noisy"), rule("synthetic.rare"), modifier());
    // The rare rule matches one late action, and a chain at 700 rests on 300.
    let busy = (0..1_000)
        .map(|index| match index {
            800 => candidate(index, &[&noisy, &rare], None),
            700 => candidate(index, &[&noisy], Some((&chain, 300))),
            _ => candidate(index, &[&noisy], None),
        })
        .collect::<Vec<_>>();
    let quiet = [candidate(4, &[&noisy], None), candidate(9, &[&rare], None)];
    for (limit, expected) in [
        (0, vec![300, 700]),
        (6, vec![0, 300, 700, 800]),
        (7, vec![0, 300, 700, 800, 999]),
        (9, vec![0, 1, 300, 700, 800, 998, 999]),
    ] {
        for order in [[&busy[..], &quiet[..]], [&quiet[..], &busy[..]]] {
            let selected = select(&order, limit);
            for (candidates, selected) in order.iter().zip(&selected) {
                let kept = kept_indexes(selected, candidates);
                if candidates.len() == quiet.len() {
                    // Only a limit below one match per rule and session shows less.
                    let quiet = if limit == 0 { vec![4] } else { vec![4, 9] };
                    assert_eq!(kept, quiet, "{limit}");
                } else {
                    assert_eq!(kept, expected, "{limit}");
                }
            }
        }
    }
    let heavy = scored("synthetic.heavy", 50);
    let late = [candidate(2, &[&noisy], None), candidate(8, &[&heavy], None)];
    let selected = select(&[&busy, &late], 0);
    assert_eq!(kept_indexes(&selected[1], &late), [8], "not the first one");
    let all = select(&[&busy, &quiet], 1_002);
    assert!(all.iter().flatten().all(|(_, kept)| *kept));
}

/// Records are built by level, so a chain's steps are built before it, and none goes for
/// want of room while the chain stays.
#[test]
fn steps_have_the_level_of_what_they_support() {
    let (noisy, chain, last) = (rule("synthetic.noisy"), modifier(), modifier());
    let candidates = (0..100)
        .map(|index| match index {
            70 => candidate(index, &[&noisy], Some((&chain, 30))),
            90 => candidate(index, &[&noisy], Some((&last, 70))),
            _ => candidate(index, &[&noisy], None),
        })
        .collect::<Vec<_>>();
    let selected = &select(&[&candidates], usize::MAX)[0];
    assert!(selected[30].0 <= selected[70].0 && selected[70].0 <= selected[90].0);
    assert!(selected[90].0 < selected[31].0);
}
