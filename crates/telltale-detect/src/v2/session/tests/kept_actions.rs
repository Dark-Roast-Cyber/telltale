//! Which action records a source over its bounds shows, and which have excerpts.
use super::super::super::DetailedEvaluationOptions;
use super::super::super::actions::ActionEvaluator;
use super::super::super::retention::MAX_RETAINED_PAST_BOUND_BYTES;
use super::*;

#[test]
fn action_records_past_their_limits_are_shortened_then_omitted() {
    let plan = target_plan("command", "marker");
    let observations = (0..600)
        .map(|index| {
            command(
                &format!("call{index:03}"),
                &format!("echo marker {index}"),
                None,
                index as u64,
            )
        })
        .collect::<Vec<_>>();
    let sessions = observations.iter().collect::<Vec<_>>();
    let options = DetailedEvaluationOptions::default();
    let evaluator =
        ActionEvaluator::new(plan.action_export(), &plan.action_rules, &options, None).unwrap();
    let finish = |items: usize, kept: usize, detail: usize| {
        let mut budget = RetentionBudget::new().limiting(true);
        budget.bounds.projection_items = items;
        budget.bounds.kept_actions = kept;
        budget.bounds.action_detail = detail;
        let actions = evaluator.evaluate(&sessions, &mut budget, None).unwrap();
        evaluator
            .finish(vec![(sessions.as_slice(), actions)], &mut budget)
            .unwrap()
    };
    let whole = finish(MAX_PROJECTION_ITEMS, usize::MAX, usize::MAX);
    assert_eq!((whole.omitted, whole.shortened), (0, 0));
    // Past the bound every record is still built, and is the same.
    let past = finish(100, usize::MAX, usize::MAX);
    assert_eq!((past.omitted, past.shortened), (0, 0));
    assert_eq!(past.sessions[0], whole.sessions[0]);

    let short = finish(100, usize::MAX, 0);
    assert_eq!(short.omitted, 0);
    assert!(short.shortened > 500);
    assert_eq!(short.sessions[0].len(), 600);
    let mut shortened = 0;
    for (short, whole) in short.sessions[0].iter().zip(&whole.sessions[0]) {
        assert_eq!(short.coordinate(), whole.coordinate());
        assert_eq!(short.rule_ids(), whole.rule_ids());
        assert_eq!(short.promotion_score(), whole.promotion_score());
        assert_eq!(short.canonical_findings(), whole.canonical_findings());
        assert_eq!(short.replay_identity(), whole.replay_identity());
        assert_eq!(short.timeline_index(), whole.timeline_index());
        shortened += usize::from(short.evidence().is_empty());
    }
    assert_eq!(shortened, short.shortened);

    let some = finish(100, 50, 0);
    assert_eq!(some.omitted, 550);
    let kept = some.sessions[0]
        .iter()
        .map(|action| action.timeline_index())
        .collect::<Vec<_>>();
    assert_eq!(kept, (0..25).chain(575..600).collect::<Vec<_>>());

    // A source that holds much has all its records as long as there is room for them.
    // Without it some are left out, and it is not lost.
    let holding = |left: usize| {
        let mut budget = RetentionBudget::new().limiting(true);
        budget.bounds.projection_items = 100;
        let actions = evaluator.evaluate(&sessions, &mut budget, None).unwrap();
        let most = budget.bounds.compatibility_bytes + MAX_RETAINED_PAST_BOUND_BYTES;
        (budget.items, budget.bytes) = (0, most - left);
        let retained = evaluator.finish(vec![(sessions.as_slice(), actions)], &mut budget);
        // A refusal is forgotten: an error that has nothing to do with room stays one.
        let other = budget.with_room(|_| Err::<(), _>(ProcessingError::Bounds));
        assert!(other.is_err(), "{left}");
        retained.unwrap()
    };
    for left in [MAX_RETAINED_PAST_BOUND_BYTES / 2, 4 << 20] {
        let all = holding(left);
        assert_eq!((all.omitted, all.shortened), (0, 0), "{left}");
        assert_eq!(all.sessions[0], whole.sessions[0]);
    }
    let full = holding(256 << 10);
    let kept = full.sessions[0].len();
    assert_eq!(full.omitted + kept, 600);
    assert!(0 < kept && kept < 600, "{kept}");
    let bare = full.sessions[0].iter();
    let bare = bare.filter(|action| action.evidence().is_empty()).count();
    assert_eq!(full.shortened, bare);
}
