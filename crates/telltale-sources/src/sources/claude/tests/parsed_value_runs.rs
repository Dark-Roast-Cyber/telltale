use super::super::native::{PARSED_VALUE_DROP_BYTES as CAP, PARSED_VALUE_DROP_RUN, ParsedValueRun};
use serde_json::Value;

/// Admits one line the way extraction does and returns the run's length and
/// bytes as its record would be built, then after the value is kept.
fn admit(run: &mut ParsedValueRun, line_bytes: usize) -> ((usize, usize), (usize, usize)) {
    run.make_room(line_bytes);
    let building = (run.values.len(), run.bytes);
    run.keep(Value::Null, line_bytes);
    (building, (run.values.len(), run.bytes))
}

#[test]
fn single_lines_under_at_and_over_the_byte_budget() {
    for (line, kept) in [(CAP - 1, true), (CAP, true), (CAP + 1, false)] {
        let mut run = ParsedValueRun::default();
        let expected = if kept { (1, line) } else { (0, 0) };
        assert_eq!(admit(&mut run, line), ((0, 0), expected), "line {line}");
    }
}

#[test]
fn cumulative_lines_fill_the_budget_exactly_and_release_one_byte_over() {
    let mut run = ParsedValueRun::default();
    assert_eq!(admit(&mut run, CAP - 10), ((0, 0), (1, CAP - 10)));
    assert_eq!(admit(&mut run, 10), ((1, CAP - 10), (2, CAP)));
    assert_eq!(admit(&mut run, 0), ((2, CAP), (3, CAP)));
    assert_eq!(admit(&mut run, 1), ((0, 0), (1, 1)));

    let mut run = ParsedValueRun::default();
    admit(&mut run, CAP - 10);
    assert_eq!(admit(&mut run, 11), ((0, 0), (1, 11)));
}

#[test]
fn a_full_run_is_released_before_the_next_value() {
    let mut run = ParsedValueRun::default();
    for index in 0..PARSED_VALUE_DROP_RUN {
        assert_eq!(admit(&mut run, 1), ((index, index), (index + 1, index + 1)));
    }
    assert_eq!(admit(&mut run, 1), ((0, 0), (1, 1)));
}

#[test]
fn oversized_lines_are_built_with_an_empty_run_and_never_kept() {
    // First, interleaved, and last.
    let mut run = ParsedValueRun::default();
    assert_eq!(admit(&mut run, CAP + 1), ((0, 0), (0, 0)));
    admit(&mut run, 100);
    admit(&mut run, 200);
    assert_eq!(admit(&mut run, usize::MAX), ((0, 0), (0, 0)));
    assert_eq!(admit(&mut run, 300), ((0, 0), (1, 300)));
    assert_eq!(admit(&mut run, 8 * 1024 * 1024), ((0, 0), (0, 0)));
}
