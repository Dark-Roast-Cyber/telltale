//! What a named value costs to find: its text is read once, however it is made.
use super::super::redact_multiline_full;
use super::*;
use crate::least_time::least_time;
use std::time::Duration;

/// What the times below are compared with: load does not fail them, slow work does.
#[test]
fn only_runs_that_are_all_slow_reach_the_limit() {
    let limit = Duration::from_secs(5);
    for (times, least, runs) in [
        (&[4][..], 4, 1),
        (&[9, 4], 4, 2),
        (&[9, 9, 4], 4, 3),
        (&[9, 8, 7], 7, 3),
        (&[5, 5, 5], 5, 3),
    ] {
        let mut left = times.iter();
        let found = least_time(limit, || Duration::from_secs(*left.next().unwrap()));
        assert_eq!(found, Duration::from_secs(least), "{times:?}");
        assert_eq!(times.len() - left.len(), runs, "{times:?}");
    }
}

/// The work stays linear in text built of nothing but starts.
#[test]
fn starts_without_an_end_cost_no_more_than_their_length() {
    for piece in [
        r#""--password","#,
        r#""name":"a","#,
        r#""value":"#,
        r#"{"name":{"#,
        r#"{"key":[["#,
        "\\\"",
        "'\"",
        "name:",
        "value:",
        "key=",
        "--password ",
        "- --password\n",
        "- name: a_token\n  value: x\n",
        r#"\\\"password\\\":"#,
        r#"{"key":"[redacted-secret]","value":"x[redacted-secret] x[redacted-secret]"},"#,
        "[redacted-secret] ",
        r#"\"--password\",\"x""#,
        r#"\"name\":\"a_token\",\"value\":\"x""#,
        r#"[redacted-secret]\\\"x"#,
        r#""a":1,"#,
        r#"{"value":1,"#,
        r#""token":["x","#,
        r#""token":[redacted-secret]"x","y","#,
        r#"{"name":"a_token","value":"x"},"#,
    ] {
        use super::super::neighbour_values::Neighbours;
        let time = |bytes: usize| {
            let text = format!(
                r#"{{"key":"x","value":"y"}}{}"#,
                piece.repeat(bytes / piece.len())
            );
            let started = std::time::Instant::now();
            Neighbours::new(&text).values(&text);
            started.elapsed()
        };
        time(1_000);
        // Quadratic work would take minutes here.
        let limit = Duration::from_secs(20);
        let took = least_time(limit, || time(128_000));
        assert!(took < limit, "{piece}: {took:?}");
    }
}

/// Nor does one with long runs of what can stand between two parts of a value: each is
/// read once, not again for every part or name around it.
#[test]
fn runs_between_the_parts_of_a_value_are_read_once() {
    use super::super::NamedValues;
    let list = r#"{"password": ["a", "b"]} "#;
    for (head, piece) in [
        ("password: x", "\n"),
        ("password: x", "\r"),
        ("password: x", "\r\n"),
        ("password: x", "\n "),
        ("password: x", "\n\t"),
        ("password: x", " "),
        ("password: x", "\t"),
        (list, "\n"),
        (list, "\r\n"),
        (list, "\n\u{a0}"),
        (list, r"\n"),
        (list, "\n,"),
        (list, "["),
        (list, "{\""),
        (list, "\"[\" 'a' "),
        // Names in a run, each of which holds all behind it.
        (list, "[redacted]="),
        (list, "[redacted-secret]:name="),
        (list, "secret=[redacted-secret]:"),
        ("<a [redacted]=[redacted]=[redacted]=x ", "a "),
        ("npm run \"", "name="),
        ("npm run \"", "name=a/"),
    ] {
        let time = |bytes: usize| {
            let text = format!("{head}{}", piece.repeat(bytes / piece.len()));
            let started = std::time::Instant::now();
            redact_multiline_full(&text);
            let _ = NamedValues::of(&text);
            excerpt(&text, None);
            started.elapsed()
        };
        time(1_000);
        let some = time(12_000);
        // That is 16 times the text, and 256 times the pairs in it.
        let most = some * 64 + Duration::from_millis(700);
        let more = least_time(most, || time(192_000));
        assert!(more < most, "{head:?} {piece:?}: {some:?} {more:?}");
    }
}

/// Nor do many values that end at one place, before a long run that is read behind each.
#[test]
fn a_run_behind_many_values_is_read_once() {
    use super::super::neighbour_values::Neighbours;
    let list = r#"{"password":["x"]} "#;
    for (piece, run) in [
        ("[redacted-secret]:a:", "\n"),
        ("[redacted-secret]:a:", "\""),
        ("[redacted-secret]=", "\\"),
        ("[redacted-secret] ", "\n"),
        ("--token\n", " "),
        ("\"--token\", ", "\r\n"),
        ("secret=", "\u{a0}"),
        ("name:", "' "),
        ("[\"", "\n"),
        ("\\\"", "\t"),
    ] {
        let time = |values: usize| {
            let bytes = 128 * 1024;
            let first = piece.repeat(values);
            let text = format!("{list}{first}{}end", run.repeat(bytes / run.len()));
            let started = std::time::Instant::now();
            Neighbours::new(&text).values(&text);
            started.elapsed()
        };
        time(10);
        // The run is most of the text, so many values before it cost little more than few.
        let few = time(400);
        let most = few * 6 + Duration::from_millis(400);
        let many = least_time(most, || time(6_400));
        assert!(many < most, "{piece:?} {run:?}: {few:?} {many:?}");
    }
}
