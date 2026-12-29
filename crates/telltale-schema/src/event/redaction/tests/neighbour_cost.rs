//! What a named value costs to find: its text is read once, however it is made.
use super::super::redact_multiline_full;
use super::*;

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
        assert!(time(128_000).as_secs() < 20, "{piece}");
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
        let (some, more) = (time(12_000), time(192_000));
        // That is 16 times the text, and 256 times the pairs in it.
        let most = some * 64 + std::time::Duration::from_millis(700);
        assert!(more < most, "{head:?} {piece:?}: {some:?} {more:?}");
    }
}
