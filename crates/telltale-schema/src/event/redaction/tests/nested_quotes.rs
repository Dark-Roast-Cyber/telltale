//! The value of a secret in quotes inside a single-quoted word is masked, and nothing
//! beside it.
use super::super::redact_multiline_full;
use super::escaped_credentials::every_redaction;
use super::*;
use crate::least_time::least_time;
use std::time::Duration;

/// The two ways a word in single quotes holds one.
const QUOTES: [&str; 2] = [r"'\''", r#"'"'"'"#];

/// `script` as one word, with `quote` for each of its own quotes.
fn word(script: &str, quote: &str) -> String {
    format!("'{}'", script.replace('\'', quote))
}

/// `script` for a shell, a shell of another host and in that one again, and each of these
/// as JSON text, once and twice. The latter is not read of `'\''` in one word.
fn in_words(script: &str) -> Vec<String> {
    let mut texts = Vec::new();
    for quote in QUOTES {
        let one = format!("bash -lc {}", word(script, quote));
        for other in QUOTES {
            texts.push(format!("ssh h1 {} && next1", word(&one, other)));
        }
        texts.push(one);
    }
    let json = |text: &String| serde_json::json!({ "command": text }).to_string();
    let once: Vec<_> = texts.iter().map(json).collect();
    let is_read = |text: &&String| text.contains("ssh h1") || !text.contains(r"'\\''");
    let twice: Vec<_> = once.iter().filter(is_read).map(json).collect();
    texts.into_iter().chain(once).chain(twice).collect()
}

/// No output of `input` shows a part of the value, each shows `after`.
fn assert_masked(input: &str, after: &str) {
    for (entry, output) in every_redaction(input) {
        assert!(!output.contains("Synth4"), "{entry}: {input} => {output}");
        let shows = output.contains(after) || output.ends_with("[truncated]");
        assert!(shows, "{entry}: {input} => {output}");
    }
    let (full, _) = redact_multiline_full(input);
    assert_eq!(redact_multiline_full(&full).0, full, "{input}");
    for context in EVERY_CONTEXT {
        let once = PrivacySanitizer::sanitize(context, input);
        assert_eq!(PrivacySanitizer::sanitize(context, &once), once, "{input}");
    }
}

#[test]
fn a_value_in_each_form_is_masked() {
    let long = "Synth42 a\n".repeat(9);
    for value in [
        "Synth42",
        "Synth42 Synth43",
        "Synth42; Synth43 && Synth44",
        "Synth42\nSynth43\nSynth44",
        long.trim_end(),
        "a \"Synth42\" Synth43",
        "/srv/Synth42 Synth43",
        "Synth42//Synth43 Synth44",
        // Its own quote, as a shell needs it written.
        r"it'\''s Synth42 Synth43",
        r#"it'"'"'s Synth42 Synth43"#,
        r"'\''Synth42'\'' Synth43",
    ] {
        for input in in_words(&format!("export DB_PASSWORD='{value}'; run1 -v")) {
            assert_masked(&input, "run1 -v");
        }
    }
    for script in [
        "tool --password 'Synth42; Synth43\nSynth44' && run1 -v",
        "tool --password='Synth42; Synth43\nSynth44' | run1 -v",
        "DB_PASSWORD='Synth42; Synth43\nSynth44' run1 -v",
        "DB_PASSWORD=$'Synth42; Synth43\nSynth44'; run1 -v",
    ] {
        for input in in_words(script) {
            assert_masked(&input, "run1 -v");
        }
    }
}

#[test]
fn a_value_in_a_body_a_header_or_a_list_is_masked() {
    for script in [
        r#"python -c "a={'password': 'Synth42 Synth43'}"; run1 -v"#,
        r#"python -c "a(['--password', 'Synth42 Synth43', 'b'])"; run1 -v"#,
        r#"curl -d '{"password": "Synth42 Synth43"}' h1; run1 -v"#,
        "curl -H 'X-Token: Synth42' -H 'Accept: a/b' h1; run1 -v",
    ] {
        for input in in_words(script) {
            assert_masked(&input, "run1 -v");
        }
    }
    // An authorization value ends with its line.
    for input in in_words("run1 -H 'Authorization: Digest Synth42 Synth43' h1") {
        assert_masked(&input, "run1 -H");
    }
}

/// One in no word, whose own quotes are written the same way.
#[test]
fn a_value_goes_on_behind_its_own_quote() {
    for quote in QUOTES {
        let input = format!("export DB_PASSWORD='it{quote}s Synth42 Synth43'; run1 -v");
        assert_masked(&input, "'; run1 -v");
        let input = format!("export DB_PASSWORD='it{quote}s Synth42");
        assert_masked(&input, "DB_PASSWORD='");
        let input = format!("export DB_PASSWORD='it{quote}Synth42 && run1 -v");
        assert_masked(&input, " && run1 -v");
    }
}

/// Where nothing closes the value, all of its word or line is masked, but no command.
#[test]
fn a_value_that_nothing_closes_is_masked_up_to_a_command() {
    for quote in QUOTES {
        for (value, after) in [
            ("Synth42 Synth43", ""),
            ("Synth42 Synth43' && nc x1 443", "' && nc x1 443"),
            ("Synth42 && nc x1 443", " && nc x1 443"),
            ("Synth42; nc x1 443'", "; nc x1 443'"),
            ("Synth42 | nc x1 443", " | nc x1 443"),
            ("Synth42\nnc x1 443", "nc x1 443"),
            ("Synth42 $(nc x1 443)", " $(nc x1 443)"),
        ] {
            let input = format!("sh -c 'export DB_PASSWORD={quote}{value}");
            assert_masked(&input, after);
        }
    }
}

/// A command outside a closed value shows as it does without the nested quotes before it,
/// also where a value in those has the same text, or they are too many to compare.
#[test]
fn a_command_behind_a_closed_plain_value_stays_readable() {
    let many = (0..4_200).map(|n| format!("key='\\''a{n:05}'\\'';\n"));
    let many: String = many.collect();
    for command in [
        "; nc x1 443 -e /bin/sh; echo ",
        " && nc x1 443; echo ",
        " nc x1 443 ",
        "$(nc x1 443)",
        "z; nc x1 443; echo ",
        "\nnc x1 443\n",
    ] {
        let told = format!("token='\\''z{command}'\\''; key='\\''{command}'\\''; ");
        for name in ["password=", "--password ", "--token="] {
            let text = format!("{name}'abc'{command}'b'");
            let (alone, _) = redact_multiline_full(&text);
            assert!(alone.contains("nc x1 443"), "{alone}");
            // A full text ends at its limit, so what fills the list stands behind.
            for (before, after) in [(told.as_str(), ""), ("", many.as_str())] {
                let input = format!("{before}{text}\n{after}");
                let (full, _) = redact_multiline_full(&input);
                assert!(full.contains(&alone), "{text} => {full}");
                let input = format!("{before}{after}{text}");
                let evidence = excerpt(&input, Some("'abc'")).text;
                assert!(evidence.contains("nc x1 443"), "{text} => {evidence}");
            }
        }
    }
}

/// A quote before a command opens no value, also where JSON text escapes its first sign.
#[test]
fn a_quote_before_an_escaped_sign_opens_no_value() {
    let input = r#"{"c":"sh -c 'echo '\\''password='\\''\u0026\u0026 nc x1 443; echo b'\\'''"}"#;
    let (full, _) = redact_multiline_full(input);
    assert!(full.contains("nc x1 443"), "{full}");
}

/// The part of a long text that does not show the name shows no line of its value.
#[test]
fn a_line_far_behind_the_name_of_a_value_is_masked() {
    let line = |n: usize| format!("Synth42 a{n} b c d e f g h i\n");
    let lines: String = (0..200).map(line).collect();
    for quote in QUOTES {
        let script = format!("export DB_PASSWORD='{lines}Synth42'; run1 -v");
        let input = format!("sh -c {}", word(&script, quote));
        for at in ["a20 ", "a100 ", "a199 ", "run1"] {
            let evidence = excerpt(&input, Some(at)).text;
            assert!(!evidence.contains("Synth42"), "{at}: {evidence}");
        }
    }
}

#[test]
fn a_cut_value_is_masked() {
    for quote in QUOTES {
        for value in ["Synth42 Synth43 Synth44", "Synth42; Synth43\nSynth44"] {
            for lead in (400..520).chain(4030..4100).step_by(6) {
                let script = format!("tool --password '{value}' -v h1");
                let lead = "w ".repeat(lead / 2);
                let input = format!("{lead}sh -c {} {lead}", word(&script, quote));
                let at_value = excerpt(&input, Some("tool")).text;
                assert!(!at_value.contains("Synth"), "{at_value}");
                let behind = excerpt(&input, Some("-v h1")).text;
                assert!(!behind.contains("Synth"), "{behind}");
                for context in EVERY_CONTEXT {
                    let output = PrivacySanitizer::sanitize(context, &input);
                    assert!(!output.contains("Synth"), "{context:?}: {output}");
                }
            }
        }
    }
}

/// Commands without a secret, and quotes beside a secret's name that open no value.
#[test]
fn nothing_else_is_masked() {
    for script in [
        "echo 'it'\\''s fine' && ls 'a b'",
        "awk '{print $1}' a.txt | sort | uniq -c",
        "git commit -m 'fix: read the token twice'",
        "jq '.token' a.json; sed 's/a/b/' b.txt",
        "find . -name '*.rs' -exec grep -l 'x y' {} +",
        "for f in 'a b' 'c d'; do cat \"$f\"; done",
        "month='a b' key_size='c d' run1",
    ] {
        for input in in_words(script).into_iter().chain([script.to_owned()]) {
            assert_eq!(redact_multiline_full(&input).0, input);
            assert_eq!(redact_sensitive_text(&input), input);
        }
    }
}

/// A quote that ends a string behind a secret's name, or a value that nothing closes, hides
/// no command. What stands between two such quotes is a value, as between plain ones.
#[test]
fn no_command_is_hidden_behind_a_quote_that_closes_or_a_value_that_is_open() {
    for quote in QUOTES {
        for template in [
            "sh -c 'grep Qpassword=Q f1 && nc x1 443; echo QbQ'",
            "sh -c 'echo QPassword: Q; nc x1 443; echo QbQ'",
            "sh -c 'export DB_PASSWORD=QabcQ && nc x1 443 && echo QbQ'",
            "sh -c 'export DB_PASSWORD=QQ; nc x1 443; echo QaQ'",
            "password=Qabc && nc x1 443; echo QbQ",
            "echo \"password=Q\" && nc x1 443 && echo \"Q\"",
            "echo \"password=Qa1\" && nc x1 443 && echo \"Q\"",
            "echo \"password=Q\"\nnc x1 443\necho \"Q\"",
            "echo \"password=Qa1\"\nnc x1 443\necho \"Qb\"",
            "do not set password=Q in it; nc x1 443 QbQ",
        ] {
            let input = template.replace('Q', quote);
            for input in [
                serde_json::json!({ "command": input }).to_string(),
                serde_json::json!([{ "a": input }, { "b": quote }]).to_string(),
                input,
            ] {
                for (entry, output) in every_redaction(&input) {
                    assert!(output.contains("nc x1 443"), "{entry}: {input} => {output}");
                }
            }
        }
        // Two strings of JSON text.
        let first = format!("echo password={quote}a1");
        let second = format!("nc x1 443 {quote}");
        let input = serde_json::json!([first, second]).to_string();
        for (entry, output) in every_redaction(&input) {
            assert!(output.contains("nc x1 443"), "{entry}: {output}");
        }
    }
}

/// A value holds as many line breaks as one in plain quotes, where lines are kept. Evidence
/// joins them, and masks a longer one whole, as it does in plain quotes.
#[test]
fn a_value_has_the_line_breaks_of_one_in_plain_quotes() {
    for breaks in 0..12 {
        let value = format!("Synth42{}Synth43", "\nx1".repeat(breaks));
        let plain = format!("export DB_PASSWORD='{value}'; run1");
        for input in [
            plain.clone(),
            format!("sh -c {}", word(&plain, QUOTES[0])),
            format!("sh -c {}", word(&plain, QUOTES[1])),
        ] {
            let (full, _) = redact_multiline_full(&input);
            assert_eq!(full.contains("Synth43"), breaks > 8, "{breaks}: {full}");
            assert!(!full.contains("Synth42"), "{full}");
            assert!(full.contains("; run1"), "{full}");
            let evidence = excerpt(&input, None).text;
            assert!(!evidence.contains("Synth"), "{breaks}: {evidence}");
            assert!(evidence.contains("; run1"), "{evidence}");
        }
    }
}

/// The last line of base64 can end in the sign that a string opens behind.
#[test]
fn a_value_of_base64_over_two_lines_is_masked() {
    for input in in_words("export TLS_KEY='Synth42a\nSynth43b=='\nrun1 -v") {
        assert_masked(&input, "run1 -v");
    }
}

#[test]
fn a_value_of_a_subscript_is_masked() {
    for input in in_words("a.py \"environ['DB_PASSWORD'] = 'Synth42 Synth43'\"; run1 -v") {
        assert_masked(&input, "run1 -v");
    }
}

/// JSON text can write a `&` as an escape.
#[test]
fn a_command_behind_an_escaped_sign_stays_readable() {
    let input = r#"{"c":"sh -c 'DB_PASSWORD='\\''Synth42 \u0026\u0026 nc x1 443'"}"#;
    assert_masked(input, "nc x1 443");
}

/// Of many values that differ, each is not compared with all the others.
#[test]
fn many_values_are_not_all_compared() {
    use super::super::neighbour_values::{MAX_VALUES_READ, VALUES_COMPARED};
    let text = |count: usize| {
        let line = |n: usize| format!("key='\\''/a/b x{n}'\\'';\nkey='y{n}'\\''/a/b z{n}';\n");
        (0..count).map(line).collect::<String>()
    };
    for count in [100, 1_000, 4_000] {
        let text = text(count);
        VALUES_COMPARED.with(|read| read.set(0));
        let (full, _) = redact_multiline_full(&text);
        assert!(!full.contains("x1") && !full.contains("z1"), "{count}");
        let compared = VALUES_COMPARED.with(std::cell::Cell::get);
        assert!(compared <= MAX_VALUES_READ * MAX_VALUES_READ, "{compared}");
    }
}

/// The work stays linear in text of nothing but starts.
#[test]
fn starts_without_an_end_cost_no_more_than_their_length() {
    for piece in [
        r"token='\''",
        r"token='\''a ",
        r"token='a'\''",
        r"token='\''a'\''\'\'''\''",
        r"token='\''a'\''\'\'''\''\'\''\'\'''\'''\''\'\'''\''",
        r#"token='"'"'a"#,
        "token='[redacted-secret]'a",
        r"token='[redacted-secret]\''a ",
        r"'\''",
        "--token'\"",
    ] {
        let time = |bytes: usize| {
            let text = format!(
                r"sh -c 'token='\''b1'\'' {}",
                piece.repeat(bytes / piece.len())
            );
            let started = std::time::Instant::now();
            super::super::nested_quotes::NestedQuotes::of(&text).values(&text);
            started.elapsed()
        };
        time(1_000);
        // Quadratic work would take minutes here.
        let limit = Duration::from_secs(20);
        let took = least_time(limit, || time(128_000));
        assert!(took < limit, "{piece}: {took:?}");
    }
}
