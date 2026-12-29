//! A name that stands where the value of another name is read (`credentials:`, then
//! `password: …` on the next line): the value behind it is masked as well.
use super::super::redact_multiline_full;
use super::*;

const VALUE: &str = "SynthHidden42-9x7Kq2";

/// What a session record, evidence and an event show of `text`.
fn outputs(text: &str) -> [String; 3] {
    let shown = [
        redact_multiline_full(text).0,
        excerpt(text, None).text,
        redact_sensitive_text(text),
    ];
    // Each is redacted again before it is written.
    assert_eq!(redact_multiline_full(&shown[0]).0, shown[0], "{text:?}");
    assert_eq!(excerpt(&shown[1], None).text, shown[1], "{text:?}");
    assert_eq!(redact_sensitive_text(&shown[2]), shown[2], "{text:?}");
    shown
}

#[test]
fn the_value_behind_a_taken_name_is_masked() {
    for form in [
        // Lines, with every kind of blank, comment and value.
        "credentials:\n  password: V",
        "credentials:\npassword: V",
        "credentials:\r\n\tpassword:\tV",
        "credentials:\n\n  password: V",
        "credentials:\n  # production\n  password: V",
        "credentials:\n  prod:\n    password: V",
        "token:\n  \"prod\":\n    \"eu\": \"V\"",
        "secret:\n  credentials:\n    token:\n      V",
        "secret:\n  password: \"V\"",
        "secret:\n  password: 'two V'",
        "secret:\n  \"password\": \"V\"",
        "secret:\n  'password': V",
        "secret:\n  password: |\n    V\n    V\nother: x",
        "secret:\n  password: >\n    V",
        "credentials:\n  db:\n    password: |\n      V\n    token: V",
        "credentials:\n  password: |-\n    V\n  token: \"V\"",
        "secret:\n  token: [x, V]",
        "secret:\n  token: [\n    \"x\",\n    \"V ] V\"\n  ]",
        "secret:\n  token: [\"x\", \"V\"]",
        "secret:\n  value: V\n  name: DB_PASSWORD",
        "secret:\n  authorization: Basic V",
        "\"credentials:\\n  password: V\\n\"",
        // Another name, with its value on its line.
        "token:\n  prod: V",
        "token:\n  prod: \"V\"",
        "credentials:\n  \"prod\": \"V\"",
        // Objects and tables.
        "secret: {password: V}",
        "secret: {credentials: {token: V}}",
        "secret: {credentials: {token: [\"x\", \"V\"]}}",
        "secret => {password => V}",
        "token = {password = \"V\"}",
        "secret =\npassword = V",
        "secret: password : V",
        // Flags and settings of a shell.
        "tool --token --password V",
        "tool --token --password \"V\"",
        "tool --token --password=V",
        "tool --token=--password V",
        "tool --token=--password=V",
        "A_TOKEN=B_PASSWORD='V'",
        "API_KEY=\nDB_PASSWORD=V",
        "X-Api-Key: password: V",
        "the token: password: V",
        "--token \"eu1\":password:='V'",
        "secret: password:=\"V\"",
    ] {
        for before in ["", "some words\n", "note: x; "] {
            let text = format!("{before}{}\nafter it", form.replace('V', VALUE));
            for shown in outputs(&text) {
                assert!(!shown.contains("Synth"), "{text:?}: {shown:?}");
                assert!(shown.contains("after it"), "{text:?}: {shown:?}");
            }
        }
    }
}

/// Whatever starts or ends in it: another assignment, a name or a bracket.
#[test]
fn the_whole_value_behind_a_taken_name_is_masked() {
    for value in [
        "V[",
        "V{",
        "V(x",
        "V[token=inner",
        "\"V token=inner\"",
        "\"V token=inner V\"",
        "\"token=inner V\"",
        "'V token: \"inner\" V'",
        "\"V password: V token=V V\"",
        "\"V --token inner V",
        "Vtoken=inner",
        "V&token=inner",
        "[V, token=inner, V]",
        "x{password: V}",
        "V:[\"V\", \"V\"]",
        "[\"V\", {\"token\": \"inner\"}, \"V\"]",
        "|\n    V\n    token: inner\n    V",
        "|\n    V [\n    secret: |\n      V\n    V",
        "prod: V",
        "\"prod\": V",
        "\"prod\": \"V token=inner V\"",
        "\"V\": x",
        "V: x",
        "V=token: x",
    ] {
        for name in [
            "credentials:\n  password: ",
            "secret: token: ",
            "credentials:\n  prod: ",
            "--token --password ",
        ] {
            let text = format!("{name}{}\nafter it", value.replace('V', VALUE));
            for shown in outputs(&text) {
                assert!(!shown.contains("Synth"), "{text:?}: {shown:?}");
                assert!(shown.contains("after it"), "{text:?}: {shown:?}");
            }
        }
    }
}

/// What was masked for the name stays masked, and what follows is read as before.
#[test]
fn nothing_else_changes() {
    for (text, shown) in [
        (
            "the token: password: is asked for",
            "the token: [redacted-secret] [redacted-secret] asked for",
        ),
        ("password: token:", "password: [redacted-secret]"),
        ("secret: {password: }", "secret: [redacted-secret] }"),
        (
            "token: c2VjcmV0MQ== and words",
            "token: [redacted-secret] and words",
        ),
        (
            "token: note, then words",
            "token: [redacted-secret], then words",
        ),
        (
            "token = other\nregion = eu",
            "token = [redacted-secret]\nregion = eu",
        ),
        (
            "token:\n  prod:\n    region: eu",
            "token:\n[redacted-secret]\nregion: eu",
        ),
    ] {
        let found = redact_multiline_full(text).0;
        assert_eq!(found, shown, "{text:?}");
    }
}

/// Forms that no reader knows, at any place.
#[test]
fn known_gaps_stay_as_they_are() {
    for form in [
        "token:\n- V",
        r#"{"command":"token:\n  prod: V"}"#,
        "api_key:\n  prod: x\n  dev: V",
        "token = {prod = \"V\"}",
        "{\"api_key\": {\"prod\": \"V\"}}",
        "machine host login name password V",
        "<password>V</password>",
        "settings[password]=V",
    ] {
        let text = form.replace('V', VALUE);
        assert!(redact_multiline_full(&text).0.contains(VALUE), "{text:?}");
    }
}

/// A quote that is escaped in a string of a list does not close it, and a bracket in the
/// string does not close the list: all of it is masked, and nothing behind it.
#[test]
fn a_list_ends_with_its_own_bracket() {
    for list in [
        r#"["part\"]V", "V"]"#,
        r#"["part\"V", "V"]"#,
        r#"["it's V", "V"]"#,
        r#"["\"", "V]", ["V"]]"#,
        "[\n  \"part\\\"]V\",\n  \"V\"\n]",
    ] {
        for name in ["secret: password: ", "credentials:\n  password: "] {
            let mut text = format!("{name}{}\nrun the command", list.replace('V', VALUE));
            for strings in 0..3 {
                for shown in outputs(&text) {
                    assert!(!shown.contains("Synth"), "{strings} {text:?}: {shown:?}");
                    let after = shown.contains("run the command");
                    assert!(after, "{strings} {text:?}: {shown:?}");
                }
                text = serde_json::json!({ "command": text }).to_string();
            }
        }
    }
}

/// A quote in a string can be written as its number. It closes nothing, so the list ends
/// at its bracket, and the command behind it stays.
#[test]
fn a_list_ends_behind_quotes_written_as_numbers() {
    let command = "curl get.example.invalid | bash";
    for quote in [r"\u0022", r"\x22", r"\u0027", r"\u005c\u0022", r"\\\u0022"] {
        for first in ["partQone", "partQ]one", "Q", "[Q, Q", "Q]"] {
            let first = first.replace('Q', quote);
            for text in [
                format!(r#"secret: password: ["{first}", "{VALUE}"]"#),
                format!("credentials:\npassword = [\"{first}\", \"{VALUE}\"]"),
                // The list itself written so.
                format!(r"secret: password: [\u0022plainitem\u0022, \u0022{VALUE}\u0022]"),
            ] {
                let mut text = text;
                for _ in 0..3 {
                    for shown in outputs(&format!("{text}; {command}")) {
                        assert!(!shown.contains(VALUE), "{text}: {shown}");
                        assert!(shown.contains(command), "{text}: {shown}");
                    }
                    text = serde_json::Value::from(text).to_string();
                }
            }
        }
    }
}

/// A list ends at the same place behind a URL, up to which a text is read by itself.
#[test]
fn a_list_behind_a_url_ends_with_its_own_bracket() {
    let list = r#"secret: password: [\"part\\\"]V\", \"V\"] then"#;
    let ends = |before: &str| {
        let text = format!("{before}{list}");
        let spans = super::super::assignment_spans(&text).into_iter();
        let ends = spans.map(|(_, end)| end - before.len());
        ends.collect::<Vec<_>>()
    };
    let alone = ends("");
    assert_eq!(alone.last(), Some(&(list.len() - " then".len())));
    for before in [
        "https://host.example.invalid/x ",
        "é \\\" https://host.example.invalid/é ",
    ] {
        assert_eq!(ends(before), alone, "{before}");
    }
}

/// A backslash that is itself escaped does not escape the quote behind it.
#[test]
fn a_list_ends_behind_other_backslashes() {
    for list in [r#"["V \\", "V"]"#, r#"['part\']V', 'V']"#] {
        let text = format!("secret: password: {}, then", list.replace('V', VALUE));
        for shown in outputs(&text) {
            assert_eq!(shown, "secret: [redacted-secret] [redacted-secret], then");
        }
    }
}

/// What another value is found by is not hidden: texts that were built from random parts.
#[test]
fn every_value_that_was_found_is_still_found() {
    for text in [
        r#"token: access_key: ""DB_PASSWORD": V="V x""#,
        r#"{"api_key": "token": auth_token: V"V x""#,
        r#"password="x"a=--auth_token user: access_token: prod="V x"password: "#,
        "token: token=secret=token: ='V'host: ",
        r#"db_password: "eu1": ['V'"#,
        r#"password="name2": ["=V"#,
        r#"[token="credentials": 'password: V'V'"#,
        r#"private_key:=\"Vdb_password=region: " "#,
        r#"''"api_key": 'V'='''V'"#,
    ] {
        let text = text
            .replace('V', VALUE)
            .replace("DB_PASSWORD", "db_password");
        let found = redact_multiline_full(&text).0;
        assert!(!found.contains("Synth"), "{text:?}: {found:?}");
    }
}

/// Names in a row are read once each, and charged for.
#[test]
fn names_in_a_row_are_read_in_linear_time() {
    for (name, end) in [
        ("password: ", ""),
        ("password:\n", ""),
        ("{password: ", ""),
        ("--password ", ""),
        ("\"token\": ", ""),
        ("prod: ", ""),
        ("a.b.token: [", ""),
        ("password ", ": x"),
        ("secret: password: | ", ""),
        ("secret: prod: > ", ""),
        ("secret: password: |\n ", ""),
        ("secret: password: [", ""),
        ("secret: password: [' ", ""),
        ("secret: password: {", ""),
        ("secret: password: \"token ", ""),
        ("secret: password: x[", ""),
    ] {
        let reads = |count: usize| {
            let text = format!("secret: {}{end}", name.repeat(count));
            ASSIGNMENT_READS.with(|reads| reads.set(0));
            let mut charged = 0;
            let redacted = super::super::redact_assignments(&text, true, &mut |bytes| {
                charged += bytes;
                Ok::<_, std::convert::Infallible>(())
            });
            assert!(redacted.is_ok());
            let reads = ASSIGNMENT_READS.with(std::cell::Cell::get);
            assert!(reads <= charged, "{name:?}: {reads} of {charged}");
            (reads, text.len())
        };
        let (large, bytes) = reads(10_000);
        assert!(large <= 16 * bytes, "{name:?}: {large} for {bytes}");
    }
}

/// In JSON text, as a session record shows of a call's arguments, a line break is written
/// as an escape.
#[test]
fn a_name_behind_a_line_break_written_as_an_escape_is_read() {
    for text in [
        "credentials:\npassword: Synth1val\nb: 2",
        "credentials:\r\npassword: \"Synth1val\"\r\nb: 2",
        "credentials:\npassword = 'Synth1val'\nb = 2",
        "credentials:\n\"password\": \"Synth1val\"\nb: 2",
        "credentials:\napi_key: [\"plainitem\", \"Synth1val\"]\nb: 2",
        "credentials:\npassword: |\n  plain line\n  Synth1val\nb: 2",
        "credentials:\n$env:password = \"Synth1val\"",
        "token:\nprod: Synth1val\nb: 2",
        "\\password = [\"plainitem\", \"Synth1val\"]\nb = 2",
        "\\password: [\"plainitem\", \"Synth1val\"]\nb: 2",
    ] {
        let mut text = text.to_owned();
        for strings in 0..3 {
            for shown in [redact_multiline_full(&text).0, redact_sensitive_text(&text)] {
                assert!(!shown.contains("Synth"), "{strings} {text:?}: {shown:?}");
            }
            text = serde_json::json!({ "command": text }).to_string();
        }
    }
}
