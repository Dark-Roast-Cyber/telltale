//! A break written as an escape does not end what stands before it, so a rule can take
//! the name of a secret behind it. The value is masked all the same.
use super::super::redact_multiline_full;
use super::escaped_credentials::every_redaction;
use super::*;
use crate::least_time::least_time;
use std::time::Duration;

/// Texts that a rule masks or reads up to a blank, one for each kind of rule.
pub(super) const TAKERS: [&str; 15] = [
    "read /home/a/.config/app.log",
    "read ~/.ssh/id_ed25519",
    "read /Users/a/Library/app.log",
    r"read C:\Users\a\AppData\app.log",
    r"read C:\\Users\\a\\AppData\\app.log",
    r"read \\\\srv\\share\\app.log",
    "GET https://h.example.invalid/api/v1",
    "GET https://h.example.invalid/cb?token=abcdefgh12&x=1",
    "GET https://ann:pw12345678@h.example.invalid/x",
    "GET //h.example.invalid/api",
    "u=https%3A%2F%2Fh.example.invalid%2Fcb%3Ftoken%3Dabcdefgh12",
    "password=firstvalue123",
    "npm install left-pad",
    r#"npm install left-pad","x"#,
    "done",
];

pub(super) const BREAKS: [&str; 10] = [
    r"\n", r"\r\n", r"\t", r"\\n", r"\u000a", r"\x0a", "%0A", "%0d%0a", "&#10;", "&#xA;",
];

const NAMES: [&str; 10] = [
    "Bearer ",
    "Basic ",
    "Authorization: Bearer ",
    "authorization: Basic ",
    "Proxy-Authorization: Basic ",
    "Authorization: ",
    "X-Api-Key: ",
    "password: ",
    "--password ",
    "password=\"",
];

#[test]
fn no_text_before_an_escape_leaves_the_value_behind_it() {
    let mut shown = Vec::new();
    for before in TAKERS {
        for escape in BREAKS {
            for name in NAMES {
                for value in ["s3cr-Qz7K", "QzVx9Lm4Q8hGt5Yb3Nu7Mj2Kv6Xs/"] {
                    let close = if name.ends_with('"') { "\"" } else { "" };
                    let input = format!("{before}{escape}{name}{value}{close} and more");
                    for (entry, output) in every_redaction(&input) {
                        if output.contains(value.trim_end_matches('/')) {
                            shown.push(format!("{entry}: {input} => {output}"));
                        }
                    }
                }
            }
        }
    }
    let count = shown.len();
    assert!(shown.is_empty(), "{count} shown, first: {}", shown[0]);
}

/// Also in a log of JSON, a manifest, and output of tools with more lines behind it.
#[test]
fn the_value_is_masked_in_logs_and_tool_output() {
    let value = "QzVx9Lm4Q8hGt5Yb3Nu7Mj2Kv6Xs";
    for before in TAKERS {
        for (open, close) in [
            (r#"{"level":"error","msg":""#, r#"\nnext"}"#),
            (r"log: |\n  ", r"\n  next: 1"),
            (r"* Connected\n> GET / HTTP/1.1\n< ", r"\n> Accept: */*"),
            (r"Name: app\n    LAST:  ", r"\n    Mounts:\n      /srv"),
        ] {
            let input = format!(r"{open}{before}\nAuthorization: Bearer {value}{close}");
            for (entry, output) in every_redaction(&input) {
                assert!(!output.contains(value), "{entry}: {input} => {output}");
            }
        }
    }
}

/// What is masked is the value alone: a command behind it stays.
#[test]
fn what_follows_the_value_stays() {
    for before in [
        "read /home/a/.config/app.log",
        "GET //h.example.invalid/api",
    ] {
        for behind in ["; run-it now", " && run-it now"] {
            let input = format!(r"{before}\n--password s3cr-Qz7K{behind}");
            for (entry, output) in every_redaction(&input) {
                assert!(!output.contains("s3cr-Qz7K"), "{entry}: {output}");
                assert!(output.contains("run-it now"), "{entry}: {output}");
            }
        }
    }
}

#[test]
fn text_without_a_value_reads_as_before() {
    for (input, shown) in [
        (r"see /srv/x.log\nBasic usage: run it", "usage: run it"),
        (
            "https://h.example.invalid/Visual%20Basic is old",
            "Visual%20Basic is old",
        ),
        (r"C:\srv\new report is done", "report is done"),
        ("\u{1b}[1mBasic usage: run it", "Basic usage: run it"),
        (r"GET //h.example.invalid/a\nHost: h1 is up", "h1 is up"),
    ] {
        let (full, _) = redact_multiline_full(input);
        assert!(full.contains(shown), "{input} => {full}");
    }
}

#[test]
fn redacting_twice_gives_the_same() {
    for before in TAKERS {
        for name in NAMES {
            let input = format!(r"{before}\n{name}QzVx9Lm4Q8hGt5Yb3Nu7Mj2Kv6Xs and more");
            let once = PrivacySanitizer::sanitize(SanitizationContext::CommandResult, &input);
            let twice = PrivacySanitizer::sanitize(SanitizationContext::CommandResult, &once);
            assert_eq!(once, twice, "{input}");
        }
    }
}

/// The names are read once each, and so are the markers and words behind them.
#[test]
fn many_names_behind_escapes_cost_no_more_than_their_length() {
    for (head, piece) in [
        ("", r"\ntoken=abcdefgh1 "),
        ("", r"\nBearer "),
        ("", "%0Atoken="),
        ("", "%20Basic x"),
        ("https://h.example.invalid/", "%20Basic+"),
        ("", "\"Bearer "),
        (r"x\ntoken=abcdefgh1 ", "[redacted-secret] "),
        (r"x\ntoken=abcdefgh1 ", "[redacted-secret]"),
        (r"x\ntoken=abcdefgh1 ", "[redacted-secret]a"),
        (r"x\ntoken=abcdefgh1 ", "[redacted-secret] abcdefgh1 "),
        (r"x\ntoken=abcdefgh1 [redacted-secret]", "a"),
        (r"x\ntoken=abcdefgh1 [redacted-secret]", " \""),
        (r"x\ntoken=abcdefgh1 ", "Bearer "),
        (r"x\ntoken=abcdefgh1 ", "Bearer%20"),
        (r"x\ntoken=abcdefgh1 ", "[redacted-secret]%0A"),
        ("", "%0ABasic abcdefgh1%0A"),
        ("%0ABasic a%20", "a%20"),
    ] {
        use super::super::escaped_names::EscapedNames;
        let time = |bytes: usize| {
            let text = format!("{head}{}", piece.repeat(bytes / piece.len()));
            let started = std::time::Instant::now();
            EscapedNames::of(&text).values(&text);
            started.elapsed()
        };
        time(1_000);
        let some = time(12_000);
        // That is 16 times the text, and 256 times the pairs in it.
        let most = some * 64 + Duration::from_millis(200);
        let more = least_time(most, || time(192_000));
        assert!(more < most, "{head:?} {piece:?}: {some:?} {more:?}");
    }
}

/// A diagnostic has room for few markers: a value whose name still tells it comes first.
#[test]
fn a_full_text_still_masks_what_its_own_names_tell() {
    let input = "password=\"first1\\nAuthorization: Bearer s3cr-0Q8hGt5Yb3Nu7Mj2Kv6Xs9; rm -rf cmd0zz arg0yy' password=\"first1\u{1b}[32m- name: a_token\\n  value: s3cr-1abc\" printf cmd1zz arg1yy$(GET https://h.example.invalid/a\\r\\n\"password\":\"UTd4Sz2Q8hGt5Yb3Nu7Mj2Kv6Xs9\\nrm -rf cmd2zz arg2yy`'\u{1b}[32mtoken=\"\"Qz7K3/x+\nprintf cmd3zz arg3yy\u{1b}[32m";
    let output = PrivacySanitizer::sanitize(SanitizationContext::Diagnostic, input);
    assert!(!output.contains("s3cr-1abc"), "{output}");
}

/// Nor does a break behind the value, in whichever spelling: it ends the value where the
/// name is read and in the finished text.
#[test]
fn a_break_behind_the_value_ends_it() {
    let mut shown = Vec::new();
    for before in TAKERS {
        for escape in ["%0A", r"\n", "&#10;"] {
            for after in BREAKS.iter().chain(&["%0a", "%09", "%20", "\u{1b}[0m"]) {
                for name in [
                    "Basic ",
                    "Authorization: Bearer ",
                    "X-Api-Key: ",
                    "--password ",
                ] {
                    let value = "Qz7K3x9A";
                    let input =
                        format!("{before}{escape}{name}{value}{after}Host: example.invalid");
                    for (entry, output) in every_redaction(&input) {
                        if output.contains(value) {
                            shown.push(format!("{entry}: {input} => {output}"));
                        }
                    }
                }
            }
        }
    }
    let count = shown.len();
    assert!(shown.is_empty(), "{count} shown, first: {}", shown[0]);
}
