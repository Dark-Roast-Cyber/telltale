//! The values of cookies are masked. Their names and a cookie's attributes stay.
use super::super::redact_multiline_full;
use super::escaped_credentials::every_redaction;
use super::*;
use crate::least_time::least_time;
use std::time::Duration;

#[test]
fn values_of_cookies_are_masked_and_names_stay() {
    for (input, names) in [
        (
            "Cookie: sid=v4lue-a1; theme=v4lue-b2",
            &["sid=", "theme="][..],
        ),
        (
            "< set-cookie: sid=v4lue-a1; Path=/; Max-Age=3600; HttpOnly",
            &["sid=", "Path=/", "Max-Age=3600", "HttpOnly"],
        ),
        (
            r#"Set-Cookie: sid="v4lue-a1"; Expires=Wed, 21 Oct 2026 07:28:00 GMT"#,
            &["sid=", "Expires=Wed, 21 Oct 2026"],
        ),
        (
            "curl -H 'Cookie: sid=v4lue-a1; t=v4lue-b2' https://h.example.invalid/a",
            &["sid=", "t=", "h.example.invalid/a"],
        ),
        (
            "curl -H 'Cookie: sid=v4lue-a1' -b t=v4lue-b2 -o out.txt",
            &["sid=", "t=", "-o out.txt"],
        ),
        (
            "curl -sb 'sid=v4lue-a1; t=v4lue-b2' https://h.example.invalid/a",
            &["sid=", "t="],
        ),
        (
            "curl https://h.example.invalid/a --cookie=sid=v4lue-a1 -v",
            &["sid=", "-v"],
        ),
        (r#"["curl","-b","sid=v4lue-a1","-v"]"#, &["sid=", "-v"]),
        (
            r#"{"headers":{"Cookie":"sid=v4lue-a1; t=v4lue-b2","Accept":"any"}}"#,
            &["sid=", "t=", r#""Accept":"any""#],
        ),
        (
            r#"{"set-cookie":["sid=v4lue-a1; Path=/","Secure"],"x":"y=z"}"#,
            &["sid=", "Path=/", "Secure", "y=z"],
        ),
        (
            r#"{\"Cookie\":\"sid=v4lue-a1\",\"n\":1}"#,
            &["sid=", r#"\"n\":1"#],
        ),
        (
            r"> GET / HTTP/1.1\r\n> Cookie: sid=v4lue-a1\r\n> Accept: any",
            &["sid=", "Accept: any"],
        ),
        (
            r"read /home/a/x.log\nCookie: sid=v4lue-a1; t=v4lue-b2",
            &["sid=", "t="],
        ),
        (
            "GET https://h.example.invalid/x%0ACookie: sid=v4lue-a1",
            &["sid="],
        ),
    ] {
        for (entry, output) in every_redaction(input) {
            assert!(!output.contains("v4lue"), "{entry}: {input} => {output}");
        }
        let (full, _) = redact_multiline_full(input);
        for name in names {
            assert!(full.contains(name), "{name}: {input} => {full}");
        }
        let once = PrivacySanitizer::sanitize(SanitizationContext::Evidence, input);
        let twice = PrivacySanitizer::sanitize(SanitizationContext::Evidence, &once);
        assert_eq!(once, twice);
    }
}

/// Each hides both values, and shows what stands beside them.
#[test]
fn every_cookie_of_a_command_or_header_is_masked() {
    for (input, shown) in [
        (
            "curl -b 'sid=Synth42' -b 'route=Synth43' h.example.invalid",
            &["sid=", "-b 'route=", "' h.example.invalid"][..],
        ),
        (
            "curl -b jar.txt --cookie 'sid=Synth42' h.example.invalid",
            &["-b jar.txt --cookie 'sid=", "' h.example.invalid"],
        ),
        (
            "curl h.example.invalid \\\n  -H 'X: y' \\\n  -b 'sid=Synth42; route=Synth43'",
            &["-H 'X: y'", "route="],
        ),
        ("curl -b sid=Synth42&&echo done", &["&&echo done"]),
        ("curl -b sid=Synth42|tee out.txt", &["|tee out.txt"]),
        (
            "curl -bblob=Synth42 h.example.invalid",
            &["-bblob=", " h.example.invalid"],
        ),
        (
            "Cookie: sid=abc'Synth42; route=Synth43",
            &["Cookie: sid=", "; route="],
        ),
        (r#"Cookie: sid="abc'Synth42"; route=Synth43"#, &["; route="]),
        (
            r#"curl -H "Cookie: sid=abc'Synth42; route=Synth43" -o out.txt"#,
            &["; route=", "\" -o out.txt"],
        ),
        (
            r#"{"Cookie":"sid=abc'Synth42; route=Synth43","x":"y=z1"}"#,
            &["; route=", r#"","x":"y=z1"}"#],
        ),
        (
            r"curl -H 'Cookie: sid=abc'\''Synth42; route=Synth43' -o out.txt",
            &["; route=", "' -o out.txt"],
        ),
        (
            "curl -H 'Cookie: sid=Synth42' -H 'X: y=z1'",
            &["' -H 'X: y=z1'"],
        ),
        (
            "{'Cookie': 'sid=Synth42', 'x': 'y=z1'}",
            &["', 'x': 'y=z1'}"],
        ),
        (
            "Cookie: return_to=https://example.invalid/Synth42; theme=Synth43",
            &["return_to=", "; theme="],
        ),
        (
            "curl -b 'return_to=https://example.invalid/Synth42' https://h.example.invalid/a",
            &["return_to=", "https://h.example.invalid/a"],
        ),
        (
            r"read /home/a/x.log\nCookie: return_to=https://example.invalid/Synth42; b=abc'Synth43",
            &["return_to="],
        ),
        (
            "read /home/a/x.log%0ACookie: sid=Synth42%0AAuthorization: Bearer Synth43",
            &["sid="],
        ),
        (
            r#"{"Cookie":["a=Synth42; b=c1","t=Synth43"],"x":"y=z1"}"#,
            &["a=", "; b=", r#""t="#, r#""x":"y=z1""#],
        ),
        (
            r#"{"Set-Cookie":["a=Synth42; Path=/","t=Synth43; Secure"],"x":"y=z1"}"#,
            &["; Path=/", "; Secure", r#""x":"y=z1""#],
        ),
        (r#"{"Cookie":"a=x\u0026Synth42"}"#, &["a="]),
    ] {
        for (entry, output) in every_redaction(input) {
            assert!(!output.contains("Synth4"), "{entry}: {input} => {output}");
        }
        let (full, _) = redact_multiline_full(input);
        for part in shown {
            assert!(full.contains(part), "{part}: {input} => {full}");
        }
        let twice = redact_multiline_full(&full).0;
        assert_eq!(full, twice);
    }
}

/// The line of a command can go on between an option and its cookies.
#[test]
fn an_option_and_its_cookies_can_stand_on_two_lines() {
    for option in ["-b", "--cookie"] {
        for between in [" \\\n  ", " \\\r\n\t", "\\\n ", " \\\n \\\n  "] {
            for cookie in [
                "'sid=Synth42; route=Synth43'",
                "\"sid=Synth42\"",
                "sid=Synth42",
            ] {
                let input = format!("curl {option}{between}{cookie} -o out.txt h.example.invalid");
                for (entry, output) in every_redaction(&input) {
                    assert!(!output.contains("Synth4"), "{entry}: {input:?} => {output}");
                    assert!(output.contains("sid="), "{entry}: {input:?} => {output}");
                    assert!(
                        output.contains("-o out.txt"),
                        "{entry}: {input:?} => {output}"
                    );
                }
            }
        }
    }
}

/// A value in a list can hold quotes, which do not end its string.
#[test]
fn a_quoted_cookie_in_a_list_hides_none_behind_it() {
    for header in ["Cookie", "Set-Cookie"] {
        for first in [
            r#"sid=\"Synth42\""#,
            r#"sid=\"Synth42\"; Path=/"#,
            "sid=Synth42",
        ] {
            let input =
                format!(r#"{{"{header}":["{first}","route=\"Synth43\"","t=Synth44"],"x":"y=z1"}}"#);
            for (entry, output) in every_redaction(&input) {
                assert!(!output.contains("Synth4"), "{entry}: {input} => {output}");
                assert!(
                    output.contains(r#""x":"y=z1""#),
                    "{entry}: {input} => {output}"
                );
            }
        }
        let input = format!(
            r#"{{\"{header}\":[\"sid=Synth42\",\"route=Synth43\"]}}","x":"y=z1","v":"w=z2""#
        );
        let (output, _) = redact_multiline_full(&input);
        assert!(!output.contains("Synth4"), "{input} => {output}");
        assert!(
            output.contains(r#""x":"y=z1","v":"w=z2""#),
            "{input} => {output}"
        );
    }
}

/// Where a break written as an escape stands before them, what is before that can take
/// the name of the header or the command, and that of the cookie too.
#[test]
fn cookies_behind_an_escape_are_masked() {
    let mut shown = Vec::new();
    for before in super::escaped_names::TAKERS {
        for escape in super::escaped_names::BREAKS {
            for cookie in [
                "Cookie: sid=Synth42",
                "Cookie: u=https://e.example.invalid/Synth42",
                "Cookie: a='b1; u=https://e.example.invalid/Synth42",
                "Set-Cookie: u=https://e.example.invalid/Synth42; Path=/",
                "curl -b j.txt --cookie sid=Synth42",
                "curl -b 'u=https://e.example.invalid/Synth42'",
            ] {
                for after in [
                    "",
                    " and more",
                    "%0AHost: h1",
                    r"\nHost: h1",
                    "&#10;Host: h1",
                ] {
                    let input = format!("{before}{escape}{cookie}{after}");
                    for (entry, output) in every_redaction(&input) {
                        if output.contains("Synth42") {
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

/// Of a field that hooks read in pieces, too: a URL in a cookie is a part of its value.
#[test]
fn a_url_in_a_cookie_is_named_whole() {
    let input = "Cookie: return_to=https://example.invalid/Synth42; theme=dark";
    let values = super::super::neighbour_values::named_values(input, &|| true).unwrap();
    let values: Vec<_> = values.into_iter().map(|value| &input[value]).collect();
    assert_eq!(values, ["https://example.invalid/Synth42", "dark"]);
}

#[test]
fn what_is_no_cookie_stays() {
    for input in [
        "curl -b cookies.txt -c jar.txt h.example.invalid",
        "curl --cookie-jar jar.txt --data a=b1c2",
        "git checkout -b fix a=b1c2",
        "a cookie: it holds x and y=b1c2",
        "Set-Cookie: is the header, Path=b1c2",
    ] {
        assert_eq!(redact_multiline_full(input).0, input);
    }
}

#[test]
fn many_cookies_cost_no_more_than_their_length() {
    use super::super::cookies::Cookies;
    for piece in [
        "Cookie: a=b\n",
        "Cookie: ",
        "curl ",
        "curl -b ",
        "curl -b a=b; ",
        " -b a=b",
        "curl -b 'a=b' -b ",
        "curl \\\n",
        "curl -b \\\n",
        "\\\n",
        "\"set-cookie\":[\"a=\\\"b\\\"\",",
        "\\\"",
        "'",
        "a='",
        "%0a",
        "a=b&",
        "[redacted]",
        "[redacted]https://b",
        "\\ncurl",
        "a=b1; ",
        "\"set-cookie\":[\"a=b\", ",
        "set-cookie:[a=b",
        "Cookie:[[",
        "Cookie:;",
        "Set-Cookie:[a=b\",\"",
        "=",
    ] {
        let time = |bytes: usize| {
            let text = format!("Cookie: a=b; {}", piece.repeat(bytes / piece.len()));
            let started = std::time::Instant::now();
            Cookies::of(&text).values(&text);
            started.elapsed()
        };
        time(1_000);
        let some = time(12_000);
        // That is 16 times the text, and 256 times the pairs in it.
        let most = some * 64 + Duration::from_millis(200);
        let more = least_time(most, || time(192_000));
        assert!(more < most, "{piece:?}: {some:?} {more:?}");
    }
}
