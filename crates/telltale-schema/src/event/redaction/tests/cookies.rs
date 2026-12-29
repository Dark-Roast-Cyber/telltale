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
