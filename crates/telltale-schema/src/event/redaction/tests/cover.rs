//! The last step of redaction: what it covers, and that it changes nothing else.

use super::super::cover::{End, carried, cover};
use super::*;

const SECRET: &str = "[redacted-secret]";

/// An event is redacted again when it is written. With `"x` covered, its quote no
/// longer pairs with a later one, and the line break that ended the other secret's
/// value is gone.
#[test]
fn a_second_redaction_shows_nothing_more_than_the_passes_do() {
    let text = "echo password: str = \"x; export TOKEN='FAKEone\nFAKEtwo'; curl x";
    let mut redacted = redact_sensitive_text(text);
    for _ in 0..3 {
        assert!(!redacted.contains("FAKE"), "{redacted}");
        assert!(redacted.ends_with("curl x"), "{redacted}");
        redacted = redact_sensitive_text(&redacted);
    }
}

/// What is between two places the passes changed is in neither value, and a value
/// that was cut off is nowhere.
#[test]
fn a_covered_range_follows_the_text_around_it() {
    let quoted = "\"[redacted-secret]\"[redacted-secret]";
    for (from, to, shown) in [
        (
            "t <\"[redacted-secret] a>; ls é; t <\"[redacted-secret] b> x",
            "t \"[redacted-secret]\"[redacted-secret]; ls é; t \"[redacted-secret]\"[redacted-secret] x",
            vec![quoted, quoted],
        ),
        // A value next to markers that were there before, in a text that is the same
        // and behind a place that is not.
        (
            "a '[redacted-secret]' [sensitive-path]=<\"b c> d",
            "a '[redacted-secret]' [sensitive-path]=\"b c d",
            vec!["\"b c"],
        ),
        (
            "a b=<\"[redacted-secret] c> d",
            "a [redacted-secret]=\"[redacted-secret] c d",
            vec!["\"[redacted-secret] c"],
        ),
        ("a <b c> d", "a b [truncated]", vec!["b "]),
        ("a <b c> d", "a [truncated]", vec![]),
        ("a <b c> d", "a [redacted-secret] d", vec![]),
    ] {
        // `<` and `>` stand around a value.
        let starts = from.match_indices('<').zip(0..);
        let ends = from.match_indices('>').zip(0..);
        let spans = starts.zip(ends);
        let spans = spans.map(|(((start, _), n), ((end, _), _))| start - 2 * n..end - 2 * n - 1);
        let from = from.replace(['<', '>'], "");
        let covered = carried(&from, to, spans.collect());
        let covered: Vec<_> = covered.into_iter().map(|span| &to[span]).collect();
        assert_eq!(covered, shown, "{from}");
    }
    // One can run past the end of a text that was bounded.
    let kept = carried("a b", "a b", vec![2..9, 5..9]);
    assert_eq!((kept.len(), &kept[0]), (1, &(2..3)));
}

/// The cut of a text to its size can fall anywhere in or behind a value, and into
/// the marker over it.
#[test]
fn a_cut_leaves_no_part_of_a_value_or_marker() {
    for value in ["\"FAKEone FAKEtwo\"", "\"FAKEone FAKEtwo", "FAKEone"] {
        for before in 430..520 {
            let line = format!("password: str = {value}; token: int = 2");
            let text = format!(
                "{}\n{line} {}",
                "a b ".repeat(before / 4),
                "c d ".repeat(90)
            );
            let text = format!("{}{text}", "e".repeat(before % 4));
            let redacted = redact_sensitive_text(&text);
            for shown in [&redacted, &excerpt(&text, Some("token")).text] {
                assert!(!shown.contains("FAKE"), "{text}: {shown}");
                let rest = shown.replace(SECRET, "");
                assert!(!rest.contains("secret]"), "{text}: {shown}");
            }
            assert_eq!(redact_sensitive_text(&redacted), redacted, "{text}");
        }
    }
}

/// A marker is longer than many a value, so covering can take a text past its size.
/// What is cut off then is not the match.
#[test]
fn a_covered_excerpt_keeps_its_match() {
    for (hit, shown) in [
        ("rm -rf /", "rm -rf /"),
        ("cat ~/.ssh/id_rsa", "cat [sensitive-path]"),
    ] {
        for count in 0..30 {
            for after in ["", "; key: int = \"Q\""] {
                let text = format!("{}{hit}{after}", "key: int = \"Q\"; ".repeat(count));
                let excerpt = excerpt(&text, Some(hit));
                assert!(!excerpt.text.contains('Q'), "{}", excerpt.text);
                let highlight = excerpt.highlight.expect("a position");
                assert_eq!(&excerpt.text[highlight], shown, "{}", excerpt.text);
            }
        }
    }
}

/// A covered text has to read the same again, or a reader of records refuses it. A
/// range that never settles is left out, as by such a reader, which has only the
/// text to go by. If that does not settle either, the text stays as it was.
#[test]
fn a_text_that_never_settles_stays_as_it_was() {
    let text = "x password: [redacted-secret] = \"FAKEone\"";
    let alone = "x password: [redacted-secret] = \"[redacted-secret]\"";
    for (unsettled, expected) in [(SECRET, alone), ("", text)] {
        let end = EvidenceExcerpt::whole(text.to_owned());
        let read = |text: &str, _| {
            let more = if text.starts_with(unsettled) { "+" } else { "" };
            (format!("{text}{more}"), false)
        };
        let told = std::iter::once(0..1).collect();
        let covered = cover(End::Final(end), told, read, |_| ());
        assert_eq!(covered.text, expected);
    }
}

/// A diagnostic is cut to 200 bytes. Its value covered, a text can be longer than
/// that, so the cut falls further on and can leave the start of a marker. That is
/// no value to cover, or the text would never settle and keep its secrets.
#[test]
fn a_marker_a_cut_leaves_in_half_is_no_value() {
    let words = "word ".repeat(50);
    for length in 120..220 {
        let text = format!(
            r#"{} token: str = "FAKEvalue" {}"#,
            &words[..length],
            "y ".repeat(60)
        );
        let diagnostic = PrivacySanitizer::sanitize(SanitizationContext::Diagnostic, &text);
        assert!(!diagnostic.contains("FAKE"), "{text}: {diagnostic}");
    }
}
