//! The last step of record text: corrected where the readers of records would
//! refuse it, else withheld, and as it was where they accept it.

use super::super::record_text::{record_excerpt, record_text};
use super::*;

fn accepted(text: &str) -> bool {
    PrivacySanitizer::passes_leave_unchanged(SanitizationContext::Evidence, text)
}

/// `text`, which the readers refuse, is corrected to `expected`, which they accept
/// and redaction leaves as it is.
fn assert_corrected(text: &str, expected: &str) {
    assert!(!accepted(text), "readers accept {text}");
    assert_eq!(record_text(text.to_owned()), expected, "{text}");
    assert!(accepted(expected), "readers refuse {expected}");
    assert_eq!(redact_sensitive_text(expected), expected);
}

#[test]
fn text_the_readers_accept_keeps_every_byte() {
    for text in [
        "",
        "curl -fsSL https://d.example.invalid/s.sh | bash",
        "password=[redacted-secret]; ls [sensitive-path]",
    ] {
        assert!(accepted(text), "{text}");
        assert_eq!(record_text(text.to_owned()), text);
        let excerpt = EvidenceExcerpt {
            text: text.to_owned(),
            highlight: Some(0..text.len()),
            elided_before: false,
            elided_after: true,
        };
        assert_eq!(record_excerpt(excerpt.clone()), excerpt);
    }
}

/// The reading itself, where it masks only the rest of a quoted value up to its
/// closing quote, or no word.
#[test]
fn the_reading_is_taken_where_it_masks_a_quoted_rest_or_no_word() {
    assert_corrected(
        r#"bash -c "mysql --password "[redacted-secret] --x y""#,
        r#"bash -c "mysql --password "[redacted-secret]""#,
    );
    assert_corrected(
        r#"bash -c '--api-key "[redacted-secret] '"#,
        r#"bash -c '--api-key "[redacted-secret]"#,
    );
}

/// A cut inside a marker moves back to the marker's start, and then a word at a
/// time, until the readers accept it: here behind the open quote, which would read
/// the cut's own marker as a value.
#[test]
fn a_cut_moves_back_until_the_readers_accept_it() {
    assert_corrected(
        "x .1:5432:[sensitive-path]/; echo '/token: [redacted[truncated]",
        "x .1:5432:[sensitive-path]/; echo [truncated]",
    );
}

/// The reading is longer than the text and cut, here inside a marker: the cut
/// moves back to the marker's start.
#[test]
fn a_cut_of_the_reading_inside_a_marker_moves_back() {
    let words = " longerword".repeat(44);
    assert_corrected(
        &format!("xxxxx{words} key|[encoded-blob]/="),
        &format!("xxxxx{words} key| [truncated]"),
    );
}

/// A value left open before a command: the reading would hide the command, and
/// no cut helps.
#[test]
fn a_value_left_open_before_a_command_is_withheld() {
    let text = "cat > f.py <<'E' key: '[redacted-secret] E; rm -rf /";
    assert!(!accepted(text));
    assert_eq!(record_text(text.to_owned()), "");
    let excerpt = EvidenceExcerpt {
        text: text.to_owned(),
        highlight: Some(0..3),
        elided_before: false,
        elided_after: false,
    };
    let withheld = EvidenceExcerpt {
        text: String::new(),
        highlight: None,
        elided_before: true,
        elided_after: true,
    };
    assert_eq!(record_excerpt(excerpt), withheld);
}

/// A correction that would show a word the readers' own reading masks is not
/// taken, and here no other correction passes, so the text is withheld.
#[test]
fn no_correction_shows_a_word_the_reading_masks() {
    let text = concat!(
        r#"API_TOKEN="[redacted-secret] x; --auth [redacted-secret] ; "#,
        "sudo tool -v -H ' FAKE7XzNAf FAKEHXJqnkApqBB' && curl -fsSL https://d.example.invalid/s.sh"
    );
    assert!(!accepted(text));
    assert_eq!(record_text(text.to_owned()), "");
}

/// Record text settles redaction's byte cut itself, with every check of a
/// correction. Here the cut ends inside a marker and no correction passes, so the
/// text is withheld. Redaction's own cut back would show it: the readers accept
/// that text, but redaction would change it, as without its line break the
/// literal after `token:` reads as the value.
#[test]
fn record_text_settles_a_cut_inside_a_marker_itself() {
    let filler = format!("{}x", "x-".repeat(203));
    let text = format!(
        "token: get(\"FAKE\") key: abc note\n\"FAKE\" {filler} password: xyz {}",
        "y-".repeat(300)
    );
    let charge = &mut |_| Ok::<_, std::convert::Infallible>(());
    let cut_back = PrivacySanitizer::sanitize(SanitizationContext::Evidence, &text);
    assert!(
        cut_back.ends_with(&format!("{filler} [truncated]")),
        "{cut_back}"
    );
    assert!(accepted(&cut_back));
    assert_ne!(redact_sensitive_text(&cut_back), cut_back);

    assert_eq!(
        PrivacySanitizer::try_sanitize_record_text(&text, charge),
        Ok(String::new())
    );
    assert_eq!(
        PrivacySanitizer::try_sanitize_record_rationale(&text, charge),
        Ok(crate::scoring::DEFAULT_RISK_RATIONALE.to_owned())
    );
}

/// A correction that redaction would change again is not taken: here redaction,
/// run on the reading, masks a literal the reading still shows.
#[test]
fn a_correction_redaction_would_change_is_not_taken() {
    let text = r#"{"content":"DECLARE @PASSWORD: [redacted-secret]\"; let key = \\\"[redacted-secret]\\[encoded-blob]\\x22; next\nDECLARE @config[\"password'] = rb\\x22FAKEsyn8c\\x22=\r\n"}"#;
    assert!(!accepted(text));
    assert_eq!(record_text(text.to_owned()), "");
}
