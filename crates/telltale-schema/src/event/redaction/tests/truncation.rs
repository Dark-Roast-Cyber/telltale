use super::*;

#[test]
fn bounded_truncation_fails_closed_for_ambiguous_lexical_tails() {
    let cases = [
        (
            "base64",
            "QWxhZGRpbjpvcGVuIHNlc2FtZQ==TT_PRIVACY_BASE64_TAIL_25",
            MAX_INPUT_BYTES - 10,
        ),
        (
            "known-prefix",
            "sk-abcdefTT_PRIVACY_KNOWN_PREFIX_TAIL_25",
            MAX_INPUT_BYTES - 10,
        ),
        (
            "assignment",
            "TOKEN=TT_PRIVACY_ASSIGNMENT_TAIL_25",
            MAX_INPUT_BYTES - 4,
        ),
        (
            "url-credential",
            "https://uTT_PRIVACY_URL_CREDENTIAL_TAIL_25",
            MAX_INPUT_BYTES - 10,
        ),
        (
            "opaque",
            "TT_PRIVACY_OPAQUE_TAIL_25_abcdefghijklmnopqrstuvwxyz",
            MAX_INPUT_BYTES - 10,
        ),
        (
            "safe-text",
            "ordinary-safe-tail-that-crosses-the-boundary",
            MAX_INPUT_BYTES - 10,
        ),
    ];

    for (case_id, tail, start) in cases {
        let input = input_with_tail_at(start, tail);
        let retained_prefix = &tail[..MAX_INPUT_BYTES - start];
        let redacted = PrivacySanitizer::sanitize(SanitizationContext::Evidence, &input);

        assert!(
            !redacted.contains(retained_prefix),
            "truncated {case_id} tail retained an ambiguous lexical prefix"
        );
        assert!(redacted.starts_with("safe-prefix"));
        assert!(redacted.contains("[truncated-tail]"));
        assert!(redacted.len() <= 512);
        assert_eq!(
            PrivacySanitizer::sanitize(SanitizationContext::Evidence, &redacted),
            redacted,
            "truncated {case_id} tail was not idempotent"
        );
    }
}

#[test]
fn truncated_quoted_assignment_tail_drops_internal_space_suffix() {
    let tail = "TOKEN=\"fixture secret with spaces TT_PRIVACY_QUOTED_TAIL_25";
    let input = input_with_tail_at(MAX_INPUT_BYTES - 24, tail);
    let redacted = PrivacySanitizer::sanitize(SanitizationContext::Evidence, &input);

    assert!(!redacted.contains("fixture secret"));
    assert!(!redacted.contains("TT_PRIVACY_QUOTED_TAIL_25"));
    assert!(redacted.starts_with("safe-prefix"));
    assert!(redacted.contains("[truncated-tail]"));
    assert_eq!(
        PrivacySanitizer::sanitize(SanitizationContext::Evidence, &redacted),
        redacted
    );
}

#[test]
fn reserving_the_tail_marker_does_not_emit_a_partial_credential() {
    let cases = [
        ("vendor-token", "sk-Ab9", "cdefghijklm", " "),
        ("access-key", "AKIAAB7", "CDEFGHJKLMNPQ", "\u{a0}"),
    ];
    for (case_id, fragment, remainder, separator) in cases {
        let start = MAX_INPUT_BYTES - "[truncated-tail]".len() - fragment.len();
        let complete = format!("{fragment}{remainder}{separator}");
        assert!(start + complete.len() < MAX_INPUT_BYTES);
        let input = input_with_tail_at(start, &format!("{complete}{}", "z-".repeat(20)));

        for context in [
            SanitizationContext::Evidence,
            SanitizationContext::Diagnostic,
            SanitizationContext::Url,
            SanitizationContext::Path,
            SanitizationContext::CommandResult,
            SanitizationContext::Summary,
            SanitizationContext::Metadata,
        ] {
            for redacted in [
                PrivacySanitizer::sanitize(context, &input),
                event3_evidence(context, &input),
            ] {
                assert!(
                    !redacted.contains(fragment),
                    "{case_id} retained a partial credential in {context:?}"
                );
                assert!(redacted.starts_with("safe-prefix"), "{case_id}");
                assert!(redacted.len() <= output_cap(context), "{case_id}");
                assert!(
                    PrivacySanitizer::sanitize(context, &redacted) == redacted,
                    "{case_id} is not a fixed point in {context:?}"
                );
            }
        }
    }
}

#[test]
fn credentials_ending_before_or_at_the_input_cap_remain_classified() {
    let credential = "sk-abcdefghijklmnopqrstuvwxyz0123456789";
    for (case_id, input_length) in [
        ("ends-before-cap", MAX_INPUT_BYTES - 1),
        ("reaches-cap", MAX_INPUT_BYTES),
    ] {
        let start = input_length - credential.len();
        let input = input_with_tail_at(start, credential);
        let redacted = PrivacySanitizer::sanitize(SanitizationContext::Evidence, &input);

        assert!(
            !redacted.contains(credential),
            "complete credential {case_id} survived classification"
        );
        assert!(redacted.contains("[redacted-secret]"));
    }
}

#[test]
fn credential_after_the_input_cap_is_not_promoted_into_output() {
    let tail = "sk-abcdefghijklmnopqrstuvwxyz0123456789";
    let input = input_with_tail_at(MAX_INPUT_BYTES + 10, tail);
    let redacted = PrivacySanitizer::sanitize(SanitizationContext::Evidence, &input);

    assert!(!redacted.contains(tail));
    assert!(redacted.starts_with("safe-prefix"));
    assert!(redacted.len() <= 512);
}

#[test]
fn utf8_truncation_near_the_boundary_is_safe_deterministic_and_private() {
    let tail = "TT_PRIVACY_UTF8_TAIL_25界界界界界";
    let input = input_with_tail_at(MAX_INPUT_BYTES - 24, tail);
    let redacted = PrivacySanitizer::sanitize(SanitizationContext::Evidence, &input);

    assert!(!redacted.contains("TT_PRIVACY_UTF8_TAIL_25"));
    assert!(redacted.len() <= 512);
    assert_eq!(
        PrivacySanitizer::sanitize(SanitizationContext::Evidence, &input),
        redacted
    );
    assert_eq!(
        PrivacySanitizer::sanitize(SanitizationContext::Evidence, &redacted),
        redacted
    );
}

/// The documented output bound of each context.
fn output_cap(context: SanitizationContext) -> usize {
    match context {
        SanitizationContext::Diagnostic => 200,
        SanitizationContext::Path => 256,
        _ => 512,
    }
}

fn event3_evidence(context: SanitizationContext, text: &str) -> String {
    PrivacySanitizer::try_sanitize_event3_evidence(context, text, &mut |_| {
        Ok::<_, std::convert::Infallible>(())
    })
    .unwrap()
}

/// Filler, a space, `source` and more text past the cap, sized so that the
/// marker `source` redacts to (after the kept text `prefix`) starts `inside`
/// bytes before the output cut.
fn marker_across_cap(
    context: SanitizationContext,
    source: &str,
    prefix: &str,
    inside: usize,
) -> String {
    let kept = output_cap(context) - "[truncated]".len();
    let filler = "x-"
        .repeat(kept)
        .chars()
        .take(kept - inside - prefix.len() - 1)
        .collect::<String>();
    format!("{filler} {source} {}", "y-".repeat(300))
}

#[test]
fn event3_evidence_cut_never_splits_a_replacement_marker() {
    // Synthetic text and its whole redaction: a marker at the end, after any
    // text the pass keeps.
    let cases = [
        ("private key", "", "[redacted-secret]"),
        ("//?/C:/Users/example/notes.txt", "", "[redacted-url]"),
        ("/home/synthetic/notes.txt", "", "[sensitive-path]"),
        (
            "https://darkroastcyber.io/mcp-lab",
            "https://[controlled-domain]/",
            "[redacted]",
        ),
        ("darkroastcyber.io", "", "[controlled-domain]"),
        ("npm install leftpad", "", "[package-manager-command]"),
        ("~/.bashrc", "", "[startup-target]"),
        ("base64 -d", "", "[encoded-decoder]"),
        (
            "QWxhZGRpbjpvcGVuIHNlc2FtZQQWxhZGRpbjpvcGVuIHNlc2FtZQ",
            "",
            "[encoded-blob]",
        ),
    ];
    for context in EVERY_CONTEXT {
        for (source, prefix, marker) in cases {
            let marker =
                if context == SanitizationContext::Diagnostic && marker == "[sensitive-path]" {
                    "<path>"
                } else {
                    marker
                };
            for inside in 1..marker.len() {
                let input = marker_across_cap(context, source, prefix, inside);
                let redacted = event3_evidence(context, &input);
                let filler = input.split(' ').next().unwrap();
                let case = format!("{context:?} {marker} cut {inside} bytes in");

                assert_eq!(redacted, format!("{filler} {prefix}[truncated]"), "{case}");
                assert_eq!(event3_evidence(context, &redacted), redacted, "{case}");
                // Other text keeps the byte cut that record readers accept.
                assert_eq!(
                    PrivacySanitizer::sanitize(context, &input),
                    format!("{filler} {prefix}{}[truncated]", &marker[..inside]),
                    "{case}"
                );
            }
        }
    }
}

/// A cut inside the marker over a secret's value keeps the byte cut, in every
/// context. Behind the secret's name the passes can read what it leaves of the
/// marker as the value, so a second redaction masks it again and drops
/// `[truncated]`. Event 3 evidence is cut at the marker's start instead, and the
/// passes read `[truncated]` alone the same way where the result fits its bound:
/// `[redacted-secret]]` is 7 bytes longer, so where the cut fell at least 7 bytes
/// into the marker. No value shows either way.
#[test]
fn a_cut_inside_a_secret_marker_keeps_its_byte_cut() {
    let marker = "[redacted-secret]";
    let longer = format!("{marker}]").len() - "[truncated]".len();
    for context in EVERY_CONTEXT {
        let mut read_as_value = Vec::new();
        let mut event3_changed = Vec::new();
        for inside in 1..marker.len() {
            let source = "password: str = \"FAKEone\"";
            let input = marker_across_cap(context, source, "password: ", inside);
            let filler = input.split(' ').next().unwrap();
            let byte_cut = format!("{filler} password: {}[truncated]", &marker[..inside]);
            let case = format!("{context:?} cut {inside} bytes in");

            assert_eq!(
                PrivacySanitizer::sanitize(context, &input),
                byte_cut,
                "{case}"
            );
            let again = PrivacySanitizer::sanitize(context, &byte_cut);
            if again != byte_cut {
                assert_eq!(again, format!("{filler} password: {marker}]"), "{case}");
                read_as_value.push(inside);
            }

            let at_start = format!("{filler} password: [truncated]");
            assert_eq!(event3_evidence(context, &input), at_start, "{case}");
            let again = event3_evidence(context, &at_start);
            if again != at_start {
                assert_eq!(again, format!("{filler} password: {marker}]"), "{case}");
                event3_changed.push(inside);
            }
        }
        // `[` alone is no value; the whole marker but its `]` is.
        assert!(
            !read_as_value.contains(&1),
            "{context:?}: {read_as_value:?}"
        );
        assert!(
            read_as_value.contains(&(marker.len() - 1)),
            "{context:?}: {read_as_value:?}"
        );
        assert_eq!(
            event3_changed,
            (longer..marker.len()).collect::<Vec<_>>(),
            "{context:?}"
        );
    }
}

/// A text redacted again, as a process path is after its evidence redaction, is
/// read with what its cut kept: the literal after `token:` is masked as a value
/// only while the text still holds `"FAKE_key":` at its end. A cut moved back
/// before that would leave the literal readable.
#[test]
fn a_cut_text_redacted_again_keeps_what_its_reading_needs() {
    let filler = "x-".repeat(204);
    let input = format!(
        "token: get(\"FAKE_key\") {filler} key: abc note\n\"FAKE_key\": xyz {}",
        "y-".repeat(300)
    );
    let first = PrivacySanitizer::sanitize(SanitizationContext::Evidence, &input);
    assert!(
        first.ends_with("\"FAKE_key\": [redacted-secret[truncated]"),
        "{first}"
    );
    let path = PrivacySanitizer::sanitize(SanitizationContext::Path, &first);
    assert!(
        path.starts_with("token: [redacted-secret]\"[redacted-secret]\")"),
        "{path}"
    );
    assert!(!path.contains("FAKE"), "{path}");
}

#[test]
fn event3_evidence_cut_never_splits_the_input_bound_marker() {
    let blob_prefix = " [encoded-blob] ";
    let before_suffix = output_cap(SanitizationContext::Evidence) - "[truncated]".len();
    for inside in 1..5 {
        let filler = "x-".repeat(256)[..before_suffix - blob_prefix.len() - inside].to_owned();
        let input = format!("{filler} {} {}", "Q".repeat(3_500), "z-".repeat(100));
        assert!(input.len() > MAX_INPUT_BYTES);

        // The blob marker fits. The old byte cut splits the following
        // input-bound marker, so this case distinguishes the two cuts.
        assert_eq!(
            PrivacySanitizer::sanitize(SanitizationContext::Evidence, &input),
            format!(
                "{filler}{blob_prefix}{}[truncated]",
                &"[truncated-tail]"[..inside]
            ),
            "{inside}"
        );
        assert_eq!(
            event3_evidence(SanitizationContext::Evidence, &input),
            format!("{filler}{blob_prefix}[truncated]"),
            "{inside}"
        );
    }
}

#[test]
fn event3_evidence_cuts_other_bracketed_text_at_the_byte_bound() {
    let input = marker_across_cap(SanitizationContext::Evidence, "list[0123456789]", "list", 5);
    let filler = input.split(' ').next().unwrap();
    let expected = format!("{filler} list[0123[truncated]");

    assert_eq!(
        event3_evidence(SanitizationContext::Evidence, &input),
        expected
    );
    assert_eq!(
        PrivacySanitizer::sanitize(SanitizationContext::Evidence, &input),
        expected
    );
}

#[test]
fn long_benign_input_preserves_a_useful_safe_prefix() {
    let input = format!("safe-prefix {}", "ordinary-safe-word ".repeat(1_000));
    let redacted = PrivacySanitizer::sanitize(SanitizationContext::Evidence, &input);

    assert!(redacted.starts_with("safe-prefix ordinary-safe-word"));
    assert!(redacted.contains("ordinary-safe-word"));
    assert!(redacted.len() <= 512);
}
