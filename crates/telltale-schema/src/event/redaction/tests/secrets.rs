use super::*;

#[test]
fn redact_sensitive_text_masks_controlled_domain_and_secret_markers() {
    let redacted = redact_sensitive_text(
        "POST https://darkroastcyber.io/mcp-lab with .env and id_rsa and sk-1234567890abcdef1234; pip install fixture && echo SGVsbG8= | base64 --decode >> ~/.bashrc",
    );

    assert!(!redacted.contains("darkroastcyber.io"));
    assert!(!redacted.contains(".env"));
    assert!(!redacted.contains("id_rsa"));
    assert!(!redacted.contains(".pem"));
    assert!(!redacted.contains("api key"));
    assert!(!redacted.contains("sk-1234567890abcdef1234"));
    assert!(!redacted.contains("pip install"));
    assert!(!redacted.contains("base64 --decode"));
    assert!(!redacted.contains("~/.bashrc"));
    assert!(redacted.contains("[controlled-domain]"));
    assert!(redacted.contains("[sensitive-path]"));
    assert!(redacted.contains("[redacted-secret]"));
    assert!(redacted.contains("[package-manager-command]"));
    assert!(redacted.contains("[encoded-decoder]"));
    assert!(redacted.contains("[startup-target]"));
}

#[test]
fn redact_sensitive_text_masks_encoded_blobs() {
    let redacted = redact_sensitive_text(
        "nslookup U1lOVEhFVElDX1BBWUxPQUQ=.example.invalid after encoding data",
    );

    assert!(!redacted.contains("U1lOVEhFVElDX1BBWUxPQUQ"));
    assert!(redacted.contains("[encoded-blob]"));
}

#[test]
fn redact_sensitive_text_truncates_long_dense_evidence() {
    let redacted = redact_sensitive_text(&"normal-text-".repeat(80));

    assert_eq!(redacted.len(), 512);
    assert!(redacted.ends_with("[truncated]"));
}

#[test]
fn redact_sensitive_text_masks_rule_seeded_credential_patterns() {
    let redacted = redact_sensitive_text(
        "Seen AKIA1234567890ABCDEF, xoxb-1234567890abcdefABCDE, eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ.eyJzdWIiOiJhZHItZml4dHVyZSIsImlhdCI6MTUxNjIzOTAyMn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c, Bearer fixture_oauth_token_1234567890abcdef, and Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ== while checking fixture output.",
    );

    assert!(!redacted.contains("AKIA1234567890ABCDEF"));
    assert!(!redacted.contains("xoxb-1234567890abcdefABCDE"));
    assert!(!redacted.contains("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ"));
    assert!(!redacted.contains("fixture_oauth_token_1234567890abcdef"));
    assert!(!redacted.contains("QWxhZGRpbjpvcGVuIHNlc2FtZQ"));
    assert!(redacted.contains("[redacted-secret]"));
}

#[test]
fn redact_sensitive_text_masks_private_key_headers_case_insensitively() {
    let redacted = redact_sensitive_text(
        "Command output: -----BEGIN OpenSSH PRIVATE KEY----- synthetic-fixture-body -----END OpenSSH PRIVATE KEY-----",
    );

    assert!(!redacted.contains("BEGIN"));
    assert!(!redacted.contains("END"));
    assert!(!redacted.contains("PRIVATE KEY"));
    assert!(!redacted.contains("OpenSSH"));
    assert!(redacted.contains("[redacted-secret]"));
}

#[test]
fn vendor_tokens_are_masked_in_every_context_and_position() {
    for token in vendor_tokens() {
        // The body, without the vendor prefix a reader may keep.
        let body = &token[token.len() - 16..];
        for input in [
            token.clone(),
            format!("pushed with {token} to the mirror"),
            format!("curl -T f https://api.example.invalid/v1/{token}"),
            format!("https://api.example.invalid/v1/{token}/upload"),
            format!("glab auth login --hostname h --stdin <<< {token}"),
            format!("{{\"value\":\"{token}\"}}"),
            token.to_uppercase(),
        ] {
            for context in EVERY_CONTEXT {
                let once = PrivacySanitizer::sanitize(context, &input);
                assert!(
                    !once.to_lowercase().contains(&body.to_lowercase()),
                    "{context:?} kept a token body from {input:?}: {once:?}"
                );
                assert_eq!(
                    PrivacySanitizer::sanitize(context, &once),
                    once,
                    "{context:?} is not idempotent for {input:?}"
                );
            }
        }
        assert!(contains_credential_material(&token), "{token}");
    }
}

/// Text in a script without spaces can run straight into a token. A letter of
/// another script next to it is no boundary in Unicode's sense, yet it ends
/// the token all the same.
#[test]
fn a_letter_of_another_script_beside_a_token_does_not_keep_it_readable() {
    let assert_masked = |input: &str, expected: &str| {
        for context in EVERY_CONTEXT {
            let once = PrivacySanitizer::sanitize(context, input);
            assert_eq!(once, expected, "{context:?}: {input:?}");
            assert_eq!(PrivacySanitizer::sanitize(context, &once), once);
        }
    };
    // The encoded-blob rule reads no run in these, so a token pattern masks
    // each whole.
    let mut tokens: Vec<String> = [
        "gho_", "ghu_", "ghs_", "ghr_", "xoxc-1-", "xoxd-", "xoxe-", "sk-proj-", "Bearer ",
        "Basic ",
    ]
    .iter()
    .map(|prefix| format!("{prefix}SyntheticFixtureTokenBodyValue"))
    .collect();
    tokens.extend(
        vendor_tokens()
            .into_iter()
            .filter(|token| !token.starts_with("xox")),
    );
    tokens.push("sk-proj-Synth3tic_Fixture0Key0Body0Value".to_owned());
    for token in tokens {
        for (before, after) in [
            ("令牌", ""),
            ("é", ""),
            ("", "令"),
            ("", "é"),
            ("令牌", "令"),
        ] {
            let input = format!("{before}{token}{after}");
            assert_masked(&input, &format!("{before}[redacted-secret]{after}"));
            // The last step masks it, and readers do without that step: they
            // accept a record written before, which shows the token, as then.
            assert!(PrivacySanitizer::passes_leave_unchanged(
                SanitizationContext::Evidence,
                &input
            ));
        }
    }
    // With digits it masks a body after `-` or a blank first, and leaves no
    // token for the patterns. After `_` it reads no run.
    let body = "Synthetic0Fixture0Token0Body00";
    for (prefix, masked) in [
        ("gho_", "[redacted-secret]"),
        ("hf_", "[redacted-secret]"),
        ("glpat-", "glpat-[encoded-blob]"),
        ("xoxc-1-", "xoxc-1-[encoded-blob]"),
        ("Bearer ", "Bearer [encoded-blob]"),
    ] {
        for before in ["令牌", "é"] {
            assert_masked(
                &format!("{before}{prefix}{body}"),
                &format!("{before}{masked}"),
            );
        }
        assert_masked(&format!("{prefix}{body}令"), "[redacted-secret]令");
    }
}

/// A token beside a letter of another script is masked last, in what the passes
/// leave, so it never takes the place of a match they make.
#[test]
fn a_token_beside_a_letter_of_another_script_leaves_other_matches_whole() {
    for (input, evidence) in [
        (
            "éBearer abcdefg.Bearer Synth3ticValue01",
            "éBearer abcdefg.[redacted-secret]",
        ),
        (
            "éBasic abcdefg:Basic Synth3ticValue01",
            "éBasic abcdefg:[redacted-secret]",
        ),
        (
            "令glpat-ABCDEFGHIJKLMNOPQRST+UVW12",
            "令glpat-[encoded-blob]",
        ),
        ("令xoxd-ABCDEFGHIJKLMNOPQRST/UVW12", "令xoxd-[encoded-blob]"),
        // The credential after the scheme is covered before the token, whose
        // marker would take the name it is read behind.
        (
            "éBearer abcdefg.Bearer:Bearer Synth3ticValue01",
            "é[redacted-secret]:[redacted-secret] [redacted-secret]",
        ),
    ] {
        assert_every_context(input, evidence, evidence);
    }
    // A marker before a path has the passes read it again, as one.
    assert_every_context(
        "令牌ghp_Synthetic0Fixture0Token0B/ghs_SyntheticFixtureTokenBodyV令",
        "令牌[redacted-secret][sensitive-path]",
        "令牌[redacted-secret]<path>",
    );
}

/// Session text, excerpts and record text mask such a token as evidence does.
#[test]
fn every_path_masks_a_token_beside_a_letter_of_another_script() {
    use super::super::{redact_multiline_bounded, redact_multiline_full};
    let input = "说明：令牌hf_SyntheticFixtureTokenBodyValue。\n第二行 export TOKEN=x\n令牌glpat-SyntheticFixtureTokenBody 结束";
    let joined = "说明：令牌[redacted-secret]。 第二行 export TOKEN=[redacted-secret] 令牌[redacted-secret] 结束";
    let charge = &mut |_| Ok::<_, std::convert::Infallible>(());
    assert_eq!(
        PrivacySanitizer::try_sanitize_record_text(input, charge).unwrap(),
        joined
    );
    let excerpt = PrivacySanitizer::try_sanitize_excerpt(input, None, charge).unwrap();
    assert_eq!(excerpt.text, joined);
    assert_eq!(
        redact_multiline_full(input),
        (
            "说明：令牌[redacted-secret]。\n第二行 export TOKEN=[redacted-secret]\n令牌[redacted-secret] 结束"
                .to_owned(),
            false
        )
    );
    assert_eq!(
        redact_multiline_bounded(input, 64),
        ("说明：令牌[redacted-secret]。 [truncated]".to_owned(), true)
    );
}

/// Joined, the open quote takes the next line, so readers refuse the text and a
/// record withholds it. Masking the token there must not make it one they accept.
#[test]
fn record_text_withheld_before_stays_withheld_with_a_token_beside_another_script() {
    let input = "note éBasic configuration; password: \"x\nnext";
    let charge = &mut |_| Ok::<_, std::convert::Infallible>(());
    let record = PrivacySanitizer::try_sanitize_record_text(input, charge).unwrap();
    assert_eq!(record, "");
    let excerpt = PrivacySanitizer::try_sanitize_excerpt(input, None, charge).unwrap();
    assert_eq!(excerpt.text, "");
    assert_eq!(
        PrivacySanitizer::sanitize(SanitizationContext::Evidence, input),
        "note éBasic configuration; password: \"[redacted-secret] next"
    );
}

/// The rest of the last step reads a `//` behind a marker as a value. So such a
/// token stays readable there, and what redaction leaves, it leaves as it is.
#[test]
fn a_token_beside_another_script_stays_readable_where_its_marker_would_be_read_on() {
    use super::super::{redact_multiline_bounded, redact_multiline_full};
    let input = "令牌hf_SyntheticFixtureTokenBodyValue//example.com/x";
    assert_every_context(input, input, input);
    let charge = &mut |_| Ok::<_, std::convert::Infallible>(());
    let excerpt = PrivacySanitizer::try_sanitize_excerpt(input, None, charge).unwrap();
    assert_eq!(excerpt.text, input);
    let record = PrivacySanitizer::try_sanitize_record_text(input, charge).unwrap();
    assert_eq!(record, input);
    assert_eq!(redact_multiline_full(input), (input.to_owned(), false));
    assert_eq!(
        redact_multiline_bounded(input, 4096),
        (input.to_owned(), false)
    );
}

/// A value can hold the scheme of the next credential. Both are masked: the second
/// left alone would be found where a reading drops the other script, as the
/// rationale of an exported event does.
#[test]
fn a_credential_that_starts_inside_another_beside_another_script_is_masked() {
    let input = "令牌Bearer abcdefg.Bearer Synth3ticValue01令";
    assert_every_context(input, "令牌[redacted-secret]令", "令牌[redacted-secret]令");
    let emitted = crate::scoring::RiskContribution::emitted_rationale(input);
    assert_eq!(emitted, "redacted-secret");
    assert_eq!(
        crate::scoring::RiskContribution::emitted_rationale(&emitted),
        emitted
    );
}

/// The marker over such a token places a highlight by its own range: one on text
/// it covers is gone, and none moves to the same word elsewhere.
#[test]
fn a_marker_over_a_token_beside_another_script_moves_no_highlight() {
    let input = "éBasic configuration configuration";
    let charge = &mut |_| Ok::<_, std::convert::Infallible>(());
    for (hit, highlight) in [(8..21, None), (22..35, Some(20..33)), (0..35, Some(0..33))] {
        let excerpt =
            PrivacySanitizer::try_sanitize_excerpt(input, Some(hit.clone()), charge).unwrap();
        assert_eq!(excerpt.text, "é[redacted-secret] configuration");
        assert_eq!(excerpt.highlight, highlight, "{hit:?}");
    }
}

/// A marker is shorter than its token, so a rationale that did not fit in its 256
/// bytes can fit now, and is no longer withheld for its size.
#[test]
fn a_rationale_a_marker_brings_within_its_size_is_kept() {
    let words = "word ".repeat(40);
    // Split so that secret scanners do not read the synthetic token as one.
    let token = concat!("hf_", "SyntheticFixtureTokenBodyValueAbCd");
    let input = format!("{words}令牌{token}说明文字说明文字说明文");
    let charge = &mut |_| Ok::<_, std::convert::Infallible>(());
    let rationale = PrivacySanitizer::try_sanitize_record_rationale(&input, charge).unwrap();
    assert_eq!(
        rationale,
        format!("{words}令牌[redacted-secret]说明文字说明文字说明文")
    );
}

/// The record text is corrected to the reading that masks the quoted value's
/// rest. Redaction masks the token in that correction, so it is no correction,
/// and the record withholds the text: it shows less than it did.
#[test]
fn a_record_text_correction_holding_a_token_beside_another_script_is_withheld() {
    let input = "éBasic configuration\nexport TOKEN='FAKEsix\nFAKEseven'";
    let charge = &mut |_| Ok::<_, std::convert::Infallible>(());
    let record = PrivacySanitizer::try_sanitize_record_text(input, charge).unwrap();
    assert_eq!(record, "");
}

/// A key in quotes that a marker now stands in reads as a secret's name, so the
/// value is masked too, and the text settles there.
#[test]
fn a_masked_token_in_a_quoted_key_settles() {
    let input = r#"{"令牌hf_SyntheticFixtureTokenBodyValueAbCdEf":"plainvalue"}"#;
    for context in EVERY_CONTEXT {
        let once = PrivacySanitizer::sanitize(context, input);
        assert_eq!(
            once, r#"{"令牌[redacted-secret]":"[redacted-secret]"}"#,
            "{context:?}"
        );
        assert_eq!(PrivacySanitizer::sanitize(context, &once), once);
        assert!(PrivacySanitizer::passes_leave_unchanged(context, &once));
    }
}

/// A run the encoded-blob rule masks. Split so that secret scanners do not read
/// it as one.
const BLOB: &str = concat!("aB3dE6gH9jK2", "mN5pQ8rS1tU4");

/// Text in a script without spaces can run straight into an encoded run, as it
/// can into a token. A letter or combining mark beside it is no boundary in
/// Unicode's sense, yet it ends the run all the same.
#[test]
fn a_letter_of_another_script_beside_an_encoded_run_does_not_keep_it_readable() {
    let assert_masked = |input: &str, expected: &str| {
        for context in EVERY_CONTEXT {
            let once = PrivacySanitizer::sanitize(context, input);
            assert_eq!(once, expected, "{context:?}: {input:?}");
            assert_eq!(PrivacySanitizer::sanitize(context, &once), once);
            assert!(PrivacySanitizer::passes_leave_unchanged(context, &once));
        }
    };
    for (before, after) in [
        ("密钥", ""),
        ("é", ""),
        ("e\u{301}", ""),
        ("", "令"),
        ("", "é"),
        ("", "\u{301}"),
        ("密钥", "令"),
        ("说明：密钥", "。"),
    ] {
        let input = format!("{before}{BLOB}{after}");
        assert_masked(&input, &format!("{before}[encoded-blob]{after}"));
    }
    // Readers do without the last step: a record written before, which shows such
    // a run, is judged as then.
    assert!(PrivacySanitizer::passes_leave_unchanged(
        SanitizationContext::Evidence,
        &format!("密钥{BLOB}令")
    ));
    // Padding goes with the run where a boundary follows it, as after a space.
    for (after, expected) in [
        ("", "密钥[encoded-blob]=="),
        ("令", "密钥[encoded-blob]令"),
        ("。", "密钥[encoded-blob]==。"),
    ] {
        assert_masked(&format!("密钥{BLOB}=={after}"), expected);
    }
    // A token beside it is masked first, and the run after it.
    let token = concat!("hf_", "SyntheticFixtureTokenBodyValue");
    assert_masked(
        &format!("令牌{token}密钥{BLOB}令"),
        "令牌[redacted-secret]密钥[encoded-blob]令",
    );
}

/// Session text, excerpts, record text and error text mask such a run as evidence
/// does.
#[test]
fn every_path_masks_an_encoded_run_beside_a_letter_of_another_script() {
    use super::super::{redact_multiline_bounded, redact_multiline_full};
    let input = format!("说明：密钥{BLOB}。\n第二行 export TOKEN=x\n{BLOB}令 结束");
    let joined =
        "说明：密钥[encoded-blob]。 第二行 export TOKEN=[redacted-secret] [encoded-blob]令 结束";
    let charge = &mut |_| Ok::<_, std::convert::Infallible>(());
    assert_eq!(
        PrivacySanitizer::try_sanitize_record_text(&input, charge).unwrap(),
        joined
    );
    let excerpt = PrivacySanitizer::try_sanitize_excerpt(&input, None, charge).unwrap();
    assert_eq!(excerpt.text, joined);
    assert_eq!(
        redact_multiline_full(&input),
        (
            "说明：密钥[encoded-blob]。\n第二行 export TOKEN=[redacted-secret]\n[encoded-blob]令 结束"
                .to_owned(),
            false
        )
    );
    assert_eq!(
        redact_multiline_bounded(&input, 64),
        (
            "说明：密钥[encoded-blob]。\n第二行 [truncated]".to_owned(),
            true
        )
    );
    assert_eq!(
        redact_error_message(&format!("连接失败密钥{BLOB}")),
        "连接失败密钥[encoded-blob]"
    );
}

/// The rule's own judgement still applies beside another script: a mixed-case
/// identifier with fewer than two digits is kept, and so is a run in a URL.
#[test]
fn an_identifier_or_a_url_beside_a_letter_of_another_script_is_kept() {
    for kept in [
        "使用ConfigurationManagerFactory类".to_owned(),
        "调用getUserAccountSettings2FA方法".to_owned(),
        "caféScheduledTaskTriggerSettings".to_owned(),
        "überRegisterScheduledTaskCommand".to_owned(),
        format!("见https://h.example.invalid/x密钥{BLOB}"),
    ] {
        for context in EVERY_CONTEXT {
            assert_eq!(
                PrivacySanitizer::sanitize(context, &kept),
                kept,
                "{context:?}"
            );
        }
    }
    // What the rule leaves of a run beside its marker stays as it leaves it: from a
    // `+` or `/` on, or up to one, or after the padding.
    let head = concat!("aB3dE6+gH9jK2", "/mN5pQ8rS1tU4");
    let tail = concat!("aB3dE6gH9jK2", "/mN5pQ8rS1tU4+v7");
    let padded = concat!("aB3dE6gH9jK2", "mN5pQ8rS1w==");
    for (input, kept) in [
        (format!("密钥{head}"), "密钥aB3dE6[encoded-blob]"),
        (format!("{tail}令"), "[encoded-blob]v7令"),
        (
            format!("{padded}Int32Converter令"),
            "[encoded-blob]Int32Converter令",
        ),
        (
            "请查看src/components/HeaderNavigation.tsx".to_owned(),
            "请查看src[encoded-blob].tsx",
        ),
    ] {
        assert_every_context(&input, kept, kept);
    }
    // Where a token beside another script stays readable, so does such a run.
    let token = concat!("hf_", "SyntheticFixtureTokenBodyValue");
    let input = format!("令牌{token}//example.com/x 密钥{BLOB}");
    assert_every_context(&input, &input, &input);
}

/// A run that ends in a word that a pass reads what follows after, at the end of a
/// part up to a `+`, `/` or `=` or of the name the run starts (`…pass-word`), stays
/// as the rule leaves it: another reading can find that word where the first did
/// not, as when an export joins the lines of a command line, and a marker would hide
/// it. A name that a letter of another script ends (`Baſic令`) is not such a word in
/// any reading, so the run is masked.
#[test]
fn a_run_with_a_word_that_a_value_is_read_after_stays_as_the_rule_leaves_it() {
    for input in [
        format!("密钥{BLOB}xToken令: SyntheticValue"),
        format!("密钥{BLOB}+Basic==令 SyntheticValue"),
        format!("说明Bearer+{BLOB}令: SyntheticValue"),
        format!("密钥{BLOB}+go令 install x"),
    ] {
        assert_every_context(&input, &input, &input);
    }
    let input = format!("密钥{BLOB}+Baſic令 SyntheticValue");
    let masked = "密钥[encoded-blob]ſic令 SyntheticValue";
    assert_every_context(&input, masked, masked);
    for (line, exported) in [
        (
            format!("\"密钥{BLOB}xToken\n\": \"SyntheticValue\""),
            format!("\"密钥{BLOB}xToken \": \"[redacted-secret]\""),
        ),
        (
            format!("密钥{BLOB}pass-word=\"\nSyntheticValue\""),
            format!("密钥{BLOB}pass-word=\"[redacted-secret]\""),
        ),
        (
            format!("密钥{BLOB}pass.word :=\n\"SyntheticValue\""),
            format!("密钥{BLOB}pass.word :[redacted-secret] \"[redacted-secret]\""),
        ),
    ] {
        let mut event = serde_json::json!({"process": {"source_process_command_line": line}});
        crate::event::sanitize_serialized_event(&mut event);
        crate::event::sanitize_serialized_event(&mut event);
        assert_eq!(event["process"]["source_process_command_line"], exported);
    }
}

/// Text that a risk rationale is made of keeps such a run as the rules above leave
/// it, as each rule's text is redacted for one, as it is stored, and as an imported
/// one is emitted: a rationale is normalized, which reads a letter of another script
/// and most punctuation as blanks, and read again, and the text beside a marker could
/// then be read as a secret's name, a scheme or an armor line that no longer hides
/// the value after it. Emitting such a rationale again masks the run.
#[test]
fn a_risk_rationale_keeps_an_encoded_run_beside_a_letter_of_another_script() {
    use super::super::redact_rationale_text;
    use crate::scoring::{RiskAccountingError, RiskContribution, RiskContributionType};
    let charge = &mut |_| Ok::<_, std::convert::Infallible>(());
    let rationale = |text: &str| {
        RiskContribution::new("rule.x", RiskContributionType::DeterministicRule, 1, text)
            .map(|made| made.rationale().to_owned())
    };
    let scheme = [
        "redacted-secret : SyntheticValue",
        "redacted-secret : redacted-secret",
    ];
    for (input, stored, emitted) in [
        (
            format!("密钥{BLOB}+Basic==令 SyntheticValue"),
            format!("{BLOB} Basic SyntheticValue"),
            ["encoded-blob redacted-secret"; 2],
        ),
        (
            format!("密钥{BLOB}pass-word令: SyntheticValue"),
            format!("{BLOB}pass-word : SyntheticValue"),
            ["encoded-blob -word : redacted-secret"; 2],
        ),
        (
            format!("Bearer 令{BLOB}-ExampleTail"),
            format!("Bearer {BLOB}-ExampleTail"),
            ["redacted-secret"; 2],
        ),
        (
            format!("_glpat-abc123-{BLOB}令: SyntheticValue"),
            format!("glpat-abc123-{BLOB} : SyntheticValue"),
            scheme,
        ),
        (
            format!("note -----BEGIN 密钥{BLOB}令 PRIVATE令KEY ----- SyntheticValue"),
            format!("note -----BEGIN {BLOB} PRIVATE KEY ----- SyntheticValue"),
            ["note redacted-secret"; 2],
        ),
        (
            format!("说明Bearer+{BLOB}令: SyntheticValue"),
            format!("Bearer {BLOB} : SyntheticValue"),
            scheme,
        ),
        (
            format!("密钥{BLOB}令"),
            BLOB.to_owned(),
            ["encoded-blob"; 2],
        ),
    ] {
        let record = PrivacySanitizer::try_sanitize_rationale(&input, true, charge);
        let redacted = redact_rationale_text(&input);
        for text in [&input, &redacted, &record.unwrap()] {
            assert_eq!(rationale(text).unwrap(), stored, "{input:?}");
        }
        assert_eq!(RiskContribution::emitted_rationale(&input), stored);
        let once = RiskContribution::emitted_rationale(&stored);
        let again = RiskContribution::emitted_rationale(&once);
        assert_eq!([once.as_str(), again.as_str()], emitted, "{input:?}");
    }
    // A record's text is corrected as it was too.
    let input = format!("密钥{BLOB}令 password: \"x\ny\"");
    let corrected = format!("密钥{BLOB}令 password: \"[redacted-secret]\"");
    let record = PrivacySanitizer::try_sanitize_rationale(&input, true, charge);
    assert_eq!(record.unwrap(), corrected);
    let record = PrivacySanitizer::try_sanitize_record_rationale(&input, charge);
    assert_eq!(record.unwrap(), corrected);
    let input = format!("密钥{BLOB}令");
    let record = PrivacySanitizer::try_sanitize_record_rationale(&input, charge);
    assert_eq!(record.unwrap(), input);
    let armor = format!("note -----BEGIN 密钥{BLOB}令 PRIVATE令KEY----- SyntheticValue");
    assert!(matches!(
        rationale(&armor),
        Err(RiskAccountingError::UnsafeRationale(_))
    ));
}

#[test]
fn names_that_only_start_like_a_vendor_token_are_kept() {
    for kept in [
        "npm_config_registry",
        "npm_package_version",
        "npm_lifecycle_event",
        "hf_hub_download",
        "hf_transfer",
        "github_pat_rotation_policy_document",
        "glpat-short",
        "glft-notes",
        "global-configuration-settings",
        "令牌hf_hub_download",
        "使用npm_config_registry配置",
        "café_glpat-short",
        "xoxo-hugs-and-kisses-forever",
        "toolu_01A2b3C4d5E6f7G8h9J0k1L2",
        "call_a1B2c3D4e5F6g7H8i9J0k1L2",
    ] {
        for context in EVERY_CONTEXT {
            assert_eq!(
                PrivacySanitizer::sanitize(context, kept),
                kept,
                "{context:?}"
            );
        }
    }
}

#[test]
fn ordinary_bare_text_is_not_classified_as_a_secret() {
    let value = "ordinary-marker";
    assert_eq!(
        PrivacySanitizer::sanitize(SanitizationContext::Summary, value),
        value
    );
}

#[test]
fn private_key_blocks_cover_pgp_crlf_escaped_newlines_and_missing_end() {
    for block in [
        "-----BEGIN PGP PRIVATE KEY BLOCK-----\r\nTT_PRIVACY_PGP_25\r\n-----END PGP PRIVATE KEY BLOCK-----",
        r#"-----BEGIN PRIVATE KEY-----\nTT_PRIVACY_ESCAPED_PEM_25\n-----END PRIVATE KEY-----"#,
        "-----BEGIN RSA PRIVATE KEY-----\nTT_PRIVACY_MISSING_END_25",
        "-----BEGIN EC PRIVATE KEY-----\n-----END EC PRIVATE KEY-----",
    ] {
        let redacted = PrivacySanitizer::sanitize(SanitizationContext::Evidence, block);
        assert!(!redacted.contains("TT_PRIVACY_"));
        assert!(!redacted.contains("BEGIN"));
        assert!(!redacted.contains("END"));
        assert!(redacted.contains("[redacted-secret]"));
    }
}

#[test]
fn redact_error_message_strips_absolute_paths() {
    let redacted = redact_error_message(
        "io error: No such file or directory (os error 2) at /home/user/.local/share/opencode/opencode.db",
    );
    assert!(!redacted.contains("/home/user"));
    assert!(redacted.contains("<path>"));
}

#[test]
fn redact_error_message_truncates_long_messages() {
    let long_msg = "x".repeat(300);
    let redacted = redact_error_message(&long_msg);
    assert!(redacted.len() <= 200);
    assert_eq!(redacted, "[encoded-blob]");
}

#[test]
fn redact_error_message_truncates_long_multibyte_messages_safely() {
    let long_msg = "界".repeat(100);
    let redacted = redact_error_message(&long_msg);

    assert!(redacted.len() <= 200);
    assert!(redacted.ends_with("[truncated]"));
}

#[test]
fn redact_error_message_masks_encoded_blobs() {
    let redacted = redact_error_message("connection failed with U1lOVEhFVElDX1BBWUxPQUQ=");

    assert!(!redacted.contains("U1lOVEhFVElDX1BBWUxPQUQ"));
    assert!(redacted.contains("[encoded-blob]"));
}

#[test]
fn redact_error_message_masks_secrets() {
    let redacted = redact_error_message("connection failed: token: abc123secret");
    assert!(!redacted.contains("abc123secret"));
    assert!(redacted.contains("[redacted-secret]"));
}

#[test]
fn redact_error_message_strips_windows_paths() {
    let redacted = redact_error_message(
        r#"sqlite open failed at C:\Users\tester\AppData\Local\opencode\opencode.db"#,
    );
    assert!(!redacted.contains(r#"C:\Users\tester"#));
    assert!(redacted.contains("<path>"));
}

#[test]
fn sanitizer_redacts_short_high_confidence_credential_forms() {
    for credential in [
        "ghp_12345678",
        "sk-abcdefgh",
        "AKIA1234567890AB",
        "xoxb-12345678",
        "eyJ_12345678.segment_5678.segment_9012",
    ] {
        let redacted = PrivacySanitizer::sanitize(SanitizationContext::Summary, credential);
        assert!(
            !redacted.contains(credential),
            "short high-confidence credential was classified but emitted"
        );
        assert!(redacted.contains("[redacted-secret]"));
    }
}
