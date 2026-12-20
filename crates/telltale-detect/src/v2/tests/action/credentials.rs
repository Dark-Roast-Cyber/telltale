use super::*;

#[test]
fn credential_native_profile_characterizes_token_families_and_rule_v1_differences() {
    let export = telltale_rules::load_default_rule_set()
        .unwrap()
        .compatibility_export();
    let plan = crate::v2::bundled_plan();
    let matcher = export
        .rules()
        .iter()
        .find(|rule| rule.id == "credential.api_key.pattern")
        .unwrap()
        .compile_content_matcher(&mut Default::default())
        .unwrap();
    // Characterization, not credential validity or independent efficacy labels:
    // Rule v1 now shares prefix case and left boundaries for sk-/GitHub/Slack/AWS
    // shapes. Native actions still refine JWT/Bearer case and reject examples.
    for token in [
        "sk-Zq3Wt9LmP2kR7vX4nB8c",
        "ghp_Zq3Wt9LmP2kR7vX4nB8c",
        "xoxb-Zq3Wt9LmP2kR7vX4nB8c",
        "AKIA2E0A8F3B244C9986",
        "eyJZq3Wt9LmP2.kR7vX4nB8c.Y1dF6hJ0sA",
        "Bearer Zq3Wt9LmP2kR7vX4nB8c",
    ] {
        for (prefix, rule_v1, native) in [
            ("", true, true),
            (" ", true, true),
            ("=", true, true),
            ("_", false, false),
            ("a", false, false),
        ] {
            let text = format!("{prefix}{token}");
            assert_eq!(
                !matcher
                    .matching_fields(&[("tool_result", &text)])
                    .is_empty(),
                rule_v1,
                "{text}"
            );
            assert_credential_projections(plan, credential_result(&text), rule_v1, native, &text);
        }
    }
    for (text, rule_v1, native) in [
        ("ordinary output", false, false),
        ("sk-too-short", false, false),
        ("SK-Zq3Wt9LmP2kR7vX4nB8c", false, false),
        ("GHP_Zq3Wt9LmP2kR7vX4nB8c", false, false),
        ("XOxb-Zq3Wt9LmP2kR7vX4nB8c", false, false),
        ("akia2e0a8f3b244c9986", false, false),
        ("prefixAKIA2E0A8F3B244C9986", false, false),
        ("eyjZq3Wt9LmP2.kR7vX4nB8c.Y1dF6hJ0sA", true, false),
        ("bearer Zq3Wt9LmP2kR7vX4nB8c", true, false),
        ("AKIAIOSFODNN7EXAMPLE", true, false),
        ("sk-1234567890abcdef", true, false),
        ("ghp_your_Zq3Wt9LmP2kR7vX4nB8c", true, false),
        ("ghp_placeholderZq3Wt9LmP2kR7vX4nB8c", true, false),
        ("ghp_REDACTEDZq3Wt9LmP2kR7vX4nB8c", true, false),
        ("ghp_fabricatedexampleZq3Wt9LmP2kR7vX4nB8c", true, false),
        // The native token runs past the `_` of a fine-grained token, as the
        // sanitizer's does, so an example word in its second part excludes it.
        (
            concat!(
                "github_pat_",
                "SyntheticFixtureTokenB",
                "_fabricatedexample"
            ),
            true,
            false,
        ),
        ("AKIAIOSFODNN7EXAMPLE and AKIA2E0A8F3B244C9986", true, true),
        ("AKIA2E0A8F3B244C9986 and AKIAIOSFODNN7EXAMPLE", true, true),
    ] {
        assert_eq!(
            !matcher.matching_fields(&[("tool_result", text)]).is_empty(),
            rule_v1,
            "{text}"
        );
        assert_credential_projections(plan, credential_result(text), rule_v1, native, text);
    }
}

/// One vendor token family the privacy sanitizer masks: its prefix, a
/// synthetic body, and names that only start the same way.
struct Family {
    prefix: &'static str,
    body: String,
    twins: &'static [&'static str],
}

/// Every vendor token family the privacy sanitizer masks (docs/privacy-model.md,
/// rule 4), with AWS keys, JWTs and Bearer values, assembled at run time so no
/// token-shaped literal sits in the source. A family the sanitizer learns
/// belongs here too. Not here, on purpose: Basic values and PEM private-key
/// blocks, which this rule does not read, and the shorter bodies the sanitizer
/// also masks (`gh[pousr]_` with 16 to 19 characters or a `-`, Bearer with 8 to 19).
fn sanitizer_vendor_token_families() -> Vec<Family> {
    // No digits, so the encoded-blob rule cannot mask the body for the
    // token patterns.
    let plain = "SyntheticFixtureTokenBodyValueAbCdEf";
    let family = |prefix, body: &str, twins| Family {
        prefix,
        body: body.to_owned(),
        twins,
    };
    let mut families = Vec::new();
    for prefix in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
        families.push(family(prefix, &plain[..20], &[]));
    }
    families.push(family(
        "github_pat_",
        &format!("{}_{}", &plain[..22], plain.repeat(2)),
        &[
            "github_pat_rotation_policy_document",
            "github_pat_fine_grained_scopes",
        ],
    ));
    for prefix in [
        "glpat-", "gloas-", "gldt-", "glrt-", "glrtr-", "glcbt-", "glptt-", "glft-", "glimt-",
        "glagent-", "glwt-", "glsoat-", "glffct-",
    ] {
        let twins: &[&str] = if prefix == "glpat-" {
            &["glpat-short", "glft-notes", "global-configuration-settings"]
        } else {
            &[]
        };
        families.push(family(prefix, "Synthetic_fixture-token0", twins));
    }
    families.push(family("sk-", &plain[..20], &["sk-too-short"]));
    families.push(family("AKIA", &plain[..16].to_ascii_uppercase(), &[]));
    for prefix in [
        "xoxa-", "xoxb-", "xoxc-", "xoxd-", "xoxe-", "xoxp-", "xoxr-", "xoxs-",
    ] {
        let twins: &[&str] = if prefix == "xoxa-" {
            &["xoxo-hugs-and-kisses-forever"]
        } else {
            &[]
        };
        families.push(family(prefix, &format!("1-{}", &plain[..24]), twins));
    }
    families.push(family(
        "hf_",
        &plain[..34],
        &["hf_hub_download", "hf_transfer"],
    ));
    families.push(family(
        "npm_",
        plain,
        &[
            "npm_config_registry",
            "npm_package_version",
            "npm_lifecycle_event",
        ],
    ));
    families.push(family(
        "eyJ",
        &format!("{}.{}.{}", &plain[..10], &plain[10..20], &plain[20..30]),
        &[],
    ));
    families.push(family("Bearer ", &plain[..20], &[]));
    families
}

/// The rule and its native refinement recognize every vendor token family the
/// sanitizer masks, with the rule's prefix case, left boundary and example
/// exclusions, and none of the names that only start like one. Beside a
/// letter of another script both still match, and what they emit shows no
/// token.
#[test]
fn every_vendor_token_family_the_sanitizer_masks_is_a_rule_and_native_match() {
    use telltale_schema::event::{PrivacySanitizer, SanitizationContext};

    let plan = crate::v2::bundled_plan();
    for Family {
        prefix,
        body,
        twins,
    } in sanitizer_vendor_token_families()
    {
        let token = format!("{prefix}{body}");
        let masked = PrivacySanitizer::sanitize(SanitizationContext::Evidence, &token);
        assert!(
            !masked.contains(&body[body.len() - 16..]),
            "the sanitizer no longer masks {prefix}: {masked}"
        );
        for (left, matched) in [
            ("", true),
            (" ", true),
            ("=", true),
            ("_", false),
            ("a", false),
        ] {
            let text = format!("{left}{token}");
            assert_credential_projections(plan, credential_result(&text), matched, matched, &text);
        }
        for (before, after) in [("令牌", ""), ("é", ""), ("", "令")] {
            let text = format!("{before}{token}{after}");
            assert_credential_projections(plan, credential_result(&text), true, true, &text);
            let evaluation = actions(&[credential_result(&text)]);
            let evidence = evaluation.sessions()[0].action_findings()[0].evidence();
            assert_eq!(evidence.len(), 1, "{text}");
            assert_eq!(
                evidence[0].redacted_value(),
                format!("{before}[redacted-secret]{after}"),
                "{text}"
            );
            let events = projected(&evaluation).events;
            assert_eq!(events.len(), 1, "{text}");
            let event = serde_json::to_string(&events[0]).unwrap();
            assert!(!event.contains(&body[body.len() - 16..]), "{text}: {event}");
            assert!(!event.contains(&body[..16]), "{text}: {event}");
        }
        for twin in twins {
            assert_eq!(
                PrivacySanitizer::sanitize(SanitizationContext::Evidence, twin),
                *twin,
                "the sanitizer masks {twin}"
            );
            assert_credential_projections(plan, credential_result(twin), false, false, twin);
        }
        // Prefix case and example exclusions, for the lowercase vendor
        // prefixes: the characterization above covers AWS keys, JWTs and Bearer.
        if prefix.bytes().any(|byte| byte.is_ascii_uppercase()) {
            continue;
        }
        let text = format!("{}{body}", prefix.to_ascii_uppercase());
        assert_credential_projections(plan, credential_result(&text), false, false, &text);
        let text = format!("{prefix}fabricatedexample{body}");
        assert_credential_projections(plan, credential_result(&text), true, false, &text);
    }
}

#[test]
fn credential_boundaries_and_example_exemptions_apply_to_the_same_candidate() {
    let plan = crate::v2::bundled_plan();
    for (text, session_match) in [
        ("_ghp_Zq3Wt9LmP2kR7vX4nB8c", false),
        ("AKIAIOSFODNN7EXAMPLE", true),
        ("_ghp_Zq3Wt9LmP2kR7vX4nB8c and AKIAIOSFODNN7EXAMPLE", true),
        ("AKIAIOSFODNN7EXAMPLE and _ghp_Zq3Wt9LmP2kR7vX4nB8c", true),
    ] {
        assert_credential_projections(plan, credential_result(text), session_match, false, text);
    }
}

#[test]
fn credential_action_surfaces_remain_distinct_from_session_selectors() {
    let plan = crate::v2::bundled_plan();
    let token = "ghp_Zq3Wt9LmP2kR7vX4nB8c";
    for (case, observation, session_match) in [
        ("result", credential_result(token), true),
        (
            "argument-text",
            body(
                "credential-command",
                ObservationBody::Tool(
                    ToolObservation::new()
                        .with_name("Bash")
                        .unwrap()
                        .with_arguments(JsonValue::string(token)),
                ),
                ObservationStage::ToolRequested,
            ),
            true,
        ),
        // Object arguments without a governed command facet are not serialized
        // into Rule v1 text. The action view interprets their command key.
        (
            "structured-command-without-facet",
            body(
                "credential-command-object",
                ObservationBody::Tool(
                    ToolObservation::new()
                        .with_name("Bash")
                        .unwrap()
                        .with_arguments(
                            JsonValue::try_from_source_value(
                                &serde_json::json!({"command": token}),
                            )
                            .unwrap(),
                        ),
                ),
                ObservationStage::ToolRequested,
            ),
            false,
        ),
        (
            "assistant",
            body(
                "credential-assistant",
                ObservationBody::Message(
                    MessageObservation::new(MessageRole::Assistant)
                        .with_content(JsonValue::string(token)),
                ),
                ObservationStage::MessageObserved,
            ),
            true,
        ),
        (
            "user",
            body(
                "credential-user",
                ObservationBody::Message(
                    MessageObservation::new(MessageRole::User)
                        .with_content(JsonValue::string(token)),
                ),
                ObservationStage::MessageObserved,
            ),
            false,
        ),
        (
            "authored-content",
            body(
                "credential-write",
                ObservationBody::Tool(
                    ToolObservation::new()
                        .with_name("Write")
                        .unwrap()
                        .with_arguments(
                            JsonValue::try_from_source_value(&serde_json::json!({
                                "file_path": "notes.txt", "content": token
                            }))
                            .unwrap(),
                        ),
                ),
                ObservationStage::ToolRequested,
            ),
            false,
        ),
    ] {
        assert_credential_projections(plan, observation, session_match, true, case);
    }
}
