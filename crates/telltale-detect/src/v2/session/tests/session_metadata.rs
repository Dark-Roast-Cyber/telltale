use super::*;
use telltale_schema::clients::NativeSource;

#[test]
fn canonical_source_hash_is_required_without_normalization() {
    let observations = [message(
        "hash",
        Some("session"),
        "needle",
        CapabilityAvailability::Supported,
    )];
    let evaluation = evaluate(&observations, &plan(0)).unwrap();
    let canonical = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd";
    let projected = super::super::super::event3::project_event3(
        &evaluation,
        &super::super::super::event3::Event3CompatibilityContext {
            risk_thresholds: Default::default(),
            source_path_hash: canonical,
            sessions: &[],
        },
    )
    .unwrap();
    assert_eq!(
        projected.events[0].source_path_hash.as_deref(),
        Some(canonical)
    );
    for invalid in [
        "ABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCD",
        "abcdef",
        "gbcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd",
    ] {
        assert!(matches!(
            super::super::super::event3::project_event3(
                &evaluation,
                &super::super::super::event3::Event3CompatibilityContext {
                    risk_thresholds: Default::default(),
                    source_path_hash: invalid,
                    sessions: &[],
                }
            ),
            Err(ProcessingError::Projection)
        ));
    }
}

/// Every native `(ClientId, source_id)` pair `evaluate_source` accepts, with
/// the one adapter type its observations must carry, in `NativeSource::ALL`
/// order.
const NATIVE_SOURCES: [(ClientId, &str, &str); 14] = [
    (ClientId::Codex, "codex.sessions", "codex"),
    (ClientId::Codex, "codex.archived_sessions", "codex"),
    (ClientId::Codex, "codex.headless_sessions", "codex"),
    (ClientId::Claude, "claude.projects", "claude_code"),
    (ClientId::OpenClaw, "openclaw.agents", "openclaw"),
    (ClientId::OpenClaw, "openclaw.sqlite", "openclaw"),
    (ClientId::Qwen, "qwen.projects", "qwen"),
    (ClientId::OpenCode, "opencode.sqlite", "opencode"),
    (ClientId::Copilot, "copilot.session_events", "copilot"),
    (ClientId::Pi, "pi.sessions", "pi"),
    (
        ClientId::ClaudeCowork,
        "claude_cowork.projects",
        "claude_cowork",
    ),
    (ClientId::Cursor, "cursor.agent_transcripts", "cursor"),
    (
        ClientId::Antigravity,
        "antigravity.cli_transcripts",
        "antigravity",
    ),
    (
        ClientId::Antigravity,
        "antigravity.app_transcripts",
        "antigravity",
    ),
];

fn evaluate_identity(
    plan: &super::super::super::RuleV1CompatibilityPlan,
    client: ClientId,
    source_id: &str,
    source_instance: Option<&CorrelationId>,
    observations: &[CanonicalObservationV2],
) -> Result<CanonicalSourceEvaluation, ProcessingError> {
    evaluate_source(
        CanonicalSourceInput {
            client,
            source_id,
            source_instance,
            observations,
        },
        plan,
        None,
    )
}

/// Each native pair runs the detector on the same benign input with the same
/// result, and only for its own client, its own adapter type and observations
/// stamped with its own source ID. Matching is exact and case-sensitive.
#[test]
fn every_native_pair_is_accepted_only_with_its_exact_provenance() {
    let schema: Vec<_> = NativeSource::ALL
        .iter()
        .map(|source| (source.client(), source.source_id(), source.adapter_type()))
        .collect();
    assert_eq!(schema, NATIVE_SOURCES);
    let plan = plan(0);
    let instance = CorrelationId::source_reported("synthetic-source-instance").unwrap();
    let run = |client, source_id: &str, observations: &[CanonicalObservationV2]| {
        evaluate_identity(&plan, client, source_id, Some(&instance), observations)
    };
    let invalid = Some(ProcessingError::InvalidSource);
    let baseline = run(
        ClientId::Claude,
        "claude.projects",
        &[stamped_observation("claude_code", "claude.projects", "one")],
    )
    .unwrap();
    let baseline = baseline.sessions()[0].rule_ids().to_vec();
    assert!(baseline.iter().any(|id| id == "synthetic.atomic"));

    for (index, (client, source_id, adapter_type)) in NATIVE_SOURCES.into_iter().enumerate() {
        let stamped = [stamped_observation(adapter_type, source_id, "one")];
        let evaluation =
            run(client, source_id, &stamped).unwrap_or_else(|error| panic!("{source_id}: {error}"));
        assert_eq!(evaluation.source_id(), source_id);
        assert_eq!(evaluation.completion(), EvaluationCompletion::Complete);
        assert_eq!(evaluation.sessions().len(), 1, "{source_id}");
        assert_eq!(evaluation.sessions()[0].rule_ids(), baseline, "{source_id}");

        let other_client = if client == ClientId::Claude {
            ClientId::Codex
        } else {
            ClientId::Claude
        };
        assert_eq!(
            run(other_client, source_id, &stamped).err(),
            invalid,
            "{source_id} as {other_client:?}"
        );
        // The next pair's source ID: a same-client sibling where one exists.
        let (_, next_id, _) = NATIVE_SOURCES[(index + 1) % NATIVE_SOURCES.len()];
        let other_type = if adapter_type == "codex" {
            "claude_code"
        } else {
            "codex"
        };
        let upper_type = adapter_type.to_ascii_uppercase();
        for (stamp_type, stamp_id) in [
            (other_type, source_id),
            (ClientId::HOOK_JOURNAL_ADAPTER_TYPE, source_id),
            (upper_type.as_str(), source_id),
            (adapter_type, next_id),
        ] {
            let wrong = [stamped_observation(stamp_type, stamp_id, "one")];
            assert_eq!(
                run(client, source_id, &wrong).err(),
                invalid,
                "{source_id} stamped {stamp_type}/{stamp_id}"
            );
        }
        let upper_id = source_id.to_ascii_uppercase();
        let stamped = [stamped_observation(adapter_type, &upper_id, "one")];
        assert_eq!(
            run(client, &upper_id, &stamped).err(),
            invalid,
            "{upper_id}"
        );
    }
}

/// Retired, unknown and near-miss identities are rejected even when their
/// observations carry the claimed identity, with or without the hook-journal
/// feature.
#[test]
fn retired_and_unknown_identities_are_invalid_sources() {
    let plan = plan(0);
    let instance = CorrelationId::source_reported("synthetic-source-instance").unwrap();
    for (client, source_id, adapter_type) in [
        (ClientId::OpenCode, "opencode.legacy_json", "opencode"),
        (ClientId::Copilot, "copilot.process_log", "copilot"),
        (ClientId::Codex, "codex.project_sessions", "codex"),
        (ClientId::Claude, "gemini.tmp", "claude_code"),
        (ClientId::Claude, "claude.projects ", "claude_code"),
        (
            ClientId::Claude,
            "claude.hooks.x",
            ClientId::HOOK_JOURNAL_ADAPTER_TYPE,
        ),
    ] {
        let stamped = [stamped_observation(adapter_type, source_id, "one")];
        assert_eq!(
            evaluate_identity(&plan, client, source_id, Some(&instance), &stamped).err(),
            Some(ProcessingError::InvalidSource),
            "{client:?}/{source_id:?}"
        );
    }
    assert_eq!(
        evaluate_identity(&plan, ClientId::Claude, "", Some(&instance), &[]).err(),
        Some(ProcessingError::InvalidSource)
    );
}

/// Current failure precedence: the source identity, then the source-instance
/// bound, then each observation in caller order.
#[test]
fn source_identity_failure_precedence() {
    let plan = plan(0);
    let instance = CorrelationId::source_reported("synthetic-source-instance").unwrap();
    let oversized =
        CorrelationId::source_reported("S".repeat(MAX_COMPATIBILITY_STRING_BYTES + 1)).unwrap();
    let run = |source_id: &str, source_instance, observations: &[CanonicalObservationV2]| {
        evaluate_identity(
            &plan,
            ClientId::Codex,
            source_id,
            source_instance,
            observations,
        )
        .err()
    };
    let (known, retired) = ("codex.sessions", "codex.project_sessions");
    let good = stamped_observation("codex", known, "one");
    let wrong = stamped_observation("claude_code", "claude.projects", "two");

    // The identity is checked with no observations at all.
    assert_eq!(
        run(retired, Some(&instance), &[]),
        Some(ProcessingError::InvalidSource)
    );
    let empty = evaluate_identity(&plan, ClientId::Codex, known, Some(&instance), &[]).unwrap();
    assert!(empty.sessions().is_empty());

    assert_eq!(
        run(retired, Some(&oversized), &[]),
        Some(ProcessingError::InvalidSource)
    );
    assert_eq!(
        run(known, Some(&oversized), std::slice::from_ref(&wrong)),
        Some(ProcessingError::Bounds)
    );

    assert_eq!(
        run(
            known,
            Some(&instance),
            &[good.clone(), good.clone(), wrong.clone()]
        ),
        Some(ProcessingError::DuplicateObservation)
    );
    assert_eq!(
        run(known, Some(&instance), &[good.clone(), wrong, good]),
        Some(ProcessingError::InvalidSource)
    );
}

/// Every client has a hook-journal identity, by one rule and no table. The
/// same stamped journal is accepted only with the feature, only for its own
/// client, and only when its observations carry exactly that identity.
#[test]
fn every_clients_hook_journal_follows_the_feature_and_its_own_client() {
    let plan = plan(0);
    let hook = ClientId::HOOK_JOURNAL_ADAPTER_TYPE;
    let run = |client, source_id: &str, observations: &[CanonicalObservationV2]| {
        evaluate_identity(&plan, client, source_id, None, observations)
    };
    let invalid = Some(ProcessingError::InvalidSource);
    let upper_hook = hook.to_ascii_uppercase();
    for (index, &client) in ClientId::ALL.iter().enumerate() {
        let source_id = client.hook_journal_source_id();
        let journal = [stamped_observation(hook, source_id, "one")];
        let result = run(client, source_id, &journal);
        if cfg!(feature = "hook-journal") {
            let evaluation = result.unwrap_or_else(|error| panic!("{source_id}: {error}"));
            assert_eq!(evaluation.source_id(), source_id);
            assert_eq!(evaluation.sessions().len(), 1, "{source_id}");
            assert!(
                evaluation.sessions()[0]
                    .rule_ids()
                    .iter()
                    .any(|id| id == "synthetic.atomic"),
                "{source_id}"
            );
        } else {
            assert_eq!(result.err(), invalid, "{source_id}");
        }

        let other = ClientId::ALL[(index + 1) % ClientId::ALL.len()];
        assert_eq!(
            run(other, source_id, &journal).err(),
            invalid,
            "{source_id}"
        );
        for wrong in [
            stamped_observation(hook, other.hook_journal_source_id(), "one"),
            stamped_observation("claude_code", source_id, "one"),
            stamped_observation(&upper_hook, source_id, "one"),
            observation("one", Some("session"), None, 1),
        ] {
            assert_eq!(
                run(client, source_id, &[wrong]).err(),
                invalid,
                "{source_id}"
            );
        }
        let upper_id = source_id.to_ascii_uppercase();
        let journal = [stamped_observation(hook, &upper_id, "one")];
        assert_eq!(
            run(client, &upper_id, &journal).err(),
            invalid,
            "{upper_id}"
        );
    }
}
