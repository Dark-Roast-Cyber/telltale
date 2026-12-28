use super::*;

#[test]
fn pre_policy_compatibility_retention_failure_remains_diagnostic_only() {
    let dir = tempdir().unwrap();
    let source = source(dir.path().join("synthetic-policy.jsonl"));
    let observations = (0..4_097)
        .map(|index| {
            message_with_content(&format!("id{index}"), Some("synthetic-session"), "needle")
        })
        .collect();
    let before = plan("user_context");
    let effective = plan("assistant_context");
    let result = finish_batch(
        &source,
        &CorrelationId::source_reported("instance").unwrap(),
        AcquisitionBatch {
            quarantined: Vec::new(),
            bounded: Vec::new(),
            skipped_contributions: 0,
            message_overlap_from: None,
            row_times: None,
            session_positions: None,
            more_sessions: Vec::new(),
            look_back: Vec::new(),
            transcript_positions: Default::default(),
            source_scale: telltale_schema::observation::SourceScale::FLOOR,
            observations,
            progress: AcquisitionProgress::None,
            accounting: SourceAccounting::default(),
        },
        SourceContext {
            risk_thresholds: Default::default(),
            large_source_bytes: Default::default(),
            mcp_servers: &[],
            rules: &effective,
            pre_policy_rules: Some(&before),
            process: None,
            prior: &BaselineSnapshotStore::default(),
            baseline_deviation: Default::default(),
            tokenization: None,
        },
    )
    .unwrap();
    assert!(matches!(
        result.policy_accounting,
        Some(Err(PolicyMatchAccountingError))
    ));
}

#[test]
fn pre_policy_true_shared_work_exhaustion_discards_authoritative_success() {
    let document = (0..17)
        .map(|index| format!("title: Synthetic {index}\nid: 00000000-0000-4000-8000-{index:012}\nname: synthetic.work{index}\ntaxonomy: telltale\nlogsource:\n    product: ai_agent\n    category: message\ndetection:\n    selection:\n        - message.user_text|re: needle\n    condition: selection\nlevel: low\ntelltale:\n    category: synthetic\n    score: 1\n    explanation: synthetic\n"))
        .collect::<Vec<_>>()
        .join("---\n");
    let before = compile_rule_v1(
        &telltale_rules::load_rule_set_from_documents(&[&document], None)
            .unwrap()
            .compatibility_export(),
    )
    .unwrap();
    let effective = plan("user_context");
    let observations = (0..128)
        .map(|index| {
            message_with_content(
                &format!("id{index}"),
                Some("synthetic-session"),
                &"x".repeat(60_000),
            )
        })
        .collect();
    let source = source("synthetic".into());
    let result = finish_batch(
        &source,
        &CorrelationId::source_reported("instance").unwrap(),
        AcquisitionBatch {
            quarantined: Vec::new(),
            bounded: Vec::new(),
            skipped_contributions: 0,
            message_overlap_from: None,
            row_times: None,
            session_positions: None,
            more_sessions: Vec::new(),
            look_back: Vec::new(),
            transcript_positions: Default::default(),
            source_scale: telltale_schema::observation::SourceScale::FLOOR,
            observations,
            progress: AcquisitionProgress::None,
            accounting: SourceAccounting::default(),
        },
        SourceContext {
            risk_thresholds: Default::default(),
            large_source_bytes: Default::default(),
            mcp_servers: &[],
            rules: &effective,
            pre_policy_rules: Some(&before),
            process: None,
            prior: &BaselineSnapshotStore::default(),
            baseline_deviation: Default::default(),
            tokenization: None,
        },
    );
    assert!(matches!(
        result,
        Err(SourceFailure {
            stage: FailureStage::Evaluation,
            ..
        })
    ));
}

#[test]
fn mcp_projection_is_atomic_with_late_activity_failure() {
    use telltale_sources::acquisition::{SessionAccounting, ToolUsage};
    let directory = tempdir().unwrap();
    std::fs::write(
        directory.path().join(".mcp.json"),
        r#"{"mcpServers":{"synthetic":{"command":"synthetic","tools":["lookup"]}}}"#,
    )
    .unwrap();
    let servers = crate::inventory::discover_mcp_inventory_servers(directory.path());
    let mut accounting = SourceAccounting::default();
    let mut counts = telltale_sources::acquisition::NativeCounts::default();
    counts.record_counts.tool_call = 1;
    counts.tool_calls = 1;
    counts.tool_usage.insert(
        "lookup".into(),
        ToolUsage {
            count: 1,
            first_order: 1,
            first_timestamp: Some((1, "2026-09-19T00:00:00Z".into())),
        },
    );
    accounting.sessions.push(SessionAccounting {
        session_id: CorrelationId::source_reported("s").unwrap(),
        metadata: Default::default(),
        counts,
    });
    let source = source("synthetic".into());
    let projected =
        telltale_detect::mcp::project_mcp_usage(&source, &accounting, &servers, Default::default())
            .unwrap();
    assert_eq!(projected.len(), 1);
    assert!(projected[0].evidence.iter().any(|e| {
        e.redacted_value
            .contains("\"attribution_method\":\"declared_tools\"")
    }));
    let scan = |accounting, mcp_servers: &[crate::inventory::McpServerInventory]| {
        finish_batch(
            &source,
            &CorrelationId::new("instance", CorrelationOrigin::TelltaleOriginated).unwrap(),
            AcquisitionBatch {
                quarantined: Vec::new(),
                bounded: Vec::new(),
                skipped_contributions: 0,
                message_overlap_from: None,
                row_times: None,
                session_positions: None,
                more_sessions: Vec::new(),
                look_back: Vec::new(),
                transcript_positions: Default::default(),
                source_scale: telltale_schema::observation::SourceScale::FLOOR,
                observations: vec![message("one", Some("s"))],
                progress: AcquisitionProgress::None,
                accounting,
            },
            SourceContext {
                risk_thresholds: Default::default(),
                large_source_bytes: Default::default(),
                mcp_servers,
                rules: &plan("user_context"),
                pre_policy_rules: None,
                process: None,
                prior: &BaselineSnapshotStore::default(),
                baseline_deviation: Default::default(),
                tokenization: None,
            },
        )
    };
    // An overflow in session activity costs the source its activity without MCP
    // servers too; one in MCP tool usage alone only through MCP projection. The
    // detection is reported either way.
    for in_activity in [true, false] {
        let mut accounting = accounting.clone();
        let counts = &mut accounting.sessions[0].counts;
        if in_activity {
            counts.record_counts.user_message = u64::from(u32::MAX) + 1;
        } else {
            counts.tool_usage.get_mut("lookup").unwrap().count = u64::from(u32::MAX) + 1;
        }
        for (servers, omitted) in [(&[][..], in_activity), (&servers[..], true)] {
            let result = scan(accounting.clone(), servers).unwrap();
            assert_eq!(result.omissions.activity, omitted);
            let kinds = result.events.iter().map(|event| event.event_type.as_str());
            let kinds = kinds.collect::<Vec<_>>();
            assert_eq!(kinds.contains(&"activity"), !omitted, "{kinds:?}");
        }
    }
}

#[test]
fn activity_that_cannot_be_built_costs_no_detection() {
    use telltale_sources::acquisition::{AccountingCoverage, SessionAccounting};
    let source = source("synthetic".into());
    let mut accounting = SourceAccounting {
        coverage: AccountingCoverage::CompleteSource,
        ..Default::default()
    };
    for id in ["s", "bad"] {
        accounting.sessions.push(SessionAccounting {
            session_id: CorrelationId::source_reported(id).unwrap(),
            metadata: Default::default(),
            counts: Default::default(),
        });
    }
    accounting.sessions[1].counts.record_counts.user_message = u64::from(u32::MAX) + 1;
    let result = finish_batch(
        &source,
        &CorrelationId::source_reported("instance").unwrap(),
        AcquisitionBatch {
            quarantined: Vec::new(),
            bounded: Vec::new(),
            skipped_contributions: 0,
            message_overlap_from: None,
            row_times: None,
            session_positions: None,
            more_sessions: Vec::new(),
            look_back: Vec::new(),
            transcript_positions: Default::default(),
            source_scale: telltale_schema::observation::SourceScale::FLOOR,
            observations: vec![message("one", Some("s"))],
            progress: AcquisitionProgress::OpenCodeSqlite {
                part_max_time_updated: Some(42),
            },
            accounting,
        },
        SourceContext {
            risk_thresholds: Default::default(),
            large_source_bytes: Default::default(),
            mcp_servers: &[],
            rules: &plan("user_context"),
            pre_policy_rules: None,
            process: None,
            prior: &BaselineSnapshotStore::default(),
            baseline_deviation: BaselineDeviationConfig::default(),
            tokenization: None,
        },
    );
    let result = result.unwrap();
    let [detection] = result.events.as_slice() else {
        panic!("{} events", result.events.len())
    };
    assert_eq!(detection.event_type, "detection");
    assert!(result.omissions.activity);
    // What is missing establishes no baseline.
    assert_eq!(
        result.accounting.coverage,
        AccountingCoverage::PartialSource
    );
    assert_eq!(
        result.baseline_replacement,
        telltale_detect::v2::activity::BaselineReplacement::NoReplacement
    );
    assert_eq!(
        result.progress,
        AcquisitionProgress::OpenCodeSqlite {
            part_max_time_updated: Some(42),
        }
    );
}

#[test]
fn evaluation_and_projection_failures_discard_successful_source_output() {
    let source = source("PRIVATE-path".into());
    let instance = CorrelationId::source_reported("test-instance").unwrap();
    let progress = AcquisitionProgress::OpenCodeSqlite {
        part_max_time_updated: Some(42),
    };
    let plan = plan("user_context");
    for (observations, expected, reason) in [
        (
            vec![
                message("duplicate", Some("s")),
                message("duplicate", Some("s")),
            ],
            FailureStage::Evaluation,
            "canonical_duplicate_observation",
        ),
        (
            // No message states a session, so none can be reported.
            vec![message("unscoped", None), message("other", None)],
            FailureStage::Projection,
            "event3_projection_failed",
        ),
    ] {
        let result = finish_batch(
            &source,
            &instance,
            AcquisitionBatch {
                quarantined: Vec::new(),
                bounded: Vec::new(),
                skipped_contributions: 0,
                message_overlap_from: None,
                row_times: None,
                session_positions: None,
                more_sessions: Vec::new(),
                look_back: Vec::new(),
                transcript_positions: Default::default(),
                source_scale: telltale_schema::observation::SourceScale::FLOOR,
                accounting: SourceAccounting::default(),
                observations,
                progress,
            },
            SourceContext {
                risk_thresholds: Default::default(),
                large_source_bytes: Default::default(),
                mcp_servers: &[],
                rules: &plan,
                pre_policy_rules: None,
                process: None,
                prior: &BaselineSnapshotStore::default(),
                baseline_deviation: BaselineDeviationConfig::default(),
                tokenization: None,
            },
        );
        let error = result.err().expect("failure must discard source output");
        assert_eq!(error.stage, expected);
        assert_eq!(error.progress, progress);
        assert!(error.to_string().contains(reason));
        for diagnostic in [error.to_string(), format!("{error:?}")] {
            assert!(!diagnostic.contains("PRIVATE"));
            assert!(!diagnostic.contains("needle"));
        }
    }
    let mut wrong_source = source;
    wrong_source.source_id = "codex.sessions".into();
    let result = finish_batch(
        &wrong_source,
        &instance,
        AcquisitionBatch {
            quarantined: Vec::new(),
            bounded: Vec::new(),
            skipped_contributions: 0,
            message_overlap_from: None,
            row_times: None,
            session_positions: None,
            more_sessions: Vec::new(),
            look_back: Vec::new(),
            transcript_positions: Default::default(),
            source_scale: telltale_schema::observation::SourceScale::FLOOR,
            accounting: SourceAccounting::default(),
            observations: vec![message("one", Some("same-session"))],
            progress,
        },
        SourceContext {
            risk_thresholds: Default::default(),
            large_source_bytes: Default::default(),
            mcp_servers: &[],
            rules: &plan,
            pre_policy_rules: None,
            process: None,
            prior: &BaselineSnapshotStore::default(),
            baseline_deviation: BaselineDeviationConfig::default(),
            tokenization: None,
        },
    );
    assert_eq!(
        result.err().expect("wrong source").stage,
        FailureStage::Evaluation
    );
}

/// Some stores number their rows per session, so the same row ID in two sessions
/// is two units.
#[test]
fn units_of_two_sessions_with_one_row_id_are_both_listed() {
    use telltale_schema::observation::*;
    let call = |session: &str| {
        let provenance = SourceProvenance::new(
            IngestionMode::SessionStore,
            "claude_code",
            "claude.projects",
            Fidelity::FullNative,
        )
        .unwrap()
        .with_native_id("e1")
        .unwrap();
        CanonicalObservationV2::builder(
            ObservationBody::Tool(
                ToolObservation::new()
                    .with_name("shell")
                    .unwrap()
                    .with_arguments(JsonValue::string("ls")),
            ),
            ObservationStage::ToolRequested,
            clock(),
            provenance,
        )
        .fact_metadata("tool.name", FactMetadata::reported().unwrap())
        .fact_metadata("tool.arguments", FactMetadata::reported().unwrap())
        .capability_context(
            CapabilityContext::new()
                .with_override(CapabilityId::ToolCall, CapabilityAvailability::Supported),
        )
        .session_id(CorrelationId::source_reported(session).unwrap())
        .build()
        .unwrap()
    };
    // The second one of session b is of the same row.
    let observations = [
        message("e1", Some("a")),
        call("b"),
        message("e1", Some("b")),
    ];
    let units = window_units(observations.iter());
    let sessions = units.iter().map(|unit| unit.session_id.as_deref());
    assert_eq!(sessions.collect::<Vec<_>>(), [Some("a"), Some("b")]);
}
