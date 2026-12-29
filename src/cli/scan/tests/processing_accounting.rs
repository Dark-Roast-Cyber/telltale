use super::*;

#[test]
fn source_processing_sums_tool_table_counts_across_sources_and_names_nothing() {
    use telltale_sources::acquisition::ToolTableCounts;

    let result = |unclassified_tool_calls, tool_operand_drift, skipped| {
        canonical::CanonicalProcessingResult {
            resumed_ahead: false,
            events: vec![],
            status: SourceProcessingStatus::Succeeded,
            progress: AcquisitionProgress::None,
            completion: None,
            failure: None,
            accounting: vec![SourceAccounting {
                tool_table: ToolTableCounts {
                    unclassified_tool_calls,
                    tool_operand_drift,
                },
                ..Default::default()
            }],
            baseline_replacement: BaselineReplacement::NoReplacement,
            policy_accounting: None,
            quarantined: Vec::new(),
            bounded: Vec::new(),
            skipped_contributions: skipped,
            evidence_matches_omitted: 0,
            large: None,
            process_events_omitted: 0,
            activity_omitted: false,
            sessions_left_out: Default::default(),
            session_positions: None,
            detection_matches: Vec::new(),
            looked_back: Vec::new(),
            unsupported_format: None,
            retired_after_current_read: None,
        }
    };
    let summary = source_processing_accounting(&[result(2, 1, 4), result(3, 0, 2)])
        .unwrap()
        .json();
    assert_eq!(summary["unclassified_tool_calls"], 5);
    assert_eq!(summary["tool_operand_drift"], 1);
    assert_eq!(summary["skipped_activity_facts"], 6);
    let quiet = source_processing_accounting(&[result(0, 0, 0)])
        .unwrap()
        .json();
    assert_eq!(quiet["unclassified_tool_calls"], 0);
    assert_eq!(quiet["tool_operand_drift"], 0);
    assert_eq!(quiet["skipped_activity_facts"], 0);
}

#[test]
fn bounded_value_units_count_each_unit_once_however_its_entries_are_spread() {
    use telltale_schema::observation::BoundedTarget;

    // A later drain window appends a second entry of `call-a` after the
    // entry of another unit.
    let entries = vec![
        bounded_entry("call-a", 1, BoundedTarget::Arguments),
        bounded_entry("call-b", 2, BoundedTarget::Result),
        bounded_entry("call-a", 1, BoundedTarget::Result),
    ];
    let result = canonical::CanonicalProcessingResult {
        resumed_ahead: false,
        events: vec![],
        status: SourceProcessingStatus::Succeeded,
        progress: AcquisitionProgress::None,
        completion: None,
        failure: None,
        accounting: vec![SourceAccounting::default()],
        baseline_replacement: BaselineReplacement::NoReplacement,
        policy_accounting: None,
        skipped_contributions: 0,
        quarantined: Vec::new(),
        bounded: entries.clone(),
        evidence_matches_omitted: 0,
        large: None,
        process_events_omitted: 0,
        activity_omitted: false,
        sessions_left_out: Default::default(),
        session_positions: None,
        detection_matches: Vec::new(),
        looked_back: Vec::new(),
        unsupported_format: None,
        retired_after_current_read: None,
    };
    let summary = source_processing_accounting(&[result]).unwrap().json();
    assert_eq!(summary["bounded_value_unit_count"], 2);
    let listed = summary["bounded_value_units"].as_array().unwrap();
    let listed: Vec<_> = listed
        .iter()
        .map(|entry| {
            (
                entry["native_id"].as_str().unwrap(),
                entry["target"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        listed,
        [
            ("call-a", "arguments"),
            ("call-b", "result"),
            ("call-a", "result")
        ]
    );

    // The cap counts units, not entries: every entry of a listed unit is
    // kept, and a count above the distinct units listed shows the cut.
    let (count, reported) = bounded_value_units(&entries, 1);
    assert_eq!(count, 2);
    let reported: Vec<_> = reported
        .iter()
        .map(|entry| {
            (
                entry["native_id"].as_str().unwrap(),
                entry["target"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(reported, [("call-a", "arguments"), ("call-a", "result")]);
    let (count, reported) = bounded_value_units(&entries, 2);
    assert_eq!((count, reported.len()), (2, 3));
}

/// The parts of a scan share one bound of the list.
#[test]
fn bounded_units_of_all_parts_are_listed_up_to_one_bound() {
    use telltale_schema::observation::BoundedTarget;
    let part = |units: std::ops::Range<usize>| {
        // The second entry of each unit comes after the first of all others.
        let entries = [BoundedTarget::Arguments, BoundedTarget::Result].map(|target| {
            units
                .clone()
                .map(move |unit| bounded_entry(&format!("call-{unit}"), unit as u64, target))
        });
        let entries = entries.into_iter().flatten().collect::<Vec<_>>();
        let (count, units) = bounded_value_units(&entries, MAX_REPORTED_QUARANTINED_UNITS);
        SourceProcessingAccounting {
            bounded_value_unit_count: count,
            bounded_value_units: units,
            ..Default::default()
        }
    };
    let mut scan = part(0..600);
    for later in [part(600..1_300), part(1_300..1_400)] {
        scan.add(later).unwrap();
    }
    assert_eq!(scan.bounded_value_unit_count, 1_400);
    let mut listed = BTreeMap::<_, usize>::new();
    for entry in &scan.bounded_value_units {
        *listed.entry(entry["native_id"].to_string()).or_default() += 1;
    }
    assert_eq!(listed.len(), MAX_REPORTED_QUARANTINED_UNITS);
    assert!(listed.values().all(|entries| *entries == 2));
}

/// A unit that stands for messages it does not name counts for all of them, and
/// the shortened list keeps it.
#[test]
fn source_processing_counts_the_messages_a_unit_stands_for() {
    let unit = |native_id: String, source_sequence, code| {
        let unit = telltale_sources::acquisition::QuarantinedUnit {
            session_id: None,
            native_id,
            source_sequence,
            code,
            bound: None,
        };
        ("opencode.sqlite".to_owned(), unit)
    };
    let mut quarantined = (0..1_500)
        .map(|index| unit(format!("msg_{index}"), 7, "timestamp_capacity_exceeded"))
        .collect::<Vec<_>>();
    quarantined.push(unit("1700".into(), 40, "timestamp_messages_not_named"));
    quarantined.push(unit("1701".into(), 40, "timestamp_messages_not_named"));
    quarantined.push(unit(String::new(), 3, "orphaned_native_parts_not_named"));
    let result = canonical::CanonicalProcessingResult {
        resumed_ahead: false,
        events: vec![],
        status: SourceProcessingStatus::Succeeded,
        progress: AcquisitionProgress::None,
        completion: None,
        failure: None,
        accounting: vec![SourceAccounting::default()],
        baseline_replacement: BaselineReplacement::NoReplacement,
        policy_accounting: None,
        skipped_contributions: 0,
        quarantined,
        large: None,
        bounded: Vec::new(),
        evidence_matches_omitted: 0,
        process_events_omitted: 0,
        activity_omitted: false,
        sessions_left_out: Default::default(),
        session_positions: None,
        detection_matches: Vec::new(),
        looked_back: Vec::new(),
        unsupported_format: None,
        retired_after_current_read: None,
    };
    let summary = source_processing_accounting(&[result]).unwrap().json();
    assert_eq!(summary["quarantined_unit_count"], 1_583);
    let listed = summary["quarantined_units"].as_array().unwrap();
    assert_eq!(listed.len(), 1_000);
    let rest = listed
        .iter()
        .filter(|unit| unit["code"].as_str().unwrap().ends_with("_not_named"))
        .count();
    assert_eq!(rest, 3);
}

#[test]
fn source_processing_counts_empty_successes_across_sessions_and_unscoped_records() {
    use telltale_schema::observation::CorrelationId;

    let result = |accounting: Option<SourceAccounting>| canonical::CanonicalProcessingResult {
        resumed_ahead: false,
        events: vec![],
        status: if accounting.is_some() {
            SourceProcessingStatus::Succeeded
        } else {
            SourceProcessingStatus::Failed
        },
        progress: AcquisitionProgress::None,
        completion: None,
        failure: None,
        accounting: accounting.into_iter().collect(),
        baseline_replacement: BaselineReplacement::NoReplacement,
        policy_accounting: None,
        quarantined: Vec::new(),
        bounded: Vec::new(),
        skipped_contributions: 0,
        evidence_matches_omitted: 0,
        large: None,
        process_events_omitted: 0,
        activity_omitted: false,
        sessions_left_out: Default::default(),
        session_positions: None,
        detection_matches: Vec::new(),
        looked_back: Vec::new(),
        unsupported_format: None,
        retired_after_current_read: None,
    };
    let mut nonempty = SourceAccounting::default();
    nonempty.sessions.push(SessionAccounting {
        session_id: CorrelationId::source_reported("synthetic-session").unwrap(),
        metadata: Default::default(),
        counts: Default::default(),
    });
    nonempty.sessions[0].counts.record_counts = RecordCounts {
        user_message: 1,
        tool_call: 2,
        ..Default::default()
    };
    nonempty.unscoped.record_counts = RecordCounts {
        other: 3,
        ..Default::default()
    };
    for (source, successes, empties, errors, records) in [
        (Some(SourceAccounting::default()), 1, 1, 0, 0),
        (Some(nonempty.clone()), 1, 0, 0, 6),
        (None, 0, 0, 1, 0),
    ] {
        let counts = source_processing_accounting(&[result(source)]).unwrap();
        assert_eq!(counts.selected_source_count, 1);
        assert_eq!(counts.parse_success_source_count, successes);
        assert_eq!(counts.empty_source_count, empties);
        assert_eq!(counts.parse_error_source_count, errors);
        assert_eq!(counts.parsed_record_count, records);
    }

    let counts = source_processing_accounting(&[
        result(Some(SourceAccounting::default())),
        result(Some(nonempty)),
        result(None),
    ])
    .unwrap();
    assert_eq!(counts.selected_source_count, 3);
    assert_eq!(counts.parse_success_source_count, 2);
    assert_eq!(counts.empty_source_count, 1);
    assert_eq!(counts.parse_error_source_count, 1);
    assert_eq!(counts.parsed_record_count, 6);
    assert_eq!(counts.record_kind_counts["user_message"], 1);
    assert_eq!(counts.record_kind_counts["tool_call"], 2);
    assert_eq!(counts.record_kind_counts["other"], 3);
    let flow = DetectionFlowAccounting {
        effective_detection_candidate_count: 0,
        matched_rule_id_count: 0,
        allowlist_marked_detection_count: 0,
        state_deduplicated_detection_count: 0,
        emitted_detection_count: 0,
        policy_match_accounting: PolicyMatchAccountingState::NotApplicable,
    };
    assert_eq!(
        warning_codes(&diagnostic_warnings(
            &test_discovery_accounting(),
            &counts,
            &flow,
            18
        )),
        vec![
            "source_parse_error_observed",
            "source_coverage_partial",
            "no_effective_detection_candidates"
        ]
    );
}

#[test]
fn policy_accounting_without_pre_policy_results_is_unavailable() {
    let state = compute_policy_match_accounting(true, false, &[]);
    let flow = DetectionFlowAccounting {
        effective_detection_candidate_count: 0,
        matched_rule_id_count: 0,
        allowlist_marked_detection_count: 0,
        state_deduplicated_detection_count: 0,
        emitted_detection_count: 0,
        policy_match_accounting: state,
    };
    let accounting = flow.json()["policy_match_accounting"].clone();
    assert_eq!(accounting["status"], "unavailable");
    assert!(accounting["pre_policy_detection_candidate_count"].is_null());
    assert!(accounting["fully_filtered_detection_candidate_count"].is_null());
    assert!(accounting["filtered_rule_id_count"].is_null());
}

#[test]
fn suspicious_zero_warning_predicates_keep_empty_and_dedup_cases_distinct() {
    let discovery = test_discovery_accounting();
    let flow = DetectionFlowAccounting {
        effective_detection_candidate_count: 0,
        matched_rule_id_count: 0,
        allowlist_marked_detection_count: 0,
        state_deduplicated_detection_count: 0,
        emitted_detection_count: 0,
        policy_match_accounting: PolicyMatchAccountingState::NotApplicable,
    };
    let no_sources = SourceProcessingAccounting {
        selected_source_count: 0,
        parse_success_source_count: 0,
        empty_source_count: 0,
        parse_error_source_count: 0,
        parsed_record_count: 0,
        record_kind_counts: BTreeMap::new(),
        ..Default::default()
    };
    assert_eq!(
        warning_codes(&diagnostic_warnings(&discovery, &no_sources, &flow, 18)),
        vec!["no_sources_selected"]
    );

    // A large source that is left for a later scan is one.
    let waiting = SourceProcessingAccounting {
        waiting_large_source_count: 1,
        ..Default::default()
    };
    assert_eq!(waiting.selected_source_coverage(), "partial");
    assert!(
        !warning_codes(&diagnostic_warnings(&discovery, &waiting, &flow, 18))
            .contains(&"no_sources_selected")
    );

    let empty_sources = SourceProcessingAccounting {
        selected_source_count: 2,
        parse_success_source_count: 2,
        empty_source_count: 2,
        parse_error_source_count: 0,
        parsed_record_count: 0,
        record_kind_counts: BTreeMap::new(),
        ..Default::default()
    };
    assert_eq!(
        warning_codes(&diagnostic_warnings(&discovery, &empty_sources, &flow, 18)),
        vec!["selected_sources_produced_no_records"]
    );

    let unfinished_backlog = SourceProcessingAccounting {
        selected_source_count: 1,
        parse_success_source_count: 1,
        parsed_record_count: 1,
        record_kind_counts: BTreeMap::from([("tool_call".to_string(), 1)]),
        incomplete_window_source_count: 1,
        unfinished_backlog_source_count: 1,
        ..Default::default()
    };
    assert_eq!(
        warning_codes(&diagnostic_warnings(
            &discovery,
            &unfinished_backlog,
            &flow,
            0
        )),
        vec!["source_backlog_unfinished", "source_coverage_partial"]
    );

    let productive_sources = SourceProcessingAccounting {
        selected_source_count: 2,
        parse_success_source_count: 2,
        empty_source_count: 1,
        parse_error_source_count: 0,
        parsed_record_count: 1,
        record_kind_counts: BTreeMap::from([("user_message".to_string(), 1)]),
        ..Default::default()
    };
    assert_eq!(
        warning_codes(&diagnostic_warnings(
            &discovery,
            &productive_sources,
            &flow,
            18
        )),
        vec![
            "no_tool_records_observed",
            "no_effective_detection_candidates"
        ]
    );
    assert!(
        !warning_codes(&diagnostic_warnings(
            &discovery,
            &productive_sources,
            &flow,
            0,
        ))
        .contains(&"no_effective_detection_candidates")
    );

    let repeated_positive = DetectionFlowAccounting {
        effective_detection_candidate_count: 1,
        state_deduplicated_detection_count: 1,
        ..flow
    };
    assert!(
        !warning_codes(&diagnostic_warnings(
            &discovery,
            &SourceProcessingAccounting {
                selected_source_count: 1,
                parse_success_source_count: 1,
                empty_source_count: 0,
                parse_error_source_count: 0,
                parsed_record_count: 1,
                record_kind_counts: BTreeMap::from([("tool_call".to_string(), 1)]),
                ..Default::default()
            },
            &repeated_positive,
            18,
        ))
        .contains(&"no_effective_detection_candidates")
    );
}

/// A source skipped as a retired format is counted as selected and in no
/// parse count: not a failure, not a clean scanned source, and no records
/// are expected of it. Its coverage warning is a limitation, never a failure,
/// and it leaves policy accounting available.
#[test]
fn a_retired_format_is_neither_a_failure_nor_a_scanned_source() {
    let path = std::env::temp_dir().join("telltale-synthetic-missing-retired.db");
    let mut counts =
        source_processing_accounting(&[canonical::CanonicalProcessingResult::unsupported(
            "opencode_message_part",
        )])
        .unwrap();
    assert!(
        counts
            .unsupported_formats
            .record("opencode_message_part", &path)
    );
    assert!(!counts.unsupported_formats.record("opencode_sqlite", &path));
    assert_eq!(counts.selected_source_count, 1);
    assert_eq!(counts.admitted_source_count(), 0);
    assert_eq!(
        (
            counts.parse_success_source_count,
            counts.parse_error_source_count
        ),
        (0, 0)
    );
    assert!(counts.failures.is_empty());
    let summary = counts.json();
    assert_eq!(summary["selected_source_coverage"], "partial");
    assert_eq!(summary["unsupported_formats"]["count"], 1);
    assert_eq!(
        summary["unsupported_formats"]["details"][0]["last_modified_at"],
        serde_json::Value::Null
    );
    let flow = DetectionFlowAccounting {
        effective_detection_candidate_count: 0,
        matched_rule_id_count: 0,
        allowlist_marked_detection_count: 0,
        state_deduplicated_detection_count: 0,
        emitted_detection_count: 0,
        policy_match_accounting: PolicyMatchAccountingState::NotApplicable,
    };
    assert_eq!(
        warning_codes(&diagnostic_warnings(
            &test_discovery_accounting(),
            &counts,
            &flow,
            18
        )),
        vec!["unsupported_harness_format", "source_coverage_partial"]
    );
    assert!(matches!(
        compute_policy_match_accounting(
            true,
            true,
            &[canonical::CanonicalProcessingResult::unsupported(
                "opencode_message_part"
            )]
        ),
        PolicyMatchAccountingState::Available(_)
    ));
}

/// The summary lists at most 100 artifacts, always at least one of each
/// (client, format) found, while `count` stays complete; coverage turns
/// partial only for a selected source skipped as a retired format, never for
/// an artifact alone.
#[test]
fn unsupported_format_details_are_capped_and_keep_every_format() {
    let path = std::env::temp_dir().join("telltale-synthetic-missing-retired.db");
    let mut counts = source_processing_accounting(&[]).unwrap();
    for _ in 0..150 {
        assert!(
            counts
                .unsupported_formats
                .record("opencode_message_part", &path)
        );
    }
    assert!(
        counts
            .unsupported_formats
            .record("copilot_process_log", &path)
    );
    let summary = counts.json();
    let unsupported = &summary["unsupported_formats"];
    assert_eq!(unsupported["count"], 151);
    assert_eq!(unsupported["truncated"], false);
    let details = unsupported["details"].as_array().unwrap();
    assert_eq!(details.len(), 100);
    assert!(
        details
            .iter()
            .any(|detail| detail["format"] == "copilot_process_log")
    );
    assert_eq!(summary["selected_source_coverage"], "no_sources");

    let mut artifact_only = source_processing_accounting(&[canonical::CanonicalProcessingResult {
        resumed_ahead: false,
        events: vec![],
        status: SourceProcessingStatus::Succeeded,
        progress: AcquisitionProgress::None,
        completion: Some(telltale_detect::v2::EvaluationCompletion::Complete),
        failure: None,
        accounting: vec![SourceAccounting {
            coverage: telltale_sources::acquisition::AccountingCoverage::CompleteSource,
            ..Default::default()
        }],
        baseline_replacement: BaselineReplacement::NoReplacement,
        policy_accounting: None,
        quarantined: Vec::new(),
        bounded: Vec::new(),
        skipped_contributions: 0,
        evidence_matches_omitted: 0,
        large: None,
        process_events_omitted: 0,
        activity_omitted: false,
        sessions_left_out: Default::default(),
        session_positions: None,
        detection_matches: Vec::new(),
        looked_back: Vec::new(),
        unsupported_format: None,
        retired_after_current_read: None,
    }])
    .unwrap();
    assert!(
        artifact_only
            .unsupported_formats
            .record("copilot_process_log", &path)
    );
    assert_eq!(artifact_only.json()["selected_source_coverage"], "complete");
}
