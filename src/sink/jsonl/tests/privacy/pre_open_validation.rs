use super::*;

use crate::event::Event;

const CONTROLLED_METADATA_ERROR: &str = "event contains invalid controlled metadata";

fn health_event() -> Event {
    health_event_with_metadata(HealthEventInput {
        sources: &[],
        source_inventory_change: None,
        scan_duration_ms: 0,
        rule_count: 0,
        threshold_config: telltale_schema::scoring::RiskThresholds::default(),
        active_policy_name: None,
        emitted_count: 0,
        suppressed_count: 0,
        scanner_error_count: 0,
    })
}

/// A valid process-chain event whose session ID also serves as its
/// risk-entity value and dedup key.
fn process_event(session_id: &str, source_path_hash: &str) -> Event {
    process_chain_event(ProcessChainEventInput {
        risk_thresholds: Default::default(),
        client: telltale_schema::clients::ClientId::Codex,
        agent: None,
        model: None,
        provider: None,
        session_id: session_id.to_string(),
        source_path_hash: source_path_hash.to_string(),
        tool_name: Some("shell".to_string()),
        rule_ids: vec!["rule.synthetic".to_string()],
        categories: vec!["execution".to_string()],
        detection_classes: vec!["security_detection".to_string()],
        signal_types: vec!["chain".to_string()],
        analytic_intents: vec!["alert".to_string()],
        tags: Vec::new(),
        evidence: Vec::new(),
        risk_contributions: Vec::new(),
        event_time: None,
        confidence: "low".to_string(),
        detection_reason: "synthetic JSONL controlled-field fixture".to_string(),
        mitre_attack_techniques: Vec::new(),
        risk_entity_type: "session".to_string(),
        risk_entity_value: Some(session_id.to_string()),
        process: ProcessContext {
            host: None,
            user: None,
            source_process_name: "shell".to_string(),
            source_process_path: None,
            source_process_id: None,
            source_process_command_line: None,
            target_process_name: "curl".to_string(),
            target_process_path: None,
            target_process_id: None,
            target_process_command_line: None,
            parent_process_name: None,
            parent_process_path: None,
            source_event_id: None,
            source_process_inferred: false,
            rule_name: "synthetic".to_string(),
            secondary_rule_ids: Vec::new(),
            investigation_fields: Vec::new(),
            falsepositives: Vec::new(),
            dedup_key: session_id.to_string(),
            suppression_window_seconds: 0,
            rule_severity: "low".to_string(),
            risk_adjustment: None,
        },
    })
    .expect("controlled process event")
}

fn correlation_fixture() -> Event {
    correlation_event(CorrelationEventInput {
        risk_thresholds: Default::default(),
        client: "codex".to_string(),
        agent: None,
        model: None,
        provider: None,
        shared_rule_ids: vec!["rule.synthetic".to_string()],
        sessions: vec![
            CorrelationSessionInput {
                session_id: "jsonl-session-a".to_string(),
                event_id: "jsonl-event-a".to_string(),
                timestamp: "2026-05-01T00:00:00Z".to_string(),
                severity: "low".to_string(),
                risk_score: 1,
            },
            CorrelationSessionInput {
                session_id: "jsonl-session-b".to_string(),
                event_id: "jsonl-event-b".to_string(),
                timestamp: "2026-05-01T00:01:00Z".to_string(),
                severity: "low".to_string(),
                risk_score: 2,
            },
        ],
        window_start: "2026-05-01T00:00:00Z".to_string(),
        window_end: "2026-05-01T00:01:00Z".to_string(),
        max_risk_score: 2,
    })
    .expect("controlled correlation event")
}

fn install_event() -> Event {
    install_inventory_event(vec![Evidence {
        field: "inventory".to_string(),
        redacted_value: "synthetic".to_string(),
        hash: None,
        rule_id: None,
    }])
    .expect("controlled install inventory event")
}

#[test]
fn canonical_jsonl_rejects_invalid_controlled_fields_before_opening_file() {
    let marker = |field: &str| format!("TT_PRIVACY_JSONL_CONTROLLED_{field}_31");
    let mut cases = Vec::new();
    let mut push =
        |field: &'static str, sentinel: &str, mut event: Event, mutate: fn(&mut Event, String)| {
            mutate(&mut event, marker(sentinel));
            cases.push((field, marker(sentinel), event));
        };

    push("time_source", "time_source", health_event(), |e, m| {
        e.time_source = m
    });
    push(
        "time_confidence",
        "time_confidence",
        health_event(),
        |e, m| e.time_confidence = m,
    );
    push("event_type", "event_type", health_event(), |e, m| {
        e.event_type = m
    });
    push("severity", "severity", health_event(), |e, m| {
        e.severity = m
    });
    push(
        "schema_version",
        "schema_version",
        health_event(),
        |e, m| e.schema_version = m,
    );
    push(
        "detection_classes",
        "detection_classes",
        health_event(),
        |e, m| {
            e.detection_classes = vec![m];
        },
    );
    push("signal_types", "signal_types", health_event(), |e, m| {
        e.signal_types = vec![m]
    });
    push(
        "analytic_intents",
        "analytic_intents",
        health_event(),
        |e, m| {
            e.analytic_intents = vec![m];
        },
    );
    push(
        "correlation.categories",
        "correlation_category",
        correlation_fixture(),
        |e, m| {
            e.categories = vec![m];
        },
    );
    push(
        "confidence",
        "confidence",
        process_event("jsonl-controlled-process", "jsonl-controlled-source"),
        |e, m| e.confidence = Some(m),
    );
    push(
        "risk_entity_type",
        "risk_entity_type",
        process_event("jsonl-controlled-risk", "jsonl-controlled-risk-source"),
        |e, m| e.risk_entity_type = Some(m),
    );
    push(
        "process.rule_severity",
        "rule_severity",
        process_event("jsonl-controlled-rule", "jsonl-controlled-rule-source"),
        |e, m| e.process.as_mut().expect("process context").rule_severity = m,
    );
    push(
        "response.recommended_action",
        "recommended_action",
        process_event(
            "jsonl-controlled-response",
            "jsonl-controlled-response-source",
        ),
        |e, m| {
            e.response
                .as_mut()
                .expect("process response")
                .recommended_action = m
        },
    );
    push(
        "response.escalation",
        "escalation",
        process_event(
            "jsonl-controlled-escalation",
            "jsonl-controlled-escalation-source",
        ),
        |e, m| e.response.as_mut().expect("process response").escalation = m,
    );
    push("component", "component", health_event(), |e, m| {
        e.component = Some(m)
    });
    push("check_name", "check_name", health_event(), |e, m| {
        e.check_name = Some(m)
    });
    push("status", "status", health_event(), |e, m| {
        e.status = Some(m)
    });
    push("client", "client", install_event(), |e, m| e.client = m);
    push("session_id", "session_id", install_event(), |e, m| {
        e.session_id = m
    });
    push("install.tags", "install_tag", install_event(), |e, m| {
        e.tags[0] = m
    });

    let directory = tempdir().expect("temporary directory");
    for (field, marker, event) in cases {
        let path = directory.path().join(format!("{field}.jsonl"));
        let error = append_jsonl_events(&path, &[event]).expect_err(field);
        let message = error.to_string();
        assert!(
            message.contains(CONTROLLED_METADATA_ERROR),
            "{field} did not fail with the generic controlled-field error: {message}"
        );
        assert!(
            !message.contains(&marker),
            "{field} echoed its marker: {message}"
        );
        assert!(!path.exists(), "{field} opened or wrote its JSONL target");
    }
}

#[test]
fn canonical_jsonl_rejects_invalid_event_identity_and_timestamps_before_opening_file() {
    let marker = |field: &str| format!("TT_PRIVACY_JSONL_CANONICAL_{field}_32");
    let mut cases = Vec::new();
    for field in ["event_id", "timestamp", "observed_at", "ingested_at"] {
        let mut event = health_event();
        let value = marker(field);
        match field {
            "event_id" => event.event_id = value.clone(),
            "timestamp" => event.timestamp = value.clone(),
            "observed_at" => event.observed_at = value.clone(),
            "ingested_at" => event.ingested_at = value.clone(),
            _ => unreachable!("canonical field test case is exhaustive"),
        }
        cases.push((field, value, event));
    }

    let directory = tempdir().expect("temporary directory");
    for (field, marker, event) in cases {
        let path = directory.path().join(format!("{field}.jsonl"));
        let error = append_jsonl_events(&path, &[health_event(), event]).expect_err(field);
        let message = error.to_string();
        assert_eq!(message, CONTROLLED_METADATA_ERROR);
        assert!(!message.contains(&marker));
        assert!(!path.exists(), "{field} opened or wrote its JSONL target");
    }
}

#[test]
fn canonical_jsonl_batch_rejects_unreviewed_response_playbooks_before_opening_file() {
    let cases = [
        (
            "telltale-playbook-unreviewed-operator-escalation",
            "unreviewed",
        ),
        (
            "telltale-playbook-credential-access-ghp_AbCdEfGhIjKlMnOpQrStUvWxYz12",
            "sensitive",
        ),
    ];
    let directory = tempdir().expect("temporary directory");

    for (playbook, case_name) in cases {
        let session_id = format!("jsonl-response-{case_name}");
        let mut event = process_event(&session_id, &format!("{session_id}-source"));
        let valid_event = event.clone();
        event
            .response
            .as_mut()
            .expect("process response")
            .response_playbook = playbook.to_string();
        let path = directory.path().join(format!("response-{case_name}.jsonl"));

        let error = append_jsonl_events(&path, &[valid_event, event]).expect_err(case_name);
        assert_eq!(error.to_string(), CONTROLLED_METADATA_ERROR);
        assert!(!error.to_string().contains(playbook));
        assert!(
            !path.exists(),
            "{case_name} opened or wrote its JSONL target"
        );
    }
}
