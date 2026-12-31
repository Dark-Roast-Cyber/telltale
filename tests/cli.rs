use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use jsonschema::validator_for;

#[cfg(target_os = "linux")]
use rusqlite::Connection;
use serde_json::Value;
use sha2::Digest;
use telltale_schema::clients::{ClientId, SourceKind};
use telltale_schema::event::{
    ActivityEventInput, ControlledMarker, CorrelationEventInput, CorrelationSessionInput,
    DetectionEventInput, Evidence, HealthEventInput, OperationalAlertInput, ProcessChainEventInput,
    ProcessContext, SessionRiskSummaryEventInput, TELLTALE_VERSION, activity_event,
    check_serialized_event_markers, correlation_event, detection_event, evidence_hash,
    health_event_with_metadata, install_inventory_event, opaque_identifier,
    operational_alert_event, path_hash, process_chain_event, scanner_error_event,
    session_risk_summary_event,
};
use telltale_schema::scoring::{RiskContribution, RiskContributionType};
use telltale_schema::source::Source;
use tempfile::tempdir;

/// Rules the CLI loads without local config: bundled core rules plus the
/// embedded community package. Computed through the embedding facade so a
/// community refresh does not rewrite every count, and so CLI and facade agree.
/// Takes from a saved state which files were read, which differs by when they were
/// written and by where the log is.
fn remove_read_sources(state: &mut Value) {
    let seen = state["seen_detection_fingerprints"].as_array_mut();
    seen.expect("fingerprints").retain(|key| {
        let key = key.as_str().expect("fingerprint");
        !key.starts_with("telltale:read_source")
    });
}

fn default_rule_count() -> usize {
    telltale_core::Pipeline::builder()
        .build()
        .expect("default rules")
        .rule_count()
}

/// Rule documents the CLI loads without local config: core plus each
/// embedded community document.
fn default_rule_source_count() -> usize {
    1 + telltale_rules::package::bundled_community_package()
        .expect("embedded community package")
        .documents()
        .len()
}

fn event_schema_validator() -> &'static jsonschema::Validator {
    static VALIDATOR: std::sync::OnceLock<jsonschema::Validator> = std::sync::OnceLock::new();
    VALIDATOR.get_or_init(|| {
        let schema: Value = serde_json::from_str(include_str!("../schemas/event.schema.json"))
            .expect("event schema");
        validator_for(&schema).expect("event schema validator")
    })
}

/// A JSON object nested `layers` times through serde_json's private
/// `RawValue` token, each layer 120 arrays deep inside a string
/// (RUSTSEC-2026-0650). A parser that restarts its depth count at each layer
/// overflows the stack long before 400 layers, even on an 8 MiB main thread.
fn raw_value_token_nesting(layers: usize) -> String {
    let mut nested = "1".to_owned();
    for _ in 0..layers {
        let text = format!("{}{nested}{}", "[".repeat(120), "]".repeat(120))
            .replace('\\', "\\u005c")
            .replace('"', "\\u0022");
        nested = format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#);
    }
    nested
}

/// `telltale_hooks.record.v1`, as published.
#[cfg(feature = "hooks")]
fn hooks_record_validator() -> &'static jsonschema::Validator {
    static VALIDATOR: std::sync::OnceLock<jsonschema::Validator> = std::sync::OnceLock::new();
    VALIDATOR.get_or_init(|| {
        let schema: Value = serde_json::from_str(include_str!(
            "../schemas/telltale-hooks-record-v1.schema.json"
        ))
        .expect("hooks record schema");
        validator_for(&schema).expect("hooks record schema validator")
    })
}

fn native_test_event(
    event_type: &str,
    event_id: &str,
    timestamp: &str,
    severity: &str,
    client: &str,
    session_id: &str,
    rule_ids: &[&str],
) -> Value {
    let client_id = match client {
        "claude" => ClientId::Claude,
        "codex" => ClientId::Codex,
        "opencode" => ClientId::OpenCode,
        _ => ClientId::Codex,
    };
    let string_rule_ids = rule_ids
        .iter()
        .map(|rule_id| (*rule_id).to_string())
        .collect();
    let contribution = |score: u64| {
        if score == 0 {
            Vec::new()
        } else {
            vec![
                RiskContribution::new(
                    rule_ids.first().copied().unwrap_or("rule.test"),
                    RiskContributionType::DeterministicRule,
                    score,
                    "synthetic test event",
                )
                .expect("test contribution"),
            ]
        }
    };
    let score = match severity {
        "low" => 20,
        "medium" => 50,
        "high" => 70,
        "critical" => 90,
        _ => 0,
    };
    let event = match event_type {
        "activity" => activity_event(ActivityEventInput {
            risk_thresholds: Default::default(),
            client: client_id,
            agent: None,
            model: None,
            provider: None,
            session_id: session_id.to_string(),
            source_path_hash: "synthetic-source-hash".to_string(),
            tool_name: None,
            tags: vec!["synthetic".to_string()],
            evidence: vec![Evidence {
                field: "synthetic".to_string(),
                redacted_value: "fixture".to_string(),
                hash: None,
                rule_id: None,
            }],
            risk_contributions: Vec::new(),
            event_time: Some(timestamp.to_string()),
        })
        .expect("activity event"),
        "detection" => detection_event(DetectionEventInput {
            risk_thresholds: Default::default(),
            client: client_id,
            agent: None,
            model: None,
            provider: None,
            session_id: session_id.to_string(),
            source_path_hash: "synthetic-source-hash".to_string(),
            tool_name: None,
            rule_ids: string_rule_ids,
            categories: vec!["synthetic".to_string()],
            detection_classes: vec!["security_detection".to_string()],
            signal_types: vec!["atomic".to_string()],
            analytic_intents: vec!["alert".to_string()],
            atlas_tags: Vec::new(),
            tags: vec!["synthetic".to_string()],
            evidence: Vec::new(),
            risk_contributions: contribution(score),
            event_time: Some(timestamp.to_string()),
        })
        .expect("detection event"),
        "session_risk_summary" => session_risk_summary_event(SessionRiskSummaryEventInput {
            risk_thresholds: Default::default(),
            client: client.to_string(),
            agent: None,
            model: None,
            provider: None,
            session_id: session_id.to_string(),
            source_path_hash: Some("synthetic-source-hash".to_string()),
            rule_ids: string_rule_ids,
            categories: Vec::new(),
            detection_classes: Vec::new(),
            signal_types: Vec::new(),
            analytic_intents: Vec::new(),
            atlas_tags: Vec::new(),
            tags: vec!["synthetic".to_string()],
            evidence: Vec::new(),
            risk_contributions: contribution(score),
            event_time: Some(timestamp.to_string()),
        })
        .expect("session summary event"),
        "health" => health_event_with_metadata(HealthEventInput {
            sources: &[],
            source_inventory_change: None,
            scan_duration_ms: 0,
            rule_count: 0,
            threshold_config: telltale_schema::scoring::RiskThresholds {
                low: 20,
                medium: 50,
                high: 70,
                critical: 90,
            },
            active_policy_name: None,
            emitted_count: 0,
            suppressed_count: 0,
            scanner_error_count: 0,
        }),
        "scanner_error" => scanner_error_event(
            &Source {
                client: client_id,
                kind: SourceKind::Jsonl,
                source_id: "synthetic".to_string(),
                path: std::path::PathBuf::from("synthetic.jsonl"),
            },
            &"synthetic scanner error",
        ),
        "operational_alert" => operational_alert_event(OperationalAlertInput {
            alert_type: "sink_delivery_failure".to_string(),
            threshold: "attempts_made=1".to_string(),
            actual_value: "synthetic failure".to_string(),
            scan_duration_ms: None,
            scanner_error_count: None,
        }),
        "process_chain" => process_chain_event(ProcessChainEventInput {
            risk_thresholds: Default::default(),
            client: client_id,
            agent: None,
            model: None,
            provider: None,
            session_id: session_id.to_string(),
            source_path_hash: "synthetic-source-hash".to_string(),
            tool_name: None,
            rule_ids: string_rule_ids,
            categories: vec!["process_chain".to_string()],
            detection_classes: vec!["security_detection".to_string()],
            signal_types: vec!["chain".to_string()],
            analytic_intents: vec!["alert".to_string()],
            tags: vec!["synthetic".to_string()],
            evidence: Vec::new(),
            risk_contributions: contribution(score),
            event_time: Some(timestamp.to_string()),
            confidence: "low".to_string(),
            detection_reason: "synthetic test event".to_string(),
            mitre_attack_techniques: Vec::new(),
            risk_entity_type: "session".to_string(),
            risk_entity_value: Some(session_id.to_string()),
            process: ProcessContext {
                host: None,
                user: None,
                source_process_name: "parent".to_string(),
                source_process_path: None,
                source_process_id: None,
                source_process_command_line: None,
                target_process_name: "child".to_string(),
                target_process_path: None,
                target_process_id: None,
                target_process_command_line: None,
                parent_process_name: None,
                parent_process_path: None,
                source_event_id: None,
                source_process_inferred: true,
                rule_name: "synthetic".to_string(),
                secondary_rule_ids: Vec::new(),
                investigation_fields: Vec::new(),
                falsepositives: Vec::new(),
                dedup_key: "synthetic".to_string(),
                suppression_window_seconds: 0,
                rule_severity: "low".to_string(),
                risk_adjustment: None,
            },
        })
        .expect("process-chain event"),
        "correlation" => correlation_event(CorrelationEventInput {
            risk_thresholds: Default::default(),
            client: client.to_string(),
            agent: None,
            model: None,
            provider: None,
            shared_rule_ids: string_rule_ids,
            sessions: vec![
                CorrelationSessionInput {
                    session_id: "correlation-session-a".to_string(),
                    event_id: "telltale-00000000-0000-4000-8000-000000000101".to_string(),
                    timestamp: timestamp.to_string(),
                    severity: severity.to_string(),
                    risk_score: score,
                },
                CorrelationSessionInput {
                    session_id: "correlation-session-b".to_string(),
                    event_id: "telltale-00000000-0000-4000-8000-000000000102".to_string(),
                    timestamp: timestamp.to_string(),
                    severity: severity.to_string(),
                    risk_score: score,
                },
            ],
            window_start: timestamp.to_string(),
            window_end: timestamp.to_string(),
            max_risk_score: score,
        })
        .expect("correlation event"),
        other => panic!("unsupported native test event type: {other}"),
    };

    let mut value = serde_json::to_value(&event).expect("serialize native test event");
    value["event_id"] = serde_json::Value::String(event_id.to_string());
    value["timestamp"] = serde_json::Value::String(timestamp.to_string());
    value["observed_at"] = serde_json::Value::String(timestamp.to_string());
    value["ingested_at"] = serde_json::Value::String(timestamp.to_string());
    value["severity"] = serde_json::Value::String(severity.to_string());
    value
}

#[test]
fn every_native_event_constructor_emits_schema_valid_json() {
    let validator = event_schema_validator();
    let evidence = || {
        vec![Evidence {
            field: "synthetic".to_string(),
            redacted_value: "fixture".to_string(),
            hash: Some("evidence-hash".to_string()),
            rule_id: Some("rule.synthetic".to_string()),
        }]
    };
    let contribution = || {
        vec![
            RiskContribution::new(
                "rule.synthetic",
                RiskContributionType::DeterministicRule,
                90,
                "synthetic constructor event",
            )
            .expect("risk contribution"),
        ]
    };
    let source = Source {
        client: ClientId::Codex,
        kind: SourceKind::Jsonl,
        source_id: "synthetic-source".to_string(),
        path: std::path::PathBuf::from("synthetic.jsonl"),
    };
    let process = || ProcessContext {
        host: None,
        user: None,
        source_process_name: "parent".to_string(),
        source_process_path: None,
        source_process_id: None,
        source_process_command_line: None,
        target_process_name: "child".to_string(),
        target_process_path: None,
        target_process_id: None,
        target_process_command_line: None,
        parent_process_name: None,
        parent_process_path: None,
        source_event_id: None,
        source_process_inferred: true,
        rule_name: "synthetic".to_string(),
        secondary_rule_ids: Vec::new(),
        investigation_fields: Vec::new(),
        falsepositives: Vec::new(),
        dedup_key: "synthetic".to_string(),
        suppression_window_seconds: 60,
        rule_severity: "high".to_string(),
        risk_adjustment: None,
    };
    let timestamp = "2026-05-01T00:00:00Z";
    let events = vec![
        serde_json::to_value(
            activity_event(ActivityEventInput {
                risk_thresholds: Default::default(),
                client: ClientId::Codex,
                agent: Some("codex".to_string()),
                model: Some("synthetic-model".to_string()),
                provider: Some("synthetic-provider".to_string()),
                session_id: "activity-session".to_string(),
                source_path_hash: "source-hash".to_string(),
                tool_name: Some("shell".to_string()),
                tags: vec!["activity".to_string()],
                evidence: evidence(),
                risk_contributions: Vec::new(),
                event_time: Some(timestamp.to_string()),
            })
            .expect("activity constructor"),
        )
        .expect("serialize activity"),
        serde_json::to_value(
            install_inventory_event(vec![Evidence {
                field: "install_inventory_summary".to_string(),
                redacted_value: "agents=0; installed=0; partial=0; absent=0".to_string(),
                hash: Some("inventory-hash".to_string()),
                rule_id: None,
            }])
            .expect("install inventory constructor"),
        )
        .expect("serialize install inventory"),
        serde_json::to_value(
            detection_event(DetectionEventInput {
                risk_thresholds: Default::default(),
                client: ClientId::Codex,
                agent: Some("codex".to_string()),
                model: Some("synthetic-model".to_string()),
                provider: Some("synthetic-provider".to_string()),
                session_id: "detection-session".to_string(),
                source_path_hash: "source-hash".to_string(),
                tool_name: Some("shell".to_string()),
                rule_ids: vec!["rule.synthetic".to_string()],
                categories: vec!["synthetic".to_string()],
                detection_classes: vec!["security_detection".to_string()],
                signal_types: vec!["atomic".to_string()],
                analytic_intents: vec!["alert".to_string()],
                atlas_tags: Vec::new(),
                tags: vec!["detection".to_string()],
                evidence: evidence(),
                risk_contributions: contribution(),
                event_time: Some(timestamp.to_string()),
            })
            .expect("detection constructor"),
        )
        .expect("serialize detection"),
        serde_json::to_value(
            session_risk_summary_event(SessionRiskSummaryEventInput {
                risk_thresholds: Default::default(),
                client: "codex".to_string(),
                agent: Some("codex".to_string()),
                model: Some("synthetic-model".to_string()),
                provider: Some("synthetic-provider".to_string()),
                session_id: "summary-session".to_string(),
                source_path_hash: Some("source-hash".to_string()),
                rule_ids: vec!["rule.synthetic".to_string()],
                categories: vec!["synthetic".to_string()],
                detection_classes: vec!["security_detection".to_string()],
                signal_types: vec!["atomic".to_string()],
                analytic_intents: vec!["alert".to_string()],
                atlas_tags: Vec::new(),
                tags: vec!["summary".to_string()],
                evidence: evidence(),
                risk_contributions: contribution(),
                event_time: Some(timestamp.to_string()),
            })
            .expect("session summary constructor"),
        )
        .expect("serialize session summary"),
        serde_json::to_value(health_event_with_metadata(HealthEventInput {
            sources: &[],
            source_inventory_change: None,
            scan_duration_ms: 1,
            rule_count: 1,
            threshold_config: telltale_schema::scoring::RiskThresholds {
                low: 20,
                medium: 50,
                high: 70,
                critical: 90,
            },
            active_policy_name: Some("synthetic-policy"),
            emitted_count: 1,
            suppressed_count: 0,
            scanner_error_count: 0,
        }))
        .expect("serialize health"),
        serde_json::to_value(scanner_error_event(&source, &"synthetic parse error"))
            .expect("serialize scanner error"),
        serde_json::to_value(operational_alert_event(OperationalAlertInput {
            alert_type: "scanner_error_threshold_exceeded".to_string(),
            threshold: "max_scanner_errors=3".to_string(),
            actual_value: "scanner_error_count=4".to_string(),
            scan_duration_ms: Some(1),
            scanner_error_count: Some(4),
        }))
        .expect("serialize operational alert"),
        serde_json::to_value(
            process_chain_event(ProcessChainEventInput {
                risk_thresholds: Default::default(),
                client: ClientId::Codex,
                agent: Some("codex".to_string()),
                model: Some("synthetic-model".to_string()),
                provider: Some("synthetic-provider".to_string()),
                session_id: "process-session".to_string(),
                source_path_hash: "source-hash".to_string(),
                tool_name: Some("shell".to_string()),
                rule_ids: vec!["rule.synthetic".to_string()],
                categories: vec!["execution".to_string()],
                detection_classes: vec!["security_detection".to_string()],
                signal_types: vec!["chain".to_string()],
                analytic_intents: vec!["alert".to_string()],
                tags: vec!["process_chain".to_string()],
                evidence: evidence(),
                risk_contributions: contribution(),
                event_time: Some(timestamp.to_string()),
                confidence: "high".to_string(),
                detection_reason: "synthetic process chain".to_string(),
                mitre_attack_techniques: vec!["T1059".to_string()],
                risk_entity_type: "session".to_string(),
                risk_entity_value: Some("process-session".to_string()),
                process: process(),
            })
            .expect("process-chain constructor"),
        )
        .expect("serialize process chain"),
        serde_json::to_value(
            correlation_event(CorrelationEventInput {
                risk_thresholds: Default::default(),
                client: "codex".to_string(),
                agent: Some("codex".to_string()),
                model: Some("synthetic-model".to_string()),
                provider: Some("synthetic-provider".to_string()),
                shared_rule_ids: vec!["rule.synthetic".to_string()],
                sessions: vec![
                    CorrelationSessionInput {
                        session_id: "correlation-a".to_string(),
                        event_id: "telltale-00000000-0000-4000-8000-000000000201".to_string(),
                        timestamp: timestamp.to_string(),
                        severity: "high".to_string(),
                        risk_score: 90,
                    },
                    CorrelationSessionInput {
                        session_id: "correlation-b".to_string(),
                        event_id: "telltale-00000000-0000-4000-8000-000000000202".to_string(),
                        timestamp: timestamp.to_string(),
                        severity: "critical".to_string(),
                        risk_score: 90,
                    },
                ],
                window_start: timestamp.to_string(),
                window_end: timestamp.to_string(),
                max_risk_score: 90,
            })
            .expect("correlation constructor"),
        )
        .expect("serialize correlation"),
    ];

    for event in events {
        assert!(
            event
                .as_object()
                .expect("native event object")
                .values()
                .all(|value| !value.is_null()),
            "native constructor emitted a JSON null: {event}"
        );
        assert!(
            event.get("workspace").is_none(),
            "workspace is not part of the native Event 3.0 wire contract: {event}"
        );
        assert!(
            validator.is_valid(&event),
            "native constructor emitted schema-invalid event: {event}"
        );
    }
}

#[test]
fn native_constructor_family_registry_covers_the_reviewed_current_corpus() {
    // This is the reviewed current source-level inventory; future subfamilies
    // reusing a wire event_type require explicit reviewer/test maintenance.
    let corpus = [
        ("detection", "detection"),
        ("activity_standard", "activity"),
        ("install_inventory_activity", "activity"),
        ("session_risk_summary", "session_risk_summary"),
        ("health", "health"),
        ("scanner_error", "scanner_error"),
        ("operational_alert", "operational_alert"),
        ("process_chain", "process_chain"),
        ("correlation", "correlation"),
    ];
    let registered = telltale_schema::event::NATIVE_EVENT_CONSTRUCTOR_FAMILIES;

    assert_eq!(registered.len(), corpus.len());
    for (name, event_type) in corpus {
        assert!(
            registered
                .iter()
                .any(|family| family.name == name && family.event_type == event_type),
            "constructor family {name} is missing from the conformance registry"
        );
    }
    assert_eq!(
        registered
            .iter()
            .filter(|family| family.event_type == "activity")
            .count(),
        2,
        "standard activity and install inventory must remain distinct families"
    );
}

#[test]
fn sparse_native_event_constructors_remain_schema_valid() {
    let validator = event_schema_validator();
    let timestamp = "2026-05-01T00:00:00Z";

    for event_type in [
        "activity",
        "detection",
        "session_risk_summary",
        "health",
        "scanner_error",
        "operational_alert",
        "process_chain",
        "correlation",
    ] {
        let event = native_test_event(
            event_type,
            &format!(
                "telltale-00000000-0000-4000-8000-000000000{:03}",
                event_type.len()
            ),
            timestamp,
            if event_type == "operational_alert" {
                "warning"
            } else {
                "informational"
            },
            "codex",
            "sparse-session",
            &["rule.synthetic"],
        );
        assert_eq!(event["event_type"], event_type);
        assert!(event.get("workspace").is_none());
        assert!(
            validator.is_valid(&event),
            "sparse {event_type} constructor emitted schema-invalid event: {event}"
        );
    }

    let install_inventory = serde_json::to_value(
        install_inventory_event(vec![Evidence {
            field: "install_inventory_summary".to_string(),
            redacted_value: "agents=0; installed=0; partial=0; absent=0".to_string(),
            hash: None,
            rule_id: None,
        }])
        .expect("install inventory constructor"),
    )
    .expect("serialize install inventory");
    assert!(install_inventory.get("workspace").is_none());
    assert!(validator.is_valid(&install_inventory));
}

#[test]
fn native_event_schema_rejects_the_removed_workspace_surface() {
    let validator = event_schema_validator();
    let mut event = native_test_event(
        "activity",
        "telltale-00000000-0000-4000-8000-000000000301",
        "2026-05-01T00:00:00Z",
        "informational",
        "codex",
        "workspace-regression",
        &["rule.synthetic"],
    );
    event["workspace"] = Value::String("[sensitive-path]".to_string());
    assert!(
        !validator.is_valid(&event),
        "workspace must remain rejected by strict Event 3.0 schema"
    );
}

#[test]
fn current_and_frozen_event_3_schemas_are_byte_identical() {
    assert_eq!(
        include_bytes!("../schemas/event.schema.json"),
        include_bytes!("../schemas/historical/event-3.0.schema.json"),
        "the current Event 3.0 schema must match the frozen historical artifact"
    );
}

#[test]
fn source_count_key_terminalization_remains_strict_schema_valid() {
    let validator = event_schema_validator();
    let marker = "TT_PRIVACY_SOURCE_COUNTS_SCHEMA_KEY_30";
    let canonical_fallback = format!("source_count:{}", evidence_hash(marker));
    let mut source_counts = BTreeMap::new();
    source_counts.insert(marker.to_string(), 2);
    source_counts.insert(canonical_fallback.clone(), 3);

    let mut event = health_event_with_metadata(HealthEventInput {
        sources: &[],
        source_inventory_change: None,
        scan_duration_ms: 0,
        rule_count: 0,
        threshold_config: telltale_schema::scoring::RiskThresholds::default(),
        active_policy_name: None,
        emitted_count: 0,
        suppressed_count: 0,
        scanner_error_count: 0,
    });
    event.source_counts = Some(source_counts);
    let bytes = serde_json::to_vec(&event).expect("serialize health event");
    assert!(
        check_serialized_event_markers(
            &bytes,
            "source-count-schema-key",
            &[ControlledMarker {
                id: "source-count-key",
                value: marker,
            }],
        )
        .is_ok()
    );
    let emitted: Value = serde_json::from_slice(&bytes).expect("serialized health event");
    assert!(
        validator.is_valid(&emitted),
        "terminalized event failed schema validation"
    );
    let counts = emitted["source_counts"]
        .as_object()
        .expect("source counts map");
    assert_eq!(counts.len(), 2);
    assert_eq!(counts[&canonical_fallback], 3);
    assert_eq!(counts[&format!("{canonical_fallback}:2")], 2);
    assert_eq!(counts.values().filter_map(Value::as_u64).sum::<u64>(), 5);
}

#[test]
fn telltale_version_terminalization_remains_strict_schema_valid() {
    let validator = event_schema_validator();
    let credential_version = format!("1.2.3-AKIA{}", "T".repeat(16));
    let mut event = health_event_with_metadata(HealthEventInput {
        sources: &[],
        source_inventory_change: None,
        scan_duration_ms: 0,
        rule_count: 0,
        threshold_config: telltale_schema::scoring::RiskThresholds::default(),
        active_policy_name: None,
        emitted_count: 0,
        suppressed_count: 0,
        scanner_error_count: 0,
    });
    event.telltale_version = credential_version.clone();
    let mut schema_valid_mutation = serde_json::to_value(&event).expect("serialize baseline event");
    schema_valid_mutation["telltale_version"] = Value::String(credential_version.clone());
    assert!(
        validator.is_valid(&schema_valid_mutation),
        "synthetic credential-bearing SemVer mutation should remain schema-valid"
    );
    let bytes = serde_json::to_vec(&event).expect("serialize health event");
    let emitted: Value = serde_json::from_slice(&bytes).expect("serialized health event");
    assert!(
        validator.is_valid(&emitted),
        "terminalized event failed schema validation"
    );
    assert_eq!(emitted["telltale_version"], TELLTALE_VERSION);
    assert!(!String::from_utf8_lossy(&bytes).contains(&credential_version));
}

#[test]
fn health_constructor_normalizes_blank_policy_names_for_schema() {
    let validator = event_schema_validator();

    for active_policy_name in [Some(""), Some(" \t\n ")] {
        let event = serde_json::to_value(health_event_with_metadata(HealthEventInput {
            sources: &[],
            source_inventory_change: None,
            scan_duration_ms: 0,
            rule_count: 0,
            threshold_config: telltale_schema::scoring::RiskThresholds::default(),
            active_policy_name,
            emitted_count: 0,
            suppressed_count: 0,
            scanner_error_count: 0,
        }))
        .expect("serialize health event");

        assert!(event.get("active_policy_name").is_none());
        assert!(
            validator.is_valid(&event),
            "health event failed schema validation"
        );
    }
}

#[path = "cli/allowlist_reach.rs"]
mod allowlist_reach;
#[path = "cli/busy_sessions.rs"]
mod busy_sessions;
#[path = "cli/claude_code_current_format.rs"]
mod claude_code_current_format;
#[path = "cli/codex_current_format.rs"]
mod codex_current_format;
#[path = "cli/codex_message_parts.rs"]
mod codex_message_parts;
#[path = "cli/commands.rs"]
mod commands;
#[path = "cli/config_notices.rs"]
mod config_notices;
#[path = "cli/damaged_fields.rs"]
mod damaged_fields;
#[path = "cli/damaged_records.rs"]
mod damaged_records;
#[path = "cli/declared_role_scan.rs"]
mod declared_role_scan;
#[cfg(target_os = "linux")]
#[path = "cli/delivery_recovery.rs"]
mod delivery_recovery;
#[path = "cli/export.rs"]
mod export;
#[path = "cli/injected_messages.rs"]
mod injected_messages;
#[path = "cli/investigate_transcript.rs"]
mod investigate_transcript;
#[path = "cli/large_damage.rs"]
mod large_damage;
#[path = "cli/long_messages.rs"]
mod long_messages;
#[path = "cli/long_tool_arguments.rs"]
mod long_tool_arguments;
#[path = "cli/many_sessions.rs"]
mod many_sessions;
#[path = "cli/migration.rs"]
mod migration;
#[path = "cli/unread_sources.rs"]
mod unread_sources;
#[path = "cli/wrapped_commands.rs"]
mod wrapped_commands;

#[path = "cli/opencode_large_output.rs"]
mod opencode_large_output;
#[path = "cli/opencode_session_message.rs"]
mod opencode_session_message;
#[path = "cli/opencode_window_contract.rs"]
mod opencode_window_contract;
#[path = "cli/provenance.rs"]
mod provenance;
#[path = "cli/reference_host.rs"]
mod reference_host;
#[path = "cli/release_public_boundary.rs"]
mod release_public_boundary;
#[path = "cli/rules_config.rs"]
mod rules_config;
#[path = "cli/scan_diagnostics.rs"]
mod scan_diagnostics;
#[path = "cli/scan_watch/mod.rs"]
mod scan_watch;
#[path = "cli/settings.rs"]
mod settings;
#[path = "cli/sinks.rs"]
mod sinks;

#[test]
fn scan_max_sources_preserves_full_string_nested_hyphen_order() {
    let temp = tempdir().expect("tempdir");
    let root = temp.path().join("stores");
    let sessions = root.join("codex/sessions");
    fs::create_dir_all(sessions.join("a")).expect("sessions");
    let hyphen = sessions.join("a-b.jsonl");
    let nested = sessions.join("a/b.jsonl");
    for path in [&hyphen, &nested] {
        fs::write(path, concat!(
            "{\"type\":\"session_meta\",\"session_id\":\"synthetic\",\"timestamp\":\"2026-04-01T00:00:00Z\",\"payload\":{\"source\":\"cli\"}}\n",
            "{\"type\":\"event_msg\",\"timestamp\":\"2026-04-01T00:00:01Z\",\"payload\":{\"type\":\"user_message\",\"message\":\"synthetic fixture\"}}\n"
        )).expect("source");
    }
    let log = temp.path().join("events.jsonl");
    let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
        .args([
            "scan",
            "--once",
            "--allow-fixtures",
            "--emit-activity",
            "--no-local-config",
            "--client",
            "codex",
            "--max-sources",
            "1",
            "--root",
        ])
        .arg(&root)
        .arg("--log-path")
        .arg(&log)
        .arg("--state-path")
        .arg(temp.path().join("state.json"))
        .output()
        .expect("scan");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let summary: Value = serde_json::from_slice(&output.stdout).expect("summary");
    assert_eq!(summary["source_discovery"]["returned_source_count"], 2);
    assert_eq!(summary["source_discovery"]["operational_source_count"], 1);
    let events = fs::read_to_string(log)
        .expect("events")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("event"))
        .collect::<Vec<_>>();
    let activity = events
        .iter()
        .find(|event| event["event_type"] == "activity")
        .expect("activity");
    assert_eq!(activity["source_path_hash"], path_hash(&hyphen));
    assert_ne!(activity["source_path_hash"], path_hash(&nested));
}

// `telltale hooks`: binary-level tests. The library-level suites are
// `crates/telltale/tests/hooks.rs`; this shares their helpers.
#[cfg(feature = "hooks")]
#[path = "cli/hooks_antigravity_contract.rs"]
mod hooks_antigravity_contract;
#[cfg(feature = "hooks")]
#[path = "cli/hooks_cli.rs"]
mod hooks_cli;
#[cfg(feature = "hooks")]
#[path = "cli/hooks_codex_cli_contract.rs"]
mod hooks_codex_cli_contract;
#[cfg(feature = "hooks")]
#[path = "../crates/telltale/tests/hooks/common.rs"]
mod hooks_common;
#[cfg(feature = "hooks")]
#[path = "cli/hooks_copilot_cli_contract.rs"]
mod hooks_copilot_cli_contract;
#[cfg(feature = "hooks")]
#[path = "cli/hooks_cursor_contract.rs"]
mod hooks_cursor_contract;
#[cfg(feature = "hooks")]
#[path = "cli/hooks_detect_only.rs"]
mod hooks_detect_only;
#[cfg(all(feature = "hooks", any(unix, windows)))]
#[path = "cli/hooks_evaluator.rs"]
mod hooks_evaluator;
#[cfg(all(feature = "hooks", windows))]
#[path = "cli/hooks_evaluator_sandboxed.rs"]
mod hooks_evaluator_sandboxed;
#[cfg(feature = "hooks")]
#[path = "cli/hooks_generated_rule_paths.rs"]
mod hooks_generated_rule_paths;
#[cfg(feature = "hooks")]
#[path = "cli/hooks_harness_matrix.rs"]
mod hooks_harness_matrix;
#[cfg(feature = "hooks")]
#[path = "cli/hooks_opencode_contract.rs"]
mod hooks_opencode_contract;
#[cfg(feature = "hooks")]
#[path = "cli/hooks_operator_tuning.rs"]
mod hooks_operator_tuning;
#[cfg(feature = "hooks")]
#[path = "cli/hooks_pi_contract.rs"]
mod hooks_pi_contract;
#[cfg(all(feature = "hooks", unix))]
#[path = "cli/hooks_pinned_config_root.rs"]
mod hooks_pinned_config_root;
#[cfg(all(feature = "hooks", unix))]
#[path = "cli/hooks_pinned_state_dir.rs"]
mod hooks_pinned_state_dir;
#[cfg(feature = "hooks")]
#[path = "cli/hooks_status.rs"]
mod hooks_status;
#[cfg(feature = "hooks")]
#[path = "cli/hooks_unreadable_payloads.rs"]
mod hooks_unreadable_payloads;
