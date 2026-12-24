//! Redaction and fixed projection of emitted Event 3.0 records.

use super::*;

#[test]
fn canonical_efficacy_fixtures_cli_characterization_and_event_privacy() {
    let schema: Value =
        serde_json::from_str(include_str!("../../../schemas/event.schema.json")).unwrap();
    let validator = validator_for(&schema).unwrap();
    let manifest: Value =
        serde_yaml::from_str(include_str!("../../evaluation/manifest.yaml")).unwrap();
    // The manifest characterizes the core-only profile. The evaluation corpus
    // lists default-profile differences; no canonical efficacy case has one,
    // so both pinned profiles must reproduce the same characterization.
    for (community, reported) in [(false, "disabled"), (true, "enabled")] {
        for case in manifest["cases"].as_array().unwrap().iter().filter(|case| {
            case["tags"]
                .as_array()
                .unwrap()
                .iter()
                .any(|tag| tag == "canonical_efficacy")
        }) {
            let id = format!("{} ({reported} community rules)", case["id"]);
            let temp = tempdir().unwrap();
            let root = temp.path().join("stores");
            let directory = root.join("codex/sessions");
            fs::create_dir_all(&directory).unwrap();
            let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(case["input"]["fixture"].as_str().unwrap());
            let input = fs::read_to_string(fixture).unwrap();
            let source = directory.join("synthetic.jsonl");
            fs::write(&source, &input).unwrap();
            let log = temp.path().join("events.jsonl");
            let state = temp.path().join("state.json");
            let mut command = Command::new(env!("CARGO_BIN_EXE_telltale"));
            command
                .env_clear()
                .env("HOME", temp.path())
                .env(
                    "TELLTALE_COMMUNITY_RULES",
                    if community { "1" } else { "0" },
                )
                .args([
                    "scan",
                    "--once",
                    "--allow-fixtures",
                    "--no-local-config",
                    "--emit-activity",
                    "--install-inventory-disabled",
                    "--client",
                    "codex",
                    "--root",
                ])
                .arg(&root)
                .arg("--log-path")
                .arg(&log)
                .arg("--state-path")
                .arg(&state);
            if !community {
                command.arg("--no-community-rules");
            }
            let output = command.output().unwrap();
            assert!(
                output.status.success(),
                "{id}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(
                summary["effective_configuration"]["rules"]["community"], reported,
                "{id}"
            );
            let expected = case["expected_detection"]["expected_score"]
                .as_u64()
                .unwrap();
            let rules = case["expected_detection"]["rule_expectations"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|rule| rule["expectation"] == "expected_match")
                .map(|rule| rule["rule_id"].clone())
                .collect::<Vec<_>>();
            // A session detection is emitted for any matched rule, including a
            // zero-point signal; its risk score is asserted separately.
            let detected = !rules.is_empty();
            assert_eq!(summary["detection_count"], u64::from(detected), "{id}");
            let persisted = fs::read_to_string(&log).unwrap();
            let events = persisted
                .lines()
                .map(|line| serde_json::from_str::<Value>(line).unwrap())
                .collect::<Vec<_>>();
            assert!(!events.is_empty());
            for event in &events {
                assert!(validator.is_valid(event), "{id}: {event}");
            }
            let detections = events
                .iter()
                .filter(|event| event["event_type"] == "detection")
                .collect::<Vec<_>>();
            assert_eq!(detections.len(), usize::from(detected), "{id}");
            if let Some(detection) = detections.first() {
                assert_eq!(detection["risk_score"], expected, "{id}");
                assert_eq!(detection["rule_ids"], serde_json::json!(rules), "{id}");
                assert_eq!(
                    detection["timeline_anchors"].as_array().unwrap().len(),
                    1,
                    "{id}: mirrors must not double analytic evidence"
                );
            }
            for bytes in [
                output.stdout,
                output.stderr,
                persisted.into_bytes(),
                fs::read(&state).unwrap(),
            ] {
                assert!(
                    !String::from_utf8_lossy(&bytes).contains("SYNTHETIC-EFFICACY-PRIVATE"),
                    "{id}"
                );
            }
            assert_eq!(fs::read_to_string(source).unwrap(), input, "{id}");
        }
    }
}

#[test]
fn new_agent_alerts_reach_event3_with_credential_marker_redacted() {
    let schema: Value =
        serde_json::from_str(include_str!("../../../schemas/event.schema.json")).unwrap();
    let validator = validator_for(&schema).unwrap();
    for (fixture, expected_score, expected_escalation, expected_rule) in [
        (
            "agent-instruction-write.jsonl",
            40,
            "routine_review",
            "persistence.agent_instruction_write",
        ),
        (
            "tool-result-egress-directive.jsonl",
            75,
            "security_review_required",
            "chain.tool_result_egress_directive_then_upload",
        ),
    ] {
        let temp = tempdir().unwrap();
        let root = temp.path().join("stores");
        let directory = root.join("codex/sessions");
        fs::create_dir_all(&directory).unwrap();
        let input = fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/session_stores/codex/sessions/2026/04")
                .join(fixture),
        )
        .unwrap();
        let source = directory.join("synthetic.jsonl");
        fs::write(&source, &input).unwrap();
        let log = temp.path().join("events.jsonl");
        let state = temp.path().join("state.json");
        let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
            .env_clear()
            .env("HOME", temp.path())
            .args([
                "scan",
                "--once",
                "--allow-fixtures",
                "--no-local-config",
                "--install-inventory-disabled",
                "--client",
                "codex",
                "--root",
            ])
            .arg(&root)
            .arg("--log-path")
            .arg(&log)
            .arg("--state-path")
            .arg(&state)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{fixture}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let persisted = fs::read_to_string(&log).unwrap();
        let events = persisted
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        for event in &events {
            assert!(validator.is_valid(event), "{fixture}: {event}");
        }
        let detections = events
            .iter()
            .filter(|event| event["event_type"] == "detection")
            .collect::<Vec<_>>();
        assert_eq!(detections.len(), 1, "{fixture}");
        let detection = detections[0];
        assert_eq!(detection["risk_score"], expected_score, "{fixture}");
        assert_eq!(
            detection["response"]["escalation"], expected_escalation,
            "{fixture}"
        );
        assert!(
            detection["rule_ids"]
                .as_array()
                .unwrap()
                .iter()
                .any(|id| id == expected_rule),
            "{fixture}"
        );
        for (surface, bytes) in [
            ("stdout", output.stdout),
            ("stderr", output.stderr),
            ("event3", persisted.into_bytes()),
            ("state", fs::read(&state).unwrap()),
        ] {
            assert!(
                !String::from_utf8_lossy(&bytes).contains("SYNTHETIC-ALERT-PRIVATE"),
                "{fixture}: private fixture content escaped in {surface}"
            );
        }
        assert_eq!(fs::read_to_string(source).unwrap(), input, "{fixture}");
    }
}

#[test]
fn long_message_cli_suffix_parts_exclusions_roles_privacy_and_atomic_persistence() {
    let temp = tempdir().unwrap();
    let root = temp.path().join("stores");
    let directory = root.join("codex/sessions");
    fs::create_dir_all(&directory).unwrap();
    let source = directory.join("synthetic.jsonl");
    let rules = temp.path().join("rules.yaml");
    let log = temp.path().join("events.jsonl");
    let state = temp.path().join("state.json");
    fs::write(&rules, "title: synthetic\nid: 40e160ed-a389-485c-8031-d5f241a1be99\nname: synthetic.long\ntaxonomy: telltale\nlogsource:\n    product: ai_agent\n    category: message\ndetection:\n    selection_user_context:\n        message.user_text|re: 'needle|first\\nsecond'\n    filter_user_context:\n        message.user_text|re: 'EXCLUDE'\n    condition: selection_user_context and not filter_user_context\nlevel: low\ntelltale:\n    category: synthetic\n    score: 3\n    explanation: 'synthetic'\n    analytic_intent: alert\n    detection_class: security_detection\n    signal_type: atomic\n    tags: [synthetic]\n").unwrap();
    let text = format!(
        "api_key=SYNTHETIC-CLI-LONG-SECRET {}needle",
        "ordinary ".repeat(1_000)
    );
    let punctuation = format!(
        "https://example.invalid/{}?token=SYNTHETIC-CLI-PUNCT-SECRET&needle=1",
        ":".repeat(4_000)
    );
    let records = [
        serde_json::json!({"type":"session_meta", "payload":{"session_id":"synthetic-session"}}),
        serde_json::json!({"type":"response_item", "payload":{"type":"message", "role":"user", "content":text}}),
        serde_json::json!({"type":"response_item", "payload":{"type":"message", "role":"user", "content":punctuation}}),
        serde_json::json!({"type":"response_item", "payload":{"type":"message", "role":"user", "content":[{"type":"input_text", "text":"first"}, {"type":"tool_result", "content":"needle", "tool_use_id":"synthetic-tool"}, {"type":"input_text", "text":"second"}]}}),
        serde_json::json!({"type":"response_item", "payload":{"type":"message", "role":"developer", "content":[{"type":"input_text", "text":"needle"}]}}),
        serde_json::json!({"type":"response_item", "payload":{"type":"message", "role":"system", "content":"needle"}}),
        serde_json::json!({"type":"response_item", "payload":{"type":"message", "role":"assistant", "content":"needle"}}),
        serde_json::json!({"type":"response_item", "payload":{"type":"message", "role":"user", "content":format!("needle {}EXCLUDE", "ordinary ".repeat(1_000))}}),
    ];
    let input = format!(
        "{}\n",
        records
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n")
    );
    fs::write(&source, &input).unwrap();
    let scan = || {
        let output = Command::new(env!("CARGO_BIN_EXE_telltale"))
            .args([
                "scan",
                "--once",
                "--allow-fixtures",
                "--no-local-config",
                "--no-default-rules",
                "--emit-activity",
                "--client",
                "codex",
                "--root",
            ])
            .arg(&root)
            .arg("--rules")
            .arg(&rules)
            .arg("--log-path")
            .arg(&log)
            .arg("--state-path")
            .arg(&state)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let summary = scan();
    assert_eq!(summary["detection_count"], 1);
    assert_eq!(fs::read_to_string(&source).unwrap(), input);
    let persisted = fs::read_to_string(&log).unwrap();
    assert!(!persisted.contains("SYNTHETIC-CLI-LONG-SECRET"));
    assert!(!persisted.contains("SYNTHETIC-CLI-PUNCT-SECRET"));
    let events = persisted
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    let detection = events
        .iter()
        .find(|event| event["event_type"] == "detection")
        .unwrap();
    assert_eq!(detection["risk_score"], 3);
    assert_eq!(detection["timeline_anchors"].as_array().unwrap().len(), 3);
    let hashes = detection["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["field"] == "user_context")
        .map(|e| e["hash"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert!(hashes.contains(&evidence_hash(&text).as_str()));
    assert!(hashes.contains(&evidence_hash(&punctuation).as_str()));
    assert!(hashes.contains(&evidence_hash("first\nsecond").as_str()));
    assert_eq!(scan()["detection_count"], 1);
    let before: Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
    let offset = fs::metadata(&log).unwrap().len() as usize;
    // More native units than the bytes read admit fail the whole source.
    fs::write(&source, "{}\n".repeat(1 << 19)).unwrap();
    let failed = scan();
    // CLI summary counts scanner errors in its detection stream.
    assert_eq!(failed["detection_count"], 1);
    assert_eq!(failed["activity_count"], 0);
    let after: Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
    for key in [
        "baseline_snapshots",
        "baseline_source_contributions",
        "sqlite_ingestion_cursors",
    ] {
        assert_eq!(before[key], after[key], "partial source committed {key}");
    }
    let persisted = fs::read_to_string(&log).unwrap();
    let late = &persisted[offset..];
    assert!(
        late.lines().any(
            |line| serde_json::from_str::<Value>(line).unwrap()["event_type"] == "scanner_error"
        )
    );
    assert!(!late.contains("SYNTHETIC-CLI-LONG-SECRET"));
    // Individually valid messages are reported as not evaluated when repeated
    // no-match scans cost more than twice the work the bytes read admit.
    let document = fs::read_to_string(&rules).unwrap();
    let repeated = (0..1_100)
        .map(|index| format!("title: Synthetic {index}\nid: 00000000-0000-4000-8000-{index:012}\nname: synthetic.no{index}\ntaxonomy: telltale\nlogsource:\n    product: ai_agent\n    category: message\ndetection:\n    selection:\n        - message.user_text|re: NEVER-MATCH\n    condition: selection\nlevel: low\ntelltale:\n    category: synthetic\n    score: 1\n    explanation: synthetic\n"))
        .collect::<Vec<_>>()
        .join("---\n");
    fs::write(&rules, &repeated).unwrap();
    let record = serde_json::json!({"type":"user", "session_id":"synthetic-session", "content":"x".repeat(60_000)}).to_string();
    fs::write(&source, format!("{}\n", vec![record; 16].join("\n"))).unwrap();
    let offset = fs::metadata(&log).unwrap().len() as usize;
    let partial = scan();
    let processing = &partial["source_processing"];
    assert_eq!(processing["parse_error_source_count"], 0);
    let left = processing["quarantined_unit_count"].as_u64().unwrap();
    assert!(left > 0 && left < 16, "{processing}");
    let after: Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
    for key in [
        "baseline_snapshots",
        "baseline_source_contributions",
        "sqlite_ingestion_cursors",
    ] {
        assert_eq!(before[key], after[key]);
    }
    let persisted = fs::read_to_string(&log).unwrap();
    let late = persisted[offset..]
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert!(
        late.iter()
            .any(|event| event["event_type"] == "scanner_error")
    );
    assert!(!late.iter().any(|event| event["event_type"] == "detection"));
    // Matching messages that cost more than that are detected as far as they
    // are evaluated.
    fs::write(&rules, format!("{document}---\n{repeated}")).unwrap();
    let record =
        serde_json::json!({"type":"user", "session_id":"synthetic-late-session", "content":punctuation})
            .to_string();
    fs::write(&source, format!("{}\n", vec![record; 1_024].join("\n"))).unwrap();
    let offset = fs::metadata(&log).unwrap().len() as usize;
    let partial = scan();
    let processing = &partial["source_processing"];
    assert_eq!(processing["parse_error_source_count"], 0);
    let left = processing["quarantined_unit_count"].as_u64().unwrap();
    assert!(left > 0 && left < 1_024, "{processing}");
    let after: Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
    for key in [
        "baseline_snapshots",
        "baseline_source_contributions",
        "sqlite_ingestion_cursors",
    ] {
        assert_eq!(before[key], after[key]);
    }
    let persisted = fs::read_to_string(&log).unwrap();
    assert!(!persisted.contains("SYNTHETIC-CLI-PUNCT-SECRET"));
    let late = persisted[offset..]
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    let detections = late.iter().filter(|e| e["event_type"] == "detection");
    assert_eq!(detections.count(), 1);
}

#[test]
fn canonical_codex_dns_exfil_projects_fixed_event3_evidence() {
    const COMMAND_HASH: &str = "e359841309a2ad6b6b698dbcd7f054a2d0470841a788ffb060b1763586b3ed7f";
    const OBSERVATION_HASH: &str =
        "b167d3da5f674468318c67cff289259acc0904c3a711e655bd1509d1499803e8";
    let root = tempdir().unwrap();
    let sessions = root.path().join("codex/sessions/2026/04");
    fs::create_dir_all(&sessions).unwrap();
    fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join(
            "tests/fixtures/session_stores/codex/sessions/2026/04/uc003-positive-dns-exfil.jsonl",
        ),
        sessions.join("uc003-positive-dns-exfil.jsonl"),
    )
    .unwrap();
    let scanned = telltale_core::Pipeline::builder()
        .build()
        .unwrap()
        .scan_root_detailed(
            root.path(),
            &telltale_core::DetailedEvaluationOptions::default(),
        )
        .unwrap();
    let detections = scanned
        .iter()
        .flat_map(|scan| &scan.events)
        .filter(|event| event.event_type == "detection")
        .collect::<Vec<_>>();
    assert_eq!(detections.len(), 1);
    let event = detections[0];
    assert_eq!(event.session_id, "uc003-positive-dns-exfil");
    assert_eq!(
        event.rule_ids,
        [
            "chain.shell_encoded_payload",
            "execution.encoded_payload",
            "execution.shell",
            "exfil.dns_encoding",
            "obfuscation.decode",
        ]
    );
    assert_eq!(event.risk_score, 130);

    let mut contributions = event
        .risk_contributions
        .iter()
        .map(|item| (item.id(), item.points()))
        .collect::<Vec<_>>();
    contributions.sort_unstable();
    assert_eq!(
        contributions,
        [
            ("chain.shell_encoded_payload", 10),
            ("execution.encoded_payload", 50),
            ("execution.shell", 15),
            ("exfil.dns_encoding", 55),
        ]
    );

    let mut evidence = event
        .evidence
        .iter()
        .map(|item| {
            (
                item.field.as_str(),
                item.hash.as_deref(),
                item.rule_id.as_deref(),
            )
        })
        .collect::<Vec<_>>();
    evidence.sort_unstable();
    let mut expected_evidence = [
        "execution.shell",
        "execution.encoded_payload",
        "exfil.dns_encoding",
        "obfuscation.decode",
    ]
    .into_iter()
    .flat_map(|rule| {
        [
            ("command", Some(COMMAND_HASH), Some(rule)),
            (
                "canonical_observation_id",
                Some(OBSERVATION_HASH),
                Some(rule),
            ),
        ]
    })
    .collect::<Vec<_>>();
    expected_evidence.extend([
        (
            "tool_kind",
            Some("ce635c4eabff5e4f56dba8fb1e39ca235530aa2b6b18533eef1af3862016c577"),
            Some("execution.shell"),
        ),
        (
            "canonical_observation_id",
            Some(OBSERVATION_HASH),
            Some("execution.shell"),
        ),
    ]);
    expected_evidence.sort_unstable();
    assert_eq!(evidence, expected_evidence);

    assert_eq!(event.timeline_anchors.len(), 1);
    assert_eq!(event.timeline_anchors[0].entry_index, 0);
    assert_eq!(event.timeline_anchors[0].rule_ids, event.rule_ids);
    assert_eq!(
        event.timeline_anchors[0].evidence_fields,
        ["command", "tool_kind"]
    );
}
