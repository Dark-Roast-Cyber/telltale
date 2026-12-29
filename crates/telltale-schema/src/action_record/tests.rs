use super::*;
use serde_json::json;

use crate::event::redact_sensitive_text;

fn digest(prefix: &str, fill: char) -> String {
    format!("{prefix}{}", fill.to_string().repeat(64))
}

fn record() -> ActionRecordV1 {
    ActionRecordV1 {
        schema: ACTION_RECORD_V1_ID.into(),
        telltale_version: "0.7.0-rc.3".into(),
        semantic_identity: digest("semantic:v1:sha256:", 'b'),
        client: "codex".into(),
        source_id: "codex.sessions".into(),
        source_path_hash: digest("", 'd'),
        session_id: Some("0199a2b4-5c6d-7e8f-9a0b-1c2d3e4f5a6b".into()),
        session_event_id: Some("telltale-0f8fad5b-d9cb-469f-a165-70867728950e".into()),
        coordinate: digest("obs:v2:sha256:", 'a'),
        replay_identity: Some(digest("replay:v1:sha256:", 'e')),
        detector_kind: "rule_v1_action".into(),
        finding_kind: "correlation".into(),
        observation_family: ObservationFamily::Tool,
        stage: ObservationStage::ToolRequested,
        tool_name: Some("Bash".into()),
        occurred_at: Some("2026-10-20T12:00:01.000Z".into()),
        timeline_index: 1,
        severity: "high".into(),
        promotion_score: 65,
        rule_ids: vec![
            "network.download".into(),
            "chain.download_then_execute".into(),
        ],
        categories: vec!["network".into(), "execution".into()],
        contributions: vec![
            ActionRecordContribution {
                id: "network.download".into(),
                contribution_type: RiskContributionType::DeterministicRule,
                points: 15,
                rationale: "download command".into(),
            },
            ActionRecordContribution {
                id: "chain.download_then_execute".into(),
                contribution_type: RiskContributionType::ChainModifier,
                points: 50,
                rationale: "linked download".into(),
            },
        ],
        evidence: vec![ActionRecordEvidence {
            field: "command".into(),
            rule_id: "network.download".into(),
            redacted_value: "curl -fsSL https://downloads.example.invalid/setup.sh".into(),
            highlight: Some(ActionRecordHighlight { start: 0, end: 4 }),
            elided_before: false,
            elided_after: false,
        }],
        supporting_observation_ids: vec![digest("obs:v2:sha256:", 'a')],
        canonical_findings: vec![
            ActionRecordFinding {
                finding_id: digest("fnd:v2:sha256:", 'c'),
                signal_ids: vec![digest("sig:v2:sha256:", '1')],
                observation_ids: vec![digest("obs:v2:sha256:", 'a')],
                detector_id: "network.download".into(),
                finding_kind: "security_detection".into(),
                category: "network".into(),
                severity: "medium".into(),
                risk_points: Some(15),
            },
            ActionRecordFinding {
                finding_id: digest("fnd:v2:sha256:", 'f'),
                signal_ids: vec![digest("sig:v2:sha256:", '2')],
                observation_ids: vec![digest("obs:v2:sha256:", 'a')],
                detector_id: "chain.download_then_execute".into(),
                finding_kind: "correlation".into(),
                category: "execution".into(),
                severity: "high".into(),
                risk_points: Some(50),
            },
        ],
        context: vec![ActionRecordContext {
            offset: -1,
            kind: "assistant_message".into(),
            stage: ObservationStage::MessageObserved,
            occurred_at: None,
            tool_name: None,
            redacted_text: "I will install the tool".into(),
        }],
    }
}

fn bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

fn rejected(value: Value) -> ActionRecordError {
    ActionRecordV1::from_json(&bytes(&value)).unwrap_err()
}

#[test]
fn record_round_trips_through_the_strict_consumer() {
    let record = record();
    record.validate().unwrap();
    let text = serde_json::to_vec(&record).unwrap();
    assert_eq!(ActionRecordV1::from_json(&text).unwrap(), record);
}

#[test]
fn every_key_is_serialized_even_when_absent() {
    let mut record = record();
    record.session_id = None;
    record.session_event_id = None;
    record.replay_identity = None;
    record.tool_name = None;
    record.occurred_at = None;
    let value = serde_json::to_value(&record).unwrap();
    for key in [
        "session_id",
        "session_event_id",
        "replay_identity",
        "tool_name",
        "occurred_at",
    ] {
        assert_eq!(value[key], Value::Null, "{key}");
    }
    assert_eq!(ActionRecordV1::from_json(&bytes(&value)).unwrap(), record);
}

#[test]
fn consumer_rejects_versions_unknown_fields_and_malformed_input() {
    let base = serde_json::to_value(record()).unwrap();

    let mut version = base.clone();
    version["schema"] = json!("telltale.action.v2");
    assert_eq!(
        rejected(version).category(),
        ActionRecordErrorCategory::Version
    );

    let mut unknown = base.clone();
    unknown["host_field"] = json!(1);
    assert_eq!(rejected(unknown).code(), "schema_mismatch");

    let mut nested = base.clone();
    nested["evidence"][0]["raw"] = json!("value");
    assert_eq!(rejected(nested).code(), "schema_mismatch");

    let mut missing = base.clone();
    missing.as_object_mut().unwrap().remove("occurred_at");
    assert_eq!(rejected(missing).code(), "schema_mismatch");

    let error = ActionRecordV1::from_json(b"{not json").unwrap_err();
    assert_eq!(error.category(), ActionRecordErrorCategory::Malformed);

    let oversized = vec![b' '; ACTION_RECORD_MAX_INPUT_BYTES + 1];
    assert_eq!(
        ActionRecordV1::from_json(&oversized).unwrap_err().code(),
        "input_too_large"
    );
}

#[test]
fn consumer_rejects_values_the_producer_cannot_emit() {
    let base = serde_json::to_value(record()).unwrap();
    let cases: [(&str, Value, &str); 7] = [
        ("coordinate", json!("obs:v2:sha256:ABC"), "schema_mismatch"),
        (
            "replay_identity",
            json!("replay:v2:sha256:00"),
            "schema_mismatch",
        ),
        ("stage", json!("tool_ran"), "schema_mismatch"),
        ("promotion_score", json!(66), "promotion_score_mismatch"),
        ("stage", json!("message_observed"), "incompatible_stage"),
        ("tool_name", json!("Not A Tool"), "invalid_time_or_tool"),
        ("occurred_at", json!("yesterday"), "invalid_time_or_tool"),
    ];
    for (key, value, code) in cases {
        let mut changed = base.clone();
        changed[key] = value;
        assert_eq!(rejected(changed).code(), code, "{key}");
    }

    let mut context = base.clone();
    context["context"][0]["redacted_text"] = json!("x".repeat(MAX_REDACTED_TEXT_BYTES + 1));
    assert_eq!(rejected(context).code(), "schema_mismatch");

    let mut multibyte = base.clone();
    // 200 characters, 600 bytes: within the schema's character bound only.
    multibyte["context"][0]["redacted_text"] = json!("\u{2603}".repeat(200));
    assert_eq!(rejected(multibyte).code(), "context_too_large");
}

#[test]
fn consumer_rejects_highlights_that_do_not_locate_text() {
    let base = serde_json::to_value(record()).unwrap();
    let mut none = base.clone();
    none["evidence"][0]["highlight"] = Value::Null;
    ActionRecordV1::from_json(&bytes(&none)).unwrap();

    let mut multibyte = base.clone();
    multibyte["evidence"][0]["redacted_value"] = json!("\u{2603} curl");
    multibyte["evidence"][0]["highlight"] = json!({ "start": 4, "end": 8 });
    let accepted = ActionRecordV1::from_json(&bytes(&multibyte)).unwrap();
    let evidence = &accepted.evidence[0];
    assert_eq!(
        evidence.highlight.unwrap().slice(&evidence.redacted_value),
        Some("curl")
    );

    let invalid = [
        (json!({ "start": 4, "end": 4 }), "invalid_highlight"),
        (json!({ "start": 5, "end": 4 }), "invalid_highlight"),
        (json!({ "start": 0, "end": 99 }), "invalid_highlight"),
        // Inside the three-byte snowman.
        (json!({ "start": 1, "end": 8 }), "invalid_highlight"),
        (json!({ "start": 0, "end": 2 }), "invalid_highlight"),
        (json!({ "start": 0, "end": 513 }), "schema_mismatch"),
        (
            json!({ "start": 0, "end": 4, "text": "curl" }),
            "schema_mismatch",
        ),
        (json!([0, 4]), "schema_mismatch"),
    ];
    for (highlight, code) in invalid {
        let mut changed = multibyte.clone();
        changed["evidence"][0]["highlight"] = highlight.clone();
        assert_eq!(rejected(changed).code(), code, "{highlight}");
    }
    for key in ["highlight", "elided_before", "elided_after"] {
        let mut missing = base.clone();
        missing["evidence"][0].as_object_mut().unwrap().remove(key);
        assert_eq!(rejected(missing).code(), "schema_mismatch", "{key}");
    }
}

#[test]
fn consumer_rejects_summaries_its_findings_do_not_support() {
    let base = serde_json::to_value(record()).unwrap();
    let cases: [(&str, Value); 9] = [
        ("/severity", json!("critical")),
        ("/finding_kind", json!("atomic")),
        ("/rule_ids", json!(["network.download"])),
        ("/categories", json!(["network"])),
        (
            "/supporting_observation_ids",
            json!([digest("obs:v2:sha256:", 'a'), digest("obs:v2:sha256:", '9')]),
        ),
        ("/occurred_at", Value::Null),
        ("/contributions/1/points", json!(49)),
        ("/evidence/0/rule_id", json!("execution.shell")),
        (
            "/canonical_findings/1/finding_id",
            json!(digest("fnd:v2:sha256:", 'c')),
        ),
    ];
    for (pointer, value) in cases {
        let mut changed = base.clone();
        *changed.pointer_mut(pointer).unwrap() = value;
        if pointer == "/contributions/1/points" {
            changed["promotion_score"] = json!(64);
        }
        let error = rejected(changed);
        assert_eq!(error.code(), "inconsistent_findings", "{pointer}");
        assert_eq!(error.category(), ActionRecordErrorCategory::Semantic);
    }
}

/// The points of a finding are part of the score, so a record that leaves out their
/// contribution states too low a score, however well its own sum adds up.
#[test]
fn consumer_requires_the_contribution_of_every_finding_with_points() {
    let base = serde_json::to_value(record()).unwrap();
    for (left_out, score) in [(0, 50), (1, 15)] {
        let mut changed = base.clone();
        let contributions = changed["contributions"].as_array_mut().unwrap();
        contributions.remove(left_out);
        changed["promotion_score"] = json!(score);
        assert_eq!(rejected(changed).code(), "inconsistent_findings");
    }
    let mut none = base.clone();
    none["contributions"] = json!([]);
    none["promotion_score"] = json!(0);
    assert_eq!(rejected(none.clone()).code(), "inconsistent_findings");

    // Another finding of the same rule does not have the contribution of the first.
    let mut twice = base;
    let mut again = twice["canonical_findings"][0].clone();
    again["finding_id"] = json!(digest("fnd:v2:sha256:", '3'));
    let findings = twice["canonical_findings"].as_array_mut().unwrap();
    findings.push(again);
    assert_eq!(rejected(twice).code(), "inconsistent_findings");

    // Findings without points need none.
    for points in [Value::Null, json!(0)] {
        for finding in none["canonical_findings"].as_array_mut().unwrap() {
            finding["risk_points"] = points.clone();
        }
        ActionRecordV1::from_json(&bytes(&none)).unwrap();
    }
}

/// A process chain is one finding, with one contribution where it has points.
#[test]
fn consumer_accepts_process_chains_with_and_without_points() {
    let mut chain = serde_json::to_value(record()).unwrap();
    chain["detector_kind"] = json!("process_chain");
    chain["replay_identity"] = Value::Null;
    chain["rule_ids"] = json!(["chain.download_then_execute"]);
    chain["categories"] = json!(["execution"]);
    chain["evidence"] = json!([]);
    for field in ["canonical_findings", "contributions"] {
        chain[field].as_array_mut().unwrap().remove(0);
    }
    chain["promotion_score"] = json!(50);
    ActionRecordV1::from_json(&bytes(&chain)).unwrap();

    chain["contributions"] = json!([]);
    chain["promotion_score"] = json!(0);
    assert_eq!(rejected(chain.clone()).code(), "inconsistent_findings");
    chain["canonical_findings"][0]["risk_points"] = json!(0);
    ActionRecordV1::from_json(&bytes(&chain)).unwrap();
}

#[test]
fn errors_carry_no_input_text() {
    let mut value = serde_json::to_value(record()).unwrap();
    value["tool_name"] = json!("PRIVATE-MARKER tool");
    let error = rejected(value);
    let rendered = format!("{error} {error:?}");
    assert!(!rendered.contains("PRIVATE-MARKER"), "{rendered}");
}

#[test]
fn delivery_key_prefers_replay_identity_and_is_pinned() {
    // Hosts persist these keys, so the derivation is pinned like a schema.
    let replayed = record();
    assert_eq!(
        replayed.delivery_key(),
        "delivery:v1:sha256:b9da5ae4aa0ca5029b827f00a6a4ea911ec2fe9a8d94f2a54424f6d8bcf2d08a"
    );
    let mut moved = replayed.clone();
    moved.source_path_hash = digest("", '7');
    moved.coordinate = digest("obs:v2:sha256:", '8');
    assert_eq!(moved.delivery_key(), replayed.delivery_key());

    let mut unreplayed = replayed.clone();
    unreplayed.replay_identity = None;
    assert_eq!(
        unreplayed.delivery_key(),
        "delivery:v1:sha256:82f455395b36c551a69c908dd5ba74eec5c6e69cffc99465b276d03d459606db"
    );
    let mut reordered = unreplayed.clone();
    reordered.canonical_findings.reverse();
    assert_eq!(reordered.delivery_key(), unreplayed.delivery_key());

    let mut other_store = unreplayed.clone();
    other_store.source_path_hash = digest("", '7');
    let mut other_action = unreplayed.clone();
    other_action.coordinate = digest("obs:v2:sha256:", '8');
    // One tool call can carry several process-chain actions on one coordinate.
    let mut other_finding = unreplayed.clone();
    other_finding.canonical_findings[0].finding_id = digest("fnd:v2:sha256:", '6');
    let mut other_rules = replayed.clone();
    other_rules.semantic_identity = digest("semantic:v1:sha256:", '9');
    let keys = [
        &replayed,
        &unreplayed,
        &other_store,
        &other_action,
        &other_finding,
        &other_rules,
    ]
    .map(ActionRecordV1::delivery_key);
    assert_eq!(keys.iter().collect::<BTreeSet<_>>().len(), keys.len());
}

#[test]
fn delivery_aliases_add_the_source_bound_key_and_are_pinned() {
    let replayed = record();
    assert_eq!(
        replayed.delivery_aliases(),
        [
            "delivery:v1:sha256:b9da5ae4aa0ca5029b827f00a6a4ea911ec2fe9a8d94f2a54424f6d8bcf2d08a",
            "delivery:v1:sha256:82f455395b36c551a69c908dd5ba74eec5c6e69cffc99465b276d03d459606db",
        ]
    );
    let mut unreplayed = replayed.clone();
    unreplayed.replay_identity = None;
    assert_eq!(unreplayed.delivery_aliases(), [unreplayed.delivery_key()]);
    // Withdrawal and its reverse share the source-bound alias.
    assert!(
        replayed
            .delivery_aliases()
            .contains(&unreplayed.delivery_key())
    );
    // A copy elsewhere shares only the replay alias.
    let mut copy = replayed.clone();
    copy.source_path_hash = digest("", '7');
    copy.coordinate = digest("obs:v2:sha256:", '8');
    let copy = copy.delivery_aliases();
    assert_eq!(copy[0], replayed.delivery_key());
    assert!(!replayed.delivery_aliases().contains(&copy[1]));
}

#[test]
fn consumer_rejects_text_that_redaction_would_change() {
    let base = serde_json::to_value(record()).unwrap();
    // A synthetic AWS access key ID: high-confidence, so always redacted.
    let secret = "AKIAPRIVATEMARKER234";
    for pointer in [
        "/context/0/redacted_text",
        "/evidence/0/redacted_value",
        "/contributions/0/rationale",
    ] {
        let mut changed = base.clone();
        *changed.pointer_mut(pointer).unwrap() = json!(format!("key {secret}"));
        let error = rejected(changed);
        assert_eq!(error.code(), "unredacted_text", "{pointer}");
        assert!(!format!("{error} {error:?}").contains(secret));
    }

    let mut redacted = base.clone();
    redacted["context"][0]["redacted_text"] =
        json!(redact_sensitive_text(&format!("key {secret}")));
    ActionRecordV1::from_json(&bytes(&redacted)).unwrap();
}

/// What the producer writes where it withholds record text its readers would
/// refuse: an empty excerpt with both sides elided and no highlight, empty context
/// text, and the default rationale.
#[test]
fn consumer_accepts_withheld_record_text() {
    use crate::scoring::DEFAULT_RISK_RATIONALE;
    let mut wire = serde_json::to_value(record()).unwrap();
    for (pointer, form) in [
        ("/evidence/0/redacted_value", json!("")),
        ("/evidence/0/highlight", Value::Null),
        ("/evidence/0/elided_before", json!(true)),
        ("/evidence/0/elided_after", json!(true)),
        ("/context/0/redacted_text", json!("")),
        ("/contributions/0/rationale", json!(DEFAULT_RISK_RATIONALE)),
    ] {
        *wire.pointer_mut(pointer).unwrap() = form;
    }
    let record = ActionRecordV1::from_json(&bytes(&wire)).unwrap();
    record.validate().unwrap();
    assert_eq!(serde_json::to_value(&record).unwrap(), wire);
}

#[test]
fn published_schema_matches_the_embedded_copy() {
    // The repository mirror is absent from the published crate.
    let published = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/action-record-v1.schema.json");
    if published.is_file() {
        assert_eq!(
            std::fs::read_to_string(published).unwrap(),
            ACTION_RECORD_V1_SCHEMA
        );
    }
}

#[test]
fn v1_schema_is_frozen() {
    // A record version is frozen from the first release tag that carries it:
    // after that, a schema change is a new version and a new type, never an
    // edit of v1.
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(ACTION_RECORD_V1_SCHEMA.as_bytes());
    let hex = digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    assert_eq!(
        hex,
        "f5fb4146939b25b0d7b210d1ffb3d2c4080a638a2e222e7162aee5ed0b1bc48e"
    );
}

#[test]
fn schema_vocabularies_match_the_rust_types() {
    let schema: Value = serde_json::from_str(ACTION_RECORD_V1_SCHEMA).unwrap();
    let names = |values: Vec<Value>| -> Vec<String> {
        values
            .into_iter()
            .map(|value| value.as_str().unwrap().to_owned())
            .collect()
    };
    let enumerated =
        |pointer: &str| names(schema.pointer(pointer).unwrap().as_array().unwrap().clone());

    // v1 is frozen (`v1_schema_is_frozen`): its client vocabulary is the
    // explicit v1 list, never a silent enum edit. A newer client is left out
    // of v1 records instead (`ACTION_RECORD_V1_CLIENTS`).
    let clients = crate::action_record::ACTION_RECORD_V1_CLIENTS
        .iter()
        .map(|client| Value::from(client.as_str()))
        .collect();
    assert_eq!(enumerated("/properties/client/enum"), names(clients));
    assert_eq!(
        &crate::clients::ClientId::ALL[..crate::action_record::ACTION_RECORD_V1_CLIENTS.len()],
        crate::action_record::ACTION_RECORD_V1_CLIENTS,
        "v1 clients keep their declaration order and later clients are appended"
    );

    let families = ObservationFamily::ALL
        .iter()
        .map(|family| serde_json::to_value(family).unwrap())
        .collect();
    assert_eq!(enumerated("/$defs/family/enum"), names(families));

    let stages = all_stages()
        .iter()
        .map(|stage| serde_json::to_value(stage).unwrap())
        .collect();
    assert_eq!(enumerated("/$defs/stage/enum"), names(stages));

    let contribution_types = [
        RiskContributionType::DeterministicRule,
        RiskContributionType::ChainModifier,
        RiskContributionType::BaselineDeviation,
    ]
    .iter()
    .map(|kind| serde_json::to_value(kind).unwrap())
    .collect();
    assert_eq!(
        enumerated("/$defs/contribution/properties/type/enum"),
        names(contribution_types)
    );
}

#[test]
fn consumer_rejects_older_unredacted_windows_paths_and_accepts_redacted_records() {
    let base = record();
    let expected_delivery_key = base.delivery_key();
    let base_wire = serde_json::to_value(&base).unwrap();

    for (case, legacy_text) in [
        r"dir \Device\HarddiskVolume3\Users\SyntheticUser\notes.txt",
        r"dir \\fileserver\\share\notes.txt",
        "open C:/Users",
        r"dir ~\My Docs\SyntheticUser\notes.txt",
    ]
    .into_iter()
    .enumerate()
    {
        let mut evidence_wire = base_wire.clone();
        evidence_wire["evidence"][0]["redacted_value"] = json!(legacy_text);
        evidence_wire["evidence"][0]["highlight"] = Value::Null;
        assert_eq!(
            ActionRecordV1::from_json(&bytes(&evidence_wire))
                .map(|_| ())
                .map_err(|error| error.code()),
            Err("unredacted_text"),
            "evidence case {case}"
        );

        let mut context_wire = base_wire.clone();
        context_wire["context"][0]["redacted_text"] = json!(legacy_text);
        assert_eq!(
            ActionRecordV1::from_json(&bytes(&context_wire))
                .map(|_| ())
                .map_err(|error| error.code()),
            Err("unredacted_text"),
            "context case {case}"
        );

        let mut rationale_wire = base_wire.clone();
        rationale_wire["contributions"][0]["rationale"] = json!(legacy_text);
        assert_eq!(
            ActionRecordV1::from_json(&bytes(&rationale_wire))
                .map(|_| ())
                .map_err(|error| error.code()),
            Err("unredacted_text"),
            "rationale case {case}"
        );

        let mut redacted_wire = base_wire.clone();
        redacted_wire["evidence"][0]["redacted_value"] = json!(redact_sensitive_text(legacy_text));
        redacted_wire["evidence"][0]["highlight"] = Value::Null;
        redacted_wire["context"][0]["redacted_text"] = json!(redact_sensitive_text(legacy_text));
        redacted_wire["contributions"][0]["rationale"] = json!(redact_sensitive_text(legacy_text));
        let accepted = ActionRecordV1::from_json(&bytes(&redacted_wire))
            .expect("redacted record must be accepted");
        assert_eq!(accepted.delivery_key(), expected_delivery_key);
    }
}

/// Every stage, in declaration order. The match fails to compile when a
/// stage is added, so the schema enum cannot silently drift.
fn all_stages() -> Vec<ObservationStage> {
    use ObservationStage::*;
    let all = vec![
        MessageObserved,
        InferenceRequested,
        InferenceStarted,
        InferenceCompleted,
        InferenceFailed,
        ToolProposed,
        ToolRequested,
        ToolExecutionStarted,
        ToolExecutionCompleted,
        ToolResultReturned,
        DefinitionChanged,
        McpInventoryChanged,
        ProcessObserved,
        FileObserved,
        NetworkObserved,
        BrowserObserved,
        RuntimeObserved,
        RuntimeChanged,
        SessionOpened,
        SessionUpdated,
        SessionClosed,
        OtherObserved,
    ];
    for stage in &all {
        match stage {
            MessageObserved
            | InferenceRequested
            | InferenceStarted
            | InferenceCompleted
            | InferenceFailed
            | ToolProposed
            | ToolRequested
            | ToolExecutionStarted
            | ToolExecutionCompleted
            | ToolResultReturned
            | DefinitionChanged
            | McpInventoryChanged
            | ProcessObserved
            | FileObserved
            | NetworkObserved
            | BrowserObserved
            | RuntimeObserved
            | RuntimeChanged
            | SessionOpened
            | SessionUpdated
            | SessionClosed
            | OtherObserved => {}
        }
    }
    all
}

#[test]
fn consumer_reads_stored_text_cut_inside_a_marker() {
    // 0.8.1 cuts this text three bytes into the marker after `token=`, a
    // fixed point of its sanitizer, so stored records hold it. The producer
    // still emits that text, so 0.8.1 consumers read new records too.
    let filler = "x-".repeat(256)[..491].to_owned();
    let stored = format!("{filler} token=[re[truncated]");
    let source = format!("{filler} token=synthetic-value {}", "y-".repeat(300));
    assert_eq!(redact_sensitive_text(&source), stored);
    let unsanitized = format!("AKIAPRIVATEMARKER234 {}", &stored[21..]);
    let base = serde_json::to_value(record()).unwrap();
    for pointer in ["/context/0/redacted_text", "/evidence/0/redacted_value"] {
        for (text, expected) in [(&stored, Ok(())), (&unsanitized, Err("unredacted_text"))] {
            let mut wire = base.clone();
            *wire.pointer_mut(pointer).unwrap() = json!(text);
            assert_eq!(
                ActionRecordV1::from_json(&bytes(&wire))
                    .map(|_| ())
                    .map_err(|error| error.code()),
                expected,
                "{pointer}"
            );
        }
    }
}

type Known = std::collections::BTreeMap<String, String>;

/// Checks one record as a host does, and stores what the check gives.
fn hand_over(known: &mut Known, record: &ActionRecordV1) -> DeliveryNews {
    let lookup = |key: &str| Ok::<_, ()>(known.get(key).cloned());
    let check = record.check_delivered(lookup).unwrap();
    known.extend(
        check
            .entries()
            .map(|(key, value)| (key.into(), value.into())),
    );
    check.news().clone()
}

fn saying(rule_ids: &[&str], severity: &str) -> ActionRecordV1 {
    let mut record = record();
    record.rule_ids = rule_ids.iter().map(|id| (*id).to_owned()).collect();
    record.severity = severity.into();
    record
}

fn more(rule_ids: &[&str], severity_raised: bool) -> DeliveryNews {
    let rule_ids = rule_ids.iter().map(|id| (*id).to_owned()).collect();
    DeliveryNews::More {
        rule_ids,
        severity_raised,
    }
}

#[test]
fn an_action_is_news_when_it_says_more_than_all_before_it() {
    let mut known = Known::new();
    for (record, expected) in [
        (saying(&["exfil.upload"], "medium"), DeliveryNews::New),
        (saying(&["exfil.upload"], "medium"), DeliveryNews::Known),
        (
            saying(&["chain.found", "exfil.upload"], "high"),
            more(&["chain.found"], true),
        ),
        // Less than before is no news, and is not forgotten either.
        (saying(&["exfil.upload"], "medium"), DeliveryNews::Known),
        (saying(&["file.read"], "low"), more(&["file.read"], false)),
        // All of it came before, in parts.
        (
            saying(&["chain.found", "file.read", "exfil.upload"], "high"),
            DeliveryNews::Known,
        ),
        (saying(&["exfil.upload"], "critical"), more(&[], true)),
    ] {
        assert_eq!(
            hand_over(&mut known, &record),
            expected,
            "{:?}",
            record.rule_ids
        );
    }
}

#[test]
fn a_known_action_is_compared_under_every_alias() {
    let mut known = Known::new();
    let mut withdrawn = saying(&["exfil.upload"], "medium");
    withdrawn.replay_identity = None;
    assert_eq!(hand_over(&mut known, &withdrawn), DeliveryNews::New);
    assert_eq!(
        hand_over(&mut known, &saying(&["exfil.upload"], "medium")),
        DeliveryNews::Known
    );
    // The identity's alias now holds it too, for a copy in another source.
    let mut copy = saying(&["chain.found", "exfil.upload"], "medium");
    copy.source_path_hash = digest("", '7');
    assert_eq!(hand_over(&mut known, &copy), more(&["chain.found"], false));
    assert_eq!(
        hand_over(
            &mut known,
            &saying(&["chain.found", "exfil.upload"], "medium")
        ),
        DeliveryNews::Known
    );
    // Other rules are another action.
    let mut other = saying(&["exfil.upload"], "medium");
    other.semantic_identity = digest("semantic:v1:sha256:", 'c');
    assert_eq!(hand_over(&mut known, &other), DeliveryNews::New);
}

/// A host that kept keys alone, a damaged value and a later version: said to be so
/// once, never as an error and never as known.
#[test]
fn a_key_without_a_readable_value_never_hides_an_action() {
    let record = saying(&["exfil.upload"], "medium");
    let long = format!(
        r#"{{"version":1,"severity":"low","rule_ids":["{}"]}}"#,
        "x".repeat(200_000)
    );
    let later = r#"{"version":2,"severity":"critical","rule_ids":["exfil.upload"]}"#;
    // Each could hide the record if it counted: by its severity, by its rules or by
    // saying that there were more rules.
    let damaged = [
        r#"{"version":1,"severity":"severe","rule_ids":["exfil.upload"]}"#,
        r#"{"version":1,"severity":null,"rule_ids":["exfil.upload"]}"#,
        r#"{"version":1,"rule_ids":["exfil.upload"]}"#,
        r#"{"version":1,"severity":"critical","rule_ids":[]}"#,
        r#"{"version":1,"severity":"critical","rule_ids":["exfil.upload",""]}"#,
        r#"{"version":1,"severity":"critical","rule_ids":["exfil.upload","exfil.upload"]}"#,
        r#"{"version":1,"severity":"critical","rule_ids":["file.read","exfil.upload"]}"#,
        r#"{"version":1,"severity":"critical","rule_ids":["file.read"],"more_rules":true}"#,
        r#"{"version":1,"severity":"critical","rule_ids":["exfil.upload"],"other":1}"#,
    ];
    for stored in ["", "{", later, &long].into_iter().chain(damaged) {
        let mut known = Known::new();
        let mut withdrawn = record.clone();
        withdrawn.replay_identity = None;
        known.insert(withdrawn.delivery_key(), stored.to_owned());
        assert_eq!(hand_over(&mut known, &record), DeliveryNews::ContentUnknown);
        assert_eq!(hand_over(&mut known, &record), DeliveryNews::Known);
        // One value that can be read says what is known.
        known.insert(record.delivery_key(), stored.to_owned());
        assert_eq!(hand_over(&mut known, &record), DeliveryNews::Known);
    }
    assert_eq!(record.check_delivered(|_| Err("store")), Err("store"));
}

#[test]
fn only_what_changes_is_to_be_written() {
    let mut known = Known::new();
    let written = |known: &Known, record: &ActionRecordV1| {
        let lookup = |key: &str| Ok::<_, ()>(known.get(key).cloned());
        record.check_delivered(lookup).unwrap().entries().count()
    };
    let record = saying(&["exfil.upload"], "medium");
    assert_eq!(written(&known, &record), 2);
    hand_over(&mut known, &record);
    assert_eq!(written(&known, &record), 0);
    // A known action in another source has one key more.
    let mut copy = record.clone();
    copy.source_path_hash = digest("", '7');
    assert_eq!(written(&known, &copy), 1);
    assert_eq!(hand_over(&mut known, &copy), DeliveryNews::Known);
    assert_eq!(written(&known, &copy), 0);
    assert_eq!(
        written(&known, &saying(&["chain.found", "exfil.upload"], "medium")),
        2
    );
}

/// Copies of one call share what was said of it. A chain that only one of them
/// completes is news once, also where the call has no replay identity any more.
#[test]
fn what_a_copy_said_hides_no_chain_of_another_call() {
    let mut known = Known::new();
    let first = saying(&["chain.a", "exfil.upload"], "high");
    assert_eq!(hand_over(&mut known, &first), DeliveryNews::New);
    let mut fork = saying(&["exfil.upload"], "medium");
    fork.source_path_hash = digest("", '7');
    assert_eq!(hand_over(&mut known, &fork), DeliveryNews::Known);
    fork.rule_ids.push("chain.b".into());
    assert_eq!(hand_over(&mut known, &fork), more(&["chain.b"], false));
    // Without the identity the key holds what was found, so the values that the fork's
    // own key took over from the other file do not answer for a new chain.
    fork.replay_identity = None;
    fork.rule_ids.push("chain.a".into());
    fork.canonical_findings[0].finding_id = digest("fnd:v2:sha256:", '9');
    assert_eq!(hand_over(&mut known, &fork), DeliveryNews::New);
    // Calls without a replay identity share nothing between sources.
    let mut alone = first;
    alone.replay_identity = None;
    alone.source_path_hash = digest("", '6');
    assert_eq!(hand_over(&mut known, &alone), DeliveryNews::New);
}

#[test]
fn a_stored_value_is_bounded_and_keeps_what_the_record_says() {
    let of = |from: usize| {
        let mut record = saying(&[], "low");
        record.rule_ids = (from..from + 256)
            .map(|n| format!("rule.{}{n:0>3}", "a_".repeat(40)))
            .collect();
        record
    };
    for (first, second) in [(of(0), of(200)), (of(200), of(0))] {
        let mut known = Known::new();
        assert_eq!(hand_over(&mut known, &first), DeliveryNews::New);
        let news = hand_over(&mut known, &second);
        assert!(matches!(news, DeliveryNews::More { rule_ids, .. } if rule_ids.len() == 200));
        // Not every rule has room any more. It is quiet then, whichever comes.
        for record in [&first, &second, &first, &second] {
            assert_eq!(hand_over(&mut known, record), DeliveryNews::Known);
        }
        let mut raised = first.clone();
        raised.severity = "high".into();
        assert_eq!(hand_over(&mut known, &raised), more(&[], true));
        assert!(known.values().all(|value| value.len() < 64 * 1024));
    }
}
