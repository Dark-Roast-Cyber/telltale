//! Bundled rule text reaches an event as written. Redaction masks words such
//! as "credential" and "private key" in any text and does not know which text
//! is a bundled rule's, so the bundled rules word their text around them.

use telltale_schema::clients::ClientId;
use telltale_schema::event::{
    DetectionEventInput, Event, Event3Record, PrivacySanitizer, ProcessChainEventInput,
    ProcessContext, SanitizationContext, detection_event, process_chain_event,
    redact_sensitive_text,
};
use telltale_schema::scoring::{RiskContribution, RiskContributionType, normalize_risk_rationale};

use crate::package::bundled_community_package;
use crate::process_chain::bundled_process_chain_metadata;
use crate::{LoadedDefinition, bundled_default_rules};

/// The event as written, after a strict consumer accepted it.
fn emitted(event: &Event) -> serde_json::Value {
    let json = serde_json::to_vec(event).expect("serialize");
    Event3Record::from_json(&json).expect("a strict consumer accepts the event");
    serde_json::from_slice(&json).expect("JSON")
}

fn contribution(id: &str, text: &str) -> RiskContribution {
    // Rules that score nothing by default get a point: an override can score them.
    RiskContribution::new(
        id,
        RiskContributionType::DeterministicRule,
        1,
        redact_sensitive_text(text),
    )
    .expect("contribution")
}

fn event_with(id: &str, explanation: &str) -> Event {
    detection_event(DetectionEventInput {
        client: ClientId::Codex,
        agent: None,
        model: None,
        provider: None,
        session_id: "synthetic-session".to_owned(),
        source_path_hash: "a".repeat(64),
        tool_name: None,
        rule_ids: vec![id.to_owned()],
        categories: vec!["execution".to_owned()],
        detection_classes: vec!["security_detection".to_owned()],
        signal_types: vec!["atomic".to_owned()],
        analytic_intents: vec!["alert".to_owned()],
        atlas_tags: Vec::new(),
        tags: Vec::new(),
        evidence: Vec::new(),
        risk_contributions: vec![contribution(id, explanation)],
        event_time: None,
        risk_thresholds: Default::default(),
    })
    .expect("detection event")
}

fn process_event_with(id: &str, reason: &str) -> Event {
    process_chain_event(ProcessChainEventInput {
        client: ClientId::Codex,
        agent: None,
        model: None,
        provider: None,
        session_id: "synthetic-session".to_owned(),
        source_path_hash: "a".repeat(64),
        tool_name: None,
        rule_ids: vec![id.to_owned()],
        categories: vec!["execution".to_owned()],
        detection_classes: vec!["security_detection".to_owned()],
        signal_types: vec!["chain".to_owned()],
        analytic_intents: vec!["alert".to_owned()],
        tags: Vec::new(),
        evidence: Vec::new(),
        risk_contributions: vec![contribution(id, reason)],
        event_time: None,
        confidence: "low".to_owned(),
        detection_reason: reason.to_owned(),
        mitre_attack_techniques: Vec::new(),
        risk_entity_type: "session".to_owned(),
        risk_entity_value: Some("synthetic-session".to_owned()),
        process: ProcessContext {
            host: None,
            user: None,
            source_process_name: "cmd".to_owned(),
            source_process_path: None,
            source_process_id: None,
            source_process_command_line: None,
            target_process_name: "reg".to_owned(),
            target_process_path: None,
            target_process_id: None,
            target_process_command_line: None,
            parent_process_name: None,
            parent_process_path: None,
            source_event_id: None,
            source_process_inferred: false,
            rule_name: "synthetic".to_owned(),
            secondary_rule_ids: Vec::new(),
            investigation_fields: Vec::new(),
            falsepositives: Vec::new(),
            dedup_key: "synthetic".to_owned(),
            suppression_window_seconds: 0,
            rule_severity: "low".to_owned(),
            risk_adjustment: None,
        },
        risk_thresholds: Default::default(),
    })
    .expect("process-chain event")
}

/// Adds `id` and what became of its text to `changed`, unless it is `written`.
fn compare(changed: &mut Vec<String>, id: &str, what: &str, written: &str, shown: &str) {
    if written != shown {
        changed.push(format!("{id} {what}:\n  {written}\n  {shown}"));
    }
}

/// Compares a rationale in an event and in an action or hooks record with
/// `text` in the rationale's own character set and length, which the schema
/// fixes and which is no redaction.
fn compare_rationale(changed: &mut Vec<String>, id: &str, text: &str, event: &serde_json::Value) {
    let written = normalize_risk_rationale(text);
    let shown = event["risk_contributions"][0]["rationale"]
        .as_str()
        .expect("rationale");
    compare(changed, id, "event rationale", &written, shown);
    let record = PrivacySanitizer::try_sanitize_record_rationale(
        contribution(id, text).rationale(),
        &mut |_| Ok::<_, std::convert::Infallible>(()),
    )
    .unwrap();
    compare(changed, id, "record rationale", &written, &record);
}

fn compare_title(changed: &mut Vec<String>, id: &str, title: &str) {
    let shown = PrivacySanitizer::sanitize(SanitizationContext::Summary, title);
    compare(changed, id, "title", title, &shown);
}

#[test]
fn bundled_rule_text_is_emitted_as_written() {
    let core = bundled_default_rules().expect("core rules");
    let community = bundled_community_package().expect("community package");
    let definitions = core
        .definitions()
        .iter()
        .chain(
            community
                .documents()
                .iter()
                .flat_map(|rules| rules.definitions()),
        )
        .collect::<Vec<&LoadedDefinition>>();
    assert!(definitions.len() > 40, "{}", definitions.len());

    let mut changed = Vec::new();
    for definition in definitions {
        let id = definition.id();
        let title = definition.metadata().title.as_deref().expect("title");
        compare_title(&mut changed, id, title);
        let event = emitted(&event_with(id, definition.explanation()));
        compare_rationale(&mut changed, id, definition.explanation(), &event);
    }
    assert!(changed.is_empty(), "{}", changed.join("\n"));
}

#[test]
fn bundled_process_chain_text_is_emitted_as_written() {
    let rules = bundled_process_chain_metadata().expect("process-chain rules");
    assert!(!rules.is_empty());

    let mut changed = Vec::new();
    for rule in rules {
        compare_title(&mut changed, &rule.id, &rule.title);
        let event = emitted(&process_event_with(&rule.id, &rule.reason));
        let shown = event["detection_reason"].as_str().expect("reason");
        compare(&mut changed, &rule.id, "reason", &rule.reason, shown);
        compare_rationale(&mut changed, &rule.id, &rule.reason, &event);
    }
    assert!(changed.is_empty(), "{}", changed.join("\n"));
}

/// The bundled rules' old words stay masked in a rule that is not bundled:
/// nothing is exempt from redaction.
#[test]
fn a_custom_rule_text_is_still_masked() {
    let event = emitted(&event_with(
        "acme.custom",
        "Credential harvesting with a private key and an API token.",
    ));
    assert_eq!(
        event["risk_contributions"][0]["rationale"],
        "redacted-secret harvesting with a redacted-secret and an redacted-secret"
    );
}
