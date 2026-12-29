use std::path::PathBuf;

use telltale_schema::clients::{ClientId, SourceKind};
use telltale_schema::event::{
    ControlledMarker, DetectionEventInput, check_serialized_event_markers, detection_event,
};
use telltale_schema::scoring::{RiskContribution, RiskContributionType};
use telltale_schema::source::Source;

use super::{Allowlist, RuleCoverage, Suppression, suppress_covered_detection};

/// `routine.shell` is routine, and the others are not.
fn rules() -> RuleCoverage {
    let category = |(id, category): (&str, &str)| (id.to_string(), category.to_string());
    RuleCoverage {
        categories: [
            ("noisy.download", "download"),
            ("other.download", "download"),
            ("other.secret", "secret_access"),
            ("routine.shell", "execution"),
        ]
        .map(category)
        .into(),
        routine: ["routine.shell".to_string()].into(),
    }
}

fn source() -> Source {
    Source {
        client: ClientId::Codex,
        kind: SourceKind::Jsonl,
        source_id: "fixture".to_string(),
        path: PathBuf::from("fixture.jsonl"),
    }
}

fn event() -> telltale_schema::event::Event {
    detection_event(DetectionEventInput {
        risk_thresholds: Default::default(),
        client: ClientId::Codex,
        agent: None,
        model: None,
        provider: None,
        session_id: "session-a".to_string(),
        source_path_hash: "hash".to_string(),
        tool_name: Some("shell".to_string()),
        rule_ids: vec!["secret.env.read".to_string()],
        categories: vec!["secret_access".to_string()],
        detection_classes: vec!["security_detection".to_string()],
        signal_types: vec!["atomic".to_string()],
        analytic_intents: vec!["alert".to_string()],
        atlas_tags: Vec::new(),
        tags: vec!["secret".to_string()],
        evidence: Vec::new(),
        risk_contributions: vec![
            RiskContribution::new(
                "secret.env.read",
                RiskContributionType::DeterministicRule,
                90,
                "matched synthetic secret path",
            )
            .expect("contribution"),
        ],
        event_time: Some("2026-05-01T00:00:00.000Z".to_string()),
    })
    .expect("build detection event")
}

#[test]
fn suppression_requires_all_specified_criteria_to_match() {
    let allowlist = Allowlist {
        suppressions: vec![Suppression {
            name: Some("known-fixture".to_string()),
            clients: vec!["codex".to_string()],
            session_ids: vec!["session-a".to_string()],
            rule_ids: vec!["secret.env.read".to_string()],
            ..Suppression::default()
        }],
        ..Allowlist::default()
    };

    assert_eq!(
        allowlist
            .coverage_of(&source(), &event(), &rules())
            .expect("suppressed")
            .names,
        ["known-fixture"]
    );
}

/// Hosts that have not moved on get what they had, in the same events.
#[test]
fn the_deprecated_form_keeps_its_meaning() {
    let mut event = event();
    event.rule_ids = vec!["noisy.download".into(), "other.secret".into()];
    let entry = |entry: &str| {
        Allowlist::from_yaml(&format!("suppressions: [{entry}]"))
            .unwrap()
            .suppression_for(&source(), &event)
    };
    let found = entry("{name: d, rule_ids: [noisy.download]}").unwrap();
    assert_eq!(found.name, "d");
    assert!(entry("{name: c, categories: [secret_access]}").is_some());
    assert!(entry("{name: x, rule_ids: [noisy.download], categories: [download]}").is_none());
    let mut other = event.clone();
    super::suppress_detection(&mut event, &found);
    let names = vec!["d".to_string()];
    suppress_covered_detection(&mut other, &super::SuppressionCoverage { names });
    assert_eq!(event.severity, "informational");
    assert_eq!(
        serde_json::to_value(event.emittable()).unwrap(),
        serde_json::to_value(other.emittable()).unwrap()
    );
}

/// One rule that no entry covers keeps the detection whole.
#[test]
fn rule_entries_suppress_only_a_detection_they_cover_whole() {
    let found = |entries: &str, rule_ids: &[&str]| {
        let mut event = event();
        event.rule_ids = rule_ids.iter().map(|id| id.to_string()).collect();
        Allowlist::from_yaml(&format!("suppressions:\n{entries}"))
            .unwrap()
            .coverage_of(&source(), &event, &rules())
            .map(|found| found.names.join(" "))
    };
    let download = "- {name: d, rule_ids: [noisy.download]}\n";
    let category = "- {name: c, categories: [download]}\n";
    let chain = "- {name: h, rule_ids: [chain.synthetic]}\n";
    let two = format!("{download}{chain}");
    // The criteria of an entry hold for one rule, not for two of the session.
    let crossed = "- {name: x, rule_ids: [noisy.download], categories: [secret_access]}\n";
    let both = "- {name: b, rule_ids: [noisy.download], categories: [download]}\n";
    let other_client = "- {name: o, clients: [claude], categories: [download]}\n";
    let other_tool = "- {name: o, tool_names: [edit], categories: [download]}\n";
    let session = "- {name: s, session_ids: [session-a]}\n";
    let tool = "- {name: t, tool_names: [shell]}\n";
    for (entries, rule_ids, expected) in [
        (download, &["noisy.download"][..], Some("d")),
        (download, &["noisy.download", "routine.shell"], Some("d")),
        (download, &["noisy.download", "other.secret"], None),
        (download, &["noisy.download", "other.download"], None),
        (category, &["noisy.download", "other.download"], Some("c")),
        // A chain has no category, and does not fall with its steps.
        (category, &["noisy.download", "chain.synthetic"], None),
        (chain, &["noisy.download", "chain.synthetic"], None),
        (&two, &["noisy.download", "chain.synthetic"], Some("d h")),
        // Routine activity alone is not what the entry names.
        (download, &["routine.shell"], None),
        (crossed, &["noisy.download", "other.secret"], None),
        (both, &["noisy.download"], Some("b")),
        (other_client, &["noisy.download"], None),
        (other_tool, &["noisy.download"], None),
        (session, &["noisy.download", "other.secret"], Some("s")),
        (tool, &["noisy.download", "other.secret"], Some("t")),
    ] {
        assert_eq!(
            found(entries, rule_ids).as_deref(),
            expected,
            "{entries}{rule_ids:?}"
        );
    }
}

fn event_in_session(session_id: &str) -> telltale_schema::event::Event {
    let mut event = event();
    event.session_id = session_id.to_string();
    event
}

fn reported_session_id(event: &telltale_schema::event::Event) -> String {
    let emitted = serde_json::to_value(event.emittable()).expect("terminal event JSON");
    emitted["session_id"]
        .as_str()
        .expect("session id")
        .to_string()
}

fn session_allowlist(entry: &str) -> Allowlist {
    Allowlist {
        suppressions: vec![Suppression {
            name: Some("known-session".to_string()),
            session_ids: vec![entry.to_string()],
            ..Suppression::default()
        }],
        ..Allowlist::default()
    }
}

#[test]
fn session_entry_copied_from_an_event_suppresses_that_session() {
    let event = event_in_session("MixedCaseFixture01");
    let reported = reported_session_id(&event);
    assert_ne!(reported, event.session_id, "fixture must report a hash");

    for entry in [reported.as_str(), "MixedCaseFixture01"] {
        assert!(
            session_allowlist(entry)
                .coverage_of(&source(), &event, &rules())
                .is_some(),
            "entry {entry} must suppress"
        );
    }
}

#[test]
fn session_stored_under_another_sessions_reported_text_is_not_suppressed() {
    let reported = reported_session_id(&event_in_session("MixedCaseFixture01"));
    let allowlist = session_allowlist(&reported);
    let impostor = event_in_session(&reported);

    assert!(
        allowlist
            .coverage_of(&source(), &impostor, &rules())
            .is_none()
    );
    assert!(
        session_allowlist(&reported_session_id(&impostor))
            .coverage_of(&source(), &impostor, &rules())
            .is_some(),
        "the impostor's own reported id still suppresses it"
    );
}

#[test]
fn suppressed_detection_remains_a_detection_but_drops_risk() {
    let mut event = event();
    event.timeline_anchors = vec![telltale_schema::event::TimelineAnchor {
        entry_index: 3,
        rule_ids: vec!["secret.env.read".to_string()],
        categories: vec!["secret_access".to_string()],
        evidence_fields: vec!["tool_result".to_string()],
    }];
    let suppression_match = super::SuppressionCoverage {
        names: vec!["known-fixture".to_string()],
    };

    suppress_covered_detection(&mut event, &suppression_match);

    assert_eq!(event.event_type, "detection");
    assert_eq!(event.severity, "informational");
    assert_eq!(event.risk_score, 0);
    assert!(event.risk_contributions.is_empty());
    assert!(event.tags.iter().any(|tag| tag == "suppressed"));
    assert!(event.response.is_none());
    assert!(event.timeline_anchors.is_empty());
}

#[test]
fn suppression_keeps_raw_matching_values_but_terminal_bytes_hide_its_name() {
    let marker = "TT_PRIVACY_ALLOWLIST_25";
    let mut event = event();
    event.tool_name = Some(marker.to_string());
    let allowlist = Allowlist {
        suppressions: vec![Suppression {
            name: Some(marker.to_string()),
            tool_names: vec![marker.to_string()],
            ..Suppression::default()
        }],
        ..Allowlist::default()
    };

    let suppression = allowlist
        .coverage_of(&source(), &event, &rules())
        .expect("raw tool name must still match the allowlist");
    suppress_covered_detection(&mut event, &suppression);

    assert!(
        event
            .tags
            .iter()
            .any(|tag| tag == &format!("allowlist:{marker}"))
    );
    assert!(
        event
            .evidence
            .iter()
            .any(|evidence| evidence.field == "allowlist" && evidence.redacted_value == marker)
    );
    let bytes = serde_json::to_vec(&event.emittable()).expect("terminal event serialization");
    assert!(
        check_serialized_event_markers(
            &bytes,
            "allowlist-suppression",
            &[ControlledMarker {
                id: "allowlist-marker",
                value: marker,
            }],
        )
        .is_ok()
    );
}

#[test]
fn allowlist_does_not_mutate_non_detection_events() {
    let mut event = event();
    event.event_type = "process_chain".to_string();
    let original = event.clone();
    suppress_covered_detection(
        &mut event,
        &super::SuppressionCoverage {
            names: vec!["not-applicable".to_string()],
        },
    );
    assert_eq!(event.event_type, original.event_type);
    assert_eq!(event.risk_score, original.risk_score);
    assert_eq!(event.tags, original.tags);
    assert_eq!(event.response, original.response);
}

#[test]
fn suppression_provenance_is_explicit_and_does_not_include_criteria() {
    let markers = [
        "TT_PRIVACY_SUPPRESSION_CLIENT_39",
        "TT_PRIVACY_SUPPRESSION_SESSION_39",
        "TT_PRIVACY_SUPPRESSION_TOOL_39",
        "TT_PRIVACY_SUPPRESSION_RULE_39",
        "TT_PRIVACY_SUPPRESSION_CATEGORY_39",
        "TT_PRIVACY_SUPPRESSION_PATH_39",
    ];
    let allowlist = Allowlist::from_yaml(&format!(
            "version: 1\nsuppressions:\n  - name: known-fixture\n    clients: [{client}]\n    session_ids: [{session}]\n    tool_names: [{tool}]\n    rule_ids: [{rule}]\n    categories: [{category}]\n    source_path_hashes: [{path}]\n",
            client = markers[0],
            session = markers[1],
            tool = markers[2],
            rule = markers[3],
            category = markers[4],
            path = markers[5],
        ))
        .expect("allowlist");
    let provenance = allowlist.suppression_provenance().unwrap();
    assert_eq!(
        provenance.state,
        telltale_schema::provenance::ProducerSuppressionState::Configured
    );
    assert_eq!(
        provenance.canonicalization,
        telltale_schema::provenance::SUPPRESSION_V1_CANONICALIZATION
    );
    assert_eq!(provenance.count, 1);
    let serialized = serde_json::to_vec(&provenance).expect("provenance JSON");
    let serialized = String::from_utf8_lossy(&serialized);
    for marker in markers {
        assert!(!serialized.contains(marker));
    }
    assert_eq!(
        Allowlist::default().suppression_provenance().unwrap(),
        telltale_schema::provenance::ProducerSuppressionProvenance::none()
    );
}

#[test]
fn criterion_order_is_ignored_but_entry_order_is_preserved() {
    let first = Allowlist::from_yaml(
            "version: 1\nsuppressions:\n  - name: first\n    clients: [codex, claude, codex]\n  - name: second\n    categories: [b, a]\n",
        )
        .expect("allowlist")
        .suppression_provenance().unwrap();
    let reordered_criteria = Allowlist::from_yaml(
            "version: 1\nsuppressions:\n  - name: first\n    clients: [codex, claude]\n  - name: second\n    categories: [a, b]\n",
        )
        .expect("allowlist")
        .suppression_provenance().unwrap();
    assert_eq!(first.fingerprint, reordered_criteria.fingerprint);

    let changed_name = Allowlist::from_yaml(
            "version: 1\nsuppressions:\n  - name: renamed\n    clients: [claude, codex]\n  - name: second\n    categories: [a, b]\n",
        )
        .expect("allowlist")
        .suppression_provenance().unwrap();
    assert_ne!(first.fingerprint, changed_name.fingerprint);

    let reordered_entries = Allowlist::from_yaml(
            "version: 1\nsuppressions:\n  - name: second\n    categories: [a, b]\n  - name: first\n    clients: [claude, codex]\n",
        )
        .expect("allowlist")
        .suppression_provenance().unwrap();
    assert_ne!(first.fingerprint, reordered_entries.fingerprint);
}

#[test]
fn suppression_names_are_absent_from_public_provenance() {
    let marker = "TT_PRIVACY_SUPPRESSION_NAME_39";
    let allowlist = Allowlist::from_yaml(&format!(
        "version: 1\nsuppressions:\n  - name: '{marker}'\n    clients: [codex]\n"
    ))
    .expect("allowlist");
    let provenance = allowlist.suppression_provenance().unwrap();
    assert!(
        !serde_json::to_string(&provenance)
            .expect("JSON")
            .contains(marker)
    );
}
