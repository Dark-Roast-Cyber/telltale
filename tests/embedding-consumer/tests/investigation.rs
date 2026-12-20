//! The unstable `investigation` feature from an external crate: an action's
//! `OccurrenceId` anchors context in the detection's session.
#![cfg(feature = "investigation")]

use serde_json::json;
use telltale_core::investigation::{
    ContextAnchor, ContextContent, ContextInvestigationRequest, ContextInvestigationResult,
    InvestigationConfig, OccurrenceId, SessionInvestigator,
};
use telltale_core::{DetailedEvaluationOptions, Event3Record, Pipeline, discover_sources};

const RULE: &str = "title: synthetic\nid: 1523429f-99fb-4ca1-85ff-dfa1ea08477d\nname: synthetic.target\ntaxonomy: telltale\nlogsource:\n    product: ai_agent\n    category: message\ndetection:\n    selection:\n        - message.user_text|re: 'needle'\n    condition: selection\nlevel: low\ntelltale:\n    category: synthetic\n    score: 1\n    explanation: 'synthetic'\n";

#[test]
fn an_action_occurrence_id_anchors_its_session_context() {
    let root = tempfile::tempdir().unwrap();
    let projects = root.path().join("claude/projects");
    std::fs::create_dir_all(&projects).unwrap();
    let rows = ["first needle", "ordinary prose", "second needle"]
        .iter()
        .enumerate()
        .map(|(index, text)| {
            let row = json!({"type": "user", "uuid": format!("user-{index}"),
                "sessionId": "synthetic-session",
                "timestamp": format!("2026-09-17T00:00:0{index}Z"),
                "message": {"role": "user", "content": text}});
            format!("{row}\n")
        })
        .collect::<String>();
    std::fs::write(projects.join("context.jsonl"), rows).unwrap();
    let source = discover_sources(root.path())
        .unwrap()
        .into_iter()
        .find(|source| source.source_id == "claude.projects")
        .unwrap();
    let pipeline = Pipeline::builder()
        .without_bundled_defaults()
        .rules_document(RULE)
        .build()
        .unwrap();
    let scan = pipeline
        .scan_sources_detailed(&[source], &DetailedEvaluationOptions::default())
        .unwrap()
        .remove(0);
    assert_eq!(scan.action_findings.len(), 2);
    let detection = scan
        .events
        .iter()
        .find(|event| event.event_type == "detection")
        .unwrap();
    let record = Event3Record::from_json(&serde_json::to_vec(detection).unwrap()).unwrap();
    let investigator = SessionInvestigator::new(InvestigationConfig::new(root.path()));
    for finding in &scan.action_findings {
        let id = OccurrenceId::from_action_finding(finding);
        assert_eq!(id.as_str(), finding.observation_id());
        let result = investigator.investigate_context(&ContextInvestigationRequest {
            event: &record,
            anchor: ContextAnchor::Occurrence(id),
            before: 0,
            after: 0,
            content: ContextContent {
                user_text: true,
                ..ContextContent::default()
            },
        });
        let ContextInvestigationResult::Found(found) = result else {
            panic!("{:?}", result.reason_code())
        };
        assert_eq!(found.anchor_index, finding.timeline_index());
        let [entry] = found.entries.as_slice() else {
            panic!("{} entries", found.entries.len())
        };
        assert!(entry.text.as_deref().unwrap().contains("needle"));
    }
}
