//! How a session event adds up matches that lie far apart.

use super::super::*;
use serde_json::json;

/// A session that reads a key, makes many ordinary calls and then installs a
/// package: two findings that have nothing to do with each other.
fn unrelated_steps() -> (tempfile::TempDir, Source) {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join(".claude/projects/synthetic");
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("steps.jsonl");
    let mut commands = vec!["cat ~/.ssh/id_rsa"];
    commands.extend(["pwd"; 30]);
    commands.push("npm install left-pad");
    let mut lines = String::new();
    for (index, command) in commands.into_iter().enumerate() {
        let id = format!("call-{index}");
        for (role, content) in [
            (
                "assistant",
                json!({"type": "tool_use", "id": &id, "name": "Bash", "input": {"command": command}}),
            ),
            (
                "user",
                json!({"type": "tool_result", "tool_use_id": &id, "content": "ok"}),
            ),
        ] {
            let record = json!({
                "type": role, "sessionId": "steps-session",
                "timestamp": "2026-09-17T00:00:00Z",
                "message": {"role": role, "content": [content]},
            });
            lines.push_str(&format!("{record}\n"));
        }
    }
    std::fs::write(&path, lines).unwrap();
    let source = Source {
        client: ClientId::Claude,
        source_id: "claude.projects".into(),
        kind: SourceKind::Jsonl,
        path,
    };
    (root, source)
}

fn detection(scoring: Option<SessionScoring>, source: &Source) -> (Event, usize) {
    let builder = Pipeline::builder();
    let builder = match scoring {
        Some(scoring) => builder.session_scoring(scoring),
        None => builder,
    };
    let scan = builder
        .build()
        .unwrap()
        .scan_sources_detailed(
            std::slice::from_ref(source),
            &DetailedEvaluationOptions::default(),
        )
        .unwrap();
    let scan = &scan[0];
    let detections = scan.events.iter();
    let mut detections = detections.filter(|event| event.event_type == "detection");
    let event = detections.next().expect("a detection").clone();
    assert!(detections.next().is_none());
    (event, scan.action_findings.len())
}

#[test]
fn unrelated_findings_add_up_unless_the_host_asks_for_related_scoring() {
    let (_root, source) = unrelated_steps();
    let (related, actions) = detection(Some(SessionScoring::Related), &source);
    let (additive, additive_actions) = detection(None, &source);
    let ids = ["secret.private_key.read", "install.package_manager"];
    for event in [&related, &additive] {
        assert!(
            ids.iter()
                .all(|id| event.rule_ids.iter().any(|rule| rule == id))
        );
        let sum = event
            .risk_contributions
            .iter()
            .map(RiskContribution::points);
        assert_eq!(event.risk_score, sum.sum::<u64>());
    }
    let counted = |event: &Event| {
        let contributions = event.risk_contributions.iter();
        let ids = contributions.filter(|contribution| ids.contains(&contribution.id()));
        ids.count()
    };
    assert_eq!((counted(&related), counted(&additive)), (1, 2));
    assert!(related.risk_score < additive.risk_score);
    assert_eq!(related.rule_ids, additive.rule_ids);
    assert_eq!(related.evidence.len(), additive.evidence.len());
    // Actions are scored one by one, under either setting.
    assert_eq!(actions, additive_actions);
}

/// A session file that grew over 128 MiB is no longer held, and scored the same.
#[test]
fn related_scoring_of_a_large_session_file_is_that_of_a_small_one() {
    use std::io::Write;
    let (_root, source) = unrelated_steps();
    let scorings = [Some(SessionScoring::Related), None];
    let small = scorings.map(|scoring| detection(scoring, &source).0);
    let mut file = std::fs::File::options()
        .append(true)
        .open(&source.path)
        .unwrap();
    let spaces = " ".repeat(1 << 20);
    for _ in 0..128 {
        writeln!(file, r#"{{"type":"file-history-snapshot"}}{spaces}"#).unwrap();
    }
    let large = scorings.map(|scoring| detection(scoring, &source).0);
    for (small, large) in small.iter().zip(&large) {
        assert_eq!(small.risk_score, large.risk_score);
        assert_eq!(small.risk_contributions, large.risk_contributions);
        assert_eq!(small.rule_ids, large.rule_ids);
    }
    assert!(large[0].risk_score < large[1].risk_score);
}
