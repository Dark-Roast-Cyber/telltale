//! Per-pipeline Event 3 severity bands.

use super::super::*;

/// One rule worth 40 points: `low` under the default bands.
const RULE: &str = "title: synthetic\nid: 0d8b3c55-5a2e-4b8e-9d0c-6f1f6d7c2a41\nname: synthetic.forty\ntaxonomy: telltale\nlogsource:\n    product: ai_agent\n    category: message\ndetection:\n    selection:\n        - message.user_text|re: 'needle'\n    condition: selection\nlevel: low\ntelltale:\n    category: synthetic\n    score: 40\n    explanation: 'synthetic'\n    analytic_intent: alert\n    detection_class: security_detection\n    signal_type: atomic\n    tags: [synthetic]\n";

const NARROW: RiskThresholds = RiskThresholds {
    low: 10,
    medium: 20,
    high: 30,
    critical: 100,
};

fn fixture() -> (tempfile::TempDir, Source) {
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join(".claude/projects/synthetic");
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("bands.jsonl");
    std::fs::write(
        &path,
        "{\"type\":\"user\",\"sessionId\":\"bands-session\",\"timestamp\":\"2026-09-17T00:00:00Z\",\"message\":{\"role\":\"user\",\"content\":\"needle\"}}\n",
    )
    .unwrap();
    let source = Source {
        client: ClientId::Claude,
        source_id: "claude.projects".into(),
        kind: SourceKind::Jsonl,
        path,
    };
    (root, source)
}

fn pipeline(thresholds: Option<RiskThresholds>) -> Pipeline {
    let builder = Pipeline::builder()
        .without_bundled_defaults()
        .rules_document(RULE);
    match thresholds {
        Some(thresholds) => builder.risk_thresholds(thresholds),
        None => builder,
    }
    .build()
    .unwrap()
}

fn event<'a>(scan: &'a SourceScan, event_type: &str) -> &'a Event {
    scan.events
        .iter()
        .find(|event| event.event_type == event_type)
        .unwrap_or_else(|| panic!("no {event_type} event"))
}

#[test]
fn default_bands_are_20_50_70_90() {
    let pipeline = Pipeline::builder().build().unwrap();
    assert_eq!(
        pipeline.risk_thresholds(),
        RiskThresholds {
            low: 20,
            medium: 50,
            high: 70,
            critical: 90,
        }
    );
}

#[test]
fn pipelines_in_one_process_project_the_same_findings_with_their_own_bands() {
    let (_root, source) = fixture();
    let options = DetailedEvaluationOptions::default();
    let default = pipeline(None);
    let narrow = pipeline(Some(NARROW));
    // Interleave the builds' scans: neither pipeline leaks its bands into the other.
    let first = default
        .scan_sources_detailed(std::slice::from_ref(&source), &options)
        .unwrap();
    let second = narrow
        .scan_sources_detailed(std::slice::from_ref(&source), &options)
        .unwrap();
    let again = default
        .scan_sources_detailed(std::slice::from_ref(&source), &options)
        .unwrap();

    for scan in [&first[0], &again[0]] {
        let detection = event(scan, "detection");
        assert_eq!(detection.risk_score, 40);
        assert_eq!(detection.severity, "low");
    }
    let detection = event(&second[0], "detection");
    assert_eq!(detection.risk_score, 40);
    assert_eq!(detection.severity, "high");

    // Bands change severity only: rule points, findings and replay identity
    // are the same.
    let findings = |scan: &SourceScan| {
        scan.action_findings
            .iter()
            .map(|finding| {
                (
                    finding.observation_id().to_owned(),
                    finding.replay_identity().cloned(),
                    finding.rule_ids().to_vec(),
                    finding.promotion_score(),
                    finding.severity(),
                )
            })
            .collect::<Vec<_>>()
    };
    assert!(!first[0].action_findings.is_empty());
    assert_eq!(findings(&first[0]), findings(&second[0]));
    assert_eq!(
        event(&first[0], "detection").risk_contributions,
        event(&second[0], "detection").risk_contributions
    );
}

/// The controlled scans run the same projection as the detailed scan, so a
/// control that never stops changes no band.
#[test]
fn controlled_scans_project_with_the_pipeline_bands() {
    let (root, source) = fixture();
    let options = DetailedEvaluationOptions::default();
    let control = ScanControl::new();
    for (thresholds, severity) in [(None, "low"), (Some(NARROW), "high")] {
        let pipeline = pipeline(thresholds);
        let batch = pipeline
            .scan_sources_controlled(std::slice::from_ref(&source), &options, &control)
            .unwrap();
        let rooted = pipeline
            .scan_root_controlled(root.path(), &options, &control)
            .unwrap();
        let resuming = pipeline
            .scan_source_resuming_controlled(&source, None, &options, &control)
            .unwrap();
        assert!(batch.stopped.is_none() && rooted.stopped.is_none());
        assert_eq!(rooted.scans.len(), 1);
        for scan in [&batch.scans[0], &rooted.scans[0], &resuming] {
            assert!(scan.interruption.is_none());
            let detection = event(scan, "detection");
            assert_eq!(detection.risk_score, 40);
            assert_eq!(detection.severity, severity);
        }
    }
}

#[test]
fn activity_projection_uses_the_pipeline_bands() {
    let (_root, source) = fixture();
    // A zero-point activity is `informational` by default and `low` when
    // the low band starts at zero.
    let zero_low = RiskThresholds {
        low: 0,
        ..RiskThresholds::default()
    };
    let default = pipeline(None)
        .scan_sources_detailed(
            std::slice::from_ref(&source),
            &DetailedEvaluationOptions::default(),
        )
        .unwrap();
    let banded = pipeline(Some(zero_low))
        .scan_sources_detailed(
            std::slice::from_ref(&source),
            &DetailedEvaluationOptions::default(),
        )
        .unwrap();
    assert_eq!(event(&default[0], "activity").risk_score, 0);
    assert_eq!(event(&default[0], "activity").severity, "informational");
    assert_eq!(event(&banded[0], "activity").severity, "low");
}

#[test]
fn decreasing_bands_fail_build_with_a_closed_code() {
    for thresholds in [
        RiskThresholds {
            low: 51,
            ..RiskThresholds::default()
        },
        RiskThresholds {
            medium: 71,
            ..RiskThresholds::default()
        },
        RiskThresholds {
            high: 91,
            ..RiskThresholds::default()
        },
    ] {
        let error = Pipeline::builder()
            .risk_thresholds(thresholds)
            .build()
            .err()
            .expect("decreasing bands rejected");
        assert!(matches!(error, PipelineError::InvalidRiskThresholds));
        assert_eq!(error.to_string(), "pipeline_invalid_risk_thresholds");
        assert!(std::error::Error::source(&error).is_none());
    }
    let equal = RiskThresholds {
        low: 50,
        medium: 50,
        high: 50,
        critical: 50,
    };
    assert_eq!(
        Pipeline::builder()
            .risk_thresholds(equal)
            .build()
            .unwrap()
            .risk_thresholds(),
        equal
    );
}
