//! A scan-control stop that meets a capacity failure stays a stop, with no
//! finalized work and no advanced progress; failures that do not depend on
//! the stop are kept.

use super::*;
use std::time::Instant;
use telltale_detect::v2::{ScanControl, ScanStop};

fn batch(sessions: usize) -> AcquisitionBatch {
    AcquisitionBatch {
        quarantined: Vec::new(),
        bounded: Vec::new(),
        message_overlap_from: None,
        transcript_positions: Default::default(),
        source_scale: telltale_schema::observation::SourceScale::FLOOR,
        observations: (0..sessions)
            .map(|index| message(&format!("id{index}"), Some(&format!("session-{index}"))))
            .collect(),
        progress: AcquisitionProgress::OpenCodeSqlite {
            part_max_time_updated: Some(9_000),
        },
        accounting: SourceAccounting::default(),
    }
}

fn context<'a>(
    rules: &'a RuleV1CompatibilityPlan,
    pre_policy_rules: Option<&'a RuleV1CompatibilityPlan>,
    prior: &'a BaselineSnapshotStore,
) -> SourceContext<'a> {
    SourceContext {
        mcp_servers: &[],
        rules,
        pre_policy_rules,
        process: None,
        prior,
        baseline_deviation: Default::default(),
        tokenization: None,
        risk_thresholds: Default::default(),
    }
}

fn failure(
    stage: FailureStage,
    processing: ProcessingError,
) -> Result<SourceResult, SourceFailure> {
    Err(SourceFailure {
        stage,
        progress: AcquisitionProgress::None,
        acquisition: None,
        processing: Some(processing),
    })
}

/// A work budget whose evaluation observed a deadline stop, through the
/// real evaluation path.
fn stopped_work(context: SourceContext<'_>) -> EvaluationWorkBudget {
    let dir = tempdir().unwrap();
    let work = EvaluationWorkBudget::for_source(telltale_schema::observation::SourceScale::FLOOR)
        .with_control(ScanControl::new().with_deadline(Instant::now()));
    let result = finish_batch_with_work(
        &source(dir.path().join("stopped.jsonl")),
        &CorrelationId::source_reported("instance").unwrap(),
        batch(3),
        context,
        None,
        &work,
    )
    .unwrap();
    assert_eq!(result.interruption, Some(ScanStop::DeadlineExceeded));
    assert!(result.events.is_empty(), "no session finished");
    assert_eq!(work.interruption(), Some(ScanStop::DeadlineExceeded));
    work
}

fn assert_stopped_without_findings(result: &SourceResult, stop: ScanStop) {
    assert_eq!(result.interruption, Some(stop));
    assert!(result.events.is_empty() && result.action_findings.is_empty());
    assert!(result.occurrences.is_empty() && result.quarantined.is_empty());
    assert_eq!(result.completion, EvaluationCompletion::VisibilityLimited);
    assert_eq!(result.visibility_limits, [stop.visibility_limit()]);
    assert_eq!(
        result.accounting.coverage,
        telltale_sources::acquisition::AccountingCoverage::PartialSource
    );
    assert!(result.accounting.sessions.is_empty());
    assert!(matches!(
        result.baseline_replacement,
        BaselineReplacement::NoReplacement
    ));
    assert!(result.window_bytes.is_none() && result.message_overlap_from.is_none());
}

#[test]
fn a_stop_that_meets_projection_capacity_is_a_stop_not_a_failure() {
    let (rules, prior) = (plan("user_context"), BaselineSnapshotStore::default());
    let context = context(&rules, None, &prior);
    let work = stopped_work(context);
    let progress = AcquisitionProgress::OpenCodeSqlite {
        part_max_time_updated: Some(9_000),
    };
    for stage in [FailureStage::Evaluation, FailureStage::Projection] {
        let stopped = stopped_on_capacity(
            &failure(stage, ProcessingError::Bounds),
            &work,
            progress,
            context,
            None,
        )
        .expect("a capacity failure after a stop is reported as the stop");
        assert_stopped_without_findings(&stopped, ScanStop::DeadlineExceeded);
        assert_eq!(stopped.progress, progress, "kept for the record only");
        assert_eq!(stopped.semantic_provenance, rules.semantic_provenance());
    }
}

#[test]
fn a_stop_after_absorbed_work_exhaustion_is_a_stop_not_a_failure() {
    let (rules, prior) = (plan("user_context"), BaselineSnapshotStore::default());
    let context = context(&rules, None, &prior);
    let work = stopped_work(context);
    assert!(work.charge(usize::MAX).is_err());
    assert!(work.is_exhausted());
    // Exhaustion surfaces under any processing reason once it was absorbed.
    let stopped = stopped_on_capacity(
        &failure(FailureStage::Evaluation, ProcessingError::Evaluation),
        &work,
        AcquisitionProgress::None,
        context,
        None,
    )
    .expect("stop");
    assert_stopped_without_findings(&stopped, ScanStop::DeadlineExceeded);
}

#[test]
fn failures_that_do_not_depend_on_the_stop_are_kept() {
    let (rules, prior) = (plan("user_context"), BaselineSnapshotStore::default());
    let context = context(&rules, None, &prior);
    let work = stopped_work(context);
    for (stage, processing) in [
        (FailureStage::Activity, ProcessingError::Bounds),
        (FailureStage::Projection, ProcessingError::Projection),
        (
            FailureStage::Evaluation,
            ProcessingError::DuplicateObservation,
        ),
        (FailureStage::SourceScope, ProcessingError::Bounds),
    ] {
        assert!(
            stopped_on_capacity(
                &failure(stage, processing),
                &work,
                AcquisitionProgress::None,
                context,
                None
            )
            .is_none(),
            "{stage:?} {processing:?}"
        );
    }
    let acquisition = Err(SourceFailure {
        stage: FailureStage::Acquisition,
        progress: AcquisitionProgress::None,
        acquisition: Some(AcquisitionError::SourceRead),
        processing: None,
    });
    assert!(
        stopped_on_capacity(
            &acquisition,
            &work,
            AcquisitionProgress::None,
            context,
            None
        )
        .is_none()
    );
    // Without a stop, a capacity failure keeps its window handling.
    let uncontrolled =
        EvaluationWorkBudget::for_source(telltale_schema::observation::SourceScale::FLOOR);
    let capacity = failure(FailureStage::Projection, ProcessingError::Bounds);
    assert!(over_capacity(&capacity, &uncontrolled));
    assert!(
        stopped_on_capacity(
            &capacity,
            &uncontrolled,
            AcquisitionProgress::None,
            context,
            None
        )
        .is_none()
    );
}

#[test]
fn the_policy_comparison_never_carries_a_stop_into_a_result() {
    let dir = tempdir().unwrap();
    let source = source(dir.path().join("policy.jsonl"));
    let instance = CorrelationId::source_reported("instance").unwrap();
    let (effective, before) = (plan("user_context"), plan("assistant_context"));
    let prior = BaselineSnapshotStore::default();
    let run = |control: Option<ScanControl>| {
        let scale = telltale_schema::observation::SourceScale::FLOOR;
        let work = match control {
            Some(control) => EvaluationWorkBudget::for_source(scale).with_control(control),
            None => EvaluationWorkBudget::for_source(scale),
        };
        let result = finish_batch_with_work(
            &source,
            &instance,
            batch(3),
            context(&effective, Some(&before), &prior),
            None,
            &work,
        )
        .unwrap();
        (result, work)
    };
    let (uncontrolled, _) = run(None);
    assert!(uncontrolled.policy_accounting.is_some());
    // An unexpired control changes nothing, including the diagnostic.
    let far =
        ScanControl::new().with_deadline(Instant::now() + std::time::Duration::from_secs(3600));
    let (controlled, work) = run(Some(far));
    assert_eq!(controlled.interruption, None);
    assert_eq!(work.interruption(), None);
    assert_eq!(controlled.policy_accounting, uncontrolled.policy_accounting);
    assert_eq!(controlled.events.len(), uncontrolled.events.len());
    // After a stop there is no complete evaluation to compare against.
    let (stopped, _) = run(Some(ScanControl::new().with_deadline(Instant::now())));
    assert_eq!(stopped.interruption, Some(ScanStop::DeadlineExceeded));
    assert!(stopped.policy_accounting.is_none());
}
