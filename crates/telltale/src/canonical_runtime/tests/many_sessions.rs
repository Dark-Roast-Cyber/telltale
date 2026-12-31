//! A source with more sessions than are evaluated.
use super::*;
use telltale_sources::acquisition::{AccountingCoverage, TranscriptPositions};

fn batch(
    observations: Vec<telltale_schema::observation::CanonicalObservationV2>,
) -> AcquisitionBatch {
    AcquisitionBatch {
        quarantined: Vec::new(),
        bounded: Vec::new(),
        message_overlap_from: None,
        row_times: None,
        session_positions: None,
        more_sessions: Vec::new(),
        look_back: Vec::new(),
        skipped_contributions: 0,
        transcript_positions: TranscriptPositions::Index,
        source_scale: telltale_schema::observation::SourceScale::FLOOR,
        observations,
        progress: AcquisitionProgress::None,
        accounting: SourceAccounting {
            coverage: AccountingCoverage::CompleteSource,
            ..Default::default()
        },
    }
}

fn evaluate(
    observations: Vec<telltale_schema::observation::CanonicalObservationV2>,
    work: &EvaluationWorkBudget,
) -> Result<SourceResult, SourceFailure> {
    evaluate_target("user_context", observations, work)
}

fn evaluate_target(
    target: &str,
    observations: Vec<telltale_schema::observation::CanonicalObservationV2>,
    work: &EvaluationWorkBudget,
) -> Result<SourceResult, SourceFailure> {
    finish_batch_with_work(
        &source("synthetic".into()),
        &CorrelationId::source_reported("instance").unwrap(),
        batch(observations),
        SourceContext {
            risk_thresholds: Default::default(),
            mcp_servers: &[],
            rules: &plan(target),
            pre_policy_rules: Some(&plan(target)),
            process: None,
            prior: &BaselineSnapshotStore::default(),
            baseline_deviation: Default::default(),
            tokenization: None,
            large_source_bytes: Default::default(),
        },
        None,
        work,
    )
}

/// Actions that were not read make the coverage partial, though every rule of the
/// session read its text.
#[cfg(debug_assertions)]
#[test]
fn a_source_whose_actions_were_not_all_read_is_covered_in_part() {
    for (read, coverage) in [
        (true, AccountingCoverage::CompleteSource),
        (false, AccountingCoverage::PartialSource),
    ] {
        let mut work = EvaluationWorkBudget::default().limiting_output();
        if !read {
            work = work.without_action_work();
        }
        // The source has no work left when it starts.
        work.charge(256 << 20).unwrap();
        let (rules, prior) = (plan("user_context"), BaselineSnapshotStore::default());
        let result = finish_batch_with_work(
            &source("synthetic".into()),
            &CorrelationId::source_reported("instance").unwrap(),
            batch(vec![message("m", Some("s"))]),
            super::unlisted_text::context(&rules, &prior),
            Some(&Default::default()),
            &work,
        )
        .unwrap();
        assert_eq!(result.omissions.unread_observations, usize::from(!read));
        assert!(result.quarantined.is_empty());
        assert_eq!(result.accounting.coverage, coverage);
    }
}

/// One message in each session, then a second one in the first: that one is
/// evaluated whole, and the two after it not at all.
#[test]
fn the_sessions_written_last_are_evaluated_whole() {
    let one_each = |sessions: usize| {
        (0..sessions).map(|at| message(&format!("m{at}"), Some(&format!("s{at:05}"))))
    };
    let shows = || EvaluationWorkBudget::default().limiting_output();
    let whole = evaluate(one_each(MAX_EVALUATED_SESSIONS).collect(), &shows()).unwrap();
    assert_eq!(whole.completion, EvaluationCompletion::Complete);
    assert!(matches!(whole.policy_accounting, Some(Ok(_))));
    assert_eq!(
        whole.accounting.coverage,
        AccountingCoverage::CompleteSource
    );
    assert!(whole.quarantined.is_empty() && whole.sessions_left_out.count() == 0);

    let again = message("m-again", Some("s00000"));
    let observations = one_each(MAX_EVALUATED_SESSIONS + 2).chain([again]);
    let observations = observations.collect::<Vec<_>>();
    let result = evaluate(observations.clone(), &shows()).unwrap();
    assert_eq!(result.events.len(), MAX_EVALUATED_SESSIONS);
    let left_out = ["s00001", "s00002"];
    assert!(result.sessions_left_out.ids.iter().eq(left_out));
    let listed = result.quarantined.iter();
    let listed = listed.map(|unit| {
        (
            unit.session_id.as_deref().unwrap(),
            &*unit.native_id,
            unit.code,
        )
    });
    let expected = [("s00001", "m1"), ("s00002", "m2")]
        .map(|(session, id)| (session, id, EVALUATION_CAPACITY_EXCEEDED));
    assert_eq!(listed.collect::<Vec<_>>(), expected);
    assert_eq!(
        result.accounting.coverage,
        AccountingCoverage::PartialSource
    );
    assert_eq!(result.completion, EvaluationCompletion::VisibilityLimited);
    // What the rules' policy leaves out is not known of a part.
    assert!(matches!(result.policy_accounting, Some(Err(_))));
    // Every match of the first session is behind its detection.
    let matches = |result: &SourceResult| {
        let mut events = result.events.iter();
        let first = events.find(|event| event.session_id == "s00000").unwrap();
        let mut matches = result.detection_matches.iter();
        let matches = matches.find(|matches| matches.event_id == first.event_id);
        matches.unwrap().rule_digests.clone()
    };
    let alone = [&observations[0], observations.last().unwrap()].map(Clone::clone);
    let alone = evaluate(alone.to_vec(), &shows()).unwrap();
    assert_eq!(matches(&result), matches(&alone));
    assert_ne!(matches(&result), matches(&whole));

    // A window is read in smaller parts before anything is left out, also when
    // nothing in it matches.
    let smaller = EvaluationWorkBudget::default();
    let quiet = "assistant_context";
    let fits = one_each(MAX_EVALUATED_SESSIONS).collect();
    assert!(evaluate_target(quiet, fits, &EvaluationWorkBudget::default()).is_ok());
    let failure = evaluate_target(quiet, observations.clone(), &smaller);
    let failure = failure.map(|_| ()).unwrap_err();
    assert_eq!(failure.stage, FailureStage::Evaluation);
    assert_eq!(failure.processing, Some(ProcessingError::Bounds));

    // What stays keeps its place in the transcript.
    let mut batch = batch(observations);
    let places = places(&batch);
    let evaluated = latest_sessions(&batch, &places).unwrap();
    leave_out(&mut batch, &places, &evaluated);
    let positions = [0, 1, MAX_EVALUATED_SESSIONS].map(|at| batch.transcript_positions.get(at));
    assert_eq!(
        positions,
        [Some(0), Some(3), Some(MAX_EVALUATED_SESSIONS as u64 + 2)]
    );
}

/// In a source that is not read in the order it was written, the times decide. A
/// row that does not tell one, or has no session, is not hidden by others.
#[test]
fn times_decide_where_the_order_does_not() {
    let row = |at: usize, session: Option<&str>| message(&format!("m{at}"), session);
    let sessions = (0..MAX_EVALUATED_SESSIONS + 2).map(|at| format!("s{at:05}"));
    let mut observations = sessions
        .enumerate()
        .map(|(at, session)| row(at, Some(&session)))
        .collect::<Vec<_>>();
    observations.push(row(9_999, None));
    let mut batch = batch(observations);
    let newest_first = (0..batch.observations.len() as i64)
        .rev()
        .collect::<Vec<_>>();
    let left_out = |batch: &AcquisitionBatch, places: &[i64]| {
        let evaluated = latest_sessions(batch, places).unwrap();
        let places = evaluated
            .iter()
            .enumerate()
            .filter(|(_, evaluated)| !**evaluated);
        places.map(|(place, _)| place).collect::<Vec<_>>()
    };
    assert_eq!(left_out(&batch, &places(&batch)), [0, 1, 2]);
    let last = batch.observations.len() - 1;
    assert_eq!(left_out(&batch, &newest_first), [last - 2, last - 1, last]);
    let evaluated = latest_sessions(&batch, &newest_first).unwrap();
    let sessions = leave_out(&mut batch, &newest_first, &evaluated);
    assert_eq!((sessions.ids.len(), sessions.without_id), (2, 1));
    assert_eq!(sessions.latest, 2);
    // These rows do not say where in the store they are.
    batch.row_times = Some(vec![Some(1); last + 1]);
    assert!(places(&batch).iter().all(|place| *place == i64::MAX));
}
