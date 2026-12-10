use super::*;
use telltale_schema::observation::{
    CanonicalObservationV2, CorrelationId, CorrelationIds, FactMetadata, Fidelity, IngestionMode,
    JsonValue, ObservationBody, ObservationStage, ObservedAt, SourceProvenance, ToolObservation,
};

const REQUESTED: ObservationStage = ObservationStage::ToolRequested;
const STARTED: ObservationStage = ObservationStage::ToolExecutionStarted;
const COMPLETED: ObservationStage = ObservationStage::ToolExecutionCompleted;
const RETURNED: ObservationStage = ObservationStage::ToolResultReturned;

/// The linked entry of each tool record, given as its call id and stage.
fn links(records: &[(Option<&str>, ObservationStage)]) -> Vec<Option<usize>> {
    let observations = records
        .iter()
        .enumerate()
        .map(|(index, (call_id, stage))| {
            let mut correlation = CorrelationIds::new();
            if let Some(call_id) = call_id {
                correlation =
                    correlation.with_call_id(CorrelationId::source_reported(*call_id).unwrap());
            }
            CanonicalObservationV2::builder(
                ObservationBody::Tool(
                    ToolObservation::new().with_result(JsonValue::string("synthetic")),
                ),
                *stage,
                ObservedAt::new("2026-09-18T00:00:00Z").unwrap(),
                SourceProvenance::new(
                    IngestionMode::SessionStore,
                    "claude_code",
                    "claude.projects",
                    Fidelity::FullNative,
                )
                .unwrap()
                .with_native_id(format!("record-{index}"))
                .unwrap(),
            )
            .session_id(CorrelationId::source_reported("synthetic-session").unwrap())
            .correlation(correlation)
            .fact_metadata("tool.result", FactMetadata::reported().unwrap())
            .build()
            .unwrap()
        })
        .collect::<Vec<_>>();
    build_content_free_canonical_timeline(&observations, "claude")
        .unwrap()
        .entries
        .iter()
        .map(|entry| entry.linked_entry_index)
        .collect()
}

#[test]
fn a_call_links_to_its_first_result_and_each_result_to_the_call() {
    let (a, b) = (Some("call-a"), Some("call-b"));
    assert_eq!(links(&[(a, REQUESTED), (a, RETURNED)]), [Some(1), Some(0)]);
    assert_eq!(
        links(&[(a, REQUESTED), (a, RETURNED), (a, RETURNED)]),
        [Some(1), Some(0), Some(0)]
    );
    // Another call between them keeps its own pair.
    assert_eq!(
        links(&[
            (a, REQUESTED),
            (b, REQUESTED),
            (a, RETURNED),
            (b, RETURNED),
            (a, RETURNED),
        ]),
        [Some(2), Some(3), Some(0), Some(1), Some(0)]
    );
}

#[test]
fn a_call_id_that_is_not_one_call_before_its_results_links_nothing() {
    let a = Some("call-a");
    for (case, records) in [
        ("no result", vec![(a, REQUESTED)]),
        ("no call", vec![(a, RETURNED), (a, RETURNED)]),
        (
            "two calls, one result",
            vec![(a, REQUESTED), (a, REQUESTED), (a, RETURNED)],
        ),
        (
            "reused id",
            vec![(a, REQUESTED), (a, RETURNED), (a, REQUESTED), (a, RETURNED)],
        ),
        (
            "repeated lifecycle stages",
            vec![
                (a, REQUESTED),
                (a, STARTED),
                (a, COMPLETED),
                (a, RETURNED),
                (a, RETURNED),
            ],
        ),
        (
            "result before the call",
            vec![(a, RETURNED), (a, REQUESTED)],
        ),
        (
            "results on both sides of the call",
            vec![(a, RETURNED), (a, REQUESTED), (a, RETURNED)],
        ),
        (
            "no call id",
            vec![(None, REQUESTED), (None, RETURNED), (None, RETURNED)],
        ),
    ] {
        assert_eq!(links(&records), vec![None; records.len()], "{case}");
    }
}
