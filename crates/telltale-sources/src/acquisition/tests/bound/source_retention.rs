//! A source that would retain more than its budget reads the largest of its
//! records with less of their calls' values, and loses no call.

use super::*;
use crate::acquisition::{CanonicalCollector, Retention, largest_within};
use telltale_schema::observation::{
    FactMetadata, Fidelity, IngestionMode, MessageObservation, MessageRole, ObservationError,
    ObservationStage, SourceProvenance,
};

/// Text of tools that no table lists goes first, of every record if need be;
/// then the largest records lose more. Each step goes only as far as the budget
/// asks.
#[test]
fn the_largest_records_lose_values_first() {
    let message = |bytes: usize| -> Result<_, ObservationError> {
        let text = "x".repeat(bytes);
        let message = MessageObservation::new(MessageRole::User)
            .with_content(JsonValue::try_from_source_message_text(&text)?);
        let source = SourceProvenance::new(
            IngestionMode::SessionStore,
            "synthetic",
            "synthetic",
            Fidelity::PartialStructured,
        )?
        .with_native_id("synthetic")?;
        let mut builder = CanonicalObservationV2::builder(
            ObservationBody::Message(message),
            ObservationStage::MessageObserved,
            options().observed_at,
            source,
        );
        for path in ["message.role", "message.content"] {
            builder = builder.fact_metadata(path, FactMetadata::reported()?);
        }
        builder.build()
    };
    // Each record is small or, as far as it keeps its values, of its own size:
    // `true` for values of a tool that a table lists.
    let retained = |sizes: &[(usize, bool)]| {
        let runs = std::cell::Cell::new(0);
        let (observations, left_out) =
            CanonicalCollector::retain_source(SourceScale::FLOOR, false, |source| {
                runs.set(runs.get() + 1);
                let mut left_out = 0;
                for (size, listed) in sizes {
                    let record = largest_within(source.room(), |unit| {
                        let kept = match unit.retention() {
                            Retention::Full => true,
                            Retention::Listed => *listed,
                            Retention::Small => false,
                        };
                        unit.push(message(if kept { *size } else { 1_000.min(*size) })?)
                    })?;
                    left_out += usize::from(source.extend(record).is_err());
                }
                Ok::<_, ObservationError>(left_out)
            })
            .unwrap();
        let kept = observations.iter().map(|o| match o.body() {
            ObservationBody::Message(message) => match message.content() {
                Some(JsonValue::String(text)) => text.len(),
                _ => panic!("text"),
            },
            _ => panic!("message"),
        });
        (kept.collect::<Vec<_>>(), left_out, runs.get())
    };
    // (records, their size, listed) and the size they are left with.
    let check = |groups: &[(usize, usize, bool, usize)], runs: usize| {
        let of =
            |(count, size, listed, _): &(usize, usize, bool, usize)| vec![(*size, *listed); *count];
        let sizes = groups.iter().flat_map(of).collect::<Vec<_>>();
        let left = groups.iter().flat_map(|group| vec![group.3; group.0]);
        assert_eq!(retained(&sizes), (left.collect::<Vec<_>>(), 0, runs));
    };
    // What fits 8 MiB is read once.
    check(
        &[(10, 200_000, true, 200_000), (10, 2_000, false, 2_000)],
        1,
    );
    // The largest text of an unlisted tool, and none of a listed one.
    check(
        &[
            (30, 200_000, false, 1_000),
            (30, 100_000, true, 100_000),
            (30, 50_000, false, 50_000),
        ],
        2,
    );
    // All text of unlisted tools before any of a listed one.
    check(
        &[(30, 200_000, true, 200_000), (100, 40_000, false, 1_000)],
        3,
    );
    // Then the largest records.
    check(
        &[
            (48, 200_000, true, 1_000),
            (30, 100_000, true, 100_000),
            (30, 30_000, false, 1_000),
        ],
        4,
    );
}
