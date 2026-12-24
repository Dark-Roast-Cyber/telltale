//! A source that would retain more than its budget reads the largest of its
//! records with less of their calls' values, and loses no call.

use super::*;
use crate::acquisition::{CanonicalCollector, Retention, largest_within};
use telltale_schema::observation::{
    FactMetadata, Fidelity, IngestionMode, MessageObservation, MessageRole, ObservationError,
    ObservationStage, SourceProvenance,
};

/// The largest records go first, and only as far as the budget asks.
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
    // Each record is small or, when it keeps all its values, of its own size.
    let retained = |sizes: &[usize]| {
        let runs = std::cell::Cell::new(0);
        let (observations, left_out) =
            CanonicalCollector::retain_source(SourceScale::FLOOR, false, |source| {
                runs.set(runs.get() + 1);
                let mut left_out = 0;
                for size in sizes {
                    let record = largest_within(source.whole(), |unit| {
                        let full = unit.retention() == Retention::Full;
                        unit.push(message(if full { *size } else { 1_000.min(*size) })?)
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
    let many = |size: usize| vec![size; 30];
    let short = [vec![200_000; 10], vec![2_000; 10]].concat();
    assert_eq!(retained(&short), (short.clone(), 0, 1));
    // 48 records of 200,000 bytes do not fit 8 MiB; those of 100,000 stay.
    let sizes = [vec![200_000; 48], many(100_000), many(2_000)].concat();
    let less = [vec![1_000; 48], many(100_000), many(2_000)].concat();
    assert_eq!(retained(&sizes), (less, 0, 2));
}
