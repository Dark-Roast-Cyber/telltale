//! A message Codex stores as many `input_text` parts, one per user input item,
//! is the same text as one part: it keeps its text while that text fits the
//! message budgets, and is still quarantined when it does not. A legacy raw
//! assistant message pairs with its per-part events the same way.

use super::*;
use crate::acquisition::QuarantinedUnit;
use telltale_schema::observation::{
    CanonicalBoundContext, CanonicalFieldCategory, ContentPartKind, LOCAL_MAX_ARRAY_ITEMS,
    MESSAGE_MAX_TOTAL_BYTES, MessageObservation, MessageRole,
};

fn user_parts(parts: Vec<Value>) -> Value {
    json!({"type":"response_item","payload":{"type":"message","role":"user","content":parts}})
}

fn texts(texts: &[String]) -> Vec<Value> {
    texts
        .iter()
        .map(|text| json!({"type":"input_text","text":text}))
        .collect()
}

/// `count` short parts whose texts, joined by newlines, are `bytes` long.
fn split(count: usize, bytes: usize) -> Vec<String> {
    let letters = bytes - (count - 1);
    (0..count)
        .map(|index| "x".repeat(letters / count + usize::from(index < letters % count)))
        .collect()
}

/// The message of a one-message rollout, or the unit it was quarantined as.
fn project(source: &Source, parts: Vec<Value>) -> Result<MessageObservation, QuarantinedUnit> {
    let batch = acquire(source, &[meta(json!({})), user_parts(parts)]).unwrap();
    match (&batch.observations[..], &batch.quarantined[..]) {
        ([observation], []) => {
            let ObservationBody::Message(message) = observation.body() else {
                panic!("message")
            };
            assert!(
                observation
                    .fact_metadata()
                    .contains_key("message.content_parts")
            );
            Ok(message.clone())
        }
        ([], [unit]) => Err(unit.clone()),
        _ => panic!("one message or one quarantined unit"),
    }
}

fn bound(unit: &QuarantinedUnit) -> (&str, Option<CanonicalBoundContext>) {
    (unit.code, unit.bound)
}

fn parts_bound(dimension: BoundDimension) -> Option<CanonicalBoundContext> {
    Some(CanonicalBoundContext {
        category: CanonicalFieldCategory::MessageContentParts,
        dimension,
    })
}

#[test]
fn text_parts_over_the_part_limit_keep_their_text_and_order() {
    each(|source| {
        for count in [LOCAL_MAX_ARRAY_ITEMS, LOCAL_MAX_ARRAY_ITEMS + 1, 111] {
            let parts = (0..count)
                .map(|index| format!("synthetic part {index:03}"))
                .collect::<Vec<_>>();
            let joined = parts.join("\n");
            let many = project(source, texts(&parts)).unwrap();
            let one = project(source, texts(std::slice::from_ref(&joined))).unwrap();
            if count <= LOCAL_MAX_ARRAY_ITEMS {
                // A message that fit before keeps each part as Codex stored it.
                assert_eq!(many.content_parts().len(), count);
                let stored = many
                    .content_parts()
                    .iter()
                    .map(|part| part.value().clone())
                    .collect::<Vec<_>>();
                assert_eq!(
                    stored,
                    parts.iter().map(JsonValue::string).collect::<Vec<_>>()
                );
            } else {
                // Above the part limit the parts are one text, in order, the
                // way the message selectors read separate parts.
                assert_eq!(many, one, "{count} parts");
                assert_eq!(many.content_parts().len(), 1);
                assert_eq!(many.content_parts()[0].kind(), ContentPartKind::Text);
                assert_eq!(many.content_parts()[0].value(), &JsonValue::string(&joined));
            }
        }
    });
}

#[test]
fn text_parts_over_the_part_limit_keep_the_message_text_budget() {
    // A user message holds its role and one text part; the rest of the
    // observation budget is the text as encoded JSON, where each newline
    // joining two parts takes two bytes. This is the longest text it keeps.
    let budget =
        MESSAGE_MAX_TOTAL_BYTES - r#""user""#.len() - r#"[{"kind":"text","value":""}]"#.len();
    let newlines = 99;
    each(|source| {
        let at = split(100, budget - newlines);
        let joined = at.join("\n");
        assert_eq!(serde_json::to_string(&joined).unwrap().len() - 2, budget);
        assert_eq!(
            project(source, texts(&at)).unwrap(),
            project(source, texts(&[joined])).unwrap()
        );

        let over = split(100, budget - newlines + 1);
        let joined = over.join("\n");
        for parts in [texts(&over), texts(&[joined])] {
            let unit = project(source, parts).unwrap_err();
            assert_eq!(
                bound(&unit),
                ("unbounded_value", parts_bound(BoundDimension::EncodedBytes))
            );
        }

        // Text past the message text bound itself.
        let unit = project(source, texts(&split(111, 300_000))).unwrap_err();
        assert_eq!(
            bound(&unit),
            ("unbounded_value", parts_bound(BoundDimension::StringBytes))
        );
    });
}

#[test]
fn a_message_that_does_not_map_as_a_whole_keeps_its_text_and_calls() {
    each(|source| {
        let written = split(LOCAL_MAX_ARRAY_ITEMS, 1_000);
        let too_many = parts_bound(BoundDimension::ArrayItems);
        for (part, code, observations) in [
            (
                json!({"type":"tool_use","name":"exec","input":{"cmd":"git status"}}),
                ("unbounded_value", too_many),
                2,
            ),
            // A part kind this adapter does not read is reported by its kind.
            (
                json!({"type":"input_image","image_url":"data:image/png;base64,AAAA"}),
                ("unknown_content_block", None),
                1,
            ),
        ] {
            for at in [0, 30, LOCAL_MAX_ARRAY_ITEMS] {
                let mut parts = texts(&written);
                parts.insert(at, part.clone());
                let batch = acquire(source, &[meta(json!({})), user_parts(parts)]).unwrap();
                let [unit] = &batch.quarantined[..] else {
                    panic!("one unit")
                };
                assert_eq!(bound(unit), code);
                assert_eq!(batch.observations.len(), observations);
                let ObservationBody::Message(message) = batch.observations[0].body() else {
                    panic!("message")
                };
                let [text] = message.content_parts() else {
                    panic!("one part")
                };
                assert_eq!(text.value(), &JsonValue::string(written.join("\n")));
            }
        }
    });
}

/// The text of each projected assistant message, in order.
fn assistant_texts(batch: &AcquisitionBatch) -> Vec<JsonValue> {
    batch
        .observations
        .iter()
        .map(|observation| {
            let ObservationBody::Message(message) = observation.body() else {
                panic!("message")
            };
            assert_eq!(message.role(), Some(MessageRole::Assistant));
            let [part] = message.content_parts() else {
                panic!("one part")
            };
            part.value().clone()
        })
        .collect()
}

#[test]
fn a_legacy_raw_message_over_the_part_limit_still_stands_for_its_events() {
    let count = LOCAL_MAX_ARRAY_ITEMS + 1;
    let parts = |bytes: usize| {
        (0..count)
            .map(|index| {
                let text = format!("synthetic part {index:03} ");
                let padding = "x".repeat(bytes.saturating_sub(text.len()));
                text + &padding
            })
            .collect::<Vec<_>>()
    };
    each(|source| {
        // Each part fits on its own; joined, the second set is over the text bound.
        for (parts, fits) in [(parts(0), true), (parts(4_100), false)] {
            let raw = assistant(&parts.iter().map(String::as_str).collect::<Vec<_>>());
            let events = parts.iter().map(|text| agent_message(text));
            for reversed in [false, true] {
                let mut values = vec![meta(json!({"history_mode":"legacy"}))];
                if reversed {
                    values.extend(events.clone());
                    values.push(raw.clone());
                } else {
                    values.push(raw.clone());
                    values.extend(events.clone());
                }
                let raw_at = if reversed { count as u64 + 1 } else { 1 };
                let batch = acquire(source, &values).unwrap();
                if fits {
                    // The raw message is the one observation, with one joined
                    // part; its per-part events are not projected.
                    assert!(batch.quarantined.is_empty());
                    assert_eq!(
                        assistant_texts(&batch),
                        [JsonValue::string(parts.join("\n"))]
                    );
                    assert_eq!(
                        batch.observations[0].source().source_sequence(),
                        Some(raw_at)
                    );
                    assert_eq!(
                        batch.accounting.coverage,
                        AccountingCoverage::CompleteSource
                    );
                } else {
                    // The quarantined raw message hides no text: each event
                    // is projected with its own part.
                    let [unit] = &batch.quarantined[..] else {
                        panic!("one quarantined unit")
                    };
                    assert_eq!(
                        bound(unit),
                        ("unbounded_value", parts_bound(BoundDimension::StringBytes))
                    );
                    assert_eq!(unit.source_sequence, raw_at);
                    assert_eq!(
                        assistant_texts(&batch),
                        parts.iter().map(JsonValue::string).collect::<Vec<_>>()
                    );
                    assert_eq!(batch.accounting.coverage, AccountingCoverage::PartialSource);
                }
            }
        }
    });
}
