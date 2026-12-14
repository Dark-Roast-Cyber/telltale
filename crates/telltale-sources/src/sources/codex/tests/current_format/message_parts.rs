//! A message Codex stores as many `input_text` parts, one per user input item,
//! is the same text as one part: it keeps its text while that text fits the
//! message budgets, and is still quarantined when it does not.

use super::*;
use crate::acquisition::QuarantinedUnit;
use telltale_schema::observation::{
    CanonicalBoundContext, CanonicalFieldCategory, ContentPartKind, LOCAL_MAX_ARRAY_ITEMS,
    MessageObservation, SEMANTIC_MAX_TOTAL_BYTES,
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
                // way detection reads separate parts.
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
        SEMANTIC_MAX_TOTAL_BYTES - r#""user""#.len() - r#"[{"kind":"text","value":""}]"#.len();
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
        let unit = project(source, texts(&split(111, 111_000))).unwrap_err();
        assert_eq!(
            bound(&unit),
            ("unbounded_value", parts_bound(BoundDimension::StringBytes))
        );
    });
}

#[test]
fn parts_that_are_not_all_text_keep_the_part_limit() {
    each(|source| {
        let mut parts = texts(&split(LOCAL_MAX_ARRAY_ITEMS, 1_000));
        parts.push(json!({"type":"tool_use","name":"exec","input":{"cmd":"git status"}}));
        let unit = project(source, parts).unwrap_err();
        assert_eq!(
            bound(&unit),
            ("unbounded_value", parts_bound(BoundDimension::ArrayItems))
        );

        // A part kind this adapter does not read is quarantined by its kind.
        let mut parts = texts(&split(LOCAL_MAX_ARRAY_ITEMS, 1_000));
        parts.push(json!({"type":"input_image","image_url":"data:image/png;base64,AAAA"}));
        let unit = project(source, parts).unwrap_err();
        assert_eq!(bound(&unit), ("unknown_content_block", None));
    });
}
