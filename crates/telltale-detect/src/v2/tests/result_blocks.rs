//! A tool result that is a list of content blocks reads through the text
//! selectors as the text of its text blocks; the whole-value selector keeps
//! the list.

use super::super::{MatchState, NonEvaluationReason, SelectorId, SelectorPresence};
use super::super::{SelectorRegistry, SelectorResolution};
use super::declared_role_selector::bounded_call;
use serde_json::{Value, json};
use telltale_schema::observation::{CanonicalObservationV2, JsonValue};

const TEXT_SELECTORS: [&str; 2] = ["compat.v1.tool_result", "tool.result.text"];
const TOKEN: &str = "AKIA2E0A8F3B244C9986";

fn call(result: Value) -> CanonicalObservationV2 {
    bounded_call(json!({}), result, false)
}

fn resolve(name: &str, observation: &CanonicalObservationV2) -> SelectorResolution {
    SelectorRegistry::new()
        .resolve(SelectorId::parse(name).unwrap(), observation)
        .unwrap()
}

fn text(value: &str) -> Value {
    json!({"type": "text", "text": value})
}

fn image(data: &str) -> Value {
    json!({"type": "image", "data": data, "mimeType": "image/png"})
}

fn token_rule(observation: &CanonicalObservationV2) -> MatchState {
    let rules = telltale_rules::load_default_rule_set().unwrap();
    let matcher = rules
        .compatibility_export()
        .rules()
        .iter()
        .find(|rule| rule.id == "credential.api_key.pattern")
        .unwrap()
        .compile_content_matcher(&mut Default::default())
        .unwrap();
    super::super::rule_v1::evaluate_content_matcher(
        &matcher,
        &["tool_result".to_owned()],
        &Default::default(),
        observation,
        &mut super::super::session::RetentionBudget::new(),
        false,
    )
    .unwrap()
    .0
}

#[test]
fn text_selectors_read_a_lists_text_blocks_in_order() {
    let blocks = json!([
        text("first"),
        image("AAAA"),
        {"type": "input_text", "text": "second"},
        {"type": "output_text", "text": "third"},
        {"type": "resource", "resource": {"uri": "synthetic:a", "text": "fourth"}},
        {"type": "resource", "resource": {"uri": "synthetic:b", "blob": "AAAA"}},
        {"type": "future", "text": "unknown"},
        {"text": "untyped"},
        "bare",
        ["nested"],
    ]);
    let observation = call(blocks.clone());
    for name in TEXT_SELECTORS {
        let resolution = resolve(name, &observation);
        assert_eq!(
            resolution.value(),
            Some(&JsonValue::string("first\nsecond\nthird\nfourth")),
            "{name}"
        );
        assert!(
            resolution.is_present() && !resolution.is_partial(),
            "{name}"
        );
    }
    assert_eq!(
        resolve("tool.result", &observation).value(),
        Some(&JsonValue::try_from_source_value(&blocks).unwrap())
    );
}

#[test]
fn a_result_without_a_text_block_has_no_text() {
    for result in [
        json!([]),
        json!([image("AAAA")]),
        json!([{"type": "text"}]),
        json!([{"type": "text", "text": 1}]),
        // Structured output is no list of blocks.
        json!({"type": "text", "text": "an object"}),
        json!({"content": [text("nested")]}),
    ] {
        let observation = call(result.clone());
        for name in TEXT_SELECTORS {
            let presence = resolve(name, &observation).presence();
            assert_eq!(presence, SelectorPresence::Absent, "{name}: {result}");
        }
    }
}

/// A replaced image held no text, so the kept text is whole. A replaced text
/// block may have held a match: one in the kept text counts, none does not.
#[test]
fn text_beside_a_replaced_text_block_is_partial() {
    let over = "x".repeat(65_537);
    let insufficient = MatchState::NotEvaluated(NonEvaluationReason::InsufficientVisibility);
    let resource = json!({"type": "resource", "resource": {"uri": "synthetic:a", "text": over}});
    for (replaced, partial) in [(image(&over), false), (text(&over), true), (resource, true)] {
        let clean = call(json!([text("clean"), replaced]));
        for name in TEXT_SELECTORS {
            let resolution = resolve(name, &clean);
            assert_eq!(resolution.value(), Some(&JsonValue::string("clean")));
            assert_eq!(resolution.is_partial(), partial, "{name}");
        }
        let expected = if partial {
            insufficient.clone()
        } else {
            MatchState::NoMatch
        };
        assert_eq!(token_rule(&clean), expected);
        assert_eq!(
            token_rule(&call(json!([text(TOKEN), replaced]))),
            MatchState::Match
        );
        // The whole value was not seen, as before.
        assert_eq!(
            resolve("tool.result", &clean).presence(),
            SelectorPresence::UnavailableVisibility
        );
    }
    // Text over the structured string bound is direct text: nothing replaced.
    let long = call(json!([text(&"x".repeat(4_097)), image("AAAA")]));
    assert!(!resolve("compat.v1.tool_result", &long).is_partial());
    assert_eq!(token_rule(&long), MatchState::NoMatch);
    // With no text left there is nothing to read.
    assert_eq!(
        token_rule(&call(json!([image("AAAA"), text(&over)]))),
        insufficient
    );
}
