//! Tokenized copies stay valid: no local evidence, and bounded-value
//! entries that still name what validation expects.

use crate::observation::{
    BoundedTarget, CanonicalObservationV2, FactMetadata, FactProvenance, JsonValue, LocalEvidence,
    LocalValue, ObservationBody, ObservationStage, ObservedAt, Sensitivity, ToolObservation,
};

use super::fixtures::{
    OBSERVED_AT, assert_identity_kept, assert_same, config, dump, source, token, tool_call,
};
use crate::tokenization::{TokenFamily, TokenizationConfig};

fn with_local(observation: &CanonicalObservationV2) -> CanonicalObservationV2 {
    let local = LocalEvidence::new()
        .insert(
            "tool.arguments",
            LocalValue::new(
                JsonValue::string(format!("raw {}", token("Locl"))),
                Some(format!("raw {}", token("Locs"))),
                FactProvenance::Reported,
                Sensitivity::Normal,
            )
            .unwrap(),
        )
        .unwrap()
        .insert(
            "message.content",
            LocalValue::new(
                JsonValue::string(token("Locm")),
                None::<&str>,
                FactProvenance::Reported,
                Sensitivity::Sensitive,
            )
            .unwrap(),
        )
        .unwrap();
    // Rebuild through the builder: the same fixture with local evidence.
    let ObservationBody::Tool(tool) = observation.body().clone() else {
        unreachable!()
    };
    let mut builder = CanonicalObservationV2::builder(
        ObservationBody::Tool(tool),
        observation.stage(),
        observation.observed_at().clone(),
        observation.source().clone(),
    )
    .local(local);
    for (path, item) in observation.fact_metadata() {
        builder = builder.fact_metadata(path, item.clone());
    }
    for (name, facet) in observation.facets() {
        builder = builder.facet(name, facet.clone()).unwrap();
    }
    builder.build().unwrap()
}

#[test]
fn an_active_configuration_drops_local_evidence() {
    let input = [with_local(&tool_call())];
    assert!(dump(&input[0]).contains(&token("Locl")));
    // Active, whether or not any content changes.
    for config in [
        config(&TokenFamily::ALL, true, &[]),
        config(&[TokenFamily::Message], true, &[]),
    ] {
        assert!(config.is_active());
        let tokenized = super::fixtures::run(&input, &config);
        let output = &tokenized.observations[0];
        assert_eq!(output.local(), None);
        assert!(!dump(output).contains("Loc"));
        assert!(output.retained_byte_len() < input[0].retained_byte_len());
        assert_identity_kept(&input[0], output);
    }
    // Inactive: kept, and the observation is returned unchanged.
    let inactive = config(&[], true, &[]);
    let tokenized = super::fixtures::run(&input, &inactive);
    assert_eq!(tokenized.observations[0].local(), input[0].local());
    assert_same(&input[0], &tokenized.observations[0]);
}

fn bounded_call(members: serde_json::Value) -> CanonicalObservationV2 {
    let (arguments, entries) =
        JsonValue::try_from_source_value_bounded(BoundedTarget::Arguments, &members).unwrap();
    assert!(!entries.is_empty());
    let tool = ToolObservation::new()
        .with_name("synthetic_tool")
        .unwrap()
        .with_arguments(arguments)
        .with_bounded_values(entries);
    CanonicalObservationV2::builder(
        ObservationBody::Tool(tool),
        ObservationStage::ToolRequested,
        ObservedAt::new(OBSERVED_AT).unwrap(),
        source("native-bounded-call"),
    )
    .fact_metadata("tool.name", FactMetadata::reported().unwrap())
    .fact_metadata("tool.arguments", FactMetadata::reported().unwrap())
    .build()
    .unwrap()
}

fn tool(observation: &CanonicalObservationV2) -> &ToolObservation {
    let ObservationBody::Tool(tool) = observation.body() else {
        unreachable!()
    };
    tool
}

fn pointers(observation: &CanonicalObservationV2) -> Vec<&str> {
    tool(observation)
        .bounded_values()
        .iter()
        .map(|entry| entry.pointer())
        .collect()
}

fn tokenize_one(
    input: &CanonicalObservationV2,
    config: &TokenizationConfig,
) -> CanonicalObservationV2 {
    let tokenized = super::fixtures::run(std::slice::from_ref(input), config);
    let output = tokenized.observations.into_iter().next().unwrap();
    assert_identity_kept(input, &output);
    output
}

fn over_bound() -> String {
    "z".repeat(5_000)
}

#[test]
fn neutralized_pointers_are_sorted_again() {
    // U+FDD0 sorts before U+FE00, and U+FFFD after it.
    let input = bounded_call(serde_json::json!({
        "a\u{FDD0}": over_bound(),
        "a\u{FE00}": over_bound(),
    }));
    assert_eq!(pointers(&input), ["/a\u{FDD0}", "/a\u{FE00}"]);
    for config in [
        config(&TokenFamily::ALL, true, &[]),
        config(&[], false, &[]),
    ] {
        let output = tokenize_one(&input, &config);
        assert_eq!(pointers(&output), ["/a\u{FE00}", "/a\u{FFFD}"]);
    }
}

#[test]
fn a_collision_among_bounded_members_withholds_the_family_whole() {
    for members in [
        serde_json::json!({"a\u{FDD0}": "visible", "a\u{FFFD}": over_bound()}),
        serde_json::json!({"a\u{FDD0}": over_bound(), "a\u{FFFD}": over_bound()}),
        serde_json::json!({
            "a\u{FDD0}": {"y": 1},
            "a\u{FFFD}": {"x": over_bound()},
            "b": over_bound(),
        }),
    ] {
        let input = bounded_call(members);
        let tokenized = super::fixtures::run(
            std::slice::from_ref(&input),
            &config(&TokenFamily::ALL, true, &[]),
        );
        let output = &tokenized.observations[0];
        assert_identity_kept(&input, output);
        assert_eq!(tool(output).arguments(), Some(&JsonValue::Null));
        assert_eq!(pointers(output), [""]);
        assert!(!dump(output).contains("visible"));
        let report = tokenized.report.observation(0).unwrap();
        assert!(report.family_withheld(TokenFamily::ToolArguments));
    }
}
