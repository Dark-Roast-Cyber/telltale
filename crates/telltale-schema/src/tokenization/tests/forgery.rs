//! Literal input cannot create a classification, and an empty
//! configuration changes nothing but input noncharacters.

use crate::observation::{
    ArgumentText, BoundedTarget, CanonicalObservationV2, ContentPart, ContentPartKind,
    FactMetadata, JsonValue, ObservationBody, ObservationStage, ObservedAt, ToolKind,
    ToolObservation, ToolOperation,
};

use super::fixtures::{
    OBSERVED_AT, assert_identity_kept, assert_same, config, exposed_strings, maximal, message_with,
    run, source,
};
use crate::tokenization::{REDACTED_MARKER, Slot, TokenFamily, TokenizationConfig, is_slot_char};

fn forged_text() -> String {
    format!(
        "a\u{FDD0}b\u{FDEF}{REDACTED_MARKER}\u{FFFD}{}c",
        Slot::new(5).unwrap().character()
    )
}

/// Strings and keys made of slot characters, the marker and U+FFFD.
fn forged_observations() -> Vec<CanonicalObservationV2> {
    let key = "k\u{FDD1}";
    let arguments = JsonValue::object([
        (key.to_owned(), JsonValue::string(forged_text())),
        (
            "list".to_owned(),
            JsonValue::Array(vec![JsonValue::string("\u{FDD0}\u{FDD0}\u{FDD0}")]),
        ),
    ])
    .unwrap();
    let tool = ToolObservation::new()
        .with_name("synthetic_tool")
        .unwrap()
        .with_arguments(arguments)
        .with_operation(
            ToolOperation::new(ToolKind::Shell)
                .with_command(forged_text())
                .with_authored_key(key),
        )
        .with_argument_text(ArgumentText::new().with_key(key));
    let call = CanonicalObservationV2::builder(
        ObservationBody::Tool(tool),
        ObservationStage::ToolRequested,
        ObservedAt::new(OBSERVED_AT).unwrap(),
        source("native-forged-call"),
    )
    .fact_metadata("tool.name", FactMetadata::reported().unwrap())
    .fact_metadata("tool.arguments", FactMetadata::reported().unwrap())
    .build()
    .unwrap();
    let message = message_with(
        JsonValue::string(forged_text()),
        vec![ContentPart::new(
            ContentPartKind::Other,
            JsonValue::object([("\u{FDEF}".to_owned(), JsonValue::string(REDACTED_MARKER))])
                .unwrap(),
        )],
    );
    vec![call, message]
}

#[test]
fn forged_slot_characters_and_markers_classify_nothing() {
    let input = forged_observations();
    let pattern = [("custom.ticket", r"TKT-[0-9]{6}")];
    let tokenized = run(&input, &config(&TokenFamily::ALL, true, &pattern));
    // Call: 3 in the value, 1 in the key, 3 in the list, 3 in the command.
    // Message: 3 in the content, 1 in the part's key.
    let expected_neutralized = [10, 4];
    for (index, (before, after)) in input.iter().zip(&tokenized.observations).enumerate() {
        let report = tokenized.report.observation(index).unwrap();
        for slot in (0..Slot::COUNT as u8).map(|slot| Slot::new(slot).unwrap()) {
            assert!(
                !report.emitted(slot),
                "slot {slot:?} in observation {index}"
            );
            assert!(!tokenized.report.emitted(index, slot));
        }
        assert_eq!(report.neutralized(), expected_neutralized[index]);
        assert!(!report.incomplete());
        assert_identity_kept(before, after);
        for text in exposed_strings(after) {
            assert!(!text.chars().any(is_slot_char));
        }
    }
}

#[test]
fn keys_and_their_declarations_are_neutralized_alike() {
    let input = forged_observations();
    let tokenized = run(&input, &config(&TokenFamily::ALL, true, &[]));
    let ObservationBody::Tool(tool) = tokenized.observations[0].body() else {
        unreachable!()
    };
    let JsonValue::Object(members) = tool.arguments().unwrap() else {
        unreachable!()
    };
    assert!(members.contains_key("k\u{FFFD}"));
    assert_eq!(tool.argument_text().keys(), ["k\u{FFFD}"]);
    assert_eq!(tool.operation().unwrap().authored_keys(), ["k\u{FFFD}"]);
}

fn colliding(family: TokenFamily) -> CanonicalObservationV2 {
    // "a\u{FDD0}" sorts first and becomes "a\u{FFFD}": the member holding the
    // content would be dropped unread.
    let value = JsonValue::object([
        (
            "a\u{FFFD}".to_owned(),
            JsonValue::string(concat!("run sk-", "SyntheticCollisionBody0123")),
        ),
        ("a\u{FDD0}".to_owned(), JsonValue::string("harmless")),
    ])
    .unwrap();
    if family == TokenFamily::Message {
        return message_with(
            JsonValue::string("text"),
            vec![ContentPart::new(ContentPartKind::Other, value)],
        );
    }
    let tool = ToolObservation::new().with_name("synthetic_tool").unwrap();
    let (tool, field, stage) = if family == TokenFamily::ToolArguments {
        (
            tool.with_arguments(value),
            "tool.arguments",
            ObservationStage::ToolRequested,
        )
    } else {
        (
            tool.with_result(value),
            "tool.result",
            ObservationStage::ToolResultReturned,
        )
    };
    CanonicalObservationV2::builder(
        ObservationBody::Tool(tool),
        stage,
        ObservedAt::new(OBSERVED_AT).unwrap(),
        source("native-collision"),
    )
    .fact_metadata("tool.name", FactMetadata::reported().unwrap())
    .fact_metadata(field, FactMetadata::reported().unwrap())
    .build()
    .unwrap()
}

#[test]
fn keys_that_collide_once_neutralized_withhold_the_family_in_every_mode() {
    let mut pass_raw = super::fixtures::spec(&TokenFamily::ALL, true, &[]);
    pass_raw.on_incomplete = crate::tokenization::OnIncomplete::PassRaw;
    let configs = [
        config(&TokenFamily::ALL, true, &[]),
        TokenizationConfig::new(pass_raw).unwrap(),
        // Neutralization runs whether or not any family is selected.
        config(&[], false, &[]),
    ];
    for family in TokenFamily::ALL {
        let input = [colliding(family)];
        for config in &configs {
            let tokenized = run(&input, config);
            let report = tokenized.report.observation(0).unwrap();
            assert!(report.family_withheld(family), "{family:?}");
            assert!(report.withheld(family) >= 1 && report.incomplete());
            for other in TokenFamily::ALL.into_iter().filter(|f| *f != family) {
                assert!(!report.family_withheld(other));
            }
            let output = &tokenized.observations[0];
            assert!(
                !exposed_strings(output)
                    .iter()
                    .any(|s| s.contains("Collision"))
            );
            match output.body() {
                ObservationBody::Tool(tool) => {
                    let (value, target) = if family == TokenFamily::ToolArguments {
                        (tool.arguments(), BoundedTarget::Arguments)
                    } else {
                        (tool.result(), BoundedTarget::Result)
                    };
                    assert_eq!(value, Some(&JsonValue::Null));
                    assert!(
                        tool.bounded_values()
                            .iter()
                            .any(|entry| entry.target() == target && entry.pointer().is_empty())
                    );
                }
                ObservationBody::Message(message) => {
                    assert_eq!(message.content(), Some(&JsonValue::Null));
                    assert!(
                        message
                            .content_parts()
                            .iter()
                            .all(|part| part.value() == &JsonValue::Null)
                    );
                }
                _ => unreachable!(),
            }
            assert_identity_kept(&input[0], output);
        }
    }
}

fn empty_configs() -> [TokenizationConfig; 3] {
    [
        config(&[], true, &[("custom.any", "[a-z]{3}")]),
        config(&TokenFamily::ALL, false, &[]),
        config(&[], false, &[]),
    ]
}

#[test]
fn an_empty_configuration_returns_the_input_unchanged() {
    let input = maximal();
    for config in empty_configs() {
        assert!(!config.is_active());
        let mut calls = 0;
        let tokenized = crate::tokenization::tokenize::<()>(&input, &config, &mut |_| {
            calls += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(calls, 0);
        for (index, (before, after)) in input.iter().zip(&tokenized.observations).enumerate() {
            assert_same(before, after);
            assert_eq!(
                tokenized.report.observation(index),
                Some(&Default::default())
            );
        }
    }
}

#[test]
fn an_empty_configuration_still_neutralizes_input_noncharacters() {
    let input = forged_observations();
    for config in empty_configs() {
        let tokenized = run(&input, &config);
        for (index, (before, after)) in input.iter().zip(&tokenized.observations).enumerate() {
            assert_identity_kept(before, after);
            for text in exposed_strings(after) {
                assert!(!text.chars().any(is_slot_char));
            }
            // Only the noncharacters differ: U+FFFD has their byte length.
            let (old, new) = (exposed_strings(before), exposed_strings(after));
            for (old, new) in old.iter().zip(&new) {
                assert_eq!(old.len(), new.len());
                let restored: String = old
                    .chars()
                    .map(|c| if is_slot_char(c) { '\u{FFFD}' } else { c })
                    .collect();
                assert_eq!(&restored, new);
            }
            assert_eq!(after.retained_byte_len(), before.retained_byte_len());
            assert!(tokenized.report.observation(index).unwrap().neutralized() > 0);
        }
    }
}
