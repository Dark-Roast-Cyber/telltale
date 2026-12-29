//! Output is never longer than input; spans too short to hold a slot
//! character are withheld or passed raw; charging stops the run.

use crate::observation::{
    ArgumentText, BoundDimension, BoundedTarget, CanonicalObservationV2, ContentPart,
    ContentPartKind, FactMetadata, JsonValue, ObservationBody, ObservationStage, ObservedAt,
    SemanticFacet, ToolKind, ToolObservation, ToolOperation,
};

use super::fixtures::{
    OBSERVED_AT, assert_identity_kept, dump, exposed_strings, maximal, run, source, spec,
    text_message, token,
};
use crate::tokenization::{
    OnIncomplete, Slot, TokenFamily, TokenizationConfig, is_slot_char, tokenize,
};

fn config_with(on_incomplete: OnIncomplete, patterns: &[(&str, &str)]) -> TokenizationConfig {
    let mut spec = spec(&TokenFamily::ALL, true, patterns);
    spec.on_incomplete = on_incomplete;
    TokenizationConfig::new(spec).unwrap()
}

fn content(observation: &CanonicalObservationV2) -> Option<&JsonValue> {
    let ObservationBody::Message(message) = observation.body() else {
        unreachable!()
    };
    message.content()
}

#[test]
fn a_one_or_two_byte_match_withholds_the_string() {
    for (pattern, text) in [("Q", "a Q b"), ("QQ", "a QQ b")] {
        let config = config_with(OnIncomplete::Withhold, &[("custom.short", pattern)]);
        let full = format!("{text} {}", token("Wthd"));
        let input = [text_message(&full)];
        let tokenized = run(&input, &config);
        let report = tokenized.report.observation(0).unwrap();
        assert_eq!(content(&tokenized.observations[0]), Some(&JsonValue::Null));
        assert!(report.incomplete());
        assert_eq!(report.withheld(TokenFamily::Message), 1);
        assert_eq!(report.passed_raw(TokenFamily::Message), 0);
        // A withheld string emits nothing, the complete token in it included.
        assert!(!report.emitted(Slot::API_KEY));
        assert!(!report.emitted(Slot::new(2).unwrap()));
        assert_identity_kept(&input[0], &tokenized.observations[0]);
    }
}

#[test]
fn a_one_or_two_byte_match_passes_raw_when_configured() {
    for (pattern, text) in [("Q", "a Q b \u{FDD0}"), ("QQ", "a QQ b \u{FDD0}")] {
        let config = config_with(OnIncomplete::PassRaw, &[("custom.short", pattern)]);
        let full = format!("{text} {}", token("Pass"));
        let input = [text_message(&full)];
        let tokenized = run(&input, &config);
        let report = tokenized.report.observation(0).unwrap();
        // The complete credential is replaced; the short match stays text.
        let expected = format!(
            "{} {}",
            text.replace('\u{FDD0}', "\u{FFFD}"),
            Slot::API_KEY.character()
        );
        assert_eq!(
            content(&tokenized.observations[0]),
            Some(&JsonValue::String(expected))
        );
        assert!(report.incomplete());
        assert_eq!(report.passed_raw(TokenFamily::Message), 1);
        assert_eq!(report.withheld(TokenFamily::Message), 0);
        assert_eq!(report.neutralized(), 1);
        assert_eq!(report.count(TokenFamily::Message, Slot::API_KEY), 1);
        assert!(!report.emitted(Slot::new(2).unwrap()));
        assert_identity_kept(&input[0], &tokenized.observations[0]);
    }
}

/// A tool call whose arguments hold one one-byte match among complete
/// credentials, and whose result holds a complete credential and a
/// one-byte match only when `short_result`.
fn short_match_call(short_result: bool) -> CanonicalObservationV2 {
    let result = if short_result {
        format!("out ~ {}", token("Rslt"))
    } else {
        format!("out {}", token("Rslt"))
    };
    let tool = ToolObservation::new()
        .with_name("synthetic_tool")
        .unwrap()
        .with_arguments(
            JsonValue::object([
                ("command".to_owned(), JsonValue::string("run Q")),
                ("key".to_owned(), JsonValue::string(token("Args"))),
                ("padding".to_owned(), JsonValue::string("p".repeat(64))),
            ])
            .unwrap(),
        )
        .with_searchable_arguments(format!("find {}", token("Srch")))
        .unwrap()
        .with_result(JsonValue::string(result))
        .with_searchable_result(format!("found {}", token("Srrs")))
        .unwrap()
        .with_operation(
            ToolOperation::new(ToolKind::Shell)
                .with_command("run Q")
                .with_written_path(format!("/tmp/{}", token("Wrtn")))
                .with_authored_key("command"),
        )
        .with_argument_text(ArgumentText::new().with_key("command").with_strict());
    CanonicalObservationV2::builder(
        ObservationBody::Tool(tool),
        ObservationStage::ToolExecutionCompleted,
        ObservedAt::new(OBSERVED_AT).unwrap(),
        source("native-short-call"),
    )
    .fact_metadata("tool.name", FactMetadata::reported().unwrap())
    .fact_metadata("tool.arguments", FactMetadata::reported().unwrap())
    .fact_metadata("tool.searchable_arguments", FactMetadata::parsed().unwrap())
    .fact_metadata("tool.result", FactMetadata::reported().unwrap())
    .fact_metadata("tool.searchable_result", FactMetadata::parsed().unwrap())
    .facet(
        "command.text",
        SemanticFacet::new(JsonValue::string("run Q")),
    )
    .unwrap()
    .fact_metadata("command.text", FactMetadata::parsed().unwrap())
    .facet(
        "resource.path",
        SemanticFacet::new(JsonValue::string(format!("/tmp/{}", token("Rsrc")))),
    )
    .unwrap()
    .fact_metadata("resource.path", FactMetadata::parsed().unwrap())
    .build()
    .unwrap()
}

fn entries(tool: &ToolObservation) -> Vec<(BoundedTarget, &str, BoundDimension)> {
    tool.bounded_values()
        .iter()
        .map(|entry| (entry.target(), entry.pointer(), entry.dimension()))
        .collect()
}

#[test]
fn withholding_replaces_the_argument_family_whole_and_keeps_the_result() {
    let input = [short_match_call(false)];
    let config = config_with(OnIncomplete::Withhold, &[("custom.short", "Q")]);
    let tokenized = run(&input, &config);
    let output = &tokenized.observations[0];
    let ObservationBody::Tool(tool) = output.body() else {
        unreachable!()
    };
    // The shape a source gives a call whose arguments it replaced whole.
    assert_eq!(tool.arguments(), Some(&JsonValue::Null));
    assert_eq!(tool.searchable_arguments(), None);
    assert_eq!(
        entries(tool),
        [
            (BoundedTarget::Arguments, "", BoundDimension::EncodedBytes),
            (
                BoundedTarget::SearchableArguments,
                "",
                BoundDimension::EncodedBytes
            ),
        ]
    );
    let operation = tool.operation().unwrap();
    assert!(operation.commands().is_empty() && operation.written_paths().is_empty());
    assert_eq!(operation.kind(), ToolKind::Shell);
    assert!(!tool.argument_text().strict());
    for path in ["command.text", "resource.path"] {
        assert!(!output.facets().contains_key(path));
        assert!(!output.fact_metadata().contains_key(path));
    }
    assert!(
        !output
            .fact_metadata()
            .contains_key("tool.searchable_arguments")
    );
    assert!(output.fact_metadata().contains_key("tool.bounded_values"));
    for tag in ["Args", "Srch", "Wrtn", "Rsrc"] {
        assert!(!dump(output).contains(&token(tag)));
    }
    // The other family is tokenized as usual.
    assert_eq!(
        tool.result(),
        Some(&JsonValue::String(format!(
            "out {}",
            Slot::API_KEY.character()
        )))
    );
    assert!(tool.searchable_result().is_some());
    let report = tokenized.report.observation(0).unwrap();
    assert_eq!(report.withheld(TokenFamily::ToolArguments), 3);
    assert_eq!(report.count(TokenFamily::ToolArguments, Slot::API_KEY), 0);
    assert_eq!(report.count(TokenFamily::ToolResult, Slot::API_KEY), 2);
    assert!(report.incomplete());
    assert_identity_kept(&input[0], output);
}

#[test]
fn withholding_replaces_the_result_family_whole_and_keeps_the_arguments() {
    let input = [short_match_call(true)];
    // Only the result holds a short match: `~` appears nowhere else.
    let config = config_with(OnIncomplete::Withhold, &[("custom.short", "~")]);
    let tokenized = run(&input, &config);
    let output = &tokenized.observations[0];
    let ObservationBody::Tool(tool) = output.body() else {
        unreachable!()
    };
    assert_eq!(tool.result(), Some(&JsonValue::Null));
    assert_eq!(tool.searchable_result(), None);
    assert_eq!(
        entries(tool),
        [
            (BoundedTarget::Result, "", BoundDimension::EncodedBytes),
            (
                BoundedTarget::SearchableResult,
                "",
                BoundDimension::EncodedBytes
            ),
        ]
    );
    assert!(output.facets().contains_key("command.text"));
    assert!(matches!(tool.arguments(), Some(JsonValue::Object(_))));
    let report = tokenized.report.observation(0).unwrap();
    assert_eq!(report.withheld(TokenFamily::ToolResult), 1);
    assert!(report.family_withheld(TokenFamily::ToolResult));
    assert!(!report.family_withheld(TokenFamily::ToolArguments));
    assert_eq!(report.count(TokenFamily::ToolResult, Slot::API_KEY), 0);
    assert!(report.count(TokenFamily::ToolArguments, Slot::API_KEY) > 0);
    assert_identity_kept(&input[0], output);
}

#[test]
fn withholding_a_message_string_nulls_all_message_content() {
    let input = [super::fixtures::message_with(
        JsonValue::string(format!("text {}", token("Mesg"))),
        vec![
            ContentPart::new(ContentPartKind::Text, JsonValue::string("a Q")),
            ContentPart::new(ContentPartKind::Text, JsonValue::string(token("Part"))),
        ],
    )];
    let config = config_with(OnIncomplete::Withhold, &[("custom.short", "Q")]);
    let tokenized = run(&input, &config);
    let ObservationBody::Message(message) = tokenized.observations[0].body() else {
        unreachable!()
    };
    assert_eq!(message.content(), Some(&JsonValue::Null));
    assert!(
        message
            .content_parts()
            .iter()
            .all(|part| part.value() == &JsonValue::Null)
    );
    assert_eq!(message.content_parts().len(), 2);
    let report = tokenized.report.observation(0).unwrap();
    assert_eq!(report.withheld(TokenFamily::Message), 1);
    assert!(report.family_withheld(TokenFamily::Message));
    assert!(!report.family_withheld(TokenFamily::ToolArguments));
    assert!(!report.emitted(Slot::API_KEY));
    assert_identity_kept(&input[0], &tokenized.observations[0]);
}

/// A small deterministic generator, so the corpus is the same every run.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self, bound: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 33) as usize) % bound
    }
}

#[test]
fn output_is_never_longer_than_input() {
    let pieces = [
        "a".to_owned(),
        " ".to_owned(),
        "é".to_owned(),
        "\u{FDD0}".to_owned(),
        "\u{FFFD}".to_owned(),
        "Q".to_owned(),
        "QQ".to_owned(),
        "ZZZ".to_owned(),
        "-".to_owned(),
        "[redacted-secret]".to_owned(),
        "Bearer ".to_owned(),
        token("Rand"),
        format!("{}{}", "sk-", "ab".repeat(9)),
    ];
    let patterns = [("custom.q", "Q+"), ("custom.z", "Z{3,}")];
    for on_incomplete in [OnIncomplete::Withhold, OnIncomplete::PassRaw] {
        let config = config_with(on_incomplete, &patterns);
        let mut random = Lcg(0x5eed);
        for _ in 0..400 {
            let length = random.next(12);
            let text: String = (0..length)
                .map(|_| pieces[random.next(pieces.len())].as_str())
                .collect();
            if text.is_empty() {
                continue;
            }
            let input = [text_message(&text)];
            let tokenized = run(&input, &config);
            let output = &tokenized.observations[0];
            let report = tokenized.report.observation(0).unwrap();
            match content(output) {
                Some(JsonValue::String(rewritten)) => {
                    assert!(rewritten.len() <= text.len());
                    assert!(unicode_normalization::is_nfc(rewritten));
                    let written = rewritten.chars().filter(|c| is_slot_char(*c)).count();
                    let counted: u64 = (0..Slot::COUNT as u8)
                        .map(|slot| report.count(TokenFamily::Message, Slot::new(slot).unwrap()))
                        .sum();
                    assert_eq!(written as u64, counted);
                }
                Some(JsonValue::Null) => {
                    assert_eq!(on_incomplete, OnIncomplete::Withhold);
                    assert_eq!(report.withheld(TokenFamily::Message), 1);
                }
                other => panic!("unexpected content {other:?}"),
            }
            assert_identity_kept(&input[0], output);
        }
    }
}

#[test]
fn charging_sees_classes_times_length_and_its_error_stops_the_run() {
    let input = maximal();
    let config = config_with(OnIncomplete::Withhold, &[("custom.q", "Q+")]);
    let mut charges = Vec::new();
    tokenize::<()>(&input, &config, &mut |bytes| {
        charges.push(bytes);
        Ok(())
    })
    .unwrap();
    // Two classes: every scan is charged twice the string's length.
    assert!(!charges.is_empty());
    assert!(charges.iter().all(|bytes| bytes % 2 == 0));
    let expected: usize = input
        .iter()
        .flat_map(|observation| {
            let mut strings = exposed_strings(observation);
            // Keys and declarations are neutralized, never scanned.
            strings
                .retain(|text| text.contains(super::fixtures::CANARY) || *text == "p".repeat(600));
            strings
        })
        .map(|text| 2 * text.len())
        .sum();
    assert_eq!(charges.iter().sum::<usize>(), expected);

    let total: usize = charges.iter().sum();
    let mut spent = 0;
    let result = tokenize(&input, &config, &mut |bytes| {
        spent += bytes;
        if spent > total / 2 {
            Err("budget exhausted")
        } else {
            Ok(())
        }
    });
    assert_eq!(result.unwrap_err(), "budget exhausted");
}

/// A call at the bounded-value cap: sixteen argument members recorded as
/// bounded, one argument holding a complete credential, and a result with
/// a one-byte match, and the facets and texts sources derive from the
/// arguments.
fn call_at_the_cap() -> CanonicalObservationV2 {
    // Sixteen members over the value bound, each replaced and recorded as
    // a source's bounded conversion does.
    let mut members = serde_json::Map::new();
    for index in 0..16 {
        members.insert(format!("m{index:02}"), "x".repeat(4_097).into());
    }
    members.insert("key".to_owned(), token("Capk").into());
    members.insert("path".to_owned(), token("Capp").into());
    let (arguments, bounded) = JsonValue::try_from_source_value_bounded(
        BoundedTarget::Arguments,
        &serde_json::Value::Object(members),
    )
    .unwrap();
    assert_eq!(bounded.len(), 16, "the fixture starts at the cap");
    let tool = ToolObservation::new()
        .with_name("synthetic_tool")
        .unwrap()
        .with_arguments(arguments)
        .with_searchable_arguments(format!("find {}", token("Caps")))
        .unwrap()
        .with_result(JsonValue::string("out Q"))
        .with_operation(
            ToolOperation::new(ToolKind::Shell)
                .with_command(format!("run {}", token("Capc")))
                .with_authored_key("key"),
        )
        .with_bounded_values(bounded);
    CanonicalObservationV2::builder(
        ObservationBody::Tool(tool),
        ObservationStage::ToolExecutionCompleted,
        ObservedAt::new(OBSERVED_AT).unwrap(),
        source("native-capped-call"),
    )
    .fact_metadata("tool.name", FactMetadata::reported().unwrap())
    .fact_metadata("tool.arguments", FactMetadata::reported().unwrap())
    .fact_metadata("tool.searchable_arguments", FactMetadata::parsed().unwrap())
    .fact_metadata("tool.result", FactMetadata::reported().unwrap())
    .facet(
        "command.text",
        SemanticFacet::new(JsonValue::string(format!("run {}", token("Capc")))),
    )
    .unwrap()
    .fact_metadata("command.text", FactMetadata::parsed().unwrap())
    .build()
    .unwrap()
}

/// The operands kept of arguments replaced whole are content like any other: a
/// credential in them is tokenized. The capped call below also withholds them.
#[test]
fn operands_kept_of_replaced_arguments_are_tokenized() {
    let command = format!("run {}", token("Capo"));
    let mut members = serde_json::Map::new();
    for index in 0..17 {
        members.insert(format!("m{index:02}"), "x".repeat(4_097).into());
    }
    members.insert("command".to_owned(), command.clone().into());
    let source_value = serde_json::Value::Object(members);
    let (arguments, bounded) =
        JsonValue::try_from_source_value_bounded(BoundedTarget::Arguments, &source_value).unwrap();
    let tool = ToolObservation::new()
        .with_name("synthetic_tool")
        .unwrap()
        .with_arguments(arguments)
        .with_bounded_values(bounded)
        .with_operands_of(&source_value);
    assert!(format!("{:?}", tool.arguments_or_operands()).contains(&command));
    let input = [CanonicalObservationV2::builder(
        ObservationBody::Tool(tool),
        ObservationStage::ToolRequested,
        ObservedAt::new(OBSERVED_AT).unwrap(),
        source("native-operands"),
    )
    .fact_metadata("tool.name", FactMetadata::reported().unwrap())
    .fact_metadata("tool.arguments", FactMetadata::reported().unwrap())
    .build()
    .unwrap()];
    let tokenized = run(&input, &config_with(OnIncomplete::Withhold, &[]));
    let ObservationBody::Tool(tool) = tokenized.observations[0].body() else {
        unreachable!()
    };
    assert_eq!(tool.arguments(), Some(&JsonValue::Null));
    let shown = format!("{:?}", tool.arguments_or_operands());
    assert!(shown.contains("run "), "{shown}");
    assert!(!dump(&tokenized.observations[0]).contains(&token("Capo")));
    assert!(!shown.contains(&token("Capo")), "{shown}");
}

#[test]
fn a_field_the_cap_replaces_is_withheld_with_its_family() {
    let input = [call_at_the_cap()];
    let config = config_with(OnIncomplete::Withhold, &[("custom.short", "Q")]);
    let tokenized = run(&input, &config);
    let output = &tokenized.observations[0];
    let ObservationBody::Tool(tool) = output.body() else {
        unreachable!()
    };
    // Withholding the result adds its root entry; the cap then replaces the
    // arguments, which held more entries, whole.
    assert_eq!(tool.result(), Some(&JsonValue::Null));
    assert_eq!(tool.arguments(), Some(&JsonValue::Null));
    // The report and the copy agree: the argument family is withheld, with
    // everything derived from the arguments.
    let report = tokenized.report.observation(0).unwrap();
    assert!(report.family_withheld(TokenFamily::ToolArguments));
    assert_eq!(report.count(TokenFamily::ToolArguments, Slot::API_KEY), 0);
    assert_eq!(tool.searchable_arguments(), None);
    assert_eq!(tool.arguments_or_operands(), Some(&JsonValue::Null));
    assert!(tool.operation().unwrap().commands().is_empty());
    assert!(!output.facets().contains_key("command.text"));
    assert!(!output.fact_metadata().contains_key("command.text"));
    assert!(!dump(output).chars().any(is_slot_char), "{}", dump(output));
    for tag in ["Capk", "Caps", "Capc", "Capp"] {
        assert!(!dump(output).contains(&token(tag)), "{tag}");
    }
    assert_identity_kept(&input[0], output);
}

/// That a result may not be shown is decided on its raw text, and holds of the copy.
#[test]
fn a_withheld_result_stays_withheld() {
    let blocks = serde_json::json!([
        {"type": "text", "text": "x".repeat(70_000)},
        {"type": "text", "text": format!("the end {}", token("Kept"))},
    ]);
    let (converted, replaced) = JsonValue::try_from_source_tool_result_bounded(&blocks).unwrap();
    let tool = ToolObservation::new()
        .with_name("synthetic_tool")
        .unwrap()
        .with_result(converted)
        .with_bounded_values(replaced)
        .with_result_text_of(&blocks, 100_000)
        .unwrap();
    let input = CanonicalObservationV2::builder(
        ObservationBody::Tool(tool),
        ObservationStage::ToolResultReturned,
        ObservedAt::new(OBSERVED_AT).unwrap(),
        source("native-withheld"),
    )
    .fact_metadata("tool.name", FactMetadata::reported().unwrap())
    .fact_metadata("tool.result", FactMetadata::reported().unwrap())
    .build()
    .unwrap();
    for mode in [OnIncomplete::Withhold, OnIncomplete::PassRaw] {
        let tokenized = run(std::slice::from_ref(&input), &config_with(mode, &[]));
        let ObservationBody::Tool(tool) = tokenized.observations[0].body() else {
            unreachable!()
        };
        assert!(tool.withholds_result());
        assert_eq!(tool.shown_result(), Some(&JsonValue::string("[redacted]")));
    }
}
