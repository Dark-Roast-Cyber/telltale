use super::*;

#[test]
fn bounded_conversion_replaces_only_the_value_over_each_bound() {
    use serde_json::{Value, json};
    let nested = |count| (0..count).fold(Value::Null, |value, _| json!([value]));
    let members = |count| {
        Value::Object(
            (0..count)
                .map(|index| (format!("k{index}"), json!(index)))
                .collect(),
        )
    };
    for (value, pointer, dimension) in [
        (
            json!({"a":"x".repeat(4097), "path":"/p"}),
            "/a",
            BoundDimension::StringBytes,
        ),
        (
            json!({"a":nested(5), "path":"/p"}),
            "/a/0/0/0/0",
            BoundDimension::Depth,
        ),
        (
            json!({"a":vec![json!(1); 65], "path":"/p"}),
            "/a",
            BoundDimension::ArrayItems,
        ),
        (
            json!({"a":members(33), "path":"/p"}),
            "/a",
            BoundDimension::ObjectMembers,
        ),
        (
            json!({"a":{"k".repeat(65):1, "b":2}, "path":"/p"}),
            "/a",
            BoundDimension::KeyBytes,
        ),
    ] {
        let strict = JsonValue::try_from_source_value(&value).unwrap_err();
        assert_eq!(strict.bound_dimension(), Some(dimension));
        let (converted, replaced) = bounded(&value);
        assert_eq!(replacements(&replaced), [(pointer, dimension)]);
        assert!(
            replaced
                .iter()
                .all(|entry| entry.target() == BoundedTarget::Arguments)
        );
        let JsonValue::Object(fields) = &converted else {
            panic!("arguments stay an object")
        };
        assert_eq!(fields["path"], JsonValue::string("/p"));
        super::super::value::validate_bounded_values(&replaced, Some(&converted), None, [false; 2])
            .unwrap();
    }
    // An over-long key drops only its member; its siblings stay.
    let (converted, _) = bounded(&json!({"a":{"k".repeat(65):1, "b":2}}));
    assert_eq!(
        converted,
        JsonValue::try_from_source_value(&json!({"a":{"b":2}})).unwrap()
    );
    // At each bound the value converts as strictly and records nothing.
    for value in [
        json!({"a":"x".repeat(4096)}),
        json!({"a":nested(4)}),
        json!({"a":vec![json!(1); 64]}),
        json!({"a":members(32)}),
        json!({"k".repeat(64):1}),
        json!(["\u{1}".repeat(2730)]),
    ] {
        let (converted, replaced) = bounded(&value);
        assert!(replaced.is_empty());
        assert_eq!(converted, JsonValue::try_from_source_value(&value).unwrap());
    }
}

#[test]
fn bounded_conversion_replaces_the_largest_members_until_the_value_fits() {
    use serde_json::json;
    let value = json!({"a":["\u{1}".repeat(2000)], "b":["\u{1}".repeat(1000)], "c":"/p"});
    assert_eq!(
        JsonValue::try_from_source_value(&value)
            .unwrap_err()
            .bound_dimension(),
        Some(BoundDimension::EncodedBytes)
    );
    let (converted, replaced) = bounded(&value);
    assert_eq!(
        replacements(&replaced),
        [("/a", BoundDimension::EncodedBytes)]
    );
    let JsonValue::Object(fields) = &converted else {
        panic!("arguments stay an object")
    };
    assert_eq!(fields["a"], JsonValue::Null);
    assert!(matches!(fields["b"], JsonValue::Array(_)));
    assert_eq!(fields["c"], JsonValue::string("/p"));

    // Declared text keeps its budget; when the texts together overflow the
    // aggregate, the largest goes whole and the rest stays whole.
    let declared = ArgumentText::new().with_key("old").with_key("new");
    let value = json!({"old":"x".repeat(40_000), "new":"y".repeat(30_000), "path":"/p"});
    let (converted, replaced) =
        JsonValue::try_from_source_tool_arguments_bounded(&declared, &value).unwrap();
    assert_eq!(
        replacements(&replaced),
        [("/old", BoundDimension::EncodedBytes)]
    );
    let JsonValue::Object(fields) = &converted else {
        panic!("arguments stay an object")
    };
    assert_eq!(fields["new"], JsonValue::string("y".repeat(30_000)));
    // Text over its own budget is replaced, never shortened.
    let value = json!({"old":"x".repeat(65_537), "path":"/p"});
    let (converted, replaced) =
        JsonValue::try_from_source_tool_arguments_bounded(&declared, &value).unwrap();
    assert_eq!(
        replacements(&replaced),
        [("/old", BoundDimension::StringBytes)]
    );
    assert_eq!(replaced[0].bytes(), 65_537);
    let JsonValue::Object(fields) = &converted else {
        panic!("arguments stay an object")
    };
    assert_eq!(fields["old"], JsonValue::Null);
    assert_eq!(fields["path"], JsonValue::string("/p"));
    // A direct result over the text budget is replaced whole.
    let (converted, replaced) =
        JsonValue::try_from_source_tool_result_bounded(&json!("x".repeat(65_537))).unwrap();
    assert_eq!(converted, JsonValue::Null);
    assert_eq!(replacements(&replaced), [("", BoundDimension::StringBytes)]);
    assert_eq!(replaced[0].target(), BoundedTarget::Result);
}

#[test]
fn bounded_conversion_over_the_entry_cap_replaces_the_whole_field() {
    use serde_json::{Value, json};
    let over = |count| {
        Value::Object(
            (0..count)
                .map(|index| (format!("k{index}"), json!("x".repeat(4097))))
                .collect(),
        )
    };
    let (converted, replaced) = bounded(&over(TOOL_MAX_BOUNDED_VALUES));
    assert_eq!(replaced.len(), TOOL_MAX_BOUNDED_VALUES);
    assert!(matches!(converted, JsonValue::Object(_)));
    let value = over(TOOL_MAX_BOUNDED_VALUES + 1);
    let (converted, replaced) = bounded(&value);
    assert_eq!(converted, JsonValue::Null);
    assert_eq!(replacements(&replaced), [("", BoundDimension::StringBytes)]);
    assert_eq!(
        replaced[0].bytes(),
        serde_json::to_string(&value).unwrap().len() as u64
    );
}

#[test]
fn bounded_values_are_a_side_list_source_data_cannot_forge() {
    use serde_json::json;
    let paths = [
        ("tool.name", FactProvenance::Reported),
        ("tool.arguments", FactProvenance::Reported),
    ];
    let tool = |arguments: JsonValue| {
        ToolObservation::new()
            .with_name("synthetic")
            .unwrap()
            .with_arguments(arguments)
    };
    // A model-supplied null, or an object shaped like an entry, is data.
    let forged = json!({"a":null, "tool.bounded_values":[{"target":"arguments","pointer":"/a","dimension":"string_bytes","bytes":9}]});
    let (arguments, replaced) = bounded(&forged);
    assert!(replaced.is_empty());
    let observation = build_with_provenance(
        ObservationBody::Tool(tool(arguments)),
        ObservationStage::ToolRequested,
        &paths,
    )
    .unwrap();
    assert!(
        !observation
            .fact_metadata()
            .contains_key("tool.bounded_values")
    );
    assert!(
        observation
            .body()
            .semantic_fields()
            .iter()
            .all(|(path, _)| path != "tool.bounded_values")
    );

    // A real replacement is emitted with fixed metadata.
    let (arguments, replaced) = bounded(&json!({"private_member":"x".repeat(4097), "path":"/p"}));
    let replaced_tool = tool(arguments).with_bounded_values(replaced.clone());
    assert!(replaced_tool.bounded_member(BoundedTarget::Arguments, "private_member"));
    assert!(!replaced_tool.bounded_member(BoundedTarget::Arguments, "path"));
    assert!(!replaced_tool.bounded_member(BoundedTarget::Result, "private_member"));
    let observation = build_with_provenance(
        ObservationBody::Tool(replaced_tool.clone()),
        ObservationStage::ToolRequested,
        &paths,
    )
    .unwrap();
    assert_eq!(
        observation.fact_metadata()["tool.bounded_values"].provenance(),
        FactProvenance::Derived
    );
    let field = observation
        .body()
        .semantic_fields()
        .into_iter()
        .find(|(path, _)| path == "tool.bounded_values")
        .unwrap()
        .1;
    assert_eq!(
        field,
        JsonValue::try_from_source_value(&json!([{"bytes":4097, "dimension":"string_bytes", "pointer":"/private_member", "target":"arguments"}])).unwrap()
    );
    // Source metadata for the list is refused.
    let error = build_with_provenance(
        ObservationBody::Tool(replaced_tool),
        ObservationStage::ToolRequested,
        &[
            paths[0],
            paths[1],
            ("tool.bounded_values", FactProvenance::Reported),
        ],
    )
    .unwrap_err();
    assert_eq!(error.code(), ValidationCode::InvalidMetadata.as_str());
    // An entry must name a replacement that is there.
    let moved = tool(JsonValue::try_from_source_value(&json!({"private_member":"short"})).unwrap())
        .with_bounded_values(replaced.clone());
    let error = build_with_provenance(
        ObservationBody::Tool(moved),
        ObservationStage::ToolRequested,
        &paths,
    )
    .unwrap_err();
    assert_eq!(error.code(), ValidationCode::InvalidBody.as_str());
    // Diagnostics carry neither the keys nor the replaced content.
    let debug = format!("{replaced:?}");
    assert!(
        !debug.contains("private") && !debug.contains("xxx"),
        "{debug}"
    );
}

#[test]
fn fitted_values_replace_the_largest_value_of_either_field_first() {
    let text = |bytes: usize| JsonValue::try_from_source_message_text(&"x".repeat(bytes)).unwrap();
    let object = |members: Vec<(&str, JsonValue)>| {
        JsonValue::object(
            members
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value)),
        )
        .unwrap()
    };
    // A tie goes to the arguments; the other field is kept whole.
    let tool = tool_with(object(vec![("a", text(30_000))]), text(30_000))
        .with_fitted_values()
        .unwrap();
    assert_eq!(
        entries(&tool),
        [(
            BoundedTarget::Arguments,
            "/a".to_owned(),
            BoundDimension::EncodedBytes
        )]
    );
    assert_eq!(tool.result(), Some(&text(30_000)));
    // Otherwise the largest value goes first, and no more than needed.
    let tool = tool_with(
        object(vec![("a", text(20_000)), ("b", text(10_000))]),
        text(25_000),
    )
    // Authored text, so the kept arguments keep the direct-text budget.
    .with_argument_text(ArgumentText::new().with_key("a").with_key("b"))
    .with_fitted_values()
    .unwrap();
    assert_eq!(
        entries(&tool),
        [(
            BoundedTarget::Result,
            String::new(),
            BoundDimension::EncodedBytes
        )]
    );
    assert_eq!(tool.result(), Some(&JsonValue::Null));
    let observation = build_with_provenance(
        ObservationBody::Tool(tool),
        ObservationStage::ToolResultReturned,
        &TOOL_PATHS,
    )
    .unwrap();
    assert!(!format!("{observation:?}").contains("xxxx"));
    // Values that already fit are kept as they are.
    let small = tool_with(object(vec![("a", text(100))]), text(100));
    assert_eq!(small.clone().with_fitted_values().unwrap(), small);
}

/// What a call does is given up last: other arguments and the result go
/// before authored text, that before the command, and that before the
/// operands, and only as far as the room asks.
#[test]
fn fitted_values_give_up_the_command_and_operands_last() {
    let declared = ArgumentText::new()
        .with_key("command")
        .with_key("text")
        .with_operand_key("path");
    let fit = |members: &[(&str, usize)], result: usize, room: usize| {
        let text = |bytes: usize| JsonValue::string("x".repeat(bytes));
        let arguments = JsonValue::object(
            members
                .iter()
                .map(|(key, bytes)| ((*key).to_owned(), text(*bytes))),
        )
        .unwrap();
        let tool = tool_with(arguments, text(result))
            .with_argument_text(declared.clone())
            .with_values_fitted_to(room)
            .unwrap();
        let size = |value: Option<&JsonValue>| value.unwrap().encoded_byte_len().unwrap();
        assert!(size(tool.arguments()) + size(tool.result()) <= room);
        entries(&tool)
            .into_iter()
            .map(|(target, pointer, _)| format!("{}{pointer}", target.as_str()))
            .collect::<Vec<_>>()
    };
    let call = [
        ("command", 60_000),
        ("path", 20),
        ("a", 4_000),
        ("b", 3_000),
    ];
    // The largest that is not named goes first, and then no more than needed.
    assert_eq!(fit(&call, 10, 64_000), ["arguments/a"]);
    assert_eq!(fit(&call, 10, 61_000), ["arguments/a", "arguments/b"]);
    // A result, however small beside the command.
    assert_eq!(fit(&call[..2], 20_000, 65_000), ["result"]);
    // Where all of that is not enough it is kept, and the command goes.
    assert_eq!(fit(&call, 10, 50_000), ["arguments/command"]);
    // Other authored text before the command, though it is smaller.
    let texts = [("command", 40_000), ("text", 30_000), ("path", 20)];
    assert_eq!(fit(&texts, 10, 65_000), ["arguments/text"]);
    // An operand outlasts everything, though a long one would do alone.
    let written = [("path", 4_000), ("text", 60_000)];
    assert_eq!(fit(&written, 10, 63_000), ["arguments/text"]);
}

/// A tool observation over its aggregate says what room its values have, and
/// values fitted to that room build, unless recording the replacements needs
/// more: the next failure then says so.
#[test]
fn an_overflow_says_what_room_the_tool_values_have() {
    let declared = ArgumentText::new().with_key("command");
    let arguments = JsonValue::object([
        ("command".to_owned(), JsonValue::string("x".repeat(60_000))),
        ("a".to_owned(), JsonValue::string("x".repeat(4_000))),
    ])
    .unwrap();
    let tool =
        tool_with(arguments, JsonValue::string("x".repeat(4_000))).with_argument_text(declared);
    let build = |tool: ToolObservation| {
        let mut paths = TOOL_PATHS.to_vec();
        if !tool.bounded_values().is_empty() {
            paths.push(("tool.bounded_values", FactProvenance::Derived));
        }
        build_with_provenance(
            ObservationBody::Tool(tool),
            ObservationStage::ToolResultReturned,
            &paths,
        )
    };
    let error = build(tool.clone()).unwrap_err();
    assert_eq!(error.bound_dimension(), Some(BoundDimension::EncodedBytes));
    let name = "\"synthetic\"".len();
    assert_eq!(
        error.tool_value_room(),
        Some(SEMANTIC_MAX_TOTAL_BYTES - name)
    );
    let fitted = tool
        .with_values_fitted_to(error.tool_value_room().unwrap())
        .unwrap();
    assert_eq!(entries(&fitted).len(), 1);
    // The command is as it was.
    let JsonValue::Object(members) = fitted.arguments().unwrap() else {
        panic!("arguments stay an object")
    };
    assert_eq!(members["command"].encoded_byte_len().unwrap(), 60_002);
    build(fitted).unwrap();
}

#[test]
fn replaced_values_cover_earlier_entries_and_skip_null_fields() {
    let (arguments, replaced) =
        bounded(&serde_json::json!({"long": "z".repeat(4097), "short": "kept"}));
    assert_eq!(replaced.len(), 1);
    let tool = tool_with(arguments, JsonValue::Null)
        .with_bounded_values(replaced)
        .with_replaced_values()
        .unwrap();
    // One entry for the replaced arguments covers the earlier one; the
    // `null` result holds nothing to replace.
    assert_eq!(
        entries(&tool),
        [(
            BoundedTarget::Arguments,
            String::new(),
            BoundDimension::EncodedBytes
        )]
    );
    assert_eq!(tool.arguments(), Some(&JsonValue::Null));
    let observation = build_with_provenance(
        ObservationBody::Tool(tool.clone()),
        ObservationStage::ToolResultReturned,
        &TOOL_PATHS,
    )
    .unwrap();
    assert!(!format!("{observation:?}").contains("kept"));
    // Replacing again records nothing new.
    assert_eq!(tool.clone().with_replaced_values().unwrap(), tool);
}

/// Each field keeps the cap on its own; together they may exceed it. The
/// field with more entries (ties: the arguments) is then replaced whole.
#[test]
fn entries_over_the_cap_replace_the_field_with_more_entries() {
    let members = |count: usize| {
        serde_json::Value::Object(
            (0..count)
                .map(|index| (format!("k{index}"), serde_json::json!("z".repeat(4097))))
                .collect(),
        )
    };
    for (arguments, result, expected) in [
        (16, 1, (BoundedTarget::Arguments, 2)),
        (1, 16, (BoundedTarget::Result, 2)),
        (9, 9, (BoundedTarget::Arguments, 10)),
    ] {
        let (arguments_value, arguments_entries) = bounded(&members(arguments));
        let (result_value, result_entries) =
            JsonValue::try_from_source_value_bounded(BoundedTarget::Result, &members(result))
                .unwrap();
        let tool = ToolObservation::new()
            .with_name("synthetic")
            .unwrap()
            .with_arguments(arguments_value)
            .with_bounded_values(arguments_entries)
            .with_result(result_value)
            .with_bounded_values(result_entries);
        let (whole, count) = expected;
        assert_eq!(tool.bounded_values().len(), count);
        assert!(
            entries(&tool)
                .iter()
                .any(|(target, pointer, _)| *target == whole && pointer.is_empty())
        );
        build_with_provenance(
            ObservationBody::Tool(tool),
            ObservationStage::ToolResultReturned,
            &TOOL_PATHS,
        )
        .unwrap();
    }
}

/// Arguments replaced whole, for whatever reason, stay `null` under one root
/// entry, and the call keeps the operands that were within their bounds: the
/// command, then paths and URLs, then other declared text.
#[test]
fn arguments_replaced_whole_leave_their_operands() {
    use serde_json::json;
    let declared = ArgumentText::new()
        .with_key("cmd")
        .with_key("body")
        .with_operand_key("workdir");
    let command = "echo needle ".repeat(4_000);
    let named = json!({"cmd": command, "body": "text", "workdir": "/w", "url": "https://h.example/x",
        "file_path": "/p", "note": "left out"});
    let kept = ["body", "cmd", "file_path", "url", "workdir"];
    let with = |count: usize, value: serde_json::Value| {
        let mut source = named.clone();
        for index in 0..count {
            source[format!("m{index:03}")] = value.clone();
        }
        source
    };
    let mut over_bound_path = with(17, json!("x".repeat(4_097)));
    over_bound_path["url"] = json!("u".repeat(4_097));
    // Neither member has too many replacements alone.
    let mut nested_source = named.clone();
    for member in ["options", "more"] {
        nested_source[member] = json!({"list": vec!["x".repeat(4_097); 9]});
    }
    let encoded = json!(with(17, json!("x".repeat(4_097))).to_string());
    let whole = declared.clone().with_whole();
    for (label, declared, source, kept) in [
        (
            "entries",
            &declared,
            with(17, json!("x".repeat(4_097))),
            &kept[..],
        ),
        ("members", &declared, with(40, json!(1)), &kept[..]),
        ("nested", &declared, nested_source, &kept[..]),
        ("encoded", &whole, encoded, &kept[..]),
        (
            "an operand over its bound",
            &declared,
            over_bound_path,
            &["body", "cmd", "file_path", "workdir"][..],
        ),
    ] {
        let (arguments, entries) =
            JsonValue::try_from_source_tool_arguments_bounded(declared, &source).unwrap();
        assert_eq!(arguments, JsonValue::Null, "{label}");
        let tool = ToolObservation::new()
            .with_name("synthetic")
            .unwrap()
            .with_arguments(arguments)
            .with_argument_text(declared.clone())
            .with_bounded_values(entries)
            .with_operands_of(&source);
        assert_eq!(tool.arguments(), Some(&JsonValue::Null), "{label}");
        assert_eq!(tool.bounded_values().len(), 1, "{label}");
        let Some(JsonValue::Object(operands)) = tool.arguments_or_operands() else {
            panic!("{label}: no operands")
        };
        assert_eq!(operands.keys().collect::<Vec<_>>(), kept, "{label}");
        assert_eq!(operands["cmd"], JsonValue::string(&command), "{label}");
        for key in ["cmd", "file_path"] {
            assert!(
                !tool.bounded_member(BoundedTarget::Arguments, key),
                "{label}"
            );
        }
        assert!(
            tool.bounded_member(BoundedTarget::Arguments, "note"),
            "{label}"
        );
        // The copy counts toward the observation, which still builds.
        let built = build_with_provenance(
            ObservationBody::Tool(tool.clone()),
            ObservationStage::ToolRequested,
            &TOOL_PATHS[..2],
        )
        .unwrap();
        assert!(built.retained_byte_len() > command.len(), "{label}");
        // Fitting gives up the operands last named first, the command last, and
        // the last attempt keeps none.
        let fitted = tool
            .clone()
            .with_values_fitted_to(command.len() + 40)
            .unwrap();
        let Some(JsonValue::Object(operands)) = fitted.arguments_or_operands() else {
            panic!("{label}: no operands")
        };
        assert!(
            operands.contains_key("cmd") && operands.len() < kept.len(),
            "{label}"
        );
        let none = tool.with_replaced_values().unwrap();
        assert_eq!(
            none.arguments_or_operands(),
            Some(&JsonValue::Null),
            "{label}"
        );
    }
    // Arguments that hold no operand, and arguments not replaced, keep nothing.
    for source in [json!({"note": "x"}), named] {
        let tool = ToolObservation::new()
            .with_arguments(JsonValue::Null)
            .with_operands_of(&source);
        assert_eq!(tool.arguments_or_operands(), Some(&JsonValue::Null));
    }
}

/// The result's entries, or an omitted searchable text's, can push the
/// arguments over the cap after they were converted: the operands stay too.
#[test]
fn arguments_the_cap_replaces_later_leave_their_operands() {
    use serde_json::json;
    let members = |count: usize| {
        let mut value = json!({"command": "echo needle", "path": "/p"});
        for index in 0..count {
            value[format!("k{index}")] = json!("z".repeat(4_097));
        }
        value
    };
    let (arguments, entries) = bounded(&members(TOOL_MAX_BOUNDED_VALUES));
    let tool = ToolObservation::new()
        .with_name("synthetic")
        .unwrap()
        .with_arguments(arguments)
        .with_bounded_values(entries);
    assert!(matches!(tool.arguments(), Some(JsonValue::Object(_))));
    let (result, entries) =
        JsonValue::try_from_source_value_bounded(BoundedTarget::Result, &members(1)).unwrap();
    for (tool, count) in [
        (
            tool.clone()
                .with_result(result)
                .with_bounded_values(entries),
            2,
        ),
        (
            tool.with_bounded_searchable_arguments("y".repeat(4_097))
                .unwrap(),
            2,
        ),
    ] {
        assert_eq!(tool.arguments(), Some(&JsonValue::Null));
        assert_eq!(tool.bounded_values().len(), count);
        assert_eq!(
            tool.arguments_or_operands(),
            Some(
                &JsonValue::object([
                    ("command".to_owned(), JsonValue::string("echo needle")),
                    ("path".to_owned(), JsonValue::string("/p")),
                ])
                .unwrap()
            )
        );
    }
}

/// The bounded conversion decides on the normalized text: a string or key
/// within its bound at the source whose normalized form is over it is
/// replaced or dropped and recorded, like one over it at the source.
#[test]
fn bounded_conversion_decides_on_the_normalized_size() {
    // Each character normalizes to two, of twice its length.
    let expanding = |count: usize| "\u{958}".repeat(count);
    let source = serde_json::json!({"q": expanding(1_365), expanding(21): 1, "kept": "ok"});
    assert!(JsonValue::try_from_source_value(&source).is_err());
    let (value, replaced) = bounded(&source);
    assert_eq!(
        replacements(&replaced),
        [
            ("", BoundDimension::KeyBytes),
            ("/q", BoundDimension::StringBytes)
        ]
    );
    assert_eq!(replaced[1].bytes(), 4_095);
    let JsonValue::Object(members) = &value else {
        panic!("object")
    };
    assert_eq!(members.len(), 2);
    assert_eq!(members["q"], JsonValue::Null);
    assert_eq!(members["kept"], JsonValue::string("ok"));
    // Within the bound once normalized, the string is kept normalized.
    let (value, replaced) = bounded(&serde_json::json!({"q": expanding(600)}));
    assert!(replaced.is_empty());
    assert_eq!(
        value,
        JsonValue::try_from_source_value(&serde_json::json!({"q": expanding(600)})).unwrap()
    );
}
