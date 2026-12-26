use super::*;

#[test]
fn direct_tool_result_text_bounds_are_distinct_from_structured_values() {
    let build = |result: JsonValue| {
        CanonicalObservationV2::builder(
            ObservationBody::Tool(ToolObservation::new().with_result(result)),
            ObservationStage::ToolResultReturned,
            ObservedAt::new(OBSERVED_AT).unwrap(),
            source(),
        )
        .fact_metadata("tool.result", FactMetadata::reported().unwrap())
        .build()
    };
    for text in ["x".repeat(58_346), "é".repeat(32_767), "\n".repeat(32_767)] {
        let value = JsonValue::try_from_source_tool_result(&serde_json::json!(text)).unwrap();
        assert_eq!(
            build(value).unwrap().body(),
            &ObservationBody::Tool(ToolObservation::new().with_result(JsonValue::string(&text)))
        );
    }
    for (text, dimension) in [
        ("x".repeat(65_535), BoundDimension::EncodedBytes),
        ("\n".repeat(32_768), BoundDimension::EncodedBytes),
        ("é".repeat(32_769), BoundDimension::StringBytes),
    ] {
        let error = build(JsonValue::string(text)).unwrap_err();
        assert_eq!(
            error.bound_context(),
            Some(CanonicalBoundContext {
                category: CanonicalFieldCategory::ToolResult,
                dimension,
            })
        );
    }
    assert!(JsonValue::try_from_source_tool_result(&serde_json::json!("x".repeat(65_536))).is_ok());
    assert_eq!(
        JsonValue::try_from_source_tool_result(&serde_json::json!("x".repeat(65_537)))
            .unwrap_err()
            .bound_dimension(),
        Some(BoundDimension::StringBytes)
    );
    // The relaxation is restricted to a direct result, including on embedding
    // construction. It does not extend local evidence, facets or arguments.
    let nested = serde_json::json!({"output": "x".repeat(4_097)});
    assert!(JsonValue::try_from_source_tool_result(&nested).is_err());
    assert!(
        build(
            JsonValue::try_from_source_value(&serde_json::json!({"output":"x".repeat(4_096)}))
                .unwrap()
        )
        .is_ok()
    );
    assert!(
        LocalValue::new(
            JsonValue::string("x".repeat(4_097)),
            None::<&str>,
            FactProvenance::Reported,
            Sensitivity::Normal
        )
        .is_err()
    );
    let arguments = CanonicalObservationV2::builder(
        ObservationBody::Tool(
            ToolObservation::new().with_arguments(JsonValue::string("x".repeat(4_097))),
        ),
        ObservationStage::ToolRequested,
        ObservedAt::new(OBSERVED_AT).unwrap(),
        source(),
    )
    .fact_metadata("tool.arguments", FactMetadata::reported().unwrap())
    .build()
    .unwrap_err();
    assert_eq!(
        arguments.bound_context(),
        Some(CanonicalBoundContext {
            category: CanonicalFieldCategory::ToolArguments,
            dimension: BoundDimension::StringBytes,
        })
    );
}

#[test]
fn apply_patch_text_is_a_narrow_bounded_argument_exception() {
    let build = |name: &str, arguments: JsonValue, result: Option<JsonValue>| {
        let mut tool = ToolObservation::new()
            .with_name(name)
            .unwrap()
            .with_arguments(arguments)
            .with_argument_text(declared(name));
        if let Some(result) = &result {
            tool = tool.with_result(result.clone());
        }
        let mut builder = CanonicalObservationV2::builder(
            ObservationBody::Tool(tool),
            if result.is_some() {
                ObservationStage::ToolExecutionCompleted
            } else {
                ObservationStage::ToolRequested
            },
            ObservedAt::new(OBSERVED_AT).unwrap(),
            source(),
        )
        .fact_metadata("tool.name", FactMetadata::reported().unwrap())
        .fact_metadata("tool.arguments", FactMetadata::reported().unwrap());
        if result.is_some() {
            builder = builder.fact_metadata("tool.result", FactMetadata::reported().unwrap());
        }
        builder.build()
    };
    for (bytes, accepted) in [(9_493, true), (65_507, true), (65_508, false)] {
        let input = serde_json::json!({"patchText":"x".repeat(bytes)});
        let arguments =
            JsonValue::try_from_source_tool_arguments(&declared("apply_patch"), &input).unwrap();
        assert_eq!(build("apply_patch", arguments, None).is_ok(), accepted);
    }
    let long = serde_json::json!({"patchText":"x".repeat(9_493)});
    assert!(JsonValue::try_from_source_tool_arguments(&declared("bash"), &long).is_err());
    for input in [
        serde_json::json!({"patchText": ["ok"]}),
        serde_json::json!({"patchText":"x".repeat(65_537)}),
        serde_json::json!({"patchText":"ok", "command":"x".repeat(4_097)}),
        serde_json::json!({"nested":{"patchText":"x".repeat(4_097)}}),
    ] {
        assert!(
            JsonValue::try_from_source_tool_arguments(&declared("apply_patch"), &input).is_err()
        );
    }
    let arguments =
        JsonValue::try_from_source_tool_arguments(&declared("apply_patch"), &long).unwrap();
    let error = build(
        "apply_patch",
        arguments,
        Some(JsonValue::string("y".repeat(56_020))),
    )
    .unwrap_err();
    assert_eq!(error.bound_dimension(), Some(BoundDimension::EncodedBytes));
    // Direct embedding construction cannot bypass the declared fields.
    let arguments =
        JsonValue::object([("patchText".into(), JsonValue::string("x".repeat(9_493)))]).unwrap();
    assert!(build("bash", arguments, None).is_err());
}

#[test]
fn authored_text_arguments_are_exact_tool_field_pairs() {
    let long = "x".repeat(20_000);
    let tool_body = |name: &str, arguments: JsonValue| {
        ObservationBody::Tool(
            ToolObservation::new()
                .with_name(name)
                .unwrap()
                .with_arguments(arguments)
                .with_argument_text(declared(name)),
        )
    };
    let build = |body: ObservationBody, command: Option<&str>| {
        let mut builder = CanonicalObservationV2::builder(
            body,
            ObservationStage::ToolRequested,
            ObservedAt::new(OBSERVED_AT).unwrap(),
            source(),
        )
        .fact_metadata("tool.name", FactMetadata::reported().unwrap())
        .fact_metadata("tool.arguments", FactMetadata::reported().unwrap());
        if let Some(command) = command {
            builder = builder
                .facet(
                    "command.text",
                    SemanticFacet::new(JsonValue::string(command)),
                )
                .unwrap()
                .fact_metadata("command.text", FactMetadata::parsed().unwrap());
        }
        builder.build()
    };
    for (name, field) in [
        ("patch", "patchText"),
        ("shell", "command"),
        ("bash", "command"),
        ("write", "content"),
        ("edit", "oldString"),
        ("edit", "newString"),
        ("execute", "code"),
        ("subagent", "prompt"),
        ("task", "prompt"),
    ] {
        let input = serde_json::json!({field: long, "path": "./a"});
        let arguments = JsonValue::try_from_source_tool_arguments(&declared(name), &input).unwrap();
        assert!(
            build(tool_body(name, arguments), None).is_ok(),
            "{name}.{field}"
        );
        // The same field on another tool, or another field, keeps ordinary bounds.
        assert!(JsonValue::try_from_source_tool_arguments(&declared("exec"), &input).is_err());
        let other = serde_json::json!({field: "ok", "path": long});
        assert!(JsonValue::try_from_source_tool_arguments(&declared(name), &other).is_err());
    }
    // A non-string field keeps ordinary conversion instead of failing the call.
    let array = serde_json::json!({"command": ["sh", "-c", "true"]});
    let arguments = JsonValue::try_from_source_tool_arguments(&declared("shell"), &array).unwrap();
    assert!(build(tool_body("shell", arguments), None).is_ok());

    // Command text keeps the direct-text budget only for an authored command.
    let shell = JsonValue::try_from_source_tool_arguments(
        &declared("shell"),
        &serde_json::json!({"command": long}),
    )
    .unwrap();
    assert!(build(tool_body("shell", shell), Some(&long)).is_ok());

    // A command near the direct-text budget fits once: the command facet that
    // repeats it adds nothing to the observation aggregate, whether the
    // arguments hold it as `command` or are the command string itself (a
    // user `!` command). A facet that differs from the argument still counts.
    let near = "y".repeat(60_000);
    for input in [
        serde_json::json!({"command": near}),
        serde_json::json!(near),
    ] {
        let arguments =
            JsonValue::try_from_source_tool_arguments(&declared("shell"), &input).unwrap();
        let observation = build(tool_body("shell", arguments.clone()), Some(&near)).unwrap();
        // Retained bytes still count both copies.
        assert!(
            observation.retained_byte_len() > 2 * near.len(),
            "{input:.20}"
        );
        let other = format!("{near}!");
        let error = build(tool_body("shell", arguments), Some(&other)).unwrap_err();
        assert_eq!(error.bound_dimension(), Some(BoundDimension::EncodedBytes));
    }
    // A bare command string keeps the direct-text maximum, and only as the
    // v2 `shell` tool's arguments.
    let over = serde_json::json!("z".repeat(TOOL_RESULT_MAX_TEXT_BYTES + 1));
    assert!(JsonValue::try_from_source_tool_arguments(&declared("shell"), &over).is_err());
    let bare = serde_json::json!(long);
    for name in ["read", "bash"] {
        assert!(JsonValue::try_from_source_tool_arguments(&declared(name), &bare).is_err());
    }
    // Codex freeform custom tools take one authored string: an `exec` script
    // or an `apply_patch` patch. It gets the text budget but is not a command.
    for name in ["exec", "apply_patch"] {
        let arguments = JsonValue::try_from_source_tool_arguments(&declared(name), &bare).unwrap();
        assert!(build(tool_body(name, arguments.clone()), None).is_ok());
        assert!(build(tool_body(name, arguments), Some(&long)).is_err());
        assert!(JsonValue::try_from_source_tool_arguments(&declared(name), &over).is_err());
        let direct = JsonValue::String("S".repeat(LOCAL_MAX_STRING_BYTES + 1));
        assert!(build(tool_body("read", direct), None).is_err());
    }

    let error = build(
        tool_body("exec", JsonValue::object([]).unwrap()),
        Some(&long),
    )
    .unwrap_err();
    assert_eq!(
        error.bound_context(),
        Some(CanonicalBoundContext {
            category: CanonicalFieldCategory::CommandText,
            dimension: BoundDimension::StringBytes,
        })
    );
}

#[test]
fn a_declared_operation_changes_neither_identity_nor_retained_bytes() {
    let arguments = serde_json::json!({"file_path": "/p/a", "content": "synthetic"});
    let bare = declared_tool(Some(arguments.clone()), None);
    let declared = declared_tool(
        Some(arguments),
        Some(ToolOperation::new(ToolKind::FileWrite).with_written_path("/p/a")),
    );
    assert_eq!(bare.observation_id(), declared.observation_id());
    assert_eq!(bare.retained_byte_len(), declared.retained_byte_len());
    assert_eq!(operation_of(&declared).written_paths(), ["/p/a"]);
}

#[test]
fn argument_roles_change_neither_identity_nor_retained_bytes() {
    let arguments = serde_json::json!({"path": "/p/a", "new_str": "synthetic", "old_str": "x"});
    let bare = declared_tool(Some(arguments.clone()), None);
    let declared = declared_tool(
        Some(arguments),
        Some(
            ToolOperation::new(ToolKind::FileWrite)
                .with_authored_key("new_str")
                .with_replaced_key("old_str")
                .with_authored_text(),
        ),
    );
    assert_eq!(bare.observation_id(), declared.observation_id());
    assert_eq!(bare.retained_byte_len(), declared.retained_byte_len());
    let operation = operation_of(&declared);
    assert_eq!(operation.authored_keys(), ["new_str"]);
    assert_eq!(operation.replaced_keys(), ["old_str"]);
    assert!(operation.authored_text() && operation.has_roles());
}

#[test]
fn operands_take_the_arguments_normal_form_and_never_exceed_them() {
    // An NFD path becomes the NFC path the arguments hold, and repeats merge.
    let nfd = "/p/e\u{301}";
    let nfc = "/p/\u{e9}";
    let declared = declared_tool(
        Some(serde_json::json!({"file_path": nfd})),
        Some(
            ToolOperation::new(ToolKind::FileWrite)
                .with_written_path(nfd)
                .with_written_path(nfc),
        ),
    );
    assert_eq!(operation_of(&declared).written_paths(), [nfc]);

    // Operands that would outweigh the arguments they were read from are
    // dropped; the kind stays.
    for (arguments, operand) in [
        (
            Some(serde_json::json!({"p": "a"})),
            "/a/path/much/longer/than/the/arguments",
        ),
        (None, "/p/a"),
    ] {
        let declared = declared_tool(
            arguments,
            Some(ToolOperation::new(ToolKind::FileWrite).with_written_path(operand)),
        );
        let operation = operation_of(&declared);
        assert_eq!(operation.kind(), ToolKind::FileWrite);
        assert!(operation.written_paths().is_empty());
    }
}

/// Of arguments that do not all fit, the source's own operand is kept before
/// the other keys that name what a call does, text before what is no text, and
/// both before a key that says nothing. The order is one whether the arguments
/// are replaced whole or fitted.
#[test]
fn the_operand_a_source_names_is_kept_before_every_decoy() {
    let wide = serde_json::json!(vec!["w".repeat(4_089); 4]);
    let long = "l".repeat(33_000);
    let file = ArgumentText::new().with_own_operand_key("file_path");
    let shell = ArgumentText::new()
        .with_key("command")
        .with_key("cmd")
        .with_own_operand_key("command");
    let second = ArgumentText::new()
        .with_key("command")
        .with_key("cmd")
        .with_own_operand_key("cmd");
    for (declared, own, decoy, own_value, decoy_value) in [
        (&file, "file_path", "file", serde_json::json!("/a"), &wide),
        (
            &file,
            "file_path",
            "command",
            serde_json::json!("/a"),
            &wide,
        ),
        (&shell, "command", "cmd", serde_json::json!("run"), &wide),
        (
            &shell,
            "command",
            "cmd",
            serde_json::json!(long),
            &serde_json::json!(long),
        ),
        (
            &second,
            "cmd",
            "command",
            serde_json::json!(long),
            &serde_json::json!(long),
        ),
        (
            &ArgumentText::new(),
            "path",
            "file",
            serde_json::json!("/a"),
            &wide,
        ),
    ] {
        for small in [0, 40] {
            let mut source = serde_json::json!({own: own_value, decoy: decoy_value});
            for index in 0..small {
                source[format!("a{index:02}")] = serde_json::json!("s".repeat(400));
            }
            let (converted, entries) =
                JsonValue::try_from_source_tool_arguments_bounded(declared, &source).unwrap();
            assert!(!entries.is_empty(), "{own} {decoy} {small}");
            let body = ToolObservation::new()
                .with_argument_text(declared.clone())
                .with_arguments(converted)
                .with_bounded_values(entries)
                .with_operands_of(&source);
            let kept = |body: &ToolObservation| match body.arguments_or_operands() {
                Some(JsonValue::Object(members)) => {
                    members.get(own) == Some(&JsonValue::string(own_value.as_str().unwrap()))
                }
                _ => false,
            };
            assert!(kept(&body), "{own} {decoy} {small}");
            let fitted = body.with_values_fitted_to(34_000).unwrap();
            assert!(kept(&fitted), "fitted {own} {decoy} {small}");
        }
    }
}

/// Past the cap a conversion records no more of a member and replaces it alone:
/// with an entry for each of 100,000 values it took minutes.
#[test]
fn a_member_past_the_cap_of_replacements_stops_and_is_replaced_alone() {
    let mut value = serde_json::json!([1]);
    for items in [64, 64, 13, 2] {
        value = serde_json::json!(vec![value; items]);
    }
    let source = serde_json::json!({"command":"run", "x":value});
    let list = serde_json::Value::Array(vec![serde_json::json!("run"), value.clone()]);
    let declared = ArgumentText::new().with_key("command");
    let started = std::time::Instant::now();
    let arguments =
        |source| JsonValue::try_from_source_tool_arguments_bounded(&declared, source).unwrap();
    let result = |source| JsonValue::try_from_source_tool_result_bounded(source).unwrap();
    for ((converted, entries), kept, pointer) in [
        (
            arguments(&source),
            serde_json::json!({"command":"run", "x":null}),
            "/x",
        ),
        (
            result(&source),
            serde_json::json!({"command":"run", "x":null}),
            "/x",
        ),
        (result(&list), serde_json::json!(["run", null]), "/1"),
    ] {
        assert_eq!(converted, JsonValue::try_from_source_value(&kept).unwrap());
        let [entry] = entries.as_slice() else {
            panic!("one entry for the member");
        };
        assert_eq!(
            (entry.pointer(), entry.dimension()),
            (pointer, BoundDimension::Depth)
        );
        assert_eq!(entry.bytes(), value.to_string().len() as u64);
    }
    assert!(started.elapsed() < std::time::Duration::from_secs(15));
}

/// An argument no table declares is kept beside one with too many replacements,
/// whether the bound of the arguments together comes first or not.
#[test]
fn an_undeclared_member_is_kept_beside_one_past_the_cap() {
    for long in [0, 5] {
        let mut items = vec!["w".repeat(4_097); 17];
        items.extend(vec!["w".repeat(4_000); long]);
        let source = serde_json::json!({"query":"select 1", "x":items});
        for (converted, entries) in [
            JsonValue::try_from_source_tool_arguments_bounded(&ArgumentText::new(), &source)
                .unwrap(),
            JsonValue::try_from_source_tool_result_bounded(&source).unwrap(),
        ] {
            let JsonValue::Object(members) = &converted else {
                panic!("the members are kept");
            };
            assert_eq!(members["query"], JsonValue::string("select 1"), "{long}");
            assert_eq!(members["x"], JsonValue::Null);
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].pointer(), "/x");
        }
    }
}

/// A name that equals another after normalization takes over its replacements
/// before the object is refused.
#[test]
fn equal_names_with_replacements_are_refused_as_before() {
    let source = serde_json::json!({
        "e\u{301}": vec!["w".repeat(4_097); 5],
        "\u{e9}": "w".repeat(4_097),
        "\u{e9}z": vec!["w".repeat(4_097); 2],
    });
    let error = JsonValue::try_from_source_tool_arguments_bounded(&ArgumentText::new(), &source)
        .unwrap_err();
    assert_eq!(
        error,
        ObservationError::new(ValidationCode::DuplicateObjectKey)
    );
}

/// Names take room too. Members that say nothing about a call give up theirs,
/// whatever they hold, before a value that says what it does is given up.
#[test]
fn members_that_say_nothing_never_displace_what_a_call_does() {
    let command = serde_json::json!(
        (0..3)
            .map(|n| format!("{n}{}", "c".repeat(4_000)))
            .collect::<Vec<_>>()
    );
    let declared = ArgumentText::new().with_own_operand_key("command");
    let name = |index: usize| format!("{}{index:02}", "\u{1}".repeat(62));
    for (kind, filler) in [
        ("null", serde_json::json!(null)),
        ("small", serde_json::json!(1)),
        ("long", serde_json::json!("x".repeat(5_000))),
        (
            "list",
            serde_json::json!(["x".repeat(4_000), "x".repeat(4_000)]),
        ),
    ] {
        // More long values than are recorded one by one leave only the operands.
        let fillers = if kind == "long" { 16 } else { 31 };
        let mut members = serde_json::Map::new();
        members.insert("command".to_owned(), command.clone());
        members.extend((0..fillers).map(|index| (name(index), filler.clone())));
        // Names of a few bytes are no reason to drop anything.
        members.insert("timeout".to_owned(), serde_json::json!(5));
        members.remove(&name(30));
        let source = serde_json::Value::Object(members);
        let (value, entries) =
            JsonValue::try_from_source_tool_arguments_bounded(&declared, &source).unwrap();
        let JsonValue::Object(kept) = &value else {
            panic!("{kind}: {entries:?}");
        };
        assert_eq!(
            kept.get("command"),
            Some(&JsonValue::try_from_source_value(&command).unwrap()),
            "{kind}"
        );
        assert!(value.encoded_byte_len().unwrap() <= LOCAL_MAX_VALUE_BYTES);
        let [dropped] = entries.as_slice() else {
            panic!("{kind}: {entries:?}");
        };
        assert_eq!(dropped.pointer(), "", "{kind}");
        assert_eq!(dropped.dimension(), BoundDimension::KeyBytes, "{kind}");
        super::super::value::validate_bounded_values(&entries, Some(&value), None, [false; 2])
            .unwrap();
    }

    // What is worth nothing is kept where dropping it makes no room.
    let source = serde_json::json!({"command": ["c".repeat(4_000), "c".repeat(4_000), "c".repeat(4_000),
        "c".repeat(4_000), "c".repeat(4_000)], "timeout": 5});
    let (value, entries) =
        JsonValue::try_from_source_tool_arguments_bounded(&declared, &source).unwrap();
    assert_eq!(
        value,
        JsonValue::try_from_source_value(&serde_json::json!({"command": null, "timeout": 5}))
            .unwrap()
    );
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].pointer(), "/command");
}

/// The same holds where the arguments and the result share the room: the names
/// of the result go only where those of the arguments are not enough.
#[test]
fn names_of_a_result_never_displace_what_a_call_does() {
    let command = "c".repeat(30_000);
    let declared = ArgumentText::new()
        .with_key("command")
        .with_own_operand_key("command");
    let named = |count: usize| {
        let names = (0..count).map(|index| {
            (
                format!("{}{index:02}", "\u{1}".repeat(62)),
                serde_json::json!(1),
            )
        });
        serde_json::Value::Object(names.collect())
    };
    let (mut arguments, result) = (named(20), named(30));
    arguments["command"] = serde_json::json!(command);
    let body = ToolObservation::new()
        .with_argument_text(declared.clone())
        .with_arguments(JsonValue::try_from_source_tool_arguments(&declared, &arguments).unwrap())
        .with_result(JsonValue::try_from_source_value(&result).unwrap());
    for (room, result_kept) in [(60_000, true), (43_000, true), (31_000, false)] {
        let fitted = body.clone().with_values_fitted_to(room).unwrap();
        let Some(JsonValue::Object(members)) = fitted.arguments() else {
            panic!("{room}");
        };
        assert_eq!(members.get("command"), Some(&JsonValue::string(&command)));
        let names = match fitted.result() {
            Some(JsonValue::Object(names)) => names.len(),
            other => panic!("{room}: {other:?}"),
        };
        assert_eq!(names == 30, result_kept, "{room}");
        let entries = fitted.bounded_values();
        let expected = usize::from(room < 60_000) + usize::from(!result_kept);
        assert_eq!(entries.len(), expected, "{room} {entries:?}");
        super::super::value::validate_bounded_values(
            entries,
            fitted.arguments(),
            fitted.result(),
            [false; 2],
        )
        .unwrap();
    }
}
