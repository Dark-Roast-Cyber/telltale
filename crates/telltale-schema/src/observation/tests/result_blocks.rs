//! The text of a tool result's content blocks is direct text; everything else
//! in the list keeps the structured bounds.

use super::*;
use serde_json::{Value, json};

fn text(bytes: usize) -> Value {
    json!({"type": "text", "text": "x".repeat(bytes)})
}

fn image(bytes: usize) -> Value {
    json!({"type": "image", "data": "A".repeat(bytes), "mimeType": "image/png"})
}

fn resource(bytes: usize) -> Value {
    json!({"type": "resource", "resource": {"uri": "synthetic:a", "text": "x".repeat(bytes)}})
}

/// The bounded conversion, whose value must also pass validation, and which
/// the strict conversion must agree with on whether anything was replaced.
fn convert(value: &Value) -> (JsonValue, Vec<(String, BoundDimension)>) {
    let (converted, replaced) = JsonValue::try_from_source_tool_result_bounded(value).unwrap();
    let strict = JsonValue::try_from_source_tool_result(value);
    assert_eq!(strict.is_ok(), replaced.is_empty());
    if let Ok(strict) = strict {
        assert_eq!(strict, converted);
    }
    super::super::value::bounded_tool_result_bytes(&converted).unwrap();
    let mut entries = Vec::new();
    for value in &replaced {
        assert_eq!(value.target(), BoundedTarget::Result);
        entries.push((value.pointer().to_owned(), value.dimension()));
    }
    (converted, entries)
}

fn replaced(value: &Value) -> Vec<(String, BoundDimension)> {
    convert(value).1
}

fn at(pointer: &str, dimension: BoundDimension) -> Vec<(String, BoundDimension)> {
    vec![(pointer.to_owned(), dimension)]
}

#[test]
fn block_text_has_the_direct_text_bound() {
    for kind in ["text", "input_text", "output_text"] {
        for (bytes, expected) in [
            (4_097, vec![]),
            (65_536, vec![]),
            (65_537, at("/1/text", BoundDimension::StringBytes)),
        ] {
            let value = json!([image(10), {"type": kind, "text": "x".repeat(bytes)}]);
            assert_eq!(replaced(&value), expected, "{kind} {bytes}");
        }
    }
    assert_eq!(replaced(&json!([image(10), resource(65_536)])), []);
    assert_eq!(
        replaced(&json!([image(10), resource(65_537)])),
        at("/1/resource/text", BoundDimension::StringBytes)
    );
    // The bound holds for the normalized text: this character grows from 3
    // bytes to 9.
    let grown = json!([{"type": "text", "text": "\u{fb2c}".repeat(12_000)}]);
    assert_eq!(replaced(&grown), at("/0/text", BoundDimension::StringBytes));
}

#[test]
fn blocks_share_the_bound_and_the_largest_text_is_replaced_first() {
    use BoundDimension::EncodedBytes;
    assert_eq!(replaced(&json!([text(32_768), text(32_768)])), []);
    assert_eq!(
        replaced(&json!([text(32_768), text(32_769)])),
        at("/1/text", EncodedBytes)
    );
    // Ties go in order, and only as many are replaced as need be.
    let value = json!([
        text(100),
        text(30_000),
        image(10),
        resource(30_000),
        text(30_000)
    ]);
    let (converted, entries) = convert(&value);
    assert_eq!(entries, at("/1/text", EncodedBytes));
    let JsonValue::Array(blocks) = &converted else {
        panic!("a list")
    };
    let lengths = blocks
        .iter()
        .map(|block| block.content_block_text().map(str::len));
    assert_eq!(
        lengths.collect::<Vec<_>>(),
        [Some(100), None, None, Some(30_000), Some(30_000)]
    );
    // The replaced block keeps the rest of its members.
    let JsonValue::Object(block) = &blocks[1] else {
        panic!("a block")
    };
    assert_eq!(block["type"], JsonValue::string("text"));
    assert_eq!(block["text"], JsonValue::Null);
}

#[test]
fn everything_else_in_a_result_keeps_the_structured_bounds() {
    use BoundDimension::{EncodedBytes, StringBytes};
    let over = "x".repeat(4_097);
    for (value, pointer) in [
        (json!([text(10), image(4_097)]), "/1/data"),
        (json!([{"type": "future", "text": over}]), "/0/text"),
        (json!([{"text": over}]), "/0/text"),
        (
            json!([{"type": "text", "text": "a", "note": over}]),
            "/0/note",
        ),
        (
            json!([{"type": "resource", "text": over, "resource": {"text": "a"}}]),
            "/0/text",
        ),
        (
            json!([{"type": "resource", "resource": {"blob": over}}]),
            "/0/resource/blob",
        ),
        (
            json!([{"type": "text", "text": {"text": over}}]),
            "/0/text/text",
        ),
        (json!([over]), "/0"),
        // Only a result that is a list has blocks.
        (json!({"type": "text", "text": over}), "/text"),
        (
            json!({"content": [{"type": "text", "text": over}]}),
            "/content/0/text",
        ),
        (json!([[{"type": "text", "text": over}]]), "/0/0/text"),
    ] {
        assert_eq!(replaced(&value), at(pointer, StringBytes), "{pointer}");
    }
    // The structure beside the text has its own budget, which text does not
    // use up and is not replaced for.
    let value = json!([
        text(60_000),
        image(4_000),
        image(4_001),
        image(4_000),
        image(4_000),
        image(4_000)
    ]);
    assert_eq!(replaced(&value), at("/2", EncodedBytes));
}

/// The relaxation is the result's alone: a list of the same shape in the
/// arguments, or converted as an ordinary value, keeps the structured bounds.
#[test]
fn only_a_tool_result_has_block_text() {
    let one = json!([text(4_097)]);
    let many = json!([
        text(4_000),
        text(4_000),
        text(4_000),
        text(4_000),
        text(4_000)
    ]);
    let (_, entries) = bounded(&one);
    assert_eq!(
        replacements(&entries),
        [("/0/text", BoundDimension::StringBytes)]
    );
    let (_, entries) = bounded(&many);
    assert_eq!(
        replacements(&entries),
        [("/0", BoundDimension::EncodedBytes)]
    );
    for value in [&one, &many] {
        assert!(JsonValue::try_from_source_value(value).is_err());
        assert!(JsonValue::try_from_source_tool_result(value).is_ok());
    }
    let block_text = JsonValue::try_from_source_tool_result(&one).unwrap();
    let build = |arguments: JsonValue, result: JsonValue| {
        build_with_provenance(
            ObservationBody::Tool(tool_with(arguments, result)),
            ObservationStage::ToolResultReturned,
            &TOOL_PATHS,
        )
    };
    build(JsonValue::Null, block_text.clone()).expect("a result");
    let error = build(block_text, JsonValue::Null).expect_err("arguments");
    assert_eq!(error.bound_dimension(), Some(BoundDimension::StringBytes));
}

/// As for one string, the bound holds for the text as reported and as
/// normalized, whichever is longer, and for all blocks together.
#[test]
fn the_source_length_of_block_text_has_the_bound_too() {
    use BoundDimension::{EncodedBytes, StringBytes};
    // Three bytes that normalize to two.
    let composed = |count: usize| json!({"type": "text", "text": "e\u{301}".repeat(count)});
    assert_eq!(replaced(&json!([composed(21_845)])), []);
    assert_eq!(
        replaced(&json!([composed(21_846)])),
        at("/0/text", StringBytes)
    );
    assert_eq!(replaced(&json!([composed(10_922), composed(10_923)])), []);
    assert_eq!(
        replaced(&json!([composed(10_923), composed(10_924)])),
        at("/1/text", EncodedBytes)
    );
    let resource = json!({"type": "resource", "resource": {"text": "e\u{301}".repeat(10_924)}});
    assert_eq!(
        replaced(&json!([composed(10_923), resource])),
        at("/1/resource/text", EncodedBytes)
    );
    // A block replaced for its own length no longer counts.
    assert_eq!(
        replaced(&json!([composed(21_846), composed(21_845)])),
        at("/0/text", StringBytes)
    );
}
