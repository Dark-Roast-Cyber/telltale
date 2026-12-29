//! The text of a tool result's content blocks is direct text; everything else
//! in the list keeps the structured bounds.

use super::*;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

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

/// A list replaced whole keeps text from both of its ends, in order, each text
/// whole, within the room the values leave.
#[test]
fn a_list_replaced_whole_keeps_text_from_both_ends() {
    let kept = |value: &Value, room: usize| {
        let (converted, replaced) = JsonValue::try_from_source_tool_result_bounded(value).unwrap();
        let tool = ToolObservation::new()
            .with_arguments(JsonValue::string("x".repeat(98)))
            .with_result(converted)
            .with_bounded_values(replaced)
            .with_result_text_of(value, room)
            .unwrap();
        assert_eq!(tool.result(), Some(&JsonValue::Null));
        assert_eq!(tool.bounded_values().len(), 1);
        match tool.result_or_text() {
            Some(JsonValue::String(text)) => {
                assert!(text.len() <= TOOL_RESULT_MAX_TEXT_BYTES);
                assert!(104 + tool.result_or_text().unwrap().encoded_byte_len().unwrap() <= room);
                text.split('\n').map(str::to_owned).collect::<Vec<_>>()
            }
            _ => Vec::new(),
        }
    };
    let named =
        |name: &str, bytes: usize| json!({"type": "text", "text": format!("{name:x<bytes$}")});
    let names = |texts: &[String]| {
        let names = texts
            .iter()
            .map(|text| text.trim_end_matches('x').to_owned());
        names.collect::<Vec<_>>()
    };

    // All of it where it fits.
    let short = (0..100).map(|index| named(&format!("{index}."), 5));
    let short = Value::Array(short.collect());
    let texts = kept(&short, 65_536);
    assert_eq!(texts.len(), 100);
    assert_eq!((&*texts[0], &*texts[99]), ("0.xxx", "99.xx"));

    // Half from the start and the rest from the end, the middle left out.
    let long = (0..100).map(|index| named(&format!("{index}."), 2_000));
    let long = Value::Array(long.collect());
    let names_kept = names(&kept(&long, 65_536));
    assert_eq!(names_kept.len(), 32);
    assert_eq!((&*names_kept[0], &*names_kept[15]), ("0.", "15."));
    assert_eq!((&*names_kept[16], &*names_kept[31]), ("84.", "99."));

    // One long text costs its own place, not the others'.
    let mut one = vec![image(10); 70];
    one[0] = named("first.", 60_000);
    one[1] = named("second.", 10);
    one[69] = named("last.", 10);
    assert_eq!(
        names(&kept(&json!(one), 65_536)),
        ["first.", "second.", "last."]
    );
    one[0] = text(65_537);
    assert_eq!(names(&kept(&json!(one), 65_536)), ["second.", "last."]);

    // More than the cap on replacements, and a room that is almost gone.
    let mut capped = vec![image(5_000); 17];
    capped.insert(9, named("caption.", 20));
    assert_eq!(names(&kept(&json!(capped), 65_536)), ["caption."]);
    for room in [0, 104, 106, 114, 125] {
        assert_eq!(kept(&json!(capped), room), [""; 0], "{room}");
    }
    assert_eq!(kept(&json!(capped), 126).len(), 1);

    // Text that escapes to more than its own length counts as encoded.
    let quotes = vec![json!({"type": "text", "text": "\"".repeat(1_000)}); 70];
    assert_eq!(kept(&json!(quotes), 65_536).len(), 32);
    // A list with no text keeps none.
    assert_eq!(kept(&json!(vec![image(10); 70]), 65_536), [""; 0]);
}

/// What redaction hides of the complete list stays hidden when part of the list
/// is left out: at every place of the split and on both sides of a cut.
#[test]
fn a_value_is_withheld_when_its_name_is_left_out() {
    const VALUE: &str = "Synth.val-9x7Kq2";
    let line = |text: String| json!({"type": "text", "text": text});
    let filled = |lead: &str, tail: &str| {
        let fill = "synthetic step\n".repeat(130);
        line(format!("{lead}{fill}{tail}"))
    };
    let read = |blocks: &Value| {
        let (converted, replaced) = JsonValue::try_from_source_tool_result_bounded(blocks).unwrap();
        let tool = ToolObservation::new()
            .with_result(converted)
            .with_bounded_values(replaced)
            .with_result_text_of(blocks, SEMANTIC_MAX_TOTAL_BYTES)
            .unwrap();
        match tool.result_or_text().unwrap() {
            JsonValue::String(text) => text.clone(),
            JsonValue::Array(blocks) => {
                let texts = blocks.iter().filter_map(JsonValue::content_block_text);
                texts.collect::<Vec<_>>().join("\n")
            }
            _ => String::new(),
        }
    };
    let shown = |text: &str| crate::event::redact_multiline_full(text).0.contains(VALUE);
    let names = ["password=", "api_key:", "--password"];
    for name in names {
        assert!(!shown(&format!("{name}\n{VALUE}")), "{name}");
        let (mut cut, mut name_kept) = (0, 0);
        for place in 1..60 {
            let mut blocks = vec![filled("", ""); 70];
            blocks[place - 1] = filled("", name);
            blocks[place] = filled(&format!("{VALUE}\n"), "");
            let text = read(&json!(blocks));
            assert!(text.len() > 50_000, "{name} {place}: only its block goes");
            let held = (text.contains(name), text.contains(VALUE));
            // With its name before it, redaction hides the value as above.
            assert_ne!(held, (false, true), "{name} {place}");
            cut += usize::from(held == (false, false));
            name_kept += usize::from(held == (true, false));
        }
        // The last front block keeps a name whose value was left out.
        assert_eq!(name_kept, 1, "{name}");
        assert!(cut > 30, "{name}");

        // Beside a text replaced for its size, in a list that is not.
        let long = format!("{}{name}", "synthetic step\n".repeat(4_400));
        let kept = line("kept".to_owned());
        let list = json!([line(long.clone()), line(VALUE.to_owned()), image(10), kept]);
        assert_eq!(read(&list), "kept", "{name}");
        // Read beside its name, or beside a text that names nothing, it is kept.
        for list in [
            json!([image(10), line(name.to_owned()), line(VALUE.to_owned())]),
            json!([text(65_537), line(VALUE.to_owned()), image(10)]),
        ] {
            assert!(read(&list).contains(VALUE), "{name}");
        }
        // A separator between them that is a text of its own.
        let bare = name.trim_end_matches(['=', ':']);
        if bare != name {
            let long = format!("{}{bare}", "synthetic step\n".repeat(4_400));
            let separator = line(name[bare.len()..].to_owned());
            let list = json!([line(long), separator, line(VALUE.to_owned()), image(10)]);
            assert!(!read(&list).contains(VALUE), "{name}");
        }
    }

    // A private key of any number of blocks whose first line is left out.
    let mut key = vec![line(format!(
        "{}-----BEGIN PRIVATE KEY-----",
        "synthetic step\n".repeat(4_400)
    ))];
    key.extend((0..40).map(|_| line(format!("U3ludGhldGljS2V5{}", "Q".repeat(48)))));
    key.push(line("-----END PRIVATE KEY-----".to_owned()));
    key.push(line("kept".to_owned()));
    assert_eq!(read(&json!(key)), "kept");
    key.extend(vec![image(10); 70]);
    assert_eq!(read(&json!(key)), "kept");
}

/// Names before many short values, each cut off from its values: the redactor
/// reads a bounded part of the list to withhold them, however many there are,
/// and what it was not read for is withheld as well.
#[test]
fn withholding_reads_a_bounded_part_of_a_list() {
    use super::super::block_text::{beside_a_cut, check_allowance, texts_of};
    let line = |text: String| json!({"type": "text", "text": text});
    let list = |names: usize, fill: &str, name: &str| {
        let mut blocks = Vec::new();
        let mut kept = std::collections::BTreeSet::new();
        for _ in 0..names {
            let fill = fill.repeat(2_850 / fill.len());
            blocks.push(line(format!("{fill}\"{name}\": [")));
            kept.extend(blocks.len()..blocks.len() + 17);
            blocks.extend(vec![line("\"a\",".to_owned()); 17]);
        }
        (blocks, kept)
    };
    for fill in ["synthetic step\n", "x", "\u{1D160}", "password=x "] {
        let read = |names: usize, name: &str| {
            let (blocks, kept) = list(names, fill, name);
            let texts = texts_of(&blocks);
            let mut left = usize::MAX;
            let withheld = beside_a_cut(&texts, &kept, &mut left);
            let all = kept.iter().copied().collect::<Vec<_>>();
            let hidden = if name == "password" { &all[..] } else { &[] };
            assert_eq!(withheld, hidden, "{fill:?} {name}");
            // Less than that only ever withholds more.
            for allowance in [0, 5_000, 50_000] {
                let withheld = beside_a_cut(&texts, &kept, &mut allowance.clone());
                assert!(hidden.iter().all(|index| withheld.contains(index)));
                assert!(allowance > 0 || withheld == all);
            }
            (usize::MAX - left, check_allowance(&blocks))
        };
        for name in ["password", "synthetic"] {
            let (some, _) = read(8, name);
            let (twice, allowance) = read(16, name);
            assert!(twice <= some * 5 / 2, "{fill:?} {name}: {some} {twice}");
            // Text that grows when it is normalized can need more than is given.
            let grows = !fill.is_ascii();
            assert!(grows || twice <= allowance, "{fill:?}: {twice}");
        }
    }
}

/// A list of strings under one name that ends its first text, one string to a text.
fn named_list(fill: usize, count: usize, width: usize) -> Vec<String> {
    let mut texts = vec!["synthetic step\n".repeat(fill) + "\"password\": ["];
    texts.extend((0..count).map(|i| format!("{:.<width$}\",", format!("\"Synth.val-{i:03}"))));
    texts
}

/// Every string of a list belongs to the name before it, however many bytes are
/// between them. Where the name is left out, so is each of its strings.
#[test]
fn a_string_of_a_list_is_withheld_when_its_far_name_is_left_out() {
    // A short list between texts that are kept, and one that goes on for longer
    // than redaction reads at once.
    let mut between = vec!["synthetic text".to_owned(); 40];
    between.extend(named_list(2_200, 500, 90));
    between.push("]\nsynthetic text".to_owned());
    between.extend(vec!["synthetic text".to_owned(); 40]);
    // Longer than any part that is read alone would be, with its commas first.
    let commas = |count: usize| {
        let mut texts = vec!["synthetic step\n".repeat(2_200) + "\"password\": [\"first\""];
        let strings = (0..count).map(|i| format!("{:.<90}\"", format!(",\"Synth.val-{i:04}")));
        texts.extend(strings);
        texts
    };
    // The name of a pair, with a long member between it and its value.
    let mut pair = vec!["{\"name\": \"password\", \"log\": [\"first\"".to_owned()];
    pair.extend((0..9_000).map(|i| format!(",\"synthetic step {i}\"")));
    pair.push("], \"value\": \"Synth.val-0000 with words\"}".to_owned());
    let lists = [
        commas(9_000),
        commas(20_000),
        named_list(2_200, 900, 97),
        named_list(4_400, 40, 316),
        between,
        named_list(2_200, 9_000, 97),
        pair,
    ];
    for (list, texts) in lists.into_iter().enumerate() {
        let blocks = texts
            .iter()
            .map(|text| json!({"type": "text", "text": text}));
        let blocks = Value::Array(blocks.collect());
        for room in [SEMANTIC_MAX_TOTAL_BYTES, 60_000, 12_288, 4_000] {
            let (result, replaced) =
                JsonValue::try_from_source_tool_result_bounded(&blocks).unwrap();
            let tool = ToolObservation::new()
                .with_result(result)
                .with_bounded_values(replaced)
                .with_result_text_of(&blocks, room)
                .unwrap();
            let kept = match tool.result_or_text() {
                Some(JsonValue::String(text)) => text.clone(),
                Some(JsonValue::Array(blocks)) => {
                    let texts = blocks.iter().filter_map(JsonValue::content_block_text);
                    texts.collect::<Vec<_>>().join("\n")
                }
                _ => String::new(),
            };
            let shown = crate::event::redact_multiline_full(&kept).0;
            assert!(!shown.contains("Synth.val-"), "{list} {room}");
            assert!(list != 4 || kept.contains("synthetic text"), "{room}");
        }
        let whole = crate::event::redact_multiline_full(&texts.join("\n")).0;
        assert!(!whole.contains("Synth.val-"), "{list}");
    }
}

/// Two texts that only come to stand side by side because those between them are
/// left out: the name that ends the first is not a value's beside the other name.
#[test]
fn a_name_does_not_hide_the_name_of_the_next_value() {
    for name in ["--password", "{\"token\":", "api_key:"] {
        let mut texts = vec!["synthetic step".to_owned(), name.to_owned()];
        texts.push("x".repeat(70_000));
        texts.push("password: Synth.val-9x7Kq2".to_owned());
        texts.extend(vec!["synthetic end".to_owned(); 3]);
        let blocks = texts
            .iter()
            .map(|text| json!({"type": "text", "text": text}));
        let blocks = blocks.collect::<Vec<_>>();
        let kept = crate::observation::block_text::kept_text(&blocks, SEMANTIC_MAX_TOTAL_BYTES);
        let JsonValue::String(text) = kept.unwrap().1 else {
            panic!("text")
        };
        assert!(text.contains("synthetic step") && text.ends_with("synthetic end"));
        let shown = crate::event::redact_multiline_full(&text).0;
        assert!(!shown.contains("Synth.val-"), "{name}: {shown}");
    }
}

/// Texts of which redaction hides the value in the last only beside those before the
/// one before it.
fn far_name() -> Vec<String> {
    // Reduced from a random list. `<.9>` and `<w9>` stand for nine dots or words.
    let mixed = [
        "password:\n'':['',",
        "'",
        "',{''",
        "''},''",
        ",l,'',",
        "'',[],'",
        "',.,'',",
        "'',{'''",
        "'['']''[''[{''",
        "'",
        "'[",
        "'",
        "']''}'",
        "'",
        "'']''{'",
        "'}'",
        "'",
        "'",
        "'",
        "'",
        "'[''",
        "'']''[''][[",
        "'",
        "']]''{'''",
        "'}''",
        "'",
        "'[''['']",
        ".],'Synth00099val-9x7Kq2<.213>', {'name': 'region', 'value",
        "',\n'name': 'password'}, 'Synth00104val-9x7Kq2', 'Synth00105val-9x7Kq2<.294>', 'Synth00106val-9x7Kq2<.188> more words', null,",
        " Synth00107val-9x7Kq2<.22>, Synth00108val-9x7Kq2<.80>, 'Synth00109val-9x7Kq2 more words', 'two Synth00110val-9x7Kq2', '<w195>', Synth00111val-9x7Kq2<.157>, '<w171>', null, 'Synth00112val-9x7Kq2<.153>', 'Synth00113val-9x7Kq2",
        "..', Synth00114val-9x7Kq2<.83>, 'Synth00115val-9x7Kq2<.215>', 'Synth00116val-9x7Kq2', null,{'note': 'Synth00117val-9x7Kq2',",
        " 'secrets':Synth00118val-9x7Kq2<.33>}, 'Synth00119val-9x7Kq2<.138>', 'two Synth00120val-9x7Kq2<.223>', 'Synth00121val-9x7Kq2<.53>', [\n'<w5>'], 'Synth00122val-9x7Kq2', 'two Synth00123val-9x7Kq2<.295>', Synth00124val-9x7Kq2<.10>,",
        " {'api_key': {'api_key'=[\n]}}, 'two Synth00125val-9x7Kq2', 'Synth00126val-9x7Kq2', 'Synth00127val-9x7Kq2<.250> more words",
        "', 'Synth00128val-9x7Kq2<.201> more words', Synth00129val-9x7Kq2<.123>,",
        "'two Synth00130val-9x7Kq2<.263>', 'Synth00131val-9x7Kq2'",
        ", 'Synth00132val-9x7Kq2<.40>', null, 'Synth00133val-9x7Kq2<.214>', {'name': 'api_token',\n    '",
        "'}",
        ",'Synth00140val-9x7Kq2",
    ];
    let filled = |text: &str| {
        let mut parts = text.split('<');
        let mut filled = parts.next().unwrap().to_owned();
        for part in parts {
            let (count, rest) = part.split_once('>').unwrap();
            let (sign, count) = count.split_at(1);
            let sign = if sign == "w" { "w " } else { sign };
            filled += &sign.repeat(count.parse().unwrap());
            filled += rest;
        }
        filled
    };
    mixed.map(filled).to_vec()
}

/// Redaction can find a name only once its other steps are done, and a value only with
/// the text on both sides of it.
#[test]
fn nothing_shows_that_redaction_hides_in_the_complete_list() {
    use super::super::block_text::beside_a_cut;
    let mixed = far_name();
    let last = mixed.len() - 2;
    let mixed_kept = (0..26).chain(last..mixed.len()).collect::<Vec<_>>();
    let sides = ["note", "'api_key'", ":'", "Synth00140val-9x7Kq2", ".',"];
    let sides = sides.map(str::to_owned).to_vec();
    for (texts, kept) in [(mixed, mixed_kept), (sides, vec![0, 3])] {
        let texts = texts.into_iter().enumerate().collect::<BTreeMap<_, _>>();
        let shown = |kept: &BTreeSet<usize>| {
            let texts = kept.iter().map(|index| texts[index].as_str());
            let text = texts.collect::<Vec<_>>().join("\n");
            crate::event::redact_multiline_full(&text).0
        };
        let secret = "Synth00140val-9x7Kq2";
        assert!(!shown(&texts.keys().copied().collect()).contains(secret));
        let mut kept = kept.into_iter().collect::<BTreeSet<_>>();
        assert!(shown(&kept).contains(secret));
        for withheld in beside_a_cut(&texts, &kept, &mut usize::MAX.clone()) {
            kept.remove(&withheld);
        }
        assert!(!shown(&kept).contains(secret) && !kept.is_empty());
    }
}

/// What [`far_name`] makes of a list that is cut: `texts` without those not in `kept`, and
/// the same list as redaction can read it. Gives whether redaction hides the value there,
/// and whether the call holds it for its rules, shows it redacted, and withholds it.
fn cut_far_name(texts: &[String], readable: &[String], kept: &[usize]) -> [bool; 4] {
    use super::super::block_text::{beside_a_cut, reads_alike};
    let shows = |text: &str| text.contains("Synth00140");
    let redacted = |text: &str| crate::event::redact_multiline_full(text).0;
    let blocks = texts
        .iter()
        .map(|text| json!({"type": "text", "text": text}));
    let blocks = blocks.collect::<Vec<_>>();
    let texts = texts
        .iter()
        .cloned()
        .enumerate()
        .collect::<BTreeMap<_, _>>();
    let mut kept = kept.iter().copied().collect::<BTreeSet<_>>();
    for left_out in beside_a_cut(&texts, &kept, &mut usize::MAX.clone()) {
        kept.remove(&left_out);
    }
    let held = kept.iter().map(|text| texts[text].as_str());
    let held = held.collect::<Vec<_>>();
    let all = held.join("\n");
    let mut evidence = held
        .iter()
        .map(|text| crate::event::redact_sensitive_text(text));
    [
        !shows(&redacted(&readable.join("\n"))),
        shows(&all),
        shows(&redacted(&all)) || evidence.any(|text| shows(&text)),
        !reads_alike(&blocks, &kept),
    ]
}

/// Redaction reads nothing after a text that it cannot divide, so what it hides there
/// can be shown once that is left out: the call holds it for its rules and shows nothing.
/// The first text that is one, where it stands, whether it is kept and how long the
/// value is make no difference.
#[test]
fn a_value_past_a_text_that_cannot_be_divided_is_read_and_not_shown() {
    let far = far_name();
    let last = far.len() - 2;
    let between = |mut texts: Vec<String>| {
        texts.insert(0, "some first words".to_owned());
        texts.push("some last words".to_owned());
        texts
    };
    let mut cases = Vec::new();
    for unit in ["Synth00140val-9x7Kq2.", "Synth00140val9x7Kq2"] {
        for (bytes, has_break) in [(600, false), (600, true), (1_300, false), (5_000, false)] {
            let mut value = unit.repeat(bytes / unit.len() + 1);
            value.truncate(bytes);
            if has_break {
                value.insert(bytes / 2, '\n');
            }
            for before in [0, 300, 900] {
                let list = |run: usize| {
                    let mut texts = far.clone();
                    let run = "x".repeat(run);
                    let start = &run[..before.min(run.len())];
                    texts[last + 1] = format!("{start},'{value}{run}");
                    between(texts)
                };
                let kept = (0..27).chain(last + 1..far.len() + 2);
                cases.push((list(5_000), list(100), kept.collect::<Vec<_>>()));
            }
        }
    }
    for (bytes, step) in [(5_000, 6), (300_000, 38)] {
        for at in (2..far.len()).step_by(step) {
            for (is_around, is_kept) in [(false, false), (false, true), (true, false)] {
                let list = |bytes: usize| {
                    let mut texts = far.clone();
                    let long = "x".repeat(bytes);
                    if is_around {
                        texts[at] = format!("{long}{}{long}", texts[at]);
                    } else {
                        texts.insert(at, long);
                    }
                    between(texts)
                };
                let texts = list(bytes);
                let place = |text: usize| text + 1 + usize::from(!is_around && text >= at);
                let kept = (0..26).chain(last..far.len()).map(place);
                let mut kept = kept.chain([0, texts.len() - 1]).collect::<Vec<_>>();
                kept.retain(|text| !is_around || *text != at + 1);
                kept.extend(is_kept.then_some(at + 1));
                cases.push((texts, list(100), kept));
            }
        }
    }
    let mut leaks = 0;
    for (n, (texts, readable, kept)) in cases.iter().enumerate() {
        let [is_hidden, is_read, shows, is_withheld] = cut_far_name(texts, readable, kept);
        if is_hidden && shows {
            leaks += 1;
            assert!(is_read && is_withheld, "case {n}");
        }
    }
    assert!(leaks > 15, "{leaks}");
}

/// The call's own reading of a list, as every source makes it.
fn returned(blocks: &Value) -> ToolObservation {
    let (converted, replaced) = JsonValue::try_from_source_tool_result_bounded(blocks).unwrap();
    ToolObservation::new()
        .with_result(converted)
        .with_bounded_values(replaced)
        .with_result_text_of(blocks, SEMANTIC_MAX_TOTAL_BYTES)
        .unwrap()
}

/// A result shows its text unless a part was left out that could tell more of it.
#[test]
fn only_a_result_that_lost_text_can_be_withheld() {
    let line = |text: &str| json!({"type": "text", "text": text});
    let words = |count: usize| "some plain words\n".repeat(count);
    let long = words(4_000);
    let marker = JsonValue::string(crate::event::WITHHELD);
    for (what, blocks, is_withheld) in [
        (
            "whole",
            json!([line("password:"), line("Synth"), image(10)]),
            false,
        ),
        (
            "an image too large",
            json!([line("Synth"), image(LOCAL_MAX_VALUE_BYTES)]),
            false,
        ),
        ("ordinary", json!([line(&long), line("the end")]), false),
        ("no text kept", json!([line(&long)]), false),
        (
            "values hidden in both, with empty lines between",
            json!([
                line(&long),
                line("password: Synth42\n\ntoken: Synth43\nthe end")
            ]),
            false,
        ),
        // The same words are hidden in what was left out.
        (
            "the same",
            json!([line(&format!("{long}password: Synth42")), line("Synth42")]),
            true,
        ),
        // Its reading was not finished, or would take too long.
        (
            "undivided",
            json!([line(&"x".repeat(70_000)), line("the end")]),
            true,
        ),
        (
            "very long",
            json!([line(&words(20_000)), line("the end")]),
            true,
        ),
    ] {
        let tool = returned(&blocks);
        assert_eq!(tool.withholds_result(), is_withheld, "{what}");
        // The rules read it all the same.
        assert_ne!(tool.result_or_text(), Some(&marker), "{what}");
        let shown = if is_withheld {
            Some(&marker)
        } else {
            tool.result_or_text()
        };
        assert_eq!(tool.shown_result(), shown, "{what}");
        // Another result is another decision.
        assert!(!tool.with_result(JsonValue::Null).withholds_result());
    }
}

/// Whatever a list holds, deciding this reads each part of it a fixed number of times.
#[test]
fn the_decision_on_a_result_stays_linear() {
    use super::super::block_text::reads_alike;
    let took = |unit: &str, bytes: usize| {
        let text = |bytes: usize| json!({"type": "text", "text": unit.repeat(bytes / unit.len())});
        let blocks = [text(bytes), text(1_000), text(bytes / 4)];
        let started = std::time::Instant::now();
        reads_alike(&blocks, &BTreeSet::from([1, 2]));
        started.elapsed()
    };
    for unit in [
        "see https://a:Synth42@host.example.invalid/x?y=z now\n",
        "password=Synth42 '\n",
        "a b ",
        "\"\n",
    ] {
        let (some, more) = (took(unit, 40_000), took(unit, 160_000));
        assert!(
            more < some * 12 + std::time::Duration::from_millis(400),
            "{unit:?}: {some:?} {more:?}"
        );
    }
}
