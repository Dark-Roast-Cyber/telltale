use super::*;
use serde_json::json;

fn held(values: &[Value]) -> HeldValues {
    let mut held = HeldValues::default();
    values.iter().for_each(|value| held.push(value));
    held
}

#[test]
fn held_values_come_back_exactly_and_in_order_in_every_pass() {
    let numbers = [
        "0",
        "-0",
        "-0.0",
        "1",
        "127",
        "128",
        "-1",
        "-128",
        "-129",
        "18446744073709551615",
        "18446744073709551616",
        "9223372036854775808",
        "-9223372036854775808",
        "-9223372036854775809",
        "0.1",
        "1.0",
        "1e300",
        "5e-324",
        "123456789.123456789",
        "0.30000000000000004",
        "2.2250738585072011e-308",
    ];
    let mut values = numbers
        .iter()
        .map(|text| serde_json::from_str::<Value>(text).unwrap())
        .collect::<Vec<_>>();
    values.extend([
        json!(null),
        json!([true, false, [], {}, ""]),
        json!({"b": {"a\u{0}\n\"\\": "é\u{10ffff}"}, "a": [1, {"": null}]}),
        json!("x".repeat(SEGMENT_BYTES + 3)),
        json!({"after": "a long one"}),
    ]);
    let held = held(&values);
    assert!(held.segments.len() > 1);
    // Equal text too: `Value` compares -0.0 and 0.0 as equal.
    let text = |values: Vec<Value>| values.iter().map(Value::to_string).collect::<Vec<_>>();
    assert_eq!(held.iter().collect::<Vec<_>>(), values);
    assert_eq!(text(held.iter().collect()), text(values.clone()));
    assert_eq!(text(held.into_values().collect()), text(values));
}

/// However a line spells a value, holding it takes no more than parsing it.
#[test]
fn no_value_is_held_in_more_bytes_than_it_takes_parsed() {
    for value in [
        json!(null),
        json!(u64::MAX),
        json!(i64::MIN),
        json!(1.5),
        json!("\u{1}"),
        json!([]),
        json!({"k": 0}),
    ] {
        let mut out = Vec::new();
        encode(&value, &mut out);
        assert!(out.len() <= size_of::<Value>(), "{value}");
    }
    let mut out = Vec::new();
    encode(&json!("\u{1}".repeat(1000)), &mut out);
    assert_eq!(out.len(), 1003);
}

#[test]
fn full_segments_take_no_more_than_they_hold() {
    let values = [
        json!("a".repeat(SEGMENT_BYTES * 3 / 5)),
        json!("b".repeat(SEGMENT_BYTES * 3 / 5)),
        json!("c".repeat(3 * SEGMENT_BYTES)),
        json!("d"),
    ];
    let held = held(&values);
    let (open, full) = held.segments.split_last().unwrap();
    assert_eq!((full.len(), open.len()), (2, 3));
    for segment in full {
        assert!(segment.capacity() < segment.len() + segment.len() / 8);
    }
}
