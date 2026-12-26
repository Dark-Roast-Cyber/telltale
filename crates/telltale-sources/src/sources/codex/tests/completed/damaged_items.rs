//! A completed MCP item that is damaged is still the request of its call.

use super::mcp_requests::{item, named_call, requested};
use super::*;

/// Whatever is wrong beside the arguments, the call is read, and what is wrong is
/// told.
#[test]
fn a_damaged_item_is_still_the_request_of_its_call() {
    each(|source| {
        for (pointer, code) in [
            ("/payload/turn_id", UNUSABLE_RECORD_ID),
            ("/payload/item/id", UNUSABLE_RECORD_ID),
            ("/payload/item/type", UNUSABLE_CONTENT),
            ("/payload/item/status", UNUSABLE_CONTENT),
            ("/payload/item/server", UNUSABLE_TOOL_NAME),
            ("/payload/item/tool", UNUSABLE_TOOL_NAME),
            ("/payload/item/result/content", UNUSABLE_CONTENT),
            ("/payload/item/result/isError", UNUSABLE_CONTENT),
        ] {
            for damaged in [json!(5), json!({"a": 1})] {
                let mut value = item("srv", "run", "synthetic");
                *value.pointer_mut(pointer).unwrap() = damaged;
                let batch = acquire(source, &[meta(), value]).unwrap();
                assert_eq!(damage(&batch), [(1, code)], "{pointer}");
                let requests = requested(&batch);
                let [(name, text)] = &requests[..] else {
                    panic!("{pointer}: {requests:?}")
                };
                assert_eq!(text, &json!({"query": "synthetic"}).to_string());
                assert_eq!(name.is_empty(), code == UNUSABLE_TOOL_NAME, "{pointer}");
            }
        }
    });
}

/// Without an ID an item is no known call's: both are read, and none is hidden.
#[test]
fn an_item_without_a_usable_id_hides_no_call() {
    each(|source| {
        let call = named_call(
            Some("mcp__srv"),
            "run",
            &json!({"query": "own"}).to_string(),
        );
        let unknown = |query: &str| {
            let mut value = item("srv", "run", query);
            value["payload"]["item"]["id"] = json!(5);
            value
        };
        let values = [
            meta(),
            call,
            unknown("own"),
            unknown("own"),
            unknown("other"),
        ];
        let batch = acquire(source, &values).unwrap();
        let damaged = [2, 3, 4].map(|place| (place, UNUSABLE_RECORD_ID));
        assert_eq!(damage(&batch), damaged);
        let texts = requested(&batch).into_iter().map(|(_, text)| text);
        let expected = ["own", "own", "own", "other"];
        let expected = expected.map(|query| json!({"query": query}).to_string());
        assert_eq!(texts.collect::<Vec<_>>(), expected);
    });
}

/// One record can be damaged and hold a value over its bound: both are told.
#[test]
fn a_damaged_item_with_a_long_result_is_told_as_both() {
    each(|source| {
        let mut value = item("srv", "run", "synthetic");
        value["payload"]["item"]["status"] = json!(5);
        value["payload"]["item"]["result"] =
            json!({"content": [{"type": "text", "text": "x".repeat(70_000)}]});
        let batch = acquire(source, &[meta(), value]).unwrap();
        assert_eq!(damage(&batch), [(1, UNUSABLE_CONTENT)]);
        let [bounded] = &batch.bounded[..] else {
            panic!("{:?}", batch.bounded)
        };
        assert_eq!(
            (bounded.source_sequence, bounded.target),
            (1, BoundedTarget::Result)
        );
        assert_eq!(requested(&batch).len(), 1);
    });
}
