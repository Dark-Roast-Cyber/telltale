use super::super::*;
use serde_json::json;
use std::collections::BTreeSet;

fn repaired(json: &str) -> Option<String> {
    without_halves(json.as_bytes()).map(|whole| String::from_utf8(whole).unwrap())
}

#[test]
fn only_halves_of_pairs_are_replaced() {
    for (json, whole) in [
        (r#"["a\ud83d"]"#, "[\"a\u{fffd}\"]"),
        (r#"["\uDE00b"]"#, "[\"\u{fffd}b\"]"),
        (
            r#"["\ud83d\ud83d\ude00\ude00"]"#,
            "[\"\u{fffd}\u{1f600}\u{fffd}\"]",
        ),
        (r#"["\ud83d\n\\\udc00é"]"#, "[\"\u{fffd}\\n\\\\\u{fffd}é\"]"),
        (
            r#"["\\\ud83d","\ud83d\\ude00"]"#,
            "[\"\\\\\u{fffd}\",\"\u{fffd}\\\\ude00\"]",
        ),
    ] {
        let expected: Value = serde_json::from_str(whole).unwrap();
        assert_eq!(
            decode::<Value>(json.as_bytes()).unwrap(),
            expected,
            "{json}"
        );
    }
    for json in [
        "{}",
        r#"["\ud83d\ude00","\\ud83d","\u00e9","\uffff"]"#,
        // Escapes that are not complete, and none at all.
        r#"["\ud83"]"#,
        r#"["\ud83"#,
        r#"["\u+83d"]"#,
        r#"["\"#,
        "",
    ] {
        assert_eq!(repaired(json), None, "{json}");
    }
    // What is wrong beside it stays wrong.
    for json in [
        &br#"{"a":"\ud83d"#[..],
        br#"{"a":"\ud83d","b":"\x"}"#,
        br#"{"a":\ud83d}"#,
        b"{\"a\":\"\\ud83d\xff\"}",
    ] {
        assert!(decode::<Value>(json).is_err());
    }
}

/// Two IDs or two names that differ stay two, whichever characters they hold.
#[test]
fn halves_in_names_and_ids_stay_apart() {
    let decoded = |json: &str| decode::<Value>(json.as_bytes()).unwrap();
    // The last is the name that the first gets.
    let texts = [
        r"a\ud83d",
        r"a\uD83E",
        r"a\udc00",
        r"a\ud800\ue001",
        r"a\ue000\ud801",
        r"a\ufffd",
        r"a\ufffdd83d\ufffd",
    ];
    let members = texts.map(|text| format!(r#""{text}":1"#)).join(",");
    let names = decoded(&format!("{{{members}}}"));
    assert_eq!(names.as_object().unwrap().len(), texts.len(), "{names}");
    for name in [
        "id",
        "call_id",
        "call_\\u0069d",
        "sessionId",
        "toolUseID",
        "parentUuid",
        "ids",
    ] {
        let ids = texts.map(|text| format!(r#""{text}""#)).join(",");
        let read = decoded(&format!(r#"{{"{name}":[{ids}],"text":"\ud83d�"}}"#));
        assert_eq!(read["text"], "\u{fffd}\u{fffd}", "{name}");
        let key: String = serde_json::from_str(&format!("\"{name}\"")).unwrap();
        let ids = read[&key].as_array().unwrap();
        let apart = ids.iter().map(Value::to_string).collect::<BTreeSet<_>>();
        assert_eq!(apart.len(), texts.len(), "{name}: {ids:?}");
        // What tells that one cannot be used.
        let broken = ids
            .iter()
            .filter(|id| id.as_str().unwrap().contains('\u{fffd}'));
        assert_eq!(broken.count(), texts.len(), "{name}: {ids:?}");
        // Each is the same in a record of its own, which can be valid as it is.
        for (text, id) in texts.iter().zip(ids) {
            let alone = decoded(&format!(r#"{{"{name}":"{text}"}}"#));
            assert_eq!(&alone[&key], id, "{name}: {text}");
        }
    }
    // Nothing else of a valid record is changed.
    let valid = r#"{"a\ufffd":"\ufffd","id":"a","�":"�"}"#;
    let as_it_is: Value = serde_json::from_str(valid).unwrap();
    assert_eq!(decoded(valid), as_it_is);
}

/// A valid ID can be spelled as what a cut one is replaced with. A call and a result
/// are of two sessions then, and the command is read all the same.
#[test]
fn a_cut_session_id_joins_no_valid_one() {
    use crate::acquisition::{AcquisitionOptions, acquire_source};
    use telltale_schema::observation::{ObservationBody, ObservedAt};
    let directory = tempfile::tempdir().unwrap();
    let source = Source {
        client: ClientId::Claude,
        source_id: "claude.projects".into(),
        kind: telltale_schema::clients::SourceKind::Jsonl,
        path: directory.path().join("s.jsonl"),
    };
    let call = json!({"type":"assistant","sessionId":"CUT","message":{"role":"assistant",
        "content":[{"type":"tool_use","id":"c1","name":"Bash","input":{"command":"synthetic-command"}}]}});
    let result = json!({"type":"user","sessionId":"VALID","message":{"role":"user",
        "content":[{"type":"tool_result","tool_use_id":"c1","content":"synthetic"}]}});
    let options = AcquisitionOptions::new(ObservedAt::new("2026-10-16T00:00:00Z").unwrap());
    let text = format!("{call}\n{result}\n").replace("CUT", r"s\ud800");
    for valid in [r"s\ufffdd800\ufffd", "s\u{fffd}d800\u{fffd}", r"s\ud800"] {
        fs::write(&source.path, text.replace("VALID", valid)).unwrap();
        let read = acquire_source(&source, options.clone()).unwrap();
        let tools = read.observations.iter().filter_map(|of| match of.body() {
            ObservationBody::Tool(tool) => Some((of.session_id().unwrap(), tool)),
            _ => None,
        });
        let [(of_call, call), (of_result, _)] = tools.collect::<Vec<_>>()[..] else {
            panic!("a call and a result")
        };
        assert_eq!(of_call == of_result, valid == r"s\ud800", "{valid}");
        assert_eq!(call.operation().unwrap().commands(), ["synthetic-command"]);
    }
}

/// Both reads take a last line with a half that is whole, and wait for one that is
/// still being written. A hook journal has every line as JSON allows it.
#[test]
fn a_half_in_a_line_costs_it_nothing_but_in_a_journal() {
    use crate::acquisition::{DirectRead, DirectReadLimits, SourceAccess};
    let directory = tempfile::tempdir().unwrap();
    let home = directory.path().canonicalize().unwrap();
    let source = Source {
        client: ClientId::Claude,
        source_id: "claude.projects".into(),
        kind: telltale_schema::clients::SourceKind::Jsonl,
        path: home.join("s.jsonl"),
    };
    let first = "{\"a\":\"\\ud83d\"}\n";
    let half = json!({"a": "\u{fffd}"});
    for (last, values) in [
        ("", vec![Some(half.clone())]),
        (
            r#"{"a":"\ud83d"}"#,
            vec![Some(half.clone()), Some(half.clone())],
        ),
        (r#"{"a":"\ud83d and"#, vec![Some(half.clone())]),
        (r#"{"a":"\ud83d"#, vec![Some(half.clone())]),
        (r#"{"a":"\ud83d"]"#, vec![Some(half.clone()), None]),
    ] {
        fs::write(&source.path, format!("{first}{last}")).unwrap();
        let root = telltale_discover::discovery::DiscoveryRoot::from(home.as_path());
        let limits = DirectReadLimits::default();
        let direct = SourceAccess::Direct(DirectRead {
            root: &root,
            limits,
        });
        for access in [SourceAccess::ByName, direct] {
            let mut read = Vec::new();
            each_jsonl_value(&source, access, false, |value| {
                read.push(value);
                true
            })
            .unwrap();
            assert_eq!(read, values, "{last}");
            assert!(each_jsonl_value(&source, access, true, |_| true).is_err());
        }
    }
}
