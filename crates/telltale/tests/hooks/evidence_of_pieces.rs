//! Evidence of a call whose input was split, or a result that was cut, for the rules: a
//! value whose name is in another piece, in the member that holds it or behind the cut
//! is in no hook record. What a rule found, and the verdict, do not depend on that.

use crate::common;

use common::{Harness, generous, verdict};
use serde_json::{Value, json};

const VALUE: &str = "SynthHidden42-9x7Kq2";
const TOKEN: &str = "sk-synthetic-result-token-000000";

/// The verdict, what each finding is, and the text of its evidence.
type Shown = (Option<String>, Vec<Value>, Vec<String>);

fn shown(harness: &Harness, kind: &str, output: &Option<Value>) -> Shown {
    let mut found = Vec::new();
    let mut texts = Vec::new();
    for record in harness.records(kind) {
        assert!(!record.to_string().contains(VALUE), "{record}");
        for action in record["telltale"].as_array().into_iter().flatten() {
            let action = &action["record"];
            found.push(json!([
                action["rule_ids"],
                action["promotion_score"],
                action["severity"],
            ]));
            for evidence in action["evidence"].as_array().unwrap() {
                let text = evidence["redacted_value"].as_str().unwrap();
                assert!(!text.is_empty() || evidence["highlight"].is_null());
                texts.push(text.to_owned());
            }
        }
    }
    (verdict(output).map(str::to_owned), found, texts)
}

fn of_call(input: &Value) -> Shown {
    let mut harness = Harness::with_limits(generous(), |_| {});
    let output = harness.pre("mcp__server__run", "toolu_a", input.clone());
    shown(&harness, "decision", &output)
}

/// `input` with `NAME` as a secret's name shows no evidence, and with an ordinary one
/// the same finding with evidence.
fn assert_withheld(what: &str, input: &str) {
    let of = |name: &str| of_call(&serde_json::from_str(&input.replace("NAME", name)).unwrap());
    let (verdict, found, texts) = of("password");
    assert!(!found.is_empty(), "{what}: no finding");
    assert!(texts.iter().all(String::is_empty), "{what}: {texts:?}");
    // The value itself is made another word here, since nothing hides it.
    let other = input.replace("NAME", "region").replace(VALUE, "ordinary");
    let (other_verdict, other_found, texts) = of_call(&serde_json::from_str(&other).unwrap());
    assert_eq!((verdict, found), (other_verdict, other_found), "{what}");
    let shows = texts.iter().any(|text| text.contains("ordinary"));
    assert!(shows, "{what}: {texts:?}");
}

#[test]
fn a_value_named_outside_its_piece_is_in_no_record() {
    let filler = "filler words ".repeat(400);
    let items = "\"plainitem\",".repeat(300);
    let words = |count: usize| r#"\"plainitem\", "#.repeat(count);
    for (what, member) in [
        (
            "a list in a value",
            format!(
                r#""payload": "{{\"NAME\": [{}\"{VALUE}\"]}} {TOKEN}""#,
                words(2_000)
            ),
        ),
        (
            "a member",
            format!(r#""cfg": {{"NAME": "{VALUE}", "note": "{TOKEN}"}}"#),
        ),
        (
            "items of a member",
            format!(r#""cfg": {{"NAME": [{items} "{VALUE}", "{TOKEN}"]}}"#),
        ),
        (
            "a name beside its value",
            format!(
                r#""env": [{{"name": "NAME", "value": "{VALUE}"}}, {{"name": "x", "value": "{TOKEN}"}}]"#
            ),
        ),
    ] {
        assert_withheld(what, &format!("{{{member}, \"zz\": \"{filler}\"}}"));
    }
}

/// A piece that holds the name itself is redacted as any other text.
#[test]
fn a_value_named_in_its_piece_leaves_the_evidence() {
    let filler = "filler words ".repeat(400);
    let input = json!({"payload": format!("password: {VALUE}\n{TOKEN} after"), "zz": filler});
    let (_, found, texts) = of_call(&input);
    assert!(!found.is_empty());
    let shows = |text: &String| text.contains("password: [redacted-secret]");
    assert!(texts.iter().any(shows), "{texts:?}");
}

#[test]
fn a_value_named_behind_the_cut_of_a_result_is_in_no_record() {
    let of = |name: &str, value: &str| {
        let more = r#""n": "plainitem", "#.repeat(1_500);
        let text = format!(r#"{{"value": "{value}", "note": "{TOKEN}", {more}"name": "{name}"}}"#);
        let mut harness = Harness::with_limits(generous(), |_| {});
        harness.pre_bash("toolu_a", "synthetic-print");
        let output = harness.post_bash("toolu_a", "synthetic-print", &text);
        shown(&harness, "result_finding", &output)
    };
    let (_, found, texts) = of("DB_PASSWORD", VALUE);
    assert!(!found.is_empty() && texts.iter().all(String::is_empty));
    let (_, other, texts) = of("DB_REGION", "ordinary");
    assert_eq!(found, other);
    assert!(texts.iter().any(|text| text.contains("ordinary")));
}
