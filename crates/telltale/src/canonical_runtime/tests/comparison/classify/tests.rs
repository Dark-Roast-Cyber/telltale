//! The classifier's rules over small constructed records.

use serde_json::{Value, json};

use super::*;

fn record(rules: &[&str], text: &str, hash: &str) -> Value {
    json!({
        "ok": true,
        "completion": "complete",
        "limits": [],
        "events": [{"rule_ids": rules, "risk_score": 30, "evidence": [{"field": "command", "redacted_value": text, "hash": hash}]}],
        "actions": [],
        "detectors": {},
    })
}

fn classified() -> Context {
    Context {
        bound: ["credential.api_key.pattern".to_owned()].into(),
        classified: true,
        ..Context::default()
    }
}

/// [`classified`], for content holding `secret_values` and other text.
fn holding(secret_values: &[&str], other_text: &str) -> Context {
    Context {
        secret_values: secret_values.iter().map(|v| (*v).to_owned()).collect(),
        other_text: other_text.to_owned(),
        ..classified()
    }
}

fn secret_shown(words: &[&str]) -> Category {
    Category::SecretValueShown {
        words: words.iter().map(|w| (*w).to_owned()).collect(),
        keyword_absorbed: false,
    }
}

/// An action record's evidence: its text and where its highlight falls
/// (`None`: the redacted value could not be placed).
fn action(text: &str, highlight: Option<(u64, u64)>) -> Value {
    let mut record = record(&["a"], text, "h");
    let highlight = highlight.map(|(start, end)| json!({"start": start, "end": end}));
    record["action_records"] =
        json!([{"evidence": [{"redacted_value": text, "highlight": highlight}]}]);
    record
}

#[test]
fn equal_records_are_identical_or_cost_only() {
    let raw = record(&["a"], "x", "h");
    assert_eq!(classify(&raw, &raw, &classified()), Category::Identical);
    let mut costly = raw.clone();
    costly["work"] = json!(10);
    let mut cheap = raw.clone();
    cheap["work"] = json!(9);
    assert_eq!(classify(&cheap, &costly, &classified()), Category::CostOnly);
}

#[test]
fn evidence_differences_take_the_narrowest_category() {
    let raw = record(&["a"], "export T=ghp_Raw[redacted-secret]tail", "h1");
    let moved = record(&["a"], "export T=[redacted-secret]tail", "h2");
    assert_eq!(classify(&raw, &moved, &classified()), Category::HitMoved);
    let hashed = record(&["a"], "export T=ghp_Raw[redacted-secret]tail", "h2");
    assert_eq!(
        classify(&raw, &hashed, &classified()),
        Category::IdentityOnly
    );
    let cut = record(&["a"], "port T=[redacted-secret]tail and more", "h2");
    assert_eq!(classify(&raw, &cut, &classified()), Category::MarkerOrCut);
    // A word raw does not show: more context, unless a secret value.
    let more = record(&["a"], "export T=FAKEnewvalue", "h2");
    assert_eq!(classify(&raw, &more, &classified()), Category::WiderContext);
    let context = holding(&["FAKEnewvalue"], "export T= ghp_Raw tail");
    assert_eq!(
        classify(&raw, &more, &context),
        secret_shown(&["FAKEnewvalue"])
    );
    let mut nothing = classified();
    nothing.classified = false;
    assert!(matches!(
        classify(&raw, &moved, &nothing),
        Category::Unclassified(_)
    ));
    // Identities also frame the configuration, so they may differ with
    // nothing classified.
    assert_eq!(classify(&raw, &hashed, &nothing), Category::IdentityOnly);
}

#[test]
fn rule_set_differences_are_lost_gained_or_withheld() {
    let raw = record(&["a", "b"], "x", "h");
    let fewer = record(&["a"], "x", "h");
    assert_eq!(
        classify(&raw, &fewer, &classified()),
        Category::Lost(vec!["event:b".to_owned()])
    );
    let lost_bound = record(&["b"], "x", "h");
    let mut context = classified();
    context.bound.insert("a".to_owned());
    assert!(matches!(
        classify(&raw, &lost_bound, &context),
        Category::Unclassified(_)
    ));
    let more = record(&["a", "b", "c"], "x", "h");
    assert_eq!(
        classify(&raw, &more, &classified()),
        Category::Gained(vec![(
            "event:c".to_owned(),
            "boundary created by a placeholder"
        )])
    );
    let mut glued = classified();
    glued.glued = true;
    assert_eq!(
        classify(&raw, &more, &glued),
        Category::Gained(vec![("event:c".to_owned(), "glued token")])
    );
    let mut withheld = fewer.clone();
    withheld["completion"] = json!("visibility_limited");
    let mut context = classified();
    context.family_withheld = true;
    assert_eq!(classify(&raw, &withheld, &context), Category::NotEvaluated);
    let swapped = record(&["a", "c"], "x", "h");
    assert!(matches!(
        classify(&raw, &swapped, &classified()),
        Category::Unclassified(_)
    ));
}

#[test]
fn withheld_and_absorbed_differences_have_their_own_categories() {
    let raw = record(&["a"], "", "h");
    let shown = record(&["a"], "password=[redacted-secret] FAKEend", "h2");
    assert_eq!(
        classify(&raw, &shown, &classified()),
        Category::DefaultWithheld
    );
    let mut nothing = classified();
    nothing.classified = false;
    assert!(matches!(
        classify(&raw, &shown, &nothing),
        Category::Unclassified(_)
    ));
    // A secret value default withholds with the whole text stays 10.
    let context = holding(&["FAKEend"], "password= ");
    assert_eq!(classify(&raw, &shown, &context), Category::DefaultWithheld);
    let raw = record(&["a"], "[redacted-secret] = \"[redacted-secret]\"", "h");
    let decl = record(&["a"], "[redacted-secret]: str = \"FAKEdecl\"", "h2");
    let mut absorbed = holding(&["FAKEdecl"], "ghr_Xpassword: str = \"\"");
    assert_eq!(
        classify(&raw, &decl, &absorbed),
        secret_shown(&["FAKEdecl"])
    );
    absorbed.keyword_absorbed = true;
    assert_eq!(
        classify(&raw, &decl, &absorbed),
        Category::SecretValueShown {
            words: vec!["FAKEdecl".to_owned()],
            keyword_absorbed: true
        }
    );
}

/// The shape the merged classifier filed as category 2: raw could not
/// place its highlight, so the records' structures differed only there,
/// and the evidence text was never compared.
#[test]
fn a_secret_value_beside_a_moved_highlight_is_shown_not_moved() {
    let context = holding(
        &["FAKEpw"],
        "令牌hf_SyntheticFixtureTokenBodyValueAbCdpassword=",
    );
    let raw = action("令牌[redacted-secret]=[redacted-secret]", None);
    let tokenized = action("令牌[redacted-secret]=FAKEpw", Some((6, 23)));
    assert_eq!(
        classify(&raw, &tokenized, &context),
        secret_shown(&["FAKEpw"])
    );
    // The same structure with the value redacted is a moved hit.
    let moved = action(
        "令牌[redacted-secret]password=[redacted-secret]",
        Some((6, 23)),
    );
    assert_eq!(classify(&raw, &moved, &context), Category::WiderContext);
    let placed = action("令牌[redacted-secret]=[redacted-secret]", Some((6, 23)));
    assert_eq!(classify(&raw, &placed, &context), Category::HitMoved);
}

/// No benign rule absorbs a secret value: not the marker wildcard, not a
/// moved cut, not a lost unbound rule.
#[test]
fn no_benign_rule_absorbs_a_secret_value() {
    let context = holding(&["FAKEpw", "FAKEpem"], "x password= tail of text");
    // A cut that runs on past raw's end.
    let raw = record(&["a"], "x password=[redacted-secret] tail of", "h");
    let tail = record(
        &["a"],
        "password=[redacted-secret] tail of text FAKEpw",
        "h2",
    );
    assert!(marker_or_cut(
        "password=[redacted-secret] tail of text FAKEpw",
        "x password=[redacted-secret] tail of"
    ));
    assert_eq!(classify(&raw, &tail, &context), secret_shown(&["FAKEpw"]));
    // Part of a value counts where nothing else in the content holds it.
    let part = record(&["a"], "x password=[redacted-secret] tail of FAKEp", "h2");
    assert_eq!(classify(&raw, &part, &context), secret_shown(&["FAKEp"]));
    // A keyword spelled inside a value does not, where the content holds it.
    let keyword = holding(&["FAKEauth"], "auth: Basic ");
    let raw = record(&["a"], "令牌[redacted-secret]", "h");
    let wider = record(&["a"], "令牌auth: [redacted-secret]", "h2");
    assert_eq!(classify(&raw, &wider, &keyword), Category::WiderContext);
    // A lost unbound rule.
    let raw = record(&["a", "b"], "k [redacted-secret]", "h");
    let lost = record(&["a"], "k FAKEpem", "h2");
    assert_eq!(classify(&raw, &lost, &context), secret_shown(&["FAKEpem"]));
}

/// A withheld family ends the comparison as not evaluated (7), but text
/// that survives it (a summary, a rationale) still counts: a secret value
/// it shows is category 11.
#[test]
fn a_withheld_family_does_not_hide_a_secret_value_in_surviving_text() {
    let mut context = holding(&["FAKEpw"], "x password= ");
    context.family_withheld = true;
    let summary = |record: &mut Value, text: &str| {
        record["events"][0]["investigation_summary"] = json!(text);
    };
    let mut raw = record(&["a", "b"], "x", "h");
    summary(&mut raw, "password=[redacted-secret]");
    let mut withheld = record(&["a"], "x", "h");
    withheld["completion"] = json!("visibility_limited");
    assert_eq!(classify(&raw, &withheld, &context), Category::NotEvaluated);
    summary(&mut withheld, "password=FAKEpw");
    assert_eq!(
        classify(&raw, &withheld, &context),
        secret_shown(&["FAKEpw"])
    );
    // The same rules, a limit only tokenized names.
    let mut limited = raw.clone();
    limited["completion"] = json!("visibility_limited");
    limited["limits"] = json!(["family_withheld"]);
    summary(&mut limited, "password=FAKEpw");
    assert_eq!(
        classify(&raw, &limited, &context),
        secret_shown(&["FAKEpw"])
    );
    // Evidence the withheld family no longer has.
    let mut fewer = raw.clone();
    fewer["events"][0]["evidence"] = json!([]);
    summary(&mut fewer, "password=FAKEpw");
    assert_eq!(classify(&raw, &fewer, &context), secret_shown(&["FAKEpw"]));
}

#[test]
fn wider_context_without_a_value_has_its_own_category() {
    let raw = record(&["a"], "令牌[redacted-secret]", "h");
    let keyword = record(&["a"], "令牌Bearer [redacted-secret]", "h2");
    assert_eq!(
        classify(&raw, &keyword, &classified()),
        Category::WiderContext
    );
    let value = record(&["a"], "令牌Bearer FAKEauth", "h2");
    let context = holding(&["FAKEauth"], "令牌Bearer ");
    assert_eq!(
        classify(&raw, &value, &context),
        secret_shown(&["FAKEauth"])
    );
    let context = holding(&["FAKEsecretword"], "令牌 ");
    let part = record(&["a"], "令牌secret [redacted-secret]", "h2");
    assert_eq!(classify(&raw, &part, &context), secret_shown(&["secret"]));
}

#[test]
fn a_neutralized_literal_slot_is_its_own_category() {
    let raw = record(&["a"], "t=\u{FDD0}", "h");
    let tokenized = record(&["a"], "t=\u{FFFD}", "h");
    assert_eq!(
        classify(&raw, &tokenized, &Context::default()),
        Category::Neutralized
    );
    let other = record(&["a"], "t=?", "h");
    assert!(matches!(
        classify(&raw, &other, &Context::default()),
        Category::Unclassified(_)
    ));
}

#[test]
fn text_rules_are_strict() {
    assert!(marker_glob("a [redacted-secret] b", "a ghp_X b"));
    assert!(!marker_glob("a [redacted-secret] c", "a ghp_X b"));
    assert!(marker_glob("x", "x"));
    assert!(marker_or_cut("tail of text", "start then tail of"));
    assert!(!marker_or_cut(
        "completely different",
        "nothing shared here"
    ));
    assert!(marker_or_cut(
        "earlier start [redacted-secret] x",
        "start ghp_X x"
    ));
    assert!(!marker_or_cut("a [redacted-secret] NEW", "a ghp_X b"));
    assert!(marker_or_cut(
        "[redacted-secret]; one two three four",
        "hf_X//e.com; one two thr[truncated]"
    ));
    assert!(
        words_only_in(
            "X: 令牌[redacted-secret], safe",
            "X: [redacted-secret] [redacted-secret], safe"
        )
        .is_empty()
    );
    assert_eq!(
        words_only_in(
            "p: str = \"FAKEdecl\"",
            "[redacted-secret] = \"[redacted-secret]\""
        ),
        ["FAKEdecl"]
    );
    assert_eq!(split_any_marker("a[x]b[redacted-url]c"), ["a[x]b", "c"]);
}

/// Two evidence texts: raw redacts the value in the first and shows it in
/// the second (a value default output shows on purpose there). Tokenized
/// output showing it in the first is shown, though raw's text as a whole
/// holds it.
#[test]
fn a_secret_value_is_compared_leaf_by_leaf_not_against_all_raw_text() {
    let two = |rules: &[&str], first: &str, second: &str| {
        json!({
            "ok": true,
            "completion": "complete",
            "limits": [],
            "events": [{"rule_ids": rules, "risk_score": 30, "evidence": [
                {"field": "command", "redacted_value": first, "hash": "h1"},
                {"field": "tool_result", "redacted_value": second, "hash": "h2"},
            ]}],
            "actions": [],
            "detectors": {},
        })
    };
    let context = holding(&["FAKEpw"], "password= note ");
    let raw = two(&["a", "b"], "password=[redacted-secret]", "note FAKEpw");
    // A lost rule: the records are compared as wholes.
    let lost = two(&["a"], "password=FAKEpw", "note FAKEpw");
    assert_eq!(classify(&raw, &lost, &context), secret_shown(&["FAKEpw"]));
    assert_eq!(
        shown_by_leaf(&lost, &raw, &context),
        vec!["FAKEpw".to_owned()]
    );
    // The same leaf showing it in both is not shown.
    assert!(shown_by_leaf(&raw, &raw, &context).is_empty());
    // A leaf only tokenized output has is compared against nothing.
    let mut added = raw.clone();
    added["events"][0]["evidence"]
        .as_array_mut()
        .unwrap()
        .push(json!({"field": "url", "redacted_value": "x FAKEpw", "hash": "h3"}));
    assert_eq!(
        shown_by_leaf(&added, &raw, &context),
        vec!["FAKEpw".to_owned()]
    );
}
