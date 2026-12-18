//! Deterministic span selection across classes.

use crate::observation::{JsonValue, ObservationBody};

use super::fixtures::{config, dump, maximal, run, text_message, token};
use crate::tokenization::{Slot, TokenFamily};

fn content(observation: &crate::observation::CanonicalObservationV2) -> Option<&JsonValue> {
    let ObservationBody::Message(message) = observation.body() else {
        unreachable!()
    };
    message.content()
}

fn tokenize_text(
    text: &str,
    builtin: bool,
    patterns: &[(&str, &str)],
) -> (Option<JsonValue>, Vec<u64>) {
    let input = [text_message(text)];
    let tokenized = run(&input, &config(&[TokenFamily::Message], builtin, patterns));
    super::fixtures::assert_identity_kept(&input[0], &tokenized.observations[0]);
    let report = tokenized.report.observation(0).unwrap();
    let counts = (0..Slot::COUNT as u8)
        .map(|slot| report.count(TokenFamily::Message, Slot::new(slot).unwrap()))
        .collect();
    (content(&tokenized.observations[0]).cloned(), counts)
}

fn slot(index: u8) -> char {
    Slot::new(index).unwrap().character()
}

#[test]
fn two_runs_are_equal() {
    let input = maximal();
    let config = config(
        &TokenFamily::ALL,
        true,
        &[("custom.word", "Fixture[A-Za-z]+")],
    );
    let first = run(&input, &config);
    let second = run(&input, &config);
    assert_eq!(first.report, second.report);
    for (left, right) in first.observations.iter().zip(&second.observations) {
        super::fixtures::assert_same(left, right);
        assert_eq!(dump(left), dump(right));
    }
}

#[test]
fn the_earliest_start_wins() {
    let patterns = [("custom.first", "abcd"), ("custom.second", "bcdefg")];
    let (text, counts) = tokenize_text("xabcdefg", false, &patterns);
    assert_eq!(text, Some(JsonValue::String(format!("x{}efg", slot(2)))));
    assert_eq!((counts[2], counts[3]), (1, 0));
}

#[test]
fn the_longest_span_wins_at_one_start() {
    let patterns = [("custom.short", "abcd"), ("custom.long", "abcdefg")];
    let (text, counts) = tokenize_text("xabcdefg", false, &patterns);
    assert_eq!(text, Some(JsonValue::String(format!("x{}", slot(3)))));
    assert_eq!((counts[2], counts[3]), (0, 1));
}

#[test]
fn the_lowest_slot_wins_a_tie() {
    let patterns = [("custom.one", "abc[d]"), ("custom.two", "abcd")];
    let (text, _) = tokenize_text("abcd abcd", false, &patterns);
    assert_eq!(
        text,
        Some(JsonValue::String(format!("{} {}", slot(2), slot(2))))
    );
    // The built-in class takes a tie with an operator over the same span.
    let value = token("Ties");
    let (text, counts) = tokenize_text(&value, true, &[("custom.hf", "hf_[A-Za-z]+")]);
    assert_eq!(text, Some(JsonValue::String(slot(0).to_string())));
    assert_eq!((counts[0], counts[2]), (1, 0));
}

#[test]
fn a_value_group_is_the_span() {
    let patterns = [("custom.assignment", "ticket=(?P<value>[a-z]{5,})")];
    let (text, counts) = tokenize_text("see ticket=abcdefg; ticket=abcd", false, &patterns);
    assert_eq!(
        text,
        Some(JsonValue::String(format!(
            "see ticket={}; ticket=abcd",
            slot(2)
        )))
    );
    assert_eq!(counts[2], 1);
}

#[test]
fn spans_never_overlap_and_search_resumes_after_each() {
    // After one token ends, the next can start one boundary later.
    let first = token("Aaaa");
    let second = token("Bbbb");
    let (text, counts) = tokenize_text(&format!("{first} {second},{first}"), true, &[]);
    assert_eq!(
        text,
        Some(JsonValue::String(format!(
            "{} {},{}",
            slot(0),
            slot(0),
            slot(0)
        )))
    );
    assert_eq!(counts[0], 3);
    // A span covering a token's first characters leaves no credential that
    // starts inside it: the rest of the token has no left boundary.
    let (text, counts) = tokenize_text(
        &format!("{first} ok"),
        true,
        &[("custom.head", r"\bhf_Synth")],
    );
    assert_eq!(text, Some(JsonValue::String(format!("{} ok", slot(0)))));
    assert_eq!((counts[0], counts[2]), (1, 0));
    let (text, counts) = tokenize_text(
        &format!("{first} ok"),
        true,
        &[("custom.long", r"\bhf_\w+ ok")],
    );
    assert_eq!(text, Some(JsonValue::String(slot(2).to_string())));
    assert_eq!((counts[0], counts[2]), (0, 1));
}

#[test]
fn an_example_shaped_token_takes_the_example_slot() {
    let value = format!("{}{}", "hf_", "ExampleSyntheticBodyValueAbCdEfGhIj");
    let (text, counts) = tokenize_text(&format!("use {value}"), true, &[]);
    assert_eq!(text, Some(JsonValue::String(format!("use {}", slot(1)))));
    assert_eq!((counts[0], counts[1]), (0, 1));
}

#[test]
fn an_optional_value_group_keeps_the_search_linear() {
    // Each match without a `value` covers the whole line; the search goes on
    // after it rather than one character on, so this long line is read once.
    let line = "a".repeat(60_000);
    let (text, counts) = tokenize_text(
        &format!("{line}\nxyz rest"),
        false,
        &[("custom.optional", r"(?P<value>xyz)?[^\n]+")],
    );
    assert_eq!(
        text,
        Some(JsonValue::String(format!("{line}\n{} rest", slot(2))))
    );
    assert_eq!(counts[2], 1);
}

#[test]
fn a_credential_glued_to_a_previous_span_stays_text() {
    // Known limit: boundaries are read on the raw text. In the tokenized
    // text the slot character before the token is a boundary, so the rule
    // can match it there: a gained match.
    let token = token("Aftr");
    let (text, counts) = tokenize_text(
        &format!("xMATCH{token} end"),
        true,
        &[("custom.word", "MATCH")],
    );
    assert_eq!(
        text,
        Some(JsonValue::String(format!("x{}{token} end", slot(2))))
    );
    assert_eq!((counts[0], counts[2]), (0, 1));
    let akia = format!("{}{}", concat!("AK", "IA"), "QRST2345UVWXYZ67");
    let (text, counts) = tokenize_text(&format!("{akia}{token}"), true, &[]);
    assert_eq!(text, Some(JsonValue::String(format!("{}{token}", slot(0)))));
    assert_eq!(counts[0], 1);
    // A span right after a token is unaffected.
    let (text, counts) = tokenize_text(
        &format!("{token}-MATCH"),
        true,
        &[("custom.word", "-MATCH")],
    );
    assert_eq!(
        text,
        Some(JsonValue::String(format!("{}{}", slot(0), slot(2))))
    );
    assert_eq!((counts[0], counts[2]), (1, 1));
}

#[test]
fn an_incomplete_span_is_no_boundary() {
    let token = token("Incm");
    let text = format!("xQ{token}");
    let mut spec = super::fixtures::spec(&[TokenFamily::Message], true, &[("custom.q", "Q")]);
    spec.on_incomplete = crate::tokenization::OnIncomplete::PassRaw;
    let config = crate::tokenization::TokenizationConfig::new(spec).unwrap();
    let input = [text_message(&text)];
    let first = run(&input, &config);
    let second = run(&input, &config);
    assert_eq!(first.report, second.report);
    // `Q` stays text, so `h` still follows a letter and is no token.
    assert_eq!(
        content(&first.observations[0]),
        Some(&JsonValue::String(text))
    );
    let report = first.report.observation(0).unwrap();
    assert_eq!(report.passed_raw(TokenFamily::Message), 1);
    assert!(!report.emitted(Slot::API_KEY));
    super::fixtures::assert_identity_kept(&input[0], &first.observations[0]);
}
