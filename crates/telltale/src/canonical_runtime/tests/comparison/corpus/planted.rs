//! The planted-value inventory: every planted word is a listed secret or
//! context value, checked where it is defined and over the generated texts.

use super::earlier_pass;
use super::*;

/// Planted words that run on past their listed value on purpose, and why.
const INTENDED_TAILS: &[(&str, &str)] = &[(
    "FAKEcred0123456789",
    "the tail of a `Bearer` value after `//`: the value runs on past the planted word",
)];

/// Every planted word where it is defined: the slash generator's parts and
/// edges, the glued matrix's values and the texts of the hand-written
/// generators. Each is a listed value exactly, or an intended tail, and
/// stands apart from the text before it; a new spelling needs a decision.
#[test]
fn every_planted_word_is_listed_exactly_where_it_is_defined() {
    let listed: std::collections::BTreeSet<&str> = PLANTED_SECRET_VALUES
        .iter()
        .chain(PLANTED_CONTEXT_VALUES)
        .chain(INTENDED_TAILS.iter().map(|(word, _)| word))
        .copied()
        .collect();
    let mut definitions: Vec<String> = PARTS
        .iter()
        .chain(&FAMILY_SUFFIXES)
        .chain(&SLASH_LEFTS)
        .chain(&SLASH_RIGHTS)
        .map(|text| (*text).to_owned())
        .collect();
    definitions.extend(
        earlier_pass::REDACTED_BY_EARLIER_PASSES
            .iter()
            .map(|(_, before, value, after)| format!("{before}{value}{after}")),
    );
    for cases in [
        spoof_cases(),
        size_cases(),
        operator_cases(),
        blind_spot_cases(),
        earlier_pass_cases(),
    ] {
        definitions.extend(cases.into_iter().map(|case| case.text));
    }
    for text in &definitions {
        for (at, _) in text.match_indices(STAND_IN_PREFIX) {
            let word: String = text[at..]
                .chars()
                .take_while(char::is_ascii_alphanumeric)
                .collect();
            assert!(
                listed.contains(word.as_str()),
                "planted word {word} is neither listed nor an intended tail"
            );
            assert!(
                !text[..at].ends_with(|c: char| c.is_ascii_alphanumeric()),
                "planted word {word} is glued to the text before it"
            );
        }
    }
}

/// A supplement over the generated texts, where parts are glued without a
/// separator: every planted word starts with a listed value, and each
/// listed value is planted somewhere.
#[test]
fn every_planted_value_is_a_secret_or_context() {
    let mut texts: Vec<String> = slash_cases().into_iter().map(|(_, text)| text).collect();
    texts.extend(
        multiline_cases(&texts[1170].clone())
            .into_iter()
            .map(|(_, text)| text),
    );
    for cases in [
        spoof_cases(),
        size_cases(),
        operator_cases(),
        blind_spot_cases(),
        earlier_pass_cases(),
        glued_matrix_cases(),
    ] {
        texts.extend(cases.into_iter().map(|case| case.text));
    }
    let listed: Vec<&str> = PLANTED_SECRET_VALUES
        .iter()
        .chain(PLANTED_CONTEXT_VALUES)
        .copied()
        .collect();
    let mut found = std::collections::BTreeSet::new();
    for word in texts
        .iter()
        .flat_map(|text| text.split(|c: char| !c.is_ascii_alphanumeric()))
        .filter(|word| word.starts_with(STAND_IN_PREFIX))
    {
        let value = listed
            .iter()
            .filter(|value| word.starts_with(**value))
            .max_by_key(|value| value.len())
            .unwrap_or_else(|| panic!("planted value {word} is in neither list"));
        found.insert(*value);
    }
    assert_eq!(found, listed.iter().copied().collect());
    assert_eq!(found.len(), listed.len(), "a value is listed twice");
}
