//! Configuration validation, slots and the digest.

use super::fixtures::spec;
use crate::tokenization::{
    API_KEY_CLASS_ID, ConfigError, MAX_OPERATOR_PATTERN_BYTES, OnIncomplete, PatternSpec, Slot,
    TokenFamily, TokenizationConfig, slot_class_fragment,
};

#[test]
fn operator_patterns_take_slots_from_two_in_declared_order() {
    let config = TokenizationConfig::new(spec(
        &[TokenFamily::Message],
        true,
        &[("custom.first", "a{3}"), ("custom.second", "b{3}")],
    ))
    .unwrap();
    let classes: Vec<_> = config.operator_classes().collect();
    assert_eq!(
        classes,
        [
            ("custom.first", Slot::new(2).unwrap()),
            ("custom.second", Slot::new(3).unwrap())
        ]
    );
    assert_eq!(config.class_id(Slot::API_KEY), Some(API_KEY_CLASS_ID));
    assert_eq!(
        config.class_id(Slot::API_KEY_EXAMPLE),
        Some(API_KEY_CLASS_ID)
    );
    assert_eq!(
        config.class_id(Slot::new(3).unwrap()),
        Some("custom.second")
    );
    assert_eq!(config.class_id(Slot::new(4).unwrap()), None);
    // Slots 0 and 1 stay reserved when the built-in class is off.
    let without = TokenizationConfig::new(spec(&[], false, &[("custom.first", "a{3}")])).unwrap();
    assert_eq!(without.class_id(Slot::API_KEY), None);
    assert_eq!(
        without.class_id(Slot::new(2).unwrap()),
        Some("custom.first")
    );
}

#[test]
fn invalid_patterns_are_rejected_with_content_free_errors() {
    let secret_shaped = "SECRETPATTERNTEXT";
    let long = format!("{secret_shaped}{}", "a".repeat(MAX_OPERATOR_PATTERN_BYTES));
    let cases: Vec<(Vec<(&str, &str)>, ConfigError)> = vec![
        (
            vec![("Custom.Upper", "abc")],
            ConfigError::InvalidId { index: 0 },
        ),
        (vec![("nodot", "abc")], ConfigError::InvalidId { index: 0 }),
        (
            vec![("custom.a", "abc"), ("custom.a", "def")],
            ConfigError::DuplicateId { index: 1 },
        ),
        (
            vec![(API_KEY_CLASS_ID, "abc")],
            ConfigError::ReservedId { index: 0 },
        ),
        (
            vec![("custom.long", long.as_str())],
            ConfigError::PatternTooLong { index: 0 },
        ),
        (
            vec![("custom.bad", "SECRETPATTERNTEXT(")],
            ConfigError::InvalidPattern { index: 0 },
        ),
        (
            vec![
                ("custom.ok", "abc"),
                ("custom.empty", "(?:SECRETPATTERNTEXT)*"),
            ],
            ConfigError::EmptyMatch { index: 1 },
        ),
    ];
    for (patterns, expected) in cases {
        let error = TokenizationConfig::new(spec(&TokenFamily::ALL, true, &patterns)).unwrap_err();
        assert_eq!(error, expected);
        for shown in [error.to_string(), format!("{error:?}")] {
            assert!(!shown.contains(secret_shaped), "{shown}");
        }
    }
    let too_many: Vec<(String, String)> = (0..31)
        .map(|index| (format!("custom.p{index}"), format!("x{index}y")))
        .collect();
    let borrowed: Vec<(&str, &str)> = too_many
        .iter()
        .map(|(id, pattern)| (id.as_str(), pattern.as_str()))
        .collect();
    assert_eq!(
        TokenizationConfig::new(spec(&[], false, &borrowed)).unwrap_err(),
        ConfigError::TooManyPatterns
    );
    assert!(TokenizationConfig::new(spec(&[], false, &borrowed[..30])).is_ok());
    // A pattern at exactly the bound is admitted.
    let exact = "a".repeat(MAX_OPERATOR_PATTERN_BYTES);
    assert!(TokenizationConfig::new(spec(&[], false, &[("custom.exact", exact.as_str())])).is_ok());
}

#[test]
fn diagnostics_never_show_pattern_text() {
    let secret_shaped = "SECRETPATTERNTEXT";
    let pattern = PatternSpec {
        id: "custom.shape".to_owned(),
        pattern: format!("{secret_shaped}[0-9]+"),
    };
    assert!(!format!("{pattern:?}").contains(secret_shaped));
    let config = TokenizationConfig::new(spec(
        &TokenFamily::ALL,
        true,
        &[("custom.shape", "SECRETPATTERNTEXT[0-9]+")],
    ))
    .unwrap();
    assert!(!format!("{config:?}").contains(secret_shaped));
}

const PINNED_DIGEST: &str = "47b8df194130c9b12574922d3de6d2370e4a630ad4b2469c3628c96791cbcf8e";

#[test]
fn the_digest_is_pinned_and_changes_with_every_input() {
    let base = || {
        spec(
            &[TokenFamily::Message, TokenFamily::ToolResult],
            true,
            &[("custom.a", "a{3}")],
        )
    };
    let digest = |spec| TokenizationConfig::new(spec).unwrap().digest();
    let pinned = digest(base());
    assert_eq!(pinned, PINNED_DIGEST);
    assert_eq!(digest(base()), pinned);

    let mut variants = Vec::new();
    let mut changed = base();
    changed.families.insert(TokenFamily::ToolArguments);
    variants.push(changed);
    let mut changed = base();
    changed.families.remove(&TokenFamily::ToolResult);
    variants.push(changed);
    let mut changed = base();
    changed.builtin_api_key = false;
    variants.push(changed);
    let mut changed = base();
    changed.patterns[0].id = "custom.b".to_owned();
    variants.push(changed);
    let mut changed = base();
    changed.patterns[0].pattern = "a{4}".to_owned();
    variants.push(changed);
    let mut changed = base();
    changed.patterns.insert(
        0,
        PatternSpec {
            id: "custom.z".to_owned(),
            pattern: "z{3}".to_owned(),
        },
    );
    // The same pattern moved to slot 3.
    variants.push(changed);
    let mut changed = base();
    changed.on_incomplete = OnIncomplete::PassRaw;
    variants.push(changed);
    let mut seen = vec![pinned];
    for variant in variants {
        let value = digest(variant);
        assert!(!seen.contains(&value), "a changed input kept a digest");
        seen.push(value);
    }
}

#[test]
fn the_slot_fragment_matches_exactly_its_slots() {
    let slots = [Slot::API_KEY, Slot::new(7).unwrap()];
    let fragment = slot_class_fragment(slots);
    let regex = regex::Regex::new(&format!("^{fragment}$")).unwrap();
    for index in 0..Slot::COUNT as u8 {
        let slot = Slot::new(index).unwrap();
        assert_eq!(
            regex.is_match(&slot.character().to_string()),
            slots.contains(&slot)
        );
    }
    for other in ["\u{FFFD}", "a", "\u{FDCF}", "\u{FDF0}"] {
        assert!(!regex.is_match(other));
    }
    let none = regex::Regex::new(&slot_class_fragment([])).unwrap();
    assert!(!none.is_match("\u{FDD0} a"));
}

#[test]
fn slots_cover_exactly_the_noncharacter_block() {
    assert_eq!(Slot::API_KEY.character(), '\u{FDD0}');
    assert_eq!(Slot::new(31).unwrap().character(), '\u{FDEF}');
    assert_eq!(Slot::new(32), None);
    for index in 0..Slot::COUNT as u8 {
        let slot = Slot::new(index).unwrap();
        assert_eq!(Slot::from_char(slot.character()), Some(slot));
        assert_eq!(slot.character().len_utf8(), Slot::ENCODED_BYTES);
    }
    assert_eq!(Slot::from_char('\u{FFFD}'), None);
}

#[test]
fn a_lookbehind_value_group_cannot_compile() {
    // A `value` group starting before its match would need lookbehind, which
    // the regex crate rejects, so span selection always moves forward.
    let error = TokenizationConfig::new(spec(
        &TokenFamily::ALL,
        false,
        &[("custom.lookbehind", "(?<=(?P<value>a))bc")],
    ))
    .unwrap_err();
    assert_eq!(error, ConfigError::InvalidPattern { index: 0 });
}

#[test]
fn anchored_patterns_are_rejected_and_word_boundaries_are_not() {
    // Each string is scanned on its own, and a value appears in several
    // (structured value, searchable text, command text, facets): a text or
    // line anchor would replace it in some and leave it readable in others.
    for (index, pattern) in [
        r"^SECRETPATTERNTEXT-[0-9]{6}$",
        r"SECRETPATTERNTEXT$",
        r"\ASECRETPATTERNTEXT",
        r"SECRETPATTERNTEXT\z",
        r"(?m)^SECRETPATTERNTEXT",
        r"(?m)SECRETPATTERNTEXT$",
        r"(?Rm)^SECRETPATTERNTEXT",
        r"(?Rm)SECRETPATTERNTEXT$",
        r"SECRETPATTERNTEXT|^other",
        r"(?:SECRETPATTERNTEXT(?:x|$))",
    ]
    .into_iter()
    .enumerate()
    {
        let error = TokenizationConfig::new(spec(
            &TokenFamily::ALL,
            false,
            &[("custom.ok", "abc"), ("custom.anchored", pattern)],
        ))
        .unwrap_err();
        assert_eq!(error, ConfigError::Anchored { index: 1 }, "case {index}");
        assert_eq!(error.code(), "anchored");
        for shown in [error.to_string(), format!("{error:?}")] {
            assert!(!shown.contains("SECRETPATTERNTEXT"), "{shown}");
        }
    }
    for pattern in [r"\bEMP-[0-9]{6}\b", r"\BEMP[0-9]{6}", r"EMP\$[0-9]{6}"] {
        assert!(
            TokenizationConfig::new(spec(&TokenFamily::ALL, false, &[("custom.ok", pattern)]))
                .is_ok(),
            "{pattern}"
        );
    }
}
