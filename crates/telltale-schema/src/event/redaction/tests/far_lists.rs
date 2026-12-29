//! Evidence of a long field beside a list whose name the excerpt's region does not hold.
use super::super::{MAX_REDACTED_EVIDENCE_BYTES, readers_reading, redact_multiline_full};
use super::*;

const VALUE: &str = "Synth00140val-9x7Kq2";
const NEEDLE: &str = "result-needle";

fn items(bytes: usize) -> String {
    "\"plainitem\", ".repeat(bytes / 13)
}

fn at_least(mut text: String, bytes: usize) -> String {
    while text.len() < bytes {
        text.push_str(" end of it");
    }
    text
}

/// What evidence shows for the first `hit` in `text`.
fn shown(text: &str, hit: &str) -> EvidenceExcerpt {
    let found = excerpt(text, Some(hit));
    // Records with it are read again.
    assert_eq!(readers_reading(&found.text), found.text);
    assert!(found.text.len() <= MAX_REDACTED_EVIDENCE_BYTES);
    if let Some(at) = &found.highlight {
        assert_eq!(&found.text[at.clone()], hit);
    }
    found
}

#[test]
fn a_list_item_is_hidden_however_far_its_name_is() {
    for (what, open, close) in [
        ("JSON", "{\"password\": [", "\"]}"),
        ("spaced", "{ \"password\" : [\n", "\"\n] }"),
        ("no quotes", "password: [", "\"]"),
        ("in an object", "{\"a\": {\"api_key\": [", "\"]}}"),
    ] {
        for name in [100, 1_500, 1_600, 3_000, 20_000, 200_000] {
            let text = format!("{open}{}\"{VALUE}{close} {NEEDLE}", items(name));
            for text in [
                at_least(text.clone(), 4_200),
                format!("{} {text}", "word ".repeat(900)),
            ] {
                let found = shown(&text, NEEDLE);
                assert!(
                    !found.text.contains("Synth"),
                    "{what} {name}: {}",
                    found.text
                );
                assert!(found.text.contains(NEEDLE), "{what} {name}: {}", found.text);
                assert!(
                    found.text.contains("[redacted"),
                    "{what} {name}: {}",
                    found.text
                );
            }
        }
    }
}

#[test]
fn a_hit_in_the_item_has_no_highlight() {
    let text = format!("{{\"password\": [{}\"{VALUE}\"]}}", items(3_000));
    let text = at_least(text, 5_000);
    for hit in [VALUE, "00140", "\"Synth"] {
        let found = shown(&text, hit);
        assert!(
            !found.text.contains("Synth") && !found.text.contains("9x7"),
            "{hit}: {}",
            found.text
        );
        assert_eq!(found.highlight, None, "{hit}");
    }
}

/// The same word is hidden in the list and stays where it is no value.
#[test]
fn only_the_place_in_the_list_is_hidden() {
    let text = format!(
        "{{\"password\": [{}\"harbour\"]}} {NEEDLE} the harbour opens",
        items(3_000)
    );
    let found = shown(&at_least(text, 5_000), NEEDLE);
    assert!(!found.text.contains("\"harbour\""), "{}", found.text);
    assert!(found.text.contains("the harbour opens"), "{}", found.text);
}

#[test]
fn every_kind_of_item_is_hidden() {
    for (item, part) in [
        ("two Synth00140val", "Synth"),
        ("Synth.val=9x7Kq2;Synth", "Synth"),
        ("Synth/9x7Kq2+Kq2==", "9x7"),
        ("sk-synthetic00140-000000", "00140"),
        ("schlüsselwort-ü9", "wort"),
        ("海港九龙", "九龙"),
        ("+*#!%", "*#"),
        ("password", "\"password\""),
        ("it's Synth00140val", "Synth"),
    ] {
        for list in ["{\"password\": [", "{\\\"password\\\": ["] {
            let quote = if list.contains('\\') { "\\\"" } else { "\"" };
            let items = items(3_000).replace('"', quote);
            let text = format!("{list}{items}{quote}{item}{quote}]}} {NEEDLE}");
            let found = shown(&at_least(text, 5_000), NEEDLE);
            assert!(!found.text.contains(part), "{item} {list}: {}", found.text);
        }
    }
}

/// A list that no secret's name holds, and one that ended before, hide nothing.
#[test]
fn other_lists_are_shown_as_before() {
    for text in [
        format!("{{\"regions\": [{}\"{VALUE}\"]}} {NEEDLE}", items(3_000)),
        format!(
            "{{\"password\": [\"x\"], \"note\": [{}\"{VALUE}\"]}} {NEEDLE}",
            items(3_000)
        ),
    ] {
        let found = shown(&at_least(text, 5_000), NEEDLE);
        assert!(found.text.contains(VALUE), "{}", found.text);
        assert_eq!(highlighted(&found), NEEDLE);
    }
}

/// A list below a secret's name in YAML is not recognized, at any distance.
#[test]
fn yaml_items_are_a_known_gap() {
    for name in [100, 3_000] {
        let text = format!(
            "password:\n{}  - {VALUE}\n{NEEDLE}",
            "  - plainitem\n".repeat(name / 14)
        );
        let found = shown(&at_least(text, 5_000), NEEDLE);
        assert!(found.text.contains(VALUE), "{}", found.text);
    }
}

/// The work that a caller counts is what it was: a match is not left out for it.
#[test]
fn a_far_name_costs_a_caller_nothing() {
    let charged = |name: &str| {
        let text = format!("{{\"{name}\": [{}\"{VALUE}\"]}} {NEEDLE}", items(3_000));
        let text = at_least(text, 5_000);
        let at = text.find(NEEDLE).unwrap();
        let mut charged = 0;
        let count = &mut |bytes| {
            charged += bytes;
            Ok::<(), ()>(())
        };
        let found =
            PrivacySanitizer::try_sanitize_excerpt(&text, Some(at..at + NEEDLE.len()), count);
        (charged, found.unwrap().text.contains(VALUE))
    };
    let (secret, shown) = charged("password");
    let (other, other_shown) = charged("regions_");
    assert!(!shown && other_shown);
    assert_eq!(secret, other);
}

/// So is the last line of a YAML block.
#[test]
fn a_line_of_a_block_with_a_far_name_is_hidden() {
    let block = "  plain text of it\n".repeat(150);
    let text = at_least(format!("password: |\n{block}  {VALUE}\n{NEEDLE}"), 5_000);
    assert!(!redact_multiline_full(&text).0.contains("Synth"));
    let found = shown(&text, NEEDLE);
    assert!(!found.text.contains("Synth"), "{}", found.text);
}

/// A field that is too long to be read to its end shows nothing if a secret's name is in it.
#[test]
fn evidence_of_a_field_over_the_limit_is_withheld() {
    let long = "words of a text ".repeat(17_000);
    let named = shown(&format!("{long} password: x {NEEDLE}"), NEEDLE);
    assert_eq!((named.text.as_str(), &named.highlight), ("", &None));
    assert!(named.elided_before && named.elided_after);
    let plain = shown(&format!("{long} {NEEDLE}"), NEEDLE);
    assert_eq!(highlighted(&plain), NEEDLE);
}

/// Texts of names, lists, objects and quotes in any order: evidence shows no value that
/// the redaction of the whole text hides, and nothing that it did not show before.
#[test]
fn evidence_shows_no_value_that_the_whole_text_hides() {
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed >> 20) as usize % n
    };
    let names = ["password", "api_key", "token", "region", "note", "name"];
    let ids_in = |text: &str| {
        let ids = text.match_indices("Synth");
        let ids = ids.filter_map(|(at, _)| text.get(at..at + 11).map(str::to_owned));
        ids.collect::<std::collections::BTreeSet<_>>()
    };
    let mut ids = 0;
    let mut hid = 0;
    for _ in 0..200 {
        let quote = ["\"", "'", "\\\""][next(3)];
        let mut text = String::new();
        let size = 4_200 + next(6_000);
        while text.len() < size {
            let name = names[next(names.len())];
            ids += 1;
            let value = format!("{quote}Synth{ids:06}val-9x{quote}");
            let name = format!("{quote}{name}{quote}");
            text += &match next(8) {
                0 | 1 => {
                    let mut list = format!("{{{name}: [");
                    for _ in 0..next(300) {
                        ids += 1;
                        list += &format!("{quote}Synth{ids:06}val-9x{quote}, ");
                    }
                    list
                }
                2 => format!("{name}: {value}, "),
                3 => format!("{{{quote}name{quote}: {name}, {quote}value{quote}: {value}}}, "),
                4 => "]}, ".to_owned(),
                5 => ["'", "\"", "\\", "[", "}", ":", "="][next(7)].to_owned(),
                6 => format!("{quote}{}{quote}, ", "word ".repeat(next(300))),
                _ => format!("{value}, "),
            };
        }
        text.insert_str(next(text.len()), &format!(" {NEEDLE} "));
        let (whole, is_cut) = redact_multiline_full(&text);
        let at = text.find(NEEDLE).unwrap();
        let hit = Some(at..at + NEEDLE.len());
        let free = &mut |_| Ok::<_, std::convert::Infallible>(());
        let Ok(before) = PrivacySanitizer::command_excerpt(&text, &[], None, hit, free);
        let found = ids_in(&shown(&text, NEEDLE).text);
        assert!(found.is_subset(&ids_in(&before.text)), "{text}");
        assert!(is_cut || found.is_subset(&ids_in(&whole)), "{text}");
        hid += usize::from(!is_cut && !ids_in(&before.text).is_subset(&ids_in(&whole)));
    }
    assert!(hid > 0, "no text holds what this is about");
}
