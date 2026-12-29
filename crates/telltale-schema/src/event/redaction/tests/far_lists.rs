//! Evidence of a long field beside a list whose name the excerpt's region does not hold.
use super::super::{FarNames, MAX_REDACTED_EVIDENCE_BYTES, readers_reading, redact_multiline_full};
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

/// `text` as the start of a field over the input bound, and behind 4,500 other bytes.
fn in_long_field(text: &str) -> [String; 2] {
    [
        at_least(text.to_owned(), 5_000),
        at_least(format!("{} {text}", "word ".repeat(900)), 5_000),
    ]
}

fn assert_withheld(text: &str, hit: &str) {
    let found = shown(text, hit);
    assert_eq!((found.text.as_str(), &found.highlight), ("", &None));
}

#[test]
fn evidence_with_an_item_of_a_far_name_is_withheld() {
    for (what, open, close) in [
        ("JSON", "{\"password\": [", "\"]}"),
        ("spaced", "{ \"password\" : [\n", "\"\n] }"),
        ("no quotes", "password: [", "\"]"),
        ("in an object", "{\"a\": {\"api_key\": [", "\"]}}"),
        ("below another name", "secret:\n  password: [", "\"]"),
        ("a marker as the name", "{\"[redacted]\": [", "\"]}"),
    ] {
        for name in [100, 1_600, 3_000, 20_000, 200_000, 300_000] {
            let text = format!("{open}{}\"{VALUE}{close} {NEEDLE}", items(name));
            for text in in_long_field(&text) {
                let found = shown(&text, NEEDLE);
                assert!(!found.text.contains("Synth"), "{what} {name}");
                assert_eq!(found.text.is_empty(), name > 100, "{what} {name}");
                assert!(name > 100 || found.text.contains(NEEDLE), "{what} {name}");
            }
        }
    }
}

/// Redaction puts a marker over a value that stands where a name does, and reads that as
/// the name of the list behind it.
#[test]
fn evidence_with_an_item_of_a_list_that_a_marker_names_is_withheld() {
    let mut hidden = 0;
    for name in ["password", "credentials", "\"token\"", "--password"] {
        for sign in [":", "=", ": ", ":\n  ", " "] {
            for second in [
                "", "''", "\"\"", "prod", "\"prod\"", "'x y'", "\"a:b\"", "0", "true", "\"\\\"\"",
            ] {
                for open in [
                    ":[",
                    " = [",
                    ": {\"value\": [",
                    ":{\"a\": {\"b\": [",
                    ": [[",
                    " {\"value\": [",
                ] {
                    let head = format!("{name}{sign}{second}{open}");
                    let text = format!("{head}{}\"{VALUE}\"]}}}} {NEEDLE}", items(6_000));
                    if redact_multiline_full(&text).0.contains(VALUE) {
                        continue;
                    }
                    hidden += 1;
                    assert!(!shown(&text, NEEDLE).text.contains("Synth"), "{head:?}");
                }
            }
        }
    }
    assert!(hidden > 250, "{hidden}");
}

/// The items stand behind a second name, or in a list of the list. In a field of any length
/// and in more strings, none shows.
#[test]
fn items_deeper_under_a_name_are_in_no_output() {
    for count in [0, 1, 3, 40, 200, 1_500] {
        let plain = "\"plainitem\", ".repeat(count);
        for form in [
            r#"{"password": {"value": [I"V"]}}"#,
            r#"{"password": {"value": [I"V"], "n": 1}}{"#,
            r#"{"password": {"id": 1, "value": [I"V"]}}"#,
            r#"{"password": {"id": "a", "tags": ["b"], "at": {"n": 1}, "value": [I"V"]}}"#,
            r#"[{"password": {"value": [I"V"]}}"#,
            r#"{"password": [["plainitem"], [I"V"]]}"#,
            r#"{"password": [[[I"V"]], "V"]}"#,
            r#"{"password": {"value": [[I"V"], ["V"]]}}"#,
            "password = [[I\"V\"], [\"V\"]]",
        ] {
            let mut text = form.replace('I', &plain).replace('V', VALUE);
            for strings in 0..4 {
                for text in [text.clone(), format!("{text}\n{NEEDLE} words")] {
                    let what = format!("{form} {count} {strings}");
                    let hit = text.contains(NEEDLE).then_some(NEEDLE);
                    for shown in [
                        redact_multiline_full(&text).0,
                        redact_sensitive_text(&text),
                        excerpt(&text, hit).text,
                    ] {
                        assert!(!shown.contains("Synth"), "{what}: {shown}");
                    }
                }
                text = serde_json::to_string(&text).unwrap();
            }
        }
    }
}

/// What is not read to its end is unclear, and unclear is withheld: the name of the list is
/// long, or in more strings than are read.
#[test]
fn evidence_is_withheld_at_each_limit_and_past_it() {
    for bytes in [127, 128, 129, 1_000, 5_000] {
        let name = format!("{}_PASSWORD", "a".repeat(bytes - 9));
        let list = format!("{{\"{name}\": [{}\"{VALUE}\"]}}", items(6_000));
        assert_withheld(&format!("{list} {NEEDLE}"), NEEDLE);
        assert!(!redact_multiline_full(&list).0.contains(VALUE), "{bytes}");
    }
    for depth in 0..11 {
        let mut list = format!("{{\"password\": [{}\"{VALUE}\"]}}", "\"i\",".repeat(1_500));
        for _ in 0..depth {
            list = serde_json::to_string(&list).unwrap();
        }
        // With more of it than redaction reads, nothing is read at all.
        let found = shown(&format!("{list} {NEEDLE}"), NEEDLE);
        assert!(!found.text.contains("Synth"), "{depth}");
    }
}

/// The hit is in the item, and the item can be anything: a word, signs, a sentence, or
/// what also stands elsewhere.
#[test]
fn nothing_of_an_item_shows_whatever_it_is() {
    for item in [
        "SynthHidden42 !@#%^",
        "SynthHidden42,!;@",
        "two Synth00140val",
        "Synth.val=9x7Kq2;Synth",
        "+*#!%",
        "password",
        "plainitem",
        "it's Synth00140val",
        "海港九龙",
        "HarbourTail",
    ] {
        for (quote, name) in [("\"", 3_000), ("\\\"", 3_000), ("\"", 300_000)] {
            let items = items(name).replace('"', quote);
            let list = format!("{{{quote}password{quote}: [{items}{quote}{item}{quote}]}}");
            for text in in_long_field(&format!("{list} {NEEDLE} the Harbour, HarbourTail")) {
                assert_withheld(&text, NEEDLE);
                // Two of them stand first where the region holds the name.
                if !["password", "plainitem"].contains(&item) {
                    assert_withheld(&text, item);
                }
            }
        }
    }
}

/// The edges of what an excerpt shows, one word at a time: an item that it would
/// show a part of, and one that it would not reach.
#[test]
fn an_item_at_the_edge_of_an_excerpt_shows_no_part() {
    let list = |before: usize, after: usize| {
        let (lead, tail) = ("abc ".repeat(before / 4), "xyz ".repeat(after / 4));
        let list = format!("{{\"password\": [{}\"HarbourTail\"]}}", items(3_000));
        let next = format!("{{\"token\": [\"HarbourTail\", {}]}}", items(3_000));
        format!("{list} {lead} {NEEDLE} {tail} {next} Harbour Tail HarbourTail")
    };
    let mut seen = [0, 0];
    for bytes in (40..440).step_by(4) {
        for (before, after) in [(bytes, 2_000), (800, bytes)] {
            let found = shown(&list(before, after), NEEDLE);
            for part in ["Harb", "Tail", "our"] {
                assert!(
                    !found.text.contains(part),
                    "{before} {after}: {}",
                    found.text
                );
            }
            seen[usize::from(found.text.is_empty())] += 1;
        }
    }
    assert!(seen[0] > 20 && seen[1] > 20, "{seen:?}");
}

/// What counts is the place, not the word: the same word outside the list stays, where
/// the list is not near it.
#[test]
fn a_word_of_the_list_stays_visible_elsewhere() {
    let list = format!("{{\"password\": [{}\"harbour\"]}}", items(3_000));
    let text = format!("{list} {} {NEEDLE} the harbour opens", "word ".repeat(200));
    let found = shown(&at_least(text, 5_000), NEEDLE);
    assert!(found.text.contains("the harbour opens"), "{}", found.text);
    assert_eq!(highlighted(&found), NEEDLE);
}

/// However many hits a field has, its names are read once.
#[test]
fn many_hits_read_a_field_once() {
    let list = format!("{{\"password\": [{}\"{VALUE}\"]}} ", items(3_000));
    let text = format!("{}{list}", format!("{NEEDLE} some words ").repeat(9_000));
    let names = FarNames::default();
    let hits = text.match_indices(NEEDLE).step_by(20).map(|(at, _)| at);
    ASSIGNMENT_READS.with(|reads| reads.set(0));
    let mut count = 0;
    for at in hits {
        let hit = Some(at..at + NEEDLE.len());
        let free = &mut |_| Ok::<_, std::convert::Infallible>(());
        let Ok((found, _)) = PrivacySanitizer::try_sanitize_field_excerpt(
            &text,
            &[],
            None,
            hit,
            &names,
            false,
            free,
        );
        assert!(!found.text.contains("Synth"));
        count += 1;
    }
    let reads = ASSIGNMENT_READS.with(std::cell::Cell::get);
    // Each hit reads its own region, a few times.
    let most = 16 * text.len() + count * 40 * super::super::MAX_INPUT_BYTES;
    assert!(count > 400 && reads < most, "{count} {reads} {most}");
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
        let names = FarNames::default();
        let Ok((before, _)) =
            PrivacySanitizer::command_excerpt(&text, &[], None, hit, &names, free);
        let found = shown(&text, NEEDLE);
        assert!(found == before || found.text.is_empty(), "{text}");
        let found = ids_in(&found.text);
        assert!(found.is_subset(&ids_in(&before.text)), "{text}");
        assert!(is_cut || found.is_subset(&ids_in(&whole)), "{text}");
        hid += usize::from(!is_cut && !ids_in(&before.text).is_subset(&ids_in(&whole)));
    }
    assert!(hid > 0, "no text holds what this is about");
}
