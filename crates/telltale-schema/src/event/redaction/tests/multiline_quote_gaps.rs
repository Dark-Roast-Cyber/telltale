//! More spellings of a completed multi-line value: at the input bound, with a
//! `//` in it, under an authorization name, and behind a prefix or in a call.
//! None shows a line of the value, and a command after one that nothing closes
//! shows where it showed before. A URL with a scheme in the value is a known
//! limit. Excerpt cuts inside a value show none of it.

use super::super::PrivacySanitizer as P;
use super::multiline_quotes::{ARGUMENT, COMMAND, FIRST, SECOND, fields_showing};

const MIDDLE: &str = "QxMid03";

/// A value that opens before the 4,096-byte input bound and closes after it,
/// behind a blob that redaction makes short, so that its second line can
/// reach the shown text. `whitespace` puts the bound in blanks after the
/// second line, else in a word on it. `opening` opens the value.
fn across_the_input_bound(whitespace: bool, opening: &str) -> String {
    let blob = "Ab1+".repeat(990);
    let head = format!("{blob} {opening}{FIRST}\n{MIDDLE}");
    let pad = if whitespace {
        " ".repeat(4200 - head.len())
    } else {
        "x".repeat(4200 - head.len())
    };
    format!("{head}{pad}\n{SECOND}\"")
}

/// The spellings, each with `{L}` for the value's line break, `{Q}` for what
/// follows the value's quote that closes it.
const SPELLINGS: [(&str, &str); 8] = [
    ("a // in the value", "password=\"{F}//QxPath{L}{S}{Q}"),
    ("authorization key", "authorization=\"{F}{L}{S}{Q}"),
    ("Authorization header", "Authorization: \"{F}{L}{S}{Q}"),
    (
        "escaped authorization",
        "\\\"authorization\\\": \\\"{F}{L}{S}{Q}",
    ),
    ("prefix b\"", "password = b\"{F}{L}{S}{Q}"),
    ("call SecretStr(", "password = SecretStr(\"{F}{L}{S}{Q})"),
    ("shell $'", "export TOKEN=$'{F}{L}{S}{Q}"),
    ("typed prefix", "password: str = b\"{F}{L}{S}{Q}"),
];

fn spelled(template: &str, line_break: &str, closing: &str) -> String {
    let quote = if template.contains("$'") {
        "'"
    } else if template.starts_with('\\') {
        "\\\""
    } else {
        "\""
    };
    template
        .replace("{F}", FIRST)
        .replace("{S}", SECOND)
        .replace("{L}", line_break)
        .replace("{Q}", &closing.replace('"', quote))
}

#[test]
fn completed_values_of_every_spelling_show_none_of_their_lines() {
    let mut shown = Vec::new();
    for opening in ["password=\"", "password = b\""] {
        for whitespace in [true, false] {
            let text = across_the_input_bound(whitespace, opening);
            let fields = fields_showing(&text, MIDDLE);
            if !fields.is_empty() {
                shown.push(format!(
                    "input bound {opening} in blanks {whitespace}: {fields:?}"
                ));
            }
        }
    }
    for (name, template) in SPELLINGS {
        for line_break in ["\n", "\r\n"] {
            let text = spelled(template, line_break, "\"");
            for part in [FIRST, SECOND] {
                let fields = fields_showing(&text, part);
                if !fields.is_empty() {
                    shown.push(format!("{name} {line_break:?} {part}: {fields:?}"));
                }
            }
        }
    }
    assert!(shown.is_empty(), "{}", shown.join("\n"));
}

/// Each spelling, closed with a command after it and lines before it, reads the
/// same once redacted again, and in chunks shows none of its lines.
#[test]
fn every_spelling_is_stable_and_shows_nothing_in_chunks() {
    use super::super::{
        MAX_INPUT_BYTES, MAX_MULTILINE_INPUT_BYTES, redact_multiline_bounded,
        redact_multiline_full, redact_multiline_full_with_limits, redact_multiline_with_limits,
    };
    let charge = &mut |_| Ok::<_, std::convert::Infallible>(());
    let mut changed = Vec::new();
    for (name, template) in SPELLINGS {
        for line_break in ["\n", "\r\n"] {
            let value = spelled(template, line_break, "\"");
            let lines = |lead: usize| {
                let lines = (0..lead).map(|at| format!("echo step{at}{line_break}"));
                let tail = format!("{line_break}{COMMAND} {ARGUMENT}{line_break}echo tail");
                format!("{}{value}{tail}", lines.collect::<String>())
            };
            let text = lines(2);
            let mut check = |field: &str, once: &str, again: &str| {
                if once != again {
                    changed.push(format!("{name} {line_break:?} {field}"));
                }
            };
            for context in super::EVERY_CONTEXT {
                let once = P::sanitize(context, &text);
                check(&format!("{context:?}"), &once, &P::sanitize(context, &once));
            }
            let record = P::try_sanitize_record_text(&text, charge).unwrap();
            check(
                "record",
                &record,
                &P::try_sanitize_record_text(&record, charge).unwrap(),
            );
            let full = redact_multiline_full(&text).0;
            check("session.full", &full, &redact_multiline_full(&full).0);
            let bounded = redact_multiline_bounded(&text, 4096).0;
            check(
                "session.4096",
                &bounded,
                &redact_multiline_bounded(&bounded, 4096).0,
            );
            for (chunk, lead) in [16, 24, 33, 41, 64, 97]
                .into_iter()
                .flat_map(|chunk| (0..12).map(move |lead| (chunk, lead)))
            {
                let text = lines(lead);
                let full =
                    redact_multiline_full_with_limits(&text, chunk, MAX_MULTILINE_INPUT_BYTES).0;
                let bounded = redact_multiline_with_limits(
                    &text,
                    MAX_INPUT_BYTES,
                    chunk,
                    MAX_MULTILINE_INPUT_BYTES,
                )
                .0;
                for (path, output) in ["full", "bounded"].into_iter().zip([full, bounded]) {
                    if [FIRST, SECOND].iter().any(|part| output.contains(part)) {
                        changed.push(format!("{name} {line_break:?} {path} {chunk} {lead}"));
                    }
                }
            }
        }
    }
    assert_eq!(changed, Vec::<String>::new());
}

/// The fields that show a command after each spelling: on the next line after a
/// value nothing closes, and after a closed one. As before this rule, but for
/// one more field after a closed escaped authorization value: it used to run to
/// the line's end.
const COMMANDS_SHOWN: &str = r#"
a // in the value open | 27
a // in the value closed | 27
authorization key open | 27
authorization key closed | 27
Authorization header open | 26
Authorization header closed | 26
escaped authorization open | 26
escaped authorization closed | 26
prefix b" open | 27
prefix b" closed | 26
call SecretStr( open | 27
call SecretStr( closed | 26
shell $' open | 27
shell $' closed | 26
typed prefix open | 26
typed prefix closed | 26
"#;

#[test]
fn a_command_after_every_spelling_shows_where_it_showed() {
    let mut rows = Vec::new();
    for (name, template) in SPELLINGS {
        let open = template.replace("{S}{Q}", &format!("{COMMAND} {ARGUMENT}"));
        let open = spelled(&open, "\n", "");
        let closed = format!("{}\n{COMMAND} {ARGUMENT}", spelled(template, "\n", "\""));
        for (kind, text) in [("open", open), ("closed", closed)] {
            rows.push(format!(
                "{name} {kind} | {}",
                fields_showing(&text, ARGUMENT).len()
            ));
        }
    }
    let table = rows.join("\n");
    assert_eq!(table, COMMANDS_SHOWN.trim(), "\n{table}\n");
}

/// Known limit: a URL with a scheme ends a value, so a value that holds one
/// shows its later line, as on one line it shows the URL.
#[test]
fn known_limit_a_url_with_a_scheme_in_the_value_shows_its_later_line() {
    let text = format!("password=\"{FIRST} https://x.invalid/p\n{SECOND}\"");
    assert!(fields_showing(&text, FIRST).is_empty());
    assert_eq!(fields_showing(&text, SECOND).len(), 27);
}

/// A field longer than the input bound, with a value whose second line holds
/// `cut`, and a hit at `hit`.
fn long_field(before: &str, after: &str) -> (String, std::ops::Range<usize>) {
    let line = format!("{} {MIDDLE} w w {SECOND}\"", "w ".repeat(800));
    let text = format!("{before}password=\"{FIRST}\n{line}\n{after}");
    let hit = text.find("rm -rf").unwrap();
    (text, hit..hit + 6)
}

/// An excerpt's leading cut in a value's second line moves past the value's
/// closing quote: the fragment scanner reads a quote across lines.
#[test]
fn an_excerpt_cut_inside_a_value_shows_none_of_it() {
    let (text, hit) = long_field("", &format!("rm -rf /tmp/x {}", "y ".repeat(2600)));
    let charge = &mut |_| Ok::<_, std::convert::Infallible>(());
    let excerpt = P::try_sanitize_excerpt(&text, Some(hit.clone()), charge).unwrap();
    let command = P::try_sanitize_command_excerpt(&text, &[], None, Some(hit), charge).unwrap();
    assert!(excerpt.elided_before);
    for shown in [excerpt.text, command.text] {
        for part in [FIRST, MIDDLE, SECOND] {
            assert!(!shown.contains(part), "{shown}");
        }
    }
}

/// An excerpt's trailing cut in a value's second line drops the value from its
/// opening quote on, for the same reason.
#[test]
fn an_excerpt_cut_after_a_value_opens_shows_none_of_it() {
    let before = format!("rm -rf /tmp/x {}", "y ".repeat(1200));
    let (text, hit) = long_field(&before, &"z ".repeat(2600));
    let charge = &mut |_| Ok::<_, std::convert::Infallible>(());
    let excerpt = P::try_sanitize_excerpt(&text, Some(hit.clone()), charge).unwrap();
    let command = P::try_sanitize_command_excerpt(&text, &[], None, Some(hit), charge).unwrap();
    assert!(excerpt.text.contains("rm -rf"), "{}", excerpt.text);
    for shown in [excerpt.text, command.text] {
        for part in [FIRST, MIDDLE, SECOND] {
            assert!(!shown.contains(part), "{shown}");
        }
    }
}
