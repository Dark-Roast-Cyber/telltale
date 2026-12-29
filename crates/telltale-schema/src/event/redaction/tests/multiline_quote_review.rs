//! Multi-line quoted values beside other values: a later secret's value, a
//! closing line longer than a chunk, a `//` in the value, blanks in a literal,
//! the cost of finding a value the input bound leaves open, and a closed one
//! before that bound.

use super::super::{PrivacySanitizer as P, SanitizationContext};
use super::multiline_quotes::{FIRST, SECOND, fields_showing};

const TAIL: &str = "QxTail09";
const MIDDLE: &str = "QxMid03";
const COMMAND: &str = "QxCmdWord";

/// The fields that show `part` of each text, one row per text that shows it.
fn shown(texts: &[(&str, String)], parts: &[&str], skip: &[&str]) -> Vec<String> {
    let mut rows = Vec::new();
    for (name, text) in texts {
        for part in parts {
            let mut fields = fields_showing(text, part);
            fields.retain(|field| !skip.contains(field));
            if !fields.is_empty() {
                rows.push(format!("{name} {part}: {fields:?}"));
            }
        }
    }
    rows
}

/// A quote of the value's kind in a later secret's value in quotes of the
/// other kind does not close it there, so that secret's value stays masked.
#[test]
fn a_later_secrets_value_keeps_its_rest_masked() {
    let texts = [
        (
            "dq then sq",
            format!("password=\"{FIRST}\nexport TOKEN='ab\"{TAIL}'\necho ok"),
        ),
        (
            "sq then dq",
            format!("password='{FIRST}\nexport TOKEN=\"ab'{TAIL}\"\necho ok"),
        ),
        (
            "crlf",
            format!("password=\"{FIRST}\r\nexport TOKEN='ab\"{TAIL}'\r\necho ok"),
        ),
        (
            "escaped",
            format!("password=\\\"{FIRST}\nexport TOKEN='ab\\\"{TAIL}'\necho ok"),
        ),
        (
            "flag",
            format!("password=\"{FIRST}\ntool --token 'ab\"{TAIL}'\necho ok"),
        ),
        (
            "header",
            format!("password='{FIRST}\nAuthorization: \"ab'{TAIL}\"\necho ok"),
        ),
    ];
    assert_eq!(shown(&texts, &[TAIL], &[]), Vec::<String>::new());
}

/// Known limit, as before: with its line break written as an escape (`\n`),
/// the value is on one line, and the escaped quote in the later value closes it.
#[test]
fn known_limit_an_escaped_line_break_leaves_the_later_value_readable() {
    let text = format!("password=\\\"{FIRST}\\nexport TOKEN='ab\\\"{TAIL}'\\necho ok");
    assert_eq!(
        P::sanitize(SanitizationContext::Evidence, &text),
        format!("password=\\\"[redacted-secret]\\\"{TAIL}'\\necho ok")
    );
}

/// A value whose closing line is longer than a chunk: session text in chunks
/// cuts it nowhere before that line, so its middle line shows nowhere.
#[test]
fn a_closing_line_longer_than_a_chunk_hides_the_lines_before_it() {
    let texts = ["password=", "Authorization: "].map(|key| {
        let long = "y ".repeat(2600);
        (
            key,
            format!("{key}\"{FIRST}\n{MIDDLE}\n{long}{SECOND}\"\necho ok"),
        )
    });
    assert_eq!(shown(&texts, &[MIDDLE], &[]), Vec::<String>::new());
}

/// A `//` in a value in plain quotes, also after an authorization name: the
/// later line shows nowhere.
#[test]
fn a_slash_in_a_value_in_plain_quotes_hides_the_later_line() {
    let texts = [
        (
            "password",
            format!("password=\"{FIRST}//host/p\n{SECOND}\""),
        ),
        (
            "authorization",
            format!("Authorization: \"{FIRST}//host/p\n{SECOND}\""),
        ),
        (
            "closed authorization",
            format!("Authorization: \"{FIRST}//host/p {SECOND}\"; echo ok"),
        ),
    ];
    assert_eq!(shown(&texts, &[FIRST, SECOND], &[]), Vec::<String>::new());
}

/// Known limit, as before: where the passes decode escapes, a URL in the
/// value ends what they read, and the quote is gone from their output, so the
/// later line shows.
#[test]
fn known_limit_a_slash_in_a_value_the_passes_decode_shows_the_later_line() {
    for (text, shown) in [
        (
            format!("x\\u0041 password=\"{FIRST}//host/p\n{SECOND}\""),
            27,
        ),
        (
            format!("x\\u0041 Authorization: \"{FIRST}//host/p\n{SECOND}\""),
            26,
        ),
        (format!("password=\\\"{FIRST}//host/p\n{SECOND}\\\""), 27),
        (
            format!("\\\"authorization\\\": \\\"{FIRST}//host/p\n{SECOND}\\\""),
            26,
        ),
    ] {
        assert!(fields_showing(&text, FIRST).is_empty(), "{text}");
        assert_eq!(fields_showing(&text, SECOND).len(), shown, "{text}");
    }
}

/// A literal behind a prefix or in a call with indented lines, runs of blanks
/// and tabs: session text, which collapses them, shows none of it but where it
/// is cut to 64 bytes inside the literal (below).
#[test]
fn a_literal_with_blanks_shows_none_of_its_lines() {
    let texts = [
        (
            "indent",
            format!("password = b\"{FIRST}\n    {MIDDLE}\n  {SECOND}\"\necho ok"),
        ),
        (
            "internal",
            format!("password = b\"{FIRST}\n{MIDDLE}   x  y\n{SECOND}\"\necho ok"),
        ),
        (
            "tabs",
            format!("password = SecretStr(\"{FIRST}\n\t{MIDDLE}\tx\n\t\t{SECOND}\")\necho ok"),
        ),
        (
            "trailing",
            format!("password = b\"{FIRST}  \n{MIDDLE}\t\n{SECOND}\"\necho ok"),
        ),
    ];
    let shown = shown(&texts, &[FIRST, MIDDLE, SECOND], &["session.64"]);
    assert_eq!(shown, Vec::<String>::new());
}

/// Known limit, as on one line: session text cut inside a literal leaves one
/// that nothing closes, which is not read as a value.
#[test]
fn known_limit_a_literal_cut_to_a_size_shows_its_start() {
    use super::super::redact_multiline_bounded;
    for gap in ["\n", " "] {
        let text = format!("password = b\"{FIRST}{gap}{MIDDLE} x y{gap}{SECOND}\"\necho ok");
        let (shown, cut) = redact_multiline_bounded(&text, 64);
        assert!(cut);
        assert!(shown.contains(FIRST) && shown.contains(MIDDLE), "{shown}");
    }
}

/// Values that open before a cut and may close after it, separated by URLs
/// and line breaks: finding one costs work in proportion to the text.
fn open_values(bytes: usize) -> String {
    let unit = "token=\"a //h.invalid/x\n";
    unit.repeat(bytes / unit.len())
}

/// The search for an open value is charged before it runs, in proportion to
/// the text: the text read back for the last quotes, and for each of at most
/// four the assignments read before it and the search on from it. Its time
/// grows linearly too.
#[test]
fn the_search_for_an_open_value_is_charged_and_costs_linear_work() {
    use super::super::{multiline_input, open_value_start};
    let charged = |text: &str| {
        let mut total = 0_usize;
        let found = open_value_start(text, &mut |bytes| {
            total += bytes;
            Ok::<_, ()>(())
        });
        (found.unwrap(), total)
    };
    for size in [4096, 64 * 1024] {
        let text = open_values(size);
        let (found, total) = charged(&text);
        assert_eq!(found, text.rfind('"'));
        let tail = text.len() - found.unwrap();
        let bound = text.len() + 4 * (257 * 12 + tail);
        assert!(257 * 12 < total && total <= bound, "{total}");
    }
    assert_eq!(
        open_value_start(&open_values(4096), &mut |_| Err(())),
        Err(())
    );
    // The bytes read before a quote are charged before they are read: a
    // budget for the rest refuses the text.
    let text = format!("{} TOKEN=\"ab", "x".repeat(300));
    assert_eq!(charged(&text).0, Some(text.len() - 3));
    let mut left = text.len() + 12 * 256;
    let refused = open_value_start(&text, &mut |bytes| {
        left = left.checked_sub(bytes).ok_or(())?;
        Ok(())
    });
    assert_eq!(refused, Err(()));

    use crate::least_time::least_time;
    use std::time::{Duration, Instant};
    let time = |limit: usize| {
        let text = open_values(2 * limit);
        let started = Instant::now();
        let _ = multiline_input(&text, limit);
        started.elapsed()
    };
    let small = time(64 * 1024);
    let limit = small * 8 + Duration::from_millis(200);
    let large = least_time(limit, || time(256 * 1024));
    assert!(large < limit, "{small:?} {large:?}");
}

/// Evidence past the input bound charges that search before it runs: a budget
/// that allows less than the whole work refuses the text.
#[test]
fn evidence_past_the_input_bound_charges_the_search() {
    let text = open_values(8192);
    let mut total = 0_usize;
    P::try_sanitize(SanitizationContext::Evidence, &text, &mut |bytes| {
        total += bytes;
        Ok::<_, ()>(())
    })
    .unwrap();
    let mut left = total - 1;
    let refused = P::try_sanitize(SanitizationContext::Evidence, &text, &mut |bytes| {
        left = left.checked_sub(bytes).ok_or(())?;
        Ok(())
    });
    assert_eq!(refused, Err(()));
}

/// A closed value with a URL in it, before the input bound: the command after
/// it shows where it shows without the URL.
#[test]
fn a_closed_value_with_a_url_before_the_bound_keeps_the_command() {
    let blob = "Ab1+".repeat(990);
    let pad = " ".repeat(300);
    let with = format!("{blob} password=\"a //host/p b\"; printf {COMMAND} {pad}");
    let without = format!("{blob} password=\"a b\"; printf {COMMAND} {pad}");
    let shown = fields_showing(&with, COMMAND);
    assert!(shown.contains(&"Evidence") && shown.contains(&"wire.command"));
    assert_eq!(shown, fields_showing(&without, COMMAND));
}

/// Known limit: where a value holds more than 256 bytes before a secret's
/// name and its closing quote, the quote is read as one that opens a value the
/// input bound leaves open, and text after it is dropped at the bound.
#[test]
fn known_limit_a_closing_quote_far_into_a_value_drops_the_command() {
    let pad = " ".repeat(4200);
    let text = format!(
        "password=\"{}token=\"; printf {COMMAND} {pad}",
        "w ".repeat(200)
    );
    let shown = fields_showing(&text, COMMAND);
    assert!(!shown.contains(&"Evidence") && !shown.contains(&"wire.command"));
}

/// A later value that a closing quote on its line would cut into: one in quotes
/// of the same kind that the quote opens, an authorization value, one behind
/// a blank outside ASCII, a quoted name, a literal in a call and a block. Each
/// keeps the masking it has
/// where the value ends on its first line.
#[test]
fn a_later_value_on_the_closing_line_keeps_its_masking() {
    let texts = [
        (
            "dq opener",
            format!("password=\"{FIRST}\nTOKEN=\" {TAIL}\"\necho ok"),
        ),
        (
            "sq opener",
            format!("password='{FIRST}\nTOKEN=' {TAIL}'\necho ok"),
        ),
        (
            "esc opener",
            format!("password=\\\"{FIRST}\nTOKEN=\\\" {TAIL}\\\"\necho ok"),
        ),
        (
            "sq header",
            format!("password='{FIRST}\nAuthorization: abc'{TAIL}\necho ok"),
        ),
        (
            "dq header",
            format!("password=\"{FIRST}\nAuthorization: abc\"{TAIL}\necho ok"),
        ),
        (
            "nbsp dq",
            format!("password=\"{FIRST}\nTOKEN=\u{a0}'ab\"{TAIL}'\necho ok"),
        ),
        (
            "nbsp sq",
            format!("password='{FIRST}\nTOKEN=\u{a0}\"ab'{TAIL}\"\necho ok"),
        ),
        (
            "quoted name",
            format!("password=\"{FIRST}\nfoo\"token\": \"{TAIL}\"\necho ok"),
        ),
        (
            "literal",
            format!("password=\"{FIRST}\nTOKEN=SecretStr('ab\"{TAIL}')\necho ok"),
        ),
        (
            "block",
            format!("password=\"{FIRST}\nTOKEN: |\n  foo\"{TAIL}\necho ok"),
        ),
        (
            "escaped nbsp",
            format!("password=\\\"{FIRST}\nTOKEN=\u{a0}'ab\\\"{TAIL}'\necho ok"),
        ),
    ];
    assert_eq!(shown(&texts, &[TAIL], &[]), Vec::<String>::new());
}

/// Apostrophes after a value that does not close on its line cost work in
/// proportion to the line, also in session text past the input bound.
#[test]
fn apostrophes_after_an_open_value_cost_linear_work() {
    use super::super::{open_value_end, redact_multiline_full};
    use crate::least_time::least_time;
    use std::time::{Duration, Instant};
    let text = |pairs: usize| format!("password=\"a\n{}\"", " '".repeat(pairs));
    let escaped = |pairs: usize| format!("password=\"a\n{}\"", "\\'".repeat(pairs));
    let time = |pairs: usize| {
        let text = text(pairs);
        let started = Instant::now();
        assert_eq!(open_value_end(&text, 9), Some(text.len()));
        started.elapsed()
    };
    let session = |pairs: usize| {
        let text = text(pairs);
        let started = Instant::now();
        let _ = redact_multiline_full(&text);
        started.elapsed()
    };
    // Eight times the text.
    let assert_linear = |time: &dyn Fn(usize) -> Duration| {
        let small = time(4 * 1024);
        let limit = small * 16 + Duration::from_millis(50);
        let large = least_time(limit, || time(32 * 1024));
        assert!(large < limit, "{small:?} {large:?}");
    };
    assert_linear(&session);
    assert_linear(&time);
    let time = |pairs: usize| {
        let text = escaped(pairs);
        let started = Instant::now();
        assert_eq!(open_value_end(&text, 9), Some(text.len()));
        started.elapsed()
    };
    assert_linear(&time);
}

/// A value's closing quote behind a secret's name in it is not read as one
/// that opens: the command after it shows where the value holds no name.
#[test]
fn a_closing_quote_behind_a_name_in_the_value_keeps_the_command() {
    let pad = " ".repeat(4200);
    let with = format!("password=\"token=\"; printf {COMMAND} {pad}");
    let without = format!("password=\"value\"; printf {COMMAND} {pad}");
    let shown = fields_showing(&with, COMMAND);
    assert!(!shown.is_empty());
    assert_eq!(shown, fields_showing(&without, COMMAND));
}

/// Later declarations that the last pass reads (rule 6), in quotes of the
/// other kind than the value's: a subscript, a string type, a type after a
/// colon, `:=`, also in escaped quotes. A closing quote in one does not take
/// its start, so it stays masked as where the value ends on its first line.
#[test]
fn a_later_declaration_keeps_its_masking() {
    let families = [
        "os.environ[{q}TOKEN{q}] = {q}ab{c}{TAIL}{q}",
        "token string = {q}ab{c}{TAIL}{q}",
        "api_key: str = {q}ab{c}{TAIL}{q}",
        "api_key: Optional[str] = {q}ab{c}{TAIL}{q}",
        "const API_KEY: &str = {q}ab{c}{TAIL}{q};",
        "password := {q}ab{c}{TAIL}{q}",
        "os.environ[\\{q}TOKEN\\{q}] = \\{q}ab{c}{TAIL}\\{q}",
    ];
    let mut texts = Vec::new();
    for family in families {
        for (open, other) in [("\"", "'"), ("'", "\"")] {
            let line = family
                .replace("{q}", other)
                .replace("{c}", open)
                .replace("{TAIL}", TAIL);
            let text = format!("password={open}{FIRST}\n{line}\necho ok");
            texts.push((family, text));
        }
    }
    assert_eq!(shown(&texts, &[TAIL], &[]), Vec::<String>::new());
}

/// Escaped quotes of both kinds in turn after a value that does not close on
/// its line: a quoted key's search is done once for each kind, so the bytes it
/// reads grow with the text, in the search and in session text.
#[test]
fn escaped_quotes_of_both_kinds_cost_linear_work() {
    use super::super::{open_value_end, redact_multiline_full};
    use super::QUOTED_KEY_READS;
    let reads = |run: &dyn Fn()| {
        QUOTED_KEY_READS.with(|reads| reads.set(0));
        run();
        QUOTED_KEY_READS.with(std::cell::Cell::get)
    };
    for pairs in [1024, 8192] {
        let text = format!("password=\"a\n{}\"", "\\'\\\"".repeat(pairs));
        let search = reads(&|| assert_eq!(open_value_end(&text, 9), Some(text.len())));
        assert!(search <= 2 * text.len(), "{search}");
        let text = format!("password=\"a\n{}\"\necho ok", "\\'x\\\" ".repeat(pairs));
        let session = reads(&|| drop(redact_multiline_full(&text)));
        assert!(0 < session && session <= 2 * text.len(), "{session}");
    }
}
