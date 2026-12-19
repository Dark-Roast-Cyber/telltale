//! Where a quoted value that closes on a later line hides text that is no
//! part of it, and where it fails to close: which later quote ends it.

use super::super::redact_sensitive_text;
use super::multiline_quotes::{FIRST, SECOND, fields_showing};

/// Command lines after an opening that nothing closes on its line, with
/// `closer` on the line after them.
fn after_commands(opening: &str, closer: &str) -> String {
    let lines = (0..7)
        .map(|at| format!("make target{at} && echo built\n"))
        .collect::<String>();
    format!("{opening}\n{lines}{closer}")
}

/// Of the seven command lines, how many no field shows, and how many
/// Event 3 evidence does not show.
fn hidden(text: &str) -> (usize, usize) {
    let mut everywhere = 0;
    let mut in_evidence = 0;
    for at in 0..7 {
        let fields = fields_showing(text, &format!("target{at}"));
        everywhere += usize::from(fields.is_empty());
        in_evidence += usize::from(!fields.contains(&"Evidence"));
    }
    (everywhere, in_evidence)
}

/// Per later quote: the command lines of seven it hides from every field,
/// and from evidence.
const LATER_QUOTES: &str = "
it's | 7 | 7
don't | 7 | 7
a\"b | 7 | 7
5\" blank | 7 | 7
5\" letter | 7 | 7
escaped \\\" | 7 | 7
quote, blank | 7 | 7
quote at line end | 7 | 7
it's then ' | 7 | 7
opens \"quoted\" | 0 | 0
don't, then ' | 2 of 5 | 2 inside the shell's string
";

#[test]
fn a_later_quote_hides_the_command_lines_before_it() {
    let mut rows = [
        ("it's", "token='x", "echo it's done"),
        ("don't", "token='x", "printf don't stop"),
        ("a\"b", "password=\"x", "echo a\"b done"),
        ("5\" blank", "password=\"x", "echo 5\" done"),
        ("5\" letter", "password=\"x", "echo 5\"x done"),
        ("escaped \\\"", "\\\"password\\\": \\\"x", "end\\\" done"),
        ("quote, blank", "password=\"x", "echo \" done"),
        ("quote at line end", "password=\"x", "echo done\""),
        ("it's then '", "token='x", "echo it's\necho ok' done"),
        ("opens \"quoted\"", "password=\"x", "echo \"quoted\" done"),
    ]
    .map(|(name, opening, closer)| {
        let (everywhere, evidence) = hidden(&after_commands(opening, closer));
        format!("{name} | {everywhere} | {evidence}")
    })
    .to_vec();
    // A shell ends the single-quoted string at `don'`, so the three lines
    // after it run; a later quote within the bound can still end the value for
    // redaction. Of five lines, those no field shows and those before `don't`.
    let lines = |range: std::ops::Range<usize>| {
        range
            .map(|at| format!("make target{at} && echo built\n"))
            .collect::<String>()
    };
    let text = format!(
        "token='x\n{}echo don't\n{}echo ok' done",
        lines(0..2),
        lines(2..5)
    );
    let hidden = (0..5)
        .filter(|at| fields_showing(&text, &format!("target{at}")).is_empty())
        .count();
    rows.push(format!(
        "don't, then ' | {hidden} of 5 | 2 inside the shell's string"
    ));
    let table = rows.join("\n");
    assert_eq!(table, LATER_QUOTES.trim(), "\n{table}\n");
}

/// Per completed value: whether no field shows its second line.
const COMPLETED: &str = "
ends abc\"def | true
ends 5\"x | true
ends \".strip() | true
ends \"+x | true
ends \"/x | true
ends \"#c | true
ends \") | true
ends \"; | true
ends \"'b' | true
ends \" at the end | true
holds it's | false
holds a\"b | false
";

#[test]
fn completed_values_close_where_their_quote_does() {
    let rows = [
        (
            "ends abc\"def",
            format!("password=\"{FIRST}\nabc{SECOND}\"def"),
        ),
        ("ends 5\"x", format!("password=\"{FIRST}\n{SECOND}5\"x")),
        (
            "ends \".strip()",
            format!("password=\"{FIRST}\n{SECOND}\".strip()"),
        ),
        ("ends \"+x", format!("password=\"{FIRST}\n{SECOND}\"+x")),
        ("ends \"/x", format!("password=\"{FIRST}\n{SECOND}\"/x")),
        ("ends \"#c", format!("password=\"{FIRST}\n{SECOND}\"#c")),
        ("ends \")", format!("password=\"{FIRST}\n{SECOND}\")")),
        ("ends \";", format!("password=\"{FIRST}\n{SECOND}\";")),
        ("ends \"'b'", format!("token=\"{FIRST}\n{SECOND}\"'b'")),
        (
            "ends \" at the end",
            format!("password=\"{FIRST}\n{SECOND}\""),
        ),
        ("holds it's", format!("token='{FIRST}\nit's {SECOND}'")),
        ("holds a\"b", format!("password=\"{FIRST}\na\"b {SECOND}\"")),
    ]
    .map(|(name, text)| format!("{name} | {}", fields_showing(&text, SECOND).is_empty()));
    let table = rows.join("\n");
    assert_eq!(table, COMPLETED.trim(), "\n{table}\n");
}

/// The input of `cover::a_second_redaction_shows_nothing_more_than_the_passes_do`
/// on two lines, and on one: the closed value takes its line break, so the
/// declaration's quote that nothing closes reads to the end of the line in
/// both, and `curl x` goes behind its marker as in the one-line text.
#[test]
fn a_closed_value_reads_its_line_as_the_one_line_text_does() {
    let two_lines = "echo password: str = \"x; export TOKEN='FAKEone\nFAKEtwo'; curl x";
    let one_line = "echo password: str = \"x; export TOKEN='FAKEone FAKEtwo'; curl x";
    let shown = "echo password: [redacted-secret] = [redacted-secret]";
    assert_eq!(redact_sensitive_text(one_line), shown);
    assert_eq!(redact_sensitive_text(two_lines), shown);
}
