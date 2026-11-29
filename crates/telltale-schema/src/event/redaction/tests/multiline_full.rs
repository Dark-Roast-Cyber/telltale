use super::*;

use super::super::{
    MAX_INPUT_BYTES, MAX_MULTILINE_INPUT_BYTES, collapse_intraline_whitespace,
    redact_multiline_full, redact_multiline_full_with_limits,
};

const SMALL_CHUNKS: [usize; 4] = [24, 41, 64, 97];

/// Constructs that cross a space but never a newline, written on one line
/// among ordinary words so that only a cut inside the line can split them.
const INTRALINE_CASES: &[&str] = &[
    "y y y y y Authorization: Bearer {M} {N} z z z; after words",
    "y y y y y authorization = token {M} {N} z z z z z",
    "y y y y y password = \"{M} {N} more words\" after words",
    "y y y y y token: \"{M} {N} runs to the end of the line",
    "y y y y y \"my secret key\": {M} after words",
    "y y y y y \"api token\" : \"{M} {N}\" after words",
    "y y y y y {\\\"password\\\": \\\"{M} {N} more\\\"} after words",
    "y y y y y C:\\Users\\Synthetic\\Private {M} {N} Notes.txt and more",
    "y y y y y \"C:\\Data\\Plans {M} {N} final\" after words",
    "y y y y y /srv/a {M}/{N} b/d after words",
    "y y y y y \\\\fileserver\\share {M}\\{N} x\\doc after",
    "y y y y y -----BEGIN RSA PRIVATE KEY----- {M} {N} -----END RSA PRIVATE KEY----- after",
    "y y y y y npm install {M} after words",
    "y y y y y Basic {M} after words",
    "y y y y y --password {M} after words",
    "y y y y y secret: | {M} {N} after words",
];

fn intraline_input(template: &str, case_index: usize, lead: usize) -> (String, Vec<String>) {
    let markers = (0..MARKER_FIELDS.len())
        .map(|field| synthetic_letters(16, (100 + case_index * 7 + field) as u64))
        .collect::<Vec<_>>();
    let mut construct = template.to_owned();
    for (field, marker) in MARKER_FIELDS.iter().zip(&markers) {
        construct = construct.replace(field, marker);
    }
    // One line: words before the construct shift it against the chunk
    // bounds, and words after it make the line longer than every chunk.
    let input = format!(
        "{}{} {construct} {}\n",
        "p".repeat(lead % 7),
        " w".repeat(lead),
        "v ".repeat(40)
    );
    (input, markers)
}

fn single_call(input: &str) -> String {
    let (single, _) =
        redact_multiline_full_with_limits(input, MAX_INPUT_BYTES, MAX_MULTILINE_INPUT_BYTES);
    single
}

/// Every marker one call hides stays hidden at every chunk size and shift.
fn assert_chunked_hides_what_one_call_hides(
    label: &str,
    input: &str,
    markers: &[String],
    expect_hidden: bool,
) {
    assert!(input.len() <= MAX_INPUT_BYTES);
    let single = single_call(input);
    for (field, marker) in MARKER_FIELDS.iter().zip(markers) {
        if !input.contains(marker.as_str()) {
            continue;
        }
        let hidden = !shows_marker_window(&single, marker);
        assert!(
            hidden || !expect_hidden,
            "{label} field {field}: one call does not hide it"
        );
        if !hidden {
            continue;
        }
        for chunk in SMALL_CHUNKS {
            let (chunked, _) =
                redact_multiline_full_with_limits(input, chunk, MAX_MULTILINE_INPUT_BYTES);
            assert!(
                !shows_marker_window(&chunked, marker),
                "{label}/{chunk} field {field}: chunked output shows it"
            );
        }
    }
}

#[test]
fn full_redaction_cuts_inside_a_line_never_show_what_one_call_hides() {
    for (case_index, template) in INTRALINE_CASES.iter().enumerate() {
        for lead in 0..48 {
            let (input, markers) = intraline_input(template, case_index, lead);
            assert_chunked_hides_what_one_call_hides(
                &format!("intraline case {case_index}/{lead}"),
                &input,
                &markers,
                true,
            );
        }
    }
}

#[test]
fn full_redaction_newline_and_flattened_span_cases_hide_what_one_call_hides() {
    for (case_index, case) in SPAN_CASES.iter().enumerate() {
        for lead in 0..SMALL_CHUNKS[SMALL_CHUNKS.len() - 1] {
            let (input, markers) = span_case_input(case, case_index, lead);
            assert_chunked_hides_what_one_call_hides(
                &format!("span case {case_index}/{lead}"),
                &input,
                &markers,
                case.hidden,
            );
            // The same construct with its line breaks turned into spaces,
            // so the cuts that split it fall inside one line.
            let flat = input.replace('\n', " ");
            assert_chunked_hides_what_one_call_hides(
                &format!("flat span case {case_index}/{lead}"),
                &flat,
                &markers,
                false,
            );
        }
    }
}

/// Seeded fragments around secret keys, separators, quotes, escapes, paths
/// and the word patterns, joined by spaces: a differential check that a cut
/// inside a line never shows what one call over the line hides.
#[test]
fn full_redaction_random_lines_never_show_what_one_call_hides() {
    const FRAGMENTS: &[&str] = &[
        "password",
        "token",
        "api",
        "key",
        "secret",
        "auth",
        "Authorization:",
        "Bearer",
        "Basic",
        "=",
        ":",
        "\"",
        "'",
        "\\\"",
        "\\",
        ";",
        ",",
        "|",
        "{",
        "}",
        "--password",
        "C:\\Users\\",
        "C:\\Data\\",
        "/home/",
        "/srv/",
        "~/",
        "\\\\host\\share\\",
        "Notes.txt",
        "file",
        ".env",
        "-----BEGIN",
        "RSA",
        "PRIVATE",
        "KEY-----",
        "npm",
        "install",
        "base64",
        "--decode",
        "word",
        "words",
        "and",
        "the",
        "x",
        "https://example.invalid/a?token=",
        "%2F",
    ];
    let mut state = 0x5EED_u64;
    let mut next = |bound: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state % bound as u64).expect("bounded index")
    };
    for case in 0..1_500 {
        let markers = vec![
            synthetic_letters(16, 1_000 + case),
            synthetic_letters(16, 50_000 + case),
        ];
        let mut parts = Vec::new();
        for _ in 0..(20 + next(60)) {
            let roll = next(FRAGMENTS.len() + 4);
            let part = match roll.checked_sub(FRAGMENTS.len()) {
                Some(0) => markers[0].clone(),
                Some(1) => markers[1].clone(),
                Some(_) => format!("{}{}", FRAGMENTS[next(FRAGMENTS.len())], markers[0]),
                None => FRAGMENTS[roll].to_owned(),
            };
            parts.push(part);
            // Mostly spaces, sometimes nothing or a run of them.
            parts.push(match next(8) {
                0 => String::new(),
                1 => "   ".to_owned(),
                _ => " ".to_owned(),
            });
        }
        let input = parts.concat();
        assert_chunked_hides_what_one_call_hides(
            &format!("random case {case}"),
            &input,
            &markers,
            false,
        );
    }
}

#[test]
fn full_redaction_returns_long_ordinary_text_whole() {
    // Prose lines, and the same text as one JSON-escaped line, as a write
    // tool's arguments store a file body.
    let body: String = (0..2_000)
        .map(|index| {
            format!("let value_{index} = compute(item_{index}, {index}); // step {index}\n")
        })
        .collect();
    let escaped = format!(
        "{{\"file_name\":\"main.rs\",\"content\":\"{}\"}}",
        body.replace('\n', "\\n")
    );
    for (form, text) in [("lines", body.as_str()), ("one line", escaped.as_str())] {
        assert!(text.len() > 16 * MAX_INPUT_BYTES, "{form}: long enough");
        let (out, truncated) = redact_multiline_full(text);
        assert!(!truncated, "{form}: truncated");
        assert!(
            out == collapse_intraline_whitespace(text),
            "{form}: text changed"
        );
    }
}

#[test]
fn full_redaction_hides_secrets_planted_through_long_text_without_cutting_it() {
    let secret = synthetic_token("ghp_", 40, 21);
    let password = synthetic_letters(16, 22);
    let mut text = String::new();
    for index in 0..400 {
        text.push_str(&format!(
            "step {index} uses token {secret} and password = \"{password} more\" then continues; "
        ));
        if index % 50 == 49 {
            text.push('\n');
        }
    }
    assert!(text.len() > 8 * MAX_INPUT_BYTES);
    let (out, truncated) = redact_multiline_full(&text);
    assert!(!truncated, "truncated");
    assert!(!shows_marker_window(&out, &secret), "token window visible");
    assert!(
        !shows_marker_window(&out, &password),
        "password window visible"
    );
    assert_eq!(out.matches("step ").count(), 400, "every step kept");
}

#[test]
fn full_redaction_keeps_line_breaks_and_normalizes_crlf() {
    let (out, truncated) = redact_multiline_full("line   one\t\there\r\nline   two\rthree\r\n");
    assert_eq!(out, "line one here\nline two\nthree\n");
    assert!(!truncated);
    let long: String = "crlf  line\r\n".repeat(2_000);
    let (out, truncated) = redact_multiline_full(&long);
    assert!(!truncated && !out.contains('\r'));
    assert_eq!(out.matches("crlf line\n").count(), 2_000);
}

#[test]
fn full_redaction_fails_closed_and_marks_what_it_withholds() {
    // An unbroken secret longer than a chunk: no cut is safe, nothing of it
    // is shown, and the record says so.
    let secret = synthetic_letters(10_000, 31);
    let (out, truncated) = redact_multiline_full(&format!("intro words api_key={secret} tail"));
    assert!(truncated);
    assert!(out.ends_with("[truncated]"), "unmarked cut");
    assert!(!shows_marker_window(&out, &secret), "secret window visible");
    let (out, truncated) = redact_multiline_full(&secret);
    assert!(truncated && out == "[truncated]", "withheld whole");
    // Past the input bound.
    let (out, truncated) = redact_multiline_full_with_limits(
        &"ordinary words here\n".repeat(100),
        MAX_INPUT_BYTES,
        200,
    );
    assert!(truncated && out.ends_with("[truncated]") && out.len() < 300);
}

#[test]
fn intraline_cut_guards_refuse_what_their_passes_read_across() {
    use super::super::MultilineSource;

    // (case, text before the cut, text after it, safe to cut)
    let cases = [
        ("plain", "ordinary words", "AbCdEfGh more", true),
        ("json plain", "{\"command\":\"echo", "AbCdEfGh\"}", true),
        (
            "authorization",
            "Authorization: Bearer x",
            "AbCdEfGh;",
            false,
        ),
        ("quoted value", "password = \"x", "AbCdEfGh\"", false),
        ("unclosed quote", "token: \"x", "AbCdEfGh", false),
        ("quoted key", "\"my secret", "key\": AbCdEfGh", false),
        (
            "escaped quote",
            "{\\\"password\\\": \\\"x",
            "AbCdEfGh\\\"}",
            false,
        ),
        (
            "spaced file",
            "C:\\Users\\Synthetic\\Private",
            "Notes.txt",
            false,
        ),
        ("posix dir", "/srv/a", "b/AbCdEfGh", false),
        ("path stopped", "/srv/a;", "AbCdEfGh", true),
        ("key", "password", "AbCdEfGh", false),
        ("separator", "password =", "AbCdEfGh", false),
        ("bearer", "Bearer", "AbCdEfGh", false),
        ("label", "api", "key AbCdEfGh", false),
        ("manager", "npm install", "AbCdEfGh", false),
        ("armor", "-----BEGIN RSA", "PRIVATE KEY-----", false),
        ("escape next", "ordinary", "\\x41bCdEfGh", false),
    ];
    for (case, left, right, safe) in cases {
        // Filler fills the window so the space before `right` is the only
        // cut inside it.
        let text = format!("{left} {right} {}", "z".repeat(64));
        let mut source = MultilineSource::new(&text, left.len() + 2);
        source.intraline = true;
        let window = left.len() + 2;
        let cut = source.intraline_cut(0, window);
        assert_eq!(cut.is_some(), safe, "case {case}");
    }
}

/// A quoted key with spaces whose closing quote lies far past the chunk:
/// a cut inside the key must not separate the value from its key.
#[test]
fn long_quoted_keys_keep_their_values_hidden() {
    let marker = synthetic_letters(16, 7);
    let small = [
        format!(
            "\"start{} my password\": {marker} after words\n",
            " w".repeat(40)
        ),
        format!(
            "{{\\\"start{} my_password\\\": \\\"{marker}\\\"}} after\n",
            " w".repeat(40)
        ),
    ];
    for (case, input) in small.iter().enumerate() {
        let single = single_call(input);
        assert!(
            !shows_marker_window(&single, &marker),
            "case {case}: one call"
        );
        for chunk in SMALL_CHUNKS {
            let (chunked, _) =
                redact_multiline_full_with_limits(input, chunk, MAX_MULTILINE_INPUT_BYTES);
            assert!(
                !shows_marker_window(&chunked, &marker),
                "case {case}/{chunk} field value: shown"
            );
        }
    }
    let production = [
        format!(
            "\"{}the admin password\": {marker} after words",
            "lorem ".repeat(1500)
        ),
        format!(
            "{{\\\"{}admin_password\\\": \\\"{marker}\\\"}} after",
            "lorem ".repeat(1500)
        ),
    ];
    for (case, input) in production.iter().enumerate() {
        assert!(
            !shows_marker_window(&single_call(input), &marker),
            "case {case}: one call"
        );
        let (out, _) = redact_multiline_full(input);
        assert!(
            !shows_marker_window(&out, &marker),
            "production case {case} field value: shown"
        );
    }
}

/// Constructs at production chunk size, shifted across the first chunk
/// bound and followed by more text than one chunk, against one call over
/// the whole text.
#[test]
fn production_chunks_never_show_what_one_call_hides() {
    let long_key = "lorem ".repeat(700);
    let cases = [
        format!("\"{long_key}the admin password\": {{M}} after words"),
        format!("{{\\\"{long_key}admin_password\\\": \\\"{{M}} {{N}}\\\"}} after"),
        format!("'{long_key} secret token' = '{{M}} {{N}}' after"),
        "config:\n  db_password: {M}\n  secret: |\n    {N} words\n    more\nnext: plain".to_owned(),
        "{\"note\": \"plain words here\", \"api_key\": \"{M} {N}\", \"after\": 1}".to_owned(),
        "copy C:\\Users\\Synthetic\\Private {M} {N} Notes.txt then more".to_owned(),
        "open \"C:\\Data\\Plans {M} {N} final\" then more".to_owned(),
        "curl -H Authorization: Bearer {M} {N} more words; after".to_owned(),
        "send authorization = {M} {N} then the line goes on".to_owned(),
    ];
    let tail = "tail words go on ".repeat(300);
    for (case_index, template) in cases.iter().enumerate() {
        let markers = [
            synthetic_letters(16, 900 + case_index as u64),
            synthetic_letters(16, 950 + case_index as u64),
        ];
        let construct = template
            .replace("{M}", &markers[0])
            .replace("{N}", &markers[1]);
        for shift in 0..48 {
            // Starts from about 3,600 bytes in, so some cut falls inside.
            let lead = "fill ".repeat(720 + shift * 4);
            let input = format!("{lead}{construct} {tail}");
            let (single, _) =
                redact_multiline_full_with_limits(&input, input.len(), MAX_MULTILINE_INPUT_BYTES);
            let (full, _) = redact_multiline_full(&input);
            for (field, marker) in MARKER_FIELDS.iter().zip(&markers) {
                if !template.contains(field) {
                    continue;
                }
                assert!(
                    !shows_marker_window(&single, marker),
                    "case {case_index}/{shift} field {field}: one call shows it"
                );
                assert!(
                    !shows_marker_window(&full, marker),
                    "case {case_index}/{shift} field {field}: chunked output shows it"
                );
            }
        }
    }
}

/// The second check behind the cut guards: a cut whose two chunks redact
/// differently together than apart withholds from the first of them.
#[test]
fn unequal_cuts_withhold_from_the_first_chunk_of_the_pair() {
    use super::super::{Piece, first_unequal_cut, redact_multiline_chunk};

    let pieces_for = |source: &str, cut: usize, resume: usize| {
        let mut body = String::from("lead words\n");
        let first = body.len();
        body.push_str(&redact_multiline_chunk(&source[..cut]));
        let first_end = body.len();
        body.push(' ');
        let second = body.len();
        body.push_str(&redact_multiline_chunk(&source[resume..]));
        let pieces = [
            Piece {
                source: 0..cut,
                body: first..first_end,
            },
            Piece {
                source: resume..source.len(),
                body: second..body.len(),
            },
        ];
        (body, pieces, first)
    };
    // A cut a guard should have refused: the token after `Bearer` shows.
    let token = synthetic_letters(16, 61);
    let source = format!("send Bearer {token} now");
    let cut = "send Bearer".len();
    let (body, pieces, first) = pieces_for(&source, cut, cut + 1);
    assert!(
        shows_marker_window(&body, &token),
        "the bad cut shows the token"
    );
    assert_eq!(first_unequal_cut(&source, &body, &pieces), Some(first));
    // A safe cut passes.
    let source = "ordinary words here and more words".to_owned();
    let (body, pieces, _) = pieces_for(&source, 14, 15);
    assert_eq!(first_unequal_cut(&source, &body, &pieces), None);
}
