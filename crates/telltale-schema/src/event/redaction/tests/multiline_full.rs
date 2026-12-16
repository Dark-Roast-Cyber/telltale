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
    "y y y y y password: Optional[str] = \"{M} {N} more words\" after words",
    "y y y y y api_key: str = {M} after words",
    "y y y y y var password string = \"{M} {N} more words\" after words",
    "y y y y y password?: string = \"{M} {N} more words\" after words",
    "y y y y y password: str = \"\"\"a \"b\" {M} {N} more words\"\"\" after words",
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

/// A token beside a letter of another script is masked in session text redacted in
/// one call or in chunks, also where the input was cut at its bound, and the cut
/// stays marked. The value is longer than its marker, so the redacted text is
/// shorter than the input, and its reading at the bound takes it whole. Redacted
/// text longer than the bound is in the tests below.
#[test]
fn full_redaction_masks_a_token_beside_another_script_in_cut_text() {
    let token = concat!("hf_", "SyntheticFixtureTokenBodyValue");
    let value = "v".repeat(40);
    let input = format!(
        "说明：令牌{token}。\nexport TOKEN={value}\n{}",
        "word ".repeat(30)
    );
    let whole = format!(
        "说明：令牌[redacted-secret]。\nexport TOKEN=[redacted-secret]\n{}",
        "word ".repeat(30).trim_end()
    );
    let cut =
        "说明：令牌[redacted-secret]。\nexport TOKEN=[redacted-secret]\nword word [truncated]";
    for (chunk, input_limit, expected, truncated) in [
        (
            MAX_INPUT_BYTES,
            MAX_MULTILINE_INPUT_BYTES,
            whole.as_str(),
            false,
        ),
        (64, MAX_MULTILINE_INPUT_BYTES, whole.as_str(), false),
        (MAX_INPUT_BYTES, 120, cut, true),
        (64, 120, cut, true),
    ] {
        let (out, was_cut) = redact_multiline_full_with_limits(&input, chunk, input_limit);
        assert_eq!(out, expected, "{chunk} {input_limit}");
        assert_eq!(was_cut, truncated, "{chunk} {input_limit}");
    }
}

/// The head of the texts below: a token beside a letter of another script, which
/// the passes leave readable, and a short value they mask with a longer marker.
fn beside_script_head(declaration: &str) -> String {
    let token = concat!("hf_", "SyntheticFixtureTokenBodyValue");
    format!("说明：令牌{token}。\n{declaration}\n")
}

/// The passes mask `x` with a longer marker, so the redacted text is longer than
/// the input bound, which the input passes in the first two cases and not in the
/// last. A reading at the bound cuts it again. The token is masked in that cut
/// text, which ends in the truncation suffix and reports the cut, also where the
/// input itself was within the bound.
#[test]
fn full_redaction_masks_a_token_beside_another_script_where_redaction_outgrows_the_bound() {
    let head = beside_script_head("export TOKEN=x");
    let cut_input = format!("{head}{}", "word ".repeat(30));
    let uncut_input = format!("{head}word word word");
    assert_eq!(uncut_input.len(), 81);
    for (input, input_limit, expected) in [
        (
            cut_input.as_str(),
            100,
            "说明：令牌[redacted-secret]。\nexport TOKEN=[redacted-secret]\nword word word [truncated]",
        ),
        // The reading's cut falls inside the marker over `x`.
        (
            cut_input.as_str(),
            80,
            "说明：令牌[redacted-secret]。\nexport [truncated]",
        ),
        (
            uncut_input.as_str(),
            82,
            "说明：令牌[redacted-secret]。\nexport [truncated]",
        ),
    ] {
        for chunk in [MAX_INPUT_BYTES, 64] {
            let (out, truncated) = redact_multiline_full_with_limits(input, chunk, input_limit);
            assert_eq!(out, expected, "{input_limit} {chunk}");
            assert!(truncated, "{input_limit} {chunk}");
        }
    }
}

/// The same where the redacted text is within the input bound, but one of its
/// lines is longer than a chunk and has nowhere safe to cut, while the line it was
/// made from fits one: the reading fails closed at that line.
#[test]
fn full_redaction_masks_a_token_beside_another_script_where_redaction_outgrows_a_chunk() {
    let input = beside_script_head("export TOKEN=x;TOKEN=x;TOKEN=x");
    let (out, truncated) = redact_multiline_full_with_limits(&input, 64, MAX_MULTILINE_INPUT_BYTES);
    assert_eq!(out, "说明：令牌[redacted-secret]。\nexport [truncated]");
    assert!(truncated);
}

/// The reading at the bound backs off to the first `/` unless a `;` ends the
/// path. Only where the `//` stays would the rest read a value behind the marker.
#[test]
fn full_redaction_leaves_a_token_readable_only_where_the_cut_keeps_the_slashes_behind_it() {
    let token = concat!("hf_", "SyntheticFixtureTokenBodyValue");
    let words = "word ".repeat(8);
    let whole = format!(
        "export TOKEN=[redacted-secret]\n令牌{token}//example.com/x; {}",
        words.trim_end()
    );
    for (stop, expected, cut) in [
        (
            "",
            "export TOKEN=[redacted-secret]\n令牌[redacted-secret] [truncated]",
            true,
        ),
        (";", whole.as_str(), false),
    ] {
        let input = format!("export TOKEN=x\n令牌{token}//example.com/x{stop} {words}");
        let (out, truncated) =
            redact_multiline_full_with_limits(&input, MAX_INPUT_BYTES, input.len());
        assert!(out == expected, "path stop {stop:?}");
        assert_eq!(truncated, cut, "path stop {stop:?}");
    }
}

/// A cut text is read again before a token beside a letter of another script is
/// masked in it. The redacted text passes the input bound by a byte, and its
/// reading leaves out the marker the bound falls in, then covers that value again.
/// The cut text is longer than what that reading read, and its own reading fails
/// closed at a chunk inside the URL, right after the token and before the `//`
/// behind it. Masked before that reading, the marker would have the `//` behind it,
/// and the text would stay as it was, with both tokens readable.
#[test]
fn full_redaction_reads_a_cut_text_again_before_masking_a_token_beside_another_script() {
    let token = concat!("hf_", "SyntheticFixtureTokenBodyValue");
    let key = concat!("AKIA", "SYNTHETIC0FIXTURE");
    let input = format!(
        "password=x\n令Bearer abcdefghijklmnop\napi_key: x\nexport\n--token x word :token: x\n\
         令{token}//example.com/x 。{key}令 token: x\n"
    );
    let (out, truncated) = redact_multiline_full_with_limits(&input, 96, 245);
    assert_eq!(
        out,
        "password=[redacted-secret]\n令[redacted-secret]\napi_key: [redacted-secret]\nexport\n\
         --token [redacted-secret] word :token: [redacted-secret]\n令[redacted-secret] [truncated]"
    );
    assert!(truncated);
}

/// Where the last step covers a value in such a text, it reads the covered text
/// again until it settles, and so takes the reading's cut: the token is masked in
/// that.
#[test]
fn full_redaction_cuts_text_over_the_bound_where_a_value_is_covered() {
    let input = format!(
        "{}{}",
        beside_script_head("password: str = \"FAKEvalue\""),
        "word ".repeat(30)
    );
    let expected = "说明：令牌[redacted-secret]。\npassword: [redacted-secret] = \
                    \"[redacted-secret]\"\nword word word [truncated]";
    for chunk in [MAX_INPUT_BYTES, 64] {
        let (out, truncated) = redact_multiline_full_with_limits(&input, chunk, 120);
        assert_eq!(out, expected, "{chunk}");
        assert!(truncated, "{chunk}");
    }
}

/// Text that redaction makes longer than the input bound, with no token beside a
/// letter of another script, is returned whole and not reported cut.
#[test]
fn full_redaction_returns_text_redaction_outgrows_whole_without_such_a_token() {
    let input = "export TOKEN=x\nword word word";
    let expected = "export TOKEN=[redacted-secret]\nword word word";
    assert!(expected.len() > input.len() + 1);
    for chunk in [MAX_INPUT_BYTES, 64] {
        let (out, truncated) = redact_multiline_full_with_limits(input, chunk, input.len() + 1);
        assert_eq!(out, expected, "{chunk}");
        assert!(!truncated, "{chunk}");
    }
}

/// The markers over the short values take the line past 4 KiB without a safe
/// cut. The reading for the token withholds that line and everything after it,
/// even where that leaves nothing of the record.
#[test]
fn full_redaction_withholds_from_the_line_with_the_token_where_it_outgrows_a_chunk() {
    let token = concat!("hf_", "SyntheticFixtureTokenBodyValue");
    let line = format!("令牌{token}。{}", "key=x;".repeat(187));
    let middle = format!("first line\nsecond line\n{line}\nthird line\nfourth line");
    for (input, expected) in [
        (&line, "[truncated]"),
        (&middle, "first line\nsecond line [truncated]"),
    ] {
        let (out, truncated) = redact_multiline_full(input);
        assert!(out == expected, "expected {expected}");
        assert!(truncated, "expected {expected}");
    }
}

/// Covering a typed value takes the same cut, without a token beside another
/// script anywhere in the record.
#[test]
fn full_redaction_withholds_from_a_line_that_outgrows_a_chunk_where_a_value_is_covered() {
    let input = format!(
        "password: str = \"FAKEvalue\"\n{}\nthird line\nfourth line",
        "key=x;".repeat(190)
    );
    let (out, truncated) = redact_multiline_full(&input);
    assert_eq!(
        out,
        "password: [redacted-secret] = \"[redacted-secret]\" [truncated]"
    );
    assert!(truncated);
}

/// With nothing left to cover, no reading cuts the line the markers made
/// longer than a chunk.
#[test]
fn full_redaction_keeps_a_line_that_outgrows_a_chunk_with_nothing_left_to_cover() {
    let (out, truncated) = redact_multiline_full(&"key=x;".repeat(187));
    assert_eq!(out, "key=[redacted-secret];".repeat(187));
    assert!(!truncated);
}

/// The same at the production input bound, with eight short values: the input
/// passes the bound, or stays 40 bytes under it while its redacted text does not.
/// What is left is the start of the redacted text with the token masked, cut near
/// the bound and marked.
#[test]
fn full_redaction_masks_a_token_beside_another_script_at_the_input_bound() {
    let head = beside_script_head("export TOKEN=x\n".repeat(8).trim_end());
    let masked_head = format!(
        "说明：令牌[redacted-secret]。\n{}",
        "export TOKEN=[redacted-secret]\n".repeat(8)
    );
    let line = "ordinary filler line of plain words\n";
    for target in [
        MAX_MULTILINE_INPUT_BYTES + 1_000,
        MAX_MULTILINE_INPUT_BYTES - 40,
    ] {
        let mut input = head.clone();
        while input.len() + line.len() <= target {
            input.push_str(line);
        }
        input.push_str(&"y".repeat(target - input.len()));
        assert_eq!(input.len(), target);
        let masked = format!("{masked_head}{}", &input[head.len()..]);
        let (out, truncated) = redact_multiline_full(&input);
        assert!(truncated, "{target}");
        let kept = out.strip_suffix(" [truncated]").expect("a marked cut");
        assert!(
            masked.starts_with(kept),
            "{target}: not the masked text's start"
        );
        assert!(kept.starts_with(&masked_head), "{target}");
        assert!(
            (MAX_MULTILINE_INPUT_BYTES - line.len()..=MAX_MULTILINE_INPUT_BYTES)
                .contains(&kept.len()),
            "{target}: cut at {}",
            kept.len()
        );
    }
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
                once: body[first..first_end].to_owned(),
            },
            Piece {
                source: resume..source.len(),
                body: second..body.len(),
                once: body[second..].to_owned(),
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

/// The reviewer's case: a long quoted key whose separator and value follow
/// on the next line, which the assignment scanner reads as one assignment.
#[test]
fn quoted_keys_with_the_separator_on_a_later_line_keep_their_values_hidden() {
    let marker = synthetic_letters(16, 7);
    let inputs = [
        format!(
            "\"start{} my password\"\n: {marker} after words\n",
            " w".repeat(60)
        ),
        format!(
            "\"start{} my password\":\n  {marker} after words\n",
            " w".repeat(60)
        ),
        format!(
            "{{\\\"start{} my_password\\\"\n: \\\"{marker}\\\"}} after\n",
            " w".repeat(60)
        ),
    ];
    for (case, input) in inputs.iter().enumerate() {
        let (single, _) =
            redact_multiline_full_with_limits(input, input.len(), MAX_MULTILINE_INPUT_BYTES);
        assert!(
            !shows_marker_window(&single, &marker),
            "case {case}: one call"
        );
        for chunk in SMALL_CHUNKS {
            let (chunked, _) =
                redact_multiline_full_with_limits(input, chunk, MAX_MULTILINE_INPUT_BYTES);
            assert!(
                !shows_marker_window(&chunked, &marker),
                "case {case}/{chunk}: chunked output shows it\n{chunked}"
            );
        }
    }
}

/// Key forms the assignment scanner accepts; `{K}` is filler inside a key.
const GRAMMAR_KEYS: &[&str] = &[
    "db_password",
    "--password",
    "\"{K}my password\"",
    "'{K}secret token'",
    "\\\"{K}api_key\\\"",
    "\\'{K}access token\\'",
    "Authorization",
    "\"Authorization\"",
    "\\x22{K}db password\\x22",
    "\\\\\\\"{K}secret token\\\\\\\"",
];
/// Whitespace the scanner skips between a key and its separator, and
/// between the separator and the value; newlines, Unicode whitespace and
/// escapes included.
const GRAMMAR_GAPS: &[&str] = &[
    "",
    " ",
    "\n",
    " \n\t",
    "\n\n",
    "\r\n  ",
    "\\x20",
    "\n\\u0020",
    "\n\\x20\n",
    "\u{a0}",
    "\u{2028}",
    " \u{3000}\n",
];
/// Separators; none is an assignment only after a flag and whitespace.
const GRAMMAR_SEPARATORS: &[&str] = &["=", ":", "\\x3d", "\\u003a", ""];
/// Value forms, closed and unclosed; `{V}` is filler inside a value.
const GRAMMAR_VALUES: &[&str] = &[
    "{M}",
    "\"{M}{V} {N}\"",
    "'{M}{V} {N}'",
    "\\\"{M}{V} {N}\\\"",
    "|\n    {M}{V}\n    {N}",
    ">\n    {M}{V}\n    {N}",
    "Bearer {M}{V} {N}",
    "\\x22{M}{V} {N}\\x22",
    "\\\\\\\"{M}{V} {N}\\\\\\\"",
    "\"{M}{V} {N}",
    "\\\"{M}{V} {N}",
];

/// A tiny deterministic generator for the grammar differential.
struct Xorshift(u64);

impl Xorshift {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % bound as u64) as usize
    }
}

/// One planted assignment: `key gap separator gap value`, its key and value
/// filled to span up to four pieces of `chunk`, after a lead that moves it
/// across the chunk bounds, with a sentinel at the end of the text.
fn grammar_input(
    rng: &mut Xorshift,
    chunk: usize,
    parts: [usize; 5],
    markers: &[String; 2],
) -> String {
    let [key, before, separator, after, value] = parts;
    let filler = |rng: &mut Xorshift| " w".repeat(rng.below(chunk * 4 + 1) / 2);
    let key = GRAMMAR_KEYS[key].replace("{K}", &format!("{} ", filler(rng)));
    let value = GRAMMAR_VALUES[value]
        .replace("{V}", &filler(rng))
        .replace("{M}", &markers[0])
        .replace("{N}", &markers[1]);
    let lead = "fill ".repeat(rng.below(chunk * 2 + 1) / 5);
    let line_start = if rng.below(2) == 0 { "" } else { "\n" };
    format!(
        "{lead}{line_start}{key}{}{}{}{value} after words\ntail words go on{}\nzzend",
        GRAMMAR_GAPS[before],
        GRAMMAR_SEPARATORS[separator],
        GRAMMAR_GAPS[after],
        " tail".repeat(chunk / 5 + 1),
    )
}

/// Chunked output hides each marker one call over the whole text hides, and
/// marks any text it withholds.
fn assert_grammar_case(label: &str, input: &str, chunk: usize, markers: &[String; 2]) -> bool {
    let (single, _) =
        redact_multiline_full_with_limits(input, input.len(), MAX_MULTILINE_INPUT_BYTES);
    let hidden: Vec<&String> = markers
        .iter()
        .filter(|marker| input.contains(marker.as_str()) && !shows_marker_window(&single, marker))
        .collect();
    if hidden.is_empty() {
        return false;
    }
    let (chunked, truncated) =
        redact_multiline_full_with_limits(input, chunk, MAX_MULTILINE_INPUT_BYTES);
    for marker in hidden {
        assert!(
            !shows_marker_window(&chunked, marker),
            "{label}/{chunk}: chunked output shows {marker}\n{input:?}\n{chunked:?}"
        );
    }
    if !chunked.ends_with("zzend") {
        assert!(
            truncated && chunked.ends_with("[truncated]"),
            "{label}/{chunk}: withheld text is not marked\n{chunked:?}"
        );
    }
    true
}

/// Whether the scanner reads `key gap separator gap value` as one
/// assignment whose value one call hides.
fn grammar_accepts(key: usize, before: usize, separator: usize, value: usize) -> bool {
    let key = GRAMMAR_KEYS[key];
    let value = GRAMMAR_VALUES[value];
    // An authorization key's value is the rest of its line, `Bearer` and
    // all; no other key reads past `Bearer`, and it reads no block.
    let authorization = key.contains("Authorization");
    if (authorization && value.starts_with(['|', '>']))
        || (!authorization && value.starts_with("Bearer"))
    {
        return false;
    }
    // Without a separator only a flag followed by whitespace assigns.
    !GRAMMAR_SEPARATORS[separator].is_empty()
        || (key.starts_with("--") && !GRAMMAR_GAPS[before].is_empty())
}

/// A differential derived from the assignment scanner's grammar: every key
/// form, gap, separator and value form, at small chunk sizes with key and
/// value lengths up to four pieces and the construct moved across the
/// chunk bounds, then a seeded sample at production size.
#[test]
fn grammar_generated_assignments_stay_hidden_across_cuts() {
    let mut rng = Xorshift(0x5EED_C0DE);
    let markers = [synthetic_letters(16, 801), synthetic_letters(16, 802)];
    // Every gap in each place against every key, separator and value form,
    // with the other gap drawn from the seed.
    let mut cases = Vec::new();
    for key in 0..GRAMMAR_KEYS.len() {
        for separator in 0..GRAMMAR_SEPARATORS.len() {
            for value in 0..GRAMMAR_VALUES.len() {
                for gap in 0..GRAMMAR_GAPS.len() {
                    let other = rng.below(GRAMMAR_GAPS.len());
                    for [before, after] in [[gap, other], [other, gap]] {
                        if grammar_accepts(key, before, separator, value) {
                            cases.push([key, before, separator, after, value]);
                        }
                    }
                }
            }
        }
    }
    // Every pair of gaps before and after the separator against every key,
    // with an accepted separator and value drawn from the seed.
    for before in 0..GRAMMAR_GAPS.len() {
        for after in 0..GRAMMAR_GAPS.len() {
            for key in 0..GRAMMAR_KEYS.len() {
                let (separator, value) = loop {
                    let separator = rng.below(GRAMMAR_SEPARATORS.len());
                    let value = rng.below(GRAMMAR_VALUES.len());
                    if grammar_accepts(key, before, separator, value) {
                        break (separator, value);
                    }
                };
                cases.push([key, before, separator, after, value]);
            }
        }
    }
    let (mut checked, mut hidden) = (0, 0);
    for parts in &cases {
        let chunk = SMALL_CHUNKS[rng.below(SMALL_CHUNKS.len())];
        let input = grammar_input(&mut rng, chunk, *parts, &markers);
        checked += 1;
        hidden += usize::from(assert_grammar_case(
            &format!("{parts:?}"),
            &input,
            chunk,
            &markers,
        ));
    }
    for sample in 0..48 {
        let parts = cases[rng.below(cases.len())];
        let input = grammar_input(&mut rng, MAX_INPUT_BYTES, parts, &markers);
        checked += 1;
        hidden += usize::from(assert_grammar_case(
            &format!("production {sample} {parts:?}"),
            &input,
            MAX_INPUT_BYTES,
            &markers,
        ));
    }
    // Every generated case is an assignment one call hides, not stray text.
    assert_eq!(hidden, checked, "cases one call hides");
}
