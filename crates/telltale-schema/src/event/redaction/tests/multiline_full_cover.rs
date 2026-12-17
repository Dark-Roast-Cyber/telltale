//! The last step of redaction over full session text: what it masks where the
//! text is cut or its redacted form is longer than a reading keeps, and what it
//! then leaves whole.

use super::super::{
    MAX_INPUT_BYTES, MAX_MULTILINE_INPUT_BYTES, redact_multiline_full,
    redact_multiline_full_with_limits,
};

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

/// The source text is within the bound, and the reading of its redacted text
/// backs off to the `/` inside a Bearer value. Eight letters before the `/` still
/// read as a value and are masked. Seven do not, nor do seven and a `-`, and they
/// stay readable.
#[test]
fn full_redaction_masks_what_a_cut_leaves_of_a_bearer_value_where_it_reads_as_one() {
    let words = "word ".repeat(8);
    for (value, expected) in [
        (
            "abcdefgh/ijklmnop",
            "export TOKEN=[redacted-secret]\n令牌[redacted-secret] [truncated]",
        ),
        (
            "abcdefg/hijklmnop",
            "export TOKEN=[redacted-secret]\n令牌Bearer abcdefg [truncated]",
        ),
        (
            "abcdefg-/hijklmnop",
            "export TOKEN=[redacted-secret]\n令牌Bearer abcdefg- [truncated]",
        ),
    ] {
        let input = format!("export TOKEN=x\n令牌Bearer {value} {words}");
        let (out, truncated) =
            redact_multiline_full_with_limits(&input, MAX_INPUT_BYTES, input.len());
        assert_eq!(out, expected, "{value}");
        assert!(truncated, "{value}");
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
