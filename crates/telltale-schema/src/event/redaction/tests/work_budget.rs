use super::*;

#[test]
fn work_budget_non_escape_percent_avoids_encoded_candidate_scans() {
    for (text, expected) in [
        ("%", false),
        ("%2", false),
        ("%zz", false),
        ("%2g", false),
        ("%π", false),
        ("%00", true),
        ("%aF", true),
        ("%%20", true),
        ("%252f", true),
    ] {
        assert_eq!(super::super::has_percent_escape(text), expected);
    }
    let text = format!("needle {}%", "ordinary ".repeat(368));
    let mut visits = 0usize;
    PrivacySanitizer::try_sanitize(SanitizationContext::Evidence, &text, &mut |bytes| {
        visits += bytes;
        if visits > 1_000_000 {
            Err("work budget")
        } else {
            Ok(())
        }
    })
    .expect("a literal percent sign needs no encoded URL search");
    // Both helpers must reject the non-escape before their candidate loop,
    // including the path used while inspecting nested URL components.
    let punctuation = format!("{}%zz", ":".repeat(4_000));
    assert!(super::super::find_encoded_url_candidate(&punctuation, 0, &[]).is_none());
    let mut component_visits = 0;
    assert_eq!(
        super::super::decode_url_component_for_inspection(&punctuation, &mut |bytes| {
            component_visits += bytes;
            if component_visits > 100_000 {
                Err("component budget")
            } else {
                Ok(())
            }
        })
        .unwrap(),
        punctuation,
    );
    let encoded = "https%3a%2f%2fexample.invalid%2f%3ftoken%3dSYNTHETIC";
    assert!(super::super::find_encoded_url_candidate(encoded, 0, &[]).is_some());
    let mut reserved = false;
    assert!(
        PrivacySanitizer::try_sanitize(SanitizationContext::Evidence, encoded, &mut |bytes| {
            if bytes == encoded.len() * super::super::ENCODED_URL_READS_PER_BYTE {
                reserved = true;
                Err("encoded scan reservation")
            } else {
                Ok(())
            }
        },)
        .is_err()
    );
    assert!(reserved);
    let sanitized = PrivacySanitizer::sanitize(SanitizationContext::Evidence, encoded);
    assert!(!sanitized.contains("SYNTHETIC"));
    assert!(sanitized.len() <= 512);
}

/// What a scan for assignments is charged grows with the bytes it reads, and
/// both with the text, whatever its words, quotes and values look like: no text
/// reads more than it is charged for, and none exhausts a source's work by
/// being one long word.
#[test]
fn assignment_scans_read_what_they_are_charged_for() {
    use super::super::redact_literal_assignments;
    use super::ASSIGNMENT_READS;

    let fill = |unit: &str, bytes: usize| unit.repeat(bytes.div_ceil(unit.len()));
    // Eight unclosed values, each of which reads on over the same long line.
    let shared_line = |bytes: usize| {
        let lines = fill("key=\"\n", 8 * 6);
        let block = format!("{lines}{}\n\n\n\n\n\n\n\n\n", "x".repeat(400));
        fill(&block, bytes)
    };
    type Shape<'a> = (&'a str, &'a dyn Fn(usize) -> String);
    let shapes: [Shape; 16] = [
        ("words", &|bytes| fill("ordinary words ", bytes)),
        ("one word", &|bytes| "x".repeat(bytes)),
        ("a word of keys", &|bytes| {
            format!("{}token", fill("a-key-", bytes))
        }),
        ("mentions", &|bytes| {
            fill("the token and the password ", bytes)
        }),
        ("assignments", &|bytes| {
            fill("token=abc password=def ", bytes)
        }),
        ("one value", &|bytes| format!("token={}", "x".repeat(bytes))),
        ("a gap", &|bytes| format!("token{}x", " ".repeat(bytes))),
        ("gaps", &|bytes| fill("a-token  \t  ", bytes)),
        ("quotes", &|bytes| "\"".repeat(bytes)),
        ("escaped quotes", &|bytes| fill("\\'\\\"", bytes)),
        ("quoted keys", &|bytes| {
            fill("{\"name\":1,\"token\":\"abc\"},", bytes)
        }),
        ("open values", &|bytes| fill("token=\"\n", bytes)),
        ("open values of both kinds", &|bytes| {
            fill("token=\"\nkey='\n", bytes)
        }),
        ("open authorization", &|bytes| fill("auth: \"a\n", bytes)),
        ("blocks", &|bytes| fill("token: |\n  a\n  b\n", bytes)),
        ("a shared line", &shared_line),
    ];
    for (name, shape) in shapes {
        for bytes in [256, 1_024, 4_096] {
            let text = shape(bytes);
            ASSIGNMENT_READS.with(|reads| reads.set(0));
            let mut charged = 0usize;
            redact_literal_assignments(&text, true, &mut |bytes| {
                charged += bytes.max(1);
                Ok::<_, ()>(())
            })
            .unwrap();
            let read = ASSIGNMENT_READS.with(std::cell::Cell::get);
            assert!(
                read <= 2 * charged,
                "{name}: {read} read, {charged} charged"
            );
            assert!(charged <= 40 * text.len(), "{name}: {charged} charged");
        }
    }
}

/// What evaluation is charged to redact a text with one percent escape: in a
/// word, in a URL's query value, and at the end of a text of the input bound.
/// The encoded-URL search is charged in proportion to a text, not to its
/// square, which made the last one cost 67,490,040.
#[test]
fn a_text_with_one_escape_is_charged_a_pinned_amount() {
    let charged = |text: &str| {
        let mut total = 0usize;
        PrivacySanitizer::try_sanitize(SanitizationContext::Evidence, text, &mut |bytes| {
            total += bytes;
            Ok::<_, ()>(())
        })
        .unwrap();
        total
    };
    let long = format!("{}a%20b", "word ".repeat(818));
    assert_eq!(long.len(), 4_095);
    assert_eq!(
        [
            charged("see a%20b"),
            charged("https://example.invalid/?q=a%20b"),
            charged(&long),
        ],
        [1_873, 9_231, 850_520]
    );
}

/// Four times the text takes about four times the reading, not sixteen times,
/// whichever way each part of a long text could have the rest read again.
#[test]
fn encoded_url_search_reads_in_proportion_to_the_text() {
    let dashes = format!("%41glpat-{}", "-".repeat(40));
    let refused_cuts = format!(") word {}", "/a%20 ".repeat(50));
    for (start, parts, end) in [
        ("", vec!["."], "%20"),
        ("", vec!["a+b-"], "%3A%2F%20"),
        ("", vec![&dashes], ""),
        ("", vec!["%252541."], ""),
        ("", vec!["token:[redacted-secret];"], "%41"),
        // Many literal URLs before many starts, or before many candidates.
        ("", vec!["//h ", "-"], "%20"),
        ("", vec!["//h x%3A//h "], ""),
        // The same search in a part of a URL.
        ("https://h.example.invalid/?q=", vec!["%41."], ""),
        // One line, cut into many chunks, at the first space tried or not.
        ("", vec!["word a%20b "], ""),
        ("", vec![&refused_cuts], ""),
    ] {
        let steps = |bytes: usize| {
            let mut text = start.to_owned();
            for part in &parts {
                text.push_str(&part.repeat(bytes / parts.len() / part.len()));
            }
            text.push_str(end);
            let count = || super::super::URL_SEARCH_STEPS.with(std::cell::Cell::get);
            let before = count();
            super::super::redact_multiline_full(&text);
            count() - before
        };
        let (short, long) = (steps(15_000), steps(60_000));
        assert!(short > 15_000, "{parts:?}: {short}");
        assert!(long < 5 * short, "{parts:?}: {short}, then {long}");
        assert!(long < 50 * 60_000, "{parts:?}: {long}");
    }
}

/// One escape anywhere makes the search read a text. What stands away from it
/// is read once, not again for each number of decodings.
#[test]
fn encoded_url_search_reads_text_without_escapes_once() {
    for part in [":", "a:", "word ", "\"k\":\"v\","] {
        let text = format!("%41 {}", part.repeat(60_000 / part.len()));
        let count = || super::super::URL_SEARCH_STEPS.with(std::cell::Cell::get);
        let before = count();
        assert!(super::super::find_encoded_url_candidate(&text, 0, &[]).is_none());
        let steps = count() - before;
        assert!(steps < 4 * text.len(), "{part:?}: {steps}");
    }
}

/// The credentials after a scheme in the text the passes read are looked up once
/// for all the readings of what they leave, not again for each.
#[test]
fn the_credentials_after_a_scheme_are_looked_up_once() {
    let text = format!("token=x {}", "token Bearer ".repeat(2_000));
    let schemes = |text: &str| text.matches("Bearer").count();
    let read = |redact: &dyn Fn(&str)| {
        let count = || super::super::declared_values::SCHEMES_READ.with(std::cell::Cell::get);
        let before = count();
        redact(&text);
        count() - before
    };
    let evidence = read(&|text| {
        PrivacySanitizer::sanitize(SanitizationContext::Evidence, text);
    });
    let bounded = read(&|text| {
        super::super::redact_multiline_bounded(text, 4096);
    });
    let full = read(&|text| {
        super::super::redact_multiline_full(text);
    });
    let source = schemes(&text);
    assert!(evidence < 2 * schemes(&text[..4096]), "{evidence}");
    assert!(bounded < 2 * source, "{bounded}");
    assert!(full < 2 * source, "{full}");
}

#[test]
fn work_budget_percent_fast_path_preserves_synthetic_redaction_outputs() {
    use sha2::{Digest, Sha256};

    let suffixes = [
        "~",
        "%",
        "%z",
        "%zz",
        "%2g",
        "%20",
        "%25",
        "%252f",
        "%68%74%74%70%73%3a%2f%2fexample.invalid%2f%3ftoken%3dSYNTHETIC",
    ];
    let mut digest = Sha256::new();
    let mut cases = 0;
    for length in [0, 1, 16, 80, 368, 500] {
        for suffix in suffixes {
            for prefix in [
                "needle ",
                "token=SYNTHETIC ",
                "https://example.invalid/?token=SYNTHETIC ",
                "π ordinary ",
            ] {
                let input = format!("{prefix}{}{suffix}", "ordinary ".repeat(length));
                let output = PrivacySanitizer::sanitize(SanitizationContext::Evidence, &input);
                digest.update((output.len() as u64).to_le_bytes());
                digest.update(output.as_bytes());
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 216);
    // Pin the pre-optimization output, including truncation and redaction;
    // this regression changes visited work, not any emitted text.
    assert_eq!(
        hex::encode(digest.finalize()),
        "38146e099800500680c449b99f088770071d00f7e04e24ea03b743a55d52415b"
    );
}

#[test]
fn nested_url_assignment_work_is_reserved_before_assignment_scan() {
    let text = format!("https://example.invalid/{}", "abc.".repeat(750));
    let mut visits = 0usize;
    PrivacySanitizer::try_sanitize(SanitizationContext::Evidence, &text, &mut |bytes| {
        visits += bytes;
        Ok::<_, ()>(())
    })
    .unwrap();
    // The URL owner must reserve its reached nested assignment scan, not
    // rely on a later outer assignment reservation after inspection.
    assert!(visits > 32 * text.len());
    let path = format!("/{}", "abc.".repeat(750));
    let mut nested_visits = 0usize;
    assert_eq!(
        super::super::redact_url_path(&path, 0, false, &mut |bytes| {
            nested_visits += bytes;
            if nested_visits > 16 * path.len() {
                Err("nested assignment budget")
            } else {
                Ok(())
            }
        }),
        Err("nested assignment budget")
    );
    let punctuation = ":".repeat(4_000);
    assert!(super::super::find_encoded_url_candidate(&punctuation, 0, &[]).is_none());
    assert_eq!(
        super::super::decode_url_component_for_inspection(&punctuation, &mut |_| Ok::<_, ()>(()))
            .unwrap(),
        punctuation
    );
}

#[test]
fn quoted_ordinary_output_reserves_reached_assignment_work_and_redacts_secrets() {
    let input = format!(
        "{{\"api_key\":\"SYNTHETIC-ASSIGNMENT-SECRET\"}}\n{}",
        "{\"ordinary\":\"compiler diagnostic\"}\n".repeat(120)
    );
    let mut visits = 0usize;
    let output =
        PrivacySanitizer::try_sanitize(SanitizationContext::Evidence, &input, &mut |bytes| {
            visits += bytes;
            if visits > 8 * 1024 * 1024 {
                Err("budget")
            } else {
                Ok(())
            }
        })
        .expect("ordinary quoted output must not reserve an entire quadratic preview");
    assert!(!output.contains("SYNTHETIC-ASSIGNMENT-SECRET"));
    assert_eq!(
        output,
        PrivacySanitizer::sanitize(SanitizationContext::Evidence, &input)
    );
}

#[test]
fn event3_evidence_entry_charges_exactly_as_try_sanitize() {
    for text in [
        format!("needle {}%", "ordinary ".repeat(368)),
        "https%3a%2f%2fexample.invalid%2f%3ftoken%3dSYNTHETIC".to_owned(),
        // Cut inside a marker, where only the final cut differs.
        format!(
            "{} /home/synthetic/notes.txt {}",
            "x-".repeat(243),
            "y-".repeat(300)
        ),
        "x".repeat(4_000),
    ] {
        let mut shared = Vec::new();
        PrivacySanitizer::try_sanitize(SanitizationContext::Evidence, &text, &mut |bytes| {
            shared.push(bytes);
            Ok::<_, ()>(())
        })
        .unwrap();
        let mut event3 = Vec::new();
        PrivacySanitizer::try_sanitize_event3_evidence(
            SanitizationContext::Evidence,
            &text,
            &mut |bytes| {
                event3.push(bytes);
                Ok::<_, ()>(())
            },
        )
        .unwrap();
        assert_eq!(event3, shared);

        let limit = shared.iter().sum::<usize>() / 2;
        let mut used = 0usize;
        let mut over = |bytes: usize| {
            used += bytes;
            if used > limit { Err("budget") } else { Ok(()) }
        };
        assert_eq!(
            PrivacySanitizer::try_sanitize_event3_evidence(
                SanitizationContext::Evidence,
                &text,
                &mut over
            ),
            Err("budget")
        );
    }
}
