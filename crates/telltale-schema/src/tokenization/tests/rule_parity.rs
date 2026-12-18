//! The built-in recognizer agrees with the bundled rule on whether a value
//! is recognized, and with the native action gate on which slot it takes.

use regex::Regex;

use super::fixtures::{config, run, text_message};
use crate::observation::ContentRewriter;
use crate::tokenization::{ObservationReport, Slot, TokenFamily, TokenizationConfig};

/// The `credential.api_key.pattern` regex, compiled as Rule v2 compiles a
/// `|re|i` item: the pattern inside a case-insensitive group.
///
/// The schema crate cannot depend on the rules crate, so the test reads the
/// rule document from the repository. `None` when it is absent: a published
/// crate is verified without the rest of the repository, and the comparison
/// runs wherever the worktree is present.
fn bundled_rule() -> Option<Regex> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../telltale-rules/data/tool-call-regex.yaml");
    if !path.exists() {
        return None;
    }
    let rules = std::fs::read_to_string(path).expect("read the bundled rule document");
    let start = rules
        .find("name: credential.api_key.pattern")
        .expect("the bundled rule exists");
    let line = rules[start..]
        .lines()
        .find(|line| line.contains("&pattern '"))
        .expect("the rule names its pattern");
    let pattern = &line[line.find('\'').unwrap() + 1..line.rfind('\'').unwrap()];
    // YAML single-quoted scalar: `''` is one quote.
    Some(Regex::new(&format!("(?i:{})", pattern.replace("''", "'"))).unwrap())
}

/// A copy of `credential_token` in `crates/telltale-detect/src/v2/actions.rs`
/// (case-sensitive grammar, ASCII boundary, example words), pinned here
/// because the schema crate cannot call the detect crate. Update both
/// together.
fn native_gate(text: &str) -> bool {
    let token = Regex::new(concat!(
        r"sk-[A-Za-z0-9_-]{16,}",
        r"|gh[pousr]_[A-Za-z0-9_]{20,}",
        r"|github_pat_[A-Za-z0-9]{20,}[A-Za-z0-9_]*",
        r"|gl(?:pat|oas|dt|rtr?|cbt|ptt|ft|imt|agent|wt|soat|ffct)-[A-Za-z0-9_-]{20,}",
        r"|(?:hf|npm)_[A-Za-z0-9]{30,}",
        r"|AKIA[0-9A-Z]{16}",
        r"|xox[abcdeprs]-[A-Za-z0-9-]{20,}",
        r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
        r"|Bearer\s+[A-Za-z0-9._~+/=-]{20,}",
    ))
    .unwrap();
    token.find_iter(text).any(|found| {
        let lower = found.as_str().to_ascii_lowercase();
        let excluded = [
            "example",
            "1234567890abcdef",
            "your_",
            "placeholder",
            "redacted",
        ]
        .iter()
        .any(|word| lower.contains(word));
        !excluded
            && (found.start() == 0 || {
                let byte = text.as_bytes()[found.start() - 1];
                !(byte.is_ascii_alphanumeric() || byte == b'_')
            })
    })
}

/// One string through the tokenizer's own per-string path.
fn tokenize_string(config: &TokenizationConfig, text: &str) -> ObservationReport {
    let mut charge = |_| Ok::<(), ()>(());
    let mut rewriter = super::super::Rewriter {
        config,
        charge: &mut charge,
        report: ObservationReport::default(),
    };
    rewriter.text(TokenFamily::Message, text).unwrap();
    rewriter.report
}

/// A body of `length` characters cycling through `alphabet`.
fn body(alphabet: &str, length: usize) -> String {
    alphabet.chars().cycle().take(length).collect()
}

struct Family {
    prefixes: &'static [&'static str],
    alphabet: &'static str,
    minimum: usize,
    exact: bool,
}

const MIXED: &str = "Ab3Cd9Ef1Gh7Jk5Mn2Pq8Rs4Tu6Vw0Xy";
const ALNUM_UPPER: &str = "QRST2345UVWXYZ6789BCDFGHJLMNP";

fn families() -> Vec<Family> {
    vec![
        Family {
            prefixes: &["sk-"],
            alphabet: "Ab3_Cd9-Ef1Gh7",
            minimum: 16,
            exact: false,
        },
        Family {
            prefixes: &["ghp_", "gho_", "ghu_", "ghs_", "ghr_"],
            alphabet: "Ab3_Cd9Ef1Gh7",
            minimum: 20,
            exact: false,
        },
        Family {
            prefixes: &["github_pat_"],
            alphabet: MIXED,
            minimum: 20,
            exact: false,
        },
        Family {
            prefixes: &[
                "glpat-", "gloas-", "gldt-", "glrt-", "glrtr-", "glcbt-", "glptt-", "glft-",
                "glimt-", "glagent-", "glwt-", "glsoat-", "glffct-",
            ],
            alphabet: "Ab3_Cd9-Ef1Gh7",
            minimum: 20,
            exact: false,
        },
        Family {
            prefixes: &["hf_", "npm_"],
            alphabet: MIXED,
            minimum: 30,
            exact: false,
        },
        Family {
            prefixes: &[
                "xoxa-", "xoxb-", "xoxc-", "xoxd-", "xoxe-", "xoxp-", "xoxr-", "xoxs-",
            ],
            alphabet: "Ab3-Cd9Ef1Gh7",
            minimum: 20,
            exact: false,
        },
        Family {
            prefixes: &["AKIA"],
            alphabet: ALNUM_UPPER,
            minimum: 16,
            exact: true,
        },
        Family {
            prefixes: &["Bearer ", "Bearer\t", "Bearer  ", "Bearer\u{3000}"],
            alphabet: "Ab3.Cd9~Ef1+Gh7/Jk5=Mn-",
            minimum: 20,
            exact: false,
        },
    ]
}

/// Prefix spellings: as written, and with its letters' case flipped.
fn spellings(prefix: &str) -> Vec<String> {
    let flipped: String = prefix
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect();
    let lower = prefix.to_ascii_lowercase();
    let mut out = vec![prefix.to_owned(), flipped, lower];
    out.dedup();
    out
}

fn tokens() -> Vec<String> {
    let mut out = Vec::new();
    for family in families() {
        let lengths: Vec<usize> = if family.exact {
            vec![family.minimum - 1, family.minimum, family.minimum + 4]
        } else {
            vec![family.minimum - 1, family.minimum, family.minimum + 7]
        };
        for prefix in family.prefixes {
            for spelling in spellings(prefix) {
                for length in &lengths {
                    let plain = body(family.alphabet, *length);
                    let mut bodies = vec![
                        plain.clone(),
                        plain.to_ascii_lowercase(),
                        // U+017F and U+212A fold to ASCII letters under the
                        // rule's case-insensitive flag.
                        format!("{}\u{17F}{}", &plain[..3], &plain[3..]),
                        format!("{}\u{212A}{}", &plain[..3], &plain[3..]),
                        format!("{}{}", &plain[..2], "example"),
                        format!("{}{}", plain, "_tail_part"),
                    ];
                    bodies.dedup();
                    for body in bodies {
                        out.push(format!("{spelling}{body}"));
                    }
                }
            }
        }
    }
    // JSON Web Tokens: segment lengths and spellings.
    for head in ["eyJ", "EYJ", "eyj", "Eyj"] {
        for (first, second, third) in [(10, 10, 10), (9, 10, 10), (10, 10, 9), (12, 15, 30)] {
            out.push(format!(
                "{head}{}.{}.{}",
                body("hbGciOiJI_-z", first),
                body("zdWIiOiIx-_y", second),
                body("SflKxwRJSM_x", third)
            ));
        }
    }
    out
}

const BEFORE: [&str; 13] = [
    "", " ", "-", "_", "x", "9", "\u{17F}", "\u{212A}", ".", "é", "=", "\"", "\u{FDD0}",
];
const AFTER: [&str; 5] = ["", " tail", "_x", "-x", "\u{17F}"];

#[test]
fn the_bundled_rule_matches_exactly_when_a_credential_slot_is_written() {
    let Some(rule) = bundled_rule() else {
        return;
    };
    let config = config(&[TokenFamily::Message], true, &[]);
    let mut checked = 0;
    let mut matched = 0;
    let mut disagreements = Vec::new();
    for token in tokens() {
        for before in BEFORE {
            for after in AFTER {
                let raw = format!("{before}{token}{after}");
                let report = tokenize_string(&config, &raw);
                let written =
                    report.emitted(Slot::API_KEY) || report.emitted(Slot::API_KEY_EXAMPLE);
                // A neutralized input noncharacter is U+FFFD to the
                // tokenizer, and both are boundaries to the rule.
                if rule.is_match(&raw) != written {
                    disagreements.push(format!("rule/tokenizer: {raw:?}"));
                }
                if written {
                    matched += 1;
                    // Single-token strings: slot 0 exactly when the native
                    // gate counts the token.
                    if report.emitted(Slot::API_KEY) != native_gate(&raw) {
                        disagreements.push(format!("native/tokenizer: {raw:?}"));
                    }
                }
                checked += 1;
            }
        }
    }
    assert!(
        disagreements.is_empty(),
        "{} of {checked}:\n{}",
        disagreements.len(),
        disagreements.join("\n")
    );
    // The corpus exercises both outcomes heavily.
    assert!(
        matched > 1_000 && checked - matched > 1_000,
        "{matched} of {checked}"
    );
}

#[test]
fn whole_observations_agree_with_the_rule_too() {
    let Some(rule) = bundled_rule() else {
        return;
    };
    let config = config(&[TokenFamily::Message], true, &[]);
    let sample: Vec<String> = tokens().into_iter().step_by(37).collect();
    let input: Vec<_> = sample
        .iter()
        .map(|text| text_message(&format!("t {text}")))
        .collect();
    let tokenized = run(&input, &config);
    for (index, text) in sample.iter().enumerate() {
        let written = tokenized.report.emitted(index, Slot::API_KEY)
            || tokenized.report.emitted(index, Slot::API_KEY_EXAMPLE);
        assert_eq!(rule.is_match(&format!("t {text}")), written, "{text:?}");
    }
}
