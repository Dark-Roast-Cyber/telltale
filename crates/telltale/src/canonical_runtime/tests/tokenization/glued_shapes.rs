//! Known limits: a built-in credential glued to text the sanitizer redacts
//! on its own. Each shape runs as a command and as a tool result, summary
//! and detailed. Every value here is synthetic.
//!
//! A `known_limit_` test passes while the defect is there: it asserts that
//! default output redacts the value and that tokenized output shows it.
//! When a change removes the defect, the test fails and is turned into an
//! assertion of the fixed behavior. The comparison corpus pins the same
//! shapes (`comparison::known_limits`).

use super::*;

/// The planted value of every shape below.
const VALUE: &str = "FAKEvalue";

/// For each placement and detail level: (raw, tokenized).
fn each_run(text: &str, check: impl Fn(&str, &SourceResult, &SourceResult)) {
    let plan = bundled();
    let tokenization = compiled(&plan, spec(OnIncomplete::Withhold, Vec::new()), &[]);
    for (placement, rows) in [
        (
            "command",
            vec![tool("c1", "Bash", json!({"command": text}))],
        ),
        (
            "result",
            vec![
                tool("c1", "Bash", json!({"command": "cat notes.txt"})),
                result("r1", "c1", text),
            ],
        ),
    ] {
        let dir = tempdir().unwrap();
        let source = source(dir.path(), &rows);
        for detailed in [false, true] {
            let raw = run(&source, &plan, None, detailed).unwrap();
            let tokenized = run(&source, &plan, Some(&tokenization), detailed).unwrap();
            check(placement, &raw, &tokenized);
        }
    }
}

/// Each of `leaking` in every run: default output redacts `secret`, and
/// tokenized output shows it. Each of `redacted`: neither output shows it.
fn characterize(leaking: &[&str], redacted: &[&str], secret: &str) {
    for text in leaking {
        each_run(text, |placement, raw, tokenized| {
            assert!(
                !output_text(raw).contains(secret),
                "{placement}: default output shows it: {text}"
            );
            assert!(
                output_text(tokenized).contains(secret),
                "{placement}: tokenized output no longer shows it; the limit is gone, \
                 assert the fixed behavior instead: {text}"
            );
        });
    }
    for text in redacted {
        each_run(text, |placement, raw, tokenized| {
            assert!(
                !output_text(raw).contains(secret) && !output_text(tokenized).contains(secret),
                "{placement}: an output shows it: {text}"
            );
        });
    }
}

/// Each of `texts` in every run: default output shows `secret` on purpose
/// (no sanitizer pass reads it as a secret), and tokenized output shows it
/// no more than that.
fn shown_by_default(texts: &[&str], secret: &str) {
    for text in texts {
        each_run(text, |placement, raw, tokenized| {
            assert!(output_text(raw).contains(secret), "{placement}: {text}");
            assert_eq!(
                output_text(tokenized).matches(secret).count(),
                output_text(raw).matches(secret).count(),
                "{placement}: {text}"
            );
        });
    }
}

/// A credential whose characters include `-` takes the dashes and key of a
/// flag assignment glued after it; without `--` the sanitizer needs `=` or
/// `:` after the key, so the value shows.
#[test]
fn known_limit_a_credential_glued_to_a_flag_assignment_shows_its_value() {
    // Defect: tokenized output shows a value default output redacts.
    characterize(
        &[
            "sk-AbCdEfGhIjKlMnOp--password FAKEvalue",
            "sk-AbCdEfGhIjKlMnOp--api-key FAKEvalue",
            "sk-AbCdEfGhIjKlMnOp--password=FAKEvalue",
            "glpat-AbCdEfGhIjKlMnOpQrSt--password FAKEvalue",
            "xoxb-AbCdEfGhIjKlMnOpQrSt--token FAKEvalue",
        ],
        &[
            "sk-AbCdEfGhIjKlMnOp\"password\": \"FAKEvalue\"",
            "sk-AbCdEfGhIjKlMnOp\\u0070assword: FAKEvalue",
            "sk-AbCdEfGhIjKlMnOp --password FAKEvalue",
        ],
        VALUE,
    );
    // A single-dash flag is no assignment the sanitizer reads: default
    // output shows its value.
    shown_by_default(
        &[
            "sk-AbCdEfGhIjKlMnOp-password FAKEvalue",
            "sk-AbCdEfGhIjKlMnOp-p FAKEvalue",
        ],
        VALUE,
    );
}

/// The credential takes an assignment key glued after it, or ends inside a
/// key the sanitizer reads across a separator or an escape, so the value
/// after the key shows.
#[test]
fn known_limit_a_credential_glued_to_an_assignment_key_shows_its_value() {
    // Defect: tokenized output shows a value default output redacts.
    characterize(
        &[
            "ghp_AbCdEfGhIjKlMnOpQrStpassword: FAKEvalue",
            "ghp_AbCdEfGhIjKlMnOpQrStpass_word: FAKEvalue",
            "ghp_AbCdEfGhIjKlMnOpQrStpass-word: FAKEvalue",
            "ghp_AbCdEfGhIjKlMnOpQrStpass.word: FAKEvalue",
            "ghp_AbCdEfGhIjKlMnOpQrStpass\\u0077ord: FAKEvalue",
            "ghp_AbCdEfGhIjKlMnOpQrStpass\\u002dword: FAKEvalue",
        ],
        &[
            "ghp_AbCdEfGhIjKlMnOpQrStapi-key: FAKEvalue",
            "ghp_AbCdEfGhIjKlMnOpQrSt\\u0070assword: FAKEvalue",
        ],
        VALUE,
    );
}

/// The AKIA grammar is a fixed 20 characters, so word characters glued
/// after a key stay text, where default output covers the whole word.
#[test]
fn known_limit_a_fixed_length_credential_glued_to_a_value_shows_it() {
    // Defect: tokenized output shows a value default output redacts.
    characterize(
        &[
            "-p AKIAQ7XK2MN9PR4ST6VWFAKEvalue",
            "AKIAQ7XK2MN9PR4ST6VWFAKEvalue",
        ],
        &[],
        VALUE,
    );
}

/// A credential glued into a private key body leaves a slot character
/// there, and the native private key gate no longer matches a tool result.
#[test]
fn known_limit_a_credential_inside_a_private_key_body_loses_the_key_decision() {
    // Defect: tokenized mode decides an action differently from default.
    let text =
        "-----BEGIN PRIVATE KEY-----\nAKIAQ7XK2MN9PR4ST6VWFAKEpem\n-----END PRIVATE KEY-----";
    let key = "secret.private_key.read";
    let lost = std::cell::Cell::new(0);
    each_run(text, |placement, raw, tokenized| {
        if placement == "result" && native_fires(raw, key) {
            assert!(!native_fires(tokenized, key), "the limit is gone");
            lost.set(lost.get() + 1);
        } else {
            assert_eq!(action_rules(tokenized), action_rules(raw), "{placement}");
        }
    });
    // The detailed run of the tool result.
    assert_eq!(lost.get(), 1);
}

/// Control: a `Bearer` value with a scheme-relative `//` inside it. Output
/// covers what follows a marker, so no part of the value shows in either.
#[test]
fn a_bearer_value_with_a_url_start_inside_shows_no_tail() {
    characterize(
        &[],
        &[
            "Bearer Ab3//Za91bc234def5678",
            "Bearer Synth3ticValue01//Za91bc234def5678",
            "Bearer Ab3//Za91bc234def5678 tail",
            "Bearer Ab3//host.invalid/Za91bc234def5678",
        ],
        "Za91bc234def5678",
    );
}

/// Control: the native gate excludes a `Bearer` value holding an example
/// word, and a credential inside that value is not counted either.
#[test]
fn an_excluded_example_value_is_not_counted_once_tokenized() {
    for text in [
        "Bearer Ab3//example.invalid/sk-AbCdEfGhIjKlMnOp",
        "Bearer Synth3ticValue01//example.invalid/sk-AbCdEfGhIjKlMnOp",
    ] {
        each_run(text, |placement, raw, tokenized| {
            assert_eq!(
                action_rules(tokenized),
                action_rules(raw),
                "{placement}: {text}"
            );
            assert_eq!(decisions(tokenized), decisions(raw), "{placement}: {text}");
        });
    }
}
