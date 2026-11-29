//! Characterization of the secret-assignment scanner: exact redaction
//! output, truncation flags and reserved work over seeded inputs biased
//! toward long key-character runs, secret words, separators, quotes and
//! escapes, pinned to the output of the original quadratic scanner.

use super::*;

use super::super::{
    MAX_MULTILINE_INPUT_BYTES, redact_multiline_bounded, redact_multiline_full,
    redact_multiline_full_with_limits,
};

struct Xorshift(u64);

impl Xorshift {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % bound as u64) as usize
    }
}

const KEY_CHARACTERS: &[u8] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-aeiouTKN";

/// Words and pieces that end or shape secret keys, in several spellings.
const KEY_PIECES: &[&str] = &[
    "token",
    "Token",
    "TOKEN",
    "_token",
    "-key",
    "Key",
    "apiKey",
    "api_key",
    "API_KEY",
    "accessToken",
    "access.key",
    "clientSecret",
    "secret",
    "passwd",
    "Password",
    "credentials",
    "privateKey",
    "auth",
    "Auth",
    "a-u-t-h",
    "authorization",
    "Authorization",
    "bearer",
    "BEARER",
    "--",
    "---",
    "__",
    "..",
    "x",
    "tokens",
    "keyx",
    "eKey",
    "aToken",
    "tOKEN",
];

const SEPARATORS: &[&str] = &["=", ":", " = ", " : ", "\\x3d", "\\u003a", "\\u003A", "=="];

const GAPS: &[&str] = &[
    " ", "  ", "\n", "\t", "\r\n", "\u{a0}", "\u{2028}", "\u{3000}", "\n\n  ", "\\x20", "\\u0020",
];

const PUNCTUATION: &[&str] = &[
    "\"",
    "'",
    "\\\"",
    "\\'",
    "\\\\\\\"",
    "\\x22",
    "\\u0022",
    "\\",
    "\\\\",
    ",",
    ";",
    "}",
    "]",
    ")",
    "&",
    "#",
    "{",
    "[",
    "(",
    "|",
    ">",
    "|\n  ",
    ">\n  ",
    "/",
    "%2F",
    "π",
    "é",
    "ſ",
    "\u{212a}",
    "[redacted-secret]",
    "Bearer ",
    "Basic ",
];

const OTHER: &[&str] = &[
    "https://example.invalid/a?token=",
    "https://user:pw@example.invalid/",
    "C:\\Users\\Synthetic\\",
    "/home/synthetic/",
    "npm install",
    "-----BEGIN RSA PRIVATE KEY-----",
    "ordinary words here",
];

fn key_run(rng: &mut Xorshift, length: usize) -> String {
    let mut run = String::with_capacity(length + 16);
    while run.len() < length {
        if rng.below(12) == 0 {
            run.push_str(KEY_PIECES[rng.below(KEY_PIECES.len())]);
        } else {
            run.push(char::from(KEY_CHARACTERS[rng.below(KEY_CHARACTERS.len())]));
        }
    }
    run
}

fn piece(rng: &mut Xorshift, long_runs: usize, seed: u64) -> String {
    match rng.below(14) {
        0 | 1 => {
            let length = if rng.below(4) == 0 {
                rng.below(long_runs + 1)
            } else {
                rng.below(24)
            };
            key_run(rng, length)
        }
        2 => {
            let length = rng.below(long_runs / 4 + 1);
            let run = key_run(rng, length);
            format!("{run}{}", KEY_PIECES[rng.below(KEY_PIECES.len())])
        }
        3 | 4 => KEY_PIECES[rng.below(KEY_PIECES.len())].to_owned(),
        5 | 6 => SEPARATORS[rng.below(SEPARATORS.len())].to_owned(),
        7 | 8 => GAPS[rng.below(GAPS.len())].to_owned(),
        9 | 10 => PUNCTUATION[rng.below(PUNCTUATION.len())].to_owned(),
        11 => OTHER[rng.below(OTHER.len())].to_owned(),
        12 => synthetic_letters(1 + rng.below(20), seed),
        _ => "word ".repeat(1 + rng.below(4)),
    }
}

fn seeded_input(rng: &mut Xorshift, target: usize, long_runs: usize, case: u64) -> String {
    let mut text = String::new();
    let mut index = 0;
    while text.len() < target {
        text.push_str(&piece(rng, long_runs, case * 1_000 + index));
        index += 1;
    }
    text
}

/// Every observable result of the redaction entry points for one input.
fn observe(text: &str, digest: &mut impl FnMut(&[u8])) {
    let mut record = |label: &str, output: &str, truncated: bool| {
        digest(label.as_bytes());
        digest(&(output.len() as u64).to_le_bytes());
        digest(output.as_bytes());
        digest(&[u8::from(truncated)]);
    };
    record("sensitive", &redact_sensitive_text(text), false);
    record(
        "diagnostic",
        &PrivacySanitizer::sanitize(SanitizationContext::Diagnostic, text),
        false,
    );
    record("credential", "", contains_credential_material(text));
    let (mut visits, mut calls) = (0u64, 0u64);
    let charged =
        PrivacySanitizer::try_sanitize(SanitizationContext::Evidence, text, &mut |bytes| {
            visits = visits.saturating_add(bytes as u64);
            calls = calls.saturating_add(bytes.max(1) as u64);
            Ok::<_, ()>(())
        })
        .expect("unlimited budget");
    record("charged", &charged, false);
    record("visits", &visits.to_string(), false);
    record("charged-at-least-one", &calls.to_string(), false);
    for maximum in [64, 700, 4096] {
        let (output, truncated) = redact_multiline_bounded(text, maximum);
        record("bounded", &output, truncated);
    }
    let (output, truncated) = redact_multiline_full(text);
    record("full", &output, truncated);
    let (output, truncated) =
        redact_multiline_full_with_limits(text, 300, MAX_MULTILINE_INPUT_BYTES);
    record("full-small-chunks", &output, truncated);
}

fn characterization_digest(seed: u64, cases: u64, target: usize, long_runs: usize) -> String {
    use sha2::{Digest, Sha256};

    let mut rng = Xorshift(seed);
    let mut digest = Sha256::new();
    for case in 0..cases {
        let size = 1 + rng.below(target);
        let input = seeded_input(&mut rng, size, long_runs, case);
        observe(&input, &mut |bytes| digest.update(bytes));
    }
    hex::encode(digest.finalize())
}

/// Short and medium seeded inputs through every redaction entry point,
/// including budget charges and truncation flags, against the output the
/// original scanner produced.
#[test]
fn seeded_assignment_inputs_redact_exactly_as_before() {
    assert_eq!(
        characterization_digest(0xA551_6E00, 400, 1_200, 120),
        "410924cbf7ed7d51841484adb3950cb42eec97b21ed81595ae49d84516f4316d"
    );
}

/// Longer inputs with key-character runs up to six kilobytes, past the
/// single-call bound so the multiline modes cut them into chunks.
#[test]
fn seeded_long_run_inputs_redact_exactly_as_before() {
    assert_eq!(
        characterization_digest(0x10C6_2A55, 24, 12_000, 6_000),
        "945b51e3c09004f5c9fe3d2c268b2b8a76c1267651c224e8d3eee4f69a7c15b5"
    );
}
