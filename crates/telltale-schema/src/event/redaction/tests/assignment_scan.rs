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

/// Every observable result of the redaction entry points for one input into
/// `output`, and the work they are charged into `charges`.
fn observe(text: &str, output: &mut impl FnMut(&[u8]), charges: &mut impl FnMut(&[u8])) {
    fn record(digest: &mut dyn FnMut(&[u8]), label: &str, output: &str, truncated: bool) {
        digest(label.as_bytes());
        digest(&(output.len() as u64).to_le_bytes());
        digest(output.as_bytes());
        digest(&[u8::from(truncated)]);
    }
    record(output, "sensitive", &redact_sensitive_text(text), false);
    record(
        output,
        "diagnostic",
        &PrivacySanitizer::sanitize(SanitizationContext::Diagnostic, text),
        false,
    );
    record(output, "credential", "", contains_credential_material(text));
    let (mut visits, mut calls) = (0u64, 0u64);
    let charged =
        PrivacySanitizer::try_sanitize(SanitizationContext::Evidence, text, &mut |bytes| {
            visits = visits.saturating_add(bytes as u64);
            calls = calls.saturating_add(bytes.max(1) as u64);
            Ok::<_, ()>(())
        })
        .expect("unlimited budget");
    record(output, "charged", &charged, false);
    record(charges, "visits", &visits.to_string(), false);
    record(charges, "charged-at-least-one", &calls.to_string(), false);
    for maximum in [64, 700, 4096] {
        let (text, truncated) = redact_multiline_bounded(text, maximum);
        record(output, "bounded", &text, truncated);
    }
    let (full, truncated) = redact_multiline_full(text);
    record(output, "full", &full, truncated);
    let (full, truncated) = redact_multiline_full_with_limits(text, 300, MAX_MULTILINE_INPUT_BYTES);
    record(output, "full-small-chunks", &full, truncated);
}

/// The digests of what [`observe`] writes to `output` and to `charges`.
fn characterization_digests(seed: u64, cases: u64, target: usize, long_runs: usize) -> [String; 2] {
    use sha2::{Digest, Sha256};

    let mut rng = Xorshift(seed);
    let (mut output, mut charges) = (Sha256::new(), Sha256::new());
    for case in 0..cases {
        let size = 1 + rng.below(target);
        let input = seeded_input(&mut rng, size, long_runs, case);
        observe(&input, &mut |bytes| output.update(bytes), &mut |bytes| {
            charges.update(bytes)
        });
    }
    [output, charges].map(|digest| hex::encode(digest.finalize()))
}

/// Short and medium seeded inputs through every redaction entry point,
/// including budget charges and truncation flags, against the output the
/// original scanner produced. Three of the 400 inputs differ from it: each
/// holds a `Basic` or `Bearer` value directly after an escape (`\u0020`,
/// `\x22`), which is now masked. Five hold a secret's name, a colon and a
/// second value behind the first (`token:Rw = x`), which is read as one declared
/// with a type and masked too. In two a secret's value is a URL without a scheme,
/// which is masked with it. In one a URL's query takes `Bearer` for a secret's
/// value (`?token=Bearer x`), and the word after it is masked as the credential.
/// In one a `Basic` value directly follows `é` (`éBasic x`), and is masked too.
/// The output digest is the one these inputs had before the encoded-URL search
/// was charged in proportion to a text, not to its square; only the charges
/// digest changed with that. Since quoted values close on a later line, three
/// more differ. In one a decoded quote (`\u0022`) opens a value that an escaped
/// quote on a later line closes: the word before that quote (`Password`) is
/// masked with it, one bounded output ends a fragment earlier, and the scan
/// visits fewer bytes. In the other two, session text in 300-byte chunks is
/// withheld earlier, from a cut inside a quoted value whose closing quote may
/// lie past what the chunker reads.
/// Since a key is charged where it is read, not at each of its offsets, the
/// charges digest differs again and the output does not.
/// Since the value behind a name that another name took for its value is masked too,
/// twelve more differ: each holds two names in a row (`api_key: Password = x`).
/// Since the signs and names of a list or an object that starts in the word after a
/// package manager's command stay, three more differ, by what stays there.
/// Since a value behind two names in a row is masked whatever it holds, one more differs.
/// Since a value named directly behind an escape is masked where a marker took its name,
/// fifteen more differ: a word there, mostly the filler `word`, is such a value, and is
/// masked behind other markers too. Nothing hidden before is shown.
#[test]
fn seeded_assignment_inputs_redact_exactly_as_before() {
    assert_eq!(
        characterization_digests(0xA551_6E00, 400, 1_200, 120),
        [
            "adc9c3c066d6dd047f9dbf33752f12bd09c53663d7c79f16c86936416d0836ce",
            "5370d0da92a31e89507febcef2c6d4ee999936c4a4013a231c00feff8b12e3c7",
        ]
    );
}

/// Longer inputs with key-character runs up to six kilobytes, past the
/// single-call bound so the multiline modes cut them into chunks. As for the
/// shorter inputs, only the charges digest changed with the encoded-URL search,
/// with the charged search for a quoted value the input bound leaves open, and
/// with keys charged where they are read. One input holds two names in a row, and the
/// word behind the second is masked since.
#[test]
fn seeded_long_run_inputs_redact_exactly_as_before() {
    assert_eq!(
        characterization_digests(0x10C6_2A55, 24, 12_000, 6_000),
        [
            "6e9bb5a8b04d7388d4a6c4801f2dc4b6ab3d9fbb2651640d1937f9a4cdfb8af0",
            "00589f34360df1b10378188a7dae3b459417e1b699e1f8050da0bd5993b4e2cc",
        ]
    );
}

/// The scanner as it was before runs were analysed once: every offset
/// rescans the rest of its key-character run. Kept verbatim as the oracle
/// for the differential below.
mod reference {
    use super::super::super::{
        SECRET_KEY_WORDS, SecretAssignment, find_quote, redact_assignment_value,
        skip_assignment_whitespace,
    };

    pub(super) fn reserve_assignment_scan<E>(
        text: &str,
        charge: &mut impl FnMut(usize) -> Result<(), E>,
    ) -> Result<(), E> {
        if text.starts_with(['"', '\'']) {
            let quote = text.as_bytes()[0];
            for (index, byte) in text.bytes().enumerate().skip(1) {
                charge(1)?;
                // Match find_quote's existing lexical rules exactly, including its
                // immediate preceding-backslash check and newline termination.
                if matches!(byte, b'\n' | b'\r') {
                    return charge(index.saturating_mul(16));
                }
                if byte == quote && (index == 1 || text.as_bytes()[index - 1] != b'\\') {
                    charge(index.saturating_mul(16))?;
                    if is_secret_key(&text[1..index]) {
                        charge(text.len().saturating_mul(16))?;
                    }
                    return Ok(());
                }
            }
            // A missing closing delimiter still visits the complete suffix.
            return charge(text.len().saturating_mul(16));
        }
        let mut end: usize = 0;
        for byte in text.bytes() {
            charge(1)?;
            if !(byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-')) {
                break;
            }
            end += 1;
        }
        // Covers rescanning the key, component classification/normalization and
        // temporary key material. Malicious long tokens still incur quadratic work
        // over successive suffix attempts and exhaust the same source budget.
        charge(end.saturating_mul(16))?;
        if end != 0 && is_secret_key(&text[..end]) {
            charge(text.len().saturating_mul(16))?;
        }
        Ok(())
    }
    pub(super) fn scan_secret_assignment(
        text: &str,
        allow_flags: bool,
    ) -> Option<SecretAssignment> {
        let bytes = text.as_bytes();
        if bytes.is_empty() {
            return None;
        }

        let mut cursor = 0;
        let (key_start, key_end, flag) =
            if let Some(quote @ (b'\"' | b'\'')) = bytes.first().copied() {
                let key_start = 1;
                let key_end = find_quote(text, key_start, quote)?;
                cursor = key_end + 1;
                (key_start, key_end, false)
            } else {
                let flag = text.starts_with("--");
                if flag {
                    cursor += 2;
                }
                let key_start = cursor;
                while bytes.get(cursor).is_some_and(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(*byte, b'_' | b'.' | b'-')
                }) {
                    cursor += 1;
                }
                (key_start, cursor, flag)
            };
        let key = &text[key_start..key_end];
        if key.is_empty() || !is_secret_key(key) {
            return None;
        }

        let whitespace_start = cursor;
        skip_assignment_whitespace(text, &mut cursor);
        let authorization = is_authorization_key(key);
        let has_separator = matches!(bytes.get(cursor), Some(b'=' | b':'));
        if has_separator {
            cursor += 1;
            skip_assignment_whitespace(text, &mut cursor);
        } else if !flag || !allow_flags || cursor == whitespace_start {
            return None;
        }

        let prefix_end = cursor;
        let (end, _) = redact_assignment_value(text, prefix_end, authorization);
        Some(SecretAssignment {
            end,
            value_start: prefix_end,
            authorization,
            is_part: false,
        })
    }
    pub(super) fn is_secret_key(key: &str) -> bool {
        let parts = secret_key_parts(key);
        let compact = parts.join("");
        SECRET_KEY_WORDS.contains(&compact.as_str())
            || parts
                .last()
                .is_some_and(|part| SECRET_KEY_WORDS.contains(&part.as_str()))
    }
    fn secret_key_parts(key: &str) -> Vec<String> {
        let mut parts = Vec::new();
        let mut current = String::new();
        let mut previous_was_lowercase = false;

        for character in key.chars() {
            if !character.is_ascii_alphanumeric() {
                if !current.is_empty() {
                    parts.push(std::mem::take(&mut current));
                }
                previous_was_lowercase = false;
                continue;
            }
            if character.is_ascii_uppercase() && previous_was_lowercase && !current.is_empty() {
                parts.push(std::mem::take(&mut current));
            }
            current.push(character.to_ascii_lowercase());
            previous_was_lowercase = character.is_ascii_lowercase();
        }
        if !current.is_empty() {
            parts.push(current);
        }
        parts
    }
    pub(super) fn is_authorization_key(key: &str) -> bool {
        let normalized = key
            .chars()
            .filter(|character| character.is_ascii_alphanumeric())
            .collect::<String>()
            .to_ascii_lowercase();
        matches!(normalized.as_str(), "authorization" | "auth" | "bearer")
    }
}

/// Scanner inputs: key-character runs with secret words in every
/// spelling, flags, quotes and escapes, separators and gaps.
fn scanner_input(rng: &mut Xorshift, case: u64) -> String {
    let bound = if rng.below(8) == 0 { 2_000 } else { 160 };
    let target = 1 + rng.below(bound);
    seeded_input(rng, target, 600, case)
}

/// Every offset the redaction loops may try, in order: the new scanner
/// gives each the same assignment as the original scanner over the rest of the
/// text, and is charged no more, so no text exhausts a budget it fitted.
#[test]
fn assignment_scanner_matches_the_original_at_every_offset() {
    use super::super::AssignmentScanner;

    let mut rng = Xorshift(0x0FF5_E7A5);
    let mut assignments = 0;
    for case in 0..1_500 {
        let text = scanner_input(&mut rng, case);
        for allow_flags in [true, false] {
            let mut scanner = AssignmentScanner::new(&text);
            // Jump past an assignment as the loops do in some passes, and
            // try every offset in others.
            let jump = rng.below(2) == 0;
            let mut offset = 0;
            while offset < text.len() {
                let (mut old_visits, mut old_calls, mut new_visits, mut new_calls) = (0, 0, 0, 0);
                reference::reserve_assignment_scan(&text[offset..], &mut |bytes| {
                    old_visits += bytes;
                    old_calls += bytes.max(1);
                    Ok::<_, ()>(())
                })
                .unwrap();
                scanner
                    .reserve(offset, &mut |bytes| {
                        new_visits += bytes;
                        new_calls += bytes.max(1);
                        Ok::<_, ()>(())
                    })
                    .unwrap();
                let old = reference::scan_secret_assignment(&text[offset..], allow_flags)
                    .map(|found| (found.end, found.value_start, found.authorization));
                // Without what an earlier assignment left for this offset.
                scanner.taken = None;
                let new = scanner
                    .scan(offset, allow_flags)
                    .map(|found| (found.end, found.value_start, found.authorization));
                assert_eq!(old, new, "case {case} offset {offset} flags {allow_flags}");
                // The value an assignment reads is charged beside its key.
                let value = new.map_or(0, |(end, _, _)| 16 * end);
                assert!(
                    new_visits + value <= old_visits.max(1) && new_calls + value <= old_calls,
                    "case {case} offset {offset}: {new_calls} and {value}, not {old_calls}"
                );
                if let Some((end, _, _)) = new {
                    assignments += 1;
                    if jump {
                        offset += end;
                        continue;
                    }
                }
                offset += text[offset..].chars().next().map_or(1, char::len_utf8);
            }
        }
    }
    // The inputs reach the scanner's accepting paths, not only rejections.
    assert!(assignments > 2_000, "assignments found: {assignments}");
}

/// Key classification of arbitrary text, as a quoted key is classified:
/// mixed case, digits, separators and non-ASCII characters.
#[test]
fn key_classification_matches_the_original_split() {
    use super::super::{is_authorization_key, is_secret_key};

    const PIECES: &[&str] = &[
        "token",
        "Token",
        "TOKEN",
        "key",
        "Key",
        "api",
        "Api",
        "API",
        "access",
        "Access",
        "auth",
        "Auth",
        "orization",
        "bearer",
        "secret",
        "Secret",
        "passwd",
        "client",
        "private",
        "x",
        "X",
        "1",
        "_",
        "-",
        ".",
        " ",
        "é",
        "π",
        "ſ",
        "\u{212a}",
        "\u{a0}",
        "aB",
        "Ab",
        "aBC",
        "s",
        "S",
        "credential",
        "credentials",
        "word",
    ];
    let mut rng = Xorshift(0xC1A5_51F7);
    for case in 0..20_000 {
        let mut key = String::new();
        for _ in 0..rng.below(9) {
            key.push_str(PIECES[rng.below(PIECES.len())]);
        }
        assert_eq!(
            reference::is_secret_key(&key),
            is_secret_key(&key),
            "case {case}: secret"
        );
        assert_eq!(
            reference::is_authorization_key(&key),
            is_authorization_key(&key),
            "case {case}: authorization"
        );
    }
}

/// Records of `piece` repeated to the multi-line input bound.
fn record_of(piece: impl Fn(u64) -> String) -> String {
    let mut text = String::new();
    let mut index = 0;
    while text.len() < MAX_MULTILINE_INPUT_BYTES - 8 * 1024 {
        text.push_str(&piece(index));
        index += 1;
    }
    text
}

/// Crafted worst cases for the assignment scanner at the multi-line input
/// bound: long unbroken key-character runs, runs ending in a secret word
/// before long whitespace, and escape-decoded assignments. When every offset
/// rescanned the rest of its run, the worst of these took about 44 s in a
/// release build. Each now takes tens of milliseconds there and well under
/// a second unoptimized, so the bound holds in every build profile while a
/// quadratic scan still exceeds it.
#[test]
fn crafted_assignment_scanner_worst_cases_redact_in_bounded_time() {
    use std::time::{Duration, Instant};

    let cases = [
        (
            "4 KiB runs between spaces",
            record_of(|index| format!("{} ", synthetic_letters(4_000, index + 1))),
        ),
        (
            "4 KiB runs between newlines",
            record_of(|index| format!("{}\n", synthetic_letters(4_000, index + 1))),
        ),
        (
            "1 KiB runs between spaces",
            record_of(|index| format!("{} ", synthetic_letters(1_000, index + 1))),
        ),
        (
            "secret-ending runs before whitespace",
            record_of(|_| format!("{}_token{}", "a".repeat(2_000), " ".repeat(2_000))),
        ),
        (
            "escape-decoded assignments",
            record_of(|_| "{\\\"token\\\":\\\"x\\\"} ".to_owned()),
        ),
    ];
    for (name, text) in &cases {
        let limit = Duration::from_secs(5);
        let elapsed = crate::least_time::least_time(limit, || {
            let started = Instant::now();
            redact_multiline_full(text);
            redact_multiline_bounded(text, MAX_INPUT_BYTES);
            for field in 0..16 {
                let start = field * MAX_INPUT_BYTES;
                redact_sensitive_text(&text[start..start + MAX_INPUT_BYTES]);
            }
            started.elapsed()
        });
        assert!(
            elapsed < limit,
            "{name}: {elapsed:?} for {} bytes",
            text.len()
        );
    }
}
