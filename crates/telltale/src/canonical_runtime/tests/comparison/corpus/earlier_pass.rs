//! Corpus inputs that glue a built-in credential to what an earlier
//! sanitizer pass owns: hand-picked shapes, and a matrix of every built-in
//! credential family against every kind of text those passes redact.

use super::{Case, PLAIN, PRIOR_FRAGMENT, case};

/// A built-in credential glued to what a sanitizer pass before the
/// credential passes owns: a private key block, or a URL a `Bearer` value
/// runs into. The slash set holds one such input (a `Bearer` value into a
/// key block); these add the other shapes, outside the pinned slash set.
pub(in super::super) fn earlier_pass_cases() -> Vec<Case> {
    let body = &PLAIN[..34];
    let block = "-----BEGIN PRIVATE KEY-----\nFAKEpem\n-----END PRIVATE KEY-----";
    let jwt = format!("eyJ{}.{}.{}", &body[..12], &body[12..24], &body[24..]);
    let cases = [
        ("sk_block", format!("sk-{body}{block}")),
        ("glpat_block", format!("x glpat-{body}{block} y")),
        (
            "xox_rsa_block",
            format!(
                "xoxb-{body}-----BEGIN RSA PRIVATE KEY-----\nFAKEpem\n-----END RSA PRIVATE KEY-----"
            ),
        ),
        ("jwt_block", format!("{jwt}{block}")),
        (
            "bearer_block",
            format!("Bearer Synth3ticValue01abcd{block}"),
        ),
        (
            "bearer_url_userinfo",
            "Bearer Synth3ticValue01abcd//user:FAKEurl@example.invalid/x".to_owned(),
        ),
        (
            "bearer_scheme_userinfo",
            "Bearer Synth3ticValue01abcdhttps://user:FAKEurl@example.invalid/x?token=FAKEquery"
                .to_owned(),
        ),
        (
            "bearer_url_query",
            "Bearer Synth3ticValue01abcd//example.invalid/x?token=FAKEquery".to_owned(),
        ),
        (
            "bearer_dashes",
            "Bearer abcd-efgh-ijkl-mnop-qrst-uvwx then text".to_owned(),
        ),
        // A URL start inside a `Bearer` value: the value's tail follows
        // the scheme-relative `//`.
        (
            "bearer_url_tail",
            "Bearer Ab3//FAKEcred0123456789".to_owned(),
        ),
        (
            "bearer_url_tail_long",
            "Bearer Synth3ticValue01//FAKEcred0123456789 then text".to_owned(),
        ),
        // A credential whose characters include `-` takes a flag's dashes.
        ("sk_flag", format!("sk-{}--password FAKEvalue", &body[..16])),
        (
            "sk_flag_api_key",
            format!("sk-{}--api-key FAKEvalue", &body[..16]),
        ),
        (
            "sk_flag_equals",
            format!("sk-{}--password=FAKEvalue", &body[..16]),
        ),
        (
            "sk_single_dash",
            format!("sk-{}-password FAKEvalue", &body[..16]),
        ),
        ("sk_short_flag", format!("sk-{}-p FAKEvalue", &body[..16])),
        (
            "sk_quoted_key",
            format!("sk-{}\"password\": \"FAKEvalue\"", &body[..16]),
        ),
        (
            "sk_escaped_key",
            format!("sk-{}\\u0070assword: FAKEvalue", &body[..16]),
        ),
        // A credential that stops inside a key the sanitizer reads across a
        // separator or an escape.
        (
            "ghp_key_dash",
            format!("ghp_{}pass-word: FAKEvalue", &body[..20]),
        ),
        (
            "ghp_key_dot",
            format!("ghp_{}pass.word: FAKEvalue", &body[..20]),
        ),
        (
            "ghp_key_escape",
            format!("ghp_{}pass\\u0077ord: FAKEvalue", &body[..20]),
        ),
        (
            "ghp_key_escaped_dash",
            format!("ghp_{}pass\\u002dword: FAKEvalue", &body[..20]),
        ),
        // A `Bearer` value the native gate excludes as an example: the
        // credential inside it must not be counted once tokenized.
        (
            "bearer_example_sk",
            format!("Bearer Ab3//example.invalid/sk-{}", &body[..16]),
        ),
        (
            "bearer_example_ghp",
            format!(
                "Bearer Synth3ticValue01//example.invalid/ghp_{}",
                &body[..20]
            ),
        ),
    ];
    cases
        .into_iter()
        .map(|(id, text)| {
            let fragment = CREDENTIAL_FRAGMENTS
                .iter()
                .find(|fragment| text.contains(**fragment))
                .map(|fragment| (*fragment).to_owned())
                .unwrap_or_else(|| panic!("{id}: its credential holds no listed fragment"));
            Case {
                fragments: vec![fragment],
                ..case("earlier_pass", id, text)
            }
        })
        .collect()
}

/// A fragment of each [`earlier_pass_cases`] credential, the first one its
/// text holds: the prior body where the credential takes enough of it
/// (checked as the prior set is), else a shorter piece of its body (checked
/// against default output).
const CREDENTIAL_FRAGMENTS: &[&str] = &[
    PRIOR_FRAGMENT,
    // Sixteen characters of the prior body, and a JWT's first segment.
    "SyntheticFixture",
    "SyntheticFix",
    "Synth3ticValue01",
    "ijkl-mnop",
    // The tail of `Bearer Ab3//…`, which is a planted value too.
    "FAKEcred0123456789",
];

/// The body the glued matrix's credentials take their characters from.
const MATRIX_BODY: &str = "Q7xK2mN9pR4sT6vW8yZ1aB3cD5eF7gH9jK2Lm";

/// A fragment every matrix credential holds (AKIA's in capitals): the
/// fragment check compares output with default output on it.
pub(in super::super) const MATRIX_FRAGMENTS: [&str; 2] = ["Q7xK2mN9pR4s", "Q7XK2MN9PR4S"];

/// One token of each built-in credential family, none an example.
pub(in super::super) fn family_tokens() -> Vec<(&'static str, String)> {
    let body = MATRIX_BODY;
    vec![
        ("sk", format!("sk-{}", &body[..20])),
        ("ghp", format!("ghp_{}", &body[..24])),
        ("github_pat", format!("github_pat_{}", &body[..24])),
        ("glpat", format!("glpat-{}", &body[..22])),
        ("hf", format!("hf_{}", &body[..32])),
        ("npm", format!("npm_{}", &body[..32])),
        ("xoxb", format!("xoxb-{}", &body[..22])),
        ("akia", concat!("AKIA", "Q7XK2MN9PR4ST6VW").to_owned()),
        (
            "jwt",
            format!("eyJ{}.{}.{}", &body[..12], &body[12..24], &body[24..]),
        ),
        ("bearer", format!("Bearer {}", &body[..24])),
    ]
}

/// What a sanitizer pass before the credential passes redacts, as the text
/// before its planted value, the value, and the text after it.
pub(super) const REDACTED_BY_EARLIER_PASSES: &[(&str, &str, &str, &str)] = &[
    ("assign_equals", "password=", "FAKEvalue", ""),
    ("assign_colon", "password: ", "FAKEvalue", ""),
    ("flag", "--password ", "FAKEvalue", ""),
    ("flag_equals", "--password=", "FAKEvalue", ""),
    ("flag_api_key", "--api-key ", "FAKEvalue", ""),
    ("short_flag", "-p ", "FAKEvalue", ""),
    ("quoted_key", "\"password\": \"", "FAKEvalue", "\""),
    ("key_dash", "pass-word: ", "FAKEvalue", ""),
    ("key_dot", "pass.word: ", "FAKEvalue", ""),
    ("key_escaped", "pass\\u0077ord: ", "FAKEvalue", ""),
    ("key_escaped_first", "\\u0070assword: ", "FAKEvalue", ""),
    ("typed_declaration", "password: str = \"", "FAKEdecl", "\""),
    (
        "authorization_basic",
        "Authorization: Basic ",
        "FAKEauth",
        "",
    ),
    ("header_bearer", "X-Token: Bearer ", "FAKEcred", ""),
    ("yaml_block", "token: |\n  ", "FAKEyaml", "\n"),
    (
        "url_userinfo",
        "https://user:",
        "FAKEurl",
        "@host.invalid/x",
    ),
    (
        "url_relative_userinfo",
        "//user:",
        "FAKEurl",
        "@host.invalid/x",
    ),
    (
        "url_query",
        "https://host.invalid/x?token=",
        "FAKEquery",
        "",
    ),
    (
        "url_relative_query",
        "//host.invalid/x?token=",
        "FAKEquery",
        "",
    ),
    (
        "private_key",
        "-----BEGIN PRIVATE KEY-----\n",
        "FAKEpem",
        "\n-----END PRIVATE KEY-----",
    ),
    ("home_path", "/home/", "FAKEprofile", "/file"),
];

/// Every built-in credential family against every entry of
/// [`REDACTED_BY_EARLIER_PASSES`], the token glued before it, after it, and
/// to either end of its planted value (overlapping what the pass redacts).
pub(in super::super) fn glued_matrix_cases() -> Vec<Case> {
    let mut cases = Vec::new();
    for (family, token) in family_tokens() {
        for (kind, before, value, after) in REDACTED_BY_EARLIER_PASSES {
            for (position, text) in [
                ("before", format!("{token}{before}{value}{after}")),
                ("after", format!("{before}{value}{after}{token}")),
                ("value_start", format!("{before}{token}{value}{after}")),
                ("value_end", format!("{before}{value}{token}{after}")),
            ] {
                let fragments = MATRIX_FRAGMENTS
                    .iter()
                    .filter(|fragment| token.contains(**fragment))
                    .map(|fragment| (*fragment).to_owned())
                    .collect();
                cases.push(Case {
                    fragments,
                    ..case("glued", format!("{family}.{kind}.{position}"), text)
                });
            }
        }
    }
    cases
}

/// Every case names a fragment of its credential, and holds it: the
/// fragment check then sees a credential body shown in output.
#[test]
fn every_case_names_a_fragment_of_its_credential() {
    for case in earlier_pass_cases().into_iter().chain(glued_matrix_cases()) {
        assert!(!case.fragments.is_empty(), "{}: no fragment", case.id);
        for fragment in &case.fragments {
            assert!(!fragment.is_empty(), "{}: an empty fragment", case.id);
            assert!(
                case.text.contains(fragment.as_str()),
                "{}: {fragment} not in its text",
                case.id
            );
        }
    }
}

/// The helpers that find a generated token at a span's start or end know
/// the matrix's credentials, so keyword absorption is counted for them.
#[test]
fn the_matrix_credentials_are_known_tokens() {
    for (family, token) in family_tokens() {
        let token = token.trim_start_matches("Bearer ");
        let span = format!("{token}password");
        assert_eq!(
            super::known_token_at_start(&span),
            Some(token.len()),
            "{family}"
        );
        let span = format!("password{token}");
        assert_eq!(
            super::known_token_at_end(&span),
            Some(token.len()),
            "{family}"
        );
    }
}
