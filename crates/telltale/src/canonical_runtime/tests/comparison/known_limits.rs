//! Known limits of tokenized output, pinned by shape. Each entry is a
//! defect a run records: tokenized output shows a planted secret value that
//! default output redacts, or decides an action differently. An input of
//! a shape not listed fails the run; in a full run, so does a listed shape
//! that no longer occurs, so that a fix updates the list deliberately.
//!
//! A shape is a generator name: `family.kind.position` for the glued
//! matrix (see `corpus::glued_matrix_cases`), `segment/id` for any other
//! case. Wrappings and configurations are not part of it.

use std::collections::BTreeSet;

use super::Input;

/// An input's shape name.
pub(super) fn shape(input: &Input) -> String {
    if input.segment == "glued" {
        input.id.clone()
    } else {
        format!("{}/{}", input.segment, input.id)
    }
}

/// Why a shape shows a secret value or decides differently: a short name
/// the report groups by, and the mechanism.
pub(super) struct Cause {
    pub(super) name: &'static str,
    pub(super) why: &'static str,
}

const TAKES_KEY: Cause = Cause {
    name: "takes_key",
    why: "the credential's characters take the assignment, declaration or YAML key glued after it, so the sanitizer finds no key and the value shows",
};
const KEY_ACROSS_SEPARATOR: Cause = Cause {
    name: "key_across_separator",
    why: "the span ends inside a key the sanitizer reads across a `-` or `.` the credential's characters exclude",
};
const KEY_ACROSS_ESCAPE: Cause = Cause {
    name: "key_across_escape",
    why: "the span ends inside a key the sanitizer reads across an escape",
};
const TAKES_FLAG: Cause = Cause {
    name: "takes_flag",
    why: "the credential takes a flag's dashes and key, and without `--` the sanitizer needs `=` or `:` after the key",
};
const TAKES_BLOCK: Cause = Cause {
    name: "takes_block",
    why: "the span takes a private key block's `-----BEGIN`, so the block pass finds no block and the key body shows",
};
const TAKES_USERINFO: Cause = Cause {
    name: "takes_userinfo",
    why: "the `Bearer` value takes `//user:`, so the URL pass finds no user information",
};
const FIXED_LENGTH: Cause = Cause {
    name: "fixed_length",
    why: "the AKIA grammar is a fixed 20 characters: word characters glued after it stay text, where default output covers the whole word",
};
/// Category 10, not 11.
const WITHHELD_EVIDENCE: Cause = Cause {
    name: "withheld_evidence",
    why: "default output withholds the whole evidence text (`Authorization: Basic` and a value on the next line); tokenized output emits it",
};
const SLOT_IN_KEY_BODY: Cause = Cause {
    name: "slot_in_key_body",
    why: "a credential glued into a private key body leaves a slot character there, and the native private key gate no longer matches a tool result",
};

/// Glued-matrix shapes that show a secret value: `kind.position`, the
/// families it holds for, and why.
pub(super) const SECRET_SHOWN_GLUED: &[(&str, &[&str], Cause)] = &[
    ("assign_colon.before", ALL_BUT_AKIA, TAKES_KEY),
    ("assign_equals.before", NOT_BEARER, TAKES_KEY),
    ("yaml_block.before", ALL_BUT_AKIA, TAKES_KEY),
    ("key_dash.before", DASH_TAIL, TAKES_KEY),
    ("key_dash.before", NO_DASH, KEY_ACROSS_SEPARATOR),
    ("key_dot.before", &["bearer"], TAKES_KEY),
    ("key_dot.before", NOT_BEARER, KEY_ACROSS_SEPARATOR),
    ("key_escaped.before", ALL_BUT_AKIA, KEY_ACROSS_ESCAPE),
    ("flag.before", DASH_TAIL, TAKES_FLAG),
    ("flag_api_key.before", DASH_TAIL, TAKES_FLAG),
    (
        "flag_equals.before",
        &["glpat", "jwt", "sk", "xoxb"],
        TAKES_FLAG,
    ),
    ("private_key.before", DASH_TAIL, TAKES_BLOCK),
    ("url_relative_userinfo.before", &["bearer"], TAKES_USERINFO),
    ("short_flag.value_start", &["akia"], FIXED_LENGTH),
];

/// Every built-in family whose token can run into a following word.
const ALL_BUT_AKIA: &[&str] = &[
    "bearer",
    "ghp",
    "github_pat",
    "glpat",
    "hf",
    "jwt",
    "npm",
    "sk",
    "xoxb",
];
/// [`ALL_BUT_AKIA`] without `Bearer`: `=` is a `Bearer` value character, so
/// it takes `password=FAKEvalue` whole and the value is covered.
const NOT_BEARER: &[&str] = &[
    "ghp",
    "github_pat",
    "glpat",
    "hf",
    "jwt",
    "npm",
    "sk",
    "xoxb",
];
/// The families whose characters include `-`, and the others but AKIA.
const DASH_TAIL: &[&str] = &["bearer", "glpat", "jwt", "sk", "xoxb"];
const NO_DASH: &[&str] = &["ghp", "github_pat", "hf", "npm"];

/// Other cases that show a secret value, and why.
pub(super) const SECRET_SHOWN_CASES: &[(&str, Cause)] = &[
    ("earlier_pass/ghp_key_dash", KEY_ACROSS_SEPARATOR),
    ("earlier_pass/ghp_key_dot", KEY_ACROSS_SEPARATOR),
    ("earlier_pass/ghp_key_escape", KEY_ACROSS_ESCAPE),
    ("earlier_pass/ghp_key_escaped_dash", KEY_ACROSS_ESCAPE),
    ("earlier_pass/sk_flag", TAKES_FLAG),
    ("earlier_pass/sk_flag_api_key", TAKES_FLAG),
    ("earlier_pass/sk_flag_equals", TAKES_FLAG),
    ("earlier_pass/bearer_block", TAKES_BLOCK),
    ("earlier_pass/glpat_block", TAKES_BLOCK),
    ("earlier_pass/jwt_block", TAKES_BLOCK),
    ("earlier_pass/sk_block", TAKES_BLOCK),
    ("earlier_pass/xox_rsa_block", TAKES_BLOCK),
    ("earlier_pass/bearer_url_userinfo", TAKES_USERINFO),
    ("slash/1145.random", TAKES_KEY),
    ("slash/1169.random", TAKES_KEY),
    ("slash/1282.random", TAKES_KEY),
    ("slash/1315.random", TAKES_KEY),
    ("slash/1363.random", TAKES_KEY),
    ("slash/1554.random", TAKES_KEY),
    ("slash/1658.random", TAKES_KEY),
    ("slash/2267.random", TAKES_KEY),
    ("slash/2333.random", TAKES_KEY),
    ("slash/2372.random", TAKES_KEY),
    ("slash/2386.random", TAKES_KEY),
    ("slash/2431.random", TAKES_KEY),
    ("slash/2482.random", TAKES_KEY),
    ("slash/2552.random", TAKES_KEY),
    ("slash/2562.random", TAKES_BLOCK),
    ("slash/1184.random", WITHHELD_EVIDENCE),
    ("slash/1187.random", WITHHELD_EVIDENCE),
    ("slash/2264.random", WITHHELD_EVIDENCE),
    ("slash/2471.random", WITHHELD_EVIDENCE),
];

/// Shapes whose action decision differs from raw's in a built-in
/// configuration, and why.
pub(super) const ACTION_DECISION_DIFFERS: &[(&str, Cause)] =
    &[("akia.private_key.value_start", SLOT_IN_KEY_BODY)];

/// The wrappings a pinned shape shows its value or decides differently in:
/// all of `run::WRAPPINGS`, except the shapes listed here, with the
/// wrappings they do and why. A full run compares the sets per shape.
pub(super) const PARTIAL_WRAPPINGS: &[(&str, &[&str], &str)] = &[
    ("slash/1184.random", NOT_SEARCH_RESULT, SEARCH_RESULT_EQUAL),
    ("slash/1187.random", NOT_SEARCH_RESULT, SEARCH_RESULT_EQUAL),
    ("slash/2264.random", NOT_SEARCH_RESULT, SEARCH_RESULT_EQUAL),
    ("slash/2471.random", NOT_SEARCH_RESULT, SEARCH_RESULT_EQUAL),
    (
        "akia.private_key.value_start",
        &["codex_search_result", "tool_result"],
        "the private key gate decides on tool results only",
    ),
];
const NOT_SEARCH_RESULT: &[&str] = &[
    "assistant_message",
    "shell_command",
    "structured_argument",
    "tool_result",
    "user_message",
];
const SEARCH_RESULT_EQUAL: &str =
    "in a Codex search result the two outputs differ only in identities (category 6)";

/// The wrappings `shape` is pinned to show its value or decide differently
/// in.
pub(super) fn pinned_wrappings(shape: &str) -> BTreeSet<&'static str> {
    PARTIAL_WRAPPINGS
        .iter()
        .find(|(name, ..)| *name == shape)
        .map_or_else(
            || super::run::WRAPPINGS.into_iter().collect(),
            |(_, wrappings, _)| wrappings.iter().copied().collect(),
        )
}

/// The cause pinned for a shape that shows a secret value.
pub(super) fn secret_shown_cause(shape: &str) -> Option<&'static Cause> {
    SECRET_SHOWN_CASES
        .iter()
        .find(|(name, _)| *name == shape)
        .map(|(_, cause)| cause)
        .or_else(|| {
            let (family, kind_position) = shape.split_once('.')?;
            SECRET_SHOWN_GLUED
                .iter()
                .find(|(name, families, _)| *name == kind_position && families.contains(&family))
                .map(|(.., cause)| cause)
        })
}

/// Category 11 per configuration and segment: `(configuration, slash,
/// earlier_pass, glued)`. Configurations not listed expect none.
pub(super) const SECRET_SHOWN_BY_SEGMENT_FULL: &[(&str, u64, u64, u64)] = &[
    ("builtin_all", 88, 78, 444),
    ("builtin_all_pass_raw", 88, 78, 444),
    ("builtin_message", 29, 26, 148),
    ("builtin_tool_arguments", 29, 26, 148),
    ("builtin_tool_result", 30, 26, 148),
];
pub(super) const SECRET_SHOWN_BY_SEGMENT_SUBSET: &[(&str, u64, u64, u64)] = &[
    ("builtin_all", 0, 4, 0),
    ("builtin_all_pass_raw", 0, 4, 0),
    ("builtin_tool_arguments", 0, 4, 0),
];

/// Every shape [`SECRET_SHOWN_GLUED`] and [`SECRET_SHOWN_CASES`] name.
pub(super) fn secret_shown_shapes() -> BTreeSet<String> {
    SECRET_SHOWN_GLUED
        .iter()
        .flat_map(|(kind_position, families, _)| {
            families
                .iter()
                .map(move |family| format!("{family}.{kind_position}"))
        })
        .chain(
            SECRET_SHOWN_CASES
                .iter()
                .map(|(name, _)| (*name).to_owned()),
        )
        .collect()
}

pub(super) fn action_decision_shapes() -> BTreeSet<String> {
    ACTION_DECISION_DIFFERS
        .iter()
        .map(|(name, _)| (*name).to_owned())
        .collect()
}

/// The pinned shapes all name inputs the generators produce.
#[test]
fn every_pinned_shape_is_generated() {
    let mut generated: BTreeSet<String> = super::corpus::glued_matrix_cases()
        .into_iter()
        .map(|case| case.id)
        .collect();
    generated.extend(
        super::corpus::earlier_pass_cases()
            .into_iter()
            .map(|case| format!("earlier_pass/{}", case.id)),
    );
    generated.extend(
        super::corpus::slash_cases()
            .iter()
            .enumerate()
            .map(|(index, (group, _))| format!("slash/{index}.{group}")),
    );
    for name in secret_shown_shapes()
        .iter()
        .chain(&action_decision_shapes())
    {
        assert!(generated.contains(name), "{name} is not a generated shape");
    }
    let pinned: BTreeSet<String> = secret_shown_shapes()
        .union(&action_decision_shapes())
        .cloned()
        .collect();
    for (name, wrappings, _) in PARTIAL_WRAPPINGS {
        assert!(pinned.contains(*name), "{name} has wrappings but no pin");
        for wrapping in *wrappings {
            assert!(
                super::run::WRAPPINGS.contains(wrapping),
                "{name}: {wrapping}"
            );
        }
    }
}
