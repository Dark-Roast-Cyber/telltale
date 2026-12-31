//! The privacy sanitizer. Each `SanitizationContext` (evidence, summary,
//! diagnostic, URL, path and others) has its own rules; URLs, including
//! encoded and nested ones, are redacted with bounded decoding. Also owns the
//! controlled-marker checks that privacy tests use as their oracle.

use std::borrow::Cow;
use std::fmt;
use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;
use serde::de::{DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor};

mod cookies;
mod cover;
mod curl_passwords;
mod declared_values;
mod escaped_names;
mod far_names;
mod neighbour_values;
mod nested_quotes;
mod record_text;
mod shown_words;
use cover::{End, beside_script, carried, cover, cover_values, joined, opened_values};
use declared_values::{
    Source, declared_starts, literal_quote, quoted_value_end, type_end, uncovered_values,
};
use far_names::ClearPart;
pub use far_names::{FarNames, NamedValues, SamePlace};
use neighbour_values::{
    Neighbours, marker_at, mask_all, mask_neighbours, names_secret, names_value, starts_url,
};
pub use shown_words::ShownWords;

const MAX_INPUT_BYTES: usize = 4096;
const MAX_REDACTED_EVIDENCE_BYTES: usize = 512;
const MAX_DIAGNOSTIC_BYTES: usize = 200;
const MAX_PATH_BYTES: usize = 256;
const MAX_EVIDENCE_TOKENS: usize = 80;
/// Upper bound for the reusable serialized-event marker checker. Event payloads
/// are already bounded before persistence, so larger input is not safe to scan.
pub(crate) const MAX_SERIALIZED_EVENT_BYTES: usize = 1_048_576;
const TRUNCATED_SUFFIX: &str = "[truncated]";
const TRUNCATED_TAIL_MARKER: &str = "[truncated-tail]";
pub(crate) const REDACTED_SECRET: &str = "[redacted-secret]";
/// Stands for a whole text that is not shown.
#[doc(hidden)]
pub const WITHHELD: &str = "[redacted]";
const REDACTED_URL: &str = "[redacted-url]";
const SENSITIVE_PATH: &str = "[sensitive-path]";
const ENCODED_BLOB: &str = "[encoded-blob]";
const DIAGNOSTIC_PATH: &str = "<path>";
/// Every marker the sanitizer writes in place of text. An Event 3 evidence
/// cut never keeps part of one. None holds `[` or `<` after its first byte.
pub(crate) const REPLACEMENT_MARKERS: [&str; 13] = [
    REDACTED_SECRET,
    REDACTED_URL,
    SENSITIVE_PATH,
    DIAGNOSTIC_PATH,
    WITHHELD,
    "[controlled-domain]",
    "[package-manager-command]",
    "[startup-target]",
    "[encoded-decoder]",
    ENCODED_BLOB,
    "[nested-url]",
    TRUNCATED_TAIL_MARKER,
    TRUNCATED_SUFFIX,
];

static PRIVATE_KEY_BLOCK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?is)-{5}\s*BEGIN\s+(?:(?:[A-Z0-9 ]+\s+)?PRIVATE\s+KEY|PGP\s+PRIVATE\s+KEY\s+BLOCK)\s*-{5}.*?(?:-{5}\s*END\s+(?:(?:[A-Z0-9 ]+\s+)?PRIVATE\s+KEY|PGP\s+PRIVATE\s+KEY\s+BLOCK)\s*-{5}|$)",
    )
    .expect("private key block regex")
});

static PRIVATE_KEY_END_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)-{5}\s*END\s+(?:(?:[A-Z0-9 ]+\s+)?PRIVATE\s+KEY|PGP\s+PRIVATE\s+KEY\s+BLOCK)\s*-{5}",
    )
    .expect("private key end regex")
});

static PRIVATE_KEY_PHRASE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b((RSA|OPENSSH|EC|DSA)\s+)?PRIVATE\s+KEY\b")
        .expect("private key phrase regex")
});

static URL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:\b[a-z][a-z0-9+.-]*:)?//[^\s<>\"']+"#).expect("URL regex")
});

/// Windows device-namespace (`\\?\`, `\\.\`), NT object-namespace (`\Device\`,
/// `\??\`, `\GLOBAL??\`, `\DosDevices\`), UNC (`\\server\share`), drive
/// (`C:\`, `C:/`), and backslash home (`~\`) paths in plain, JSON-escaped, and
/// mixed-width separator forms.
///
/// Device and NT object branches precede UNC so shared starts with drive
/// colons or `{guid}` volume names match whole. NT object and UNC starts
/// require a token boundary (not a word character, closing bracket, or stray
/// backslash) so escaped registry keys such as `HKCU\\Software\\...` or COM
/// CLSID paths stay intact. Drive letters disallow a preceding letter so
/// PowerShell provider drives such as `HKLM:\` stay readable, while allowing
/// escaped `\n`, `\r`, or `\t` prefixes.
static WINDOWS_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    // Directories may hold spaces; the last component may not.
    windows_path_regex(&format!(
        r"(?:{PART_CHAR}+(?:\s+{PART_CHAR}+)*{SEP})*{PART_CHAR}+"
    ))
});

/// [`WINDOWS_PATH_RE`] with each path read no further than its first
/// component and the separator after it. It matches at the same start, by the
/// same alternative and with the same captures.
static WINDOWS_PATH_START_RE: LazyLock<Regex> = LazyLock::new(|| {
    windows_path_regex(&format!(
        r"{PART_CHAR}+(?:(?:\s+{PART_CHAR}+)*{SEP}{PART_CHAR})?"
    ))
});

const PART_CHAR: &str = r#"[^\s\\/<>"'`,;()\[\]{}:&|]"#;
const SEP: &str = r"(?:\\+|/)";

fn windows_path_regex(tail: &str) -> Regex {
    const DEVICE_NAME_CHAR: &str = r#"[^\s\\/<>"'`,;()\[\]:&|]"#;
    const TOKEN_LEAD: &str = r"(?:^|[^\w.\-)}\]\\]|\\[nrt])";
    // Match the same preceding text as UNC before choosing this alternative;
    // otherwise UNC can win earlier and stop at the device drive's colon.
    let win32_device = format!(
        r"(?P<win32_lead>\\[nrt]|[^\\])?\\{{2,}}[?.]{SEP}(?:[A-Z]:{PART_CHAR}*|{DEVICE_NAME_CHAR}+)(?:{SEP}{tail})?"
    );
    // NT redirector paths can carry logon-ID prefix segments (`\;Z:0001\server\share`).
    let nt_object = format!(
        r"(?P<nt_lead>{TOKEN_LEAD})\\+(?:Device|GLOBAL\?\?|\?\?|DosDevices){SEP}(?:[A-Z]:{PART_CHAR}*|{DEVICE_NAME_CHAR}+)(?:{SEP};[A-Za-z0-9._:-]+)*(?:{SEP}{tail})?"
    );
    let unc = format!(
        r"(?P<unc_lead>{TOKEN_LEAD})(?P<unc_start>\\{{2,}})(?P<unc_server>{PART_CHAR}+)(?P<unc_sep>\\+){tail}"
    );
    let drive = format!(r"(?P<drive_lead>^|[^A-Z]|\\[nrt])[A-Z]:{SEP}{tail}");
    let home = format!(r"(?P<home_lead>^|[^A-Za-z0-9_~\\]|\\[nrt])~\\+{tail}");
    Regex::new(&format!(
        r"(?i){win32_device}|{nt_object}|{unc}|{drive}|{home}"
    ))
    .expect("Windows path regex")
}

static POSIX_PRIVATE_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?P<prefix>^|[^A-Z0-9_~/])(?:/|~[/\\])(?:[^\s/<>\"'`,;()\[\]{}:&|]+(?:\s+[^\s/<>\"'`,;()\[\]{}:&|]+)*/)*[^\s/<>\"'`,;()\[\]{}:&|]+"#,
    )
        .expect("POSIX private path regex")
});

static CREDENTIAL_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:(?:[A-Z]:\\|\\\\|/|~[/\\])[^\s<>\"'`,;()\[\]{}:&|]*[/\\])?(?:\.npmrc|\.netrc|credentials|id_(?:rsa|dsa|ecdsa|ed25519)|\.(?:pem|p12|pfx|key)|[^\s<>\"'`,;()\[\]{}:&|]+\.(?:pem|p12|pfx|key))"#,
    )
    .expect("credential path regex")
});

static DOT_ENV_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?P<path>(?:(?:[A-Z]:\\|\\\\|/|~[/\\])[^\s<>\"'`,;()\[\]{}:&|]*[/\\])?\.env(?:\.(?:local|development|production|test|staging))?)(?P<boundary>$|[^A-Z0-9_.-])"#,
    )
    .expect(".env path regex")
});

static SENSITIVE_LABEL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:api\s+(?:key|token)|credentials?)\b").expect("sensitive label regex")
});

static PACKAGE_MANAGER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(npm|pnpm|yarn|bun|pip|pipx|uv|cargo|go|brew|apt|apt-get|dnf|yum)\b\s+(install|add|i|get|run|create|x)(\s+\S+)?",
    )
    .expect("package manager regex")
});

static STARTUP_TARGET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(~/)?\.(bashrc|zshrc|profile|bash_profile)\b|config/fish/config\.fish|crontab")
        .expect("startup target regex")
});

static ENCODED_DECODER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bbase64\s+(-d|--decode)\b").expect("encoded decoder regex"));

const GH_TOKEN: &str = r"gh[pousr]_[A-Za-z0-9_-]{16,}\b";
const SK_KEY: &str = r"sk-[A-Za-z0-9_-]{16,}\b";
const XOX_TOKEN: &str = r"xox[abcdeprs]-[A-Za-z0-9-]{20,}\b";
/// Every documented GitLab token prefix.
macro_rules! gitlab_prefix {
    () => {
        r"gl(?:pat|oas|dt|rtr?|cbt|ptt|ft|imt|agent|wt|soat|ffct)-"
    };
}
/// Vendor tokens the encoded-blob rule cannot reach: a `_` before the body
/// leaves no word boundary to start at, and a `-` or `_` inside the body ends
/// the run early. Each alternative is a documented vendor prefix followed by
/// a body too long to be an identifier that merely starts the same way
/// (`npm_config_registry`, `hf_hub_download`, `github_pat_rotation_policy`).
const VENDOR_TOKEN: &str = concat!(
    r"(?:",
    gitlab_prefix!(),
    r"[A-Za-z0-9_-]{20,}",
    // GitHub fine-grained personal access token.
    r"|github_pat_[A-Za-z0-9]{20,}[A-Za-z0-9_]*",
    // Hugging Face and npm access tokens.
    r"|(?:hf|npm)_[A-Za-z0-9]{30,}",
    r")\b",
);
const BEARER_VALUE: &str = r"(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=:-]{8,}(?:=+|\b)";

/// `token`, in any case, at a word boundary.
fn credential_regex(token: &str) -> Regex {
    Regex::new(&format!(r"(?i)\b{token}")).expect("credential regex")
}

/// [`credential_regex`] at a boundary in either sense. A letter of another
/// script directly before or after a token (`令牌hf_…`) is no Unicode boundary,
/// but it is one in the ASCII sense.
fn credential_beside_script_regex(token: &str) -> Regex {
    debug_assert!(!token.contains(r"\\"), "the rewrite reads `\\b` as text");
    let boundary = r"(?:\b|(?-u:\b))";
    let token = token.replace(r"\b", boundary);
    Regex::new(&format!(r"(?i){boundary}{token}")).expect("credential regex")
}

static CREDENTIAL_BESIDE_SCRIPT_RES: LazyLock<[Regex; 5]> = LazyLock::new(|| {
    [GH_TOKEN, SK_KEY, XOX_TOKEN, VENDOR_TOKEN, BEARER_VALUE].map(credential_beside_script_regex)
});

/// The credentials of [`credential_regex`] in `text` at a boundary in either
/// sense: beside a letter of another script, and wherever the passes would
/// find one too. Also one that starts inside another, as a scheme can in a
/// value (`Bearer abcdefg.Bearer Synth3ticValue01`): else no reading would
/// mask it, and a reading without the other script could find it on its own.
/// None holds `[`, `]`, `<` or `>`, so none starts or ends inside a marker.
fn credentials_beside_script(text: &str) -> Vec<Range<usize>> {
    let mut found = Vec::new();
    for credential in CREDENTIAL_BESIDE_SCRIPT_RES.iter() {
        let mut from = 0;
        while let Some(next) = credential.find_at(text, from) {
            found.push(next.range());
            from = next.start()
                + text[next.start()..]
                    .chars()
                    .next()
                    .map_or(1, char::len_utf8);
        }
    }
    found
}

/// A run the encoded-blob rule reads.
const BLOB_RUN: &str = r"[A-Za-z0-9+/]{20,}={0,2}\b";

/// A JSON escape that ends in a letter or digit. JSON text holds a line break
/// as `\n` and may hold any character as `\uXXXX`. (`\"`, `\\` and `\/` end in
/// a word boundary.)
const JSON_ESCAPE: &str = r"\\(?:[bfnrt]|u[0-9A-Fa-f]{4})";
/// The other sequences that stand for characters outside the word after them
/// yet end in a letter or digit: character escapes of shells and C-like
/// source (`\x0a`, `\012`, `\0`, `\a`, `\v`), percent escapes (`%0A`), and
/// terminal control sequences: `ESC[32m` and the like, character set
/// selections (`ESC(B`), and colors that lost their escape character
/// (`[32m`). That character is raw or spelled `\u001b`, `\u{1b}`, `\x1b`,
/// `\033`, `\e` or `^[`. The parameter bound, far above what a color needs,
/// keeps a failed match short.
const OTHER_ESCAPE: &str = concat!(
    r"(?:",
    r"\\(?:[av]|x[0-9A-Fa-f]{2}|0?[0-7]{1,3})",
    r"|%[0-9A-Fa-f]{2}",
    r"|(?:\x1b|\^\[|\\(?:u001[Bb]|u\{0{0,4}1[Bb]\}|x1[Bb]|0?33|[Ee]))",
    r"(?:\[[0-9:;<=>?]{0,64}[A-Za-z]|[()*+][0-9A-Za-z])",
    r"|\[[:;]{0,64}[0-9][0-9:;]{0,64}m",
    r")",
);

/// What the passes before [`redact_escaped_credentials`] may have written over
/// part of a credential.
const INNER_MARKER: &str = r"(?:\[(?:redacted-secret|encoded-blob|sensitive-path)\]|<path>)";
/// Prefixes of tokens those passes may mask from their middle on, such as the
/// blob in `glpat-[encoded-blob]`.
const HYPHENATED_PREFIX: &str =
    concat!(r"(?:gh[pousr]_|sk-|xox[abcdeprs]-|", gitlab_prefix!(), r")",);

/// A credential directly after an escape, which leaves no word boundary there
/// for the patterns above, in text every other pass has read. A token goes
/// with all that is joined to it. AWS keys and JWTs are absent because their
/// high-confidence patterns need no boundary and match them whole. Use
/// [`is_escaped_credential`] on a match.
static ESCAPED_CREDENTIAL_RE: LazyLock<Regex> = LazyLock::new(|| {
    // An ASCII boundary also ends a token before a letter of another script.
    let tokens = [GH_TOKEN, SK_KEY, XOX_TOKEN, VENDOR_TOKEN]
        .join("|")
        .replace(r"\b", r"(?-u:\b)");
    // Masked in part by another pass: from its middle, or only up to its first
    // `_` or `-`, as a `ghp_` token is.
    let joined = r"[A-Za-z0-9_-]";
    let partly_masked =
        format!(r"{HYPHENATED_PREFIX}{joined}*{INNER_MARKER}|\[redacted-secret\][_-]");
    // As [`BEARER_VALUE`], but may hold markers and end in any character that
    // does not end a sentence or a label.
    let any = r"[A-Za-z0-9._~+/=:-]";
    let last = r"[A-Za-z0-9_~+/=-]";
    let value = format!(
        r"(?:{any}*{INNER_MARKER}|{any}{{7,}}{last})(?:(?:{any}|{INNER_MARKER})*(?:{last}|{INNER_MARKER}))?"
    );
    Regex::new(&format!(
        r"(?P<escape>{JSON_ESCAPE}|(?P<other>{OTHER_ESCAPE}))(?i:(?:{partly_masked}|{tokens})(?:{joined}|{INNER_MARKER})*|(?P<scheme>(?:Bearer|Basic)\s+)(?P<value>{value}))"
    ))
    .expect("escaped credential regex")
});

/// Whether `text` may hold a [`JSON_ESCAPE`] or [`OTHER_ESCAPE`]. Most text
/// does not, and needs neither escape pattern. `[` is common in JSON, so it
/// counts only as the end of `^[` or the start of a color.
fn may_hold_escape(text: &str) -> bool {
    let bytes = text.as_bytes();
    let starts_color = |rest: &[u8]| {
        rest.iter()
            .find(|byte| !matches!(byte, b'0'..=b'9' | b':' | b';'))
            .is_some_and(|byte| *byte == b'm')
    };
    bytes.iter().enumerate().any(|(at, byte)| match byte {
        b'\\' | b'%' | b'\x1b' => true,
        b'[' => bytes[..at].ends_with(b"^") || starts_color(&bytes[at + 1..]),
        _ => false,
    })
}

static ESCAPED_BLOB_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?P<escape>{JSON_ESCAPE}|{OTHER_ESCAPE})(?P<run>{BLOB_RUN})"
    ))
    .expect("escaped blob regex")
});

static CREDENTIAL_GH_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| credential_regex(GH_TOKEN));

static CREDENTIAL_SK_KEY_RE: LazyLock<Regex> = LazyLock::new(|| credential_regex(SK_KEY));

static CREDENTIAL_AKIA_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bAKIA[0-9A-Z]{16}\b").expect("credential regex"));

static CREDENTIAL_XOX_RE: LazyLock<Regex> = LazyLock::new(|| credential_regex(XOX_TOKEN));

static CREDENTIAL_VENDOR_TOKEN_RE: LazyLock<Regex> =
    LazyLock::new(|| credential_regex(VENDOR_TOKEN));

static CREDENTIAL_JWT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
        .expect("credential regex")
});

static CREDENTIAL_BEARER_RE: LazyLock<Regex> = LazyLock::new(|| credential_regex(BEARER_VALUE));

static ENCODED_BLOB_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!(r"\b{BLOB_RUN}")).expect("encoded blob regex"));

static HIGH_CONFIDENCE_GH_TOKEN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)ghp_[A-Za-z0-9]{8,}").expect("credential marker regex"));

static HIGH_CONFIDENCE_SK_KEY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)sk-[A-Za-z0-9]{8,}").expect("credential marker regex"));

static HIGH_CONFIDENCE_AKIA_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)AKIA[A-Z0-9]{12,}").expect("credential marker regex"));

static HIGH_CONFIDENCE_XOX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)xox[baprs]-[A-Za-z0-9-]{8,}").expect("credential marker regex")
});

static HIGH_CONFIDENCE_JWT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
        .expect("credential marker regex")
});

static HIGH_CONFIDENCE_PRIVATE_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)-{5}BEGIN [A-Z0-9 ]+ PRIVATE KEY-{5}").expect("credential marker regex")
});

/// The contract for text leaving an Event 3.0 construction or diagnostic path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SanitizationContext {
    Evidence,
    Diagnostic,
    Url,
    Path,
    CommandResult,
    Summary,
    Metadata,
}

/// Deterministic, local-only sanitization for emitted text.
pub struct PrivacySanitizer;

impl PrivacySanitizer {
    pub fn sanitize(context: SanitizationContext, text: &str) -> String {
        Self::try_sanitize(
            context,
            text,
            &mut |_| Ok::<_, std::convert::Infallible>(()),
        )
        .expect("infallible privacy charge")
    }

    /// Whether redaction's passes leave `text` as it is: [`Self::sanitize`]
    /// without its last step, which masks what the passes leave readable of a
    /// secret's value. Readers of stored action and hooks records check their
    /// text with this. The last step only adds markers to text the passes are
    /// done with, so text written with it passes too, and text written before
    /// it is judged as then, also a declaration with a type
    /// (`token: [redacted-secret] = 0`), whether or not it shows a value.
    pub(crate) fn passes_leave_unchanged(context: SanitizationContext, text: &str) -> bool {
        readers_reading_in(context, text) == text
    }

    /// [`Self::try_sanitize`] for the text of an action or hooks record that is
    /// not an excerpt: corrected where its readers would refuse it, or else
    /// withheld as empty text (see `record_text`).
    #[doc(hidden)]
    pub fn try_sanitize_record_text<E>(
        text: &str,
        charge: &mut impl FnMut(usize) -> Result<(), E>,
    ) -> Result<String, E> {
        Self::sanitize_record_text(text, charge, record_text::record_text)
    }

    /// [`Self::try_sanitize_record_text`] for a risk rationale, in at most
    /// [`MAX_RISK_RATIONALE_LENGTH`](crate::scoring::MAX_RISK_RATIONALE_LENGTH)
    /// bytes after this, its last redaction. A withheld rationale is the default,
    /// [`DEFAULT_RISK_RATIONALE`](crate::scoring::DEFAULT_RISK_RATIONALE).
    #[doc(hidden)]
    pub fn try_sanitize_record_rationale<E>(
        text: &str,
        charge: &mut impl FnMut(usize) -> Result<(), E>,
    ) -> Result<String, E> {
        let within =
            |text| record_text::record_text_within(text, crate::scoring::MAX_RISK_RATIONALE_LENGTH);
        Self::sanitize_record_text(text, charge, within).map(|text| {
            if text.is_empty() {
                crate::scoring::DEFAULT_RISK_RATIONALE.to_owned()
            } else {
                text
            }
        })
    }

    /// `text` as evidence that `accepted` makes a text its readers accept.
    fn sanitize_record_text<E>(
        text: &str,
        charge: &mut impl FnMut(usize) -> Result<(), E>,
        accepted: impl Fn(String) -> String,
    ) -> Result<String, E> {
        let context = SanitizationContext::Evidence;
        let cut = evidence_cut(context);
        let named = named_in(text);
        let (text, told) = Self::sanitize_uncovered(context, text, charge, &cut, Some(&named))?;
        let end = accepted(text.clone());
        let told = carried(&text, &end, told);
        Ok(mask_named(end, told, &named, &cut, |text| {
            accepted(sanitize_again(context, text, &cut))
        }))
    }

    /// Budget-aware evidence sanitization. Composite scanners reserve conservative
    /// byte visits before entering their bounded decode/assignment passes; simple
    /// replacement passes charge their current input independently.
    pub fn try_sanitize<E>(
        context: SanitizationContext,
        text: &str,
        charge: &mut impl FnMut(usize) -> Result<(), E>,
    ) -> Result<String, E> {
        Self::try_sanitize_cut(context, text, charge, evidence_cut(context))
    }

    /// [`Self::try_sanitize`] for an Event 3 evidence value, with the same
    /// work and charges, except that a cut inside a replacement marker moves
    /// to the marker's start. Other text keeps the byte cut: action and hooks
    /// record readers accept only text the sanitizer leaves unchanged, so
    /// changing that cut would reject records they already accepted.
    #[doc(hidden)]
    pub fn try_sanitize_event3_evidence<E>(
        context: SanitizationContext,
        text: &str,
        charge: &mut impl FnMut(usize) -> Result<(), E>,
    ) -> Result<String, E> {
        Self::try_sanitize_cut(context, text, charge, |text| {
            truncate_outside_markers(text, max_output_bytes(context))
        })
    }

    /// Sanitized text cut by `cut`, with every charge of
    /// [`Self::try_sanitize`].
    fn try_sanitize_cut<E>(
        context: SanitizationContext,
        text: &str,
        charge: &mut dyn FnMut(usize) -> Result<(), E>,
        cut: impl Fn(&str) -> String,
    ) -> Result<String, E> {
        let named = named_in(text);
        let (end, told) = Self::sanitize_uncovered(context, text, charge, &cut, Some(&named))?;
        Ok(mask_named(end, told, &named, &cut, |text| {
            sanitize_again(context, text, &cut)
        }))
    }

    /// [`Self::try_sanitize_cut`] before its last step, [`mask_neighbours`], with the
    /// ranges that the text's lines tell for it.
    fn sanitize_uncovered<E>(
        context: SanitizationContext,
        text: &str,
        charge: &mut dyn FnMut(usize) -> Result<(), E>,
        cut: impl Fn(&str) -> String,
        named: Option<&Neighbours>,
    ) -> Result<(String, Vec<Range<usize>>), E> {
        let (lines, normalized, kept) = Self::redact_cut(context, text, charge, &cut)?;
        let source = Source::new(&text[..floor_char_boundary(text, MAX_INPUT_BYTES)]);
        let mut spans = uncovered_values(&lines, &source, false);
        if context != SanitizationContext::CommandResult {
            spans = joined(&lines, spans);
        }
        let spans = carried(&normalized, &kept, spans);
        let read = |text: &str, _| (redact_again(context, text, &cut), false);
        let told = named.map_or_else(Vec::new, |named| {
            let mut spans = named.values(&lines);
            if context != SanitizationContext::CommandResult {
                spans = joined(&lines, spans);
            }
            carried(&normalized, &kept, spans)
        });
        let end = End::ReadAgain(EvidenceExcerpt::whole(kept.clone()));
        let covered = cover(end, spans, None, &source, read, |_| ()).text;
        let told = carried(&kept, &covered, told);
        Ok((covered, told))
    }

    /// What the passes leave of `text`: before its lines are joined, then joined,
    /// and at the end, cut by `cut`.
    fn redact_cut<E>(
        context: SanitizationContext,
        text: &str,
        charge: &mut dyn FnMut(usize) -> Result<(), E>,
        cut: impl Fn(&str) -> String,
    ) -> Result<(String, String, String), E> {
        charge(text.len().min(MAX_INPUT_BYTES))?;
        let bounded = bounded_input(text);
        charge(bounded.text.len())?;
        let redacted = if bounded.was_truncated {
            neutralize_truncated_tail(&bounded.text, charge)?
        } else {
            bounded.text
        };
        let (redacted, settled) = redact_bounded(context, redacted, charge)?;

        charge(redacted.len())?;
        let normalized = normalize_whitespace(context, &redacted);
        charge(normalized.len())?;
        let mut kept = cut(&normalized);
        // Text that did not settle whole can settle once its end is gone, and
        // readers of action records accept only text redaction leaves as it is.
        // What the passes alone would still change is left as they left it.
        let rounds = if settled { 0 } else { MAX_SETTLING_ROUNDS };
        for _ in 0..rounds {
            let first = read_once(context, &kept);
            if cut(&normalize_whitespace(context, &first)) != kept {
                break;
            }
            let (masked, _) = mask_after_escapes(context, first);
            let next = cut(&normalize_whitespace(context, &masked));
            if next == kept {
                break;
            }
            kept = next;
        }
        Ok((redacted, normalized, kept))
    }
}

/// The cut of a text for `context`.
fn evidence_cut(context: SanitizationContext) -> impl Fn(&str) -> String {
    move |text| truncate_utf8_bytes(text, max_output_bytes(context), TRUNCATED_SUFFIX)
}

/// What one sanitizer call reads of `text`, with the names around it.
fn named_in(text: &str) -> Neighbours<'_> {
    Neighbours::around(text, 0..text.len().min(MAX_INPUT_BYTES))
}

/// [`mask_neighbours`] for a text that is no excerpt, whose size `cut` keeps.
fn mask_named(
    end: String,
    told: Vec<Range<usize>>,
    named: &Neighbours,
    cut: impl Fn(&str) -> String,
    again: impl Fn(&str) -> String,
) -> String {
    let told = named.carried(&end, told);
    let again = |text: &str, _| (again(text), false);
    let fit = |found: &mut EvidenceExcerpt| found.text = cut(&found.text);
    mask_neighbours(EvidenceExcerpt::whole(end), told, named, again, fit).text
}

/// [`PrivacySanitizer::sanitize_uncovered`] without a charge.
fn sanitize_again(
    context: SanitizationContext,
    text: &str,
    cut: impl Fn(&str) -> String,
) -> String {
    let Ok((text, _)) =
        PrivacySanitizer::sanitize_uncovered(context, text, &mut uncharged, cut, None);
    text
}

/// What a reader of action and hooks records makes of their evidence text: the
/// passes, without redaction's last step, and the cut.
fn readers_reading(text: &str) -> String {
    readers_reading_in(SanitizationContext::Evidence, text)
}

fn readers_reading_in(context: SanitizationContext, text: &str) -> String {
    redact_again(context, text, evidence_cut(context))
}

/// What the passes leave of `text` at the end, without a charge.
fn redact_again(context: SanitizationContext, text: &str, cut: impl Fn(&str) -> String) -> String {
    let Ok((_, _, kept)) = PrivacySanitizer::redact_cut(context, text, &mut uncharged, cut);
    kept
}

fn uncharged(_: usize) -> Result<(), std::convert::Infallible> {
    Ok(())
}

/// The words of `text` up to the limit, joined by single spaces. A command
/// result keeps its own whitespace.
fn normalize_whitespace(context: SanitizationContext, text: &str) -> String {
    if context == SanitizationContext::CommandResult {
        return text.to_owned();
    }
    text.split_whitespace()
        .take(MAX_EVIDENCE_TOKENS)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Redacts text already within the input bound: every pass of [`run_passes`],
/// then [`mask_after_escapes`] over what they left. Only the first reading
/// is charged, so a source's work budget buys the same evaluation either way;
/// [`MAX_SETTLING_ROUNDS`] bounds the others.
fn redact_bounded<E>(
    context: SanitizationContext,
    text: String,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
) -> Result<(String, bool), E> {
    Ok(mask_after_escapes(
        context,
        run_passes(context, text, charge)?,
    ))
}

/// [`redact_after_escapes`] over `first`, a first reading by [`run_passes`],
/// and whether the text settled.
///
/// A marker can itself be read as the start of something, such as a path or
/// the name of a secret. So where the last pass masks text, or a marker came
/// to stand before a path, all passes read the result again until none
/// changes it. The last pass acts from the second reading on, so it does not
/// take away what the others see only once a marker is in place.
///
/// Text built to change on every reading stays as first read. Any other
/// answer would let it choose what else is hidden.
fn mask_after_escapes(context: SanitizationContext, first: String) -> (String, bool) {
    let masked = redact_after_escapes(&first);
    if masked == first && !marker_precedes_path(&first) {
        return (first, true);
    }
    let settled = settle(&first, MAX_SETTLING_ROUNDS, |text| {
        let once = read_once(context, text);
        if once == first {
            masked.to_string()
        } else {
            redact_after_escapes(&once).into_owned()
        }
    });
    match settled {
        Some(text) => (text, true),
        None => (first, false),
    }
}

/// `text` once `read` leaves it unchanged, if it does within `rounds` readings
/// of [`MAX_SETTLING_BYTES`] together.
fn settle(text: &str, rounds: usize, read: impl Fn(&str) -> String) -> Option<String> {
    let mut text = text.to_owned();
    let mut unread = MAX_SETTLING_BYTES;
    for _ in 0..rounds {
        unread = unread.checked_sub(text.len())?;
        let next = read(&text);
        if next == text {
            return Some(text);
        }
        text = next;
    }
    None
}

/// [`run_passes`] without a charge.
fn read_once(context: SanitizationContext, text: &str) -> String {
    let Ok(redacted) = run_passes(context, text.to_owned(), &mut |_| {
        Ok::<_, std::convert::Infallible>(())
    });
    redacted
}

/// Every pass but the last, in order.
fn run_passes<E>(
    context: SanitizationContext,
    mut redacted: String,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
) -> Result<String, E> {
    charge(redacted.len())?;
    charge(encoded_url_search_reads(&redacted))?;
    redacted = redact_encoded_url_candidates(&redacted, charge)?;
    redacted = redact_urls_at_depth(&redacted, 0, charge)?;
    charge(redacted.len())?;
    redacted = PRIVATE_KEY_BLOCK_RE
        .replace_all(&redacted, REDACTED_SECRET)
        .into_owned();
    redacted = redact_assignments(&redacted, true, charge)?;
    charge(redacted.len())?;
    redacted = redacted.replace(
        "https://darkroastcyber.io/mcp-lab",
        "https://darkroastcyber.io/[redacted]",
    );
    charge(redacted.len())?;
    redacted = redacted.replace("darkroastcyber.io", "[controlled-domain]");
    charge(redacted.len().saturating_mul(4))?;
    redacted = redact_sensitive_labels(&redacted);
    charge(redacted.len())?;
    redacted = PACKAGE_MANAGER_RE
        .replace_all(&redacted, |found: &regex::Captures<'_>| {
            let argument = found.get(3).map_or("", |argument| argument.as_str());
            let mut marker = "[package-manager-command]".to_owned();
            marker.push_str(&structure_of(argument.trim_start()));
            marker
        })
        .into_owned();
    charge(redacted.len())?;
    redacted = STARTUP_TARGET_RE
        .replace_all(&redacted, "[startup-target]")
        .into_owned();
    charge(redacted.len())?;
    redacted = ENCODED_DECODER_RE
        .replace_all(&redacted, "[encoded-decoder]")
        .into_owned();
    charge(redacted.len().saturating_mul(16))?;
    redacted = redact_paths(&redacted, path_marker(context));
    if context == SanitizationContext::Diagnostic {
        charge(redacted.len())?;
        redacted = redacted.replace(SENSITIVE_PATH, DIAGNOSTIC_PATH);
    }
    charge(redacted.len())?;
    redacted = PRIVATE_KEY_PHRASE_RE
        .replace_all(&redacted, REDACTED_SECRET)
        .into_owned();
    charge(redacted.len())?;
    redacted = CREDENTIAL_GH_TOKEN_RE
        .replace_all(&redacted, REDACTED_SECRET)
        .into_owned();
    charge(redacted.len())?;
    redacted = CREDENTIAL_SK_KEY_RE
        .replace_all(&redacted, REDACTED_SECRET)
        .into_owned();
    charge(redacted.len())?;
    redacted = CREDENTIAL_AKIA_RE
        .replace_all(&redacted, REDACTED_SECRET)
        .into_owned();
    charge(redacted.len())?;
    redacted = CREDENTIAL_XOX_RE
        .replace_all(&redacted, REDACTED_SECRET)
        .into_owned();
    charge(redacted.len())?;
    redacted = CREDENTIAL_VENDOR_TOKEN_RE
        .replace_all(&redacted, REDACTED_SECRET)
        .into_owned();
    charge(redacted.len())?;
    redacted = CREDENTIAL_JWT_RE
        .replace_all(&redacted, REDACTED_SECRET)
        .into_owned();
    charge(redacted.len())?;
    redacted = CREDENTIAL_BEARER_RE
        .replace_all(&redacted, REDACTED_SECRET)
        .into_owned();
    charge(redacted.len())?;
    redacted = HIGH_CONFIDENCE_GH_TOKEN_RE
        .replace_all(&redacted, REDACTED_SECRET)
        .into_owned();
    charge(redacted.len())?;
    redacted = HIGH_CONFIDENCE_SK_KEY_RE
        .replace_all(&redacted, REDACTED_SECRET)
        .into_owned();
    charge(redacted.len())?;
    redacted = HIGH_CONFIDENCE_AKIA_RE
        .replace_all(&redacted, REDACTED_SECRET)
        .into_owned();
    charge(redacted.len())?;
    redacted = HIGH_CONFIDENCE_XOX_RE
        .replace_all(&redacted, REDACTED_SECRET)
        .into_owned();
    charge(redacted.len())?;
    redacted = HIGH_CONFIDENCE_JWT_RE
        .replace_all(&redacted, REDACTED_SECRET)
        .into_owned();
    charge(redacted.len())?;
    redacted = HIGH_CONFIDENCE_PRIVATE_KEY_RE
        .replace_all(&redacted, REDACTED_SECRET)
        .into_owned();
    charge(redacted.len().saturating_mul(4))?;
    redacted = redact_encoded_blobs_outside_urls(&redacted);
    Ok(redacted)
}

/// The name that can stand at a place of an argument, up to a sign that no name holds.
/// Words up to one such sign share its last part, so that is read once for them all.
#[derive(Default)]
struct NameParts {
    end: usize,
    last_blank: Option<usize>,
    last_part: usize,
    is_secret: bool,
}

impl NameParts {
    /// The length of the name of a secret ([`names_value`]) at `at`, if one is there.
    fn at(&mut self, text: &str, at: usize) -> Option<usize> {
        if at >= self.end {
            let name = text[at..].split(|c| "\"'\\,;(){}[]<>".contains(c)).next()?;
            self.end = at + name.len();
            self.last_blank = name.rfind(char::is_whitespace).map(|blank| at + blank);
            self.last_part = name.rfind('/').map_or(at, |slash| at + slash + 1);
            self.is_secret = names_value(&text[self.last_part..self.end]);
            note_reads(name.len());
        }
        let is_secret = if at > self.last_part {
            names_value(&text[at..self.end])
        } else {
            self.is_secret
        };
        let is_blank = self.last_blank.is_some_and(|blank| blank >= at);
        let is_name = is_secret && !is_blank && !starts_url(&text[at..self.end]);
        is_name.then_some(self.end - at)
    }
}

/// What stays of `argument`, the word after a package manager's command: the quotes and
/// signs of a list or an object that starts or ends in it, and the names there, since
/// they tell which of the words behind it are values (`["--password",`, then `"…"]`).
/// Empty for any other word.
fn structure_of(argument: &str) -> String {
    let is_sign = |c: char| "\"'\\[]{}(),:=<>".contains(c);
    let is_role =
        |word: &str, roles: &[&str]| roles.iter().any(|role| word.eq_ignore_ascii_case(role));
    // Of the word before it, whether it says that a name follows (`name="DB_PASSWORD"`).
    let mut names_next = false;
    let is_kept = |word: &str, before: &str, rest: &str, names_next: &mut bool| {
        let is_name = names_secret(word);
        let after = rest.trim_start_matches(['"', '\'', '\\']);
        let is_key = after.starts_with([':', '=']);
        *names_next = is_key && is_role(word, &["name", "key"]);
        is_key && (is_name || is_role(word, &["name", "key", "value"]))
            || is_name && word.starts_with('-')
            // The blank before its separator ends the argument: `"password = …`.
            || is_name && rest.is_empty() && before.ends_with(['"', '\''])
    };
    let mut kept = String::new();
    let mut holds_any = false;
    let mut rest = argument;
    let mut names = NameParts::default();
    while let Some(first) = rest.chars().next() {
        let end = if let Some(marker) = marker_at(rest, 0) {
            kept.push_str(&rest[..marker]);
            marker
        } else if is_sign(first) {
            holds_any |= "\"'[{".contains(first);
            kept.push(first);
            first.len_utf8()
        } else {
            let at = argument.len() - rest.len();
            let name = std::mem::take(&mut names_next).then(|| names.at(argument, at));
            let is_name = name.flatten();
            let end = if let Some(len) = is_name {
                len
            } else {
                rest.find(is_sign).unwrap_or(rest.len())
            };
            if is_name.is_some() || is_kept(&rest[..end], &kept, &rest[end..], &mut names_next) {
                holds_any = true;
                kept.push_str(&rest[..end]);
            }
            end
        };
        rest = &rest[end..];
    }
    if !holds_any {
        return String::new();
    }
    if argument.starts_with(|c| kept.starts_with(c)) {
        kept.insert(0, ' ');
    }
    kept
}

/// Masks what directly follows an escape: credentials, and runs the
/// encoded-blob rule reads.
fn redact_after_escapes(text: &str) -> Cow<'_, str> {
    if !may_hold_escape(text) {
        return Cow::Borrowed(text);
    }
    let masked = redact_escaped_credentials(text);
    let blobs = outside_urls(&masked, mask_blobs_after_escapes);
    if blobs == masked {
        masked
    } else {
        Cow::Owned(blobs)
    }
}

/// Whether the marker of a secret stands directly before what may be a path.
/// No path starts inside a word, so one directly after a credential shows
/// only once a marker replaced it. (`//` starts a URL.)
fn marker_precedes_path(text: &str) -> bool {
    text.match_indices(REDACTED_SECRET).any(|(at, marker)| {
        let rest = &text[at + marker.len()..];
        rest.starts_with(['/', '~']) && !rest.starts_with("//")
    })
}

/// Mask the credentials [`ESCAPED_CREDENTIAL_RE`] finds. The escape stays, and
/// so do `Bearer` or `Basic` and the space after it: without that space, a URL
/// before the escape would run on into the text after the credential.
fn redact_escaped_credentials(text: &str) -> Cow<'_, str> {
    ESCAPED_CREDENTIAL_RE.replace_all(text, |captures: &regex::Captures<'_>| {
        if is_escaped_credential(text, captures) {
            let scheme = captures.name("scheme").map_or("", |scheme| scheme.as_str());
            format!("{}{scheme}{REDACTED_SECRET}", &captures["escape"])
        } else {
            captures[0].to_string()
        }
    })
}

/// Whether an [`ESCAPED_CREDENTIAL_RE`] match in `text` is a credential still
/// to mask. All are but a value that already is all markers, and two kinds of
/// ordinary text after an [`OTHER_ESCAPE`]: prose such as the colored heading
/// `Basic configuration`, and the last word of a link
/// (`https://host/Visual%20Basic`) with the text after the link. A rejected
/// match hides no other, since no escape starts inside a credential.
fn is_escaped_credential(text: &str, captures: &regex::Captures<'_>) -> bool {
    let (Some(scheme), Some(value)) = (captures.name("scheme"), captures.name("value")) else {
        return true;
    };
    if is_all_markers(value.as_str()) {
        return false;
    }
    let Some(escape) = captures.name("other") else {
        return true;
    };
    let in_link = escape.as_str().starts_with('%') && ends_inside_url(&text[..escape.start()]);
    !in_link && !is_authorization_prose(scheme.as_str(), value.as_str())
}

fn is_all_markers(mut text: &str) -> bool {
    while let Some(rest) = REPLACEMENT_MARKERS
        .iter()
        .find_map(|marker| text.strip_prefix(marker))
    {
        text = rest;
    }
    text.is_empty()
}

/// Whether `text` ends inside a URL as [`URL_RE`] bounds one. Reads back to
/// the nearest space or quote only.
fn ends_inside_url(text: &str) -> bool {
    text.rsplit(|character: char| {
        character.is_whitespace() || matches!(character, '<' | '>' | '"' | '\'')
    })
    .next()
    .is_some_and(|run| run.contains("//"))
}

/// Whether `value` after `Basic` or `Bearer` reads as prose: an ordinary word,
/// which is an optional capital and then lowercase letters, shorter than a run
/// the encoded-blob rule reads. Words joined by hyphens count after `Basic`
/// only, whose credential is base64 and holds none.
fn is_authorization_prose(scheme: &str, value: &str) -> bool {
    const MAX_PROSE_BYTES: usize = 19;
    let word = |part: &str| {
        part.starts_with(|first: char| first.is_ascii_alphabetic())
            && part[1..].bytes().all(|byte| byte.is_ascii_lowercase())
    };
    value.len() <= MAX_PROSE_BYTES
        && if scheme.trim_end().eq_ignore_ascii_case("basic") {
            value.split('-').all(word)
        } else {
            word(value)
        }
}

/// Compatibility wrapper for existing evidence callers.
pub fn redact_sensitive_text(text: &str) -> String {
    PrivacySanitizer::sanitize(SanitizationContext::Evidence, text)
}

/// Input processed by [`redact_multiline_bounded`]; longer text is cut with
/// the fail-closed rule and reported as truncated.
pub(crate) const MAX_MULTILINE_INPUT_BYTES: usize = 256 * 1024;
/// Newline cuts tried per chunk before the chunk fails closed.
const MAX_CUT_PROBES: usize = 64;
/// Bytes the path guard may scan past a cut before treating it as unsafe.
const MAX_CUT_PATH_SCAN_BYTES: usize = 4096;
/// Re-redaction rounds allowed to reach a fixed point.
const MAX_MULTILINE_FIXED_POINT_ROUNDS: usize = 4;

/// Words whose presence at the end of a line lets a later pass continue
/// across the following newline: secret keys and flags (the assignment
/// scanner skips newlines between key, separator and value), the label,
/// bearer, private-key-phrase and decoder patterns (`\s+` between words), and
/// package-manager names (`\s+` before the subcommand).
const CUT_GUARD_WORDS: [&str; 22] = [
    "basic", "private", "rsa", "openssh", "ec", "dsa", "api", "base64", "npm", "pnpm", "yarn",
    "bun", "pip", "pipx", "uv", "cargo", "go", "brew", "apt", "aptget", "dnf", "yum",
];
const PACKAGE_MANAGER_WORDS: [&str; 14] = [
    "npm", "pnpm", "yarn", "bun", "pip", "pipx", "uv", "cargo", "go", "brew", "apt", "aptget",
    "dnf", "yum",
];
const PACKAGE_MANAGER_SUBCOMMANDS: [&str; 7] = ["install", "add", "i", "get", "run", "create", "x"];
/// Attempts to back a fitted cut off to an earlier word boundary.
const MAX_FIT_ATTEMPTS: usize = 64;

/// The guard word lists as case-insensitive suffix patterns. The passes they
/// mirror match their words with the same engine and `(?i)` (Unicode simple
/// case folding, so `ſ` is `s` and `K` (Kelvin) is `k`), so a guard built from
/// the same list accepts every spelling its pass accepts.
static CUT_GUARD_WORD_RE: LazyLock<Regex> = LazyLock::new(|| word_suffix_regex(&CUT_GUARD_WORDS));
static SECRET_KEY_WORD_RE: LazyLock<Regex> = LazyLock::new(|| word_suffix_regex(&SECRET_KEY_WORDS));
static PACKAGE_MANAGER_WORD_RE: LazyLock<Regex> =
    LazyLock::new(|| word_suffix_regex(&PACKAGE_MANAGER_WORDS));
static PACKAGE_MANAGER_SUBCOMMAND_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?i)\A(?:{})\z",
        PACKAGE_MANAGER_SUBCOMMANDS.join("|")
    ))
    .expect("package manager subcommand regex")
});

fn word_suffix_regex(words: &[&str]) -> Regex {
    Regex::new(&format!(r"(?i)(?:{})\z", words.join("|"))).expect("guard word regex")
}

/// Multi-line redaction for transcript records, which may exceed the
/// single-call input bound. Line breaks are kept, other whitespace runs in a
/// line collapse to one space, and the result is cut to `max_output_bytes`
/// (at most [`MAX_INPUT_BYTES`]). Returns the text and whether anything was
/// withheld.
///
/// Text that fits one sanitizer call is redacted by that one call, so it
/// hides everything the single call hides. Longer text is redacted in chunks.
/// Soundness argument for the chunking:
///
/// 1. The URL passes run on each line first, then private key blocks are
///    removed from the whole bounded, URL-passed input, so no armor or body is
///    left to straddle a cut. This is the order of one sanitizer call (URL
///    passes, then the block pass), so the block pass replaces what it would
///    in that call (plus blocks that span a cut) and never hides URL text
///    from the URL passes.
/// 2. Chunks end only at a newline, which is dropped and re-joined. The
///    URL passes never cross a newline, so the text every later pass reads
///    (`U`) is the line-wise join of each line's URL-pass output, and a chunk
///    redacts to its part of the whole when no later pattern match spans the
///    newline. Every anchor (`^`, `$`, `\b`, the path lead and boundary
///    classes, the encoded-candidate boundary) treats start or end of text
///    like a newline.
/// 3. A newline is cut only when, read on `U`, nothing can span it. Every
///    construct that can is listed here with the condition that rules it
///    out:
///    - Assignment keys, separators and values joined by whitespace
///      (`skip_assignment_whitespace` crosses newlines), flags, quoted and
///      escape-decoded keys: the text before the newline must not end in a
///      possible secret key (a key-character run ending in a secret word, a
///      quote, or a token holding `\`), nor in `=`/`:` after one.
///    - Block scalar continuation (indented or empty lines, including
///      escape-decoded indentation): the next line must start with a
///      character that is neither whitespace nor `\`.
///    - The label, bearer, private-key-phrase, decoder and package-manager
///      patterns (`\s+` between fixed words, and `(\s+\S+)?` after a
///      subcommand): the line must not end in one of [`CUT_GUARD_WORDS`] or
///      in a package-manager subcommand after a package-manager word.
///      Words are compared by regexes built from the same lists with the
///      passes' `(?i)` folding, over runs of Unicode letters and digits.
///    - Private key blocks decoded from encoded URLs (`\s` in the armor,
///      `.*?` to the end): no block may be open at the cut and no partial
///      armor may end the line.
///    - Windows and POSIX directory components joined by whitespace: one
///      side of the newline is a character no component holds, or no `/`
///      or `\` lies between the chunk start and the cut without such a
///      character in between, or none follows the cut before one.
///
///    Token, URL, path-file and blob patterns hold no whitespace.
/// 4. Later passes cannot create a join: replacements end in `]` or keep
///    their last character, and markers hold no path separator.
/// 5. With no safe newline within the chunk bound, and at the input bound,
///    the text fails closed: the cut fragment (quote aware) is dropped, then
///    everything from the first `/`, `\` or `%` in the trailing run without
///    a path-stopping character (with a drive letter and colon before it),
///    so no visible text depends on what was cut.
///
/// The joined text is kept to one sanitizer call by dropping trailing chunks
/// at their joins, re-redacted until it is a fixed point, and only then cut
/// to `max_output_bytes`: a cut backs off to an earlier word
/// boundary until the result is itself a fixed point. A prefix of fully
/// redacted text shows nothing the full text hides. Below 11 bytes a cut
/// record is empty; below 13 it shows only `[truncated]`.
#[doc(hidden)]
pub fn redact_multiline_bounded(text: &str, max_output_bytes: usize) -> (String, bool) {
    redact_multiline_with_limits(
        text,
        max_output_bytes,
        MAX_INPUT_BYTES,
        MAX_MULTILINE_INPUT_BYTES,
    )
}

/// Session text at the end of its passes, shown as it is, which `truncated` says
/// was cut.
fn session_end(text: String, truncated: bool) -> End {
    End::Final(EvidenceExcerpt {
        elided_after: truncated,
        ..EvidenceExcerpt::whole(text)
    })
}

/// Covered session text as its passes read it again: without the suffix of a cut,
/// which they add back.
fn without_cut(text: &str, truncated: bool) -> &str {
    let kept = text.strip_suffix(TRUNCATED_SUFFIX).filter(|_| truncated);
    kept.map_or(text, str::trim_end)
}

/// [`redact_multiline_bounded`] without an output bound: the whole text, up
/// to the input bound, redacted in chunks and never cut to an output size. Line
/// breaks are kept and other whitespace runs in a line collapse to one space.
/// Returns the text and whether anything was withheld; withheld text ends in
/// the truncation suffix (alone when nothing could be kept). The last step
/// reads the redacted text again the same way, and markers can make it longer
/// than the input bound or leave a chunk without a safe cut: where that step
/// masks something in such a text, it is cut where its reading cuts it
/// ([`cover()`]).
///
/// Chunks end at a newline when one is safe, by the argument of
/// [`redact_multiline_bounded`]. A line that has none within the chunk bound
/// may also be cut at a run of spaces inside it. Those cuts need more than a
/// newline cut, because some constructs cross spaces but never a newline:
///
/// - Assignment values: an authorization value runs to the end of its line
///   or a `;`, a quoted value to its closing quote, and a quoted key may hold
///   spaces. The assignment scanner reads only the text after the offset it
///   tries. A key ends on the line it starts on (a quoted one closes there
///   or not at all), and so does a value, except a quoted one that closes up
///   to [`MAX_QUOTED_VALUE_BREAKS`] lines later; the whitespace between a
///   key, its separator and its value may hold newlines. So the scanner is
///   run over the URL-passed text from the chunk start to the end of the
///   line that holds the chunk bound, then over any blank lines to the end
///   of the next line with text and that many lines more, and a cut is
///   refused inside any assignment it finds; an assignment that reaches the
///   end of that scan (a value on a later line still, or a block value)
///   counts as open. Without one spanning the cut, both sides scan as they
///   do joined. A newline cut is refused inside a quoted value the same way
///   (`quoted_values`), and a chunk that fails closed drops a quoted value
///   that is still open at its end and may close after it.
/// - Paths: a Windows path's last component extends across spaces to a word
///   with an extension, and directories hold spaces. Every path starts with
///   `/` or `\`, and no component holds a path stop, so a cut is refused
///   when a separator follows the last path stop (or the chunk start) before
///   it.
/// - Everything a newline cut refuses (keys and their separators, the word
///   patterns, partial private key armor), and a `\` after the cut, which may
///   be an escape.
///
/// URL passes are split-invariant at a space as at a newline: no URL or
/// encoded-URL candidate holds whitespace, and their boundaries treat a
/// space like the start of text. A cut whose URL-passed left side is not a
/// prefix of the URL-passed chunk is refused. Only the latest 64 candidate
/// cuts of each kind are tried, and the guards are conservative: where none
/// can be shown safe within the chunk bound, the text fails closed as
/// [`redact_multiline_bounded`] does.
///
/// As a second check, every two adjacent chunks are redacted again by one
/// call over their source text; where that differs from their outputs
/// joined, the text is withheld from the first of the two on. This covers
/// a construct within two chunks, not a wider one.
///
/// This reads the raw text, once. Redacting its result again can cut that: the
/// markers of [`mask_all`], which come last, move where the chunks end.
#[doc(hidden)]
pub fn redact_multiline_full(text: &str) -> (String, bool) {
    redact_multiline_full_with_limits(text, MAX_INPUT_BYTES, MAX_MULTILINE_INPUT_BYTES)
}

fn redact_multiline_full_with_limits(
    text: &str,
    chunk_limit: usize,
    input_limit: usize,
) -> (String, bool) {
    let full = FullSessionText::new(text, chunk_limit, input_limit);
    let source = Source::new(&full.input);
    let values = full.cover_values(&source);
    let read = |text: &str, truncated| full.read(text, truncated);
    let covered = beside_script(values, &source, read, |_| ());
    // A name can stand after the cut.
    let named = Neighbours::around(text, 0..text.len().min(input_limit));
    (mask_all(covered.text, &named), covered.elided_after)
}

/// [`redact_multiline_full`]'s text without the marker over a token beside a
/// letter of another script (see [`cover()`]): such a marker splits a word into
/// parts a command does not show on their own. Once before [`mask_all`], and
/// once after it.
fn redact_multiline_full_values(text: &str) -> [String; 2] {
    let full = FullSessionText::new(text, MAX_INPUT_BYTES, MAX_MULTILINE_INPUT_BYTES);
    let values = full.cover_values(&Source::new(&full.input));
    let end = values.unwrap_or_else(|end| end).text;
    let named = Neighbours::around(text, 0..text.len().min(MAX_MULTILINE_INPUT_BYTES));
    [end.clone(), mask_all(end, &named)]
}

/// Session text that [`redact_multiline_full`] redacts, in chunks of at most
/// `chunk_limit` bytes.
struct FullSessionText {
    /// The text the passes read ([`multiline_input`]), and whether that left text
    /// out.
    input: String,
    over: bool,
    chunk_limit: usize,
    input_limit: usize,
}

impl FullSessionText {
    fn new(text: &str, chunk_limit: usize, input_limit: usize) -> Self {
        let (input, over) = multiline_input(text, input_limit);
        Self {
            input,
            over,
            chunk_limit,
            input_limit,
        }
    }

    /// What the passes leave of the text, with a marker over what they leave
    /// readable of a value ([`cover_values`]): `Err` with the text as they left it
    /// where that does not settle. `source` reads `input`.
    fn cover_values(&self, source: &Source) -> Result<EvidenceExcerpt, EvidenceExcerpt> {
        let (body, truncated) =
            redact_multiline_full_uncovered(&self.input, self.over, self.chunk_limit);
        let read = |text: &str, truncated| self.read(text, truncated);
        let end = session_end(body, truncated);
        cover_values(end, Vec::new(), None, source, read, |_| ())
    }

    /// What the passes make of `text`, a covered text that `truncated` says was
    /// cut, read up to the input bound like the text itself, and whether it is
    /// cut now.
    fn read(&self, text: &str, truncated: bool) -> (String, bool) {
        let (input, over) = multiline_input(without_cut(text, truncated), self.input_limit);
        let (mut body, cut) = redact_multiline_full_uncovered(&input, over, self.chunk_limit);
        if truncated && !cut {
            mark_truncated(&mut body);
        }
        (body, truncated || cut)
    }
}

/// What the passes leave of `bounded`, a text's [`multiline_input`], and whether
/// the text was cut (`over`, or here).
fn redact_multiline_full_uncovered(
    bounded: &str,
    over: bool,
    chunk_limit: usize,
) -> (String, bool) {
    let (mut body, truncated) = if bounded.len() <= chunk_limit {
        (redact_multiline_chunk(bounded), over)
    } else {
        let chunked = redact_chunks(bounded, chunk_limit, None, true);
        (chunked.body, over || chunked.truncated)
    };
    if truncated {
        mark_truncated(&mut body);
    }
    (body, truncated)
}

fn mark_truncated(body: &mut String) {
    body.truncate(body.trim_end().len());
    if !body.is_empty() {
        body.push(' ');
    }
    body.push_str(TRUNCATED_SUFFIX);
}

/// Redacted chunks of `bounded` joined at verified cuts.
struct Chunked {
    body: String,
    /// Offsets in `body` of the newlines or spaces that join chunks.
    joins: Vec<usize>,
    truncated: bool,
}

/// One redacted chunk: its range in the pre-passed source and in `body`.
struct Piece {
    source: std::ops::Range<usize>,
    body: std::ops::Range<usize>,
    /// The chunk as one reading leaves it, before [`mask_after_escapes`].
    once: String,
}

/// Redact text longer than one chunk, chunk by chunk, stopping once `body`
/// passes `max_body`. With `intraline` (full transcripts), chunks may also
/// end inside a line, and every cut is then checked again (see
/// [`first_unequal_cut`]).
fn redact_chunks(
    bounded: &str,
    chunk_limit: usize,
    max_body: Option<usize>,
    intraline: bool,
) -> Chunked {
    let url_passed = bounded
        .split('\n')
        .map(url_pass_line)
        .collect::<Vec<_>>()
        .join("\n");
    let source = PRIVATE_KEY_BLOCK_RE.replace_all(&url_passed, REDACTED_SECRET);
    let mut lines = MultilineSource::new(&source, chunk_limit);
    lines.intraline = intraline;
    let mut chunked = Chunked {
        body: String::new(),
        joins: Vec::new(),
        truncated: false,
    };
    let mut pieces = Vec::new();
    let mut push = |chunked: &mut Chunked, range: std::ops::Range<usize>| {
        let start = chunked.body.len();
        let first = read_once(SanitizationContext::Evidence, &source[range.clone()]);
        let once = collapse_intraline_whitespace(&first);
        let (masked, _) = mask_after_escapes(SanitizationContext::Evidence, first);
        chunked
            .body
            .push_str(&collapse_intraline_whitespace(&masked));
        pieces.push(Piece {
            source: range,
            body: start..chunked.body.len(),
            once,
        });
    };
    let mut base = 0;
    let mut joiner = None;
    loop {
        if let Some(joiner) = joiner {
            chunked.joins.push(chunked.body.len());
            chunked.body.push(joiner);
        }
        match lines.next_chunk(base) {
            MultilineChunk::Rest => {
                push(&mut chunked, base..source.len());
                break;
            }
            MultilineChunk::Cut { end, resume, join } => {
                push(&mut chunked, base..end);
                base = resume;
                joiner = Some(join);
                if max_body.is_some_and(|max| chunked.body.len() > max) {
                    chunked.truncated = true;
                    break;
                }
            }
            MultilineChunk::FailClosed(window) => {
                let start = window.as_ptr() as usize - source.as_ptr() as usize;
                push(
                    &mut chunked,
                    start..start + fail_closed_prefix(window).len(),
                );
                chunked.truncated = true;
                break;
            }
        }
    }
    if intraline && let Some(from) = first_unequal_cut(&source, &chunked.body, &pieces) {
        chunked.body.truncate(from);
        chunked.truncated = true;
    }
    chunked
}

/// Defense in depth for the cut guards: two adjacent chunks read as one must
/// give their two readings joined. Where they do not, a cut was not as safe
/// as its guards claim, and the text is withheld from the first chunk of that
/// pair on, since a value split at the cut could show its first part in that
/// chunk. Each check is one reading of at most two chunks of input. A
/// construct wider than two chunks is checked only in part. What
/// [`mask_after_escapes`] does is left out: it reads each chunk as often as
/// that chunk needs, which says nothing about the cut.
fn first_unequal_cut(source: &str, body: &str, pieces: &[Piece]) -> Option<usize> {
    pieces.windows(2).find_map(|pair| {
        let (first, second) = (&pair[0], &pair[1]);
        let both = &source[first.source.start..second.source.end];
        let together =
            collapse_intraline_whitespace(&read_once(SanitizationContext::Evidence, both));
        let join = &body[first.body.end..second.body.start];
        let apart = [&first.once, join, &second.once].concat();
        (together.trim() != apart.trim()).then_some(first.body.start)
    })
}

fn redact_multiline_with_limits(
    text: &str,
    max_output_bytes: usize,
    chunk_limit: usize,
    input_limit: usize,
) -> (String, bool) {
    let redact = |text: &str, truncated| {
        redact_multiline_unnamed(text, truncated, max_output_bytes, chunk_limit, input_limit)
    };
    let (end, truncated) = redact(text, false);
    let end = EvidenceExcerpt {
        elided_after: truncated,
        ..EvidenceExcerpt::whole(end)
    };
    // A name can stand after the cut.
    let named = Neighbours::around(text, 0..text.len().min(input_limit));
    let again = |text: &str, truncated| redact(without_cut(text, truncated), truncated);
    let fit = |found: &mut EvidenceExcerpt| {
        let end = floor_char_boundary(&found.text, max_output_bytes.min(MAX_INPUT_BYTES));
        found.text.truncate(end);
    };
    let masked = mask_neighbours(end, Vec::new(), &named, again, fit);
    (masked.text, masked.elided_after)
}

/// [`redact_multiline_with_limits`] before its last step, [`mask_neighbours`], of a
/// text that was cut before, or not.
fn redact_multiline_unnamed(
    text: &str,
    truncated: bool,
    max_output_bytes: usize,
    chunk_limit: usize,
    input_limit: usize,
) -> (String, bool) {
    let maximum = max_output_bytes.min(MAX_INPUT_BYTES);
    let (input, over) = multiline_input(text, input_limit);
    let over = over || truncated;
    let (text, truncated) = redact_multiline_uncovered(&input, over, max_output_bytes, chunk_limit);
    let read = |text: &str, truncated| {
        redact_then_fit(without_cut(text, truncated).to_owned(), truncated, maximum)
    };
    let end = session_end(text, truncated);
    let covered = cover(end, Vec::new(), None, &Source::new(&input), read, |_| ());
    (covered.text, covered.elided_after)
}

/// What the passes leave of `bounded`, a text's [`multiline_input`], cut to fit.
fn redact_multiline_uncovered(
    bounded: &str,
    over: bool,
    max_output_bytes: usize,
    chunk_limit: usize,
) -> (String, bool) {
    let max_output_bytes = max_output_bytes.min(MAX_INPUT_BYTES);
    if max_output_bytes == 0 {
        return (String::new(), over || !bounded.is_empty());
    }
    let mut truncated = over;

    // Offsets in `body` of the newlines that join chunks: verified safe cuts.
    let (body, mut joins) = if bounded.len() <= chunk_limit {
        // One sanitizer call: exactly what the single call hides.
        (redact_multiline_chunk(bounded), Vec::new())
    } else {
        let chunked = redact_chunks(bounded, chunk_limit, Some(max_output_bytes), false);
        truncated |= chunked.truncated;
        (chunked.body, chunked.joins)
    };

    // Keep at most one sanitizer call of joined text: drop trailing chunks at
    // their joins, which are safe cuts. A single chunk that redaction grew
    // past the bound is cut at a word boundary: a prefix of a complete
    // redaction shows only what it shows.
    let mut text = body;
    while text.len() > MAX_INPUT_BYTES
        && let Some(join) = joins.pop()
    {
        text.truncate(join);
        truncated = true;
    }
    if text.len() > MAX_INPUT_BYTES {
        let end = word_boundary_at_or_before(&text, MAX_INPUT_BYTES);
        text.truncate(end);
        truncated = true;
    }
    redact_then_fit(text, truncated, max_output_bytes)
}

/// Redact joined text to a fixed point before anything is cut to fit, so a
/// cut never falls inside a match that only the whole text completes.
fn redact_then_fit(mut text: String, truncated: bool, maximum: usize) -> (String, bool) {
    for _ in 0..MAX_MULTILINE_FIXED_POINT_ROUNDS {
        let again = redact_multiline_chunk(&text);
        if again == text {
            return fit_multiline(text, truncated, maximum);
        }
        text = again;
    }
    // No fixed point within the bound: withhold the text.
    (withheld(maximum), true)
}

/// The text that the passes of session text read, and that the last step reads
/// to tell a value: its newlines normalized, up to `input_limit` bytes, and
/// where that cuts it, without the fragment the cut falls in. Returns whether
/// text was left out.
fn multiline_input(text: &str, input_limit: usize) -> (String, bool) {
    let (mut normalized, over) = normalize_newlines_bounded(text, input_limit);
    if over {
        let window = &normalized[..floor_char_boundary(&normalized, input_limit)];
        let end = fail_closed_prefix(window).len();
        normalized.truncate(end);
    }
    (normalized, over)
}

/// Newlines normalized to `\n`, stopping once the output passes `limit`
/// bytes, so the work is bounded by the input cap. A `\r\n` that straddles
/// the cap is read whole. Returns whether text was left out.
fn normalize_newlines_bounded(text: &str, limit: usize) -> (String, bool) {
    let mut out = String::with_capacity(text.len().min(limit.saturating_add(4)));
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        if out.len() > limit {
            return (out, true);
        }
        if character == '\r' {
            characters.next_if_eq(&'\n');
            out.push('\n');
        } else {
            out.push(character);
        }
    }
    let over = out.len() > limit;
    (out, over)
}

/// One sanitizer call over a chunk within the input bound, then the
/// transcript whitespace rule.
fn redact_multiline_chunk(chunk: &str) -> String {
    let first = read_once(SanitizationContext::Evidence, chunk);
    let (masked, _) = mask_after_escapes(SanitizationContext::Evidence, first);
    collapse_intraline_whitespace(&masked)
}

/// The URL passes of [`redact_bounded`], which every later pass reads.
fn url_pass_line(line: &str) -> String {
    let mut charge = |_: usize| Ok::<_, std::convert::Infallible>(());
    let decoded =
        redact_encoded_url_candidates(line, &mut charge).unwrap_or_else(|never| match never {});
    redact_urls_at_depth(&decoded, 0, &mut charge).unwrap_or_else(|never| match never {})
}

fn collapse_intraline_whitespace(text: &str) -> String {
    text.split('\n')
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Cut fully redacted text to `maximum`, never through a marker, and mark a
/// cut or earlier truncation with the truncation suffix. A cut that the passes
/// read otherwise (the suffix completes a pattern) backs off to the previous
/// word boundary; with nothing left, only the suffix remains. A cut that only
/// [`mask_after_escapes`] changes is masked and fitted again, since text that
/// settles only once it is cut would do so at every boundary.
fn fit_multiline(mut text: String, truncated: bool, maximum: usize) -> (String, bool) {
    if !truncated && text.len() <= maximum {
        return (text, false);
    }
    let room = maximum.saturating_sub(TRUNCATED_SUFFIX.len() + 1);
    let mut end = floor_char_boundary(&text, room);
    for _ in 0..MAX_FIT_ATTEMPTS {
        end = before_open_marker(&text, end);
        let kept = text[..end].trim_end();
        if kept.is_empty() {
            break;
        }
        let fitted = format!("{kept} {TRUNCATED_SUFFIX}");
        let first = read_once(SanitizationContext::Evidence, &fitted);
        if collapse_intraline_whitespace(&first) != fitted {
            end = previous_word_boundary(&text, end);
            continue;
        }
        let (masked, _) = mask_after_escapes(SanitizationContext::Evidence, first);
        let masked = collapse_intraline_whitespace(&masked);
        if masked == fitted {
            return (fitted, true);
        }
        text = masked;
        text.truncate(text.trim_end_matches(TRUNCATED_SUFFIX).len());
        end = floor_char_boundary(&text, room);
    }
    (withheld(maximum), true)
}

/// The truncation suffix alone, or nothing when even that does not fit.
fn withheld(maximum: usize) -> String {
    if maximum >= TRUNCATED_SUFFIX.len() {
        TRUNCATED_SUFFIX.to_owned()
    } else {
        String::new()
    }
}

/// The largest offset below `end` that is not inside a run of letters and
/// digits.
fn previous_word_boundary(text: &str, end: usize) -> usize {
    let mut characters = text[..end].char_indices().rev().peekable();
    let Some((mut at, mut current)) = characters.next() else {
        return 0;
    };
    for (offset, previous) in characters {
        if !(previous.is_alphanumeric() && current.is_alphanumeric()) {
            break;
        }
        at = offset;
        current = previous;
    }
    at
}

/// `end`, or the start of the replacement marker (`[...]`) it falls inside.
fn before_open_marker(text: &str, end: usize) -> usize {
    match text[..end].rfind('[') {
        Some(open) if !text[open..end].contains(']') && text[open..].contains(']') => open,
        _ => end,
    }
}

/// The largest word boundary at or before `limit`, outside a marker.
fn word_boundary_at_or_before(text: &str, limit: usize) -> usize {
    let end = floor_char_boundary(text, limit);
    if end >= text.len() {
        return text.len();
    }
    let end = before_open_marker(text, end);
    let inside = text[..end]
        .chars()
        .next_back()
        .is_some_and(char::is_alphanumeric)
        && text[end..]
            .chars()
            .next()
            .is_some_and(char::is_alphanumeric);
    if inside {
        previous_word_boundary(text, end)
    } else {
        end
    }
}

/// Keep only text whose redaction cannot depend on what follows `window`:
/// drop the fragment the cut falls in (quote aware), then everything from
/// the first `/`, `\` or `%` in the trailing run that holds no character a
/// path component excludes. A path or encoded URL that could continue past
/// the cut therefore never shows a component.
fn fail_closed_prefix(window: &str) -> &str {
    let mut end = truncated_fragment_start(window, window.len()).unwrap_or(window.len());
    let unbudgeted = &mut |_| Ok::<_, std::convert::Infallible>(());
    if let Ok(Some(open)) = open_value_start(&window[..end], unbudgeted) {
        end = open;
    }
    let run_start = window[..end]
        .char_indices()
        .rev()
        .find(|(_, character)| is_path_stop(*character))
        .map_or(0, |(offset, character)| offset + character.len_utf8());
    if let Some(offset) = window[run_start..end].find(['/', '\\', '%']) {
        end = run_start + offset;
        // A drive (`C:`) before the separator belongs to the path.
        let mut tail = window[..end].chars().rev();
        if tail.next() == Some(':') && tail.next().is_some_and(char::is_alphabetic) {
            end = window[..end - 1]
                .char_indices()
                .next_back()
                .map_or(0, |(offset, _)| offset);
        }
    }
    &window[..end]
}

/// A character excluded from every Windows and POSIX path component, other
/// than whitespace and separators.
fn is_path_stop(character: char) -> bool {
    matches!(
        character,
        '<' | '>'
            | '"'
            | '\''
            | '`'
            | ','
            | ';'
            | '('
            | ')'
            | '['
            | ']'
            | '{'
            | '}'
            | ':'
            | '&'
            | '|'
    )
}

enum MultilineChunk<'a> {
    /// The rest of the text fits one chunk.
    Rest,
    /// The chunk ends at `end`; the next starts at `resume`, joined by `join`
    /// (a newline, or a space for a cut inside a line).
    Cut {
        end: usize,
        resume: usize,
        join: char,
    },
    /// No safe cut within the bound: fail closed on this window.
    FailClosed(&'a str),
}

struct MultilineSource<'a> {
    text: &'a str,
    /// Byte ranges of the lines, without their newlines.
    lines: Vec<(usize, usize)>,
    /// URL-pass output per line, computed on demand; `None` for a line
    /// longer than a chunk, which is never read.
    url_passed: Vec<Option<Option<String>>>,
    chunk_limit: usize,
    /// Whether a chunk may also end at a run of spaces inside a line.
    intraline: bool,
    /// The assignment scan of the last cut inside a line, reused by the
    /// chunks after it on the same line.
    scan: Option<AssignmentScan>,
}

/// Assignment spans over the URL-passed text from `origin` to `end`, in
/// offsets of that text; a span that may run past `end` reaches `MAX`.
struct AssignmentScan {
    origin: usize,
    end: usize,
    scanned: String,
    spans: Vec<(usize, usize)>,
    /// The start of the last chunk, and where that is in `scanned`.
    reached: (usize, usize),
}

impl<'a> MultilineSource<'a> {
    fn new(text: &'a str, chunk_limit: usize) -> Self {
        let mut lines = Vec::new();
        let mut start = 0;
        for (offset, _) in text.match_indices('\n') {
            lines.push((start, offset));
            start = offset + 1;
        }
        lines.push((start, text.len()));
        let url_passed = vec![None; lines.len()];
        Self {
            text,
            lines,
            url_passed,
            chunk_limit: chunk_limit.max(1),
            intraline: false,
            scan: None,
        }
    }

    fn url_passed(&mut self, line: usize) -> Option<&str> {
        if self.url_passed[line].is_none() {
            let (start, end) = self.lines[line];
            let passed =
                (end - start <= self.chunk_limit).then(|| url_pass_line(&self.text[start..end]));
            self.url_passed[line] = Some(passed);
        }
        self.url_passed[line]
            .as_ref()
            .and_then(|passed| passed.as_deref())
    }

    /// The index of the line that holds byte `offset`.
    fn line_at(&self, offset: usize) -> usize {
        self.lines.partition_point(|(_, end)| *end < offset)
    }

    /// The URL-pass output of `text[start..end]`, line by line.
    fn passed_range(&self, start: usize, end: usize) -> String {
        self.text[start..end]
            .split('\n')
            .map(url_pass_line)
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The chunk that starts at byte `base`, the start of a line or of a
    /// word after a cut inside a line.
    fn next_chunk(&mut self, base: usize) -> MultilineChunk<'a> {
        if self.text.len() - base <= self.chunk_limit {
            return MultilineChunk::Rest;
        }
        let window = &self.text[base..floor_char_boundary(self.text, base + self.chunk_limit)];
        let first = self.line_at(base);
        if let Some(cut) = self.newline_cut(base, first) {
            return cut;
        }
        if self.intraline
            && let Some(cut) = self.intraline_cut(base, window.len())
        {
            return cut;
        }
        MultilineChunk::FailClosed(window)
    }

    /// The latest safe newline within the chunk bound.
    fn newline_cut(&mut self, base: usize, first: usize) -> Option<MultilineChunk<'a>> {
        let last_fitting = (first..self.lines.len() - 1)
            .take_while(|line| self.lines[*line].1 - base <= self.chunk_limit)
            .last()?;
        let mut left = String::new();
        let mut left_ends = Vec::with_capacity(last_fitting + 1 - first);
        for line in first..=last_fitting {
            if line > first {
                left.push('\n');
            }
            if line == first && base > self.lines[first].0 {
                left.push_str(&url_pass_line(&self.text[base..self.lines[first].1]));
            } else {
                let passed = self
                    .url_passed(line)
                    .expect("a line inside a chunk is URL-passed");
                left.push_str(passed);
            }
            left_ends.push(left.len());
        }
        let quoted = self.quoted_values(base, last_fitting, &left);
        for line in (first..=last_fitting).rev().take(MAX_CUT_PROBES) {
            let at = left_ends[line - first];
            let inside = |(from, to): &(usize, usize)| *from < at && at + 1 < *to;
            if quoted.as_ref().is_none_or(|spans| spans.iter().any(inside)) {
                continue;
            }
            if self.cut_is_safe(&left[..at], line + 1) {
                return Some(MultilineChunk::Cut {
                    end: self.lines[line].1,
                    resume: self.lines[line + 1].0,
                    join: '\n',
                });
            }
        }
        None
    }

    /// The assignments that a newline cut between `base` and the end of line
    /// `last_fitting` may split, in offsets of `left`, the URL-passed text up
    /// to that end: a quoted value closes up to [`MAX_QUOTED_VALUE_BREAKS`]
    /// lines on. The scan reads as far as [`Self::assignment_reach`] from that
    /// end, but no more than a chunk past it; one that reaches the end of the
    /// scan short of the text counts as open. Empty where `left` holds no
    /// quote and no escape that may decode to one, and `None` where the scan
    /// does not read `left` as it is, which refuses every cut.
    fn quoted_values(
        &self,
        base: usize,
        last_fitting: usize,
        left: &str,
    ) -> Option<Vec<(usize, usize)>> {
        if !left.contains(['"', '\'', '\\']) {
            return Some(Vec::new());
        }
        let cut = self.lines[last_fitting].1;
        let mut end = self.assignment_reach(cut);
        let most = floor_char_boundary(self.text, cut + self.chunk_limit);
        if end > most {
            end = self.text[cut..most].rfind('\n').map_or(cut, |at| cut + at);
        }
        let scanned = self.passed_range(base, end);
        if !scanned.starts_with(left) {
            return None;
        }
        let open = end < self.text.len();
        let spans = assignment_spans(&scanned).into_iter().map(|(from, to)| {
            (
                from,
                if open && to >= scanned.len() {
                    usize::MAX
                } else {
                    to
                },
            )
        });
        Some(spans.collect())
    }

    /// The latest safe run of spaces inside a line within the first `window`
    /// bytes after `base`.
    fn intraline_cut(&mut self, base: usize, window: usize) -> Option<MultilineChunk<'a>> {
        // Space runs that hold no newline, as (start, end), latest first. A
        // run may end past the window; the chunk before it still fits.
        let mut runs = Vec::new();
        let mut run_start = None;
        let mut has_newline = false;
        for (offset, character) in self.text[base..].char_indices() {
            if run_start.is_none() && offset >= window {
                break;
            }
            if character.is_whitespace() {
                if run_start.is_none() {
                    run_start = Some(offset);
                    has_newline = false;
                }
                has_newline |= character == '\n';
            } else if let Some(start) = run_start.take()
                && start > 0
                && !has_newline
            {
                runs.push((base + start, base + offset));
            }
        }
        if runs.is_empty() {
            return None;
        }
        // Assignment spans as far as an assignment that starts in the window
        // can reach (see `assignment_reach`); a span that reaches the end of
        // a scan short of the text may run on, so it reaches everything
        // after it.
        let scan_end = self.assignment_reach(base + window);
        self.cache_assignment_scan(base, scan_end);
        let mut scan = self.scan.take().expect("assignment scan is cached");
        // Offset of `base` in the scanned text (split-invariance at a space).
        // Read on from the last chunk: from the origin, a long line would be
        // read once for each of its chunks.
        let (reached, reached_at) = scan.reached;
        let before = self.passed_range(reached, base);
        let base_at = scan.scanned[reached_at..]
            .starts_with(before.as_str())
            .then_some(reached_at + before.len());
        if let Some(base_at) = base_at {
            scan.reached = (base, base_at);
        }
        let cut =
            base_at.and_then(|base_at| self.probe_intraline_runs(base, &runs, &scan, base_at));
        self.scan = Some(scan);
        cut
    }

    /// The end of the text an assignment the scanner starts before `from`
    /// can read, short of a block value. The scanner reads a key, which
    /// ends on its own line (a quoted key closes there or not at all), then
    /// whitespace including newlines, before any separator. So the scan
    /// runs past the end of the line that holds `from` over blank lines, as
    /// the scanner reads them (URL-passed and escape-decoded), to the end of
    /// the next line with anything on it, and then over the
    /// [`MAX_QUOTED_VALUE_BREAKS`] lines a quoted value opened there may run
    /// over to its closing quote. Any other value ends on the line it starts
    /// on; one that starts later still, after a separator, or a quoted one
    /// that may close past the scan, leaves the assignment running to the
    /// end of the scan, so it counts as open.
    fn assignment_reach(&self, from: usize) -> usize {
        let text = self.text;
        let line_end = |at: usize| {
            text[at..]
                .find('\n')
                .map_or(text.len(), |offset| at + offset)
        };
        let mut end = line_end(from);
        while end < text.len() {
            let start = end + 1;
            end = line_end(start);
            let passed = url_pass_line(&text[start..end]);
            let decoded = decode_assignment_syntax(&passed);
            let line = decoded
                .as_ref()
                .map_or(passed.as_str(), |decoded| decoded.text.as_str());
            if !line.trim().is_empty() {
                break;
            }
        }
        for _ in 0..MAX_QUOTED_VALUE_BREAKS {
            if end >= text.len() {
                break;
            }
            end = line_end(end + 1);
        }
        end
    }

    /// The cached assignment scan if it covers a chunk at `base` up to
    /// `end`, else a new scan from `base`. A scan from an earlier origin
    /// serves a later chunk: every cut between them was refused where an
    /// assignment crosses it, so the scanner reaches each such cut fresh and
    /// finds after it what a scan from the cut finds.
    fn cache_assignment_scan(&mut self, base: usize, end: usize) {
        let reusable = self
            .scan
            .as_ref()
            .is_some_and(|scan| scan.origin <= base && base < scan.end && end <= scan.end);
        if !reusable {
            let scanned = self.passed_range(base, end);
            let open = end < self.text.len();
            let spans = assignment_spans(&scanned)
                .into_iter()
                .map(|(start, stop)| {
                    (
                        start,
                        if open && stop >= scanned.len() {
                            usize::MAX
                        } else {
                            stop
                        },
                    )
                })
                .collect();
            self.scan = Some(AssignmentScan {
                origin: base,
                end,
                scanned,
                spans,
                reached: (base, 0),
            });
        }
    }

    /// The latest of `runs` (space runs after `base`) where a cut is safe.
    fn probe_intraline_runs(
        &self,
        base: usize,
        runs: &[(usize, usize)],
        scan: &AssignmentScan,
        base_at: usize,
    ) -> Option<MultilineChunk<'a>> {
        let scanned = &scan.scanned[base_at..];
        let runs = &runs[runs.len().saturating_sub(MAX_CUT_PROBES)..];
        // The left sides of all cuts, read once: each ends at a space, so it
        // is a prefix of the next (split-invariance at a space).
        let mut lefts = String::new();
        let mut left_ends = Vec::with_capacity(runs.len());
        let mut read = base;
        for &(start, _) in runs {
            lefts.push_str(&self.passed_range(read, start));
            left_ends.push(lefts.len());
            read = start;
        }
        for (&(start, resume), &left_end) in runs.iter().zip(&left_ends).rev() {
            let left = &lefts[..left_end];
            // Split-invariance at a space: the left side is a prefix of the
            // scanned text, so span offsets apply to it.
            if !scanned.starts_with(left) {
                continue;
            }
            let Some(first_next) = scanned[left.len()..].trim_start().chars().next() else {
                continue;
            };
            let at = base_at + left.len();
            if first_next != '\\'
                && !scan.spans.iter().any(|(from, to)| *from < at && at < *to)
                && !separator_before(left)
                && word_guards_allow_cut(left)
            {
                return Some(MultilineChunk::Cut {
                    end: start,
                    resume,
                    join: ' ',
                });
            }
        }
        None
    }

    /// Whether no later pass can match across the newline before `next`,
    /// given `left`, the URL-pass output from the chunk start to it.
    fn cut_is_safe(&mut self, left: &str, next: usize) -> bool {
        let Some(first_next) = self.url_passed(next).and_then(|line| line.chars().next()) else {
            return false;
        };
        // Block scalars continue over indented and empty lines; `\` may
        // decode to indentation.
        if first_next.is_whitespace() || first_next == '\\' {
            return false;
        }
        let Some(last) = left.trim_end().chars().next_back() else {
            return true;
        };
        word_guards_allow_cut(left) && self.path_cannot_span(left, last, first_next, next)
    }

    /// A directory component joined over whitespace needs component
    /// characters on both sides of the newline, a separator between the
    /// chunk start and the newline, and one after it, with no character in
    /// between that a component excludes.
    fn path_cannot_span(&mut self, left: &str, last: char, first_next: char, next: usize) -> bool {
        if is_path_stop(last) || last == '/' || is_path_stop(first_next) || first_next == '/' {
            return true;
        }
        if !separator_before(left) {
            return true;
        }
        let mut scanned = 0;
        for line in next..self.lines.len() {
            let Some(passed) = self.url_passed(line) else {
                return false;
            };
            for character in passed.chars() {
                if matches!(character, '/' | '\\') {
                    return false;
                }
                if is_path_stop(character) {
                    return true;
                }
            }
            scanned += passed.len() + 1;
            if scanned > MAX_CUT_PATH_SCAN_BYTES {
                return false;
            }
        }
        true
    }
}

/// Whether a `/` or `\` follows the last path stop in `left` (or its start):
/// a path may have started there and still be open.
fn separator_before(left: &str) -> bool {
    left.chars()
        .rev()
        .find(|character| is_path_stop(*character) || matches!(character, '/' | '\\'))
        .is_some_and(|character| matches!(character, '/' | '\\'))
}

/// The cut rules that look only at the text before a cut, for a newline cut
/// and a cut inside a line alike: it must not end in a possible secret key
/// or its separator, a word a cross-whitespace pattern continues from, a
/// package-manager subcommand, or a private key block or partial armor.
fn word_guards_allow_cut(left: &str) -> bool {
    let trimmed = left.trim_end();
    let Some(last) = trimmed.chars().next_back() else {
        return true;
    };
    if may_end_secret_key(trimmed) {
        return false;
    }
    if matches!(last, '=' | ':') && may_end_secret_key(&trimmed[..trimmed.len() - 1]) {
        return false;
    }
    let mut tokens = trimmed.split_whitespace().rev();
    if let (Some(subcommand), Some(manager)) = (tokens.next(), tokens.next())
        && PACKAGE_MANAGER_SUBCOMMAND_RE.is_match(subcommand)
        && ends_with_guard_word(manager, &PACKAGE_MANAGER_WORD_RE)
    {
        return false;
    }
    if left.contains("-----") {
        if PRIVATE_KEY_BLOCK_RE
            .find_iter(left)
            .any(|block| block.end() == left.len())
        {
            return false;
        }
        // Every letter and digit, as the armor's `(?i)[A-Z0-9 ]` folds.
        let before_armor_words = trimmed.trim_end_matches(|character: char| {
            character.is_alphanumeric() || character.is_whitespace()
        });
        if before_armor_words.ends_with("-----") {
            return false;
        }
    }
    true
}

/// Whether `text` may end in a key the assignment scanner treats as secret,
/// or a word the cross-line patterns continue from: a quote (a quoted key),
/// a final token holding `\` (escape-decoded syntax), or a key-character run
/// whose letters and digits end in a secret or guard word. Keys may start
/// anywhere in the run, so a suffix match is enough.
fn may_end_secret_key(text: &str) -> bool {
    let text = text.trim_end();
    let Some(last) = text.chars().next_back() else {
        return false;
    };
    if matches!(last, '"' | '\'') {
        return true;
    }
    // Split at ASCII whitespace only: a token at least as long as the one
    // any pass reads.
    let token_start = text
        .char_indices()
        .rev()
        .find(|(_, character)| character.is_ascii_whitespace())
        .map_or(0, |(offset, character)| offset + character.len_utf8());
    if text[token_start..].contains('\\') {
        return true;
    }
    ends_with_guard_word(text, &SECRET_KEY_WORD_RE)
        || ends_with_guard_word(text, &CUT_GUARD_WORD_RE)
}

/// Whether the letters and digits (any script) of the trailing key-character
/// run of `text` end in a word of `words`, a suffix pattern built by
/// [`word_suffix_regex`] that folds case as the passes do.
fn ends_with_guard_word(text: &str, words: &Regex) -> bool {
    let mut run = text
        .chars()
        .rev()
        .take_while(|character| character.is_alphanumeric() || matches!(character, '_' | '.' | '-'))
        .filter(|character| character.is_alphanumeric())
        .collect::<Vec<_>>();
    run.reverse();
    words.is_match(&run.into_iter().collect::<String>())
}

/// Evidence bytes shown before and after a hit when a field does not fit.
const EXCERPT_BEFORE_BYTES: usize = 160;
const EXCERPT_AFTER_BYTES: usize = 240;
/// Raw bytes kept before the hit when a field exceeds the input bound. The
/// rest of the bound follows the hit, so both raw cuts stay far outside the
/// displayed excerpt.
const EXCERPT_REGION_BEFORE_BYTES: usize = 1536;
/// Text after a leading cut that is redacted but never shown: at least this
/// many bytes, in whole fragments, and at least `LEADING_GUARD_FRAGMENTS`.
/// A label the sanitizer reads across whitespace (`--password value`,
/// `key = value`, `Bearer token`, a path with spaces) may sit before the cut
/// while its value follows it.
const LEADING_GUARD_BYTES: usize = 256;
const LEADING_GUARD_FRAGMENTS: usize = 3;
/// Raw text before a leading cut, on the cut's line, read for labels whose
/// value runs past the cut.
const LEADING_LINE_SCAN_BYTES: usize = 16 * 1024;
/// What could open such a value in a line's unscanned start: an escape, or an
/// authorization word.
static UNSCANNED_LINE_VALUE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\\|auth|bearer").expect("unscanned line value regex"));

/// Redacted evidence that locates one hit in its field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceExcerpt {
    /// The field whole when its redaction fits the evidence bounds, otherwise
    /// a window around the hit. Always a fixed point of
    /// [`redact_sensitive_text`].
    pub text: String,
    /// Byte range of the hit in `text`, set only when that position is exact.
    pub highlight: Option<Range<usize>>,
    /// Field text was cut before the excerpt.
    pub elided_before: bool,
    /// Field text was cut after the excerpt.
    pub elided_after: bool,
}

impl PrivacySanitizer {
    /// Evidence for the hit at byte range `hit` of `text`, in the evidence
    /// context and bounds.
    ///
    /// A field longer than the input bound is sanitized as a raw region
    /// around the hit. Both raw cuts are neutralized with the fragment rule
    /// the input bound uses: the fragment holding a cut, including a quoted
    /// value that spans it, is dropped, so a secret that straddles a cut is
    /// never partly shown. A leading cut inside a private key block moves past
    /// the block's end, and past an authorization or quoted value whose label
    /// is earlier on the cut's line. The text just after a leading cut is
    /// redacted but not shown, since the label that would mask it may lie
    /// before the cut. The excerpt is then cut from the region's redaction.
    /// The highlight is set only when redacting the text before, at and after
    /// the hit separately reproduces the region's redaction, so it never
    /// points at a guessed position; a hit that redaction merges with its
    /// neighbors, or that a dropped fragment holds, gets `None`.
    pub fn try_sanitize_excerpt<E>(
        text: &str,
        hit: Option<Range<usize>>,
        charge: &mut impl FnMut(usize) -> Result<(), E>,
    ) -> Result<EvidenceExcerpt, E> {
        Self::try_sanitize_command_excerpt(text, &[], None, hit, charge)
    }

    /// [`Self::try_sanitize_excerpt`] for text of a command. A shell reader has
    /// put line breaks into it at `breaks`: where one stands behind a quote that
    /// opens a secret's value, the first word after it is masked too. With `shown`,
    /// so is each word that is not among these. Its text is a fixed point of
    /// [`redact_sensitive_text`], as of every excerpt, but with `shown` not always
    /// of this function with the same words: action evidence is redacted once from
    /// its field, and after that only the readers of records read it, without them.
    #[doc(hidden)]
    pub fn try_sanitize_command_excerpt<E>(
        text: &str,
        breaks: &[usize],
        shown: Option<&ShownWords>,
        hit: Option<Range<usize>>,
        charge: &mut impl FnMut(usize) -> Result<(), E>,
    ) -> Result<EvidenceExcerpt, E> {
        let names = FarNames::default();
        let (found, is_far) = Self::command_excerpt(text, breaks, shown, hit, &names, charge)?;
        Ok(if is_far && !found.text.is_empty() {
            record_text::withheld()
        } else {
            found
        })
    }

    /// [`Self::try_sanitize_command_excerpt`] for one of several hits in a field, whose
    /// `names` are the same for all of them, and which can hold slots of a tokenized text
    /// (`is_tokenized`): what is left of each is rendered, with the highlight, and that is
    /// sanitized again. Limitation: when the first pass found no exact highlight and
    /// rendering grows the excerpt past the evidence bound, the second pass has no hit to
    /// anchor on and cuts from the start.
    ///
    /// Beside it is how many bytes a caller is to count for it, which decides what else is
    /// reported: where it is withheld for a value whose name is far from it, those it
    /// would have otherwise.
    #[doc(hidden)]
    pub fn try_sanitize_field_excerpt<E>(
        text: &str,
        breaks: &[usize],
        shown: Option<&ShownWords>,
        hit: Option<Range<usize>>,
        names: &FarNames,
        is_tokenized: bool,
        charge: &mut impl FnMut(usize) -> Result<(), E>,
    ) -> Result<(EvidenceExcerpt, usize), E> {
        let (mut found, is_far) = Self::command_excerpt(text, breaks, shown, hit, names, charge)?;
        let is_withheld = is_far && !found.text.is_empty();
        if is_tokenized {
            found = Self::rendered_excerpt(found, charge)?;
        }
        let counted = found.text.len();
        if is_withheld {
            found = record_text::withheld();
        }
        Ok((found, counted))
    }

    /// `excerpt` of a tokenized text with what is left of each slot rendered. A cut in
    /// either pass is a cut.
    fn rendered_excerpt<E>(
        excerpt: EvidenceExcerpt,
        charge: &mut impl FnMut(usize) -> Result<(), E>,
    ) -> Result<EvidenceExcerpt, E> {
        if !excerpt.text.contains(crate::tokenization::is_slot_char) {
            return Ok(excerpt);
        }
        let ranges: Vec<Range<usize>> = excerpt.highlight.clone().into_iter().collect();
        let (rendered, mut ranges) = crate::tokenization::render(&excerpt.text, &ranges);
        let again = Self::try_sanitize_command_excerpt(&rendered, &[], None, ranges.pop(), charge)?;
        Ok(EvidenceExcerpt {
            text: again.text,
            highlight: again.highlight,
            elided_before: excerpt.elided_before || again.elided_before,
            elided_after: excerpt.elided_after || again.elided_after,
        })
    }

    /// The excerpt, and whether what it shows can hold a value that only a name far from
    /// it tells.
    fn command_excerpt<E>(
        text: &str,
        breaks: &[usize],
        shown: Option<&ShownWords>,
        hit: Option<Range<usize>>,
        names: &FarNames,
        charge: &mut dyn FnMut(usize) -> Result<(), E>,
    ) -> Result<(EvidenceExcerpt, bool), E> {
        let hit = hit.filter(|hit| {
            hit.start < hit.end
                && hit.end <= text.len()
                && text.is_char_boundary(hit.start)
                && text.is_char_boundary(hit.end)
        });
        let (mut start, mut end) = (0, text.len());
        let mut open_to = 0;
        if text.len() > MAX_INPUT_BYTES {
            let anchor = hit.as_ref().map_or(0, |hit| hit.start);
            start = floor_char_boundary(text, anchor.saturating_sub(EXCERPT_REGION_BEFORE_BYTES));
            end = floor_char_boundary(text, start + MAX_INPUT_BYTES);
            if start > 0 {
                start = neutralize_leading_cut(text, start, end, charge)?;
                start = skip_open_private_key_block(text, start, end, charge)?;
                (start, open_to) = skip_open_line_value(text, start, end, charge)?;
            }
            if end < text.len() {
                end = neutralize_trailing_cut(text, start, end, charge)?;
            }
        }
        let region = &text[start..end];
        charge(region.len())?;
        let lines = redact_region_lines(region, charge)?;
        let redacted = join_words(&lines);

        // The hit in the region's redaction: exact, or an anchor for placement.
        let (highlight, anchor) = match &hit {
            Some(hit) if hit.start >= start && hit.end <= end => exact_highlight(
                region,
                hit.start - start..hit.end - start,
                &redacted,
                charge,
            )?,
            Some(hit) if hit.start < start => (None, 0..0),
            Some(_) => (None, redacted.len()..redacted.len()),
            None => (None, 0..0),
        };
        // Only text past the leading guard may be shown.
        let floor = if start > 0 {
            let guard = leading_guard(region, charge)?;
            shown_from(region, guard, &redacted, charge)?
        } else {
            0
        };
        let whole = &redacted[floor..];
        let highlight = highlight
            .filter(|range| range.start >= floor)
            .map(|range| range.start - floor..range.end - floor);
        let anchor = hit.is_some().then(|| {
            if anchor.start >= floor {
                anchor.start - floor..anchor.end - floor
            } else {
                0..0
            }
        });
        let (window, highlight) = excerpt_window(whole, anchor, highlight);
        let is_far = match names.clear_part(text, start..end, hit.as_ref()) {
            ClearPart::All => false,
            ClearPart::None => true,
            ClearPart::Between(clear) => {
                let cut = |at: usize| at - start;
                let Ok(from) = shown_from(region, cut(clear.start), &redacted, &mut uncharged);
                let Ok(before) = redact_region(&region[..cut(clear.end)], &mut uncharged);
                let is_cut_after = clear.end < end;
                clear.start > start && floor + window.start < from
                    || is_cut_after && floor + window.end > shown_to(&before, &redacted)
            }
        };
        let mut excerpt = whole[window.clone()].to_owned();
        let mut highlight =
            highlight.map(|range| range.start - window.start..range.end - window.start);
        // Where a cut changes how the rest reads, redact again and drop the now
        // unreliable position. Uncut, the excerpt is the region's redaction,
        // read once: where the passes would still change it, `record_text`
        // corrects or withholds it.
        let cut = start > 0 || end < text.len() || floor > 0 || window != (0..whole.len());
        // As a reader of records checks it.
        let fit =
            |text: &str| truncate_utf8_bytes(text, MAX_REDACTED_EVIDENCE_BYTES, TRUNCATED_SUFFIX);
        if cut {
            let (_, _, again) =
                Self::redact_cut(SanitizationContext::Evidence, &excerpt, charge, fit)?;
            if again != excerpt {
                excerpt = again;
                highlight = None;
            }
        }
        charge(text.len())?;
        let found = EvidenceExcerpt {
            text: excerpt,
            highlight,
            elided_before: floor + window.start > 0
                || text[..start].chars().any(|c| !c.is_whitespace()),
            elided_after: window.end < whole.len()
                || text[end..].chars().any(|c| !c.is_whitespace()),
        };

        // Only now is anything covered. The values are found in the lines of the
        // region, since the excerpt may not hold what tells them.
        let free = |region: &str| redact_region_lines(region, &mut uncharged).unwrap_or_default();
        let breaks = breaks.iter().filter(|at| (start..end).contains(*at));
        let source = Source::new(region);
        let mut spans = uncovered_values(&lines, &source, false);
        spans.extend(opened_values(
            region,
            breaks.map(|at| at - start),
            &lines,
            free,
        ));
        let mut spans = joined(&lines, spans);
        // A cut can take the name of an object's value from it.
        let named = Neighbours::around(text, start..end);
        let told = joined(&lines, named.values(&lines));
        if open_to > start {
            let Ok(shown) = shown_from(region, open_to.min(end) - start, &redacted, &mut uncharged);
            spans.push(0..shown);
        }
        let (from, to) = (floor + window.start, floor + window.end);
        let placed = |spans: Vec<Range<usize>>| {
            let spans = spans
                .into_iter()
                .map(|span| span.start.clamp(from, to) - from..span.end.clamp(from, to) - from)
                .filter(|span| !span.is_empty())
                .collect();
            carried(&whole[window.clone()], &found.text, spans)
        };
        let (spans, told) = (placed(spans), placed(told));
        let before = found.text.clone();
        let read = |text: &str, _| {
            let again = redact_again(SanitizationContext::Evidence, text, fit);
            (again, false)
        };
        let covered = cover(
            End::Final(found),
            spans,
            shown,
            &source,
            read,
            EvidenceExcerpt::fit,
        );
        let covered = record_text::record_excerpt(covered);
        let told = carried(&before, &covered.text, told);
        let mut told = named.carried(&covered.text, told);
        told.extend(shown.map_or_else(Vec::new, |shown| shown.named(&covered.text)));
        let again = |text: &str, _| {
            let text = sanitize_again(SanitizationContext::Evidence, text, fit);
            (record_text::record_text(text), false)
        };
        let fit = EvidenceExcerpt::fit;
        let excerpt = mask_neighbours(covered, told, &named, again, fit);
        Ok((excerpt, is_far))
    }
}

impl EvidenceExcerpt {
    fn whole(text: String) -> Self {
        Self {
            text,
            highlight: None,
            elided_before: false,
            elided_after: false,
        }
    }

    /// Cut whole tokens off where the text is larger than evidence may be.
    /// `cover` calls this only after a change of the text, which keeps no empty
    /// highlight, so the highlight is also the anchor.
    fn fit(&mut self) {
        debug_assert!(self.highlight.as_ref().is_none_or(|hit| !hit.is_empty()));
        let hit = self.highlight.take();
        let (window, highlight) = excerpt_window(&self.text, hit.clone(), hit);
        self.highlight = highlight.map(|hit| hit.start - window.start..hit.end - window.start);
        self.elided_before |= window.start > 0;
        self.elided_after |= window.end < self.text.len();
        self.text = self.text[window].to_owned();
    }
}

pub(crate) fn floor_char_boundary(text: &str, mut index: usize) -> usize {
    index = index.min(text.len());
    while !text.is_char_boundary(index) {
        index -= 1;
    }
    index
}

/// Move a raw start cut past the fragment that holds it. The quote state at
/// the cut comes from the text before it, so a quoted value that opened
/// before the cut is dropped through its closing quote.
fn neutralize_leading_cut<E>(
    text: &str,
    start: usize,
    end: usize,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
) -> Result<usize, E> {
    charge(start)?;
    let mut scanner = FragmentScanner::default();
    let mut at_boundary = false;
    for character in text[..start].chars() {
        at_boundary = scanner.step(character);
    }
    if at_boundary {
        return Ok(start);
    }
    charge(end - start)?;
    for (offset, character) in text[start..end].char_indices() {
        if scanner.step(character) {
            return Ok(start + offset);
        }
    }
    Ok(end)
}

/// Move a leading cut that falls inside a private key block, one whose
/// `BEGIN` line starts before the cut, past the block's `END` line.
fn skip_open_private_key_block<E>(
    text: &str,
    start: usize,
    end: usize,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
) -> Result<usize, E> {
    // Include a `BEGIN` line that the cut itself splits.
    let scanned = floor_char_boundary(text, start.saturating_add(64).min(end));
    charge(scanned)?;
    let open = PRIVATE_KEY_BLOCK_RE
        .find_iter(&text[..scanned])
        .filter(|block| block.start() < start)
        .last()
        .is_some_and(|block| block.end() > start && !PRIVATE_KEY_END_RE.is_match(block.as_str()));
    if !open {
        return Ok(start);
    }
    charge(end - start)?;
    match PRIVATE_KEY_END_RE.find(&text[start..end]) {
        Some(found) => neutralize_leading_cut(text, start + found.end(), end, charge),
        None => Ok(end),
    }
}

/// Move a leading cut past the end of an assignment value that a label before
/// it opened on the cut's line. Such a value can outlast the leading guard: an
/// authorization value runs to the line end or `;`, and a quoted value to its
/// closing quote, which may be escaped or encoded (`\u0022`), as the
/// assignment pass decodes it. Any key run that holds a secret key word
/// counts, wherever the assignment pass would resume, so the scan stays linear
/// and errs toward dropping text. Only the last `LEADING_LINE_SCAN_BYTES`
/// before the cut are scanned; a longer line whose unscanned start holds a
/// backslash or an authorization word is dropped to its end. Plain values end
/// at the fragment the cut drops. YAML block values are not covered.
///
/// Also returned is the end of the last quoted value that a label with a type
/// opened before the cut, which nothing here moves the cut past.
fn skip_open_line_value<E>(
    text: &str,
    start: usize,
    end: usize,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
) -> Result<(usize, usize), E> {
    if start >= end {
        return Ok((start, 0));
    }
    charge(start)?;
    let line_start = text[..start].rfind(['\r', '\n']).map_or(0, |at| at + 1);
    let mut window_start = line_start;
    if start - line_start > LEADING_LINE_SCAN_BYTES {
        // Begin at whitespace, which no unquoted key or escape spans.
        let from = floor_char_boundary(text, start - LEADING_LINE_SCAN_BYTES);
        window_start = text[from..start]
            .find(char::is_whitespace)
            .map_or(start, |at| from + at);
        if UNSCANNED_LINE_VALUE_RE.is_match(&text[line_start..window_start]) {
            let skipped = line_end(text, start).min(end);
            return Ok((neutralize_leading_cut(text, skipped, end, charge)?, 0));
        }
    }
    let window = &text[window_start..end];
    charge(window.len().saturating_mul(8))?;
    let decoded = decode_assignment_syntax(window);
    let scan = decoded
        .as_ref()
        .map_or(window, |decoded| decoded.text.as_str());
    let source = |offset: usize| {
        window_start
            + decoded.as_ref().map_or(offset, |decoded| {
                decoded
                    .source_boundaries
                    .binary_search_by_key(&offset, |boundary| boundary.0)
                    .map_or(window.len(), |at| decoded.source_boundaries[at].1)
            })
    };
    let bytes = scan.as_bytes();
    let key_byte = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-');
    let mut shown = start;
    let mut open_to = 0;
    // The first `\r`, `\n` or `;` at or after an authorization value's start.
    let mut stop: Option<usize> = None;
    let mut cursor = 0;
    while cursor < bytes.len() {
        if !key_byte(bytes[cursor]) {
            cursor += 1;
            continue;
        }
        let key_start = cursor;
        while cursor < bytes.len() && key_byte(bytes[cursor]) {
            cursor += 1;
        }
        if source(key_start) >= shown {
            break;
        }
        let key = &scan[key_start..cursor];
        let compact = key
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .collect::<String>()
            .to_ascii_lowercase();
        if !SECRET_KEY_WORDS.iter().any(|word| compact.contains(word)) {
            continue;
        }
        if let Some(value_end) = quoted_value_end(scan, cursor) {
            open_to = open_to.max(source(value_end));
        }
        let mut value_start = cursor;
        skip_assignment_whitespace(scan, &mut value_start);
        let spaced = value_start > cursor;
        if matches!(bytes.get(value_start), Some(b'"' | b'\'')) {
            let mut after_quote = value_start + 1;
            skip_assignment_whitespace(scan, &mut after_quote);
            if matches!(bytes.get(after_quote), Some(b'=' | b':')) {
                value_start = after_quote;
            }
        }
        if matches!(bytes.get(value_start), Some(b'=' | b':')) {
            value_start += 1;
            skip_assignment_whitespace(scan, &mut value_start);
        } else if !(spaced && key.contains("--")) {
            continue;
        }
        let value_end = if ["auth", "authorization", "bearer"]
            .iter()
            .any(|word| compact.ends_with(word))
        {
            if stop.is_none_or(|stop| stop < value_start) {
                stop = Some(
                    scan[value_start..]
                        .find(['\r', '\n', ';'])
                        .map_or(scan.len(), |at| value_start + at),
                );
            }
            stop
        } else if bytes.get(value_start) == Some(&b'\\')
            && matches!(bytes.get(value_start + 1), Some(b'"' | b'\''))
        {
            let quote = bytes[value_start + 1];
            Some(
                find_escaped_quote(scan, value_start + 2, quote)
                    .map_or_else(|| line_end(scan, value_start), |at| at + 2),
            )
        } else if let Some(quote @ (b'"' | b'\'')) = bytes.get(value_start).copied() {
            Some(
                find_quote(scan, value_start + 1, quote)
                    .map_or_else(|| line_end(scan, value_start), |at| at + 1),
            )
        } else {
            None
        };
        if let Some(value_end) = value_end {
            shown = shown.max(source(value_end));
        }
    }
    if shown > start {
        shown = neutralize_leading_cut(text, shown, end, charge)?;
    }
    Ok((shown, open_to))
}

/// The offset in `region`, which starts at a leading cut, of the first
/// fragment boundary past the leading guard.
fn leading_guard<E>(
    region: &str,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
) -> Result<usize, E> {
    charge(region.len())?;
    let mut scanner = FragmentScanner::default();
    let mut fragments = 0;
    let mut previous_boundary = true;
    for (offset, character) in region.char_indices() {
        let boundary = scanner.step(character);
        if boundary && !previous_boundary {
            fragments += 1;
            if fragments >= LEADING_GUARD_FRAGMENTS && offset >= LEADING_GUARD_BYTES {
                return Ok(offset);
            }
        }
        previous_boundary = boundary;
    }
    Ok(region.len())
}

/// The offset in `redacted`, the redaction of `region`, from which no text
/// derived from `region[..guard]` remains: past the guarded text's own
/// redaction when `redacted` starts with it, otherwise past as many tokens as
/// that redaction has, since redaction in context joins text rather than
/// splitting it.
fn shown_from<E>(
    region: &str,
    guard: usize,
    redacted: &str,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
) -> Result<usize, E> {
    let guarded = redact_region(&region[..guard], charge)?;
    if guarded.is_empty() {
        return Ok(0);
    }
    if redacted.starts_with(&guarded)
        && matches!(redacted.as_bytes().get(guarded.len()), None | Some(b' '))
    {
        return Ok((guarded.len() + 1).min(redacted.len()));
    }
    let skip = token_spans(&guarded).len();
    Ok(token_spans(redacted)
        .get(skip)
        .map_or(redacted.len(), |token| token.start))
}

/// The offset in `redacted` up to which it is `before`, the redaction of the text before
/// a cut, without its last word, which the cut can stand in. 0 where it is not.
fn shown_to(before: &str, redacted: &str) -> usize {
    let words = before.rfind(' ').map_or("", |at| before[..at].trim_end());
    let rest = redacted.strip_prefix(words);
    if rest.is_some_and(|rest| rest.starts_with(' ')) {
        words.len()
    } else {
        0
    }
}

/// Move a raw end cut back to the start of the fragment that holds it,
/// unless the cut already ends a fragment.
fn neutralize_trailing_cut<E>(
    text: &str,
    start: usize,
    end: usize,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
) -> Result<usize, E> {
    charge(end - start)?;
    let mut scanner = FragmentScanner::default();
    let mut fragment_start = start;
    let mut at_boundary = false;
    for (offset, character) in text[start..end].char_indices() {
        at_boundary = scanner.step(character);
        if at_boundary {
            fragment_start = start + offset;
        }
    }
    let next_ends_fragment =
        scanner.quote.is_none() && text[end..].chars().next().is_some_and(char::is_whitespace);
    Ok(if at_boundary || next_ends_fragment {
        end
    } else {
        fragment_start
    })
}

/// Evidence redaction of a region within the input bound, without the
/// output byte and token bounds.
fn redact_region<E>(
    region: &str,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
) -> Result<String, E> {
    Ok(join_words(&redact_region_lines(region, charge)?))
}

/// [`redact_region`] before its lines are joined.
fn redact_region_lines<E>(
    region: &str,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
) -> Result<String, E> {
    let (redacted, _) = redact_bounded(SanitizationContext::Evidence, region.to_owned(), charge)?;
    charge(redacted.len())?;
    Ok(redacted)
}

fn join_words(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The hit's range in `whole` when `whole` starts with the separate
/// redactions of the text before the hit and of the hit, joined as the region
/// joins them, plus an anchor for placing the excerpt either way. The text
/// through the hit must redact to that same join, so a value opened before
/// the hit that masks it never leaves a later copy of the hit located. Only
/// text up to the hit is redacted: the text after the hit is the larger part
/// of a region, and each redaction of it is charged again.
fn exact_highlight<E>(
    region: &str,
    hit: Range<usize>,
    whole: &str,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
) -> Result<(Option<Range<usize>>, Range<usize>), E> {
    let (before, at) = (&region[..hit.start], &region[hit.clone()]);
    let prefix = redact_region(before, charge)?;
    let piece = redact_region(at, charge)?;
    let space = !prefix.is_empty()
        && (before.ends_with(char::is_whitespace) || at.starts_with(char::is_whitespace));
    let start = prefix.len() + usize::from(space);
    let located = start..start + piece.len();
    let through = redact_region(&region[..hit.end], charge)?;
    let exact = !piece.is_empty()
        && through.len() == located.end
        && through.starts_with(&prefix)
        && (!space || through.as_bytes().get(prefix.len()) == Some(&b' '))
        && through.get(located.clone()) == Some(piece.as_str())
        && whole.starts_with(&through);
    let anchor = located.start.min(whole.len())..located.end.min(whole.len());
    Ok((exact.then_some(located), anchor))
}

/// Byte ranges of the space-separated tokens of normalized text.
fn token_spans(text: &str) -> Vec<Range<usize>> {
    let mut spans = Vec::new();
    let mut start = 0;
    for token in text.split(' ') {
        if !token.is_empty() {
            spans.push(start..start + token.len());
        }
        start += token.len() + 1;
    }
    spans
}

/// The window of `whole` that evidence shows, and `highlight` in it: all of
/// `whole` within the evidence byte and token bounds, else whole tokens about
/// [`EXCERPT_BEFORE_BYTES`] before and [`EXCERPT_AFTER_BYTES`] after `anchor`,
/// or from the start without one. A highlight that cannot fit is dropped.
fn excerpt_window(
    whole: &str,
    anchor: Option<Range<usize>>,
    highlight: Option<Range<usize>>,
) -> (Range<usize>, Option<Range<usize>>) {
    let tokens = token_spans(whole);
    if whole.len() <= MAX_REDACTED_EVIDENCE_BYTES && tokens.len() <= MAX_EVIDENCE_TOKENS {
        return (0..whole.len(), highlight);
    }
    let (anchor, before, after) = match anchor {
        Some(anchor) => (anchor, EXCERPT_BEFORE_BYTES, EXCERPT_AFTER_BYTES),
        None => (0..0, 0, MAX_REDACTED_EVIDENCE_BYTES),
    };
    if tokens.is_empty() {
        return (0..0, None);
    }
    let first = tokens
        .iter()
        .position(|token| token.end > anchor.start)
        .unwrap_or(tokens.len() - 1);
    let last = tokens
        .iter()
        .rposition(|token| token.start < anchor.end)
        .unwrap_or(first)
        .max(first);
    let fits = |low: usize, high: usize| {
        high - low <= MAX_EVIDENCE_TOKENS
            && tokens[high - 1].end - tokens[low].start <= MAX_REDACTED_EVIDENCE_BYTES
    };
    if !fits(first, last + 1) {
        // The hit alone exceeds the bounds: show as much of it as fits.
        let mut high = first + 1;
        while high < tokens.len() && fits(first, high + 1) {
            high += 1;
        }
        let start = tokens[first].start;
        let end = floor_char_boundary(
            whole,
            tokens[high - 1]
                .end
                .min(start + MAX_REDACTED_EVIDENCE_BYTES),
        );
        return (start..end, None);
    }
    let (mut low, mut high) = (first, last + 1);
    loop {
        let mut grew = false;
        if low > 0 && anchor.start - tokens[low - 1].start <= before && fits(low - 1, high) {
            low -= 1;
            grew = true;
        }
        if high < tokens.len() && tokens[high].end - anchor.end <= after && fits(low, high + 1) {
            high += 1;
            grew = true;
        }
        if !grew {
            break;
        }
    }
    (tokens[low].start..tokens[high - 1].end, highlight)
}

pub(crate) fn redact_error_message(text: &str) -> String {
    PrivacySanitizer::try_sanitize_event3_evidence(
        SanitizationContext::Diagnostic,
        text,
        &mut |_| Ok::<_, std::convert::Infallible>(()),
    )
    .expect("infallible privacy charge")
}

/// A synthetic value that must not appear in serialized event bytes.
#[derive(Debug, Clone, Copy)]
pub struct ControlledMarker<'a> {
    pub id: &'a str,
    pub value: &'a str,
}

/// Safe result from a serialized-byte controlled-marker check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SerializedMarkerCheckError {
    InputTooLarge {
        case_id: String,
    },
    MaximumDepthExceeded {
        case_id: String,
    },
    InvalidSerializedEvent {
        case_id: String,
    },
    MarkerFound {
        case_id: String,
        field: String,
        marker_id: String,
    },
}

impl fmt::Display for SerializedMarkerCheckError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLarge { case_id } => write!(
                formatter,
                "privacy marker check failed for case {case_id}: serialized input exceeds the safe limit"
            ),
            Self::MaximumDepthExceeded { case_id } => write!(
                formatter,
                "privacy marker check failed for case {case_id}: serialized input exceeds the safe nesting limit"
            ),
            Self::InvalidSerializedEvent { case_id } => {
                write!(
                    formatter,
                    "privacy marker check failed for case {case_id}: invalid serialized event"
                )
            }
            Self::MarkerFound {
                case_id,
                field,
                marker_id,
            } => write!(
                formatter,
                "privacy marker check failed for case {case_id}, field {field}, marker {marker_id}"
            ),
        }
    }
}

impl std::error::Error for SerializedMarkerCheckError {}

/// Checks serialized Event 3.0 JSON without returning controlled marker values.
pub fn check_serialized_event_markers(
    bytes: &[u8],
    case_id: &str,
    markers: &[ControlledMarker<'_>],
) -> Result<(), SerializedMarkerCheckError> {
    let safe_case_id = safe_report_label(case_id);
    if bytes.len() > MAX_SERIALIZED_EVENT_BYTES {
        return Err(SerializedMarkerCheckError::InputTooLarge {
            case_id: safe_case_id,
        });
    }

    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let mut state = MarkerCheckState::default();
    let mut count = 0;
    loop {
        let field = if count == 0 {
            "$".to_string()
        } else {
            format!("$[{count}]")
        };
        let seed = MarkerSeed {
            markers,
            state: &mut state,
            field,
            depth: 0,
        };
        match seed.deserialize(&mut deserializer) {
            Ok(()) => {}
            Err(_) if state.match_info.is_some() => {
                let (field, marker_id) = state
                    .match_info
                    .expect("marker match is present when parsing stops early");
                return Err(SerializedMarkerCheckError::MarkerFound {
                    case_id: safe_case_id,
                    field,
                    marker_id,
                });
            }
            Err(_) if state.maximum_depth_exceeded => {
                return Err(SerializedMarkerCheckError::MaximumDepthExceeded {
                    case_id: safe_case_id,
                });
            }
            Err(error) if error.is_eof() && count > 0 => break,
            Err(_) => {
                return Err(SerializedMarkerCheckError::InvalidSerializedEvent {
                    case_id: safe_case_id,
                });
            }
        }
        count += 1;
    }
    if count == 0 {
        return Err(SerializedMarkerCheckError::InvalidSerializedEvent {
            case_id: safe_case_id,
        });
    }
    if let Some((field, marker_id)) = state.match_info {
        return Err(SerializedMarkerCheckError::MarkerFound {
            case_id: safe_case_id,
            field,
            marker_id,
        });
    }
    Ok(())
}

const MAX_MARKER_REPORT_LABEL_BYTES: usize = 64;
const MAX_MARKER_DEPTH: usize = 32;

#[derive(Default)]
struct MarkerCheckState {
    match_info: Option<(String, String)>,
    maximum_depth_exceeded: bool,
}

impl MarkerCheckState {
    fn check(&mut self, text: &str, field: &str, markers: &[ControlledMarker<'_>]) -> bool {
        if self.match_info.is_none()
            && let Some(marker) = markers
                .iter()
                .find(|marker| !marker.value.is_empty() && text.contains(marker.value))
        {
            self.match_info = Some((field.to_string(), safe_report_label(marker.id)));
        }
        self.match_info.is_some()
    }
}

fn safe_report_label(value: &str) -> String {
    let mut label = value
        .chars()
        .filter(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
        .take(MAX_MARKER_REPORT_LABEL_BYTES)
        .collect::<String>();
    if label.is_empty() {
        label = "invalid-id".to_string();
    }
    label
}

struct MarkerSeed<'a, 'b> {
    markers: &'a [ControlledMarker<'a>],
    state: &'b mut MarkerCheckState,
    field: String,
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for MarkerSeed<'_, '_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(MarkerVisitor {
            markers: self.markers,
            state: self.state,
            field: self.field,
            depth: self.depth,
        })
    }
}

struct MarkerVisitor<'a, 'b> {
    markers: &'a [ControlledMarker<'a>],
    state: &'b mut MarkerCheckState,
    field: String,
    depth: usize,
}

impl<'de> Visitor<'de> for MarkerVisitor<'_, '_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        Ok(())
    }

    fn visit_i64<E>(self, _: i64) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        Ok(())
    }

    fn visit_u64<E>(self, _: u64) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        Ok(())
    }

    fn visit_f64<E>(self, _: f64) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        Ok(())
    }

    fn visit_none<E>(self) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        Ok(())
    }

    fn visit_str<E>(self, text: &str) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        if self.state.check(text, &self.field, self.markers) {
            return Err(E::custom("privacy marker check stopped"));
        }
        Ok(())
    }

    fn visit_string<E>(self, text: String) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        self.visit_str(&text)
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<(), A::Error>
    where
        A: SeqAccess<'de>,
    {
        if self.depth >= MAX_MARKER_DEPTH {
            self.state.maximum_depth_exceeded = true;
            return Err(A::Error::custom("privacy marker check stopped"));
        }
        let mut index = 0;
        while sequence
            .next_element_seed(MarkerSeed {
                markers: self.markers,
                state: self.state,
                field: format!("{}[{index}]", self.field),
                depth: self.depth + 1,
            })?
            .is_some()
        {
            index += 1;
        }
        Ok(())
    }

    fn visit_map<A>(self, mut map: A) -> Result<(), A::Error>
    where
        A: MapAccess<'de>,
    {
        if self.depth >= MAX_MARKER_DEPTH {
            self.state.maximum_depth_exceeded = true;
            return Err(A::Error::custom("privacy marker check stopped"));
        }
        while let Some(key) = map.next_key::<String>()? {
            if self.state.check(&key, &self.field, self.markers) {
                return Err(A::Error::custom("privacy marker check stopped"));
            }
            map.next_value_seed(MarkerSeed {
                markers: self.markers,
                state: self.state,
                // Never put a source-controlled key in an error/report path.
                field: format!("{}.<key>", self.field),
                depth: self.depth + 1,
            })?;
        }
        Ok(())
    }
}

pub(crate) fn contains_high_confidence_credential_marker(text: &str) -> bool {
    HIGH_CONFIDENCE_GH_TOKEN_RE.is_match(text)
        || HIGH_CONFIDENCE_SK_KEY_RE.is_match(text)
        || HIGH_CONFIDENCE_AKIA_RE.is_match(text)
        || HIGH_CONFIDENCE_XOX_RE.is_match(text)
        || HIGH_CONFIDENCE_JWT_RE.is_match(text)
        || HIGH_CONFIDENCE_PRIVATE_KEY_RE.is_match(text)
}

/// Whether an id holds a credential in a form of its own: a known token, an
/// assignment, a scheme or a login in a URL. A run of random characters alone is
/// none, because most ids are one, nor is `sk-` at the end of a word (`task-…`)
/// or a tool name with the number of its call (`get_token:0`).
/// [`contains_credential_material`] says yes to both.
pub(super) fn id_holds_credential(id: &str) -> bool {
    let counted = |(_, count): &(&str, &str)| {
        (1..=3).contains(&count.len()) && count.bytes().all(|digit| digit.is_ascii_digit())
    };
    let id = id
        .rsplit_once(':')
        .filter(counted)
        .map_or(id, |(name, _)| name);
    has_credential_form(id)
        || HIGH_CONFIDENCE_SK_KEY_RE
            .find_iter(id)
            .any(|key| !id[..key.start()].ends_with(|before: char| before.is_ascii_alphabetic()))
        || ESCAPED_CREDENTIAL_RE
            .captures_iter(id)
            .any(|captures| is_escaped_credential(id, &captures))
}

/// Classifies source-controlled credential material before values are admitted
/// to structured metadata or retained after URL component decoding.
pub(crate) fn contains_credential_material(text: &str) -> bool {
    contains_credential_at_boundary(text)
        || ESCAPED_CREDENTIAL_RE
            .captures_iter(text)
            .any(|captures| is_escaped_credential(text, &captures))
}

/// [`contains_credential_material`] without credentials directly after an
/// escape. URL paths and values use this one: they are replaced whole, which
/// can take away the start of the next secret (`Bearer`, `-----BEGIN`), while
/// [`redact_escaped_credentials`] masks such a credential in place.
fn contains_credential_at_boundary(text: &str) -> bool {
    has_credential_form(text)
        || HIGH_CONFIDENCE_SK_KEY_RE.is_match(text)
        || ENCODED_BLOB_RE.is_match(text)
}

/// Every form but a key marked `sk-`, which ends some words, and an encoded run.
fn has_credential_form(text: &str) -> bool {
    HIGH_CONFIDENCE_GH_TOKEN_RE.is_match(text)
        || HIGH_CONFIDENCE_AKIA_RE.is_match(text)
        || HIGH_CONFIDENCE_XOX_RE.is_match(text)
        || HIGH_CONFIDENCE_JWT_RE.is_match(text)
        || HIGH_CONFIDENCE_PRIVATE_KEY_RE.is_match(text)
        || CREDENTIAL_GH_TOKEN_RE.is_match(text)
        || CREDENTIAL_SK_KEY_RE.is_match(text)
        || CREDENTIAL_AKIA_RE.is_match(text)
        || CREDENTIAL_XOX_RE.is_match(text)
        || CREDENTIAL_VENDOR_TOKEN_RE.is_match(text)
        || CREDENTIAL_JWT_RE.is_match(text)
        || CREDENTIAL_BEARER_RE.is_match(text)
        || contains_secret_assignment(text)
        || contains_url_userinfo(text)
}

fn contains_secret_assignment(text: &str) -> bool {
    let mut scanner = AssignmentScanner::new(text);
    let mut offset = 0;
    while offset < text.len() {
        if scanner.scan(offset, true).is_some() {
            return true;
        }
        let character = text[offset..]
            .chars()
            .next()
            .expect("offset remains on a character boundary");
        offset += character.len_utf8();
    }
    false
}

fn contains_url_userinfo(text: &str) -> bool {
    URL_RE.find_iter(text).any(|capture| {
        let url = capture.as_str();
        let Some((_, rest)) = url_prefix_and_authority(url) else {
            return false;
        };
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        rest[..authority_end]
            .rsplit_once('@')
            .is_some_and(|(userinfo, _)| !userinfo.is_empty())
    })
}

fn redact_assignments<E>(
    text: &str,
    allow_flags: bool,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
) -> Result<String, E> {
    charge(text.len())?;
    // Reserve decoding, URL partitioning and output copies linearly. Assignment
    // scans are charged below for each key and value they read, once: one quote
    // must not charge the square of the entire evidence preview.
    charge(text.len().saturating_mul(16))?;
    let mut redacted = String::with_capacity(text.len());
    let mut offset = 0;
    for url in URL_RE.find_iter(text) {
        redacted.push_str(&redact_assignments_outside_urls(
            &text[offset..url.start()],
            allow_flags,
            charge,
        )?);
        // URL credentials and query values have their own structural pass.
        redacted.push_str(url.as_str());
        offset = url.end();
    }
    redacted.push_str(&redact_assignments_outside_urls(
        &text[offset..],
        allow_flags,
        charge,
    )?);
    Ok(redacted)
}

/// The byte ranges of `text` that [`redact_assignments`] replaces (with flags
/// allowed): the same URL segments, decoded or literal scan and assignment
/// ends, from key to value end, and on to the end of a quoted value or a
/// literal behind a prefix or in a call there that does not close on its line
/// ([`open_value_end`]): the end of `text` where it may close after it.
fn assignment_spans(text: &str) -> Vec<(usize, usize)> {
    let spans = assignment_places(text, &|| true).unwrap_or_default();
    spans
        .into_iter()
        .map(|(value, end)| (value.start, end))
        .collect()
}

/// [`assignment_spans`], each as its key up to its value, and its end. `None` once
/// `goes_on` says no.
fn assignment_places(text: &str, goes_on: &dyn Fn() -> bool) -> Option<Vec<(Range<usize>, usize)>> {
    let mut spans = Vec::new();
    let mut segment_start = 0;
    let segment = |start: usize, end: usize, spans: &mut Vec<(Range<usize>, usize)>| {
        let segment = &text[start..end];
        let classified = decode_assignment_syntax(segment);
        let scanned = classified
            .as_ref()
            .map_or(segment, |classified| classified.text.as_str());
        let source = |offset: usize| {
            start
                + classified
                    .as_ref()
                    .map_or(offset, |classified| classified.source_offset(offset))
        };
        let mut scanner = classified.as_ref().map_or_else(
            || AssignmentScanner::new(scanned),
            |classified| AssignmentScanner::decoded(segment, classified),
        );
        let mut offset = 0;
        while offset < scanned.len() {
            if !goes_on() {
                return;
            }
            if let Some(assignment) = scanner.scan(offset, true) {
                let value = offset + assignment.value_start;
                let is_part = assignment.is_part;
                let value_end = (!is_part).then(|| open_value_end(scanned, value));
                let end = value_end
                    .flatten()
                    .unwrap_or(0)
                    .max(offset + assignment.end);
                spans.push((source(offset)..source(value), source(end)));
                offset += assignment.end;
            } else {
                offset += scanned[offset..].chars().next().map_or(1, char::len_utf8);
            }
        }
    };
    for url in URL_RE.find_iter(text) {
        segment(segment_start, url.start(), &mut spans);
        segment_start = url.end();
    }
    segment(segment_start, text.len(), &mut spans);
    goes_on().then_some(spans)
}

/// How far before a quote [`open_value_start`] reads for an assignment whose
/// value opens at it.
const MAX_NAME_LOOKBACK_BYTES: usize = 256;

/// Reads per byte, at most, of a scan of assignments read as on one line
/// ([`opens_value_at`], [`in_later_value`]): the offset; a key's run, forward
/// and back; a quoted key's search, forward and back; the whitespace after
/// either; a literal's prefix; a value's end. Each key is analysed once
/// ([`AssignmentScanner`]), a byte at most in one run and one quoted key.
const SCAN_READS_PER_BYTE: usize = 12;

/// Where the first value of a secret's assignment in `text` starts that opens
/// with a quote (or a literal behind a prefix or in a call) and may close after
/// the end of `text`: its search for a closing quote ([`continued_search`])
/// reaches that end within [`MAX_QUOTED_VALUE_BREAKS`] line breaks. A cut
/// there leaves none of its lines readable. Such a value's quote is the last
/// of its kind, plain or escaped, so only those four are read, each where an
/// assignment's value opens at it ([`opens_value_at`]). Escapes are not
/// decoded. Every read is charged before it is done: the text read back for
/// the quotes, then for each the bytes before it and the search on from it.
fn open_value_start<E>(
    text: &str,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
) -> Result<Option<usize>, E> {
    let bytes = text.as_bytes();
    // The last plain and escaped quote of each kind, read back from the end.
    let mut last = [None; 4];
    let mut end = bytes.len();
    while end > 1 && last.iter().any(Option::is_none) {
        let start = end.saturating_sub(MAX_NAME_LOOKBACK_BYTES).max(1);
        charge(end - start)?;
        for at in (start..end).rev() {
            let kind = match bytes[at] {
                b'"' => 0,
                b'\'' => 2,
                _ => continue,
            } + usize::from(bytes[at - 1] == b'\\');
            last[kind].get_or_insert(at - kind % 2);
        }
        end = start;
    }
    let mut open = None;
    for quote in last.into_iter().flatten() {
        let from = floor_char_boundary(text, quote.saturating_sub(MAX_NAME_LOOKBACK_BYTES));
        // The search on from the quote reads its line and later ones once:
        // the quote is the last of its kind, so it meets none that could close
        // the value, and checks for no later value ([`in_later_value`]).
        charge((quote + 1 - from) * SCAN_READS_PER_BYTE + (text.len() - quote))?;
        let Some(value) = opens_value_at(text, from, quote) else {
            continue;
        };
        if open_value_end(text, value) == Some(text.len()) {
            open = Some(open.map_or(value, |open: usize| open.min(value)));
        }
    }
    Ok(open)
}

/// Where the value of a secret's assignment starts that opens at the quote at
/// `quote` (plain, or the `\` of an escaped one), reading the assignments in
/// `from..=quote` in order as on one line ([`one_line_value_end`]). `None`
/// where the quote lies in an assignment's key or value, or none opens at it.
fn opens_value_at(text: &str, from: usize, quote: usize) -> Option<usize> {
    let text = &text[..=quote];
    let mut scanner = AssignmentScanner::new(text);
    let mut offset = from;
    while offset <= quote {
        let Some((value, authorization)) = scanner.scan_value(offset, true) else {
            offset += text[offset..].chars().next().map_or(1, char::len_utf8);
            continue;
        };
        let value = offset + value;
        if value > quote {
            return None;
        }
        if value + literal_quote(&text[value..]) == quote {
            return Some(value);
        }
        offset = one_line_value_end(text, value, authorization);
        if offset > quote {
            return None;
        }
        if !authorization {
            let name = taken_name(text, value..offset, true);
            let name = name.and_then(|name| scanner.apart(name));
            scanner.taken = name.filter(|name| !scanner.holds_assignment(*name, true));
        }
    }
    None
}

/// Where a value at `value` that opens with a quote, plain or escaped, or with
/// a literal behind a prefix or in a call, ends if it does not close on its
/// line: past its closing quote on a later line, or the end of `text` where
/// the search for one runs there ([`Search::Ran`]). `None` for any other value.
fn open_value_end(text: &str, value: usize) -> Option<usize> {
    let quote_at = value + literal_quote(&text[value..]);
    let (search, width) = match text.as_bytes().get(quote_at..)? {
        [b'\\', quote @ (b'"' | b'\''), ..] => {
            find_escaped_quote(text, quote_at + 2, *quote)
                .is_none()
                .then_some(())?;
            (continued_search(text, quote_at + 2, *quote, true), 2)
        }
        [quote @ (b'"' | b'\''), ..] => {
            find_quote(text, quote_at + 1, *quote)
                .is_none()
                .then_some(())?;
            (continued_search(text, quote_at + 1, *quote, false), 1)
        }
        _ => return None,
    };
    match search {
        Search::Closed(closing) => Some(closing + width),
        Search::Ran => Some(text.len()),
        Search::Stopped => None,
    }
}

fn redact_sensitive_labels(text: &str) -> String {
    let mut redacted = String::with_capacity(text.len());
    let mut offset = 0;
    for url in URL_RE.find_iter(text) {
        redacted.push_str(&redact_sensitive_labels_outside_urls(
            &text[offset..url.start()],
        ));
        redacted.push_str(url.as_str());
        offset = url.end();
    }
    redacted.push_str(&redact_sensitive_labels_outside_urls(&text[offset..]));
    redacted
}

fn redact_sensitive_labels_outside_urls(text: &str) -> String {
    SENSITIVE_LABEL_RE
        .replace_all(text, |captures: &regex::Captures<'_>| {
            let label = captures.get(0).expect("sensitive label match");
            if label_is_assignment_key(&text[label.end()..]) {
                label.as_str().to_string()
            } else {
                REDACTED_SECRET.to_string()
            }
        })
        .into_owned()
}

fn label_is_assignment_key(suffix: &str) -> bool {
    let suffix = suffix.trim_start_matches(char::is_whitespace);
    let suffix = suffix
        .strip_prefix('"')
        .or_else(|| suffix.strip_prefix('\''))
        .unwrap_or(suffix);
    let suffix = suffix.trim_start_matches(char::is_whitespace);
    matches!(suffix.as_bytes().first(), Some(b'=' | b':'))
}

fn redact_assignments_outside_urls<E>(
    text: &str,
    allow_flags: bool,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
) -> Result<String, E> {
    let Some(classified) = decode_assignment_syntax(text) else {
        return redact_literal_assignments(text, allow_flags, charge);
    };
    let mut redacted = String::with_capacity(text.len());
    let mut scanner = AssignmentScanner::decoded(text, &classified);
    let mut classified_offset = 0;
    let mut source_offset = 0;

    while classified_offset < classified.text.len() {
        scanner.reserve(classified_offset, charge)?;
        if let Some(assignment) = scanner.scan(classified_offset, allow_flags) {
            charge_value(&assignment, charge)?;
            let assignment_start = classified.source_offset(classified_offset);
            let assignment_end = classified.source_offset(classified_offset + assignment.end);
            redacted.push_str(&text[source_offset..assignment_start]);
            redacted.push_str(&redact_classified_assignment(
                text,
                &classified,
                classified_offset,
                assignment,
            ));
            classified_offset += assignment.end;
            source_offset = assignment_end;
        } else {
            let character = classified.text[classified_offset..]
                .chars()
                .next()
                .expect("classified offset remains on a character boundary");
            classified_offset += character.len_utf8();
        }
    }
    redacted.push_str(&text[source_offset..]);

    Ok(redacted)
}

fn redact_literal_assignments<E>(
    text: &str,
    allow_flags: bool,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
) -> Result<String, E> {
    let mut scanner = AssignmentScanner::new(text);
    let mut redacted = String::with_capacity(text.len());
    let mut offset = 0;

    while offset < text.len() {
        scanner.reserve(offset, charge)?;
        if let Some(assignment) = scanner.scan(offset, allow_flags) {
            charge_value(&assignment, charge)?;
            if assignment.is_part {
                redacted.push_str(&text[offset..offset + assignment.value_start]);
                redacted.push_str(REDACTED_SECRET);
            } else {
                let (value, authorization) = (assignment.value_start, assignment.authorization);
                let read = redact_assignment_value(&text[offset..], value, authorization);
                redacted.push_str(&read.1);
            }
            offset += assignment.end;
        } else {
            let character = text[offset..]
                .chars()
                .next()
                .expect("offset remains on a character boundary");
            redacted.push(character);
            offset += character.len_utf8();
        }
    }

    Ok(redacted)
}

/// Charge an assignment for reading its value, which no other assignment
/// reads: a scan goes on after it. A search for a closing quote on later lines
/// that finds none reads at most [`MAX_QUOTED_VALUE_BREAKS`] lines beyond it,
/// so a line is read at most that often.
fn charge_value<E>(
    assignment: &SecretAssignment,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
) -> Result<(), E> {
    charge(assignment.end.saturating_mul(16))
}

fn redact_classified_assignment(
    source: &str,
    classified: &DecodedAssignmentSyntax,
    assignment_start: usize,
    assignment: SecretAssignment,
) -> String {
    let value_start = assignment_start + assignment.value_start;
    let value_end = assignment_start + assignment.end;
    let source_start = classified.source_offset(assignment_start);
    let source_value_start = classified.source_offset(value_start);
    let source_end = classified.source_offset(value_end);
    let value = &classified.text[value_start..value_end];

    if value.starts_with(REDACTED_SECRET) {
        return source[source_start..source_end].to_string();
    }
    if assignment.is_part || assignment.authorization || value.starts_with(['|', '>']) {
        return format!(
            "{}{}",
            &source[source_start..source_value_start],
            REDACTED_SECRET
        );
    }
    let quoted = value.len() >= 2
        && matches!(value.as_bytes().first(), Some(b'"' | b'\''))
        && value.as_bytes().first() == value.as_bytes().last();
    if quoted {
        let opening_end = classified.source_offset(value_start + 1);
        let closing_start = classified.source_offset(value_end - 1);
        return format!(
            "{}{}{}{}",
            &source[source_start..source_value_start],
            &source[source_value_start..opening_end],
            REDACTED_SECRET,
            &source[closing_start..source_end]
        );
    }
    format!(
        "{}{}",
        &source[source_start..source_value_start],
        REDACTED_SECRET
    )
}

/// Decode only bounded assignment syntax so escaped JSON and shell renderings
/// are classified by the same scanner as their literal equivalents. The source
/// spans let the caller replace only secret values without emitting decoded text.
fn decode_assignment_syntax(text: &str) -> Option<DecodedAssignmentSyntax> {
    const MAX_ESCAPED_SYNTAX_DEPTH: usize = 2;
    let mut characters = text
        .char_indices()
        .map(|(start, character)| SyntaxCharacter {
            character,
            source_start: start,
            source_end: start + character.len_utf8(),
        })
        .collect::<Vec<_>>();
    let mut changed = false;

    for _ in 0..MAX_ESCAPED_SYNTAX_DEPTH {
        let (decoded, decoded_changed) = decode_assignment_syntax_once(&characters);
        characters = decoded;
        changed |= decoded_changed;
        if !decoded_changed {
            break;
        }
    }

    changed.then(|| DecodedAssignmentSyntax::from_characters(characters))
}

#[derive(Clone)]
struct SyntaxCharacter {
    character: char,
    source_start: usize,
    source_end: usize,
}

struct DecodedAssignmentSyntax {
    text: String,
    source_boundaries: Vec<(usize, usize)>,
}

impl DecodedAssignmentSyntax {
    fn from_characters(characters: Vec<SyntaxCharacter>) -> Self {
        let mut text = String::with_capacity(characters.len());
        let mut source_boundaries = Vec::with_capacity(characters.len() + 1);
        source_boundaries.push((0, 0));
        for character in characters {
            let offset = text.len();
            debug_assert_eq!(source_boundaries.last().map(|entry| entry.0), Some(offset));
            debug_assert_eq!(
                source_boundaries.last().map(|entry| entry.1),
                Some(character.source_start)
            );
            text.push(character.character);
            source_boundaries.push((text.len(), character.source_end));
        }
        Self {
            text,
            source_boundaries,
        }
    }

    fn source_offset(&self, decoded_offset: usize) -> usize {
        // Boundaries are pushed in increasing decoded order.
        let index = self
            .source_boundaries
            .binary_search_by_key(&decoded_offset, |(offset, _)| *offset)
            .expect("decoded offset remains on a source character boundary");
        self.source_boundaries[index].1
    }
}

fn decode_assignment_syntax_once(characters: &[SyntaxCharacter]) -> (Vec<SyntaxCharacter>, bool) {
    let mut decoded = Vec::with_capacity(characters.len());
    let mut offset = 0;
    let mut changed = false;

    while offset < characters.len() {
        if let Some((character, consumed)) = decode_escaped_syntax_character(&characters[offset..])
        {
            decoded.push(SyntaxCharacter {
                character,
                source_start: characters[offset].source_start,
                source_end: characters[offset + consumed - 1].source_end,
            });
            offset += consumed;
            changed = true;
        } else {
            decoded.push(characters[offset].clone());
            offset += 1;
        }
    }

    (decoded, changed)
}

fn decode_escaped_syntax_character(characters: &[SyntaxCharacter]) -> Option<(char, usize)> {
    if characters.first()?.character != '\\' {
        return None;
    }
    match characters.get(1)?.character {
        '"' | '\'' | '\\' => Some((characters[1].character, 2)),
        'x' => {
            let high = characters.get(2)?.character.to_digit(16)?;
            let low = characters.get(3)?.character.to_digit(16)?;
            Some((char::from_u32(high * 16 + low)?, 4))
        }
        'u' => {
            let mut value = 0;
            for character in characters.get(2..6)? {
                value = value * 16 + character.character.to_digit(16)?;
            }
            Some((char::from_u32(value)?, 6))
        }
        _ => None,
    }
}

/// Scan a bounded, ASCII-shaped assignment without relying on an unbounded
/// regex backtrack. The caller has already capped the input to `MAX_INPUT_BYTES`.
#[derive(Clone, Copy)]
struct SecretAssignment {
    end: usize,
    value_start: usize,
    authorization: bool,
    /// Whether the value is no string or word of its own: a list, a block, or a part of
    /// a value. One marker stands for all of it.
    is_part: bool,
}

/// The assignment scanner over one text, tried at successive offsets. An
/// unquoted key runs from the offset (after a `--` flag) to the end of the
/// key-character run, so every offset in one run reads a key with the same
/// end and the same text after it. The run is analysed once ([`KeySuffixes`])
/// and the whitespace after it skipped once, which keeps a scan of every
/// offset linear in the text instead of quadratic in each run's length. A
/// quoted key likewise: every quote of one kind before the quote that closes
/// it (`\"\"\"key"`) reads a key with that end, so its search and analysis
/// are done once ([`QuotedRun`]).
struct AssignmentScanner<'a> {
    text: &'a str,
    run: Option<KeyRun>,
    /// One run for each kind of quote, so keys of both kinds in turn are
    /// each searched once.
    quoted: [Option<QuotedRun>; 2],
    /// The value of a name that the last assignment took as its own value.
    taken: Option<TakenName>,
    /// Where the last list or block that was read for one ends. One that starts before
    /// that ends there too, or is masked up to there with it.
    read_to: usize,
    /// The rest of such a value where an assignment in it reaches behind it. Those in it
    /// are read as any other, and what stands between them is masked for the value.
    covered: Range<usize>,
    /// Of a decoded text, what it was, and where each sign was written there: tells how
    /// deep a quote is.
    decoded: Option<(&'a str, &'a DecodedAssignmentSyntax)>,
}

/// A name that stands where another's value is read: `credentials:`, then
/// `password: …` on the next line. What follows it is its value, and is read as an
/// assignment of its own that starts right behind the name.
#[derive(Clone, Copy)]
struct TakenName {
    /// Where the name, and what the other took, ends.
    end: usize,
    value: usize,
    authorization: bool,
    value_end: usize,
    /// Whether the value is a list, a block, or a word without the bracket at its end.
    is_part: bool,
}

/// The cached unquoted key-character run `origin..end`.
struct KeyRun {
    keys: KeySuffixes,
    /// The end of the whitespace after the run, once a key needed it.
    gap_end: Option<usize>,
}

impl KeyRun {
    /// Whether a key read from `offset` is part of the run.
    fn holds(&self, offset: usize) -> bool {
        self.keys.origin <= offset && offset < self.keys.end
    }
}

/// The cached quoted keys that open at a `quote` from `origin` on: each
/// closes at `close`, the first such quote after `origin` that no `\`
/// escapes, on the same line; up to `stop` (that quote, or the line's end
/// where there is none) every quote of the kind opens a key that ends there.
struct QuotedRun {
    origin: usize,
    stop: usize,
    close: Option<(KeySuffixes, usize)>,
}

impl<'a> AssignmentScanner<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            text,
            run: None,
            quoted: [None, None],
            taken: None,
            read_to: 0,
            covered: 0..0,
            decoded: None,
        }
    }

    fn decoded(source: &'a str, classified: &'a DecodedAssignmentSyntax) -> Self {
        Self {
            decoded: Some((source, classified)),
            ..Self::new(&classified.text)
        }
    }

    /// The assignment that starts at `offset`, in offsets of `text[offset..]`.
    fn scan(&mut self, offset: usize, allow_flags: bool) -> Option<SecretAssignment> {
        let Some((value_start, authorization)) = self.scan_value(offset, allow_flags) else {
            return self.scan_covered(offset, allow_flags);
        };
        let taken = self.taken.take().filter(|name| name.end == offset);
        if let Some(name) = taken
            && self.reaches_out(name, allow_flags)
        {
            let end = name.value_end.max(self.covered.end);
            self.covered = name.value..end;
            // Now without that name: another can start right here.
            return self.scan(offset, allow_flags);
        }
        let end = taken.map_or_else(
            || redact_assignment_value(&self.text[offset..], value_start, authorization).0,
            |name| name.value_end - offset,
        );
        let is_part = taken.is_some_and(|name| name.is_part);
        if !authorization && !is_part {
            let value = offset + value_start..offset + end;
            let name = taken_name(self.text, value, allow_flags);
            self.taken = name.and_then(|name| self.apart(name));
        }
        Some(SecretAssignment {
            end,
            value_start,
            authorization,
            is_part,
        })
    }

    /// What starts at `offset` of a value that holds assignments: from a letter or digit
    /// up to the next of these, or to a marker.
    fn scan_covered(&mut self, offset: usize, allow_flags: bool) -> Option<SecretAssignment> {
        let text = self.text;
        if !self.covered.contains(&offset) {
            return None;
        }
        if let Some(marker) = marker_at(text, offset) {
            self.covered.start = offset + marker;
            return None;
        }
        let shown = &text[offset..self.covered.end];
        if !shown.starts_with(char::is_alphanumeric) {
            return None;
        }
        let mut ends =
            |at: usize| marker_at(text, at).is_some() || self.scan_value(at, allow_flags).is_some();
        let mut places = shown.char_indices().map(|(at, _)| offset + at).skip(1);
        let end = places.find(|at| ends(*at)).unwrap_or(self.covered.end);
        note_reads(end - offset);
        let is_around = |c: char| c.is_whitespace() || "[]{}()<>=:,\"'\\".contains(c);
        let part = text[offset..end].trim_end_matches(is_around);
        self.covered.start = offset + part.len();
        Some(SecretAssignment {
            end: part.len(),
            value_start: 0,
            authorization: false,
            is_part: true,
        })
    }

    /// Whether an assignment starts in the value of `name`.
    fn holds_assignment(&mut self, name: TakenName, allow_flags: bool) -> bool {
        self.next_assignment(name.value..name.value_end, allow_flags)
            .is_some()
    }

    /// Whether an assignment that starts in the value of `name` may end behind it. Not
    /// read for one in a value that has such an assignment itself.
    fn reaches_out(&mut self, name: TakenName, allow_flags: bool) -> bool {
        let mut at = name.value;
        while let Some((start, authorization)) =
            self.next_assignment(at..name.value_end, allow_flags)
        {
            if self.covered.contains(&name.value) {
                return true;
            }
            // Of `'token: a'b'` the end can be the value of that one.
            let is_glued = self.text[name.value_end..].starts_with(char::is_alphanumeric);
            if is_glued && self.text[name.value..].starts_with(['"', '\'']) {
                return true;
            }
            let end = start + redact_assignment_value(&self.text[start..], 0, authorization).0;
            let is_name = || taken_name(self.text, start..end, allow_flags).is_some();
            if end > name.value_end || !authorization && is_name() {
                return true;
            }
            at = end.max(at + 1);
        }
        false
    }

    /// Where the value of the first assignment that starts in `range` starts, and whether
    /// its key names authorization.
    fn next_assignment(&mut self, range: Range<usize>, allow_flags: bool) -> Option<(usize, bool)> {
        let rest = self.text.get(range.clone())?;
        rest.char_indices().find_map(|(at, _)| {
            note_reads(1);
            let at = range.start + at;
            let (value, authorization) = self.scan_value(at, allow_flags)?;
            Some((at + value, authorization))
        })
    }

    /// `name` with the end of its value, if that is more than signs that open or close
    /// something.
    fn apart(&mut self, mut name: TakenName) -> Option<TakenName> {
        let text = self.text;
        let rest = &text[name.value..];
        if rest.starts_with(['[', '|', '>']) {
            if name.value >= self.read_to {
                self.read_to = if rest.starts_with('[') {
                    self.list_end(name.value)
                } else {
                    block_end(text, name)
                };
            }
            name.value_end = self.read_to;
            name.is_part = true;
            return Some(name);
        }
        let end = redact_assignment_value(rest, 0, name.authorization).0;
        let is_sign = |c: char| c.is_whitespace() || "[]{}()<>=:\"'\\".contains(c);
        let shown = &rest[..end];
        if shown.chars().all(is_sign) {
            return None;
        }
        // The list, object or call that starts there is read by others.
        let mut word = shown.trim_end_matches(['[', '{', '(']);
        if word.len() < end {
            word = word.trim_end_matches([':', '=']);
        }
        name.value_end = name.value + word.len();
        name.is_part = word.len() < end;
        Some(name)
    }

    /// Where the list that opens at `start` ends: past the bracket that closes it, or with
    /// the text, which can have been cut off. A quote that is in more strings than the one
    /// that opened a string is in that string.
    fn list_end(&self, start: usize) -> usize {
        let text = self.text;
        // In how many strings a quote is: the backslashes of the text before it come in
        // pairs at that depth. One that is written as its number (`\u0022`) needs one
        // backslash less.
        let depth_of = |at: usize| {
            let to_end = match self.decoded {
                Some((source, decoded)) => &source[..decoded.source_offset(at + 1)],
                None => &text[..=at],
            };
            let slashes = |before: &str| before.len() - before.trim_end_matches('\\').len();
            let numbers = ["u0022", "u0027", "x22", "x27"];
            match numbers.iter().find_map(|n| to_end.strip_suffix(n)) {
                Some(before) => slashes(before).trailing_zeros() + 1,
                None => (slashes(&to_end[..to_end.len() - 1]) + 1).trailing_zeros(),
            }
        };
        let (mut quote, mut depth) = (None, 0);
        let mut end = text.len();
        for (at, character) in text[start..].char_indices() {
            match (character, quote) {
                ('"' | '\'', None) => quote = Some((character, depth_of(start + at))),
                (_, Some((open, inside))) => {
                    if open == character && depth_of(start + at) <= inside {
                        quote = None;
                    }
                }
                ('[', None) => depth += 1,
                (']', None) if depth == 1 => {
                    end = start + at + 1;
                    break;
                }
                (']', None) => depth -= 1,
                _ => {}
            }
        }
        note_reads(end - start);
        end
    }

    /// Where the value of the assignment that starts at `offset` starts, in
    /// offsets of `text[offset..]`, and whether its key names authorization:
    /// [`Self::scan`] without reading the value.
    fn scan_value(&mut self, offset: usize, allow_flags: bool) -> Option<(usize, bool)> {
        if let Some(name) = self.taken.filter(|name| name.end == offset) {
            return Some((name.value - offset, name.authorization));
        }
        let whole = self.text;
        let text = &whole[offset..];
        if let Some(quote @ (b'\"' | b'\'')) = text.bytes().next() {
            let run = self.quoted_at(offset, quote);
            let (keys, gap_end) = run.close.as_ref()?;
            let key_end = run.stop;
            if offset + 1 == key_end || !keys.is_secret_from(offset + 1) {
                return None;
            }
            return assignment_value_start(
                text,
                key_end + 1 - offset,
                gap_end - offset,
                false,
                allow_flags,
            )
            .map(|value| (value, keys.is_authorization_from(offset + 1)));
        }
        let flag = text.starts_with("--");
        let key_start = offset + if flag { 2 } else { 0 };
        let run = self.run_at(key_start)?;
        if !run.keys.is_secret_from(key_start) {
            return None;
        }
        let authorization = run.keys.is_authorization_from(key_start);
        let key_end = run.keys.end;
        let gap_end = *run.gap_end.get_or_insert_with(|| {
            let mut cursor = key_end;
            skip_assignment_whitespace(whole, &mut cursor);
            cursor
        });
        assignment_value_start(text, key_end - offset, gap_end - offset, flag, allow_flags)
            .map(|value| (value, authorization))
    }

    /// Charge the key a scan at `offset` reads: sixteen visits per byte, for
    /// finding its end and classifying it, at the first offset that reads it,
    /// and one at every later offset, which finds it in the cache. The value of
    /// an assignment is charged once it is found ([`charge_value`]).
    fn reserve<E>(
        &mut self,
        offset: usize,
        charge: &mut dyn FnMut(usize) -> Result<(), E>,
    ) -> Result<(), E> {
        let read = match self.text.as_bytes()[offset] {
            quote @ (b'"' | b'\'') => {
                let known = self.quoted_run(offset, quote).is_some();
                let run = self.quoted_at(offset, quote);
                if known { 0 } else { run.stop - offset }
            }
            _ => {
                let known = self.run.as_ref().is_some_and(|run| run.holds(offset));
                match self.run_at(offset) {
                    Some(run) if !known => run.keys.end - offset,
                    _ => 0,
                }
            }
        };
        charge(read.saturating_mul(16).max(1))
    }

    /// The cached quoted keys that `offset` opens one of.
    fn quoted_run(&self, offset: usize, quote: u8) -> Option<&QuotedRun> {
        self.quoted[usize::from(quote == b'\'')]
            .as_ref()
            .filter(|run| run.origin <= offset && offset < run.stop)
    }

    /// The quoted keys that open with the `quote` at `offset` or after it,
    /// read from the earliest offset of them asked for.
    fn quoted_at(&mut self, offset: usize, quote: u8) -> &QuotedRun {
        if self.quoted_run(offset, quote).is_none() {
            let whole = self.text;
            let close = find_quote(whole, offset + 1, quote);
            let stop = close.unwrap_or_else(|| line_end(whole, offset + 1));
            #[cfg(test)]
            tests::QUOTED_KEY_READS.with(|reads| reads.set(reads.get() + stop - offset));
            self.quoted[usize::from(quote == b'\'')] = Some(QuotedRun {
                origin: offset,
                stop,
                close: close.map(|end| {
                    let mut gap = end + 1;
                    skip_assignment_whitespace(whole, &mut gap);
                    (KeySuffixes::new(whole, offset + 1, end), gap)
                }),
            });
        }
        self.quoted[usize::from(quote == b'\'')]
            .as_ref()
            .expect("quoted run is cached")
    }

    /// The key-character run from `start`, analysed from the earliest offset
    /// of it asked for; `None` when no key character is at `start`.
    fn run_at(&mut self, start: usize) -> Option<&mut KeyRun> {
        if !self.run.as_ref().is_some_and(|run| run.holds(start)) {
            let bytes = self.text.as_bytes();
            let end = start
                + bytes[start..]
                    .iter()
                    .take_while(|byte| is_key_byte(**byte))
                    .count();
            note_reads(end - start);
            if end == start {
                return None;
            }
            self.run = Some(KeyRun {
                keys: KeySuffixes::new(self.text, start, end),
                gap_end: None,
            });
        }
        self.run.as_mut()
    }
}

/// The name at the end of `value`, which an assignment read as its value in `text`, if
/// a value of its own follows it. Reads `value`, the name's separator and the blanks
/// before what follows, so a scan reads no part of a text again more than once.
///
/// - The name of a secret counts before a `:` or `=`, and as a flag before a blank.
/// - So does any name in quotes.
/// - Another name counts only before a `:` with its value on the same line
///   (`token:`, then `prod: …`). A `=` can end a value (`c2VjcmV0MQ==`).
///
/// The name itself is hidden as the value that it was taken for: it can be one.
fn taken_name(text: &str, mut value: Range<usize>, allow_flags: bool) -> Option<TakenName> {
    let bytes = text.as_bytes();
    // A line break can be written as an escape, also in strings in strings.
    loop {
        let rest = &text[value.clone()];
        let escape = rest.trim_start_matches('\\');
        if escape.len() == rest.len() || !escape.starts_with(['n', 'r']) {
            break;
        }
        value.start = value.end - escape.len() + 1;
    }
    let word = &bytes[value.clone()];
    let quote = word.first().copied()?;
    let is_quoted = matches!(quote, b'"' | b'\'');
    if matches!(quote, b'\\' | b'|' | b'>') || word.starts_with(REDACTED_SECRET.as_bytes()) {
        return None;
    }
    note_reads(word.len());
    // `name: …`, or `name : …` and `"name": …` with the separator behind the word.
    let joined = !is_quoted && matches!(word.last(), Some(b':' | b'='));
    // `name := …`.
    let is_walrus = joined && word.ends_with(b":=");
    let key_end = value.end - usize::from(joined || is_quoted) - usize::from(is_walrus);
    let from = value.start + usize::from(is_quoted);
    let key = bytes.get(from..key_end)?.iter().rev();
    let key_start = key_end - key.take_while(|byte| is_key_byte(**byte)).count();
    if key_start == key_end || is_quoted && (key_start != from || bytes[key_end] != quote) {
        return None;
    }
    let keys = KeySuffixes::new(text, key_start, key_end);
    // A marker in quotes is read as the name of a secret the next time.
    let is_secret = is_quoted || keys.is_secret_from_any();
    let separator = if joined {
        key_end
    } else {
        skip_blanks(text, value.end)
    };
    let mut at = match bytes.get(separator..)? {
        [b':', ..] if joined && (is_secret || !is_walrus) => value.end,
        [b'=', ..] if joined && is_secret => value.end,
        [b':' | b'=', next, ..] if !joined && is_secret && !b"=>:".contains(next) => separator + 1,
        _ if is_secret && allow_flags && word.starts_with(b"--") && separator > value.end => {
            separator
        }
        _ => return None,
    };
    if !is_secret {
        let blanks_end = skip_blanks(text, at);
        let on_line = !matches!(bytes.get(blanks_end), Some(b'\r' | b'\n'));
        if !bytes[key_start].is_ascii_alphabetic() || blanks_end == at || !on_line {
            return None;
        }
    }
    skip_assignment_whitespace(text, &mut at);
    let first = bytes.get(at)?;
    // Nothing that ends a value is one.
    (!b",;}])&#".contains(first)).then(|| TakenName {
        end: value.end,
        value: at,
        authorization: keys.is_authorization_from(key_start),
        value_end: at,
        is_part: false,
    })
}

/// Where the block (`|`, `>`) that is the value of `name` ends: before the break of the
/// line ahead of the first that stands no deeper than the name's.
fn block_end(text: &str, name: TakenName) -> usize {
    let indent = |line: &str| line.len() - line.trim_start_matches([' ', '\t']).len();
    let line_start = text[..name.end].rfind('\n').map_or(0, |at| at + 1);
    let own = indent(&text[line_start..name.end]);
    let mut end = line_end(text, name.value);
    for line in text[end..].split_inclusive('\n').skip(1) {
        let shown = line.trim_end();
        if !shown.is_empty() && indent(line) <= own {
            break;
        }
        note_reads(line.len());
        if !shown.is_empty() {
            end = shown.as_ptr() as usize + shown.len() - text.as_ptr() as usize;
        }
    }
    end
}

/// Where the blanks and tabs at `at` end.
fn skip_blanks(text: &str, at: usize) -> usize {
    let blanks = text[at..]
        .bytes()
        .take_while(|byte| matches!(byte, b' ' | b'\t'));
    let end = at + blanks.count();
    note_reads(end - at);
    end
}

fn is_key_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-')
}

/// The scan after a secret key: `key_end` is where the key (and its closing
/// quote) ends and `cursor` where the whitespace after it ends, both in
/// offsets of `text`. Returns where the value starts.
fn assignment_value_start(
    text: &str,
    key_end: usize,
    mut cursor: usize,
    flag: bool,
    allow_flags: bool,
) -> Option<usize> {
    let has_separator = matches!(text.as_bytes().get(cursor), Some(b'=' | b':'));
    if has_separator {
        cursor += 1;
        skip_assignment_whitespace(text, &mut cursor);
    } else if !flag || !allow_flags || cursor == key_end {
        return None;
    }
    Some(cursor)
}

fn skip_assignment_whitespace(text: &str, cursor: &mut usize) {
    while let Some(character) = text[*cursor..].chars().next() {
        if !character.is_whitespace() {
            break;
        }
        note_reads(character.len_utf8());
        *cursor += character.len_utf8();
    }
}

const SECRET_KEY_WORDS: [&str; 15] = [
    "apikey",
    "accesstoken",
    "accesskey",
    "authorization",
    "auth",
    "bearer",
    "clientsecret",
    "credential",
    "credentials",
    "password",
    "passwd",
    "secret",
    "token",
    "privatekey",
    "key",
];

const AUTHORIZATION_KEY_WORDS: [&str; 3] = ["authorization", "auth", "bearer"];

/// The longest word a key's parts are compared with.
const MAX_SECRET_KEY_WORD_BYTES: usize = {
    let mut longest = 0;
    let mut index = 0;
    while index < SECRET_KEY_WORDS.len() {
        if SECRET_KEY_WORDS[index].len() > longest {
            longest = SECRET_KEY_WORDS[index].len();
        }
        index += 1;
    }
    longest
};

/// A key is secret when its letters and digits, lowercased, form a secret
/// word, or its last part does. Parts are the runs of ASCII letters and
/// digits, split again where an uppercase letter follows a lowercase one.
#[cfg(test)]
fn is_secret_key(key: &str) -> bool {
    KeySuffixes::new(key, 0, key.len()).is_secret_from(0)
}

/// Whether a key's letters and digits, lowercased, name an authorization
/// header, whose value runs to the end of its line.
#[cfg(test)]
fn is_authorization_key(key: &str) -> bool {
    KeySuffixes::new(key, 0, key.len()).is_authorization_from(0)
}

/// The key classification of every suffix `text[from..end]` with
/// `origin <= from <= end`, from one pass over `text[origin..end]`.
///
/// A part boundary inside a suffix depends only on the byte before it (a
/// separator, or a lowercase letter before an uppercase one), never on where
/// the suffix starts, so a suffix's parts are the whole text's parts after
/// `from`, the first one cut at `from`. Its last part is therefore the
/// whole text's last part when `from` is at or before that part's start, and
/// the rest of that part otherwise. Its letters and digits are the whole
/// text's after `from`, and only a suffix with at most
/// [`MAX_SECRET_KEY_WORD_BYTES`] of them can spell a word, so the last few
/// are enough. Bytes outside ASCII act as separators, as their characters do.
struct KeySuffixes {
    origin: usize,
    end: usize,
    /// Where the last part of `text[origin..end]` starts and ends.
    last_part: Option<(usize, usize)>,
    /// The last letters and digits of `text[origin..end]`, lowercased, with
    /// their offsets, latest last: one more than a word holds, which tells
    /// a longer suffix apart. The last part's end lies among them.
    tail: [(usize, u8); MAX_SECRET_KEY_WORD_BYTES + 1],
    tail_len: usize,
}

impl KeySuffixes {
    fn new(text: &str, origin: usize, end: usize) -> Self {
        let bytes = text.as_bytes();
        let mut part_start = None;
        let mut last_part = None;
        let mut previous_was_lowercase = false;
        for (index, byte) in bytes.iter().enumerate().take(end).skip(origin) {
            if !byte.is_ascii_alphanumeric() {
                if let Some(start) = part_start.take() {
                    last_part = Some((start, index));
                }
                previous_was_lowercase = false;
                continue;
            }
            if byte.is_ascii_uppercase()
                && previous_was_lowercase
                && let Some(start) = part_start.replace(index)
            {
                last_part = Some((start, index));
            }
            part_start.get_or_insert(index);
            previous_was_lowercase = byte.is_ascii_lowercase();
        }
        if let Some(start) = part_start {
            last_part = Some((start, end));
        }

        let mut tail = [(0, 0); MAX_SECRET_KEY_WORD_BYTES + 1];
        let mut tail_len = 0;
        for index in (origin..end).rev() {
            if tail_len == tail.len() {
                break;
            }
            if bytes[index].is_ascii_alphanumeric() {
                tail_len += 1;
                tail[tail.len() - tail_len] = (index, bytes[index].to_ascii_lowercase());
            }
        }
        let unused = tail.len() - tail_len;
        tail.rotate_left(unused);
        Self {
            origin,
            end,
            last_part,
            tail,
            tail_len,
        }
    }

    /// Whether [`Self::is_secret_from`] holds from any offset, as an unquoted key is
    /// read at each: the last letters and digits then spell a word.
    fn is_secret_from_any(&self) -> bool {
        let tail = &self.tail[..self.tail_len];
        SECRET_KEY_WORDS.iter().any(|word| {
            let start = tail.len().checked_sub(word.len());
            start.is_some_and(|start| {
                let letters = tail[start..].iter().map(|(_, byte)| *byte);
                letters.eq(word.bytes())
            })
        })
    }

    fn is_secret_from(&self, from: usize) -> bool {
        self.letters_and_digits_spell(from, &SECRET_KEY_WORDS)
            || self.last_part_spells(from, &SECRET_KEY_WORDS)
    }

    fn is_authorization_from(&self, from: usize) -> bool {
        self.letters_and_digits_spell(from, &AUTHORIZATION_KEY_WORDS)
    }

    /// Whether the lowercased letters and digits of `text[from..end]` are
    /// one of `words`.
    fn letters_and_digits_spell(&self, from: usize, words: &[&str]) -> bool {
        debug_assert!(self.origin <= from && from <= self.end);
        let tail = &self.tail[..self.tail_len];
        let suffix = &tail[tail.partition_point(|(offset, _)| *offset < from)..];
        suffix.len() <= MAX_SECRET_KEY_WORD_BYTES
            && words.iter().any(|word| {
                word.len() == suffix.len()
                    && word
                        .bytes()
                        .zip(suffix)
                        .all(|(letter, (_, byte))| letter == *byte)
            })
    }

    /// Whether the lowercased last part of `text[from..end]` is one of
    /// `words`. Every byte of a part is a letter or digit, so a part short
    /// enough to be a word lies within `tail`.
    fn last_part_spells(&self, from: usize, words: &[&str]) -> bool {
        let Some((start, end)) = self.last_part else {
            return false;
        };
        let start = from.max(start);
        if start >= end || end - start > MAX_SECRET_KEY_WORD_BYTES {
            return false;
        }
        let tail = &self.tail[..self.tail_len];
        let part = &tail[tail.len() - (end - start)..];
        debug_assert_eq!(part.first().map(|(offset, _)| *offset), Some(start));
        words.iter().any(|word| {
            word.len() == part.len()
                && word
                    .bytes()
                    .zip(part)
                    .all(|(letter, (_, byte))| letter == *byte)
        })
    }
}

fn redact_assignment_value(text: &str, value_start: usize, authorization: bool) -> (usize, String) {
    let bytes = text.as_bytes();
    if text[value_start..].starts_with(REDACTED_SECRET) {
        let end = value_start + REDACTED_SECRET.len();
        return (end, text[..end].to_string());
    }
    if authorization {
        let end = later_closing_quote(text, value_start)
            .unwrap_or_else(|| authorization_value_end(text, value_start));
        let kept = open_quote_at_end(&text[value_start..end], end == text.len());
        return (
            end,
            format!("{}{kept}{}", &text[..value_start], REDACTED_SECRET),
        );
    }

    if matches!(bytes.get(value_start), Some(b'|' | b'>')) {
        return redact_block_assignment_value(text, value_start);
    }

    if matches!(
        (bytes.get(value_start), bytes.get(value_start + 1)),
        (Some(b'\\'), Some(b'\"' | b'\''))
    ) {
        let quote = bytes[value_start + 1];
        let closing = find_escaped_quote(text, value_start + 2, quote)
            .or_else(|| continued_quote(text, value_start + 2, quote, true));
        let end = closing.map_or_else(|| line_end(text, value_start), |index| index + 2);
        let closing_text = closing.map_or("", |index| &text[index..index + 2]);
        return (
            end,
            format!(
                "{}{}{}{}",
                &text[..value_start],
                &text[value_start..value_start + 2],
                REDACTED_SECRET,
                closing_text
            ),
        );
    }

    if let Some(quote @ (b'\"' | b'\'')) = bytes.get(value_start).copied() {
        let closing = value_closing_quote(text, value_start + 1, quote);
        let end = closing.map_or_else(|| line_end(text, value_start), |index| index + 1);
        let closing_text = closing.map_or("", |index| &text[index..index + 1]);
        return (
            end,
            format!(
                "{}{}{}{}",
                &text[..value_start],
                &text[value_start..value_start + 1],
                REDACTED_SECRET,
                closing_text
            ),
        );
    }

    let mut end = value_start;
    while let Some(character) = text[end..].chars().next() {
        note_reads(character.len_utf8());
        if character.is_whitespace()
            || matches!(
                character,
                ',' | ';' | '}' | ']' | ')' | '"' | '\'' | '&' | '#'
            )
        {
            break;
        }
        end += character.len_utf8();
    }
    (end, format!("{}{}", &text[..value_start], REDACTED_SECRET))
}

fn line_end(text: &str, start: usize) -> usize {
    let end = text[start..]
        .find(['\r', '\n'])
        .map_or(text.len(), |offset| start + offset);
    note_reads(end - start);
    end
}

/// Counts bytes an assignment scan read, which tests compare with its charges.
#[inline]
fn note_reads(bytes: usize) {
    #[cfg(test)]
    tests::ASSIGNMENT_READS.with(|reads| reads.set(reads.get() + bytes));
    #[cfg(not(test))]
    let _ = bytes;
}

/// The end of a value at `start` in quotes, plain or escaped, that close on a
/// later line ([`continued_quote`]), past its closing quote.
fn later_closing_quote(text: &str, start: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    match bytes.get(start..)? {
        [b'\\', quote @ (b'"' | b'\''), ..] => find_escaped_quote(text, start + 2, *quote)
            .is_none()
            .then(|| continued_quote(text, start + 2, *quote, true))?
            .map(|at| at + 2),
        [quote @ (b'"' | b'\''), ..] => find_quote(text, start + 1, *quote)
            .is_none()
            .then(|| continued_quote(text, start + 1, *quote, false))?
            .map(|at| at + 1),
        _ => None,
    }
}

/// The quote that opens `value`, plain or escaped, where nothing in it closes
/// it and it runs to the end of the text (`at_end`), as where a URL in it ends
/// what the passes read: kept, so that what follows the URL is read as part
/// of it. Empty otherwise.
fn open_quote_at_end(value: &str, at_end: bool) -> &str {
    let opening = match value.as_bytes() {
        [b'\\', b'"' | b'\'', ..] => &value[..2],
        [b'"' | b'\'', ..] => &value[..1],
        _ => return "",
    };
    let closed = value[opening.len()..].contains(&opening[opening.len() - 1..]);
    if at_end && !closed { opening } else { "" }
}

fn authorization_value_end(text: &str, start: usize) -> usize {
    let end = text[start..]
        .find(['\r', '\n', ';'])
        .map_or(text.len(), |offset| start + offset);
    note_reads(end - start);
    end
}

fn redact_block_assignment_value(text: &str, value_start: usize) -> (usize, String) {
    let style_line_end = line_end(text, value_start);
    if style_line_end == text.len() {
        return (
            style_line_end,
            format!("{}{}", &text[..value_start], REDACTED_SECRET),
        );
    }

    let bytes = text.as_bytes();
    let block_line_break = if bytes.get(style_line_end) == Some(&b'\r')
        && bytes.get(style_line_end + 1) == Some(&b'\n')
    {
        "\r\n"
    } else {
        "\n"
    };
    let mut cursor = style_line_end + block_line_break.len();
    loop {
        let line_start = cursor;
        let line_end = line_end(text, line_start);
        let line_is_indented = matches!(bytes.get(line_start), Some(b' ' | b'\t'));
        let line_is_empty = line_start == line_end;
        if !line_is_indented && !line_is_empty {
            // Removing the style marker ensures a second pass sees an ordinary
            // redacted assignment rather than a block that absorbs `next=value`.
            return (
                line_start,
                format!(
                    "{}{}{}",
                    &text[..value_start],
                    REDACTED_SECRET,
                    block_line_break
                ),
            );
        }
        if line_end == text.len() {
            return (
                text.len(),
                format!("{}{}", &text[..value_start], REDACTED_SECRET),
            );
        }
        cursor = if bytes.get(line_end) == Some(&b'\r') && bytes.get(line_end + 1) == Some(&b'\n') {
            line_end + 2
        } else {
            line_end + 1
        };
    }
}

fn find_quote(text: &str, start: usize, quote: u8) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut cursor = start;
    while let Some(byte) = bytes.get(cursor) {
        if *byte == b'\n' || *byte == b'\r' {
            return None;
        }
        if *byte == quote && (cursor == start || bytes[cursor - 1] != b'\\') {
            return Some(cursor);
        }
        note_reads(1);
        cursor += 1;
    }
    None
}

fn find_escaped_quote(text: &str, start: usize, quote: u8) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut cursor = start;
    while cursor + 1 < bytes.len() {
        if bytes[cursor] == b'\\' && bytes[cursor + 1] == quote {
            return Some(cursor);
        }
        if matches!(bytes[cursor], b'\n' | b'\r') {
            return None;
        }
        note_reads(1);
        cursor += 1;
    }
    None
}

/// Line breaks a quoted value may run over to its closing quote.
const MAX_QUOTED_VALUE_BREAKS: usize = 8;

/// The quote that closes a value whose text starts at `start`: on its line as
/// [`find_quote`] finds it, or else [`continued_quote`].
fn value_closing_quote(text: &str, start: usize, quote: u8) -> Option<usize> {
    find_quote(text, start, quote).or_else(|| continued_quote(text, start, quote, false))
}

/// The quote on a later line that closes a value opened before `start` and
/// not closed on its line: the first quote of the same kind (with `escaped`,
/// a `\` and the quote) after the line break, within
/// [`MAX_QUOTED_VALUE_BREAKS`] line breaks (`\r\n` is one), and only if it
/// does not look like one that opens a string. Such a quote stands after a
/// blank, `=`, `(`, `,`, `:`, `[`, `{` or at a line's start, and before a
/// character that is no blank and does not end a value
/// (`password="a` then `printf "b"`), or before blanks and a line break
/// (`tool --key "` at a line's end). Reads at most those lines, so a scan
/// reads no line of the text more often than that ([`charge_value`]).
fn continued_quote(text: &str, start: usize, quote: u8, escaped: bool) -> Option<usize> {
    match continued_search(text, start, quote, escaped) {
        Search::Closed(at) => Some(at),
        Search::Stopped | Search::Ran => None,
    }
}

/// How [`continued_quote`]'s search ends.
#[derive(Debug, PartialEq, Eq)]
enum Search {
    /// At the quote that closes the value.
    Closed(usize),
    /// At a quote that opens a string, or past the bound.
    Stopped,
    /// At the end of the text, within the bound: what follows could close it.
    Ran,
}

fn continued_search(text: &str, start: usize, quote: u8, escaped: bool) -> Search {
    let bytes = text.as_bytes();
    let Some(first_break) = bytes
        .get(start..)
        .and_then(|rest| rest.iter().position(|b| matches!(b, b'\n' | b'\r')))
    else {
        return Search::Ran;
    };
    let mut cursor = start + first_break;
    let mut breaks = 0;
    note_reads(first_break);
    while let Some(&byte) = bytes.get(cursor) {
        note_reads(1);
        if matches!(byte, b'\n' | b'\r') {
            if !(byte == b'\n' && cursor > 0 && bytes[cursor - 1] == b'\r') {
                breaks += 1;
                if breaks > MAX_QUOTED_VALUE_BREAKS {
                    return Search::Stopped;
                }
            }
            cursor += 1;
            continue;
        }
        let (at, after) = if escaped {
            if byte != b'\\' || bytes.get(cursor + 1) != Some(&quote) {
                cursor += 1;
                continue;
            }
            (cursor, cursor + 2)
        } else {
            if byte != quote || bytes[cursor - 1] == b'\\' {
                cursor += 1;
                continue;
            }
            (cursor, cursor + 1)
        };
        let before = bytes[at - 1];
        let opens_after = before.is_ascii_whitespace() || b"=(,:[{".contains(&before);
        let rest = &bytes[after..];
        let blanks = rest
            .iter()
            .take_while(|b| matches!(b, b' ' | b'\t'))
            .count();
        let opens_before = match rest.get(blanks) {
            Some(b'\n' | b'\r') => true,
            Some(next) => blanks == 0 && !b";,)]}&|<>\"'`".contains(next),
            None => false,
        };
        return if opens_after && opens_before
            || in_later_value(text, start + first_break, at, after)
        {
            Search::Stopped
        } else {
            Search::Closed(at)
        };
    }
    Search::Ran
}

/// Whether `at` lies in a secret's assignment that starts between `from` and
/// `at`, read as on one line ([`one_line_value_end`]): in its key, at the
/// quote that opens its value, or in a value that does not end before `at`
/// (`password="a` then `TOKEN='b"c'`). A value that closed there would take
/// the start of that one, and leave its rest readable. So does one that
/// closed after a declaration the last pass reads ([`declares_secret`],
/// [`declares_type`]), even where that declaration ends before `at`. One scan
/// of `from..after` (`after` follows the quote at `at`) and of the key there;
/// the value is read no further than `at`.
fn in_later_value(text: &str, from: usize, at: usize, after: usize) -> bool {
    if declares_secret(&text[from..after]) {
        return true;
    }
    let mut scanner = AssignmentScanner::new(text);
    let mut offset = from;
    while offset <= at {
        let Some((value, authorization)) = scanner.scan_value(offset, true) else {
            offset += text[offset..].chars().next().map_or(1, char::len_utf8);
            continue;
        };
        let value = offset + value;
        if value >= at {
            return true;
        }
        offset = one_line_value_end(&text[..=at], value, authorization);
        if offset > at || declares_type(text, value, offset) {
            return true;
        }
    }
    false
}

/// Whether `text` holds the start of a secret's declaration with a string type
/// or as a subscript ([`declared_starts`]), as the last pass reads it: decoded
/// where it holds a `\\`. A declaration's own quotes end it, so one that a
/// quote of the search would cut into lies within the search's text.
fn declares_secret(text: &str) -> bool {
    let decoded = text
        .contains('\\')
        .then(|| decode_assignment_syntax(text))
        .flatten();
    let scan = decoded.as_ref().map_or(text, |decoded| &decoded.text);
    declared_starts(scan).next().is_some()
}

/// Whether the value from `value` to `end` follows a colon and is a type that
/// a declared value follows (`api_key: str =`), as the last pass reads it
/// behind the marker that takes the type's first word ([`type_end`]): within a
/// bounded window. Or `:=`, also once a marker took its `=` (`password :`
/// directly before the value).
fn declares_type(text: &str, value: usize, end: usize) -> bool {
    let before = &text[..value];
    before.trim_end().ends_with(':')
        && (text[value..].starts_with('=')
            || before
                .strip_suffix(':')
                .is_some_and(|name| name.ends_with(char::is_whitespace))
            || type_end(&text[end..]).is_some())
}

/// Where a secret's value at `value` ends as [`redact_assignment_value`] reads
/// it on one line, also behind a literal's prefix, in a call or behind the
/// marker that took one ([`literal_quote`]), but a block (`|`, `>`) runs to
/// the end of `text`. Reads
/// nothing past `text`, so a caller bounds it by cutting `text`.
fn one_line_value_end(text: &str, value: usize, authorization: bool) -> usize {
    let rest = &text[value..];
    if authorization {
        return authorization_value_end(text, value);
    }
    let quote_at = value + literal_quote(rest);
    if quote_at == value && rest.starts_with(REDACTED_SECRET) {
        return value + REDACTED_SECRET.len();
    }
    match text.as_bytes()[quote_at..] {
        [b'|' | b'>', ..] => text.len(),
        [b'\\', quote @ (b'"' | b'\''), ..] => find_escaped_quote(text, quote_at + 2, quote)
            .map_or_else(|| line_end(text, value), |at| at + 2),
        [quote @ (b'"' | b'\''), ..] => {
            find_quote(text, quote_at + 1, quote).map_or_else(|| line_end(text, value), |at| at + 1)
        }
        _ => {
            let end = rest.find(|character: char| {
                character.is_whitespace() || ",;}])\"'&#".contains(character)
            });
            end.map_or(text.len(), |end| value + end)
        }
    }
}

/// Rounds [`mask_after_escapes`] reads a text again. Ordinary text needs three.
const MAX_SETTLING_ROUNDS: usize = 3;
/// Bytes [`settle`] reads in all its rounds. Masking many short values can make
/// text four times as long.
const MAX_SETTLING_BYTES: usize = 6 * MAX_INPUT_BYTES;
const MAX_PERCENT_DECODE_DEPTH: usize = 2;
const MAX_NESTED_URL_DEPTH: usize = 2;

// Without a complete %HH escape, decoding cannot change a candidate's scheme.
// Keep this linear guard aligned with the reservation and both scanner entries.
fn has_percent_escape(text: &str) -> bool {
    text.as_bytes().windows(3).any(|bytes| {
        bytes[0] == b'%' && bytes[1].is_ascii_hexdigit() && bytes[2].is_ascii_hexdigit()
    })
}

/// Reads per byte, at most, of [`find_encoded_url_candidate`] and the decoding
/// around it in a text with a percent escape. At each character: one binary
/// search over the literal URLs, of which a text of `n` bytes holds at most
/// `n / 4`, so at most `ceil(log2(n / 4)) + 1` probes: 13 at 16 KiB, and 29 for
/// any text up to 1 GiB, whatever the passes make of a charged text. Where a
/// run of scheme characters is read again, at each of the 3 decodings `p`, 5
/// decoded bytes of up to `3^p` bytes each (its end twice, the rest of `://`
/// and its first byte), so 65; and under 4 inside the runs, which do not
/// overlap. The escape checks, the candidates found and the decoding of the
/// text between them read each byte under 30 times more. With 13 probes that
/// is under 112, and with 29 under 128. The session-text passes
/// ([`url_pass_line`]) are not charged, as before.
const ENCODED_URL_READS_PER_BYTE: usize = 128;

/// What the encoded-URL search reads of `text` at most. Without a percent
/// escape there is no search.
fn encoded_url_search_reads(text: &str) -> usize {
    let per_byte = if has_percent_escape(text) {
        ENCODED_URL_READS_PER_BYTE
    } else {
        4
    };
    text.len().saturating_mul(per_byte)
}

fn redact_encoded_url_candidates<E>(
    text: &str,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
) -> Result<String, E> {
    if !has_percent_escape(text) {
        return Ok(text.to_owned());
    }
    let literal_urls = URL_RE
        .find_iter(text)
        .map(|capture| (capture.start(), capture.end()))
        .collect::<Vec<_>>();
    let mut redacted = String::with_capacity(text.len());
    let mut source_offset = 0;
    let mut scan_offset = 0;

    while let Some((start, end, decoded)) =
        find_encoded_url_candidate(text, scan_offset, &literal_urls)
    {
        redacted.push_str(&text[source_offset..start]);
        let (url, trailing) = split_url_trailing_punctuation(&decoded);
        redacted.push_str(&sanitize_url_at_depth(url, 0, charge)?);
        redacted.push_str(trailing);
        source_offset = end;
        scan_offset = end;
    }

    redacted.push_str(&text[source_offset..]);
    Ok(redacted)
}

fn find_encoded_url_candidate(
    text: &str,
    offset: usize,
    literal_urls: &[(usize, usize)],
) -> Option<(usize, usize, String)> {
    // Shared by top-level candidates and URL component inspection. Without
    // complete percent escapes, no candidate can decode into a different URL scheme.
    if !has_percent_escape(&text[offset..]) {
        return None;
    }
    // The last run of scheme characters, for each number of decodings. A later
    // start before its end has the same end: no start lies inside an escape,
    // since what precedes the rest of one is `%` or a hex digit and so no
    // boundary. Each character is then read once, not once for every start.
    let mut runs = [(offset, false); MAX_PERCENT_DECODE_DEPTH + 1];
    for (relative_start, _) in text[offset..].char_indices() {
        let start = offset + relative_start;
        if inside_literal_url(literal_urls, start) || !encoded_url_candidate_boundary(text, start) {
            continue;
        }
        let mut starts_url = |passes: usize| {
            if start >= runs[passes].0 {
                // The undecoded run holds no `%`. Without one in the next three
                // bytes either, decoding changes neither the run nor what follows.
                let plain = runs[0];
                let mut after = text.as_bytes()[plain.0..].iter().take(3);
                runs[passes] = if passes > 0 && !after.any(|byte| *byte == b'%') {
                    plain
                } else {
                    scheme_run(text.as_bytes(), start, passes)
                };
            }
            runs[passes].1
                && decoded_byte(text.as_bytes(), start, passes)
                    .is_some_and(|(byte, _)| byte.is_ascii_alphabetic())
        };
        if starts_url(0) || !(1..=MAX_PERCENT_DECODE_DEPTH).any(&mut starts_url) {
            continue;
        }
        let end = encoded_url_candidate_end(text, start);
        if let Some(decoded) = decode_url_candidate_until_scheme(&text[start..end]) {
            return Some((start, end, decoded));
        }
    }
    None
}

/// Whether `at` lies in one of `literal_urls`, which are in order and apart.
fn inside_literal_url(literal_urls: &[(usize, usize)], at: usize) -> bool {
    let next = literal_urls.partition_point(|(_, end)| {
        #[cfg(test)]
        URL_SEARCH_STEPS.with(|steps| steps.set(steps.get() + 1));
        *end <= at
    });
    literal_urls
        .get(next)
        .is_some_and(|(start, _)| *start <= at)
}

/// Where the scheme characters from `start` on end in `text` decoded `passes`
/// times, as an offset in `text` itself, and whether `://` follows them.
fn scheme_run(text: &[u8], start: usize, passes: usize) -> (usize, bool) {
    let mut end = start;
    while let Some((byte, next)) = decoded_byte(text, end, passes)
        && is_url_scheme_byte(byte)
    {
        end = next;
    }
    let mut after = end;
    let separated = b"://".iter().all(|expected| {
        decoded_byte(text, after, passes).is_some_and(|(byte, next)| {
            after = next;
            byte == *expected
        })
    });
    (end, separated)
}

/// The byte that [`percent_decode_once`], applied `passes` times, makes of
/// what stands at `at`, and the offset after that. Only ASCII bytes are the
/// same: that function also replaces invalid UTF-8.
fn decoded_byte(text: &[u8], at: usize, passes: usize) -> Option<(u8, usize)> {
    let Some(passes) = passes.checked_sub(1) else {
        #[cfg(test)]
        URL_SEARCH_STEPS.with(|steps| steps.set(steps.get() + 1));
        return text.get(at).map(|byte| (*byte, at + 1));
    };
    let (byte, next) = decoded_byte(text, at, passes)?;
    if byte == b'%'
        && let Some((high, next)) = decoded_byte(text, next, passes)
        && let Some((low, next)) = decoded_byte(text, next, passes)
        && let (Some(high), Some(low)) = (hex_value(high), hex_value(low))
    {
        return Some((high * 16 + low, next));
    }
    Some((byte, next))
}

// What `find_encoded_url_candidate` read on this thread, for tests.
#[cfg(test)]
thread_local! {
    static URL_SEARCH_STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn encoded_url_candidate_boundary(text: &str, start: usize) -> bool {
    let Some(previous) = text[..start].chars().next_back() else {
        return true;
    };
    !previous.is_ascii_alphanumeric() && previous != '_' && previous != '%'
}

fn encoded_url_candidate_end(text: &str, start: usize) -> usize {
    text[start..]
        .char_indices()
        .find_map(|(offset, character)| {
            (character.is_whitespace() || matches!(character, '<' | '>' | '"' | '\''))
                .then_some(start + offset)
        })
        .unwrap_or(text.len())
}

/// Decode only enough of an encoded URL candidate to expose its first
/// recognizable scheme-relative structure. Component delimiters that remain
/// encoded at that point belong to their original component and are never
/// allowed to create a new one during classification.
fn decode_url_candidate_until_scheme(candidate: &str) -> Option<String> {
    let mut representation = candidate.to_string();
    for pass in 0..=MAX_PERCENT_DECODE_DEPTH {
        if has_supported_absolute_url_prefix(&representation) {
            return Some(representation);
        }
        if pass == MAX_PERCENT_DECODE_DEPTH {
            break;
        }
        let decoded = percent_decode_once(&representation);
        if decoded == representation {
            break;
        }
        representation = decoded;
    }
    None
}

/// Decode a URL component for inspection without decoding through an encoded
/// nested URL's first recognized scheme. Text outside an encoded candidate
/// keeps the component-local bounded decoding used by the ordinary URL path.
fn decode_url_component_for_inspection<E>(
    value: &str,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
) -> Result<String, E> {
    charge(value.len())?;
    charge(encoded_url_search_reads(value))?;
    let literal_urls = URL_RE
        .find_iter(value)
        .map(|capture| (capture.start(), capture.end()))
        .collect::<Vec<_>>();
    let mut decoded = String::with_capacity(value.len());
    let mut source_offset = 0;
    let mut scan_offset = 0;

    while let Some((start, end, candidate)) =
        find_encoded_url_candidate(value, scan_offset, &literal_urls)
    {
        decoded.push_str(&percent_decode_bounded(&value[source_offset..start]));
        decoded.push_str(&candidate);
        source_offset = end;
        scan_offset = end;
    }

    decoded.push_str(&percent_decode_bounded(&value[source_offset..]));
    Ok(decoded)
}

fn redact_urls_at_depth<E>(
    text: &str,
    depth: usize,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
) -> Result<String, E> {
    charge(text.len())?;
    let mut redacted = String::with_capacity(text.len());
    let mut offset = 0;
    for capture in URL_RE.find_iter(text) {
        redacted.push_str(&text[offset..capture.start()]);
        let (url, trailing) = split_url_trailing_punctuation(capture.as_str());
        redacted.push_str(&sanitize_url_at_depth(url, depth, charge)?);
        redacted.push_str(trailing);
        offset = capture.end();
    }
    redacted.push_str(&text[offset..]);
    Ok(redacted)
}

fn sanitize_url_at_depth<E>(
    url: &str,
    depth: usize,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
) -> Result<String, E> {
    charge(url.len().saturating_mul(64))?;
    let Some((prefix, rest)) = url_prefix_and_authority(url) else {
        return Ok(url.to_string());
    };
    let file_url = prefix.eq_ignore_ascii_case("file://");
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let suffix = &rest[authority_end..];
    // Only raw userinfo delimiters are trusted for preserving the raw host.
    // Decoded structural delimiters make the complete candidate ambiguous.
    let authority = authority
        .rsplit_once('@')
        .map(|(_, authority)| authority)
        .unwrap_or(authority);
    let decoded_authority = percent_decode_bounded(authority);
    if decoded_authority_has_structural_delimiter(&decoded_authority)
        || !(valid_url_authority(&decoded_authority) || file_url && authority.is_empty())
    {
        return Ok(REDACTED_URL.to_string());
    }
    let authority = if contains_credential_material(&decoded_authority) {
        REDACTED_SECRET
    } else {
        authority
    };

    let (before_fragment, fragment) = suffix
        .split_once('#')
        .map_or((suffix, None), |parts| (parts.0, Some(parts.1)));
    let (path, query) = before_fragment
        .split_once('?')
        .map_or((before_fragment, None), |(path, query)| (path, Some(query)));
    let sensitive_path = is_sensitive_url_path(path, file_url, charge)?;
    let mut sanitized_suffix = redact_url_path(path, depth, sensitive_path, charge)?;
    if let Some(query) = query {
        sanitized_suffix.push('?');
        sanitized_suffix.push_str(&redact_query_values(query, depth, charge)?);
    }
    if let Some(fragment) = fragment {
        sanitized_suffix.push('#');
        sanitized_suffix.push_str(&redact_url_component(fragment, depth, charge)?);
    }
    let authority = if file_url && sensitive_path {
        ""
    } else {
        authority
    };
    Ok(format!("{prefix}{authority}{sanitized_suffix}"))
}

fn decoded_authority_has_structural_delimiter(authority: &str) -> bool {
    authority.contains(['/', '\\', '?', '#', '@'])
        || authority
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
}

fn url_prefix_and_authority(url: &str) -> Option<(&str, &str)> {
    if let Some((scheme, rest)) = url
        .split_once("://")
        .filter(|(scheme, _)| is_supported_url_scheme(scheme))
    {
        let prefix_length = scheme.len() + 3;
        return Some((&url[..prefix_length], rest));
    }
    url.strip_prefix("//").map(|rest| ("//", rest))
}

fn has_supported_absolute_url_prefix(url: &str) -> bool {
    url_prefix_and_authority(url).is_some_and(|(prefix, _)| prefix != "//")
}

fn is_supported_url_scheme(scheme: &str) -> bool {
    let mut bytes = scheme.bytes();
    bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic()) && bytes.all(is_url_scheme_byte)
}

fn is_url_scheme_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'.' | b'-')
}

fn split_url_trailing_punctuation(url: &str) -> (&str, &str) {
    let mut end = url.len();
    while ![REDACTED_SECRET, "/[sensitive-path]"]
        .iter()
        .any(|marker| url[..end].ends_with(marker))
        && end > 0
        && matches!(
            url.as_bytes()[end - 1],
            b'.' | b',' | b';' | b'!' | b')' | b']' | b'}'
        )
    {
        end -= 1;
    }
    (&url[..end], &url[end..])
}

fn valid_url_authority(authority: &str) -> bool {
    if authority.is_empty() || authority.bytes().any(|byte| byte.is_ascii_whitespace()) {
        return false;
    }
    if authority.starts_with('[') {
        let Some(closing) = authority.find(']') else {
            return false;
        };
        let suffix = &authority[closing + 1..];
        return closing > 1
            && (suffix.is_empty()
                || suffix.strip_prefix(':').is_some_and(|port| {
                    !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit())
                }));
    }
    if authority.contains(['[', ']']) {
        return false;
    }
    match authority.split_once(':') {
        None => true,
        Some((host, port)) => {
            !host.is_empty()
                && !port.is_empty()
                && !port.contains(':')
                && port.bytes().all(|byte| byte.is_ascii_digit())
        }
    }
}

fn redact_query_values<E>(
    query: &str,
    depth: usize,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
) -> Result<String, E> {
    charge(query.len().saturating_mul(8))?;
    query
        .split_inclusive(['&', ';'])
        .map(|segment| {
            let (body, separator) = segment.strip_suffix('&').map_or_else(
                || {
                    segment
                        .strip_suffix(';')
                        .map_or((segment, ""), |body| (body, ";"))
                },
                |body| (body, "&"),
            );
            let Some((name, value)) = body.split_once('=') else {
                return Ok(segment.to_string());
            };
            if sensitive_query_name(name) {
                Ok(format!("{name}={REDACTED_SECRET}{separator}"))
            } else {
                // A safe query key does not make its value safe: values can
                // contain assignments or host paths copied from diagnostics,
                // including URL-encoded forms.
                let value = redact_url_component(value, depth, charge)?;
                Ok(format!("{name}={value}{separator}"))
            }
        })
        .collect()
}

fn sensitive_query_name(name: &str) -> bool {
    let decoded = percent_decode_bounded(name);
    let normalized = decoded
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase();
    matches!(
        normalized.as_str(),
        "apikey"
            | "accesstoken"
            | "accesskey"
            | "authorization"
            | "auth"
            | "bearer"
            | "clientsecret"
            | "credential"
            | "credentials"
            | "key"
            | "password"
            | "passwd"
            | "privatekey"
            | "refreshtoken"
            | "secret"
            | "sig"
            | "signature"
            | "token"
            | "xamzsignature"
    ) || [
        "apikey",
        "accesstoken",
        "accesskey",
        "clientsecret",
        "credential",
        "password",
        "secret",
        "token",
    ]
    .iter()
    .any(|suffix| normalized.ends_with(suffix))
}

fn redact_url_component<E>(
    value: &str,
    depth: usize,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
) -> Result<String, E> {
    let decoded = decode_url_component_for_inspection(value, charge)?;
    charge(decoded.len().saturating_mul(16))?;
    if contains_credential_at_boundary(&decoded) {
        return Ok(REDACTED_SECRET.to_string());
    }
    if depth >= MAX_NESTED_URL_DEPTH && URL_RE.is_match(&decoded) {
        return Ok("[nested-url]".to_string());
    }
    let inspected = redact_urls_at_depth(&decoded, depth + 1, charge)?;
    let inspected = redact_assignments(&inspected, true, charge)?;
    charge(inspected.len().saturating_mul(16))?;
    let inspected = redact_paths_outside_urls(&inspected, SENSITIVE_PATH);
    Ok(if inspected == decoded {
        value.to_string()
    } else if inspected.contains(['&', ';', '?', '#']) {
        // A decoded component must not introduce a new outer URL boundary.
        REDACTED_SECRET.to_string()
    } else {
        inspected
    })
}

fn redact_url_path<E>(
    value: &str,
    depth: usize,
    sensitive_path: bool,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
) -> Result<String, E> {
    charge(value.len())?;
    if sensitive_path {
        return Ok(if value.starts_with('/') {
            format!("/{SENSITIVE_PATH}")
        } else {
            SENSITIVE_PATH.to_string()
        });
    }
    let decoded = decode_url_component_for_inspection(value, charge)?;
    charge(decoded.len().saturating_mul(16))?;
    if contains_credential_at_boundary(&decoded) {
        return Ok(path_component_replacement(value, REDACTED_SECRET));
    }
    if depth >= MAX_NESTED_URL_DEPTH && URL_RE.is_match(&decoded) {
        return Ok(path_component_replacement(value, "[nested-url]"));
    }
    let inspected = redact_urls_at_depth(&decoded, depth + 1, charge)?;
    let inspected = redact_assignments(&inspected, true, charge)?;
    charge(inspected.len())?;
    Ok(if inspected == decoded {
        value.to_string()
    } else if inspected.contains(['?', '#']) {
        // Keep path-local decoding from creating a query or fragment.
        path_component_replacement(value, REDACTED_SECRET)
    } else {
        inspected
    })
}

fn path_component_replacement(value: &str, replacement: &str) -> String {
    if value.starts_with('/') {
        format!("/{replacement}")
    } else {
        replacement.to_string()
    }
}

fn is_sensitive_url_path<E>(
    value: &str,
    file_url: bool,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
) -> Result<bool, E> {
    charge(value.len().saturating_mul(4))?;
    if value.is_empty() {
        return Ok(false);
    }
    if file_url {
        return Ok(true);
    }

    let decoded = decode_url_component_for_inspection(value, charge)?;
    charge(decoded.len().saturating_mul(8))?;
    if CREDENTIAL_PATH_RE.is_match(&decoded) || DOT_ENV_PATH_RE.is_match(&decoded) {
        return Ok(true);
    }

    let normalized = decoded.replace('\\', "/").to_ascii_lowercase();
    let normalized = normalized.as_str();
    Ok(normalized.starts_with("/home/")
        || normalized.starts_with("/root/")
        || normalized.starts_with("/users/")
        || normalized.starts_with("/private/")
        || normalized.starts_with("/tmp/")
        || normalized.starts_with("/var/lib/")
        || normalized.starts_with("/var/log/")
        || normalized.starts_with("/var/run/")
        || normalized.as_bytes().get(..10).is_some_and(|prefix| {
            prefix.len() >= 10
                && prefix[0] == b'/'
                && prefix[1].is_ascii_alphabetic()
                && &prefix[2..10] == b":/users/"
        })
        || (normalized.starts_with("//") && normalized.contains("/users/"))
        || normalized.contains("/.ssh/")
        || normalized.contains("/.aws/"))
}

fn percent_decode_bounded(value: &str) -> String {
    let mut decoded = value.to_string();
    for _ in 0..MAX_PERCENT_DECODE_DEPTH {
        let next = percent_decode_once(&decoded);
        if next == decoded {
            break;
        }
        decoded = next;
    }
    decoded
}

fn percent_decode_once(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(high), Some(low)) =
                (hex_value(bytes[index + 1]), hex_value(bytes[index + 2]))
        {
            decoded.push(high * 16 + low);
            index += 3;
            continue;
        }
        decoded.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

fn hex_value(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn redact_paths(text: &str, marker: &str) -> String {
    let mut redacted = String::with_capacity(text.len());
    let mut offset = 0;
    for url in URL_RE.find_iter(text) {
        redacted.push_str(&redact_paths_outside_urls(
            &text[offset..url.start()],
            marker,
        ));
        // URLs have already been structurally sanitized. Do not mistake their
        // hierarchy for host paths on this later pass. A punctuation-delimited
        // absolute path is outside the URL even when source text omits spaces.
        let (url_text, path_text) = split_url_before_absolute_path(url.as_str());
        redacted.push_str(url_text);
        redacted.push_str(&redact_paths_outside_urls(path_text, marker));
        offset = url.end();
    }
    redacted.push_str(&redact_paths_outside_urls(&text[offset..], marker));
    redacted
}

fn redact_encoded_blobs_outside_urls(text: &str) -> String {
    outside_urls(text, mask_encoded_blobs)
}

/// `text` with `mask` applied between its URLs.
fn outside_urls<'t>(text: &'t str, mask: impl Fn(&'t str) -> Cow<'t, str>) -> String {
    let mut redacted = String::with_capacity(text.len());
    let mut offset = 0;
    for url in URL_RE.find_iter(text) {
        redacted.push_str(&mask(&text[offset..url.start()]));
        redacted.push_str(url.as_str());
        offset = url.end();
    }
    redacted.push_str(&mask(&text[offset..]));
    redacted
}

/// Mask a run of twenty or more blob characters only when it looks encoded.
/// Base64 and hex carry digits or padding; a long mixed-case identifier (a
/// registry value name or a Pascal-case cmdlet noun) carries neither and tells
/// a reviewer what the action did. This is a heuristic, not a decoder:
/// encoded data that is mixed case, has fewer than two digits and no `+`, `/`
/// or `=` is kept.
fn mask_encoded_blobs(text: &str) -> Cow<'_, str> {
    ENCODED_BLOB_RE.replace_all(text, |captures: &regex::Captures<'_>| {
        let token = &captures[0];
        if looks_encoded(token) {
            ENCODED_BLOB.to_string()
        } else {
            token.to_string()
        }
    })
}

/// Masks the runs directly after an escape that [`mask_encoded_blobs`] kept.
/// It reads the escape's last letters and digits as part of the run, which
/// can make a single-case run look mixed case, so judge the run alone. The
/// marker replaces those letters and digits, as it does there.
fn mask_blobs_after_escapes(text: &str) -> Cow<'_, str> {
    ESCAPED_BLOB_RE.replace_all(text, |captures: &regex::Captures<'_>| {
        if looks_encoded(&captures["run"]) {
            let escape =
                captures["escape"].trim_end_matches(|end: char| end.is_ascii_alphanumeric());
            format!("{escape}{ENCODED_BLOB}")
        } else {
            captures[0].to_string()
        }
    })
}

fn looks_encoded(token: &str) -> bool {
    let digits = token.chars().filter(char::is_ascii_digit).count();
    if digits >= 2 || token.contains(['+', '/', '=']) {
        return true;
    }
    // No digits and no padding: an identifier is mixed case (camel or Pascal
    // case). A single-case run of letters is still treated as a blob (hex
    // spelled from a-f alone, a padding run).
    let upper = token.chars().any(|c| c.is_ascii_uppercase());
    let lower = token.chars().any(|c| c.is_ascii_lowercase());
    !(upper && lower)
}

/// A bare `/word` is far more often a command flag (`cmd.exe /c`, `reg add
/// /v`, `schtasks /create`) than a path. One segment of 1-16 characters from
/// `[A-Za-z0-9_-]` is kept, including a bare top-level directory such as
/// `/etc`. Anything with more shape (`/home/u`, `/tmp/x.sh`, `~/notes`) is
/// still a path.
fn is_flag_like(path: &str) -> bool {
    let Some(word) = path.strip_prefix('/') else {
        return false;
    };
    !word.is_empty()
        && word.len() <= 16
        && word
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'))
}

fn split_url_before_absolute_path(url: &str) -> (&str, &str) {
    for (offset, character) in url.char_indices() {
        if matches!(character, ';' | ',' | '|' | '`' | '(' | '[' | '{') {
            let path_start = offset + character.len_utf8();
            if url[path_start..].starts_with('/') {
                return url.split_at(path_start);
            }
        }
    }
    (url, "")
}

fn redact_paths_outside_urls(text: &str, marker: &str) -> String {
    let redacted = redact_windows_paths(text, marker);
    let redacted = POSIX_PRIVATE_PATH_RE
        .replace_all(&redacted, |captures: &regex::Captures<'_>| {
            let whole = &captures[0];
            let path = &whole[captures["prefix"].len()..];
            if is_flag_like(path) {
                return whole.to_string();
            }
            format!("{}{}", &captures["prefix"], marker)
        })
        .into_owned();
    let redacted = DOT_ENV_PATH_RE
        .replace_all(&redacted, |captures: &regex::Captures<'_>| {
            format!("{marker}{}", &captures["boundary"])
        })
        .into_owned();
    CREDENTIAL_PATH_RE
        .replace_all(&redacted, marker)
        .into_owned()
}

/// Redact Windows device, NT object-namespace, UNC, drive, and backslash home
/// paths in one pass. A leading boundary capture is preserved; doubled
/// backslash escape runs such as `\\r\\n` or `\\u0061\\u0062` are skipped
/// without skipping any path that follows them.
fn redact_windows_paths(text: &str, marker: &str) -> String {
    let mut redacted = String::with_capacity(text.len());
    let mut copied = 0;
    let mut search = 0;
    // A run of escapes is skipped one escape at a time. What follows each is
    // read only as far as that takes, or the run would be read again for each.
    while let Some(captures) = WINDOWS_PATH_START_RE.captures_at(text, search) {
        let begin = captures.get(0).expect("whole match");
        if let (Some(start), Some(server), Some(sep)) = (
            captures.name("unc_start"),
            captures.name("unc_server"),
            captures.name("unc_sep"),
        ) && is_escaped_sequence_not_unc(
            start.as_str(),
            server.as_str(),
            sep.as_str(),
            &text[sep.end()..begin.end()],
        ) {
            search = start.end();
            continue;
        }
        let captures = WINDOWS_PATH_RE
            .captures_at(text, begin.start())
            .expect("a path at its start");
        let whole = captures.get(0).expect("whole match");
        let lead = path_lead(&captures);
        let span_start = whole.start() + lead;
        let split_end = split_before_chained_path_after_escape(text, span_start, whole.end());
        let trimmed_end = trim_trailing_escaped_whitespace(text, span_start, split_end);
        let span_end = extend_spaced_filename(text, span_start, trimmed_end);
        redacted.push_str(&text[copied..span_start]);
        redacted.push_str(marker);
        copied = span_end;
        search = span_end;
    }
    redacted.push_str(&text[copied..]);
    redacted
}

/// What a path start needs beyond its prefix: the colon, a first separator
/// and one component character, with room for an escaped separator.
const PATH_START_TAIL_BYTES: usize = 32;

/// A match that stops right before `:` may have run from one path through an
/// escaped line break into the drive letter of the next
/// (`C:\Temp\a.txt\nC:\Users\secret.txt`, or the same with a `\\?\` or
/// `\??\` prefix, however often escaped). The end of the first path, so that
/// the second is matched whole on the next pass instead of leaving its tail
/// after the marker.
///
/// The second path's start is read back from the match's end: its drive
/// letter, then the backslashes, `?` and `.` of a device prefix, then the
/// escape. One path-start test follows, over text no longer than twice that
/// prefix, so the work is bounded by the match.
fn split_before_chained_path_after_escape(text: &str, span_start: usize, span_end: usize) -> usize {
    if !text[span_end..].starts_with(':') {
        return span_end;
    }
    let bytes = text.as_bytes();
    let mut after_escape = span_end - 1;
    if after_escape <= span_start || !bytes[after_escape].is_ascii_alphabetic() {
        return span_end;
    }
    while after_escape > span_start && matches!(bytes[after_escape - 1], b'\\' | b'?' | b'.') {
        after_escape -= 1;
    }
    // A device prefix's backslashes follow the escape's letter directly, so
    // the walk stops on that letter with the escape's one backslash before it.
    let Some(escape_start) = after_escape.checked_sub(2).filter(|at| *at > span_start) else {
        return span_end;
    };
    if !matches!(bytes[after_escape - 1], b'n' | b'r' | b't')
        || bytes[escape_start] != b'\\'
        || bytes[escape_start - 1] == b'\\'
    {
        return span_end;
    }
    let mut window_end =
        (span_end + (span_end - after_escape) + PATH_START_TAIL_BYTES).min(text.len());
    while !text.is_char_boundary(window_end) {
        window_end -= 1;
    }
    if !starts_windows_path(&text[after_escape..window_end]) {
        return span_end;
    }
    // A drive letter cannot follow a component, so this escape is one
    // whatever precedes it; earlier ones are trimmed by the usual rule.
    let first_end = trim_trailing_escaped_whitespace(text, span_start, escape_start);
    if is_complete_windows_path(&text[span_start..first_end]) {
        first_end
    } else {
        span_end
    }
}

/// The length of the boundary a Windows path match captured before the path.
fn path_lead(captures: &regex::Captures<'_>) -> usize {
    [
        "win32_lead",
        "nt_lead",
        "unc_lead",
        "drive_lead",
        "home_lead",
    ]
    .iter()
    .find_map(|name| captures.name(name))
    .map_or(0, |lead| lead.len())
}

/// Whether a Windows path match begins at the first byte of `candidate`.
fn starts_windows_path(candidate: &str) -> bool {
    WINDOWS_PATH_RE.captures(candidate).is_some_and(|captures| {
        let lead = path_lead(&captures);
        captures.get(0).expect("whole match").start() + lead == 0
    })
}

/// Keeps a trailing single-backslash escape (`\n`, `\r`, `\t`) outside a
/// complete Windows path, so an escaped line break after a path is not taken
/// into the marker.
///
/// In text such as `C:\Users\Alice\n Notes.txt` the same bytes can be a
/// component named `n Notes.txt`, and trimming would leave that name
/// readable. The escape is trimmed only where it cannot be a component: the
/// path's separators are doubled, so a single backslash separates nothing, or
/// the component before it is a file name with an extension, which has no
/// children. Anything else stays in the marker.
///
/// The trailing run is peeled in one pass and the result validated at most
/// twice, so the work is linear in the match.
fn trim_trailing_escaped_whitespace(text: &str, span_start: usize, span_end: usize) -> usize {
    let mut trimmed = span_end;
    while trimmed >= span_start + 2 {
        let bytes = &text.as_bytes()[span_start..trimmed];
        let last = bytes[bytes.len() - 1];
        if !matches!(last, b'n' | b'r' | b't') {
            break;
        }
        let backslashes = bytes[..bytes.len() - 1]
            .iter()
            .rev()
            .take_while(|&&byte| byte == b'\\')
            .count();
        if backslashes != 1 {
            break;
        }
        trimmed -= 2;
    }
    if trimmed == span_end {
        return span_end;
    }
    [trimmed, trimmed + 2]
        .into_iter()
        .filter(|end| *end < span_end)
        .find(|end| {
            let path = &text[span_start..*end];
            escape_cannot_be_component(path) && is_complete_windows_path(path)
        })
        .unwrap_or(span_end)
}

/// Whether a single-backslash escape after `path` cannot be read as a
/// separator and the start of another component.
fn escape_cannot_be_component(path: &str) -> bool {
    let (before, last) = match path.rfind(['\\', '/']) {
        Some(separator) => (&path[..separator], &path[separator + 1..]),
        None => return false,
    };
    before.ends_with('\\') || has_filename_extension(last)
}

fn is_complete_windows_path(candidate: &str) -> bool {
    WINDOWS_PATH_RE.captures(candidate).is_some_and(|captures| {
        let whole = captures.get(0).expect("whole match");
        if let (Some(start), Some(server), Some(sep)) = (
            captures.name("unc_start"),
            captures.name("unc_server"),
            captures.name("unc_sep"),
        ) && is_escaped_sequence_not_unc(
            start.as_str(),
            server.as_str(),
            sep.as_str(),
            &candidate[sep.end()..whole.end()],
        ) {
            return false;
        }
        let lead = path_lead(&captures);
        whole.start() + lead == 0
            && extend_spaced_filename(candidate, 0, whole.end()) == candidate.len()
    })
}

/// Extend a Windows path match across spaces in its final component when the
/// continuation clearly belongs to the filename rather than following command
/// arguments:
/// - When the matched final segment already carries a file extension, stop so
///   following arguments (`file.txt now`, `"a.exe arg2"`) are not swallowed.
/// - Otherwise, inside matching quotes opened immediately before the path,
///   extend across plain words up to the closing quote (or the first
///   extension-bearing word if a flag follows).
/// - Outside quotes, extend across plain words through the first
///   extension-bearing word (e.g. `C:\Users\Alice\Private Notes.txt`),
///   stopping before flags (`-...`), assignments (`=`), newlines, or
///   delimiters.
fn extend_spaced_filename(text: &str, span_start: usize, match_end: usize) -> usize {
    let last_segment = text[span_start..match_end]
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("");
    if has_filename_extension(last_segment) {
        return match_end;
    }
    let opening_quote = opening_path_quote(text, span_start);
    let mut cursor = match_end;
    let mut best_end = match_end;
    while text[cursor..].starts_with(' ') {
        let rest = text[cursor..].trim_start_matches(' ');
        let word_start = text.len() - rest.len();
        let word_end = word_start
            + rest
                .find(|c: char| {
                    c.is_whitespace()
                        || matches!(
                            c,
                            '\\' | '/'
                                | '<'
                                | '>'
                                | '"'
                                | '\''
                                | '`'
                                | ','
                                | ';'
                                | '('
                                | ')'
                                | '['
                                | ']'
                                | '{'
                                | '}'
                                | ':'
                                | '&'
                                | '|'
                                | '='
                        )
                })
                .unwrap_or(rest.len());
        let word = &text[word_start..word_end];
        if word.is_empty() || word.starts_with('-') {
            break;
        }
        let (candidate, candidate_end) = match word.strip_suffix('.') {
            Some(trimmed) if has_filename_extension(trimmed) => (trimmed, word_end - 1),
            _ => (word, word_end),
        };
        if let Some((quote, escaped)) = opening_quote {
            let after = &text[word_end..];
            let closes_quote = if escaped {
                after.starts_with(&format!("\\{quote}"))
            } else {
                after.starts_with(quote)
            };
            if closes_quote {
                return word_end;
            }
            if has_filename_extension(candidate) {
                return candidate_end;
            }
            if after.starts_with(' ') {
                cursor = word_end;
                continue;
            }
            break;
        }
        if has_filename_extension(candidate) {
            best_end = candidate_end;
            break;
        }
        cursor = word_end;
    }
    best_end
}

fn opening_path_quote(text: &str, span_start: usize) -> Option<(char, bool)> {
    let prefix = &text[..span_start];
    let quote = prefix.chars().next_back()?;
    if !matches!(quote, '"' | '\'' | '`') {
        return None;
    }
    let escaped = prefix[..prefix.len() - quote.len_utf8()].ends_with('\\');
    Some((quote, escaped))
}

fn has_filename_extension(segment: &str) -> bool {
    let Some((stem, ext)) = segment.rsplit_once('.') else {
        return false;
    };
    !stem.is_empty()
        && (1..=8).contains(&ext.len())
        && ext.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

/// Distinguish doubled-backslash escape sequences (`\\r\\n`, `\\n\\t`,
/// `\\u0061\\u0062`, `\\x0d\\x0a`) from mixed-width UNC paths whose server
/// separator is doubled (`\\fileserver\\share`).
fn is_escaped_sequence_not_unc(start: &str, server: &str, sep: &str, following: &str) -> bool {
    if start.len() != 2 || sep.len() < 2 {
        return false;
    }
    server.len() == 1
        || is_unicode_or_hex_escape(server)
        || (is_regex_class_component(server)
            && following
                .split(['\\', '/'])
                .next()
                .is_some_and(is_regex_class_component))
}

fn is_regex_class_component(component: &str) -> bool {
    matches!(
        component.as_bytes(),
        [b'd' | b'D' | b's' | b'S' | b'w' | b'W']
            | [b'd' | b'D' | b's' | b'S' | b'w' | b'W', b'+' | b'*' | b'?']
    )
}

fn is_unicode_or_hex_escape(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    (bytes.len() == 5
        && bytes[0].eq_ignore_ascii_case(&b'u')
        && bytes[1..].iter().all(u8::is_ascii_hexdigit))
        || (bytes.len() == 3
            && bytes[0].eq_ignore_ascii_case(&b'x')
            && bytes[1..].iter().all(u8::is_ascii_hexdigit))
}

fn path_marker(context: SanitizationContext) -> &'static str {
    if context == SanitizationContext::Diagnostic {
        DIAGNOSTIC_PATH
    } else {
        SENSITIVE_PATH
    }
}

fn max_output_bytes(context: SanitizationContext) -> usize {
    match context {
        SanitizationContext::Diagnostic => MAX_DIAGNOSTIC_BYTES,
        SanitizationContext::Path => MAX_PATH_BYTES,
        SanitizationContext::Evidence
        | SanitizationContext::Url
        | SanitizationContext::CommandResult
        | SanitizationContext::Summary
        | SanitizationContext::Metadata => MAX_REDACTED_EVIDENCE_BYTES,
    }
}

fn truncate_utf8_bytes(text: &str, maximum: usize, suffix: &str) -> String {
    if text.len() <= maximum {
        return text.to_string();
    }
    if suffix.len() >= maximum {
        return String::new();
    }
    let mut end = maximum - suffix.len();
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{suffix}", &text[..end])
}

/// Redacted text cut to `maximum` bytes with the truncation suffix, like
/// [`truncate_utf8_bytes`], except that a cut inside a replacement marker
/// moves to the marker's start.
fn truncate_outside_markers(text: &str, maximum: usize) -> String {
    if text.len() <= maximum || TRUNCATED_SUFFIX.len() >= maximum {
        return truncate_utf8_bytes(text, maximum, TRUNCATED_SUFFIX);
    }
    let end = before_split_marker(
        text,
        floor_char_boundary(text, maximum - TRUNCATED_SUFFIX.len()),
    );
    format!("{}{TRUNCATED_SUFFIX}", &text[..end])
}

/// `end`, or the start of the replacement marker it falls strictly inside.
/// Such a marker starts at the last `[` or `<` before `end`.
fn before_split_marker(text: &str, end: usize) -> usize {
    match text[..end].rfind(['[', '<']) {
        Some(open)
            if REPLACEMENT_MARKERS
                .iter()
                .any(|marker| text[open..].starts_with(marker) && open + marker.len() > end) =>
        {
            open
        }
        _ => end,
    }
}

struct BoundedInput {
    text: String,
    was_truncated: bool,
}

/// Bound input before any pattern processing. The truncation state is kept
/// separately so a terminal fragment is quarantined before classification.
fn bounded_input(text: &str) -> BoundedInput {
    BoundedInput {
        text: truncate_utf8_bytes(text, MAX_INPUT_BYTES, ""),
        was_truncated: text.len() > MAX_INPUT_BYTES,
    }
}

/// If the bound cuts through a lexical fragment, discard that fragment rather
/// than letting compaction promote an unclassified prefix into emitted text.
/// A quoted value the bound leaves open is dropped from its start, even when
/// the bound falls in blanks; the search for one is charged.
fn neutralize_truncated_tail<E>(
    bounded: &str,
    charge: &mut dyn FnMut(usize) -> Result<(), E>,
) -> Result<String, E> {
    let prefix_limit = MAX_INPUT_BYTES - TRUNCATED_TAIL_MARKER.len();
    let open = open_value_start(bounded, charge)?.map(|open| {
        if open <= prefix_limit {
            open
        } else {
            fragment_boundary(bounded, prefix_limit)
        }
    });
    let cut = truncated_fragment_start(bounded, prefix_limit);
    let Some(end) = cut.into_iter().chain(open).min() else {
        return Ok(bounded.to_string());
    };
    Ok(format!("{}{TRUNCATED_TAIL_MARKER}", &bounded[..end]))
}

/// For a truncated fragment, return the last whole-fragment boundary up to
/// `limit`. Reserving room for a marker must not split a preceding fragment.
/// Whitespace inside a quoted value is kept part of that fragment, so a
/// truncated assignment cannot expose a suffix after its last internal space.
fn truncated_fragment_start(text: &str, limit: usize) -> Option<usize> {
    if text.is_empty() || text.chars().next_back().is_some_and(char::is_whitespace) {
        return None;
    }
    Some(fragment_boundary(text, limit))
}

/// The last whole-fragment boundary in `text` up to `limit`.
fn fragment_boundary(text: &str, limit: usize) -> usize {
    let mut fragment_start = 0;
    let mut scanner = FragmentScanner::default();
    for (offset, character) in text.char_indices() {
        let end = offset + character.len_utf8();
        if end > limit {
            break;
        }
        if scanner.step(character) {
            fragment_start = end;
        }
    }
    fragment_start
}

/// The fragment rule shared by every cut: whitespace ends a fragment only
/// outside a quoted value, and a backslash escapes inside one.
#[derive(Clone, Copy, Default)]
struct FragmentScanner {
    quote: Option<char>,
    escaped: bool,
}

impl FragmentScanner {
    /// Advance by one character; true when it is a fragment boundary.
    fn step(&mut self, character: char) -> bool {
        if let Some(active_quote) = self.quote {
            if self.escaped {
                self.escaped = false;
            } else if character == '\\' {
                self.escaped = true;
            } else if character == active_quote {
                self.quote = None;
            }
            return false;
        }
        if character == '"' || character == '\'' {
            self.quote = Some(character);
            false
        } else {
            character.is_whitespace()
        }
    }
}

#[cfg(test)]
mod tests;
