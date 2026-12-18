//! Assigns each raw-versus-tokenized difference to exactly one category of
//! a closed set, by rule. A difference no rule covers is `Unclassified` and
//! fails the run.

use std::collections::BTreeSet;

use serde_json::Value;
#[cfg(test)]
use serde_json::json;
use telltale_schema::tokenization::{REDACTED_MARKER, is_slot_char};

/// `text` as neutralization writes it: every slot character as U+FFFD.
fn neutralized(text: &str) -> String {
    text.chars()
        .map(|c| if is_slot_char(c) { '\u{FFFD}' } else { c })
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Category {
    Identical,
    HitMoved,
    Lost(Vec<String>),
    Gained(Vec<(String, &'static str)>),
    MarkerOrCut,
    IdentityOnly,
    NotEvaluated,
    CostOnly,
    /// Added to the closed set after the first run: a literal slot
    /// character in the input, emitted as is by default mode, shows as
    /// U+FFFD because tokenized mode neutralizes it before detection.
    Neutralized,
    /// Raw evidence is empty (the sanitizer withheld it as unstable) and
    /// tokenized evidence is not.
    DefaultWithheld,
    /// Tokenized evidence shows a word raw evidence does not, and a
    /// classified span took a context keyword glued to the token with it
    /// (see `checks::absorbs_keyword`).
    KeywordAbsorbed,
    /// Tokenized evidence shows words raw evidence does not, none of them a
    /// synthetic stand-in value or part of one, and category 11 does not
    /// apply: default's marker covered more surrounding context.
    WiderContext,
    Unclassified(String),
}

impl Category {
    pub(super) fn number(&self) -> u8 {
        match self {
            Self::Identical => 1,
            Self::HitMoved => 2,
            Self::Lost(_) => 3,
            Self::Gained(_) => 4,
            Self::MarkerOrCut => 5,
            Self::IdentityOnly => 6,
            Self::NotEvaluated => 7,
            Self::CostOnly => 8,
            Self::Neutralized => 9,
            Self::DefaultWithheld => 10,
            Self::KeywordAbsorbed => 11,
            Self::WiderContext => 12,
            Self::Unclassified(_) => 0,
        }
    }

    pub(super) fn name(&self) -> &'static str {
        match self {
            Self::Identical => "identical",
            Self::HitMoved => "hit_moved_to_placeholder",
            Self::Lost(_) => "lost_unbound_rule",
            Self::Gained(_) => "gained",
            Self::MarkerOrCut => "marker_length_or_cut",
            Self::IdentityOnly => "hash_or_identity_only",
            Self::NotEvaluated => "not_evaluated_family_withheld",
            Self::CostOnly => "cost_only",
            Self::Neutralized => "literal_slot_neutralized",
            Self::DefaultWithheld => "default_withheld_tokenized_emits",
            Self::KeywordAbsorbed => "context_keyword_absorbed",
            Self::WiderContext => "context_visible_no_value",
            Self::Unclassified(_) => "UNCLASSIFIED",
        }
    }
}

/// What the classifier knows besides the two records.
#[derive(Default)]
pub(super) struct Context {
    /// Rules that also match a placeholder (bound to a class).
    pub(super) bound: BTreeSet<String>,
    /// Bound rules with an exclusion.
    pub(super) bound_with_exclusion: BTreeSet<String>,
    /// Whether the tokenizer replaced anything in this case.
    pub(super) classified: bool,
    /// Whether a family was withheld in any observation.
    pub(super) family_withheld: bool,
    /// Whether, in the tokenized observations, a slot character is directly
    /// followed by a word character (a token glued to a replaced value).
    pub(super) glued: bool,
    /// Whether a classified span took a glued context keyword with it.
    pub(super) keyword_absorbed: bool,
    /// The synthetic stand-in values (`FAKE…` words) of the content.
    pub(super) stand_ins: BTreeSet<String>,
}

/// Whether `word` is a synthetic stand-in value or part of one: it holds
/// `FAKE` in any case, or is found inside a stand-in of the content.
pub(super) fn is_stand_in(word: &str, stand_ins: &BTreeSet<String>) -> bool {
    word.to_ascii_lowercase().contains("fake") || stand_ins.iter().any(|s| s.contains(word))
}

/// Record fields that are not compared: the tokenizer's own report, the
/// cost measurements and the serialized lines (checked by their readers).
const UNCOMPARED: [&str; 4] = ["report", "tokenize_charge", "work", "lines"];

fn compared(record: &Value) -> Value {
    let mut record = record.clone();
    if let Value::Object(map) = &mut record {
        for key in UNCOMPARED {
            map.remove(key);
        }
    }
    record
}

/// Every rule a record reports: on events, and on action findings.
pub(super) fn rules(record: &Value) -> BTreeSet<String> {
    let mut rules = BTreeSet::new();
    for (list, tag) in [("events", "event"), ("actions", "action")] {
        for item in record[list].as_array().into_iter().flatten() {
            for rule in item["rule_ids"].as_array().into_iter().flatten() {
                rules.insert(format!("{tag}:{}", rule.as_str().unwrap_or_default()));
            }
        }
    }
    rules
}

fn rule_name(tagged: &str) -> String {
    tagged
        .split_once(':')
        .map_or(tagged, |(_, rule)| rule)
        .to_owned()
}

/// Leaf paths naming an identity derived from content or configuration:
/// evidence hashes, finding and semantic identities, replay identities and
/// fingerprints. Tokenized mode frames its configuration identity into the
/// semantic identity, so these differ for every action finding.
fn is_identity_leaf(path: &str) -> bool {
    path.ends_with("/hash")
        || path.ends_with("/finding_id")
        || path.contains("/signal_ids/")
        || path.ends_with("/semantic_identity")
        || path.ends_with("/replay")
        || path.ends_with("/replay_identity")
        || path.contains("fingerprint")
}

/// Leaf paths whose difference is presentation rather than a decision.
fn is_text_leaf(path: &str) -> bool {
    path.contains("/evidence/")
        || path.contains("/context/")
        || path.ends_with("/investigation_summary")
        || path.ends_with("/detection_reason")
        || path.ends_with("/rationale")
        || path.ends_with("/replay")
        || path.contains("/highlight")
        || path.ends_with("/elided_before")
        || path.ends_with("/elided_after")
}

fn flatten(value: &Value, path: String, out: &mut Vec<(String, Value)>) {
    match value {
        Value::Object(map) => {
            for (key, item) in map {
                flatten(item, format!("{path}/{key}"), out);
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                flatten(item, format!("{path}/{index}"), out);
            }
            if items.is_empty() {
                out.push((path, Value::Array(Vec::new())));
            }
        }
        leaf => out.push((path, leaf.clone())),
    }
}

/// `tokenized` with each marker read as a wildcard matches `raw`: the
/// tokenized text shows nothing the raw text does not, in the same order.
pub(super) fn marker_glob(tokenized: &str, raw: &str) -> bool {
    glob(&tokenized.split(REDACTED_MARKER).collect::<Vec<_>>(), raw)
}

/// `pattern` split at every sanitizer marker (`[redacted-url]`,
/// `[sensitive-path]` and the like: a bracketed lowercase word with dashes).
fn split_any_marker(pattern: &str) -> Vec<&str> {
    let mut pieces = Vec::new();
    let mut from = 0;
    let mut search = 0;
    while let Some(open) = pattern[search..].find('[').map(|at| at + search) {
        let close = pattern[open..].find(']').map(|at| at + open);
        let is_marker = close.is_some_and(|close| {
            let inner = &pattern[open + 1..close];
            inner.contains('-') && inner.chars().all(|c| c.is_ascii_lowercase() || c == '-')
        });
        if let (true, Some(close)) = (is_marker, close) {
            pieces.push(&pattern[from..open]);
            from = close + 1;
            search = from;
        } else {
            search = open + 1;
        }
    }
    pieces.push(&pattern[from..]);
    pieces
}

/// `pieces` with any text between consecutive ones matches `raw`.
fn glob(pieces: &[&str], raw: &str) -> bool {
    if pieces.len() == 1 {
        return pieces[0] == raw;
    }
    let (first, last) = (pieces[0], pieces[pieces.len() - 1]);
    if !raw.starts_with(first) || raw.len() < first.len() + last.len() || !raw.ends_with(last) {
        return false;
    }
    let mut rest = &raw[first.len()..raw.len() - last.len()];
    for piece in &pieces[1..pieces.len() - 1] {
        match rest.find(piece) {
            Some(at) => rest = &rest[at + piece.len()..],
            None => return false,
        }
    }
    true
}

/// Words (four or more ASCII letters or digits) of `a`, outside any
/// sanitizer marker, that `b` does not hold outside its markers.
pub(super) fn words_only_in(a: &str, b: &str) -> Vec<String> {
    let b = split_any_marker(b).join(" ");
    let mut words: Vec<String> = split_any_marker(a)
        .iter()
        .flat_map(|piece| piece.split(|c: char| !c.is_ascii_alphanumeric()))
        .filter(|word| word.len() >= 4 && !b.contains(word))
        .map(str::to_owned)
        .collect();
    words.sort();
    words.dedup();
    words
}

fn without_cut_marks(text: &str) -> String {
    text.replace("[truncated]", "").replace('…', "")
}

fn overlap_at_start(piece: &str, raw: &str) -> bool {
    // A suffix of the piece (at least four bytes) begins the raw text: the
    // tokenized excerpt starts earlier than the raw one.
    let minimum = piece.len().min(4);
    (minimum..=piece.len().min(raw.len())).any(|n| {
        piece.is_char_boundary(piece.len() - n) && raw.starts_with(&piece[piece.len() - n..])
    })
}

fn overlap_at_end(piece: &str, raw: &str) -> bool {
    let minimum = piece.len().min(4);
    (minimum..=piece.len().min(raw.len()))
        .any(|n| piece.is_char_boundary(n) && raw.ends_with(&piece[..n]))
}

/// The texts differ only by marker length or where a cut falls: each
/// marker-separated piece of the tokenized text appears in the raw text in
/// order, except that the first piece may start before the raw excerpt and
/// the tokenized text may run on past its end (the excerpt window moved
/// because the marker is shorter or longer than what it replaced). The
/// classifier also accepts text in which tokenized shows no word raw does
/// not (see [`words_only_in`]).
pub(super) fn marker_or_cut(tokenized: &str, raw: &str) -> bool {
    let (tokenized, raw) = (without_cut_marks(tokenized), without_cut_marks(raw));
    let pieces: Vec<&str> = tokenized.split(REDACTED_MARKER).collect();
    let mut rest = raw.as_str();
    for (index, piece) in pieces.iter().enumerate() {
        if piece.is_empty() {
            continue;
        }
        if let Some(at) = rest.find(piece) {
            rest = &rest[at + piece.len()..];
        } else if index == 0 && overlap_at_start(piece, rest) {
            let n = (piece.len().min(4)..=piece.len().min(rest.len()))
                .rev()
                .find(|n| {
                    piece.is_char_boundary(piece.len() - n)
                        && rest.starts_with(&piece[piece.len() - n..])
                })
                .unwrap();
            rest = &rest[n..];
        } else if overlap_at_end(piece, rest) {
            // The tokenized excerpt runs on past the raw excerpt's end.
            return true;
        } else {
            return false;
        }
    }
    true
}

pub(super) fn classify(raw: &Value, tokenized: &Value, context: &Context) -> Category {
    let (r, t) = (compared(raw), compared(tokenized));
    if r == t {
        let work = (raw["work"].as_u64(), tokenized["work"].as_u64());
        return match work {
            (Some(a), Some(b)) if a != b => Category::CostOnly,
            _ => Category::Identical,
        };
    }
    if r["ok"] != t["ok"] {
        return Category::Unclassified(format!(
            "one mode failed: raw {} tokenized {}",
            r["failure"], t["failure"]
        ));
    }
    let (raw_rules, tokenized_rules) = (rules(&r), rules(&t));
    let lost: Vec<String> = raw_rules.difference(&tokenized_rules).cloned().collect();
    let gained: Vec<String> = tokenized_rules.difference(&raw_rules).cloned().collect();
    // Tokenized mode is visibility-limited and names a limit raw does not
    // (raw may already be limited for another reason).
    let limit_set = |record: &Value| -> BTreeSet<String> {
        record["limits"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|limit| limit.as_str().map(str::to_owned))
            .collect()
    };
    let (raw_limits, tokenized_limits) = (limit_set(&r), limit_set(&t));
    let limited = t["completion"] == "visibility_limited"
        && (r["completion"] != t["completion"]
            || (tokenized_limits.is_superset(&raw_limits) && tokenized_limits != raw_limits));
    if !lost.is_empty() || !gained.is_empty() {
        if gained.is_empty() && context.family_withheld && limited {
            return Category::NotEvaluated;
        }
        if !lost.is_empty() && !gained.is_empty() {
            return Category::Unclassified(format!("lost {lost:?} and gained {gained:?}"));
        }
        if !lost.is_empty() {
            if !context.classified {
                return Category::Unclassified(format!("lost {lost:?} with nothing classified"));
            }
            if let Some(bound) = lost
                .iter()
                .find(|rule| context.bound.contains(&rule_name(rule)))
            {
                return Category::Unclassified(format!("lost bound rule {bound}"));
            }
            return Category::Lost(lost);
        }
        let causes = gained
            .iter()
            .map(|rule| {
                let name = rule_name(rule);
                let cause = if context.bound_with_exclusion.contains(&name) {
                    "exclusion could not read the replaced value"
                } else if context.glued {
                    "glued token"
                } else if !context.bound.contains(&name) && context.classified {
                    "boundary created by a placeholder"
                } else {
                    "other"
                };
                (rule.clone(), cause)
            })
            .collect();
        return Category::Gained(causes);
    }
    if r["completion"] != t["completion"] || r["limits"] != t["limits"] {
        return if context.family_withheld && limited {
            Category::NotEvaluated
        } else {
            Category::Unclassified(format!(
                "completion {} -> {}",
                r["completion"], t["completion"]
            ))
        };
    }
    let (mut a, mut b) = (Vec::new(), Vec::new());
    flatten(&r, String::new(), &mut a);
    flatten(&t, String::new(), &mut b);
    let paths =
        |leaves: &[(String, Value)]| leaves.iter().map(|(p, _)| p.clone()).collect::<Vec<_>>();
    if paths(&a) != paths(&b) {
        if context.family_withheld {
            return Category::NotEvaluated;
        }
        let (left, right) = (paths(&a), paths(&b));
        let differing = left
            .iter()
            .filter(|p| !right.contains(p))
            .chain(right.iter().filter(|p| !left.contains(p)));
        if context.classified && differing.clone().all(|p| p.contains("/highlight")) {
            // A highlight the raw evidence could not place (its value was
            // redacted) now marks the placeholder, or the reverse.
            return Category::HitMoved;
        }
        let only_raw: Vec<&String> = left.iter().filter(|p| !right.contains(p)).take(4).collect();
        let only_tokenized: Vec<&String> =
            right.iter().filter(|p| !left.contains(p)).take(4).collect();
        return Category::Unclassified(format!(
            "evidence structure differs: raw only {only_raw:?}, tokenized only {only_tokenized:?}"
        ));
    }
    let mut found = BTreeSet::new();
    for ((path, left), (_, right)) in a.iter().zip(&b) {
        if left == right {
            continue;
        }
        if is_identity_leaf(path) {
            found.insert(6u8);
            continue;
        }
        if path == "/holds_slot" && left == true && right == false {
            found.insert(9);
            continue;
        }
        if !is_text_leaf(path) {
            if path.starts_with("/detectors") && context.family_withheld {
                found.insert(7u8);
                continue;
            }
            return Category::Unclassified(format!("decision {path}: {left} -> {right}"));
        }
        let category = if left.as_str().map(neutralized).as_deref() == right.as_str() {
            9
        } else if path.contains("/highlight") {
            2
        } else if path.ends_with("/elided_before") || path.ends_with("/elided_after") {
            5
        } else {
            match (left.as_str().map(neutralized), right.as_str()) {
                (Some(raw_text), Some(tokenized_text))
                    if raw_text.is_empty() && !tokenized_text.is_empty() =>
                {
                    if !context.classified {
                        return Category::Unclassified(format!(
                            "raw evidence withheld with nothing classified: {path}: {right}"
                        ));
                    }
                    10
                }
                (Some(raw_text), Some(tokenized_text))
                    if marker_glob(tokenized_text, &raw_text) =>
                {
                    2
                }
                (Some(raw_text), Some(tokenized_text))
                    if marker_or_cut(tokenized_text, &raw_text) =>
                {
                    5
                }
                (Some(raw_text), Some(tokenized_text))
                    if words_only_in(tokenized_text, &raw_text).is_empty() =>
                {
                    // Tokenized shows no word raw does not: markers replaced
                    // more or less of it, in places. Where raw showed words
                    // tokenized replaced, the hit moved to a placeholder.
                    if words_only_in(&raw_text, tokenized_text).is_empty() {
                        5
                    } else {
                        2
                    }
                }
                (Some(_), Some(_)) if context.keyword_absorbed => 11,
                (Some(raw_text), Some(tokenized_text))
                    if !words_only_in(tokenized_text, &raw_text)
                        .iter()
                        .any(|word| is_stand_in(word, &context.stand_ins)) =>
                {
                    12
                }
                (raw_text, tokenized_text) => {
                    let (raw_text, tokenized_text) = (
                        raw_text.unwrap_or_default(),
                        tokenized_text.unwrap_or_default(),
                    );
                    return Category::Unclassified(format!(
                        "text {path}: tokenized shows {:?}, hides {:?}: {left} -> {right}",
                        words_only_in(tokenized_text, &raw_text),
                        words_only_in(&raw_text, tokenized_text),
                    ));
                }
            }
        };
        found.insert(category);
    }
    if found.contains(&7) {
        return Category::NotEvaluated;
    }
    if found.contains(&10) {
        return Category::DefaultWithheld;
    }
    if found.contains(&11) {
        return Category::KeywordAbsorbed;
    }
    if found.contains(&12) {
        return Category::WiderContext;
    }
    if !context.classified && (found.contains(&2) || found.contains(&5)) {
        return Category::Unclassified(format!(
            "evidence differs with nothing classified: {found:?}"
        ));
    }
    if found.contains(&5) {
        Category::MarkerOrCut
    } else if found.contains(&2) {
        Category::HitMoved
    } else if found.contains(&9) {
        Category::Neutralized
    } else if found.contains(&6) {
        Category::IdentityOnly
    } else {
        Category::Unclassified("records differ without a differing leaf".to_owned())
    }
}

fn record(rules: &[&str], text: &str, hash: &str) -> Value {
    json!({
        "ok": true,
        "completion": "complete",
        "limits": [],
        "events": [{"rule_ids": rules, "risk_score": 30, "evidence": [{"field": "command", "redacted_value": text, "hash": hash}]}],
        "actions": [],
        "detectors": {},
    })
}

fn classified() -> Context {
    Context {
        bound: ["credential.api_key.pattern".to_owned()].into(),
        classified: true,
        ..Context::default()
    }
}

#[test]
fn equal_records_are_identical_or_cost_only() {
    let raw = record(&["a"], "x", "h");
    assert_eq!(classify(&raw, &raw, &classified()), Category::Identical);
    let mut costly = raw.clone();
    costly["work"] = json!(10);
    let mut cheap = raw.clone();
    cheap["work"] = json!(9);
    assert_eq!(classify(&cheap, &costly, &classified()), Category::CostOnly);
}

#[test]
fn evidence_differences_take_the_narrowest_category() {
    let raw = record(&["a"], "export T=ghp_Raw[redacted-secret]tail", "h1");
    let moved = record(&["a"], "export T=[redacted-secret]tail", "h2");
    assert_eq!(classify(&raw, &moved, &classified()), Category::HitMoved);
    let hashed = record(&["a"], "export T=ghp_Raw[redacted-secret]tail", "h2");
    assert_eq!(
        classify(&raw, &hashed, &classified()),
        Category::IdentityOnly
    );
    let cut = record(&["a"], "port T=[redacted-secret]tail and more", "h2");
    assert_eq!(classify(&raw, &cut, &classified()), Category::MarkerOrCut);
    let shown = record(&["a"], "export T=FAKEnewvalue", "h2");
    assert!(matches!(
        classify(&raw, &shown, &classified()),
        Category::Unclassified(_)
    ));
    let mut nothing = classified();
    nothing.classified = false;
    assert!(matches!(
        classify(&raw, &moved, &nothing),
        Category::Unclassified(_)
    ));
    // Identities also frame the configuration, so they may differ with
    // nothing classified.
    assert_eq!(classify(&raw, &hashed, &nothing), Category::IdentityOnly);
}

#[test]
fn rule_set_differences_are_lost_gained_or_withheld() {
    let raw = record(&["a", "b"], "x", "h");
    let fewer = record(&["a"], "x", "h");
    assert_eq!(
        classify(&raw, &fewer, &classified()),
        Category::Lost(vec!["event:b".to_owned()])
    );
    let lost_bound = record(&["b"], "x", "h");
    let mut context = classified();
    context.bound.insert("a".to_owned());
    assert!(matches!(
        classify(&raw, &lost_bound, &context),
        Category::Unclassified(_)
    ));
    let more = record(&["a", "b", "c"], "x", "h");
    assert_eq!(
        classify(&raw, &more, &classified()),
        Category::Gained(vec![(
            "event:c".to_owned(),
            "boundary created by a placeholder"
        )])
    );
    let mut glued = classified();
    glued.glued = true;
    assert_eq!(
        classify(&raw, &more, &glued),
        Category::Gained(vec![("event:c".to_owned(), "glued token")])
    );
    let mut withheld = fewer.clone();
    withheld["completion"] = json!("visibility_limited");
    let mut context = classified();
    context.family_withheld = true;
    assert_eq!(classify(&raw, &withheld, &context), Category::NotEvaluated);
    let swapped = record(&["a", "c"], "x", "h");
    assert!(matches!(
        classify(&raw, &swapped, &classified()),
        Category::Unclassified(_)
    ));
}

#[test]
fn withheld_and_absorbed_differences_have_their_own_categories() {
    let raw = record(&["a"], "", "h");
    let shown = record(&["a"], "password=[redacted-secret] FAKEend", "h2");
    assert_eq!(
        classify(&raw, &shown, &classified()),
        Category::DefaultWithheld
    );
    let mut nothing = classified();
    nothing.classified = false;
    assert!(matches!(
        classify(&raw, &shown, &nothing),
        Category::Unclassified(_)
    ));
    let raw = record(&["a"], "[redacted-secret] = \"[redacted-secret]\"", "h");
    let decl = record(&["a"], "[redacted-secret]: str = \"FAKEdecl\"", "h2");
    assert!(matches!(
        classify(&raw, &decl, &classified()),
        Category::Unclassified(_)
    ));
    let mut absorbed = classified();
    absorbed.keyword_absorbed = true;
    assert_eq!(classify(&raw, &decl, &absorbed), Category::KeywordAbsorbed);
}

#[test]
fn wider_context_without_a_value_has_its_own_category() {
    let raw = record(&["a"], "令牌[redacted-secret]", "h");
    let keyword = record(&["a"], "令牌Bearer [redacted-secret]", "h2");
    assert_eq!(
        classify(&raw, &keyword, &classified()),
        Category::WiderContext
    );
    let value = record(&["a"], "令牌Bearer FAKEauth", "h2");
    assert!(matches!(
        classify(&raw, &value, &classified()),
        Category::Unclassified(_)
    ));
    let mut context = classified();
    context.stand_ins = ["FAKEsecretword".to_owned()].into();
    let part = record(&["a"], "令牌secret [redacted-secret]", "h2");
    assert!(matches!(
        classify(&raw, &part, &context),
        Category::Unclassified(_)
    ));
}

#[test]
fn a_neutralized_literal_slot_is_its_own_category() {
    let raw = record(&["a"], "t=\u{FDD0}", "h");
    let tokenized = record(&["a"], "t=\u{FFFD}", "h");
    assert_eq!(
        classify(&raw, &tokenized, &Context::default()),
        Category::Neutralized
    );
    let other = record(&["a"], "t=?", "h");
    assert!(matches!(
        classify(&raw, &other, &Context::default()),
        Category::Unclassified(_)
    ));
}

#[test]
fn text_rules_are_strict() {
    assert!(marker_glob("a [redacted-secret] b", "a ghp_X b"));
    assert!(!marker_glob("a [redacted-secret] c", "a ghp_X b"));
    assert!(marker_glob("x", "x"));
    assert!(marker_or_cut("tail of text", "start then tail of"));
    assert!(!marker_or_cut(
        "completely different",
        "nothing shared here"
    ));
    assert!(marker_or_cut(
        "earlier start [redacted-secret] x",
        "start ghp_X x"
    ));
    assert!(!marker_or_cut("a [redacted-secret] NEW", "a ghp_X b"));
    assert!(marker_or_cut(
        "[redacted-secret]; one two three four",
        "hf_X//e.com; one two thr[truncated]"
    ));
    assert!(
        words_only_in(
            "X: 令牌[redacted-secret], safe",
            "X: [redacted-secret] [redacted-secret], safe"
        )
        .is_empty()
    );
    assert_eq!(
        words_only_in(
            "p: str = \"FAKEdecl\"",
            "[redacted-secret] = \"[redacted-secret]\""
        ),
        ["FAKEdecl"]
    );
    assert_eq!(split_any_marker("a[x]b[redacted-url]c"), ["a[x]b", "c"]);
}
